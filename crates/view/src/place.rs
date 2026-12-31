//! Memory as a reader sees it: variables on the stack, globals, arrays and fields.

use crate::ex::{Show, B, E, X};
use crate::gen::{Gen, Got, Want};
use crate::graph::Graph;
use crate::kind::{memory, promoted, BYTE, INT, T};
use crate::plan::Plan;
use pretend_image::types::{Def, Field, Type};
use pretend_ssa::fold::{bits, signed};
use pretend_ssa::{Edge, Func, Mem, Op, Space, Ty, Val};
use std::rc::Rc;

/// Limit for structs in arrays in structs.
const DEEP: u32 = 32;
/// Nothing is said about functions that need more.
const ROUNDS: usize = 100;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Symbol {
    Stack(i64),
    Image(u64),
}

/// Stack memory is not farther away from the start of a function than this.
pub const FARTHEST: u64 = 1 << 31;

/// An address as a sum.
#[derive(Clone, Default, Debug)]
pub struct Sum {
    pub symbol: Option<Symbol>,
    /// Values and what they are multiplied with.
    pub terms: Vec<(Val, i64)>,
    pub off: i64,
}

pub fn sum_of(f: &Func, p: &Plan, v: Val) -> Sum {
    let (mut s, word) = (Sum::default(), f.word());
    let mut work = vec![(v, 1i64)];
    while let Some((v, k)) = work.pop() {
        let args = f.args(v);
        let con = |i: usize| f.con(args[i]).map(|n| signed(n, word));
        let open = p.inline[v.0 as usize] && f.ty(v) == word;
        match f.op(v) {
            Op::Con(n) => s.off = s.off.wrapping_add(signed(n, word).wrapping_mul(k)),
            Op::Stack(n) if k == 1 && s.symbol.is_none() => s.symbol = Some(Symbol::Stack(n)),
            Op::Image(n) if k == 1 && s.symbol.is_none() => s.symbol = Some(Symbol::Image(n)),
            Op::Add if open => work.extend([(args[1], k), (args[0], k)]),
            Op::Sub if open => work.extend([(args[1], k.wrapping_neg()), (args[0], k)]),
            Op::Mul if open && con(1).is_some() => work.push((args[0], k.wrapping_mul(con(1).unwrap_or(1)))),
            Op::Shl if open && con(1).is_some_and(|n| (0..32).contains(&n)) => {
                work.push((args[0], k.wrapping_mul(1 << con(1).unwrap_or(0))))
            }
            _ => match s.terms.iter_mut().find(|t| t.0 == v) {
                Some(t) => t.1 = t.1.wrapping_add(k),
                None => s.terms.push((v, k)),
            },
        }
    }
    s.terms.retain(|t| t.1 != 0);
    if word == Ty::I32 {
        s.off = s.off as i32 as i64
    }
    s
}

/// How many of the lowest bits are zero, for every value.
pub fn low_zeros(f: &Func, g: &Graph) -> Vec<u8> {
    // a loop is expected to keep them until something else turns up
    let mut z = vec![64u8; f.insts.len()];
    let mut in_ways: Vec<Vec<&Edge>> = vec![vec![]; f.blocks.len()];
    for b in &g.order {
        f.blocks[*b as usize].end.edges().into_iter().for_each(|e| in_ways[e.to.0 as usize].push(e))
    }
    for _ in 0..ROUNDS {
        let mut same = true;
        let mut set = |z: &mut Vec<u8>, v: Val, n: u8| {
            same &= z[v.0 as usize] == n;
            z[v.0 as usize] = n
        };
        for b in &g.order {
            let x = &f.blocks[*b as usize];
            for (i, p) in x.params.iter().enumerate() {
                let all = in_ways[*b as usize].iter().filter_map(|e| Some(z[e.args.get(i)?.0 as usize]));
                let n = if *b == 0 { 0 } else { all.min().unwrap_or(0) };
                set(&mut z, *p, n)
            }
            for v in &x.insts {
                let a = f.args(*v);
                let of = |i: usize| z[a[i].0 as usize];
                let by = |i: usize| f.con(a[i]).map(|n| n.min(64) as u8);
                let n = match f.op(*v) {
                    Op::Con(0) => 64,
                    Op::Con(n) => n.trailing_zeros() as u8,
                    Op::Add | Op::Sub | Op::Or | Op::Xor => of(0).min(of(1)),
                    Op::And => of(0).max(of(1)),
                    Op::Mul => (of(0) + of(1)).min(64),
                    Op::Select => of(1).min(of(2)),
                    Op::Neg | Op::Zext | Op::Sext | Op::Trunc => of(0),
                    Op::Shl => by(1).map_or(of(0), |n| (of(0) + n).min(64)),
                    Op::Shr | Op::Sar if of(0) == 64 => 64,
                    Op::Shr | Op::Sar => by(1).map_or(0, |n| of(0).saturating_sub(n)),
                    _ => 0,
                };
                // all bits are zero
                let n = if n as u32 >= f.ty(*v).bits() { 64 } else { n };
                set(&mut z, *v, n)
            }
        }
        if same {
            return z;
        }
    }
    vec![0; f.insts.len()]
}

/// Something in memory that has a name.
#[derive(Clone, Debug)]
pub struct Area {
    pub name: Rc<str>,
    pub start: i64,
    pub ty: Type,
}

/// What an address starts from.
#[derive(Clone)]
enum Base {
    Place(E, Type),
    /// An expression that points to this.
    Pointer(E, Type, bool),
}

/// A base with the distance from it and the terms that are not constant.
type Based = (Base, i64, Vec<(Val, i64)>);

impl Gen<'_> {
    /// The area that contains an address, and the distance from its start.
    fn area(&self, s: &Sum) -> Option<(Area, i64)> {
        match s.symbol? {
            Symbol::Stack(n) => {
                let at = n.wrapping_add(s.off);
                if at.unsigned_abs() > FARTHEST {
                    return None;
                }
                // an index can be negative at first, then the start of the array is not at the constant
                let from = self.stack.partition_point(|a| a.start <= if s.terms.is_empty() { at } else { n });
                let a = self.stack.get(from.checked_sub(1)?)?;
                Some((a.clone(), at.wrapping_sub(a.start)))
            }
            Symbol::Image(n) => {
                let at = n.wrapping_add(s.off as u64) & self.f.word().mask();
                let a = self.globals.get(&n).filter(|_| !s.terms.is_empty()).or_else(|| self.globals.get(&at))?;
                Some((a.clone(), at.wrapping_sub(a.start as u64) as i64))
            }
        }
    }

    /// The term that is the pointer of an address without a symbol.
    pub fn base_of(&self, s: &Sum) -> Option<usize> {
        if s.symbol.is_some() {
            return None;
        }
        let word = self.f.word();
        let own = |v: Val| !self.p.inline[v.0 as usize] && self.f.ty(v) == word;
        let all: Vec<usize> = (0..s.terms.len()).filter(|i| s.terms[*i].1 == 1 && own(s.terms[*i].0)).collect();
        let var = |i: usize| &self.vars[self.p.web[s.terms[i].0 .0 as usize] as usize];
        if let Some(i) = all.iter().find(|i| matches!(var(**i).t, T::Ptr(_))) {
            return Some(*i);
        }
        let wide = |v: Val| bits(self.f, v).may() & word.mask() > u32::MAX as u64 / 4;
        let large = |i: &usize| !var(*i).counts && wide(s.terms[*i].0);
        let rank = |i: &usize| (var(*i).param.is_none(), s.terms[*i].0);
        all.iter().copied().filter(large).min_by_key(rank)
    }

    /// Memory at an address, with a type that fits to the access.
    pub fn lvalue(&mut self, at: Val, m: Mem, ty: Ty, signed: bool) -> E {
        let want = memory(ty, signed);
        if m.space != Space::Flat || m.hard {
            return self.special(at, m, ty, &want);
        }
        let s = sum_of(self.f, &self.p, at);
        if let Some(e) = self.lvalue_at(&s, ty, signed) {
            return e;
        }
        let a = self.value(at, Want::Any);
        self.target(a.e, &want)
    }

    /// The same for an address that is known as a sum, if it has a name or a typed pointer.
    pub fn lvalue_at(&mut self, s: &Sum, ty: Ty, signed: bool) -> Option<E> {
        let want = memory(ty, signed);
        let (base, off, terms) = self.base(s)?;
        if let Some(e) = self.walk(base.clone(), off, &terms, Some(ty)) {
            return Some(e);
        }
        let a = self.pointer_to(base, off, &terms);
        Some(self.target(a, &want))
    }

    fn is_pointer(&self, v: Val) -> bool {
        let var = self.vars.get(self.p.web[v.0 as usize] as usize);
        !self.p.inline[v.0 as usize] && var.is_some_and(|v| matches!(v.t, T::Ptr(_)))
    }

    fn base(&mut self, s: &Sum) -> Option<Based> {
        // the difference of two pointers is a number
        let pointer = |t: &(Val, i64)| matches!(self.f.op(t.0), Op::Stack(_) | Op::Image(_)) || self.is_pointer(t.0);
        if s.terms.iter().filter(|t| pointer(t)).count() > s.symbol.is_none() as usize {
            return None;
        }
        if let Some((a, off)) = self.area(s) {
            let t = self.k.of(&a.ty);
            self.seen_area(&a);
            let e = self.x.word(&a.name, t);
            return Some((Base::Place(e, a.ty), off, s.terms.clone()));
        }
        let i = self.base_of(s)?;
        let mut terms = s.terms.clone();
        let (v, _) = terms.remove(i);
        let web = self.p.web[v.0 as usize];
        let T::Ptr(n) = self.vars[web as usize].t else { return None };
        let to = self.k.all[n as usize].clone();
        let many = self.vars[web as usize].many;
        let e = self.variable(v).e;
        Some((Base::Pointer(e, to, many), s.off, terms))
    }

    /// `*(T *)p`
    fn target(&mut self, p: E, to: &Type) -> E {
        let ptr = self.k.pointer(to);
        let p = self.cast(p, ptr);
        let t = self.k.of(to);
        self.x.add(X::Un('*', p), t)
    }

    /// Accesses that must not be left out, and those relative to a segment.
    fn special(&mut self, at: Val, m: Mem, ty: Ty, want: &Type) -> E {
        let seg = match m.space {
            Space::Flat => "",
            Space::Fs => "__seg_fs ",
            Space::Gs => "__seg_gs ",
        };
        let hard = if m.hard { "volatile " } else { "" };
        let t = self.k.of(want);
        if let ("", Space::Fs | Space::Gs, 8..=64) = (hard, m.space, if ty.is_int() { ty.bits() } else { 0 }) {
            let size = ["byte", "word", "dword", "qword"][ty.bytes().trailing_zeros() as usize];
            let name = format!("__read{}{size}", if m.space == Space::Fs { "fs" } else { "gs" });
            let a = self.value(at, Want::U);
            let a = self.whole(a).e;
            return self.x.call(&name, vec![a], self.unsigned(ty.bits()));
        }
        let name = format!("{hard}{seg}{}", self.k.declare("", want));
        let a = self.value(at, Want::Any);
        let ptr = self.k.pointer(&Type::Named(name));
        let p = self.x.add(X::Cast(a.e), ptr);
        let e = self.x.add(X::Un('*', p), t);
        if m.hard {
            self.x.acts.insert(e);
        }
        e
    }

    /// The area is mentioned in the text.
    fn seen_area(&mut self, a: &Area) {
        self.shown.insert(a.name.clone());
    }

    /// Whether the number of a term can be divided by a size.
    pub fn divides(&self, t: &(Val, i64), size: i64) -> bool {
        let zeros = t.1.trailing_zeros() + self.zeros[t.0 .0 as usize] as u32;
        t.1 % size == 0 || size.count_ones() == 1 && zeros >= size.trailing_zeros()
    }

    /// `v >> n` for a value whose lowest bits are zero.
    fn shifted_down(&mut self, v: Val, n: u32) -> Got {
        let (f, w) = (self.f, self.f.ty(v).bits());
        let open = |g: &Self, v: Val| g.p.inline[v.0 as usize];
        let args = f.args(v);
        match f.op(v) {
            Op::Zext if open(self, v) => return self.shifted_down(args[0], n),
            Op::And if open(self, v) && f.con(args[1]).is_some() => {
                let (a, mask) = (args[0], f.con(args[1]).unwrap_or(0) >> n);
                let by = f.args(a).get(1).and_then(|k| f.con(*k)).map_or(u32::MAX, |k| k.min(64) as u32);
                let l = match f.op(a) {
                    // what the first shift moves out is not in the mask
                    Op::Shl if open(self, a) && by >= n && by < w => {
                        let x = self.value(f.args(a)[0], Want::Any);
                        self.left(x, by - n, w)
                    }
                    Op::Shr if open(self, a) && by < w - n => self.right(f.args(a)[0], by + n),
                    _ => self.right(a, n),
                };
                let k = self.x.num(mask as i128, Show::Auto);
                let small = mask <= u32::MAX as u64 >> 1;
                let k = Got { e: k, u: true, s: small, max: mask };
                return self.arith(B::And, l, k, w);
            }
            _ => {}
        }
        let g = self.value(v, Want::Any);
        let g = self.whole(g);
        let t = promoted(self.x.t(g.e));
        if (g.u || g.s) && self.k.bits(t) > n {
            let k = self.x.num(1 << n, Show::Auto);
            let e = self.x.bin(B::Div, g.e, k, t);
            return Got { e, max: g.max >> n, ..g };
        }
        self.right(v, n)
    }

    /// The element of arrays with these terms: `size` divides all of them.
    fn index(&mut self, terms: &[(Val, i64)], size: i64, more: i64) -> E {
        let w = self.f.bits;
        let mut sum: Option<Got> = None;
        let mut rest = more;
        // positive ones first, so that nothing starts with a minus sign
        let mut order: Vec<&(Val, i64)> = terms.iter().collect();
        order.sort_by_key(|t| t.1 < 0);
        for (v, k) in order {
            let (k, mut g) = if k % size == 0 {
                (k / size, self.value(*v, Want::Any))
            } else {
                let own = k.trailing_zeros();
                (k >> own, self.shifted_down(*v, size.trailing_zeros() - own))
            };
            if k.unsigned_abs() != 1 {
                let n = self.literal(k.unsigned_abs(), w, Want::U);
                g = self.arith(B::Mul, g, n, w)
            }
            sum = Some(match sum {
                Some(s) => self.arith(if k < 0 { B::Sub } else { B::Add }, s, g, w),
                None if k < 0 => {
                    let n = self.literal(std::mem::take(&mut rest) as u64, w, Want::S);
                    self.arith(B::Sub, n, g, w)
                }
                None => g,
            })
        }
        let Some(s) = sum else { return self.x.num(rest as i128, Show::Auto) };
        if rest == 0 {
            return self.whole(s).e;
        }
        let n = self.literal(rest.unsigned_abs(), w, Want::U);
        self.arith(if rest < 0 { B::Sub } else { B::Add }, s, n, w).e
    }

    fn fields(&self, t: &Type) -> Option<(Vec<Field>, bool)> {
        let Type::Named(n) = self.k.types.plain(t) else { return None };
        match self.k.types.find(n)? {
            Def::Struct { fields, union, .. } if !fields.is_empty() => Some((fields.clone(), *union)),
            _ => None,
        }
    }

    /// Goes from a base through elements and fields to the place with this distance. With a type the
    /// place must have its size and kind, without one the largest thing that starts there is taken.
    fn walk(&mut self, base: Base, off: i64, terms: &[(Val, i64)], want: Option<Ty>) -> Option<E> {
        self.walk_in(base, off, terms, want, 0)
    }

    fn walk_in(&mut self, base: Base, off: i64, terms: &[(Val, i64)], want: Option<Ty>, deep: u32) -> Option<E> {
        if deep > DEEP {
            return None;
        }
        let (e, ty) = match base {
            Base::Pointer(p, to, many) => {
                let size = self.k.size(&to).filter(|n| *n > 0)? as i64;
                let (idx, rest): (Vec<_>, Vec<_>) = terms.iter().copied().partition(|t| self.divides(t, size));
                let q = off.div_euclid(size);
                let t = self.k.of(&to);
                if idx.is_empty() && q == 0 {
                    if let Some((all, union)) = self.fields(&to) {
                        return self.field(p, &all, union, (off, rest), want, deep, true);
                    }
                    if !many {
                        let e = self.x.add(X::Un('*', p), t);
                        return self.walk_in(Base::Place(e, to), off, &rest, want, deep + 1);
                    }
                }
                let i = self.index(&idx, size, q);
                let e = self.x.add(X::Index(p, i), t);
                return self.walk_in(Base::Place(e, to), off.rem_euclid(size), &rest, want, deep + 1);
            }
            Base::Place(e, ty) => (e, self.k.types.plain(&ty).clone()),
        };
        if let Type::Array(el, _) = &ty {
            if want.is_none() && off == 0 && terms.is_empty() {
                return Some(e);
            }
            let size = self.k.size(el).filter(|n| *n > 0)? as i64;
            let (idx, rest): (Vec<_>, Vec<_>) = terms.iter().copied().partition(|t| self.divides(t, size));
            let i = self.index(&idx, size, off.div_euclid(size));
            let t = self.k.of(el);
            let e = self.x.add(X::Index(e, i), t);
            return self.walk_in(Base::Place(e, (**el).clone()), off.rem_euclid(size), &rest, want, deep + 1);
        }
        if want.is_none() && off == 0 && terms.is_empty() {
            return Some(e);
        }
        if let Some((all, union)) = self.fields(&ty) {
            return self.field(e, &all, union, (off, terms.to_vec()), want, deep, false);
        }
        let ty = want.filter(|_| off == 0 && terms.is_empty())?;
        let t = self.x.t(e);
        let fits = match t {
            T::Bool => ty == Ty::I8,
            T::Int(..) | T::Ptr(_) => ty.is_int() && ty != Ty::I1 && self.k.bits(t) == ty.bits(),
            T::Real(n) => ty.is_float() && n as u32 == ty.bytes(),
            T::Vec(b, _) => ty.is_vector() && b as u32 == ty.bits(),
            _ => false,
        };
        if t == T::Bool && fits {
            // the byte can have any value
            let x = self.x.x(e).clone();
            return Some(self.x.add(x, T::Int(8, false)));
        }
        fits.then_some(e)
    }

    #[allow(clippy::too_many_arguments)]
    fn field(
        &mut self,
        e: E,
        all: &[Field],
        union: bool,
        (off, terms): (i64, Vec<(Val, i64)>),
        want: Option<Ty>,
        deep: u32,
        arrow: bool,
    ) -> Option<E> {
        let inside = |f: &&Field| {
            let size = self.k.size(&f.ty).unwrap_or(0) as i64;
            f.bits.is_none() && f.at as i64 <= off && off < f.at as i64 + size
        };
        let most = if union { 8 } else { 1 };
        let found: Vec<Field> = all.iter().filter(inside).take(most).cloned().collect();
        found.into_iter().find_map(|f| {
            let t = self.k.of(&f.ty);
            let name: Rc<str> = f.name.as_str().into();
            // the fields of an unnamed struct belong to the one around it
            let part = match (&*name, arrow) {
                ("", false) => e,
                ("", true) => return None,
                (_, true) => self.x.add(X::Arrow(e, name), t),
                (_, false) => self.x.add(X::Field(e, name), t),
            };
            self.walk_in(Base::Place(part, f.ty.clone()), off - f.at as i64, &terms, want, deep + 1)
        })
    }

    /// The address of a place as an expression with a pointer type.
    fn pointer_to(&mut self, base: Base, off: i64, terms: &[(Val, i64)]) -> E {
        if let Base::Pointer(p, to, _) = &base {
            let size = self.k.size(to).unwrap_or(0) as i64;
            if off == 0 && terms.is_empty() {
                return *p;
            }
            if size > 0 && off % size == 0 && terms.iter().all(|t| self.divides(t, size)) {
                return self.offset(*p, terms, size, off / size);
            }
        }
        if let Some(e) = self.walk(base.clone(), off, terms, None) {
            return self.address_of(e);
        }
        let start = match base {
            Base::Pointer(p, ..) => p,
            Base::Place(e, _) => self.address_of(e),
        };
        let byte = self.k.pointer(&BYTE);
        let start = self.cast(start, byte);
        self.offset(start, terms, 1, off)
    }

    /// `p + i` or `p - 1`
    fn offset(&mut self, p: E, terms: &[(Val, i64)], size: i64, more: i64) -> E {
        let t = self.x.t(p);
        if terms.is_empty() {
            let n = self.x.num(more.unsigned_abs() as i128, Show::Auto);
            return self.x.bin(if more < 0 { B::Sub } else { B::Add }, p, n, t);
        }
        let i = self.index(terms, size, more);
        self.x.bin(B::Add, p, i, t)
    }

    fn address_of(&mut self, e: E) -> E {
        let t = self.x.t(e);
        let to = match t {
            T::Other(n) => match self.k.all[n as usize].clone() {
                Type::Array(el, _) => {
                    // the name of an array is the address of its first element
                    let t = self.k.pointer(&el);
                    let x = self.x.x(e).clone();
                    return self.x.add(x, t);
                }
                Type::Function(p) => {
                    let t = self.k.pointer(&Type::Function(p));
                    let x = self.x.x(e).clone();
                    return self.x.add(x, t);
                }
                ty => ty,
            },
            t => self.type_of(t),
        };
        let t = self.k.pointer(&to);
        self.x.add(X::Un('&', e), t)
    }

    pub fn type_of(&self, t: T) -> Type {
        match t {
            T::Void => Type::Void,
            T::Bool => Type::Bool,
            T::Int(b, signed) => Type::Int { bytes: b / 8, signed },
            T::Real(n) => Type::Float(n),
            T::Vec(..) => self.k.of_kind(t),
            T::Ptr(n) => Type::Pointer(Box::new(self.k.all[n as usize].clone())),
            T::Other(n) => self.k.all[n as usize].clone(),
        }
    }

    /// A value that is an address with a name or relative to a typed pointer.
    pub fn address(&mut self, v: Val) -> Option<E> {
        let s = sum_of(self.f, &self.p, v);
        if s.symbol.is_none() && s.terms.len() == 1 && s.off == 0 {
            return None;
        }
        if let (Some(Symbol::Image(n)), true) = (s.symbol, s.terms.is_empty()) {
            let at = n.wrapping_add(s.off as u64) & self.f.word().mask();
            if let Some(e) = self.text_at(at) {
                return Some(e);
            }
        }
        let (base, off, terms) = self.base(&s)?;
        Some(self.pointer_to(base, off, &terms))
    }

    /// `p - q == n` as `p == q + n`, if one of them is a pointer.
    pub fn compare_places(&mut self, b: B, l: Val, n: u64) -> Option<E> {
        let (f, word) = (self.f, self.f.word());
        if f.ty(l) != word || !self.p.inline[l.0 as usize] {
            return None;
        }
        let s = sum_of(f, &self.p, l);
        if let (Some(_), [(q, -1)]) = (s.symbol, &s.terms[..]) {
            let off = s.off.wrapping_sub(signed(n, word));
            let (base, off, terms) = self.base(&Sum { terms: vec![], off, ..s })?;
            let r = self.pointer_to(base, off, &terms);
            let l = self.value(*q, Want::U).e;
            let t = if matches!(self.x.t(l), T::Ptr(_)) { self.x.t(l) } else { self.unsigned(word.bits()) };
            let (l, r) = (self.cast(l, t), self.cast(r, t));
            return Some(self.x.bin(b, l, r, INT));
        }
        let (p, q) = match s.terms[..] {
            [(p, 1), (q, -1)] | [(q, -1), (p, 1)] if s.symbol.is_none() => (p, q),
            _ => return None,
        };
        if !self.is_pointer(p) && !self.is_pointer(q) {
            return None;
        }
        let k = signed(n.wrapping_sub(s.off as u64) & word.mask(), word);
        let (p, q) = if k < 0 { (q, p) } else { (p, q) };
        let mut s = sum_of(f, &self.p, q);
        s.off = s.off.wrapping_add(k.wrapping_abs());
        let r = match self.base(&s) {
            Some((base, off, terms)) => self.pointer_to(base, off, &terms),
            None => {
                let q = self.value(q, Want::U);
                let k = self.literal(k.unsigned_abs(), word.bits(), Want::U);
                self.arith(B::Add, q, k, word.bits()).e
            }
        };
        let l = self.value(p, Want::U).e;
        let (t, u) = (self.x.t(l), self.x.t(r));
        let (l, r) = match (t, u) {
            (T::Ptr(_), T::Ptr(_)) => (l, self.cast(r, t)),
            _ => (self.cast(l, self.unsigned(word.bits())), self.cast(r, self.unsigned(word.bits()))),
        };
        Some(self.x.bin(b, l, r, INT))
    }

    /// A string or a function at an address of the program.
    fn text_at(&mut self, at: u64) -> Option<E> {
        if self.names.functions.contains_key(&at) {
            let name = self.function_name(at);
            let t = self.k.pointer(&Type::Void);
            return Some(self.x.word(&name, t));
        }
        if self.names.data.get(&at).is_some_and(|d| !d.name.is_empty()) {
            return None;
        }
        let (s, wide) = (self.texts)(at)?;
        let to = if wide { Type::Wchar(if self.k.types.windows { 2 } else { 4 }) } else { Type::Char };
        let t = self.k.pointer(&Type::Const(Box::new(to)));
        Some(self.x.word(&crate::ex::quoted(&s, wide), t))
    }
}
