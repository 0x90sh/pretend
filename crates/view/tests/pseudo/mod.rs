//! Runs pseudo code, so that a function and its text can be compared. Reads only what the view
//! writes, and looks up every name on its own.

mod lanes;
mod parse;

use lanes::intrinsic;
use parse::{Code, Ex, Program};
use pretend_ssa::eval::{bytes, from_bytes, word, Left, Outside, W};
use pretend_ssa::real::{float, order, turn};
use pretend_ssa::{End, Float, Func, Mem, Order, Place, Round, Space, To, Turn, Ty};
use std::collections::HashMap;

/// A type of the pseudo code.
#[derive(Clone, PartialEq, Debug)]
pub enum C {
    Void,
    Bool,
    Int(u32, bool),
    Real(Ty),
    Vec(u32),
    Ptr(Box<C>),
    Arr(Box<C>, u64),
}

#[derive(Clone, Debug)]
pub struct V {
    pub t: C,
    pub w: W,
}

type Res<T> = Result<T, String>;

impl C {
    pub fn size(&self, word: u32) -> u64 {
        match self {
            C::Void => 1,
            C::Bool => 1,
            C::Int(b, _) => *b as u64 / 8,
            C::Real(t) => t.bytes() as u64,
            C::Vec(b) => *b as u64 / 8,
            C::Ptr(_) => word as u64 / 8,
            C::Arr(e, n) => e.size(word) * n,
        }
    }
}

const INT: C = C::Int(32, true);

fn mask(b: u32) -> u128 {
    if b >= 128 {
        u128::MAX
    } else {
        (1 << b) - 1
    }
}

fn num(t: C, n: u128) -> V {
    let b = if let C::Int(b, _) = t { b } else { 64 };
    let n = n & mask(b);
    V { t, w: [n as u64, (n >> 64) as u64, 0, 0, 0, 0, 0, 0] }
}

impl V {
    fn raw(&self) -> u128 {
        self.w[0] as u128 | (self.w[1] as u128) << 64
    }

    /// The number, with its sign. Pointers are unsigned.
    fn int(&self) -> i128 {
        match self.t {
            C::Int(b, true) if b < 128 && self.raw() >> (b - 1) & 1 != 0 => (self.raw() | !mask(b)) as i128,
            C::Real(_) | C::Vec(_) => panic!("{:?} is not a whole number", self.t),
            _ => self.raw() as i128,
        }
    }

    fn truth(&self) -> bool {
        match self.t {
            C::Real(t) => !order(Order::Eq, t, &self.w, &[0; 8], Default::default()),
            _ => self.raw() != 0,
        }
    }
}

fn promoted(t: &C) -> C {
    match t {
        C::Bool => INT,
        C::Int(b, _) if *b < 32 => INT,
        t => t.clone(),
    }
}

fn common(a: &C, b: &C) -> C {
    match (promoted(a), promoted(b)) {
        (C::Real(x), C::Real(y)) => C::Real(if x.bits() > y.bits() { x } else { y }),
        (r @ C::Real(_), _) | (_, r @ C::Real(_)) => r,
        (C::Int(x, s), C::Int(y, u)) if x == y => C::Int(x, s && u),
        (C::Int(x, s), C::Int(y, u)) => C::Int(x.max(y), if x > y { s } else { u }),
        (a, _) => a,
    }
}

fn int_ty(b: u32) -> Ty {
    Ty::int(b).unwrap_or(Ty::I64)
}

/// The value as another type, as an assignment or a cast does it.
pub fn turned(v: &V, t: &C) -> V {
    let k = Default::default();
    let w = match (&v.t, t) {
        (a, b) if a == b => v.w,
        (C::Real(a), C::Real(b)) => turn(Turn::Real, *a, *b, &v.w, k),
        (C::Real(a), C::Int(b, true)) => turn(Turn::ToS(Round::Zero), *a, int_ty(*b), &v.w, k),
        (C::Real(a), C::Int(b, false)) => turn(Turn::ToU(Round::Zero), *a, int_ty(*b), &v.w, k),
        (C::Int(b, s), C::Real(r)) => turn(if *s { Turn::FromS } else { Turn::FromU }, int_ty(*b), *r, &v.w, k),
        (C::Bool, C::Real(r)) => turn(Turn::FromU, Ty::I8, *r, &v.w, k),
        (_, C::Bool) => word(v.truth() as u64),
        (C::Vec(_), C::Vec(b)) => from_bytes(&bytes(&v.w)[..*b as usize / 8]),
        // a number is passed on in the lowest lane of a register
        (C::Real(_), C::Vec(_)) => v.w,
        (C::Vec(_), C::Real(r)) => from_bytes(&bytes(&v.w)[..r.bytes() as usize]),
        (_, C::Int(b, _)) => num(C::Int(*b, false), v.int() as u128).w,
        (_, C::Ptr(_)) => word(v.int() as u64),
        (_, C::Void) => [0; 8],
        (a, b) => panic!("no way from {a:?} to {b:?}"),
    };
    V { t: t.clone(), w }
}

enum Lv {
    Var(usize),
    Mem(Mem, u64, C),
}

pub struct Machine<'a> {
    f: &'a Func,
    out: &'a mut dyn Outside,
    vars: Vec<V>,
    code: &'a Program,
    /// The results of the last call.
    last: Vec<W>,
    /// Address and size of new stack memory, as the function got it, and how much was taken.
    areas: &'a [(u64, u64)],
    next: usize,
    held: Vec<u64>,
}

/// Runs the text of a function with the arguments of the function itself, and with new stack memory
/// where it was in the run of the function.
pub fn run(text: &str, f: &Func, args: &[W], areas: &[(u64, u64)], out: &mut dyn Outside, most: u64) -> Res<Left> {
    let code = parse::program(text)?;
    let vars = code.vars.iter().map(|(_, t)| V { t: t.clone(), w: [0; 8] }).collect();
    let mut m = Machine { f, out, vars, code: &code, last: vec![], areas, next: 0, held: vec![] };
    if code.params != args.len() {
        return Err(format!("{} parameters, not {}", code.params, args.len()));
    }
    for (i, w) in args.iter().enumerate() {
        let ty = f.ty(f.blocks[0].params[i]);
        let from = match ty {
            t if t.is_int() => C::Int(t.bits().max(8), false),
            t if t.is_vector() => C::Vec(t.bits()),
            t => C::Real(t),
        };
        m.vars[i] = turned(&V { t: from, w: *w }, &code.vars[i].1)
    }
    let (mut at, mut steps) = (0, 0);
    loop {
        steps += 1;
        if steps > most {
            return Ok(Left::Long);
        }
        let Some(c) = code.code.get(at) else { return Ok(Left::Ret(vec![])) };
        at += 1;
        match c {
            Code::Do(e) => {
                m.value(e)?;
            }
            Code::Many(all, e) => {
                m.value(e)?;
                for (i, v) in all.iter().enumerate() {
                    if let Some(v) = v {
                        let t = code.vars[*v].1.clone();
                        let ty = m.last_type(e, i)?;
                        let w = *m.last.get(i).ok_or("too few results")?;
                        m.vars[*v] = turned(&V { t: ty, w }, &t)
                    }
                }
            }
            Code::Jump(n) => at = *n,
            Code::Unless(e, n) => {
                if !m.value(e)?.truth() {
                    at = *n
                }
            }
            Code::Switch(e, all, other) => {
                let v = m.value(e)?;
                let v = turned(&v, &promoted(&v.t)).int();
                at = all.iter().find(|c| c.0 == v).map_or(*other, |c| c.1)
            }
            Code::Ret(all) => {
                let tail = matches!(&all[..], [Ex::Call(n, _)] if m.is_tail(n));
                let mut list = vec![];
                for (e, t) in all.iter().zip(code.rets.iter().chain(std::iter::repeat(&C::Void))) {
                    let v = m.value(e)?;
                    list.push(if *t == C::Void { v.w } else { turned(&v, t).w })
                }
                return Ok(if tail { Left::Tail(m.last) } else { Left::Ret(list) });
            }
            Code::Lost(all) => {
                let mut list = vec![];
                for e in all {
                    let v = m.value(e)?;
                    // registers are passed on as a whole
                    let whole = C::Int(m.f.bits, false);
                    list.push(if matches!(v.t, C::Int(..) | C::Ptr(_)) { turned(&v, &whole).w } else { v.w })
                }
                let to = list.remove(0)[0];
                return Ok(Left::Lost(to, list));
            }
            Code::Stop => return Ok(Left::Stop),
        }
    }
}

impl Machine<'_> {
    fn word(&self, n: u64) -> u64 {
        if self.f.bits == 64 {
            n
        } else {
            n & 0xffff_ffff
        }
    }

    fn call_number(&self, name: &str) -> Option<usize> {
        let at = u64::from_str_radix(name.strip_prefix("sub_")?, 16).ok()?;
        self.f.calls.iter().position(|c| c.to == To::Code(at))
    }

    fn is_tail(&self, name: &str) -> bool {
        let n = self.call_number(name);
        self.f.blocks.iter().any(|b| matches!(b.end, End::Tail(t) if Some(t as usize) == n))
    }

    /// The type of a result, by its number.
    fn last_type(&self, e: &Ex, i: usize) -> Res<C> {
        let ty = match e {
            Ex::Call(n, args) if n == "asm" => self.f.natives[native_number(args)?].outs[i].1,
            Ex::Call(n, _) => self.f.calls[self.call_number(n).ok_or("a call of something else")?].abi.rets[i].ty,
            _ => return Err("only calls have several results".into()),
        };
        Ok(plain(ty))
    }

    fn load(&mut self, m: Mem, at: u64, t: &C) -> Res<V> {
        if let C::Arr(e, _) = t {
            return Ok(V { t: C::Ptr(e.clone()), w: word(at) });
        }
        let mut b = [0; 64];
        self.out.load(m, self.word(at), &mut b[..t.size(self.f.bits) as usize])?;
        Ok(V { t: t.clone(), w: from_bytes(&b) })
    }

    fn place(&mut self, e: &Ex) -> Res<Lv> {
        Ok(match e {
            Ex::Var(n) => Lv::Var(*n),
            Ex::Area(at, t) => {
                let at = if *at < 0 { self.out.stack().wrapping_add(*at as u64) } else { self.out.image(*at as u64) };
                Lv::Mem(Mem::FLAT, self.word(at), t.clone())
            }
            Ex::Arg(n, t) => Lv::Mem(Mem::FLAT, self.word(self.out.stack().wrapping_add(*n)), t.clone()),
            Ex::Un('*', a) => {
                let m = if let Ex::Cast(_, m, _) = &**a { *m } else { Mem::FLAT };
                let p = self.value(a)?;
                match &p.t {
                    C::Ptr(t) => Lv::Mem(m, self.word(p.w[0]), (**t).clone()),
                    t => return Err(format!("{t:?} is no pointer")),
                }
            }
            Ex::Index(a, i) => {
                let (p, i) = (self.value(a)?, self.value(i)?);
                let C::Ptr(t) = &p.t else { return Err(format!("{:?} has no elements", p.t)) };
                let at = p.w[0].wrapping_add((i.int() as u64).wrapping_mul(t.size(self.f.bits)));
                Lv::Mem(Mem::FLAT, self.word(at), (**t).clone())
            }
            e => return Err(format!("{e:?} is no place")),
        })
    }

    fn read(&mut self, l: &Lv) -> Res<V> {
        match l {
            Lv::Var(n) => Ok(self.vars[*n].clone()),
            Lv::Mem(m, at, t) => self.load(*m, *at, t),
        }
    }

    fn write(&mut self, l: &Lv, v: V) -> Res<()> {
        match l {
            Lv::Var(n) => self.vars[*n] = turned(&v, &self.code.vars[*n].1),
            Lv::Mem(m, at, t) => {
                let v = turned(&v, t);
                self.out.store(*m, *at, &bytes(&v.w)[..t.size(self.f.bits) as usize])?
            }
        }
        Ok(())
    }

    fn binary(&mut self, op: &str, a: V, b: V) -> Res<V> {
        if let C::Vec(n) = a.t {
            let w = std::array::from_fn(|i| match op {
                "&" => a.w[i] & b.w[i],
                "|" => a.w[i] | b.w[i],
                "^" => a.w[i] ^ b.w[i],
                _ => panic!("{op} of vectors"),
            });
            return Ok(V { t: C::Vec(n), w });
        }
        let compares = matches!(op, "==" | "!=" | "<" | "<=" | ">" | ">=");
        if let (C::Ptr(t), false) = (&a.t, compares) {
            let n = (b.int() as u64).wrapping_mul(t.size(self.f.bits));
            let at = if op == "+" { a.w[0].wrapping_add(n) } else { a.w[0].wrapping_sub(n) };
            return Ok(V { t: a.t.clone(), w: word(self.word(at)) });
        }
        if matches!(op, "<<" | ">>") {
            let t = promoted(&a.t);
            let C::Int(bits, sign) = t else { return Err("a shift of something else".into()) };
            let n = b.int();
            if !(0..bits as i128).contains(&n) {
                return Err(format!("a shift by {n}"));
            }
            let a = turned(&a, &t);
            return Ok(match (op, sign) {
                ("<<", _) => num(t, a.raw() << n),
                (_, true) => num(t, (a.int() >> n) as u128),
                _ => num(t, a.raw() >> n),
            });
        }
        let t = match (&a.t, &b.t) {
            (C::Ptr(_), _) | (_, C::Ptr(_)) => C::Int(self.f.bits, false),
            (x, y) => common(x, y),
        };
        let (a, b) = (turned(&a, &t), turned(&b, &t));
        if let C::Real(ty) = t {
            let k = self.out.control();
            let is = |o: Order, x: &V, y: &V| num(INT, order(o, ty, &x.w, &y.w, k) as u128);
            let o = match op {
                "+" => Float::Add,
                "-" => Float::Sub,
                "*" => Float::Mul,
                "/" => Float::Div,
                "==" => return Ok(is(Order::Eq, &a, &b)),
                "!=" => return Ok(num(INT, !order(Order::Eq, ty, &a.w, &b.w, k) as u128)),
                "<" => return Ok(is(Order::Lt, &a, &b)),
                "<=" => return Ok(is(Order::Le, &a, &b)),
                ">" => return Ok(is(Order::Lt, &b, &a)),
                ">=" => return Ok(is(Order::Le, &b, &a)),
                _ => return Err(format!("{op} of floating-point numbers")),
            };
            return Ok(V { t, w: float(o, ty, &[a.w, b.w], k) });
        }
        let (x, y) = (a.int(), b.int());
        let unsigned = matches!(t, C::Int(_, false));
        let less = if unsigned { (x as u128) < y as u128 } else { x < y };
        Ok(match op {
            "+" => num(t, x.wrapping_add(y) as u128),
            "-" => num(t, x.wrapping_sub(y) as u128),
            "*" => num(t, x.wrapping_mul(y) as u128),
            "/" | "%" if y == 0 => return Err("a division by zero".into()),
            "/" if unsigned => num(t, x as u128 / y as u128),
            "%" if unsigned => num(t, x as u128 % y as u128),
            "/" => num(t, (x / y) as u128),
            "%" => num(t, (x % y) as u128),
            "&" => num(t, (x & y) as u128),
            "|" => num(t, (x | y) as u128),
            "^" => num(t, (x ^ y) as u128),
            "==" => num(INT, (x == y) as u128),
            "!=" => num(INT, (x != y) as u128),
            "<" => num(INT, less as u128),
            "<=" => num(INT, (less || x == y) as u128),
            ">" => num(INT, (!less && x != y) as u128),
            ">=" => num(INT, !less as u128),
            _ => return Err(format!("the operator {op}")),
        })
    }

    fn value(&mut self, e: &Ex) -> Res<V> {
        Ok(match e {
            Ex::Num(n, t) => num(t.clone(), *n as u128),
            Ex::Real(w, t) => V { t: C::Real(*t), w: *w },
            Ex::Text => return Err("a string has no value here".into()),
            Ex::Undefined => num(C::Int(8, false), 0),
            Ex::Entry => num(C::Int(self.f.bits, false), self.out.stack() as u128),
            Ex::Var(_) | Ex::Area(..) | Ex::Arg(..) | Ex::Un('*', _) | Ex::Index(..) => {
                let l = self.place(e)?;
                self.read(&l)?
            }
            Ex::Un('&', a) => match self.place(a)? {
                Lv::Mem(_, at, t) => V { t: C::Ptr(Box::new(t)), w: word(at) },
                Lv::Var(_) => return Err("the address of a variable".into()),
            },
            Ex::Un('!', a) => num(INT, !self.value(a)?.truth() as u128),
            Ex::Un(c, a) => {
                let v = self.value(a)?;
                match (&v.t, c) {
                    (C::Real(t), '-') => V { w: float(Float::Neg, *t, &[v.w], self.out.control()), t: v.t },
                    (C::Vec(b), '~') => {
                        let w = std::array::from_fn(|i| if i < *b as usize / 64 { !v.w[i] } else { 0 });
                        V { t: v.t, w }
                    }
                    _ => {
                        let t = promoted(&v.t);
                        let n = v.int();
                        num(t, if *c == '-' { n.wrapping_neg() } else { !n } as u128)
                    }
                }
            }
            Ex::Bin(op, a, b) if op == "&&" => num(INT, (self.value(a)?.truth() && self.value(b)?.truth()) as u128),
            Ex::Bin(op, a, b) if op == "||" => num(INT, (self.value(a)?.truth() || self.value(b)?.truth()) as u128),
            Ex::Bin(op, a, b) => {
                let (a, b) = (self.value(a)?, self.value(b)?);
                self.binary(op, a, b)?
            }
            Ex::If(c, a, b) => {
                let first = self.value(c)?.truth();
                let v = self.value(if first { a } else { b })?;
                let other = self.type_of(if first { b } else { a })?;
                match (&v.t, &other) {
                    (C::Int(..) | C::Bool, C::Int(..) | C::Bool) => {
                        let t = if v.t == C::Bool && other == C::Bool { C::Bool } else { common(&v.t, &other) };
                        turned(&v, &t)
                    }
                    _ => v,
                }
            }
            Ex::Cast(t, _, a) => {
                let v = self.value(a)?;
                turned(&v, t)
            }
            Ex::Set(op, to, a) => {
                // the old value is read before the new one is calculated
                let l = self.place(to)?;
                let v = if op == "=" {
                    self.value(a)?
                } else {
                    let old = self.read(&l)?;
                    let v = self.value(a)?;
                    self.binary(&op[..op.len() - 1], old, v)?
                };
                self.write(&l, v)?;
                num(INT, 0)
            }
            Ex::Field(a, name) => {
                self.value(a)?;
                let Ex::Call(n, args) = &**a else { return Err("a part of something else".into()) };
                let i = if n == "asm" {
                    let at = |p: &Place| if let Place::Fixed(s) = p { s.to_string() } else { "op".into() };
                    self.f.natives[native_number(args)?].outs.iter().position(|o| at(&o.0) == *name)
                } else {
                    let c = self.call_number(n).ok_or("a part of something else")?;
                    self.f.calls[c].abi.rets.iter().position(|p| p.at.to_string() == *name)
                };
                let i = i.ok_or("no such result")?;
                V { t: self.last_type(a, i)?, w: self.last[i] }
            }
            Ex::Named(_, a) => self.value(a)?,
            Ex::List(_) => return Err("a list has no value".into()),
            Ex::Call(name, args) => self.call(name, args)?,
        })
    }

    /// Without evaluating anything, for the branch of `?:` that is not taken.
    fn type_of(&mut self, e: &Ex) -> Res<C> {
        Ok(match e {
            Ex::Num(_, t) => t.clone(),
            Ex::Var(n) => self.code.vars[*n].1.clone(),
            Ex::Cast(t, ..) => t.clone(),
            Ex::Area(_, t) | Ex::Arg(_, t) => t.clone(),
            Ex::Un('*', a) | Ex::Index(a, _) => match self.type_of(a)? {
                C::Ptr(t) | C::Arr(t, _) => *t,
                t => t,
            },
            Ex::Un('!', _) => INT,
            Ex::Un('&', a) => C::Ptr(Box::new(self.type_of(a)?)),
            Ex::Un(_, a) => promoted(&self.type_of(a)?),
            Ex::Bin(op, a, b) => match &op[..] {
                "==" | "!=" | "<" | "<=" | ">" | ">=" | "&&" | "||" => INT,
                "<<" | ">>" => promoted(&self.type_of(a)?),
                _ => common(&self.type_of(a)?, &self.type_of(b)?),
            },
            Ex::If(_, a, b) => match (self.type_of(a)?, self.type_of(b)?) {
                (a @ (C::Int(..) | C::Bool), b @ (C::Int(..) | C::Bool)) if a != b => common(&a, &b),
                (a, _) => a,
            },
            Ex::Undefined => C::Int(8, false),
            Ex::Entry => C::Int(self.f.bits, false),
            // the result has its type without the surroundings
            Ex::Call(n, args) => lanes::type_of(n, &mut |i| self.type_of(&args[i]))?,
            _ => INT,
        })
    }

    fn call(&mut self, name: &str, args: &[Ex]) -> Res<V> {
        if name == "asm" {
            let n = &self.f.natives[native_number(args)?];
            let mut list = vec![];
            for (e, v) in args[1..].iter().zip(&n.args) {
                let v0 = self.value(e)?;
                list.push(turned(&v0, &plain(self.f.ty(*v))).w)
            }
            self.last = self.out.native(self.f, n, &list)?;
            return Ok(self.first(n.outs.first().map(|o| o.1)));
        }
        if let Some(n) = self.call_number(name) {
            let c = &self.f.calls[n];
            let mut list = vec![[0; 8]; c.args.len()];
            for (i, e) in args.iter().filter(|a| !matches!(a, Ex::Var(usize::MAX))).enumerate() {
                let v = self.value(e)?;
                *list.get_mut(i).ok_or("too many arguments")? = turned(&v, &plain(self.f.ty(c.args[i]))).w
            }
            self.last = self.out.call(self.f, c, &list)?;
            return Ok(self.first(c.abi.rets.first().map(|r| r.ty)));
        }
        if name == "alloca" {
            let size = self.value(&args[0])?.int() as u64;
            let (at, own) = *self.areas.get(self.next).ok_or("an area that the function does not have")?;
            if own != size {
                return Err(format!("an area with {size:#x} bytes, not {own:#x}"));
            }
            self.next += 1;
            self.out.fresh(at, size)?;
            self.held.push(at);
            return Ok(num(C::Int(self.f.bits, false), at as u128));
        }
        if name == "release" {
            let at = self.value(&args[0])?.w[0];
            let n = self.held.iter().rposition(|a| *a == at).ok_or("nothing to release")?;
            self.held.truncate(n);
            return Ok(num(INT, 0));
        }
        if let Some(size) = name.strip_prefix("__readfs").or(name.strip_prefix("__readgs")) {
            let t = C::Int(size_word(size)?, false);
            let at = self.value(&args[0])?.int() as u64;
            return self.load(segment(name), at, &t);
        }
        if let Some(size) = name.strip_prefix("__writefs").or(name.strip_prefix("__writegs")) {
            let t = C::Int(size_word(size)?, false);
            let at = self.value(&args[0])?.int() as u64;
            let v = self.value(&args[1])?;
            self.write(&Lv::Mem(segment(name), at, t), v)?;
            return Ok(num(INT, 0));
        }
        if name.contains("_loadu_") || name.contains("_storeu_") {
            return self.masked(name, args);
        }
        let mut list = vec![];
        let mut order = vec![];
        for a in args {
            if let Ex::List(l) = a {
                for e in l {
                    order.push(self.value(e)?.int())
                }
            } else {
                list.push(self.value(a)?)
            }
        }
        if matches!(name, "min" | "max") {
            let t = common(&list[0].t, &list[1].t);
            let (a, b) = (turned(&list[0], &t), turned(&list[1], &t));
            if let C::Real(ty) = t {
                let o = if name == "min" { Float::Min } else { Float::Max };
                return Ok(V { t, w: float(o, ty, &[a.w, b.w], self.out.control()) });
            }
            let less = if let C::Int(_, true) = t { a.int() < b.int() } else { a.raw() < b.raw() };
            return Ok(if less == (name == "min") { a } else { b });
        }
        intrinsic(name, &list, &order, self.out.control())
    }

    fn first(&self, ty: Option<Ty>) -> V {
        match ty {
            Some(t) => V { t: plain(t), w: self.last[0] },
            None => V { t: C::Void, w: [0; 8] },
        }
    }

    /// Lanes that are read or written if their bit in a mask is set.
    fn masked(&mut self, name: &str, args: &[Ex]) -> Res<V> {
        let (bits, op, lane) = lanes::split(name).ok_or("an unknown name")?;
        let l = lanes::lane(lane).ok_or("an unknown lane")?;
        let mut all = vec![];
        for a in args {
            let v = self.value(a)?;
            all.push(if let C::Int(1..=64, _) = v.t { turned(&v, &C::Int(64, false)) } else { v })
        }
        let (rest, mask, p) = match op {
            "mask_loadu" => (all[0].w, all[1].w[0], all[2].w[0]),
            "maskz_loadu" => ([0; 8], all[0].w[0], all[1].w[0]),
            "mask_storeu" => (all[2].w, all[1].w[0], all[0].w[0]),
            _ => return Err(format!("{name} is unknown")),
        };
        let (n, mut b) = (l.bytes() as usize, bytes(&rest));
        for i in (0..(bits / l.bits()) as usize).filter(|i| mask >> i & 1 != 0) {
            let at = self.word(p.wrapping_add((i * n) as u64));
            if op == "mask_storeu" {
                self.out.store(Mem::FLAT, at, &b[i * n..(i + 1) * n])?
            } else {
                self.out.load(Mem::FLAT, at, &mut b[i * n..(i + 1) * n])?
            }
        }
        Ok(V { t: C::Vec(bits), w: from_bytes(&b[..bits as usize / 8]) })
    }
}

fn size_word(s: &str) -> Res<u32> {
    let n = ["byte", "word", "dword", "qword"].iter().position(|n| *n == s).ok_or("an unknown size")?;
    Ok(8 << n)
}

fn segment(name: &str) -> Mem {
    Mem { space: if name.contains("fs") { Space::Fs } else { Space::Gs }, hard: false }
}

/// The test gives every instruction another displacement.
fn native_number(args: &[Ex]) -> Res<usize> {
    match args.first() {
        Some(Ex::Named(n, _)) => {
            let n = n.split("+0x").nth(1).ok_or("another instruction")?.trim_end_matches([']', '"']);
            Ok(u64::from_str_radix(n, 16).map_err(|e| e.to_string())? as usize - 0x1000)
        }
        _ => Err("an instruction without a text".into()),
    }
}

/// The type of a value of the function.
pub fn plain(ty: Ty) -> C {
    match ty {
        Ty::I1 => C::Bool,
        t if t.is_int() => C::Int(t.bits(), false),
        t if t.is_vector() => C::Vec(t.bits()),
        t => C::Real(t),
    }
}

/// Calls and instructions with a name of their own, so that the text tells which one it is.
pub fn told_apart(f: &Func) -> Func {
    let mut f = f.clone();
    let word = f.word().mask();
    for (i, c) in f.calls.iter_mut().enumerate() {
        c.to = To::Code((0x1_4000_2000 & word) + 16 * i as u64)
    }
    for (i, n) in f.natives.iter_mut().enumerate() {
        n.code = [vec![0x0f, 0x1f, 0x80], (0x1000 + i as u32).to_le_bytes().to_vec()].concat()
    }
    f
}

/// Everything that a function does to its surroundings, in order.
pub struct Recorded<O> {
    pub inner: O,
    pub stores: Vec<(Mem, u64, Vec<u8>)>,
    /// Address and size of new stack memory.
    pub areas: Vec<(u64, u64)>,
}

impl<O> Recorded<O> {
    pub fn new(inner: O) -> Recorded<O> {
        Recorded { inner, stores: vec![], areas: vec![] }
    }
}

impl<O: Outside> Outside for Recorded<O> {
    fn stack(&self) -> u64 {
        self.inner.stack()
    }

    fn load(&mut self, m: Mem, at: u64, to: &mut [u8]) -> Res<()> {
        self.inner.load(m, at, to)
    }

    fn store(&mut self, m: Mem, at: u64, from: &[u8]) -> Res<()> {
        self.stores.push((m, at, from.to_vec()));
        self.inner.store(m, at, from)
    }

    fn fresh(&mut self, at: u64, size: u64) -> Res<()> {
        self.areas.push((at, size));
        self.inner.fresh(at, size)
    }

    fn call(&mut self, f: &Func, c: &pretend_ssa::Call, args: &[W]) -> Res<Vec<W>> {
        self.stores.push((Mem::FLAT, 0, vec![1]));
        self.inner.call(f, c, args)
    }

    fn native(&mut self, f: &Func, n: &pretend_ssa::Native, args: &[W]) -> Res<Vec<W>> {
        if n.effects.state || n.effects.writes {
            self.stores.push((Mem::FLAT, 0, vec![2]))
        }
        self.inner.native(f, n, args)
    }
}

pub type Known = HashMap<String, usize>;
