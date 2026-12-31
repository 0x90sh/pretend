//! Expressions, and ways to hide them.
#![allow(dead_code)]

use pretend_core::code::FxMap;
use pretend_ssa::abi::{Conv, Part, Spot};
use pretend_ssa::eval::{run, word, Left, Outside, W};
use pretend_ssa::{shape, Bb, Build, Call, End, Func, Mem, Native, Op, Ty, Val, ENTRY};
use std::collections::HashMap;
use std::rc::Rc;

pub const VARS: usize = 6;

pub struct Dice(pub u64);

impl Dice {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut x = self.0;
        x = (x ^ x >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ x >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ x >> 31
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next() >> 16) as usize % n
    }

    pub fn of<T: Copy>(&mut self, all: &[T]) -> T {
        all[self.below(all.len())]
    }

    /// A number, more often than not one from the edges.
    pub fn word(&mut self, ty: Ty) -> u64 {
        let v = match self.below(6) {
            0 => [0, 1, u64::MAX, 1 << (ty.bits() - 1), ty.mask() >> 1, 2][self.below(6)],
            1 => self.next() & 0xff,
            _ => self.next(),
        };
        v & ty.mask()
    }

    pub fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            v.swap(i, self.below(i + 1))
        }
    }
}

#[derive(Clone, Debug)]
pub enum X {
    Var(usize),
    Con(u64),
    Un(Op, E),
    Bin(Op, E, E),
}
pub type E = Rc<X>;

pub fn var(i: usize) -> E {
    Rc::new(X::Var(i))
}
pub fn con(n: u64) -> E {
    Rc::new(X::Con(n))
}
pub fn un(op: Op, a: &E) -> E {
    Rc::new(X::Un(op, a.clone()))
}
pub fn bin(op: Op, a: &E, b: &E) -> E {
    Rc::new(X::Bin(op, a.clone(), b.clone()))
}

pub fn lower(b: &mut Build, e: &E, ty: Ty, vars: &[Val], had: &mut HashMap<*const X, Val>) -> Val {
    if let Some(v) = had.get(&Rc::as_ptr(e)) {
        return *v;
    }
    let v = match &**e {
        X::Var(i) => vars[*i],
        X::Con(n) => b.con(ty, *n),
        X::Un(op, x) => {
            let x = lower(b, x, ty, vars, had);
            b.un(*op, x)
        }
        X::Bin(op, x, y) => {
            let (x, y) = (lower(b, x, ty, vars, had), lower(b, y, ty, vars, had));
            if op.is_compare() {
                let c = b.bin(*op, x, y);
                b.zext(c, ty)
            } else {
                b.bin(*op, x, y)
            }
        }
    };
    had.insert(Rc::as_ptr(e), v);
    v
}

/// A function with this expression as its result.
pub fn function(ty: Ty, e: &E) -> Func {
    let mut f = Func::new(0x1000, 64);
    f.abi = Conv::Win64.abi(&[ty; VARS], Some(ty));
    f.abi.rets = vec![Part { at: Spot::Reg(0), ty }];
    let vars: Vec<Val> = (0..VARS).map(|_| f.new_param(ENTRY, ty)).collect();
    let mut b = Build::new(&mut f, ENTRY);
    let v = lower(&mut b, e, ty, &vars, &mut HashMap::new());
    f.block_mut(ENTRY).end = End::Ret(vec![v]);
    f
}

/// Replaces some operations of a function by hidden forms of them.
pub fn hidden(f: &Func, seed: u64) -> Func {
    let (mut f, mut d) = (f.clone(), Dice(seed));
    let mut new = FxMap::default();
    for b in 0..f.blocks.len() as u32 {
        let list = std::mem::take(&mut f.block_mut(Bb(b)).insts);
        let mut near: Vec<Val> = f.block(Bb(b)).params.clone();
        for v in list {
            let (i, ty) = (*f.inst(v), f.ty(v));
            f.block_mut(Bb(b)).insts.push(v);
            near.push(v);
            if !matches!(i.op, Op::Add | Op::Sub | Op::And | Op::Or | Op::Xor | Op::Mul) || !ty.is_int() {
                continue;
            }
            if ty == Ty::I1 || d.below(4) > 0 {
                continue;
            }
            f.block_mut(Bb(b)).insts.pop();
            near.pop();
            let mut vars = vec![i.a[0], i.a[1]];
            vars.extend(near.iter().rev().copied().filter(|v| f.ty(*v) == ty && f.op(*v).has_result()).take(VARS - 2));
            while vars.len() < VARS {
                vars.push(vars[vars.len() - 2])
            }
            let e = bin(i.op, &var(0), &var(1));
            let e = match d.below(7) {
                0 | 1 => linear(&mut d, &e, ty, 2, 1),
                2 => linear(&mut d, &e, ty, 4, 1),
                3 => products(&mut d, &e, ty),
                4 => gates(&mut d, &e, ty),
                5 => parts(&mut d, &e, ty),
                _ => polynomials(&mut d, &e, ty, 1),
            };
            let r = lower(&mut Build::new(&mut f, Bb(b)), &e, ty, &vars, &mut HashMap::new());
            new.insert(v, r);
            near.push(r)
        }
    }
    shape::replace(&mut f, &new);
    f
}

pub struct Nothing;
impl Outside for Nothing {
    fn stack(&self) -> u64 {
        0x7fff_0008
    }
    fn load(&mut self, _: Mem, _: u64, _: &mut [u8]) -> Result<(), String> {
        Err("no memory".into())
    }
    fn store(&mut self, _: Mem, _: u64, _: &[u8]) -> Result<(), String> {
        Err("no memory".into())
    }
    fn call(&mut self, _: &Func, _: &Call, _: &[W]) -> Result<Vec<W>, String> {
        Err("no calls".into())
    }
    fn native(&mut self, _: &Func, _: &Native, _: &[W]) -> Result<Vec<W>, String> {
        Err("no native code".into())
    }
}

/// The result for these arguments. Parameters are found by their place, because unused ones go away.
pub fn value(f: &Func, v: &[u64]) -> u64 {
    let all = Conv::Win64.abi(&vec![Ty::I64; v.len()], None).params;
    let number = |p: &Part| v[all.iter().position(|a| a.at == p.at).unwrap()];
    let args: Vec<W> = f.abi.params.iter().map(|p| word(number(p) & p.ty.mask())).collect();
    match run(f, &args, &mut Nothing, 1 << 20) {
        Ok(Left::Ret(r)) => r[0][0],
        x => panic!("{x:?}"),
    }
}

pub fn cost(f: &Func) -> f64 {
    match &f.block(ENTRY).end {
        End::Ret(v) => pretend_simplify::trees::price(f, v[0]),
        _ => 0.0,
    }
}

const PLAIN: [Op; 6] = [Op::Add, Op::Sub, Op::Xor, Op::And, Op::Or, Op::Mul];

/// What a programmer would write: one or two operations on up to three names and a number.
pub fn simple(d: &mut Dice, ty: Ty) -> E {
    let (x, y, z) = (var(0), var(1), var(2));
    let k = con([d.below(100) as u64 + 1, d.next()][d.below(2)] & ty.mask());
    let first = d.of(&PLAIN);
    let one = bin(first, &x, &y);
    match d.below(8) {
        0..=2 => one,
        3 => bin(d.of(&[Op::Add, Op::Xor, Op::And]), &x, &k),
        4 => bin(d.of(&PLAIN[..5]), &one, &k),
        5 | 6 => bin(d.of(&PLAIN), &one, &z),
        _ => bin(d.of(&PLAIN), &z, &one),
    }
}

/// A random formula of bitwise operations over the given parts.
fn bitwise(d: &mut Dice, parts: &[E], deep: usize) -> E {
    if deep == 0 || d.below(5) == 0 {
        let x = parts[d.below(parts.len())].clone();
        return if d.below(3) == 0 { un(Op::Not, &x) } else { x };
    }
    let op = d.of(&[Op::And, Op::Or, Op::Xor]);
    let e = bin(op, &bitwise(d, parts, deep - 1), &bitwise(d, parts, deep - 1));
    if d.below(5) == 0 {
        un(Op::Not, &e)
    } else {
        e
    }
}

/// Which rows of the truth table over the parts are on.
fn table(e: &E, parts: &[E]) -> u64 {
    let rows = 1u64 << parts.len();
    if let Some(i) = parts.iter().position(|p| Rc::ptr_eq(p, e)) {
        return (0..rows).filter(|r| r >> i & 1 == 1).fold(0, |t, r| t | 1 << r);
    }
    let all = if rows == 64 { u64::MAX } else { (1 << rows) - 1 };
    match &**e {
        X::Un(_, a) => !table(a, parts) & all,
        X::Bin(Op::And, a, b) => table(a, parts) & table(b, parts),
        X::Bin(Op::Or, a, b) => table(a, parts) | table(b, parts),
        X::Bin(Op::Xor, a, b) => table(a, parts) ^ table(b, parts),
        _ => unreachable!(),
    }
}

/// The sum of bitwise formulas with factors that has these values on the rows of the truth table.
fn sum_of(d: &mut Dice, parts: &[E], want: &[u64], ty: Ty) -> E {
    let rows = want.len();
    let mut rest = want.to_vec();
    let mut terms: Vec<(u64, E)> = vec![];
    for _ in 0..2 + d.below(4) {
        let e = bitwise(d, parts, 2);
        let c = if d.below(2) == 0 { d.below(12) as u64 + 1 } else { d.next() } & ty.mask();
        let c = if d.below(2) == 0 { c } else { c.wrapping_neg() };
        let t = table(&e, parts);
        (0..rows).filter(|r| t >> r & 1 == 1).for_each(|r| rest[r] = rest[r].wrapping_sub(c));
        terms.push((c, e))
    }
    let every = |set: usize, not: usize| {
        let mut r: Option<E> = None;
        for (i, p) in parts.iter().enumerate() {
            let p = match () {
                _ if set >> i & 1 == 1 => p.clone(),
                _ if not >> i & 1 == 1 => un(Op::Not, p),
                _ => continue,
            };
            r = Some(r.map_or(p.clone(), |r| bin(Op::And, &r, &p)))
        }
        r
    };
    if d.below(2) == 0 {
        // one term for each row
        for (r, c) in rest.iter().enumerate() {
            terms.push((*c, every(r, !r).unwrap()))
        }
    } else {
        for set in 0..rows {
            let c = rest[set];
            (0..rows).filter(|r| r & set == set).for_each(|r| rest[r] = rest[r].wrapping_sub(c));
            // all bits set are the number -1
            terms.push(every(set, 0).map_or((c.wrapping_neg(), con(1)), |e| (c, e)))
        }
    }
    terms.retain(|t| t.0 & ty.mask() != 0);
    d.shuffle(&mut terms);
    let mut r: Option<E> = None;
    for (c, e) in terms {
        let c = c & ty.mask();
        let less = d.below(2) == 0;
        let c = if less { c.wrapping_neg() & ty.mask() } else { c };
        let t = if c == 1 { e } else { bin(Op::Mul, &e, &con(c)) };
        r = Some(match r {
            Some(r) => bin(if less { Op::Sub } else { Op::Add }, &r, &t),
            None if less => un(Op::Neg, &t),
            None => t,
        })
    }
    r.unwrap_or(con(0))
}

/// Values of a linear operation on two parts, for the rows of the truth table.
fn rows_of(op: Op, a: usize, b: usize, vars: usize) -> Option<Vec<u64>> {
    let one = |r: usize| {
        let (x, y) = ((r >> a & 1) as u64, (r >> b & 1) as u64);
        Some(match op {
            Op::Add => x + y,
            Op::Sub => x.wrapping_sub(y),
            Op::Xor => x ^ y,
            Op::And => x & y,
            Op::Or => x | y,
            _ => return None,
        })
    };
    (0..1usize << vars).map(one).collect()
}

/// Replaces operations by sums of bitwise formulas over `vars` parts, of which some do not matter.
pub fn linear(d: &mut Dice, e: &E, ty: Ty, vars: usize, deep: usize) -> E {
    if deep == 0 {
        return e.clone();
    }
    let X::Bin(op, a, b) = &**e else { return e.clone() };
    let (a, b) = (linear(d, a, ty, vars, 1), linear(d, b, ty, vars, 1));
    let mut parts = vec![a.clone(), b.clone()];
    while parts.len() < vars.max(2) {
        parts.push(var(VARS + 1 - parts.len()))
    }
    if parts[..2].iter().any(|p| matches!(**p, X::Con(_))) || Rc::ptr_eq(&a, &b) {
        return bin(*op, &a, &b);
    }
    match rows_of(*op, 0, 1, parts.len()) {
        Some(want) => {
            let r = sum_of(d, &parts, &want, ty);
            if deep > 1 {
                again(d, &r, ty, vars, deep - 1, 3)
            } else {
                r
            }
        }
        None => bin(*op, &a, &b),
    }
}

/// Hides some operations of a result once more.
fn again(d: &mut Dice, e: &E, ty: Ty, vars: usize, deep: usize, most: usize) -> E {
    let X::Bin(op, a, b) = &**e else { return e.clone() };
    if most == 0 {
        return e.clone();
    }
    let (a, b) = (again(d, a, ty, vars, deep, most - 1), again(d, b, ty, vars, deep, most - 1));
    if d.below(2) == 0 || matches!(*b, X::Con(_)) || matches!(*a, X::Con(_)) {
        return bin(*op, &a, &b);
    }
    let parts = [a.clone(), b.clone()];
    let Some(want) = rows_of(*op, 0, 1, 2) else { return bin(*op, &a, &b) };
    let r = sum_of(d, &parts, &want, ty);
    if deep > 1 {
        again(d, &r, ty, vars, deep - 1, most.min(2))
    } else {
        r
    }
}

/// Multiplications by parts, and squares that cancel each other.
pub fn products(d: &mut Dice, e: &E, ty: Ty) -> E {
    let X::Bin(op, a, b) = &**e else { return e.clone() };
    let (a, b) = (products(d, a, ty), products(d, b, ty));
    let (na, nb) = (un(Op::Not, &a), un(Op::Not, &b));
    let (and, or) = (bin(Op::And, &a, &b), bin(Op::Or, &a, &b));
    let (l, r) = (bin(Op::And, &a, &nb), bin(Op::And, &na, &b));
    match op {
        Op::Mul => bin(Op::Add, &bin(Op::Mul, &and, &or), &bin(Op::Mul, &l, &r)),
        Op::Add if d.below(2) == 0 => {
            // (a & b) * (a | b) + (a & ~b) * (~a & b) - a * b is 0
            let zero = bin(Op::Add, &bin(Op::Mul, &and, &or), &bin(Op::Mul, &l, &r));
            let zero = bin(Op::Sub, &zero, &bin(Op::Mul, &a, &b));
            let k = con(d.next() & ty.mask());
            let zero = bin(Op::Mul, &zero, &k);
            bin(Op::Add, &bin(Op::Add, &or, &zero), &and)
        }
        Op::Xor => {
            // (a + b) * (a + b) - (a - b) * (a - b) is 4 * a * b
            let (s, t) = (bin(Op::Add, &a, &b), bin(Op::Sub, &a, &b));
            let zero = bin(Op::Sub, &bin(Op::Mul, &s, &s), &bin(Op::Mul, &t, &t));
            let zero = bin(Op::Sub, &zero, &bin(Op::Mul, &bin(Op::Mul, &a, &b), &con(4)));
            bin(Op::Add, &bin(Op::Sub, &or, &and), &zero)
        }
        op => bin(*op, &a, &b),
    }
}

fn inverse(a: u64) -> u64 {
    (0..6).fold(a, |i, _| i.wrapping_mul(2u64.wrapping_sub(a.wrapping_mul(i))))
}

/// The value goes through an invertible polynomial and back.
fn there_and_back(d: &mut Dice, e: &E, ty: Ty) -> E {
    let half = 1u64 << (ty.bits() / 2);
    let square = d.below(2) == 0;
    let (a, c) = (d.next() | 1, d.next());
    let b = if square { (d.next() | 1).wrapping_mul(half) } else { 0 };
    let poly = |x: &E, a: u64, b: u64, c: u64| {
        let k = |v: u64| con(v & ty.mask());
        let l = bin(Op::Mul, x, &k(a));
        let l = if b & ty.mask() == 0 { l } else { bin(Op::Add, &l, &bin(Op::Mul, &bin(Op::Mul, x, x), &k(b))) };
        bin(Op::Add, &l, &k(c))
    };
    // with b * b == 0 the inverse of a * x + b * x * x is x / a - b * x * x / (a * a * a)
    let i = inverse(a);
    let there = poly(e, a, b, c);
    let there = bin(Op::Sub, &there, &con(c & ty.mask()));
    poly(&there, i, i.wrapping_mul(i).wrapping_mul(i).wrapping_mul(b).wrapping_neg(), 0)
}

pub fn polynomials(d: &mut Dice, e: &E, ty: Ty, deep: usize) -> E {
    if deep == 0 {
        return e.clone();
    }
    let e = there_and_back(d, e, ty);
    if deep > 1 {
        let e = linear(d, &bin(Op::Xor, &e, &var(3)), ty, 2, 1);
        there_and_back(d, &bin(Op::Xor, &e, &var(3)), ty)
    } else {
        e
    }
}

/// Everything from additions and one gate, as in interpreters with a stack.
pub fn gates(d: &mut Dice, e: &E, ty: Ty) -> E {
    let nor = d.below(2) == 0;
    let gate = |a: &E, b: &E| {
        let op = if nor { Op::And } else { Op::Or };
        bin(op, &un(Op::Not, a), &un(Op::Not, b))
    };
    let not = |a: &E| gate(a, a);
    match &**e {
        X::Bin(op, a, b) => {
            let (a, b) = (gates(d, a, ty), gates(d, b, ty));
            let (na, nb) = (not(&a), not(&b));
            let (and, or) =
                if nor { (gate(&na, &nb), not(&gate(&a, &b))) } else { (not(&gate(&a, &b)), gate(&na, &nb)) };
            match op {
                Op::And => and,
                Op::Or => or,
                Op::Xor if nor => gate(&gate(&a, &b), &and),
                Op::Xor => {
                    let n = gate(&a, &b);
                    gate(&gate(&a, &n), &gate(&b, &n))
                }
                Op::Sub => not(&bin(Op::Add, &na, &b)),
                op => bin(*op, &a, &b),
            }
        }
        _ => e.clone(),
    }
}

/// Bitwise operations on halves or bytes, and additions with the carry by hand.
pub fn parts(d: &mut Dice, e: &E, ty: Ty) -> E {
    let X::Bin(op, a, b) = &**e else { return e.clone() };
    let (a, b) = (parts(d, a, ty), parts(d, b, ty));
    let w = ty.bits();
    let size = if d.below(2) == 0 { w / 2 } else { 8.min(w / 2) };
    let k = |v: u64| con(v & ty.mask());
    let low = (1u64 << size) - 1;
    let cut = |x: &E, i: u32| bin(Op::And, &bin(Op::Shr, x, &k((i * size) as u64)), &k(low));
    let join = d.of(&[Op::Or, Op::Add, Op::Xor]);
    match op {
        Op::And | Op::Or | Op::Xor => {
            let mut r: Option<E> = None;
            for i in 0..w / size {
                let p = bin(*op, &cut(&a, i), &cut(&b, i));
                let p = bin(Op::Shl, &p, &k((i * size) as u64));
                r = Some(r.map_or(p.clone(), |r| bin(join, &r, &p)))
            }
            r.unwrap()
        }
        Op::Add => {
            // the sum of the lower halves and what is above them
            let (la, lb) = (bin(Op::And, &a, &k(low)), bin(Op::And, &b, &k(low)));
            let (ha, hb) = (bin(Op::And, &a, &k(!low)), bin(Op::And, &b, &k(!low)));
            bin(Op::Add, &bin(Op::Add, &la, &hb), &bin(Op::Add, &ha, &lb))
        }
        op => bin(*op, &a, &b),
    }
}

/// Numbers from expressions that are always the same, and operations with a key that goes again.
pub fn numbers(d: &mut Dice, e: &E, ty: Ty) -> E {
    match &**e {
        X::Con(n) => {
            let (x, y) = (var(d.below(3)), var(3 + d.below(3)));
            let (and, or, xor) = (bin(Op::And, &x, &y), bin(Op::Or, &x, &y), bin(Op::Xor, &x, &y));
            // x + y - 2 * (x & y) - (x ^ y) + n, and others
            let zero = match d.below(3) {
                0 => {
                    let s = bin(Op::Sub, &bin(Op::Add, &x, &y), &bin(Op::Mul, &and, &con(2)));
                    bin(Op::Sub, &s, &xor)
                }
                1 => bin(Op::Sub, &bin(Op::Sub, &or, &and), &xor),
                _ => bin(Op::And, &bin(Op::And, &x, &y), &un(Op::Not, &or)),
            };
            let there = d.next() | 1;
            let e = bin(Op::Add, &zero, &con(n.wrapping_mul(there) & ty.mask()));
            bin(Op::Mul, &e, &con(inverse(there) & ty.mask()))
        }
        X::Bin(op, a, b) => {
            let (a, b) = (numbers(d, a, ty), numbers(d, b, ty));
            let k = con(d.next() & ty.mask());
            match op {
                Op::Xor => bin(Op::Xor, &bin(Op::Xor, &a, &k), &bin(Op::Xor, &k, &b)),
                Op::Add => bin(Op::Sub, &bin(Op::Add, &bin(Op::Add, &a, &k), &b), &k),
                Op::And => {
                    let (l, r) = (bin(Op::And, &a, &k), bin(Op::And, &a, &un(Op::Not, &k)));
                    bin(Op::And, &bin(Op::Or, &l, &r), &b)
                }
                op => bin(*op, &a, &b),
            }
        }
        _ => e.clone(),
    }
}
