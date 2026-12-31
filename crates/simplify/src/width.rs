//! Bits that are never read. Merges of a small register into a large one vanish when only one part is
//! used, and wide operations and variables become as narrow as their use.

use crate::edit::{edge, edge_mut, into, is, rewrite, Edit, To};
use crate::{parts, Settings};
use pretend_ssa::fold::{bits, signed};
use pretend_ssa::shape::Shape;
use pretend_ssa::{Bb, End, Func, Inst, Op, Ty, Val, ENTRY};

pub fn run(f: &mut Func, _: &Settings) -> usize {
    let need = needs(f);
    let n = rewrite(f, |e, v| rule(e, v, need.get(v.0 as usize).copied()?));
    let need = needs(f);
    n + variables(f, &need) + parts::variables(f, &need)
}

struct Needs<'a> {
    f: &'a Func,
    need: Vec<u64>,
    waits: Vec<bool>,
    work: Vec<Val>,
}

/// All bits up to the highest one, because carries only go up.
fn up(need: u64) -> u64 {
    if need == 0 {
        0
    } else {
        u64::MAX >> need.leading_zeros()
    }
}

fn mask(ty: Ty) -> u64 {
    if ty.is_int() {
        ty.mask()
    } else if ty.is_vector() {
        parts::every(ty)
    } else {
        u64::MAX
    }
}

impl Needs<'_> {
    fn ask(&mut self, v: Val, bits: u64) {
        let i = v.0 as usize;
        let new = self.need[i] | bits & mask(self.f.ty(v));
        if new != self.need[i] {
            self.need[i] = new;
            if !std::mem::replace(&mut self.waits[i], true) {
                self.work.push(v)
            }
        }
    }

    /// The bits of the arguments that a result with these bits needs.
    fn pass(&mut self, v: Val, d: u64) {
        let f = self.f;
        if parts::pass(f, v, d, |v, d| self.ask(v, d)) {
            return;
        }
        let i = *self.f.inst(v);
        let ([a, b, c], m) = (i.a, mask(i.ty));
        let k = if i.op.count() == 2 { self.f.con(b) } else { None };
        let w = i.ty.bits() as u64;
        match (i.op, k) {
            (Op::Add | Op::Sub | Op::Mul, _) => {
                self.ask(a, up(d));
                self.ask(b, up(d))
            }
            (Op::Neg, _) => self.ask(a, up(d)),
            (Op::And, Some(k)) => {
                self.ask(a, d & k);
                self.ask(b, d)
            }
            (Op::Or, Some(k)) => {
                self.ask(a, d & !k);
                self.ask(b, d)
            }
            (Op::And | Op::Or, _) => {
                // where one side decides, the other one is not read; only one of them may rely on that
                let open = |v: Val| {
                    let b = bits(f, v);
                    if i.op == Op::And {
                        b.may()
                    } else {
                        !b.one
                    }
                };
                let (p, q) = (open(a) & m, open(b) & m);
                let (x, y, p) = if q.count_ones() < p.count_ones() { (b, a, q) } else { (a, b, p) };
                self.ask(x, d);
                self.ask(y, d & p)
            }
            (Op::Xor, _) => {
                self.ask(a, d);
                self.ask(b, d)
            }
            (Op::Not, _) => self.ask(a, d),
            (Op::Shl, Some(k)) if k < w => {
                self.ask(a, d >> k);
                self.ask(b, m)
            }
            (Op::Shr, Some(k)) if k < w => {
                self.ask(a, d << k);
                self.ask(b, m)
            }
            (Op::Sar, Some(k)) if k < w => {
                let top = if d & !(m >> k) != 0 { 1 << (w - 1) } else { 0 };
                self.ask(a, d << k | top);
                self.ask(b, m)
            }
            (Op::Shl, _) => {
                self.ask(a, up(d));
                self.ask(b, m)
            }
            (Op::Rol | Op::Ror, Some(k)) => {
                let k = if i.op == Op::Rol { k % w } else { (w - k % w) % w };
                self.ask(a, if k == 0 { d } else { d >> k | d << (w - k) });
                self.ask(b, m)
            }
            (Op::Bswap, _) => self.ask(a, d.swap_bytes() >> (64 - w)),
            (Op::Select, _) => {
                self.ask(a, 1);
                self.ask(b, d);
                self.ask(c, d)
            }
            (Op::Zext | Op::Trunc, _) => self.ask(a, d),
            (Op::Sext, _) => {
                let from = mask(self.f.ty(a));
                self.ask(a, d & from | if d & !from != 0 { from ^ from >> 1 } else { 0 })
            }
            _ => self.all(v),
        }
    }

    fn all(&mut self, v: Val) {
        let f = self.f;
        f.args(v).iter().for_each(|a| self.ask(*a, u64::MAX))
    }
}

fn needs(f: &Func) -> Vec<u64> {
    let s = Shape::of(f);
    let n = f.insts.len();
    let into = into(f, &s);
    let mut place = vec![(u32::MAX, 0u32); n];
    let mut l = Needs { f, need: vec![0; n], waits: vec![false; n], work: vec![] };
    for b in &s.order {
        let x = f.block(*b);
        x.params.iter().enumerate().for_each(|(i, p)| place[p.0 as usize] = (b.0, i as u32));
        x.insts.iter().filter(|v| !f.op(**v).is_pure()).for_each(|v| l.all(*v));
        match &x.end {
            End::If(c, ..) | End::Switch(c, ..) => l.ask(*c, u64::MAX),
            End::Tail(c) => f.calls[*c as usize].args.iter().for_each(|a| l.ask(*a, u64::MAX)),
            End::Jump(_) => {}
            end => end.each(|v| l.ask(v, u64::MAX)),
        }
    }
    while let Some(v) = l.work.pop() {
        l.waits[v.0 as usize] = false;
        let (d, (b, i)) = (l.need[v.0 as usize], place[v.0 as usize]);
        if b == u32::MAX {
            if f.op(v).is_pure() {
                l.pass(v, d)
            }
            continue;
        }
        into[b as usize].iter().for_each(|e| l.ask(e.2[i as usize], d))
    }
    l.need
}

fn rule(e: &mut Edit, v: Val, d: u64) -> Option<To> {
    let i = *e.f.inst(v);
    let (ty, [a, b, _]) = (i.ty, i.a);
    if ty.is_vector() {
        return parts::rule(e, v, d);
    }
    if !ty.is_int() || !i.op.is_pure() || i.op.count() == 0 || d == ty.mask() {
        return None;
    }
    if d == 0 {
        return e.is_con(0);
    }
    let nothing = |e: &Edit, v: Val, d: u64| bits(e.f, v).may() & d == 0;
    match i.op {
        Op::And => {
            for (x, y) in [(a, b), (b, a)] {
                if d & !bits(e.f, y).one & bits(e.f, x).may() == 0 {
                    return Some(To::Same(x));
                }
            }
            if bits(e.f, a).may() & bits(e.f, b).may() & d == 0 {
                return e.is_con(0);
            }
        }
        Op::Or | Op::Xor | Op::Add => {
            let d = if i.op == Op::Add { up(d) } else { d };
            for (x, y) in [(a, b), (b, a)] {
                if nothing(e, y, d) {
                    return Some(To::Same(x));
                }
            }
        }
        Op::Sub if nothing(e, b, up(d)) => return Some(To::Same(a)),
        Op::Sext if d & !e.ty(a).mask() == 0 => return is(Op::Zext, &[a]),
        Op::Sar => {
            let k = e.con(b).filter(|k| *k < ty.bits() as u64)?;
            if d & !(ty.mask() >> k) == 0 {
                return is(Op::Shr, &[a, b]);
            }
        }
        Op::Zext => {
            let x = e.one(a, Op::Trunc).filter(|x| e.ty(*x) == ty)?;
            return (d & !e.ty(a).mask() == 0).then_some(To::Same(x));
        }
        _ => {}
    }
    let free = |e: &Edit, v: Val| matches!(e.op(v), Op::Con(_) | Op::Zext | Op::Sext | Op::Trunc);
    let list = &i.a[(i.op == Op::Select) as usize..i.op.count()];
    let fits = match i.op {
        Op::Add | Op::Sub | Op::Mul | Op::Or | Op::Xor | Op::Not | Op::Neg => true,
        // a mask on a wide value is the simpler form
        Op::And => e.con(b).is_none() || free(e, a),
        Op::Shl => e.con(b).is_some_and(|k| k < 32),
        // conversions move into a choice between constants, so that one stays as it is
        Op::Select => list.iter().all(|x| free(e, *x)) && list.iter().any(|x| e.con(*x).is_none()),
        _ => false,
    };
    if !fits {
        return None;
    }
    let need = up(d);
    let t = match need {
        _ if list.iter().any(|x| !free(e, *x)) => Ty::I32,
        0..=0xff => Ty::I8,
        0..=0xffff => Ty::I16,
        _ => Ty::I32,
    };
    if need & !t.mask() != 0 || t.bits() >= ty.bits() || i.op == Op::Shl && e.con(b)? >= t.bits() as u64 {
        return None;
    }
    let mut a = i.a;
    for x in &mut a[(i.op == Op::Select) as usize..i.op.count()] {
        *x = e.make(Op::Trunc, t, &[*x])
    }
    let r = e.make(i.op, t, &a[..i.op.count()]);
    is(Op::Zext, &[r])
}

const TYPES: [Ty; 5] = [Ty::I1, Ty::I8, Ty::I16, Ty::I32, Ty::I64];

/// The narrowest type whose extension gives the value.
fn least(f: &Func, v: Val, ext: Op) -> Ty {
    let i = f.inst(v);
    if i.op == ext {
        return f.ty(i.a[0]);
    }
    let fits = |t: &Ty| match (ext, i.op) {
        (Op::Zext, _) => bits(f, v).may() & !t.mask() == 0,
        (_, Op::Con(k)) => signed(k & t.mask(), *t) as u64 & i.ty.mask() == k,
        _ => *t == i.ty,
    };
    TYPES.into_iter().find(fits).unwrap_or(i.ty).min(i.ty)
}

/// Block parameters that hold a narrow value become narrow, and the extension moves behind them.
fn variables(f: &mut Func, need: &[u64]) -> usize {
    let s = Shape::of(f);
    let mut n = 0;
    for ext in [Op::Zext, Op::Sext] {
        n += extended(f, &s, need, ext)
    }
    n
}

fn extended(f: &mut Func, s: &Shape, need: &[u64], ext: Op) -> usize {
    let all: Vec<(Bb, usize, Val)> = s
        .order
        .iter()
        .filter(|b| **b != ENTRY)
        .flat_map(|b| f.block(*b).params.iter().enumerate().map(|(i, p)| (*b, i, *p)))
        .filter(|p| f.ty(p.2).is_int() && f.ty(p.2) != Ty::I1)
        .collect();
    let into = into(f, s);
    // starts with the narrowest type and widens until every way in fits
    let mut width: Vec<Option<Ty>> = vec![None; f.insts.len()];
    all.iter().for_each(|p| width[p.2 .0 as usize] = Some(Ty::I1));
    loop {
        let mut changed = false;
        for (b, i, p) in &all {
            let ty = f.ty(*p);
            let mut t = Ty::I1;
            for e in &into[b.0 as usize] {
                let a = e.2[*i];
                t = t.max(*width[a.0 as usize].get_or_insert_with(|| least(f, a, ext)))
            }
            if ext == Op::Zext {
                let read = need.get(p.0 as usize).copied().unwrap_or(u64::MAX);
                let used = TYPES[1..].iter().find(|t| read & !t.mask() == 0).copied().unwrap_or(ty);
                t = t.min(used)
            }
            changed |= width[p.0 as usize].replace(t) != Some(t)
        }
        if !changed {
            break;
        }
    }
    let mut n = 0;
    let into: Vec<Vec<(Bb, u32)>> = into.into_iter().map(|l| l.into_iter().map(|e| (e.0, e.1)).collect()).collect();
    for (b, i, p) in all {
        let (ty, t) = (f.ty(p), width[p.0 as usize].unwrap_or(Ty::I64));
        if t >= ty {
            continue;
        }
        let given = |e: &(Bb, u32)| edge(&f.block(e.0).end, e.1 as usize).map(|x| (e.0, e.1 as usize, x.args[i]));
        let ways: Vec<(Bb, usize, Val)> = into[b.0 as usize].iter().filter_map(given).collect();
        // a choice of plain numbers says nothing about the type
        let narrow = |v: Val| matches!(f.op(v), Op::Zext | Op::Sext | Op::Trunc) && f.ty(f.inst(v).a[0]) <= t;
        if !ways.iter().any(|w| narrow(w.2)) {
            continue;
        }
        let from = f.block(b).from;
        let v = f.new_inst(Op::Param, t, &[], from);
        f.insts[p.0 as usize] = Inst { op: ext, ty, a: [v, Val::NONE, Val::NONE], from };
        if let Some(name) = f.names.remove(&p) {
            f.names.insert(v, name);
        }
        let x = f.block_mut(b);
        x.params[i] = v;
        x.insts.insert(0, p);
        for (q, e, a) in ways {
            let cut = f.new_inst(Op::Trunc, t, &[a], 0);
            let x = f.block_mut(q);
            x.insts.push(cut);
            if let Some(e) = edge_mut(&mut x.end, e) {
                e.args[i] = cut
            }
        }
        n += 1
    }
    n
}
