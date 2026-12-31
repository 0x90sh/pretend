//! Constants and known bits through branches and block parameters. Only ways that can be taken count,
//! so a condition that is always the same and the constants behind it are found together.

use crate::edit::New;
use crate::Settings;
use pretend_ssa::fold::{number, through, Bits};
use pretend_ssa::shape::{uses, Shape};
use pretend_ssa::{Bb, Edge, End, Func, Op, Val, ENTRY};

#[derive(Clone, Copy, PartialEq, Debug)]
enum Is {
    New,
    Bits(Bits),
    /// An address that moves with the stack or the program, or a constant that is not an integer.
    At(Op),
}

struct Look<'a> {
    f: &'a Func,
    is: Vec<Is>,
    lost: Vec<u8>,
    live: Vec<bool>,
}

pub fn run(f: &mut Func, _: &Settings) -> usize {
    let s = Shape::of(f);
    let (is, live, done) = {
        let mut l = Look {
            f,
            is: vec![Is::New; f.insts.len()],
            lost: vec![0; f.insts.len()],
            live: vec![false; f.blocks.len()],
        };
        l.live[0] = true;
        for v in &f.block(ENTRY).params {
            l.is[v.0 as usize] = l.open(*v)
        }
        let done = l.settle(&s);
        (l.is, l.live, done)
    };
    if !done {
        return 0;
    }
    change(f, &s, &is, &live)
}

/// The places of the blocks that use a value of another block.
fn users(f: &Func, s: &Shape) -> Vec<Vec<u32>> {
    let home = pretend_ssa::shape::homes(f);
    let mut users: Vec<Vec<u32>> = vec![vec![]; f.insts.len()];
    for (i, b) in s.order.iter().enumerate() {
        let mut see = |v: Val| {
            let list = &mut users[v.0 as usize];
            if home[v.0 as usize] != Some(*b) && list.last() != Some(&(i as u32)) {
                list.push(i as u32)
            }
        };
        let x = f.block(*b);
        x.insts.iter().flat_map(|v| f.args(*v)).for_each(|v| see(*v));
        x.end.each(see)
    }
    users
}

/// A count of parameters that change more often than this does not settle on a constant.
const PATIENCE: u8 = 3;

impl Look<'_> {
    fn open(&self, v: Val) -> Is {
        let ty = self.f.ty(v);
        Is::Bits(if ty.is_int() { Bits { zero: !ty.mask(), one: 0 } } else { Bits::default() })
    }

    fn bits(&self, v: Val) -> Bits {
        match self.is[v.0 as usize] {
            Is::Bits(b) => b,
            Is::At(_) | Is::New => Bits { zero: !self.f.ty(v).mask(), one: 0 },
        }
    }

    fn con(&self, v: Val) -> Option<u64> {
        constant(self.f, v, self.is[v.0 as usize])
    }

    /// Visits blocks until nothing changes, the first ones in the order first, so that a loop settles
    /// before what comes after it. False if that takes too long.
    fn settle(&mut self, s: &Shape) -> bool {
        let f = self.f;
        let users = users(f, s);
        let mut work = std::collections::BTreeSet::from([0u32]);
        let mut left = 1000 + 200 * s.order.len();
        while let Some(i) = work.pop_first() {
            let b = s.order[i as usize];
            if !self.live[b.0 as usize] {
                continue;
            }
            left -= 1;
            if left == 0 {
                return false;
            }
            for v in &f.block(b).insts {
                let new = self.value(*v);
                if std::mem::replace(&mut self.is[v.0 as usize], new) != new {
                    work.extend(&users[v.0 as usize])
                }
            }
            for e in taken(f, b, |v| self.con(v)) {
                let mut changed = !std::mem::replace(&mut self.live[e.to.0 as usize], true);
                for (p, a) in f.block(e.to).params.iter().zip(&e.args) {
                    if self.meet(*p, self.is[a.0 as usize]) {
                        changed = true;
                        work.extend(&users[p.0 as usize])
                    }
                }
                if changed {
                    work.insert(s.place[e.to.0 as usize]);
                }
            }
        }
        true
    }

    fn meet(&mut self, p: Val, a: Is) -> bool {
        let old = self.is[p.0 as usize];
        let mut new = match (old, a) {
            (x, Is::New) | (Is::New, x) => x,
            (x, y) if x == y => x,
            (Is::Bits(x), Is::Bits(y)) => Is::Bits(Bits { zero: x.zero & y.zero, one: x.one & y.one }),
            _ => self.open(p),
        };
        if new == old {
            return false;
        }
        if let (Is::Bits(x), Is::Bits(y)) = (old, new) {
            let lost = &mut self.lost[p.0 as usize];
            *lost = lost.saturating_add(1);
            if *lost > PATIENCE {
                // a counter would lose one bit after the other, so only the bits below the change stay
                let low = (1u64 << (x.zero ^ y.zero | x.one ^ y.one).trailing_zeros()) - 1;
                let high = !self.f.ty(p).mask();
                new = Is::Bits(Bits { zero: y.zero & low | high, one: y.one & low })
            }
        }
        self.is[p.0 as usize] = new;
        true
    }

    fn value(&self, v: Val) -> Is {
        let i = self.f.inst(v);
        let a = &i.a[..i.op.count()];
        match i.op {
            Op::Stack(_) | Op::Image(_) | Op::Real(_) | Op::Wide(_) => return Is::At(i.op),
            _ if !i.op.is_pure() || !i.ty.is_int() || i.op == Op::Undef => return self.open(v),
            _ => {}
        }
        if i.op == Op::Select {
            match self.con(a[0]) {
                Some(c) => return self.is[a[2 - (c & 1) as usize].0 as usize],
                None if self.is[a[1].0 as usize] == self.is[a[2].0 as usize] => return self.is[a[1].0 as usize],
                None => {}
            }
        }
        if a.iter().any(|a| self.is[a.0 as usize] == Is::New) {
            return Is::New;
        }
        let n = [0, 1, 2].map(|k| a.get(k).and_then(|a| self.con(*a)));
        if (0..a.len()).all(|k| n[k].is_some()) && !a.is_empty() {
            let r = number(i.op, i.ty, self.f.ty(a[0]), n[0].unwrap_or(0), n[1].unwrap_or(0), n[2].unwrap_or(0));
            return r.map_or(self.open(v), |r| Is::Bits(Bits::of(r)));
        }
        if a.len() == 2 {
            if let Some(r) = self.moved(i.op, a, n) {
                return r;
            }
            if i.op.is_compare() && self.f.ty(a[0]).is_int() {
                let (x, y, m) = (self.bits(a[0]), self.bits(a[1]), self.f.ty(a[0]).mask());
                let (less, more) = (x.may() & m, y.may() & m);
                let known = match i.op {
                    Op::Eq | Op::Ne if (x.one & y.zero | x.zero & y.one) & m != 0 => Some(i.op == Op::Ne),
                    Op::Ult if less < y.one => Some(true),
                    Op::Ult if x.one >= more => Some(false),
                    Op::Ule if less <= y.one => Some(true),
                    Op::Ule if x.one > more => Some(false),
                    _ => None,
                };
                return known.map_or(self.open(v), |k| Is::Bits(Bits::of(k as u64)));
            }
        }
        Is::Bits(through(self.f, v, &mut |a| self.bits(a)))
    }

    fn moved(&self, op: Op, a: &[Val], n: [Option<u64>; 3]) -> Option<Is> {
        let at = [0, 1].map(|k| match self.is[a[k].0 as usize] {
            Is::At(o) => Some(o),
            _ => None,
        });
        let ty = self.f.ty(a[0]);
        let shift = |o: Op, k: u64| {
            let k = pretend_ssa::fold::signed(k, ty);
            Is::At(match o {
                Op::Stack(p) => Op::Stack(pretend_ssa::fold::distance(p.wrapping_add(k), ty)),
                Op::Image(p) => Op::Image(p.wrapping_add(k as u64) & ty.mask()),
                o => o,
            })
        };
        match (op, at, n) {
            (Op::Add, [Some(o), _], [_, Some(k), _]) | (Op::Add, [_, Some(o)], [Some(k), ..]) => Some(shift(o, k)),
            (Op::Sub, [Some(o), _], [_, Some(k), _]) => Some(shift(o, k.wrapping_neg())),
            (_, [Some(x), Some(y)], _) => {
                let d = match (x, y) {
                    // larger distances are between parts of the stack that are not next to each other
                    (Op::Stack(p), Op::Stack(q)) if p.abs_diff(q) < 1 << 40 => p.wrapping_sub(q) as u64,
                    (Op::Image(p), Op::Image(q)) => p.wrapping_sub(q),
                    _ => return None,
                };
                let d = d & ty.mask();
                let r = match op {
                    Op::Sub => d,
                    Op::Eq => (d == 0) as u64,
                    Op::Ne => (d != 0) as u64,
                    _ => return None,
                };
                Some(Is::Bits(Bits::of(r)))
            }
            _ => None,
        }
    }
}

fn constant(f: &Func, v: Val, is: Is) -> Option<u64> {
    match is {
        Is::Bits(b) if f.ty(v).is_int() && b.zero == !b.one => Some(b.one),
        _ => None,
    }
}

fn taken(f: &Func, b: Bb, con: impl Fn(Val) -> Option<u64>) -> Vec<&Edge> {
    let end = &f.block(b).end;
    match end {
        End::If(c, x, y) => match con(*c) {
            Some(1) => vec![x],
            Some(_) => vec![y],
            None => vec![x, y],
        },
        End::Switch(c, all, other) => match con(*c) {
            Some(n) => all.iter().find(|x| x.0 == n).map(|x| &x.1).or(other.as_ref()).into_iter().collect(),
            None => end.edges(),
        },
        _ => end.edges(),
    }
}

fn change(f: &mut Func, s: &Shape, is: &[Is], live: &[bool]) -> usize {
    let used = uses(f, s);
    let mut new = New::of(f);
    let mut n = 0;
    for b in s.order.iter().filter(|b| live[b.0 as usize]) {
        let mut first = vec![];
        for v in f.block(*b).params.clone() {
            let op = match (constant(f, v, is[v.0 as usize]), is[v.0 as usize]) {
                (Some(k), _) => Op::Con(k),
                (_, Is::At(op)) => op,
                _ => continue,
            };
            if used[v.0 as usize] > 0 {
                let k = f.new_inst(op, f.ty(v), &[], 0);
                new.set(v, k);
                first.push(k);
                n += 1
            }
        }
        for v in f.block(*b).insts.clone() {
            let (i, known) = (*f.inst(v), is[v.0 as usize]);
            let op = match (constant(f, v, known), known) {
                (Some(k), _) => Op::Con(k),
                (_, Is::At(op)) => op,
                _ => {
                    n += narrower(f, v, is, &mut new) as usize;
                    continue;
                }
            };
            if i.op != op && i.op.is_pure() {
                f.insts[v.0 as usize].op = op;
                n += 1
            }
        }
        if !first.is_empty() {
            f.block_mut(*b).insts.splice(0..0, first);
        }
        n += ends(f, *b, is) as usize
    }
    new.apply(f);
    n
}

fn narrower(f: &mut Func, v: Val, is: &[Is], new: &mut New) -> bool {
    let i = *f.inst(v);
    let bits = |f: &Func, v: Val| match is[v.0 as usize] {
        Is::Bits(b) => b,
        _ => Bits { zero: !f.ty(v).mask(), one: 0 },
    };
    let positive = |f: &Func, v: Val| f.ty(v).is_int() && bits(f, v).may() >> (f.ty(v).bits() - 1) == 0;
    let op = match i.op {
        Op::And => {
            for (x, y) in [(i.a[0], i.a[1]), (i.a[1], i.a[0])] {
                if bits(f, x).may() & !bits(f, y).one == 0 {
                    new.set(v, x);
                    return true;
                }
            }
            return false;
        }
        Op::Zext if f.op(i.a[0]) == Op::Trunc => {
            let x = f.inst(i.a[0]).a[0];
            if f.ty(x) == i.ty && bits(f, x).may() & !f.ty(i.a[0]).mask() == 0 {
                new.set(v, x);
                return true;
            }
            return false;
        }
        Op::Sext if positive(f, i.a[0]) && f.ty(i.a[0]) != i.ty => Op::Zext,
        Op::Sar if positive(f, i.a[0]) => Op::Shr,
        Op::Slt | Op::Sle if positive(f, i.a[0]) && positive(f, i.a[1]) => {
            if i.op == Op::Slt {
                Op::Ult
            } else {
                Op::Ule
            }
        }
        _ => return false,
    };
    f.insts[v.0 as usize].op = op;
    true
}

fn ends(f: &mut Func, b: Bb, is: &[Is]) -> bool {
    let c = match &f.block(b).end {
        End::If(c, ..) | End::Switch(c, ..) => *c,
        _ => return false,
    };
    let one = match taken(f, b, |v| constant(f, v, is[v.0 as usize]))[..] {
        [e] => Some(e.clone()),
        _ => None,
    };
    if let Some(e) = one {
        f.block_mut(b).end = End::Jump(e);
        return true;
    }
    let (Is::Bits(k), m) = (is[c.0 as usize], f.ty(c).mask()) else { return false };
    let End::Switch(_, all, other) = &mut f.block_mut(b).end else { return false };
    let before = (all.len(), other.is_some());
    let mut seen = std::collections::BTreeSet::new();
    all.retain(|x| x.0 & k.zero == 0 && k.one & !x.0 == 0 && seen.insert(x.0));
    // every value that the unknown bits allow has its case
    let open = (!(k.zero | k.one) & m).count_ones();
    if open < 20 && 1usize << open == all.len() {
        *other = None
    }
    before != (all.len(), other.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretend_ssa::fold::SPACE;
    use pretend_ssa::text;

    #[test]
    fn parts_of_the_stack_stay_apart() {
        for (ty, head) in [
            ("i32", "32 f\nabi (rcx: i32) -> (rax: i32) keeps e8 0"),
            ("i64", "64 f\nabi (rcx: i64) -> (rax: i64) keeps f0e8 ffc0"),
        ] {
            let mut f = text::parse(&format!(
                "func 0x401000 {head}
b0(v0: {ty})
  v1: {ty} = stack -0x4
  v2: {ty} = stack -{:#x}
  v3: {ty} = stack -0x24
  v4: {ty} = sub v1 v2
  v5: i1 = eq v1 v2
  v6: i1 = ne v1 v2
  v7: {ty} = sub v1 v3
  v8: i1 = eq v1 v3
  v9: i1 = ne v1 v3
  ret v0
",
                SPACE + 4
            ))
            .unwrap();
            run(&mut f, &Settings::default());
            let ops: Vec<Op> = (4..10).map(|v| f.op(Val(v))).collect();
            assert_eq!(ops, [Op::Sub, Op::Eq, Op::Ne, Op::Con(0x20), Op::Con(0), Op::Con(1)], "{ty}")
        }
    }
}
