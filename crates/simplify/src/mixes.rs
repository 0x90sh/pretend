//! Comparisons of values that went through steps which lose nothing, such as `x * 5` or `x ^ x >> 7`.
//! Equal steps of both sides cancel, and a step on one side is undone on the number of the other.

use crate::edit::{is, Edit, To};
use crate::plain::{inverse, times};
use pretend_ssa::fold::{number, signed};
use pretend_ssa::{Op, Ty, Val};

/// Operations of one comparison that are looked at.
const MOST: usize = 64;
/// Different values that they combine.
const MOST_PARTS: usize = 8;

/// `a == b` or `a != b`, where neither side is a number.
pub fn equal(e: &mut Edit, op: Op, a: Val, b: Val) -> Option<To> {
    lines(e, op, a, b).or_else(|| bitwise(e, op, a, b))
}

/// `x * by + more`.
struct Line {
    x: Val,
    by: u64,
    more: u64,
    /// Operations, and those among them that nothing else uses.
    ops: usize,
    once: usize,
}

/// Without `even` it ends at a factor that loses bits.
fn line(e: &Edit, v: Val, even: bool) -> Line {
    let mut l = Line { x: v, by: 1, more: 0, ops: 0, once: 0 };
    let mut once = true;
    while l.ops < MOST {
        let i = *e.f.inst(l.x);
        let k = if i.op.count() == 2 { e.con(i.a[1]) } else { None };
        let (x, by, more) = match (i.op, k) {
            (Op::Add, Some(k)) => (i.a[0], 1, k),
            (Op::Mul, Some(k)) if even || k & 1 == 1 => (i.a[0], k, 0),
            (Op::Shl, Some(k)) if even && k < i.ty.bits() as u64 => (i.a[0], 1 << k, 0),
            (Op::Neg, _) => (i.a[0], u64::MAX, 0),
            (Op::Sub, _) => match e.con(i.a[0]) {
                Some(k) => (i.a[1], u64::MAX, k),
                None => break,
            },
            _ => break,
        };
        once &= e.once(l.x);
        l.more = l.more.wrapping_add(l.by.wrapping_mul(more));
        l.by = l.by.wrapping_mul(by);
        l.x = x;
        l.ops += 1;
        l.once += once as usize
    }
    l
}

/// The size of a number without its sign.
fn length(k: u64, ty: Ty) -> u32 {
    64 - signed(k & ty.mask(), ty).unsigned_abs().leading_zeros()
}

/// `x * 5 + 7 == y * 5 + 2` is `x + 1 == y`.
fn lines(e: &mut Edit, op: Op, a: Val, b: Val) -> Option<To> {
    let (ty, l, r) = (e.ty(a), line(e, a, false), line(e, b, false));
    if l.ops == 0 || r.ops == 0 {
        return None;
    }
    let m = ty.mask();
    let longest = [l.by, l.more, r.by, r.more].into_iter().map(|k| length(k, ty)).max()?;
    let one = |p: &Line, q: &Line| {
        let back = inverse(q.by);
        let (by, more) = (p.by.wrapping_mul(back) & m, p.more.wrapping_sub(q.more).wrapping_mul(back) & m);
        let ops = if by == 1 || by == m { (by == m || more != 0) as usize } else { 1 + (more != 0) as usize };
        let size = length(by, ty).max(length(more, ty));
        // `x * 3 == y * 5` is easier to read than one large factor
        let plain = [by, q.by & m].iter().any(|k| *k == 1 || *k == m) || size <= longest + 1;
        (plain && ops < l.ops + r.ops && ops <= l.once + r.once).then_some((ops, size, p.x, by, more, q.x))
    };
    let (_, _, x, by, more, y) = [one(&l, &r), one(&r, &l)].into_iter().flatten().min_by_key(|x| (x.0, x.1))?;
    let x = if by == m && more != 0 {
        let k = e.k(ty, more);
        e.bin(Op::Sub, k, x)
    } else {
        let x = times(e, x, by);
        e.bin_k(Op::Add, x, more)
    };
    is(op, &[x, y])
}

/// A value as an exclusive or of a number and of bits from other values: for each of these, what every one
/// of its bits changes in the result.
#[derive(Clone)]
struct Bits {
    k: u64,
    of: Vec<(Val, Vec<u64>)>,
}

impl Bits {
    fn join(mut self, other: &Bits) -> Bits {
        self.k ^= other.k;
        for (v, all) in &other.of {
            match self.of.iter_mut().find(|x| x.0 == *v) {
                Some(x) => x.1.iter_mut().zip(all).for_each(|(a, b)| *a ^= b),
                None => self.of.push((*v, all.clone())),
            }
        }
        self.of.retain(|x| x.1.iter().any(|b| *b != 0));
        self
    }
}

/// The operations of a comparison that are exclusive ors, or move and drop bits.
#[derive(Default)]
struct Bitwise {
    had: Vec<(Val, Bits)>,
    looked: usize,
    ops: Vec<Val>,
    /// Whether a part that was cut out of a wider value is followed into it, and whether there was one.
    wide: bool,
    cut: bool,
}

impl Bitwise {
    fn of(&mut self, e: &Edit, v: Val) -> Option<Bits> {
        if let Some(x) = self.had.iter().find(|x| x.0 == v) {
            return Some(x.1.clone());
        }
        // counted on the way down, which also ends chains that are too deep
        self.looked += 1;
        if self.looked > MOST {
            return None;
        }
        let i = *e.f.inst(v);
        let [a, b, _] = i.a;
        let by = match i.op {
            Op::Shl | Op::Shr | Op::Sar | Op::Rol | Op::Ror | Op::And => e.con(b),
            Op::Trunc if !self.wide => {
                self.cut = true;
                None
            }
            Op::Bswap | Op::Zext | Op::Sext | Op::Trunc => Some(0),
            // the sign
            Op::Slt => e.con(b).filter(|k| *k == 0),
            _ => None,
        };
        let (from, mut is_op) = (e.ty(if i.op.count() > 0 { a } else { v }), !matches!(i.op, Op::Con(_)));
        // the lower bits of a product are seen first, so that a shift of them is known
        let turned = matches!(i.op, Op::Xor | Op::Or) && line(e, a, true).by & 1 == 0;
        let (a, b) = if turned { (b, a) } else { (a, b) };
        let r = match (i.op, by) {
            (Op::Con(k), _) => Bits { k, of: vec![] },
            (Op::Not, _) => self.of(e, a)?.join(&Bits { k: i.ty.mask(), of: vec![] }),
            (Op::Xor, _) => self.of(e, a)?.join(&self.of(e, b)?),
            (Op::Or, _) if e.may(a) & e.may(b) == 0 => self.of(e, a)?.join(&self.of(e, b)?),
            (Op::Shl, _) if self.start(e, v).is_some() => Bits { k: 0, of: vec![self.part(e, v)] },
            (op, Some(n)) => {
                let mut r = self.of(e, a)?;
                let one = |x: &mut u64| number(op, i.ty, from, *x, n, 0).map(|y| *x = y);
                one(&mut r.k)?;
                r.of.iter_mut().flat_map(|x| &mut x.1).try_for_each(one)?;
                r
            }
            _ => {
                is_op = self.start(e, v).is_some();
                Bits { k: 0, of: vec![self.part(e, v)] }
            }
        };
        if r.of.len() > MOST_PARTS {
            return None;
        }
        if is_op {
            self.ops.push(v)
        }
        self.had.push((v, r.clone()));
        Some(r)
    }

    /// Something else than bits that are moved.
    fn part(&self, e: &Edit, v: Val) -> (Val, Vec<u64>) {
        let (start, up) = self.start(e, v).unwrap_or((v, 0));
        (start, (0..e.ty(v).bits()).map(|n| 1 << n << up & e.ty(v).mask()).collect())
    }

    /// `x * 20 + 8` are the bits of `x * 5 + 2` two places up.
    fn start(&self, e: &Edit, v: Val) -> Option<(Val, u32)> {
        let (ty, l) = (e.ty(v), line(e, v, true));
        let (m, up) = (ty.mask(), l.by.trailing_zeros());
        if up == 0 || up >= ty.bits() {
            return None;
        }
        let same = |a: u64, b: u64| (a << up ^ b) & m == 0;
        let is = |u: &Val| {
            let s = line(e, *u, true);
            e.ty(*u) == ty && s.ops > 0 && s.x == l.x && s.by & 1 == 1 && same(s.by, l.by) && same(s.more, l.more)
        };
        self.had.iter().map(|x| x.0).find(is).map(|u| (u, up))
    }

    /// The number of operations that only these values need.
    fn alone(&self, e: &Edit, all: &[Val]) -> usize {
        let (mut work, mut n) = (all.to_vec(), 0);
        while let Some(v) = work.pop() {
            if self.ops.contains(&v) && e.once(v) {
                work.extend(e.f.args(v));
                n += 1
            }
        }
        n
    }
}

/// Finds the bits that give a result, if there is only one way to get it.
struct Back {
    /// Results by their highest bit, and the bits that give them.
    rows: [Option<(u64, u64)>; 64],
}

impl Back {
    fn new(all: &[u64]) -> Option<Back> {
        let mut r = Back { rows: [None; 64] };
        for (n, x) in all.iter().enumerate() {
            let (left, from) = r.less(*x);
            if left == 0 {
                return None;
            }
            r.rows[left.ilog2() as usize] = Some((left, from ^ 1 << n))
        }
        Some(r)
    }

    fn less(&self, mut x: u64) -> (u64, u64) {
        let mut from = 0;
        for (row, by) in self.rows.iter().rev().flatten() {
            if x >> row.ilog2() & 1 == 1 {
                x ^= row;
                from ^= by
            }
        }
        (x, from)
    }

    fn get(&self, x: u64) -> Option<u64> {
        let (left, from) = self.less(x);
        (left == 0).then_some(from)
    }
}

/// `x ^ x >> 7 == y ^ y >> 7` is `x == y`, and the same for everything that only moves and combines bits
/// and has one result for each value.
pub fn bitwise(e: &mut Edit, op: Op, a: Val, b: Val) -> Option<To> {
    let mut all = Bitwise::default();
    cancel(e, op, a, b, &mut all).or_else(|| {
        // the steps were done on a wider value, of which only some bits are compared
        all.cut.then(|| cancel(e, op, a, b, &mut Bitwise { wide: true, ..Bitwise::default() }))?
    })
}

fn cancel(e: &mut Edit, op: Op, a: Val, b: Val, all: &mut Bitwise) -> Option<To> {
    let r = all.of(e, a)?.join(&all.of(e, b)?);
    let (last, rest) = r.of.split_last()?;
    if all.ops.is_empty() {
        return None;
    }
    let back = Back::new(&last.1)?;
    let Some(k) = back.get(r.k) else {
        return if rest.is_empty() { e.is_con((op == Op::Ne) as u64) } else { None };
    };
    if rest.is_empty() {
        return e.is_k(op, last.0, k);
    }
    if rest.iter().all(|x| x.1 == last.1) {
        let new = rest.len() - 1 + (k != 0) as usize;
        if new >= all.ops.len() || new > all.alone(e, &[a, b]) {
            return None;
        }
        let x = rest.iter().map(|x| x.0).reduce(|x, y| e.bin(Op::Xor, x, y))?;
        let x = e.bin_k(Op::Xor, x, k);
        return is(op, &[x, last.0]);
    }
    // one side had another step first, whose result is there
    let [first] = rest else { return None };
    for (x, y) in [(first, last), (last, first)] {
        let Some(back) = Back::new(&y.1) else { continue };
        let Some(k) = back.get(r.k) else { continue };
        let Some(step) = x.1.iter().map(|b| back.get(*b)).collect::<Option<Vec<u64>>>() else { continue };
        let is_it = |(v, s): &&(Val, Bits)| {
            ![a, b].contains(v)
                && e.ty(*v) == e.ty(y.0)
                && s.k == k
                && s.of.len() == 1
                && s.of[0] == (x.0, step.clone())
        };
        if let Some((v, _)) = all.had.iter().find(is_it) {
            return is(op, &[*v, y.0]);
        }
        let (ty, turn) = (e.ty(x.0), step[0].trailing_zeros() as u64);
        let is_turn = ty == e.ty(y.0)
            && step.iter().enumerate().all(|(n, s)| number(Op::Rol, ty, ty, 1 << n, turn, 0) == Some(*s));
        let new = 1 + (k != 0) as usize;
        if is_turn && new < all.ops.len() && new <= all.alone(e, &[a, b]) {
            let x = e.bin_k(Op::Rol, x.0, turn);
            let x = e.bin_k(Op::Xor, x, k);
            return is(op, &[x, y.0]);
        }
    }
    None
}
