//! Sums of multiples of values, and what an equality between two of them says about others: behind
//! `16 * a + b == k`, `48 * a + 3 * b + c` is `c + 3 * k`.

use pretend_ssa::fold::bits;
use pretend_ssa::{Bb, Build, Func, Op, Ty, Val};
use std::collections::BTreeMap;

const MOST_TERMS: usize = 8;
const MOST_STEPS: usize = 64;
const DEEP: u32 = 12;

/// `c` and multiples of values, all modulo a power of 2. A value that is narrower than the sum only has
/// factors with which its extension does not matter.
#[derive(Clone, PartialEq, Debug)]
pub struct Sum {
    ty: Ty,
    c: u64,
    terms: BTreeMap<Val, u64>,
}

/// Goes through the operations of a sum.
struct Walk<'a> {
    f: &'a Func,
    /// How often each value is used, and the values that a sum is looked through for. Shared parts
    /// without any of them stay as they are.
    find: Option<(&'a [u32], &'a Sum)>,
    steps: usize,
    /// Operations that nothing else uses.
    own: usize,
}

impl Walk<'_> {
    fn sum(&mut self, v: Val, times: u64, ty: Ty, deep: u32) -> Option<Sum> {
        let mut s = Sum { ty, c: 0, terms: BTreeMap::new() };
        self.add(v, times, &mut s, deep, true)?;
        s.terms.retain(|_, k| *k != 0);
        (s.terms.len() <= MOST_TERMS).then_some(s)
    }

    fn add(&mut self, v: Val, times: u64, to: &mut Sum, deep: u32, private: bool) -> Option<()> {
        let k = times & to.ty.mask();
        if k == 0 {
            return Some(());
        }
        let f = self.f;
        let i = f.inst(v);
        if let Op::Con(n) = i.op {
            to.c = to.c.wrapping_add(k.wrapping_mul(n)) & to.ty.mask();
            return Some(());
        }
        self.steps += 1;
        if self.steps > MOST_STEPS {
            return None;
        }
        let once = self.find.is_none_or(|(uses, _)| uses.get(v.0 as usize) == Some(&1));
        if let (false, true, Some((_, sum))) = (once, private, self.find) {
            let part = self.sum_of_shared(v, k, to.ty, deep)?;
            if part.terms.keys().any(|x| sum.terms.contains_key(x)) {
                to.c = to.c.wrapping_add(part.c) & to.ty.mask();
                part.terms.into_iter().for_each(|(x, n)| to.more(x, n))
            } else {
                to.more(v, k)
            }
            return Some(());
        }
        let private = private && once;
        // whether nothing above the lowest `n` bits counts with this factor
        let only = |n: u32| n >= to.ty.bits() || k << n & to.ty.mask() == 0;
        let number = if i.op.count() == 2 { f.con(i.a[1]) } else { None };
        let (a, b, ones) = (i.a[0], i.a[1], u64::MAX);
        let parts: &[(Val, u64)] = match (i.op, number) {
            _ if deep == 0 => &[],
            (Op::Add, _) => &[(a, 1), (b, 1)],
            (Op::Sub, _) => &[(a, 1), (b, ones)],
            (Op::Or, _) if bits(f, a).may() & bits(f, b).may() == 0 => &[(a, 1), (b, 1)],
            (Op::Neg | Op::Not, _) => &[(a, ones)],
            (Op::Mul, Some(n)) => &[(a, n)],
            (Op::Shl, Some(n)) if n < i.ty.bits() as u64 => &[(a, 1 << n)],
            (Op::And, Some(n)) if only(n.trailing_ones()) => &[(a, 1)],
            (Op::Zext | Op::Sext, _) if f.ty(a) != Ty::I1 && only(f.ty(a).bits()) => &[(a, 1)],
            (Op::Trunc, _) if f.ty(a).is_int() => &[(a, 1)],
            _ => &[],
        };
        if parts.is_empty() {
            to.more(v, k);
            return Some(());
        }
        self.own += private as usize;
        if i.op == Op::Not {
            to.c = to.c.wrapping_sub(k) & to.ty.mask()
        }
        parts.iter().try_for_each(|(x, n)| self.add(*x, k.wrapping_mul(*n), to, deep - 1, private))
    }

    fn sum_of_shared(&mut self, v: Val, k: u64, ty: Ty, deep: u32) -> Option<Sum> {
        let mut s = Sum { ty, c: 0, terms: BTreeMap::new() };
        self.add(v, k, &mut s, deep, false)?;
        Some(s)
    }
}

impl Sum {
    fn more(&mut self, v: Val, k: u64) {
        let e = self.terms.entry(v).or_default();
        *e = e.wrapping_add(k) & self.ty.mask()
    }

    fn plus(&mut self, o: &Sum, times: u64) {
        self.c = self.c.wrapping_add(o.c.wrapping_mul(times)) & self.ty.mask();
        o.terms.iter().for_each(|(v, k)| self.more(*v, k.wrapping_mul(times)));
        self.terms.retain(|_, k| *k != 0)
    }

    /// What is 0 if `x` and `y` are equal, if that is more than one of them being a constant.
    pub fn zero(f: &Func, x: Val, y: Val) -> Option<Sum> {
        let ty = f.ty(x);
        if !ty.is_int() || ty == Ty::I1 {
            return None;
        }
        let mut w = Walk { f, find: None, steps: 0, own: 0 };
        let mut s = w.sum(x, 1, ty, DEEP)?;
        s.plus(&w.sum(y, 1, ty, DEEP)?, u64::MAX);
        (s.terms.len() > 1).then_some(s)
    }

    /// `v` without the values of `self`, which is 0, if that takes no more operations.
    fn without(&self, f: &Func, uses: &[u32], v: Val) -> Option<Sum> {
        let ty = f.ty(v);
        if ty.bits() > self.ty.bits() {
            return None;
        }
        let mut w = Walk { f, find: Some((uses, self)), steps: 0, own: 1 };
        let i = f.inst(v);
        let mut s = Sum { ty, c: 0, terms: BTreeMap::new() };
        let shifted = |n: u64| if n < 64 { 1u64 << n } else { 0 };
        let parts: &[(Val, u64)] = match i.op {
            Op::Add => &[(i.a[0], 1), (i.a[1], 1)],
            Op::Sub => &[(i.a[0], 1), (i.a[1], u64::MAX)],
            Op::Mul => &[(i.a[0], f.con(i.a[1])?)],
            Op::Shl => &[(i.a[0], shifted(f.con(i.a[1])?))],
            _ => return None,
        };
        for (x, k) in parts {
            w.add(*x, *k, &mut s, DEEP, true)?
        }
        s.terms.retain(|_, k| *k != 0);
        let (pivot, k) = self.terms.iter().min_by_key(|t| t.1.trailing_zeros())?;
        let (have, by) = (*s.terms.get(pivot)?, k.trailing_zeros());
        if have.trailing_zeros() < by {
            return None;
        }
        s.plus(self, (have >> by).wrapping_mul(inverse(k >> by)).wrapping_neg());
        let gone = self.terms.keys().all(|x| !s.terms.contains_key(x));
        (gone && s.price(f) <= w.own).then_some(s)
    }

    fn price(&self, f: &Func) -> usize {
        let factors = self.terms.values().filter(|k| **k != 1 && **k != self.ty.mask()).count();
        let widths = self.terms.keys().filter(|v| f.ty(**v) != self.ty).count();
        (factors + widths + self.terms.len()).saturating_sub((self.c == 0) as usize)
    }

    /// Writes the sum. The last operation is an addition, the caller gives it to the old value.
    fn write(&self, f: &mut Func, at: Bb) -> [Val; 2] {
        let mut b = Build::new(f, at);
        let mut r: Option<Val> = None;
        // what is subtracted comes last
        let (less, more): (Vec<_>, Vec<_>) = self.terms.iter().partition(|t| *t.1 == self.ty.mask());
        for (v, k) in more.into_iter().chain(less) {
            let mut x = b.fit(*v, self.ty);
            let is_less = *k == self.ty.mask();
            if *k != 1 && !is_less {
                let k = b.con(self.ty, *k);
                x = b.bin(Op::Mul, x, k)
            }
            r = Some(match r {
                Some(r) => b.bin(if is_less { Op::Sub } else { Op::Add }, r, x),
                None if is_less => b.un(Op::Neg, x),
                None => x,
            })
        }
        let c = b.con(self.ty, self.c);
        [r.unwrap_or(c), if r.is_some() { c } else { b.con(self.ty, 0) }]
    }
}

/// The number with which an odd one gives 1.
fn inverse(k: u64) -> u64 {
    (0..6).fold(k, |x, _| x.wrapping_mul(2u64.wrapping_sub(k.wrapping_mul(x))))
}

/// Writes a sum again with what is known about its parts. The new operations go to the end of `at`.
pub fn shorter(f: &mut Func, known: &[Sum], uses: &[u32], v: Val, at: Bb) -> bool {
    if !f.ty(v).is_int() || f.ty(v) == Ty::I1 || v.0 as usize >= uses.len() {
        return false;
    }
    let Some(s) = known.iter().rev().find_map(|k| k.without(f, uses, v)) else { return false };
    let [a, c] = s.write(f, at);
    let i = &mut f.insts[v.0 as usize];
    i.op = Op::Add;
    i.a[..2].copy_from_slice(&[a, c]);
    true
}

#[cfg(test)]
mod tests {
    use crate::{simplify, Settings};
    use pretend_ssa::eval::{run, Left};
    use pretend_ssa::random::{same, Around, Random};
    use pretend_ssa::{check::check, text, Func};

    fn parsed(body: &str) -> Func {
        let abi = "abi (rcx: i64, rdx: i64, r8: i64) -> (rax: i64) keeps f0e8 ffc0";
        text::parse(&format!("func 0x1000 64 f\n{abi}\nb0(v0: i64, v1: i64, v2: i64)\n{body}")).unwrap()
    }

    fn small(f: &Func) -> (Func, usize) {
        let mut g = f.clone();
        simplify(&mut g, &Settings::default()).unwrap();
        assert_eq!(check(&g), Vec::<String>::new());
        let n = g.blocks.iter().flat_map(|b| &b.insts).filter(|v| g.op(**v).count() > 0).count();
        (g, n)
    }

    /// Behind `m * a + n * b + c == k`, a multiple of that sum is written in parts, sometimes with a
    /// factor that does not fit. `k` is what one input gives, so that both ways are taken.
    #[test]
    fn multiples_of_a_known_sum() {
        let mut r = Random::new(5);
        let mut plain = 0;
        for round in 0..120 {
            let ty = r.pick(&["i8", "i16", "i32", "i64"]);
            let mask = u64::MAX >> (64 - ty[1..].parse::<u32>().unwrap());
            let odd = |r: &mut Random| {
                let any = r.next() & mask | 1;
                r.pick(&[1, 3, 5, 0x11, mask, any])
            };
            let (m, n, by) = (odd(&mut r), odd(&mut r), odd(&mut r));
            let (m, c) = (r.pick(&[1, 2, 16, m]), r.below(9));
            let off = r.chance(25) as u64;
            // without its upper bits the first value is the same only for a factor that shifts them out
            let low = if r.chance(30) { mask >> 4 } else { mask };
            let head = format!(
                "  v3: {ty} = trunc v0\n  v4: {ty} = trunc v1\n  v5: {ty} = con {m:#x}\n  v6: {ty} = con {n:#x}
  v7: {ty} = mul v3 v5\n  v8: {ty} = mul v4 v6\n  v9: {ty} = add v7 v8\n  v10: {ty} = con {c:#x}
  v11: {ty} = add v9 v10\n"
            );
            let (p, q) = (m.wrapping_mul(by) & mask, n.wrapping_mul(by).wrapping_add(off) & mask);
            let tail = |k: u64| {
                format!(
                    "  v12: {ty} = con {k:#x}\n  v13: i1 = eq v11 v12\n  if v13 b1() b2()
b1()\n  v14: {ty} = con {p:#x}\n  v15: {ty} = con {q:#x}\n  v22: {ty} = con {low:#x}\n  v23: {ty} = and v3 v22\n  v16: {ty} = mul v23 v14\n  v17: {ty} = trunc v2
  v18: {ty} = add v16 v17\n  v19: {ty} = mul v4 v15\n  v20: {ty} = add v18 v19\n  {}\nb2()\n  ret v1\n",
                    if ty == "i64" { "ret v20".into() } else { format!("v21: i64 = zext v20\n  ret v21") }
                )
            };
            for input in 0..3 {
                // the numbers that `same` begins with
                let mut start = Random::new(input ^ 0x5bd1);
                let args = [0; 3].map(|_| {
                    let mut w = std::array::from_fn(|_| start.next());
                    w[0] = start.number();
                    w
                });
                let end =
                    if ty == "i64" { "  ret v11\n".into() } else { format!("  v12: i64 = zext v11\n  ret v12\n") };
                let sum = run(&parsed(&(head.clone() + &end)), &args, &mut Around::new(input, 64), 1000);
                let Ok(Left::Ret(k)) = sum else { panic!("{sum:?}") };
                let f = parsed(&(head.clone() + &tail(k[0][0] & mask)));
                let (g, _) = small(&f);
                for i in 0..6 {
                    assert_eq!(same(&f, &g, i), Ok(true), "round {round}\n{}\n{}", text::print(&f), text::print(&g))
                }
                let t = text::print(&g);
                let behind = &t[t.find("b1(").unwrap_or(0)..];
                plain += (off == 0 && low == mask && !behind.contains("mul") && !behind.contains("shl")) as usize
            }
        }
        assert!(plain >= 180, "{plain}")
    }

    /// The last number of a checksum in which the one before is known already.
    #[test]
    fn a_number_that_was_compared_in_parts() {
        let f = parsed(
            "  v3: i16 = trunc v0\n  v4: i16 = trunc v1\n  v5: i16 = trunc v2\n  v6: i16 = con 0x4
  v7: i16 = shl v3 v6\n  v8: i16 = add v7 v4\n  v9: i16 = con 0xe91\n  v10: i1 = eq v8 v9\n  v11: i64 = con 0x0
  if v10 b1() b2(v11)
b1()\n  v12: i16 = con 0x3\n  v13: i16 = mul v4 v12\n  v14: i16 = add v5 v13\n  v15: i16 = con 0xfff
  v16: i16 = and v3 v15\n  v17: i16 = con 0x30\n  v18: i16 = mul v16 v17\n  v19: i16 = add v14 v18
  v20: i16 = con 0xf383\n  v21: i1 = eq v19 v20\n  v22: i64 = zext v21\n  jump b2(v22)
b2(v23: i64)\n  ret v23\n",
        );
        let (g, n) = small(&f);
        let t = text::print(&g);
        assert!(t.contains("con 0xc7d0") && n <= 9, "{n}: {t}")
    }

    /// Letters from A to F give 10 to 15, so the test for a negative digit goes away.
    #[test]
    fn a_digit_is_not_negative() {
        let f = parsed(
            "  v3: i8 = load v0\n  v4: i8 = con 0x3f\n  v5: i8 = add v3 v4\n  v6: i8 = con 0x86\n  v7: i1 = slt v5 v6
  v8: i64 = con 0x0\n  if v7 b1() b3(v8)
b1()\n  v9: i32 = sext v3\n  v10: i32 = con 0xffffffc9\n  v11: i32 = add v9 v10\n  v12: i32 = con 0x0
  v13: i1 = slt v11 v12\n  if v13 b3(v8) b2()
b2()\n  v14: i64 = zext v11\n  jump b3(v14)\nb3(v15: i64)\n  ret v15\n",
        );
        let (g, _) = small(&f);
        let t = text::print(&g);
        assert_eq!(t.matches("slt").count(), 1, "{t}")
    }
}
