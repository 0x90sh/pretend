//! Short expressions for truth tables, and for sums of bitwise formulas with factors.

use crate::dag::{ones, F};
use std::rc::Rc;
use std::sync::OnceLock;

/// The shortest expression for a function of three bits.
#[derive(Clone, Copy)]
pub struct Short {
    pub cost: u8,
    pub how: Option<(F, u8, u8)>,
}

pub fn shortest() -> &'static [Short; 256] {
    static ALL: OnceLock<[Short; 256]> = OnceLock::new();
    ALL.get_or_init(|| {
        let mut t = [Short { cost: u8::MAX, how: None }; 256];
        for v in [0, 0xff, 0xaa, 0xcc, 0xf0] {
            t[v].cost = 0
        }
        loop {
            let old = t;
            for a in 0..256usize {
                for b in a + 1..256 {
                    if old[a].cost == u8::MAX || old[b].cost == u8::MAX {
                        continue;
                    }
                    for (f, r) in [(F::Xor, a ^ b), (F::And, a & b), (F::Or, a | b)] {
                        let own = if b == 0xff && f == F::Xor { 1 } else { 2 };
                        let cost = old[a].cost + old[b].cost + own;
                        if cost < t[r].cost {
                            t[r] = Short { cost, how: Some((f, a as u8, b as u8)) }
                        }
                    }
                }
            }
            if t.iter().zip(&old).all(|(a, b)| a.cost == b.cost) {
                return t;
            }
        }
    })
}

/// The table over `parts` inputs that is always 1.
pub fn full(parts: usize) -> u64 {
    u64::MAX >> (64 - (1 << parts))
}

/// The same function with three inputs, of which it ignores some.
pub fn wide3(table: u64, parts: usize) -> usize {
    (0..8usize).fold(0, |r, v| r | (table as usize >> (v & ((1 << parts) - 1)) & 1) << v)
}

/// The table without input `i`, which is 1 or 0.
fn without(table: u64, parts: usize, i: usize, on: bool) -> u64 {
    (0..1usize << (parts - 1)).fold(0, |r, v| {
        let whole = v & ((1 << i) - 1) | (v >> i) << (i + 1) | (on as usize) << i;
        r | (table >> whole & 1) << v
    })
}

#[derive(Debug)]
pub enum Plan {
    Zero,
    All,
    Part(usize),
    Two(F, Rc<Plan>, Rc<Plan>),
}

type Made = (u32, Rc<Plan>);

fn two(f: F, a: &Made, b: &Made) -> Made {
    let own = if f == F::Xor && matches!(*b.1, Plan::All) { 1 } else { 2 };
    (own + a.0 + b.0, Rc::new(Plan::Two(f, a.1.clone(), b.1.clone())))
}

/// An expression for a truth table over up to six inputs, with its cost.
pub fn plan(table: u64, parts: usize) -> Made {
    let inputs: Vec<Made> = (0..parts).map(|i| (0, Rc::new(Plan::Part(i)))).collect();
    decompose(table, &inputs)
}

fn decompose(table: u64, inputs: &[Made]) -> Made {
    let n = inputs.len();
    let all = full(n);
    let table = table & all;
    if table == 0 {
        return (0, Rc::new(Plan::Zero));
    }
    if table == all {
        return (0, Rc::new(Plan::All));
    }
    let rest = |i: usize| inputs.iter().enumerate().filter(|x| x.0 != i).map(|x| x.1.clone()).collect::<Vec<Made>>();
    for i in 0..n {
        if without(table, n, i, false) == without(table, n, i, true) {
            return decompose(without(table, n, i, true), &rest(i));
        }
    }
    if n <= 3 {
        return small(wide3(table, n) as u8, inputs);
    }
    let half = full(n - 1);
    let not = |a: &Made| two(F::Xor, a, &(0, Rc::new(Plan::All)));
    for i in 0..n {
        let (off, on) = (without(table, n, i, false), without(table, n, i, true));
        let x = &inputs[i];
        let gate = match () {
            _ if off == 0 => Some((F::And, x.clone(), on)),
            _ if on == half => Some((F::Or, x.clone(), off)),
            _ if on == 0 => Some((F::And, not(x), off)),
            _ if off == half => Some((F::Or, not(x), on)),
            _ if on == !off & half => Some((F::Xor, x.clone(), off)),
            _ => None,
        };
        if let Some((f, x, t)) = gate {
            return two(f, &decompose(t, &rest(i)), &x);
        }
    }
    let mut ways: Vec<Made> = vec![];
    for i in 0..n {
        for j in i + 1..n {
            // two inputs that matter only through one function of them become one input
            let part = |v: usize| without(without(table, n, j, v >> 1 & 1 == 1), n - 1, i, v & 1 == 1);
            let of = [part(0), part(1), part(2), part(3)];
            let Some(other) = of.iter().find(|t| **t != of[0]) else { continue };
            if of.iter().any(|t| t != &of[0] && t != other) {
                continue;
            }
            let gate = (0..4).filter(|v| of[*v] == *other).fold(0u64, |t, v| t | 1 << v);
            let gate = small(wide3(gate, 2) as u8, &[inputs[i].clone(), inputs[j].clone()]);
            let mut left: Vec<Made> =
                inputs.iter().enumerate().filter(|x| x.0 != i && x.0 != j).map(|x| x.1.clone()).collect();
            left.push(gate);
            let t = of[0] | other << (1 << (n - 2));
            ways.push(decompose(t, &left))
        }
    }
    if let Some(m) = ways.into_iter().min_by_key(|m| m.0) {
        return m;
    }
    let mut ways: Vec<Made> = vec![];
    for i in 0..n {
        let (off, on) = (without(table, n, i, false), without(table, n, i, true));
        let (x, left) = (&inputs[i], rest(i));
        // a choice between both, or what differs between them
        let (p, q, d) = (decompose(on, &left), decompose(off, &left), decompose(on ^ off, &left));
        let (l, r) = (two(F::And, &p, x), two(F::And, &q, &not(x)));
        ways.push(two(F::Or, &l, &r));
        for base in [&p, &q] {
            let side = if Rc::ptr_eq(&base.1, &p.1) { not(x) } else { x.clone() };
            ways.push(two(F::Xor, base, &two(F::And, &d, &side)))
        }
    }
    ways.into_iter().min_by_key(|m| m.0).unwrap()
}

fn small(table: u8, inputs: &[Made]) -> Made {
    let one = |t: u8| small(t, inputs);
    match table {
        0 => (0, Rc::new(Plan::Zero)),
        0xff => (0, Rc::new(Plan::All)),
        0xaa => inputs[0].clone(),
        0xcc => inputs[1].clone(),
        0xf0 => inputs[2].clone(),
        _ => {
            let (f, a, b) = shortest()[table as usize].how.unwrap();
            two(f, &one(a), &one(b))
        }
    }
}

/// What a reader pays for a function of these inputs, the inputs included.
fn price(table: u64, parts: usize) -> u32 {
    let cost = if parts <= 3 { shortest()[wide3(table, parts)].cost as u32 } else { plan(table, parts).0 };
    cost + cost / 2 + 1
}

/// Functions that are 0 without any input, the short ones first, and how many of them are very short.
fn tables(parts: usize) -> &'static (Vec<(u64, u32)>, usize) {
    static ALL: [OnceLock<(Vec<(u64, u32)>, usize)>; 6] = [const { OnceLock::new() }; 6];
    ALL[parts].get_or_init(|| {
        let mut list: Vec<(u64, u32)> = vec![];
        let few = parts.min(3);
        // every choice of up to three inputs
        for set in 0..1usize << parts {
            if set.count_ones() as usize != few {
                continue;
            }
            let of: Vec<usize> = (0..parts).filter(|i| set >> i & 1 == 1).collect();
            for t in (2..1u64 << (1 << few)).step_by(2) {
                let table = (0..1usize << parts).fold(0u64, |r, v| {
                    let own = of.iter().enumerate().fold(0, |s, (i, a)| s | (v >> a & 1) << i);
                    r | (t >> own & 1) << v
                });
                let p = price(t, few);
                if parts <= 3 || p <= 7 {
                    list.push((table, p))
                }
            }
        }
        list.sort_by_key(|x| (x.1, x.0));
        list.dedup();
        let short = list.iter().filter(|x| x.1 <= 5).count();
        (list, short)
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sum {
    pub cost: u32,
    /// Factors and truth tables.
    pub terms: Vec<(u64, u64)>,
}

struct Search<'a> {
    parts: usize,
    w: u8,
    budget: &'a mut u64,
}

const MOST_FACTORS: usize = 24;
/// A sum with this cost has no shorter form with more terms.
const CLEAR: u32 = 9;

/// The cheapest sum of up to three bitwise functions with factors that has these values. `rows[v]`
/// belongs to the inputs that are set in `v`, and the first row is 0. Stops when the budget is used up.
pub fn sum(rows: &[u64], w: u8, budget: &mut u64) -> Option<Sum> {
    let parts = rows.len().trailing_zeros() as usize;
    if parts == 0 || parts > 5 {
        return None;
    }
    let mut s = Search { parts, w, budget };
    let mut best = None;
    for most in 1..=3 {
        s.go(rows, most, 0, &mut vec![], &mut best);
        if best.as_ref().is_some_and(|b: &Sum| most == 1 || b.cost <= CLEAR) {
            break;
        }
    }
    best
}

fn factor_price(c: u64, w: u8) -> u32 {
    let c = c & ones(w);
    let less = c.wrapping_neg() & ones(w);
    match c.min(less) {
        1 => 0,
        n if n.is_power_of_two() => 3,
        _ => 4,
    }
}

impl Search<'_> {
    /// The only other value besides 0 and where it is.
    fn single(&self, rows: &[u64]) -> Option<(u64, u64)> {
        let c = rows.iter().copied().find(|v| *v != 0)?;
        let mut table = 0;
        for (i, v) in rows.iter().enumerate() {
            if *v == c {
                table |= 1 << i
            } else if *v != 0 {
                return None;
            }
        }
        Some((c, table))
    }

    fn go(&mut self, rows: &[u64], most: usize, paid: u32, terms: &mut Vec<(u64, u64)>, best: &mut Option<Sum>) {
        let limit = best.as_ref().map_or(u32::MAX, |b| b.cost);
        *self.budget = self.budget.saturating_sub(rows.len() as u64);
        if paid + 1 >= limit || *self.budget == 0 {
            return;
        }
        if rows.iter().all(|v| *v == 0) {
            *best = Some(Sum { cost: paid, terms: terms.clone() });
            return;
        }
        let join = if terms.is_empty() { 0 } else { 2 };
        if let Some((c, table)) = self.single(rows) {
            let cost = paid + join + factor_price(c, self.w);
            if cost < limit {
                let cost = cost + price(table, self.parts);
                if cost < limit {
                    terms.push((c, table));
                    *best = Some(Sum { cost, terms: terms.clone() });
                    terms.pop();
                }
            }
        }
        if most <= 1 {
            return;
        }
        let m = ones(self.w);
        let mut values: Vec<u64> = rows.to_vec();
        values.sort_unstable();
        values.dedup();
        let mut factors: Vec<u64> = vec![];
        for a in &values {
            for b in &values {
                if a != b {
                    factors.push(a.wrapping_sub(*b) & m)
                }
            }
        }
        factors.sort_unstable_by_key(|c| (factor_price(*c, self.w), (*c).min(c.wrapping_neg() & m), *c));
        factors.dedup();
        factors.truncate(MOST_FACTORS);
        let (list, short) = tables(self.parts);
        let list = if most == 2 && terms.is_empty() { &list[..] } else { &list[..*short] };
        let mut rest = vec![0; rows.len()];
        for c in factors {
            let own = paid + join + factor_price(c, self.w);
            for (table, p) in list {
                if own + p + 3 >= best.as_ref().map_or(u32::MAX, |b| b.cost) {
                    break;
                }
                for (i, r) in rest.iter_mut().enumerate() {
                    *r = rows[i].wrapping_sub(c & (table >> i & 1).wrapping_neg()) & m
                }
                if most == 2 {
                    // most tries end here
                    *self.budget = self.budget.saturating_sub(rows.len() as u64 / 2);
                    let first = rest.iter().copied().find(|v| *v != 0).unwrap_or(0);
                    if rest.iter().any(|v| *v != 0 && *v != first) {
                        continue;
                    }
                }
                terms.push((c, *table));
                self.go(&rest, most - 1, own + p, terms, best);
                terms.pop();
                if *self.budget == 0 {
                    return;
                }
            }
        }
    }
}

/// A polynomial of one value modulo 2 to the power of `w`, the lowest power first.
pub type Powers = Vec<u64>;

/// Polynomials that are equal for every value get the same factors: the product of `n` numbers in
/// a row is divisible by `n!`, so some multiples of it are 0.
pub fn reduce(p: &mut Powers, w: u8) {
    let m = ones(w);
    p.iter_mut().for_each(|c| *c &= m);
    for n in (2..p.len()).rev() {
        let twos: u32 = (1..=n as u32).map(|k| k.trailing_zeros()).sum();
        let left = (w as u32).saturating_sub(twos) as u8;
        let c = p[n];
        let keep = if left == 0 { 0 } else { nearest(c, left) & m };
        let less = c.wrapping_sub(keep) & m;
        if less != 0 {
            for (k, f) in falling(n).into_iter().enumerate() {
                p[k] = p[k].wrapping_sub(less.wrapping_mul(f)) & m
            }
        }
    }
    while p.len() > 1 && p[p.len() - 1] == 0 {
        p.pop();
    }
}

/// `x * (x - 1) * ... * (x - n + 1)`, the lowest power first.
pub fn falling(n: usize) -> Powers {
    let mut p = vec![1u64];
    for k in 0..n as u64 {
        let mut q = vec![0u64; p.len() + 1];
        for (i, c) in p.iter().enumerate() {
            q[i + 1] = q[i + 1].wrapping_add(*c);
            q[i] = q[i].wrapping_sub(c.wrapping_mul(k))
        }
        p = q
    }
    p
}

/// A factor that only matters modulo 2 to the power of `n`, with the smallest size.
pub fn nearest(c: u64, n: u8) -> u64 {
    let c = c & ones(n);
    if c > 1 << (n - 1) {
        c | !ones(n)
    } else {
        c
    }
}

pub fn times(a: &[u64], b: &[u64], most: usize) -> Option<Powers> {
    if a.len() + b.len() > most + 2 {
        return None;
    }
    let mut r = vec![0u64; a.len() + b.len() - 1];
    for (i, x) in a.iter().enumerate() {
        for (j, y) in b.iter().enumerate() {
            r[i + j] = r[i + j].wrapping_add(x.wrapping_mul(*y))
        }
    }
    Some(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eval(p: &Plan, v: usize) -> bool {
        match p {
            Plan::Zero => false,
            Plan::All => true,
            Plan::Part(i) => v >> i & 1 == 1,
            Plan::Two(F::And, a, b) => eval(a, v) & eval(b, v),
            Plan::Two(F::Or, a, b) => eval(a, v) | eval(b, v),
            Plan::Two(_, a, b) => eval(a, v) ^ eval(b, v),
        }
    }

    #[test]
    fn plans_have_the_values_of_their_tables() {
        let mut x = 0x1234_5678_9abc_def1u64;
        for n in 1..=6 {
            for round in 0..40 {
                x = (x ^ x >> 12).wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(27);
                // the parity of all inputs has a short plan
                let odd = (0..1u64 << n).filter(|v| v.count_ones() % 2 == 1).fold(0, |t, v| t | 1 << v);
                let table = if round == 0 { odd } else { x } & full(n);
                let (cost, p) = plan(table, n);
                assert!((0..1usize << n).all(|v| eval(&p, v) == (table >> v & 1 == 1)), "{table:x} of {n}");
                assert!(round > 0 || cost == 2 * (n as u32 - 1), "{cost} for {n}")
            }
        }
    }

    #[test]
    fn sums_are_found_again() {
        let mut budget = 20_000_000;
        // (x ^ y) + 3 * (y | z)
        let rows: Vec<u64> = (0..8u64).map(|v| ((v ^ v >> 1) & 1) + 3 * ((v >> 1 | v >> 2) & 1)).collect();
        let s = sum(&rows, 32, &mut budget).unwrap();
        assert_eq!(s.terms.len(), 2, "{s:?}");
        // x + y + z
        let rows: Vec<u64> = (0..8u64).map(|v| v.count_ones() as u64).collect();
        assert_eq!(sum(&rows, 32, &mut budget).unwrap().terms.iter().map(|t| t.0).collect::<Vec<_>>(), [1, 1, 1]);
        for s in [&rows, &rows.iter().map(|v| v * 5).collect()] {
            let r = sum(s, 8, &mut budget).unwrap();
            for (v, want) in s.iter().enumerate() {
                let is = r.terms.iter().fold(0u64, |a, t| a.wrapping_add(t.0 * (t.1 >> v & 1)));
                assert_eq!(is & 0xff, want & 0xff)
            }
        }
        assert!(budget > 0)
    }

    #[test]
    fn a_polynomial_and_its_inverse() {
        // 128 * x * (x + 1) is always 0 in a byte
        let mut p = vec![7, 128 + 3, 128];
        reduce(&mut p, 8);
        assert_eq!(p, [7, 3]);
        for w in [8, 16, 32, 64] {
            let mut p = vec![5, 6, 0x35, 0x1234_5678, 0x9876_5432_1234_5678, 0xfff, 0x77, 0x31, 0x17];
            let old = p.clone();
            reduce(&mut p, w);
            let at = |p: &[u64], x: u64| p.iter().rev().fold(0u64, |r, c| r.wrapping_mul(x).wrapping_add(*c)) & ones(w);
            assert!((0..300).all(|x| at(&p, x) == at(&old, x)))
        }
    }
}
