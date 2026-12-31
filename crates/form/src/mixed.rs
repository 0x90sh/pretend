//! Simplifies formulas in which obfuscators mixed arithmetic with bitwise operations. Every formula
//! gets a normal form, a polynomial over conjunctions of its parts, so equal normal forms prove
//! that two formulas are equal for every input.

use crate::dag::{below, ones, Dag, Node, F, N};
use crate::short::{self, nearest, plan, shortest, wide3, Plan};
use pretend_core::code::{Fx, FxMap};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::hash::BuildHasherDefault;
use std::rc::Rc;

/// Bit `k` of an atom is bit `k + shift` of the formula it is taken from.
type Atom = (N, i8);
type Nodes = HashSet<N, BuildHasherDefault<Fx>>;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
struct Conj {
    of: Vec<Atom>,
    mask: u64,
}

/// `c` plus the sum of all products of conjunctions with their factors, modulo 2 to the power of `w`.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub(crate) struct Form {
    w: u8,
    c: u64,
    terms: BTreeMap<Vec<Conj>, u64>,
}

/// A formula without carries between its bits: for each group of bit positions a truth table over
/// the atoms.
#[derive(Clone, Debug)]
struct Bits {
    atoms: Vec<Atom>,
    parts: Vec<(u64, u64)>,
}

const MOST_TERMS: usize = 64;
const MOST_ATOMS: usize = 6;
const MOST_FACTORS: usize = 6;
/// Pairs of terms that are multiplied for one product.
const MOST_PRODUCTS: usize = 400;
/// Terms of a difference that are distributed to both sides of a comparison in every way.
const MOST_SPLIT: usize = 4;
const MOST_SIDES: usize = 12;
const DEEP: u32 = 200;
/// Places in which a sum without carries has the same value.
const MOST_PLACES: usize = 4;
const MOST_HELD: usize = 3_000_000;
const SAMPLES: usize = 6;
/// Parts of a sum that are taken out of it one after another.
const MOST_PARTS: usize = 12;
const MOST_KEYS: usize = 16;
/// Price of a formula up to which its numbers are looked at to choose between equal ones.
const MOST_RANKED: u32 = 200;
/// The price of a constant that is added.
const CONSTANT: u32 = 3;
/// Values whose complements are tried as well.
const MOST_TURNED: usize = 3;
/// Terms of a rotation that are tried in every combination, each with the factor 1 and left out.
const MOST_LOOSE: usize = 8;
/// Formulas inside of a form that are tried in both ways, as one part and as what they consist of.
const MOST_WHOLE: usize = 6;
/// The highest power of a value that is followed.
const MOST_POWER: usize = 16;
/// Parts of a new formula that are looked at as polynomials.
const MOST_NEW: usize = 100;
/// Values in products that are looked at to find common factors.
const MOST_FACTORED: usize = 16;
/// Steps of the search for short sums, for one sum and for all of them.
const MOST_SEARCH: u64 = 30_000;
const MOST_SEARCHES: u64 = 50_000_000;

/// How far a value of `w` bits was rotated if its bits are at these places.
fn turn_of(places: &BTreeMap<i8, u64>, w: u8) -> Option<u8> {
    let at: Vec<i8> = places.keys().copied().collect();
    match at[..] {
        [low, high] if low < 0 && high > 0 && high - low == w as i8 => Some(-low as u8),
        _ => None,
    }
}

/// The number that gives 1 when it is multiplied by an odd one. Each round doubles its correct bits.
fn inverse(odd: u64) -> u64 {
    (0..6).fold(odd, |i, _| i.wrapping_mul(2u64.wrapping_sub(odd.wrapping_mul(i))))
}

fn negative(c: u64, w: u8) -> bool {
    c >> (w - 1) & 1 == 1 && c != 1 << (w - 1)
}

impl Form {
    fn con(w: u8, c: u64) -> Form {
        Form { w, c: c & ones(w), terms: BTreeMap::new() }
    }

    fn atom(n: N, shift: i8, w: u8, mask: u64) -> Form {
        let of = vec![(n, shift)];
        Form { w, c: 0, terms: BTreeMap::from([(vec![Conj { of, mask: mask & ones(w) }], 1)]) }
    }

    fn atoms(&self) -> BTreeSet<Atom> {
        self.terms.keys().flatten().flat_map(|c| c.of.iter().copied()).collect()
    }

    fn tidy(self) -> Form {
        let w = self.w;
        let mut lines: BTreeMap<Vec<Atom>, [u64; 64]> = BTreeMap::new();
        let mut terms: BTreeMap<Vec<Conj>, u64> = BTreeMap::new();
        let mut own = self.terms;
        if own.iter().any(|(m, c)| m.len() > 1 && c & 1 == 0) {
            own = Form::widened(own, w)
        }
        for (mut m, mut c) in own {
            for x in &mut m {
                let t = (-x.of.iter().map(|a| a.1).min().unwrap_or(0)).max(0);
                if t > 0 {
                    x.of.iter_mut().for_each(|a| a.1 += t);
                    x.mask = x.mask.checked_shr(t as u32).unwrap_or(0);
                    c = c.wrapping_shl(t as u32)
                }
            }
            if m.iter().any(|x| x.mask == 0) {
                continue;
            }
            if w == 1 && m.len() > 1 {
                // single bits do not change when they are multiplied by themselves
                let of: BTreeSet<Atom> = m.iter().flat_map(|x| x.of.iter().copied()).collect();
                m = vec![Conj { of: of.into_iter().collect(), mask: 1 }]
            }
            if let [x] = &m[..] {
                Form::spread(&mut lines, x, c);
                continue;
            }
            m.sort();
            // a single bit does not change when it is multiplied by itself, only its place does
            let mut k = 1;
            while k < m.len() {
                if m[k] == m[k - 1] && m[k].mask.is_power_of_two() {
                    c = c.wrapping_shl(m[k].mask.trailing_zeros());
                    m.remove(k);
                } else {
                    k += 1
                }
            }
            if let [x] = &m[..] {
                Form::spread(&mut lines, x, c);
                continue;
            }
            let low: u32 = m.iter().map(|x| x.mask.trailing_zeros()).sum();
            if low < w as u32 {
                let e = terms.entry(m).or_default();
                *e = nearest(e.wrapping_add(c), w - low as u8) & ones(w)
            }
        }
        Form::lower(&mut terms, &mut lines, w);
        let mut lines: Vec<(Vec<Atom>, [u64; 64])> = lines.into_iter().collect();
        lines.sort_by_key(|l| l.0.len());
        let mut had: Vec<(N, u64, i8)> = vec![];
        for (of, mut line) in lines {
            line.iter_mut().for_each(|x| *x &= ones(w));
            for p in 0..64 {
                if line[p] == 0 {
                    continue;
                }
                // where a bit comes from and what it counts decide how far the values are moved
                let mut by = p.saturating_sub(line[p].trailing_zeros() as usize);
                if of.len() > 1 {
                    // the same places as in shorter terms, so that they can be combined
                    let place = |a: &Atom| {
                        let bit = 1u64.checked_shl(p as u32 + a.1 as u32).unwrap_or(0);
                        had.iter().find(|h| h.0 == a.0 && h.1 & bit != 0).map(|h| (h.2 - a.1) as usize)
                    };
                    let at: Vec<usize> = of.iter().filter_map(place).collect();
                    by = (by..=p).rev().max_by_key(|b| at.iter().filter(|a| *a == b).count()).unwrap_or(by)
                }
                let c = line[p] >> (p - by);
                let mut mask = 0u64;
                for (j, x) in line.iter_mut().enumerate().skip(p).take_while(|x| x.0 < by + w as usize) {
                    if *x != 0 && *x == c << (j - by) & ones(w) {
                        mask |= 1 << (j - by);
                        *x = 0
                    }
                }
                let of: Vec<Atom> = of.iter().map(|a| (a.0, a.1 + by as i8)).collect();
                had.extend(of.iter().map(|a| (a.0, mask.checked_shl(a.1 as u32).unwrap_or(0), a.1)));
                terms.insert(vec![Conj { of, mask }], nearest(c, w - (p - by) as u8) & ones(w));
            }
        }
        terms.retain(|_, c| *c != 0);
        Form { w, c: self.c & ones(w), terms }
    }

    /// The highest bits of a factor have no effect if the rest of the product is even. Takes the same
    /// mask as in other terms where that is possible, so that these terms can be combined.
    fn widened(terms: BTreeMap<Vec<Conj>, u64>, w: u8) -> BTreeMap<Vec<Conj>, u64> {
        let mut masks: BTreeMap<Vec<Atom>, BTreeSet<u64>> = BTreeMap::new();
        for x in terms.keys().flatten() {
            masks.entry(x.of.clone()).or_default().insert(x.mask);
        }
        let mut new: BTreeMap<Vec<Conj>, u64> = BTreeMap::new();
        for (mut m, c) in terms {
            let zeros: u32 = c.trailing_zeros() + m.iter().map(|x| x.mask.trailing_zeros()).sum::<u32>();
            for x in m.iter_mut().filter(|_| zeros < w as u32) {
                let used = ones(w - (zeros - x.mask.trailing_zeros()) as u8);
                if (x.mask & used).is_power_of_two() {
                    x.mask &= used;
                    continue;
                }
                let same = masks[&x.of].iter().rev().find(|k| (*k ^ x.mask) & used == 0);
                x.mask = same.copied().unwrap_or(x.mask)
            }
            m.sort();
            let e = new.entry(m).or_default();
            *e = e.wrapping_add(c)
        }
        new
    }

    /// Adds what every bit of these values counts in a sum.
    fn spread(lines: &mut BTreeMap<Vec<Atom>, [u64; 64]>, x: &Conj, c: u64) {
        let by = x.of.iter().map(|a| a.1).min().unwrap_or(0);
        let line = lines.entry(x.of.iter().map(|a| (a.0, a.1 - by)).collect()).or_insert([0; 64]);
        for (k, l) in line.iter_mut().skip(by as usize).enumerate().filter(|l| x.mask >> l.0 & 1 == 1) {
            *l = l.wrapping_add(c << k)
        }
    }

    /// The product of `n` numbers in a row is divisible by `n!`. Reduces factors of powers with that, so
    /// that equal polynomials get equal terms.
    fn lower(terms: &mut BTreeMap<Vec<Conj>, u64>, lines: &mut BTreeMap<Vec<Atom>, [u64; 64]>, w: u8) {
        let powers = |m: &[Conj]| {
            let mut all: Vec<(Conj, usize)> = vec![];
            for x in m {
                match all.last_mut() {
                    Some(l) if l.0 == *x => l.1 += 1,
                    _ => all.push((x.clone(), 1)),
                }
            }
            all
        };
        let mut many: Vec<Vec<Conj>> = terms.keys().filter(|m| m.windows(2).any(|p| p[0] == p[1])).cloned().collect();
        while let Some(at) = (0..many.len()).max_by_key(|i| many[*i].len()) {
            let m = many.swap_remove(at);
            let Some(c) = terms.get(&m).copied() else { continue };
            let all = powers(&m);
            let twos: u32 = all
                .iter()
                .map(|(x, n)| {
                    *n as u32 * x.mask.trailing_zeros() + (1..=*n as u32).map(|k| k.trailing_zeros()).sum::<u32>()
                })
                .sum();
            let left = (w as u32).saturating_sub(twos) as u8;
            let keep = if left == 0 { 0 } else { nearest(c, left) & ones(w) };
            let less = c.wrapping_sub(keep) & ones(w);
            if less == 0 {
                continue;
            }
            // the product of the rows, each in steps of the lowest bit of its value
            let mut row: Vec<(Vec<Conj>, u64)> = vec![(vec![], less)];
            for (x, n) in &all {
                let step = x.mask.trailing_zeros();
                let f = short::falling(*n);
                let of = |k: usize| f[k].wrapping_shl(step * (n - k) as u32);
                row = row
                    .iter()
                    .flat_map(|(m, c)| {
                        (1..=*n).map(move |k| ([&m[..], &vec![x.clone(); k]].concat(), c.wrapping_mul(of(k))))
                    })
                    .collect()
            }
            for (k, c) in row {
                if let [x] = &k[..] {
                    Form::spread(lines, x, c.wrapping_neg());
                    continue;
                }
                let low: u32 = k.iter().map(|x| x.mask.trailing_zeros()).sum();
                let e = terms.entry(k.clone()).or_default();
                *e = if low < w as u32 { nearest(e.wrapping_sub(c), w - low as u8) & ones(w) } else { 0 };
                if k.len() < m.len() && k.windows(2).any(|p| p[0] == p[1]) && !many.contains(&k) {
                    many.push(k)
                }
            }
        }
    }

    fn add(&self, o: &Form, k: u64) -> Form {
        let mut r = self.clone();
        r.c = r.c.wrapping_add(o.c.wrapping_mul(k));
        for (m, c) in &o.terms {
            let e = r.terms.entry(m.clone()).or_default();
            *e = e.wrapping_add(c.wrapping_mul(k))
        }
        r.tidy()
    }

    fn mul(&self, o: &Form) -> Option<Form> {
        if (self.terms.len() + 1) * (o.terms.len() + 1) > MOST_PRODUCTS {
            return None;
        }
        let mut r = Form::con(self.w, self.c.wrapping_mul(o.c));
        let one = |r: &mut Form, m: Vec<Conj>, c: u64| {
            let e = r.terms.entry(m).or_default();
            *e = e.wrapping_add(c)
        };
        self.terms.iter().for_each(|(m, c)| one(&mut r, m.clone(), c.wrapping_mul(o.c)));
        o.terms.iter().for_each(|(m, c)| one(&mut r, m.clone(), c.wrapping_mul(self.c)));
        for (a, x) in &self.terms {
            for (b, y) in &o.terms {
                let mut m = [&a[..], &b[..]].concat();
                if m.len() > MOST_FACTORS {
                    return None;
                }
                m.sort();
                one(&mut r, m, x.wrapping_mul(*y))
            }
        }
        Some(r.tidy())
    }

    fn times(&self, k: u64) -> Form {
        Form::con(self.w, 0).add(self, k)
    }

    /// Products of several values.
    fn products(&self) -> usize {
        self.terms.keys().filter(|m| m.len() > 1).count()
    }

    fn not(&self) -> Form {
        Form::con(self.w, u64::MAX).add(self, u64::MAX)
    }

    fn low(&self, n: u8) -> Form {
        let m = ones(n);
        let cut = |m: &[Conj]| m.iter().map(|x| Conj { of: x.of.clone(), mask: x.mask & ones(n) }).collect::<Vec<_>>();
        let mut r = Form::con(n, self.c & m);
        for (k, c) in &self.terms {
            let e = r.terms.entry(cut(k)).or_default();
            *e = e.wrapping_add(*c)
        }
        r.tidy()
    }

    fn above_zeros(&self, by: u8) -> Form {
        let terms = self.terms.iter().map(|(m, c)| (m.clone(), c << by)).collect();
        Form { w: self.w + by, c: self.c << by, terms }.tidy()
    }

    /// The number with which a sum of conjunctions has no carries. Its highest bit can also be the other one.
    fn number_without_carries(&self) -> Option<u64> {
        let atoms: Vec<Atom> = self.atoms().into_iter().collect();
        if atoms.len() > MOST_ATOMS || self.terms.keys().any(|m| m.len() > 1) {
            return None;
        }
        let set = |m: &[Conj]| m[0].of.iter().fold(0usize, |s, a| s | 1 << atoms.binary_search(a).unwrap());
        let terms: Vec<(usize, u64, u64)> = self.terms.iter().map(|(m, c)| (set(m), m[0].mask, *c)).collect();
        let mut number = 0;
        for k in 0..self.w {
            let m = ones(self.w - k);
            let sum = |v: usize| {
                let on = terms.iter().filter(|t| t.1 >> k & 1 == 1 && t.0 & v == t.0);
                on.fold(0u64, |s, t| s.wrapping_add(t.2)) & m
            };
            let sums: Vec<u64> = (0..1 << atoms.len()).map(sum).collect();
            let only = |n: u64| sums.iter().all(|x| *x == 0 || *x == n);
            number |= match () {
                _ if only(1) => 0,
                _ if only(m) => 1 << k,
                _ => return None,
            }
        }
        Some(number)
    }

    /// The factor of a value that is added as a whole, 0 if it is not there.
    fn factor(&self, n: N) -> Option<u64> {
        let mut all = self.terms.iter().filter(|(m, _)| m.len() == 1 && m[0].of[..] == [(n, 0)]);
        match (all.next(), all.next()) {
            (None, _) => Some(0),
            (Some((m, c)), None) if m[0].mask == ones(self.w) >> c.trailing_zeros().min(63) => Some(*c),
            _ => None,
        }
    }

    /// The bit that decides between two numbers, with the number for 1 and the one for 0.
    fn choice(&self, d: &mut Dag) -> Option<(N, u64, u64)> {
        let (m, c) = self.terms.first_key_value().filter(|_| self.terms.len() == 1)?;
        let ([Conj { of, mask }], true) = (&m[..], self.w > 1) else { return None };
        let [(n, s)] = of[..] else { return None };
        let at = mask.trailing_zeros() as i32 + s as i32;
        if !mask.is_power_of_two() || at < 0 || at >= d.width(n) as i32 {
            return None;
        }
        let yes = self.c.wrapping_add(c.wrapping_mul(*mask)) & ones(self.w);
        Some((d.cut(n, at as u8, 1), yes, self.c))
    }

    /// The form if a bit is 1, and 0 otherwise. `all` is the bit as a mask of the whole width.
    fn gated(&self, all: N) -> Form {
        let mut r = Form::con(self.w, 0);
        let mut put = |m: Vec<Conj>, c: u64| {
            let e = r.terms.entry(m).or_default();
            *e = e.wrapping_add(c)
        };
        for (m, c) in &self.terms {
            let mut m = m.clone();
            if !m[0].of.contains(&(all, 0)) {
                m[0].of.push((all, 0));
                m[0].of.sort_unstable()
            }
            put(m, *c)
        }
        put(vec![Conj { of: vec![(all, 0)], mask: ones(self.w) }], self.c.wrapping_neg());
        r.tidy()
    }

    /// The form for one value of a bit, which may be there alone or as a mask.
    fn decided(&self, bit: N, all: N, on: bool) -> Form {
        let mut r = Form::con(self.w, self.c);
        'terms: for (m, c) in &self.terms {
            let (mut left, mut c) = (vec![], *c);
            for x in m {
                let here = |a: &Atom| *a == (bit, 0) || *a == (all, 0);
                if !x.of.iter().any(here) {
                    left.push(x.clone());
                    continue;
                }
                if !on {
                    continue 'terms;
                }
                let mask = if x.of.contains(&(bit, 0)) { x.mask & 1 } else { x.mask };
                let of: Vec<Atom> = x.of.iter().copied().filter(|a| !here(a)).collect();
                if of.is_empty() {
                    c = c.wrapping_mul(mask)
                } else {
                    left.push(Conj { of, mask })
                }
            }
            if left.is_empty() {
                r.c = r.c.wrapping_add(c)
            } else {
                left.sort();
                let e = r.terms.entry(left).or_default();
                *e = e.wrapping_add(c)
            }
        }
        r.tidy()
    }

    fn is_atom(&self) -> bool {
        self.c == 0 && self.terms.len() == 1 && self.terms.iter().all(|(m, c)| *c == 1 && m.len() == 1)
    }

    fn bits(&self) -> Option<Bits> {
        if self.terms.keys().any(|m| m.len() > 1) || self.terms.len() > MOST_TERMS {
            return None;
        }
        let plain: Vec<(Vec<Atom>, u64, u64)> =
            self.terms.iter().map(|(m, c)| (m[0].of.clone(), m[0].mask, *c)).collect();
        truth(self.w, self.c, &plain)
            .or_else(|| self.moved(&plain))
            .or_else(|| self.apart(&plain, false))
            .or_else(|| self.apart(&plain, true))
    }

    /// The bits of a sum of which every part was shifted.
    fn moved(&self, plain: &[(Vec<Atom>, u64, u64)]) -> Option<Bits> {
        let mut by: BTreeMap<Atom, u32> = BTreeMap::new();
        for (of, _, c) in plain {
            if let [a] = of[..] {
                let t = by.entry(a).or_insert(64);
                *t = c.trailing_zeros().min(*t)
            }
        }
        if by.values().all(|t| *t == 0) {
            return None;
        }
        let mut moved = vec![];
        for (of, mask, c) in plain {
            let t = match of[..] {
                [_] => c.trailing_zeros(),
                _ => {
                    let t = by.get(&of[0]).copied()?;
                    if of.iter().any(|a| by.get(a) != Some(&t)) || c.trailing_zeros() < t {
                        return None;
                    }
                    t
                }
            };
            let of = of.iter().map(|a| (a.0, a.1 - t as i8)).collect();
            // the bits that were shifted out do not exist in the sum either
            moved.push((of, mask.checked_shl(t).unwrap_or(0) & ones(self.w), c >> t))
        }
        truth(self.w, self.c, &moved)
    }

    /// The bits of a sum that has the same value in several places. What a bit counts there is one number
    /// in this form, with a digit for each place.
    fn apart(&self, plain: &[(Vec<Atom>, u64, u64)], signed: bool) -> Option<Bits> {
        // 3 is 2 + 1 or 4 - 1
        let digits = |c: u64| {
            let mut left = (c << (64 - self.w)) as i64 >> (64 - self.w);
            let (up, down) = (left as u64 & ones(self.w), left.wrapping_neg() as u64 & ones(self.w));
            let less = down.count_ones() < up.count_ones();
            if !signed {
                left = if less { down } else { up } as i64
            }
            let mut all: Vec<(u32, u64)> = vec![];
            for e in 0..self.w as u32 {
                if left & 1 != 0 {
                    let one = if signed { 2 - (left & 3) } else { 1 };
                    all.push((e, if !signed && less { u64::MAX } else { one as u64 }));
                    left = left.wrapping_sub(one)
                }
                left >>= 1
            }
            (all.len() <= MOST_PLACES).then_some(all)
        };
        // a conjunction counts up to half as often as it has combinations, unless it was shifted
        let is_plain = |t: &(Vec<Atom>, u64, u64)| match t.0.len() {
            1 => matches!(t.2, 1 | u64::MAX),
            n => t.2.trailing_zeros() < n as u32,
        };
        if plain.iter().all(is_plain) || plain.iter().all(|t| t.0.len() == 1) {
            return None;
        }
        let mut new = vec![];
        let mut atoms: BTreeSet<Atom> = BTreeSet::new();
        for (of, mask, c) in plain.iter().filter(|t| t.0.len() == 1) {
            for (e, one) in digits(*c)?.into_iter().filter(|x| mask << x.0 & ones(self.w) != 0) {
                let a = (of[0].0, of[0].1.checked_sub(e as i8)?);
                atoms.insert(a);
                new.push((vec![a], mask << e & ones(self.w), one))
            }
        }
        let mut more: Vec<&(Vec<Atom>, u64, u64)> = plain.iter().filter(|t| t.0.len() > 1).collect();
        more.sort_by_key(|t| t.0.len());
        for (of, mask, c) in more {
            if atoms.len() > MOST_ATOMS {
                return None;
            }
            for (e, one) in digits(*c)?.into_iter().filter(|x| mask << x.0 & ones(self.w) != 0) {
                let at = |t: u32| of.iter().map(|a| (a.0, a.1.saturating_sub(t as i8))).collect::<Vec<Atom>>();
                let there = |t: &u32| at(*t).iter().filter(|a| atoms.contains(a)).count();
                let t = (0..=e).max_by_key(|t| (there(t), *t))?;
                atoms.extend(at(t));
                new.push((at(t), mask << t & ones(self.w), one << (e - t)))
            }
        }
        truth(self.w, self.c, &new)
    }
}

fn truth(w: u8, c: u64, terms: &[(Vec<Atom>, u64, u64)]) -> Option<Bits> {
    let all: BTreeSet<Atom> = terms.iter().flat_map(|t| t.0.iter().copied()).collect();
    if all.len() > MOST_ATOMS || terms.len() >= MOST_TERMS {
        return None;
    }
    let atoms: Vec<Atom> = all.into_iter().collect();
    let sets: Vec<usize> =
        terms.iter().map(|t| t.0.iter().map(|a| 1 << atoms.binary_search(a).unwrap()).sum()).collect();
    let mut groups: BTreeMap<u64, u64> = BTreeMap::new();
    for k in 0..w {
        let sort = terms.iter().enumerate().fold(c >> k & 1, |s, (i, t)| s | (t.1 >> k & 1) << (i + 1));
        *groups.entry(sort).or_default() |= 1 << k
    }
    let mut parts = vec![];
    for (sort, mask) in groups {
        let m = ones(w - mask.trailing_zeros() as u8);
        let mut table = 0u64;
        for v in 0..1usize << atoms.len() {
            let on = terms.iter().enumerate().filter(|(i, _)| sort >> (i + 1) & 1 == 1 && sets[*i] & v == sets[*i]);
            match on.fold(sort & 1, |s, (_, t)| s.wrapping_add(t.2)) & m {
                0 => {}
                1 => table |= 1 << v,
                _ => return None,
            }
        }
        parts.push((mask, table))
    }
    Some(Bits { atoms, parts })
}

impl Bits {
    fn form(&self, w: u8) -> Form {
        let mut f = Form::con(w, 0);
        for (mask, table) in &self.parts {
            let mut v: Vec<u64> = (0..1usize << self.atoms.len()).map(|v| table >> v & 1).collect();
            for i in 0..self.atoms.len() {
                (0..v.len()).filter(|k| k >> i & 1 == 1).for_each(|k| v[k] = v[k].wrapping_sub(v[k ^ 1 << i]))
            }
            f.c |= if v[0] == 1 { *mask } else { 0 };
            for (set, c) in v.iter().enumerate().skip(1).filter(|x| *x.1 != 0) {
                let of = (0..self.atoms.len()).filter(|i| set >> i & 1 == 1).map(|i| self.atoms[i]).collect();
                let e = f.terms.entry(vec![Conj { of, mask: *mask }]).or_default();
                *e = e.wrapping_add(*c)
            }
        }
        f.tidy()
    }

    /// The places in which the result depends on an atom.
    fn needs(&self, atom: usize) -> u64 {
        let uses = |t: u64| (0..1usize << self.atoms.len()).any(|v| t >> v & 1 != t >> (v ^ 1 << atom) & 1);
        self.parts.iter().filter(|p| uses(p.1)).fold(0, |m, p| m | p.0)
    }

    /// One function may fit everywhere, because some inputs are zero where the others are not.
    fn everywhere(&self, d: &Dag, nodes: &[N], w: u8) -> Option<u64> {
        let rest = ones(w) & !self.parts.iter().fold(0, |m, p| m | p.0);
        let can = |v: usize, mask: u64| {
            let at = |i: usize| if v >> i & 1 == 1 { d.may(nodes[i]) } else { !d.must(nodes[i]) };
            (0..nodes.len()).all(|i| at(i) & mask != 0)
        };
        let fits = |table: u64, p: &(u64, u64)| {
            p.0 == 0 || (0..1usize << nodes.len()).all(|v| (table ^ p.1) >> v & 1 == 0 || !can(v, p.0))
        };
        let table = self.parts.iter().find(|t| self.parts.iter().chain([&(rest, 0)]).all(|p| fits(t.1, p)))?.1;
        Some(table & table_of(nodes.len()))
    }

    fn over(&self, atoms: &[Atom]) -> Vec<(u64, u64)> {
        let at: Vec<usize> = self.atoms.iter().map(|a| atoms.binary_search(a).unwrap()).collect();
        let wide = |table: u64| {
            (0..1usize << atoms.len()).fold(0, |r, v| {
                let own = at.iter().enumerate().fold(0, |s, (i, a)| s | (v >> a & 1) << i);
                r | (table >> own & 1) << v
            })
        };
        self.parts.iter().map(|(m, t)| (*m, wide(*t))).collect()
    }

    /// The lower `by` bits of a rotated value of `own` bits together with the upper ones.
    fn with_upper(&self, by: u8, own: u8) -> Bits {
        let up = |a: &Atom| (a.0, (a.1 as i16 - own as i16) as i8);
        let mut atoms: Vec<Atom> = self.atoms.iter().copied().chain(self.atoms.iter().map(up)).collect();
        atoms.sort_unstable();
        let table = |table: u64, high: bool| {
            let at: Vec<usize> = self
                .atoms
                .iter()
                .map(|a| if high { up(a) } else { *a })
                .map(|a| atoms.binary_search(&a).unwrap_or(0))
                .collect();
            (0..1usize << atoms.len()).fold(0u64, |r, v| {
                let old = at.iter().enumerate().fold(0, |o, (i, at)| o | (v >> at & 1) << i);
                r | (table >> old & 1) << v
            })
        };
        let mut parts: Vec<(u64, u64)> = self.parts.iter().map(|p| (p.0 & ones(by), table(p.1, false))).collect();
        // all bits of the value are the same function, so any one of them tells it
        let one = self.parts.iter().find(|p| p.1 != 0 && p.0 != 0).map_or(0, |p| p.1);
        parts.push((ones(own) & !ones(by), table(one, true)));
        parts.retain(|p| p.0 != 0);
        Bits { atoms, parts }
    }

    fn join(f: F, a: &Bits, b: &Bits) -> Option<Bits> {
        let all: BTreeSet<Atom> = a.atoms.iter().chain(&b.atoms).copied().collect();
        if all.len() > MOST_ATOMS {
            return None;
        }
        let atoms: Vec<Atom> = all.into_iter().collect();
        let (x, y) = (a.over(&atoms), b.over(&atoms));
        let mut parts: BTreeMap<u64, u64> = BTreeMap::new();
        for (m, t) in &x {
            for (n, u) in y.iter().filter(|p| p.0 & m != 0) {
                let r = match f {
                    F::And => t & u,
                    F::Or => t | u,
                    _ => t ^ u,
                };
                *parts.entry(r).or_default() |= m & n
            }
        }
        Some(Bits { atoms, parts: parts.into_iter().map(|(t, m)| (m, t)).collect() })
    }

    fn shifted(&self, by: i8, w: u8, rest: u64) -> Bits {
        let atoms = self.atoms.iter().map(|a| (a.0, a.1 + by)).collect();
        let to = |m: u64| if by >= 0 { m >> by } else { m << -by } & ones(w);
        let mut parts: Vec<(u64, u64)> = self.parts.iter().map(|(m, t)| (to(*m), *t)).filter(|p| p.0 != 0).collect();
        if rest != 0 {
            parts.push((rest, 0))
        }
        Bits { atoms, parts }
    }
}

#[derive(Default)]
pub struct Mixed {
    new: FxMap<N, N>,
    /// Parts of sums whose formula was not made shorter.
    raw: Nodes,
    /// Values that are written with their complements, by their forms.
    pub(crate) preferred: Vec<(Rc<Form>, N)>,
    /// Leaves these parts as they are, for a caller that only asks for its roots.
    pub only_roots: bool,
    forms: FxMap<N, Rc<Form>>,
    cost: FxMap<N, u32>,
    /// Complements in a formula.
    turns: FxMap<N, u32>,
    /// Formulas in which no complement was found that could go away, and how deep in another one that was.
    settled: FxMap<N, u32>,
    /// Constants that values were combined with by an exclusive or, usually to decrypt them.
    keys: FxMap<N, Vec<u64>>,
    /// All numbers of the formulas as they came in.
    numbers: FxMap<u64, ()>,
    /// For the lower part of a sum the whole sum, so that both count as the same value.
    whole: FxMap<Form, (N, u64)>,
    sums: FxMap<Rc<Form>, N>,
    emitted: FxMap<Form, N>,
    samples: Vec<[u64; SAMPLES]>,
    /// Formulas whose simplified form had another value, which means that a rule is wrong.
    pub refused: Vec<(N, N)>,
    /// Terms in all forms together.
    held: usize,
    /// What a formula is as a polynomial of another one.
    powers: FxMap<N, Rc<(N, Vec<u64>)>>,
    plans: FxMap<(u64, u8), (u32, Rc<Plan>)>,
    short: FxMap<(Vec<u64>, u8), Option<Rc<short::Sum>>>,
    searched: u64,
}

impl Mixed {
    pub fn all(&mut self, d: &mut Dag, roots: &[N]) -> Vec<N> {
        let cone = d.cone(roots);
        self.numbers.extend(cone.iter().filter_map(|n| d.number(*n)).map(|v| (v, ())));
        // parts that only sums use have no need for a short form of their own
        let mut whole: Nodes = roots.iter().copied().collect();
        for x in cone.iter().map(|n| d.at(*n)).filter(|x| !Mixed::is_linear(d, x)) {
            whole.extend(x.parts())
        }
        for n in cone {
            let whole = !self.only_roots || whole.contains(&n);
            if !self.new.contains_key(&n) || whole && self.raw.contains(&n) {
                if self.full() || d.full() {
                    self.new.insert(n, n);
                    continue;
                }
                self.solved(d, n, whole)
            }
        }
        roots.iter().map(|r| self.new[r]).collect()
    }

    fn is_linear(d: &Dag, x: &Node) -> bool {
        matches!(x.f, F::Add | F::Sub) || x.f == F::Mul && (d.number(x.a).is_some() || d.number(x.b).is_some())
    }

    fn solved(&mut self, d: &mut Dag, n: N, whole: bool) {
        self.raw.remove(&n);
        let x = *d.at(n);
        let linear = Mixed::is_linear(d, &x);
        if linear {
            let m = self.renewed(d, &x);
            let y = *d.at(m);
            if Mixed::is_linear(d, &y) {
                let f = self.form(d, m, 0);
                let own = f.is_atom() && f.atoms().iter().all(|a| *a == (m, 0));
                if !whole && !own && !(x.w > 1 && d.may(m) == 1) {
                    self.power(d, m);
                    self.new.insert(n, m);
                    self.raw.insert(n);
                    return;
                }
                if own {
                    // it is too much for one form, so the parts are what is left to improve
                    for i in x.parts() {
                        if self.raw.contains(&i) {
                            self.solved(d, i, true)
                        }
                    }
                }
            }
        }
        let r = self.one(d, n);
        let mut x = *d.at(r);
        while x.f == F::Cat && d.number(x.a) == Some(0) {
            x = *d.at(x.b)
        }
        if let Some(k) = if x.f == F::Xor { d.number(x.b) } else { None } {
            let l = self.keys.entry(x.a).or_default();
            if l.len() < MOST_KEYS && !l.contains(&k) {
                l.push(k)
            }
        }
        let same = d.val(r) == d.val(n) && self.sample(d, r) == self.sample(d, n);
        if !same {
            self.refused.push((n, r));
            self.forms.remove(&r);
            self.forms.insert(n, Rc::new(Form::atom(n, 0, d.width(n), u64::MAX)));
        }
        self.new.insert(n, if same { r } else { n });
    }

    /// The same operation on what became of its parts.
    fn renewed(&self, d: &mut Dag, x: &Node) -> N {
        // both parts of a rotation stay parts of one value
        if let Some(n) = d.turned(x).and_then(|n| self.new.get(&n)) {
            return d.rol_by(*n, x.c as u8);
        }
        let mut p = [0; 3];
        p.iter_mut().zip(x.parts()).for_each(|(p, i)| *p = self.new[&i]);
        d.with(x, p)
    }

    /// What became of a formula that [`Mixed::all`] has seen.
    pub fn now(&self, n: N) -> Option<N> {
        self.new.get(&n).copied()
    }

    /// All formulas with what became of them. A value in a wider type also counts as the value itself, and
    /// the opposite of a condition as the condition, so that it belongs to the first formula that has it.
    pub fn seen<'a>(&'a self, d: &'a Dag) -> impl Iterator<Item = (N, N)> + 'a {
        let inner = |n: N| {
            let x = d.at(n);
            match x.f {
                F::Cat if d.number(x.a) == Some(0) => Some(x.b),
                F::Xor if x.w == 1 && d.number(x.b) == Some(1) => Some(x.a),
                _ => None,
            }
        };
        self.new.iter().flat_map(move |(a, b)| std::iter::successors(Some(*b), move |n| inner(*n)).map(|b| (*a, b)))
    }

    fn one(&mut self, d: &mut Dag, n: N) -> N {
        let x = *d.at(n);
        if matches!(x.f, F::In | F::Con) {
            return n;
        }
        let m = self.renewed(d, &x);
        if d.number(m).is_some() || self.forms.contains_key(&m) && self.new.get(&m) == Some(&m) {
            return m;
        }
        let m = self.carried(d, m);
        // the new parts can show that this is the opposite of a comparison
        let m = if x.f != F::Xor && d.width(m) == 1 && d.at(m).f == F::Xor { self.comparison(d, m) } else { m };
        let y = *d.at(m);
        let mut best = m;
        match y.f {
            F::Eq => best = self.equal(d, m, y.a, y.b),
            F::Ult => best = self.below(d, m, y.a, y.b),
            F::In | F::Con | F::Table | F::Pick | F::Slt => {}
            F::Cut if d.is_word(m) => {}
            _ => {
                let f = self.form(d, m, 0);
                if f.terms.is_empty() {
                    return d.con(f.c, f.w);
                }
                if f.is_atom() && f.atoms().iter().all(|a| *a == (m, 0)) {
                    return self.power(d, m).map_or(m, |e| self.cheaper(d, m, e));
                }
                let atoms: BTreeSet<N> = f.atoms().iter().map(|a| a.0).collect();
                let least = atoms.iter().map(|n| self.price(d, *n, 0).saturating_add(2)).fold(0, u32::saturating_add);
                // nothing can be shorter than one operation between each two parts
                if self.price(d, m, 0) > least.saturating_sub(2) {
                    let e = self.emit(d, &f);
                    best = self.cheaper(d, m, e);
                    if let Some(e) = self.cases(d, &f) {
                        best = self.cheaper(d, best, e)
                    }
                }
                if let Some(e) = self.power(d, m) {
                    best = self.cheaper(d, best, e);
                    if let Some(p) = self.powers.get(&m).cloned() {
                        self.powers.entry(best).or_insert(p);
                    }
                } else if best != m {
                    best = self.powered(d, best)
                }
                if let Some(r) = if f.w == 1 { self.relation(d, &f) } else { None } {
                    let r = self.comparison(d, r);
                    return self.cheaper(d, r, best);
                }
                if let (1, [(p, s)]) = (f.w, &f.atoms().into_iter().collect::<Vec<_>>()[..]) {
                    if let Some(q) = if *s as u8 + 1 == d.width(*p) { d.sign(*p) } else { None } {
                        let q = self.comparison(d, q);
                        return if f.c & 1 == 1 { d.not(q) } else { q };
                    }
                }
                if f.bits().is_none() {
                    // the same sum can be written in several orders
                    if let Some(n) = self.sums.get(&f).copied() {
                        best = self.cheaper(d, n, best)
                    }
                    self.sums.insert(f.clone(), best);
                }
                if f.w > 8 && f.bits().is_none() {
                    let b = self.bitwise(d, &f);
                    if let ([(n, 0)], [(_, table)]) = (&b.atoms[..], &b.parts[..]) {
                        for w in [8, 16, 32].into_iter().filter(|w| *w < f.w) {
                            let low = f.low(w);
                            if low.bits().is_none() {
                                self.held += 2 * low.terms.len();
                                self.whole.entry(low.not()).or_insert((*n, !table & 3));
                                self.whole.entry(low).or_insert((*n, *table));
                            }
                        }
                    }
                }
                self.forms.entry(best).or_insert(f);
            }
        }
        best
    }

    /// The highest bit of a sum or a difference in a wider type is a comparison.
    fn carried(&mut self, d: &mut Dag, m: N) -> N {
        let y = *d.at(m);
        if y.w > 1 && y.f != F::Cat && d.may(m) == 1 {
            let bit = d.cut(m, 0, 1);
            let new = self.carried(d, bit);
            return if new == bit { m } else { d.zext(new, y.w) };
        }
        if y.f != F::Cut || y.w != 1 {
            return m;
        }
        let (x, k) = (*d.at(y.a), y.b as u8);
        if !matches!(x.f, F::Add | F::Sub) || k < 8 || (d.may(x.a) | d.may(x.b)) >> k != 0 {
            return m;
        }
        let (a, b) = (d.cut(x.a, 0, k), d.cut(x.b, 0, k));
        if x.f == F::Sub {
            return d.ult(a, b);
        }
        match d.number(b) {
            Some(0) => m,
            Some(v) => {
                let least = d.con(v.wrapping_neg(), k);
                let less = d.ult(a, least);
                d.not(less)
            }
            None => {
                let s = d.add(a, b);
                d.ult(s, a)
            }
        }
    }

    /// The formula as a polynomial of one of its parts. Shows that an invertible polynomial was
    /// followed by its inverse.
    fn power(&mut self, d: &mut Dag, m: N) -> Option<N> {
        let y = *d.at(m);
        let w = y.w;
        if w < 2 {
            return None;
        }
        let of = |s: &Self, d: &Dag, n: N| match d.number(n) {
            Some(v) => (0, vec![v]),
            None => s.powers.get(&n).map_or_else(|| (n, vec![0, 1]), |p| (**p).clone()),
        };
        let less = |p: &[u64]| p.iter().map(|c| c.wrapping_neg()).collect::<Vec<u64>>();
        let apart = matches!(y.f, F::Or | F::Xor) && d.may(y.a) & d.may(y.b) == 0;
        let (base, mut p) = match y.f {
            F::Add | F::Sub | F::Mul | F::Or | F::Xor if apart || !matches!(y.f, F::Or | F::Xor) => {
                let ((a, p), (b, q)) = (of(self, d, y.a), of(self, d, y.b));
                if a != b && a != 0 && b != 0 {
                    return None;
                }
                let r = match y.f {
                    F::Mul => short::times(&p, &q, MOST_POWER)?,
                    f => {
                        let q = if f == F::Sub { less(&q) } else { q };
                        let at = |p: &[u64], i: usize| p.get(i).copied().unwrap_or(0);
                        (0..p.len().max(q.len())).map(|i| at(&p, i).wrapping_add(at(&q, i))).collect()
                    }
                };
                (a.max(b), r)
            }
            F::Xor if d.number(y.b) == Some(ones(w)) => {
                let (a, p) = of(self, d, y.a);
                let mut p = less(&p);
                p[0] = p[0].wrapping_sub(1);
                (a, p)
            }
            F::Cat if d.number(y.b).is_some() => {
                let (h, k, m) = (*d.at(y.a), d.val(y.b), ones(y.c as u8));
                if h.f != F::Cut || d.width(h.a) != w {
                    return None;
                }
                let (a, p) = of(self, d, h.a);
                let (mut p, less) = match h.b {
                    0 => (p.iter().map(|c| c << y.c).collect(), 0),
                    // only bits that are known were replaced
                    n if n == y.c && (d.may(h.a) ^ d.must(h.a)) & m == 0 => (p, d.must(h.a) & m),
                    _ => return None,
                };
                p[0] = p[0].wrapping_add(k).wrapping_sub(less);
                (a, p)
            }
            _ => return None,
        };
        if base == 0 || d.width(base) != w {
            return None;
        }
        short::reduce(&mut p, w);
        let mut r = d.con(p[p.len() - 1], w);
        for c in p.iter().rev().skip(1) {
            let c = d.con(*c, w);
            r = d.mul(r, base);
            r = d.add(r, c)
        }
        let p = Rc::new((base, p));
        self.held += p.1.len();
        self.powers.insert(m, p.clone());
        if d.number(r).is_none() && r != base {
            self.powers.entry(r).or_insert(p);
        }
        Some(r)
    }

    /// The same for a formula whose parts are new.
    fn powered(&mut self, d: &mut Dag, n: N) -> N {
        let cone = d.cone(&[n]);
        if cone.len() > MOST_NEW || d.width(n) < 2 {
            return n;
        }
        let mut last = None;
        for i in cone {
            last = if self.powers.contains_key(&i) { None } else { self.power(d, i) }
        }
        last.map_or(n, |e| self.cheaper(d, n, e))
    }

    /// A choice between two shorter formulas, if a bit is part of the form.
    fn cases(&mut self, d: &mut Dag, f: &Form) -> Option<N> {
        if f.w == 1 {
            return None;
        }
        let mut best: Option<N> = None;
        let bits: BTreeSet<N> = f
            .atoms()
            .iter()
            .filter_map(|(n, s)| {
                let x = d.at(*n);
                match x.f {
                    _ if *s != 0 => None,
                    F::Sext if x.b == 1 => Some(x.a),
                    _ => (x.w == 1).then_some(*n),
                }
            })
            .collect();
        for bit in bits.into_iter().take(3) {
            let all = d.sext(bit, f.w);
            let (yes, no) = (f.decided(bit, all, true), f.decided(bit, all, false));
            let (yes, no) = (self.emit(d, &yes), self.emit(d, &no));
            let n = d.pick(bit, yes, no);
            best = Some(best.map_or(n, |b| self.cheaper(d, b, n)))
        }
        best
    }

    /// Formulas that are parts of a form, each with its own form and the zeros that its factor needs,
    /// because the form of a narrower one is only right for its own bits.
    fn wholes(&self, d: &Dag, f: &Form) -> Vec<(N, Rc<Form>, u32)> {
        let mut all = vec![];
        for (n, _) in f.atoms().into_iter().filter(|a| a.1 == 0 && (2..=f.w).contains(&d.width(a.0))) {
            let own = d.width(n);
            let Some(g) = self.forms.get(&n).filter(|g| !g.is_atom() && g.terms.len() <= MOST_SIDES) else { continue };
            if own == f.w {
                all.push((n, g.clone(), 0))
            } else if f.factor(n).is_some_and(|c| c != 0 && c.trailing_zeros() >= (f.w - own) as u32) {
                let wide = |c: u64| nearest(c, own) & ones(f.w);
                let terms = g.terms.iter().map(|(m, c)| (m.clone(), wide(*c))).collect();
                all.push((n, Rc::new(Form { w: f.w, c: wide(g.c), terms }.tidy()), (f.w - own) as u32))
            }
        }
        all.truncate(MOST_WHOLE);
        all
    }

    /// A mask of equal bits counts as a number times its bit, wherever that leaves fewer terms.
    fn single_bits(&self, d: &Dag, f: Form) -> Form {
        let bit = |x: &Conj| {
            let ([(n, 0)], true) = (&x.of[..], x.mask.count_ones() > 0) else { return None };
            let x = d.at(*n);
            let g = self.forms.get(&x.a).filter(|_| x.f == F::Sext && x.b == 1)?;
            match g.terms.first_key_value() {
                Some((m, 1)) if g.terms.len() == 1 && g.c == 0 && m.len() == 1 && m[0].mask == 1 => Some(m[0].clone()),
                _ => None,
            }
        };
        let own: BTreeSet<Conj> = f.terms.keys().flatten().filter_map(bit).collect();
        if own.is_empty() {
            return f;
        }
        let mut new = Form::con(f.w, f.c);
        for (m, c) in &f.terms {
            let (mut m, mut c) = (m.clone(), *c);
            for x in &mut m {
                if let Some(b) = bit(x) {
                    c = c.wrapping_mul(x.mask);
                    *x = b
                } else if let ([(n, s)], true) = (&x.of[..], x.mask.is_power_of_two()) {
                    let at = x.mask.trailing_zeros();
                    if let Some(b) = own.iter().find(|b| b.of == [(*n, s.saturating_add(at as i8))]) {
                        c = c.wrapping_shl(at);
                        *x = b.clone()
                    }
                }
            }
            let e = new.terms.entry(m).or_default();
            *e = e.wrapping_add(c)
        }
        let new = new.tidy();
        if (new.terms.len(), new.products()) < (f.terms.len(), f.products()) {
            new
        } else {
            f
        }
    }

    /// The lowest bit of a sum is the exclusive or of the lowest bits of its parts. Terms of which only
    /// that bit counts get it from there.
    fn lowest(&self, f: Form) -> Form {
        let sum = |a: &Atom| self.forms.get(&a.0).filter(|g| a.1 == 0 && g.w > 1 && g.bits().is_none());
        let single = |t: &(&Vec<Conj>, &u64)| t.0.len() == 1 && t.0[0].mask & 1 == 1;
        let mut new: Option<Form> = None;
        for (m, c) in f.terms.iter().filter(single).filter(|t| t.0[0].of.iter().any(|a| sum(a).is_some())) {
            let mut all = Bits { atoms: vec![], parts: vec![(1, 1)] };
            let joined = m[0].of.iter().try_for_each(|a| {
                let one = match sum(a) {
                    Some(g) => g.low(1).bits()?,
                    None => Bits { atoms: vec![*a], parts: vec![(1, 2)] },
                };
                all = Bits::join(F::And, &all, &one)?;
                Some(())
            });
            if joined.is_none() {
                continue;
            }
            let alone = m[0].mask == 1;
            let c = if alone {
                // what the bit counts as a part of the whole sum stays there
                let others = f.terms.iter().filter(|t| t.0.len() == 1 && t.0[0].of == m[0].of && t.0[0].mask != 1);
                let own = others.max_by_key(|t| t.0[0].mask.count_ones()).map_or(0, |t| *t.1);
                c.wrapping_sub(own) & ones(f.w)
            } else {
                // the highest bit of a factor has an effect on the lowest bit alone
                1 << (f.w - 1)
            };
            if c == 0 {
                continue;
            }
            let own = Form { w: f.w, c: 0, terms: BTreeMap::from([(vec![Conj { mask: 1, ..m[0].clone() }], 1)]) };
            let old = new.as_ref().unwrap_or(&f);
            let r = old.add(&own, c.wrapping_neg()).add(&all.form(f.w), c);
            if alone || r.terms.len() < old.terms.len() {
                new = Some(r)
            }
        }
        new.unwrap_or(f)
    }

    /// A formula can be there as one part or as the sum that it is. Takes what leaves fewer terms.
    fn settle(&mut self, d: &Dag, f: Form) -> Form {
        let mut best = self.lowest(self.single_bits(d, f));
        for _ in 0..4 {
            let all = self.wholes(d, &best);
            if all.is_empty() || best.terms.is_empty() {
                break;
            }
            let mut next: Option<Form> = None;
            let mut open = best.clone();
            let size = |f: &Form| (f.terms.len(), f.products());
            let before = size(&best);
            let mut offer = |g: &Form| {
                if size(g) < next.as_ref().map_or(before, size) {
                    next = Some(g.clone())
                }
            };
            for (n, g, zeros) in &all {
                let own = Form::atom(*n, 0, best.w, u64::MAX);
                if let Some(c) = open.factor(*n).filter(|c| *c != 0) {
                    open = open.add(&own, c.wrapping_neg()).add(g, c);
                    offer(&open)
                }
                if let Some(c) = best.factor(*n).filter(|c| *c != 0 && all.len() > 1) {
                    offer(&best.add(&own, c.wrapping_neg()).add(g, c))
                }
                let Some((m, q)) = g.terms.iter().find(|t| t.1 & 1 == 1) else { continue };
                let there = best.terms.iter().find(|t| match &m[..] {
                    [x] => t.0.len() == 1 && t.0[0].of == x.of,
                    _ => t.0 == m,
                });
                if let Some((_, c)) = there {
                    let c = c.wrapping_mul(inverse(*q));
                    if c.trailing_zeros() >= *zeros {
                        offer(&best.add(g, c.wrapping_neg()).add(&own, c))
                    }
                }
            }
            match next {
                Some(n) => best = n,
                None => break,
            }
        }
        best
    }

    /// A new comparison, or its opposite, in the same form as all others.
    fn comparison(&mut self, d: &mut Dag, n: N) -> N {
        let x = *d.at(n);
        let not = x.f == F::Xor && d.number(x.b) == Some(1);
        let (q, x) = if not { (x.a, *d.at(x.a)) } else { (n, x) };
        let q = match x.f {
            F::Eq => self.equal(d, q, x.a, x.b),
            F::Ult => self.below(d, q, x.a, x.b),
            _ => q,
        };
        if not {
            d.not(q)
        } else {
            q
        }
    }

    /// Orders comparisons that say the same. `a < b` is also `~b < ~a`, and with an encrypted value nothing but
    /// the size of the numbers in this run tells which one was meant.
    fn rank(&mut self, d: &Dag, n: N) -> (u32, bool, usize, u64) {
        let price = self.price(d, n, 0);
        let x = d.at(n);
        let x = if x.f == F::Xor && x.w == 1 && d.number(x.b) == Some(1) { d.at(x.a) } else { x };
        if !matches!(x.f, F::Ult | F::Slt) {
            // `x + 7 == 5` is also `~x - 7 == ~5`, and the program has the numbers of only one of them
            let strange = |n: &N| d.number(*n).is_some_and(|v| !self.numbers.contains_key(&v));
            let more = if price <= MOST_RANKED { d.cone(&[n]).iter().filter(|n| strange(n)).count() } else { 0 };
            return (price, false, self.turns(d, n, 0) as usize, more as u64);
        }
        let not = |n: N| d.at(n).f == F::Xor && d.number(d.at(n).b) == Some(ones(d.width(n)));
        let sides = [x.a, x.b];
        (price, x.f == F::Slt, sides.iter().filter(|s| not(**s)).count(), d.val(x.a).saturating_add(d.val(x.b)))
    }

    fn cheaper(&mut self, d: &Dag, a: N, b: N) -> N {
        if self.length(d, b) < self.length(d, a) {
            b
        } else {
            a
        }
    }

    /// The price, then the complements in a formula, which cost nothing but are more to read.
    fn length(&mut self, d: &Dag, n: N) -> (u32, u32) {
        (self.price(d, n, 0), self.turns(d, n, 0))
    }

    fn turns(&mut self, d: &Dag, n: N, deep: u32) -> u32 {
        if let Some(c) = self.turns.get(&n) {
            return *c;
        }
        if deep > DEEP {
            return 0;
        }
        let x = *d.at(n);
        let own = (x.w > 1 && x.f == F::Xor && d.number(x.b) == Some(ones(x.w))) as u32;
        let c = match d.turned(&x) {
            Some(n) => self.turns(d, n, deep + 1),
            None => x.parts().fold(own, |s, p| s.saturating_add(self.turns(d, p, deep + 1))),
        };
        self.turns.insert(n, c);
        c
    }

    /// What an operation costs without its parts.
    pub(crate) fn own_price(&self, d: &Dag, x: &Node) -> u32 {
        match x.f {
            F::Xor if d.number(x.b) == Some(ones(x.w)) => 0,
            // where only the roots matter, another width is no step for a reader
            F::Cut if self.only_roots && x.b == 0 && x.w > 1 => 0,
            // parts of two values are shifted and combined
            F::Cat if d.number(x.a).is_none() && d.number(x.b).is_none() && !d.is_rotation(x) => 3,
            F::In | F::Con | F::Cut | F::Cat | F::Sext => 1,
            F::Mul => 3,
            // `x + 5` is easier to read than `5 - x`
            F::Sub if d.number(x.a).is_some_and(|v| v != 0) => 3,
            _ => 2,
        }
    }

    pub fn price(&mut self, d: &Dag, n: N, deep: u32) -> u32 {
        if let Some(c) = self.cost.get(&n) {
            return *c;
        }
        let x = *d.at(n);
        let own = self.own_price(d, &x);
        let c = if deep > DEEP {
            1 << 20
        } else if let Some(n) = d.turned(&x) {
            // the value that is rotated is there once
            self.price(d, n, deep + 1).saturating_add(own + 1)
        } else {
            x.parts().fold(own, |s, p| s.saturating_add(self.price(d, p, deep + 1)))
        };
        self.cost.insert(n, c);
        c
    }

    fn form(&mut self, d: &mut Dag, n: N, deep: u32) -> Rc<Form> {
        if let Some(f) = self.forms.get(&n) {
            return f.clone();
        }
        let x = *d.at(n);
        // bits that are always the same are numbers
        let (open, must) = (d.open(n), d.must(n));
        let own = |w: u8| Form { c: must, ..Form::atom(n, 0, w, open) }.tidy();
        let f = if deep > DEEP || self.full() { None } else { self.made(d, n, deep) };
        let f = Rc::new(f.filter(|f| f.terms.len() <= MOST_TERMS).unwrap_or_else(|| own(x.w)));
        self.held += 1 + f.terms.len();
        self.forms.insert(n, f.clone());
        f
    }

    /// Values of a formula for some random inputs.
    pub(crate) fn sample(&mut self, d: &Dag, n: N) -> [u64; SAMPLES] {
        for i in self.samples.len()..=n as usize {
            let x = d.at(i as N);
            let part = |k: u32, j: usize| self.samples.get(k as usize).map_or(0, |s| s[j]);
            let v = std::array::from_fn(|j| match x.f {
                F::In => {
                    let v = (x.a as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(13 * j as u32 + 7);
                    v >> (64 - x.w) & d.may(i as N) | d.must(i as N)
                }
                F::Con => d.val(i as N),
                _ => d.calc(x, part(x.a, j), part(x.b, j), part(x.c, j)),
            });
            self.samples.push(v)
        }
        self.samples[n as usize]
    }

    /// Whether the memory for simplifications is used up. Everything after that stays as it was.
    pub fn full(&self) -> bool {
        self.held > MOST_HELD
    }

    /// One formula for all sums that are equal.
    pub(crate) fn same_sum(&mut self, d: &mut Dag, n: N) -> N {
        let f = self.form(d, n, 0);
        if f.terms.is_empty() || f.bits().is_some() {
            return self.emit(d, &f);
        }
        *self.sums.entry(f).or_insert(n)
    }

    fn made(&mut self, d: &mut Dag, n: N, deep: u32) -> Option<Form> {
        let x = *d.at(n);
        let w = x.w;
        let part = |s: &mut Self, d: &mut Dag, n: N| s.form(d, n, deep + 1);
        Some(match x.f {
            F::Con => Form::con(w, d.val(n)),
            F::And | F::Or | F::Xor => {
                let (a, b) = (part(self, d, x.a), part(self, d, x.b));
                // carries out of the highest bit of a mask are not seen
                let top = d.number(x.b).filter(|_| x.f == F::And).map_or(w, |k| 64 - k.leading_zeros() as u8);
                let below = if top == 0 || top == w || a.bits().is_some() { None } else { a.low(top).bits() };
                let a = below.unwrap_or_else(|| self.bitwise(d, &a));
                let b = self.bitwise(d, &b);
                let r = match Bits::join(x.f, &a, &b) {
                    Some(r) => r,
                    None => {
                        // too many parts at once: the larger side becomes a part of its own
                        let one = |n: N| Bits { atoms: vec![(n, 0)], parts: vec![(ones(w), 2)] };
                        let (a, b) = if a.atoms.len() >= b.atoms.len() { (one(x.a), b) } else { (a, one(x.b)) };
                        Bits::join(x.f, &a, &b)?
                    }
                };
                r.form(w)
            }
            F::Add | F::Sub => {
                let r = part(self, d, x.a).add(&*part(self, d, x.b), if x.f == F::Add { 1 } else { u64::MAX });
                self.settle(d, r)
            }
            F::Mul => {
                let (a, b) = (part(self, d, x.a), part(self, d, x.b));
                let r = match (a.choice(d), b.choice(d)) {
                    (Some(c), _) if !b.terms.is_empty() => self.chosen(d, c, &b),
                    (_, Some(c)) if !a.terms.is_empty() => self.chosen(d, c, &a),
                    _ => a.mul(&b)?,
                };
                self.settle(d, r)
            }
            F::Cat => {
                let (h, l) = (part(self, d, x.a), part(self, d, x.b));
                let wl = x.c as u8;
                let l = self.bitwise(d, &l).shifted(0, w, ones(w) & !ones(wl)).form(w);
                h.above_zeros(wl).add(&l, 1)
            }
            F::Cut if d.is_word(n) => return None,
            F::Cut => {
                let mut a = part(self, d, x.a);
                let mut lo = x.b;
                if lo > 0 && a.bits().is_none() {
                    // zeros below a sum have nothing to do with the rest of it
                    let zeros = a.terms.values().map(|c| c.trailing_zeros()).min().unwrap_or(0);
                    let by = zeros.min(lo) as u8;
                    lo -= by as u32;
                    if by > 0 {
                        let terms = a.terms.iter().map(|(m, c)| (m.clone(), nearest(c >> by, a.w - by))).collect();
                        a = Rc::new(Form { w: a.w, c: a.c >> by, terms }.tidy().low(a.w - by))
                    }
                }
                if lo == 0 {
                    let low = a.low(w);
                    if low.bits().is_none() {
                        // the lower part of a sum and the rest of it are parts of one value
                        let b = self.bitwise(d, &a);
                        if let ([(n, 0)], [(_, table)]) = (&b.atoms[..], &b.parts[..]) {
                            self.whole.entry(low.not()).or_insert((*n, !table & 3));
                            self.whole.entry(low.clone()).or_insert((*n, *table));
                        }
                    }
                    return Some(low);
                }
                let top = lo as u8 + w;
                if a.bits().is_none() && top < a.w {
                    if let Some(b) = a.low(top).bits() {
                        return Some(b.shifted(lo as i8, w, 0).form(w));
                    }
                }
                self.bitwise(d, &a).shifted(lo as i8, w, 0).form(w)
            }
            F::Pick if d.number(x.b).is_some() && d.number(x.c).is_some() => {
                let (yes, no) = (d.val(x.b), d.val(x.c));
                let a = part(self, d, x.a);
                let a = self.bitwise(d, &a).shifted(0, w, ones(w) & !1).form(w);
                Form::con(w, no).add(&a, yes.wrapping_sub(no))
            }
            F::Pick => {
                let (a, b) = (part(self, d, x.b).bits()?, part(self, d, x.c).bits()?);
                let all = self.mask_of(d, x.a, w);
                let mask = |table: u64| Bits { atoms: vec![(all, 0)], parts: vec![(ones(w), table)] };
                let (a, b) = (Bits::join(F::And, &mask(2), &a)?, Bits::join(F::And, &mask(1), &b)?);
                Bits::join(F::Or, &a, &b)?.form(w)
            }
            F::Sext if x.b == 1 => {
                let a = part(self, d, x.a);
                let a = self.bitwise(d, &a).shifted(0, w, ones(w) & !1).form(w);
                Form::con(w, 0).add(&a, u64::MAX)
            }
            _ => return None,
        })
    }

    /// One of two multiples of a form.
    fn chosen(&mut self, d: &mut Dag, (bit, yes, no): (N, u64, u64), f: &Form) -> Form {
        let all = self.mask_of(d, bit, f.w);
        f.times(no).add(&f.gated(all), yes.wrapping_sub(no))
    }

    fn mask_of(&mut self, d: &mut Dag, bit: N, w: u8) -> N {
        let all = d.sext(bit, w);
        self.form(d, all, 0);
        all
    }

    /// A form without carries, if necessary with the whole formula as its only atom. A formula and
    /// its complement get the same atom.
    fn bitwise(&mut self, d: &mut Dag, f: &Form) -> Bits {
        if let Some(b) = f.bits() {
            return b;
        }
        if let Some((n, table)) = self.whole.get(f) {
            return Bits { atoms: vec![(*n, 0)], parts: vec![(ones(f.w), *table)] };
        }
        // a sum that was shifted is known by the sum
        let by = f.terms.values().fold(f.c, |a, c| a | c).trailing_zeros() as u8;
        if (1..f.w).contains(&by) {
            let w = f.w - by;
            let terms = f.terms.iter().map(|(m, c)| (m.clone(), nearest(c >> by, w) & ones(w))).collect();
            let g = Form { w, c: f.c >> by, terms }.tidy();
            if let Some((n, table)) = self.whole.get(&g) {
                let inner = Bits { atoms: vec![(*n, 0)], parts: vec![(ones(w), *table)] };
                return inner.shifted(-(by as i8), f.w, ones(by));
            }
        }
        if let Some((bit, yes, no)) = f.choice(d) {
            let all = self.mask_of(d, bit, f.w);
            let parts = [(yes & no, 3), (yes & !no, 2), (!yes & no, 1), (!(yes | no) & ones(f.w), 0)];
            return Bits { atoms: vec![(all, 0)], parts: parts.into_iter().filter(|p| p.0 != 0).collect() };
        }
        let g = f.not();
        let (mut a, mut b) = (self.emit(d, f), self.emit(d, &g));
        // the formula it came from can be shorter than what its form says
        if let Some(n) = self.sums.get(f).copied() {
            a = self.cheaper(d, a, n)
        }
        if let Some(n) = self.sums.get(&g).copied() {
            b = self.cheaper(d, b, n)
        }
        if let Some(n) = self.unturned(d, a, 0) {
            b = self.cheaper(d, b, n)
        }
        if let Some(n) = self.unturned(d, b, 0) {
            a = self.cheaper(d, a, n)
        }
        self.forms.entry(a).or_insert_with(|| Rc::new(f.clone()));
        self.forms.entry(b).or_insert_with(|| Rc::new(g));
        // of a sum and its complement exactly one has a negative constant, whichever of them comes first
        let minus = f.c >> (f.w - 1) & 1 == 1;
        let swap = (self.length(d, b), !minus) < (self.length(d, a), minus);
        Bits { atoms: vec![(if swap { b } else { a }, 0)], parts: vec![(ones(f.w), if swap { 1 } else { 2 })] }
    }

    fn aligned(d: &mut Dag, a: Atom, w: u8) -> N {
        let (n, s) = a;
        let own = d.width(n);
        if s < 0 {
            let up = -s as u8;
            if up >= w {
                return d.con(0, w);
            }
            let low = own.min(w - up);
            let (x, z) = (d.part(n, 0, low), d.con(0, up));
            let x = d.cat(x, z);
            return d.zext(x, w);
        }
        if s as u8 >= own {
            return d.con(0, w);
        }
        let x = d.part(n, s as u8, w.min(own - s as u8));
        d.zext(x, w)
    }

    fn conj(d: &mut Dag, x: &Conj, w: u8) -> N {
        let all = d.con(x.mask, w);
        let r = x.of.iter().fold(0, |r, a| {
            let n = Mixed::aligned(d, *a, w);
            if r == 0 {
                n
            } else {
                d.and(r, n)
            }
        });
        d.and(r, all)
    }

    fn emit(&mut self, d: &mut Dag, f: &Form) -> N {
        if f.terms.is_empty() {
            return d.con(f.c, f.w);
        }
        if let Some(n) = f.bits().and_then(|b| self.emit_bits(d, &b, f.w)) {
            return n;
        }
        if let Some((bit, yes, no)) = f.choice(d) {
            let (yes, no) = (d.con(yes, f.w), d.con(no, f.w));
            return d.pick(bit, yes, no);
        }
        if let Some(n) = self.emitted.get(f) {
            return *n;
        }
        let n = self.emit_sum(d, f);
        self.held += f.terms.len();
        self.emitted.insert(f.clone(), n);
        n
    }

    /// Pairs of sums of which each is the complement of the other.
    pub(crate) fn complements(&mut self, d: &mut Dag, sums: &[N]) -> Vec<(N, N)> {
        let mut by: FxMap<Form, N> = FxMap::default();
        let mut pairs = vec![];
        for n in sums {
            let f = self.form(d, *n, 0);
            if f.w == 1 || f.is_atom() || f.bits().is_some() {
                continue;
            }
            if let Some(m) = by.get(&f.not()) {
                pairs.push((*m, *n))
            }
            by.entry((*f).clone()).or_insert(*n);
        }
        pairs
    }

    pub(crate) fn prefer(&mut self, d: &mut Dag, from: N, to: N) {
        let f = self.form(d, from, 0);
        self.preferred.push((f, to))
    }

    /// The formula with complements that are preferred, if there are any in it.
    pub(crate) fn other_side(&mut self, d: &mut Dag, n: N) -> Option<N> {
        let b = self.form(d, n, 0).bits()?;
        let has = b.atoms.iter().any(|a| {
            let f = self.form(d, a.0, 0);
            self.preferred.iter().any(|p| p.0 == f || p.1 == a.0)
        });
        if has {
            self.emit_bits(d, &b, d.width(n))
        } else {
            None
        }
    }

    /// The same function of complements that are preferred.
    fn turned_to(&mut self, d: &mut Dag, b: &Bits) -> Option<Bits> {
        let mut new: Vec<(Atom, bool)> = vec![];
        for a in &b.atoms {
            let f = self.form(d, a.0, 0);
            let to = self.preferred.iter().find(|p| p.0 == f).map(|p| p.1);
            new.push(((to.unwrap_or(a.0), a.1), to.is_some()))
        }
        if new.iter().all(|x| !x.1) {
            return None;
        }
        let mut order: Vec<usize> = (0..new.len()).collect();
        order.sort_by_key(|i| new[*i].0);
        let atoms: Vec<Atom> = order.iter().map(|i| new[*i].0).collect();
        if atoms.windows(2).any(|p| p[0] == p[1]) {
            return None;
        }
        let table = |table: u64| {
            (0..1usize << atoms.len()).fold(0, |r, v| {
                let bit = |(to, from): (usize, &usize)| (v >> to & 1 ^ new[*from].1 as usize) << from;
                r | (table >> order.iter().enumerate().map(bit).sum::<usize>() & 1) << v
            })
        };
        let parts = b.parts.iter().map(|p| (p.0, table(p.1))).collect();
        Some(Bits { atoms, parts })
    }

    fn emit_bits(&mut self, d: &mut Dag, b: &Bits, w: u8) -> Option<N> {
        let other = if self.preferred.is_empty() { None } else { self.turned_to(d, b) };
        let b = other.as_ref().unwrap_or(b);
        let t = b.atoms.len();
        let chosen = b.atoms.iter().position(|a| {
            let x = d.at(a.0);
            x.f == F::Sext && x.b == 1
        });
        if let Some(i) = chosen {
            // a mask of equal bits selects between two formulas
            let side = |on: bool| {
                let atoms: Vec<Atom> = b.atoms.iter().enumerate().filter(|x| x.0 != i).map(|x| *x.1).collect();
                let one = |table: u64| {
                    (0..1usize << (t - 1)).fold(0, |r, v| {
                        let whole = v & ((1 << i) - 1) | (v >> i) << (i + 1) | (on as usize) << i;
                        r | (table >> whole & 1) << v
                    })
                };
                Bits { atoms, parts: b.parts.iter().map(|p| (p.0, one(p.1))).collect() }
            };
            let bit = d.at(b.atoms[i].0).a;
            let (yes, no) = (self.emit_bits(d, &side(true), w)?, self.emit_bits(d, &side(false), w)?);
            return Some(d.pick(bit, yes, no));
        }
        if let Some(n) = self.emit_rotated(d, b, w) {
            return Some(n);
        }
        if let Some(n) = Mixed::narrowed(d, b, w).and_then(|b| self.emit_rotated(d, &b, w)) {
            return Some(n);
        }
        let nodes: Vec<N> = b.atoms.iter().map(|a| Mixed::aligned(d, *a, w)).collect();
        let all = table_of(t);
        if let ([(mask, 1)], [n]) = (&b.parts[..], &nodes[..]) {
            if *mask == ones(w) {
                return Some(self.opposite(d, *n));
            }
        }
        if let Some(n) = self.emit_everywhere(d, b, &nodes, w) {
            return Some(n);
        }
        // zeros that are shifted in fit to a value or to its complement
        let of: Vec<N> = b.atoms.iter().map(|a| a.0).collect::<BTreeSet<N>>().into_iter().collect();
        if b.atoms.iter().any(|a| a.1 != 0) && of.len() <= MOST_TURNED {
            let mut best: Option<N> = None;
            for set in 1..1usize << of.len() {
                let turned = |a: &Atom| of.iter().position(|n| *n == a.0).is_some_and(|i| set >> i & 1 == 1);
                let by = b.atoms.iter().enumerate().fold(0, |by, (i, a)| by | (turned(a) as usize) << i);
                let flip = |table: u64| (0..1usize << b.atoms.len()).fold(0, |r, v| r | (table >> (v ^ by) & 1) << v);
                let c =
                    Bits { atoms: b.atoms.clone(), parts: b.parts.iter().map(|p| (p.0, flip(p.1 & all))).collect() };
                let mut nodes = vec![];
                for a in &b.atoms {
                    let n = if turned(a) { self.opposite(d, a.0) } else { a.0 };
                    nodes.push(Mixed::aligned(d, (n, a.1), w))
                }
                if let Some(n) = self.emit_everywhere(d, &c, &nodes, w) {
                    best = Some(best.map_or(n, |b| self.cheaper(d, b, n)))
                }
            }
            if best.is_some() {
                return best;
            }
        }
        if t <= 3 {
            if let Some(n) = self.emit_turned(d, b, &nodes, w) {
                return Some(n);
            }
        }
        let cut = self.emit_cut(d, b, &nodes, w);
        // a function and its complement share an expression, the difference is a constant
        let mut groups: BTreeMap<u64, (u64, u64)> = BTreeMap::new();
        let mut flip = 0;
        for (mask, table) in &b.parts {
            let table = table & all;
            if table == 0 || table == all {
                flip |= if table == 0 { 0 } else { *mask };
                continue;
            }
            let less = (self.table_cost(table, t), table) < (self.table_cost(!table & all, t), !table & all);
            let e = groups.entry(if less { table } else { !table & all }).or_default();
            e.0 |= mask;
            e.1 |= if less { 0 } else { *mask }
        }
        if let [(table, (mask, turned))] = groups.iter().map(|g| (*g.0, *g.1)).collect::<Vec<_>>()[..] {
            let n = self.truth(d, &nodes, table, w);
            let n = Mixed::masked(d, n, mask, flip | turned, w);
            return Some(cut.map_or(n, |c| self.cheaper(d, n, c)));
        }
        // all complements together at the end, or each one where it is
        let (mut r, mut each, fixed) = (d.con(0, w), d.con(flip, w), flip);
        for (table, (mask, turned)) in groups {
            let n = self.truth(d, &nodes, table, w);
            let m = d.con(mask, w);
            let k = d.con(if turned == mask { u64::MAX } else { turned }, w);
            let own = d.xor(n, k);
            let (n, own) = (d.and(n, m), d.and(own, m));
            flip |= turned;
            (r, each) = (d.or(r, n), d.or(each, own))
        }
        let k = d.con(flip, w);
        let r = d.xor(r, k);
        let r = if flip == fixed { r } else { self.cheaper(d, r, each) };
        Some(cut.map_or(r, |c| self.cheaper(d, r, c)))
    }

    /// The bits as one function of these nodes, if there is one.
    fn emit_everywhere(&mut self, d: &mut Dag, b: &Bits, nodes: &[N], w: u8) -> Option<N> {
        if let Some(table) = b.everywhere(d, nodes, w) {
            return Some(self.truth(d, nodes, table, w));
        }
        // bits of an input above those that matter can be in the way
        let mut short = nodes.to_vec();
        for (i, n) in short.iter_mut().enumerate() {
            let most = ones(w) & below(b.needs(i));
            if d.may(*n) & !most != 0 {
                *n = if most == 0 { d.con(0, w) } else { d.cut(*n, 0, most.count_ones() as u8) };
                *n = d.zext(*n, w)
            }
        }
        let table = b.everywhere(d, &short, w).filter(|_| short != nodes)?;
        Some(self.truth(d, &short, table, w))
    }

    /// The complement of a formula that has a complement in it, which goes away.
    fn unturned(&mut self, d: &mut Dag, n: N, deep: u32) -> Option<N> {
        let x = *d.at(n);
        // a value that is used twice in each step of a long calculation has too many paths to follow all of them
        if deep > DEEP || self.settled.get(&n).is_some_and(|at| *at <= deep) {
            return None;
        }
        let new = match x.f {
            F::Xor if d.number(x.b) == Some(ones(x.w)) => Some(x.a),
            // ~(~p - q) is p + q, and ~(~p + q) is p - q
            F::Sub => self.unturned(d, x.a, deep + 1).map(|p| d.add(p, x.b)),
            F::Add | F::Xor => {
                let both = match self.unturned(d, x.a, deep + 1) {
                    Some(p) => Some((p, x.b)),
                    None => self.unturned(d, x.b, deep + 1).map(|p| (p, x.a)),
                };
                both.map(|(p, q)| if x.f == F::Add { d.sub(p, q) } else { d.xor(p, q) })
            }
            _ => return None,
        };
        if new.is_none() {
            self.settled.insert(n, deep);
        }
        new
    }

    /// The complement of a formula, for a sum another sum.
    fn opposite(&mut self, d: &mut Dag, n: N) -> N {
        let not = d.not(n);
        let f = self.form(d, n, 0);
        if f.is_atom() || f.bits().is_some() {
            return not;
        }
        let g = f.not();
        // one that was there before is likely to have a value
        if let Some(n) = self.sums.get(&g) {
            return *n;
        }
        let mut e = self.emit(d, &g);
        if let Some(n) = self.unturned(d, n, 0) {
            e = self.cheaper(d, e, n)
        }
        self.forms.entry(e).or_insert_with(|| Rc::new(g));
        self.cheaper(d, not, e)
    }

    fn planned(&mut self, table: u64, parts: usize) -> (u32, Rc<Plan>) {
        self.plans.entry((table, parts as u8)).or_insert_with(|| plan(table, parts)).clone()
    }

    fn table_cost(&mut self, table: u64, parts: usize) -> u32 {
        if parts <= 3 {
            shortest()[wide3(table, parts)].cost as u32
        } else {
            self.planned(table, parts).0
        }
    }

    /// The formula with this truth table over the nodes.
    pub(crate) fn truth(&mut self, d: &mut Dag, nodes: &[N], table: u64, w: u8) -> N {
        if nodes.len() <= 3 {
            return Mixed::emit_truth(d, nodes, wide3(table, nodes.len()), w);
        }
        let p = self.planned(table, nodes.len()).1;
        Mixed::carry_out(d, nodes, &p, w)
    }

    fn carry_out(d: &mut Dag, nodes: &[N], p: &Plan, w: u8) -> N {
        match p {
            Plan::Zero => d.con(0, w),
            Plan::All => d.con(u64::MAX, w),
            Plan::Part(i) => nodes[*i],
            Plan::Two(f, a, b) => {
                let (a, b) = (Mixed::carry_out(d, nodes, a, w), Mixed::carry_out(d, nodes, b, w));
                d.bits(*f, a, b)
            }
        }
    }

    fn known(&self, n: N) -> &[u64] {
        self.keys.get(&n).map_or(&[], |k| k)
    }

    /// The same with parts of values that are as wide as a rotation of them would be.
    fn narrowed(d: &mut Dag, b: &Bits, w: u8) -> Option<Bits> {
        let mut places: BTreeMap<N, BTreeMap<i8, u64>> = BTreeMap::new();
        for (i, a) in b.atoms.iter().enumerate() {
            places.entry(a.0).or_default().insert(a.1, b.needs(i));
        }
        let mut own = None;
        // how far it is turned, as far as the bits that matter tell
        let (mut least, mut most) = (1, i8::MAX);
        for at in places.values() {
            let [(low, high), (up, down)] = at.iter().map(|x| (*x.0, *x.1)).collect::<Vec<_>>()[..] else {
                return None;
            };
            let k = up as i32 - low as i32;
            if !matches!(k, 8 | 16 | 32) || k > w as i32 || own.is_some_and(|o| o != k) || high == 0 || down == 0 {
                return None;
            }
            own = Some(k);
            least = least.max(64 - down.leading_zeros() as i8).max(-low);
            most = most.min(high.trailing_zeros() as i8).min(k as i8 - 1)
        }
        let own = own?;
        let fits =
            |by: i8| places.iter().all(|(n, at)| (by + at.keys().next().unwrap()) as i32 + own <= d.width(*n) as i32);
        let whole = |by: &i8| places.values().all(|at| (by + at.keys().next().unwrap()) % 8 == 0);
        let by = (least..=most).filter(|by| fits(*by)).max_by_key(|by| (whole(by), -by))?;
        if places.keys().all(|n| d.width(*n) as i32 == own) {
            return None;
        }
        let mut atoms = vec![];
        for (n, s) in &b.atoms {
            let lo = by + places[n].keys().next().unwrap();
            atoms.push((d.part(*n, lo as u8, own as u8), s - lo))
        }
        // the atoms of a function are in order
        let mut order: Vec<usize> = (0..atoms.len()).collect();
        order.sort_by_key(|i| atoms[*i]);
        let turned = |t: u64| {
            (0..1usize << atoms.len()).fold(0, |r, v| {
                let old = order.iter().enumerate().fold(0, |o, (new, old)| o | (v >> new & 1) << old);
                r | (t >> old & 1) << v
            })
        };
        let parts = b.parts.iter().map(|p| (p.0, turned(p.1))).collect();
        let atoms = order.iter().map(|i| atoms[*i]).collect();
        Some(Bits { atoms, parts })
    }

    /// The rotation of a simpler formula. A single value whose key is not known is rotated first.
    fn emit_rotated(&mut self, d: &mut Dag, b: &Bits, w: u8) -> Option<N> {
        let own = d.width(b.atoms.first()?.0);
        let mut places: BTreeMap<i8, u64> = b.atoms.iter().map(|a| (a.1, 0)).collect();
        let by = turn_of(&places, own).filter(|_| own <= w && b.atoms.iter().all(|a| d.width(a.0) == own))?;
        let nodes: Vec<N> = b.atoms.iter().map(|a| a.0).collect::<BTreeSet<N>>().into_iter().collect();
        let mut parts = vec![];
        for (mask, table) in &b.parts {
            let table = table & table_of(b.atoms.len());
            if table == 0 {
                continue;
            }
            let (at, bits) = places.iter_mut().find(|(at, _)| {
                let there = if **at < 0 { ones(own) & !ones(by) } else { ones(by) };
                if mask & !there != 0 {
                    return false;
                }
                (0..b.atoms.len())
                    .filter(|i| b.atoms[*i].1 != **at)
                    .all(|i| (0..1usize << b.atoms.len()).all(|v| table >> v & 1 == table >> (v ^ 1 << i) & 1))
            })?;
            *bits |= mask;
            // the same table for the values before the rotation
            let of = |v: usize| {
                let on = |a: &Atom| a.1 == *at && nodes.iter().position(|n| *n == a.0).is_some_and(|i| v >> i & 1 == 1);
                b.atoms.iter().enumerate().fold(0, |r, (i, a)| r | (on(a) as usize) << i)
            };
            let new = (0..1usize << nodes.len()).fold(0u64, |r, v| r | (table >> of(v) & 1) << v);
            parts.push((if *at < 0 { mask >> by } else { mask << (own - by) & ones(own) }, new))
        }
        if places.values().fold(0, |a, m| a | m) & !ones(own) != 0 {
            return None;
        }
        let inner = Bits { atoms: nodes.iter().map(|n| (*n, 0)).collect(), parts };
        if let ([n], true) = (&nodes[..], inner.parts.iter().all(|p| p.1 & 3 == 1 || p.1 & 3 == 2)) {
            let flips = inner.parts.iter().filter(|p| p.1 & 3 == 1).fold(0, |f, p| f | p.0);
            let all = inner.parts.iter().fold(0, |f, p| f | p.0);
            if all == ones(own)
                && flips != 0
                && !self.known(*n).iter().any(|k| [flips, !flips & ones(own)].contains(&(k & ones(own))))
            {
                let x = d.rol_by(*n, by);
                let x = d.zext(x, w);
                let k = d.con((flips << by | flips >> (own - by)) & ones(own), w);
                return Some(d.xor(x, k));
            }
        }
        let x = self.emit_bits(d, &inner, own)?;
        let x = d.rol_by(x, by);
        Some(d.zext(x, w))
    }

    /// One function for all bits in which one input counts under a mask only, as in `x ^ (y & 0xf0)`.
    fn emit_cut(&mut self, d: &mut Dag, b: &Bits, nodes: &[N], w: u8) -> Option<N> {
        let t = nodes.len();
        if t > 3 {
            return None;
        }
        let mut tables: BTreeMap<u64, u64> = BTreeMap::new();
        b.parts.iter().for_each(|p| *tables.entry(p.1 & table_of(t)).or_default() |= p.0);
        let tables: Vec<(u64, u64)> = tables.into_iter().collect();
        let [p, q] = tables[..] else { return None };
        if p.1 | q.1 != ones(w) {
            return None;
        }
        let mut best: Option<N> = None;
        for ((table, mask), rest) in [(p, q.0), (q, p.0)] {
            for (i, one) in (0..t).flat_map(|i| [(i, 0), (i, 1usize)]) {
                let fixed = (0..1usize << t).fold(0, |r, v| r | (table >> (v & !(1 << i) | one << i) & 1) << v);
                if fixed != rest {
                    continue;
                }
                let k = d.con(if one == 0 { mask } else { !mask }, w);
                let mut nodes = nodes.to_vec();
                nodes[i] = if one == 0 { d.and(nodes[i], k) } else { d.or(nodes[i], k) };
                let n = self.truth(d, &nodes, table, w);
                best = Some(best.map_or(n, |b| self.cheaper(d, b, n)))
            }
        }
        best
    }

    /// One function for all bits, with some bits of its inputs and of its result inverted. This is
    /// what remains of an operation on encrypted values.
    fn emit_turned(&mut self, d: &mut Dag, b: &Bits, nodes: &[N], w: u8) -> Option<N> {
        let t = nodes.len();
        let all = (1u64 << (1 << t)) - 1;
        let own: Vec<(u64, u64)> = b.parts.iter().map(|p| (p.0, p.1 & all)).collect();
        let first = own.iter().find(|p| p.1 != 0 && p.1 != all)?.1;
        if t == 0 {
            return None;
        }
        let turned = |table: u64, by: usize| {
            let v = (0..1usize << t).fold(0, |r, v| r | (table >> (v ^ by & ((1 << t) - 1)) & 1) << v);
            if by >> t & 1 == 1 {
                !v & all
            } else {
                v
            }
        };
        let mut best: Option<(u32, N)> = None;
        for base in (0..2usize << t).map(|by| turned(first, by)).collect::<BTreeSet<u64>>() {
            let (mut flips, mut out, mut mask) = (vec![0u64; t], 0u64, 0u64);
            let fits = own.iter().all(|(m, table)| {
                if *table == 0 || *table == all {
                    out |= if *table == 0 { 0 } else { *m };
                    return true;
                }
                let Some(by) = (0..2usize << t).find(|by| turned(base, *by) == *table) else { return false };
                (0..t).filter(|i| by >> i & 1 == 1).for_each(|i| flips[i] |= m);
                out |= if by >> t & 1 == 1 { *m } else { 0 };
                mask |= m;
                true
            });
            if !fits {
                continue;
            }
            let mut fee = 0;
            let mut inputs = vec![];
            for (n, flip) in nodes.iter().zip(&flips) {
                // bits that the result does not depend on may be what the key says
                let key = self.known(*n).iter().copied().find(|k| (k ^ flip) & mask == 0);
                fee += (key.is_none() && *flip != 0) as u32 * 4;
                let k = d.con(key.unwrap_or(*flip), w);
                inputs.push(d.xor(*n, k))
            }
            let n = Mixed::emit_truth(d, &inputs, wide3(base, t), w);
            let n = Mixed::masked(d, n, mask, out, w);
            let price = self.price(d, n, 0).saturating_add(fee);
            if best.is_none_or(|b| price < b.0) {
                best = Some((price, n))
            }
        }
        best.map(|b| b.1)
    }

    /// `(n & mask) ^ out`, without a mask if everything outside of it is 1.
    fn masked(d: &mut Dag, n: N, mask: u64, out: u64, w: u8) -> N {
        let rest = ones(w) & !mask;
        let (inner, all) = (d.con(out & mask, w), d.con(rest, w));
        if rest != 0 && out & rest == rest {
            let n = d.xor(n, inner);
            return d.or(n, all);
        }
        let (mask, out) = (d.con(mask, w), d.con(out, w));
        let n = d.and(n, mask);
        d.xor(n, out)
    }

    fn emit_truth(d: &mut Dag, nodes: &[N], table: usize, w: u8) -> N {
        match table {
            0 => d.con(0, w),
            0xff => d.con(u64::MAX, w),
            0xaa => nodes[0],
            0xcc => nodes[1],
            0xf0 => nodes[2],
            _ => {
                let (f, a, b) = shortest()[table].how.unwrap();
                let (a, b) = (Mixed::emit_truth(d, nodes, a as usize, w), Mixed::emit_truth(d, nodes, b as usize, w));
                d.bits(f, a, b)
            }
        }
    }

    fn emit_sum(&mut self, d: &mut Dag, f: &Form) -> N {
        let w = f.w;
        let whole = f.c;
        let mut constant = f.c;
        let mut parts: Vec<(u64, N)> = vec![];
        let mut groups: Vec<(BTreeSet<Atom>, Form)> = vec![];
        let mut f = f.clone();
        // without its key a rotation would leave the bits behind that the key turns
        for _ in 0..MOST_PARTS {
            let Some((c, n, k)) = self.decrypted(d, &mut f, true) else { break };
            parts.push((c, n));
            constant = constant.wrapping_sub(c.wrapping_mul(k))
        }
        for _ in 0..MOST_PARTS {
            let Some(p) = self.turned(d, &mut f) else { break };
            parts.push(p)
        }
        for _ in 0..MOST_PARTS {
            let Some(p) = self.factored(d, &mut f) else { break };
            parts.push(p)
        }
        constant = constant.wrapping_add(f.c).wrapping_sub(whole);
        f.c = 0;
        self.shortened(d, &mut f, &mut parts);
        let whole = Mixed::whole_groups(&mut f);
        for _ in 0..MOST_PARTS {
            if let Some((c, n, k)) = self.decrypted(d, &mut f, false) {
                parts.push((c, n));
                constant = constant.wrapping_sub(c.wrapping_mul(k))
            } else if let Some((c, n)) = self.multiplied(d, &mut f) {
                parts.push((c, n))
            } else {
                break;
            }
        }
        constant = constant.wrapping_add(f.c);
        f.terms.extend(whole);
        for (m, c) in &f.terms {
            if m.len() > 1 {
                let n = m.iter().fold(0, |r, x| {
                    let n = Mixed::conj(d, x, w);
                    if r == 0 {
                        n
                    } else {
                        d.mul(r, n)
                    }
                });
                parts.push((*c, n));
                continue;
            }
            Mixed::join(&mut groups, m, *c, w)
        }
        // both parts of a rotation belong together
        let mut i = 0;
        while i < groups.len() {
            let near = |x: &Atom, g: &BTreeSet<Atom>| g.iter().any(|y| x.0 == y.0);
            let whole =
                (i + 1..groups.len()).filter(|j| groups[i].0.iter().any(|x| near(x, &groups[*j].0))).find_map(|j| {
                    let mut g = groups[i].1.clone();
                    g.terms.extend(groups[j].1.terms.iter().map(|(m, c)| (m.clone(), *c)));
                    // a rotation can be subtracted as a whole too
                    g.bits().or_else(|| Form::con(w, 0).add(&g, u64::MAX).bits()).map(|_| (j, g))
                });
            let Some((j, g)) = whole else {
                i += 1;
                continue;
            };
            let other = groups.remove(j);
            groups[i].0.extend(other.0);
            groups[i].1 = g
        }
        for (atoms, g) in groups {
            let plain = self.logic(d, &g);
            // a mask minus some of its bits are the other ones, so the constant is a part of the logic
            let whole = Form { c: constant & ones(w), ..g.clone() };
            let whole = if whole.c == 0 { None } else { self.logic(d, &whole) };
            let absorbs = match (plain, whole) {
                // `x - y - 1` is not shorter with `~y`
                (Some(p), Some(q)) if p.0 != q.0 && d.not(p.1) != q.1 => {
                    self.price(d, q.1, 0) < self.price(d, p.1, 0).saturating_add(CONSTANT)
                }
                _ => false,
            };
            if absorbs {
                constant = 0
            }
            if let Some(p) = if absorbs { whole } else { plain } {
                parts.push(p);
                continue;
            }
            if let Some((bit, yes, _)) = g.choice(d) {
                let (yes, no) = (d.con(yes, w), d.con(0, w));
                parts.push((1, d.pick(bit, yes, no)));
                continue;
            }
            parts.extend(
                self.pair(d, &atoms, &g)
                    .unwrap_or_else(|| g.terms.iter().map(|(m, c)| (*c, Mixed::conj(d, &m[0], w))).collect::<Vec<_>>()),
            )
        }
        parts.iter_mut().for_each(|p| p.0 &= ones(w));
        Mixed::gathered(d, &mut parts, w);
        parts.sort_by_key(|p| (negative(p.0, w), p.1));
        // `c - x` is `~x + c + 1`, which is shorter if `x` takes the complement. A sum keeps it outside, where
        // the sum itself may be there already.
        if let ([(minus, n)], false) = (&parts[..], constant & ones(w) == 0) {
            let not = if *minus == ones(w) { self.form(d, *n, 0).not().bits() } else { None };
            if let Some(not) = not.and_then(|b| self.emit_bits(d, &b, w)) {
                let (new, old) = (self.length(d, not), self.length(d, *n));
                if new.0 <= old.0 && new.1 <= old.1 {
                    parts = vec![(1, not)];
                    constant = constant.wrapping_add(1)
                }
            }
        }
        let first = parts.iter().position(|p| negative(p.0, w)).unwrap_or(parts.len());
        let mut r = 0;
        for (c, n) in &parts[..first] {
            let k = d.con(*c, w);
            let n = d.mul(*n, k);
            r = if r == 0 { n } else { d.add(r, n) }
        }
        let c = d.con(constant, w);
        let late = r != 0;
        r = if late { r } else { c };
        for (k, n) in &parts[first..] {
            let k = d.con(k.wrapping_neg(), w);
            let n = d.mul(*n, k);
            r = d.sub(r, n)
        }
        if late {
            d.add(r, c)
        } else {
            r
        }
    }

    /// Adds a term to the groups of terms that share atoms.
    fn join(groups: &mut Vec<(BTreeSet<Atom>, Form)>, m: &[Conj], c: u64, w: u8) {
        let own: BTreeSet<Atom> = m[0].of.iter().copied().collect();
        let mut g = (own, Form { terms: BTreeMap::from([(m.to_vec(), c)]), ..Form::con(w, 0) });
        groups.retain(|x| {
            let meets = !x.0.is_disjoint(&g.0);
            if meets {
                g.0.extend(x.0.iter().copied());
                g.1.terms.extend(x.1.terms.iter().map(|(m, c)| (m.clone(), *c)))
            }
            !meets
        });
        groups.push(g)
    }

    /// Takes out the terms of several atoms that together have no carries.
    fn whole_groups(f: &mut Form) -> BTreeMap<Vec<Conj>, u64> {
        let mut groups = vec![];
        f.terms.iter().filter(|t| t.0.len() == 1).for_each(|(m, c)| Mixed::join(&mut groups, m, *c, f.w));
        let zero = Form::con(f.w, 0);
        let whole = groups
            .into_iter()
            .filter(|(atoms, g)| atoms.len() > 1 && (g.bits().is_some() || zero.add(g, u64::MAX).bits().is_some()));
        let whole: BTreeMap<Vec<Conj>, u64> = whole.flat_map(|(_, g)| g.terms).collect();
        f.terms.retain(|m, _| !whole.contains_key(m));
        whole
    }

    /// A form without carries, or the negative of one, with its sign.
    fn logic(&mut self, d: &mut Dag, f: &Form) -> Option<(u64, N)> {
        if let Some(n) = f.bits().and_then(|b| self.emit_bits(d, &b, f.w)) {
            return Some((1, n));
        }
        let minus = Form::con(f.w, 0).add(f, u64::MAX);
        minus.bits().and_then(|b| self.emit_bits(d, &b, f.w)).map(|n| (u64::MAX, n))
    }

    /// Takes a rotation out of a sum. Its lower bits tell what the upper ones have to be, and without
    /// both of them the sum has fewer terms.
    fn turned(&mut self, d: &mut Dag, f: &mut Form) -> Option<(u64, N)> {
        let w = f.w;
        let mut groups: Vec<(BTreeSet<Atom>, Form)> = vec![];
        for (m, c) in f.terms.iter().filter(|t| t.0.len() == 1 && t.0[0].of.iter().all(|a| a.1 > 0)) {
            let own = m[0].of.iter().copied().collect::<BTreeSet<Atom>>();
            let mut g = (own, Form { terms: BTreeMap::from([(m.clone(), *c)]), ..Form::con(w, 0) });
            groups.retain(|x| {
                let meets = !x.0.is_disjoint(&g.0);
                if meets {
                    g.0.extend(x.0.iter().copied());
                    g.1.terms.extend(x.1.terms.iter().map(|(m, c)| (m.clone(), *c)))
                }
                !meets
            });
            groups.push(g)
        }
        for (atoms, mut g) in groups.into_iter().filter(|g| 2 * g.0.len() <= MOST_ATOMS) {
            let by = 64 - g.terms.keys().fold(0, |m, t| m | t[0].mask).leading_zeros() as u8;
            // the factor of a common part does not fit into a single bit
            let short = |m: &[Conj]| by > 1 || m[0].of.len() == 1;
            g.terms.iter_mut().filter(|t| short(t.0)).for_each(|(_, c)| *c = nearest(*c, by) & ones(w));
            for c in [1, u64::MAX] {
                let low = Form::con(w, 0).add(&g, c);
                // a value that the sum has once more counts more often than it does in the rotation
                let odd = |t: &(&Vec<Conj>, &u64)| t.0[0].of.len() == 1 && !matches!(nearest(*t.1, w), 1 | u64::MAX);
                let more: Vec<Vec<Conj>> = low.terms.iter().filter(odd).map(|t| t.0.clone()).collect();
                // with too many terms, all terms of one value are treated alike
                let choice: Vec<usize> = if more.len() <= MOST_LOOSE {
                    (0..more.len()).collect()
                } else {
                    let values: BTreeSet<N> = atoms.iter().map(|a| a.0).collect();
                    more.iter().map(|m| values.range(..m[0].of[0].0).count()).collect()
                };
                for way in 0..1usize << choice.iter().max().map_or(0, |last| last + 1) {
                    let mut low = low.clone();
                    for (i, m) in choice.iter().zip(&more) {
                        low.terms.insert(m.clone(), (way >> i & 1 == 0) as u64);
                    }
                    low.terms.retain(|_, c| *c != 0);
                    // a table has to hold each place twice, for the lower and for the upper part
                    let Some(low) = low.bits().filter(|b| 2 * b.atoms.len() <= MOST_ATOMS) else { continue };
                    if let Some((rest, n)) = self.turned_by(d, f, &atoms, &low, by, c) {
                        *f = rest;
                        return Some((c, n));
                    }
                }
            }
        }
        None
    }

    fn turned_by(
        &mut self,
        d: &mut Dag,
        f: &Form,
        atoms: &BTreeSet<Atom>,
        low: &Bits,
        by: u8,
        c: u64,
    ) -> Option<(Form, N)> {
        for own in [8, 16, 32, 64].into_iter().filter(|o| *o <= f.w && by < *o) {
            // where the value that was rotated starts
            let fits = |a: &Atom| (a.1 as u8).checked_sub(own - by).is_some_and(|lo| lo + own <= d.width(a.0));
            if !atoms.iter().all(fits) {
                continue;
            }
            let whole = low.with_upper(by, own);
            let rest = f.add(&whole.form(f.w), c.wrapping_neg());
            if (rest.terms.len(), rest.products()) < (f.terms.len(), f.products()) {
                return self.emit_bits(d, &whole, f.w).map(|n| (rest, n));
            }
        }
        None
    }

    /// Several parts with the same factor are multiplied once.
    fn gathered(d: &mut Dag, parts: &mut Vec<(u64, N)>, w: u8) {
        let m = ones(w);
        let size = |c: u64| c.min(c.wrapping_neg() & m);
        let mut i = 0;
        while i < parts.len() {
            let c = parts[i].0;
            let same: Vec<usize> = (i..parts.len()).filter(|k| size(parts[*k].0) == size(c)).collect();
            if size(c) <= 1 || same.len() < 2 {
                i += 1;
                continue;
            }
            // a - b and b - a become the same difference
            let plus = same.iter().copied().min_by_key(|k| parts[*k].1).unwrap_or(i);
            let c = parts[plus].0;
            let mut r = parts[plus].1;
            for k in same.iter().copied().filter(|k| *k != plus) {
                r = if parts[k].0 == c { d.add(r, parts[k].1) } else { d.sub(r, parts[k].1) }
            }
            for k in same.into_iter().rev() {
                parts.remove(k);
            }
            parts.insert(i, (c, r));
            i += 1
        }
    }

    /// Takes sums over the same values out of a form if they have a short expression.
    fn shortened(&mut self, d: &mut Dag, f: &mut Form, parts: &mut Vec<(u64, N)>) {
        let w = f.w;
        let mut groups: Vec<(BTreeSet<Atom>, Vec<Vec<Conj>>)> = vec![];
        for m in f.terms.keys().filter(|m| m.len() == 1) {
            let mut g = (m[0].of.iter().copied().collect::<BTreeSet<Atom>>(), vec![m.clone()]);
            groups.retain(|x| {
                let meets = !x.0.is_disjoint(&g.0);
                if meets {
                    g.0.extend(x.0.iter().copied());
                    g.1.extend(x.1.iter().cloned())
                }
                !meets
            });
            groups.push(g)
        }
        // both parts of a rotation belong together
        let twice = |g: &BTreeSet<Atom>, at: usize| {
            let other = |k: usize, x: &(BTreeSet<Atom>, _)| k != at && x.0.iter().any(|b| g.iter().any(|a| a.0 == b.0));
            groups.iter().enumerate().any(|(k, x)| other(k, x))
        };
        let single: Vec<bool> = groups.iter().enumerate().map(|(i, g)| !twice(&g.0, i)).collect();
        for ((atoms, keys), _) in groups.into_iter().zip(single).filter(|x| x.1 && x.0 .1.len() > 1) {
            let atoms: Vec<Atom> = atoms.into_iter().collect();
            let Some(rows) = Mixed::rows(d, f, &atoms, &keys) else { continue };
            let sum = match self.short.get(&(rows.clone(), w)) {
                Some(s) => s.clone(),
                None => {
                    let most = MOST_SEARCH.min(MOST_SEARCHES.saturating_sub(self.searched));
                    let mut left = most;
                    let s = short::sum(&rows, w, &mut left).map(Rc::new);
                    self.searched += most - left;
                    self.short.insert((rows, w), s.clone());
                    s
                }
            };
            let Some(sum) = sum.filter(|s| s.terms.len() < keys.len()) else { continue };
            let nodes: Vec<N> = atoms.iter().map(|a| Mixed::aligned(d, *a, w)).collect();
            for (c, table) in &sum.terms {
                let n = self.truth(d, &nodes, *table, w);
                parts.push((*c, n))
            }
            keys.iter().for_each(|k| _ = f.terms.remove(k))
        }
    }

    /// The value of a sum of conjunctions for each choice of atoms that are on, if it is the same at
    /// every bit where these atoms can be on.
    fn rows(d: &Dag, f: &Form, atoms: &[Atom], keys: &[Vec<Conj>]) -> Option<Vec<u64>> {
        if atoms.len() > 5 {
            return None;
        }
        let w = f.w;
        let set = |m: &[Conj]| m[0].of.iter().fold(0usize, |s, a| s | 1 << atoms.binary_search(a).unwrap());
        let terms: Vec<(usize, u64, u64)> = keys.iter().map(|m| (set(m), m[0].mask, f.terms[m])).collect();
        if terms.iter().enumerate().any(|(i, t)| terms[..i].iter().any(|u| u.0 == t.0)) {
            return None;
        }
        let sum = |v: usize, at: u64| {
            terms.iter().filter(|t| t.0 & v == t.0 && t.1 & at != 0).fold(0u64, |s, t| s.wrapping_add(t.2))
        };
        let rows: Vec<u64> = (0..1usize << atoms.len()).map(|v| sum(v, u64::MAX) & ones(w)).collect();
        let may: Vec<u64> = atoms
            .iter()
            .map(|(n, s)| if *s >= 0 { d.may(*n).checked_shr(*s as u32) } else { d.may(*n).checked_shl(-*s as u32) })
            .map(|m| m.unwrap_or(0))
            .collect();
        let mut last = u64::MAX;
        for k in 0..w {
            let bit = 1u64 << k;
            let sort = terms.iter().enumerate().fold(0, |s, (i, t)| s | (t.1 >> k & 1) << i);
            let on = may.iter().enumerate().filter(|m| m.1 & bit != 0).fold(0usize, |s, m| s | 1 << m.0);
            if sort == last && k > 0 && on == rows.len() - 1 {
                continue;
            }
            last = if on == rows.len() - 1 { sort } else { u64::MAX };
            let m = ones(w - k);
            if (0..rows.len()).any(|v| v & on == v && (sum(v, bit) ^ rows[v]) & m != 0) {
                return None;
            }
        }
        Some(rows)
    }

    /// A product that was multiplied out. Takes it out of the form if that leaves fewer products, and
    /// returns its factor and the product.
    fn factored(&mut self, d: &mut Dag, f: &mut Form) -> Option<(u64, N)> {
        let (w, before) = (f.w, f.products());
        if before == 0 || self.searched > MOST_SEARCHES {
            return None;
        }
        let low = f.terms.iter().filter(|t| t.0.len() > 1).map(|t| t.1.trailing_zeros()).min().unwrap_or(0);
        // what each value is multiplied with
        let mut with: BTreeMap<Conj, Form> = BTreeMap::new();
        for (m, c) in f.terms.iter().filter(|t| t.0.len() > 1) {
            for (i, x) in m.iter().enumerate() {
                if i > 0 && m[i - 1] == *x {
                    continue;
                }
                let mut rest = m.clone();
                rest.remove(i);
                with.entry(x.clone()).or_insert(Form::con(w, 0)).terms.insert(rest, c >> low);
            }
        }
        if with.len() > MOST_FACTORED {
            return None;
        }
        self.searched += (before * with.len()) as u64 * 200;
        let odd = |f: &Form| {
            let near = |c: u64| c == 1 || c & ones(w - low as u8) == ones(w - low as u8);
            let first = f.terms.iter().find(|t| near(*t.1));
            first.or(f.terms.iter().find(|t| t.1 & 1 == 1)).map(|(m, c)| (m.clone(), *c))
        };
        let mut best: Option<(usize, usize, Form, Form, Form)> = None;
        let mut offer = |l: Form, r: Form| {
            let Some(p) = l.mul(&r) else { return };
            let rest = f.add(&p, (1u64 << low).wrapping_neg());
            let (left, all) = (rest.products(), rest.terms.len());
            if left < before && best.as_ref().is_none_or(|b| (left, all) < (b.0, b.1)) {
                best = Some((left, all, rest, l, r))
            }
        };
        for r in with.values() {
            let Some((m, c)) = odd(r) else { continue };
            let one = inverse(c);
            let mut l = Form::con(w, 0);
            for (x, other) in &with {
                let q = other.terms.get(&m).copied().unwrap_or(0).wrapping_mul(one);
                let fits = q != 0
                    && other.terms.len() == r.terms.len()
                    && other.terms.iter().all(|(m, c)| {
                        let own = r.terms.get(m).copied().unwrap_or(0).wrapping_mul(q);
                        (own ^ c) & ones(w - low as u8) == 0
                    });
                if fits {
                    l.terms.insert(vec![x.clone()], q);
                }
            }
            offer(l.tidy(), r.clone().tidy())
        }
        // a square has each factor with itself, and everything else twice
        for (x, r) in &with {
            let own = r.terms.get(&vec![x.clone()]).copied().unwrap_or(0);
            if own != 1 {
                continue;
            }
            let mut l = Form::con(w, 0);
            l.terms.insert(vec![x.clone()], 1);
            for (m, c) in r.terms.iter().filter(|t| t.0[..] != [x.clone()] && t.0.len() == 1 && t.1 & 1 == 0) {
                l.terms.insert(m.clone(), (nearest(*c, w - low as u8) as i64 >> 1) as u64);
            }
            let l = l.tidy();
            offer(l.clone(), l)
        }
        let (_, _, mut rest, l, r) = best?;
        // numbers that were added to the factors
        let mut sides = [l, r];
        for i in 0..2 {
            let other = &sides[1 - i];
            let Some((m, q)) = other.terms.iter().find(|t| t.1 & 1 == 1 && t.0.len() == 1) else { continue };
            let there = rest.terms.iter().find(|t| t.0.len() == 1 && t.0[0].of == m[0].of).map(|t| *t.1);
            let Some(c) = there.map(|c| c.wrapping_mul(inverse(*q))).filter(|c| c.trailing_zeros() >= low) else {
                continue;
            };
            let less = Form { c: 0, ..other.clone() };
            let new = rest.add(&less, c.wrapping_neg());
            if new.terms.len() < rest.terms.len() {
                rest = new;
                sides[i].c = (nearest(c, w) as i64 >> low) as u64 & ones(w)
            }
        }
        rest.c = rest.c.wrapping_sub(sides[0].c.wrapping_mul(sides[1].c) << low) & ones(w);
        let mut c = 1u64 << low;
        let [a, b] = sides.map(|s| {
            let (n, m) = (self.emit(d, &s), self.emit(d, &s.times(u64::MAX)));
            if self.price(d, m, 0) < self.price(d, n, 0) {
                c = c.wrapping_neg();
                return m;
            }
            n
        });
        *f = rest;
        Some((c, d.mul(a, b)))
    }

    /// Bits of one value that are added with a factor `c` or `-c`, each to one place, are
    /// `c * ((x ^ k) - k)`, where `x` is the value or a rotation of it. Takes these terms out of the
    /// form and returns `c`, the formula in the inner parentheses, and `k`. With `rotated` only a whole
    /// rotation with a key counts.
    fn decrypted(&mut self, d: &mut Dag, f: &mut Form, rotated: bool) -> Option<(u64, N, u64)> {
        let w = f.w;
        let single = |m: &[Conj]| m.len() == 1 && m[0].of.len() == 1;
        let alone =
            |n: N| f.terms.keys().filter(|m| m.iter().any(|c| c.of.iter().any(|a| a.0 == n))).all(|m| single(m));
        let own: Vec<(Vec<Conj>, u64)> =
            f.terms.iter().filter(|(m, _)| single(m) && alone(m[0].of[0].0)).map(|(m, c)| (m.clone(), *c)).collect();
        for (first, c) in own.iter().filter(|x| x.1 & 1 == 1) {
            let (n, s) = first[0].of[0];
            let (mut all, mut minus, mut taken) = (0u64, 0u64, vec![]);
            let mut places: BTreeMap<i8, u64> = BTreeMap::new();
            for (m, e) in own.iter().filter(|x| x.0[0].of[0].0 == n) {
                let (at, mask) = (m[0].of[0].1, m[0].mask);
                let exact = w - mask.trailing_zeros() as u8;
                // bits that a rotation moved up have a larger factor
                let place = (0..w).find_map(|up| {
                    let to = mask << up & ones(w);
                    let plus = c.wrapping_shl(up as u32);
                    let is = |v: u64| nearest(v, exact) & ones(w) == *e;
                    let fits = to != 0 && to & all == 0 && (up > 0 || at == s) && (is(plus) || is(plus.wrapping_neg()));
                    fits.then(|| (at - up as i8, to, !is(plus)))
                });
                let Some((at, to, less)) = place else { continue };
                all |= to;
                minus |= if less { to } else { 0 };
                *places.entry(at).or_default() |= to;
                taken.push(m.clone())
            }
            if taken.len() < 2 || below(all >> all.trailing_zeros()) != all >> all.trailing_zeros() {
                continue;
            }
            let own = d.width(n);
            if rotated && (all != ones(own) || minus == 0 || minus == all || turn_of(&places, own).is_none()) {
                continue;
            }
            for m in &taken {
                f.terms.remove(m);
            }
            let size = 64 - all.leading_zeros() as u8;
            if let (true, [(0, _)]) = (all == ones(size), &places.iter().collect::<Vec<_>>()[..]) {
                // only the highest bit of a smaller number counts the other way
                let ways = [(*c, minus), (c.wrapping_neg() & ones(w), all & !minus)];
                let sign = ways.into_iter().find(|x| x.1 == 1 << (size - 1) && size < w && size % 8 == 0);
                if let Some((c, _)) = sign {
                    let x = d.part(n, 0, size);
                    return Some((c, d.sext(x, w), 0));
                }
            }
            // `c` with `k` is the same as `-c` with its complement, and the highest bit has no sign, so
            // only the way the value is used elsewhere tells the key
            let top = 1 << (w - 1);
            let ways = [(*c, minus), (c.wrapping_neg() & ones(w), !minus & all)];
            let fits = |key: u64| ways.iter().find(|x| (x.1 ^ key) & !top & all == 0).map(|x| (x.0, key & all));
            for (key, by) in
                turn_of(&places, own).into_iter().flat_map(|by| self.known(n).iter().map(move |k| (*k, by)))
            {
                let turned = (key << by | (key & ones(own)) >> (own - by)) & ones(own);
                if let Some((c, k)) = fits(turned).filter(|_| all == ones(own)) {
                    let k0 = d.con(key, own);
                    let x = d.xor(n, k0);
                    let x = d.rol_by(x, by);
                    return Some((c, d.zext(x, w), k));
                }
            }
            let mut x = 0;
            for (at, mask) in places {
                let n = Mixed::conj(d, &Conj { of: vec![(n, at)], mask }, w);
                x = if x == 0 { n } else { d.or(x, n) }
            }
            let (c, k) = self.known(x).iter().find_map(|k| fits(*k)).unwrap_or(ways[(minus & 1) as usize]);
            let n = d.con(k, w);
            return Some((c, d.xor(x, n), k));
        }
        None
    }

    /// A product of an exclusive or, or of a disjunction, that was multiplied out and mixed with
    /// other terms. Takes it out if that leaves fewer terms, and returns the factor and the rest.
    fn multiplied(&mut self, d: &mut Dag, f: &mut Form) -> Option<(u64, N)> {
        let w = f.w;
        if f.bits().is_some() || Form::con(w, 0).add(f, u64::MAX).bits().is_some() {
            return None;
        }
        let mut sets: Vec<Vec<Atom>> =
            f.terms.keys().filter(|m| m.len() == 1 && m[0].of.len() > 1).map(|m| m[0].of.clone()).collect();
        sets.sort_by_key(|s| std::cmp::Reverse(s.len()));
        sets.dedup();
        let there: BTreeSet<&[Atom]> = f.terms.keys().filter(|m| m.len() == 1).map(|m| &m[0].of[..]).collect();
        let mut best: Option<(usize, Form, u64, Bits)> = None;
        for of in sets.into_iter().filter(|s| s.len() <= 4).take(8) {
            let t = of.len();
            let rows = 1u64 << t;
            // terms that are not there would be new ones
            let part =
                |v: &u64| of.iter().enumerate().filter(|a| v >> a.0 & 1 == 1).map(|a| *a.1).collect::<Vec<Atom>>();
            if (1..rows).filter(|v| there.contains(&part(v)[..])).count() as u64 <= rows / 2 {
                continue;
            }
            let odd = (0..rows).filter(|v| v.count_ones() % 2 == 1).fold(0u64, |r, v| r | 1 << v);
            let all: Vec<(u64, u64)> = f
                .terms
                .iter()
                .filter(|(m, _)| m.len() == 1 && m[0].of == of)
                .map(|(m, c)| (ones(w - m[0].mask.trailing_zeros() as u8), *c))
                .collect();
            for a in &of {
                let alone: Vec<(u64, u64)> = f
                    .terms
                    .iter()
                    .filter(|(m, _)| m.len() == 1 && m[0].of[..] == [*a])
                    .map(|(m, c)| (m[0].mask, *c))
                    .collect();
                let mut had: Vec<u64> = vec![];
                for (_, c) in &alone {
                    let less = c.wrapping_neg() & ones(w);
                    if had.contains(&less) || had.len() >= MOST_FACTORS {
                        continue;
                    }
                    had.push(*c);
                    let turned = alone.iter().filter(|x| x.1 == less).fold(0, |k, x| k | x.0);
                    let there = alone.iter().filter(|x| x.1 == *c || x.1 == less).fold(0, |k, x| k | x.0);
                    for (table, last) in [(odd, c << (t - 1)), (table_of(t) & !1, *c)] {
                        // the product of all of them shows whether the factor fits
                        let fits = |x: &(u64, u64)| (x.1 ^ last) & x.0 == 0 || x.1.wrapping_add(last) & x.0 == 0;
                        if !all.iter().any(fits) {
                            continue;
                        }
                        let mut parts = vec![(there & !turned, table), (turned, !table & table_of(t))];
                        parts.retain(|p| p.0 != 0);
                        let b = Bits { atoms: of.clone(), parts };
                        let rest = f.add(&b.form(w), c.wrapping_neg());
                        let gain = f.terms.len().saturating_sub(rest.terms.len());
                        if gain > 1 && best.as_ref().is_none_or(|b| gain > b.0) {
                            best = Some((gain, rest, *c, b))
                        }
                    }
                }
            }
        }
        let (_, rest, c, b) = best?;
        let n = self.emit_bits(d, &b, w)?;
        *f = rest;
        Some((c, n))
    }

    /// Two parts and their conjunction are often shorter with a disjunction or an exclusive one.
    fn pair(&mut self, d: &mut Dag, atoms: &BTreeSet<Atom>, g: &Form) -> Option<Vec<(u64, N)>> {
        if atoms.len() != 2 || g.terms.len() > 3 {
            return None;
        }
        let w = g.w;
        let mut c = [0u64; 3];
        let all: Vec<Atom> = atoms.iter().copied().collect();
        for (m, k) in &g.terms {
            // an even factor has no effect on the highest bits, so they are missing in the mask
            let lost = k.trailing_zeros().min(w as u32 - 1) as u8;
            if m[0].mask != ones(w - lost) {
                return None;
            }
            c[match m[0].of[..] {
                [a] => (a == all[1]) as usize,
                _ => 2,
            }] = *k
        }
        let (a, b) = (Mixed::aligned(d, all[0], w), Mixed::aligned(d, all[1], w));
        if c[2] == 0 {
            return None;
        }
        let (and, or, xor) = (d.and(a, b), d.or(a, b), d.xor(a, b));
        let mut ways = vec![
            vec![(c[0], a), (c[1], b), (c[2], and)],
            vec![(c[0].wrapping_add(c[2]), a), (c[1].wrapping_add(c[2]), b), (c[2].wrapping_neg(), or)],
        ];
        if c[2] & 1 == 0 {
            let h = ((c[2] << (64 - w)) as i64 >> (65 - w)) as u64;
            ways.push(vec![(c[0].wrapping_add(h), a), (c[1].wrapping_add(h), b), (h.wrapping_neg(), xor)])
        }
        ways.iter_mut().for_each(|v| v.retain(|p| p.0 & ones(w) != 0));
        ways.into_iter().min_by_key(|v| v.len())
    }

    fn equal(&mut self, d: &mut Dag, m: N, a: N, b: N) -> N {
        let (x, y) = (self.form(d, a, 0), self.form(d, b, 0));
        if y.terms.is_empty() && y.c == ones(y.w) {
            // the complement of a value that is compared with zero
            let (p, zero) = (self.emit(d, &x.not()), d.con(0, x.w));
            let mut e = d.eq(p, zero);
            let (l, r) = (d.at(e).a, *d.at(d.at(e).b));
            if d.at(e).f == F::Eq && r.f == F::Xor && d.number(r.b).is_some() {
                // a == b ^ 5 in the form of a ^ b == 5, in which it is written without the complement
                let both = d.xor(l, r.a);
                e = d.eq(both, r.b)
            }
            let e = self.cheaper(d, m, e);
            return self.meant(d, e);
        }
        let m = self.meant(d, m);
        let mut f = x.add(&y, u64::MAX);
        if f.terms.is_empty() {
            return d.con((f.c == 0) as u64, 1);
        }
        let c = std::mem::take(&mut f.c).wrapping_neg();
        let (p, c) = (self.emit(d, &f), d.con(c, f.w));
        let e = d.eq(p, c);
        // a constant on the other side is no simplification, it only hides what was compared
        if self.price(d, e, 0).saturating_add(3) < self.price(d, m, 0) {
            e
        } else {
            m
        }
    }

    /// `a == b` is also `~a == ~b`. Takes the way with fewer complements and with the numbers of the program.
    fn meant(&mut self, d: &mut Dag, n: N) -> N {
        let x = *d.at(n);
        let mut best = (self.rank(d, n), n);
        if x.f != F::Eq || (best.0 .2, best.0 .3) == (0, 0) {
            return n;
        }
        let (a, b) = (self.form(d, x.a, 0), self.form(d, x.b, 0));
        for (a, b) in [((*a).clone(), (*b).clone()), (a.not(), b.not())] {
            let (a, b) = (self.emit(d, &a), self.emit(d, &b));
            let n = d.eq(a, b);
            let rank = self.rank(d, n);
            if d.number(n).is_none() && rank < best.0 {
                best = (rank, n)
            }
        }
        best.1
    }

    fn below(&mut self, d: &mut Dag, m: N, a: N, b: N) -> N {
        let (x, y) = (self.form(d, a, 0), self.form(d, b, 0));
        let mut best = m;
        let mut offer = |s: &mut Self, d: &mut Dag, p: &Form, q: &Form| {
            let (p, q) = (s.emit(d, p), s.emit(d, q));
            let n = d.ult(p, q);
            if d.number(n).is_none() && s.rank(d, n) < s.rank(d, best) {
                best = n
            }
        };
        // `a` is below `a - b` exactly if it is below `b`
        let q = x.add(&y, u64::MAX);
        offer(self, d, &x, &q);
        offer(self, d, &q.not(), &y);
        offer(self, d, &y.not(), &x.not());
        // a sum below one of its parts means that it wrapped around
        offer(self, d, &y.not(), &q);
        best
    }

    /// Recognizes comparisons that were built from the highest bits of both sides and of their
    /// difference.
    fn relation(&mut self, d: &mut Dag, f: &Form) -> Option<N> {
        let atoms = f.atoms();
        if atoms.len() > 4 {
            return None;
        }
        let other = f.not();
        let mut best: Option<((u32, bool, usize, u64), N)> = None;
        for (part, s) in &atoms {
            let w = d.width(*part);
            if w < 2 || *s as u8 != w - 1 {
                continue;
            }
            let own = self.form(d, *part, 0);
            if own.is_atom() || own.terms.len() > MOST_SIDES {
                continue;
            }
            for own in [(*own).clone(), own.not()] {
                let e = self.emit(d, &own);
                self.forms.entry(e).or_insert_with(|| Rc::new(own.clone()));
                let mut pairs = splits(&own);
                for (n, _) in atoms.iter().filter(|a| a.0 != *part && a.1 as u8 == w - 1) {
                    if d.width(*n) != w {
                        continue;
                    }
                    let side = self.form(d, *n, 0);
                    for side in [(*side).clone(), side.not()] {
                        pairs.push((side.clone(), side.add(&own, u64::MAX)));
                        pairs.push((own.add(&side, 1), side))
                    }
                }
                for (p, q) in pairs {
                    let (p, q) = (self.emit(d, &p), self.emit(d, &q));
                    let price = self.price(d, p, 0).saturating_add(self.price(d, q, 0));
                    if best.is_some_and(|b| b.0 .0 < price) {
                        continue;
                    }
                    let mut top = |s: &mut Self, n: N| {
                        let n = d.top(n);
                        let f = s.form(d, n, 0);
                        s.bitwise(d, &f)
                    };
                    let (x, y, z) = (top(self, p), top(self, q), top(self, e));
                    let two = |f, a: &Bits, b: &Bits| Bits::join(f, a, b);
                    let not = |a: &Bits| Bits {
                        atoms: a.atoms.clone(),
                        parts: a.parts.iter().map(|p| (p.0, !p.1 & table_of(a.atoms.len()))).collect(),
                    };
                    let less = || {
                        let differ = two(F::Xor, &x, &y)?;
                        let (l, r) = (two(F::And, &not(&x), &y)?, two(F::And, &not(&differ), &z)?);
                        two(F::Or, &l, &r)
                    };
                    let signed = || {
                        let (u, v) = (two(F::Xor, &x, &y)?, two(F::Xor, &x, &z)?);
                        two(F::Xor, &z, &two(F::And, &u, &v)?)
                    };
                    let (less, signed) = (less().map(|b| b.form(1)), signed().map(|b| b.form(1)));
                    let over = signed.as_ref().map(|s| s.add(&z.form(1), 1));
                    let n = match () {
                        _ if less.as_ref() == Some(f) => d.ult(p, q),
                        _ if less.as_ref() == Some(&other) => {
                            let n = d.ult(p, q);
                            d.not(n)
                        }
                        _ if signed.as_ref() == Some(f) => d.slt(p, q),
                        _ if signed.as_ref() == Some(&other) => {
                            let n = d.slt(p, q);
                            d.not(n)
                        }
                        // an overflow is a comparison that the sign of the difference contradicts
                        _ if over.as_ref() == Some(f) || over.as_ref() == Some(&other) => {
                            let (n, t) = (d.slt(p, q), d.top(e));
                            let n = d.xor(n, t);
                            if over.as_ref() == Some(f) {
                                n
                            } else {
                                d.not(n)
                            }
                        }
                        _ => continue,
                    };
                    let rank = self.rank(d, n);
                    if best.is_none_or(|b| rank < b.0) {
                        best = Some((rank, n))
                    }
                }
            }
        }
        best.map(|b| b.1)
    }
}

fn table_of(atoms: usize) -> u64 {
    short::full(atoms)
}

/// All ways to write a sum as a difference of two formulas.
fn splits(f: &Form) -> Vec<(Form, Form)> {
    let terms: Vec<(&Vec<Conj>, &u64)> = f.terms.iter().collect();
    let mut v = vec![];
    let all = (1usize << terms.len()) - 1;
    for set in (0..=all).filter(|s| terms.len() <= MOST_SPLIT || [0, all].contains(s)) {
        for own in [true, false] {
            let (mut p, mut q) = (Form::con(f.w, 0), Form::con(f.w, 0));
            for (i, (m, c)) in terms.iter().enumerate() {
                if set >> i & 1 == 0 {
                    p.terms.insert((*m).clone(), **c);
                } else {
                    q.terms.insert((*m).clone(), c.wrapping_neg() & ones(f.w));
                }
            }
            if own {
                p.c = f.c
            } else if f.c == 0 {
                continue;
            } else {
                q.c = f.c.wrapping_neg() & ones(f.w)
            }
            v.push((p.tidy(), q.tidy()))
        }
        // `(x ^ 5) - (y ^ 9)` has only one number left, but each side has no carries only with its own
        let (p, q) = v[v.len() - 1].clone();
        let left = !p.terms.is_empty();
        let Some(c) = (if left { &p } else { &q }).number_without_carries() else { continue };
        for top in [0, 1 << (f.w - 1)] {
            let one = |x: &Form| Form { c: c ^ top, ..x.clone() };
            let (p, q) = if left {
                let p = one(&p);
                let q = p.add(f, u64::MAX);
                (p, q)
            } else {
                let q = one(&q);
                (f.add(&q, 1), q)
            };
            if p.bits().is_some() && q.bits().is_some() {
                v.push((p, q))
            }
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dag::Node;

    fn dice(seed: u64) -> impl FnMut(u64) -> u64 {
        let mut x = seed;
        move |n| {
            x = (x ^ x >> 12).wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(27);
            (x >> 20) % n
        }
    }

    fn words(d: &mut Dag, w: u8) -> [N; 3] {
        std::array::from_fn(|i| {
            let n = w as u32 / 8;
            let b: Vec<N> = (0..n).map(|k| d.input(i as u32 * n + k, (37 * (k + 1) * (i as u32 + 3)) as u8)).collect();
            let x = b[1..].iter().fold(b[0], |l, h| d.cat(*h, l));
            d.word(x)
        })
    }

    /// `x == y ^ 5` and `x ^ y == 5` are both fine.
    fn equivalent(m: &mut Mixed, d: &mut Dag, a: N, b: N) -> bool {
        let (mut x, mut y) = (*d.at(a), *d.at(b));
        if x.f == F::Xor && y.f == F::Xor && x.w == 1 && x.b == y.b {
            (x, y) = (*d.at(x.a), *d.at(y.a))
        }
        let both = |m: &mut Mixed, d: &mut Dag, x: Node| {
            let n = d.xor(x.a, x.b);
            m.form(d, n, 0)
        };
        a == b || x.f == F::Eq && y.f == F::Eq && both(m, d, x) == both(m, d, y)
    }

    fn check(name: &str, w: u8, make: impl Fn(&mut Dag, [N; 3]) -> (N, N)) {
        let mut d = Dag::to_read();
        let x = words(&mut d, w);
        let (from, to) = make(&mut d, x);
        let mut m = Mixed::default();
        let r = m.all(&mut d, &[from, to]);
        assert!(
            equivalent(&mut m, &mut d, r[0], r[1]),
            "{name}: {:?} and {:?}, {:?}",
            d.at(r[0]),
            d.at(r[1]),
            d.cone(&[r[0]]).iter().map(|n| *d.at(*n)).collect::<Vec<_>>()
        );
    }

    /// Nothing is left of a value that was shifted by its whole width.
    #[test]
    fn values_that_are_shifted_out() {
        for by in [-64, -100] {
            assert_eq!(Form::atom(1, by, 64, u64::MAX).tidy(), Form::con(64, 0));
        }
    }

    /// The other bits of a mask, written as a difference, and complements of sums.
    #[test]
    fn complements_in_sums() {
        let mut d = Dag::to_read();
        let [x, y, z, t] =
            [0, 1, 2, 3].map(|i| d.open_input(i, 32, 0x9e37_79b9 * (i as u64 + 3) & 0xffff_ffff, u64::MAX, 0));
        let (k, one) = (d.con(0x2a, 32), d.con(1, 32));
        let mut want = vec![];
        // y & 0x15 has no bits in the mask
        let other = d.con(0x15, 32);
        let y = d.and(y, other);
        let p = d.and(x, k);
        let a = d.sub(y, p);
        let not = d.not(x);
        let q = d.and(not, k);
        want.push((d.add(a, k), d.or(y, q)));
        let p = d.and(not, k);
        let a = d.sub(z, p);
        let q = d.and(x, k);
        let q = d.add(z, q);
        want.push((d.add(a, k), q));
        // z - (y ^ (~t - x)) - 1 is z + (y ^ (t + x))
        let not = d.not(t);
        let a = d.sub(not, x);
        let a = d.xor(y, a);
        let a = d.sub(z, a);
        let b = d.add(t, x);
        let b = d.xor(y, b);
        want.push((d.sub(a, one), d.add(z, b)));
        // a single bit of a sum of flags, where only its carry out of that bit reaches another one
        let flags = d.con(0x2a, 32);
        let q = d.and(z, flags);
        let (zero, six, up) = (d.con(0, 32), d.con(0x7f, 32), d.con(6, 32));
        let e = d.eq(t, zero);
        let e = d.zext(e, 32);
        let e = d.shift(F::Shl, e, up);
        let a = d.sub(e, q);
        let a = d.add(a, six);
        let bit = d.con(0x40, 32);
        want.push((d.and(a, bit), d.xor(e, bit)));
        let same = d.eq(t, zero);
        want.push((d.cut(a, 6, 1), d.not(same)));
        for (n, plain) in want {
            let mut m = Mixed::default();
            let (r, plain) = (m.all(&mut d, &[n])[0], m.all(&mut d, &[plain])[0]);
            assert_eq!(d.val(r), d.val(n));
            assert!(m.price(&d, r, 0) <= m.price(&d, plain, 0), "{:?} instead of {:?}", d.at(r), d.at(plain))
        }
    }

    /// `x - y - 1` does not become `x + ~y`, which other passes write as a difference again.
    #[test]
    fn a_difference_less_one() {
        let mut d = Dag::to_read();
        let [x, y] = [0, 1].map(|i| d.open_input(i, 32, 0x1234_5677 * (i as u64 + 1), u64::MAX, 0));
        let one = d.con(1, 32);
        let less = d.sub(x, y);
        let less = d.sub(less, one);
        assert_eq!(Mixed::default().all(&mut d, &[less]), [less])
    }

    #[test]
    fn known_identities() {
        for w in [8, 16, 32, 64] {
            check("add from or and and", w, |d, [x, y, _]| {
                let (a, b) = (d.or(x, y), d.and(x, y));
                (d.add(a, b), d.add(x, y))
            });
            check("xor from or minus and", w, |d, [x, y, _]| {
                let (a, b) = (d.or(x, y), d.and(x, y));
                (d.sub(a, b), d.xor(x, y))
            });
            check("sub from two differences", w, |d, [x, y, _]| {
                let (nx, ny) = (d.not(x), d.not(y));
                let (a, b) = (d.and(x, ny), d.and(nx, y));
                (d.sub(a, b), d.sub(x, y))
            });
            check("sub from a complement", w, |d, [x, y, _]| {
                let n = d.not(x);
                let n = d.add(n, y);
                (d.not(n), d.sub(x, y))
            });
            check("product of parts", w, |d, [x, y, _]| {
                let (nx, ny) = (d.not(x), d.not(y));
                let (a, b, u, v) = (d.or(x, y), d.and(x, y), d.and(x, ny), d.and(nx, y));
                let (p, q) = (d.mul(a, b), d.mul(u, v));
                (d.add(p, q), d.mul(x, y))
            });
            check("nested", w, |d, [x, y, z]| {
                let (a, b) = (d.or(x, y), d.and(x, y));
                let s = d.add(a, b);
                let (a, b) = (d.or(s, z), d.and(s, z));
                let (s, t) = (d.sub(a, b), d.add(x, y));
                (s, d.xor(t, z))
            });
            check("a key that goes again", w, |d, [x, y, _]| {
                let (k, l) = (d.con(0x5bd1_e995_1234_5677, w), d.con(0x1357, w));
                let (a, b) = (d.or(x, k), d.and(x, k));
                let a = d.sub(a, b);
                let a = d.add(a, l);
                let l = d.con(0u64.wrapping_sub(0x1357), w);
                let a = d.add(a, l);
                let a = d.xor(a, k);
                (d.add(a, y), d.add(x, y))
            });
            check("sum of encrypted values", w, |d, [x, y, z]| {
                let (k, l, m) = (d.con(0x93c4_71e2_8097_7f60, w), d.con(0x1357_9bdf_80a7_8351, w), d.con(0x77f1, w));
                let (a, b, c) = (d.xor(x, k), d.xor(y, l), d.xor(z, m));
                let s = d.add(a, b);
                let s = d.sub(s, c);
                // the same, but every operation in disguise
                let (o, n) = (d.or(x, k), d.and(x, k));
                let a = d.sub(o, n);
                let (o, n) = (d.or(a, b), d.and(a, b));
                let t = d.add(o, n);
                let (nt, nc) = (d.not(t), d.not(c));
                let (o, n) = (d.and(t, nc), d.and(nt, c));
                (d.sub(o, n), s)
            });
            check("rotation of an encrypted value in a sum", w, |d, [x, y, _]| {
                let (k, l) = (d.con(0x93c4_71e2_8097_7f36, w), d.con(0x1357_9bdf_80a7_8351, w));
                let r = d.xor(x, k);
                let r = d.rol_by(r, 3);
                let s = d.xor(r, l);
                let (o, n) = (d.or(s, l), d.and(s, l));
                let t = d.sub(o, n);
                let (o, n) = (d.or(t, y), d.and(t, y));
                (d.add(o, n), d.add(r, y))
            });
            check("rotation of a sum of bits", w, |d, [x, y, _]| {
                let r = d.xor(x, y);
                let r = d.rol_by(r, 3);
                let (a, b) = (d.rol_by(x, 3), d.rol_by(y, 3));
                let (o, n) = (d.or(a, b), d.and(a, b));
                (d.sub(o, n), r)
            });
            check("products of combined values", w, |d, [x, y, z]| {
                let (c, k) = (d.con(0x9e37_79b9_7f4a_7c15, w), d.con(0x5bd1_e995_1b56_9ea3, w));
                let s = d.xor(x, y);
                let t = d.xor(s, k);
                let (p, q) = (d.mul(t, c), d.or(y, z));
                let r = d.add(p, q);
                let plain = d.add(r, x);
                // everything multiplied out
                let (o, n) = (d.or(s, k), d.and(s, k));
                let (o, n) = (d.mul(o, c), d.mul(n, c));
                let t = d.sub(o, n);
                let t = d.add(t, x);
                let (n, u) = (d.and(y, z), d.add(y, z));
                let r = d.sub(u, n);
                (d.add(r, t), plain)
            });
            if w > 8 {
                check("a sign that was extended by hand", w, |d, [x, y, _]| {
                    let (x, h) = (d.cut(x, 0, 8), d.con(0x80, w));
                    let z = d.zext(x, w);
                    let s = d.xor(z, h);
                    let s = d.sub(s, h);
                    let plain = d.sext(x, w);
                    (d.sub(y, s), d.sub(y, plain))
                });
            }
            check("disjunction of encrypted values", w, |d, [x, y, _]| {
                let (k, l, m) = (d.con(0x93c4_71e2_8097_7f60, w), d.con(0x1357_9bdf_80a7_8351, w), d.con(0x77f1, w));
                let (a, b) = (d.xor(x, k), d.xor(y, l));
                let r = d.or(a, b);
                let (o, n) = (d.or(r, m), d.and(r, m));
                (d.sub(o, n), d.xor(r, m))
            });
            check("masks", w, |d, [x, y, _]| {
                let (m, n) = (d.con(0x5a, w), d.con(!0x5a, w));
                let (a, b) = (d.and(x, m), d.and(x, n));
                let a = d.add(a, b);
                (d.xor(a, y), d.xor(x, y))
            });
            check("a choice by a mask", w, |d, [x, y, z]| {
                let c = d.ult(z, y);
                let s = d.sext(c, w);
                let n = d.not(s);
                let (a, b) = (d.and(x, s), d.and(y, n));
                (d.or(a, b), d.pick(c, x, y))
            });
            check("always even", w, |d, [x, _, _]| {
                let one = d.con(1, w);
                let y = d.add(x, one);
                let p = d.mul(x, y);
                (d.cut(p, 0, 1), d.con(0, 1))
            });
        }
    }

    #[test]
    fn disguised_comparisons() {
        for w in [8, 16, 32, 64] {
            check("below", w, |d, [x, y, _]| {
                let (nx, s) = (d.not(x), d.sub(x, y));
                let u = d.xor(x, y);
                let (a, u) = (d.and(nx, y), d.not(u));
                let b = d.and(u, s);
                let r = d.or(a, b);
                (d.top(r), d.ult(x, y))
            });
            check("signed below", w, |d, [x, y, _]| {
                let (s, a) = (d.sub(x, y), d.xor(x, y));
                let b = d.xor(x, s);
                let b = d.and(a, b);
                let r = d.xor(s, b);
                (d.top(r), d.slt(x, y))
            });
            check("below with the same distance", w, |d, [x, y, _]| {
                let m = d.con(0u64.wrapping_sub(0x30), w);
                let (a, b) = (d.add(x, m), d.add(y, m));
                let (na, s, u) = (d.not(a), d.sub(x, y), d.xor(a, b));
                let (l, u) = (d.and(na, b), d.not(u));
                let r = d.and(u, s);
                let r = d.or(l, r);
                (d.top(r), d.ult(a, b))
            });
            check("not zero", w, |d, [x, y, _]| {
                let (x, z) = (d.xor(x, y), d.con(0, w));
                let n = d.sub(z, x);
                let r = d.or(x, n);
                let r = d.top(r);
                let z = d.eq(x, z);
                (r, d.not(z))
            });
            check("zero", w, |d, [x, _, _]| {
                let (n, one) = (d.not(x), d.con(u64::MAX, w));
                let l = d.add(x, one);
                let r = d.and(n, l);
                (d.top(r), d.is_zero(x))
            });
            check("carry of a complement", w, |d, [x, y, _]| {
                let n = d.not(x);
                let s = d.add(n, y);
                (d.ult(s, n), d.ult(x, y))
            });
            check("below after encryption", w, |d, [x, y, _]| {
                let (k, l) = (d.con(0xc7ad_6b84_c7ad_6b84, w), d.con(0x47bd_6f75_c7bd_6f75, w));
                let (x, y) = (d.xor(x, k), d.xor(y, l));
                let (nx, s, u) = (d.not(x), d.sub(x, y), d.xor(x, y));
                let (a, u) = (d.and(nx, y), d.not(u));
                let b = d.and(u, s);
                let r = d.or(a, b);
                (d.top(r), d.ult(x, y))
            });
            check("equal after encryption", w, |d, [x, y, _]| {
                let k = d.con(0xc7bd_6f75_c7bd_6f75, w);
                let (a, b) = (d.xor(x, k), d.xor(y, k));
                let (m, n) = (d.add(x, k), d.add(y, k));
                let (r, s) = (d.eq(a, b), d.eq(m, n));
                assert_eq!(r, s);
                (r, d.eq(x, y))
            });
            check("zero after encryption", w, |d, [x, y, _]| {
                let (k, one) = (d.con(0x4710_04f1_0010_04f1, w), d.con(u64::MAX, w));
                let x = d.xor(x, y);
                let x = d.xor(x, k);
                let (n, l) = (d.not(x), d.add(x, one));
                let r = d.and(n, l);
                (d.top(r), d.is_zero(x))
            });
            check("not zero after encryption", w, |d, [x, y, _]| {
                let (k, z) = (d.con(0x4710_04f1_0010_04f1, w), d.con(0, w));
                let x = d.xor(x, y);
                let x = d.xor(x, k);
                let n = d.sub(z, x);
                let r = d.or(x, n);
                let r = d.top(r);
                let z = d.eq(x, z);
                (r, d.not(z))
            });
            check("below a number", w, |d, [x, _, _]| {
                let (c, m) = (d.con(100, w), d.con(0u64.wrapping_sub(100), w));
                let (nx, s) = (d.not(x), d.add(x, m));
                let u = d.xor(x, c);
                let (a, u) = (d.and(nx, c), d.not(u));
                let b = d.and(u, s);
                let r = d.or(a, b);
                (d.top(r), d.ult(x, c))
            });
        }
    }

    #[test]
    fn bytes_in_larger_numbers() {
        let mut d = Dag::to_read();
        let mut m = Mixed::default();
        let b: [N; 2] = std::array::from_fn(|i| {
            let n = d.input(i as u32, 90 + i as u8);
            d.zext(n, 32)
        });
        let c = |d: &mut Dag, v: u64| d.con(v, 32);
        let (less, back) = (c(&mut d, 0x30u64.wrapping_neg()), c(&mut d, 0x8000_0000));
        // x - 0x30 < y - 0x30 without a comparison
        let (x, y) = (d.add(b[0], less), d.add(b[1], less));
        let (nx, s, t) = (d.not(x), d.sub(x, y), d.xor(x, y));
        let nt = d.not(t);
        let (p, q) = (d.and(nx, y), d.and(nt, s));
        let r = d.or(p, q);
        let (r, plain) = (d.top(r), d.ult(x, y));
        // x == 5 without a comparison
        let five = c(&mut d, 5);
        let (z, zero) = (d.xor(b[0], five), c(&mut d, 0));
        let minus = d.sub(zero, z);
        let e = d.or(z, minus);
        let e = d.and(e, back);
        let e = d.is_zero(e);
        let same = d.eq(b[0], five);
        // x ^ y == 0x23 without a comparison
        let key = c(&mut d, 0x23);
        let z = d.xor(b[0], b[1]);
        let z = d.xor(z, key);
        let minus = d.sub(zero, z);
        let sign = d.or(z, minus);
        let sign = d.top(sign);
        let differ = d.is_zero(z);
        let differ = d.not(differ);
        // the lower byte of a sum, taken from the sum and from its lower byte
        let sum = d.add(b[0], five);
        let (low, some, others) = (d.cut(sum, 0, 8), c(&mut d, 0x69), c(&mut d, 0x96));
        let low = d.zext(low, 32);
        let (u, v) = (d.and(low, some), d.and(sum, others));
        let whole = d.or(u, v);
        // a choice between two numbers by a mask
        let (g, h) = (c(&mut d, 0x1234_5678), c(&mut d, 0xec38_f519));
        let mask = d.sext(plain, 32);
        let other = d.not(mask);
        let (g1, h1) = (d.and(mask, g), d.and(other, h));
        let state = d.or(g1, h1);
        let state = d.eq(state, h);
        let not = d.not(plain);
        let all = [r, plain, e, same, whole, low, state, not, sign, differ];
        let new = m.all(&mut d, &all);
        assert!(m.refused.is_empty());
        for k in (0..all.len()).step_by(2) {
            let show = |n: N| d.cone(&[n]).iter().map(|n| (*n, *d.at(*n))).collect::<Vec<_>>();
            let text = (show(new[k]), show(new[k + 1]));
            assert!(equivalent(&mut m, &mut d, new[k], new[k + 1]), "{k}: {:?} and {:?}", text.0, text.1)
        }
    }

    #[test]
    fn rotations_of_bytes() {
        for by in [1u8, 2, 4, 7] {
            let mut d = Dag::to_read();
            let (x, k) = (d.input(0, 0x65), d.input(1, 0xd9));
            let (a, b) = (d.zext(x, 32), d.zext(k, 32));
            let (o, n) = (d.or(a, b), d.and(a, b));
            let t = d.sub(o, n);
            let (h, l) = (d.shl_by(t, by as u64), d.shr_by(t, 8 - by as u64));
            let (r, m) = (d.or(h, l), d.con(0xff, 32));
            let r = d.and(r, m);
            let c = d.con(7, 32);
            let (o, n) = (d.or(r, c), d.and(r, c));
            let s = d.add(o, n);
            let plain = d.xor(x, k);
            let plain = d.rol_by(plain, by);
            let plain = d.zext(plain, 32);
            let whole = d.add(plain, c);
            let mut m = Mixed::default();
            let new = m.all(&mut d, &[r, s]);
            assert_eq!(
                new,
                [plain, whole],
                "{by}: {:?}",
                d.cone(&new).iter().map(|n| (*n, *d.at(*n))).collect::<Vec<_>>()
            )
        }
    }

    /// A byte that is calculated in a register belongs to that operation, not to a later one that cuts it out.
    #[test]
    fn values_in_wider_types_are_seen_first() {
        let mut d = Dag::to_read();
        let (x, k, secret) = (d.input(0, 0x5a), d.con(0x98, 32), d.con(0x5bd1_e995, 32));
        let x = d.zext(x, 32);
        let (o, n) = (d.or(x, k), d.and(x, k));
        let (o, n) = (d.add(o, secret), d.add(n, secret));
        let first = d.sub(o, n);
        let later = d.byte(first, 0);
        assert!(first < later);
        let mut m = Mixed::default();
        let new = m.all(&mut d, &[first, later]);
        assert_eq!((d.at(new[0]).f, d.at(new[1]).f), (F::Cat, F::Xor));
        let made_by = |m: &Mixed, d: &Dag, n: N| m.seen(d).filter(|s| s.1 == n).map(|s| s.0).min();
        assert_eq!(made_by(&m, &d, new[1]), Some(first));
        // a condition without a comparison, of which only the opposite is there
        let (y, zero) = (d.input(1, 0x5a), d.con(0, 32));
        let y = d.zext(y, 32);
        let (o, n) = (d.or(first, y), d.and(first, y));
        let e = d.sub(o, n);
        let minus = d.sub(zero, e);
        let either = d.or(e, minus);
        let differs = d.cut(either, 31, 1);
        let new = m.all(&mut d, &[differs])[0];
        let same = d.at(new).a;
        assert_eq!((d.at(new).f, d.at(same).f), (F::Xor, F::Eq));
        assert_eq!(made_by(&m, &d, same), Some(differs))
    }

    /// A value and a key in front of a rotation, with a number added behind it.
    #[test]
    fn keys_in_front_of_rotations() {
        for own in [8u8, 16, 32, 64] {
            for w in [8u8, 16, 32, 64].into_iter().filter(|w| *w >= own) {
                for by in 1..8u8 {
                    let mut next = dice(own as u64 * 1000 + w as u64 * 10 + by as u64);
                    for round in 0..12 {
                        let mut d = Dag::to_read();
                        let x = d.open_input(0, own, 0x1234_5678_9abc_de65 & ones(own), ones(own), 0);
                        let key = [0x98, 0x3d, 0x80, 0x81][round % 4]
                            | if round < 4 { 0 } else { next(1 << 40) << 24 | next(1 << 24) };
                        let c = [7 * by as u64, next(256), ones(own) - next(9)][round % 3];
                        for how in 0..8 {
                            let k = d.con(key & ones(own), own);
                            let v = if how / 2 == 1 {
                                let (s, both, two) = (d.add(x, k), d.and(x, k), d.con(2, own));
                                let both = d.mul(both, two);
                                d.sub(s, both)
                            } else {
                                d.xor(x, k)
                            };
                            let v = if how / 2 == 2 {
                                let v = d.zext(v, w);
                                let (h, l) = (d.shl_by(v, by as u64), d.shr_by(v, (own - by) as u64));
                                let v = d.or(h, l);
                                d.cut(v, 0, own)
                            } else {
                                d.rol_by(v, by)
                            };
                            let v = d.zext(v, w);
                            let c = d.con(c, w);
                            let v = if how / 2 == 3 {
                                // the key behind the rotation, as a sum
                                let k = d.rol_by(k, by);
                                let v = d.rol_by(x, by);
                                let (v, k, two) = (d.zext(v, w), d.zext(k, w), d.con(2, w));
                                let both = d.and(v, k);
                                let both = d.mul(both, two);
                                let v = d.sub(v, both);
                                d.add(v, k)
                            } else {
                                v
                            };
                            let v = d.add(v, c);
                            let mut v = d.cut(v, 0, own);
                            // the short form
                            let k = d.con((if how % 2 == 0 { key } else { !key }) & ones(own), own);
                            let plain = d.xor(x, k);
                            let plain = d.rol_by(plain, by);
                            let c = if how % 2 == 0 { d.val(c) } else { d.val(c).wrapping_neg() };
                            let c = d.con(c & ones(own), own);
                            let plain = d.add(plain, c);
                            if how % 2 == 1 {
                                v = d.not(v)
                            }
                            assert_eq!(d.val(plain), d.val(v));
                            let mut m = Mixed::default();
                            let new = m.all(&mut d, &[v])[0];
                            assert_eq!(d.val(new), d.val(v));
                            let (price, least) = (m.price(&d, new, 0), m.price(&d, plain, 0));
                            assert!(price <= least, "{own} of {w} bits, by {by}, key {key:x}, {how}: {price}, {least}")
                        }
                    }
                }
            }
        }
    }

    /// Flattened code looks for its next block with comparisons of a state that a condition has chosen.
    #[test]
    fn a_choice_of_numbers_is_compared_as_its_condition() {
        let mut d = Dag::to_read();
        let [x, y, z] = [0, 1, 2].map(|i| d.open_input(i, 32, 0x1234_5678 >> i, u64::MAX, 0));
        let less = d.ult(x, y);
        let [first, second, middle, five, nine] = [0x38f5_82fa, 0xe527_195d, 0x8814_e8a2, 5, 9].map(|v| d.con(v, 32));
        let state = d.pick(less, first, second);
        let not = d.not(less);
        assert_eq!((d.ult(middle, state), d.ult(state, middle)), (not, less));
        assert_eq!((d.slt(state, five), d.slt(five, state)), (not, less));
        let state = d.pick(less, five, z);
        let below = d.ult(z, nine);
        let either = d.or(less, below);
        assert_eq!(d.ult(state, nine), either)
    }

    /// A comparison and its complement cost the same, and only the numbers of the program tell which one it has.
    #[test]
    fn comparisons_keep_the_numbers_of_the_program() {
        for (secret, key, want) in
            [(0xdc7b_f5d2u64, 0xddu64, 0x16u64), (0x7410_80a5, 0xf3, 0x5a), (0x6c3e_a808, 0x5f, 0x11)]
        {
            for (open, direct) in [(false, false), (true, false), (false, true), (true, true)] {
                let mut d = Dag::to_read();
                let mixed = |d: &mut Dag, a: N, b: N| {
                    let (o, n) = (d.or(a, b), d.and(a, b));
                    d.sub(o, n)
                };
                // every value is stored encrypted and taken out again
                let hide = d.con(secret, 32);
                let kept = |d: &mut Dag, v: N| {
                    let v = mixed(d, v, hide);
                    mixed(d, v, hide)
                };
                let [k, low, seven, one] = [key, 0xff, 7, 1].map(|v| d.con(v, 32));
                let w = if open { d.input(1, want as u8) } else { d.con(want, 8) };
                let (x, w) = (d.input(0, 0x5a), d.zext(w, 32));
                let x = d.zext(x, 32);
                let x = kept(&mut d, x);
                let x = mixed(&mut d, x, k);
                let x = kept(&mut d, x);
                let (h, l) = (d.shl_by(x, 1), d.shr_by(x, 7));
                let (h, l) = (kept(&mut d, h), kept(&mut d, l));
                let x = d.or(h, l);
                let x = kept(&mut d, x);
                let x = d.and(x, low);
                let x = kept(&mut d, x);
                let x = d.add(x, seven);
                let x = kept(&mut d, x);
                let x = d.and(x, low);
                let x = kept(&mut d, x);
                let x = mixed(&mut d, x, w);
                let zero = d.con(0, 32);
                let minus = d.sub(zero, x);
                let either = d.or(x, minus);
                let differ = d.shr_by(either, 31);
                let same = d.xor(differ, one);
                let same = if direct { d.cut(either, 31, 1) } else { d.cut(same, 0, 1) };
                let new = Mixed::default().all(&mut d, &[same])[0];
                assert_eq!(d.val(new), d.val(same));
                let new = if direct { d.not(new) } else { new };
                assert_eq!(d.at(new).f, F::Eq);
                let mut own: Vec<u64> = d.cone(&[new]).into_iter().filter_map(|n| d.number(n)).collect();
                own.sort();
                let mut all = vec![7, key, want];
                all.truncate(3 - open as usize);
                all.sort();
                assert_eq!(own, all, "key {key:x}, open {open}")
            }
        }
    }

    #[test]
    fn a_long_checksum() {
        for (w, factor) in [(32, 0x0100_0193u64), (64, 0x100_0000_01b3)] {
            let mut d = Dag::to_read();
            let k = d.con(factor, w);
            let mut h = d.con(0x2b7e_1516_89ab_cdef, w);
            let mut all = vec![];
            for i in 0..300u32 {
                let b = d.input(i, (i * 77 + 5) as u8);
                let b = d.zext(b, w);
                let x = d.xor(h, b);
                h = d.mul(x, k);
                all.push(h)
            }
            let mut m = Mixed::default();
            let new = m.all(&mut d, &all);
            assert!(m.refused.is_empty());
            for (i, n) in new.iter().enumerate().skip(1) {
                let x = *d.at(*n);
                assert_eq!((x.f, d.at(x.a).f, d.at(x.a).a), (F::Mul, F::Xor, new[i - 1]), "round {i}")
            }
        }
    }

    #[test]
    fn no_value_changes() {
        let mut dice = dice(91);
        for round in 0..900 {
            let mut d = if round % 2 == 0 { Dag::default() } else { Dag::to_read() };
            let mut all: Vec<N> = (0..6).map(|i| d.input(i, dice(256) as u8)).collect();
            while all.len() < 90 {
                // every other round makes long chains
                let last = if round % 4 < 2 { all.len() } else { 5 };
                let [a, b, c] = std::array::from_fn(|_| all[all.len() - 1 - dice(last as u64) as usize]);
                let w = d.width(a);
                let b = if d.width(b) < w { d.zext(b, w) } else { d.cut(b, 0, w) };
                let k = d.con(dice(1 << 40).wrapping_mul(0x9e37_79b9) & ones(w), w);
                let b = if dice(4) == 0 { k } else { b };
                let few = d.con(7, w);
                let n = match dice(30) {
                    0 | 1 => d.and(a, b),
                    2 | 3 => d.or(a, b),
                    4 | 5 => d.xor(a, b),
                    6 | 7 => d.add(a, b),
                    8 | 9 => d.sub(a, b),
                    10 => d.mul(a, b),
                    11 if w <= 32 => d.cat(a, b),
                    12 if w > 1 => {
                        let lo = dice(w as u64 - 1) as u8;
                        d.cut(a, lo, 1 + dice((w - lo) as u64) as u8)
                    }
                    13 => d.ult(a, b),
                    14 if d.width(c) == 1 => d.sext(c, 32),
                    15 => d.eq(a, b),
                    16 => d.slt(a, b),
                    17 => d.wide(F::HighU, a, b),
                    18 => d.wide(F::HighS, a, b),
                    19 => d.wide(F::DivU, a, k),
                    20 => d.wide(F::RemU, a, k),
                    21 => d.wide([F::DivS, F::RemS][round % 2], a, b),
                    22 | 23 if w >= 4 => {
                        let n = d.and(b, few);
                        d.shift([F::Shl, F::Shr, F::Sar][round % 3], a, n)
                    }
                    24 if w < 64 => d.sext(a, w + 1 + dice(64 - w as u64) as u8),
                    25 if d.width(c) == 1 => d.pick(c, a, b),
                    26 if w % 8 == 0 => d.rol_by(a, 1 + dice(w as u64 - 1) as u8),
                    27 if w <= 32 => {
                        let (x, y) = (d.zext(a, 2 * w), d.zext(b, 2 * w));
                        d.mul(x, y)
                    }
                    28 => d.word(a),
                    29 if w % 8 == 0 => {
                        let b: Vec<N> = (0..w / 8).map(|_| all[dice(6) as usize]).collect();
                        let x = b[1..].iter().fold(b[0], |l, h| d.cat(*h, l));
                        d.word(x)
                    }
                    _ => d.not(a),
                };
                all.push(n)
            }
            let mut m = Mixed::default();
            let new = m.all(&mut d, &all);
            if let Some((a, b)) = m.refused.first() {
                panic!("round {round}: {:?} became {:?}", d.at(*a), d.at(*b))
            }
            let (old, now) = (d.cone(&all), d.cone(&new));
            let (mut x, mut y) = (vec![], vec![]);
            for _ in 0..12 {
                let v: [u8; 6] = std::array::from_fn(|_| dice(256) as u8);
                d.eval(&old, |i| v[i as usize], &mut x);
                d.eval(&now, |i| v[i as usize], &mut y);
                for (a, b) in all.iter().zip(&new) {
                    assert_eq!(x[*a as usize], y[*b as usize], "round {round}: {:?} became {:?}", d.at(*a), d.at(*b))
                }
            }
        }
    }

    /// Sums that share bits with a rotation: with a factor for each bit, and in more places than a table has room for.
    #[test]
    fn many_factors_in_a_sum() {
        let term = |of: &[Atom], mask: u64, c: u64| (vec![Conj { of: of.to_vec(), mask }], c);
        let each = |n: N, low: i8, bits: u64| {
            (0..bits).map(|k| term(&[(n, low)], 1 << k, 2 * k + 3)).collect::<Vec<(Vec<Conj>, u64)>>()
        };
        let sum = |terms: Vec<(Vec<Conj>, u64)>| Form { w: 64, c: 0, terms: terms.into_iter().collect() }.tidy();
        let mut d = Dag::to_read();
        let [x, y] = [0, 1].map(|i| d.open_input(i, 64, 0x9e37_79b9_7f4a_7c15u64 >> i, u64::MAX, 0));
        let both: [Atom; 2] = [(x, 3), (y, 3)];
        let many = [each(x, 1, 40), each(y, 1, 40), vec![term(&[(x, 1), (y, 1)], ones(40), 5)]].concat();
        let places = vec![
            term(&both[..1], 31, 3),
            term(&both[1..], 31, 3),
            term(&both, 1, 8),
            term(&both, 4, 4),
            term(&both, 16, 2),
        ];
        for (terms, count) in [(many, 81), (places, 5)] {
            let f = sum(terms);
            assert_eq!(f.terms.len(), count);
            let n = Mixed::default().emit(&mut d, &f);
            let cone = d.cone(&[n]);
            let mut out = vec![];
            for v in [[0, 0], [u64::MAX; 2], [0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3211], [u64::MAX, 0x5a5a_5a5a]] {
                let one = |m: &[Conj]| m[0].of.iter().fold(m[0].mask, |r, a| r & v[(a.0 == y) as usize] >> a.1);
                let want = f.terms.iter().fold(0u64, |s, (m, c)| s.wrapping_add(one(m).wrapping_mul(*c)));
                d.eval(&cone, |i| v[i as usize], &mut out);
                assert_eq!(out[n as usize], want, "{count} terms, {v:x?}")
            }
        }
        // a rotation is still found if each of its lower bits is there once more with another factor
        let mut f = sum([vec![term(&[(x, 0)], ones(52), 1 << 12)], each(x, 52, 12)].concat());
        let turned = d.rol_by(x, 12);
        assert_eq!(Mixed::default().turned(&mut d, &mut f), Some((1, turned)))
    }

    /// Each value is there twice in the next one, so there are far more paths than formulas.
    #[test]
    fn complements_in_a_long_calculation() {
        for turned in [false, true] {
            let mut d = Dag::to_read();
            let p = d.open_input(0, 32, 7, u64::MAX, 0);
            let mut x = if turned { d.not(p) } else { p };
            for i in 0..64 {
                let k = d.con(0x0123_4567 + 77 * i, 32);
                let sum = d.add(x, k);
                x = d.xor(x, sum)
            }
            let other = Mixed::default().unturned(&mut d, x, 0);
            assert_eq!(other.map(|n| d.val(n)), turned.then_some(!d.val(x) & ones(32)))
        }
    }

    #[test]
    fn a_value_moved_out_of_its_width_is_no_rotation() {
        let turn = |low: i8, high: i8| turn_of(&[(low, 0), (high, 0)].into_iter().collect(), 8);
        assert_eq!((turn(-3, 5), turn(-8, 0), turn(-3, 4)), (Some(3), None, None))
    }
}
