//! What the parts of a condition say about each other when all of them have to hold.

use crate::compare::{summed, view, View};
use crate::dag::{ones, Dag, F, N};
use crate::mixed::Mixed;
use std::collections::BTreeSet;

const MOST_PARTS: usize = 40;
/// Bits that are followed for one part of a condition.
const MOST_BITS: usize = 2_000;

/// Bits of which the exclusive or is known.
type Line = (BTreeSet<(N, u8)>, bool);

/// Each line has a bit that no other line contains, so a sum of bits has one shortest form.
#[derive(Default)]
struct Known {
    lines: Vec<((N, u8), Line)>,
    /// The lines cannot all hold.
    never: bool,
}

/// The bits that one bit is the exclusive or of, and whether the result is turned.
fn line(m: &mut Mixed, d: &mut Dag, n: N, k: u8, left: &mut usize) -> Option<Line> {
    let (mut set, mut turned) = (BTreeSet::new(), false);
    if !summed(d, n, k, &mut set, &mut turned, left) {
        return None;
    }
    let mut own = BTreeSet::new();
    for (n, k) in set {
        let mut bits = BTreeSet::from([(n, k)]);
        if matches!(d.at(n).f, F::Add | F::Sub | F::Mul) {
            // a bit of a sum depends on nothing above it, so every width of the sum has the same one
            let low = d.cut(n, 0, k + 1);
            let low = m.same_sum(d, low);
            bits.clear();
            if !summed(d, low, k, &mut bits, &mut turned, left) {
                return None;
            }
        }
        own = &own ^ &bits
    }
    Some((own, turned))
}

impl Known {
    fn reduced(&self, (mut set, mut on): Line) -> Line {
        for (at, l) in &self.lines {
            if set.contains(at) {
                set = &set ^ &l.0;
                on ^= l.1
            }
        }
        (set, on)
    }

    fn learn(&mut self, l: Line) {
        let l = self.reduced(l);
        let Some(at) = l.0.last().copied() else {
            self.never |= l.1;
            return;
        };
        for x in self.lines.iter_mut().filter(|x| x.1 .0.contains(&at)) {
            x.1 = (&x.1 .0 ^ &l.0, x.1 .1 ^ l.1)
        }
        self.lines.push((at, l))
    }

    /// Follows that bit `k` of a formula is `on` down to its parts.
    fn require(&mut self, m: &mut Mixed, d: &mut Dag, n: N, k: u8, on: bool, left: &mut usize) {
        if *left == 0 {
            return;
        }
        *left -= 1;
        let x = *d.at(n);
        match (x.f, on) {
            (F::And, true) | (F::Or, false) => {
                self.require(m, d, x.a, k, on, left);
                self.require(m, d, x.b, k, on, left)
            }
            (F::And | F::Or, _) if d.number(x.b).is_some_and(|v| (v >> k & 1 == 1) != on) => {
                self.require(m, d, x.a, k, on, left)
            }
            (F::Xor, _) if d.number(x.b).is_some() => self.require(m, d, x.a, k, on ^ (d.val(x.b) >> k & 1 == 1), left),
            (F::Cut, _) => self.require(m, d, x.a, x.b as u8 + k, on, left),
            (F::Cat, _) if k < x.c as u8 => self.require(m, d, x.b, k, on, left),
            (F::Cat, _) => self.require(m, d, x.a, k - x.c as u8, on, left),
            (F::Sext, _) => self.require(m, d, x.a, k.min(x.b as u8 - 1), on, left),
            (F::Eq, true) if d.number(x.b).is_some() => {
                let v = d.val(x.b);
                (0..d.width(x.a)).for_each(|i| self.require(m, d, x.a, i, v >> i & 1 == 1, left))
            }
            _ => {
                if let Some((set, turned)) = line(m, d, n, k, left) {
                    self.learn((set, turned ^ on))
                }
            }
        }
    }

    /// The value of bit `k` of a formula, if it follows from what is known.
    fn bit(&self, m: &mut Mixed, d: &mut Dag, n: N, k: u8, left: &mut usize) -> Option<bool> {
        if *left == 0 {
            return None;
        }
        *left -= 1;
        if d.may(n) >> k & 1 == 0 {
            return Some(false);
        }
        if d.must(n) >> k & 1 == 1 {
            return Some(true);
        }
        let x = *d.at(n);
        let own = match x.f {
            F::And | F::Or => {
                let strong = x.f == F::Or;
                match (self.bit(m, d, x.a, k, left), self.bit(m, d, x.b, k, left)) {
                    (Some(v), _) | (_, Some(v)) if v == strong => Some(strong),
                    (Some(_), Some(_)) => Some(!strong),
                    _ => None,
                }
            }
            F::Cut => return self.bit(m, d, x.a, x.b as u8 + k, left),
            F::Cat if k < x.c as u8 => return self.bit(m, d, x.b, k, left),
            F::Cat => return self.bit(m, d, x.a, k - x.c as u8, left),
            F::Sext => return self.bit(m, d, x.a, k.min(x.b as u8 - 1), left),
            F::Xor => match (self.bit(m, d, x.a, k, left), self.bit(m, d, x.b, k, left)) {
                (Some(a), Some(b)) => Some(a ^ b),
                _ => None,
            },
            _ => None,
        };
        if own.is_some() {
            return own;
        }
        let l = line(m, d, n, k, left)?;
        let (set, on) = self.reduced(l);
        set.is_empty().then_some(on)
    }

    /// The bits of a value that can be 1 and those that are.
    fn bits(&self, m: &mut Mixed, d: &mut Dag, n: N) -> (u64, u64) {
        let mut left = MOST_BITS;
        (0..d.width(n)).fold((0, 0), |(may, must), k| match self.bit(m, d, n, k, &mut left) {
            Some(true) => (may | 1 << k, must | 1 << k),
            Some(false) => (may, must),
            None => (may | 1 << k, must),
        })
    }
}

/// The parts that all have to hold for a bit to be `on`.
fn parts(d: &mut Dag, n: N, on: bool, all: &mut Vec<N>) {
    // a condition that is used several times is looked at once
    let (mut work, mut had) = (vec![(n, on)], BTreeSet::new());
    while let Some((n, on)) = work.pop() {
        if all.len() > MOST_PARTS {
            return;
        }
        if !had.insert((n, on)) {
            continue;
        }
        let x = *d.at(n);
        match (x.f, on) {
            (F::And, true) | (F::Or, false) => work.extend([(x.b, on), (x.a, on)]),
            (F::Xor, _) if d.number(x.b) == Some(1) => work.push((x.a, !on)),
            _ => {
                let n = if on { n } else { d.not(n) };
                if !all.contains(&n) {
                    all.push(n)
                }
            }
        }
    }
}

/// One comparison for each part of a value whose bits are all 1, or all 0.
fn apart(d: &mut Dag, n: N, all: &mut Vec<N>) {
    let x = *d.at(n);
    let Some(v) = (x.f == F::Eq).then(|| d.number(x.b)).flatten() else {
        all.push(n);
        return;
    };
    let mut work = vec![(x.a, v)];
    while let Some((n, v)) = work.pop() {
        let (x, w) = (*d.at(n), d.width(n));
        match x.f {
            F::And if v == ones(w) => work.extend([(x.b, v), (x.a, v)]),
            F::Or if v == 0 => work.extend([(x.b, v), (x.a, v)]),
            F::Xor if d.number(x.b).is_some() => work.push((x.a, v ^ d.val(x.b))),
            _ => {
                let v = d.con(v, w);
                all.push(d.eq(n, v))
            }
        }
    }
}

impl Mixed {
    /// A condition of several parts, each of which is only as strong as the others leave it.
    pub(crate) fn chain(&mut self, d: &mut Dag, n: N) -> Option<N> {
        let on = match d.at(n) {
            x if x.f == F::Xor && d.number(x.b) == Some(1) => d.at(x.a).f != F::And,
            x => x.f != F::Or,
        };
        let mut all = vec![];
        parts(d, n, on, &mut all);
        if all.len() > MOST_PARTS {
            return None;
        }
        let never = d.con(!on as u64, 1);
        let known = |m: &mut Mixed, d: &mut Dag, all: &[N], but: usize| {
            let (mut k, mut left) = (Known::default(), MOST_BITS);
            all.iter().enumerate().filter(|p| p.0 != but).for_each(|p| k.require(m, d, *p.1, 0, true, &mut left));
            k
        };
        let several = all.len() > 1;
        for i in (0..all.len()).filter(|_| several) {
            let View::In(x, r) = view(d, all[i]) else { continue };
            let k = known(self, d, &all, i);
            if k.never {
                return Some(never);
            }
            let (may, must) = k.bits(self, d, x);
            // the smallest and the largest number with these bits
            let r: Vec<(u64, u64)> =
                r.iter().map(|(a, z)| ((*a).max(must), (*z).min(may))).filter(|p| p.0 <= p.1).collect();
            let single = matches!(r[..], [(a, z)] if a == z);
            if let Some(new) = self.within(d, x, r) {
                if self.price(d, new, 0) < self.price(d, all[i], 0) || single {
                    all[i] = new
                }
            }
        }
        let mut more = vec![];
        all.iter().for_each(|n| parts(d, *n, true, &mut more));
        all = more;
        // single bits go before comparisons, which say more
        let mut order: Vec<usize> = (0..all.len()).collect();
        order.sort_by_key(|i| d.at(all[*i]).f == F::Eq);
        let mut kept: Vec<bool> = vec![true; all.len()];
        for i in order {
            let others: Vec<N> = (0..all.len()).filter(|j| *j != i && kept[*j]).map(|j| all[j]).collect();
            let k = known(self, d, &others, usize::MAX);
            let mut left = MOST_BITS;
            let sure = k.bit(self, d, all[i], 0, &mut left).or_else(|| {
                let View::In(x, r) = view(d, all[i]) else { return None };
                let (may, must) = k.bits(self, d, x);
                let meets = r.iter().any(|(a, z)| *a <= may && must <= *z);
                let inside = r.iter().any(|(a, z)| *a <= must && may <= *z);
                (!meets || inside).then_some(inside)
            });
            match sure {
                _ if k.never => return Some(never),
                Some(false) => return Some(never),
                Some(true) => kept[i] = false,
                None => {}
            }
        }
        let mut single = vec![];
        all.iter().zip(&kept).filter(|x| *x.1).for_each(|x| apart(d, *x.0, &mut single));
        let whole = all.iter().zip(&kept).filter(|x| *x.1).map(|x| *x.0).collect::<Vec<N>>();
        let [a, b] = [whole, single].map(|all| {
            let r = all.into_iter().reduce(|a, b| d.and(a, b)).unwrap_or_else(|| d.con(1, 1));
            if on {
                r
            } else {
                d.not(r)
            }
        });
        Some(if self.price(d, b, 0) < self.price(d, a, 0) { b } else { a })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each condition is there twice in the next one, so there are far more paths than conditions.
    #[test]
    fn conditions_that_are_used_twice() {
        let mut d = Dag::to_read();
        let b: Vec<N> = (0..17).map(|i| d.open_input(i, 1, 1, 1, 0)).collect();
        let mut n = b[0];
        for _ in 0..40 {
            let p = b[1..9].iter().fold(n, |a, b| d.and(a, *b));
            let q = b[9..].iter().fold(n, |a, b| d.and(a, *b));
            n = d.and(p, q)
        }
        let new = Mixed::default().conditions(&mut d, &[n])[&n];
        assert_eq!(d.cone(&[new]).len(), 17 + 16)
    }
}
