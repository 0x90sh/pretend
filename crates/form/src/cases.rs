//! Whether a bit is ever 1, decided by the signs in its formula and the carries into the highest
//! bits of its sums. Overflow, saturation and the upper half of a wide sum depend on nothing else.

use crate::dag::{ones, Dag, Known, F, N};
use pretend_core::code::FxMap;

/// Formulas that are looked at, over all cases together.
const MOST_STEPS: usize = 60_000;
/// Values that are chosen at the same time. Each one is a call inside of the one before.
const MOST_CHOSEN: usize = 256;

/// What a case is about. Values that were chosen independently of each other may contradict each
/// other, which only adds cases that never happen.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Bit {
    /// A bit of a formula that is not only a copy of another one.
    At(N, u8),
    /// The sum of both numbers without their highest bits reaches the highest bit.
    Sum(N, N),
    /// The first number is not below the second one, both without their highest bits.
    Low(N, N),
}

struct Cases<'a> {
    d: &'a Dag,
    cone: Vec<N>,
    place: FxMap<N, usize>,
    /// Formulas of which the highest bit is read.
    tops: Vec<bool>,
    known: Vec<Known>,
    chosen: Vec<(Bit, bool)>,
    left: usize,
}

/// Whether the cases show that a bit is never 1.
pub fn never(d: &Dag, root: N) -> bool {
    let cone = d.cone(&[root]);
    if d.width(root) != 1 || cone.len() > MOST_STEPS {
        return false;
    }
    let place: FxMap<N, usize> = cone.iter().enumerate().map(|(i, n)| (*n, i)).collect();
    let mut tops = vec![false; cone.len()];
    for (i, n) in cone.iter().enumerate().rev() {
        let x = d.at(*n);
        let up = tops[i];
        let mut read = |n: N| tops[place[&n]] = true;
        match x.f {
            F::Cut if x.b + x.w as u32 == d.width(x.a) as u32 => read(x.a),
            F::Sext => read(x.a),
            F::Ult | F::Slt => [x.a, x.b].into_iter().for_each(read),
            F::Add | F::Sub | F::And | F::Or | F::Xor if up => [x.a, x.b].into_iter().for_each(read),
            F::Pick if up => [x.b, x.c].into_iter().for_each(read),
            F::Cat if up => read(x.a),
            _ => {}
        }
    }
    let known = vec![Known::open(1); cone.len()];
    let mut c = Cases { d, cone, place, tops, known, chosen: vec![], left: MOST_STEPS };
    !c.possible(0)
}

impl Cases<'_> {
    fn at(&self, n: N) -> Known {
        self.known[self.place[&n]]
    }

    fn chosen(&self, b: Bit) -> Result<bool, Bit> {
        self.chosen.iter().find(|c| c.0 == b).map(|c| c.1).ok_or(b)
    }

    /// A bit from the formula that it was copied from.
    fn origin(&self, n: N, bit: u8) -> Result<bool, Bit> {
        let (mut m, mut k, mut turned) = (n, bit, false);
        loop {
            let x = self.d.at(m);
            let fixed = |b: N| self.d.number(b).map(|v| v >> k & 1 == 1);
            (m, k) = match x.f {
                F::Cut => (x.a, k + x.b as u8),
                F::Cat if k < x.c as u8 => (x.b, k),
                F::Cat => (x.a, k - x.c as u8),
                F::Sext => (x.a, k.min(x.b as u8 - 1)),
                F::And if fixed(x.b) == Some(true) => (x.a, k),
                F::Or if fixed(x.b) == Some(false) => (x.a, k),
                F::Xor if fixed(x.b).is_some() => {
                    turned ^= fixed(x.b) == Some(true);
                    (x.a, k)
                }
                _ => break,
            }
        }
        let v = if m == n { None } else { self.at(m).bit(k) };
        Ok(turned ^ v.map_or_else(|| self.chosen(Bit::At(m, k)), Ok)?)
    }

    fn top(&self, n: N) -> Result<bool, Bit> {
        let top = self.d.width(n) - 1;
        self.at(n).bit(top).map_or_else(|| self.origin(n, top), Ok)
    }

    fn sum(&self, a: N, b: N) -> Result<bool, Bit> {
        let low = ones(self.d.width(a)) >> 1;
        let (x, y) = (self.at(a), self.at(b));
        if (x.may & low) + (y.may & low) <= low {
            return Ok(false);
        }
        if (x.must & low) + (y.must & low) > low {
            return Ok(true);
        }
        self.chosen(Bit::Sum(a.min(b), a.max(b)))
    }

    fn low(&self, a: N, b: N) -> Result<bool, Bit> {
        let low = ones(self.d.width(a)) >> 1;
        let (x, y) = (self.at(a), self.at(b));
        if a == b || x.must & low >= y.may & low {
            return Ok(true);
        }
        if x.may & low < y.must & low {
            return Ok(false);
        }
        let y = self.d.at(a);
        if y.f == F::Xor && self.d.number(y.b).is_some_and(|k| k & low == low) {
            // the complement of a number is below another one if the sum of both is too large
            return Ok(!self.sum(y.a, b)?);
        }
        self.chosen(Bit::Low(a, b))
    }

    /// What is known about a formula in this case, or what has to be chosen first.
    fn look(&self, i: usize) -> Result<Known, Bit> {
        let n = self.cone[i];
        let x = *self.d.at(n);
        let own = self.d.known(n);
        if x.f == F::Con {
            return Ok(own);
        }
        let mut k = self.d.know(&x, |n| self.at(n));
        (k.may, k.must) = (k.may & own.may, k.must | own.must);
        let mut parts = x.parts().map(|p| self.at(p));
        if x.f != F::In && parts.all(|p| p.may == p.must) {
            let mut v = [0; 3];
            v.iter_mut().zip(x.parts()).for_each(|(v, p)| *v = self.at(p).may);
            let v = self.d.calc(&x, v[0], v[1], v[2]);
            return Ok(Known { v, may: v, must: v });
        }
        let top = 1u64 << (x.w - 1);
        let bit = |on: bool| Known { v: 0, may: on as u64, must: on as u64 };
        match x.f {
            F::Eq => {
                let (a, b) = (self.at(x.a), self.at(x.b));
                if a.must & !b.may | b.must & !a.may != 0 {
                    return Ok(bit(false));
                }
            }
            F::Ult | F::Slt => {
                let sum = *self.d.at(x.a);
                if x.f == F::Ult && sum.f == F::Add && [sum.a, sum.b].contains(&x.b) {
                    // the sum of two numbers is below one of them if it was too large
                    let all = [self.top(sum.a)?, self.top(sum.b)?, self.sum(sum.a, sum.b)?];
                    return Ok(bit(all.iter().filter(|b| **b).count() > 1));
                }
                let (a, b) = (self.top(x.a)?, self.top(x.b)?);
                return Ok(bit(if a != b { (x.f == F::Slt) == a } else { !self.low(x.a, x.b)? }));
            }
            F::Add | F::Sub if self.tops[i] && (k.may ^ k.must) & top != 0 => {
                let on = if x.f == F::Add {
                    self.top(x.a)? ^ self.top(x.b)? ^ self.sum(x.a, x.b)?
                } else {
                    self.top(x.a)? ^ !self.top(x.b)? ^ self.low(x.a, x.b)?
                };
                k.may &= !top | (on as u64) << (x.w - 1);
                k.must |= (on as u64) << (x.w - 1)
            }
            _ => {}
        }
        if (self.tops[i] || x.w == 1) && (k.may ^ k.must) & top != 0 {
            let on = self.origin(n, x.w - 1)?;
            k.may &= !top | (on as u64) << (x.w - 1);
            k.must |= (on as u64) << (x.w - 1)
        }
        Ok(k)
    }

    /// Whether the last formula can be 1, with everything in front of this one looked at.
    fn possible(&mut self, from: usize) -> bool {
        for i in from..self.cone.len() {
            if self.left == 0 {
                return true;
            }
            self.left -= 1;
            match self.look(i) {
                Ok(k) => self.known[i] = k,
                Err(_) if self.chosen.len() == MOST_CHOSEN => return true,
                Err(b) => {
                    return [false, true].into_iter().any(|on| {
                        self.chosen.push((b, on));
                        let r = self.possible(i);
                        self.chosen.pop();
                        r
                    })
                }
            }
        }
        self.known.last().is_none_or(|k| k.may & 1 == 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upper_half_of_a_sum() {
        for w in [8, 32, 64] {
            let mut d = Dag::to_read();
            let [x, y] = [0, 1].map(|i| d.open_input(i, w, 3, u64::MAX, 0));
            let low = d.add(x, y);
            let carry = d.ult(low, x);
            let carry = d.zext(carry, w);
            let [p, q] = [x, y].map(|n| d.sar_by(n, w as u64 - 1));
            let high = d.add(p, q);
            let high = d.add(high, carry);
            let (zero, one, ones) = (d.con(0, w), d.con(1, w), d.con(u64::MAX, w));
            // the carry as it is written without the sum, and signs that are read from the registers
            let not = d.not(x);
            let other = d.ult(not, y);
            let other = d.zext(other, w);
            let [p, q] = [x, y].map(|n| d.top(n));
            let [p, q] = [p, q].map(|n| d.sext(n, w));
            let sum = d.add(p, q);
            let other = d.add(sum, other);
            for high in [high, other] {
                let [above, below, equal] = [d.slt(zero, high), d.slt(high, ones), d.eq(high, one)];
                assert!([above, below, equal].iter().all(|n| never(&d, *n)));
                let [negative, zero] = [d.slt(high, zero), d.eq(high, zero)];
                assert!(!never(&d, negative) && !never(&d, zero))
            }
        }
    }

    /// Far more values to choose than calls that fit into a stack.
    #[test]
    fn a_long_row_of_bits() {
        let mut d = Dag::to_read();
        let bits: Vec<N> = (0..25_000).map(|i| d.open_input(i, 1, 0, 1, 0)).collect();
        let any = bits[1..].iter().fold(bits[0], |a, b| d.or(a, *b));
        assert!(!never(&d, any))
    }

    /// Formulas over two short numbers, compared with all their values.
    #[test]
    fn nothing_wrong_is_shown() {
        const W: u8 = 5;
        let mut state = 7u64;
        let mut dice = |n: usize| {
            state = state.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
            (state >> 33) as usize % n
        };
        let (mut shown, mut all) = (0, 0);
        for round in 0..1500 {
            let mut d = Dag::to_read();
            let mut words = vec![d.open_input(0, W, 0, u64::MAX, 0), d.open_input(1, W, 0, u64::MAX, 0)];
            words.extend([0, 1, 15, 16, 31].map(|k| d.con(k, W)));
            let mut bits = vec![];
            for _ in 0..3 + dice(9) {
                let [a, b] = [0; 2].map(|_| words[dice(words.len())]);
                let bit = match dice(4) {
                    0 => d.ult(a, b),
                    1 => d.slt(a, b),
                    2 => d.eq(a, b),
                    _ => d.top(a),
                };
                bits.push(bit);
                let c = bits[dice(bits.len())];
                words.push(match dice(9) {
                    0 | 1 => d.add(a, b),
                    2 | 3 => d.sub(a, b),
                    4 => d.and(a, b),
                    5 => d.xor(a, b),
                    6 => d.sext(c, W),
                    7 => d.zext(c, W),
                    _ => d.pick(c, a, b),
                });
                let (p, q) = (bits[dice(bits.len())], bits[dice(bits.len())]);
                bits.push(match dice(3) {
                    0 => d.and(p, q),
                    1 => d.or(p, q),
                    _ => d.xor(p, q),
                })
            }
            let root = bits[bits.len() - 1];
            if d.number(root).is_some() {
                continue;
            }
            let cone = d.cone(&[root]);
            let mut out = vec![];
            let is = (0..1u64 << (2 * W)).any(|v| {
                d.eval(&cone, |i| v >> (i * W as u32) & ones(W), &mut out);
                out[root as usize] == 1
            });
            let said = never(&d, root);
            assert!(!(said && is), "round {round}: {:?}", cone.iter().map(|n| (*n, *d.at(*n))).collect::<Vec<_>>());
            shown += said as usize;
            all += !is as usize
        }
        println!("{shown} of {all}");
        assert!(all > 20 && shown * 2 > all, "{shown} of {all}")
    }
}
