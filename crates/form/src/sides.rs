//! `a - b - 1` and `b - a` are complements of each other. Logic over one of them can be written with
//! the other one, and it depends on the rest of a function which of them it has anyway.

use crate::dag::{Dag, F, N};
use crate::mixed::Mixed;
use pretend_core::code::FxMap;

/// Pairs that are tried, and formulas that are looked at for each of them.
const MOST_PAIRS: usize = 16;
const MOST_NODES: usize = 20_000;

impl Mixed {
    /// Writes logic over complements with the one that makes all these formulas together the shortest.
    /// Returns what became of each formula, or nothing if all stay as they are.
    pub fn sides(&mut self, d: &mut Dag, roots: &[N]) -> FxMap<N, N> {
        let cone = d.cone(roots);
        let mut best = FxMap::default();
        if cone.len() > MOST_NODES {
            return best;
        }
        let sums: Vec<N> = cone.iter().copied().filter(|n| matches!(d.at(*n).f, F::Add | F::Sub)).collect();
        let pairs = self.complements(d, &sums);
        if pairs.is_empty() {
            return best;
        }
        let mut cost = self.shared(d, roots, &[]);
        for (a, b) in pairs.into_iter().take(MOST_PAIRS) {
            for (from, to) in [(a, b), (b, a)] {
                self.prefer(d, from, to);
                let new = self.again(d, &cone, &[a, b]);
                let now: Vec<N> = roots.iter().map(|r| new[r]).collect();
                let c = self.shared(d, &now, &[]);
                if c < cost {
                    (best, cost) = (new, c)
                } else {
                    self.preferred.pop();
                }
            }
        }
        self.preferred.clear();
        best
    }

    fn again(&mut self, d: &mut Dag, cone: &[N], free: &[N]) -> FxMap<N, N> {
        let mut new: FxMap<N, N> = FxMap::default();
        for n in cone {
            let x = *d.at(*n);
            let mut p = [0; 3];
            p.iter_mut().zip(x.parts()).for_each(|(p, i)| *p = new[&i]);
            let same = p.iter().zip(x.parts()).all(|(p, i)| *p == i);
            let mut m = if same { *n } else { d.with(&x, p) };
            if x.w > 1 && matches!(x.f, F::And | F::Or | F::Xor | F::Cat | F::Cut) {
                if let Some(e) = self.other_side(d, *n) {
                    if self.shared(d, &[e], free) < self.shared(d, &[m], free) {
                        m = e
                    }
                }
            }
            new.insert(*n, m);
        }
        new
    }

    /// The price of formulas in which everything that is used several times counts once.
    fn shared(&self, d: &Dag, roots: &[N], free: &[N]) -> u32 {
        let mut had: FxMap<N, ()> = free.iter().map(|n| (*n, ())).collect();
        let (mut work, mut sum) = (roots.to_vec(), 0);
        while let Some(n) = work.pop() {
            if had.insert(n, ()).is_none() {
                sum += self.own_price(d, d.at(n));
                work.extend(d.at(n).parts())
            }
        }
        sum
    }
}
