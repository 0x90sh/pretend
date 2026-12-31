//! What several comparisons of the same values say together, as one comparison.

use crate::dag::{ones, Dag, Node, F, N};
use crate::mixed::Mixed;
use crate::short::full;
use pretend_core::code::FxMap;
use std::collections::BTreeSet;

/// Numbers from ranges with both ends, which do not touch, the lowest first.
type Ranges = Vec<(u64, u64)>;

const MOST_ATOMS: usize = 6;
const MOST_STATES: usize = 1 << 10;
/// Groups whose comparison is tried in both directions.
const MOST_TURNED: usize = 3;
const MOST_BITS_APART: usize = 4;
/// Conditions that all have to hold, and how deep the values that they test are followed.
const MOST_IN_A_ROW: usize = 24;
const DEEP_SIGNS: u32 = 8;
/// Bits that are followed to find the parity of a byte.
const MOST_BITS: usize = 256;

/// Two values are equal, or one is below the other as unsigned and as signed numbers.
mod pair {
    pub const SAME: u8 = 1;
    pub const LESS_LESS: u8 = 2;
    pub const LESS_MORE: u8 = 4;
    pub const MORE_LESS: u8 = 8;
    pub const MORE_MORE: u8 = 16;
    pub const LESS: u8 = LESS_LESS | LESS_MORE;
    pub const SIGNED_LESS: u8 = LESS_LESS | MORE_LESS;
    pub const ALL: u8 = 31;

    pub fn swapped(s: u8) -> u8 {
        s & SAME | (s & LESS_LESS) << 3 | (s & MORE_MORE) >> 3 | (s & LESS_MORE) << 1 | (s & MORE_LESS) >> 1
    }
}

#[derive(Clone, PartialEq, Debug)]
pub(crate) enum View {
    /// The value is in one of the ranges.
    In(N, Ranges),
    Pair(N, N, u8),
    Bit(N),
}

/// One thing that several bits depend on.
struct Group {
    of: View,
    atoms: Vec<usize>,
    /// The bits that are on, for each case.
    states: Vec<usize>,
    /// For ranges, where each case is.
    at: Ranges,
}

fn joined(mut r: Ranges) -> Ranges {
    r.sort_unstable();
    let mut out: Ranges = vec![];
    for (a, z) in r {
        match out.last_mut() {
            Some(l) if l.1 == u64::MAX || a <= l.1 + 1 => l.1 = l.1.max(z),
            _ => out.push((a, z)),
        }
    }
    out
}

/// The ranges of `x` if `x + by` is in these.
fn moved(r: &Ranges, by: u64, w: u8) -> Ranges {
    let m = ones(w);
    let mut out = vec![];
    for (a, z) in r {
        let (a, z) = (a.wrapping_sub(by) & m, z.wrapping_sub(by) & m);
        if a <= z {
            out.push((a, z))
        } else {
            out.extend([(0, z), (a, m)])
        }
    }
    joined(out)
}

/// The ranges of `x` if `by - x` is in these.
fn mirrored(r: &Ranges, by: u64, w: u8) -> Ranges {
    let turned = r.iter().map(|(a, z)| (!z & ones(w), !a & ones(w))).collect();
    moved(&joined(turned), by.wrapping_neg().wrapping_sub(1), w)
}

fn inverse(odd: u64) -> u64 {
    (0..6).fold(odd, |i, _| i.wrapping_mul(2u64.wrapping_sub(odd.wrapping_mul(i))))
}

/// The value that decides, without numbers that were added to it.
fn inner(d: &Dag, mut n: N, mut r: Ranges) -> View {
    for _ in 0..6 {
        let x = *d.at(n);
        let (k, w) = (right(d, &x), x.w);
        let single = matches!(r[..], [(a, z)] if a == z).then(|| r[0].0);
        (n, r) = match (x.f, k, single) {
            (F::Add, Some(k), _) => (x.a, moved(&r, k, w)),
            (F::Xor, Some(k), _) if k == 1 << (w - 1) => (x.a, moved(&r, k, w)),
            (F::Xor, Some(k), _) if k == ones(w) => (x.a, mirrored(&r, k, w)),
            (F::Xor, Some(k), Some(v)) => (x.a, vec![(v ^ k, v ^ k)]),
            (F::Mul, Some(k), Some(v)) if k & 1 == 1 => {
                let v = v.wrapping_mul(inverse(k)) & ones(w);
                (x.a, vec![(v, v)])
            }
            (F::Sub, ..) if d.number(x.a).is_some() => (x.b, mirrored(&r, d.val(x.a), w)),
            (F::Cut, ..) if x.b > 0 && x.b + x.w as u32 == d.width(x.a) as u32 => {
                (x.a, r.iter().map(|(a, z)| (a << x.b, z << x.b | ones(x.b as u8))).collect())
            }
            _ => break,
        }
    }
    View::In(n, r)
}

/// The number on the right side of an operation with two sides.
fn right(d: &Dag, x: &Node) -> Option<u64> {
    matches!(x.f, F::Add | F::Sub | F::Xor | F::Mul).then(|| d.number(x.b)).flatten()
}

fn base(d: &Dag, n: N) -> (N, u64) {
    let x = d.at(n);
    match (x.f, right(d, x)) {
        (F::Add, Some(k)) => (x.a, k),
        (F::Xor, Some(k)) if k == 1 << (x.w - 1) => (x.a, k),
        _ => (n, 0),
    }
}

pub(crate) fn view(d: &Dag, n: N) -> View {
    let x = *d.at(n);
    let w = x.c as u8;
    let two = |a: N, b: N, s: u8| {
        if a < b {
            View::Pair(a, b, s)
        } else {
            View::Pair(b, a, pair::swapped(s))
        }
    };
    match x.f {
        F::Cut if d.width(x.a) > 1 && x.b + 1 == d.width(x.a) as u32 => {
            let w = d.width(x.a);
            inner(d, x.a, vec![(1 << (w - 1), ones(w))])
        }
        F::Eq => {
            if let Some(v) = d.number(x.b) {
                return inner(d, x.a, vec![(v, v)]);
            }
            let ((a, p), (b, q)) = (base(d, x.a), base(d, x.b));
            match () {
                _ if a == b && p == q => View::In(a, vec![(0, ones(d.width(a)))]),
                _ if a == b => View::In(a, vec![]),
                _ if p == q => two(a, b, pair::SAME),
                _ => two(x.a, x.b, pair::SAME),
            }
        }
        F::Ult | F::Slt => {
            // signed numbers are in the same order as unsigned ones when the highest bit is turned
            let top = if x.f == F::Slt { 1 << (w - 1) } else { 0 };
            let m = ones(w);
            if let Some(v) = d.number(x.b) {
                let r = if v ^ top == 0 { vec![] } else { vec![(0, (v ^ top) - 1)] };
                return inner(d, x.a, moved(&r, top, w));
            }
            if let Some(v) = d.number(x.a) {
                let r = if v ^ top == m { vec![] } else { vec![((v ^ top) + 1, m)] };
                return inner(d, x.b, moved(&r, top, w));
            }
            let ((a, p), (b, q)) = (base(d, x.a), base(d, x.b));
            if a == b {
                let far = q.wrapping_sub(p) & m;
                let r = if far == 0 { vec![] } else { vec![(0, m - far)] };
                return inner(d, a, moved(&r, p.wrapping_add(top), w));
            }
            let (unsigned, half) = (top == 0, 1 << (w - 1));
            if (p, q) == (half, half) {
                return two(a, b, if unsigned { pair::SIGNED_LESS } else { pair::LESS });
            }
            two(x.a, x.b, if unsigned { pair::LESS } else { pair::SIGNED_LESS })
        }
        _ => View::Bit(n),
    }
}

impl Mixed {
    /// Brings every condition in these formulas to its shortest form.
    pub fn conditions(&mut self, d: &mut Dag, roots: &[N]) -> FxMap<N, N> {
        let mut new: FxMap<N, N> = FxMap::default();
        let cone = d.cone(roots);
        // conditions that are not a part of a larger one
        let logic = |x: &Node| x.w == 1 && matches!(x.f, F::And | F::Or | F::Xor);
        let mut outer: BTreeSet<N> = roots.iter().copied().collect();
        for x in cone.iter().map(|n| d.at(*n)).filter(|x| !logic(x)) {
            outer.extend(x.parts().filter(|p| d.width(*p) == 1 && (logic(d.at(*p)) || d.at(*p).f == F::Eq)))
        }
        for n in cone {
            let x = *d.at(n);
            if matches!(x.f, F::In | F::Con) {
                new.insert(n, n);
                continue;
            }
            let mut p = [0; 3];
            p.iter_mut().zip(x.parts()).for_each(|(p, i)| *p = new[&i]);
            let same = p.iter().zip(x.parts()).all(|(p, i)| *p == i);
            let plain = if same { n } else { d.with(&x, p) };
            let mut m = plain;
            if d.width(m) == 1 && matches!(d.at(m).f, F::And | F::Or | F::Xor | F::Pick | F::Eq | F::Ult | F::Slt) {
                let x = *d.at(m);
                let k = (x.f == F::Eq).then(|| d.number(x.b)).flatten();
                if let Some(c) = k.and_then(|k| self.few_bits(d, x.a, k)) {
                    if self.price(d, c, 0) < self.price(d, m, 0) {
                        m = c
                    }
                }
                if let Some(c) = self.condition(d, m) {
                    if self.price(d, c, 0) < self.price(d, m, 0) {
                        m = c
                    }
                }
                if let Some(c) = self.signs_apart(d, m) {
                    if self.price(d, c, 0) < self.price(d, m, 0) {
                        m = c
                    }
                }
            }
            if outer.contains(&n) && d.width(m) == 1 && (logic(d.at(m)) || d.at(m).f == F::Eq) {
                if let Some(c) = self.chain(d, m).filter(|c| self.price(d, *c, 0) < self.price(d, m, 0)) {
                    m = c
                }
            }
            if m != plain && (d.val(m) != d.val(plain) || self.sample(d, m) != self.sample(d, plain)) {
                self.refused.push((plain, m));
                m = plain
            }
            new.insert(n, m);
        }
        new
    }

    fn condition(&mut self, d: &mut Dag, n: N) -> Option<N> {
        let consists = |d: &Dag, n: N| {
            matches!(d.at(n).f, F::And | F::Or | F::Xor) || d.at(n).f == F::Pick && d.width(d.at(n).b) == 1
        };
        // bits that the condition is made of, from the outside to the inside as long as there are few
        let (mut atoms, mut open) = (vec![n], vec![]);
        for _ in 0..64 {
            let next = atoms.iter().copied().filter(|a| consists(d, *a) && !open.contains(a)).max();
            let Some(a) = next else { break };
            let mut more: BTreeSet<N> = atoms.iter().copied().filter(|x| *x != a).collect();
            more.extend(d.at(a).parts().filter(|p| d.number(*p).is_none()));
            if more.len() > MOST_ATOMS {
                break;
            }
            atoms = more.into_iter().collect();
            open.push(a)
        }
        let k = atoms.len();
        open.sort_unstable();
        let mut tables: FxMap<N, u64> = FxMap::default();
        for (i, a) in atoms.iter().enumerate() {
            tables.insert(*a, (0..1usize << k).filter(|v| v >> i & 1 == 1).fold(0, |t, v| t | 1 << v));
        }
        let all = full(k);
        for a in open {
            let x = *d.at(a);
            let of = |n: N| match d.number(n) {
                Some(v) => {
                    if v == 1 {
                        all
                    } else {
                        0
                    }
                }
                None => tables[&n],
            };
            let t = match x.f {
                F::And => of(x.a) & of(x.b),
                F::Or => of(x.a) | of(x.b),
                F::Xor => of(x.a) ^ of(x.b),
                _ => of(x.a) & of(x.b) | !of(x.a) & of(x.c) & all,
            };
            tables.insert(a, t);
        }
        let mut table = tables[&n];
        let mut views: Vec<View> = atoms.iter().map(|a| view(d, *a)).collect();
        while let Some((x, pieces, new)) = signs(d, &atoms, &views, table) {
            let stays = |i: &usize| pieces >> i & 1 == 0;
            let w = d.width(x);
            views = (0..views.len()).filter(stays).map(|i| views[i].clone()).collect();
            views.push(View::In(x, vec![(1 << (w - 1), ones(w))]));
            atoms = (0..atoms.len()).filter(stays).map(|i| atoms[i]).collect();
            atoms.push(d.top(x));
            table = new
        }
        let groups = grouped(d, &views);
        let total = groups.iter().try_fold(1usize, |p, g| p.checked_mul(g.states.len()))?;
        if total > MOST_STATES {
            return None;
        }
        // every case of every group
        let mut cases: Vec<Vec<usize>> = vec![vec![]];
        for g in &groups {
            cases = cases.iter().flat_map(|c| (0..g.states.len()).map(move |s| [&c[..], &[s]].concat())).collect()
        }
        let value = |c: &[usize]| {
            let on = c.iter().zip(&groups).fold(0, |m, (s, g)| m | g.states[*s]);
            table >> on & 1 == 1
        };
        // for each group the choices: new bits, and which of them are on for each case
        let mut choices: Vec<Vec<(Vec<N>, Vec<usize>)>> = vec![];
        for (i, g) in groups.iter().enumerate() {
            let mut kinds: Vec<Vec<bool>> = vec![vec![]; g.states.len()];
            cases.iter().for_each(|c| kinds[c[i]].push(value(c)));
            let first = kinds[0].clone();
            let Some(other) = kinds.iter().find(|k| **k != first).cloned() else {
                choices.push(vec![(vec![], vec![0; g.states.len()])]);
                continue;
            };
            let on: Vec<bool> = kinds.iter().map(|k| *k == other).collect();
            if kinds.iter().all(|k| *k == first || *k == other) {
                let mut both = vec![];
                for on in [on.clone(), on.iter().map(|on| !on).collect()] {
                    if let Some(n) = self.told(d, g, &on) {
                        both.push((vec![n], on.iter().map(|on| *on as usize).collect()))
                    }
                }
                if !both.is_empty() {
                    choices.push(both);
                    continue;
                }
            }
            let one = |s: &usize| g.atoms.iter().enumerate().fold(0, |m, (j, a)| m | (s >> a & 1) << j);
            choices.push(vec![(g.atoms.iter().map(|a| atoms[*a]).collect(), g.states.iter().map(one).collect())])
        }
        let mut best: Option<N> = None;
        for k in 0..1usize << choices.len().min(MOST_TURNED) {
            if (0..choices.len()).any(|i| (k >> i & 1) >= choices[i].len()) {
                continue;
            }
            let mut parts: Vec<N> = vec![];
            let mut ways: Vec<Vec<usize>> = vec![];
            for (i, c) in choices.iter().enumerate() {
                let (new, on) = &c[k >> i & 1];
                ways.push(on.iter().map(|on| on << parts.len()).collect());
                parts.extend(new)
            }
            if parts.len() > MOST_ATOMS {
                return None;
            }
            let (mut on, mut seen) = (0u64, 0u64);
            for c in &cases {
                let at = c.iter().zip(&ways).fold(0, |m, (s, w)| m | w[*s]);
                seen |= 1 << at;
                on |= (value(c) as u64) << at
            }
            if parts.is_empty() {
                return Some(d.con(on & 1, 1));
            }
            // cases that cannot happen may have either value
            for t in [on, on | !seen & full(parts.len())] {
                let n = self.truth(d, &parts, t, 1);
                if best.is_none_or(|b| self.price(d, n, 0) < self.price(d, b, 0)) {
                    best = Some(n)
                }
            }
        }
        best
    }

    /// A comparison of a value in a row of conditions, of which others together are the sign of this value,
    /// written with the signs of its parts.
    fn signs_apart(&mut self, d: &mut Dag, n: N) -> Option<N> {
        let or = match d.at(n).f {
            F::And => false,
            F::Or => true,
            _ => return None,
        };
        // the row as conditions that all have to hold, each with whether its opposite is meant
        let (mut row, mut open) = (vec![], vec![(n, or)]);
        while let Some((n, not)) = open.pop() {
            let x = *d.at(n);
            match x.f {
                F::And if !not => open.extend([(x.a, not), (x.b, not)]),
                F::Or if not => open.extend([(x.a, not), (x.b, not)]),
                F::Xor if d.number(x.b) == Some(1) => open.push((x.a, !not)),
                _ => row.push((n, not)),
            }
            if row.len() + open.len() > MOST_IN_A_ROW {
                return None;
            }
        }
        // every bit that the row speaks of
        let mut bits: BTreeSet<N> = BTreeSet::new();
        let mut open: Vec<N> = row.iter().map(|r| r.0).collect();
        while let Some(n) = open.pop() {
            if bits.len() > MOST_BITS {
                return None;
            }
            if bits.insert(n) && matches!(d.at(n).f, F::And | F::Or | F::Xor) {
                open.extend(d.at(n).parts())
            }
        }
        for (i, (a, not)) in row.iter().enumerate() {
            let View::In(v, r) = view(d, *a) else { continue };
            let w = d.width(v);
            if w == 1 || !matches!(d.at(v).f, F::And | F::Or | F::Xor) {
                continue;
            }
            let mut tops = BTreeSet::new();
            top_bits(d, v, &bits, &mut tops, DEEP_SIGNS);
            let tops: Vec<N> = tops.into_iter().collect();
            if tops.len() < 2 || tops.len() > MOST_ATOMS {
                continue;
            }
            let all = full(tops.len());
            let Some(sign) = sign(d, v, &tops, &mut 0, DEEP_SIGNS) else { continue };
            let (mut table, mut rest) = (all, vec![]);
            for (_, (b, not)) in row.iter().enumerate().filter(|x| x.0 != i) {
                match table_over(d, *b, &tops, DEEP_SIGNS) {
                    Some(t) => table &= if *not { !t & all } else { t },
                    None => rest.push((*b, *not)),
                }
            }
            let top = 1u64 << (w - 1);
            let half = match table {
                t if t == all => continue,
                t if t == sign => (top, ones(w)),
                t if t == !sign & all => (0, top - 1),
                _ => continue,
            };
            let r = if *not { outside(&r, ones(w)) } else { r };
            let both = r.iter().map(|r| (r.0.max(half.0), r.1.min(half.1))).filter(|r| r.0 <= r.1).collect();
            let Some(mut c) = self.within(d, v, both) else { continue };
            for (b, not) in rest {
                let b = if not { d.not(b) } else { b };
                c = d.and(c, b)
            }
            return Some(if or { d.not(c) } else { c });
        }
        None
    }

    /// Whether a value with few unknown bits is a number, as conditions on the bits.
    fn few_bits(&mut self, d: &mut Dag, mut x: N, k: u64) -> Option<N> {
        while d.is_word(x) {
            x = d.at(x).a
        }
        let open = d.may(x) & !d.must(x);
        if d.width(x) == 1 || open.count_ones() as usize > MOST_BITS_APART || (d.must(x) | k & open) != k {
            return None;
        }
        let mut all = d.con(1, 1);
        for i in (0..d.width(x)).filter(|i| open >> i & 1 == 1) {
            let b = d.cut(x, i, 1);
            let b = self.all(d, &[b])[0];
            let b = self.condition(d, b).unwrap_or(b);
            let b = if k >> i & 1 == 1 { b } else { d.not(b) };
            all = d.and(all, b)
        }
        Some(self.condition(d, all).unwrap_or(all))
    }

    /// One comparison that is 1 in the given cases of a group.
    fn told(&mut self, d: &mut Dag, g: &Group, on: &[bool]) -> Option<N> {
        match &g.of {
            View::Bit(n) if on[1] => Some(*n),
            View::Bit(n) => Some(d.not(*n)),
            View::Pair(a, b, _) => {
                let set = on.iter().enumerate().fold(0u8, |s, (i, on)| s | (*on as u8) << i);
                let (a, b) = (*a, *b);
                let (n, not) = match set {
                    0 | pair::ALL => return Some(d.con((set != 0) as u64, 1)),
                    pair::SAME => (d.eq(a, b), false),
                    pair::LESS => (d.ult(a, b), false),
                    pair::SIGNED_LESS => (d.slt(a, b), false),
                    _ => match pair::ALL & !set {
                        pair::SAME => (d.eq(a, b), true),
                        pair::LESS => (d.ult(a, b), true),
                        pair::SIGNED_LESS => (d.slt(a, b), true),
                        _ => match pair::swapped(set) {
                            pair::LESS => (d.ult(b, a), false),
                            pair::SIGNED_LESS => (d.slt(b, a), false),
                            _ => match pair::swapped(pair::ALL & !set) {
                                pair::LESS => (d.ult(b, a), true),
                                pair::SIGNED_LESS => (d.slt(b, a), true),
                                _ => return None,
                            },
                        },
                    },
                };
                Some(if not { d.not(n) } else { n })
            }
            View::In(n, _) => {
                let r = g.at.iter().zip(on).filter(|x| *x.1).map(|x| *x.0).collect();
                self.within(d, *n, joined(r))
            }
        }
    }

    /// Whether a value is in one range, which may go over the largest number.
    pub(crate) fn within(&mut self, d: &mut Dag, x: N, r: Ranges) -> Option<N> {
        let w = d.width(x);
        let (m, top) = (ones(w), 1u64 << (w - 1));
        let (a, z) = match r[..] {
            [] => return Some(d.con(0, 1)),
            [(0, z)] if z == m => return Some(d.con(1, 1)),
            [one] => one,
            [(0, z), (a, last)] if last == m => (a, z),
            _ => return None,
        };
        let next = |v: u64| v.wrapping_add(1) & m;
        let mut con = |v: u64| d.con(v, w);
        let (n, not) = match () {
            _ if a == z => {
                let k = con(a);
                (d.eq(x, k), false)
            }
            _ if next(z) == a.wrapping_sub(1) & m => {
                let k = con(next(z));
                (d.eq(x, k), true)
            }
            // the sign alone
            _ if a == top && z == m => (d.top(x), false),
            _ if a == 0 && z == top - 1 => (d.top(x), true),
            _ if a == 0 => {
                let k = con(next(z));
                (d.ult(x, k), false)
            }
            _ if z == m => {
                let k = con(a - 1);
                (d.ult(k, x), false)
            }
            _ if a == top => {
                let k = con(next(z));
                (d.slt(x, k), false)
            }
            _ if z == top - 1 => {
                let k = con(a.wrapping_sub(1) & m);
                (d.slt(k, x), false)
            }
            _ => {
                let (k, size) = (con(a), con(z.wrapping_sub(a).wrapping_add(1)));
                let y = d.sub(x, k);
                (d.ult(y, size), false)
            }
        };
        Some(if not { d.not(n) } else { n })
    }
}

/// The ranges between these, which are joined.
fn outside(r: &Ranges, last: u64) -> Ranges {
    let mut from = Some(0);
    let mut out = vec![];
    for (a, z) in r {
        match from {
            Some(f) if f < *a => out.push((f, a - 1)),
            _ => {}
        }
        from = if *z < last { Some(z + 1) } else { None }
    }
    out.extend(from.map(|f| (f, last)));
    out
}

/// A bit without its complement, and whether there was one.
fn straight(d: &Dag, bit: N) -> (N, bool) {
    let x = d.at(bit);
    if x.f == F::Xor && d.number(x.b) == Some(1) {
        (x.a, true)
    } else {
        (bit, false)
    }
}

/// The highest bits of the values that a formula of And, Or and Xor consists of, down to the first ones
/// that are among the known bits.
fn top_bits(d: &mut Dag, n: N, known: &BTreeSet<N>, to: &mut BTreeSet<N>, deep: u32) {
    let top = d.top(n);
    if d.number(top).is_some() {
        return;
    }
    let bit = straight(d, top).0;
    let x = *d.at(n);
    if known.contains(&bit) || deep == 0 || to.len() > MOST_ATOMS || !matches!(x.f, F::And | F::Or | F::Xor) {
        to.insert(bit);
    } else {
        x.parts().for_each(|p| top_bits(d, p, known, to, deep - 1))
    }
}

/// A condition as the cases of these bits in which it holds, if it consists of nothing else.
fn table_over(d: &Dag, n: N, bits: &[N], deep: u32) -> Option<u64> {
    let all = full(bits.len());
    if let Some(v) = d.number(n) {
        return Some(if v == 1 { all } else { 0 });
    }
    if let Some(i) = bits.iter().position(|b| *b == n) {
        return Some((0..1usize << bits.len()).fold(0, |t, v| t | (v as u64 >> i & 1) << v));
    }
    let x = *d.at(n);
    if deep == 0 || x.w != 1 || !matches!(x.f, F::And | F::Or | F::Xor) {
        return None;
    }
    let (a, b) = (table_over(d, x.a, bits, deep - 1)?, table_over(d, x.b, bits, deep - 1)?);
    Some(match x.f {
        F::And => a & b,
        F::Or => a | b,
        _ => a ^ b,
    })
}

/// The highest bit of a formula from the bits that are the highest ones of its parts, and which of
/// them it takes.
fn sign(d: &mut Dag, n: N, atoms: &[N], pieces: &mut usize, deep: u32) -> Option<u64> {
    let (x, top) = (*d.at(n), d.width(n) - 1);
    if d.may(n) >> top & 1 == 0 {
        return Some(0);
    }
    if d.must(n) >> top & 1 == 1 {
        return Some(full(atoms.len()));
    }
    let (bit, not) = {
        let top = d.top(n);
        straight(d, top)
    };
    if let Some(i) = atoms.iter().position(|a| *a == bit) {
        *pieces |= 1 << i;
        return Some((0..1usize << atoms.len()).fold(0, |t, v| t | (v as u64 >> i & 1 ^ not as u64) << v));
    }
    if deep == 0 || !matches!(x.f, F::And | F::Or | F::Xor) {
        return None;
    }
    let (a, b) = (sign(d, x.a, atoms, pieces, deep - 1)?, sign(d, x.b, atoms, pieces, deep - 1)?);
    Some(match x.f {
        F::And => a & b,
        F::Or => a | b,
        _ => a ^ b,
    })
}

/// A value of which another condition speaks as well, if several signs only matter as its sign:
/// the value, these signs, and the condition over the others and the sign of the value.
fn signs(d: &mut Dag, atoms: &[N], views: &[View], table: u64) -> Option<(N, usize, u64)> {
    let k = atoms.len();
    views.iter().find_map(|v| {
        let View::In(x, _) = v else { return None };
        let mut pieces = 0;
        let sign = sign(d, *x, atoms, &mut pieces, 6).filter(|_| pieces.count_ones() > 1)?;
        let rest: Vec<usize> = (0..k).filter(|i| pieces >> i & 1 == 0).collect();
        let (mut on, mut off) = (0u64, 0u64);
        for v in 0..1usize << k {
            let at = rest.iter().enumerate().fold(0, |at, (new, old)| at | (v >> old & 1) << new);
            let at = at | (sign as usize >> v & 1) << rest.len();
            if table >> v & 1 == 1 {
                on |= 1 << at
            } else {
                off |= 1 << at
            }
        }
        (on & off == 0).then_some((*x, pieces, on))
    })
}

fn grouped(d: &Dag, views: &[View]) -> Vec<Group> {
    let mut groups: Vec<Group> = vec![];
    for (i, v) in views.iter().enumerate() {
        let alike = |g: &&mut Group| match (&g.of, v) {
            (View::In(a, _), View::In(b, _)) => a == b,
            (View::Pair(a, b, _), View::Pair(x, y, _)) => (a, b) == (x, y),
            _ => false,
        };
        match groups.iter_mut().find(alike) {
            Some(g) => g.atoms.push(i),
            None => groups.push(Group { of: v.clone(), atoms: vec![i], states: vec![], at: vec![] }),
        }
    }
    for g in &mut groups {
        match &g.of {
            View::Bit(_) => g.states = vec![0, 1 << g.atoms[0]],
            View::Pair(..) => {
                for s in 0..5 {
                    let on = |i: &usize| matches!(views[*i], View::Pair(_, _, p) if p >> s & 1 == 1);
                    g.states.push(g.atoms.iter().filter(|i| on(i)).fold(0, |m, i| m | 1 << i))
                }
            }
            View::In(n, _) => {
                let m = ones(d.width(*n));
                let of = |i: &usize| match &views[*i] {
                    View::In(_, r) => r.clone(),
                    _ => vec![],
                };
                let mut from: BTreeSet<u64> = BTreeSet::from([0]);
                for (a, z) in g.atoms.iter().flat_map(of) {
                    from.insert(a);
                    if z < m {
                        from.insert(z + 1);
                    }
                }
                let from: Vec<u64> = from.into_iter().collect();
                for (i, a) in from.iter().enumerate() {
                    let on = |k: &&usize| of(k).iter().any(|r| r.0 <= *a && *a <= r.1);
                    g.states.push(g.atoms.iter().filter(on).fold(0, |m, i| m | 1 << i));
                    g.at.push((*a, from.get(i + 1).map_or(m, |n| n - 1)))
                }
            }
        }
    }
    groups
}

/// The value and the first of eight bits in a row of which this bit is the exclusive or, and
/// whether the result is turned.
pub fn parity(d: &Dag, n: N) -> Option<(N, u8, bool)> {
    let (mut set, mut turned, mut left) = (BTreeSet::new(), false, MOST_BITS);
    if d.width(n) != 1 || !summed(d, n, 0, &mut set, &mut turned, &mut left) || set.len() != 8 {
        return None;
    }
    let all: Vec<(N, u8)> = set.into_iter().collect();
    let (n, lo) = all[0];
    all.iter().enumerate().all(|(i, b)| *b == (n, lo + i as u8)).then_some((n, lo, turned))
}

/// The bits that one bit is the exclusive or of.
pub(crate) fn summed(d: &Dag, n: N, k: u8, set: &mut BTreeSet<(N, u8)>, turned: &mut bool, left: &mut usize) -> bool {
    if *left == 0 {
        return false;
    }
    *left -= 1;
    if d.open(n) >> k & 1 == 0 {
        *turned ^= d.must(n) >> k & 1 == 1;
        return true;
    }
    let x = *d.at(n);
    match x.f {
        F::Sext => return summed(d, x.a, k.min(x.b as u8 - 1), set, turned, left),
        F::Con => *turned ^= d.val(n) >> k & 1 == 1,
        F::Xor => return summed(d, x.a, k, set, turned, left) && summed(d, x.b, k, set, turned, left),
        F::Cat if k < x.c as u8 => return summed(d, x.b, k, set, turned, left),
        F::Cat => return summed(d, x.a, k - x.c as u8, set, turned, left),
        F::Cut => return summed(d, x.a, x.b as u8 + k, set, turned, left),
        F::And | F::Or if d.number(x.b).is_some() => {
            let on = d.val(x.b) >> k & 1 == 1;
            match (x.f, on) {
                (F::And, false) => {}
                (F::Or, true) => *turned ^= true,
                _ => return summed(d, x.a, k, set, turned, left),
            }
        }
        F::Shr if d.number(x.a).is_some() && d.may(x.b) < 64 => {
            // a number as a table of the parities of its places
            let (v, count) = (d.val(x.a) >> k, d.may(x.b));
            let bits: Vec<u8> = (0..6).filter(|i| count >> i & 1 == 1).collect();
            let one = |i: u64| v.checked_shr(i as u32).unwrap_or(0) & 1;
            let is = |i: u64| bits.iter().fold(one(0), |r, b| r ^ (i >> b & 1) & (one(1 << b) ^ one(0)));
            if !(0..64u64).filter(|i| i & !count == 0).all(|i| one(i) == is(i)) {
                return false;
            }
            *turned ^= one(0) == 1;
            return bits.iter().filter(|b| one(1 << **b) != one(0)).all(|b| summed(d, x.b, *b, set, turned, left));
        }
        _ => {
            if !set.remove(&(n, k)) {
                set.insert((n, k));
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Where a part starts can be a larger number than there are formulas.
    #[test]
    fn parts_far_up() {
        for order in [false, true] {
            let mut d = Dag::to_read();
            let (x, y) = (d.open_input(0, 64, 5, u64::MAX, 0), d.open_input(1, 64, 7, u64::MAX, 0));
            let (p, q) = (d.cut(x, 40, 8), d.cut(y, 40, 8));
            let n = if order { d.ult(p, q) } else { d.eq(p, q) };
            let new = Mixed::default().conditions(&mut d, &[n])[&n];
            assert_eq!((d.val(new), d.width(new)), (d.val(n), 1))
        }
    }

    #[test]
    fn ranges_move() {
        assert_eq!(moved(&vec![(0, 9)], 5, 8), [(0, 4), (251, 255)]);
        assert_eq!(mirrored(&vec![(0, 9)], 5, 8), [(0, 5), (252, 255)]);
        assert_eq!(joined(vec![(5, 6), (0, 3), (4, 4), (9, 9)]), [(0, 6), (9, 9)]);
    }

    /// Adding the highest bit and turning it are the same.
    #[test]
    fn one_value_on_both_sides() {
        for w in [8, 16, 32, 64] {
            let mut d = Dag::to_read();
            let a = d.open_input(0, w, 5, u64::MAX, 0);
            let (top, five) = (d.con(1 << (w - 1), w), d.con(5, w));
            let (sum, turned, other) = (d.add(a, top), d.xor(a, top), d.add(a, five));
            let all = [d.eq(sum, turned), d.eq(sum, other), d.ult(sum, turned), d.slt(turned, sum)];
            assert!(all.iter().all(|n| d.number(*n).is_none()));
            let mut m = Mixed::default();
            let new = m.conditions(&mut d, &all);
            assert_eq!(all.map(|n| d.number(new[&n])), [Some(1), Some(0), Some(0), Some(0)], "{w} bits");
            assert!(m.refused.is_empty())
        }
    }

    /// Random conditions over two bytes and a number keep their value, and the known ones get short.
    #[test]
    fn conditions_keep_their_values() {
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let mut dice = move |n: u64| {
            x = (x ^ x >> 12).wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(27);
            (x >> 20) % n
        };
        for round in 0..400 {
            let mut d = Dag::to_read();
            let a = d.open_input(0, 8, 0x5c, 255, 0);
            let b = d.open_input(1, 8, 0x91, 255, 0);
            let c = d.open_input(2, 1, 1, 1, 0);
            let mut all = vec![c];
            for _ in 0..3 {
                let k = d.con([0, 1, 0x7f, 0x80, 0xff, 5, 6][dice(7) as usize], 8);
                let (p, half) = (d.con(dice(256), 8), d.con(0x80, 8));
                let p = if dice(3) == 0 { half } else { p };
                let (s, t) = (d.add(a, p), d.xor(a, half));
                let side = [a, a, b, s, t, k];
                let (l, r) = (side[dice(6) as usize], side[dice(6) as usize]);
                let n = match dice(4) {
                    0 => d.eq(l, r),
                    1 => d.ult(l, r),
                    2 => d.slt(l, r),
                    _ => d.top(l),
                };
                let last = all[dice(all.len() as u64) as usize];
                let n = match dice(4) {
                    0 => d.and(n, last),
                    1 => d.or(n, last),
                    2 => d.xor(n, last),
                    _ => d.not(n),
                };
                all.push(n)
            }
            let mut m = Mixed::default();
            // comparisons that `all` would have written in another way
            let old = if round % 2 == 0 { m.all(&mut d, &all) } else { all.clone() };
            let new = m.conditions(&mut d, &old);
            assert!(m.refused.is_empty(), "round {round}");
            let new: Vec<N> = old.iter().map(|n| new[n]).collect();
            let (p, q) = (d.cone(&all), d.cone(&new));
            let (mut u, mut v) = (vec![], vec![]);
            for i in 0..600u64 {
                let edge = |x: u64| [0, 1, 0x7f, 0x80, 0xff, 4, 5, 6, 7][x as usize % 9];
                let one = if i % 3 == 0 { edge(dice(9)) } else { dice(256) };
                let two = if i % 5 == 0 { one } else { dice(256) };
                let in_ = |k: u32| [one, two, i & 1][k as usize];
                d.eval(&p, in_, &mut u);
                d.eval(&q, in_, &mut v);
                for (a, b) in all.iter().zip(&new) {
                    assert_eq!(u[*a as usize], v[*b as usize], "round {round}, {one:x} {two:x}: {:?}", d.at(*b))
                }
            }
        }
    }

    #[test]
    fn several_comparisons_become_one() {
        for w in [8, 16, 32, 64] {
            let mut d = Dag::to_read();
            let a = d.open_input(0, w, 0x1234_5678_9abc_de5c, u64::MAX, 0);
            let b = d.open_input(1, w, 0x7f91_2233_4455_6691, u64::MAX, 0);
            let k = |d: &mut Dag, v: u64| d.con(v, w);
            let (lt, eq, slt, gt) = (d.ult(a, b), d.eq(a, b), d.slt(a, b), d.ult(b, a));
            let sgt = d.slt(b, a);
            let not = |d: &mut Dag, n: N| d.not(n);
            let mut want = vec![];
            let (n, m) = (d.or(lt, eq), not(&mut d, gt));
            want.push((n, m));
            let (n, m) = (d.or(slt, eq), not(&mut d, sgt));
            want.push((n, m));
            let (ne, ge) = (not(&mut d, eq), not(&mut d, lt));
            let n = d.and(ne, ge);
            want.push((n, gt));
            let (five, six, z) = (k(&mut d, 5), k(&mut d, 6), k(&mut d, 0));
            let (l, e, below) = (d.ult(a, five), d.eq(a, five), d.ult(a, six));
            want.push((d.or(l, e), below));
            // x + 5 < 5 without the sum
            let s = d.add(a, five);
            let (o, least) = (d.ult(s, five), k(&mut d, 5u64.wrapping_neg()));
            let l = d.ult(a, least);
            want.push((o, d.not(l)));
            let (o, top) = (d.ult(s, a), d.slt(a, z));
            let l = d.ult(a, least);
            want.push((o, d.not(l)));
            let nz = d.eq(a, z);
            let pos = not(&mut d, top);
            let nz = not(&mut d, nz);
            let n = d.and(pos, nz);
            let one = k(&mut d, 1);
            let l = d.slt(a, one);
            want.push((n, d.not(l)));
            let mut m = Mixed::default();
            for (i, (n, plain)) in want.into_iter().enumerate() {
                let r = m.all(&mut d, &[n, plain]);
                let c = m.conditions(&mut d, &r);
                assert_eq!(c[&r[0]], c[&r[1]], "{i} of {w} bits: {:?} and {:?}", d.at(c[&r[0]]), d.at(c[&r[1]]))
            }
        }
    }

    #[test]
    fn signs_of_the_parts_of_a_value() {
        let mut d = Dag::to_read();
        let (p, high) = (d.open_input(0, 8, 0, 255, 0), d.open_input(1, 64, 1, u64::MAX, 0));
        // two bytes of one register
        let [q, r] = [0, 8].map(|k| d.cut(high, k, 8));
        let part = d.xor(q, r);
        let x = d.or(p, part);
        let k = d.con(0x7f, 8);
        let above = d.add(x, k);
        let [above, p, q, r] = [above, p, q, r].map(|n| d.top(n));
        let sign = d.xor(q, r);
        let sign = d.or(p, sign);
        let one = d.or(above, sign);
        // with another function of the signs nothing fits together
        let other = d.and(p, q);
        let other = d.or(above, other);
        let new = Mixed::default().conditions(&mut d, &[one, other]);
        let zero = d.con(0, 8);
        let want = d.eq(x, zero);
        let want = d.not(want);
        assert_eq!((new[&one], new[&other]), (want, other))
    }

    /// Four values that are all ones at the same time. One comparison is about all of them, and the signs
    /// are given one by one, in any order, more of them than one table has room for.
    #[test]
    fn signs_far_apart() {
        let mut d = Dag::to_read();
        let v: Vec<N> = (0..7).map(|i| d.open_input(i, 32, 5 * i as u64, u32::MAX as u64, 0)).collect();
        for (turned, order) in [([false; 7], [0, 1, 2, 3, 4, 5]), ([true; 7], [5, 3, 1, 0, 2, 4])] {
            for wrong in [false, true] {
                let mut parts = vec![];
                for i in 0..5 {
                    let k = d.con(if turned[i] { 0x9234_5678 } else { 0x1234_5678 }, 32);
                    parts.push(d.xor(v[i], k))
                }
                parts[4] = d.xor(parts[4], v[5]);
                let p = parts[1..].iter().fold(parts[0], |a, b| d.and(a, *b));
                let k = d.con(0x8000_0001, 32);
                let sum = d.add(p, k);
                let mut row: Vec<N> = parts.iter().map(|p| d.top(*p)).collect();
                row.push(d.top(sum));
                if wrong {
                    row[4] = d.top(v[4])
                }
                let one = order.iter().fold(None, |a, i| Some(a.map_or(row[*i], |a| d.and(a, row[*i])))).unwrap();
                let any = d.not(one);
                let new = Mixed::default().conditions(&mut d, &[one, any]);
                let k = d.con(u32::MAX as u64, 32);
                let same = d.eq(p, k);
                let want = Mixed::default().conditions(&mut d, &[same])[&same];
                assert_eq!(new[&one] == want, !wrong);
                let want = d.not(want);
                assert_eq!(new[&any] == want, !wrong)
            }
        }
        let r = vec![(3, 5), (9, 255)];
        assert_eq!((outside(&r, 255), outside(&vec![], 255)), (vec![(0, 2), (6, 8)], vec![(0, 255)]))
    }

    #[test]
    fn packed_bits() {
        let mut d = Dag::to_read();
        let (a, b) = (d.open_input(0, 32, 5, u64::MAX, 0), d.open_input(1, 32, 9, u64::MAX, 0));
        let (l, e) = (d.ult(a, b), d.eq(a, b));
        let (l, e, z) = (d.zext(l, 8), d.zext(e, 8), d.con(0, 8));
        let e = d.shl_by(e, 6);
        let x = d.or(l, e);
        let n = d.eq(x, z);
        let mut m = Mixed::default();
        let r = m.all(&mut d, &[n]);
        let c = m.conditions(&mut d, &r)[&r[0]];
        assert_eq!(c, d.ult(b, a), "{:?} from {:?} and {:?}", d.at(c), d.at(r[0]), d.at(d.at(r[0]).a))
    }

    #[test]
    fn parities() {
        let mut d = Dag::to_read();
        let a = d.open_input(0, 32, 0x1234_5678, u64::MAX, 0);
        let mut x = a;
        for by in [4, 2, 1] {
            let s = d.shr_by(x, by);
            x = d.xor(x, s)
        }
        let n = d.cut(x, 0, 1);
        assert_eq!(parity(&d, n), Some((a, 0, false)));
        let (s, few, table) = (d.shr_by(a, 4), d.con(15, 32), d.con(0x9669, 32));
        let x = d.xor(a, s);
        let x = d.and(x, few);
        let x = d.shift(F::Shr, table, x);
        let n = d.cut(x, 0, 1);
        assert_eq!(parity(&d, n), Some((a, 0, true)));
        assert_eq!(parity(&d, a), None)
    }
}
