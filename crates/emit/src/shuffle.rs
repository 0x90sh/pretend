//! Moves bytes and lanes between places. Lists of bytes are matched against the instructions that a
//! level has, from the short ones to those with a constant.

use crate::wide::{Parts, Wide};
use iced_x86::Code;
use pretend_ssa::wide::{Alu, Cmp};
use pretend_ssa::{Edge, End, Level, Op, Ty, Val};

const I32: Ty = Ty::I32;
const V128: Ty = Ty::V128;
/// No byte of a source but 0.
pub const NO: u16 = u16::MAX;

type List = [u16; 16];
type Lane<'x> = &'x dyn Fn(&mut Wide, u32, &[Val]) -> Option<(usize, Val)>;

/// The numbers of the parts that are taken, if every part of this size is taken as a whole.
fn units(l: &[u16], size: usize) -> Option<Vec<u16>> {
    l.chunks(size)
        .map(|c| match c[0] {
            NO => c.iter().all(|b| *b == NO).then_some(NO),
            n if n as usize % size == 0 => {
                c.iter().enumerate().all(|(i, b)| *b == n + i as u16).then_some(n / size as u16)
            }
            _ => None,
        })
        .collect()
}

fn order(l: &[u16]) -> u8 {
    l.iter().enumerate().fold(0, |n, (i, k)| n | (*k as u8 & 3) << (2 * i))
}

impl Wide<'_, '_> {
    fn bytes_of(&mut self, ty: Ty, l: impl Fn(usize) -> u8) -> Val {
        self.con(ty, std::array::from_fn(|i| if i < ty.bytes() as usize { l(i) } else { 0 }))
    }

    /// The same bytes of one vector in every group of 16.
    fn within(&mut self, x: Val, l: &List) -> Val {
        let ty = self.ty(x);
        let used: Vec<usize> = (0..16).filter(|i| l[*i] != NO).collect();
        if used.is_empty() || self.is_zero(x) {
            return self.zero(ty);
        }
        if let Some(b) = self.known(x) {
            return self.bytes_of(ty, |i| if l[i % 16] == NO { 0 } else { b[i / 16 * 16 + l[i % 16] as usize] });
        }
        let full = used.len() == 16;
        if used.iter().all(|i| l[*i] == *i as u16) {
            if full {
                return x;
            }
            if ty == V128 && used.len() == 8 && used[7] == 7 {
                return self.m("movq", &[x], ty);
            }
            let k = self.bytes_of(ty, |i| if l[i % 16] == NO { 0 } else { 0xff });
            return self.logic(Op::And, x, k);
        }
        let whole = self.has(ty, false);
        if let (Some(u), true) = (units(l, 4), full) {
            return match whole {
                true => self.mi("pshufd", &[x], order(&u), ty),
                false => self.mi("permilps", &[x], order(&u), ty),
            };
        }
        if let (Some(u), true) = (units(l, 2), full) {
            let (lo, hi) = (&u[..4], &u[4..]);
            let near = |u: &[u16], from: u16| u.iter().all(|k| (from..from + 4).contains(k));
            let kept = |u: &[u16], from: u16| u.iter().enumerate().all(|(i, k)| *k == from + i as u16);
            if near(lo, 0) && kept(hi, 4) {
                return self.mi("pshuflw", &[x], order(lo), ty);
            }
            if kept(lo, 0) && near(hi, 4) {
                return self.mi("pshufhw", &[x], order(hi), ty);
            }
            if lo == hi && (near(lo, 0) || near(lo, 4)) {
                let low = lo[0] < 4;
                let v = self.mi(if low { "pshuflw" } else { "pshufhw" }, &[x], order(lo), ty);
                return self.mi("pshufd", &[v], if low { 0x44 } else { 0xee }, ty);
            }
            if near(lo, 0) && near(hi, 4) {
                let v = self.mi("pshuflw", &[x], order(lo), ty);
                return self.mi("pshufhw", &[v], order(hi), ty);
            }
        }
        let i = used[0];
        let by = l[i] as i32 - i as i32;
        let moved = |i: i32| Some(i + by).filter(|p| (0..16).contains(p)).map_or(NO, |p| p as u16);
        if (0..16).all(|i| l[i as usize] == moved(i)) {
            let (name, n) = if by > 0 { ("psrldq", by) } else { ("pslldq", -by) };
            return self.mi(name, &[x], n as u8, ty);
        }
        for (size, end) in [(2, "w"), (4, "d"), (8, "q")] {
            let inside = |i: i32| {
                let p = i + by;
                if p >= 0 && p / size == i / size {
                    p as u16
                } else {
                    NO
                }
            };
            if by.abs() < size && (0..16).all(|i| l[i as usize] == inside(i)) {
                let name = format!("{}{end}", if by > 0 { "psrl" } else { "psll" });
                return self.mi(&name, &[x], 8 * by.unsigned_abs() as u8, ty);
            }
        }
        if let Some(v) = self.unpack(x, x, l) {
            return v;
        }
        let zero = self.zero(ty);
        let clear: List = std::array::from_fn(|i| if l[i] == NO { 16 + i as u16 } else { l[i] });
        for half in [0, 8] {
            // the zeros can come from any place of the other vector
            for size in [1, 2, 4, 8] {
                let same = |i: usize| match i / size % 2 {
                    0 => l[i] == (half + i / size / 2 * size + i % size) as u16,
                    _ => clear[i] >= 16,
                };
                if (0..16).all(same) {
                    return self.interleave(size, half != 0, x, zero);
                }
            }
        }
        if self.level >= Level::Sse4 {
            let k = self.bytes_of(ty, |i| if l[i % 16] == NO { 0x80 } else { l[i % 16] as u8 });
            return self.m("pshufb", &[x, k], ty);
        }
        // numbers that become more than twice as wide, one step after the other
        for (size, times) in [(1, 4), (1, 8), (2, 4)] {
            let from = l[0] as usize;
            let part = |i: usize, size: usize, from: usize| match i % (size * times) {
                k if k < size => (from + i / (size * times) * size + k) as u16,
                _ => NO,
            };
            if from < 16 && from % (16 / times) == 0 && (0..16).all(|i| l[i] == part(i, size, from)) {
                let v = self.interleave(size, from >= 8, x, zero);
                let wide = |i: usize| match i % (size * times) {
                    k if k < 2 * size => (from % 8 * 2 + i / (size * times) * 2 * size + k) as u16,
                    _ => NO,
                };
                return self.within(v, &std::array::from_fn(wide));
            }
        }
        // everything that moves by the same distance at once
        let mut out: Option<Val> = None;
        for by in -15..16i32 {
            let part: List = std::array::from_fn(|i| if l[i] as i32 == i as i32 + by { l[i] } else { NO });
            if part == [NO; 16] {
                continue;
            }
            let v = match by {
                0 => x,
                n if n > 0 => self.mi("psrldq", &[x], n as u8, ty),
                n => self.mi("pslldq", &[x], -n as u8, ty),
            };
            let left = |i: usize| (0..16).contains(&(i as i32 + by)) || by == 0;
            let v = if (0..16).all(|i| !left(i) || part[i] != NO) {
                v
            } else {
                let k = self.bytes_of(ty, |i| if part[i % 16] == NO { 0 } else { 0xff });
                self.logic(Op::And, v, k)
            };
            out = Some(match out {
                Some(o) => self.logic(Op::Or, o, v),
                None => v,
            })
        }
        out.unwrap_or(zero)
    }

    /// Parts of this size from both vectors in turn.
    pub fn interleave(&mut self, size: usize, high: bool, x: Val, y: Val) -> Val {
        let ty = self.ty(x);
        let name = match (size, high, self.has(ty, false)) {
            (1, false, _) => "punpcklbw",
            (1, true, _) => "punpckhbw",
            (2, false, _) => "punpcklwd",
            (2, true, _) => "punpckhwd",
            (4, false, true) => "punpckldq",
            (4, true, true) => "punpckhdq",
            (4, false, _) => "unpcklps",
            (4, true, _) => "unpckhps",
            (_, false, true) => "punpcklqdq",
            (_, true, true) => "punpckhqdq",
            (_, false, _) => "unpcklpd",
            _ => "unpckhpd",
        };
        self.m(name, &[x, y], ty)
    }

    fn unpack(&mut self, a: Val, b: Val, l: &List) -> Option<Val> {
        let from = |v: u16| if a == b { v & 15 } else { v };
        let first = if self.has(self.ty(a), false) { 0 } else { 2 };
        for size in [1, 2, 4, 8].into_iter().skip(first) {
            for (high, swap) in [(false, false), (false, true), (true, false), (true, true)] {
                let want = |i: usize| {
                    let second = i / size % 2 == 1;
                    let at = i / size / 2 * size + i % size + if high { 8 } else { 0 };
                    from((at + if second != swap { 16 } else { 0 }) as u16)
                };
                if (0..16).all(|i| l[i] == want(i)) {
                    let (x, y) = if swap { (b, a) } else { (a, b) };
                    return Some(self.interleave(size, high, x, y));
                }
            }
        }
        None
    }

    /// Numbers of two vectors that lose their upper half, and other words that stay in pairs.
    fn narrower(&mut self, a: Val, b: Val, l: &List) -> Option<Val> {
        let ty = self.ty(a);
        if (0..16).all(|i| l[i] == 2 * i as u16) {
            let k = self.bytes_of(ty, |i| if i % 2 == 0 { 0xff } else { 0 });
            let (x, y) = (self.logic(Op::And, a, k), self.logic(Op::And, b, k));
            return Some(self.m("packuswb", &[x, y], ty));
        }
        if (0..16).all(|i| l[i] == 2 * i as u16 + 1) {
            let (x, y) = (self.mi("psrlw", &[a], 8, ty), self.mi("psrlw", &[b], 8, ty));
            return Some(self.m("packuswb", &[x, y], ty));
        }
        let u = units(l, 2).filter(|u| !u.contains(&NO))?;
        // the words of a pair have to come from the same half of the same vector
        let pairs: Vec<(u16, [u16; 2])> = u.chunks(2).map(|c| (c[0] / 4, [c[0] % 4, c[1] % 4])).collect();
        let fits = pairs.iter().zip(u.chunks(2)).all(|(p, c)| c[1] / 4 == p.0);
        if !fits || pairs[0].0 / 2 != pairs[1].0 / 2 || pairs[2].0 / 2 != pairs[3].0 / 2 {
            return None;
        }
        let mut at = [0u8; 4];
        let mut sides = [a, b];
        for (side, v) in sides.iter_mut().enumerate() {
            for (half, name) in ["pshuflw", "pshufhw"].into_iter().enumerate() {
                let from = (2 * side + half) as u16;
                let mut all: Vec<[u16; 2]> = pairs.iter().filter(|p| p.0 == from).map(|p| p.1).collect();
                all.dedup();
                if all.is_empty() {
                    continue;
                }
                if all.len() > 2 {
                    return None;
                }
                for (i, p) in pairs.iter().enumerate().filter(|x| x.1 .0 == from) {
                    at[i] = 2 * half as u8 + (p.1 != all[0]) as u8
                }
                let k = order(&all.iter().chain(&all).flatten().take(4).copied().collect::<Vec<_>>());
                if k != 0xe4 {
                    *v = self.mi(name, &[*v], k, ty)
                }
            }
        }
        let of = |p: &(u16, [u16; 2])| sides[p.0 as usize / 2];
        let k = at.iter().enumerate().fold(0, |n, (i, k)| n | k << (2 * i));
        Some(self.mi("shufps", &[of(&pairs[0]), of(&pairs[2])], k, ty))
    }

    /// The same bytes of two vectors in every group of 16, the second one from 16 on.
    fn two(&mut self, a: Val, b: Val, l: &List) -> Val {
        let (first, second) = (l.iter().any(|k| *k < 16), l.iter().any(|k| *k >= 16 && *k != NO));
        if !second || a == b {
            let l: List = l.map(|k| if k == NO { k } else { k & 15 });
            return self.within(a, &l);
        }
        if !first {
            let l: List = l.map(|k| if k == NO { k } else { k - 16 });
            return self.within(b, &l);
        }
        let ty = self.ty(a);
        if let Some(v) = self.unpack(a, b, l) {
            return v;
        }
        let new = self.level >= Level::Sse4;
        let whole = self.has(ty, false);
        let full = !l.contains(&NO);
        if full && new && ty != Ty::V512 && whole && l.iter().enumerate().all(|(i, k)| *k as usize & 15 == i) {
            if let Some(u) = units(l, 2) {
                let k = u.iter().enumerate().fold(0, |n, (i, k)| n | (*k as u32 >> 3) << i);
                return self.mi("pblendw", &[a, b], k as u8, ty);
            }
        }
        if let (Some(u), true) = (units(l, 8), full) {
            let of = |k: u16| if k < 2 { a } else { b };
            let (x, y) = (of(u[0]), of(u[1]));
            return self.mi("shufpd", &[x, y], (u[0] & 1 | (u[1] & 1) << 1) as u8, ty);
        }
        if let (Some(u), true) = (units(l, 4), full) {
            let of = |p: u16, q: u16| (p / 4 == q / 4).then_some(if p < 4 { a } else { b });
            if let (Some(x), Some(y)) = (of(u[0], u[1]), of(u[2], u[3])) {
                return self.mi("shufps", &[x, y], order(&u), ty);
            }
        }
        if whole && !new {
            if let Some(v) = self.narrower(a, b, l) {
                return v;
            }
        }
        if full && new && whole {
            for (lo, hi, base) in [(a, b, 0), (b, a, 16)] {
                let k = l[0] ^ base;
                if k < 16 && (0..16).all(|i| l[i] == (k + i as u16) ^ base) {
                    return self.mi("palignr", &[hi, lo], k as u8, ty);
                }
            }
        }
        let p: List = l.map(|k| if k < 16 { k } else { NO });
        let q: List = l.map(|k| if k < 16 || k == NO { NO } else { k - 16 });
        let (p, q) = (self.within(a, &p), self.within(b, &q));
        self.logic(Op::Or, p, q)
    }

    /// Bytes of any number of vectors with 128 bits, the byte of vector `n` has the number
    /// `16 * n` and more.
    pub fn gather(&mut self, all: &[Val], l: &List) -> Val {
        let mut from: Vec<Val> = vec![];
        let mut list = *l;
        for k in list.iter_mut().filter(|k| **k != NO) {
            let v = all[*k as usize / 16];
            if self.is_zero(v) {
                *k = NO;
                continue;
            }
            let n = from.iter().position(|x| *x == v).unwrap_or_else(|| {
                from.push(v);
                from.len() - 1
            });
            *k = n as u16 * 16 | *k & 15
        }
        let mut out: Option<Val> = None;
        for (n, pair) in from.chunks(2).enumerate() {
            let n = 32 * n as u16;
            let part: List = list.map(|k| if k != NO && k & !31 == n { k & 31 } else { NO });
            let v = self.two(pair[0], pair.get(1).copied().unwrap_or(pair[0]), &part);
            out = Some(match out {
                Some(o) => self.logic(Op::Or, o, v),
                None => v,
            })
        }
        out.unwrap_or_else(|| self.zero(V128))
    }

    /// The whole vector by one or two instructions on vectors of its size.
    fn at_once(&mut self, a: Val, b: Val, l: &[u16]) -> Option<Val> {
        let ty = self.ty(a);
        let n = ty.bytes() as u16;
        let whole = self.has(ty, false);
        let is_near = l.iter().enumerate().all(|(i, k)| *k == NO || (*k % n) as usize / 16 == i / 16);
        if is_near {
            let near = |c: &[u16]| -> List {
                std::array::from_fn(|i| if c[i] == NO { NO } else { c[i] % 16 + if c[i] < n { 0 } else { 16 } })
            };
            let first = near(&l[..16]);
            let words = units(&first, 4).is_some() && !first.contains(&NO);
            if l.chunks(16).all(|c| near(c) == first) && (whole || words) {
                return Some(self.two(a, b, &first));
            }
            if whole {
                let side = |w: &mut Self, v: Val, from: u16| {
                    let is = |k: u16| k != NO && k / n == from;
                    let same = l.iter().enumerate().all(|(i, k)| !is(*k) || *k as usize % n as usize == i);
                    if !l.iter().any(|k| is(*k)) {
                        return None;
                    }
                    if same {
                        let k = w.bytes_of(ty, |i| if is(l[i]) { 0xff } else { 0 });
                        return Some(w.logic(Op::And, v, k));
                    }
                    let k = w.bytes_of(ty, |i| if is(l[i]) { l[i] as u8 & 15 } else { 0x80 });
                    Some(w.m("pshufb", &[v, k], ty))
                };
                let (p, q) = (side(self, a, 0), side(self, b, 1));
                return match (p, q) {
                    (Some(p), Some(q)) => Some(self.logic(Op::Or, p, q)),
                    (p, q) => p.or(q),
                };
            }
        }
        if ty == Ty::V256 {
            let halves = units(l, 16)?;
            let zero = |k: u16| if k == NO { 8 } else { k as u8 };
            let name = if whole { "perm2i128" } else { "perm2f128" };
            return Some(self.mi(name, &[a, b], zero(halves[0]) | zero(halves[1]) << 4, ty));
        }
        None
    }

    /// One instruction with an index for every lane.
    fn by_index(&mut self, a: Val, b: Val, l: &[u16]) -> Option<Val> {
        let ty = self.ty(a);
        let n = ty.bytes() as u16;
        let one = l.iter().all(|k| *k == NO || *k < n);
        let full = self.level == Level::Avx512;
        if one && self.level >= Level::Avx2 {
            if let Some(u) = units(l, 8).filter(|u| !u.contains(&NO)) {
                if u.chunks(4).enumerate().all(|(i, c)| (0..4).all(|k| c[k] as usize / 4 == i && c[k] % 4 == u[k] % 4))
                {
                    return Some(self.mi("permq", &[a], order(&u[..4]), ty));
                }
            }
        }
        if !full && !(one && self.level >= Level::Avx2 && ty == Ty::V256) {
            return None;
        }
        for (size, lane, end) in [(4, I32, "d"), (2, Ty::I16, "w")] {
            if size == 2 && !full {
                break;
            }
            let Some(u) = units(l, size) else { continue };
            let mut k = [0u8; 64];
            for (i, p) in u.iter().enumerate().filter(|x| *x.1 != NO) {
                k[i * size] = *p as u8
            }
            let k = self.con(ty, k);
            let v = match one {
                true if full => self.e(&format!("perm{end}"), &[k, a], None, ty),
                true => self.m("permd", &[k, a], ty),
                _ => self.e(&format!("permt2{end}"), &[a, k, b], None, ty),
            };
            if !u.contains(&NO) {
                return Some(v);
            }
            let ones =
                self.con(ty, std::array::from_fn(|i| if u.get(i / size).is_some_and(|k| *k != NO) { 0xff } else { 0 }));
            let _ = lane;
            return Some(self.logic(Op::And, v, ones));
        }
        None
    }

    /// Bytes of two vectors, which consist of parts.
    pub fn shuffle(&mut self, ty: Ty, a: Parts, b: Parts, list: &[u8]) -> Parts {
        let (part, n) = self.split(ty);
        let size = part.bytes() as usize;
        let from = self.ty(a.all()[0]);
        let half = from.bytes() as usize * a.all().len();
        let all: Vec<Val> = a.all().iter().chain(b.all()).copied().collect();
        let of = |k: u8| if k as usize >= 2 * half { NO } else { k as u16 };
        let mut quarters: Option<Vec<Val>> = None;
        let mut out = vec![];
        for i in 0..n {
            let l: Vec<u16> = list[i * size..(i + 1) * size].iter().map(|k| of(*k)).collect();
            let mut used: Vec<u16> = l.iter().filter(|k| **k != NO).map(|k| k / size as u16).collect();
            used.sort_unstable();
            used.dedup();
            if part == from && part != V128 && used.len() <= 2 {
                let Some(first) = used.first() else {
                    out.push(self.zero(part));
                    continue;
                };
                let last = used[used.len() - 1];
                let m: Vec<u16> = l
                    .iter()
                    .map(|k| match k / size as u16 {
                        _ if *k == NO => NO,
                        p if p == *first => k % size as u16,
                        _ => k % size as u16 + size as u16,
                    })
                    .collect();
                if m.iter().enumerate().all(|(i, k)| *k as usize == i) {
                    out.push(all[*first as usize]);
                    continue;
                }
                let (x, y) = (all[*first as usize], all[last as usize]);
                if let Some(v) = self.at_once(x, y, &m).or_else(|| self.by_index(x, y, &m)) {
                    out.push(v);
                    continue;
                }
            }
            if quarters.is_none() {
                let mut q = self.quarters(a);
                q.extend(self.quarters(b));
                quarters = Some(q)
            }
            let q = quarters.clone().unwrap_or_default();
            let v: Vec<Val> = l
                .chunks(16)
                .map(|c| {
                    let mut l = [NO; 16];
                    l.copy_from_slice(c);
                    self.gather(&q, &l)
                })
                .collect();
            out.push(self.unite(&v, part).all()[0])
        }
        Parts::of(&out)
    }

    /// The value in all lanes.
    pub fn splat(&mut self, x: Val, ty: Ty) -> Val {
        let l = self.ty(x);
        if let Some(b) = self.known(x) {
            let n = l.bytes() as usize;
            return self.bytes_of(ty, |i| b[i % n]);
        }
        let v = self.spread_out(x, l, ty);
        if l.is_int() {
            self.splats.insert(v, x);
        }
        v
    }

    fn spread_out(&mut self, x: Val, l: Ty, ty: Ty) -> Val {
        if l.is_vector() {
            let mut v = x;
            while self.ty(v) != ty {
                v = self.join(v, v)
            }
            return v;
        }
        let end = match l.bytes() {
            1 => "b",
            2 => "w",
            4 => "d",
            _ => "q",
        };
        if self.level == Level::Avx512 && l.is_int() && !(self.narrow && l == Ty::I64) {
            return self.e(&format!("pbroadcast{end}"), &[x], None, ty);
        }
        let first = |w: &mut Self, x: Val| {
            let none = w.b.undef(V128);
            w.b.pure(Op::Put(0), V128, &[none, x])
        };
        if self.level >= Level::Avx2 {
            let v = first(self, x);
            let e = ty == Ty::V512;
            let name = format!("pbroadcast{end}");
            return if e { self.e(&name, &[v], None, ty) } else { self.m(&name, &[v], ty) };
        }
        let v = match l.bytes() {
            1 => {
                let x = self.b.zext(x, I32);
                let x = self.b.with(Op::Mul, x, 0x0101_0101);
                first(self, x)
            }
            _ => first(self, x),
        };
        let size = l.bytes().max(if l == Ty::I8 { 4 } else { 1 }) as u16;
        let v = self.within(v, &std::array::from_fn(|i| i as u16 % size));
        if ty == V128 {
            v
        } else {
            self.join(v, v)
        }
    }

    /// Lanes by numbers in a vector, from the parts of one or two others.
    pub fn pick(&mut self, l: Ty, ty: Ty, index: Parts, from: &[Parts]) -> Parts {
        let l = if l.is_int() { l } else { Ty::int(l.bits()).unwrap_or(l) };
        let part = self.ty(index.all()[0]);
        let single = index.all().len() == 1;
        let end = if l == Ty::I64 {
            "q"
        } else if l == I32 {
            "d"
        } else {
            "w"
        };
        if single && self.level == Level::Avx512 && l != Ty::I8 {
            let (k, x) = (index.all()[0], from[0].all()[0]);
            if from.len() == 1 && part != V128 {
                return Parts::of(&[self.e(&format!("perm{end}"), &[k, x], None, part)]);
            }
            let y = from.last().map_or(x, |p| p.all()[0]);
            return Parts::of(&[self.e(&format!("permt2{end}"), &[x, k, y], None, part)]);
        }
        if single && from.len() == 1 && l == I32 && part == Ty::V256 && self.level >= Level::Avx2 {
            return Parts::of(&[self.m("permd", &[index.all()[0], from[0].all()[0]], part)]);
        }
        let mut q = vec![];
        for p in from {
            q.extend(self.quarters(*p))
        }
        let index = self.quarters(index);
        let out: Vec<Val> = index.iter().map(|k| self.pick_part(l, *k, &q)).collect();
        self.unite(&out, ty)
    }

    fn pick_part(&mut self, l: Ty, index: Val, q: &[Val]) -> Val {
        let size = l.bytes() as u64;
        let total = 16 * q.len() as u64 / size;
        let most = self.all(V128, l, total - 1);
        let k = self.logic(Op::And, index, most);
        if self.level >= Level::Sse4 {
            // the number of the first byte in all bytes of a lane, then one more for each
            let k = self.shift(Alu::Shl, l, k, size.trailing_zeros() as u64);
            let k = self.within(k, &std::array::from_fn(|i| (i as u64 / size * size) as u16));
            let more = self.bytes_of(V128, |i| (i as u64 % size) as u8);
            let k = self.logic(Op::Or, k, more);
            let mut out: Option<Val> = None;
            for (n, x) in q.iter().enumerate() {
                let own = if q.len() == 1 {
                    k
                } else {
                    let place = self.all(V128, Ty::I8, 16 * n as u64);
                    let own = self.logic(Op::Xor, k, place);
                    let limit = self.all(V128, Ty::I8, 0x70);
                    self.m("paddusb", &[own, limit], V128)
                };
                let v = self.m("pshufb", &[*x, own], V128);
                out = Some(match out {
                    Some(o) => self.logic(Op::Or, o, v),
                    None => v,
                })
            }
            return out.unwrap_or(k);
        }
        match l {
            Ty::I8 => {
                let (low, one) = (self.all(V128, Ty::I16, 0xff), self.all(V128, Ty::I16, 1));
                let halves = [self.logic(Op::And, k, low), self.shift(Alu::Shr, Ty::I16, k, 8)].map(|k| {
                    let at = self.shift(Alu::Shr, Ty::I16, k, 1);
                    let v = self.pick_part(Ty::I16, at, q);
                    let upper = self.shift(Alu::Shr, Ty::I16, v, 8);
                    let v = self.logic(Op::And, v, low);
                    let odd = self.logic(Op::And, k, one);
                    let odd = self.compare(Ty::I16, Cmp::Eq, odd, one);
                    self.blend(Ty::I16, odd, true, upper, v)
                });
                let high = self.shift(Alu::Shl, Ty::I16, halves[1], 8);
                self.logic(Op::Or, halves[0], high)
            }
            Ty::I64 => {
                let k = self.mi("pshufd", &[k], 0xa0, V128);
                let k = self.shift(Alu::Shl, I32, k, 1);
                let more = self.bytes_of(V128, |i| (i % 8 == 4) as u8);
                let k = self.logic(Op::Or, k, more);
                self.pick_part(I32, k, q)
            }
            _ => {
                let mut out = self.zero(V128);
                for n in 0..total {
                    let at = self.all(V128, l, n);
                    let hit = self.compare(l, Cmp::Eq, k, at);
                    let from = (n * size % 16) as u16;
                    let x = q[(n * size / 16) as usize];
                    let v = self.within(x, &std::array::from_fn(|i| from + (i as u64 % size) as u16));
                    let v = self.logic(Op::And, hit, v);
                    out = self.logic(Op::Or, out, v)
                }
                out
            }
        }
    }

    pub fn pick_bytes(&mut self, index: Val, x: Val) -> Val {
        let ty = self.ty(x);
        if !self.has(ty, false) {
            return self.halves(ty, &[index, x], |w, _, a| w.pick_bytes(a[0], a[1]));
        }
        if self.level >= Level::Sse4 {
            return self.m("pshufb", &[x, index], ty);
        }
        let v = self.pick_part(Ty::I8, index, &[x]);
        let zero = self.zero(ty);
        let none = self.compare(Ty::I8, Cmp::Slt, index, zero);
        self.and_not(none, v)
    }

    /// The part that starts at this byte.
    pub fn cut_out(&mut self, x: Parts, ty: Ty, at: u32) -> Vec<Val> {
        let (part, n) = self.split(ty);
        let size = self.ty(x.all()[0]).bytes();
        if n > 1 || ty == part && ty.is_vector() && at % ty.bytes() == 0 {
            let whole = part.bytes();
            if at % whole == 0 && whole <= size {
                return (0..n as u32)
                    .map(|i| {
                        let p = at + i * whole;
                        self.part(x.all()[(p / size) as usize], part, p % size)
                    })
                    .collect();
            }
        }
        let q = self.quarters(x);
        if !ty.is_vector() {
            return vec![self.scalar(&q, ty, at)];
        }
        let out: Vec<Val> = (0..ty.bytes() / 16)
            .map(|i| self.gather(&q, &std::array::from_fn(|k| (at + 16 * i) as u16 + k as u16)))
            .collect();
        self.unite(&out, ty).all().to_vec()
    }

    fn scalar(&mut self, q: &[Val], ty: Ty, at: u32) -> Val {
        if at % 16 + ty.bytes() <= 16 {
            return self.take(q[at as usize / 16], ty, at % 16);
        }
        let last = q.len() as u16 * 16;
        let v =
            self.gather(q, &std::array::from_fn(|k| Some(at as u16 + k as u16).filter(|p| *p < last).unwrap_or(NO)));
        self.take(v, ty, 0)
    }

    /// A single lane.
    pub fn take(&mut self, x: Val, ty: Ty, at: u32) -> Val {
        if self.ty(x) != V128 {
            let q = self.part(x, V128, at & !15);
            return self.take(q, ty, at % 16);
        }
        if let Some(b) = self.known(x) {
            let mut k = [0; 64];
            let n = ty.bytes() as usize;
            k[..n].copy_from_slice(&b[at as usize..at as usize + n]);
            return self.b.wide(ty, k);
        }
        if ty.is_int() || at == 0 {
            return crate::legal::lane(&mut self.b, x, at, ty);
        }
        let at = at as u16;
        let v = crate::legal::lane(&mut self.b, x, at as u32, ty);
        if !matches!(self.b.f.op(v), Op::Lane(_)) {
            return v;
        }
        // the lane in all places, as nothing but the lowest one counts
        let size = ty.bytes() as u16;
        let l = if size == 4 && at == 8 || size == 8 {
            std::array::from_fn(|i| 8 + i as u16 % 8)
        } else {
            std::array::from_fn(|i| at / size * size + i as u16 % size)
        };
        let l = if at % size == 0 {
            l
        } else {
            std::array::from_fn(|i| Some(at + i as u16).filter(|p| *p < 16).unwrap_or(NO))
        };
        let v = self.within(x, &l);
        crate::legal::lane(&mut self.b, v, 0, ty)
    }

    /// A vector with 128 bits and one value in it.
    pub fn put(&mut self, x: Val, at: u32, y: Val) -> Val {
        if let (Some(mut b), Some(k)) = (self.known(x), self.known(y)) {
            let n = self.ty(y).bytes() as usize;
            b[at as usize..at as usize + n].copy_from_slice(&k[..n]);
            return self.con(V128, b);
        }
        let ty = self.ty(y);
        let size = ty.bytes();
        let short = match size {
            1 => self.level >= Level::Sse4,
            2 => at % 2 == 0,
            4 if at % 4 == 0 => at == 0 || self.level >= Level::Sse4,
            8 => at % 8 == 0,
            _ => false,
        };
        if short || self.narrow && ty == Ty::I64 && at % 8 != 0 {
            return self.b.pure(Op::Put(at as u8), V128, &[x, y]);
        }
        let none = self.b.undef(V128);
        let y = self.b.pure(Op::Put(0), V128, &[none, y]);
        self.gather(
            &[x, y],
            &std::array::from_fn(|i| {
                let i = i as u32;
                if (at..at + size).contains(&i) {
                    (16 + i - at) as u16
                } else {
                    i as u16
                }
            }),
        )
    }

    pub fn insert(&mut self, ty: Ty, x: Parts, y: Parts, at: u32) -> Parts {
        let mut q = self.quarters(x);
        let size = self.ty(y.all()[0]).bytes() * y.all().len() as u32;
        if at % 16 + size <= 16 && !self.ty(y.all()[0]).is_vector() {
            let n = at as usize / 16;
            q[n] = self.put(q[n], at % 16, y.all()[0]);
            return self.unite(&q, ty);
        }
        let p = match self.ty(y.all()[0]).is_vector() {
            true => self.quarters(y),
            false => {
                let none = self.b.undef(V128);
                vec![self.b.pure(Op::Put(0), V128, &[none, y.all()[0]])]
            }
        };
        let n = q.len() as u32;
        let all: Vec<Val> = q.iter().chain(&p).copied().collect();
        for i in 0..n {
            let l: List = std::array::from_fn(|k| {
                let k = 16 * i + k as u32;
                if (at..at + size).contains(&k) {
                    (16 * n + k - at) as u16
                } else {
                    k as u16
                }
            });
            if l.iter().any(|k| *k as u32 >= 16 * n) {
                q[i as usize] = self.gather(&all, &l)
            }
        }
        self.unite(&q, ty)
    }

    /// Runs something for every lane of a mask, with a branch around it. It may replace one of the
    /// vectors.
    pub fn each_lane(&mut self, n: u32, m: Val, old: &mut [Val], run: Lane) {
        for i in 0..n {
            if let Some(k) = self.b.f.con(m) {
                if k >> i & 1 != 0 {
                    if let Some((q, v)) = run(self, i, old) {
                        old[q] = v
                    }
                }
                continue;
            }
            let bit = self.b.with(Op::Shr, m, i as u64);
            let bit = self.b.trunc(bit, Ty::I1);
            let (at, yes, next) = (self.b.at, self.b.f.new_block(self.b.from), self.b.f.new_block(self.b.from));
            let from = self.b.from;
            self.go(yes);
            let new = run(self, i, old);
            let mut skip = Edge::new(next);
            let mut done = Edge::new(next);
            let mut param = None;
            if let Some((q, v)) = new {
                skip.args.push(old[q]);
                done.args.push(v);
                param = Some((q, self.b.f.new_param(next, V128)))
            }
            let last = self.b.at;
            self.b.f.block_mut(last).end = End::Jump(done);
            self.b.f.block_mut(at).end = End::If(bit, Edge::new(yes), skip);
            self.go(next);
            self.b.from = from;
            if let Some((q, v)) = param {
                old[q] = v
            }
        }
    }

    /// Lanes that a mask selects next to each other, or back to their places, by way of memory. The
    /// other lanes are undefined.
    pub fn move_by_memory(&mut self, packs: bool, l: Ty, m: Val, x: Parts) -> Parts {
        let ty = self.ty(x.all()[0]);
        let n = x.all().len() as u32 * ty.bytes() / l.bytes();
        let mut args = x.all().to_vec();
        if n == 64 && self.narrow {
            let high = self.b.with(Op::Shr, m, 32);
            args.push(self.b.trunc(m, I32));
            args.push(self.b.trunc(high, I32))
        } else {
            args.push(if n == 64 { m } else { self.b.fit(m, I32) })
        }
        let how = l.bytes() as u8 | (packs as u8) << 4;
        self.several(Code::Movdqa_xmm_xmmm128, how, &args, ty, x.all().len())
    }
}
