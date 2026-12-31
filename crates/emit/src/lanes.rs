//! Operations on the lanes of vectors, with the instructions of each level or made from others.

use crate::scalar::sign_of;
use crate::table::Enc;
use crate::wide::{Mask, Parts, Wide};
use iced_x86::Code;
use pretend_ssa::real::{Float, Order, Round, Turn};
use pretend_ssa::wide::{mask_of, Alu, Cmp};
use pretend_ssa::{Level, Mem, Op, Ty, Val};

const I32: Ty = Ty::I32;
const I64: Ty = Ty::I64;
const V128: Ty = Ty::V128;

/// The letter that instructions have for lanes of this size.
fn suffix(lane: Ty) -> &'static str {
    match lane.bytes() {
        1 => "b",
        2 => "w",
        4 => "d",
        _ => "q",
    }
}

fn int(lane: Ty) -> Ty {
    match lane {
        Ty::F32 => I32,
        Ty::F64 => I64,
        l => l,
    }
}

fn count(ty: Ty, lane: Ty) -> u32 {
    ty.bytes() / lane.bytes()
}

impl Wide<'_, '_> {
    /// Whether instructions for integers or floating-point numbers take a vector of this type.
    pub fn has(&self, ty: Ty, float: bool) -> bool {
        ty != Ty::V256 || self.level >= Level::Avx2 || float
    }

    pub fn logic(&mut self, op: Op, a: Val, b: Val) -> Val {
        let ty = self.ty(a);
        if ty.is_vector() {
            if let Some(v) = self.simple(op, ty, &[a, b]) {
                return v;
            }
        }
        let n = match op {
            Op::And => 0,
            Op::Or => 1,
            _ => 2,
        };
        match ty {
            Ty::V512 => self.e(["pandq", "porq", "pxorq"][n], &[a, b], None, ty),
            t if t.is_vector() && self.has(t, false) => self.m(["pand", "por", "pxor"][n], &[a, b], ty),
            _ => self.m(["andps", "orps", "xorps"][n], &[a, b], ty),
        }
    }

    /// The bits of the second value that the first one does not have.
    pub fn and_not(&mut self, a: Val, b: Val) -> Val {
        let ty = self.ty(b);
        if self.is_zero(a) || self.is_zero(b) {
            return b;
        }
        match ty {
            Ty::V512 => self.e("pandnq", &[a, b], None, ty),
            t if t.is_vector() && self.has(t, false) => self.m("pandn", &[a, b], ty),
            _ => self.m("andnps", &[a, b], ty),
        }
    }

    pub fn not(&mut self, a: Val) -> Val {
        let ty = self.ty(a);
        let ones = self.all(ty, I64, u64::MAX);
        self.logic(Op::Xor, a, ones)
    }

    /// An instruction for integer lanes with the usual ending.
    fn int(&mut self, stem: &str, l: Ty, a: &[Val]) -> Val {
        self.m(&format!("{stem}{}", suffix(l)), a, self.ty(a[0]))
    }

    /// The same for what came with AVX-512.
    fn newer(&mut self, stem: &str, l: Ty, a: &[Val]) -> Val {
        self.e(&format!("{stem}{}", suffix(l)), a, None, self.ty(a[0]))
    }

    pub fn each(&mut self, l: Ty, op: Alu, ty: Ty, a: &[Val]) -> Val {
        if let Some(v) = self.simple(Op::Each(l, op), ty, a) {
            return v;
        }
        if let Alu::Float(f) = op {
            return self.float(f, l, ty, a);
        }
        if !self.has(ty, false) {
            return self.halves(ty, a, |w, t, a| w.each(l, op, t, a));
        }
        let (x, y) = (a[0], a.get(1).copied().unwrap_or(a[0]));
        let new = self.level >= Level::Sse4;
        let full = self.level == Level::Avx512;
        let w = l.bits() as u64;
        let (small, long) = (w <= 16, l == I64);
        match op {
            Alu::Add => self.int("padd", l, a),
            Alu::Sub => self.int("psub", l, a),
            Alu::Mul => self.multiply(l, x, y),
            Alu::HighU => self.high(l, false, x, y),
            Alu::HighS => self.high(l, true, x, y),
            Alu::HighR if l == Ty::I16 && new => self.m("pmulhrsw", a, ty),
            Alu::HighR => {
                let (h, m) = (self.each(l, Alu::HighS, ty, a), self.each(l, Alu::Mul, ty, a));
                let (h, m) = (self.shift(Alu::Shl, l, h, 1), self.shift(Alu::Shr, l, m, w - 2));
                let one = self.all(ty, l, 1);
                let m = self.int("padd", l, &[m, one]);
                let m = self.shift(Alu::Shr, l, m, 1);
                self.int("padd", l, &[h, m])
            }
            Alu::AddSatU if small => self.int("paddus", l, a),
            Alu::AddSatS if small => self.int("padds", l, a),
            Alu::SubSatU if small => self.int("psubus", l, a),
            Alu::SubSatS if small => self.int("psubs", l, a),
            Alu::AddSatU => {
                let sum = self.int("padd", l, a);
                let over = self.compare(l, Cmp::Ult, sum, x);
                self.logic(Op::Or, sum, over)
            }
            Alu::SubSatU => {
                let (sum, ok) = (self.int("psub", l, a), self.compare(l, Cmp::Ult, y, x));
                self.logic(Op::And, sum, ok)
            }
            Alu::AddSatS | Alu::SubSatS => {
                let add = op == Alu::AddSatS;
                let r = self.int(if add { "padd" } else { "psub" }, l, a);
                let p = self.logic(Op::Xor, x, r);
                let q = self.logic(Op::Xor, if add { y } else { x }, if add { r } else { y });
                let over = self.logic(Op::And, p, q);
                let limit = self.shift(Alu::Sar, l, x, w - 1);
                let most = self.all(ty, l, sign_of(l) - 1);
                let limit = self.logic(Op::Xor, limit, most);
                self.blend(l, over, false, limit, r)
            }
            Alu::MinU | Alu::MinS | Alu::MaxU | Alu::MaxS => {
                let sign = matches!(op, Alu::MinS | Alu::MaxS);
                let max = matches!(op, Alu::MaxU | Alu::MaxS);
                let old = l == Ty::I8 && !sign || l == Ty::I16 && sign;
                let name = match (max, sign) {
                    (false, false) => "pminu",
                    (false, true) => "pmins",
                    (true, false) => "pmaxu",
                    _ => "pmaxs",
                };
                if long && full {
                    return self.newer(name, l, a);
                }
                if old || new && !long {
                    return self.int(name, l, a);
                }
                let c = self.compare(l, if sign { Cmp::Slt } else { Cmp::Ult }, x, y);
                if max {
                    self.blend(l, c, true, y, x)
                } else {
                    self.blend(l, c, true, x, y)
                }
            }
            Alu::AvgU if small => self.int("pavg", l, a),
            Alu::AvgU => {
                let (p, q) = (self.logic(Op::Or, x, y), self.logic(Op::Xor, x, y));
                let q = self.shift(Alu::Shr, l, q, 1);
                self.int("psub", l, &[p, q])
            }
            Alu::Abs if new && !long => self.int("pabs", l, a),
            Alu::Abs if full => self.newer("pabs", l, a),
            Alu::Abs => {
                let s = self.shift(Alu::Sar, l, x, w - 1);
                let v = self.logic(Op::Xor, x, s);
                self.int("psub", l, &[v, s])
            }
            Alu::Shl | Alu::Shr | Alu::Sar | Alu::Rol | Alu::Ror => self.shifts(op, l, x, y),
            Alu::Popcnt => self.popcnt(l, x),
            Alu::Clz if full && !small => self.newer("plzcnt", l, a),
            Alu::Clz => {
                let (mut v, mut n) = (x, 1);
                while n < w {
                    let s = self.shift(Alu::Shr, l, v, n);
                    v = self.logic(Op::Or, v, s);
                    n *= 2
                }
                let v = self.not(v);
                self.popcnt(l, v)
            }
            Alu::Float(_) => x,
        }
    }

    /// The even lanes with 32 bits multiplied to 64 bits.
    fn even(&mut self, sign: bool, x: Val, y: Val) -> Val {
        self.m(if sign { "pmuldq" } else { "pmuludq" }, &[x, y], self.ty(x))
    }

    fn multiply(&mut self, l: Ty, x: Val, y: Val) -> Val {
        let ty = self.ty(x);
        match l {
            Ty::I16 => self.m("pmullw", &[x, y], ty),
            Ty::I32 if self.level >= Level::Sse4 => self.m("pmulld", &[x, y], ty),
            Ty::I32 => {
                let (p, q) = (self.shift(Alu::Shr, I64, x, 32), self.shift(Alu::Shr, I64, y, 32));
                let (even, odd) = (self.even(false, x, y), self.even(false, p, q));
                let (even, odd) = (self.mi("pshufd", &[even], 8, ty), self.mi("pshufd", &[odd], 8, ty));
                self.m("punpckldq", &[even, odd], ty)
            }
            Ty::I64 if self.level == Level::Avx512 => self.e("pmullq", &[x, y], None, ty),
            Ty::I64 => {
                let (p, q) = (self.shift(Alu::Shr, I64, x, 32), self.shift(Alu::Shr, I64, y, 32));
                let (low, a, b) = (self.even(false, x, y), self.even(false, p, y), self.even(false, x, q));
                let high = self.m("paddq", &[a, b], ty);
                let high = self.shift(Alu::Shl, I64, high, 32);
                self.m("paddq", &[low, high], ty)
            }
            _ => {
                let low = self.all(ty, Ty::I16, 0xff);
                let (p, q) = (self.shift(Alu::Shr, Ty::I16, x, 8), self.shift(Alu::Shr, Ty::I16, y, 8));
                let (even, odd) = (self.m("pmullw", &[x, y], ty), self.m("pmullw", &[p, q], ty));
                let (even, odd) = (self.logic(Op::And, even, low), self.shift(Alu::Shl, Ty::I16, odd, 8));
                self.logic(Op::Or, even, odd)
            }
        }
    }

    fn high(&mut self, l: Ty, sign: bool, x: Val, y: Val) -> Val {
        let ty = self.ty(x);
        match l {
            Ty::I16 => self.m(if sign { "pmulhw" } else { "pmulhuw" }, &[x, y], ty),
            Ty::I32 if sign && self.level < Level::Sse4 => {
                let mut r = self.high(l, false, x, y);
                for (s, t) in [(x, y), (y, x)] {
                    let s = self.shift(Alu::Sar, l, s, 31);
                    let t = self.logic(Op::And, s, t);
                    r = self.m("psubd", &[r, t], ty)
                }
                r
            }
            Ty::I32 => {
                let (p, q) = (self.shift(Alu::Shr, I64, x, 32), self.shift(Alu::Shr, I64, y, 32));
                let (even, odd) = (self.even(sign, x, y), self.even(sign, p, q));
                let upper = self.all(ty, I64, !0 << 32);
                let (even, odd) = (self.shift(Alu::Shr, I64, even, 32), self.logic(Op::And, odd, upper));
                self.logic(Op::Or, even, odd)
            }
            Ty::I8 => {
                let half = |w: &mut Self, v: Val| {
                    let low = w.shift(Alu::Shl, Ty::I16, v, 8);
                    let op = if sign { Alu::Sar } else { Alu::Shr };
                    (w.shift(op, Ty::I16, low, 8), w.shift(op, Ty::I16, v, 8))
                };
                let ((a, b), (c, d)) = (half(self, x), half(self, y));
                let (even, odd) = (self.m("pmullw", &[a, c], ty), self.m("pmullw", &[b, d], ty));
                let upper = self.all(ty, Ty::I16, 0xff00);
                let (even, odd) = (self.shift(Alu::Shr, Ty::I16, even, 8), self.logic(Op::And, odd, upper));
                self.logic(Op::Or, even, odd)
            }
            _ => {
                let op = if sign { Op::HighS } else { Op::HighU };
                self.singly(l, l, ty, &[x, y], |w, a| w.b.bin(op, a[0], a[1]))
            }
        }
    }

    /// One lane after the other. The result has the lanes of `to`.
    fn singly(&mut self, from: Ty, to: Ty, ty: Ty, a: &[Val], run: impl Fn(&mut Self, &[Val]) -> Val) -> Val {
        let n = count(self.ty(a[0]), from).min(count(ty, to));
        let list: Vec<Val> = (0..n)
            .map(|i| {
                let a: Vec<Val> = a.iter().map(|v| self.take(*v, from, i * from.bytes())).collect();
                run(self, &a)
            })
            .collect();
        self.assemble(ty, to, &list)
    }

    /// A vector from single lanes, the rest is 0.
    fn assemble(&mut self, ty: Ty, l: Ty, all: &[Val]) -> Val {
        if l == Ty::I8 {
            let pairs: Vec<Val> = all
                .chunks(2)
                .map(|c| {
                    let lo = self.b.zext(c[0], Ty::I16);
                    let Some(hi) = c.get(1) else { return lo };
                    let hi = self.b.zext(*hi, Ty::I16);
                    let hi = self.b.with(Op::Shl, hi, 8);
                    self.b.bin(Op::Or, lo, hi)
                })
                .collect();
            return self.assemble(ty, Ty::I16, &pairs);
        }
        let mut q: Vec<Val> = vec![];
        for c in all.chunks(16 / l.bytes() as usize) {
            if l.bytes() == 4 {
                q.push(self.four(c));
                continue;
            }
            let mut v = self.zero(V128);
            for (i, x) in c.iter().enumerate() {
                v = self.put(v, i as u32 * l.bytes(), *x)
            }
            q.push(v)
        }
        while q.len() < ty.bytes() as usize / 16 {
            q.push(self.zero(V128))
        }
        self.unite(&q, ty).all()[0]
    }

    /// Up to four values with 32 bits next to each other.
    fn four(&mut self, all: &[Val]) -> Val {
        let zero = self.zero(V128);
        let mut v = [zero; 4];
        let last = all.len() == 1;
        for (v, x) in v.iter_mut().zip(all) {
            let rest = if last { zero } else { self.b.undef(V128) };
            *v = self.put(rest, 0, *x)
        }
        if last {
            return v[0];
        }
        let lo = self.interleave(4, false, v[0], v[1]);
        let hi = if all.len() > 2 { self.interleave(4, false, v[2], v[3]) } else { zero };
        self.interleave(8, false, lo, hi)
    }

    /// A shift of every lane by the same number.
    pub fn shift(&mut self, op: Alu, l: Ty, x: Val, n: u64) -> Val {
        let ty = self.ty(x);
        let w = l.bits() as u64;
        let n = match op {
            Alu::Rol | Alu::Ror => n % w,
            Alu::Sar => n.min(w - 1),
            _ => n,
        };
        let k = self.all(ty, l, n & l.mask());
        if let Some(v) = self.simple(Op::Each(l, op), ty, &[x, k]) {
            return v;
        }
        if n >= w {
            return self.zero(ty);
        }
        if !self.has(ty, false) {
            return self.halves(ty, &[x], |s, _, a| s.shift(op, l, a[0], n));
        }
        let full = self.level == Level::Avx512;
        match (op, l) {
            (Alu::Rol | Alu::Ror, I32 | I64) if full => {
                let name = format!("{}{}", if op == Alu::Rol { "prol" } else { "pror" }, suffix(l));
                self.e(&name, &[x], Some(n as u8), ty)
            }
            (Alu::Rol | Alu::Ror, _) => {
                let left = if op == Alu::Rol { n } else { w - n };
                let (p, q) = (self.shift(Alu::Shl, l, x, left), self.shift(Alu::Shr, l, x, w - left));
                self.logic(Op::Or, p, q)
            }
            (Alu::Sar, I64) if full => self.e("psraq", &[x], Some(n as u8), ty),
            (Alu::Sar, I64 | Ty::I8) => {
                let v = self.shift(Alu::Shr, l, x, n);
                let sign = self.all(ty, l, sign_of(l) >> n);
                let v = self.logic(Op::Xor, v, sign);
                self.int("psub", l, &[v, sign])
            }
            (_, Ty::I8) => {
                let v = self.shift(op, Ty::I16, x, n);
                let ok = if op == Alu::Shl { 0xff << n & 0xff } else { 0xff >> n };
                let ok = self.all(ty, l, ok);
                self.logic(Op::And, v, ok)
            }
            _ => {
                let stem = match op {
                    Alu::Shl => "psll",
                    Alu::Shr => "psrl",
                    _ => "psra",
                };
                self.mi(&format!("{stem}{}", suffix(l)), &[x], n as u8, ty)
            }
        }
    }

    fn shifts(&mut self, op: Alu, l: Ty, x: Val, n: Val) -> Val {
        let ty = self.ty(x);
        let (w, size) = (l.bits() as u64, l.bytes() as usize);
        if let Some(b) = self.known(n) {
            if b[..ty.bytes() as usize].chunks(size).all(|c| *c == b[..size]) {
                let k = b[..size].iter().rev().fold(0, |n, b| n << 8 | *b as u64);
                return self.shift(op, l, x, k);
            }
        }
        let full = self.level == Level::Avx512;
        if let Alu::Rol | Alu::Ror = op {
            if full && w >= 32 {
                return self.newer(if op == Alu::Rol { "prolv" } else { "prorv" }, l, &[x, n]);
            }
            let most = self.all(ty, l, w - 1);
            let k = self.logic(Op::And, n, most);
            if let Some(s) = self.splats.get(&n).copied().filter(|s| self.ty(*s) == l) {
                let s = self.b.with(Op::And, s, w - 1);
                self.splats.insert(k, s);
            }
            let all = self.all(ty, l, w);
            let back = self.int("psub", l, &[all, k]);
            if let Some(s) = self.splats.get(&k).copied() {
                let all = self.b.con(l, w);
                let s = self.b.bin(Op::Sub, all, s);
                self.splats.insert(back, s);
            }
            let (p, q) = if op == Alu::Rol { (Alu::Shl, Alu::Shr) } else { (Alu::Shr, Alu::Shl) };
            let (p, q) = (self.shifts(p, l, x, k), self.shifts(q, l, x, back));
            return self.logic(Op::Or, p, q);
        }
        let stem = match op {
            Alu::Shl => "psll",
            Alu::Shr => "psrl",
            _ => "psra",
        };
        if let Some(s) = self.splats.get(&n).copied().filter(|s| self.ty(*s) == l && l != Ty::I8) {
            if op != Alu::Sar || l != I64 || full {
                let s = if w < 32 { self.b.zext(s, I32) } else { s };
                let zero = self.zero(V128);
                let count = self.b.pure(Op::Put(0), V128, &[zero, s]);
                return match (op, l) {
                    (Alu::Sar, I64) => self.newer(stem, l, &[x, count]),
                    _ => self.int(stem, l, &[x, count]),
                };
            }
            let limit = self.b.with(Op::Ult, s, 63);
            let most = self.b.con(l, 63);
            let s = self.b.select(limit, s, most);
            let zero = self.zero(V128);
            let count = self.b.pure(Op::Put(0), V128, &[zero, s]);
            let sign = self.all(ty, l, sign_of(l));
            let (v, sign) = (self.m("psrlq", &[x, count], ty), self.m("psrlq", &[sign, count], ty));
            let v = self.logic(Op::Xor, v, sign);
            return self.m("psubq", &[v, sign], ty);
        }
        if full && (w == 16 || l == I64 && op == Alu::Sar) {
            return self.newer(&format!("{stem}v"), l, &[x, n]);
        }
        if self.level >= Level::Avx2 && (w == 32 || w == 64 && op != Alu::Sar) {
            return self.int(&format!("{stem}v"), l, &[x, n]);
        }
        // a step for every bit of the count
        let mut v = x;
        for bit in (0..w.trailing_zeros() as u64).rev() {
            let (c, s) = (self.shift(Alu::Shl, l, n, w - 1 - bit), self.shift(op, l, v, 1 << bit));
            v = self.blend(l, c, false, s, v)
        }
        let most = self.all(ty, l, w - 1);
        let over = self.compare(l, Cmp::Ult, most, n);
        let rest = if op == Alu::Sar { self.shift(op, l, x, w - 1) } else { self.zero(ty) };
        self.blend(l, over, true, rest, v)
    }

    fn popcnt(&mut self, l: Ty, x: Val) -> Val {
        let ty = self.ty(x);
        let low = self.all(ty, Ty::I8, 0xf);
        let add = |w: &mut Self, l, a, b| w.int("padd", l, &[a, b]);
        let v = if self.level >= Level::Sse4 {
            let t = [0u8, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4];
            let t = self.con(ty, std::array::from_fn(|i| t[i % 16]));
            let (p, q) = (self.logic(Op::And, x, low), self.shift(Alu::Shr, Ty::I16, x, 4));
            let q = self.logic(Op::And, q, low);
            let (p, q) = (self.m("pshufb", &[t, p], ty), self.m("pshufb", &[t, q], ty));
            add(self, Ty::I8, p, q)
        } else {
            let half = self.shift(Alu::Shr, Ty::I16, x, 1);
            let k = self.all(ty, Ty::I8, 0x55);
            let half = self.logic(Op::And, half, k);
            let v = self.int("psub", Ty::I8, &[x, half]);
            let k = self.all(ty, Ty::I8, 0x33);
            let (p, q) = (self.logic(Op::And, v, k), self.shift(Alu::Shr, Ty::I16, v, 2));
            let q = self.logic(Op::And, q, k);
            let v = add(self, Ty::I8, p, q);
            let q = self.shift(Alu::Shr, Ty::I16, v, 4);
            let v = add(self, Ty::I8, v, q);
            self.logic(Op::And, v, low)
        };
        match l {
            Ty::I8 => v,
            Ty::I64 => {
                let zero = self.zero(ty);
                self.m("psadbw", &[v, zero], ty)
            }
            _ => {
                let up = self.shift(Alu::Shl, Ty::I16, v, 8);
                let v = add(self, Ty::I8, v, up);
                let v = self.shift(Alu::Shr, Ty::I16, v, 8);
                if l == Ty::I16 {
                    return v;
                }
                let high = self.shift(Alu::Shr, I32, v, 16);
                let v = add(self, I32, v, high);
                let k = self.all(ty, I32, 0x3f);
                self.logic(Op::And, v, k)
            }
        }
    }

    /// All bits of the lanes for which the comparison is true.
    pub fn compare(&mut self, l: Ty, c: Cmp, x: Val, y: Val) -> Val {
        let ty = self.ty(x);
        if ty == Ty::V512 {
            let k = self.compare_mask(l, c, x, y);
            return self.e(&format!("pmovm2{}", suffix(l)), &[k], None, ty);
        }
        if let Cmp::Float(o) = c {
            let name = if l == Ty::F32 { "cmpps" } else { "cmppd" };
            return self.mi(name, &[x, y], predicate(o), ty);
        }
        if !self.has(ty, false) {
            return self.halves(ty, &[x, y], |w, _, a| w.compare(l, c, a[0], a[1]));
        }
        let new = self.level >= Level::Sse4;
        match c {
            Cmp::Eq if l == I64 && !new => {
                let v = self.m("pcmpeqd", &[x, y], ty);
                let w = self.mi("pshufd", &[v], 0xb1, ty);
                self.logic(Op::And, v, w)
            }
            Cmp::Eq => self.int("pcmpeq", l, &[x, y]),
            Cmp::Slt if l == I64 && !new => {
                let (more, same) = (self.m("pcmpgtd", &[y, x], ty), self.m("pcmpeqd", &[x, y], ty));
                let rest = self.m("psubq", &[x, y], ty);
                let rest = self.logic(Op::And, same, rest);
                let v = self.logic(Op::Or, more, rest);
                self.mi("pshufd", &[v], 0xf5, ty)
            }
            Cmp::Slt => self.int("pcmpgt", l, &[y, x]),
            Cmp::Ult => {
                let sign = self.all(ty, l, sign_of(l));
                let (x, y) = (self.logic(Op::Xor, x, sign), self.logic(Op::Xor, y, sign));
                self.compare(l, Cmp::Slt, x, y)
            }
            Cmp::Ule if l == Ty::I8 || new && l != I64 => {
                let least = self.int("pminu", l, &[x, y]);
                self.int("pcmpeq", l, &[least, x])
            }
            Cmp::Ne => {
                let v = self.compare(l, Cmp::Eq, x, y);
                self.not(v)
            }
            _ => {
                let v = self.compare(l, if c == Cmp::Ule { Cmp::Ult } else { Cmp::Slt }, y, x);
                self.not(v)
            }
        }
    }

    /// The same with the result in a mask register.
    fn compare_mask(&mut self, l: Ty, c: Cmp, x: Val, y: Val) -> Val {
        let to = mask_of(self.ty(x), l);
        let (name, n) = match c {
            Cmp::Float(o) => (if l == Ty::F32 { "cmpps".into() } else { "cmppd".to_string() }, predicate(o)),
            _ => {
                let sign = !matches!(c, Cmp::Ult | Cmp::Ule);
                let n = match c {
                    Cmp::Eq => 0,
                    Cmp::Ne => 4,
                    Cmp::Ult | Cmp::Slt => 1,
                    _ => 2,
                };
                (format!("pcmp{}{}", if sign { "" } else { "u" }, suffix(l)), n)
            }
        };
        self.k(&name, &[x, y], Some(n), to)
    }

    /// The first vector where the mask is set, and the second one elsewhere. Only the highest bit of
    /// a lane counts if the mask is not `full`.
    pub fn blend(&mut self, l: Ty, m: Val, full: bool, x: Val, y: Val) -> Val {
        let ty = self.ty(m);
        let l = int(l);
        if x == y {
            return x;
        }
        if ty == Ty::V512 {
            let k = self.e_mask(l, m);
            return self.masked(&format!("pblendm{}", suffix(l)), &[y, x, k], false, ty);
        }
        if full && self.is_zero(y) {
            return self.logic(Op::And, m, x);
        }
        if full && self.is_zero(x) {
            return self.and_not(m, y);
        }
        if self.level >= Level::Sse4 && l != Ty::I16 && !full || full {
            let bytes = self.has(ty, false);
            let name = match l {
                _ if self.level < Level::Sse4 => "",
                I32 if !bytes || !full => "blendvps",
                I64 if !bytes || !full => "blendvpd",
                _ if bytes => "pblendvb",
                _ => "",
            };
            if !name.is_empty() {
                if self.level >= Level::Avx {
                    return self.m(name, &[y, x, m], ty);
                }
                let code = match name {
                    "blendvps" => Code::Blendvps_xmm_xmmm128,
                    "blendvpd" => Code::Blendvpd_xmm_xmmm128,
                    _ => Code::Pblendvb_xmm_xmmm128,
                };
                return self.special(code, None, &[y, x, m], ty);
            }
        }
        if !full {
            let m = self.shift(Alu::Sar, l, m, l.bits() as u64 - 1);
            return self.blend(l, m, true, x, y);
        }
        let (x, y) = (self.logic(Op::And, m, x), self.and_not(m, y));
        self.logic(Op::Or, x, y)
    }

    /// The highest bits of the lanes in a mask register.
    fn e_mask(&mut self, l: Ty, x: Val) -> Val {
        self.k(&format!("pmov{}2m", suffix(l)), &[x], None, mask_of(self.ty(x), l))
    }

    /// An integer in a mask register.
    pub fn to_mask(&mut self, m: Val) -> Val {
        if self.is_mask(m) {
            return m;
        }
        let i = *self.b.f.inst(m);
        if let Some(k) = self.masks.get(&m).map(|m| m.lanes.all()[0]).filter(|k| self.is_mask(*k)) {
            return k;
        }
        if i.ty == I64 && self.narrow {
            let (lo, hi) = (self.b.trunc(m, I32), self.b.with(Op::Shr, m, 32));
            let hi = self.b.trunc(hi, I32);
            let (lo, hi) = (self.k("kmovd", &[lo], None, I32), self.k("kmovd", &[hi], None, I32));
            return self.k("kunpckdq", &[hi, lo], None, I64);
        }
        let name = match i.ty {
            I64 => "kmovq",
            I32 => "kmovd",
            Ty::I16 => "kmovw",
            _ => "kmovb",
        };
        self.k(name, &[m], None, i.ty)
    }

    /// A mask register as an integer.
    pub fn from_mask(&mut self, k: Val) -> Val {
        let ty = self.ty(k);
        if ty == I64 && self.narrow {
            let high = self.k_shift(k);
            let (lo, hi) = (self.m("kmovd", &[k], I32), self.m("kmovd", &[high], I32));
            let (lo, hi) = (self.b.zext(lo, I64), self.b.zext(hi, I64));
            let hi = self.b.with(Op::Shl, hi, 32);
            return self.b.bin(Op::Or, lo, hi);
        }
        let (name, to) = match ty {
            I64 => ("kmovq", I64),
            I32 => ("kmovd", I32),
            Ty::I16 => ("kmovw", I32),
            _ => ("kmovb", I32),
        };
        let v = self.m(name, &[k], to);
        self.b.trunc(v, ty)
    }

    fn k_shift(&mut self, k: Val) -> Val {
        self.k("kshiftrq", &[k], Some(32), I64)
    }

    /// The highest bits of the lanes as an integer.
    fn signs(&mut self, l: Ty, x: Val) -> Val {
        let ty = self.ty(x);
        let to = mask_of(ty, l);
        if ty == Ty::V512 {
            let k = self.e_mask(l, x);
            return self.from_mask(k);
        }
        let v = match l.bytes() {
            4 => self.m("movmskps", &[x], I32),
            8 => self.m("movmskpd", &[x], I32),
            n if n == 1 && self.has(ty, false) => self.m("pmovmskb", &[x], I32),
            1 => {
                let (lo, hi) = (self.part(x, V128, 0), self.part(x, V128, 16));
                let (lo, hi) = (self.m("pmovmskb", &[lo], I32), self.m("pmovmskb", &[hi], I32));
                let hi = self.b.with(Op::Shl, hi, 16);
                self.b.bin(Op::Or, lo, hi)
            }
            _ => {
                let (lo, hi) = match ty {
                    V128 => (x, self.zero(ty)),
                    _ => (self.part(x, V128, 0), self.part(x, V128, 16)),
                };
                let v = self.m("packsswb", &[lo, hi], V128);
                self.m("pmovmskb", &[v], I32)
            }
        };
        self.b.fit(v, to)
    }

    /// The integer for a mask in vectors or mask registers, which are remembered.
    fn mask(&mut self, l: Ty, ty: Ty, p: Parts, full: bool) -> Val {
        let to = mask_of(ty, l);
        if self.is_mask(p.all()[0]) {
            let v = self.from_mask(p.all()[0]);
            self.masks.insert(v, Mask { lane: l.bytes(), ty, lanes: p, full });
            return v;
        }
        let mut v = self.b.con(to, 0);
        for (i, x) in p.all().iter().enumerate() {
            let s = self.signs(l, *x);
            let s = self.b.fit(s, to);
            let s = self.b.with(Op::Shl, s, i as u64 * count(self.ty(*x), l) as u64);
            v = self.b.bin(Op::Or, v, s)
        }
        if self.b.f.con(v).is_none() {
            self.masks.insert(v, Mask { lane: l.bytes(), ty, lanes: p, full });
        }
        v
    }

    /// A mask as vectors with all bits of the lanes set.
    fn spread(&mut self, l: Ty, ty: Ty, m: Val) -> Parts {
        let (part, n) = self.split(ty);
        let l = int(l);
        if let Some(k) = self.masks.get(&m).copied() {
            if k.lane == l.bytes() && k.ty == ty && !self.is_mask(k.lanes.all()[0]) {
                if k.full {
                    return k.lanes;
                }
                let list: Vec<Val> =
                    k.lanes.all().iter().map(|v| self.shift(Alu::Sar, l, *v, l.bits() as u64 - 1)).collect();
                return Parts::of(&list);
            }
        }
        if self.level == Level::Avx512 {
            let k = self.to_mask(m);
            return Parts::of(&[self.e(&format!("pmovm2{}", suffix(l)), &[k], None, part)]);
        }
        let lanes = 16 / l.bytes();
        let list: Vec<Val> = (0..n as u32 * part.bytes() / 16)
            .map(|i| {
                let bits = self.b.with(Op::Shr, m, (i * lanes) as u64 & 63);
                let bits = self.b.fit(bits, I32);
                self.spread_part(l, bits)
            })
            .collect();
        self.unite(&list, ty)
    }

    fn spread_part(&mut self, l: Ty, bits: Val) -> Val {
        let ty = V128;
        let zero = self.zero(ty);
        let v = self.b.pure(Op::Put(0), ty, &[zero, bits]);
        let test = |w: &mut Self, l: Ty, v: Val, bit: &dyn Fn(usize) -> u64| {
            let mut b = [0; 64];
            let k = l.bytes() as usize;
            b[..16].chunks_mut(k).enumerate().for_each(|(i, c)| c.copy_from_slice(&bit(i).to_le_bytes()[..k]));
            let k = w.con(ty, b);
            let v = w.logic(Op::And, v, k);
            w.compare(l, Cmp::Eq, v, k)
        };
        if l.bits() >= 32 {
            let v = self.mi("pshufd", &[v], 0, ty);
            return test(self, I32, v, &|i| 1 << if l == I32 { i } else { i / 2 });
        }
        let v = self.mi("pshuflw", &[v], 0, ty);
        let v = self.mi("pshufd", &[v], 0, ty);
        let lo = test(self, Ty::I16, v, &|i| 1 << i);
        if l == Ty::I16 {
            return lo;
        }
        let hi = test(self, Ty::I16, v, &|i| 256 << i);
        self.m("packsswb", &[lo, hi], ty)
    }

    /// Operations on whole vectors, by parts that fit into registers.
    pub fn lanes(&mut self, op: Op, ty: Ty, from: Ty, a: &[Parts]) -> Parts {
        let (part, n) = self.split(ty);
        if a.iter().all(|p| p.all().len() == 1) && n == 1 {
            let list: Vec<Val> = a.iter().map(|p| p.all()[0]).collect();
            if let Some(v) = self.simple(op, ty, &list) {
                return Parts::of(&[v]);
            }
        }
        let each = |w: &mut Self, run: &dyn Fn(&mut Self, &[Val]) -> Val| {
            let list: Vec<Val> = (0..n)
                .map(|i| {
                    let a: Vec<Val> = a.iter().map(|p| p.all()[i]).collect();
                    run(w, &a)
                })
                .collect();
            Parts::of(&list)
        };
        let first = a[0].all()[0];
        match op {
            Op::And | Op::Or | Op::Xor => each(self, &|w, a| w.logic(op, a[0], a[1])),
            Op::Not => each(self, &|w, a| w.not(a[0])),
            Op::Each(l, alu) => each(self, &|w, a| w.each(l, alu, part, a)),
            Op::EachCmp(l, c) => {
                let list: Vec<Val> = a[0]
                    .all()
                    .iter()
                    .zip(a[1].all())
                    .map(|(x, y)| match self.level {
                        Level::Avx512 => self.compare_mask(l, c, *x, *y),
                        _ => self.compare(l, c, *x, *y),
                    })
                    .collect();
                Parts::of(&[self.mask(l, from, Parts::of(&list), true)])
            }
            Op::Signs(l) if self.level == Level::Avx512 => {
                let k = self.e_mask(l, first);
                Parts::of(&[self.mask(l, from, Parts::of(&[k]), true)])
            }
            Op::Signs(l) => Parts::of(&[self.mask(l, from, a[0], false)]),
            Op::Spread(l) => self.spread(l, ty, first),
            Op::Blend(l) => self.blends(l, ty, first, a[1], a[2]),
            Op::Splat => {
                let v = self.splat(first, part);
                Parts::of(&vec![v; n])
            }
            Op::Shuffle(k) => {
                let list = self.f.shuffles[k as usize].clone();
                self.shuffle(ty, a[0], a[1], &list)
            }
            Op::Lane(at) => Parts::of(&self.cut_out(a[0], ty, at as u32)),
            Op::Put(at) => self.insert(ty, a[0], a[1], at as u32),
            Op::Pick(l) => self.pick(l, ty, a[0], &a[1..2]),
            Op::Pick2(l) => self.pick(l, ty, a[0], &a[1..3]),
            Op::PickBytes => each(self, &|w, a| w.pick_bytes(a[0], a[1])),
            Op::Compress(l) | Op::Expand(l) => self.move_lanes(op, l, ty, first, a[1], a[2]),
            Op::EachTurn(p, q, t) => self.turns(p, q, t, from, ty, a[0]),
            _ => Parts::of(&[self.fail(format!("{op:?} is not possible here"), part)]),
        }
    }

    fn blends(&mut self, l: Ty, ty: Ty, m: Val, x: Parts, y: Parts) -> Parts {
        let l = int(l);
        if let Some(bits) = self.b.f.con(m) {
            let n = ty.bytes() as u8;
            let list: Vec<u8> =
                (0..n).map(|i| if bits >> (i as u32 / l.bytes()) & 1 != 0 { i } else { i + n }).collect();
            return self.shuffle(ty, x, y, &list);
        }
        if self.level == Level::Avx512 {
            let k = self.to_mask(m);
            let (x, y) = (x.all()[0], y.all()[0]);
            let part = self.ty(x);
            return Parts::of(&[self.masked(&format!("pblendm{}", suffix(l)), &[y, x, k], false, part)]);
        }
        let (lanes, full) = match self.masks.get(&m) {
            Some(k) if k.lane == l.bytes() && k.ty == ty => (k.lanes, k.full),
            _ => (self.spread(l, ty, m), true),
        };
        let list: Vec<Val> =
            (0..x.all().len()).map(|i| self.blend(l, lanes.all()[i], full, x.all()[i], y.all()[i])).collect();
        Parts::of(&list)
    }

    /// Lanes that a mask selects next to each other, or back to their places.
    fn move_lanes(&mut self, op: Op, l: Ty, ty: Ty, m: Val, x: Parts, rest: Parts) -> Parts {
        let packs = matches!(op, Op::Compress(_));
        let l = int(l);
        let n = count(ty, l);
        if let Some(bits) = self.b.f.con(m) {
            let all: Vec<u32> = (0..n).filter(|i| bits >> i & 1 != 0).collect();
            let mut list: Vec<u8> = (0..ty.bytes() as u8).map(|i| i.wrapping_add(ty.bytes() as u8)).collect();
            for (k, i) in all.iter().enumerate() {
                let (to, from) = if packs { (k as u32, *i) } else { (*i, k as u32) };
                (0..l.bytes()).for_each(|b| list[(to * l.bytes() + b) as usize] = (from * l.bytes() + b) as u8)
            }
            return self.shuffle(ty, x, rest, &list);
        }
        if self.level == Level::Avx512 && l.bits() >= 32 {
            let k = self.to_mask(m);
            let name = format!("{}{}", if packs { "pcompress" } else { "pexpand" }, suffix(l));
            let (x, rest) = (x.all()[0], rest.all()[0]);
            let part = self.ty(x);
            return Parts::of(&[self.masked(&name, &[rest, x, k], false, part)]);
        }
        let v = self.move_by_memory(packs, l, m, x);
        let m = if packs { self.first_lanes(m, n) } else { m };
        self.blends(l, ty, m, v, rest)
    }

    /// As many of the lowest bits as the mask has.
    fn first_lanes(&mut self, m: Val, n: u32) -> Val {
        let ty = self.ty(m);
        let own = self.b.with(Op::And, m, lanes_of_count(n));
        let k = self.b.un(Op::Popcnt, own);
        let one = self.b.con(ty, 1);
        let v = self.b.bin(Op::Shl, one, k);
        self.b.with(Op::Sub, v, 1)
    }

    /// Conversions of lanes in the largest pieces that one instruction takes.
    fn turns(&mut self, from: Ty, to: Ty, t: Turn, old: Ty, ty: Ty, a: Parts) -> Parts {
        let n = count(old, from).min(count(ty, to));
        let q = self.quarters(a);
        let (f, g) = (from.bytes(), to.bytes());
        let mut size = self.most;
        let name = loop {
            match self.conversion(from, to, t, size) {
                Some(name) => break name,
                None if size == Ty::V512 => size = Ty::V256,
                None if size == Ty::V256 => size = V128,
                None => return self.turns_apart(from, to, t, ty, &q, n),
            }
        };
        // a piece need not be larger than the vector
        while size != V128 && n * f.max(g) <= size.bytes() / 2 {
            size = if size == Ty::V512 { Ty::V256 } else { V128 };
            if self.conversion(from, to, t, size).as_deref() != Some(&name[..]) {
                return self.turns_apart(from, to, t, ty, &q, n);
            }
        }
        let step = size.bytes() / f.max(g);
        let mut out: Vec<(Val, u32)> = vec![];
        for i in 0..n.div_ceil(step) {
            let (at, len) = (i * step * f, step * f);
            let x = self.piece(&q, at, len);
            let result = if step * g > 16 { Ty::of_bytes(step * g).unwrap_or(size) } else { V128 };
            let evex = size == Ty::V512 || name.contains("qq") || name.contains("qqpd");
            let v = if evex { self.e(&name, &[x], None, result) } else { self.m(&name, &[x], result) };
            out.push((v, step * g))
        }
        let mut q: Vec<Val> = vec![];
        if step * g >= 16 {
            for (v, _) in &out {
                q.extend(self.quarters(Parts::of(&[*v])))
            }
        } else {
            let len = step * g;
            let list: Vec<u16> = (0..n * g).map(|i| (i / len * 16 + i % len) as u16).collect();
            let all: Vec<Val> = out.iter().map(|x| x.0).collect();
            for c in list.chunks(16) {
                let mut l = [u16::MAX; 16];
                l[..c.len()].copy_from_slice(c);
                q.push(self.gather(&all, &l))
            }
        }
        while q.len() < ty.bytes() as usize / 16 {
            q.push(self.zero(V128))
        }
        q.truncate(ty.bytes() as usize / 16);
        self.unite(&q, ty)
    }

    /// Some bytes of a vector at the start of another one.
    fn piece(&mut self, q: &[Val], at: u32, len: u32) -> Val {
        let first = (at / 16) as usize;
        match len {
            64 => {
                let (lo, hi) = (self.join(q[first], q[first + 1]), self.join(q[first + 2], q[first + 3]));
                self.join(lo, hi)
            }
            32 => self.join(q[first], q[first + 1]),
            _ if at % 16 == 0 => q[first],
            _ => {
                let list =
                    std::array::from_fn(|i| if (i as u32) < len { (at % 16) as u16 + i as u16 } else { u16::MAX });
                self.gather(&q[first..=first], &list)
            }
        }
    }

    /// The instruction that converts with a register of this size on the larger side.
    fn conversion(&self, from: Ty, to: Ty, t: Turn, size: Ty) -> Option<String> {
        let (new, full) = (self.level >= Level::Sse4, self.level == Level::Avx512);
        let (f32, f64) = (Ty::F32, Ty::F64);
        let float = match (from, to, t) {
            (Ty::I32, _, Turn::FromS) if to == f32 => "cvtdq2ps",
            (Ty::I32, _, Turn::FromS) if to == f64 => "cvtdq2pd",
            (_, Ty::I32, Turn::ToS(Round::Zero)) if from == f32 => "cvttps2dq",
            (_, Ty::I32, Turn::ToS(Round::Zero)) if from == f64 => "cvttpd2dq",
            (_, Ty::I32, Turn::ToS(Round::Now)) if from == f32 => "cvtps2dq",
            (_, Ty::I32, Turn::ToS(Round::Now)) if from == f64 => "cvtpd2dq",
            (_, _, Turn::Real) if from == f32 && to == f64 => "cvtps2pd",
            (_, _, Turn::Real) if from == f64 && to == f32 => "cvtpd2ps",
            (Ty::I64, _, Turn::FromS) if full && to == f64 => "cvtqq2pd",
            (Ty::I64, _, Turn::FromU) if full && to == f64 => "cvtuqq2pd",
            (_, Ty::I64, Turn::ToS(Round::Zero)) if full && from == f64 => "cvttpd2qq",
            (_, Ty::I64, Turn::ToU(Round::Zero)) if full && from == f64 => "cvttpd2uqq",
            _ => "",
        };
        if !float.is_empty() {
            return Some(float.into()).filter(|_| self.has(size, true));
        }
        if !matches!(t, Turn::Sext) || !new || size != V128 && self.level < Level::Avx2 {
            return None;
        }
        Some(format!("pmovsx{}{}", suffix(from), suffix(to)))
    }

    /// What no single instruction converts.
    fn turns_apart(&mut self, from: Ty, to: Ty, t: Turn, ty: Ty, q: &[Val], n: u32) -> Parts {
        let (f, g) = (from.bytes(), to.bytes());
        let old = Ty::of_bytes(q.len() as u32 * 16).unwrap_or(V128);
        let all = self.unite(q, old);
        let empty = || (n * g..ty.bytes()).map(|_| 255);
        match t {
            Turn::Trunc | Turn::Zext => {
                let part = |i: u32| if i % g < f { (i / g * f + i % g) as u8 } else { 255 };
                let list: Vec<u8> = (0..n * g).map(part).chain(empty()).collect();
                self.shuffle(ty, all, all, &list)
            }
            Turn::Sext => {
                // the lanes at the upper end of the new ones, then a shift
                let half = Ty::int(2 * from.bits()).unwrap_or(to);
                if half != to {
                    let k = Ty::of_bytes((n * half.bytes()).max(16)).unwrap_or(V128);
                    let mid = self.turns(from, half, t, old, k, all);
                    return self.turns(half, to, t, k, ty, mid);
                }
                let part = |i: u32| if i % g >= f { (i / g * f + i % g - f) as u8 } else { 255 };
                let list: Vec<u8> = (0..n * g).map(part).chain(empty()).collect();
                let v = self.shuffle(ty, all, all, &list);
                let list: Vec<Val> = v.all().iter().map(|v| self.shift(Alu::Sar, to, *v, from.bits() as u64)).collect();
                Parts::of(&list)
            }
            Turn::SatS | Turn::SatSU | Turn::SatU => {
                let direct =
                    f == 2 * g && f <= 4 && t != Turn::SatU && (t == Turn::SatS || f == 2 || self.level >= Level::Sse4);
                if direct {
                    let name = match (t, f) {
                        (Turn::SatS, 2) => "packsswb",
                        (Turn::SatS, _) => "packssdw",
                        (_, 2) => "packuswb",
                        _ => "packusdw",
                    };
                    let zero = self.zero(V128);
                    let count = (n * f).div_ceil(16) as usize;
                    let mut out: Vec<Val> = q[..count]
                        .chunks(2)
                        .map(|c| self.m(name, &[c[0], c.get(1).copied().unwrap_or(zero)], V128))
                        .collect();
                    out.resize(ty.bytes() as usize / 16, zero);
                    return self.unite(&out, ty);
                }
                let (most, least) = match t {
                    Turn::SatS => (to.mask() >> 1, !(to.mask() >> 1) & from.mask()),
                    _ => (to.mask(), 0),
                };
                let list: Vec<Val> = all
                    .all()
                    .iter()
                    .map(|v| {
                        let part = self.ty(*v);
                        let (most, least) = (self.all(part, from, most), self.all(part, from, least));
                        if t == Turn::SatU {
                            return self.each(from, Alu::MinU, part, &[*v, most]);
                        }
                        let v = self.each(from, Alu::MinS, part, &[*v, most]);
                        self.each(from, Alu::MaxS, part, &[v, least])
                    })
                    .collect();
                let v = Parts::of(&list);
                self.turns(from, to, Turn::Trunc, old, ty, v)
            }
            Turn::FromS | Turn::FromU if from.bits() < 32 => {
                let ext = if t == Turn::FromS { Turn::Sext } else { Turn::Zext };
                let k = Ty::of_bytes((n * 4).max(16)).unwrap_or(V128);
                let v = self.turns(from, I32, ext, old, k, all);
                self.turns(I32, to, Turn::FromS, k, ty, v)
            }
            Turn::ToS(r) | Turn::ToU(r) if !matches!(r, Round::Now | Round::Zero) => {
                let list: Vec<Val> = all
                    .all()
                    .iter()
                    .map(|v| self.each(from, Alu::Float(Float::Round(r)), self.ty(*v), &[*v]))
                    .collect();
                let t = if matches!(t, Turn::ToS(_)) { Turn::ToS(Round::Zero) } else { Turn::ToU(Round::Zero) };
                self.turns(from, to, t, old, ty, Parts::of(&list))
            }
            _ => {
                let list: Vec<Val> = (0..n)
                    .map(|i| {
                        let x = self.take(q[(i * f / 16) as usize], from, i * f % 16);
                        self.turn(t, from, to, x)
                    })
                    .collect();
                let (part, k) = self.split(ty);
                let per = count(part, to) as usize;
                let mut out: Vec<Val> = list.chunks(per).map(|c| self.assemble(part, to, c)).collect();
                out.resize(k, self.zero(part));
                Parts::of(&out)
            }
        }
    }

    pub fn load_mask(&mut self, mem: Mem, l: Ty, ty: Ty, a: [Val; 3]) -> Parts {
        let [at, m] = [0, 1].map(|i| self.parts(a[i]).all()[0]);
        let old = self.parts(a[2]);
        let l = int(l);
        if let Some(v) = self.masked_memory(mem, l, ty, at, m, old, true) {
            return v;
        }
        let mut old = self.quarters(old);
        self.each_lane(count(ty, l), m, &mut old, &|w, i, old| {
            let p = w.b.with(Op::Add, at, (i * l.bytes()) as u64);
            let v = w.b.load(mem, l, p);
            let q = (i * l.bytes() / 16) as usize;
            Some((q, w.put(old[q], i * l.bytes() % 16, v)))
        });
        self.unite(&old, ty)
    }

    pub fn store_mask(&mut self, mem: Mem, l: Ty, ty: Ty, a: [Val; 3]) {
        let [at, m] = [0, 1].map(|i| self.parts(a[i]).all()[0]);
        let x = self.parts(a[2]);
        let l = int(l);
        if self.masked_memory(mem, l, ty, at, m, x, false).is_some() {
            return;
        }
        let mut q = self.quarters(x);
        self.each_lane(count(ty, l), m, &mut q, &|w, i, q| {
            let p = w.b.with(Op::Add, at, (i * l.bytes()) as u64);
            let v = w.take(q[(i * l.bytes() / 16) as usize], l, i * l.bytes() % 16);
            w.b.store(mem, p, v);
            None
        })
    }

    /// Instructions that access only the lanes of a mask.
    #[allow(clippy::too_many_arguments)]
    fn masked_memory(&mut self, mem: Mem, l: Ty, ty: Ty, at: Val, m: Val, x: Parts, loads: bool) -> Option<Parts> {
        let full = self.level == Level::Avx512;
        if self.b.f.con(m).is_some() || !full && (self.level < Level::Avx || l.bits() < 32) {
            return None;
        }
        let (part, _) = self.split(ty);
        let size = part.bytes() as u64;
        if full {
            let k = self.to_mask(m);
            let name = match l.bytes() {
                1 => "movdqu8",
                2 => "movdqu16",
                4 => "movdqu32",
                _ => "movdqu64",
            };
            return Some(Parts::of(&[self.memory(Enc::Evex, name, mem, at, k, x.all()[0], loads)]));
        }
        let lanes = self.spread(l, ty, m);
        let name = match (l == I64, self.level >= Level::Avx2) {
            (false, true) => "pmaskmovd",
            (true, true) => "pmaskmovq",
            (false, _) => "maskmovps",
            _ => "maskmovpd",
        };
        let mut out = vec![];
        for (i, (m, x)) in lanes.all().iter().zip(x.all()).enumerate() {
            let p = self.b.with(Op::Add, at, i as u64 * size);
            let v = self.memory(Enc::Vex, name, mem, p, *m, *x, loads);
            out.push(if loads { self.blend(l, *m, true, v, *x) } else { v })
        }
        Some(Parts::of(&out))
    }
}

fn lanes_of_count(n: u32) -> u64 {
    if n >= 64 {
        u64::MAX
    } else {
        (1 << n) - 1
    }
}

fn predicate(o: Order) -> u8 {
    match o {
        Order::Eq => 0,
        Order::Lt => 1,
        Order::Le => 2,
        Order::Un => 3,
    }
}
