//! Operations on the lanes of vectors as formulas over a single lane, so that mixed arithmetic, masks
//! and comparisons in vectors get the same treatment as those on integers.

use crate::orders::{self, Set};
use crate::trees::{collect, mixed_up, price_in, sweep, Fresh, Piece, DEEP, LEAST_GAIN, MOST_ORDERS};
use crate::Settings;
use pretend_core::code::FxMap;
use pretend_form::dag::{ones, Dag, Node, F, N};
use pretend_form::mixed::Mixed;
use pretend_ssa::shape::Shape;
use pretend_ssa::wide::{self, get, lanes_of, mask_of, set, Alu, Cmp};
use pretend_ssa::{fold, Bb, Build, Func, Level, Op, Ty, Val};

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Leaf {
    /// A lane of a vector, or its bit in a mask.
    Value(Val),
    /// Whether the first floating-point number of a lane is less than or equal to the second.
    Order(Val, Val),
}

/// The bits of a mask above the lanes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Above {
    Zero,
    Ones,
    Open,
}

/// The formulas for one type of vectors and one width of lanes.
struct Lanes {
    d: Dag,
    m: Mixed,
    ty: Ty,
    lane: Ty,
    /// The type of a mask, and its bits that stand for lanes.
    mask: Ty,
    all: u64,
    node: Vec<N>,
    above: Vec<Above>,
    /// Values that are operations in a formula.
    inner: Vec<bool>,
    leaves: Vec<Leaf>,
    orders: FxMap<(Val, Val), [N; 2]>,
    last: FxMap<N, N>,
    shape: Shape,
    place: Vec<Option<(Bb, u32)>>,
    /// Operations that not every processor has for this width, and that are there already.
    has: Vec<Alu>,
}

/// The integer lanes with the same bits.
fn whole(l: Ty) -> Ty {
    match l {
        Ty::F32 => Ty::I32,
        Ty::F64 => Ty::I64,
        l => l,
    }
}

fn logic_of(f: F) -> Op {
    match f {
        F::And => Op::And,
        F::Or => Op::Or,
        _ => Op::Xor,
    }
}

pub fn run(f: &mut Func, _: &Settings) -> usize {
    let mut all: Vec<(Ty, Ty)> = vec![];
    for v in f.ids().flat_map(|b| &f.block(b).insts) {
        let i = f.inst(*v);
        let of = match i.op {
            Op::Each(l, _) | Op::Spread(l) | Op::Blend(l) => (i.ty, whole(l)),
            Op::EachCmp(l, _) | Op::Signs(l) => (f.ty(i.a[0]), whole(l)),
            Op::And | Op::Or | Op::Xor | Op::Not if i.ty.is_vector() => (i.ty, Ty::I64),
            _ => continue,
        };
        if !all.contains(&of) {
            all.push(of)
        }
    }
    all.sort_unstable();
    all.into_iter().map(|(ty, lane)| improve(f, ty, lane)).sum()
}

fn improve(f: &mut Func, ty: Ty, lane: Ty) -> usize {
    let mut t = Lanes::of(f, ty, lane);
    let roots = t.roots(f);
    if roots.is_empty() {
        return 0;
    }
    let old: Vec<N> = roots.iter().map(|v| t.node[v.0 as usize]).collect();
    let new = t.m.all(&mut t.d, &old);
    t.last = t.m.conditions(&mut t.d, &new);
    let n = t.write(f, &roots);
    if n > 0 {
        sweep(f);
    }
    n
}

impl Lanes {
    fn of(f: &Func, ty: Ty, lane: Ty) -> Lanes {
        let n = f.insts.len();
        let mut t = Lanes {
            d: Dag::to_read(),
            m: Mixed::default(),
            ty,
            lane,
            mask: mask_of(ty, lane),
            all: lanes_of(ty, lane),
            node: vec![0; n],
            above: vec![Above::Open; n],
            inner: vec![false; n],
            leaves: vec![],
            orders: FxMap::default(),
            last: FxMap::default(),
            shape: Shape::of(f),
            place: vec![None; n],
            has: vec![],
        };
        t.m.only_roots = true;
        for b in t.shape.order.clone() {
            let x = f.block(b);
            x.params.iter().for_each(|p| t.place[p.0 as usize] = Some((b, 0)));
            for (i, v) in x.insts.iter().enumerate() {
                t.place[v.0 as usize] = Some((b, i as u32 + 1));
                t.enter(f, *v)
            }
        }
        t
    }

    fn width(&self) -> u8 {
        self.lane.bits() as u8
    }

    fn input(&mut self, l: Leaf, w: u8, may: u64, must: u64) -> N {
        let i = self.leaves.len() as u32;
        self.leaves.push(l);
        self.d.open_input(i, w, mixed_up(i as u64), may, must)
    }

    /// The formula of an argument, which is an input if nothing else is known.
    fn arg(&mut self, f: &Func, v: Val) -> N {
        let at = v.0 as usize;
        if self.node[at] != 0 {
            return self.node[at];
        }
        self.node[at] = if f.ty(v) == self.ty {
            // bits that are the same in all lanes
            let (mut may, mut must) = (self.lane.mask(), 0);
            if let Some(k) = wide::constant(f, v) {
                let b = pretend_ssa::eval::bytes(&k);
                let list = (0..(self.ty.bytes() / self.lane.bytes()) as usize).map(|i| get(&b, self.lane, i));
                (may, must) = list.fold((0, u64::MAX), |(o, a), k| (o | k, a & k))
            }
            if may == must {
                self.d.con(may, self.width())
            } else {
                self.input(Leaf::Value(v), self.width(), may, must)
            }
        } else {
            let b = fold::bits(f, v);
            self.above[at] = match (b.may() & self.mask.mask() & !self.all, b.one & !self.all) {
                (0, _) => Above::Zero,
                (_, k) if k == self.mask.mask() & !self.all => Above::Ones,
                _ => Above::Open,
            };
            if b.may() & self.all == 0 {
                self.d.con(0, 1)
            } else if b.one & self.all == self.all {
                self.d.con(1, 1)
            } else {
                self.input(Leaf::Value(v), 1, 1, 0)
            }
        };
        self.node[at]
    }

    fn enter(&mut self, f: &Func, v: Val) {
        let i = *f.inst(v);
        let w = self.width();
        let [a, b, c] = i.a;
        let fits = |l: Ty| whole(l) == self.lane;
        let at = v.0 as usize;
        if self.d.full() {
            return;
        }
        let n = match i.op {
            Op::And | Op::Or | Op::Xor | Op::Not if i.ty == self.ty => {
                let x = self.arg(f, a);
                let y = if i.op == Op::Not { x } else { self.arg(f, b) };
                self.logic(i.op, x, y)
            }
            Op::And | Op::Or | Op::Xor | Op::Not if i.ty == self.mask => {
                // integers are masks only next to something that is one
                if !f.args(v).iter().any(|a| self.inner[a.0 as usize]) {
                    return;
                }
                let x = self.arg(f, a);
                let y = if i.op == Op::Not { x } else { self.arg(f, b) };
                let up = |v: Val| self.above[v.0 as usize];
                use Above::*;
                let above = match (i.op, up(a), if i.op == Op::Not { Zero } else { up(b) }) {
                    _ if self.all == self.mask.mask() => Zero,
                    (Op::Not, Zero, _) => Ones,
                    (Op::Not, Ones, _) => Zero,
                    (Op::And, Zero, _) | (Op::And, _, Zero) | (Op::Or, Zero, Zero) => Zero,
                    (Op::Or, Ones, _) | (Op::Or, _, Ones) | (Op::And, Ones, Ones) => Ones,
                    (Op::Xor, Zero, Zero) | (Op::Xor, Ones, Ones) => Zero,
                    (Op::Xor, Zero, Ones) | (Op::Xor, Ones, Zero) => Ones,
                    _ => return,
                };
                self.above[at] = above;
                self.logic(i.op, x, y)
            }
            Op::Each(l, alu) if fits(l) && i.ty == self.ty => {
                use Alu::*;
                if !matches!(alu, Add | Sub | Mul | Shl | Shr | Sar | Rol | Ror) {
                    return;
                }
                if !self.has.contains(&alu) {
                    self.has.push(alu)
                }
                let (x, y) = (self.arg(f, a), self.arg(f, b));
                let d = &mut self.d;
                match alu {
                    Add => d.add(x, y),
                    Sub => d.sub(x, y),
                    Mul => d.mul(x, y),
                    Shl => d.shift(F::Shl, x, y),
                    Shr => d.shift(F::Shr, x, y),
                    Sar => d.shift(F::Sar, x, y),
                    _ if d.number(y).is_none() => return,
                    _ => {
                        let n = (d.val(y) % w as u64) as u8;
                        d.rol_by(x, if alu == Rol { n } else { (w - n) % w })
                    }
                }
            }
            Op::EachCmp(l, k) if fits(l) && f.ty(a) == self.ty => {
                self.above[at] = Above::Zero;
                if let Cmp::Float(o) = k {
                    if f.modes {
                        return;
                    }
                    self.order(orders::of(o), a, b)
                } else {
                    let (x, y) = (self.arg(f, a), self.arg(f, b));
                    self.compare(k, x, y)
                }
            }
            Op::Signs(l) if fits(l) && f.ty(a) == self.ty => {
                self.above[at] = Above::Zero;
                let x = self.arg(f, a);
                self.d.cut(x, w - 1, 1)
            }
            Op::Spread(l) if fits(l) && i.ty == self.ty => {
                let x = self.arg(f, a);
                self.d.sext(x, w)
            }
            Op::Blend(l) if fits(l) && i.ty == self.ty => {
                let (x, y, z) = (self.arg(f, a), self.arg(f, b), self.arg(f, c));
                self.d.pick(x, y, z)
            }
            _ => return,
        };
        self.node[at] = n;
        self.inner[at] = true
    }

    fn logic(&mut self, op: Op, x: N, y: N) -> N {
        match op {
            Op::And => self.d.and(x, y),
            Op::Or => self.d.or(x, y),
            Op::Xor => self.d.xor(x, y),
            _ => self.d.not(x),
        }
    }

    fn compare(&mut self, k: Cmp, x: N, y: N) -> N {
        let (d, w) = (&mut self.d, self.lane.bits() as u8);
        let not = matches!(k, Cmp::Ne | Cmp::Ule | Cmp::Sle);
        let n = match k {
            Cmp::Eq | Cmp::Ne => d.eq(x, y),
            Cmp::Ult => d.ult(x, y),
            Cmp::Ule => d.ult(y, x),
            // the sign is a bit like others
            Cmp::Slt if d.number(y) == Some(0) => d.cut(x, w - 1, 1),
            Cmp::Sle if d.number(x) == Some(0) => d.cut(y, w - 1, 1),
            Cmp::Slt if d.number(x) == Some(ones(w)) => {
                let s = d.cut(y, w - 1, 1);
                return d.not(s);
            }
            Cmp::Slt => d.slt(x, y),
            _ => d.slt(y, x),
        };
        if not {
            d.not(n)
        } else {
            n
        }
    }

    /// A comparison of floating-point numbers as a formula over two bits, see [`orders`].
    fn order(&mut self, of: u8, x: Val, y: Val) -> N {
        let turn = x > y;
        let (x, y, of) = if turn { (y, x, orders::turned(of)) } else { (x, y, of) };
        let [p, q] = match self.orders.get(&(x, y)) {
            Some(n) => *n,
            None => {
                let p = self.input(Leaf::Order(x, y), 1, 1, 0);
                let q = if x == y { p } else { self.input(Leaf::Order(y, x), 1, 1, 0) };
                self.orders.insert((x, y), [p, q]);
                [p, q]
            }
        };
        orders::formula(&mut self.d, of, p, q)
    }

    /// Values that something else than a formula uses, in the order of the blocks.
    fn roots(&self, f: &Func) -> Vec<Val> {
        let mut used = vec![false; f.insts.len()];
        for b in &self.shape.order {
            let x = f.block(*b);
            for v in x.insts.iter().filter(|v| !self.inner[v.0 as usize]) {
                f.args(*v).iter().for_each(|a| used[a.0 as usize] = true)
            }
            x.end.each(|v| used[v.0 as usize] = true);
            if let pretend_ssa::End::Tail(c) = x.end {
                f.calls[c as usize].args.iter().for_each(|a| used[a.0 as usize] = true)
            }
        }
        let all = self.shape.order.iter().flat_map(|b| &f.block(*b).insts).copied();
        all.filter(|v| used[v.0 as usize] && self.inner[v.0 as usize]).collect()
    }

    fn now(&self, v: Val) -> N {
        let n = self.node[v.0 as usize];
        let n = self.m.now(n).unwrap_or(n);
        self.last.get(&n).copied().unwrap_or(n)
    }

    fn before(&self, a: Val, b: Val) -> bool {
        let (Some((p, i)), Some((q, j))) = (self.place[a.0 as usize], self.place[b.0 as usize]) else { return false };
        if p == q {
            i < j
        } else {
            self.shape.dominates(p, q)
        }
    }

    fn write(&self, f: &mut Func, roots: &[Val]) -> usize {
        let (mut have, mut spread) = (FxMap::<N, Vec<Val>>::default(), FxMap::<N, Vec<Val>>::default());
        for v in self.shape.order.iter().flat_map(|b| &f.block(*b).insts).filter(|v| self.inner[v.0 as usize]) {
            let n = self.now(*v);
            have.entry(n).or_default().push(*v);
            let x = self.d.at(n);
            if x.f == F::Sext && x.b == 1 {
                spread.entry(x.a).or_default().push(*v)
            }
        }
        let mut fresh = Fresh::new(f);
        let mut w = Writer {
            t: self,
            level: f.level,
            have,
            spread,
            price: vec![0.0; f.insts.len()],
            new: FxMap::default(),
            now: Val::NONE,
        };
        let mut done: FxMap<Val, Val> = FxMap::default();
        for v in roots {
            let at = v.0 as usize;
            let n = self.now(*v);
            w.now = *v;
            w.new.clear();
            let old = price_in(f, *v, &mut w.price);
            let (ty, from) = (f.ty(*v), f.inst(*v).from);
            let mut b = Build::new(f, fresh.scratch);
            b.from = from;
            let r = if ty == self.ty {
                w.vector(&mut b, n, 0)
            } else if self.above[at] == Above::Zero || self.all == self.mask.mask() {
                w.bits(&mut b, n, true, 0)
            } else {
                let r = w.bits(&mut b, n, true, 0);
                r.map(|r| b.with(Op::Or, r, self.mask.mask() & !self.all))
            };
            f.block_mut(fresh.scratch).insts.clear();
            let Some(r) = r.filter(|r| r != v && f.ty(*r) == ty) else { continue };
            let new = price_in(f, r, &mut w.price);
            if new >= old || new > old * (1.0 - LEAST_GAIN) {
                continue;
            }
            fresh.needed(f, r, self.place[at].unwrap());
            done.insert(*v, r);
        }
        fresh.end(f, &done);
        done.len()
    }
}

struct Writer<'a> {
    t: &'a Lanes,
    level: Level,
    /// Values by their formula.
    have: FxMap<N, Vec<Val>>,
    /// Vectors that are all ones in the lanes where a condition holds.
    spread: FxMap<N, Vec<Val>>,
    price: Vec<f64>,
    /// What was made for the present value: vectors, conditions as vectors, masks that are exact and
    /// masks with any bits above the lanes.
    new: FxMap<(N, u8), Val>,
    now: Val,
}

impl Writer<'_> {
    fn find(&self, list: &FxMap<N, Vec<Val>>, n: N) -> Option<Val> {
        list.get(&n)?.iter().copied().find(|v| self.t.before(*v, self.now))
    }

    fn cheaper(&mut self, f: &Func, a: Option<Val>, b: Option<Val>) -> Option<Val> {
        let (Some(x), Some(y)) = (a, b) else { return a.or(b) };
        let (p, q) = (price_in(f, x, &mut self.price), price_in(f, y, &mut self.price));
        Some(if p <= q { x } else { y })
    }

    fn same(&self, b: &mut Build, v: u64) -> Val {
        let mut k = [0; 64];
        (0..(self.t.ty.bytes() / self.t.lane.bytes()) as usize).for_each(|i| set(&mut k, self.t.lane, i, v));
        b.wide(self.t.ty, k)
    }

    fn each(&self, b: &mut Build, alu: Alu, x: Val, y: Val) -> Val {
        b.pure(Op::Each(self.t.lane, alu), self.t.ty, &[x, y])
    }

    /// Whether the operation does not make the code worse than it was.
    fn may(&self, alu: Alu) -> bool {
        let l = self.t.lane;
        self.t.has.contains(&alu)
            || match alu {
                Alu::Add | Alu::Sub => true,
                Alu::Mul => l == Ty::I16 || l == Ty::I32 && self.level >= Level::Sse4,
                Alu::Shl | Alu::Shr => l != Ty::I8,
                Alu::Sar => l == Ty::I16 || l == Ty::I32 || l == Ty::I64 && self.level >= Level::Avx512,
                Alu::Rol => l.bits() >= 32 && self.level >= Level::Avx512,
                _ => false,
            }
    }

    fn shift(&self, b: &mut Build, alu: Alu, v: Val, n: u8) -> Option<Val> {
        if n == 0 {
            return Some(v);
        }
        if !self.may(alu) {
            return None;
        }
        let k = self.same(b, n as u64);
        Some(self.each(b, alu, v, k))
    }

    /// A vector with the value of the formula in every lane, zeros above it if it is narrower.
    fn vector(&mut self, b: &mut Build, n: N, deep: u32) -> Option<Val> {
        let t = self.t;
        if deep > DEEP {
            return None;
        }
        if let Some(k) = t.d.number(n) {
            return Some(self.same(b, k));
        }
        if let Some(v) = self.new.get(&(n, 0)) {
            return Some(*v);
        }
        let x = *t.d.at(n);
        let old = if x.w == t.width() { self.find(&self.have, n) } else { None };
        let made = self.make(b, &x, deep);
        let v = self.cheaper(b.f, old, made)?;
        self.new.insert((n, 0), v);
        Some(v)
    }

    fn make(&mut self, b: &mut Build, x: &Node, deep: u32) -> Option<Val> {
        let t = self.t;
        let (d, w, ty) = (&t.d, t.width(), t.ty);
        let odd = x.w != w;
        macro_rules! val {
            ($n:expr) => {
                self.vector(b, $n, deep + 1)?
            };
        }
        if x.w == 1 {
            return None;
        }
        Some(match x.f {
            F::In => match t.leaves[x.a as usize] {
                Leaf::Value(v) if b.f.ty(v) == ty && t.before(v, self.now) => v,
                _ => return None,
            },
            F::Xor if d.number(x.b) == Some(ones(x.w)) && !odd => {
                let v = val!(x.a);
                b.un(Op::Not, v)
            }
            F::And | F::Or | F::Xor => {
                let (p, q) = (val!(x.a), val!(x.b));
                b.bin(logic_of(x.f), p, q)
            }
            F::Add | F::Sub | F::Mul => {
                let alu = if x.f == F::Add {
                    Alu::Add
                } else if x.f == F::Sub {
                    Alu::Sub
                } else {
                    Alu::Mul
                };
                if !self.may(alu) {
                    return None;
                }
                let (p, q) = (val!(x.a), val!(x.b));
                let v = self.each(b, alu, p, q);
                if odd {
                    let k = self.same(b, ones(x.w));
                    b.bin(Op::And, v, k)
                } else {
                    v
                }
            }
            F::Shl | F::Shr | F::Sar if !odd => {
                let alu = if x.f == F::Shl {
                    Alu::Shl
                } else if x.f == F::Shr {
                    Alu::Shr
                } else {
                    Alu::Sar
                };
                if !t.has.contains(&alu) {
                    return None;
                }
                let (p, q) = (val!(x.a), val!(x.b));
                self.each(b, alu, p, q)
            }
            F::Sext if x.b == 1 && !odd => self.spread(b, x.a, deep + 1)?,
            F::Sext if !odd => {
                let y = *d.at(x.a);
                if y.f == F::Cut && y.b + y.w as u32 == w as u32 && d.width(y.a) == w {
                    let v = val!(y.a);
                    self.shift(b, Alu::Sar, v, y.b as u8)?
                } else {
                    let v = val!(x.a);
                    let v = self.shift(b, Alu::Shl, v, w - y.w)?;
                    self.shift(b, Alu::Sar, v, w - y.w)?
                }
            }
            F::Pick if d.number(x.c) == Some(0) => {
                let (c, p) = (self.spread(b, x.a, deep + 1)?, val!(x.b));
                b.bin(Op::And, c, p)
            }
            F::Pick if d.number(x.b) == Some(0) => {
                let (c, p) = (self.spread(b, x.a, deep + 1)?, val!(x.c));
                let c = b.un(Op::Not, c);
                b.bin(Op::And, c, p)
            }
            F::Pick => {
                let c = self.bits(b, x.a, false, deep + 1)?;
                let (p, q) = (val!(x.b), val!(x.c));
                b.pure(Op::Blend(t.lane), ty, &[c, p, q])
            }
            F::Cut | F::Cat => self.pieces(b, x, deep)?,
            _ => return None,
        })
    }

    /// Bits from several places, as shifts and masks or as a rotation.
    fn pieces(&mut self, b: &mut Build, x: &Node, deep: u32) -> Option<Val> {
        let d = &self.t.d;
        let w = self.t.width();
        let (mut list, mut number) = (vec![], 0);
        if x.f == F::Cut {
            list.push(Piece { n: x.a, lo: x.b as u8, len: x.w, at: 0 })
        } else {
            let low = x.c as u8;
            let parts = [Piece { n: x.b, lo: 0, len: low, at: 0 }, Piece { n: x.a, lo: 0, len: x.w - low, at: low }];
            if !parts.into_iter().all(|p| collect(d, p, &mut list, &mut number)) {
                return None;
            }
        }
        // by value and distance, with the bits of the result
        let mut groups: Vec<(N, i16, u64)> = vec![];
        for p in list {
            let (by, mask) = (p.lo as i16 - p.at as i16, ones(p.len) << p.at);
            match groups.iter_mut().find(|g| g.0 == p.n && g.1 == by) {
                Some(g) => g.2 |= mask,
                None => groups.push((p.n, by, mask)),
            }
        }
        if let ([(m, s, p), (n, r, q)], 0, true) = (&groups[..], number, self.may(Alu::Rol)) {
            let (down, up) = if s > r { ((*s, *p), (*r, *q)) } else { ((*r, *q), (*s, *p)) };
            let by = -up.0;
            let fits = (1..w as i16).contains(&by) && down.0 == w as i16 - by && down.1 == ones(by as u8);
            if m == n && d.width(*m) == w && fits && down.1 ^ up.1 == ones(w) {
                let v = self.vector(b, *m, deep + 1)?;
                let k = self.same(b, by as u64);
                return Some(self.each(b, Alu::Rol, v, k));
            }
        }
        let mut r: Option<Val> = None;
        for (n, by, mask) in groups {
            let v = if d.width(n) == 1 {
                let v = self.spread(b, n, deep + 1)?;
                let k = self.same(b, mask);
                b.bin(Op::And, v, k)
            } else {
                let mut may = d.may(n);
                let mut v = self.vector(b, n, deep + 1)?;
                if by > 0 {
                    v = self.shift(b, Alu::Shr, v, by as u8)?;
                    may >>= by
                } else if by < 0 {
                    v = self.shift(b, Alu::Shl, v, -by as u8)?;
                    may = may << -by & ones(w)
                }
                if may & !mask != 0 {
                    let k = self.same(b, mask);
                    v = b.bin(Op::And, v, k)
                }
                v
            };
            r = Some(r.map_or(v, |r| b.bin(Op::Or, r, v)))
        }
        let Some(r) = r else { return Some(self.same(b, number)) };
        if number == 0 {
            return Some(r);
        }
        let k = self.same(b, number);
        Some(b.bin(Op::Or, r, k))
    }

    /// A vector that is all ones in the lanes where the condition holds, and 0 in the others.
    fn spread(&mut self, b: &mut Build, n: N, deep: u32) -> Option<Val> {
        let t = self.t;
        if deep > DEEP {
            return None;
        }
        if let Some(k) = t.d.number(n) {
            return Some(self.same(b, if k == 1 { t.lane.mask() } else { 0 }));
        }
        if let Some(v) = self.new.get(&(n, 1)) {
            return Some(*v);
        }
        let old = self.find(&self.spread, n);
        let x = *t.d.at(n);
        // without registers for masks, logic on them goes through single bits
        let logic = matches!(x.f, F::And | F::Or | F::Xor) && self.level < Level::Avx512 && self.order_of(n).is_none();
        let single = x.f == F::Xor && t.d.number(x.b) == Some(1) && !matches!(t.d.at(x.a).f, F::And | F::Or | F::Xor);
        let made = if logic && !single {
            let p = self.spread(b, x.a, deep + 1);
            if x.f == F::Xor && t.d.number(x.b) == Some(1) {
                p.map(|p| b.un(Op::Not, p))
            } else {
                p.zip(self.spread(b, x.b, deep + 1)).map(|(p, q)| b.bin(logic_of(x.f), p, q))
            }
        } else {
            self.bits(b, n, false, deep + 1).map(|m| b.pure(Op::Spread(t.lane), t.ty, &[m]))
        };
        let v = self.cheaper(b.f, old, made)?;
        self.new.insert((n, 1), v);
        Some(v)
    }

    /// A mask of the lanes where the condition holds. The bits above the lanes are 0 if it is `exact`.
    fn bits(&mut self, b: &mut Build, n: N, exact: bool, deep: u32) -> Option<Val> {
        let t = self.t;
        let full = t.all == t.mask.mask();
        if deep > DEEP || t.d.width(n) != 1 {
            return None;
        }
        if let Some(k) = t.d.number(n) {
            return Some(b.con(t.mask, if k == 1 { t.all } else { 0 }));
        }
        let kind = 2 + exact as u8;
        if let Some(v) = self.new.get(&(n, kind)) {
            return Some(*v);
        }
        let fits = |v: &Val| !exact || full || t.above[v.0 as usize] == Above::Zero;
        let old = self.have.get(&n).and_then(|l| l.iter().copied().find(|v| fits(v) && t.before(*v, self.now)));
        let made = self.bits_of(b, n, exact && !full, deep);
        let v = self.cheaper(b.f, old, made)?;
        self.new.insert((n, kind), v);
        Some(v)
    }

    fn bits_of(&mut self, b: &mut Build, n: N, exact: bool, deep: u32) -> Option<Val> {
        let t = self.t;
        let d = &t.d;
        let x = *d.at(n);
        if let Some(s) = self.order_of(n) {
            let l = if t.lane == Ty::I32 { Ty::F32 } else { Ty::F64 };
            let (list, not) = s.within(orders::ANY).parts();
            let one = |b: &mut Build, (o, x, y)| b.pure(Op::EachCmp(l, Cmp::Float(o)), t.mask, &[x, y]);
            let all: Vec<Val> = list.into_iter().map(|c| one(b, c)).collect();
            let Some(v) = all.into_iter().reduce(|p, q| b.bin(Op::Or, p, q)) else {
                return Some(b.con(t.mask, if not { t.all } else { 0 }));
            };
            return Some(if not { self.opposite(b, v, exact) } else { v });
        }
        if x.f == F::Xor && d.number(x.b) == Some(1) {
            let y = *d.at(x.a);
            if let Some(v) = self.single(b, &y, true, deep) {
                return Some(v);
            }
            let v = self.bits(b, x.a, exact, deep + 1)?;
            return Some(self.opposite(b, v, exact));
        }
        if let Some(v) = self.single(b, &x, false, deep) {
            return Some(v);
        }
        Some(match x.f {
            F::In => match t.leaves[x.a as usize] {
                Leaf::Value(v) if b.f.ty(v) == t.mask && t.before(v, self.now) => {
                    if exact && t.above[v.0 as usize] != Above::Zero {
                        b.with(Op::And, v, t.all)
                    } else {
                        v
                    }
                }
                _ => return None,
            },
            F::And | F::Or | F::Xor => {
                let (p, q) = (self.bits(b, x.a, exact, deep + 1)?, self.bits(b, x.b, exact, deep + 1)?);
                b.bin(logic_of(x.f), p, q)
            }
            F::Pick => {
                let c = self.bits(b, x.a, exact, deep + 1)?;
                let (p, q) = (self.bits(b, x.b, exact, deep + 1)?, self.bits(b, x.c, exact, deep + 1)?);
                let r = b.bin(Op::And, c, p);
                let c = b.un(Op::Not, c);
                let q = b.bin(Op::And, c, q);
                b.bin(Op::Or, r, q)
            }
            _ => return None,
        })
    }

    fn opposite(&self, b: &mut Build, v: Val, exact: bool) -> Val {
        if exact {
            b.with(Op::Xor, v, self.t.all)
        } else {
            b.un(Op::Not, v)
        }
    }

    /// A condition that is one comparison of vectors, or its opposite.
    fn single(&mut self, b: &mut Build, x: &Node, not: bool, deep: u32) -> Option<Val> {
        let t = self.t;
        let (d, w) = (&t.d, t.width());
        let compare = |b: &mut Build, c: Cmp, p: Val, q: Val| b.pure(Op::EachCmp(t.lane, c), t.mask, &[p, q]);
        match x.f {
            F::Cut if d.width(x.a) != 1 => {
                let v = self.vector(b, x.a, deep + 1)?;
                let zero = self.same(b, 0);
                if x.b + 1 == w as u32 {
                    let (l, native) = (t.lane, t.lane != Ty::I16 || self.level >= Level::Avx512);
                    return Some(match not {
                        false if native => b.pure(Op::Signs(l), t.mask, &[v]),
                        false => compare(b, Cmp::Slt, v, zero),
                        true => {
                            let k = self.same(b, l.mask());
                            compare(b, Cmp::Slt, k, v)
                        }
                    });
                }
                let k = self.same(b, 1 << x.b);
                let v = b.bin(Op::And, v, k);
                Some(compare(b, if not { Cmp::Eq } else { Cmp::Ne }, v, zero))
            }
            F::Eq | F::Ult | F::Slt if x.c > 1 => {
                let part = *d.at(x.a);
                if let (F::Eq, F::Cut, Some(k), true) = (x.f, part.f, d.number(x.b), x.c < w as u32) {
                    // some bits of a lane are tested where they are
                    let v = self.vector(b, part.a, deep + 1)?;
                    let m = self.same(b, ones(x.c as u8) << part.b);
                    let v = b.bin(Op::And, v, m);
                    let k = self.same(b, k << part.b);
                    return Some(compare(b, if not { Cmp::Ne } else { Cmp::Eq }, v, k));
                }
                if x.f == F::Slt && x.c < w as u32 {
                    return None;
                }
                let (p, q) = (self.vector(b, x.a, deep + 1)?, self.vector(b, x.b, deep + 1)?);
                Some(match (x.f, not) {
                    (F::Eq, false) => compare(b, Cmp::Eq, p, q),
                    (F::Eq, true) => compare(b, Cmp::Ne, p, q),
                    (F::Ult, false) => compare(b, Cmp::Ult, p, q),
                    (F::Ult, true) => compare(b, Cmp::Ule, q, p),
                    (_, false) => compare(b, Cmp::Slt, p, q),
                    (_, true) => compare(b, Cmp::Sle, q, p),
                })
            }
            _ => None,
        }
    }

    /// How the numbers of a lane compare if the condition holds, if it depends on nothing else.
    fn order_of(&self, n: N) -> Option<Set> {
        if self.t.orders.is_empty() {
            return None;
        }
        let of = |i: u32| if let Leaf::Order(x, y) = self.t.leaves[i as usize] { Some((x, y)) } else { None };
        let s = orders::found(&self.t.d, n, MOST_ORDERS, of)?;
        (self.t.before(s.x, self.now) && self.t.before(s.y, self.now)).then_some(s)
    }
}
