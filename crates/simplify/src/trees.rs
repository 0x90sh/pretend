//! Takes the integer operations of a function out as formulas and writes simpler ones back.

use crate::orders::{self, Set};
use pretend_core::code::FxMap;
use pretend_form::compare::parity;
use pretend_form::dag::{ones, Dag, Node, F, N};
use pretend_form::mixed::Mixed;
use pretend_ssa::shape::{self, Shape};
use pretend_ssa::wide::Alu;
use pretend_ssa::{fold, Bb, Build, End, Func, Op, Ty, Val};
use std::cell::Cell;
use std::collections::BTreeSet;

/// What an input of the formulas stands for.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Leaf {
    /// The first value of the function with this content.
    Value(Val),
    /// The stack pointer at the entry.
    Stack,
    /// How far the program was moved.
    Image,
    /// Whether the first floating-point number is less than or equal to the second.
    Order(Val, Val),
}

pub struct Trees {
    pub d: Dag,
    pub m: Mixed,
    /// The formula of each value, 0 if it has none.
    pub node: Vec<N>,
    pub leaves: Vec<Leaf>,
    shape: Shape,
    /// Block and position of each value.
    place: Vec<Option<(Bb, u32)>>,
    stack: Option<N>,
    image: Option<N>,
    same: FxMap<(Op, Ty, [N; 3]), N>,
    /// Both ways round for each pair of floating-point numbers that is compared.
    orders: FxMap<(Val, Val), [N; 2]>,
    /// What came after the normal form.
    last: FxMap<N, N>,
    /// Counting bits and rotations by values as formulas, which only a proof has a use for.
    exact: bool,
    /// Whether the result of an operation without a formula is an input.
    pub vague: bool,
    /// Formulas with a price for which there was nothing better.
    pub idle: FxMap<(N, u64), ()>,
    /// Inputs by what they stand for and by the bits that can be 1 and always are.
    inputs: FxMap<(Leaf, u8, u64, u64), N>,
    /// Whether the next pass goes on with these formulas.
    keep: bool,
}

/// What the passes know about the formulas of a function. They repeat, and most of it stays as it is.
#[derive(Default)]
struct Known {
    d: Dag,
    m: Mixed,
    leaves: Vec<Leaf>,
    idle: FxMap<(N, u64), ()>,
    inputs: FxMap<(Leaf, u8, u64, u64), N>,
}

thread_local! {
    static KNOWN: Cell<Option<Box<Known>>> = const { Cell::new(None) };
}
/// Formulas that are kept from one pass to the next.
const MOST_KEPT: usize = 1 << 18;

/// Before another function, so that the results depend on nothing that was simplified before.
pub fn forget() {
    KNOWN.set(None)
}

/// Makes the next passes look again at formulas that had no better form. A formula contains what is known
/// about its inputs, but not whether another value with the same result is available at its place.
pub fn look_again() {
    if let Some(mut k) = KNOWN.take() {
        // these keys stand for conditions that go both ways, which depends on nothing but the formula
        k.idle.retain(|x, _| x.1 >= u64::MAX - 1);
        KNOWN.set(Some(k))
    }
}

impl Drop for Trees {
    fn drop(&mut self) {
        if self.keep && self.d.len() < MOST_KEPT && !self.m.full() {
            KNOWN.set(Some(Box::new(Known {
                d: std::mem::take(&mut self.d),
                m: std::mem::take(&mut self.m),
                leaves: std::mem::take(&mut self.leaves),
                idle: std::mem::take(&mut self.idle),
                inputs: std::mem::take(&mut self.inputs),
            })))
        }
    }
}

pub const DEEP: u32 = 300;
/// Formulas visited while looking for values that exist already, for one root and for all of them.
const MOST_SEEN: usize = 1_000;
const MOST_VISITS: usize = 1_000_000;
const MOST_PIECES: usize = 64;
/// Formulas in one condition on two floating-point numbers.
pub const MOST_ORDERS: usize = 40;
/// The part of a price that a new expression has to save.
pub const LEAST_GAIN: f64 = 1.0 / 64.0;

/// The smallest type that holds this many bits.
fn holds(w: u8) -> Ty {
    match w {
        1 => Ty::I1,
        2..=8 => Ty::I8,
        9..=16 => Ty::I16,
        17..=32 => Ty::I32,
        _ => Ty::I64,
    }
}

pub fn mixed_up(n: u64) -> u64 {
    (n + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(29).wrapping_mul(0xd6e8_feb8_6659_fd93)
}

fn width(ty: Ty) -> u8 {
    ty.bits() as u8
}

/// Whether the arguments of an operation without a formula of its own are roots.
fn is_closed(op: Op) -> bool {
    matches!(op, Op::Popcnt | Op::Clz | Op::Ctz | Op::Rol | Op::Ror | Op::HighU | Op::HighS)
}

impl Trees {
    fn new(f: &Func, shape: Shape, known: Option<Box<Known>>) -> Trees {
        let k = known.map_or_else(|| Known { d: Dag::to_read(), ..Known::default() }, |k| *k);
        let mut m = k.m;
        m.only_roots = true;
        Trees {
            d: k.d,
            m,
            node: vec![0; f.insts.len()],
            leaves: k.leaves,
            idle: k.idle,
            inputs: k.inputs,
            keep: false,
            place: vec![None; f.insts.len()],
            shape,
            stack: None,
            image: None,
            same: FxMap::default(),
            orders: FxMap::default(),
            last: FxMap::default(),
            exact: false,
            vague: false,
        }
    }

    /// Only what these values are made of. Such formulas can be compared, but not written back.
    pub fn below(f: &Func, values: &[Val]) -> Trees {
        let mut t = Trees::new(f, Shape::default(), None);
        t.exact = true;
        let mut had = vec![false; f.insts.len()];
        let mut work: Vec<(Val, bool)> = values.iter().map(|v| (*v, false)).collect();
        while let Some((v, ready)) = work.pop() {
            if ready {
                t.enter(f, v)
            } else if !std::mem::replace(&mut had[v.0 as usize], true) {
                work.push((v, true));
                if f.op(v).is_pure() {
                    work.extend(f.args(v).iter().map(|a| (*a, false)))
                }
            }
        }
        t
    }

    pub fn of(f: &Func) -> Trees {
        let mut t = Trees::new(f, Shape::of(f), KNOWN.take());
        t.keep = true;
        for b in t.shape.order.clone() {
            let x = f.block(b);
            for p in &x.params {
                t.place[p.0 as usize] = Some((b, 0));
                t.leaf(f, *p)
            }
            for (i, v) in x.insts.iter().enumerate() {
                t.place[v.0 as usize] = Some((b, i as u32 + 1));
                t.enter(f, *v)
            }
        }
        t
    }

    pub fn input(&mut self, l: Leaf, w: u8, may: u64, must: u64) -> N {
        // the numbers of values mean the same only within one function
        if let Some(n) = self.inputs.get(&(l, w, may, must)).filter(|_| self.keep) {
            return *n;
        }
        let i = self.leaves.len() as u32;
        self.leaves.push(l);
        let n = self.d.open_input(i, w, mixed_up(i as u64), may, must);
        self.inputs.insert((l, w, may, must), n);
        n
    }

    fn leaf(&mut self, f: &Func, v: Val) {
        if f.ty(v).is_int() && f.op(v).has_result() {
            let b = fold::bits(f, v);
            self.node[v.0 as usize] = self.input(Leaf::Value(v), width(f.ty(v)), b.may(), b.one)
        }
    }

    /// Two numbers compare in four ways, which are the values of two bits: nothing is known about one
    /// of these bits from the other.
    fn order(&mut self, x: Val, y: Val) -> [N; 2] {
        if let Some(n) = self.orders.get(&(x, y)) {
            return *n;
        }
        let p = self.input(Leaf::Order(x, y), 1, 1, 0);
        let q = if x == y { p } else { self.input(Leaf::Order(y, x), 1, 1, 0) };
        self.orders.insert((x, y), [p, q]);
        [p, q]
    }

    pub fn enter(&mut self, f: &Func, v: Val) {
        let i = *f.inst(v);
        if let Some(s) = matches!(i.op, Op::Fcmp(_)).then(|| orders::set(f, v)).flatten() {
            // three pairs of three numbers are not independent
            self.vague = true;
            let [p, q] = self.order(s.x, s.y);
            let n = orders::formula(&mut self.d, s.of, p, q);
            self.node[v.0 as usize] = n;
            return;
        }
        let (args, w) = (f.args(v), width(i.ty.min(Ty::I64)));
        let mut a = [0; 3];
        a.iter_mut().zip(args).for_each(|(n, v)| *n = self.node[v.0 as usize]);
        if !i.op.is_pure() || !i.ty.is_int() || a.iter().take(i.op.count()).any(|n| *n == 0) || self.d.full() {
            self.vague |= i.op.is_pure();
            return self.leaf(f, v);
        }
        let d = &mut self.d;
        let [x, y, z] = a;
        let own = if i.op.count() > 0 { d.width(x) } else { w };
        let n = match i.op {
            Op::Con(n) => d.con(n, w),
            Op::Stack(n) => {
                let base = match self.stack {
                    Some(s) => s,
                    // the stack is aligned at the entry, and the return address is on it
                    None if f.bits == 64 => self.input(Leaf::Stack, w, !7, 8),
                    None => self.input(Leaf::Stack, w, !3, 0),
                };
                self.stack = Some(base);
                let n = self.d.con(n as u64, w);
                self.d.add(base, n)
            }
            Op::Image(n) => {
                let base = match self.image {
                    Some(s) => s,
                    None => self.input(Leaf::Image, w, u64::MAX, 0),
                };
                self.image = Some(base);
                let n = self.d.con(n, w);
                self.d.add(base, n)
            }
            Op::Add => d.add(x, y),
            Op::Sub => d.sub(x, y),
            Op::Mul => d.mul(x, y),
            Op::HighU if w > 1 => d.wide(F::HighU, x, y),
            Op::HighS if w > 1 => d.wide(F::HighS, x, y),
            Op::DivU if w > 1 => d.wide(F::DivU, x, y),
            Op::DivS if w > 1 => d.wide(F::DivS, x, y),
            Op::RemU if w > 1 => d.wide(F::RemU, x, y),
            Op::RemS if w > 1 => d.wide(F::RemS, x, y),
            Op::And => d.and(x, y),
            Op::Or => d.or(x, y),
            Op::Xor => d.xor(x, y),
            Op::Not => d.not(x),
            Op::Neg => {
                let z = d.con(0, w);
                d.sub(z, x)
            }
            Op::Shl if w > 1 => d.shift(F::Shl, x, y),
            Op::Shr if w > 1 => d.shift(F::Shr, x, y),
            Op::Sar if w > 1 => d.shift(F::Sar, x, y),
            Op::Rol | Op::Ror if w > 1 && d.number(y).is_some() => {
                let n = (d.val(y) % w as u64) as u8;
                d.rol_by(x, if i.op == Op::Rol { n } else { (w - n) % w })
            }
            Op::Bswap if w > 8 => {
                let mut r = d.part(x, 0, 8);
                for k in 1..w / 8 {
                    let b = d.part(x, 8 * k, 8);
                    r = d.cat(r, b)
                }
                r
            }
            Op::Eq => d.eq(x, y),
            Op::Ne => {
                let e = d.eq(x, y);
                d.not(e)
            }
            Op::Ult => d.ult(x, y),
            Op::Ule => {
                let e = d.ult(y, x);
                d.not(e)
            }
            // the sign is a bit like others
            Op::Slt if d.number(y) == Some(0) => d.cut(x, own - 1, 1),
            Op::Slt if d.number(x) == Some(ones(own)) => {
                let e = d.cut(y, own - 1, 1);
                d.not(e)
            }
            Op::Slt => d.slt(x, y),
            Op::Sle if d.number(x) == Some(0) => {
                let e = d.cut(y, own - 1, 1);
                d.not(e)
            }
            Op::Sle => {
                let e = d.slt(y, x);
                d.not(e)
            }
            Op::Select => d.pick(x, y, z),
            Op::Zext => d.zext(x, w),
            Op::Sext => d.sext(x, w),
            Op::Trunc if own == w => x,
            Op::Trunc => d.cut(x, 0, w),
            Op::Rol | Op::Ror if self.exact && w > 1 => {
                let m = d.con(w as u64 - 1, w);
                let z = d.con(0, w);
                let back = d.sub(z, y);
                let (l, r) = if i.op == Op::Rol { (y, back) } else { (back, y) };
                let (l, r) = (d.and(l, m), d.and(r, m));
                let (l, r) = (d.shift(F::Shl, x, l), d.shift(F::Shr, x, r));
                d.or(l, r)
            }
            // the parity of a few conditions
            Op::Popcnt if w > 1 && (self.exact || !self.orders.is_empty() && d.may(x).count_ones() <= 4) => {
                let mut sum = d.con(0, w);
                let may = d.may(x);
                for k in (0..w).filter(|k| may >> k & 1 != 0) {
                    let b = d.cut(x, k, 1);
                    let b = d.zext(b, w);
                    sum = d.add(sum, b)
                }
                sum
            }
            Op::Clz | Op::Ctz if self.exact && w > 1 => {
                let mut r = d.con(w as u64, w);
                for k in 0..w {
                    let at = if i.op == Op::Clz { k } else { w - 1 - k };
                    let b = d.cut(x, at, 1);
                    let n = d.con((w - 1 - k) as u64, w);
                    r = d.pick(b, n, r)
                }
                r
            }
            op if is_closed(op) => {
                self.vague = true;
                // equal operations on equal arguments are one input
                let mut key = [0; 3];
                let now = self.m.all(&mut self.d, &a[..op.count()]);
                key[..now.len()].copy_from_slice(&now);
                if let Some(n) = self.same.get(&(op, i.ty, key)) {
                    self.node[v.0 as usize] = *n;
                    return;
                }
                self.leaf(f, v);
                self.same.insert((op, i.ty, key), self.node[v.0 as usize]);
                return;
            }
            _ => {
                self.vague = true;
                return self.leaf(f, v);
            }
        };
        self.node[v.0 as usize] = n
    }

    fn before(&self, a: Val, b: Val) -> bool {
        let (Some((p, i)), Some((q, j))) = (self.place[a.0 as usize], self.place[b.0 as usize]) else { return false };
        if p == q {
            i < j
        } else {
            self.shape.dominates(p, q)
        }
    }

    /// Whether the value is an operation in a formula, not an input or a constant.
    pub fn is_inner(&self, f: &Func, v: Val) -> bool {
        let n = self.node[v.0 as usize];
        n != 0 && f.op(v).is_pure() && f.op(v).count() > 0 && !self.is_leaf(v)
    }

    fn is_leaf(&self, v: Val) -> bool {
        let x = self.d.at(self.node[v.0 as usize]);
        x.f == F::In && self.leaves[x.a as usize] == Leaf::Value(v)
    }

    fn renew(&mut self) {
        self.m = Mixed::default();
        self.m.only_roots = true
    }

    pub fn solve(&mut self, roots: &[Val]) {
        let all: Vec<N> = roots.iter().map(|v| self.node[v.0 as usize]).collect();
        let new = self.m.all(&mut self.d, &all);
        self.last = self.m.conditions(&mut self.d, &new);
        let now: Vec<N> = new.iter().map(|n| self.last[n]).collect();
        let sides = self.m.sides(&mut self.d, &now);
        for n in self.last.values_mut() {
            *n = sides.get(n).copied().unwrap_or(*n)
        }
    }

    /// Values that something else than a formula uses, in the order of the blocks.
    pub fn roots(&self, f: &Func) -> Vec<Val> {
        let mut used = vec![false; f.insts.len()];
        for b in &self.shape.order {
            let x = f.block(*b);
            for v in &x.insts {
                if self.is_leaf(*v) || self.node[v.0 as usize] == 0 {
                    f.args(*v).iter().for_each(|a| used[a.0 as usize] = true)
                }
            }
            x.end.each(|v| used[v.0 as usize] = true);
            if let End::Tail(c) = x.end {
                f.calls[c as usize].args.iter().for_each(|a| used[a.0 as usize] = true)
            }
        }
        let all = self.shape.order.iter().flat_map(|b| &f.block(*b).insts).copied();
        all.filter(|v| used[v.0 as usize] && self.is_inner(f, *v)).collect()
    }

    /// The simplest formula that was found for a value.
    pub fn now(&self, v: Val) -> N {
        let n = self.node[v.0 as usize];
        let n = self.m.now(n).unwrap_or(n);
        self.last.get(&n).copied().unwrap_or(n)
    }

    /// Replaces values by their new formulas where these are cheaper, and returns the new ones.
    pub fn write(&self, f: &mut Func, roots: &[Val]) -> FxMap<Val, Val> {
        // what each value of the function is now
        let mut have: FxMap<N, Vec<Val>> = FxMap::default();
        for b in &self.shape.order {
            for v in f.block(*b).params.iter().chain(&f.block(*b).insts) {
                if self.node[v.0 as usize] != 0 {
                    have.entry(self.now(*v)).or_default().push(*v)
                }
            }
        }
        let find = |n: N, v: Val| have.get(&n).and_then(|l| l.iter().copied().find(|s| self.before(*s, v)));
        // values that a new formula can use are simplified where they are
        let mut wanted: FxMap<Val, N> = FxMap::default();
        let mut work: Vec<(Val, N)> = roots.iter().map(|v| (*v, self.now(*v))).collect();
        let mut visits = 0;
        while let Some((v, n)) = work.pop() {
            if wanted.insert(v, n).is_some() || visits > MOST_VISITS {
                continue;
            }
            let (mut seen, mut next) = (FxMap::<N, ()>::default(), vec![n]);
            while let Some(k) = next.pop() {
                if seen.len() > MOST_SEEN || seen.insert(k, ()).is_some() || self.d.number(k).is_some() {
                    continue;
                }
                visits += 1;
                match find(k, v) {
                    Some(s) if self.is_inner(f, s) => work.push((s, k)),
                    Some(_) => {}
                    None => next.extend(self.d.at(k).parts()),
                }
            }
        }
        let mut low: FxMap<(N, u8), Vec<Val>> = FxMap::default();
        for v in self.shape.order.iter().flat_map(|b| &f.block(*b).insts).filter(|v| f.op(**v) == Op::Trunc) {
            let x = self.d.at(self.now(*v));
            if x.f == F::Cut && x.b == 0 && x.w > 1 {
                low.entry((x.a, x.w)).or_default().push(*v)
            }
        }
        let mut fresh = Fresh::new(f);
        let mut w = Writer {
            t: self,
            first: fresh.first,
            price: vec![0.0; f.insts.len()],
            low,
            made: FxMap::default(),
            fresh: FxMap::default(),
            loose: FxMap::default(),
            done: FxMap::default(),
            now: Val::NONE,
        };
        for b in &self.shape.order {
            w.fresh.clear();
            w.loose.clear();
            for v in f.block(*b).insts.clone() {
                let Some(n) = wanted.get(&v) else { continue };
                w.now = v;
                let old = w.price(f, v);
                let from = f.inst(v).from;
                let r = {
                    let mut b = Build::new(f, fresh.scratch);
                    b.from = from;
                    match find(*n, v) {
                        Some(s) => Some(w.done.get(&s).copied().unwrap_or(s)),
                        None => w.val(&mut b, &have, *n, 0),
                    }
                };
                f.block_mut(fresh.scratch).insts.clear();
                let Some(r) = r.filter(|r| *r != v && f.ty(*r) == f.ty(v)) else { continue };
                let new = w.price(f, r);
                // long expressions could become a little shorter many times, but not to a form that is fixed
                let little = new < old && new > old * (1.0 - LEAST_GAIN);
                let little = little && (self.orders.is_empty() || w.order_of(*n).is_none());
                if little || new > old || new == old && (r.0 >= w.first && !fresh.placed.contains_key(&r)) {
                    continue;
                }
                w.done.insert(v, r);
                let used = fresh.needed(f, r, self.place[v.0 as usize].unwrap());
                let made = &mut w.made;
                w.fresh.retain(|n, x| {
                    let keep = !used.contains(&x.0);
                    if !keep {
                        made.entry(*n).or_default().push((*x, v))
                    }
                    keep
                })
            }
        }
        let done = w.done;
        fresh.end(f, &done);
        done
    }
}

/// New instructions, and the ones in front of which they go.
pub struct Fresh {
    /// A block to build in, which is gone at the end.
    pub scratch: Bb,
    first: u32,
    placed: FxMap<Val, ()>,
    put: FxMap<Bb, Vec<(u32, Val)>>,
}

impl Fresh {
    pub fn new(f: &mut Func) -> Fresh {
        let first = f.insts.len() as u32;
        Fresh { scratch: f.new_block(0), first, placed: FxMap::default(), put: FxMap::default() }
    }

    /// Takes only what a result needs, in the order in which it was made.
    pub fn needed(&mut self, f: &Func, r: Val, at: (Bb, u32)) -> BTreeSet<u32> {
        let mut needed = vec![r];
        let mut used = BTreeSet::new();
        while let Some(x) = needed.pop() {
            if x.0 >= self.first && !self.placed.contains_key(&x) && used.insert(x.0) {
                needed.extend(f.args(x))
            }
        }
        for x in &used {
            self.placed.insert(Val(*x), ());
            self.put.entry(at.0).or_default().push((at.1, Val(*x)))
        }
        used
    }

    /// Puts the instructions into their blocks and uses the results instead of the old values.
    pub fn end(self, f: &mut Func, done: &FxMap<Val, Val>) {
        f.blocks.pop();
        if done.is_empty() {
            return f.insts.truncate(self.first as usize);
        }
        for (b, list) in self.put {
            let old = std::mem::take(&mut f.block_mut(b).insts);
            let mut all = Vec::with_capacity(old.len() + list.len());
            let mut list = list.into_iter().peekable();
            for (i, v) in old.into_iter().enumerate() {
                while let Some((_, x)) = list.next_if(|x| x.0 == i as u32 + 1) {
                    all.push(x)
                }
                all.push(v)
            }
            f.block_mut(b).insts = all
        }
        for (v, r) in done {
            if let Some(n) = f.names.remove(v) {
                f.names.entry(*r).or_insert(n);
            }
        }
        shape::replace(f, done)
    }
}

/// Replaces values of the chosen types that something else than a formula uses by shorter expressions.
pub fn improve(f: &mut Func, of: impl Fn(Ty) -> bool) -> usize {
    let mut t = Trees::of(f);
    let mut price = vec![0.0; f.insts.len()];
    let mut key = |v: Val| (t.node[v.0 as usize], price_in(f, v, &mut price).to_bits());
    let mut open: Vec<(Val, (N, u64))> = t.roots(f).into_iter().filter(|v| of(f.ty(*v))).map(|v| (v, key(v))).collect();
    open.retain(|x| !t.idle.contains_key(&x.1));
    if open.is_empty() {
        return 0;
    }
    let roots: Vec<Val> = open.iter().map(|x| x.0).collect();
    t.solve(&roots);
    let done = t.write(f, &roots);
    t.idle.extend(open.into_iter().filter(|x| !done.contains_key(&x.0)).map(|x| (x.1, ())));
    if !done.is_empty() {
        // a second look from the shorter form can find more
        t.renew();
        sweep(f);
    }
    done.len()
}

/// Removes operations that nothing uses.
pub fn sweep(f: &mut Func) -> usize {
    let s = Shape::of(f);
    let mut uses = shape::uses(f, &s);
    let mut n = 0;
    for b in s.order.iter().rev() {
        let mut list = std::mem::take(&mut f.block_mut(*b).insts);
        let mut keep = vec![true; list.len()];
        for (i, v) in list.iter().enumerate().rev() {
            if uses[v.0 as usize] == 0 && f.op(*v).is_pure() {
                f.args(*v).iter().for_each(|a| uses[a.0 as usize] -= 1);
                keep[i] = false;
                n += 1
            }
        }
        let mut k = keep.iter();
        list.retain(|_| *k.next().unwrap());
        f.block_mut(*b).insts = list
    }
    n
}

/// What a value costs a reader who sees the whole expression.
pub fn price(f: &Func, v: Val) -> f64 {
    let mut all = vec![0.0; f.insts.len()];
    price_in(f, v, &mut all)
}

pub fn price_in(f: &Func, v: Val, all: &mut Vec<f64>) -> f64 {
    if all.len() < f.insts.len() {
        all.resize(f.insts.len(), 0.0)
    }
    let mut work = vec![v];
    while let Some(v) = work.last().copied() {
        let i = f.inst(v);
        if all[v.0 as usize] > 0.0 {
            work.pop();
            continue;
        }
        let open: &[Val] = if i.op.is_pure() { f.args(v) } else { &[] };
        let before = work.len();
        work.extend(open.iter().filter(|a| all[a.0 as usize] == 0.0));
        if work.len() > before {
            continue;
        }
        let own = match i.op {
            // the width is a detail of the machine, and other passes choose the narrowest one
            Op::Zext | Op::Sext | Op::Trunc | Op::Spread(_) => 0.0,
            Op::Not | Op::Neg => 1.0,
            Op::Mul | Op::HighU | Op::HighS | Op::Each(_, Alu::Mul) => 3.0,
            Op::DivU | Op::DivS | Op::RemU | Op::RemS => 4.0,
            // the same as `x - y - 1`, which `x + ~y` becomes in the end
            Op::Add if i.a[..2].iter().any(|a| f.op(*a) == Op::Not) && f.con(i.a[1]).is_none() => 4.0,
            // `x + 5` is easier to read than `5 - x`
            Op::Sub if f.con(i.a[0]).is_some() => 3.0,
            // a value or nothing
            Op::Select if i.a[1..].iter().any(|a| f.con(*a) == Some(0)) => 1.0,
            // a test of bits is one operation for a reader
            Op::Eq | Op::Ne if f.op(i.a[0]) == Op::And && f.con(i.a[1]) == Some(0) => 0.0,
            op if op.is_pure() && op.count() > 0 => 2.0,
            _ => 1.0,
        };
        all[v.0 as usize] = open.iter().fold(own, |s, a| s + all[a.0 as usize]);
        work.pop();
    }
    all[v.0 as usize]
}

struct Writer<'a> {
    t: &'a Trees,
    /// Values from this number on are new.
    first: u32,
    price: Vec<f64>,
    /// Values that are the lower part of a formula, by its bits.
    low: FxMap<(N, u8), Vec<Val>>,
    /// New values and the old ones they were made for.
    made: FxMap<N, Vec<(Val, Val)>>,
    /// New values of the block that have no place yet.
    fresh: FxMap<N, Val>,
    /// The same for values of which only the bits of the formula are right.
    loose: FxMap<N, Val>,
    done: FxMap<Val, Val>,
    /// The value that is replaced.
    now: Val,
}

/// Bits of a formula that are used at another place.
#[derive(Clone, Copy)]
pub struct Piece {
    pub n: N,
    pub lo: u8,
    pub len: u8,
    pub at: u8,
}

/// The parts that bits of a formula come from, and those that are constant.
pub fn collect(d: &Dag, p: Piece, out: &mut Vec<Piece>, number: &mut u64) -> bool {
    if out.len() > MOST_PIECES {
        return false;
    }
    let x = *d.at(p.n);
    match x.f {
        F::Con => {
            *number |= (d.val(p.n) >> p.lo & ones(p.len)) << p.at;
            true
        }
        F::Cat => {
            let wl = x.c as u8;
            let low = wl.saturating_sub(p.lo).min(p.len);
            (low == 0 || collect(d, Piece { n: x.b, len: low, ..p }, out, number))
                && (low == p.len
                    || collect(
                        d,
                        Piece { n: x.a, lo: (p.lo + low) - wl, len: p.len - low, at: p.at + low },
                        out,
                        number,
                    ))
        }
        F::Cut => collect(d, Piece { n: x.a, lo: p.lo + x.b as u8, ..p }, out, number),
        _ => {
            out.push(p);
            true
        }
    }
}

impl Writer<'_> {
    fn price(&mut self, f: &Func, v: Val) -> f64 {
        price_in(f, v, &mut self.price)
    }

    fn val(&mut self, b: &mut Build, have: &FxMap<N, Vec<Val>>, n: N, deep: u32) -> Option<Val> {
        if deep > DEEP {
            return None;
        }
        let t = self.t;
        let x = *t.d.at(n);
        if x.f == F::Con {
            return Some(b.con(holds(x.w), t.d.val(n)));
        }
        let made = self.made.get(&n).and_then(|l| l.iter().find(|m| t.before(m.1, self.now)).map(|m| m.0));
        if made.is_some() {
            return made;
        }
        let old = have.get(&n).and_then(|l| l.iter().copied().find(|s| t.before(*s, self.now)));
        if let Some(v) = old.and_then(|v| self.done.get(&v)) {
            return Some(*v);
        }
        if let (Some(v), true) = (old, x.f == F::In) {
            return Some(v);
        }
        let mut new = match self.fresh.get(&n) {
            Some(v) => *v,
            None => self.make(b, have, n, deep)?,
        };
        debug_assert_eq!(b.f.ty(new), holds(x.w), "{x:?}");
        if let Some(v) = old {
            if self.price(b.f, v) <= self.price(b.f, new) {
                new = v
            }
        }
        self.fresh.insert(n, new);
        Some(new)
    }

    /// A value for a place where everything above the bits of the formula is lost, so nothing has to clear it.
    fn loose(&mut self, b: &mut Build, have: &FxMap<N, Vec<Val>>, n: N, deep: u32) -> Option<Val> {
        let clean = self.val(b, have, n, deep)?;
        let d = &self.t.d;
        let x = *d.at(n);
        let ty = holds(x.w);
        if ty.bits() == x.w as u32 || x.w == 1 {
            return Some(clean);
        }
        if let Some(v) = self.loose.get(&n) {
            return Some(*v);
        }
        let op = match x.f {
            F::And => Op::And,
            F::Or => Op::Or,
            F::Xor => Op::Xor,
            F::Add => Op::Add,
            F::Sub => Op::Sub,
            F::Mul => Op::Mul,
            F::Cut => Op::Trunc,
            _ => return Some(clean),
        };
        let new = if op == Op::Trunc {
            let v = self.val(b, have, x.a, deep + 1)?;
            let v = if x.b > 0 { b.with(Op::Shr, v, x.b as u64) } else { v };
            b.fit(v, ty)
        } else if op == Op::Xor && d.number(x.b) == Some(ones(x.w)) {
            let v = self.loose(b, have, x.a, deep + 1)?;
            b.un(Op::Not, v)
        } else {
            let (p, q) = (self.loose(b, have, x.a, deep + 1)?, self.loose(b, have, x.b, deep + 1)?);
            b.bin(op, p, q)
        };
        let v = if self.price(b.f, new) < self.price(b.f, clean) { new } else { clean };
        self.loose.insert(n, v);
        Some(v)
    }

    fn make(&mut self, b: &mut Build, have: &FxMap<N, Vec<Val>>, n: N, deep: u32) -> Option<Val> {
        let t = self.t;
        let d = &t.d;
        let x = *d.at(n);
        let ty = holds(x.w);
        let odd = ty.bits() != x.w as u32;
        let clean = |b: &mut Build, v: Val| if odd { b.with(Op::And, v, ones(x.w)) } else { v };
        macro_rules! val {
            ($n:expr) => {
                self.val(b, have, $n, deep + 1)?
            };
        }
        if x.w == 1 && !t.orders.is_empty() {
            if let Some(v) = self.orders(b, have, n, deep) {
                return Some(v);
            }
        }
        if let Some((n, lo, turned)) = if x.f == F::Xor && x.w == 1 { parity(d, n) } else { None } {
            let v = val!(n);
            let v = b.with(Op::Shr, v, lo as u64);
            let v = b.trunc(v, Ty::I8);
            let v = b.un(Op::Popcnt, v);
            let v = b.with(Op::And, v, 1);
            return Some(b.with(if turned { Op::Eq } else { Op::Ne }, v, 0));
        }
        let two = match x.f {
            F::And => Op::And,
            F::Or => Op::Or,
            F::Xor => Op::Xor,
            F::Add => Op::Add,
            F::Sub => Op::Sub,
            F::Mul => Op::Mul,
            F::HighU => Op::HighU,
            F::HighS => Op::HighS,
            F::DivU => Op::DivU,
            F::RemU => Op::RemU,
            F::DivS => Op::DivS,
            F::RemS => Op::RemS,
            F::Shl => Op::Shl,
            F::Shr => Op::Shr,
            F::Sar => Op::Sar,
            _ => Op::Undef,
        };
        Some(match x.f {
            F::In => {
                let v = match t.leaves[x.a as usize] {
                    Leaf::Value(v) => v,
                    Leaf::Stack => return Some(b.stack(0)),
                    Leaf::Image => return Some(b.image(0)),
                    Leaf::Order(..) => return None,
                };
                if v != self.now && !t.before(v, self.now) {
                    return None;
                }
                v
            }
            F::Xor if x.w == 1 && d.number(x.b) == Some(1) => return self.opposite(b, have, x.a, deep),
            F::Xor if d.number(x.b) == Some(ones(x.w)) && !odd => {
                let v = val!(x.a);
                b.un(Op::Not, v)
            }
            F::HighU | F::HighS | F::DivS | F::RemS | F::Sar | F::Shl if odd => return None,
            F::Add => {
                // an address keeps its base and its distance together
                let y = *d.at(x.a);
                let based = |n: N| d.at(n).f == F::In && !matches!(t.leaves[d.at(n).a as usize], Leaf::Value(_));
                let parts = [(y.a, y.b), (y.b, y.a)];
                let split = parts.into_iter().find(|p| y.f == F::Add && d.number(x.b).is_some() && based(p.0));
                if let Some((base, rest)) = split {
                    let (p, k, q) = (val!(base), val!(x.b), val!(rest));
                    let p = b.bin(Op::Add, p, k);
                    return Some(b.bin(Op::Add, p, q));
                }
                // so does the distance to one, a base alone can be far away from the program
                if y.f == F::Sub && d.number(x.b).is_some() && !odd {
                    if based(y.a) {
                        let (p, k, q) = (val!(y.a), val!(x.b), val!(y.b));
                        let p = b.bin(Op::Add, p, k);
                        return Some(b.bin(Op::Sub, p, q));
                    }
                    if based(y.b) {
                        let (p, q, k) = (val!(y.a), val!(y.b), val!(x.b));
                        let q = b.bin(Op::Sub, q, k);
                        return Some(b.bin(Op::Sub, p, q));
                    }
                }
                let (p, q) = (val!(x.a), val!(x.b));
                let v = b.bin(Op::Add, p, q);
                clean(b, v)
            }
            F::And if !odd && [x.a, x.b].iter().any(|n| d.at(*n).f == F::Sext && d.at(*n).b == 1) => {
                let mask = |n: N| d.at(n).f == F::Sext && d.at(n).b == 1;
                let (m, n) = if mask(x.b) { (x.b, x.a) } else { (x.a, x.b) };
                let (c, v) = (val!(d.at(m).a), val!(n));
                let zero = b.con(ty, 0);
                b.select(c, v, zero)
            }
            F::And if odd => {
                // one side without other bits is enough
                let [mut p, mut q] = [x.a, x.b].map(|n| self.val(b, have, n, deep + 1));
                let [l, m] = [x.a, x.b].map(|n| self.loose(b, have, n, deep + 1));
                let gain =
                    |w: &mut Self, f: &Func, v: Option<Val>, l: Option<Val>| Some(w.price(f, v?) - w.price(f, l?));
                if gain(self, b.f, p, l)? > gain(self, b.f, q, m)? {
                    p = l
                } else {
                    q = m
                }
                b.bin(two, p?, q?)
            }
            F::Sub | F::Mul => {
                let (p, q) = (val!(x.a), val!(x.b));
                let v = b.bin(two, p, q);
                clean(b, v)
            }
            F::Eq | F::Ult | F::Slt => return self.compare(b, have, &x, false, deep),
            F::Pick => {
                let (c, p, q) = (val!(x.a), val!(x.b), val!(x.c));
                b.select(c, p, q)
            }
            F::Sext => {
                let y = *d.at(x.a);
                if y.f == F::Cut && y.b + y.w as u32 == d.width(y.a) as u32 {
                    let wide = holds(d.width(y.a));
                    if wide.bits() == d.width(y.a) as u32 && (y.b > 0 || y.w > 1) {
                        let v = val!(y.a);
                        let v = b.with(Op::Sar, v, y.b as u64);
                        let v = if wide.bits() < ty.bits() { b.sext(v, ty) } else { b.trunc(v, ty) };
                        return Some(clean(b, v));
                    }
                }
                let v = val!(x.a);
                let from = holds(y.w);
                let v = if from.bits() == y.w as u32 {
                    b.sext(v, ty)
                } else {
                    let up = (ty.bits() - y.w as u32) as u64;
                    let v = b.fit(v, ty);
                    let v = b.with(Op::Shl, v, up);
                    b.with(Op::Sar, v, up)
                };
                clean(b, v)
            }
            F::Cut if x.w == 1 => return self.bit(b, have, &x, false, deep),
            F::Cut | F::Cat => return self.pieces(b, have, n, deep),
            F::Table | F::Con => return None,
            _ => {
                let (p, q) = (val!(x.a), val!(x.b));
                b.bin(two, p, q)
            }
        })
    }

    /// How two numbers compare if a bit is 1, if it depends on nothing else.
    fn order_of(&self, n: N) -> Option<Set> {
        let of = |i: u32| if let Leaf::Order(x, y) = self.t.leaves[i as usize] { Some((x, y)) } else { None };
        let s = orders::found(&self.t.d, n, MOST_ORDERS, of)?;
        let there = |v: Val| self.t.before(v, self.now);
        (there(s.x) && there(s.y)).then_some(s)
    }

    /// Conditions on the same two numbers become one, also between others.
    fn orders(&mut self, b: &mut Build, have: &FxMap<N, Vec<Val>>, n: N, deep: u32) -> Option<Val> {
        if let Some(s) = self.order_of(n) {
            return Some(s.within(orders::ANY).write(b));
        }
        let d = &self.t.d;
        let f = d.at(n).f;
        if !matches!(f, F::And | F::Or) {
            return None;
        }
        let (mut parts, mut work) = (vec![], vec![n]);
        while let Some(n) = work.pop() {
            let x = d.at(n);
            if x.f == f && parts.len() + work.len() < MOST_PIECES {
                work.extend([x.b, x.a])
            } else {
                parts.push(n)
            }
        }
        let (mut sets, mut rest): (Vec<Set>, Vec<N>) = (vec![], vec![]);
        for n in &parts {
            match self.order_of(*n) {
                Some(s) => match sets.iter_mut().find(|t| (t.x, t.y) == (s.x, s.y)) {
                    Some(t) if f == F::And => t.of &= s.of,
                    Some(t) => t.of |= s.of,
                    None => sets.push(s),
                },
                None => rest.push(*n),
            }
        }
        if sets.len() + rest.len() == parts.len() {
            return None;
        }
        let op = if f == F::And { Op::And } else { Op::Or };
        let mut all: Vec<Val> = sets.into_iter().map(|s| s.within(orders::ANY).write(b)).collect();
        for n in rest {
            all.push(self.val(b, have, n, deep + 1)?)
        }
        all.into_iter().reduce(|p, q| b.bin(op, p, q))
    }

    /// One bit of a value, or whether it is 0.
    fn bit(&mut self, b: &mut Build, have: &FxMap<N, Vec<Val>>, x: &Node, not: bool, deep: u32) -> Option<Val> {
        // the lower part of a value has a sign of its own
        let low = self.low.get(&(x.a, x.b as u8 + 1)).and_then(|l| l.iter().find(|s| self.t.before(**s, self.now)));
        let v = match low {
            Some(s) => self.done.get(s).copied().unwrap_or(*s),
            None => self.val(b, have, x.a, deep + 1)?,
        };
        let ty = b.f.ty(v);
        if x.b == 0 && !not {
            return Some(b.trunc(v, Ty::I1));
        }
        if x.b + 1 == ty.bits() {
            let edge = b.con(ty, if not { u64::MAX } else { 0 });
            return Some(if not { b.bin(Op::Slt, edge, v) } else { b.bin(Op::Slt, v, edge) });
        }
        let v = b.with(Op::And, v, 1 << x.b);
        let zero = b.con(ty, 0);
        Some(b.bin(if not { Op::Eq } else { Op::Ne }, v, zero))
    }

    fn opposite(&mut self, b: &mut Build, have: &FxMap<N, Vec<Val>>, n: N, deep: u32) -> Option<Val> {
        let x = *self.t.d.at(n);
        match x.f {
            F::Eq | F::Ult | F::Slt => self.compare(b, have, &x, true, deep),
            F::Cut => self.bit(b, have, &x, true, deep),
            _ => {
                let v = self.val(b, have, n, deep + 1)?;
                Some(b.un(Op::Not, v))
            }
        }
    }

    fn compare(&mut self, b: &mut Build, have: &FxMap<N, Vec<Val>>, x: &Node, not: bool, deep: u32) -> Option<Val> {
        let d = &self.t.d;
        let w = x.c as u8;
        let ty = holds(w);
        let left = ty.bits() - w as u32;
        let part = *d.at(x.a);
        if let (F::Eq, F::Cut, Some(k), true) = (x.f, part.f, d.number(x.b), left > 0) {
            // some bits of a value are tested where they are
            let v = self.val(b, have, part.a, deep + 1)?;
            let v = b.with(Op::And, v, ones(w) << part.b);
            let k = b.con(b.f.ty(v), k << part.b);
            return Some(b.bin(if not { Op::Ne } else { Op::Eq }, v, k));
        }
        let (mut p, mut q) = (self.val(b, have, x.a, deep + 1)?, self.val(b, have, x.b, deep + 1)?);
        if x.f == F::Slt && left > 0 {
            p = b.with(Op::Shl, p, left as u64);
            q = b.with(Op::Shl, q, left as u64)
        }
        Some(match (x.f, not) {
            (F::Eq, false) => b.bin(Op::Eq, p, q),
            (F::Eq, true) => b.bin(Op::Ne, p, q),
            (F::Ult, false) => b.bin(Op::Ult, p, q),
            (F::Ult, true) => b.bin(Op::Ule, q, p),
            (_, false) => b.bin(Op::Slt, p, q),
            (_, true) => b.bin(Op::Sle, q, p),
        })
    }

    /// Bits from several places, as shifts and masks, a rotation or a change of the byte order.
    fn pieces(&mut self, b: &mut Build, have: &FxMap<N, Vec<Val>>, n: N, deep: u32) -> Option<Val> {
        let t = self.t;
        let d = &t.d;
        let w = d.width(n);
        let ty = holds(w);
        let (mut list, mut number) = (vec![], 0);
        if !collect(d, Piece { n, lo: 0, len: w, at: 0 }, &mut list, &mut number) {
            return None;
        }
        let (mut flips, mut flip, mut turned) = (vec![], 0, 0);
        if list.len() > 1 {
            // one operation inverts bits of all parts
            for p in std::mem::take(&mut list) {
                let x = *d.at(p.n);
                let Some(k) = (x.f == F::Xor).then(|| d.number(x.b)).flatten() else {
                    list.push(p);
                    continue;
                };
                turned |= (k >> p.lo & ones(p.len)) << p.at;
                if !collect(d, Piece { n: x.a, ..p }, &mut list, &mut number) {
                    return None;
                }
            }
        }
        for i in 0..list.len() {
            let p = list[i];
            let x = *d.at(p.n);
            if x.f != F::Xor || x.w == 1 {
                continue;
            }
            // one side is the rest of a value whose other bits stay as they are
            for (one, other) in [(x.a, x.b), (x.b, x.a)] {
                let (mut side, mut none) = (vec![], 0);
                let all = collect(d, Piece { n: one, ..p }, &mut side, &mut none);
                let [s] = side[..] else { continue };
                let by = |p: &Piece| p.lo as i16 - p.at as i16;
                let rest = |(k, q): (usize, &Piece)| k != i && q.n == s.n && by(q) == by(&s);
                if all && none == 0 && s.len == p.len && list.iter().enumerate().any(rest) {
                    if !collect(d, Piece { n: other, ..p }, &mut flips, &mut flip) {
                        return None;
                    }
                    list[i] = s;
                    break;
                }
            }
        }
        let mut r = self.joined(b, have, list, number, ty, deep)?;
        if flips.is_empty() {
            turned ^= flip
        } else {
            let k = self.joined(b, have, flips, flip, ty, deep)?;
            r = b.bin(Op::Xor, r, k)
        }
        Some(if turned == 0 { r } else { b.with(Op::Xor, r, turned) })
    }

    fn joined(
        &mut self,
        b: &mut Build,
        have: &FxMap<N, Vec<Val>>,
        list: Vec<Piece>,
        number: u64,
        ty: Ty,
        deep: u32,
    ) -> Option<Val> {
        let d = &self.t.d;
        let w = ty.bits() as u8;
        // by value and distance, with the bits of the result
        let mut groups: Vec<(N, i16, u64)> = vec![];
        for p in list {
            let (by, mask) = (p.lo as i16 - p.at as i16, ones(p.len) << p.at);
            match groups.iter_mut().find(|g| g.0 == p.n && g.1 == by) {
                Some(g) => g.2 |= mask,
                None => groups.push((p.n, by, mask)),
            }
        }
        let mut terms: Vec<(u64, Val)> = vec![];
        while let Some(&(n, by, mask)) = groups.first() {
            let own = d.width(n) as i16;
            let wide = holds(own as u8);
            let whole = wide.bits() as i16 == own;
            // the part that moved down and the part that moved up, together a part of the value
            let turned = |down: (i16, u64), up: (i16, u64)| {
                let (k, by) = (down.0 - up.0, down.1.count_ones() as i16);
                let lo = up.0 + by;
                (matches!(k, 8 | 16 | 32 | 64) && by < k && lo >= 0 && lo + k <= own)
                    .then(|| down.1 == ones(by as u8) && up.1 == ones(k as u8) & !down.1)?
                    .then_some((k as u8, by, lo))
            };
            let other = groups
                .iter()
                .enumerate()
                .skip(1)
                .filter(|g| g.1 .0 == n)
                .find_map(|(i, g)| Some((i, turned((by, mask), (g.1, g.2)).or(turned((g.1, g.2), (by, mask)))?)));
            if let Some((i, (k, up, lo))) = other {
                groups.remove(i);
                groups.remove(0);
                let v = self.val(b, have, n, deep + 1)?;
                let v = if lo > 0 { b.with(Op::Shr, v, lo as u64) } else { v };
                let v = b.fit(v, holds(k));
                let v = b.with(Op::Rol, v, up as u64);
                terms.push((ones(k), b.fit(v, ty)));
                continue;
            }
            let swapped = |k: i16| own - 8 - 16 * k;
            let bytes = own / 8;
            let swap = whole
                && own >= 32
                && (0..bytes).all(|k| groups.iter().any(|g| *g == (n, swapped(k), 0xff << (8 * k))))
                && own <= w as i16;
            if swap {
                groups.retain(|g| !(0..bytes).any(|k| *g == (n, swapped(k), 0xff << (8 * k))));
                let v = self.val(b, have, n, deep + 1)?;
                let v = b.un(Op::Bswap, v);
                terms.push((ones(own as u8), b.fit(v, ty)));
                continue;
            }
            groups.remove(0);
            // everything above the bits is shifted out
            let out = by < 0 && -by + own == w as i16;
            let v = if out { self.loose(b, have, n, deep + 1) } else { self.val(b, have, n, deep + 1) };
            let (mut v, mut may) = (v?, d.may(n));
            let end = 64 - mask.leading_zeros() as i16 + by;
            if by > 0 && end < own && matches!(end, 8 | 16 | 32) {
                v = b.trunc(v, holds(end as u8));
                may &= ones(end as u8)
            }
            if by > 0 {
                v = b.with(Op::Shr, v, by as u64);
                may >>= by
            }
            v = b.fit(v, ty);
            if by < 0 {
                v = b.with(Op::Shl, v, -by as u64);
                may <<= -by
            }
            if may & ty.mask() & !mask != 0 {
                v = b.with(Op::And, v, mask)
            }
            terms.push((mask, v))
        }
        terms.sort_by_key(|x| std::cmp::Reverse(x.0));
        let mut r = None;
        for (_, v) in terms {
            r = Some(r.map_or(v, |r| b.bin(Op::Or, r, v)))
        }
        let Some(r) = r else { return Some(b.con(ty, number)) };
        Some(if number == 0 { r } else { b.with(Op::Or, r, number) })
    }
}
