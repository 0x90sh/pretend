//! What the passes share: replacing values, dominators in constant time, addresses, and changing
//! the instructions of a function one after the other.

use pretend_core::code::FxMap;
use pretend_ssa::fold::{bits, signed, simple, Simple};
use pretend_ssa::shape::{uses, Shape};
use pretend_ssa::{Bb, Edge, End, Func, Op, Ty, Val};

/// Replacements of values, each followed to the last one.
pub struct New {
    to: Vec<Val>,
    pub n: usize,
}

impl New {
    pub fn of(f: &Func) -> New {
        New { to: (0..f.insts.len() as u32).map(Val).collect(), n: 0 }
    }

    pub fn get(&mut self, mut v: Val) -> Val {
        while let Some(t) = self.to.get(v.0 as usize).copied().filter(|t| *t != v) {
            if let Some(next) = self.to.get(t.0 as usize).copied() {
                self.to[v.0 as usize] = next
            }
            v = t
        }
        v
    }

    pub fn set(&mut self, old: Val, new: Val) {
        let new = self.get(new);
        if new == old {
            return;
        }
        let from = self.to.len() as u32;
        self.to.extend((from..=old.0).map(Val));
        self.to[old.0 as usize] = new;
        self.n += 1
    }

    pub fn end(&mut self, f: &mut Func, b: Bb) {
        let mut end = std::mem::take(&mut f.block_mut(b).end);
        end.each_mut(|v| *v = self.get(*v));
        if let End::Tail(c) = end {
            f.calls[c as usize].args.iter_mut().for_each(|v| *v = self.get(*v))
        }
        f.block_mut(b).end = end
    }

    /// Uses the new values everywhere. Returns the number of replaced values.
    pub fn apply(mut self, f: &mut Func) -> usize {
        if self.n == 0 {
            return 0;
        }
        for i in &mut f.insts {
            let n = i.op.count();
            i.a[..n].iter_mut().for_each(|v| *v = self.get(*v))
        }
        f.calls.iter_mut().flat_map(|c| &mut c.args).for_each(|v| *v = self.get(*v));
        f.natives.iter_mut().flat_map(|c| &mut c.args).for_each(|v| *v = self.get(*v));
        for b in &mut f.blocks {
            b.end.each_mut(|v| *v = self.get(*v))
        }
        let moved: Vec<(Val, Val)> = f.names.keys().map(|v| (*v, self.get(*v))).filter(|m| m.0 != m.1).collect();
        for (old, new) in moved {
            if let Some(name) = f.names.remove(&old) {
                if !is_free(f.op(new)) {
                    f.names.entry(new).or_insert(name);
                }
            }
        }
        self.n
    }
}

/// Constants of any type and places on the stack or in the program, which cost nothing.
pub fn is_free(op: Op) -> bool {
    pretend_ssa::shape::is_free(op) || matches!(op, Op::Real(_) | Op::Wide(_))
}

/// Whether an operation without effects can still stop the program. It never moves to a place where it
/// did not run before, because a branch in front of it may be there for this reason.
pub fn may_fault(f: &Func, v: Val) -> bool {
    let i = f.inst(v);
    matches!(i.op, Op::DivU | Op::RemU | Op::DivS | Op::RemS) && by_may_fault(f, i.op, i.a[1])
}

/// The same for a division by this value.
pub fn by_may_fault(f: &Func, op: Op, by: Val) -> bool {
    // the smallest number divided by -1 does not fit
    let signed = matches!(op, Op::DivS | Op::RemS);
    f.con(by).is_none_or(|k| k == 0 || signed && k == f.ty(by).mask())
}

pub struct Tree {
    pub s: Shape,
    /// Every block after the one that dominates it, subtrees in one piece.
    pub walk: Vec<Bb>,
    enter: Vec<u32>,
    leave: Vec<u32>,
}

impl Tree {
    pub fn of(f: &Func) -> Tree {
        let s = Shape::of(f);
        let n = f.blocks.len();
        let mut kids: Vec<Vec<Bb>> = vec![vec![]; n];
        s.order[1..].iter().for_each(|b| kids[s.over[b.0 as usize].0 as usize].push(*b));
        let mut t = Tree { walk: vec![], enter: vec![0; n], leave: vec![0; n], s };
        let mut work = vec![(t.s.order[0], 0)];
        while let Some((b, i)) = work.last_mut() {
            if *i == 0 {
                t.enter[b.0 as usize] = t.walk.len() as u32;
                t.walk.push(*b)
            }
            match kids[b.0 as usize].get(*i) {
                Some(k) => {
                    *i += 1;
                    work.push((*k, 0))
                }
                None => {
                    t.leave[b.0 as usize] = t.walk.len() as u32;
                    work.pop();
                }
            }
        }
        t
    }

    /// Whether every way to `b` goes through `a`. Both are reached.
    pub fn over(&self, a: Bb, b: Bb) -> bool {
        let (x, y) = (a.0 as usize, b.0 as usize);
        self.enter[x] <= self.enter[y] && self.leave[y] <= self.leave[x]
    }
}

/// An edge by its number, without a list of all edges of a large switch.
pub fn edge(e: &End, n: usize) -> Option<&Edge> {
    match e {
        End::Jump(e) => Some(e).filter(|_| n == 0),
        End::If(_, a, b) => [a, b].get(n).copied(),
        End::Switch(_, all, other) => all.get(n).map(|x| &x.1).or(other.as_ref().filter(|_| n == all.len())),
        _ => None,
    }
}

pub fn edge_mut(e: &mut End, n: usize) -> Option<&mut Edge> {
    match e {
        End::Jump(e) => Some(e).filter(|_| n == 0),
        End::If(_, a, b) => [a, b].into_iter().nth(n),
        End::Switch(_, all, other) => {
            let last = all.len();
            all.get_mut(n).map(|x| &mut x.1).or(other.as_mut().filter(|_| n == last))
        }
        _ => None,
    }
}

/// The edges to each block: where they start, their number there, and their arguments.
pub fn into<'a>(f: &'a Func, s: &Shape) -> Vec<Vec<(Bb, u32, &'a [Val])>> {
    let mut all: Vec<Vec<(Bb, u32, &[Val])>> = vec![vec![]; f.blocks.len()];
    for b in &s.order {
        for (i, e) in f.edges(*b).into_iter().enumerate() {
            all[e.to.0 as usize].push((*b, i as u32, &e.args))
        }
    }
    all
}

/// Removes the parameters of blocks that are marked, and the values for them.
pub fn drop_params(f: &mut Func, gone: &[bool]) -> usize {
    let is = |v: &Val| gone.get(v.0 as usize) == Some(&true);
    let keep: Vec<Option<Vec<bool>>> = f
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (i > 0 && b.params.iter().any(is)).then(|| b.params.iter().map(|p| !is(p)).collect()))
        .collect();
    let cut = |list: &mut Vec<Val>, keep: &[bool]| {
        let mut all = keep.iter();
        list.retain(|_| all.next() != Some(&false))
    };
    let mut n = 0;
    for (b, keep) in f.blocks.iter_mut().zip(&keep) {
        if let Some(keep) = keep {
            n += keep.iter().filter(|k| !**k).count();
            cut(&mut b.params, keep)
        }
    }
    if n > 0 {
        for e in f.blocks.iter_mut().flat_map(|b| b.end.edges_mut()) {
            if let Some(keep) = &keep[e.to.0 as usize] {
                cut(&mut e.args, keep)
            }
        }
    }
    n
}

/// Removes the blocks that are never reached and numbers the others without gaps.
pub fn sweep(f: &mut Func) -> usize {
    let mut to = vec![u32::MAX; f.blocks.len()];
    let mut work = vec![Bb(0)];
    to[0] = 0;
    while let Some(b) = work.pop() {
        for e in f.block(b).end.edges() {
            if std::mem::replace(&mut to[e.to.0 as usize], 0) == u32::MAX {
                work.push(e.to)
            }
        }
    }
    let gone = to.iter().filter(|t| **t == u32::MAX).count();
    if gone == 0 {
        return 0;
    }
    to.iter_mut().filter(|t| **t == 0).enumerate().for_each(|(i, t)| *t = i as u32);
    let old = std::mem::take(&mut f.blocks);
    f.blocks = old.into_iter().zip(&to).filter(|b| *b.1 != u32::MAX).map(|b| b.0).collect();
    for b in &mut f.blocks {
        b.end.edges_mut().into_iter().for_each(|e| e.to = Bb(to[e.to.0 as usize]))
    }
    gone
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Root {
    None,
    Stack,
    Image,
    /// An address that is a plain number.
    Con,
    /// Memory from this [`Op::Alloc`].
    Area(Val),
}

/// An address as a fixed place, a value that varies, and a distance.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Addr {
    pub root: Root,
    pub var: Val,
    pub off: i64,
}

pub fn address(f: &Func, mut v: Val) -> Addr {
    let word = f.word();
    let mut off = 0i64;
    let done = |root, var, more: i64| Addr { root, var, off: signed(more as u64 & word.mask(), word) };
    let fixed = |v: Val| match f.op(v) {
        Op::Stack(n) => Some((Root::Stack, n)),
        Op::Image(n) => Some((Root::Image, n as i64)),
        Op::Con(n) => Some((Root::Con, n as i64)),
        Op::Alloc => Some((Root::Area(v), 0)),
        _ => None,
    };
    // a chain in a cycle of unreachable code has no end
    for _ in 0..32 {
        if let Some((root, n)) = fixed(v) {
            return done(root, Val::NONE, off.wrapping_add(n));
        }
        if f.op(v) != Op::Add {
            break;
        }
        let [a, b, _] = f.inst(v).a;
        match (fixed(a), fixed(b)) {
            (_, Some((Root::Con, n))) => (off, v) = (off.wrapping_add(n), a),
            (Some((Root::Con, n)), _) => (off, v) = (off.wrapping_add(n), b),
            (_, Some((root, n))) => return done(root, a, off.wrapping_add(n)),
            (Some((root, n)), _) => return done(root, b, off.wrapping_add(n)),
            _ => break,
        }
    }
    done(Root::None, v, off)
}

pub enum To {
    Same(Val),
    Is(Op, [Val; 3]),
}

pub fn is(op: Op, a: &[Val]) -> Option<To> {
    let mut list = [Val::NONE; 3];
    list[..a.len()].copy_from_slice(a);
    Some(To::Is(op, list))
}

/// A function while its instructions are visited in order.
pub struct Edit<'a> {
    pub f: &'a mut Func,
    /// The instructions of the current block so far.
    pub out: Vec<Val>,
    uses: Vec<u32>,
    cons: FxMap<(Ty, u64), Val>,
    from: u64,
}

/// More rewrites of one instruction than any chain of rules needs.
const MOST: usize = 24;

impl Edit<'_> {
    pub fn op(&self, v: Val) -> Op {
        self.f.op(v)
    }

    pub fn ty(&self, v: Val) -> Ty {
        self.f.ty(v)
    }

    pub fn con(&self, v: Val) -> Option<u64> {
        self.f.con(v)
    }

    /// Whether nothing but the current instruction uses it.
    pub fn once(&self, v: Val) -> bool {
        self.uses[v.0 as usize] <= 1
    }

    pub fn one(&self, v: Val, op: Op) -> Option<Val> {
        let i = self.f.inst(v);
        (i.op == op).then_some(i.a[0])
    }

    pub fn two(&self, v: Val, op: Op) -> Option<(Val, Val)> {
        let i = self.f.inst(v);
        (i.op == op).then_some((i.a[0], i.a[1]))
    }

    /// The first argument and the constant, if the value comes from this operation with a constant.
    pub fn with(&self, v: Val, op: Op) -> Option<(Val, u64)> {
        let (a, b) = self.two(v, op)?;
        Some((a, self.con(b)?))
    }

    pub fn may(&self, v: Val) -> u64 {
        bits(self.f, v).may()
    }

    pub fn positive(&self, v: Val) -> bool {
        self.may(v) >> (self.ty(v).bits() - 1) == 0
    }

    pub fn k(&mut self, ty: Ty, n: u64) -> Val {
        let n = n & ty.mask();
        if let Some(v) = self.cons.get(&(ty, n)) {
            return *v;
        }
        let v = self.add(Op::Con(n), ty, &[]);
        self.cons.insert((ty, n), v);
        v
    }

    pub fn add(&mut self, op: Op, ty: Ty, a: &[Val]) -> Val {
        let v = self.f.new_inst(op, ty, a, self.from);
        self.uses.push(0);
        a.iter().for_each(|a| self.uses[a.0 as usize] += 1);
        self.out.push(v);
        v
    }

    pub fn make(&mut self, op: Op, ty: Ty, a: &[Val]) -> Val {
        let (mut op, mut list, mut n) = (op, [Val::NONE; 3], a.len());
        list[..n].copy_from_slice(a);
        for _ in 0..MOST {
            match simple(self.f, op, ty, &list[..n]) {
                Some(Simple::Same(v)) => return v,
                Some(Simple::Con(k)) => {
                    let op = self.f.constant(ty, &k);
                    return self.add(op, ty, &[]);
                }
                Some(Simple::Inst(o, a)) => (op, list, n) = (o, a, o.count()),
                None => break,
            }
        }
        self.add(op, ty, &list[..n])
    }

    pub fn bin(&mut self, op: Op, a: Val, b: Val) -> Val {
        let ty = if op.is_compare() { Ty::I1 } else { self.ty(a) };
        self.make(op, ty, &[a, b])
    }

    pub fn bin_k(&mut self, op: Op, a: Val, k: u64) -> Val {
        let k = self.k(self.ty(a), k);
        self.bin(op, a, k)
    }

    pub fn un(&mut self, op: Op, a: Val) -> Val {
        self.make(op, self.ty(a), &[a])
    }

    /// The operation on a value and a constant, as the new form of the current instruction.
    pub fn is_k(&mut self, op: Op, a: Val, k: u64) -> Option<To> {
        let k = self.k(self.ty(a), k);
        is(op, &[a, k])
    }

    pub fn is_con(&self, n: u64) -> Option<To> {
        is(Op::Con(n), &[])
    }

    fn change(&mut self, v: Val, op: Op, a: [Val; 3]) {
        a[..op.count()].iter().for_each(|a| self.uses[a.0 as usize] += 1);
        self.release(v);
        let i = &mut self.f.insts[v.0 as usize];
        (i.op, i.a) = (op, a);
        if let Op::Con(k) = op {
            i.op = Op::Con(k & i.ty.mask())
        }
    }

    fn release(&mut self, v: Val) {
        let i = self.f.insts[v.0 as usize];
        for a in &i.a[..i.op.count()] {
            let u = &mut self.uses[a.0 as usize];
            *u = u.saturating_sub(1)
        }
    }
}

/// Applies the rule to every instruction until it has nothing to change, arguments before uses.
pub fn rewrite(f: &mut Func, rule: impl Fn(&mut Edit, Val) -> Option<To>) -> usize {
    let (n, new) = rewrite_from(f, |_| 0, rule);
    new.apply(f);
    n
}

/// The same for the instructions of each block from a number on. The replaced values are still in use.
pub fn rewrite_from(
    f: &mut Func,
    first: impl Fn(Bb) -> usize,
    rule: impl Fn(&mut Edit, Val) -> Option<To>,
) -> (usize, New) {
    let s = Shape::of(f);
    let mut new = New::of(f);
    let mut n = 0;
    let uses = uses(f, &s);
    let mut e = Edit { f, out: vec![], uses, cons: FxMap::default(), from: 0 };
    for b in &s.order {
        let first = first(*b);
        if first >= e.f.block(*b).insts.len() {
            continue;
        }
        e.cons.clear();
        let mut list = std::mem::take(&mut e.f.block_mut(*b).insts);
        let rest = list.split_off(first);
        e.out = list;
        e.out.reserve(rest.len());
        for v in rest {
            e.f.args_mut(v).iter_mut().for_each(|a| *a = new.get(*a));
            e.from = e.f.inst(v).from;
            let mut same = None;
            for _ in 0..MOST {
                let i = *e.f.inst(v);
                let next = match simple(e.f, i.op, i.ty, &i.a[..i.op.count()]) {
                    Some(Simple::Same(x)) => Some(To::Same(x)),
                    Some(Simple::Con(k)) => is(e.f.constant(i.ty, &k), &[]),
                    Some(Simple::Inst(op, a)) => Some(To::Is(op, a)),
                    None => rule(&mut e, v),
                };
                match next {
                    Some(To::Same(x)) => {
                        same = Some(x);
                        break;
                    }
                    Some(To::Is(op, a)) => e.change(v, op, a),
                    None => break,
                }
                n += 1
            }
            match same {
                Some(x) => {
                    e.uses[x.0 as usize] += e.uses[v.0 as usize];
                    e.release(v);
                    new.set(v, x);
                    n += 1
                }
                None => {
                    if let Op::Con(k) = e.op(v) {
                        e.cons.entry((e.f.ty(v), k)).or_insert(v);
                    }
                    e.out.push(v)
                }
            }
        }
        e.f.block_mut(*b).insts = std::mem::take(&mut e.out);
        new.end(e.f, *b)
    }
    (n, new)
}
