//! The first round of a loop that was written in front of it, with the start values put in. The loop
//! starts one round earlier when that round does exactly the same.

use crate::edit::{address, may_fault, Root, Tree};
use crate::memory::content;
use crate::places::{Hit, Places, What};
use crate::prove::{always, equal, never, Answer};
use crate::Settings;
use pretend_core::code::FxMap;
use pretend_ssa::shape::homes;
use pretend_ssa::{Bb, Edge, End, Func, Op, Space, Ty, Val, ENTRY};

const MOST_BLOCKS: usize = 16;
const MOST_SIZE: usize = 600;
/// Loads in front of the loop that are compared with one load of the round.
const MOST_LOADS: usize = 16;
const DEEP: u32 = 40;

pub fn run(f: &mut Func, s: &Settings) -> usize {
    let mut n = 0;
    let mut tree: Option<(Tree, Vec<Option<Bb>>)> = None;
    for head in f.ids().skip(1).collect::<Vec<Bb>>() {
        let (t, home) = tree.get_or_insert_with(|| (Tree::of(f), homes(f)));
        if f.block(head).params.is_empty() || !t.s.reached(head) {
            continue;
        }
        let size = f.insts.len();
        let Some(plan) = Round::find(f, t, head).and_then(|r| r.plan(f, t, home, s)) else {
            f.insts.truncate(size);
            continue;
        };
        for b in &mut f.blocks {
            b.insts.retain(|v| !plan.gone.contains(v))
        }
        let start = plan.start.iter().copied().filter(|v| v.0 as usize >= size).collect::<Vec<Val>>();
        let from = f.block_mut(plan.at);
        from.insts.extend(start);
        from.end = End::Jump(Edge { to: head, args: plan.start });
        tree = None;
        n += 1
    }
    n
}

/// A way out of the round, or of the code in front of the loop.
#[derive(Clone)]
struct Way {
    test: Val,
    /// The value of the test with which the round goes on.
    on: bool,
    out: Edge,
    at: Bb,
    /// Stores that come after it.
    later: usize,
    /// Loads that come before it.
    loads: usize,
}

struct Round {
    head: Bb,
    /// The blocks of the loop, one after the other.
    body: Vec<Bb>,
    next: Vec<Val>,
    /// The blocks in front of the loop, of which each is only reached from the one before.
    front: Vec<Bb>,
    first: Vec<Val>,
}

struct Plan {
    at: Bb,
    start: Vec<Val>,
    gone: Vec<Val>,
}

struct Part {
    ways: Vec<Way>,
    /// Loads with the number of stores after them.
    loads: Vec<(Val, usize)>,
    stores: Vec<(Val, Bb)>,
}

/// What happens in these blocks, which are followed by `last`. Nothing if there are calls or accesses
/// that have to stay as they are.
fn part(f: &Func, blocks: &[Bb], last: Bb) -> Option<Part> {
    let mut p = Part { ways: vec![], loads: vec![], stores: vec![] };
    for (i, b) in blocks.iter().enumerate() {
        for v in &f.block(*b).insts {
            match f.op(*v) {
                Op::Load(m) if !m.hard => p.loads.push((*v, p.stores.len())),
                Op::Store(m) if !m.hard => p.stores.push((*v, *b)),
                _ if f.is_pure(*v) => {}
                _ => return None,
            }
        }
        let to = blocks.get(i + 1).copied().unwrap_or(last);
        match &f.block(*b).end {
            End::Jump(e) if e.to == to => {}
            End::If(c, x, y) if (x.to == to) != (y.to == to) => {
                let on = x.to == to;
                let out = if on { y.clone() } else { x.clone() };
                p.ways.push(Way { test: *c, on, out, at: *b, later: p.stores.len(), loads: p.loads.len() })
            }
            _ => return None,
        }
    }
    let stores = p.stores.len();
    p.loads.iter_mut().for_each(|l| l.1 = stores - l.1);
    p.ways.iter_mut().for_each(|w| w.later = stores - w.later);
    Some(p)
}

impl Part {
    /// Whether the memory that `v` loads from `at` is there before this way out is taken.
    fn reads_before(&self, f: &Func, trial: &Trial, v: Val, at: Val, way: &Way) -> bool {
        let a = address(f, at);
        if a.var == Val::NONE && matches!(a.root, Root::Stack | Root::Image) {
            return true;
        }
        let space = |v: Val| match f.op(v) {
            Op::Load(m) | Op::Store(m) => Some(m.space),
            _ => None,
        };
        let covers = |x: &Val| space(*x) == space(v) && f.ty(*x).bytes() >= f.ty(v).bytes();
        let loads = self.loads[..way.loads].iter().rev().map(|l| l.0).filter(covers).take(MOST_LOADS);
        let stores = self.stores[..self.stores.len() - way.later].iter().rev().map(|s| s.0).filter(covers);
        loads.chain(stores.take(MOST_LOADS)).any(|x| trial.same(f, at, f.inst(x).a[0]))
    }
}

fn args_to(end: &End, to: Bb) -> Option<Vec<Val>> {
    match end {
        End::Jump(e) if e.to == to => Some(e.args.clone()),
        End::If(_, x, y) if (x.to == to) != (y.to == to) => {
            Some(if x.to == to { x.args.clone() } else { y.args.clone() })
        }
        _ => None,
    }
}

impl Round {
    fn find(f: &Func, t: &Tree, head: Bb) -> Option<Round> {
        let before = &t.s.before[head.0 as usize];
        let [x, y] = before[..] else { return None };
        let (from, back) = if t.over(head, x) { (y, x) } else { (x, y) };
        if head == ENTRY || t.over(head, from) || !t.over(head, back) {
            return None;
        }
        let chain = |last: Bb, first: Bb| {
            let mut all = vec![last];
            while let Some(b) = all.last().copied().filter(|b| *b != first && all.len() < MOST_BLOCKS) {
                match t.s.before[b.0 as usize][..] {
                    [p] if f.block(b).params.is_empty() => all.push(p),
                    _ => break,
                }
            }
            all.reverse();
            all
        };
        let body = chain(back, head);
        if body[0] != head || body.iter().map(|b| f.block(*b).insts.len()).sum::<usize>() > MOST_SIZE {
            return None;
        }
        let (next, first) = (args_to(&f.block(back).end, head)?, args_to(&f.block(from).end, head)?);
        let mut front = chain(from, ENTRY);
        // code in front of the round may do anything
        while part(f, &front, head).is_none() {
            front.remove(0);
            if front.is_empty() {
                return None;
            }
        }
        Some(Round { head, body, next, front, first })
    }

    fn plan(&self, f: &mut Func, t: &Tree, home: &[Option<Bb>], s: &Settings) -> Option<Plan> {
        // the first round may only have the result of an operation that would stop the program there
        if self.body.iter().flat_map(|b| &f.block(*b).insts).any(|v| may_fault(f, *v)) {
            return None;
        }
        let (body, front) = (part(f, &self.body, self.head)?, part(f, &self.front, self.head)?);
        if front.ways.is_empty() && front.stores.is_empty() || front.stores.len() < body.stores.len() {
            return None;
        }
        let stores = &front.stores[front.stores.len() - body.stores.len()..];
        let mut trial = Trial { s, round: self, home, start: FxMap::default(), now: FxMap::default() };
        // the start values that lead to the values with which the loop is entered now
        for (e, p) in self.next.iter().zip(&self.first) {
            trial.bind(f, *e, *p, DEEP)
        }
        for w in &front.ways {
            // behind a comparison the constant took the place of the value
            let i = *f.inst(w.test);
            let same = if w.on { Op::Eq } else { Op::Ne };
            for (e, p) in self.next.iter().zip(&self.first).filter(|_| i.op == same) {
                if f.con(*p).is_some() && f.con(*p) == f.con(i.a[1]) && f.ty(*p) == f.ty(i.a[1]) {
                    trial.bind(f, *e, i.a[0], DEEP)
                }
            }
        }
        for (e, p) in body.ways.iter().rev().zip(front.ways.iter().rev()) {
            trial.bind(f, e.test, p.test, DEEP)
        }
        for (e, p) in body.stores.iter().zip(stores) {
            let (a, b) = (f.inst(e.0).a, f.inst(p.0).a);
            trial.bind(f, a[0], b[0], DEEP);
            trial.bind(f, a[1], b[1], DEEP)
        }
        let mut start: Vec<Val> =
            f.block(self.head).params.iter().map(|p| trial.start.get(p).copied()).collect::<Option<_>>()?;
        for v in &mut start {
            // the old one may be in a block that goes away
            if let Some(k) = f.con(*v) {
                *v = f.new_inst(Op::Con(k), f.ty(*v), &[], 0)
            }
        }
        trial.now = f.block(self.head).params.iter().copied().zip(start.iter().copied()).collect();
        // the address of each load, and the load in front with the same result
        let mut found: Vec<(Val, Option<usize>)> = vec![];
        for (v, later) in &body.loads {
            let i = *f.inst(*v);
            let at = trial.copy(f, i.a[0], DEEP)?;
            let near = front.loads.iter().enumerate().rev();
            let near = near.filter(|(_, l)| l.1 == *later && f.op(l.0) == i.op && f.ty(l.0) == i.ty);
            let there = near.take(MOST_LOADS).find(|(_, l)| trial.same(f, at, f.inst(l.0).a[0])).map(|x| x.0);
            let known = match there {
                Some(n) => front.loads[n].0,
                None if matches!(i.op, Op::Load(m) if m.space == Space::Flat) => {
                    let k = content(f, s, at, i.ty)?;
                    f.new_inst(k, i.ty, &[], i.from)
                }
                None => return None,
            };
            found.push((at, there));
            trial.now.insert(*v, known);
        }
        for (e, p) in body.stores.iter().zip(stores) {
            let (a, b) = (*f.inst(e.0), *f.inst(p.0));
            if a.op != b.op || f.ty(a.a[1]) != f.ty(b.a[1]) {
                return None;
            }
            for (x, y) in a.a.iter().zip(&b.a).take(a.op.count()) {
                let x = trial.copy(f, *x, DEEP)?;
                if !trial.same(f, x, *y) {
                    return None;
                }
            }
        }
        let mut tests = vec![];
        for w in &body.ways {
            let test = trial.copy(f, w.test, DEEP)?;
            let yes = |a: Answer| matches!(a, Answer::Yes(_));
            if yes(if w.on { always(f, test, 0) } else { never(f, test, 0) }) {
                continue;
            }
            if yes(if w.on { never(f, test, 0) } else { always(f, test, 0) }) {
                return None;
            }
            tests.push((w, test))
        }
        let from = front.ways.len().checked_sub(tests.len())?;
        let ways = &front.ways[from..];
        if ways.is_empty() && stores.is_empty() {
            return None;
        }
        // the way out in front may be there because nothing can be loaded otherwise
        for (n, (at, there)) in found.iter().enumerate() {
            let after = tests.iter().filter(|t| t.0.loads > n).count();
            let (Some(first), Some(there)) = (ways.get(ways.len() - after), there) else { continue };
            if *there >= first.loads && !front.reads_before(f, &trial, body.loads[n].0, *at, first) {
                return None;
            }
        }
        let mut facts = vec![];
        for ((w, test), p) in tests.iter().zip(ways) {
            let mut other = p.test;
            if w.on != p.on {
                other = f.new_inst(Op::Not, Ty::I1, &[other], 0)
            }
            if !trial.same(f, *test, other) || w.out.to != p.out.to || w.later != p.later {
                return None;
            }
            for (x, y) in w.out.args.iter().zip(&p.out.args) {
                let x = trial.copy(f, *x, DEEP)?;
                if !trial.same(f, x, *y) {
                    return None;
                }
            }
            facts.push(if p.on { p.test } else { f.new_inst(Op::Not, Ty::I1, &[p.test], 0) })
        }
        for (e, p) in self.next.iter().zip(&self.first) {
            let e = trial.copy(f, *e, DEEP)?;
            if trial.same(f, e, *p) {
                continue;
            }
            // what the tests say may be needed for it
            let mut bit = f.new_inst(Op::Eq, Ty::I1, &[e, *p], 0);
            for x in &facts {
                let not = f.new_inst(Op::Not, Ty::I1, &[*x], 0);
                bit = f.new_inst(Op::Or, Ty::I1, &[bit, not], 0)
            }
            if !f.ty(*p).is_int() || !matches!(always(f, bit, 0), Answer::Yes(_)) {
                return None;
            }
        }
        // everything from the first part of the round on goes away
        let place = |b: Bb| self.front.iter().position(|x| *x == b).unwrap_or(0);
        let at = ways.iter().map(|w| place(w.at)).chain(stores.iter().map(|s| place(s.1))).min()?;
        let rest = &self.front[at..];
        let mut later = front.stores.iter().filter(|s| rest[1..].contains(&s.1));
        if front.ways.iter().filter(|w| rest.contains(&w.at)).count() != ways.len()
            || !later.all(|s| stores.contains(s))
        {
            return None;
        }
        let at = rest[0];
        let there = |v: Val| home.get(v.0 as usize).map_or(true, |h| h.is_some_and(|h| t.over(h, at)));
        if !start.iter().all(|v| there(*v)) {
            return None;
        }
        // values that the rest of the function takes from there
        let lost = |v: Val| home.get(v.0 as usize).copied().flatten().is_some_and(|h| rest[1..].contains(&h));
        for b in t.s.order.iter().filter(|b| !rest.contains(b)) {
            let x = f.block(*b);
            let mut bad = x.insts.iter().flat_map(|v| f.args(*v)).any(|v| lost(*v));
            x.end.each(|v| bad |= lost(v));
            if let End::Tail(c) = x.end {
                bad |= f.calls[c as usize].args.iter().any(|v| lost(*v))
            }
            if bad {
                return None;
            }
        }
        let stores: Vec<Val> = stores.iter().map(|s| s.0).collect();
        if self.passed(f, t, s, rest, &stores, &start) {
            return None;
        }
        Some(Plan { at, start, gone: stores })
    }

    /// Whether a load that stays in front of the loop may see one of the stores that move behind it.
    fn passed(&self, f: &Func, t: &Tree, s: &Settings, rest: &[Bb], gone: &[Val], start: &[Val]) -> bool {
        let own = &f.block(rest[0]).insts;
        let Some(first) = own.iter().position(|v| gone.contains(v)) else { return false };
        let loads: Vec<Val> = own[first..].iter().copied().filter(|v| matches!(f.op(*v), Op::Load(_))).collect();
        if loads.is_empty() {
            return false;
        }
        let mut used: FxMap<Val, ()> = start.iter().map(|v| (*v, ())).collect();
        for b in t.s.order.iter().filter(|b| !rest.contains(b)) {
            let x = f.block(*b);
            x.insts.iter().flat_map(|v| f.args(*v)).for_each(|v| _ = used.insert(*v, ()));
            x.end.each(|v| _ = used.insert(v, ()));
            if let End::Tail(c) = x.end {
                f.calls[c as usize].args.iter().for_each(|v| _ = used.insert(*v, ()))
            }
        }
        for v in own.iter().rev().filter(|v| !gone.contains(v)) {
            let stays = !matches!(f.op(*v), Op::Load(_)) && !f.is_pure(*v);
            if stays || used.contains_key(v) {
                f.args(*v).iter().for_each(|a| _ = used.insert(*a, ()))
            }
        }
        if !loads.iter().any(|v| used.contains_key(v)) {
            return false;
        }
        let p = Places::of(f, s);
        let events = &p.events[rest[0].0 as usize];
        events.iter().filter(|e| loads.contains(&e.v) && used.contains_key(&e.v)).any(|e| {
            let What::Load(place, _) = &e.what else { return true };
            let mut before = events.iter().filter(|x| x.at < e.at && gone.contains(&x.v));
            before.any(|x| x.writes(f, place, &p.derived, x.leaked | e.leaked) != Hit::No)
        })
    }
}

struct Trial<'a> {
    s: &'a Settings,
    round: &'a Round,
    home: &'a [Option<Bb>],
    start: FxMap<Val, Val>,
    /// The values of the round for these start values.
    now: FxMap<Val, Val>,
}

impl Trial<'_> {
    fn inside(&self, v: Val) -> bool {
        self.home.get(v.0 as usize).copied().flatten().is_some_and(|b| self.round.body.contains(&b))
    }

    fn same(&self, f: &Func, a: Val, b: Val) -> bool {
        a == b
            || f.ty(a) == f.ty(b)
                && f.ty(a).is_int()
                && !self.s.brake.on()
                && matches!(equal(f, a, b, 0), Answer::Yes(_))
    }

    fn copy(&mut self, f: &mut Func, v: Val, deep: u32) -> Option<Val> {
        if let Some(x) = self.now.get(&v) {
            return Some(*x);
        }
        if !self.inside(v) {
            return Some(v);
        }
        let mut i = *f.inst(v);
        if !f.is_pure(v) || deep == 0 {
            return None;
        }
        for a in &mut i.a[..i.op.count()] {
            *a = self.copy(f, *a, deep - 1)?
        }
        let x = f.new_inst(i.op, i.ty, &i.a[..i.op.count()], i.from);
        self.now.insert(v, x);
        Some(x)
    }

    /// Finds start values with which `e` from the round is likely to be `p`.
    fn bind(&mut self, f: &mut Func, e: Val, p: Val, deep: u32) {
        if deep == 0 || !self.inside(e) || f.ty(e) != f.ty(p) {
            return;
        }
        if f.block(self.round.head).params.contains(&e) {
            self.start.entry(e).or_insert(p);
            return;
        }
        let i = *f.inst(e);
        if let Some(k) = f.con(p) {
            if let Some((x, k)) = undone(f, e, k) {
                let k = f.new_inst(Op::Con(k & f.ty(x).mask()), f.ty(x), &[], i.from);
                self.bind(f, x, k, deep - 1)
            }
            return;
        }
        let j = *f.inst(p);
        if i.op != j.op {
            return;
        }
        let n = i.op.count();
        let mut other = j.a;
        if i.op.commutes() {
            let fit = |a: Val, b: Val| self.likeness(f, a, b, 4);
            if fit(i.a[0], j.a[1]) + fit(i.a[1], j.a[0]) > fit(i.a[0], j.a[0]) + fit(i.a[1], j.a[1]) {
                other.swap(0, 1)
            }
        }
        for (a, b) in i.a.iter().zip(&other).take(n) {
            self.bind(f, *a, *b, deep - 1)
        }
    }

    fn likeness(&self, f: &Func, e: Val, p: Val, deep: u32) -> i32 {
        if f.ty(e) != f.ty(p) {
            return -4;
        }
        if e == p {
            return 6;
        }
        let (i, j) = (f.inst(e), f.inst(p));
        match (f.con(e), f.con(p)) {
            (Some(a), Some(b)) => return if a == b { 4 } else { -4 },
            (None, Some(_)) => return if self.inside(e) && undone(f, e, 0).is_some() { 1 } else { 0 },
            (Some(_), None) => return -4,
            _ => {}
        }
        if f.block(self.round.head).params.contains(&e) {
            return 1;
        }
        if i.op != j.op {
            return -2;
        }
        let parts = i.a.iter().zip(&j.a).take(if deep == 0 { 0 } else { i.op.count() });
        2 + parts.map(|(a, b)| self.likeness(f, *a, *b, deep - 1)).sum::<i32>()
    }
}

/// The value and the number it has to be for the result to be `k`.
fn undone(f: &Func, v: Val, k: u64) -> Option<(Val, u64)> {
    let i = f.inst(v);
    let (w, m) = (i.ty.bits() as u64, i.ty.mask());
    let by = (i.op.count() == 2).then(|| f.con(i.a[1])).flatten();
    let turned = |n: u64| {
        let n = n % w;
        if n == 0 {
            k
        } else {
            (k << n | (k & m) >> (w - n)) & m
        }
    };
    Some(match (i.op, by) {
        (Op::Add, Some(n)) => (i.a[0], k.wrapping_sub(n)),
        (Op::Sub, Some(n)) => (i.a[0], k.wrapping_add(n)),
        (Op::Xor, Some(n)) => (i.a[0], k ^ n),
        (Op::Mul, Some(n)) if n & 1 == 1 => {
            // each round doubles the correct bits of the inverse
            let inverse = (0..6).fold(n, |x, _| x.wrapping_mul(2u64.wrapping_sub(n.wrapping_mul(x))));
            (i.a[0], k.wrapping_mul(inverse))
        }
        (Op::Rol, Some(n)) => (i.a[0], turned(w - n % w)),
        (Op::Ror, Some(n)) => (i.a[0], turned(n)),
        (Op::Sub, None) if f.con(i.a[0]).is_some() => (i.a[1], f.con(i.a[0])?.wrapping_sub(k)),
        (Op::Not, _) => (i.a[0], !k),
        (Op::Neg, _) => (i.a[0], k.wrapping_neg()),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretend_ssa::eval::{self, word, Outside, W};
    use pretend_ssa::{check::check, text, Call, Mem, Native};

    /// Memory that starts at 0x1000.
    struct Memory;

    impl Outside for Memory {
        fn stack(&self) -> u64 {
            0x10_0000
        }

        fn load(&mut self, _: Mem, at: u64, to: &mut [u8]) -> Result<(), String> {
            to.fill((at >> 3) as u8);
            (at >= 0x1000).then_some(()).ok_or(format!("nothing is at {at:#x}"))
        }

        fn store(&mut self, _: Mem, _: u64, _: &[u8]) -> Result<(), String> {
            Ok(())
        }

        fn call(&mut self, _: &Func, _: &Call, _: &[W]) -> Result<Vec<W>, String> {
            Ok(vec![])
        }

        fn native(&mut self, _: &Func, _: &Native, _: &[W]) -> Result<Vec<W>, String> {
            Ok(vec![])
        }
    }

    /// The sum of a list. The loop loads a number before it looks whether one is left, the code in front of it
    /// does so before or after.
    #[test]
    fn a_load_stays_behind_the_test_in_front_of_it() {
        let load = "  v4: i64 = load v0\n";
        for (before, behind, turned) in [(load, "", 1), ("", load, 0)] {
            let old = text::parse(&format!(
                "func 0x1000 64 ?
abi (rcx: i64, rdx: i64) -> (rax: i64) keeps f0e8 ffc0
b0(v0: i64, v1: i64)
  v2: i64 = con 0x0
  v3: i1 = eq v1 v2
{before}  if v3 b4(v2) b1()
b1()
{behind}  v5: i64 = con 0x8
  v6: i64 = add v0 v5
  v7: i64 = con 0xffffffffffffffff
  v8: i64 = add v1 v7
  v9: i64 = add v2 v4
  jump b2(v6, v8, v9)
b2(v10: i64, v11: i64, v12: i64)
  v13: i64 = load v10
  v14: i64 = con 0x0
  v15: i1 = eq v11 v14
  if v15 b4(v12) b3()
b3()
  v16: i64 = con 0x8
  v17: i64 = add v10 v16
  v18: i64 = con 0xffffffffffffffff
  v19: i64 = add v11 v18
  v20: i64 = add v12 v13
  jump b2(v17, v19, v20)
b4(v21: i64)
  ret v21
"
            ))
            .unwrap();
            let mut new = old.clone();
            assert_eq!(run(&mut new, &Settings::default()), turned);
            assert_eq!(check(&new), Vec::<String>::new());
            for (at, n) in [(0, 0), (0x2000, 0), (0x2000, 5)] {
                let go = |f: &Func| eval::run(f, &[word(at), word(n)], &mut Memory, 1000);
                assert_eq!(go(&old), go(&new), "{at:#x} {n}")
            }
        }
    }

    /// The first round has the number from memory that keeps its value already.
    #[test]
    fn a_segment_is_not_the_memory_with_known_content() {
        for (space, turned) in [("", 1), (".fs", 0)] {
            let mut f = text::parse(&format!(
                "func 0x1000 64 ?
abi (rcx: i32) -> (rax: i32) keeps f0e8 ffc0
b0(v0: i32)
  v1: i32 = con 0x0
  v2: i1 = eq v0 v1
  if v2 b4() b1()
b1()
  v3: i32 = con 0x5
  v4: i32 = add v0 v3
  jump b2(v4)
b2(v5: i32)
  v6: i64 = con 0x2000
  v7: i32 = load{space} v6
  v8: i32 = con 0x0
  v9: i1 = eq v5 v8
  if v9 b4() b3()
b3()
  v10: i32 = add v5 v7
  jump b2(v10)
b4()
  ret v1
"
            ))
            .unwrap();
            let set = Settings { fixed: vec![(0x2000, vec![5, 0, 0, 0])], ..Settings::default() };
            assert_eq!(run(&mut f, &set), turned, "{space}");
            assert_eq!(check(&f), Vec::<String>::new())
        }
    }
}
