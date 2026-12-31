//! Equal ends of blocks exist once. Compilers and interpreters repeat them, and a loop whose test was
//! copied in front of it gets its single test back. What differs becomes a block parameter.

use crate::edit::{is_free, may_fault};
use crate::flow;
use crate::Settings;
use pretend_core::code::FxMap;
use pretend_ssa::shape::{homes, uses, Shape};
use pretend_ssa::{Bb, Call, Edge, End, Func, Op, To, Val, ENTRY};

pub fn run(f: &mut Func, s: &Settings) -> usize {
    let mut n = 0;
    // blocks before equal ones are equal after these were merged
    for _ in 0..16 {
        let more = merge(f);
        if more == 0 {
            break;
        }
        n += more + flow::run(f, s)
    }
    n
}

/// Blocks that are compared with one after they were sorted by what they do last.
const NEAR: usize = 32;
const LONG: usize = 4096;

struct Look<'a> {
    f: &'a Func,
    uses: Vec<u32>,
    home: Vec<Option<Bb>>,
    gets: FxMap<Val, Vec<Val>>,
    /// For each division the number of fixed instructions behind it in its block.
    behind: FxMap<Val, u32>,
    divisions: FxMap<Bb, Vec<Val>>,
}

struct Tail {
    /// In the order they were found, users before arguments.
    pairs: Vec<(Val, Val)>,
    effects: usize,
}

fn merge(f: &mut Func) -> usize {
    let s = Shape::of(f);
    let mut l = Look {
        f,
        uses: uses(f, &s),
        home: homes(f),
        gets: FxMap::default(),
        behind: FxMap::default(),
        divisions: FxMap::default(),
    };
    for b in &s.order {
        for v in &f.block(*b).insts {
            if let Op::Get(_) = f.op(*v) {
                l.gets.entry(f.inst(*v).a[0]).or_default().push(*v)
            }
        }
        let mut n = 0;
        for v in f.block(*b).insts.iter().rev() {
            if matches!(f.op(*v), Op::DivU | Op::DivS | Op::RemU | Op::RemS) {
                l.behind.insert(*v, n);
                l.divisions.entry(*b).or_default().push(*v)
            }
            n += is_fixed(f, *v) as u32
        }
    }
    let mut groups: FxMap<Vec<u64>, usize> = FxMap::default();
    let mut all: Vec<Vec<(Vec<u64>, Bb)>> = vec![];
    for b in s.order.iter().filter(|b| **b != ENTRY || f.blocks.len() > 1) {
        let Some(kind) = kind(f, &f.block(*b).end) else { continue };
        let n = all.len();
        let i = *groups.entry(kind).or_insert(n);
        if i == n {
            all.push(vec![])
        }
        all[i].push((l.last(*b), *b))
    }
    let mut jobs = vec![];
    for mut list in all.into_iter().filter(|l| l.len() > 1) {
        list.sort_by(|a, b| a.0.cmp(&b.0).then(s.place[a.1 .0 as usize].cmp(&s.place[b.1 .0 as usize])));
        let mut list: Vec<Bb> = list.into_iter().map(|x| x.1).collect();
        while list.len() > 1 {
            let first = list.remove(0);
            let near = &list[..list.len().min(NEAR)];
            let Some(tail) = near.iter().find_map(|b| l.common(first, *b, usize::MAX)) else { continue };
            let mut others = vec![];
            for b in near {
                if let Some(t) = l.common(first, *b, tail.effects) {
                    if t.pairs.len() == tail.pairs.len() && t.pairs.iter().zip(&tail.pairs).all(|(a, b)| a.0 == b.0) {
                        others.push((*b, t))
                    }
                }
            }
            list.retain(|b| others.iter().all(|o| o.0 != *b));
            if !others.is_empty() {
                jobs.push((first, others))
            }
        }
    }
    let n = jobs.len();
    jobs.into_iter().for_each(|(b, others)| join(f, b, others));
    n
}

/// What has to be the same for two ends, apart from the values.
fn kind(f: &Func, e: &End) -> Option<Vec<u64>> {
    let mut k: Vec<u64> = vec![match e {
        End::Jump(_) => 0,
        End::If(..) => 1,
        End::Switch(_, _, None) => 2,
        End::Switch(..) => 3,
        End::Ret(_) => 4,
        End::Tail(_) => 5,
        End::Stop => 6,
        End::Open | End::Lost(..) => return None,
    }];
    k.extend(e.edges().iter().map(|e| e.to.0 as u64));
    match e {
        End::Switch(v, all, _) => {
            k.push(f.ty(*v).bits() as u64);
            k.extend(all.iter().map(|x| x.0))
        }
        End::Tail(c) => k.extend(call(&f.calls[*c as usize])),
        _ => {}
    }
    Some(k)
}

fn call(c: &Call) -> [u64; 3] {
    match c.to {
        To::Code(at) => [0, at, c.args.len() as u64],
        To::Import(at) => [1, at, c.args.len() as u64],
        To::Value => [2, 0, c.args.len() as u64],
    }
}

/// Whether a division that can stop the program must not move in front of it: others see that it was done,
/// or it may be a call that does not come back for such a divisor.
fn is_fixed(f: &Func, v: Val) -> bool {
    let e = f.effects(v);
    e.writes || e.stops || e.state || matches!(f.op(v), Op::Call(_) | Op::Native(_))
}

fn alike_calls(a: &Call, b: &Call) -> bool {
    a.to == b.to && a.abi == b.abi && a.sp == b.sp && a.effects == b.effects && a.args.len() == b.args.len()
}

/// The values that the end of a block uses, in a fixed order.
fn ends(f: &Func, b: Bb) -> Vec<Val> {
    let mut all = vec![];
    let end = &f.block(b).end;
    end.each(|v| all.push(v));
    if let End::Tail(c) = end {
        all.extend(&f.calls[*c as usize].args)
    }
    all
}

impl Look<'_> {
    fn effects(&self, b: Bb) -> impl Iterator<Item = Val> + '_ {
        let is = |v: &Val| !self.f.is_pure(*v) && !matches!(self.f.op(*v), Op::Get(_));
        self.f.block(b).insts.iter().rev().copied().filter(is)
    }

    /// A short description of the last things that a block does.
    fn last(&self, b: Bb) -> Vec<u64> {
        let mut k = vec![];
        for v in self.effects(b).take(4) {
            let i = self.f.inst(v);
            k.push(i.ty as u64);
            match i.op {
                Op::Load(m) => k.extend([1, m.space as u64]),
                Op::Store(m) => k.extend([2, m.space as u64]),
                Op::Call(c) => k.extend(call(&self.f.calls[c as usize])),
                Op::Native(n) => {
                    let code = &self.f.natives[n as usize].code;
                    k.push(4 + code.len() as u64);
                    k.extend(code.iter().map(|b| *b as u64))
                }
                _ => {}
            }
        }
        k
    }

    fn alike(&self, a: Val, b: Val) -> bool {
        a == b || is_free(self.f.op(a)) && self.f.op(a) == self.f.op(b) && self.f.ty(a) == self.f.ty(b)
    }

    /// The common end of two blocks, if it is worth a block of its own.
    fn common(&self, a: Bb, b: Bb, most: usize) -> Option<Tail> {
        let f = self.f;
        let size = |b: Bb| f.block(b).insts.iter().filter(|v| !is_free(f.op(**v))).count();
        let mut m = Match {
            l: self,
            a,
            b,
            open: vec![],
            used: FxMap::default(),
            pairs: vec![],
            real: 0,
            size: (size(a), size(b)),
            fixed: 0,
            risks: vec![],
        };
        let (x, y) = (ends(f, a), ends(f, b));
        if x.len() != y.len() {
            return None;
        }
        for (x, y) in x.into_iter().zip(y) {
            if f.ty(x) != f.ty(y) {
                return None;
            }
            m.need(x, y)
        }
        let mut best = None;
        let (mut left, mut right) = (self.effects(a), self.effects(b));
        let mut effects = 0;
        loop {
            m.pure();
            if most == usize::MAX && m.worth() {
                best = Some((m.pairs.len(), effects))
            }
            let (Some(x), Some(y)) = (left.next(), right.next()) else { break };
            if effects == most || m.pairs.len() > LONG || !m.effect(x, y) {
                break;
            }
            effects += 1
        }
        let (n, effects) = if most == usize::MAX { best? } else { (m.pairs.len(), effects) };
        m.pairs.truncate(n);
        Some(Tail { pairs: m.pairs, effects })
    }
}

struct Match<'a> {
    l: &'a Look<'a>,
    a: Bb,
    b: Bb,
    /// Pairs that the common end needs and that are not in it.
    open: Vec<(Val, Val)>,
    used: FxMap<Val, u32>,
    pairs: Vec<(Val, Val)>,
    /// Pairs that a reader counts.
    real: usize,
    /// Instructions of both blocks without constants.
    size: (usize, usize),
    /// Fixed instructions in the common end.
    fixed: u32,
    /// Divisions in the common end that can stop the program, as in [`Look::behind`] for both blocks.
    risks: Vec<(u32, u32)>,
}

/// Whether a division of the second block still has everything in front of it that it had there. The common
/// end has the order of the first block.
fn stays_behind((first, second): (u32, u32), fixed: u32) -> bool {
    first.min(fixed) <= second
}

impl Match<'_> {
    fn need(&mut self, x: Val, y: Val) {
        *self.used.entry(x).or_default() += 1;
        // the counts of both sides are kept apart by the block of the value
        if x != y {
            *self.used.entry(y).or_default() += 1
        }
        if !self.open.contains(&(x, y)) {
            self.open.push((x, y))
        }
    }

    fn free(&self, x: Val, y: Val) -> bool {
        let all = |v: Val| self.used.get(&v).copied().unwrap_or(0) == self.l.uses[v.0 as usize];
        let home = |v: Val, b: Bb| self.l.home[v.0 as usize] == Some(b);
        let other = |p: &(Val, Val)| *p != (x, y) && [p.0, p.1].iter().any(|v| *v == x || *v == y);
        home(x, self.a) && home(y, self.b) && all(x) && all(y) && !self.open.iter().any(other)
    }

    fn add(&mut self, x: Val, y: Val) {
        self.open.retain(|p| *p != (x, y));
        self.pairs.push((x, y));
        // conversions and parts of registers move to where a value comes from
        let moves = matches!(self.l.f.op(x), Op::Get(_) | Op::Trunc | Op::Zext | Op::Sext | Op::Lane(_) | Op::Put(_));
        self.real += !moves as usize
    }

    fn args(&mut self, x: Val, y: Val) {
        let f = self.l.f;
        for (a, b) in f.args(x).to_vec().into_iter().zip(f.args(y).to_vec()) {
            self.need(a, b)
        }
    }

    fn types(&self, x: Val, y: Val) -> bool {
        let f = self.l.f;
        let (a, b) = (f.args(x), f.args(y));
        f.ty(x) == f.ty(y) && a.len() == b.len() && a.iter().zip(b).all(|(a, b)| f.ty(*a) == f.ty(*b))
    }

    /// Takes in every pair of equal calculations that only the common end needs.
    fn pure(&mut self) {
        let f = self.l.f;
        let mut i = 0;
        while let Some((x, y)) = self.open.get(i).copied() {
            let op = f.op(x);
            let fits = op == f.op(y) && f.is_pure(x) && f.is_pure(y) && !is_free(op) && !matches!(op, Op::Wide(_));
            let risk = self.risk(x, y);
            let fits = fits && risk.is_none_or(|r| stays_behind(r, self.fixed));
            if fits && x != y && self.types(x, y) && self.free(x, y) && self.pairs.len() <= LONG {
                self.risks.extend(risk);
                self.add(x, y);
                self.args(x, y);
                i = 0
            } else {
                i += 1
            }
        }
    }

    fn risk(&self, x: Val, y: Val) -> Option<(u32, u32)> {
        let behind = |v: Val| self.l.behind.get(&v).copied();
        behind(x).zip(behind(y)).filter(|_| may_fault(self.l.f, y))
    }

    /// Whether a division right behind the next fixed instruction is not in the common end. It would be done
    /// before that instruction, with the rest of its block.
    fn is_left(&self, b: Bb) -> bool {
        let mut all = self.l.divisions.get(&b).into_iter().flatten();
        all.any(|v| {
            let is_next = self.l.behind.get(v) == Some(&self.fixed) && may_fault(self.l.f, *v);
            is_next && !self.pairs.iter().any(|p| p.0 == *v || p.1 == *v)
        })
    }

    fn effect(&mut self, x: Val, y: Val) -> bool {
        let f = self.l.f;
        let fits = match (f.op(x), f.op(y)) {
            (Op::Load(a), Op::Load(b)) | (Op::Store(a), Op::Store(b)) => a == b && !a.hard,
            (Op::Call(a), Op::Call(b)) => alike_calls(&f.calls[a as usize], &f.calls[b as usize]),
            (Op::Native(a), Op::Native(b)) => {
                let (a, b) = (&f.natives[a as usize], &f.natives[b as usize]);
                a.code == b.code && a.ins == b.ins && a.outs == b.outs && a.effects == b.effects
            }
            _ => false,
        };
        let fixed = self.fixed + is_fixed(f, x) as u32;
        if !fits || x == y || !self.types(x, y) || !self.risks.iter().all(|r| stays_behind(*r, fixed)) {
            return false;
        }
        if fixed > self.fixed && (self.is_left(self.a) || self.is_left(self.b)) {
            return false;
        }
        if let Op::Load(_) = f.op(x) {
            if !self.free(x, y) {
                return false;
            }
            self.add(x, y);
            self.args(x, y);
            return true;
        }
        let none = vec![];
        let results = |v: Val| self.l.gets.get(&v).unwrap_or(&none);
        let (one, two) = (results(x), results(y));
        if one.len() != two.len() {
            return false;
        }
        let mut found = vec![];
        for g in one {
            let Some(h) = two.iter().find(|h| f.op(**h) == f.op(*g)) else { return false };
            let paired = self.open.contains(&(*g, *h)) || self.l.uses[g.0 as usize] + self.l.uses[h.0 as usize] == 0;
            if !paired || !self.free(*g, *h) {
                return false;
            }
            found.push((*g, *h))
        }
        for (g, h) in found {
            self.add(g, h)
        }
        self.fixed = fixed;
        self.add(x, y);
        self.args(x, y);
        true
    }

    /// Whether the common end has more instructions than it needs parameters.
    fn worth(&self) -> bool {
        let f = self.l.f;
        let own = |v: Val, b: Bb| f.op(v) == Op::Param && self.l.home[v.0 as usize] == Some(b);
        // blocks that are equal as a whole only pass their own parameters on
        let equal = self.size == (self.pairs.len(), self.pairs.len());
        let mut differ = self.open.iter().filter(|p| !self.l.alike(p.0, p.1));
        self.real > differ.clone().count()
            || self.real > 0 && equal && differ.all(|p| own(p.0, self.a) && own(p.1, self.b))
    }
}

/// Moves the common end of the first block to a new one, where the others jump to as well.
fn join(f: &mut Func, first: Bb, others: Vec<(Bb, Tail)>) {
    let to = f.new_block(f.block(first).from);
    let nodes: Vec<Val> = others[0].1.pairs.iter().map(|p| p.0).collect();
    let inside: FxMap<Val, ()> = nodes.iter().map(|v| (*v, ())).collect();
    let partners: Vec<FxMap<Val, Val>> = others.iter().map(|o| o.1.pairs.iter().copied().collect()).collect();
    let mut args: Vec<Vec<Val>> = vec![vec![]; others.len() + 1];
    let mut known: FxMap<Vec<Val>, Val> = FxMap::default();
    let mut free: Vec<Val> = vec![];
    // the value to use in the new block for one that the blocks use at the same place
    let mut one = |f: &mut Func, all: Vec<Val>| -> Val {
        if inside.contains_key(&all[0]) {
            return all[0];
        }
        if let Some(v) = known.get(&all) {
            return *v;
        }
        let v = all[0];
        let same = is_free(f.op(v)) && all.iter().all(|x| f.op(*x) == f.op(v));
        let new = if same {
            let new = f.new_inst(f.op(v), f.ty(v), &[], 0);
            free.push(new);
            new
        } else if all.iter().all(|x| *x == v) {
            v
        } else {
            all.iter().enumerate().for_each(|(i, x)| args[i].push(*x));
            f.new_param(to, f.ty(v))
        };
        known.insert(all, new);
        new
    };
    let mut changes = vec![];
    for v in &nodes {
        for k in 0..f.args(*v).len() {
            let all = std::iter::once(f.args(*v)[k]);
            let all = all.chain(partners.iter().map(|p| f.args(p[v])[k])).collect();
            changes.push((*v, k, one(f, all)))
        }
    }
    let lists: Vec<Vec<Val>> = std::iter::once(first).chain(others.iter().map(|o| o.0)).map(|b| ends(f, b)).collect();
    let mut last =
        (0..lists[0].len()).map(|k| one(f, lists.iter().map(|l| l[k]).collect())).collect::<Vec<_>>().into_iter();
    for (v, k, new) in changes {
        f.args_mut(v)[k] = new
    }
    let mut end = std::mem::take(&mut f.block_mut(first).end);
    end.each_mut(|v| *v = last.next().unwrap_or(*v));
    if let End::Tail(c) = end {
        f.calls[c as usize].args.iter_mut().for_each(|v| *v = last.next().unwrap_or(*v))
    }
    let list = std::mem::take(&mut f.block_mut(first).insts);
    let (tail, head): (Vec<Val>, Vec<Val>) = list.into_iter().partition(|v| inside.contains_key(v));
    f.block_mut(first).insts = head;
    free.extend(tail);
    f.block_mut(to).insts = free;
    f.block_mut(to).end = end;
    for (o, partners) in others.iter().zip(&partners) {
        let gone: FxMap<Val, ()> = partners.values().map(|v| (*v, ())).collect();
        f.block_mut(o.0).insts.retain(|v| !gone.contains_key(v))
    }
    let all: Vec<Bb> = std::iter::once(first).chain(others.iter().map(|o| o.0)).collect();
    for (b, args) in all.into_iter().zip(args) {
        f.block_mut(b).end = End::Jump(Edge { to, args })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretend_ssa::eval::{self, word, Outside, W};
    use pretend_ssa::{check::check, random::same, text, Mem, Native};

    #[test]
    fn loads_for_different_places_stay_apart() {
        // the same calculation for a load that is the first value for the end in one block and the second in the other
        let half = |b: u32, x: &str, y: &str, args: &str| {
            let at = b * 10;
            let mut all = format!("b{b}()\n  v{at}: i64 = and {x} {y}\n");
            for (k, op) in ["mul", "xor", "add", "or", "mul"].iter().enumerate() {
                let k = at + k as u32;
                all += &format!("  v{}: i64 = {op} v{k} v3\n", k + 1)
            }
            all + &format!("  v{}: i64 = load v{}\n  jump b3({args})\n", at + 6, at + 5)
        };
        let f = format!(
            "func 0x1000 64 f\nabi (rcx: i64, rdx: i64) -> (rax: i64) keeps f0e8 ffc0\nb0(v0: i64, v1: i64)\n  \
             v3: i64 = con 0xff7\n  v2: i1 = ult v0 v1\n  if v2 b1() b2()\n{}{}\
             b3(v30: i64, v31: i64)\n  v32: i64 = sub v30 v31\n  ret v32\n",
            half(1, "v0", "v1", "v16, v1"),
            half(2, "v1", "v0", "v0, v26"),
        );
        let old = text::parse(&f).unwrap();
        let mut new = old.clone();
        run(&mut new, &Settings::default());
        assert_eq!(check(&new), Vec::<String>::new(), "{}", text::print(&new));
        (0..20).for_each(|input| assert!(same(&old, &new, input).is_ok()))
    }

    /// Lanes that were moved to the edges are not taken into a common end again.
    #[test]
    fn lanes_stay_on_the_edges() {
        let end = |b: u32, x: &str, y: &str, z: &str| {
            let (p, q) = (b * 10 + 1, b * 10 + 2);
            format!("  v{p}: i32 = lane 12 {x}\n  v{q}: i32 = lane 12 {y}\n  jump b4(v{p}, v{q}, {z})\n")
        };
        let f = format!(
            "func 0x1000 64 f\nabi (rcx: i64, xmm0: v128, xmm1: v128) -> (xmm0: v128) keeps f0e8 ffc0\n\
             b0(v0: i64, v1: v128, v2: v128)\n  switch v0 0x1: b3() 0x2: b2() else b1()\n\
             b1()\n  v13: i64 = store v0 v0\n{}b2()\n  v23: i16 = trunc v0\n  v24: i16 = store v0 v23\n{}\
             b3()\n  v35: i32 = trunc v0\n  v39: i32 = store v0 v35\n  v36: v128 = put 12 v2 v35\n  v37: i32 = lane 4 v2\n  \
             v38: v128 = put 12 v2 v37\n{}\
             b4(v50: i32, v51: i32, v52: v128)\n  v53: v128 = put 12 v52 v50\n  v54: v128 = put 8 v53 v51\n  ret v54\n",
            end(1, "v1", "v1", "v2"),
            end(2, "v1", "v1", "v1"),
            end(3, "v36", "v38", "v1"),
        );
        let old = text::parse(&f).unwrap();
        let mut new = old.clone();
        let set = Settings::default();
        let changes: Vec<usize> = (0..6).map(|_| run(&mut new, &set) + crate::width::run(&mut new, &set)).collect();
        assert_eq!(changes[5], 0, "{changes:?} {}", text::print(&new));
        assert_eq!(check(&new), Vec::<String>::new());
        (0..20).for_each(|input| assert!(same(&old, &new, input).is_ok()))
    }

    /// What a run does. A call with 0 does not come back.
    #[derive(Default)]
    struct Log(Vec<String>);

    impl Outside for Log {
        fn stack(&self) -> u64 {
            0x10_0000
        }

        fn load(&mut self, _: Mem, _: u64, to: &mut [u8]) -> Result<(), String> {
            to.fill(0);
            Ok(())
        }

        fn store(&mut self, _: Mem, at: u64, from: &[u8]) -> Result<(), String> {
            self.0.push(format!("store {at:#x} {from:x?}"));
            Ok(())
        }

        fn call(&mut self, _: &Func, _: &Call, args: &[W]) -> Result<Vec<W>, String> {
            self.0.push(format!("call {:#x}", args[0][0]));
            (args[0][0] != 0).then(Vec::new).ok_or("a call that does not come back".into())
        }

        fn native(&mut self, _: &Func, _: &Native, _: &[W]) -> Result<Vec<W>, String> {
            Ok(vec![])
        }
    }

    /// Whether the ends of these two blocks were merged. Every run has to do the same as before.
    fn is_merged(arms: &str, one: &str, two: &str) -> bool {
        let old = text::parse(&format!(
            "func 0x1000 64 f
abi (rcx: i64, rdx: i64, r8: i64) -> (rax: i64) keeps f0e8 ffc0
b0(v0: i64, v1: i64, v2: i64)
  v3: i1 = ult v0 v1
  if v3 {arms}
b1()
{one}b2()
{two}"
        ))
        .unwrap();
        let mut new = old.clone();
        let n = run(&mut new, &Settings::default());
        assert_eq!(check(&new), Vec::<String>::new());
        for (a, b, by) in [(1, 9, 0), (9, 1, 0), (1, 9, 2), (9, 1, 2)] {
            let go = |f: &Func| {
                let mut log = Log::default();
                (eval::run(f, &[word(a), word(b), word(by)], &mut log, 1000), log.0)
            };
            let (before, after) = (go(&old), go(&new));
            assert!(after.1.starts_with(&before.1), "{a} {b} {by}: {before:?} {after:?}");
            assert!(before.0.is_err() || before == after, "{a} {b} {by}: {before:?} {after:?}")
        }
        n > 0
    }

    /// Only one block divides, behind two calls or stores that both have.
    #[test]
    fn a_division_that_stays_does_not_move_in_front_either() {
        let call = " = call code 0x2000 sp -0x28 (rcx: v2) -> () keeps f0e8 ffc0 reads writes";
        for what in [call, ": i64 = store v0 v2"] {
            for (op, merged) in [("divu", false), ("mul", true)] {
                let one = format!("  v4{what}\n  v5{what}\n  v6: i64 = {op} v0 v2\n  ret v6\n");
                let two = format!("  v7{what}\n  v8{what}\n  v9: i64 = xor v1 v2\n  ret v9\n");
                for arms in ["b1() b2()", "b2() b1()"] {
                    assert_eq!(is_merged(arms, &one, &two), merged, "{op} {arms} {what}")
                }
            }
        }
    }

    /// One block divides before a call or a store, the other one after it.
    #[test]
    fn a_division_does_not_move_in_front_of_what_guards_it() {
        let call = " = call code 0x2000 sp -0x28 (rcx: v2) -> () keeps f0e8 ffc0 reads writes";
        for what in [call, ": i64 = store v0 v2"] {
            let one = format!("  v4: i64 = divu v0 v2\n  v5{what}\n  v6: i64 = xor v4 v1\n  ret v6\n");
            let two = format!("  v7{what}\n  v8: i64 = divu v1 v2\n  v9: i64 = xor v8 v0\n  ret v9\n");
            // a division that moves behind the other instruction is no danger
            let merged = ["b1() b2()", "b2() b1()"].map(|arms| is_merged(arms, &one, &two));
            assert!(merged[0] != merged[1], "{what} {merged:?}")
        }
    }
}
