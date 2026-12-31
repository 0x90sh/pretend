//! Answers whether values are equal, or bits always the same, with a proof or a counterexample.

use crate::orders;
use crate::trees::{sweep, Leaf, Trees};
use crate::Settings;
use pretend_core::code::FxMap;
use pretend_form::brake::{lock, Brake};
use pretend_form::cases;
use pretend_form::dag::{below, ones, Dag, F, N};
use pretend_form::smt::{self, Solver, Verdict};
use pretend_ssa::fold::signed;
use pretend_ssa::{shape, Bb, Call, Edge, End, Func, Mem, Native, Op, Space, Spot, Ty, Val, ENTRY};
use std::collections::BTreeSet;
use std::sync::Mutex;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum How {
    /// The bits that are known decide it.
    Bits,
    /// Both sides have the same normal form.
    Form,
    /// All values were tried, or all signs and carries.
    Cases,
    Solver,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Answer {
    Yes(How),
    /// Values for which it does not hold, for everything that the formula takes as given.
    No(Vec<(Val, u64)>),
    Unknown,
}

const SAMPLES: usize = 400;
/// Bits of all inputs together up to which every value is tried.
const FEW: u32 = 14;
const MOST_NODES: usize = 4_000;
/// Operations that are run to look for conditions that never change, for one function.
const MOST_STEPS: usize = 30_000_000;

/// The most work of the solver for one question, as it counts it. A fast processor takes about half a
/// second for it, so a proof that is found at all is rarely lost.
pub const WORK: u64 = 4_000_000;
/// The most for all questions of one function together, so that a thousand hard ones come to an end.
pub const WORK_IN_ALL: u64 = 12 * WORK;

/// Whether two values are the same for every input. `work` is the most for the solver, which is not
/// asked if it is 0.
pub fn equal(f: &Func, a: Val, b: Val, work: u64) -> Answer {
    if a == b {
        return Answer::Yes(How::Form);
    }
    let mut t = Trees::below(f, &[a, b]);
    let (x, y) = (t.node[a.0 as usize], t.node[b.0 as usize]);
    if x == 0 || y == 0 || t.d.width(x) != t.d.width(y) {
        return Answer::Unknown;
    }
    let same = t.d.eq(x, y);
    let other = t.d.not(same);
    impossible(&mut t, other, work)
}

/// Whether a bit is 1 for every input.
pub fn always(f: &Func, bit: Val, work: u64) -> Answer {
    one_way(f, bit, true, work)
}

/// Whether a bit is 0 for every input.
pub fn never(f: &Func, bit: Val, work: u64) -> Answer {
    one_way(f, bit, false, work)
}

fn one_way(f: &Func, bit: Val, on: bool, work: u64) -> Answer {
    let mut t = Trees::below(f, &[bit]);
    let n = t.node[bit.0 as usize];
    if n == 0 || t.d.width(n) != 1 {
        return Answer::Unknown;
    }
    let n = if on { t.d.not(n) } else { n };
    impossible(&mut t, n, work)
}

/// Whether a bit can never be 1.
fn impossible(t: &mut Trees, n: N, work: u64) -> Answer {
    if let Some(v) = t.d.number(n) {
        return match v {
            0 => Answer::Yes(How::Bits),
            _ if t.vague => Answer::Unknown,
            _ => Answer::No(vec![]),
        };
    }
    let new = t.m.all(&mut t.d, &[n]);
    let new = t.m.conditions(&mut t.d, &new)[&new[0]];
    if t.d.number(new) == Some(0) {
        return Answer::Yes(How::Form);
    }
    let found = |t: &Trees, v: &[(u32, u64)]| {
        // a result that was not computed can be one that never happens
        if t.vague {
            return Answer::Unknown;
        }
        let one = |x: &(u32, u64)| match t.leaves[x.0 as usize] {
            Leaf::Value(v) => Some((v, x.1)),
            _ => None,
        };
        Answer::No(v.iter().filter_map(one).collect())
    };
    let mut tries = Tries::new(&t.d, &[new]);
    if tries.bits(&t.d, new) <= FEW {
        return match tries.every(&t.d, new) {
            Some(v) => found(t, &v),
            None => Answer::Yes(How::Cases),
        };
    }
    for _ in 0..SAMPLES {
        if tries.next(&t.d)[new as usize] == 1 {
            return found(t, &tries.inputs());
        }
    }
    if cases::never(&t.d, new) {
        return Answer::Yes(How::Cases);
    }
    if work == 0 || tries.cone.len() > MOST_NODES {
        return Answer::Unknown;
    }
    match smt::each(&t.d, &[new], work, &Brake::default()).pop().map(|x| x.0) {
        Some(Verdict::Never) => Answer::Yes(How::Solver),
        Some(Verdict::Is(v)) => {
            let v: Vec<(u32, u64)> =
                tries.of.iter().map(|x| (x.0, v.iter().find(|y| y.0 == x.0).map_or(0, |y| y.1))).collect();
            if tries.at(&t.d, &v)[new as usize] == 1 {
                found(t, &v)
            } else {
                Answer::Unknown
            }
        }
        _ => Answer::Unknown,
    }
}

/// Runs formulas on values that are likely to show a difference: numbers from the formulas and
/// their neighbors, equal inputs, edges, and random ones.
struct Tries {
    cone: Vec<N>,
    /// Number, width, and the bits that can be 1 and always are.
    of: Vec<(u32, u8, u64, u64)>,
    pool: Vec<u64>,
    now: Vec<u64>,
    out: Vec<u64>,
    dice: u64,
}

impl Tries {
    fn new(d: &Dag, roots: &[N]) -> Tries {
        let cone = d.cone(roots);
        let of = cone
            .iter()
            .filter(|n| d.at(**n).f == F::In)
            .map(|n| (d.at(*n).a, d.width(*n), d.may(*n), d.must(*n)))
            .collect();
        let mut pool: Vec<u64> = cone.iter().filter_map(|n| d.number(*n)).take(64).collect();
        for i in 0..pool.len().min(12) {
            for j in 0..i {
                let (a, b) = (pool[i], pool[j]);
                pool.extend([a ^ b, a.wrapping_sub(b), b.wrapping_sub(a), a.wrapping_add(b)])
            }
        }
        pool.extend([0, 1, 2]);
        let near = |v: &u64| [*v, v.wrapping_add(1), v.wrapping_sub(1), !v, v.wrapping_neg()];
        let pool = pool.iter().flat_map(near).collect();
        Tries { cone, of, pool, now: vec![], out: vec![], dice: 0x2545_f491_4f6c_dd1d }
    }

    /// The bits of each input that are not known and can change a formula.
    fn open(&self, d: &Dag, root: N) -> Vec<u64> {
        let mut need: FxMap<N, u64> = FxMap::default();
        need.insert(root, ones(d.width(root)));
        for n in self.cone.iter().rev() {
            let Some(m) = need.get(n).copied().filter(|m| *m != 0) else { continue };
            let x = d.at(*n);
            let parts = match x.f {
                // one side says nothing where the other one decides alone
                F::And => [m & d.may(x.b), m & d.may(x.a), 0],
                F::Or => [m & !d.must(x.b), m & !d.must(x.a), 0],
                F::Xor => [m, m, 0],
                F::Add | F::Sub | F::Mul => [below(m), below(m), 0],
                F::Cut => [m << x.b, 0, 0],
                F::Cat => [m >> x.c, m & ones(x.c as u8), 0],
                F::Sext => [m | ((m >> (x.b - 1) != 0) as u64) << (x.b - 1), 0, 0],
                F::Pick => [1, m, m],
                _ => [u64::MAX; 3],
            };
            for (p, m) in x.parts().zip(parts) {
                *need.entry(p).or_default() |= m & ones(d.width(p))
            }
        }
        let inputs = self.cone.iter().filter(|n| d.at(**n).f == F::In);
        inputs.map(|n| need.get(n).copied().unwrap_or(0) & d.may(*n) & !d.must(*n)).collect()
    }

    fn bits(&self, d: &Dag, root: N) -> u32 {
        self.open(d, root).iter().map(|b| b.count_ones()).sum()
    }

    fn roll(&mut self) -> u64 {
        self.dice = self.dice.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let x = (self.dice ^ self.dice >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x ^ x >> 27
    }

    fn inputs(&self) -> Vec<(u32, u64)> {
        self.of.iter().zip(&self.now).map(|(x, v)| (x.0, *v)).collect()
    }

    fn at(&mut self, d: &Dag, v: &[(u32, u64)]) -> &[u64] {
        d.eval(&self.cone, |i| v.iter().find(|x| x.0 == i).map_or(0, |x| x.1), &mut self.out);
        &self.out
    }

    /// A value for the input with this number, by those in front of it.
    fn one(&mut self, i: usize, before: &[u64]) -> u64 {
        let (_, w, may, must) = self.of[i];
        let r = self.roll();
        let v = match r % 8 {
            0 | 1 if i > 0 => before[(r >> 8) as usize % i],
            2 | 3 => self.pool[(r >> 8) as usize % self.pool.len()],
            4 => 1 << (r >> 8 & 63),
            5 => ones(w) >> 1,
            6 => self.roll() >> (r >> 8 & 63),
            _ => self.roll(),
        };
        v & may | must
    }

    fn next(&mut self, d: &Dag) -> &[u64] {
        let mut now: Vec<u64> = vec![];
        for i in 0..self.of.len() {
            let v = self.one(i, &now);
            now.push(v)
        }
        self.now = now;
        let all = self.inputs();
        self.at(d, &all)
    }

    /// The same values as before with another one for a single input, or for all that are equal to it. What held for
    /// them often still does.
    fn near(&mut self, d: &Dag, from: &[u64]) -> &[u64] {
        let mut now = from.to_vec();
        let (r, q) = (self.roll(), self.roll());
        let i = (r >> 32) as usize % now.len();
        let old = now[i];
        let new = match r % 4 {
            0 => old.wrapping_add(1 + (q >> 8) % 16),
            1 => old.wrapping_sub(1 + (q >> 8) % 16),
            2 => old ^ 1u64 << (q >> 8 & 63),
            _ => self.one(i, &from[..i]),
        };
        for (j, (_, _, may, must)) in self.of.iter().enumerate() {
            if j == i || now[j] == old && q & 1 == 1 {
                now[j] = new & may | must
            }
        }
        self.now = now;
        let all = self.inputs();
        self.at(d, &all)
    }

    /// Values with which the bit is 1, after trying all of them.
    fn every(&mut self, d: &Dag, n: N) -> Option<Vec<(u32, u64)>> {
        let open = self.open(d, n);
        for k in 0..1u64 << open.iter().map(|b| b.count_ones()).sum::<u32>() {
            let mut left = k;
            let mut now = vec![];
            for ((_, _, _, must), open) in self.of.iter().zip(&open) {
                let mut v = *must;
                for b in (0..64).filter(|b| open >> b & 1 == 1) {
                    v |= (left & 1) << b;
                    left >>= 1
                }
                now.push(v)
            }
            self.now = now;
            let all = self.inputs();
            if self.at(d, &all)[n as usize] == 1 {
                return Some(all);
            }
        }
        None
    }
}

/// Whether a formula takes every value, because something in it is used nowhere else and can be chosen
/// so. `cone` are its parts, and inputs in `bound` cannot be chosen.
fn is_free(d: &Dag, cone: &[N], root: N, bound: &BTreeSet<u32>) -> bool {
    let mut uses: FxMap<N, u32> = FxMap::default();
    let mut cuts: FxMap<N, Vec<(u32, u32)>> = FxMap::default();
    for n in cone {
        let x = d.at(*n);
        if x.f == F::Cut {
            cuts.entry(x.a).or_default().push((x.b, x.b + x.w as u32));
        }
        x.parts().for_each(|p| *uses.entry(p).or_default() += 1)
    }
    let mut free: FxMap<N, bool> = FxMap::default();
    for n in cone {
        let x = d.at(*n);
        let w = x.w;
        // a value that others use too is not free to be chosen for this one
        let of = |p: N| free.get(&p) == Some(&true) && uses.get(&p) == Some(&1);
        let odd = |p: N| d.number(p).is_some_and(|k| k & 1 == 1);
        let is = match x.f {
            F::In => d.may(*n) == ones(w) && d.must(*n) == 0 && !bound.contains(&x.a),
            F::Add | F::Sub | F::Xor | F::Eq => of(x.a) || of(x.b),
            F::Mul => of(x.a) && odd(x.b) || of(x.b) && odd(x.a),
            F::Cat | F::Ult | F::Slt => of(x.a) && of(x.b),
            F::Pick => of(x.b) && of(x.c) || of(x.a) && (of(x.b) || of(x.c)),
            F::Cut => {
                let all = &cuts[&x.a];
                let own = (x.b, x.b + w as u32);
                let apart = all.iter().filter(|c| c.0 < own.1 && own.0 < c.1).count() == 1;
                free.get(&x.a) == Some(&true) && uses.get(&x.a) == Some(&(all.len() as u32)) && apart
            }
            _ => false,
        };
        free.insert(*n, is);
    }
    free.get(&root) == Some(&true)
}

/// What the solver said about formulas before and the work it took, by a hash of the formula. The
/// passes repeat, and most conditions stay as they are.
static TOLD: Mutex<Option<FxMap<u128, (bool, u64)>>> = Mutex::new(None);
const MOST_TOLD: usize = 1 << 16;

fn hash(d: &Dag, n: N) -> u128 {
    let mut place: FxMap<N, u64> = FxMap::default();
    let (mut a, mut b) = (0u64, 0x6a09_e667_f3bc_c908u64);
    for (i, n) in d.cone(&[n]).into_iter().enumerate() {
        let x = d.at(n);
        let mut one = |v: u64| {
            a = (a.rotate_left(23) ^ v).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            b = (b.rotate_left(41) ^ v).wrapping_mul(0xd6e8_feb8_6659_fd93)
        };
        one((x.f as u64) << 8 | x.w as u64);
        match x.f {
            F::In => [d.may(n), d.must(n), x.a as u64].into_iter().for_each(&mut one),
            F::Con => one(d.val(n)),
            F::Table => {
                one(place[&x.a]);
                d.tables[x.b as usize].v.iter().for_each(|v| one(*v))
            }
            _ => {
                x.parts().for_each(|p| one(place[&p]));
                one((x.b as u64) << 32 | x.c as u64)
            }
        }
        place.insert(n, i as u64);
    }
    (a as u128) << 64 | b as u128
}

/// Conditions of branches and choices that are the same for every input, or for every input that leads to them, become
/// numbers. So do values that go where other ways bring numbers, like the state of flattened code.
pub fn run(f: &mut Func, s: &Settings) -> usize {
    decided(f, s, None, MOST_STEPS)
}

/// The same with a solver for what the quick ways leave open. It takes its work off `rest`.
pub fn last(f: &mut Func, s: &Settings, rest: &mut u64) -> usize {
    decided(f, s, Some(rest), MOST_STEPS)
}

/// Asks the solver about formulas until the work is used up. What it can never be is `true`.
fn told(d: &Dag, all: &[(u128, Val, N)], s: &Settings, rest: &mut u64, notes: &mut Vec<String>) -> FxMap<u128, bool> {
    let mut told: FxMap<u128, bool> = FxMap::default();
    let mut note = |text: &str| {
        if !notes.iter().any(|n| n == text) {
            notes.push(text.into())
        }
    };
    if !all.is_empty() && Solver::find().is_none() {
        note(&format!("Conditions that only z3 can decide stay in the code, z3 is not installed: {}", smt::GET));
        return told;
    }
    let mut open = all;
    while !open.is_empty() && !s.brake.on() {
        // only as many at once as are sure to stay below the limit
        let most = open.iter().scan(0, |sum, x| {
            *sum += smt::price(d, x.2).min(WORK) + WORK;
            Some(*sum)
        });
        let n = most.take_while(|sum| *sum <= *rest).count();
        if n == 0 {
            note("The work for z3 was used up, some conditions may always be the same");
            break;
        }
        let (now, later) = open.split_at(n);
        open = later;
        let known = |x: &(u128, Val, N)| lock(&TOLD).get_or_insert_with(FxMap::default).get(&x.0).copied();
        let mut said: Vec<Option<(bool, u64)>> = now.iter().map(known).collect();
        let new: Vec<usize> = (0..n).filter(|i| said[*i].is_none()).collect();
        let roots: Vec<N> = new.iter().map(|i| now[*i].2).collect();
        for (i, (v, work)) in new.iter().zip(smt::each(d, &roots, WORK, &s.brake)) {
            if v != Verdict::Stopped {
                said[*i] = Some((v == Verdict::Never, work))
            } else {
                note("z3 ended before it had an answer for all conditions, some may always be the same")
            }
        }
        if said.iter().all(|x| x.is_none()) {
            break;
        }
        let mut old = lock(&TOLD);
        let old = old.get_or_insert_with(FxMap::default);
        if old.len() > MOST_TOLD {
            old.clear()
        }
        for (x, (never, work)) in now.iter().zip(said).filter_map(|(x, v)| Some((x, v?))) {
            old.insert(x.0, (never, work));
            told.insert(x.0, never);
            // the same work as without an answer from before, or the order of functions would count
            *rest = rest.saturating_sub(work)
        }
    }
    told
}

/// Values that decide in a switch, and those of variables that get numbers on at least two other ways.
fn states(f: &Func) -> Vec<Val> {
    let mut all = vec![];
    let mut given: FxMap<Val, (usize, Vec<Val>)> = FxMap::default();
    for b in f.ids() {
        if let End::Switch(v, ..) = &f.block(b).end {
            all.push(*v)
        }
        for e in f.edges(b) {
            for (p, a) in f.block(e.to).params.iter().zip(&e.args) {
                let g = given.entry(*p).or_default();
                match f.con(*a) {
                    Some(_) => g.0 += 1,
                    None => g.1.push(*a),
                }
            }
        }
    }
    all.extend(given.into_values().filter(|g| g.0 > 1).flat_map(|g| g.1));
    all
}

fn decided(f: &mut Func, s: &Settings, mut solver: Option<&mut u64>, mut left: usize) -> usize {
    let mut t = Trees::of(f);
    let last = solver.is_some();
    // a condition that was one way and the other stays like that
    let key = |t: &Trees, v: Val| (t.node[v.0 as usize], if last { u64::MAX } else { u64::MAX - 1 });
    let mut asked: Vec<Val> = states(f);
    for b in f.ids() {
        let x = f.block(b);
        if let End::If(c, ..) = &x.end {
            asked.push(*c)
        }
        asked.extend(x.insts.iter().filter(|v| f.op(**v) == Op::Select).map(|v| f.args(*v)[0]))
    }
    asked.sort_unstable();
    asked.dedup();
    asked.retain(|v| t.node[v.0 as usize] != 0 && t.is_inner(f, *v) && !t.idle.contains_key(&key(&t, *v)));
    if !asked.is_empty() {
        t.solve(&asked)
    }
    let all = asked.clone();
    let mut known: Vec<(Val, u64)> = vec![];
    let mut open: Vec<(Val, u64, N)> = vec![];
    // conditions for which no steps were left, so nothing is known about them
    let mut late: FxMap<Val, ()> = FxMap::default();
    for v in asked {
        // the whole function is given up then
        if s.brake.on() {
            break;
        }
        let n = t.now(v);
        if let Some(c) = t.d.number(n) {
            known.push((v, c));
            continue;
        }
        let mut tries = Tries::new(&t.d, &[n]);
        if tries.cone.len() > MOST_NODES || is_free(&t.d, &tries.cone, n, &BTreeSet::new()) {
            continue;
        }
        let first = tries.next(&t.d)[n as usize];
        let mut again = || {
            left = left.saturating_sub(tries.cone.len());
            left > 0 && tries.next(&t.d)[n as usize] == first
        };
        if (0..SAMPLES).all(|_| again()) {
            // the question is whether it can be another one
            let k = t.d.con(first, t.d.width(n));
            let same = t.d.eq(n, k);
            let other = t.d.not(same);
            let mut values = Tries::new(&t.d, &[other]);
            if cases::never(&t.d, other) {
                known.push((v, first))
            } else if values.bits(&t.d, other) > FEW {
                if last {
                    open.push((v, first, other))
                }
            } else if values.every(&t.d, other).is_none() {
                known.push((v, first))
            }
        } else if left == 0 {
            late.insert(v, ());
        }
    }
    // the shortest questions first, because the work may not be enough for all
    let first: FxMap<Val, u64> = open.iter().map(|x| (x.0, x.1)).collect();
    let mut open: Vec<(u128, Val, N)> = open.into_iter().map(|(v, _, n)| (hash(&t.d, n), v, n)).collect();
    open.sort_by_key(|x| (t.d.cone(&[x.2]).len(), x.1));
    let told = solver.as_deref_mut().map(|rest| told(&t.d, &open, s, rest, &mut f.notes)).unwrap_or_default();
    known.extend(open.iter().filter(|x| told.get(&x.0) == Some(&true)).map(|x| (x.1, first[&x.1])));
    let known: FxMap<Val, u64> = known.into_iter().collect();
    for v in all.iter().filter(|v| !known.contains_key(v) && !late.contains_key(v)) {
        t.idle.insert(key(&t, *v), ());
    }
    let mut new: FxMap<Val, Val> = FxMap::default();
    for b in f.ids().filter(|_| !known.is_empty()) {
        let mut all = vec![];
        for v in std::mem::take(&mut f.block_mut(b).insts) {
            if let Some(k) = known.get(&v) {
                let c = f.new_inst(Op::Con(*k), f.ty(v), &[], f.inst(v).from);
                new.insert(v, c);
                all.push(c)
            }
            all.push(v)
        }
        f.block_mut(b).insts = all
    }
    shape::replace(f, &new);
    let n = new.len();
    let mut jumps = 0;
    for b in f.ids() {
        if let End::If(c, yes, no) = &f.block(b).end {
            let Some(c) = f.con(*c) else { continue };
            let to = if c == 1 { yes } else { no }.clone();
            f.block_mut(b).end = End::Jump(to);
            jumps += 1
        }
    }
    if n + jumps > 0 {
        sweep(f);
        return n + jumps;
    }
    behind(f, &mut t, s, solver)
}

/// What the branches above a place say that is looked at, how much of it goes into one question, and the cases of a
/// switch that a way out of it rules out.
const UP: usize = 24;
const MOST_FACTS: usize = 8;
const MOST_CASES: usize = 16;
/// Values that are tried for a condition behind branches, and how often they have to lead there before the solver is
/// asked. Fewer say nothing about it.
const MOST_TRIES: usize = 600;
const LEAST_HITS: usize = 24;
/// The largest formula of such a condition with what leads there, and the operations that are run for all of them.
const MOST_BEHIND: usize = 1_000;
const STEPS_BEHIND: usize = 10_000_000;

/// What a branch says about a value: it is this number, or it is not.
#[derive(Clone, Copy)]
struct Fact {
    v: Val,
    k: u64,
    is: bool,
}

/// A condition with everything that it decides in one block.
struct Behind {
    b: Bb,
    c: Val,
    /// The choices, and nothing for the end of the block.
    uses: Vec<Option<Val>>,
    facts: Vec<Fact>,
    key: (N, u64),
}

/// What it says that a block was reached, for those to which a single edge leads.
fn said(f: &Func, s: &shape::Shape) -> Vec<Vec<Fact>> {
    let mut ways = vec![0u32; f.blocks.len()];
    s.order.iter().flat_map(|b| f.edges(*b)).for_each(|e| ways[e.to.0 as usize] += 1);
    let mut all: Vec<Vec<Fact>> = vec![vec![]; f.blocks.len()];
    let mut say = |e: &Edge, v: Val, k: u64, is: bool| {
        if ways[e.to.0 as usize] == 1 {
            all[e.to.0 as usize].push(Fact { v, k, is })
        }
    };
    for b in &s.order {
        match &f.block(*b).end {
            End::If(c, yes, no) => {
                say(yes, *c, 1, true);
                say(no, *c, 1, false)
            }
            End::Switch(v, list, other) => {
                list.iter().for_each(|x| say(&x.1, *v, x.0, true));
                if let Some(e) = other.as_ref().filter(|_| list.len() <= MOST_CASES) {
                    // a case above every number of the type is never taken, so it rules out nothing
                    let real = list.iter().filter(|x| x.0 <= f.ty(*v).mask());
                    real.for_each(|x| say(e, *v, x.0, false))
                }
            }
            _ => {}
        }
    }
    all
}

/// What the branches say that every way to a block goes through, the closest first. All values are those of the last
/// time, because a way that sets one of them again also leads through the branch again.
fn above(s: &shape::Shape, said: &[Vec<Fact>], b: Bb) -> Vec<Fact> {
    let mut all: Vec<Fact> = vec![];
    let mut now = b;
    for _ in 0..UP {
        all.extend(&said[now.0 as usize]);
        let over = s.over[now.0 as usize];
        if over == now || all.len() >= UP {
            break;
        }
        now = over
    }
    all
}

/// Conditions that are always the same where they are, because of the branches that lead there.
fn behind(f: &mut Func, t: &mut Trees, s: &Settings, solver: Option<&mut u64>) -> usize {
    let shape = shape::Shape::of(f);
    let said = said(f, &shape);
    let mut asked: Vec<Behind> = vec![];
    for b in &shape.order {
        let x = f.block(*b);
        let choices = x.insts.iter().filter(|v| f.op(**v) == Op::Select).map(|v| (f.args(*v)[0], Some(*v)));
        let end = if let End::If(c, ..) = &x.end { Some((*c, None)) } else { None };
        let mut all: Vec<(Val, Vec<Option<Val>>)> = vec![];
        let mut place: FxMap<Val, usize> = FxMap::default();
        for (c, of) in choices.chain(end).filter(|x| t.is_inner(f, x.0)) {
            let i = *place.entry(c).or_insert(all.len());
            if i == all.len() {
                all.push((c, vec![]))
            }
            all[i].1.push(of)
        }
        let facts = if all.is_empty() { vec![] } else { above(&shape, &said, *b) };
        if facts.is_empty() {
            continue;
        }
        let join = |a: u64, b: u64| (a.rotate_left(23) ^ b).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let node = |v: Val| t.node[v.0 as usize] as u64;
        let known = facts.iter().fold(1, |a, x| join(join(join(a, node(x.v)), x.k), x.is as u64));
        for (c, uses) in all {
            // a question is known by a number that no other pass asks for
            let n = join(known, t.node[c.0 as usize] as u64);
            let key = (t.d.con(n, 64), if solver.is_some() { u64::MAX } else { u64::MAX - 1 });
            if !t.idle.contains_key(&key) {
                asked.push(Behind { b: *b, c, uses, facts: facts.clone(), key })
            }
        }
    }
    if asked.is_empty() {
        return 0;
    }
    let roots: Vec<Val> = asked.iter().flat_map(|x| x.facts.iter().map(|y| y.v).chain([x.c])).collect();
    // formulas of their own, so that what the other passes know does not depend on these questions
    let mut u = Trees::below(f, &roots);
    let mut inputs: FxMap<N, BTreeSet<u32>> = FxMap::default();
    let mut left = STEPS_BEHIND;
    let mut found: Vec<(usize, bool)> = vec![];
    let mut open: Vec<(u128, Val, N, usize, bool)> = vec![];
    for (i, x) in asked.iter().enumerate() {
        if left == 0 || s.brake.on() {
            break;
        }
        match u.behind(x, &mut inputs, &mut left) {
            Some(Seen::Known(on)) => found.push((i, on)),
            Some(Seen::Likely(on, n)) if solver.is_some() => open.push((hash(&u.d, n), x.c, n, i, on)),
            // those for which no steps were left get their turn in a later pass
            None if left == 0 => {}
            _ => {
                t.idle.insert(x.key, ());
            }
        }
    }
    if let Some(rest) = solver.filter(|_| !open.is_empty()) {
        open.sort_by_key(|x| (u.d.cone(&[x.2]).len(), x.3));
        let all: Vec<(u128, Val, N)> = open.iter().map(|x| (x.0, x.1, x.2)).collect();
        let told = told(&u.d, &all, s, rest, &mut f.notes);
        for (h, _, _, i, on) in open {
            if told.get(&h) == Some(&true) {
                found.push((i, on))
            } else {
                t.idle.insert(asked[i].key, ());
            }
        }
    }
    let mut n = 0;
    for (i, on) in found {
        let x = &asked[i];
        n += x.uses.len();
        let choices: Vec<Val> = x.uses.iter().flatten().copied().collect();
        if let Some(first) = choices.first() {
            let k = f.new_inst(Op::Con(on as u64), Ty::I1, &[], f.inst(*first).from);
            choices.iter().for_each(|v| f.args_mut(*v)[0] = k);
            let list = &mut f.block_mut(x.b).insts;
            let at = list.iter().position(|v| v == first).unwrap_or(0);
            list.insert(at, k)
        }
        if let (true, End::If(_, yes, no)) = (x.uses.contains(&None), &f.block(x.b).end) {
            let to = if on { yes } else { no }.clone();
            f.block_mut(x.b).end = End::Jump(to)
        }
    }
    if n > 0 {
        sweep(f);
    }
    n
}

/// What is said about a condition behind branches.
enum Seen {
    Known(bool),
    /// It was the same in all tries, and is so if this formula is never 1.
    Likely(bool, N),
}

impl Trees {
    fn inputs_of<'a>(&self, n: N, had: &'a mut FxMap<N, BTreeSet<u32>>, left: &mut usize) -> &'a BTreeSet<u32> {
        had.entry(n).or_insert_with(|| {
            let cone = self.d.cone(&[n]);
            *left = left.saturating_sub(cone.len() + self.d.len() / 64);
            cone.iter().map(|n| self.d.at(*n)).filter(|x| x.f == F::In).map(|x| x.a).collect()
        })
    }

    fn behind(&mut self, x: &Behind, had: &mut FxMap<N, BTreeSet<u32>>, left: &mut usize) -> Option<Seen> {
        let c = self.node[x.c.0 as usize];
        if let Some(k) = self.d.number(c) {
            return Some(Seen::Known(k == 1));
        }
        // only branches count that say something about the same values, or about values that these are compared with
        let mut near = self.inputs_of(c, had, left).clone();
        let mut rest: Vec<(N, Fact)> = x.facts.iter().map(|y| (self.node[y.v.0 as usize], *y)).collect();
        rest.retain(|y| y.0 != 0);
        let (mut all, mut bound) = (self.d.con(1, 1), BTreeSet::new());
        for _ in 0..MOST_FACTS {
            let meets = |y: &(N, Fact)| !self.inputs_of(y.0, had, left).is_disjoint(&near);
            let Some(i) = rest.iter().position(meets) else { break };
            let (n, y) = rest.remove(i);
            bound.extend(self.inputs_of(n, had, left).iter().copied());
            near.extend(bound.iter().copied());
            let k = self.d.con(y.k, self.d.width(n));
            let same = self.d.eq(n, k);
            let holds = if y.is { same } else { self.d.not(same) };
            all = self.d.and(all, holds)
        }
        let cone = self.d.cone(&[c]);
        *left = left.saturating_sub(cone.len() + self.d.len() / 16);
        if self.d.number(all).is_some() || is_free(&self.d, &cone, c, &bound) {
            return None;
        }
        let mut tries = Tries::new(&self.d, &[c, all]);
        if tries.cone.len() > MOST_BEHIND {
            return None;
        }
        // how often the way led there with a condition of 0 and of 1
        let mut hits = [0; 2];
        let mut last: Option<Vec<u64>> = None;
        for k in 0..MOST_TRIES {
            *left = left.saturating_sub(tries.cone.len());
            let out = match &last {
                Some(v) if k % 4 != 0 && !v.is_empty() => tries.near(&self.d, v),
                _ => tries.next(&self.d),
            };
            let (leads, on) = (out[all as usize] & 1, out[c as usize] & 1);
            if leads == 1 {
                hits[on as usize] += 1;
                last = Some(tries.now.clone())
            }
            if *left == 0 || hits[0] > 0 && hits[1] > 0 {
                return None;
            }
        }
        if hits == [0; 2] {
            return None;
        }
        let on = hits[1] > 0;
        let other = if on { self.d.not(c) } else { c };
        let n = self.d.and(all, other);
        let proof = Tries::new(&self.d, &[n]);
        let bits = proof.bits(&self.d, n);
        let runs = if bits <= FEW { 1 << bits } else { SAMPLES };
        *left = left.saturating_sub(runs * proof.cone.len());
        if matches!(impossible(self, n, 0), Answer::Yes(_)) {
            return Some(Seen::Known(on));
        }
        (hits[0] + hits[1] >= LEAST_HITS).then_some(Seen::Likely(on, n))
    }
}

/// One thing that others can see, in the order in which it happens.
#[derive(Clone, PartialEq, Debug)]
struct Event {
    what: What,
    ty: Ty,
    with: Vec<N>,
}

#[derive(Clone, PartialEq, Debug)]
enum What {
    Load(Mem),
    Store(Mem),
    /// What is at a place of the own stack when others may read it.
    Kept,
    Call(Box<Call>),
    Native(Box<Native>),
    Ret,
    Stop,
    Lost(Vec<Spot>),
}

/// What a function put into a place of its own stack, below the entry.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct Kept {
    at: i64,
    ty: Ty,
    v: N,
    /// [`Own::hit`] at that time.
    hit: usize,
}

impl Kept {
    fn end(&self) -> i64 {
        self.at + self.ty.bytes() as i64
    }
}

/// The own stack of a function.
#[derive(Default)]
struct Own {
    /// They do not overlap.
    all: Vec<Kept>,
    /// The number of stores when others may have written there last.
    hit: usize,
    /// Others may know an address of it.
    leaked: bool,
}

impl Own {
    fn meet(&self, at: i64, ty: Ty) -> Vec<Kept> {
        let end = at.saturating_add(ty.bytes() as i64);
        self.all.iter().copied().filter(|k| k.at < end && at < k.end()).collect()
    }

    /// Takes these bytes out. Those next to them stay one by one, so that it makes no difference how they were stored.
    fn cut(&mut self, d: &mut Dag, at: i64, ty: Ty) -> Result<(), String> {
        let gone = self.meet(at, ty);
        self.all.retain(|k| !gone.contains(k));
        for k in gone {
            let end = at.saturating_add(ty.bytes() as i64);
            for b in (k.at..k.end()).filter(|b| *b < at || *b >= end) {
                if d.width(k.v) as u32 != 8 * k.ty.bytes() {
                    return Err("a store to a part of a value that is no integer".into());
                }
                let v = d.cut(k.v, 8 * (b - k.at) as u8, 8);
                self.all.push(Kept { at: b, ty: Ty::I8, v, ..k })
            }
        }
        Ok(())
    }

    fn sorted(&self) -> Vec<Kept> {
        let mut all = self.all.clone();
        all.sort_unstable_by_key(|k| k.at);
        all
    }

    fn now(&self, t: &mut Trees, shared: &mut Shared, k: Kept, v: Val) -> N {
        if k.hit == self.hit {
            return k.v;
        }
        let w = t.d.width(k.v);
        shared.read(t, Read::Own(k, self.hit), None, v, w)
    }

    /// What others find there from a distance on.
    fn show(&self, t: &mut Trees, shared: &mut Shared, from: i64, v: Val, events: &mut Vec<Event>) {
        for k in self.sorted().into_iter().filter(|k| k.end() > from) {
            let (at, now) = (t.d.con(k.at as u64, 64), self.now(t, shared, k, v));
            events.push(Event { what: What::Kept, ty: k.ty, with: vec![at, now] })
        }
    }
}

/// A place in memory, with the type of what is there.
type Place = (Space, N, Ty);

/// Everything that decides what is read from memory.
#[derive(PartialEq, Eq, Hash)]
enum Read {
    /// The address, the stores before it, and the own stack if the address can lead there.
    Memory(Space, Ty, N, usize, Option<(usize, Vec<Kept>)>),
    /// A place of the own stack that others may have written to, with [`Own::hit`].
    Own(Kept, usize),
}

/// What both functions have in common.
#[derive(Default)]
struct Shared {
    params: Vec<N>,
    /// Results by the number of the event.
    results: FxMap<(usize, u32), N>,
    /// What was read, with the number of stores after the last call before it that may have written anything.
    reads: FxMap<Read, (N, usize)>,
    /// Numbers that cannot be anything, because something that happened before tells more about them.
    bound: FxMap<N, ()>,
    /// Values without a formula that were calculated from an address of the own stack.
    stack: FxMap<N, ()>,
    /// Floating-point numbers and vectors by how they are calculated.
    others: FxMap<(Op, Ty, Vec<N>), N>,
    wide: FxMap<[u8; 64], u32>,
    /// How two floating-point numbers compare.
    orders: FxMap<(N, N), [N; 2]>,
}

impl Shared {
    /// `since` as in [`Shared::reads`], nothing for a number that cannot be anything.
    fn read(&mut self, t: &mut Trees, of: Read, since: Option<usize>, v: Val, w: u8) -> N {
        let new = || (t.input(Leaf::Value(v), w, u64::MAX, 0), since.unwrap_or(0));
        let n = self.reads.entry(of).or_insert_with(new).0;
        if since.is_none() {
            self.bound.insert(n, ());
        }
        n
    }

    /// Whether the inputs of these formulas can have any values together. What was read from places that
    /// may overlap cannot.
    fn is_free(&self, t: &Trees, cone: &[N]) -> bool {
        let among = |n: &N| cone.binary_search(n).is_ok();
        let mut had: Vec<(usize, Place)> = vec![];
        for (of, (_, since)) in self.reads.iter().filter(|x| among(&x.1 .0)) {
            let Read::Memory(space, ty, at, ..) = of else { return false };
            let new = (*space, *at, *ty);
            if had.iter().any(|(n, old)| n == since && !is_apart(t, *old, new)) {
                return false;
            }
            had.push((*since, new))
        }
        !self.bound.keys().any(among)
    }

    /// Whether an address of the own stack is a part of a formula.
    fn has_stack(&self, t: &Trees, n: N) -> bool {
        let is = |x: &N| t.d.at(*x).f == F::In && (leaf(t, *x) == Leaf::Stack || self.stack.contains_key(x));
        t.d.cone(&[n]).iter().any(is)
    }

    /// An address of the own stack stays one in a vector or behind another operation without a formula.
    fn follow(&mut self, t: &Trees, f: &Func, v: Val) {
        let n = t.node[v.0 as usize];
        let has = |a: &Val| t.node[a.0 as usize] == 0 || self.has_stack(t, t.node[a.0 as usize]);
        if n != 0 && t.d.at(n).f == F::In && f.args(v).iter().any(has) {
            self.stack.insert(n, ());
        }
    }

    /// A value that is only known by the operation and its arguments, 0 if it cannot be told apart from others.
    fn other(&mut self, t: &mut Trees, f: &Func, v: Val) -> N {
        let args: Vec<N> = f.args(v).iter().map(|a| t.node[a.0 as usize]).collect();
        let op = match f.op(v) {
            Op::Undef | Op::Shuffle(_) => return 0,
            Op::Wide(n) => {
                let next = self.wide.len() as u32;
                Op::Wide(*self.wide.entry(f.wide[n as usize]).or_insert(next))
            }
            op => op,
        };
        if !f.is_pure(v) || args.contains(&0) {
            return 0;
        }
        // another calculation can have the same result
        t.vague = true;
        let args = t.m.all(&mut t.d, &args);
        let new = || t.input(Leaf::Value(v), f.ty(v).bits().min(64) as u8, u64::MAX, 0);
        *self.others.entry((op, f.ty(v), args)).or_insert_with(new)
    }

    /// A comparison of two floating-point numbers. The numbers of their values mean something else in each function.
    fn order(&mut self, t: &mut Trees, f: &Func, v: Val) -> Option<N> {
        let s = orders::set(f, v)?;
        let (x, y) = (t.node[s.x.0 as usize], t.node[s.y.0 as usize]);
        if x == 0 || y == 0 {
            return None;
        }
        let (x, y, of) = if x <= y { (x, y, s.of) } else { (y, x, orders::turned(s.of)) };
        let [p, q] = *self.orders.entry((x, y)).or_insert_with(|| {
            let p = t.input(Leaf::Order(s.x, s.y), 1, 1, 0);
            [p, if x == y { p } else { t.input(Leaf::Order(s.y, s.x), 1, 1, 0) }]
        });
        Some(orders::formula(&mut t.d, of, p, q))
    }
}

/// Compares two functions without branches: the same calls, stores and results for every input.
/// Stores below the entry of the stack only count if something else can read them.
pub fn same(f: &Func, g: &Func, work: u64) -> Result<Answer, String> {
    let is_same = f.abi.params == g.abi.params && f.abi.rets == g.abi.rets && f.abi.pops == g.abi.pops;
    if f.bits != g.bits || !is_same {
        return Err("the functions do not have the same parameters and results".into());
    }
    let mut t = Trees::below(f, &[]);
    let mut shared = Shared::default();
    let one = walk(&mut t, f, &mut shared)?;
    t.node = vec![0; g.insts.len()];
    let params = shared.params.len();
    let two = walk(&mut t, g, &mut shared)?;
    if one.len() != two.len() {
        return Err(format!("one has {} calls, stores and results, the other one {}", one.len(), two.len()));
    }
    if shared.params.len() != params {
        return Err("the functions do not have the same parameters".into());
    }
    let mut how = How::Form;
    for (a, b) in one.iter().zip(&two) {
        if a.what != b.what || a.ty != b.ty || a.with.len() != b.with.len() {
            return Err(format!("{:?} is not {:?}", a.what, b.what));
        }
        for (x, y) in a.with.iter().zip(&b.with).filter(|p| p.0 != p.1) {
            if t.d.width(*x) != t.d.width(*y) {
                return Err("values of different types".into());
            }
            let e = t.d.eq(*x, *y);
            let other = t.d.not(e);
            match impossible(&mut t, other, work) {
                Answer::Yes(h) => how = if h == How::Solver { h } else { how },
                // the values may never be there together, which does not matter if they always differ
                Answer::No(_) if t.d.number(e) != Some(0) && !shared.is_free(&t, &t.d.cone(&[*x, *y])) => {
                    return Ok(Answer::Unknown);
                }
                other => return Ok(other),
            }
        }
    }
    Ok(Answer::Yes(how))
}

fn walk(t: &mut Trees, f: &Func, shared: &mut Shared) -> Result<Vec<Event>, String> {
    let mut events: Vec<Event> = vec![];
    let mut own = Own::default();
    let mut number: FxMap<Val, usize> = FxMap::default();
    let (mut b, mut steps, mut stores) = (ENTRY, 0, 0);
    let mut latest = Val::NONE;
    // the number of stores after the last call that may have written anything, where this function wrote since
    // then, and whether a native instruction did
    let (mut since, mut written, mut wrote): (usize, Vec<Place>, bool) = (0, vec![], false);
    let mut set: Vec<N> = vec![];
    for (i, v) in f.block(ENTRY).params.iter().enumerate() {
        if i >= shared.params.len() {
            let n = t.input(Leaf::Value(*v), f.ty(*v).bits().min(64) as u8, u64::MAX, 0);
            shared.params.push(n)
        }
        if f.ty(*v).bits().min(64) as u8 != t.d.width(shared.params[i]) {
            return Err("the functions do not have the same parameters".into());
        }
        set.push(shared.params[i])
    }
    loop {
        steps += 1;
        if steps > f.blocks.len() {
            return Err("a loop".into());
        }
        let x = f.block(b);
        x.params.iter().zip(&set).for_each(|(p, n)| t.node[p.0 as usize] = *n);
        for v in &x.insts {
            latest = *v;
            let ty = f.ty(*v);
            let with = |t: &mut Trees| {
                let all: Vec<N> = f.args(*v).iter().map(|a| t.node[a.0 as usize]).collect();
                if all.contains(&0) {
                    return Err("values that cannot be compared".to_string());
                }
                Ok(t.m.all(&mut t.d, &all))
            };
            match f.op(*v) {
                Op::Load(m) if !m.hard => {
                    let at = with(t)?[0];
                    let place = distance(t, f, at).filter(|_| m.space == Space::Flat);
                    if place.is_none() && !own.all.is_empty() && shared.has_stack(t, at) {
                        return Err("a load from a place that can be in the own stack".into());
                    }
                    let there = place.map_or(vec![], |n| own.meet(n, ty));
                    t.node[v.0 as usize] = match there[..] {
                        [k] if Some(k.at) == place && k.ty == ty => own.now(t, shared, k, *v),
                        [] => {
                            let seen = !own.all.is_empty() && own.leaked && is_foreign(t, m, at);
                            let seen = seen.then(|| (own.hit, own.sorted()));
                            // a call may leave what is in the own stack as it was
                            let free = seen.is_none()
                                && !wrote
                                && (place.is_none() || stores == 0)
                                && written.iter().all(|p| is_apart(t, *p, (m.space, at, ty)));
                            let w = ty.bits().min(64) as u8;
                            let since = free.then_some(since);
                            shared.read(t, Read::Memory(m.space, ty, at, stores, seen), since, *v, w)
                        }
                        _ => return Err("a load of parts of several stores".into()),
                    }
                }
                Op::Alloc | Op::Release => return Err("memory with a size that is only known at run time".into()),
                Op::LoadMask(..) | Op::StoreMask(..) => return Err("lanes behind a mask".into()),
                op @ (Op::Load(_) | Op::Store(_) | Op::Call(_) | Op::Native(_)) => {
                    let with = with(t)?;
                    let effects = f.effects(*v);
                    // whether it can read and write what is in the own stack
                    let (mut reads, mut writes) = (effects.reads, effects.writes);
                    if let Op::Load(m) | Op::Store(m) = op {
                        let place = distance(t, f, with[0]).filter(|_| m.space == Space::Flat);
                        let foreign = own.leaked && is_foreign(t, m, with[0]);
                        let unclear = place.is_none() && shared.has_stack(t, with[0]);
                        if let (Op::Store(_), Some(n)) = (op, place) {
                            own.cut(&mut t.d, n, ty)?;
                            // others find what is above the entry
                            if !m.hard && n.saturating_add(ty.bytes() as i64) <= 0 {
                                own.all.push(Kept { at: n, ty, v: with[1], hit: own.hit });
                                continue;
                            }
                        }
                        if let Op::Store(_) = op {
                            if unclear && !own.all.is_empty() {
                                return Err("a store to a place that can be in the own stack".into());
                            }
                            if shared.has_stack(t, with[1]) {
                                return Err("an address of the own stack that others can read".into());
                            }
                        }
                        reads &= foreign || unclear || place.is_some_and(|n| !own.meet(n, ty).is_empty());
                        writes &= foreign
                    }
                    let what = match op {
                        Op::Load(m) => What::Load(m),
                        Op::Store(m) => What::Store(m),
                        Op::Call(n) => What::Call(Box::new(Call { args: vec![], ..f.calls[n as usize].clone() })),
                        Op::Native(n) => {
                            What::Native(Box::new(Native { at: 0, args: vec![], ..f.natives[n as usize].clone() }))
                        }
                        _ => unreachable!(),
                    };
                    if reads {
                        own.show(t, shared, i64::MIN, *v, &mut events)
                    }
                    if let Op::Call(_) | Op::Native(_) = op {
                        own.leaked |= with.iter().any(|n| shared.has_stack(t, *n));
                        // what a call may have changed is no address of the stack in the formulas any more
                        own.leaked |= (reads || writes) && own.all.iter().any(|k| shared.has_stack(t, k.v))
                    }
                    stores += effects.writes as usize;
                    match op {
                        Op::Store(m) => written.push((m.space, with[0], ty)),
                        Op::Native(_) => wrote |= effects.writes,
                        Op::Call(_) if effects.writes => {
                            written.clear();
                            (since, wrote) = (stores, false)
                        }
                        _ => {}
                    }
                    if writes {
                        own.hit = stores;
                        if reads {
                            // the events say what was there, so the number of stores tells the content from here on
                            own.all.clear()
                        }
                    }
                    number.insert(*v, events.len());
                    if let Op::Load(_) = op {
                        t.node[v.0 as usize] = result(t, shared, events.len(), 0, *v, ty)?
                    }
                    events.push(Event { what, ty, with })
                }
                Op::Get(n) => {
                    let of = number.get(&f.args(*v)[0]).copied().ok_or("a result without a call")?;
                    let r = result(t, shared, of, n, *v, ty)?;
                    let is_bound = match &events[of].what {
                        // the same call again may have the same results
                        What::Call(c) if !c.effects.writes => {
                            events[..of].iter().any(|e| matches!(&e.what, What::Call(d) if d.to == c.to))
                        }
                        What::Call(_) => false,
                        _ => true,
                    };
                    if is_bound {
                        shared.bound.insert(r, ());
                    }
                    t.node[v.0 as usize] = r
                }
                Op::Fcmp(_) => {
                    // three pairs of three numbers are not independent
                    t.vague = true;
                    let n = shared.order(t, f, *v);
                    t.node[v.0 as usize] = n.unwrap_or_else(|| t.input(Leaf::Value(*v), 1, 1, 0))
                }
                _ => {
                    if ty.is_int() {
                        t.enter(f, *v)
                    } else {
                        t.node[v.0 as usize] = shared.other(t, f, *v)
                    }
                    shared.follow(t, f, *v)
                }
            }
        }
        let nodes = |t: &Trees, all: &[Val]| all.iter().map(|v| t.node[v.0 as usize]).collect::<Vec<N>>();
        let last = |what: What, with: Vec<N>| Event { what, ty: Ty::I1, with };
        let e: &Edge = match &x.end {
            End::Jump(e) => e,
            End::Ret(all) => {
                events.push(last(What::Ret, nodes(t, all)));
                break;
            }
            End::Tail(n) => {
                let c = &f.calls[*n as usize];
                let with = nodes(t, &c.args);
                let given = with.iter().any(|n| shared.has_stack(t, *n));
                own.show(t, shared, if given { i64::MIN } else { c.sp }, latest, &mut events);
                events.push(last(What::Call(Box::new(Call { args: vec![], ..c.clone() })), with));
                break;
            }
            End::Stop => {
                events.push(last(What::Stop, vec![]));
                break;
            }
            End::Lost(to, all) => {
                let regs: Vec<Val> = [*to].into_iter().chain(all.iter().map(|x| x.1)).collect();
                own.show(t, shared, i64::MIN, latest, &mut events);
                events.push(last(What::Lost(all.iter().map(|x| x.0).collect()), nodes(t, &regs)));
                break;
            }
            _ => return Err("a branch".into()),
        };
        set = nodes(t, &e.args);
        b = e.to
    }
    if events.iter().any(|e| e.with.contains(&0)) {
        return Err("values that cannot be compared".into());
    }
    Ok(events)
}

fn result(t: &mut Trees, s: &mut Shared, event: usize, n: u32, v: Val, ty: Ty) -> Result<N, String> {
    let w = ty.bits().min(64) as u8;
    let r = *s.results.entry((event, n)).or_insert_with(|| t.input(Leaf::Value(v), w, u64::MAX, 0));
    if t.d.width(r) != w {
        return Err("values of different types".into());
    }
    Ok(r)
}

/// What an input stands for.
fn leaf(t: &Trees, n: N) -> Leaf {
    t.leaves[t.d.at(n).a as usize]
}

/// The input that an address is counted from, nothing for a plain number, and the distance.
fn address(t: &Trees, n: N) -> Option<(Option<N>, u64)> {
    let x = *t.d.at(n);
    let (base, k) = match x.f {
        F::Con => return Some((None, t.d.val(n))),
        F::Add => (x.a, t.d.number(x.b)?),
        _ => (n, 0),
    };
    (t.d.at(base).f == F::In).then_some((Some(base), k))
}

/// Whether two places have no byte in common, whatever they are counted from.
fn is_apart(t: &Trees, (s, x, a): Place, (r, y, b): Place) -> bool {
    let (Some((p, i)), Some((q, j))) = (address(t, x), address(t, y)) else { return false };
    let far = |i: u64, j: u64, size: Ty| i.wrapping_sub(j) & ones(t.d.width(x)) >= size.bytes() as u64;
    s == r && p == q && far(i, j, b) && far(j, i, a)
}

/// How far an address is from the entry of the stack.
fn distance(t: &Trees, f: &Func, n: N) -> Option<i64> {
    let (base, k) = address(t, n)?;
    (leaf(t, base?) == Leaf::Stack).then(|| signed(k, f.word()))
}

/// Whether an address is a pointer from elsewhere, which can be one that others got from this function.
fn is_foreign(t: &Trees, m: Mem, n: N) -> bool {
    let fixed = |base: Option<N>| base.is_none_or(|b| matches!(leaf(t, b), Leaf::Image | Leaf::Stack));
    m.space == Space::Flat && !address(t, n).is_some_and(|a| fixed(a.0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretend_ssa::text;

    fn of(body: &str) -> Func {
        let head = "func 0x140001000 64 f
abi (rcx: i64, rdx: i64) -> (rax: i64) keeps f0e8 ffc0
b0(v0: i64, v1: i64)
  v2: i64 = stack -0x10
  v3: i64 = stack -0x14
  v4: i64 = stack -0x4
  v9: i64 = stack -0x20
";
        text::parse(&format!("{head}{body}")).unwrap()
    }

    fn call(args: &str, effects: &str) -> String {
        format!("  v5 = call code 0x140002000 sp -0x40 ({args}) -> (rax: i64) keeps f0e8 ffc0 {effects}\n")
    }

    fn store(n: u32, at: &str, v: &str) -> String {
        format!("  v{n}: i64 = store {at} {v}\n")
    }

    fn load(n: u32, at: &str) -> String {
        format!("  v{n}: i64 = load {at}\n")
    }

    fn is_same(one: &str, two: &str) -> bool {
        matches!(same(&of(one), &of(two), 0), Ok(Answer::Yes(_)))
    }

    #[test]
    fn what_others_find_in_the_own_stack_counts() {
        let (first, second) = (store(6, "v2", "v0"), store(7, "v3", "v1"));
        let (reads, writes) = (call("", "reads"), call("rcx: v2", "writes"));
        let native = |ins: &str| {
            format!("  v5 = native 4801d8 add at 0x140001000 ({ins}) -> (op0: i64)\n  v6: i64 = get 0 v5\n  ret v6\n")
        };
        let before = format!("{}{}{reads}{}", load(6, "v2"), store(7, "v2", "v0"), load(8, "v2"));
        let back = format!(
            "{}  v6: i64 = get 0 v5\n{}{}{}",
            call("rcx: v2", "reads writes"),
            store(7, "v2", "v0"),
            store(8, "v6", "v1"),
            load(10, "v2")
        );
        let changed = format!("{first}{writes}{}", load(7, "v2"));
        // the address of the second place is in the first one, where the call may have left it
        let through = |v: &str| {
            let kept = format!("{}{}{}", store(6, "v2", "v9"), store(7, "v9", v), call("", "writes"));
            format!("{kept}{}{}  ret v10\n", load(8, "v2"), load(10, "v8"))
        };
        for (one, two) in [
            (through("v0"), through("v1")),
            // the upper half is the return address
            (store(6, "v4", "v0") + "  ret v0\n", store(6, "v4", "v1") + "  ret v0\n"),
            (format!("{first}{second}{reads}  ret v0\n"), format!("{second}{first}{reads}  ret v0\n")),
            (format!("{changed}  ret v7\n"), format!("{changed}  ret v0\n")),
            (format!("{before}  ret v8\n"), format!("{before}  ret v6\n")),
            (format!("{back}  ret v10\n"), format!("{back}  ret v0\n")),
            (format!("{first}  lost v1 ()\n"), store(6, "v2", "v1") + "  lost v1 ()\n"),
            (native("op0: v0, op1: v1"), native("op1: v0, op0: v1")),
        ] {
            assert!(is_same(&one, &one) && is_same(&two, &two), "{one}\n{two}");
            assert!(!is_same(&one, &two), "{one}\n{two}")
        }
    }

    #[test]
    fn an_address_of_the_stack_in_a_vector_is_followed() {
        let through = |v: &str| {
            let given = "  v10: v128 = splat v9\n  v11: v128 = store v1 v10\n";
            format!("{}{given}{}{}  ret v8\n", store(6, "v9", v), load(7, "v1"), load(8, "v7"))
        };
        assert!(!is_same(&through("v0"), &through("v1")))
    }

    #[test]
    fn what_only_the_function_sees_does_not_count() {
        let (first, reads, writes) = (store(6, "v2", "v0"), call("", "reads"), call("", "writes"));
        let (over, apart) = (store(7, "v3", "v1"), store(8, "v9", "v1"));
        let old = store(10, "v2", "v1");
        for (one, two) in [
            (format!("{first}{writes}  ret v1\n"), format!("{writes}  ret v1\n")),
            (format!("{first}{reads}{}  ret v7\n", load(7, "v2")), format!("{first}{reads}  ret v0\n")),
            (format!("{old}{first}{over}{reads}  ret v1\n"), format!("{first}{over}{reads}  ret v1\n")),
            (format!("{first}{apart}{reads}  ret v1\n"), format!("{apart}{first}{reads}  ret v1\n")),
        ] {
            assert!(is_same(&one, &two), "{one}\n{two}")
        }
    }

    #[test]
    fn compared_numbers_are_known_by_how_they_are_calculated() {
        let of = |v: &str, op: &str| {
            let head = "func 0x140001000 64 f\nabi (xmm0: f64, xmm1: f64) -> (rax: i64) keeps f0e8 ffc0\n";
            let body = format!("  {v}: f64 = {op} v0 v1\n  v3: i1 = flt {v} v0\n  v4: i64 = zext v3\n  ret v4\n");
            text::parse(&format!("{head}b0(v0: f64, v1: f64)\n{body}")).unwrap()
        };
        let f = of("v2", "fadd");
        assert!(matches!(same(&f, &of("v5", "fadd"), 0), Ok(Answer::Yes(_))));
        assert_eq!(same(&f, &of("v2", "fmul"), 0), Ok(Answer::Unknown))
    }

    /// A counterexample is only one if the values in it can be there together.
    #[test]
    fn numbers_that_belong_together_are_no_counterexample() {
        let (stored, read) = (store(6, "v0", "v1"), load(7, "v0"));
        let half = format!("{read}  v8: i32 = load v0\n  v10: i32 = trunc v7\n");
        let next = format!("{read}  v8: i64 = con 0x8\n  v10: i64 = add v0 v8\n");
        let again = format!("{next}{}{}", store(6, "v10", "v1"), load(11, "v0"));
        let native = "  v5 = native 4801d8 add at 0x140001000 (op0: v0, op1: v1) -> (op0: i64)\n  v6: i64 = get 0 v5\n";
        for (one, two) in [
            (format!("{stored}{read}  ret v7\n"), format!("{stored}  ret v1\n")),
            (format!("{stored}{read}  ret v7\n"), format!("{stored}{read}  ret v1\n")),
            // the store in between is next to it
            (format!("{again}  ret v7\n"), format!("{again}  ret v11\n")),
            (format!("{half}  v11: i64 = zext v8\n  ret v11\n"), format!("{half}  v11: i64 = zext v10\n  ret v11\n")),
            (format!("{native}  ret v6\n"), format!("{native}  v7: i64 = add v0 v1\n  ret v7\n")),
        ] {
            assert_eq!(same(&of(&one), &of(&two), 0), Ok(Answer::Unknown), "{one}\n{two}");
            assert_eq!(same(&of(&two), &of(&one), 0), Ok(Answer::Unknown), "{one}\n{two}")
        }
        // what was read decides nothing here, or can be anything
        let next = format!("{next}{}", load(11, "v10"));
        for (one, two) in [
            (format!("{stored}{read}  ret v0\n"), format!("{stored}  ret v1\n")),
            (format!("{read}  ret v7\n"), "  ret v1\n".to_string()),
            (format!("{next}  ret v7\n"), format!("{next}  ret v11\n")),
        ] {
            assert!(matches!(same(&of(&one), &of(&two), 0), Ok(Answer::No(_))), "{one}\n{two}")
        }
    }

    /// A branch on the lowest bits of a number and a condition behind it, that chooses and leads to one of two blocks.
    fn guarded(first: &str, second: &str) -> Func {
        let text = format!(
            "func 0x1000 64 ?
abi (rcx: i64, rdx: i64) -> (rax: i64) keeps f0e8 ffc0
b0(v0: i64, v1: i64)
  v2: i64 = con 0x3
  v3: i64 = and v0 v2
  v4: i64 = con 0x1
  v5: i1 = eq v3 v4
  {first}
b1()
{second}  v16: i64 = select v15 v0 v1
  if v15 b3() b4()
b2()
  ret v1
b3()
  ret v16
b4()
  v17: i64 = add v16 v4
  ret v17
"
        );
        text::parse(&text).unwrap()
    }

    #[test]
    fn branches_decide_what_is_behind_them() {
        // the square of an odd number is 1 above a multiple of 8
        let square = |of: &str, is: u64| {
            format!(
                "  v10: i64 = mul {of} {of}
  v11: i64 = con 0x7
  v12: i64 = and v10 v11
  v13: i64 = con {is:#x}
  v15: i1 = eq v12 v13
"
            )
        };
        let odd = "if v5 b1() b2()";
        for (first, second, known) in [
            (odd, square("v0", 1), Some(true)),
            (odd, square("v0", 4), Some(false)),
            (odd, square("v1", 1), None),
            ("if v5 b2() b1()", square("v0", 1), None),
            ("switch v3 0x1: b1() else b2()", square("v0", 1), Some(true)),
            ("switch v3 0x0: b2() 0x2: b2() 0x3: b2() else b1()", square("v0", 1), Some(true)),
            ("switch v3 0x0: b2() 0x2: b2() else b1()", square("v0", 4), Some(false)),
            // the bit above can be both
            ("switch v3 0x0: b2() 0x2: b2() else b1()", square("v0", 1).replace("0x7", "0xf"), None),
            // a case that no number of 8 bits is
            (
                "v6: i8 = trunc v0\n  switch v6 0x101: b2() else b1()",
                "  v14: i8 = con 0x1\n  v15: i1 = eq v6 v14\n".to_string(),
                None,
            ),
        ] {
            crate::trees::forget();
            let before = guarded(first, &second);
            let mut f = before.clone();
            let n = run(&mut f, &Settings::default());
            assert_eq!(pretend_ssa::check::check(&f), Vec::<String>::new());
            let to = match &f.block(Bb(1)).end {
                End::Jump(e) => Some(e.to == Bb(3)),
                _ => None,
            };
            assert_eq!((n, to), (if known.is_some() { 2 } else { 0 }, known), "{first}\n{second}");
            for i in 0..24 {
                assert_eq!(pretend_ssa::random::same(&before, &f, i), Ok(true), "{first}\n{second}")
            }
        }
        crate::trees::forget()
    }

    /// Thousands of choices by one condition are a single question, or its steps would not be enough for all.
    #[test]
    fn choices_that_share_a_condition() {
        const CHOICES: usize = 3_000;
        let mut second = "  v10: i64 = mul v0 v0\n  v11: i64 = con 0x7\n  v12: i64 = and v10 v11\n".to_string();
        second += "  v13: i64 = con 0x1\n  v15: i1 = eq v12 v13\n";
        for i in 20..20 + CHOICES {
            let last = if i == 20 { 1 } else { i - 1 };
            second += &format!("  v{i}: i64 = select v15 v{last} v0\n")
        }
        crate::trees::forget();
        let mut f = guarded("if v5 b1() b2()", &second);
        assert_eq!(run(&mut f, &Settings::default()), CHOICES + 2);
        assert_eq!(pretend_ssa::check::check(&f), Vec::<String>::new());
        crate::trees::forget()
    }

    /// A branch in a loop says something about this round and nothing about the next one.
    #[test]
    fn a_branch_counts_until_its_values_change() {
        let before = text::parse(
            "func 0x1000 64 ?
abi (rcx: i64, rdx: i64) -> (rax: i64) keeps f0e8 ffc0
b0(v0: i64, v1: i64)
  v2: i64 = con 0x7
  v3: i64 = con 0x1
  v4: i64 = con 0x3
  jump b1(v0)
b1(v6: i64)
  v7: i64 = and v6 v2
  v8: i1 = eq v7 v3
  if v8 b2() b3()
b2()
  v9: i64 = mul v6 v4
  v10: i64 = and v9 v2
  v11: i1 = eq v10 v4
  if v11 b1(v9) b4()
b3()
  ret v6
b4()
  ret v1
",
        )
        .unwrap();
        let mut f = before.clone();
        crate::trees::forget();
        assert_eq!(run(&mut f, &Settings::default()), 1);
        assert!(matches!(f.block(Bb(1)).end, End::If(..)) && matches!(f.block(Bb(2)).end, End::Jump(_)));
        for i in 0..24 {
            assert_eq!(pretend_ssa::random::same(&before, &f, i), Ok(true))
        }
        crate::trees::forget()
    }

    /// Only bits that can change the answer are tried, so no solver is needed.
    #[test]
    fn few_bits_of_large_numbers() {
        let body = |k: u64| {
            of(&format!(
                "  v5: i64 = mul v0 v0\n  v6: i64 = con 0x3\n  v7: i64 = and v5 v6\n  v8: i64 = con {k:#x}
  v10: i1 = ult v7 v8\n  v11: i64 = zext v10\n  ret v11\n"
            ))
        };
        assert!(matches!(always(&body(2), Val(10), 0), Answer::Yes(_)));
        assert!(matches!(always(&body(1), Val(10), 0), Answer::No(_)));
        assert!(matches!(never(&body(1), Val(10), 0), Answer::No(_)))
    }

    /// The number that a switch decides by is always 5, although it seems to depend on the input.
    #[test]
    fn a_state_that_is_always_the_same() {
        crate::trees::forget();
        let mut f = of("  v5: i64 = mul v0 v0
  v6: i64 = con 0x2
  v7: i64 = and v5 v6
  v8: i64 = con 0x5
  v10: i64 = xor v7 v8
  switch v10 0x5: b1() 0x7: b2() else b3()
b1()
  ret v0
b2()
  ret v1
b3()
  ret v5
");
        assert_eq!(run(&mut f, &Settings::default()), 1);
        let End::Switch(v, ..) = &f.block(ENTRY).end else { panic!("{}", text::print(&f)) };
        assert_eq!(f.con(*v), Some(5));
        crate::trees::forget()
    }

    /// A condition that was not looked at for lack of steps gets its turn in a later pass.
    #[test]
    fn conditions_without_steps_are_asked_again() {
        let body = "  v5: i64 = mul v0 v0\n  v6: i1 = ult v5 v0\n  v7: i64 = select v6 v0 v1\n  ret v7\n";
        for (steps, both) in [(1, false), (MOST_STEPS, true)] {
            crate::trees::forget();
            let mut f = of(body);
            assert_eq!(decided(&mut f, &Settings::default(), None, steps), 0);
            let known = Trees::of(&f).idle.keys().any(|k| k.1 == u64::MAX - 1);
            assert_eq!(known, both, "{steps}")
        }
        crate::trees::forget()
    }
}
