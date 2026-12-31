//! Compilers test a loop at its end and once more in front of it. Both tests become one at the top
//! again, also when the one in front was simplified for the first values.

use crate::edit::{by_may_fault, is_free, may_fault, rewrite_from, Tree};
use crate::{plain, Settings};
use pretend_core::code::FxMap;
use pretend_ssa::shape::homes;
use pretend_ssa::{Bb, Edge, End, Func, Op, Ty, Val, ENTRY};

/// Operations that follow each other in a test.
const DEEP: u32 = 8;

pub fn run(f: &mut Func, _: &Settings) -> usize {
    let t = Tree::of(f);
    let home = homes(f);
    let mut jobs: Vec<Job> = vec![];
    let mut starts: FxMap<Bb, usize> = FxMap::default();
    // the end of a block belongs to one loop at a time
    let mut taken: FxMap<Bb, ()> = FxMap::default();
    for head in &t.s.order {
        let Some(mut job) = find(f, &t, *head) else { continue };
        if taken.contains_key(&job.from) || taken.contains_key(&job.back) {
            continue;
        }
        taken.extend([(job.from, ()), (job.back, ())]);
        let from = job.from;
        let first = f.block(from).insts.len();
        let mut now = job.next.iter().copied().zip(job.first.iter().copied()).collect();
        let copied = copy(f, &t, &home, &job, job.test, from, &mut now);
        let copies = f.block(from).insts[first..].iter().filter(|v| may_fault(f, **v));
        job.risks = copies.map(|v| (*v, f.op(*v), f.inst(*v).a[1])).collect();
        starts.insert(from, first);
        if let Some(mut test) = copied {
            if job.turned {
                test = f.new_inst(Op::Not, Ty::I1, &[test], 0);
                f.block_mut(from).insts.push(test)
            }
            job.probe = test;
            jobs.push(job)
        }
    }
    if starts.is_empty() {
        return 0;
    }
    let (_, mut new) = rewrite_from(f, |b| starts.get(&b).copied().unwrap_or(usize::MAX), plain::rule);
    let probes: Vec<Val> = jobs.iter().map(|j| new.get(j.probe)).collect();
    for x in jobs.iter_mut().flat_map(|j| &mut j.risks) {
        *x = (new.get(x.0), x.1, new.get(x.2))
    }
    new.apply(f);
    let same: Vec<bool> = jobs
        .iter()
        .zip(probes)
        .map(|(j, probe)| {
            let same = match j.guard {
                Some(g) => alike(f, probe, g, DEEP),
                None => f.con(probe) == Some(1),
            };
            // the test in front has to do these as well, or the loop would do them too early
            let there = |v: Val| may_fault(f, v) && takes(f, probe, v, DEEP);
            same && j.risks.iter().all(|(v, op, by)| !by_may_fault(f, *op, *by) || there(*v))
        })
        .collect();
    starts.iter().for_each(|(b, first)| f.block_mut(*b).insts.truncate(*first));
    let users = if same.contains(&true) { users(f, &t, &home) } else { FxMap::default() };
    let old = f.blocks.len();
    let mut late: Vec<Late> = vec![];
    // which old block each new one comes after
    let mut fronts: Vec<Bb> = vec![];
    for (j, _) in jobs.into_iter().zip(same).filter(|x| x.1) {
        let Some(after) = needed_after(f, &t, &j, &users) else { continue };
        let top = f.new_block(f.block(j.head).from);
        let (from, out) = (j.from, j.out.to);
        match turn(f, &t, &home, j, top) {
            Some(params) => {
                late.extend(after.into_iter().map(|(v, k)| Late { old: v, new: params[k], region: out }));
                fronts.push(from)
            }
            None => f.blocks.truncate(top.0 as usize),
        }
    }
    if !late.is_empty() {
        for b in 0..f.blocks.len() {
            let at = if b < old { Bb(b as u32) } else { fronts[b - old] };
            let here: FxMap<Val, Val> = late.iter().filter(|l| t.over(l.region, at)).map(|l| (l.old, l.new)).collect();
            if !here.is_empty() {
                rename(f, Bb(b as u32), &here)
            }
        }
    }
    fronts.len()
}

/// A value that is a variable of the loop for everything behind the exit.
struct Late {
    old: Val,
    new: Val,
    region: Bb,
}

/// The blocks that use a value, other than its own.
fn users(f: &Func, t: &Tree, home: &[Option<Bb>]) -> FxMap<Val, Vec<Bb>> {
    let mut all: FxMap<Val, Vec<Bb>> = FxMap::default();
    for b in &t.s.order {
        let mut add = |v: Val| {
            if home.get(v.0 as usize).copied().flatten().is_some_and(|h| h != *b) {
                let l = all.entry(v).or_default();
                if l.last() != Some(b) {
                    l.push(*b)
                }
            }
        };
        let x = f.block(*b);
        x.insts.iter().flat_map(|v| f.args(*v)).for_each(|v| add(*v));
        x.end.each(&mut add);
        if let End::Tail(c) = x.end {
            f.calls[c as usize].args.iter().for_each(|v| add(*v))
        }
    }
    all
}

/// The exit is reached without a round of the loop afterwards, at least on paper. Values of the last
/// round that are used behind it have to be variables. Returns these with their numbers, or nothing if
/// one of them is no variable.
fn needed_after(f: &Func, t: &Tree, job: &Job, users: &FxMap<Val, Vec<Bb>>) -> Option<Vec<(Val, usize)>> {
    if job.guard.is_some() {
        return Some(vec![]);
    }
    let mut body: FxMap<Bb, ()> = [(job.head, ()), (job.back, ())].into_iter().collect();
    let mut work = vec![job.back];
    while let Some(b) = work.pop().filter(|b| *b != job.head) {
        work.extend(t.s.before[b.0 as usize].iter().filter(|p| body.insert(**p, ()).is_none()))
    }
    // a way that comes back to the end of the loop does not leave it
    if body.contains_key(&job.out.to) {
        return None;
    }
    let mut blocks: Vec<Bb> = body.keys().copied().collect();
    blocks.sort_unstable();
    let mut all = vec![];
    for v in blocks.iter().flat_map(|b| f.block(*b).params.iter().chain(&f.block(*b).insts)) {
        let Some(outside) = users.get(v) else { continue };
        let mut outside = outside.iter().filter(|b| !body.contains_key(b)).peekable();
        if outside.peek().is_none() {
            continue;
        }
        let only = t.s.before[job.out.to.0 as usize][..] == [job.back];
        if !only || !outside.all(|b| t.over(job.out.to, *b)) {
            return None;
        }
        all.push((*v, job.next.iter().position(|n| n == v)?))
    }
    Some(all)
}

fn rename(f: &mut Func, b: Bb, to: &FxMap<Val, Val>) {
    let new = |v: &mut Val| *v = to.get(v).copied().unwrap_or(*v);
    for v in f.block(b).insts.clone() {
        match f.op(v) {
            Op::Call(n) => f.calls[n as usize].args.iter_mut().for_each(new),
            Op::Native(n) => f.natives[n as usize].args.iter_mut().for_each(new),
            op => f.insts[v.0 as usize].a[..op.count()].iter_mut().for_each(new),
        }
    }
    f.block_mut(b).end.each_mut(new);
    if let End::Tail(c) = f.block(b).end {
        f.calls[c as usize].args.iter_mut().for_each(new)
    }
}

struct Job {
    head: Bb,
    /// The block in front of the loop and the one that jumps back.
    from: Bb,
    back: Bb,
    /// The arguments of the head from both.
    first: Vec<Val>,
    next: Vec<Val>,
    test: Val,
    on: bool,
    /// The condition in front, with the arguments of the exit from there.
    guard: Option<Val>,
    turned: bool,
    probe: Val,
    out: Edge,
    skipped: Vec<Val>,
    /// Divisions of the test with their divisors, for the first values.
    risks: Vec<(Val, Op, Val)>,
}

fn find(f: &Func, t: &Tree, head: Bb) -> Option<Job> {
    let before = &t.s.before[head.0 as usize];
    let [x, y] = before[..] else { return None };
    let (from, back) = if t.over(head, x) { (y, x) } else { (x, y) };
    if head == ENTRY || t.over(head, from) || !t.over(head, back) {
        return None;
    }
    let sides = |b: Bb| match &f.block(b).end {
        End::If(c, x, y) if x.to == head && y.to != head => Some((*c, true, x.clone(), y.clone())),
        End::If(c, x, y) if y.to == head && x.to != head => Some((*c, false, y.clone(), x.clone())),
        _ => None,
    };
    let (test, on, next, out) = sides(back)?;
    let mut job = Job {
        head,
        from,
        back,
        first: vec![],
        next: next.args,
        test,
        on,
        guard: None,
        turned: !on,
        probe: Val::NONE,
        out,
        skipped: vec![],
        risks: vec![],
    };
    if let End::Jump(e) = &f.block(from).end {
        job.first = e.args.clone();
        // a variable that is set to constants is a state, and those are followed
        let state = |v: &Val| matches!(f.op(*v), Op::Con(_) | Op::Select | Op::Param);
        return (!job.next.iter().any(state)).then_some(job);
    }
    let (guard, enters, first, skipped) = sides(from)?;
    if skipped.to != job.out.to {
        return None;
    }
    (job.guard, job.turned) = (Some(guard), enters != on);
    (job.first, job.skipped) = (first.args, skipped.args);
    Some(job)
}

fn copy(
    f: &mut Func,
    t: &Tree,
    home: &[Option<Bb>],
    job: &Job,
    v: Val,
    to: Bb,
    now: &mut FxMap<Val, Val>,
) -> Option<Val> {
    if let Some(x) = now.get(&v) {
        return Some(*x);
    }
    if !home[v.0 as usize].is_some_and(|b| t.over(job.head, b)) {
        return Some(v);
    }
    let mut i = *f.inst(v);
    if !f.is_pure(v) || now.len() > job.next.len() + 12 {
        return None;
    }
    for a in &mut i.a[..i.op.count()] {
        *a = copy(f, t, home, job, *a, to, now)?
    }
    let x = f.new_inst(i.op, i.ty, &i.a[..i.op.count()], i.from);
    f.block_mut(to).insts.push(x);
    now.insert(v, x);
    Some(x)
}

/// Whether `v` is computed with `x`.
fn takes(f: &Func, v: Val, x: Val, deep: u32) -> bool {
    v == x || deep > 0 && f.args(v).iter().any(|a| takes(f, *a, x, deep - 1))
}

fn alike(f: &Func, a: Val, b: Val, deep: u32) -> bool {
    let (x, y) = (f.inst(a), f.inst(b));
    if a == b {
        return true;
    }
    let args = || x.a[..x.op.count()].iter().zip(&y.a).all(|(a, b)| alike(f, *a, *b, deep - 1));
    x.op == y.op && x.ty == y.ty && f.is_pure(a) && f.is_pure(b) && (is_free(x.op) || deep > 0 && args())
}

/// Puts the test into the block `top` in front of the loop. Returns the variables of the loop there.
fn turn(f: &mut Func, t: &Tree, home: &[Option<Bb>], job: Job, top: Bb) -> Option<Vec<Val>> {
    let params: Vec<Val> = job.next.iter().map(|v| f.new_param(top, f.ty(*v))).collect();
    let mut now: FxMap<Val, Val> = job.next.iter().copied().zip(params.iter().copied()).collect();
    let test = copy(f, t, home, &job, job.test, top, &mut now)?;
    let (mut first, mut next) = (job.first.clone(), job.next.clone());
    let mut out = vec![];
    for (i, v) in job.out.args.iter().enumerate() {
        let other = job.skipped.get(i);
        let place =
            job.next.iter().zip(&job.first).position(|(n, a)| n == v && other.is_none_or(|o| alike(f, *a, *o, 0)));
        let inside = home[v.0 as usize].is_some_and(|b| t.over(job.head, b));
        out.push(match (place, other) {
            (Some(k), _) => params[k],
            (_, None) if !inside => *v,
            (_, Some(o)) if !inside && alike(f, *v, *o, 0) => *v,
            // a variable of the loop that only matters after it
            (_, Some(o)) => {
                first.push(*o);
                next.push(*v);
                f.new_param(top, f.ty(*v))
            }
            _ => return None,
        })
    }
    let (go, out) = (Edge { to: job.head, args: params.clone() }, Edge { to: job.out.to, args: out });
    f.block_mut(top).end = if job.on { End::If(test, go, out) } else { End::If(test, out, go) };
    f.block_mut(job.from).end = End::Jump(Edge { to: top, args: first });
    f.block_mut(job.back).end = End::Jump(Edge { to: top, args: next });
    Some(params)
}

#[cfg(test)]
mod tests {
    use pretend_ssa::random::same;
    use pretend_ssa::{check::check, text};

    /// The branch at the end of a loop goes to a block that is a part of the loop as well.
    #[test]
    fn both_ways_stay_in_the_loop() {
        let mut f = text::parse(
            "func 0x1000 64 ?
abi (rcx: i32, rdx: i32) -> (rax: i32) keeps f0e8 ffc0
b0(v0: i32, v1: i32)
  v2: i32 = con 0x0
  jump b1(v0, v2)
b1(v3: i32, v4: i32)
  jump b2(v3, v4)
b2(v5: i32, v6: i32)
  v7: i32 = con 0x9
  v8: i1 = ult v7 v6
  if v8 b5(v5) b3()
b3()
  v9: i32 = mul v5 v5
  v10: i32 = add v9 v1
  v11: i32 = con 0x1
  v12: i32 = add v6 v11
  v13: i1 = con 0x0
  if v13 b4() b1(v10, v12)
b4()
  v14: i32 = xor v10 v12
  jump b2(v14, v12)
b5(v15: i32)
  ret v15
",
        )
        .unwrap();
        let before = f.clone();
        super::run(&mut f, &crate::Settings::default());
        assert_eq!(check(&f), Vec::<String>::new());
        for i in 0..20 {
            assert_eq!(same(&before, &f, i), Ok(true))
        }
    }

    /// The code behind a loop uses what the last round computed: a variable, and in the second case
    /// also a value that is none.
    #[test]
    fn values_of_the_last_round() {
        for (last, turned) in [("v3", true), ("v5", false)] {
            let mut f = text::parse(&format!(
                "func 0x1000 64 ?
abi (rcx: i32) -> (rax: i32) keeps f0e8 ffc0
b0(v0: i32)
  v1: i32 = con 0x0
  jump b1(v1, v0)
b1(v2: i32, v4: i32)
  v5: i32 = xor v4 v2
  v6: i32 = con 0x21
  v3: i32 = mul v5 v6
  v7: i32 = con 0x1
  v8: i32 = add v2 v7
  v9: i32 = con 0x10
  v10: i1 = ult v8 v9
  if v10 b1(v8, v3) b2()
b2()
  jump b3(v3)
b3(v11: i32)
  v12: i32 = add {last} v0
  v13: i32 = xor v11 v12
  ret v13
"
            ))
            .unwrap();
            let before = f.clone();
            assert_eq!(super::run(&mut f, &crate::Settings::default()), turned as usize);
            assert_eq!(check(&f), Vec::<String>::new());
            for i in 0..20 {
                assert_eq!(same(&before, &f, i), Ok(true))
            }
        }
    }
}
