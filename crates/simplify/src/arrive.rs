//! A state in memory is loaded where the code decides with it. If a call or a store through a pointer may have
//! changed it on one way, that load is right for all of them. It moves to the ways that need it, and the others bring
//! what they stored.

use crate::edit::New;
use crate::places::{Event, Hit, Place, Places, What};
use crate::states::{LEAST_CASES, LEAST_NUMBERS};
use crate::Settings;
use pretend_ssa::shape::Shape;
use pretend_ssa::{Bb, End, Func, Op, Space, Ty, Val, ENTRY};

/// Loads that are looked at in one function, and blocks that a way is followed up.
const MOST_LOADS: usize = 16;
const UP: usize = 16;
/// Accesses to memory that are looked at for all of them.
const MOST_STEPS: usize = 1 << 22;

/// The function with such loads moved, if there are any.
pub fn run(f: &Func, set: &Settings) -> Option<Func> {
    let list = found(f);
    if list.is_empty() {
        return None;
    }
    let p = Places::of(f, set);
    let mut left = MOST_STEPS;
    let moves: Vec<_> = list.into_iter().filter_map(|(b, v)| Some((b, v, ways(f, &p, b, v, &mut left)?))).collect();
    if moves.is_empty() {
        return None;
    }
    let mut f = f.clone();
    let mut new = New::of(&f);
    for (b, v, ways) in moves {
        let ty = f.ty(v);
        let param = f.new_param(b, ty);
        for (from, stored) in p.s.before[b.0 as usize].iter().zip(ways) {
            let x = stored.unwrap_or_else(|| again(&mut f, *from, v));
            f.block_mut(*from).end.edges_mut().into_iter().filter(|e| e.to == b).for_each(|e| e.args.push(x))
        }
        f.block_mut(b).insts.retain(|x| *x != v);
        new.set(v, param)
    }
    new.apply(&mut f);
    Some(f)
}

/// The same load at the end of a block.
fn again(f: &mut Func, b: Bb, v: Val) -> Val {
    let i = *f.inst(v);
    let place = *f.inst(i.a[0]);
    let at = f.new_inst(place.op, place.ty, &[], i.from);
    let new = f.new_inst(i.op, i.ty, &[at], i.from);
    f.block_mut(b).insts.extend([at, new]);
    new
}

/// Loads of a fixed place that decide between several ways, in blocks to which several ways lead.
fn found(f: &Func) -> Vec<(Bb, Val)> {
    let s = Shape::of(f);
    let is_plain = |v: &Val| {
        let ordinary = matches!(f.op(*v), Op::Load(m) if !m.hard && m.space == Space::Flat);
        ordinary && f.ty(*v).is_int() && matches!(f.op(f.args(*v)[0]), Op::Stack(_) | Op::Image(_))
    };
    let mut all = vec![];
    for b in s.order.iter().filter(|b| **b != ENTRY && s.before[b.0 as usize].len() > LEAST_NUMBERS) {
        all.extend(f.block(*b).insts.iter().filter(|v| is_plain(v)).map(|v| (*b, *v)))
    }
    all.truncate(MOST_LOADS);
    all.retain(|x| cases(f, &s, x.1) >= LEAST_CASES);
    all
}

/// The ways between which the function decides with a value and numbers alone.
fn cases(f: &Func, s: &Shape, v: Val) -> usize {
    let mut from = vec![false; f.insts.len()];
    from[v.0 as usize] = true;
    let mut n = 0;
    for b in &s.order {
        let x = f.block(*b);
        for i in x.insts.iter().filter(|i| f.op(**i).count() > 0 && f.is_pure(**i)) {
            let is = |a: &Val| from[a.0 as usize];
            let args = f.args(*i);
            if args.iter().any(is) && args.iter().all(|a| is(a) || f.con(*a).is_some()) {
                from[i.0 as usize] = true
            }
        }
        n += match &x.end {
            End::If(c, ..) if from[c.0 as usize] => 1,
            End::Switch(c, all, _) if from[c.0 as usize] => all.len(),
            _ => 0,
        }
    }
    n
}

/// What the ways to a block stored at the place of a load, nothing for those of which that is not known. Only if
/// enough of them bring numbers.
fn ways(f: &Func, p: &Places, b: Bb, v: Val, left: &mut usize) -> Option<Vec<Option<Val>>> {
    let events = &p.events[b.0 as usize];
    let n = events.iter().position(|e| e.v == v)?;
    let What::Load(place, false) = events[n].what else { return None };
    let leaked = events[n].leaked;
    if events[..n].iter().any(|e| e.writes(f, &place, &p.derived, leaked) != Hit::No) {
        return None;
    }
    let before = &p.s.before[b.0 as usize];
    let all: Vec<Option<Val>> = before.iter().map(|from| stored(f, p, &place, leaked, f.ty(v), *from, left)).collect();
    let is_number = |v: &&Val| f.con(**v).is_some() || f.op(**v).count() > 0 && f.is_pure(**v);
    let numbers = all.iter().flatten().filter(is_number).count();
    let open = all.iter().filter(|x| x.is_none()).count();
    // the frame is always there, but a load of another place may fail where the program did not get to it
    let own = place.is_fixed() && !place.is_outside();
    let is_plain = |e: &Event| matches!(e.what, What::Load(_, false) | What::Store(_, false, _));
    let leads = |from: &Bb| f.edges(*from).iter().all(|e| e.to == b);
    let early = || events[..n].iter().all(is_plain) && before.iter().zip(&all).all(|x| x.1.is_some() || leads(x.0));
    (open > 0 && numbers >= open.max(LEAST_NUMBERS) && (own || early())).then_some(all)
}

/// What is at a place at the end of a block, by the last access on the only way there.
fn stored(f: &Func, p: &Places, place: &Place, leaked: u8, ty: Ty, mut b: Bb, left: &mut usize) -> Option<Val> {
    let same = |r: &Place| (r.space, r.addr, r.size) == (place.space, place.addr, place.size);
    for _ in 0..UP {
        for e in p.events[b.0 as usize].iter().rev() {
            *left = left.checked_sub(1)?;
            match e.what {
                // a part that only waits for another thread has to load it again
                What::Load(r, false) if same(&r) && !place.is_hidden(leaked) => return None,
                What::Load(r, false) if same(&r) => return (f.ty(e.v) == ty).then_some(e.v),
                What::Store(r, false, v) if same(&r) => return (f.ty(v) == ty).then_some(v),
                _ if e.writes(f, place, &p.derived, leaked) != Hit::No => return None,
                _ => {}
            }
        }
        let [one] = p.s.before[b.0 as usize][..] else { return None };
        b = one
    }
    None
}

#[cfg(test)]
mod tests {
    use crate::Settings;
    use pretend_ssa::{check::check, text, Bb, End, Func, Op};

    /// The parts of a function decide by a number at a place. All of them store the next one except for the first.
    fn parts(at: &str, first: &str) -> Func {
        text::parse(&format!(
            "func 0x140001000 64 f
abi (rcx: i64) -> (rax: i64) keeps f0e8 ffc0
b0(v0: i64)
  v1: i64 = {at}
  v2: i32 = con 0x1
  v3: i32 = store v1 v2
  jump b1()
b1()
  v5: i32 = load v1
  switch v5 0x0: b2() 0x1: b3() 0x2: b4() 0x3: b5() 0x4: b6() else b7()
b2()
  {first}
b3()
  v13: i32 = con 0x2
  v14: i32 = store v1 v13
  jump b1()
b4()
  v16: i32 = con 0x3
  v17: i32 = store v1 v16
  jump b1()
b5()
  v18: i32 = con 0x0
  v19: i32 = store v1 v18
  jump b1()
b6()
  ret v0
b7()
  v20: i64 = con 0x7
  ret v20
"
        ))
        .unwrap()
    }

    const GLOBAL: &str = "image 0x140005000";
    const FRAME: &str = "stack -0x18";

    /// The first part waits until another thread changes the number, so it cannot go on with the one it was reached by.
    #[test]
    fn a_part_that_waits_loads_again() {
        let f = super::run(&parts(GLOBAL, "jump b1()"), &Settings::default()).unwrap();
        assert_eq!(check(&f), Vec::<String>::new());
        let End::Jump(e) = &f.block(Bb(2)).end else { panic!("{}", text::print(&f)) };
        assert!(matches!(f.op(e.args[0]), Op::Load(_)), "{}", text::print(&f));
        assert_eq!(f.block(Bb(2)).insts.last(), e.args.first());
        // nothing else can change it in the frame, and all ways are known there
        assert!(super::run(&parts(FRAME, "jump b1()"), &Settings::default()).is_none())
    }

    /// A load of a global does not move to a place from which the program may go elsewhere without it.
    #[test]
    fn a_load_that_may_fail_does_not_come_earlier() {
        let call = "v10 = call code 0x140002000 sp -0x48 (rcx: v1) -> () keeps f0e8 ffc0 reads writes\n  ";
        let test = "v8: i64 = con 0x9\n  v9: i1 = ult v0 v8\n  if v9 b1() b6()";
        for (at, end, moves) in [(GLOBAL, "jump b1()", true), (GLOBAL, test, false), (FRAME, test, true)] {
            let f = super::run(&parts(at, &format!("{call}{end}")), &Settings::default());
            assert_eq!(f.is_some(), moves, "{at} {end}");
            f.iter().for_each(|f| assert_eq!(check(f), Vec::<String>::new(), "{at} {end}"))
        }
    }
}
