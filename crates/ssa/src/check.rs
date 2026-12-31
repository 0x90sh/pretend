//! Checks that a function is well formed. Every pass must leave it so.

use crate::shape::{homes, Shape};
use crate::wide::{mask_of, Alu, Cmp};
use crate::{Bb, End, Func, Op, Place, Spot, To, Ty, Val, ENTRY};
use pretend_core::code::FxMap;

/// The first mistakes, empty if there are none.
pub fn check(f: &Func) -> Vec<String> {
    if let Err(e) = exists(f) {
        return vec![e];
    }
    let mut bad = vec![];
    let s = Shape::of(f);
    let home = homes(f);
    let mut place = vec![0u32; f.insts.len()];
    for b in f.ids() {
        let x = f.block(b);
        x.insts.iter().enumerate().for_each(|(i, v)| place[v.0 as usize] = i as u32 + 1);
        x.params.iter().filter(|v| f.op(**v) != Op::Param).for_each(|v| bad.push(format!("v{} is no parameter", v.0)))
    }
    let kinds: Vec<Ty> = f.block(ENTRY).params.iter().map(|v| f.ty(*v)).collect();
    if kinds != f.abi.params.iter().map(|p| p.ty).collect::<Vec<_>>() {
        bad.push("the first block does not take the parameters of the function".into())
    }
    if f.low > 0 {
        bad.push(format!("the stack of the function starts {:#x} above the return address", f.low))
    }
    for b in &s.order {
        let x = f.block(*b);
        let mut used = |v: Val, at: u32| match home.get(v.0 as usize) {
            Some(Some(h)) if *h == *b && place[v.0 as usize] < at => {}
            Some(Some(h)) if *h != *b && s.dominates(*h, *b) => {}
            _ => bad.push(format!("b{}: v{} is used where it has no value", b.0, v.0)),
        };
        for (i, v) in x.insts.iter().enumerate() {
            f.args(*v).iter().for_each(|a| used(*a, i as u32 + 1))
        }
        x.end.each(|v| used(v, u32::MAX));
        if let End::Tail(c) = &x.end {
            f.calls[*c as usize].args.iter().for_each(|v| used(*v, u32::MAX))
        }
        for v in &x.insts {
            if let Err(e) = types(f, *v) {
                bad.push(format!("b{}: v{}: {e}", b.0, v.0))
            }
        }
        let kinds = |all: &[Val]| all.iter().map(|v| f.ty(*v)).collect::<Vec<Ty>>();
        for e in x.end.edges() {
            if kinds(&f.block(e.to).params) != kinds(&e.args) {
                bad.push(format!("b{}: the values for b{} do not fit its parameters", b.0, e.to.0))
            }
            if e.to == ENTRY {
                bad.push(format!("b{}: jumps to the first block", b.0))
            }
        }
        match &x.end {
            End::Open => bad.push(format!("b{} has no end", b.0)),
            End::If(c, ..) if f.ty(*c) != Ty::I1 => bad.push(format!("b{}: the condition is no bit", b.0)),
            End::Switch(c, ..) if !f.ty(*c).is_int() => {
                bad.push(format!("b{}: the value of the switch is no integer", b.0))
            }
            End::Ret(all) if all.len() != f.abi.rets.len() => {
                bad.push(format!("b{}: returns {} values instead of {}", b.0, all.len(), f.abi.rets.len()))
            }
            End::Ret(all) => {
                let (got, want) = (kinds(all), f.abi.rets.iter().map(|p| p.ty).collect::<Vec<Ty>>());
                if got != want {
                    bad.push(format!("b{}: returns {got:?} instead of {want:?}", b.0))
                }
            }
            End::Tail(n) if !is_served(f, *n) => {
                bad.push(format!("b{}: the values for the call at its end do not fit", b.0))
            }
            _ => {}
        }
        if bad.len() > 20 {
            break;
        }
    }
    // addresses can only be followed if all values are where they are used
    if bad.is_empty() {
        bad = released(f, &s)
    }
    bad
}

/// Whether there is everything that the function refers to by a number. Nothing else can be looked at before.
fn exists(f: &Func) -> Result<(), String> {
    let all = |b: Bb, list: &[Val]| match list.iter().find(|v| v.0 as usize >= f.insts.len()) {
        Some(v) => Err(format!("b{}: v{} does not exist", b.0, v.0)),
        None => Ok(()),
    };
    let call = |b: Bb, n: u32| match f.calls.get(n as usize) {
        Some(c) => all(b, &c.args),
        None => Err(format!("b{}: the call {n} does not exist", b.0)),
    };
    for b in f.ids() {
        all(b, &f.block(b).params)?;
        all(b, &f.block(b).insts)?
    }
    let mut seen = vec![false; f.blocks.len()];
    let mut work = vec![ENTRY];
    while let Some(b) = work.pop() {
        match seen.get_mut(b.0 as usize) {
            None => return Err(format!("b{} does not exist", b.0)),
            Some(true) => continue,
            Some(s) => *s = true,
        }
        let x = f.block(b);
        for v in &x.insts {
            match f.op(*v) {
                Op::Call(n) => call(b, n)?,
                Op::Native(n) if n as usize >= f.natives.len() => {
                    return Err(format!("b{}: the native instruction {n} does not exist", b.0));
                }
                _ => all(b, f.args(*v))?,
            }
        }
        let mut used = vec![];
        x.end.each(|v| used.push(v));
        all(b, &used)?;
        if let End::Tail(n) = x.end {
            call(b, n)?
        }
        work.extend(x.end.edges().iter().map(|e| e.to))
    }
    Ok(())
}

/// Whether a call gets what its convention lists.
fn is_served(f: &Func, n: u32) -> bool {
    let c = &f.calls[n as usize];
    let skip = (c.to == To::Value) as usize;
    c.args.len() == c.abi.params.len() + skip
        && c.args[..skip].iter().all(|v| f.ty(*v) == f.word())
        && c.args[skip..].iter().zip(&c.abi.params).all(|(v, p)| f.ty(*v) == p.ty)
}

/// Uses of memory from [`Op::Alloc`] that is gone on every way there. If it is only gone on some ways, the
/// condition of a branch may rule those out.
fn released(f: &Func, s: &Shape) -> Vec<String> {
    if f.insts.iter().all(|i| i.op != Op::Release) {
        return vec![];
    }
    let mut areas: Vec<(Val, Bb)> = vec![];
    for b in &s.order {
        areas.extend(f.block(*b).insts.iter().filter(|v| f.op(**v) == Op::Alloc).map(|v| (*v, *b)))
    }
    let number: FxMap<Val, usize> = areas.iter().enumerate().map(|(n, a)| (a.0, n)).collect();
    // what takes, uses or releases such memory, with the number of it
    let mut steps: Vec<Vec<(Val, usize)>> = vec![];
    for b in &s.order {
        let mut list = vec![];
        for v in &f.block(*b).insts {
            let used = if f.op(*v) == Op::Alloc { vec![*v] } else { touched(f, *v) };
            list.extend(used.iter().filter_map(|a| number.get(a)).map(|n| (*v, *n)))
        }
        steps.push(list)
    }
    let mut bad = vec![];
    for (k, part) in areas.chunks(64).enumerate() {
        // what is only taken after a block was entered
        let mut under = vec![0u64; f.blocks.len()];
        for (i, (_, b)) in part.iter().enumerate() {
            let mut b = *b;
            loop {
                under[b.0 as usize] |= 1u64 << i;
                let over = s.over[b.0 as usize];
                if over == b {
                    break;
                }
                b = over
            }
        }
        // a release takes everything along that is newer
        let newer = |n: usize| {
            let b = areas[n].1;
            let older = part.iter().enumerate().filter(|(i, a)| a.1 == b && k * 64 + i < n);
            older.fold(under[b.0 as usize], |all, (i, _)| all & !(1u64 << i))
        };
        let through = |mut gone: u64, steps: &[(Val, usize)], say: &mut dyn FnMut(Val)| {
            for (v, n) in steps {
                let own = if n / 64 == k { 1u64 << (n % 64) } else { 0 };
                match f.op(*v) {
                    Op::Alloc => gone &= !own,
                    op => {
                        if gone & own != 0 {
                            say(*v)
                        }
                        if op == Op::Release {
                            gone |= newer(*n)
                        }
                    }
                }
            }
            gone
        };
        let mut after = vec![u64::MAX; s.order.len()];
        let before = |after: &[u64], i: usize| {
            let ways = s.before[s.order[i].0 as usize].iter().map(|b| after[s.place[b.0 as usize] as usize]);
            if i == 0 {
                0
            } else {
                ways.fold(u64::MAX, |all, gone| all & gone)
            }
        };
        let mut changed = true;
        while changed {
            changed = false;
            for (i, list) in steps.iter().enumerate() {
                let new = through(before(&after, i), list, &mut |_| {});
                changed |= std::mem::replace(&mut after[i], new) != new
            }
        }
        for (i, list) in steps.iter().enumerate() {
            let b = s.order[i];
            let mut say = |v: Val| bad.push(format!("b{}: v{} uses memory that was released", b.0, v.0));
            through(before(&after, i), list, &mut say);
        }
    }
    bad
}

/// What the addresses of memory that an instruction uses or releases were calculated from.
fn touched(f: &Func, v: Val) -> Vec<Val> {
    match f.op(v) {
        Op::Load(_) | Op::Store(_) | Op::LoadMask(..) | Op::StoreMask(..) => vec![area(f, f.args(v)[0])],
        Op::Release => vec![f.args(v)[0]],
        Op::Native(n) => {
            let n = &f.natives[n as usize];
            let is_used = |p: &Place| matches!(p, Place::Address(_)) && (n.effects.reads || n.effects.writes);
            n.ins.iter().zip(&n.args).filter(|x| is_used(x.0)).map(|x| area(f, *x.1)).collect()
        }
        _ => vec![],
    }
}

/// What an address was calculated from.
fn area(f: &Func, mut v: Val) -> Val {
    // the distance between two addresses leads from one to the other
    let is_distance = |v: Val| match (f.op(v), f.args(v)) {
        (Op::Sub, [_, k]) | (Op::Neg, [k]) => f.con(*k).is_none(),
        _ => false,
    };
    for _ in 0..8 {
        match (f.op(v), f.args(v)) {
            (Op::Add | Op::Sub, [a, k]) if !is_distance(*k) => v = *a,
            _ => break,
        }
    }
    v
}

fn types(f: &Func, v: Val) -> Result<(), String> {
    let i = f.inst(v);
    let a: Vec<Ty> = f.args(v).iter().map(|v| f.ty(*v)).collect();
    let same = i.ty.is_vector() && a.iter().all(|t| *t == i.ty);
    let lane = |t: Ty| !matches!(t, Ty::I1 | Ty::F80) && !t.is_vector();
    let part = |t: Ty| !matches!(t, Ty::I1 | Ty::F80);
    let lane_ok = |l: Ty, o: Alu| match o {
        Alu::Float(o) => matches!(l, Ty::F32 | Ty::F64) && o.is_for(l),
        _ => lane(l) && l.is_int(),
    };
    let ok = match i.op {
        Op::Param => return Err("a parameter in the middle of a block".into()),
        Op::Con(n) => i.ty.is_int() && n & !i.ty.mask() == 0,
        Op::Wide(n) => (i.ty.is_vector() || i.ty == Ty::F80) && (n as usize) < f.wide.len(),
        Op::Real(n) => matches!(i.ty, Ty::F32 | Ty::F64) && n & !i.ty.mask() == 0,
        Op::Stack(_) | Op::Image(_) => i.ty == f.word(),
        Op::Undef => true,
        // a bit has no bytes that could change places
        Op::Bswap if i.ty == Ty::I1 => false,
        op if op.is_compare() => i.ty == Ty::I1 && a[0] == a[1] && a[0].is_int(),
        Op::Select => a[0] == Ty::I1 && a[1] == i.ty && a[2] == i.ty,
        Op::Zext | Op::Sext => a[0].bits() <= i.ty.bits() && a[0].is_int() && i.ty.is_int(),
        Op::Trunc => a[0].bits() >= i.ty.bits() && a[0].is_int() && i.ty.is_int(),
        Op::Lane(n) => (part(i.ty) || i.ty == Ty::I1) && a[0].is_vector() && n as u32 + i.ty.bytes() <= a[0].bytes(),
        Op::Put(n) => {
            (part(a[1]) || a[1] == Ty::I1)
                && a[0] == i.ty
                && i.ty.is_vector()
                && n as u32 + a[1].bytes() <= i.ty.bytes()
        }
        Op::And | Op::Or | Op::Xor | Op::Not if i.ty.is_vector() => a.iter().all(|t| *t == i.ty),
        Op::Raw => a[0].bits() == i.ty.bits() && i.ty.bits() <= 64,
        Op::Float(o) => o.is_for(i.ty) && a.iter().all(|t| *t == i.ty),
        Op::Fcmp(_) => i.ty == Ty::I1 && a[0] == a[1] && a[0].is_float(),
        Op::Turn(t) => t.fits(a[0], i.ty) && (a[0].is_float() || i.ty.is_float()),
        Op::Each(l, o) => same && lane_ok(l, o),
        Op::EachCmp(l, c) => {
            let ok = if matches!(c, Cmp::Float(_)) { matches!(l, Ty::F32 | Ty::F64) } else { lane(l) && l.is_int() };
            ok && a[0] == a[1] && a[0].is_vector() && i.ty == mask_of(a[0], l)
        }
        Op::EachTurn(from, to, t) => lane(from) && lane(to) && t.fits(from, to) && a[0].is_vector() && i.ty.is_vector(),
        Op::Spread(l) => lane(l) && i.ty.is_vector() && a[0] == mask_of(i.ty, l),
        Op::Signs(l) => lane(l) && a[0].is_vector() && i.ty == mask_of(a[0], l),
        Op::Blend(l) | Op::Compress(l) | Op::Expand(l) => {
            lane(l) && i.ty.is_vector() && a[0] == mask_of(i.ty, l) && a[1] == i.ty && a[2] == i.ty
        }
        Op::Splat => part(a[0]) && i.ty.is_vector() && a[0].bits() < i.ty.bits(),
        Op::Shuffle(n) => {
            let fits = f.shuffles.get(n as usize).is_some_and(|s| s.len() == i.ty.bytes() as usize);
            fits && i.ty.is_vector() && a[0].is_vector() && a[0] == a[1]
        }
        Op::Pick(l) | Op::Pick2(l) => lane(l) && same,
        Op::PickBytes => same,
        Op::LoadMask(_, l) => {
            lane(l) && a[0] == f.word() && i.ty.is_vector() && a[1] == mask_of(i.ty, l) && a[2] == i.ty
        }
        Op::StoreMask(_, l) => {
            lane(l) && a[0] == f.word() && i.ty.is_vector() && a[1] == mask_of(i.ty, l) && a[2] == i.ty
        }
        Op::Alloc => a[0] == f.word() && i.ty == f.word(),
        Op::Release => a[0] == i.ty && f.op(f.args(v)[0]) == Op::Alloc,
        Op::Load(_) => a[0] == f.word(),
        Op::Store(_) => a[0] == f.word() && a[1] == i.ty,
        Op::Call(n) => is_served(f, n),
        Op::Native(n) => {
            let c = &f.natives[n as usize];
            c.ins.len() == c.args.len()
                && c.ins.iter().zip(&a).all(|(p, t)| match p {
                    Place::Address(_) => *t == f.word(),
                    Place::Fixed(Spot::Flags | Spot::Mxcsr) => *t == Ty::I32,
                    Place::Fixed(Spot::Control | Spot::Status) => *t == Ty::I16,
                    Place::Fixed(Spot::St(_)) => *t == Ty::F80,
                    Place::Fixed(Spot::Mask(_)) => *t == Ty::I64,
                    _ => true,
                })
        }
        Op::Get(n) => match f.op(f.args(v)[0]) {
            Op::Call(c) => {
                let of = f.calls.get(c as usize).and_then(|c| c.abi.rets.get(n as usize));
                of.is_some_and(|p| p.ty == i.ty)
            }
            Op::Native(c) => {
                let of = f.natives.get(c as usize).and_then(|c| c.outs.get(n as usize));
                of.is_some_and(|p| p.1 == i.ty)
            }
            _ => false,
        },
        _ => a.iter().all(|t| *t == i.ty) && i.ty.is_int(),
    };
    if ok {
        Ok(())
    } else {
        Err(format!("{:?} of {a:?} does not give {:?}", i.op, i.ty))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::parse;
    use crate::{Edge, Part};

    fn func(body: &str) -> Func {
        let head = "func 0x1000 64 f\nabi (rcx: i64, rdx: i1) -> (rax: i64) keeps f0e8 ffc0\nb0(v0: i64, v1: i1)";
        parse(&format!("{head}\n{body}")).unwrap()
    }

    #[test]
    fn results_have_the_types_of_the_convention() {
        assert_eq!(check(&func("  ret v0\n")), Vec::<String>::new());
        assert_eq!(check(&func("  v2: i32 = trunc v0\n  ret v2\n")), ["b0: returns [I32] instead of [I64]"]);
        assert_eq!(check(&func("  ret v0 v1\n")), ["b0: returns 2 values instead of 1"])
    }

    #[test]
    fn a_switch_needs_an_integer() {
        let of = |value: &str| {
            let ways = "  switch v2 0x0: b1() else b2()\nb1()\n  ret v0\nb2()\n  ret v0\n";
            check(&func(&format!("  v2: {value} v0\n{ways}")))
        };
        assert_eq!(of("i8 = trunc"), Vec::<String>::new());
        assert_eq!(of("f64 = raw"), ["b0: the value of the switch is no integer"])
    }

    #[test]
    fn calls_at_the_end_get_what_they_take() {
        let end = "(rcx: v0) -> (rax: i64) keeps f0e8 ffc0 reads writes state";
        let code = func(&format!("  tail code 0x2000 sp 0x0 {end}\n"));
        let value = func(&format!("  v2: i64 = load v0\n  tail value v2 sp 0x0 {end}\n"));
        let is_wrong = |f: &Func| check(f) == ["b0: the values for the call at its end do not fit"];
        for f in [&code, &value] {
            assert_eq!(check(f), Vec::<String>::new());
            let mut g = f.clone();
            g.calls[0].abi.params[0].ty = Ty::I32;
            assert!(is_wrong(&g), "{:?}", check(&g));
            let mut g = f.clone();
            g.calls[0].abi.params.push(Part { at: Spot::Reg(2), ty: Ty::I64 });
            assert!(is_wrong(&g), "{:?}", check(&g));
            let mut g = f.clone();
            g.calls[0].args.clear();
            assert!(is_wrong(&g), "{:?}", check(&g))
        }
        let half = func(&format!("  v2: i32 = load v0\n  tail value v2 sp 0x0 {end}\n"));
        assert!(is_wrong(&half), "{:?}", check(&half));
        let half = func(&format!("  v2: i32 = load v0\n  v3 = call value v2 sp 0x0 {end}\n  ret v0\n"));
        assert_eq!(check(&half).len(), 1)
    }

    #[test]
    fn what_does_not_exist_is_reported() {
        let of = |change: &dyn Fn(&mut Func)| {
            let mut f = func("  v2: i64 = load v0\n  ret v2\n");
            change(&mut f);
            check(&f)
        };
        let end = |e: End| of(&|f| f.block_mut(ENTRY).end = e.clone());
        assert_eq!(end(End::Ret(vec![Val(9)])), ["b0: v9 does not exist"]);
        assert_eq!(end(End::Jump(Edge::new(Bb(7)))), ["b7 does not exist"]);
        assert_eq!(end(End::Tail(3)), ["b0: the call 3 does not exist"]);
        assert_eq!(of(&|f| f.insts[2].a[0] = Val::NONE), [format!("b0: v{} does not exist", u32::MAX)]);
        assert_eq!(of(&|f| f.insts[2].op = Op::Call(0)), ["b0: the call 0 does not exist"]);
        assert_eq!(of(&|f| f.insts[2].op = Op::Native(0)), ["b0: the native instruction 0 does not exist"]);
        assert_eq!(of(&|f| f.block_mut(ENTRY).insts.push(Val(3))), ["b0: v3 does not exist"]);
        assert_eq!(of(&|f| f.blocks.clear()), ["b0 does not exist"]);
        // a block that nothing leads to may be a leftover
        assert_eq!(
            of(&|f| {
                let b = f.new_block(0);
                f.block_mut(b).end = End::Ret(vec![Val(9)])
            }),
            Vec::<String>::new()
        )
    }

    #[test]
    fn a_bit_has_no_bytes_to_swap() {
        let swap = |ty: &str| check(&func(&format!("  v2: {ty} = trunc v0\n  v3: {ty} = bswap v2\n  ret v0\n")));
        assert_eq!(swap("i1").len(), 1);
        for ty in ["i8", "i16", "i32", "i64"] {
            assert_eq!(swap(ty), Vec::<String>::new())
        }
    }

    /// Memory that is given back in one block and used in another one.
    #[test]
    fn released_memory_is_not_used_in_other_blocks() {
        let one = "  v10: i64 = release v3\n";
        let two = "  v11: i64 = release v3\n";
        let load = "  v20: i64 = load v3\n  ret v20\n";
        let next = |first: &str, then: &str| format!("{first}  jump b1()\nb1()\n{then}");
        let sides = |yes: &str, no: &str, then: &str| {
            format!("  if v1 b1() b2()\nb1()\n{yes}  jump b3()\nb2()\n{no}  jump b3()\nb3()\n{then}")
        };
        let masked = "  v20: v128 = undef
  v21: i8 = con 0x1
  v22: v128 = loadmask.i32 v3 v21 v20
  v23: v128 = storemask.i32 v3 v21 v20
  ret v0
";
        let native = "  v20 = native 8b01 mov at 0x1000 (at1: v3) -> (op0: i32) reads\n  ret v0\n";
        let distance = format!("  v6: i64 = sub v0 v3\n{one}");
        let away = "  v7: i64 = add v3 v6\n  v20: i64 = load v7\n  ret v20\n";
        for (name, body, uses) in [
            ("the next block", next(one, load), vec![20]),
            ("both sides", sides(one, two, load), vec![20]),
            // the condition may be the same as that of the use
            ("one side", sides(one, "", load), vec![]),
            ("newer memory", next(one, "  v20: i64 = load v4\n  ret v20\n"), vec![20]),
            ("older memory", next("  v10: i64 = release v4\n", load), vec![]),
            ("twice", sides(one, two, "  v20: i64 = release v3\n  ret v0\n"), vec![20]),
            ("a masked access", next(one, masked), vec![22, 23]),
            ("a native instruction", next(one, native), vec![20]),
            ("a distance to other memory", next(&distance, away), vec![]),
        ] {
            let start = "  v2: i64 = con 0x20\n  v3: i64 = alloc v2\n  v4: i64 = alloc v2\n  v5: i64 = store v3 v0\n";
            let got = check(&func(&format!("{start}{body}")));
            let got: Vec<&str> = got.iter().filter_map(|b| b.split_once(": ")).map(|b| b.1).collect();
            let want: Vec<String> = uses.iter().map(|v| format!("v{v} uses memory that was released")).collect();
            assert_eq!(got, want, "{name}")
        }
    }

    #[test]
    fn memory_that_a_loop_takes_again_is_there() {
        let body = |use_at: &str| {
            format!(
                "  v2: i64 = con 0x20
  jump b1(v0)
b1(v3: i64)
  v4: i64 = alloc v2
  v5: i64 = store v4 v3
  v6: i64 = load v4
  v7: i64 = release v4
  v8: i64 = sub v3 v2
  v9: i64 = con 0x0
  v10: i1 = eq v8 v9
  if v10 b2() b1(v8)
b2()
  v11: i64 = load {use_at}
  ret v11
"
            )
        };
        assert_eq!(check(&func(&body("v0"))), Vec::<String>::new());
        assert_eq!(check(&func(&body("v4"))), ["b2: v11 uses memory that was released"])
    }

    #[test]
    fn any_number_of_pieces_is_followed() {
        let of = |release: usize, used: usize| {
            let mut s = String::from("  v2: i64 = con 0x20\n");
            (0..150).for_each(|i| s += &format!("  v{}: i64 = alloc v2\n", 10 + i));
            s += &format!("  v3: i64 = release v{}\n  jump b1()\nb1()\n", 10 + release);
            check(&func(&format!("{s}  v4: i64 = load v{}\n  ret v4\n", 10 + used))).len()
        };
        for (release, used) in [(0, 0), (0, 149), (70, 70), (70, 71), (70, 149), (149, 149)] {
            assert_eq!((of(release, used), of(used, release)), (1, (release == used) as usize), "{release} {used}")
        }
    }
}
