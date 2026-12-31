use super::{inside, Cycles};
use crate::{memory, places::Places, simplify, Settings};
use pretend_ssa::eval::{self, word, Left, Outside, W};
use pretend_ssa::random::{same, Around, Random};
use pretend_ssa::shape::{homes, Shape};
use pretend_ssa::{
    abi::Conv, check::check, text, Bb, Build, Call, Edge, Effects, End, Func, Mem, Native, Op, Spot, To,
};
use pretend_ssa::{Ty, Val, ENTRY};
use std::collections::{BTreeMap, BTreeSet};

const DATA: u64 = 0x1_4001_0000;
/// Words that only others write to.
const FLAGS: std::ops::Range<u64> = DATA + 0x400..DATA + 0x800;

fn parsed(body: &str) -> Func {
    let head = "func 0x140001000 64 f\nabi (rcx: i64, rdx: i64, r8: i64) -> (rax: i64) keeps f0e8 ffc0";
    text::parse(&format!("{head}\nb0(v0: i64, v1: i64, v2: i64)\n{body}")).unwrap()
}

/// Loads and stores, first those outside of loops and then those inside.
fn count(f: &Func) -> [[usize; 2]; 2] {
    let loops = Shape::of(f).loops();
    let mut n = [[0; 2]; 2];
    for b in f.ids() {
        let k = loops.iter().any(|l| inside(l, b)) as usize;
        n[k][0] += f.block(b).insts.iter().filter(|v| matches!(f.op(**v), Op::Load(_))).count();
        n[k][1] += f.block(b).insts.iter().filter(|v| matches!(f.op(**v), Op::Store(_))).count()
    }
    n
}

/// The values for the parameters by their registers. One that nothing uses any more is not in the list.
fn given(f: &Func, [a, b, c]: [u64; 3]) -> Vec<W> {
    let of = |at: Spot| match at {
        Spot::Reg(1) => a,
        Spot::Reg(2) => b,
        Spot::Reg(8) => c,
        _ => panic!("nothing is given in {at}"),
    };
    f.abi.params.iter().map(|p| word(of(p.at))).collect()
}

/// Notes which bytes outside of the frame a function accesses.
struct Noted {
    out: Around,
    loads: BTreeSet<u64>,
    stores: BTreeSet<u64>,
    /// Looks at each word that a function waits for, and what others find in the structure when they set one.
    looks: BTreeMap<u64, u32>,
    seen: Vec<(u64, Vec<u8>)>,
}

impl Noted {
    fn bytes(&self, at: u64, n: usize) -> std::ops::Range<u64> {
        // with the places above it that belong to the function
        let is_own = (self.out.stack() - 0x1_0000..self.out.stack() + 0x28).contains(&at);
        at..at + if is_own { 0 } else { n as u64 }
    }
}

impl Outside for Noted {
    fn stack(&self) -> u64 {
        self.out.stack()
    }

    fn load(&mut self, m: Mem, at: u64, to: &mut [u8]) -> Result<(), String> {
        self.loads.extend(self.bytes(at, to.len()));
        self.out.load(m, at, to)?;
        if FLAGS.contains(&at) {
            let looks = self.looks.entry(at).or_default();
            *looks += 1;
            let is_set = *looks % 7 == 0;
            to.fill(0);
            to[0] = is_set as u8;
            if is_set {
                let mut all = vec![0; 0x100];
                self.out.load(m, DATA, &mut all)?;
                self.seen.push((at, all))
            }
        }
        Ok(())
    }

    fn store(&mut self, m: Mem, at: u64, from: &[u8]) -> Result<(), String> {
        self.stores.extend(self.bytes(at, from.len()));
        self.out.store(m, at, from)
    }

    fn call(&mut self, f: &Func, c: &Call, args: &[W]) -> Result<Vec<W>, String> {
        self.out.call(f, c, args)
    }

    fn native(&mut self, f: &Func, n: &Native, args: &[W]) -> Result<Vec<W>, String> {
        self.out.native(f, n, args)
    }
}

/// Runs both functions. They have to return the same and leave the same in memory, and the second one may only
/// access what the first one does. Returns whether the first one ends.
fn compare(f: &Func, g: &Func, args: [u64; 3]) -> Result<bool, String> {
    let ran = |f: &Func, most: u64| {
        let (loads, stores) = (BTreeSet::new(), BTreeSet::new());
        let mut n = Noted { out: Around::new(args[2], 64), loads, stores, looks: BTreeMap::new(), seen: vec![] };
        (eval::run(f, &given(f, args), &mut n, most), n)
    };
    let (end, mut x) = ran(f, 20_000);
    if end == Ok(Left::Long) {
        return Ok(false);
    }
    let (other, mut y) = ran(g, 100_000);
    if end.is_err() || end != other {
        return Err(format!("{args:x?}: {end:x?} and {other:x?}"));
    }
    let more = y.stores.iter().find(|at| !x.stores.contains(at));
    if let Some(at) = more.or(y.loads.iter().find(|at| !x.loads.contains(at) && !x.stores.contains(at))) {
        return Err(format!("{args:x?}: only the second one accesses {at:#x}"));
    }
    let left = |n: &mut Noted, at: u64| {
        let mut b = [0];
        n.out.load(Mem::FLAT, at, &mut b).map(|_| b)
    };
    for at in (DATA..DATA + 0x200).chain(x.stores.clone()) {
        let (a, b) = (left(&mut x, at)?, left(&mut y, at)?);
        if a != b {
            return Err(format!("{args:x?}: {a:x?} and {b:x?} at {at:#x}"));
        }
    }
    if x.out.log != y.out.log || x.seen != y.seen {
        let [a, b] = [x, y].map(|n| (n.out.log, n.seen));
        return Err(format!("{args:x?}: {a:x?} and {b:x?}"));
    }
    Ok(true)
}

/// The simplified function. It has to do the same, also if the second pointer leads to the same memory.
fn after(f: &Func, set: &Settings) -> Func {
    let mut g = f.clone();
    let r = simplify(&mut g, set).unwrap();
    assert_eq!(r.thrown, Vec::<String>::new());
    for i in 0..40 {
        assert_eq!(same(f, &g, i).map(|_| ()), Ok(()), "{}", text::print(&g));
    }
    for n in 0..0x20 {
        assert_eq!(compare(f, &g, [DATA, DATA + n, n]), Ok(true), "{}", text::print(&g))
    }
    g
}

/// Memory that begins at 0x1000. After five loads others write to the first bytes of `DATA`. Only the stack keeps
/// what is stored.
#[derive(Default)]
struct Others {
    loads: u32,
    stack: BTreeMap<u64, u8>,
}

impl Outside for Others {
    fn stack(&self) -> u64 {
        0x10_0000
    }

    fn load(&mut self, _: Mem, at: u64, to: &mut [u8]) -> Result<(), String> {
        self.loads += 1;
        to.iter_mut().zip(at..).for_each(|(b, at)| *b = self.stack.get(&at).copied().unwrap_or(0));
        to[0] |= (at == DATA && self.loads > 5) as u8;
        (at >= 0x1000).then_some(()).ok_or(format!("nothing is at {at:#x}"))
    }

    fn store(&mut self, _: Mem, at: u64, from: &[u8]) -> Result<(), String> {
        if at.abs_diff(self.stack()) < 0x1000 {
            self.stack.extend((at..).zip(from.iter().copied()))
        }
        (at >= 0x1000).then_some(()).ok_or(format!("nothing is at {at:#x}"))
    }

    fn call(&mut self, _: &Func, _: &Call, _: &[W]) -> Result<Vec<W>, String> {
        Ok(vec![])
    }

    fn native(&mut self, _: &Func, _: &Native, _: &[W]) -> Result<Vec<W>, String> {
        Ok(vec![])
    }
}

/// An interpreter keeps a counter and a sum in a structure. What it starts with is stored before the loop or
/// comes from the caller, and a store through another pointer may be to one of both.
#[test]
fn registers_in_a_structure_are_variables() {
    let start = "  v3: i64 = con 0x8
  v4: i64 = add v0 v3
  v5: i64 = con 0x7
  v6: i64 = and v1 v5
  v7: i64 = con 0x1
  v8: i64 = or v6 v7
  v9: i64 = store v0 v8
  v10: i64 = con 0x0
";
    let set = "  v11: i64 = store v4 v10\n";
    let rounds = |more: &str| {
        format!(
            "  jump b1()
b1()
  v12: i64 = load v4
  v13: i64 = load v0
  v14: i64 = add v12 v13
  v15: i64 = store v4 v14
{more}  v16: i64 = load v0
  v17: i64 = sub v16 v7
  v18: i64 = store v0 v17
  v19: i64 = load v0
  v20: i1 = eq v19 v10
  if v20 b2() b1()
b2()
  v21: i64 = load v4
  ret v21
"
        )
    };
    let f = parsed(&format!("{start}{set}{}", rounds("")));
    assert_eq!(count(&after(&f, &Settings::default())), [[0, 2], [0, 0]]);
    let f = parsed(&format!("{start}{}", rounds("")));
    assert_eq!(count(&after(&f, &Settings::default())), [[1, 2], [0, 0]]);
    // the round may never end if the counter is overwritten, so the other pointer leads to the sum or elsewhere
    let f = parsed(&format!("{start}{set}{}", rounds("  v22: i64 = store v2 v3\n")));
    let mut g = f.clone();
    simplify(&mut g, &Settings::default()).unwrap();
    for at in [DATA + 8, DATA + 0x80] {
        assert_eq!(compare(&f, &g, [DATA, 5, at]), Ok(true), "{}", text::print(&g))
    }
    assert!(count(&g)[1][0] > 0 && count(&g)[1][1] > 0, "{}", text::print(&g))
}

/// Without a round the structure may not be there. The load goes behind the test in front of the loop, and
/// nothing changes if the test is at the start of each round.
#[test]
fn nothing_is_accessed_without_a_round() {
    let start = "  v3: i64 = con 0x7
  v4: i64 = and v1 v3
  v5: i64 = con 0x0
  v6: i64 = con 0xffffffffffffffff
";
    let guarded = "  v7: i1 = eq v4 v5
  if v7 b2() b1(v4)
b1(v8: i64)
  v9: i64 = load v0
  v10: i64 = add v9 v8
  v11: i64 = store v0 v10
  v12: i64 = add v8 v6
  v13: i1 = eq v12 v5
  if v13 b2() b1(v12)
b2()
  ret v2
";
    let tested = "  jump b1(v4)
b1(v7: i64)
  v8: i1 = eq v7 v5
  if v8 b3() b2()
b2()
  v9: i64 = load v0
  v10: i64 = add v9 v7
  v11: i64 = store v0 v10
  v12: i64 = add v7 v6
  jump b1(v12)
b3()
  ret v2
";
    for (body, left) in [(guarded, [[1, 1], [0, 0]]), (tested, [[0, 0], [1, 1]])] {
        let g = after(&parsed(&format!("{start}{body}")), &Settings::default());
        assert_eq!(count(&g), left, "{}", text::print(&g));
        assert_eq!(eval::run(&g, &given(&g, [0, 0, 9]), &mut Others::default(), 100), Ok(Left::Ret(vec![word(9)])))
    }
}

/// Each round has to look at memory again, and what was stored before is seen by others in the meantime.
#[test]
fn a_loop_that_waits_for_others() {
    let wait = "  v3: i64 = con 0x8
  v4: i64 = add v0 v3
  v5: i64 = store v4 v3
  v6: i64 = load v0
  v7: i64 = con 0x0
  v8: i1 = eq v6 v7
  if v8 b1() b2()
b1()
  v9: i64 = load v0
  v10: i1 = eq v9 v7
  if v10 b1() b2()
b2()
  v11: i64 = store v4 v7
  ret v2
";
    // the flag is a variable of the loop
    let passed = "  v3: i64 = con 0x8
  v4: i64 = add v0 v3
  v5: i64 = store v4 v3
  v6: i64 = load v0
  v7: i64 = con 0x0
  jump b1(v6)
b1(v8: i64)
  v9: i1 = eq v8 v7
  if v9 b2() b3()
b2()
  v10: i64 = load v0
  jump b1(v10)
b3()
  v11: i64 = store v4 v7
  ret v2
";
    // it goes through the frame, and the first look at it is known
    let kept = "  v3: i64 = stack -0x10
  v4: i64 = con 0x0
  v5: i64 = store v0 v4
  jump b1()
b1()
  v6: i64 = load v0
  v7: i64 = store v3 v6
  v8: i64 = load v3
  v9: i1 = eq v8 v4
  if v9 b1() b2()
b2()
  ret v2
";
    // the other pointer may lead to the flag, but does not have to
    let counted = "  v3: i64 = con 0x8
  v4: i64 = add v0 v3
  v5: i64 = store v4 v3
  v6: i64 = con 0x0
  jump b1()
b1()
  v7: i64 = store v1 v3
  v8: i64 = load v0
  v9: i1 = eq v8 v6
  if v9 b1() b2()
b2()
  v10: i64 = store v4 v6
  ret v2
";
    // each round of the outer loop asks for something and waits for it
    let asked = "  v3: i64 = con 0x8
  v4: i64 = add v0 v3
  v5: i64 = con 0x0
  v6: i64 = con 0x1
  v7: i64 = con 0x3
  jump b1(v5)
b1(v8: i64)
  v9: i64 = store v4 v8
  jump b2()
b2()
  v10: i64 = load v0
  v11: i1 = eq v10 v5
  if v11 b2() b3()
b3()
  v12: i64 = add v8 v6
  v13: i64 = store v4 v12
  v14: i1 = eq v12 v7
  if v14 b4() b1(v12)
b4()
  ret v2
";
    let shared = "  v3: i64 = stack -0x20
  v4: i64 = stack -0x18
  v5 = call code 0x140002000 sp -0x48 (rcx: v3) -> () keeps f0e8 ffc0 reads writes
  v6: i64 = con 0x5
  v7: i64 = store v3 v6
  jump b1()
b1()
  v8: i64 = load v4
  v9: i64 = con 0x0
  v10: i1 = eq v8 v9
  if v10 b1() b2()
b2()
  v11: i64 = store v3 v9
  v12 = call code 0x140002000 sp -0x48 (rcx: v3) -> () keeps f0e8 ffc0 reads writes
  ret v2
";
    for (body, stores) in [(wait, 2), (passed, 2), (kept, 1), (counted, 3), (asked, 2), (shared, 2)] {
        let mut f = parsed(body);
        simplify(&mut f, &Settings::default()).unwrap();
        assert_eq!(check(&f), Vec::<String>::new());
        let n = count(&f);
        assert_eq!((n[1][0], n[0][1] + n[1][1]), (1, stores), "{}", text::print(&f));
        if body != shared {
            let end = eval::run(&f, &given(&f, [DATA, DATA + 0x100, 9]), &mut Others::default(), 1000);
            assert_eq!(end, Ok(Left::Ret(vec![word(9)])), "{}", text::print(&f))
        }
    }
}

/// One part of flattened code looks at memory and chooses itself again until others have changed it: with the number
/// of the next part in memory, chosen by a value or by a branch, or with a variable that tells whether it is done.
#[test]
fn a_part_that_waits_for_others() {
    let start = "  v3: i64 = con 0x8
  v4: i64 = add v0 v3
  v5: i64 = con 0x0
  v6: i64 = con 0x1
  v7: i64 = con 0x2
";
    let kept = "  v8: i64 = store v0 v7
  jump b1()
b1()
  v9: i64 = load v0
  switch v9 0x0: b1() 0x2: b2() else b3()
b2()
  v10: i64 = store v0 v5
  jump b1()
b3()
  ret v2
";
    let chosen = "  v8: i64 = store v0 v5
  jump b1(v5)
b1(v9: i64)
  switch v9 0x0: b2() 0x1: b3() else b4()
b2()
  v10: i64 = store v4 v3
  jump b1(v6)
b3()
  v11: i64 = load v0
  v12: i1 = eq v11 v5
  v13: i64 = select v12 v6 v7
  jump b1(v13)
b4()
  v14: i64 = store v4 v5
  ret v2
";
    let branch = "  v8: i64 = load v0
  jump b1(v5)
b1(v9: i64)
  switch v9 0x0: b2() 0x1: b3() else b5()
b2()
  v10: i64 = store v4 v3
  v11: i64 = store v0 v5
  jump b1(v6)
b3()
  v12: i64 = load v0
  v13: i1 = eq v12 v5
  if v13 b1(v6) b4()
b4()
  jump b1(v7)
b5()
  v14: i64 = store v4 v8
  ret v2
";
    let done = "  v8: i64 = store v0 v5
  v9: i64 = store v4 v3
  jump b1(v5)
b1(v10: i64)
  v11: i1 = eq v10 v5
  if v11 b2() b4()
b2()
  v12: i64 = load v0
  v13: i1 = eq v12 v5
  if v13 b3(v10) b3(v6)
b3(v14: i64)
  jump b1(v14)
b4()
  v15: i64 = store v4 v5
  ret v2
";
    // the part that looks sends the code to another one and is reached from there
    let two = "  v8: i64 = load v0
  jump b1(v5, v8)
b1(v9: i64, v10: i64)
  switch v9 0x0: b2() 0x1: b3() else b4()
b2()
  v11: i1 = eq v10 v5
  v12: i64 = select v11 v6 v7
  jump b1(v12, v10)
b3()
  v13: i64 = load v0
  jump b1(v5, v13)
b4()
  v14: i64 = store v4 v5
  ret v2
";
    let counted = "  v8: i64 = stack -0x10
  v9: i64 = store v8 v3
  v10: i64 = store v0 v5
  jump b1()
b1()
  v11: i64 = load v8
  switch v11 0x8: b2() 0xa: b3() else b4()
b2()
  v12: i64 = load v8
  v13: i64 = add v12 v7
  v14: i64 = store v8 v13
  jump b1()
b3()
  v15: i64 = load v0
  v16: i1 = eq v15 v5
  v17: i64 = select v16 v5 v3
  v18: i64 = load v8
  v19: i64 = add v18 v17
  v20: i64 = store v8 v19
  jump b1()
b4()
  ret v2
";
    for (body, stores) in [(kept, 1), (chosen, 3), (branch, 3), (done, 3), (two, 1), (counted, 1)] {
        let f = parsed(&format!("{start}{body}"));
        let (mut one, mut all) = (f.clone(), f.clone());
        for _ in 0..3 {
            memory::run(&mut one, &Settings::default());
        }
        simplify(&mut all, &Settings::default()).unwrap();
        for g in [&f, &one, &all] {
            assert_eq!(check(g), Vec::<String>::new());
            let end = eval::run(g, &given(g, [DATA, DATA + 0x100, 9]), &mut Others::default(), 1000);
            assert_eq!(end, Ok(Left::Ret(vec![word(9)])), "{}", text::print(g));
            // one load in a loop, not counting the frame
            let (n, first, loops) = (count(g), g.block(ENTRY).params[0], Shape::of(g).loops());
            let in_loops = g.ids().filter(|b| loops.iter().any(|l| inside(l, *b))).flat_map(|b| &g.block(b).insts);
            let looks = in_loops.filter(|v| matches!(g.op(**v), Op::Load(_)) && g.args(**v)[0] == first).count();
            assert!(looks == 1 && n[0][1] + n[1][1] >= stores, "{looks} {n:?}\n{}", text::print(g))
        }
    }
}

/// What the loops below begin with.
const NUMBERS: &str = "  v3: i64 = con 0x8
  v4: i64 = add v0 v3
  v5: i64 = con 0x0
  v6: i64 = con 0x1
  v7: i64 = con 0x2
";

/// Loops that wait for others and count as well: how often the memory was as it should be, or the rounds.
#[test]
fn a_loop_that_counts_while_it_waits() {
    let often = "  v8: i64 = con 0x4
  v9: i64 = store v0 v5
  jump b1(v5)
b1(v10: i64)
  v11: i64 = load v0
  v12: i1 = ne v11 v5
  v13: i64 = zext v12
  v14: i64 = add v10 v13
  v15: i1 = ult v14 v8
  if v15 b1(v14) b2()
b2()
  ret v2
";
    // the same, but not for longer than some rounds
    let limited = "  v8: i64 = con 0x4
  v9: i64 = con 0x3e8
  v10: i64 = store v0 v5
  jump b1(v5, v5)
b1(v11: i64, v12: i64)
  v13: i64 = load v0
  v14: i1 = ne v13 v5
  v15: i64 = zext v14
  v16: i64 = add v11 v15
  v17: i1 = ult v16 v8
  if v17 b2() b3()
b2()
  v18: i64 = add v12 v6
  v19: i1 = ult v18 v9
  if v19 b1(v16, v18) b4()
b3()
  ret v2
b4()
  ret v5
";
    // several times in a row, with the counter in the frame
    let row = "  v8: i64 = stack -0x10
  v9: i64 = con 0x4
  v10: i64 = store v0 v5
  v11: i64 = store v8 v5
  jump b1()
b1()
  v12: i64 = load v8
  v13: i64 = add v12 v6
  v14: i64 = store v8 v13
  v15: i64 = load v0
  v16: i1 = eq v15 v5
  if v16 b2() b3()
b2()
  v17: i64 = store v8 v5
  jump b3()
b3()
  v18: i64 = load v8
  v19: i1 = ult v18 v9
  if v19 b1() b4()
b4()
  ret v2
";
    // one part looks, and another one counts and does something now and then
    let parts = "  v8: i64 = con 0xff
  v9: i64 = store v0 v5
  v10: i64 = store v4 v3
  jump b1(v5, v5, v5)
b1(v11: i64, v12: i64, v13: i64)
  switch v11 0x0: b2() 0x1: b3() else b5()
b2()
  v14: i64 = load v0
  v15: i1 = eq v14 v5
  v16: i64 = select v15 v6 v7
  jump b1(v16, v12, v13)
b3()
  v17: i64 = add v12 v6
  v18: i64 = and v17 v8
  v19: i1 = eq v18 v5
  if v19 b4() b1(v5, v17, v13)
b4()
  v20: i64 = add v13 v6
  jump b1(v5, v17, v20)
b5()
  v21: i64 = store v4 v5
  v22: i64 = add v2 v13
  ret v22
";
    let timed = "  v8: i64 = con 0x3e8
  v9: i64 = store v0 v5
  v10: i64 = store v4 v3
  jump b1(v5, v5)
b1(v11: i64, v12: i64)
  switch v11 0x0: b2() 0x1: b3() 0x2: b4() else b5()
b2()
  v13: i64 = load v0
  v14: i1 = eq v13 v5
  v15: i64 = select v14 v6 v7
  jump b1(v15, v12)
b3()
  v16: i64 = add v12 v6
  v17: i1 = eq v16 v8
  if v17 b1(v3, v16) b1(v5, v16)
b4()
  v18: i64 = store v4 v5
  ret v2
b5()
  v19: i64 = store v4 v5
  ret v5
";
    // others change the number of the next part itself
    let number = "  v8: i64 = con 0xff
  v9: i64 = store v0 v7
  jump b1(v5)
b1(v10: i64)
  v11: i64 = load v0
  switch v11 0x0: b2() 0x2: b4() else b5()
b2()
  v12: i64 = add v10 v6
  v13: i64 = and v12 v8
  v14: i1 = eq v13 v5
  if v14 b3() b1(v12)
b3()
  v15: i64 = store v4 v12
  jump b1(v12)
b4()
  v16: i64 = store v0 v5
  jump b1(v10)
b5()
  ret v2
";
    for (body, stores) in [(often, 1), (limited, 1), (row, 1), (parts, 3), (timed, 3), (number, 1)] {
        let f = parsed(&format!("{NUMBERS}{body}"));
        assert!(Cycles::of(&f, &Places::of(&f, &Settings::default())).waits.contains(&true), "{body}");
        let (mut one, mut all) = (f.clone(), f.clone());
        for _ in 0..3 {
            memory::run(&mut one, &Settings::default());
        }
        simplify(&mut all, &Settings::default()).unwrap();
        for g in [&f, &one, &all] {
            assert_eq!(check(g), Vec::<String>::new());
            let end = eval::run(g, &given(g, [DATA, DATA + 0x100, 9]), &mut Others::default(), 1000);
            assert_eq!(end, Ok(Left::Ret(vec![word(9)])), "{}", text::print(g));
            let n = count(g);
            assert!(n[1][0] > 0 && n[0][1] + n[1][1] >= stores, "{n:?}\n{}", text::print(g))
        }
    }
}

/// Loops that look at memory of others as well, but end by what they count or by what they load next.
#[test]
fn loops_that_end_without_others() {
    let parts = "  v8: i64 = con 0x3
  v9: i64 = con 0x4
  jump b1(v5, v5)
b1(v10: i64, v11: i64)
  switch v10 0x0: b2() 0x1: b3() 0x2: b5() else b6()
b2()
  v12: i1 = ult v11 v9
  v13: i64 = select v12 v6 v8
  jump b1(v13, v11)
b3()
  v14: i64 = load v0
  v15: i1 = eq v14 v5
  if v15 b1(v7, v11) b4()
b4()
  v16: i64 = store v4 v11
  jump b1(v7, v11)
b5()
  v17: i64 = add v11 v6
  jump b1(v5, v17)
b6()
  ret v2
";
    // each round of the outer loop starts the counter of the inner one again
    let nested = "  v8: i64 = con 0x10
  v9: i64 = add v0 v8
  v10: i64 = con 0x18
  v11: i64 = add v0 v10
  v12: i64 = store v4 v8
  jump b1()
b1()
  v13: i64 = store v9 v3
  jump b2()
b2()
  v14: i64 = load v0
  v15: i1 = eq v14 v5
  if v15 b3() b4()
b3()
  v16: i64 = store v11 v14
  jump b4()
b4()
  v17: i64 = load v9
  v18: i64 = sub v17 v6
  v19: i64 = store v9 v18
  v20: i1 = eq v18 v5
  if v20 b5() b2()
b5()
  v21: i64 = load v4
  v22: i64 = sub v21 v6
  v23: i64 = store v4 v22
  v24: i1 = eq v22 v5
  if v24 b6() b1()
b6()
  ret v2
";
    // an instruction goes on by a number from a register that nothing sets
    let jumps = "  v8: i64 = store v4 v5
  jump b1()
b1()
  v9: i64 = load v4
  v10: i64 = add v1 v9
  v11: i8 = load v10
  v12: i64 = zext v11
  switch v12 0x0: b2() 0x1: b3() else b4()
b2()
  v13: i64 = load v0
  v14: i64 = load v4
  v15: i64 = add v14 v13
  v16: i64 = store v4 v15
  jump b1()
b3()
  v17: i64 = load v4
  v18: i64 = add v17 v6
  v19: i64 = store v4 v18
  jump b1()
b4()
  ret v2
";
    for body in [parts, nested, jumps] {
        let f = parsed(&format!("{NUMBERS}{body}"));
        assert_eq!(check(&f), Vec::<String>::new());
        assert!(!Cycles::of(&f, &Places::of(&f, &Settings::default())).waits.contains(&true), "{body}")
    }
}

/// An interpreter with all of its registers in a structure goes on until a handler stores that it is over. That one
/// does not go to the next instruction, but no round comes back to it.
#[test]
fn an_interpreter_that_ends_by_a_field() {
    let f = parsed(
        "  v3: i64 = con 0x8
  v4: i64 = add v0 v3
  v5: i64 = con 0x10
  v6: i64 = add v0 v5
  v7: i64 = con 0x0
  v8: i64 = con 0x1
  v9: i64 = store v0 v8
  v10: i64 = store v4 v7
  v11: i64 = store v6 v7
  jump b1()
b1()
  v12: i64 = load v0
  v13: i1 = eq v12 v7
  if v13 b6() b2()
b2()
  v14: i64 = load v4
  v15: i64 = add v1 v14
  v16: i8 = load v15
  v17: i64 = zext v16
  v18: i64 = con 0x3
  v19: i64 = and v17 v18
  switch v19 0x0: b3() 0x1: b4() else b5()
b3()
  v20: i64 = store v0 v7
  jump b1()
b4()
  v21: i64 = load v6
  v22: i64 = add v21 v17
  v23: i64 = store v6 v22
  v24: i64 = load v4
  v25: i64 = add v24 v8
  v26: i64 = store v4 v25
  jump b1()
b5()
  v27: i64 = load v4
  v28: i64 = con 0x2
  v29: i64 = add v27 v28
  v30: i64 = store v4 v29
  jump b1()
b6()
  v31: i64 = load v6
  ret v31
",
    );
    let g = after(&f, &Settings::default());
    assert_eq!(count(&g)[1][0], 1, "{}", text::print(&g))
}

/// A store in only some of the rounds, to memory that may be only for reading.
#[test]
fn nothing_is_written_that_was_not() {
    let g = after(
        &parsed(
            "  v3: i64 = con 0x7
  v4: i64 = and v1 v3
  v5: i64 = con 0x0
  v6: i64 = con 0x1
  v7: i64 = or v4 v6
  v8: i64 = load v0
  jump b1(v7)
b1(v9: i64)
  v10: i1 = trunc v2
  if v10 b2() b3()
b2()
  v11: i64 = store v0 v9
  jump b3()
b3()
  v12: i64 = sub v9 v6
  v13: i1 = eq v12 v5
  if v13 b4() b1(v12)
b4()
  ret v8
",
        ),
        &Settings::default(),
    );
    assert_eq!((count(&g)[0][1], count(&g)[1][1]), (0, 1), "{}", text::print(&g))
}

/// The pointer goes on with each round, so the next store through it is somewhere else.
#[test]
fn a_pointer_that_walks_leaves_its_stores() {
    let g = after(
        &parsed(
            "  v3: i64 = con 0x7
  v4: i64 = and v2 v3
  v5: i64 = con 0x1
  v6: i64 = or v4 v5
  v7: i64 = con 0x0
  v8: i64 = con 0x8
  jump b1(v0, v6)
b1(v9: i64, v10: i64)
  v11: i64 = store v9 v10
  v12: i64 = sub v10 v5
  v13: i1 = eq v12 v7
  if v13 b3() b2()
b2()
  v14: i64 = add v9 v8
  jump b1(v14, v12)
b3()
  v15: i64 = store v9 v1
  ret v2
",
        ),
        &Settings::default(),
    );
    assert_eq!((count(&g)[0][1], count(&g)[1][1]), (1, 1), "{}", text::print(&g))
}

/// A called function can take memory away, so an access before the call does not allow one after it.
#[test]
fn a_call_in_front_of_a_loop() {
    let g = after(
        &parsed(
            "  v3: i64 = con 0x7
  v4: i64 = and v1 v3
  v5: i64 = con 0x0
  v6: i64 = con 0xffffffffffffffff
  v7: i64 = load v0
  v8 = call code 0x140002000 sp -0x28 () -> () keeps f0e8 ffc0 reads writes
  jump b1(v4)
b1(v9: i64)
  v10: i1 = eq v9 v5
  if v10 b3() b2()
b2()
  v11: i64 = load v0
  v12: i64 = add v11 v9
  v13: i64 = store v0 v12
  v14: i64 = add v9 v6
  jump b1(v14)
b3()
  ret v7
",
        ),
        &Settings::default(),
    );
    assert_eq!(count(&g), [[1, 0], [1, 1]], "{}", text::print(&g))
}

/// A field is stored, and then again in both branches. In one of them something comes before that. What is
/// read from the field itself is known without it.
#[test]
fn stores_that_other_blocks_overwrite() {
    let call = "  v20 = call code 0x140002000 sp -0x28 () -> () keeps f0e8 ffc0 reads writes\n";
    for (between, stores) in [
        ("", 2),
        ("  v20: i64 = load v0\n", 2),
        ("  v20: i64 = load v1\n", 3),
        ("  v20: i32 = load v4\n", 2),
        (call, 3),
    ] {
        let f = parsed(&format!(
            "  v3: i64 = con 0x8
  v4: i64 = add v0 v3
  v5: i64 = store v4 v1
  v6: i1 = trunc v2
  if v6 b1() b2()
b1()
{between}  v7: i64 = store v4 v2
  jump b3()
b2()
  v8: i64 = store v4 v3
  jump b3()
b3()
  ret v2
"
        ));
        let mut g = f.clone();
        memory::run(&mut g, &Settings::default());
        assert_eq!(count(&g)[0][1], stores, "{between}\n{}", text::print(&g));
        after(&f, &Settings::default());
    }
}

/// An index with eight bits cannot lead from the array of a structure to a field in front of it.
#[test]
fn an_array_in_a_structure() {
    for (array, known) in [(0x40, true), (0, false)] {
        let g = after(
            &parsed(&format!(
                "  v3: i64 = con 0xff
  v4: i64 = and v1 v3
  v5: i64 = con 0x3
  v6: i64 = shl v4 v5
  v7: i64 = con {array:#x}
  v8: i64 = add v0 v7
  v9: i64 = add v8 v6
  v10: i64 = con 0x8
  v11: i64 = add v0 v10
  v12: i64 = load v11
  v13: i64 = store v9 v2
  v14: i64 = load v11
  v15: i64 = sub v14 v12
  ret v15
"
            )),
            &Settings::default(),
        );
        assert_eq!(count(&g)[0][0] == 0, known, "{}", text::print(&g))
    }
}

/// No store can be in memory that keeps its value, so a load from there does not need an earlier one.
#[test]
fn a_table_that_never_changes() {
    let f = parsed(
        "  v3: i64 = store v0 v1
  v4: i64 = con 0x78
  v5: i64 = and v2 v4
  v6: i64 = image 0x140005000
  v7: i64 = add v6 v5
  v8: i64 = load v7
  v9: i64 = store v0 v8
  ret v8
",
    );
    for (size, stores) in [(0x80, 1), (0x7f, 2)] {
        let set = Settings { fixed: vec![(0x1_4000_5000, vec![7; size])], ..Settings::default() };
        assert_eq!(count(&after(&f, &set))[0][1], stores)
    }
}

fn ended(b: &mut Build, end: End, next: Bb) {
    let at = b.at;
    b.f.block_mut(at).end = end;
    b.go(next)
}

/// Accesses to four fields and through another pointer, with branches and loops between them.
fn part(b: &mut Build, r: &mut Random, deep: u32, mut v: Val) -> Val {
    let of = b.f.block(ENTRY).params.clone();
    for _ in 0..2 + r.below(5) {
        let field = 8 * r.below(4) + if r.chance(10) { 4 } else { 0 };
        let at = if r.chance(12) { of[1] } else { b.with(Op::Add, of[0], field) };
        let ty = if r.chance(15) { Ty::I32 } else { Ty::I64 };
        if r.chance(50) {
            let x = b.load(Mem::FLAT, ty, at);
            let x = b.zext(x, Ty::I64);
            v = b.bin(Op::Add, v, x)
        } else {
            let x = b.fit(v, ty);
            b.store(Mem::FLAT, at, x);
        }
    }
    if deep == 0 {
        return v;
    }
    let kind = r.below(4);
    if kind == 0 {
        let c = b.with(Op::And, v, 1);
        let c = b.with(Op::Eq, c, 0);
        let [yes, no, on] = [0; 3].map(|_| b.f.new_block(0));
        ended(b, End::If(c, Edge::new(yes), Edge::new(no)), yes);
        part(b, r, deep - 1, v);
        ended(b, End::Jump(Edge::new(on)), no);
        part(b, r, deep - 1, v);
        ended(b, End::Jump(Edge::new(on)), on)
    } else if kind < 3 {
        let [head, body, on] = [0; 3].map(|_| b.f.new_block(0));
        let (left, first) = (b.f.new_param(head, Ty::I64), b.con(Ty::I64, 1 + r.below(4)));
        ended(b, End::Jump(Edge { to: head, args: vec![first] }), head);
        if kind == 1 {
            let c = b.with(Op::Eq, left, 0);
            ended(b, End::If(c, Edge::new(on), Edge::new(body)), body)
        } else {
            ended(b, End::Jump(Edge::new(body)), body)
        }
        part(b, r, deep - 1, v);
        let next = b.with(Op::Sub, left, 1);
        let back = Edge { to: head, args: vec![next] };
        if kind == 1 {
            ended(b, End::Jump(back), on)
        } else {
            let c = b.with(Op::Eq, next, 0);
            ended(b, End::If(c, Edge::new(on), back), on)
        }
    }
    part(b, r, deep - 1, v)
}

#[test]
fn random_functions_on_a_structure() {
    let (mut before, mut left) = (0, 0);
    for seed in 0..120 {
        let mut f = parsed("  ret v2\n");
        let first = f.block(ENTRY).params[2];
        let mut b = Build::new(&mut f, ENTRY);
        let v = part(&mut b, &mut Random::new(seed), 1 + seed as u32 % 3, first);
        ended(&mut b, End::Ret(vec![v]), ENTRY);
        let all = both(&f, seed);
        before += count(&f)[1][0];
        left += count(&all)[1][0];
        for at in [0, 8, 0x14, 0x180] {
            assert_eq!(compare(&f, &all, [DATA, DATA + at, seed]), Ok(true), "seed {seed}\n{}", text::print(&f))
        }
    }
    assert!(left * 4 < before * 3, "{left} of {before} loads in loops are left")
}

/// Runs this pass alone and all of them, and compares both results with the function. Gives the simplified one.
fn both(f: &Func, seed: u64) -> Func {
    assert_eq!(check(f), Vec::<String>::new());
    let (mut one, mut all) = (f.clone(), f.clone());
    for _ in 0..3 {
        memory::run(&mut one, &Settings::default());
        assert_eq!(check(&one), Vec::<String>::new(), "seed {seed}\n{}", text::print(f))
    }
    assert_eq!(simplify(&mut all, &Settings::default()).unwrap().thrown, Vec::<String>::new(), "seed {seed}");
    for (g, at) in [&one, &all].into_iter().flat_map(|g| [0, 4, 8, 0x14, 0x180].map(|at| (g, at))) {
        let end = compare(f, g, [DATA, DATA + at, seed]);
        assert!(end.is_ok(), "seed {seed}: {end:?}\n{}\n{}", text::print(f), text::print(g))
    }
    all
}

/// Accesses of any size to the fields of a structure, to an array in it, through another pointer, through one that
/// a field holds, and to the frame.
struct Maker<'a> {
    b: Build<'a>,
    r: Random,
    of: [Val; 2],
    /// The words that it waited for so far, if it does.
    waits: Option<u64>,
}

impl Maker<'_> {
    fn place(&mut self, v: Val) -> Val {
        let field = 8 * self.r.below(4) + if self.r.chance(10) { 4 } else { 0 };
        match self.r.below(100) {
            0..=11 => self.of[1],
            12..=19 => {
                let (index, first) = (self.b.with(Op::And, v, 3), self.r.pick(&[0x10, 0x20]));
                let (index, base) = (self.b.with(Op::Shl, index, 3), self.b.with(Op::Add, self.of[0], first));
                self.b.bin(Op::Add, base, index)
            }
            20..=26 => {
                let at = self.b.with(Op::Add, self.of[0], 0x40);
                let to = self.b.load(Mem::FLAT, Ty::I64, at);
                self.b.with(Op::Add, to, field)
            }
            27..=36 => self.slot(),
            _ => self.b.with(Op::Add, self.of[0], field),
        }
    }

    fn slot(&mut self) -> Val {
        let n = self.r.below(3) as i64;
        self.b.stack(-0x20 + 8 * n)
    }

    fn access(&mut self, v: Val) -> Val {
        if self.r.chance(3) {
            return self.call(v);
        }
        let (at, ty) = (self.place(v), self.r.pick(&[Ty::I64, Ty::I64, Ty::I64, Ty::I64, Ty::I32, Ty::I16, Ty::I8]));
        let is_wide = self.r.chance(5);
        if self.r.chance(50) {
            let x = if is_wide {
                let x = self.b.load(Mem::FLAT, Ty::V128, at);
                self.b.pure(Op::Lane(8), Ty::I64, &[x])
            } else {
                let x = self.b.load(Mem::FLAT, ty, at);
                self.b.zext(x, Ty::I64)
            };
            return self.b.bin(Op::Add, v, x);
        }
        let x = if is_wide { self.b.pure(Op::Splat, Ty::V128, &[v]) } else { self.b.fit(v, ty) };
        self.b.store(Mem::FLAT, at, x);
        v
    }

    fn call(&mut self, v: Val) -> Val {
        let given = match self.r.below(3) {
            0 => v,
            1 => self.of[0],
            _ => self.slot(),
        };
        let effects = Effects { writes: self.r.chance(70), ..Effects::ALL };
        let abi = Conv::Win64.abi(&[Ty::I64], Some(Ty::I64));
        self.b.f.calls.push(Call { to: To::Code(0x1_4000_2000), abi, args: vec![given], sp: -0x48, effects });
        let c = self.b.effect(Op::Call(self.b.f.calls.len() as u32 - 1));
        self.b.get(c, 0, Ty::I64)
    }

    fn bit(&mut self, v: Val) -> Val {
        let k = 1 << self.r.below(3);
        let c = self.b.with(Op::And, v, k);
        self.b.with(Op::Eq, c, 0)
    }

    fn blocks(&mut self) -> [Bb; 3] {
        [0; 3].map(|_| self.b.f.new_block(0))
    }

    /// `out` is where a loop around it goes on.
    fn part(&mut self, deep: u32, mut v: Val, out: Option<Bb>) -> Val {
        for _ in 0..1 + self.r.below(5) {
            v = self.access(v)
        }
        if deep == 0 {
            return v;
        }
        if self.waits.is_some() && self.r.chance(70) {
            self.wait()
        }
        let v = match (self.r.below(8), out) {
            (0..=1, _) => self.branch(deep, v, out),
            (2..=5, _) => self.rounds(deep, v),
            (6, Some(out)) => {
                let (c, next) = (self.bit(v), self.b.f.new_block(0));
                ended(&mut self.b, End::If(c, Edge { to: out, args: vec![v] }, Edge::new(next)), next);
                v
            }
            _ => v,
        };
        self.part(deep - 1, v, out)
    }

    fn branch(&mut self, deep: u32, v: Val, out: Option<Bb>) -> Val {
        let (c, [yes, no, on]) = (self.bit(v), self.blocks());
        let after = self.b.f.new_param(on, Ty::I64);
        ended(&mut self.b, End::If(c, Edge::new(yes), Edge::new(no)), yes);
        for next in [no, on] {
            let x = self.part(deep - 1, v, out);
            ended(&mut self.b, End::Jump(Edge { to: on, args: vec![x] }), next)
        }
        after
    }

    /// A loop with the test in front or behind, and the counter in the structure or not.
    fn rounds(&mut self, deep: u32, v: Val) -> Val {
        let [head, body, on] = self.blocks();
        let [x, left, after] = [head, head, on].map(|b| self.b.f.new_param(b, Ty::I64));
        let (first, field) = (1 + self.r.below(4), 8 * self.r.below(4));
        let (first, counter) = (self.b.con(Ty::I64, first), self.b.with(Op::Add, self.of[0], field));
        let kind = self.r.below(3);
        if kind == 2 {
            self.b.store(Mem::FLAT, counter, first);
        }
        ended(&mut self.b, End::Jump(Edge { to: head, args: vec![v, first] }), head);
        if kind == 1 {
            let c = self.b.with(Op::Eq, left, 0);
            ended(&mut self.b, End::If(c, Edge { to: on, args: vec![x] }, Edge::new(body)), body)
        } else {
            ended(&mut self.b, End::Jump(Edge::new(body)), body)
        }
        let y = self.part(deep - 1, x, Some(on));
        let left = if kind == 2 { self.b.load(Mem::FLAT, Ty::I64, counter) } else { left };
        let next = self.b.with(Op::Sub, left, 1);
        if kind == 2 {
            self.b.store(Mem::FLAT, counter, next);
        }
        let back = Edge { to: head, args: vec![if self.r.chance(50) { x } else { y }, next] };
        if kind == 1 {
            ended(&mut self.b, End::Jump(back), on)
        } else {
            let c = self.b.with(Op::Eq, next, 0);
            ended(&mut self.b, End::If(c, Edge { to: on, args: vec![y] }, back), on)
        }
        after
    }

    fn flag(&mut self) -> Val {
        let n = self.waits.unwrap_or(0);
        self.waits = Some(n + 1);
        self.b.with(Op::Add, self.of[0], FLAGS.start - DATA + 8 * n)
    }

    /// A loop that ends when others change a word, or one of two of them.
    fn wait(&mut self) {
        let [head, body, on] = self.blocks();
        let (x, flag, kind) = (self.b.f.new_param(head, Ty::I64), self.flag(), self.r.below(6));
        let zero = self.b.con(Ty::I64, 0);
        let slot = self.b.stack(-0x28);
        let first = if kind == 0 { self.b.load(Mem::FLAT, Ty::I64, flag) } else { zero };
        ended(&mut self.b, End::Jump(Edge { to: head, args: vec![first] }), head);
        let more = self.r.chance(30);
        let c = match kind {
            0 => self.b.with(Op::Eq, x, 0),
            1 => {
                let y = self.b.load(Mem::FLAT, Ty::I64, flag);
                self.b.store(Mem::FLAT, slot, y);
                let y = self.b.load(Mem::FLAT, Ty::I64, slot);
                self.b.with(Op::Eq, y, 0)
            }
            2 => {
                let other = self.flag();
                let [y, z] = [flag, other].map(|at| self.b.load(Mem::FLAT, Ty::I64, at));
                let [y, z] = [y, z].map(|v| self.b.with(Op::Eq, v, 0));
                self.b.bin(Op::And, y, z)
            }
            _ => {
                let y = self.b.load(Mem::FLAT, if kind == 3 { Ty::I8 } else { Ty::I64 }, flag);
                self.b.with(Op::Eq, y, 0)
            }
        };
        ended(&mut self.b, End::If(c, Edge::new(body), Edge::new(on)), body);
        if more {
            let (at, k) = (self.place(zero), self.b.con(Ty::I64, 5));
            self.b.store(Mem::FLAT, at, k);
        }
        let x = if kind == 0 { self.b.load(Mem::FLAT, Ty::I64, flag) } else { x };
        ended(&mut self.b, End::Jump(Edge { to: head, args: vec![x] }), on)
    }

    /// Blocks that lead anywhere, also into the middle of a loop. Each way back uses up one of a few rounds.
    fn tangle(&mut self, v: Val) -> Val {
        let all: Vec<Bb> = (0..3 + self.r.below(5)).map(|_| self.b.f.new_block(0)).collect();
        let (last, first) = (self.b.f.new_block(0), 1 + self.r.below(6));
        let (after, first) = (self.b.f.new_param(last, Ty::I64), self.b.con(Ty::I64, first));
        let of: Vec<[Val; 2]> = all.iter().map(|b| [0; 2].map(|_| self.b.f.new_param(*b, Ty::I64))).collect();
        ended(&mut self.b, End::Jump(Edge { to: all[0], args: vec![v, first] }), all[0]);
        for (i, [mut x, left]) in of.iter().copied().enumerate() {
            for _ in 0..self.r.below(5) {
                x = self.access(x)
            }
            let c = self.bit(x);
            let ways = [0; 2].map(|_| self.r.below(all.len() as u64 + 1) as usize);
            let next = if i + 1 < all.len() && self.r.chance(50) { i + 1 } else { all.len() };
            let mut gates = vec![];
            let [a, b] = [ways[0], next].map(|k| match all.get(k) {
                Some(to) if k > i => Edge { to: *to, args: vec![x, left] },
                Some(to) => {
                    let gate = self.b.f.new_block(0);
                    gates.push((gate, *to));
                    Edge::new(gate)
                }
                None => Edge { to: last, args: vec![x] },
            });
            ended(&mut self.b, if self.r.chance(30) { End::Jump(a) } else { End::If(c, a, b) }, last);
            for (gate, to) in gates {
                self.b.go(gate);
                let (c, less) = (self.b.with(Op::Eq, left, 0), self.b.with(Op::Sub, left, 1));
                let (out, back) = (Edge { to: last, args: vec![x] }, Edge { to, args: vec![x, less] });
                ended(&mut self.b, End::If(c, out, back), last)
            }
            self.b.go(all.get(i + 1).copied().unwrap_or(last))
        }
        after
    }
}

/// One in three has blocks in any order.
fn made(seed: u64, waits: bool) -> Func {
    let mut f = parsed("  ret v2\n");
    let [one, other, v] = f.block(ENTRY).params[..] else { panic!() };
    let mut m =
        Maker { b: Build::new(&mut f, ENTRY), r: Random::new(seed), of: [one, other], waits: waits.then_some(0) };
    for n in 0..3 {
        let at = m.b.stack(-0x20 + 8 * n);
        m.b.store(Mem::FLAT, at, v);
    }
    // the pointer in the structure leads to a field, to the frame, or elsewhere
    let to = match m.r.below(5) {
        0 => m.slot(),
        1 => other,
        n => m.b.with(Op::Add, one, 8 * n - 8),
    };
    let at = m.b.with(Op::Add, one, 0x40);
    m.b.store(Mem::FLAT, at, to);
    let v = if seed % 3 == 0 && !waits { m.tangle(v) } else { m.part(1 + seed as u32 % 4 % 3, v, None) };
    ended(&mut m.b, End::Ret(vec![v]), ENTRY);
    f
}

/// The same function with one block that decides where to go next. The number for it is a parameter, or it is kept
/// in the frame or in the structure.
fn flat(f: &Func, kind: u64) -> Func {
    let (mut g, home) = (f.clone(), homes(f));
    let slot = |v: Val| -0x1000 - 8 * v.0 as i64;
    // what the first block has is there everywhere
    let is_near =
        |v: Val, b: Bb| home[v.0 as usize] == Some(ENTRY) || home[v.0 as usize] == Some(b) && f.op(v) != Op::Param;
    let next = g.new_block(0);
    let param = if kind == 0 { Some(g.new_param(next, Ty::I64)) } else { None };
    let first = f.block(ENTRY).params[0];
    let mut m = Build::new(&mut g, ENTRY);
    let place = |m: &mut Build| if kind == 1 { m.stack(-0x800) } else { m.with(Op::Add, first, 0x340) };
    m.f.calls.iter_mut().for_each(|c| c.sp = -0x4000);
    for b in f.ids() {
        m.go(b);
        m.f.block_mut(b).insts.clear();
        if b != ENTRY {
            m.f.block_mut(b).params.clear()
        }
        let get = |m: &mut Build, v: Val| {
            if is_near(v, b) {
                return v;
            }
            let at = m.stack(slot(v));
            m.load(Mem::FLAT, f.ty(v), at)
        };
        for v in &f.block(b).insts {
            for (i, a) in f.args(*v).iter().enumerate() {
                let a = get(&mut m, *a);
                m.f.args_mut(*v)[i] = a
            }
            m.f.block_mut(b).insts.push(*v);
            if b != ENTRY && f.ty(*v).is_int() && f.op(*v).has_result() {
                let at = m.stack(slot(*v));
                m.store(Mem::FLAT, at, *v);
            }
        }
        let (c, a, z) = match &f.block(b).end {
            End::Jump(e) => (None, e, e),
            End::If(c, a, z) => (Some(get(&mut m, *c)), a, z),
            End::Ret(all) => {
                let all = all.iter().map(|v| get(&mut m, *v)).collect();
                m.f.block_mut(b).end = End::Ret(all);
                continue;
            }
            _ => unreachable!(),
        };
        let mut given: BTreeMap<Val, Val> = BTreeMap::new();
        for (e, is_first) in [(z, false), (a, true)] {
            for (p, v) in f.block(e.to).params.iter().zip(&e.args) {
                let v = get(&mut m, *v);
                let Some(c) = c else {
                    given.insert(*p, v);
                    continue;
                };
                let old = given.get(p).copied().unwrap_or_else(|| get(&mut m, *p));
                let v = if is_first { m.select(c, v, old) } else { m.select(c, old, v) };
                given.insert(*p, v);
            }
        }
        for (p, v) in given {
            let at = m.stack(slot(p));
            m.store(Mem::FLAT, at, v);
        }
        let [x, y] = [a, z].map(|e| m.con(Ty::I64, e.to.0 as u64));
        let to = c.map_or(x, |c| m.select(c, x, y));
        if kind > 0 {
            let at = place(&mut m);
            m.store(Mem::FLAT, at, to);
        }
        let args = if kind == 0 { vec![to] } else { vec![] };
        m.f.block_mut(b).end = End::Jump(Edge { to: next, args })
    }
    m.go(next);
    let now = param.unwrap_or_else(|| {
        let at = place(&mut m);
        m.load(Mem::FLAT, Ty::I64, at)
    });
    let all = f.ids().skip(1).map(|b| (b.0 as u64, Edge::new(b))).collect();
    m.f.block_mut(next).end = End::Switch(now, all, None);
    g
}

#[test]
fn random_functions_with_more_pointers() {
    (0..150).for_each(|seed| {
        both(&made(seed, false), seed);
    })
}

/// What was stored before is there when others look, and the function goes on when they answer.
#[test]
fn random_functions_that_wait() {
    for seed in 0..60 {
        let f = made(seed, true);
        both(&f, seed);
        if f.insts.len() < 200 {
            both(&flat(&f, seed % 3), seed);
        }
    }
}

/// A loop over instructions with their registers in a structure. One handler stores that it is over.
fn interpreter(handlers: u64) -> Func {
    let mut f = parsed("  ret v2\n");
    let [regs, code, _] = f.block(ENTRY).params[..] else { panic!() };
    let mut b = Build::new(&mut f, ENTRY);
    let [head, fetch, out] = [0; 3].map(|_| b.f.new_block(0));
    let one = b.con(Ty::I64, 1);
    b.store(Mem::FLAT, regs, one);
    ended(&mut b, End::Jump(Edge::new(head)), head);
    let runs = b.load(Mem::FLAT, Ty::I64, regs);
    let c = b.with(Op::Eq, runs, 0);
    ended(&mut b, End::If(c, Edge::new(out), Edge::new(fetch)), out);
    ended(&mut b, End::Ret(vec![one]), fetch);
    let field = |b: &mut Build, n: u64| b.with(Op::Add, regs, 8 * n);
    let at = field(&mut b, 1);
    let now = b.load(Mem::FLAT, Ty::I64, at);
    let at = b.bin(Op::Add, code, now);
    let op = b.load(Mem::FLAT, Ty::I16, at);
    let all: Vec<(u64, Edge)> = (0..handlers).map(|k| (k, Edge::new(b.f.new_block(0)))).collect();
    ended(&mut b, End::Switch(op, all.clone(), Some(all[0].1.clone())), head);
    for (k, e) in all {
        b.go(e.to);
        if k == 7 {
            let zero = b.con(Ty::I64, 0);
            b.store(Mem::FLAT, regs, zero);
            ended(&mut b, End::Jump(Edge::new(head)), head);
            continue;
        }
        let [to, from] = [k % 8, k / 8 % 8].map(|n| field(&mut b, 2 + n));
        let [x, y] = [to, from].map(|at| b.load(Mem::FLAT, Ty::I64, at));
        let sum = if k % 5 == 0 { b.con(Ty::I64, k) } else { b.bin(Op::Add, x, y) };
        b.store(Mem::FLAT, to, sum);
        let mut size = b.con(Ty::I64, 1 + k % 3);
        if k % 7 == 0 {
            let c = b.with(Op::Eq, y, 0);
            size = b.with(Op::Add, size, k);
            let less = b.con(Ty::I64, 2);
            size = b.select(c, size, less)
        }
        let at = field(&mut b, 1);
        let now = b.load(Mem::FLAT, Ty::I64, at);
        let next = b.bin(Op::Add, now, size);
        b.store(Mem::FLAT, at, next);
        ended(&mut b, End::Jump(Edge::new(head)), head)
    }
    f
}

/// Parts that each look at a field and go on to one of the next two. One of them can come back to itself.
fn parts(count: u64, waits: Option<u64>) -> Func {
    let mut f = parsed("  ret v2\n");
    let first = f.block(ENTRY).params[0];
    let mut b = Build::new(&mut f, ENTRY);
    let [head, out] = [0; 2].map(|_| b.f.new_block(0));
    let (next, zero) = (b.f.new_param(head, Ty::I64), b.con(Ty::I64, 0));
    let all: Vec<(u64, Edge)> = (0..count).map(|k| (k, Edge::new(b.f.new_block(0)))).collect();
    ended(&mut b, End::Jump(Edge { to: head, args: vec![zero] }), head);
    ended(&mut b, End::Switch(next, all.clone(), Some(Edge::new(out))), out);
    ended(&mut b, End::Ret(vec![first]), head);
    for (k, e) in all {
        b.go(e.to);
        let at = b.with(Op::Add, first, 8 * k);
        let x = b.load(Mem::FLAT, Ty::I64, at);
        let c = b.with(Op::Eq, x, 0);
        let [x, y] = [if waits == Some(k) { k } else { k + 1 }, k + 2].map(|n| b.con(Ty::I64, n));
        let to = b.select(c, x, y);
        ended(&mut b, End::Jump(Edge { to: head, args: vec![to] }), head)
    }
    f
}

/// Only what may wait counts as that, also in large functions.
#[test]
fn large_loops_that_do_not_wait() {
    for (f, waits) in [
        (interpreter(20), false),
        (interpreter(800), false),
        (parts(20, None), false),
        (parts(800, None), false),
        (parts(20, Some(9)), true),
        (parts(800, Some(700)), true),
    ] {
        assert_eq!(check(&f), Vec::<String>::new());
        let c = Cycles::of(&f, &Places::of(&f, &Settings::default()));
        assert_eq!(c.waits.contains(&true), waits, "{} blocks", f.blocks.len())
    }
}
