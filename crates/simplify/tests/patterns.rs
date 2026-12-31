//! What is left of an operation after it was taken apart, written in the way of a machine.

mod hide;

use hide::Dice;
use pretend_simplify::{simplify, Settings};
use pretend_ssa::check::check;
use pretend_ssa::random::{same, Random};
use pretend_ssa::{text, Func, Op, Ty, Val};
use std::fmt::Write;

/// Operations without constants and changes of the width.
fn size(f: &Func) -> usize {
    let free = |v: &&Val| matches!(f.op(**v), Op::Con(_) | Op::Trunc | Op::Zext);
    f.blocks.iter().flat_map(|b| &b.insts).filter(|v| !free(v)).count()
}

/// The lines of a function, with a number for every value.
struct Code {
    lines: String,
    next: usize,
}

impl Code {
    fn new() -> Code {
        Code { lines: String::new(), next: 2 }
    }

    fn op(&mut self, ty: &str, what: String) -> String {
        let v = format!("v{}", self.next);
        self.next += 1;
        _ = writeln!(self.lines, "  {v}: {ty} = {what}");
        v
    }

    fn con(&mut self, ty: &str, v: u64) -> String {
        self.op(ty, format!("con {v:#x}"))
    }

    fn with(&mut self, ty: &str, op: &str, a: &str, k: u64) -> String {
        let k = self.con(ty, k);
        self.op(ty, format!("{op} {a} {k}"))
    }

    fn end(mut self, ty: &str, v: &str) -> Func {
        let v = if ty == "i64" { v.to_string() } else { self.op("i64", format!("zext {v}")) };
        let s = format!(
            "func 0x1000 64 ?\nabi (rcx: i64, rdx: i64) -> (rax: i64) keeps f0e8 ffc0\nb0(v0: i64, v1: i64)\n{}  ret {v}\n",
            self.lines
        );
        text::parse(&s).unwrap_or_else(|e| panic!("{e}\n{s}"))
    }
}

/// Simplifies functions and expects that they get as small as given.
fn all(name: &str, one: impl FnMut(&mut Dice) -> (Func, usize)) {
    most(name, 0, one)
}

/// The same with a number of functions that may stay larger.
fn most(name: &str, may: usize, mut one: impl FnMut(&mut Dice) -> (Func, usize)) {
    let mut dice = Dice(name.len() as u64);
    let mut large = vec![];
    for round in 0..80 {
        let (before, most) = one(&mut dice);
        let mut f = before.clone();
        simplify(&mut f, &Settings::default()).unwrap();
        assert_eq!(check(&f), Vec::<String>::new());
        for i in 0..12 {
            assert_eq!(same(&before, &f, i), Ok(true), "{name}, round {round}\n{}", text::print(&before))
        }
        if size(&f) > most {
            large.push(format!(
                "{name}, round {round}: more than {most}\n{}\n{}",
                text::print(&before),
                text::print(&f)
            ))
        }
    }
    assert!(large.len() <= may, "{} of 80, the first is {}", large.len(), large[0])
}

fn width(ty: &str) -> u32 {
    ty[1..].parse().unwrap()
}

/// A shifted or masked value has no bits in some places, so masks for these places say nothing.
#[test]
fn known_bits() {
    all("exclusive or with zeros", |d| {
        let ty = d.of(&["i32", "i64"]);
        let w = width(ty);
        let m = u64::MAX >> (64 - w);
        let by = 1 + d.below(w as usize - 2) as u64;
        let mut c = Code::new();
        let x = if w == 64 { "v0".into() } else { c.op(ty, "trunc v0".into()) };
        let y = match (d.below(2), w) {
            (0, _) => x.clone(),
            (_, 64) => "v1".into(),
            _ => c.op(ty, "trunc v1".into()),
        };
        let y = c.with(ty, "shr", &y, by);
        let (not_x, not_y) = (c.op(ty, format!("not {x}")), c.op(ty, format!("not {y}")));
        let a = c.with(ty, "and", &not_x, m >> by);
        let a = c.op(ty, format!("and {a} {y}"));
        let b = c.op(ty, format!("and {x} {not_y}"));
        let r = c.op(ty, format!("{} {a} {b}", d.of(&["or", "add", "xor"])));
        (c.end(ty, &r), 2)
    });
    all("exclusive or with a narrow value", |d| {
        let (ty, narrow) = d.of(&[("i32", "i16"), ("i64", "i16"), ("i32", "i8"), ("i64", "i32")]);
        let mut c = Code::new();
        let cut = |c: &mut Code, v: &str| if ty == "i64" { v.to_string() } else { c.op(ty, format!("trunc {v}")) };
        let (x, y) = (cut(&mut c, "v0"), cut(&mut c, "v1"));
        let z = c.with(ty, "ror", &y, 8 + d.below(8) as u64);
        let (p, q) = (c.op(narrow, format!("trunc {y}")), c.op(narrow, format!("trunc {z}")));
        let n = c.op(narrow, format!("and {p} {q}"));
        let n = c.op(ty, format!("zext {n}"));
        let not_n = c.op(ty, format!("not {n}"));
        let a = c.op(ty, format!("and {x} {not_n}"));
        let both = c.op(ty, format!("and {y} {z}"));
        let both = c.with(ty, "and", &both, u64::MAX >> (64 - width(narrow)));
        let not_x = c.op(ty, format!("not {x}"));
        let b = c.op(ty, format!("and {not_x} {both}"));
        let r = c.op(ty, format!("or {a} {b}"));
        (c.end(ty, &r), 3)
    });
}

/// A part of a value that is rotated, also when the bits come from different places of a wide one.
#[test]
fn rotations() {
    all("rotation of a part", |d| {
        let ty = d.of(&["i8", "i16", "i32"]);
        let w = width(ty) as u64;
        let m = u64::MAX >> (64 - w);
        let by = 1 + d.below(w as usize - 1) as u64;
        let from = d.of(&[0, 0, 8, 64 - w]);
        let mut c = Code::new();
        // the lower bits, moved up
        let low = if from == 0 { "v0".into() } else { c.with("i64", "shr", "v0", from) };
        let low = c.op(ty, format!("trunc {low}"));
        let low = c.with(ty, "shl", &low, by);
        // the upper bits, moved down
        let high = c.with("i64", "shr", "v0", from + w - by);
        let high = c.op(ty, format!("trunc {high}"));
        let high = c.with(ty, "and", &high, m >> (w - by));
        let r = c.op(ty, format!("{} {low} {high}", d.of(&["or", "add", "xor"])));
        (c.end(ty, &r), 1 + (from != 0) as usize)
    });
    all("rotation with bits that do not matter", |d| {
        let ty = d.of(&["i8", "i16", "i32", "i64"]);
        let w = width(ty) as u64;
        let m = u64::MAX >> (64 - w);
        let by = 1 + d.below(w as usize - 1) as u64;
        let key = d.next() & m;
        let mut c = Code::new();
        let x = if w == 64 { "v0".into() } else { c.op(ty, "trunc v0".into()) };
        let low = c.with(ty, "xor", &x, key ^ (d.next() << (w - by) & m));
        let low = c.with(ty, "shl", &low, by);
        let high = c.with(ty, "xor", &x, key ^ (d.next() & m >> by));
        let high = c.with(ty, "shr", &high, w - by);
        let r = c.op(ty, format!("or {low} {high}"));
        (c.end(ty, &r), 2)
    });
}

/// Some bits of a value are combined with another one and with a number, the others stay.
#[test]
fn changes_of_a_part() {
    all("lower part", |d| {
        let part = d.of(&["i8", "i16", "i32"]);
        let m = u64::MAX >> (64 - width(part));
        let mut c = Code::new();
        let (x, y) = (c.op(part, "trunc v0".into()), c.op(part, "trunc v1".into()));
        let mut r = c.op(part, format!("xor {x} {y}"));
        let key = d.below(3) > 0;
        if key {
            r = c.with(part, "xor", &r, 1 + d.next() % (m - 1));
        }
        let low = c.op("i64", format!("zext {r}"));
        let high = c.with("i64", "and", "v0", !m);
        let r = c.op("i64", format!("or {high} {low}"));
        (c.end("i64", &r), 1 + key as usize)
    });
}

/// Two numbers that are next to each other in memory, loaded as one.
#[test]
fn neighbors_in_memory() {
    all("two halves of a load", |d| {
        let mut c = Code::new();
        let from = c.with("i64", "add", "v0", d.below(40) as u64);
        let whole = c.op("i64", format!("load {from}"));
        let x = c.op("i32", format!("trunc {whole}"));
        let high = c.with("i64", "shr", &whole, 32);
        let y = c.op("i32", format!("trunc {high}"));
        // a rotation of the upper half, with bits of it at another distance
        let by = 1 + d.below(30) as u64;
        let up = c.with("i32", "shl", &y, by);
        let down = c.with("i64", "shr", &whole, 64 - by);
        let down = c.op("i32", format!("trunc {down}"));
        let turned = c.op("i32", format!("or {up} {down}"));
        let r = c.op("i32", format!("mul {turned} {x}"));
        let f = c.end("i32", &r);
        // two addresses, two loads, the rotation and the product
        (f, 6)
    });
}

/// A sum of three values where the sum of two of them is there already.
#[test]
fn results_that_are_there() {
    all("next index and address", |d| {
        let ty = d.of(&["i32", "i64"]);
        let op = d.of(&["add", "xor", "and", "or"]);
        let mut c = Code::new();
        let (x, y) = if ty == "i64" {
            ("v0".into(), "v1".into())
        } else {
            (c.op(ty, "trunc v0".into()), c.op(ty, "trunc v1".into()))
        };
        let z = c.with(ty, "ror", &y, 7);
        let k = [z, c.con(ty, 1 + d.below(50) as u64)][d.below(2)].clone();
        let next = c.op(ty, format!("{op} {x} {k}"));
        let sum = c.op(ty, format!("{op} {x} {y}"));
        let sum = c.op(ty, format!("{op} {sum} {k}"));
        // both results are needed
        let a = c.with(ty, "mul", &next, d.next() & 0xffff | 1);
        let b = c.with(ty, "ror", &a, 5);
        let r = c.op(ty, format!("sub {b} {sum}"));
        (c.end(ty, &r), 6)
    });
}

/// A rotation of an encrypted value that a sum contains, with its two halves in different terms.
#[test]
fn rotations_inside_sums() {
    all("a rotation that was added or subtracted in parts", |d| {
        let (ty, w) = d.of(&[("i8", 8), ("i16", 16), ("i32", 32)]);
        let by = 1 + d.below(w as usize - 1) as u64;
        let mut c = Code::new();
        let x = c.op(ty, "load v0".into());
        let y = c.op(ty, "load v1".into());
        let far = c.with("i64", "add", "v1", 0x40);
        let wide = c.op("i64", format!("load {far}"));
        let key = c.with("i64", "shr", &wide, d.of(&[0, 8, 16, 32]));
        let key = c.op(ty, format!("trunc {key}"));
        // twice the common bits less one side is the other side less the exclusive or
        let both = c.op(ty, format!("and {x} {key}"));
        let twice = c.with(ty, "shl", &both, 1);
        let less = c.op(ty, format!("sub {twice} {x}"));
        let less = c.op(ty, format!("sub {less} {key}"));
        let high = c.with(ty, "shl", &less, by);
        let mixed = c.op(ty, format!("xor {x} {key}"));
        let low = c.with(ty, "shr", &mixed, w - by);
        let r = c.op(ty, format!("add {y} {high}"));
        let r = c.op(ty, format!("sub {r} {low}"));
        let r = if d.below(2) == 0 { r } else { c.op(ty, format!("sub {x} {r}")) };
        // three loads, an address, the part of the key, one operation for each of the others
        (c.end(ty, &r), 9)
    });
}

/// One round of a loop that mixes a state with numbers from memory, compares or stores them, and goes
/// on. Returns the next index and state.
fn round(c: &mut Code, i: &str, state: &str, k: &[u64], next: &str) -> (String, String) {
    let step = c.con("i64", k[0]);
    let i2 = c.op("i64", format!("add {i} {step}"));
    let at = c.op("i64", format!("add {i} v0"));
    let x = c.op("i32", format!("load {at}"));
    let mixed = c.op("i32", format!("xor {x} {state}"));
    let product = c.with("i32", "mul", &mixed, k[1] | 1);
    let turned = c.with("i32", "rol", state, k[2] % 31 + 1);
    let s2 = if k[3] % 2 == 0 {
        // the state depends on what was read
        c.op("i32", format!("add {product} {turned}"))
    } else {
        let s = c.with("i32", "mul", state, k[2] | 1);
        c.with("i32", "add", &s, k[4])
    };
    let there = c.op("i64", format!("add {i} v1"));
    if k[3] % 3 == 0 {
        let y = c.op("i32", format!("xor {s2} {product}"));
        c.op("i32", format!("store {there} {y}"));
        _ = writeln!(c.lines, "  jump {next}({i2}, {s2})")
    } else {
        let y = c.op("i32", format!("load {there}"));
        let same = c.op("i1", format!("eq {y} {product}"));
        _ = writeln!(c.lines, "  if {same} {next}({i2}, {s2}) b4()")
    }
    (i2, s2)
}

/// A loop with its first round in front of it is the same as the loop alone.
#[test]
fn first_rounds() {
    let mut dice = Dice(3);
    for n in 0..60 {
        let k: Vec<u64> = (0..6).map(|i| if i == 0 { [1, 4, 8][n % 3] } else { dice.next() & 0x7fff_ffff }).collect();
        let make = |peeled: bool| {
            let mut c = Code::new();
            let (zero, state) = (c.con("i64", 0), c.con("i32", k[5]));
            if peeled {
                round(&mut c, &zero, &state, &k, "b1");
            } else {
                _ = writeln!(c.lines, "  jump b1({zero}, {state})")
            }
            let (i, s) = (format!("v{}", c.next), format!("v{}", c.next + 1));
            c.next += 2;
            _ = writeln!(c.lines, "b1({i}: i64, {s}: i32)");
            let end = c.con("i64", k[0] * 4);
            let on = c.op("i1", format!("ne {i} {end}"));
            _ = writeln!(c.lines, "  if {on} b2() b3()\nb2()");
            round(&mut c, &i, &s, &k, "b1");
            _ = writeln!(c.lines, "b3()");
            let r = c.op("i64", format!("zext {s}"));
            _ = writeln!(c.lines, "  ret {r}\nb4()");
            let none = c.con("i64", 0);
            c.end("i64", &none)
        };
        let (before, mut plain) = (make(true), make(false));
        let mut f = before.clone();
        simplify(&mut f, &Settings::default()).unwrap();
        simplify(&mut plain, &Settings::default()).unwrap();
        for i in 0..12 {
            assert_eq!(same(&before, &f, i), Ok(true), "round {n}\n{}", text::print(&before))
        }
        assert!(size(&f) <= size(&plain), "round {n}\n{}\n{}", text::print(&before), text::print(&f))
    }
}

/// A complement inside of a sum with a constant goes away, also if the rest of the sum has its bits from
/// several values.
#[test]
fn complements_with_masks_in_sums() {
    let (mut r, mut left) = (Random::new(11), 0);
    for i in 0..400 {
        let (ty, all) = r.pick(&[("i8", Ty::I8), ("i16", Ty::I16), ("i32", Ty::I32), ("i64", Ty::I64)]);
        let all = all.mask();
        let (or, less) = (r.chance(50), r.chance(50));
        let (mask, k) = (r.next() & all, if r.chance(50) { less as u64 * 2 } else { r.next() });
        let mut c = Code::new();
        let v = if ty == "i64" { "v1".to_string() } else { c.op(ty, "trunc v1".into()) };
        let not = c.op(ty, format!("not {v}"));
        let masked = c.with(ty, if or { "or" } else { "and" }, &not, mask);
        // bits that the masked value does not have
        let free = if or { mask } else { !mask & all };
        let mut x = c.con(ty, 0);
        for i in 0..1 + r.below(4) {
            let at = c.with("i64", "add", "v0", 8 * i);
            let one = c.op(ty, format!("load {at}"));
            let one = c.with(ty, "and", &one, free & 0x1111_1111_1111_1111 << i);
            x = c.op(ty, format!("or {x} {one}"))
        }
        let s = if less || r.chance(50) { [x, masked] } else { [masked, x] };
        let s = c.op(ty, format!("{} {} {}", if less { "sub" } else { "add" }, s[0], s[1]));
        let s = c.with(ty, "add", &s, k.wrapping_sub(1) & all);
        let before = c.end(ty, &s);
        let mut f = before.clone();
        simplify(&mut f, &Settings::default()).unwrap();
        for input in 0..8 {
            assert_eq!(same(&before, &f, input), Ok(true), "{i}\n{}\n{}", text::print(&before), text::print(&f))
        }
        left += text::print(&f).contains("= not ") as u32
    }
    assert!(left <= 4, "{left} of 400 keep a complement")
}

/// The first round is written in front of the loop, and then something reads what it may have stored.
/// `x + ~y` and `x - y - 1` are the same, and the complement has another use only at first.
#[test]
fn a_sum_with_a_complement_has_one_form() {
    let before = text::parse(
        "func 0x401000 32 f
abi (rcx: i32, rdx: i32, rax: i32) -> (rax: i32) keeps e8 0
b0(v0: i32, v1: i32, v2: i32)
  v3: i32 = not v2
  v4: i32 = con 0x1
  v5: i32 = and v0 v4
  v6: i1 = eq v5 v4
  if v6 b1() b2()
b1()
  v7: i32 = add v3 v1
  v8: i32 = clz v7
  ret v8
b2()
  jump b3(v3)
b3(v9: i32)
  ret v1
",
    )
    .unwrap();
    let mut f = before.clone();
    let report = simplify(&mut f, &Settings::default()).unwrap();
    assert!(report.passes.iter().all(|p| p.1 < 8), "{:?}\n{}", report.passes, text::print(&f));
    for input in 0..20 {
        assert_eq!(same(&before, &f, input), Ok(true), "{input}\n{}", text::print(&f))
    }
}

#[test]
fn a_load_behind_the_first_round() {
    for (reads, turns) in [(true, false), (false, true)] {
        let mut c = Code::new();
        let k = c.con("i64", 0x1234_5677);
        let x = c.op("i64", "load v0".into());
        let y = c.op("i64", format!("add {x} {k}"));
        c.op("i64", format!("store v1 {y}"));
        let place = c.with("i64", "and", "v0", 0x38);
        let place = c.op("i64", format!("add {place} v1"));
        let place = if reads { place } else { c.op("i64", "stack 0x8".into()) };
        let r = c.op("i64", format!("load {place}"));
        let one = c.con("i64", 1);
        let i = format!("v{}", c.next);
        c.next += 1;
        _ = writeln!(c.lines, "  jump b1({one})\nb1({i}: i64)");
        let off = c.with("i64", "shl", &i, 3);
        let (from, to) = (c.op("i64", format!("add v0 {off}")), c.op("i64", format!("add v1 {off}")));
        let x = c.op("i64", format!("load {from}"));
        let y = c.op("i64", format!("add {x} {k}"));
        c.op("i64", format!("store {to} {y}"));
        let next = c.with("i64", "add", &i, 1);
        let end = c.con("i64", 8);
        let more = c.op("i1", format!("ult {next} {end}"));
        _ = writeln!(c.lines, "  if {more} b1({next}) b2()\nb2()");
        let before = c.end("i64", &r);
        let mut f = before.clone();
        simplify(&mut f, &Settings::default()).unwrap();
        for i in 0..60 {
            assert_eq!(same(&before, &f, i), Ok(true), "{reads}\n{}\n{}", text::print(&before), text::print(&f))
        }
        let stores = text::print(&f).matches("= store ").count();
        assert_eq!(stores == 1, turns, "{}", text::print(&f))
    }
}

/// The lower half of a sum was computed once more, with narrow operations.
#[test]
fn halves_of_a_sum() {
    all("a sum and its lower half", |d| {
        let mut c = Code::new();
        let (x, y) = (c.op("i32", "trunc v0".into()), c.op("i32", "trunc v1".into()));
        let (k, by, turn) = (d.next() & 0xffff_ffff | 1, 1 + d.below(15) as u64, 1 + d.below(14) as u64);
        let a = c.with("i32", "mul", &x, k);
        let shifted = c.with("i32", "shr", &a, by);
        let mixed = c.op("i32", format!("xor {a} {shifted}"));
        let rolled = c.with("i32", "rol", &y, turn);
        let sum = c.op("i32", format!("add {rolled} {mixed}"));
        // the same with 16 bits
        let low = c.op("i16", format!("trunc {x}"));
        let low = c.with("i16", "mul", &low, k & 0xffff);
        let part = c.op("i16", format!("trunc {shifted}"));
        let low = c.op("i16", format!("xor {part} {low}"));
        let up = c.op("i16", format!("trunc {y}"));
        let up = c.with("i16", "shl", &up, turn);
        let down = c.with("i32", "shr", &y, 32 - turn);
        let down = c.op("i16", format!("trunc {down}"));
        let turned = c.op("i16", format!("or {up} {down}"));
        let low = c.op("i16", format!("add {turned} {low}"));
        let low = c.op("i32", format!("zext {low}"));
        let high = c.with("i32", "and", &sum, 0xffff_0000);
        let whole = c.op("i32", format!("or {high} {low}"));
        let r = c.op("i32", format!("sub {whole} {sum}"));
        (c.end("i32", &r), 0)
    });
}

/// Values that are compared together, where the comparison was taken apart into bits.
#[test]
fn comparisons_with_all_ones() {
    all("several values at once", |d| {
        let ty = d.of(&["i16", "i32"]);
        let w = width(ty);
        let m = u64::MAX >> (64 - w);
        let mut c = Code::new();
        let many = 1 + d.below(4);
        let (mut whole, mut parts, mut shifts) = (String::new(), Vec::<(String, bool)>::new(), 0);
        for i in 0..many {
            let from = (i / 2) as u64 * w as u64;
            let wide =
                if from == 0 { format!("v{}", i & 1) } else { c.with("i64", "shr", &format!("v{}", i & 1), from) };
            let v = c.op(ty, format!("trunc {wide}"));
            shifts += (from != 0) as usize;
            let key = d.next() & m;
            let turned = c.with(ty, "xor", &v, !key & m);
            whole = if i == 0 { turned } else { c.op(ty, format!("and {whole} {turned}")) };
            // the sign of this value, alone or together with the one before it
            let zero = c.con(ty, 0);
            let mut sign = match d.below(2) {
                0 => c.op("i1", format!("slt {v} {zero}")),
                _ => {
                    let bit = c.with(ty, "and", &v, 1 << (w - 1));
                    c.op("i1", format!("ne {bit} {zero}"))
                }
            };
            let mut on = key >> (w - 1) & 1 == 1;
            if let Some((last, other)) = parts.last().filter(|_| d.below(2) == 0) {
                sign = c.op("i1", format!("xor {sign} {last}"));
                on ^= *other
            }
            parts.push((sign, on))
        }
        let next = c.with(ty, "add", &whole, (1 << (w - 1)) + 1);
        let zero = c.con(ty, 0);
        let mut r = c.op("i1", format!("slt {next} {zero}"));
        for (sign, on) in parts {
            let sign = if on { sign } else { c.op("i1", format!("not {sign}")) };
            r = c.op("i1", format!("and {r} {sign}"))
        }
        // one comparison for each value and what connects them
        (c.end("i1", &r), shifts + 2 * many - 1)
    });
    all("a sum and its rotation", |d| {
        let mut c = Code::new();
        let (x, y) = (c.op("i32", "trunc v0".into()), c.op("i32", "trunc v1".into()));
        let turn = 1 + d.below(30) as u64;
        let k = d.next() & 0xffff_ffff | 1;
        let product = c.with("i32", "mul", &x, k);
        let sum = c.op("i32", format!("add {product} {y}"));
        let turned = c.with("i32", "ror", &sum, turn);
        let other = c.op("i32", format!("xor {turned} {x}"));
        let keys = [d.next() & 0xffff_ffff, d.next() & 0xffff_ffff];
        let (p, q) =
            (c.with("i32", "xor", &sum, !keys[0] & 0xffff_ffff), c.with("i32", "xor", &other, !keys[1] & 0xffff_ffff));
        let whole = c.op("i32", format!("and {p} {q}"));
        let next = c.with("i32", "add", &whole, 0x8000_0001);
        let zero = c.con("i32", 0);
        let mut r = c.op("i1", format!("slt {next} {zero}"));
        // the sign of the rotated value is a bit in the middle of the sum
        let bit = c.with("i32", "and", &sum, 1 << (turn - 1));
        let bit = c.op("i1", format!("ne {bit} {zero}"));
        let sign = c.op("i1", format!("slt {x} {zero}"));
        let both = c.op("i1", format!("xor {bit} {sign}"));
        let own = c.op("i1", format!("slt {sum} {zero}"));
        for (v, key) in [(both, keys[1]), (own, keys[0])] {
            let v = if key >> 31 == 1 { v } else { c.op("i1", format!("not {v}")) };
            r = c.op("i1", format!("and {r} {v}"))
        }
        // two for the sum, the rotation and its partner, two comparisons and what connects them
        (c.end("i1", &r), 7)
    });
}

/// Two floating-point numbers that are often equal or not a number: 0, 1, infinity and NaN.
fn numbers(c: &mut Code) -> [String; 2] {
    [0, 8].map(|from| {
        let [a, b] = [from, from + 1].map(|k| {
            let bit = c.with("i64", "shr", "v0", k);
            let bit = c.with("i64", "and", &bit, 1);
            c.op("f64", format!("turn.froms {bit}"))
        });
        c.op("f64", format!("fdiv {a} {b}"))
    })
}

/// Operations of [`numbers`].
const NUMBERS: usize = 13;

/// How many operations a set of outcomes needs, given as unordered, less, more, equal from the lowest bit.
fn least(set: u32) -> usize {
    let one = |s: u32| [1, 2, 4, 8, 10, 12].contains(&s);
    match set {
        0 | 15 => 0,
        s if one(s) => 1,
        s if one(15 & !s) => 2,
        _ => 3,
    }
}

/// Conditions of jumps after `ucomis` and after the status word of x87, back to one comparison.
#[test]
fn orders() {
    // carry, zero and parity as sets of outcomes
    const FLAGS: [u32; 3] = [1 | 2, 1 | 8, 1];
    let flags = |c: &mut Code| {
        let [x, y] = numbers(c);
        let un = c.op("i1", format!("funo {x} {y}"));
        let less = c.op("i1", format!("flt {x} {y}"));
        let same = c.op("i1", format!("feq {x} {y}"));
        [c.op("i1", format!("or {un} {less}")), c.op("i1", format!("or {un} {same}")), un]
    };
    all("jumps after a comparison", |d| {
        let mut c = Code::new();
        let f = flags(&mut c);
        // two jumps to the same place, each with one or two flags
        let mut one = |c: &mut Code| {
            let (a, b) = (d.below(3), d.below(3));
            let (mut v, mut s) = (c.op("i1", format!("or {} {}", f[a], f[b])), FLAGS[a] | FLAGS[b]);
            if d.below(2) == 0 {
                (v, s) = (c.op("i1", format!("not {v}")), 15 & !s)
            }
            (v, s)
        };
        let ((v, s), (w, t)) = (one(&mut c), one(&mut c));
        let (r, s) = match d.below(3) {
            0 => (c.op("i1", format!("or {v} {w}")), s | t),
            1 => (c.op("i1", format!("and {v} {w}")), s & t),
            _ => (v, s),
        };
        let used = if least(s) == 0 { 0 } else { NUMBERS };
        (c.end("i1", &r), used + least(s))
    });
    all("the status word", |d| {
        let mut c = Code::new();
        let f = flags(&mut c);
        let mut word = c.con("i16", 0x3800);
        for (f, at) in [(0, 8), (2, 10), (1, 14)].map(|x| (&f[x.0], x.1)) {
            let bit = c.op("i16", format!("zext {f}"));
            let bit = c.with("i16", "shl", &bit, at);
            word = c.op("i16", format!("or {word} {bit}"))
        }
        let high = c.with("i16", "shr", &word, 8);
        let high = c.op("i8", format!("trunc {high}"));
        let mask = d.of(&[0x01, 0x04, 0x05, 0x40, 0x41, 0x44, 0x45]);
        let v = c.with("i8", "and", &high, mask);
        let bits = |way: u32| {
            let on = |f: usize| (FLAGS[f] >> way & 1) as u64;
            (on(0) | on(2) << 2 | on(1) << 6) & mask
        };
        let how = d.below(4);
        let k = d.of(&[0x00, 0x01, 0x40, 0x45]) & mask;
        let set = (0..4).filter(|w| match how {
            0 => bits(*w) == k,
            1 => bits(*w) != k,
            n => (bits(*w).count_ones() % 2 == 0) == (n == 2),
        });
        let set = set.fold(0, |s, w| s | 1 << w);
        let r = match how {
            0 | 1 => {
                let k = c.con("i8", k);
                c.op("i1", format!("{} {v} {k}", ["eq", "ne"][how]))
            }
            n => {
                let ones = c.op("i8", format!("popcnt {v}"));
                let odd = c.op("i1", format!("trunc {ones}"));
                if n == 2 {
                    c.op("i1", format!("not {odd}"))
                } else {
                    odd
                }
            }
        };
        let used = if least(set) == 0 { 0 } else { NUMBERS };
        (c.end("i1", &r), used + least(set))
    });
}

/// A value of 32 bits and another one that is its complement.
struct Pair {
    x: String,
    not: String,
    /// The operations of which it consists.
    size: usize,
}

impl Pair {
    fn new(c: &mut Code, d: &mut Dice) -> Pair {
        let (a, b) = (c.op("i32", "trunc v0".into()), c.op("i32", "trunc v1".into()));
        if d.below(2) == 0 {
            let not = c.op("i32", format!("not {a}"));
            return Pair { x: a, not, size: 0 };
        }
        // a - b - 1 is the complement of b - a
        let x = c.op("i32", format!("sub {a} {b}"));
        let x = c.with("i32", "sub", &x, 1);
        Pair { x, not: c.op("i32", format!("sub {b} {a}")), size: 2 }
    }

    /// The value or its complement, shifted.
    fn part(&self, c: &mut Code, d: &mut Dice, (op, by): (&str, u64), on: bool) -> String {
        let ones = u32::MAX as u64;
        let there = if op == "shl" { ones << by & ones } else { ones >> by };
        let direct = |c: &mut Code| {
            // zeros are shifted in, whether it is the complement or not
            let v = c.with("i32", op, &self.x, by);
            if on {
                v
            } else {
                c.op("i32", format!("not {v}"))
            }
        };
        match d.below(4) {
            0 => direct(c),
            1 => {
                let v = c.with("i32", op, &self.not, by);
                c.with("i32", "xor", &v, if on { there } else { there ^ ones })
            }
            2 => {
                // the mask goes in front of the shift
                let mask = if op == "shl" { ones >> by } else { ones << by & ones };
                let v = c.with("i32", "and", &self.x, mask);
                let v = c.with("i32", op, &v, by);
                c.with("i32", "xor", &v, if on { 0 } else { ones })
            }
            _ => {
                let cut = 1 + d.below(30) as u64;
                let (p, q) = (direct(c), direct(c));
                let (p, q) =
                    (c.with("i32", "and", &p, ones << cut & ones), c.with("i32", "and", &q, ones >> (32 - cut)));
                c.op("i32", format!("or {p} {q}"))
            }
        }
    }
}

/// Logic over two shifts of one value, with masks and shifts in any order.
#[test]
fn logic_over_shifts() {
    // where the value itself is added too, its multiples hide the logic in a few cases
    most("logic over shifts", 5, |d| {
        let mut c = Code::new();
        let v = Pair::new(&mut c, d);
        let (l, r) = (("shl", 1 + d.below(12) as u64), ("shr", 1 + d.below(12) as u64));
        // which of the four combinations of both bits give 1
        let table = d.of(&[0b0110, 0b0110, 0b1001, 0b1110, 0b1000, 0b0010, 0b0100]);
        let version = |c: &mut Code, d: &mut Dice| {
            let mut sum: Option<String> = None;
            for k in (0..4).filter(|k| table >> k & 1 == 1) {
                let (p, q) = (v.part(c, d, l, k & 1 != 0), v.part(c, d, r, k >> 1 != 0));
                let t = c.op("i32", format!("and {p} {q}"));
                sum = Some(match sum {
                    Some(s) => c.op("i32", format!("{} {s} {t}", d.of(&["or", "add", "xor"]))),
                    None => t,
                })
            }
            sum.unwrap()
        };
        let mut e = version(&mut c, d);
        if d.below(2) == 0 {
            // another version for some of the bits
            let (mask, other) = (d.next() & 0xffff_ffff, version(&mut c, d));
            let (p, q) = (c.with("i32", "and", &e, mask), c.with("i32", "and", &other, mask ^ 0xffff_ffff));
            e = c.op("i32", format!("or {p} {q}"))
        }
        let own = if matches!(table, 0b0110 | 0b1110 | 0b1000) { 1 } else { 2 };
        let sum = d.below(2);
        if sum == 1 {
            e = c.op("i32", format!("add {e} {}", v.x))
        }
        (c.end("i32", &e), v.size + 2 + own + sum)
    })
}

/// Single forms with the number of operations that they need.
#[test]
fn single_forms() {
    let word = "  v2: i32 = trunc v0\n  v3: i32 = trunc v1\n  v4: i32 = con 0xffffffff\n";
    // t is what `x << 4 ^ x >> 5` was turned into, with x in v2
    let shifts = "  v10: i32 = con 0x4\n  v11: i32 = shl v2 v10\n  v12: i32 = con 0x5\n  v13: i32 = shr v2 v12\n";
    let turned = "  v14: i32 = not v13\n  v15: i32 = or v14 v11\n  v16: i32 = not v11\n  v17: i32 = or v13 v16
  v18: i32 = and v15 v17\n";
    let early = "  v14: i32 = not v13\n  v15: i32 = or v14 v11\n  v19: i32 = con 0x9\n  v20: i32 = shr v2 v19
  v21: i32 = not v20\n  v22: i32 = and v2 v21\n  v23: i32 = shl v22 v10\n  v24: i32 = not v23\n  v18: i32 = and v15 v24\n";
    let round = "  v30: i32 = sub v18 v2\n  v31: i64 = con 0x20\n  v32: i64 = shr v1 v31\n  v33: i32 = trunc v32
  v34: i32 = xor v30 v33\n  v35: i32 = sub v3 v34\n  v36: i32 = add v35 v4\n  v37: i64 = zext v36\n  ret v37\n";
    let halves = |x: &str, not: &str| {
        format!(
            "  v40: i32 = con 0x10\n  v41: i32 = shr {x} v40\n  v42: i16 = trunc v41\n  v43: i16 = trunc {x}
  v44: i32 = shr {not} v40\n  v45: i16 = trunc v44\n  v46: i16 = trunc {not}\n  v47: i16 = and v45 v43
  v48: i16 = and v42 v46\n  v49: i32 = zext v47\n  v50: i32 = zext v48\n  v51: i32 = con 0xffff0000
  v52: i32 = and {x} v51\n  v53: i32 = or v52 v49\n  v54: i32 = or v53 v50\n  v55: i64 = zext v54\n  ret v55\n"
        )
    };
    let forms = [
        (
            "both differences",
            format!(
                "{word}  v5: i32 = sub v2 v3\n  v6: i32 = sub v3 v2\n  v7: i32 = add v6 v4\n  v8: i32 = con 0x9e3779b1
  v9: i32 = mul v5 v8\n  v10: i32 = con 0x85ebca6b\n  v11: i32 = mul v7 v10\n  v12: i32 = xor v9 v11
  v13: i64 = zext v12\n  ret v13\n"
            ),
            5,
        ),
        ("halves", format!("{word}  v5: i32 = not v2\n{}", halves("v2", "v5")), 2),
        (
            "halves of a difference",
            format!(
                "{word}  v5: i32 = con 0xf8008f71\n  v6: i32 = sub v5 v2\n  v7: i32 = con 0x7ff708e\n  v8: i32 = add v2 v7\n{}",
                halves("v6", "v8")
            ),
            3,
        ),
        ("two shifts", format!("{word}{shifts}{turned}  v19: i64 = zext v18\n  ret v19\n"), 4),
        ("two shifts, one early", format!("{word}{shifts}{early}  v25: i64 = zext v18\n  ret v25\n"), 4),
        ("a round", format!("{word}{shifts}{turned}{round}"), 7),
        ("a round, one shift early", format!("{word}{shifts}{early}{round}"), 7),
        // the mask only clears bits that the other side does not have
        (
            "a mask without effect",
            format!(
                "{word}{shifts}  v14: i32 = con 0x7fffff0\n  v15: i32 = and v11 v14\n  v16: i32 = not v15\n  v17: i32 = and v13 v16
  v18: i64 = zext v17\n  ret v18\n"
            ),
            4,
        ),
        (
            "two masks of which one is enough",
            format!(
                "{word}  v5: i32 = con 0xff0\n  v6: i32 = and v2 v5\n  v7: i32 = and v3 v5\n  v8: i32 = and v6 v7
  v9: i64 = zext v8\n  ret v9\n"
            ),
            2,
        ),
        (
            "not zero",
            "  v2: i8 = trunc v0\n  v3: i8 = trunc v1\n  v4: i64 = con 0x8\n  v5: i64 = shr v1 v4\n  v6: i8 = trunc v5
  v7: i8 = xor v3 v6\n  v8: i8 = or v2 v7\n  v9: i8 = con 0x7f\n  v10: i8 = add v8 v9\n  v11: i8 = con 0x0
  v12: i1 = slt v10 v11\n  v13: i1 = slt v2 v11\n  v14: i1 = slt v3 v11\n  v15: i1 = slt v6 v11\n  v16: i1 = xor v14 v15
  v17: i1 = or v13 v16\n  v18: i1 = or v12 v17\n  v19: i64 = zext v18\n  ret v19\n"
                .into(),
            5,
        ),
    ];
    let mut large = vec![];
    for (name, body, most) in forms {
        let s = format!(
            "func 0x1000 64 ?\nabi (rcx: i64, rdx: i64) -> (rax: i64) keeps f0e8 ffc0\nb0(v0: i64, v1: i64)\n{body}"
        );
        let before = text::parse(&s).unwrap_or_else(|e| panic!("{name}: {e}\n{s}"));
        assert_eq!(check(&before), Vec::<String>::new(), "{name}");
        let mut f = before.clone();
        simplify(&mut f, &Settings::default()).unwrap();
        (0..12).for_each(|i| assert_eq!(same(&before, &f, i), Ok(true), "{name}"));
        if size(&f) > most {
            large.push(format!("{name}: {} instead of {most}\n{}", size(&f), text::print(&f)))
        }
    }
    assert!(large.is_empty(), "{}", large.join("\n"))
}
