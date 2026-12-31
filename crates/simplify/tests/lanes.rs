//! Operations in the lanes of vectors, hidden in the ways of protectors and compilers.

mod hide;

use hide::{bin, gates, linear, un, var, Dice, E, X};
use pretend_simplify::{simplify, Settings};
use pretend_ssa::abi::{Conv, Part, Spot};
use pretend_ssa::check::check;
use pretend_ssa::random::same;
use pretend_ssa::real::Order;
use pretend_ssa::wide::{lanes_of, mask_of, set, Alu, Cmp};
use pretend_ssa::{text, Build, End, Func, Level, Op, Ty, Val, ENTRY};
use std::collections::HashMap;
use std::rc::Rc;

const LANES: [Ty; 4] = [Ty::I8, Ty::I16, Ty::I32, Ty::I64];

struct Lanes<'a> {
    b: Build<'a>,
    ty: Ty,
    lane: Ty,
}

impl Lanes<'_> {
    fn con(&mut self, v: u64) -> Val {
        let mut k = [0; 64];
        (0..(self.ty.bytes() / self.lane.bytes()) as usize)
            .for_each(|i| set(&mut k, self.lane, i, v & self.lane.mask()));
        self.b.wide(self.ty, k)
    }

    fn op(&mut self, op: Op, a: &[Val]) -> Val {
        self.b.pure(op, self.ty, a)
    }

    fn compare(&mut self, lane: Ty, c: Cmp, x: Val, y: Val) -> Val {
        self.b.pure(Op::EachCmp(lane, c), mask_of(self.ty, lane), &[x, y])
    }

    /// The result of a comparison as every SSE instruction gives it.
    fn spread(&mut self, c: Cmp, x: Val, y: Val) -> Val {
        let m = self.compare(self.lane, c, x, y);
        self.op(Op::Spread(self.lane), &[m])
    }

    fn lower(&mut self, e: &E, vars: &[Val], had: &mut HashMap<*const X, Val>) -> Val {
        if let Some(v) = had.get(&Rc::as_ptr(e)) {
            return *v;
        }
        let v = match &**e {
            X::Var(i) => vars[*i],
            X::Con(n) => self.con(*n),
            X::Un(op, x) => {
                let x = self.lower(x, vars, had);
                if *op == Op::Not {
                    self.op(Op::Not, &[x])
                } else {
                    let zero = self.con(0);
                    self.op(Op::Each(self.lane, Alu::Sub), &[zero, x])
                }
            }
            X::Bin(op, x, y) => {
                let (x, y) = (self.lower(x, vars, had), self.lower(y, vars, had));
                let op = match op {
                    Op::Add => Op::Each(self.lane, Alu::Add),
                    Op::Sub => Op::Each(self.lane, Alu::Sub),
                    Op::Mul => Op::Each(self.lane, Alu::Mul),
                    Op::Shl => Op::Each(self.lane, Alu::Shl),
                    Op::Shr => Op::Each(self.lane, Alu::Shr),
                    op => *op,
                };
                self.op(op, &[x, y])
            }
        };
        had.insert(Rc::as_ptr(e), v);
        v
    }
}

/// A function of three vectors.
fn function(ty: Ty, lane: Ty, level: Level, to: Ty, make: impl FnOnce(&mut Lanes, &[Val]) -> Val) -> Func {
    let mut f = Func::new(0x1000, 64);
    f.level = level;
    f.abi = Conv::Win64.abi(&[], None);
    f.abi.params = (0..3).map(|n| Part { at: Spot::Vec(n), ty }).collect();
    f.abi.rets = vec![Part { at: if to.is_vector() { Spot::Vec(0) } else { Spot::Reg(0) }, ty: to }];
    let vars: Vec<Val> = (0..3).map(|_| f.new_param(ENTRY, ty)).collect();
    let mut l = Lanes { b: Build::new(&mut f, ENTRY), ty, lane };
    let v = make(&mut l, &vars);
    f.block_mut(ENTRY).end = End::Ret(vec![v]);
    assert_eq!(check(&f), Vec::<String>::new());
    f
}

/// Operations without constants and conversions.
fn size(f: &Func) -> usize {
    let free = |v: &&Val| matches!(f.op(**v), Op::Con(_) | Op::Wide(_) | Op::Trunc | Op::Zext | Op::Spread(_));
    f.blocks.iter().flat_map(|b| &b.insts).filter(|v| !free(v)).count()
}

fn plain(f: &Func, what: &str) -> Func {
    let mut g = f.clone();
    simplify(&mut g, &Settings::default()).unwrap();
    assert_eq!(check(&g), Vec::<String>::new());
    for i in 0..8 {
        assert_eq!(same(f, &g, i), Ok(true), "{what}\n{}\n{}", text::print(f), text::print(&g))
    }
    g
}

/// Simplifies functions and expects that at least so many of a hundred get as small as given.
fn all(name: &str, least: usize, mut one: impl FnMut(&mut Dice) -> (Func, usize)) {
    let mut dice = Dice(name.len() as u64);
    let (mut good, mut first) = (0, None);
    for round in 0..100 {
        let (before, most) = one(&mut dice);
        let f = plain(&before, name);
        if size(&f) <= most {
            good += 1
        } else if first.is_none() {
            first = Some(format!("round {round}: more than {most}\n{}\n{}", text::print(&before), text::print(&f)))
        }
    }
    println!("{good} of 100: {name}");
    assert!(good >= least, "{name}: {good} of 100, {}", first.unwrap_or_default())
}

fn shape(d: &mut Dice) -> (Ty, Ty, Level) {
    let level = d.of(&[Level::Sse2, Level::Sse4, Level::Avx2, Level::Avx512]);
    let ty = match level {
        Level::Avx2 => Ty::V256,
        Level::Avx512 => d.of(&[Ty::V128, Ty::V256, Ty::V512]),
        _ => Ty::V128,
    };
    (ty, d.of(&LANES), level)
}

#[test]
fn mixed_arithmetic() {
    all("sums and logic of two vectors", 95, |d| {
        let (ty, lane, level) = shape(d);
        let e = bin(d.of(&[Op::Add, Op::Sub, Op::And, Op::Or, Op::Xor]), &var(0), &var(1));
        let h = if d.below(3) == 0 { gates(d, &e, lane) } else { linear(d, &e, lane, 2, 1) };
        (function(ty, lane, level, ty, |l, v| l.lower(&h, v, &mut HashMap::new())), 1)
    });
    all("two operations on three vectors", 90, |d| {
        let (ty, lane, level) = shape(d);
        let ops = [Op::Add, Op::Sub, Op::And, Op::Or, Op::Xor];
        let e = bin(d.of(&ops), &var(0), &var(1));
        let e = bin(d.of(&ops), &linear(d, &e, lane, 2, 1), &var(2));
        (function(ty, lane, level, ty, |l, v| l.lower(&e, v, &mut HashMap::new())), 2)
    });
}

/// Every function of three bits, as the sum of the products that make it true.
#[test]
fn ternary_logic() {
    let bit = |t: usize, ty: Option<Ty>| {
        let terms: Vec<E> = (0..8usize)
            .filter(|w| t >> w & 1 != 0)
            .map(|w| {
                let side = |i: usize| if w >> i & 1 != 0 { var(i) } else { un(Op::Not, &var(i)) };
                bin(Op::And, &bin(Op::And, &side(0), &side(1)), &side(2))
            })
            .collect();
        let e = terms.into_iter().reduce(|a, b| bin(Op::Or, &a, &b)).unwrap();
        let mut had = HashMap::new();
        match ty {
            Some(lane) => function(Ty::V128, lane, Level::Avx512, Ty::V128, |l, v| l.lower(&e, v, &mut had)),
            // the same with integers is the size to reach
            None => {
                let mut f = Func::new(0x1000, 64);
                f.abi = Conv::Win64.abi(&[Ty::I64; 3], Some(Ty::I64));
                let vars: Vec<Val> = (0..3).map(|_| f.new_param(ENTRY, Ty::I64)).collect();
                let v = hide::lower(&mut Build::new(&mut f, ENTRY), &e, Ty::I64, &vars, &mut had);
                f.block_mut(ENTRY).end = End::Ret(vec![v]);
                f
            }
        }
    };
    for t in 1..255 {
        let (v, i) = (plain(&bit(t, Some(Ty::I64)), "a table"), plain(&bit(t, None), "a table"));
        assert!(size(&v) <= size(&i), "{t:#x}\n{}\n{}", text::print(&v), text::print(&i))
    }
}

#[test]
fn comparisons() {
    all("unsigned numbers with their signs turned", 100, |d| {
        let (ty, lane, level) = shape(d);
        let f = function(ty, lane, level, ty, |l, v| {
            let k = l.con(1 << (lane.bits() - 1));
            let alu = d.of(&[Op::Xor, Op::Each(lane, Alu::Add), Op::Each(lane, Alu::Sub)]);
            let (x, y) = (l.op(alu, &[v[0], k]), l.op(alu, &[v[1], k]));
            l.spread(Cmp::Slt, x, y)
        });
        (f, 1)
    });
    all("the opposite of a comparison", 100, |d| {
        let (ty, lane, level) = shape(d);
        let c = d.of(&[Cmp::Eq, Cmp::Slt, Cmp::Ult]);
        let f = function(ty, lane, level, ty, |l, v| {
            let (r, k) = (l.spread(c, v[0], v[1]), l.con(u64::MAX));
            l.op(Op::Xor, &[r, k])
        });
        (f, 1)
    });
    all("one of two vectors by a mask", 100, |d| {
        let (ty, lane, level) = shape(d);
        let way = d.below(3);
        let f = function(ty, lane, level, ty, |l, v| {
            let m = l.spread(Cmp::Slt, v[2], v[0]);
            if way == 0 {
                let x = l.op(Op::Xor, &[v[0], v[1]]);
                let x = l.op(Op::And, &[x, m]);
                return l.op(Op::Xor, &[x, v[1]]);
            }
            let not = l.op(Op::Not, &[m]);
            let (x, y) = (l.op(Op::And, &[v[0], m]), l.op(Op::And, &[v[1], not]));
            l.op(if way == 1 { Op::Or } else { Op::Each(lane, Alu::Add) }, &[x, y])
        });
        (f, 2)
    });
}

/// All lanes are equal, or none is: the bits of the bytes of a comparison against a number.
#[test]
fn tests_of_all_lanes() {
    all("the signs of all bytes", 100, |d| {
        let (ty, lane, level) = shape(d);
        let (any, not) = (d.below(2) == 0, d.below(2) == 0);
        let f = function(ty, lane, level, Ty::I8, |l, v| {
            let m = l.spread(Cmp::Eq, v[0], v[1]);
            let bytes = mask_of(ty, Ty::I8);
            let s = l.b.pure(Op::Signs(Ty::I8), bytes, &[m]);
            let k = l.b.con(bytes, if any { 0 } else { lanes_of(ty, Ty::I8) });
            let c = l.b.bin(if not { Op::Ne } else { Op::Eq }, s, k);
            l.b.zext(c, Ty::I8)
        });
        (f, 2)
    });
}

#[test]
fn orders() {
    let ways = |o: Order| match o {
        Order::Eq => 8,
        Order::Lt => 2,
        Order::Le => 10,
        Order::Un => 1,
    };
    all("comparisons of the same numbers", 100, |d| {
        let (ty, _, level) = shape(d);
        let lane = d.of(&[Ty::F32, Ty::F64]);
        let int = if lane == Ty::F32 { Ty::I32 } else { Ty::I64 };
        let mut of = 0;
        let f = function(ty, int, level, ty, |l, v| {
            let mut r = None;
            for _ in 0..4 {
                let o = d.of(&[Order::Eq, Order::Lt, Order::Le, Order::Un]);
                let turn = d.below(2) == 0;
                let mut set = ways(o);
                if turn {
                    set = set & 9 | (set & 2) << 1
                }
                let (x, y) = if turn { (v[1], v[0]) } else { (v[0], v[1]) };
                let m = l.compare(lane, Cmp::Float(o), x, y);
                let mut x = l.op(Op::Spread(int), &[m]);
                if d.below(3) == 0 {
                    x = l.op(Op::Not, &[x]);
                    set ^= 15
                }
                r = Some(match r {
                    None => {
                        of = set;
                        x
                    }
                    Some(y) => match d.below(3) {
                        0 => {
                            of &= set;
                            l.op(Op::And, &[y, x])
                        }
                        1 => {
                            of |= set;
                            l.op(Op::Or, &[y, x])
                        }
                        _ => {
                            of ^= set;
                            l.op(Op::Xor, &[y, x])
                        }
                    },
                })
            }
            r.unwrap()
        });
        let single = |s: i32| matches!(s, 1 | 2 | 4 | 8 | 10 | 12);
        let most = match of {
            0 | 15 => 0,
            s if single(s) => 1,
            s if single(15 ^ s) => 2,
            _ => 3,
        };
        (f, most)
    })
}
