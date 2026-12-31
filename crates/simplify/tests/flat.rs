//! Random functions whose blocks were cut apart, so that a variable decides which one comes next.

mod hide;

use hide::Dice;
use pretend_simplify::{simplify, Settings};
use pretend_ssa::check::check;
use pretend_ssa::random::{func, same, Wish};
use pretend_ssa::shape::{homes, Shape};
use pretend_ssa::{text, Bb, Build, Edge, End, Func, Op, Ty, Val, ENTRY};
use std::collections::BTreeMap;

/// How the number of the next block is kept.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Plain,
    /// The comparisons see a scrambled number.
    Hashed,
    /// The number is the exclusive or of two variables, and both change with every block.
    Keyed,
    /// Every number is calculated from the one before.
    Rolling,
}

const KINDS: [Kind; 4] = [Kind::Plain, Kind::Hashed, Kind::Keyed, Kind::Rolling];
const FACTOR: u32 = 0x9088_082f;

fn seen(kind: Kind, n: u32) -> u32 {
    if kind == Kind::Hashed {
        let x = n.wrapping_mul(FACTOR);
        x ^ x >> 15
    } else {
        n
    }
}

struct Flat<'a> {
    old: &'a Func,
    kind: Kind,
    dice: Dice,
    /// Number and key of each block.
    state: BTreeMap<Bb, (u32, u32)>,
    /// Values of blocks that other blocks need, and the parameters of blocks.
    carried: Vec<Val>,
    /// The variables that hold them.
    held: BTreeMap<Val, Val>,
    home: Vec<Option<Bb>>,
    hub: Bb,
    now: [Val; 2],
}

impl Flat<'_> {
    fn of(old: &Func, kind: Kind, seed: u64) -> Option<Func> {
        let mut g = old.clone();
        let s = Shape::of(old);
        // constants and places can be used from everywhere
        for b in &s.order[1..] {
            let list = std::mem::take(&mut g.block_mut(*b).insts);
            let (free, rest): (Vec<Val>, Vec<Val>) =
                list.into_iter().partition(|v| pretend_ssa::shape::is_free(old.op(*v)));
            g.block_mut(*b).insts = rest;
            g.block_mut(ENTRY).insts.splice(0..0, free);
        }
        if s.order.len() < 4 || g.edges(ENTRY).is_empty() {
            return None;
        }
        let home = homes(&g);
        let mut far = vec![false; g.insts.len()];
        for b in &s.order {
            let mut see =
                |v: Val| far[v.0 as usize] |= home[v.0 as usize] != Some(*b) && home[v.0 as usize] != Some(ENTRY);
            let x = g.block(*b);
            x.insts.iter().flat_map(|v| g.args(*v)).for_each(|v| see(*v));
            x.end.each(&mut see);
            if let End::Tail(c) = x.end {
                g.calls[c as usize].args.iter().for_each(|v| see(*v))
            }
        }
        let params = s.order[1..].iter().flat_map(|b| old.block(*b).params.clone());
        let insts = s.order[1..].iter().flat_map(|b| g.block(*b).insts.clone()).filter(|v| far[v.0 as usize]);
        let carried: Vec<Val> = params.chain(insts).collect();
        let hub = g.new_block(0);
        let now = [g.new_param(hub, Ty::I32), g.new_param(hub, Ty::I32)];
        let mut held = BTreeMap::new();
        for v in &carried {
            let p = g.new_param(hub, g.ty(*v));
            held.insert(*v, p);
        }
        let mut dice = Dice(seed);
        let state = s.order[1..].iter().map(|b| (*b, (dice.next() as u32, dice.next() as u32))).collect();
        let mut x = Flat { old, kind, dice, state, carried, held, home, hub, now };
        for b in &s.order {
            x.block(&mut g, *b)
        }
        let all: Vec<Bb> = s.order[1..].to_vec();
        x.decide(&mut g, all);
        for b in &s.order[1..] {
            g.block_mut(*b).params.clear()
        }
        Some(g)
    }

    /// What a block uses for a value.
    fn here(&self, b: Bb, v: Val) -> Val {
        let own = self.home[v.0 as usize] == Some(b) && self.old.op(v) != Op::Param;
        self.held.get(&v).copied().filter(|_| !own).unwrap_or(v)
    }

    fn block(&mut self, g: &mut Func, b: Bb) {
        for v in g.block(b).insts.clone() {
            for i in 0..g.args(v).len() {
                let a = g.args(v)[i];
                g.args_mut(v)[i] = self.here(b, a)
            }
        }
        let mut end = std::mem::take(&mut g.block_mut(b).end);
        end.each_mut(|v| *v = self.here(b, *v));
        if let End::Tail(c) = end {
            for i in 0..g.calls[c as usize].args.len() {
                let a = g.calls[c as usize].args[i];
                g.calls[c as usize].args[i] = self.here(b, a)
            }
        }
        for e in end.edges_mut() {
            *e = self.jump(g, b, e)
        }
        g.block_mut(b).end = match end {
            End::If(c, x, y) if self.dice.below(2) == 0 => {
                let mut w = Build::new(g, b);
                let one = |(x, y): (&Val, &Val)| if x == y { *x } else { w.select(c, *x, *y) };
                let args = x.args.iter().zip(&y.args).map(one).collect();
                End::Jump(Edge { to: self.hub, args })
            }
            end => end,
        }
    }

    fn jump(&mut self, g: &mut Func, b: Bb, e: &Edge) -> Edge {
        let ((n, k), last) = (self.state[&e.to], self.state.get(&b).copied());
        let mut w = Build::new(g, b);
        let [x, y] = match (self.kind, last) {
            (Kind::Keyed, Some((m, l))) => {
                [w.with(Op::Xor, self.now[0], (m ^ l ^ n ^ k) as u64), w.with(Op::Xor, self.now[1], (l ^ k) as u64)]
            }
            (Kind::Keyed, None) => [w.con(Ty::I32, (n ^ k) as u64), w.con(Ty::I32, k as u64)],
            (Kind::Rolling, Some((m, _))) => {
                let x = w.with(Op::Mul, self.now[0], FACTOR as u64);
                [w.with(Op::Add, x, n.wrapping_sub(m.wrapping_mul(FACTOR)) as u64), self.now[1]]
            }
            _ => [w.con(Ty::I32, n as u64), w.con(Ty::I32, 0)],
        };
        let mut args = vec![x, y];
        for v in &self.carried {
            let place = self.old.block(e.to).params.iter().position(|p| p == v);
            args.push(match place {
                Some(i) => e.args[i],
                None if self.home[v.0 as usize] == Some(b) => self.here(b, *v),
                None if b == ENTRY => w.undef(self.old.ty(*v)),
                None => self.held[v],
            })
        }
        Edge { to: self.hub, args }
    }

    /// Finds the block by its number, one after the other, by halves or in a list.
    fn decide(&mut self, g: &mut Func, all: Vec<Bb>) {
        let mut w = Build::new(g, self.hub);
        let n = match self.kind {
            Kind::Hashed => {
                let x = w.with(Op::Mul, self.now[0], FACTOR as u64);
                let y = w.with(Op::Shr, x, 15);
                w.bin(Op::Xor, x, y)
            }
            Kind::Keyed => w.bin(Op::Xor, self.now[0], self.now[1]),
            _ => self.now[0],
        };
        let mut all: Vec<(u32, Bb)> = all.into_iter().map(|b| (seen(self.kind, self.state[&b].0), b)).collect();
        all.sort_unstable();
        match self.dice.below(3) {
            0 => {
                let last = all.pop().map(|x| Edge::new(x.1));
                g.block_mut(self.hub).end =
                    End::Switch(n, all.into_iter().map(|x| (x.0 as u64, Edge::new(x.1))).collect(), last)
            }
            1 => {
                let mut at = self.hub;
                while let Some((k, b)) = all.pop() {
                    if all.is_empty() {
                        g.block_mut(at).end = End::Jump(Edge::new(b));
                        break;
                    }
                    let c = Build::new(g, at).with(Op::Eq, n, k as u64);
                    let next = g.new_block(0);
                    g.block_mut(at).end = End::If(c, Edge::new(b), Edge::new(next));
                    at = next
                }
            }
            _ => halves(g, self.hub, n, &all),
        }
    }
}

fn halves(g: &mut Func, at: Bb, n: Val, all: &[(u32, Bb)]) {
    if let [x] = all {
        g.block_mut(at).end = End::Jump(Edge::new(x.1));
        return;
    }
    let (low, high) = all.split_at(all.len() / 2);
    let c = Build::new(g, at).with(Op::Ult, n, high[0].0 as u64);
    let (x, y) = (g.new_block(0), g.new_block(0));
    g.block_mut(at).end = End::If(c, Edge::new(x), Edge::new(y));
    halves(g, x, n, low);
    halves(g, y, n, high)
}

fn size(f: &Func) -> usize {
    let ends = f.blocks.iter().filter(|b| matches!(b.end, End::If(..) | End::Switch(..))).count();
    let free = |v: &&Val| pretend_ssa::shape::is_free(f.op(**v)) || matches!(f.op(**v), Op::Trunc | Op::Zext);
    ends + f.blocks.iter().flat_map(|b| &b.insts).filter(|v| !free(v)).count()
}

#[test]
fn flattened_functions_come_back() {
    let mut result = vec![];
    for kind in KINDS {
        let (mut all, mut good, mut worst) = (0, 0, String::new());
        for seed in 0..24 {
            let wish = Wish {
                flat: false,
                vectors: false,
                ..Wish::all(if seed % 4 == 0 { 32 } else { 64 }, 20 + seed as usize)
            };
            let f = func(seed, &wish);
            let Some(mut g) = Flat::of(&f, kind, seed) else { continue };
            assert_eq!(check(&g), Vec::<String>::new(), "{}", text::print(&g));
            let (mut plain, hidden) = (f.clone(), g.clone());
            simplify(&mut plain, &Settings::default()).unwrap();
            let r = simplify(&mut g, &Settings::default()).unwrap();
            assert_eq!(r.thrown, Vec::<String>::new());
            for i in 0..4 {
                assert!(same(&f, &hidden, i).is_ok(), "{kind:?}, seed {seed}: the test itself is wrong");
                if let Err(e) = same(&f, &g, i) {
                    panic!("{kind:?}, seed {seed}, input {i}: {e}\n{}", text::print(&hidden))
                }
            }
            all += 1;
            if size(&g) <= size(&plain) + size(&plain) / 10 {
                good += 1
            } else if worst.is_empty() {
                worst = format!("seed {seed}: {} instead of {}", size(&g), size(&plain))
            }
        }
        println!("{kind:?}: {good} of {all}, {worst}");
        result.push((kind, good, all))
    }
    assert!(result.iter().all(|(_, good, all)| *all > 20 && good * 10 >= all * 8), "{result:?}")
}
