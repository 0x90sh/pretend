//! Which bits of the results of a function can depend on a value that it does not define. Only those
//! may differ from the original.

use crate::clean::stage::{cut, Wide};
use pretend_ssa::eval::{bytes, from_bytes, word};
use pretend_ssa::fold::number;
use pretend_ssa::shape::Shape;
use pretend_ssa::{Bb, End, Func, Op, Ty, Val};
use std::collections::{BTreeSet, HashMap};

const NONE: Wide = [0; 8];
/// Rounds through loops after which every bit of a value counts as one.
const MOST_ROUNDS: usize = 16;

fn every(ty: Ty) -> Wide {
    cut(&[u64::MAX; 8], ty)
}

fn both(a: &Wide, b: &Wide) -> Wide {
    std::array::from_fn(|i| a[i] | b[i])
}

fn constant(f: &Func, v: Val) -> Option<Wide> {
    match f.op(v) {
        Op::Con(n) | Op::Real(n) => Some(word(n)),
        Op::Wide(n) => f.wide.get(n as usize).map(|b| from_bytes(b)),
        _ => None,
    }
}

/// The bits of a result that can depend on these bits of the arguments.
fn moved(f: &Func, v: Val, a: &[Wide]) -> Wide {
    if a.iter().all(|w| *w == NONE) {
        return NONE;
    }
    let i = f.inst(v);
    let side = |k: usize| match constant(f, i.a[1 - k]) {
        Some(c) if i.op == Op::And => std::array::from_fn(|n| a[k][n] & c[n]),
        Some(c) => std::array::from_fn(|n| a[k][n] & !c[n]),
        None => a[k],
    };
    let shift = |n: u64| word(number(i.op, i.ty, f.ty(i.a[0]), a[0][0], n, 0).unwrap_or(u64::MAX) & i.ty.mask());
    match i.op {
        Op::And | Op::Or => both(&side(0), &side(1)),
        Op::Xor | Op::Not | Op::Raw => a.iter().fold(NONE, |all, w| both(&all, w)),
        Op::Select if a[0] == NONE => both(&a[1], &a[2]),
        Op::Zext | Op::Sext | Op::Trunc | Op::Bswap => shift(0),
        Op::Shl | Op::Shr | Op::Sar | Op::Rol | Op::Ror => f.con(i.a[1]).map_or(every(i.ty), shift),
        // a carry only goes up
        Op::Add | Op::Sub | Op::Mul | Op::Neg => {
            let low = a.iter().fold(0u64, |all, w| all | w[0]);
            word((low | low.wrapping_neg()) & i.ty.mask())
        }
        Op::Lane(n) => cut(&from_bytes(&bytes(&a[0])[n as usize..][..i.ty.bytes() as usize]), i.ty),
        Op::Put(n) => {
            let (mut b, size) = (bytes(&a[0]), f.ty(i.a[1]).bytes() as usize);
            b[n as usize..][..size].copy_from_slice(&bytes(&a[1])[..size]);
            from_bytes(&b)
        }
        _ => every(i.ty),
    }
}

struct Loose<'a> {
    f: &'a Func,
    /// First the bits that operations show to come from an undefined value, then those that came out of
    /// memory or a call after an undefined value may have gone there.
    bits: HashMap<Val, [Wide; 2]>,
    spilled: bool,
    /// An undefined value decides which way the function goes.
    turned: bool,
    is_coarse: bool,
    changed: bool,
}

impl Loose<'_> {
    fn of(&self, v: Val) -> [Wide; 2] {
        self.bits.get(&v).copied().unwrap_or_default()
    }

    fn is_any(&self, list: &[Val]) -> bool {
        list.iter().any(|v| self.bits.contains_key(v))
    }

    fn add(&mut self, v: Val, new: [Wide; 2]) {
        let old = self.of(v);
        let part = |k: usize| match self.is_coarse && new[k] != NONE {
            true => every(self.f.ty(v)),
            false => both(&old[k], &new[k]),
        };
        let now = [part(0), part(1)];
        if now != old {
            self.changed = true;
            self.bits.insert(v, now);
        }
    }

    fn spill(&mut self, is_open: bool) {
        self.changed |= is_open && !self.spilled;
        self.spilled |= is_open
    }

    fn block(&mut self, b: Bb) {
        let f = self.f;
        for v in &f.block(b).insts {
            let (v, op, args) = (*v, f.op(*v), f.args(*v));
            let is_open = self.is_any(args);
            if op == Op::Undef {
                self.add(v, [every(f.ty(v)), NONE])
            } else if op.is_pure() {
                if is_open {
                    let list: Vec<[Wide; 2]> = args.iter().map(|a| self.of(*a)).collect();
                    let of = |k: usize| moved(f, v, &list.iter().map(|l| l[k]).collect::<Vec<Wide>>());
                    self.add(v, [of(0), of(1)])
                }
            } else if !op.has_result() {
                self.spill(is_open)
            } else if is_open || self.spilled {
                self.add(v, [NONE, every(f.ty(v))])
            }
        }
        let end = &f.block(b).end;
        for e in end.edges() {
            for (p, a) in f.block(e.to).params.iter().zip(&e.args) {
                let new = self.of(*a);
                self.add(*p, new)
            }
        }
        match end {
            End::If(c, ..) | End::Switch(c, ..) => self.turned |= self.bits.contains_key(c),
            End::Tail(n) => {
                let is_open = self.is_any(&f.calls[*n as usize].args);
                self.spill(is_open)
            }
            _ => {}
        }
    }
}

/// The bits of each result that have no defined value in a run that entered these blocks. `runs` has the
/// results with two different contents of everything undefined, if the function came back with both.
pub(super) fn free(f: &Func, reached: &BTreeSet<Bb>, runs: Option<(&[Wide], &[Wide])>) -> Vec<Wide> {
    let mut l = Loose { f, bits: HashMap::new(), spilled: false, turned: false, is_coarse: false, changed: true };
    let order: Vec<Bb> = Shape::of(f).order.into_iter().filter(|b| reached.contains(b)).collect();
    let mut rounds = 0;
    while std::mem::take(&mut l.changed) {
        l.is_coarse = rounds >= MOST_ROUNDS;
        rounds += 1;
        order.iter().for_each(|b| l.block(*b))
    }
    let (mut out, mut is_open) = (vec![[NONE; 2]; f.abi.rets.len()], l.turned);
    for b in &order {
        match &f.block(*b).end {
            End::Ret(list) => {
                for (o, v) in out.iter_mut().zip(list) {
                    let new = l.of(*v);
                    *o = [both(&o[0], &new[0]), both(&o[1], &new[1])]
                }
            }
            End::Tail(_) => is_open |= l.spilled,
            _ => {}
        }
    }
    let bits = |i: usize, near: &Wide, far: &Wide| {
        let far = if is_open { every(f.abi.rets[i].ty) } else { *far };
        let Some((a, b)) = runs else { return both(near, &far) };
        let Some((a, b)) = a.get(i).zip(b.get(i)) else { return NONE };
        let other: Wide = std::array::from_fn(|n| a[n] ^ b[n]);
        if other == NONE {
            return NONE;
        }
        // a call often gets an undefined argument that it never reads, so its result has to change by itself
        let is_far = (0..8).any(|n| other[n] & far[n] & !near[n] != 0);
        both(&both(near, &other), if is_far { &far } else { &NONE })
    };
    out.iter().enumerate().map(|(i, [near, far])| bits(i, near, far)).collect()
}

/// Takes the free bits of results from those of another run.
pub(super) fn adopt(now: &mut [Wide], was: &[Wide], free: &[Wide]) {
    for ((n, w), k) in now.iter_mut().zip(was).zip(free) {
        *n = std::array::from_fn(|i| n[i] & !k[i] | w[i] & k[i])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clean::check::Dream;
    use pretend_ssa::eval::{self, Left};
    use pretend_ssa::random::{func, Random, Wish};
    use pretend_ssa::{text, ENTRY};
    use std::collections::BTreeMap;

    /// A function with one argument and one result.
    fn parsed(body: &str) -> Func {
        text::parse(&format!("func 0x1000 64 f\nabi (rcx: i64) -> (rax: i64) keeps f0e8 ffc0\n{body}")).unwrap()
    }

    fn one(f: &Func, reached: &[u32], runs: Option<[u64; 2]>) -> u64 {
        let runs = runs.map(|l| l.map(|n| [word(n)]));
        let runs = runs.as_ref().map(|[a, b]| (&a[..], &b[..]));
        free(f, &reached.iter().map(|b| Bb(*b)).collect(), runs)[0][0]
    }

    #[test]
    fn free_bits_follow_the_operations() {
        // the bits 8 to 15 of v3 are free
        let start = "b0(v0: i64)\n  v1: i64 = undef\n  v2: i64 = con 0xff00\n  v3: i64 = and v1 v2\n";
        let zeros = "0".repeat(32);
        let put = format!("  v4: v128 = wide {zeros}\n  v5: v128 = put 8 v4 v3\n");
        for (body, end, bits) in [
            ("  v4: i64 = not v3\n", 4, 0xff00u64),
            ("  v4: i64 = or v0 v3\n", 4, 0xff00),
            ("  v4: i64 = or v3 v2\n", 4, 0),
            ("  v4: i64 = bswap v3\n", 4, 0xff_0000_0000_0000),
            ("  v4: i64 = add v0 v3\n", 4, !0xff),
            ("  v4: i64 = divu v3 v0\n", 4, !0),
            ("  v4: i64 = con 0xc\n  v5: i64 = shr v3 v4\n", 5, 0xf),
            ("  v4: i64 = con 0x38\n  v5: i64 = rol v3 v4\n", 5, 0xff),
            ("  v4: i64 = shl v0 v3\n", 4, !0),
            ("  v4: i16 = trunc v3\n  v5: i64 = sext v4\n", 5, !0xff),
            ("  v4: i8 = trunc v3\n  v5: i64 = zext v4\n", 5, 0),
            (&*format!("{put}  v6: i64 = lane 8 v5\n"), 6, 0xff00),
            (&*format!("{put}  v6: i64 = lane 0 v5\n"), 6, 0),
        ] {
            assert_eq!(one(&parsed(&format!("{start}{body}  ret v{end}\n")), &[0], None), bits, "{body}")
        }
    }

    #[test]
    fn only_the_ways_of_a_run_count() {
        let start = "b0(v0: i64)\n  v1: i64 = undef\n  v2: i64 = con 0x7\n  v3: i1 = eq v0 v2\n  if v3 b1() b2()\n";
        let f = parsed(&format!("{start}b1()\n  jump b3(v1)\nb2()\n  jump b3(v2)\nb3(v4: i64)\n  ret v4\n"));
        assert_eq!(one(&f, &[0, 1, 3], None), !0);
        assert_eq!(one(&f, &[0, 2, 3], None), 0);
        // an undefined value decides about the way
        let ends = "b1()\n  v2: i64 = con 0x1\n  ret v2\nb2()\n  v3: i64 = con 0x2\n  ret v3\n";
        let f = parsed(&format!("b0(v0: i64)\n  v1: i1 = undef\n  if v1 b1() b2()\n{ends}"));
        assert_eq!(one(&f, &[0, 2], Some([2, 1])), !0);
        assert_eq!(one(&f, &[0, 2], Some([2, 2])), 0)
    }

    #[test]
    fn the_result_of_a_call_only_counts_if_it_changed() {
        let f = parsed(
            "b0(v0: i64)
  v1: i64 = undef
  v2 = call code 0x2000 sp -0x28 (rcx: v1) -> (rax: i64) keeps f0e8 ffc0 reads writes
  v3: i64 = get 0 v2
  v4: i64 = con 0xff
  v5: i64 = and v3 v4
  v6: i64 = con 0xffffffffffffff00
  v7: i64 = and v1 v6
  v8: i64 = or v5 v7
  ret v8
",
        );
        assert_eq!(one(&f, &[0], Some([0x12, 0xabcd12])), !0xff);
        assert_eq!(one(&f, &[0], Some([0x12, 0xabcd13])), !0);
        assert_eq!(one(&f, &[0], Some([0x12, 0x12])), 0);
        assert_eq!(one(&f, &[0], None), !0)
    }

    #[test]
    fn no_other_bit_changes_with_an_undefined_value() {
        let mut compared = 0;
        for seed in 0..200 {
            let f = func(seed, &Wish::all(64, 30));
            // the same function without a value for one of its arguments
            let (mut g, k) = (f.clone(), seed as usize % 6);
            let v = f.block(ENTRY).params[k];
            let p = g.new_param(ENTRY, f.ty(v));
            g.insts[v.0 as usize].op = Op::Undef;
            let first = g.block_mut(ENTRY);
            first.params.pop();
            first.params[k] = p;
            first.insts.insert(0, v);
            let mut r = Random::new(seed ^ 0x77);
            let mut args: Vec<Wide> = f.abi.params.iter().map(|_| word(r.number())).collect();
            let runs = [0, u64::MAX, r.number(), r.next()].map(|n| {
                args[k] = word(n);
                let (memory, reached) = (BTreeMap::new(), Some(BTreeSet::new()));
                let mut d = Dream { f: &f, fixed: &[], seed, memory, log: vec![], reached };
                match eval::run(&f, &args, &mut d, 200_000) {
                    Ok(Left::Ret(l)) => Some((l, d.reached.unwrap_or_default())),
                    _ => None,
                }
            });
            let Some((was, reached)) = &runs[0] else { continue };
            let bits = free(&g, reached, None);
            for (now, _) in runs[1..].iter().flatten() {
                for ((a, b), k) in was.iter().zip(now).zip(&bits) {
                    let is_free = (0..8).all(|n| (a[n] ^ b[n]) & !k[n] == 0);
                    assert!(is_free, "seed {seed}: {a:x?} and {b:x?}, free are {k:x?}")
                }
                compared += 1
            }
        }
        assert!(compared > 100, "{compared}")
    }
}
