//! Makes a function that shows a mistake smaller, until its text fits into a test.

use crate::check::check;
use crate::shape::{is_free, replace, uses, Shape};
use crate::{text, Bb, Block, Edge, End, Func, Op, To, Ty, Val, ENTRY};
use pretend_core::code::FxMap;

/// Functions that are looked at.
const MOST: usize = 2000;

/// A smaller function for which `fails` still holds, exactly as it is read from its own text.
pub fn smaller(f: &Func, fails: impl FnMut(&Func) -> bool) -> Func {
    let mut s = Smaller { best: f.clone(), fails, left: MOST };
    loop {
        let changes = [s.ends(), s.parts(), s.values(), s.border()];
        if !changes.contains(&true) {
            return s.best;
        }
    }
}

/// A function as an expression for a test.
pub fn paste(f: &Func) -> String {
    format!("text::parse(\n    r#\"{}\"#,\n)\n.unwrap()", text::print(f))
}

struct Smaller<F> {
    best: Func,
    fails: F,
    left: usize,
}

impl<F: FnMut(&Func) -> bool> Smaller<F> {
    /// Goes on with a function if it is valid, costs less and still fails.
    fn take(&mut self, mut g: Func) -> bool {
        tidy(&mut g);
        if self.left == 0 || cost(&g) >= cost(&self.best) || !check(&g).is_empty() {
            return false;
        }
        self.left -= 1;
        let Ok(g) = text::parse(&text::print(&g)) else { return false };
        let is_right = (self.fails)(&g);
        if is_right {
            self.best = g
        }
        is_right
    }

    /// Branches that always go one way, functions that return earlier, and blocks that follow each other.
    fn ends(&mut self) -> bool {
        let (mut any, mut k) = (false, 0);
        while k < self.best.blocks.len() {
            any |= self.end(Bb(k as u32));
            k += 1
        }
        any
    }

    fn end(&mut self, b: Bb) -> bool {
        let of = |f: &Func, e: End| {
            let mut g = f.clone();
            g.block_mut(b).end = e;
            g
        };
        let end = self.best.block(b).end.clone();
        if matches!(end, End::Ret(_)) {
            return false;
        }
        let mut g = self.best.clone();
        let zeros = g.abi.rets.clone().iter().map(|p| zero(&mut g, b, p.ty)).collect();
        if self.take(of(&g, End::Ret(zeros))) {
            return true;
        }
        match end {
            End::Jump(e) => self.join(b, e),
            End::If(_, x, y) => [x, y].into_iter().any(|e| self.take(of(&self.best, End::Jump(e)))),
            End::Switch(v, list, other) => {
                let ways: Vec<Edge> = list.iter().map(|x| x.1.clone()).chain(other.clone()).collect();
                if ways.into_iter().any(|e| self.take(of(&self.best, End::Jump(e)))) {
                    return true;
                }
                (0..list.len()).any(|i| {
                    let mut less = list.clone();
                    less.remove(i);
                    self.take(of(&self.best, End::Switch(v, less, other.clone())))
                })
            }
            _ => false,
        }
    }

    /// Two blocks as one if there is no other way to the second.
    fn join(&mut self, b: Bb, e: Edge) -> bool {
        let ways = self.best.blocks.iter().flat_map(|x| x.end.edges()).filter(|x| x.to == e.to).count();
        if ways != 1 || e.to == b || e.to == ENTRY {
            return false;
        }
        let mut g = self.best.clone();
        let next = std::mem::take(g.block_mut(e.to));
        let new: FxMap<Val, Val> = next.params.into_iter().zip(e.args).collect();
        g.block_mut(b).insts.extend(next.insts);
        g.block_mut(b).end = next.end;
        replace(&mut g, &new);
        self.take(g)
    }

    /// Leaves out many instructions at once, then fewer. What needs their results gets a zero.
    fn parts(&mut self) -> bool {
        let all = real(&self.best);
        let (mut any, mut size) = (false, all.len());
        while size > 0 {
            for part in all.chunks(size) {
                let g = without(&self.best, part);
                any |= self.take(g)
            }
            size /= 2
        }
        any
    }

    /// Takes an operand instead of a result, and the first value of a variable instead of the variable.
    fn values(&mut self) -> bool {
        let mut any = false;
        for v in real(&self.best) {
            let f = &self.best;
            let Some(i) = f.insts.get(v.0 as usize).filter(|i| i.op.has_result() && !matches!(i.op, Op::Get(_))) else {
                continue;
            };
            let ty = i.ty;
            let args: Vec<Val> = f.args(v).iter().copied().filter(|a| f.ty(*a) == ty).collect();
            any |= args.into_iter().any(|a| self.instead(v, a))
        }
        for k in 1..self.best.blocks.len() {
            let Some(params) = self.best.blocks.get(k).map(|b| b.params.clone()) else { break };
            for (i, p) in params.iter().enumerate() {
                let edges = self.best.blocks.iter().flat_map(|b| b.end.edges()).filter(|e| e.to.0 as usize == k);
                let given: Vec<Val> = edges.filter_map(|e| e.args.get(i)).copied().filter(|v| v != p).collect();
                if given.into_iter().any(|v| self.instead(*p, v)) {
                    any = true;
                    break;
                }
            }
        }
        any
    }

    fn instead(&mut self, old: Val, new: Val) -> bool {
        let mut g = self.best.clone();
        replace(&mut g, &[(old, new)].into_iter().collect());
        self.take(g)
    }

    /// Leaves out arguments and results of the function and of its calls.
    fn border(&mut self) -> bool {
        let mut any = false;
        for i in (0..self.best.abi.params.len()).rev() {
            let mut g = self.best.clone();
            let p = g.block(ENTRY).params[i];
            if uses(&g, &Shape::of(&g))[p.0 as usize] == 0 {
                g.abi.params.remove(i);
                g.block_mut(ENTRY).params.remove(i);
                any |= self.take(g)
            }
        }
        for i in (0..self.best.abi.rets.len()).rev() {
            let mut g = self.best.clone();
            g.abi.rets.remove(i);
            for b in &mut g.blocks {
                if let End::Ret(all) = &mut b.end {
                    all.remove(i);
                }
            }
            any |= self.take(g)
        }
        for c in 0..self.best.calls.len() {
            for i in (0..self.best.calls.get(c).map_or(0, |c| c.abi.params.len())).rev() {
                let mut g = self.best.clone();
                let Some(call) = g.calls.get_mut(c).filter(|c| i < c.abi.params.len()) else { break };
                call.abi.params.remove(i);
                call.args.remove((call.to == To::Value) as usize + i);
                any |= self.take(g)
            }
        }
        any
    }
}

/// A new constant at the end of a block.
fn zero(f: &mut Func, b: Bb, ty: Ty) -> Val {
    let op = f.constant(ty, &[0; 8]);
    let v = f.new_inst(op, ty, &[], 0);
    f.block_mut(b).insts.push(v);
    v
}

/// The instructions that are more than a constant or an address.
fn real(f: &Func) -> Vec<Val> {
    f.blocks.iter().flat_map(|b| &b.insts).copied().filter(|v| !is_free(f.op(*v))).collect()
}

fn without(f: &Func, gone: &[Val]) -> Func {
    let mut g = f.clone();
    for b in f.ids() {
        for v in &f.block(b).insts {
            let of = if let Op::Get(_) = f.op(*v) { f.args(*v)[0] } else { *v };
            if !gone.contains(v) && !gone.contains(&of) {
                continue;
            }
            if f.op(*v).has_result() {
                let op = g.constant(f.ty(*v), &[0; 8]);
                let i = &mut g.insts[v.0 as usize];
                (i.op, i.a) = (op, [Val::NONE; 3])
            } else {
                g.block_mut(b).insts.retain(|x| x != v)
            }
        }
    }
    g
}

fn cost(f: &Func) -> usize {
    let inst = |v: &Val| if is_free(f.op(*v)) { 1 } else { 5 + f.args(*v).len() };
    let block = |b: &Block| 10 + b.params.len() + 3 * b.end.edges().len() + b.insts.iter().map(inst).sum::<usize>();
    f.blocks.iter().map(block).sum::<usize>() + f.abi.rets.len()
}

/// Removes blocks that are never reached, and values and variables without a use.
fn tidy(f: &mut Func) {
    let order = Shape::of(f).order;
    let mut place = vec![ENTRY; f.blocks.len()];
    order.iter().enumerate().for_each(|(i, b)| place[b.0 as usize] = Bb(i as u32));
    let mut blocks: Vec<Block> = order.iter().map(|b| std::mem::take(f.block_mut(*b))).collect();
    blocks.iter_mut().flat_map(|b| b.end.edges_mut()).for_each(|e| e.to = place[e.to.0 as usize]);
    f.blocks = blocks;
    let mut changed = true;
    while std::mem::take(&mut changed) {
        let count = uses(f, &Shape::of(f));
        for k in 0..f.blocks.len() {
            let mut list = std::mem::take(&mut f.blocks[k].insts);
            let before = list.len();
            list.retain(|v| count[v.0 as usize] > 0 || !f.may_drop(*v));
            changed |= list.len() < before;
            f.blocks[k].insts = list;
            // the first block has the arguments of the function
            let params = if k == 0 { vec![] } else { f.blocks[k].params.clone() };
            for (i, _) in params.iter().enumerate().rev().filter(|p| count[p.1 .0 as usize] == 0) {
                f.blocks[k].params.remove(i);
                let edges = f.blocks.iter_mut().flat_map(|b| b.end.edges_mut());
                edges.filter(|e| e.to.0 as usize == k).for_each(|e| {
                    e.args.remove(i);
                });
                changed = true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::random::{func, Wish};

    /// The product is stored behind a loop and a branch that have nothing to do with it.
    #[test]
    fn only_what_matters_is_left() {
        let f = text::parse(
            "func 0x140001000 64 f
abi (rcx: i64, rdx: i64, r8: i64) -> (rax: i64, rbx: i64) keeps f0e8 ffc0
b0(v0: i64, v1: i64, v2: i64)
  v3: i64 = con 0x7
  v4: i64 = and v1 v3
  v5: i64 = con 0x0
  jump b1(v4, v5)
b1(v6: i64, v7: i64)
  v8: i64 = load v0
  v9: i64 = add v7 v8
  v10: i64 = con 0x1
  v11: i64 = sub v6 v10
  v12: i1 = slt v5 v11
  if v12 b1(v11, v9) b2(v9)
b2(v13: i64)
  v14: i64 = mul v13 v2
  v15: i1 = eq v13 v5
  if v15 b3() b4()
b3()
  v16 = call code 0x140002000 sp -0x28 (rcx: v14, rdx: v1) -> (rax: i64) keeps f0e8 ffc0 reads writes
  v17: i64 = get 0 v16
  v18: i64 = store v0 v14
  jump b4()
b4()
  v19: i64 = xor v13 v1
  ret v19 v2
",
        )
        .unwrap();
        assert_eq!(check(&f), Vec::<String>::new());
        let stores_product = |f: &Func| {
            let mut all = f.blocks.iter().flat_map(|b| &b.insts);
            all.any(|v| matches!(f.op(*v), Op::Store(_)) && f.op(f.args(*v)[1]) == Op::Mul)
        };
        let g = smaller(&f, stores_product);
        assert!(stores_product(&g) && check(&g).is_empty());
        assert_eq!((g.blocks.len(), real(&g).len(), g.abi.rets.len(), g.calls.len()), (1, 2, 0, 0), "{}", paste(&g));
        let s = paste(&g);
        let s = s.split('"').nth(1).unwrap();
        assert_eq!(text::print(&text::parse(s).unwrap()), s)
    }

    #[test]
    fn random_functions_stay_valid_until_the_end() {
        for seed in 0..6 {
            let wish = Wish { fields: true, states: seed % 2 == 0, many: seed % 3 == 0, ..Wish::all(64, 25) };
            let f = func(seed, &wish);
            let stores = |f: &Func| text::print(f).matches(" = store ").count();
            let all = stores(&f);
            // so that parts in branches and loops have to stay
            let g = smaller(&f, |g| 2 * stores(g) >= all);
            assert!(2 * stores(&g) >= all && check(&g).is_empty(), "seed {seed}\n{}", paste(&g));
            assert!(all > 0 && cost(&g) < cost(&f), "seed {seed}\n{}", paste(&g))
        }
    }
}
