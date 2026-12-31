//! The shape of a function: order of its blocks, dominators, loops and uses.

use crate::{Bb, Func, Op, Val, ENTRY};

/// Blocks that are never reached have no place in the order.
#[derive(Clone, Debug, Default)]
pub struct Shape {
    /// Every block after those that dominate it.
    pub order: Vec<Bb>,
    /// Place in the order, `u32::MAX` for blocks that are not reached.
    pub place: Vec<u32>,
    pub before: Vec<Vec<Bb>>,
    /// The closest dominator, the block itself for the entry.
    pub over: Vec<Bb>,
}

#[derive(Clone, Debug)]
pub struct Loop {
    pub head: Bb,
    /// Sorted, the head included.
    pub blocks: Vec<Bb>,
    /// Blocks that jump back to the head.
    pub back: Vec<Bb>,
}

impl Shape {
    pub fn of(f: &Func) -> Shape {
        let n = f.blocks.len();
        let mut s = Shape { order: vec![], place: vec![u32::MAX; n], before: vec![vec![]; n], over: f.ids().collect() };
        let next: Vec<Vec<Bb>> = f.ids().map(|b| f.edges(b).iter().map(|e| e.to).collect()).collect();
        let mut seen = vec![false; n];
        let mut work = vec![(ENTRY, 0)];
        seen[0] = true;
        while let Some((b, i)) = work.last_mut() {
            match next[b.0 as usize].get(*i) {
                Some(t) => {
                    *i += 1;
                    if !std::mem::replace(&mut seen[t.0 as usize], true) {
                        work.push((*t, 0))
                    }
                }
                None => {
                    s.order.push(*b);
                    work.pop();
                }
            }
        }
        s.order.reverse();
        for (i, b) in s.order.iter().enumerate() {
            s.place[b.0 as usize] = i as u32;
            for t in &next[b.0 as usize] {
                let l = &mut s.before[t.0 as usize];
                if l.last() != Some(b) {
                    l.push(*b)
                }
            }
        }
        let mut over: Vec<Option<Bb>> = vec![None; n];
        over[0] = Some(ENTRY);
        let mut changed = true;
        while changed {
            changed = false;
            for b in &s.order[1..] {
                let mut new: Option<Bb> = None;
                for p in &s.before[b.0 as usize] {
                    if over[p.0 as usize].is_some() {
                        new = Some(new.map_or(*p, |x| s.meet(&over, x, *p)))
                    }
                }
                if over[b.0 as usize] != new {
                    over[b.0 as usize] = new;
                    changed = true
                }
            }
        }
        for b in &s.order {
            s.over[b.0 as usize] = over[b.0 as usize].unwrap_or(*b)
        }
        s
    }

    fn meet(&self, over: &[Option<Bb>], mut a: Bb, mut b: Bb) -> Bb {
        while a != b {
            let (x, y) = (self.place[a.0 as usize], self.place[b.0 as usize]);
            if x > y {
                a = over[a.0 as usize].unwrap()
            } else {
                b = over[b.0 as usize].unwrap()
            }
        }
        a
    }

    pub fn reached(&self, b: Bb) -> bool {
        self.place[b.0 as usize] != u32::MAX
    }

    /// Whether every way to `b` goes through `a`.
    pub fn dominates(&self, a: Bb, mut b: Bb) -> bool {
        if !self.reached(a) || !self.reached(b) {
            return false;
        }
        while self.place[b.0 as usize] > self.place[a.0 as usize] {
            b = self.over[b.0 as usize]
        }
        a == b
    }

    /// Natural loops, inner ones after those around them. Jumps into the middle of a cycle do not
    /// make a loop.
    pub fn loops(&self) -> Vec<Loop> {
        let mut all: Vec<Loop> = vec![];
        // the head for which a block was seen last
        let mut seen = vec![u32::MAX; self.place.len()];
        for head in &self.order {
            let back: Vec<Bb> =
                self.before[head.0 as usize].iter().copied().filter(|b| self.dominates(*head, *b)).collect();
            if back.is_empty() {
                continue;
            }
            let mut blocks = vec![*head];
            let mut work = back.clone();
            seen[head.0 as usize] = head.0;
            while let Some(b) = work.pop() {
                if std::mem::replace(&mut seen[b.0 as usize], head.0) != head.0 {
                    blocks.push(b);
                    work.extend(&self.before[b.0 as usize])
                }
            }
            blocks.sort_unstable();
            all.push(Loop { head: *head, blocks, back })
        }
        all
    }
}

/// How often each value is used by blocks that are listed in the order.
pub fn uses(f: &Func, s: &Shape) -> Vec<u32> {
    let mut n = vec![0; f.insts.len()];
    for b in &s.order {
        let b = f.block(*b);
        for v in &b.insts {
            f.args(*v).iter().for_each(|a| n[a.0 as usize] += 1)
        }
        b.end.each(|v| n[v.0 as usize] += 1);
        if let crate::End::Tail(c) = b.end {
            f.calls[c as usize].args.iter().for_each(|a| n[a.0 as usize] += 1)
        }
    }
    n
}

/// The block of each value, if it has one.
pub fn homes(f: &Func) -> Vec<Option<Bb>> {
    let mut h = vec![None; f.insts.len()];
    for b in f.ids() {
        let x = f.block(b);
        x.params.iter().chain(&x.insts).for_each(|v| h[v.0 as usize] = Some(b))
    }
    h
}

/// Constants and addresses, which cost nothing to repeat where they are needed.
pub fn is_free(op: Op) -> bool {
    matches!(op, Op::Con(_) | Op::Undef | Op::Stack(_) | Op::Image(_))
}

/// Replaces values everywhere. `to` may itself be replaced.
pub fn replace(f: &mut Func, new: &pretend_core::code::FxMap<Val, Val>) {
    if new.is_empty() {
        return;
    }
    let last = |mut v: Val| {
        for _ in 0..new.len() {
            match new.get(&v) {
                Some(n) if *n != v => v = *n,
                _ => break,
            }
        }
        v
    };
    for i in &mut f.insts {
        let n = i.op.count();
        i.a[..n].iter_mut().for_each(|v| *v = last(*v))
    }
    f.calls.iter_mut().for_each(|c| c.args.iter_mut().for_each(|v| *v = last(*v)));
    f.natives.iter_mut().for_each(|c| c.args.iter_mut().for_each(|v| *v = last(*v)));
    f.blocks.iter_mut().for_each(|b| b.end.each_mut(|v| *v = last(*v)))
}
