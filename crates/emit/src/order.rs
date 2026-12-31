//! The order of the blocks in the finished code, and where values are still needed.

use pretend_ssa::shape::{is_free, Shape};
use pretend_ssa::{Bb, Edge, End, Func, Op, Val, ENTRY};

pub struct Loops {
    /// Head of the innermost loop around each block.
    pub head: Vec<Option<Bb>>,
    /// Heads with the blocks of their loops, outer loops first.
    all: Vec<(Bb, Vec<Bb>)>,
}

impl Loops {
    pub fn of(f: &Func, s: &Shape) -> Loops {
        let n = f.blocks.len();
        let (mut head, mut size) = (vec![None; n], vec![usize::MAX; n]);
        let mut seen = vec![u32::MAX; n];
        let mut all = vec![];
        for h in &s.order {
            let mut work: Vec<Bb> = s.before[h.0 as usize].iter().copied().filter(|b| s.dominates(*h, *b)).collect();
            if work.is_empty() {
                continue;
            }
            let mut blocks = vec![*h];
            seen[h.0 as usize] = h.0;
            while let Some(b) = work.pop() {
                if std::mem::replace(&mut seen[b.0 as usize], h.0) != h.0 {
                    blocks.push(b);
                    work.extend(&s.before[b.0 as usize])
                }
            }
            for b in &blocks {
                if blocks.len() < size[b.0 as usize] {
                    size[b.0 as usize] = blocks.len();
                    head[b.0 as usize] = Some(*h)
                }
            }
            all.push((*h, blocks))
        }
        Loops { head, all }
    }
}

/// Puts a block of its own on every edge from a block with several ways out to one with several
/// ways in.
pub fn split(f: &mut Func) {
    let mut entries = vec![0u32; f.blocks.len()];
    for b in f.ids() {
        for (_, e) in unique(&f.block(b).end) {
            entries[e.to.0 as usize] += 1
        }
    }
    for b in f.ids().collect::<Vec<_>>() {
        let from = f.block(b).from;
        let list = unique(&f.block(b).end);
        if list.len() < 2 {
            continue;
        }
        let mut end = std::mem::take(&mut f.block_mut(b).end);
        for (_, e) in list {
            if entries[e.to.0 as usize] > 1 || !e.args.is_empty() {
                let new = f.new_block(from);
                end.edges_mut().into_iter().filter(|x| **x == e).for_each(|x| *x = Edge::new(new));
                f.block_mut(new).end = End::Jump(e)
            }
        }
        f.block_mut(b).end = end
    }
}

/// The different ways out of a block, each with the number of the first edge that is like it.
pub fn unique(end: &End) -> Vec<(usize, Edge)> {
    let mut all: Vec<(usize, Edge)> = vec![];
    let mut seen = std::collections::HashSet::new();
    for (i, e) in end.edges().into_iter().enumerate() {
        if seen.insert((e.to, &e.args)) {
            all.push((i, e.clone()))
        }
    }
    all
}

/// Every block after those that dominate it. The second way of a branch follows, and the ways of a
/// switch are in their own order.
fn natural(f: &Func) -> Vec<Bb> {
    let next = |b: Bb| {
        let end = &f.block(b).end;
        let mut all: Vec<Bb> = unique(end).iter().map(|e| e.1.to).collect();
        if matches!(end, End::Switch(..)) {
            all.reverse()
        }
        all.into_iter()
    };
    let (mut order, mut seen) = (vec![], vec![false; f.blocks.len()]);
    seen[ENTRY.0 as usize] = true;
    let mut work = vec![(ENTRY, next(ENTRY))];
    while let Some((b, ways)) = work.last_mut() {
        match ways.find(|t| !seen[t.0 as usize]) {
            Some(t) => {
                seen[t.0 as usize] = true;
                work.push((t, next(t)))
            }
            None => {
                order.push(*b);
                work.pop();
            }
        }
    }
    order.reverse();
    order
}

/// The natural order, with the blocks of a loop next to each other.
pub fn layout(f: &Func, s: &Shape, loops: &Loops) -> Vec<Bb> {
    let mut order = natural(f);
    let mut inside = vec![u32::MAX; s.place.len()];
    for (h, blocks) in &loops.all {
        blocks.iter().for_each(|b| inside[b.0 as usize] = h.0);
        let is_in = |b: &Bb| inside[b.0 as usize] == h.0;
        let Some(from) = order.iter().position(|b| b == h) else { continue };
        let (part, rest): (Vec<Bb>, Vec<Bb>) = order[from..].iter().partition(|b| is_in(b));
        order.truncate(from);
        order.extend(part);
        order.extend(rest)
    }
    order
}

/// For every block the values that are used after it, sorted.
pub struct After(Vec<Vec<u32>>);

/// More entries than this are not collected. The answer only decides between equal instructions.
const MOST: usize = 1 << 24;

impl After {
    /// `uses` holds the blocks where each value is used, `home` where it is made.
    pub fn of(s: &Shape, uses: &[Vec<Bb>], home: &[Option<Bb>]) -> After {
        let n = s.place.len();
        let (mut out, mut seen) = (vec![vec![]; n], vec![u32::MAX; n]);
        let (mut work, mut count): (Vec<Bb>, usize) = (vec![], 0);
        for (v, list) in uses.iter().enumerate() {
            let Some(h) = home[v] else { continue };
            work.extend(list.iter().filter(|b| **b != h));
            while let Some(b) = work.pop() {
                for p in &s.before[b.0 as usize] {
                    if std::mem::replace(&mut seen[p.0 as usize], v as u32) != v as u32 {
                        out[p.0 as usize].push(v as u32);
                        count += 1;
                        if *p != h {
                            work.push(*p)
                        }
                    }
                }
            }
            if count > MOST {
                break;
            }
        }
        After(out)
    }

    pub fn has(&self, b: Bb, v: Val) -> bool {
        self.0[b.0 as usize].binary_search(&v.0).is_ok()
    }
}

/// Values that live across a call, and those that share a block parameter with one. They get their
/// own copy where an instruction wants a certain register, or the allocator splits them there.
pub fn across(f: &Func, s: &Shape, after: &After, root: &[Val], home: &[Option<Bb>], pos: &[u32]) -> Vec<bool> {
    let mut far = vec![false; root.len()];
    let start = |v: usize, b: Bb| match home[v] {
        Some(h) if h == b && f.op(Val(v as u32)) != Op::Param => pos[v] as i64,
        _ => -1,
    };
    for b in &s.order {
        let x = f.block(*b);
        let calls: Vec<i64> = (0..).zip(&x.insts).filter(|i| matches!(f.op(*i.1), Op::Call(_))).map(|i| i.0).collect();
        let Some(last) = calls.last() else { continue };
        after.0[b.0 as usize].iter().for_each(|v| far[*v as usize] |= start(*v as usize, *b) < *last);
        let mut using = |v: Val, at: i64| {
            let v = root[v.0 as usize].0 as usize;
            let before = calls.partition_point(|c| *c < at);
            far[v] |= before > 0 && calls[before - 1] > start(v, *b)
        };
        for (at, v) in (0..).zip(&x.insts) {
            f.args(*v).iter().for_each(|a| using(*a, at))
        }
        x.end.each(|v| using(v, i64::MAX));
        if let End::Tail(c) = x.end {
            f.calls[c as usize].args.iter().for_each(|v| using(*v, i64::MAX))
        }
    }
    let mut web: Vec<u32> = (0..root.len() as u32).collect();
    fn top(web: &mut [u32], mut v: u32) -> u32 {
        while web[v as usize] != v {
            web[v as usize] = web[web[v as usize] as usize];
            v = web[v as usize]
        }
        v
    }
    for b in &s.order {
        for e in f.block(*b).end.edges() {
            for (p, a) in f.block(e.to).params.iter().zip(&e.args) {
                let (x, y) = (top(&mut web, root[p.0 as usize].0), top(&mut web, root[a.0 as usize].0));
                if !is_free(f.op(*a)) {
                    web[x as usize] = y
                }
            }
        }
    }
    for v in 0..root.len() {
        let t = top(&mut web, v as u32) as usize;
        far[t] |= far[v]
    }
    (0..root.len()).map(|v| far[top(&mut web, v as u32) as usize]).collect()
}
