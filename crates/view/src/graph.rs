//! Order, dominators and loops of a graph, in almost linear time and without recursion.

pub const NONE: u32 = u32::MAX;

#[derive(Default)]
pub struct Graph {
    /// Every node after those that dominate it, only what is reached from node 0.
    pub order: Vec<u32>,
    /// Place in the order.
    pub place: Vec<u32>,
    pub before: Vec<Vec<u32>>,
    /// The closest dominator, the node itself for the first one.
    pub over: Vec<u32>,
    /// The nodes that a node dominates directly, in order.
    pub under: Vec<Vec<u32>>,
    pub is_head: Vec<bool>,
    /// The head of the closest loop around a node. For a head this is the loop around its own.
    pub around: Vec<u32>,
    dominated: Vec<(u32, u32)>,
    nested: Vec<(u32, u32)>,
}

impl Graph {
    pub fn of(next: &[Vec<u32>]) -> Graph {
        let n = next.len();
        let mut g = Graph { place: vec![NONE; n], before: vec![vec![]; n], ..Graph::default() };
        let (mut number, mut vertex, mut parent) = (vec![NONE; n], vec![0], vec![0]);
        let mut work = vec![(0, next[0].len())];
        number[0] = 0;
        while let Some((v, i)) = work.last_mut() {
            let v = *v;
            if *i == 0 {
                g.order.push(v);
                work.pop();
                continue;
            }
            // the last way first, so that the first way comes first in the reversed order
            *i -= 1;
            let t = next[v as usize][*i];
            if number[t as usize] == NONE {
                number[t as usize] = vertex.len() as u32;
                vertex.push(t);
                parent.push(number[v as usize]);
                work.push((t, next[t as usize].len()))
            }
        }
        g.order.reverse();
        for (i, v) in g.order.iter().enumerate() {
            g.place[*v as usize] = i as u32;
            for t in &next[*v as usize] {
                let l = &mut g.before[*t as usize];
                if l.last() != Some(v) {
                    l.push(*v)
                }
            }
        }
        g.dominators(&number, &vertex, &parent);
        g.loops();
        g
    }

    /// The algorithm of Lengauer and Tarjan with the last step of Georgiadis.
    fn dominators(&mut self, number: &[u32], vertex: &[u32], parent: &[u32]) {
        let n = vertex.len();
        let mut semi: Vec<u32> = (0..n as u32).collect();
        let (mut label, mut up) = (semi.clone(), parent.to_vec());
        let mut path = vec![];
        for i in (1..n as u32).rev() {
            let mut least = parent[i as usize];
            for p in &self.before[vertex[i as usize] as usize] {
                let mut v = number[*p as usize];
                if v > i {
                    // the smallest label on the way up to the nodes that are not done yet
                    path.clear();
                    while up[v as usize] > i {
                        path.push(v);
                        v = up[v as usize]
                    }
                    let top = up[v as usize];
                    let mut best = label[v as usize];
                    while let Some(x) = path.pop() {
                        if semi[label[x as usize] as usize] > semi[best as usize] {
                            label[x as usize] = best
                        }
                        best = label[x as usize];
                        up[x as usize] = top
                    }
                    v = best;
                }
                least = least.min(semi[v as usize])
            }
            semi[i as usize] = least
        }
        let mut over = parent.to_vec();
        for i in 1..n {
            let mut d = over[i];
            while d > semi[i] {
                d = over[d as usize]
            }
            over[i] = d
        }
        self.over = (0..self.place.len() as u32).collect();
        self.under = vec![vec![]; self.place.len()];
        (1..n).for_each(|i| self.over[vertex[i] as usize] = vertex[over[i] as usize]);
        for v in &self.order[1..] {
            self.under[self.over[*v as usize] as usize].push(*v)
        }
        self.dominated = ranges(&self.under, &[0])
    }

    /// Loops with one entry, inner ones first.
    fn loops(&mut self) {
        let n = self.place.len();
        self.is_head = vec![false; n];
        self.around = vec![NONE; n];
        let mut stands: Vec<u32> = (0..n as u32).collect();
        let mut work = vec![];
        for h in self.order.iter().rev() {
            work.clear();
            work.extend(self.before[*h as usize].iter().copied().filter(|p| self.dominates(*h, *p)));
            self.is_head[*h as usize] = !work.is_empty();
            while let Some(b) = work.pop() {
                let b = find(&mut stands, b);
                if b != *h {
                    (stands[b as usize], self.around[b as usize]) = (*h, *h);
                    work.extend(&self.before[b as usize])
                }
            }
        }
        let mut inner = vec![vec![]; n];
        let mut outer = vec![];
        for v in &self.order {
            match self.around[*v as usize] {
                NONE => outer.push(*v),
                h => inner[h as usize].push(*v),
            }
        }
        self.nested = ranges(&inner, &outer)
    }

    pub fn dominates(&self, a: u32, b: u32) -> bool {
        let (a, b) = (self.dominated[a as usize], self.dominated[b as usize]);
        a.0 <= b.0 && b.1 <= a.1
    }

    /// Number of nodes that a node dominates, itself included.
    pub fn size_of(&self, a: u32) -> u32 {
        let (from, to) = self.dominated[a as usize];
        (to + 1).saturating_sub(from)
    }

    /// Whether a node belongs to the loop with this head.
    pub fn is_inside(&self, head: u32, b: u32) -> bool {
        let (a, b) = (self.nested[head as usize], self.nested[b as usize]);
        a.0 <= b.0 && b.1 <= a.1
    }

    /// The head of the closest loop that a node belongs to.
    pub fn home(&self, b: u32) -> u32 {
        if self.is_head[b as usize] {
            b
        } else {
            self.around[b as usize]
        }
    }

    pub fn is_back(&self, from: u32, to: u32) -> bool {
        self.is_head[to as usize] && self.dominates(to, from)
    }
}

fn find(up: &mut [u32], mut v: u32) -> u32 {
    while up[v as usize] != v {
        let next = up[up[v as usize] as usize];
        up[v as usize] = next;
        v = next
    }
    v
}

/// First and last number of everything below a node of a forest.
fn ranges(under: &[Vec<u32>], roots: &[u32]) -> Vec<(u32, u32)> {
    // what is not in the forest contains nothing and is in nothing
    let mut out = vec![(NONE, 0); under.len()];
    let mut n = 0;
    for r in roots {
        let mut work = vec![(*r, 0)];
        out[*r as usize].0 = n;
        n += 1;
        while let Some((v, i)) = work.last_mut() {
            match under[*v as usize].get(*i) {
                Some(t) => {
                    *i += 1;
                    out[*t as usize].0 = n;
                    n += 1;
                    work.push((*t, 0))
                }
                None => {
                    out[*v as usize].1 = n - 1;
                    work.pop();
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretend_ssa::random::Random;

    /// Dominators by leaving out one node after the other.
    fn slow(next: &[Vec<u32>], a: u32, b: u32) -> bool {
        let mut seen = vec![false; next.len()];
        let mut work = vec![0];
        while let Some(v) = work.pop() {
            if v != a && !std::mem::replace(&mut seen[v as usize], true) {
                work.extend(&next[v as usize])
            }
        }
        !seen[b as usize]
    }

    #[test]
    fn dominators_of_random_graphs() {
        for seed in 0..300 {
            let mut r = Random::new(seed);
            let n = 2 + r.below(14) as usize;
            let next: Vec<Vec<u32>> =
                (0..n).map(|_| (0..r.below(4)).map(|_| r.below(n as u64) as u32).collect()).collect();
            let g = Graph::of(&next);
            for a in &g.order {
                for b in &g.order {
                    assert_eq!(g.dominates(*a, *b), slow(&next, *a, *b), "seed {seed}: {a} {b} {next:?}")
                }
            }
        }
    }
}
