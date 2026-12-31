//! Follows a single path: a decision that was taken fixes everything that only depends on it, so
//! what an interpreter or a dispatcher does with the outcome disappears from the formulas.

use super::*;
use crate::names::{Names, Own};
use crate::stack::{Call, Walker};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Took {
    /// A yes or no, one bit wide.
    Decision,
    /// A jump whose target depends on input in more than two ways.
    Target,
    /// An address that depends on input. What was read there counts as a constant.
    Lookup,
    /// A value handed to the operating system.
    System,
}

#[derive(Clone, Copy, Debug)]
pub struct Step {
    pub at: u64,
    pub pc: u64,
    pub n: N,
    pub how: Took,
    pub own: bool,
    pub call: Option<Call>,
}

pub struct Left {
    pub at: u64,
    pub pc: u64,
    pub place: Place,
    pub from: u64,
    pub bytes: Vec<N>,
}

#[derive(Default)]
pub struct Path {
    given: FxMap<N, ()>,
    /// What follows from the decisions, and what does not follow from those taken so far.
    fixed: FxMap<N, ()>,
    open: FxMap<N, ()>,
    /// First formula, instruction count and address of each instruction that made one.
    born: Vec<(N, u64, u64)>,
    pub took: Vec<Step>,
    pub left: Vec<Left>,
    /// Input that was read as one number for the first time: its first byte and the length.
    pub reads: Vec<(u32, u8)>,
    had: FxMap<(u32, u8), ()>,
    /// Addresses of the tables behind [`F::Table`].
    pub tables: HashMap<u32, u64>,
    /// Inputs that are constants of the program, which decide nothing.
    quiet: Vec<(u32, u32)>,
    loud: Vec<bool>,
    at: u64,
    pub who: Option<Who>,
    placed: usize,
    pub(super) sp: u64,
}

const MOST_LOOKED: usize = 4096;
const MOST_BITS: usize = 8;

impl Path {
    pub fn birth(&self, n: N) -> (u64, u64) {
        let i = self.born.partition_point(|b| b.0 <= n);
        i.checked_sub(1).map_or((0, 0), |i| (self.born[i].1, self.born[i].2))
    }

    pub fn at(&self) -> u64 {
        self.at
    }

    fn fixed(&mut self, d: &Dag, n: N) -> bool {
        if self.given.is_empty() {
            return false;
        }
        let (mut work, mut seen) = (vec![(n, false)], 0);
        while let Some((n, back)) = work.pop() {
            if self.fixed.contains_key(&n) || self.open.contains_key(&n) {
                continue;
            }
            let x = d.at(n);
            let own = match x.f {
                F::Con => Some(true),
                _ if self.given.contains_key(&n) => Some(true),
                F::In => Some(false),
                _ if back => Some(x.parts().all(|p| self.fixed.contains_key(&p))),
                _ => None,
            };
            if let Some(v) = own {
                if v { &mut self.fixed } else { &mut self.open }.insert(n, ());
                continue;
            }
            seen += 1;
            if seen > MOST_LOOKED {
                return false;
            }
            work.push((n, true));
            work.extend(x.parts().map(|p| (p, false)))
        }
        self.fixed.contains_key(&n)
    }

    fn give(&mut self, n: N) {
        if self.given.insert(n, ()).is_none() {
            self.open = FxMap::default()
        }
    }

    fn loud(&mut self, d: &Dag, n: N) -> bool {
        for i in self.loud.len()..=n as usize {
            let x = d.at(i as N);
            let v = if x.f == F::In {
                !self.quiet.iter().any(|q| x.a >= q.0 && x.a < q.1)
            } else {
                x.parts().any(|p| self.loud[p as usize])
            };
            self.loud.push(v)
        }
        self.loud[n as usize]
    }

    /// The bits a value depends on, if it depends on input through nothing but single bits.
    fn bits(&mut self, d: &Dag, n: N) -> Option<Vec<N>> {
        let (mut work, mut had, mut r) = (vec![n], FxMap::default(), vec![]);
        while let Some(n) = work.pop() {
            if had.insert(n, ()).is_some() || self.fixed(d, n) {
                continue;
            }
            let x = d.at(n);
            if x.w == 1 {
                let n = if x.f == F::Xor && d.number(x.b) == Some(1) { x.a } else { n };
                if !r.contains(&n) {
                    r.push(n)
                }
            } else if x.f == F::In {
                return None;
            } else {
                work.extend(x.parts())
            }
            if r.len() > MOST_BITS || had.len() > MOST_LOOKED {
                return None;
            }
        }
        r.sort_unstable();
        Some(r)
    }
}

impl Follower {
    pub fn on_path(&mut self) {
        self.dag.to_read = true;
        self.path = Some(Box::new(Path::default()))
    }

    pub(super) fn fixed(&mut self, n: N) -> bool {
        match &mut self.path {
            Some(p) => p.fixed(&self.dag, n),
            None => false,
        }
    }

    pub(super) fn moves_on(&mut self, at: u64, sp: u64) {
        let Some(p) = &mut self.path else { return };
        p.at = at;
        p.sp = sp;
        let next = (self.dag.len() as N, at, self.pc);
        match p.born.last_mut() {
            Some(l) if l.0 == next.0 => *l = next,
            _ => p.born.push(next),
        }
    }

    pub(super) fn takes(&mut self, root: N, kind: Kind, system: bool) {
        let Some(p) = &mut self.path else { return };
        let d = &self.dag;
        if d.number(root).is_some() || p.fixed(d, root) {
            return;
        }
        let (at, pc) = (p.at, self.pc);
        let step = |n: N, how: Took| Step { at, pc, n, how, own: true, call: None };
        if system {
            p.took.push(step(root, Took::System));
            return;
        }
        if !p.loud(d, root) {
            if kind != Kind::Kept {
                p.give(root)
            }
            return;
        }
        match p.bits(d, root) {
            Some(bits) => {
                for n in bits {
                    if p.loud(d, n) {
                        p.took.push(step(n, Took::Decision))
                    }
                    p.give(n)
                }
            }
            None if kind == Kind::Kept => p.took.push(step(root, Took::Lookup)),
            None => {
                p.took.push(step(root, Took::Target));
                p.give(root)
            }
        }
    }

    pub(super) fn fields(&mut self, d: &[N]) {
        let Some(p) = &mut self.path else { return };
        let first = self.dag.at(d[0]);
        if d.iter().all(|n| *n != 0 && self.dag.at(*n).f == F::In) {
            let key = (first.a, d.len() as u8);
            if p.had.insert(key, ()).is_none() {
                p.reads.push(key)
            }
        }
    }

    pub(super) fn leaves(&mut self, f: &Flow) {
        let mut bytes: Vec<N> = (0..f.len.min(1 << 20)).map(|i| self.shades.get(f.at + i)).collect();
        for n in bytes.iter_mut().filter(|n| **n != 0) {
            if self.fixed(*n) {
                *n = 0
            }
        }
        let Some(p) = &mut self.path else { return };
        if bytes.iter().any(|n| *n != 0) {
            p.left.push(Left { at: p.at, pc: self.pc, place: f.place, from: labels::offset(f.place), bytes })
        }
    }

    /// Takes memory as further input from here on, such as a table of constants.
    pub fn also(&mut self, c: &mut Cpu, at: u64, n: u64) {
        let first = self.inputs.len() as u32;
        for i in at..at + n {
            let mut b = [0];
            if self.shades.get(i) == 0 && c.peek(i, &mut b) == 1 {
                let n = self.input(Source::Mem(i), b[0]);
                self.shades.set(i, n)
            }
        }
        if let Some(p) = &mut self.path {
            p.quiet.push((first, self.inputs.len() as u32))
        }
    }
}

/// Finds out which call of the program a library was working for.
pub struct Who {
    own: Own,
    names: Names,
    walker: Walker,
    knows: (u32, u32),
    left: u32,
}

impl Who {
    pub fn new(names: &Names, m: &mut Machine) -> Who {
        let mut names = names.clone();
        let (own, walker) = (names.own(m), names.walker(m));
        Who { own, names, walker, knows: (m.pid(), m.sys.modules), left: 20_000 }
    }

    pub(super) fn loaded(&mut self, m: &mut Machine) {
        let now = (m.pid(), m.sys.modules);
        if now != self.knows {
            self.knows = now;
            self.walker = self.names.walker(m);
            self.own.loaded(m)
        }
    }

    fn called(&mut self, c: &mut Cpu, sp: u64) -> Option<Call> {
        self.left = self.left.checked_sub(1)?;
        let k = c.regs.sp_reg();
        let now = std::mem::replace(&mut c.regs.r[k], sp);
        let own = &self.own;
        let calls = self.walker.walk(c, 200, |a| own.has(a));
        c.regs.r[k] = now;
        calls.last().filter(|l| own.has(l.ret)).copied()
    }
}

impl Path {
    /// Completes the steps of the instruction that ran last.
    pub(super) fn from_where(&mut self, c: &mut Cpu) {
        let Some(w) = &mut self.who else { return };
        while self.placed < self.took.len() {
            let s = &mut self.took[self.placed];
            s.own = w.own.has(s.pc);
            if !s.own {
                s.call = w.called(c, self.sp)
            }
            self.placed += 1
        }
    }
}
