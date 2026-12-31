//! The loops of a function, and which of them end when something outside of the function writes to memory.

use super::idle::{self, Rounds};
use crate::edit::{Addr, Root};
use crate::places::{Hit, Place, Places, What};
use pretend_core::code::FxMap;
use pretend_ssa::shape::{homes, Loop};
use pretend_ssa::{Bb, End, Func, Op, Space, Ty, Val};
use std::cell::Cell;

/// Values that a condition is calculated from, and conditions that one is put together from.
const MOST: usize = 256;
const MOST_PARTS: usize = 64;

pub struct Cycles {
    /// Inner loops come after those around them.
    pub all: Vec<Loop>,
    /// By block, for the head of a loop its number.
    pub at: Vec<Option<usize>>,
    /// By block, for the head of a loop that waits or may do so. Each round of it may find other memory.
    pub waits: Vec<bool>,
    pub home: Vec<Option<Bb>>,
}

/// What a place is counted from, and the number of eight bytes there.
pub type Piece = (Space, Root, Val, i64);

/// Stores by the pieces that they write to, with the value if it is all that they leave.
pub type Stores = FxMap<Piece, Vec<(Bb, Place, Option<Val>)>>;

/// Whether a value is the same in each round.
#[derive(Clone, Copy, PartialEq)]
pub enum Each {
    /// Not everything that it is calculated from was looked at.
    Open,
    Varies,
    /// Unless others write to memory, if it depends on that.
    Same(bool),
}

/// What is known of the values in a loop, or in some rounds of one.
pub struct Seen<'a> {
    l: &'a Loop,
    /// Tells values that are calculated from themselves and are the same until others write to memory.
    still: &'a dyn Fn(Val) -> bool,
    pub had: FxMap<Val, Each>,
}

impl<'a> Seen<'a> {
    pub fn of(l: &'a Loop, still: &'a dyn Fn(Val) -> bool) -> Seen<'a> {
        Seen { l, still, had: FxMap::default() }
    }
}

pub fn inside(l: &Loop, b: Bb) -> bool {
    l.blocks.binary_search(&b).is_ok()
}

pub fn pieces(q: &Place) -> impl Iterator<Item = Piece> {
    let (space, size, Addr { root, var, off }) = (q.space, q.size, q.addr);
    (off >> 3..=off.saturating_add(size - 1) >> 3).map(move |n| (space, root, var, n))
}

fn stores(p: &Places) -> Stores {
    let mut all = Stores::default();
    for b in &p.s.order {
        for e in &p.events[b.0 as usize] {
            let (q, v) = match e.what {
                What::Store(q, hard, v) => (q, Some(v).filter(|_| !hard)),
                What::Some(q, true) => (q, None),
                _ => continue,
            };
            pieces(&q).for_each(|n| all.entry(n).or_default().push((*b, q, v)))
        }
    }
    all
}

impl Cycles {
    pub fn of(f: &Func, p: &Places) -> Cycles {
        let n = f.blocks.len();
        let mut c = Cycles { all: p.s.loops(), at: vec![None; n], waits: vec![false; n], home: homes(f) };
        if c.all.is_empty() {
            return c;
        }
        let (stores, loads, left) = (stores(p), idle::loads(p), Cell::new(idle::MOST_STEPS));
        let is_idle = |l: &Loop| {
            let (all, one) = (left.get(), Cell::new(left.get().min(idle::MOST_FOR_ONE)));
            let is = Rounds::of(f, p, &c, &stores, &loads, l, &one).can_be_idle();
            left.set(all - (all.min(idle::MOST_FOR_ONE) - one.get()));
            is
        };
        let waits: Vec<bool> = c.all.iter().map(|l| c.is_waiting(f, p, &stores, l, &|_| false) || is_idle(l)).collect();
        for (i, l) in c.all.iter().enumerate() {
            c.at[l.head.0 as usize] = Some(i);
            c.waits[l.head.0 as usize] = waits[i]
        }
        c
    }

    pub fn home(&self, v: Val) -> Option<Bb> {
        self.home.get(v.0 as usize).copied().flatten()
    }

    /// Whether a way out of a loop is up to others. `still` is that of [`Seen`].
    pub fn is_waiting(&self, f: &Func, p: &Places, stores: &Stores, l: &Loop, still: &dyn Fn(Val) -> bool) -> bool {
        let mut seen = Seen::of(l, still);
        l.blocks.iter().any(|b| {
            let (End::If(c, ..) | End::Switch(c, ..)) = &f.block(*b).end else { return false };
            let leaves = f.edges(*b).iter().any(|e| !inside(l, e.to));
            leaves && parts(f, *c).into_iter().any(|c| self.is_up_to_others(f, p, stores, &mut seen, c))
        })
    }

    /// Whether a condition is the same in every round unless others write to memory: it depends on nothing that
    /// the loop changes, and on memory that others can reach.
    pub fn is_up_to_others(&self, f: &Func, p: &Places, stores: &Stores, seen: &mut Seen, c: Val) -> bool {
        let (l, most) = (seen.l, seen.had.len() + MOST);
        // values, the second time with what they are calculated from
        let mut work: Vec<(Val, Option<(Vec<Val>, bool)>)> = vec![(c, None)];
        while let Some((v, from)) = work.pop() {
            if let Some((from, is_others)) = from {
                let others = is_others || from.iter().any(|a| seen.had.get(a) == Some(&Each::Same(true)));
                seen.had.insert(v, Each::Same(others));
                continue;
            }
            let Some(b) = self.home(v).filter(|b| inside(l, *b)) else { continue };
            let from = match seen.had.get(&v) {
                Some(Each::Same(_)) => continue,
                Some(Each::Open) if (seen.still)(v) => continue,
                None if seen.had.len() < most => self.sources(f, p, stores, l, (v, b)),
                // calculated from itself, so each round has another one
                _ => None,
            };
            let Some(from) = from else {
                let open = work.iter().filter(|x| x.1.is_some()).map(|x| x.0);
                seen.had.extend(open.chain([v]).map(|v| (v, Each::Varies)));
                return false;
            };
            let next = from.0.clone();
            seen.had.insert(v, Each::Open);
            work.push((v, Some(from)));
            work.extend(next.into_iter().map(|v| (v, None)))
        }
        seen.had.get(&c) == Some(&Each::Same(true))
    }

    /// What a value in a loop is calculated from, and whether others can change it. Nothing if the loop sets it to
    /// more than one value.
    fn sources(&self, f: &Func, p: &Places, stores: &Stores, l: &Loop, (v, b): (Val, Bb)) -> Option<(Vec<Val>, bool)> {
        match f.op(v) {
            Op::Param => {
                let i = f.block(b).params.iter().position(|x| *x == v)?;
                let place = |b: Bb| p.s.place[b.0 as usize];
                let (mut from, mut last) = (vec![], None);
                for x in p.s.before[b.0 as usize].iter().filter(|x| inside(l, **x)) {
                    for e in f.edges(*x).into_iter().filter(|e| e.to == b) {
                        let a = e.args[i];
                        if a == v {
                            continue;
                        }
                        if place(*x) >= place(b) && last.replace(a).is_some_and(|other| other != a) {
                            return None;
                        }
                        from.push(a)
                    }
                }
                Some((from, false))
            }
            Op::Load(m) if !m.hard => {
                let e = p.events[b.0 as usize].iter().find(|e| e.v == v)?;
                let What::Load(q, _) = e.what else { return None };
                let mut stored = None;
                for n in pieces(&q) {
                    for (_, r, x) in stores.get(&n).into_iter().flatten().filter(|s| inside(l, s.0)) {
                        if r.hits(&q, e.leaked) != Hit::Exact {
                            continue;
                        }
                        let x = (*x).filter(|_| r.covers(&q))?;
                        if stored.replace(x).is_some_and(|other| other != x) {
                            return None;
                        }
                    }
                }
                // a store through another pointer may never write there, so it does not end the loop for sure
                let is_others = stored.is_none() && !q.still && !q.is_hidden(e.leaked);
                Some((f.args(v).iter().copied().chain(stored).collect(), is_others))
            }
            _ if f.is_pure(v) => Some((f.args(v).to_vec(), false)),
            _ => None,
        }
    }
}

/// The conditions that one is put together from.
pub fn parts(f: &Func, c: Val) -> Vec<Val> {
    let (mut work, mut all) = (vec![c], vec![]);
    for _ in 0..MOST_PARTS {
        let Some(v) = work.pop() else { break };
        match f.op(v) {
            Op::And | Op::Or | Op::Not | Op::Select if f.ty(v) == Ty::I1 => work.extend(f.args(v)),
            _ => all.push(v),
        }
    }
    all
}
