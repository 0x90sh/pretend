//! Decision diagrams: the result of a calculation for every combination of the bits that it depends on.
//! Equal functions are the same node, so comparing two of them is a proof, however they were calculated.

use crate::brake::Brake;
use pretend_core::code::{Fx, FxMap};
use std::hash::{Hash, Hasher};

pub type Node = u32;

pub const NO: Node = 0;
pub const YES: Node = 1;

const LEAF: u64 = u64::MAX;
/// The last piece of work may go beyond the most nodes and reaches, and still fits into lists whose
/// size is the next power of two.
const MOST_NODES: usize = 15 << 20;
const MOST_REACHES: usize = 7 << 20;
/// One more entry would double the size of the map.
const MOST_GATES: usize = 7 << 19;
const MOST_WORK: u32 = 1 << 18;
/// Values that one function may depend on.
pub const MOST_SOURCES: usize = 3;

/// A question about one bit with the answers for 0 and 1. A leaf has the halves of its number there.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Fork {
    var: u64,
    no: Node,
    yes: Node,
}

/// The values that a function depends on, and which of their bits.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct Reach {
    list: [(u32, u64); MOST_SOURCES],
    n: u8,
}

impl Reach {
    /// Whether there are more values than fit.
    pub fn is_wide(&self) -> bool {
        self.n as usize > MOST_SOURCES
    }

    pub fn list(&self) -> &[(u32, u64)] {
        &self.list[..(self.n as usize).min(MOST_SOURCES)]
    }

    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    /// Whether every value in it is also one of the other.
    pub fn is_within(&self, o: &Reach) -> bool {
        !self.is_wide() && self.list().iter().all(|s| o.list().iter().any(|t| s.0 == t.0))
    }

    pub fn join(mut self, o: &Reach) -> Reach {
        if o.is_wide() {
            return *o;
        }
        for (of, bits) in o.list() {
            let n = self.list().len();
            if self.is_wide() {
                break;
            }
            match self.list[..n].iter_mut().find(|s| s.0 == *of) {
                Some(s) => s.1 |= bits,
                None if n < MOST_SOURCES => {
                    self.list[n] = (*of, *bits);
                    self.n += 1
                }
                None => self.n = MOST_SOURCES as u8 + 1,
            }
        }
        if !self.is_wide() {
            self.list[..self.n as usize].sort_unstable()
        }
        self
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Gate {
    And,
    Xor,
}

const FREE: u32 = u32::MAX;

/// Finds the place of a value in a list that has each value once. A map would hold all of them a second
/// time.
struct Index(Vec<u32>);

impl Index {
    fn new() -> Index {
        Index(vec![FREE; 1 << 6])
    }

    /// The place of a value, or the slot for it if it is not in the list.
    fn find<T: Eq + Hash>(&self, list: &[T], x: &T) -> Result<u32, usize> {
        let mut hash = Fx::default();
        x.hash(&mut hash);
        let last = self.0.len() - 1;
        let mut at = hash.finish() as usize & last;
        loop {
            match self.0[at] {
                FREE => return Err(at),
                n if list[n as usize] == *x => return Ok(n),
                _ => at = (at + 1) & last,
            }
        }
    }

    /// The place of a value, which goes to the end of the list if it is new.
    fn place<T: Eq + Hash>(&mut self, list: &mut Vec<T>, x: T) -> u32 {
        if 2 * list.len() >= self.0.len() {
            self.0 = vec![FREE; 2 * self.0.len()];
            let all = &list[..];
            for (n, old) in all.iter().enumerate() {
                if let Err(at) = self.find(all, old) {
                    self.0[at] = n as u32
                }
            }
        }
        match self.find(list, &x) {
            Ok(n) => n,
            Err(at) => {
                let n = list.len() as u32;
                self.0[at] = n;
                list.push(x);
                n
            }
        }
    }
}

/// Next to the number of a reach: the function has other results than 0 and 1.
const NUMBERS: u32 = 1 << 31;

pub struct Diagrams {
    forks: Vec<Fork>,
    ids: Index,
    /// The number of the reach of each node, because many nodes share one.
    reach: Vec<u32>,
    reaches: Vec<Reach>,
    known: Index,
    gates: FxMap<(Gate, Node, Node), Node>,
    work: u32,
    brake: Brake,
}

impl Default for Diagrams {
    fn default() -> Diagrams {
        let mut d = Diagrams {
            forks: vec![],
            ids: Index::new(),
            reach: vec![],
            reaches: vec![],
            known: Index::new(),
            gates: FxMap::default(),
            work: MOST_WORK,
            brake: Brake::default(),
        };
        (d.leaf(0), d.leaf(1));
        d
    }
}

impl Diagrams {
    /// All work ends without a result once this brake is on.
    pub fn stop_by(&mut self, brake: &Brake) {
        self.brake = brake.clone()
    }

    /// Starts a new piece of work with a limit of its own. Without room for more nodes there is none.
    pub fn begin(&mut self) -> bool {
        self.begin_with(MOST_WORK)
    }

    pub fn begin_with(&mut self, most: u32) -> bool {
        self.work = if self.has_room() && !self.brake.on() { most } else { 0 };
        self.work > 0
    }

    /// Whether more work can begin before [`Diagrams::keep`] makes room.
    pub fn has_room(&self) -> bool {
        self.forks.len() < MOST_NODES && self.reaches.len() < MOST_REACHES
    }

    /// The number of nodes.
    pub fn len(&self) -> usize {
        self.forks.len()
    }

    pub fn is_empty(&self) -> bool {
        false
    }

    /// Whether functions have more than `most` nodes together.
    pub fn is_larger(&self, all: &[Node], most: usize) -> bool {
        let (mut seen, mut work) = (FxMap::default(), all.to_vec());
        while let Some(n) = work.pop() {
            let f = self.forks[n as usize];
            if f.var != LEAF && seen.insert(n, ()).is_none() {
                if seen.len() > most {
                    return true;
                }
                work.extend([f.no, f.yes])
            }
        }
        false
    }

    /// Removes every node that none of these functions needs. The first ones go first, and what does not
    /// fit into `most` nodes is removed too. Returns the new number of each node that is left.
    pub fn keep<'a>(&mut self, all: impl Iterator<Item = &'a [Node]>, most: usize) -> FxMap<Node, Node> {
        let mut stays = vec![false; self.forks.len()];
        (stays[NO as usize], stays[YES as usize]) = (true, true);
        let mut count = 2;
        for list in all {
            let mut work = list.to_vec();
            while let Some(n) = work.pop() {
                if std::mem::replace(&mut stays[n as usize], true) {
                    continue;
                }
                count += 1;
                let f = self.forks[n as usize];
                if f.var != LEAF {
                    work.extend([f.no, f.yes])
                }
            }
            if count > most {
                break;
            }
        }
        let forks = std::mem::take(&mut self.forks);
        // lists that were only emptied would keep their memory
        *self = Diagrams { work: self.work, brake: self.brake.clone(), ..Diagrams::default() };
        let mut new = FxMap::default();
        for (n, f) in forks.into_iter().enumerate().filter(|x| stays[x.0]) {
            // what a node asks for next is older than itself
            let f = if f.var == LEAF { f } else { Fork { no: new[&f.no], yes: new[&f.yes], ..f } };
            new.insert(n as Node, self.node(f));
        }
        new
    }

    fn spend(&mut self) -> Option<()> {
        self.work = self.work.checked_sub(1)?;
        if self.work & 0x3ff == 0 && self.brake.on() {
            self.work = 0;
            return None;
        }
        Some(())
    }

    fn node(&mut self, f: Fork) -> Node {
        let n = self.ids.place(&mut self.forks, f);
        if n as usize == self.reach.len() {
            let (reach, numbers) = if f.var == LEAF {
                (Reach::default(), f.no > 1 || f.yes > 0)
            } else {
                let own = Reach { list: [(f.var as u32, 1 << (f.var >> 32)), (0, 0), (0, 0)], n: 1 };
                (own.join(self.reach(f.no)).join(self.reach(f.yes)), self.bits_only(&[f.no, f.yes]).is_none())
            };
            let reach = self.known.place(&mut self.reaches, reach);
            self.reach.push(if numbers { reach | NUMBERS } else { reach })
        }
        n
    }

    /// `None` for functions with other results than 0 and 1, which are no operands for a gate.
    fn bits_only(&self, all: &[Node]) -> Option<()> {
        all.iter().all(|n| self.reach[*n as usize] & NUMBERS == 0).then_some(())
    }

    pub fn leaf(&mut self, v: u64) -> Node {
        self.node(Fork { var: LEAF, no: v as u32, yes: (v >> 32) as u32 })
    }

    /// One bit of an unknown value. Low bits are asked first, because carries come from there.
    pub fn bit(&mut self, of: u32, at: u32) -> Node {
        self.node(Fork { var: (at as u64) << 32 | of as u64, no: NO, yes: YES })
    }

    fn fork(&mut self, var: u64, no: Node, yes: Node) -> Node {
        if no == yes {
            return no;
        }
        self.node(Fork { var, no, yes })
    }

    pub fn number(&self, n: Node) -> Option<u64> {
        let f = self.forks[n as usize];
        (f.var == LEAF).then_some(f.no as u64 | (f.yes as u64) << 32)
    }

    pub fn reach(&self, n: Node) -> &Reach {
        &self.reaches[(self.reach[n as usize] & !NUMBERS) as usize]
    }

    pub fn reach_of(&self, all: &[Node]) -> Reach {
        all.iter().fold(Reach::default(), |r, n| r.join(self.reach(*n)))
    }

    fn sides(&self, n: Node, var: u64) -> (Node, Node) {
        let f = self.forks[n as usize];
        if f.var == var {
            (f.no, f.yes)
        } else {
            (n, n)
        }
    }

    /// Another number for each result.
    pub fn map(&mut self, n: Node, of: &mut dyn FnMut(u64) -> Option<u64>) -> Option<Node> {
        self.map_in(n, of, &mut FxMap::default())
    }

    fn map_in(
        &mut self,
        n: Node,
        of: &mut dyn FnMut(u64) -> Option<u64>,
        done: &mut FxMap<Node, Node>,
    ) -> Option<Node> {
        if let Some(r) = done.get(&n) {
            return Some(*r);
        }
        self.spend()?;
        let r = match self.number(n) {
            Some(v) => {
                let v = of(v)?;
                self.leaf(v)
            }
            None => {
                let f = self.forks[n as usize];
                let (no, yes) = (self.map_in(f.no, of, done)?, self.map_in(f.yes, of, done)?);
                self.fork(f.var, no, yes)
            }
        };
        done.insert(n, r);
        Some(r)
    }

    /// A number calculated from the results of two functions.
    pub fn join(&mut self, a: Node, b: Node, of: &mut dyn FnMut(u64, u64) -> Option<u64>) -> Option<Node> {
        self.join_in(a, b, of, &mut FxMap::default())
    }

    fn join_in(
        &mut self,
        a: Node,
        b: Node,
        of: &mut dyn FnMut(u64, u64) -> Option<u64>,
        done: &mut FxMap<(Node, Node), Node>,
    ) -> Option<Node> {
        if let Some(r) = done.get(&(a, b)) {
            return Some(*r);
        }
        self.spend()?;
        let r = match (self.number(a), self.number(b)) {
            (Some(x), Some(y)) => {
                let v = of(x, y)?;
                self.leaf(v)
            }
            _ => {
                let var = self.forks[a as usize].var.min(self.forks[b as usize].var);
                let (p, q) = (self.sides(a, var), self.sides(b, var));
                let (no, yes) = (self.join_in(p.0, q.0, of, done)?, self.join_in(p.1, q.1, of, done)?);
                self.fork(var, no, yes)
            }
        };
        done.insert((a, b), r);
        Some(r)
    }

    fn gate(&mut self, g: Gate, a: Node, b: Node) -> Option<Node> {
        let (a, b) = (a.min(b), a.max(b));
        match (g, a) {
            (Gate::And, NO) | (Gate::Xor, _) if a == NO || a == b => {
                return Some(if g == Gate::Xor && a != b { b } else { NO })
            }
            (Gate::And, _) if a == YES || a == b => return Some(b),
            _ => {}
        }
        if let Some(r) = self.gates.get(&(g, a, b)) {
            return Some(*r);
        }
        self.spend()?;
        let r = if a == YES && b == YES {
            NO
        } else {
            let var = self.forks[a as usize].var.min(self.forks[b as usize].var);
            let (p, q) = (self.sides(a, var), self.sides(b, var));
            let (no, yes) = (self.gate(g, p.0, q.0)?, self.gate(g, p.1, q.1)?);
            self.fork(var, no, yes)
        };
        if self.gates.len() >= MOST_GATES {
            self.gates.clear()
        }
        self.gates.insert((g, a, b), r);
        Some(r)
    }

    pub fn and(&mut self, a: Node, b: Node) -> Option<Node> {
        self.bits_only(&[a, b])?;
        self.gate(Gate::And, a, b)
    }

    pub fn xor(&mut self, a: Node, b: Node) -> Option<Node> {
        self.bits_only(&[a, b])?;
        self.gate(Gate::Xor, a, b)
    }

    pub fn not(&mut self, a: Node) -> Option<Node> {
        self.xor(a, YES)
    }

    pub fn or(&mut self, a: Node, b: Node) -> Option<Node> {
        let (both, one) = (self.and(a, b)?, self.xor(a, b)?);
        self.xor(both, one)
    }

    pub fn pick(&mut self, c: Node, yes: Node, no: Node) -> Option<Node> {
        let differ = self.xor(yes, no)?;
        let take = self.and(c, differ)?;
        self.xor(take, no)
    }

    /// Bits with the bits of another function in place of one of the values that they depend on.
    pub fn replace(&mut self, all: &[Node], of: u32, by: &[Node]) -> Option<Vec<Node>> {
        let mut done = FxMap::default();
        all.iter().map(|n| self.replace_in(*n, of, by, &mut done)).collect()
    }

    fn replace_in(&mut self, n: Node, of: u32, by: &[Node], done: &mut FxMap<Node, Node>) -> Option<Node> {
        if self.reach(n).list().iter().all(|s| s.0 != of) && !self.reach(n).is_wide() {
            return Some(n);
        }
        if let Some(r) = done.get(&n) {
            return Some(*r);
        }
        self.spend()?;
        let f = self.forks[n as usize];
        let (no, yes) = (self.replace_in(f.no, of, by, done)?, self.replace_in(f.yes, of, by, done)?);
        let c = match f.var as u32 == of {
            true => *by.get((f.var >> 32) as usize)?,
            false => self.node(Fork { var: f.var, no: NO, yes: YES }),
        };
        let r = self.pick(c, yes, no)?;
        done.insert(n, r);
        Some(r)
    }

    /// The bits of a function with numbers as results.
    pub fn split(&mut self, n: Node, bits: u32) -> Option<Vec<Node>> {
        let (all, any) = self.common(n);
        (0..bits)
            .map(|i| match (all >> i & 1, any >> i & 1) {
                (1, _) => Some(YES),
                (_, 0) => Some(NO),
                _ => self.map(n, &mut |v| Some(v >> i & 1)),
            })
            .collect()
    }

    pub fn merge(&mut self, bits: &[Node]) -> Option<Node> {
        self.bits_only(bits)?;
        let mut r = NO;
        for (i, b) in bits.iter().enumerate() {
            r = self.join(r, *b, &mut |x, y| Some(x | y << i))?
        }
        Some(r)
    }

    /// The bits that are 1 in every result, and those that are 1 in any.
    pub fn common(&self, n: Node) -> (u64, u64) {
        let mut r = (u64::MAX, 0);
        self.each_leaf(n, &mut |v| {
            r = (r.0 & v, r.1 | v);
            true
        });
        r
    }

    fn each_leaf(&self, n: Node, seen: &mut dyn FnMut(u64) -> bool) {
        let (mut work, mut done) = (vec![n], FxMap::default());
        while let Some(n) = work.pop() {
            if done.insert(n, ()).is_some() {
                continue;
            }
            match self.number(n) {
                Some(v) if !seen(v) => return,
                Some(_) => {}
                None => work.extend([self.forks[n as usize].no, self.forks[n as usize].yes]),
            }
        }
    }

    /// The results in order, if there are at most `most`.
    pub fn results(&self, n: Node, most: usize) -> Option<Vec<u64>> {
        let mut all = vec![];
        self.each_leaf(n, &mut |v| {
            all.push(v);
            all.len() <= most
        });
        all.sort_unstable();
        (all.len() <= most).then_some(all)
    }

    /// The result for given bits.
    pub fn at(&self, mut n: Node, is_set: &dyn Fn(u32, u32) -> bool) -> u64 {
        loop {
            if let Some(v) = self.number(n) {
                return v;
            }
            let f = self.forks[n as usize];
            n = if is_set(f.var as u32, (f.var >> 32) as u32) { f.yes } else { f.no }
        }
    }

    pub fn sum(&mut self, a: &[Node], b: &[Node], mut carry: Node) -> Option<(Vec<Node>, Node)> {
        let mut r = Vec::with_capacity(a.len());
        for (x, y) in a.iter().zip(b) {
            let one = self.xor(*x, *y)?;
            r.push(self.xor(one, carry)?);
            carry = self.pick(one, carry, *x)?
        }
        Some((r, carry))
    }

    pub fn equal(&mut self, a: &[Node], b: &[Node]) -> Option<Node> {
        let mut r = YES;
        for (x, y) in a.iter().zip(b) {
            let differ = self.xor(*x, *y)?;
            let same = self.not(differ)?;
            r = self.and(r, same)?
        }
        Some(r)
    }

    /// Whether the first of two unsigned numbers is lower.
    pub fn below(&mut self, a: &[Node], b: &[Node]) -> Option<Node> {
        let mut r = NO;
        for (x, y) in a.iter().zip(b) {
            let differ = self.xor(*x, *y)?;
            r = self.pick(differ, *y, r)?
        }
        Some(r)
    }

    /// The bits that a function has to have for this result, if it is a single combination.
    fn only_way(&self, mut n: Node, result: Node) -> Option<Vec<(u32, u32, bool)>> {
        let mut r = vec![];
        while n != result {
            let f = self.forks[n as usize];
            if f.var == LEAF {
                return None;
            }
            let dead = result ^ 1;
            let yes = f.no == dead;
            if !yes && f.yes != dead {
                return None;
            }
            r.push((f.var as u32, (f.var >> 32) as u32, yes));
            n = if yes { f.yes } else { f.no }
        }
        Some(r)
    }

    /// The lowest and the highest number for which a condition about one value holds, and how many there
    /// are. The bits of the number start at `from`.
    fn span(&self, c: Node, from: u32, n: u32) -> Option<(u64, u64, u128)> {
        let mut done = FxMap::default();
        self.span_in(c, from, from, from + n, &mut done)
    }

    fn span_in(
        &self,
        c: Node,
        from: u32,
        at: u32,
        end: u32,
        done: &mut FxMap<(Node, u32), Option<(u64, u64, u128)>>,
    ) -> Option<(u64, u64, u128)> {
        if at == end {
            return (c == YES).then_some((0, 0, 1));
        }
        if let Some(r) = done.get(&(c, at)) {
            return *r;
        }
        let f = self.forks[c as usize];
        let here = f.var != LEAF && (f.var >> 32) as u32 == at;
        let (no, yes) = if here { (f.no, f.yes) } else { (c, c) };
        let (a, b) = (self.span_in(no, from, at + 1, end, done), self.span_in(yes, from, at + 1, end, done));
        let one = 1u64 << (at - from);
        let b = b.map(|b| (b.0 | one, b.1 | one, b.2));
        let r = match (a, b) {
            (Some(a), Some(b)) => Some((a.0.min(b.0), a.1.max(b.1), a.2 + b.2)),
            (a, b) => a.or(b),
        };
        done.insert((c, at), r);
        r
    }
}

/// Neighboring bits of a value.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Field {
    pub of: u32,
    pub from: u32,
    pub n: u32,
}

/// One value in a sum: `times * (((x ^ flip) & mask) >> from)`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Term {
    pub of: u32,
    pub mask: u64,
    pub flip: u64,
    pub from: u32,
    pub times: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum How {
    And,
    Xor,
    /// Bit `a * 4 + b * 2 + c` is the result for these three bits.
    Table(u8),
}

/// Bits of values at the same distance from their place in the result, combined bit by bit:
/// `(((a ^ flip) & (b ^ flip)) ^ out) & mask` and the same with other operations.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Part {
    pub mask: u64,
    pub how: How,
    /// The values, and how far down their bits move.
    pub of: Vec<(u32, i32)>,
    pub flip: [u64; MOST_SOURCES],
    pub out: u64,
}

/// A calculation in its plain form.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Plain {
    /// Parts that do not overlap, and bits that are always 1.
    Bitwise(Vec<Part>, u64),
    /// The lowest bits of a sum with a constant, and what is above them.
    Sum { terms: Vec<Term>, more: u64, bits: u32, above: u64 },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Relation {
    /// `a ^ b == k`
    Xor(u64),
    /// `a + b == k`
    Sum(u64),
    /// `a - b == k`
    Difference(u64),
    /// `a < b`
    Below,
    BelowSigned,
    /// `a + b` does not fit.
    Carry,
    /// The highest bit of the result.
    SignOfSum,
    SignOfDifference,
}

/// A condition in its plain form. The last part turns it around.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Test {
    /// Bits that have to be the same as in a number: the value, a mask and that number.
    Bits(Vec<(u32, u64, u64)>, bool),
    /// An unsigned number from the first to the last of these.
    Between(Field, u64, u64, bool),
    Relation(Relation, Field, Field, bool),
    /// An odd number of these bits is set.
    Odd(Vec<(u32, u64)>, bool),
}

/// The bits of a value in a mask, if the value has these bits set.
fn taken(is_set: &dyn Fn(u32, u32) -> bool, of: u32, mask: u64) -> u64 {
    (0..64).filter(|b| mask >> b & 1 == 1 && is_set(of, *b)).fold(0, |v, b| v | 1 << b)
}

impl Plain {
    /// The result for given bits.
    pub fn at(&self, is_set: &dyn Fn(u32, u32) -> bool) -> u64 {
        match self {
            Plain::Bitwise(parts, ones) => parts.iter().fold(*ones, |r, p| {
                let mut x = p.of.iter().zip(&p.flip).map(|((of, down), flip)| {
                    let v = taken(is_set, *of, u64::MAX);
                    (if *down < 0 { v << -down } else { v >> down }) ^ flip
                });
                let v = match p.how {
                    How::And => x.fold(u64::MAX, |a, b| a & b),
                    How::Xor => x.fold(0, |a, b| a ^ b),
                    How::Table(t) => {
                        let [a, b, c] = [0; 3].map(|_: u64| x.next().unwrap_or(0));
                        let n = p.of.len();
                        let row = |i: u32| {
                            let all = (a >> i & 1) << 2 | (b >> i & 1) << 1 | c >> i & 1;
                            all >> (3 - n)
                        };
                        (0..64).fold(0, |v, i| v | ((t >> row(i)) as u64 & 1) << i)
                    }
                };
                r | (v ^ p.out) & p.mask
            }),
            Plain::Sum { terms, more, bits, above } => {
                let sum = terms.iter().fold(*more, |r, t| {
                    let x = (taken(is_set, t.of, t.mask) ^ t.flip & t.mask) >> t.from;
                    r.wrapping_add(x.wrapping_mul(t.times))
                });
                sum & low(*bits) | above
            }
        }
    }
}

impl Test {
    /// Whether the condition holds for given bits.
    pub fn at(&self, is_set: &dyn Fn(u32, u32) -> bool) -> bool {
        let get = |f: &Field| taken(is_set, f.of, low(f.n) << f.from) >> f.from;
        let (r, not) = match self {
            Test::Bits(all, not) => (all.iter().all(|(s, mask, v)| taken(is_set, *s, *mask) == *v), not),
            Test::Between(f, lo, hi, not) => ((*lo..=*hi).contains(&get(f)), not),
            Test::Odd(all, not) => {
                (all.iter().map(|(s, mask)| taken(is_set, *s, *mask).count_ones()).sum::<u32>() % 2 == 1, not)
            }
            Test::Relation(how, a, b, not) => {
                let (n, x, y) = (a.n.max(b.n), get(a), get(b));
                let (all, top) = (low(n), n - 1);
                let half = 1 << top;
                let holds = match how {
                    Relation::Xor(k) => x ^ y == *k,
                    Relation::Sum(k) => x.wrapping_add(y) & all == *k,
                    Relation::Difference(k) => x.wrapping_sub(y) & all == *k,
                    Relation::Below => x < y,
                    Relation::BelowSigned => x ^ half < y ^ half,
                    Relation::Carry => x > !y & all,
                    Relation::SignOfSum => x.wrapping_add(y) >> top & 1 == 1,
                    Relation::SignOfDifference => x.wrapping_sub(y) >> top & 1 == 1,
                };
                (holds, not)
            }
        };
        r != *not
    }
}

/// Parts that are combined in a result before it counts as something else.
const MOST_PARTS: usize = 4;
/// Additions that a multiplication with a constant may take.
const MOST_DIGITS: usize = 4;

const fn low(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1 << bits) - 1
    }
}

fn field(of: u32, bits: u64) -> Option<Field> {
    let (from, n) = (bits.trailing_zeros(), bits.count_ones());
    (n > 0 && bits >> from == low(n)).then_some(Field { of, from, n })
}

/// Digits 1 and -1 at powers of two that make up a number.
fn digits(mut k: u64, bits: u32) -> Vec<(bool, u32)> {
    let (mut r, mut at) = (vec![], 0);
    while k != 0 && at < bits {
        if k & 1 == 1 {
            let minus = k & 2 != 0;
            r.push((minus, at));
            k = if minus { k.wrapping_add(1) } else { k - 1 }
        }
        k >>= 1;
        at += 1;
        k &= low(bits.saturating_sub(at))
    }
    r
}

impl Diagrams {
    /// The plain form of a number with these bits.
    pub fn plain(&mut self, bits: &[Node]) -> Option<Plain> {
        self.bits_only(bits)?;
        let reach = self.reach_of(bits);
        if reach.is_wide() || reach.is_empty() {
            return None;
        }
        self.bitwise(bits).or_else(|| self.linear(bits, &reach))
    }

    fn bitwise(&mut self, bits: &[Node]) -> Option<Plain> {
        let (mut parts, mut ones): (Vec<Part>, u64) = (vec![], 0);
        for (i, b) in bits.iter().enumerate() {
            if let Some(v) = self.number(*b) {
                ones |= v << i;
                continue;
            }
            let reach = *self.reach(*b);
            if reach.is_wide() || reach.list().iter().any(|s| s.1.count_ones() != 1) {
                return None;
            }
            let of: Vec<(u32, i32)> =
                reach.list().iter().map(|s| (s.0, s.1.trailing_zeros() as i32 - i as i32)).collect();
            let n = of.len();
            let rows = 1u8 << n;
            let table = (0..rows).fold(0u8, |t, row| {
                let is_set =
                    |s: u32, _: u32| of.iter().position(|o| o.0 == s).is_some_and(|k| row >> (n - 1 - k) & 1 == 1);
                t | (self.at(*b, &is_set) as u8) << row
            });
            let odd = (0..rows).filter(|r| r.count_ones() % 2 == 1).fold(0u8, |t, r| t | 1 << r);
            let full = if n == 3 { 0xff } else { (1 << rows) - 1 };
            let (mut how, mut flip, mut out) = (How::Table(table), [0u64; MOST_SOURCES], 0);
            if table == odd || table == full & !odd {
                (how, out) = (How::Xor, (table != odd) as u64)
            } else if table.count_ones() == 1 || (full & !table).count_ones() == 1 {
                out = (table.count_ones() != 1) as u64;
                let row = if out == 0 { table } else { full & !table }.trailing_zeros();
                how = How::And;
                (0..n).for_each(|k| flip[k] = (row >> (n - 1 - k) & 1 == 0) as u64)
            }
            let at = 1u64 << i;
            let old = parts.iter().position(|p| p.how == how && p.of == of);
            if old.is_none() && parts.len() == MOST_PARTS {
                return None;
            }
            let k = old.unwrap_or_else(|| {
                parts.push(Part { mask: 0, how, of, flip: [0; MOST_SOURCES], out: 0 });
                parts.len() - 1
            });
            let p = &mut parts[k];
            p.mask |= at;
            p.out |= out << i;
            (0..n).for_each(|k| p.flip[k] |= flip[k] << i)
        }
        Some(Plain::Bitwise(parts, ones))
    }

    fn linear(&mut self, bits: &[Node], reach: &Reach) -> Option<Plain> {
        let n = bits.iter().rposition(|b| self.number(*b).is_none())? as u32 + 1;
        let above = bits.iter().enumerate().skip(n as usize).fold(0, |v, (i, b)| v | (*b as u64) << i);
        let bits = &bits[..n as usize];
        let all = low(n);
        let number = |d: &Self, is_set: &dyn Fn(u32, u32) -> bool| {
            bits.iter().enumerate().fold(0u64, |v, (i, b)| v | d.at(*b, is_set) << i)
        };
        let zero = number(self, &|_, _| false);
        let (mut terms, mut more) = (vec![], zero);
        for (of, mask) in reach.list() {
            let from = mask.trailing_zeros();
            let weight = |at: u32| number(self, &|s, b| s == *of && b == at).wrapping_sub(zero) & all;
            let mut times = weight(from);
            let list: Vec<(u32, u64)> = (from..64).filter(|b| mask >> b & 1 == 1).map(|b| (b, weight(b))).collect();
            let mut flip = 0u64;
            for (b, w) in &list {
                let want = times.wrapping_shl(b - from) & all;
                if times == 0 || *w != want && *w != want.wrapping_neg() & all {
                    return None;
                }
                if *w != want {
                    flip |= 1 << b
                }
            }
            if 2 * flip.count_ones() > mask.count_ones() {
                times = times.wrapping_neg() & all;
                // where both signs are the same nothing has to change
                flip =
                    list.iter().filter(|(b, w)| *w != times.wrapping_shl(b - from) & all).fold(0, |f, x| f | 1 << x.0)
            }
            more = more.wrapping_sub(times.wrapping_mul((flip & mask) >> from)) & all;
            terms.push(Term { of: *of, mask: *mask, flip, from, times })
        }
        let r = Plain::Sum { terms, more, bits: n, above };
        // one combination of bits rules out most of what is no sum, without building anything
        let mixed = |s: u32, b: u32| (0x9e37_79b9_7f4a_7c15u64.rotate_left(s * 23 + 7) >> b) & 1 == 1;
        if number(self, &mixed) != r.at(&mixed) & all {
            return None;
        }
        let Plain::Sum { terms, .. } = &r else { return None };
        let mut sum: Vec<Node> = (0..n).map(|i| (more >> i & 1) as Node).collect();
        for t in terms {
            let mut x = Vec::with_capacity(n as usize);
            for i in 0..n {
                let b = t.from + i;
                x.push(match b < 64 && t.mask >> b & 1 == 1 {
                    true => {
                        let v = self.bit(t.of, b);
                        if t.flip >> b & 1 == 1 {
                            self.not(v)?
                        } else {
                            v
                        }
                    }
                    false => NO,
                })
            }
            let digits = digits(t.times, n);
            if digits.len() > MOST_DIGITS {
                return None;
            }
            for (minus, by) in digits {
                let mut y = vec![NO; by as usize];
                y.extend(&x[..(n - by) as usize]);
                if minus {
                    for b in &mut y {
                        *b = self.not(*b)?
                    }
                }
                sum = self.sum(&sum, &y, minus as Node)?.0
            }
        }
        (sum == bits).then_some(r)
    }

    /// The plain form of a condition.
    pub fn test(&mut self, c: Node) -> Option<Test> {
        self.bits_only(&[c])?;
        let reach = *self.reach(c);
        if reach.is_wide() || reach.is_empty() {
            return None;
        }
        for (result, not) in [(YES, false), (NO, true)] {
            if let Some(way) = self.only_way(c, result) {
                let mut all: Vec<(u32, u64, u64)> = reach.list().iter().map(|s| (s.0, s.1, 0)).collect();
                for (s, b, yes) in way {
                    all.iter_mut().filter(|x| x.0 == s).for_each(|x| x.2 |= (yes as u64) << b)
                }
                return Some(Test::Bits(all, not));
            }
        }
        if let Some(r) = self.odd(c, &reach) {
            return Some(r);
        }
        let fields: Option<Vec<Field>> = reach.list().iter().map(|s| field(s.0, s.1)).collect();
        match fields?[..] {
            [f] => self.between(c, f),
            [a, b] => self.relation(c, a, b),
            _ => None,
        }
    }

    fn odd(&mut self, c: Node, reach: &Reach) -> Option<Test> {
        let mut x = NO;
        for (s, bits) in reach.list() {
            for b in (0..64).filter(|b| bits >> b & 1 == 1) {
                let v = self.bit(*s, b);
                x = self.xor(x, v)?
            }
        }
        let not = self.not(x)?;
        (c == x || c == not).then(|| Test::Odd(reach.list().to_vec(), c == not))
    }

    fn between(&mut self, c: Node, f: Field) -> Option<Test> {
        let other = self.not(c)?;
        for (c, not) in [(c, false), (other, true)] {
            let (lo, hi, count) = self.span(c, f.from, f.n)?;
            if count == (hi - lo) as u128 + 1 {
                return Some(Test::Between(f, lo, hi, not));
            }
        }
        None
    }

    fn relation(&mut self, c: Node, a: Field, b: Field) -> Option<Test> {
        let n = a.n.max(b.n);
        let row = |d: &mut Self, f: Field| (0..n).map(|i| if i < f.n { d.bit(f.of, f.from + i) } else { NO }).collect();
        let (x, y): (Vec<Node>, Vec<Node>) = (row(self, a), row(self, b));
        let flip = |d: &mut Self, v: &[Node]| v.iter().map(|b| d.not(*b)).collect::<Option<Vec<Node>>>();
        let (not_x, not_y) = (flip(self, &x)?, flip(self, &y)?);
        let other = self.not(c)?;
        let found = |r: Node| (r == c || r == other).then_some(r == other);
        // the order of signed numbers is that of unsigned ones with the highest bit turned around
        let signed = |v: &[Node], not: &[Node]| {
            let mut v = v.to_vec();
            let top = v.len() - 1;
            v[top] = not[top];
            v
        };
        let (sx, sy) = (signed(&x, &not_x), signed(&y, &not_y));
        for (kind, p, q) in [(Relation::Below, &x, &y), (Relation::BelowSigned, &sx, &sy)] {
            let less = self.below(p, q)?;
            if let Some(not) = found(less) {
                return Some(Test::Relation(kind, a, b, not));
            }
            let more = self.below(q, p)?;
            if let Some(not) = found(more) {
                return Some(Test::Relation(kind, b, a, not));
            }
        }
        let (sum, carry) = self.sum(&x, &y, NO)?;
        let difference = self.sum(&x, &not_y, YES)?.0;
        let top = n as usize - 1;
        for (kind, r) in
            [(Relation::Carry, carry), (Relation::SignOfSum, sum[top]), (Relation::SignOfDifference, difference[top])]
        {
            if let Some(not) = found(r) {
                return Some(Test::Relation(kind, a, b, not));
            }
        }
        // an equation has a single solution for the second number if the first one is 0
        for (g, not) in [(c, false), (other, true)] {
            let rest = self.without(g, a.of)?;
            let Some(way) = self.only_way(rest, YES) else { continue };
            let k = way.iter().fold(0u64, |k, (_, at, yes)| k | (*yes as u64) << (at - b.from));
            let number: Vec<Node> = (0..n).map(|i| (k >> i & 1) as Node).collect();
            let minus = k.wrapping_neg() & low(n);
            let turned: Vec<Node> = (0..n).map(|i| (minus >> i & 1) as Node).collect();
            let mut bitwise = Vec::with_capacity(n as usize);
            for (p, q) in x.iter().zip(&y) {
                bitwise.push(self.xor(*p, *q)?)
            }
            for (kind, v, k) in [
                (Relation::Xor(k), &bitwise, &number),
                (Relation::Sum(k), &sum, &number),
                (Relation::Difference(minus), &difference, &turned),
            ] {
                if self.equal(v, k)? == g {
                    return Some(Test::Relation(kind, a, b, not));
                }
            }
        }
        None
    }

    /// The function if every bit of one value is 0.
    fn without(&mut self, n: Node, of: u32) -> Option<Node> {
        self.without_in(n, of, &mut FxMap::default())
    }

    fn without_in(&mut self, n: Node, of: u32, done: &mut FxMap<Node, Node>) -> Option<Node> {
        if let Some(r) = done.get(&n) {
            return Some(*r);
        }
        self.spend()?;
        let f = self.forks[n as usize];
        let r = if f.var == LEAF {
            n
        } else if f.var as u32 == of {
            self.without_in(f.no, of, done)?
        } else {
            let (no, yes) = (self.without_in(f.no, of, done)?, self.without_in(f.yes, of, done)?);
            self.fork(f.var, no, yes)
        };
        done.insert(n, r);
        Some(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dice(u64);

    impl Dice {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let z = (self.0 ^ self.0 >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z ^ z >> 29
        }
    }

    const ROWS: u32 = 4;

    /// Calculates with a table: every step looks up some bits of both operands in the row that the last
    /// step left. Rows have random numbers and several copies.
    struct Machine {
        step: u32,
        table: Vec<u64>,
        states: Vec<u64>,
    }

    impl Machine {
        /// `next` gives the state after a step and the bits of the result.
        fn new(dice: &mut Dice, step: u32, states: u64, next: &dyn Fn(u64, u64, u64) -> (u64, u64)) -> Machine {
            let mut names: Vec<u64> = (0..1 << ROWS).collect();
            (1..names.len()).rev().for_each(|i| names.swap(i, (dice.next() % (i as u64 + 1)) as usize));
            let states: Vec<u64> = names.iter().map(|n| n % states).collect();
            let mut table = vec![];
            for i in 0..1u64 << (ROWS + 2 * step) {
                let (row, a, b) = (i >> (2 * step), i >> step & low(step), i & low(step));
                let (state, out) = next(states[row as usize], a, b);
                let same: Vec<u64> = (0..1 << ROWS).filter(|r| states[*r as usize] == state).collect();
                table.push(same[dice.next() as usize % same.len()] << step | out)
            }
            Machine { step, table, states }
        }

        /// The bits of the result and the state at the end.
        fn run(&self, d: &mut Diagrams, a: &[Node], b: &[Node]) -> (Vec<Node>, Node) {
            let first = self.states.iter().position(|s| *s == 0).unwrap() as u64;
            let (mut row, mut all, step) = (d.leaf(first), vec![], self.step);
            for (p, q) in a.chunks(step as usize).zip(b.chunks(step as usize)) {
                let (p, q) = (d.merge(p).unwrap(), d.merge(q).unwrap());
                let at = d.join(row, p, &mut |r, p| Some(r << step | p)).unwrap();
                assert!(d.begin());
                let at = d.join(at, q, &mut |r, q| Some(r << step | q)).unwrap();
                assert!(d.begin());
                let v = d.map(at, &mut |i| self.table.get(i as usize).copied()).unwrap();
                row = d.map(v, &mut |v| Some(v >> step)).unwrap();
                assert!(d.begin());
                all.extend(d.split(v, step).unwrap());
                assert!(d.begin())
            }
            (all, d.map(row, &mut |r| Some(self.states[r as usize])).unwrap())
        }
    }

    fn word(d: &mut Diagrams, of: u32, n: u32) -> Vec<Node> {
        (0..n).map(|i| d.bit(of, i)).collect()
    }

    fn number(k: u64, n: u32) -> Vec<Node> {
        (0..n).map(|i| (k >> i & 1) as Node).collect()
    }

    fn set(all: [u64; 3]) -> impl Fn(u32, u32) -> bool {
        move |s, i| all[s as usize] >> i & 1 == 1
    }

    fn whole(of: u32, n: u32) -> Field {
        Field { of, from: 0, n }
    }

    #[test]
    fn sums_through_tables_of_any_shape() {
        let mut dice = Dice(1);
        for step in [1, 2, 4] {
            let add = |c, a, b| ((a + b + c) >> step, (a + b + c) & low(step));
            let sub = |c, a: u64, b| ((a < b + c) as u64, a.wrapping_sub(b + c) & low(step));
            for (minus, m) in
                [Machine::new(&mut dice, step, 2, &add), Machine::new(&mut dice, step, 2, &sub)].iter().enumerate()
            {
                for n in [8, 16, 32, 64] {
                    let (mut d, k) = (Diagrams::default(), dice.next() & low(n));
                    let times = if minus == 1 { low(n) } else { 1 };
                    let sum = |list: &[(u32, u64)], more| {
                        let of =
                            |(of, times): &(u32, u64)| Term { of: *of, mask: low(n), flip: 0, from: 0, times: *times };
                        Some(Plain::Sum { terms: list.iter().map(of).collect(), more, bits: n, above: 0 })
                    };
                    let (a, b) = (word(&mut d, 0, n), word(&mut d, 1, n));
                    let (r, carry) = m.run(&mut d, &a, &b);
                    assert_eq!(d.plain(&r), sum(&[(0, 1), (1, times)], 0));
                    let kind = if minus == 1 { Relation::Below } else { Relation::Carry };
                    assert_eq!(d.test(carry), Some(Test::Relation(kind, whole(0, n), whole(1, n), false)));
                    let r = m.run(&mut d, &a, &number(k, n)).0;
                    assert_eq!(d.plain(&r), sum(&[(0, 1)], k.wrapping_mul(times) & low(n)));
                    let r = m.run(&mut d, &number(k, n), &b).0;
                    assert_eq!(d.plain(&r), sum(&[(1, times)], k))
                }
            }
        }
    }

    #[test]
    fn bitwise_operations_through_tables() {
        let mut dice = Dice(2);
        type Of = fn(u64, u64) -> u64;
        let all: [(Of, How); 5] = [
            (|a, b| a & b, How::And),
            (|a, b| a | b, How::And),
            (|a, b| !(a ^ b), How::Xor),
            (|a, b| !a & b, How::And),
            (|a, _| !a, How::Xor),
        ];
        for (of, how) in all {
            // the state changes without a meaning
            let m = Machine::new(&mut dice, 4, 5, &|c, a, b| ((c + a + b) % 5, of(a, b) & 15));
            let mut d = Diagrams::default();
            let (a, b) = (word(&mut d, 0, 32), word(&mut d, 1, 32));
            let r = m.run(&mut d, &a, &b).0;
            let p = d.plain(&r).unwrap();
            assert!(
                matches!(&p, Plain::Bitwise(l, 0) if l.len() == 1 && l[0].how == how && l[0].mask == low(32)),
                "{p:?}"
            );
            for _ in 0..50 {
                let (x, y) = (dice.next(), dice.next());
                assert_eq!(p.at(&set([x, y, 0])), of(x, y) & low(32))
            }
        }
    }

    #[test]
    fn order_and_equality_through_tables() {
        let mut dice = Dice(3);
        let less = Machine::new(&mut dice, 2, 2, &|c, a, b| (if a == b { c } else { (a < b) as u64 }, 0));
        let differ = Machine::new(&mut dice, 4, 2, &|c, a, b| (c | (a != b) as u64, 0));
        let mut d = Diagrams::default();
        let (a, b) = (word(&mut d, 0, 32), word(&mut d, 1, 32));
        let is = |how, x, y, not| Some(Test::Relation(how, whole(x, 32), whole(y, 32), not));
        let c = less.run(&mut d, &a, &b).1;
        assert_eq!(d.test(c), is(Relation::Below, 0, 1, false));
        let c = less.run(&mut d, &b, &a).1;
        let c = d.not(c).unwrap();
        assert_eq!(d.test(c), is(Relation::Below, 1, 0, true));
        let c = differ.run(&mut d, &a, &b).1;
        assert_eq!(d.test(c), is(Relation::Xor(0), 0, 1, true));
        let c = less.run(&mut d, &a, &number(1000, 32)).1;
        assert_eq!(d.test(c), Some(Test::Between(Field { of: 0, from: 3, n: 29 }, 0, 124, false)));
        let c = differ.run(&mut d, &a, &number(1000, 32)).1;
        assert_eq!(d.test(c), Some(Test::Bits(vec![(0, low(32), 1000)], true)))
    }

    #[test]
    fn plain_forms_are_right() {
        let mut dice = Dice(4);
        let (mut forms, mut tests) = (0, 0);
        for round in 0..150 {
            let mut d = Diagrams::default();
            let n = [8, 13, 16, 32][round % 4];
            let mut all = vec![word(&mut d, 0, n), word(&mut d, 1, n), number(dice.next(), n)];
            for _ in 0..1 + dice.next() % 3 {
                assert!(d.begin());
                let (x, y) =
                    (all[dice.next() as usize % all.len()].clone(), all[dice.next() as usize % all.len()].clone());
                let not: Vec<Node> = y.iter().map(|b| d.not(*b).unwrap()).collect();
                let by = (dice.next() % n as u64) as usize;
                all.extend(match dice.next() % 6 {
                    0 => d.sum(&x, &y, NO).map(|r| r.0),
                    1 => d.sum(&x, &not, YES).map(|r| r.0),
                    2 => x.iter().zip(&y).map(|(x, y)| d.and(*x, *y)).collect(),
                    3 => x.iter().zip(&y).map(|(x, y)| d.xor(*x, *y)).collect(),
                    4 => Some((0..n as usize).map(|i| x[(i + by) % n as usize]).collect()),
                    _ => Some((0..n as usize).map(|i| x.get(i + by).copied().unwrap_or(NO)).collect()),
                })
            }
            assert!(d.begin());
            let r = all.last().unwrap().clone();
            let other = all[dice.next() as usize % 3].clone();
            let Some(c) = [d.below(&r, &other), d.equal(&r, &other)][round / 4 % 2] else { continue };
            assert!(d.begin());
            let p = d.plain(&r);
            assert!(d.begin());
            let t = d.test(c);
            (forms, tests) = (forms + p.is_some() as u32, tests + t.is_some() as u32);
            for _ in 0..40 {
                let (x, y) = (dice.next(), dice.next());
                let is_set = set([x, if dice.next() % 2 == 0 { x } else { y }, 0]);
                let now = r.iter().enumerate().fold(0, |v, (i, b)| v | d.at(*b, &is_set) << i);
                assert!(p.as_ref().is_none_or(|p| p.at(&is_set) == now), "{p:?} {now:#x}");
                assert!(t.as_ref().is_none_or(|t| t.at(&is_set) as u64 == d.at(c, &is_set)), "{t:?}")
            }
        }
        assert!(forms > 75 && tests > 40, "{forms} {tests}")
    }

    #[test]
    fn a_value_is_replaced_by_what_it_is_made_of() {
        let mut d = Diagrams::default();
        let (a, b, s) = (word(&mut d, 0, 16), word(&mut d, 1, 16), word(&mut d, 2, 16));
        let sum = d.sum(&a, &b, NO).unwrap().0;
        let not: Vec<Node> = b.iter().map(|b| d.not(*b).unwrap()).collect();
        let less = d.sum(&s, &not, YES).unwrap().0;
        assert_ne!(less, a);
        assert_eq!(d.replace(&less, 2, &sum).unwrap(), a)
    }

    #[test]
    fn only_what_is_needed_stays() {
        let mut d = Diagrams::default();
        let (a, b) = (word(&mut d, 0, 32), word(&mut d, 1, 32));
        let mut list = vec![];
        for _ in 0..20 {
            let last = list.last().unwrap_or(&b).clone();
            list.push(d.sum(&a, &last, NO).unwrap().0);
            assert!(d.begin())
        }
        let (before, sum) = (d.len(), &list[1]);
        let plain = d.plain(sum);
        let new = d.keep([&sum[..], &list[2]].into_iter(), 100);
        let sum: Vec<Node> = sum.iter().map(|n| new[n]).collect();
        assert!(d.len() < before / 4 && d.begin());
        assert_eq!(d.plain(&sum), plain);
        assert!(list[2].iter().any(|n| !new.contains_key(n)))
    }

    #[test]
    fn nothing_of_what_is_gone_stays() {
        let (mut d, mut sizes) = (Diagrams::default(), vec![]);
        for k in 0..20 {
            let (a, b) = (word(&mut d, 2 * k, 32), word(&mut d, 2 * k + 1, 32));
            let sum = d.sum(&a, &b, NO).unwrap().0;
            let new = d.keep([&sum[..]].into_iter(), 1 << 16);
            let sum: Vec<Node> = sum.iter().map(|n| new[n]).collect();
            sizes.push((d.len(), d.reaches.len()));
            assert!(d.begin());
            assert_eq!(d.reach_of(&sum).list(), [(2 * k, low(32)), (2 * k + 1, low(32))]);
            assert!(matches!(d.plain(&sum), Some(Plain::Sum { terms, more: 0, .. }) if terms.len() == 2))
        }
        assert!(sizes.iter().all(|s| *s == sizes[0]), "{sizes:?}")
    }

    #[test]
    fn a_stop_ends_work_that_has_begun() {
        let (mut d, brake) = (Diagrams::default(), Brake::default());
        d.stop_by(&brake);
        let (a, b) = (word(&mut d, 0, 64), word(&mut d, 1, 64));
        assert!(d.begin());
        brake.pull("a test");
        assert!(d.sum(&a, &b, NO).is_none() && !d.begin());
        brake.free();
        assert!(d.begin() && d.sum(&a, &b, NO).is_some())
    }

    #[test]
    fn numbers_are_no_operands_for_gates() {
        let mut d = Diagrams::default();
        let (a, b) = (d.bit(0, 0), d.bit(1, 0));
        let five = d.map(a, &mut |v| Some(5 * v)).unwrap();
        let seven = d.map(b, &mut |v| Some(7 * v)).unwrap();
        assert_eq!([d.and(five, seven), d.xor(five, b), d.or(b, seven), d.pick(a, seven, NO)], [None; 4]);
        assert_eq!((d.replace(&[five], 0, &[b]), d.merge(&[a, five])), (None, None));
        assert_eq!((d.plain(&[five]), d.test(five)), (None, None));
        let one = d.map(five, &mut |v| Some(v / 5)).unwrap();
        assert!(one == a && d.and(one, b).is_some())
    }

    #[test]
    fn a_table_without_a_rule_has_no_plain_form() {
        let mut dice = Dice(5);
        let table: Vec<u64> = (0..256).map(|_| dice.next() & 0xff).collect();
        let mut d = Diagrams::default();
        let a = word(&mut d, 0, 8);
        let at = d.merge(&a).unwrap();
        let r = d.map(at, &mut |i| Some(table[i as usize])).unwrap();
        let bits = d.split(r, 8).unwrap();
        assert_eq!(d.plain(&bits), None);
        // four of them at once are too large, and that ends soon
        let parts: Vec<Node> = (0..4)
            .map(|k| {
                let bits: Vec<Node> = (0..8).map(|i| d.bit(k, i)).collect();
                let at = d.merge(&bits).unwrap();
                d.map(at, &mut |i| Some(table[i as usize])).unwrap()
            })
            .collect();
        assert!(d.begin());
        assert_eq!(parts[1..].iter().try_fold(parts[0], |r, p| d.join(r, *p, &mut |a, b| Some(a << 8 | b))), None)
    }
}
