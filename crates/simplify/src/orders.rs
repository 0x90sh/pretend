//! Two floating-point numbers compare in one of four ways, so every condition on them is a set of
//! these. Flags of `ucomis` and `fcom` in any mix come back to one comparison through that set.

use pretend_form::dag::{Dag, F, N};
use pretend_ssa::real::Order;
use pretend_ssa::{Build, Func, Op, Ty, Val};

pub const UNORDERED: u8 = 1;
pub const LESS: u8 = 2;
pub const MORE: u8 = 4;
pub const EQUAL: u8 = 8;
pub const ANY: u8 = 15;

const DEEP: u32 = 6;

/// Two values, the smaller number first, and how they compare if a condition holds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Set {
    pub x: Val,
    pub y: Val,
    pub of: u8,
}

/// The same comparison with the sides exchanged.
pub fn turned(s: u8) -> u8 {
    s & (UNORDERED | EQUAL) | (s & LESS) << 1 | (s & MORE) >> 1
}

pub fn of(o: Order) -> u8 {
    match o {
        Order::Eq => EQUAL,
        Order::Lt => LESS,
        Order::Le => LESS | EQUAL,
        Order::Un => UNORDERED,
    }
}

/// A condition as a formula over two bits, `x <= y` and `y <= x`: nothing is known about one of them
/// from the other.
pub fn formula(d: &mut Dag, of: u8, p: N, q: N) -> N {
    // whole columns are one of the two bits
    for (columns, bit) in [(LESS | EQUAL, p), (MORE | EQUAL, q)] {
        if of == columns {
            return bit;
        }
    }
    let (not_p, not_q) = (d.not(p), d.not(q));
    let mut n = d.con(0, 1);
    for (way, a, b) in [(UNORDERED, not_p, not_q), (LESS, p, not_q), (MORE, not_p, q), (EQUAL, p, q)] {
        if of & way != 0 {
            let one = d.and(a, b);
            n = d.or(n, one)
        }
    }
    n
}

/// The condition of a formula that depends on nothing but how two numbers compare. `order` tells for
/// which numbers, in which order, an input stands.
pub fn found(d: &Dag, n: N, most: usize, order: impl Fn(u32) -> Option<(Val, Val)>) -> Option<Set> {
    let (mut cone, mut work) = (vec![], vec![n]);
    let mut pair = None;
    while let Some(n) = work.pop() {
        let x = d.at(n);
        if cone.contains(&n) {
            continue;
        }
        if cone.len() > most {
            return None;
        }
        cone.push(n);
        if x.f == F::In {
            let (p, q) = order(x.a)?;
            let p = (p.min(q), p.max(q));
            if *pair.get_or_insert(p) != p {
                return None;
            }
        }
        work.extend(x.parts())
    }
    let (x, y) = pair?;
    cone.sort_unstable();
    let mut all = vec![];
    let mut of = 0;
    // both bits, one bit, or none
    for (way, p, q) in [(UNORDERED, 0, 0), (LESS, 1, 0), (MORE, 0, 1), (EQUAL, 1, 1u64)] {
        d.eval(&cone, |i| if order(i) == Some((x, y)) { p } else { q }, &mut all);
        if all[n as usize] & 1 != 0 {
            of |= way
        }
    }
    Some(Set { x, y, of })
}

/// What a condition says about two numbers, if it is about nothing else.
pub fn set(f: &Func, v: Val) -> Option<Set> {
    // with changed control registers the place of a comparison counts
    if f.modes {
        return None;
    }
    below(f, v, DEEP)
}

fn below(f: &Func, v: Val, deep: u32) -> Option<Set> {
    let i = f.inst(v);
    if i.ty != Ty::I1 || deep == 0 {
        return None;
    }
    match i.op {
        Op::Fcmp(o) if i.a[0] <= i.a[1] => Some(Set { x: i.a[0], y: i.a[1], of: of(o) }),
        Op::Fcmp(o) => Some(Set { x: i.a[1], y: i.a[0], of: turned(of(o)) }),
        Op::Not => below(f, i.a[0], deep - 1).map(|s| Set { of: ANY & !s.of, ..s }),
        Op::And | Op::Or | Op::Xor => {
            let (a, b) = (below(f, i.a[0], deep - 1)?, below(f, i.a[1], deep - 1)?);
            let of = match i.op {
                Op::And => a.of & b.of,
                Op::Or => a.of | b.of,
                _ => a.of ^ b.of,
            };
            ((a.x, a.y) == (b.x, b.y)).then_some(Set { of, ..a })
        }
        _ => None,
    }
}

/// Operations that a condition needs.
pub fn cost(of: u8) -> u32 {
    match of {
        0 | ANY => 0,
        _ if one(of).is_some() => 1,
        _ if one(ANY & !of).is_some() => 2,
        _ => 3,
    }
}

/// A single comparison, and whether its sides are exchanged.
fn one(s: u8) -> Option<(Order, bool)> {
    Some(match s {
        EQUAL => (Order::Eq, false),
        LESS => (Order::Lt, false),
        MORE => (Order::Lt, true),
        UNORDERED => (Order::Un, false),
        s if s == LESS | EQUAL => (Order::Le, false),
        s if s == MORE | EQUAL => (Order::Le, true),
        _ => return None,
    })
}

impl Set {
    /// The cheapest condition that is the same as long as nothing but `can` happens.
    pub fn within(self, can: u8) -> Set {
        // a number that is compared with itself is neither less nor more
        let can = if self.x == self.y { can & (UNORDERED | EQUAL) } else { can };
        let best = (0..=ANY).filter(|s| s & can == self.of & can).min_by_key(|s| (cost(*s), *s != self.of));
        Set { of: best.unwrap_or(self.of), ..self }
    }

    /// Comparisons of which one has to hold, and whether the opposite of that is meant.
    pub fn parts(self) -> (Vec<(Order, Val, Val)>, bool) {
        let Set { x, y, of } = self;
        let single = |s: u8| one(s).map(|(o, turn)| if turn { (o, y, x) } else { (o, x, y) });
        if let Some(c) = single(of) {
            return (vec![c], false);
        }
        if let Some(c) = single(ANY & !of) {
            return (vec![c], true);
        }
        match of {
            0 | ANY => (vec![], of == ANY),
            // less or more, or the opposite of it
            _ if of == LESS | MORE => ([LESS, MORE].into_iter().filter_map(single).collect(), false),
            _ => ([EQUAL, UNORDERED].into_iter().filter_map(single).collect(), false),
        }
    }

    pub fn write(self, b: &mut Build) -> Val {
        let (list, not) = self.parts();
        let one = |b: &mut Build, (o, x, y)| b.pure(Op::Fcmp(o), Ty::I1, &[x, y]);
        let all: Vec<Val> = list.into_iter().map(|c| one(b, c)).collect();
        let v = all.into_iter().reduce(|p, q| b.bin(Op::Or, p, q));
        match v {
            Some(v) if not => b.un(Op::Not, v),
            Some(v) => v,
            None => b.con(Ty::I1, not as u64),
        }
    }
}
