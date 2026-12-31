//! The numbers that a value can be: counters of loops, what is calculated from them, bounds that a
//! branch checked, and what a table in constant memory holds. Pointers that walk through one piece of
//! memory are numbers as well, counted from where it starts.

use crate::choose::{compared, others, Set};
use crate::edit::{address, Addr, Root};
use crate::memory::number_at;
use crate::Settings;
use pretend_core::code::FxMap;
use pretend_ssa::fold::{bits, signed};
use pretend_ssa::shape::Shape;
use pretend_ssa::{Bb, End, Func, Inst, Op, Space, Ty, Val, ENTRY};

/// The lowest and the highest number, both signed.
pub type Span = (i64, i64);
/// The same with room for the opposite of the lowest number.
type Wide = (i128, i128);

/// Branches above a block that are looked at.
const UP: usize = 16;
/// Operations between a value and a counter.
const DEEP: u32 = 8;
/// Pieces of numbers that a counter goes through.
const MOST_ROUNDS: usize = 16;
/// Entries of a table that are read.
const MOST_ENTRIES: i64 = 4096;

pub struct Ranges<'a> {
    set: Option<&'a Settings>,
    counters: FxMap<Val, Span>,
    pointers: FxMap<Val, (Root, Span)>,
}

/// The numbers that a value can be, for a pointer the distances from its root.
pub type Fact = (Val, Root, Set);

/// One way into the head of a loop on which a counter changes.
struct Step {
    by: i64,
    /// The numbers with which this way is taken, in order.
    with: Vec<Span>,
}

fn whole(ty: Ty) -> Span {
    let top = 1u64 << (ty.bits() - 1);
    (signed(top, ty), (top - 1) as i64)
}

/// The numbers of a set as signed intervals in order.
fn ordered(s: &Set, ty: Ty) -> Vec<Span> {
    let top = 1u64 << (ty.bits() - 1);
    let half = |low: u64, high: u64| {
        let pieces = s.iter().map(move |x| (x.0.max(low), x.1.min(high))).filter(|x| x.0 <= x.1);
        pieces.map(|x| (signed(x.0, ty), signed(x.1, ty))).collect::<Vec<Span>>()
    };
    let mut all = half(top, ty.mask());
    for x in half(0, top - 1) {
        match all.last_mut() {
            Some(l) if l.1 == -1 && x.0 == 0 => l.1 = x.1,
            _ => all.push(x),
        }
    }
    all
}

fn within(span: Span, set: &[Span]) -> Option<Span> {
    let mut pieces = set.iter().map(|x| (x.0.max(span.0), x.1.min(span.1))).filter(|x| x.0 <= x.1);
    let first = pieces.next()?;
    Some((first.0, pieces.last().unwrap_or(first).1))
}

/// The highest number of a counter that only goes up, by each step and the numbers with which it is
/// taken.
fn highest(start: Wide, steps: &[(i128, Vec<Wide>)], most: i128) -> Option<i128> {
    let single = start.0 == start.1 && steps.len() == 1;
    let mut high = start.1;
    for _ in 0..MOST_ROUNDS {
        let mut new = high;
        for (by, with) in steps {
            for x in with {
                // it runs through a piece that it has reached, and does not jump into the next one
                let mut end = if x.0 <= high && high <= x.1 { x.1 } else { x.1.min(high) };
                if single {
                    end -= (end - start.0).rem_euclid(*by)
                }
                if end >= x.0.max(start.0) {
                    new = new.max(Some(end + by).filter(|h| *h <= most)?)
                }
            }
        }
        if new == high {
            return Some(high);
        }
        high = new
    }
    None
}

/// How a variable of a loop changes.
struct Course {
    /// What a pointer is counted from.
    root: Root,
    start: Span,
    steps: Vec<Step>,
    /// It changes by constants on ways back only.
    is_loop: bool,
    /// Every way back is one of the steps.
    always: bool,
}

impl Course {
    fn span(&self, ty: Ty) -> Option<Span> {
        let (all, start) = (whole(ty), self.start);
        if self.steps.is_empty() {
            return Some(start);
        }
        let up = self.steps.iter().all(|s| s.by > 0);
        if !up && !self.steps.iter().all(|s| s.by < 0) {
            return None;
        }
        // a counter that goes down is one that goes up with all signs turned
        let turned = |x: &Span| if up { (x.0 as i128, x.1 as i128) } else { (-(x.1 as i128), -(x.0 as i128)) };
        let step = |s: &Step| (s.by.unsigned_abs() as i128, s.with.iter().map(turned).collect::<Vec<Wide>>());
        let steps: Vec<(i128, Vec<Wide>)> = self.steps.iter().map(step).collect();
        let high = highest(turned(&start), &steps, turned(&all).1)?;
        Some(if up { (start.0, high as i64) } else { ((-high) as i64, start.1) })
    }

    /// The most ways back that it allows before the loop is entered again.
    fn rounds(&self, span: Span) -> Option<i64> {
        let by = self.steps.iter().map(|s| s.by.unsigned_abs()).min().filter(|_| self.is_loop && self.always)?;
        Some((span.1.checked_sub(span.0)? as u64 / by) as i64)
    }

    /// Where it is after at most that many ways back.
    fn after(&self, rounds: i64, ty: Ty) -> Option<Span> {
        let far = |by: Option<i64>| by.unwrap_or(0) as i128 * rounds as i128;
        let low = self.start.0 as i128 + far(self.steps.iter().map(|s| s.by).min().filter(|by| *by < 0));
        let high = self.start.1 as i128 + far(self.steps.iter().map(|s| s.by).max().filter(|by| *by > 0));
        let all = whole(ty);
        (low >= all.0 as i128 && high <= all.1 as i128).then_some((low as i64, high as i64))
    }
}

impl<'a> Ranges<'a> {
    pub fn of(f: &Func, s: &Shape, set: Option<&'a Settings>) -> Ranges<'a> {
        let mut r = Ranges { set, counters: FxMap::default(), pointers: FxMap::default() };
        for b in s.order.iter().filter(|b| **b != ENTRY) {
            let from = &s.before[b.0 as usize];
            if !from.iter().any(|p| s.dominates(*b, *p)) {
                continue;
            }
            let params = f.block(*b).params.iter().enumerate();
            let params = params.filter(|p| f.ty(*p.1).is_int() && f.ty(*p.1) != Ty::I1);
            let all: Vec<(Val, Course)> = params.filter_map(|(i, p)| Some((*p, r.course(f, s, *b, *p, i)?))).collect();
            let mut rounds: Option<i64> = None;
            for (p, c) in &all {
                if let Some(span) = c.span(f.ty(*p)) {
                    r.learn(*p, c.root, span);
                    rounds = c.rounds(span).into_iter().chain(rounds).min()
                }
            }
            // what ends the loop for one of them ends it for all
            for (p, c) in all.iter().filter(|x| x.1.is_loop && !x.1.steps.is_empty()) {
                if let Some(span) = rounds.and_then(|n| c.after(n, f.ty(*p))) {
                    r.learn(*p, c.root, span)
                }
            }
        }
        r
    }

    fn learn(&mut self, p: Val, root: Root, span: Span) {
        let old = match root {
            Root::None => self.counters.entry(p).or_insert(span),
            _ => &mut self.pointers.entry(p).or_insert((root, span)).1,
        };
        *old = (old.0.max(span.0), old.1.min(span.1))
    }

    fn course(&self, f: &Func, s: &Shape, head: Bb, p: Val, place: usize) -> Option<Course> {
        let ty = f.ty(p);
        let mut start: Option<(Root, Span)> = None;
        let mut c = Course { root: Root::None, start: (0, 0), steps: vec![], is_loop: true, always: true };
        let mut steps = vec![];
        for from in &s.before[head.0 as usize] {
            let back = s.dominates(head, *from);
            let edges: Vec<_> = f.block(*from).end.edges().into_iter().filter(|e| e.to == head).collect();
            let checked = checked(f, s, *from, (edges.len() == 1).then_some(head));
            for e in &edges {
                let a = e.args[place];
                if a == p {
                    c.always = false;
                    continue;
                }
                let i = *f.inst(a);
                if let Some(k) = (i.op == Op::Add && i.a[0] == p).then(|| f.con(i.a[1])).flatten() {
                    let facts: Vec<Fact> = checked.iter().filter(|x| x.0 == p).cloned().collect();
                    steps.push((signed(k, ty), facts));
                    c.is_loop &= back;
                    continue;
                }
                let k = Some((Root::None, self.value(f, a, &checked, DEEP))).filter(|x| x.1 != whole(ty));
                let k = k.or_else(|| self.distance(f, a, &checked))?;
                start = match start {
                    None => Some(k),
                    Some((root, s)) if root == k.0 => Some((root, (s.0.min(k.1 .0), s.1.max(k.1 .1)))),
                    _ => return None,
                };
                c.always &= !back
            }
        }
        (c.root, c.start) = start?;
        for (by, facts) in steps {
            let mut with = vec![whole(ty)];
            for (_, _, set) in facts.iter().filter(|x| x.1 == c.root) {
                let set = ordered(set, ty);
                with = with.iter().flat_map(|w| set.iter().map(|x| (w.0.max(x.0), w.1.min(x.1)))).collect();
                with.retain(|x| x.0 <= x.1)
            }
            c.steps.push(Step { by, with })
        }
        Some(c)
    }

    /// Where a pointer can be, counted from its root.
    fn distance(&self, f: &Func, v: Val, checked: &[Fact]) -> Option<(Root, Span)> {
        let a = address(f, v);
        let (root, now) = match a.root {
            Root::Con => return None,
            Root::None => {
                let (root, mut now) = *self.pointers.get(&a.var)?;
                for (_, _, set) in checked.iter().filter(|x| (x.0, x.1) == (a.var, root)) {
                    now = within(now, &ordered(set, f.ty(a.var))).unwrap_or(now)
                }
                (root, now)
            }
            root if a.var == Val::NONE => (root, (0, 0)),
            root => (root, self.value(f, a.var, checked, DEEP)),
        };
        let all = whole(f.word());
        let far = now.0.checked_add(a.off).zip(now.1.checked_add(a.off))?;
        (far.0 > all.0 && far.1 < all.1).then_some((root, far))
    }

    pub fn counters(&self) -> impl Iterator<Item = (Val, Span)> + '_ {
        self.counters.iter().map(|x| (*x.0, *x.1))
    }

    /// The numbers that a value can be in a block.
    pub fn span(&self, f: &Func, s: &Shape, v: Val, b: Bb) -> Option<Span> {
        let ty = f.ty(v);
        if !ty.is_int() || ty == Ty::I1 {
            return None;
        }
        let checked = checked(f, s, b, None);
        Some(self.value(f, v, &checked, DEEP)).filter(|x| *x != whole(ty))
    }

    /// The result of a comparison for all numbers that its sides can be.
    pub fn decide(&self, f: &Func, checked: &[Fact], op: Op, x: Val, y: Val) -> Option<bool> {
        let (x, y) = (self.value(f, x, checked, DEEP), self.value(f, y, checked, DEEP));
        // both orders are the same without negative numbers
        let is_order = matches!(op, Op::Slt | Op::Sle) || x.0 >= 0 && y.0 >= 0;
        let (less, more) = (x.1 < y.0, x.0 > y.1);
        match op {
            Op::Eq | Op::Ne if less || more => Some(op == Op::Ne),
            Op::Ult | Op::Slt if is_order && (less || x.0 >= y.1) => Some(less),
            Op::Ule | Op::Sle if is_order && (more || x.1 <= y.0) => Some(!more),
            _ => None,
        }
    }

    /// The piece of memory that a pointer stays in, and how far from its start it can be in a block.
    pub fn pointer(&self, f: &Func, s: &Shape, v: Val, b: Bb) -> Option<(Root, Span)> {
        self.pointers.get(&v)?;
        self.distance(f, v, &checked(f, s, b, None))
    }

    fn value(&self, f: &Func, v: Val, checked: &[Fact], deep: u32) -> Span {
        let ty = f.ty(v);
        let all = whole(ty);
        let may = bits(f, v);
        let known =
            if may.may() & ty.mask() <= all.1 as u64 { (may.one as i64, (may.may() & ty.mask()) as i64) } else { all };
        let i = *f.inst(v);
        let fits = |x: Option<Span>| x.filter(|x| x.0 <= x.1 && x.0 >= all.0 && x.1 <= all.1);
        let k = (i.op.count() == 2).then(|| f.con(i.a[1])).flatten();
        let of = |v: Val| self.value(f, v, checked, deep - 1);
        let new = match i.op {
            Op::Con(k) => Some((signed(k, ty), signed(k, ty))),
            Op::Param => self.counters.get(&v).copied(),
            _ if deep == 0 => None,
            Op::Add => {
                let (x, y) = (of(i.a[0]), of(i.a[1]));
                fits(x.0.checked_add(y.0).zip(x.1.checked_add(y.1)))
            }
            Op::Sub => {
                let (x, y) = (of(i.a[0]), of(i.a[1]));
                fits(x.0.checked_sub(y.1).zip(x.1.checked_sub(y.0)))
            }
            Op::Mul | Op::Shl if k.is_some() => {
                let k = k.unwrap_or(0);
                let by = if i.op == Op::Mul { Some(signed(k, ty)) } else { (k < 62).then(|| 1 << k) };
                let x = of(i.a[0]);
                by.and_then(|by| {
                    let (p, q) = (x.0.checked_mul(by)?, x.1.checked_mul(by)?);
                    fits(Some((p.min(q), p.max(q))))
                })
            }
            Op::Shr | Op::Sar if k.is_some() => {
                let (x, k) = (of(i.a[0]), k.unwrap_or(0).min(63));
                (x.0 >= 0 || i.op == Op::Sar).then_some((x.0 >> k, x.1 >> k))
            }
            Op::And if k.is_some_and(|k| k <= all.1 as u64) => {
                let (x, k) = (of(i.a[0]), k.unwrap_or(0) as i64);
                Some((0, if x.0 >= 0 { x.1.min(k) } else { k }))
            }
            Op::Sext => Some(of(i.a[0])),
            Op::Zext => Some(of(i.a[0])).filter(|x| x.0 >= 0),
            Op::Trunc if f.ty(i.a[0]).is_int() => fits(Some(of(i.a[0]))),
            Op::Select => {
                let (x, y) = (of(i.a[1]), of(i.a[2]));
                Some((x.0.min(y.0), x.1.max(y.1)))
            }
            Op::Load(m) if !m.hard && m.space == Space::Flat => self.entries(f, i.a[0], ty, checked, deep),
            _ => None,
        };
        let new = new.map_or(known, |x| (x.0.max(known.0), x.1.min(known.1)));
        let mut now = if new.0 <= new.1 { new } else { known };
        for (_, _, set) in checked.iter().filter(|x| (x.0, x.1) == (v, Root::None)) {
            now = within(now, &ordered(set, ty)).unwrap_or(now)
        }
        now
    }

    /// The entries of a table that an index can reach.
    fn entries(&self, f: &Func, at: Val, ty: Ty, checked: &[Fact], deep: u32) -> Option<Span> {
        let set = self.set.filter(|s| !s.fixed.is_empty())?;
        let a = address(f, at);
        if a.var == Val::NONE || !matches!(a.root, Root::Image | Root::Con) {
            return None;
        }
        let (low, high) = self.value(f, a.var, checked, deep - 1);
        // entries follow each other in the distance of the bits that are always 0
        let by = 1i64 << bits(f, a.var).may().trailing_zeros().min(6);
        if high.checked_sub(low)? / by >= MOST_ENTRIES {
            return None;
        }
        let mut span: Option<Span> = None;
        let mut n = low.checked_add(by - 1)? & -by;
        while n <= high {
            let at = a.off.wrapping_add(n) as u64 & f.word().mask();
            let k = signed(number_at(f, set, at, ty)?, ty);
            span = Some(span.map_or((k, k), |s| (s.0.min(k), s.1.max(k))));
            let Some(next) = n.checked_add(by) else { break };
            n = next
        }
        span
    }
}

/// What the branches on the way to a block say about values, or about the way over one of its edges.
pub fn checked(f: &Func, s: &Shape, b: Bb, edge: Option<Bb>) -> Vec<Fact> {
    let mut all = vec![];
    let mut see = |from: Bb, to: Bb| {
        if let End::If(c, x, y) = &f.block(from).end {
            if x.to != y.to && (x.to == to || y.to == to) {
                holds(f, *c, x.to == to, 4, &mut all)
            }
        }
    };
    if let Some(to) = edge {
        see(b, to)
    }
    let mut now = b;
    for _ in 0..UP {
        let over = s.over[now.0 as usize];
        if over == now {
            break;
        }
        if s.before[now.0 as usize][..] == [over] {
            see(over, now)
        }
        now = over
    }
    all
}

fn holds(f: &Func, c: Val, on: bool, deep: u32, all: &mut Vec<Fact>) {
    let i = f.inst(c);
    let side = |set: Set, ty: Ty| if on { set } else { others(&set, ty.mask()) };
    match i.op {
        Op::Not => holds(f, i.a[0], !on, deep, all),
        Op::And | Op::Or if deep > 0 && on == (i.op == Op::And) => {
            holds(f, i.a[0], on, deep - 1, all);
            holds(f, i.a[1], on, deep - 1, all)
        }
        _ => {
            if let Some((v, set)) = compared(f, c) {
                all.push((v, Root::None, side(set, f.ty(v))))
            } else if let Some((v, root, set)) = ends(f, i) {
                all.push((v, root, side(set, f.ty(v))))
            }
        }
    }
}

/// A pointer that is compared with a fixed place, and the distances from the root of that place with
/// which the comparison holds.
fn ends(f: &Func, i: &Inst) -> Option<Fact> {
    if !matches!(i.op, Op::Eq | Op::Ne | Op::Ult | Op::Ule) || f.ty(i.a[0]) != f.word() {
        return None;
    }
    let (x, y) = (address(f, i.a[0]), address(f, i.a[1]));
    let fixed = |a: &Addr| a.var == Val::NONE && !matches!(a.root, Root::None | Root::Con);
    let left = fixed(&y);
    let (p, end) = if left { (x, y) } else { (y, x) };
    if !fixed(&end) || p.root != Root::None {
        return None;
    }
    let ty = f.word();
    let (all, k) = (whole(ty), end.off.checked_sub(p.off)?);
    // no piece of memory goes over the end of the numbers, so the order is that of the distances
    let span = match (i.op, left) {
        (Op::Ult, true) => (all.0, k.checked_sub(1)?),
        (Op::Ule, true) => (all.0, k),
        (Op::Ult, false) => (k.checked_add(1)?, all.1),
        (Op::Ule, false) => (k, all.1),
        _ => (k, k),
    };
    if span.0 < all.0 || span.1 > all.1 {
        return None;
    }
    let at = |n: i64| n as u64 & ty.mask();
    let set = match span {
        (a, b) if a >= 0 || b < 0 => vec![(at(a), at(b))],
        (a, b) => vec![(0, at(b)), (at(a), ty.mask())],
    };
    Some((p.var, end.root, if i.op == Op::Ne { others(&set, ty.mask()) } else { set }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{plain, simplify};
    use pretend_ssa::eval::{run, word};
    use pretend_ssa::random::{same, Around};
    use pretend_ssa::{check::check, text};

    fn parsed(bits: u32, body: &str) -> Func {
        let abi = if bits == 32 {
            "abi (rcx: i32, stack+4: i32) -> (rax: i32) keeps e8 0"
        } else {
            "abi (rcx: i32) -> (rax: i32) keeps f0e8 ffc0"
        };
        text::parse(&format!("func 0x401000 {bits} f\n{abi}\n{body}")).unwrap()
    }

    /// The place that a pointer of a loop reaches, whatever the condition at its end looks like.
    #[test]
    fn pointers_stay_inside() {
        let own = |a: i64, b: i64| Some((Root::Stack, (a, b)));
        for (by, end, ways, want) in [
            (1, "v6: i1 = eq v4 v2", "b2() b1(v4)", own(-0x26, -0x15)),
            (3, "v6: i1 = eq v4 v2", "b2() b1(v4)", own(-0x26, -0x17)),
            // steps of 4 never meet the end
            (4, "v6: i1 = eq v4 v2", "b2() b1(v4)", None),
            (4, "v6: i1 = ult v4 v2", "b1(v4) b2()", own(-0x26, -0x16)),
            (1, "v5: i64 = sub v2 v3\n  v9: i64 = con 0x1\n  v6: i1 = eq v5 v9", "b2() b1(v4)", own(-0x26, -0x15)),
            (1, "v6: i1 = ult v4 v2", "b1(v4) b2()", own(-0x26, -0x15)),
            (1, "v6: i1 = ule v2 v3", "b2() b1(v4)", own(-0x26, -0x14)),
            // it goes past the end without meeting it
            (1, "v5: i64 = con 0x7\n  v9: i64 = add v3 v5\n  v6: i1 = eq v9 v1", "b2() b1(v4)", None),
            (1, "v5: i64 = zext v0\n  v6: i1 = eq v4 v5", "b2() b1(v4)", None),
        ] {
            let mut f = parsed(
                64,
                &format!(
                    "b0(v0: i32)\n  v1: i64 = stack -0x26\n  v2: i64 = stack -0x14\n  jump b1(v1)
b1(v3: i64)\n  v7: i64 = con {by}\n  v8: i8 = load v3\n  v4: i64 = add v3 v7\n  {end}\n  if v6 {ways}
b2()\n  ret v0\n"
                ),
            );
            plain::run(&mut f, &Settings::default());
            let s = Shape::of(&f);
            let got = Ranges::of(&f, &s, None).pointers.values().next().copied();
            assert_eq!(got, want, "{}", text::print(&f))
        }
    }

    /// Runs loops of every kind and compares the numbers that the counter gets with the range.
    #[test]
    fn counters_stay_inside() {
        let (mut found, mut exact) = (0, 0);
        for (start, by) in [(0i64, 1i64), (2, 1), (0, 4), (20, -1), (19, -3), (-8, 2), (120, 1), (3, 5), (0, 0)] {
            for op in ["ult", "ule", "slt", "sle", "eq", "ne"] {
                for k in [0u64, 1, 4, 16, 19, 20, 100, 127, 128, 240, 255] {
                    for (add, on) in
                        [(0u64, true), (by as u64 & 255, true), (0x81, true), (0, false), (by as u64 & 255, false)]
                    {
                        let ways = if on { "b1(v4) b2()" } else { "b2() b1(v4)" };
                        let f = parsed(
                            64,
                            &format!(
                                "b0(v0: i32)
  v1: i8 = con {:#x}
  jump b1(v1)
b1(v2: i8)
  v3: i8 = con {:#x}
  v4: i8 = add v2 v3
  v5: i8 = con {add:#x}
  v6: i8 = add v2 v5
  v7: i8 = con {k:#x}
  v8: i1 = {op} v6 v7
  if v8 {ways}
b2()
  ret v0
",
                                start as u64 & 255,
                                by as u64 & 255
                            ),
                        );
                        let s = Shape::of(&f);
                        let Some(span) = Ranges::of(&f, &s, None).counters.get(&Val(2)).copied() else { continue };
                        found += 1;
                        let holds = |x: i64| {
                            let (x, n) = ((x as u64).wrapping_add(add) & 255, k);
                            let (i, m) = (x as u8 as i8, n as u8 as i8);
                            on == match op {
                                "ult" => x < n,
                                "ule" => x <= n,
                                "slt" => i < m,
                                "sle" => i <= m,
                                "eq" => x == n,
                                _ => x != n,
                            }
                        };
                        let (mut x, mut low, mut high) = (start, start, start);
                        for _ in 0..600 {
                            if !holds(x) {
                                break;
                            }
                            x = (x + by) as i8 as i64;
                            (low, high) = (low.min(x), high.max(x))
                        }
                        assert!(
                            span.0 <= low && high <= span.1,
                            "{start} {by} {op} {k} {add} {on}: {span:?}, but {low} {high}"
                        );
                        exact += (span == (low, high)) as usize
                    }
                }
            }
        }
        assert!(found > 1500 && exact * 10 > found * 9, "{found} {exact}")
    }

    fn with_word(body: &str) -> Func {
        text::parse(&format!("func 0x401000 64 f\nabi (rcx: i64) -> (rax: i32) keeps f0e8 ffc0\n{body}")).unwrap()
    }

    /// The lowest number has no opposite of the same size.
    #[test]
    fn counters_down_to_the_lowest_number() {
        for (first, goes, want) in [("v0", "slt v5 v4", 4), ("v13", "ne v4 v9", i64::MIN + 2)] {
            let f = with_word(&format!(
                "b0(v0: i64)
  v1: i64 = con 0x5
  v2: i1 = slt v0 v1
  v3: i32 = con 0x2
  v13: i64 = con 0x8000000000000002
  if v2 b1({first}) b3(v3)
b1(v4: i64)
  v5: i64 = con 0x0
  v6: i64 = con 0xffffffffffffffff
  v7: i64 = add v4 v6
  v9: i64 = con 0x8000000000000000
  v8: i1 = {goes}
  if v8 b1(v7) b2()
b2()
  v10: i1 = eq v4 v9
  v11: i32 = zext v10
  jump b3(v11)
b3(v12: i32)
  ret v12
"
            ));
            let got = Ranges::of(&f, &Shape::of(&f), None).counters.get(&Val(4)).copied();
            assert_eq!(got, Some((i64::MIN, want)), "{goes}");
            let mut g = f.clone();
            simplify(&mut g, &Settings::default()).unwrap();
            for x in [i64::MIN, i64::MIN + 1, -1, 0, 3, 5, i64::MAX] {
                let run = |f: &Func| run(f, &[word(x as u64)], &mut Around::new(0, 64), 1000);
                assert_eq!(run(&f), run(&g), "{goes} {x:#x}\n{}", text::print(&g))
            }
        }
    }

    /// The index can be the highest number, after which there is none.
    #[test]
    fn entries_up_to_the_highest_index() {
        let f = with_word(
            "b0(v0: i64)
  v1: i64 = con 0x7ffffffffffffffb
  v2: i1 = slt v1 v0
  v3: i32 = con 0x0
  if v2 b1() b2(v3)
b1()
  v4: i64 = image 0x8000000000402004
  v5: i64 = add v4 v0
  v6: i8 = load v5
  v7: i32 = zext v6
  jump b2(v7)
b2(v8: i32)
  ret v8
",
        );
        let set = Settings { fixed: vec![(0x402000, vec![3, 1, 7, 5])], ..Settings::default() };
        let s = Shape::of(&f);
        assert_eq!(Ranges::of(&f, &s, Some(&set)).span(&f, &s, Val(6), Bb(1)), Some((1, 7)))
    }

    /// The bytes that a loop writes end below the arguments, so nothing else can be read there.
    #[test]
    fn places_of_a_counter() {
        let f = parsed(
            32,
            "b0(v0: i32, v1: i32)
  v2: i32 = stack -0x40
  v3: i32 = store v2 v0
  v4: i32 = stack -0x15
  v5: i8 = trunc v0
  v6: i32 = stack -0x13
  v7: i8 = store v6 v5
  v8: i32 = con 0x2
  jump b1(v8)
b1(v9: i32)
  v10: i32 = add v4 v9
  v11: i8 = load v10
  v12: i32 = stack -0x14
  v13: i32 = add v12 v9
  v14: i8 = load v13
  v15: i8 = xor v11 v14
  v16: i8 = store v13 v15
  v17: i32 = con 0x80000001
  v18: i32 = add v9 v17
  v19: i32 = con 0x80000014
  v20: i1 = ult v18 v19
  v21: i32 = con 0x1
  v22: i32 = add v9 v21
  if v20 b1(v22) b2()
b2()
  v23: i32 = stack 0x4
  v24: i32 = load v23
  v25: i8 = load v24
  v26: i32 = zext v25
  ret v26
",
        );
        let mut g = f.clone();
        simplify(&mut g, &Settings::default()).unwrap();
        assert_eq!(check(&g), Vec::<String>::new());
        assert!((0..20).all(|i| same(&f, &g, i).is_ok()));
        let t = text::print(&g);
        assert!(!t.contains("store"), "{t}")
    }

    fn result(body: &str, set: &Settings) -> String {
        let f = parsed(64, body);
        let mut g = f.clone();
        simplify(&mut g, set).unwrap();
        assert_eq!(check(&g), Vec::<String>::new());
        assert!((0..20).all(|i| same(&f, &g, i).is_ok()));
        text::print(&g)
    }

    /// A loop reads the first 20 bytes of the frame, what is stored above them goes.
    #[test]
    fn stores_above_a_counter() {
        let t = result(
            "b0(v0: i32)
  v1: i64 = stack -0x28
  v2: i32 = store v1 v0
  v3: i64 = stack -0x10
  v4: i64 = store v3 v1
  v5: i64 = con 0x0
  jump b1(v5, v0)
b1(v6: i64, v7: i32)
  v8: i64 = add v1 v6
  v9: i32 = load v8
  v10: i32 = add v7 v9
  v11: i32 = store v8 v10
  v12: i64 = con 0x4
  v13: i64 = add v6 v12
  v14: i64 = con 0x14
  v15: i1 = slt v13 v14
  if v15 b1(v13, v10) b2()
b2()
  ret v10
",
            &Settings::default(),
        );
        assert!(!t.contains("stack -0x10"), "{t}")
    }

    /// The entries of a table say how far an index goes, but only if the table is what is read.
    #[test]
    fn index_from_a_table() {
        let table: Vec<u8> = [3u32, 0, 7, 5].iter().flat_map(|k| k.to_le_bytes()).collect();
        let set = Settings { fixed: vec![(0x402000, table)], ..Settings::default() };
        for (from, goes) in [("load", true), ("load.fs", false)] {
            let t = result(
                &format!(
                    "b0(v0: i32)
  v1: i64 = stack -0x10
  v2: i32 = store v1 v0
  v3: i64 = stack -0x20
  v4: i32 = store v3 v0
  v5: i32 = con 0x3
  v6: i32 = and v0 v5
  v7: i64 = zext v6
  v8: i64 = con 0x2
  v9: i64 = shl v7 v8
  v10: i64 = image 0x402000
  v11: i64 = add v10 v9
  v12: i32 = {from} v11
  v13: i64 = zext v12
  v14: i64 = add v3 v13
  v15: i8 = load v14
  v16: i32 = zext v15
  ret v16
"
                ),
                &set,
            );
            assert_eq!(t.contains("stack -0x10"), !goes, "{t}")
        }
    }

    /// The signed form has the numbers that were written, whatever the comparison is.
    #[test]
    fn signed_comparisons() {
        for (op, add, k, want) in [
            ("ult", 0x80000001u32, 0x80000014u32, "slt"),
            ("ule", 0x7ffffff0, 0x80000014, "slt"),
            ("slt", 0x80000005, 0x80000009, "ult"),
        ] {
            let body = format!(
                "b0(v0: i32)
  v1: i32 = con {add:#x}
  v2: i32 = add v0 v1
  v3: i32 = con {k:#x}
  v4: i1 = {op} v2 v3
  v5: i32 = zext v4
  ret v5
"
            );
            let t = result(&body, &Settings::default());
            assert!(t.contains(want) && !t.contains("0x8000"), "{op}: {t}")
        }
    }

    /// One counter ends the loop, the other one is the index.
    #[test]
    fn counters_side_by_side() {
        for (by, ends, goes) in [("0xffffffff", "0x0", true), ("0xffffffff", "0xfffffff0", false)] {
            let t = result(
                &format!(
                    "b0(v0: i32)
  v1: i64 = stack -0x28
  v2: i32 = store v1 v0
  v3: i64 = stack -0x10
  v4: i32 = store v3 v0
  v5: i64 = con 0x0
  v6: i32 = con 0x4
  jump b1(v5, v0, v6)
b1(v7: i64, v8: i32, v9: i32)
  v10: i64 = add v1 v7
  v11: i32 = load v10
  v12: i32 = xor v8 v11
  v13: i64 = con 0x4
  v14: i64 = add v7 v13
  v15: i32 = con {by}
  v16: i32 = add v9 v15
  v17: i32 = con {ends}
  v18: i1 = ne v16 v17
  if v18 b1(v14, v12, v16) b2()
b2()
  ret v12
"
                ),
                &Settings::default(),
            );
            assert_eq!(t.contains("stack -0x10"), !goes, "{t}")
        }
    }
}
