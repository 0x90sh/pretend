//! Nested statements in the form that a person would have chosen: conditions the short way round,
//! loops with a test, counters in their loop, and no labels without a jump.

use crate::ex::{Arena, Show, B, E, X};
use crate::kind::{common, promoted, INT, T};
use crate::tree::{lists_of, parts_mut, parts_of, Item, List, Loop, Tree, What};
use std::collections::HashMap;

/// Longer lists stay where they are until the next round, so that nothing is moved too often.
const SHORT: usize = 64;
/// How far a label is looked for.
const NEAR: usize = 400;
/// How far the start of a counter may be from its loop, and its step from the end.
const BACK: usize = 12;
/// How many statements of a loop are searched for uses of a variable.
const SEARCHED: usize = 4000;
/// Smaller constants say more than the variable that has the same value.
const LARGE: u128 = 0x10000;
const ROUNDS: usize = 4;

#[derive(Clone, Copy, Default)]
struct Flags {
    /// The end is never reached.
    leaves: bool,
    /// Has a `break` or `continue` for the statement around it.
    breaks: bool,
    again: bool,
}

struct Cleaner<'a> {
    x: &'a mut Arena,
    /// Types of the variables.
    types: &'a [T],
    lists: Vec<Vec<Item>>,
    flags: Vec<Flags>,
    jumps: HashMap<u32, u32>,
    /// How often every variable was read at the start of the round.
    reads: Vec<u32>,
}

pub fn clean(t: &mut Tree, x: &mut Arena, types: &[T]) {
    let lists = std::mem::take(&mut t.lists);
    let mut c = Cleaner { x, types, lists, flags: vec![], jumps: HashMap::new(), reads: vec![] };
    for _ in 0..ROUNDS {
        let order = c.flatten();
        c.count_jumps(&order);
        c.count_reads();
        c.flags = vec![Flags::default(); c.lists.len()];
        for l in order.iter().rev() {
            c.simplify(*l)
        }
        c.count_reads();
        c.drop_unread()
    }
    let order = c.flatten();
    c.count_reads();
    for l in order {
        for i in 0..c.lists[l as usize].len() {
            c.scale(l, i)
        }
    }
    if matches!(c.lists[0].last().map(|i| &i.what), Some(What::Return(l)) if l.is_empty()) {
        c.lists[0].pop();
    }
    t.lists = c.lists
}

impl Cleaner<'_> {
    /// Puts lists that are part of others in their place. Returns all lists, outer ones first.
    fn flatten(&mut self) -> Vec<List> {
        let mut order = vec![0];
        let mut i = 0;
        while let Some(l) = order.get(i).copied() {
            i += 1;
            let mut out = vec![];
            let mut work = vec![std::mem::take(&mut self.lists[l as usize]).into_iter()];
            while let Some(top) = work.last_mut() {
                let Some(item) = top.next() else {
                    work.pop();
                    continue;
                };
                match item.what {
                    What::Flat(l) => work.push(std::mem::take(&mut self.lists[l as usize]).into_iter()),
                    what => {
                        order.extend(lists_of(&what));
                        out.push(Item { what, from: item.from })
                    }
                }
            }
            self.lists[l as usize] = out
        }
        order
    }

    fn count_jumps(&mut self, order: &[List]) {
        self.jumps.clear();
        for i in order.iter().flat_map(|l| &self.lists[*l as usize]) {
            if let What::Goto(l) = i.what {
                *self.jumps.entry(l).or_default() += 1
            }
        }
    }

    fn count_reads(&mut self) {
        let mut reads = vec![0; self.types.len()];
        for i in self.lists.iter().flatten() {
            for e in parts_of(&i.what) {
                self.x.vars(e, &mut |v| reads[v as usize] += 1)
            }
        }
        self.reads = reads
    }

    fn is_needed(&self, label: u32) -> bool {
        self.jumps.get(&label).is_some_and(|n| *n > 0)
    }

    /// Something that is never reached is left out.
    fn forget(&mut self, item: Item) {
        let mut work = vec![item.what];
        while let Some(w) = work.pop() {
            if let What::Goto(l) = w {
                self.jumps.entry(l).and_modify(|n| *n = n.saturating_sub(1));
            }
            for l in lists_of(&w) {
                work.extend(std::mem::take(&mut self.lists[l as usize]).into_iter().map(|i| i.what))
            }
        }
    }

    /// A label inside means that a jump can still come from somewhere else.
    fn has_label(&self, w: &What) -> bool {
        let mut work = vec![w];
        while let Some(w) = work.pop() {
            if matches!(w, What::Label(l) if self.is_needed(*l)) {
                return true;
            }
            work.extend(lists_of(w).into_iter().flat_map(|l| &self.lists[l as usize]).map(|i| &i.what))
        }
        false
    }

    fn flags_of(&self, w: &What) -> Flags {
        let of = |l: List| self.flags[l as usize];
        match w {
            What::Return(_) | What::Goto(_) | What::Stop | What::Lost(_) => Flags { leaves: true, ..Flags::default() },
            What::Break => Flags { leaves: true, breaks: true, again: false },
            What::Continue => Flags { leaves: true, breaks: false, again: true },
            What::If(_, a, b) => {
                let (a, b) = (of(*a), of(*b));
                Flags { leaves: a.leaves && b.leaves, breaks: a.breaks || b.breaks, again: a.again || b.again }
            }
            What::Loop(l) => Flags { leaves: l.test.is_none() && !of(l.body).breaks, ..Flags::default() },
            What::Switch(_, all) => Flags { again: all.iter().any(|c| of(c.body).again), ..Flags::default() },
            What::Flat(l) => of(*l),
            _ => Flags::default(),
        }
    }

    fn simplify(&mut self, l: List) {
        let mut out: Vec<Item> = vec![];
        // what is left to do, the next item last
        let mut left = std::mem::take(&mut self.lists[l as usize]);
        left.reverse();
        let mut dead = false;
        while let Some(item) = left.pop() {
            match &item.what {
                What::Label(n) if !self.is_needed(*n) => continue,
                What::Label(n) => {
                    self.fall_to(&mut out, *n);
                    dead = false;
                    continue;
                }
                w if dead && !self.has_label(w) => {
                    self.forget(item);
                    continue;
                }
                _ => {}
            }
            let from = item.from;
            match item.what {
                What::If(c, yes, no) => self.choice(c, yes, no, from, &mut out, &mut left),
                What::Loop(l) => self.round(l, from, &mut out),
                What::Return(l) => {
                    let l = self.returned(l, &mut out);
                    let same = |x: &Arena, i: &Item| match &i.what {
                        What::Return(a) => a.len() == l.len() && a.iter().zip(&l).all(|(a, b)| x.same(*a, *b)),
                        _ => false,
                    };
                    self.strip(&mut out, &same);
                    self.last_choice(l, from, &mut out)
                }
                What::Set(v, e) => {
                    let e = self.known_as(e, &out);
                    out.push(Item { what: What::Set(v, e), from })
                }
                What::Switch(e, all) => {
                    let mut all = all;
                    if let Some(c) = all.last() {
                        // nothing comes after the last case
                        if matches!(self.lists[c.body as usize][..], [Item { what: What::Break, .. }])
                            && c.values.is_empty()
                        {
                            all.pop();
                        }
                    }
                    out.push(Item { what: What::Switch(e, all), from })
                }
                what => out.push(Item { what, from }),
            }
            dead = out.last().is_some_and(|i| self.flags_of(&i.what).leaves)
        }
        let mut f = Flags::default();
        for i in &out {
            let o = self.flags_of(&i.what);
            f = Flags { leaves: o.leaves, breaks: f.breaks || o.breaks, again: f.again || o.again }
        }
        self.flags[l as usize] = f;
        self.lists[l as usize] = out
    }

    /// Jumps to a label that comes next are not needed, and without others the label is not either.
    fn fall_to(&mut self, out: &mut Vec<Item>, label: u32) {
        let is = |_: &Arena, i: &Item| matches!(i.what, What::Goto(l) if l == label);
        let removed = self.strip(out, &is);
        let n = self.jumps.entry(label).or_default();
        *n = n.saturating_sub(removed);
        if *n > 0 {
            out.push(Item { what: What::Label(label), from: 0 })
        }
    }

    /// Removes a jump at every end of a list.
    fn strip(&mut self, out: &mut Vec<Item>, is: &dyn Fn(&Arena, &Item) -> bool) -> u32 {
        let mut n = 0;
        if out.last().is_some_and(|i| is(self.x, i)) {
            out.pop();
            n += 1
        }
        let mut work: Vec<List> = out.last().map_or(vec![], |i| match &i.what {
            What::If(_, a, b) => vec![*a, *b],
            _ => vec![],
        });
        let mut seen = vec![];
        while let Some(l) = work.pop() {
            let list = &mut self.lists[l as usize];
            if list.last().is_some_and(|i| is(self.x, i)) {
                list.pop();
                n += 1
            }
            if let Some(What::If(_, a, b)) = list.last().map(|i| &i.what) {
                work.extend([*a, *b])
            }
            seen.push(l)
        }
        if n > 0 {
            for l in seen.into_iter().rev() {
                let mut f = Flags::default();
                for i in &self.lists[l as usize] {
                    let o = self.flags_of(&i.what);
                    f = Flags { leaves: o.leaves, breaks: f.breaks || o.breaks, again: f.again || o.again }
                }
                self.flags[l as usize] = f
            }
        }
        n
    }

    fn is_empty(&self, l: List) -> bool {
        self.lists[l as usize].is_empty()
    }

    /// Continues with the statements of another list.
    fn splice(&mut self, l: List, left: &mut Vec<Item>) {
        if self.lists[l as usize].len() <= SHORT {
            let all = std::mem::take(&mut self.lists[l as usize]);
            left.extend(all.into_iter().rev())
        } else {
            left.push(Item { what: What::Flat(l), from: 0 })
        }
    }

    fn choice(&mut self, c: E, yes: List, no: List, from: u64, out: &mut Vec<Item>, left: &mut Vec<Item>) {
        let (mut c, mut yes, mut no) = (c, yes, no);
        if self.is_empty(yes) {
            if self.is_empty(no) {
                if self.x.does(c) {
                    out.push(Item { what: What::Do(c), from })
                }
                return;
            }
            c = self.x.negated(c);
            (yes, no) = (no, yes)
        }
        if self.is_empty(no) {
            self.over_jump(yes, no, left)
        }
        let (p, q) = (self.flags[yes as usize], self.flags[no as usize]);
        let short = |g: &Self, l: List| g.lists[l as usize].len();
        if !self.is_empty(no) && q.leaves && (!p.leaves || short(self, no) < short(self, yes)) {
            c = self.x.negated(c);
            (yes, no) = (no, yes)
        }
        if !self.is_empty(no) && self.flags[yes as usize].leaves {
            self.splice(no, left);
            no = self.new_list()
        }
        // one condition inside of the other
        if let (true, [Item { what: What::If(d, x, y), .. }]) = (self.is_empty(no), &self.lists[yes as usize][..]) {
            if self.is_empty(*y) {
                let e = self.x.bin(B::Both, c, *d, INT);
                return out.push(Item { what: What::If(e, *x, *y), from });
            }
        }
        if let Some((v, a, b)) = self.two_values(yes, no) {
            let t = common(self.x.t(a), self.x.t(b));
            let t = if self.x.t(a) == self.x.t(b) { self.x.t(a) } else { t };
            let e = self.x.add(X::If(c, a, b), t);
            return out.push(Item { what: What::Set(v, e), from });
        }
        if let (X::Un('!', d), false) = (self.x.x(c).clone(), self.is_empty(no)) {
            c = d;
            (yes, no) = (no, yes)
        }
        self.name_known(c, yes);
        self.guarded(c, yes);
        out.push(Item { what: What::If(c, yes, no), from })
    }

    fn new_list(&mut self) -> List {
        self.lists.push(vec![]);
        self.flags.push(Flags::default());
        self.lists.len() as u32 - 1
    }

    /// `if (c) { a; goto x; } b; x:` has `b` in the other branch.
    fn over_jump(&mut self, yes: List, no: List, left: &mut Vec<Item>) {
        let Some(What::Goto(label)) = self.lists[yes as usize].last().map(|i| &i.what) else { return };
        let label = *label;
        let found = left.iter().rev().take(NEAR).position(|i| matches!(i.what, What::Label(l) if l == label));
        let Some(n) = found.filter(|n| *n > 0) else { return };
        let mut all = left.split_off(left.len() - n);
        all.reverse();
        self.lists[yes as usize].pop();
        self.jumps.entry(label).and_modify(|n| *n = n.saturating_sub(1));
        self.lists[no as usize] = all;
        // the end is the label in both
        for l in [yes, no] {
            let last = self.lists[l as usize].last().map(|i| self.flags_of(&i.what));
            let all: Vec<Flags> = self.lists[l as usize].iter().map(|i| self.flags_of(&i.what)).collect();
            self.flags[l as usize] = Flags {
                leaves: last.is_some_and(|f| f.leaves),
                breaks: all.iter().any(|f| f.breaks),
                again: all.iter().any(|f| f.again),
            }
        }
    }

    /// Both branches only set the same variable.
    fn two_values(&self, yes: List, no: List) -> Option<(u32, E, E)> {
        let one = |l: List| match &self.lists[l as usize][..] {
            [Item { what: What::Set(v, e), .. }] if self.x.size(*e) < 8 => Some((*v, *e)),
            _ => None,
        };
        let ((v, a), (w, b)) = (one(yes)?, one(no)?);
        if v != w || matches!(self.x.x(a), X::If(..)) || matches!(self.x.x(b), X::If(..)) {
            return None;
        }
        let (s, t, own) = (self.x.t(a), self.x.t(b), *self.types.get(v as usize)?);
        // a common type must not change the numbers
        let good = match (common(s, t), own) {
            _ if s == t => true,
            (T::Int(b, _), T::Int(o, _)) => s.is_number() && t.is_number() && o <= b,
            _ => false,
        };
        good.then_some((v, a, b))
    }

    /// Values that are set only to be returned.
    fn returned(&mut self, l: Vec<E>, out: &mut Vec<Item>) -> Vec<E> {
        let mut l = l;
        while let Some(What::Set(v, e)) = out.last().map(|i| &i.what) {
            let (v, e) = (*v, *e);
            let mut n = 0;
            l.iter().for_each(|r| self.x.vars(*r, &mut |w| n += (w == v) as u32));
            let place = l.iter().position(|r| *self.x.x(*r) == X::Var(v));
            match (n, place) {
                (0, _) if !self.x.does(e) => {}
                (1, Some(i)) if l.len() == 1 || self.may_wait(e, &l) => l[i] = self.as_type(e, v),
                _ => break,
            }
            out.pop();
        }
        l
    }

    /// Whether an expression has the same value if it is evaluated next to others.
    fn may_wait(&self, e: E, others: &[E]) -> bool {
        !self.x.does(e) && (self.x.is_plain(e) || !others.iter().any(|o| self.x.does(*o)))
    }

    /// The value that a variable has after it was set to an expression.
    fn as_type(&mut self, e: E, v: u32) -> E {
        let (own, t) = (self.x.t(e), self.types[v as usize]);
        let fits = self.x.number(e).is_some_and(|n| holds(t, n));
        if own == t || fits || !matches!(t, T::Int(..) | T::Ptr(_)) {
            e
        } else {
            self.x.add(X::Cast(e), t)
        }
    }

    /// `if (c) return true; return false;` returns the condition.
    fn last_choice(&mut self, l: Vec<E>, from: u64, out: &mut Vec<Item>) {
        let truth = |g: &Self, e: E| match g.x.x(e) {
            X::Word(w) => [("true", true), ("false", false)].iter().find(|x| x.0 == &**w).map(|x| x.1),
            X::Num(n @ (0 | 1), _) => Some(*n == 1),
            _ => None,
        };
        if let (Some(What::If(c, yes, no)), [b]) = (out.last().map(|i| &i.what), &l[..]) {
            if let ([Item { what: What::Return(a), .. }], true) = (&self.lists[*yes as usize][..], self.is_empty(*no)) {
                let both = (a.first().and_then(|a| truth(self, *a)), truth(self, *b));
                if let ((Some(p), Some(q)), true) = (both, self.is_truth(*c)) {
                    if p != q {
                        let mut c = if p { *c } else { self.x.negated(*c) };
                        // the opposite of `!(x & 8)` is not always 0 or 1
                        if !self.is_truth(c) {
                            let zero = self.x.num(0, Show::Auto);
                            c = self.x.bin(B::Ne, c, zero, INT)
                        }
                        out.pop();
                        return out.push(Item { what: What::Return(vec![c]), from });
                    }
                }
            }
        }
        // the branch that goes on is not nested in the one that is done
        if let Some(What::If(c, yes, no)) = out.last().map(|i| &i.what) {
            let (c, yes) = (*c, *yes);
            if self.is_empty(*no) && self.flags[yes as usize].leaves && self.lists[yes as usize].len() > 1 {
                let c = self.x.negated(c);
                let first = self.new_list();
                self.lists[first as usize].push(Item { what: What::Return(l), from });
                self.flags[first as usize].leaves = true;
                let no = self.new_list();
                let from = out.pop().map_or(from, |i| i.from);
                out.push(Item { what: What::If(c, first, no), from });
                if self.lists[yes as usize].len() <= SHORT {
                    out.append(&mut self.lists[yes as usize])
                } else {
                    out.push(Item { what: What::Flat(yes), from })
                }
                return;
            }
        }
        out.push(Item { what: What::Return(l), from })
    }

    /// The expression is 0 or 1.
    fn is_truth(&self, e: E) -> bool {
        match self.x.x(e) {
            X::Un('!', _) => true,
            X::Bin(b, ..) => b.is_compare() || matches!(b, B::Both | B::Either),
            _ => self.x.t(e) == T::Bool,
        }
    }

    fn round(&mut self, l: Loop, from: u64, out: &mut Vec<Item>) {
        let mut l = l;
        let mut body = std::mem::take(&mut self.lists[l.body as usize]);
        self.strip(&mut body, &|_, i| matches!(i.what, What::Continue));
        let test = |g: &Self, i: Option<&Item>| match i.map(|i| &i.what) {
            Some(What::If(c, yes, no)) if g.is_empty(*no) => {
                matches!(g.lists[*yes as usize][..], [Item { what: What::Break, .. }]).then_some(*c)
            }
            _ => None,
        };
        if l.test.is_none() {
            let again = body.iter().any(|i| self.flags_of(&i.what).again);
            if let Some(c) = test(self, body.first()) {
                l.test = Some(self.x.negated(c));
                body.remove(0);
            } else if let Some(c) = test(self, body.last()).filter(|_| !again) {
                (l.test, l.last) = (Some(self.x.negated(c)), true);
                body.pop();
            }
        }
        let mut behind = vec![];
        if l.test.is_none() {
            behind = self.leave_first(&mut body)
        }
        if let (None, Some((at, c))) = (l.test, self.only_exit(&body)) {
            let last = at > 0;
            if let What::If(_, yes, _) = body.remove(at).what {
                let mut own = std::mem::take(&mut self.lists[yes as usize]);
                own.pop();
                behind.extend(own)
            }
            (l.test, l.last) = (Some(self.x.negated(c)), last)
        }
        self.lists[l.body as usize] = body;
        self.body_flags(l.body);
        if l.test.is_none() {
            self.rotated(&mut l, out)
        }
        if l.step.is_none() {
            self.counter(&mut l, out)
        }
        out.push(Item { what: What::Loop(l), from });
        out.extend(behind)
    }

    /// What is done right before the only `break` can come after the loop.
    fn leave_first(&mut self, body: &mut [Item]) -> Vec<Item> {
        if self.breaks_in(body).0 != 1 {
            return vec![];
        }
        for i in body {
            if let What::If(_, yes, _) = i.what {
                let list = &mut self.lists[yes as usize];
                let again = self.flags[yes as usize].again;
                if !again && list.len() > 1 && matches!(list.last().map(|i| &i.what), Some(What::Break)) {
                    let end = list.len() - 1;
                    let own = list.drain(..end).collect();
                    self.body_flags(yes);
                    return own;
                }
            }
        }
        vec![]
    }

    /// How often a loop is left, and whether something goes back to its start.
    fn breaks_in(&self, body: &[Item]) -> (u32, bool) {
        let (mut breaks, mut again) = (0, false);
        let mut work: Vec<&What> = body.iter().map(|i| &i.what).collect();
        while let Some(w) = work.pop() {
            match w {
                What::Break => breaks += 1,
                What::Continue => again = true,
                What::Loop(_) => {}
                // a `break` inside is one of the switch
                What::Switch(_, all) => again |= all.iter().any(|c| self.flags[c.body as usize].again),
                w => work.extend(lists_of(w).into_iter().flat_map(|l| &self.lists[l as usize]).map(|i| &i.what)),
            }
        }
        (breaks, again)
    }

    /// The first or last statement of a loop with its only `break`, behind other statements that
    /// can come after the loop as well.
    fn only_exit(&self, body: &[Item]) -> Option<(usize, E)> {
        let (breaks, again) = self.breaks_in(body);
        let last = body.len().checked_sub(1).filter(|_| !again);
        [Some(0), last].into_iter().flatten().filter(|_| breaks == 1).find_map(|at| match &body.get(at)?.what {
            What::If(c, yes, no) if self.is_empty(*no) => {
                let ends = matches!(self.lists[*yes as usize].last().map(|i| &i.what), Some(What::Break));
                (ends && !self.flags[*yes as usize].again).then_some((at, *c))
            }
            _ => None,
        })
    }

    fn body_flags(&mut self, l: List) {
        let all: Vec<Flags> = self.lists[l as usize].iter().map(|i| self.flags_of(&i.what)).collect();
        self.flags[l as usize] = Flags {
            leaves: all.last().is_some_and(|f| f.leaves),
            breaks: all.iter().any(|f| f.breaks),
            again: all.iter().any(|f| f.again),
        }
    }

    /// Moves the start and the step of a counter into the head of its loop.
    fn counter(&mut self, l: &mut Loop, out: &mut Vec<Item>) {
        let Some(test) = l.test else { return };
        let Some((place, v, step)) = self.step_of(l.body, test) else { return };
        let Some(at) = self.start_of(v, out) else { return };
        let What::Set(_, start) = out[at].what else { return };
        if l.last {
            // the other side of the test can be set behind the start
            let same = |i: &Item| !matches!(i.what, What::Set(w, _) if self.x.uses(test, w));
            let known = self.value_of(test, v, start) == Some(1)
                || out[at + 1..].iter().all(same) && self.known_before(test, v, start, &out[..at]);
            if !known {
                return;
            }
        }
        if self.flags[l.body as usize].again && !self.steps_everywhere(l.body, v, step) {
            return;
        }
        self.lists[l.body as usize].remove(place);
        self.drop_steps(l.body, v, step);
        out.remove(at);
        let test = self.as_less(test, l.body, v, start, step);
        (l.init, l.test, l.step, l.last) = (Some((v, start)), Some(test), Some((v, step)), false)
    }

    /// A statement at the end of a loop that changes a variable of the test, and could be the last.
    fn step_of(&self, body: List, test: E) -> Option<(usize, u32, E)> {
        let list = &self.lists[body as usize];
        for (n, i) in list.iter().enumerate().rev().take(BACK) {
            match i.what {
                What::Set(v, e) if self.x.uses(e, v) && self.x.uses(test, v) => {
                    let behind = &list[n + 1..];
                    let free = |i: &Item| match &i.what {
                        What::Set(w, o) => !self.x.uses(e, *w) && !self.x.uses(*o, v),
                        What::Put(a, b) => !self.x.uses(*a, v) && !self.x.uses(*b, v),
                        _ => false,
                    };
                    return (behind.is_empty() || self.x.is_plain(e) && behind.iter().all(free)).then_some((n, v, e));
                }
                What::Set(..) | What::Put(..) => {}
                _ => return None,
            }
        }
        None
    }

    /// The number that is added to a variable.
    fn added(&self, v: u32, e: E) -> Option<i128> {
        match self.x.x(e) {
            X::Bin(b @ (B::Add | B::Sub), l, r) if *self.x.x(*l) == X::Var(v) => {
                let n = self.x.number(*r)?;
                Some(if *b == B::Add { n } else { -n })
            }
            _ => None,
        }
    }

    /// An address or number as something and a constant.
    fn with_offset(&self, e: E) -> (E, i128) {
        match self.x.x(e) {
            X::Bin(b @ (B::Add | B::Sub), l, r) => match self.x.number(*r) {
                Some(n) => (*l, if *b == B::Add { n } else { -n }),
                None => (e, 0),
            },
            _ => (e, 0),
        }
    }

    /// A counter that is only used divided by its step counts one by one.
    fn scale(&mut self, l: List, i: usize) {
        let What::Loop(x) = &self.lists[l as usize][i].what else { return };
        let (Some((v, start)), Some(test), Some((_, step)), body) = (x.init, x.test, x.step, x.body) else { return };
        let X::Bin(B::Lt, first, end) = *self.x.x(test) else { return };
        let numbers = (self.x.number(start), self.x.number(end), self.added(v, step));
        let (Some(start), Some(end), Some(by)) = numbers else { return };
        let t = self.types[v as usize];
        let T::Int(b @ (32 | 64), sign) = t else { return };
        let most = (1i128 << (b - sign as u8)) - 1;
        let least = if sign { -most - 1 } else { 0 };
        // where the counter wraps around, the divided one would not
        if *self.x.x(first) != X::Var(v) || by < 2 || start.min(end) < least || end - 1 + by > most {
            return;
        }
        // all uses have the same divisor
        let mut size = None;
        let mut uses = 0;
        let mut work = vec![body];
        let mut n = 0;
        while let Some(l) = work.pop() {
            for i in &self.lists[l as usize] {
                n += 1;
                let mut left = parts_of(&i.what);
                while let Some(e) = left.pop() {
                    match self.x.x(e) {
                        X::Bin(B::Div, a, k) if *self.x.x(*a) == X::Var(v) && self.x.number(*k).is_some() => {
                            let k = self.x.number(*k);
                            if size.is_some() && size != k {
                                return;
                            }
                            (size, uses) = (k, uses + 1)
                        }
                        X::Var(w) if *w == v => return,
                        _ => left.extend(self.x.args(e)),
                    }
                }
                work.extend(lists_of(&i.what))
            }
            if n > SEARCHED {
                return;
            }
        }
        let Some(size) = size.filter(|k| *k > 1 && [start, end, by].iter().all(|n| n % k == 0)) else { return };
        // the test and the step read it as well
        if self.reads[v as usize] != uses + 2 || self.may_set(body, v) {
            return;
        }
        let var = self.x.add(X::Var(v), t);
        let by_size = |x: &Arena, e: E| match x.x(e) {
            X::Bin(B::Div, a, _) if *x.x(*a) == X::Var(v) => Some(var),
            _ => None,
        };
        let mut work = vec![body];
        while let Some(l) = work.pop() {
            let mut list = std::mem::take(&mut self.lists[l as usize]);
            for i in &mut list {
                parts_mut(&mut i.what).into_iter().for_each(|e| *e = self.x.replaced(*e, &by_size));
                work.extend(lists_of(&i.what))
            }
            self.lists[l as usize] = list
        }
        let mut num = |n: i128| self.x.num(n / size, Show::Auto);
        let (start, end, by) = (num(start), num(end), num(by));
        let test = self.x.bin(B::Lt, var, end, INT);
        let step = self.x.bin(B::Add, var, by, t);
        if let What::Loop(x) = &mut self.lists[l as usize][i].what {
            (x.init, x.test, x.step) = (Some((v, start)), Some(test), Some((v, step)))
        }
    }

    /// The variable that has just been found to be equal to a constant that nobody would count to.
    fn equal_to(&self, c: E, b: B, n: i128) -> Option<E> {
        match self.x.x(c) {
            X::Bin(o, l, r) if *o == b && self.x.number(*r) == Some(n) => {
                matches!(self.x.x(*l), X::Var(_)).then_some(*l)
            }
            X::Bin(o, l, r) if *o == if b == B::Eq { B::Both } else { B::Either } => {
                self.equal_to(*l, b, n).or_else(|| self.equal_to(*r, b, n))
            }
            _ => None,
        }
    }

    /// A constant that was compared before, as the variable that it was compared with.
    fn known_as(&mut self, e: E, before: &[Item]) -> E {
        let Some(n) = self.x.number(e).filter(|n| n.unsigned_abs() >= LARGE) else { return e };
        let mut written = vec![];
        for i in before.iter().rev().take(BACK) {
            match &i.what {
                What::Set(v, _) => written.push(*v),
                What::Put(..) => {}
                What::If(c, yes, no) if self.is_empty(*no) && self.flags[*yes as usize].leaves => {
                    let same = self.equal_to(*c, B::Ne, n);
                    return same.filter(|x| !written.iter().any(|v| self.x.uses(*x, *v))).unwrap_or(e);
                }
                _ => return e,
            }
        }
        e
    }

    /// The same for the first statements of a branch.
    fn name_known(&mut self, c: E, yes: List) {
        let mut list = std::mem::take(&mut self.lists[yes as usize]);
        let mut written = vec![];
        for i in &mut list {
            match &mut i.what {
                What::Set(v, e) => {
                    let n = self.x.number(*e).filter(|n| n.unsigned_abs() >= LARGE);
                    let same = n.and_then(|n| self.equal_to(c, B::Eq, n));
                    if let Some(x) = same.filter(|x| !written.iter().any(|v| self.x.uses(*x, *v))) {
                        *e = x
                    }
                    written.push(*v)
                }
                _ => break,
            }
        }
        self.lists[yes as usize] = list
    }

    /// Whether a statement of a list sets a variable. A list that is too long to tell might.
    fn may_set(&self, body: List, v: u32) -> bool {
        let (mut work, mut n) = (vec![body], 0);
        while let Some(l) = work.pop() {
            for i in &self.lists[l as usize] {
                let own = match &i.what {
                    What::Set(w, _) => *w == v,
                    What::Many(all, _) => all.contains(&Some(v)),
                    What::Loop(l) => [l.init, l.step].into_iter().flatten().any(|x| x.0 == v),
                    _ => false,
                };
                n += 1;
                if own || n > SEARCHED {
                    return true;
                }
                work.extend(lists_of(&i.what))
            }
        }
        false
    }

    /// How often variables are read in a loop, if it is not too large.
    fn reads_in(&self, body: List) -> Option<HashMap<u32, u32>> {
        let mut reads = HashMap::new();
        let (mut work, mut n) = (vec![body], 0);
        while let Some(l) = work.pop() {
            for i in &self.lists[l as usize] {
                n += 1;
                if n > SEARCHED {
                    return None;
                }
                parts_of(&i.what).into_iter().for_each(|e| self.x.vars(e, &mut |v| *reads.entry(v).or_default() += 1));
                work.extend(lists_of(&i.what))
            }
        }
        Some(reads)
    }

    /// `while (1) { a; if (i == 9) break; i++; }` tests the counter after its step.
    fn rotated(&mut self, l: &mut Loop, out: &mut Vec<Item>) {
        if self.flags[l.body as usize].again {
            return;
        }
        let list = &self.lists[l.body as usize];
        let simple = |i: &&Item| matches!(i.what, What::Set(_, e) if self.x.is_plain(e));
        let more = list.iter().rev().take(BACK).take_while(simple).count();
        let Some(at) = (list.len() - more).checked_sub(1).filter(|_| more > 0) else { return };
        let What::If(c, yes, no) = list[at].what else { return };
        let exit = matches!(self.lists[yes as usize][..], [Item { what: What::Break, .. }]) && self.is_empty(no);
        let (X::Bin(B::Eq, a, b), true) = (self.x.x(c).clone(), exit) else { return };
        let behind = &list[at + 1..];
        let found = behind.iter().enumerate().rev().find_map(|(n, i)| {
            let What::Set(v, e) = i.what else { return None };
            let limit = [(a, b), (b, a)].iter().find(|x| *self.x.x(x.0) == X::Var(v) && !self.x.uses(x.1, v))?.1;
            Some((n, v, self.added(v, e)?, e, limit))
        });
        let Some((n, v, by, step, limit)) = found else { return };
        let read_later = |i: &Item| matches!(&i.what, What::Set(_, e) if self.x.uses(*e, v));
        let sets = |w: u32| behind.iter().any(|i| matches!(i.what, What::Set(o, _) if o == w));
        let mut free = !behind[n + 1..].iter().any(read_later);
        self.x.vars(limit, &mut |w| free &= !sets(w));
        // the statements behind the test are done once more, which must not matter to anything else
        let Some(reads) = self.reads_in(l.body).filter(|_| free) else { return };
        for i in behind {
            let What::Set(w, _) = i.what else { return };
            if self.reads[w as usize] > reads.get(&w).copied().unwrap_or(0) || self.start_of(w, out).is_none() {
                return;
            }
        }
        let Some(first) = self.start_of(v, out) else { return };
        let What::Set(_, start) = out[first].what else { return };
        let Some(limit) = self.behind_limit(v, start, limit, by) else { return };
        let first_value = self.x.add(X::Var(v), self.types[v as usize]);
        let test = self.x.bin(B::Ne, first_value, limit, INT);
        let list = &mut self.lists[l.body as usize];
        list.remove(at + 1 + n);
        list.remove(at);
        out.remove(first);
        let test = self.as_less(test, l.body, v, start, step);
        (l.init, l.test, l.step, l.last) = (Some((v, start)), Some(test), Some((v, step)), false);
        self.body_flags(l.body)
    }

    /// `i != 9` as `i < 9` if the counter comes to this number from below. The step has to be out of the
    /// body already: what else sets the counter could take it past the end.
    fn as_less(&mut self, test: E, body: List, v: u32, start: E, step: E) -> E {
        let (X::Bin(B::Ne, a, b), t) = (self.x.x(test).clone(), self.types[v as usize]) else { return test };
        let numbers = (self.x.number(start), self.x.number(b), self.added(v, step));
        let (Some(first), Some(end), Some(by)) = numbers else { return test };
        let most = match t {
            T::Int(b @ 8..=64, sign) => (1i128 << (b - sign as u8)) - 1,
            _ => return test,
        };
        let good = first >= 0 && by > 0 && first < end && end <= most && (end - first) % by == 0;
        if good && *self.x.x(a) == X::Var(v) && !self.may_set(body, v) {
            self.x.bin(B::Lt, a, b, INT)
        } else {
            test
        }
    }

    /// The first value of a counter that is not used any more, if it differs from the start.
    fn behind_limit(&mut self, v: u32, start: E, limit: E, by: i128) -> Option<E> {
        let t = self.types[v as usize];
        if let (Some(n), Some(first), T::Int(b @ (8 | 16 | 32 | 64), sign)) =
            (self.x.number(limit), self.x.number(start), t)
        {
            let cut = |n: i128| {
                let n = n & ((1i128 << b) - 1);
                if sign && n >> (b - 1) != 0 {
                    n - (1i128 << b)
                } else {
                    n
                }
            };
            let (first, end) = (cut(first), cut(n + by));
            if cut(n) != n || first == end {
                return None;
            }
            return Some(self.x.num(end, Show::Auto));
        }
        let ((p, n), (q, first)) = (self.with_offset(limit), self.with_offset(start));
        let whole = matches!(t, T::Ptr(_) | T::Int(32 | 64, _));
        if !whole || !self.x.same(p, q) || n + by == first || self.x.t(limit) != t {
            return None;
        }
        let k = self.x.num((n + by).abs(), Show::Auto);
        Some(self.x.bin(if n + by < 0 { B::Sub } else { B::Add }, p, k, t))
    }

    fn start_of(&self, v: u32, out: &[Item]) -> Option<usize> {
        let mut at = out.len();
        for i in out.iter().rev().take(BACK) {
            at -= 1;
            match &i.what {
                What::Set(w, e) if *w == v => {
                    // it has to mean the same behind the statements that follow
                    let written = |w: u32| out[at + 1..].iter().any(|i| matches!(&i.what, What::Set(o, _) if *o == w));
                    let mut good = at + 1 == out.len() || self.x.is_plain(*e);
                    self.x.vars(*e, &mut |w| good &= !written(w));
                    return good.then_some(at);
                }
                What::Set(_, e) if !self.x.uses(*e, v) => {}
                What::Put(a, b) if !self.x.uses(*a, v) && !self.x.uses(*b, v) => {}
                _ => return None,
            }
        }
        None
    }

    /// Every `continue` of a loop comes right after the same step.
    fn steps_everywhere(&self, body: List, v: u32, step: E) -> bool {
        let mut work = vec![body];
        while let Some(l) = work.pop() {
            let list = &self.lists[l as usize];
            for (i, item) in list.iter().enumerate() {
                match &item.what {
                    What::Continue => {
                        let before = i.checked_sub(1).map(|i| &list[i].what);
                        if !matches!(before, Some(What::Set(w, e)) if *w == v && self.x.same(*e, step)) {
                            return false;
                        }
                    }
                    What::Loop(_) => {}
                    w => work.extend(lists_of(w)),
                }
            }
        }
        true
    }

    fn drop_steps(&mut self, body: List, v: u32, step: E) {
        let mut work = vec![body];
        while let Some(l) = work.pop() {
            let mut list = std::mem::take(&mut self.lists[l as usize]);
            let same = |i: &Item| matches!(&i.what, What::Set(w, e) if *w == v && self.x.same(*e, step));
            let mut i = 1;
            while i < list.len() {
                if matches!(list[i].what, What::Continue) && same(&list[i - 1]) {
                    list.remove(i - 1);
                }
                i += 1
            }
            work.extend(list.iter().filter(|i| !matches!(i.what, What::Loop(_))).flat_map(|i| lists_of(&i.what)));
            self.lists[l as usize] = list
        }
    }

    /// The number of an expression in which only this variable occurs.
    fn value_of(&self, e: E, v: u32, start: E) -> Option<i128> {
        let cut = |n: i128, t: T| match t {
            T::Int(b @ (8 | 16 | 32 | 64), s) => {
                let n = n & ((1i128 << b) - 1);
                Some(if s && n >> (b - 1) != 0 { n - (1i128 << b) } else { n })
            }
            _ => None,
        };
        match self.x.x(e) {
            X::Var(w) if *w == v => cut(self.x.number(start)?, self.x.t(e)),
            X::Num(n, _) => Some(*n),
            X::Cast(a) => cut(self.value_of(*a, v, start)?, self.x.t(e)),
            X::Bin(b, l, r) => {
                let t = common(self.x.t(*l), self.x.t(*r));
                let (p, q) = (cut(self.value_of(*l, v, start)?, t)?, cut(self.value_of(*r, v, start)?, t)?);
                match b {
                    B::Add => cut(p + q, t),
                    B::Sub => cut(p - q, t),
                    B::Eq => Some((p == q) as i128),
                    B::Ne => Some((p != q) as i128),
                    B::Lt => Some((p < q) as i128),
                    B::Le => Some((p <= q) as i128),
                    B::Gt => Some((p > q) as i128),
                    B::Ge => Some((p >= q) as i128),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// A statement shortly before left if the test is false at the start.
    fn known_before(&mut self, test: E, v: u32, start: E, out: &[Item]) -> bool {
        for i in out.iter().rev().take(BACK) {
            match &i.what {
                What::If(c, yes, no) if self.is_empty(*no) && self.flags[*yes as usize].leaves => {
                    let c = self.x.negated(*c);
                    return self.implies(c, test, v, start);
                }
                What::Set(w, _) if !self.x.uses(test, *w) && !self.x.uses(start, *w) => {}
                _ => return false,
            }
        }
        false
    }

    /// The first condition says that the test is true at the start.
    fn implies(&self, c: E, test: E, v: u32, start: E) -> bool {
        if let X::Bin(B::Both, l, r) = self.x.x(c) {
            return self.implies(*l, test, v, start) || self.implies(*r, test, v, start);
        }
        if !self.x.is_plain(test) || !self.x.is_plain(c) {
            return false;
        }
        if self.with_start(c, test, v, start, false, 0) {
            return true;
        }
        let (X::Bin(p, a, b), X::Bin(q, i, n)) = (self.x.x(c), self.x.x(test)) else { return false };
        let (i, n) = (*i, *n);
        if q.is_compare() && p.mirrored() == *q && self.compares(*q, [*b, *a], [i, n], v, start, 0) {
            return true;
        }
        // `n != 0` is `0 < n`
        let whole = |t: T| matches!(promoted(t), T::Int(_, false)) || matches!(t, T::Int(8 | 16, false));
        *p == B::Ne
            && matches!(q, B::Lt | B::Ne)
            && self.x.is_zero(*b)
            && self.x.is_zero(start)
            && *self.x.x(i) == X::Var(v)
            && self.x.same(*a, n)
            && (*q == B::Ne || whole(self.x.t(n)))
    }

    /// Whether `a` is `b` with the start of a counter in its place. If only the `low` bits matter, the
    /// sign of the counter does not.
    fn with_start(&self, a: E, b: E, v: u32, start: E, low: bool, deep: u32) -> bool {
        let x = &*self.x;
        if *x.x(b) == X::Var(v) {
            let (own, t) = (x.t(a), x.t(b));
            return match (x.number(a), x.number(start)) {
                (Some(n), Some(m)) => n == m && (low || holds(t, n)),
                _ => x.same(a, start) && (low && size(own) == size(t) || keeps(own, t)),
            };
        }
        if deep > 40 || !x.uses(b, v) {
            return x.same(a, b);
        }
        let (p, q) = (x.args(a), x.args(b));
        let alike = match (x.x(a), x.x(b)) {
            (X::Bin(o, ..), X::Bin(other, ..)) if o != other => false,
            (X::Bin(o, ..), X::Bin(..)) if o.is_compare() => {
                return self.compares(*o, [p[0], p[1]], [q[0], q[1]], v, start, deep + 1)
            }
            (X::Bin(B::Both | B::Either, ..), X::Bin(..)) => true,
            (X::Bin(..), X::Bin(..)) | (X::Cast(_), X::Cast(_)) => x.t(a) == x.t(b),
            _ => false,
        };
        alike && p.iter().zip(&q).all(|(a, b)| self.with_start(*a, *b, v, start, false, deep + 1))
    }

    /// Whether a comparison has the same result as the one with the counter at its start. The types can
    /// be other ones: -5 is less than 10, but not as an unsigned number.
    fn compares(&self, how: B, old: [E; 2], new: [E; 2], v: u32, start: E, deep: u32) -> bool {
        let x = &*self.x;
        let (s, t) = (common(x.t(old[0]), x.t(old[1])), common(x.t(new[0]), x.t(new[1])));
        let low = matches!(how, B::Eq | B::Ne)
            && size(t) > 0
            && size(s) == size(t)
            && size(self.types[v as usize]) == size(t);
        // a signed type has room for both numbers, an unsigned one only for those that are not below 0
        let positive = |e: &E| !x.t(*e).is_signed() || x.number(*e).is_some_and(|n| n >= 0);
        let exact = |t: T, all: &[E]| t.is_signed() || all.iter().all(positive);
        (low || s == t || exact(s, &old) && exact(t, &new))
            && old.iter().zip(&new).all(|(a, b)| self.with_start(*a, *b, v, start, low, deep))
    }

    /// The first loop of a branch, if the condition of the branch is that of the loop.
    fn guarded(&mut self, c: E, yes: List) {
        let list = &self.lists[yes as usize];
        let Some(at) = list.iter().take(BACK).position(|i| matches!(i.what, What::Loop(_))) else { return };
        let What::Loop(l) = &list[at].what else { return };
        let (Some(test), true) = (l.test, l.last) else { return };
        let mut l = l.clone();
        let Some((_, v, _)) = self.step_of(l.body, test) else { return };
        let mut before: Vec<Item> = self.lists[yes as usize][..at].to_vec();
        let start = before.iter().enumerate().rev().find_map(|(n, i)| match i.what {
            What::Set(w, e) if w == v => Some((n, e)),
            _ => None,
        });
        let Some((first, start)) = start else { return };
        // nothing before the loop may change what the condition says
        let plain = |(n, i): (usize, &Item)| matches!(i.what, What::Set(w, _) if n == first || !self.x.uses(c, w));
        if !before.iter().enumerate().all(plain) || !self.implies(c, test, v, start) {
            return;
        }
        l.last = false;
        self.counter(&mut l, &mut before);
        let from = self.lists[yes as usize][at].from;
        if l.step.is_none() {
            // `continue` would skip the step
            if self.flags[l.body as usize].again {
                return;
            }
        }
        let mut list = std::mem::take(&mut self.lists[yes as usize]);
        before.push(Item { what: What::Loop(l), from });
        before.extend(list.drain(at + 1..));
        self.lists[yes as usize] = before
    }

    /// Variables that are never read are not set.
    fn drop_unread(&mut self) {
        for l in 0..self.lists.len() {
            let mut list = std::mem::take(&mut self.lists[l]);
            list.retain_mut(|i| match &i.what {
                What::Set(v, e) if self.reads[*v as usize] == 0 => {
                    let e = *e;
                    i.what = What::Do(e);
                    self.x.does(e)
                }
                _ => true,
            });
            self.lists[l] = list
        }
    }
}

/// Bits of a whole number, 0 for everything else.
fn size(t: T) -> u8 {
    if let T::Int(b, _) = t {
        b
    } else {
        0
    }
}

/// Whether a variable of this type can have the number.
fn holds(t: T, n: i128) -> bool {
    match t {
        T::Bool => n == 0 || n == 1,
        T::Int(b, s) => {
            let most = 1i128 << (b as u32 - s as u32);
            n < most && n >= if s { -most } else { 0 }
        }
        T::Ptr(_) => n == 0,
        _ => false,
    }
}

/// Whether a value of one type is the same number in a variable of the other one.
fn keeps(from: T, to: T) -> bool {
    match (from, to) {
        (T::Bool, T::Int(..)) => true,
        (T::Int(a, s), T::Int(b, u)) if a < b => !s || u,
        _ => from == to,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const U32: T = T::Int(32, false);

    /// Lists of statements by hand. The first two variables have the given types.
    struct Made {
        x: Arena,
        types: [T; 2],
    }

    impl Made {
        fn new(types: [T; 2]) -> Made {
            Made { x: Arena::default(), types }
        }

        fn var(&mut self, v: u32) -> E {
            self.x.add(X::Var(v), self.types[v as usize])
        }

        fn num(&mut self, n: i128) -> E {
            self.x.num(n, Show::Auto)
        }

        /// A variable and a number.
        fn with(&mut self, how: B, v: u32, n: i128) -> E {
            let (l, r) = (self.var(v), self.num(n));
            let t = if how.is_compare() { INT } else { self.types[v as usize] };
            self.x.bin(how, l, r, t)
        }

        fn call(&mut self, args: Vec<E>) -> E {
            let e = self.x.call("f", args, INT);
            self.x.acts.insert(e);
            e
        }

        fn clean(&mut self, lists: Vec<Vec<What>>) -> Vec<Vec<Item>> {
            let item = |what: What| Item { what, from: 0 };
            let mut t = Tree { lists: lists.into_iter().map(|l| l.into_iter().map(item).collect()).collect() };
            clean(&mut t, &mut self.x, &self.types);
            t.lists
        }
    }

    fn endless(body: List) -> What {
        What::Loop(Loop { test: None, last: false, init: None, step: None, body })
    }

    fn the_loop(lists: &[Vec<Item>]) -> Loop {
        let all = lists.iter().flatten().filter_map(|i| if let What::Loop(l) = &i.what { Some(l) } else { None });
        all.cloned().next().expect("a loop")
    }

    /// `for (v = 0; ...; v += by)`, and `v = to` in the body for some rounds.
    fn counted(by: i128, end: (B, i128), to: Option<i128>) -> (Made, Loop) {
        let mut m = Made::new([U32, T::Bool]);
        let (zero, c, step, test) = (m.num(0), m.var(1), m.with(B::Add, 0, by), m.with(end.0, 0, end.1));
        let part = m.with(B::Div, 0, 4);
        let part = m.call(vec![part]);
        let set = to.map(|n| What::Set(0, m.num(n)));
        let body = vec![What::Do(part), What::If(c, 2, 3), What::Set(0, step), What::If(test, 4, 5)];
        let inner = set.into_iter().collect();
        let lists = m.clean(vec![vec![What::Set(0, zero), endless(1)], body, inner, vec![], vec![What::Break], vec![]]);
        let l = the_loop(&lists);
        assert!(l.step.is_some() && !l.last, "{l:?}");
        (m, l)
    }

    #[test]
    fn a_counter_that_is_set_in_the_loop_can_pass_its_end() {
        for (to, want) in [(None, B::Lt), (Some(20), B::Ne)] {
            let (m, l) = counted(1, (B::Eq, 9), to);
            assert!(matches!(m.x.x(l.test.unwrap()), X::Bin(b, ..) if *b == want), "{to:?}")
        }
    }

    #[test]
    fn only_a_counter_without_other_values_is_divided() {
        // the last one goes from 0xfffffff8 to 0 and never ends
        let large = 0xffff_fffc;
        for (to, by, end, want) in [(None, 4, 32, 1), (Some(16), 4, 32, 4), (None, 4, large, 1), (None, 8, large, 8)] {
            let (m, l) = counted(by, (B::Ge, end), to);
            let X::Bin(B::Add, _, step) = *m.x.x(l.step.unwrap().1) else { panic!("{l:?}") };
            assert_eq!(m.x.number(step), Some(want), "{to:?} {by} {end}")
        }
    }

    /// `if (c) { before; do { f(); v++; } while (v < 10); }`, or the same with `!=`.
    fn guarded(types: [T; 2], how: B, make: impl Fn(&mut Made) -> (E, Vec<What>)) -> Loop {
        let mut m = Made::new(types);
        let (c, mut before) = make(&mut m);
        before.push(endless(3));
        let (call, step) = (m.call(vec![]), m.with(B::Add, 0, 1));
        let test = m.with(how, 0, if how == B::Eq { 0 } else { 10 });
        let body = vec![What::Do(call), What::Set(0, step), What::If(test, 4, 5)];
        let lists = m.clean(vec![vec![What::If(c, 1, 2)], before, vec![], body, vec![What::Break], vec![]]);
        the_loop(&lists)
    }

    #[test]
    fn a_condition_with_another_sign_says_nothing_about_a_loop() {
        let less = |m: &mut Made| (m.with(B::Lt, 1, 10), vec![What::Set(0, m.var(1))]);
        assert!(guarded([U32, INT], B::Ge, less).last);
        assert!(!guarded([INT, INT], B::Ge, less).last);
        assert!(!guarded([U32, U32], B::Ge, less).last);
        // a smaller number with the same value, and one that loses bits
        assert!(!guarded([T::Int(64, false), U32], B::Ge, less).last);
        assert!(guarded([U32, T::Int(64, false)], B::Ge, less).last);
        assert!(!guarded([T::Int(64, true), INT], B::Ge, less).last);
        // only the bits are compared with 0
        let unequal = |m: &mut Made| (m.with(B::Ne, 1, 0), vec![What::Set(0, m.var(1))]);
        assert!(!guarded([U32, INT], B::Eq, unequal).last)
    }

    #[test]
    fn a_condition_counts_for_the_values_that_it_was_made_for() {
        let changed = |m: &mut Made| {
            let next = m.with(B::Add, 0, 1);
            let ten = m.num(10);
            let c = m.x.bin(B::Lt, next, ten, INT);
            (c, vec![What::Set(0, m.call(vec![])), What::Set(0, m.with(B::Add, 0, 1))])
        };
        assert!(guarded([INT, INT], B::Ge, changed).last)
    }

    #[test]
    fn a_start_that_was_changed_after_the_test() {
        for (change, last) in [(false, false), (true, true)] {
            let mut m = Made::new([INT, INT]);
            let (c, start, fifty) = (m.with(B::Ge, 1, 10), m.var(1), m.num(50));
            let mut first = vec![What::If(c, 1, 2)];
            first.extend(change.then_some(What::Set(1, fifty)));
            first.extend([What::Set(0, start), endless(3)]);
            let (call, step, test) = (m.call(vec![]), m.with(B::Add, 0, 1), m.with(B::Ge, 0, 10));
            let body = vec![What::Do(call), What::Set(0, step), What::If(test, 4, 5)];
            let lists = m.clean(vec![first, vec![What::Return(vec![])], vec![], body, vec![What::Break], vec![]]);
            assert_eq!(the_loop(&lists).last, last)
        }
    }

    /// `if (5 >= n) return; v = 5; n = 3; do { f(); v++; } while (v < n);`
    #[test]
    fn an_end_that_was_changed_behind_the_start() {
        for (change, last) in [(false, false), (true, true)] {
            let mut m = Made::new([INT, INT]);
            let (n, v, five, three) = (m.var(1), m.var(0), m.num(5), m.num(3));
            let (c, test) = (m.x.bin(B::Ge, five, n, INT), m.x.bin(B::Ge, v, n, INT));
            let mut first = vec![What::If(c, 1, 2), What::Set(0, five)];
            first.extend(change.then_some(What::Set(1, three)));
            first.push(endless(3));
            let (call, step) = (m.call(vec![]), m.with(B::Add, 0, 1));
            let body = vec![What::Do(call), What::Set(0, step), What::If(test, 4, 5)];
            let lists = m.clean(vec![first, vec![What::Return(vec![])], vec![], body, vec![What::Break], vec![]]);
            assert_eq!(the_loop(&lists).last, last)
        }
    }

    #[test]
    fn a_read_stays_before_a_call() {
        for (calls, count) in [(true, 2), (false, 1)] {
            let mut m = Made::new([U32, T::Ptr(0)]);
            let (p, v) = (m.var(1), m.var(0));
            let read = m.x.add(X::Un('*', p), U32);
            let other = if calls { m.call(vec![]) } else { m.num(3) };
            let lists = m.clean(vec![vec![What::Set(0, read), What::Return(vec![other, v])]]);
            assert_eq!(lists[0].len(), count)
        }
    }

    #[test]
    fn bits_are_not_returned_as_a_truth() {
        let mut m = Made::new([U32, INT]);
        let bits = m.with(B::And, 0, 8);
        let (c, no, yes) = (m.x.add(X::Un('!', bits), INT), m.num(0), m.num(1));
        let first = vec![What::If(c, 1, 2), What::Return(vec![yes])];
        let lists = m.clean(vec![first, vec![What::Return(vec![no])], vec![]]);
        let [Item { what: What::Return(l), .. }] = &lists[0][..] else { panic!("{lists:?}") };
        assert!(matches!(*m.x.x(l[0]), X::Bin(B::Ne, a, zero) if a == bits && m.x.is_zero(zero)))
    }
}
