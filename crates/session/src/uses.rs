//! `origin --to uses`: what a program does with its input, whatever carries the data around. The
//! input is followed as formulas, so copies, encrypted storage and the machinery of interpreters
//! vanish, and what remains is folded into loops.

use crate::acts::{Spot, Val};
use crate::dag::{Dag, F, N};
use crate::expr::{Expr, Op};
use crate::follow::path::{Step, Took, Who};
use crate::follow::Follower;
use crate::formula::{even, loops, number, text, Line, Loop, Reader, Said, Sign, Tree};
use crate::labels::{args_of, From, Source, VECTORS};
use crate::machine::{recognize, Found, DENSE};
use crate::mixed::Mixed;
use crate::origin::Target;
use crate::say::{count, some, Reply};
use crate::session::{Res, Session};
use crate::stack::Call;
use crate::timeline::*;
use crate::trail::Trail;
use pretend_core::arch::Arch;
use pretend_core::code::FxMap;
use pretend_os::event::What;
use pretend_os::machine::Place;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Everything that is known about the way of an input.
pub struct Flowed {
    pub f: Follower,
    pub end: Moment,
    names: Vec<String>,
    at: Vec<(u32, u64)>,
    mixed: Mixed,
    births: FxMap<N, (u64, u64)>,
    simple: bool,
    /// Parts of the value that was asked for, at the end.
    held: Vec<N>,
    held_as: String,
}

/// What the answer is about.
#[derive(Clone, Debug, PartialEq)]
pub enum Wish {
    Uses,
    /// If the program hides them, or in any case.
    Decisions(bool),
    /// The value of a register or of memory at the end.
    Value(Target),
    /// What a call does with its arguments, and this register at its end.
    Call(Target),
}

#[derive(Clone)]
pub enum Kind {
    Value(N),
    /// A yes or no with its answer, and of how many parts the whole decision has.
    Check(N, bool, usize),
    Target(N),
    Given(N),
    Leaves(Place, u64, N),
    Held(u64, N),
}

#[derive(Clone)]
pub struct Row {
    pub at: u64,
    pub pc: u64,
    pub what: Kind,
    tree: Tree,
}

impl Kind {
    fn word(&self) -> &'static str {
        match self {
            Kind::Value(_) => "value",
            Kind::Check(..) => "decision",
            Kind::Target(_) => "jump",
            Kind::Given(_) => "system",
            Kind::Leaves(..) => "output",
            Kind::Held(..) => "held",
        }
    }

    fn node(&self) -> N {
        match self {
            Kind::Value(n) | Kind::Check(n, ..) | Kind::Target(n) | Kind::Given(n) => *n,
            Kind::Leaves(.., n) | Kind::Held(_, n) => *n,
        }
    }

    fn value(&self, d: &Dag) -> u64 {
        d.val(self.node())
    }
}

/// So many operations are more than a library does with a character before it compares it.
const CALCULATED: usize = 6;
/// Formulas with more operations are split up.
const MOST_OPS: u32 = 6;
const MOST_IN_CHECKS: u32 = 12;
const MOST_CONE: usize = 400_000;
const MOST_LISTED: usize = 32;
const MOST_FIELDS: usize = 24;
/// Constants of a check that was simplified to a single comparison.
const MOST_BEFORE: usize = 64;
/// Rounds in front of a loop that were left out of it.
const MOST_SKIPPED: u64 = 4;

fn moves(f: F) -> bool {
    matches!(f, F::Cut | F::Cat | F::In | F::Con)
}

/// A decision that depends on input.
#[derive(Clone, Copy, Debug)]
pub struct Decided {
    pub at: u64,
    pub pc: u64,
    pub n: N,
    pub yes: bool,
    /// Whether the program itself makes it, and not its runtime or a library.
    pub own: bool,
}

impl Flowed {
    pub fn decisions(&self) -> Vec<Decided> {
        let d = &self.f.dag;
        let all = self.steps().iter().filter(|s| s.how == Took::Decision);
        all.map(|s| (s, self.now(s.n)))
            .filter(|(_, n)| d.number(*n).is_none())
            .map(|(s, n)| Decided { at: s.at, pc: s.pc, n, yes: d.val(n) == 1, own: s.own })
            .collect()
    }

    /// The place of a decision and the input it is about, which together tell questions apart.
    pub fn about(&self, x: &Decided) -> (u64, u64) {
        let d = &self.f.dag;
        let own = d.cone(&[x.n]).into_iter().filter(|n| d.at(*n).f == F::In).map(|n| d.at(n).a);
        (x.pc, own.fold(0, |h, i| (h.rotate_left(23) ^ (i as u64 + 1)).wrapping_mul(0x9e37_79b9_7f4a_7c15)))
    }

    fn tag(&self, r: &Row) -> u64 {
        let d = &self.f.dag;
        let of = |n: N| (d.at(n).f as u64) << 8 | (d.width(n) as u64) << 16;
        match r.what {
            Kind::Value(n) => 1 | of(n),
            Kind::Check(..) => 2,
            Kind::Target(_) => 3,
            Kind::Given(_) => 4,
            Kind::Leaves(Place::Out(w, _), ..) => 5 | (w as u64) << 8,
            Kind::Leaves(..) => 6,
            Kind::Held(..) => 7,
        }
    }

    /// What was read of each input, in the order of the first read: `u32 at 0, u16 at 4, 6`.
    fn fields(&self) -> Vec<String> {
        let mut by: BTreeMap<u32, Vec<(u8, u64)>> = BTreeMap::new();
        for (i, n) in &self.f.path.as_ref().unwrap().reads {
            let (of, at) = self.at[*i as usize];
            if !self.names[of as usize].starts_with(VALUE) {
                by.entry(of).or_default().push((*n, at))
            }
        }
        let mut out = vec![];
        for (of, all) in by {
            let mut t: Vec<String> = vec![];
            let mut i = 0;
            let mut size = 0;
            while i < all.len() && t.len() < MOST_FIELDS {
                let (n, at) = all[i];
                let step = all.get(i + 1).map_or(0, |x| x.1.wrapping_sub(at));
                let same =
                    |k: &usize| all[*k].0 == n && all[*k].1 == at.wrapping_add(((*k - i) as u64).wrapping_mul(step));
                let run = (i..all.len()).take_while(same).count();
                let kind = if n == size { String::new() } else { format!("u{} at ", 8 * n) };
                size = n;
                if run >= 4 {
                    let far = (step as i64).unsigned_abs();
                    let by = if far == n as u64 { String::new() } else { format!(" step {far}") };
                    let last = all[i + run - 1].1;
                    t.push(format!("{kind}{}..{}{by}", at.min(last), at.max(last)));
                    i += run
                } else {
                    t.push(format!("{kind}{at}"));
                    i += 1
                }
            }
            let more = if i < all.len() { ", ..." } else { "" };
            out.push(format!("{} read as {}{more}", self.names[of as usize], t.join(", ")))
        }
        out
    }

    pub fn steps(&self) -> &[Step] {
        self.f.path.as_ref().map_or(&[], |p| &p.took)
    }

    pub fn now(&self, n: N) -> N {
        self.mixed.now(n).unwrap_or(n)
    }

    /// Simplifies all formulas that lead to a result, and tests the outcome with other input.
    fn simplify(&mut self) {
        let p = self.f.path.as_ref().unwrap();
        let mut roots: Vec<N> = p.took.iter().filter(|s| s.how != Took::Lookup).map(|s| s.n).collect();
        roots.extend(p.left.iter().flat_map(|l| l.bytes.iter().copied()).filter(|n| *n != 0));
        roots.extend(&self.held);
        roots.sort_unstable();
        roots.dedup();
        let first = self.f.dag.len() as N;
        let old = self.f.dag.cone(&roots);
        self.simple = old.len() <= MOST_CONE;
        let new = if self.simple { self.mixed.all(&mut self.f.dag, &roots) } else { roots.clone() };
        self.simple &= !self.mixed.full();
        let now = self.f.dag.cone(&new);
        let mut own: Vec<(N, N)> = self.mixed.seen(&self.f.dag).collect();
        own.sort_unstable();
        let p = self.f.path.as_ref().unwrap();
        for (a, b) in own {
            self.births.entry(b).or_insert_with(|| p.birth(a));
        }
        // a formula that no instruction made belongs to the moment when its last part was there
        for n in now.into_iter().filter(|n| *n >= first) {
            if !self.births.contains_key(&n) {
                let of = self.f.dag.at(n).parts().map(|p| self.birth(p)).max().unwrap_or((0, 0));
                self.births.insert(n, of);
            }
        }
    }

    fn operations(&self, n: N) -> usize {
        let d = &self.f.dag;
        d.cone(&[n]).into_iter().filter(|n| !moves(d.at(*n).f)).count()
    }

    /// Whether a bit is the same for every value of the one or two bytes it depends on.
    fn always(&self, n: N) -> bool {
        let d = &self.f.dag;
        let cone = d.cone(&[n]);
        let own: Vec<u32> = cone.iter().filter(|n| d.at(**n).f == F::In).map(|n| d.at(*n).a).collect();
        if own.is_empty() || own.len() > 2 || cone.len() > 240 >> (2 * own.len() - 2) {
            return false;
        }
        let mut v = vec![];
        (0..1u32 << (8 * own.len())).all(|x| {
            d.eval(&cone, |i| if i == own[0] { x as u8 } else { (x >> 8) as u8 }, &mut v);
            v[n as usize] == d.val(n)
        })
    }

    /// Moments at which a constant went into one of these rows.
    fn asks(&self, rows: &[Row]) -> Vec<u64> {
        let d = &self.f.dag;
        let with_constant = |roots: &[N]| -> Vec<u64> {
            let own = |n: &N| !moves(d.at(*n).f) && d.at(*n).parts().any(|p| d.number(p).is_some());
            d.cone(roots).into_iter().filter(own).map(|n| self.birth(n).0).collect()
        };
        let roots: Vec<N> = rows.iter().map(|r| r.what.node()).collect();
        let mut v = with_constant(&roots);
        // `x ^ 5 == 7` became `x == 2`, and the instruction with the 5 is no longer part of it
        for r in rows.iter().filter(|r| matches!(r.what, Kind::Check(..)) && self.operations(r.what.node()) <= 1) {
            for s in self.steps().iter().filter(|s| s.at == r.at) {
                v.extend(with_constant(&[s.n]).into_iter().rev().take(MOST_BEFORE))
            }
        }
        // the last operation of a comparison may have no formula of its own
        v.extend(rows.iter().filter(|r| matches!(r.what, Kind::Check(..))).map(|r| r.at));
        v.sort_unstable();
        v.dedup();
        v
    }

    fn birth(&self, n: N) -> (u64, u64) {
        self.births.get(&n).copied().unwrap_or_else(|| self.f.path.as_ref().unwrap().birth(n))
    }

    /// Single operations inside of a formula, through copies and rearranged bytes.
    fn under(d: &Dag, n: N, items: &FxMap<N, usize>, v: &mut Vec<N>) {
        for p in d.at(n).parts() {
            if items.contains_key(&p) || v.len() > 64 {
                continue;
            }
            if moves(d.at(p).f) {
                Flowed::under(d, p, items, v)
            } else {
                v.push(p)
            }
        }
    }

    /// The rows for these results, in the order in which the program calculated them.
    pub fn rows(&self, sinks: Vec<(u64, u64, Kind)>, most: u32) -> Vec<Row> {
        let d = &self.f.dag;
        let roots: Vec<N> = sinks.iter().map(|s| s.2.node()).collect();
        let cone = d.cone(&roots);
        let mut uses: FxMap<N, u32> = FxMap::default();
        roots.iter().for_each(|n| *uses.entry(*n).or_default() += 1);
        for n in cone.iter().rev() {
            let own = if moves(d.at(*n).f) { uses[n] } else { 1 };
            let mut parts: Vec<N> = d.at(*n).parts().collect();
            parts.dedup();
            for p in parts {
                let u = uses.entry(p).or_default();
                *u = u.saturating_add(own)
            }
        }
        let mut items: FxMap<N, usize> = FxMap::default();
        let mut size: FxMap<N, u32> = FxMap::default();
        for n in cone.iter().filter(|n| !moves(d.at(**n).f)) {
            let own = self.birth(*n).1;
            loop {
                let (mut kids, mut deep) = (vec![], vec![]);
                Flowed::under(d, *n, &items, &mut kids);
                kids.sort_unstable();
                kids.dedup();
                let sum = 1 + kids.iter().map(|k| size[k]).sum::<u32>();
                // the same instruction again means another round of a loop
                let (mut work, mut had) = (kids.clone(), FxMap::default());
                while let Some(k) = work.pop() {
                    if had.insert(k, ()).is_some() {
                        continue;
                    }
                    if self.birth(k).1 == own && own != 0 && d.width(k) > 1 {
                        deep.push(k)
                    }
                    Flowed::under(d, k, &items, &mut work)
                }
                let split = deep.into_iter().max().or_else(|| {
                    let wide = |k: &&N| d.width(**k) > 1;
                    kids.iter().filter(wide).max_by_key(|k| (size[*k], **k)).copied().filter(|_| sum > most)
                });
                if let Some(k) = split {
                    items.insert(k, 0);
                    continue;
                }
                size.insert(*n, sum);
                if uses[n] >= 2 && d.width(*n) > 1 && (sum >= 2 || uses[n] >= 4) {
                    items.insert(*n, 0);
                }
                break;
            }
        }
        let mut list: Vec<(u64, u64, u32, Kind)> = sinks.into_iter().map(|(at, pc, w)| (at, pc, u32::MAX, w)).collect();
        let mut own: Vec<N> = items.keys().copied().collect();
        own.sort_unstable();
        list.extend(own.iter().map(|n| {
            let (at, pc) = self.birth(*n);
            (at, pc, *n, Kind::Value(*n))
        }));
        list.sort_by_key(|r| (r.0, r.2));
        for (i, r) in list.iter().enumerate() {
            if let Kind::Value(n) = r.3 {
                items.insert(n, i);
            }
        }
        let p = self.f.path.as_ref().unwrap();
        let reader = Reader { d, names: &self.at, items: &items, tables: &p.tables };
        list.into_iter()
            .map(|(at, pc, _, what)| {
                let n = what.node();
                let tree = if matches!(what, Kind::Value(_)) { reader.whole(n) } else { reader.tree(n) };
                let tree = self.tables_last(tree);
                let tree = if matches!(what, Kind::Value(_)) { tree } else { self.calculated(tree) };
                Row { at, pc, what, tree }
            })
            .collect()
    }

    fn is_table(&self, t: &Tree) -> bool {
        matches!(t, Tree::In { of, .. } if self.names[*of as usize].starts_with("0x"))
    }

    /// `table[0] ^ x` as `x ^ table[0]`, so that the text does not depend on which of them was read first.
    fn tables_last(&self, t: Tree) -> Tree {
        let Tree::Op(s, w, p) = t else { return t };
        let mut p: Vec<Tree> = p.into_iter().map(|t| self.tables_last(t)).collect();
        if let (true, [x, y]) = (s.turns() && !matches!(s, Sign::Eq | Sign::Ne), &p[..]) {
            if self.is_table(x) && !self.is_table(y) && !matches!(y, Tree::Num(..)) {
                p.swap(0, 1)
            }
        }
        Tree::Op(s, w, p)
    }

    /// `x == table[0] ^ 5` as `x ^ 5 == table[0]`, because programs calculate with the input and compare the result.
    fn calculated(&self, t: Tree) -> Tree {
        let Tree::Op(s @ (Sign::Eq | Sign::Ne), w, p) = t else { return t };
        let table = |t: &Tree| self.is_table(t);
        let turned = |x: &Tree, y: &Tree| match y {
            Tree::Op(Sign::Xor, v, q) if matches!(x, Tree::In { .. }) && !table(x) => match &q[..] {
                [t, c @ Tree::Num(..)] if table(t) => {
                    Some((Tree::Op(Sign::Xor, *v, vec![x.clone(), c.clone()]), t.clone()))
                }
                _ => None,
            },
            _ => None,
        };
        let new = match &p[..] {
            [x, y] => turned(x, y).map(|(x, y)| vec![x, y]).or_else(|| turned(y, x).map(|(y, x)| vec![x, y])),
            _ => None,
        };
        Tree::Op(s, w, new.unwrap_or(p))
    }

    fn leaf_value(&self, rows: &[Row], t: &Tree) -> Option<(u64, u8)> {
        Some(match t {
            Tree::Num(v, w) => (*v, *w),
            Tree::Item(i) => match rows[*i].what {
                Kind::Value(n) => (self.f.dag.val(n), self.f.dag.width(n)),
                _ => return None,
            },
            Tree::In { of, at, n, turned } => {
                let mut v = 0;
                for k in 0..*n as u64 {
                    let i = self.at.iter().position(|x| *x == (*of, at + k))?;
                    let b = self.f.dag.val(self.f.inputs[i].1);
                    v |= b << (8 * if *turned { *n as u64 - 1 - k } else { k })
                }
                (v, 8 * n)
            }
            Tree::Op(..) => return None,
        })
    }
}

/// Names for results: a to z without i, which counts rounds.
fn letter(n: usize) -> String {
    const L: &[u8] = b"abcdefghjklmnopqrstuvwxyz";
    let c = L[n % L.len()] as char;
    if n < L.len() {
        c.to_string()
    } else {
        format!("{c}{}", n / L.len())
    }
}

fn list(v: &[(u64, u8)]) -> String {
    let w = v.iter().map(|x| x.1).max().unwrap_or(0);
    let cut = |n: usize| if v.len() > n { format!(" ... ({} in all)", v.len()) } else { String::new() };
    if v.len() > 1 && v.iter().all(|x| x.0 == v[0].0) {
        return number(v[0].0, w);
    }
    if w <= 8 && v.len() > 3 {
        let b: Vec<u8> = v.iter().map(|x| x.0 as u8).collect();
        let t = if b.iter().all(|c| (32..127).contains(c)) {
            format!("  {}", crate::say::text(&b, 64))
        } else {
            String::new()
        };
        return format!("{}{}{t}", crate::say::hex(&b[..b.len().min(MOST_LISTED)]), cut(MOST_LISTED));
    }
    let t: Vec<String> = v.iter().take(6).map(|x| number(x.0, w)).collect();
    format!("{}{}", t.join(", "), cut(6))
}

/// Turns rows into lines, with loops folded.
pub struct Listing<'a> {
    flow: &'a Flowed,
    rows: &'a [Row],
    loops: Vec<Loop>,
    /// Name of each row, its loop and its round.
    named: Vec<(String, usize, usize)>,
    /// The number of the first round of each loop.
    first: Vec<usize>,
    notes: Vec<String>,
    lists: usize,
}

impl<'a> Listing<'a> {
    pub fn new(flow: &'a Flowed, rows: &'a [Row]) -> Listing<'a> {
        let line = |r: &Row| Line {
            tag: flow.tag(r),
            pc: r.pc,
            value: matches!(r.what, Kind::Value(_)),
            tree: r.tree.clone(),
        };
        let loops = loops(&rows.iter().map(line).collect::<Vec<_>>());
        let mut named = vec![(String::new(), 0, 0); rows.len()];
        let mut next = 0;
        for (k, l) in loops.iter().enumerate() {
            let p = l.shapes.len();
            for j in 0..p {
                let value = matches!(rows[l.rows[j]].what, Kind::Value(_));
                let name = if value { letter(next) } else { String::new() };
                next += value as usize;
                for m in 0..l.rounds {
                    named[l.rows[m * p + j]] = (name.clone(), k, m)
                }
            }
        }
        let mut l = Listing { flow, rows, first: vec![], loops, named, notes: vec![], lists: 0 };
        for k in 0..l.loops.len() {
            let n = l.first_round(k);
            l.first.push(n)
        }
        l
    }

    /// The first round often looks different and is not part of the loop. The others are easier to read if they are
    /// counted from 1 then.
    fn first_round(&self, k: usize) -> usize {
        let x = &self.loops[k];
        let mut votes: BTreeMap<usize, usize> = BTreeMap::new();
        let mut vote = |from: u64, step: u64| {
            if step != 0 && from.is_multiple_of(step) && from / step <= MOST_SKIPPED {
                *votes.entry((from / step) as usize).or_default() += 1
            }
        };
        if x.rounds == 1 {
            return 0;
        }
        for s in &x.shapes {
            let _ = text(s, 0, &mut |c| {
                let own: Option<Vec<(u64, u8)>> = c
                    .iter()
                    .map(|t| match t {
                        Tree::Num(v, w) => Some((*v, *w)),
                        Tree::In { at, .. } => Some((*at, 64)),
                        Tree::Item(i) => {
                            let (_, l, m) = self.named[*i];
                            Some(((m + self.first.get(l)?) as u64, 64))
                        }
                        Tree::Op(..) => None,
                    })
                    .collect();
                let numbers: Vec<u64> = own.iter().flatten().map(|x| x.0).collect();
                if let Some((from, step)) = even(&numbers, own.map_or(64, |v| v[0].1)) {
                    vote(from, step)
                }
                Said::word(String::new())
            });
        }
        let plain = votes.get(&0).copied().unwrap_or(0);
        let best = votes.into_iter().max_by_key(|x| (x.1, std::cmp::Reverse(x.0)));
        best.filter(|x| x.1 > 1 && x.1 > plain).map_or(0, |x| x.0)
    }

    fn item(&self, i: usize, within: usize) -> String {
        let (name, l, m) = &self.named[i];
        if self.loops[*l].rounds == 1 || *l == within {
            name.clone()
        } else {
            format!("{name}[{}]", m + self.first[*l])
        }
    }

    /// The value in every round of the loop `k`, whose first round has the number `self.first[k]`.
    fn index(&self, k: usize, from: u64, step: u64) -> String {
        let from = (from as i64).wrapping_sub((step as i64).wrapping_mul(self.first[k] as i64));
        if self.first[k] > 0 && from < 0 {
            let i = if step == 1 { "i".to_string() } else { format!("{} * i", step as i64) };
            return format!("{i} - {}", from.unsigned_abs());
        }
        let from = from as u64;
        let i = match step as i64 {
            1 => "i".to_string(),
            -1 => return format!("{from} - i"),
            s @ ..=-1 => return format!("{from} - {} * i", -s),
            s => format!("{s} * i"),
        };
        if from == 0 {
            i
        } else {
            format!("{i} + {from}")
        }
    }

    fn noted(&mut self, k: usize, what: String) -> String {
        const L: [&str; 6] = ["K", "L", "M", "P", "Q", "R"];
        let n = self.lists;
        let name = if n < L.len() { L[n].to_string() } else { format!("K{}", n - L.len() + 1) };
        self.lists += 1;
        // counted from 0, the position in the list is the number of the round
        let range = match self.first[k] {
            0 => String::new(),
            n => format!("[{n}..{}]", n + self.loops[k].rounds - 1),
        };
        self.notes.push(format!("{name}{range} = {what}"));
        format!("{name}[i]")
    }

    fn input(&self, of: u32, at: &str, n: u8, turned: bool) -> String {
        let name = &self.flow.names[of as usize];
        if let Some(name) = name.strip_prefix(VALUE) {
            return if at == "0" { name.into() } else { format!("({name} >> 8 * {at})") };
        }
        let t = match n {
            1 => return format!("{name}[{at}]"),
            2 | 4 | 8 => format!("u{}:{name}[{at}]", 8 * n),
            _ => format!("{name}[{at}..+{n}]"),
        };
        if turned {
            format!("swap{}({t})", 8 * n)
        } else {
            t
        }
    }

    fn leaf(&mut self, k: usize, c: &[Tree]) -> Said {
        let one = |s: &Self, t: &Tree| match t {
            Tree::Num(v, w) => number(*v, *w),
            Tree::Item(i) => s.item(*i, usize::MAX),
            Tree::In { of, at, n, turned } => s.input(*of, &at.to_string(), *n, *turned),
            Tree::Op(..) => unreachable!(),
        };
        if c.len() == 1 || c.iter().all(|t| *t == c[0]) {
            return Said::word(one(self, &c[0]));
        }
        let numbers: Option<Vec<(u64, u8)>> =
            c.iter().map(|t| if let Tree::Num(v, w) = t { Some((*v, *w)) } else { None }).collect();
        if let Some(v) = numbers {
            let w = v[0].1;
            let plain: Vec<u64> = v.iter().map(|x| x.0).collect();
            if let Some((from, step)) = even(&plain, w) {
                let minus = step.wrapping_neg() & crate::dag::ones(w);
                let step = if minus < step { minus.wrapping_neg() } else { step };
                let binds = match (from == step.wrapping_mul(self.first[k] as u64), step) {
                    (true, 1) => 10,
                    (true, _) => 8,
                    _ => 7,
                };
                return Said(self.index(k, from, step), binds);
            }
            let t = list(&v);
            return Said::word(self.noted(k, t));
        }
        let inputs: Option<Vec<(u32, u64, u8, bool)>> = c
            .iter()
            .map(|t| if let Tree::In { of, at, n, turned } = t { Some((*of, *at, *n, *turned)) } else { None })
            .collect();
        if let Some(v) = inputs.filter(|v| v.iter().all(|x| (x.0, x.2, x.3) == (v[0].0, v[0].2, v[0].3))) {
            let at: Vec<u64> = v.iter().map(|x| x.1).collect();
            let place = match even(&at, 64) {
                Some((from, step)) => self.index(k, from, step),
                None => {
                    let t: Vec<String> = at.iter().take(MOST_LISTED).map(|a| a.to_string()).collect();
                    self.noted(k, t.join(" "))
                }
            };
            return Said::word(self.input(v[0].0, &place, v[0].2, v[0].3));
        }
        let place = |s: &Self, t: &Tree| {
            let Tree::Item(i) = t else { return None };
            let (name, l, m) = &s.named[*i];
            Some((name.clone(), *l, *m))
        };
        let first = place(self, &c[0]);
        let rest: Option<Vec<(String, usize, usize)>> = c[1..].iter().map(|t| place(self, t)).collect();
        if let Some(v) = rest.filter(|v| v.iter().all(|x| (&x.0, x.1) == (&v[0].0, v[0].1))) {
            let (name, l) = (v[0].0.clone(), v[0].1);
            let whole = first.as_ref().is_some_and(|f| (&f.0, f.1) == (&name, l));
            let rounds: Vec<u64> = v.iter().map(|x| x.2 as u64).collect();
            if l == k && whole && first.as_ref().unwrap().2 == 0 && rounds.iter().zip(1..).all(|(m, i)| *m == i) {
                return Said::word(name);
            }
            if l == k && rounds.iter().zip(1..).all(|(m, i)| *m + 1 == i) {
                let before = one(self, &c[0]);
                let note = format!("{name}[{}] = {before}", self.first[k] as i64 - 1);
                if !self.notes.contains(&note) {
                    self.notes.push(note)
                }
                return Said::word(format!("{name}[i-1]"));
            }
            if whole {
                let begin = self.first[l] as u64;
                let all: Vec<u64> = first.iter().map(|f| f.2 as u64).chain(rounds).map(|m| begin + m).collect();
                if let Some((from, step)) = even(&all, 64) {
                    return Said::word(format!("{name}[{}]", self.index(k, from, step)));
                }
                let t: Vec<String> = all.iter().take(MOST_LISTED).map(|a| a.to_string()).collect();
                let at = self.noted(k, t.join(" "));
                return Said::word(format!("{name}[{at}]"));
            }
        }
        let t: Vec<String> = c.iter().take(8).map(|t| one(self, t)).collect();
        let more = if c.len() > 8 { ", ..." } else { "" };
        Said::word(self.noted(k, format!("{}{more}", t.join(", "))))
    }

    /// The values of both sides, or the value itself.
    fn sides(&self, n: N) -> Option<[(u64, u8); 2]> {
        let d = &self.flow.f.dag;
        let mut x = *d.at(n);
        if x.f == F::Xor && x.w == 1 && d.number(x.b) == Some(1) {
            x = *d.at(x.a)
        }
        matches!(x.f, F::Eq | F::Ult | F::Slt).then(|| [x.a, x.b].map(|n| (d.val(n), d.width(n))))
    }

    /// Lines for the loop with number `k`.
    pub fn lines(
        &mut self,
        k: usize,
        mark: &dyn Fn(usize) -> Option<String>,
        place: &dyn Fn(&Row) -> String,
    ) -> Vec<(String, Option<usize>)> {
        let (numbers, rounds) = (self.loops[k].rows.clone(), self.loops[k].rounds);
        let p = numbers.len() / rounds;
        let mut out = vec![];
        let first = self.first[k];
        let ends = if rounds > 1 { "  " } else { "" };
        if rounds > 1 {
            out.push((format!("{} times, i = {first} to {}:", count(rounds as u64), first + rounds - 1), None))
        }
        for j in 0..p {
            let shape = self.loops[k].shapes[j].clone();
            let row = self.rows[numbers[j]].clone();
            let mut leaf = |c: &[Tree]| self.leaf(k, c);
            let said = text(&shape, 0, &mut leaf).0;
            let d = &self.flow.f.dag;
            let all: Vec<&Row> = (0..rounds).map(|m| &self.rows[numbers[m * p + j]]).collect();
            let line = match row.what {
                Kind::Value(n) => {
                    let w = d.width(n);
                    let v: Vec<(u64, u8)> =
                        all.iter().map(|r| if let Kind::Value(n) = r.what { (d.val(n), w) } else { (0, w) }).collect();
                    let marked = w < 32 || w == 64 && shape.wraps();
                    let said = if marked { format!("u{w}({said})") } else { said };
                    let mut from = vec![];
                    if rounds == 1 {
                        row.tree.leaves(&mut from);
                    }
                    let mut before: Vec<String> = vec![];
                    for t in from.into_iter().filter(|t| !matches!(t, Tree::Num(..))) {
                        let Some((v, w)) = self.flow.leaf_value(self.rows, t) else { continue };
                        let t = number(v, w);
                        if !before.contains(&t) {
                            before.push(t)
                        }
                    }
                    let name = &self.named[numbers[j]].0;
                    match before[..] {
                        [] => format!("{name} = {said}   = {}", list(&v)),
                        _ => format!("{name} = {said}   {} -> {}", before.join(", "), list(&v)),
                    }
                }
                Kind::Check(..) => {
                    let v: Vec<(N, bool)> = all
                        .iter()
                        .filter_map(|r| if let Kind::Check(n, v, _) = r.what { Some((n, v)) } else { None })
                        .collect();
                    let both = |n: N| {
                        self.sides(n)
                            .map_or(String::new(), |[a, b]| format!("{} and {}   ", number(a.0, a.1), number(b.0, b.1)))
                    };
                    let word = |v: bool| if v { "yes" } else { "no" };
                    let same = v.iter().all(|x| x.1 == v[0].1);
                    let turns: Vec<usize> = (1..v.len()).filter(|m| v[*m].1 != v[*m - 1].1).collect();
                    let how = match turns[..] {
                        _ if rounds == 1 => format!("{}{}", both(v[0].0), word(v[0].1)),
                        _ if same => {
                            format!("always {}, first {}last {}", word(v[0].1), both(v[0].0), both(v[rounds - 1].0))
                        }
                        [m] if m == rounds - 1 => {
                            format!(
                                "{} {} times, {}{} for i = {}",
                                word(v[0].1),
                                count(m as u64),
                                both(v[m].0),
                                word(v[m].1),
                                first + m
                            )
                        }
                        _ => {
                            let yes = v.iter().filter(|x| x.1).count();
                            format!("yes {} of {} times", count(yes as u64), count(rounds as u64))
                        }
                    };
                    format!("check {said}   {}", how.trim_end())
                }
                Kind::Target(n) => format!("jumps to a place that depends on {said}   = {:#x}", d.val(n)),
                Kind::Held(at, n) => {
                    let at = if rounds > 1 { self.index(k, at, 1) } else { at.to_string() };
                    let v: Vec<(u64, u8)> = all.iter().map(|r| (r.what.value(d), d.width(n))).collect();
                    let name = if self.flow.held_as.is_empty() { "the value" } else { &self.flow.held_as[..] };
                    match rounds {
                        1 if at == "0" => format!("{name} = {said}   = {}", list(&v)),
                        _ => format!("{name}[{at}] = {said}   = {}", list(&v)),
                    }
                }
                Kind::Given(n) => format!("given to the system: {said}   = {}", number(d.val(n), d.width(n))),
                Kind::Leaves(to, at, _) => {
                    let to = match to {
                        Place::Out(1, _) => "standard output",
                        Place::Out(..) => "error output",
                        Place::File(..) => "file",
                        Place::Stream(..) => "network",
                        _ => "outside",
                    };
                    let at = if rounds > 1 { self.index(k, at, 1) } else { at.to_string() };
                    format!("{to} [{at}] = {said}")
                }
            };
            let last = mark(numbers[(rounds - 1) * p + j]).map_or(String::new(), |m| format!("   {m}"));
            out.push((format!("{ends}{}  {}{last}", place(&row), line.trim_end()), Some(numbers[j])));
        }
        let notes = std::mem::take(&mut self.notes);
        out.extend(notes.into_iter().map(|n| (format!("{ends}  {n}"), None)));
        out
    }

    pub fn loops(&self) -> usize {
        self.loops.len()
    }

    pub fn rounds(&self, k: usize) -> usize {
        self.loops[k].rounds
    }
}

/// What `origin --to uses` and `--to compares` have in common.
struct Told {
    w: Flowed,
    rows: Vec<Row>,
    machine: Option<Found>,
    checks: u64,
    library: Vec<(Option<Call>, u64, u64)>,
    lookups: Vec<(u64, u64)>,
    never: u64,
    gaps: Vec<String>,
    tested: Tested,
}

/// Constants that are used one after another count as a table from this many places on.
const FEWEST_ENTRIES: usize = 3;
const MOST_TABLES: u64 = 1 << 16;
const MOST_HELD: u64 = 256;
/// Marks the name of a value that is not a row of bytes.
const VALUE: char = '=';
const MOST_BEHIND: u64 = 256;

impl Session {
    /// Follows an input as formulas along the path that was taken. `also` is constant data that
    /// gets a name, from the given moment on.
    pub fn flowed(
        &mut self,
        from: &[From],
        mut a: Moment,
        to: Moment,
        also: Option<(u64, &[(u64, u64)])>,
        want: Option<&Target>,
    ) -> Res<Flowed> {
        if from.iter().any(From::at_start) {
            a = self.stepped(a, to)
        }
        self.goto(a)?;
        if from.iter().any(|f| matches!(f.clone().parted().0, From::Env(_))) {
            self.env = crate::labels::env_of(&mut self.m).into_iter().map(|e| e.0).collect()
        }
        let mut f = Follower::new(from.to_vec(), &mut self.m);
        f.on_path();
        f.path.as_mut().unwrap().who = Some(Who::new(&self.names, &mut self.m));
        let mut tables = vec![];
        if let Some((at, list)) = also.filter(|x| x.0 < to.at) {
            let middle = Moment { at: at.max(a.at), ..to };
            f.start(&mut self.m.cpu);
            let r = self.follow(a, middle, &mut f);
            f.stop(&mut self.m.cpu);
            a = r?;
            self.goto(a)?;
            list.iter().for_each(|(at, n)| f.also(&mut self.m.cpu, *at, *n));
            tables = list.to_vec()
        }
        f.start(&mut self.m.cpu);
        let end = self.follow(a, to, &mut f);
        f.stop(&mut self.m.cpu);
        let end = end?;
        self.goto(end)?;
        tables.extend(from.iter().filter_map(|f| if let From::Mem(at, n) = f { Some((*at, *n)) } else { None }));
        let (mut names, mut at): (Vec<String>, Vec<(u32, u64)>) = Default::default();
        for (s, _) in &f.inputs {
            let (name, i) = self.short_name(*s, &tables);
            let k = names.iter().position(|n| *n == name).unwrap_or_else(|| {
                names.push(name);
                names.len() - 1
            });
            at.push((k as u32, i))
        }
        let held = match want {
            Some(t) if end.at == to.at => self.parts_of(&mut f, t),
            _ => vec![],
        };
        let mut r = Flowed {
            f,
            end,
            names,
            at,
            mixed: Mixed::default(),
            births: FxMap::default(),
            simple: false,
            held,
            held_as: String::new(),
        };
        r.simplify();
        Ok(r)
    }

    fn parts_of(&mut self, f: &mut Follower, t: &Target) -> Vec<N> {
        let c = &mut self.m.cpu;
        match t {
            Target::Reg(r, s, w) => {
                let n = f.reg(c, *r);
                vec![f.dag.cut(n, *s, 8 * *w)]
            }
            Target::Vec(r, a, w) => (0..*w).step_by(8).map(|i| f.vec(c, *r, a + i, (w - i).min(8))).collect(),
            Target::Mem(a, n) => {
                let size = if *n <= 8 && n.is_power_of_two() { *n } else { 1 };
                let mut v = vec![];
                for i in (0..(*n).min(MOST_HELD)).step_by(size as usize) {
                    let at = f.dag.con(a + i, 64);
                    v.extend(f.load(c, at, size as u8))
                }
                v
            }
            _ => vec![f.eflags(c, None)],
        }
    }

    pub fn short_name(&self, s: Source, tables: &[(u64, u64)]) -> (String, u64) {
        let wide = matches!(self.m.sys.os, pretend_os::Os::Windows(_));
        let unit = |a: u64| if wide { a / 2 } else { a };
        match s {
            Source::Arg(n, a) => (format!("args[{n}]"), unit(a)),
            Source::Env(n, a) => (format!("env:{}", self.env.get(n as usize).map_or("?", |n| n)), unit(a)),
            Source::Mem(a) => {
                let t = tables.iter().find(|t| a.wrapping_sub(t.0) < t.1).map_or(a, |t| t.0);
                (format!("{t:#x}"), a - t)
            }
            Source::Reg(r, a) if r < VECTORS => (format!("{VALUE}{}", self.reg_name(r as usize)), a),
            Source::Reg(r, a) => (crate::expr::vec_text(self.m.cpu.regs.arch, r - VECTORS), a),
            Source::Place(Place::File(id, a)) => {
                let path = self.m.sys.world.files.path_of(id as _);
                (path.rsplit(['/', '\\']).next().unwrap_or(&path).to_string(), a)
            }
            Source::Place(p) => {
                let name = match p {
                    Place::Input(_) => "stdin".into(),
                    Place::Typed(_) => "typed".into(),
                    Place::Stream(id, _) => self.stream_text(id),
                    Place::Random => "random".into(),
                    Place::Time => "clock".into(),
                    _ => "output".into(),
                };
                (name, crate::labels::offset(p))
            }
            _ => ("?".into(), 0),
        }
    }

    /// Everything that depends on the input, as rows. With `all`, also what is not a decision.
    fn told_uses(&mut self, from: Vec<From>, first: Moment, to: Moment, since: u64, wish: &Wish) -> Res<Told> {
        let want = if let Wish::Value(t) | Wish::Call(t) = wish { Some(t) } else { None };
        let mut w = self.flowed(&from, first, to, None, want)?;
        let mut t = self.rows_of(&mut w, since, wish);
        let asks = w.asks(&t.0);
        let mut machine = None;
        let mut gaps = vec![];
        if let (Some(a), Some(b)) = (asks.first().copied(), asks.last().copied()) {
            let main = self.begins(to.branch)?.at;
            let begin = main.min(a).max(b.saturating_sub(DENSE));
            if a < begin {
                gaps.push(format!("where the constants before {} came from", self.name(Moment { at: begin, ..to })))
            }
            let trail = self.constants_from(Moment { at: begin, ..to }, Moment { at: b + 1, ..to }, asks)?;
            let found = self.without_texts(recognize(&trail));
            let list = tables(&trail, &found);
            machine = found.into_iter().next();
            if !list.is_empty() {
                let mut more = self.flowed(&from, first, to, Some((begin, &list)), want)?;
                if !more.f.full && more.steps().len() <= w.steps().len() {
                    t = self.rows_of(&mut more, since, wish);
                    w = more
                }
            }
        }
        let (rows, checks, library, lookups, never) = t;
        let plain = *wish == Wish::Decisions(false) && machine.is_none();
        let tested = if rows.is_empty() || plain { Tested::default() } else { self.test_formulas(&w, &from, w.end)? };
        self.goto(w.end)?;
        Ok(Told { tested, w, rows, machine, checks, library, lookups, never, gaps })
    }

    #[allow(clippy::type_complexity)]
    fn rows_of(
        &mut self,
        w: &mut Flowed,
        since: u64,
        wish: &Wish,
    ) -> (Vec<Row>, u64, Vec<(Option<Call>, u64, u64)>, Vec<(u64, u64)>, u64) {
        let all = matches!(wish, Wish::Uses | Wish::Call(_));
        let steps: Vec<Step> = if matches!(wish, Wish::Value(_)) { vec![] } else { w.steps().to_vec() };
        let mut sinks: Vec<(u64, u64, Kind)> = vec![];
        let mut library: Vec<(Option<Call>, u64, u64)> = vec![];
        let (mut lookups, mut never, mut checks) = (vec![], 0u64, 0u64);
        // the same question again, in another disguise
        let mut asked: FxMap<N, ()> = FxMap::default();
        for s in steps.iter().filter(|s| s.at >= since) {
            let n = w.now(s.n);
            if w.f.dag.number(n).is_some() || s.how == Took::Decision && w.always(n) {
                never += 1;
                continue;
            }
            // a comparison of plain input is the business of the library, a calculated one is not
            if !s.own && s.how != Took::System && w.operations(n) < CALCULATED {
                match library.last_mut().filter(|l| l.0.map(|c| c.ret) == s.call.map(|c| c.ret)) {
                    Some(l) => l.2 += 1,
                    None => library.push((s.call, s.at, 1)),
                }
                continue;
            }
            match s.how {
                Took::Lookup => lookups.push((s.at, s.pc)),
                Took::Target => sinks.push((s.at, s.pc, Kind::Target(n))),
                Took::System if all => sinks.push((s.at, s.pc, Kind::Given(n))),
                Took::System => {}
                Took::Decision => {
                    let d = &mut w.f.dag;
                    let no = d.not(n);
                    if asked.insert(n, ()).is_some() || asked.contains_key(&no) {
                        continue;
                    }
                    let (x, y) = (d.split(n), d.split(no));
                    let parts = if y.len() > x.len() { y } else { x };
                    checks += 1;
                    let many = parts.len();
                    sinks.extend(parts.into_iter().map(|n| (s.at, s.pc, Kind::Check(n, w.f.dag.val(n) == 1, many))))
                }
            }
        }
        if all {
            for l in w.f.path.as_ref().unwrap().left.iter().filter(|l| l.at >= since) {
                for (i, n) in l.bytes.iter().enumerate().filter(|b| *b.1 != 0) {
                    sinks.push((l.at, l.pc, Kind::Leaves(l.place, l.from + i as u64, w.now(*n))))
                }
            }
        }
        for (i, n) in w.held.iter().enumerate() {
            let n = w.now(*n);
            if w.f.dag.number(n).is_none() {
                sinks.push((w.end.at, 0, Kind::Held(i as u64, n)))
            }
        }
        let rows = w.rows(sinks, if matches!(wish, Wish::Decisions(_)) { MOST_IN_CHECKS } else { MOST_OPS });
        (rows, checks, library, lookups, never)
    }

    /// What the program did right after its last decision.
    fn outcome_after(&mut self, at: u64) -> Option<String> {
        let out = self.m.sys.log.iter().find_map(|e| match e.what {
            What::Output { to, from, len } if e.at > at && matches!(to, 1 | 2) => Some((to, from, len)),
            _ => None,
        });
        if let Some((to, from, len)) = out {
            let mut b = vec![0; len.min(60) as usize];
            self.m.sys.world.out[to as usize - 1].read(from, &mut b);
            return Some(format!("before it printed {}", crate::say::text(&b, 60)));
        }
        self.m.sys.ended.as_ref().map(|e| format!("before it ended with {}", e.text))
    }

    pub fn uses(
        &mut self,
        from: Vec<From>,
        what: &str,
        (first, to): (Moment, Moment),
        since: u64,
        a: &Value,
    ) -> Res<Reply> {
        let t = self.aside(|s| s.told_uses(from, first, to, since, &Wish::Uses))?;
        let values = t.rows.iter().filter(|r| matches!(r.what, Kind::Value(_))).count() as u64;
        let head = match (values, t.checks) {
            _ if t.w.f.inputs.is_empty() => format!("nothing came in from {what}"),
            (0, 0) => format!("{what} was read, and nothing in the program depends on it"),
            (v, c) => format!("{what} goes into {} and {}", some(v, "value"), some(c, "decision")),
        };
        self.tell(t, head, to, true, a)
    }

    /// How a register or memory was calculated from input, as formulas.
    pub fn formula_of(&mut self, t: &Target, what: &str, value: &str, at: Moment, a: &Value) -> Res<Reply> {
        let from = crate::origin::outside();
        let start = Moment { branch: at.branch, at: 0 };
        let mut told = self.aside(|s| s.told_uses(from, start, at, 0, &Wish::Value(t.clone())))?;
        told.w.held_as = what.into();
        let head = match told.rows.is_empty() {
            true => format!("{what} = {value} does not depend on input, or only through decisions and addresses"),
            false => format!("{what} = {value} is calculated from input"),
        };
        self.tell(told, head, at, false, a)
    }

    /// What one call of a function calculates from its arguments, and from the memory they point to.
    pub fn trace_formula(&mut self, func: &str, a: &Value) -> Res<Reply> {
        let at = match a["at"].as_str() {
            Some(m) => self.moment(m)?,
            None => self.moment(&if func.contains('#') { func.to_string() } else { format!("first {func}") })?,
        };
        self.goto(at)?;
        let windows = matches!(self.m.sys.os, pretend_os::Os::Windows(_));
        let word = self.m.cpu.regs.word() as u64;
        let (mut from, mut names): (Vec<From>, Vec<(String, String)>) = Default::default();
        if self.m.cpu.regs.arch == Arch::X86 && word == 4 {
            // some conventions pass the first arguments in these
            from.extend([1, 2].map(|r| From::Reg(r, 0, 4)))
        }
        for i in 0..a["args"].as_u64().unwrap_or(4).min(16) as usize {
            let v = crate::expr::arg(&mut self.m, i).unwrap_or(0);
            let name = format!("arg{i}");
            match crate::expr::arg_place(&self.m.cpu.regs, windows, i) {
                crate::expr::ArgIn::Reg(r) => {
                    from.push(From::Reg(r, 0, word as u8));
                    names.push((format!("{VALUE}{}", self.reg_name(r as usize)), format!("{VALUE}{name}")))
                }
                crate::expr::ArgIn::Mem(at) => {
                    from.push(From::Mem(at, word));
                    names.push((format!("{at:#x}"), format!("{VALUE}{name}")))
                }
            }
            let mut b = vec![0; MOST_BEHIND as usize];
            let n = if v > 0xffff { self.m.cpu.peek(v, &mut b) } else { 0 };
            let code = self.m.cpu.mem.region(v).is_none_or(|g| g.prot & pretend_core::mem::X != 0);
            let twice = from.iter().any(|f| matches!(f, From::Mem(a, k) if v < a + k && *a < v + n as u64));
            if n > 0 && !code && !twice {
                let text = b[..n].iter().position(|c| !(9..127).contains(c)).filter(|k| *k > 2 && b[*k] == 0);
                from.push(From::Mem(v, text.map_or(n, |k| k + 1) as u64));
                names.push((format!("{v:#x}"), name))
            }
        }
        let (sp, reg) = (self.m.cpu.regs.sp(), self.m.cpu.regs.sp_reg() as u8);
        let back = crate::expr::return_address(&mut self.m.cpu).ok_or("the call has no return address")?;
        let cond = Expr::Bin(Op::Ge, Box::new(Expr::Reg(reg, 0, word as u8)), Box::new(Expr::Num(sp)));
        let back = self.m.cpu.regs.arch.code_at(back);
        let until = Until { addrs: HashSet::from([back]), cond: Some(cond), ..Default::default() };
        let end = self.search(at, &until)?;
        let to = end.unwrap_or(self.line.branch(at.branch).tip());
        self.goto(at)?;
        let ret = crate::origin::answer(&self.m.cpu.regs);
        let mut told = self.aside(|s| s.told_uses(from, at, to, 0, &Wish::Call(Target::Reg(ret, 0, word as u8))))?;
        for n in &mut told.w.names {
            if let Some((_, new)) = names.iter().find(|x| x.0 == *n) {
                *n = new.clone()
            }
        }
        told.w.held_as = "the result".into();
        let values = told.rows.iter().filter(|r| matches!(r.what, Kind::Value(_))).count() as u64;
        let head = format!(
            "{func} at {}: {} and {} depend on its arguments",
            self.name(at),
            some(values, "value"),
            some(told.checks, "decision")
        );
        let held = told.rows.iter().any(|r| matches!(r.what, Kind::Held(..)));
        let mut r = self.tell(told, head, to, true, a)?;
        self.goto(to)?;
        let v = self.m.cpu.regs.r[ret as usize];
        match end {
            None => r.gaps.push("the end of the call, it did not return".into()),
            Some(_) if !held => {
                r.line(format!("it returns {v:#x}, which depends on the arguments through decisions at most"));
            }
            _ => {}
        }
        Ok(r)
    }

    /// The decisions alone. `None` if there are none, or if the program hides nothing and `sure` is
    /// not set.
    pub fn decided(
        &mut self,
        from: Vec<From>,
        what: &str,
        (first, to): (Moment, Moment),
        since: u64,
        sure: bool,
        a: &Value,
    ) -> Res<Option<Reply>> {
        let t = self.aside(|s| s.told_uses(from, first, to, since, &Wish::Decisions(sure)))?;
        if t.rows.is_empty() || !sure && t.machine.is_none() {
            return Ok(None);
        }
        let head = format!("{} on {what}, without the machinery around them", some(t.checks, "decision"));
        self.tell(t, head, to, false, a).map(Some)
    }

    fn tell(&mut self, t: Told, head: String, to: Moment, fields: bool, a: &Value) -> Res<Reply> {
        let Told { w, rows, machine, checks, library, lookups, never, gaps, tested } = t;
        let mut r = Reply::new(format!("{head}, up to {}", self.full(w.end)));
        r.gaps = gaps;
        r.sure = match &tested {
            Tested { values: 0, .. } => "exact for this path, simplified by rules of arithmetic".into(),
            t => format!(
                "exact for this path, simplified by rules of arithmetic. In {} with other input the formulas gave the right value {}",
                some(t.runs, "run"),
                some(t.values, "time")
            ),
        };
        if let Some(m) = machine.as_ref().filter(|m| rows.iter().any(|r| m.runs(r.at))) {
            r.line(format!(
                "the program runs on an interpreter at {}, places are given as address in its byte code ({:#x} to {:#x}) and address of the instruction",
                self.show_addr(m.fetch), m.code.0, m.code.1
            ));
        }
        if fields {
            for t in w.fields().into_iter().take(8) {
                r.line(t);
            }
        }
        let last = rows.iter().rposition(|r| matches!(r.what, Kind::Check(..)));
        let outcome = last.and_then(|i| self.outcome_after(rows[i].at));
        let mark = |i: usize| {
            let own = (Some(i) == last)
                .then(|| outcome.as_ref().map_or("the last decision".into(), |o| format!("the last decision {o}")));
            match rows[i].what {
                Kind::Check(_, _, n) if n > 1 && rows.get(i + 1).is_none_or(|r| r.at != rows[i].at) => {
                    let one = format!("{n} parts of one decision");
                    Some(own.map_or(one.clone(), |o| format!("{one}, {o}")))
                }
                _ => own,
            }
        };
        let place = |x: &Row| match machine.as_ref().filter(|m| m.runs(x.at)).and_then(|m| m.step(x.at)) {
            Some(s) => format!("{:#x} {:#x}", s.code, x.pc),
            None if x.pc == 0 => "at the end".into(),
            None => format!("{:#x}", x.pc),
        };
        let mut l = Listing::new(&w, &rows);
        let mut data = vec![];
        for k in 0..l.loops() {
            for (t, row) in l.lines(k, &mark, &place) {
                if let Some(i) = row {
                    let x = &rows[i];
                    data.push(json!({
                        "at": self.name(self.home(Moment { at: x.at, ..to })), "pc": x.pc, "text": t.trim(),
                        "times": l.rounds(k), "kind": x.what.word(), "value": x.what.value(&w.f.dag),
                    }))
                }
                r.line(t);
            }
        }
        r.put("rows", data).put("decisions", checks);
        if let Some(m) = &machine {
            r.put("machine", json!({"at": m.fetch, "from": m.code.0, "to": m.code.1}));
        }
        if !library.is_empty() {
            r.line("in library functions, called from the program:")
                .put("library", library.iter().map(|l| l.2).sum::<u64>());
        }
        let mut late = 0;
        for (call, at, n) in library.iter().take(12) {
            let place = match call {
                Some(c) => {
                    let t = self.call_text(self.home(Moment { at: *at, ..to }), *c, &mut late)?;
                    format!("before {:#x}  {t}", c.ret)
                }
                None => "system code".into(),
            };
            r.line(format!("{place}   {}", some(*n, "decision")));
        }
        self.tell_late(&mut r, late);
        if library.len() > 12 {
            r.line(format!("and {}", some(library.len() as u64 - 12, "more call")));
        }
        if w.f.inputs.is_empty() {
            r.line("The program did not read it. pretend calls shows what it did read.");
        }
        if never > 0 {
            r.line(format!("{} left out, their outcome is the same for every input", some(never, "decision")));
        }
        if let Some((at, pc)) = lookups.first() {
            r.gaps.push(format!(
                "{} at an address that depends on the input, first {pc:#x} at {}: what was read there counts as a constant",
                some(lookups.len() as u64, "read"),
                self.name(self.home(Moment { at: *at, ..to }))
            ))
        }
        if let Some((pc, n)) = w.f.taken.iter().next() {
            let n = n + w.f.taken.values().skip(1).sum::<u64>();
            r.gaps.push(format!(
                "{} without a formula, they count as constants, first at {}  {}",
                some(n, "calculation"),
                self.show_addr(*pc),
                self.insn_text(*pc)
            ));
            r.sure = "partial, some calculations have no formula".into()
        }
        if let Some((at, pc)) = tested.wrong {
            r.line(format!(
                "WRONG: with other input the program had another value than the formula at {pc:#x}, {}. Do not rely on the formulas from there on",
                self.name(self.home(Moment { at, ..to }))
            ));
            r.sure = "exact for the values, but a formula failed a test".into()
        }
        if !w.simple {
            r.gaps.push("simplifications, there are too many formulas".into())
        }
        if !w.mixed.refused.is_empty() {
            let n = w.mixed.refused.len() as u64;
            r.gaps.push(format!("the simplified form of {}, it failed a check", some(n, "formula")))
        }
        if w.f.full {
            r.partly(format!("everything after {} is missing, there are too many formulas", self.name(w.end)));
        } else if w.end.at < to.at {
            self.cut_off(w.end, to)
        }
        r.gaps.push("paths that this run did not take".into());
        r.cut(crate::say::lines(a), "--lines with a higher number");
        Ok(r)
    }
}

/// How the formulas did with other input.
#[derive(Default)]
struct Tested {
    runs: u64,
    values: u64,
    wrong: Option<(u64, u64)>,
}

const MOST_TESTS: usize = 4;
const MOST_TESTING: Duration = Duration::from_millis(2500);

impl Session {
    /// Runs the program with other input and compares every value on the common path with what the
    /// formulas say.
    fn test_formulas(&mut self, w: &Flowed, from: &[From], to: Moment) -> Res<Tested> {
        let mut t = Tested::default();
        let [source] = from else { return Ok(t) };
        let source = source.clone().parted().0;
        let first = self.line.branch(0).first();
        let begin = self.stepped(Moment { branch: to.branch, at: first }, to);
        let spot = match &source {
            From::Input => Spot::Input,
            From::Args(n) => Spot::Args(Some(n.unwrap_or(1) as usize)),
            From::File(Some(p)) => Spot::File(p.clone()),
            _ => return Ok(t),
        };
        let base = self.before_these(std::slice::from_ref(&source), begin, begin)?;
        self.goto(base)?;
        let old = match (&source, &spot) {
            (From::Input, _) => self.m.sys.world.input.data.to_vec(),
            (_, Spot::Args(Some(n))) => match args_of(&mut self.m).into_iter().nth(*n) {
                Some(a) => crate::begin::read(&mut self.m, &a),
                None => return Ok(t),
            },
            (From::File(Some(p)), _) => match self.file_bytes(p) {
                Some(b) => b,
                None => return Ok(t),
            },
            _ => return Ok(t),
        };
        let d = &w.f.dag;
        let steps = w.steps();
        let roots: Vec<N> = steps.iter().map(|s| w.now(s.n)).collect();
        let cone = d.cone(&roots);
        let used: Vec<u64> = cone
            .iter()
            .filter(|n| d.at(**n).f == F::In)
            .filter_map(|n| match w.f.inputs[d.at(*n).a as usize].0 {
                Source::Arg(_, a) => Some(if matches!(self.m.sys.os, pretend_os::Os::Windows(_)) { a / 2 } else { a }),
                Source::Place(p) => Some(crate::labels::offset(p)),
                _ => None,
            })
            .filter(|a| (*a as usize) < old.len())
            .collect();
        if used.is_empty() {
            return Ok(t);
        }
        let snap = Arc::new(self.m.snap());
        let start = Instant::now();
        let mut seed = 0x9e37_79b9u64;
        let mut dice = |n: usize| {
            seed = (seed ^ seed >> 12).wrapping_mul(0x2545_f491_4f6c_dd1d).rotate_left(27);
            (seed >> 16) as usize % n
        };
        for round in 0..MOST_TESTS {
            if start.elapsed() * (round as u32 + 1) > MOST_TESTING * round.max(1) as u32 {
                break;
            }
            let mut new = old.clone();
            for _ in 0..1 + round {
                // late bytes keep more of the path
                let at = used[used.len() - 1 - dice(used.len().div_ceil(1 + round % 2))] as usize;
                let plain = (33..127).contains(&new[at]);
                new[at] = if plain { 33 + dice(94) as u8 } else { dice(256) as u8 }
            }
            self.here = None;
            self.m.restore(&snap);
            let e = crate::acts::edits(&mut self.m, [(&spot, Some(&Val::Bytes(new)))].into_iter())?;
            let id = self.line.next;
            let mut b = Branch::new(id, Some(base), snap.clone(), String::new());
            (b.rules, b.made) = (self.rules.version, self.line.made(base));
            record(&mut b, &mut self.m, e)?;
            b.mark(&mut self.m);
            let until = Until { count: Some(to.at + to.at / 4), ..Default::default() };
            let limits = Limits { time: MOST_TESTING, ..self.limits.clone() };
            let mut s = Search::new(&until, &limits, &self.brake, &self.m);
            let mut rules = self.rules.clone();
            live(&mut b, &mut self.m, &mut s, &mut rules);
            let tip = b.tip();
            self.here = None;
            self.line.branches.insert(id, b);
            let other = self.flowed(from, Moment { at: base.at + 1, ..tip }, tip, None, None);
            self.line.branches.remove(&id);
            self.here = None;
            let Ok(other) = other else { break };
            let now: HashMap<Source, u8> =
                other.f.inputs.iter().map(|(s, n)| (*s, other.f.dag.val(*n) as u8)).collect();
            let was = |i: u32| d.val(w.f.inputs[i as usize].1) as u8;
            let mut v = vec![];
            d.eval(&cone, |i| now.get(&w.f.inputs[i as usize].0).copied().unwrap_or_else(|| was(i)), &mut v);
            t.runs += 1;
            for ((a, b), root) in steps.iter().zip(other.steps()).zip(&roots) {
                if (a.pc, a.how) != (b.pc, b.how) || d.width(a.n) != other.f.dag.width(b.n) {
                    break;
                }
                let real = other.f.dag.val(b.n);
                t.values += 1;
                if v[*root as usize] != real {
                    t.wrong.get_or_insert((a.at, a.pc));
                    return Ok(t);
                }
                if a.how == Took::Decision && real != d.val(a.n) {
                    break;
                }
            }
        }
        Ok(t)
    }
}

/// Constant data that instructions combined with input, as ranges.
fn tables(t: &Trail, found: &[Found]) -> Vec<(u64, u64)> {
    let mut at: BTreeMap<u64, u64> = BTreeMap::new();
    for (_, _, label) in &t.told {
        for r in t.reads(*label) {
            if !found.iter().any(|f| r.at >= f.code.0 && r.at <= f.code.1) {
                at.insert(r.at, r.len as u64);
            }
        }
    }
    let mut v: Vec<(u64, u64, usize)> = vec![];
    for (a, n) in at {
        match v.last_mut() {
            Some(l) if a <= l.0 + l.1 + n => (l.1, l.2) = (l.1.max(a + n - l.0), l.2 + 1),
            _ => v.push((a, n, 1)),
        }
    }
    v.retain(|x| x.2 >= FEWEST_ENTRIES && x.1 <= MOST_TABLES);
    v.into_iter().map(|x| (x.0, x.1)).collect()
}
