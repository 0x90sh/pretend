//! `solve`: searches for an input that takes the program to a given place. Every jump that depends
//! on the input becomes a formula, one of them is negated, and the resulting input is run to reveal
//! the next jumps.

use crate::acts::{assign, edits, in_quotes, outcome, sets, Spot, Val};
use crate::brake::{limit, Brake};
use crate::dag::{Dag, F, N};
use crate::expr::{self, Expr, Op};
use crate::few;
use crate::follow::{Cond, Follower, Kind};
use crate::labels::{args_of, wants, From, Id, Sets, Source};
use crate::linear::{self, Equations};
use crate::look::{b64, split};
use crate::names::Own;
use crate::say::{some, text, Reply};
use crate::session::{Res, Session};
use crate::smt::{self, Answer, Byte, Question, Solver, GET};
use crate::timeline::*;
use crate::uses::Decided;
use pretend_core::code::Block;
use pretend_core::cpu::Seen as Touched;
use pretend_core::interp::Observer;
use pretend_core::Cpu;
use pretend_os::machine::{Flow, Place, Watcher};
use pretend_os::{Machine, Os, Snap};
use serde_json::{json, Value};
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Thing {
    name: String,
    spot: Spot,
    from: From,
    b: Vec<u8>,
    only: Option<Vec<usize>>,
    wide: bool,
    open: bool,
    each: Option<Vec<(u64, u64)>>,
}

/// An answer of the other side of a connection that may change: when the program waits for it, and what
/// happens at that moment besides.
#[derive(Default)]
struct Heard {
    at: Option<Moment>,
    then: Vec<Edit>,
}

struct Among {
    thing: usize,
    at: usize,
    n: usize,
    list: Vec<(u64, u64)>,
}

type Input = Vec<Vec<u8>>;

struct Goal {
    n: usize,
    parts: Vec<N>,
}

/// What was followed, and for each formula the numbers of the inputs that it depends on.
pub(crate) struct Seen {
    pub f: Follower,
    goals: Vec<Goal>,
    rules: Vec<N>,
    pub sets: Sets,
    pub of: Vec<Id>,
}

struct Run {
    input: Input,
    seen: Option<Seen>,
    new: bool,
}

impl Seen {
    pub fn new(f: Follower) -> Seen {
        let mut s = Seen { f, goals: vec![], rules: vec![], sets: Sets::default(), of: vec![] };
        s.grow();
        s
    }

    pub fn grow(&mut self) {
        for n in self.of.len()..self.f.dag.len() {
            let x = *self.f.dag.at(n as N);
            let s = if x.f == F::In {
                self.sets.one(x.a)
            } else {
                x.parts().fold(0, |s, p| self.sets.union(s, self.of[p as usize]))
            };
            self.of.push(s)
        }
    }

    pub fn share(&self, a: Id, b: Id) -> bool {
        let (a, b) = (self.sets.ranges(a), self.sets.ranges(b));
        a.iter().any(|x| b.iter().any(|y| x.0 < y.1 && y.0 < x.1))
    }

    fn alone(&self, n: N) -> bool {
        self.sets.ranges(self.of[n as usize]).iter().map(|r| r.1 - r.0).sum::<u32>() == 1
    }

    fn same(&self, n: N) -> bool {
        let x = self.f.dag.at(n);
        x.f == F::Eq && (self.f.dag.open(x.a) | self.f.dag.open(x.b)).count_ones() as usize >= MANY_BITS
    }
}

#[derive(Clone, Copy)]
enum Ask {
    Turn(usize),
    Hold(usize),
    Part(usize, usize),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stay {
    All,
    Way,
    /// Only what came after the jump last went the same way, since a loop over rules or names starts
    /// afresh there.
    Since,
    Bytes,
}

#[derive(Clone, Copy)]
struct Todo {
    run: usize,
    home: bool,
    ask: Ask,
    pc: u64,
    nth: u64,
    went: u64,
    other: u64,
    many: bool,
    kept: bool,
    spot: u64,
    key: u64,
    local: u64,
    stay: Stay,
    loose: bool,
    strict: bool,
    hard: bool,
    turns: u32,
}

type Rank = ((u32, u32), (bool, u32, u32, bool, u32), (Reverse<usize>, Reverse<usize>));
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Why {
    No,
    Fixed,
    Strayed,
    Open(String),
}

enum Got {
    Input(Input),
    No(Why),
    Later,
}

struct Asked {
    t: Todo,
    q: Question,
    names: HashMap<String, (usize, usize)>,
}

struct Work {
    things: Vec<Thing>,
    among: Vec<Among>,
    base: Moment,
    snap: Arc<Snap>,
    place: u64,
    cond: Option<Expr>,
    until: Until,
    back: Option<(u64, u64)>,
    quiet: Option<bool>,
    cut: bool,
    own: Own,
    /// Functions that compare texts. They decide like code of the program, wherever they are.
    compares: Vec<(u64, u64)>,
    near: (u64, u64),
    heard: Heard,
    runs: Vec<Run>,
    todo: Vec<Todo>,
    open: Vec<Asked>,
    lengths: Vec<(usize, Vec<u8>)>,
    stretched: Duration,
    grown: Instant,
    leads: HashMap<u64, bool>,
    ways: HashMap<u64, Vec<u64>>,
    local: HashMap<u64, HashMap<u64, u32>>,
    inside: HashMap<u64, u64>,
    done: HashSet<(u64, usize)>,
    edges: BTreeMap<u64, HashMap<u64, u32>>,
    stuck: BTreeMap<(u64, u64), Why>,
    seen: HashMap<u64, HashMap<u64, u32>>,
    had: HashSet<(u64, u64, u64)>,
    failed: HashMap<u64, u32>,
    asks: HashMap<u64, u32>,
    widened: HashSet<u64>,
    extra: usize,
    taken: BTreeMap<u64, u64>,
    exact: bool,
    arrived: u64,
    asked: u32,
    solver: Option<Solver>,
    lacks: bool,
    began: Instant,
    end: Instant,
    save: Option<String>,
    first: String,
    repairs: Vec<String>,
}

const SHORT: usize = 80;
const FOUND: &str = "found by solve";
const MOST_KEPT: usize = 1 << 21;
const LENGTHS: usize = 40;
/// The length of the first answer that is tried on a program that waits for one.
const ANSWER: usize = 32;
const BETWEEN: Duration = Duration::from_millis(400);
const QUICK: usize = 1 << 13;
const MOST_ARRIVALS: usize = 64;
/// How long the search waits for the solver. A slower question is asked again in the background.
const PATIENCE: Duration = Duration::from_millis(700);
/// A question that takes longer yields when others wait, and then gets four times as long.
const SLICE: Duration = Duration::from_secs(15);
const MOST_OPEN: usize = 3;
const MANY_BITS: usize = 8;
const MOST_WAYS: usize = 12;
const STEPS: u64 = 1 << 24;

struct First<'a> {
    from: &'a [From],
    at: Option<u64>,
}

impl Observer for First<'_> {
    const OPS: bool = false;
    fn insn(&mut self, _: &mut Cpu, _: &Block, _: usize) -> bool {
        self.at.is_some()
    }
}

impl Watcher for First<'_> {
    fn system(&mut self, m: &mut Machine, _: &[Touched], flows: &[Flow]) {
        if self.at.is_none() && flows.iter().any(|f| f.into && wants(self.from, m, f.place)) {
            self.at = Some(m.cpu.icount)
        }
    }
}

pub(crate) fn mix(h: u64, x: u64) -> u64 {
    (h.rotate_left(23) ^ x).wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

fn line_end(b: &[u8]) -> usize {
    b.iter().rposition(|c| !matches!(c, b'\r' | b'\n')).map_or(0, |i| i + 1)
}

fn longer(b: &[u8], n: usize) -> Vec<Vec<u8>> {
    let (text, line) = b.split_at(line_end(b));
    let mut r = text.to_vec();
    r.resize(n, r.last().copied().unwrap_or(b'A'));
    let mut all = vec![[&r, line].concat()];
    let from = text.iter().position(|c| c.is_ascii_alphanumeric()).unwrap_or(0);
    let to = text[from..].iter().position(|c| !c.is_ascii_alphanumeric()).map_or(text.len(), |i| from + i);
    if to > from && to < text.len() && to + n > text.len() + from {
        let mut r = text[..to].to_vec();
        r.resize(to + n - text.len(), text[to - 1]);
        all.push([&r, &text[to..], line].concat())
    }
    all
}

fn printable(b: u8) -> bool {
    (0x20..0x7f).contains(&b)
}

fn from_file(p: &str) -> From {
    From::File(Some(p.trim_start_matches("./").replace('\\', "/")))
}

fn within(d: &mut Dag, v: N, list: &[(u64, u64)]) -> N {
    let mut all = d.con(0, 1);
    for (a, b) in list {
        let (a, b) = (d.con(*a, d.width(v)), d.con(*b, d.width(v)));
        let (low, high) = (d.ult(v, a), d.ult(b, v));
        let out = d.or(low, high);
        let x = d.not(out);
        all = d.or(all, x)
    }
    all
}

/// More free bytes than this are a file or a message, not something a person typed.
const MOST_TYPED: usize = 48;
const MOST_REPAIRS: usize = 64;
const MOST_SHOWN: usize = 12;
const LONG_LOOP: usize = 16;
const MOST_OTHERS: usize = 12;

impl Work {
    /// Where to follow the input from. A program that waits for an answer reads it at the moment of the change.
    fn begins(&self, tip: Moment) -> Moment {
        Moment { at: self.base.at + self.heard.at.is_none() as u64, ..tip }
    }

    fn told(&mut self, old: &Input, new: &Input, further: Option<usize>) {
        let mut parts = vec![];
        for (t, (a, b)) in self.things.iter().zip(old.iter().zip(new)) {
            for i in (0..a.len()).filter(|i| a[*i] != b[*i]) {
                parts.push(format!("{}[{i}] = {:#04x}", t.name, b[i]))
            }
        }
        let how = match further {
            Some(n) => format!("led to {}", some(n as u64, "new question")),
            None => "led to the goal".into(),
        };
        self.repairs.push(format!("{} {how}", parts.join(", ")))
    }

    /// Inputs for which decision `k` goes the other way while those before it stay the same.
    fn others(
        &self,
        f: &mut crate::uses::Flowed,
        list: &[Decided],
        k: usize,
        input: &Input,
        m: &Machine,
    ) -> Vec<Input> {
        let names: Vec<Source> = f.f.inputs.iter().map(|x| x.0).collect();
        let place: Vec<Option<(usize, usize)>> = names.iter().map(|s| self.place_of(s, input, m)).collect();
        let own: Vec<u32> = (0..place.len() as u32).filter(|i| place[*i as usize].is_some()).collect();
        let now: Vec<u8> = f.f.inputs.iter().map(|x| f.f.dag.val(x.1) as u8).collect();
        let value = |i: u32| now[i as usize];
        let d = &mut f.f.dag;
        let hold = |d: &mut Dag, x: &Decided, yes: bool| if yes { x.n } else { d.not(x.n) };
        let root = hold(d, &list[k], !list[k].yes);
        let bytes = |d: &Dag, n: N| -> HashSet<u32> {
            d.cone(&[n]).iter().filter(|n| d.at(**n).f == F::In).map(|n| d.at(*n).a).collect()
        };
        let touched = bytes(d, root);
        let mut roots = vec![root];
        for x in list[..k].iter().rev().filter(|x| x.own).take(400) {
            if !bytes(d, x.n).is_disjoint(&touched) {
                let n = hold(d, x, x.yes);
                roots.push(n)
            }
        }
        let mut out: Vec<Input> = vec![];
        let offer = |out: &mut Vec<Input>, v: &[(u32, u8)]| {
            let mut new = input.clone();
            for (i, b) in v {
                if let Some((t, at)) = place[*i as usize] {
                    new[t][at] = *b
                }
            }
            if new != *input && self.fit(&new) == new && !out.contains(&new) {
                out.push(new)
            }
        };
        if let Some(v) = few::assign(d, root, &own, &value) {
            offer(&mut out, &v)
        }
        let mut order: Vec<u32> = touched.iter().copied().filter(|i| own.contains(i)).collect();
        order.sort_unstable();
        if order.len() <= 256 {
            let cone = d.cone(&roots);
            let mut v = vec![];
            d.eval(&cone, value, &mut v);
            for i in &order {
                // the nearest value is the smallest change
                let old = now[*i as usize];
                let mut near: Vec<u8> = (0..=255u8).filter(|b| *b != old).collect();
                near.sort_by_key(|b| b.abs_diff(old));
                for b in near {
                    d.eval(&cone, |k| if k == *i { b } else { value(k) }, &mut v);
                    if roots.iter().all(|r| v[*r as usize] == 1) {
                        offer(&mut out, &[(*i, b)]);
                        break;
                    }
                }
            }
        }
        if out.is_empty() {
            for pair in order.windows(2) {
                if let Some(Some(v)) = few::find(d, &roots, pair, &value, None) {
                    offer(&mut out, &v);
                    break;
                }
            }
        }
        out.truncate(MOST_OTHERS);
        out
    }

    fn place_of(&self, s: &Source, input: &Input, m: &Machine) -> Option<(usize, usize)> {
        let (i, at) = self.things.iter().enumerate().find_map(|(i, t)| {
            let at = match (s, &t.from) {
                (Source::Place(Place::Input(a)), From::Input) => *a,
                (Source::Place(p @ Place::File(_, a)), f @ From::File(_)) if wants(std::slice::from_ref(f), m, *p) => {
                    *a
                }
                (Source::Arg(n, a), From::Args(Some(k))) if n == k => {
                    if t.wide {
                        a / 2
                    } else {
                        *a
                    }
                }
                (Source::Mem(a), From::Mem(from, n)) if a.wrapping_sub(*from) < *n => a - from,
                (Source::Reg(r, a), From::Reg(k, from, _)) if r == k => a.wrapping_sub(*from as u64),
                (Source::Place(Place::Stream(s, a)), From::Stream(t, from)) if s == t && a >= from => a - from,
                _ => return None,
            };
            Some((i, at as usize))
        })?;
        let t = &self.things[i];
        (at < input[i].len() && t.only.as_ref().is_none_or(|o| o.contains(&at))).then_some((i, at))
    }

    fn now(&self) -> Input {
        self.fit(&self.things.iter().map(|t| t.b.clone()).collect())
    }

    fn fit(&self, input: &Input) -> Input {
        let mut r = input.clone();
        let inside = |l: &[(u64, u64)], v: u64| l.iter().any(|r| (r.0..=r.1).contains(&v));
        for (t, b) in self.things.iter().zip(&mut r) {
            let Some(each) = &t.each else { continue };
            for i in (0..line_end(b)).filter(|i| t.only.as_ref().is_none_or(|o| o.contains(i))) {
                if !inside(each, b[i] as u64) {
                    b[i] = each[0].0 as u8
                }
            }
        }
        for a in &self.among {
            let Some(b) = r[a.thing].get_mut(a.at..a.at + a.n) else { continue };
            if !inside(&a.list, expr::num(b)) {
                b.copy_from_slice(&a.list[0].0.to_le_bytes()[..a.n])
            }
        }
        r
    }

    fn rules(&self, f: &mut Follower, input: &Input, m: &Machine) -> Vec<N> {
        let mut at = HashMap::new();
        let mut v = vec![];
        for (s, n) in f.inputs.clone() {
            let d = &mut f.dag;
            let now = d.val(n);
            let Some(p) = self.place_of(&s, input, m) else {
                v.push(within(d, n, &[(now, now)]));
                continue;
            };
            at.insert(p, n);
            if let Some(each) = self.things[p.0].each.as_ref().filter(|_| p.1 < line_end(&input[p.0])) {
                v.push(within(d, n, each))
            }
            if matches!(self.things[p.0].from, From::Args(_)) {
                // a space or a quote would split the argument
                let may = if self.things[p.0].wide { (0x23, 0x7e) } else { (1, 0xff) };
                v.push(within(d, n, &[may, (now, now)]))
            }
        }
        for a in &self.among {
            let Some(b) = (0..a.n).map(|i| at.get(&(a.thing, a.at + i)).copied()).collect::<Option<Vec<N>>>() else {
                continue;
            };
            let d = &mut f.dag;
            let x = b[1..].iter().fold(b[0], |l, h| d.cat(*h, l));
            v.push(within(d, x, &a.list))
        }
        v
    }

    fn new_way(&self, s: &Seen) -> bool {
        s.f.conds
            .iter()
            .filter(|c| c.kind == Kind::Way)
            .any(|c| self.edges.get(&c.pc).is_none_or(|e| !e.contains_key(&c.went)))
    }

    fn learn(&mut self, run: usize) {
        let Run { input, seen: Some(s), .. } = &self.runs[run] else { return };
        let home = input.iter().zip(&self.things).all(|(b, t)| b.len() == t.b.len());
        let mut new = false;
        let todo = Todo {
            run,
            home,
            ask: Ask::Hold(0),
            pc: self.place,
            nth: 0,
            went: 0,
            other: 0,
            many: false,
            kept: false,
            spot: 0,
            key: 0,
            local: 0,
            stay: Stay::All,
            loose: false,
            strict: false,
            hard: false,
            turns: 0,
        };
        for (k, g) in s.goals.iter().enumerate() {
            let key = |i: usize| mix(mix(run as u64, k as u64), i as u64);
            self.todo.push(Todo { ask: Ask::Hold(k), key: key(0), ..todo });
            let holds = |n: &N| s.f.dag.val(*n) == 1;
            for (i, n) in g.parts.iter().enumerate() {
                if holds(n) {
                    new |= self.had.insert((self.place, i as u64, 0))
                } else if g.parts.iter().filter(|n| !holds(n)).count() > 1 {
                    self.todo.push(Todo { ask: Ask::Part(k, i), key: key(i + 1), ..todo })
                }
            }
        }
        let first = input.iter().fold(0, |h, b| mix(h, b.len() as u64));
        let mut h = first;
        let mut times: HashMap<u64, u64> = HashMap::new();
        let mut own: HashMap<u64, u64> = HashMap::new();
        for (i, c) in s.f.conds.iter().enumerate().filter(|c| c.1.kind != Kind::Sound) {
            let key = mix(h, c.pc);
            h = mix(key, c.went);
            let kept = c.kind == Kind::Kept;
            let own = own.entry(self.inside.get(&c.pc).copied().unwrap_or(0)).or_insert(first);
            let local = mix(*own, c.pc);
            *own = mix(local, c.went);
            *self.local.entry(local).or_default().entry(c.went).or_default() += 1;
            let times = times.entry(c.pc).or_default();
            let nth = *times;
            let spot = mix(mix(first, c.pc), nth);
            if !kept {
                *times += 1;
                new |= self.decides(c.pc) && self.had.insert((c.pc, nth, c.went));
                *self.seen.entry(spot).or_default().entry(c.went).or_default() += 1;
                *self.edges.entry(c.pc).or_default().entry(c.went).or_default() += 1
            }
            let w = self.ways.entry(key).or_default();
            if !w.contains(&c.went) {
                w.push(c.went);
                if c.goes != 0 || w.len() == 1 {
                    self.todo.push(Todo {
                        ask: Ask::Turn(i),
                        pc: c.pc,
                        nth,
                        went: c.went,
                        other: c.other,
                        many: c.goes != 0,
                        kept,
                        spot,
                        key,
                        local,
                        ..todo
                    })
                }
            }
        }
        self.runs[run].new = new
    }

    fn decides(&self, pc: u64) -> bool {
        self.own.has(pc) || self.compares.iter().any(|r| r.0 <= pc && pc < r.1)
    }

    /// Distance to the goal: 0 in its own function, 99 in a library.
    fn far(&self, pc: u64) -> u32 {
        match pc {
            _ if !self.decides(pc) => 99,
            _ if pc >= self.near.0 && pc < self.near.1 => 0,
            _ => 1 + (64 - pc.abs_diff(self.place).leading_zeros()) / 4,
        }
    }

    /// Order of the questions: the goal itself, jumps that lead to it, jumps that always went one
    /// way, then those tried least, with libraries last. With `local`, a jump whose function asked
    /// the same before goes behind the others; both orders take turns.
    fn rank(&self, t: &Todo, home: bool, local: bool) -> Rank {
        let failed = |at: u64| self.failed.get(&at).copied().unwrap_or(0);
        let tried = |ways: Option<&HashMap<u64, u32>>, at: u64| {
            ways.into_iter().flatten().filter(|e| *e.0 != t.went && !t.many).map(|e| e.1).sum::<u32>() + failed(at)
        };
        let far = self.far(t.pc);
        let (sort, last) = match t.ask {
            Ask::Hold(k) => (0, k),
            Ask::Part(k, _) => (1, k),
            Ask::Turn(k) if t.kept => (7, k),
            Ask::Turn(k) if self.leads.get(&t.other) == Some(&true) => (1, k),
            Ask::Turn(k) if t.stay == Stay::Bytes || t.strict => (6, k),
            Ask::Turn(k) if far < 99 && tried(self.edges.get(&t.pc), t.pc) == 0 => (2, k),
            Ask::Turn(k) if far < 99 && tried(self.seen.get(&t.spot), t.spot) == 0 => (3, k),
            Ask::Turn(k) if !local || tried(self.local.get(&t.local), t.local) == 0 => (4, k),
            Ask::Turn(k) => (5, k),
        };
        let asked = self.asks.get(&t.pc).copied().unwrap_or(0);
        let far = if sort > 2 { far + (asked + 1).ilog2() } else { far };
        let old = sort > 0 && !self.runs[t.run].new;
        (
            (sort.min(3), if t.hard { t.turns + (sort > 0) as u32 } else { 0 }),
            (sort > 2 && t.home != home, sort, far, old, asked),
            (Reverse(t.run), Reverse(last)),
        )
    }

    fn pick(&mut self, home: bool, local: bool) -> Option<(bool, Todo)> {
        let (ways, done) = (&self.ways, &self.done);
        self.todo.retain(|t| !matches!(t.ask, Ask::Turn(_)) || t.hard || !done.contains(&(t.key, ways[&t.key].len())));
        let hard = self.open.len() < MOST_OPEN && self.todo.iter().any(|t| t.hard);
        let (best, rank) = self
            .todo
            .iter()
            .enumerate()
            .filter(|t| t.1.hard == hard)
            .map(|t| (t.0, self.rank(t.1, home, local)))
            .min_by_key(|t| t.1)?;
        Some((rank.0 .0 < 3, self.todo.swap_remove(best)))
    }

    fn may(&self, input: &Input, (i, at): (usize, usize), b: u8) -> bool {
        let mut other = input.clone();
        other[i][at] = b;
        (printable(b) && b != b' ' || !printable(input[i][at])) && self.fit(&other) == other
    }

    fn equations(
        &self,
        s: &mut Seen,
        input: &Input,
        t: &Todo,
        m: &Machine,
    ) -> Option<(Equations, Vec<Option<(usize, usize)>>)> {
        let (n, root) = match t.ask {
            Ask::Hold(k) | Ask::Part(k, _) => {
                let g = s.goals.get(k)?;
                (g.n, g.parts.iter().fold(s.f.dag.con(1, 1), |all, n| s.f.dag.and(all, *n)))
            }
            Ask::Turn(_) => {
                let (i, c) =
                    s.f.conds
                        .iter()
                        .enumerate()
                        .filter(|c| c.1.kind == Kind::Way && c.1.pc == t.pc)
                        .nth(t.nth as usize)?;
                if c.goes != 0 || c.went != t.went {
                    return None;
                }
                (i, s.f.dag.not(c.n))
            }
        };
        s.grow();
        let set = s.of[root as usize];
        let bytes = |s: &Seen, set: Id| {
            s.sets
                .ranges(set)
                .iter()
                .flat_map(|r| r.0..r.1)
                .map(|i| Byte { i, name: String::new(), wish: Some((0x21, 0x7e)) })
                .collect::<Vec<_>>()
        };
        let held = s
            .rules
            .iter()
            .copied()
            .chain(s.f.conds[..n].iter().map(|c| c.n))
            .filter(|n| s.share(set, s.of[*n as usize]));
        let sums = |n: &N| s.same(*n) && linear::equations(&s.f.dag, &[*n], &bytes(s, s.of[*n as usize])).is_some();
        let roots: Vec<N> = [root].into_iter().chain(held.filter(|n| s.alone(*n) || sums(n))).collect();
        let set = roots.iter().fold(set, |all, n| s.sets.union(all, s.of[*n as usize]));
        let e = linear::equations(&s.f.dag, &roots, &bytes(s, set))?;
        let places = e.letters.iter().map(|l| self.place_of(&s.f.inputs[l.i as usize].0, input, m)).collect();
        Some((e, places))
    }

    fn left(&self) -> Duration {
        self.end.saturating_duration_since(Instant::now())
    }

    fn bytes(&self, t: &Todo, set: Id, m: &Machine) -> (Vec<Byte>, HashMap<u32, (usize, usize)>) {
        let Run { input, seen: Some(s), .. } = &self.runs[t.run] else { unreachable!() };
        let all: Vec<u32> = s.sets.ranges(set).iter().flat_map(|r| r.0..r.1).collect();
        let free: HashMap<u32, (usize, usize)> =
            all.iter().filter_map(|i| Some((*i, self.place_of(&s.f.inputs[*i as usize].0, input, m)?))).collect();
        let plain = |s: &str| s.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect::<String>();
        let one = |i: &u32| {
            let name =
                free.get(i).map_or(format!("fixed_{i}"), |(t, at)| format!("{}_{at}", plain(&self.things[*t].name)));
            Byte { i: *i, name, wish: free.get(i).filter(|p| printable(input[p.0][p.1])).map(|_| (0x21, 0x7e)) }
        };
        (all.iter().map(one).collect(), free)
    }

    fn quick(&mut self, t: &Todo, roots: &[N], set: Id, m: &Machine) -> Option<Got> {
        let (bytes, free) = self.bytes(t, set, m);
        let Run { input, seen: Some(s), .. } = &self.runs[t.run] else { unreachable!() };
        let d = &s.f.dag;
        let value = |i: u32| d.val(s.f.inputs[i as usize].1) as u8;
        let new = |v: &[(u32, u8)]| {
            let mut input = input.clone();
            v.iter().filter_map(|(i, x)| Some((free.get(i)?, *x))).for_each(|((t, at), x)| input[*t][*at] = x);
            Got::Input(input)
        };
        let own: Vec<u32> = s
            .sets
            .ranges(s.of[roots[0] as usize])
            .iter()
            .flat_map(|r| r.0..r.1)
            .filter(|i| free.contains_key(i))
            .collect();
        if own.is_empty() {
            return Some(Got::No(Why::No));
        }
        if self.save.as_ref().is_some_and(|s| s.is_empty() || self.decides(t.pc)) {
            let what = if matches!(t.ask, Ask::Turn(_)) { "the other branch" } else { "the condition" };
            self.save = Some(smt::text(d, roots, &bytes, &format!("{what} at {:#x}", t.pc)))
        }
        let cone = d.cone(roots);
        let mut v = vec![];
        d.eval(&cone, value, &mut v);
        let hold = |some: &[N], v: &[u64]| some.iter().all(|r| v[*r as usize] == 1);
        // one byte while the others stay: trying 256 values is faster than any solver
        let mut work = QUICK;
        for i in own.iter().copied() {
            let part: Vec<N> = cone.iter().copied().filter(|n| s.share(s.of[*n as usize], s.sets.one(i))).collect();
            if own.len() > 1 && work < part.len() {
                break;
            }
            work = work.saturating_sub(part.len());
            let plain = printable(value(i));
            let all = (0..=255u8)
                .chain(0..=255)
                .enumerate()
                .filter(|(k, b)| (*k < 256) == (plain && printable(*b)))
                .map(|x| x.1);
            let alone: Vec<N> = roots.iter().copied().filter(|r| s.of[*r as usize] == s.sets.one(i)).collect();
            let mut some = false;
            for b in all {
                d.eval(&part, |k| if k == i { b } else { value(k) }, &mut v);
                if hold(roots, &v) {
                    return Some(new(&[(i, b)]));
                }
                some |= hold(&alone, &v)
            }
            if !some {
                return Some(Got::No(Why::No));
            }
            d.eval(&part, value, &mut v)
        }
        match linear::solve(d, roots, &bytes, STEPS) {
            Answer::Is(v) => Some(new(&v
                .iter()
                .filter_map(|(n, x)| Some((bytes.iter().find(|b| b.name == *n)?.i, *x)))
                .collect::<Vec<_>>())),
            Answer::Never => Some(Got::No(Why::No)),
            Answer::Open(_) => {
                let all: Vec<u32> = free.keys().copied().collect();
                let plain = |i: u32, b: u8| !printable(value(i)) || printable(b) && b != b' ';
                let found = match few::find(d, roots, &all, &value, Some(&plain)) {
                    Some(None) => few::find(d, roots, &all, &value, None),
                    f => f,
                };
                found.map(|f| f.map_or(Got::No(Why::No), |v| new(&v)))
            }
        }
    }

    fn ask(&mut self, t: &Todo, roots: &[N], wish: &[N], set: Id, m: &Machine, brake: &Brake) -> Res<Got> {
        if self.solver.is_none() && !self.lacks {
            self.solver = Solver::find();
            self.lacks = self.solver.is_none()
        }
        let Some(solver) = &self.solver else {
            return Ok(Got::No(Why::Open("there is no solver".into())));
        };
        let (bytes, free) = self.bytes(t, set, m);
        let Run { input, seen: Some(s), .. } = &self.runs[t.run] else { unreachable!() };
        let d = &s.f.dag;
        let Some(plain) = smt::question(d, roots, &bytes, false) else { return Ok(Got::No(Why::No)) };
        self.asked += 1;
        let texts = [smt::question(d, &[roots, wish].concat(), &bytes, true), Some(plain)];
        let mut q = solver.begin(texts, self.left())?;
        let answer = if t.hard { None } else { q.wait(PATIENCE.min(self.left()), brake)? };
        let names = bytes.into_iter().filter_map(|b| Some((b.name, *free.get(&b.i)?))).collect();
        Ok(match answer {
            Some(a) => got(a, input, &names),
            None => {
                let t = Todo { hard: true, ..*t };
                if self.open.len() < MOST_OPEN {
                    self.open.push(Asked { t, q, names })
                } else {
                    self.todo.push(t)
                }
                Got::Later
            }
        })
    }

    fn make_room(&mut self) {
        if self.open.len() < MOST_OPEN || !self.todo.iter().any(|t| t.hard) {
            return;
        }
        if let Some(i) = self.open.iter().position(|a| a.q.age() > SLICE * 4u32.pow(a.t.turns.min(9))) {
            let t = self.open.swap_remove(i).t;
            self.todo.push(Todo { turns: t.turns + 1, ..t })
        }
    }

    fn answered(&mut self) -> Option<(Todo, Got)> {
        let (i, a) = self.open.iter_mut().enumerate().find_map(|(i, a)| Some((i, a.q.answer()?)))?;
        let Asked { t, names, .. } = self.open.swap_remove(i);
        Some((t, got(a, &self.runs[t.run].input, &names)))
    }
}

fn got(a: Answer, input: &Input, names: &HashMap<String, (usize, usize)>) -> Got {
    match a {
        Answer::Never => Got::No(Why::No),
        Answer::Open(w) => Got::No(Why::Open(w)),
        Answer::Is(v) => {
            let mut input = input.clone();
            v.iter().filter_map(|(n, x)| Some((names.get(n)?, *x))).for_each(|((t, at), x)| input[*t][*at] = x);
            Got::Input(input)
        }
    }
}

impl Session {
    fn among(&mut self, s: &str) -> Res<Vec<(u64, u64)>> {
        let t = s.trim();
        if let Some(l) = t.strip_prefix('{').and_then(|t| t.strip_suffix('}')) {
            return split(l)
                .iter()
                .filter(|x| !x.contains('{'))
                .map(|x| self.among(x))
                .collect::<Res<Vec<_>>>()
                .map(|v| v.concat());
        }
        let mut one = |s: &str| match self.value(s)? {
            Val::Num(n) => Ok(n),
            Val::Bytes(b) if b.len() == 1 => Ok(b[0] as u64),
            _ => Err(format!("{s} is not a single value")),
        };
        match t.split_once("..").filter(|_| !t.starts_with(['"', '\''])) {
            Some((a, b)) => Ok(vec![(one(a)?, one(b)?)]),
            None => one(t).map(|n| vec![(n, n)]),
        }
    }

    fn letters(&mut self, l: &str, r: Option<&str>) -> Res<Option<Vec<(u64, u64)>>> {
        let Some(r) = r else { return Ok(None) };
        let inside = in_quotes(r).unwrap_or(r).trim();
        let ends = inside
            .split_once("..")
            .is_some_and(|(a, b)| expr::number(a.trim()).is_some() && expr::number(b.trim()).is_some());
        if !ends && !(inside.starts_with('{') && inside.ends_with('}') && inside.len() > 2) {
            return Ok(None);
        }
        if in_quotes(r).is_some() {
            return Err(format!("{r} is text because of its quotes, but it looks like a set. Every character from a set: --set '{l}={inside}'. The literal text: {l}=hex:{}", crate::say::plain(inside.as_bytes())));
        }
        self.among(r).map(Some)
    }

    fn may_change(
        &mut self,
        list: &[String],
        begin: Moment,
        here: Moment,
        heard: &mut Heard,
    ) -> Res<(Vec<Thing>, Vec<Among>, Vec<String>)> {
        let (mut things, mut among): (Vec<Thing>, Vec<Among>) = (vec![], vec![]);
        let b = self.line.branch(begin.branch);
        let mut changed = Moment { at: begin.at.max(b.first()), ..begin };
        while b.steps.iter().any(|s| s.at == changed.at) {
            changed.at += 1
        }
        let windows = matches!(self.m.sys.os, Os::Windows(_));
        let given = |t: Option<&str>, s: &mut Session| {
            t.map(|t| s.value(t).or_else(|e| if t.contains(['"', '\'']) { Err(e) } else { Ok(Val::Bytes(t.into())) }))
                .transpose()
        };
        let arg = |s: &mut Session, i: usize| {
            let w = args_of(&mut s.m).into_iter().nth(i)?;
            Some(crate::begin::read(&mut s.m, &w))
        };
        let new = |name: &str, spot: Spot, from: From, b: Vec<u8>| Thing {
            name: name.into(),
            spot,
            from,
            b,
            only: None,
            wide: false,
            open: false,
            each: None,
        };
        let new_arg = |i: usize, b: Vec<u8>| Thing {
            wide: windows,
            open: true,
            ..new(&format!("args[{i}]"), Spot::Args(Some(i)), From::Args(Some(i as u32)), b)
        };
        for s in list {
            let (l, r) = match assign(s) {
                Some((l, r)) => (l, Some(r).filter(|r| !r.is_empty())),
                None => (s.trim(), None),
            };
            self.goto(if l.starts_with("args") {
                begin
            } else if l.starts_with("file") {
                changed
            } else {
                here
            })?;
            let (spot, long) = match self.spot(l) {
                Ok(s) => (s, None),
                Err(e) => match l
                    .strip_prefix("x:")
                    .and_then(|p| p.rsplit_once(':'))
                    .and_then(|(p, n)| Some((p, expr::number(n)?)))
                {
                    Some((p, n @ 1..=0x1_0000)) => (Spot::Mem(self.addr(p)?, 0), Some(n as usize)),
                    _ => return Err(e),
                },
            };
            let was = things.len();
            match spot {
                Spot::Input | Spot::InputAt(_) | Spot::File(_) | Spot::FileAt(..) => {
                    let (path, at) = match &spot {
                        Spot::InputAt(at) => (None, Some(*at as usize)),
                        Spot::File(p) => (Some(p), None),
                        Spot::FileAt(p, at) => (Some(p), Some(*at as usize)),
                        _ => (None, None),
                    };
                    let from = path.map_or(From::Input, |p| from_file(p));
                    let i = things.iter().position(|t| t.from == from).unwrap_or(was);
                    let set = if at.is_none() { self.letters(l, r)? } else { None };
                    let text = if at.is_none() && set.is_none() { given(r, self)? } else { None };
                    if i == was {
                        things.push(match path {
                            None => new("input", Spot::Input, from, self.m.sys.world.input.data.to_vec()),
                            Some(p) => {
                                let b = self.file_bytes(p).or(text.is_some().then(Vec::new)).ok_or(format!("there is no file {p} inside the machine"))?;
                                new(&format!("file:{p}"), Spot::File(p.clone()), from, b)
                            }
                        });
                        things[i].only = Some(vec![])
                    }
                    let t = &mut things[i];
                    if let Some(at) = at {
                        if at >= t.b.len() {
                            return Err(format!("{} has {}. To start with a longer one: --set {}=\"...\"", if path.is_some() { &t.name } else { "the input" }, some(t.b.len() as u64, "byte"), t.name));
                        }
                        if let Some(o) = &mut t.only {
                            o.push(at)
                        }
                        if let Some(r) = r {
                            among.push(Among { thing: i, at, n: 1, list: self.among(r)? })
                        }
                    } else {
                        (t.only, t.open, t.each) = (None, text.is_none(), set);
                        if let Some(Val::Bytes(b)) = text {
                            t.b = b
                        }
                    }
                }
                Spot::Args(Some(i)) => {
                    let set = self.letters(l, r)?;
                    let text = if set.is_none() { given(r, self)? } else { None };
                    let open = text.is_none();
                    let b = match text {
                        Some(Val::Bytes(b)) => b,
                        Some(_) => r.unwrap_or("").into(),
                        None => arg(self, i).ok_or(format!("the program has no args[{i}]. Give a starting value: --set args[{i}]=\"AAAA\""))?,
                    };
                    things.push(Thing { open, each: set, ..new_arg(i, b) })
                }
                Spot::Net(c) => {
                    let set = self.letters(l, r)?;
                    let text = if set.is_none() { given(r, self)? } else { None };
                    let t = self.reply(c, here, heard)?;
                    let open = text.is_none();
                    let b = if let Some(Val::Bytes(b)) = text { b } else { t.b };
                    things.push(Thing { open, each: set, b, ..t })
                }
                Spot::Args(None) if r.is_none() => {
                    for i in 1..args_of(&mut self.m).len() {
                        let b = arg(self, i).unwrap();
                        things.push(new_arg(i, b))
                    }
                }
                Spot::Mem(at, w) => {
                    let mut b = vec![0; long.unwrap_or(w as usize)];
                    self.m.cpu.peek(at, &mut b);
                    let mut set = None;
                    if w == 0 {
                        set = self.letters(l, r)?;
                        match if set.is_none() { given(r, self)? } else { None } {
                            Some(Val::Bytes(x)) if long.is_none_or(|n| n == x.len()) => b = x,
                            Some(_) if long.is_some() => return Err(format!("{r} does not have the length of {l}", r = r.unwrap_or(""))),
                            _ if b.is_empty() => return Err(format!("give the length of {l}: --set {l}:8. Or a starting value: --set '{l}=\"AAAAAAAA\"'")),
                            _ => {}
                        }
                    } else if let Some(r) = r {
                        among.push(Among { thing: was, at: 0, n: b.len(), list: self.among(r)? })
                    }
                    let from = From::Mem(at, b.len() as u64);
                    things.push(Thing { each: set, ..new(l, spot, from, b) })
                }
                Spot::Reg(n) => {
                    let Some(Expr::Reg(k, from, w)) = expr::reg_of(self.m.cpu.regs.arch, &n) else { return Err(format!("cannot solve for {n}")) };
                    let v = self.m.cpu.regs.r[k as usize] >> from;
                    if let Some(r) = r {
                        among.push(Among { thing: was, at: 0, n: w as usize, list: self.among(r)? })
                    }
                    things.push(new(l, Spot::Reg(n), From::Reg(k, from / 8, w), v.to_le_bytes()[..w as usize].to_vec()))
                }
                _ => return Err(format!("cannot solve for {l}. Possible: input, input[n], args, args[n], net, file:PATH, file:PATH[n], x:ADDR:8, u32:ADDR and registers")),
            }
        }
        if heard.at.is_some() && things.len() > 1 {
            return Err("net can only change alone, because it comes in later than other input".into());
        }
        if !list.is_empty() {
            return Ok((things, among, vec![]));
        }
        self.goto(changed)?;
        let b = self.m.sys.world.input.data.to_vec();
        if !b.is_empty() {
            things.push(Thing { open: true, ..new("input", Spot::Input, From::Input, b) })
        }
        self.goto(begin)?;
        for i in 1..args_of(&mut self.m).len() {
            let b = arg(self, i).unwrap();
            let files = &self.m.sys.world.files;
            if !b.is_empty() && files.find(&files.meant(&String::from_utf8_lossy(&b))).is_none() {
                things.push(new_arg(i, b))
            }
        }
        self.goto(changed)?;
        let mut files: Vec<String> = self.opened["files"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|f| crate::open::is_file(f))
            .filter_map(|f| Some(f["path"].as_str()?.to_string()))
            .collect();
        files.retain(|p| {
            self.file_bytes(p).is_some_and(|b| !b.is_empty() && !b.starts_with(b"\x7fELF") && !b.starts_with(b"MZ"))
        });
        if things.is_empty() {
            if let Ok(t) = self.reply(None, here, heard) {
                return Ok((vec![t], among, files));
            }
            return Err(match files.first() {
                Some(f) => format!("the program only read files, and those change only when named: pretend solve {} PLACE --set 'file:{f}'", self.id),
                None => format!("the program read no input that could change. Give it any first, then solve again, which also tries other lengths: pretend run {} --at main@0 --stdin AAAAAAAA", self.id),
            });
        }
        Ok((things, among, files))
    }

    /// The last answer that a connection got before a moment, or the one that the program waits for.
    fn reply(&mut self, conn: Option<u32>, here: Moment, heard: &mut Heard) -> Res<Thing> {
        let old = self.line.changes_before(here).into_iter().find_map(|(at, s)| {
            let i = s.edits.iter().position(
                |e| matches!(e, Edit::Net { conn: c, data, .. } if !data.is_empty() && conn.is_none_or(|x| x == *c)),
            )?;
            let Edit::Net { conn, data, close } = &s.edits[i] else { unreachable!() };
            let end = close.then(|| Edit::Net { conn: *conn, data: vec![], close: true });
            Some((at, *conn, data.clone(), end.into_iter().chain(s.edits[i + 1..].iter().cloned()).collect()))
        });
        let (at, conn, b, then) = match old {
            Some(x) => x,
            None => {
                self.goto(here)?;
                let n = &self.m.sys.world.net;
                let c = conn.or(n.turn).or(n.conns.iter().filter(|c| !c.1.closed).last().map(|c| c.0));
                let c = c.filter(|c| n.conns.get(*c).is_some()).ok_or(
                    "the program got nothing over a connection and waits for nothing. pretend run FILE --net play lets it connect",
                )?;
                (here, c, vec![b'A'; ANSWER], vec![])
            }
        };
        self.goto(at)?;
        let w = &self.m.sys.world;
        let c = w.net.conns.get(conn).ok_or(format!("there is no connection {conn}"))?;
        if let Some(v) = c.encryption() {
            return Err(format!("this connection is encrypted ({v}), so its bytes say nothing about what the program compares. Stop behind the decryption and free the text in memory: --at MOMENT --set x:ADDRESS:LENGTH"));
        }
        if c.udp {
            return Err("answers over UDP cannot change here. Free the bytes in memory instead: --at MOMENT --set x:ADDRESS:LENGTH".into());
        }
        let p = w.pipes.get(c.pipes[0]).ok_or("this connection is closed")?;
        let from = From::Stream(c.pipes[0], p.pos() + p.len() as u64);
        *heard = Heard { at: Some(at), then };
        let spot = Spot::Net(Some(conn));
        Ok(Thing { name: "net".into(), spot, from, b, only: None, wide: false, open: true, each: None })
    }

    pub fn file_bytes(&mut self, p: &str) -> Option<Vec<u8>> {
        let files = &self.m.sys.world.files;
        let id = files.find(&files.meant(p))?;
        self.m.file_whole(id).map(|b| b.to_vec())
    }

    pub fn before_these(&mut self, from: &[From], begin: Moment, here: Moment) -> Res<Moment> {
        if from.iter().any(|f| matches!(f, From::Mem(..) | From::Reg(..))) {
            return Ok(here);
        }
        let tip = self.line.branch(begin.branch).tip();
        if from.iter().any(|f| matches!(f, From::Args(_))) || tip.at <= begin.at {
            return Ok(begin);
        }
        self.goto(begin)?;
        self.here = None;
        let mut f = First { from, at: None };
        self.line.replay(&mut self.m, tip, Some(&mut f))?;
        Ok(f.at.map_or(begin, |at| Moment { at: (at - 1).max(begin.at), ..begin }))
    }

    fn go(&mut self, w: &mut Work, input: &Input) -> Res<Result<Seen, String>> {
        self.here = None;
        self.m.restore(&w.snap);
        let vals: Vec<Val> = input.iter().map(|b| Val::Bytes(b.clone())).collect();
        let mut e = edits(&mut self.m, w.things.iter().zip(&vals).map(|(t, v)| (&t.spot, Some(v))))?;
        e.extend(w.heard.then.iter().cloned());
        let id = self.line.next;
        let mut b = Branch::new(id, Some(w.base), w.snap.clone(), String::new());
        (b.rules, b.made, b.fresh) = (self.rules.version, self.line.made(w.base), self.line.fresh(w.base));
        record(&mut b, &mut self.m, e)?;
        b.mark(&mut self.m);
        self.rules.wanted = vec![];
        let (mut stops, mut home, mut seen) = (vec![], None, None);
        let (mut halt, mut there) = self.on(w, &mut b, &mut stops, &mut home, w.quiet == Some(true));
        if home.is_some_and(|h| h == self.m.cpu.icount) && self.m.sys.ended.is_none() {
            let tip = b.tip();
            self.line.branches.insert(id, b);
            let s = self.watch(w, input, tip, &stops, home);
            b = self.line.branches.remove(&id).unwrap();
            let s = s?;
            if s.f.full || !w.new_way(&s) {
                self.here = None;
                return Ok(Ok(s));
            }
            let n = stops.len();
            (halt, there) = self.on(w, &mut b, &mut stops, &mut home, false);
            seen = Some(s).filter(|_| stops.len() == n)
        }
        self.m.want = None;
        self.m.cpu.set_watch(vec![]);
        let said = match halt {
            Halt::Reached(_) if self.m.cpu.regs.at() != w.place => {
                format!("it came to {}", self.show_addr(self.m.cpu.regs.at()))
            }
            _ => outcome(&halt, &mut self.m, &w.snap, true),
        };
        if w.first.is_empty() {
            w.first = said.clone()
        }
        let tip = b.tip();
        if there {
            b.what = FOUND.into();
            self.line.branches.insert(id, b);
            self.line.next += 1;
            (self.cur, self.here) = (tip, Some(tip));
            return Ok(Err(said));
        }
        if let Halt::Failed(e) = halt {
            return Err(e);
        }
        w.exact &= matches!(halt, Halt::Ended | Halt::Reached(_));
        self.here = None;
        if let Some(s) = seen {
            return Ok(Ok(s));
        }
        self.line.branches.insert(id, b);
        let s = self.watch(w, input, tip, &stops, home);
        self.line.branches.remove(&id);
        self.here = None;
        s.map(Ok)
    }

    fn on(
        &mut self,
        w: &mut Work,
        b: &mut Branch,
        stops: &mut Vec<u64>,
        home: &mut Option<u64>,
        short: bool,
    ) -> (Halt, bool) {
        let limits = Limits { time: w.left(), ..self.limits.clone() };
        loop {
            let mut s = Search::new(&w.until, &limits, &self.brake, &self.m);
            let h = live(b, &mut self.m, &mut s, &mut self.rules);
            let at = self.m.cpu.regs.at();
            if matches!(h, Halt::Reached(_)) && w.back.is_some_and(|b| b.0 == at) {
                if self.m.cpu.regs.sp() < w.back.unwrap().1 {
                    continue;
                }
                *home = Some(self.m.cpu.icount);
                if short {
                    return (h, false);
                }
                continue;
            }
            if !matches!(h, Halt::Reached(_)) || at != w.place {
                return (h, false);
            }
            w.arrived += 1;
            if w.cond.as_ref().is_none_or(|c| c.is_true(&mut self.m)) {
                return (h, true);
            }
            stops.push(self.m.cpu.icount);
            if stops.len() == MOST_ARRIVALS {
                w.exact = false;
                return (h, false);
            }
        }
    }

    fn watch(&mut self, w: &mut Work, input: &Input, tip: Moment, stops: &[u64], home: Option<u64>) -> Res<Seen> {
        self.goto(w.begins(tip))?;
        self.here = None;
        let mut f = Follower::new(w.things.iter().map(|t| t.from.clone()).collect(), &mut self.m);
        let mut goals = vec![];
        f.start(&mut self.m.cpu);
        for at in stops {
            self.line.replay(&mut self.m, Moment { at: *at, ..tip }, Some(&mut f))?;
            if f.full {
                break;
            }
            f.stop(&mut self.m.cpu);
            let mut parts = vec![];
            for c in w.cond.as_ref().unwrap().every() {
                let now = c.is_true(&mut self.m);
                let n = formula(c, &mut f, &mut self.m)
                    .map(|n| truth(&mut f.dag, n))
                    .filter(|n| f.dag.val(*n) == now as u64);
                parts.push(match n {
                    Some(n) => n,
                    None if now => f.dag.con(1, 1),
                    None => f.no_formula(),
                })
            }
            goals.push(Goal { n: f.conds.len(), parts });
            f.start(&mut self.m.cpu)
        }
        let home = home.filter(|h| w.quiet != Some(false) && stops.iter().all(|s| s < h));
        if let Some(at) = home.filter(|_| !f.full) {
            self.line.replay(&mut self.m, Moment { at, ..tip }, Some(&mut f))?
        }
        let asked = f.conds.len();
        if home.is_some() && w.quiet.is_some() {
            w.cut = true
        } else if !f.full {
            self.line.replay(&mut self.m, tip, Some(&mut f))?;
            w.quiet = home.map(|_| f.conds.len() == asked).or(w.quiet)
        }
        f.stop(&mut self.m.cpu);
        self.brake.check()?;
        // a crash may still lead there, through an exception handler
        w.exact &= !f.full && f.taken.is_empty() && f.conds.iter().all(|c| c.kind != Kind::Sound);
        f.taken.iter().for_each(|(pc, n)| _ = w.taken.insert(*pc, *n));
        let rules = w.rules(&mut f, input, &self.m);
        let mut s = Seen { f, goals, rules, sets: Sets::default(), of: vec![] };
        s.grow();
        Ok(s)
    }

    fn next_run(&mut self, w: &mut Work, input: Input) -> Res<Option<String>> {
        if w.fit(&input) != input {
            return Ok(None);
        }
        let s = match self.go(w, &input)? {
            Err(said) => {
                w.runs.push(Run { input, seen: None, new: false });
                return Ok(Some(said));
            }
            Ok(s) => s,
        };
        w.runs.push(Run { input, seen: Some(s), new: false });
        w.own.loaded(&self.m);
        for c in &w.runs[w.runs.len() - 1].seen.as_ref().unwrap().f.conds {
            if !w.inside.contains_key(&c.pc) {
                w.inside.insert(c.pc, self.extent(c.pc).0);
            }
        }
        w.learn(w.runs.len() - 1);
        let new: HashSet<u64> = w.todo.iter().map(|t| t.other).filter(|o| !w.leads.contains_key(o)).collect();
        for o in new {
            let leads = o != 0 && self.leads(o, w.place);
            w.leads.insert(o, leads);
        }
        let size = |r: &Run| r.seen.as_ref().map_or(0, |s| s.f.dag.len());
        let mut all: usize = w.runs.iter().map(size).sum();
        let last = w.runs.len() - 1;
        for r in &mut w.runs[..last] {
            if all <= MOST_KEPT {
                break;
            }
            all -= size(r);
            r.seen = None
        }
        Ok(None)
    }

    fn turn(&mut self, w: &mut Work, t: &mut Todo, said: Option<Got>) -> Res<Got> {
        if w.runs[t.run].seen.is_none() {
            let input = w.runs[t.run].input.clone();
            let again = self.go(w, &input)?.ok().filter(|s| match t.ask {
                Ask::Hold(k) | Ask::Part(k, _) => k < s.goals.len(),
                Ask::Turn(i) => s.f.conds.get(i).is_some_and(|c| c.pc == t.pc),
            });
            let Some(s) = again else {
                w.exact = false;
                return Ok(Got::No(Why::Open("the time ran out".into())));
            };
            w.runs[t.run].seen = Some(s)
        }
        let s = w.runs[t.run].seen.as_mut().unwrap();
        let mut wish = vec![];
        let (n, roots) = match t.ask {
            Ask::Hold(k) => (s.goals[k].n, s.goals[k].parts.clone()),
            Ask::Part(k, i) => {
                let g = &s.goals[k];
                (
                    g.n,
                    [g.parts[i]].into_iter().chain(g.parts.iter().copied().filter(|n| s.f.dag.val(*n) == 1)).collect(),
                )
            }
            Ask::Turn(i) => {
                if let Some(g) = s.goals.iter().find(|g| g.n > i) {
                    wish = g.parts.iter().copied().filter(|n| s.f.dag.val(*n) == 1).collect()
                }
                let c = s.f.conds[i];
                let d = &mut s.f.dag;
                let root = match c.goes {
                    0 => d.not(c.n),
                    g => w.ways[&t.key].iter().fold(d.con(1, 1), |all, v| {
                        let v = d.con(*v, d.width(g));
                        let is = d.eq(g, v);
                        let no = d.not(is);
                        d.and(all, no)
                    }),
                };
                (i, vec![root])
            }
        };
        let root = roots.into_iter().fold(s.f.dag.con(1, 1), |all, n| s.f.dag.and(all, n));
        if s.f.dag.number(root) == Some(0) {
            return Ok(Got::No(Why::No));
        }
        s.grow();
        let mut set = s.of[root as usize];
        let (mut way, mut kept) = (vec![root], vec![]);
        let conds = &s.f.conds[..n];
        let since = match t.ask {
            Ask::Hold(k) | Ask::Part(k, _) => k.checked_sub(1).map_or(0, |k| s.goals[k].n),
            Ask::Turn(_) => conds
                .iter()
                .rposition(|c| c.kind != Kind::Kept && (c.pc, c.went) == (t.pc, t.went))
                .map_or(0, |i| i + 1),
        };
        let recent: HashSet<N> = conds[since..].iter().map(|c| c.n).collect();
        let mut left: Vec<(N, Kind)> =
            s.rules.iter().map(|r| (*r, Kind::Way)).chain(conds.iter().map(|c: &Cond| (c.n, c.kind))).collect();
        loop {
            let before = set;
            for (n, kind) in std::mem::take(&mut left) {
                let o = s.of[n as usize];
                if s.share(set, o) {
                    set = s.sets.union(set, o);
                    if kind == Kind::Kept { &mut kept } else { &mut way }.push(n)
                } else {
                    left.push((n, kind))
                }
            }
            if set == before {
                break;
            }
        }
        wish.retain(|n| s.f.dag.number(*n).is_none() && s.sets.union(set, s.of[*n as usize]) == set);
        let all = [&way[..], &kept].concat();
        let rules: HashSet<N> = s.rules.iter().copied().collect();
        let must = |n: &N| *n == root || s.alone(*n) || rules.contains(n) || s.same(*n);
        let bytes: Vec<N> = way.iter().copied().filter(must).collect();
        let new: Vec<N> = way.iter().copied().filter(|n| must(n) || recent.contains(n)).collect();
        let far = w.far(t.pc) == 99 || t.kept;
        let less = if far { &way } else { &new };
        let steps = [(Stay::All, &all), (Stay::Way, &way), (Stay::Since, less)];
        let mut open = t.hard && said.is_none();
        if !t.hard {
            let mut last = usize::MAX;
            for (stay, roots) in steps {
                if roots.len() == last {
                    continue;
                }
                (t.stay, last) = (stay, roots.len());
                match w.quick(t, roots, set, &self.m) {
                    Some(Got::No(_)) => {}
                    Some(got) => return Ok(got),
                    None => {
                        open = true;
                        break;
                    }
                }
            }
        }
        if open {
            let most = steps.iter().find(|s| s.0 == t.stay).map_or(&bytes, |s| s.1);
            // what is unsatisfiable with fewer constraints stays so with more, so the rest goes
            // along as wishes
            let least = if t.strict || t.stay == Stay::Bytes { most } else { less };
            t.loose = least.len() < most.len();
            wish.extend(most);
            let got = w.ask(t, least, &wish, set, &self.m, &self.brake)?;
            w.exact &= !matches!(got, Got::No(Why::Open(_)));
            let Got::No(Why::No) = got else { return Ok(got) };
        }
        if t.stay != Stay::Bytes && !t.strict && !far {
            (t.stay, t.loose, t.hard) = (Stay::Bytes, false, false);
            let said = if bytes.len() < less.len() { w.quick(t, &bytes, set, &self.m) } else { Some(Got::No(Why::No)) };
            match said {
                Some(Got::No(_)) => {}
                Some(got) => return Ok(got),
                None => {
                    w.todo.push(Todo { hard: true, ..*t });
                    return Ok(Got::No(Why::Fixed));
                }
            }
        }
        Ok(Got::No(if w.taken.is_empty() && kept.is_empty() { Why::No } else { Why::Fixed }))
    }

    /// Handles a check of all letters at once by running every way a single letter can take on its
    /// own, which shows what each letter adds to the check.
    fn widen(&mut self, w: &mut Work, t: &Todo) -> Res<Option<String>> {
        if t.kept || t.many || w.far(t.pc) == 99 || !w.widened.insert(mix(t.spot, t.pc)) {
            return Ok(None);
        }
        let input = w.runs[t.run].input.clone();
        let Some(mut s) = w.runs[t.run].seen.take() else { return Ok(None) };
        let e = w.equations(&mut s, &input, t, &self.m);
        w.runs[t.run].seen = Some(s);
        let Some((mut all, places)) = e.filter(|e| e.0.rows.len() >= MANY_BITS) else { return Ok(None) };
        let end = Instant::now() + w.left() / 3;
        let mut wrong = [0u64; 4];
        for (k, p) in places.iter().enumerate() {
            let Some(p) = *p else { continue };
            for _ in 0..MOST_WAYS {
                let Some(b) = (0..=255u8).find(|b| {
                    !linear::has(&all.letters[k].may, *b) && !linear::has(&wrong, *b) && w.may(&input, p, *b)
                }) else {
                    break;
                };
                if Instant::now() > end {
                    return Ok(None);
                }
                let mut other = input.clone();
                other[p.0][p.1] = b;
                let mut s = match self.go(w, &other)? {
                    Err(said) => {
                        w.runs.push(Run { input: other, seen: None, new: false });
                        return Ok(Some(said));
                    }
                    Ok(s) => s,
                };
                w.extra += 1;
                let e = w.equations(&mut s, &other, t, &self.m);
                if e.is_none_or(|(e, there)| there != places || !all.join(k, &e))
                    || !linear::has(&all.letters[k].may, b)
                {
                    let i = s.f.inputs.iter().position(|x| w.place_of(&x.0, &other, &self.m) == Some(p));
                    let own = i.map(|i| s.sets.one(i as u32));
                    let asks: Vec<N> =
                        s.f.conds.iter().map(|c| c.n).filter(|n| Some(s.of[*n as usize]) == own).collect();
                    let (cone, mut v) = (s.f.dag.cone(&asks), vec![]);
                    for x in 0..=255u8 {
                        s.f.dag.eval(&cone, |_| x, &mut v);
                        if x == b || !asks.is_empty() && asks.iter().all(|n| v[*n as usize] == 1) {
                            wrong[x as usize / 64] |= 1 << (x % 64)
                        }
                    }
                }
            }
        }
        let Some(v) = all.solve(STEPS) else { return Ok(None) };
        let mut input = input;
        places.iter().zip(v).filter_map(|(p, x)| Some(((*p)?, x))).for_each(|((i, at), x)| input[i][at] = x);
        self.next_run(w, input)
    }

    fn after(&mut self, w: &mut Work, mut t: Todo, got: Got) -> Res<Option<String>> {
        let got = match got {
            Got::No(Why::No) if t.hard => self.turn(w, &mut t, Some(Got::No(Why::No)))?,
            g => g,
        };
        let ways = w.ways.get(&t.key).map_or(0, |v| v.len());
        let known = |w: &Work| [w.edges.get(&t.pc).map_or(0, |e| e.len()), w.seen.get(&t.spot).map_or(0, |e| e.len())];
        let before = known(w);
        let why = match got {
            Got::Later => return Ok(None),
            Got::No(why) => Some(why),
            Got::Input(input) => {
                if let Some(said) = self.next_run(w, input)? {
                    return Ok(Some(said));
                }
                let strayed = w.ways.get(&t.key).is_none_or(|v| v.len() == ways);
                if strayed && t.loose && t.stay != Stay::Since {
                    w.todo.push(Todo { hard: true, strict: true, turns: 0, ..t })
                } else {
                    w.exact &= !(strayed && t.stay == Stay::All)
                }
                strayed.then_some(Why::Strayed)
            }
        };
        for (at, (old, new)) in [t.pc, t.spot].into_iter().zip(before.into_iter().zip(known(w))) {
            *w.failed.entry(at).or_default() += (old == new) as u32
        }
        if t.stay == Stay::Bytes && why.is_some() {
            if let Some(said) = self.widen(w, &t)? {
                return Ok(Some(said));
            }
        }
        if let Some(why) = why.filter(|_| !t.kept) {
            let old = w.stuck.entry((t.pc, t.nth)).or_insert(why.clone());
            *old = why.max(old.clone())
        }
        Ok(None)
    }

    /// Runs an input along the path that it takes and returns its decisions, with the bytes and the
    /// value of each, or what the program said when it got to the goal.
    fn path_of(&mut self, w: &mut Work, input: &Input) -> Res<Result<(crate::uses::Flowed, Vec<Decided>), String>> {
        self.here = None;
        self.m.restore(&w.snap);
        let vals: Vec<Val> = input.iter().map(|b| Val::Bytes(b.clone())).collect();
        let mut e = edits(&mut self.m, w.things.iter().zip(&vals).map(|(t, v)| (&t.spot, Some(v))))?;
        e.extend(w.heard.then.iter().cloned());
        let id = self.line.next;
        let mut b = Branch::new(id, Some(w.base), w.snap.clone(), String::new());
        (b.rules, b.made) = (self.rules.version, self.line.made(w.base));
        record(&mut b, &mut self.m, e)?;
        b.mark(&mut self.m);
        self.rules.wanted = vec![];
        let (halt, there) = self.on(w, &mut b, &mut vec![], &mut None, false);
        self.m.want = None;
        self.m.cpu.set_watch(vec![]);
        let tip = b.tip();
        if there {
            let said = outcome(&halt, &mut self.m, &w.snap, true);
            b.what = FOUND.into();
            self.line.branches.insert(id, b);
            self.line.next += 1;
            (self.cur, self.here) = (tip, Some(tip));
            return Ok(Err(said));
        }
        self.line.branches.insert(id, b);
        self.here = None;
        let from: Vec<From> = w.things.iter().map(|t| t.from.clone()).collect();
        let f = self.flowed(&from, w.begins(tip), tip, None, None);
        self.line.branches.remove(&id);
        self.here = None;
        w.extra += 1;
        let f = f?;
        let list = f.decisions();
        Ok(Ok((f, list)))
    }

    /// Changes the bytes that the last decision depended on, as few as possible, until the program
    /// decides otherwise, and goes on with the next one. This suits files, where most bytes are
    /// right.
    fn repair(&mut self, w: &mut Work) -> Res<Option<String>> {
        let end = Instant::now() + w.left() / 3;
        let mut input = w.now();
        let (mut f, mut list) = match self.path_of(w, &input)? {
            Ok(x) => x,
            Err(said) => {
                w.runs.push(Run { input, seen: None, new: false });
                return Ok(Some(said));
            }
        };
        let mut tried: HashSet<Input> = HashSet::from([input.clone()]);
        let mut before: Vec<Input> = vec![];
        for _ in 0..MOST_REPAIRS {
            self.brake.check()?;
            let mut better = None;
            let known: HashSet<(u64, u64)> = list.iter().filter(|x| x.own).map(|x| f.about(x)).collect();
            // the refusal is one of the last decisions, and hardly one that was asked in a long loop. A result that
            // the program only prints is decided on in its runtime
            let mut often: HashMap<u64, usize> = HashMap::new();
            list.iter().for_each(|x| *often.entry(x.pc).or_default() += 1);
            let mut order: Vec<usize> = (0..list.len()).collect();
            order.sort_by_key(|k| (!list[*k].own, often[&list[*k].pc] / LONG_LOOP, Reverse(*k)));
            'found: for k in order.into_iter().take(MOST_REPAIRS) {
                for new in w.others(&mut f, &list, k, &input, &self.m) {
                    if Instant::now() > end {
                        return Ok(None);
                    }
                    if !tried.insert(new.clone()) {
                        continue;
                    }
                    let (g, other) = match self.path_of(w, &new)? {
                        Ok(x) => x,
                        Err(said) => {
                            w.told(&input, &new, None);
                            w.runs.push(Run { input: new, seen: None, new: false });
                            return Ok(Some(said));
                        }
                    };
                    // further means that the program asks something that it has not asked before
                    let asks: HashSet<(u64, u64)> = other.iter().filter(|x| x.own).map(|x| g.about(x)).collect();
                    let further = asks.difference(&known).count();
                    if further > 0 {
                        w.told(&input, &new, Some(further));
                        better = Some((new, g, other));
                        break 'found;
                    }
                }
            }
            match better {
                Some(b) => {
                    before.push(input);
                    (input, f, list) = b
                }
                None => {
                    // one of several ways to satisfy a rule may break another one
                    let Some(last) = before.pop() else { return Ok(None) };
                    w.repairs.push("a dead end, the last change was taken back".into());
                    input = last;
                    match self.path_of(w, &input)? {
                        Ok(x) => (f, list) = x,
                        Err(_) => return Ok(None),
                    }
                }
            }
        }
        Ok(None)
    }

    fn search_input(&mut self, w: &mut Work) -> Res<Option<String>> {
        if w.things.iter().map(|t| t.only.as_ref().map_or(t.b.len(), |o| o.len())).sum::<usize>() > MOST_TYPED {
            if let Some(said) = self.repair(w)? {
                return Ok(Some(said));
            }
        }
        let input = w.now();
        if let Some(said) = self.next_run(w, input)? {
            return Ok(Some(said));
        }
        let long = self.m.cpu.icount - w.base.at;
        w.until.count = Some(w.base.at + 20 * long + 50_000_000);
        let mut turn = 0u32;
        loop {
            self.brake.check()?;
            if let Some((t, got)) = w.answered() {
                if let Some(said) = self.after(w, t, got)? {
                    return Ok(Some(said));
                }
                continue;
            }
            w.make_room();
            turn += 1;
            let home = turn % 2 == 1;
            let next = w.pick(home, turn % 4 < 2);
            let soon = 4 * w.stretched < w.began.elapsed();
            let late = w.grown.elapsed() > BETWEEN;
            if next.as_ref().is_none_or(|(new, t)| if *new { late } else { soon || !(home && t.home) }) {
                if let Some((i, b)) = w.lengths.pop() {
                    w.grown = Instant::now();
                    let t0 = Instant::now();
                    w.todo.extend(next.map(|n| n.1));
                    let mut input = w.now();
                    input[i] = b;
                    let input = w.fit(&input);
                    if let Some(said) = self.next_run(w, input)? {
                        return Ok(Some(said));
                    }
                    w.stretched += t0.elapsed();
                    continue;
                }
            }
            let Some((_, mut t)) = next else {
                if w.open.is_empty() {
                    if !w.exact || !w.cut {
                        return Ok(None);
                    }
                    // "there is none" only holds when every run was followed to its end
                    (w.cut, w.quiet) = (false, Some(false));
                    let all: Vec<Input> = w.runs.iter().map(|r| r.input.clone()).collect();
                    for input in all {
                        if let Some(said) = self.next_run(w, input)? {
                            return Ok(Some(said));
                        }
                    }
                    continue;
                }
                std::thread::sleep(Duration::from_millis(2));
                continue;
            };
            *w.asks.entry(t.pc).or_default() += 1;
            if !t.hard {
                w.done.insert((t.key, w.ways.get(&t.key).map_or(0, |v| v.len())));
            }
            let got = self.turn(w, &mut t, None)?;
            if let Some(said) = self.after(w, t, got)? {
                return Ok(Some(said));
            }
        }
    }

    pub fn cmd_solve(&mut self, a: &Value) -> Res<Reply> {
        let t0 = Instant::now();
        let to = a["place"]
            .as_str()
            .ok_or(format!("solve needs a place to reach: pretend solve {} ADDRESS", self.id))?
            .trim()
            .to_string();
        let back = self.cur;
        let here = a["at"].as_str().map_or(Ok(back), |m| self.moment(m))?;
        self.goto(here)?;
        let place = self.place_of(&to)?;
        let mut until = Until { addrs: HashSet::from([place]), ..Default::default() };
        for x in a["avoid"].as_str().map(split).unwrap_or_default() {
            until.addrs.insert(self.place_of(&x)?);
        }
        let cond = a["where"].as_str().map(|e| self.expr(e)).transpose()?;
        let time = Duration::from_secs(a["time"].as_u64().unwrap_or(60).clamp(1, 86400));
        let span = self.brake.within(time);
        let (tip, first) = (self.line.branch(here.branch).tip(), self.line.branch(0).first());
        let mut begin = Moment { branch: tip.branch, at: first };
        while begin.at < tip.at && self.line.done(Moment { at: begin.at + 1, ..begin }) == begin.at + 1 - first {
            begin.at += 1
        }
        let mut heard = Heard::default();
        let (things, among, files) = self.may_change(&sets(&a["set"]), begin, here, &mut heard)?;
        let from: Vec<From> = things.iter().map(|t| t.from.clone()).collect();
        let base = match heard.at {
            Some(at) => at,
            None => self.before_these(&from, begin, here)?,
        };
        let main = self.begins(base.branch)?;
        let mut out = None;
        if (1..=base.at).contains(&main.at) {
            self.goto(main)?;
            out =
                expr::return_address(&mut self.m.cpu).map(|r| (self.m.cpu.regs.arch.code_at(r), self.m.cpu.regs.sp()));
            out = out.filter(|b| until.addrs.insert(b.0))
        }
        self.goto(base)?;
        let own = self.names.own(&mut self.m);
        let (low, high, _) = self.extent(place);
        let compares = self.names.all_that(&mut self.m, crate::library::compares_texts);
        let compares = compares.into_iter().map(|at| self.extent(at)).map(|x| (x.0, x.1)).collect();
        let mut lengths = vec![];
        for (i, t) in things.iter().enumerate().filter(|t| t.1.open) {
            let n = line_end(&t.b);
            let mut all: Vec<usize> = (1..=LENGTHS).filter(|k| *k != n).collect();
            if !matches!(t.from, From::Args(_)) {
                all.extend([16 * n, 4 * n].iter().filter(|k| (n + 1..1024).contains(k)))
            }
            lengths.extend(all.into_iter().flat_map(|k| longer(&t.b, k)).map(|b| (i, b)))
        }
        let snap = Arc::new(self.m.snap());
        let exact = things.iter().all(|t| !t.wide);
        let mut w = Work {
            things,
            among,
            base,
            snap,
            place,
            cond,
            until,
            back: out,
            quiet: None,
            cut: false,
            own,
            compares,
            near: (low, high),
            heard,
            runs: vec![],
            todo: vec![],
            open: vec![],
            lengths,
            stretched: Duration::ZERO,
            grown: t0,
            leads: HashMap::new(),
            ways: HashMap::new(),
            local: HashMap::new(),
            inside: HashMap::new(),
            done: HashSet::new(),
            edges: BTreeMap::new(),
            stuck: BTreeMap::new(),
            seen: HashMap::new(),
            had: HashSet::new(),
            failed: HashMap::new(),
            asks: HashMap::new(),
            widened: HashSet::new(),
            extra: 0,
            taken: BTreeMap::new(),
            exact,
            arrived: 0,
            asked: 0,
            solver: None,
            lacks: false,
            began: t0,
            end: t0 + time,
            save: (a["save"] == true).then(String::new),
            first: String::new(),
            repairs: vec![],
        };
        let found = match self.search_input(&mut w) {
            Err(e) if !self.brake.on() => return Err(e),
            Err(_) => {
                w.exact = false;
                None
            }
            Ok(f) => f,
        };
        let waits: Vec<(Todo, Duration)> = w.open.drain(..).map(|a| (a.t, a.q.age())).collect();
        w.exact &= waits.is_empty();
        for (t, age) in &waits {
            w.stuck.insert((t.pc, t.nth), Why::Open(smt::late(*age)));
        }
        drop(span);
        self.brake.check()?;
        let goal =
            format!("{}{}", self.show_addr(place), a["where"].as_str().map_or(String::new(), |e| format!(" with {e}")));
        let used = format!(
            "{} of the program, {} to z3, {:.1} s",
            some((w.runs.len() + w.extra) as u64, "run"),
            some(w.asked as u64, "question"),
            t0.elapsed().as_secs_f64()
        );
        let mut r = match &found {
            Some(said) => {
                let mut r = Reply::new(format!("FOUND an input that gets to {goal}   {}", self.full(self.cur)));
                self.show_found(&w, said, &mut r);
                r
            }
            None => {
                self.here = None;
                self.goto(back)?;
                let mut r = Reply::new(format!("NOTHING FOUND that gets to {goal}"));
                self.show_stuck(&w, time, &mut r);
                if !files.is_empty() {
                    r.line(format!(
                        "files stayed as they are: {}. To change one: --set 'file:{}'",
                        files.join(", "),
                        files[0]
                    ));
                }
                r
            }
        };
        if !w.repairs.is_empty() {
            r.line("one change after another:");
            // the last one says how it ended
            let (n, last) = (w.repairs.len(), 3);
            let gone = if n > MOST_SHOWN { MOST_SHOWN - last..n - last } else { n..n };
            for (i, t) in w.repairs.iter().enumerate() {
                if i == gone.start {
                    r.line(format!("  ... {} more", gone.len()));
                }
                if !gone.contains(&i) {
                    r.line(format!("  {t}"));
                }
            }
        }
        r.line(used);
        if a["at"].is_null() && self.line.branch(tip.branch).what == FOUND {
            let l = format!(
                "it started from {}, the input that solve found before. To start from the original input: --at main@0",
                Session::branch_name(tip.branch)
            );
            r.line(l);
        }
        r.put("found", found.is_some());
        if let Some(t) = &w.save {
            let t = if t.is_empty() { "; no question was asked\n" } else { t };
            r.put("raw", json!({"b64": b64(t.as_bytes())}));
        }
        Ok(r)
    }

    fn show_found(&mut self, w: &Work, said: &str, r: &mut Reply) {
        let mut all = json!({});
        for (t, b) in w.things.iter().zip(&w.runs.last().unwrap().input) {
            all[&t.name] = match std::str::from_utf8(b) {
                Ok(s) => s.into(),
                Err(_) => json!({"hex": crate::say::plain(b)}),
            };
            let new = b.iter().zip(&t.b).filter(|x| x.0 != x.1).count();
            if b.len() == t.b.len() && (b.len() > SHORT || new < b.len() / 8) {
                changed(t, b, r);
                continue;
            }
            let v = if matches!(t.spot, Spot::Reg(_) | Spot::Mem(_, 1..)) {
                format!("{:#x}", expr::num(b))
            } else {
                text(b, 300)
            };
            r.line(format!("{} = {v}{}", t.name, if *b == t.b { "   as it was" } else { "" }));
        }
        r.line(format!("run with it: it is {said}"));
        r.sure = "exact, the program was run with it".into();
        r.put("at", self.name(self.cur)).put("input", all);
        r.next(format!("pretend look {} regs, stack", self.id));
        if w.things.iter().any(|t| t.from == From::Input) {
            r.next(format!("pretend look {} input --save FILE", self.id));
        }
    }

    fn show_stuck(&mut self, w: &Work, time: Duration, r: &mut Reply) {
        if w.arrived > 0 {
            r.line(format!("it got there {}, but the condition did not hold", some(w.arrived, "time")));
        }
        let as_is = w.now().iter().zip(&w.things).all(|(b, t)| *b == t.b);
        r.line(format!("{}: {}", if as_is { "as it is now" } else { "with the first allowed values" }, w.first));
        let both = |pc: u64, nth: u64| w.had.iter().filter(|h| h.0 == pc && h.1 == nth).count() > 1;
        let mut open: BTreeMap<(u32, u64, Why), Vec<u64>> = BTreeMap::new();
        for ((pc, nth), why) in &w.stuck {
            if !both(*pc, *nth) && (w.far(*pc) < 99 || w.edges.get(pc).is_none_or(|e| e.len() < 2)) {
                open.entry((w.far(*pc), *pc, why.clone())).or_default().push(nth + 1)
            }
        }
        for t in &w.todo {
            if w.edges.get(&t.pc).is_some_and(|e| e.len() == 1) && !w.stuck.keys().any(|s| s.0 == t.pc) {
                let nth = open.entry((w.far(t.pc), t.pc, Why::Open("no longer tried".into()))).or_default();
                nth.push(t.nth + 1);
                nth.sort();
                nth.dedup()
            }
        }
        let turned = w.edges.values().filter(|e| e.len() > 1).count();
        r.line(format!("{} of {} that tested the input went both ways", turned, some(w.edges.len() as u64, "jump")));
        if !open.is_empty() {
            r.line("not inverted:");
        }
        for ((_, pc, why), nth) in open.iter().take(8) {
            let why = match why {
                Why::No => "no input does it on the paths that were seen",
                Why::Fixed => "no input does it while some values stay as they were",
                Why::Strayed => "the run with the new input took a different path",
                Why::Open(w) => w,
            };
            let when = match &nth[..] {
                _ if w.edges.get(pc).is_none_or(|e| e.len() < 2) => String::new(),
                [n] => format!("the {}: ", nth_time(*n)),
                [n, .., _] => format!("{} times, first the {}: ", nth.len(), nth_time(*n)),
                [] => String::new(),
            };
            let l = format!("  {}  {}   {when}{why}", self.show_addr(*pc), self.insn_text(*pc));
            r.line(l);
        }
        if open.len() > 8 {
            r.line(format!("  and {}", some(open.len() as u64 - 8, "other place")));
        }
        r.put(
            "stuck",
            json!(open
                .iter()
                .map(|((_, pc, why), nth)| json!({"pc": pc, "times": nth, "why": why.word()}))
                .collect::<Vec<_>>()),
        );
        if let Some(t) =
            w.things.iter().find(|t| matches!(t.spot, Spot::Input | Spot::Args(_) | Spot::File(_) | Spot::Net(_)))
        {
            r.line(format!(
                "{} {} {}. The right length helps: --set {}=\"...\"",
                t.name,
                if t.open { "started with" } else { "keeps its" },
                some(t.b.len() as u64, "byte"),
                t.name
            ));
        }
        if w.lacks {
            r.line(format!("this needs a solver, and none is installed: {GET}"));
        }
        if w.exact && w.todo.is_empty() && w.lengths.is_empty() {
            let n: HashSet<Vec<usize>> = w.runs.iter().map(|r| r.input.iter().map(|b| b.len()).collect()).collect();
            r.sure = match n.len() {
                1 => "exact, every path was tried".into(),
                n => format!("exact for {n} lengths of the input, every path was tried"),
            }
        } else {
            r.sure = "open, one may exist".into()
        }
        if w.left().is_zero() {
            r.gaps.push(format!("the rest, {} was reached", limit(time)))
        } else if !w.exact {
            r.line("it stopped early because nothing was left to ask");
        }
        if let Some(pc) = w.taken.keys().next() {
            let l = format!(
                "{} at {} kept as in the run, first {}",
                some(w.taken.values().sum(), "value"),
                some(w.taken.len() as u64, "place"),
                self.show_addr(*pc)
            );
            r.gaps.push(l)
        }
    }
}

impl Why {
    fn word(&self) -> &str {
        match self {
            Why::No => "no",
            Why::Fixed => "fixed",
            Why::Strayed => "strayed",
            Why::Open(w) => w,
        }
    }
}

fn nth_time(n: u64) -> String {
    let end = match (n % 100, n % 10) {
        (11..=13, _) => "th",
        (_, 1) => "st",
        (_, 2) => "nd",
        (_, 3) => "rd",
        _ => "th",
    };
    format!("{n}{end} time")
}

fn changed(t: &Thing, b: &[u8], r: &mut Reply) {
    let other: Vec<usize> = (0..b.len()).filter(|i| b[*i] != t.b[*i]).collect();
    if other.is_empty() {
        r.line(format!("{}   as it was", t.name));
        return;
    }
    r.line(format!("{} with {} of {}:", t.name, some(other.len() as u64, "new byte"), some(b.len() as u64, "byte")));
    let mut parts: Vec<(usize, usize)> = vec![];
    for i in other {
        match parts.last_mut() {
            Some(p) if p.1 + 2 >= i => p.1 = i,
            _ => parts.push((i, i)),
        }
    }
    for (from, to) in parts.iter().take(16) {
        r.line(match to - from {
            0 => format!("  [{from}] = {:#04x}, was {:#04x}", b[*from], t.b[*from]),
            _ => format!("  [{from}..{to}] = {}, was {}", text(&b[*from..=*to], 80), text(&t.b[*from..=*to], 80)),
        });
    }
    if parts.len() > 16 {
        r.line(format!("  and {}", some(parts.len() as u64 - 16, "other place")));
    }
}

fn truth(d: &mut Dag, n: N) -> N {
    let no = d.is_zero(n);
    d.not(no)
}

fn in_memory(at: N, w: u8, f: &mut Follower, m: &mut Machine) -> Option<N> {
    let n = f.load(&mut m.cpu, at, w)?;
    if !m.cpu.regs.big() {
        return Some(n);
    }
    Some((1..w).fold(f.dag.byte(n, 0), |all, i| {
        let b = f.dag.byte(n, i);
        f.dag.cat(all, b)
    }))
}

fn formula(e: &Expr, f: &mut Follower, m: &mut Machine) -> Option<N> {
    let bits = |n: u8| 8 * n.clamp(1, 8);
    Some(match e {
        Expr::Reg(r, from, w) => {
            let n = f.reg(&m.cpu, *r);
            let n = f.dag.cut(n, *from, bits(*w));
            f.dag.zext(n, 64)
        }
        Expr::Vec(r, at, w) => {
            let n = f.vec(&m.cpu, *r, *at, (*w).min(8));
            f.dag.zext(n, 64)
        }
        Expr::Flags | Expr::Flag(_) => {
            let n = f.eflags(&m.cpu, if let Expr::Flag(x) = e { Some(*x) } else { None });
            f.dag.zext(n, 64)
        }
        Expr::Mem(a, w, signed) => {
            let at = formula(a, f, m)?;
            let w = if *w == 0 { m.cpu.regs.bits as u8 / 8 } else { *w };
            let n = in_memory(at, w, f, m)?;
            if *signed {
                f.dag.sext(n, 64)
            } else {
                f.dag.zext(n, 64)
            }
        }
        Expr::Arg(i) => {
            let windows = matches!(m.sys.os, Os::Windows(_));
            let n = match expr::arg_place(&m.cpu.regs, windows, *i as usize) {
                expr::ArgIn::Reg(r) => f.reg(&m.cpu, r),
                expr::ArgIn::Mem(at) => {
                    let at = f.dag.con(at, 64);
                    in_memory(at, m.cpu.regs.word() as u8, f, m)?
                }
            };
            Some(f.dag.zext(n, 64)).filter(|n| e.eval(m) == Some(f.dag.val(*n)))?
        }
        Expr::Input(i, w) => {
            let v = formula(i, f, m)?;
            let v = f.dag.number(v)?;
            let now = e.eval(m)?;
            let b: Vec<N> = (0..*w as u64)
                .map(|k| match f.inputs.iter().find(|x| x.0 == Source::Place(Place::Input(v + k))) {
                    Some(x) => Some(x.1),
                    None if v + k < m.sys.world.input.data.len() as u64 => None,
                    None => Some(f.dag.con(now >> (8 * k) & 255, 8)),
                })
                .collect::<Option<_>>()?;
            let n = b[1..].iter().fold(b[0], |l, h| f.dag.cat(*h, l));
            f.dag.zext(n, 64)
        }
        Expr::Un(kind, x) => {
            let v = formula(x, f, m)?;
            let d = &mut f.dag;
            let zero = d.con(0, 64);
            match kind {
                '-' => d.sub(zero, v),
                '~' => {
                    let all = d.con(if x.width() == 0 { u64::MAX } else { pretend_core::cpu::mask(x.width()) }, 64);
                    d.xor(v, all)
                }
                _ => {
                    let n = d.is_zero(v);
                    d.zext(n, 64)
                }
            }
        }
        Expr::Bin(op, a, b) => {
            let (x, y) = (formula(a, f, m)?, formula(b, f, m)?);
            let w = match (a.width(), b.width()) {
                (0, 0) => 8,
                (0, w) | (w, 0) => w,
                (v, w) => v.min(w),
            };
            let d = &mut f.dag;
            let small = |d: &mut Dag, n: N| {
                let n = d.cut(n, 0, 8 * w);
                d.sext(n, 64)
            };
            let not = |d: &mut Dag, n: N| d.not(n);
            let one = match op {
                Op::Or | Op::And => {
                    let (x, y) = (truth(d, x), truth(d, y));
                    if *op == Op::Or {
                        d.or(x, y)
                    } else {
                        d.and(x, y)
                    }
                }
                Op::Eq | Op::Ne => {
                    let mut n = d.eq(x, y);
                    if matches!(**b, Expr::Un('-', _)) {
                        let (x, y) = (small(d, x), small(d, y));
                        let s = d.eq(x, y);
                        n = d.or(n, s)
                    }
                    if *op == Op::Eq {
                        n
                    } else {
                        not(d, n)
                    }
                }
                Op::Lt => d.ult(x, y),
                Op::Gt => d.ult(y, x),
                Op::Le => {
                    let n = d.ult(y, x);
                    not(d, n)
                }
                Op::Ge => {
                    let n = d.ult(x, y);
                    not(d, n)
                }
                Op::Slt | Op::Sle | Op::Sgt | Op::Sge => {
                    let (x, y) = (small(d, x), small(d, y));
                    match op {
                        Op::Slt => d.slt(x, y),
                        Op::Sgt => d.slt(y, x),
                        Op::Sle => {
                            let n = d.slt(y, x);
                            not(d, n)
                        }
                        _ => {
                            let n = d.slt(x, y);
                            not(d, n)
                        }
                    }
                }
                Op::Div | Op::Rem => {
                    if d.val(y) == 0 {
                        return None;
                    }
                    return Some(d.wide(if *op == Op::Div { F::DivU } else { F::RemU }, x, y));
                }
                _ => {
                    return Some(match op {
                        Op::BitOr => d.or(x, y),
                        Op::Xor => d.xor(x, y),
                        Op::BitAnd => d.and(x, y),
                        Op::Shl => d.shift(F::Shl, x, y),
                        Op::Shr => d.shift(F::Shr, x, y),
                        Op::Add => d.add(x, y),
                        Op::Sub => d.sub(x, y),
                        _ => d.mul(x, y),
                    })
                }
            };
            d.zext(one, 64)
        }
        Expr::Slot(..) => return None,
        _ => {
            let v = e.eval(m)?;
            f.dag.con(v, 64)
        }
    })
}
