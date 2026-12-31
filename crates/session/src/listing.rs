//! `trace machine`: the program inside of an interpreter, one line per instruction that ran, with
//! its effect on data.

use crate::dag::{ones, Dag, F, N};
use crate::follow::free::Stored;
use crate::follow::path::Took;
use crate::follow::Follower;
use crate::formula::{number, text, Reader, Said, Shape, Tree};
use crate::labels::{From, Source};
use crate::machine::{Found, Step};
use crate::mixed::Mixed;
use crate::names::Own;
use crate::say::{count, some, Reply};
use crate::session::{Res, Session};
use crate::timeline::Moment;
use pretend_core::code::{Block, FxMap};
use pretend_core::cpu::Seen;
use pretend_core::interp::Observer;
use pretend_core::ir::Op;
use pretend_core::Cpu;
use pretend_os::machine::Watcher;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// A register at the instruction that sets it.
type Set = (Option<u64>, u64, u8);

/// The number that a formula ends with, as in `x ^ 5`. The upper half of a small value is only that number.
fn outer(d: &Dag, n: N) -> u64 {
    let x = d.at(n);
    match (x.f, d.number(x.b)) {
        (F::Xor, Some(c)) if c != ones(x.w) => c ^ outer(d, x.a),
        (F::Or, Some(c)) => c | outer(d, x.a) & !c,
        (F::Cat, _) => {
            let half = |n: N| d.number(n).unwrap_or_else(|| outer(d, n));
            half(x.a) << d.width(x.b) | half(x.b)
        }
        _ => 0,
    }
}

/// The keys with which values are stored encrypted. An instruction uses the same one whenever it runs. `now` is the
/// value as far as it is decrypted already.
fn keys_of(
    d: &Dag,
    alive: &[usize],
    own: &[N],
    asked: &[N],
    word: &FxMap<N, usize>,
    set: impl Fn(usize) -> Set,
    now: impl Fn(usize) -> u64,
) -> FxMap<usize, u64> {
    #[derive(Default)]
    struct Place {
        all: Vec<usize>,
        /// Whether a formula that is not constant is stored.
        open: bool,
        made: BTreeMap<u64, usize>,
        used: BTreeMap<u64, usize>,
    }
    let mut places: BTreeMap<Set, Place> = BTreeMap::new();
    for (k, n) in alive.iter().zip(own) {
        let p = places.entry(set(*k)).or_default();
        p.all.push(*k);
        if d.number(*n).is_none() {
            p.open = true;
            *p.made.entry(outer(d, *n)).or_default() += 1
        }
    }
    let with_number = |n: N| {
        let x = d.at(n);
        let c = if x.f == F::Xor { d.number(x.b).filter(|c| *c != ones(x.w)) } else { None };
        Some((*word.get(&x.a)?, c?))
    };
    for n in d.cone(&[own, asked].concat()) {
        if let Some((k, c)) = with_number(n) {
            *places.entry(set(k)).or_default().used.entry(c).or_default() += 1
        }
        let x = d.at(n);
        if x.f != F::Eq {
            continue;
        }
        for (n, other) in [(x.a, x.b), (x.b, x.a)] {
            let (Some(k), Some((plain, c))) = (word.get(&n), with_number(other)) else { continue };
            // `x == y ^ 5` is also `x ^ 5 == y`, and the number belongs to `x` if `y` is stored as it is
            if places.get(&set(plain)).is_some_and(|p| p.open && p.made.keys().eq([&0])) {
                *places.entry(set(*k)).or_default().used.entry(c).or_default() += 1
            }
        }
    }
    let mut keys = FxMap::default();
    for p in places.values() {
        let shorter = |c: u64| p.all.iter().all(|k| (now(*k) ^ c).leading_zeros() >= now(*k).leading_zeros() + 8);
        let used = p.used.iter().max_by_key(|u| u.1).map(|u| (*u.0, *u.1));
        let key = match p.made.first_key_value() {
            // a program can also calculate `x ^ 5` itself, and use the result more than once
            Some((c, _)) if p.made.len() == 1 && *c != 0 => {
                Some(*c).filter(|c| used.is_some_and(|u| u.0 == *c) || shorter(*c))
            }
            _ => used.filter(|u| !p.open && (u.1 > 1 || shorter(u.0))).map(|u| u.0),
        };
        if let Some(c) = key {
            keys.extend(p.all.iter().map(|k| (*k, c)))
        }
    }
    keys
}

/// The part of a key that belongs to one byte of a stored value.
fn key_byte(s: &Source, stores: &[Stored], keys: &FxMap<usize, u64>, big: bool) -> Option<u64> {
    let Source::Answer(k, _, i) = s else { return None };
    let len = stores[*k as usize].len as u64;
    let place = if big { len.wrapping_sub(1 + i) } else { *i };
    Some(keys.get(&(*k as usize))?.checked_shr(8 * place as u32)? & 0xff)
}

/// The same formulas with other parts.
fn replaced(d: &mut Dag, roots: &[N], with: &FxMap<N, N>) -> Vec<N> {
    let mut new: FxMap<N, N> = FxMap::default();
    for n in d.cone(roots) {
        let x = *d.at(n);
        let r = match with.get(&n) {
            Some(r) => *r,
            None if matches!(x.f, F::In | F::Con) => n,
            None => {
                let (mut p, mut other) = ([0; 3], false);
                for (p, i) in p.iter_mut().zip(x.parts()) {
                    *p = new[&i];
                    other |= *p != i
                }
                if other {
                    d.with(&x, p)
                } else {
                    n
                }
            }
        };
        new.insert(n, r);
    }
    roots.iter().map(|n| new[n]).collect()
}

/// The values that are shown decrypted, but are also used as they were stored.
fn raw_uses(d: &Dag, ends: &[N], items: &FxMap<N, usize>, word: &FxMap<N, usize>) -> BTreeSet<usize> {
    let decrypted: BTreeSet<usize> = items.iter().filter(|i| !word.contains_key(i.0)).map(|i| *i.1).collect();
    let (mut todo, mut seen, mut raw) = (ends.to_vec(), BTreeSet::new(), BTreeSet::new());
    while let Some(n) = todo.pop().filter(|_| !decrypted.is_empty()) {
        if !seen.insert(n) {
            continue;
        }
        match items.get(&n) {
            Some(k) if word.contains_key(&n) && decrypted.contains(k) => _ = raw.insert(*k),
            Some(_) => {}
            None => todo.extend(d.at(n).parts()),
        }
    }
    raw
}

/// Finds the memory that nearly every step reads, which holds the state of the interpreter itself.
struct Often<'a> {
    steps: &'a [Step],
    own: Own,
    now: usize,
    at: u64,
    mine: bool,
    seen: FxMap<(u64, u8), (usize, usize)>,
}

impl Observer for Often<'_> {
    fn insn(&mut self, c: &mut Cpu, _: &Block, n: usize) -> bool {
        self.at = c.icount + n as u64;
        self.mine = self.own.has(c.regs.at());
        while self.steps.get(self.now + 1).is_some_and(|s| s.at <= self.at) {
            self.now += 1
        }
        false
    }

    fn after(&mut self, _: &mut Cpu, _: &Op, seen: &[Seen]) {
        for s in seen.iter().filter(|s| self.mine && !s.write && s.len <= 8) {
            let e = self.seen.entry((s.at, s.len)).or_insert((usize::MAX, 0));
            if e.0 != self.now {
                *e = (self.now, e.1 + 1)
            }
        }
    }
}

impl Watcher for Often<'_> {}

const MOST_STEPS: usize = 20_000;
/// Marks the name of a place in memory that has no other name than its address.
const PLACE: char = '@';
const PROBED: usize = 3_000;
/// Longer formulas are only described, a line has to stay readable.
const MOST_WRITTEN: u32 = 24;
const MOST_PRICE: u32 = 3 * MOST_WRITTEN;
const MOST_ROUNDS: usize = 3;
const MOST_LEAVES: usize = 6;
const MOST_SLOTS: u64 = 0x800;

struct Line {
    at: u64,
    text: String,
    values: String,
    to: Option<u64>,
}

/// The byte code whose condition has to be read the other way round, so that it is the one for going to the place that
/// the listing names: compilers compare for one way or for the other. `asks` has the conditions with their answers.
fn turned(codes: &[u64], behind: &BTreeMap<u64, u64>, asks: &[(usize, bool)]) -> BTreeSet<u64> {
    let mut often: BTreeMap<usize, u32> = BTreeMap::new();
    asks.iter().for_each(|(i, _)| *often.entry(*i).or_default() += 1);
    let mut all: BTreeMap<u64, (bool, bool)> = BTreeMap::new();
    for (i, yes) in asks {
        let away = codes.get(i + 1).is_some_and(|to| behind.get(&codes[*i]) != Some(to));
        let (goes, other) = all.entry(codes[*i]).or_insert((false, true));
        *goes |= away;
        // with several conditions no single one decides
        *other &= often[i] == 1 && *yes != away
    }
    all.into_iter().filter(|(_, (goes, other))| *goes && *other).map(|(code, _)| code).collect()
}

impl Session {
    fn state_of(&mut self, m: &Found, to: Moment) -> Res<Vec<(u64, u64)>> {
        let steps = &m.steps[..m.steps.len().min(PROBED)];
        let first = Moment { at: steps[0].at, ..to };
        self.goto(first)?;
        let own = self.names.own(&mut self.m);
        let mut o = Often { steps, own, now: 0, at: 0, mine: false, seen: FxMap::default() };
        self.follow(first, Moment { at: steps[steps.len() - 1].at, ..to }, &mut o)?;
        let mut v: Vec<(u64, u64)> = o
            .seen
            .into_iter()
            .filter(|(_, (_, n))| n * 5 >= steps.len() * 3)
            .map(|((at, len), _)| (at, at + len as u64))
            .collect();
        v.sort_unstable();
        Ok(v)
    }

    /// Names for places in memory: the registers of the machine are numbered.
    fn slots(stores: &[(u64, u8)]) -> impl Fn(u64) -> Option<(String, u64)> {
        let mut at: BTreeMap<u64, usize> = BTreeMap::new();
        stores.iter().for_each(|s| *at.entry(s.0).or_default() += 1);
        let mut groups: Vec<(u64, u64, usize)> = vec![];
        for (a, n) in &at {
            match groups.last_mut() {
                Some(g) if *a - g.1 <= 64 && *a - g.0 < MOST_SLOTS => (g.1, g.2) = (*a, g.2 + n),
                _ => groups.push((*a, *a, *n)),
            }
        }
        let most = |l: BTreeMap<u64, usize>| l.into_iter().max_by_key(|s| s.1).map(|s| s.0);
        let mut best = groups.iter().max_by_key(|g| (g.2, std::cmp::Reverse(g.0))).copied();
        let mut sizes: BTreeMap<u64, usize> = BTreeMap::new();
        stores.iter().for_each(|s| *sizes.entry(s.1.max(1) as u64).or_default() += 1);
        let size = most(sizes).unwrap_or(4);
        if let Some(g) = &mut best {
            // most values begin where a register begins
            let mut places: BTreeMap<u64, usize> = BTreeMap::new();
            let own = stores.iter().filter(|s| s.1 as u64 == size && s.0 >= g.0 && s.0 <= g.1);
            own.for_each(|s| *places.entry(s.0 % size).or_default() += 1);
            let off = most(places).unwrap_or(0);
            g.0 -= g.0.wrapping_sub(off) % size
        }
        move |a: u64| {
            let g = best.filter(|g| a >= g.0 && a <= g.1 + size)?;
            let off = a - g.0;
            Some((format!("v{}", off / size), off % size))
        }
    }

    pub fn trace_machine(&mut self, a: &Value, max: usize) -> Res<Reply> {
        let (from, to) = self.stretch(a)?;
        let (found, seen) = self.machines(from, to)?;
        let Some(m) = found.first() else {
            let mut r = Reply::new(format!(
                "no interpreter found from {} to {}",
                self.name(from),
                self.full(Moment { at: seen.last().map_or(to.at, |s| s.1), ..to })
            ));
            r.line("An interpreter reads data step by step, and that data decides which code comes next.");
            if seen.len() > 1 {
                r.gaps.push(format!(
                    "most of the run, only {} of it were examined. --from and --until select a part",
                    some(seen.len() as u64, "part")
                ))
            }
            r.next(format!("pretend origin {} INPUT --to uses   what happens to an input, whatever hides it", self.id));
            return Ok(r);
        };
        let steps = &m.steps[..m.steps.len().min(MOST_STEPS)];
        let (first, last) = (steps[0].at, steps[steps.len() - 1].at);
        // nothing tells where the last one ends
        let mut long: Vec<u64> = steps.windows(2).map(|p| p[1].at - p[0].at).collect();
        long.sort_unstable();
        let end = Moment { at: (last + long[long.len() / 2]).min(to.at), ..to };
        let mut fixed = self.state_of(m, to)?;
        fixed.push((m.code.0, m.code.1 + 1));
        fixed.extend(m.table);
        let start = Moment { branch: to.branch, at: 0 };
        self.goto(start)?;
        let begin = self.stepped(start, to);
        self.goto(begin)?;
        let mut f =
            Follower::new(vec![From::Args(None), From::Input, From::Typed, From::Net, From::File(None)], &mut self.m);
        f.on_path();
        f.on_its_own(fixed, steps.iter().map(|s| s.at).collect());
        f.start(&mut self.m.cpu);
        let done = self.follow(begin, end, &mut f);
        f.stop(&mut self.m.cpu);
        let done = done?;
        self.goto(done)?;
        let mut places: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
        steps.iter().enumerate().for_each(|(i, s)| places.entry(s.code).or_default().push(i));
        // some interpreters read their program backwards
        let small = |p: &&[Step]| p[0].code.abs_diff(p[1].code) <= 32;
        let (up, down): (Vec<&[Step]>, Vec<&[Step]>) =
            steps.windows(2).filter(small).partition(|p| p[1].code >= p[0].code);
        let back = down.len() > up.len();
        let mut order: Vec<u64> = places.keys().copied().collect();
        if back {
            order.reverse()
        }
        let behind: BTreeMap<u64, u64> = order.windows(2).map(|p| (p[0], p[1])).collect();
        let (lines, full, decrypted) = self.lines_of(&mut f, steps, &behind);
        let jumps =
            if m.jumps > 1 { format!("{} jumps, most often", count(m.jumps as u64)) } else { "the jump".into() };
        let mut r = Reply::new(format!(
            "an interpreter: {} fetches its instructions, {jumps} {} leads to {}",
            self.show_addr(m.fetch),
            self.show_addr(m.jump),
            some(m.handlers as u64, "handler")
        ));
        r.line(format!(
            "byte code {:#x} to {:#x}, {} executed from {} to {}",
            m.code.0,
            m.code.1,
            some(m.steps.len() as u64, "instruction"),
            self.name(self.home(Moment { at: first, ..to })),
            self.name(self.home(Moment { at: m.steps[m.steps.len() - 1].at, ..to })),
        ));
        if back {
            r.line("it runs from higher to lower addresses");
        }
        if decrypted {
            r.line("it stores registers encrypted, they are shown decrypted");
        }
        for other in &found[1..] {
            r.line(format!(
                "another one: {} instructions of the byte code {:#x} to {:#x}, from {} on",
                count(other.steps.len() as u64),
                other.code.0,
                other.code.1,
                self.name(self.home(Moment { at: other.steps[0].at, ..to }))
            ));
        }
        let mut rows = vec![];
        let width = lines.iter().map(|l| l.text.chars().count()).max().unwrap_or(0).min(60);
        for (nth, code) in order.iter().enumerate() {
            let all = &places[code];
            let texts: BTreeSet<&str> = all.iter().map(|i| &lines[*i].text[..]).collect();
            let i = *all.iter().rev().find(|i| !lines[**i].text.is_empty()).unwrap_or(&all[all.len() - 1]);
            let l = &lines[i];
            let next = order.get(nth + 1).copied();
            let goals: BTreeSet<u64> = all.iter().filter_map(|i| lines[*i].to).filter(|t| Some(*t) != next).collect();
            let mut t = format!("{code:#x}  {:<width$}  {}", l.text, l.values);
            if !goals.is_empty() {
                let list: Vec<String> = goals.iter().take(3).map(|t| format!("{t:#x}")).collect();
                t = format!("{}   goes to {}", t.trim_end(), list.join(", "))
            }
            if all.len() > 1 {
                t = format!("{}   {} times", t.trim_end(), count(all.len() as u64));
                if texts.len() > 1 {
                    t += ", this is the last one"
                }
            }
            r.line(t.trim_end());
            rows.push(json!({
                "code": code, "handler": steps[i].to, "times": all.len(), "text": l.text, "values": l.values,
                "at": self.name(self.home(Moment { at: l.at, ..to })), "goes": goals,
            }))
        }
        r.put("rows", rows).put("fetch", m.fetch).put("jump", m.jump).put("handlers", m.handlers);
        r.put("code", json!([m.code.0, m.code.1])).put("steps", m.steps.len());
        r.sure = "exact for this run, but which code belongs to the interpreter is a conclusion from the run".into();
        if m.steps.len() > steps.len() {
            r.gaps.push(format!("the effect of everything after the first {} instructions", count(MOST_STEPS as u64)))
        }
        if full {
            r.gaps.push("simplifications of some formulas".into())
        }
        if seen.len() > 1 {
            r.gaps.push("other parts of the run, they were not searched for interpreters".into())
        }
        r.gaps.push("byte code that did not run".into());
        r.next(format!("pretend trace {} {:#x} --show regs   the registers at every jump", self.id, m.jump));
        r.cut(max, "--lines with a higher number");
        Ok(r)
    }

    /// The first moment after everything that was set before the start.
    pub fn stepped(&self, mut a: Moment, to: Moment) -> Moment {
        let first = self.line.branch(0).first();
        while a.at < to.at && self.line.done(Moment { branch: to.branch, at: a.at + 1 }) == a.at + 1 - first {
            a = Moment { branch: to.branch, at: a.at + 1 }
        }
        a
    }

    /// The lines, whether there were too many formulas to simplify all of them, and whether values are shown that are
    /// stored encrypted. `behind` has the byte code that is listed after each one.
    fn lines_of(&mut self, f: &mut Follower, steps: &[Step], behind: &BTreeMap<u64, u64>) -> (Vec<Line>, bool, bool) {
        let big = self.m.cpu.regs.big();
        let mut m = Mixed::default();
        let free = f.free.take().unwrap();
        let path = f.path.take().unwrap();
        let of = |at: u64| steps.partition_point(|s| s.at <= at).checked_sub(1);
        // what no later instruction reads is junk or the business of the interpreter
        let alive: Vec<usize> = (0..free.stores.len())
            .filter(|k| {
                let s = &free.stores[*k];
                s.read != 0 && of(s.read) != of(s.at)
            })
            .collect();
        let checks: Vec<_> = path.took.iter().filter(|t| t.how == Took::Decision && t.at >= steps[0].at).collect();
        let mut roots: Vec<N> = alive.iter().map(|k| free.stores[*k].n).filter(|n| *n != 0).collect();
        roots.extend(checks.iter().map(|t| t.n));
        roots.sort_unstable();
        roots.dedup();
        m.all(&mut f.dag, &roots);
        let now = |m: &Mixed, n: N| m.now(n).unwrap_or(n);
        let mut own: Vec<N> = vec![];
        for s in alive.iter().map(|k| &free.stores[*k]) {
            own.push(if s.n == 0 { f.dag.con(s.value, 8 * s.len) } else { now(&m, s.n) })
        }
        let mut asked: Vec<N> = checks.iter().map(|t| now(&m, t.n)).collect();
        let word: FxMap<N, usize> = alive.iter().map(|k| (free.stores[*k].word, *k)).collect();
        // what one round decrypts shows the keys of other values
        let mut keys: FxMap<usize, u64> = FxMap::default();
        for _ in 0..MOST_ROUNDS {
            let set = |k: usize| {
                let s = &free.stores[k];
                (of(s.at).map(|i| steps[i].code), s.to, s.len)
            };
            let now = |k: usize| free.stores[k].value ^ keys.get(&k).copied().unwrap_or(0);
            let new = keys_of(&f.dag, &alive, &own, &asked, &word, set, now);
            if new.is_empty() {
                break;
            }
            let mut with: FxMap<N, N> = FxMap::default();
            for (s, n) in &f.inputs {
                if let Some(b) = key_byte(s, &free.stores, &new, big) {
                    let b = f.dag.con(b, 8);
                    with.insert(*n, f.dag.xor(*n, b));
                }
            }
            for (n, k) in &word {
                if let Some(c) = new.get(k) {
                    let c = f.dag.con(*c, f.dag.width(*n));
                    with.insert(*n, f.dag.xor(*n, c));
                }
            }
            let mut plain = replaced(&mut f.dag, &[&own[..], &asked].concat(), &with);
            for (n, k) in plain.iter_mut().zip(&alive) {
                if let Some(c) = new.get(k) {
                    let c = f.dag.con(*c, f.dag.width(*n));
                    *n = f.dag.xor(*n, c)
                }
            }
            let plain = m.all(&mut f.dag, &plain);
            // a formula that is not written out does not get clearer or less clear
            let mut price = |l: &[N]| l.iter().map(|n| m.price(&f.dag, *n, 0).min(MOST_PRICE) as u64).sum::<u64>();
            if price(&plain) >= price(&own) + price(&asked) {
                break;
            }
            asked = plain[own.len()..].to_vec();
            own = plain[..own.len()].to_vec();
            for (k, c) in new {
                *keys.entry(k).or_default() ^= c
            }
        }
        let new = [&own[..], &asked].concat();
        // so is a value that is decrypted in the same way wherever it is used
        let mut users: FxMap<usize, Vec<N>> = FxMap::default();
        for n in f.dag.cone(&new) {
            for p in f.dag.at(n).parts() {
                if let Some(k) = word.get(&p) {
                    let l = users.entry(*k).or_default();
                    if !l.contains(&n) {
                        l.push(n)
                    }
                }
            }
        }
        let mut items: FxMap<N, usize> = word.clone();
        let mut shown: FxMap<usize, N> = FxMap::default();
        for (k, own) in alive.iter().zip(&own) {
            let s = &free.stores[*k];
            let mut r = *own;
            if let Some([u]) = users.get(k).map(|u| &u[..]).filter(|_| !keys.contains_key(k)) {
                let x = *f.dag.at(*u);
                if matches!(x.f, F::Xor | F::Add) && x.a == s.word && f.dag.number(x.b).is_some() {
                    let plain = f.dag.with(&x, [*own, x.b, 0]);
                    r = m.all(&mut f.dag, &[plain])[0];
                    items.insert(*u, *k);
                }
            }
            shown.insert(*k, r);
        }
        // simplified once more, a formula can use the encrypted value again
        loop {
            let ends: Vec<N> = shown.values().copied().chain(asked.iter().copied()).collect();
            let mixed: BTreeSet<usize> = raw_uses(&f.dag, &ends, &items, &word);
            if mixed.is_empty() {
                break;
            }
            items.retain(|n, k| !mixed.contains(k) || word.contains_key(n));
            for (k, own) in alive.iter().zip(&own).filter(|a| mixed.contains(a.0)) {
                shown.insert(*k, *own);
            }
        }
        let slot = Session::slots(&alive.iter().map(|k| (free.stores[*k].to, free.stores[*k].len)).collect::<Vec<_>>());
        let place = |at: u64, len: u8| match slot(at) {
            Some((n, 0)) => n,
            Some((n, o)) => format!("{n}+{o}"),
            None => format!("u{}:{at:#x}", 8 * len),
        };
        let mut names: Vec<String> = vec![];
        let mut known: FxMap<String, u32> = FxMap::default();
        let mut at: Vec<(u32, u64)> = vec![];
        let mut value: FxMap<(u32, u64), u64> = FxMap::default();
        let mut last = u32::MAX;
        let mut input: Vec<u8> = vec![];
        for (s, n) in &f.inputs {
            let (name, i) = match s {
                Source::Answer(k, _, i) => {
                    if *k != last {
                        last = *k;
                        let s = &free.stores[*k as usize];
                        names.push(place(s.to, s.len))
                    }
                    at.push((names.len() as u32 - 1, *i));
                    let key = key_byte(&Source::Answer(*k, 0, *i), &free.stores, &keys, big).unwrap_or(0);
                    input.push((f.dag.val(*n) ^ key) as u8);
                    value.insert(at[at.len() - 1], f.dag.val(*n) ^ key);
                    continue;
                }
                Source::Mem(a) => slot(*a).unwrap_or((format!("{PLACE}{:x}", a & !63), a & 63)),
                s => self.short_name(*s, &[]),
            };
            last = u32::MAX;
            let k = *known.entry(name.clone()).or_insert_with(|| {
                names.push(name);
                names.len() as u32 - 1
            });
            at.push((k, i));
            input.push(f.dag.val(*n) as u8);
            value.insert((k, i), f.dag.val(*n));
        }
        let opposite: Vec<N> = asked.iter().map(|n| f.dag.not(*n)).collect();
        let mut size: FxMap<N, u32> = FxMap::default();
        let ends: Vec<N> = shown.values().copied().chain(asked.iter().copied()).collect();
        let cone = f.dag.cone(&ends);
        let mut vals = vec![];
        f.dag.eval(&cone, |i| input[i as usize], &mut vals);
        for n in cone {
            let part = |p: N| if items.contains_key(&p) { 0 } else { size.get(&p).copied().unwrap_or(0) };
            let x = f.dag.at(n);
            let own = !matches!(x.f, F::In | F::Con | F::Cut | F::Cat) as u32;
            size.insert(n, x.parts().fold(own, |s, p| s.saturating_add(part(p))));
        }
        let reader = Reader { d: &f.dag, names: &at, items: &items, tables: &path.tables };
        let d = &f.dag;
        let say = |t: &Tree, values: bool| {
            let mut leaf = |c: &[Tree]| match &c[0] {
                Tree::Num(v, w) => Said::word(number(*v, *w)),
                Tree::Item(k) if values => Said::word(number(vals[shown[k] as usize], d.width(shown[k]))),
                Tree::Item(k) => Said::word(place(free.stores[*k].to, free.stores[*k].len)),
                Tree::In { of, at: i, n, turned } => {
                    if values {
                        let v = (0..*n as u64).fold(0, |v, b| {
                            let p = value.get(&(*of, i + b)).copied().unwrap_or(0);
                            v | p << (8 * if *turned { *n as u64 - 1 - b } else { b })
                        });
                        return Said::word(number(v, 8 * n));
                    }
                    let name = &names[*of as usize];
                    let base = name.strip_prefix(PLACE).and_then(|a| u64::from_str_radix(a, 16).ok());
                    let t = match n {
                        n if base.is_some() => format!("u{}:{:#x}", 8 * n, base.unwrap_or(0) + i),
                        1 => format!("{name}[{i}]"),
                        n => format!("u{}:{name}[{i}]", 8 * n),
                    };
                    Said::word(if *turned { format!("swap{}({t})", 8 * n) } else { t })
                }
                Tree::Op(..) => Said::word("?"),
            };
            text(&Shape::of(t), 0, &mut leaf).0
        };
        let large = |n: N| size.get(&n).is_some_and(|s| *s > MOST_WRITTEN);
        // names what goes into a formula that is too long to be written out
        let sketch = |n: N| {
            let (mut todo, mut seen, mut on, mut ops) = (vec![n], BTreeSet::new(), BTreeSet::new(), 0);
            while let Some(k) = todo.pop() {
                if !seen.insert(k) {
                    continue;
                }
                let x = d.at(k);
                match items.get(&k).filter(|_| k != n) {
                    Some(_) => drop(on.insert(say(&reader.tree(k), false))),
                    None if x.f == F::In => drop(on.insert(say(&reader.tree(k), false))),
                    None => {
                        ops += !matches!(x.f, F::Con | F::Cut | F::Cat) as u64;
                        todo.extend(x.parts())
                    }
                }
            }
            let few: Vec<&str> = on.iter().take(MOST_LEAVES).map(|s| &s[..]).collect();
            let more = if on.len() > few.len() { ", ..." } else { "" };
            format!("({} on {}{more})", some(ops, "operation"), few.join(", "))
        };
        let mut lines: Vec<Line> = steps
            .iter()
            .enumerate()
            .map(|(i, s)| Line {
                at: s.at,
                text: String::new(),
                values: String::new(),
                to: steps.get(i + 1).map(|s| s.code),
            })
            .collect();
        let mut add = |i: usize, t: String, v: String| {
            let l = &mut lines[i];
            if !l.text.is_empty() {
                l.text += "; ";
                l.values += "; "
            }
            l.text += &t;
            l.values += &v
        };
        for k in &alive {
            let s = &free.stores[*k];
            let Some(i) = of(s.at) else { continue };
            let v = number(vals[shown[k] as usize], d.width(shown[k]));
            if large(shown[k]) && !items.contains_key(&shown[k]) {
                add(i, format!("{} = {}", place(s.to, s.len), sketch(shown[k])), v);
                continue;
            }
            let tree = reader.tree(shown[k]);
            let constant = matches!(tree, Tree::Num(..));
            add(i, format!("{} = {}", place(s.to, s.len), say(&tree, false)), if constant { String::new() } else { v })
        }
        let mut known: BTreeSet<(usize, N)> = BTreeSet::new();
        let mut questions: Vec<(usize, N, N)> = vec![];
        for (t, (n, no)) in checks.iter().zip(asked.into_iter().zip(opposite)) {
            // nothing tells apart the last instruction and what the program does after it
            let Some(i) = of(t.at).filter(|i| i + 1 < steps.len()) else { continue };
            if d.number(n).is_some() || known.contains(&(i, no)) || !known.insert((i, n)) {
                continue;
            }
            questions.push((i, n, no))
        }
        let codes: Vec<u64> = steps.iter().map(|s| s.code).collect();
        let asks: Vec<(usize, bool)> = questions.iter().map(|q| (q.0, vals[q.1 as usize] == 1)).collect();
        let turned = turned(&codes, behind, &asks);
        for ((i, n, no), (_, yes)) in questions.into_iter().zip(asks) {
            let turn = turned.contains(&codes[i]);
            let answer = if yes != turn { "yes" } else { "no" };
            let is_large = large(n);
            let n = if turn { no } else { n };
            if is_large {
                add(i, format!("if {}", sketch(n)), answer.into());
                continue;
            }
            let tree = reader.whole(n);
            add(i, format!("if {}", say(&tree, false)), format!("{}   {answer}", say(&tree, true)))
        }
        f.path = Some(path);
        let decrypted = !keys.is_empty() || items.len() > word.len();
        (lines, !m.refused.is_empty() || m.full() || f.dag.full(), decrypted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_condition_leads_to_the_place_that_is_named() {
        // a loop from 30 back to 10 that ran three times, and a jump over 20 that happened once
        let codes = [10, 20, 30, 10, 30, 10, 20, 30, 40];
        let behind = BTreeMap::from([(10, 20), (20, 30), (30, 40)]);
        let told = |at_10: [bool; 3], at_30: [bool; 3]| {
            let of = |at: [usize; 3], yes: [bool; 3]| at.into_iter().zip(yes).collect::<Vec<_>>();
            turned(&codes, &behind, &[of([0, 3, 5], at_10), of([2, 4, 7], at_30)].concat())
        };
        assert_eq!(told([false, true, false], [true, true, false]), BTreeSet::new());
        assert_eq!(told([true, false, true], [false, false, true]), BTreeSet::from([10, 30]));
        // an answer that does not belong to the way, a condition without another place, and two in one
        assert_eq!(told([true, true, true], [false, false, true]), BTreeSet::from([30]));
        assert_eq!(turned(&codes, &behind, &[(1, true), (6, true)]), BTreeSet::new());
        assert_eq!(turned(&codes, &behind, &[(2, false), (2, true)]), BTreeSet::new())
    }
}
