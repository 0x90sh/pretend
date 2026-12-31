//! Locks between threads: which thread holds what another one waits for, and `trace locks`. A lock
//! is any word that an [`atomic`] instruction changes from free to taken, which covers C libraries,
//! C++, Rust and Windows without knowing their names.

use crate::expr::peek_n;
use crate::races::atomic;
use crate::say::{some, Reply};
use crate::session::{Res, Session};
use crate::timeline::{Edit, Moment};
use pretend_core::code::Block;
use pretend_core::cpu::{Cpu, Seen};
use pretend_core::interp::Observer;
use pretend_core::ir::Op;
use pretend_os::event::What;
use pretend_os::machine::{Flow, Machine, Need, Watcher};
use pretend_os::Os;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

const SEARCH: Duration = Duration::from_secs(3);
const PAIRS: usize = 1 << 18;
const TRIED: usize = 12;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
enum Key {
    Word(u32, u64),
    Object(u32),
}

#[derive(Clone, Copy, PartialEq, Debug, Default)]
enum Shape {
    #[default]
    NotZero,
    /// SRW locks: bit 0 is set when taken, the rest describes the waiters.
    Bit,
    /// Critical sections: bit 0 is clear when taken.
    NoBit,
}

impl Shape {
    fn taken(self, v: u64) -> bool {
        match self {
            Shape::NotZero => v != 0,
            Shape::Bit => v & 1 != 0,
            Shape::NoBit => v & 1 == 0,
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Step {
    Plain,
    Takes,
    Bit(Shape),
    Counts,
}

fn step(c: &mut Cpu, pc: u64) -> Step {
    let Some(t) = atomic(c, pc) else { return Step::Plain };
    let mut words = t.split_whitespace();
    let (first, second) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
    let counts = [
        "ldadd", "stadd", "ldclr", "stclr", "ldeor", "steor", "ldset", "stset", "ldsm", "ldum", "amoadd", "amoand",
        "amoor", "amoxor", "amom",
    ];
    match (first, second) {
        ("lock", "bts") => Step::Bit(Shape::Bit),
        ("lock", "btr") => Step::Bit(Shape::NoBit),
        ("lock", x) if !x.contains("xchg") => Step::Counts,
        (x, _) if counts.iter().any(|n| x.starts_with(n)) => Step::Counts,
        _ => Step::Takes,
    }
}

#[derive(Default)]
struct Lock {
    shape: Shape,
    by: Option<(usize, u64)>,
    with: u64,
    moved: bool,
    wanted: Vec<usize>,
    returned: bool,
    /// Another thread released it, or the holder keeps changing it, so it is no lock.
    other: bool,
}

#[derive(Clone)]
struct Pair {
    who: usize,
    old: Key,
    first: u64,
    then: u64,
    more: Vec<Key>,
    clock: Vec<u32>,
}

#[derive(Default)]
struct Locks {
    few: bool,
    steps: HashMap<u64, Step>,
    locks: HashMap<Key, Lock>,
    threads: Vec<(u32, u32)>,
    held: Vec<Vec<(Key, u64)>>,
    cur: usize,
    space: u32,
    at: u64,
    events: u64,
    owned: BTreeMap<u32, u32>,
    /// Vector clocks; only the start and the end of threads order them.
    clocks: Vec<Vec<u32>>,
    ended: Vec<usize>,
    cleared: HashMap<(u32, u64), usize>,
    pairs: HashMap<(Key, Key), Vec<Pair>>,
    found: BTreeMap<(Key, Key), (Pair, Pair)>,
    full: bool,
}

impl Locks {
    fn new(m: &Machine, only: &[(Key, Shape)]) -> Locks {
        let mut l = Locks { few: !only.is_empty(), events: m.sys.log.len(), owned: owners(m), ..Locks::default() };
        l.locks.extend(only.iter().map(|(k, shape)| (*k, Lock { shape: *shape, ..Lock::default() })));
        l.now(m);
        l
    }

    fn now(&mut self, m: &Machine) {
        let t = m.thread();
        self.space = t.space;
        self.cur = self.index((t.pid, t.id))
    }

    fn index(&mut self, t: (u32, u32)) -> usize {
        self.threads.iter().position(|x| *x == t).unwrap_or_else(|| {
            let i = self.threads.len();
            self.threads.push(t);
            self.held.push(vec![]);
            let mut c = vec![0; i + 1];
            c[i] = 1;
            self.clocks.push(c);
            i
        })
    }

    fn of(&mut self, m: &Machine, id: u32) -> usize {
        let pid = m.sys.threads.iter().find(|t| t.id == id).map_or(0, |t| t.pid);
        self.index((pid, id))
    }

    fn before(&mut self, from: usize, to: usize) {
        let c = self.clocks[from].clone();
        let t = &mut self.clocks[to];
        t.resize(t.len().max(c.len()), 0);
        t.iter_mut().zip(&c).for_each(|(a, b)| *a = (*a).max(*b));
        self.clocks[from][from] += 1
    }

    fn orders(&mut self, who: usize, key: Key) {
        if self.few || self.held[who].iter().any(|h| h.0 == key) {
            return;
        }
        for i in 0..self.held[who].len() {
            let (old, first) = self.held[who][i];
            let more = self.held[who].iter().map(|h| h.0).filter(|k| *k != old).collect();
            let now = Pair { who, old, first, then: self.at, more, clock: self.clocks[who].clone() };
            let was_seen = |o: &Pair| now.clock.get(o.who).is_some_and(|t| *t >= o.clock[o.who]);
            let others = self.pairs.get(&(key, old)).into_iter().flatten();
            let far = |a: &Pair, b: &Pair| (a.who == b.who, a.then.abs_diff(b.then));
            let near = others
                .filter(|o| !o.more.iter().any(|k| now.more.contains(k)) && (o.who == who || !was_seen(o)))
                .min_by_key(|o| far(o, &now));
            if let Some(o) = near {
                let id = (key.min(old), key.max(old));
                if self.found.get(&id).is_none_or(|(a, b)| far(o, &now) < far(a, b)) {
                    self.found.insert(id, (o.clone(), now.clone()));
                }
            }
            if self.pairs.len() >= PAIRS && !self.pairs.contains_key(&(old, key)) {
                self.full = true;
                continue;
            }
            let list = self.pairs.entry((old, key)).or_default();
            match list.iter_mut().find(|p| p.who == who) {
                Some(p) => *p = now,
                None => list.push(now),
            }
        }
    }

    fn take(&mut self, who: usize, key: Key) {
        self.orders(who, key);
        self.give(who, key);
        let l = self.locks.entry(key).or_default();
        (l.by, l.moved) = (Some((who, self.at)), true);
        self.held[who].push((key, self.at))
    }

    fn give(&mut self, who: usize, key: Key) {
        let l = self.locks.entry(key).or_default();
        l.moved = true;
        if let Some((by, _)) = l.by.take() {
            (l.returned, l.other) = (l.returned | (by == who), l.other | (by != who));
            self.held[by].retain(|h| h.0 != key)
        }
    }

    fn used(&mut self, c: &mut Cpu, s: &Seen) {
        if !s.write && !self.cleared.is_empty() && !self.locks.contains_key(&Key::Word(self.space, s.at)) {
            if let Some(from) = self.cleared.get(&(self.space, s.at)).copied().filter(|t| *t != self.cur) {
                self.before(from, self.cur)
            }
        }
        let pc = c.regs.at();
        let how = match self.steps.get(&pc) {
            Some(x) => *x,
            None => {
                let x = step(c, pc);
                self.steps.insert(pc, x);
                x
            }
        };
        let (n, me, key) = (s.len as usize, self.cur, Key::Word(self.space, s.at));
        let known = self.locks.get(&key).map(|l| l.shape);
        if n > 8 || known.is_none() && (self.few || matches!(how, Step::Plain | Step::Counts)) {
            return;
        }
        let num = |b: &[u8]| b.iter().rev().fold(0u64, |v, x| v << 8 | *x as u64);
        let mut new = [0; 8];
        c.peek(s.at, &mut new[..n]);
        let (old, new) = (num(&s.old.bytes()[..n]), num(&new[..n]));
        let mut shape = known.unwrap_or_default();
        match how {
            Step::Bit(Shape::Bit) if (old ^ new) <= 1 && shape == Shape::NotZero => shape = Shape::Bit,
            // a free critical section holds -1
            Step::Bit(Shape::NoBit) if old.trailing_ones() == s.len as u32 * 8 && old - new == 1 => {
                shape = Shape::NoBit
            }
            _ => {}
        }
        match (shape.taken(old), shape.taken(new)) {
            (false, true) if s.write && (self.few || how != Step::Counts) => {
                self.take(me, key);
                self.locks.get_mut(&key).unwrap().with = new
            }
            (true, false) => self.give(me, key),
            (true, true)
                if old != new
                    && shape == Shape::NotZero
                    && self.locks.get(&key).is_some_and(|l| l.by.is_some_and(|b| b.0 == me)) =>
            {
                // 1 means taken and further bits mark waiters, as in parking_lot
                if how != Step::Takes && self.locks[&key].with == 1 && old & 1 > new & 1 {
                    shape = Shape::Bit;
                    self.give(me, key)
                } else if how == Step::Takes {
                    self.locks.get_mut(&key).unwrap().other = true
                }
            }
            (true, true) if !matches!(how, Step::Plain | Step::Counts) => {
                self.orders(me, key);
                let l = self.locks.entry(key).or_default();
                if !l.wanted.contains(&me) {
                    l.wanted.push(me)
                }
            }
            _ => {}
        }
        if let Some(l) = self.locks.get_mut(&key) {
            l.shape = shape
        }
    }
}

fn owners(m: &Machine) -> BTreeMap<u32, u32> {
    match &m.sys.os {
        Os::Windows(w) => w.owned().collect(),
        _ => BTreeMap::new(),
    }
}

impl Observer for Locks {
    fn insn(&mut self, c: &mut Cpu, _: &Block, n: usize) -> bool {
        self.at = c.icount + n as u64;
        false
    }

    fn after(&mut self, c: &mut Cpu, _: &Op, seen: &[Seen]) {
        for s in seen {
            self.used(c, s)
        }
    }
}

impl Watcher for Locks {
    fn system(&mut self, m: &mut Machine, seen: &[Seen], _: &[Flow]) {
        self.at = m.cpu.icount.saturating_sub(1);
        let new: Vec<_> = m.sys.log.since(self.events).cloned().collect();
        self.events = m.sys.log.len();
        for e in new {
            match &e.what {
                What::ThreadStart { id, .. } => {
                    let (from, to) = (self.index((e.pid, e.thread)), self.index((e.pid, *id)));
                    self.before(from, to)
                }
                What::ThreadEnd { id, .. } => {
                    let i = self.index((e.pid, *id));
                    self.ended.push(i);
                    self.cleared.extend(seen.iter().filter(|s| s.write).map(|s| ((self.space, s.at), i)))
                }
                What::Call { name, raw, .. } if name.contains("WaitFor") => {
                    let ids = m.with_os(|os, m| if let Os::Windows(w) = os { w.joined(m, name, raw) } else { vec![] });
                    let me = self.index((e.pid, e.thread));
                    for i in
                        self.ended.clone().into_iter().filter(|i| ids.contains(&self.threads[*i].1)).collect::<Vec<_>>()
                    {
                        self.before(i, me)
                    }
                }
                _ => {}
            }
        }
        for s in seen.iter().filter(|s| s.write && s.len == 4) {
            let key = Key::Word(self.space, s.at);
            let Some(l) = self.locks.get(&key) else { continue };
            let (by, id) = (l.by.map(|b| b.0), peek_n(&mut m.cpu, s.at, 4).unwrap_or(0) as u32 & 0x3fff_ffff);
            if let Some(who) = self.threads.iter().position(|t| t.1 == id).filter(|w| Some(*w) != by) {
                self.take(who, key)
            }
        }
        let now = owners(m);
        if now != self.owned {
            let old = std::mem::replace(&mut self.owned, now.clone());
            for (id, who) in old.iter().filter(|(id, who)| now.get(id) != Some(who)) {
                let who = self.of(m, *who);
                self.give(who, Key::Object(*id))
            }
            for (id, who) in now.iter().filter(|(id, who)| old.get(id) != Some(who)) {
                let who = self.of(m, *who);
                self.take(who, Key::Object(*id))
            }
        }
        let (pid, id) = self.threads[self.cur];
        if let Some(Need::Object(n)) =
            m.sys.threads.iter().position(|t| (t.pid, t.id) == (pid, id)).and_then(|i| m.needs(i))
        {
            let key = Key::Object(n);
            self.orders(self.cur, key);
            self.locks.entry(key).or_default().wanted.push(self.cur)
        }
        self.now(m)
    }
}

struct Waiter {
    id: u32,
    from: String,
    lock: Option<String>,
    other: u32,
    since: Option<(Moment, String)>,
    gone: bool,
}

impl Session {
    fn stands(&mut self, id: u32) -> String {
        let i = self.m.sys.threads.iter().position(|t| t.id == id);
        i.map_or(String::new(), |i| self.own_places(i, 2).join(", called from "))
    }

    fn section(&mut self, at: u64) -> Option<u64> {
        if !matches!(self.m.sys.os, Os::Windows(_)) {
            return None;
        }
        let word = at + if self.names.bits(&mut self.m) == 32 { 4 } else { 8 };
        let (state, owner) = (peek_n(&mut self.m.cpu, word, 4)?, peek_n(&mut self.m.cpu, word + 8, 4)? as u32);
        let pid = self.m.pid();
        (state & 1 == 0 && self.m.sys.threads.iter().any(|t| t.id == owner && t.pid == pid)).then_some(word)
    }

    fn lock_name(&mut self, k: Key, shape: Shape) -> String {
        match k {
            Key::Object(n) => match &self.m.sys.os {
                Os::Windows(w) => format!("{} #{n}", w.object(n)),
                _ => String::new(),
            },
            Key::Word(_, at) if shape == Shape::NoBit => {
                let w = if self.names.bits(&mut self.m) == 32 { 4 } else { 8 };
                self.show_addr(at - w)
            }
            Key::Word(_, at) => self.show_addr(at),
        }
    }

    fn waiters(&mut self) -> Res<Vec<Waiter>> {
        let at = self.cur;
        let now = self.m.sys.cur;
        let mut list = vec![];
        let mut pages = vec![];
        for i in 0..self.m.sys.threads.len() {
            let Some(need) = self.m.needs(i) else { continue };
            self.m.switch(i);
            let t = self.m.thread();
            let (me, space) = ((t.pid, t.id), t.space);
            let lock = match need {
                Need::Word(a) => {
                    let (word, shape) = self.section(a).map_or((a, Shape::NotZero), |w| (w, Shape::NoBit));
                    pages.push((me.0, self.m.cpu.mem.key(word >> 12)));
                    Some((Key::Word(space, word), shape))
                }
                Need::Object(n) => Some((Key::Object(n), Shape::NotZero)),
                Need::End(_) => None,
            };
            let name = lock.map(|(k, s)| self.lock_name(k, s));
            list.push((i, me, need, lock, name))
        }
        self.m.switch(now);

        let keys: Vec<(Key, Shape)> = list.iter().filter_map(|l| l.3).collect();
        let mut open: Vec<Key> = keys.iter().map(|k| k.0).collect();
        let mut by: HashMap<Key, ((u32, u32), Moment)> = HashMap::new();
        let mut wanted: Vec<(Key, (u32, u32))> = vec![];
        let objects = open.iter().any(|k| matches!(k, Key::Object(_)));
        let has = |p: u32, k: u64| objects || pages.iter().any(|(pid, key)| *key == k && (*pid == p || k >> 52 != 0));
        let time = std::mem::replace(&mut self.limits.time, SEARCH);
        let t = Instant::now();
        for (a, to) in self.stretches(at, Some(&has)) {
            if open.is_empty() || t.elapsed() > SEARCH || self.goto(a).is_err() {
                break;
            }
            let mut w = Locks::new(&self.m, &keys);
            if !self.follow(a, Moment { branch: a.branch, at: to }, &mut w).is_ok_and(|e| e.at >= to) {
                break;
            }
            for k in &open {
                let l = &w.locks[k];
                wanted.extend(l.wanted.iter().map(|i| (*k, w.threads[*i])));
                if let Some((who, since)) = l.by {
                    by.insert(*k, (w.threads[who], self.home(Moment { branch: a.branch, at: since })));
                }
            }
            open.retain(|k| !w.locks[k].moved)
        }
        self.limits.time = time;
        self.cut = None;

        let mut v = vec![];
        for (i, me, need, lock, name) in list {
            let (other, since) = match (need, lock.and_then(|l| Some((l, *by.get(&l.0)?)))) {
                (Need::End(t), _) => (t, None),
                (_, Some(((k, shape), (who, since))))
                    if shape == Shape::NoBit || !matches!(k, Key::Word(..)) || wanted.contains(&(k, me)) =>
                {
                    (who.1, Some(since))
                }
                _ => continue,
            };
            self.goto(at)?;
            let gone = self.m.sys.threads.iter().all(|t| t.id != other || t.dead);
            let from = self.own_places(i, 2).join(", called from ");
            let since = match since {
                Some(m) => {
                    self.goto(m)?;
                    Some((m, self.stands(other)))
                }
                None => None,
            };
            v.push(Waiter { id: me.1, from, lock: name, other, since, gone })
        }
        self.goto(at)?;
        self.here = Some(at);
        Ok(v)
    }

    pub fn deadlock(&mut self, r: &mut Reply) -> Option<String> {
        let at = self.cur;
        let list = self.waiters();
        if list.is_err() {
            self.goto(at).ok()?;
        }
        let list = list.ok().filter(|l| l.iter().any(|w| w.lock.is_some()))?;
        let next: HashMap<u32, u32> = list.iter().map(|w| (w.id, w.other)).collect();
        let round = |id: u32| {
            let mut t = id;
            (0..next.len()).any(|_| {
                t = next.get(&t).copied().unwrap_or(0);
                t == id
            })
        };
        let circle: Vec<u32> = list.iter().map(|w| w.id).filter(|w| round(*w)).collect();
        let from = |f: &str| if f.is_empty() { String::new() } else { format!(", from {f}") };
        let mut rows = vec![];
        let (a, b): (Vec<&Waiter>, Vec<_>) = list.iter().partition(|w| circle.contains(&w.id));
        for w in a.into_iter().chain(b).take(12) {
            let what = w.lock.as_ref().map_or(format!("the end of thread {}", w.other), |l| format!("the lock {l}"));
            r.line(format!("thread {} waits for {what}{}", w.id, from(&w.from)));
            let mut row = json!({"thread": w.id, "from": w.from, "lock": w.lock, "holder": w.other});
            if let Some((since, place)) = &w.since {
                let who = if w.other == w.id {
                    "it has that lock itself,".into()
                } else {
                    format!("thread {} has it", w.other)
                };
                r.line(format!(
                    "  {who} since {}{}{}",
                    self.name(*since),
                    from(place),
                    if w.gone { ", and has ended" } else { "" }
                ));
                (row["since"], row["taken"]) = (self.name(*since).into(), place.clone().into())
            }
            rows.push(row)
        }
        let rest = self.m.sys.threads.iter().filter(|t| !t.dead && !next.contains_key(&t.id));
        let rest = rest
            .filter_map(|t| Some(format!("thread {} waits for {}", t.id, t.wait.as_ref()?.on)))
            .filter(|t| !t.ends_with(pretend_os::windows::iocp::POOL));
        let rest: Vec<String> = rest.take(12).collect();
        if !rest.is_empty() {
            r.line(rest.join(", "));
        }
        r.put("waits", rows).put("circle", circle.clone());
        Some(match circle.len() {
            0 => String::new(),
            1 => ", a thread waits for itself".into(),
            n => format!(", {n} threads wait for each other"),
        })
    }

    pub fn trace_locks(&mut self, a: &Value, max: usize) -> Res<Reply> {
        let to = self.end_of(a)?;
        let from = match self.second_thread(to.branch)? {
            _ if a["from"].is_string() => self.from_or_start(a, to)?,
            Some(m) if m.at < to.at => m,
            _ => return Err(format!("the program has only one thread up to {}", self.name(to))),
        };
        self.goto(from)?;
        let mut w = Locks::new(&self.m, &[]);
        let t = Instant::now();
        let end = self.follow(from, to, &mut w)?;
        let real = |k: &Key| w.locks.get(k).is_some_and(|l| !l.other && (l.returned || !l.wanted.is_empty()));
        let used = w.locks.keys().filter(|k| real(k)).count() as u64;
        let mut list: Vec<_> = w.found.iter().filter(|(k, _)| real(&k.0) && real(&k.1)).collect();
        list.sort_by_key(|(_, p)| (p.0.who == p.1.who, p.0.then.min(p.1.then)));

        let mut r = Reply::new(String::new());
        let (mut rows, mut places, mut more, mut hangs) = (vec![], vec![], 0, None);
        for ((k, l), (p, q)) in list {
            if t.elapsed() > self.limits.time {
                r.partly(format!("stopped by {}, some pairs are missing", crate::brake::limit(self.limits.time)));
                break;
            }
            let (p, q) = if p.then < q.then { (p, q) } else { (q, p) };
            let mut sides = vec![];
            for (who, at) in [(p.who, p.first), (p.who, p.then), (q.who, q.first), (q.who, q.then)] {
                let at = self.home(Moment { branch: to.branch, at });
                self.goto(at)?;
                let pc = self.m.cpu.regs.at();
                sides.push((at, self.stands(w.threads[who].1), self.show_addr(pc)))
            }
            if [1, 3].iter().any(|i| sides[*i].2.to_ascii_lowercase().contains("try")) {
                continue;
            }
            let place: Vec<String> = sides.iter().map(|s| s.1.clone()).collect();
            if places.contains(&place) || rows.len() >= max {
                more += 1;
                continue;
            }
            places.push(place);
            let (first, then) = if p.old == *k { (k, l) } else { (l, k) };
            let at = sides[1].0;
            self.goto(at)?;
            let names = [first, then].map(|k| self.lock_name(*k, w.locks[k].shape));
            let id = [w.threads[p.who].1, w.threads[q.who].1];
            r.line(format!("{} and {}", names[0], names[1]));
            for (i, s) in sides.chunks(2).enumerate() {
                let which = ["the first", "the second"];
                r.line(format!("  thread {} takes {} at {}, {}", id[i], which[i], self.name(s[0].0), s[0].1));
                r.line(format!("    then {} at {}, {}", which[1 - i], self.name(s[1].0), s[1].1));
            }
            let has = |k: &Key, who: usize| w.locks[k].by.is_some_and(|b| b.0 == who);
            let mut other = None;
            if has(first, p.who) && has(then, q.who) {
                r.line("  this run hangs there");
                other = Some("waits forever".to_string())
            } else if rows.len() < TRIED {
                let mut who = vec![id[1]];
                if id[0] == id[1] {
                    who = self
                        .m
                        .sys
                        .threads
                        .iter()
                        .filter(|t| t.id != id[0] && t.wait.is_none() && !t.dead)
                        .map(|t| t.id)
                        .take(4)
                        .collect()
                }
                let mut said = "no other thread could run there".to_string();
                for id in who {
                    match self.ends(at, vec![Edit::Thread(id)]) {
                        Ok(t) => {
                            let hung = t.starts_with("waits forever");
                            said = format!(
                                "when thread {id} runs first at {}: {}",
                                self.name(at),
                                if hung { "it hangs" } else { &t }
                            );
                            other = Some(t);
                            if hung {
                                hangs = hangs.or(Some((at, id)));
                                break;
                            }
                        }
                        Err(e) => said = format!("the opposite order was not tried, {e}"),
                    }
                }
                r.line(format!("  {said}"));
            }
            let side = |i: usize| json!({"thread": id[i], "first": self.name(sides[2 * i].0), "then": self.name(sides[2 * i + 1].0), "from": [sides[2 * i].1, sides[2 * i + 1].1]});
            rows.push(json!({"locks": names, "orders": [side(0), side(1)], "other_way": other}))
        }
        r.head = format!(
            "{} of locks taken in opposite orders, {} to {}",
            some(rows.len() as u64, "pair"),
            self.name(from),
            self.full(end)
        );
        if more > 0 {
            r.line(format!("and {} at the same places", some(more, "more pair")));
        }
        r.put("pairs", rows).put("locks", used);
        r.cut(8 * max, "--lines");
        r.sure = format!("exact for the {} of this run. Another run may take different ones", some(used, "lock"));
        if w.full {
            r.partly("the list of pairs was full. --from starts later");
        }
        if let Some((at, id)) = hangs {
            r.next(format!(
                "pretend run {} --at {} --set thread={id}   hangs and shows which thread waits for which",
                self.id,
                self.name(at).replace(',', "")
            ));
        }
        Ok(r)
    }
}
