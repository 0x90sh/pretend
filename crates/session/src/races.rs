//! `trace races`: finds memory that two threads use without synchronization, by means of vector
//! clocks. Each race is then replayed in the other order to see whether the program notices.

use crate::say::{count, some, Reply};
use crate::session::{Res, Session};
use crate::timeline::{Edit, Moment};
use pretend_core::code::Block;
use pretend_core::cpu::{Cpu, Seen};
use pretend_core::interp::Observer;
use pretend_core::ir::Op;
use pretend_os::event::What;
use pretend_os::machine::{Flow, Machine, Watcher};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::time::Instant;

const WORDS: usize = 4 << 20;
const USES: usize = 8;
const TRIED: usize = 12;

type Clock = Vec<u32>;
fn join(a: &mut Clock, b: &Clock) {
    a.resize(a.len().max(b.len()), 0);
    a.iter_mut().zip(b).for_each(|(a, b)| *a = (*a).max(*b))
}

#[derive(Clone, Copy)]
struct Use {
    who: usize,
    time: u32,
    at: u64,
    pc: u64,
    write: bool,
    bytes: u8,
}

struct Race {
    first: Use,
    then: Use,
    word: u64,
    times: u64,
}

#[derive(Default)]
struct Races {
    threads: Vec<(u32, u32)>,
    clocks: Vec<Clock>,
    ended: Clock,
    cur: usize,
    space: u32,
    at: u64,
    order: HashMap<(u32, u64), Clock>,
    objects: HashMap<(u32, u64), Clock>,
    words: HashMap<(u32, u64), Vec<Use>>,
    atomic: HashMap<u64, bool>,
    waiting: Vec<(u32, u32)>,
    events: u64,
    found: HashMap<(u64, u64), Race>,
    full: bool,
}

pub fn atomic(c: &mut Cpu, pc: u64) -> Option<String> {
    let mut b = [0; 16];
    let n = c.peek(pc, &mut b);
    let t = pretend_text::read(&c.regs, c.profile.feat, pc, &b[..n])?.text;
    let first = t.split_whitespace().next()?;
    let names = [
        "lock", "xchg", "ldrex", "strex", "ldaex", "stlex", "ldxr", "stxr", "ldxp", "stxp", "ldax", "stlx", "lda",
        "stl", "ldapr", "cas", "swp", "ldadd", "stadd", "ldclr", "stclr", "ldeor", "steor", "ldset", "stset", "ldsmax",
        "ldsmin", "ldumax", "ldumin", "lr.", "sc.", "amo", "lwarx", "ldarx", "stwcx", "stdcx", "ldstub",
    ];
    let whole = ["ll", "lld", "sc", "scd", "cs", "csy", "csg", "swap", "tas"];
    (names.iter().any(|n| first.starts_with(n)) || whole.contains(&first)).then(|| t.clone())
}

fn orders(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    ["wait", "futex", "event", "sema", "mutant", "alert", "keyed", "release", "completion", "signal", "msg", "join"]
        .iter()
        .any(|w| name.contains(w))
}

impl Races {
    fn index(&mut self, t: (u32, u32)) -> usize {
        self.threads.iter().position(|x| *x == t).unwrap_or_else(|| {
            let i = self.threads.len();
            self.threads.push(t);
            let mut c = vec![0; i + 1];
            c[i] = 1;
            self.clocks.push(c);
            i
        })
    }

    fn next(&mut self, who: usize) {
        self.clocks[who][who] += 1
    }

    fn used(&mut self, c: &mut Cpu, s: &Seen) {
        let pc = c.regs.at();
        let atomic = match self.atomic.get(&pc) {
            Some(a) => *a,
            None => {
                let a = atomic(c, pc).is_some();
                self.atomic.insert(pc, a);
                a
            }
        };
        let (me, end) = (self.cur, s.at + s.len as u64);
        let mut word = s.at & !7;
        while word < end {
            let (a, b) = (s.at.max(word) - word, end.min(word + 8) - word);
            let bytes = ((1u16 << b) - (1u16 << a)) as u8;
            let key = (self.space, word);
            word += 8;
            if atomic || self.order.contains_key(&key) {
                let o = self.order.entry(key).or_default();
                if atomic || !s.write {
                    join(&mut self.clocks[me], o)
                }
                if atomic || s.write {
                    join(o, &self.clocks[me]);
                    self.next(me)
                }
                continue;
            }
            let now = Use { who: me, time: self.clocks[me][me], at: self.at, pc, write: s.write, bytes };
            let clock = &self.clocks[me];
            if self.words.len() >= WORDS && !self.words.contains_key(&key) {
                self.full = true;
                continue;
            }
            let uses = self.words.entry(key).or_default();
            for u in uses.iter().filter(|u| u.who != me && (u.write || s.write) && u.bytes & bytes != 0) {
                if u.time > clock.get(u.who).copied().unwrap_or(0) {
                    let pair = (u.pc.min(pc), u.pc.max(pc));
                    self.found.entry(pair).or_insert(Race { first: *u, then: now, word: key.1, times: 0 }).times += 1
                }
            }
            match uses.iter_mut().find(|u| u.who == me && u.pc == pc && u.write == s.write) {
                Some(u) => *u = Use { bytes: u.bytes | bytes, ..now },
                None => {
                    if uses.len() >= USES {
                        uses.remove(0);
                    }
                    uses.push(now)
                }
            }
        }
    }
}

impl Observer for Races {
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

impl Watcher for Races {
    fn system(&mut self, m: &mut Machine, seen: &[Seen], _: &[Flow]) {
        let me = self.cur;
        let new: Vec<_> = m.sys.log.since(self.events).cloned().collect();
        self.events = m.sys.log.len();
        for e in new {
            match &e.what {
                What::ThreadStart { id, .. } => {
                    let (from, to) = (self.index((e.pid, e.thread)), self.index((e.pid, *id)));
                    let c = self.clocks[from].clone();
                    join(&mut self.clocks[to], &c);
                    self.next(from)
                }
                What::ThreadEnd { id, .. } => {
                    let i = self.index((e.pid, *id));
                    let c = self.clocks[i].clone();
                    join(&mut self.ended, &c)
                }
                What::Call { name, raw, .. } if orders(name) => {
                    let i = self.index((e.pid, e.thread));
                    let ended = self.ended.clone();
                    join(&mut self.clocks[i], &ended);
                    let o = self.objects.entry((e.pid, raw[0])).or_default();
                    join(&mut self.clocks[i], o);
                    join(o, &self.clocks[i]);
                    self.next(i)
                }
                _ => {}
            }
        }
        // what the system writes counts as a message to whoever reads it
        for s in seen.iter().filter(|s| s.write) {
            for w in (s.at & !7..s.at + s.len as u64).step_by(8) {
                join(self.order.entry((self.space, w)).or_default(), &self.clocks[me])
            }
        }
        let waiting: Vec<_> =
            m.sys.threads.iter().filter(|t| t.wait.is_some() && !t.dead).map(|t| (t.pid, t.id)).collect();
        for t in std::mem::take(&mut self.waiting) {
            if !waiting.contains(&t) {
                let i = self.index(t);
                if i != me {
                    let c = self.clocks[me].clone();
                    join(&mut self.clocks[i], &c)
                }
            }
        }
        self.next(me);
        self.waiting = waiting;
        self.now(m)
    }
}

impl Races {
    fn now(&mut self, m: &Machine) {
        let t = m.thread();
        self.space = t.space;
        self.cur = self.index((t.pid, t.id))
    }
}

impl Session {
    pub fn second_thread(&mut self, branch: u32) -> Res<Option<Moment>> {
        self.goto(Moment { branch, at: self.line.branch(branch).end })?;
        let mut of: BTreeMap<u32, u32> = BTreeMap::new();
        for e in self.m.sys.log.iter() {
            if matches!(e.what, What::ThreadStart { .. }) {
                let n = of.entry(e.pid).or_insert(1);
                if e.at > 0 {
                    *n += 1
                }
                if *n > 1 {
                    return Ok(Some(Moment { branch, at: e.at.saturating_sub(1) }));
                }
            }
        }
        Ok(None)
    }

    pub fn trace_races(&mut self, a: &Value, max: usize) -> Res<Reply> {
        let to = self.end_of(a)?;
        let from = match self.second_thread(to.branch)? {
            _ if a["from"].is_string() => self.from_or_start(a, to)?,
            Some(m) if m.at < to.at => m,
            _ => return Err(format!("the program has only one thread up to {}", self.name(to))),
        };
        self.goto(from)?;
        self.here = None;
        let mut w = Races { events: self.m.sys.log.len(), ..Races::default() };
        w.now(&self.m);
        let t = Instant::now();
        while self.m.cpu.icount < to.at {
            let next = (self.m.cpu.icount + 2_000_000).min(to.at);
            self.line.replay(&mut self.m, Moment { at: next, ..to }, Some(&mut w))?;
            if t.elapsed() > self.limits.time || self.brake.on() {
                self.cut_off(Moment { at: self.m.cpu.icount, ..to }, to);
                break;
            }
        }
        let end = Moment { at: self.m.cpu.icount, ..to };

        let inside = a["inside"] == true;
        let own = self.names.own(&mut self.m);
        let modules = self.modules();
        let mine = |pc: u64| own.has(pc) || !modules.iter().any(|m| pc >= m.base && pc < m.base + m.size);
        let mut list: Vec<Race> = w.found.into_values().collect();
        let all = list.len();
        list.retain(|r| inside || mine(r.first.pc) || mine(r.then.pc));
        let left = all - list.len();
        list.sort_by_key(|r| r.first.at);
        let mut r = Reply::new(format!(
            "{} on the same memory without ordering, {} to {}",
            some(list.len() as u64, "race"),
            self.name(from),
            self.full(end)
        ));
        let mut rows = vec![];
        let (mut noticed, mut crash) = (None, false);
        for (i, x) in list.iter().enumerate().take(max) {
            let place = self.show_addr(x.word + x.first.bytes.trailing_zeros() as u64);
            let mut side = |u: &Use| {
                format!(
                    "thread {} {} at {}   {}",
                    w.threads[u.who].1,
                    if u.write { "writes" } else { "reads" },
                    count(u.at),
                    self.show_addr(u.pc)
                )
            };
            let (a, b) = (side(&x.first), side(&x.then));
            let times = if x.times > 1 { format!("   {} x", count(x.times)) } else { String::new() };
            r.line(format!("{place}{times}"));
            r.line(format!("  {a}")).line(format!("  {b}"));
            let at = Moment { branch: to.branch, at: x.first.at };
            let id = w.threads[x.then.who].1;
            let mut other = None;
            if i < TRIED && t.elapsed() < self.limits.time {
                let was = self.ends(at, vec![])?;
                let text = match self.ends(at, vec![Edit::Thread(id)]) {
                    Ok(o) if o == was => "no difference at the end".to_string(),
                    Ok(o) => {
                        let bad = o.starts_with("crashed");
                        if noticed.is_none() || bad && !crash {
                            (noticed, crash) = (Some((at, id)), bad)
                        }
                        other = Some(o.clone());
                        format!("{o}   instead of   {was}")
                    }
                    Err(e) => e,
                };
                r.line(format!("  in the opposite order: {text}"));
            }
            rows.push(json!({"address": x.word, "times": x.times, "first": x.first.at, "then": x.then.at, "pc": [x.first.pc, x.then.pc],
                "threads": [w.threads[x.first.who].1, id], "other_way": other}));
        }
        r.put("races", rows);
        r.cut(4 * max, "--lines");
        r.sure = "exact for this run. Another run may use different memory".into();
        if left > 0 {
            r.gaps.push(format!("{} within libraries, shown with --inside", some(left as u64, "race")))
        }
        if list.len() > TRIED {
            r.gaps.push(format!("the opposite order of all but the first {TRIED}"))
        }
        if w.full {
            r.partly("the list of memory was full. --from starts later");
        }
        if list.is_empty() {
            r.next(format!(
                "pretend run {} --at start --set order=1   a different thread schedule, then ask again",
                self.id
            ));
            r.next(format!("pretend trace {} locks   locks taken in opposite orders", self.id));
        }
        if let Some((at, id)) =
            noticed.or(list.first().map(|x| (Moment { branch: to.branch, at: x.first.at }, w.threads[x.then.who].1)))
        {
            r.next(format!(
                "pretend run {} --at {} --set thread={id}   lets the other thread go first there",
                self.id,
                self.name(at).replace(',', "")
            ));
        }
        Ok(r)
    }
}
