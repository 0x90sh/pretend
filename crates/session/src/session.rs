//! One program under examination: its timeline, the names given to things and the rules in force.

mod process;

use crate::brake::Brake;
use crate::expr::{self, Expr};
use crate::names::{self, Names};
use crate::rules::Rules;
use crate::say::{count, some, text, Reply};
use crate::timeline::*;
use pretend_os::event::{Sure, What};
use pretend_os::{Machine, Unknown};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

/// How Linux programs, Windows programs and drivers end at an instruction that the processor lacks.
const INVALID: [&str; 3] = ["invalid instruction", "illegal instruction", "c000001d"];

#[derive(Clone, Debug)]
pub enum Note {
    Moment(Moment),
    Value(u64, Option<u64>),
    Text(String),
}

pub struct Session {
    pub id: String,
    pub what: String,
    pub file: String,
    pub line: Timeline,
    pub m: Machine,
    pub here: Option<Moment>,
    pub saves: bool,
    pub asked_at: bool,
    pub cur: Moment,
    pub names: Names,
    /// Behind instructions stands only what the program cannot change, for lists of many moments.
    pub lasting: bool,
    pub notes: BTreeMap<String, Note>,
    pub limits: Limits,
    pub rules: Rules,
    pub opened: serde_json::Value,
    pub program: Arc<Vec<u8>>,
    pub brake: Brake,
    pub called: Option<(Moment, Moment, u64)>,
    pub firsts: std::collections::HashMap<(u32, u64, u64), Moment>,
    pub lasts: std::collections::HashMap<(u32, Moment), Moment>,
    pub sought: Option<Moment>,
    /// A branch whose `main` is so far from the start that the search hit its limit, and the moment
    /// used instead.
    pub far_main: Option<(u32, Moment)>,
    pub env: Vec<String>,
    /// Where a search through the run was cut off, where it should have ended, and why.
    pub cut: Option<(Moment, Moment, String)>,
    /// How many parameters functions read, by their address, and whether there may be more.
    pub reads: std::collections::HashMap<u64, Option<(usize, bool)>>,
    seen: Vec<String>,
    pub numbers: Option<crate::list::Numbers>,
    pub bases: std::collections::HashMap<u64, Option<u64>>,
    pub(crate) board: crate::board::Board,
    pub(crate) surveys: Vec<Arc<crate::survey::Survey>>,
    pub(crate) clean: crate::clean::State,
    /// Nothing is left that could be freed.
    pub small: bool,
    pub unpacked: crate::unpack::Known,
    pub named_at: Option<Moment>,
    /// System files whose functions were recognized on request.
    pub asked_names: HashSet<u64>,
    pub ripe: Option<crate::named::Ripe>,
    /// The process that a command is about, if it is not the first one.
    process: Option<u32>,
    /// What is known about the programs of all other processes.
    others: HashMap<Option<u32>, process::Program>,
    /// The process whose program `clean` made last, if it is not the first one.
    cleaned: Option<u32>,
}

pub type Res<T> = Result<T, String>;

impl Session {
    pub fn new(id: &str, file: &str, what: String, mut m: Machine) -> Session {
        m.run(0);
        let line = Timeline::new(&mut m);
        let cur = Moment { branch: 0, at: 0 };
        let brake = Brake::default();
        m.cpu.ask = brake.flag();
        Session {
            id: id.into(),
            what,
            file: file.into(),
            line,
            m,
            here: Some(cur),
            saves: false,
            asked_at: false,
            cur,
            names: Names::default(),
            notes: BTreeMap::new(),
            limits: Limits::default(),
            rules: Rules::default(),
            opened: serde_json::Value::Null,
            program: Default::default(),
            brake,
            firsts: Default::default(),
            lasts: Default::default(),
            sought: None,
            far_main: None,
            cut: None,
            reads: Default::default(),
            numbers: None,
            bases: Default::default(),
            board: Default::default(),
            surveys: vec![],
            clean: Default::default(),
            small: false,
            unpacked: Default::default(),
            lasting: false,
            named_at: None,
            asked_names: HashSet::new(),
            ripe: None,
            called: None,
            env: vec![],
            seen: vec![],
            process: None,
            others: Default::default(),
            cleaned: None,
        }
    }

    /// The bytes that the snapshots of all branches hold.
    pub fn size(&self) -> u64 {
        self.line.branches.values().map(|b| b.bytes()).sum()
    }

    /// Frees something that can be calculated again, the cheapest first. Returns whether there was
    /// anything left.
    pub fn give(&mut self) -> bool {
        if !self.surveys.is_empty() {
            self.surveys.clear();
            return true;
        }
        if self.clean.give() || self.others.values_mut().any(|o| o.give()) {
            return true;
        }
        let many: Vec<_> = self.line.branches.values_mut().filter(|b| b.snaps.len() > crate::timeline::FEW).collect();
        if !many.is_empty() {
            many.into_iter().for_each(|b| b.thin());
            return true;
        }
        let small = self.small;
        if !small {
            self.shrink();
            return true;
        }
        self.clean.give_packed() || self.others.values_mut().any(|o| o.give_packed())
    }

    pub fn shrink(&mut self) {
        self.small = true;
        while self.clean.give() || self.others.values_mut().any(|o| o.give()) {}
        let s = self.m.snap();
        self.renew(&s);
        self.forget_names();
        self.line.branches.values_mut().for_each(|b| b.shrink())
    }

    /// Rebuilds the machine from a snapshot after a panic in the emulator, which may have left it in
    /// any state.
    pub fn recover(&mut self) {
        self.take_up(None);
        let first = self.line.branch(0).snaps.values().next().cloned();
        self.renew(&first.expect("the first branch keeps its first snapshot"));
        self.here = None;
        self.forget_names();
        self.rules.reset();
        self.limits = Limits::default();
        let Moment { branch, at } = self.cur;
        if self.line.branches.get(&branch).is_none_or(|b| at > b.end) {
            self.cur = self.line.branch(0).tip()
        }
    }

    fn forget_names(&mut self) {
        let given = std::mem::take(&mut self.names.given);
        self.names = Names::default();
        self.names.given = given;
        (self.named_at, self.ripe) = (None, None);
        self.asked_names.clear();
        self.surveys.clear();
        self.others.values_mut().for_each(|o| o.forget_names())
    }

    fn renew(&mut self, s: &pretend_os::Snap) {
        self.m = crate::acts::machine(s, self.m.cpu.code.jit.is_some(), &self.brake)
    }

    pub fn branch_name(id: u32) -> String {
        if id == 0 {
            "main".into()
        } else {
            format!("t{id}")
        }
    }

    pub fn name(&self, m: Moment) -> String {
        format!("{}@{}", Self::branch_name(m.branch), count(m.at))
    }

    pub fn full(&self, m: Moment) -> String {
        format!("{} {}", self.id, self.name(m))
    }

    fn branch_named(&self, s: &str) -> Option<u32> {
        let id = if s == "main" { 0 } else { s.strip_prefix('t')?.parse().ok()? };
        self.line.branches.contains_key(&id).then_some(id)
    }

    /// Parses `main@12,345`, `t82` (its end), a name from `note`, `now`, `now-5`, `start`, `end`,
    /// `first X`, `last X` or `X#3`, where X is an address or a function, `after MOMENT` for the return of
    /// the call that is shown there, or `unpacked`, where the original program of a packed file starts, also
    /// `unpacked in 2004` for the program that another process got.
    pub fn moment(&mut self, s: &str) -> Res<Moment> {
        let s = s.trim();
        if let Some(m) = s.strip_prefix("after ") {
            let m = self.moment(m)?;
            return self.after_call(m);
        }
        let named = s.starts_with("first ") || s.starts_with("last ");
        let (branch, rest) = match s.split_once('@').filter(|_| !named) {
            Some((b, r)) => (self.branch_named(b.trim()).ok_or(format!("there is no branch {b:?}"))?, r.trim()),
            None => (self.cur.branch, s),
        };
        if let Some((a, b)) = rest.rsplit_once(" in ") {
            if let Some(b) = self.branch_named(b.trim()) {
                return self.moment(&format!("{}@{}", Self::branch_name(b), a.trim()));
            }
            // answers say `in process 2004`
            let number = b.trim().trim_start_matches("process ").trim();
            if let ("unpacked", Ok(pid)) = (a.trim(), number.parse::<u32>()) {
                return match self.unpacked_in(branch, pid)? {
                    Some(s) => Ok(s.at),
                    None => Err(format!(
                        "no program was unpacked in process {pid} up to {}",
                        self.name(self.line.branch(branch).tip())
                    )),
                };
            }
        }
        let end = self.line.branch(branch).end;
        let there = |at: u64| {
            if at > end {
                Err(format!("{} ends at {}, run it further first", Self::branch_name(branch), count(end)))
            } else {
                Ok(Moment { branch, at: self.line.begins(branch, at) })
            }
        };
        if let Some(n) = expr::number(&rest.replace(',', "")) {
            if rest.starts_with("0x") {
                return Err(format!("{rest} is an address. Its moments are \"first {rest}\" and \"last {rest}\""));
            }
            return there(n);
        }
        match rest {
            "" | "now" | "here" => return Ok(self.cur),
            "start" => return there(0),
            "end" | "tip" => return there(end),
            "unpacked" if !self.notes.contains_key(rest) => {
                return match self.unpacked_first(branch)? {
                    Some(s) => Ok(s.at),
                    None => Err(self.not_unpacked(branch)),
                }
            }
            _ => {}
        }
        let whole = rest.starts_with("first ") || rest.starts_with("last ");
        for (sign, back) in [('-', true), ('+', false)].into_iter().filter(|_| !whole) {
            if let Some((a, n)) = rest.split_once(sign) {
                if let Some(n) = expr::number(&n.trim().replace(',', "")) {
                    if let Ok(m) = self.moment(a) {
                        let at = if back { m.at.checked_sub(n) } else { m.at.checked_add(n) };
                        let end = self.line.branch(m.branch).end;
                        return match at {
                            Some(at) if at <= end => Ok(Moment { at, ..m }),
                            _ => Err(format!(
                                "{rest} is outside of the run, {} goes from 0 to {}",
                                Self::branch_name(m.branch),
                                count(end)
                            )),
                        };
                    }
                }
            }
        }
        if let Some(b) = self.branch_named(rest) {
            return Ok(self.line.branch(b).tip());
        }
        if let Some(Note::Moment(m)) = self.notes.get(rest) {
            return Ok(*m);
        }
        let (which, what) = if let Some(x) = rest.strip_prefix("first ") {
            (1, x.trim())
        } else if let Some(x) = rest.strip_prefix("last ") {
            (0, x.trim())
        } else if let Some((x, n)) = rest.rsplit_once('#').filter(|p| !p.1.ends_with(['}', ')'])) {
            (n.parse().map_err(|_| format!("{rest:?}: # must be followed by a number"))?, x)
        } else if self.names.find(&mut self.m, rest).is_some() {
            (1, rest)
        } else {
            return Err(format!(
                "{s:?} is not a moment. Moments: main@12,345, t3, now-1, first 0x401000, or a name set with note"
            ));
        };
        let mut addr = self.place_of(what);
        if addr.is_err() || self.names.comes_later(&mut self.m, what) {
            self.goto(self.line.branch(branch).tip())?;
            addr = self.place_of(what).or(addr)
        }
        let addr = addr?;
        let places =
            [addr].into_iter().chain(self.names.all_named(&mut self.m, what).into_iter().filter(|a| *a != addr));
        for addr in places.collect::<Vec<_>>() {
            let found = self.arrival(branch, addr, which)?;
            if let Some(m) = found {
                return Ok(m);
            }
        }
        let b = Self::branch_name(branch);
        let often = if which > 1 { format!("not reached {which} times") } else { "never reached".into() };
        let other = self.line.branches.keys().rev().find(|k| **k != branch).copied();
        let others = other
            .map_or(String::new(), |o| format!(". In another branch: \"first {what} in {}\"", Self::branch_name(o)));
        Err(format!("{what} was {often} in {b}, which was run up to {}{others}", count(end)))
    }

    /// Why an answer was cut off, and what can be done about it.
    pub fn longer(&self) -> String {
        match self.brake.on() {
            true => self.brake.told(),
            false => {
                format!("the time limit was reached, --time {} extends it", (self.limits.time.as_secs() * 4).max(4))
            }
        }
    }

    /// Does one part of an answer. Returns nothing if the time limit or something else ended it, which
    /// leaves the other parts valid.
    pub fn part<T>(&mut self, work: impl FnOnce(&mut Session) -> Res<T>) -> Res<Option<T>> {
        let (time, begun) = (self.brake.within(self.limits.time), std::time::Instant::now());
        let r = work(self);
        let over = self.brake.on() || begun.elapsed() >= self.limits.time;
        drop(time);
        match r {
            Err(_) if over => Ok(None),
            r => r.map(Some),
        }
    }

    /// Work that only prepares an answer. If a limit ends it early, the answer is not cut off.
    pub fn aside<T>(&mut self, work: impl FnOnce(&mut Session) -> T) -> T {
        let cut = self.cut.take();
        let r = work(self);
        self.cut = cut;
        r
    }

    /// Answers a question with the time limit that it asks for, and says so if that cut it off.
    pub fn timed(&mut self, cmd: &str, a: &Value, answer: impl FnOnce(&mut Session) -> Res<Reply>) -> Res<Reply> {
        let old = self.limits.time;
        if let Some(t) = a["time"].as_f64() {
            self.limits.time = std::time::Duration::from_secs_f64(t.clamp(0.01, 86400.0))
        }
        self.cut = None;
        let mut r = answer(self);
        if let Ok(r) = &mut r {
            self.tell_cut(cmd, a, r)
        }
        self.limits.time = old;
        r
    }

    /// The `n`th arrival at an address, 0 for the last one.
    pub fn arrival(&mut self, branch: u32, addr: u64, n: u64) -> Res<Option<Moment>> {
        let first = Moment { branch, at: 0 };
        if n == 1 {
            return self.arrival_since(first, addr);
        }
        if self.process.is_some() && addr >> 63 == 0 {
            return self.arrival_in_order(first, addr, n);
        }
        self.patiently(|s| {
            let tip = s.line.branch(branch).tip();
            match n > 0 && crate::survey::is_long(0, tip.at) {
                true => s.arrival_in_parts(first, tip, addr, n),
                false => s.arrival_in_turn(branch, addr, n),
            }
        })
    }

    /// `--time` limits what is looked at, not the search for the place where that begins.
    fn patiently<T>(&mut self, work: impl FnOnce(&mut Session) -> T) -> T {
        let least = self.limits.time.max(Limits::default().time);
        let old = std::mem::replace(&mut self.limits.time, least);
        let r = work(self);
        self.limits.time = old;
        r
    }

    /// The first arrival at an address from a moment on.
    pub fn arrival_since(&mut self, from: Moment, addr: u64) -> Res<Option<Moment>> {
        if let Some(m) = self.known_first(from, addr) {
            return Ok(Some(m));
        }
        let m = match self.process.filter(|_| addr >> 63 == 0) {
            Some(pid) => self.arrival_of(pid, from, addr)?,
            None => self.next_arrival(from, addr)?,
        };
        if let Some(m) = m {
            if self.firsts.len() > 10_000 {
                self.firsts.clear()
            }
            self.firsts.insert((from.branch, from.at, addr), m);
        }
        Ok(m)
    }

    fn next_arrival(&mut self, from: Moment, addr: u64) -> Res<Option<Moment>> {
        const NEAR: u64 = 20_000_000;
        self.patiently(|s| {
            let _time = s.brake.within(s.limits.time);
            let (tip, place) = (s.line.branch(from.branch).tip(), s.line.branch(from.branch).fresh.place);
            let from = match place.filter(|p| p.0 == addr) {
                Some((_, seen)) => Moment { at: from.at.max(seen.unwrap_or(tip.at)), ..from },
                None => from,
            };
            s.goto(from)?;
            if s.m.cpu.regs.at() == addr {
                return Ok(Some(from));
            }
            let until = Until { addrs: HashSet::from([addr]), ..Default::default() };
            if !crate::survey::is_long(from.at, tip.at) {
                return s.search(from, &until);
            }
            // most places are reached soon, and then a search on several cores would mostly repeat what comes later
            let near = Moment { at: from.at + NEAR, ..from };
            match s.search(from, &Until { count: Some(near.at), ..until })? {
                Some(m) => Ok(Some(m)),
                None => s.arrival_in_parts(near, tip, addr, 1),
            }
        })
    }

    /// The first arrival if it is known, also from the branch that this one comes from.
    fn known_first(&self, from: Moment, addr: u64) -> Option<Moment> {
        let mut up = Some(Moment { at: u64::MAX, ..from });
        while let Some(f) = up {
            if let Some(m) = self.firsts.get(&(f.branch, from.at, addr)).filter(|m| m.at <= f.at) {
                return Some(Moment { at: m.at, ..from });
            }
            up = self.line.branch(f.branch).from
        }
        None
    }

    fn arrival_in_turn(&mut self, branch: u32, addr: u64, n: u64) -> Res<Option<Moment>> {
        let end = self.line.branch(branch).end;
        let _time = self.brake.within(self.limits.time);
        if n > 0 {
            let until = Until { addrs: HashSet::from([addr]), hit: n, ..Default::default() };
            let first = Moment { branch, at: 0 };
            self.goto(first)?;
            if self.m.cpu.regs.at() == addr {
                return self.search(first, &Until { hit: n - 1, ..until });
            }
            return self.search(first, &until);
        }
        let mut to = end;
        loop {
            let from = if to == 0 { 0 } else { self.line.nearest(Moment { branch, at: to - 1 }).icount };
            let until = Until { addrs: HashSet::from([addr]), count: Some(to), ..Default::default() };
            let mut last = None;
            let mut at = Moment { branch, at: from };
            self.goto(at)?;
            if self.m.cpu.regs.at() == addr {
                last = Some(at)
            }
            while let Some(m) = self.search(at, &until)? {
                last = Some(m);
                at = m;
            }
            if last.is_some() || from == 0 {
                return Ok(last);
            }
            to = from;
        }
    }

    pub fn search(&mut self, from: Moment, until: &Until) -> Res<Option<Moment>> {
        self.goto(from)?;
        self.here = None;
        let mut s = Search::new(until, &self.limits, &self.brake, &self.m);
        let h = self.line.history(&mut self.m, from.branch, &mut s, &mut ())?;
        Ok(match h {
            Some(Halt::Reached(_)) => {
                let m = Moment { branch: from.branch, at: self.m.cpu.icount };
                self.here = Some(m);
                Some(m)
            }
            Some(Halt::Limit(w)) => return Err(format!("the search was stopped by {w}")),
            _ => None,
        })
    }

    pub fn goto(&mut self, to: Moment) -> Res<()> {
        self.names.know(&self.line.branch(to.branch).made);
        self.show_images(to.branch);
        if self.here == Some(to) {
            return Ok(());
        }
        let here = self.here.take();
        self.line.go(&mut self.m, here, to)?;
        self.here = Some(to);
        Ok(())
    }

    pub fn goto_in(&mut self, pid: u32, to: Moment) -> Res<()> {
        self.goto(to)?;
        let over = match &self.m.sys.os {
            pretend_os::Os::Windows(w) => {
                w.procs.get(&pid).is_none_or(|p| p.exit.is_some()) && w.ended.as_ref().is_some_and(|e| e.pid != pid)
            }
            _ => false,
        };
        if pid == 0 || self.m.pid() == pid && !over {
            return Ok(());
        }
        let last = match self.lasts.get(&(pid, to)) {
            Some(m) => *m,
            None => {
                let at = self.m.sys.log.iter().filter(|e| e.pid == pid).map(|e| e.at).last();
                let last = Moment { at: at.map_or(to.at, |a| a.saturating_sub(1)), ..to };
                self.lasts.insert((pid, to), last);
                last
            }
        };
        self.goto(last)
    }

    pub fn here_now(&self) -> Moment {
        self.here.unwrap_or(self.cur)
    }

    pub fn edit(&mut self, at: Moment, edits: Vec<Edit>, what: String) -> Res<Moment> {
        self.goto(at)?;
        self.here = None;
        let id = if self.line.branch(at.branch).end == at.at {
            at.branch
        } else {
            let id = self.line.next;
            let first = Arc::new(self.m.snap());
            let mut b = Branch::new(id, Some(at), first, what);
            (b.made, b.fresh) = (self.line.made(at), self.line.fresh(at));
            self.line.branches.insert(id, b);
            self.line.next += 1;
            id
        };
        let b = self.line.branches.get_mut(&id).unwrap();
        if let Err(e) = record(b, &mut self.m, edits) {
            if id != at.branch {
                self.line.branches.remove(&id);
            }
            return Err(e);
        }
        b.mark(&mut self.m);
        let m = b.tip();
        self.here = Some(m);
        self.cur = m;
        Ok(m)
    }

    fn parse(&mut self, s: &str) -> Res<Expr> {
        let arch = self.m.cpu.regs.arch;
        let both = RefCell::new((&mut self.names, &mut self.m));
        let (notes, board) = (&self.notes, &self.board);
        let find = |n: &str| {
            if let Some(Note::Value(v, _)) = notes.get(n) {
                return Some(*v);
            }
            let (names, m) = &mut *both.borrow_mut();
            names.find(m, n).or_else(|| board.find(n))
        };
        Expr::parse(s, arch, &find)
    }

    pub fn expr(&mut self, s: &str) -> Res<Expr> {
        let mut r = self.parse(s);
        if r.is_err() && self.named_at.is_none() && self.recognize().is_ok() && !self.names.found.is_empty() {
            r = self.parse(s)
        }
        r.map_err(|e| {
            if s.len() > 500 {
                return e;
            }
            if s.trim_start().starts_with('+') {
                return format!("put the module in front of it: {}{}", self.file, s.trim());
            }
            if self.names.is_managed() && e.contains("neither a register") {
                if let Some(f) = self.names.methods(&mut self.m, s).first() {
                    return format!("{} was never compiled on its own, so it has no address. {}", f.name, crate::managed::INLINED);
                }
            }
            if s.trim() == "main" {
                return format!("{e}. The file has no address for it. The program begins at entry (pretend look {} code:entry), pretend trace {} functions lists what ran", self.id, self.id);
            }
            let word = s.split(|c: char| !(c.is_alphanumeric() || c == '_')).filter(|w| e.contains(w)).max_by_key(|w| w.len());
            let like = word.filter(|w| w.len() > 2).map(|w| self.names.like(&mut self.m, w, 4)).unwrap_or_default();
            let mut e = e;
            if ["errors", "output", "files", "windows", "callers", "stack", "strings", "net", "code"].contains(&s.trim()) {
                return format!("{} is an item of look and not an expression: pretend look {} {}", s.trim(), self.id, s.trim());
            }
            if !like.is_empty() {
                e += &format!(". Similar: {}", like.join(", "))
            }
            if e.contains("neither a register") && self.line.branches.values().all(|b| b.end == 0) && !matches!(self.m.sys.os, pretend_os::Os::Raw(_)) {
                e += &format!(". Nothing has run yet, and libraries are loaded later: pretend run {} first", self.id)
            }
            e
        })
    }

    pub fn addr(&mut self, s: &str) -> Res<u64> {
        if self.names.is_managed() && s.contains(['<', '`', ':']) {
            if let Some(a) = self.names.find(&mut self.m, s) {
                return Ok(a);
            }
        }
        let e = self.expr(s)?;
        if let Expr::Num(n) = e {
            return Ok(n);
        }
        match e.eval(&mut self.m) {
            Some(n) => Ok(n),
            None => Err(self.read_as(s, format!("{s} has no value here"))),
        }
    }

    pub fn place_of(&mut self, s: &str) -> Res<u64> {
        if let Some(at) = self.image_entry(s.trim()) {
            return Ok(at);
        }
        self.addr(s).map(|a| self.m.cpu.regs.arch.code_at(a))
    }

    /// The name of a device register, with the fields that are set in a value.
    pub fn register(&self, at: u64, value: Option<u64>) -> String {
        let Some(n) = self.board.name(at) else { return String::new() };
        let fields = value.map_or(String::new(), |v| self.board.fields(at, v));
        if fields.is_empty() {
            n
        } else {
            format!("{n} ({fields})")
        }
    }

    pub fn show_addr(&mut self, at: u64) -> String {
        if let Some(n) = self.board.name(at) {
            return format!("{at:#x} {n}");
        }
        self.names.show(&mut self.m, at)
    }

    pub fn run(&mut self, from: Moment, until: &Until, wanted: Vec<String>) -> Res<Halt> {
        self.goto(from)?;
        self.here = None;
        self.rules.wanted = wanted;
        self.rules.know_mains(&self.names);
        let _time = self.brake.within(self.limits.time);
        let mut s = Search::new(until, &self.limits, &self.brake, &self.m);
        let mut h = None;
        if from.at < self.line.branch(from.branch).end {
            self.rules.compiled(&self.line.branch(from.branch).made, 0);
            h = self.line.history(&mut self.m, from.branch, &mut s, &mut self.rules)?
        }
        if h.is_none() && from.branch == 0 && self.m.cpu.icount == self.line.branch(0).first() {
            // so that the start of a packed program is found without a search
            let entry = crate::names::loaded(&self.m).first().and_then(|x| self.names.start_of(&mut self.m, x));
            let place = entry.map(|e| (self.m.cpu.regs.arch.code_at(e), None));
            Arc::make_mut(&mut self.line.branches.get_mut(&0).unwrap().fresh).place = place
        }
        let h = match h {
            Some(h) => h,
            None => live(self.line.branches.get_mut(&from.branch).unwrap(), &mut self.m, &mut s, &mut self.rules),
        };
        self.cur = Moment { branch: from.branch, at: self.m.cpu.icount };
        self.here = Some(self.cur);
        self.names.know(&self.line.branch(from.branch).made);
        self.show_images(from.branch);
        self.m.want = None;
        self.m.cpu.set_watch(vec![]);
        if matches!(h, Halt::Failed(_)) {
            self.here = None;
            self.cur.at = self.cur.at.min(self.line.branch(from.branch).end);
            self.goto(self.cur)?
        }
        Ok(h)
    }

    pub fn report(&mut self, h: &Halt, from: u64, logged: u64, out: [u64; 2]) -> Reply {
        let at = self.full(self.cur);
        let id = self.id.clone();
        let done = count(self.cur.at);
        let pc = self.m.cpu.regs.at();
        let place = self.show_addr(pc);
        let mut r;
        match h {
            Halt::Ended => {
                let e = self.m.sys.ended.clone().unwrap();
                match &e.crash {
                    None => {
                        let name = crate::known::error_name(e.code as u32).filter(|_| self.m.sys.world.files.fold);
                        r = Reply::new(format!(
                            "ended   {}{} after {done} instructions   {at}",
                            e.text,
                            name.as_ref().map_or(String::new(), |n| format!(" {n}"))
                        ));
                        if name.is_some() || self.names.is_managed() {
                            r.next(format!("pretend trace {id} exceptions   what it threw, also what it caught"));
                        }
                    }
                    Some(c) => {
                        let place = self.show_addr(c.pc);
                        r = Reply::new(format!("crashed   {} at {place} after {done} instructions   {at}", c.what));
                        r.line(match self.not_there(c.pc).filter(|_| INVALID.iter().any(|s| c.text.contains(s))) {
                            Some(why) => format!("{}, {why}", c.text),
                            None => match c.at.map(|a| self.register(a, None)).filter(|n| !n.is_empty()) {
                                Some(n) => format!("{}. The address is {n}", c.text),
                                None => c.text.clone(),
                            },
                        });
                        let end = self.cur;
                        let fault = self
                            .m
                            .sys
                            .log
                            .iter()
                            .filter(|e| e.pc == c.pc && matches!(e.what, pretend_os::event::What::Fault { .. }))
                            .last()
                            .map(|e| e.at);
                        let mut then = Moment { at: end.at.saturating_sub(1), ..end };
                        for a in fault.iter().flat_map(|a| [a.saturating_sub(1), *a]) {
                            let m = self.home(Moment { at: a, ..end });
                            if self.goto(m).is_ok() && self.m.cpu.regs.at() == c.pc {
                                then = m;
                                break;
                            }
                        }
                        let line = self.insn_text(c.pc);
                        let with = if self.m.cpu.regs.at() == c.pc && !line.is_empty() {
                            self.inputs_text(c.pc)
                        } else {
                            String::new()
                        };
                        r.line(format!(
                            "instruction   {line}{}",
                            if with.is_empty() || with == "nothing" {
                                String::new()
                            } else {
                                format!("   with {with}")
                            }
                        ));
                        for c in self.callers(4) {
                            r.line(format!("called from   {c}"));
                        }
                        let back = self.goto(end);
                        debug_assert!(back.is_ok());
                        r.put("crash", json!({"what": c.what, "pc": c.pc, "at": c.at, "why": c.text}));
                        let before = self.name(then);
                        r.put("fault", before.clone());
                        // the register that held the address leads to the cause
                        let base = line.split_once('[').and_then(|(_, x)| {
                            let x = x.split(|c: char| !c.is_ascii_alphanumeric()).next()?;
                            (x != "rel" && x.starts_with(|c: char| c.is_ascii_alphabetic())).then_some(x)
                        });
                        if c.at == Some(c.pc) {
                            r.next(format!("pretend origin {id} pc --at {before}"));
                        } else if let (Some(_), Some(base), pretend_os::Os::Windows(_) | pretend_os::Os::Linux(_)) =
                            (c.at, base, &self.m.sys.os)
                        {
                            r.next(format!("pretend origin {id} {base} --at {before}"));
                        } else if let (Some(at), pretend_os::Os::Raw(_)) = (c.at, &self.m.sys.os) {
                            r.next(format!("pretend run {id} --at {before} device:{:#x}:0x1000 stops there and asks for the answers of a device", at & !0xfff));
                        }
                        r.next(format!("pretend look {id} regs --at {before}"));
                    }
                }
                if e.code != 0 || e.crash.is_some() {
                    self.not_found(&mut r)
                }
                r.put("ended", json!({"code": e.code, "text": e.text}));
            }
            Halt::Reached(hit) => {
                let what = match hit {
                    Hit::Addr(_) => place,
                    Hit::Event => match self.m.sys.log.iter().last() {
                        Some(e) => crate::calls::line(e, &mut |a| format!("{a:#x}")),
                        None => place,
                    },
                    Hit::Watch { at, write } => {
                        format!(
                            "{} {}, the instruction before {place}",
                            if *write { "write to" } else { "read of" },
                            self.show_addr(*at)
                        )
                    }
                };
                r = Reply::new(format!("reached   {what}   {at}"));
                r.line(format!("next instruction   {}", self.insn_text(pc)));
            }
            Halt::Count => {
                r = Reply::new(format!("reached   the requested count, at {place}   {at}"));
            }
            Halt::Unknown(u) => {
                r = Reply::new(format!("unknown thing   {} {}   {at}", u.kind, u.name));
                self.unknown_lines(&mut r, u);
            }
            Halt::Stuck(w) if matches!(self.m.sys.os, pretend_os::Os::Raw(_)) => {
                let idle = w == pretend_os::bare::IDLE;
                r = Reply::new(format!(
                    "waiting   {} after {done} instructions   {at}",
                    if idle { "only for its own clock," } else { "nothing can go on" }
                ));
                r.line(w.clone());
                r.next(format!("pretend run {id} --set interrupt=NUMBER"));
                if idle {
                    r.next(format!("pretend run {id} continues"));
                }
            }
            Halt::Stuck(w) if w.starts_with(pretend_os::kernel::outside::IDLE) => {
                r = Reply::new(format!("waiting   no driver has anything to do, after {done} instructions   {at}"));
                r.line(w[pretend_os::kernel::outside::IDLE.len()..].trim_start_matches([':', ' ']));
                r.next(format!("pretend run {id} --set 'ioctl:\\\\.\\NAME:0xCODE=hex:00' sends a request, process:notepad.exe starts a program, unload:NAME unloads"));
                r.next(format!("pretend look {id} devices, callbacks, irql"));
                self.happened(&mut r, logged, out);
                return r;
            }
            Halt::Stuck(w) if w.starts_with("waits for the user") => {
                r = Reply::new(format!("waiting   for a person, after {done} instructions   {at}"));
                self.windows(&mut r, 12, true);
                self.only_new(&mut r);
                if let Some(t) = [
                    pretend_os::windows::screen::TICKS,
                    pretend_os::windows::screen::UNDRAWN,
                    pretend_os::windows::screen::CHANGES,
                ]
                .iter()
                .find(|t| w.ends_with(**t))
                {
                    r.line(format!("{t}. pretend run {id} waits longer"));
                }
                if let Some(h) = crate::panes::draws_itself(&mut self.m) {
                    r.line("the program draws this window itself, so its parts have no names. key:Tab moves to the next, key:Space presses");
                    r.next(format!("pretend run {id} --set key:Tab --set 'type:{h:#x}=\"text\"' --set key:Tab --set key:Space, or key:Enter, close:"));
                } else {
                    let h = crate::panes::hint(&mut self.m);
                    r.next(format!("pretend run {id} {h}"));
                }
            }
            Halt::Stuck(w) => {
                let asleep = w.starts_with(pretend_os::machine::ASLEEP);
                r = Reply::new(if asleep {
                    format!("waiting   it only sleeps, after {done} instructions   {at}")
                } else if w.starts_with(pretend_os::net::SILENT) {
                    format!("waiting   for the other side of a connection, after {done} instructions   {at}")
                } else {
                    format!("waiting   nothing can go on after {done} instructions   {at}")
                });
                let circle = self.deadlock(&mut r);
                match &circle {
                    Some(t) => r.head = r.head.replace(" instructions   ", &format!(" instructions{t}   ")),
                    None => drop(r.line(w.clone())),
                }
                let open = self.m.sys.world.net.conns.iter().any(|c| c.1.outside && !c.1.closed);
                let port = self.m.sys.log.iter().filter_map(|e| match &e.what {
                    pretend_os::event::What::Net { text } => {
                        text.strip_prefix("listens on ")?.rsplit(':').next()?.parse::<u16>().ok()
                    }
                    _ => None,
                });
                let port = port.last();
                match port {
                    Some(p) if !open => drop(
                        r.next(format!("pretend run {id} --set 'call:{p}=\"hello\"' simulates a client on that port")),
                    ),
                    _ if open => {
                        r.next(format!(
                            "pretend run {id} --set 'net=\"text\"' answers, net=none closes the connection"
                        ));
                        r.next(format!(
                            "pretend solve {id} PLACE --set net works out the answer that leads to a place"
                        ));
                    }
                    _ if circle.is_some() => {
                        let first = r.data["waits"][0]["thread"].clone();
                        r.next(format!("pretend look {id} callers --thread {first}"));
                    }
                    _ => drop(r.next(format!("pretend look {id} threads"))),
                }
                if asleep || w.starts_with(pretend_os::net::SILENT) {
                    r.next(format!("pretend run {id} lets the time pass"));
                }
                r.next(if open || port.is_some() {
                    format!("pretend calls {id} --kind net")
                } else {
                    format!("pretend calls {id} --last 20")
                });
            }
            Halt::Limit(w) => {
                r = Reply::new(format!("limit   stopped by {w}, at {place}   {at}"));
                let help = self.brake.help();
                if !help.is_empty() {
                    r.line(help);
                }
                r.next(format!("pretend run {id} continues"));
            }
            Halt::Full { what, before: true } => {
                r = Reply::new(format!("limit   stopped by {what}, at {place}   {at}"));
                r.line("The next instruction needs one more page.");
                r.next("pretend open FILE --memory MB");
                r.next(format!("pretend look {id} maps"));
            }
            Halt::Full { what, .. } => {
                r = Reply::new(format!("limit   stopped by {what}, at {place}   {at}"));
                r.line("The system refused, and the program received an error.");
                r.next(format!("pretend run {id} continues"));
            }
            Halt::Paused(t) => {
                r = Reply::new(format!("paused    by a rule: {t}   {at}"));
                r.line(format!("next instruction   {}", self.insn_text(pc)));
                r.next(format!("pretend run {id} continues"));
            }
            Halt::Failed(w) => {
                r = Reply::new(format!("your rule failed   {at}"));
                r.lines.extend(w.lines().map(|l| l.to_string()));
            }
        }
        self.happened(&mut r, logged, out);
        self.sureness(&mut r);
        r.put("session", id)
            .put("at", self.name(self.cur))
            .put("count", self.cur.at)
            .put("ran", self.cur.at.saturating_sub(from));
        r.put("pc", pc);
        let state = match h {
            Halt::Ended if self.m.sys.ended.as_ref().unwrap().crash.is_some() => "crashed",
            Halt::Ended => "ended",
            Halt::Reached(_) | Halt::Count => "reached",
            Halt::Unknown(_) => "unknown",
            Halt::Stuck(_) => "waiting",
            Halt::Limit(_) | Halt::Full { .. } => "limit",
            Halt::Failed(_) => "failed",
            Halt::Paused(_) => "paused",
        };
        r.put("state", state);
        r
    }

    fn only_new(&mut self, r: &mut Reply) {
        let now = r.lines.clone();
        let old = std::mem::replace(&mut self.seen, now.clone());
        let mut left: std::collections::HashMap<&str, usize> = Default::default();
        old.iter().for_each(|l| *left.entry(l).or_default() += 1);
        let mut same = 0;
        let mut v = vec![];
        for l in &now {
            let known = left.get_mut(l.as_str()).filter(|n| **n > 0).map(|n| *n -= 1).is_some();
            if known && l.starts_with(' ') {
                same += 1
            } else {
                v.push(l.clone())
            }
        }
        if now.len() > 14 && same * 3 > now.len() * 2 {
            v.push(format!("  {} as before, pretend look {} windows shows all", some(same as u64, "line"), self.id));
            r.lines = v
        }
    }

    fn unknown_lines(&mut self, r: &mut Reply, u: &Unknown) {
        let pc = self.m.cpu.regs.at();
        let place = self.show_addr(pc);
        r.line(format!("at            {place}"));
        for c in self.callers(3) {
            r.line(format!("called from   {c}"));
        }
        let asked = self.asked_by();
        if let Some((name, at)) = &asked {
            r.line(format!("asked by      {name}, called at {at}"));
            r.put("asked", name.clone());
        }
        for a in &u.args {
            let device = u.kind == "device" && a.name == "address";
            let value = u.args.iter().find(|a| a.name == "value").map(|a| a.value);
            let name = if device { self.register(a.value, value) } else { String::new() };
            r.line(format!("{:<13} {} {name}", a.name, a.text).trim_end());
        }
        if !u.note.is_empty() {
            r.line(u.note.clone());
        }
        r.line("The run waits before it.");
        let args: Vec<_> = u.args.iter().map(|a| json!({"name": a.name, "value": a.value, "text": a.text})).collect();
        r.put("unknown", json!({"kind": u.kind, "name": u.name, "nr": u.nr, "args": args, "note": u.note}));
        if u.kind != "instruction" {
            r.next(format!("pretend run {} answer=0, or --guess, which makes up answers and lists them", self.id));
        }
        r.next(format!("pretend teach {} answer.py", self.id));
        if let Some((name, _)) = asked {
            r.next(format!("pretend trace {} library --show {name}   what the program wanted from it", self.id));
        }
    }

    fn happened(&mut self, r: &mut Reply, logged: u64, out: [u64; 2]) {
        for (i, name) in ["printed", "error output"].iter().enumerate() {
            let d = &self.m.sys.world.out[i];
            let n = d.len().saturating_sub(out[i]);
            if n > 0 {
                let mut b = vec![0; n.min(4096) as usize];
                d.read(d.len() - b.len() as u64, &mut b);
                let most = if n <= 1200 { 1200 } else { 300 };
                let cut = if n > 1200 { format!("... the last of {}: ", some(n, "byte")) } else { String::new() };
                let mut from = b.len().saturating_sub(most);
                if n > 1200 {
                    from += b[from..].iter().take(200).position(|c| *c == b'\n').map_or(0, |i| i + 1)
                }
                r.line(format!("{name} {cut}{}", text(&b[from..], most)));
                r.put(["printed", "errors"][i], String::from_utf8_lossy(&b).into_owned());
            }
        }
        let (mut files, mut all) = (vec![], std::collections::HashSet::new());
        let mut net: Vec<String> = vec![];
        let mut asked: Vec<String> = vec![];
        let mut told: Vec<(&str, u64)> = vec![];
        let mut places: std::collections::HashMap<&str, usize> = Default::default();
        let mut more = 0;
        for e in self.m.sys.log.since(logged) {
            let l = match &e.what {
                What::Net { text } => &mut net_push(&mut net, text),
                What::Note { text, sure: Sure::Exact } if !text.starts_with("the rules taught") => {
                    let i = *places.entry(text).or_insert(told.len());
                    if i == told.len() {
                        told.push((text, 0))
                    }
                    told[i].1 += 1;
                    continue;
                }
                What::Call { name, args, text, .. } if pretend_os::kernel::outside::is_told(name) => {
                    asked.push(format!("{name}   {} = {}", crate::say::short(args), crate::say::short(text)));
                    continue;
                }
                What::Process { text } => {
                    let mut t = text.trim_start_matches("process ").replace(['\r', '\n'], " ");
                    if let Some((i, _)) = t.char_indices().nth(300) {
                        t.truncate(i);
                        t += "..."
                    }
                    if all.insert(t.clone()) && files.len() < 9 {
                        files.push(t)
                    }
                    continue;
                }
                _ => continue,
            };
            more += *l as usize;
        }
        let shown: Vec<String> = told.iter().take(8).map(|(t, n)| format!("remark    {t}{}", times(*n))).collect();
        shown.into_iter().for_each(|l| {
            r.line(l);
        });
        if told.len() > 8 {
            r.line(format!("remark    {} more, pretend calls {} --kind note", told.len() - 8, self.id));
        }
        let mut talk: Vec<(&str, u64)> = vec![];
        for t in &net {
            match talk.iter_mut().find(|x| x.0 == t) {
                Some(x) => x.1 += 1,
                None => talk.push((t, 1)),
            }
        }
        for (t, n) in talk.iter().take(5) {
            r.line(format!("network   {t}{}", times(*n)));
        }
        let more = more as u64 + talk.iter().skip(5).map(|x| x.1).sum::<u64>();
        if more > 0 {
            r.line(format!("network   {} more, pretend calls {} --kind net", count(more), self.id));
        }
        for t in &files {
            r.line(match t.strip_prefix("driver ") {
                Some(d) => format!("driver    {d}"),
                None => format!("process   {t}"),
            });
        }
        let first = asked.len().saturating_sub(12);
        asked.drain(first..).for_each(|t| _ = r.line(t));
        if all.len() > 9 {
            r.line(format!("process   {} more, pretend calls {} --kind process", all.len() - 9, self.id));
        }
        let changed = &self.m.sys.world.files.changed;
        for (p, what) in changed.iter().take(6) {
            let len = self.m.sys.world.files.find(p).and_then(|i| self.m.sys.world.files.get(i)).map_or(0, |n| n.len());
            r.line(if *what == "created" || *what == "wrote" {
                format!("{what} {p} ({})", crate::say::size(len))
            } else {
                format!("{what} {p}")
            });
        }
        if changed.len() > 6 {
            r.line(format!("... {} more files, pretend look {} files", changed.len() - 6, self.id));
        }
        r.put("files", json!(changed.iter().map(|(p, w)| json!({"path": p, "what": w})).collect::<Vec<_>>()));
        r.put("net", json!(net));
    }

    fn not_found(&self, r: &mut Reply) {
        let v = self.missed();
        if v.is_empty() {
            return;
        }
        let last: Vec<_> = v.iter().rev().take(4).cloned().collect();
        r.line(format!("did not find {}", last.join(", ")));
        if v.len() > last.len() {
            r.line(format!("  and {} more, pretend calls {} --kind missed", v.len() - last.len(), self.id));
        }
        r.put("missed", json!(v));
    }

    /// Remembers that a search through the run did not reach its end, so that the answer says so.
    pub fn cut_off(&mut self, seen: Moment, to: Moment) {
        let why = match self.brake.on() {
            true => self.brake.why(),
            false => crate::brake::limit(self.limits.time),
        };
        if self.cut.as_ref().is_none_or(|c| c.0.at > seen.at) {
            self.cut = Some((seen, to, why))
        }
    }

    /// Marks an answer whose search was cut off, and names the command that goes on.
    pub fn tell_cut(&mut self, cmd: &str, a: &serde_json::Value, r: &mut Reply) {
        let Some((seen, to, why)) = self.cut.take().filter(|_| cmd != "try") else { return };
        let (seen, to) = (self.name(seen), self.name(to));
        r.partly(format!("stopped by {why} at {seen}. What comes after it, up to {to}, was not looked at"));
        let what = a["what"].as_str().unwrap_or("program");
        let goes_on = what.starts_with("x:")
            || ["library", "expects", "functions", "program", "all", "map", "machine"].contains(&what);
        let what = crate::origin::quoted(what);
        if cmd == "trace" && goes_on {
            r.next(format!("pretend trace {} {what} --from {seen}   goes on there", self.id));
        }
        if cmd != "look" {
            let to = a["to"].as_str().map_or(String::new(), |t| format!(" --to {t}"));
            let time = (self.limits.time.as_secs() * 4).max(4);
            r.next(format!("pretend {cmd} {} {what}{to} --time {time}   takes more time", self.id));
        }
    }

    pub fn sureness(&self, r: &mut Reply) {
        let c = self.m.sys.log.calls;
        let all: u64 = c.iter().sum();
        let [exact, partial, yours, guessed] = c;
        let mut parts = vec![];
        if guessed > 0 {
            parts.push(format!(
                "{} guessed, the result may be wrong (pretend calls {} --kind guessed)",
                some(guessed, "answer"),
                self.id
            ))
        }
        if yours > 0 {
            parts.push(format!("{} yours", some(yours, "answer")))
        }
        if partial > 0 {
            parts.push(format!("{partial} partial (pretend calls {} --kind partial)", self.id))
        }
        let net = &self.m.sys.world.net;
        let played =
            if net.mode == pretend_os::net::Mode::Play { net.conns.iter().filter(|c| c.1.outside).count() } else { 0 };
        if played > 0 {
            parts.push(format!("{} to simulated peers", some(played as u64, "connection")))
        }
        let notes =
            self.m.sys.log.iter().filter(|e| matches!(&e.what, What::Note { sure, .. } if *sure > Sure::Exact)).count();
        if notes > 0 {
            parts.push(format!("{} to read (pretend calls {} --kind note)", some(notes as u64, "remark"), self.id))
        }
        let word = if guessed > 0 {
            "LOW"
        } else if yours + partial > 0 || notes > 0 || played > 0 {
            "partial"
        } else {
            "exact"
        };
        parts.push(if exact == all {
            format!("{}, all exact", some(all, "call"))
        } else {
            format!("{} exact", some(exact, "call"))
        });
        r.sure = format!("{word}. {}", parts.join(", "));
        r.put("calls", json!({"exact": exact, "partial": partial, "yours": yours, "guessed": guessed}));
    }

    pub fn callers(&mut self, max: usize) -> Vec<String> {
        // beneath a 32-bit program the system runs on a stack of its own
        let real = self.front().map(|r| std::mem::replace(&mut self.m.cpu.regs, r));
        let v = self.callers_now(max);
        if let Some(r) = real {
            self.m.cpu.regs = r
        }
        v
    }

    pub fn front(&mut self) -> Option<pretend_core::cpu::Regs> {
        if self.m.cpu.regs.bits == 32 || self.names.bits(&mut self.m) == 64 {
            return None;
        }
        pretend_os::windows::wow::front(&self.m)
    }

    fn callers_now(&mut self, max: usize) -> Vec<String> {
        let calls = self.names.walker(&mut self.m).walk(&mut self.m.cpu, 10_000, |_| false);
        let mut v: Vec<(u64, bool, u32)> = vec![];
        for c in calls {
            match v.last_mut() {
                Some(l) if l.0 == c.ret => l.2 += 1,
                _ => {
                    if v.len() == max {
                        break;
                    }
                    v.push((c.ret, c.sure, 1))
                }
            }
        }
        let doubt = v.iter().rposition(|x| x.1).map_or(0, |i| i + 1);
        let all = v.len();
        v.into_iter()
            .enumerate()
            .map(|(i, (at, sure, n))| {
                let often = if n > 1 { format!("   {n} times") } else { String::new() };
                let note = match i {
                    _ if sure || i > doubt => "",
                    i if i == doubt && i + 1 < all => "   (from here on a guess, there are no unwind tables)",
                    _ => "   (a guess, there is no unwind table)",
                };
                self.show_addr(at) + &often + note
            })
            .collect()
    }

    pub fn modules(&self) -> Vec<names::Module> {
        names::modules(&self.m)
    }
}

fn times(n: u64) -> String {
    if n > 1 {
        format!("   {} times", count(n))
    } else {
        String::new()
    }
}

fn net_push(v: &mut Vec<String>, t: &str) -> bool {
    if v.len() < 100 {
        v.push(t.to_string());
        return false;
    }
    true
}
