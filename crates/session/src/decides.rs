//! `trace map`: how much of its own code ran, and which answers of the system closed off a path. The
//! range runs twice, first at full speed to see which code runs, then with labels on every answer to
//! record each jump that one of them decides.

use crate::asks::Question;
use crate::gates::{Body, Gate, Outcome, Reaction, Test};
use crate::labels::{Labels, Row, Source, Use, CALLS, PLACES};
use crate::names::{Module, Own};
use crate::origin::{compared, Follow};
use crate::say::{count, some, Reply};
use crate::session::{Res, Session};
use crate::survey::{Job, Survey, Wish};
use crate::timeline::Moment;
use pretend_core::arch::Arch;
use pretend_core::asks::Ask;
use pretend_core::code::{Block, FxMap};
use pretend_core::cpu::{reg, Seen};
use pretend_core::interp::Observer;
use pretend_core::ir::{Op, Term};
use pretend_core::shade::Regset;
use pretend_core::Cpu;
use pretend_os::event::What;
use pretend_os::machine::{Flow, Machine, Watcher};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;

const TOO_SHORT: &str = "the time was over before the first result";
const FOLLOWED: usize = 20_000;
const BYTES: u64 = 0x1_0000;
/// The bytes of a file that are followed for each read. A checksum over a whole file is a single
/// decision, and labels on all its bytes would only be slow.
const OF_FILE: u64 = 0x100;
const PLACES_EACH: usize = 12;
const QUESTIONS: usize = 3000;
/// A jump decided by answers of more kinds than this is a checksum or a table rather than a check.
const MIXED: usize = 2;
/// Instructions without a new answer, and in total, after which old labels are dropped. A program
/// checks an answer soon after it asks, and protectors mix old values into everything they compute
/// later.
const SOON: u64 = 3_000_000;
const LATE: u64 = 40_000_000;

const DULL: &[&str] = &[
    // compilers compare the stack limit in functions with large variables
    "StackLimit",
    "Allocate",
    "Free",
    "KeAcquire",
    "KeRelease",
    "ExAcquire",
    "ExRelease",
    "KeEnter",
    "KeLeave",
    "KeAb",
    "Dereference",
    "ObReference",
    "ObfReference",
    "InitUnicode",
    "KeInitialize",
    "ExInitialize",
    "KeSetEvent",
    "KeWaitFor",
    "KeDelay",
    "KfRaise",
    "KeLower",
    "KeRaise",
    "MmBuildMdl",
    "MmMapLocked",
    "MmProbe",
    "MmUnlock",
    "MmUnmap",
    "PoolWith",
    "DbgPrint",
    "IoCompleteRequest",
    "IofComplete",
    "KeResetEvent",
    "KeClearEvent",
    "IofCallDriver",
    "IRP_MJ",
    "ZwClose",
    "NtClose",
    "KeStackAttach",
    "KeUnstack",
    "KeFlush",
    "IoCreate",
    "IoBuild",
    "PsCreateSystem",
    "KeRegister",
    "KeDeregister",
    "PsSet",
    "ObRegister",
    "CmRegister",
    "LoadLibrary",
    "GetModuleHandle",
    "GetProcAddress",
    "SystemRoutineAddress",
    "WriteFile",
    "MultiByte",
    "WideChar",
    "CloseHandle",
    "GetStdHandle",
    "SetHandleInformation",
];

/// The bytes of a compared text whose origin counts.
const COMPARED: u64 = 64;

pub struct Answer {
    pub at: u64,
    pub name: String,
    pub back: String,
    pub about: &'static str,
    pub dull: bool,
    /// For the comparison of two texts: the answers that the texts came from.
    pub through: Option<Vec<u32>>,
}

#[derive(Clone, Copy)]
struct Jump {
    pc: u64,
    yes: u64,
    no: u64,
    taken: u64,
    times: u64,
}

struct Part {
    name: String,
    from: u64,
    to: u64,
}

struct Decide {
    f: Follow,
    own: Own,
    answers: Vec<Answer>,
    jumps: FxMap<u64, Jump>,
    logged: Option<u64>,
    more: u64,
    cut: bool,
    show: Vec<String>,
    /// Answers from here on belong to the next part of the run.
    until: u64,
    last: u64,
    clean: u64,
    drops: u64,
}

/// What one part of a run found out: the answers, and the operations that depended on them.
struct Found {
    answers: Vec<Answer>,
    rows: Vec<((Use, u64), Row, Vec<u32>)>,
    jumps: FxMap<u64, Jump>,
    end: u64,
    more: u64,
    cut: bool,
    drops: u64,
}

impl Found {
    fn join(&mut self, later: Found) {
        let first = self.answers.len() as u32;
        self.answers.extend(later.answers.into_iter().map(|mut a| {
            a.through.iter_mut().flatten().for_each(|i| *i += first);
            a
        }));
        let known: HashMap<(Use, u64), usize> = self.rows.iter().enumerate().map(|(i, r)| (r.0, i)).collect();
        for (key, row, from) in later.rows {
            let from = from.into_iter().map(|i| i + first);
            match known.get(&key) {
                Some(i) => {
                    self.rows[*i].1.join(row);
                    self.rows[*i].2.extend(from)
                }
                None => self.rows.push((key, row, from.collect())),
            }
        }
        for (key, j) in later.jumps {
            let old = self.jumps.entry(key).or_insert(Jump { times: 0, taken: 0, ..j });
            (old.times, old.taken) = (old.times + j.times, old.taken + j.taken)
        }
        self.more += later.more;
        self.cut |= later.cut;
        self.drops += later.drops
    }
}

impl Decide {
    fn wants(&self, a: &Answer) -> bool {
        !a.dull || self.show.iter().any(|w| a.name.to_lowercase().contains(&w.trim_matches('*').to_lowercase()))
    }

    fn tidy(&mut self, c: &mut Cpu) {
        let now = c.icount;
        if self.last == 0 || now < self.last + SOON && now < self.clean + LATE {
            return;
        }
        self.f.t.stop(c);
        self.f.t.l.forget();
        self.f.t.start(c);
        self.drops += 1;
        (self.last, self.clean) = (0, now)
    }

    fn note(&mut self, a: Answer) -> Option<u32> {
        if self.answers.len() >= FOLLOWED {
            self.more += 1;
            return None;
        }
        if self.last == 0 {
            self.clean = a.at
        }
        self.last = a.at;
        self.answers.push(a);
        Some(self.answers.len() as u32 - 1)
    }
}

impl Observer for Decide {
    const SPARSE: bool = true;
    fn live(&self) -> Regset {
        self.f.live()
    }

    fn passed(&mut self, new: Regset) {
        self.f.passed(new)
    }

    fn insn(&mut self, c: &mut Cpu, b: &Block, n: usize) -> bool {
        self.f.insn(c, b, n)
    }

    fn before(&mut self, c: &mut Cpu, o: &Op) {
        self.f.before(c, o)
    }

    fn after(&mut self, c: &mut Cpu, o: &Op, seen: &[Seen]) {
        self.f.after(c, o, seen)
    }

    fn end(&mut self, c: &mut Cpu, b: &Block) {
        self.f.end(c, b);
        if let Term::Cond(cc, yes, no) = b.term {
            if self.f.t.l.last_jump != 0 && self.own.has(b.at) {
                let took = c.regs.cond(cc);
                let j = self.jumps.entry(self.f.t.l.compared_at()).or_insert(Jump {
                    pc: b.last_pc(),
                    yes,
                    no,
                    taken: 0,
                    times: 0,
                });
                j.times += 1;
                j.taken += took as u64
            }
        }
    }
}

impl Watcher for Decide {
    fn system(&mut self, m: &mut Machine, seen: &[Seen], flows: &[Flow]) {
        self.f.system(m, seen, flows);
        let Some(from) = self.logged else { return };
        let now = m.sys.log.len();
        if now == from {
            return;
        }
        self.logged = Some(now);
        let mut found = vec![];
        for e in m.sys.log.since(from).filter(|e| e.at < self.until) {
            let What::Call { name, raw, args, text, .. } = &e.what else { continue };
            if self.own.has(e.pc) && !text.is_empty() {
                let gave: Vec<(u64, u64)> = seen
                    .iter()
                    .filter(|s| s.write && raw.iter().any(|a| *a > 0xffff && s.at >= *a && s.at - *a < BYTES))
                    .map(|s| (s.at, s.len as u64))
                    .collect();
                let about = crate::topics::about(name, args).map_or("", |t| t.1);
                found.push((
                    Answer {
                        at: e.at,
                        name: question(name, args),
                        back: text.to_string(),
                        about,
                        dull: DULL.iter().any(|d| name.contains(d)),
                        through: None,
                    },
                    gave,
                    name.contains("ReadFile"),
                ))
            }
        }
        let back = crate::origin::answer(&m.cpu.regs);
        if !found.is_empty() {
            self.f.t.l.set(back, [0; 8])
        }
        found.retain(|x| self.wants(&x.0));
        if found.is_empty() {
            return;
        }
        self.f.t.stop(&mut m.cpu);
        for (a, gave, file) in found {
            if let Some(i) = self.note(a) {
                let most = if file { OF_FILE } else { BYTES };
                self.cut |= gave.iter().any(|g| g.1 > most);
                self.f.t.l.answer(i, gave.into_iter().map(|g| (g.0, g.1.min(most))), back, true)
            }
        }
        self.f.t.start(&mut m.cpu)
    }
}

struct Probe<'a> {
    d: &'a mut Decide,
    ask: Ask,
    answer: u32,
    soon: Vec<u8>,
    done: bool,
    left: u32,
}

fn gives(b: &[u8], name: &str) -> Option<Vec<u8>> {
    let mut b = b;
    let mut high = 0;
    while let [p, rest @ ..] = b {
        match p {
            0x66 | 0xf2 | 0xf3 => {}
            0x40..=0x4f => high = (p & 1) << 3,
            _ => break,
        }
        b = rest
    }
    let two = vec![reg::RAX, 2];
    match (b, name) {
        ([0x0f, 0xa2, ..], "cpuid") => Some(vec![reg::RAX, 1, 2, 3]),
        ([0x0f, 0x31, ..], "rdtsc") | ([0x0f, 0x32, ..], "msr") => Some(two),
        ([0x0f, 0x01, 0xf9, ..], "rdtscp") | ([0x0f, 0x01, 0xd0, ..], "xgetbv") => Some(two),
        ([0x0f, 0x20, r, ..], "cr") | ([0x0f, 0x21, r, ..], "dr") => Some(vec![high | r & 7]),
        ([0xe4 | 0xe5 | 0xec | 0xed, ..], "port") => Some(vec![reg::RAX]),
        _ => None,
    }
}

impl Observer for Probe<'_> {
    fn insn(&mut self, c: &mut Cpu, b: &Block, n: usize) -> bool {
        if !self.soon.is_empty() {
            for (part, r) in std::mem::take(&mut self.soon).into_iter().enumerate() {
                self.d.f.t.l.answer_in(self.answer, part as u32 + 1, r)
            }
            self.done = true
        }
        if self.done || self.left == 0 {
            return true;
        }
        self.left -= 1;
        if let Ask::Insn(name, ..) = self.ask {
            let mut code = [0; 8];
            let k = c.peek(c.regs.at(), &mut code);
            self.soon = gives(&code[..k], name).unwrap_or_default()
        }
        self.d.insn(c, b, n)
    }

    fn before(&mut self, c: &mut Cpu, o: &Op) {
        self.d.before(c, o)
    }

    fn after(&mut self, c: &mut Cpu, o: &Op, seen: &[Seen]) {
        self.d.after(c, o, seen);
        if let Ask::Read(at, n) = self.ask {
            self.done |= seen.iter().any(|s| !s.write && s.at < at + n as u64 && at < s.at + s.len as u64)
        }
    }

    fn end(&mut self, c: &mut Cpu, b: &Block) {
        self.d.end(c, b)
    }
}

impl Watcher for Probe<'_> {
    fn system(&mut self, m: &mut Machine, seen: &[Seen], flows: &[Flow]) {
        self.d.system(m, seen, flows)
    }
}

pub fn question(name: &str, args: &str) -> String {
    let parts = pieces(args);
    let said = parts.iter().find(|p| {
        ["class", "name", "path", "leaf", "code", "attributes", "what", "kind"]
            .iter()
            .any(|w| p.split('=').next().unwrap().to_lowercase().contains(w))
    });
    let text = parts.iter().find(|p| p.contains('"'));
    match text.or(said).map(|p| p.split_once('=').filter(|x| !x.0.contains('"')).map_or(("", *p), |x| x)) {
        Some((k, v)) if k.to_lowercase().ends_with("class") => match crate::topics::class(args) {
            Some(n) => format!("{name}(class {n:#x})"),
            None => format!("{name}({v})"),
        },
        Some((_, v)) => format!("{name}({})", crate::say::short(v)),
        None => name.to_string(),
    }
}

/// `strcmp("GATE", "gate")` for a call that compares two texts.
fn comparison(name: &str, args: &str) -> String {
    let parts = pieces(args);
    let texts = parts.iter().filter_map(|p| Some(p.split_once('=')?.1).filter(|v| v.contains('"')));
    format!("{name}({})", texts.map(crate::say::short).collect::<Vec<_>>().join(", "))
}

pub fn escaped(b: &[u8], i: usize) -> bool {
    b[..i].iter().rev().take_while(|c| **c == b'\\').count() % 2 == 1
}

pub fn pieces(args: &str) -> Vec<&str> {
    let (mut v, mut depth, mut quote, mut from) = (vec![], 0i32, false, 0);
    let b = args.as_bytes();
    for i in 0..b.len() {
        match b[i] {
            b'"' if !escaped(b, i) => quote = !quote,
            b'(' | b'<' | b'[' | b'{' if !quote => depth += 1,
            b')' | b'>' | b']' | b'}' if !quote => depth -= 1,
            b',' if !quote && depth <= 0 => {
                v.push(args[from..i].trim());
                from = i + 1
            }
            _ => {}
        }
    }
    v.push(args[from..].trim());
    v.retain(|p| !p.is_empty());
    v
}

impl Labels {
    pub fn answer_in(&mut self, item: u32, part: u32, r: u8) {
        let first = self.fresh(Source::Answer(item, part, 0), 1);
        let s = self.sets.one(first);
        self.set(r, [s; 8])
    }
}

pub struct Ran {
    pub parts: Vec<(String, u64, u64)>,
    pub made: (u64, u64),
    pub all: Vec<(u64, u64)>,
}

impl Ran {
    pub fn has(&self, at: u64) -> bool {
        let i = self.all.partition_point(|r| r.0 <= at);
        i > 0 && at < self.all[i - 1].1
    }
}

fn within(all: &[(u64, u64)], from: u64, to: u64) -> u64 {
    let i = all.partition_point(|r| r.1 <= from);
    all[i..].iter().take_while(|r| r.0 < to).map(|r| r.1.min(to) - r.0.max(from)).sum()
}

impl Session {
    pub fn own_files(&mut self) -> Vec<Module> {
        let all = self.modules();
        let asked = crate::names::asked_drivers(&self.m);
        let first = all.first().map(|x| x.base);
        let own = |x: &Module| Some(x.base) == first || x.is_image() || asked.iter().any(|d| d.0 == x.base);
        all.into_iter().filter(own).collect()
    }

    fn place_text(&mut self, at: u64) -> String {
        self.names.of(&mut self.m, at).unwrap_or(format!("{at:#x}"))
    }

    fn code_parts(&mut self, x: &Module) -> Vec<Part> {
        let whole = |s: &Session| {
            vec![Part {
                name: x.name.clone(),
                from: x.base,
                to: x.base + s.m.cpu.mem.region(x.base).map_or(x.size, |_| x.size),
            }]
        };
        let Some(d) = self.m.file_whole(x.file) else { return whole(self) };
        if let Ok((pe, _)) = pretend_os::pe::Pe::head(&d) {
            let l: Vec<Part> = pe
                .sections
                .iter()
                .filter(|s| s.flags & pretend_os::pe::S_EXEC != 0)
                .map(|s| Part {
                    name: s.name.trim_end_matches('\0').to_string(),
                    from: x.base + s.rva as u64,
                    to: x.base + s.rva as u64 + if s.vsize > 0 { s.vsize } else { s.span() } as u64,
                })
                .collect();
            return if l.is_empty() { whole(self) } else { l };
        }
        match pretend_os::elf::Elf::parse(d) {
            Ok(e) => {
                let l: Vec<Part> = e
                    .sections
                    .iter()
                    .filter(|s| s.flags & 4 != 0 && s.size > 0)
                    .map(|s| Part {
                        name: s.name.to_string(),
                        from: s.addr.wrapping_add(x.bias),
                        to: s.addr.wrapping_add(x.bias).wrapping_add(s.size),
                    })
                    .collect();
                if l.is_empty() {
                    whole(self)
                } else {
                    l
                }
            }
            Err(_) => whole(self),
        }
    }

    pub fn how_much_ran(&mut self, ran: &[(u64, u32)]) -> Ran {
        let mut v: Vec<(u64, u64)> = ran.iter().map(|r| (r.0, r.0 + r.1 as u64)).collect();
        v.sort_unstable();
        let mut all: Vec<(u64, u64)> = vec![];
        for r in v {
            match all.last_mut() {
                Some(l) if r.0 <= l.1 => l.1 = l.1.max(r.1),
                _ => all.push(r),
            }
        }
        let mut parts: Vec<(String, u64, u64)> = vec![];
        let files = self.own_files();
        let many = files.len() > 1;
        let packer: Vec<(u64, u64)> = self.m.images.iter().flat_map(|i| i.packer.iter().copied()).collect();
        for x in &files {
            for p in self.code_parts(x).into_iter().filter(|p| !packer.iter().any(|r| r.0 == p.from)) {
                let name = if many && p.name != x.name { format!("{} {}", x.name, p.name) } else { p.name };
                let (size, ran) = (p.to - p.from, within(&all, p.from, p.to));
                match parts.iter_mut().find(|q| q.0 == name) {
                    Some(q) => (q.1, q.2) = (q.1 + size, q.2 + ran),
                    None => parts.push((name, size, ran)),
                }
            }
        }
        let list = self.modules();
        let low = if files.first().is_some_and(|x| x.base >> 63 != 0) { 1 << 63 } else { 0 };
        let out = all.iter().filter(|r| r.0 >= low && !list.iter().any(|m| r.0 >= m.base && r.0 < m.base + m.size));
        let (mut bytes, mut pages) = (0, BTreeSet::new());
        for r in out {
            bytes += r.1 - r.0;
            pages.extend(r.0 >> 12..=(r.1 - 1) >> 12)
        }
        Ran { parts, made: (bytes, pages.len() as u64), all }
    }

    pub fn stretch(&mut self, a: &Value) -> Res<(Moment, Moment)> {
        let mut to = match a["until"].as_str() {
            Some(s) => self.moment(s)?,
            None => self.line.branch(self.cur.branch).tip(),
        };
        self.goto(to)?;
        let mut from = None;
        if pretend_os::kernel::is_alone(&self.m) && crate::names::asked_drivers(&self.m).is_empty() {
            let last = |s: &str| s.rsplit(['/', '\\']).next().unwrap_or(s).to_lowercase();
            let name = last(&self.file);
            let log = &self.m.sys.log;
            let load = log
                .iter()
                .filter_map(|e| {
                    if let What::Module { name: n, base, size } = &e.what {
                        (last(n) == name).then_some((e.at, *base, *size))
                    } else {
                        None
                    }
                })
                .last();
            if let Some((at, base, size)) = load {
                let own = log
                    .iter()
                    .filter(|e| e.at >= at && e.pc >= base && e.pc - base < size && matches!(e.what, What::Call { .. }))
                    .last()
                    .map(|e| e.at);
                if let Some(end) = own {
                    from = Some(Moment { at, ..to });
                    to.at = (end - 1).max(at)
                }
            }
        }
        let from = match (a["from"].as_str(), from) {
            (Some(s), _) => self.since(s, to.branch)?,
            (None, Some(m)) => m,
            (None, None) => self.begins(to.branch)?,
        };
        if from.at >= to.at {
            return Err(format!("no code of the program itself ran there. pretend run {}", self.id));
        }
        Ok((from, to))
    }

    /// When the main function returned, if no part of the run was asked for. What follows is clean-up
    /// code of the runtime with questions of its own.
    pub fn main_returns(&mut self, a: &Value, from: Moment, to: Moment) -> Res<Option<Moment>> {
        if !a["from"].is_null() || !a["until"].is_null() || from.at == 0 {
            return Ok(None);
        }
        let back = self.aside(|s| s.after_call(from)).ok().filter(|m| m.at < to.at);
        self.brake.check()?;
        Ok(back)
    }

    /// What the program compared the answers in `calls` with, as far as a condition always went the
    /// same way. The second value is where the search ended if it was cut off.
    pub fn conditions(
        &mut self,
        from: Moment,
        to: Moment,
        asked: &[Question],
        calls: Arc<Survey>,
        ran: &Ran,
    ) -> Res<(Vec<String>, Option<Moment>)> {
        let time = self.limits.time;
        self.limits.time = time.min(CONDITIONS);
        let d = self.decide(from, to, asked, vec![], Some(calls));
        self.limits.time = time;
        let d = match d {
            Err(e) if e == TOO_SHORT => return Ok((vec![], Some(from))),
            d => d?.0,
        };
        let mut list: Vec<(u64, String, u64, String)> = vec![];
        // that a call as such succeeded is no condition
        let worked = |x: &Decision| matches!(&x.how[..], "1 ≠ 0" | "0 = 0") && x.asked.contains(" gives ");
        for x in d.list.iter().filter(|x| x.one_way() && !x.dull && !worked(x)) {
            let other = match x.other.is_some_and(|o| ran.has(o)) {
                true => "",
                false => "   the other way never ran",
            };
            // the same text compared with one word after another
            let (text, key) = match x.how.split_once(", \"").zip(x.how.rsplit_once(')')) {
                Some((a, b)) if x.how.starts_with(&x.asked) => (x.how.clone(), format!("{}{}", a.0, b.1)),
                _ if x.how.starts_with(&x.asked) => (x.how.clone(), x.how.clone()),
                _ => (format!("{}   {}", crate::say::cut(&x.asked, 120), x.how), format!("{} {}", x.asked, x.how)),
            };
            let (text, key) = (text + other, key + other);
            match list.iter_mut().find(|l| l.3 == key) {
                Some(l) if x.first < l.0 => (l.0, l.1, l.2) = (x.first, text, l.2 + 1),
                Some(l) => l.2 += 1,
                None => list.push((x.first, text, 1, key)),
            }
        }
        list.sort();
        let one = |(at, text, n, _): &(u64, String, u64, String)| {
            let places = if *n > 1 { format!("   at {n} places") } else { String::new() };
            format!("{:>14}  {text}{places}", count(*at))
        };
        Ok((list.iter().map(one).collect(), (d.end.at < to.at).then_some(d.end)))
    }

    pub fn trace_map(&mut self, a: &Value, max: usize) -> Res<Reply> {
        let (from, to) = self.stretch(a)?;
        let returned = self.main_returns(a, from, to)?;
        let to = returned.unwrap_or(to);
        let driver = pretend_os::kernel::is_alone(&self.m) && !crate::names::asked_drivers(&self.m).is_empty();
        let s = self.survey(from, to, Wish { asks: true, code: true, calls: !driver }, vec![])?;
        self.goto(s.end)?;
        let q = self.asked(&s.asked, s.end, false);
        let ran = self.how_much_ran(&s.ran);
        let show = crate::library::asked(a);
        let (d, calls) = self.decide(from, q.end, &q.list, show.clone(), None)?;

        let mut r = Reply::new(format!(
            "code coverage, and the results that kept a path from running, {} to {}",
            self.name(from),
            self.full(q.end)
        ));
        let whole: u64 = ran.parts.iter().map(|p| p.1).sum();
        let used: u64 = ran.parts.iter().map(|p| p.2).sum();
        r.line(format!(
            "{} of {} of its code ran, {}",
            crate::say::size(used),
            crate::say::size(whole),
            percent(used, whole)
        ));
        let (some_of, none): (Vec<_>, Vec<_>) = ran.parts.iter().filter(|_| ran.parts.len() > 1).partition(|p| p.2 > 0);
        for (n, size, ran) in some_of {
            r.line(format!(
                "    {n:<12} {} of {}, {}",
                crate::say::size(*ran),
                crate::say::size(*size),
                percent(*ran, *size)
            ));
        }
        if !none.is_empty() {
            r.line(format!(
                "    none of {}",
                none.iter().map(|p| format!("{} ({})", p.0, crate::say::size(p.1))).collect::<Vec<_>>().join(", ")
            ));
        }
        let made = self.made_code(to.branch)?;
        self.show_origins(&made, &mut r)?;
        self.made_lines(&made, 0).into_iter().for_each(|l| _ = r.line(l));
        if ran.made.0 > 0 {
            r.line(format!(
                "    {} in {} outside of any file, created at run time",
                crate::say::size(ran.made.0),
                some(ran.made.1, "page")
            ));
        }
        let wanted =
            |x: &Decision| show.iter().any(|w| x.asked.to_lowercase().contains(&w.trim_matches('*').to_lowercase()));
        let shut: Vec<&Decision> =
            d.list.iter().filter(|x| x.one_way() && if show.is_empty() { !x.dull } else { wanted(x) }).collect();
        let open = d.list.iter().filter(|x| !x.one_way()).count();
        let unseen = |x: &Decision| x.other.is_some_and(|o| !ran.has(o));
        let (gates, inside) = self.together(&shut, &ran)?;
        for g in &gates {
            r.line(g.head.clone());
            g.lines.iter().for_each(|l| _ = r.line(format!("    {l}")))
        }
        let concealed = match &calls {
            Some(c) => self.concealed(c.calls(), &d.list, &ran, q.end)?,
            None => vec![],
        };
        concealed.iter().flatten().for_each(|l| _ = r.line(l.clone()));
        let all = shut.iter().filter(|x| unseen(x)).count();
        let order: Vec<&&Decision> = shut.iter().filter(|x| unseen(x) && !inside.contains(&x.pc)).collect();
        r.line(match order.len() as u64 {
            0 if all > 0 => {
                "no other jump in its own code that depends on a result has a path that never ran".to_string()
            }
            0 => "no jump in its own code that depends on a result has a path that never ran".to_string(),
            n => format!(
                "{} in its own code went only one way because of a result, and the other path never ran:",
                some(n, if gates.is_empty() { "jump" } else { "other jump" })
            ),
        });
        let mut heads: Vec<(&str, Vec<&Decision>)> = vec![];
        for x in &order {
            match heads.iter_mut().find(|h| h.0 == x.asked) {
                Some(h) => h.1.push(x),
                None => heads.push((&x.asked, vec![x])),
            }
        }
        for (asked, l) in &heads {
            r.line(asked.to_string());
            for x in l {
                let other = self.place_text(x.other.unwrap_or(0));
                let times = if x.times == 1 { "once".to_string() } else { format!("{} times", count(x.times)) };
                r.line(format!(
                    "    {:>14}  {}   {}   {times}, {}, {other} never ran",
                    count(x.first),
                    x.insn,
                    x.how,
                    x.way()
                ));
            }
        }
        let rest = shut.len() - all;
        if rest > 0 && !show.is_empty() {
            r.line(format!(
                "{} went only one way, and the other path ran on another occasion:",
                some(rest as u64, "jump")
            ));
            for x in shut.iter().filter(|x| !unseen(x)) {
                r.line(format!(
                    "    {:>14}  {}   {}   {} times, {}   {}",
                    count(x.first),
                    x.insn,
                    x.how,
                    count(x.times),
                    x.way(),
                    x.asked
                ));
            }
        } else if rest > 0 {
            r.line(format!("{} went only one way, and the other path ran on another occasion, --show NAME lists those of one question", some(rest as u64, "more jump")));
        }
        let data: Vec<Value> = d.list.iter().map(|x| {
            json!({"asked": x.asked, "at": self.name(Moment { at: x.first, ..to }), "place": x.pc, "jump": x.jump, "insn": x.insn, "how": x.how, "times": x.times, "taken": x.taken,
                "one_way": x.one_way(), "other": x.other, "other_ran": x.other.map(|o| ran.has(o)), "dull": x.dull})
        }).collect();
        r.put("decisions", data);
        r.put("together", gates.iter().map(|g| g.json.clone()).collect::<Vec<_>>());
        r.put("code", json!({"bytes": whole, "ran": used, "parts": ran.parts.iter().map(|p| json!({"name": p.0, "bytes": p.1, "ran": p.2})).collect::<Vec<_>>(), "outside_of_files": ran.made.0}));
        if open > 0 {
            r.line(format!("{} went both ways", some(open as u64, "other jump")));
        }
        if d.mixed > 0 {
            r.line(format!("{} decided by several results together or by a calculation with them, as in checksums, tables and the jumps of protectors", some(d.mixed as u64, "jump")));
        }
        if d.ways > 0 {
            r.line(format!("{} where a result selected the next piece of code without a comparison, as in virtual machines and jump tables", some(d.ways as u64, "place")));
        }
        r.cut(max, &format!("--lines {}", max * 4));
        r.sure = "exact for this run, except for decisions that went through a table or a virtual machine".into();
        if d.end.at < q.end.at {
            self.cut_off(d.end, q.end)
        }
        if q.end.at < to.at {
            self.cut_off(q.end, to)
        }
        if returned.is_some() {
            r.gaps.push("what ran after the main function returned, --until end includes it".into())
        }
        r.gaps.push("jumps on the results of memory, lock and object calls and of function lookups, --show NAME follows such a call too".into());
        if d.drops > 0 {
            r.gaps.push(format!("decisions more than about {} million instructions after a result", SOON / 1_000_000))
        }
        if d.cut {
            r.gaps.push(format!("decisions on file contents after the first {OF_FILE} bytes of each read, for example a checksum of a whole file"))
        }
        if d.more > 0 {
            r.partly(format!(
                "only the first {} were followed, {} not",
                some(FOLLOWED as u64, "result"),
                count(d.more)
            ));
        }
        for g in gates.iter().take(1) {
            r.next(format!(
                "pretend look {} code:{:#x}:all --at {}   all tests of the first one",
                self.id,
                g.at,
                self.name(q.end)
            ));
            if let Some((at, place)) = g.other {
                r.next(format!(
                    "pretend run {} --at {} --set \"pc={place:#x}\"   as if that test had passed",
                    self.id,
                    self.name(Moment { at, ..to })
                ));
            }
        }
        if let Some(x) = order.first() {
            r.next(format!(
                "pretend look {} code:{:#x}:20 --at {}   the first one",
                self.id,
                x.pc,
                self.name(Moment { at: x.first, ..to })
            ));
            r.next(format!(
                "pretend run {} --at {} --set \"pc={:#x}\"   what happens on the other path",
                self.id,
                self.name(Moment { at: x.gone, ..to }),
                x.other.unwrap_or(0)
            ));
        }
        Ok(r)
    }

    fn decide(
        &mut self,
        from: Moment,
        to: Moment,
        asked: &[Question],
        show: Vec<String>,
        calls: Option<Arc<Survey>>,
    ) -> Res<(Decisions, Option<Arc<Survey>>)> {
        let driver = !crate::names::asked_drivers(&self.m).is_empty() && pretend_os::kernel::is_alone(&self.m);
        let calls = match calls {
            _ if driver => None,
            Some(s) => Some(s),
            None => Some(self.survey(from, to, Wish { calls: true, ..Wish::default() }, vec![])?),
        };
        enum Step<'a> {
            Ask(&'a Question),
            Call(usize),
        }
        let mut steps: Vec<(u64, Step)> = vec![];
        let mut each: HashMap<&str, usize> = HashMap::new();
        let mut order: Vec<&Question> = asked.iter().filter(|q| q.kind < 2).collect();
        order.sort_by_key(|q| q.row.first);
        let mut spots: HashMap<String, usize> = HashMap::new();
        for q in &order {
            *spots.entry(group(&q.name)).or_default() += 1
        }
        let mut skipped = 0;
        for q in order {
            let n = each.entry(&q.name).or_default();
            *n += 1;
            let table = spots[&group(&q.name)] > 400;
            if *n > if table { 1 } else { PLACES_EACH } || steps.len() >= QUESTIONS {
                skipped += 1;
                continue;
            }
            steps.push((q.row.first, Step::Ask(q)))
        }
        if let Some(c) = &calls {
            steps.extend(c.calls().ends().into_iter().map(|(at, i)| (at, Step::Call(i))))
        }
        steps.retain(|s| s.0 <= to.at);
        steps.sort_by_key(|s| s.0);
        let _ = skipped;
        let parts = self.parts_by_program(from, to)?;
        let done = self.each_part(&parts, to, |job, k, m, names| {
            let (first, until) = parts[k];
            let last = k + 1 == parts.len();
            let stop = if last { to.at } else { (until + SOON).min(to.at) };
            let mut f = Follow::new(m, names, vec![], false);
            f.t.l.want_rows = true;
            let mut d = Decide {
                f,
                own: names.own(m),
                answers: vec![],
                jumps: FxMap::default(),
                logged: driver.then(|| m.sys.log.len()),
                more: 0,
                cut: false,
                show: show.clone(),
                until: if last { u64::MAX } else { until },
                last: 0,
                clean: 0,
                drops: 0,
            };
            let mine = steps.partition_point(|s| s.0 < first);
            let end = if last { steps.len() } else { steps.partition_point(|s| s.0 < until) };
            let mut now = first;
            d.f.t.start(&mut m.cpu);
            for (at, step) in &steps[mine..end] {
                if now < *at {
                    now = watch_decisions(job, m, *at, &mut d)?;
                }
                if now < *at || job.over() {
                    break;
                }
                match step {
                    Step::Ask(q) => {
                        let name = q.name.clone();
                        let got =
                            q.row.value & if q.len >= 8 || q.len == 0 { u64::MAX } else { (1 << (8 * q.len)) - 1 };
                        let back = if has_value(&q.row.ask) { format!("{got:#x}") } else { String::new() };
                        let about = crate::topics::about(&name, "").map_or("", |t| t.1);
                        let Some(i) = d.note(Answer { at: *at, name, back, about, dull: false, through: None }) else {
                            continue;
                        };
                        if let Ask::Read(p, n) = q.row.ask {
                            d.f.t.stop(&mut m.cpu);
                            let first = d.f.t.l.fresh(Source::Answer(i, 1, 0), n as u64);
                            for k in 0..n as u64 {
                                let s = d.f.t.l.sets.one(first + k as u32);
                                d.f.t.l.set_mem(p + k, s)
                            }
                            d.f.t.start(&mut m.cpu)
                        }
                        let mut p =
                            Probe { d: &mut d, ask: q.row.ask, answer: i, soon: vec![], done: false, left: 200 };
                        now = job.follow(m, (now + 200).min(to.at), &mut p)?;
                        if let Ask::Read(p, n) = q.row.ask {
                            d.f.t.stop(&mut m.cpu);
                            (0..n as u64).for_each(|k| d.f.t.l.set_mem(p + k, 0));
                            d.f.t.start(&mut m.cpu)
                        }
                    }
                    Step::Call(i) => {
                        let (text, name, areas, result) = calls.as_ref().unwrap().calls().given(*i);
                        let dull = DULL.iter().any(|w| name.contains(w)) || crate::library::is_housekeeping(&name);
                        let bare = name.rsplit('!').next().unwrap().to_string();
                        let (args, back) = crate::report::split(&text);
                        let about = crate::topics::about(&bare, &args).map_or("", |t| t.1);
                        d.f.t.stop(&mut m.cpu);
                        let sides = calls.as_ref().unwrap().calls().sides(*i);
                        let through = (!sides.is_empty()).then(|| {
                            let l = &d.f.t.l;
                            let sets: BTreeSet<_> = sides
                                .iter()
                                .flat_map(|p| (0..COMPARED).map(move |k| l.mem(p.wrapping_add(k))))
                                .collect();
                            let from = sets.into_iter().filter(|s| *s != 0).flat_map(|s| l.sources(s));
                            let from =
                                from.filter_map(|s| if let Source::Answer(i, ..) = s.0 { Some(i) } else { None });
                            from.collect::<BTreeSet<u32>>().into_iter().collect()
                        });
                        let name = if sides.is_empty() { question(&bare, &args) } else { comparison(&bare, &args) };
                        let Some(n) = d.note(Answer { at: *at, name, back, about, dull, through }) else {
                            d.f.t.start(&mut m.cpu);
                            continue;
                        };
                        d.cut |= areas.iter().any(|g| g.1 > BYTES);
                        d.f.t.l.answer(
                            n,
                            areas.into_iter().map(|g| (g.0, g.1.min(BYTES))),
                            crate::origin::answer(&m.cpu.regs),
                            result,
                        );
                        d.f.t.start(&mut m.cpu)
                    }
                }
            }
            if now < stop && !job.over() {
                now = watch_decisions(job, m, stop, &mut d)?
            }
            d.f.t.stop(&mut m.cpu);
            let mut l = d.f.t.l;
            l.settle();
            let uses: Vec<_> = std::mem::take(&mut l.uses).into_iter().collect();
            let rows = uses.into_iter().map(|(key, row)| {
                let from = l.sources(row.labels);
                let from = from.iter().filter_map(|s| if let Source::Answer(i, ..) = s.0 { Some(i) } else { None });
                (key, row, from.collect())
            });
            let rows = rows.filter(|r: &(_, _, Vec<u32>)| !r.2.is_empty()).collect();
            let (more, cut, drops) = (d.more, d.cut, d.drops);
            Ok((Found { answers: d.answers, rows, jumps: d.jumps, end: now, more, cut, drops }, now >= until))
        })?;
        let mut all: Option<Found> = None;
        for (found, whole) in done {
            let end = found.end;
            match &mut all {
                Some(a) => a.join(found),
                None => all = Some(found),
            }
            if let Some(a) = &mut all {
                a.end = if whole { a.end.max(end) } else { end }
            }
            if !whole {
                break;
            }
        }
        self.goto(to)?;
        let mut out = self.decisions(all.ok_or(TOO_SHORT)?, to)?;
        let started = calls.as_ref().map_or(&[][..], |c| &c.calls().started[..]);
        for x in &mut out.list {
            x.dull |= started.iter().any(|s| s.0 <= x.first && x.first <= s.1)
        }
        Ok((out, calls))
    }

    fn decisions(&mut self, d: Found, to: Moment) -> Res<Decisions> {
        let end = Moment { at: d.end, ..to };
        let mut out = Decisions { list: vec![], mixed: 0, ways: 0, end, more: d.more, cut: d.cut, drops: d.drops };
        let own = self.names.own(&mut self.m);
        let mut rows = d.rows;
        rows.sort_by_key(|k| (k.1.first, k.0));
        let mut ways = HashSet::new();
        for ((use_, place), row, mut from) in rows {
            let high = self.m.cpu.mem.guarded && place >> 47 & 1 != 0;
            let pc = place & PLACES | if high { !PLACES } else { 0 };
            if place >> CALLS != 0 && !high || !own.has(pc) {
                continue;
            }
            from.sort_unstable();
            from.dedup();
            // the comparison of two texts is no question of its own, it depends on where the texts came from
            let said = match from.iter().map(|i| &d.answers[*i as usize]).collect::<Vec<_>>()[..] {
                [a] if a.through.is_some() => Some(format!("{} = {}", a.name, crate::say::cut(&a.back, 60))),
                _ => None,
            };
            let through =
                |i: &u32| d.answers[*i as usize].through.clone().filter(|t| !t.is_empty()).unwrap_or(vec![*i]);
            let from: BTreeSet<u32> = from.iter().flat_map(through).collect();
            let from: Vec<u32> = from.into_iter().collect();
            let kind = |a: &'_ Answer| {
                if a.about.is_empty() {
                    a.name.split(['(', ',']).next().unwrap().trim().to_string()
                } else {
                    a.about.to_string()
                }
            };
            let kinds: BTreeSet<String> = from.iter().map(|i| kind(&d.answers[*i as usize])).collect();
            match use_ {
                Use::Compare if kinds.len() > MIXED => out.mixed += 1,
                Use::Compare => {
                    let Some(j) = d.jumps.get(&pc).copied() else { continue };
                    let insn = self.insn_text(pc);
                    // shifts and the like never belong to a check; protectors insert such jumps
                    // between the real ones
                    if ["sh", "sa", "ro", "rc", "neg", "imul", "mul", "inc", "dec", "bs", "xadd"]
                        .iter()
                        .any(|w| insn.starts_with(w))
                    {
                        out.mixed += 1;
                        continue;
                    }
                    let test = insn.starts_with("test");
                    let (a, b, size) = row.values[1];
                    let mapped = |v: u64| v > 0xffff && self.m.cpu.mem.region(v).is_some();
                    let numbers = if test || mapped(a) || mapped(b) { String::new() } else { decimals((a, b, size)) };
                    let how = said.unwrap_or_else(|| compared(&row, test) + &numbers);
                    let asked = asked_text(&from, &d.answers, &row.values);
                    let one = j.taken == 0 || j.taken == j.times;
                    let other = one.then_some(if j.taken == 0 { j.yes } else { j.no });
                    let dull = from.iter().all(|i| d.answers[*i as usize].dull);
                    out.list.push(Decision {
                        asked,
                        first: row.first,
                        gone: row.first,
                        pc,
                        jump: j.pc,
                        insn,
                        how,
                        times: j.times,
                        taken: j.taken,
                        other,
                        dull,
                    })
                }
                Use::Jump if !from.iter().all(|i| d.answers[*i as usize].dull) => {
                    let v = row.values[1].0;
                    if self.modules().iter().any(|m| v == m.base) || !own.has(v) {
                        continue;
                    }
                    if ways.insert(pc) {
                        out.ways += 1
                    }
                }
                _ => {}
            }
        }
        Ok(out)
    }
}

fn watch_decisions(job: &Job, m: &mut Machine, to: u64, d: &mut Decide) -> Res<u64> {
    let mut now = m.cpu.icount;
    while now < to && !job.over() {
        let next = (now + if d.last == 0 { 200_000_000 } else { SOON }).min(to);
        now = job.follow(m, next, d)?;
        if now < next {
            break;
        }
        d.tidy(&mut m.cpu)
    }
    Ok(now)
}

/// Several tests that end in one yes or no.
struct Together {
    head: String,
    lines: Vec<String>,
    at: u64,
    /// When the failing test ran, and where the path begins that never ran.
    other: Option<(u64, u64)>,
    json: Value,
}

#[derive(Clone, Copy, PartialEq)]
enum State {
    Passed,
    Failed,
    Reached,
    NotReached,
}

/// How long a report looks for conditions.
const CONDITIONS: std::time::Duration = std::time::Duration::from_secs(20);
const MOST_CONCEALED: usize = 8;
/// Questions for which the callers are looked up. Each one replays a part of the run.
const MOST_WALKS: usize = 60;
const MOST_FUNCTIONS: usize = 40;

/// One decision while it is put together: the gate, its function, and the tests that depend on the
/// result of another gate.
struct Joined {
    body: Rc<Body>,
    gate: Gate,
    whole: bool,
    below: HashMap<u64, usize>,
    used: bool,
    sites: Vec<(u64, Reaction)>,
}

/// A function with everything in it that may be a gate.
struct Function {
    to: u64,
    body: Rc<Body>,
    answer: Option<Gate>,
    chains: Vec<Gate>,
}

impl Session {
    fn function_with_gates(&mut self, at: u64) -> Function {
        let (from, to) = self.function_around(at);
        let bits = self.names.bits_at(&mut self.m, at);
        let windows = matches!(self.m.sys.os, pretend_os::Os::Windows(_));
        let body = Body::read(from, to, bits, windows, |at, b| self.m.cpu.peek(at, b));
        Function { to, answer: body.answer(), chains: body.chains(), body: body.into() }
    }

    /// The places of executed calls by the function they lead to.
    fn call_sites(&mut self, ran: &Ran, own: &Own) -> HashMap<u64, Vec<u64>> {
        let mut out: HashMap<u64, Vec<u64>> = HashMap::new();
        let wide = self.m.cpu.regs.bits == 64;
        for (from, to) in ran.all.iter().filter(|r| own.has(r.0) && r.1 - r.0 < 1 << 24) {
            let mut b = vec![0; (to - from) as usize];
            let n = self.m.cpu.peek(*from, &mut b);
            for i in (0..n.saturating_sub(4)).filter(|i| b[*i] == 0xe8) {
                let at = from + i as u64;
                let to = (at + 5).wrapping_add_signed(i32::from_le_bytes(b[i + 1..i + 5].try_into().unwrap()) as i64);
                let to = if wide { to } else { to as u32 as u64 };
                if own.has(to) && ran.has(to) {
                    out.entry(to).or_default().push(at)
                }
            }
        }
        out
    }

    fn reaction(&mut self, back: u64) -> Option<Reaction> {
        let bits = self.names.bits_at(&mut self.m, back);
        Reaction::read(back, bits, |at, b| self.m.cpu.peek(at, b))
    }

    /// Joins the jumps that belong to one decision. Also returns the comparisons that it covers.
    fn together(&mut self, shut: &[&Decision], ran: &Ran) -> Res<(Vec<Together>, HashSet<u64>)> {
        let mut inside = HashSet::new();
        if self.m.cpu.regs.arch != Arch::X86 {
            return Ok((vec![], inside));
        }
        let own = self.names.own(&mut self.m);
        let sites = self.call_sites(ran, &own);
        let mut parts: Vec<Joined> = vec![];
        let mut known: Vec<Function> = vec![];
        // the places in a function that a gate has to contain, and the gate whose result is tested there
        let mut todo: Vec<(u64, Option<usize>)> = shut.iter().rev().map(|x| (x.jump, None)).collect();
        while let Some((at, below)) = todo.pop() {
            self.brake.check()?;
            let k = match parts.iter().position(|p| p.gate.tests.iter().any(|t| t.at == at)) {
                Some(k) => k,
                None => {
                    let f = match known.iter().position(|f| (f.body.from..f.to).contains(&at)) {
                        Some(i) => &known[i],
                        None if known.len() >= MOST_FUNCTIONS => continue,
                        None => {
                            known.push(self.function_with_gates(at));
                            &known[known.len() - 1]
                        }
                    };
                    let fits = |g: &&Gate| g.tests.iter().any(|t| t.at == at || t.compare == at);
                    let answer = f.answer.as_ref().filter(fits);
                    let whole = answer.is_some();
                    let Some(gate) = answer.or_else(|| f.chains.iter().find(fits)).cloned() else { continue };
                    let body = f.body.clone();
                    let mut from = vec![];
                    for at in sites.get(&body.from).into_iter().flatten().take(8).filter(|_| whole) {
                        from.extend(self.reaction(at + 5).map(|r| (*at, r)))
                    }
                    if gate.tests.len() < 2 && from.is_empty() {
                        continue;
                    }
                    todo.extend(from.iter().map(|(_, r)| (r.at, Some(parts.len()))));
                    parts.push(Joined { body, gate, whole, below: HashMap::new(), used: false, sites: from });
                    parts.len() - 1
                }
            };
            if let Some(b) = below.filter(|b| *b != k) {
                parts[k].below.insert(at, b);
                parts[b].used = true
            }
        }
        for p in &parts {
            inside.extend(p.gate.tests.iter().flat_map(|t| [t.compare, t.at]))
        }
        let mut out = vec![];
        for k in 0..parts.len() {
            if !parts[k].used {
                out.push(self.tell_joined(&parts, k, shut, ran, 0))
            }
        }
        // a decision that went wrong comes before one that passed every test
        out.sort_by_key(|t| t.other.is_none());
        Ok((out, inside))
    }

    fn tell_joined(&mut self, parts: &[Joined], k: usize, shut: &[&Decision], ran: &Ran, deep: u32) -> Together {
        let p = &parts[k];
        let states: Vec<State> = p.gate.tests.iter().map(|t| state(t, ran)).collect();
        let n = |s: State| states.iter().filter(|x| **x == s).count();
        let failed = states.iter().position(|s| *s == State::Failed);
        let mut how = vec![format!("{} passed", n(State::Passed))];
        if let Some(f) = failed {
            how.push(format!("number {} failed", f + 1))
        }
        if n(State::NotReached) > 0 {
            how.push(format!("{} not reached", n(State::NotReached)))
        }
        let how = format!("{}: {}", some(states.len() as u64, "test"), how.join(", "));
        let never = |ran: &Ran, at: u64| if ran.has(at) { "" } else { ", which never ran" };
        let mut lines = vec![];
        let mut goes = json!([]);
        let head = match &p.gate.outcome {
            Outcome::Returns(no, others) => {
                let yes = others.iter().map(|v| (*v as i32).to_string()).collect::<Vec<_>>().join(" or ");
                for (site, r) in &p.sites {
                    let (Some(a), Some(b)) = (r.goes(*no), others.first().and_then(|v| r.goes(*v))) else { continue };
                    if a != b && lines.len() < 3 {
                        let (from, one, two) = (self.place_text(*site), self.leads_to(a), self.leads_to(b));
                        let no = *no as i32;
                        lines.push(format!(
                            "called at {from}: {no} leads to {one}{}, {yes} to {two}{}",
                            never(ran, a),
                            never(ran, b)
                        ));
                        goes = json!([a, b])
                    }
                }
                format!("{} answers {} or {yes}. {how}", self.place_text(p.body.from), *no as i32)
            }
            Outcome::Leads(target, begins) => {
                goes = json!([target, begins]);
                format!(
                    "{} decides between {}{} and {}{}. {how}",
                    self.place_text(p.gate.tests[0].compare),
                    self.leads_to(*target),
                    never(ran, *target),
                    self.leads_to(*begins),
                    never(ran, *begins)
                )
            }
        };
        let mut told = vec![];
        let mut before = p.body.from.min(p.gate.tests[0].compare);
        if !p.whole {
            before = p.gate.tests[0].compare
        }
        let mut other = None;
        for (t, s) in p.gate.tests.iter().zip(&states) {
            let word = match s {
                State::Passed => "passed",
                State::Failed => "FAILED",
                State::Reached => "ran",
                State::NotReached => "not reached",
            };
            let x = shut.iter().find(|x| x.pc == t.compare || x.jump == t.at);
            let insn = self.insn_text(t.compare);
            let place = self.place_text(t.compare);
            let when = x.map_or(String::new(), |x| count(x.first));
            let why = match x {
                Some(x) if x.how.starts_with(&x.asked) => format!("   {}", x.how),
                Some(x) => format!("   {}   {}", x.how, x.asked),
                None => match p.below.get(&t.at) {
                    Some(b) => format!("   the answer of {}", self.place_text(parts[*b].body.from)),
                    None => self.behind(&p.body, before, t.compare),
                },
            };
            lines.push(format!("{word:<11} {when:>14}  {place}  {insn}{why}"));
            // functions may call each other in a circle
            if let Some(b) = p.below.get(&t.at).filter(|_| deep < 4) {
                let below = self.tell_joined(parts, *b, shut, ran, deep + 1);
                lines.push(format!("    {}", below.head));
                lines.extend(
                    below.lines.into_iter().filter(|l| !l.starts_with("called at")).map(|l| format!("    {l}")),
                );
                other = other.or(below.other)
            }
            if *s == State::Failed && other.is_none() && t.goes_on != t.settles {
                other = x.map(|x| (x.gone, t.goes_on))
            }
            before = t.goes_on;
            told.push(json!({"at": t.at, "compare": t.compare, "insn": insn, "state": word, "first": x.map(|x| x.first), "how": x.map(|x| &x.how), "asked": x.map(|x| &x.asked)}))
        }
        let json = json!({"function": p.whole.then_some(p.body.from), "tests": told, "leads_to": goes});
        Together { head, lines, at: p.gate.tests[0].compare, other, json }
    }

    /// The place, and the function that is called first from there.
    fn leads_to(&mut self, at: u64) -> String {
        let place = self.place_text(at);
        let called = self.insns(at, 12).into_iter().take_while(|i| !i.2.starts_with(['j', 'r'])).find_map(|i| {
            let t = i.2.strip_prefix("call ")?.to_string();
            Some(t.split_once("   ; ").map_or(t.clone(), |x| x.1.to_string()))
        });
        // a function without a name is told by its place
        let called = called.map(|c| match c.strip_prefix("0x").and_then(|h| u64::from_str_radix(h, 16).ok()) {
            Some(to) => self.place_text(to),
            None => c,
        });
        called.map_or(place.clone(), |c| format!("{place} (calls {c})"))
    }

    /// What the code between two tests asks: calls and texts.
    fn behind(&mut self, body: &Body, from: u64, to: u64) -> String {
        let mut said: Vec<String> = vec![];
        if from < to && to - from < 0x1000 {
            for (at, _, t) in self.insns(from, 200) {
                if at >= to {
                    break;
                }
                let Some((op, note)) = t.split_once("   ; ") else { continue };
                if (op.starts_with("call") || note.contains('"')) && !said.iter().any(|s| s == note) {
                    said.push(note.to_string())
                }
            }
        }
        if said.is_empty() {
            let calls = body.calls(from, to).into_iter().filter_map(|c| c.1).take(3);
            said = calls.map(|to| self.place_text(to)).collect()
        }
        let more = said.len().saturating_sub(5);
        said.truncate(5);
        match said.is_empty() {
            true => String::new(),
            false => format!("   after {}{}", said.join(", "), if more > 0 { " and more" } else { "" }),
        }
    }

    /// Jumps on the result of a function that asked something, while no comparison of the answers was
    /// seen. That is the form of a check in virtualized or otherwise obfuscated code.
    fn concealed(
        &mut self,
        calls: &crate::library::Found,
        list: &[Decision],
        ran: &Ran,
        end: Moment,
    ) -> Res<Vec<Vec<String>>> {
        let mut asks = vec![];
        for (i, at) in calls.moments().filter(|_| self.m.cpu.regs.arch == Arch::X86) {
            let (text, name, ..) = calls.given(i);
            let bare = name.rsplit('!').next().unwrap();
            let (args, back) = crate::report::split(&text);
            let dull = DULL.iter().any(|w| name.contains(w)) || crate::library::is_housekeeping(&name);
            if !dull && crate::topics::about(bare, &args).is_some() || back.contains("NOT_FOUND") {
                let asked = question(bare, &args);
                if !list.iter().any(|d| d.asked.contains(&asked)) {
                    asks.push((at, asked, back))
                }
            }
        }
        let own = self.names.own(&mut self.m);
        let mut jumps: HashMap<u64, Option<(u64, u64)>> = HashMap::new();
        let mut by: Vec<(u64, Vec<usize>)> = vec![];
        let begun = std::time::Instant::now();
        for (k, ask) in asks.iter().enumerate().take(MOST_WALKS) {
            self.brake.check()?;
            if begun.elapsed() > self.limits.time {
                self.cut_off(Moment { at: ask.0, ..end }, end);
                break;
            }
            self.goto(Moment { at: ask.0, ..end })?;
            let calls = self.names.walker(&mut self.m).walk(&mut self.m.cpu, 60, |_| false);
            // the innermost caller that went only one way
            for back in calls.iter().map(|c| c.ret).filter(|r| own.has(*r) && ran.has(*r)) {
                let jump = match jumps.get(&back) {
                    Some(j) => *j,
                    None => {
                        let j = self.reaction(back).and_then(|r| {
                            let [a, b] = r.sides();
                            let never = [(a, b), (b, a)].into_iter().find(|x| !ran.has(x.0) && ran.has(x.1));
                            Some((r.at, never?.0))
                        });
                        jumps.insert(back, j);
                        j
                    }
                };
                if jump.is_none() {
                    continue;
                }
                match by.iter_mut().find(|b| b.0 == back) {
                    Some(b) => b.1.push(k),
                    None => by.push((back, vec![k])),
                }
                break;
            }
        }
        self.goto(end)?;
        let mut out = vec![];
        for (back, of) in by.into_iter().take(MOST_CONCEALED) {
            let Some((at, never)) = jumps[&back] else { continue };
            let mut b = [0; 5];
            self.m.cpu.peek(back.wrapping_sub(5), &mut b);
            let to = back.wrapping_add_signed(i32::from_le_bytes(b[1..].try_into().unwrap()) as i64);
            let callee = if b[0] == 0xe8 && ran.has(to) { self.place_text(to) } else { "a function".into() };
            let mut l = vec![format!(
                "{} never went to {}: it tests the result of {callee}, which asked {}. No comparison of the answers was seen, as in virtualized code",
                self.place_text(at),
                self.leads_to(never),
                some(of.len() as u64, "question")
            )];
            let last = of.len() - 1;
            for (n, k) in of.iter().enumerate().skip(last.saturating_sub(5)) {
                let (at, asked, back) = &asks[*k];
                let note = if n == last {
                    "   the last before it returned, probably the one that decided (a guess)"
                } else {
                    ""
                };
                l.push(format!("    {:>14}  {asked} = {}{note}", count(*at), crate::say::cut(back, 60)))
            }
            out.push(l)
        }
        Ok(out)
    }
}

fn state(t: &Test, ran: &Ran) -> State {
    match () {
        _ if !ran.has(t.at) => State::NotReached,
        _ if t.goes_on == t.settles => State::Reached,
        _ if ran.has(t.goes_on) => State::Passed,
        _ => State::Failed,
    }
}

/// Large numbers of a comparison once more in decimal.
fn decimals((a, b, size): (u64, u64, u8)) -> String {
    let negative = |v: u64| size < 8 && size > 0 && v >= (1 << (8 * size as u32)) - 4096;
    if negative(a) || negative(b) {
        return String::new();
    }
    let large = |v: u64| (1000..1 << 40).contains(&v);
    match size >= 4 && a != b && (large(a) || large(b)) && a.max(b) < 1 << 40 {
        true => format!(" ({} against {})", count(a), count(b)),
        false => String::new(),
    }
}

/// The field of an answer that has one of the values that were compared, such as `ullTotalPhys=8192`.
fn field_with(back: &str, values: &[(u64, u64, u8)]) -> Option<String> {
    let fields = back.split_once("gives ")?.1;
    let number = |t: &str| match t.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => t.parse::<u64>().ok().or_else(|| Some(t.parse::<i64>().ok()? as u64)),
    };
    let same = |v: u64| {
        values.iter().any(|(a, b, size)| {
            let mask = if *size >= 8 { u64::MAX } else { (1 << (8 * *size as u32)) - 1 };
            *size > 0 && v > 1 && [a, b].iter().any(|x| *x & mask == v & mask)
        })
    };
    let mut parts = fields.split([',', '{', '}']).map(str::trim).filter_map(|f| Some((f, f.split_once('=')?.1)));
    parts.find(|(_, v)| number(v).is_some_and(same)).map(|f| f.0.to_string())
}

fn asked_text(from: &[u32], answers: &[Answer], values: &[(u64, u64, u8)]) -> String {
    let mut by: Vec<(&Answer, usize)> = vec![];
    for i in from {
        let a = &answers[*i as usize];
        // comparisons with several texts are one question
        let same = |b: &Answer| match (&a.through, &b.through) {
            (Some(_), Some(_)) => a.name.split('(').next() == b.name.split('(').next(),
            _ => a.name == b.name,
        };
        match by.iter_mut().find(|b| same(b.0)) {
            Some(b) => b.1 += 1,
            None => by.push((a, 1)),
        }
    }
    let one = |(a, n): &(&Answer, usize)| {
        if a.through.is_some() && *n == 1 {
            return a.name.split('(').next().unwrap().to_string();
        }
        let back = match field_with(&a.back, values) {
            Some(f) => format!(" gives {f}"),
            None if a.back.is_empty() => String::new(),
            None if a.back.trim_start().starts_with("gives") => {
                format!(" {}", crate::say::cut(a.back.trim_start(), 60))
            }
            None => format!(" = {}", crate::say::cut(&a.back, 60)),
        };
        format!("{}{back}{}", a.name, if *n > 1 { format!(", the first of {n}") } else { String::new() })
    };
    let mut v: Vec<String> = by.iter().take(3).map(one).collect();
    if by.len() > 3 {
        v.push(format!("{} more", by.len() - 3))
    }
    let mut about: Vec<&str> = by.iter().map(|b| b.0.about).filter(|a| !a.is_empty()).collect();
    about.dedup();
    let about =
        if about.is_empty() { String::new() } else { format!("   ({})", about[..about.len().min(2)].join(", ")) };
    v.join(" and ") + &about
}

fn has_value(a: &Ask) -> bool {
    matches!(a, Ask::Read(..) | Ask::Insn("cr" | "dr" | "msr" | "port", ..))
}

fn group(name: &str) -> String {
    name.split(['.', '!']).next().unwrap_or(name).to_string()
}

pub fn percent(a: u64, b: u64) -> String {
    if b == 0 {
        return "nothing".into();
    }
    let p = a as f64 * 100.0 / b as f64;
    if p < 0.1 && a > 0 {
        "less than 0.1 %".into()
    } else {
        format!("{p:.1} %")
    }
}

pub struct Decision {
    pub asked: String,
    pub first: u64,
    pub gone: u64,
    pub pc: u64,
    pub jump: u64,
    pub insn: String,
    pub how: String,
    pub times: u64,
    pub taken: u64,
    pub other: Option<u64>,
    pub dull: bool,
}

impl Decision {
    pub fn one_way(&self) -> bool {
        self.other.is_some()
    }

    fn way(&self) -> &'static str {
        if self.taken == 0 {
            "never jumps"
        } else {
            "always jumps"
        }
    }
}

pub struct Decisions {
    pub list: Vec<Decision>,
    pub mixed: usize,
    pub ways: usize,
    pub end: Moment,
    pub more: u64,
    pub cut: bool,
    pub drops: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_and_questions() {
        assert_eq!(pieces(r#"a=1, b="x, y", c=<01 02, 03>, d=0"#), ["a=1", r#"b="x, y""#, "c=<01 02, 03>", "d=0"]);
        assert_eq!(
            question("ZwQuerySystemInformation", "systeminformationclass=0x23, buffer=0x10"),
            "ZwQuerySystemInformation(class 0x23)"
        );
        assert_eq!(
            question("ZwOpenKey", r#"handle=4, access=1, attributes="\\Registry\\Machine\\X""#),
            r#"ZwOpenKey("\\Registry\\Machine\\X")"#
        );
        assert_eq!(comparison("strncmp", r#"a="A, b", b="", size=4"#), r#"strncmp("A, b", "")"#);
        assert_eq!(gives(&[0x0f, 0xa2], "cpuid"), Some(vec![0, 1, 2, 3]));
        assert_eq!(gives(&[0x41, 0x0f, 0x20, 0xe1], "cr"), Some(vec![9]));
        assert_eq!(gives(&[0x90], "cpuid"), None);
    }

    #[test]
    fn fields_of_an_answer() {
        let back = "1   gives buffer={dwLength=64, dwMemoryLoad=40, ullTotalPhys=0x3f80f6000}, left=-3";
        assert_eq!(field_with(back, &[(0x3f80f6000, 0x165a0bc00, 8)]), Some("ullTotalPhys=0x3f80f6000".into()));
        assert_eq!(field_with(back, &[(0xffff_fffd, 5, 4)]), Some("left=-3".into()));
        assert_eq!(field_with(back, &[(1, 0, 4)]), None);
        assert_eq!(field_with("0x3f80f6000", &[(0x3f80f6000, 0, 8)]), None);
        assert_eq!(decimals((0x3f80f6000, 0x165a0bc00, 8)), " (17,046,659,072 against 6,000,000,000)");
        assert_eq!(decimals((0x74, 0xffff_ffff, 4)), "");
        assert_eq!(decimals((0x7ffb_0000_0000, 5000, 8)) + &decimals((12, 2, 4)) + &decimals((5000, 5000, 4)), "")
    }

    #[test]
    fn pieces_of_code() {
        let all = [(0x1000, 0x1010), (0x1020, 0x1040), (0x3000, 0x3100)];
        assert_eq!(within(&all, 0x1000, 0x2000), 0x30);
        assert_eq!(within(&all, 0x1008, 0x1028), 0x10);
        assert_eq!(within(&all, 0x4000, 0x5000), 0);
    }
}
