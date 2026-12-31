//! User rules: Python functions for system calls, functions, addresses, instructions and network
//! peers. They run in a separate process and only return [`Edit`]s, so a replay never needs them
//! again.

use crate::brake::lock;
use crate::expr::{self, arg, reg_named, Env, Expr, Over};
use crate::names::Names;
use crate::timeline::{Edit, Hooks};
use pretend_core::arch::Arch;
use pretend_core::cpu::Regs;
pub use pretend_form::python::{python_name, Private};
use pretend_os::event::Sure;
use pretend_os::net;
use pretend_os::{Answer, Machine, Os, Unknown};
use pretend_simplify::rules::{Proof, Rule as Rewrite};
use pretend_ssa::Ty;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Syscall,
    Function,
    At,
    Instruction,
    Network,
    Device,
    Port,
    /// A rewriting of recovered functions, as text.
    Simplify,
    /// A change of recovered functions, written in Python.
    Pass,
    /// Says where a jump goes that recovery cannot follow.
    Path,
}

pub struct Rule {
    pub kind: Kind,
    pub name: String,
    pub when: Option<String>,
    args: usize,
    stdcall: Option<bool>,
    raw: bool,
    /// For [`Kind::Simplify`]: the width of all values.
    width: Option<u64>,
    /// A [`Kind::Simplify`] without a proof, or a [`Kind::Pass`] that made-up values do not decide about.
    trust: bool,
    pub doc: String,
    source: Arc<Source>,
    index: usize,
    pub used: AtomicU64,
}

type Key = (String, Option<u64>, bool);

impl Rule {
    fn key(&self) -> Key {
        (self.name.clone(), self.width, self.trust)
    }

    /// The rule as recovery uses it. Finding a proof takes time, so it is only done once.
    fn made(&self) -> Result<Rewrite, String> {
        let ty = match self.width {
            None => None,
            Some(1) => Some(Ty::I1),
            Some(8) => Some(Ty::I8),
            Some(16) => Some(Ty::I16),
            Some(32) => Some(Ty::I32),
            Some(64) => Some(Ty::I64),
            Some(n) => return Err(format!("values have a width of 1, 8, 16, 32 or 64 bits, not {n}")),
        };
        Rewrite::new(&self.doc, &self.name, ty, self.trust)
    }

    pub fn range(&self) -> Option<(u64, u64)> {
        let (a, n) = self.name.split_once('+')?;
        Some((expr::number(a)?, expr::number(n)?))
    }

    pub fn file(&self) -> &str {
        &self.source.file
    }
}

pub struct Source {
    pub file: String,
    pub text: String,
    id: u64,
    pub functions: Vec<String>,
    count: usize,
}

pub struct Python {
    child: Arc<Mutex<Child>>,
    watch: Arc<Watch>,
    to: ChildStdin,
    from: BufReader<ChildStdout>,
    loaded: HashSet<u64>,
    odd: bool,
}

pub const NO_FILE: &str = "rules.py";

pub const CLIENT: &str = include_str!("../../../python/pretend.py");

/// Reads the module from stdin, so there is no file on disk that others could change.
const START: &str = "import sys; exec(compile(sys.stdin.read(int(sys.stdin.readline())), 'pretend.py', 'exec'))";

const PATIENCE: Duration = Duration::from_secs(30);
/// Seconds of processor time that a pass may take for one function.
const PASS_TIME: u32 = if cfg!(test) { 1 } else { 5 };

#[derive(Default)]
struct Watch {
    now: Mutex<Work>,
    wake: Condvar,
}

#[derive(Default)]
struct Work {
    since: Option<Instant>,
    asleep: bool,
    gone: bool,
}

impl Watch {
    fn begin(&self) {
        let mut w = lock(&self.now);
        w.since = Some(Instant::now());
        if w.asleep {
            self.wake.notify_one()
        }
    }

    fn end(&self) {
        lock(&self.now).since = None
    }

    fn guard(&self, child: &Mutex<Child>, patience: Duration) {
        let mut w = lock(&self.now);
        while !w.gone {
            w = match w.since {
                None => {
                    w.asleep = true;
                    w = self.wake.wait(w).unwrap_or_else(|e| e.into_inner());
                    w.asleep = false;
                    w
                }
                Some(t) => match patience.checked_sub(t.elapsed()).filter(|t| !t.is_zero()) {
                    Some(left) => self.wake.wait_timeout(w, left).unwrap_or_else(|e| e.into_inner()).0,
                    None => {
                        let _ = lock(child).kill();
                        return;
                    }
                },
            }
        }
    }
}

impl Python {
    fn start(patience: Duration) -> Result<Python, String> {
        let mut c = Command::new(python_name())
            .args(["-I", "-u", "-X", "utf8", "-c", START])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("Python did not start ({}): {e}", python_name()))?;
        let (to, from) = (c.stdin.take().unwrap(), BufReader::new(c.stdout.take().unwrap()));
        let (child, watch) = (Arc::new(Mutex::new(c)), Arc::new(Watch::default()));
        let (c, w) = (child.clone(), watch.clone());
        std::thread::spawn(move || w.guard(&c, patience));
        let mut p = Python { child, watch, to, from, loaded: HashSet::new(), odd: false };
        let code = CLIENT.replace("\r\n", "\n");
        p.write(&format!("{}\n{code}", code.chars().count()))?;
        Ok(p)
    }

    fn write(&mut self, s: &str) -> Result<(), String> {
        self.to.write_all(s.as_bytes()).map_err(|e| format!("the Python process has ended: {e}"))
    }

    fn send(&mut self, v: &Value) -> Result<(), String> {
        let mut s = v.to_string();
        s.push('\n');
        self.write(&s)
    }

    fn alive(&self) -> bool {
        !self.odd && lock(&self.child).try_wait().is_ok_and(|s| s.is_none())
    }

    fn talk(&mut self, r: &Value, answer: impl FnMut(&Value) -> Result<Value, String>) -> Result<Value, String> {
        self.odd = true;
        self.watch.begin();
        let r = self.send(r).and_then(|_| self.listen(answer));
        self.watch.end();
        r
    }

    fn listen(&mut self, mut answer: impl FnMut(&Value) -> Result<Value, String>) -> Result<Value, String> {
        let mut l = String::new();
        loop {
            l.clear();
            if !self.from.read_line(&mut l).is_ok_and(|n| n > 0) {
                return Err("the rule did not return within 30 s, or it ended the Python process".into());
            }
            let q: Value =
                serde_json::from_str(&l).map_err(|e| format!("the Python process sent an invalid message: {e}"))?;
            self.odd = q.get("failed").is_none() && q.get("done").is_none();
            if let Some(f) = q.get("failed") {
                return Err(format!("{}{}", q["said"].as_str().unwrap_or(""), f.as_str().unwrap_or("?")));
            }
            if !self.odd {
                return Ok(q);
            }
            let a = match answer(&q) {
                Ok(v) => json!({ "value": v }),
                Err(e) => json!({ "error": e }),
            };
            self.send(&a)?
        }
    }
}

impl Drop for Python {
    fn drop(&mut self) {
        lock(&self.watch.now).gone = true;
        self.watch.wake.notify_one();
        let mut c = lock(&self.child);
        let _ = c.kill();
        let _ = c.wait();
    }
}

#[derive(Clone, Default)]
pub struct Rules {
    pub list: Vec<Arc<Rule>>,
    pub version: usize,
    pub sources: Vec<Arc<Source>>,
    python: Arc<Mutex<Option<Python>>>,
    pub wanted: Vec<String>,
    names: Names,
    places: HashMap<u64, Vec<usize>>,
    whens: HashMap<(u64, usize), Arc<Expr>>,
    /// What a rule asked before it changed anything. The next request carries those answers along.
    habits: HashMap<(u64, usize), Vec<Habit>>,
    pub said: Arc<Mutex<String>>,
    simple: HashMap<Key, Arc<Rewrite>>,
    /// Passes that did not end, with the reason. They wait until their file is taught again.
    endless: Arc<Mutex<HashMap<(u64, usize), String>>>,
}

/// The name of a rule of `@path` for all jumps.
pub const ANY: &str = "every open jump";

/// Asks Python about functions that are recovered. What takes too long is not asked again.
struct Helper<'a> {
    python: &'a Mutex<Option<Python>>,
    endless: &'a Mutex<HashMap<(u64, usize), String>>,
    said: &'a Mutex<String>,
}

impl Helper<'_> {
    fn ask(&self, r: &Rule, what: &str, about: Value, read: &dyn Fn(u64, usize) -> Vec<u8>) -> Result<Value, String> {
        let answer = |q: &Value| {
            let (at, n) = (q["read"][0].as_u64(), q["read"][1].as_u64());
            let (at, n) = at.zip(n).ok_or("only memory can be read here")?;
            Ok(hex(&read(at, n.min(MOST_READ) as usize)))
        };
        let key = (r.source.id, r.index);
        if let Some(why) = lock(self.endless).get(&key) {
            return Err(why.clone());
        }
        r.used.fetch_add(1, Ordering::Relaxed);
        let (a, alive) = {
            let mut g = lock(self.python);
            let p = Rules::running(&mut g)?;
            if !p.loaded.contains(&r.source.id) {
                Rules::load(p, &r.source)?;
            }
            let ask = json!({
                "do": what, "id": r.source.id, "file": r.source.file, "rule": r.index, "seconds": PASS_TIME, "about": about,
            });
            (p.talk(&ask, answer), p.alive())
        };
        let endless = match &a {
            Ok(a) if a["done"]["slow"] == true => Some(match a["done"]["waited"].as_u64() {
                Some(n) => format!("it did not end within {n} s"),
                None => format!("it did not end within {PASS_TIME} s of processor time"),
            }),
            Err(e) if !alive => Some(e.clone()),
            _ => None,
        };
        if let Some(why) = endless {
            let why = format!("{why}. It is left out until {} is taught again", r.source.file);
            lock(self.endless).insert(key, why.clone());
            return Err(why);
        }
        let mut a = a?;
        let mut said = lock(self.said);
        if said.len() < MOST_SAID {
            said.push_str(a["said"].as_str().unwrap_or(""))
        }
        match a["done"]["failed"].as_str() {
            Some(e) => Err(e.into()),
            None => Ok(a["done"]["answer"].take()),
        }
    }
}

/// The rules of `@path` with the addresses that they are for, the last one first.
#[derive(Clone, Default)]
pub struct Paths {
    list: Vec<(Arc<Rule>, Option<u64>)>,
    python: Arc<Mutex<Option<Python>>>,
    endless: Arc<Mutex<HashMap<(u64, usize), String>>>,
    said: Arc<Mutex<String>>,
}

impl Paths {
    /// Whether there are rules for a jump, and whether one of them is for this one only.
    pub fn has(&self, at: u64) -> Option<bool> {
        let mut fit = self.list.iter().filter(|r| r.1.is_none_or(|a| a == at)).map(|r| r.1.is_some()).peekable();
        fit.peek().is_some().then(|| fit.any(|own| own))
    }

    /// Asks the rules about a jump until one has an answer. Before anything else was tried, only those
    /// for this jump are asked.
    pub fn ask(
        &self,
        at: u64,
        first: bool,
        jump: &Value,
        read: &dyn Fn(u64, usize) -> Vec<u8>,
    ) -> Result<Option<(String, Value)>, String> {
        let helper = Helper { python: &self.python, endless: &self.endless, said: &self.said };
        for (r, _) in self.list.iter().filter(|r| r.1 == Some(at) || r.1.is_none() && !first) {
            let a = helper.ask(r, "path", jump.clone(), read);
            let a = a.map_err(|e| format!("The rule {} failed: {e}", r.doc))?;
            if !a.is_null() {
                return Ok(Some((r.doc.clone(), a)));
            }
        }
        Ok(None)
    }

    /// Tells whether the same rules are there as before.
    pub fn id(&self) -> Vec<(u64, usize, Option<u64>)> {
        self.list.iter().map(|(r, at)| (r.source.id, r.index, *at)).collect()
    }
}

#[derive(Default)]
struct Changes {
    writes: Vec<(u64, Vec<u8>)>,
    edits: Vec<Edit>,
    last_error: Option<u32>,
    fresh: Vec<(u64, u64)>,
    taken: Vec<u8>,
    took: u64,
    seen: Vec<(u64, Vec<u8>)>,
    regs: Option<Box<Regs>>,
}

const HABITS: usize = 32;
/// Text that rules print, and bytes that one question about memory may bring.
const MOST_SAID: usize = 1 << 20;
const MOST_READ: u64 = 1 << 20;
#[derive(Clone, PartialEq)]
enum Habit {
    Ask(String, Value),
    Read(String, u64, u64),
}

impl Habit {
    fn of(q: &Value, known: &Value) -> Option<Habit> {
        let (k, v) = q.as_object().filter(|o| o.len() == 1)?.iter().next()?;
        let what = match (k.as_str(), v) {
            ("eval" | "reg" | "regbytes", v) => v.as_str()?,
            ("keep", Value::Array(v)) if v.len() == 1 => v[0].as_str()?,
            ("read", v) => {
                let (at, n) = (v[0].as_u64()?, v[1].as_u64().filter(|n| *n <= 4096)?);
                let near = |v: &Value| v.as_u64().filter(|v| *v > 0xffff && at.wrapping_sub(*v) < 4096);
                let (base, v) =
                    known.as_object()?.iter().filter_map(|(k, v)| Some((k, near(v)?))).max_by_key(|x| x.1)?;
                return Some(Habit::Read(base.clone(), at - v, n));
            }
            _ => return None,
        };
        Some(Habit::Ask(format!("{k} {what}"), q.clone()))
    }
}

fn hex(b: &[u8]) -> Value {
    let mut s = String::with_capacity(b.len() * 2 + 2);
    s.push_str("h:");
    b.iter().for_each(|x| s.push_str(&format!("{x:02x}")));
    s.into()
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    let s: Vec<u8> = s.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    if s.len() % 2 != 0 {
        return None;
    }
    s.chunks(2).map(|c| u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok()).collect()
}

fn vector(arch: Arch, n: &str) -> Option<(u8, usize)> {
    if arch != Arch::X86 {
        return match expr::reg_of(arch, n) {
            Some(Expr::Vec(r, 0, w)) => Some((r, w as usize)),
            _ => None,
        };
    }
    expr::vector_named(n)
}

pub fn changed(arch: Arch, e: &[Edit]) -> Option<String> {
    let mut v = vec![];
    for e in e {
        v.push(match e {
            Edit::Reg(r, s, w, x) => format!("{} = {x:#x}", expr::reg_text(arch, *r, *s, *w)),
            Edit::Named(n, x) => format!("{n} = {x:#x}"),
            Edit::Pc(x) => format!("continue at {x:#x}"),
            Edit::Flags(_) => "flags".into(),
            Edit::Vec(r, _, b) => format!("{} = {}", expr::vec_text(arch, *r), crate::say::text(b, 24)),
            Edit::Mem(at, b) => format!("{} bytes at {at:#x} = {}", b.len(), crate::say::text(b, 40)),
            Edit::File(p, _) | Edit::Date(p, _) => format!("file {p}"),
            Edit::Patch(p, at, b) => format!("{p}[{at}] = {}", crate::say::text(b, 24)),
            _ => continue,
        })
    }
    let more = v.len().saturating_sub(4);
    v.truncate(4);
    if more > 0 {
        v.push(format!("{more} more"))
    }
    (!v.is_empty()).then(|| v.join(", "))
}

impl Changes {
    fn regs<'a>(&'a self, m: &'a Machine) -> &'a Regs {
        self.regs.as_deref().unwrap_or(&m.cpu.regs)
    }

    fn set(&mut self, m: &Machine, e: Edit) -> Result<Value, String> {
        let r = self.regs.get_or_insert_with(|| Box::new(m.cpu.regs.clone()));
        crate::timeline::change_regs(r, &e)?;
        self.edits.push(e);
        Ok(Value::Null)
    }

    fn late(&mut self, m: &Machine, q: &Value) -> Result<(), String> {
        for s in q["late"].as_array().into_iter().flatten() {
            let e =
                set_reg(self.regs(m), s[0].as_str().unwrap_or(""), s[1].as_u64().ok_or("a register takes a number")?)?;
            self.set(m, e)?;
        }
        Ok(())
    }

    fn known(&mut self, m: &mut Machine, names: &mut Names, habits: &[Habit], args: &Value) -> Value {
        let mut v: serde_json::Map<String, Value> =
            args.as_array().into_iter().flatten().enumerate().map(|(i, a)| (format!("arg {i}"), a.clone())).collect();
        for h in habits {
            let (k, q) = match h {
                Habit::Ask(k, q) => (k.clone(), q.clone()),
                Habit::Read(base, off, n) => {
                    let Some(at) = v.get(base).and_then(|a| a.as_u64()).and_then(|a| a.checked_add(*off)) else {
                        continue;
                    };
                    (format!("read {at} {n}"), json!({ "read": [at, n] }))
                }
            };
            if let Ok(a) = self.answer(m, names, &q) {
                v.insert(k, a);
            }
        }
        v.into()
    }

    fn answer(&mut self, m: &mut Machine, names: &mut Names, q: &Value) -> Result<Value, String> {
        let two = |v: &Value| -> Option<(u64, Vec<u8>)> { Some((v[0].as_u64()?, unhex(v[1].as_str()?)?)) };
        if let Some(r) = q.get("read") {
            let (at, n) = (r[0].as_u64().ok_or("invalid address")?, r[1].as_u64().unwrap_or(0).min(64 << 20) as usize);
            let mut b = vec![0; n];
            let k = Over { writes: &self.writes, fresh: &self.fresh }.peek(&mut m.cpu, at, &mut b);
            b.truncate(k);
            if self.seen.len() < 64 && b.len() < 1 << 20 {
                self.seen.push((at, b.clone()))
            }
            return Ok(hex(&b));
        }
        if let Some(w) = q.get("write") {
            let (at, d) = two(w).ok_or("invalid write")?;
            let mut b = vec![0; d.len()];
            let inside = self.fresh.iter().any(|f| at >= f.0 && at.saturating_add(d.len() as u64) <= f.1);
            let k = if inside { d.len() } else { m.cpu.peek(at, &mut b) };
            if k < d.len() {
                return Err(format!("nothing is mapped at {:#x}", at + k as u64));
            }
            self.writes.push((at, d));
            return Ok(Value::Null);
        }
        if let Some(e) = q.get("eval").and_then(|e| e.as_str()) {
            if let Some(r) = &mut self.regs {
                std::mem::swap(&mut m.cpu.regs, r)
            }
            let arch = m.cpu.regs.arch;
            let both = std::cell::RefCell::new((names, &mut *m));
            let x = Expr::parse(e, arch, &|n| {
                let (names, m) = &mut *both.borrow_mut();
                names.find(m, n)
            });
            let r = x.and_then(|x| {
                let env = Env { over: Over { writes: &self.writes, fresh: &self.fresh }, ..Env::of(m) };
                x.eval_in(&mut m.cpu, &env).ok_or(format!("{e} has no value here"))
            });
            if let Some(r) = &mut self.regs {
                std::mem::swap(&mut m.cpu.regs, r)
            }
            return r.map(Value::from);
        }
        if let Some(n) = q.get("reg").and_then(|n| n.as_str()) {
            return match expr::reg_of(m.cpu.regs.arch, n) {
                Some(Expr::Vec(r, at, w)) if w > 8 => {
                    Ok(hex(&self.regs(m).v[r as usize].bytes()[at as usize..][..w as usize]))
                }
                Some(_) => self.answer(m, names, &json!({ "eval": n })),
                None => Err(format!("the machine has no register {n}")),
            };
        }
        if let Some(s) = q.get("set") {
            let (n, v) = (s[0].as_str().unwrap_or(""), s[1].as_u64().ok_or("a register takes a number")?);
            return self.set(m, set_reg(self.regs(m), n, v)?);
        }
        if let Some(n) = q.get("regbytes").and_then(|n| n.as_str()) {
            let regs = self.regs(m);
            if let Some((i, w)) = vector(regs.arch, n) {
                return Ok(hex(&expr::vector_bytes(regs, i, w)));
            }
            return match expr::reg_of(regs.arch, n) {
                Some(Expr::Reg(r, s, w)) => Ok(hex(&(regs.r[r as usize] >> s).to_le_bytes()[..w as usize])),
                Some(Expr::Pc) => Ok(hex(&regs.at().to_le_bytes()[..regs.word()])),
                Some(Expr::Slot(s, _)) => Ok(hex(&(regs.read_slot(s) as u64).to_le_bytes())),
                _ => Err(format!("there is no register {n}")),
            };
        }
        if let Some(s) = q.get("setbytes") {
            let n = s[0].as_str().unwrap_or("");
            let b = unhex(s[1].as_str().unwrap_or("")).ok_or("invalid bytes")?;
            if let Some((i, w)) = vector(m.cpu.regs.arch, n) {
                if b.len() > w {
                    return Err(format!("{n} has {w} bytes"));
                }
                return self.set(m, Edit::Vec(i, 0, b));
            }
            return self.set(m, set_reg(self.regs(m), n, crate::expr::num(&b[..b.len().min(8)]))?);
        }
        if let Some(n) = q.get("alloc").and_then(|n| n.as_u64()) {
            let size = n.clamp(1, 1 << 30).next_multiple_of(0x1000);
            let top = if m.cpu.regs.bits == 64 { 0x7000_0000_0000 } else { 0x7000_0000 };
            let from = self.fresh.iter().map(|f| f.1.next_multiple_of(0x10000)).max().unwrap_or(0x1000_0000);
            let at = m.cpu.mem.find_free(from, top, size, 0x10000).ok_or("there is no free memory for that")?;
            self.fresh.push((at, at + size));
            return Ok(at.into());
        }
        if let Some(n) = q.get("input").and_then(|n| n.as_u64()) {
            let i = &m.sys.world.input;
            let from = (i.pos as usize).saturating_add(self.taken.len()).min(i.data.len());
            let b = &i.data[from..from.saturating_add(n as usize).min(i.data.len())];
            self.taken.extend_from_slice(b);
            self.took += n;
            return Ok(hex(b));
        }
        if let Some(o) = q.get("output") {
            let b = unhex(o[1].as_str().unwrap_or("")).ok_or("invalid bytes")?;
            let from = self.seen.iter().find(|s| !b.is_empty() && s.1 == b).map_or(0, |s| s.0);
            self.edits.push(Edit::Print(if o[0] == 2 { 2 } else { 1 }, b, from));
            return Ok(Value::Null);
        }
        if let Some(k) = q.get("keep") {
            let name = k[0].as_str().unwrap_or("").to_string();
            if k.as_array().is_some_and(|k| k.len() == 2) {
                self.edits.push(Edit::Keep(name, k[1].as_str().map(String::from)));
                return Ok(Value::Null);
            }
            let own = self.edits.iter().rev().find_map(|e| {
                if let Edit::Keep(n, v) = e {
                    (*n == name).then(|| v.clone())
                } else {
                    None
                }
            });
            return Ok(json!(own.unwrap_or_else(|| m.sys.kept.get(&name).cloned())));
        }
        if let Some(n) = q.get("exit").and_then(|n| n.as_i64()) {
            self.edits.push(Edit::Exit(n));
            return Ok(Value::Null);
        }
        if let Some(n) = q.get("interrupt").and_then(|n| n.as_u64()) {
            self.edits.push(Edit::Interrupt(n as u32));
            return Ok(Value::Null);
        }
        if let Some(t) = q.get("pause").and_then(|t| t.as_str()) {
            self.edits.push(Edit::Pause(t.into()));
            return Ok(Value::Null);
        }
        if let Some(t) = q.get("say").and_then(|t| t.as_str()) {
            self.edits.push(Edit::Remark(t.into()));
            return Ok(Value::Null);
        }
        if let Some(p) = q.get("file").and_then(|p| p.as_str()) {
            let id = m.sys.world.files.find(&m.sys.world.files.meant(p));
            return Ok(id.and_then(|i| m.file_whole(i)).map_or(Value::Null, |d| hex(&d)));
        }
        if let Some(s) = q.get("setfile") {
            let b = unhex(s[1].as_str().unwrap_or("")).ok_or("invalid bytes")?;
            self.edits.push(Edit::File(s[0].as_str().unwrap_or("").into(), Some(b)));
            return Ok(Value::Null);
        }
        if let Some(c) = q.get("last_error").and_then(|c| c.as_u64()) {
            self.last_error = Some(c as u32);
            return Ok(Value::Null);
        }
        Err(format!("unknown request {q}"))
    }

    fn finish(self) -> Vec<Edit> {
        let mut v: Vec<Edit> = self.fresh.iter().map(|f| Edit::Map(f.0, f.1 - f.0, 3)).collect();
        if self.took > 0 {
            let at =
                self.writes.iter().find(|w| !self.taken.is_empty() && w.1.starts_with(&self.taken)).map_or(0, |w| w.0);
            v.push(Edit::Take(self.took, at))
        }
        v.extend(self.writes.into_iter().map(|(a, d)| Edit::Mem(a, d)));
        v.extend(self.edits);
        v
    }
}

pub fn set_reg(regs: &Regs, n: &str, v: u64) -> Result<Edit, String> {
    use pretend_core::cpu::{AF, CF, OF, PF, SF, ZF};
    if regs.arch != Arch::X86 {
        return match expr::reg_of(regs.arch, n) {
            Some(Expr::Reg(r, s, w)) => Ok(Edit::Reg(r, s, w, v)),
            Some(Expr::Vec(r, at, w)) => Ok(Edit::Vec(r, at, v.to_le_bytes()[..w.min(8) as usize].to_vec())),
            Some(Expr::Pc) => Ok(Edit::Pc(v)),
            Some(Expr::Slot(..)) => Ok(Edit::Named(n.into(), v)),
            _ => Err(format!("there is no register {n:?}")),
        };
    }
    let flag = |f: u64| Ok(Edit::Flags(if v != 0 { regs.eflags() | f } else { regs.eflags() & !f }));
    match n {
        "rip" | "eip" | "pc" => Ok(Edit::Pc(v)),
        "eflags" | "rflags" => Ok(Edit::Flags(v)),
        "zf" => flag(ZF),
        "cf" => flag(CF),
        "sf" => flag(SF),
        "of" => flag(OF),
        "pf" => flag(PF),
        "af" => flag(AF),
        _ => reg_named(n).map(|(r, s, w)| Edit::Reg(r, s, w, v)).ok_or(format!("there is no register {n:?}")),
    }
}

impl Rules {
    pub fn know_mains(&mut self, session: &Names) {
        self.names.same_mains(session)
    }

    pub fn reset(&mut self) {
        self.names = Names::default();
        self.places.clear();
        self.whens.clear();
        self.habits.clear();
        *lock(&self.python) = None
    }

    fn python<T>(&self, f: impl FnOnce(&mut Python) -> Result<T, String>) -> Result<T, String> {
        let mut g = lock(&self.python);
        f(Self::running(&mut g)?)
    }

    fn running(p: &mut Option<Python>) -> Result<&mut Python, String> {
        if p.as_ref().is_some_and(|p| !p.alive()) {
            *p = None
        }
        if p.is_none() {
            *p = Some(Python::start(PATIENCE)?)
        }
        Ok(p.as_mut().unwrap())
    }

    fn load(p: &mut Python, s: &Source) -> Result<Value, String> {
        let r =
            p.talk(&json!({"do": "load", "id": s.id, "file": s.file, "source": s.text}), |_| Err("not now".into()))?;
        p.loaded.insert(s.id);
        Ok(r)
    }

    pub fn teach(&mut self, file: &str, text: &str) -> Result<Vec<Arc<Rule>>, String> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let mut s = Source {
            file: file.into(),
            text: text.into(),
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            functions: vec![],
            count: 0,
        };
        let r = self.python(|p| Self::load(p, &s))?;
        s.functions =
            r["functions"].as_array().into_iter().flatten().filter_map(|n| n.as_str().map(String::from)).collect();
        s.count = r["done"].as_array().map_or(0, |a| a.len());
        let s = Arc::new(s);
        let mut new = vec![];
        for (index, x) in r["done"].as_array().into_iter().flatten().enumerate() {
            let kind = match x["kind"].as_str() {
                Some("syscall") => Kind::Syscall,
                Some("function") => Kind::Function,
                Some("at") => Kind::At,
                Some("instruction") => Kind::Instruction,
                Some("device") => Kind::Device,
                Some("port") => Kind::Port,
                Some("simplify") => Kind::Simplify,
                Some("pass") => Kind::Pass,
                Some("path") => Kind::Path,
                _ => Kind::Network,
            };
            new.push(Arc::new(Rule {
                kind,
                name: x["name"].as_str().unwrap_or("").into(),
                when: x["when"].as_str().map(|w| w.into()),
                args: x["args"].as_array().map_or(0, |a| a.len()),
                stdcall: x["stdcall"].as_bool(),
                raw: x["raw"] == true,
                width: x["width"].as_u64(),
                trust: x["trust"] == true,
                doc: x["doc"].as_str().unwrap_or("").into(),
                source: s.clone(),
                index,
                used: AtomicU64::new(0),
            }));
        }
        // a wrong rule would make wrong code, so the whole file is refused
        let made = new.iter().filter(|r| r.kind == Kind::Simplify).map(|r| Ok((r.key(), Arc::new(r.made()?))));
        let made: Vec<_> = made.collect::<Result<_, String>>()?;
        self.simple.retain(|k, _| self.list.iter().any(|r| r.key() == *k));
        self.simple.extend(made);
        if file != NO_FILE {
            self.list.retain(|o| o.source.file != file);
            self.sources.retain(|o| o.file != file)
        }
        self.version += 1;
        self.list.retain(|o| !new.iter().any(|n| n.kind == o.kind && n.name == o.name && n.when == o.when));
        self.list.extend(new.iter().cloned());
        self.sources.push(s);
        Ok(new)
    }

    pub fn dropped(&self, s: &Source) -> Vec<usize> {
        (0..s.count).filter(|i| !self.list.iter().any(|r| r.source.id == s.id && r.index == *i)).collect()
    }

    pub fn drop_of_last(&mut self, gone: &[usize]) {
        let Some(id) = self.sources.last().map(|s| s.id) else { return };
        self.list.retain(|r| r.source.id != id || !gone.contains(&r.index))
    }

    pub fn forget(&mut self, what: &str) -> Vec<Arc<Rule>> {
        let hit =
            |r: &Rule| what == "all" || r.name.eq_ignore_ascii_case(what) || r.doc == what || r.source.file == what;
        let (gone, stay): (Vec<_>, Vec<_>) = std::mem::take(&mut self.list).into_iter().partition(|r| hit(r));
        self.list = stay;
        self.sources.retain(|s| what != "all" && s.file != what);
        self.version += 1;
        gone
    }

    pub fn plays(&self, host: &str) -> bool {
        self.list.iter().any(|r| r.kind == Kind::Network && net::glob(&r.name, host))
    }

    /// The rules of `@simplify`. One without a proof is only used where the numbers in a function prove it.
    pub fn simplify_rules(&self) -> Result<Vec<Rewrite>, String> {
        let all = self.list.iter().filter(|r| r.kind == Kind::Simplify);
        all.map(|r| self.simple.get(&r.key()).map_or_else(|| r.made(), |m| Ok((**m).clone()))).collect()
    }

    /// What is known about a rule of `@simplify`.
    pub fn proof(&self, r: &Rule) -> String {
        match self.simple.get(&r.key()).map(|m| &m.proof) {
            Some(Proof::Proven) => "proven".into(),
            Some(Proof::Tried(n)) => format!("not proven, right for {n} random values, so it is only used where the numbers in a function prove it. trust=True uses it everywhere"),
            Some(Proof::Trusted) => "not checked, as you asked".into(),
            None => "unchecked".into(),
        }
    }

    /// Names of the passes of `@clean_pass`, in the order they were taught.
    pub fn passes(&self) -> Vec<String> {
        self.list.iter().filter(|r| r.kind == Kind::Pass).map(|r| r.name.clone()).collect()
    }

    /// Whether a pass was taught with `trust=True`.
    pub fn trusts(&self, pass: &str) -> bool {
        self.list.iter().rev().find(|r| r.kind == Kind::Pass && r.name == pass).is_some_and(|r| r.trust)
    }

    /// Hands a recovered function to a pass and returns the changes it wants.
    pub fn pass(&mut self, name: &str, f: Value, read: &dyn Fn(u64, usize) -> Vec<u8>) -> Result<Value, String> {
        let r =
            self.list.iter().rev().find(|r| r.kind == Kind::Pass && r.name == name).ok_or("there is no such pass")?;
        let helper = Helper { python: &self.python, endless: &self.endless, said: &self.said };
        helper.ask(r, "pass", f, read)
    }

    /// The rules of `@path`, for functions that are recovered in threads of their own. `find` tells the
    /// address of a name.
    pub fn paths(&self, mut find: impl FnMut(&str) -> Option<u64>) -> Paths {
        let mut list = vec![];
        for r in self.list.iter().rev().filter(|r| r.kind == Kind::Path) {
            if r.name == ANY {
                list.push((r.clone(), None))
            } else if let Some(at) = find(&r.name) {
                list.push((r.clone(), Some(at)))
            }
        }
        Paths { list, python: self.python.clone(), endless: self.endless.clone(), said: self.said.clone() }
    }

    pub fn function(&self, name: &str, args: Vec<Value>) -> Result<Value, String> {
        let s = self
            .sources
            .iter()
            .rev()
            .find(|s| s.functions.iter().any(|f| f == name))
            .ok_or(format!("no Python function {name} was loaded with teach"))?;
        self.python(|p| {
            if !p.loaded.contains(&s.id) {
                Self::load(p, s)?;
            }
            let r = p
                .talk(&json!({"do": "function", "id": s.id, "file": s.file, "name": name, "args": args}), |_| {
                    Err("not now".into())
                })?;
            Ok(r["done"].clone())
        })
    }

    fn ask(&mut self, r: &Rule, m: &mut Machine, more: Value) -> Result<Option<(Value, Changes)>, String> {
        let mut c = Changes::default();
        let names = &mut self.names;
        let habits = self.habits.entry((r.source.id, r.index)).or_default();
        let mut known = c.known(m, names, habits, &more["args"]);
        let mut q = json!({
            "do": "rule", "id": r.source.id, "file": r.source.file, "rule": r.index,
            "bits": m.cpu.regs.bits, "windows": matches!(m.sys.os, Os::Windows(_)), "now": m.cpu.icount,
            "big": m.cpu.regs.big(), "x86": m.cpu.regs.arch == Arch::X86, "known": known,
        });
        for (k, v) in more.as_object().into_iter().flatten() {
            q[k] = v.clone()
        }
        let mut g = lock(&self.python);
        let p = Self::running(&mut g)?;
        if !p.loaded.contains(&r.source.id) {
            Self::load(p, &r.source)?;
        }
        let a = p.talk(&q, |q| {
            c.late(m, q)?;
            let a = c.answer(m, names, q)?;
            if c.edits.is_empty() && c.writes.is_empty() {
                if let Some(h) = Habit::of(q, &known) {
                    if let Habit::Ask(k, _) = &h {
                        known[k] = a.clone()
                    }
                    if habits.len() < HABITS && !habits.contains(&h) {
                        habits.push(h)
                    }
                }
            }
            Ok(a)
        })?;
        c.late(m, &a)?;
        if let Some(t) = a["said"].as_str().filter(|t| !t.is_empty()) {
            let mut s = lock(&self.said);
            if s.len() < 1 << 20 {
                s.push_str(t)
            }
        }
        if a["done"] == "pass" {
            return Ok(None);
        }
        r.used.fetch_add(1, Ordering::Relaxed);
        Ok(Some((a, c)))
    }

    fn call(
        &mut self,
        r: &Rule,
        m: &mut Machine,
        args: Vec<u64>,
        u: Option<&Unknown>,
    ) -> Result<Option<Vec<Edit>>, String> {
        let old = m.cpu.regs.result();
        let shown = match u {
            Some(u) => pretend_os::linux::show::line(&u.args),
            None => args.iter().map(|a| format!("{a:#x}")).collect::<Vec<_>>().join(", "),
        };
        let Some((a, c)) = self.ask(r, m, json!({ "args": args }))? else { return Ok(None) };
        if r.kind == Kind::At {
            let mut e = c.finish();
            if let Some(t) = changed(m.cpu.regs.arch, &e) {
                e.push(Edit::Say {
                    name: format!("rule {}", r.doc),
                    args: t,
                    ret: 0,
                    text: String::new(),
                    sure: Sure::Yours,
                })
            }
            return Ok(Some(e));
        }
        let mut ret = a["done"].as_u64();
        let last_error = c.last_error;
        let mut e = c.finish();
        if e.iter().any(|e| matches!(e, Edit::Exit(_))) {
            ret = ret.or(Some(0))
        }
        if r.kind == Kind::Syscall {
            let ret =
                ret.ok_or(format!("{} returned nothing. A system call needs a number (0 for success) or PASS", r.doc))?;
            e.push(Edit::Answer(Answer { ret, last_error, ..Default::default() }));
        } else {
            let ret = ret.unwrap_or(old);
            let x86 = m.cpu.regs.arch == Arch::X86;
            let pop = if x86
                && m.cpu.regs.bits == 32
                && r.stdcall.unwrap_or(
                    matches!(m.sys.os, Os::Windows(_)) && !r.name.contains("ucrt") && !r.name.contains("msvcr"),
                ) {
                4 * r.args as u64
            } else {
                0
            };
            e.push(Edit::Say { name: r.name.clone(), args: shown, ret, text: format!("{ret:#x}"), sure: Sure::Yours });
            if let Some(c) = last_error.filter(|_| x86) {
                // TEB.LastErrorValue
                let at = if m.cpu.regs.bits == 64 {
                    m.cpu.regs.r[pretend_core::cpu::reg::GSB as usize] + 0x68
                } else {
                    m.cpu.regs.r[pretend_core::cpu::reg::FSB as usize] + 0x34
                };
                e.push(Edit::Mem(at, c.to_le_bytes().to_vec()))
            }
            e.push(Edit::Return { value: ret, pop });
        }
        Ok(Some(e))
    }

    fn holds(&mut self, r: &Rule, m: &mut Machine) -> Result<bool, String> {
        let Some(w) = &r.when else { return Ok(true) };
        let key = (r.source.id, r.index);
        if !self.whens.contains_key(&key) {
            let arch = m.cpu.regs.arch;
            let both = std::cell::RefCell::new((&mut self.names, &mut *m));
            let e = Expr::parse(w, arch, &|n| {
                let (names, m) = &mut *both.borrow_mut();
                names.find(m, n)
            })?;
            self.whens.insert(key, e.into());
        }
        Ok(self.whens[&key].is_true(m))
    }

    pub fn fits(&self, u: &Unknown) -> Option<Arc<Rule>> {
        if u.kind == "device" {
            let kind = if u.name.starts_with(['r', 'w']) { Kind::Device } else { Kind::Port };
            return self
                .list
                .iter()
                .rev()
                .find(|r| r.kind == kind && r.range().is_some_and(|(at, n)| u.nr.wrapping_sub(at) < n))
                .cloned();
        }
        let kind = match u.kind {
            "system call" => Kind::Syscall,
            "function" => Kind::Function,
            "instruction" => Kind::Instruction,
            _ => return None,
        };
        let word = u.name.split_whitespace().next().unwrap_or("");
        self.list
            .iter()
            .rev()
            .find(|r| {
                r.kind == kind
                    && (r.name.eq_ignore_ascii_case(if kind == Kind::Instruction { word } else { &u.name })
                        || kind == Kind::Syscall && expr::number(&r.name).is_some_and(|n| n == u.nr as u64))
            })
            .cloned()
    }
}

fn insn_json(m: &mut Machine) -> (Value, usize) {
    let pc = m.cpu.regs.pc;
    let mut b = [0u8; 15];
    if m.cpu.regs.arch != Arch::X86 {
        let mut b = [0u8; 24];
        let n = m.cpu.peek(m.cpu.regs.arch.code_at(pc), &mut b);
        let i = pretend_text::read(&m.cpu.regs, m.cpu.profile.feat, pc, &b[..n]);
        let len = i.as_ref().map_or(pretend_text::step(&m.cpu.regs), |i| i.len);
        let text = i.map(|i| i.text).or_else(|| pretend_text::foreign(&m.cpu.regs, pc, &b[..n])).unwrap_or_default();
        let bytes: String = b[..len].iter().map(|x| format!("{x:02x}")).collect();
        let name = text.split(' ').next().unwrap_or("").to_string();
        return (json!({"insn": {"name": name, "text": text, "bytes": bytes, "ops": []}}), len);
    }
    let n = m.cpu.peek(pc, &mut b);
    let i = iced_x86::Decoder::with_ip(m.cpu.regs.bits, &b[..n], pc, 0).decode();
    let mut ops = vec![];
    for k in 0..i.op_count() {
        use iced_x86::OpKind::*;
        ops.push(match i.op_kind(k) {
            Register => {
                let r = i.op_register(k);
                json!({"kind": "reg", "name": format!("{r:?}").to_lowercase(), "size": r.size()})
            }
            Memory | MemorySegSI | MemorySegESI | MemorySegRSI | MemorySegDI | MemorySegEDI | MemorySegRDI
            | MemoryESDI | MemoryESEDI | MemoryESRDI => {
                let regs = m.cpu.regs.clone();
                let at = i.virtual_address(k, 0, |r, _, _| {
                    use iced_x86::Register as G;
                    Some(match r {
                        G::FS => regs.r[pretend_core::cpu::reg::FSB as usize],
                        G::GS => regs.r[pretend_core::cpu::reg::GSB as usize],
                        r if r.is_segment_register() => 0,
                        r => {
                            let (n, s, w) = reg_named(&format!("{r:?}").to_lowercase())?;
                            regs.r[n as usize] >> s & pretend_core::cpu::mask(w)
                        }
                    })
                });
                json!({"kind": "mem", "addr": at.unwrap_or(0), "size": i.memory_size().size()})
            }
            _ => json!({"kind": "imm", "value": i.immediate(k), "size": 8}),
        })
    }
    let mut s = String::new();
    iced_x86::Formatter::format(&mut iced_x86::NasmFormatter::new(), &i, &mut s);
    let bytes: String = b[..i.len()].iter().map(|x| format!("{x:02x}")).collect();
    (
        json!({"insn": {"name": format!("{:?}", i.mnemonic()).to_lowercase(), "text": s, "bytes": bytes, "ops": ops}}),
        i.len(),
    )
}

impl Hooks for Rules {
    fn addrs(&mut self, m: &mut Machine) -> HashSet<u64> {
        self.places.clear();
        self.whens.clear();
        for (i, r) in self.list.iter().enumerate() {
            if matches!(r.kind, Kind::Function | Kind::At) {
                let at = crate::expr::number(&r.name).or_else(|| self.names.find_soon(m, &r.name));
                if let Some(at) = at.map(|a| m.cpu.regs.arch.code_at(a)) {
                    self.places.entry(at).or_default().push(i)
                }
            }
        }
        self.places.keys().copied().collect()
    }

    fn wanted(&mut self, m: &mut Machine) -> HashSet<u64> {
        let w = self.wanted.clone();
        w.iter().filter_map(|n| if self.names.comes_later(m, n) { None } else { self.names.find_soon(m, n) }).collect()
    }

    fn chosen(&mut self, m: &mut Machine) -> bool {
        self.names.choose_here(m)
    }

    fn compiled(&mut self, all: &crate::managed::List, new: usize) {
        match new {
            0 => self.names.know(all),
            n => self.names.compiled(&all[n..]),
        }
    }

    fn calls(&self) -> Arc<BTreeSet<String>> {
        let mut all: BTreeSet<String> =
            self.list.iter().filter(|r| r.kind == Kind::Syscall).map(|r| r.name.clone()).collect();
        for r in &self.list {
            match r.kind {
                Kind::Instruction if matches!(&*r.name, "rdmsr" | "wrmsr") => drop(all.insert(r.name.to_string())),
                Kind::Port => all.extend(
                    r.range()
                        .into_iter()
                        .flat_map(|(at, n)| (at..at.saturating_add(n.min(0x1_0000))).map(|p| format!("port {p:#x}"))),
                ),
                _ => {}
            }
        }
        Arc::new(all)
    }

    fn at(&mut self, m: &mut Machine) -> Result<Option<Vec<Edit>>, String> {
        let at = m.cpu.regs.at();
        for i in self.places.get(&at).cloned().unwrap_or_default() {
            let r = self.list[i].clone();
            if !self.holds(&r, m)? {
                continue;
            }
            let args: Vec<u64> = (0..r.args).map(|i| arg(m, i).unwrap_or(0)).collect();
            if let Some(e) = self.call(&r, m, args, None)? {
                if !e.is_empty() {
                    return Ok(Some(e));
                }
            }
        }
        Ok(None)
    }

    fn whens(&self, at: u64) -> Option<Vec<Arc<Expr>>> {
        let read = |i: &usize| {
            self.whens.get(&(self.list[*i].source.id, self.list[*i].index)).filter(|e| !e.of_thread()).cloned()
        };
        self.places.get(&at)?.iter().map(read).collect()
    }

    fn unknown(&mut self, m: &mut Machine, u: &Unknown) -> Result<Option<Vec<Edit>>, String> {
        let Some(r) = self.fits(u) else { return Ok(None) };
        let own = u.note == "answered by a rule";
        if r.kind == Kind::Instruction {
            let (i, len) = insn_json(m);
            let text = u.name.clone();
            let Some((_, c)) = self.ask(&r, m, i)? else { return Ok(own.then(Vec::new)) };
            let mut e = c.finish();
            e.push(Edit::Say { name: "instruction".into(), args: text, ret: 0, text: "".into(), sure: Sure::Yours });
            if !e.iter().any(|e| matches!(e, Edit::Pc(_))) {
                e.push(Edit::Pc(m.cpu.regs.pc + len as u64))
            }
            return Ok(Some(e));
        }
        if matches!(r.kind, Kind::Device | Kind::Port) {
            let args: Vec<Value> = (0..3).map(|i| u.args.get(i).map_or(Value::Null, |a| json!(a.value))).collect();
            let Some((a, c)) = self.ask(&r, m, json!({ "args": args.clone() }))? else { return Ok(own.then(Vec::new)) };
            let taken = c.taken.clone();
            let mut e = c.finish();
            let ret = match a["done"].as_u64() {
                Some(n) => {
                    let first = taken.len().min(8);
                    if first > 0 && m.cpu.regs.number(&taken[..first]) == n
                        || taken.first().is_some_and(|b| *b as u64 == n)
                    {
                        if let Some(Edit::Take(_, at)) = e.iter_mut().find(|e| matches!(e, Edit::Take(..))) {
                            *at = u.nr
                                + if m.cpu.regs.big() {
                                    args[1].as_u64().unwrap_or(1).saturating_sub(taken.len() as u64)
                                } else {
                                    0
                                }
                        }
                    }
                    n
                }
                None if u.args.len() == 3 => 0,
                None => return Err(format!("{} returned nothing for a read. It needs a number or PASS", r.doc)),
            };
            e.push(Edit::Answer(Answer { ret, ..Default::default() }));
            return Ok(Some(e));
        }
        let mut args: Vec<u64> = u.args.iter().map(|a| a.value).collect();
        args.resize(args.len().max(r.args), 0);
        match self.call(&r, m, args, Some(u))? {
            Some(e) => Ok(Some(e)),
            None => Ok(own.then(Vec::new)),
        }
    }

    fn network(&mut self, m: &mut Machine) -> Result<Option<Vec<Edit>>, String> {
        let Some(conn) = m.sys.world.net.turn else { return Ok(None) };
        let Some(c) = m.sys.world.net.conns.get(conn).cloned() else { return Ok(None) };
        let host = c.at();
        let r = self.list.iter().rev().find(|r| r.kind == Kind::Network && net::glob(&r.name, &host)).cloned();
        let Some(r) = r else { return Ok(Some(vec![Edit::Net { conn, data: vec![], close: false }])) };
        let got = c.heard();
        let text: String = got.iter().map(|x| format!("{x:02x}")).collect();
        let Some((a, ch)) = self.ask(&r, m, json!({"host": host, "data": text, "args": []}))? else {
            return Ok(Some(vec![Edit::Net { conn, data: vec![], close: false }]));
        };
        let mut e = ch.finish();
        let data = a["done"].as_str().and_then(unhex).unwrap_or_default();
        if !data.is_empty() || a["close"] == true {
            let end = if a["close"] == true { " and closes the connection" } else { "" };
            let text = if data.is_empty() {
                "closes the connection".into()
            } else {
                format!("{} bytes{end}: {}", data.len(), crate::say::text(&data, 200))
            };
            e.push(Edit::Say {
                name: "network".into(),
                args: format!("{host}, simulated by {}", r.doc),
                ret: data.len() as u64,
                text,
                sure: Sure::Yours,
            })
        }
        e.push(Edit::Net { conn, data, close: a["close"] == true });
        Ok(Some(e))
    }

    fn prepare(&mut self, m: &mut Machine) -> Option<Vec<Edit>> {
        let n = &m.sys.world.net;
        let has = |x: &Rule| {
            let old = n.rules.iter().find_map(|r| match r {
                net::Rule::Script { glob, raw } if *glob == x.name => Some(*raw),
                _ => None,
            });
            old == Some(x.raw)
        };
        let own = if m.sys.system.is_some() { &pretend_core::arch::arm::system::PAGES[..] } else { &[] };
        let room = |(at, n): (u64, u64)| {
            let (from, to) = (at & !4095, at.checked_add(n)?.checked_next_multiple_of(4096)?);
            let ends = own.iter().copied().filter(move |p| (from..to).contains(p)).chain([to]);
            Some(
                ends.scan(from, |a, end| Some((std::mem::replace(a, end + 4096), end)))
                    .filter(|(a, b)| a < b && m.cpu.mem.is_free(*a, b - a)),
            )
        };
        let devices = || self.list.iter().filter(|r| r.kind == Kind::Device).filter_map(|r| r.range());
        let mut lay: Vec<Edit> = devices()
            .filter_map(room)
            .flatten()
            .map(|(a, b)| Edit::Map(a, b - a, pretend_os::bare::DEVICE | 3))
            .collect();
        lay.dedup_by_key(|e| if let Edit::Map(at, ..) = e { *at } else { 0 });
        let plays: Vec<_> =
            devices().filter(|(at, n)| own.iter().any(|p| *at < p + 4096 && *p < at.saturating_add(*n))).collect();
        if m.sys.system.as_ref().is_some_and(|s| s.plays != plays) {
            lay.push(Edit::Plays(plays))
        }
        if !lay.is_empty() {
            return Some(lay);
        }
        let new: Vec<_> = self.list.iter().filter(|r| r.kind == Kind::Network && !has(r)).collect();
        let gone = |r: &net::Rule| matches!(r, net::Rule::Script { glob, .. } if !self.list.iter().any(|x| x.kind == Kind::Network && x.name == *glob));
        if new.is_empty() && !n.rules.iter().any(gone) {
            return None;
        }
        let mut all: Vec<net::Rule> =
            new.iter().map(|r| net::Rule::Script { glob: r.name.clone(), raw: r.raw }).collect();
        all.extend(n.rules.iter().filter(|r| !gone(r)).cloned());
        Some(vec![Edit::Rules(all, n.mode)])
    }

    fn copy(&self) -> Box<dyn Hooks> {
        Box::new(self.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rule_that_never_ends_is_stopped() {
        let Ok(mut p) = Python::start(Duration::from_millis(1500)) else { return };
        let load = |p: &mut Python, id: u64, text: &str| {
            p.talk(&json!({"do": "load", "id": id, "file": "r.py", "source": text}), |_| Err("no".into()))
        };
        if load(&mut p, 1, "x = 1").is_err() {
            return;
        }
        for _ in 0..5 {
            std::thread::sleep(Duration::from_millis(400));
            assert!(load(&mut p, 1, "x = 1").is_ok() && p.alive());
        }
        let t = Instant::now();
        assert!(load(&mut p, 2, "while True: pass").unwrap_err().contains("did not return"));
        assert!(t.elapsed() < Duration::from_secs(20) && !p.alive());
    }

    #[test]
    fn a_private_folder() {
        let (a, b) = (Private::new().unwrap(), Private::new().unwrap());
        assert_ne!(a.0, b.0);
        std::fs::write(a.0.join("x"), "1").unwrap();
        #[cfg(unix)]
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&a.0).unwrap().permissions()) & 0o777,
            0o700
        );
        let was = a.0.clone();
        drop(a);
        assert!(!was.exists());
    }
}
