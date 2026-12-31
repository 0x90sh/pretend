//! The commands that create something new: `run`, `try`, `call`, `teach`, `note`.

use crate::brake::{lock, Brake};
use crate::expr::{self, Expr};
use crate::look::{is_moment, split, unb64};
use crate::panes;
use crate::reals;
use crate::rules::{set_reg, unhex, Kind, Rules};
use crate::say::{count, hex, lines, plain, short, some, text, Reply};
use crate::session::{Note, Res, Session};
use crate::texts::TextAt;
use crate::timeline::*;
use pretend_core::arch::mode::KERNEL;
use pretend_core::arch::Arch;
use pretend_core::cpu::Watch;
use pretend_core::mem::{R, W, X};
use pretend_os::event::{Sure, What};
use pretend_os::net::{glob, Mode, Rule};
use pretend_os::{Machine, Os, Snap};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Clone, Debug, PartialEq)]
pub enum Val {
    Num(u64),
    Real(f64, u8),
    Bytes(Vec<u8>),
}

impl Val {
    fn show(&self) -> String {
        match self {
            Val::Num(n) if (33..127).contains(n) => format!("{n:#x} {:?}", *n as u8 as char),
            Val::Num(n) if *n < 10 => n.to_string(),
            Val::Num(n) => format!("{n:#x}"),
            Val::Real(x, n) => reals::show(*x, *n),
            Val::Bytes(b) => {
                match b.chunks_exact(2).all(|c| c[1] == 0 && c[0] >= 0x20) && b.len() > 1 && b.len() % 2 == 0 {
                    true => format!("L{}", text(&b.iter().step_by(2).copied().collect::<Vec<_>>(), 60)),
                    false => text(b, 60),
                }
            }
        }
    }

    fn json(&self) -> Value {
        match self {
            Val::Num(n) => json!(n),
            Val::Real(x, _) => json!(x),
            Val::Bytes(b) => match std::str::from_utf8(b) {
                Ok(s) => json!(s),
                Err(_) => json!(plain(b)),
            },
        }
    }
}

#[derive(Clone, Debug)]
pub enum Spot {
    Input,
    InputAt(u64),
    Mem(u64, u8),
    Real(u64, u8),
    Reg(String),
    Vec(u8, u8),
    File(String),
    FileAt(String, u64),
    Order,
    Interrupt,
    Thread,
    Guess,
    Answer(String),
    Net(Option<u32>),
    Call(u16),
    Args(Option<usize>),
    Env(String),
    Name(String),
    Room(u64, u64, u8),
    Act(&'static str, String),
    Outside(&'static str, String),
}

fn outside(s: &str) -> Option<(&'static str, &str)> {
    use pretend_os::kernel::outside::{ALONE, WITH};
    let (word, rest) = s.split_once(':')?;
    let word = ALONE.iter().chain(WITH).find(|w| **w == word.trim())?;
    Some((word, rest.trim()))
}

fn alone(s: &str) -> bool {
    panes::alone(s) || outside(s).is_some_and(|o| pretend_os::kernel::outside::ALONE.contains(&o.0))
}

pub fn unquote(s: &str) -> Res<Vec<u8>> {
    let mut v = vec![];
    let mut c = s.bytes();
    while let Some(b) = c.next() {
        if b != b'\\' {
            v.push(b);
            continue;
        }
        let x = match c.next() {
            Some(b'n') => 10,
            Some(b'r') => 13,
            Some(b't') => 9,
            Some(b'0') => 0,
            Some(b'x') => {
                let h = [c.next().unwrap_or(0), c.next().unwrap_or(0)];
                u8::from_str_radix(std::str::from_utf8(&h).unwrap_or("?"), 16)
                    .map_err(|_| format!("invalid \\x escape in {s:?}"))?
            }
            Some(o) => {
                if o.is_ascii_alphanumeric() {
                    v.push(b'\\')
                }
                o
            }
            None => return Err(format!("{s:?} ends with a backslash")),
        };
        v.push(x)
    }
    Ok(v)
}

/// A path like `C:\new\table.txt` contains sequences that read as escapes, so it is taken literally
/// where a path is expected.
fn as_path(s: &str) -> String {
    let b = s.as_bytes();
    let drive = |i: usize| {
        b[i].is_ascii_alphabetic()
            && (i == 0 || !b[i - 1].is_ascii_alphanumeric())
            && b[i + 1..].starts_with(b":\\")
            && b.get(i + 3).is_some_and(|c| *c != b'\\')
    };
    if !(0..b.len()).any(drive) {
        return s.into();
    }
    let mut t = String::new();
    let mut c = s.chars().peekable();
    while let Some(x) = c.next() {
        t.push(x);
        if x == '\\' {
            match c.peek() {
                Some('"' | '\\') => t.push(c.next().unwrap()),
                _ => t.push('\\'),
            }
        }
    }
    t
}

pub fn in_quotes(s: &str) -> Option<&str> {
    let s = s.trim();
    (s.len() >= 2).then(|| {
        s.strip_prefix('"')
            .and_then(|t| t.strip_suffix('"'))
            .or(s.strip_prefix('\'').and_then(|t| t.strip_suffix('\'')))
    })?
}

fn room(s: &str) -> bool {
    s.starts_with("map:") || s.starts_with("device:")
}

fn until_words(a: &Value) -> Vec<String> {
    match &a["until"] {
        Value::String(s) => split(s),
        Value::Number(n) => vec![n.to_string()],
        Value::Array(l) => l.iter().flat_map(|x| split(&x.as_str().map_or(x.to_string(), String::from))).collect(),
        _ => vec![],
    }
}

fn sides(s: &str) -> Res<(&str, &str)> {
    let two = assign(s).filter(|(l, r)| !alone(l) && !room(l) || !r.is_empty());
    let one = || (alone(s) || room(s)).then_some((s, if outside(s).is_some() { "none" } else { "1" }));
    match panes::act_words(s) {
        // the text of a button may contain a =
        Some(("click" | "close", _)) => one(),
        _ => two.or_else(one),
    }
    .ok_or(format!("{:?} is not a change, write it as place=value", short(s)))
}

pub fn sets(v: &Value) -> Vec<String> {
    match v {
        Value::String(s) => split(s),
        Value::Array(l) => l.iter().flat_map(sets).collect(),
        Value::Object(m) => {
            m.iter().map(|(k, v)| format!("{k}={}", v.as_str().map_or(v.to_string(), String::from))).collect()
        }
        _ => vec![],
    }
}

/// In `--set type:1="a" click:OK` the second word stands where the place to stop is expected, but it
/// is a change as well.
fn sorted_words(a: &Value) -> Value {
    let list = |v: &Value| match v {
        Value::Array(l) => l.clone(),
        Value::Null => vec![],
        x => vec![x.clone()],
    };
    let compares = |s: &str| {
        assign(s).is_some_and(|(l, r)| r.starts_with('=') || l.ends_with(['!', '<', '>']) || l.ends_with("operator"))
    };
    let change = |v: &Value| {
        v.as_str().is_some_and(|s| {
            sides(s).is_ok() && (panes::act_words(s).is_some() || outside(s).is_some() || room(s) || !compares(s))
        })
    };
    let (changes, places): (Vec<Value>, Vec<Value>) = list(&a["until"]).into_iter().partition(change);
    let mut a = a.clone();
    if !changes.is_empty() {
        a["set"] = [sets(&a["set"]).into_iter().map(Value::from).collect(), changes].concat().into();
        a["until"] = if places.is_empty() { Value::Null } else { places.into() }
    }
    a
}

pub fn assign(s: &str) -> Option<(&str, &str)> {
    let b = s.as_bytes();
    let mut depth = 0;
    for i in 0..b.len() {
        match b[i] {
            b'[' | b'(' => depth += 1,
            b']' | b')' => depth -= 1,
            b'=' if depth == 0 => return Some((s[..i].trim(), s[i + 1..].trim())),
            _ => {}
        }
    }
    None
}

pub fn edits<'a>(m: &mut Machine, list: impl Iterator<Item = (&'a Spot, Option<&'a Val>)>) -> Res<Vec<Edit>> {
    let (mut v, mut start) = (vec![], vec![]);
    let mut names: Option<Vec<Rule>> = None;
    for (at, x) in list {
        match (at, x) {
            (Spot::Args(_) | Spot::Env(_), _) => start.push((at, x)),
            (Spot::Name(n), x) => {
                let ip = match x {
                    Some(Val::Bytes(b)) => Some(
                        std::str::from_utf8(b)
                            .ok()
                            .and_then(|t| t.parse().ok())
                            .ok_or(format!("{} is not an address, write name:{n}=\"10.1.2.3\"", text(b, 40)))?,
                    ),
                    Some(_) => return Err(format!("write the address as text: name:{n}=\"10.1.2.3\"")),
                    None => None,
                };
                names
                    .get_or_insert_with(|| m.sys.world.net.rules.to_vec())
                    .insert(0, Rule::Name { glob: n.clone(), ip })
            }
            (Spot::Act(kind, what), x) => {
                let (b, n) = match x {
                    Some(Val::Bytes(b)) => (Some(&b[..]), None),
                    Some(Val::Num(1)) if panes::alone(&format!("{kind}:")) => (None, None),
                    Some(Val::Num(n)) => (None, Some(*n)),
                    Some(Val::Real(..)) => return Err(format!("{kind}: takes text or an integer")),
                    None => return Err(format!("none is not valid for {kind}:")),
                };
                let a = panes::act(m, kind, what, b, n)?;
                v.push(Edit::Say {
                    name: "person".into(),
                    args: panes::act_text(m, &a),
                    ret: 0,
                    text: String::new(),
                    sure: pretend_os::event::Sure::Yours,
                });
                v.push(Edit::Act(a))
            }
            (Spot::Outside(word, what), x) => {
                let (n, b) = match x {
                    Some(Val::Bytes(b)) => (None, Some(b.clone())),
                    Some(Val::Num(n)) => (Some(*n), None),
                    Some(Val::Real(..)) => return Err(format!("{word}: takes bytes or an integer")),
                    None if *word != "write" => (None, None),
                    None => return Err(format!("none is not valid for {word}:")),
                };
                pretend_os::kernel::outside::Do::of(word, what, n, b.as_deref())?;
                v.push(Edit::Outside(word.to_string(), what.clone(), n, b))
            }
            (Spot::File(p), None) => v.push(Edit::File(p.clone(), None)),
            (Spot::Net(_), None) => {
                let Edit::Net { conn, .. } = change(m, at, &Val::Bytes(vec![]))? else { unreachable!() };
                v.push(Edit::Net { conn, data: vec![], close: true })
            }
            (_, None) => return Err("none is only valid for file:, net, name:, args and env:".into()),
            (_, Some(x)) => {
                let e = change(m, at, x)?;
                if let Edit::Net { conn, data, .. } = &e {
                    let host = m.sys.world.net.conns.get(*conn).map_or(String::new(), |c| c.at());
                    v.push(said(host, data))
                }
                if matches!(at, Spot::Mem(..) | Spot::Real(..) | Spot::Reg(_) | Spot::Vec(..)) {
                    let args = crate::rules::changed(m.cpu.regs.arch, std::slice::from_ref(&e)).unwrap_or_default();
                    v.push(Edit::Say {
                        name: "changed by hand".into(),
                        args,
                        ret: 0,
                        text: String::new(),
                        sure: pretend_os::event::Sure::Yours,
                    })
                }
                v.push(e)
            }
        }
    }
    if let Some(n) = names {
        v.push(Edit::Rules(n, m.sys.world.net.mode))
    }
    if !start.is_empty() {
        v.extend(crate::begin::begin(m, &start)?)
    }
    Ok(v)
}

fn said(host: String, data: &[u8]) -> Edit {
    Edit::Say {
        name: "network".into(),
        args: host,
        ret: data.len() as u64,
        text: format!("{} bytes: {}", data.len(), text(data, 200)),
        sure: pretend_os::event::Sure::Yours,
    }
}

fn change(m: &Machine, at: &Spot, v: &Val) -> Res<Edit> {
    let bytes = |v: &Val, w: usize| match v {
        Val::Bytes(b) => b.clone(),
        Val::Num(n) => n.to_le_bytes()[..w.clamp(1, 8)].to_vec(),
        Val::Real(x, n) => {
            let n = if matches!(w, 4 | 8) { w as u8 } else { *n };
            m.cpu.regs.bytes_of(reals::bits(*x, n), n as usize)[..n as usize].to_vec()
        }
    };
    Ok(match at {
        Spot::Input => Edit::InputAll(bytes(v, 1)),
        Spot::InputAt(i) => Edit::Input(Some(*i), bytes(v, 1)),
        Spot::Mem(a, w) => Edit::Mem(*a, bytes(v, if *w == 0 { 1 } else { *w as usize })),
        Spot::Real(a, w) => match v {
            Val::Num(n) => Edit::Mem(*a, bytes(&Val::Real(*n as i64 as f64, *w), *w as usize)),
            _ => Edit::Mem(*a, bytes(v, *w as usize)),
        },
        Spot::Reg(n) => match v {
            Val::Real(x, w) => {
                let short = matches!(expr::reg_of(m.cpu.regs.arch, n), Some(Expr::Vec(_, _, 4) | Expr::Reg(_, _, 4)));
                set_reg(&m.cpu.regs, n, reals::bits(*x, if short { 4 } else { *w }))?
            }
            Val::Num(x) => set_reg(&m.cpu.regs, n, *x)?,
            Val::Bytes(b) if b.len() <= 8 => set_reg(&m.cpu.regs, n, expr::num(b))?,
            _ => return Err(format!("the value does not fit into {n}")),
        },
        Spot::Vec(i, w) => {
            let mut b = match v {
                Val::Real(x, n) => reals::bits(*x, *n.min(w)).to_le_bytes()[..*n.min(w) as usize].to_vec(),
                _ => bytes(v, 8),
            };
            if b.len() > *w as usize {
                return Err(format!("a vector register has {w} bytes"));
            }
            b.resize(*w as usize, 0);
            Edit::Vec(*i, 0, b)
        }
        Spot::File(p) => Edit::File(p.clone(), Some(bytes(v, 1))),
        Spot::FileAt(p, i) => Edit::Patch(p.clone(), *i, bytes(v, 1)),
        Spot::Order => match v {
            Val::Num(n) => Edit::Order(*n),
            _ => return Err("order takes a number".into()),
        },
        Spot::Thread => match v {
            Val::Num(n) if *n <= u32::MAX as u64 => Edit::Thread(*n as u32),
            _ => return Err("thread takes a thread number".into()),
        },
        Spot::Interrupt => match v {
            Val::Num(n) if *n <= u32::MAX as u64 => Edit::Interrupt(*n as u32),
            _ => return Err("interrupt takes an interrupt number".into()),
        },
        Spot::Guess => Edit::Guess(*v != Val::Num(0)),
        Spot::Answer(_) => match v {
            Val::Num(n) => Edit::Answer(pretend_os::Answer { ret: *n, ..Default::default() }),
            _ => return Err("an answer must be a number. For answers that write memory, use pretend teach".into()),
        },
        Spot::Net(c) => {
            let n = &m.sys.world.net;
            let conn = c
                .or(n.turn)
                .or(n.conns.iter().last().map(|c| c.0))
                .ok_or("there is no open connection at this moment")?;
            Edit::Net { conn, data: bytes(v, 1), close: false }
        }
        Spot::Call(port) => Edit::Call { port: *port, data: bytes(v, 1) },
        Spot::Room(at, len, prot) => Edit::Map(*at, *len, *prot),
        Spot::Args(_) | Spot::Env(_) | Spot::Name(_) | Spot::Act(..) | Spot::Outside(..) => {
            unreachable!("these are made together")
        }
    })
}

impl Session {
    pub fn spot(&mut self, s: &str) -> Res<Spot> {
        match s {
            "input" | "stdin" => return Ok(Spot::Input),
            "order" => return Ok(Spot::Order),
            "thread" => return Ok(Spot::Thread),
            "interrupt" => return Ok(Spot::Interrupt),
            "guess" => return Ok(Spot::Guess),
            "answer" => return Ok(Spot::Answer(String::new())),
            "net" => return Ok(Spot::Net(None)),
            _ => {}
        }
        let begins = match s.strip_prefix("args") {
            Some("") => Some(Spot::Args(None)),
            Some(i) => {
                let i = i.strip_prefix('[').and_then(|i| i.strip_suffix(']')).and_then(|i| i.parse().ok());
                Some(Spot::Args(Some(i.ok_or("write a single argument as args[1], args[0] is the program name")?)))
            }
            None => {
                let n = s
                    .strip_prefix("env")
                    .and_then(|n| n.strip_prefix(':').or(n.strip_prefix('[').and_then(|n| n.strip_suffix(']'))));
                n.map(|n| n.trim_matches(['"', '\'']))
                    .filter(|n| !n.is_empty() && !n.contains('='))
                    .map(|n| Spot::Env(n.into()))
            }
        };
        if let Some(b) = begins {
            let first = self.line.branch(0).first();
            let at = self.here.unwrap_or(self.cur);
            if self.line.done(at) != at.at - first {
                return Err(format!(
                    "{} can only be changed before the first instruction, with --at start",
                    s.split([':', '[']).next().unwrap_or(s)
                ));
            }
            return Ok(b);
        }
        if let Some(n) = s.strip_prefix("name:") {
            return Ok(Spot::Name(n.into()));
        }
        if let Some(p) = s.strip_prefix("file:") {
            let files = &self.m.sys.world.files;
            let there = |p: &str| files.find(&files.meant(p)).is_some();
            let part = p.strip_suffix(']').and_then(|p| p.rsplit_once('[')).filter(|_| !there(p));
            let Some((p, i)) = part else { return Ok(Spot::File(p.into())) };
            if !there(p) {
                return Err(format!("there is no file {p} inside the machine, so it has no byte {i}"));
            }
            let i = self.expr(i)?.eval(&mut self.m).ok_or("the position has no value")?;
            return Ok(Spot::FileAt(p.into(), i));
        }
        if let Some((p, prot)) = s
            .strip_prefix("map:")
            .map(|p| (p, 7))
            .or(s.strip_prefix("device:").map(|p| (p, pretend_os::bare::DEVICE | 3)))
        {
            let two = p.split_once(':').and_then(|(a, n)| Some((expr::number(a)?, expr::number(n)?)));
            let (at, len) = two.ok_or(format!(
                "{s:?}: the form is map:ADDRESS:SIZE or device:ADDRESS:SIZE, for example map:0x20000000:0x10000"
            ))?;
            // memory comes in whole pages
            let from = at & !4095;
            return Ok(Spot::Room(from, len.saturating_add(at - from).clamp(1, !4095).next_multiple_of(4096), prot));
        }
        if let Some(p) = s.strip_prefix("answer:") {
            return Ok(Spot::Answer(p.into()));
        }
        if let Some(p) = s.strip_prefix("net:") {
            return Ok(Spot::Net(Some(p.parse().map_err(|_| "net: takes a connection number")?)));
        }
        if let Some(p) = s.strip_prefix("call:") {
            return Ok(Spot::Call(
                p.parse().map_err(|_| "call: takes a port the program listens on, call:8080=\"text\"")?,
            ));
        }
        if let Some((kind, what)) = panes::act_words(s) {
            return Ok(Spot::Act(kind, what.into()));
        }
        if let Some((word, what)) = outside(s) {
            if !matches!(self.m.sys.os, Os::Windows(_)) {
                return Err(format!("{word}: is for Windows drivers, and this is not a Windows program"));
            }
            return Ok(Spot::Outside(word, what.into()));
        }
        if let Some(p) = s.strip_prefix("x:") {
            return Ok(Spot::Mem(self.addr(p)?, 0));
        }
        if let Some((p, w)) = s.strip_prefix("f64:").map(|p| (p, 8)).or(s.strip_prefix("f32:").map(|p| (p, 4))) {
            return Ok(Spot::Real(self.addr(p)?, w));
        }
        let x86 = self.m.cpu.regs.arch == Arch::X86;
        if let Some(Expr::Vec(r, 0, w)) = crate::expr::reg_of(self.m.cpu.regs.arch, s).filter(|_| !x86) {
            return Ok(Spot::Vec(r, w));
        }
        if set_reg(&self.m.cpu.regs, s, 0).is_ok() {
            return Ok(Spot::Reg(s.into()));
        }
        if let Some((i, w)) = crate::expr::vector_named(s).filter(|_| x86) {
            return Ok(Spot::Vec(i, w as u8));
        }
        match self.expr(s)?.sized(self.m.cpu.regs.bits) {
            Expr::Input(i, _) => Ok(Spot::InputAt(i.eval(&mut self.m).ok_or("the position has no value")?)),
            Expr::Mem(a, w, _) => Ok(Spot::Mem(a.eval(&mut self.m).ok_or("the address has no value here")?, w)),
            Expr::Num(a) => Err(format!("{s} is an address. Specify how much to write: u32:{a:#x}=..., or x:{a:#x}=bytes")),
            _ => Err(format!("{s:?} cannot be set. Possible: a register, a flag, pc, [address], u8: to u64:, x:address, input, input[n], file:PATH, file:PATH[n], net, call:PORT, name:HOST, order, thread, windows (type:, add:, click:, choose:, menu:, key:, close:), for drivers ioctl:DEVICE:CODE, read:, write:, release:, process:, end:, image:, handle:, registry:, load:, unload:, plug:, etw:, time:, and at the start args, args[n], env:NAME")),
        }
    }

    pub fn value(&mut self, s: &str) -> Res<Val> {
        let s = s.trim();
        if let Some(h) = s.strip_prefix("hex:") {
            return unhex(h).map(Val::Bytes).ok_or(format!("{h:?} is not hex"));
        }
        if let Some(q) = s.strip_prefix('L').and_then(in_quotes) {
            let b = unquote(q)?;
            return Ok(Val::Bytes(String::from_utf8_lossy(&b).encode_utf16().flat_map(|c| c.to_le_bytes()).collect()));
        }
        if let Some(q) = in_quotes(s).filter(|q| s.starts_with('"') || q.len() > 1) {
            return unquote(q).map(Val::Bytes);
        }
        if let Some(n) = expr::number(s) {
            return Ok(Val::Num(n));
        }
        if let Some(n) = pretend_os::windows::show::status_named(s) {
            return Ok(Val::Num(n as u64));
        }
        if let Some((x, n)) = reals::read(s) {
            return Ok(Val::Real(x, n));
        }
        if let Some((p, w)) = s.strip_prefix("f64:").map(|p| (p, 8)).or(s.strip_prefix("f32:").map(|p| (p, 4))) {
            let at = self.addr(p)?;
            let v = expr::peek_n(&mut self.m.cpu, at, w).ok_or(format!("nothing is mapped at {at:#x}"))?;
            return Ok(Val::Real(reals::from_bits(v, w as u8), w as u8));
        }
        if let Some(n) = s.strip_prefix('-').and_then(expr::number) {
            return Ok(Val::Num(n.wrapping_neg()));
        }
        let e = self.expr(s).map_err(|e| format!("{e}. Text needs quotes: \"{s}\""))?;
        e.eval(&mut self.m).map(Val::Num).ok_or(format!("{s} has no value here"))
    }

    fn value_for(&mut self, spot: &Spot, s: &str) -> Res<Val> {
        let typed = matches!(spot, Spot::Act("type" | "add" | "choose", _)) && expr::number(s).is_none();
        let text = typed || matches!(spot, Spot::Input | Spot::Args(_) | Spot::Env(_) | Spot::Name(_) | Spot::File(_));
        if matches!(spot, Spot::Input | Spot::File(_)) && s.trim().starts_with('@') {
            return Err(format!(
                "{s} names a local file, and it was not read. For this text itself write it in quotes"
            ));
        }
        if text && in_quotes(s).is_none() && !s.starts_with("hex:") && !s.starts_with("L\"") {
            return Ok(Val::Bytes(s.trim().as_bytes().to_vec()));
        }
        self.value(s)
    }

    /// Several values: `0..255` (inclusive), `{1,2,"abc"}`, or a single one.
    pub fn values(&mut self, s: &str) -> Res<Vec<Val>> {
        let mut v = vec![];
        self.values_into(s, &mut v, 0)?;
        if v.is_empty() {
            return Err(format!("{:?} contains no value", short(s)));
        }
        Ok(v)
    }

    fn values_into(&mut self, s: &str, v: &mut Vec<Val>, depth: u32) -> Res<()> {
        const MOST: u64 = 1 << 22;
        let many = || format!("{:?} contains more than 4 million values, split them up", short(s));
        let t = s.trim();
        if let Some(l) = t.strip_prefix('{').and_then(|t| t.strip_suffix('}')) {
            if depth == 8 {
                return Err(format!("too many nested {{ in {:?}", short(s)));
            }
            for x in split(l) {
                self.values_into(&x, v, depth + 1)?
            }
            return Ok(());
        }
        if in_quotes(t.strip_prefix('L').unwrap_or(t)).is_none() {
            if let Some((a, b)) = t.split_once("..") {
                let (Val::Num(a), Val::Num(b)) = (self.value(a)?, self.value(b.trim_start_matches('='))?) else {
                    return Err(format!("{:?}: a range needs a number at both ends", short(s)));
                };
                if b < a {
                    return Err(format!("{:?}: the end of the range is smaller than its start", short(s)));
                }
                if (b - a).saturating_add(v.len() as u64) >= MOST {
                    return Err(many());
                }
                v.extend((a..=b).map(Val::Num));
                return Ok(());
            }
        }
        if v.len() as u64 >= MOST {
            return Err(many());
        }
        v.push(self.value(t)?);
        Ok(())
    }

    pub fn changes(&mut self, a: &Value) -> Res<(Vec<Edit>, String)> {
        let (mut v, mut t) = (vec![], vec![]);
        if let Some(b) = blob(&a["stdin"]) {
            t.push(format!("input={}", text(&b, 40)));
            v.push(Edit::InputAll(b))
        }
        for f in a["files"].as_array().into_iter().flatten().filter(|f| crate::open::is_file(f)) {
            let p = f["path"].as_str().ok_or("a file without a path")?.to_string();
            let at = crate::open::placed(&self.m.sys.world.files, &p)?;
            t.push(format!("file:{p}"));
            v.push(Edit::File(at.clone(), blob(f)));
            v.extend(crate::open::dated(f)?.map(|d| Edit::Date(at, d)))
        }
        let empty = a["files"].as_array().into_iter().flatten().filter(|f| f["folder"] == true).count();
        if empty > 0 {
            t.push(format!("without {}, only open adds them", some(empty as u64, "empty folder")))
        }
        let mut list = sets(&a["set"]);
        list.extend(
            a["answer"].as_str().map(|o| assign(o).map_or(format!("answer={o}"), |(n, x)| format!("answer:{n}={x}"))),
        );
        if let Some(n) = a["net"].as_str() {
            let mut rules: Vec<Rule> =
                self.m.sys.world.net.rules.iter().filter(|r| !matches!(r, Rule::Ask { .. })).cloned().collect();
            let mode = match n {
                "play" => Mode::Play,
                "off" => Mode::default(),
                "ask" => {
                    rules.push(Rule::Ask { glob: "*".into() });
                    Mode::default()
                }
                x => return Err(format!("--net must be off, play or ask, not {x}")),
            };
            v.push(Edit::Rules(rules, mode));
            t.push(format!("net {n}"))
        }
        let mut all = vec![];
        for s in list {
            let (l, r) = sides(&s)?;
            let spot = self.spot(l)?;
            let x = match spot {
                Spot::Args(_) | Spot::Env(_) | Spot::Act(..) if matches!(self.m.sys.os, Os::Windows(_)) => {
                    self.value_for(&spot, &as_path(r))
                }
                _ => self.value_for(&spot, r),
            };
            all.push((spot, if r == "none" { None } else { Some(x?) }));
            t.push(s)
        }
        v.extend(edits(&mut self.m, all.iter().map(|(s, x)| (s, x.as_ref())))?);
        if a["guess"].is_boolean() && a["guess"].as_bool() != Some(self.m.sys.guess) {
            v.push(Edit::Guess(a["guess"] == true));
            t.push(if a["guess"] == true { "guessing on".into() } else { "guessing off".into() })
        }
        Ok((v, t.join(", ")))
    }

    fn until(&mut self, a: &Value, from: Moment) -> Res<(Until, Vec<String>)> {
        let mut u = Until { hit: a["hit"].as_u64().unwrap_or(1), ..Default::default() };
        let mut wanted = vec![];
        for mut w in until_words(a) {
            if w == "end" {
                continue;
            }
            if let Some(n) = w.strip_prefix('+').and_then(|n| expr::number(&n.replace(',', ""))) {
                u.count = Some(from.at.saturating_add(n));
                continue;
            }
            let is_branch = |b: &str| b == "main" || b.strip_prefix('t').is_some_and(|n| n.parse::<u32>().is_ok());
            let words = ["start", "first ", "last ", "t"].iter().any(|p| w.starts_with(p))
                || w.contains('#')
                || self.notes.contains_key(&w);
            let at = match w.split_once('@').filter(|(b, _)| is_branch(b)) {
                Some((_, n)) => match expr::number(&n.replace(',', "")) {
                    Some(n) => Some(n),
                    None => Some(self.moment(&w)?.at),
                },
                None => match self.from_now(&w) {
                    None if words && self.addr(&w).is_err() => self.moment(&w).ok().map(|m| m.at),
                    n => n,
                },
            };
            if let Some(n) = at {
                if n <= from.at {
                    let name = self.name(Moment { at: n, ..from });
                    let is = if name == w { String::new() } else { format!(", it is {name}") };
                    return Err(format!("{w} is in the past{is}. The run starts at {}", self.name(from)));
                }
                u.count = Some(n);
                continue;
            }
            if let Some(x) = w.strip_prefix("first ").or(w.strip_prefix("last ")).filter(|_| words) {
                w = x.trim().to_string()
            }
            match self.place_of(&w) {
                Ok(_) if self.names.comes_later(&mut self.m, &w) => wanted.push(w),
                Ok(at) => {
                    u.addrs.insert(at);
                }
                Err(_)
                    if w.contains('!')
                        || crate::mangled::end(&w) == Some(w.len())
                        || w.chars().all(|c| c.is_alphanumeric() || "_@?$.<>`:".contains(c)) =>
                {
                    wanted.push(w)
                }
                Err(e) => return Err(e),
            }
        }
        if let Some(c) = a["count"].as_str().map(String::from).or(a["count"].as_u64().map(|n| format!("+{n}"))) {
            let n = expr::number(&c.trim_start_matches('+').replace(',', "")).ok_or(format!("{c:?} is not a count"))?;
            u.count = Some(from.at.saturating_add(n));
            self.limits.count = self.limits.count.max(n)
        }
        if let Some(w) = a["when"].as_str() {
            u.cond = Some(self.expr(w)?)
        }
        if let Some(e) = a["event"].as_str() {
            u.event = Some(event_filter(e))
        }
        if let Some(w) = a["watch"].as_str() {
            for w in split(w) {
                let (read, write, s) = match w.split_once(':') {
                    Some(("r", s)) => (true, false, s.to_string()),
                    Some(("rw", s)) => (true, true, s.to_string()),
                    Some(("w", s)) => (false, true, s.to_string()),
                    _ => (false, true, w.clone()),
                };
                let (from, n) = match self.target(&s)? {
                    crate::origin::Target::Mem(a, n) => (a, n),
                    _ => {
                        return Err(format!(
                            "{w:?}: only memory can be watched, for example x:0x404000:4. For a register use --when"
                        ))
                    }
                };
                u.watch.push(Watch { from, to: from.saturating_add(n), read, write })
            }
        }
        Ok((u, wanted))
    }

    fn from_now(&self, w: &str) -> Option<u64> {
        let w = w.strip_prefix("now")?.replace(',', "");
        let now = self.cur.at;
        match w.split_at_checked(1) {
            None => Some(now),
            Some(("-", n)) => Some(now.saturating_sub(expr::number(n)?)),
            Some(("+", n)) => Some(now.saturating_add(expr::number(n)?)),
            _ => None,
        }
    }

    /// The pages that new memory takes, if rules for devices are in the same ones.
    fn covers(&self, e: &Edit) -> Option<String> {
        let Edit::Map(at, len, prot) = e else { return None };
        if prot & pretend_os::bare::DEVICE != 0 {
            return None;
        }
        let end = at.saturating_add(*len);
        let hit = |r: &&Arc<crate::rules::Rule>| {
            r.kind == Kind::Device && r.range().is_some_and(|(a, n)| a < end && *at < a.saturating_add(n))
        };
        let rules: Vec<String> =
            self.rules.list.iter().filter(hit).map(|r| format!("{} ({})", r.doc, r.name)).collect();
        let what = format!("memory from {at:#x} to {:#x}, it comes in pages of 4096 bytes", end - 1);
        match rules.is_empty() {
            true => None,
            false => Some(format!(
                "{what}. It hides the rules for devices there: {}. Registers(ADDRESS, SIZE) in a rule keeps values without that",
                rules.join(", ")
            )),
        }
    }

    pub fn cmd_run(&mut self, a: &Value) -> Res<Reply> {
        let mut at = match a["at"].as_str() {
            Some(m) => self.moment(m)?,
            None => self.cur,
        };
        self.goto(at)?;
        let limits = self.limits.clone();
        if let Some(t) = a["time"].as_f64() {
            self.limits.time = std::time::Duration::from_secs_f64(t.clamp(0.01, 86400.0));
            self.limits.count = u64::MAX
        }
        let a = &sorted_words(a);
        let r = if until_words(a).iter().any(|w| w == "unpacked") && !self.notes.contains_key("unpacked") {
            self.run_unpacked(a, &mut at)
        } else {
            self.run_with(a, &mut at)
        };
        self.limits = limits;
        r
    }

    /// Runs until the original program of a packed file starts. That it was the start only shows later, so the run goes
    /// on for a while and the session returns to that moment.
    fn run_unpacked(&mut self, a: &Value, at: &mut Moment) -> Res<Reply> {
        const PART: u64 = 200_000_000;
        let (from, t0) = (at.at, std::time::Instant::now());
        let mut one = a.clone();
        (one["until"], one["count"]) = (Value::Null, format!("+{PART}").into());
        let mut r = self.run_with(&one, at)?;
        let mut last = None;
        loop {
            let start = self.unpacked_first(self.cur.branch)?.filter(|s| s.at.at >= from);
            let going = r.data["state"] == "reached" && t0.elapsed() < self.limits.time;
            let sure = start.as_ref().is_some_and(|s| s.sure && s.done);
            if let Some(s) = start.filter(|s| !going || sure && last == Some(s.at.at)) {
                let m = Moment { at: s.at.at, ..self.cur };
                let old = self.line.branch(m.branch).tip();
                self.goto(m)?;
                self.cur = m;
                let mut r =
                    self.report(&Halt::Reached(crate::timeline::Hit::Addr(s.pc)), from, u64::MAX, [u64::MAX; 2]);
                r.head = format!("unpacked   {}", r.head.trim_start_matches("reached").trim_start());
                let f = self.made_code(m.branch)?;
                self.made_lines(&f, 0).into_iter().for_each(|l| _ = r.line(l));
                r.put("unpacked", self.made_json(&f));
                r.line(format!("the run already went on to {}, --at end continues there", self.name(old)));
                r.next(format!(
                    "pretend look {} dump:{} --save FILE   the unpacked program as a file",
                    self.id, s.name
                ));
                r.next(format!("pretend trace {} report --from unpacked", self.id));
                return Ok(r);
            }
            if !going {
                r.head = format!("NEVER REACHED: unpacked   {}", r.head);
                r.put("never_reached", true);
                r.line(self.not_unpacked(self.cur.branch));
                return Ok(r);
            }
            last = self.unpacked_first(self.cur.branch)?.map(|s| s.at.at);
            let next = Until { count: Some(self.cur.at + PART), ..Default::default() };
            let logged = self.m.sys.log.len();
            let out = [self.m.sys.world.out[0].len(), self.m.sys.world.out[1].len()];
            let h = self.run(self.cur, &next, vec![])?;
            r = self.report(&h, from, logged, out)
        }
    }

    /// Runs the program after each user action but the last until it waits again, so that
    /// `click:Delete click:Yes` finds the dialog that the first click opens. Returns what is left to
    /// do, and whether a new branch began.
    fn act_by_act(&mut self, a: &Value, at: &mut Moment) -> Res<(Value, bool, Option<(Halt, Vec<String>)>)> {
        let words = sets(&a["set"]);
        let is_act = |s: &String| panes::act_words(s).is_some();
        let waits =
            |s: &mut Self| s.m.sys.ended.is_none() && pretend_os::windows::screen::waits_for_user(&mut s.m).is_some();
        if words.iter().filter(|s| is_act(s)).count() < 2 || !waits(self) {
            return Ok((a.clone(), false, None));
        }
        let last = words.iter().rposition(is_act).unwrap();
        let (mut some, mut new) = (vec![], false);
        for (i, s) in words[..last].iter().enumerate() {
            some.push(s.clone());
            if !is_act(s) {
                continue;
            }
            let before = |e: String| if i == 0 { e } else { format!("{e} (everything before {s} was done)") };
            let mut one = if some.len() == i + 1 { a.clone() } else { json!({}) };
            one["set"] = std::mem::take(&mut some).into();
            let (edits, what) = self.changes(&one).map_err(before)?;
            new |= *at != self.line.branch(at.branch).tip();
            *at = self.edit(*at, edits, what)?;
            let (u, wanted) = self.until(a, *at)?;
            let h = self.run(*at, &u, wanted)?;
            *at = self.cur;
            if !matches!(h, Halt::Stuck(_)) {
                return Ok((json!({}), new, Some((h, words[i + 1..].to_vec()))));
            }
        }
        let mut rest = a.clone();
        for k in ["stdin", "files", "guess"] {
            rest[k] = Value::Null
        }
        rest["set"] = [some, words[last..].to_vec()].concat().into();
        Ok((rest, new, None))
    }

    /// For a library: the call with which its starter ends the process. The library is loaded there and
    /// has not been told yet that the process ends.
    pub(crate) fn ready_place(&mut self) -> Option<u64> {
        let host = self.modules().into_iter().find(|m| m.name.eq_ignore_ascii_case(crate::open::HOST))?;
        let head = expr::peek_n(&mut self.m.cpu, host.base + 0x3c, 4)?;
        let entry = expr::peek_n(&mut self.m.cpu, host.base + head + 0x28, 4)?;
        Some(host.base + entry - crate::open::HOST_EXIT)
    }

    fn run_with(&mut self, a: &Value, at: &mut Moment) -> Res<Reply> {
        self.until(a, *at)?;
        let mut a = a.clone();
        let mut ready = false;
        if ["until", "when", "event", "hit", "count"].iter().all(|k| a[*k].is_null()) {
            self.goto(*at)?;
            if let Some(place) = self.ready_place() {
                ready = self.arrival(at.branch, place, 1)?.is_none_or(|m| m.at > at.at);
                self.goto(*at)?;
                if ready {
                    a["until"] = json!([format!("{place:#x}")])
                }
            }
        }
        if a["until"].is_string() || a["until"].is_array() {
            let words = until_words(&a)
                .into_iter()
                .map(|w| self.from_now(&w).map_or(w, |n| self.name(Moment { at: n, ..*at })));
            a["until"] = words.collect::<Vec<String>>().into()
        }
        let (a, back) = (&a, self.cur);
        let start = (at.at, self.m.sys.log.len(), [self.m.sys.world.out[0].len(), self.m.sys.world.out[1].len()]);
        let (a, begun, stopped) = self.act_by_act(a, at)?;
        let a = &a;
        if let Some((h, left)) = stopped {
            let mut r = self.report(&h, start.0, start.1, start.2);
            r.line(format!("not done: {}", left.join(" ")));
            return Ok(r);
        }
        let port = sets(&a["set"]).iter().find_map(|s| {
            let port = s.trim_start().strip_prefix("call:")?.split(['=', ' ']).next()?;
            port.parse::<u16>().ok()
        });
        let silent = self.m.sys.ended.is_none() && pretend_os::net::listening(&self.m).is_empty();
        if let Some(port) = port.filter(|_| silent) {
            // the program first has to get as far as opening the port
            let h = self.run(*at, &Until::default(), vec![])?;
            let open = pretend_os::net::listening(&self.m);
            if self.cur != *at && !open.contains(&port) {
                let mut r = self.report(&h, start.0, start.1, start.2);
                let no = pretend_os::net::no_listener(port, open);
                r.line(format!("not done: {}. {no}", sets(&a["set"]).join(" ")));
                return Ok(r);
            }
            *at = self.cur
        }
        let (edits, what) = self.changes(a).map_err(|e| {
            if at.at > start.0 {
                format!("{e} (everything before it was done, the session is at {})", self.name(*at))
            } else {
                e
            }
        })?;
        let tip = self.line.branch(at.branch).tip();
        let mut new = begun;
        let mapped: Vec<String> = edits.iter().filter_map(|e| self.covers(e)).collect();
        if !edits.is_empty() {
            new |= *at != tip;
            *at = self.edit(*at, edits, what)?
        } else if *at != tip && self.line.branch(at.branch).rules != self.rules.version && a["at"].is_string() {
            new = true;
            *at = self.edit(
                *at,
                vec![Edit::Remark("the rules taught in the meantime apply from here".into())],
                "with rules taught later".into(),
            )?
        }
        if self.m.sys.ended.is_none() || at.at < tip.at {
            let n = self.rules.version;
            if let Some(b) = self.line.branches.get_mut(&at.branch).filter(|b| b.end == at.at) {
                b.rules = n
            }
        }
        let (u, wanted) = self.until(a, *at).inspect_err(|_| {
            if new && !begun {
                self.line.branches.remove(&at.branch);
                (self.cur, self.here) = (back, None)
            }
        })?;
        self.goto(*at)?;
        let (logged, out) = if start.0 < at.at && !begun {
            (start.1, start.2)
        } else {
            (self.m.sys.log.len(), [self.m.sys.world.out[0].len(), self.m.sys.world.out[1].len()])
        };
        lock(&self.rules.said).clear();
        let names = wanted.clone();
        let mut h = self.run(*at, &u, wanted)?;
        let mut found = None;
        if names.iter().any(|n| n == "main")
            && !matches!(h, Halt::Reached(_))
            && self.names.find(&mut self.m, "main").is_none()
        {
            let first = self.main_at(at.branch)?.filter(|f| f.0.at >= at.at);
            if let Some((_, place)) = first {
                let (u, wanted) = self.until(a, *at)?;
                self.goto(*at)?;
                h = self.run(*at, &u, wanted)?;
                found = Some(place)
            }
        }
        let made = self.made_code(self.cur.branch).ok();
        let mut interpreter = None;
        if matches!(h, Halt::Ended) && self.may_interpret() {
            let (from, end) = (self.begins(at.branch)?, self.cur);
            interpreter = self.glimpse(from, end).map(|p| self.show_addr(p));
            self.goto(end)?
        }
        let mut r = self.report(&h, at.at, logged, out);
        mapped.into_iter().for_each(|l| _ = r.line(l));
        if ready && matches!(h, Halt::Reached(_)) {
            r.head = format!("ready   the library is loaded and its functions can be called   {}", self.full(self.cur));
            r.next = vec![
                format!("pretend call {} NAME ARGUMENTS", self.id),
                format!("pretend look {} names", self.id),
                format!("pretend run {} goes on to the end of the process", self.id),
            ];
        }
        if let Some(f) = made.filter(|f| f.parts.iter().any(|p| p.first.at >= at.at)) {
            self.made_lines(&f, at.at).into_iter().for_each(|l| _ = r.line(l));
            r.put("unpacked", self.made_json(&f));
            if let Some(name) = f.best() {
                r.next.insert(
                    0,
                    format!("pretend look {} dump:{name} --save FILE   the unpacked code as a file", self.id),
                );
                r.next.insert(1, format!("pretend look {} modules   where the new code was stored", self.id));
                r.next.truncate(3)
            }
        }
        if let Some(place) = interpreter {
            r.next(format!("pretend trace {} machine   {place} is part of an interpreter", self.id));
        }
        let came = self.line.made(self.cur);
        for (_, e) in came.iter().filter(|x| x.0 >= at.at) {
            if let crate::managed::Event::File(f) = e {
                r.line(format!(
                    "library   {} was loaded from memory, {} at {:#x}. pretend look {} names lists its methods",
                    f.meta.file(),
                    some(f.size, "byte"),
                    f.base,
                    self.id
                ));
            }
        }
        let thrown = |x: &&(u64, crate::managed::Event)| {
            x.0 >= at.at && matches!(x.1, crate::managed::Event::Raised { code: 0xe043_4352 | 0xe043_4f4d })
        };
        let thrown: Vec<u64> = came.iter().filter(thrown).map(|x| x.0).collect();
        if !thrown.is_empty() {
            self.tell_thrown(&mut r, at.branch, &thrown)?
        }
        if let Some(p) = found {
            r.line(format!(
                "main has no name in this file. It is at {p:#x}, judging by how the start-up code calls it"
            ));
        }
        let goal =
            !(u.addrs.is_empty() && u.cond.is_none() && u.event.is_none() && u.watch.is_empty() && names.is_empty());
        let missed = goal && !matches!(h, Halt::Reached(_));
        if missed && matches!(h, Halt::Ended | Halt::Stuck(_) | Halt::Count) {
            let mut wanted: Vec<String> = match &a["until"] {
                Value::Array(l) => l.iter().map(|x| x.as_str().map_or(x.to_string(), String::from)).collect(),
                Value::Null => vec![],
                x => vec![x.as_str().map_or(x.to_string(), String::from)],
            };
            for w in &mut wanted {
                let n = self
                    .addr(w)
                    .ok()
                    .filter(|_| !w.contains(['!', '+']) && !w.starts_with("0x"))
                    .map(|at| self.func_name(at));
                if let Some(n) = n.filter(|n| n.ends_with(&format!("!{w}"))) {
                    *w = n
                }
            }
            if matches!(h, Halt::Count) {
                // a moment in `until` is the end of the run and was reached
                wanted.retain(|w| !is_moment(w) && self.from_now(w).is_none())
            }
            wanted.extend(["when", "event", "watch"].iter().filter_map(|k| a[*k].as_str().map(|v| format!("{k} {v}"))));
            let often = a["hit"].as_u64().filter(|n| *n > 1).map_or(String::new(), |n| format!(" for the {n}th time"));
            r.head = format!("NEVER REACHED{often}: {}   {}", short(&wanted.join(", ")), r.head);
            r.put("never_reached", true);
        }
        if new {
            let from = self.line.branch(at.branch).from.unwrap();
            // the changes that the branches before it began with are still there
            let (mut kept, mut up) = (vec![], Some(from));
            while let Some(f) = up.filter(|f| f.branch > 0) {
                let b = self.line.branch(f.branch);
                kept.push(b.what.clone());
                up = b.from
            }
            kept.reverse();
            kept.retain(|k| !k.is_empty());
            let kept = match kept.is_empty() {
                true => String::new(),
                false => format!(
                    ". It keeps the changes before: {}. --at main@0 starts without them",
                    short(&kept.join(", "))
                ),
            };
            r.line(format!(
                "this is the new branch {}, from {}{kept}",
                Session::branch_name(at.branch),
                self.name(from)
            ));
        }
        if !names.is_empty() && !matches!(h, Halt::Reached(_)) {
            let gone: Vec<String> = names.into_iter().filter(|n| self.names.find(&mut self.m, n).is_none()).collect();
            let (never, missing): (Vec<String>, Vec<String>) =
                gone.into_iter().partition(|n| !self.names.methods(&mut self.m, n).is_empty());
            for n in never {
                r.line(format!(
                    "{n} is a .NET method that was never compiled on its own. {}. pretend look {} il:{n} shows it",
                    crate::managed::INLINED,
                    self.id
                ));
            }
            if !missing.is_empty() {
                r.line(format!("no loaded module has a function {}", missing.join(", ")));
            }
        }
        let said = std::mem::take(&mut *lock(&self.rules.said));
        if !said.is_empty() {
            r.line(format!("your rules printed {}", text(said.trim_end().as_bytes(), 1000)));
        }
        if let Some(e) = a["expect"].as_str() {
            self.expect(e, &h, out[0], &mut r)?
        }
        if !a["show"].is_null() && missed && matches!(h, Halt::Ended) {
            r.line("nothing shown, the program ended without getting there");
        } else if !a["show"].is_null() {
            let items = json!({"what": a["show"], "at": self.name(self.cur)});
            let l = self.look(&items)?;
            r.lines.extend(l.lines);
            r.put("values", l.data["values"].clone());
        }
        r.cut(lines(a), "--lines with a higher number");
        Ok(r)
    }

    fn expect(&mut self, e: &str, h: &Halt, out: u64, r: &mut Reply) -> Res<()> {
        let e = e.trim();
        let (good, is) = match came_out(e, &self.m, h, out)? {
            Some(x) => x,
            None => {
                let s = match assign(e) {
                    Some((l, x)) if !x.starts_with('=') && !l.ends_with(['!', '<', '>']) => format!("{l}=={x}"),
                    _ => e.to_string(),
                };
                let x = self.expr(&s)?;
                let left = match &x {
                    Expr::Bin(_, l, _) => {
                        l.eval(&mut self.m).map_or("not readable".into(), |v| format!("it is {v:#x}"))
                    }
                    _ => String::new(),
                };
                (x.is_true(&mut self.m), left)
            }
        };
        r.put("expected", good);
        let old = std::mem::take(&mut r.head);
        if good {
            r.head = format!("as expected ({e})   {old}")
        } else {
            r.head = format!("NOT AS EXPECTED: {e}, {is}");
            r.lines.insert(0, old)
        }
        Ok(())
    }

    fn before_input(&mut self, at: Moment, u: &Until) -> Res<Option<Moment>> {
        let read = self.m.sys.world.input.pos;
        let Some((main, _)) = self.main_at(at.branch)?.filter(|m| m.0.at > at.at) else { return Ok(None) };
        if u.cond.is_some() || u.event.is_some() || !u.watch.is_empty() || u.count.is_some() {
            return Ok(None);
        }
        for a in &u.addrs {
            if self.search_from(at, *a)?.is_some_and(|m| m.at <= main.at) {
                return Ok(None);
            }
        }
        self.goto(main)?;
        Ok((self.m.sys.world.input.pos == read).then_some(main))
    }

    pub fn cmd_try(&mut self, a: &Value) -> Res<Reply> {
        let at = match a["at"].as_str() {
            Some(m) => self.moment(m)?,
            None => self.cur,
        };
        self.goto(at)?;
        let t0 = std::time::Instant::now();
        let mut dims: Vec<(String, Spot, Vec<Val>)> = vec![];
        if let Some(b) = blob(&a["stdin"]) {
            dims.push(("input".into(), Spot::Input, vec![Val::Bytes(b)]))
        }
        for f in a["files"].as_array().into_iter().flatten().filter(|f| crate::open::is_file(f)) {
            let p = f["path"].as_str().ok_or("a file without a path")?.to_string();
            crate::open::placed(&self.m.sys.world.files, &p)?;
            if !f["date"].is_null() {
                return Err(format!(
                    "try gives {p} no date. pretend run {} --files A=B@DATE --until +0 adds it before",
                    self.id
                ));
            }
            dims.push((format!("file:{p}"), Spot::File(p), vec![Val::Bytes(blob(f).unwrap_or_default())]))
        }
        if let Some(e) = a["each"].as_str() {
            let vals = a["values"].as_array().ok_or("each needs values")?;
            let mut v = vec![];
            for x in vals {
                v.push(match (x.as_u64(), x.as_i64(), blob(x)) {
                    (Some(n), ..) => Val::Num(n),
                    (_, Some(n), _) => Val::Num(n as u64),
                    (.., Some(b)) => Val::Bytes(b),
                    _ => return Err(format!("{x} is not a value")),
                })
            }
            dims.push((e.into(), self.spot(e)?, v))
        }
        let list = sets(&a["set"]);
        let mut add = |s: &mut Session, l: &str, r: &str| -> Res<()> {
            let spot = s.spot(l)?;
            let many = r.starts_with('{') || r.contains("..");
            let mut v = if let Some(n) = r.strip_prefix("random:") {
                at_random(n, dims.len() as u64)?
            } else if r == "none" && (l.starts_with("file:") || alone(l)) {
                vec![Val::Bytes(vec![])]
            } else if many {
                s.values(r)?
            } else {
                vec![s.value_for(&spot, r)?]
            };
            if matches!(spot, Spot::Input | Spot::Args(_) | Spot::Env(_)) {
                for x in &mut v {
                    if let Val::Num(n) = x {
                        *x = Val::Bytes(n.to_string().into_bytes())
                    }
                }
            }
            dims.push((l.into(), spot, v));
            Ok(())
        };
        for s in &list {
            let (l, r) = sides(s)?;
            add(self, l, r)?
        }
        if let Some(o) = a["order"].as_str() {
            add(self, "order", o)?
        }
        if let Some(o) = a["answer"].as_str() {
            match assign(o) {
                Some((n, v)) => add(self, &format!("answer:{n}"), v)?,
                None => add(self, "answer", o)?,
            }
        }
        if let Some(b) = blob(&a["net"]) {
            dims.push(("net".into(), self.spot("net")?, vec![Val::Bytes(b)]))
        }
        if dims.is_empty() {
            return Err("try needs something to vary, for example --set \"input[0]=0..255\" or --order 1..20".into());
        }
        if let Some(d) = dims.iter().find(|d| d.2.is_empty()) {
            return Err(format!("there is no value for {}", short(&d.0)));
        }
        if a["steps"].is_u64() {
            return self.lanes(at, &dims, a);
        }
        let total = dims.iter().try_fold(1usize, |n, d| n.checked_mul(d.2.len())).filter(|n| *n <= 1 << 22);
        let total = total.ok_or("more than 4 million variants, split them up")?;
        let named: Vec<String> =
            dims.iter().filter_map(|d| if let Spot::Answer(n) = &d.1 { Some(n.clone()) } else { None }).collect();
        if let Some(n) = named.first() {
            let State::Unknown(u) = &self.line.branch(at.branch).state else {
                return Err("--answer needs a moment where the run waits before a call. pretend run stops there if no rule handles it".into());
            };
            if self.line.branch(at.branch).end != at.at || !n.is_empty() && !u.name.eq_ignore_ascii_case(n) {
                return Err(format!("at {} the run is not waiting before {n}", self.name(at)));
            }
        }
        let (mut u, wanted) = self.until(a, at)?;
        if let Some(l) = a["limit"].as_u64() {
            u.count = Some(u.count.unwrap_or(u64::MAX).min(at.at.saturating_add(l)))
        }
        let mut places: Vec<u64> = vec![];
        for p in a["places"].as_str().map(split).unwrap_or_default() {
            places.push(self.place_of(&p)?)
        }
        if !places.is_empty() && (a["show"].is_null() || !a["hit"].is_null()) {
            return Err("--places shows the values of --show at every arrival: --places 0x401234,0x401250 --show \"al, ecx\". It does not go together with --hit".into());
        }
        let goal =
            !(u.addrs.is_empty() && u.cond.is_none() && u.event.is_none() && u.watch.is_empty() && wanted.is_empty());
        let only_input = dims.iter().all(|d| matches!(d.1, Spot::Input | Spot::InputAt(_)));
        let later = if only_input && a["limit"].is_null() { self.before_input(at, &u)? } else { None };
        let at = later.unwrap_or(at);
        self.goto(at)?;
        let asked = a["where"].as_str();
        let words = asked.filter(|w| matches!(came_out(w, &self.m, &Halt::Count, 0), Ok(Some(_)) | Err(_)));
        let cond = asked.filter(|_| words.is_none()).map(|w| self.expr(w)).transpose()?;
        let sides = match &cond {
            Some(e @ Expr::Bin(op, l, r)) if is_truth(e) && !matches!(op, expr::Op::And | expr::Op::Or) => {
                Some((l.clone(), r.clone()))
            }
            _ => None,
        };
        let show: Vec<String> = match &a["show"] {
            Value::String(s) => split(s),
            Value::Array(l) => l.iter().filter_map(|x| x.as_str()).flat_map(split).collect(),
            _ => vec![],
        };
        let printed = show.iter().any(|s| matches!(&s[..], "output" | "errors"));
        if let Some(s) = show.iter().find(|s| LOOKED.contains(&&s[..])) {
            return Err(format!(
                "{s} is an item of look, and --show of try takes expressions, s:ADDRESS, output and errors. Every variant is a branch: pretend look {} {s} --at t1",
                self.id
            ));
        }
        let (texts, show): (Vec<String>, Vec<String>) =
            show.into_iter().filter(|s| !matches!(&s[..], "output" | "errors")).partition(|s| s.starts_with("s:"));
        let texts: Vec<(String, TextAt)> =
            texts.into_iter().map(|s| Ok((s.clone(), self.text_at(&s[2..])?))).collect::<Res<_>>()?;
        let shown: Vec<Expr> =
            show.iter().map(|s| self.expr(s).map(|e| e.sized(self.m.cpu.regs.bits))).collect::<Res<_>>()?;
        let keep_all = a["keep"] == true || total <= 256;

        u.addrs.extend(&places);
        let base = Arc::new(self.m.snap());
        let (made, fresh, images) = (self.line.made(at), self.line.fresh(at), self.m.images.clone());
        let first = self.line.next;
        let next = AtomicUsize::new(0);
        let results: Mutex<Vec<Variant>> = Mutex::new(vec![]);
        let failed: Mutex<Option<String>> = Mutex::new(None);
        let next_id =
            first.checked_add(total as u32).ok_or("this session has too many branches, open the program again")?;
        let brake = self.brake.clone();
        let time = brake.within(self.limits.time);
        let mut limits = self.limits.clone();
        limits.snaps = 64 << 20;
        let (kept, bytes) = (AtomicUsize::new(0), AtomicU64::new(0));
        self.rules.wanted = wanted;
        self.rules.know_mains(&self.names);
        let workers = std::thread::available_parallelism()
            .map_or(4, |n| n.get().saturating_sub(2))
            .clamp(1, 12)
            .min(total.div_ceil(4));
        let taught = self.rules.version;
        let compiled = self.m.cpu.code.jit.is_some();
        let broken = Mutex::new(None);
        std::thread::scope(|s| {
            for _ in 0..workers {
                let mut rules: Rules = self.rules.clone();
                let (next, results, failed, brake, limits, base, dims, u, cond, shown) =
                    (&next, &results, &failed, &brake, &limits, &base, &dims, &u, &cond, &shown);
                let (texts, sides, places) = (&texts, &sides, &places);
                let (kept, bytes, made, fresh, images) = (&kept, &bytes, &made, &fresh, &images);
                let work = move || {
                    let mut m = machine(base, compiled, brake);
                    m.images = images.clone();
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        if i >= total || brake.on() || lock(failed).is_some() {
                            return;
                        }
                        let mut k = i;
                        let mut vals = vec![];
                        for d in dims.iter().rev() {
                            vals.push(&d.2[k % d.2.len()]);
                            k /= d.2.len()
                        }
                        vals.reverse();
                        m.restore(base);
                        let edits = edits(&mut m, dims.iter().zip(&vals).map(|(d, v)| (&d.1, Some(*v))));
                        let id = first + i as u32;
                        let mut b = Branch::new(id, Some(at), base.clone(), String::new());
                        b.rules = taught;
                        (b.made, b.fresh) = (made.clone(), fresh.clone());
                        let ok = edits.and_then(|e| record(&mut b, &mut m, e));
                        if let Err(e) = ok {
                            *lock(failed) = Some(e);
                            return;
                        }
                        m.cut();
                        let mut seen = vec![];
                        let h = loop {
                            let mut s = Search::new(u, limits, brake, &m);
                            let h = live(&mut b, &mut m, &mut s, &mut rules);
                            let place = places.iter().position(|p| *p == m.cpu.regs.at());
                            let Some(k) = place.filter(|_| matches!(h, Halt::Reached(_)) && seen.len() < MOST_SEEN)
                            else {
                                break h;
                            };
                            let v: Vec<Option<u64>> = shown.iter().map(|e| e.eval(&mut m)).collect();
                            let t: Vec<String> = texts
                                .iter()
                                .map(|(_, e)| e.at.eval(&mut m).map_or("?".into(), |p| e.read(&mut m, p)))
                                .collect();
                            seen.push((k, v, t))
                        };
                        let reached = matches!(h, Halt::Reached(_));
                        let fits = match (words, cond) {
                            (Some(w), _) => {
                                came_out(w, &m, &h, base.sys.world.out[0].len()).is_ok_and(|x| x.is_some_and(|x| x.0))
                            }
                            (_, Some(c)) => c.is_true(&mut m),
                            _ => true,
                        };
                        let hit = (reached || !goal) && fits;
                        let vals =
                            if places.is_empty() { shown.iter().map(|e| e.eval(&mut m)).collect() } else { vec![] };
                        let (mut state, sum) = outcome_sum(&h, &mut m, base, printed);
                        for (n, e) in texts.iter().filter(|_| places.is_empty()) {
                            let t = e.at.eval(&mut m).map_or("?".into(), |p| e.read(&mut m, p));
                            state += &format!("   {n} {t}")
                        }
                        let sides = sides.as_ref().map(|(l, r)| [l.eval(&mut m), r.eval(&mut m)]);
                        let mut v =
                            Variant { i, vals, state, sum, hit, reached, end: b.tip(), branch: None, sides, seen };
                        let room = kept.load(Ordering::Relaxed) < MOST_KEPT && bytes.load(Ordering::Relaxed) < 1 << 30;
                        if room && if asked.is_some() { hit } else { keep_all } {
                            kept.fetch_add(1, Ordering::Relaxed);
                            bytes.fetch_add(b.bytes(), Ordering::Relaxed);
                            b.what = chosen(dims, i);
                            v.branch = Some(b)
                        }
                        lock(results).push(v)
                    }
                };
                let broken = &broken;
                s.spawn(move || {
                    if let Err(place) = crate::engine::safe(work) {
                        *lock(failed) = Some("stopped".into());
                        *lock(broken) = Some(place)
                    }
                });
            }
        });
        if let Some(place) = broken.into_inner().unwrap_or(None) {
            crate::engine::fail_at(place)
        }
        drop(time);
        if let Some(e) = lock(&failed).take() {
            return Err(e);
        }
        let mut v = std::mem::take(&mut *lock(&results));
        v.sort_by_key(|x| x.i);
        self.line.next = next_id;
        let done = v.len();
        let hits = v.iter().filter(|x| x.hit).count();
        let there = v.iter().filter(|x| x.reached).count() as u64;
        let mut head = match there {
            _ if !goal => String::new(),
            0 => ", NONE got there".into(),
            n if n == total as u64 => ", all got there".into(),
            n => format!(", {} got there", count(n)),
        };
        if asked.is_some() {
            head += &format!(", {}", some(hits as u64, "hit"))
        }
        let mut r = Reply::new(format!(
            "{} from {}{head}, {:.2} s",
            some(total as u64, "variant"),
            self.full(at),
            t0.elapsed().as_secs_f64()
        ));
        if later.is_some() {
            r.line("started in main, nothing had read the input before that");
        }
        if !show.is_empty() {
            r.line(format!("shown   {}", show.join("  |  ")));
        }
        if asked.is_some() && hits == 0 {
            for x in &mut v {
                let side = |v: Option<u64>| v.map_or("?".into(), |v| Val::Num(v).show());
                x.state += &x.sides.map_or(String::new(), |[l, r]| format!("   {} against {}", side(l), side(r)))
            }
        }

        if !places.is_empty() {
            let names: Vec<&String> = show.iter().chain(texts.iter().map(|t| &t.0)).collect();
            for x in v.iter().filter(|x| asked.is_none() || hits == 0 || x.hit) {
                let end = if x.branch.is_some() { self.name(x.end) } else { String::new() };
                r.line(format!("{}   {}   {end}", chosen(&dims, x.i), x.state).trim_end());
                for (k, p) in places.iter().enumerate() {
                    let own: Vec<_> = x.seen.iter().filter(|s| s.0 == k).collect();
                    if own.is_empty() {
                        r.line(format!("  {p:#x}  never reached"));
                    }
                    for (j, name) in names.iter().enumerate().filter(|_| !own.is_empty()) {
                        let one = |s: &(usize, Vec<Option<u64>>, Vec<String>)| match s.1.get(j) {
                            Some(v) => v.map_or("?".into(), |v| format!("{v:x}")),
                            None => s.2[j - s.1.len()].clone(),
                        };
                        let all: Vec<String> = own.iter().take(64).map(|s| one(s)).collect();
                        let more = if own.len() > 64 {
                            format!(" ... {} in all", count(own.len() as u64))
                        } else {
                            String::new()
                        };
                        r.line(format!("  {p:#x}  {name}: {}{more}", all.join(" ")));
                    }
                }
            }
        }

        type Group = (bool, Vec<Option<u64>>, String);
        let mut groups: BTreeMap<Group, BTreeMap<Option<u64>, Vec<usize>>> = BTreeMap::new();
        for (i, x) in v.iter().enumerate().filter(|_| places.is_empty()) {
            groups.entry((!x.hit, x.vals.clone(), x.state.clone())).or_default().entry(x.sum).or_default().push(i)
        }
        let mut list: Vec<(Group, Vec<usize>)> = vec![];
        for ((miss, vals, state), sums) in groups {
            let k = sums.len();
            if k > 4 {
                let mut all: Vec<usize> = sums.into_values().flatten().collect();
                all.sort();
                list.push((
                    (
                        miss,
                        vals,
                        format!(
                            "{state} ({} different outputs, the difference is not in what is shown)",
                            count(k as u64)
                        ),
                    ),
                    all,
                ));
                continue;
            }
            for (i, (sum, who)) in sums.into_iter().enumerate() {
                let note = match k {
                    1 if sum.is_some() && who.len() > 1 => " (all the same to the last byte)".into(),
                    1 => String::new(),
                    _ => format!(" (output {} of {k}, the difference is not in what is shown)", i + 1),
                };
                list.push(((miss, vals.clone(), state.clone() + &note), who))
            }
        }
        list.sort_by_key(|g| (g.0 .0, g.1.len()));
        if asked.is_some() && hits > 0 {
            list.retain(|g| !g.0 .0)
        }
        let bools: Vec<bool> = shown.iter().map(is_truth).collect();
        // --lines gives a long list of values in one line more room as well
        let wide = 160 * (lines(a) / 40).clamp(1, 100);
        for ((_, vals, state), who) in &list {
            let vals: Vec<String> = vals
                .iter()
                .zip(&bools)
                .map(|(v, b)| match v {
                    None => "?".into(),
                    Some(v) if *b => (*v != 0).to_string(),
                    Some(v) => Val::Num(*v).show(),
                })
                .collect();
            let vals = if vals.is_empty() { String::new() } else { format!("{}   ", vals.join("  |  ")) };
            let name = |i: usize| if v[i].branch.is_some() { self.name(v[i].end) } else { String::new() };
            if who.len() > 3 {
                let first = name(who[0]);
                let first = if first.is_empty() { first } else { format!("the first is {first}") };
                r.line(
                    format!(
                        "{} variants: {}   {vals}{state}   {first}",
                        count(who.len() as u64),
                        all_chosen(&dims, &who.iter().map(|i| v[*i].i).collect::<Vec<_>>(), wide)
                    )
                    .trim_end(),
                );
                continue;
            }
            for i in who {
                r.line(format!("{}   {vals}{state}   {}", chosen(&dims, v[*i].i), name(*i)).trim_end());
            }
        }
        let mut rows = vec![];
        let start = |id: u32| format!("{}@{}", Session::branch_name(id), count(at.at + 1));
        let (mut lost, mut plain_ones) = (0, 0);
        for x in v {
            lost += (asked.is_some() && x.hit && x.branch.is_none()) as u64;
            plain_ones += (asked.is_none() && x.branch.is_none()) as u64;
            if (asked.is_none() || x.hit) && rows.len() < 100_000 {
                let id = first + x.i as u32;
                let what = chosen(&dims, x.i);
                let val = if dims.len() == 1 { dims[0].2[x.i].json() } else { json!(what) };
                rows.push(json!({"value": val, "what": what, "shown": x.vals, "state": x.state, "hit": x.hit, "at": self.name(x.end), "start": start(id), "kept": x.branch.is_some(), "arrivals": x.seen.iter().map(|s| json!({"pc": places[s.0], "shown": s.1, "texts": s.2})).collect::<Vec<_>>()}))
            }
            if let Some(b) = x.branch {
                self.line.branches.insert(b.id, b);
            }
        }
        if done < total {
            r.gaps.push(format!("{} not tried, the limit was reached", some((total - done) as u64, "variant")))
        }
        if lost > 0 {
            r.gaps.push(format!("{} not kept as branches. Try a single value to inspect it", some(lost, "hit")))
        }
        if plain_ones > 0 {
            let how = if keep_all {
                "they used too much memory"
            } else {
                "of more than 256 only the hits of --where are kept"
            };
            r.gaps.push(format!(
                "{} not kept as branches, {how}. Try a single value to inspect it",
                some(plain_ones, "variant")
            ))
        }
        r.sure = if done == total { "all values tried".into() } else { "only some values were tried".into() };
        r.put("total", total).put("done", done).put("hits", hits).put("rows", rows);
        let most = if places.is_empty() || a["lines"].is_u64() { lines(a) } else { 200 };
        r.cut(most, "--lines, or --where CONDITION");
        while self.line.branches.len() > 20_000 {
            let k = *self.line.branches.keys().nth(1).unwrap();
            if self.line.branches.values().any(|b| b.from.is_some_and(|f| f.branch == k)) || k == self.cur.branch {
                break;
            }
            self.line.branches.remove(&k);
        }
        Ok(r)
    }

    /// The thread that runs a function when all of them wait: the one with the windows, otherwise
    /// the first one. Code of the kernel only runs in a thread that has its rights.
    fn caller(&self, kernel: bool) -> u32 {
        let pid = self.m.pid();
        let mut waiting = self.m.sys.threads.iter().filter(|t| !t.dead && t.wait.is_some() && t.id != self.m.tid());
        if let Some(t) = waiting.find(|t| kernel && t.regs.mode & KERNEL != 0) {
            return t.id;
        }
        let mut own = self.m.sys.threads.iter().filter(|t| !t.dead && t.pid == pid);
        let windows = own.clone().find(|t| t.wait.as_ref().is_some_and(|w| w.on.starts_with("a message")));
        windows.or_else(|| own.next()).map_or(self.m.tid(), |t| t.id)
    }

    pub fn cmd_call(&mut self, a: &Value) -> Res<Reply> {
        let func = a["function"].as_str().ok_or("call needs a function: a name or an address")?.to_string();
        let chain = self
            .called
            .filter(|c| a["at"].is_null() && c.0 == self.cur && self.line.branches.contains_key(&c.1.branch));
        let mut at = match (a["at"].as_str(), &chain) {
            (Some(m), _) => self.moment(m)?,
            (_, Some(c)) => c.1,
            _ => self.cur,
        };
        self.goto(at)?;
        let mut moved = None;
        if chain.is_none() && matches!(a["at"].as_str(), None | Some("now")) {
            let ended = self.m.sys.ended.is_some();
            if ended || self.addr(&func).is_err() {
                moved = Some(if ended {
                    format!("the program has ended at {}", self.name(at))
                } else {
                    format!("{func} is not loaded at {}", self.name(at))
                });
                at = self.set_up(&func, at)?;
                self.goto(at)?
            }
        }
        let addr = self.addr(&func)?;
        let way = self.way_of_code(addr);
        let addr = self.m.cpu.regs.arch.code_at(addr);
        // a 64-bit PowerPC function is called from outside at the entry that sets up its data
        // pointer
        let door =
            if self.m.cpu.regs.arch == Arch::Ppc { self.addr(&format!("{func}.far")).unwrap_or(addr) } else { addr };
        let args: Vec<Value> = a["args"].as_array().cloned().unwrap_or_default();
        let mut lists: Vec<Vec<Arg>> = vec![];
        for x in &args {
            lists.push(match x {
                Value::Number(n) => vec![Arg::Val(match n.as_u64().or(n.as_i64().map(|i| i as u64)) {
                    Some(n) => Val::Num(n),
                    None => Val::Real(n.as_f64().ok_or("this number is too big")?, 8),
                })],
                Value::String(s) if s.starts_with("buf:") => vec![Arg::Buf(self.addr(&s[4..]).and_then(|n| {
                    let good = n <= 64 << 20;
                    good.then_some(n).ok_or(format!("a buffer of {} bytes is too big, the limit is 64 MB", count(n)))
                })?)],
                Value::String(s) if s.starts_with("fields:") => vec![fields(&s[7..])?],
                Value::String(s) => self.values(&as_path(s))?.into_iter().map(Arg::Val).collect(),
                x => vec![Arg::Val(Val::Bytes(blob(x).ok_or(format!("{x} is not an argument"))?))],
            })
        }
        let total = lists.iter().try_fold(1usize, |n, l| n.checked_mul(l.len())).filter(|n| *n <= 1 << 20);
        let total = total.ok_or("more than a million calls")?;
        let same = a["same_as"].as_str().map(String::from);
        let random = a["random"].as_u64();
        if random.is_some_and(|n| n == 0 || n > 1 << 20) {
            return Err("--random takes the number of calls, up to a million".into());
        }
        let total = random.map_or(total, |n| n as usize);
        let mut dice = Dice(a["seed"].as_u64().unwrap_or(1).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let big = self.m.cpu.regs.big();
        if total > 1 && same.is_none() && total > 10_000 {
            return Err("more than 10,000 calls require --same-as".into());
        }
        let limit = a["limit"].as_u64().unwrap_or(1_000_000_000);
        let base = self.m.snap();
        let room = 0x1000 + lists.iter().map(|l| l.iter().map(|x| x.room()).max().unwrap_or(0)).sum::<u64>();
        if room > 256 << 20 {
            return Err("the arguments need more than 256 MB".into());
        }
        let kernel = addr >> 63 != 0 && self.m.cpu.regs.mode & KERNEL == 0;
        let free = (kernel || self.m.thread().wait.is_some() || self.front().is_some()).then(|| self.caller(kernel));
        let bits = if free.is_some() { self.names.bits(&mut self.m) } else { self.m.cpu.regs.bits };
        let top = if bits == 64 { 0x7000_0000_0000 } else { 0x7000_0000 };
        let mut m = machine(&base, self.m.cpu.code.jit.is_some(), &self.brake);
        m.images = self.m.images.clone();
        // the thread may belong to another process
        if let Some(t) = free {
            crate::timeline::change(&mut m, &Edit::Free(t))?
        }
        let own_sp = m.cpu.regs.sp();
        let page = m.cpu.mem.find_free(0x1000_0000, top, room.next_multiple_of(0x1000), 0x10000);
        let page = page.ok_or("no room for the arguments")?;
        let mut rules = self.rules.clone();
        let (set, _) = self.changes(&json!({"set": a["set"]}))?;
        self.goto(at)?;
        let time = self.brake.within(self.limits.time);
        let mut left = 64 << 20;
        let name = self.func_name(addr);
        let mut rows = vec![];
        let (mut bad, mut n) = (vec![], 0u64);
        let soft = self.soft_floats(addr);
        let sizes: Vec<u8> =
            lists.iter().filter_map(|l| if let Arg::Val(Val::Real(_, n)) = l[0] { Some(n) } else { None }).collect();
        let (mut last, mut cleaned, mut misread) = (None, 0, None);
        for i in 0..total {
            if i > 0 && self.brake.on() {
                break;
            }
            let mut k = i;
            let mut vals: Vec<Arg> = vec![];
            for l in lists.iter().rev() {
                let n = if random.is_some() { dice.within(0, l.len() as u64 - 1) as usize } else { k % l.len() };
                vals.push(match &l[n] {
                    Arg::Fields(f) => Arg::Val(Val::Bytes(dice.bytes(f, big))),
                    x => x.clone(),
                });
                k /= l.len()
            }
            vals.reverse();
            m.restore(&base);
            if let Some(t) = free {
                crate::timeline::change(&mut m, &Edit::Free(t))?
            }
            let (mut edits, places) =
                arrange(&m, door | way, page, room, &vals.iter().collect::<Vec<_>>(), soft, chain.map(|c| c.2))?;
            edits.splice(0..0, set.iter().cloned());
            if let Some(t) = free {
                edits.insert(0, Edit::Free(t))
            }
            let mut b = Branch::new(self.line.next, Some(at), Arc::new(base.clone()), format!("call of {name}"));
            (b.rules, b.fresh) = (self.rules.version, self.line.fresh(at));
            record(&mut b, &mut m, edits)?;
            m.cut();
            let start = m.cpu.icount;
            let (entry, logged) = (m.cpu.regs.sp(), m.sys.log.len());
            let before = reals::result(&m.cpu, soft);
            let u = Until { addrs: [page].into(), count: Some(start.saturating_add(limit)), ..Default::default() };
            let mut s = Search::new(&u, &self.limits, &self.brake, &m);
            let h = live(&mut b, &mut m, &mut s, &mut rules);
            let back = matches!(h, Halt::Reached(_));
            let ret = m.cpu.regs.result();
            // a floating point result has its own register; without such an argument it only counts
            // if the function wrote it
            let now = reals::result(&m.cpu, soft);
            let c = &m.cpu.regs;
            let new = now
                .as_ref()
                .filter(|_| now != before)
                .and_then(|(name, v)| Some((reals::told(c, *v, &sizes)?, format!(" in {name}"))));
            let found = new.or_else(|| Some((reals::in_two(c, soft, &sizes)?, String::new())));
            let also = found.as_ref().map_or(String::new(), |((x, n), at)| format!(" or {}{at}", reals::show(*x, *n)));
            let real = found
                .map(|f| f.0)
                .or_else(|| now.filter(|_| !sizes.is_empty()).and_then(|(_, v)| reals::told(c, v, &sizes)));
            n += 1;
            let mut bufs = vec![];
            for (j, (p, old)) in places.iter().enumerate() {
                if let Some(p) = p {
                    let mut now = vec![0; old.len()];
                    m.cpu.peek(*p, &mut now);
                    bufs.push((j, now != *old, now))
                }
            }
            let show: Vec<String> = vals.iter().map(|v| v.show()).collect();
            if let Some(f) = &same {
                let args = vals
                    .iter()
                    .filter_map(|v| match v {
                        Arg::Val(Val::Num(n)) => Some(json!(n)),
                        Arg::Val(Val::Real(x, _)) => Some(json!(x)),
                        Arg::Val(Val::Bytes(b)) => Some(json!(format!("h:{}", plain(b)))),
                        Arg::Buf(_) | Arg::Fields(_) => None,
                    })
                    .collect();
                let want = self.rules.function(f, args)?;
                let parts = want.as_array().cloned().unwrap_or(vec![want.clone()]);
                let ok = back
                    && parts.iter().all(|want| match want {
                        Value::Number(w) if w.is_f64() => {
                            real.is_some_and(|(x, n)| reals::bits(w.as_f64().unwrap(), n) == reals::bits(x, n))
                        }
                        Value::Number(w) => {
                            let w = w.as_u64().or(w.as_i64().map(|x| x as u64)).unwrap_or(0);
                            // most functions return 32 bits and leave the upper half undefined
                            w == ret
                                || (w <= u32::MAX as u64 || (w as i64) < 0 && w as i64 >= i32::MIN as i64)
                                    && w as u32 == ret as u32
                        }
                        Value::Bool(w) => *w == (ret as u8 != 0),
                        Value::String(s) => {
                            let w = s.strip_prefix("h:").and_then(unhex).unwrap_or(s.as_bytes().to_vec());
                            bufs.iter().any(|(_, _, b)| b.starts_with(&w))
                        }
                        Value::Null => true,
                        _ => false,
                    });
                if !ok {
                    if bad.len() < 1000 {
                        bad.push((
                            show.join(", "),
                            if back {
                                real.map_or(format!("{ret:#x}"), |(x, n)| reals::show(x, n))
                            } else {
                                format!(
                                    "{} after {}",
                                    outcome(&h, &mut m, &base, false),
                                    some(m.cpu.icount - start, "instruction")
                                )
                            },
                            want.to_string(),
                        ))
                    }
                    if bad.len() == 1 {
                        last = Some((b, h, start))
                    }
                }
                continue;
            }
            let mut changed: Vec<Value> = vec![];
            for (j, _, b) in bufs.iter().filter(|b| b.1) {
                let b = &b[..b.len().min(left)];
                left -= b.len();
                let mut x = json!({"arg": j, "bytes": plain(b)});
                if matches!(b.len(), 1 | 2 | 4 | 8) {
                    x["number"] = m.cpu.regs.number(b).into()
                }
                if let Some((v, _)) = reals::all_in(b, m.cpu.regs.big()) {
                    x["floats"] = v.into()
                }
                changed.push(x)
            }
            if total > 1 {
                bufs.clear()
            }
            rows.push(Called {
                args: show.join(", "),
                back,
                ret,
                count: m.cpu.icount - start,
                bufs,
                changed,
                outcome: outcome(&h, &mut m, &base, false),
                real,
                also,
            });
            if total == 1 {
                if back && self.m.cpu.regs.bits == 32 && m.cpu.regs.arch == Arch::X86 {
                    cleaned = m.cpu.regs.sp().wrapping_sub(entry + 4) as u32 / 4
                }
                misread = vals.iter().position(|v| read_as_wide(v, &m, logged));
            }
            last = Some((b, h, start))
        }
        drop(time);
        let mut r;
        if let Some(f) = &same {
            r = Reply::new(if bad.is_empty() {
                format!("{name} and {f} agree in all {}", some(n, "case"))
            } else {
                format!("{name} and {f} DIFFER in {} of {}", count(bad.len() as u64), some(n, "case"))
            });
            for (a, x, y) in bad.iter().take(8) {
                r.line(format!("({a})   program {x}   Python {y}"));
            }
            r.put("cases", n).put(
                "differences",
                bad.iter().map(|(a, x, y)| json!({"args": a, "program": x, "python": y})).collect::<Vec<_>>(),
            );
            r.sure = if (n as usize) < total {
                format!("only {} of {} cases, the time limit was reached", count(n), count(total as u64))
            } else {
                "every case was run in the program itself".into()
            };
        } else {
            let one = |m: &mut Machine, x: &Called| {
                let n = some(x.count, "instruction");
                if x.back {
                    format!("{name}({}) = {}{}   {n}", x.args, crate::origin::value_text(&mut m.cpu, x.ret), x.also)
                } else {
                    format!("{name}({}) did not return: {}, {n}", x.args, x.outcome)
                }
            };
            r = Reply::default();
            r.data = json!({});
            if rows.len() == 1 {
                r.head = one(&mut m, &rows[0]);
                for (j, ch, b) in &rows[0].bufs {
                    if *ch {
                        let c = &m.cpu.regs;
                        let number = Some(reals::beside(b, c.big()))
                            .filter(|t| !t.is_empty())
                            .or((matches!(b.len(), 2 | 4 | 8)).then(|| format!("   {:#x}", c.number(b))))
                            .unwrap_or_default();
                        r.line(format!(
                            "argument {j} now   {}   {}{number}",
                            hex(&b[..b.len().min(32)]),
                            crate::look::printable(&b[..b.len().min(32)])
                        ));
                    }
                }
                let out = [m.sys.world.out[0].len(), m.sys.world.out[1].len()];
                for (i, w) in ["printed", "error output"].iter().enumerate() {
                    let from = base.sys.world.out[i].len();
                    if out[i] > from {
                        let mut b = vec![0; (out[i] - from).min(300) as usize];
                        m.sys.world.out[i].read(from, &mut b);
                        r.line(format!("{w} {}", text(&b, 300)));
                    }
                }
            } else {
                r.head = format!("{} of {name}", some(rows.len() as u64, "call"));
                for x in &rows {
                    let l = one(&mut m, x);
                    r.line(l);
                }
            }
            if rows.len() < total {
                r.partly(format!("{} not done, the time limit was reached", some((total - rows.len()) as u64, "call")));
            }
            if let Some(k) = misread {
                r.line(format!(
                    "argument {k} was read as wide text, so it arrived as other characters. For text of 2 bytes per character write L\"...\""
                ));
            }
            if total == 1 {
                self.tell_parameters(addr, args.len(), cleaned as usize, &mut r)
            }
            let float = |x: &Called| x.real.map(|r| r.0);
            r.put("ret", rows[0].ret)
                .put("back", rows[0].back)
                .put("changed", rows[0].changed.clone())
                .put("float", float(&rows[0]));
            let row = |x: &Called| json!({"args": x.args, "back": x.back, "ret": x.ret, "float": float(x), "count": x.count, "changed": x.changed});
            r.put("rows", rows.iter().map(row).collect::<Vec<_>>());
        }
        if let Some(t) = moved {
            r.line(format!("called at {}, because {t}", self.name(at)));
        }
        let sp = chain.map_or(own_sp, |c| c.2);
        self.called = chain;
        if let ([one], None, None | Some("now")) = (&rows[..], &same, a["at"].as_str()) {
            let told =
                json!({"ret": one.ret, "float": one.real.map(|r| r.0), "back": one.back, "changed": one.changed});
            self.keep_call(a, addr, told)
        }
        if let Some((b, ..)) = last {
            let id = b.id;
            let m0 = b.tip();
            let mut then = chain.map_or(String::new(), |_| format!(", continues from {}", self.name(at)));
            if total == 1 && same.is_none() && rows[0].back {
                self.called = Some((self.cur, m0, sp));
                if chain.is_none() {
                    then += ". The next call continues from there, --at now starts over"
                }
            }
            self.line.branches.insert(id, b);
            self.line.next += 1;
            r.put("at", self.name(m0));
            r.line(format!("kept as {}{then}", self.name(m0)));
            r.next(format!(
                "pretend trace {} {} --at {}@{}",
                self.id,
                crate::origin::quoted(&func),
                Session::branch_name(id),
                count(at.at + 1)
            ));
        }
        r.cut(lines(a), "--lines");
        Ok(r)
    }

    /// Says how many parameters a function has if that is not the number of arguments given.
    fn tell_parameters(&mut self, addr: u64, given: usize, cleaned: usize, r: &mut Reply) {
        let on_stack = |n: usize| format!("it takes {} from the stack (stdcall)", some(n as u64, "parameter"));
        let text = if cleaned > 0 {
            r.put("parameters", cleaned as u64);
            (cleaned != given).then(|| on_stack(cleaned))
        } else if self.m.cpu.regs.arch == Arch::X86 {
            let (from, to) = self.function_around(addr);
            if from != addr {
                return;
            }
            let bits = self.names.bits_at(&mut self.m, addr);
            let windows = matches!(self.m.sys.os, Os::Windows(_));
            let body = crate::gates::Body::read(from, to, bits, windows, |at, b| self.m.cpu.peek(at, b));
            let p = crate::params::of_function(&body, bits, windows, self.m.sys.go);
            if p.count == 0 && p.at_least {
                return;
            }
            r.put("parameters", p.count as u64);
            let least = if p.at_least { "at least " } else { "" };
            let odd = p.count > given || p.count < given && !p.at_least;
            odd.then(|| format!("it reads {least}{}, judging by its code", some(p.count as u64, "parameter")))
        } else {
            None
        };
        if let Some(t) = text {
            r.line(format!("{t}, and {} given", if given == 1 { "1 was".into() } else { format!("{given} were") }));
        }
    }

    fn set_up(&mut self, func: &str, at: Moment) -> Res<Moment> {
        let raw = matches!(self.m.sys.os, pretend_os::Os::Raw(_));
        if self.m.cpu.icount == 0 && !raw && at == self.line.branch(at.branch).tip() {
            let cur = self.cur;
            let ran = self.cmd_run(&json!({"until": "main"})).or_else(|_| self.cmd_run(&json!({})));
            self.cur = cur;
            ran?;
        }
        let tip = self.line.branch(at.branch).tip();
        self.goto(tip)?;
        let ended = self.m.sys.ended.is_some();
        let last = Moment { at: tip.at.saturating_sub(ended as u64), ..tip };
        let loaded = match self.ready_place() {
            Some(p) => self.arrival(at.branch, p, 1)?,
            None => None,
        };
        let main = self.main_at(at.branch).ok().flatten().map(|m| m.0);
        let ends = ["first RtlExitUserProcess", "first exit"].map(|m| self.moment(m).ok());
        let mut no = String::new();
        for m in loaded.into_iter().chain(main).chain(ends.into_iter().flatten()).chain([last]) {
            self.goto(m)?;
            match self.addr(func) {
                // a library that was mapped by hand has a name before it is there
                Ok(a) if self.m.cpu.mem.region(a).is_none() && m != last => {}
                Ok(_) => return Ok(m),
                Err(e) => no = e,
            }
        }
        if !raw && !ended {
            no += &format!(
                ". It ran up to {}. For a library that is loaded later, use pretend run {} first",
                self.name(tip),
                self.id
            )
        }
        Err(no)
    }

    fn soft_floats(&mut self, at: u64) -> bool {
        let arch = self.m.cpu.regs.arch;
        if !matches!(arch, Arch::Arm | Arch::Riscv | Arch::Mips) {
            return false;
        }
        let there = self.modules().into_iter().find(|m| (m.base..m.base + m.size).contains(&at));
        let id = there.and_then(|m| self.m.sys.world.files.find(&m.path));
        let file = id.and_then(|id| self.m.file_whole(id));
        match file.and_then(|d| pretend_os::elf::Elf::parse(d).ok()) {
            Some(e) => match arch {
                Arch::Arm => e.flags & 0x400 == 0,
                Arch::Riscv => e.flags & 6 == 0,
                // PT_MIPS_ABIFLAGS, where 3 is soft float
                _ => e.segments.iter().any(|s| s.kind == 0x7000_0003 && e.data.get(s.off as usize + 7) == Some(&3)),
            },
            None if arch != Arch::Arm => false,
            None => self.m.sys.system.as_ref().is_none_or(|s| !s.floats()),
        }
    }

    fn taught(&mut self, a: &Value) -> Res<Reply> {
        let one = |all: &crate::rules::Rules, x: &crate::rules::Rule| {
            let from = if x.file() == crate::rules::NO_FILE { String::new() } else { format!(", from {}", x.file()) };
            let used = some(x.used.load(Ordering::Relaxed), "time");
            match x.kind {
                Kind::Simplify => format!("simplification {}{from}, {}", x.name, all.proof(x)),
                Kind::Pass => format!("pass {}{from}, used {used}", x.name),
                Kind::Path => format!("path {} for {}{from}, asked {used}", x.doc, x.name),
                _ => format!("{} for {}{from}, used {used}", x.doc, x.name),
            }
        };
        let mut r = if let Some(f) = a["forget"].as_str() {
            let gone = self.rules.forget(f);
            if gone.is_empty() && f != "all" {
                return Err(format!("there is no rule {:?}. pretend teach {} lists them", short(f), self.id));
            }
            let mut r = Reply::new(format!("{} forgotten", some(gone.len() as u64, "rule")));
            gone.iter().for_each(|x| {
                r.line(one(&self.rules, x));
            });
            r.line("What already ran with them stays as it is, a new branch runs without them.");
            r
        } else {
            let mut r = Reply::new(match self.rules.list.len() {
                0 => "no rules in this session".to_string(),
                n => some(n as u64, "rule"),
            });
            for x in &self.rules.list {
                r.line(one(&self.rules, x));
            }
            r
        };
        r.put(
            "rules",
            self.rules
                .list
                .iter()
                .map(|x| json!({"kind": format!("{:?}", x.kind).to_lowercase(), "name": x.name}))
                .collect::<Vec<_>>(),
        );
        Ok(r)
    }

    pub fn cmd_teach(&mut self, a: &Value) -> Res<Reply> {
        let (file, src) = match (a["source"].as_str(), blob(&a["file"])) {
            (Some(s), _) => (a["file"].as_str().unwrap_or("rules.py").to_string(), s.to_string()),
            (None, Some(b)) => {
                (a["file"]["name"].as_str().unwrap_or("rules.py").to_string(), String::from_utf8_lossy(&b).into_owned())
            }
            _ => return self.taught(a),
        };
        let new = self.rules.teach(&file, &src).map_err(|e| format!("{file} could not be loaded:\n{e}"))?;
        let mut r = Reply::new(match new.len() {
            0 => format!("{file} contains no rules, its functions can be used with pretend call ... --same-as"),
            n => format!("{} from {file}", some(n as u64, "rule")),
        });
        let main = |x: &Arc<crate::rules::Rule>| matches!(x.kind, Kind::Function | Kind::At) && x.name == "main";
        if new.iter().any(main) {
            self.seek_main(&json!({"at": "main"}))?
        }
        let tip = self.line.branch(self.cur.branch).tip();
        self.goto(tip)?;
        let at_end = self.m.sys.ended.is_some();
        for x in &new {
            let kind = match x.kind {
                Kind::Syscall => "system call",
                Kind::Function => "function",
                Kind::At => "address",
                Kind::Instruction => "instruction",
                Kind::Device => "device",
                Kind::Port => "port",
                Kind::Network => "network",
                Kind::Simplify => "simplification",
                Kind::Pass => "pass",
                Kind::Path => "path for",
            };
            let mut l = format!("{kind} {}", x.name);
            if x.kind == Kind::Simplify {
                l += &format!("   {}", self.rules.proof(x))
            }
            if matches!(x.kind, Kind::Function | Kind::At | Kind::Path) && x.name != crate::rules::ANY {
                match expr::number(&x.name).or_else(|| self.names.find(&mut self.m, &x.name)) {
                    Some(_) if expr::number(&x.name).is_some() => {
                        let at = expr::number(&x.name).unwrap();
                        let t = self.show_addr(at);
                        if let Some(n) = t.strip_prefix(&format!("{at:#x} ")) {
                            l += &format!("   {n}")
                        }
                    }
                    Some(at) => l += &format!("   at {at:#x}"),
                    None if x.name.contains('!') => l += "   (its module is not loaded yet)",
                    None if main(x) && tip.at == 0 => {
                        l += &format!("   not known before the program ran: pretend run {}, then teach again", self.id)
                    }
                    None => {
                        let like = self.names.like(&mut self.m, &x.name, 3);
                        l += &format!(
                            "   NOT FOUND in the loaded modules{}",
                            if like.is_empty() { String::new() } else { format!(", similar: {}", like.join(", ")) }
                        )
                    }
                }
            }
            if let Some((at, n)) = x.range().filter(|_| x.kind == Kind::Device) {
                let name = self.board.name(at).map_or(String::new(), |n| format!("   {n}"));
                let there = (at & !4095..at.saturating_add(n)).step_by(4096).take(4096).find(|p| {
                    let g = self.m.cpu.mem.region(*p);
                    g.is_some_and(|g| !matches!(g.back, pretend_core::mem::Back::Device(_)))
                });
                l += &name;
                if let Some(p) = there {
                    l += &format!(
                        "   NOT ASKED as long as memory is mapped at {p:#x}, rules only see addresses without memory"
                    )
                }
            }
            r.line(l);
        }
        let for_code =
            !new.is_empty() && new.iter().all(|x| matches!(x.kind, Kind::Simplify | Kind::Pass | Kind::Path));
        if for_code {
            r.line("They change recovered functions from now on. Functions that were recovered before are done again.");
            let last = self.clean.lifts.keys().next().map_or(String::new(), |a| format!(" {a:#x}"));
            r.next(format!("pretend lift {}{last}", self.id));
        } else if let State::Unknown(u) = &self.line.branch(tip.branch).state {
            let u = u.clone();
            if self.rules.fits(&u).is_some() {
                lock(&self.rules.said).clear();
                match self.rules.clone().try_on(&mut self.m, &u) {
                    Ok(None) => {
                        r.line(format!(
                            "tested on the pending {} {}: your rule returned PASS, there is still no answer",
                            u.kind, u.name
                        ));
                    }
                    Ok(Some(e)) => {
                        let arch = self.m.cpu.regs.arch;
                        r.line(format!("tested on the pending {} {}: {}", u.kind, u.name, edits_text(arch, &e)));
                        r.line("Nothing has changed yet, the run is still waiting.");
                        r.put("tried", edits_text(arch, &e));
                    }
                    Err(e) => {
                        r.head = format!("the rule for {} fails on the pending {}", u.name, u.kind);
                        r.lines.extend(e.lines().map(String::from));
                        r.put("failed", e);
                    }
                }
                let said = std::mem::take(&mut *lock(&self.rules.said));
                if !said.is_empty() {
                    r.line(format!("printed {}", text(said.trim_end().as_bytes(), 1000)));
                }
            } else if let Some(host) =
                u.note.split("@network(\"").nth(1).and_then(|h| h.split('"').next()).filter(|h| self.rules.plays(h))
            {
                r.line(format!("the run waits before the connection to {host}, which the rule now answers"));
            } else {
                r.line(format!("the run still waits before the {} {}, no rule matches it", u.kind, u.name));
            }
            r.next(format!("pretend run {}", self.id));
        } else if !new.is_empty() {
            let past = tip.at > 0;
            if past {
                r.line("What already ran stays as it is. The rules apply from now on, or in a new branch from an earlier moment.");
            }
            r.next(if past && at_end {
                format!("pretend run {} --at start", self.id)
            } else {
                format!("pretend run {}", self.id)
            });
        }
        self.here = None;
        r.put(
            "rules",
            new.iter()
                .map(|x| json!({"kind": format!("{:?}", x.kind).to_lowercase(), "name": x.name}))
                .collect::<Vec<_>>(),
        );
        r.put("functions", self.rules.sources.last().map_or(vec![], |s| s.functions.clone()));
        Ok(r)
    }

    pub fn cmd_note(&mut self, a: &Value) -> Res<Reply> {
        let (mut name, mut value) =
            (a["name"].as_str().map(|s| s.trim().to_string()), a["value"].as_str().map(|s| s.trim().to_string()));
        if value.is_none() {
            if let Some((l, x)) = name.clone().as_deref().and_then(assign) {
                (name, value) = (Some(l.into()), Some(x.into()))
            }
        }
        match (name, value.or(a["at"].as_str().map(|s| s.trim().to_string()))) {
            (Some(n), Some(v)) => {
                if n.is_empty()
                    || !n.chars().all(|c| c.is_alphanumeric() || c == '_')
                    || n.starts_with(|c: char| c.is_ascii_digit())
                {
                    return Err(format!("{:?} is not a valid name. Use letters, digits and _", short(&n)));
                }
                // keywords of moments and expressions take precedence, so the note could never be
                // used
                let word = matches!(
                    n.as_str(),
                    "now"
                        | "here"
                        | "start"
                        | "end"
                        | "tip"
                        | "main"
                        | "first"
                        | "last"
                        | "input"
                        | "stdin"
                        | "and"
                        | "or"
                        | "not"
                        | "none"
                );
                if word
                    || n.len() > 200
                    || n.strip_prefix('t').is_some_and(|x| x.parse::<u32>().is_ok())
                    || Expr::parse(&n, self.m.cpu.regs.arch, &|_| None).is_ok()
                {
                    return Err(format!("{} already has a different meaning, choose another name", short(&n)));
                }
                if v == "none" {
                    self.notes.remove(&n);
                    return Ok(Reply::new(format!("{n} removed")));
                }
                let word = v.split(' ').next().unwrap_or("");
                let is_moment = v.contains('@')
                    || matches!(word, "now" | "start" | "end" | "first" | "last")
                    || v.contains('#')
                    || v.starts_with("now")
                    || v.strip_prefix('t').is_some_and(|x| x.parse::<u32>().is_ok());
                let note = if in_quotes(&v).is_some() {
                    Note::Text(String::from_utf8_lossy(&unquote(in_quotes(&v).unwrap())?).into_owned())
                } else if is_moment {
                    Note::Moment(self.moment(&v)?)
                } else {
                    self.goto(self.cur)?;
                    match v.strip_prefix("x:").and_then(|v| v.rsplit_once(':')) {
                        Some((p, n)) => Note::Value(self.addr(p)?, Some(self.addr(n)?)),
                        None => Note::Value(
                            self.addr(&v).map_err(|e| {
                                format!("{e}. Moments look like first main or main@1,234, text needs quotes")
                            })?,
                            None,
                        ),
                    }
                };
                let t = self.note_text(&note);
                self.notes.insert(n.clone(), note);
                let mut r = Reply::new(format!("{n} = {t}"));
                r.put(&n, t);
                Ok(r)
            }
            (Some(n), None) => {
                let x = self.notes.get(&n).cloned().ok_or(format!("there is no note {n}"))?;
                let t = self.note_text(&x);
                Ok(Reply::new(format!("{n} = {t}")))
            }
            _ => {
                self.goto(self.cur)?;
                let mut r = Reply::new(format!("{}   {}, now at {}", self.id, self.what, self.name(self.cur)));
                for (n, x) in self.notes.clone() {
                    let t = self.note_text(&x);
                    r.line(format!("{n} = {t}"));
                }
                let guessed: Vec<_> =
                    self.m.sys.log.iter().filter(|e| e.what.sure() == Sure::Guessed).cloned().collect();
                if !guessed.is_empty() {
                    r.line(format!("{} up to now:", some(guessed.len() as u64, "guess")));
                    for e in guessed.iter().take(12) {
                        let l = crate::calls::line(e, &mut |a| format!("{a:#x}"));
                        r.line(format!(
                            "  {}@{}  {l}",
                            Session::branch_name(self.cur.branch),
                            count(e.at.saturating_sub(1))
                        ));
                    }
                }
                for x in &self.rules.list {
                    let n = x.used.load(Ordering::Relaxed);
                    r.line(format!("your rule {} for {}, used {}", x.doc, x.name, some(n, "time")));
                }
                let n = self.line.branches.len();
                if n > 1 {
                    r.line(format!(
                        "{}, pretend look {} branches lists them",
                        if n == 2 { "2 branches".to_string() } else { some(n as u64, "branch") },
                        self.id
                    ));
                }
                r.put("notes", self.notes.keys().cloned().collect::<Vec<_>>()).put("guesses", guessed.len());
                r.cut(lines(a), "--lines");
                Ok(r)
            }
        }
    }

    fn note_text(&self, n: &Note) -> String {
        match n {
            Note::Moment(m) => self.name(*m),
            Note::Value(a, Some(n)) => format!("x:{a:#x}:{n}"),
            Note::Value(a, None) => format!("{a:#x}"),
            Note::Text(t) => text(t.as_bytes(), 200),
        }
    }
}

struct Variant {
    reached: bool,
    i: usize,
    vals: Vec<Option<u64>>,
    state: String,
    sum: Option<u64>,
    hit: bool,
    end: Moment,
    branch: Option<Branch>,
    sides: Option<[Option<u64>; 2]>,
    /// Values at each arrival at one of `--places`, whose number comes first.
    seen: Vec<(usize, Vec<Option<u64>>, Vec<String>)>,
}

const MOST_SEEN: usize = 10_000;
const MOST_KEPT: usize = 10_000;

fn chosen(dims: &[(String, Spot, Vec<Val>)], i: usize) -> String {
    let mut k = i;
    let mut v = vec![];
    let differ = dims.iter().any(|d| d.2.len() > 1);
    for d in dims.iter().rev() {
        if !differ || d.2.len() > 1 {
            v.push(if panes::alone(&d.0) {
                d.0.clone()
            } else {
                format!("{}={}", d.0, shown_as(&d.0, &d.2[k % d.2.len()]))
            })
        }
        k /= d.2.len()
    }
    v.reverse();
    v.join(", ")
}

fn all_chosen(dims: &[(String, Spot, Vec<Val>)], who: &[usize], most: usize) -> String {
    let mut differ = dims.iter().filter(|d| d.2.len() > 1);
    let (mut t, list) = match (differ.next(), differ.next()) {
        (Some((name, _, vals)), None) => {
            let num = |i: usize| if let Val::Num(x) = vals[i] { Some(x) } else { None };
            let mut list = vec![];
            for g in who.chunk_by(|a, b| num(*a).is_some_and(|x| x.checked_add(1) == num(*b))) {
                let show = |i: usize| shown_as(name, &vals[i]);
                match g {
                    [a, _, .., b] => list.push(format!("{}-{}", show(*a), show(*b))),
                    g => list.extend(g.iter().map(|i| show(*i))),
                }
            }
            (format!("{name}="), list)
        }
        _ => (String::new(), who.iter().take(most / 8).map(|i| format!("({})", chosen(dims, *i))).collect()),
    };
    for (i, x) in list.iter().enumerate() {
        if i > 0 && t.len() + x.len() > most {
            return format!("{t} and {} more", list.len() - i);
        }
        t = t + if i > 0 { ", " } else { "" } + x
    }
    t
}

fn shown_as(name: &str, v: &Val) -> String {
    match v {
        Val::Num(n) if name == "order" => n.to_string(),
        v => v.show(),
    }
}

pub fn machine(s: &Snap, compiled: bool, brake: &Brake) -> Machine {
    let mut m = Machine::from_snap(s);
    m.cpu.code.jit = compiled.then(|| pretend_core::jit::Jit::new().ok()).flatten();
    m.cpu.ask = brake.flag();
    m
}

impl Session {
    pub fn ends(&mut self, at: Moment, edits: Vec<Edit>) -> Res<String> {
        self.goto(at)?;
        let base = Arc::new(self.m.snap());
        let brake = self.brake.clone();
        let _time = brake.within(self.limits.time);
        let mut m = machine(&base, self.m.cpu.code.jit.is_some(), &brake);
        let mut b = Branch::new(self.line.next, Some(at), base.clone(), String::new());
        (b.rules, b.made, b.fresh) = (self.rules.version, self.line.made(at), self.line.fresh(at));
        if !edits.is_empty() {
            record(&mut b, &mut m, edits)?
        }
        m.cut();
        let until = Until::default();
        let mut s = Search::new(&until, &self.limits, &brake, &m);
        let h = live(&mut b, &mut m, &mut s, &mut self.rules.clone());
        Ok(outcome(&h, &mut m, &base, true))
    }
}

/// Whether a run came out as described by words such as `ended`, `crashed`, `reached`, `exit 0` or
/// `printed "ok"`. `None` means that the words are an expression.
fn came_out(e: &str, m: &Machine, h: &Halt, out: u64) -> Res<Option<(bool, String)>> {
    let ended = m.sys.ended.as_ref();
    let clean = |f: &dyn Fn(i64) -> bool| ended.is_some_and(|x| x.crash.is_none() && f(x.code));
    let is = ended.map_or("it has not ended".to_string(), |x| x.text.clone());
    Ok(Some(match e.trim() {
        "ended" => (clean(&|_| true), is),
        "crashed" => (ended.is_some_and(|x| x.crash.is_some()), is),
        "reached" => (matches!(h, Halt::Reached(_) | Halt::Count), is),
        e if e.starts_with("exit ") || e.starts_with("exit=") => {
            let n = e[4..].trim_start_matches([' ', '=']).trim_start_matches("code ").trim();
            let n: i64 = n.parse().map_err(|_| format!("{e:?}: exit must be followed by a number"))?;
            (clean(&|c| c == n), is)
        }
        e => {
            let Some(t) = e.strip_prefix("printed ") else { return Ok(None) };
            let t = in_quotes(t).map_or(Ok(t.as_bytes().to_vec()), unquote)?;
            let d = &m.sys.world.out[0];
            let mut b = vec![0; d.len().saturating_sub(out) as usize];
            d.read(out, &mut b);
            (b.windows(t.len().max(1)).any(|w| w == t), format!("it printed {}", text(&b, 120)))
        }
    }))
}

const LOOKED: &[&str] = &[
    "regs",
    "xmm",
    "stack",
    "args",
    "callers",
    "threads",
    "code",
    "modules",
    "maps",
    "input",
    "files",
    "net",
    "windows",
    "imports",
    "branches",
    "drivers",
    "devices",
    "callbacks",
    "timers",
    "picture",
];

fn is_truth(e: &Expr) -> bool {
    use crate::expr::Op::*;
    matches!(
        e,
        Expr::Bin(Or | And | Eq | Ne | Lt | Le | Gt | Ge | Slt | Sle | Sgt | Sge, ..)
            | Expr::Un('!', _)
            | Expr::Flag(_)
    )
}

pub fn outcome(h: &Halt, m: &mut Machine, base: &Snap, also: bool) -> String {
    outcome_sum(h, m, base, also).0
}

fn outcome_sum(h: &Halt, m: &mut Machine, base: &Snap, also: bool) -> (String, Option<u64>) {
    use std::hash::Hasher;
    let asked = if let Halt::Stuck(w) = h { panes::asks(m, w) } else { String::new() };
    let mut sum = None;
    let mut printed = |mut s: String| {
        for (i, name) in ["printed", "error output"].iter().enumerate() {
            let (d, old) = (&m.sys.world.out[i], base.sys.world.out[i].len());
            let n = d.len().saturating_sub(old);
            if n == 0 {
                continue;
            }
            let part = |from: u64, n: u64| {
                let mut b = vec![0; n as usize];
                d.read(from, &mut b);
                text(&b, 200)
            };
            s += &match n {
                0..=130 => format!(", {name} {}", part(old, n)),
                _ => {
                    let mut h = std::hash::DefaultHasher::new();
                    h.write_u64(sum.unwrap_or(i as u64));
                    let mut b = vec![0; 1 << 16];
                    for at in (old..d.len()).step_by(b.len()) {
                        let k = (d.len() - at).min(b.len() as u64) as usize;
                        d.read(at, &mut b[..k]);
                        h.write(&b[..k])
                    }
                    sum = Some(h.finish());
                    format!(", {name} {} bytes, {} ... {}", count(n), part(old, 40), part(d.len() - 80, 80))
                }
            }
        }
        s
    };
    let text = match h {
        Halt::Ended => {
            let e = m.sys.ended.as_ref().unwrap();
            printed(match &e.crash {
                Some(c) => format!("crashed: {} at {:#x}", c.what, c.pc),
                None => e.text.clone(),
            })
        }
        Halt::Reached(_) if also => printed("there".into()),
        Halt::Reached(_) => String::new(),
        Halt::Count => "not reached".into(),
        Halt::Unknown(u) => format!("unknown {} {}", u.kind, u.name),
        Halt::Stuck(_) => printed(asked),
        Halt::Limit(what) | Halt::Full { what, .. } => format!("stopped by {what}"),
        Halt::Failed(e) => format!("your rule failed: {}", e.lines().last().unwrap_or("")),
        Halt::Paused(t) => format!("a rule paused it: {t}"),
    };
    (text, sum)
}

/// Whether a text of single bytes arrived in a system call as characters of 2 bytes.
fn read_as_wide(a: &Arg, m: &Machine, from: u64) -> bool {
    let Arg::Val(Val::Bytes(b)) = a else { return false };
    let plain = b.len() >= 4 && b.iter().all(|c| (0x20..0x7f).contains(c));
    let wide: Vec<u16> = b.chunks_exact(2).take(8).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let wide = String::from_utf16_lossy(&wide);
    let told = |e: &pretend_os::event::Event| match &e.what {
        What::Call { args, .. } => args.contains(&wide),
        _ => false,
    };
    plain && m.sys.log.since(from).any(|e| told(e))
}

struct Called {
    args: String,
    back: bool,
    ret: u64,
    count: u64,
    bufs: Vec<(usize, bool, Vec<u8>)>,
    changed: Vec<Value>,
    outcome: String,
    real: Option<(f64, u8)>,
    also: String,
}

#[derive(Clone, Debug)]
enum Arg {
    Val(Val),
    Buf(u64),
    /// The fields of a structure in memory: size, smallest and largest value.
    Fields(Vec<(u8, u64, u64)>),
}

/// Reads `u32=40,u16=1..99,u8,x:8`: a type, or a number of bytes, and the values it may have.
fn fields(s: &str) -> Res<Arg> {
    let mut v = vec![];
    for f in split(s) {
        let (kind, range) = f.split_once('=').unwrap_or((&f[..], ""));
        let (size, times) = match kind.trim() {
            "u8" => (1, 1),
            "u16" => (2, 1),
            "u32" => (4, 1),
            "u64" => (8, 1),
            k => {
                let n = k.strip_prefix("x:").and_then(expr::number).filter(|n| (1..=0x1_0000).contains(n));
                (1, n.ok_or(format!("{f:?}: fields are u8, u16, u32, u64 or x:LENGTH, with values as in u16=1..99"))?)
            }
        };
        let most = if size == 8 { u64::MAX } else { (1 << (8 * size)) - 1 };
        let one = |t: &str| {
            let t = t.trim();
            let v = match t.strip_prefix('-') {
                Some(t) => expr::number(t).map(|n| n.wrapping_neg() & most),
                None => expr::number(t),
            };
            v.filter(|v| *v <= most).ok_or(format!("{t:?} is not a value for {kind}"))
        };
        let (a, b) = match range.split_once("..") {
            Some((a, b)) => (one(a)?, one(b)?),
            None if range.is_empty() => (0, most),
            None => (one(range)?, one(range)?),
        };
        if a > b {
            return Err(format!("{f:?}: the first value is larger than the last"));
        }
        v.extend((0..times).map(|_| (size as u8, a, b)))
    }
    Ok(Arg::Fields(v))
}

/// `16` numbers, or `16x32` for 16 values of 32 bytes, different for every input.
fn at_random(s: &str, which: u64) -> Res<Vec<Val>> {
    let (n, len) = s.split_once('x').map_or((s, None), |(n, l)| (n, Some(l)));
    let one = |t: &str| expr::number(t).filter(|n| (1..=65_536).contains(n));
    let n = one(n).ok_or(format!("random:{s}: give a number of values, or COUNTxLENGTH for bytes"))?;
    let mut dice = Dice((which + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let Some(len) = len else { return Ok((0..n).map(|_| Val::Num(dice.next())).collect()) };
    let len = one(len).ok_or(format!("random:{s}: the length is a number of bytes"))?;
    Ok((0..n).map(|_| Val::Bytes((0..len).map(|_| dice.next() as u8).collect())).collect())
}

/// Picks values at random, and often those at the ends of a range, where functions change.
struct Dice(u64);

impl Dice {
    fn next(&mut self) -> u64 {
        self.0 = (self.0 ^ self.0 >> 12).wrapping_mul(0x2545_f491_4f6c_dd1d).rotate_left(27);
        self.0 ^ self.0 >> 31
    }

    fn within(&mut self, a: u64, b: u64) -> u64 {
        match self.next() >> 9 & 15 {
            0 => a,
            1 => b,
            _ if b - a == u64::MAX => self.next(),
            _ => a + self.next() % (b - a + 1),
        }
    }

    fn bytes(&mut self, fields: &[(u8, u64, u64)], big: bool) -> Vec<u8> {
        let mut v = vec![];
        for (size, a, b) in fields {
            let x = self.within(*a, *b);
            match big {
                true => v.extend(&x.to_be_bytes()[8 - *size as usize..]),
                false => v.extend(&x.to_le_bytes()[..*size as usize]),
            }
        }
        v
    }
}

impl Arg {
    fn room(&self) -> u64 {
        match self {
            Arg::Val(Val::Num(_) | Val::Real(..)) => 0,
            Arg::Val(Val::Bytes(b)) => (b.len() as u64 + 2).next_multiple_of(16),
            Arg::Buf(n) => n.next_multiple_of(16) + 16,
            Arg::Fields(f) => (f.iter().map(|f| f.0 as u64).sum::<u64>() + 2).next_multiple_of(16),
        }
    }

    fn show(&self) -> String {
        match self {
            Arg::Val(v) => v.show(),
            Arg::Buf(n) => format!("buf:{n}"),
            Arg::Fields(_) => "fields".into(),
        }
    }
}

/// The changes that make a machine call a function and return to a page, with the place and content
/// of every pointer argument. `sp` is the stack pointer before the calls that this one continues.
#[allow(clippy::type_complexity)]
fn arrange(
    m: &Machine,
    addr: u64,
    page: u64,
    room: u64,
    args: &[&Arg],
    soft: bool,
    sp: Option<u64>,
) -> Res<(Vec<Edit>, Vec<(Option<u64>, Vec<u8>)>)> {
    let bits = m.cpu.regs.bits;
    let word = bits as u64 / 8;
    let windows = matches!(m.sys.os, Os::Windows(_));
    let mut e = vec![Edit::Map(page, room.next_multiple_of(0x1000), R | W | X), Edit::Mem(page, vec![0xf4; 16])];
    let mut at = page + 0x1000;
    let mut places = vec![];
    let mut words = vec![];
    let go = (m.sys.go.0..m.sys.go.1).contains(&addr);
    let own = sp.unwrap_or(m.cpu.regs.sp());
    let mut way = reals::Way::of(&m.cpu.regs, windows, go, soft);
    for a in args {
        if !matches!(a, Arg::Val(Val::Real(..))) {
            way.other()
        }
        match a {
            Arg::Val(Val::Real(x, n)) => {
                e.extend(way.put(&m.cpu.regs, *x, *n, &mut words)?);
                places.push((None, vec![]))
            }
            Arg::Val(Val::Num(n)) => {
                words.push(*n);
                places.push((None, vec![]))
            }
            Arg::Val(Val::Bytes(b)) => {
                let mut d = b.clone();
                d.extend([0, 0]);
                e.push(Edit::Mem(at, d.clone()));
                words.push(at);
                places.push((Some(at), d));
                at += a.room()
            }
            Arg::Fields(_) => return Err("fields have no value yet".into()),
            Arg::Buf(n) => {
                words.push(at);
                places.push((Some(at), vec![0; *n as usize]));
                at += a.room()
            }
        }
    }
    let r = &m.cpu.regs;
    if r.arch != Arch::X86 {
        let mut k = r.clone();
        let sp = r.sp_reg();
        k.r[sp] = 0;
        let place = |i: usize| expr::arg_place(&k, windows, i);
        let end = words
            .iter()
            .enumerate()
            .filter_map(|(i, _)| if let expr::ArgIn::Mem(a) = place(i) { Some(a + word) } else { None })
            .max()
            .unwrap_or(0);
        let top = own.wrapping_sub(0x400 + end) & !15;
        e.push(Edit::Reg(sp as u8, 0, 8, top));
        if r.link().is_none() {
            e.push(Edit::Mem(top, r.bytes_of(page, word as usize)[..word as usize].to_vec()))
        }
        for (i, w) in words.iter().enumerate() {
            e.push(match place(i) {
                expr::ArgIn::Reg(k) => Edit::Reg(k, 0, 8, *w),
                expr::ArgIn::Mem(a) => {
                    Edit::Mem(top.wrapping_add(a), r.bytes_of(*w, word as usize)[..word as usize].to_vec())
                }
            })
        }
        if let Some(l) = r.link() {
            e.push(match r.arch {
                Arch::Tricore => Edit::Enter(page),
                Arch::Sparc => Edit::Reg(l, 0, 8, page - 8),
                Arch::Arm | Arch::Mips => Edit::Reg(l, 0, 8, page | addr & 1),
                _ => Edit::Reg(l, 0, 8, page),
            })
        }
        // position-independent code finds its data through these registers
        match r.arch {
            Arch::Mips => e.push(Edit::Reg(pretend_core::arch::gpr(25), 0, 8, addr)),
            Arch::Ppc => e.push(Edit::Reg(12, 0, 8, addr)),
            _ => {}
        }
        e.push(Edit::Pc(addr));
        return Ok((e, places));
    }
    let regs: &[u8] = match (bits, windows) {
        _ if go => &[0, 3, 1, 7, 6, 8, 9, 10, 11],
        (32, _) => &[],
        (_, true) => &[1, 2, 8, 9],
        _ => &[7, 6, 2, 1, 8, 9],
    };
    let on_stack = &words[regs.len().min(words.len())..];
    let shadow = if windows && bits == 64 { 32 } else { 0 };
    let sp = (own.wrapping_sub(0x400 + shadow + word * on_stack.len() as u64) & !15).wrapping_sub(word);
    let mut st = vec![];
    st.extend(&page.to_le_bytes()[..word as usize]);
    st.resize(st.len() + shadow as usize, 0);
    on_stack.iter().for_each(|w| st.extend(&w.to_le_bytes()[..word as usize]));
    e.push(Edit::Mem(sp, st));
    for (r, w) in regs.iter().zip(&words) {
        e.push(Edit::Reg(*r, 0, 8, *w))
    }
    if bits == 64 && !windows && !go {
        // a variadic function expects the number of arguments in vector registers
        e.push(Edit::Reg(0, 0, 8, way.count()))
    }
    e.push(Edit::Reg(4, 0, 8, sp));
    e.push(Edit::Pc(addr));
    Ok((e, places))
}

pub fn blob(v: &Value) -> Option<Vec<u8>> {
    match v {
        Value::String(s) => Some(s.as_bytes().to_vec()),
        Value::Object(o) => match (o.get("b64").and_then(|b| b.as_str()), o.get("text").and_then(|t| t.as_str())) {
            (Some(b), _) => unb64(b),
            (_, Some(t)) => Some(t.as_bytes().to_vec()),
            _ => None,
        },
        _ => None,
    }
}

fn event_filter(s: &str) -> Arc<dyn Fn(&pretend_os::Event) -> bool + Send + Sync> {
    let words = split(s);
    Arc::new(move |e| {
        words.iter().any(|w| {
            crate::calls::kind(&e.what) == w
                || match &e.what {
                    What::Call { name, .. } => glob(w, name),
                    What::Module { name, .. } => {
                        name.rsplit(['/', '\\']).next().is_some_and(|n| n.eq_ignore_ascii_case(w))
                    }
                    _ => false,
                }
        })
    })
}

fn edits_text(arch: Arch, v: &[Edit]) -> String {
    let mut t = vec![];
    for e in v {
        match e {
            Edit::Answer(a) => t.insert(0, format!("returns {:#x}", a.ret)),
            Edit::Return { value, .. } => t.insert(0, format!("returns {value:#x}")),
            Edit::Mem(at, b) => {
                let show = if b.len() <= 8 { format!("{:#x}", expr::num(b)) } else { text(b, 60) };
                t.push(format!("writes {} at {at:#x} = {show}", some(b.len() as u64, "byte")))
            }
            Edit::Reg(r, _, _, v) => t.push(format!("sets {} = {v:#x}", expr::reg_text(arch, *r, 0, 8))),
            Edit::Named(n, v) => t.push(format!("sets {n} = {v:#x}")),
            Edit::Vec(r, _, b) => t.push(format!("sets {} = {}", expr::vec_text(arch, *r), hex(b))),
            Edit::Flags(f) => t.push(format!("sets the flags to {f:#x}")),
            Edit::File(p, _) | Edit::Patch(p, ..) | Edit::Date(p, _) => t.push(format!("changes the file {p}")),
            Edit::Remark(x) => t.push(format!("says {x:?}")),
            Edit::Exit(n) => t.push(format!("ends the program with code {n}")),
            Edit::Pause(x) => t.push(format!("pauses: {x}")),
            Edit::Take(n, _) => t.push(format!("takes {} of the input", some(*n, "byte"))),
            Edit::Print(_, b, _) => t.push(format!("prints {}", text(b, 60))),
            Edit::Keep(n, v) => t.push(format!("keeps {n} = {}", v.as_deref().unwrap_or("nothing"))),
            Edit::Net { data, close, .. } => {
                t.push(format!("sends {}{}", text(data, 60), if *close { " and closes the connection" } else { "" }))
            }
            _ => {}
        }
    }
    if t.is_empty() {
        return "changes nothing".into();
    }
    t.join(", ")
}

impl Rules {
    pub fn try_on(&mut self, m: &mut Machine, u: &pretend_os::Unknown) -> Result<Option<Vec<Edit>>, String> {
        let r = Hooks::unknown(self, m, u)?;
        Ok(r.filter(|e| !e.is_empty()))
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::engine::{Engine, Roots};

    /// A program whose code counts as Go. Its function at 40100Bh adds rax and rbx.
    pub fn of_go() -> (Engine, Session) {
        let e = Engine::new(Roots { linux: None, windows: None });
        // call 40100bh; xor edi, edi; mov al, 60; syscall, and lea rax, [rax+rbx]; ret
        let code = vec![0xe8, 6, 0, 0, 0, 0x31, 0xff, 0xb0, 60, 0x0f, 0x05, 0x48, 0x8d, 0x04, 0x18, 0xc3];
        let a = json!({"raw": true, "bits": 64, "file": {"name": "tiny"}});
        let mut s = crate::open::open(&e, "s1", &a, code).unwrap().0;
        s.m.sys.go = (0x401000, 0x401010);
        (e, s)
    }

    #[test]
    fn the_parameters_of_go_are_those_of_its_own_convention() {
        let (_e, mut s) = of_go();
        let told = |s: &mut Session| {
            let mut r = Reply::default();
            s.tell_parameters(0x40100b, 1, 0, &mut r);
            (r.data["parameters"].as_u64(), r.lines)
        };
        let two = "it reads 2 parameters, judging by its code, and 1 was given".to_string();
        assert_eq!(told(&mut s), (Some(2), vec![two]));
        // both registers mean nothing to a function of C
        s.m.sys.go = (0, 0);
        assert_eq!(told(&mut s).0, Some(0))
    }

    #[test]
    fn words() {
        assert_eq!(assign("eax=1"), Some(("eax", "1")));
        assert_eq!(assign("[a=b]=\"x=y\""), Some(("[a=b]", "\"x=y\"")));
        assert_eq!(assign("eax"), None);
        let put = |a: Value| sorted_words(&a);
        let two = put(json!({"set": ["type:1=\"a\""], "until": ["click:OK", "main", "ecx=3"]}));
        assert_eq!((two["set"].as_array().unwrap().len(), &two["until"]), (3, &json!(["main"])));
        for until in ["std::string::operator=", "main", "rax==5", "+100"] {
            assert_eq!(put(json!({"set": ["eax=1"], "until": [until]}))["until"], json!([until]))
        }
        assert_eq!(unquote(r#"a\n\x41\\\0"#).unwrap(), b"a\nA\\\0");
        assert!(unquote("\\").is_err());
        assert_eq!(unquote(r"C:\data\list.txt").unwrap(), br"C:\data\list.txt");
        for (a, b) in [
            (r#""C:\new\table.txt""#, r"C:\new\table.txt"),
            (r#""C:\\new\\a""#, r"C:\new\a"),
            (r#""-f \"C:\x\" 1""#, r#"-f "C:\x" 1"#),
            (r#""a\nb""#, "a\nb"),
        ] {
            assert_eq!(unquote(in_quotes(&as_path(a)).unwrap()).unwrap(), b.as_bytes(), "{a}")
        }
        assert_eq!(in_quotes("\"\""), Some(""));
        assert_eq!(in_quotes("\""), None);
        assert_eq!(blob(&json!({"b64": "QUI="})).unwrap(), b"AB");
    }
}
