//! `trace exceptions`: what was thrown, with its type and text. C++, .NET, Go and Windows each
//! report it in their own way; processor faults are already events of the log.

use crate::expr::peek_n;
use crate::known::error_name;
use crate::origin::managed_string;
use crate::panes::quote;
use crate::say::{count, some, Reply};
use crate::session::{Res, Session};
use crate::timeline::{Halt, Moment, Search, Until};
use pretend_core::interp::Observer;
use pretend_core::Cpu;
use pretend_os::event::What;
use pretend_os::machine::{Flow, Watcher};
use pretend_os::Machine;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq)]
enum Place {
    Windows,
    Cpp,
    Unwind,
    Go,
}

const PLACES: [(&str, Place); 5] = [
    ("ntdll.dll!RtlRaiseException", Place::Windows),
    ("kernelbase.dll!RaiseFailFastException", Place::Windows),
    ("__cxa_throw", Place::Cpp),
    ("_Unwind_RaiseException", Place::Unwind),
    ("runtime.gopanic", Place::Go),
];

struct Thrown {
    kind: String,
    text: Option<String>,
    code: u32,
}

const NET: u32 = 0xe043_4352;
const NET_OLD: u32 = 0xe043_4f4d;
const CPP: u32 = 0xe06d_7363;
const CODES: [(u32, &str); 15] = [
    (0x4001_0006, "debug output"),
    (0x4001_000a, "debug output"),
    (0x406d_1388, "thread name"),
    (0x8000_0003, "breakpoint"),
    (0x8000_0004, "single step"),
    (0xc000_0005, "access violation"),
    (0xc000_001d, "illegal instruction"),
    (0xc000_0094, "division by zero"),
    (0xc000_00fd, "stack overflow"),
    (0xc000_0374, "heap corruption"),
    (0xc000_0409, "fast fail"),
    (0xc06d_007e, "missing delay-loaded library"),
    (0xc06d_007f, "missing delay-loaded function"),
    (0x0eed_fade, "Delphi exception"),
    (0x0000_06ba, "RPC server unavailable"),
];

const RESULTS: [(u32, &str); 24] = [
    (0x8013_1500, "Exception"),
    (0x8013_1501, "SystemException"),
    (0x8013_1502, "ArgumentOutOfRangeException"),
    (0x8013_1508, "IndexOutOfRangeException"),
    (0x8013_1509, "InvalidOperationException"),
    (0x8013_150a, "Security.SecurityException"),
    (0x8013_150c, "Runtime.Serialization.SerializationException"),
    (0x8013_1513, "MissingMethodException"),
    (0x8013_1515, "NotSupportedException"),
    (0x8013_1516, "OverflowException"),
    (0x8013_1522, "TypeLoadException"),
    (0x8013_1534, "TypeInitializationException"),
    (0x8013_1537, "FormatException"),
    (0x8013_1577, "Collections.Generic.KeyNotFoundException"),
    (0x8013_1600, "ApplicationException"),
    (0x8013_1604, "Reflection.TargetInvocationException"),
    (0x8013_1620, "IO.IOException"),
    (0x8000_4001, "NotImplementedException"),
    (0x8000_4002, "InvalidCastException"),
    (0x8000_4003, "NullReferenceException"),
    (0x8002_0012, "DivideByZeroException"),
    (0x8007_0002, "IO.FileNotFoundException"),
    (0x8007_0003, "IO.DirectoryNotFoundException"),
    (0x8007_0057, "ArgumentException"),
];

const RUNTIME: [&str; 12] = [
    "ntdll.dll",
    "kernelbase.dll",
    "kernel32.dll",
    "clr.dll",
    "coreclr.dll",
    "mscorwks.dll",
    "vcruntime",
    "ucrtbase",
    "msvcr",
    "libstdc++",
    "libgcc",
    "ld-linux",
];

/// How far an exception is followed to the place that catches it.
const FAR: u64 = 50_000_000;
/// Exceptions whose handler is searched for in one answer.
const FOLLOWED: usize = 40;

const PROGRAM: u16 = 1;
const OTHERS: u16 = 2;
const THROWS: u16 = 3;
const CATCHES: u16 = 4;

/// Waits until a thread goes on beyond the frame that threw, which is where the exception was caught.
/// Handlers that only clean up run below it.
struct Landing {
    pid: u32,
    tid: u32,
    on: bool,
    sp: u64,
    code: Option<u32>,
    found: Option<(u64, bool)>,
}

impl Observer for Landing {
    const OPS: bool = false;
    const BORDERS: bool = true;
    fn crossed(&mut self, c: &mut Cpu, _: u16, now: u16) -> bool {
        if !self.on || self.found.is_some() {
            return self.found.is_some();
        }
        let (pc, sp) = (c.regs.at(), c.regs.sp());
        self.found = match now {
            // the runtime throws and catches exceptions of its own on the way
            THROWS if sp < self.sp && crate::managed::raised(c) == self.code => Some((pc, true)),
            CATCHES => crate::expr::return_address(c).map(|a| (a, false)),
            PROGRAM if sp > self.sp => Some((pc, false)),
            _ => None,
        };
        self.found.is_some()
    }
}

impl Watcher for Landing {
    const SEES: bool = false;
    fn system(&mut self, m: &mut Machine, _: &[pretend_core::cpu::Seen], _: &[Flow]) {
        self.on = m.tid() == self.tid;
        m.cpu.zones.off = m.pid() != self.pid
    }
}

fn quoted(t: &str) -> String {
    quote(t, 200)
}

fn text_at(c: &mut Cpu, at: u64) -> Option<String> {
    let mut b = [0; 400];
    let n = if at > 0xffff { c.peek(at, &mut b) } else { 0 };
    let k = b[..n].iter().position(|x| *x == 0).unwrap_or(n);
    let t = std::str::from_utf8(&b[..k]).ok()?;
    (k > 0 && t.chars().all(|c| !c.is_control() || matches!(c, '\t' | '\r' | '\n'))).then(|| t.to_string())
}

fn wide_at(c: &mut Cpu, at: u64) -> Option<String> {
    let mut b = [0; 400];
    let n = if at > 0xffff { c.peek(at, &mut b) } else { 0 };
    let l: Vec<u16> =
        b[..n].chunks_exact(2).map(|x| u16::from_le_bytes([x[0], x[1]])).take_while(|x| *x != 0).collect();
    String::from_utf16(&l).ok().filter(|t| !t.is_empty())
}

fn cpp_value(c: &mut Cpu, name: &str, at: u64, what: bool) -> Option<String> {
    let w = c.regs.bits as usize / 8;
    Some(match name {
        "int" | "long" if name == "int" || c.regs.bits == 32 => (peek_n(c, at, 4)? as u32 as i32).to_string(),
        "long" | "long long" => (peek_n(c, at, 8)? as i64).to_string(),
        "unsigned int" => peek_n(c, at, 4)?.to_string(),
        "unsigned long" => peek_n(c, at, w)?.to_string(),
        "bool" | "char" => peek_n(c, at, 1)?.to_string(),
        "double" => f64::from_bits(peek_n(c, at, 8)?).to_string(),
        "float" => f32::from_bits(peek_n(c, at, 4)? as u32).to_string(),
        "const char*" | "char*" => {
            let p = peek_n(c, at, w)?;
            quoted(&text_at(c, p)?)
        }
        "const wchar_t*" | "wchar_t*" => {
            let p = peek_n(c, at, w)?;
            quoted(&wide_at(c, p)?)
        }
        "std::string" => {
            let p = peek_n(c, at, w)?;
            quoted(&text_at(c, p).or_else(|| text_at(c, at))?)
        }
        _ if what => {
            let p = peek_n(c, at + w as u64, w)?;
            quoted(&text_at(c, p)?)
        }
        _ => return None,
    })
}

/// MSVC C++: the object and a list of all types that would catch it, its own type first.
fn microsoft(c: &mut Cpu, p: &[u64]) -> Option<Thrown> {
    let (object, info) = (*p.get(1)?, *p.get(2)?);
    let wide = c.regs.bits == 64;
    let base = if wide { *p.get(3)? } else { 0 };
    let list = base + peek_n(c, info + 12, 4)?;
    let n = peek_n(c, list, 4)?.min(20);
    let mut names = vec![];
    for i in 0..n {
        let t = base + peek_n(c, list + 4 + 4 * i, 4)?;
        let d = base + peek_n(c, t + 4, 4)?;
        names.push(text_at(c, d + if wide { 16 } else { 8 })?)
    }
    let kind = crate::mangled::kind(names.first()?);
    let std = names.iter().any(|n| n == ".?AVexception@std@@");
    let text = cpp_value(c, &kind, object, std);
    let held = if text.is_none() { error_in(c, object) } else { None };
    Some(Thrown { text: text.or(held), kind, code: CPP })
}

fn error_in(c: &mut Cpu, at: u64) -> Option<String> {
    let mut b = [0; 0x60];
    let n = c.peek(at, &mut b);
    b[..n].chunks_exact(4).find_map(|x| {
        let v = u32::from_le_bytes([x[0], x[1], x[2], x[3]]);
        error_name(v).map(|n| format!("{v:#x} {n}"))
    })
}

/// Whether an object holds the exception code of .NET, and the result if one is given.
fn is_exception(c: &mut Cpu, p: u64, result: Option<u32>) -> bool {
    let w = c.regs.bits as usize / 8;
    if p < 0x1_0000 || p % w as u64 != 0 {
        return false;
    }
    let mut b = [0; 0xc0];
    let k = c.peek(p, &mut b);
    let numbers: Vec<u32> = b[..k].chunks_exact(4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]])).collect();
    let part = &numbers[(w * 6 / 4).min(numbers.len())..(w * 22 / 4).min(numbers.len())];
    part.iter().any(|x| matches!(*x, NET | NET_OLD)) && result.is_none_or(|r| part.contains(&r))
}

fn managed_object(c: &mut Cpu, result: u32) -> Option<u64> {
    let w = c.regs.bits as usize / 8;
    let mut stack = vec![0; 0x3000];
    let sp = c.regs.r[4];
    let n = c.peek(sp, &mut stack);
    let mut seen = vec![];
    for p in stack[..n].chunks_exact(w).map(|b| b.iter().rev().fold(0u64, |a, x| a << 8 | *x as u64)) {
        if p < 0x1_0000 || p % w as u64 != 0 || p.abs_diff(sp) < 0x10_0000 || seen.contains(&p) {
            continue;
        }
        seen.push(p);
        if is_exception(c, p, Some(result)) {
            return Some(p);
        }
    }
    None
}

impl Session {
    fn managed(&mut self, p: &[u64], code: u32) -> Thrown {
        let result = p.first().map_or(0, |x| *x as u32);
        let known = RESULTS.iter().find(|r| r.0 == result);
        let mut t = Thrown {
            kind: known.map_or(format!(".NET exception {result:#x}"), |r| format!("System.{}", r.1)),
            text: None,
            code,
        };
        let w = self.m.cpu.regs.bits as usize / 8;
        let Some(o) = managed_object(&mut self.m.cpu, result) else { return t };
        if let Some(n) = peek_n(&mut self.m.cpu, o, w).and_then(|mt| self.names.exception_type(&mut self.m, mt)) {
            t.kind = n
        }
        t.text = (1..=6).find_map(|i| {
            let q = peek_n(&mut self.m.cpu, o + i * w as u64, w)?;
            managed_string(&mut self.m.cpu, q)
        });
        let inner = (1..=9).find_map(|i| {
            let q = peek_n(&mut self.m.cpu, o + i * w as u64, w).filter(|q| *q != o)?;
            is_exception(&mut self.m.cpu, q, None).then_some(q)
        });
        if let Some(q) = inner {
            let kind = peek_n(&mut self.m.cpu, q, w).and_then(|mt| self.names.exception_type(&mut self.m, mt));
            let kind = kind.unwrap_or("another exception".into());
            t.text = Some(format!("{} with {kind} inside", t.text.unwrap_or_default()).trim_start().into())
        }
        t
    }

    fn thrown_here(&mut self, place: Place) -> Option<Thrown> {
        let c = &mut self.m.cpu;
        let (wide, sp) = (c.regs.bits == 64, c.regs.r[4]);
        let windows = self.m.sys.world.files.fold;
        let arg = |c: &mut Cpu, i: usize| match (wide, windows) {
            (false, _) => peek_n(c, sp + 4 + 4 * i as u64, 4),
            (_, true) => Some(c.regs.r[[1, 2, 8, 9][i]]),
            _ => Some(c.regs.r[[7, 6, 2, 1][i]]),
        };
        match place {
            Place::Windows => {
                let r = arg(c, 0)?;
                let code = peek_n(c, r, 4)? as u32;
                let (n, from, w) = if wide { (0x18, 0x20, 8) } else { (0x10, 0x14, 4) };
                let n = peek_n(c, r + n, 4)?.min(15);
                let p: Vec<u64> = (0..n).map_while(|i| peek_n(c, r + from + i * w, w as usize)).collect();
                let known = CODES.iter().find(|x| x.0 == code);
                let plain =
                    |text| Thrown { kind: known.map_or(format!("exception {code:#x}"), |k| k.1.into()), text, code };
                Some(match code {
                    NET | NET_OLD => self.managed(&p, code),
                    CPP => microsoft(c, &p).unwrap_or(Thrown { kind: "C++ exception".into(), text: None, code }),
                    0x4001_0006 => plain(p.get(1).and_then(|a| text_at(c, *a)).map(|t| quoted(&t))),
                    0x4001_000a => plain(p.get(1).and_then(|a| wide_at(c, *a)).map(|t| quoted(&t))),
                    0x406d_1388 => plain(p.get(1).and_then(|a| text_at(c, *a)).map(|t| quoted(&t))),
                    _ => plain((!p.is_empty()).then(|| {
                        p.iter()
                            .map(|x| error_name(*x as u32).unwrap_or(format!("{x:#x}")))
                            .collect::<Vec<_>>()
                            .join(", ")
                    })),
                })
            }
            Place::Cpp => {
                let (o, t) = (arg(c, 0)?, arg(c, 1)?);
                let w = c.regs.bits as u64 / 8;
                let name = peek_n(c, t + w, w as usize)
                    .and_then(|n| text_at(c, n))
                    .map_or("C++ exception".into(), |n| crate::mangled::kind(n.trim_start_matches('*')));
                Some(Thrown { text: cpp_value(c, &name, o, true), kind: name, code: 0 })
            }
            Place::Unwind => {
                let o = arg(c, 0)?;
                let class = peek_n(c, o, 8)?;
                match &class.to_be_bytes() {
                    b"GNUCC++\0" | b"GNUCC++\x01" | b"CLNGC++\0" | b"CLNGC++\x01" => None,
                    b if b.ends_with(b"RUST") => Some(Thrown { kind: "Rust panic".into(), text: None, code: 0 }),
                    b => Some(Thrown { kind: format!("exception of {}", crate::say::text(b, 8)), text: None, code: 0 }),
                }
            }
            Place::Go => {
                let (t, v) = if wide { (c.regs.r[0], c.regs.r[3]) } else { (arg(c, 0)?, arg(c, 1)?) };
                let w = c.regs.bits as u64 / 8;
                let name = go_type(c, t);
                let kind = peek_n(c, t + 2 * w + 7, 1)? & 31;
                let long = |c: &mut Cpu, at: u64| {
                    let (p, n) = (peek_n(c, at, w as usize)?, peek_n(c, at + w, w as usize)?);
                    let mut b = vec![0; n.min(300) as usize];
                    let k = c.peek(p, &mut b);
                    (n > 0 && k == b.len()).then(|| String::from_utf8(b).ok()).flatten()
                };
                let text = match kind {
                    24 => long(c, v).map(|t| quoted(&t)),
                    2 | 6 => peek_n(c, v, w as usize).map(|x| (x as i64).to_string()),
                    22 => long(c, v).filter(|t| t.chars().all(|c| !c.is_control())).map(|t| quoted(&t)),
                    _ => None,
                };
                Some(Thrown { kind: format!("Go panic with {}", name.unwrap_or("a value".into())), text, code: 0 })
            }
        }
    }

    fn thrown_at(&mut self, code: u32) -> Option<String> {
        let own = self.names.own(&mut self.m);
        let calls = self.names.walker(&mut self.m).walk(&mut self.m.cpu, 60, |_| false);
        let modules = self.modules();
        let of = |at: u64| {
            modules
                .iter()
                .find(|m| at >= m.base && at - m.base < m.size)
                .map_or("", |m| m.name.rsplit(['\\', '/']).next().unwrap())
        };
        let system = ["kernelbase.dll", "kernel32.dll", "ntdll.dll"];
        let first = calls.iter().position(|c| !system.iter().any(|s| of(c.ret).eq_ignore_ascii_case(s))).unwrap_or(0);
        let pass = (code == CPP) as usize;
        let runtime = calls
            .iter()
            .skip(first)
            .take(1 + pass)
            .any(|c| ["clr.dll", "coreclr.dll", "mscorwks.dll"].iter().any(|s| of(c.ret).eq_ignore_ascii_case(s)));
        if runtime && !matches!(code, NET | NET_OLD) {
            return None;
        }
        let calls = &calls[(first + pass).min(calls.len())..];
        let at = calls.iter().find(|c| own.has(c.ret)).or(calls.first()).map(|c| c.ret);
        Some(at.map_or("?".into(), |a| self.show_addr(a)))
    }

    /// Where an exception was caught that is about to be thrown, or where its handler threw again.
    fn caught(&mut self, at: Moment) -> Res<String> {
        self.goto(at)?;
        let modules = self.modules();
        let runtime = |n: &str| RUNTIME.iter().any(|r| n.to_lowercase().starts_with(r));
        let system: Vec<(u64, u64)> =
            modules.iter().filter(|m| runtime(&m.name)).map(|m| (m.base, m.base.saturating_add(m.size))).collect();
        let linux = !self.m.sys.world.files.fold;
        let throws: Vec<u64> = match linux {
            true => vec![],
            false => PLACES.iter().filter_map(|(n, _)| self.names.find(&mut self.m, n)).collect(),
        };
        let catches = self.names.find(&mut self.m, "__cxa_begin_catch");
        let bits = self.names.bits(&mut self.m);
        let c = &mut self.m.cpu;
        let code = if linux { None } else { crate::managed::raised(c) };
        let mut l = Landing { pid: 0, tid: 0, on: true, sp: c.regs.sp(), code, found: None };
        c.change_trail(Default::default());
        c.set_zones(Some(Arc::new(move |at, b| match at {
            _ if b != bits => 0,
            _ if throws.contains(&at) => THROWS,
            _ if Some(at) == catches => CATCHES,
            _ if linux || system.iter().any(|r| r.0 <= at && at < r.1) => OTHERS,
            _ => PROGRAM,
        })));
        (l.pid, l.tid) = (self.m.pid(), self.m.tid());
        let to = self.line.branch(at.branch).end.min(at.at.saturating_add(FAR));
        // the line itself names the moment up to which nothing was caught
        let end = self.aside(|s| s.follow(at, Moment { at: to, ..at }, &mut l));
        self.m.cpu.zones.off = false;
        self.m.cpu.set_zones(None);
        self.here = None;
        let end = end?;
        let when = self.name(end);
        Ok(match l.found {
            Some((_, true)) => format!("its handler threw again at {when}"),
            Some((pc, _)) => format!("caught in {} at {when}", self.func_name(pc)),
            None => format!("not caught up to {when}"),
        })
    }

    /// Lines about the .NET exceptions of a run, which the program may have swallowed.
    pub fn tell_thrown(&mut self, r: &mut Reply, branch: u32, thrown: &[u64]) -> Res<()> {
        const SHOWN: usize = 2;
        let back = self.here_now();
        let mut told: Vec<String> = vec![];
        for at in thrown.iter().rev().take(8) {
            let at = Moment { branch, at: *at };
            self.goto(at)?;
            let Some(t) = self.thrown_here(Place::Windows) else { continue };
            if told.iter().any(|x| x.contains(&t.kind)) {
                continue;
            }
            let from = self.thrown_at(t.code).unwrap_or_default();
            let text = t.text.as_ref().map_or(String::new(), |x| format!(": {x}"));
            let caught = self.caught(at)?;
            told.push(format!("{}{text}   at {}, {caught}", t.kind, from.split_once(' ').map_or(&from[..], |f| f.1)));
            if told.len() == SHOWN {
                break;
            }
        }
        told.iter().for_each(|t| _ = r.line(format!("exception {t}")));
        if thrown.len() > told.len() {
            r.line(format!("exception {} in total, pretend trace {} exceptions", count(thrown.len() as u64), self.id));
        }
        r.put("exceptions", thrown.len());
        self.goto(back)
    }

    pub fn trace_exceptions(&mut self, a: &Value, max: usize) -> Res<Reply> {
        let to = self.end_of(a)?;
        let from = self.from_or_start(a, to)?;
        self.goto(to)?;
        let places: HashMap<u64, Place> =
            PLACES.iter().filter_map(|(n, p)| Some((self.names.find(&mut self.m, n)?, *p))).collect();
        let faults: Vec<(u64, u64, String)> = (self.m.sys.log.iter())
            .filter(|e| e.at >= from.at)
            .filter_map(|e| match &e.what {
                What::Fault { name, at, handled } => Some((
                    e.at,
                    e.pc,
                    format!("{name} at address {at:#x}{}", if *handled { "" } else { ", unhandled" }),
                )),
                _ => None,
            })
            .collect();
        let mut rows: Vec<(u64, String, String, Value)> = vec![];
        for (at, pc, t) in faults {
            let place = self.show_addr(pc);
            rows.push((at, t.clone(), place.clone(), json!({"at": at, "type": t, "from": place})))
        }
        let mut gap = None;
        let mut total = rows.len();
        if !places.is_empty() {
            let until = Until { addrs: places.keys().copied().collect(), count: Some(to.at), ..Default::default() };
            self.goto(from)?;
            self.here = None;
            let limits = self.limits.clone();
            let mut s = Search::new(&until, &limits, &self.brake, &self.m);
            let start = std::time::Instant::now();
            loop {
                match self.line.history(&mut self.m, from.branch, &mut s, &mut ())? {
                    Some(Halt::Reached(_)) => {}
                    Some(Halt::Limit(w)) => {
                        gap = Some(format!("stopped by {w}, the rest is missing"));
                        break;
                    }
                    _ => break,
                }
                let Some(place) = places.get(&self.m.cpu.regs.pc) else { continue };
                let Some(t) = self.thrown_here(*place) else { continue };
                if rows.len() >= 5000 {
                    total += 1
                } else if let Some(from) = self.thrown_at(t.code) {
                    total += 1;
                    let at = self.m.cpu.icount;
                    let text = t.text.as_ref().map_or(String::new(), |x| format!(": {x}"));
                    rows.push((
                        at,
                        format!("{}{text}", t.kind),
                        from.clone(),
                        json!({"at": at, "type": t.kind, "text": t.text, "code": t.code, "from": from}),
                    ))
                }
                if start.elapsed() > limits.time {
                    gap = Some(format!(
                        "stopped by {} after {}, the rest is missing",
                        crate::brake::limit(limits.time),
                        some(total as u64, "exception")
                    ));
                    break;
                }
            }
        }
        rows.sort_by_key(|r| r.0);
        let shown = rows.len();
        let since = if from.at > 0 { format!(" after {}", self.name(from)) } else { String::new() };
        let mut r =
            Reply::new(format!("{} in {}{since}", some(total as u64, "exception"), Session::branch_name(from.branch)));
        let mut i = 0;
        while i < rows.len() {
            let same = rows[i..].iter().take_while(|x| x.1 == rows[i].1 && x.2 == rows[i].2).count();
            let again = if same > 1 { format!("   {} times the same", count(same as u64)) } else { String::new() };
            let code = rows[i].3["code"].as_u64().map_or(0, |c| c as u32);
            let thrown = !rows[i].3["code"].is_null() && !CODES.iter().any(|c| c.0 == code && c.0 >> 28 == 4);
            let caught = match thrown && r.lines.len() < max.min(FOLLOWED) {
                true => Some(self.caught(Moment { at: rows[i].0, ..from })?),
                false => None,
            };
            let place = caught.as_ref().map_or(String::new(), |c| format!(", {c}"));
            r.line(format!("{:>14}  {}   at {}{place}{again}", count(rows[i].0), rows[i].1, rows[i].2));
            rows[i].3["caught"] = json!(caught);
            i += same
        }
        if places.is_empty() && rows.is_empty() {
            r.line("nothing here can throw exceptions: no Windows, no C++ library and no Go");
        }
        r.put("total", total).put("rows", rows.into_iter().map(|x| x.3).collect::<Vec<_>>());
        r.cut(max, "--lines with a higher number, or --from MOMENT to start later");
        r.sure = "exact for this run".into();
        if let Some(g) = gap {
            r.partly(g);
        }
        if total > shown {
            r.partly(format!("the list ends after {}", some(shown as u64, "exception")));
        }
        if total > 0 {
            r.next(format!("pretend look {} callers --at main@THE_COUNT", self.id));
        }
        Ok(r)
    }
}

/// The name of a Go type, stored as an offset from the start of the section that holds all types.
fn go_type(c: &mut Cpu, t: u64) -> Option<String> {
    let w = c.regs.bits as u64 / 8;
    let base = c.mem.region(t)?.start;
    let at = base + peek_n(c, t + 4 * w + 8, 4)?;
    let mut b = [0; 130];
    let n = c.peek(at, &mut b);
    let len = *b.get(1).filter(|l| **l > 0 && **l < 128)? as usize;
    let s = std::str::from_utf8(b[..n].get(2..2 + len)?).ok()?;
    let extra = b[0] & 2 != 0 || s.starts_with('*');
    Some(if extra && peek_n(c, t + 2 * w + 4, 1)? & 2 != 0 { s.trim_start_matches('*').into() } else { s.into() })
}
