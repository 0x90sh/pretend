//! `look`: shows a moment without changing anything.

use crate::expr::{self, Expr};
use crate::list::Part;
use crate::names::{self, Names};
use crate::origin::{any_text, value_text};
use crate::say::{count, hex, plain, size, some, text, Reply};
use crate::session::{Note, Res, Session};
use pretend_core::arch::{Arch, Slot};
use pretend_core::mem::{Back, R, W, X};
use pretend_os::Os;
use serde_json::{json, Value};
use std::collections::HashSet;

const REGS: [&str; 16] =
    ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];

pub fn split(s: &str) -> Vec<String> {
    let (mut v, mut depth, mut quote, mut cur, mut until) = (vec![], 0, None, String::new(), 0);
    for (i, c) in s.char_indices() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '"' | '\'' | '`') => quote = Some(c),
            (None, '(' | '[' | '{') => depth += 1,
            (None, ')' | ']' | '}') => depth -= 1,
            (None, '<') if cur.contains("::") && until <= i => until = crate::mangled::closed(s, i).unwrap_or(0),
            (None, ',') if i < until => {}
            // main@3,211,179 is one moment, +3,000,000 one count
            (None, ',')
                if cur
                    .rsplit_once('@')
                    .or(cur
                        .trim()
                        .strip_prefix("now")
                        .unwrap_or(&cur)
                        .split_once(['+', '-'])
                        .filter(|x| x.0.trim().is_empty()))
                    .is_some_and(|(_, n)| {
                        n.starts_with(|c: char| c.is_ascii_digit())
                            && n.bytes().all(|b| b.is_ascii_digit() || b == b',')
                    })
                    && s[i + 1..].bytes().take_while(|b| b.is_ascii_digit()).count() == 3 => {}
            (None, ',') if point_begins(&cur) && s[i + 1..].split(',').next().is_some_and(digits) => {}
            (None, ',') if depth == 0 => {
                v.push(std::mem::take(&mut cur));
                continue;
            }
            _ => {}
        }
        cur.push(c)
    }
    v.push(cur);
    v.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
}

fn digits(s: &str) -> bool {
    let s = s.trim();
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn point_begins(s: &str) -> bool {
    s.trim().strip_prefix("click:").is_some_and(|p| digits(p.rsplit_once('@').map_or(p, |x| x.1)))
}

/// Whether the last part is a width with its address and not a number of entries: `u32:rsp`.
fn is_width(before: &str) -> bool {
    ["u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64"]
        .contains(&before.rsplit([':', '(', '[', '+']).next().unwrap_or(""))
}

pub fn is_moment(w: &str) -> bool {
    w == "now"
        || w.starts_with("now-")
        || w.split_once('@').is_some_and(|(b, n)| !b.is_empty() && n.starts_with(|c: char| c.is_ascii_digit()))
}

pub fn at_behind(a: &Value) -> Option<Value> {
    let (w, at) = a["what"].as_str()?.trim().rsplit_once(' ')?;
    (a["at"].is_null() && is_moment(at)).then(|| {
        let mut a = a.clone();
        (a["what"], a["at"]) = (w.into(), at.into());
        a
    })
}

/// What `find:` looks for: hex bytes with `??` for any, a number as it is in memory (`0x1234`, 4
/// bytes or 8 if needed, or `u16:0x1234`), or a quoted string, also as UTF-16. `L"text"` is only that.
pub fn pattern(s: &str) -> Res<Vec<Vec<Option<u8>>>> {
    let t = s.trim();
    let quoted = |t: &str| ['"', '\''].iter().find_map(|q| Some(t.strip_prefix(*q)?.strip_suffix(*q)?.to_string()));
    let wide = |q: &str| q.encode_utf16().flat_map(|c| c.to_le_bytes()).map(Some).collect::<Vec<_>>();
    if let Some(q) = quoted(t) {
        return Ok(vec![q.bytes().map(Some).collect(), wide(&q)]);
    }
    if let Some(q) = t.strip_prefix('L').and_then(quoted) {
        return Ok(vec![wide(&q)]);
    }
    let (width, n) = [("u8:", 1), ("u16:", 2), ("u32:", 4), ("u64:", 8)]
        .iter()
        .find_map(|(p, n)| Some((*n, t.strip_prefix(p)?)))
        .unwrap_or((0, t));
    let number =
        n.strip_prefix("0x").and_then(|h| u64::from_str_radix(h, 16).ok()).or(n.parse().ok().filter(|_| width > 0));
    if let Some(n) = number {
        let width = if width > 0 {
            width
        } else if n >> 32 != 0 {
            8
        } else {
            4
        };
        return Ok(vec![n.to_le_bytes()[..width].iter().map(|b| Some(*b)).collect()]);
    }
    let t = t.strip_prefix("hex:").unwrap_or(t);
    let h: String = t.chars().filter(|c| !c.is_whitespace()).collect();
    let good = h.len() >= 2 && h.len() % 2 == 0 && h.chars().all(|c| c.is_ascii_hexdigit() || c == '?');
    if !good {
        return pattern(&format!("\"{t}\""));
    }
    let v = h
        .as_bytes()
        .chunks(2)
        .map(|c| if c[0] == b'?' { None } else { u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).ok() })
        .collect();
    Ok(vec![v])
}

impl Session {
    pub fn look(&mut self, a: &Value) -> Res<Reply> {
        let mut what: Vec<String> = match &a["what"] {
            Value::String(s) => split(s),
            Value::Array(v) => v.iter().filter_map(|x| x.as_str()).flat_map(split).collect(),
            _ => vec![],
        };
        let mut at = self.cur;
        match a["at"].as_str() {
            Some(w @ ("first" | "last")) if !what.is_empty() => {
                let x = what[0].strip_prefix("code:").unwrap_or(&what[0]).to_string();
                at = self.moment(&format!("{w} {x}"))?
            }
            Some(m) => at = self.moment(m)?,
            None => {
                if let Some((m, rest)) = what.first().and_then(|w| w.split_once(' ')).filter(|(m, _)| is_moment(m)) {
                    let two = [m.to_string(), rest.trim().to_string()];
                    what.splice(0..1, two);
                }
                let first = what.first().cloned().unwrap_or_default();
                let branch = |s: &str| s == "main" || s.strip_prefix('t').is_some_and(|n| n.parse::<u32>().is_ok());
                let is_moment = first.split_once('@').is_some_and(|(b, n)| branch(b) && !matches!(n, "plt" | "iat"))
                    || matches!(first.as_str(), "now" | "start" | "end" | "unpacked")
                    || ["now-", "now+", "first ", "last ", "end-", "start+"].iter().any(|p| first.starts_with(p))
                    || first.rsplit_once('#').is_some_and(|(_, n)| n.parse::<u64>().is_ok())
                    || matches!(self.notes.get(&first), Some(Note::Moment(_)))
                    || first.strip_prefix('t').is_some_and(|n| n.parse::<u32>().is_ok());
                if is_moment {
                    at = self.moment(&first)?;
                    what.remove(0);
                }
            }
        }
        self.goto(at)?;
        let given = !a["lines"].is_null();
        let asked = |w: &str| match w.strip_prefix("code:").map(|w| w.rsplit_once(':').map_or(w, |x| x.1)) {
            _ if given => 0,
            Some("all" | "rest") => 2000,
            Some(n) if n.contains("..") => 2000,
            Some(n) if w.matches(':').count() > 1 => expr::number(n)
                .filter(|n| *n <= 2000)
                .map_or(if n.starts_with("0x") { 2000 } else { 0 }, |n| 2 * n as usize + 2),
            None if w.starts_with("il:") && w.ends_with(['*', '!']) => 400,
            _ => 0,
        };
        let mut max = crate::say::lines(a);
        if what.is_empty() {
            what = vec!["place".into(), "code".into(), "regs".into()];
            if self.m.sys.ended.is_some() {
                what.remove(1);
            }
        }
        let mut r = Reply::new(self.full(at));
        r.put("at", self.name(at)).put("count", at.at);
        self.saves = a["save"] == true;
        self.asked_at = !a["at"].is_null() || at != self.cur;
        let mut values = vec![];
        if what.len() > 1000 {
            return Err(format!("{} at once are too many, the limit is 1,000", some(what.len() as u64, "item")));
        }
        let single = what.len() == 1;
        let wide = what.iter().map(|w| w.len()).max().unwrap_or(0).min(24);
        let now = self.m.sys.cur;
        if let Some(id) = a["thread"].as_u64() {
            let i = self.m.sys.threads.iter().position(|t| t.id as u64 == id && !t.dead);
            let i = i.ok_or(format!(
                "there is no thread {id} at this moment. pretend look {} threads lists them",
                self.id
            ))?;
            self.m.switch(i)
        }
        let real = self.front().map(|f| std::mem::replace(&mut self.m.cpu.regs, f));
        let plain = [
            "strings",
            "find",
            "names",
            "imports",
            "modules",
            "maps",
            "threads",
            "files",
            "file",
            "output",
            "stdout",
            "errors",
            "stderr",
            "input",
            "stdin",
            "net",
            "windows",
            "window",
            "screen",
            "picture",
            "screenshot",
            "branches",
            "il",
            "object",
            "dump",
            "repeats",
            "irql",
            "drivers",
            "devices",
            "callbacks",
            "timers",
        ];
        if real.is_some() && !what.iter().all(|w| plain.contains(&w.split(':').next().unwrap_or(""))) {
            r.line("registers at the program's call into the system");
        }
        let mut bad = None;
        let mut wrong = 0;
        for w in &what {
            max += asked(w);
            let v = self.item(w, &mut r, max, wide, single);
            if let Err(e) = self.brake.check() {
                bad = Some(e);
                break;
            }
            match v {
                Ok(v) => values.push(v),
                Err(e) => {
                    r.line(format!("{w}   error: {e}"));
                    values.push(json!({ "error": e }));
                    wrong += 1;
                    if wrong == what.len() {
                        bad = Some(e)
                    }
                }
            }
        }
        if let Some(x) = real {
            self.m.cpu.regs = x
        }
        self.m.switch(now);
        if let Some(e) = bad {
            return Err(e);
        }
        r.put("values", values);
        r.cut(max, "--lines with a higher number, or a smaller range");
        Ok(r)
    }

    fn code_addr(&mut self, s: &str) -> Res<u64> {
        match self.image_entry(s.trim()) {
            Some(at) => Ok(at),
            None => self.addr(s),
        }
    }

    pub fn own_places(&mut self, i: usize, max: usize) -> Vec<String> {
        let now = self.m.sys.cur;
        self.m.switch(i);
        let real = self.front().map(|f| std::mem::replace(&mut self.m.cpu.regs, f));
        let own = self.names.own(&mut self.m);
        let pc = self.m.cpu.regs.at();
        let found = std::cell::Cell::new(own.has(pc) as usize);
        let calls = self.names.walker(&mut self.m).walk(&mut self.m.cpu, 200, |ret| {
            found.set(found.get() + own.has(ret) as usize);
            found.get() >= max
        });
        let list: Vec<u64> =
            std::iter::once(pc).chain(calls.iter().map(|c| c.ret)).filter(|a| own.has(*a)).take(max).collect();
        let p = list.into_iter().map(|a| self.show_addr(a)).collect();
        if let Some(x) = real {
            self.m.cpu.regs = x
        }
        self.m.switch(now);
        p
    }

    pub fn asked_by(&mut self) -> Option<(String, String)> {
        let real = self.front().map(|f| std::mem::replace(&mut self.m.cpu.regs, f));
        let own = self.names.own(&mut self.m);
        let mut last = self.m.cpu.regs.at();
        let calls = self.names.walker(&mut self.m).walk(&mut self.m.cpu, 200, |ret| own.has(ret));
        let mut found = None;
        for ret in std::iter::once(last).chain(calls.iter().map(|c| c.ret)) {
            if own.has(ret) {
                let name = self.show_addr(last);
                let name = name.split('+').next().unwrap().split_once(' ').map_or("", |x| x.1);
                found = name.split_once('!').map(|n| (n.1.to_string(), self.show_addr(ret)));
                break;
            }
            last = ret
        }
        if let Some(x) = real {
            self.m.cpu.regs = x
        }
        found
    }

    fn item(&mut self, w: &str, r: &mut Reply, max: usize, wide: usize, single: bool) -> Res<Value> {
        let (head, rest) = match w.split_once(':') {
            Some((h, t)) => (h, Some(t)),
            None => (w, None),
        };
        let head = match head {
            "dump" if rest.is_some_and(|s| s.contains(':')) => "x",
            "registers" => "regs",
            "disasm" | "dis" => "code",
            "sections" | "memory" => "maps",
            "functions" | "symbols" | "exports" => "names",
            "backtrace" | "bt" => "callers",
            h => h,
        };
        let (head, rest) = if expr::number(head).is_some() && rest.is_some() { ("x", Some(w)) } else { (head, rest) };
        match (head, rest) {
            ("regs", None) => return Ok(self.regs(r)),
            ("xmm" | "vectors", None) => {
                let mut o = json!({});
                for i in 0..32 {
                    let slot = if i < 16 { i } else { i - 16 + pretend_core::cpu::reg::V16 as usize };
                    let b = expr::vector_bytes(&self.m.cpu.regs, slot as u8, 64);
                    let some = |b: &[u8]| b.iter().any(|x| *x != 0);
                    if some(&b) {
                        let more = [16..32, 32..64].map(|p| match some(&b[p.start..]) {
                            true => format!(" | {}", hex(&b[p])),
                            false => String::new(),
                        });
                        r.line(format!(
                            "xmm{i:<3} {}{}{}",
                            hex(&b[..16]),
                            more.concat(),
                            crate::reals::beside(&b[..16], false)
                        ));
                        o[format!("xmm{i}")] = plain(&b[..if some(&b[32..]) { 64 } else { 32 }]).into()
                    }
                }
                for i in 0..8 {
                    let v = self.m.cpu.regs.r[pretend_core::cpu::reg::K0 as usize + i];
                    if v != 0 {
                        r.line(format!("k{i:<5} {v:#x}"));
                        o[format!("k{i}")] = v.into()
                    }
                }
                return Ok(o);
            }
            ("x87", None) => {
                let x = self.m.cpu.regs.x87;
                r.line(format!("control {:#x}  status {:#x}", x.cw, x.status()));
                for i in 0..8usize {
                    let k = (x.top as usize + i) & 7;
                    if x.used >> k & 1 == 1 {
                        r.line(format!(
                            "st{i}  {:04x}:{:016x}   {:?}",
                            x.st[k].se,
                            x.st[k].m,
                            crate::reals::of_x87(x.st[k])
                        ));
                    }
                }
                return Ok(Value::Null);
            }
            ("place" | "moment", None) => {
                let pc = self.m.cpu.regs.at();
                let p = self.show_addr(pc);
                r.line(format!("next instruction at {p}, thread {}", self.m.tid()));
                for c in self.callers(3) {
                    r.line(format!("called from   {c}"));
                }
                if let Some(e) = &self.m.sys.ended {
                    r.line(format!("the program has ended here: {}", e.text));
                }
                return Ok(json!(p));
            }
            ("args", None) => {
                let l = self.args_here();
                r.line(l.clone());
                return Ok(json!(l));
            }
            ("object", Some(a)) => {
                let at = self.addr(a)?;
                let t = self.names.instance(&mut self.m, at, 2).ok_or(format!("{at:#x} is not a .NET object"))?;
                r.line(t.clone());
                return Ok(json!(t));
            }
            ("callers", None) => {
                let c = self.callers(max);
                let w = |i: usize| self.m.sys.threads[i].wait.as_ref().map(|w| w.on.starts_with("a message"));
                if w(self.m.sys.cur) == Some(false) {
                    if let Some(t) = (0..self.m.sys.threads.len()).find(|i| w(*i) == Some(true)) {
                        r.line(format!(
                            "of thread {}. The thread with the windows: --thread {}",
                            self.m.tid(),
                            self.m.sys.threads[t].id
                        ));
                    }
                }
                c.iter().for_each(|c| {
                    r.line(c.clone());
                });
                return Ok(json!(c));
            }
            ("code", _) => {
                let (at, part) = match rest {
                    None => (None, Part::Count(12)),
                    Some(s) if s.contains("..") => {
                        let (x, e) = s.split_once("..").unwrap();
                        let (x, e) = (self.addr(x)?, self.addr(e)?);
                        if e <= x {
                            return Err(format!("{s}: the end must be after the start"));
                        }
                        (Some(x), Part::Until(e))
                    }
                    Some(s) => match s.rsplit_once(':') {
                        Some((x, "all")) => (Some(self.code_addr(x)?), Part::All),
                        Some((x, "rest")) => (Some(self.code_addr(x)?), Part::Rest),
                        Some((x, n)) if expr::number(n).is_some() => {
                            let (x, n) = (self.code_addr(x)?, expr::number(n).unwrap());
                            (
                                Some(x),
                                if n > x && x > 0x1000 { Part::Until(n) } else { Part::Count(n.min(100_000) as usize) },
                            )
                        }
                        _ => (Some(self.code_addr(s)?), Part::Rest),
                    },
                };
                return Ok(self.code(at, part, max.saturating_sub(r.lines.len()), r));
            }
            ("x" | "hex" | "bytes" | "mem", Some(s)) => {
                let (x, n) = match s.rsplit_once(':') {
                    Some((x, n)) => (x, self.addr(n)?),
                    None => (s, 64),
                };
                let at = self.addr(x)?;
                let b = self.bytes(at, n).map_err(|e| self.read_as(x, e))?;
                if self.saves {
                    self.carry(r, &b)
                } else if b.len() <= 16 && !single {
                    r.line(format!("{w:<wide$}  {}  {}", hex(&b), printable(&b)));
                } else {
                    self.dump(at, &b, r, max);
                }
                return Ok(plain(&b).into());
            }
            ("ptrs" | "pointers", Some(s)) => {
                let (x, most) = match s.rsplit_once(':').filter(|x| expr::number(x.0).is_some() || !is_width(x.0)) {
                    Some((x, n)) => (x, Some(self.addr(n)?.min(1 << 16))),
                    None => (s, None),
                };
                let (at, word) = (self.addr(x)?, self.m.cpu.regs.bits as u64 / 8);
                let mut v = vec![];
                for i in 0..most.unwrap_or(64) {
                    let here = at.wrapping_add(i * word);
                    let p = expr::peek_n(&mut self.m.cpu, here, word as usize);
                    // without a number the table ends at the first entry that is no pointer
                    let Some(p) = p.filter(|p| most.is_some() || self.m.cpu.mem.region(*p).is_some()) else { break };
                    let mut to = self.pointer(p);
                    // next to other pointers even a short text is one
                    if let Some((t, _)) = any_text(&mut self.m.cpu, p).filter(|_| !to.contains('"')) {
                        to += &if to.is_empty() { format!("  -> {t}") } else { format!(" {t}") }
                    }
                    r.line(format!("{here:#x}  {p:#x}{to}"));
                    v.push(json!({"at": here, "to": p, "text": to.trim_start_matches("  -> ")}))
                }
                if v.is_empty() {
                    let p = self.bytes(at, word)?;
                    return Err(format!("no pointers at {at:#x}, it holds {}", hex(&p)));
                }
                return Ok(v.into());
            }
            ("f64" | "f32", Some(s)) => {
                let (x, n) = match s.rsplit_once(':') {
                    Some((x, n)) => (x, self.addr(n)?.min(1 << 20)),
                    None => (s, 1),
                };
                let size = if head == "f64" { 8 } else { 4 };
                let at = self.addr(x)?;
                let b = self.bytes(at, n * size)?;
                let v: Vec<f64> = b
                    .chunks_exact(size as usize)
                    .map(|c| crate::reals::from_bits(self.m.cpu.regs.number(c), size as u8))
                    .collect();
                for (i, l) in v.chunks(4).enumerate() {
                    let t: Vec<_> = l.iter().map(|x| crate::reals::show(*x, size as u8)).collect();
                    let at = if v.len() > 4 { format!("{:#x}", at + i as u64 * 4 * size) } else { w.to_string() };
                    r.line(format!("{at:<wide$}  {}", t.join("  ")));
                }
                return Ok(if v.len() == 1 { v[0].into() } else { v.into() });
            }
            ("s" | "text", Some(s)) => {
                // strings of Rust and Go have a length instead of a terminator
                let (at, len) = match crate::texts::with_length(s) {
                    Some((x, n)) => (self.addr(x)?, Some(self.addr(n)?.min(1 << 20) as usize)),
                    _ => (self.addr(s)?, None),
                };
                let mut b = vec![0; len.unwrap_or(65536)];
                let k = self.m.cpu.peek(at, &mut b);
                if k == 0 && len != Some(0) {
                    return Err(self.read_as(s, format!("nothing is mapped at {at:#x}")));
                }
                b.truncate(k);
                let is_wide = b.len() > 3 && b[1] == 0 && b[0] != 0 && b[3] == 0;
                let t = if is_wide {
                    let u: Vec<u16> = b
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .take_while(|c| *c != 0 || len.is_some())
                        .collect();
                    String::from_utf16_lossy(&u)
                } else {
                    let n = b.iter().position(|x| *x == 0 && len.is_none()).unwrap_or(k);
                    String::from_utf8_lossy(&b[..n]).into_owned()
                };
                r.line(format!("{w:<wide$}  {}{}", if is_wide { "L" } else { "" }, text(t.as_bytes(), 2000)));
                return Ok(t.into());
            }
            ("stack", _) => {
                let n = rest.and_then(expr::number).unwrap_or(12).min(100_000);
                let word = self.m.cpu.regs.bits as u64 / 8;
                let sp = self.m.cpu.regs.sp();
                let name = if self.m.cpu.regs.arch == Arch::X86 { "rsp" } else { "sp" };
                let mut v = vec![];
                for i in 0..n {
                    let at = sp.wrapping_add(word * i);
                    let Some(x) = expr::peek_n(&mut self.m.cpu, at, word as usize) else { break };
                    let note = self.pointer(x);
                    r.line(format!("{name}+{:<5} {at:#x}  {x:#x}{note}", format!("{:#x}", word * i)));
                    v.push(x)
                }
                return Ok(json!(v));
            }
            ("maps", None) => {
                let list: Vec<_> = self.m.cpu.mem.regions().cloned().collect();
                let mut v: Vec<(u64, u64, String, String)> = vec![];
                for g in list {
                    let p = |b: u8, c: char| if g.prot & b != 0 { c } else { '-' };
                    let prot = format!("{}{}{}", p(R, 'r'), p(W, 'w'), p(X, 'x'));
                    let name = match Names::module_of(&self.m, g.start) {
                        Some(m) => m.name,
                        None => match (&g.back, g.tag) {
                            (_, pretend_os::linux::load::TAG_STACK)
                                if matches!(self.m.sys.os, Os::Linux(_) | Os::Raw(_)) =>
                            {
                                "stack".into()
                            }
                            (Back::Shared(n), _) => format!("shared {n}"),
                            _ => String::new(),
                        },
                    };
                    match v.last_mut() {
                        Some(l) if l.1 == g.start && l.2 == prot && l.3 == name => l.1 = g.end,
                        _ => v.push((g.start, g.end, prot, name)),
                    }
                }
                for (a, b, p, n) in &v {
                    r.line(format!("{a:#014x} {:>10}  {p}  {n}", size(b - a)));
                }
                return Ok(v.iter().map(|(a, b, p, n)| json!({"start": a, "end": b, "prot": p, "name": n})).collect());
            }
            ("modules", part) => {
                let v = names::loaded(&self.m);
                let wanted = |n: &str| part.is_none_or(|p| n.to_lowercase().contains(&p.to_lowercase()));
                let mut out = vec![];
                for m in v.iter().filter(|m| wanted(&m.name)) {
                    r.line(format!("{:#014x} {:>10}  {}", m.base, size(m.size), m.path));
                    out.push(json!({"name": m.name, "path": m.path, "base": m.base, "size": m.size}))
                }
                out.extend(self.made_modules(part, r)?);
                return Ok(out.into());
            }
            (topic, None)
                if pretend_os::kernel::state::TOPICS.contains(&topic)
                    && matches!(self.m.sys.os, pretend_os::Os::Windows(_)) =>
            {
                let rows = pretend_os::kernel::state::look(&self.m, topic).unwrap_or(Ok(vec![]))?;
                if rows.is_empty() {
                    r.line(format!("there are no {topic} at this moment"));
                }
                rows.iter().for_each(|x| _ = r.line(x.0.clone()));
                return Ok(rows
                    .into_iter()
                    .map(|x| Value::Object(x.1.into_iter().map(|(k, v)| (k.to_string(), v.into())).collect()))
                    .collect());
            }
            ("threads", None) => {
                let mut v = vec![];
                let mut still = 0;
                for (i, t) in self.m.sys.threads.clone().iter().enumerate() {
                    let run = i == self.m.sys.cur;
                    let pc = if run { self.m.cpu.regs.at() } else { t.regs.at() };
                    let how = match &t.wait {
                        _ if t.dead => "has ended".into(),
                        Some(w) => {
                            let from = self.own_places(i, 1).pop().map_or(String::new(), |p| format!(", from {p}"));
                            format!("waits for {}{from}", w.on)
                        }
                        None if run => "is running".into(),
                        None => "ready to run".into(),
                    };
                    if !run && t.wait.as_ref().is_some_and(|w| pretend_os::kernel::state::is_idle(&w.on)) {
                        still += 1
                    } else {
                        let p = self.show_addr(pc);
                        r.line(format!("thread {} of process {}  {p}  {how}", t.id, t.pid));
                    }
                    v.push(json!({"id": t.id, "pid": t.pid, "pc": pc, "state": how}))
                }
                if still > 0 {
                    r.line(format!("and {still} idle system threads. --json lists them all"));
                }
                return Ok(v.into());
            }
            ("files", _) => {
                let part = rest.unwrap_or("").to_lowercase();
                let f = self.m.sys.world.files.clone();
                let mut v = vec![];
                for (p, how) in f.changed.iter().filter(|(p, _)| p.to_lowercase().contains(&part)) {
                    let n = f.find(p).and_then(|i| f.get(i)).map_or(0, |n| n.len());
                    r.line(format!("{how:<8} {:>10}  {p}", size(n)));
                    v.push(json!({"path": p, "what": how, "len": n}))
                }
                if v.is_empty() {
                    r.line("no file was changed");
                }
                return Ok(v.into());
            }
            ("file", Some(p)) => {
                let files = &self.m.sys.world.files;
                let mut p = p.to_string();
                let mut id = files.find(&files.meant(&p)).or_else(|| files.find(&p));
                if id.is_none() && !p.contains(['/', '\\']) {
                    let same: Vec<&String> = files
                        .changed
                        .keys()
                        .filter(|x| x.rsplit('/').next().is_some_and(|n| n.eq_ignore_ascii_case(&p)))
                        .collect();
                    if same.len() > 1 {
                        return Err(format!(
                            "several files are named {p}: {}",
                            same.iter().take(8).map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
                        )
                        .into());
                    }
                    if let Some(s) = same.first() {
                        id = files.find(s);
                        p = s.to_string()
                    }
                }
                let id = id.ok_or(format!(
                    "there is no file {p} inside the machine. pretend look {} files lists the changed ones",
                    self.id
                ))?;
                let n = self.m.sys.world.files.get(id).unwrap();
                if n.is_dir() {
                    let l = self.m.sys.world.files.list(id);
                    let names: Vec<String> = l.iter().map(|e| String::from_utf8_lossy(&e.name).into_owned()).collect();
                    names.iter().for_each(|n| {
                        r.line(n.clone());
                    });
                    return Ok(names.into());
                }
                let d = self.m.file_whole(id).unwrap_or_default();
                r.line(format!("{p}  {}", size(d.len() as u64)));
                self.content(&d, r, max);
                return Ok(if d.len() <= 16 << 20 { plain(&d).into() } else { Value::Null });
            }
            ("output" | "stdout" | "errors" | "stderr" | "error output" | "input" | "stdin", None) => {
                let d = match head {
                    "output" | "stdout" => self.m.sys.world.out[0].whole(),
                    "errors" | "stderr" | "error output" => self.m.sys.world.out[1].whole(),
                    _ => self.m.sys.world.input.data.clone(),
                };
                let read = if head.ends_with("in") || head == "input" {
                    format!(", {} read so far", count(self.m.sys.world.input.pos))
                } else {
                    String::new()
                };
                r.line(format!("{head}  {}{read}", size(d.len() as u64)));
                self.content(&d, r, max);
                return Ok(String::from_utf8_lossy(&d).into_owned().into());
            }
            ("repeats", p) => {
                let at = p.map(|p| self.addr(p)).transpose()?;
                return Ok(self.repeats(at.as_slice(), r)?.into());
            }
            ("net", None) => {
                let n = self.m.sys.world.net.clone();
                let mut v = vec![];
                let mut told: Vec<(String, u32, u64)> = vec![];
                for (i, c) in n.conns.iter() {
                    let to = c.host.as_deref().map_or(String::new(), |h| format!(" ({h})"));
                    let h = c.heard();
                    let mut how = c.encryption().map_or(String::new(), |v| format!(", {v}"));
                    if c.closed {
                        how += ", closed by the program"
                    }
                    if !c.sent.is_empty() && h.is_empty() {
                        let from = c.sent.len().saturating_sub(200);
                        how += &format!(
                            ", the program sent {}: {}{}",
                            some(c.sent.len() as u64, "byte"),
                            if from > 0 { "... " } else { "" },
                            text(&c.sent[from..], 200)
                        )
                    }
                    if !c.told.is_empty() {
                        let from = c.told.len().saturating_sub(200);
                        how += &format!(
                            ", got {}: {}{}",
                            some(c.told.len() as u64, "byte"),
                            if from > 0 { "... " } else { "" },
                            text(&c.told[from..], 200)
                        )
                    }
                    let to = if c.called { format!("{to} from outside, to port {}", c.addr[0].port()) } else { to };
                    let left = if h.is_empty() {
                        String::new()
                    } else {
                        format!(", sent and not answered: {}", text(&h, 200))
                    };
                    let line = format!("to {}{to}{how}{left}", c.addr[1]);
                    match told.iter_mut().find(|t| t.0 == line) {
                        Some(t) => t.2 += 1,
                        None => told.push((line, i, 1)),
                    }
                    v.push(json!({"id": i, "to": c.addr[1].to_string(), "host": c.host.as_deref(), "sent": plain(&h), "all": plain(&c.sent), "told": plain(&c.told), "closed": c.closed}))
                }
                for (line, i, times) in told {
                    let more = if times > 1 { format!(", the same {} times", count(times)) } else { String::new() };
                    r.line(format!("connection {i} {line}{more}"));
                }
                for port in pretend_os::net::listening(&self.m) {
                    r.line(format!("the program listens on port {port}. pretend run {} --set 'call:{port}=\"hello\"' simulates a client", self.id));
                    v.push(json!({"listens": port}))
                }
                if v.is_empty() {
                    let tried = self.m.sys.log.iter().filter(|e| crate::calls::kind(&e.what) == "net").count() as u64;
                    let more = if tried > 0 {
                        format!(". {}, pretend calls {} --kind net", some(tried, "attempt"), self.id)
                    } else {
                        String::new()
                    };
                    r.line(format!("no open connections{more}"));
                }
                return Ok(v.into());
            }
            ("windows" | "window" | "screen", None) => return Ok(self.windows(r, max, false)),
            ("picture" | "screenshot", _) => return self.picture(r, rest),
            ("strings", _) => return self.strings(rest.unwrap_or(""), r, max),
            ("find", Some(p)) => return self.find_bytes(p, r, max),
            ("il", _) => return self.il(rest.unwrap_or("main"), r),
            ("names", p) => {
                let p = p.unwrap_or("");
                if let Some((module, _)) = p.split_once('!') {
                    self.recognize_in(module)?
                }
                let v = self.names.having(&mut self.m, p, max.max(1000));
                let found = self.names.found.clone();
                let mut o = vec![];
                if self.modules().first().is_some_and(|m| m.name.eq_ignore_ascii_case(crate::open::HOST)) {
                    r.line(format!("the library is not loaded yet at this moment, pretend run {} loads it", self.id));
                }
                for (n, at) in &v {
                    let why = found.by_at.get(at).filter(|f| n.ends_with(&f.name)).map(|f| f.why());
                    r.line(match &why {
                        _ if *at == 0 => format!("{:>14}  {n}", "never compiled"),
                        Some(w) => format!("{at:#x}  {n:<20} {w}"),
                        None => format!("{at:#x}  {n}"),
                    });
                    o.push(json!({"name": n, "at": at, "why": why}))
                }
                if v.is_empty() {
                    r.line(format!("no name with {p:?} in it"));
                }
                self.found_lines(p, r);
                let more = Names::foreign(&self.m);
                if p.is_empty() && more > 0 {
                    r.line(format!(
                        "and those of {}. names:PART looks everywhere, names:MODULE! shows one file",
                        some(more, "system file")
                    ));
                }
                return Ok(o.into());
            }
            ("imports", _) => {
                let part = rest.unwrap_or("").to_lowercase();
                let mut v: Vec<(String, u64)> = self
                    .names
                    .imports(&mut self.m)
                    .into_iter()
                    .filter(|x| x.0.to_lowercase().contains(&part))
                    .collect();
                r.line(format!(
                    "the program imports {} from other files. Those it looks up at run time are not included",
                    some(v.len() as u64, "function")
                ));
                let mut line = String::new();
                for (n, at) in &v {
                    let t = format!("{at:#x} {}", n.rsplit_once('@').map_or(&n[..], |x| x.0));
                    if !line.is_empty() && line.len() + t.len() > 100 {
                        r.line(std::mem::take(&mut line));
                    }
                    line += &format!("{t}   ")
                }
                if !line.is_empty() {
                    r.line(line.trim_end().to_string());
                }
                let mut hidden: Vec<(String, u64)> = vec![];
                for (site, d) in self.detours(self.here_now().branch)? {
                    let Some(n) = d.to.and_then(|t| self.names.of(&mut self.m, t)) else { continue };
                    if n.to_lowercase().contains(&part) && !hidden.iter().any(|h| h.0 == n) {
                        hidden.push((n, site))
                    }
                }
                if !hidden.is_empty() {
                    let n = some(hidden.len() as u64, "function");
                    r.line(format!("the code that ran also calls {n} through the packer, first at:"));
                    hidden.iter().for_each(|(n, at)| _ = r.line(format!("{at:#x} {n}")));
                }
                v.extend(hidden);
                return Ok(v.iter().map(|(n, at)| json!({"name": n, "at": at})).collect());
            }
            ("branches", None) => {
                let mut v = vec![];
                for b in self.line.branches.values() {
                    let from = b.from.map_or(String::new(), |f| format!(" from {}", self.name(f)));
                    let state = match &b.state {
                        crate::timeline::State::Ready => "can continue".to_string(),
                        crate::timeline::State::Ended => "ended".into(),
                        crate::timeline::State::Stuck(w) => format!("waits: {w}"),
                        crate::timeline::State::Unknown(u) => format!("unknown {} {}", u.kind, u.name),
                    };
                    r.line(format!("{}{from}  to {}  {state}  {}", Session::branch_name(b.id), count(b.end), b.what));
                    v.push(json!({"name": Session::branch_name(b.id), "from": b.from.map(|f| self.name(f)), "end": b.end, "state": state, "what": b.what}))
                }
                return Ok(v.into());
            }
            ("dump", Some(p)) => {
                let at = self.asked_at.then(|| self.here_now());
                if let Some(d) = self.dump_made(p, at)? {
                    let save = if self.saves { "" } else { ". --save FILE writes it" };
                    r.line(format!("{p}: {} at {:#x}, {} as a file{save}", d.what, d.base, size(d.bytes.len() as u64)));
                    d.notes.iter().for_each(|n| _ = r.line(format!("  {n}")));
                    self.carry(r, &d.bytes);
                    return Ok(json!({"base": d.base, "size": d.bytes.len(), "notes": d.notes}));
                }
                let (at, b, what) = self.image(p)?;
                r.line(format!("{what} at {at:#x}, {}. --save FILE writes it", size(b.len() as u64)));
                self.carry(r, &b);
                return Ok(json!({"base": at, "size": b.len()}));
            }
            _ => {}
        }
        let mut e = self.expr(w)?.sized(self.m.cpu.regs.bits);
        if matches!(&e, Expr::Bin(expr::Op::Add | expr::Op::Sub, a, b) if matches!((&**a, &**b), (Expr::Num(0x1000..), Expr::Num(_))))
        {
            e = e.eval(&mut self.m).map_or(e, Expr::Num)
        }
        if let Expr::Num(n) = e {
            let run = self.m.cpu.mem.region(n).is_some_and(|g| g.prot & X != 0);
            let what = self.show_addr(n);
            if run {
                return Ok(self.code(Some(n), Part::Rest, max.saturating_sub(r.lines.len()), r));
            }
            r.line(format!("{w:<wide$}  {what}{}", self.pointer(n).replacen("  -> ", "  points to ", 1)));
            return Ok(n.into());
        }
        let v = e.eval(&mut self.m);
        let Some(v) = v else {
            r.line(format!("{w:<wide$}  not readable at this moment"));
            return Ok(Value::Null);
        };
        let show = match &e {
            Expr::Bin(op, ..)
                if (crate::expr::Op::Eq as u8..=crate::expr::Op::Sge as u8).contains(&(*op as u8))
                    || (*op as u8) < 2 =>
            {
                (v != 0).to_string()
            }
            _ if e.width() == 1 && (32..127).contains(&v) => format!("{v:#x} {:?}", v as u8 as char),
            _ if v < 10 => format!("{v}"),
            _ => {
                let p = self.pointer(v);
                format!("{v:#x} ({v}){p}")
            }
        };
        r.line(format!("{w:<wide$}  {show}"));
        Ok(v.into())
    }

    /// Adds how an address was read, if a width or a bracket in it can be read in more than one way.
    pub fn read_as(&mut self, text: &str, e: String) -> String {
        match self.expr(text) {
            Ok(x) if x.is_nested() => format!(
                "{e}. {text} was read as {}. A width covers the whole sum behind it, and a bracket right behind it ends it: u32:(rsp+4)+64",
                x.text(self.m.cpu.regs.arch)
            ),
            _ => e,
        }
    }

    fn pointer(&mut self, v: u64) -> String {
        if v < 0x1000 {
            return String::new();
        }
        if let Some(n) = self.names.of(&mut self.m, v) {
            let t = value_text(&mut self.m.cpu, v);
            return if t.contains('"') { format!("  -> {n} {t}") } else { format!("  -> {n}") };
        }
        let t = value_text(&mut self.m.cpu, v);
        if t.contains('"') {
            format!("  -> {t}")
        } else {
            String::new()
        }
    }

    pub fn bytes(&mut self, at: u64, n: u64) -> Res<Vec<u8>> {
        if n > 64 << 20 {
            return Err("the limit is 64 MB at once".into());
        }
        let mut b = vec![0; n as usize];
        let k = self.m.cpu.peek(at, &mut b);
        if k == 0 && n > 0 {
            return Err(format!("nothing is mapped at {at:#x}"));
        }
        b.truncate(k);
        Ok(b)
    }

    fn dump(&mut self, at: u64, b: &[u8], r: &mut Reply, max: usize) {
        let n = b.len().div_ceil(16);
        for (i, c) in b.chunks(16).enumerate() {
            let shown = i < max || i >= n - n.min(max);
            r.line(if shown {
                format!("{:#x}  {:<47}  {}", at + 16 * i as u64, hex(c), printable(c))
            } else {
                String::new()
            });
        }
        if b.len() > 16 {
            self.carry(r, b)
        }
    }

    fn content(&mut self, d: &[u8], r: &mut Reply, max: usize) {
        if self.saves {
            return self.carry(r, d);
        }
        let good = d.iter().take(4096).filter(|c| **c >= 32 || matches!(c, 9 | 10 | 13)).count();
        if good * 20 >= d.len().min(4096) * 19 {
            for l in d.strip_suffix(b"\n").unwrap_or(d).split(|c| *c == b'\n').take(max + 1) {
                r.line(text(l.strip_suffix(b"\r").unwrap_or(l), 300));
            }
        } else {
            for (i, c) in d.chunks(16).take(max + 1).enumerate() {
                r.line(format!("{:#06x}  {:<47}  {}", 16 * i, hex(c), printable(c)));
            }
        }
        self.carry(r, d)
    }

    /// Attaches the bytes for `--save` and for scripts. Many of them only on request, because
    /// encoding them takes several times their size.
    fn carry(&mut self, r: &mut Reply, b: &[u8]) {
        if self.saves || b.len() <= 4 << 20 {
            r.data["raw"]["b64"] = b64(b).into()
        }
    }

    fn regs_of_family(&mut self, r: &mut Reply) -> Value {
        let mut o = json!({});
        let f = self.m.cpu.regs.family();
        let mut fresh = true;
        for (name, slot) in f.regs {
            let regs = &self.m.cpu.regs;
            let size = regs.slot_size(*slot);
            let v = regs.read_slot(*slot);
            if matches!(slot, Slot::Zero | Slot::Pc)
                || matches!(slot, Slot::V(..) | Slot::Sys(..) | Slot::Special(_)) && v == 0
            {
                continue;
            }
            o[*name] = if size > 8 { format!("{v:#x}").into() } else { (v as u64).into() };
            let p = match slot {
                Slot::R(..) => self.pointer(v as u64),
                Slot::V(..) => crate::reals::beside(&v.to_le_bytes()[..size.min(16) as usize], false),
                _ => String::new(),
            };
            let plain = p.is_empty();
            let t = format!("{name:<4} {v:#x}{p}");
            match r.lines.last_mut() {
                Some(l) if !fresh && plain && l.len() < 76 && !l.contains("->") => {
                    let w = (l.len() + 1).next_multiple_of(26);
                    *l = format!("{l:<w$}{t}")
                }
                _ => {
                    r.line(t);
                }
            }
            fresh = false;
        }
        let pc = self.m.cpu.regs.read_slot(Slot::Pc) as u64;
        let p = self.show_addr(self.m.cpu.regs.at());
        r.line(format!("pc {p}"));
        o["pc"] = pc.into();
        o
    }

    fn regs(&mut self, r: &mut Reply) -> Value {
        if self.m.cpu.regs.arch != Arch::X86 {
            return self.regs_of_family(r);
        }
        let mut o = json!({});
        let bits = self.m.cpu.regs.bits;
        let n = if bits == 64 { 16 } else { 8 };
        for (i, name) in REGS[..n].iter().enumerate() {
            let (k, _, _) = expr::reg_named(name).unwrap();
            let v = self.m.cpu.regs.r[k as usize];
            let name = if bits == 64 { name.to_string() } else { format!("e{}", &name[1..]) };
            let p = self.pointer(v);
            let plain = p.is_empty();
            let t = format!("{name:<3} {v:#x}{p}");
            match r.lines.last_mut() {
                Some(l) if i > 0 && plain && l.len() < 76 && l.starts_with(['r', 'e']) && !l.contains("->") => {
                    let w = (l.len() + 1).next_multiple_of(26);
                    *l = format!("{l:<w$}{t}")
                }
                _ => {
                    r.line(t);
                }
            }
            o[name] = v.into();
        }
        let f = self.m.cpu.regs.eflags();
        let names = [("CF", 1), ("PF", 4), ("AF", 0x10), ("ZF", 0x40), ("SF", 0x80), ("DF", 0x400), ("OF", 0x800)];
        let set: Vec<&str> = names.iter().filter(|x| f & x.1 != 0).map(|x| x.0).collect();
        let pc = self.m.cpu.regs.at();
        let p = self.show_addr(pc);
        r.line(format!("{} {p}   flags {f:#x} {}", if bits == 64 { "rip" } else { "eip" }, set.join(" ")));
        o["pc"] = pc.into();
        o["eflags"] = f.into();
        o
    }

    pub fn readable(&mut self) -> Vec<(u64, u64)> {
        let mut list: Vec<(u64, u64)> = vec![];
        for g in self.m.cpu.mem.regions().filter(|g| g.prot & (R | X | W) != 0) {
            match list.last_mut() {
                Some(l) if l.1 == g.start => l.1 = g.end,
                _ => list.push((g.start, g.end)),
            }
        }
        let mods = self.modules();
        let rank = |a: u64| {
            mods.iter().position(|m| a >= m.base && a < m.base + m.size).map_or(1, |i| if i == 0 { 0 } else { 2 })
        };
        list.sort_by_key(|x| (rank(x.0), x.0));
        list
    }

    fn find_bytes(&mut self, p: &str, r: &mut Reply, max: usize) -> Res<Value> {
        let pats = pattern(p)?;
        if pats[0].len() > 256 {
            return Err("a search pattern is limited to 256 bytes".into());
        }
        let mut v: Vec<u64> = vec![];
        let mut known = HashSet::new();
        let mut total = 0u64;
        let most = max.clamp(1000, 20_000);
        let list = self.readable();
        self.pieces(&list, |at, b, new| {
            for q in &pats {
                let Some(k) = q.iter().position(|x| x.is_some()) else { continue };
                let first = q[k].unwrap();
                for (i, _) in b.iter().enumerate().filter(|(_, x)| **x == first) {
                    let Some(s) = i.checked_sub(k) else { continue };
                    if s < new
                        && s + q.len() <= b.len()
                        && q.iter().zip(&b[s..]).all(|(x, y)| x.is_none_or(|x| x == *y))
                    {
                        total += 1;
                        if v.len() < most && known.insert(at + s as u64) {
                            v.push(at + s as u64)
                        }
                    }
                }
            }
        })?;
        let rest = if total > most as u64 {
            format!(", only the first {most} are listed. A longer pattern finds fewer places")
        } else {
            String::new()
        };
        r.line(format!("{} for {p}{rest}", some(total, "place")));
        for a in &v {
            let n = self.show_addr(*a);
            let b = self.bytes(*a, 16)?;
            r.line(format!("{n}  {}  {}", hex(&b), printable(&b)));
        }
        Ok(json!(v))
    }

    /// The memory of a module or region as one piece, for other tools. The section headers of a PE
    /// file describe its layout in memory.
    pub fn image(&mut self, p: &str) -> Res<(u64, Vec<u8>, String)> {
        let m = self.modules().into_iter().find(|m| {
            m.name.eq_ignore_ascii_case(p) || m.name.split('.').next().is_some_and(|n| n.eq_ignore_ascii_case(p))
        });
        let (at, end, what) = match m {
            Some(m) => (m.base, m.base + m.size, m.name),
            None => {
                let a = self.addr(p)?;
                match Names::module_of(&self.m, a) {
                    Some(m) => (m.base, m.base + m.size, m.name),
                    None => {
                        let g = self.m.cpu.mem.region(a).ok_or(format!("nothing is mapped at {a:#x}"))?;
                        (g.start, g.end, "memory".into())
                    }
                }
            }
        };

        const MOST: u64 = 1 << 28;
        let what =
            if end - at > MOST { format!("the first {} of {} of {what}", size(MOST), size(end - at)) } else { what };
        let mut b = vec![0u8; (end - at).min(MOST) as usize];
        for (i, c) in b.chunks_mut(4096).enumerate() {
            self.m.cpu.peek(at + 4096 * i as u64, c);
        }
        if b.starts_with(b"MZ") {
            let u16_at = |b: &[u8], o: usize| b.get(o..o + 2).map(|x| u16::from_le_bytes([x[0], x[1]]) as usize);
            let u32_at = |b: &[u8], o: usize| b.get(o..o + 4).map(|x| u32::from_le_bytes(x.try_into().unwrap()));
            if let Some(pe) = u32_at(&b, 0x3c).map(|x| x as usize).filter(|x| b.get(*x..*x + 4) == Some(b"PE\0\0")) {
                let (n, opt) = (u16_at(&b, pe + 6).unwrap_or(0), u16_at(&b, pe + 20).unwrap_or(0));
                if let Some(a) = u32_at(&b, pe + 24 + 32).filter(|_| pe + 24 + 40 <= b.len()) {
                    b[pe + 24 + 36..pe + 24 + 40].copy_from_slice(&a.to_le_bytes());
                    for i in 0..n {
                        let s = pe + 24 + opt + 40 * i;
                        if s + 40 > b.len() {
                            break;
                        }
                        let (vs, va) = (u32_at(&b, s + 8).unwrap(), u32_at(&b, s + 12).unwrap());
                        b[s + 16..s + 20].copy_from_slice(&vs.div_ceil(a.max(1)).wrapping_mul(a).to_le_bytes());
                        b[s + 20..s + 24].copy_from_slice(&va.to_le_bytes());
                    }
                }
            }
        }
        Ok((at, b, what))
    }
}

pub fn printable(b: &[u8]) -> String {
    b.iter().map(|c| if (32..127).contains(c) { *c as char } else { '.' }).collect()
}

pub const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
pub fn b64(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            s.push(if i <= c.len() { B64[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' })
        }
    }
    s
}

pub fn unb64(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let (mut n, mut k) = (0u32, 0);
    for c in s.bytes().filter(|c| !c.is_ascii_whitespace() && *c != b'=') {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        n = n << 6 | v as u32;
        k += 1;
        if k == 4 {
            out.extend(&n.to_be_bytes()[1..]);
            (n, k) = (0, 0)
        }
    }
    match k {
        0 => {}
        2 => out.push((n >> 4) as u8),
        3 => out.extend(&((n >> 2) as u16).to_be_bytes()),
        _ => return None,
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texts() {
        for n in 0..70u8 {
            let b: Vec<u8> = (0..n).map(|x| x.wrapping_mul(37)).collect();
            assert_eq!(unb64(&b64(&b)).unwrap(), b);
        }
        assert_eq!(b64(b"hello"), "aGVsbG8=");
        assert_eq!(split("a, b[1,2], 'x,y' ,c"), ["a", "b[1,2]", "'x,y'", "c"]);
        assert_eq!(split("main@3,211,179, regs"), ["main@3,211,179", "regs"]);
        assert_eq!(
            split("click:120, 40, click:0x1003a@7,8,key:Enter, click:104"),
            ["click:120, 40", "click:0x1003a@7,8", "key:Enter", "click:104"]
        );
        assert_eq!(at_behind(&serde_json::json!({"what": "steps t1@5,000"})).unwrap()["at"], "t1@5,000");
        assert_eq!(pattern("90 ?? c3").unwrap(), [vec![Some(0x90), None, Some(0xc3)]]);
        assert_eq!(pattern("\"ab\"").unwrap()[1].len(), 4);
        assert_eq!(pattern("password").unwrap().len(), 2);
        assert_eq!(pattern("L\"ab\"").unwrap(), [[b'a', 0, b'b', 0].map(Some)]);
        assert_eq!(pattern("L'ab'").unwrap(), pattern("L\"ab\"").unwrap());
        assert_eq!(pattern("Lab").unwrap()[0].len(), 3);
    }
}
