//! Formats calls made by drivers: arguments by name and by what they point to.

use super::*;
use crate::machine::Arg;

pub static SIGNS: OnceLock<fn(&str) -> Option<&'static str>> = OnceLock::new();

pub fn num(name: &'static str, v: u64) -> Arg {
    Arg { name: name.into(), value: v, text: if name == "size" { v.to_string() } else { hex(v) } }
}

pub fn quote(t: &str) -> String {
    let short: String = t.chars().take(200).collect();
    format!("{:?}{}", short, if short.len() < t.len() { "..." } else { "" })
}

fn sign(name: &str) -> Option<(&'static str, Vec<(&'static str, &'static str)>)> {
    match name {
        "ExAcquirePushLockExclusiveEx"
        | "ExReleasePushLockExclusiveEx"
        | "ExAcquirePushLockSharedEx"
        | "ExReleasePushLockSharedEx" => return Some(("void", vec![("lock", "usize"), ("flags", "u32")])),
        "ObfDereferenceObject" | "ObfReferenceObject" => return Some(("isize", vec![("object", "usize")])),
        "EtwRegisterClassicProvider" => {
            let args = [
                ("providerid", "&guid"),
                ("type", "u32"),
                ("enablecallback", "code"),
                ("callbackcontext", "&void"),
                ("reghandle", "*i64"),
            ];
            return Some(("NTSTATUS", args.to_vec()));
        }
        "WmiTraceMessage" => {
            let args = [
                ("loggerhandle", "u64"),
                ("messageflags", "u32"),
                ("messageguid", "&guid"),
                ("messagenumber", "u16"),
                ("data", "usize"),
            ];
            return Some(("NTSTATUS", args.to_vec()));
        }
        _ => {}
    }
    let f = SIGNS.get()?;
    let s = f(name).or_else(|| f(&format!("Zw{}", name.strip_prefix("Nt")?)))?;
    let mut w = s.splitn(3, ' ');
    let (_, back, args) = (w.next()?, w.next()?, w.next().unwrap_or(""));
    Some((back, args.split(',').filter_map(|a| a.split_once(':')).collect()))
}

const FEW: usize = 4;

pub fn list(w: &Windows, m: &mut Machine, name: &str, a: &[u64]) -> Vec<Arg> {
    match sign(name) {
        Some((_, args)) => args
            .iter()
            .zip(a)
            .enumerate()
            .map(|(i, ((n, t), v))| Arg {
                name: (*n).into(),
                value: *v,
                text: number_of(w, n, *v)
                    .or_else(|| etw::shown(w, m, name, n, i, a))
                    .unwrap_or_else(|| value(w, m, t, *v)),
            })
            .collect(),
        None => a
            .iter()
            .take(FEW)
            .enumerate()
            .map(|(i, v)| Arg { name: format!("a{}", i + 1).into(), value: *v, text: value(w, m, "usize", *v) })
            .collect(),
    }
}

/// Process and thread IDs have the type `HANDLE` in the headers but are not handles.
fn number_of(w: &Windows, name: &str, v: u64) -> Option<String> {
    match name {
        "processid" => Some(match u32::try_from(v).ok().filter(|p| w.ke().procs.contains_key(p)) {
            Some(p) => format!("{v} ({})", w.process_name(p)),
            None => v.to_string(),
        }),
        "threadid" => Some(v.to_string()),
        _ => None,
    }
}

pub fn args(w: &Windows, m: &mut Machine, name: &str, a: &[u64]) -> String {
    let l: Vec<String> = list(w, m, name, a).iter().map(|a| format!("{}={}", a.name, a.text)).collect();
    l.join(", ")
}

pub fn result(w: &Windows, m: &mut Machine, name: &str, v: u64, irql: u8) -> String {
    let back = sign(name).map_or("", |s| s.0);
    let t = match back {
        "NTSTATUS" => crate::windows::show::status(v as u32 as u64).to_string(),
        "void" => String::new(),
        "u8" | "bool" | "BOOLEAN" => (v as u8).to_string(),
        "u32" | "i32" => format!("{:#x}", v as u32),
        _ => value(w, m, "usize", v),
    };
    match irql {
        0 => t,
        n if t.is_empty() => format!("at IRQL {n}"),
        n => format!("{t}   at IRQL {n}"),
    }
}

fn value(w: &Windows, m: &mut Machine, t: &str, v: u64) -> String {
    let small = |n: u32| {
        let v = v & ((1 << n) - 1);
        if v < 10 {
            v.to_string()
        } else {
            hex(v)
        }
    };
    match t {
        "u8" | "i8" | "bool" => return small(8),
        "u16" | "i16" => return small(16),
        "u32" | "i32" | "bool32" => return small(32),
        "HANDLE" | "handle" => return if v == 0 { "0".into() } else { w.handle_text(m, v) },
        _ => {}
    }
    if v < 0x1_0000 {
        return if v < 10 { v.to_string() } else { hex(v) };
    }
    if t.contains("UNICODE_STRING") && t.starts_with('&') {
        return text(m, v).map_or(hex(v), |t| quote(&t));
    }
    if t.contains("OBJECT_ATTRIBUTES") {
        if let Some(n) = attr(m, v).ok().and_then(|a| a.name) {
            return quote(&n);
        }
    }
    if matches!(t, "&str8" | "&i8") {
        return quote(&bytes_text(m, v, 200));
    }
    if t == "&str16" {
        return quote(&cm::short_text(m, v));
    }
    if let Some(x) = w.thing_text(v) {
        return format!("{v:#x} ({x})");
    }
    if w.image_at(v).is_some() {
        return w.place_name(v);
    }
    hex(v)
}

pub fn bytes_text(m: &Machine, at: u64, most: usize) -> String {
    let mut b = vec![0; most];
    let n = m.cpu.peek(at, &mut b);
    let n = b[..n].iter().position(|c| *c == 0).unwrap_or(n);
    String::from_utf8_lossy(&b[..n]).into_owned()
}

pub fn routine_result(what: &str, v: u64, _: u64, irql: u64) -> String {
    let begins = |l: &[&str]| l.iter().any(|p| what.starts_with(p));
    let t = match () {
        _ if begins(&["DriverEntry", "IRP_MJ", "completion", "registry callback"]) => {
            crate::windows::show::status(v as u32 as u64).to_string()
        }
        _ if begins(&[
            "DPC",
            "APC",
            "thread",
            "work item",
            "cancel",
            "image callback",
            "process callback",
            "trace callback",
            "callback",
            "bugcheck",
            "bug check",
        ]) =>
        {
            String::new()
        }
        _ => hex(v),
    };
    if irql > 0 {
        format!("{t}   at IRQL {irql}").trim_start().to_string()
    } else {
        t
    }
}

#[derive(Default)]
struct Spec {
    left: bool,
    zero: bool,
    width: usize,
    long: bool,
    wide: Option<bool>,
    most: Option<usize>,
}

impl Spec {
    fn text(&self, t: String) -> String {
        self.put(match self.most {
            Some(n) => t.chars().take(n).collect(),
            None => t,
        })
    }

    fn number(&self, t: String) -> String {
        let (sign, digits) = t.strip_prefix('-').map_or(("", &t[..]), |d| ("-", d));
        let few = match self.most {
            Some(n) => n.min(200),
            None if self.zero && !self.left => self.width.saturating_sub(sign.len()),
            None => 0,
        };
        Spec { zero: false, ..*self }.put(format!("{sign}{digits:0>few$}"))
    }

    fn put(&self, t: String) -> String {
        let w = self.width;
        match () {
            _ if self.left => format!("{t:<w$}"),
            _ if self.zero => format!("{t:0>w$}"),
            _ => format!("{t:>w$}"),
        }
    }
}

pub fn printed(m: &mut Machine, format: u64, list: &[u64]) -> String {
    let f: Vec<char> = bytes_text(m, format, 1024).chars().collect();
    let (mut out, mut i) = (String::new(), 0);
    let mut arg = list.iter().copied();
    while i < f.len() && out.len() < 2000 {
        if f[i] != '%' {
            out.push(f[i]);
            i += 1;
            continue;
        }
        i += 1;
        let mut s = Spec::default();
        let mut dot = false;
        while let Some(c) = f.get(i) {
            match c {
                '-' => s.left = true,
                '0' if s.width == 0 && !dot => s.zero = true,
                '+' | ' ' | '#' => {}
                '.' => {
                    dot = true;
                    s.most = Some(0)
                }
                '*' if dot => s.most = Some(arg.next().unwrap_or(0) as u32 as usize).filter(|n| *n >> 31 == 0),
                '*' => s.width = arg.next().unwrap_or(0).min(200) as usize,
                c if c.is_ascii_digit() && !dot => s.width = (s.width * 10 + c.to_digit(10).unwrap() as usize).min(200),
                c if c.is_ascii_digit() => {
                    s.most = Some((s.most.unwrap_or(0) * 10 + c.to_digit(10).unwrap() as usize).min(1 << 20))
                }
                _ => break,
            }
            i += 1
        }
        while let Some(c) = f.get(i) {
            match c {
                'I' if f.get(i + 1) == Some(&'3') => i += 2,
                'I' if f.get(i + 1) == Some(&'6') => {
                    s.long = true;
                    i += 2
                }
                'I' | 'z' | 'j' | 't' => s.long = true,
                'l' => {
                    s.long |= f.get(i + 1) == Some(&'l') || s.wide == Some(true);
                    s.wide = Some(true)
                }
                'w' => s.wide = Some(true),
                'h' => s.wide = Some(false),
                _ => break,
            }
            i += 1
        }
        let Some(k) = f.get(i).copied() else { break };
        i += 1;
        if k == '%' {
            out.push('%');
            continue;
        }
        let v = arg.next().unwrap_or(0);
        let n = if s.long { v } else { v as u32 as u64 };
        out += &match k {
            'd' | 'i' => s.number(if s.long { (v as i64).to_string() } else { (v as i32).to_string() }),
            'u' => s.number(n.to_string()),
            'x' => s.number(format!("{n:x}")),
            'X' => s.number(format!("{n:X}")),
            'p' => format!("{v:016X}"),
            'c' | 'C' => (v as u8 as char).to_string(),
            's' if s.wide == Some(true) => s.text(cm::short_text(m, v)),
            'S' if s.wide != Some(false) => s.text(cm::short_text(m, v)),
            's' | 'S' => s.text(bytes_text(m, v, 512)),
            'Z' if s.wide == Some(true) => text(m, v).unwrap_or_default(),
            'Z' => {
                let (n, p) = (peek_n(m, v, 2), peek_n(m, v + 8, 8));
                let mut b = vec![0; n as usize];
                m.cpu.peek(p, &mut b);
                String::from_utf8_lossy(&b).into_owned()
            }
            c => format!("%{c}"),
        }
    }
    out
}
