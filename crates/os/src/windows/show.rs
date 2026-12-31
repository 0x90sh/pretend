//! Renders the arguments and results of calls as text.

use super::*;
use crate::machine::Arg;
use std::fmt::Write;

fn names() -> &'static HashMap<u32, &'static str> {
    static NAMES: OnceLock<HashMap<u32, &'static str>> = OnceLock::new();
    NAMES.get_or_init(|| {
        let l = include_str!("status.txt").lines();
        l.map(|l| (u32::from_str_radix(&l[..8], 16).unwrap(), &l[9..])).collect()
    })
}

pub fn status_named(name: &str) -> Option<u32> {
    match name.strip_prefix("STATUS_")? {
        "SUCCESS" => Some(0),
        n => names().iter().find(|x| *x.1 == n).map(|x| *x.0),
    }
}

pub fn status(v: u64) -> Box<str> {
    match v as u32 {
        0 => "0".into(),
        s => match names().get(&s) {
            Some(n) if v >> 32 == 0 || v >> 32 == 0xffff_ffff => (*n).into(),
            _ => format!("{v:#x}").into(),
        },
    }
}

pub fn full_name(n: &'static str) -> crate::event::Text {
    static FULL: OnceLock<HashMap<&'static str, String>> = OnceLock::new();
    let m = FULL.get_or_init(|| rows().keys().map(|k| (*k, format!("Nt{k}"))).collect());
    m[n].as_str().into()
}

pub fn line(args: &[Arg]) -> String {
    let mut s = String::new();
    for a in args {
        if !s.is_empty() {
            s += ", "
        }
        let _ = write!(s, "{}={}", a.name, a.text);
    }
    s
}

fn peek_u64(m: &mut Machine, at: u64) -> Option<u64> {
    let mut b = [0; 8];
    (m.cpu.peek(at, &mut b) == 8).then(|| u64::from_le_bytes(b))
}

fn peek_text(m: &mut Machine, at: u64) -> Option<String> {
    let len = (peek_u64(m, at)? as u16 as usize).min(600);
    let p = peek_u64(m, at + 8)?;
    let mut b = vec![0; len & !1];
    let n = m.cpu.peek(p, &mut b);
    Some(from_wide(&b[..n & !1]))
}

impl Windows {
    pub fn handle_text(&self, m: &Machine, h: u64) -> String {
        match h {
            0 => return "0".into(),
            u64::MAX => return "this process".into(),
            0xffff_ffff_ffff_fffe => return "this thread".into(),
            0xffff_ffff_ffff_fffc => return "its token".into(),
            0xffff_ffff_ffff_fffb => return "thread token".into(),
            0xffff_ffff_ffff_fffa => return "effective token".into(),
            _ => {}
        }
        let e = self.procs.get(&m.pid()).and_then(|p| p.handles.get(&(h as u32 & !3)));
        let Some(o) = e.and_then(|e| self.objs.get(e.obj)) else { return format!("{h:#x} (no such handle)") };
        let what = self.describe(o);
        format!("{h:#x} {what}")
    }

    pub fn describe(&self, o: &Obj) -> String {
        let kind = o.kind.type_name();
        match &o.kind {
            Ob::File(f) => format!("{kind} {}", f.path),
            Ob::Key(k) => format!("{kind} {}", self.path_of_key(*k)),
            Ob::Process(p) => format!("{kind} {} {}", p, self.procs.get(p).map_or("", |p| &p.name)),
            Ob::Thread(t) => format!("{kind} {t}"),
            _ if !o.name.is_empty() => format!("{kind} {}", o.name),
            _ => kind.into(),
        }
    }
}

const WIDE: [&str; 13] = [
    "size", "zerobits", "commit", "key", "context", "info", "arg1", "arg2", "arg3", "argument", "stack", "maxstack",
    "reserve",
];

pub fn date(t: u64) -> String {
    let s = (t / 10_000_000) as i64 - 11_644_473_600;
    let (day, s) = (s.div_euclid(86_400), s.rem_euclid(86_400));
    // 719468 days from 0000-03-01 to 1970-01-01; years start in March
    let z = day + 719_468;
    let (era, d) = (z.div_euclid(146_097), z.rem_euclid(146_097));
    let y = (d - d / 1460 + d / 36_524 - d / 146_096) / 365;
    let d = d - (365 * y + y / 4 - y / 100);
    let k = (5 * d + 2) / 153;
    let (d, m) = (d - (153 * k + 2) / 5 + 1, if k < 10 { k + 3 } else { k - 9 });
    format!("{}-{m:02}-{d:02} {:02}:{:02}:{:02}", era * 400 + y + (m <= 2) as i64, s / 3600, s / 60 % 60, s % 60)
}

fn value(m: &mut Machine, class: u64, at: u64) -> Option<String> {
    let mut h = [0u8; 20];
    let n = m.cpu.peek(at, &mut h);
    let w = |i: usize| u32::from_le_bytes(h[4 * i..4 * i + 4].try_into().unwrap());
    let (from, len) = match class as u32 {
        1 if n == 20 => (w(2), w(3)),
        2 if n >= 12 => (12, w(2)),
        _ => return None,
    };
    let mut b = vec![0; len.min(200) as usize];
    let k = m.cpu.peek(at.wrapping_add(from as u64), &mut b);
    b.truncate(k);
    Some(match w(1) {
        1 | 2 => format!("{:?}", from_wide(&b[..k & !1]).trim_end_matches('\0')),
        4 if k == 4 => format!("{:#x}", u32::from_le_bytes(b.try_into().unwrap())),
        _ => crate::linux::show::data(&b, 48, len as u64),
    })
}

/// The fields that matter of what a query fills, by the name of the call and its class: name, offset
/// and type. All structures are those of 64-bit code.
const FIELDS: &[(&str, u32, &str)] = &[
    ("QuerySystemInformation", 0, "pagesize:8:4 pages:12:4 processors:56:1"),
    ("QuerySystemInformation", 1, "architecture:0:2 level:2:2 revision:4:2"),
    ("QuerySystemInformation", 3, "started:0:t now:8:t"),
    ("QuerySystemInformation", 35, "debuggerenabled:0:1 debuggernotpresent:1:1"),
    ("QuerySystemInformation", 103, "codeintegrity:4:x"),
    ("QuerySystemInformation", 149, "debuggerallowed:0:1 debuggerenabled:1:1 debuggerpresent:2:1"),
    ("QueryInformationProcess", 0, "status:0:x peb:8:X id:32:8 parent:40:8"),
    ("QueryInformationProcess", 4, "created:0:t"),
    ("QueryInformationProcess", 7, "debugport:0:X"),
    ("QueryInformationProcess", 26, "peb32:0:X"),
    ("QueryInformationProcess", 30, "debugobject:0:X"),
    ("QueryInformationProcess", 31, "nodebug:0:4"),
    ("QueryInformationThread", 17, "hidden:0:1"),
    ("QueryInformationToken", 18, "elevationtype:0:4"),
    ("QueryInformationToken", 20, "elevated:0:4"),
    ("QueryVolumeInformationFile", 1, "created:0:t serial:8:x"),
    ("QueryVolumeInformationFile", 3, "units:0:8 freeunits:8:8 sectors:16:4 sectorsize:20:4"),
    ("QueryVolumeInformationFile", 4, "type:0:x characteristics:4:x"),
    ("QueryVolumeInformationFile", 5, "attributes:0:x"),
    ("QueryVolumeInformationFile", 7, "units:0:8 freeunits:8:8 sectors:24:4 sectorsize:28:4"),
    ("QueryInformationFile", 4, "created:0:t written:16:t attributes:32:x"),
    ("QueryInformationFile", 5, "size:8:8 folder:21:1"),
    ("QueryInformationFile", 14, "position:0:8"),
    ("QueryAttributesFile", 0, "created:0:t written:16:t attributes:32:x"),
    ("QueryFullAttributesFile", 0, "created:0:t written:16:t size:40:8 attributes:48:x"),
];

fn fields(m: &mut Machine, what: &str, at: u64) -> Option<String> {
    let mut out = String::new();
    for f in what.split(' ') {
        let mut p = f.split(':');
        let (name, from, kind) = (p.next()?, p.next()?.parse::<u64>().ok()?, p.next()?);
        let size = match kind {
            "1" => 1,
            "2" => 2,
            "4" | "x" => 4,
            _ => 8,
        };
        let mut b = [0; 8];
        if m.cpu.peek(at + from, &mut b[..size]) < size {
            return None;
        }
        let v = u64::from_le_bytes(b);
        let text = match kind {
            "x" | "X" => format!("{v:#x}"),
            "t" => date(v),
            _ => v.to_string(),
        };
        let _ = write!(out, "{}{name} {text}", if out.is_empty() { "" } else { ", " });
    }
    Some(format!("{{{out}}}"))
}

pub fn after(m: &mut Machine, row: Option<&'static Row>, a: &A, ret: u64, args: &mut [Arg]) {
    let Some(row) = row else { return };
    // warnings such as BUFFER_OVERFLOW fill in the output as well
    if ret as u32 >> 30 == 3 {
        return;
    }
    let class = row.args.iter().position(|x| x.0 == "class").map_or(0, |i| a[i] as u32);
    let out = row.args.iter().position(|x| x.1 == "p" && matches!(x.0, "buffer" | "info"));
    if let (Some(f), Some(i)) = (FIELDS.iter().find(|f| f.0 == row.name && f.1 == class), out) {
        if let (Some(t), Some(x), 0) = (fields(m, f.2, a[i]), args.get_mut(i), ret as u32) {
            x.text = t
        }
    }
    for (i, (_, kind)) in row.args.iter().enumerate() {
        let v = a[i];
        let of = |k: &str| k[2..].parse::<usize>().unwrap_or(0);
        let text = match *kind {
            _ if v == 0 => None,
            "H" => peek_u64(m, v).map(|h| format!("{:#x}", h as u32)),
            "q" => peek_u64(m, v).map(|n| n.to_string()),
            "t" => peek_u64(m, v).map(date),
            "m" if ret as u32 != 0 => match (peek_u64(m, v), peek_u64(m, v + 8), peek_u64(m, v + 16)) {
                (Some(h), Some(n), Some(w)) => Some(format!("{} for {:#x} ({:#x})", msg::name(n as u32), h as u32, w)),
                _ => None,
            },
            k if k.starts_with("o:") || k.starts_with("O:") => {
                let n = if k.starts_with('o') { peek_u64(m, a[of(k)].wrapping_add(8)) } else { peek_u64(m, a[of(k)]) };
                n.filter(|n| *n <= 1 << 32 && ret as u32 != st::PENDING).map(|n| {
                    let mut b = vec![0; n.min(80) as usize];
                    let k = m.cpu.peek(v, &mut b);
                    crate::linux::show::data(&b[..k], 80, n)
                })
            }
            k if k.starts_with("v:") => value(m, a[of(k)], v),
            _ => None,
        };
        if let (Some(t), Some(x)) = (text, args.get_mut(i)) {
            x.text = t
        }
    }
}

pub fn args(w: &Windows, m: &mut Machine, row: Option<&'static Row>, a: &A) -> Vec<Arg> {
    let Some(row) = row else {
        return (0..12)
            .map(|i| Arg { name: format!("arg{i}").into(), value: a[i], text: format!("{:#x}", a[i]) })
            .collect();
    };
    let mut out = Vec::with_capacity(row.args.len());
    for (i, (name, kind)) in row.args.iter().enumerate() {
        let v = a[i];
        let hex = || format!("{v:#x}");
        let text = match *kind {
            "h" => w.handle_text(m, v),
            "u" => (v as u32).to_string(),
            "d" => (v as i32).to_string(),
            "g" => mm::prot_text(v as u32),
            // the upper half of a 32-bit argument can hold garbage
            "r" => format!("{:#x}", v as u32),
            "x" if !WIDE.contains(name) => format!("{:#x}", v as u32),
            "x" | "p" | "s" | "H" | "m" => hex(),
            "l" => match (v, peek_u64(m, v)) {
                (0, _) => "none".into(),
                (_, Some(u64::MAX)) if *name == "offset" => "the end".into(),
                (_, Some(n)) if *name == "offset" && n == u64::MAX - 1 => "where it is".into(),
                (_, Some(n)) if n == 1 << 63 => "none".into(),
                (_, Some(n)) if (n as i64) < 0 => format!("{} ms", -(n as i64) as f64 / 10_000.0),
                (_, Some(n)) => format!("{n:#x}"),
                _ => hex(),
            },
            "z" => match peek_u64(m, v) {
                Some(n) => format!("{n:#x}"),
                None => hex(),
            },
            "n" => match peek_text(m, v) {
                Some(t) if v != 0 => format!("{t:?}"),
                _ => hex(),
            },
            "a" => match (v, peek_u64(m, v + 8), peek_u64(m, v + 16)) {
                (0, ..) => "0".into(),
                (_, Some(root), Some(name)) => {
                    let t = if name == 0 { None } else { peek_text(m, name) };
                    match (root, t) {
                        (0, Some(t)) => format!("{t:?}"),
                        (0, None) => "unnamed".into(),
                        (r, t) => format!("{:?} in {}", t.unwrap_or_default(), w.handle_text(m, r)),
                    }
                }
                _ => hex(),
            },
            "w" => {
                let mut b = vec![0; (a[i + 1] as u32 as usize).min(200) * 2];
                let k = m.cpu.peek(v, &mut b);
                format!("{:?}", from_wide(&b[..k & !1]))
            }
            "L" => match callback::large(m, v) {
                Ok(Some(callback::Kind::Name(t))) => format!("{t:?}"),
                Ok(Some(callback::Kind::Atom(n))) => format!("#{n}"),
                _ => hex(),
            },
            "P" => match w.about_to_say(m, a[0], v, a[1]) {
                Some(t) if v != 0 => format!("{v:#x} ({t})"),
                _ => hex(),
            },
            "W" => w.window_text(v),
            "M" => msg::name(v as u32),
            k => match k.strip_prefix("b:").and_then(|n| n.parse::<usize>().ok()) {
                Some(n) if v != 0 => {
                    let mut b = vec![0; (a[n] as usize).min(80)];
                    let k = m.cpu.peek(v, &mut b);
                    crate::linux::show::data(&b[..k], 80, a[n] as u32 as u64)
                }
                _ => hex(),
            },
        };
        out.push(Arg { name: (*name).into(), value: v, text });
    }
    out
}
