//! `open`: identifies a file and prepares a machine that stands before its first instruction.

use crate::acts::blob;
use crate::brake::lock;
use crate::engine::Engine;
use crate::expr::number;
use crate::say::{short, size, some, Reply};
use crate::session::{Res, Session};
use pretend_core::arch::kinds::{self, Kind};
use pretend_core::arch::{mode, Arch, Slot};
use pretend_os::elf::Elf;
use pretend_os::linux::{load, root, Abi};
use pretend_os::net::{Mode, Rule};
use pretend_os::owner::Owner;
use pretend_os::pe::Pe;
use pretend_os::vfs::{Data, HostFile, Kind as What, Node, Vfs};
use pretend_os::windows::{load as wload, root as win, small};
use pretend_os::world::World;
use pretend_os::Machine;
use serde_json::{json, Value};
use std::sync::Arc;

pub struct Opened {
    pub m: Machine,
    pub what: String,
    pub path: String,
    pub missing: Vec<String>,
    pub notes: Vec<String>,
}

pub fn entropy(d: &[u8]) -> f64 {
    let mut n = [0u32; 256];
    d.iter().for_each(|b| n[*b as usize] += 1);
    let all = d.len() as f64;
    n.iter().filter(|x| **x > 0).map(|x| *x as f64 / all).map(|p| -p * p.log2()).sum()
}

pub fn words(s: &str) -> Vec<String> {
    let (mut v, mut cur, mut any, mut quote) = (vec![], String::new(), false, None);
    let mut c = s.chars().peekable();
    while let Some(x) = c.next() {
        match (quote, x) {
            (Some(q), x) if x == q => quote = None,
            (Some('"'), '\\') if matches!(c.peek(), Some('"' | '\\')) => cur.push(c.next().unwrap()),
            (Some(_), x) => cur.push(x),
            (None, '"' | '\'') => (quote, any) = (Some(x), true),
            (None, '\\') if matches!(c.peek(), Some(' ' | '"' | '\'' | '\\')) => cur.push(c.next().unwrap()),
            (None, ' ') => {
                if any || !cur.is_empty() {
                    v.push(std::mem::take(&mut cur))
                }
                any = false
            }
            (None, x) => cur.push(x),
        }
    }
    if any || !cur.is_empty() {
        v.push(cur)
    }
    v
}

fn args(a: &Value) -> Vec<Vec<u8>> {
    match a {
        Value::String(s) => words(s).into_iter().map(|s| s.into_bytes()).collect(),
        Value::Array(v) => v.iter().map(|x| blob(x).unwrap_or(x.to_string().into_bytes())).collect(),
        _ => vec![],
    }
}

pub fn open(e: &Engine, id: &str, a: &Value, data: Vec<u8>) -> Res<(Session, Reply)> {
    let name = a["file"]["name"].as_str().unwrap_or("program").rsplit(['/', '\\']).next().unwrap_or("").to_string();
    let data = Arc::new(data);
    let mut o = start(e, a, &name, data.clone()).map_err(|e| format!("could not start   {e}"))?;
    if let Some(n) = a["memory"].as_u64() {
        o.m.limit_memory(n.clamp(1, 1 << 20) << 8)
    }
    if let Some(n) = a["disk"].as_u64() {
        o.m.sys.world.files.limit_written(n.min(1 << 20) << 20)
    }
    let mut s = Session::new(id, &name, o.what.clone(), o.m);
    s.m.cpu.code.jit = if a["careful"] == true { None } else { pretend_core::jit::Jit::new().ok() };
    s.opened =
        a.as_object().into_iter().flatten().filter(|x| x.0 != "file").map(|(k, v)| (k.clone(), v.clone())).collect();
    s.m.sys.go = crate::names::go_code(&s.m, &data);
    if s.m.sys.system.is_some() {
        s.board = crate::board::Board::cortex_m()
    }
    let mut described = String::new();
    if let Some(d) = blob(&a["svd"]) {
        if !matches!(s.m.sys.os, pretend_os::Os::Raw(_)) {
            return Err("--svd is for firmware, which is opened with --os none or --arch cortex-m4 and similar".into());
        }
        let (parts, registers) = s.board.add_svd(&String::from_utf8_lossy(&d))?;
        described = format!(
            "{} with {} described by the SVD file",
            some(parts as u64, "device"),
            some(registers as u64, "register")
        )
    }
    s.program = data;
    let kept = lock(&e.taught).clone();
    // `false` comes from a caller that must not run Python
    let (taught, left) = if a["trust"] == false { (vec![], kept) } else { (kept, vec![]) };
    let mut r = Reply::new(format!("{id}  {}. Ready at {}", o.what, s.name(s.cur)));
    r.line(format!("placed at {}", o.path));
    if !described.is_empty() {
        r.line(described);
    }
    let given: Vec<String> = args(&a["args"]).iter().map(|x| crate::say::text(x, 100)).collect();
    if !given.is_empty() {
        r.line(format!("arguments: {}", given.join(" ")));
    }
    for n in o.notes {
        r.line(n);
    }
    for (f, t) in &taught {
        match s.rules.teach(f, t) {
            Ok(v) if !v.is_empty() => {
                r.line(format!(
                    "{} from {f}, kept from an earlier session. pretend teach {id} --forget {f} removes them",
                    some(v.len() as u64, "rule")
                ));
            }
            Ok(_) => {}
            Err(_) => {
                r.line(format!("{f} from an earlier session could not be loaded"));
            }
        }
    }
    if !left.is_empty() {
        let from: Vec<String> = left.iter().map(|x| short(&x.0)).collect();
        r.line(format!(
            "NOT LOADED: rules from {}, kept from an earlier session. They are Python code, which is disabled here",
            from.join(", ")
        ));
    }
    let n = s.rules.version;
    s.line.branches.get_mut(&0).unwrap().rules = n;
    for x in o.missing.iter().take(8) {
        r.line(format!("missing   {x}"));
    }
    if o.missing.len() > 8 {
        r.line(format!("          and {} more, --json lists them", o.missing.len() - 8));
    }
    r.put("session", id)
        .put("at", s.name(s.cur))
        .put("what", o.what)
        .put("path", o.path)
        .put("missing", o.missing.clone());
    r.next(format!("pretend run {id}"));
    Ok((s, r))
}

fn noise<'a>(parts: impl Iterator<Item = &'a [u8]>, high: f64, all: usize) -> bool {
    let (mut left, mut sum, mut bad) = (all.saturating_mul(2), 0, 0);
    for p in parts.filter(|p| p.len() > 4096) {
        let p = &p[..p.len().min(left)];
        left -= p.len();
        sum += p.len();
        bad += if entropy(p) > high { p.len() } else { 0 }
    }
    bad * 2 > sum
}

pub fn start(e: &Engine, a: &Value, name: &str, data: Arc<Vec<u8>>) -> Res<Opened> {
    let arch = a["arch"].as_str();
    let kind = match arch {
        Some(n) => Some(kinds::find(n).ok_or_else(|| {
            format!("unknown processor {n:?}. Available: {}", kinds::all().collect::<Vec<_>>().join(", "))
        })?),
        None => None,
    };
    let none = a["os"] == "none";
    let linux_there = |k: &Kind| k.machine().and_then(|m| Abi::of_file(m, k.bits, k.mode & mode::BIG != 0)).is_some();
    let document = opener(name).filter(|_| a["os"].is_null() || a["os"] == "windows");
    let known = Elf::is_elf(&data)
        || data.starts_with(b"MZ")
        || data.starts_with(b"#!")
        || data.is_empty()
        || document.is_some();
    let raw = a["raw"] == true || !known && ["arch", "base", "entry", "bits"].iter().any(|k| !a[*k].is_null());
    if raw
        && (none
            || kind.is_some_and(|k| k.bits == 16 || k.arch != Arch::X86 && !(a["os"] == "linux" && linux_there(&k))))
    {
        let bits = a["bits"].as_u64().unwrap_or(64);
        let k = match kind {
            Some(k) => k,
            None => kinds::find(match bits {
                64 => "x64",
                32 => "x86",
                16 => "x16",
                _ => return Err("--bits must be 64, 32 or 16".into()),
            })
            .unwrap(),
        };
        if !none && !a["os"].is_null() {
            return Err(format!(
                "there is no {} for {} yet, omit --os",
                a["os"].as_str().unwrap_or("such system"),
                k.name
            ));
        }
        return bare(a, name, data, k, true);
    }
    if raw {
        let bits = a["bits"].as_u64().unwrap_or(kind.map_or(64, |k| k.bits as u64)) as u32;
        if bits != 64 && bits != 32 {
            return Err("--bits must be 64 or 32. 16-bit code runs without a system: --os none --bits 16".into());
        }
        let num = |k: &str, d: u64| match &a[k] {
            Value::Null => Ok(d),
            v => v.as_u64().or(v.as_str().and_then(number)).ok_or(format!("--{k} must be a number")),
        };
        let (base, entry) = (num("base", 0x401000)?, num("entry", 0)?);
        if base % 4096 != 0 || base < 0x10000 {
            return Err("--base must be a multiple of 0x1000 and at least 0x10000".into());
        }
        if entry >= data.len() as u64 {
            return Err("--entry is past the end of the code".into());
        }
        let len = data.len() as u64;
        let top = if bits == 64 { 0x7000_0000_0000 } else { 0x7000_0000 };
        if base.checked_add(len).is_none_or(|e| e > top) {
            return Err(format!("--base is too high, {bits}-bit code must end below {top:#x}"));
        }
        return match a["os"].as_str().unwrap_or("linux") {
            "linux" => {
                let machine = kind.and_then(|k| k.machine()).unwrap_or(if bits == 64 { 62 } else { 3 });
                let mut o = linux(
                    e,
                    a,
                    name,
                    wrap_elf(&data, machine, bits, kind.is_some_and(|k| k.mode & mode::BIG != 0), base, entry).into(),
                )?;
                o.what = format!(
                    "raw {} code, {}, in an empty Linux process",
                    long_name(kind.map_or("", |k| k.name), bits),
                    size(len)
                );
                Ok(o)
            }
            "windows" => {
                if base < 0x2000 || base & 0xffff != 0x1000 {
                    return Err("for Windows --base must end with 1000, for example 0x401000".into());
                }
                let mut o = windows(e, a, &format!("{name}.exe"), small::wrap(&data, bits, base, entry).into(), None)?;
                o.what = format!("raw x86-{bits} code, {}, in an empty Windows process", size(len));
                Ok(o)
            }
            o => Err(format!("--os must be linux, windows or none, not {o}")),
        };
    }
    if Elf::is_elf(&data) {
        let f = Elf::parse(data.clone())?;
        let n = f.processor().map_err(|n| {
            format!(
                "this program is for {n}, which is not supported. Available: {}",
                kinds::all().collect::<Vec<_>>().join(", ")
            )
        })?;
        let k = kind.map_or_else(|| f.made_for(), Ok)?;
        let there = Abi::of_elf(&f).is_some();
        let meant = k.arch == Arch::X86 || f.for_linux() || a["os"] == "linux";
        if a["os"] == "linux" && !there {
            return Err(format!("there is no Linux for {n} yet. --os none runs the code alone"));
        }
        if none || !there || !meant {
            let mut o = bare(a, name, data, k, false)?;
            if !none && meant {
                o.notes.push(format!(
                    "a Linux program, but there is no Linux for {n} yet. Its system calls have to be answered by rules"
                ))
            } else if !none && there {
                o.notes.push("it looks like firmware. Use --os linux if it is a Linux program".into())
            }
            return Ok(o);
        }
    }
    if Elf::is_elf(&data) || data.starts_with(b"#!") {
        return linux(e, a, name, data);
    }
    if data.starts_with(b"MZ") {
        return windows(e, a, name, data, None);
    }
    if let Some((program, before, what)) = document {
        let at = format!("/C:/Windows/{}/{program}", if a["bits"] == 32 { "SysWOW64" } else { "System32" });
        let files = windows_files(e).as_ref()?;
        let own = files
            .find(&at)
            .and_then(|i| files.get(i)?.data())
            .map(|d| d.whole())
            .ok_or(format!("{name} needs {program}, which this Windows does not have"))?;
        let mut o = windows(e, a, program.rsplit('/').next().unwrap(), own, Some((name, before, data)))?;
        o.what = format!("{what}, runs in {}", program.rsplit('/').next().unwrap());
        if program == "cscript.exe" || program == "mshta.exe" {
            o.notes.push(format!(
                "pretend trace {} library shows what the script calls",
                a["id"].as_str().unwrap_or("last")
            ))
        }
        return Ok(o);
    }
    let head: Vec<String> = data.iter().take(8).map(|b| format!("{b:02x}")).collect();
    Err(match () {
        _ if data.is_empty() => "the file is empty".into(),
        _ if data.starts_with(&[0xcf, 0xfa, 0xed, 0xfe]) || data.starts_with(&[0xca, 0xfe, 0xba, 0xbe]) => "this is a macOS program or a Java class, only Linux and Windows programs are supported".into(),
        _ if data.starts_with(b"PK") => "this is a zip archive, unpack it first".into(),
        _ => format!("this is neither an ELF nor a PE file (it begins with {}). Files that Windows opens with a program are recognized by their extension: .js, .vbs, .wsf, .bat, .ps1, .hta, .lnk, .msi, .reg. For raw code use --raw with --bits, --base and --entry", head.join(" ")),
    })
}

fn opener(name: &str) -> Option<(&'static str, &'static [&'static str], &'static str)> {
    Some(match name.rsplit_once('.')?.1.to_lowercase().as_str() {
        "js" | "jse" => ("cscript.exe", &["//nologo"], "JScript"),
        "vbs" | "vbe" => ("cscript.exe", &["//nologo"], "VBScript"),
        "wsf" => ("cscript.exe", &["//nologo"], "Windows script"),
        "bat" | "cmd" => ("cmd.exe", &["/c"], "batch file"),
        "lnk" => ("cmd.exe", &["/c"], "link"),
        "ps1" => ("WindowsPowerShell/v1.0/powershell.exe", &["-ExecutionPolicy", "Bypass", "-File"], "PowerShell"),
        "hta" => ("mshta.exe", &[], "HTML application"),
        "msi" => ("msiexec.exe", &["/qn", "/i"], "installer package"),
        "reg" => ("reg.exe", &["import"], "registry file"),
        _ => return None,
    })
}

fn bare(a: &Value, name: &str, data: Arc<Vec<u8>>, k: Kind, raw: bool) -> Res<Opened> {
    let num = |k: &str| match &a[k] {
        Value::Null => Ok(None),
        v => v.as_u64().or(v.as_str().and_then(number)).map(Some).ok_or(format!("--{k} must be a number")),
    };
    let len = data.len() as u64;
    let base = num("base")?;
    let entry = num("entry")?;
    if raw && entry.is_some_and(|e| e >= len) {
        return Err("--entry is past the end of the code".into());
    }
    if len == 0 {
        return Err("the file is empty".into());
    }
    if let Some(x) = args(&a["args"]).first() {
        return Err(format!(
            "code without a system takes no arguments, but {:?} was given. An address goes into --base or --entry",
            crate::say::text(x, 100)
        ));
    }
    if let Some(k) = ["ram", "uptime", "domain"].iter().find(|k| !a[**k].is_null()) {
        return Err(format!("code without a system has no --{k}"));
    }
    let mut w = World::new(false);
    let notes = world(&mut w, a, "/")?;
    let mut m =
        pretend_os::bare::open(pretend_os::bare::Start { kind: k, name, data: data.clone(), base, entry, world: w })?;
    if a["arch"].as_str().is_some_and(|n| n.to_lowercase().contains("thumb")) {
        let at = m.cpu.regs.pc | 1;
        m.cpu.regs.write_slot(Slot::Pc, at as u128)
    }
    let what = if raw {
        format!("raw {} code, {}, without a system", k.name, size(len))
    } else {
        let f = Elf::parse(data)?;
        let syms = f.symbols().iter().filter(|s| s.here && s.func).count();
        format!(
            "{} program, {}, without a system",
            k.name,
            if syms == 0 { "without symbols".into() } else { some(syms as u64, "named function") }
        )
    };
    Ok(Opened { m, what, path: format!("/{name}"), missing: vec![], notes })
}

fn person(a: &Value, windows: bool) -> Res<World> {
    let user = a["user"].as_str();
    if let Some(u) = user {
        let ok = match windows {
            true => {
                let taken = [
                    "public",
                    "default",
                    "all users",
                    "default user",
                    "administrator",
                    "guest",
                    "defaultaccount",
                    "wdagutilityaccount",
                    "none",
                ];
                let fine = |c: char| c.is_alphanumeric() || " .-_'".contains(c);
                (1..=20).contains(&u.encode_utf16().count())
                    && u.chars().all(fine)
                    && u.trim_matches([' ', '.']) == u
                    && !taken.contains(&&*u.to_lowercase())
            }
            false => {
                let fine = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit() || b"-_".contains(&c);
                u.len() <= 32
                    && u.bytes().all(fine)
                    && u.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
                    && !["root", "daemon", "nobody", "sudo", "nogroup"].contains(&u)
            }
        };
        if !ok {
            let how = if windows {
                "letters, digits, space and .-_' are allowed, at most 20 characters"
            } else {
                "lowercase letters, digits, - and _ are allowed, at most 32 characters"
            };
            return Err(format!("{u:?} is not a valid user name, or it is reserved by the system. In a new one {how}"));
        }
    }
    let mut me = Owner::new(windows, a["seed"].as_u64().unwrap_or(1), user);
    if let Some(h) = a["host"].as_str() {
        let ok = !h.is_empty()
            && h.len() <= if windows { 15 } else { 64 }
            && h.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.' && !windows);
        if !ok {
            return Err(format!(
                "{h:?} is not a valid computer name. Letters, digits and - are allowed{}",
                if windows { ", at most 15 characters" } else { "" }
            ));
        }
        me.host = if windows { h.to_uppercase() } else { h.to_string() }
    }
    if windows && me.host.eq_ignore_ascii_case(&me.user) {
        return Err(format!("the computer and its user cannot both be named {}", me.user));
    }
    if let Some(d) = a["domain"].as_str() {
        if !windows {
            return Err("--domain is for Windows programs".into());
        }
        let label = |l: &str| {
            (1..=63).contains(&l.len())
                && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        };
        if d.len() > 253 || !d.split('.').all(label) {
            return Err(format!("{d:?} is not a valid domain. Write corp.example"));
        }
        me.domain = d.to_lowercase();
        if me.flat().is_some_and(|f| f.eq_ignore_ascii_case(&me.host)) {
            return Err(format!("the computer and its domain cannot both be named {}", me.host));
        }
    }
    let mut w = World::of(me, windows);
    if let Some(r) = a["ram"].as_str() {
        w.ram = Some(memory(r).ok_or(format!("{r:?} is not a size of memory from 1G to 128G. Write 4G or 6144M"))?)
    }
    if let Some(t) = a["uptime"].as_str() {
        let ns = duration(t).ok_or(format!("{t:?} is not a time from 1m to 365d. Write 25m, 3h or 12d"))?;
        // the odd part keeps a counter from beginning at a round number
        w.clock.up = ns + w.clock.up % 1_000_000_000
    }
    w.preferred = a["preferred"] == true;
    w.away = a["away"].as_u64().unwrap_or(0).min(0x100);
    Ok(w)
}

fn split_unit(s: &str) -> Option<(u64, String)> {
    let s = s.trim();
    let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    Some((s[..end].parse().ok()?, s[end..].trim().to_lowercase()))
}

/// Memory in whole steps of 256 MB, as there is no hardware with less.
fn memory(s: &str) -> Option<u64> {
    let (n, unit) = split_unit(s)?;
    let shift = match &unit[..] {
        "g" | "gb" => 30,
        "" | "m" | "mb" => 20,
        _ => return None,
    };
    n.checked_mul(1 << shift).filter(|b| (1 << 30..=128 << 30).contains(b) && b % (256 << 20) == 0)
}

fn duration(s: &str) -> Option<u64> {
    let (n, unit) = split_unit(s)?;
    let seconds = match &unit[..] {
        "s" => 1,
        "m" | "min" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return None,
    };
    n.checked_mul(seconds).filter(|s| (60..=365 * 86_400).contains(s)).map(|s| s * 1_000_000_000)
}

fn whose(w: &World, a: &Value) -> Option<String> {
    let said = ["host", "user", "seed", "domain"].iter().any(|k| !a[k].is_null());
    let joined = w.me.flat().map_or(String::new(), |f| format!(". It has joined the domain {} ({f})", w.me.domain));
    said.then(|| format!("the computer is named {}, its user {}{joined}", w.host, w.me.user))
}

/// The date that was given for an added file, in nanoseconds since 1970.
pub fn dated(f: &Value) -> Res<Option<u64>> {
    let Some(d) = f["date"].as_str() else { return Ok(None) };
    let at = date(d).ok_or(format!("{d:?} is not a date for {}. Write A=B@2026-11-30", f["path"]))?;
    Ok(Some(at))
}

/// Whether an added file has content, unlike one that was left out and an empty folder.
pub fn is_file(f: &Value) -> bool {
    f["out"].is_null() && f["folder"].is_null()
}

/// A share needs a server, a name and a file in it.
pub fn placed(files: &Vfs, p: &str) -> Res<String> {
    let full = files.meant(p);
    if files.fold && matches!(full.as_bytes(), [b'/', b'a' | b'b' | b'A' | b'B', b':', ..]) {
        return Err(format!("{p} is on a drive for floppy disks. Drives can have the letters C to Z"));
    }
    let Some(share) = full.strip_prefix(pretend_os::vfs::SHARES).filter(|_| files.fold) else { return Ok(full) };
    let parts: Vec<&str> = share.split('/').filter(|p| !p.is_empty()).collect();
    if parts.len() < 3 || parts[0].contains(':') {
        return Err(format!(r"{p} is not a file on a network share. Write \\server\share\file=LOCAL"));
    }
    Ok(full)
}

const BRING: &str = "--files adds files from the host";
pub const LOCAL: &str = "%LOCALAPPDATA%";
fn borrow(w: &mut World, o: &Value) -> Res<String> {
    let bad = "malformed file offer";
    let (name, at) = (o["offer"].as_str().ok_or(bad)?, o["at"].as_str().ok_or(bad)?);
    let at = at.replace(LOCAL, &format!("{}/AppData/Local", w.me.home()));
    // what lies beside a program often lost its permissions on the way here, a whole system has them
    let system = at == "/";
    let mut n = 0;
    for f in o["files"].as_array().ok_or(bad)? {
        let (way, len) = (f[0].as_str().ok_or(bad)?, f[1].as_u64().ok_or(bad)?);
        let full = match &at[..] {
            "" => way.to_string(),
            at => format!("{}/{way}", at.trim_end_matches('/')),
        };
        let full = w.files.meant(&full);
        if w.files.find(&full).is_some() {
            continue;
        }
        let have = blob(&json!({"b64": o["have"][way]}));
        let file = HostFile::lent(name.into(), way.into(), len, have.filter(|b| b.len() as u64 == len));
        let mode = f[3].as_u64().filter(|_| system).map_or(0o755, |m| m as u32 & 0o7777);
        let mut node =
            Node::new(What::File(Data::Host(Arc::new(file))), if w.files.fold { win::ARCHIVE } else { mode });
        if let Some(t) = f[2].as_u64().filter(|t| *t > 0) {
            node.times = [t.saturating_mul(1_000_000_000); 4]
        }
        n += w.files.put_own(&full, node).is_ok() as u64
    }
    let from = o["from"].as_str().unwrap_or("");
    let more = if o["more"] == true { ", the others are left out" } else { "" };
    Ok(format!("around it: {} of {from}, read when they are opened{more}", some(n, "file")))
}

fn world(w: &mut World, a: &Value, beside: &str) -> Res<Vec<String>> {
    let mut notes = vec![];
    w.files.beside = "/".into();
    w.files.beside = w.files.meant(beside).into();
    if let Some(b) = blob(&a["stdin"]) {
        notes.push(format!("standard input: {}", size(b.len() as u64)));
        w.input.data = Arc::new(b)
    }
    if let Some(d) = a["date"].as_str() {
        w.clock.start =
            date(d).ok_or(format!("{d:?} is not a date. Write 2026-12-24 or \"2026-12-24 18:30:00\", in UTC"))?;
        w.clock.fixed = true;
        notes.push(format!("the clock starts at {d} UTC"));
    }
    let (mut put, mut found, mut left) = (vec![], Vec::<(&str, Vec<&str>)>::new(), vec![]);
    let mut empty = 0;
    for f in a["files"].as_array().into_iter().flatten() {
        if !f["offer"].is_null() {
            notes.push(borrow(w, f)?);
            continue;
        }
        let p = f["path"].as_str().ok_or("a file without a path")?;
        if let Some(why) = f["out"].as_str() {
            left.push(format!("{p} ({why})"));
            continue;
        }
        let full = placed(&w.files, p)?;
        if f["folder"] == true {
            if w.files.find(&full).is_none() {
                let mut n = if w.files.fold { win::folder(w.clock.start) } else { Node::dir(0o755) };
                if !w.files.fold {
                    // like the folders above an added file, it is there for the program
                    (n.uid, n.gid) = (pretend_os::vfs::USER, pretend_os::vfs::USER)
                }
                w.files.put_own(&full, n).map_err(|e| format!("cannot create {p}: {e:?}"))?;
                empty += 1
            }
            continue;
        }
        if f["found"].is_string() && p.contains(':') && w.files.find(&full).is_some() {
            continue;
        }
        let mut node = Node::file(blob(f).unwrap_or_default(), if w.files.fold { 0x20 } else { 0o755 });
        // an added file is new, one found next to the program is as old as the program
        match dated(f)? {
            Some(t) => node.times = [t; 4],
            None if f["found"].is_null() => node.times = [w.clock.start; 4],
            None => {}
        }
        w.files.put_own(&full, node).map_err(|e| format!("cannot create {p}: {e:?}"))?;
        match f["found"].as_str() {
            Some(from) => match found.iter_mut().find(|x| x.0 == from) {
                Some(x) => x.1.push(p),
                None => found.push((from, vec![p])),
            },
            None => put.push(full),
        }
    }
    for (from, found) in found {
        let more = found.len().saturating_sub(20);
        notes.push(format!(
            "added from {from}: {}{}",
            found[..found.len() - more].join(", "),
            if more > 0 { format!(" and {more} more") } else { String::new() }
        ))
    }
    if let Some(first) = put.first() {
        let first = if w.files.fold { first.trim_start_matches('/').replace('/', "\\") } else { first.clone() };
        notes.push(if put.len() == 1 {
            format!("added {first}")
        } else {
            format!("added {}, the first is {first}", some(put.len() as u64, "file"))
        })
    }
    if empty > 0 {
        notes.push(format!("added {}", some(empty, "empty folder")))
    }
    if !left.is_empty() {
        let more = left.len().saturating_sub(4);
        notes.push(format!(
            "left out: {}{}",
            left[..left.len() - more].join(", "),
            if more > 0 { format!(" and {more} more") } else { String::new() }
        ))
    }
    match a["net"].as_str().unwrap_or("off") {
        "off" => {}
        "play" => w.net.mode = Mode::Play,
        "ask" => w.net.rules = Arc::new(vec![Rule::Ask { glob: "*".into() }]),
        x => return Err(format!("--net must be off, play or ask, not {x}")),
    }
    if let Some(n) = a["cores"].as_u64() {
        w.cores = Some(
            u32::try_from(n)
                .ok()
                .filter(|n| (1..=30).contains(n))
                .ok_or(format!("--cores must be 1 to 30, not {n}"))?,
        )
    }
    Ok(notes)
}

fn from_later(w: &World, pe: &Pe, d: &[u8]) -> Option<String> {
    let at = pe.dirs[pretend_os::pe::SECURITY];
    // WIN_CERTIFICATE: length, revision and type precede the signature
    let from = pretend_os::tls::cert::good_from(
        d.get((at.rva as usize).checked_add(8)?..(at.rva as usize).checked_add(at.size as usize)?)?,
    )?;
    let day = |s: u64| pretend_os::windows::show::date((s + 11_644_473_600) * 10_000_000)[..10].to_string();
    let now = w.clock.start / 1_000_000_000;
    (from > now).then(|| format!("its signature is valid from {} on, but the clock starts at {}. Programs and drivers that check it will reject it: --date {}", day(from), day(now), day(from + 60 * 86400)))
}

fn date(s: &str) -> Option<u64> {
    let (d, t) = s.trim().trim_end_matches('Z').split_once([' ', 'T']).unwrap_or((s.trim(), "0:0:0"));
    let mut d = d.splitn(3, '-').map(|x| x.parse::<i64>().ok());
    let (y, m, day) = (d.next()??, d.next()??, d.next()??);
    let mut t = t.splitn(3, ':').map(|x| x.parse::<i64>().ok());
    let (h, min, sec) = (t.next()??, t.next()??, t.next().unwrap_or(Some(0))?);
    if !(1970..2262).contains(&y)
        || !(1..=12).contains(&m)
        || !(1..=31).contains(&day)
        || !(0..24).contains(&h)
        || !(0..60).contains(&min)
        || !(0..60).contains(&sec)
    {
        return None;
    }
    // days since 1970, counting years from March
    let (y, m) = if m > 2 { (y, m - 3) } else { (y - 1, m + 9) };
    let days = 365 * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + day - 1 - 719_468;
    u64::try_from((days * 24 + h) * 3600 + min * 60 + sec).ok()?.checked_mul(1_000_000_000)
}

fn linux_files(e: &Engine) -> &Result<Vfs, String> {
    e.linux.get_or_init(|| {
        let dir = e.roots.linux.as_ref().ok_or("no folder with Linux system files (loader, libc) was found. --root FOLDER or PRETEND_SYSROOT names one, and the container has its own")?;
        let mut v = root::from_host(dir, root::SYSTEM);
        root::basics(&mut v);
        Ok(v)
    })
}

pub fn warm(e: &Engine) {
    let _ = linux_files(e);
    let _ = windows_files(e);
}

fn linux(e: &Engine, a: &Value, name: &str, data: Arc<Vec<u8>>) -> Res<Opened> {
    let mut w = person(a, false)?;
    let mut missing = vec![];
    let own_root = match &a["root"] {
        Value::String(p) => Some(crate::engine::linux_root(std::path::Path::new(p)).ok_or(format!(
            "{p} is not the root folder of a Linux system that the engine can read, it has no lib, lib64 or usr/lib"
        ))?),
        _ => None,
    };
    if let Some(dir) = &own_root {
        w.files = root::from_host(dir, root::SYSTEM);
        root::basics(&mut w.files)
    } else if let (Ok(v), false) = (linux_files(e), a["root"] == true) {
        w.files = v.clone()
    } else {
        root::basics(&mut w.files)
    }
    root::person(&mut w);
    let cwd = a["cwd"].as_str().map_or(format!("/home/{}", w.me.user), |c| c.to_string());
    if !cwd.starts_with('/') {
        return Err(format!("--cwd must be a full path inside the machine, for example /work, not {cwd}. {BRING}"));
    }
    let own = in_system(
        &w.files,
        &data,
        ["/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/games", "/usr/libexec"].map(|d| format!("{d}/{name}")),
    );
    let path = a["path"].as_str().map(String::from).or(own.clone()).unwrap_or(format!("{cwd}/{name}"));
    let own = own.as_ref() == Some(&path);
    if w.files.find(&cwd).is_none() {
        w.files.put_own(&cwd, Node::dir(0o755)).map_err(|e| format!("{e:?}"))?;
    }
    let beside = if own { &cwd } else { path.rsplit_once('/').map_or("", |p| p.0) };
    let k = Elf::parse(data.clone()).ok().and_then(|f| kinds::find(f.processor().ok()?));
    w.cpu = model(a, k.map_or(Arch::X86, |k| k.arch), k.map_or(64, |k| k.bits))?;
    let mut notes = world(&mut w, a, beside)?;
    notes.extend(whose(&w, a));
    let mut what = "Linux script".to_string();
    if Elf::is_elf(&data) {
        let f = Elf::parse(data.clone())?;
        let abi = Abi::of_elf(&f);
        let dir = own_root.as_ref().or(e.roots.linux.as_ref().filter(|_| a["root"] != true));
        if let (Some(abi), Some(dir), true) = (abi, dir, f.interp().is_some()) {
            root::other_libs(&mut w.files, dir, abi.folder)
        }
        let mut parts = vec![format!("Linux {}", long_name(f.processor().unwrap_or(""), f.bits))];
        let needed = f.needed();
        parts.push(if f.interp().is_some() { "dynamic".into() } else { "static".into() });
        let syms = f.symbols().iter().filter(|s| s.here && s.func).count();
        let mut go = 0;
        if syms == 0 {
            let text = f.sections.iter().find(|s| s.name == ".text").map_or(0, |s| s.addr);
            crate::golang::names(&data, f.bits, f.entry, text, 0, &mut |_, _, _| go += 1)
        }
        parts.push(match (syms, go) {
            (0, 0) => "without symbols".into(),
            (0, n) => format!("Go, stripped, but its own table names {}", some(n, "function")),
            _ => some(syms as u64, "named function"),
        });
        let code = f.loads().filter_map(|s| data.get(s.off as usize..s.off.checked_add(s.file)? as usize));
        parts.push(if noise(code, 7.4, data.len()) { "looks packed or encrypted".into() } else { "not packed".into() });
        what = parts.join(", ");
        if missing.is_empty() {
            if let Some(i) = f.interp().filter(|i| w.files.find(i).is_none()) {
                let pack = match abi.map(|a| a.folder) {
                    _ if i.contains("musl") => "",
                    Some("aarch64-linux-gnu") => "arm64",
                    Some("riscv64-linux-gnu") => "riscv64",
                    Some("arm-linux-gnueabihf") => "armhf",
                    Some("mips-linux-gnu") => "mips",
                    Some("mipsel-linux-gnu") => "mipsel",
                    Some("mips64-linux-gnuabi64") => "mips64",
                    Some("mips64el-linux-gnuabi64") => "mips64el",
                    Some("powerpc-linux-gnu") => "powerpc",
                    Some("powerpc64-linux-gnu") => "ppc64",
                    Some("powerpc64le-linux-gnu") => "ppc64el",
                    Some("s390x-linux-gnu") => "s390x",
                    _ => "",
                };
                let pack = if pack.is_empty() { String::new() } else { format!(", or install libc6-{pack}-cross") };
                return Err(no_loader(&i, &needed, abi.map_or("", |a| a.folder), &pack));
            }
            missing.extend(libs(&w.files, &needed, &abi.map_or(vec![], |a| a.lib_dirs()), &cwd))
        }
    }
    if !own {
        w.files
            .put_own(&path, Node::new(What::File(Data::Whole(data)), 0o755))
            .map_err(|e| format!("cannot create {path}: {e:?}"))?;
    }
    let mut env = root::default_env(&w.me);
    for x in crate::table::entries(&a["env"]) {
        let k = format!("{}=", x.split('=').next().unwrap());
        env.retain(|o| !o.starts_with(k.as_bytes()));
        env.push(x.as_bytes().to_vec())
    }
    let mut list = vec![path.clone().into_bytes()];
    list.extend(args(&a["args"]));
    let m = load::open(w, &load::Start { path: path.clone(), args: list, env, cwd }, a["seed"].as_u64().unwrap_or(1))?;
    Ok(Opened { m, what, path, missing, notes })
}

/// Says how to get the loader and the libraries of a program, with a command that can be copied.
fn no_loader(loader: &str, needed: &[String], folder: &str, pack: &str) -> String {
    let good = |n: &str| !n.is_empty() && n.bytes().all(|c| c.is_ascii_alphanumeric() || b"._+-".contains(&c));
    let mut names: Vec<&str> = needed.iter().map(|n| &n[..]).filter(|n| good(n)).collect();
    // what the library of C++ needs itself
    if names.iter().any(|n| n.starts_with("libstdc++")) {
        names.extend(["libm.so.6", "libgcc_s.so.1"].iter().filter(|n| !needed.iter().any(|x| x == *n)))
    }
    names.retain(|n| !loader.ends_with(n));
    let known = loader.split('/').skip(1).all(good) && loader.starts_with('/');
    let files: Vec<String> = names.iter().map(|n| format!("/lib/{folder}/{n}")).collect();
    let how = if known && !folder.is_empty() {
        format!(
            ". On a Linux system, or from Windows with wsl in front, this collects them:\n  sh -c 'mkdir -p root && cp -L --parents {} root'\nThen add --root root",
            [vec![loader.to_string()], files].concat().join(" ")
        )
    } else {
        String::from(". --root FOLDER takes the root folder of a Linux system that has them")
    };
    format!("the program needs the loader {loader}, and there are no such system files here{how}. PRETEND_SYSROOT=FOLDER does the same for every program, and the container has files of its own{pack}")
}

fn long_name(kind: &str, bits: u32) -> String {
    if matches!(kind, "" | "x64" | "x86") {
        format!("x86-{bits}")
    } else {
        kind.into()
    }
}

/// Programs of the system stay at their own path, since many look for their parts relative to it.
fn in_system(v: &Vfs, data: &[u8], places: impl IntoIterator<Item = String>) -> Option<String> {
    places.into_iter().find(|p| {
        let file = v.find(p).and_then(|i| v.get(i)).and_then(|n| n.data());
        file.is_some_and(|d| d.len() == data.len() as u64 && d.whole()[..] == *data)
    })
}

fn libs(v: &Vfs, needed: &[String], dirs: &[String], cwd: &str) -> Vec<String> {
    needed
        .iter()
        .filter(|n| {
            !n.contains('/')
                && !dirs.iter().map(|d| d.as_str()).chain([cwd]).any(|d| v.find(&format!("{d}/{n}")).is_some())
        })
        .map(|n| format!("library {n}. Add it with --files {}/{n}=YOUR_COPY", dirs[0]))
        .collect()
}

fn windows_files(e: &Engine) -> &Result<Vfs, String> {
    e.windows.get_or_init(|| {
        let from = e.roots.windows.as_ref().ok_or("no Windows system files were found. pretend pack on a computer with Windows writes them into one file, windows.pack. Put it into .pretend in your home directory")?;
        let mut v = win::from_host(from, Some(&crate::engine::list()))?;
        win::basics(&mut v);
        Ok(v)
    })
}

pub fn quoted(a: &str) -> String {
    if !a.is_empty() && !a.contains([' ', '\t', '"']) {
        return a.into();
    }
    let mut t = String::from("\"");
    let mut back = 0;
    for c in a.chars() {
        match c {
            '\\' => back += 1,
            '"' => {
                (0..back * 2 + 1).for_each(|_| t.push('\\'));
                back = 0;
                t.push('"');
                continue;
            }
            _ => {
                (0..back).for_each(|_| t.push('\\'));
                back = 0
            }
        }
        if c != '\\' {
            t.push(c)
        }
    }
    (0..back * 2).for_each(|_| t.push('\\'));
    t + "\""
}

fn model(a: &Value, arch: Arch, bits: u32) -> Res<Option<&'static str>> {
    let Some(n) = a["arch"].as_str() else { return Ok(None) };
    let k = kinds::find(n).ok_or_else(|| format!("unknown processor {n:?}"))?;
    if k.arch != arch || k.bits < bits {
        return Err(format!("this needs a processor for {}, which {n} is not", kinds::name(arch, bits)));
    }
    Ok(k.model)
}

pub const HOST: &str = "libhost.exe";
/// How far before its entry point the starter calls ExitProcess once the library is loaded.
pub const HOST_EXIT: u64 = 6;

fn windows(
    e: &Engine,
    a: &Value,
    name: &str,
    data: Arc<Vec<u8>>,
    document: Option<(&str, &[&str], Arc<Vec<u8>>)>,
) -> Res<Opened> {
    let pe = Pe::read(&data).map_err(|e| {
        let why = match e {
            pretend_os::pe::Bad::NotMz | pretend_os::pe::Bad::NotPe => {
                "it has no PE header after the DOS header".to_string()
            }
            pretend_os::pe::Bad::Format => "its headers are inconsistent, Windows would not start it either".into(),
            pretend_os::pe::Bad::Short => "it is truncated, Windows would not start it either".into(),
            pretend_os::pe::Bad::Machine(m) => {
                format!("it is for a different processor ({m:#x}), only 32-bit and 64-bit x86 is supported")
            }
        };
        format!("the file begins like a Windows program, but {why}")
    })?;
    if document.is_none() && is_driver(&pe, &data) {
        return driver(e, a, name, data, &pe);
    }
    if !a["root"].is_null() {
        return Err("--root is for Linux programs. PRETEND_SYSROOT names a folder with Windows system files".into());
    }
    let mut w = person(a, true)?;
    w.files = windows_files(e).clone()?;
    win::person(&mut w);
    w.cpu = model(a, Arch::X86, 64)?;
    let home = format!(r"{}\Desktop", w.me.home());
    let parts = [
        "System32",
        "SysWOW64",
        "System32\\wbem",
        "SysWOW64\\wbem",
        "System32\\WindowsPowerShell\\v1.0",
        "SysWOW64\\WindowsPowerShell\\v1.0",
    ];
    let net = ["Framework64", "Framework"]
        .iter()
        .flat_map(|f| ["v4.0.30319", "v2.0.50727"].map(|v| format!(r"Microsoft.NET\{f}\{v}\")));
    let system = parts.iter().map(|d| format!(r"{d}\")).chain([String::new()]).chain(net);
    let own = system
        .map(|d| format!(r"C:\Windows\{d}{name}"))
        .find(|p| in_system(&w.files, &data, [wload::vfs_path(p)]).is_some());
    let local = format!(r"{}\AppData\Local", w.me.home());
    let wanted = a["path"].as_str().map(|p| p.replace('/', "\\").replace(LOCAL, &local));
    let mut path = wanted.clone().filter(|_| document.is_none()).or(own.clone()).unwrap_or(format!(r"{home}\{name}"));
    if path.get(1..2) != Some(":") {
        path = format!(r"{home}\{}", path.trim_start_matches('\\'))
    }
    if !path.rsplit('\\').next().unwrap().contains('.') {
        path += if pe.is_dll() { ".dll" } else { ".exe" }
    }
    let own = own.as_ref() == Some(&path);
    let beside = if own { home } else { path.rsplit_once('\\').map_or("C:".into(), |p| p.0.to_string()) };
    let cwd = a["cwd"].as_str().map_or(beside.clone(), |c| c.replace('/', "\\"));
    if cwd.get(1..3) != Some(":\\") {
        return Err(format!("--cwd must be a full path inside the machine, for example C:\\work, not {cwd}. {BRING}"));
    }
    let mut notes = world(&mut w, a, if own { &cwd } else { &beside })?;
    notes.extend(whose(&w, a));
    if !own {
        notes.extend(from_later(&w, &pe, &data))
    }
    if w.files.find(&wload::vfs_path(&cwd)).is_none() {
        w.files
            .put(&wload::vfs_path(&cwd), Node::dir(win::DIRECTORY))
            .map_err(|e| format!("cannot create {cwd}: {e:?}"))?;
    }
    let person = wload::vfs_path(&cwd).split('/').take(4).collect::<Vec<_>>().join("/");
    if person.to_lowercase().starts_with("/c:/users/") {
        if let Some(n) = w.files.find(&person).and_then(|i| w.files.get_mut(i)) {
            n.uid = pretend_os::vfs::USER
        }
    }
    let mut parts = vec![format!("Windows x86-{}", if pe.runs_as() == 64 { "64" } else { "32" })];
    parts.push(match (pe.is_dll(), pe.subsystem) {
        (true, _) => "library".into(),
        (_, 2) => "window program".into(),
        (_, 3) => "console program".into(),
        (_, 1) => "native program".into(),
        (_, s) => format!("subsystem {s}"),
    });
    if pe.is_dotnet() {
        parts.push(".NET".into())
    }
    let exports = pe.exports(&data);
    if pe.is_dll() {
        let named: Vec<&str> = exports.iter().filter_map(|x| x.name.as_deref()).collect();
        parts.push(some(exports.len() as u64, "export"));
        if !named.is_empty() && named.len() <= 6 {
            parts.push(named.join(" "))
        }
    }
    let imports = pe.imports(&data);
    parts.push(match imports.iter().map(|i| i.names.len()).sum::<usize>() {
        0 => "no imports".into(),
        n => format!(
            "{} from {}",
            some(n as u64, "import"),
            some(imports.len() as u64, "library").replace("librarys", "libraries")
        ),
    });
    let bytes = |s: &pretend_os::pe::Section| {
        data.get(s.raw as usize..(s.raw as usize).saturating_add(s.raw_size as usize).min(data.len())).unwrap_or(&[])
    };
    let code = pe.sections.iter().filter(|s| s.flags & pretend_os::pe::S_EXEC != 0).map(bytes);
    let packed = noise(code, 7.2, data.len());
    let empty =
        pe.sections.iter().any(|s| s.raw_size == 0 && s.vsize > 0x1000 && s.flags & pretend_os::pe::S_EXEC != 0);
    let few = !pe.is_dll() && !pe.is_dotnet() && imports.iter().map(|i| i.names.len()).sum::<usize>() <= 8;
    let open = pe.sections.iter().any(|s| {
        s.flags >> 31 != 0 && s.raw_size > 0x2000 && (s.flags & pretend_os::pe::S_EXEC != 0 || entropy(bytes(s)) > 6.8)
    });
    parts.push(if empty || packed || few && open { "looks packed or encrypted".into() } else { "not packed".into() });
    let mut list: Vec<String> =
        args(&a["args"]).into_iter().map(|x| String::from_utf8_lossy(&x).into_owned()).collect();
    let mut shown = path.clone();
    if let Some((name, before, data)) = document {
        shown = wanted.unwrap_or_else(|| format!(r"{cwd}\{name}"));
        w.files
            .put(&wload::vfs_path(&shown), Node::new(What::File(Data::Whole(data)), win::ARCHIVE))
            .map_err(|e| format!("cannot create {shown}: {e:?}"))?;
        list.splice(..0, before.iter().map(|b| b.to_string()).chain([shown.clone()]));
    }
    let is_dll = pe.is_dll();
    let bits = pe.bits;
    let near: std::collections::HashSet<String> = a["files"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|o| o["files"].as_array().into_iter().flatten())
        .filter_map(|f| f[0].as_str())
        .map(|f| f.rsplit('/').next().unwrap_or(f).to_lowercase())
        .collect();
    let missing = imports
        .iter()
        .filter(|i| !near.contains(&i.dll.to_lowercase()))
        .filter(|i| !i.dll.to_lowercase().starts_with("api-ms-") && !i.dll.to_lowercase().starts_with("ext-ms-"))
        .filter(|i| {
            ![&format!("C:/Windows/{}", if bits == 64 { "System32" } else { "SysWOW64" }), &cwd.replace('\\', "/")]
                .iter()
                .any(|d| w.files.find(&format!("/{d}/{}", i.dll)).is_some())
        })
        .filter(|i| !i.dll.is_empty() && !i.delayed)
        .map(|i| format!("library {}. Add it with --files {}=YOUR_COPY", i.dll, i.dll))
        .collect();
    if !own {
        w.files
            .put(&wload::vfs_path(&path), Node::new(What::File(Data::Whole(data)), win::ARCHIVE))
            .map_err(|e| format!("cannot create {path}: {e:?}"))?;
    }
    let program = if is_dll {
        let host = format!(r"C:\Windows\{}\{HOST}", if bits == 64 { "System32" } else { "SysWOW64" });
        let code = host_program(&path, a["entry"].as_str(), bits);
        w.files.put(&wload::vfs_path(&host), Node::file(code, win::ARCHIVE)).map_err(|e| format!("{e:?}"))?;
        host
    } else {
        path.clone()
    };
    let mut command = format!("\"{program}\"");
    if is_dll {
        command += &format!(" \"{path}\"")
    }
    list.iter().for_each(|x| command += &format!(" {}", quoted(x)));
    let mut env = win::default_env(&w);
    for x in crate::table::entries(&a["env"]) {
        let (k, v) = x.split_once('=').unwrap_or((&x, ""));
        env.retain(|o| !o.0.eq_ignore_ascii_case(k));
        env.push((k.into(), v.into()))
    }
    env.sort_by_key(|x| x.0.to_uppercase());
    let streams = match a["console"] == true {
        true => wload::Streams::Console,
        _ => wload::Streams::Pipes,
    };
    let service = a["service"].as_str().map(str::to_string);
    if service.as_ref().is_some_and(|s| s.is_empty() || s.len() > 256 || s.contains(['\\', '/'])) {
        return Err("--service needs the name of the service, without a path".into());
    }
    let m = wload::open(
        w,
        &wload::Start {
            path: program,
            command,
            env,
            cwd,
            streams,
            admin: a["admin"].as_bool().filter(|x| *x),
            service,
        },
    )?;
    Ok(Opened { m, what: parts.join(", "), path: shown, missing, notes })
}

/// A native program imports ntdll.dll. A native image that does not is a driver.
fn is_driver(pe: &Pe, data: &[u8]) -> bool {
    pe.bits == 64 && pe.subsystem == 1 && !pe.imports(data).iter().any(|i| i.dll.eq_ignore_ascii_case("ntdll.dll"))
}

fn driver(e: &Engine, a: &Value, name: &str, data: Arc<Vec<u8>>, pe: &Pe) -> Res<Opened> {
    if !a["ram"].is_null() {
        return Err("--ram is not available for drivers, their machine always has 16 GB".into());
    }
    let mut w = person(a, true)?;
    w.files = windows_files(e).clone()?;
    win::person(&mut w);
    w.cpu = model(a, Arch::X86, 64)?;
    let name = if name.contains('.') { name.to_string() } else { format!("{name}.sys") };
    let wanted = a["path"].as_str().map(|p| p.replace('/', "\\"));
    let path = wanted.unwrap_or(format!(r"C:\Windows\System32\drivers\{name}"));
    if path.get(1..3) != Some(":\\") {
        return Err(format!("--path must be a full path inside the machine, for example C:\\x.sys, not {path}"));
    }
    let beside = path.rsplit_once('\\').map_or("C:", |p| p.0).to_string();
    let mut notes = world(&mut w, a, &beside)?;
    notes.extend(whose(&w, a));
    notes.extend(from_later(&w, pe, &data));
    if let Some(x) = args(&a["args"]).first() {
        return Err(format!(
            "a driver takes no arguments, but {:?} was given. Its settings are in the registry",
            crate::say::text(x, 100)
        ));
    }
    let bytes = |s: &pretend_os::pe::Section| {
        data.get(s.raw as usize..(s.raw as usize).saturating_add(s.raw_size as usize).min(data.len())).unwrap_or(&[])
    };
    let packed =
        noise(pe.sections.iter().filter(|s| s.flags & pretend_os::pe::S_EXEC != 0).map(bytes), 7.2, data.len());
    let imports = pe.imports(&data);
    let count = imports.iter().map(|i| i.names.len()).sum::<usize>();
    let from: Vec<&str> = imports.iter().take(6).map(|i| i.dll.as_str()).collect();
    let parts = [
        "Windows driver x86-64".into(),
        if count == 0 {
            "no imports".into()
        } else {
            format!(
                "{} from {}{}",
                some(count as u64, "import"),
                from.join(" "),
                if imports.len() > 6 { " and others" } else { "" }
            )
        },
        if packed { "looks packed or encrypted" } else { "not packed" }.to_string(),
    ];
    if w.files.find(&wload::vfs_path(&beside)).is_none() {
        w.files
            .put(&wload::vfs_path(&beside), Node::dir(win::DIRECTORY))
            .map_err(|e| format!("cannot create {beside}: {e:?}"))?;
    }
    w.files
        .put(&wload::vfs_path(&path), Node::new(What::File(Data::Whole(data)), win::ARCHIVE))
        .map_err(|e| format!("cannot create {path}: {e:?}"))?;
    let mut m = pretend_os::kernel::boot::open(w)?;
    let service = name.rsplit_once('.').map_or(&name[..], |n| n.0).to_string();
    m.driver_service(&service, &path);
    m.kernel_do(&pretend_os::kernel::outside::Do::Load(service))?;
    Ok(Opened { m, what: parts.join(", "), path, missing: vec![], notes })
}

fn host_program(dll: &str, call: Option<&str>, bits: u32) -> Vec<u8> {
    const BASE: u64 = 0x40_0000;
    let wide = bits == 64;
    let w = bits as usize / 8;
    let names = ["LoadLibraryW", "GetProcAddress", "GetLastError", "ExitProcess"];
    // import descriptors, two thunk tables, names, strings, code; all offsets from 0x1000
    let mut d = vec![0u8; 40];
    let rva = |at: usize| 0x1000 + at as u32;
    let slots = d.len();
    d.resize(slots + 2 * 5 * w, 0);
    for (i, n) in names.iter().enumerate() {
        let at = rva(d.len()) as u64;
        d.extend([0, 0]);
        d.extend(n.bytes().chain([0]));
        for t in [0, 5] {
            let k = slots + (t + i) * w;
            d[k..k + w].copy_from_slice(&at.to_le_bytes()[..w])
        }
    }
    let lib = rva(d.len());
    d.extend(b"kernel32.dll\0");
    let iat = |i: usize| rva(slots + (5 + i) * w);
    for (at, x) in [(0, rva(slots)), (12, lib), (16, iat(0))] {
        d[at..at + 4].copy_from_slice(&x.to_le_bytes())
    }
    let func = rva(d.len());
    d.extend(call.unwrap_or("").bytes().chain([0]));
    d.resize(d.len().next_multiple_of(2), 0);
    let path = rva(d.len());
    d.extend(dll.encode_utf16().chain([0]).flat_map(|c| c.to_le_bytes()));
    d.resize(d.len().next_multiple_of(16), 0);
    let addr = |d: &mut Vec<u8>, op: &[u8], to: u32| {
        d.extend(op);
        let v = if wide { to.wrapping_sub(rva(d.len() + 4)) } else { BASE as u32 + to };
        d.extend(v.to_le_bytes())
    };
    let exit = d.len();
    addr(&mut d, &[0xff, 0x15], iat(3));
    let entry = d.len();
    debug_assert_eq!(entry - exit, HOST_EXIT as usize);
    let mut fails = vec![];
    if wide {
        d.extend([0x48, 0x83, 0xec, 0x28]);
        addr(&mut d, &[0x48, 0x8d, 0x0d], path);
        addr(&mut d, &[0xff, 0x15], iat(0));
        d.extend([0x48, 0x85, 0xc0, 0x74, 0]);
        fails.push(d.len());
        if call.is_some() {
            addr(&mut d, &[0x48, 0x8d, 0x15], func);
            d.extend([0x48, 0x89, 0xc1]);
            addr(&mut d, &[0xff, 0x15], iat(1));
            d.extend([0x48, 0x85, 0xc0, 0x74, 0]);
            fails.push(d.len());
            d.extend([0x31, 0xc9, 0x31, 0xd2, 0x45, 0x31, 0xc0, 0x45, 0x31, 0xc9, 0xff, 0xd0, 0x89, 0xc1])
        } else {
            d.extend([0x31, 0xc9])
        }
    } else {
        addr(&mut d, &[0x68], path);
        addr(&mut d, &[0xff, 0x15], iat(0));
        d.extend([0x85, 0xc0, 0x74, 0]);
        fails.push(d.len());
        if call.is_some() {
            addr(&mut d, &[0x68], func);
            d.push(0x50);
            addr(&mut d, &[0xff, 0x15], iat(1));
            d.extend([0x85, 0xc0, 0x74, 0]);
            fails.push(d.len());
            d.extend([0x6a, 0, 0x6a, 0, 0x6a, 0, 0x6a, 0, 0xff, 0xd0, 0x50])
        } else {
            d.extend([0x6a, 0])
        }
    }
    d.extend([0xeb, exit.wrapping_sub(d.len() + 2) as u8]);
    let fail = d.len();
    addr(&mut d, &[0xff, 0x15], iat(2));
    d.extend(if wide { &[0x89, 0xc1][..] } else { &[0x50] });
    addr(&mut d, &[0xff, 0x15], iat(3));
    for f in fails {
        d[f - 1] = (fail - f) as u8
    }
    let mut v = small::wrap(&d, bits, BASE + 0x1000, entry as u64);
    small::imports(&mut v, bits, 0x1000, 40);
    v
}

/// How many bytes are in front of raw code that was made into a file, 0 for all other files.
pub fn header_of(d: &Arc<Vec<u8>>) -> u64 {
    if d.starts_with(b"MZ") {
        let bare = d.len() > small::HEADER && d[2..0x3c].iter().all(|b| *b == 0) && d[0x3c] == 0x40;
        return if bare { small::HEADER as u64 } else { 0 };
    }
    let first = if d.get(4) == Some(&2) { 64 + 56 } else { 52 + 32 };
    let bare = Elf::is_elf(d) && d.len() > ELF_HEADER && d[first..ELF_HEADER].iter().all(|b| *b == 0);
    let alone = |e: Elf| matches!(&e.segments[..], [s] if s.off == ELF_HEADER as u64);
    if bare && Elf::parse(d.clone()).is_ok_and(alone) {
        ELF_HEADER as u64
    } else {
        0
    }
}

const ELF_HEADER: usize = 0x1000;

fn wrap_elf(code: &[u8], machine: u16, bits: u32, big: bool, base: u64, entry: u64) -> Vec<u8> {
    let mut v =
        vec![0x7f, b'E', b'L', b'F', if bits == 64 { 2 } else { 1 }, 1 + big as u8, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let put = move |v: &mut Vec<u8>, x: u64, n: usize| {
        if big {
            v.extend(&x.to_be_bytes()[8 - n..])
        } else {
            v.extend(&x.to_le_bytes()[..n])
        }
    };
    let half = |v: &mut Vec<u8>, x: u16| put(v, x as u64, 2);
    let word = |v: &mut Vec<u8>, x: u32| put(v, x as u64, 4);
    let addr = |v: &mut Vec<u8>, x: u64| put(v, x, bits as usize / 8);
    let (eh, ph) = if bits == 64 { (64, 56) } else { (52, 32) };
    half(&mut v, 2);
    half(&mut v, machine);
    word(&mut v, 1);
    addr(&mut v, base + entry);
    addr(&mut v, eh);
    addr(&mut v, 0);
    // 64-bit PowerPC, ELFv2: the entry is code, not a function descriptor
    word(&mut v, if machine == 21 { 2 } else { 0 });
    for x in [eh as u16, ph, 1, 0, 0, 0] {
        half(&mut v, x)
    }
    word(&mut v, 1);
    let len = code.len() as u64;
    if bits == 64 {
        word(&mut v, 7);
        for x in [0x1000, base, base, len, len, 0x1000] {
            addr(&mut v, x)
        }
    } else {
        for x in [0x1000, base, base, len, len] {
            addr(&mut v, x)
        }
        word(&mut v, 7);
        addr(&mut v, 0x1000);
    }
    v.resize(ELF_HEADER, 0);
    v.extend(code);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments() {
        assert_eq!(words(r#"a "b c" 'd "e"' f\ g """#), ["a", "b c", "d \"e\"", "f g", ""]);
        assert_eq!(words(r"C:\x\y.txt -a"), [r"C:\x\y.txt", "-a"]);
    }

    #[test]
    fn kept_rules_need_a_caller_with_python() {
        let e = Engine::new(crate::engine::Roots { linux: None, windows: None });
        lock(&e.taught).push(("kept.py".into(), "1 / 0".into()));
        let a = json!({"file": {"name": "loop"}, "raw": true, "trust": false});
        let (s, r) = open(&e, "s1", &a, vec![0x48, 0xff, 0xc0, 0xeb, 0xfb]).unwrap();
        assert!(s.rules.sources.is_empty() && r.text().contains("NOT LOADED: rules from kept.py"), "{}", r.text())
    }

    #[test]
    fn dates() {
        assert_eq!(date("1970-01-01"), Some(0));
        assert_eq!(date("2026-03-02 09:14:27"), Some(1_772_442_867_000_000_000));
        assert_eq!(date("2024-02-29T23:59:59Z"), Some(1_709_251_199_000_000_000));
        assert_eq!((date("2026-13-01"), date("today"), date("2026-1")), (None, None, None));
    }

    #[test]
    fn how_to_get_a_loader() {
        let t = |needed: &[&str]| {
            let needed: Vec<String> = needed.iter().map(|n| n.to_string()).collect();
            no_loader("/lib64/ld-linux-x86-64.so.2", &needed, "x86_64-linux-gnu", "")
        };
        assert!(t(&["libc.so.6"])
            .contains("cp -L --parents /lib64/ld-linux-x86-64.so.2 /lib/x86_64-linux-gnu/libc.so.6 root'"));
        assert!(t(&["libstdc++.so.6", "libc.so.6"]).contains("/libm.so.6 /lib/x86_64-linux-gnu/libgcc_s.so.1 root'"));
        // names come from the program
        assert!(!t(&["x'; rm -rf ~; '"]).contains("rm -rf"));
        assert!(!no_loader("/lib/$(id)", &[], "x86_64-linux-gnu", "").contains("sh -c"));
    }

    #[test]
    fn sizes_and_times() {
        assert_eq!((memory("4G"), memory("4096"), memory("6144 MB")), (Some(4 << 30), Some(4 << 30), Some(6 << 30)));
        assert_eq!((memory("512M"), memory("4T"), memory("129G"), memory("4097M")), (None, None, None, None));
        assert_eq!((duration("25m"), duration("12d")), (Some(1500 * 1_000_000_000), Some(1_036_800_000_000_000)));
        assert_eq!((duration("5"), duration("10s"), duration("9999d")), (None, None, None));
    }

    #[test]
    fn windows_arguments() {
        for (a, q) in [
            ("x", "x"),
            ("a b", "\"a b\""),
            ("", "\"\""),
            (r"C:\a b\\", r#""C:\a b\\\\""#),
            (r#"a"b"#, r#""a\"b""#),
            (r#"a\"b"#, r#""a\\\"b""#),
        ] {
            assert_eq!(quoted(a), q)
        }
    }

    #[test]
    fn the_host_of_libraries_is_a_program() {
        for bits in [32, 64] {
            let d = host_program(r"C:\x\a.dll", Some("Go"), bits);
            let p = Pe::read(&d).unwrap();
            let i = p.imports(&d);
            assert_eq!(
                (p.bits, i.len(), i[0].dll.as_str(), i[0].names.len(), i[0].names[3].0.as_str()),
                (bits, 1, "kernel32.dll", 4, "ExitProcess")
            );
        }
    }

    #[test]
    fn wrapped_code_is_a_program() {
        for bits in [32, 64] {
            let e = Elf::parse(Arc::new(wrap_elf(
                &[0x90; 5000],
                if bits == 64 { 62 } else { 3 },
                bits,
                false,
                0x401000,
                3,
            )))
            .unwrap();
            assert_eq!((e.bits, e.entry, e.loads().count()), (bits, 0x401003, 1));
        }
    }
}
