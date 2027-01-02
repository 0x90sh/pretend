//! What well-known functions take and return: `win32.txt` for Windows, `com.txt` for the methods of
//! its objects (see [`crate::objects`]), `libc.txt` for the C library. Calls are shown as their
//! documentation names things, with flags by name and strings read.

use crate::expr;
use crate::names::{self, Names};
use crate::objects::{faces, number, object, Objects};
use pretend_core::arch::{mode, Arch};
use pretend_core::cpu::reg;
use pretend_core::Cpu;
use pretend_os::linux::show::{data, quote};
use pretend_os::windows::obj::Handle;
use pretend_os::{Machine, Os};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, OnceLock};

type Named = (&'static str, &'static str);
/// An argument: its name, its kind and its bytes.
type Raw = (&'static str, Kind, [u8; 8]);

pub struct Function {
    pub name: String,
    pub library: &'static str,
    pub back: &'static str,
    pub args: Vec<Named>,
    pub more: bool,
}

#[derive(Default)]
struct Index {
    windows: HashMap<&'static str, &'static str>,
    c: HashMap<&'static str, &'static str>,
    types: HashMap<&'static str, (&'static str, &'static str)>,
    ids: HashMap<u128, &'static str>,
}

fn index() -> &'static Index {
    static I: OnceLock<Index> = OnceLock::new();
    I.get_or_init(|| {
        let mut x = Index::default();
        for l in include_str!("win32.txt").lines() {
            let Some((kind, (name, rest))) = l.split_once(' ').and_then(|(k, r)| Some((k, r.split_once(' ')?))) else {
                continue;
            };
            match kind {
                "F" => drop(x.windows.insert(name, rest)),
                "G" => drop(u128::from_str_radix(rest, 16).map(|n| x.ids.insert(n, name))),
                "S" | "U" | "E" | "B" => drop(x.types.insert(name, (kind, rest))),
                _ => {}
            }
        }
        for l in include_str!("libc.txt").lines() {
            let Some((kind, (name, rest))) = l.split_once(' ').and_then(|(k, r)| Some((k, r.split_once(' ')?))) else {
                continue;
            };
            match kind {
                "F" => drop(x.c.insert(name, rest)),
                "S" | "E" | "B" => drop(x.types.insert(name, (kind, rest))),
                _ => {}
            }
        }
        x
    })
}

pub fn sign(name: &str) -> Option<&'static str> {
    index().windows.get(name).copied()
}

fn described(t: &str) -> Option<&'static (&'static str, &'static str)> {
    index().types.get(t).or_else(|| faces().types.get(t))
}

pub fn fields(s: &'static str) -> Vec<Named> {
    s.split(',').filter_map(|f| f.split_once(':')).collect()
}

pub fn function(name: &str) -> Option<Arc<Function>> {
    let (library, name) = name.rsplit_once('!').unwrap_or(("", name));
    let c = library.is_empty()
        || ["libc", "ld-", "libm", "libpthread", "libdl", "librt", "ucrt", "msvc", "vcruntime", "ntdll", "musl"]
            .iter()
            .any(|p| library.to_lowercase().starts_with(p));
    if name.contains('+') {
        return None;
    }
    let name = name.split('@').next()?;
    let find = |n: &str| {
        let x = index();
        let of = |m: &HashMap<&'static str, &'static str>| m.get_key_value(n).map(|(k, v)| (*k, *v));
        of(&x.windows).filter(|_| !library.starts_with("lib")).or_else(|| if c { of(&x.c) } else { None })
    };
    // __strlen_avx2, __memcpy_avx_unaligned_erms, __GI_strcmp, _IO_puts
    let bare = name.trim_start_matches('_').trim_start_matches("GI_").trim_start_matches("IO_").trim_start_matches('_');
    let (name, rest) =
        find(name).or_else(|| find(bare)).or_else(|| if c { bare.split('_').next().and_then(find) } else { None })?;
    let mut w = rest.splitn(3, ' ');
    let (library, back, args) = (w.next()?, w.next()?, w.next().unwrap_or(""));
    Some(Arc::new(Function { name: name.into(), library, back, args: fields(args), more: args.ends_with("...") }))
}

pub struct List {
    size: u8,
    bits: bool,
    names: Vec<(u64, &'static str)>,
}

type Field = (u64, &'static str, Kind);
pub struct Struct {
    name: &'static str,
    union: bool,
    size: u64,
    align: u64,
    fields: Vec<Field>,
}

#[derive(Clone)]
pub enum Kind {
    Num(u8, bool),
    Real(u8),
    Bool,
    Text(u8),
    Guid,
    Handle(&'static str),
    Code,
    Void,
    Hstring,
    Time(u8),
    Mode,
    Names(Arc<List>),
    Struct(Arc<Struct>),
    Array(u64, Box<Kind>),
    Out(Box<Kind>),
    In(Box<Kind>),
    Later(&'static str),
}

pub struct Call {
    pub f: Arc<Function>,
    pub values: Vec<u64>,
    pub args: Vec<String>,
    pub gives: Vec<String>,
    pub areas: Vec<Area>,
    pub back: Option<(u64, String)>,
    error: u32,
    pub said: Option<(String, String, String)>,
}

pub struct Area {
    pub name: &'static str,
    pub at: u64,
    pub len: u64,
    pub kind: Kind,
}

impl Call {
    pub fn name(&self) -> String {
        match &self.said {
            Some((object, member, _)) if member.is_empty() => object.clone(),
            Some((object, member, _)) => format!("{object}.{member}"),
            None => self.f.name.clone(),
        }
    }

    pub fn text(&self) -> String {
        if let Some((.., rest)) = &self.said {
            return self.name() + rest;
        }
        let mut s = format!("{}({})", self.f.name, self.args.join(", "));
        if let Some((_, t)) = &self.back {
            s += t
        }
        if !self.gives.is_empty() {
            s += &format!("   gives {}", self.gives.join(", "))
        }
        s
    }
}

enum Values {
    Next(usize, usize),
    List(u64),
    /// The `va_list` of x86-64 Linux: saved registers, then the stack.
    Kept(u64, u64, u64, u64),
}

const NUMBERED: [&str; 12] = ["1st", "2nd", "3rd", "4th", "5th", "6th", "7th", "8th", "9th", "10th", "11th", "12th"];

/// The types of what a format of `scanf` fills, without what it skips.
fn scanned(format: &str, wide: bool, windows: bool) -> Vec<&'static str> {
    let mut out = vec![];
    let mut rest = format;
    while let Some(i) = rest.find('%') {
        rest = &rest[i + 1..];
        let end = rest.find(|x: char| !x.is_ascii_digit() && !"*lhzjtLIwm'".contains(x)).unwrap_or(rest.len());
        let (how, Some(kind)) = (&rest[..end], rest[end..].chars().next()) else { break };
        rest = &rest[end + kind.len_utf8()..];
        if kind == '[' {
            // a closing bracket at the beginning belongs to the set
            let body = rest.strip_prefix('^').unwrap_or(rest);
            let body = body.strip_prefix(']').unwrap_or(body);
            rest = body.split_once(']').map_or("", |x| x.1)
        }
        if kind == '%' || how.contains('*') {
            continue;
        }
        let long = how.contains("ll") || how.contains("I64") || how.contains('j') || how.contains('L');
        let word = how.contains('l') && !windows || how.contains('z') || how.contains('t');
        out.push(match kind {
            'd' | 'i' | 'n' if long => "i64",
            'd' | 'i' | 'n' if word => "isize",
            'd' | 'i' | 'n' if how.contains("hh") => "u8",
            'd' | 'i' | 'n' if how.contains('h') => "i16",
            'd' | 'i' | 'n' => "i32",
            'u' | 'x' | 'X' | 'o' if long => "u64",
            'u' | 'x' | 'X' | 'o' if word => "usize",
            'u' | 'x' | 'X' | 'o' if how.contains("hh") => "u8",
            'u' | 'x' | 'X' | 'o' if how.contains('h') => "u16",
            'u' | 'x' | 'X' | 'o' => "u32",
            's' | '[' | 'S' if (kind == 'S') != (how.contains('l') || wide && !how.contains('h')) => "str16",
            's' | '[' | 'S' => "str8",
            'c' => "u8",
            'e' | 'f' | 'g' | 'a' | 'E' | 'F' | 'G' | 'A' if how.contains('l') => "f64",
            'e' | 'f' | 'g' | 'a' | 'E' | 'F' | 'G' | 'A' => "f32",
            'p' => "usize",
            _ => break,
        })
    }
    out
}

const MOST: u64 = 96;
const LONGEST: usize = 400;

pub struct Reader {
    pub word: u8,
    pub windows: bool,
    linux: Option<Arch>,
    big: bool,
    pub failed: u32,
    pub within: bool,
    by_address: HashMap<u64, Arc<Function>>,
    seen: HashSet<u64>,
    files: Vec<(u64, u64, String)>,
    kinds: HashMap<&'static str, Kind>,
    building: u32,
    handles: Arc<BTreeMap<u32, Handle>>,
    names: HashMap<u32, (u32, String)>,
    pub objects: Objects,
}

impl Reader {
    pub fn plain(word: u8) -> Reader {
        Reader {
            word,
            windows: true,
            linux: None,
            big: false,
            failed: 0,
            within: false,
            by_address: HashMap::new(),
            seen: HashSet::new(),
            files: vec![],
            kinds: HashMap::new(),
            building: 0,
            handles: Default::default(),
            names: HashMap::new(),
            objects: Objects::default(),
        }
    }

    pub fn new(m: &mut Machine, names: &mut Names) -> Reader {
        let windows = matches!(m.sys.os, Os::Windows(_));
        let linux = Some(m.cpu.regs.arch)
            .filter(|a| matches!(m.sys.os, Os::Linux(_)) && !matches!(a, Arch::Mips | Arch::Sparc));
        let mut r =
            Reader { windows, linux, big: m.cpu.regs.mode & mode::BIG != 0, ..Reader::plain(names.bits(m) as u8 / 8) };
        r.loaded(m, names);
        r.system(m);
        r
    }

    pub fn loaded(&mut self, m: &mut Machine, names: &mut Names) {
        let list = names::modules(m);
        self.files = list.iter().map(|x| (x.base, x.base.saturating_add(x.size), x.name.clone())).collect();
        let own = names.own(m);
        for (i, x) in list.iter().enumerate().filter(|x| self.seen.insert(x.1.base)) {
            for (at, name) in names.functions(m, x) {
                if i == 0 {
                    if let Some(f) = function(&format!("libc!{name}")).filter(|f| f.library == "c" && !own.has(at)) {
                        self.within = true;
                        self.by_address.insert(at, f);
                    }
                    continue;
                }
                if let std::collections::hash_map::Entry::Vacant(e) = self.by_address.entry(at) {
                    if let Some(f) = function(&format!("{}!{name}", x.name)) {
                        e.insert(f);
                    }
                }
            }
        }
        for f in names.found.by_at.values() {
            if let Some(function) = f.function.clone().filter(|_| f.is_name()) {
                self.within |= f.library;
                self.by_address.insert(f.at, function);
            }
        }
        for (name, slot) in names.imports(m) {
            let name = name.split('@').next().unwrap_or("");
            if let (Some(at), Some(f)) = (expr::peek_n(&mut m.cpu, slot, self.word as usize), function(name)) {
                self.by_address.insert(at, f);
            }
        }
    }

    pub fn system(&mut self, m: &Machine) {
        let Os::Windows(w) = &m.sys.os else { return };
        let Some(p) = w.procs.get(&m.pid()).filter(|p| !Arc::ptr_eq(&p.handles, &self.handles)) else { return };
        self.handles = p.handles.clone();
        for (h, e) in self.handles.iter() {
            if self.names.get(h).is_none_or(|n| n.0 != e.obj) {
                let t = w.handle_text(m, *h as u64);
                self.names.insert(*h, (e.obj, short(t.split_once(' ').map_or("", |x| x.1))));
            }
        }
    }

    pub fn knows(&self, at: u64) -> bool {
        self.by_address.contains_key(&at)
    }

    pub fn function(&self, at: u64) -> Option<&Function> {
        self.by_address.get(&at).map(|f| &**f)
    }

    pub fn name_of(&self, at: u64) -> Option<&str> {
        self.by_address.get(&at).map(|f| &f.name[..])
    }

    pub fn entries(&self) -> impl Iterator<Item = u64> + '_ {
        self.by_address.keys().copied()
    }

    pub fn kind(&mut self, t: &'static str) -> Kind {
        if let Some(k) = self.kinds.get(t) {
            return k.clone();
        }
        let w = self.word;
        if let Some(to) = t
            .strip_prefix(['&', '*'])
            .filter(|to| self.building > 0 && described(to).is_some_and(|t| matches!(t.0, "S" | "U")))
        {
            let to = Box::new(Kind::Later(to));
            return if t.starts_with('&') { Kind::In(to) } else { Kind::Out(to) };
        }
        let k = match t {
            "u8" => Kind::Num(1, false),
            "i8" => Kind::Text(1),
            "u16" => Kind::Num(2, false),
            "i16" => Kind::Num(2, true),
            "u32" => Kind::Num(4, false),
            "i32" => Kind::Num(4, true),
            "u64" => Kind::Num(8, false),
            "i64" => Kind::Num(8, true),
            "usize" => Kind::Num(w, false),
            "isize" => Kind::Num(w, true),
            "time" => Kind::Time(if self.windows { 8 } else { w }),
            "mode" => Kind::Mode,
            "long" => Kind::Num(if self.windows { 4 } else { w }, true),
            "ulong" => Kind::Num(if self.windows { 4 } else { w }, false),
            "LX_STAT" => match self.linux {
                Some(Arch::X86) if w == 8 => self.kind("LX_STAT_X64"),
                Some(Arch::Arm64 | Arch::Riscv) if w == 8 => self.kind("LX_STAT_64"),
                _ => Kind::Void,
            },
            "LX_DIRENT" if w == 4 => Kind::Handle(t),
            _ if t.starts_with("LX_") && self.linux.is_none() => Kind::Num(4, false),
            "f32" => Kind::Real(4),
            "f64" => Kind::Real(8),
            "bool" => Kind::Bool,
            "str8" => Kind::Text(1),
            "str16" => Kind::Text(2),
            "guid" => Kind::Guid,
            "handle" => Kind::Handle(""),
            "hstring" => Kind::Hstring,
            "code" => Kind::Code,
            "void" => Kind::Void,
            _ if t.starts_with('&') => Kind::In(Box::new(self.kind(&t[1..]))),
            _ if t.starts_with('*') => Kind::Out(Box::new(self.kind(&t[1..]))),
            _ if t.starts_with('[') => match t[1..].split_once(']') {
                Some((n, t)) => Kind::Array(n.parse().unwrap_or(0), Box::new(self.kind(t))),
                None => Kind::Void,
            },
            _ => match described(&format!("{t}@32")).filter(|_| w == 4).or_else(|| described(t)) {
                Some((k @ ("E" | "B"), rest)) => self.list(t, *k == "B", rest),
                Some((k, rest)) => {
                    self.building += 1;
                    let k = self.structure(t, *k == "U", rest);
                    self.building -= 1;
                    k
                }
                None => Kind::Handle(t),
            },
        };
        self.kinds.insert(t, k.clone());
        k
    }

    fn list(&mut self, t: &'static str, bits: bool, rest: &'static str) -> Kind {
        let (under, names) = rest.split_once(' ').unwrap_or((rest, ""));
        if under == "handle" && t != "HKEY" {
            return Kind::Handle(t);
        }
        let size = if under == "handle" { self.word } else { under[1..].parse::<u8>().map_or(self.word, |b| b / 8) };
        let cut = if size == 8 { u64::MAX } else { (1 << (8 * size)) - 1 };
        let names = names
            .split(',')
            .filter_map(|n| n.split_once('='))
            .filter_map(|(n, v)| Some((u64::from_str_radix(v, 16).ok()? & cut, n)))
            .collect();
        Kind::Names(Arc::new(List { size, bits, names }))
    }

    fn structure(&mut self, name: &'static str, union: bool, rest: &'static str) -> Kind {
        let (most, rest) = match rest.strip_prefix("PACK").and_then(|r| r.split_once(' ')) {
            Some((n, r)) => (n.parse().unwrap_or(8), r),
            None => (16, rest),
        };
        let mut s = Struct { name, union, size: 0, align: 1, fields: vec![] };
        for (name, t) in fields(rest) {
            let k = self.kind(t);
            let (size, align) = self.size(&k);
            let align = align.min(most).max(1);
            let at = if union { 0 } else { s.size.next_multiple_of(align) };
            s.size = s.size.max(at + size);
            s.align = s.align.max(align);
            s.fields.push((at, name, k))
        }
        s.size = s.size.next_multiple_of(s.align);
        Kind::Struct(Arc::new(s))
    }

    pub fn size(&self, k: &Kind) -> (u64, u64) {
        let w = self.word as u64;
        let n = match k {
            Kind::Num(n, _) | Kind::Real(n) | Kind::Text(n) | Kind::Time(n) => *n as u64,
            Kind::Bool | Kind::Mode => 4,
            Kind::Guid => return (16, 4),
            Kind::Names(l) => l.size as u64,
            Kind::Struct(s) => return (s.size, s.align),
            Kind::Array(n, k) => {
                let (size, align) = self.size(k);
                return (n * size, align);
            }
            Kind::Handle(_) | Kind::Hstring | Kind::Code | Kind::In(_) | Kind::Out(_) => w,
            Kind::Void | Kind::Later(_) => 0,
        };
        (n, n.max(1))
    }

    pub fn field(&self, k: &Kind, at: u64) -> String {
        match k {
            Kind::Struct(s) => {
                let Some((from, name, k)) = s.fields.iter().rev().find(|f| f.0 <= at) else { return String::new() };
                let inner = self.field(k, at - from);
                match (inner.is_empty(), name.starts_with("Anonymous")) {
                    (true, _) => name.to_string(),
                    (_, true) => inner,
                    _ => format!("{name}.{inner}"),
                }
            }
            _ => String::new(),
        }
    }

    pub fn enter(&mut self, c: &mut Cpu) -> Option<Call> {
        let f = match self.by_address.get(&c.regs.at()) {
            Some(f) => f.clone(),
            None => self.method(c)?,
        };
        let mut slot = 0;
        let mut reals = 0;
        let mut raw: Vec<Raw> = vec![];
        for (name, t) in &f.args {
            let k = self.kind(t);
            let whole = self.size(&k).0;
            // a large structure is passed by address, or as a whole on the stack
            if self.windows && matches!(k, Kind::Struct(_)) && (whole > 8 || !whole.is_power_of_two()) {
                let wide = self.word == 8;
                let at = if wide {
                    expr::arg_in(c, true, (0, 0), slot).unwrap_or(0)
                } else {
                    c.regs.sp() + 4 + 4 * slot as u64
                };
                slot += if wide { 1 } else { whole.div_ceil(4) as usize };
                raw.push((name, Kind::In(Box::new(k)), self.bytes(at, self.word as u64)));
                continue;
            }
            let size = whole.clamp(1, 8);
            let mut b = [0; 8];
            let real = matches!(k, Kind::Real(_)) && c.regs.arch == Arch::X86 && c.regs.bits == 64;
            if real {
                let at = if self.windows { slot } else { reals };
                b.copy_from_slice(&c.regs.v[at.min(15)].bytes()[..8]);
                reals += 1;
                slot += self.windows as usize
            } else {
                let mut part = |i: usize| expr::arg_in(c, self.windows, (0, 0), slot + i).unwrap_or(0);
                let mut v = part(0);
                let two = self.word == 4 && size == 8;
                if two {
                    v = v as u32 as u64 | part(1) << 32
                }
                slot += 1 + two as usize;
                b = self.bytes(v, size)
            }
            raw.push((name, k, b))
        }
        let values: Vec<u64> = raw.iter().map(|r| self.num(&r.2, self.size(&r.1).0)).collect();
        let mut args = vec![];
        for (i, (name, k, b)) in raw.iter().enumerate() {
            // `open` has a mode only when it creates the file
            if *name == "mode" && i > 0 && f.args[i - 1].1 == "LX_OPEN" && values[i - 1] & 0x40 == 0 {
                continue;
            }
            // a number that the function fills is of interest beforehand only as the size of a buffer
            let fills = matches!(k, Kind::Out(t) if matches!(**t, Kind::Num(..)));
            let sizes = || raw[..i].iter().enumerate().any(|(j, r)| is_buffer(&r.1) && lengths(&raw, j).1 == Some(i));
            if fills && values[i] != 0 && !sizes() {
                continue;
            }
            let len = self.length(c, &raw, i, false);
            let value = registry(c, &f, &values, i)
                .map(|t| Kind::In(Box::new(self.kind(t))))
                .filter(|_| matches!(k, Kind::In(_)));
            match self.show(c, name, value.as_ref().unwrap_or(k), b, len, 0) {
                Some(t) => args.push(format!("{name}={t}")),
                None if values[i] == 0 && null_matters(name, k) => args.push(format!("{name}=NULL")),
                None => {}
            }
        }
        // `scanf` and its relatives fill what the arguments after the format point to
        let scans = f.name.contains("scanf");
        let mut areas = vec![];
        if let (true, Some(w)) = (f.more, f.args.last().and_then(|a| format_width(a.1))) {
            let (at, from) = (*values.last().unwrap_or(&0), Values::Next(slot, reals));
            if scans {
                areas = self.places(c, at, w, from)
            } else {
                args.extend(self.formatted(c, at, w, from))
            }
        }
        if let Some((list, i)) =
            f.args.iter().position(|a| a.1 == "va_list").zip(f.args.iter().position(|a| a.0 == "format"))
        {
            let at = values[list];
            let mut n = |i: u64, size: usize| expr::peek_n(c, at.wrapping_add(i), size).unwrap_or(0);
            let kept = (n(0, 4), n(4, 4), n(8, 8), n(16, 8));
            let from = match (c.regs.arch, self.word) {
                (Arch::X86, 8) if !self.windows => Some(Values::Kept(kept.0, kept.1, kept.2, kept.3)),
                (Arch::X86 | Arch::Mips | Arch::Riscv | Arch::Sparc, _) | (Arch::Arm, _) | (Arch::Ppc, 8) => {
                    Some(Values::List(at))
                }
                (Arch::Arm64, _) if self.windows => Some(Values::List(at)),
                _ => None,
            };
            let w = if f.args[i].1 == "&str16" { 2 } else { 1 };
            match from {
                Some(v) if scans => areas = self.places(c, values[i], w, v),
                Some(v) => args.extend(self.formatted(c, values[i], w, v)),
                None => {}
            }
        }
        let error = self.error(c);
        self.failed = 0;
        let said = self.says(c, &f, &values);
        Some(Call { f, values, args, gives: vec![], areas, back: None, error, said })
    }

    /// Where `scanf` writes to, by its format.
    fn places(&mut self, c: &mut Cpu, at: u64, w: u8, mut from: Values) -> Vec<Area> {
        let mut b = vec![0; self.text_length(c, at, w) as usize];
        c.peek(at, &mut b);
        let format = if w == 2 { wide(&b) } else { String::from_utf8_lossy(&b).into() };
        let kinds = scanned(&format, w == 2, self.windows);
        let mut out = vec![];
        for (name, t) in NUMBERED.iter().zip(kinds) {
            let at = self.next(c, &mut from, false, false);
            let kind = self.kind(t);
            let len = self.size(&kind).0;
            out.push(Area { name, at, len, kind })
        }
        out
    }

    /// The next argument behind a format.
    fn next(&self, c: &mut Cpu, from: &mut Values, real: bool, wide: bool) -> u64 {
        let (windows, word) = (self.windows, self.word);
        let x64 = c.regs.arch == Arch::X86 && c.regs.bits == 64;
        // these pass floating point arguments in registers of their own
        let own = !windows && (x64 || c.regs.arch == Arch::Arm64);
        let mut one = || match &mut *from {
            Values::Next(_, reals) if real && own => {
                *reals += 1;
                expr::num(&c.regs.v[(*reals - 1).min(15)].bytes()[..8])
            }
            Values::Next(slot, _) => {
                *slot += 1;
                expr::arg_in(c, windows, (0, 0), *slot - 1).unwrap_or(0)
            }
            Values::List(at) => {
                *at += word as u64;
                expr::peek_n(c, *at - word as u64, word as usize).unwrap_or(0)
            }
            Values::Kept(plain, reals, rest, kept) => {
                let (used, end, step) = if real { (reals, 176, 16) } else { (plain, 48, 8) };
                let at = if *used < end { kept.wrapping_add(*used) } else { *rest };
                match *used < end {
                    true => *used += step,
                    false => *rest = rest.wrapping_add(8),
                }
                expr::peek_n(c, at, 8).unwrap_or(0)
            }
        };
        let v = one();
        if word == 4 && wide {
            v as u32 as u64 | one() << 32
        } else {
            v
        }
    }

    fn formatted(&mut self, c: &mut Cpu, at: u64, w: u8, mut from: Values) -> Vec<String> {
        let hidden = c.regs.arch == Arch::S390x;
        let mut b = vec![0; self.text_length(c, at, w) as usize];
        c.peek(at, &mut b);
        let format = if w == 2 { wide(&b) } else { String::from_utf8_lossy(&b).into() };
        let mut out = vec![];
        let mut rest = &format[..];
        while let Some(i) = rest.find('%').filter(|_| out.len() < 12) {
            rest = &rest[i + 1..];
            let Some(end) = rest.find(|x: char| x.is_ascii_alphabetic() && !"lhzjtqLIw".contains(x) || x == '%') else {
                break;
            };
            let (how, kind) = (&rest[..end], rest.as_bytes()[end]);
            rest = &rest[end + 1..];
            if kind == b'%' {
                continue;
            }
            let long =
                how.contains("ll") || how.contains("I64") || how.contains('j') || how.contains('l') && !self.windows;
            let real = matches!(kind | 0x20, b'e' | b'f' | b'g' | b'a');
            for _ in how.matches('*') {
                out.push((self.next(c, &mut from, false, false) as i32).to_string())
            }
            if real && hidden {
                out.push("?".into());
                continue;
            }
            let v = self.next(c, &mut from, real, real || ["ll", "I64", "j"].iter().any(|p| how.contains(p)));
            let wide = (kind == b's') == (how.contains('l') || w == 2 && !how.contains('h'));
            out.push(match kind {
                _ if real => self::real(f64::from_bits(v)),
                b'd' | b'i' if long => (v as i64).to_string(),
                b'd' | b'i' => (v as i32).to_string(),
                b'u' if long => v.to_string(),
                b'u' => (v as u32).to_string(),
                b'c' => format!("{:?}", char::from_u32(v as u8 as u32).unwrap_or('?')),
                b's' | b'S' => self.text_at(c, v, if wide { 2 } else { 1 }, None).unwrap_or_else(|| self.place(v)),
                b'x' | b'X' | b'o' if !long => format!("{:#x}", v as u32),
                _ => self.place(v),
            })
        }
        out
    }

    pub fn leave(&mut self, c: &mut Cpu, call: &mut Call) {
        let f = call.f.clone();
        let back = self.kind(f.back);
        let real = matches!(back, Kind::Real(_)) && c.regs.arch == Arch::X86 && c.regs.bits == 64;
        let mut ret = if real { expr::num(&c.regs.v[0].bytes()[..8]) } else { c.regs.result() };
        let size = self.size(&back).0.min(8);
        if size < 8 {
            ret &= (1 << (8 * size)) - 1
        }
        let ones = ret != 0 && ret == u64::MAX >> (64 - 8 * size.max(1));
        let text = match &back {
            Kind::Void => String::new(),
            Kind::Bool if ret < 2 => format!(" = {ret}"),
            Kind::Handle(_) | Kind::Num(..) if ones => " = -1".into(),
            Kind::Handle(_) | Kind::Out(_) if ret < 10 => format!(" = {ret}"),
            Kind::Handle(_) | Kind::Out(_) => format!(" = {ret:#x}"),
            k => match self.show(c, "", k, &self.bytes(ret, size), None, 0) {
                Some(t) => format!(" = {t}"),
                None => format!(" = {ret}"),
            },
        };
        call.back = Some((ret, text));
        if f.name.contains("scanf") {
            let filled = if ones { 0 } else { ret as usize };
            call.areas.truncate(filled);
            for a in &mut call.areas {
                if let Kind::Text(w) = a.kind {
                    a.len = self.text_length(c, a.at, w) + w as u64
                }
                let len = matches!(a.kind, Kind::Text(_) | Kind::Num(1, _)).then_some(a.len);
                if let Some(t) = self.pointed(c, a.name, &a.kind, a.at, len, 0) {
                    call.gives.push(format!("{}={t}", a.name))
                }
            }
        }
        let code = returns_code(&f).filter(|_| self.windows && !ones);
        if let (Some(list), Some(b), 1..) = (code, &mut call.back, ret as u32) {
            let list = if ret > 12000 && f.library == "winhttp" { "WINHTTP_ERROR" } else { list };
            if let Some(t) = self.error_text(list, ret as u32) {
                b.1 = format!(" = {} {t}", ret as u32)
            }
        }
        let failed = f.library != "c"
            && code.is_none()
            && self.windows
            && (ones || ret == 0 && matches!(back, Kind::Bool | Kind::Handle(_) | Kind::Out(_) | Kind::Num(..)));
        let error = if failed { self.error(c) } else { 0 };
        if self.failed != 0 && (ones || ret == 0 && matches!(back, Kind::Handle(_) | Kind::In(_))) {
            if let Some(b) = &mut call.back {
                b.1 += &format!(" {}", pretend_os::linux::show::err_name(self.failed as i32))
            }
        }
        let asks =
            ["Is", "Peek", "Pt", "Equal", "Translate", "GetMessage", "Has"].iter().any(|p| f.name.starts_with(p));
        let sure = ones || matches!(back, Kind::Handle(_) | Kind::Out(_)) || matches!(back, Kind::Bool) && !asks;
        if error != 0 && (error != call.error || sure) {
            let list = match f.library {
                "ws2_32" => "WSA_ERROR",
                "winhttp" if error > 12000 => "WINHTTP_ERROR",
                "wininet" if error > 12000 => "INTERNET_ERROR",
                _ => "WIN32_ERROR",
            };
            let t = self.error_text(list, error).map_or(format!("error {error}"), |t| t.into());
            if let Some(b) = &mut call.back {
                b.1 += &format!(" {t}")
            }
        }
        if let Kind::In(inner) = &back {
            let len = match &**inner {
                Kind::Text(w) => self.text_length(c, ret, *w) + *w as u64,
                k => self.size(k).0,
            };
            if ret > 0xffff && !ones {
                call.areas.push(Area { name: "result", at: ret, len, kind: (**inner).clone() })
            }
        }
        let mut raw: Vec<Raw> = vec![];
        for ((name, t), v) in f.args.iter().zip(&call.values) {
            let k = self.kind(t);
            let b = self.bytes(*v, self.size(&k).0);
            raw.push((name, k, b))
        }
        let broken = matches!(&back, Kind::Names(_)) && ret as u32 >> 30 != 0 || matches!(back, Kind::Bool) && ret == 0;
        if self.windows {
            self.learn(c, call, broken)
        }
        let counts = f.args.iter().any(|a| a.1 == "*u32" || a.1 == "*usize");
        for (i, (name, k, _)) in raw.iter().enumerate() {
            let (Kind::Out(inner), v) = (k, call.values[i]) else { continue };
            let value = registry(c, &f, &call.values, i).map(|t| Box::new(self.kind(t)));
            let inner = value.as_ref().unwrap_or(inner);
            if v == 0 || ones && f.library == "c" {
                continue;
            }
            let one = self.size(inner).0;
            let bytes = matches!(&**inner, Kind::Void | Kind::Text(_)) || one == 1;
            let mut len = if bytes { self.length(c, &raw, i, true) } else { None };
            let counted = bytes && !counts && matches!(back, Kind::Num(..)) && !ones && ret < 1 << 30;
            if counted {
                let n = ret * one.max(1);
                len = Some(len.map_or(n, |l| l.min(n)))
            }
            let text = matches!(&**inner, Kind::Text(_)) && !counted;
            let ends = text.then(|| self.text_length(c, v, one as u8) + one).filter(|n| len.is_none_or(|l| *n <= l));
            let n = ends.or(len).unwrap_or(if bytes { 0 } else { one });
            call.areas.push(Area { name, at: v, len: n.min(1 << 16), kind: (**inner).clone() });
            if broken && !(size_word(name) && one > 1) {
                continue;
            }
            if let Some(t) = self.pointed(c, name, inner, v, len.filter(|_| ends.is_none()), 0) {
                call.gives.push(format!("{name}={t}"))
            }
        }
    }

    fn error_text(&mut self, list: &'static str, error: u32) -> Option<&'static str> {
        match self.kind(list) {
            Kind::Names(l) => l.names.iter().find(|n| n.0 == error as u64).map(|n| n.1),
            _ => None,
        }
    }

    pub fn num(&self, b: &[u8], size: u64) -> u64 {
        let b = &b[..b.len().min(size.clamp(1, 8) as usize)];
        if self.big {
            b.iter().fold(0, |v, x| v << 8 | *x as u64)
        } else {
            expr::num(b)
        }
    }

    fn bytes(&self, v: u64, size: u64) -> [u8; 8] {
        let mut b = if self.big { (v << (64 - 8 * size.clamp(1, 8))).to_be_bytes() } else { v.to_le_bytes() };
        b[size.clamp(1, 8) as usize..].fill(0);
        b
    }

    fn error(&self, c: &mut Cpu) -> u32 {
        if !self.windows || c.regs.arch != Arch::X86 {
            return 0;
        }
        let at = if self.word == 8 {
            c.regs.r[reg::GSB as usize].wrapping_add(0x68)
        } else {
            c.regs.r[reg::FSB as usize].wrapping_add(0x34)
        };
        expr::peek_n(c, at, 4).unwrap_or(0) as u32
    }

    /// The length in bytes that other arguments state for a buffer.
    fn length(&mut self, c: &mut Cpu, raw: &[Raw], i: usize, after: bool) -> Option<u64> {
        let (Kind::In(inner) | Kind::Out(inner)) = &raw[i].1 else { return None };
        let one = match self.size(inner).0 {
            0 | 1 => 1,
            2 if matches!(**inner, Kind::Text(2)) => 2,
            _ => return None,
        };
        let value = |k: usize| self.num(&raw[k].2, self.size(&raw[k].1).0);
        let (room, given) = lengths(raw, i);
        let mut most = None;
        if let Some(k) = room {
            if value(k) as u32 == u32::MAX {
                return Some(self.text_length(c, value(i), one as u8));
            }
            // `fread` and `fwrite` take the size of an element and their number
            let times =
                if raw[k].0 == "size" && raw.get(k + 1).is_some_and(|n| n.0 == "count") { value(k + 1) } else { 1 };
            most = value(k).checked_mul(one * times).filter(|n| *n < 1 << 40);
            // a text ends at its terminator, unless the function takes bytes
            let bytes = one == 1 && (raw[k].0.ends_with("len") || raw[k].0.starts_with("bytes"));
            let text = matches!((&raw[i].1, &**inner), (Kind::In(_), Kind::Text(_)));
            if text && !bytes && most.is_some_and(|n| n > self.text_length(c, value(i), one as u8)) {
                return None;
            }
        }
        let given = given.and_then(|k| {
            let Kind::Out(t) = &raw[k].1 else { return None };
            let unit = if ["bytes", "data"].iter().any(|w| raw[k].0.contains(w)) { 1 } else { one };
            expr::peek_n(c, value(k), self.size(t).0 as usize)?.checked_mul(unit)
        });
        match (most, given) {
            (Some(r), Some(g)) if after => Some(r.min(g)),
            (Some(r), _) => Some(r),
            (None, Some(g)) => Some(g.min(1 << 20)),
            _ => None,
        }
    }

    fn text_length(&self, c: &mut Cpu, at: u64, w: u8) -> u64 {
        let mut b = vec![0; LONGEST];
        let n = c.peek(at, &mut b) & !(w as usize - 1);
        let end = b[..n].chunks_exact(w as usize).position(|x| x.iter().all(|b| *b == 0));
        end.map_or(n, |e| e * w as usize) as u64
    }

    pub fn text_at(&self, c: &mut Cpu, at: u64, w: u8, len: Option<u64>) -> Option<String> {
        let n = self.text_length(c, at, w).min(len.unwrap_or(u64::MAX));
        let mut b = vec![0; n as usize];
        let k = c.peek(at, &mut b);
        if k == 0 && c.peek(at, &mut [0]) == 0 {
            return None;
        }
        b.truncate(k);
        Some(match w {
            2 => format!("L{}", quote(wide(&b).as_bytes(), 200)),
            _ => len.filter(|l| *l > n).map_or_else(|| quote(&b, 200), |l| self.bytes_at(c, at, l)),
        })
    }

    fn bytes_at(&self, c: &mut Cpu, at: u64, len: u64) -> String {
        let mut b = vec![0; len.min(MOST) as usize];
        let n = c.peek(at, &mut b);
        b.truncate(n);
        let odd =
            b.len() >= 6 && b.chunks_exact(2).all(|x| x[1] == 0 && (x[0] >= 32 || matches!(x[0], 0 | 9 | 10 | 13)));
        if odd && b[0] != 0 {
            return format!("L{}", quote(wide(&b).trim_end_matches('\0').as_bytes(), 200));
        }
        let b = if b.last() == Some(&0) && b.len() as u64 == len && b.len() > 1 { &b[..b.len() - 1] } else { &b[..] };
        if b.is_empty() {
            "\"\"".into()
        } else {
            data(b, MOST as usize, len)
        }
    }

    fn pointed(&mut self, c: &mut Cpu, name: &str, k: &Kind, at: u64, len: Option<u64>, deep: u32) -> Option<String> {
        let now;
        let k = match k {
            Kind::Later(t) => {
                now = self.kind(t);
                &now
            }
            k => k,
        };
        match k {
            Kind::Text(w) => return self.text_at(c, at, *w, len),
            Kind::Void | Kind::Num(1, _) => return len.filter(|n| *n > 0).map(|n| self.bytes_at(c, at, n)),
            Kind::Struct(s) if s.name.starts_with("SOCKADDR") => return address(c, at),
            _ => {}
        }
        let n = self.size(k).0;
        let mut b = vec![0; n.min(4096) as usize];
        if n == 0 || c.peek(at, &mut b) < b.len() {
            return None;
        }
        self.show(c, name, k, &b, None, deep + 1)
            .or_else(|| matches!(k, Kind::Handle(_) | Kind::Out(_)).then(|| "0".into()))
    }

    pub fn show(&mut self, c: &mut Cpu, name: &str, k: &Kind, b: &[u8], len: Option<u64>, deep: u32) -> Option<String> {
        let v = self.num(b, self.size(k).0);
        Some(match k {
            Kind::Num(n, sign) => {
                let v = if *n < 8 { v & ((1 << (8 * n)) - 1) } else { v };
                let s = pretend_core::cpu::sext(v, *n) as i64;
                if name == "reserved" && v == 0 {
                    return None;
                }
                match () {
                    _ if s == i32::MIN as i64 && self.windows && ["x", "y", "width", "height"].contains(&name) => {
                        "CW_USEDEFAULT".into()
                    }
                    _ if *sign && s < 0 => format!("{s}"),
                    _ if v < 4096 || size_word(name) || *sign && *n < 8 => format!("{v}"),
                    _ => format!("{v:#x}"),
                }
            }
            Kind::Mode => format!("{:#o}", v as u32),
            Kind::Time(_) if (1..1 << 34).contains(&v) => {
                pretend_os::windows::show::date((v + 11_644_473_600) * 10_000_000)
            }
            Kind::Time(_) => (v as i64).to_string(),
            Kind::Real(4) => real(f32::from_bits(v as u32) as f64),
            Kind::Real(_) => real(f64::from_bits(v)),
            Kind::Bool => match v as u32 {
                0 => "false".into(),
                1 => "true".into(),
                v => format!("{v}"),
            },
            Kind::Text(1) => format!("{}", v as i8),
            Kind::Text(_) => format!("{:?}", char::from_u32(v as u16 as u32).unwrap_or('?')),
            Kind::Guid => guid(b)?,
            Kind::Names(l) => l.text(v),
            Kind::Handle(_) if v == 0 => return None,
            Kind::Handle(t) if object(t) => self.thing(c, v),
            Kind::Hstring if v == 0 => "\"\"".into(),
            Kind::Hstring => {
                let n = expr::peek_n(c, v + 4, 4).unwrap_or(0);
                let at = expr::peek_n(c, v + 16, self.word as usize).unwrap_or(0);
                self.text_at(c, at, 2, Some(2 * n)).unwrap_or_else(|| self.place(v))
            }
            Kind::Handle(t) if t.starts_with('H') && !matches!(*t, "HANDLE" | "HKEY") => self.place(v),
            Kind::Handle(_) => self.handle(name, v),
            Kind::Code => match v {
                0 => return None,
                v => self.place(v),
            },
            Kind::Void | Kind::Later(_) => return None,
            Kind::Array(n, k) => match &**k {
                Kind::Num(2, false) | Kind::Text(2) if deep > 0 && b.starts_with(&[0, 0]) => return None,
                Kind::Num(2, false) | Kind::Text(2) => {
                    format!("L{}", quote(wide(b).split('\0').next().unwrap_or("").as_bytes(), 200))
                }
                // what follows the terminator is left over from before
                Kind::Text(1) if b.first() == Some(&0) => return None,
                Kind::Text(1) | Kind::Num(1, _) => {
                    let end = b.iter().position(|x| *x == 0).unwrap_or(b.len());
                    let letters = matches!(**k, Kind::Text(1)) && end > 0 && b[..end].iter().all(|x| *x >= 32);
                    if letters || b[end..].iter().all(|x| *x == 0) {
                        data(&b[..end], 100, end as u64)
                    } else {
                        data(b, 100, b.len() as u64)
                    }
                }
                k => {
                    let one = self.size(k).0 as usize;
                    let l: Vec<String> = b
                        .chunks_exact(one.max(1))
                        .take(8)
                        .map(|b| self.show(c, "", k, b, None, deep + 1).unwrap_or("0".into()))
                        .collect();
                    format!("[{}{}]", l.join(", "), if *n > 8 { ", ..." } else { "" })
                }
            },
            Kind::Struct(s) => match self.structured(c, s, b, deep) {
                t if t.is_empty() => return None,
                t => t,
            },
            Kind::In(_) | Kind::Out(_) if v == 0 => return None,
            Kind::In(k) => {
                let address = ["address", "param", "parameter", "context", "base"].iter().any(|p| name.ends_with(p));
                match (&**k, len) {
                    // the ordinal of a resource or a function
                    (Kind::Text(_), _) if v < 0x10000 => format!("#{v}"),
                    (Kind::Void, None) => self.thing(c, v),
                    (Kind::Void, _) if address => self.thing(c, v),
                    _ => self.pointed(c, name, k, v, len, deep).unwrap_or_else(|| self.place(v)),
                }
            }
            Kind::Out(k) if deep == 0 => match &**k {
                Kind::Num(n, _)
                    if *n >= 4
                        && size_word(name)
                        && !["read", "writ", "return", "result", "need", "requir"].iter().any(|p| name.contains(p)) =>
                {
                    expr::peek_n(c, v, *n as usize).filter(|n| *n > 0 && *n < 1 << 24)?.to_string()
                }
                _ => return None,
            },
            Kind::Out(k) => match &**k {
                Kind::Text(w) => self.text_at(c, v, *w, None).unwrap_or_else(|| self.place(v)),
                _ => self.thing(c, v),
            },
        })
    }

    fn structured(&mut self, c: &mut Cpu, s: &Struct, b: &[u8], deep: u32) -> String {
        let n = |i: usize| expr::num(&b[i..(i + 4).min(b.len())]);
        match s.name {
            "FILETIME" => return pretend_os::windows::show::date(n(0) | n(4) << 32),
            "SYSTEMTIME" => {
                let w = |i: usize| b[2 * i] as u32 | (b[2 * i + 1] as u32) << 8;
                return format!("{}-{:02}-{:02} {:02}:{:02}:{:02}", w(0), w(1), w(3), w(4), w(5), w(6));
            }
            "IN_ADDR" => return format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]),
            "VARIANT" => return self.variant(c, b, deep),
            "DISPPARAMS" => return format!("({})", self.passed(c, b, deep).join(", ")),
            _ => {}
        }
        if deep > 3 {
            return "{...}".into();
        }
        let mut out = vec![];
        for (at, name, k) in &s.fields {
            let size = self.size(k).0;
            let Some(b) = b.get(*at as usize..(at + size) as usize) else { break };
            if b.iter().all(|x| *x == 0) {
                continue;
            }
            if out.len() >= 8 {
                out.push("...".into());
                break;
            }
            if let Some(t) = self.show(c, name, k, b, None, deep + 1) {
                match name.starts_with("Anonymous") && t.starts_with('{') {
                    true => out.push(t[1..t.len() - 1].to_string()),
                    false => out.push(format!("{name}={t}")),
                }
            }
            if s.union && !out.is_empty() {
                break;
            }
        }
        if out.is_empty() {
            String::new()
        } else {
            format!("{{{}}}", out.join(", "))
        }
    }

    fn handle(&self, name: &str, v: u64) -> String {
        let all = if self.word == 8 { v as i64 } else { v as u32 as i32 as i64 };
        match all {
            -1 if name.contains("process") => return "this process".into(),
            -2 if name.contains("thread") => return "this thread".into(),
            -1..0 => return format!("{all}"),
            _ => {}
        }
        match self.names.get(&(v as u32 & !3)).filter(|_| v < 1 << 24 && self.handles.contains_key(&(v as u32 & !3))) {
            Some((_, t)) if !t.is_empty() => format!("{v:#x} {t}"),
            _ => self.place(v),
        }
    }

    pub fn place(&self, v: u64) -> String {
        match self.files.iter().find(|f| f.0 <= v && v < f.1) {
            Some(f) if v == f.0 => f.2.clone(),
            Some(f) => format!("{}+{:#x}", f.2, v - f.0),
            None => format!("{v:#x}"),
        }
    }
}

impl List {
    fn text(&self, v: u64) -> String {
        if let Some(n) = self.names.iter().find(|n| n.0 == v) {
            if v >> 16 != 0x8007 || n.1.starts_with("E_") {
                return n.1.into();
            }
        }
        // an HRESULT that wraps a Win32 error
        if v >> 16 == 0x8007 {
            if let Some(n) = index().types.get("WIN32_ERROR").and_then(|t| {
                t.1.split([' ', ','])
                    .find_map(|x| x.split_once('=').filter(|n| u64::from_str_radix(n.1, 16) == Ok(v & 0xffff)))
            }) {
                return format!("{v:#x} {}", n.0);
            }
        }
        if !self.bits || v == 0 {
            return if v < 10 { v.to_string() } else { format!("{v:#x}") };
        }
        let mut by: Vec<&(u64, &str)> = self.names.iter().filter(|n| n.0 != 0 && n.0 & v == n.0).collect();
        by.sort_by_key(|n| std::cmp::Reverse((n.0.count_ones(), n.0)));
        let (mut left, mut out) = (v, vec![]);
        for (bits, name) in by {
            if left & bits == *bits {
                left &= !bits;
                out.push(name.to_string())
            }
        }
        if left != 0 {
            out.push(format!("{left:#x}"))
        }
        out.join("|")
    }
}

pub fn error_name(v: u32) -> Option<String> {
    if v >> 31 == 0 {
        return None;
    }
    let mut r = Reader::plain(8);
    ["HRESULT", "NTSTATUS"].into_iter().find_map(|t| match r.kind(t) {
        Kind::Names(l) => {
            l.text(v as u64).split(' ').next_back().filter(|n| !n.starts_with("0x")).map(|n| n.to_string())
        }
        _ => None,
    })
}

fn registry(c: &mut Cpu, f: &Function, values: &[u64], i: usize) -> Option<&'static str> {
    if f.args[i].0 != "data" || f.library != "advapi32" || !f.name.starts_with("Reg") {
        return None;
    }
    let at = f.args.iter().position(|a| a.0 == "type")?;
    let kind = if f.args[at].1.starts_with('*') { expr::peek_n(c, values[at], 4)? } else { values[at] };
    match kind {
        1 | 2 | 6 | 7 => Some(if f.name.ends_with('W') { "str16" } else { "str8" }),
        4 => Some("u32"),
        11 => Some("u64"),
        _ => None,
    }
}

fn size_word(n: &str) -> bool {
    let n = n.to_lowercase();
    ["size", "len", "count", "bytes", "number", "pid", "processid", "threadid", "seconds", "width", "height"]
        .iter()
        .any(|p| n.contains(p))
        || n.ends_with("port")
        || n.starts_with("cb")
        || n.starts_with("cch")
}

fn null_matters(name: &str, k: &Kind) -> bool {
    let dull = ["reserved", "preserved", "attributes", "overlapped", "template", "context", "written", "exclude"];
    (matches!(k, Kind::In(_) | Kind::Handle(_) | Kind::Code) || is_buffer(k)) && !dull.iter().any(|d| name.contains(d))
}

fn length_word(n: &str) -> bool {
    ["size", "len", "count", "bytes", "chars"].iter().any(|p| n.contains(p))
        && !["country", "account", "filesize", "messagesize"].iter().any(|p| n.contains(p))
        || n.starts_with("cb")
        || n.starts_with("cch")
}

/// The arguments that state the length of the buffer at `i`: one with its size, and one through which
/// the function returns the number of bytes it wrote. A size belongs to the last buffer before it, or
/// to the next one if that has none of its own. Only two buffers of the same kind side by side share
/// one, as in `memcmp` and `strncpy`.
fn lengths(raw: &[Raw], i: usize) -> (Option<usize>, Option<usize>) {
    let written = matches!(raw[i].1, Kind::Out(_));
    let text = matches!(&raw[i].1, Kind::In(t) if matches!(**t, Kind::Text(_)));
    let shared = raw.get(i + 1).is_some_and(|n| shares(&raw[i].1, &n.1));
    let (mut room, mut given) = (None, None);
    for (k, (name, kind, _)) in raw.iter().enumerate().skip(i + 1).take(3) {
        match kind {
            Kind::Num(..) if room.is_none() && length_word(name) => {
                if text && (k > i + 1 + shared as usize || waits(raw, k)) {
                    break;
                }
                room = Some(k)
            }
            Kind::Out(t)
                if written
                    && given.is_none()
                    && matches!(**t, Kind::Num(4.., _))
                    && (length_word(name) || ["written", "read"].iter().any(|w| name.contains(w))) =>
            {
                given = Some(k)
            }
            t if is_buffer(t) && !(shared && k == i + 1) => break,
            _ => {}
        }
    }
    (room, given)
}

fn is_buffer(k: &Kind) -> bool {
    matches!(k, Kind::In(t) | Kind::Out(t) if matches!(**t, Kind::Void | Kind::Text(_) | Kind::Num(1, _)))
}

fn shares(a: &Kind, b: &Kind) -> bool {
    let of = |k: &Kind| match k {
        Kind::In(t) | Kind::Out(t) => match **t {
            Kind::Text(w) => w as u32 + 1,
            Kind::Void | Kind::Num(1, _) => 1,
            _ => 0,
        },
        _ => 0,
    };
    of(a) > 0 && of(a) == of(b) && matches!(b, Kind::In(_))
}

/// Whether the length at `k` belongs to the buffer behind it, as in `GetFullPathName`.
fn waits(raw: &[Raw], k: usize) -> bool {
    raw.get(k + 1).is_some_and(|n| matches!(n.1, Kind::Out(_)) && is_buffer(&n.1))
        && !raw.iter().skip(k + 2).take(2).any(|n| matches!(n.1, Kind::Num(..)) && length_word(n.0))
}

/// The list with the names of the codes that a function returns itself instead of leaving them to
/// `GetLastError`. It is empty for codes without names.
fn returns_code(f: &Function) -> Option<&'static str> {
    if !matches!(f.back, "u32" | "i32") {
        return None;
    }
    let (n, of) = (&f.name[..], |l: &[&str]| l.iter().any(|w| f.name.contains(w)));
    match f.library {
        "netapi32" | "wlanapi" | "clusapi" | "fwpuclnt" | "dhcpsapi" | "dhcpcsvc" | "mprapi" | "tdh" | "httpapi"
        | "resutils" | "ntdsapi" | "iscsidsc" | "dnsapi" | "winspool" | "davclnt" | "mpr" | "powrprof" | "rasapi32"
        | "virtdisk" | "userenv" => Some("WIN32_ERROR"),
        "iphlpapi" if !n.ends_with("CompartmentId") => Some("WIN32_ERROR"),
        "msi" if !of(&["CreateRecord", "LastErrorRecord"]) => Some("WIN32_ERROR"),
        "advapi32" if !of(&["Length", "RMControl", "GetTraceEnableFlags", "LsaNtStatus"]) => Some("WIN32_ERROR"),
        "winhttp" => Some("WIN32_ERROR"),
        "ws2_32" if n == "WSAStartup" || of(&["AddrInfo", "addrinfo", "NameInfo", "nameinfo"]) => Some("WSA_ERROR"),
        "winmm" | "pdh" | "wldap32" | "winscard" | "tapi32" | "esent" => Some(""),
        _ => None,
    }
}

fn real(v: f64) -> String {
    if v != 0.0 && v.is_finite() && !(1e-5..1e15).contains(&v.abs()) {
        format!("{v:e}")
    } else {
        v.to_string()
    }
}

fn wide(b: &[u8]) -> String {
    let l: Vec<u16> = b.chunks_exact(2).map(|x| u16::from_le_bytes([x[0], x[1]])).collect();
    String::from_utf16_lossy(&l)
}

fn guid(b: &[u8]) -> Option<String> {
    let n = number(b)?;
    if n == 0 {
        return Some("GUID_NULL".into());
    }
    Some(number_name(n).map_or_else(|| format!("{{{}}}", with_lines(n)), |t| t.into()))
}

fn with_lines(n: u128) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
        n >> 96,
        n >> 80 & 0xffff,
        n >> 64 & 0xffff,
        n >> 48 & 0xffff,
        n & 0xffff_ffff_ffff
    )
}

pub fn number_name(n: u128) -> Option<&'static str> {
    let of_windows = || pretend_os::windows::classes::name(&with_lines(n).to_uppercase());
    index().ids.get(&n).or_else(|| faces().ids.get(&n)).copied().or_else(of_windows)
}

fn address(c: &mut Cpu, at: u64) -> Option<String> {
    let mut b = [0; 28];
    let n = c.peek(at, &mut b);
    let port = u16::from_be_bytes([b[2], b[3]]);
    match b[0].max(b[1]) {
        1 => {
            let mut b = [0; 108];
            let n = c.peek(at + 2, &mut b);
            let end = b[..n].iter().position(|x| *x == 0).unwrap_or(n);
            Some(quote(&b[..end], 108))
        }
        2 if n >= 8 => Some(format!("{}.{}.{}.{}:{port}", b[4], b[5], b[6], b[7])),
        10 | 23 if n >= 24 => {
            let a: [u8; 16] = b[8..24].try_into().unwrap();
            Some(format!("[{}]:{port}", std::net::Ipv6Addr::from(a)))
        }
        _ => None,
    }
}

fn short(t: &str) -> String {
    if let Some(f) = t.strip_prefix("File ") {
        return f.into();
    }
    let Some(k) = t.strip_prefix("Key \\REGISTRY\\") else { return t.into() };
    let (root, rest) = k.split_once('\\').map_or((k, ""), |x| x);
    let user = rest.split('\\').next().unwrap_or("");
    let (root, rest) = match root.to_lowercase().as_str() {
        "machine" => ("HKLM", rest),
        "user" if user.starts_with("S-1-5-21-") && !user.ends_with("_Classes") => {
            ("HKCU", rest[user.len()..].trim_start_matches('\\'))
        }
        "user" => ("HKU", rest),
        _ => return k.into(),
    };
    if rest.is_empty() {
        root.into()
    } else {
        format!("{root}\\{rest}")
    }
}

/// Bytes of a character, if the last declared argument is a text.
fn format_width(t: &str) -> Option<u8> {
    match t {
        "&str8" => Some(1),
        "&str16" => Some(2),
        _ => None,
    }
}

pub fn args(name: &str) -> Option<usize> {
    function(name).filter(|f| !f.more).map(|f| f.args.len())
}

pub fn printed(name: &str, args: &[String]) -> Option<usize> {
    let f = function(name).filter(|f| f.more)?;
    let t = args.get(f.args.len() - 1)?.replace("%%", "");
    Some(f.args.len() + t.matches('%').count())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_of_functions() {
        assert_eq!(args("libc.so.6!__strlen_avx2"), Some(1));
        assert_eq!(args("KERNEL32.DLL!GetProcAddress"), Some(2));
        assert_eq!(args("_IO_puts"), Some(1));
        assert_eq!(args("foo"), None);
        assert_eq!(args("ws2_32.dll!connect"), Some(3));
        // functions that take more arguments than declared
        assert_eq!(args("user32.dll!wsprintfW"), None);
        assert!(function("ntoskrnl.exe!DbgPrint").unwrap().more);
        assert!(function("rpcrt4.dll!NdrClientCall2").unwrap().more);
        assert_eq!(printed("libc.so.6!_IO_printf", &["\"%s %d 100%%\"".into()]), Some(3));
    }

    #[test]
    fn sizes_belong_to_their_buffer() {
        let mut r = Reader::plain(8);
        let mut of = |f: &str, arg: &str| {
            let f = function(f).unwrap();
            let raw: Vec<Raw> = f.args.iter().map(|a| (a.0, r.kind(a.1), [0; 8])).collect();
            let i = raw.iter().position(|a| a.0 == arg).unwrap();
            let (room, given) = lengths(&raw, i);
            [room, given].map(|k| k.map_or("", |k| raw[k].0))
        };
        let none = ["", ""];
        assert_eq!(of("GetEnvironmentVariableA", "name"), none);
        assert_eq!(of("GetEnvironmentVariableA", "buffer"), ["size", ""]);
        assert_eq!(of("GetDiskFreeSpaceExA", "directoryname"), none);
        assert_eq!(of("GetVolumeInformationW", "rootpathname"), none);
        assert_eq!(of("GetVolumeInformationW", "filesystemnamebuffer"), ["filesystemnamesize", ""]);
        assert_eq!(of("GetFullPathNameA", "filename"), none);
        assert_eq!(of("SearchPathW", "extension"), none);
        assert_eq!(of("GetPrivateProfileStringA", "default"), none);
        assert_eq!(of("GetPrivateProfileStringA", "returnedstring"), ["size", ""]);
        assert_eq!(of("InternetConnectA", "servername"), none);
        assert_eq!(of("MultiByteToWideChar", "multibytestr"), ["multibytesize", ""]);
        assert_eq!(of("CompareStringW", "string1"), ["count1", ""]);
        assert_eq!(of("ReadFile", "buffer"), ["numberofbytestoread", "numberofbytesread"]);
        assert_eq!(of("RegQueryValueExA", "valuename"), none);
        assert_eq!(of("GetComputerNameA", "buffer"), ["", "size"]);
        assert_eq!(of("libc!strncmp", "a"), ["count", ""]);
        assert_eq!(of("libc!memcpy", "to"), ["size", ""]);
        assert_eq!(of("send", "buf"), ["len", ""]);
    }

    #[test]
    fn what_scanf_fills() {
        assert_eq!(scanned("%u.%u.%*u-%s", false, false), ["u32", "u32", "str8"]);
        assert_eq!(scanned("%5[^],]%% %lx %lf%hhd", false, false), ["str8", "usize", "f64", "u8"]);
        assert_eq!(scanned("%ld %llu %[]a]%f", true, true), ["i32", "u64", "str16", "f32"]);
        assert!(scanned("no conversion", false, false).is_empty() && scanned("%", false, false).is_empty())
    }

    #[test]
    fn functions_that_return_their_error() {
        let code = |f: &str| returns_code(&function(f).unwrap());
        assert_eq!(code("NetGetJoinInformation"), Some("WIN32_ERROR"));
        assert_eq!(code("WSAStartup"), Some("WSA_ERROR"));
        assert_eq!(code("GetAdaptersInfo"), Some("WIN32_ERROR"));
        for own in ["recv", "GetTickCount", "GetLengthSid", "CreateFileA"] {
            assert_eq!(code(own), None, "{own}");
        }
    }

    #[test]
    fn flags_have_names() {
        let mut r = Reader::plain(8);
        let mut text = |t: &'static str, v: u64| match r.kind(t) {
            Kind::Names(l) => l.text(v),
            _ => panic!(),
        };
        assert_eq!(text("GENERIC", 0xc000_0000), "GENERIC_READ|GENERIC_WRITE");
        assert_eq!(text("PAGE_PROTECTION_FLAGS", 0x40), "PAGE_EXECUTE_READWRITE");
        assert_eq!(text("VIRTUAL_ALLOCATION_TYPE", 0x3000), "MEM_RESERVE|MEM_COMMIT");
        assert_eq!(text("HKEY", 0xffff_ffff_8000_0002), "HKEY_LOCAL_MACHINE");
        assert_eq!(text("WIN32_ERROR", 2), "ERROR_FILE_NOT_FOUND");
        assert_eq!(text("NTSTATUS", 0xc000_0034), "STATUS_OBJECT_NAME_NOT_FOUND");
        assert_eq!(text("HRESULT", 0x8007_0002), "0x80070002 ERROR_FILE_NOT_FOUND");
    }

    #[test]
    fn errors_have_names() {
        let name = |v| error_name(v).unwrap_or_default();
        assert_eq!(
            [name(0x8000_ffff), name(0x8007_0490), name(0xc000_0022)],
            ["E_UNEXPECTED", "ERROR_NOT_FOUND", "STATUS_ACCESS_DENIED"]
        );
        assert_eq!([name(0x9713_0000), name(5)], ["", ""]);
    }

    #[test]
    fn structures_as_the_compiler_lays_them_out() {
        for (word, all, name) in [(8, 568, 44), (4, 556, 36)] {
            let mut r = Reader::plain(word);
            let k = r.kind("PROCESSENTRY32W");
            assert_eq!(r.size(&k).0, all);
            assert_eq!(r.field(&k, name), "szExeFile");
            let k = r.kind("STARTUPINFOW");
            assert_eq!(r.size(&k).0, if word == 8 { 104 } else { 68 });
            for (name, wide, small) in [
                ("CONTEXT", 1232, 716),
                ("MEMORY_BASIC_INFORMATION", 48, 28),
                ("SHFILEOPSTRUCTW", 56, 30),
                ("TBBUTTON", 32, 20),
                ("VARIANT_0_0_0", 16, 8),
                ("VARIANT", 24, 16),
            ] {
                let k = r.kind(name);
                assert_eq!(r.size(&k).0, if word == 8 { wide } else { small }, "{name}");
            }
        }
    }
}
