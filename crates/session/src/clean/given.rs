//! Names, types and notes that the user gave: for functions, variables, and values inside of
//! recovered functions.

use super::check::Said;
use super::lift::Lift;
use crate::acts::blob;
use crate::expr;
use crate::names;
use crate::say::{lines, short, some, Reply};
use crate::session::{Res, Session};
use pretend_core::mem::X;
use pretend_image::types::{Proto, Type, Types};
use pretend_image::{decl, Data, Function, Local, Names};
use pretend_ssa::{text, Func, Op, Val, ENTRY};
use pretend_view::Listing;
use serde_json::{json, Value};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::Arc;

const MOST_NAMES: usize = 100_000;
const MOST_NAME: usize = 400;
/// Names of a function that an error lists.
const MOST_SHOWN: usize = 12;

/// A name as it was given. Everything else follows from it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Entry {
    pub at: u64,
    /// The value inside of the function at `at`: `arg0`, `stack-0x20`, or its [`stamp`].
    pub inner: Option<String>,
    pub name: Option<String>,
    pub ty: Option<String>,
    pub note: Option<String>,
    pub size: u64,
    pub code: bool,
}

#[derive(Default)]
pub struct Given {
    entries: Vec<Entry>,
    /// C text with types and declarations.
    types: Vec<String>,
    pub names: Names,
    /// Name and type of values in functions, by the function and the word for the value.
    locals: BTreeMap<u64, BTreeMap<String, (String, Option<Type>)>>,
    /// Counts all changes.
    pub version: u64,
    /// Counts the changes that matter to recovery: types of functions.
    pub meaning: u64,
}

/// What the lookup of names in the rest of the session needs.
pub type Shown = BTreeMap<u64, (u64, String)>;

fn is_name(s: &str) -> bool {
    let first = s.chars().next();
    first.is_some_and(|c| c.is_alphabetic() || "_?@$~".contains(c))
        && s.len() <= MOST_NAME
        && s.chars().all(|c| c.is_alphanumeric() || "_?@$~:<>.,*&()[]-+=!".contains(c))
}

/// `arg0`, `stack-0x20` or `stack+8` for a word that means a value inside of every function. The shown
/// text calls the first argument `a1`, and the places on the stack `stack_20` and `arg_8`.
fn inner_word(s: &str) -> Option<String> {
    let number = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let hex = |s: &&str| u32::from_str_radix(s, 16).is_ok();
    if let Some(n) = s.strip_prefix("stack_").filter(hex) {
        return Some(format!("stack-0x{n}"));
    }
    if let Some(n) = s.strip_prefix("arg_").filter(hex) {
        return Some(format!("stack+0x{n}"));
    }
    if let Some(n) = s.strip_prefix('a').and_then(|n| n.parse::<usize>().ok()?.checked_sub(1)) {
        return Some(format!("arg{n}"));
    }
    let known = s.strip_prefix("arg").is_some_and(number)
        || s.strip_prefix("stack").is_some_and(|n| n.starts_with(['+', '-']) && expr::number(&n[1..]).is_some());
    known.then(|| s.to_string())
}

fn slot(s: &str) -> Option<i64> {
    let n = s.strip_prefix("stack")?;
    let k = expr::number(n.get(1..)?)? as i64;
    Some(if n.starts_with('-') { -k } else { k })
}

impl Given {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.types.is_empty()
    }

    fn setup(&mut self, bits: u32, windows: bool) {
        if self.names.types.pointer == 0 || self.is_empty() {
            self.names.types = Types::new(bits as u8 / 8, windows)
        }
    }

    pub fn shown(&self) -> Shown {
        let functions = self.names.functions.iter().map(|(a, f)| (*a, (f.size as u64, f.name.clone())));
        let size = |d: &Data| d.ty.as_ref().and_then(|t| self.names.types.size(t)).unwrap_or(1) as u64;
        let data = self.names.data.iter().map(|(a, d)| (*a, (size(d), d.name.clone())));
        functions.chain(data).filter(|x| !x.1 .1.is_empty()).collect()
    }

    fn holder(&self, name: &str) -> Option<u64> {
        let f = self.names.functions.iter().find(|x| x.1.name == name).map(|x| *x.0);
        f.or_else(|| self.names.data.iter().find(|x| x.1.name == name).map(|x| *x.0))
    }

    /// Reads types and declarations. A declaration of a named function gives it its type.
    fn declare(&mut self, text: &str) -> Res<(usize, usize)> {
        let before = self.names.types.all.len();
        let list = decl::read(text, &mut self.names.types)?;
        let mut used = 0;
        for (name, ty) in list {
            let Some(at) = self.holder(&name) else { continue };
            match (&ty, self.names.functions.get_mut(&at)) {
                (Type::Function(p), Some(f)) => {
                    f.proto = Some((**p).clone());
                    used += 1
                }
                (Type::Function(_), None) | (_, Some(_)) => {}
                _ => {
                    if let Some(d) = self.names.data.get_mut(&at) {
                        d.ty = Some(ty);
                        used += 1
                    }
                }
            }
        }
        self.types.push(text.into());
        self.version += 1;
        // a type that is defined in another way than before changes the functions that use it
        self.meaning += 1;
        Ok((self.names.types.all.len() - before.min(self.names.types.all.len()), used))
    }

    /// A type from a declaration with or without a name.
    fn read_type(&mut self, text: &str) -> Res<Type> {
        let t = text.trim().trim_end_matches(';');
        let named = decl::read(&format!("{t};"), &mut self.names.types).ok().and_then(|l| l.into_iter().next());
        if let Some((_, t)) = named {
            return Ok(t);
        }
        // `int (char *)` and `char *` have no name yet
        let with = match t.find('(') {
            Some(i) => format!("{} it{};", &t[..i], &t[i..]),
            None => match t.find('[') {
                Some(i) => format!("{} it{};", &t[..i], &t[i..]),
                None => format!("{t} it;"),
            },
        };
        let l =
            decl::read(&with, &mut self.names.types).map_err(|e| format!("{} is no C declaration: {e}", short(t)))?;
        l.into_iter().next().map(|x| x.1).ok_or_else(|| format!("{} is no C declaration", short(t)))
    }

    /// The type of a function as the code shows it, in the form that `name` takes. An example if it is none of C.
    pub(super) fn type_shown(&self, code: &str) -> String {
        let head = code.lines().find_map(|l| l.trim().strip_suffix(" {")).filter(|l| !l.contains("/*"));
        let ty = head.and_then(|l| l.split_once('(')).map(|(name, args)| {
            let end = name.rfind([' ', '*']).map_or(0, |i| i + 1);
            format!("{} ({args}", name[..end].trim_end())
        });
        let mut own = Given::default();
        own.names.types = self.names.types.clone();
        ty.filter(|t| matches!(own.read_type(t), Ok(Type::Function(_)))).unwrap_or("int (char *)".into())
    }

    fn add(&mut self, e: Entry) -> Res<()> {
        if self.entries.len() >= MOST_NAMES {
            return Err(format!("the limit of {MOST_NAMES} names is reached"));
        }
        if let Some(n) = &e.name {
            if !is_name(n) {
                return Err(format!("{} cannot be a name", short(n)));
            }
            if e.inner.is_none() {
                if let Some(at) = self.holder(n).filter(|a| *a != e.at) {
                    return Err(format!("{n} is already the name of {at:#x}"));
                }
            }
        }
        let ty = e.ty.as_deref().map(|t| self.read_type(t)).transpose()?;
        match (&e.inner, e.code) {
            (Some(k), _) => {
                let old = self.locals.get(&e.at).and_then(|l| l.get(k)).is_some_and(|l| !l.0.is_empty());
                if !(old || k.starts_with("arg") || e.name.is_some()) {
                    return Err("only arguments can have a type without a name".into());
                }
                let l = self.locals.entry(e.at).or_default().entry(k.clone()).or_default();
                e.name.iter().for_each(|n| l.0 = n.clone());
                l.1 = ty.or(l.1.take())
            }
            (None, true) => {
                let f = self.names.functions.entry(e.at).or_default();
                match ty {
                    Some(Type::Function(p)) => {
                        f.proto = Some(*p);
                        self.meaning += 1
                    }
                    Some(_) => {
                        return Err(format!("there is code at {:#x}, its type is one of a function: int(char *)", e.at))
                    }
                    None => {}
                }
                e.name.iter().for_each(|n| f.name = n.clone());
                e.note.iter().for_each(|n| f.note = n.clone());
                (f.size, f.origin) = (e.size.min(u32::MAX as u64) as u32, "given".into())
            }
            (None, false) => {
                let d = self.names.data.entry(e.at).or_default();
                d.ty = ty.or(d.ty.take());
                e.name.iter().for_each(|n| d.name = n.clone());
                e.note.iter().for_each(|n| d.note = n.clone())
            }
        }
        match self.entries.iter_mut().find(|x| x.at == e.at && x.inner == e.inner) {
            Some(x) => {
                x.name = e.name.or(x.name.take());
                x.ty = e.ty.or(x.ty.take());
                x.note = e.note.or(x.note.take())
            }
            None => self.entries.push(e),
        }
        self.version += 1;
        Ok(())
    }

    fn forget(&mut self, at: u64, inner: Option<&str>) -> bool {
        let n = self.entries.len();
        self.entries.retain(|e| e.at != at || inner.is_some() && e.inner.as_deref() != inner);
        match inner {
            Some(k) => drop(self.locals.get_mut(&at).map(|l| l.remove(k))),
            None => {
                self.meaning += self.names.functions.remove(&at).is_some_and(|f| f.proto.is_some()) as u64;
                self.names.data.remove(&at);
                self.locals.remove(&at);
            }
        }
        self.version += 1;
        self.entries.len() < n
    }

    /// Puts the names of values into a function.
    pub fn label(&self, f: &mut Func) {
        for (k, (name, _)) in self.locals.get(&f.at).into_iter().flatten() {
            if let Some(v) = value_of(f, k).filter(|_| !name.is_empty()) {
                f.names.insert(v, name.clone());
            }
        }
    }

    /// Adds what is known about the inside of a function: names and types of its values. Those of
    /// arguments are part of its type as well.
    pub fn fill(&self, at: u64, f: &mut Function) {
        for (k, (name, ty)) in self.locals.get(&at).into_iter().flatten() {
            let param: Option<u32> = k.strip_prefix("arg").and_then(|n| n.parse().ok());
            let own = f.proto.as_mut().zip(param).and_then(|(p, i)| p.params.get_mut(i as usize));
            if let Some(p) = own {
                (!name.is_empty()).then(|| p.0 = name.clone());
                ty.iter().for_each(|t| p.1 = t.clone())
            }
            if let Some(ty) = ty {
                f.locals.push(Local { name: name.clone(), ty: ty.clone(), param, places: vec![] })
            }
        }
    }

    pub fn write(&self) -> Value {
        let list = self.entries.iter().map(|e| {
            json!({"at": e.at, "inner": e.inner, "name": e.name, "type": e.ty, "note": e.note, "size": e.size, "code": e.code})
        });
        json!({"entries": list.collect::<Vec<_>>(), "types": self.types})
    }

    pub fn read(v: &Value, bits: u32, windows: bool) -> Given {
        let mut g = Given::default();
        g.setup(bits, windows);
        for t in v["types"].as_array().into_iter().flatten().filter_map(|t| t.as_str()) {
            g.declare(t).ok();
        }
        for e in v["entries"].as_array().into_iter().flatten() {
            let s = |k: &str| e[k].as_str().map(String::from);
            let e = Entry {
                at: e["at"].as_u64().unwrap_or(0),
                inner: s("inner"),
                name: s("name"),
                ty: s("type"),
                note: s("note"),
                size: e["size"].as_u64().unwrap_or(0),
                code: e["code"] == true,
            };
            g.add(e).ok();
        }
        g
    }
}

/// What a value is, without the numbers of others: its operation, its type, the instruction it comes
/// from, and how many like it are before it.
fn stamp(f: &Func, v: Val) -> String {
    let like = |v: Val| {
        let i = f.inst(v);
        let op = match i.op {
            Op::Call(_) => "call".into(),
            Op::Native(_) => "native".into(),
            op => format!("{op:?}"),
        };
        format!("{op} {} {:#x}", text::name_of(i.ty), i.from)
    };
    let (own, mut n, mut found) = (like(v), 0, false);
    super::each(f, |x| {
        found |= x == v;
        n += (!found && like(x) == own) as u32
    });
    format!("{own} {n}")
}

fn found_again(f: &Func, s: &str) -> Option<Val> {
    let mut all = vec![];
    super::each(f, |v| all.push(v));
    let from: u64 = s.rsplit(' ').nth(1).and_then(expr::number)?;
    all.into_iter().filter(|v| f.inst(*v).from == from).find(|v| stamp(f, *v) == s)
}

/// The value that a word such as `arg0` or a stamp means in a function.
fn value_of(f: &Func, k: &str) -> Option<Val> {
    if let Some(n) = k.strip_prefix("arg") {
        return f.block(ENTRY).params.get(n.parse::<usize>().ok()?).copied();
    }
    if let Some(s) = slot(k) {
        let mut found = None;
        super::each(f, |v| {
            if f.op(v) == Op::Stack(s) {
                found = found.or(Some(v))
            }
        });
        return found;
    }
    found_again(f, k)
}

/// The word that means a value also when the numbers have changed.
fn word_of(f: &Func, v: Val) -> String {
    let param = f.block(ENTRY).params.iter().position(|p| *p == v);
    match (param, f.op(v)) {
        (Some(i), _) => format!("arg{i}"),
        (_, Op::Stack(n)) if n < 0 => format!("stack-{:#x}", n.unsigned_abs()),
        (_, Op::Stack(n)) => format!("stack+{n:#x}"),
        _ => stamp(f, v),
    }
}

/// The names of a text, each with a value that has it.
pub fn meanings(l: &Listing) -> Vec<(String, Val)> {
    l.names.iter().filter_map(|v| Some((v.name.clone(), *v.values.first()?))).collect()
}

/// `0x401000 check int check(char *key)  # note`
fn one_line(l: &str) -> Option<(String, String, Option<String>, Option<String>)> {
    let (l, note) = match l.split_once(" #").or_else(|| l.strip_prefix('#').map(|_| ("", ""))) {
        Some((l, n)) => (l, Some(n.trim().to_string()).filter(|n| !n.is_empty())),
        None => (l, None),
    };
    let mut w = l.trim().splitn(3, char::is_whitespace);
    let (at, name) = (w.next().filter(|w| !w.is_empty())?, w.next()?.trim());
    let ty = w.next().map(|t| t.trim().to_string()).filter(|t| !t.is_empty());
    Some((at.into(), name.into(), ty, note))
}

impl Session {
    /// Lets the other commands see the names that were given.
    pub(crate) fn show_given(&mut self) {
        self.names.given = Arc::new(self.clean.given.shown());
        self.clean.given.version += 1
    }

    /// An address, also one of the file if the program was moved.
    pub(super) fn addr_here(&mut self, s: &str) -> Res<u64> {
        let at = self.addr(s)?;
        if self.m.cpu.mem.prot(at).is_some() {
            return Ok(at);
        }
        let mods = names::modules(&self.m);
        let own: Vec<_> = mods.iter().zip(names::came_along(&mods)).filter(|x| x.1).map(|x| x.0.clone()).collect();
        Ok(names::in_memory(&mut self.m, &own, at).unwrap_or(at))
    }

    fn entry(&mut self, target: &str) -> Res<Entry> {
        let parts = target.rsplit_once('.').filter(|x| !x.0.is_empty());
        let mut inner = None;
        if let Some((f, w, at)) = parts.and_then(|(f, w)| Some((f, w, self.addr_here(f).ok()?))) {
            inner = match self.inner(at, w) {
                Ok(k) => Some((f, k)),
                Err(_) if self.addr(target).is_ok() => None,
                Err(e) => return Err(e),
            }
        }
        let (place, inner) = inner.map_or((target, None), |x| (x.0, Some(x.1)));
        let at = self.addr_here(place)?;
        let code = self.m.cpu.mem.prot(at).is_some_and(|p| p & X != 0);
        if inner.is_some() && !code {
            return Err(format!("there is no function at {place}"));
        }
        let mut size = 0;
        if code {
            let (from, to) = self.function_around(at);
            size = if from == at { to.saturating_sub(from) } else { 0 }
        }
        Ok(Entry { at, inner, code, size, ..Entry::default() })
    }

    /// The word for the value that a name in the text of a function means. The text that was shown last
    /// decides, as the numbers in the next one can be others.
    fn inner(&mut self, at: u64, w: &str) -> Res<String> {
        let given = self.clean.given.locals.get(&at).and_then(|l| l.iter().find(|x| x.1 .0 == w));
        if let Some((k, _)) = given {
            return Ok(k.clone());
        }
        let shown = match (self.clean.shown.get(&at), self.clean.lifts.get(&at).cloned()) {
            (Some(s), _) => s.clone(),
            (_, Some(l)) => {
                let names = self.listing(&l, false).ok().map(|t| meanings(&t));
                (l.f.clone(), names)
            }
            _ => {
                let first = || format!("{w} is no argument. pretend lift {} {at:#x} shows the names inside", self.id);
                return inner_word(w).ok_or_else(first);
            }
        };
        let (f, names) = shown;
        let v = match &names {
            Some(n) => n.iter().find(|x| x.0 == w).map(|x| x.1),
            None => {
                let n = w.strip_prefix('v').and_then(|n| n.parse().ok());
                n.filter(|n| (*n as usize) < f.insts.len()).map(Val)
            }
        };
        let v = v.or_else(|| value_of(&f, &inner_word(w)?));
        v.map(|v| word_of(&f, v)).ok_or_else(|| {
            let all: Vec<&str> = names.iter().flatten().take(MOST_SHOWN).map(|x| &x.0[..]).collect();
            let known = if all.is_empty() { String::new() } else { format!(", its names are {}", all.join(", ")) };
            format!("the function at {at:#x} has no {}{known}", short(w))
        })
    }

    pub fn cmd_name(&mut self, a: &Value) -> Res<Reply> {
        let back = self.here_now();
        self.goto(self.cur)?;
        let bits = self.names.bits(&mut self.m);
        self.clean.given.setup(bits.max(32), matches!(self.m.sys.os, pretend_os::Os::Windows(_)));
        let r = self.name_things(a);
        self.show_given();
        self.goto(back)?;
        r
    }

    fn name_things(&mut self, a: &Value) -> Res<Reply> {
        let mut told = vec![];
        if let Some(b) = blob(&a["types"]) {
            let (new, used) = self.clean.given.declare(&String::from_utf8_lossy(&b))?;
            told.push(format!(
                "{}, {} for functions and variables with a name",
                some(new as u64, "type"),
                some(used as u64, "declaration")
            ));
        }
        if let Some(b) = blob(&a["from"]) {
            return self.name_many(&String::from_utf8_lossy(&b), told, lines(a));
        }
        let Some(target) = a["target"].as_str() else {
            return Ok(if told.is_empty() { self.given_names(lines(a)) } else { Reply::new(told.join("\n")) });
        };
        if a["forget"] == true {
            let e = self.entry(target)?;
            return match self.clean.given.forget(e.at, e.inner.as_deref()) {
                true => Ok(Reply::new(format!("{target} has no given name any more"))),
                false => Err(format!("{target} had no given name")),
            };
        }
        let text = |k: &str| a[k].as_str().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let (name, ty, note) = (text("name"), text("type"), text("note"));
        if name.is_none() && ty.is_none() && note.is_none() {
            return Err(format!("{target} needs a name, --type or --note: pretend name {} {target} NAME", self.id));
        }
        let e = Entry { name, ty, note, ..self.entry(target)? };
        self.clean.given.add(e.clone())?;
        let mut r = Reply::new(self.said(&e));
        r.lines.extend(told);
        if e.code {
            r.next(format!("pretend lift {} {:#x}", self.id, e.at));
        }
        r.put("at", e.at).put("name", self.name_at(e.at));
        Ok(r)
    }

    fn name_at(&self, at: u64) -> String {
        let n = &self.clean.given.names;
        let f = n.functions.get(&at).map(|f| f.name.clone());
        f.or_else(|| n.data.get(&at).map(|d| d.name.clone())).unwrap_or_default()
    }

    fn said(&self, e: &Entry) -> String {
        let g = &self.clean.given;
        if let Some(k) = &e.inner {
            let l = g.locals.get(&e.at).and_then(|l| l.get(k));
            let name = l.map_or("", |l| &l.0[..]);
            let ty = l.and_then(|l| l.1.as_ref()).map(|t| format!("   {}", decl::variable(name, t)));
            let k = match k.starts_with("arg") || k.starts_with("stack") {
                true => format!(".{k}"),
                false => format!(", the value from {},", k.rsplit(' ').nth(1).unwrap_or("?")),
            };
            let old = g.entries.iter().find(|x| x.at == e.at && x.inner == e.inner);
            let note = old.and_then(|x| x.note.as_ref()).map(|n| format!("   # {n}"));
            return format!("{:#x}{k} is {name}{}{}", e.at, ty.unwrap_or_default(), note.unwrap_or_default());
        }
        let name = self.name_at(e.at);
        let (what, ty, note) = match (g.names.functions.get(&e.at), g.names.data.get(&e.at)) {
            (Some(f), _) => {
                ("function", f.proto.as_ref().map(|p| decl::function_for(&name, p, g.names.types.windows)), &f.note)
            }
            (_, Some(d)) => ("variable", d.ty.as_ref().map(|t| decl::variable(&name, t)), &d.note),
            _ => return format!("{:#x} has no name", e.at),
        };
        let ty = ty.map_or(String::new(), |t| format!("   {t}"));
        let note = if note.is_empty() { String::new() } else { format!("   # {note}") };
        let name = if name.is_empty() { "no name" } else { &name[..] };
        format!("{:#x} {name}   {what}{ty}{note}", e.at)
    }

    fn name_many(&mut self, text: &str, told: Vec<String>, max: usize) -> Res<Reply> {
        let (mut good, mut bad) = (0, vec![]);
        for (i, l) in text.lines().enumerate() {
            if l.trim().is_empty() || l.trim_start().starts_with(['#', ';']) || l.trim_start().starts_with("//") {
                continue;
            }
            let one = |s: &mut Session| -> Res<()> {
                let (at, name, ty, note) = one_line(l).ok_or("a line needs an address and a name")?;
                let e = Entry { name: Some(name), ty, note, ..s.entry(&at)? };
                s.clean.given.add(e)
            };
            match one(self) {
                Ok(()) => good += 1,
                Err(e) => bad.push(format!("line {}: {e}", i + 1)),
            }
            self.brake.check()?
        }
        let mut r = Reply::new(format!(
            "{} given{}",
            some(good, "name"),
            match bad.len() {
                0 => String::new(),
                n => format!(", {} left out", some(n as u64, "line")),
            }
        ));
        r.lines.extend(told);
        r.lines.extend(bad);
        r.cut(max, "--lines 200 shows more");
        r.put("given", good);
        r.next(format!("pretend name {}", self.id));
        Ok(r)
    }

    fn given_names(&mut self, max: usize) -> Reply {
        let g = &self.clean.given;
        let mut r = Reply::new(match g.entries.len() {
            0 => format!("no names were given yet. pretend name {} 0x401000 check_key gives one", self.id),
            n => format!("{} given", some(n as u64, "name")),
        });
        let mut list = g.entries.clone();
        list.sort_by(|a, b| (a.at, &a.inner).cmp(&(b.at, &b.inner)));
        let rows: Vec<String> = list.iter().map(|e| self.said(e)).collect();
        r.lines.extend(rows);
        if !self.clean.given.types.is_empty() {
            let n = self.clean.given.names.types.all.len() as u64;
            r.line(some(n, "type"));
        }
        r.cut(max, "--lines 200 shows more");
        r.put(
            "names",
            list.iter()
                .map(|e| json!({"at": e.at, "inner": e.inner, "name": e.name, "type": e.ty, "note": e.note}))
                .collect::<Vec<_>>(),
        );
        if !list.is_empty() {
            r.next(format!("pretend clean {} --only-names --save names.py", self.id));
        }
        r
    }

    /// Conventions of functions whose type was given.
    pub(super) fn given_abis(&self, bits: u32, windows: bool) -> (BTreeMap<u64, pretend_ssa::Abi>, Vec<u64>) {
        let g = &self.clean.given.names;
        let of = |p: &Proto| super::abi::declared(p, &g.types, bits, windows);
        let abis = g.functions.iter().filter_map(|(a, f)| Some((*a, of(f.proto.as_ref()?)?))).collect();
        let ends = g.functions.iter().filter(|x| x.1.proto.as_ref().is_some_and(|p| !p.returns)).map(|x| *x.0);
        (abis, ends.collect())
    }

    /// What the type of the user says about the result of a function.
    pub(super) fn promised(&self, at: u64) -> Option<Said> {
        let g = &self.clean.given.names;
        let f = g.functions.get(&at)?;
        let proto = f.proto.clone()?;
        let signed = matches!(g.types.plain(&proto.ret), Type::Char | Type::Int { signed: true, .. });
        Some(Said { name: f.name.clone(), proto, signed, used: Cell::new(None) })
    }

    /// All names that a reader of a recovered function needs, at the addresses in memory.
    pub(super) fn names_around(&mut self, l: &Lift) -> Names {
        let mut n = self.clean.given.names.clone();
        if n.types.pointer == 0 {
            n.types = Types::new(l.scene.bits as u8 / 8, l.scene.windows)
        }
        let mut add = |at: u64, name: String, proto: Option<Proto>| {
            let f = n.functions.entry(at).or_insert_with(|| Function { origin: "found".into(), ..Function::default() });
            if f.name.is_empty() {
                f.name = name
            }
            f.proto = f.proto.take().or(proto)
        };
        for c in &l.f.calls {
            let at = match c.to {
                pretend_ssa::To::Code(a) => a,
                pretend_ssa::To::Import(a) => {
                    if let Some((_, name)) = l.scene.import_name(a) {
                        add(a, name, None)
                    }
                    continue;
                }
                _ => continue,
            };
            let name = self.own_name(&l.scene, at);
            name.into_iter().for_each(|n| add(at, n, None))
        }
        let own = self.own_name(&l.scene, l.at);
        add(l.at, own.unwrap_or_else(|| format!("sub_{:x}", l.scene.in_file(l.at))), None);
        n.functions.get_mut(&l.at).into_iter().for_each(|f| self.clean.given.fill(l.at, f));
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(at: u64, name: &str, ty: Option<&str>, code: bool) -> Entry {
        Entry { at, name: Some(name.into()), ty: ty.map(String::from), code, size: 16, ..Entry::default() }
    }

    #[test]
    fn names_survive_a_saved_session() {
        let mut g = Given::default();
        g.setup(64, true);
        g.declare("struct key { int a; char *b; };").unwrap();
        g.add(entry(0x1000, "check", Some("int (struct key *k)"), true)).unwrap();
        g.add(entry(0x2000, "table", Some("int [4]"), false)).unwrap();
        g.add(Entry { inner: Some("arg1".into()), ..entry(0x1000, "key", None, true) }).unwrap();
        assert!(g.add(entry(0x3000, "check", None, true)).is_err());
        assert!(g.add(entry(0x3000, "1x", None, true)).is_err());
        let h = Given::read(&g.write(), 64, true);
        assert_eq!((h.names.clone(), h.entries.clone()), (g.names.clone(), g.entries.clone()));
        assert_eq!(h.shown()[&0x2000], (16, "table".to_string()));
        assert!(h.names.functions[&0x1000].proto.is_some());
    }

    #[test]
    fn the_platform_is_known_before_a_name_is_given() {
        let (_e, mut s, scene) = crate::clean::check::tests::ended();
        let mut l = (*s.lifted(&scene, 0x401010).unwrap()).clone();
        assert_eq!(s.names_around(&l).types, Types::new(8, false));
        let mut other = (*scene).clone();
        other.windows = true;
        l.scene = Arc::new(other);
        assert_eq!(s.names_around(&l).types, Types::new(8, true))
    }

    #[test]
    fn a_type_that_is_defined_again_matters_to_recovery() {
        let mut g = Given::default();
        g.setup(64, false);
        g.declare("typedef int number;").unwrap();
        g.add(entry(0x1000, "check", Some("int (number a)"), true)).unwrap();
        let (before, was) = (g.meaning, super::super::abi::declared(proto(&g), &g.names.types, 64, false));
        g.declare("typedef double number;").unwrap();
        assert_ne!(super::super::abi::declared(proto(&g), &g.names.types, 64, false), was);
        assert!(g.meaning > before)
    }

    fn proto(g: &Given) -> &Proto {
        g.names.functions[&0x1000].proto.as_ref().unwrap()
    }

    #[test]
    fn the_type_that_is_proposed_is_the_one_shown() {
        let mut g = Given::default();
        g.setup(64, true);
        for (code, ty) in [
            (
                "// a note\nextern u8 g_1000[];\nu32 sub_1000(u32 a1, u8 *a2) {\n    return a1;\n}",
                "u32 (u32 a1, u8 *a2)",
            ),
            ("  u8 *text(void) {\n  }", "u8 * (void)"),
            ("u64 main(u64 a1 /*r9*/, double a2 /*xmm0*/) {\n}", "int (char *)"),
            ("int Shop::price(int) const(u64 a1) {\n}", "int (char *)"),
            ("{u64 v1, u64 v2} sub_1000(u64 a1) {\n}", "int (char *)"),
            ("1000  mov eax,1", "int (char *)"),
        ] {
            assert_eq!(g.type_shown(code), ty, "{code}")
        }
    }

    #[test]
    fn lines_have_an_address_a_name_a_type_and_a_note() {
        let l = one_line("0x401000 check int check(char *)  # looks at the key").unwrap();
        assert_eq!((&l.0[..], &l.1[..]), ("0x401000", "check"));
        assert_eq!((l.2.as_deref(), l.3.as_deref()), (Some("int check(char *)"), Some("looks at the key")));
        assert!(one_line("0x401000").is_none());
        for (shown, word) in [
            ("arg1", "arg1"),
            ("stack-8", "stack-8"),
            ("a2", "arg1"),
            ("stack_20", "stack-0x20"),
            ("arg_28", "stack+0x28"),
        ] {
            assert_eq!(inner_word(shown).as_deref(), Some(word));
        }
        assert!(["args", "value", "a0", "a", "stack_", "v12"].iter().all(|w| inner_word(w).is_none()));
    }
}
