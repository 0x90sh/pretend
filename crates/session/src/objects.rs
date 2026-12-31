//! COM objects in the calls of a program. Which object is which is learned from the calls
//! themselves, since a caller names the interface it wants.

use crate::expr;
use crate::known::{fields, number_name, Call, Function, Reader};
use pretend_core::Cpu;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

pub struct Face {
    id: u128,
    base: &'static str,
    methods: &'static str,
}

#[derive(Default)]
pub struct Faces {
    all: HashMap<&'static str, Face>,
    pub ids: HashMap<u128, &'static str>,
    pub types: HashMap<&'static str, (&'static str, &'static str)>,
}

pub fn faces() -> &'static Faces {
    static F: OnceLock<Faces> = OnceLock::new();
    F.get_or_init(|| {
        let mut x = Faces::default();
        for l in include_str!("com.txt").split("\nI ").skip(1) {
            let (head, rest) = l.split_once('\n').unwrap_or((l, ""));
            let mut w = head.split(' ');
            let (Some(name), Some(id)) = (w.next(), w.next().and_then(|n| u128::from_str_radix(n, 16).ok())) else {
                continue;
            };
            x.ids.insert(id, name.split('@').next().unwrap());
            x.all.insert(name, Face { id, base: w.next().unwrap_or("-"), methods: rest });
            for l in rest.lines().filter(|l| !l.starts_with(' ')) {
                let mut w = l.splitn(3, ' ');
                if let (Some(kind), Some(name), Some(more)) = (w.next(), w.next(), w.next()) {
                    x.types.insert(name, (kind, more));
                }
            }
        }
        x
    })
}

pub fn object(t: &str) -> bool {
    t == "object" || t.starts_with(['I', '_']) && faces().all.contains_key(t)
}

pub fn number(b: &[u8]) -> Option<u128> {
    let b: &[u8; 16] = b.try_into().ok()?;
    let (x, y, z) = (
        u32::from_le_bytes(b[..4].try_into().unwrap()),
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
    );
    Some(
        (x as u128) << 96
            | (y as u128) << 80
            | (z as u128) << 64
            | u64::from_be_bytes(b[8..].try_into().unwrap()) as u128,
    )
}

fn number_at(c: &mut Cpu, at: u64) -> Option<u128> {
    let mut b = [0; 16];
    (at > 0xffff && c.peek(at, &mut b) == 16).then(|| number(&b)).flatten()
}

pub fn with_names(t: &str) -> std::borrow::Cow<'_, str> {
    let mut out = String::new();
    let mut rest = t;
    while let Some(i) = rest.find("function ") {
        let named = (|| {
            let (op, tail) = rest[i + 9..].split_once(" of {")?;
            let (id, tail) = tail.split_once('}')?;
            let name = crate::known::number_name(u128::from_str_radix(&id.replace('-', ""), 16).ok()?)?;
            let method = methods(name)
                .get(op.parse::<usize>().ok()?)
                .and_then(|m| m.split(' ').next())
                .map_or(format!("function {op}"), |m| m.into());
            Some((format!("{name}.{method}"), tail))
        })();
        let Some((name, tail)) = named else {
            out += &rest[..i + 9];
            rest = &rest[i + 9..];
            continue;
        };
        out += &rest[..i];
        out += &name;
        rest = tail
    }
    if out.is_empty() {
        t.into()
    } else {
        (out + rest).into()
    }
}

fn methods(name: &str) -> Vec<&'static str> {
    let Some(f) = faces().all.get(name) else { return vec![] };
    let mut v = methods(f.base);
    v.extend(f.methods.lines().take_while(|l| l.starts_with(' ')).map(|l| &l[1..]));
    v
}

fn goes_on(name: &str, from: &str) -> bool {
    let mut at = name;
    while let Some(f) = faces().all.get(at) {
        if f.base == from {
            return true;
        }
        at = f.base
    }
    false
}

#[derive(Default)]
pub struct Objects {
    tables: HashMap<u64, u128>,
    methods: HashMap<u128, Arc<Vec<Arc<Function>>>>,
    classes: HashMap<u64, String>,
    members: HashMap<(u64, u32), String>,
    pub script: bool,
}

const UNKNOWN: u128 = 0x0000_0000_0000_0000_c000_0000_0000_0046;
const DISPATCH: u128 = 0x0002_0400_0000_0000_c000_0000_0000_0046;

impl Objects {
    pub fn any(&self) -> bool {
        !self.tables.is_empty() || !self.classes.is_empty() || !self.members.is_empty()
    }

    fn methods(&mut self, id: u128) -> Arc<Vec<Arc<Function>>> {
        let make = || {
            let name = number_name(id).map_or_else(|| format!("{{{id:032x}}}"), |n| n.into());
            let mut lines = methods(&name);
            if lines.is_empty() {
                lines = methods("IUnknown")
            }
            let all = lines.iter().map(|l| {
                let mut w = l.splitn(3, ' ');
                let (method, back, args) = (w.next().unwrap_or(""), w.next().unwrap_or("void"), w.next().unwrap_or(""));
                let args = std::iter::once(("this", "object")).chain(fields(args)).collect();
                Arc::new(Function { name: format!("{name}.{method}"), library: "com", back, args, more: false })
            });
            Arc::new(all.collect())
        };
        self.methods.entry(id).or_insert_with(make).clone()
    }

    fn learn(&mut self, table: u64, id: u128) {
        let old = self.tables.get(&table).copied();
        let name = |n: u128| number_name(n).unwrap_or("");
        // an object often implements several interfaces, the one with the most methods says the most
        if old.is_none_or(|o| !goes_on(name(o), name(id)) && (id != UNKNOWN || o == UNKNOWN)) {
            self.tables.insert(table, id);
        }
    }
}

impl Function {
    pub fn gives_objects(&self) -> bool {
        self.library == "com" && self.args.len() > 1
            || self.args.iter().any(|a| a.1 == "**void" || a.1.strip_prefix('*').is_some_and(object))
    }
}

impl Reader {
    fn word_at(&self, c: &mut Cpu, at: u64) -> Option<u64> {
        if at > 0xffff {
            expr::peek_n(c, at, self.word as usize)
        } else {
            None
        }
    }

    pub fn method(&mut self, c: &mut Cpu) -> Option<Arc<Function>> {
        if !self.windows {
            return None;
        }
        let pc = c.regs.at();
        let this = expr::arg_in(c, true, (0, 0), 0)?;
        let table = self.word_at(c, this)?;
        let w = self.word as u64;
        let Some(id) = self.objects.tables.get(&table).copied() else {
            let first = self.word_at(c, table)? == pc;
            if self.objects.script && self.word_at(c, table + 4 * w) == Some(pc) {
                let name = expr::arg_in(c, true, (0, 0), 1).and_then(|a| self.letters(c, a));
                if name.is_some_and(|n| n.len() > 1 && n.chars().all(char::is_alphanumeric))
                    && matches!(expr::arg_in(c, true, (0, 0), 2)? as u32, 1..=3)
                {
                    return self.objects.methods(faces().all["IActiveScriptSite"].id).get(4).cloned();
                }
            }
            let asked = first.then(|| expr::arg_in(c, true, (0, 0), 1)).flatten().and_then(|a| number_at(c, a));
            return asked.filter(|n| number_name(*n).is_some()).map(|_| self.objects.methods(UNKNOWN)[0].clone());
        };
        let all = self.objects.methods(id);
        let same: Vec<usize> = (0..all.len()).filter(|i| self.word_at(c, table + *i as u64 * w) == Some(pc)).collect();
        // identical methods can share their code, the call site tells them apart
        let place = match same.len() {
            0 | 1 => None,
            _ => called(c).filter(|n| n % w == 0 && same.contains(&((n / w) as usize))).map(|n| (n / w) as usize),
        };
        all.get(place.or(same.first().copied())?).cloned()
    }

    pub fn thing(&self, c: &mut Cpu, v: u64) -> String {
        match self.what(c, v) {
            Some(t) => format!("{v:#x} {t}"),
            None => self.place(v),
        }
    }

    fn what(&self, c: &mut Cpu, v: u64) -> Option<String> {
        if self.objects.tables.is_empty() {
            return None;
        }
        let table = self.word_at(c, v)?;
        let id = self.objects.tables.get(&table)?;
        self.objects.classes.get(&v).cloned().or_else(|| number_name(*id).map(|n| n.into()))
    }

    pub fn learn(&mut self, c: &mut Cpu, call: &mut Call, broken: bool) {
        let f = call.f.clone();
        if f.library == "com" {
            self.result(c, call, broken);
        }
        if broken {
            return;
        }
        let (mut wants, mut class) = (None, None);
        let named = match &f.name[..] {
            "IActiveScriptSite.GetItemInfo" | "MkParseDisplayName" => 1,
            "CoGetObject" => 0,
            _ => usize::MAX,
        };
        let item = call.values.get(named).and_then(|at| self.letters(c, *at));
        for ((name, t), v) in f.args.iter().zip(call.values.clone()) {
            match *t {
                "&guid" if name.contains("clsid") || *name == "class" => class = number_at(c, v),
                "&guid" => wants = number_at(c, v),
                _ => {
                    let Some(t) = t.strip_prefix('*') else { continue };
                    let face = match t {
                        "*void" | "handle" | "IUnknown" | "IInspectable" | "object" => {
                            wants.or((t.len() > 7).then_some(UNKNOWN))
                        }
                        _ => faces().all.get(t).map(|f| f.id),
                    };
                    let (Some(face), Some(o)) = (face, self.word_at(c, v)) else { continue };
                    let Some(table) = self.word_at(c, o) else { continue };
                    self.objects.learn(table, face);
                    let this = (f.library == "com" && wants.is_some())
                        .then(|| self.objects.classes.get(&call.values[0]).cloned())
                        .flatten();
                    match class.and_then(number_name).map(|n| n.to_string()).or(item.clone()).or(this) {
                        Some(n) => self.objects.classes.insert(o, n),
                        None => self.objects.classes.remove(&o),
                    };
                }
            }
        }
    }

    fn result(&mut self, c: &mut Cpu, call: &mut Call, broken: bool) {
        let v = call.values.clone();
        let Some(table) = self.word_at(c, v[0]) else { return };
        let member = call.f.name.rsplit('.').next().unwrap_or("");
        let (name, number) = match member {
            "GetIDsOfNames" if v.len() > 5 && !broken => (self.word_at(c, v[2]), v[5]),
            "GetDispID" if v.len() > 3 && !broken => (Some(v[1]), v[3]),
            "Invoke" | "InvokeEx" => {
                let Some((object, member, rest)) = call.said.as_mut() else { return };
                let i = if v.len() > 8 { 6 } else { 5 };
                let (gives, fault) = (v[i], v[i + 1]);
                if broken {
                    *rest += &call.back.as_ref().map_or(String::new(), |b| b.1.clone());
                    let kind = self.kind("EXCEPINFO");
                    let mut b = vec![0; self.size(&kind).0 as usize];
                    if fault != 0 && c.peek(fault, &mut b) == b.len() {
                        if let Some(t) = self.show(c, "", &kind, &b, None, 1) {
                            *rest += &format!(" {t}")
                        }
                    }
                    return;
                }
                let came = match &member[..] {
                    "" | "_NewEnum" => object.clone(),
                    m => format!("{m}{}", if rest.is_empty() { "" } else { "()" }),
                };
                let kind = self.kind("VARIANT");
                let mut b = vec![0; self.size(&kind).0 as usize];
                if gives == 0 || c.peek(gives, &mut b) < b.len() || b[0] == 0 {
                    return;
                }
                let o = self.num(&b[8..], self.word as u64);
                if let Some(t) = (matches!(b[0], 9 | 13) && b[1] == 0).then(|| self.word_at(c, o)).flatten() {
                    self.objects.learn(t, if b[0] == 9 { DISPATCH } else { UNKNOWN });
                    self.objects.classes.entry(o).or_insert(came);
                }
                let t = self.variant(c, &b, 1);
                if let Some((.., rest)) = call.said.as_mut().filter(|_| !t.is_empty()) {
                    *rest += &format!(" = {t}")
                }
                return;
            }
            "Next" => (None, 0),
            _ => return,
        };
        if member == "Next" && call.f.name == "IEnumVARIANT.Next" {
            let name = self.objects.classes.get(&v[0]).cloned().unwrap_or("item".into());
            let size = if self.word == 8 { 24 } else { 16 };
            for i in 0..v[1].min(64) {
                let at = v[2] + i * size;
                let o = (expr::peek_n(c, at, 2) == Some(9)).then(|| self.word_at(c, at + 8)).flatten();
                if let Some((o, t)) = o.and_then(|o| Some((o, self.word_at(c, o)?))) {
                    self.objects.learn(t, DISPATCH);
                    self.objects.classes.insert(o, format!("{name}[i]"));
                }
            }
            return;
        }
        let name = name.and_then(|n| self.letters(c, n));
        if let (Some(name), Some(id)) = (name, expr::peek_n(c, number, 4)) {
            self.objects.members.insert((table, id as u32), name);
        }
    }

    fn letters(&self, c: &mut Cpu, at: u64) -> Option<String> {
        let t = self.text_at(c, at, 2, None)?;
        Some(t.strip_prefix("L\"")?.strip_suffix('"')?.replace("\\\\", "\\"))
    }

    pub fn says(&mut self, c: &mut Cpu, f: &Function, v: &[u64]) -> Option<(String, String, String)> {
        if f.library != "com"
            || !f.name.ends_with(".Invoke") && !f.name.ends_with(".InvokeEx")
            || !matches!(v.len(), 8 | 9)
        {
            return None;
        }
        let (flags, given) = if f.args[2].1 == "&guid" { (v[4], v[5]) } else { (v[3], v[4]) };
        let table = self.word_at(c, v[0])?;
        let object = self.what(c, v[0])?;
        let member = match (self.objects.members.get(&(table, v[1] as u32)), v[1] as i32) {
            (Some(n), _) => n.clone(),
            (None, 0) => String::new(),
            (None, -4) => "_NewEnum".into(),
            (None, n) => format!("member {n}"),
        };
        let kind = self.kind("DISPPARAMS");
        let mut b = vec![0; self.size(&kind).0 as usize];
        let known = given != 0 && c.peek(given, &mut b) == b.len();
        let mut args = if known { self.passed(c, &b, 1) } else { vec![] };
        let rest = match flags {
            _ if flags & 12 != 0 => {
                let new = args.pop().unwrap_or_default();
                let of = if args.is_empty() { String::new() } else { format!("({})", args.join(", ")) };
                format!("{of} = {new}")
            }
            2 | 3 if args.is_empty() => String::new(),
            _ => format!("({})", args.join(", ")),
        };
        Some((object, member, rest))
    }

    /// The arguments passed to a member. `DISPPARAMS` stores them in reverse order.
    pub fn passed(&mut self, c: &mut Cpu, b: &[u8], deep: u32) -> Vec<String> {
        let w = self.word as usize;
        let (at, n) = (self.num(b, w as u64), self.num(&b[2 * w..], 4).min(32));
        let kind = self.kind("VARIANT");
        let mut one = vec![0; self.size(&kind).0 as usize];
        (0..n)
            .rev()
            .map(|i| match c.peek(at + i * one.len() as u64, &mut one) == one.len() {
                true => self.variant(c, &one, deep),
                false => "?".into(),
            })
            .collect()
    }

    pub fn variant(&mut self, c: &mut Cpu, b: &[u8], deep: u32) -> String {
        let (vt, at) = (self.num(b, 2), self.num(&b[8..], self.word as u64));
        let field = match vt & 0xfff {
            0 => return "empty".into(),
            1 => return "null".into(),
            // DISP_E_PARAMNOTFOUND marks an omitted argument
            10 if self.num(&b[8..], 4) == 0x8002_0004 => return "missing".into(),
            2 => "i16",
            3 | 22 => "i32",
            4 => "f32",
            5 => "f64",
            6 | 20 => "i64",
            7 => "f64",
            8 => "&str16",
            9 => "IDispatch",
            10 | 25 => "HRESULT",
            11 => "VARIANT_BOOL",
            12 => "VARIANT",
            13 => "IUnknown",
            16 | 17 => "u8",
            18 => "u16",
            19 | 23 => "u32",
            21 => "u64",
            _ => return format!("{{type {vt:#x}, {at:#x}}}"),
        };
        if vt & 0x2000 != 0 {
            return format!("{field}[] at {at:#x}").replace("&str16", "text").replace("VARIANT_BOOL", "bool");
        }
        let kind = self.kind(field);
        let mut value = b[8..16].to_vec();
        if vt & 0x4000 != 0 {
            value = vec![0; self.size(&kind).0 as usize];
            if deep > 4 || c.peek(at, &mut value) < value.len() {
                return self.place(at);
            }
        }
        match (vt & 0xfff, self.show(c, "", &kind, &value, None, deep + 1)) {
            (8, Some(t)) => t.trim_start_matches('L').into(),
            (11, _) => (self.num(&value, 2) != 0).to_string(),
            (_, Some(t)) => t,
            (8, None) => "\"\"".into(),
            (_, None) => "nothing".into(),
        }
    }
}

fn called(c: &mut Cpu) -> Option<u64> {
    let ret = expr::return_address(c)?;
    let mut b = [0; 7];
    if c.peek(ret.wrapping_sub(7), &mut b) < 7 {
        return None;
    }
    match b {
        [.., 0xff, m, n] if m & 0xf8 == 0x50 => Some(n as u64),
        [_, 0xff, m, a, b, x, y] if m & 0xf8 == 0x90 => Some(u32::from_le_bytes([a, b, x, y]) as u64),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interfaces_go_on_from_others() {
        let all = methods("IShellItem2");
        assert_eq!(
            (all.len(), all[0].split(' ').next(), all[3].split(' ').next()),
            (21, Some("QueryInterface"), Some("BindToHandler"))
        );
        assert!(
            goes_on("IDispatchEx", "IUnknown")
                && !goes_on("IUnknown", "IDispatch")
                && object("IDispatch")
                && !object("INPUT_RECORD")
        );
        assert_eq!(number_name(0x000214f9_0000_0000_c000_000000000046), Some("IShellLinkW"));
        assert_eq!(number_name(0x72c24dd5_d70a_438b_8a42_98424b88afb8), Some("WScript.Shell"));
    }

    #[test]
    fn functions_of_interfaces_have_names() {
        let named = |n: &str| format!("asks process 5: function {n} of {{00020400-0000-0000-c000-000000000046}}");
        assert_eq!(with_names(&named("6")), "asks process 5: IDispatch.Invoke");
        assert_eq!(with_names(&named("60")), "asks process 5: IDispatch.function 60");
        let same = |t: &str| assert_eq!(with_names(t), t);
        same("function 6 of {12345678-0000-0000-c000-000000000046} at process 7");
        same("a function of {nothing} and function 3 of {");
        same("nothing at all");
    }
}
