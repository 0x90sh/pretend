//! Events as element trees, and their binary XML encoding, see [MS-EVEN6] 2.2.12. Event manifests
//! store templates in the same encoding.

use super::*;
use crate::windows::rpc::uuid_text;
use crate::windows::schedule::times::{date_of, day_of};

/// Value types as in `EVT_VARIANT_TYPE`. Arrays have 0x80 added.
pub mod kind {
    pub const NONE: u8 = 0;
    pub const TEXT: u8 = 1;
    pub const ANSI: u8 = 2;
    pub const U8: u8 = 4;
    pub const U16: u8 = 6;
    pub const U32: u8 = 8;
    pub const U64: u8 = 10;
    pub const BOOL: u8 = 13;
    pub const BYTES: u8 = 14;
    pub const GUID: u8 = 15;
    pub const TIME: u8 = 17;
    pub const SID: u8 = 19;
    pub const HEX32: u8 = 20;
    pub const HEX64: u8 = 21;
    pub const XML: u8 = 33;
    pub const ARRAY: u8 = 0x80;
}

#[derive(Clone, Debug, Default, PartialEq, Keep)]
pub struct Val {
    pub kind: u8,
    pub b: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Keep)]
pub enum Kid {
    Node(Node),
    Val(Val),
}

#[derive(Clone, Debug, Default, PartialEq, Keep)]
pub struct Node {
    pub name: String,
    pub attrs: Vec<(String, Val)>,
    pub kids: Vec<Kid>,
}

pub const TO_1970: u64 = 116_444_736_000_000_000;

impl Val {
    pub fn text(t: &str) -> Val {
        Val { kind: kind::TEXT, b: to_wide(t) }
    }

    pub fn new(kind: u8, b: &[u8]) -> Val {
        Val { kind, b: b.to_vec() }
    }

    pub fn number(&self) -> Option<u64> {
        if !matches!(self.kind, 3..=10 | kind::BOOL | 16 | kind::TIME | kind::HEX32 | kind::HEX64) || self.b.len() > 8 {
            return None;
        }
        let mut b = [0; 8];
        b[..self.b.len()].copy_from_slice(&self.b);
        Some(u64::from_le_bytes(b))
    }

    pub fn show(&self) -> String {
        let n = self.number().unwrap_or(0);
        match self.kind {
            kind::NONE => String::new(),
            kind::TEXT => from_wide(&self.b).trim_end_matches('\0').to_string(),
            kind::ANSI => self.b.iter().take_while(|c| **c != 0).map(|c| *c as char).collect(),
            3 => (n as u8 as i8).to_string(),
            5 => (n as u16 as i16).to_string(),
            7 => (n as u32 as i32).to_string(),
            9 => (n as i64).to_string(),
            11 if self.b.len() == 4 => f32::from_le_bytes(self.b[..].try_into().unwrap()).to_string(),
            12 if self.b.len() == 8 => f64::from_le_bytes(self.b[..].try_into().unwrap()).to_string(),
            kind::BOOL => (n != 0).to_string(),
            kind::GUID if self.b.len() == 16 => format!("{{{}}}", uuid_text(&self.b)),
            16 | kind::HEX32 | kind::HEX64 => format!("{n:#x}"),
            kind::TIME => stamp(n),
            18 if self.b.len() == 16 => {
                let p = |i: usize| u16::from_le_bytes([self.b[i * 2], self.b[i * 2 + 1]]);
                format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z", p(0), p(1), p(3), p(4), p(5), p(6), p(7))
            }
            kind::SID => token::Sid::read(&self.b).map_or(String::new(), |s| s.text()),
            _ if self.number().is_some() => n.to_string(),
            _ => self.b.iter().map(|b| format!("{b:02X}")).collect(),
        }
    }

    fn list(&self) -> Vec<Val> {
        let one = self.kind & !kind::ARRAY;
        let size = match one {
            kind::TEXT => {
                let t = from_wide(&self.b);
                let t = t.strip_suffix('\0').unwrap_or(&t);
                return t.split('\0').map(Val::text).collect();
            }
            kind::ANSI => {
                let b = self.b.strip_suffix(&[0]).unwrap_or(&self.b);
                return b.split(|c| *c == 0).map(|t| Val::new(one, t)).collect();
            }
            3 | 4 => 1,
            5 | 6 => 2,
            7 | 8 | 11 | 13 | 20 => 4,
            15 | 18 => 16,
            _ => 8,
        };
        self.b.chunks_exact(size).map(|b| Val::new(one, b)).collect()
    }

    pub fn of(kind: u8, t: &str) -> Val {
        let number = || {
            t.strip_prefix("0x")
                .map_or_else(|| t.parse::<i128>().ok().map(|n| n as u64), |h| u64::from_str_radix(h, 16).ok())
        };
        let b = match kind {
            kind::ANSI => t.bytes().collect(),
            kind::GUID if t.trim_matches(['{', '}']).len() == 36 => rpc::uuid(t.trim_matches(['{', '}'])).to_vec(),
            kind::SID => sddl::who(t).map(|s| s.bytes()).unwrap_or_default(),
            kind::TIME => time_of(t).unwrap_or(0).to_le_bytes().to_vec(),
            kind::BOOL => ((t == "true" || number().is_some_and(|n| n != 0)) as u32).to_le_bytes().to_vec(),
            kind::BYTES => {
                (0..t.len() / 2).filter_map(|i| u8::from_str_radix(t.get(i * 2..i * 2 + 2)?, 16).ok()).collect()
            }
            3..=10 | 16 | kind::HEX32 | kind::HEX64 => {
                let size = match kind {
                    3 | 4 => 1,
                    5 | 6 => 2,
                    7 | 8 | kind::HEX32 => 4,
                    _ => 8,
                };
                number().unwrap_or(0).to_le_bytes()[..size].to_vec()
            }
            _ => return Val::text(t),
        };
        Val { kind, b }
    }
}

pub fn stamp(t: u64) -> String {
    let s = t / 10_000_000;
    let (day, s) = (s / 86_400, s % 86_400);
    let [y, mo, d] = date_of(day as i64 - 134_774);
    format!("{y:04}-{mo:02}-{d:02}T{:02}:{:02}:{:02}.{:07}Z", s / 3600, s / 60 % 60, s % 60, t % 10_000_000)
}

pub fn time_of(t: &str) -> Option<u64> {
    let t = t.trim().trim_end_matches('Z');
    let (date, time) = t.split_once('T').unwrap_or((t, "0:0:0"));
    let n: Vec<i64> = date.split('-').map(|p| p.parse().ok()).collect::<Option<_>>()?;
    let (time, part) = time.split_once('.').unwrap_or((time, "0"));
    let c: Vec<u64> = time.split(':').map(|p| p.parse().ok()).collect::<Option<_>>()?;
    let (&[y, mo, d], &[h, mi, s]) = (&n[..], &c[..]) else { return None };
    if !(1601..30_000).contains(&y) || !(1..13).contains(&mo) || !(1..32).contains(&d) || h > 23 || mi > 59 || s > 60 {
        return None;
    }
    let part: u64 = format!("{part:0<7}").get(..7)?.parse().ok()?;
    let days = (day_of(y, mo, d) + 134_774) as u64;
    Some((days * 86_400 + h * 3600 + mi * 60 + s) * 10_000_000 + part)
}

impl Node {
    pub fn new(name: &str) -> Node {
        Node { name: name.into(), ..Default::default() }
    }

    pub fn with(mut self, name: &str, v: Val) -> Node {
        self.attrs.push((name.into(), v));
        self
    }

    pub fn say(mut self, v: Val) -> Node {
        self.kids.push(Kid::Val(v));
        self
    }

    pub fn add(&mut self, n: Node) {
        self.kids.push(Kid::Node(n))
    }

    pub fn nodes(&self) -> impl Iterator<Item = &Node> {
        self.kids.iter().filter_map(|k| if let Kid::Node(n) = k { Some(n) } else { None })
    }

    pub fn node(&self, name: &str) -> Option<&Node> {
        self.nodes().find(|n| n.name == name)
    }

    pub fn attr(&self, name: &str) -> Option<&Val> {
        self.attrs.iter().find(|a| a.0 == name).map(|a| &a.1)
    }

    pub fn val(&self) -> Option<&Val> {
        self.kids.iter().find_map(|k| if let Kid::Val(v) = k { Some(v) } else { None })
    }

    pub fn system(&self, name: &str) -> Option<&Val> {
        self.node("System")?.node(name)?.val()
    }
}

const MANY: usize = 20_000;
const DEEP: usize = 24;

fn hash(name: &str) -> u16 {
    name.encode_utf16().fold(0u32, |h, c| h.wrapping_mul(65_599).wrapping_add(c as u32)) as u16
}

enum Part {
    Val(Val),
    Kids(Vec<Kid>),
}

pub struct Reader<'a> {
    b: &'a [u8],
    at: usize,
    /// In a file, names and templates are stored once and referenced by offset.
    file: bool,
    left: usize,
}

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8], at: usize, file: bool) -> Reader<'a> {
        Reader { b, at, file, left: MANY }
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let r = self.b.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(r)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Option<u32> {
        self.take(4).map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    }

    fn aside(&mut self) -> Option<Option<usize>> {
        let to = self.u32()? as usize;
        let back = self.at;
        // references only point backwards, so there can be no cycles
        self.at = (to <= back).then_some(to)?;
        Some((to != back).then_some(back))
    }

    fn name(&mut self) -> Option<String> {
        let mut back = None;
        if self.file {
            back = self.aside()?;
            self.u32()?;
        }
        self.u16()?;
        let n = self.u16()? as usize;
        let t = from_wide(self.take(n * 2)?);
        self.u16()?;
        self.at = back.unwrap_or(self.at);
        Some(t)
    }

    fn values(&mut self, parts: &[Part]) -> Option<Vec<Kid>> {
        let mut out = vec![];
        while let Some(t) = self.b.get(self.at) {
            let what = t & 0xbf;
            if !matches!(what, 5 | 7 | 8 | 9 | 0xd | 0xe) {
                break;
            }
            self.at += 1;
            let letters = match what {
                5 => (self.u8()?, self.u16()?).1,
                7 => self.u16()?,
                8 => 1,
                9 => {
                    let n = self.name()?;
                    let all = [("lt", "<"), ("gt", ">"), ("amp", "&"), ("quot", "\""), ("apos", "'")];
                    out.push(Kid::Val(Val::text(all.iter().find(|a| a.0 == n)?.1)));
                    continue;
                }
                _ => {
                    let i = self.u16()? as usize;
                    self.u8()?;
                    match parts.get(i)? {
                        Part::Val(v) if v.kind == kind::NONE => {}
                        Part::Val(v) => out.push(Kid::Val(v.clone())),
                        Part::Kids(k) => out.extend(k.iter().cloned()),
                    }
                    continue;
                }
            };
            out.push(Kid::Val(Val::new(kind::TEXT, self.take(letters as usize * 2)?)))
        }
        Some(out)
    }

    fn inside(&mut self, parts: &[Part], deep: usize) -> Option<Vec<Kid>> {
        let mut out = vec![];
        loop {
            self.left = self.left.checked_sub(1)?;
            out.extend(self.values(parts)?);
            let Some(t) = self.b.get(self.at) else { return Some(out) };
            self.at += 1;
            match t & 0xbf {
                0 | 4 => return Some(out),
                0xf => _ = self.take(3)?,
                0xc if deep < DEEP => out.extend(self.template(deep)?),
                1 if deep < DEEP => {
                    let needs = self.u16()? as usize;
                    self.u32()?;
                    let mut n = Node::new(&self.name()?);
                    if t & 0x40 != 0 {
                        self.u32()?;
                        self.attributes(parts, &mut n)?
                    }
                    match self.u8()? {
                        2 => n.kids = self.inside(parts, deep + 1)?,
                        3 => {}
                        _ => return None,
                    }
                    if matches!(parts.get(needs), Some(Part::Val(v)) if v.kind == kind::NONE) {
                        continue;
                    }
                    let list = n.kids.iter().enumerate().find_map(|(i, k)| match k {
                        Kid::Val(v) if v.kind & kind::ARRAY != 0 => Some((i, v.list())),
                        _ => None,
                    });
                    let Some((i, list)) = list else {
                        out.push(Kid::Node(n));
                        continue;
                    };
                    self.left = self.left.checked_sub(list.len() * (1 + n.kids.len() + n.attrs.len()))?;
                    for one in list {
                        let mut n = n.clone();
                        n.kids[i] = Kid::Val(one);
                        out.push(Kid::Node(n))
                    }
                }
                _ => return None,
            }
        }
    }

    fn attributes(&mut self, parts: &[Part], n: &mut Node) -> Option<()> {
        while self.b.get(self.at).is_some_and(|t| t & 0xbf == 6) {
            self.at += 1;
            let name = self.name()?;
            let all: Vec<Val> = self
                .values(parts)?
                .into_iter()
                .filter_map(|k| if let Kid::Val(v) = k { Some(v) } else { None })
                .collect();
            match &all[..] {
                [] => {}
                [v] => n.attrs.push((name, v.clone())),
                _ => n.attrs.push((name, Val::text(&all.iter().map(|v| v.show()).collect::<String>()))),
            }
        }
        Some(())
    }

    fn template(&mut self, deep: usize) -> Option<Vec<Kid>> {
        self.u8()?;
        let mut back = None;
        if self.file {
            self.u32()?;
            back = self.aside()?;
            self.u32()?;
        }
        self.take(16)?;
        let size = self.u32()? as usize;
        let body = self.at;
        self.take(size)?;
        self.at = back.unwrap_or(self.at);
        let n = self.u32()? as usize;
        let mut heads = vec![];
        for _ in 0..n {
            heads.push((self.u16()? as usize, self.u8()?));
            self.u8()?;
        }
        let mut parts = vec![];
        for (len, kind) in heads {
            let from = self.at;
            let b = self.take(len)?;
            parts.push(if kind == kind::XML {
                let mut r = Reader { b: &self.b[..from + len], at: from, ..*self };
                let k = r.inside(&[], deep + 1)?;
                self.left = r.left;
                Part::Kids(k)
            } else {
                Part::Val(Val::new(kind, b))
            })
        }
        let mut r = Reader { b: &self.b[..body + size], at: body, ..*self };
        let out = r.inside(&parts, deep + 1)?;
        self.left = r.left;
        Some(out)
    }

    pub fn event(&mut self) -> Option<Node> {
        first(self.inside(&[], 0)?)
    }
}

fn first(kids: Vec<Kid>) -> Option<Node> {
    kids.into_iter().find_map(|k| if let Kid::Node(n) = k { Some(n) } else { None })
}

pub fn fill(template: &[u8], vals: Vec<Val>) -> Option<Node> {
    let parts: Vec<Part> = vals.into_iter().map(Part::Val).collect();
    first(Reader::new(template, 0, false).inside(&parts, 0)?)
}

#[derive(Clone, Default)]
pub struct Names {
    names: BTreeMap<String, u32>,
    forms: BTreeMap<[u8; 16], u32>,
}

const NAMES: usize = 0x80;
const FORMS: usize = 0x180;

fn put(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes())
}

fn chain(out: &mut [u8], list: usize) -> u32 {
    let old = u32::from_le_bytes(out[list..list + 4].try_into().unwrap());
    let at = out.len() as u32;
    put(out, list, at);
    old
}

const LONG: usize = 0xfffe;
fn short(b: &[u8]) -> &[u8] {
    &b[..b.len().min(LONG)]
}

fn name(out: &mut Vec<u8>, t: &str, file: &mut Option<&mut Names>) {
    let h = hash(t);
    if let Some(f) = file {
        if let Some(at) = f.names.get(t) {
            return out.extend(at.to_le_bytes());
        }
        let at = out.len() as u32 + 4;
        out.extend(at.to_le_bytes());
        f.names.insert(t.into(), at);
        let next = chain(out, NAMES + h as usize % 64 * 4);
        out.extend(next.to_le_bytes())
    }
    out.extend(h.to_le_bytes());
    out.extend((t.encode_utf16().count() as u16).to_le_bytes());
    out.extend(to_wide(t));
    out.extend([0, 0])
}

fn place(out: &mut Vec<u8>, v: &Val, vals: &mut Vec<Val>) {
    out.push(0xe);
    out.extend((vals.len() as u16).to_le_bytes());
    out.push(v.kind);
    vals.push(Val::new(v.kind, short(&v.b)))
}

fn texts(k: &Kid) -> Option<&[u8]> {
    let Kid::Node(n) = k else { return None };
    let [Kid::Val(v)] = &n.kids[..] else { return None };
    (n.name == "Data" && n.attrs.is_empty() && v.kind == kind::TEXT && v.b.len() < LONG).then_some(&v.b)
}

fn element(out: &mut Vec<u8>, n: &Node, vals: &mut Vec<Val>, file: &mut Option<&mut Names>) {
    out.push(if n.attrs.is_empty() { 1 } else { 0x41 });
    out.extend([0xff, 0xff]);
    let size = out.len();
    out.extend([0; 4]);
    name(out, &n.name, file);
    if !n.attrs.is_empty() {
        let all = out.len();
        out.extend([0; 4]);
        for (i, (k, v)) in n.attrs.iter().enumerate() {
            out.push(if i + 1 < n.attrs.len() { 0x46 } else { 6 });
            name(out, k, file);
            if v.kind == kind::TEXT {
                let b = short(&v.b);
                out.extend([5, kind::TEXT]);
                out.extend((b.len() as u16 / 2).to_le_bytes());
                out.extend(b)
            } else {
                place(out, v, vals)
            }
        }
        let n = (out.len() - all - 4) as u32;
        put(out, all, n)
    }
    if n.kids.is_empty() {
        out.push(3)
    } else {
        out.push(2);
        let mut kids = &n.kids[..];
        while let [k, rest @ ..] = kids {
            kids = rest;
            match k {
                Kid::Node(n) => match texts(k) {
                    Some(t) => {
                        let mut all = t.to_vec();
                        while let Some(t) = kids.first().and_then(texts).filter(|t| all.len() + t.len() + 4 <= LONG) {
                            all.extend([&[0, 0], t].concat());
                            kids = &kids[1..]
                        }
                        all.extend([0, 0]);
                        let mut one = Node::new(&n.name);
                        one.kids.push(Kid::Val(Val { kind: kind::TEXT | kind::ARRAY, b: all }));
                        element(out, &one, vals, file)
                    }
                    None => element(out, n, vals, file),
                },
                Kid::Val(v) => place(out, v, vals),
            }
        }
        out.push(4)
    }
    let n = (out.len() - size - 4) as u32;
    put(out, size, n)
}

pub fn write(out: &mut Vec<u8>, n: &Node, mut file: Option<&mut Names>) {
    const HEAD: [u8; 4] = [0xf, 1, 1, 0];
    let mut vals = vec![];
    let mut whole = HEAD.to_vec();
    element(&mut whole, n, &mut vals, &mut None);
    whole.push(0);
    let mix = |s: u64| whole.iter().fold(s, |h, b| (h ^ *b as u64).wrapping_mul(0x100_0000_01b3));
    let mut id = [0; 16];
    id[..8].copy_from_slice(&mix(0xcbf2_9ce4_8422_2325).to_le_bytes());
    id[8..].copy_from_slice(&mix(0x9e37_79b9_7f4a_7c15).to_le_bytes());
    out.extend(HEAD);
    out.extend([0xc, file.is_some() as u8]);
    let known = file.as_ref().and_then(|f| f.forms.get(&id).copied());
    if file.is_some() {
        out.extend(&id[..4]);
        let here = out.len() as u32 + 4;
        out.extend(known.unwrap_or(here).to_le_bytes())
    }
    if known.is_none() {
        if let Some(f) = &mut file {
            f.forms.insert(id, out.len() as u32);
            let next = chain(out, FORMS + id[0] as usize % 32 * 4);
            out.extend(next.to_le_bytes())
        }
        out.extend(id);
        let size = out.len();
        out.extend([0; 4]);
        if file.is_some() {
            out.extend(HEAD);
            element(out, n, &mut vec![], &mut file);
            out.push(0)
        } else {
            out.extend(&whole)
        }
        let n = (out.len() - size - 4) as u32;
        put(out, size, n)
    }
    out.extend((vals.len() as u32).to_le_bytes());
    for v in &vals {
        out.extend((v.b.len() as u16).to_le_bytes());
        out.extend([v.kind, 0])
    }
    vals.iter().for_each(|v| out.extend(&v.b));
    out.push(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn there_and_back() {
        assert_eq!((hash("Event"), hash("xmlns")), (0x0cba, 0x0fbc));
        let mut n = Node::new("Event").with("xmlns", Val::text("x"));
        n.add(Node::new("Id").with("Low", Val::of(kind::U16, "7")).say(Val::of(kind::U32, "4624")));
        n.add(Node::new("When").with("At", Val::of(kind::TIME, "2026-01-02T03:04:05.1234567Z")));
        n.add(Node::new("Data").with("Name", Val::text("a")).say(Val::text("some text")));
        ["x", "", "z"].iter().for_each(|t| n.add(Node::new("Data").say(Val::text(t))));
        let mut b = vec![];
        write(&mut b, &n, None);
        assert_eq!(Reader::new(&b, 0, false).event(), Some(n.clone()));
        let (mut chunk, mut names) = (vec![0; 512], Names::default());
        write(&mut chunk, &n, Some(&mut names));
        let second = chunk.len();
        write(&mut chunk, &n, Some(&mut names));
        assert!(chunk.len() - second < 100);
        for at in [512, second] {
            assert_eq!(Reader::new(&chunk, at, true).event(), Some(n.clone()))
        }
        for i in 0..b.len() {
            Reader::new(&b[..i], 0, false).event();
            let mut b = b.clone();
            b[i] ^= 0xff;
            Reader::new(&b, 0, false).event();
        }
    }

    #[test]
    fn shown() {
        let t = "2026-01-02T03:04:05.1234567Z";
        assert_eq!(Val::of(kind::TIME, t).show(), t);
        assert_eq!(time_of("1970-01-01T00:00:00Z"), Some(TO_1970));
        assert_eq!(Val::of(kind::HEX64, "0x80000000000000").show(), "0x80000000000000");
        assert_eq!(Val::of(7, "-5").show(), "-5");
        assert_eq!(
            Val { kind: 0x81, b: to_wide("a\0\0b\0") }.list().iter().map(|v| v.show()).collect::<Vec<_>>(),
            ["a", "", "b"]
        );
    }
}
