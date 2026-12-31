//! Reader for Microsoft symbol files (PDB): names an image does not export and the layout of its
//! structures. Based on the published format (github.com/microsoft/microsoft-pdb and the LLVM
//! documentation).

use crate::pe::{u16_at, u32_at, Pe, DEBUG};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, RwLock};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    pub at: u32,
    pub size: u32,
    /// First bit and number of bits, 0 bits for the whole field.
    pub bits: (u8, u8),
    pub of: String,
    pub pointer: bool,
    pub count: u32,
}

#[derive(Clone, Debug, Default)]
pub struct Struct {
    pub size: u32,
    pub fields: Vec<Field>,
}

#[derive(Default)]
pub struct Facts {
    pub file: String,
    pub id: String,
    pub types: HashMap<String, Struct>,
    pub names: Vec<(u32, String)>,
    pub by_name: HashMap<String, u32>,
}

impl Facts {
    pub fn rva(&self, name: &str) -> Option<u32> {
        self.by_name.get(name).copied()
    }

    pub fn near(&self, rva: u32) -> Option<(&str, u32)> {
        let i = self.names.partition_point(|n| n.0 <= rva);
        let (at, name) = self.names.get(i.checked_sub(1)?)?;
        Some((name, rva - at))
    }

    pub fn next(&self, rva: u32) -> Option<u32> {
        self.names.get(self.names.partition_point(|n| n.0 <= rva)).map(|n| n.0)
    }

    pub fn size(&self, of: &str) -> Option<u32> {
        self.types.get(of).map(|s| s.size)
    }

    pub fn field(&self, of: &str, way: &str) -> Option<Field> {
        let mut s = self.types.get(of)?;
        let mut base = 0;
        let mut parts = way.split('.').peekable();
        while let Some(p) = parts.next() {
            let (p, i) =
                p.split_once('[').map_or((p, 0), |(p, i)| (p, i.trim_end_matches(']').parse::<u32>().unwrap_or(0)));
            let f = s.fields.iter().find(|f| f.name == p)?;
            let one = f.size / f.count.max(1);
            let at = base + f.at + i * one;
            if parts.peek().is_none() {
                return Some(Field { at, size: if way.ends_with(']') { one } else { f.size }, ..f.clone() });
            }
            (base, s) = (at, self.types.get(&f.of)?)
        }
        None
    }

    pub fn place(&self, of: &str, at: u32) -> String {
        let mut out = String::new();
        let (mut of, mut at) = (of.to_string(), at);
        for _ in 0..8 {
            let Some(s) = self.types.get(&of) else { break };
            let hit = |f: &&Field| f.at <= at && at < f.at + f.size.max(1);
            let Some(f) = s.fields.iter().filter(hit).max_by_key(|f| (f.at, f.bits.1 == 0)) else { break };
            if !out.is_empty() {
                out.push('.')
            }
            out += &f.name;
            at -= f.at;
            if f.count > 1 {
                let one = (f.size / f.count).max(1);
                out += &format!("[{}]", at / one);
                at %= one
            }
            if f.pointer || f.of.is_empty() {
                break;
            }
            of = f.of.clone()
        }
        if out.is_empty() {
            format!("+{at:#x}")
        } else {
            out
        }
    }
}

struct Msf<'a> {
    d: &'a [u8],
    page: usize,
    streams: Vec<(usize, Vec<u32>)>,
}

impl<'a> Msf<'a> {
    fn open(d: &'a [u8]) -> Option<Msf<'a>> {
        if !d.starts_with(b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0") {
            return None;
        }
        let page = u32_at(d, 32)? as usize;
        if !page.is_power_of_two() || !(512..=65536).contains(&page) {
            return None;
        }
        let bytes = u32_at(d, 44)? as usize;
        if bytes > d.len() {
            return None;
        }
        let map = u32_at(d, 52)? as usize * page;
        let pages: Vec<u32> = (0..bytes.div_ceil(page)).map(|i| u32_at(d, map + i * 4)).collect::<Option<_>>()?;
        let dir = Self::gather(d, page, &pages, bytes)?;
        let n = u32_at(&dir, 0)? as usize;
        let mut at = 4 + n.checked_mul(4)?;
        if at > dir.len() {
            return None;
        }
        let mut streams = Vec::with_capacity(n);
        for i in 0..n {
            let size = u32_at(&dir, 4 + i * 4)?;
            let size = if size == u32::MAX { 0 } else { size as usize };
            let k = size.div_ceil(page);
            if size > d.len() {
                return None;
            }
            streams.push((size, (0..k).map(|j| u32_at(&dir, at + j * 4)).collect::<Option<_>>()?));
            at += k * 4
        }
        Some(Msf { d, page, streams })
    }

    fn gather(d: &[u8], page: usize, pages: &[u32], len: usize) -> Option<Vec<u8>> {
        let mut v = Vec::with_capacity(len);
        for p in pages {
            let n = page.min(len - v.len());
            let at = *p as usize * page;
            v.extend_from_slice(d.get(at..at + n)?)
        }
        Some(v)
    }

    fn stream(&self, i: usize) -> Option<Vec<u8>> {
        let (len, pages) = self.streams.get(i)?;
        Self::gather(self.d, self.page, pages, *len)
    }
}

fn text(d: &[u8], at: usize) -> Option<(String, usize)> {
    let s = d.get(at..)?;
    let n = s.iter().position(|b| *b == 0)?;
    Some((String::from_utf8_lossy(&s[..n]).into_owned(), at + n + 1))
}

fn number(d: &[u8], at: usize) -> Option<(u64, usize)> {
    let k = u16_at(d, at)?;
    Some(match k {
        0..=0x7fff => (k as u64, at + 2),
        0x8000 => (*d.get(at + 2)? as i8 as i64 as u64, at + 3),
        0x8001 => (u16_at(d, at + 2)? as i16 as i64 as u64, at + 4),
        0x8002 => (u16_at(d, at + 2)? as u64, at + 4),
        0x8003 => (u32_at(d, at + 2)? as i32 as i64 as u64, at + 6),
        0x8004 => (u32_at(d, at + 2)? as u64, at + 6),
        0x8009 | 0x800a => (crate::pe::u64_at(d, at + 2)?, at + 10),
        _ => return None,
    })
}

const BITFIELD: u16 = 0x1205;
const FIELDS: u16 = 0x1203;
const MODIFIER: u16 = 0x1001;
const POINTER: u16 = 0x1002;
const ARRAY: u16 = 0x1503;
const CLASS: u16 = 0x1504;
const STRUCTURE: u16 = 0x1505;
const UNION: u16 = 0x1506;
const ENUM: u16 = 0x1507;

struct Types<'a> {
    first: u32,
    recs: Vec<&'a [u8]>,
    sizes: HashMap<String, u32>,
}

type Shape = (u32, String, bool, u32, (u8, u8));
impl<'a> Types<'a> {
    fn rec(&self, i: u32) -> Option<&'a [u8]> {
        self.recs.get(i.checked_sub(self.first)? as usize).copied()
    }

    fn shape(&self, i: u32, deep: u32) -> Shape {
        let plain = |n| (n, String::new(), false, 1, (0, 0));
        if i < 0x1000 {
            // built-in types: the pointer mode is stored above the type
            return match i >> 8 & 7 {
                6 => (8, String::new(), true, 1, (0, 0)),
                0 => plain(match i & 0xff {
                    0x10 | 0x20 | 0x30 | 0x68 | 0x69 | 0x70 | 0x7c => 1,
                    0x11 | 0x21 | 0x71 | 0x72 | 0x73 | 0x7a => 2,
                    0x12 | 0x22 | 0x74 | 0x75 | 0x40 | 0x08 | 0x7b => 4,
                    0x13 | 0x23 | 0x76 | 0x77 | 0x41 => 8,
                    0x14 | 0x24 | 0x78 | 0x79 => 16,
                    0x42 => 10,
                    _ => 0,
                }),
                _ => (4, String::new(), true, 1, (0, 0)),
            };
        }
        let none = plain(0);
        let Some(r) = self.rec(i).filter(|_| deep < 12) else { return none };
        let (Some(kind), at) = (u16_at(r, 0), 2) else { return none };
        let id = |o: usize| u32_at(r, at + o).unwrap_or(0);
        match kind {
            MODIFIER => self.shape(id(0), deep + 1),
            POINTER => {
                let to = self.shape(id(0), deep + 1);
                ((id(4) >> 13 & 63).max(4), to.1, true, 1, (0, 0))
            }
            BITFIELD => {
                let under = self.shape(id(0), deep + 1);
                let (n, from) = (r.get(at + 4).copied().unwrap_or(0), r.get(at + 5).copied().unwrap_or(0));
                (under.0, String::new(), false, 1, (from, n))
            }
            ARRAY => {
                let one = self.shape(id(0), deep + 1);
                let size = number(r, at + 8).map_or(0, |n| n.0 as u32);
                (size, one.1, one.2, if one.0 == 0 { 1 } else { size / one.0 }, (0, 0))
            }
            CLASS | STRUCTURE | UNION => {
                let Some((_, name)) = Self::head(r) else { return none };
                (self.sizes.get(&name).copied().unwrap_or(0), name, false, 1, (0, 0))
            }
            ENUM => self.shape(id(4), deep + 1),
            _ => none,
        }
    }

    fn head(r: &[u8]) -> Option<(u32, String)> {
        let at = if u16_at(r, 0)? == UNION { 10 } else { 18 };
        let (size, at) = number(r, at)?;
        Some((size as u32, text(r, at)?.0))
    }

    fn fields(&self, list: u32, out: &mut Vec<Field>, deep: u32) -> Option<()> {
        let r = self.rec(list)?;
        if u16_at(r, 0)? != FIELDS || deep > 40 {
            return None;
        }
        let mut at = 2;
        while at + 4 <= r.len() {
            if r[at] >= 0xf0 {
                at += (r[at] & 15).max(1) as usize;
                continue;
            }
            match u16_at(r, at)? {
                0x150d => {
                    let kind = u32_at(r, at + 4)?;
                    let (off, next) = number(r, at + 8)?;
                    let (name, next) = text(r, next)?;
                    let (size, of, pointer, count, bits) = self.shape(kind, 0);
                    out.push(Field { name, at: off as u32, size, bits, of, pointer, count });
                    at = next
                }
                // `LF_INDEX`: continues in another list
                0x1404 => return self.fields(u32_at(r, at + 4)?, out, deep + 1),
                // `LF_STMEMBER`, `LF_NESTTYPE`
                0x150e | 0x1510 => at = text(r, at + 8)?.1,
                // `LF_BCLASS`
                0x1400 => at = number(r, at + 8)?.1,
                0x1409 => at += 8,
                0x150f => at = text(r, at + 8)?.1,
                0x1511 => {
                    let attr = u16_at(r, at + 2)?;
                    let virt = matches!(attr >> 2 & 7, 4 | 6);
                    at = text(r, at + 8 + if virt { 4 } else { 0 })?.1
                }
                _ => return None,
            }
        }
        Some(())
    }
}

impl Facts {
    pub fn read(d: &[u8], sections: &[(u32, u32)]) -> Option<Facts> {
        let msf = Msf::open(d)?;
        let mut f = Facts::default();
        let tpi = msf.stream(2)?;
        let (head, first, last, bytes) =
            (u32_at(&tpi, 4)? as usize, u32_at(&tpi, 8)?, u32_at(&tpi, 12)?, u32_at(&tpi, 16)? as usize);
        let body = tpi.get(head..head.checked_add(bytes)?)?;
        let mut t = Types {
            first,
            recs: Vec::with_capacity(last.saturating_sub(first).min(1 << 20) as usize),
            sizes: HashMap::new(),
        };
        let mut at = 0;
        while at + 4 <= body.len() {
            let len = u16_at(body, at)? as usize;
            let r = body.get(at + 2..at + 2 + len)?;
            t.recs.push(r);
            at += 2 + len
        }
        let whole = |r: &&&[u8]| {
            matches!(u16_at(r, 0), Some(CLASS | STRUCTURE | UNION)) && u16_at(r, 4).is_some_and(|p| p & 0x80 == 0)
        };
        for r in t.recs.iter().filter(whole) {
            if let Some((size, name)) = Types::head(r) {
                t.sizes.insert(name, size);
            }
        }
        for r in t.recs.iter().filter(whole) {
            let Some((size, name)) = Types::head(r) else { continue };
            let mut s = Struct { size, fields: vec![] };
            t.fields(u32_at(r, 6)?, &mut s.fields, 0);
            if f.types.get(&name).is_none_or(|o| o.fields.len() < s.fields.len()) {
                f.types.insert(name, s);
            }
        }
        let dbi = msf.stream(3)?;
        let syms = msf.stream(u16_at(&dbi, 20)? as usize)?;
        let mut at = 0;
        while at + 4 <= syms.len() {
            let len = u16_at(&syms, at)? as usize;
            // `S_PUB32`
            if u16_at(&syms, at + 2)? == 0x110e {
                let (off, seg) = (u32_at(&syms, at + 8)?, u16_at(&syms, at + 12)? as usize);
                if let (Some((name, _)), Some(s)) =
                    (text(&syms, at + 14), seg.checked_sub(1).and_then(|i| sections.get(i)))
                {
                    if off < s.1 {
                        f.names.push((s.0 + off, name))
                    }
                }
            }
            at += 2 + len
        }
        f.names.sort();
        f.by_name = f.names.iter().map(|(a, n)| (n.clone(), *a)).collect();
        Some(f)
    }
}

pub fn wanted(pe: &Pe, d: &[u8]) -> Option<(String, String)> {
    let dir = pe.dirs[DEBUG];
    let list = pe.slice(d, dir.rva);
    (0..(dir.size as usize / 28).min(64)).find_map(|i| {
        if u32_at(list, i * 28 + 12)? != 2 {
            return None;
        }
        let r = pe.slice(d, u32_at(list, i * 28 + 20)?);
        if r.get(..4)? != b"RSDS" {
            return None;
        }
        let g = r.get(4..20)?;
        let tail: String = g[8..].iter().map(|b| format!("{b:02X}")).collect();
        let id = format!("{:08X}{:04X}{:04X}{tail}{:X}", u32_at(g, 0)?, u16_at(g, 4)?, u16_at(g, 6)?, u32_at(r, 20)?);
        let name = text(r, 24)?.0;
        Some((name.rsplit(['\\', '/']).next()?.to_string(), id))
    })
}

fn places() -> &'static RwLock<Vec<PathBuf>> {
    static P: OnceLock<RwLock<Vec<PathBuf>>> = OnceLock::new();
    P.get_or_init(Default::default)
}

pub fn look_in(all: Vec<PathBuf>) {
    *places().write().unwrap_or_else(|e| e.into_inner()) = all
}

type Cache = Mutex<BTreeMap<(String, String, Vec<(u32, u32)>), Option<Arc<Facts>>>>;
fn cache() -> &'static Cache {
    static C: OnceLock<Cache> = OnceLock::new();
    C.get_or_init(Default::default)
}

pub fn facts(name: &str, id: &str, sections: &[(u32, u32)]) -> Option<Arc<Facts>> {
    let fine = |s: &str| {
        !s.is_empty()
            && s.len() < 100
            && s.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
            && !s.contains("..")
    };
    if !fine(name) || !fine(id) {
        return None;
    }
    let key = (name.to_lowercase(), id.to_uppercase(), sections.to_vec());
    let mut c = cache().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(f) = c.get(&key) {
        return f.clone();
    }
    let all = places().read().unwrap_or_else(|e| e.into_inner()).clone();
    let read = |p: &PathBuf| -> Option<Arc<Facts>> {
        let d = std::fs::read(p.join(name).join(id).join(name)).ok()?;
        let mut f = Facts::read(&d, sections)?;
        (f.file, f.id) = (name.into(), id.into());
        Some(Arc::new(f))
    };
    let f = all.iter().find_map(read);
    c.insert(key, f.clone());
    f
}

#[derive(Clone, Default)]
pub struct Known {
    pub facts: Option<Arc<Facts>>,
    of: (String, String, Vec<(u32, u32)>),
}

impl Known {
    pub fn of(pe: &Pe, d: &[u8]) -> Known {
        let Some((name, id)) = wanted(pe, d) else { return Known::default() };
        let sections: Vec<_> = pe.sections.iter().map(|s| (s.rva, s.span())).collect();
        Known { facts: facts(&name, &id, &sections), of: (name, id, sections) }
    }

    pub fn file(&self) -> String {
        format!("{}/{}/{}", self.of.0, self.of.1, self.of.0)
    }
}

impl pretend_keep::State for Known {
    fn put(&self, o: &mut pretend_keep::Out) {
        self.of.0.put(o);
        self.of.1.put(o);
        self.of.2.put(o);
        self.facts.is_some().put(o)
    }

    fn get(i: &mut pretend_keep::In) -> Result<Self, pretend_keep::Bad> {
        let of: (String, String, Vec<(u32, u32)>) =
            (pretend_keep::State::get(i)?, pretend_keep::State::get(i)?, pretend_keep::State::get(i)?);
        let had: bool = pretend_keep::State::get(i)?;
        let facts = facts(&of.0, &of.1, &of.2);
        if had != facts.is_some() {
            return Err(pretend_keep::Bad);
        }
        Ok(Known { facts, of })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broken_files_are_no_facts() {
        assert!(Facts::read(&[], &[]).is_none());
        let mut d = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0".to_vec();
        assert!(Facts::read(&d, &[]).is_none());
        d.extend([0, 2, 0, 0, 1, 0, 0, 0, 9, 0, 0, 0, 0xff, 0xff, 0xff, 0x7f, 0, 0, 0, 0, 3, 0, 0, 0]);
        d.resize(0x1200, 0xff);
        assert!(Facts::read(&d, &[]).is_none());
        assert_eq!((facts("../a", "1", &[]).is_none(), facts("a.pdb", "", &[]).is_none()), (true, true))
    }
}
