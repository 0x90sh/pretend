//! Event manifests, read from the compiled `WEVT_TEMPLATE` resource of a publisher's library.

use super::binxml::kind;
use super::*;
use crate::pe::{u16_at, u32_at, u64_at, Name, Pe};

#[derive(Clone, Default)]
pub struct Named {
    pub value: u64,
    pub name: String,
    pub message: u32,
    pub id: [u8; 16],
}

#[derive(Clone, Default)]
pub struct Event {
    pub id: u32,
    pub version: u32,
    pub channel: u32,
    pub level: u32,
    pub opcode: u32,
    pub task: u32,
    pub keywords: u64,
    pub message: u32,
    pub template: u32,
}

struct Item {
    flags: u32,
    kind: u8,
    shown: u8,
    /// Count and length, each either fixed or the index of the field that holds it.
    count: u16,
    len: u16,
    inner: (u16, u16),
    name: String,
}

const STRUCT: u32 = 1;
const LEN_IN: u32 = 4;
const COUNT_IN: u32 = 0x10;
const FIXED_LEN: u32 = 2;
const FIXED_COUNT: u32 = 8;

#[derive(Default)]
pub struct Manifest {
    pub message: u32,
    pub channels: Vec<Named>,
    pub levels: Vec<Named>,
    pub tasks: Vec<Named>,
    pub opcodes: Vec<Named>,
    pub keywords: Vec<Named>,
    pub events: Vec<Event>,
    all: Vec<u8>,
}

pub const EMPTY: &str = "";
const MANY: usize = 1 << 16;
/// `WINEVENT_KEYWORD_EVENTLOG_CLASSIC`.
pub const CLASSIC: u64 = 0x80_0000_0000_0000;

const IN: [&str; 22] = [
    "Null",
    "UnicodeString",
    "AnsiString",
    "Int8",
    "UInt8",
    "Int16",
    "UInt16",
    "Int32",
    "UInt32",
    "Int64",
    "UInt64",
    "Float",
    "Double",
    "Boolean",
    "Binary",
    "GUID",
    "Pointer",
    "FILETIME",
    "SYSTEMTIME",
    "SID",
    "HexInt32",
    "HexInt64",
];

const OUT: [&str; 35] = [
    "",
    "xs:string",
    "xs:dateTime",
    "xs:byte",
    "xs:unsignedByte",
    "xs:short",
    "xs:unsignedShort",
    "xs:int",
    "xs:unsignedInt",
    "xs:long",
    "xs:unsignedLong",
    "xs:float",
    "xs:double",
    "xs:boolean",
    "xs:GUID",
    "xs:hexBinary",
    "win:HexInt8",
    "win:HexInt16",
    "win:HexInt32",
    "win:HexInt64",
    "win:PID",
    "win:TID",
    "win:Port",
    "win:IPv4",
    "win:IPv6",
    "win:SocketAddress",
    "win:CIMDateTime",
    "win:ETWTIME",
    "win:Xml",
    "win:ErrorCode",
    "win:Win32Error",
    "win:NTStatus",
    "win:Hresult",
    "win:DateTimeCultureInsensitive",
    "win:Json",
];

/// Default output type for each input type, used when the manifest does not specify one.
const SHOWN: [u8; 22] = [0, 1, 1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 15, 14, 19, 2, 2, 1, 18, 19];

fn name(b: &[u8], at: u32) -> Option<String> {
    if at == 0 {
        return Some(String::new());
    }
    let n = u32_at(b, at as usize)? as usize;
    Some(from_wide(b.get(at as usize + 4..(at as usize).checked_add(n)?)?).trim_end_matches('\0').to_string())
}

impl Manifest {
    fn read(b: &[u8], id: &[u8; 16]) -> Option<Manifest> {
        let word = |at: usize| u32_at(b, at);
        let n = (word(12)? as usize).min(MANY);
        let at = (0..n).map(|i| 16 + i * 20).find(|at| b.get(*at..at + 16) == Some(id))?;
        let head = word(at + 16)? as usize;
        let mut m = Manifest { message: word(head + 8)?, ..Default::default() };
        for i in 0..word(head + 12)?.min(64) as usize {
            let at = word(head + 20 + i * 8)? as usize;
            let kind = b.get(at..at.checked_add(4)?)?;
            let n = word(at + 8)? as usize;
            if n > MANY {
                return None;
            }
            let (from, size) = match kind {
                b"CHAN" => (at + 12, 16),
                b"KEYW" => (at + 12, 16),
                b"LEVL" | b"OPCO" => (at + 12, 12),
                b"TASK" => (at + 12, 28),
                b"EVNT" => (at + 16, 48),
                _ => continue,
            };
            let all = b.get(from..)?.get(..n * size)?;
            let named = |e: &[u8]| {
                let w = |at: usize| u32_at(e, at).unwrap();
                let (value, name_at, message) = match kind {
                    b"CHAN" => (w(8) as u64, w(4), w(12)),
                    b"KEYW" => (u64_at(e, 0).unwrap(), w(12), w(8)),
                    b"TASK" => (w(0) as u64, w(24), w(4)),
                    _ => (w(0) as u64, w(8), w(4)),
                };
                let id = if kind == b"TASK" { e[8..24].try_into().unwrap() } else { [0; 16] };
                Some(Named { value, name: name(b, name_at)?, message, id })
            };
            let list = match kind {
                b"CHAN" => &mut m.channels,
                b"KEYW" => &mut m.keywords,
                b"LEVL" => &mut m.levels,
                b"OPCO" => &mut m.opcodes,
                b"TASK" => &mut m.tasks,
                _ => {
                    m.events = all.chunks_exact(size).map(event).collect();
                    continue;
                }
            };
            *list = all.chunks_exact(size).map(named).collect::<Option<_>>()?
        }
        m.all = b.to_vec();
        Some(m)
    }

    pub fn event(&self, id: u32, version: Option<u32>) -> Option<&Event> {
        self.events
            .iter()
            .filter(|e| e.id & 0xffff == id && version.is_none_or(|v| v == e.version))
            .max_by_key(|e| e.version)
    }

    fn items(&self, template: u32) -> Option<(Vec<Item>, usize)> {
        let (b, at) = (&self.all, template as usize);
        if at == 0 || b.get(at..at + 4)? != b"TEMP" {
            return None;
        }
        let (n, own, list) = (u32_at(b, at + 8)?, u32_at(b, at + 12)?, u32_at(b, at + 16)? as usize);
        let one = |i: usize| {
            let at = list + i * 20;
            let half = |o: usize| u16_at(b, at + o);
            let flags = u32_at(b, at)?;
            Some(Item {
                flags,
                kind: *b.get(at + 4)?,
                shown: *b.get(at + 5)?,
                count: half(12)?,
                len: half(14)?,
                inner: (half(4)?, half(6)?),
                name: name(b, u32_at(b, at + 16)?)?,
            })
        };
        let all = (0..own.max(n).min(4096) as usize).map(one).collect::<Option<_>>()?;
        Some((all, n as usize))
    }

    pub fn form(&self, template: u32) -> Option<&[u8]> {
        let at = template as usize;
        let end = at.checked_add(u32_at(&self.all, at + 4)? as usize)?;
        let list = u32_at(&self.all, at + 16)? as usize;
        self.all.get(at + 40..if list > at { list.min(end) } else { end })
    }

    pub fn kinds(&self, template: u32) -> Vec<u8> {
        let Some((all, n)) = self.items(template) else { return vec![] };
        all.iter().take(n).filter(|i| i.flags & STRUCT == 0).map(|i| i.kind).collect()
    }

    pub fn template(&self, template: u32) -> Option<String> {
        let (all, n) = self.items(template)?;
        let mut o = String::from("<template xmlns=\"http://schemas.microsoft.com/win/2004/08/events\">\r\n");
        let called = |i: u16| all.get(i as usize).map_or(String::new(), |i| i.name.clone());
        let line = |o: &mut String, i: &Item, before: &str| {
            *o +=
                &format!("{before}<data name=\"{}\" inType=\"win:{}\"", i.name, IN.get(i.kind as usize).unwrap_or(&""));
            let shown = if i.shown == 0 { *SHOWN.get(i.kind as usize).unwrap_or(&0) } else { i.shown };
            *o += &format!(" outType=\"{}\"", OUT.get(shown as usize).unwrap_or(&""));
            number(o, "count", i.flags, i.count, [FIXED_COUNT, COUNT_IN], &called);
            number(o, "length", i.flags, i.len, [FIXED_LEN, LEN_IN], &called);
            *o += "/>\r\n"
        };
        for i in all.iter().take(n) {
            if i.flags & STRUCT == 0 {
                line(&mut o, i, "  ");
                continue;
            }
            o += &format!("  <struct name=\"{}\"", i.name);
            number(&mut o, "count", i.flags, i.count, [FIXED_COUNT, COUNT_IN], &called);
            o += ">\r\n";
            for k in all.iter().skip(i.inner.0 as usize).take(i.inner.1 as usize) {
                line(&mut o, k, "    ")
            }
            o += "  </struct>\r\n"
        }
        Some(o + "</template>\r\n")
    }
}

fn number(o: &mut String, what: &str, flags: u32, n: u16, [fixed, field]: [u32; 2], called: &impl Fn(u16) -> String) {
    if flags & field != 0 {
        *o += &format!(" {what}=\"{}\"", called(n))
    } else if flags & fixed != 0 {
        *o += &format!(" {what}=\"{n}\"")
    }
}

fn event(e: &[u8]) -> Event {
    let w = |at: usize| u32_at(e, at).unwrap();
    let keywords = u64_at(e, 8).unwrap();
    let message = w(16);
    let id = u16_at(e, 0).unwrap() as u32;
    let id = if keywords & CLASSIC != 0 && message & 0xffff == id { message } else { id };
    Event {
        id,
        version: e[2] as u32,
        channel: e[3] as u32,
        level: e[4] as u32,
        opcode: e[5] as u32,
        task: u16_at(e, 6).unwrap() as u32,
        keywords,
        message,
        template: w(20),
    }
}

#[derive(Clone, Default)]
pub struct Lately(Vec<((crate::vfs::Id, [u8; 16]), Option<Arc<Manifest>>)>);
impl pretend_keep::State for Lately {
    fn put(&self, _: &mut pretend_keep::Out) {}
    fn get(_: &mut pretend_keep::In) -> Result<Self, pretend_keep::Bad> {
        Ok(Lately::default())
    }
}

impl Windows {
    pub fn described(&mut self, m: &mut Machine, p: &'static table::Publisher) -> Option<Arc<Manifest>> {
        if p.resource.is_empty() {
            return None;
        }
        let id = rpc::uuid(p.guid);
        let node = m.sys.world.files.find(&load::vfs_path(&services::spelled(&p.path(p.resource))))?;
        let key = (node, id);
        let all = &mut Arc::make_mut(&mut self.log).lately.0;
        if let Some(i) = all.iter().position(|x| x.0 == key) {
            let x = all.remove(i);
            all.push(x);
            return all.last().unwrap().1.clone();
        }
        let d = m.file_whole(node);
        let read = || {
            let d = d.as_ref()?;
            let pe = Pe::read(d).ok()?;
            let r = pe.resources(d).into_iter().find(|r| matches!(&r.kind, Name::Text(t) if t == "WEVT_TEMPLATE"))?;
            let b = pe.slice(d, r.rva);
            Manifest::read(&b[..b.len().min(r.size as usize)], &id)
        };
        let r = read().map(Arc::new);
        if all.len() > 11 {
            all.remove(0);
        }
        all.push((key, r.clone()));
        r
    }
}

pub fn typed(kinds: &[u8], texts: &[String]) -> Vec<binxml::Val> {
    let kind = |i: usize| kinds.get(i).copied().unwrap_or(kind::TEXT);
    let of = |(i, t): (usize, &String)| binxml::Val::of(if kind(i) == 16 { kind::HEX64 } else { kind(i) }, t);
    texts.iter().enumerate().map(of).collect()
}
