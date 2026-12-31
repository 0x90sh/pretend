//! Publisher metadata: files, names, event definitions, and rendering of event messages.

use super::events::{values, Value};
use super::manifest::{Event, Manifest, Named, CLASSIC};
use super::table::{table, Publisher};
use super::*;

/// The service returns `ERROR_FILE_NOT_FOUND` here, not `ERROR_EVT_PUBLISHER_METADATA_NOT_FOUND`.
const NOBODY: u32 = 2;
const NO_TEXT: u32 = 15027;
const NO_ID: u32 = 15028;
const NO_VALUE: u32 = 15029;
const NO_LOCALE: u32 = 15033;
const ALL: usize = 29;
const NAMES: &str = r"%SystemRoot%\System32\wevtapi.dll";
const ERRORS: &str = r"%SystemRoot%\System32\kernel32.dll";

#[derive(Default)]
pub struct Source {
    pub publisher: Option<&'static Publisher>,
    pub messages: String,
    pub parameters: String,
    categories: String,
    log: Option<&'static str>,
}

impl Windows {
    pub fn writer(&self, name: &str) -> Option<Source> {
        let key = |l: &str| format!(r"{}\EventLog\{l}\{name}", services::ROOT);
        let old = LOGS.iter().find(|l| self.reg.find(&key(l)).is_some());
        let said = |v: &str| old.and_then(|l| self.reg.text(&key(l), v));
        let p = table().publisher(name).or_else(|| table().by_guid(&said("ProviderGuid")?));
        let (messages, parameters) = match p {
            Some(p) => (p.path(p.message), p.path(p.parameter)),
            None => (said("EventMessageFile")?, said("ParameterMessageFile").unwrap_or_default()),
        };
        let categories = said("CategoryMessageFile").unwrap_or_default();
        Some(Source { publisher: p, messages, parameters, categories, log: old.copied() })
    }

    fn description(&mut self, m: &mut Machine, r: &Record) -> Option<(Arc<Manifest>, Event)> {
        let p = self.writer(&r.source)?.publisher?;
        let d = self.described(m, p)?;
        let e = d.event(r.id & 0xffff, r.version).cloned()?;
        Some((d, e))
    }

    pub fn event_text(&mut self, m: &mut Machine, r: &Record) -> Option<String> {
        let s = self.writer(&r.source)?;
        let id = match r.version {
            Some(_) => self.description(m, r)?.1.message,
            None => r.id,
        };
        let t = s.messages.split(';').find_map(|f| m.message(f, id, &r.texts))?;
        Some(m.parameters(&t, &s.parameters))
    }

    pub fn event_node(&mut self, m: &mut Machine, log: &str, number: u32, r: &Record) -> binxml::Node {
        use binxml::{kind, Node, Val};
        let n = |kind: u8, v: u64| {
            Val::new(
                kind,
                &v.to_le_bytes()[..match kind {
                    kind::U8 => 1,
                    kind::U16 => 2,
                    kind::U32 => 4,
                    _ => 8,
                }],
            )
        };
        let p = self.writer(&r.source).and_then(|s| s.publisher);
        let described = r.version.and_then(|_| self.description(m, r));
        let e = described.as_ref().map_or_else(
            || {
                let (level, more) = match r.kind {
                    1 => (2, 0),
                    2 => (3, 0),
                    8 => (0, 0x20_0000_0000_0000),
                    16 => (0, 0x10_0000_0000_0000),
                    _ => (4, 0),
                };
                Event { level, keywords: CLASSIC | more, task: r.category as u32, ..Default::default() }
            },
            |d| {
                let mut e = d.1.clone();
                if r.category != 0 {
                    e.task = r.category as u32
                }
                if e.keywords & CLASSIC != 0 {
                    e.level = match r.kind {
                        1 => 2,
                        2 => 3,
                        _ => 4,
                    }
                }
                if r.kind == 8 || r.kind == 16 {
                    (e.level, e.keywords) =
                        (0, e.keywords | if r.kind == 8 { 0x20_0000_0000_0000 } else { 0x10_0000_0000_0000 })
                }
                e
            },
        );
        let classic = e.keywords & CLASSIC != 0;
        let mut from = Node::new("Provider").with("Name", Val::text(p.map_or(&r.source, |p| p.name)));
        if let Some(p) = p {
            from = from.with("Guid", Val::text(&format!("{{{}}}", p.guid)));
            if classic {
                from = from.with("EventSourceName", Val::text(&r.source))
            }
        }
        let mut id = Node::new("EventID");
        if classic {
            id = id.with("Qualifiers", n(kind::U16, r.id as u64 >> 16))
        }
        let mut s = Node::new("System");
        s.add(from);
        s.add(id.say(n(kind::U16, r.id as u64 & 0xffff)));
        for (name, kind, v) in [
            ("Version", kind::U8, e.version as u64),
            ("Level", kind::U8, e.level as u64),
            ("Task", kind::U16, e.task as u64),
            ("Opcode", kind::U8, e.opcode as u64),
            ("Keywords", kind::HEX64, e.keywords),
        ] {
            s.add(Node::new(name).say(n(kind, v)))
        }
        s.add(Node::new("TimeCreated").with("SystemTime", n(kind::TIME, r.time)));
        s.add(Node::new("EventRecordID").say(n(kind::U64, number as u64)));
        s.add(Node::new("Correlation"));
        s.add(
            Node::new("Execution")
                .with("ProcessID", n(kind::U32, r.from.0 as u64))
                .with("ThreadID", n(kind::U32, r.from.1 as u64)),
        );
        s.add(Node::new("Channel").say(Val::text(table().channel(log).map_or(log, |c| &c.name))));
        s.add(Node::new("Computer").say(Val::text(&m.sys.world.host)));
        let who = Node::new("Security");
        s.add(if r.who.is_empty() { who } else { who.with("UserID", Val::new(kind::SID, &r.who)) });
        let body = described.as_ref().and_then(|(d, e)| {
            let mut kinds = d.kinds(e.template);
            kinds.truncate(256);
            let mut vals = manifest::typed(&kinds, &r.texts);
            vals.resize(kinds.len().max(vals.len()), Val::default());
            if let Some(i) = kinds.iter().position(|k| *k == kind::BYTES).filter(|i| *i > 0) {
                vals[i] = Val::new(kind::BYTES, &r.data);
                vals[i - 1] = n(kind::U32, r.data.len() as u64)
            }
            let body = binxml::fill(d.form(e.template)?, vals)?;
            if body.name.ends_with("Data") {
                return Some(body);
            }
            let mut own = Node::new("UserData");
            own.add(body);
            Some(own)
        });
        let body = body.unwrap_or_else(|| {
            let mut d = Node::new("EventData");
            for t in &r.texts {
                d.add(Node::new("Data").say(Val::text(t)))
            }
            if !r.data.is_empty() {
                d.add(Node::new("Binary").say(Val::new(kind::BYTES, &r.data)))
            }
            d
        });
        let mut all =
            Node::new("Event").with("xmlns", Val::text("http://schemas.microsoft.com/win/2004/08/events/event"));
        all.add(s);
        all.add(body);
        all
    }
}

impl Machine {
    /// Expands references such as `%%1833` from the publisher's parameter file.
    pub fn parameters(&mut self, t: &str, file: &str) -> String {
        if file.is_empty() || !t.contains("%%") {
            return t.into();
        }
        let mut out = String::new();
        let mut rest = t;
        while let Some(at) = rest.find("%%") {
            out += &rest[..at];
            rest = &rest[at + 2..];
            let n = rest.bytes().take(9).take_while(|c| c.is_ascii_digit()).count();
            match rest[..n].parse().ok().and_then(|id| file.split(';').find_map(|f| self.message(f, id, &[]))) {
                Some(t) => out += &t,
                None => out += &format!("%%{}", &rest[..n]),
            }
            rest = &rest[n..]
        }
        out + rest
    }
}

fn bare(e: u32) -> Ndr {
    Ndr::new().raw(&[0; 20]).u32s(&[e, 0, 0, e])
}

fn nothing() -> Vec<Value> {
    vec![Value::None; ALL]
}

fn fill(at: usize, all: &[Named], number: impl Fn(&[Named]) -> Value) -> Vec<Value> {
    let mut v = nothing();
    if all.is_empty() {
        return v;
    }
    v[at] = Value::Texts(all.iter().map(|n| n.name.clone()).collect());
    v[at + 1] = number(all);
    v[at + 2] = Value::Numbers(all.iter().map(|n| n.message).collect());
    v
}

pub fn call(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let o = Ndr::new();
    let optional = |a: &mut In| if a.ptr()? { a.text() } else { Ok(String::new()) };
    let held = |w: &Windows, h: &[u8; 20]| {
        if let Some(Held::Publisher(name)) = w.rpc.get(h) {
            Some(name.clone())
        } else {
            None
        }
    };
    match op {
        // EvtRpcGetPublisherMetadata
        24 => {
            let (name, file) = (optional(a)?, optional(a)?);
            if !file.is_empty() {
                w.partial(
                    m,
                    format!("the descriptions stored with log file {file} are ignored, those of the system are used"),
                )
            }
            let Some(s) = (if name.is_empty() { Some(Source::default()) } else { w.writer(&name) }) else {
                return Ok(values(nothing()).raw(&bare(NOBODY).b));
            };
            let mut v = nothing();
            v[0] = Value::Id([0; 16]);
            let text = |t: String| if t.is_empty() { Value::None } else { Value::Text(t) };
            v[2] = text(s.parameters);
            v[3] = text(s.messages);
            let mut logs = vec![];
            if let Some(p) = s.publisher {
                v[0] = Value::Id(rpc::uuid(p.guid));
                v[1] = text(p.path(p.resource));
                let d = w.described(m, p);
                for (i, (c, id)) in p.channels.iter().enumerate() {
                    let known = d.as_ref().and_then(|d| d.channels.iter().find(|k| k.name.eq_ignore_ascii_case(c)));
                    let own =
                        table().channel(c).and_then(|c| c.owner).is_some_and(|o| table().publishers[o].name == p.name);
                    logs.push((c.clone(), [i as u32, *id, !own as u32, known.map_or(u32::MAX, |k| k.message)]))
                }
            } else if let Some(l) = s.log {
                logs.push((l.to_string(), [u32::MAX, OLD_LOG, 1, u32::MAX]))
            }
            v[7] = Value::Texts(logs.iter().map(|l| l.0.clone()).collect());
            for i in 0..4 {
                v[8 + i] = Value::Numbers(logs.iter().map(|l| l.1[i]).collect())
            }
            let h = w.rpc.add(Held::Publisher(name.into()));
            Ok(values(v).raw(&h).u32s(&[0, 0, 0, 0]))
        }
        // EvtRpcGetPublisherResourceMetadata
        25 => {
            let (h, what) = (a.handle()?, a.u32()?);
            let Some(name) = held(w, &h) else {
                return Ok(values(nothing()).u32s(&[st::INVALID_HANDLE & 0xffff, 0, 0, 6]));
            };
            let d = w.writer(&name).and_then(|s| s.publisher).and_then(|p| w.described(m, p));
            let d = d.unwrap_or_default();
            let small = |all: &[Named]| Value::Numbers(all.iter().map(|n| n.value as u32).collect());
            let v = match what {
                4 => {
                    let mut v = nothing();
                    v[4] = Value::Text(String::new());
                    v
                }
                5 => {
                    let mut v = nothing();
                    v[5] = Value::Number(if d.events.is_empty() && d.message == 0 { u32::MAX } else { d.message });
                    v
                }
                12 => fill(13, &d.levels, small),
                16 => {
                    let mut v = fill(18, &d.tasks, small);
                    v[17] = std::mem::replace(&mut v[18], Value::Ids(d.tasks.iter().map(|t| t.id).collect()));
                    v
                }
                21 => fill(22, &d.opcodes, small),
                25 => fill(26, &d.keywords, |all| Value::Longs(all.iter().map(|n| n.value).collect())),
                _ => return Ok(values(nothing()).u32s(&[87, 0, 0, 87])),
            };
            Ok(values(v).u32s(&[0, 0, 0, 0]))
        }
        // EvtRpcGetEventMetadataEnum
        26 => {
            let h = a.handle()?;
            let Some(name) = held(w, &h) else { return Ok(bare(6)) };
            if w.writer(&name).and_then(|s| s.publisher).and_then(|p| w.described(m, p)).is_none() {
                return Ok(bare(NOBODY));
            }
            Ok(o.raw(&w.rpc.add(Held::Described(name, 0))).u32s(&[0, 0, 0, 0]))
        }
        // EvtRpcGetNextEventMetadata
        27 => {
            let h = a.handle()?;
            let (_, n) = (a.u32()?, a.u32()?);
            let Some(Held::Described(name, at)) = w.rpc.get(&h).cloned() else {
                return Ok(o.u32(0).ptr(false).u32s(&[6, 0, 0, 6]));
            };
            let d = w.writer(&name).and_then(|s| s.publisher).and_then(|p| w.described(m, p)).unwrap_or_default();
            let list: Vec<&Event> = d.events.iter().skip(at as usize).take(n.min(100) as usize).collect();
            w.rpc.put(&h, Held::Described(name, at + list.len() as u32));
            let n = list.len() as u32;
            let mut o = o.u32(n).ptr(true).u32(n);
            for _ in &list {
                o = o.u32(9).ptr(true)
            }
            for e in list {
                let old = e.keywords & CLASSIC != 0;
                let template = d.template(e.template).unwrap_or_else(|| manifest::EMPTY.into());
                let v =
                    [e.id, e.version, e.channel, e.level, if old { 0 } else { e.opcode }, e.task].map(Value::Number);
                let v = v
                    .into_iter()
                    .chain([Value::Long(e.keywords), Value::Number(e.message), Value::Text(template)])
                    .collect();
                o = events::list(o, v)
            }
            Ok(o.u32s(&[0, 0, 0, 0]))
        }
        // EvtRpcMessageRender, and its variant without a publisher
        9 | 10 => {
            let s = if op == 9 {
                let h = a.handle()?;
                let Some(name) = held(w, &h) else { return Ok(o.u32s(&[0, 0, 0, 6, 0, 0, 6])) };
                w.writer(&name).unwrap_or_default()
            } else {
                Source::default()
            };
            let n = a.u32()?;
            if a.u32()? != n {
                return Err(No::Garbled);
            }
            let id = a.raw(n as usize)?;
            let message = a.u32()?;
            let vals = events::read_values(a)?;
            let (flags, _) = (a.u32()?, a.u32()?);
            let id: [u8; 16] = id.try_into().map_err(|_| No::Garbled)?;
            let r = w.render(m, &s, &id, message, &vals, flags);
            let (text, missing) = match r {
                Ok(t) => t,
                Err(e) => return Ok(o.u32s(&[0, 0, 0, e, 0, flags, 0])),
            };
            let b = to_wide(&format!("{text}\0"));
            let n = b.len() as u32;
            Ok(o.u32s(&[n, n]).ptr(true).sized(&b).u32s(&[if missing { NO_VALUE } else { 0 }, 0, missing as u32, 0]))
        }
        _ => Err(No::Unknown(String::new())),
    }
}

const OLD_LOG: u32 = 9;

impl Windows {
    fn render(
        &mut self,
        m: &mut Machine,
        s: &Source,
        id: &[u8; 16],
        message: u32,
        vals: &[String],
        what: u32,
    ) -> Result<(String, bool), u32> {
        let half = |at: usize| u16::from_le_bytes([id[at], id[at + 1]]) as u32;
        let (number, version, level, opcode, task) = (half(0), id[2] as u32, id[4] as u64, id[5] as u32, half(6));
        let keywords = u64::from_le_bytes(id[8..].try_into().unwrap());
        let d = s.publisher.and_then(|p| self.described(m, p));
        let d = d.unwrap_or_default();
        let named = |all: &[Named], v: u64| all.iter().find(|n| n.value == v).map(|n| (n.message, n.name.clone()));
        let within = |m: &mut Machine, files: &str, id: u32| {
            files.split(';').filter(|f| !f.is_empty()).find_map(|f| m.message_raw(f, id))
        };
        let say = |m: &mut Machine, id: u32| within(m, &s.messages, id).or_else(|| m.message_raw(NAMES, id));
        let name = |m: &mut Machine, found: Option<(u32, String)>, usual: u32, e: u32| match found {
            Some((u32::MAX, name)) => Ok((name, false)),
            Some((id, name)) => Ok((say(m, id).unwrap_or(name), false)),
            None => m.message_raw(NAMES, usual).map(|t| (t, false)).ok_or(e),
        };
        match what {
            1 | 8 => {
                let id = if what == 8 {
                    message
                } else if keywords & CLASSIC != 0 {
                    // classic events have qualifiers where newer ones have version and opcode
                    number | (version | opcode << 8) << 16
                } else {
                    let e = d.event(number, Some(version)).or(d.event(number, None));
                    e.ok_or(if s.messages.is_empty() { NO_TEXT } else { NO_ID })?.message
                };
                let t = if s.messages.is_empty() { m.message_raw(NAMES, id) } else { within(m, &s.messages, id) };
                let t = match t {
                    Some(t) => t,
                    None if what == 8 => return Err(NO_LOCALE),
                    None if s.messages.is_empty() => m.message_raw(ERRORS, id).ok_or(NO_TEXT)?,
                    None => return Err(NO_ID),
                };
                let (t, missing) = mui::filled(&t, vals, true);
                Ok((m.parameters(&t, &s.parameters), missing))
            }
            2 => name(m, named(&d.levels, level), 0x5000_0000 | if level == 0 { 4 } else { level as u32 }, NO_ID),
            3 => {
                let found = named(&d.tasks, task as u64);
                match (task, s.publisher) {
                    (1.., None) => {
                        let t = within(m, &s.categories, task).or_else(|| m.message_raw(NAMES, task));
                        t.map(|t| (t, false)).ok_or(NO_ID)
                    }
                    (0, Some(_)) if found.is_none() => Err(NO_TEXT),
                    _ => name(m, found, 0x7000_0000 | task, NO_ID),
                }
            }
            4 => {
                let found =
                    d.opcodes.iter().find(|o| o.value >> 16 == opcode as u64).map(|o| (o.message, o.name.clone()));
                name(m, found, 0x3000_0000 | opcode << 16, NO_ID)
            }
            5 => {
                let mut all = vec![];
                for bit in (0..64).filter(|b| keywords >> b & 1 != 0) {
                    let found = named(&d.keywords, 1 << bit);
                    if let Ok(t) = name(m, found, 0x1000_0001 + bit, NO_ID) {
                        all.push(t.0)
                    }
                }
                if all.is_empty() {
                    return Err(NO_ID);
                }
                Ok((all.join("\0") + "\0", false))
            }
            6 if keywords & CLASSIC != 0 => Err(NO_ID),
            6 => {
                let channel = d.event(number, Some(version)).map_or(id[3] as u32, |e| e.channel);
                let c = d.channels.iter().find(|c| c.value == channel as u64 && channel != 0).ok_or(NO_ID)?;
                name(m, Some((c.message, c.name.clone())), 0, NO_ID)
            }
            7 => {
                let p = s.publisher.ok_or(NO_ID)?;
                name(m, Some((d.message, p.name.into())), 0, NO_ID)
            }
            _ => Err(87),
        }
    }
}
