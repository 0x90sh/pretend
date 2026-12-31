//! The event log service. Logs start with generated entries that are always the same for a given
//! machine.

mod before;
pub mod binxml;
pub mod events;
pub mod file;
pub mod manifest;
pub mod publisher;
pub mod query;
pub mod table;

use super::rpc::{uuid_text, Held, In, Ndr, No, Service};
use super::*;
use crate::event::What;
use pretend_keep::Keep;

pub const LOG: Service =
    Service { id: "82273fdc-e32a-18c3-3f78-827929dc23ea", name: "event log", port: "eventlog", call };

/// The newer protocol for the same logs, see [MS-EVEN6].
pub const EVENTS: Service =
    Service { id: "f6beaff7-1e19-4fbb-9f8f-b89e2018337c", name: "event log", port: "eventlog", call: events::call };

pub const LOGS: [&str; 9] = [
    "Application",
    "HardwareEvents",
    "Internet Explorer",
    "Key Management Service",
    "Security",
    "Setup",
    "System",
    "Windows PowerShell",
    "ForwardedEvents",
];

#[derive(Clone, Default, Keep)]
pub struct Record {
    pub time: u64,
    pub source: String,
    /// Event ID with its qualifiers in the upper half.
    pub id: u32,
    pub kind: u16,
    pub category: u16,
    pub who: Vec<u8>,
    pub texts: Vec<String>,
    pub data: Vec<u8>,
    pub version: Option<u32>,
    pub from: (u32, u32),
}

impl Record {
    pub fn seconds(&self) -> u32 {
        (self.time.saturating_sub(binxml::TO_1970) / 10_000_000) as u32
    }
}

#[derive(Clone, Default, Keep)]
pub struct Book {
    logs: BTreeMap<String, (u32, Vec<Record>)>,
    changed: BTreeMap<String, BTreeMap<u32, events::Value>>,
    lately: manifest::Lately,
}

const FULL: usize = 20_000;

const MOST: u16 = 256;

fn head(a: &mut In) -> Result<bool, No> {
    a.u16()?;
    a.u16()?;
    a.ptr()
}

fn wide(a: &mut In) -> Result<String, No> {
    if head(a)? {
        a.text()
    } else {
        Ok(String::new())
    }
}

fn narrow(a: &mut In) -> Result<String, No> {
    if !head(a)? {
        return Ok(String::new());
    }
    let n = a.u32()? as usize;
    Ok(a.raw(n)?.iter().take_while(|c| **c != 0).map(|c| *c as char).collect())
}

pub fn kind(k: u16) -> &'static str {
    match k {
        1 => "error",
        2 => "warning",
        8 => "good logon",
        16 => "failed logon",
        _ => "information",
    }
}

const ACCESS_DENIED: u32 = st::ACCESS_DENIED;

impl Windows {
    fn log_of(&self, source: &str) -> String {
        let base = format!(r"{}\EventLog", services::ROOT);
        let there =
            |l: &&&str| l.eq_ignore_ascii_case(source) || self.reg.find(&format!(r"{base}\{l}\{source}")).is_some();
        if let Some(l) = LOGS.iter().find(there) {
            return l.to_lowercase();
        }
        let old = |c: &&(String, u32)| LOGS.contains(&&*c.0);
        table::table()
            .publisher(source)
            .and_then(|p| p.channels.iter().find(old))
            .map_or("application".into(), |c| c.0.to_lowercase())
    }

    pub fn log(&mut self, m: &Machine, log: &str) -> &mut (u32, Vec<Record>) {
        let book = Arc::make_mut(&mut self.log);
        if !book.logs.contains_key(log) {
            let first = 1 + (m.sys.world.me.chance as u32 % 900) * 7;
            let old = before::before(m, log);
            book.logs.insert(log.into(), (first, old));
        }
        book.logs.get_mut(log).unwrap()
    }

    pub fn log_event(&mut self, m: &mut Machine, r: Record) {
        let log = self.log_of(&r.source);
        self.log_into(m, &log, r)
    }

    pub fn log_into(&mut self, m: &mut Machine, log: &str, r: Record) {
        if !self.log_on(log) {
            return;
        }
        let l = self.log(m, log);
        l.1.push(r);
        if l.1.len() > FULL {
            l.1.drain(..FULL / 4);
            l.0 += FULL as u32 / 4
        }
        self.tell_listeners(m)
    }

    pub fn log_own(&mut self, m: &mut Machine, log: &str, source: &str, id: u32, version: u32, texts: &[&str]) {
        let texts = texts.iter().map(|t| t.to_string()).collect();
        let time = m.unix() / 100 + binxml::TO_1970;
        let who = self.acting(m).user.bytes();
        self.log_into(
            m,
            log,
            Record {
                time,
                source: source.into(),
                id,
                kind: 4,
                who,
                texts,
                version: Some(version),
                from: (m.pid(), 0),
                ..Default::default()
            },
        )
    }

    pub fn clear_log(&mut self, m: &mut Machine, log: &str, copy: &str) {
        let small = log.to_lowercase();
        let l = self.log(m, &small);
        let n = l.1.len();
        l.0 += n as u32;
        l.1.clear();
        let to = if copy.is_empty() { String::new() } else { format!(", a copy is in {copy}") };
        m.event(What::Process { text: format!("cleared the event log {log}, {n} messages deleted{to}").into() });
        let me = m.sys.world.me.clone();
        let (user, pid) = (self.acting(m), m.pid().to_string());
        let logon = format!("{:#x}", user.logon);
        const SOURCE: &str = "Microsoft-Windows-Eventlog";
        if small == "security" {
            self.log_own(m, "security", SOURCE, 1102, 1, &[&user.user.text(), &me.user, &me.host, &logon, &pid, "0"])
        } else {
            self.log_own(m, "system", SOURCE, 104, 1, &[&me.user, &me.host, log, copy, &pid, "0"])
        }
    }

    pub fn may_log(&self, m: &Machine, log: &str, change: bool) -> bool {
        let admin = self.acting(m).has(&token::sid(5, &[32, 544]), false);
        admin || !change && log != "security"
    }
}

fn bytes(r: &Record, number: u32, pc: &str, ansi: bool) -> Vec<u8> {
    let text = |t: &str| if ansi { t.bytes().chain([0]).collect() } else { to_wide(&format!("{t}\0")) };
    let mut b = Bytes::new().to(56).raw(&text(&r.source)).raw(&text(pc)).pad(4);
    let who = b.0.len() as u32;
    b = b.raw(&r.who);
    let texts = b.0.len() as u32;
    for t in &r.texts {
        b = b.raw(&text(t))
    }
    let data = b.0.len() as u32;
    b = b.raw(&r.data).pad(4);
    let all = b.0.len() as u32 + 4;
    let words = [
        all,
        0x654c_664c,
        number,
        r.seconds(),
        r.seconds(),
        r.id,
        r.kind as u32 | (r.texts.len() as u32) << 16,
        r.category as u32,
        0,
    ];
    let places = [texts, r.who.len() as u32, if r.who.is_empty() { 0 } else { who }, r.data.len() as u32, data];
    for (i, v) in words.iter().chain(&places).enumerate() {
        b.put32(i * 4, *v)
    }
    b.u32(all).0
}

fn call(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let o = Ndr::new();
    // the higher opcodes are the ANSI variants
    let ansi = matches!(op, 12..=18 | 26);
    let text = |a: &mut In| if ansi { narrow(a) } else { wide(a) };
    let known = |w: &Windows, h: &[u8; 20]| match w.rpc.get(h) {
        Some(Held::Log(name, at)) => Some((name.to_string(), *at)),
        _ => None,
    };
    match op {
        2 | 3 => lsa::close(w, a),
        0 | 12 => {
            let h = a.handle()?;
            let copy = if a.ptr()? { text(a)? } else { String::new() };
            let Some((name, _)) = known(w, &h) else { return Ok(o.u32(st::INVALID_HANDLE)) };
            let log = w.log_of(&name);
            let copy = copy.strip_prefix(r"\??\").unwrap_or(&copy);
            Ok(o.u32(match w.clear_channel(m, &log, copy) {
                0 => st::SUCCESS,
                events::DENIED => ACCESS_DENIED,
                events::EXISTS => st::OBJECT_NAME_COLLISION,
                events::FULL_DISK => st::DISK_FULL,
                _ => st::OBJECT_PATH_NOT_FOUND,
            }))
        }
        4 | 5 => {
            let h = a.handle()?;
            let Some((name, _)) = known(w, &h) else { return Ok(o.u32(0).u32(st::INVALID_HANDLE)) };
            let log = w.log_of(&name);
            let (first, all) = w.log(m, &log);
            let v = if op == 4 {
                all.len() as u32
            } else if all.is_empty() {
                0
            } else {
                *first
            };
            Ok(o.u32(v).u32(st::SUCCESS))
        }
        7 | 8 | 14 | 15 => {
            if a.ptr()? {
                if op > 8 {
                    a.ansi()?
                } else {
                    a.text()?
                };
            }
            let name = text(a)?;
            let writes = matches!(op, 8 | 15);
            let secret = w.log_of(&name) == "security";
            let e = match () {
                _ if name.is_empty() || !writes && name.eq_ignore_ascii_case("Parameters") => st::INVALID_PARAMETER,
                _ if writes && secret && !w.acting(m).may(21) => ACCESS_DENIED,
                _ if !writes && secret && !w.may_log(m, "security", false) => st::PRIVILEGE_NOT_HELD,
                _ if !writes && !w.may_log(m, &w.log_of(&name), false) => ACCESS_DENIED,
                _ => return Ok(o.raw(&w.rpc.add(Held::Log(name.into(), 0))).u32(st::SUCCESS)),
            };
            Ok(o.raw(&[0; 20]).u32(e))
        }
        10 | 17 => {
            const SEEK: u32 = 2;
            const BACK: u32 = 8;
            let h = a.handle()?;
            let (how, from, room) = (a.u32()?, a.u32()?, a.u32()? as usize);
            let nothing =
                |need: usize, e: u32| Ndr::new().sized(&vec![0; room.min(0x7_ffff)]).u32(0).u32(need as u32).u32(e);
            let Some((name, at)) = known(w, &h) else { return Ok(nothing(0, st::INVALID_HANDLE)) };
            // exactly one of sequential and seek, and one of forwards and backwards
            if !matches!(how & 3, 1 | 2) || !matches!(how & 12, 4 | 8) {
                return Ok(nothing(0, st::INVALID_PARAMETER));
            }
            let pc = m.sys.world.host.to_string();
            let log = w.log_of(&name);
            let (first, all) = w.log(m, &log);
            let (first, end) = (*first, *first + all.len() as u32);
            let mut n = match (how & SEEK != 0, at) {
                (true, _) => from,
                (_, 0) if how & BACK != 0 => end.wrapping_sub(1),
                (_, 0) => first,
                (_, n) => n,
            };
            if how & SEEK != 0 && !(first..end).contains(&n) {
                return Ok(nothing(0, st::INVALID_PARAMETER));
            }
            let mut b = vec![];
            while (first..end).contains(&n) {
                let one = bytes(&all[(n - first) as usize], n, &pc, ansi);
                if b.len() + one.len() > room.min(0x7_ffff) {
                    if b.is_empty() {
                        return Ok(nothing(one.len(), st::BUFFER_TOO_SMALL));
                    }
                    break;
                }
                b.extend(one);
                n = if how & BACK != 0 { n - 1 } else { n + 1 }
            }
            if b.is_empty() {
                return Ok(nothing(0, st::END_OF_FILE));
            }
            w.rpc.put(&h, Held::Log(name.into(), n));
            let len = b.len() as u32;
            Ok(o.sized(&Bytes(b).to(room.min(0x7_ffff)).0).u32(len).u32(0).u32(st::SUCCESS))
        }
        11 | 18 | 25 | 26 => {
            let h = a.handle()?;
            let old = matches!(op, 11 | 18);
            let e = |e: u32| if old { Ndr::new().u32s(&[0, 0, e]) } else { Ndr::new().u32s(&[0, e]) };
            let Some((name, _)) = known(w, &h) else { return Ok(e(st::INVALID_HANDLE)) };
            a.raw(if old { 4 } else { 8 })?;
            let (k, category) = (a.u16()?, a.u16()?);
            let (id, n, size) = (a.u32()?, a.u16()?, a.u32()?);
            text(a)?;
            let who = if a.ptr()? { a.sid()?.bytes() } else { vec![] };
            let mut texts = vec![];
            if a.ptr()? {
                if a.u32()? != n as u32 || n > MOST {
                    return Err(No::Garbled);
                }
                let there: Vec<bool> = (0..n).map(|_| a.ptr()).collect::<Result<_, _>>()?;
                for _ in there.iter().filter(|t| **t) {
                    texts.push(text(a)?)
                }
            }
            let mut data = vec![];
            if a.ptr()? {
                let n = a.u32()?;
                if n != size {
                    return Err(No::Garbled);
                }
                data = a.raw(n as usize)?
            }
            let t = format!("event log: {} {} from {name}: {}", kind(k), id & 0xffff, texts.join(" | "));
            m.event(What::Process { text: t.into() });
            let time = m.unix() / 100 + binxml::TO_1970;
            let from = (m.pid(), m.tid());
            w.log_event(m, Record { time, source: name, id, kind: k, category, who, texts, data, version: None, from });
            Ok(e(st::SUCCESS))
        }
        22 => {
            let h = a.handle()?;
            let (level, room) = (a.u32()?, a.u32()?);
            let e = match () {
                _ if known(w, &h).is_none() => st::INVALID_HANDLE,
                _ if level != 0 => st::INVALID_LEVEL,
                _ if room < 4 => st::BUFFER_TOO_SMALL,
                _ => 0,
            };
            Ok(o.sized(&vec![0; room.min(0x400) as usize])
                .u32(if e == 0 || e == st::BUFFER_TOO_SMALL { 4 } else { 0 })
                .u32(e))
        }
        23 => Ok(o.u32(st::SUCCESS)),
        _ => Err(No::Unknown(format!("in interface {}", uuid_text(&rpc::uuid(LOG.id))))),
    }
}
