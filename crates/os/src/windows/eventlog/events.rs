//! The newer event log protocol, see [MS-EVEN6]: channels, publishers, their settings, and event
//! queries.

use super::table::{table, Channel};
use super::*;
use query::{Part, NO_PATH};
use rpc::uuid;

const NO_CHANNEL: u32 = 15007;
const NOT_SUPPORTED: u32 = 50;
pub const DENIED: u32 = 5;
const BAD_HANDLE: u32 = 6;
const BAD_VALUE: u32 = 87;
const NO_ROOM: u32 = 122;
const USUAL_SIZE: u64 = 1_052_672;

#[derive(Clone, Debug, PartialEq, Keep)]
pub enum Value {
    None,
    Yes(bool),
    Number(u32),
    Long(u64),
    Text(String),
    Id([u8; 16]),
    Numbers(Vec<u32>),
    Longs(Vec<u64>),
    Texts(Vec<String>),
    Ids(Vec<[u8; 16]>),
}

#[derive(Clone, Debug, Default, Keep)]
pub struct Asked {
    logs: Arc<Vec<String>>,
    /// Index of the log and record number, or the index in `filed` for a log file.
    hits: Arc<Vec<(u16, u32)>>,
    filed: Arc<Vec<binxml::Node>>,
    at: usize,
    back: bool,
}

#[derive(Clone, Debug, Default, Keep)]
pub struct Heard {
    log: String,
    text: String,
    next: Vec<u32>,
    waits: (u32, u32),
}

pub fn call(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let o = Ndr::new();
    let optional = |a: &mut In| if a.ptr()? { a.text() } else { Ok(String::new()) };
    let fail = |[e, sub, at]: [u32; 3]| Ok(Ndr::new().raw(&[0; 40]).u32(0).ptr(false).u32s(&[e, sub, at, e]));
    const TOLERANT: u32 = 0x1000;
    match op {
        9 | 10 | 24..=27 => publisher::call(w, m, op, a),
        // EvtRpcRegisterRemoteSubscription
        0 => {
            let (log, text, mark, how) = (optional(a)?, a.text()?, optional(a)?, a.u32()?);
            let parts = match w.questions(m, &log, &text, how & TOLERANT != 0) {
                Ok(p) => p,
                Err(e) => return fail(e),
            };
            if parts.iter().any(|p| table().channel(&p.log).is_some_and(|c| c.kind > 1)) {
                return fail([NOT_SUPPORTED, 0, 0]);
            }
            let marks = bookmark(&mark);
            let mut next = vec![];
            for p in &parts {
                let (first, all) = w.log(m, &p.log.to_lowercase());
                next.push(match how & 3 {
                    1 => *first + all.len() as u32,
                    2 => *first,
                    _ => marks.iter().find(|b| b.0.eq_ignore_ascii_case(&p.log)).map_or(*first, |b| b.1 as u32 + 1),
                })
            }
            let logs: Vec<String> = parts.into_iter().map(|p| p.log).collect();
            let o =
                o.raw(&w.rpc.add(Held::Heard(Heard { log, text, next, waits: (0, 0) }))).raw(&w.rpc.add(Held::Control));
            Ok(channels(o, &logs).u32s(&[0, 0, 0, 0]))
        }
        // EvtRpcRemoteSubscriptionNextAsync, its synchronous form, and the wait for new events
        1..=3 => {
            let h = a.handle()?;
            let n = if op == 3 { 0 } else { a.u32()? };
            if !matches!(w.rpc.get(&h), Some(Held::Heard(_))) {
                return Ok(if op == 3 { o.u32s(&[0, 0, 0, BAD_HANDLE]) } else { batch(&[], BAD_HANDLE) });
            }
            match w.heard(m, &h, op, n) {
                Some(o) => Ok(o),
                None if op == 2 => Ok(batch(&[], 0)),
                None => {
                    if let Some(Held::Heard(s)) = w.rpc.get(&h).cloned() {
                        w.rpc.put(&h, Held::Heard(Heard { waits: (op, n), ..s }))
                    }
                    Err(No::Later(h))
                }
            }
        }
        4 => Ok(o.raw(&w.rpc.add(Held::Control)).u32(0)),
        14 => Ok(o.u32(0)),
        // EvtRpcRegisterLogQuery
        5 => {
            let (log, text, how) = (optional(a)?, a.text()?, a.u32()?);
            let log = if how & 2 != 0 && !log.is_empty() { format!("file://{log}") } else { log };
            let q = w
                .questions(m, &log, &text, how & TOLERANT != 0)
                .and_then(|parts| w.answer(m, &parts, how & 0x200 != 0));
            let q = match q {
                Ok(q) => q,
                Err(e) => return fail(e),
            };
            let logs = q.logs.clone();
            let o = o.raw(&w.rpc.add(Held::Asked(q))).raw(&w.rpc.add(Held::Control));
            Ok(channels(o, &logs).u32s(&[0, 0, 0, 0]))
        }
        // EvtRpcQueryNext
        11 => {
            let (h, n) = (a.handle()?, a.u32()?);
            let Some(Held::Asked(mut q)) = w.rpc.get(&h).cloned() else { return Ok(batch(&[], BAD_HANDLE)) };
            let (mut all, mut size) = (vec![], 0);
            while all.len() < n.min(1000) as usize && q.at < q.hits.len() && size < 0x4_0000 {
                let (l, number) = q.hits[q.at];
                q.at += 1;
                let node = if q.filed.is_empty() {
                    w.message_at(m, &q.logs[l as usize], number)
                } else {
                    q.filed.get(number as usize).cloned()
                };
                let Some(node) = node else { continue };
                let mut ids = vec![0; q.logs.len()];
                ids[l as usize] = node.system("EventRecordID").and_then(|v| v.number()).unwrap_or(0);
                let b = record(&node, l, &ids, q.back, true);
                size += b.len();
                all.push(b)
            }
            w.rpc.put(&h, Held::Asked(q));
            Ok(batch(&all, 0))
        }
        // EvtRpcQuerySeek
        12 => {
            const NOWHERE: u32 = 15012;
            const STRICT: u32 = 0x1_0000;
            let h = a.handle()?;
            let (by, mark) = (a.u64()? as i64, optional(a)?);
            let (_, how) = (a.u32()?, a.u32()?);
            let said = |e: u32| Ok(Ndr::new().u32s(&[e, 0, 0, e]));
            let Some(Held::Asked(mut q)) = w.rpc.get(&h).cloned() else { return said(BAD_HANDLE) };
            let all = q.hits.len() as i64;
            let from = match how & 7 {
                1 => 0,
                2 => all - 1,
                3 => q.at as i64,
                4 => {
                    let marks = bookmark(&mark);
                    let there = |&(l, n): &(u16, u32)| {
                        marks.iter().any(|b| b.1 == n as u64 && b.0.eq_ignore_ascii_case(&q.logs[l as usize]))
                    };
                    match q.hits.iter().position(there) {
                        Some(i) => i as i64,
                        None if how & STRICT != 0 => return said(NOWHERE),
                        None => 0,
                    }
                }
                _ => return said(BAD_VALUE),
            };
            let to = from.saturating_add(by);
            if how & 7 == 1 && by < 0 || how & 7 == 2 && by > 0 {
                return said(BAD_VALUE);
            }
            if how & STRICT != 0 && !(0..all).contains(&to) {
                return said(NOWHERE);
            }
            q.at = to.clamp(0, all) as usize;
            w.rpc.put(&h, Held::Asked(q));
            said(0)
        }
        // EvtRpcClearLog
        6 => {
            a.handle()?;
            let (log, copy) = (a.text()?, optional(a)?);
            let e = w.clear_channel(m, &log, &copy);
            Ok(o.u32s(&[e, 0, 0, e]))
        }
        // EvtRpcExportLog
        7 => {
            a.handle()?;
            let (log, text, to, how) = (optional(a)?, a.text()?, a.text()?, a.u32()?);
            let from = if how & 2 != 0 && !log.is_empty() { format!("file://{log}") } else { log.clone() };
            let q = w.questions(m, &from, &text, how & TOLERANT != 0).and_then(|parts| w.answer(m, &parts, false));
            let e = match q {
                Err(e) => return Ok(o.u32s(&[e[0], e[1], e[2], e[0]])),
                Ok(q) => w.export(m, &q, &to, how & 0x2000 != 0),
            };
            if e == 0 {
                let log = if log.is_empty() { "several logs" } else { &log };
                let only = if text == "*" { String::new() } else { format!(" that match {text}") };
                m.event(What::Process {
                    text: format!("copied the messages of the event log {log}{only} to {to}").into(),
                })
            }
            Ok(o.u32s(&[e, 0, 0, e]))
        }
        8 => {
            w.partial(m, "an exported event log gets no message texts");
            Ok(o.u32s(&[0, 0, 0, 0]))
        }
        13 => lsa::close(w, a),
        // EvtRpcOpenLogHandle
        17 => {
            let (name, how) = (a.text()?, a.u32()?);
            if how & 1 == 0 {
                return Ok(match w.log_file(m, &name) {
                    Ok(_) => o.raw(&w.rpc.add(Held::Channel(format!("file://{name}").into()))).u32s(&[0, 0, 0, 0]),
                    Err(e) => o.raw(&[0; 20]).u32s(&[0, 0, 0, e]),
                });
            }
            let e = match table().channel(&name) {
                None => NO_CHANNEL,
                Some(c) if !w.may_channel(m, c, 1) => DENIED,
                Some(c) => return Ok(o.raw(&w.rpc.add(Held::Channel(c.name.as_str().into()))).u32s(&[0, 0, 0, 0])),
            };
            Ok(o.raw(&[0; 20]).u32s(&[0, 0, 0, e]))
        }
        // EvtRpcGetLogFileInfo
        18 => {
            let h = a.handle()?;
            let (what, room) = (a.u32()?, a.u32()?.min(0x7_ffff));
            let nothing = |n: u32, e: u32| Ndr::new().sized(&vec![0; room as usize]).align(4).u32s(&[n, e]);
            let Some(Held::Channel(name)) = w.rpc.get(&h).cloned() else { return Ok(nothing(0, BAD_HANDLE)) };
            let (value, kind) = match w.log_state(m, &name, what) {
                Some(v) => v,
                None => return Ok(nothing(0, BAD_VALUE)),
            };
            if room < 16 {
                return Ok(nothing(16, NO_ROOM));
            }
            let b = Bytes::new().u64(value).u32(0).u32(kind).to(room as usize);
            Ok(o.sized(&b.0).align(4).u32s(&[16, 0]))
        }
        // EvtRpcGetChannelList
        19 => {
            a.u32()?;
            Ok(names(table().channels.iter().map(|c| &*c.name).collect()))
        }
        // EvtRpcGetChannelConfig
        20 => {
            let name = a.text()?;
            let c = table().channel(&name);
            let e = match c {
                _ if name.is_empty() => NO_PATH,
                None => NO_CHANNEL,
                Some(c) if !w.may_channel(m, c, 1) => DENIED,
                Some(c) => return Ok(values(w.settings(c)).u32s(&[0, 0, 0, 0])),
            };
            Ok(o.u32(0).ptr(false).u32s(&[e, 0, 0, e]))
        }
        // EvtRpcPutChannelConfig
        21 => {
            let (name, _) = (a.text()?, a.u32()?);
            let new = variants(a)?;
            let e = w.set_channel(m, &name, new);
            Ok(o.u32s(&[e, 0, 0, e]))
        }
        // EvtRpcGetPublisherList
        22 => {
            a.u32()?;
            Ok(names(table().publishers.iter().map(|p| p.name).collect()))
        }
        // EvtRpcGetPublisherListForChannel
        23 => {
            let name = a.text()?;
            if table().channel(&name).is_none() {
                return Ok(o.u32(0).ptr(false).u32s(&[NO_CHANNEL, 0, 0, NO_CHANNEL]));
            }
            let writes = |p: &&table::Publisher| p.channels.iter().any(|c| c.0.eq_ignore_ascii_case(&name));
            Ok(names(table().publishers.iter().filter(writes).map(|p| p.name).collect()))
        }
        _ => Err(No::Unknown(String::new())),
    }
}

impl Windows {
    fn may_channel(&self, m: &Machine, c: &Channel, want: u32) -> bool {
        self.judge(m, &c.sd(), want, &[1, 2, 0, 0xf_0007], 0).is_ok()
    }

    fn log_state(&mut self, m: &mut Machine, name: &str, what: u32) -> Option<(u64, u32)> {
        const LONG: u32 = 10;
        const TIME: u32 = 17;
        let time = |ns: u64| binxml::TO_1970 + ns / 100;
        let made = time(root::INSTALLED);
        let (first, n, changed, size) = if let Some(path) = name.strip_prefix("file://") {
            let all = self.log_file(m, path).ok()?;
            let first = all.first().and_then(|e| e.system("EventRecordID")?.number()).unwrap_or(0);
            let id = m.sys.world.files.find(&load::vfs_path(path));
            (first, all.len(), time(m.unix()), id.and_then(|i| m.sys.world.files.get(i)).map_or(0, |n| n.len()))
        } else {
            let (first, all) = self.log(m, &name.to_lowercase());
            let size = 0x1000 + (all.len() as u64 * 400).div_ceil(0x1_0000).max(1) * 0x1_0000;
            (if all.is_empty() { 0 } else { *first as u64 }, all.len(), all.last().map_or(made, |r| r.time), size)
        };
        Some(match what {
            0 => (made, TIME),
            1 | 2 => (changed, TIME),
            3 => (size, LONG),
            4 => (0x20, 8),
            5 => (n as u64, LONG),
            6 => (first, LONG),
            7 => (0, 13),
            _ => return None,
        })
    }

    fn questions(&mut self, m: &Machine, log: &str, text: &str, tolerant: bool) -> Result<Vec<Part>, [u32; 3]> {
        let mut parts = query::read(log, text)?;
        let mut wrong = None;
        parts.retain_mut(|p| {
            let own = p.log.strip_prefix("file://").and_then(|f| {
                let (dir, name) = f.rsplit_once('\\')?;
                dir.to_lowercase()
                    .ends_with(r"\winevt\logs")
                    .then(|| name.strip_suffix(".evtx").unwrap_or(name).replace("%4", "/"))
            });
            if let Some(own) = own.filter(|o| table().channel(o).is_some()) {
                p.log = own
            }
            let e = match table().channel(&p.log) {
                _ if p.log.starts_with("file://") => return true,
                None => NO_CHANNEL,
                Some(c) if !self.may_channel(m, c, 1) => DENIED,
                Some(_) => return true,
            };
            wrong.get_or_insert([e, 0, 0]);
            false
        });
        match wrong {
            Some(e) if !tolerant || parts.is_empty() => Err(e),
            _ => Ok(parts),
        }
    }

    fn answer(&mut self, m: &mut Machine, parts: &[Part], back: bool) -> Result<Asked, [u32; 3]> {
        let now = m.unix() / 100 + binxml::TO_1970;
        let mut hits: Vec<(u64, u16, u32)> = vec![];
        let mut filed = vec![];
        for (i, p) in parts.iter().enumerate() {
            let i = i as u16;
            if let Some(path) = p.log.strip_prefix("file://") {
                for e in self.log_file(m, path).map_err(|e| [e, 0, 0])? {
                    if p.fits(&e, now) {
                        let t = e.node("System").and_then(|s| s.node("TimeCreated")?.attr("SystemTime")?.number());
                        hits.push((t.unwrap_or(0), i, filed.len() as u32));
                        filed.push(e)
                    }
                }
                continue;
            }
            let log = p.log.to_lowercase();
            let (first, n) = {
                let l = self.log(m, &log);
                (l.0, l.1.len())
            };
            for k in 0..n {
                let r = self.log(m, &log).1[k].time;
                if p.all() || self.message_at(m, &log, first + k as u32).is_some_and(|e| p.fits(&e, now)) {
                    hits.push((r, i, first + k as u32))
                }
            }
        }
        if parts.len() > 1 {
            hits.sort_by_key(|h| h.0)
        }
        if back {
            hits.reverse()
        }
        let hits = hits.into_iter().map(|h| (h.1, h.2)).collect();
        Ok(Asked {
            logs: Arc::new(parts.iter().map(|p| p.log.clone()).collect()),
            hits: Arc::new(hits),
            filed: Arc::new(filed),
            at: 0,
            back,
        })
    }

    fn message_at(&mut self, m: &mut Machine, log: &str, number: u32) -> Option<binxml::Node> {
        let log = log.to_lowercase();
        let (first, all) = self.log(m, &log);
        let r = all.get(number.checked_sub(*first)? as usize)?.clone();
        Some(self.event_node(m, &log, number, &r))
    }

    fn heard(&mut self, m: &mut Machine, h: &[u8; 20], op: u32, n: u32) -> Option<Ndr> {
        let Some(Held::Heard(s)) = self.rpc.get(h) else { return None };
        let (mut s, now) = (s.clone(), m.unix() / 100 + binxml::TO_1970);
        let parts = query::read(&s.log, &s.text).ok()?;
        let mut all = vec![];
        'all: for (i, p) in parts.iter().enumerate().take(s.next.len()) {
            loop {
                let (first, list) = self.log(m, &p.log.to_lowercase());
                let end = *first + list.len() as u32;
                let at = s.next[i].max(*first);
                s.next[i] = at;
                if at >= end || op != 3 && all.len() >= n.min(1000) as usize {
                    break;
                }
                let event = self.message_at(m, &p.log, at).filter(|e| p.fits(e, now));
                if op == 3 && event.is_some() {
                    all.push(vec![]);
                    break 'all;
                }
                s.next[i] = at + 1;
                if let Some(e) = event {
                    let mut ids = vec![0; parts.len()];
                    ids[i] = at as u64;
                    all.push(record(&e, i as u16, &ids, false, false))
                }
            }
        }
        s.waits = (0, 0);
        self.rpc.put(h, Held::Heard(s));
        if all.is_empty() {
            return None;
        }
        Some(if op == 3 { Ndr::new().u32s(&[0, 0, 0, 0]) } else { batch(&all, 0) })
    }

    pub fn tell_listeners(&mut self, m: &mut Machine) {
        let waits = |h: &Held| if let Held::Heard(s) = h { s.waits.0 != 0 } else { false };
        let mut some = false;
        for id in self.rpc.which(waits) {
            let Some(Held::Heard(s)) = self.rpc.get(&id).cloned() else { continue };
            match self.heard(m, &id, s.waits.0, s.waits.1) {
                Some(o) => {
                    some = true;
                    self.rpc.later(id, m.now(), o.b)
                }
                None => {
                    if let Some(Held::Heard(new)) = self.rpc.get(&id).cloned() {
                        self.rpc.put(&id, Held::Heard(Heard { waits: s.waits, ..new }))
                    }
                }
            }
        }
        if some {
            self.settle(m)
        }
    }

    fn log_file(&mut self, m: &mut Machine, path: &str) -> Result<Vec<binxml::Node>, u32> {
        let at = load::vfs_path(path);
        let Some(id) = m.sys.world.files.find(&at) else {
            let up = at.rsplit_once('/').is_some_and(|u| m.sys.world.files.find(u.0).is_some());
            return Err(if up { 2 } else { 3 });
        };
        if self.file_access(m, id, 1, false).is_err() {
            return Err(DENIED);
        }
        let d = m.file_whole(id).ok_or(NO_LOG_FILE)?;
        let (all, bad) = file::read(&d).ok_or(NO_LOG_FILE)?;
        if bad > 0 {
            self.partial(m, format!("{bad} invalid messages in {path} are left out"))
        }
        Ok(all)
    }

    fn export(&mut self, m: &mut Machine, q: &Asked, to: &str, over: bool) -> u32 {
        let mut all = vec![];
        for (l, n) in q.hits.iter() {
            all.extend(if q.filed.is_empty() {
                self.message_at(m, &q.logs[*l as usize], *n)
            } else {
                q.filed.get(*n as usize).cloned()
            })
        }
        let at = load::vfs_path(to);
        let Some(up) = at.rsplit_once('/').and_then(|u| m.sys.world.files.find(u.0)) else { return 3 };
        if m.sys.world.files.find(&at).is_some() && !over {
            return EXISTS;
        }
        if self.file_access(m, up, 2, false).is_err() {
            return DENIED;
        }
        let (d, lost) = file::made(&all);
        if lost > 0 {
            self.partial(m, format!("{lost} messages are too long for file {to}"))
        }
        if m.may_write(d.len() as u64).is_err() {
            return FULL_DISK;
        }
        let mut node = crate::vfs::Node::file(d, 0o644);
        node.times = [m.unix(); 4];
        if m.sys.world.files.put(&at, node).is_err() {
            return DENIED;
        }
        m.sys.world.files.note(at, "created");
        0
    }

    pub fn clear_channel(&mut self, m: &mut Machine, log: &str, copy: &str) -> u32 {
        let c = match table().channel(log) {
            _ if log.is_empty() => return NO_PATH,
            None => return NO_CHANNEL,
            Some(c) => c,
        };
        if !self.may_channel(m, c, 4) {
            m.event(What::Process { text: format!("tried to clear the event log {}, access denied", c.name).into() });
            return DENIED;
        }
        if !copy.is_empty() {
            let all = [Part { log: c.name.clone(), wanted: vec![query::Path::read("*").unwrap()], not: vec![] }];
            let e = self.answer(m, &all, false).map_or_else(|e| e[0], |q| self.export(m, &q, copy, false));
            if e != 0 {
                return e;
            }
        }
        self.clear_log(m, &c.name, copy);
        0
    }

    fn settings(&self, c: &Channel) -> Vec<Value> {
        let mut all = usual(c);
        for (i, v) in self.log.changed.get(&c.name.to_lowercase()).into_iter().flatten() {
            all[*i as usize] = v.clone()
        }
        all
    }

    pub fn log_on(&self, log: &str) -> bool {
        table().channel(log).is_none_or(|c| self.settings(c)[0] == Value::Yes(true))
    }

    fn set_channel(&mut self, m: &mut Machine, name: &str, new: Vec<Value>) -> u32 {
        const NAMES: [&str; 11] = [
            "on",
            "isolation",
            "kind",
            "owner",
            "classic",
            "access list",
            "retention",
            "backup",
            "size",
            "file",
            "level",
        ];
        let Some(c) = table().channel(name) else { return NO_CHANNEL };
        if !self.may_channel(m, c, 4) {
            m.event(What::Process { text: format!("tried to change the event log {}, access denied", c.name).into() });
            return DENIED;
        }
        let old = self.settings(c);
        for (i, v) in new.into_iter().enumerate().take(old.len()) {
            if v == Value::None || v == old[i] {
                continue;
            }
            if (1..5).contains(&i) || i == 0 && c.owner.is_none() {
                return BAD_VALUE;
            }
            let text = match &v {
                Value::Yes(on) if i == 0 => {
                    format!("switched the event log {} {}", c.name, if *on { "on" } else { "off" })
                }
                v => format!(
                    "changed the event log {}, {} is now {v:?}",
                    c.name,
                    NAMES.get(i).unwrap_or(&"a setting of its buffers")
                ),
            };
            m.event(What::Process { text: text.into() });
            let all = Arc::make_mut(&mut self.log).changed.entry(c.name.to_lowercase()).or_default();
            all.insert(i as u32, v);
        }
        0
    }
}

const NO_LOG_FILE: u32 = 1287;
pub const EXISTS: u32 = 80;
pub const FULL_DISK: u32 = 112;

fn channels(o: Ndr, logs: &[String]) -> Ndr {
    let n = logs.len() as u32;
    let o = logs.iter().fold(o.u32(n).ptr(true).u32(n), |o, _| o.ptr(true).u32(0));
    logs.iter().fold(o, |o, l| o.text(l)).align(4)
}

fn batch(all: &[Vec<u8>], e: u32) -> Ndr {
    let n = all.len() as u32;
    let mut o = Ndr::new().u32(n).ptr(true).u32(n);
    let mut at = 0;
    for b in all {
        o = o.u32(at);
        at += b.len() as u32
    }
    o = all.iter().fold(o.ptr(true).u32(n), |o, b| o.u32(b.len() as u32));
    o.u32(at).ptr(true).sized(&all.concat()).align(4).u32(e)
}

fn record(event: &binxml::Node, log: u16, ids: &[u64], back: bool, asked: bool) -> Vec<u8> {
    let mut x = vec![];
    binxml::write(&mut x, event, None);
    let b = Bytes::new().to(16).u32(x.len() as u32).raw(&x).u32(asked as u32);
    let b = if asked { b.u32(0) } else { b };
    let mark = b.0.len() as u32;
    let size = 24 + ids.len() as u32 * 8;
    let head = [size, 24, ids.len() as u32, log as u32, back as u32, 24];
    let b = head.iter().fold(b, |b, v| b.u32(*v));
    let mut b = ids.iter().fold(b, |b, id| b.u64(*id));
    for (i, v) in [b.0.len() as u32, 16, 16, mark].into_iter().enumerate() {
        b.put32(i * 4, v)
    }
    b.0
}

fn bookmark(t: &str) -> Vec<(String, u64)> {
    let list = crate::windows::manifest::xml(t);
    let one =
        |k: &crate::windows::manifest::Tag| Some((k.get("Channel")?.to_string(), k.get("RecordId")?.parse().ok()?));
    list.map_or(vec![], |l| l.kids.iter().filter_map(one).collect())
}

fn names(all: Vec<&str>) -> Ndr {
    let n = all.len() as u32;
    let o = Ndr::new().u32(n).ptr(true).u32(n);
    let o = all.iter().fold(o, |o, _| o.ptr(true));
    all.iter().fold(o, |o, l| o.text(l)).u32s(&[0, 0, 0, 0])
}

fn usual(c: &Channel) -> Vec<Value> {
    use Value::*;
    let number = |letter: char, usual: u32| Number(c.setting(letter).map_or(usual, |v| v as u32));
    let direct = c.kind > 1;
    let file = format!(
        r"%SystemRoot%\System32\Winevt\Logs\{}.{}",
        c.name.replace('/', "%4"),
        if direct { "etl" } else { "evtx" }
    );
    vec![
        Yes(c.on),
        Number(c.isolation),
        Number(c.kind),
        Text(c.owner.map_or("", |p| table().publishers[p].name).into()),
        Yes(c.owner.is_none()),
        Text(c.access.into()),
        Yes(c.setting('r').is_some_and(|r| r != 0)),
        Yes(false),
        Long(c.setting('m').unwrap_or(USUAL_SIZE)),
        Text(file),
        c.setting('l').map_or(None, |v| Number(v as u32)),
        c.setting('k').map_or(None, Long),
        c.more.split(' ').find_map(|m| m.strip_prefix('g')).map_or(None, |g| Id(uuid(g))),
        number('b', 64),
        Number(0),
        Number(16),
        Number(1000),
        number('c', 0),
        Number(1),
        None,
        Number(1),
    ]
}

pub fn values(all: Vec<Value>) -> Ndr {
    let n = all.len() as u32;
    list(Ndr::new().u32(n).ptr(true), all)
}

pub fn list(o: Ndr, all: Vec<Value>) -> Ndr {
    let mut o = o.u32(all.len() as u32).align(8);
    for v in &all {
        o = o.align(8);
        let many = |o: Ndr, kind: u32, n: usize| o.u32s(&[kind, 0, kind, n as u32]).ptr(true);
        o = match v {
            Value::None => o.u32s(&[0, 0, 0, 0]),
            Value::Yes(b) => o.u32s(&[1, 0, 1, *b as u32]),
            Value::Number(v) => o.u32s(&[2, 0, 2, *v]),
            Value::Long(v) => o.u32s(&[3, 0, 3, 0]).u64(*v),
            Value::Text(_) => o.u32s(&[4, 0, 4]).ptr(true),
            Value::Id(_) => o.u32s(&[5, 0, 5]).ptr(true),
            Value::Numbers(v) => many(o, 7, v.len()),
            Value::Longs(v) => many(o, 8, v.len()),
            Value::Texts(v) => many(o, 9, v.len()),
            Value::Ids(v) => many(o, 10, v.len()),
        }
    }
    for v in &all {
        o = match v {
            Value::Text(t) => o.text(t),
            Value::Id(id) => o.align(4).raw(id),
            Value::Numbers(v) => o.u32(v.len() as u32).u32s(v),
            Value::Longs(v) => v.iter().fold(o.u32(v.len() as u32).align(8), |o, v| o.u64(*v)),
            Value::Texts(v) => {
                let o = v.iter().fold(o.u32(v.len() as u32), |o, _| o.ptr(true));
                v.iter().fold(o, |o, t| o.text(t))
            }
            Value::Ids(v) => o.u32(v.len() as u32).raw(&v.concat()),
            _ => o,
        }
    }
    o.align(4)
}

pub fn variants(a: &mut In) -> Result<Vec<Value>, No> {
    let n = a.u32()?;
    if !a.ptr()? {
        return Ok(vec![]);
    }
    if a.u32()? != n || n > 1024 {
        return Err(No::Garbled);
    }
    let mut all = vec![];
    for _ in 0..n {
        a.align(8);
        let (kind, _, _) = (a.u32()?, a.u32()?, a.u32()?);
        all.push(match kind {
            0 => (a.u32()?, Value::None).1,
            1 => Value::Yes(a.u32()? != 0),
            2 => Value::Number(a.u32()?),
            3 => Value::Long(a.u64()?),
            4 => {
                if a.ptr()? {
                    Value::Text(String::new())
                } else {
                    Value::None
                }
            }
            5 => {
                if a.ptr()? {
                    Value::Id([0; 16])
                } else {
                    Value::None
                }
            }
            _ => return Err(No::Unknown(format!("a value list of type {kind} is not supported"))),
        })
    }
    for v in &mut all {
        match v {
            Value::Text(t) => *t = a.text()?,
            Value::Id(id) => {
                a.align(4);
                id.copy_from_slice(&a.raw(16)?)
            }
            _ => {}
        }
    }
    Ok(all)
}

pub fn read_values(a: &mut In) -> Result<Vec<String>, No> {
    let text = |v| match v {
        Value::Text(t) => t,
        Value::Yes(v) => v.to_string(),
        Value::Number(v) => v.to_string(),
        Value::Long(v) => v.to_string(),
        Value::Id(v) => format!("{{{}}}", rpc::uuid_text(&v)),
        _ => String::new(),
    };
    Ok(variants(a)?.into_iter().map(text).collect())
}
