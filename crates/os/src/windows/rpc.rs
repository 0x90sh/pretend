//! Local RPC services, as `rpcrt4.dll` calls them over ALPC: messages, bindings and 32-bit NDR. The
//! interfaces are listed in [`SERVICES`].

use super::*;
use pretend_keep::Keep;

#[derive(Clone, Copy)]
pub struct Service {
    pub id: &'static str,
    pub name: &'static str,
    /// Port below `\RPC Control`, empty for a service that is only reached through a pipe, see
    /// [`wire`].
    pub port: &'static str,
    pub call: fn(&mut Windows, &mut Machine, u32, &mut In) -> Result<Ndr, No>,
}

pub const SERVICES: &[Service] = &[
    lsa::LOOKUP,
    policy::POLICY,
    policy::ROOTS,
    policy::GROUPS,
    logon::LOGON,
    scm::SERVICE,
    dns::RESOLVER,
    dhcp::DHCP,
    dhcp::DHCP6,
    audio::DEVICES,
    audio::STREAMS,
    audio::POLICY,
    epm::LIST,
    epm::FILTER,
    nsi::WATCH,
    proxy::PROXY,
    eventlog::LOG,
    eventlog::EVENTS,
    sam::ACCOUNTS,
    netapi::WORKSTATION,
    netapi::SERVER,
    netapi::ROLE,
    com::OBJECTS,
    com::RUNNING,
    com::CLASSES,
    activate::SERVERS,
    activate::HOSTS,
    catalog::SERVICE,
    lsm::SESSIONS,
    lsm::LISTS,
    lsm::NOTES,
    lsm::CHANGES,
    lsm::PUBLIC,
    lsm::ONE,
    lsm::TOKENS,
    spool::PRINTERS,
    epm::OWN,
    services::HOST,
    dpapi::PROTECT,
    keyiso::KEYS,
    dcom::REFERENCES,
    wmi::ALL[0],
    wmi::ALL[1],
    wmi::ALL[2],
    wmi::ALL[3],
    wmi::ALL[4],
    wmi::ALL[5],
    wmi::ALL[6],
    wmi::ALL[7],
    schedule::TASKS,
    networks::ALL[0],
    networks::ALL[1],
    networks::ALL[2],
    networks::ALL[3],
    networks::ALL[4],
    networks::ALL[5],
    networks::ALL[6],
    webcache::CACHE,
    elevate::LAUNCH,
    compat::WATCH,
    wmi::ALL[8],
    wmi::ALL[9],
    vault::VAULT,
    power::PLANS,
    ras::LINES,
    wlan::CARDS,
    firewall::RULES,
    appx::PACKAGES,
    networks::NOTES,
    epm::MANAGE,
];

pub enum No {
    Garbled,
    Later([u8; 20]),
    Unknown(String),
    Out(Out),
}

impl From<Out> for No {
    fn from(o: Out) -> No {
        No::Out(o)
    }
}

pub struct In {
    b: Vec<u8>,
    at: usize,
    pub object: [u8; 16],
}

impl In {
    pub fn new(b: &[u8]) -> In {
        In { b: b.to_vec(), at: 0, object: [0; 16] }
    }

    pub fn u32s(&mut self, n: usize) -> Result<(), No> {
        (0..n).try_for_each(|_| self.u32().map(|_| ()))
    }

    pub fn skip_to(&mut self, n: usize) -> Result<(), No> {
        self.align(n);
        Ok(())
    }

    pub fn raw(&mut self, n: usize) -> Result<Vec<u8>, No> {
        let r = self.at.checked_add(n).and_then(|e| self.b.get(self.at..e)).ok_or(No::Garbled)?.to_vec();
        self.at += n;
        Ok(r)
    }

    pub fn align(&mut self, n: usize) {
        self.at = self.at.next_multiple_of(n)
    }

    pub fn u16(&mut self) -> Result<u16, No> {
        self.align(2);
        Ok(u16::from_le_bytes(self.raw(2)?.try_into().unwrap()))
    }

    pub fn u32(&mut self) -> Result<u32, No> {
        self.align(4);
        Ok(u32::from_le_bytes(self.raw(4)?.try_into().unwrap()))
    }

    pub fn u64(&mut self) -> Result<u64, No> {
        self.align(8);
        Ok(u64::from_le_bytes(self.raw(8)?.try_into().unwrap()))
    }

    pub fn place(&self) -> usize {
        self.at
    }

    pub fn taken(&self, from: usize) -> Vec<u8> {
        self.b[from..self.at].to_vec()
    }

    pub fn left(&self) -> usize {
        self.b.len().saturating_sub(self.at)
    }

    pub fn rest(&mut self, n: usize) -> &[u8] {
        let from = self.at.min(self.b.len());
        self.at = self.b.len().saturating_sub(n).max(from);
        &self.b[from..self.at]
    }

    pub fn ptr(&mut self) -> Result<bool, No> {
        Ok(self.u32()? != 0)
    }

    pub fn handle(&mut self) -> Result<[u8; 20], No> {
        self.align(4);
        Ok(self.raw(20)?.try_into().unwrap())
    }

    /// Maximum count, offset and actual count, followed by the characters of `size` bytes each.
    fn letters(&mut self, size: usize) -> Result<Vec<u8>, No> {
        let (_, first, n) = (self.u32()?, self.u32()?, self.u32()? as usize);
        if first != 0 || n > self.b.len() {
            return Err(No::Garbled);
        }
        self.raw(n * size)
    }

    pub fn text(&mut self) -> Result<String, No> {
        Ok(from_wide(&self.letters(2)?).trim_end_matches('\0').to_string())
    }

    pub fn ansi(&mut self) -> Result<String, No> {
        Ok(self.letters(1)?.iter().take_while(|c| **c != 0).map(|c| *c as char).collect())
    }

    pub fn sid(&mut self) -> Result<token::Sid, No> {
        let n = self.u32()? as usize;
        if n > 15 {
            return Err(No::Garbled);
        }
        token::Sid::read(&self.raw(8 + n * 4)?).ok_or(No::Garbled)
    }
}

/// Writes results in NDR. The targets of embedded pointers follow the structure that contains them.
#[derive(Default)]
pub struct Ndr {
    pub b: Vec<u8>,
    pub things: Vec<(u32, u32)>,
    refs: u32,
}

impl Ndr {
    pub fn new() -> Ndr {
        Ndr::default()
    }

    pub fn align(mut self, n: usize) -> Ndr {
        self.b.resize(self.b.len().next_multiple_of(n), 0);
        self
    }

    pub fn u8(self, v: u8) -> Ndr {
        self.raw(&[v])
    }

    pub fn u16(self, v: u16) -> Ndr {
        let mut s = self.align(2);
        s.b.extend(v.to_le_bytes());
        s
    }

    pub fn u32(self, v: u32) -> Ndr {
        let mut s = self.align(4);
        s.b.extend(v.to_le_bytes());
        s
    }

    pub fn u64(self, v: u64) -> Ndr {
        let mut s = self.align(8);
        s.b.extend(v.to_le_bytes());
        s
    }

    pub fn u32s(self, v: &[u32]) -> Ndr {
        v.iter().fold(self, |s, v| s.u32(*v))
    }

    pub fn raw(mut self, v: &[u8]) -> Ndr {
        self.b.extend(v);
        self
    }

    pub fn ptr(mut self, there: bool) -> Ndr {
        self.refs += there as u32;
        let v = if there { 0x2_0000 + self.refs * 4 } else { 0 };
        self.u32(v)
    }

    pub fn unicode(self, s: &str) -> Ndr {
        let n = to_wide(s).len() as u16;
        self.u16(n).u16(n + 2).ptr(true)
    }

    pub fn name(self, s: &str) -> Ndr {
        let w = to_wide(s);
        let n = w.len() as u32 / 2;
        self.u32(n + 1).u32(0).u32(n).raw(&w)
    }

    pub fn text(self, s: &str) -> Ndr {
        let w = to_wide(&format!("{s}\0"));
        let n = w.len() as u32 / 2;
        self.u32(n).u32(0).u32(n).raw(&w)
    }

    pub fn ansi(self, s: &str) -> Ndr {
        let mut b: Vec<u8> = s.chars().map(|c| if (c as u32) < 256 { c as u8 } else { b'?' }).collect();
        b.push(0);
        self.u32(b.len() as u32).u32(0).u32(b.len() as u32).raw(&b)
    }

    pub fn sid(self, s: &token::Sid) -> Ndr {
        self.u32(s.1.len() as u32).raw(&s.bytes())
    }

    pub fn sized(self, b: &[u8]) -> Ndr {
        self.u32(b.len() as u32).raw(b)
    }
}

#[derive(Clone, Debug, Keep)]
pub enum Held {
    Policy(u32),
    Logon,
    Com { pid: u32 },
    Object { pid: u32 },
    Account(sam::Thing, u32),
    Printers,
    Log(Arc<str>, u32),
    Channel(Arc<str>),
    Publisher(Arc<str>),
    Described(Arc<str>, u32),
    Asked(eventlog::events::Asked),
    Heard(eventlog::events::Heard),
    Control,
    Services(u32),
    Service(Arc<str>, u32),
    Orders(u32),
    Status(Arc<str>, u32),
    Vault(u8),
    Wireless,
    Firewall(bool),
    NewServices(scm::Listener),
    Filter,
    Sound(u64),
    SoundSession(u64),
    SoundPrograms(bool),
    Loudness(bool),
    Interfaces(u32, Arc<Vec<Vec<u8>>>),
    Session(u32),
    Sessions,
    Method(wmi::methods::Wait),
    Web(webcache::Open),
    Events(wmi::Next),
    Watch { pid: u32, part: u8, table: u32 },
}

type Id = [u8; 20];
#[derive(Clone, Copy, Keep)]
pub struct Origin {
    pub port: u32,
    pub context: u64,
    pub call: u32,
    pub message: u32,
    pub thread: u32,
}

#[derive(Clone, Default, Keep)]
pub struct Handles {
    count: u32,
    held: BTreeMap<Id, Held>,
    open: Vec<(Id, Origin)>,
    news: Vec<(Id, u64, Vec<u8>)>,
}

impl Handles {
    pub fn tell(&mut self, which: impl Fn(&Held) -> bool, due: u64, words: &[u8]) {
        let who = self.which(which);
        self.news.extend(who.into_iter().map(|id| (id, due, words.to_vec())))
    }

    pub fn later(&mut self, id: Id, due: u64, words: Vec<u8>) {
        self.news.retain(|n| n.0 != id);
        self.news.push((id, due, words))
    }

    pub fn not_later(&mut self, id: &Id) {
        self.news.retain(|n| n.0 != *id)
    }

    pub fn put(&mut self, id: &Id, h: Held) {
        self.held.insert(*id, h);
    }

    pub fn any(&self, which: impl Fn(&Held) -> bool) -> bool {
        self.held.values().any(which)
    }

    pub fn give_up(&mut self, port: u32, message: u32) -> bool {
        let before = self.open.len();
        self.open.retain(|(_, o)| (o.port, o.message) != (port, message));
        self.open.len() < before
    }

    pub fn next_news(&self) -> Option<u64> {
        self.news.iter().filter(|n| self.open.iter().any(|o| o.0 == n.0)).map(|n| n.1).min()
    }

    pub fn add(&mut self, h: Held) -> [u8; 20] {
        self.count += 1;
        let mix = (self.count as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut b = [0; 20];
        b[4..12].copy_from_slice(&mix.to_le_bytes());
        b[12..20].copy_from_slice(&(mix.rotate_left(29) ^ 0x8d5a_41c3_7be2_90f4).to_le_bytes());
        self.held.insert(b, h);
        b
    }

    pub fn get(&self, h: &[u8; 20]) -> Option<&Held> {
        self.held.get(h)
    }

    pub fn all(&self) -> impl Iterator<Item = &Held> {
        self.held.values()
    }

    pub fn which(&self, f: impl Fn(&Held) -> bool) -> Vec<Id> {
        self.held.iter().filter(|(_, h)| f(h)).map(|(id, _)| *id).collect()
    }

    pub fn forget(&mut self, which: impl Fn(&Held) -> bool) -> bool {
        let before = self.held.len();
        self.held.retain(|_, h| !which(h));
        self.held.len() < before
    }

    pub fn remove(&mut self, h: &[u8; 20]) -> Option<Held> {
        self.held.remove(h)
    }
}

#[derive(Clone, Default, Keep)]
pub struct Line {
    port: Arc<str>,
    bound: BTreeMap<u32, Result<usize, Arc<str>>>,
}

#[derive(Default)]
pub struct Reply {
    pub words: Vec<u8>,
    pub long: Vec<u8>,
    pub things: Vec<(u32, u32)>,
}

pub type Said = Option<Reply>;
impl Line {
    pub fn name(&self) -> &str {
        &self.port
    }
}

/// RID of the account a service runs under: 18 LocalSystem, 19 LocalService, 20 NetworkService, 0
/// the user.
pub fn account(port: &str) -> u32 {
    let has = |list: &[&Service]| list.iter().any(|s| s.port == port);
    match () {
        _ if has(&[
            &eventlog::EVENTS,
            &audio::DEVICES,
            &audio::STREAMS,
            &dhcp::DHCP,
            &dhcp::DHCP6,
            &epm::FILTER,
            &nsi::WATCH,
            &proxy::PROXY,
        ]) =>
        {
            19
        }
        _ if has(&[&catalog::SERVICE, &dns::RESOLVER, &epm::LIST]) => 20,
        _ if has(&[&webcache::CACHE]) => 0,
        _ => 18,
    }
}

pub fn find_port(name: &str) -> Option<Line> {
    let name = name.strip_prefix(r"\RPC Control\")?;
    let known = SERVICES.iter().map(|s| s.port).chain(KNOWN.iter().map(|k| k.0));
    let fits = |p: &str| match p.strip_suffix('*') {
        Some(start) => name.get(..start.len()).is_some_and(|n| n.eq_ignore_ascii_case(start)),
        None => p.eq_ignore_ascii_case(name),
    };
    let port = known.into_iter().find(|p| !p.is_empty() && fits(p))?;
    Some(Line { port: port.into(), ..Default::default() })
}

/// Services of a real system that are not implemented. The first call that needs an answer stops the
/// program.
const KNOWN: &[(&str, &str)] = &[("actkernel", "COM activation"), ("ubpmtaskhostchannel", "the task scheduler")];

pub fn uuid(s: &str) -> [u8; 16] {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    let b: Vec<u8> = (0..16).map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap()).collect();
    [b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]
}

pub fn uuid_text(b: &[u8]) -> String {
    let h = |r: &[usize]| r.iter().map(|i| format!("{:02x}", b[*i])).collect::<String>();
    format!("{}-{}-{}-{}-{}", h(&[3, 2, 1, 0]), h(&[5, 4]), h(&[7, 6]), h(&[8, 9]), h(&[10, 11, 12, 13, 14, 15]))
}

/// Message types, stored in the first word after the port header.
pub const REQUEST: u32 = 0;
pub const BIND: u32 = 1;
pub const RESPONSE: u32 = 3;
const CANCEL: u32 = 4;
const GONE: u32 = 5;
const CANCELLED: u32 = 1223;
/// Offset of the arguments in requests and responses.
const HEAD: usize = 0x68;
const ANSWER: usize = 0x40;
pub fn answer(
    w: &mut Windows,
    m: &mut Machine,
    from: Origin,
    line: &mut Line,
    b: &[u8],
    long: &[u8],
) -> Result<Said, Out> {
    // offsets count from the start of the message, which includes the 0x28 bytes of the port header
    let at = |i: usize| b.get(i - 0x28..i - 0x24).map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()));
    match at(0x28) {
        BIND if b.len() >= 0x48 => {
            let id = &b[0xc..0x1c];
            let version = (at(0x44) as u16, at(0x44) >> 16);
            let what = SERVICES
                .iter()
                .position(|s| uuid(s.id) == *id && (*s.port == *line.port || s.id == epm::MANAGE.id))
                .ok_or_else(|| {
                    let whose = KNOWN.iter().find(|k| k.0 == &*line.port).map_or(&*line.port, |k| k.1);
                    format!("interface {} {}.{} of {whose}", uuid_text(id), version.0, version.1).into()
                });
            if at(0x48) & 1 == 0 {
                return unknown(format!(
                    "interface {} is only requested with 64-bit NDR, which is not supported",
                    uuid_text(id)
                ));
            }
            line.bound.insert(at(0x4c) & 0xffff, what);
            let mut r = Bytes(b.to_vec());
            r.put32(0x48 - 0x28, 1);
            Ok(Some(Reply { words: r.0, ..Default::default() }))
        }
        REQUEST if b.len() >= HEAD - 0x28 => {
            let (call, op) = (at(0x34), at(0x3c));
            // LARGE: only the size is stored here, the arguments are in the view
            let args = if at(0x30) & 4 != 0 { &long[..long.len().min(at(HEAD) as usize)] } else { &b[HEAD - 0x28..] };
            let s = match line.bound.get(&at(0x38)) {
                Some(Ok(i)) => &SERVICES[*i],
                Some(Err(name)) => return unknown(format!("function {op} of {name}: {}", dump(args))),
                None => return unknown(format!("a request to {} without a binding", line.port)),
            };
            let mut input = In::new(args);
            input.object.copy_from_slice(&b[0x58 - 0x28..HEAD - 0x28]);
            let out = match (s.call)(w, m, op, &mut input) {
                Ok(o) => o,
                Err(No::Later(handle)) => {
                    w.rpc.open.push((handle, Origin { call, ..from }));
                    w.settle(m);
                    return Ok(None);
                }
                Err(No::Out(o)) => return Err(o),
                Err(No::Garbled) => {
                    return unknown(format!("unreadable arguments for function {op} of {}: {}", s.name, dump(args)))
                }
                Err(No::Unknown(note)) => {
                    return unknown(format!("function {op} of {}: {note} {}", s.name, dump(args)))
                }
            };
            w.settle(m);
            let (words, long) = whole(call, out.b);
            Ok(Some(Reply { words, long, things: out.things }))
        }
        CANCEL | GONE => Ok(None),
        t => unknown(format!("unsupported message of type {t} at {}: {}", line.port, dump(b))),
    }
}

fn head(call: u32) -> Bytes {
    Bytes::new().u32(RESPONSE).u32(0).u32(0).u32(call).u32(0).u32(0)
}

fn whole(call: u32, words: Vec<u8>) -> (Vec<u8>, Vec<u8>) {
    if words.len() + ANSWER > 0x1000 {
        let mut head = head(call).u32(words.len() as u32).u32(0);
        head.put32(8, 4);
        return (head.0, words);
    }
    (head(call).raw(&words).to(0x84 - 0x28).0, vec![])
}

impl Windows {
    pub fn settle(&mut self, m: &mut Machine) {
        let now = m.now();
        self.look_for_events(m);
        self.look_at_tasks(m);
        for (id, from) in std::mem::take(&mut self.rpc.open) {
            if let Some(Held::Events(next)) = self.rpc.get(&id).cloned() {
                match wmi::come(self, m, &next) {
                    Ok(None) => {
                        self.rpc.open.push((id, from));
                        continue;
                    }
                    Ok(Some(o)) => self.rpc.later(id, now, o.b),
                    Err(_) => _ = self.rpc.remove(&id),
                }
            }
            let words = if self.rpc.get(&id).is_none() {
                Bytes::new().to(28).u32(CANCELLED).0
            } else if let Some(i) = self.rpc.news.iter().position(|n| n.0 == id && n.1 <= now) {
                self.rpc.news.remove(i).2
            } else {
                self.rpc.open.push((id, from));
                continue;
            };
            let words = match self.rpc.get(&id) {
                Some(Held::Method(wait)) => {
                    let error = words.last_chunk().map_or(0, |b| u32::from_le_bytes(*b));
                    let b = wmi::methods::late(m, wait, error);
                    self.rpc.remove(&id);
                    b
                }
                Some(Held::Events(_) | Held::Object { .. }) => {
                    self.rpc.remove(&id);
                    words
                }
                _ => words,
            };
            let (words, long) = whole(from.call, words);
            self.post(m, from, words, long)
        }
        let held = &self.rpc.held;
        self.rpc.news.retain(|n| held.contains_key(&n.0))
    }
}

pub fn dump(b: &[u8]) -> String {
    let mut s = format!("{} bytes", b.len());
    for c in b.chunks(4).take(64) {
        s += " ";
        s.extend(c.iter().map(|b| format!("{b:02x}")))
    }
    s
}
