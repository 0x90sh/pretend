//! The simulated network. Nothing leaves the machine: the peer is a rule written by the user, a
//! generic stand-in, or the program itself on localhost.

use crate::event::{Sure, What};
use crate::machine::{Machine, Os};
use crate::tls::{self, Begin, Got, Tls};
use crate::world::{Pipe, Table, SEC};
use pretend_keep::Keep;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Keep)]
pub enum Mode {
    #[default]
    Off,
    /// Every name resolves, every connection opens, every web request gets an empty page.
    Play,
}

/// Patterns support `*` and are matched against `host`, `host:port` or `host/path`.
#[derive(Clone, Debug, Keep)]
pub enum Rule {
    Name {
        glob: String,
        ip: Option<Ipv4Addr>,
    },
    Http {
        glob: String,
        status: u16,
        headers: Vec<(String, String)>,
        body: Arc<Vec<u8>>,
    },
    Tcp {
        glob: String,
        data: Arc<Vec<u8>>,
        close: bool,
    },
    Refuse {
        glob: String,
    },
    Ask {
        glob: String,
    },
    /// The host is played from outside: every connection, message and packet sets [`Net::turn`].
    /// `raw` passes encrypted connections on as they are.
    Script {
        glob: String,
        raw: bool,
    },
}

impl Rule {
    fn host(&self) -> &str {
        match self {
            Rule::Name { glob, .. } => glob,
            Rule::Http { glob, .. } => glob.split('/').next().unwrap(),
            _ => self.glob().rsplit_once(':').map_or(self.glob(), |x| x.0),
        }
    }

    fn glob(&self) -> &str {
        match self {
            Rule::Name { glob, .. }
            | Rule::Http { glob, .. }
            | Rule::Tcp { glob, .. }
            | Rule::Refuse { glob }
            | Rule::Ask { glob }
            | Rule::Script { glob, .. } => glob,
        }
    }
}

#[derive(Clone, Debug, Keep)]
pub struct Conn {
    /// Side `i` reads `pipes[i]` and writes `pipes[1 - i]`. Datagrams have none.
    pub pipes: [u32; 2],
    pub addr: [SocketAddr; 2],
    pub host: Option<Arc<str>>,
    pub outside: bool,
    pub udp: bool,
    heard: Arc<Vec<u8>>,
    pub sent: Arc<Vec<u8>>,
    pub told: Arc<Vec<u8>>,
    early: Arc<Vec<u8>>,
    tls: Option<Arc<Tls>>,
    bye: bool,
    pub called: bool,
    pub closed: bool,
    hand: bool,
    last: u64,
    asked: usize,
    go: bool,
}

#[derive(Clone, Default, Keep)]
pub struct Net {
    pub mode: Mode,
    pub rules: Arc<Vec<Rule>>,
    pub conns: Table<Conn>,
    pub turn: Option<u32>,
    names: Arc<BTreeMap<Ipv4Addr, Arc<str>>>,
    pub called: Arc<BTreeMap<u32, Arc<str>>>,
    ports: u16,
    pub said: u64,
    odd: u8,
}

pub enum Looked {
    Is(Ipv4Addr),
    No,
    Down,
}

pub enum Reach {
    Open(u32),
    Refused,
    Unreachable,
    Ask,
}

const MOST_CONNS: usize = 4096;
const MOST_NAMES: usize = 20_000;
fn remember<K: Ord + Clone>(map: &mut Arc<BTreeMap<K, Arc<str>>>, k: K, name: Arc<str>) {
    let map = Arc::make_mut(map);
    map.insert(k, name);
    if map.len() > MOST_NAMES {
        map.pop_first();
    }
}

pub const SERVER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);

const NOWHERE: [&str; 6] = [".home", ".invalid", ".local", ".internal", ".onion", ".alt"];

const PAIRS: &str = "th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se ha as ou io le ve co me de hi ri ro ic ne ea ra ce li ch ll be ma \
    si om ur ca el ta la ns di fo ho pe ec pr no ct us ac ot il tr ly nc et ut ss so rs un lo wa ge ie wh ee wi em ad ol rt po we na ul ni ts mo ow pa im mi ai sh ir su \
    id os iv ia am fi ci vi pl ig";
fn made_up(name: &str) -> bool {
    let labels = name.rsplit_once('.').map_or(name, |x| x.0).split(['.', '-', '_']);
    let odd = |l: &str| {
        let l = l.to_ascii_lowercase();
        let known = l.as_bytes().windows(2).filter(|p| PAIRS.split_whitespace().any(|x| x.as_bytes() == *p)).count();
        l.len() >= 8 && known * 3 + 2 < l.len()
    };
    labels.into_iter().any(odd)
}

pub fn glob(p: &str, s: &str) -> bool {
    let (p, s) = (p.to_ascii_lowercase(), s.to_ascii_lowercase());
    let parts: Vec<&str> = p.split('*').collect();
    if parts.len() == 1 {
        return p == s;
    }
    let mut at = 0;
    for (i, x) in parts.iter().enumerate() {
        if i == 0 {
            if !s.starts_with(x) {
                return false;
            }
            at = x.len()
        } else if i + 1 == parts.len() {
            return s.len() >= at + x.len() && s.ends_with(x);
        } else {
            match s[at..].find(x) {
                Some(k) => at += k + x.len(),
                None => return false,
            }
        }
    }
    true
}

impl Net {
    fn up(&self) -> bool {
        self.mode == Mode::Play || !self.rules.is_empty()
    }

    fn knows(&self, host: &str) -> bool {
        self.rules.iter().any(|r| match r {
            Rule::Name { ip: None, .. } | Rule::Ask { .. } => false,
            _ => glob(r.host(), host),
        })
    }

    fn first(&self, host: &str, port: u16, udp: bool) -> Option<&Rule> {
        self.rules.iter().find(|r| self.fits(r, host, port, udp))
    }

    fn fits(&self, r: &Rule, host: &str, port: u16, udp: bool) -> bool {
        let at = format!("{host}:{port}");
        match r {
            Rule::Refuse { glob: g } | Rule::Ask { glob: g } => glob(g, &at) || glob(g, host),
            Rule::Tcp { glob: g, .. } | Rule::Script { glob: g, .. } => glob(g, &at),
            Rule::Http { glob: g, .. } => !udp && glob(g.split('/').next().unwrap(), host),
            Rule::Name { glob: g, ip } => ip.is_some() && glob(g, host),
        }
    }

    /// The first rule for a local address. The program may talk to itself there, so only rules that
    /// name the place count.
    fn first_own(&self, host: &str, port: u16) -> Option<&Rule> {
        self.rules
            .iter()
            .find(|r| matches!(r, Rule::Ask { .. }) || !r.glob().starts_with('*') && self.fits(r, host, port, false))
    }

    pub fn keeps(&self) -> u64 {
        let held = |c: &Conn| [&c.told, &c.heard, &c.early].map(|b| b.len()).iter().sum::<usize>();
        self.conns.iter().map(|(_, c)| (held(c) + c.tls.as_ref().map_or(0, |t| t.keeps())) as u64).sum()
    }

    pub fn internet(&self) -> bool {
        matches!(self.clone().lookup("www.msftconnecttest.com"), Looked::Is(_))
    }

    pub fn lookup(&mut self, name: &str) -> Looked {
        let name = name.trim_end_matches('.');
        if name.eq_ignore_ascii_case("localhost") {
            return Looked::Is(Ipv4Addr::LOCALHOST);
        }
        if let Ok(ip) = name.parse() {
            return Looked::Is(ip);
        }
        if !self.up() {
            return Looked::Down;
        }
        for r in self.rules.iter() {
            match r {
                Rule::Name { glob: g, ip } if glob(g, name) => {
                    let Some(ip) = *ip else { return Looked::No };
                    remember(&mut self.names, ip, name.into());
                    return Looked::Is(ip);
                }
                _ => {}
            }
        }
        let low = name.to_ascii_lowercase();
        if NOWHERE.iter().any(|e| {
            low.ends_with(e)
                && !self.rules.iter().any(|r| r.host().to_ascii_lowercase().ends_with(e) && glob(r.host(), name))
        }) {
            return Looked::No;
        }
        let asked = self.rules.iter().any(|r| matches!(r, Rule::Ask { .. }) && glob(r.host(), name));
        if !asked && self.mode == Mode::Off && !self.knows(name) {
            return Looked::No;
        }
        // the address is derived from the name, so it does not depend on earlier lookups
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for b in low.bytes() {
            h = (h ^ b as u64).wrapping_mul(0x100_0000_01b3)
        }
        let mut ip = Ipv4Addr::new(45, 60 + (h >> 40) as u8 % 100, (h >> 32) as u8, 1 + (h >> 24) as u8 % 254);
        while self.names.get(&ip).is_some_and(|n| !n.eq_ignore_ascii_case(name)) {
            ip = Ipv4Addr::from(u32::from(ip) + 1)
        }
        remember(&mut self.names, ip, name.into());
        Looked::Is(ip)
    }

    pub fn reaches(&self, ip: Ipv4Addr) -> bool {
        self.mode == Mode::Play || self.knows(&self.host_of(ip.into()))
    }

    pub fn host_of(&self, ip: IpAddr) -> String {
        match ip {
            IpAddr::V4(v) => self.names.get(&v).map_or(v.to_string(), |n| n.to_string()),
            v => v.to_string(),
        }
    }

    pub fn call(&mut self, stream: u32, name: &Arc<str>) {
        if self.called.get(&stream) != Some(name) {
            remember(&mut self.called, stream, name.clone())
        }
    }

    pub fn free_port(&mut self) -> u16 {
        self.ports = if self.ports == 0 { 49_832 } else { self.ports % 65_000 + 1 };
        self.ports = self.ports.max(49_152);
        self.ports
    }
}

fn is_own(m: &Machine, ip: IpAddr) -> bool {
    ip.is_loopback()
        || ip.is_unspecified()
        || ip == IpAddr::V4(m.sys.world.me.ip)
        || matches!(ip, IpAddr::V6(v) if v.to_ipv4_mapped().is_some_and(|v| v.is_loopback()))
}

pub fn pair(m: &mut Machine, from: SocketAddr, to: SocketAddr) -> u32 {
    new_conn(m, from, to, false, false)
}

fn new_conn(m: &mut Machine, from: SocketAddr, to: SocketAddr, outside: bool, udp: bool) -> u32 {
    let w = &mut m.sys.world;
    if w.net.conns.len() >= MOST_CONNS {
        let old = w.net.conns.iter().find(|(_, c)| c.closed || c.udp).map(|c| c.0);
        old.and_then(|c| w.net.conns.remove(c));
    }
    let pipes = if udp { [0; 2] } else { [0, 1].map(|_| w.pipes.add(Pipe { readers: 1, writers: 1, ..Pipe::new() })) };
    let host = Some(w.net.host_of(to.ip())).filter(|h| *h != to.ip().to_string()).map(|h| h.into());
    let name: Arc<str> = format!("{}:{}", w.net.host_of(to.ip()), to.port()).into();
    pipes.iter().filter(|p| **p != 0).for_each(|p| w.net.call(*p, &name));
    w.net.conns.add(Conn {
        pipes,
        addr: [from, to],
        host,
        outside,
        udp,
        heard: Default::default(),
        sent: Default::default(),
        told: Default::default(),
        early: Default::default(),
        tls: None,
        bye: false,
        called: false,
        closed: false,
        hand: false,
        last: 0,
        asked: 0,
        go: false,
    })
}

pub fn call(m: &mut Machine, port: u16) -> Result<u32, String> {
    let near = |ip: IpAddr| (ip, ip);
    let ways = [
        (Ipv4Addr::new(203, 0, 113, 9).into(), m.sys.world.me.ip.into()),
        near(Ipv4Addr::LOCALHOST.into()),
        near(Ipv6Addr::LOCALHOST.into()),
    ];
    let mut first = None;
    for (from, to) in ways {
        match call_from(m, from, SocketAddr::new(to, port)) {
            Ok(c) => return Ok(c),
            Err(e) => first = first.or(Some(e)),
        }
    }
    Err(first.unwrap())
}

pub fn visit(m: &mut Machine, to: SocketAddr) -> Option<(u32, Option<SocketAddr>)> {
    if !is_own(m, to.ip()) {
        return if let Reach::Open(c) = connect(m, None, to) { Some((c, None)) } else { None };
    }
    let from = SocketAddr::new(to.ip(), m.sys.world.net.free_port());
    let conn = new_conn(m, to, from, true, false);
    let c = m.sys.world.net.conns.get_mut(conn).unwrap();
    (c.host, c.called) = (Some("the system".into()), true);
    Some((conn, Some(from)))
}

pub fn web_ask(m: &mut Machine, conn: u32, data: &[u8]) {
    let w = &mut m.sys.world;
    let Some(c) = w.net.conns.get(conn) else { return };
    if c.called {
        say(m, conn, data);
    } else if let Some(p) = w.pipes.get_mut(c.pipes[1]) {
        p.push(data);
        sent(m, conn)
    }
}

pub enum Page {
    Wait(usize),
    Whole(u16, Vec<u8>),
}

impl Conn {
    fn web(&self) -> &Arc<Vec<u8>> {
        if self.called {
            &self.sent
        } else {
            &self.told
        }
    }
}

pub fn web_length(m: &Machine, conn: u32) -> Option<(usize, bool)> {
    let w = &m.sys.world;
    let c = w.net.conns.get(conn)?;
    let line = c.pipes[c.called as usize];
    Some((c.web().len(), c.closed || w.pipes.get(line).is_none_or(|p| p.writers == 0)))
}

pub fn web_answer(m: &Machine, conn: u32, most: usize) -> Result<Page, ()> {
    const LONGEST_HEAD: usize = 1 << 16;
    let (len, over) = web_length(m, conn).ok_or(())?;
    let b = m.sys.world.net.conns.get(conn).ok_or(())?.web();
    let wait = |n: usize| if over { Err(()) } else { Ok(Page::Wait(n)) };
    let Some((head, at)) = web_head(&b[..len.min(LONGEST_HEAD)]) else {
        return if len < LONGEST_HEAD { wait(len + 1) } else { Err(()) };
    };
    let status = head.split(' ').nth(1).and_then(|s| s.parse().ok()).ok_or(())?;
    if web_field(&head, "transfer-encoding").is_some() {
        return match web_request(b)? {
            Some((_, body, _)) => Ok(Page::Whole(status, body)),
            None => wait(len + 1),
        };
    }
    match web_field(&head, "content-length").map(|v| v.parse::<usize>()) {
        Some(Ok(n)) if n <= most => match b.get(at..at + n) {
            Some(body) => Ok(Page::Whole(status, body.to_vec())),
            None => wait(at + n),
        },
        Some(_) => Err(()),
        None if over => Ok(Page::Whole(status, b[at..].to_vec())),
        None => Ok(Page::Wait(usize::MAX)),
    }
}

pub fn gone(m: &mut Machine, conn: u32) {
    let Some((called, pipes)) = m.sys.world.net.conns.get(conn).map(|c| (c.called, c.pipes)) else { return };
    if called {
        hang_up(m, conn)
    } else {
        left(m, conn);
        pipes.iter().for_each(|p| drop(m.sys.world.pipes.remove(*p)))
    }
}

fn call_from(m: &mut Machine, from: IpAddr, to: SocketAddr) -> Result<u32, String> {
    let port = to.port();
    let from = SocketAddr::new(from, m.sys.world.net.free_port());
    let conn = new_conn(m, to, from, true, false);
    let n = &mut m.sys.world.net;
    let c = n.conns.get_mut(conn).unwrap();
    (c.host, c.called) = (Some("caller".into()), true);
    let (name, pipes): (Arc<str>, _) = (c.at().into(), c.pipes);
    pipes.iter().for_each(|p| n.call(*p, &name));
    let mut os = std::mem::replace(&mut m.sys.os, Os::Bare);
    let r = os.called(m, conn, from, to);
    m.sys.os = os;
    if let Err(e) = r {
        m.sys.world.net.conns.remove(conn);
        pipes.iter().for_each(|p| drop(m.sys.world.pipes.remove(*p)));
        return Err(e);
    }
    m.sys.world.net.said += 1;
    let who = if to.ip().is_loopback() { "a client on the same machine" } else { "a client" };
    m.event(What::Net { text: format!("{who} connects to port {port}, simulated").into() });
    if m.sys.world.net.rules.iter().any(|r| matches!(r, Rule::Script { glob: g, .. } if glob(g, &name))) {
        m.sys.world.net.turn = Some(conn)
    } else {
        by_hand(m, conn)
    }
    Ok(conn)
}

fn by_hand(m: &mut Machine, conn: u32) {
    let now = m.now();
    if let Some(c) = m.sys.world.net.conns.get_mut(conn) {
        (c.hand, c.last) = (true, now)
    }
}

pub fn silent(m: &mut Machine, next: u64) -> Option<String> {
    let w = &mut m.sys.world;
    let n = &mut w.net;
    let mut hit = None;
    for (i, c) in n.conns.iter().filter(|(_, c)| c.hand && !c.closed) {
        let said = c.sent.len() + c.told.len() + 1;
        let empty = w.pipes.get(c.pipes[0]).is_some_and(|p| p.len() == 0 && p.writers > 0);
        let scripted = n.rules.iter().any(|r| matches!(r, Rule::Script { glob: g, .. } if glob(g, &c.at())));
        if empty && !scripted && said != c.asked && next.saturating_sub(c.last) >= SEC {
            hit = Some((i, said))
        }
    }
    let (i, said) = hit?;
    let c = n.conns.get_mut(i)?;
    c.asked = said;
    Some(format!("{SILENT} {} (connection {i}) to answer, but only for a limited time", c.at()))
}

pub const SILENT: &str = "waits for";
pub fn listening(m: &Machine) -> Vec<u16> {
    let mut v = match &m.sys.os {
        Os::Linux(l) => l.listening(),
        Os::Windows(w) => w.listening(),
        Os::Bare | Os::Raw(_) => vec![],
    };
    v.sort();
    v.dedup();
    v
}

pub fn no_listener(port: u16, open: Vec<u16>) -> String {
    let open = if open.is_empty() {
        "no port is open".into()
    } else {
        format!("open ports: {}", open.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", "))
    };
    format!("nothing listens on port {port} at the moment, {open}")
}

pub fn connect(m: &mut Machine, from: Option<SocketAddr>, to: SocketAddr) -> Reach {
    let host = m.sys.world.net.host_of(to.ip());
    let what = format!("{host}:{}", to.port());
    let from = from.unwrap_or_else(|| {
        let ip = if is_own(m, to.ip()) { to.ip() } else { IpAddr::V4(m.sys.world.me.ip) };
        SocketAddr::new(ip, m.sys.world.net.free_port())
    });
    let own = is_own(m, to.ip());
    let n = &m.sys.world.net;
    let at = format!("{host}:{}", to.port());
    let r = match if own { n.first_own(&host, to.port()) } else { n.first(&host, to.port(), false) } {
        Some(Rule::Refuse { .. }) => Reach::Refused,
        Some(Rule::Ask { .. }) => Reach::Ask,
        Some(_) => Reach::Open(0),
        None if own => {
            m.event(What::Net {
                text: format!(
                    "connect to {what}: refused, nothing listens there. A rule @network(\"{what}\") can simulate it"
                )
                .into(),
            });
            return Reach::Refused;
        }
        None if n.mode == Mode::Play => Reach::Open(0),
        None => Reach::Unreachable,
    };
    let how = match r {
        Reach::Open(_) => "open, simulated",
        Reach::Refused => "refused by a rule",
        Reach::Unreachable => "unreachable, there is no network",
        Reach::Ask => "asked",
    };
    m.event(What::Net { text: format!("connect to {what}: {how}").into() });
    let Reach::Open(_) = r else { return r };
    let c = new_conn(m, from, to, true, false);
    let rules = m.sys.world.net.rules.clone();
    for x in rules.iter() {
        match x {
            Rule::Tcp { glob: g, data, close } if glob(g, &at) => {
                say(m, c, data);
                if *close {
                    hang_up(m, c)
                }
                break;
            }
            Rule::Script { glob: g, .. } if glob(g, &at) => {
                m.sys.world.net.turn = Some(c);
                break;
            }
            _ => {}
        }
    }
    Reach::Open(c)
}

pub fn say(m: &mut Machine, conn: u32, data: &[u8]) -> bool {
    if !m.charge(2 * data.len() as u64) {
        hang_up(m, conn);
        return false;
    }
    let Some(c) = m.sys.world.net.conns.get_mut(conn) else { return true };
    Arc::make_mut(&mut c.told).extend(data);
    if c.udp {
        let [to, from] = c.addr;
        let mut os = std::mem::replace(&mut m.sys.os, Os::Bare);
        data.chunks(MOST_PACKET).for_each(|d| os.packet(m, from, to, d));
        m.sys.os = os;
        m.sys.world.net.said += 1;
        return true;
    }
    match with_tls(m, conn, |t| t.say(data)) {
        Some(data) => put(m, conn, &data),
        None => put(m, conn, data),
    }
    true
}

fn with_tls<T>(m: &mut Machine, conn: u32, f: impl FnOnce(&mut Tls) -> T) -> Option<T> {
    let t = m.sys.world.net.conns.get_mut(conn)?.tls.as_mut()?;
    Some(f(Arc::make_mut(t)))
}

fn put(m: &mut Machine, conn: u32, data: &[u8]) {
    let now = m.now();
    let w = &mut m.sys.world;
    w.net.said += 1;
    if let Some(c) = w.net.conns.get_mut(conn) {
        c.last = now;
        if let Some(p) = w.pipes.get_mut(c.pipes[0]) {
            p.cap = p.cap.max(p.len() + data.len());
            p.push(data)
        }
    }
    m.yield_now()
}

pub fn hang_up(m: &mut Machine, conn: u32) {
    if let Some((data, now)) = with_tls(m, conn, |t| t.close()) {
        put(m, conn, &data);
        if !now {
            return;
        }
    }
    let w = &mut m.sys.world;
    w.net.said += 1;
    if let Some(p) = w.net.conns.get(conn).and_then(|c| w.pipes.get_mut(c.pipes[0])) {
        p.writers = 0
    }
    m.yield_now()
}

pub fn heard(m: &mut Machine, conn: u32) {
    m.sys.world.net.turn = None;
    if let Some(c) = m.sys.world.net.conns.get_mut(conn) {
        c.heard = Default::default()
    }
}

pub fn answer(m: &mut Machine, conn: u32, data: &[u8], close: bool) {
    heard(m, conn);
    by_hand(m, conn);
    if !data.is_empty() {
        say(m, conn, data);
    }
    if close || m.sys.world.net.conns.get(conn).is_some_and(|c| c.bye) {
        hang_up(m, conn)
    }
}

pub fn left(m: &mut Machine, conn: u32) {
    if let Some(Some(why)) = with_tls(m, conn, |t| t.left()) {
        encrypted(m, conn, &why)
    }
    if let Some(c) = m.sys.world.net.conns.get_mut(conn) {
        c.closed = true
    }
}

impl Conn {
    pub fn at(&self) -> String {
        let port = self.addr[if self.called { 0 } else { 1 }].port();
        format!("{}:{port}", self.host.as_deref().map_or(self.addr[1].ip().to_string(), |h| h.to_string()))
    }

    pub fn heard(&self) -> Arc<Vec<u8>> {
        if self.early.is_empty() { &self.heard } else { &self.early }.clone()
    }

    pub fn encryption(&self) -> Option<&'static str> {
        self.tls.as_ref().map(|t| t.version())
    }
}

fn short(b: &[u8]) -> String {
    if b.iter().any(|c| *c < 32 && !b"\r\n\t".contains(c)) {
        return crate::linux::show::quote(b, 100);
    }
    let line = b.split(|c| *c == b'\r' || *c == b'\n').next().unwrap_or(b);
    crate::linux::show::quote(line, 100)
}

/// An encrypted message of 4 bytes can ask for a reply of 85, so replies are charged after each part of this size.
const MOST_AT_ONCE: usize = 1 << 16;

pub fn sent(m: &mut Machine, conn: u32) {
    let now = m.now();
    let w = &mut m.sys.world;
    let Some(c) = w.net.conns.get_mut(conn).filter(|c| c.outside) else { return };
    c.last = now;
    let Some(p) = w.pipes.get_mut(c.pipes[1]) else { return };
    let mut new = p.pull(usize::MAX);
    if new.is_empty() {
        return;
    }
    let at = c.at();
    let raw = w.net.rules.iter().find_map(|r| match r {
        Rule::Script { glob: g, raw } if glob(g, &at) => Some(*raw),
        _ => None,
    });
    if c.tls.is_none() && !c.udp && !c.called && c.heard.is_empty() && raw != Some(true) {
        let mut early = std::mem::take(&mut c.early);
        Arc::make_mut(&mut early).append(&mut new);
        match tls::begins(&early) {
            Begin::Wait => {
                c.early = early;
                return;
            }
            Begin::Yes => begin(m, conn),
            Begin::No => {}
        }
        new = Arc::unwrap_or_clone(early);
    }
    if m.sys.world.net.conns.get(conn).is_some_and(|c| c.tls.is_none()) {
        return said(m, conn, new);
    }
    let mut got = Got::default();
    for part in new.chunks(MOST_AT_ONCE) {
        let Some(more) = with_tls(m, conn, |t| t.take(part)) else { return };
        let fits = m.charge(more.out.len() as u64);
        put(m, conn, if fits { &more.out[..] } else { &[] });
        got.plain.extend(more.plain);
        got.news.extend(more.news);
        got.bye |= more.bye;
        got.dead |= more.dead || !fits;
        if !fits {
            break;
        }
    }
    for n in &got.news {
        encrypted(m, conn, n)
    }
    if !got.plain.is_empty() {
        said(m, conn, got.plain)
    }
    if got.dead || got.bye && m.sys.world.net.turn != Some(conn) {
        hang_up(m, conn)
    } else if got.bye {
        m.sys.world.net.conns.get_mut(conn).unwrap().bye = true
    }
}

fn begin(m: &mut Machine, conn: u32) {
    let mut seed = [0; 32];
    seed.chunks_mut(8).for_each(|c| c.copy_from_slice(&m.cpu.random().to_le_bytes()));
    let now = m.unix() / SEC;
    let w = &mut m.sys.world;
    let c = w.net.conns.get_mut(conn).unwrap();
    let mut t = Tls::new(seed, now, c.host.as_deref(), c.addr[1].ip());
    t.owner = w.me.chance;
    if let Some(p) = w.pipes.get_mut(c.pipes[0]).filter(|p| c.sent.is_empty() && p.pos() == 0) {
        t.say(&p.pull(usize::MAX));
        p.total = 0;
        if p.writers == 0 {
            p.writers = 1;
            t.close();
        }
    }
    c.tls = Some(Arc::new(t))
}

fn encrypted(m: &mut Machine, conn: u32, what: &str) {
    let Some(c) = m.sys.world.net.conns.get(conn) else { return };
    let name = c.tls.as_ref().map_or("", |t| &t.name);
    let text = format!("encrypted connection to {name}:{}{what}", c.addr[1].port());
    m.event(What::Net { text: text.into() })
}

fn said(m: &mut Machine, conn: u32, new: Vec<u8>) {
    if m.may_write(new.len() as u64).is_err() {
        return hang_up(m, conn);
    }
    let w = &mut m.sys.world;
    let Some(x) = w.net.conns.get_mut(conn) else { return };
    let web = if x.tls.is_some() { "https" } else { "http" };
    Arc::make_mut(&mut x.sent).extend(&new);
    Arc::make_mut(&mut x.heard).extend(&new);
    let at = x.at();
    let by = w.net.rules.iter().find_map(|r| match r {
        Rule::Script { glob: g, raw } if glob(g, &at) => Some(*raw),
        _ => None,
    });
    if let Some(raw) = by {
        let line = x.heard.iter().position(|b| *b == b'\n').map_or(&[][..], |n| &x.heard[..n]);
        let more = !raw && !x.called && line.ends_with(b" HTTP/1.1\r") && matches!(web_request(&x.heard), Ok(None));
        let go = more && web_waits(&x.heard) && !std::mem::replace(&mut x.go, true);
        if !more {
            x.go = false;
            w.net.turn = Some(conn);
        }
        m.event(What::Net { text: format!("sent {} bytes to {at}: {}", new.len(), short(&new)).into() });
        if go {
            say(m, conn, CONTINUE);
        }
        return;
    }
    let mut heard = Arc::unwrap_or_clone(std::mem::take(&mut m.sys.world.net.conns.get_mut(conn).unwrap().heard));
    let is_http = heard.iter().take(10).all(|b| b.is_ascii_uppercase() || b" /*".contains(b) || b.is_ascii_graphic())
        && ["GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH "]
            .iter()
            .any(|v| heard.starts_with(v.as_bytes()));
    if !is_http {
        m.event(What::Net { text: format!("sent {} bytes to {at}: {}", new.len(), short(&new)).into() });
        return;
    }
    let (mut from, mut over) = (0, false);
    while !over {
        let Ok(whole) = web_request(&heard[from..]) else {
            m.event(What::Net { text: format!("sent a web request to {at} with unreadable chunks").into() });
            say(m, conn, b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            (from, over) = (heard.len(), true);
            continue;
        };
        let Some((head, body, len)) = whole else {
            if web_waits(&heard[from..])
                && !std::mem::replace(&mut m.sys.world.net.conns.get_mut(conn).unwrap().go, true)
            {
                say(m, conn, CONTINUE);
            }
            break;
        };
        let field = |n: &str| web_field(&head, n);
        from += len;
        if let Some(c) = m.sys.world.net.conns.get_mut(conn) {
            c.go = false
        }
        let mut first = head.lines().next().unwrap_or("").split(' ');
        let (verb, path) = (first.next().unwrap_or(""), first.next().unwrap_or("/"));
        let name = field("host").unwrap_or(at.clone()).split(':').next().unwrap_or("").to_string();
        let path = path
            .strip_prefix(web)
            .and_then(|p| p.strip_prefix("://"))
            .and_then(|p| p.find('/').map(|i| &p[i..]))
            .unwrap_or(path);
        let url = format!("{name}{path}");
        let port = m.sys.world.net.conns.get(conn).map_or(0, |c| c.addr[1].port());
        let shown =
            if port == if web == "https" { 443 } else { 80 } { url.clone() } else { format!("{name}:{port}{path}") };
        let rules = m.sys.world.net.rules.clone();
        let hit = rules.iter().find_map(|r| match r {
            Rule::Http { glob: g, status, headers, body }
                if glob(g, &url) || glob(g, url.split('?').next().unwrap()) =>
            {
                Some((*status, headers.clone(), body.clone()))
            }
            _ => None,
        });
        let play = m.sys.world.net.mode == Mode::Play;
        let (status, headers, answer) = hit.unwrap_or_else(|| (if play { 200 } else { 404 }, vec![], Arc::default()));
        let mut t = format!("{verb} {web}://{shown}");
        if !body.is_empty() {
            t += &format!(" with {} bytes {}", body.len(), short(&body))
        }
        m.event(What::Net { text: format!("{t}: {status}, {} bytes, simulated", answer.len()).into() });
        let word = match status {
            200 => "OK",
            204 => "No Content",
            301 | 302 => "Found",
            403 => "Forbidden",
            404 => "Not Found",
            _ => "Status",
        };
        let mut out = format!("HTTP/1.1 {status} {word}\r\nContent-Length: {}\r\n", answer.len());
        if !headers.iter().any(|h| h.0.eq_ignore_ascii_case("content-type")) {
            out += "Content-Type: text/html\r\n"
        }
        for (k, v) in &headers {
            out += &format!("{k}: {v}\r\n")
        }
        let close = field("connection").is_some_and(|c| c.eq_ignore_ascii_case("close"))
            || head.lines().next().unwrap_or("").ends_with("1.0");
        out += if close { "Connection: close\r\n\r\n" } else { "\r\n" };
        let mut out = out.into_bytes();
        if verb != "HEAD" {
            out.extend(answer.iter())
        }
        over = !say(m, conn, &out) || close;
    }
    if over {
        hang_up(m, conn)
    }
    heard.drain(..from);
    if let Some(c) = m.sys.world.net.conns.get_mut(conn) {
        c.heard = Arc::new(heard)
    }
}

const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";
fn web_field(head: &str, n: &str) -> Option<String> {
    head.lines()
        .skip(1)
        .find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case(n)).map(|(_, v)| v.trim().to_string()))
}

fn web_head(b: &[u8]) -> Option<(String, usize)> {
    let end = b.windows(4).position(|w| w == b"\r\n\r\n")?;
    Some((String::from_utf8_lossy(&b[..end]).into_owned(), end + 4))
}

fn web_waits(b: &[u8]) -> bool {
    web_head(b).and_then(|(h, _)| web_field(&h, "expect")).is_some_and(|v| v.eq_ignore_ascii_case("100-continue"))
}

fn web_request(b: &[u8]) -> Result<Option<(String, Vec<u8>, usize)>, ()> {
    let Some((head, at)) = web_head(b) else { return Ok(None) };
    let (rest, mut body) = (&b[at..], vec![]);
    let len = if web_field(&head, "transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().ends_with("chunked")) {
        let Some(len) = chunks(rest, &mut |_| {})? else { return Ok(None) };
        chunks(rest, &mut |b| body.extend(b))?;
        len
    } else {
        let len = web_field(&head, "content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
        let Some(b) = rest.get(..len) else { return Ok(None) };
        body.extend(b);
        len
    };
    Ok(Some((head, body, at + len)))
}

fn chunks(b: &[u8], each: &mut dyn FnMut(&[u8])) -> Result<Option<usize>, ()> {
    let line = |at: usize| match b[at..].windows(2).take(4096).position(|w| w == b"\r\n") {
        None if b.len() - at > 4096 => Err(()),
        n => Ok(n.map(|n| (&b[at..at + n], at + n + 2))),
    };
    let mut at = 0;
    loop {
        let Some((size, next)) = line(at)? else { return Ok(None) };
        let size = std::str::from_utf8(size).map_err(|_| ())?.split(';').next().unwrap().trim();
        let size = usize::from_str_radix(size, 16).map_err(|_| ())?;
        at = next;
        if size == 0 {
            break;
        }
        let Some(end) = at.checked_add(size).filter(|e| *e < b.len() && e + 2 <= b.len()) else { return Ok(None) };
        if &b[end..end + 2] != b"\r\n" {
            return Err(());
        }
        each(&b[at..end]);
        at = end + 2
    }
    loop {
        let Some((text, next)) = line(at)? else { return Ok(None) };
        at = next;
        if text.is_empty() {
            return Ok(Some(at));
        }
    }
}

pub fn nobody(m: &Machine, to: SocketAddr) -> String {
    let host = m.sys.world.net.host_of(to.ip());
    format!("{host} is not simulated yet, a rule @network(\"{host}:{}\") does that", to.port())
}

const MOST_PACKET: usize = 65_507;

pub fn datagram(m: &mut Machine, from: SocketAddr, to: SocketAddr, data: &[u8]) -> Result<Vec<Vec<u8>>, Reach> {
    let n = &m.sys.world.net;
    let (host, port) = (n.host_of(to.ip()), to.port());
    let rule = n.first(&host, port, true).filter(|r| port != 53 || r.glob().ends_with(":53")).cloned();
    if port == 53 && rule.is_none() {
        return Ok(dns(m, data).map_err(|_| Reach::Unreachable)?.into_iter().collect());
    }
    let up = n.mode == Mode::Play || n.knows(&host);
    let (how, r) = match &rule {
        Some(Rule::Refuse { .. }) => ("refused by a rule", Err(Reach::Refused)),
        Some(Rule::Ask { .. }) => ("asked", Err(Reach::Ask)),
        Some(Rule::Tcp { data, .. }) => ("answered by a rule", Ok(vec![data[..data.len().min(MOST_PACKET)].to_vec()])),
        Some(Rule::Script { .. }) => ("played", Ok(vec![])),
        _ if up => ("accepted, no answer", Ok(vec![])),
        _ => ("unreachable, there is no network", Err(Reach::Unreachable)),
    };
    m.event(What::Net {
        text: format!("UDP packet of {} bytes to {host}:{port}: {how}, {}", data.len(), short(data)).into(),
    });
    if let (Some(Rule::Script { .. }), Ok(())) = (rule, m.may_write(data.len() as u64)) {
        let old = m.sys.world.net.conns.iter().find(|(_, c)| c.udp && c.addr == [from, to]).map(|c| c.0);
        let conn = old.unwrap_or_else(|| new_conn(m, from, to, true, true));
        let now = m.now();
        let n = &mut m.sys.world.net;
        let c = n.conns.get_mut(conn).unwrap();
        Arc::make_mut(&mut c.sent).extend(data);
        Arc::make_mut(&mut c.heard).extend(data);
        c.last = now;
        n.turn = Some(conn)
    }
    r
}

pub fn resolve(m: &mut Machine, name: &str, kind: u16) -> Looked {
    let found = m.sys.world.net.lookup(name);
    let text = match found {
        Looked::Is(ip) if kind == 1 => ip.to_string(),
        Looked::Is(_) => "no record of this type".into(),
        Looked::No => "no such name".into(),
        Looked::Down => "no network".into(),
    };
    let kind = match kind {
        1 => "",
        28 => " (IPv6)",
        16 => " (text)",
        15 => " (mail)",
        _ => " (other)",
    };
    let n = &mut m.sys.world.net;
    let play = n.mode == Mode::Play && !n.rules.iter().any(|r| glob(r.host(), name));
    let odd = play && matches!(found, Looked::Is(_)) && made_up(name);
    let first = odd && n.odd < 3;
    n.odd += first as u8;
    m.event(What::Net {
        text: format!("looked up {name}{kind}: {text}{}", if odd { ", looks random" } else { "" }).into(),
    });
    if first {
        let text = format!("{name} looks random and only resolves because of --net play, which a program can detect. --set 'name:{name}=none' removes the name");
        m.note(text, Sure::Partial)
    }
    found
}

fn dns(m: &mut Machine, q: &[u8]) -> Result<Option<Vec<u8>>, ()> {
    let mut at = 12;
    let mut name = String::new();
    loop {
        let Some(n) = q.get(at).map(|n| *n as usize) else { return Ok(None) };
        at += 1;
        if n == 0 {
            break;
        }
        let Some(l) = q.get(at..at + n).filter(|_| n < 64) else { return Ok(None) };
        if !name.is_empty() {
            name.push('.')
        }
        name += &String::from_utf8_lossy(l);
        at += n;
    }
    let Some(kind) = q.get(at..at + 4).map(|k| u16::from_be_bytes([k[0], k[1]])) else { return Ok(None) };
    let (code, ip) = match resolve(m, &name, kind) {
        Looked::Is(ip) if kind == 1 => (0, Some(ip)),
        Looked::Is(_) => (0, None),
        Looked::No => (3, None),
        Looked::Down => return Err(()),
    };
    let mut r = q[..2].to_vec();
    r.extend([0x81, 0x80 | code, 0, 1, 0, ip.is_some() as u8, 0, 0, 0, 0]);
    r.extend(&q[12..at + 4]);
    if let Some(ip) = ip {
        r.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4]);
        r.extend(ip.octets())
    }
    Ok(Some(r))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::Os;
    use crate::world::World;
    use pretend_core::mem::Mem;

    fn machine(mode: Mode, rules: Vec<Rule>) -> Machine {
        let mut w = World::new(false);
        w.net.mode = mode;
        w.net.rules = Arc::new(rules);
        Machine::new(Mem::new(), Os::Bare, w)
    }

    fn ask(m: &mut Machine, c: u32, q: &[u8]) -> String {
        let p = m.sys.world.net.conns.get(c).unwrap().pipes;
        m.sys.world.pipes.get_mut(p[1]).unwrap().push(q);
        sent(m, c);
        String::from_utf8_lossy(&m.sys.world.pipes.get_mut(p[0]).unwrap().pull(usize::MAX)).into_owned()
    }

    #[test]
    fn patterns() {
        assert!(glob("*.evil.com", "a.EVIL.com") && !glob("*.evil.com", "evil.com"));
        assert!(glob("a*c*e", "abcde") && glob("*", "") && !glob("ab*ba", "aba"));
    }

    #[test]
    fn what_a_server_answers() {
        let mut m = machine(Mode::Off, vec![]);
        assert!(visit(&mut m, "1.2.3.4:80".parse().unwrap()).is_none());
        let mut o = machine(
            Mode::Play,
            vec![Rule::Http { glob: "a.com/x".into(), status: 200, headers: vec![], body: Arc::new(b"page".to_vec()) }],
        );
        let Looked::Is(ip) = o.sys.world.net.lookup("a.com") else { panic!() };
        let (c, from) = visit(&mut o, SocketAddr::new(ip.into(), 80)).unwrap();
        assert!(from.is_none());
        web_ask(&mut o, c, b"GET /x HTTP/1.1\r\nHost: a.com\r\n\r\n");
        assert!(matches!(web_answer(&o, c, 100), Ok(Page::Whole(200, b)) if b == b"page"));
        gone(&mut o, c);
        assert!(o.sys.world.pipes.iter().next().is_none());
        let mut run = |parts: &[&[u8]], over: bool| {
            let (c, _) = visit(&mut m, "127.0.0.1:80".parse().unwrap()).unwrap();
            let mut all = String::new();
            for (i, p) in parts.iter().enumerate() {
                ask(&mut m, c, p);
                if over && i == parts.len() - 1 {
                    m.sys.world.net.conns.get_mut(c).unwrap().closed = true
                }
                all += &match web_answer(&m, c, 1000) {
                    Ok(Page::Wait(usize::MAX)) => "end ".into(),
                    Ok(Page::Wait(n)) => format!("{n} "),
                    Ok(Page::Whole(s, b)) => format!("{s}:{} ", String::from_utf8_lossy(&b)),
                    Err(()) => "bad ".into(),
                }
            }
            all
        };
        assert_eq!(
            run(&[b"HTTP/1.1 200 OK\r\nContent-Le", b"ngth: 5\r\n\r\n", b"abc", b"de"], false),
            "28 43 43 200:abcde "
        );
        assert_eq!(run(&[b"HTTP/1.1 404 No\r\n\r\n", b"abc", b"de"], true), "end end 404:abcde ");
        assert_eq!(
            run(&[b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nab", b"c\r\n0\r\n\r\n"], false),
            "53 200:abc "
        );
        assert_eq!(run(&[b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc"], true), "bad ");
        assert_eq!(run(&[b"HTTP/1.1 200 OK\r\nContent-Length: 1001\r\n\r\n"], false), "bad ");
        assert_eq!(run(&[b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999999\r\n\r\n"], false), "bad ");
        assert_eq!(run(&[b"hello"], true), "bad ");
        assert_eq!(run(&[&vec![b'x'; 70_000]], false), "bad ");
    }

    #[test]
    fn off_means_off() {
        let mut m = machine(Mode::Off, vec![]);
        assert!(matches!(m.sys.world.net.lookup("a.com"), Looked::Down));
        assert!(matches!(connect(&mut m, None, "1.2.3.4:80".parse().unwrap()), Reach::Unreachable));
        assert_eq!(m.sys.log.len(), 1);
    }

    #[test]
    fn web_rules_answer() {
        let http = |g: &str, body: &str| Rule::Http {
            glob: g.into(),
            status: 200,
            headers: vec![],
            body: Arc::new(body.into()),
        };
        let mut m = machine(Mode::Off, vec![http("c2.test/cmd*", "sleep 5")]);
        assert!(matches!(m.sys.world.net.lookup("other.test"), Looked::No));
        let Looked::Is(ip) = m.sys.world.net.lookup("c2.test") else { panic!() };
        let Reach::Open(c) = connect(&mut m, None, SocketAddr::new(ip.into(), 80)) else { panic!() };
        assert_eq!(ask(&mut m, c, b"GET /cmd?id=1 HTTP/1.1\r\nHost: c2.te"), "");
        let r = ask(&mut m, c, b"st\r\n\r\n");
        assert!(r.starts_with("HTTP/1.1 200 OK\r\n") && r.ends_with("\r\n\r\nsleep 5"), "{r}");
        let r = ask(&mut m, c, b"POST /x HTTP/1.1\r\nHost: c2.test\r\nContent-Length: 3\r\n\r\nabcGET /cmd HTTP/1.1\r\nHost: c2.test\r\n\r\n");
        assert!(r.starts_with("HTTP/1.1 404") && r.ends_with("sleep 5"), "{r}");
        for len in ["18446744073709551615", "18446744073709551564", "18446744073709551500"] {
            let q = format!("GET /cmd HTTP/1.1\r\nContent-Length: {len}\r\n\r\n");
            assert_eq!(ask(&mut m, c, q.as_bytes()), "");
            heard(&mut m, c);
        }
    }

    #[test]
    fn bodies_in_pieces() {
        let mut m = machine(Mode::Play, vec![]);
        let Reach::Open(c) = connect(&mut m, None, "1.2.3.4:80".parse().unwrap()) else { panic!() };
        assert_eq!(
            ask(&mut m, c, b"POST /up HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n5;x=1\r\nhel"),
            ""
        );
        assert_eq!(ask(&mut m, c, b"lo\r\nA\r\n\r\n big bod\r\n"), "");
        let r = ask(&mut m, c, b"0\r\nSum: 1\r\n\r\nGET /next HTTP/1.1\r\n\r\n");
        assert_eq!(r.matches("HTTP/1.1 200 OK").count(), 2, "{r}");
        assert!(
            log(&m)[1].starts_with("POST http://a.test:80/up with 15 bytes")
                || log(&m)[1].starts_with("POST http://a.test/up with 15 bytes"),
            "{:?}",
            log(&m)
        );
        for _ in 0..2 {
            let go = ask(&mut m, c, b"PUT /b HTTP/1.1\r\nExpect: 100-Continue\r\nContent-Length: 4\r\n\r\n");
            assert_eq!((&go[..], &ask(&mut m, c, b"ab")[..]), ("HTTP/1.1 100 Continue\r\n\r\n", ""));
            assert!(ask(&mut m, c, b"cd").starts_with("HTTP/1.1 200 OK"));
        }
        for bad in ["x\r\n", "ffffffffffffffff1\r\n", "1\r\nabc\r\n"] {
            let Reach::Open(c) = connect(&mut m, None, "1.2.3.4:80".parse().unwrap()) else { panic!() };
            let r = ask(&mut m, c, format!("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n{bad}").as_bytes());
            assert!(r.starts_with("HTTP/1.1 400"), "{bad:?} {r}");
        }
        assert_eq!(chunks(b"fffffffffffffff0\r\nabc", &mut |_| {}), Ok(None));
    }

    #[test]
    fn answers_have_a_limit() {
        let http = Rule::Http { glob: "*".into(), status: 200, headers: vec![], body: Arc::new(vec![b'x'; 1 << 20]) };
        let mut m = machine(Mode::Play, vec![http]);
        m.limit_memory(1 << 12);
        let Reach::Open(c) = connect(&mut m, None, "1.2.3.4:80".parse().unwrap()) else { panic!() };
        let p = m.sys.world.net.conns.get(c).unwrap().pipes;
        m.sys.world.pipes.get_mut(p[1]).unwrap().push(&b"GET / HTTP/1.1\r\n\r\n".repeat(1000));
        sent(&mut m, c);
        let line = m.sys.world.pipes.get(p[0]).unwrap();
        assert!((1 << 20..1 << 24).contains(&line.len()) && line.writers == 0 && m.cpu.mem.full, "{}", line.len());
    }

    #[test]
    fn packets_have_rules_too() {
        let to = |s: &str| s.parse::<SocketAddr>().unwrap();
        let rule = |g: &str, k: u8| match k {
            0 => Rule::Refuse { glob: g.into() },
            1 => Rule::Tcp { glob: g.into(), data: Arc::new(b"pong".to_vec()), close: false },
            2 => Rule::Script { glob: g.into(), raw: false },
            _ => Rule::Ask { glob: g.into() },
        };
        let send = |m: &mut Machine, a: &str, d: &[u8]| datagram(m, to("192.168.1.37:5000"), to(a), d);
        let mut m =
            machine(Mode::Off, vec![rule("1.1.1.1:9", 0), rule("1.1.1.2:9", 1), rule("1.1.1.3:*", 2), rule("*", 3)]);
        assert!(matches!(send(&mut m, "1.1.1.1:9", b"x"), Err(Reach::Refused)));
        assert!(matches!(send(&mut m, "1.1.1.2:9", b"x"), Ok(v) if v == [b"pong"]));
        assert!(matches!(send(&mut m, "1.1.1.4:9", b"x"), Err(Reach::Ask)));
        for _ in 0..2 {
            assert!(matches!(send(&mut m, "1.1.1.3:9", b"ping"), Ok(v) if v.is_empty()));
            let c = m.sys.world.net.turn.unwrap();
            assert_eq!((c, &m.sys.world.net.conns.get(c).unwrap().heard()[..]), (1, &b"ping"[..]));
            answer(&mut m, c, b"pong", false);
        }
        assert!(m.sys.world.net.turn.is_none() && m.sys.world.net.conns.get(1).unwrap().told.len() == 8);
        let question = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x01a\0\0\x01\0\x01";
        assert!(matches!(send(&mut m, "192.168.1.1:53", question), Ok(v) if v.len() == 1));
        let mut m = machine(Mode::Off, vec![rule("192.168.1.1:53", 0)]);
        assert!(matches!(send(&mut m, "192.168.1.1:53", question), Err(Reach::Refused)));
        assert!(matches!(send(&mut m, "1.1.1.3:9", b"x"), Err(Reach::Unreachable)));
    }

    #[test]
    fn names_nobody_has() {
        let is = |m: &mut Machine, n: &str| matches!(m.sys.world.net.lookup(n), Looked::Is(_));
        let mut m = machine(Mode::Play, vec![Rule::Script { glob: "*".into(), raw: false }]);
        assert!(
            is(&mut m, "example.com")
                && !is(&mut m, "nobody.invalid")
                && !is(&mut m, "x.HOME.")
                && is(&mut m, "invalid.com")
        );
        let mut m =
            machine(Mode::Off, vec![Rule::Tcp { glob: "a.invalid:80".into(), data: Default::default(), close: true }]);
        assert!(is(&mut m, "a.invalid") && !is(&mut m, "b.invalid"));
        for n in ["qxkvjzpwtr.com", "www.a8f3k2z9q1.net", "iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com"] {
            assert!(made_up(n), "{n}")
        }
        for n in [
            "www.msftconnecttest.com",
            "settings-win.data.microsoft.com",
            "raw.githubusercontent.com",
            "www.msftncsi.com",
            "stackoverflow.com",
            "ctldl.windowsupdate.com",
            "api.ipify.org",
        ] {
            assert!(!made_up(n), "{n}")
        }
    }

    #[test]
    fn names_in_any_letters() {
        let mut m = machine(Mode::Play, vec![]);
        let mut ip = |n: &str| match m.sys.world.net.lookup(n) {
            Looked::Is(ip) => ip,
            _ => panic!(),
        };
        let all = ["Example.COM", "example.com", "example.com.", "EXAMPLE.com"].map(&mut ip);
        assert!(all.iter().all(|x| *x == all[0]) && all[0] != ip("example.org"), "{all:?}");
    }

    fn client(name: &str) -> Vec<u8> {
        let l = include_str!("tls/clients.txt").lines().find_map(|l| l.strip_prefix(name)?.strip_prefix(' ')).unwrap();
        l.as_bytes().chunks(2).map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap()).collect()
    }

    fn log(m: &Machine) -> Vec<String> {
        m.sys
            .log
            .iter()
            .map(|e| if let What::Net { text } = &e.what { text.to_string() } else { format!("{:?}", e.what) })
            .collect()
    }

    fn secret(m: &mut Machine) -> u32 {
        let Reach::Open(c) = connect(m, None, "1.2.3.4:443".parse().unwrap()) else { panic!() };
        let t = Tls::new([7; 32], 1_772_442_867, None, IpAddr::V4(Ipv4Addr::LOCALHOST));
        m.sys.world.net.conns.get_mut(c).unwrap().tls = Some(Arc::new(t));
        c
    }

    #[test]
    fn rules_see_what_is_inside() {
        let http = Rule::Http { glob: "a/x".into(), status: 200, headers: vec![], body: Arc::new(b"secret".to_vec()) };
        let mut m = machine(Mode::Play, vec![http]);
        let c = secret(&mut m);
        let data = client("tls12-ECDHE-RSA-AES256-GCM-SHA384");
        for d in data.chunks(100) {
            m.sys.world.pipes.get_mut(2).unwrap().push(d);
            sent(&mut m, c);
        }
        assert_eq!(
            log(&m)[1..],
            [
                "encrypted connection to www.example.org:443 (TLS 1.2), simulated",
                "GET https://a/x: 200, 6 bytes, simulated"
            ]
        );
        let x = m.sys.world.net.conns.get(c).unwrap();
        assert!(x.sent.starts_with(b"GET /x") && x.encryption() == Some("TLS 1.2"));
        assert_eq!(m.sys.world.pipes.get(1).unwrap().writers, 0);

        let script = |raw| vec![Rule::Script { glob: "1.2.3.4:443".into(), raw }];
        let mut m = machine(Mode::Off, script(false));
        let c = secret(&mut m);
        m.sys.world.net.turn = None;
        ask(&mut m, c, &data);
        assert_eq!(m.sys.world.net.turn, Some(c));
        assert!(m.sys.world.net.conns.get(c).unwrap().heard().starts_with(b"GET /x HTTP/1.1"));
        answer(&mut m, c, b"hello", false);
        let p = m.sys.world.pipes.get(1).unwrap();
        assert_eq!((p.len(), p.writers), (5 + 8 + 5 + 16 + 5 + 8 + 2 + 16, 0));

        let mut m = machine(Mode::Off, script(true));
        let Reach::Open(c) = connect(&mut m, None, "1.2.3.4:443".parse().unwrap()) else { panic!() };
        ask(&mut m, c, &data);
        assert_eq!(**m.sys.world.net.conns.get(c).unwrap().heard(), data);
    }

    #[test]
    fn replies_inside_encryption_have_a_limit() {
        const SUITE: &str = "tls12-ECDHE-RSA-AES256-GCM-SHA384";
        let (t, hello) = tls::tests::opened(SUITE);
        let long = tls::tests::sealed(&t, 23, &vec![vec![b'x'; 10_000]; 20]);
        assert!(long.len() > 3 * MOST_AT_ONCE);
        for closing in [false, true] {
            let mut m = machine(Mode::Play, vec![]);
            let c = secret(&mut m);
            if closing {
                hang_up(&mut m, c)
            }
            ask(&mut m, c, &[&hello[..], &long].concat());
            assert!(log(&m).last().unwrap().starts_with("sent 200000 bytes to 1.2.3.4:443"), "{:?}", log(&m));
        }

        let mut m = machine(Mode::Play, vec![]);
        m.limit_memory(16);
        let c = secret(&mut m);
        ask(&mut m, c, &hello);
        let p = m.sys.world.net.conns.get(c).unwrap().pipes;
        assert!(!m.cpu.mem.full && m.sys.world.pipes.get(p[0]).unwrap().writers == 1);
        // requests to negotiate again, each of which gets an encrypted refusal
        let again = tls::tests::sealed(&t, 22, &[[1, 0, 0, 0].repeat(4096)]);
        m.sys.world.pipes.get_mut(p[1]).unwrap().push(&again);
        sent(&mut m, c);
        let line = m.sys.world.pipes.get(p[0]).unwrap();
        assert!(line.len() < 1 << 16 && line.writers == 0 && m.cpu.mem.full, "{}", line.len())
    }

    #[test]
    fn what_connections_hold_is_counted() {
        let mut m = machine(Mode::Off, vec![Rule::Script { glob: "*:80".into(), raw: false }]);
        let Reach::Open(c) = connect(&mut m, None, "1.2.3.4:80".parse().unwrap()) else { panic!() };
        ask(&mut m, c, b"\x16\x03");
        assert_eq!(m.sys.world.net.keeps(), 2);
        ask(&mut m, c, b"abc");
        assert_eq!(m.sys.world.net.keeps(), 5);
        answer(&mut m, c, b"done", false);
        assert_eq!(m.sys.world.net.keeps(), 4)
    }

    #[test]
    fn where_encryption_begins() {
        let tcp = Rule::Tcp { glob: "1.2.3.4:*".into(), data: Arc::new(b"welcome".to_vec()), close: true };
        let mut m = machine(Mode::Off, vec![tcp]);
        let hello = client("tls13-aes128");
        let open = |m: &mut Machine| match connect(m, None, "1.2.3.4:443".parse().unwrap()) {
            Reach::Open(c) => (c, m.sys.world.net.conns.get(c).unwrap().pipes),
            _ => panic!(),
        };
        let (c, p) = open(&mut m);
        for d in hello[..245].chunks(90) {
            m.sys.world.pipes.get_mut(p[1]).unwrap().push(d);
            sent(&mut m, c);
        }
        let line = m.sys.world.pipes.get(p[0]).unwrap();
        assert!(line.peek(2) == [0x16, 3] && line.writers == 1);
        assert_eq!(log(&m)[1..], ["encrypted connection to www.example.org:443 (TLS 1.3), simulated"]);
        left(&mut m, c);
        assert!(log(&m)[2]
            .ends_with("the program closed the connection right after the certificate, it may expect a specific one"));
        let (c, p) = open(&mut m);
        assert_eq!(m.sys.world.pipes.get_mut(p[0]).unwrap().pull(3), b"wel");
        m.sys.world.pipes.get_mut(p[1]).unwrap().push(&hello[..245]);
        sent(&mut m, c);
        assert_eq!(m.sys.world.pipes.get(p[0]).unwrap().peek(6), b"come\x16\x03");
        let (c, p) = open(&mut m);
        let n = log(&m).len();
        for d in [&b"\x16\x03\x03"[..], b"\x00\x09\x02abc"] {
            m.sys.world.pipes.get_mut(p[1]).unwrap().push(d);
            sent(&mut m, c);
        }
        assert_eq!(log(&m)[n..], [r#"sent 9 bytes to 1.2.3.4:443: "\x16\x03\x03\x00\t\x02abc""#]);
    }
}
