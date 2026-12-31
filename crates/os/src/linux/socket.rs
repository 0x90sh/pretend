//! Sockets: addresses, connecting, and moving bytes and packets. The calls for messages and options
//! are in `message`.

use super::err::*;
use super::files::special;
use super::io::{After, Got, O_CLOEXEC, O_NONBLOCK, O_RDWR};
use super::order::{Order, Words};
use super::path::Who;
use super::poll::*;
use super::{half_closed, no, ok, on, ret, unknown, Call, Linux, Open, Out, Src, R};
use crate::event::What;
use crate::machine::{Machine, Place};
use crate::net::{self, Reach};
use crate::vfs::{Kind, ROOT};
use crate::world::Pipe;
use pretend_keep::Keep;
use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

pub const UNIX: u32 = 1;
pub const INET: u32 = 2;
pub const INET6: u32 = 10;
pub const NETLINK: u32 = 16;
pub const STREAM: u32 = 1;
pub const DGRAM: u32 = 2;
const RAW: u32 = 3;
pub const SEQPACKET: u32 = 5;

pub const MSG_PEEK: u32 = 2;
pub const MSG_CTRUNC: u32 = 8;
pub const MSG_TRUNC: u32 = 0x20;
pub const MSG_DONTWAIT: u32 = 0x40;
pub const MSG_EOR: u32 = 0x80;
pub const MSG_WAITALL: u32 = 0x100;
pub const MSG_NOSIGNAL: u32 = 0x4000;

const UNIX_ROOM: usize = 212_992;
const TCP_ROOM: usize = 2_626_560;
const MOST_PACKETS: usize = 512;
pub const PACKET: usize = 100;
const MOST_SOCKETS: usize = 65536;

#[derive(Clone, PartialEq, Debug, Keep)]
pub enum Addr {
    /// A path, or an abstract name that starts with a zero byte. Empty if unnamed.
    Unix(Vec<u8>),
    Net(SocketAddr),
    Link(u32, u32),
}

#[derive(Clone, Copy, PartialEq, Debug, Keep)]
pub enum State {
    Fresh,
    Listening,
    Open,
}

#[derive(Clone, Keep)]
pub struct Packet {
    pub data: Arc<[u8]>,
    pub from: Option<Addr>,
    pub rights: Vec<u32>,
    pub cred: [u32; 3],
}

#[derive(Clone, Keep)]
pub struct Rights {
    pub start: u64,
    pub end: u64,
    pub open: Vec<u32>,
}

#[derive(Clone, Keep)]
pub struct Sock {
    pub family: u32,
    pub kind: u32,
    pub proto: u32,
    pub state: State,
    pub soon: bool,
    pub local: Option<Addr>,
    pub peer: Option<Addr>,
    pub rx: u32,
    pub tx: u32,
    pub conn: Option<u32>,
    pub mate: Option<u32>,
    pub queue: Arc<VecDeque<u32>>,
    pub backlog: u32,
    pub packets: Arc<VecDeque<Packet>>,
    pub bytes: usize,
    pub news: u64,
    pub rights: Arc<VecDeque<Rights>>,
    pub shut: [bool; 2],
    pub err: i32,
    pub reset: bool,
    pub cred: [u32; 3],
    pub peer_cred: [u32; 3],
    pub opts: Arc<BTreeMap<(u32, u32), i32>>,
    pub limit: [u64; 2],
}

pub struct Taken {
    pub data: Vec<u8>,
    pub full: usize,
    pub from: Option<Addr>,
    pub rights: Vec<u32>,
    pub cred: [u32; 3],
    pub place: Place,
    pub after: After,
    pub end: bool,
}

pub fn read_addr(m: &mut Machine, at: u64, len: u64) -> Result<(u32, Addr), Out> {
    let o = Order::here(m);
    let len = len as u32 as u64;
    if !(2..=128).contains(&len) {
        return Err(Out::Err(EINVAL));
    }
    let b = m.cpu.read_vec(at, len as usize)?;
    let family = o.u16(&b) as u32;
    let port = || u16::from_be_bytes([b[2], b[3]]);
    let a = match family {
        UNIX => {
            if b.len() > 110 {
                return Err(Out::Err(EINVAL));
            }
            let p = &b[2..];
            Addr::Unix(match p.first() {
                Some(0) | None => p.to_vec(),
                _ => p.split(|c| *c == 0).next().unwrap().to_vec(),
            })
        }
        INET if b.len() >= 16 => Addr::Net(SocketAddr::new(Ipv4Addr::new(b[4], b[5], b[6], b[7]).into(), port())),
        INET6 if b.len() >= 24 => {
            let ip: [u8; 16] = b[8..24].try_into().unwrap();
            Addr::Net(SocketAddr::new(Ipv6Addr::from(ip).into(), port()))
        }
        NETLINK if b.len() >= 12 => Addr::Link(o.u32(&b[4..8]), o.u32(&b[8..12])),
        INET | INET6 | NETLINK => return Err(Out::Err(EINVAL)),
        _ => Addr::Unix(vec![]),
    };
    Ok((family, a))
}

pub fn addr_bytes(o: Order, a: &Addr) -> Vec<u8> {
    let mut b;
    match a {
        Addr::Unix(p) => {
            b = o.of(1u16).to_vec();
            b.extend(p);
            if p.first().is_some_and(|c| *c != 0) {
                b.push(0)
            }
        }
        Addr::Net(SocketAddr::V4(a)) => {
            b = o.of(2u16).to_vec();
            b.extend(a.port().to_be_bytes());
            b.extend(a.ip().octets());
            b.extend([0; 8])
        }
        Addr::Net(SocketAddr::V6(a)) => {
            b = o.of(10u16).to_vec();
            b.extend(a.port().to_be_bytes());
            b.extend([0; 4]);
            b.extend(a.ip().octets());
            b.extend(o.of(a.scope_id()))
        }
        Addr::Link(pid, groups) => {
            b = o.of(16u16).to_vec();
            b.extend([0; 2]);
            b.extend(o.of(*pid));
            b.extend(o.of(*groups))
        }
    }
    b
}

pub fn write_addr(m: &mut Machine, a: Option<&Addr>, at: u64, len_at: u64) -> Result<(), Out> {
    if at == 0 || len_at == 0 {
        return Ok(());
    }
    let room = m.cpu.get_u32(len_at)? as i32;
    if room < 0 {
        return Err(Out::Err(EINVAL));
    }
    let b = a.map_or(vec![], |a| addr_bytes(Order::here(m), a));
    m.cpu.write(at, &b[..b.len().min(room as usize)])?;
    Ok(m.cpu.set_u32(len_at, b.len() as u32)?)
}

fn plain(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v) => v.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        ip => ip,
    }
}

fn is_own(m: &Machine, ip: IpAddr) -> bool {
    let ip = plain(ip);
    ip.is_loopback() || ip.is_unspecified() || ip == IpAddr::V4(m.sys.world.me.ip)
}

fn dressed(family: u32, a: SocketAddr) -> SocketAddr {
    match (family, a.ip()) {
        (INET6, IpAddr::V4(v)) => SocketAddr::new(v.to_ipv6_mapped().into(), a.port()),
        _ => a,
    }
}

impl Sock {
    pub fn new(family: u32, kind: u32, proto: u32, cred: [u32; 3]) -> Sock {
        Sock {
            family,
            kind,
            proto,
            state: State::Fresh,
            soon: false,
            local: None,
            peer: None,
            rx: 0,
            tx: 0,
            conn: None,
            mate: None,
            queue: Default::default(),
            backlog: 0,
            packets: Default::default(),
            bytes: 0,
            news: 0,
            rights: Default::default(),
            shut: [false; 2],
            err: 0,
            reset: false,
            cred,
            peer_cred: [0, u32::MAX, u32::MAX],
            opts: Default::default(),
            limit: [0; 2],
        }
    }

    pub fn is_net(&self) -> bool {
        self.family == INET || self.family == INET6
    }

    pub fn is_stream(&self) -> bool {
        self.kind == STREAM
    }

    pub fn opt(&self, level: u32, name: u32) -> i32 {
        self.opts.get(&(level, name)).copied().unwrap_or(0)
    }

    pub fn net_local(&self) -> Option<SocketAddr> {
        match self.local {
            Some(Addr::Net(a)) => Some(a),
            _ => None,
        }
    }

    fn takes(&self, to: SocketAddr) -> bool {
        let Some(l) = self.net_local() else { return false };
        if l.port() != to.port() {
            return false;
        }
        let v4 = plain(to.ip()).is_ipv4();
        let fits = if self.family == INET { v4 } else { !v4 || plain(l.ip()).is_ipv4() || self.opt(41, 26) == 0 };
        fits && (l.ip().is_unspecified() || plain(l.ip()) == plain(to.ip()))
    }
}

impl Linux {
    pub(super) fn sock_of(&mut self, m: &Machine, fd: u64) -> Result<(u32, Open, u32), Out> {
        let (id, o) = self.open_of(m, fd)?;
        match o.src {
            Src::Sock(s) => Ok((id, o, s)),
            _ => Err(Out::Err(ENOTSOCK)),
        }
    }

    pub(super) fn sk(&mut self, s: u32) -> &mut Sock {
        self.socks.get_mut(s).expect("an open socket")
    }

    fn own_cred(&mut self, m: &Machine) -> [u32; 3] {
        let p = self.proc(m);
        [p.pid, p.uid[1], p.gid[1]]
    }

    fn new_sock(&mut self, m: &mut Machine, family: u64, kind: u64, proto: u64) -> Result<Sock, Out> {
        let (family, flags, kind, proto) = (family as u32, kind as u32 & !0xf, kind as u32 & 0xf, proto as u32);
        let no = |e| Err(Out::Err(e));
        if flags & !(O_NONBLOCK | O_CLOEXEC) != 0 || kind > 10 || kind == 0 {
            return no(EINVAL);
        }
        if self.socks.len() >= MOST_SOCKETS {
            return no(ENFILE);
        }
        let raw = self.proc(m).caps[0] >> 13 & 1 != 0;
        let proto = match family {
            UNIX => match kind {
                STREAM | DGRAM | SEQPACKET if proto <= 1 => 0,
                RAW => 0,
                _ if proto > 1 => return no(EPROTONOSUPPORT),
                _ => return no(ESOCKTNOSUPPORT),
            },
            INET | INET6 => match (kind, proto) {
                (STREAM, 0 | 6) => 6,
                (DGRAM, 0 | 17) => 17,
                (DGRAM, 1) if family == INET => 1,
                (DGRAM, 58) if family == INET6 => 58,
                (DGRAM, 136) => return Err(Out::Unknown("UDP-Lite is not supported".into())),
                (STREAM, 262) => return no(ENOPROTOOPT),
                (STREAM | DGRAM, _) => return no(EPROTONOSUPPORT),
                (RAW, 0) => return no(EPROTONOSUPPORT),
                (RAW, _) if !raw => return no(EPERM),
                (RAW, _) => return Err(Out::Unknown("raw network packets are not supported".into())),
                (SEQPACKET, _) => return no(ESOCKTNOSUPPORT),
                _ => return no(ESOCKTNOSUPPORT),
            },
            NETLINK => match kind {
                RAW | DGRAM if matches!(proto, 0 | 4 | 9 | 10 | 12 | 15 | 16) => proto,
                RAW | DGRAM => return no(EPROTONOSUPPORT),
                _ => return no(ESOCKTNOSUPPORT),
            },
            17 if !raw => return no(EPERM),
            17 => return Err(Out::Unknown("raw network frames are not supported".into())),
            _ => return no(EAFNOSUPPORT),
        };
        let kind = if family == UNIX && kind == RAW { DGRAM } else { kind };
        let cred = self.own_cred(m);
        Ok(Sock::new(family, kind, proto, cred))
    }

    fn sock_open(&mut self, m: &mut Machine, s: u32, kind: u64) -> u32 {
        let name = format!("socket:[{}]", super::io::sock_ino(s));
        self.open_new(m, Src::Sock(s), O_RDWR | kind as u32 & O_NONBLOCK, &name)
    }

    pub(super) fn socket(&mut self, m: &mut Machine, family: u64, kind: u64, proto: u64) -> R {
        let s = self.new_sock(m, family, kind, proto)?;
        let s = self.socks.add(s);
        let o = self.sock_open(m, s, kind);
        self.give_fd(m, o, kind as u32 & O_CLOEXEC != 0)
    }

    fn give_fd(&mut self, m: &mut Machine, open: u32, cloexec: bool) -> R {
        match self.fd_new(m, open, cloexec, 0) {
            Ok(fd) => ret(fd as u64),
            Err(e) => {
                self.opens.get_mut(open).unwrap().refs = 1;
                self.release(m, open);
                Err(e)
            }
        }
    }

    pub(super) fn socketpair(&mut self, m: &mut Machine, family: u64, kind: u64, proto: u64, to: u64) -> R {
        let a = self.new_sock(m, family, kind, proto)?;
        if a.family != UNIX {
            return no(EOPNOTSUPP);
        }
        m.cpu.probe_write(to, 8)?;
        let (a, b) = (self.socks.add(a.clone()), self.socks.add(a));
        self.join(m, a, b, None);
        let list = [a, b].map(|s| self.sock_open(m, s, kind));
        self.pair_out(m, Some(to), list, kind as u32 & O_CLOEXEC != 0)
    }

    fn join(&mut self, m: &mut Machine, a: u32, b: u32, conn: Option<u32>) {
        let stream = self.sk(a).is_stream();
        let pipes = match conn.and_then(|c| m.sys.world.net.conns.get(c)) {
            Some(c) => {
                let p = c.pipes;
                for p in p {
                    m.sys.world.pipes.get_mut(p).unwrap().cap = self.tcp_room()
                }
                p
            }
            None if stream => {
                [0, 1].map(|_| m.sys.world.add_pipe(Pipe { readers: 1, writers: 1, cap: self.room(), ..Pipe::new() }))
            }
            None => [0, 0],
        };
        let creds = [self.sk(a).cred, self.sk(b).cred];
        for (i, (x, y)) in [(a, b), (b, a)].into_iter().enumerate() {
            let s = self.sk(x);
            s.state = State::Open;
            (s.rx, s.tx, s.conn) = (pipes[i], pipes[1 - i], conn);
            s.mate = Some(y);
            s.peer_cred = creds[1 - i];
            s.news += 1
        }
    }

    fn unix_at(&mut self, m: &mut Machine, p: &[u8]) -> Result<u32, Out> {
        if p.is_empty() {
            return Err(Out::Err(EINVAL));
        }
        if p[0] == 0 {
            let want = Addr::Unix(p.to_vec());
            return self
                .socks
                .iter()
                .find(|(_, s)| s.local.as_ref() == Some(&want))
                .map(|x| x.0)
                .ok_or(Out::Err(ECONNREFUSED));
        }
        let cwd = self.proc(m).cwd;
        let id = self.walk(m, if p[0] == b'/' { ROOT } else { cwd }, p, true)?.there()?;
        let who: Who = self.who(m);
        let n = m.sys.world.files.get(id).ok_or(Out::Err(ENOENT))?;
        if !who.may(n, 2) {
            return Err(Out::Err(EACCES));
        }
        match n.kind {
            Kind::Special(d) if d & (special::MADE | special::FIFO | special::SOCKET) == special::SOCKET => {
                Some(d as u32).filter(|s| self.socks.get(*s).is_some()).ok_or(Out::Err(ECONNREFUSED))
            }
            _ => Err(Out::Err(ECONNREFUSED)),
        }
    }

    fn port_used(&self, me: u32, a: SocketAddr) -> bool {
        let s = self.socks.get(me).unwrap();
        self.socks.iter().filter(|(k, _)| *k != me).any(|(_, o)| {
            let Some(l) = o.net_local().filter(|l| l.port() == a.port()) else { return false };
            let other = o.kind != s.kind
                || o.conn.is_some()
                || o.family != s.family
                    && (o.family == INET6 && o.opt(41, 26) != 0 || s.family == INET6 && s.opt(41, 26) != 0)
                || !l.ip().is_unspecified() && !a.ip().is_unspecified() && plain(l.ip()) != plain(a.ip());
            let shared = s.opt(1, 15) != 0 && o.opt(1, 15) != 0
                || s.opt(1, 2) != 0 && o.opt(1, 2) != 0 && (s.kind == DGRAM || o.state != State::Listening);
            !other && !shared
        })
    }

    fn free_port(&mut self, m: &mut Machine, s: u32, ip: IpAddr) -> Result<u16, Out> {
        for _ in 0..30_000 {
            let p = m.sys.world.net.free_port();
            if !self.port_used(s, SocketAddr::new(ip, p)) {
                return Ok(p);
            }
        }
        Err(Out::Err(EADDRINUSE))
    }

    fn any(family: u32) -> IpAddr {
        if family == INET {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        }
    }

    fn own_addr(&mut self, m: &mut Machine, s: u32, to: Option<SocketAddr>) -> Result<SocketAddr, Out> {
        let (family, have) = (self.sk(s).family, self.sk(s).net_local());
        let ip = match (to, have) {
            (_, Some(a)) if !a.ip().is_unspecified() => a.ip(),
            (Some(to), _) if plain(to.ip()).is_loopback() => to.ip(),
            (Some(to), _) if plain(to.ip()).is_ipv4() => m.sys.world.me.ip.into(),
            _ => Self::any(family),
        };
        let port = match have.map(|a| a.port()) {
            Some(p) if p != 0 => p,
            _ => self.free_port(m, s, ip)?,
        };
        let a = dressed(family, SocketAddr::new(ip, port));
        self.sk(s).local = Some(Addr::Net(a));
        Ok(a)
    }

    pub(super) fn bind(&mut self, m: &mut Machine, fd: u64, at: u64, len: u64) -> R {
        let (_, _, s) = self.sock_of(m, fd)?;
        let (family, a) = read_addr(m, at, len)?;
        let own = self.sk(s).clone();
        if own.family != family && !(own.family == INET && family == 0) {
            return no(if own.is_net() { EAFNOSUPPORT } else { EINVAL });
        }
        match a {
            Addr::Unix(p) => {
                if own.local.is_some() {
                    return no(EINVAL);
                }
                let name = if p.is_empty() {
                    (0u32..)
                        .map(|i| format!("\0{:05x}", i.wrapping_add(s) & 0xf_ffff).into_bytes())
                        .find(|n| self.unix_at(m, n).is_err())
                        .unwrap()
                } else if p[0] == 0 {
                    if self.unix_at(m, &p).is_ok() {
                        return no(EADDRINUSE);
                    }
                    p
                } else {
                    let cwd = self.proc(m).cwd;
                    let w = self.walk(m, if p[0] == b'/' { ROOT } else { cwd }, &p, false)?;
                    if w.id.is_some() {
                        return no(EADDRINUSE);
                    }
                    self.make(m, &w, Kind::Special(special::SOCKET | s as u64), 0o777)?;
                    p
                };
                m.event(What::Net { text: format!("local socket {}", shown(&name)).into() });
                self.sk(s).local = Some(Addr::Unix(name))
            }
            Addr::Net(a) => {
                if own.net_local().is_some_and(|l| l.port() != 0) || own.state != State::Fresh {
                    return no(EINVAL);
                }
                let many = matches!(plain(a.ip()), IpAddr::V4(v) if v.is_multicast() || v.is_broadcast());
                if !is_own(m, a.ip()) && !(many && own.kind == DGRAM) {
                    return no(EADDRNOTAVAIL);
                }
                if own.family == INET6 && own.opt(41, 26) != 0 && a.ip().is_ipv6() && plain(a.ip()).is_ipv4() {
                    return no(EINVAL);
                }
                let port = match a.port() {
                    0 if own.proto == 1 || own.proto == 58 => m.sys.world.net.free_port(),
                    0 => self.free_port(m, s, a.ip())?,
                    p if p < 1024 && self.proc(m).caps[0] >> 10 & 1 == 0 => return no(EACCES),
                    p if self.port_used(s, a) => return if p != 0 { no(EADDRINUSE) } else { ok() },
                    p => p,
                };
                self.sk(s).local = Some(Addr::Net(SocketAddr::new(a.ip(), port)))
            }
            Addr::Link(pid, groups) => {
                let pid = if pid != 0 { pid } else { self.link_pid(m, s) };
                self.sk(s).local = Some(Addr::Link(pid, groups))
            }
        }
        ok()
    }

    pub(super) fn link_pid(&mut self, m: &Machine, s: u32) -> u32 {
        if let Some(Addr::Link(p, _)) = self.sk(s).local {
            return p;
        }
        let (own, proto) = (m.pid(), self.sk(s).proto);
        let used = self
            .socks
            .iter()
            .any(|(k, o)| k != s && o.proto == proto && matches!(o.local, Some(Addr::Link(p, _)) if p == own));
        if used {
            u32::MAX - 4096 - s
        } else {
            own
        }
    }

    pub(super) fn listen(&mut self, m: &mut Machine, fd: u64, backlog: u64) -> R {
        let (_, _, s) = self.sock_of(m, fd)?;
        let own = self.sk(s).clone();
        if own.kind != STREAM && own.kind != SEQPACKET || own.family == NETLINK {
            return no(EOPNOTSUPP);
        }
        if own.state == State::Open || own.family == UNIX && own.local.is_none() {
            return no(EINVAL);
        }
        let backlog = (backlog as u32).min(4096);
        if own.state == State::Fresh && own.is_net() {
            let a = self.own_addr(m, s, None)?;
            let clash = self.socks.iter().any(|(k, o)| {
                k != s
                    && o.state == State::Listening
                    && o.is_net()
                    && o.takes(a)
                    && !(o.opt(1, 15) != 0 && own.opt(1, 15) != 0)
            });
            if clash {
                return no(EADDRINUSE);
            }
            m.event(What::Net { text: format!("listens on {a}").into() })
        }
        let cred = self.own_cred(m);
        let k = self.sk(s);
        (k.state, k.backlog, k.cred) = (State::Listening, backlog, cred);
        ok()
    }

    pub(super) fn accept(&mut self, m: &mut Machine, c: &Call, fd: u64, addr: u64, len: u64, flags: u64) -> R {
        if flags as u32 & !(O_NONBLOCK | O_CLOEXEC) != 0 {
            return no(EINVAL);
        }
        let (id, o, s) = self.sock_of(m, fd)?;
        let own = self.sk(s).clone();
        if own.kind != STREAM && own.kind != SEQPACKET {
            return no(EOPNOTSUPP);
        }
        if own.state != State::Listening || own.shut[0] {
            return no(EINVAL);
        }
        let Some(new) = own.queue.front().copied() else {
            if o.flags & O_NONBLOCK != 0 {
                return no(EAGAIN);
            }
            let until = self.wait_limit(m, c, own.limit[0]);
            if until.is_some_and(|u| u <= m.now()) {
                return no(EAGAIN);
            }
            let name = own.local.as_ref().map_or(String::new(), show_addr);
            return self.wait_file(m, c, id, POLLIN, until, 0, format!("a connection to {name}"));
        };
        if self.proc(m).fds.len() as u64 >= self.proc(m).limits[7].0 {
            return no(EMFILE);
        }
        let peer = self.sk(new).peer.clone().unwrap_or(Addr::Unix(vec![]));
        write_addr(m, Some(&peer), addr, len)?;
        Arc::make_mut(&mut self.sk(s).queue).pop_front();
        let cred = self.own_cred(m);
        self.sk(new).cred = cred;
        let o = self.sock_open(m, new, flags);
        self.changed(m);
        self.give_fd(m, o, flags as u32 & O_CLOEXEC != 0)
    }

    pub(super) fn wait_limit(&self, m: &Machine, c: &Call, most: u64) -> Option<u64> {
        c.limit((most != 0).then(|| m.now().saturating_add(most)))
    }

    pub(super) fn connect(&mut self, m: &mut Machine, c: &Call, fd: u64, at: u64, len: u64) -> R {
        let (_, o, s) = self.sock_of(m, fd)?;
        let (family, a) = read_addr(m, at, len)?;
        let own = self.sk(s).clone();
        let block = o.flags & O_NONBLOCK == 0;
        if family == 0 {
            return self.disconnect(m, s);
        }
        if own.family != family && !(own.family == INET6 && family == INET && own.kind == DGRAM) {
            return no(if own.is_net() { EAFNOSUPPORT } else { EINVAL });
        }
        match a {
            Addr::Link(..) => {
                let pid = self.link_pid(m, s);
                let k = self.sk(s);
                (k.peer, k.local) = (Some(a), Some(Addr::Link(pid, 0)));
                ok()
            }
            Addr::Unix(p) => self.connect_unix(m, c, s, &p, block),
            Addr::Net(mut to) => {
                if to.ip().is_unspecified() {
                    to.set_ip(if to.is_ipv4() { Ipv4Addr::LOCALHOST.into() } else { Ipv6Addr::LOCALHOST.into() })
                }
                if own.kind == DGRAM {
                    if to.is_ipv6() && plain(to.ip()).is_ipv6() && !is_own(m, to.ip()) {
                        return no(ENETUNREACH);
                    }
                    if to.ip() == IpAddr::V4(Ipv4Addr::BROADCAST) && own.opt(1, 6) == 0 {
                        return no(EACCES);
                    }
                    self.own_addr(m, s, Some(to))?;
                    let k = self.sk(s);
                    (k.peer, k.state) = (Some(Addr::Net(to)), State::Open);
                    return ok();
                }
                self.connect_tcp(m, s, to, block)
            }
        }
    }

    fn disconnect(&mut self, m: &mut Machine, s: u32) -> R {
        let own = self.sk(s).clone();
        if own.is_stream() && own.state == State::Open {
            self.hang_up(m, s)
        }
        let k = self.sk(s);
        (k.peer, k.mate, k.conn, k.err, k.soon) = (None, None, None, 0, false);
        if k.state == State::Open {
            k.state = State::Fresh;
            if k.is_net() {
                k.local = None
            }
        }
        ok()
    }

    fn connect_tcp(&mut self, m: &mut Machine, s: u32, to: SocketAddr, block: bool) -> R {
        let own = self.sk(s).clone();
        match own.state {
            State::Open if own.soon => {
                self.sk(s).soon = false;
                return ok();
            }
            State::Open | State::Listening => return no(EISCONN),
            State::Fresh if own.soon => {
                let k = self.sk(s);
                k.soon = false;
                return no(match std::mem::take(&mut k.err) {
                    0 => ECONNABORTED,
                    e => e,
                });
            }
            State::Fresh => {}
        }
        let late = |k: &mut Linux, e: i32| {
            if block {
                return no(e);
            }
            let k = k.sk(s);
            (k.soon, k.err) = (true, e);
            k.news += 1;
            no(EINPROGRESS)
        };
        let there = self
            .socks
            .iter()
            .find(|(_, o)| o.state == State::Listening && o.is_net() && o.is_stream() && !o.shut[0] && o.takes(to))
            .map(|x| x.0);
        if let Some(there) = there.filter(|_| is_own(m, to.ip())) {
            let from = self.own_addr(m, s, Some(to))?;
            let l = self.sk(there).clone();
            m.event(What::Net { text: format!("connect to {to}: the program itself").into() });
            let conn = net::pair(m, from, to);
            let mut new = Sock::new(l.family, l.kind, l.proto, l.cred);
            (new.local, new.peer) = (Some(Addr::Net(dressed(l.family, to))), Some(Addr::Net(dressed(l.family, from))));
            (new.opts, new.limit) = (l.opts, l.limit);
            let new = self.socks.add(new);
            self.join(m, s, new, Some(conn));
            self.sk(s).peer = Some(Addr::Net(to));
            let k = self.sk(there);
            Arc::make_mut(&mut k.queue).push_back(new);
            k.news += 1;
            m.yield_now()
        } else {
            if to.is_ipv6() && plain(to.ip()).is_ipv6() && !is_own(m, to.ip()) {
                m.event(What::Net { text: format!("connect to {to}: unreachable, there is no IPv6 network").into() });
                return no(ENETUNREACH);
            }
            let from = self.own_addr(m, s, Some(to))?;
            let clear = SocketAddr::new(plain(to.ip()), to.port());
            let conn = match net::connect(m, Some(SocketAddr::new(plain(from.ip()), from.port())), clear) {
                Reach::Open(c) => c,
                Reach::Refused => return late(self, ECONNREFUSED),
                Reach::Unreachable => return no(ENETUNREACH),
                Reach::Ask => return unknown(crate::net::nobody(m, to)),
            };
            let pipes = m.sys.world.net.conns.get(conn).unwrap().pipes;
            m.sys.world.pipes.get_mut(pipes[1]).unwrap().cap = self.tcp_room();
            let k = self.sk(s);
            (k.state, k.rx, k.tx, k.conn, k.peer) = (State::Open, pipes[0], pipes[1], Some(conn), Some(Addr::Net(to)));
            k.news += 1
        }
        if block {
            return ok();
        }
        self.sk(s).soon = true;
        no(EINPROGRESS)
    }

    pub(crate) fn listening(&self) -> Vec<u16> {
        let open =
            self.socks.iter().filter(|(_, o)| o.state == State::Listening && o.is_net() && o.is_stream() && !o.shut[0]);
        open.filter_map(|(_, o)| Some(o.net_local()?.port())).collect()
    }

    pub(crate) fn called(
        &mut self,
        m: &mut Machine,
        conn: u32,
        from: SocketAddr,
        to: SocketAddr,
    ) -> Result<(), String> {
        let open = |o: &Sock| o.state == State::Listening && o.is_net() && o.is_stream() && !o.shut[0];
        let Some(there) = self.socks.iter().find(|(_, o)| open(o) && o.takes(to)).map(|x| x.0) else {
            return Err(net::no_listener(to.port(), self.listening()));
        };
        let l = self.sk(there).clone();
        let pipes = m.sys.world.net.conns.get(conn).unwrap().pipes;
        m.sys.world.pipes.get_mut(pipes[1]).unwrap().cap = self.tcp_room();
        let mut new = Sock::new(l.family, l.kind, l.proto, l.cred);
        (new.local, new.peer) = (Some(Addr::Net(dressed(l.family, to))), Some(Addr::Net(dressed(l.family, from))));
        (new.opts, new.limit) = (l.opts, l.limit);
        (new.state, new.rx, new.tx, new.conn) = (State::Open, pipes[0], pipes[1], Some(conn));
        let new = self.socks.add(new);
        let k = self.sk(there);
        Arc::make_mut(&mut k.queue).push_back(new);
        k.news += 1;
        self.changed(m);
        Ok(())
    }

    fn connect_unix(&mut self, m: &mut Machine, c: &Call, s: u32, p: &[u8], block: bool) -> R {
        let own = self.sk(s).clone();
        let there = self.unix_at(m, p)?;
        let l = self.sk(there).clone();
        if l.kind != own.kind {
            return no(if p.first() == Some(&0) { ECONNREFUSED } else { EPROTOTYPE });
        }
        if own.kind == DGRAM {
            let k = self.sk(s);
            (k.mate, k.peer, k.state) = (Some(there), Some(Addr::Unix(p.to_vec())), State::Open);
            return ok();
        }
        match own.state {
            State::Open => return no(EISCONN),
            State::Listening => return no(EINVAL),
            State::Fresh => {}
        }
        if l.state != State::Listening || l.shut[0] {
            return no(ECONNREFUSED);
        }
        if l.queue.len() > l.backlog as usize {
            if !block {
                return no(EAGAIN);
            }
            return c.wait(None, format!("a slot in the queue of {}", shown(p)), &[on::CHANGE, self.changes]);
        }
        let mut new = Sock::new(UNIX, l.kind, 0, l.cred);
        (new.local, new.peer, new.opts) = (l.local.clone(), own.local, l.opts);
        let new = self.socks.add(new);
        self.join(m, s, new, None);
        let cred = self.own_cred(m);
        self.sk(new).peer_cred = cred;
        self.sk(s).peer = l.local;
        let k = self.sk(there);
        Arc::make_mut(&mut k.queue).push_back(new);
        k.news += 1;
        m.event(What::Net { text: format!("connect to the local socket {}", shown(p)).into() });
        m.yield_now();
        ok()
    }

    fn hang_up(&mut self, m: &mut Machine, s: u32) {
        let k = self.sk(s).clone();
        let left = m.sys.world.pipes.get(k.rx).is_some_and(|p| !p.is_empty());
        if let Some(mate) = k.mate.filter(|x| self.socks.get(*x).is_some()) {
            let o = self.sk(mate);
            if k.kind == STREAM && left && o.err == 0 {
                o.err = ECONNRESET;
                if o.is_net() && !std::mem::replace(&mut o.shut, [true; 2])[1] {
                    half_closed(m, k.rx, false, true)
                }
            }
            if k.kind != DGRAM {
                o.mate = None
            }
            o.news += 1
        }
        if k.is_stream() {
            if !(k.shut[0] && k.family == UNIX) {
                half_closed(m, k.rx, true, false)
            }
            if !k.shut[1] {
                half_closed(m, k.tx, false, true)
            }
            if let Some(conn) = k.conn.filter(|c| m.sys.world.net.conns.get(*c).is_some_and(|c| c.outside)) {
                net::left(m, conn);
                m.sys.world.pipes.remove(k.rx);
                m.sys.world.pipes.remove(k.tx);
            }
        }
        for r in k.rights.iter() {
            r.open.iter().for_each(|o| self.release(m, *o))
        }
        self.sk(s).rights = Default::default()
    }

    pub(super) fn close_socket(&mut self, m: &mut Machine, s: u32) {
        let k = self.sk(s).clone();
        if k.state == State::Open && k.kind != DGRAM || !k.rights.is_empty() {
            self.hang_up(m, s)
        }
        for q in k.queue.iter() {
            self.close_socket(m, *q)
        }
        for p in k.packets.iter() {
            p.rights.iter().for_each(|o| self.release(m, *o))
        }
        self.socks.remove(s);
        self.changed(m)
    }

    pub(super) fn shutdown(&mut self, m: &mut Machine, fd: u64, how: u64) -> R {
        let (_, _, s) = self.sock_of(m, fd)?;
        let how = how as u32;
        if how > 2 {
            return no(EINVAL);
        }
        let k = self.sk(s).clone();
        let (read, write) = (how != 1, how != 0);
        if k.state == State::Listening && k.is_net() {
            if read {
                self.sk(s).shut[0] = true;
                for q in k.queue.iter() {
                    self.close_socket(m, *q)
                }
                self.sk(s).queue = Default::default();
                self.changed(m)
            }
            return ok();
        }
        if k.state != State::Open {
            if k.is_net() {
                // `shutdown` fails before connecting but still takes effect afterwards
                self.sk(s).shut = [k.shut[0] || read, k.shut[1] || write]
            }
            return no(ENOTCONN);
        }
        let x = self.sk(s);
        x.shut = [k.shut[0] || read, k.shut[1] || write];
        x.news += 1;
        if k.is_stream() {
            if read && !k.shut[0] && k.family == UNIX {
                half_closed(m, k.rx, true, false)
            }
            if write && !k.shut[1] {
                half_closed(m, k.tx, false, true);
                if let Some(conn) = k.conn {
                    net::left(m, conn)
                }
            }
        }
        if let Some(o) = k.mate.and_then(|o| self.socks.get_mut(o)) {
            o.news += 1
        }
        self.changed(m);
        ok()
    }

    fn ended(&self, m: &Machine, k: &Sock) -> bool {
        match k.kind {
            STREAM => m.sys.world.pipes.get(k.rx).is_none_or(|p| p.writers == 0),
            SEQPACKET => k.mate.and_then(|o| self.socks.get(o)).is_none_or(|o| o.shut[1]),
            _ => false,
        }
    }

    fn deaf(&self, m: &Machine, k: &Sock) -> bool {
        match k.kind {
            STREAM => m.sys.world.pipes.get(k.tx).is_none_or(|p| p.readers == 0),
            _ => k.mate.and_then(|o| self.socks.get(o)).is_none_or(|o| o.shut[0]),
        }
    }

    pub(super) fn sock_events(&self, m: &Machine, s: u32) -> u32 {
        const IN: u32 = POLLIN | POLLRDNORM;
        let Some(k) = self.socks.get(s) else { return POLLHUP };
        let out = POLLOUT | POLLWRNORM | if k.family == UNIX { 0x200 } else { 0 };
        let mut v = if k.err != 0 || k.reset { POLLERR } else { 0 };
        if k.kind == DGRAM || k.family == NETLINK {
            if !k.packets.is_empty() || k.shut[0] {
                v |= IN
            }
            if k.shut[0] {
                v |= POLLRDHUP
            }
            if k.shut == [true; 2] {
                v |= POLLHUP
            }
            let full = k.family == UNIX
                && k.mate
                    .and_then(|o| self.socks.get(o))
                    .is_some_and(|o| o.packets.len() >= MOST_PACKETS && o.mate != Some(s));
            return if full { v } else { v | out };
        }
        match k.state {
            State::Listening => return if k.queue.is_empty() && !k.shut[0] { v } else { v | IN },
            State::Fresh => return v | POLLHUP | out | if k.err != 0 { IN | POLLRDHUP } else { 0 },
            State::Open => {}
        }
        let end = self.ended(m, k) || k.shut[0];
        let data = if k.is_stream() {
            m.sys.world.pipes.get(k.rx).is_some_and(|p| !p.is_empty())
        } else {
            !k.packets.is_empty()
        };
        if data || end || k.reset {
            v |= IN
        }
        if end || k.reset {
            v |= POLLRDHUP
        }
        let gone = k.family == UNIX && self.deaf(m, k) && self.ended(m, k);
        if end && k.shut[1] || gone || k.reset {
            v |= POLLHUP
        }
        let room = match k.kind {
            STREAM => m.sys.world.pipes.get(k.tx).is_none_or(|p| p.readers == 0 || p.room() >= 4096),
            _ => k
                .mate
                .and_then(|o| self.socks.get(o))
                .is_none_or(|o| o.packets.len() < MOST_PACKETS && o.bytes < self.room()),
        };
        if room || k.shut[1] {
            v |= out
        }
        v
    }

    pub(super) fn sock_pulse(&self, m: &Machine, s: u32) -> [u64; 2] {
        let Some(k) = self.socks.get(s) else { return [1; 2] };
        let pipe = |p: u32| m.sys.world.pipes.get(p);
        let gone = self.ended(m, k) as u64;
        let read = pipe(k.rx).map_or(0, |p| p.total);
        let write = pipe(k.tx).map_or(0, |p| p.freed);
        [read * 2 + gone + (k.news << 40), write * 2 + self.deaf(m, k) as u64 + (k.news << 40)]
    }

    pub(super) fn sock_waiting(&mut self, m: &Machine, s: u32) -> usize {
        let k = self.sk(s);
        match k.kind {
            STREAM => m.sys.world.pipes.get(k.rx).map_or(0, |p| p.len()),
            _ => k.packets.front().map_or(0, |p| p.data.len()),
        }
    }

    pub(super) fn sock_fetch(
        &mut self,
        m: &mut Machine,
        c: &Call,
        open: u32,
        s: u32,
        n: usize,
        flags: u32,
    ) -> Result<Got, Out> {
        let t = self.take_from(m, c, open, s, n, flags, 0)?;
        Ok(Got { data: t.data, place: t.place, after: t.after })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn take_from(
        &mut self,
        m: &mut Machine,
        c: &Call,
        open: u32,
        s: u32,
        n: usize,
        flags: u32,
        done: u64,
    ) -> Result<Taken, Out> {
        let k = self.sk(s).clone();
        let block = self.opens.get(open).is_some_and(|o| o.flags & O_NONBLOCK == 0) && flags & MSG_DONTWAIT == 0;
        let none = Taken {
            data: vec![],
            full: 0,
            from: None,
            rights: vec![],
            cred: k.peer_cred,
            place: Place::Stream(k.rx, 0),
            after: After::Nothing,
            end: true,
        };
        let streams = k.is_stream();
        if streams && k.state != State::Open {
            if k.err != 0 {
                return Err(Out::Err(std::mem::take(&mut self.sk(s).err)));
            }
            return Err(Out::Err(if k.family == UNIX { EINVAL } else { ENOTCONN }));
        }
        if streams {
            if let Some(p) = m.sys.world.pipes.get(k.rx).filter(|p| !p.is_empty()) {
                let pos = p.pos();
                let mut n = n;
                let mut rights = vec![];
                // bytes of two messages with descriptors are never merged
                if let Some(r) = k.rights.front().filter(|r| pos + n as u64 > r.start) {
                    n = n.min((r.end - pos) as usize);
                    rights = r.open.clone()
                }
                let data = p.peek(n);
                let full = data.len();
                let after = if flags & MSG_PEEK != 0 { After::Nothing } else { After::Stream(s) };
                return Ok(Taken { data, full, rights, place: Place::Stream(k.rx, pos), after, end: false, ..none });
            }
        } else if let Some(p) = k.packets.front() {
            if let Some(Addr::Net(a)) = &p.from {
                let w = &mut m.sys.world.net;
                let name = if a.port() == 53 {
                    "the name server".into()
                } else {
                    format!("{}:{}", w.host_of(a.ip()), a.port())
                };
                w.call(1 << 31 | s, &name.into())
            }
            let after = if flags & MSG_PEEK != 0 { After::Nothing } else { After::Packet(s) };
            return Ok(Taken {
                data: p.data[..p.data.len().min(n)].to_vec(),
                full: p.data.len(),
                from: p.from.clone(),
                rights: p.rights.clone(),
                cred: p.cred,
                place: Place::Stream(1 << 31 | s, k.news),
                after,
                end: false,
            });
        }
        if k.err != 0 {
            return Err(Out::Err(std::mem::take(&mut self.sk(s).err)));
        }
        if k.kind == SEQPACKET && k.state != State::Open {
            return Err(Out::Err(ENOTCONN));
        }
        if k.shut[0] || self.ended(m, &k) || k.reset || n == 0 && streams {
            return Ok(none);
        }
        if !block {
            return Err(Out::Err(EAGAIN));
        }
        let until = self.wait_limit(m, c, k.limit[0]);
        if until.is_some_and(|u| u <= m.now()) {
            return Err(Out::Err(EAGAIN));
        }
        let who = k.peer.as_ref().map_or("a socket".into(), show_addr);
        Err(self.wait_file(m, c, open, POLLIN, until, done, format!("data from {who}"))?)
    }

    pub(super) fn stream_used(&mut self, m: &mut Machine, s: u32, n: usize) {
        let k = self.sk(s).clone();
        let Some(p) = m.sys.world.pipes.get_mut(k.rx) else { return };
        p.pull(n);
        let pos = p.pos();
        while let Some(r) = self.sk(s).rights.front().filter(|r| r.start < pos).cloned() {
            Arc::make_mut(&mut self.sk(s).rights).pop_front();
            r.open.iter().for_each(|o| self.release(m, *o))
        }
        self.room_again(m, k.rx)
    }

    pub(super) fn packet_used(&mut self, m: &mut Machine, s: u32) {
        let k = self.sk(s);
        if let Some(p) = Arc::make_mut(&mut k.packets).pop_front() {
            k.bytes -= p.data.len();
            p.rights.iter().for_each(|o| self.release(m, *o));
            self.changed(m)
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn sock_give(
        &mut self,
        m: &mut Machine,
        c: &Call,
        open: u32,
        s: u32,
        data: &[u8],
        flags: u32,
        to: Option<Addr>,
        rights: Vec<u32>,
    ) -> Result<(usize, Place), Out> {
        let k = self.sk(s).clone();
        let block = self.opens.get(open).is_some_and(|o| o.flags & O_NONBLOCK == 0) && flags & MSG_DONTWAIT == 0;
        if !k.is_stream() {
            return self.send_packet(m, c, s, data, to, rights, block);
        }
        let n = data.len();
        if k.err != 0 {
            return Err(Out::Err(std::mem::take(&mut self.sk(s).err)));
        }
        let broken = |l: &mut Linux, m: &mut Machine| {
            if flags & MSG_NOSIGNAL == 0 {
                l.broken_pipe(m)
            }
            Err(Out::Err(EPIPE))
        };
        if k.state != State::Open {
            return if k.family == UNIX { Err(Out::Err(ENOTCONN)) } else { broken(self, m) };
        }
        if k.shut[1] || k.reset {
            return broken(self, m);
        }
        if self.deaf(m, &k) {
            if k.family == UNIX {
                return broken(self, m);
            }
            let k = self.sk(s);
            k.reset = true;
            k.news += 1;
            return Ok((n, Place::Stream(k.tx, 0)));
        }
        let p = m.sys.world.pipes.get_mut(k.tx).unwrap();
        let room = p.room();
        if room == 0 && n > 0 {
            p.full = true;
            if !block {
                return Err(Out::Err(EAGAIN));
            }
            let until = self.wait_limit(m, c, k.limit[1]);
            if until.is_some_and(|u| u <= m.now()) {
                return Err(Out::Err(EAGAIN));
            }
            return Err(self.wait_file(m, c, open, POLLOUT, until, 0, "room to send".into())?);
        }
        let n = n.min(room);
        self.keep(m, n)?;
        let p = m.sys.world.pipes.get_mut(k.tx).unwrap();
        let from = p.total;
        p.push(&data[..n]);
        p.full |= p.room() == 0;
        if !rights.is_empty() && n > 0 {
            if let Some(mate) = k.mate {
                for o in &rights {
                    self.opens.get_mut(*o).unwrap().refs += 1
                }
                Arc::make_mut(&mut self.sk(mate).rights).push_back(Rights {
                    start: from,
                    end: from + n as u64,
                    open: rights,
                })
            }
        }
        if let Some(conn) = k.conn {
            net::sent(m, conn)
        }
        m.yield_now();
        Ok((n, Place::Stream(k.tx, from)))
    }

    fn room(&self) -> usize {
        if self.socks.len() < 1024 {
            UNIX_ROOM
        } else {
            8192
        }
    }

    fn tcp_room(&self) -> usize {
        if self.socks.len() < 256 {
            TCP_ROOM
        } else {
            65_536.min(self.room())
        }
    }

    pub(super) fn travelling(&self) -> usize {
        let of = |k: &Sock| {
            k.packets.iter().map(|p| p.rights.len()).sum::<usize>()
                + k.rights.iter().map(|r| r.open.len()).sum::<usize>()
        };
        self.socks.iter().map(|(_, k)| of(k)).sum()
    }

    pub(super) fn deliver(&mut self, m: &mut Machine, s: u32, p: Packet) {
        for o in &p.rights {
            self.opens.get_mut(*o).unwrap().refs += 1
        }
        let k = self.sk(s);
        k.bytes += p.data.len();
        k.news += 1;
        Arc::make_mut(&mut k.packets).push_back(p);
        m.yield_now()
    }

    #[allow(clippy::too_many_arguments)]
    fn send_packet(
        &mut self,
        m: &mut Machine,
        c: &Call,
        s: u32,
        data: &[u8],
        to: Option<Addr>,
        rights: Vec<u32>,
        block: bool,
    ) -> Result<(usize, Place), Out> {
        let k = self.sk(s).clone();
        let n = data.len();
        let place = Place::Stream(1 << 31 | s, k.news);
        let no = |e| Err(Out::Err(e));
        if k.err != 0 {
            return no(std::mem::take(&mut self.sk(s).err));
        }
        if k.shut[1] {
            self.broken_pipe(m);
            return no(EPIPE);
        }
        let cred = self.own_cred(m);
        if k.family == NETLINK {
            self.netlink(m, s, data)?;
            return Ok((n, place));
        }
        if k.family == UNIX {
            if n > UNIX_ROOM - 32 {
                return no(EMSGSIZE);
            }
            let there = match (&to, k.mate) {
                (Some(Addr::Unix(p)), _) if k.kind == DGRAM => self.unix_at(m, p)?,
                (_, Some(o)) => o,
                _ if k.kind == SEQPACKET && k.state == State::Open => {
                    self.broken_pipe(m);
                    return no(EPIPE);
                }
                _ if k.state == State::Open => return no(ECONNREFUSED),
                _ => return no(ENOTCONN),
            };
            let Some(o) = self.socks.get(there).cloned() else {
                self.sk(s).mate = None;
                return no(ECONNREFUSED);
            };
            if o.kind != k.kind {
                return no(EPROTOTYPE);
            }
            if o.shut[0] {
                self.broken_pipe(m);
                return no(EPIPE);
            }
            if k.kind == DGRAM && o.mate.is_some_and(|x| x != s) {
                return no(EPERM);
            }
            if o.packets.len() >= MOST_PACKETS || o.bytes + n > self.room() && o.bytes > 0 {
                if !block {
                    return no(EAGAIN);
                }
                return Err(c.wait(None, "room in a local socket", &[on::CHANGE, self.changes])?);
            }
            self.keep(m, n + PACKET)?;
            self.deliver(m, there, Packet { data: data.into(), from: k.local, rights, cred });
            return Ok((n, place));
        }
        let to = match (to, &k.peer) {
            (Some(Addr::Net(a)), _) => a,
            (_, Some(Addr::Net(a))) => *a,
            _ => return no(EDESTADDRREQ),
        };
        if n > 65_507 {
            return no(EMSGSIZE);
        }
        let to = if to.ip().is_unspecified() {
            SocketAddr::new(
                if to.is_ipv4() { Ipv4Addr::LOCALHOST.into() } else { Ipv6Addr::LOCALHOST.into() },
                to.port(),
            )
        } else {
            to
        };
        let from = self.own_addr(m, s, None).map(|a| {
            if a.ip().is_unspecified() {
                SocketAddr::new(if plain(to.ip()).is_loopback() { to.ip() } else { m.sys.world.me.ip.into() }, a.port())
            } else {
                a
            }
        })?;
        let clear = SocketAddr::new(plain(to.ip()), to.port());
        if matches!(clear.ip(), IpAddr::V4(v) if v.is_broadcast()) && k.opt(1, 6) == 0 {
            return no(EACCES);
        }
        if k.proto == 1 || k.proto == 58 {
            return self.ping(m, s, data, to, from.port()).map(|_| (n, place));
        }
        if clear.port() == 0 {
            return no(EINVAL);
        }
        if is_own(m, to.ip()) {
            if !self.arrives(m, from, to, data, cred) {
                self.refused(s)
            }
            return Ok((n, place));
        }
        if clear.is_ipv6() {
            return no(ENETUNREACH);
        }
        let answers = match net::datagram(m, from, clear, data) {
            Ok(list) => list,
            Err(Reach::Refused) => {
                self.refused(s);
                return Ok((n, place));
            }
            Err(Reach::Ask) => return Err(Out::Unknown(net::nobody(m, clear))),
            Err(_) => return no(ENETUNREACH),
        };
        for a in answers {
            self.deliver(
                m,
                s,
                Packet {
                    data: a.into(),
                    from: Some(Addr::Net(dressed(k.family, clear))),
                    rights: vec![],
                    cred: [0; 3],
                },
            )
        }
        Ok((n, place))
    }

    pub(crate) fn arrives(
        &mut self,
        m: &mut Machine,
        from: SocketAddr,
        to: SocketAddr,
        data: &[u8],
        cred: [u32; 3],
    ) -> bool {
        let fits = |o: &Sock| match &o.peer {
            Some(Addr::Net(p)) => plain(p.ip()) == plain(from.ip()) && p.port() == from.port(),
            _ => true,
        };
        let there = self
            .socks
            .iter()
            .filter(|(_, o)| o.kind == DGRAM && o.is_net() && o.takes(to) && fits(o))
            .max_by_key(|(_, o)| o.peer.is_some())
            .map(|x| x.0);
        let Some(t) = there else { return false };
        let room = self.keep(m, data.len() + PACKET).is_ok();
        let o = self.sk(t);
        if room && o.bytes + data.len() <= UNIX_ROOM && !o.shut[0] {
            let from = Some(Addr::Net(dressed(o.family, from)));
            self.deliver(m, t, Packet { data: data.into(), from, rights: vec![], cred })
        }
        true
    }

    fn refused(&mut self, s: u32) {
        let k = self.sk(s);
        if k.peer.is_some() {
            k.err = ECONNREFUSED;
            k.news += 1
        }
    }

    fn ping(&mut self, m: &mut Machine, s: u32, data: &[u8], to: SocketAddr, id: u16) -> Result<(), Out> {
        let six = to.is_ipv6() && plain(to.ip()).is_ipv6();
        if data.len() < 8 || data[0] != if six { 128 } else { 8 } || data[1] != 0 {
            return Err(Out::Err(EINVAL));
        }
        let own = is_own(m, to.ip());
        let there = own || !six && m.sys.world.net.mode == net::Mode::Play;
        m.event(What::Net {
            text: format!("ping {}: {}", to.ip(), if there { "answered" } else { "no answer" }).into(),
        });
        if !there {
            return if six { Err(Out::Err(ENETUNREACH)) } else { Ok(()) };
        }
        let mut b = data.to_vec();
        b[0] = if six { 129 } else { 0 };
        b[2..4].fill(0);
        b[4..6].copy_from_slice(&id.to_be_bytes());
        let mut sum: u32 = b.chunks(2).map(|c| (c[0] as u32) << 8 | *c.get(1).unwrap_or(&0) as u32).sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16)
        }
        b[2..4].copy_from_slice(&(!sum as u16).to_be_bytes());
        self.deliver(
            m,
            s,
            Packet { data: b.into(), from: Some(Addr::Net(SocketAddr::new(to.ip(), 0))), rights: vec![], cred: [0; 3] },
        );
        Ok(())
    }
}

pub fn shown(p: &[u8]) -> String {
    let s = String::from_utf8_lossy(p).into_owned();
    match s.strip_prefix('\0') {
        Some(r) => format!("@{}", r.trim_end_matches('\0')),
        None => s,
    }
}

pub fn show_addr(a: &Addr) -> String {
    match a {
        Addr::Unix(p) if p.is_empty() => "a local socket".into(),
        Addr::Unix(p) => shown(p),
        Addr::Net(a) => a.to_string(),
        Addr::Link(..) => "the kernel (netlink)".into(),
    }
}
