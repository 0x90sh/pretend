//! Sockets of the AFD driver, as used by `mswsock.dll`. The peer is the simulated network in
//! [`crate::net`] or another socket of this machine; [`Windows::stir`] completes waiting requests
//! after a change of state.

use super::control::Control;
use super::file::{Body, File, Want};
use super::request::{Op as FileOp, Req, Step};
use super::*;
use crate::machine::Place;
use crate::net::{self, Reach};
use pretend_keep::Keep;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

mod connect;
mod control;
mod options;
mod packets;
mod steps;

pub use control::control;
pub use steps::{read, step, write};

const V4: u16 = 2;
const V6: u16 = 23;
const STREAM: u32 = 1;

// event bits of `AFD_POLL`
const RECEIVE: u32 = 1;
const SEND: u32 = 4;
const DISCONNECT: u32 = 8;
const ABORT: u32 = 0x10;
const LOCAL_CLOSE: u32 = 0x20;
const CONNECT: u32 = 0x40;
const ACCEPT: u32 = 0x80;
const CONNECT_FAIL: u32 = 0x100;

const ROOM: usize = 128 << 10;
const PACKET_ROOM: usize = 64 << 10;
/// Time until a refused connection is reported, because Windows tries three times.
const REFUSAL: u64 = 2_030_000_000;
const FAR: u64 = 24_000_000;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Keep)]
pub enum State {
    #[default]
    Fresh,
    Listening,
    Connecting(u64, u32),
    Open,
    Failed(u32),
}

#[derive(Clone, Copy, Keep)]
struct Caller {
    number: u32,
    conn: u32,
    from: SocketAddr,
    to: SocketAddr,
}

#[derive(Clone, Keep)]
struct Packet {
    from: SocketAddr,
    data: Arc<Vec<u8>>,
    status: u32,
}

#[derive(Clone, Default, Keep)]
pub struct Sock {
    helper: bool,
    family: u16,
    kind: u32,
    pub pid: u32,
    pub born: u64,
    pub state: State,
    pub local: Option<SocketAddr>,
    pub peer: Option<SocketAddr>,
    shared: bool,
    conn: u32,
    rx: u32,
    tx: u32,
    called: bool,
    callers: VecDeque<Caller>,
    offered: Vec<Caller>,
    backlog: usize,
    count: u32,
    packets: VecDeque<Packet>,
    shut: [bool; 2],
    reset: bool,
    nonblocking: bool,
    opened: u64,
    windows: [Option<u32>; 2],
    options: Arc<BTreeMap<(u32, u32), Vec<u8>>>,
    groups: BTreeSet<Vec<u8>>,
    context: Arc<Vec<u8>>,
    event: u32,
    wanted: u32,
    news: u32,
    told: u32,
}

impl Sock {
    pub fn for_filters(&self) -> (u32, std::net::SocketAddrV4, Option<std::net::SocketAddrV4>) {
        let four = |a: SocketAddr| match a {
            SocketAddr::V4(a) => Some(a),
            _ => None,
        };
        (
            self.kind,
            self.local.and_then(four).unwrap_or(std::net::SocketAddrV4::new([0, 0, 0, 0].into(), 0)),
            self.peer.and_then(four),
        )
    }

    pub fn keeps(&self) -> usize {
        self.context.len() + self.packets.iter().map(|p| p.data.len() + 100).sum::<usize>()
    }

    pub fn is_stream(&self) -> bool {
        self.kind == STREAM
    }

    pub fn is_packets(&self) -> bool {
        self.kind == 2
    }

    pub fn waiting(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.callers.iter().chain(&self.offered).map(|c| c.from)
    }

    pub fn ends(&self, m: &Machine) -> [bool; 2] {
        [self.shut[1], m.sys.world.pipes.get(self.rx).is_none_or(|p| p.writers == 0)]
    }

    fn only_v6(&self) -> bool {
        self.options.get(&(41, 27)).is_none_or(|v| v.first() != Some(&0))
    }

    fn takes(&self, to: SocketAddr) -> bool {
        let Some(l) = self.local else { return false };
        let right = match (self.family, plain(to.ip())) {
            (V4, ip) => ip.is_ipv4(),
            (_, ip) => ip.is_ipv6() || !self.only_v6(),
        };
        right && l.port() == to.port() && (l.ip().is_unspecified() || plain(l.ip()) == plain(to.ip()))
    }

    fn dressed(&self, a: SocketAddr) -> SocketAddr {
        match a.ip() {
            IpAddr::V4(ip) if self.family == V6 => SocketAddr::new(ip.to_ipv6_mapped().into(), a.port()),
            _ => a,
        }
    }

    fn any(&self) -> SocketAddr {
        SocketAddr::new(if self.family == V6 { Ipv6Addr::UNSPECIFIED.into() } else { Ipv4Addr::UNSPECIFIED.into() }, 0)
    }
}

fn plain(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v) => v.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        _ => ip,
    }
}

fn is_own(m: &Machine, ip: IpAddr) -> bool {
    let (ip, me) = (plain(ip), &m.sys.world.me);
    ip.is_loopback() || ip.is_unspecified() || ip == IpAddr::V4(me.ip) || ip == IpAddr::V6(me.link_local)
}

fn address(b: &[u8]) -> Option<SocketAddr> {
    let port = u16::from_be_bytes([*b.get(2)?, *b.get(3)?]);
    match u16::from_le_bytes([b[0], b[1]]) {
        V4 => Some(SocketAddr::new(<[u8; 4]>::try_from(b.get(4..8)?).ok()?.into(), port)),
        V6 => Some(SocketAddr::new(<[u8; 16]>::try_from(b.get(8..24)?).ok()?.into(), port)),
        _ => None,
    }
}

fn address_bytes(a: SocketAddr) -> Vec<u8> {
    let b = |f: u16| Bytes::new().u16(f).raw(&a.port().to_be_bytes());
    match a.ip() {
        IpAddr::V4(ip) => b(V4).raw(&ip.octets()).to(16).0,
        IpAddr::V6(ip) => b(V6).u32(0).raw(&ip.octets()).to(28).0,
    }
}

type Rooms = Arc<Vec<(u64, u64)>>;

#[derive(Clone, Keep)]
pub enum Op {
    Connect(u32, Arc<Vec<u8>>, bool),
    Listen(u64),
    Accept(u32, u64, u64, [u64; 2], bool),
    Receive(Rooms, u32, u64, u64),
    Send(Arc<Vec<u8>>),
    End(bool),
    Poll(Option<u64>, Arc<Vec<(u64, u32, u32)>>, u64, usize),
}

impl Op {
    pub fn keeps(&self) -> usize {
        match self {
            Op::Connect(_, data, _) | Op::Send(data) => data.len(),
            Op::Receive(to, ..) => size_of_val(&to[..]),
            Op::Poll(_, list, ..) => size_of_val(&list[..]),
            Op::Listen(_) | Op::Accept(..) | Op::End(_) => 0,
        }
    }
}

pub fn open(m: &mut Machine, rest: &str, want: &Want) -> Result<(File, u32), Out> {
    let mut s = Sock { pid: m.pid(), born: m.sys.world.clock.shown, helper: true, ..Default::default() };
    let (at, len) = want.ea;
    if at != 0 && len >= 0x18 + 0x14 {
        // attribute name "AfdOpenPacketXX", then flags, group, family, type, protocol
        let b = m.cpu.read_vec(at, len.min(4096) as usize)?;
        if &b[8..23] != b"AfdOpenPacketXX" {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        let word = |i: usize| u32::from_le_bytes(b[0x18 + i * 4..0x1c + i * 4].try_into().unwrap());
        let (family, kind, proto) = (word(2) as u16, word(3), word(4));
        match (family, kind) {
            (V4 | V6, 1 | 2) => s = Sock { helper: false, family, kind, ..s },
            (V4 | V6, 3) => return Err(Out::St(st::ACCESS_DENIED)),
            _ => return unknown(format!("unsupported socket with family {family}, type {kind}, protocol {proto}")),
        }
    }
    let name = if s.helper { rest.trim_start_matches('\\') } else { "socket" };
    let f = File::new(name, r"\Device\Afd", Body::Sock(Arc::new(s)));
    Ok((File { access: want.access, options: want.options, ..f }, 1))
}

impl Windows {
    pub fn sock(&self, id: u32) -> Option<&Sock> {
        match self.ob(id) {
            Some(Ob::File(f)) => match &f.body {
                Body::Sock(s) => Some(s),
                _ => None,
            },
            _ => None,
        }
    }

    fn sock_mut(&mut self, id: u32) -> &mut Sock {
        match &mut self.file_mut(id).body {
            Body::Sock(s) => Arc::make_mut(s),
            _ => unreachable!("a socket"),
        }
    }

    fn sock_at(&self, m: &Machine, h: u64) -> Result<u32, Out> {
        let id = self.file(m, h, 0)?.0;
        match self.sock(id) {
            Some(s) if !s.helper => Ok(id),
            _ => Err(Out::St(st::INVALID_HANDLE)),
        }
    }

    pub fn socks(&self) -> impl Iterator<Item = (u32, &Sock)> {
        self.sockets.iter().filter_map(|id| Some((*id, self.sock(*id)?)))
    }

    fn level(&self, m: &Machine, id: u32) -> u32 {
        let Some(s) = self.sock(id) else { return LOCAL_CLOSE };
        let flag = |yes: bool, bit: u32| if yes { bit } else { 0 };
        if !s.is_stream() {
            return SEND | flag(!s.packets.is_empty(), RECEIVE);
        }
        match s.state {
            State::Fresh | State::Connecting(..) => 0,
            State::Listening => flag(!s.callers.is_empty(), ACCEPT),
            State::Failed(_) => CONNECT_FAIL,
            State::Open if s.reset => ABORT | SEND | flag(s.called, CONNECT),
            State::Open => {
                let (rx, tx) = (m.sys.world.pipes.get(s.rx), m.sys.world.pipes.get(s.tx));
                let room = tx.is_none_or(|p| p.readers == 0 || p.room() > 0) && !s.shut[1];
                let data = flag(rx.is_some_and(|p| !p.is_empty()), RECEIVE)
                    | flag(rx.is_none_or(|p| p.writers == 0), DISCONNECT);
                data | flag(room, SEND) | flag(s.called, CONNECT)
            }
        }
    }

    pub fn stir(&mut self, m: &mut Machine) {
        self.socks_changed += 1;
        self.heard = m.sys.world.net.said;
        self.poll_io(m);
        for id in self.sockets.clone().iter() {
            let now = self.level(m, *id);
            let Some(s) = self.sock(*id).filter(|s| s.event != 0) else { continue };
            let new = now & s.wanted & !s.told;
            if new != 0 {
                let event = s.event;
                let s = self.sock_mut(*id);
                s.told |= new;
                s.news |= new;
                self.set_event(m, event)
            }
        }
    }

    pub fn hear(&mut self, m: &mut Machine) {
        if self.heard != m.sys.world.net.said || self.sock_due <= m.now() {
            self.stir(m);
            self.sock_due = self.next_sock(m.now()).unwrap_or(u64::MAX)
        }
    }

    fn untell(&mut self, id: u32, bits: u32) {
        if self.sock(id).is_some_and(|s| s.told & bits != 0) {
            self.sock_mut(id).told &= !bits
        }
    }

    pub fn next_sock(&self, now: u64) -> Option<u64> {
        let polls = self.io.iter().filter_map(|io| match &io.op {
            FileOp::Sock(Op::Poll(until, ..)) | FileOp::Read { until, .. } => *until,
            _ => None,
        });
        let connects = self.socks().filter_map(|(_, s)| match s.state {
            State::Connecting(t, _) => Some(t),
            _ => None,
        });
        polls.chain(connects).filter(|t| *t > now).min()
    }
}

pub fn close(w: &mut Windows, m: &mut Machine, id: u32, s: &Sock) {
    Arc::make_mut(&mut w.sockets).remove(&id);
    if s.is_stream() && matches!(s.state, State::Open | State::Connecting(_, st::SUCCESS)) {
        w.hang_up(m, s.conn, s.rx, s.tx, s.reset)
    }
    for c in s.callers.iter().chain(&s.offered) {
        if let Some([other, own]) = m.sys.world.net.conns.get(c.conn).map(|c| c.pipes) {
            w.hang_up(m, c.conn, own, other, true)
        }
    }
    w.unref(m, s.event);
    w.stir(m)
}
