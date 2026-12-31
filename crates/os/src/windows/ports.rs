//! The TCP and UDP tables: owners of ports, states of connections, and traffic counters.

use super::afd::{Sock, State};
use super::nsi::{none, traffic, Row, ETHERNET, FOREVER};
use super::*;
use crate::owner::Owner;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

fn end(at: SocketAddr) -> Bytes {
    let port = at.port().to_be_bytes();
    match at.ip() {
        IpAddr::V4(ip) => none().u16(2).raw(&port).raw(&ip.octets()).to(28),
        IpAddr::V6(ip) => none().u16(23).raw(&port).u32(0).raw(&ip.octets()).to(28),
    }
}

const ANY: [IpAddr; 2] = [IpAddr::V4(Ipv4Addr::UNSPECIFIED), IpAddr::V6(Ipv6Addr::UNSPECIFIED)];
fn anybody(like: &SocketAddr) -> SocketAddr {
    SocketAddr::new(ANY[like.is_ipv6() as usize], 0)
}

const LISTEN: [(u16, u32); 9] = [
    (135, 1280),
    (445, 4),
    (5040, 2388),
    (49664, 1028),
    (49665, 872),
    (49666, 1836),
    (49667, 2092),
    (49668, 2612),
    (49669, 1008),
];

const DATAGRAMS: [(u16, u32); 5] = [(123, 2240), (500, 1968), (4500, 1968), (5353, 1712), (5355, 1712)];

pub fn taken(port: u16, stream: bool) -> bool {
    let all: &[(u16, u32)] = if stream { &LISTEN } else { &DATAGRAMS };
    all.iter().any(|x| x.0 == port)
}

fn opened(m: &Machine, pid: u32) -> u64 {
    filetime(m.unix() - m.now()) - 41 * 10_000_000 + pid as u64 * 9_131
}

pub fn of_system(w: &Windows, m: &Machine, stream: bool) -> Vec<(IpAddr, u16, u32)> {
    let me = IpAddr::V4(m.sys.world.me.ip);
    let (list, more): (&[_], &[_]) = if stream { (&LISTEN, &[139]) } else { (&DATAGRAMS, &[137, 138]) };
    let both = |&(port, pid): &(u16, u32)| ANY.map(|ip| (ip, port, w.around.number(pid)));
    list.iter().flat_map(both).chain(more.iter().map(|p| (me, *p, 4))).collect()
}

const LISTENS: u32 = 2;
const CALLS: u32 = 3;
const OPEN: u32 = 5;
const WE_SAID_END: u32 = 7;
const THEY_SAID_END: u32 = 8;
const OVER: u32 = 11;

fn state(m: &Machine, s: &Sock) -> Option<u32> {
    match s.state {
        State::Listening => Some(LISTENS),
        State::Connecting(..) => Some(CALLS),
        State::Open => Some(match s.ends(m) {
            [false, false] => OPEN,
            [true, false] => WE_SAID_END,
            [false, true] => THEY_SAID_END,
            [true, true] => OVER,
        }),
        _ => None,
    }
}

fn all(w: &Windows, m: &Machine) -> Vec<(u32, Row)> {
    let row = |local: SocketAddr, far: SocketAddr, state: u32, pid: u32, since: u64| {
        let live = none().u32(state).u32(1).u32(0).u32(6).to(24);
        (state, Row::new(end(local).raw(&end(far).0), none(), live, none().to(12).u32(pid).u64(since).to(32)))
    };
    let system = of_system(w, m, true).into_iter().map(|(ip, port, pid)| {
        let at = SocketAddr::new(ip, port);
        row(at, anybody(&at), LISTENS, pid, opened(m, pid))
    });
    let own = w.socks().filter(|(_, s)| s.is_stream()).filter_map(|(_, s)| {
        let (state, local) = (state(m, s)?, s.local?);
        let far = s.peer.filter(|_| state != LISTENS).unwrap_or(anybody(&local));
        Some(row(local, far, state, if state == OVER { 0 } else { s.pid }, filetime(s.born)))
    });
    let waiting = w
        .socks()
        .flat_map(|(_, s)| s.waiting().filter_map(|from| Some(row(s.local?, from, OPEN, s.pid, filetime(s.born)))));
    system.chain(own).chain(waiting).collect()
}

/// Rows of a TCP table: 3 all, 4 connected, 5 listening, 35 bound only.
pub fn streams(w: &Windows, m: &Machine, kind: u32) -> Vec<Row> {
    let fits = |state: u32| kind == 3 || kind != 35 && (state == LISTENS) == (kind == 5);
    all(w, m).into_iter().filter(|(s, _)| fits(*s)).map(|x| x.1).collect()
}

pub fn datagrams(w: &Windows, m: &Machine) -> Vec<Row> {
    let row = |at: SocketAddr, pid: u32, since: u64| {
        Row::new(end(at), none(), none().to(32), none().u32(pid).u32(0).u64(since).to(32))
    };
    let system =
        of_system(w, m, false).into_iter().map(|(ip, port, pid)| row(SocketAddr::new(ip, port), pid, opened(m, pid)));
    let own =
        w.socks().filter(|(_, s)| s.is_packets()).filter_map(|(_, s)| Some(row(s.local?, s.pid, filetime(s.born))));
    system.chain(own).collect()
}

pub fn netbios(me: &Owner) -> String {
    format!(r"\Device\NetBT_Tcpip_{{{}}}", crate::owner::text(me.card).to_uppercase())
}

fn counts(len: usize, all: &[(usize, u64)]) -> Bytes {
    let mut b = none().to(len);
    all.iter().for_each(|&(at, v)| b.put32(at, v as u32));
    b
}

fn share(m: &Machine, v6: bool, of_1000: [u64; 2]) -> [u64; 2] {
    let [_, taken, _, sent] = traffic(m, &ETHERNET);
    [taken * of_1000[0] / 1000, sent * of_1000[1] / 1000].map(|n| if v6 { n / 180 } else { n })
}

pub fn protocol(m: &Machine, v6: bool) -> [Bytes; 3] {
    let mut set = none().to(156);
    [(0x18, 128), (0x30, 300), (0x34, 300), (0x38, 60), (0x3c, 10), (0x40, 1)]
        .iter()
        .for_each(|&(at, v)| set.put32(at, v));
    let [taken, sent] = share(m, v6, [998, 1000]);
    let live = counts(
        208,
        &[
            (0x10, taken),
            (0x28, taken - taken / 400),
            (0x30, sent),
            (0xa0, taken / 400),
            (0xa8, 3),
            (0xa4, if v6 { 9 } else { 2 }),
        ],
    );
    [set, live, none().u32(60)]
}

pub fn messages(m: &Machine, v6: bool) -> Bytes {
    let [taken, sent] = share(m, false, [1, 1]);
    let kinds: [&[(usize, u64)]; 2] = match v6 {
        true => [&[(134, 2), (135, 11), (136, 11)], &[(133, 3), (135, 12), (136, 11), (143, 14)]],
        false => [&[(3, taken)], &[(3, sent)]],
    };
    let [taken, sent] = kinds.map(|all| {
        let mut b = counts(1032, &[(0, all.iter().map(|x| x.1).sum())]);
        all.iter().for_each(|&(k, n)| b.put32(8 + k * 4, n as u32));
        b
    });
    taken.raw(&sent.0)
}

pub fn counters(w: &Windows, m: &Machine, tcp: bool) -> Vec<Row> {
    let row = |v6: bool| {
        let family = none().u16(if v6 { 23 } else { 2 });
        let few = |n: u64| if v6 { n / 20 } else { n };
        let of = |r: &Row| (r.key[0] == 23) == v6;
        if !tcp {
            let ([taken, sent], n) = (share(m, v6, [110, 90]), datagrams(w, m).iter().filter(|r| of(r)).count());
            return Row::new(
                family,
                none(),
                counts(48, &[(0, taken), (8, few(120)), (0x10, sent), (0x18, n as u64)]),
                none(),
            );
        }
        let [taken, sent] = share(m, v6, [885, 905]);
        let all: Vec<u32> = all(w, m).iter().filter(|r| of(&r.1)).map(|r| r.0).collect();
        let open = all.iter().filter(|s| matches!(**s, OPEN | THEY_SAID_END)).count() as u64;
        let live = [
            (0, few(214)),
            (4, few(37)),
            (8, few(9)),
            (12, few(40)),
            (0x10, open),
            (0x18, taken),
            (0x20, sent),
            (0x28, few(310)),
            (0x2c, few(96)),
            (0x34, all.len() as u64),
        ];
        Row::new(family, none(), counts(104, &live), none().u32(4).u32(5).u32(FOREVER).u32(FOREVER).u32(0))
    };
    vec![row(false), row(true)]
}
