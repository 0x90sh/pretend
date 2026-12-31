//! Netlink: queries about network interfaces, addresses and routes.

use super::err::*;
use super::facts::Fact;
use super::order::Order;
use super::socket::{Addr, Packet};
use super::{Abi, Linux, Out};
use crate::event::Sure;
use crate::machine::Machine;
use crate::net::SERVER;
use crate::owner::Owner;

pub struct Card {
    pub index: u32,
    pub name: &'static str,
    /// `ARPHRD_LOOPBACK` (772) or `ARPHRD_ETHER` (1).
    pub kind: u16,
    pub flags: u32,
    pub mtu: u32,
    pub mac: [u8; 6],
    pub ip: [u8; 4],
    pub prefix: u32,
    pub ip6: [u8; 16],
    pub prefix6: u8,
}

pub fn cards(me: &Owner) -> [Card; 2] {
    let [a, b, c, d, e, f] = me.mac;
    [
        Card {
            index: 1,
            name: "lo",
            kind: 772,
            flags: 0x10049,
            mtu: 65536,
            mac: [0; 6],
            ip: [127, 0, 0, 1],
            prefix: 8,
            ip6: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            prefix6: 128,
        },
        Card {
            index: 2,
            name: "enp3s0",
            kind: 1,
            flags: 0x11043,
            mtu: 1500,
            mac: me.mac,
            ip: me.ip.octets(),
            prefix: 24,
            ip6: [0xfe, 0x80, 0, 0, 0, 0, 0, 0, a ^ 2, b, c, 0xff, 0xfe, d, e, f],
            prefix6: 64,
        },
    ]
}

const ERROR: u16 = 2;
const DONE: u16 = 3;
const MULTI: u16 = 2;
const DUMP: u16 = 0x300;

struct Msg {
    order: Order,
    kind: u16,
    body: Vec<u8>,
}

impl Msg {
    fn attr(mut self, kind: u16, v: &[u8]) -> Msg {
        let o = self.order;
        self.body.extend(o.of(v.len() as u16 + 4));
        self.body.extend(o.of(kind));
        self.body.extend(v);
        self.body.resize(self.body.len().next_multiple_of(4), 0);
        self
    }

    fn bytes(&self, flags: u16, seq: u32, pid: u32) -> Vec<u8> {
        let o = self.order;
        let mut b = o.of(self.body.len() as u32 + 16).to_vec();
        b.extend(o.of(self.kind));
        b.extend(o.of(flags));
        b.extend(o.of(seq));
        b.extend(o.of(pid));
        b.extend(&self.body);
        b
    }
}

fn link(o: Order, c: &Card) -> Msg {
    let mut body = vec![0, 0];
    body.extend(o.of(c.kind));
    body.extend(o.of(c.index));
    body.extend(o.of(c.flags));
    body.extend([0; 4]);
    let up = c.kind == 1;
    let n = |v: u32| o.of(v);
    let mut name = c.name.as_bytes().to_vec();
    name.push(0);
    let count = traffic(c);
    let mut stats = vec![];
    for v in [count[1], count[3], count[0], count[2]] {
        stats.extend(o.of(v))
    }
    stats.resize(200, 0);
    Msg { order: o, kind: 16, body }
        .attr(3, &name)
        .attr(13, &n(1000))
        .attr(16, &[if up { 6 } else { 0 }])
        .attr(17, &[0])
        .attr(4, &n(c.mtu))
        .attr(27, &n(0))
        .attr(30, &n(0))
        .attr(31, &n(1))
        .attr(32, &n(1))
        .attr(33, &[1])
        .attr(6, if up { b"fq_codel\0" } else { b"noqueue\0" })
        .attr(1, &c.mac)
        .attr(2, &if up { [0xff; 6] } else { [0; 6] })
        .attr(23, &stats)
}

pub fn traffic(c: &Card) -> [u64; 4] {
    if c.kind == 1 {
        [48_120_377, 41_920, 3_912_846, 22_107]
    } else {
        [412_906, 4_010, 412_906, 4_010]
    }
}

fn addresses(o: Order, c: &Card, family: u8) -> Vec<Msg> {
    let head = |family: u8, prefix: u8, scope: u8| {
        let mut body = vec![family, prefix, 0x80, scope];
        body.extend(o.of(c.index));
        Msg { order: o, kind: 20, body }
    };
    let life = [u32::MAX, u32::MAX, 1204, 1204].map(|v| o.of(v)).concat();
    let mut v = vec![];
    if family == 0 || family == 2 {
        let mut name = c.name.as_bytes().to_vec();
        name.push(0);
        let mut m = head(2, c.prefix as u8, if c.kind == 1 { 0 } else { 254 }).attr(1, &c.ip).attr(2, &c.ip);
        if c.kind == 1 {
            m = m.attr(4, &c.broadcast())
        }
        v.push(m.attr(3, &name).attr(8, &o.of(0x80u32)).attr(6, &life))
    }
    if family == 0 || family == 10 {
        v.push(
            head(10, c.prefix6, if c.kind == 1 { 253 } else { 254 })
                .attr(1, &c.ip6)
                .attr(6, &life)
                .attr(8, &o.of(0x80u32)),
        )
    }
    v
}

struct Route {
    to: Option<([u8; 4], u8)>,
    via: Option<[u8; 4]>,
    card: u32,
    from: [u8; 4],
    metric: u32,
    /// `RT_TABLE_MAIN` (254) or `RT_TABLE_LOCAL` (255).
    table: u8,
    scope: u8,
    kind: u8,
}

fn routes(me: &Owner) -> Vec<Route> {
    let own = me.ip.octets();
    let net = [own[0], own[1], own[2], 0];
    let all = [own[0], own[1], own[2], 255];
    let lo = [127, 0, 0, 1];
    let r = |to, via, card, from, metric, table, scope, kind| Route { to, via, card, from, metric, table, scope, kind };
    vec![
        r(None, Some(SERVER.octets()), 2, own, 100, 254, 0, 1),
        r(Some((net, 24)), None, 2, own, 100, 254, 253, 1),
        r(Some(([127, 0, 0, 0], 8)), None, 1, lo, 0, 255, 254, 2),
        r(Some((lo, 32)), None, 1, lo, 0, 255, 254, 2),
        r(Some(([127, 255, 255, 255], 32)), None, 1, lo, 0, 255, 253, 3),
        r(Some((own, 32)), None, 2, own, 0, 255, 254, 2),
        r(Some((all, 32)), None, 2, own, 0, 255, 253, 3),
    ]
}

fn route(o: Order, r: &Route) -> Msg {
    let len = r.to.map_or(0, |t| t.1);
    let mut body = vec![2, len, 0, 0, r.table, if r.via.is_some() { 16 } else { 2 }, r.scope, r.kind];
    body.extend([0; 4]);
    let mut m = Msg { order: o, kind: 24, body }.attr(15, &o.of(r.table as u32));
    if let Some((ip, _)) = r.to {
        m = m.attr(1, &ip)
    }
    if r.metric != 0 {
        m = m.attr(6, &o.of(r.metric))
    }
    m = m.attr(7, &r.from);
    if let Some(ip) = r.via {
        m = m.attr(5, &ip)
    }
    m.attr(4, &o.of(r.card))
}

fn neighbour(o: Order, me: &Owner) -> Msg {
    let mut body = vec![2, 0, 0, 0];
    body.extend(o.of(2u32));
    body.extend(o.of(2u16));
    body.extend([0, 1]);
    Msg { order: o, kind: 28, body }.attr(1, &SERVER.octets()).attr(2, &me.router)
}

fn attrs(o: Order, b: &[u8]) -> Vec<(u16, &[u8])> {
    let mut v = vec![];
    let mut at = 0;
    while at + 4 <= b.len() {
        let len = o.u16(&b[at..]) as usize;
        let kind = o.u16(&b[at + 2..]) & 0x3fff;
        if len < 4 || at + len > b.len() {
            break;
        }
        v.push((kind, &b[at + 4..at + len]));
        at += len.next_multiple_of(4)
    }
    v
}

impl Linux {
    pub(super) fn netlink(&mut self, m: &mut Machine, s: u32, data: &[u8]) -> Result<(), Out> {
        let o = Order::here(m);
        let pid = self.link_pid(m, s);
        let k = self.sk(s);
        k.local.get_or_insert(Addr::Link(pid, 0));
        let proto = k.proto;
        let mut b = data;
        while b.len() >= 16 {
            let len = o.u32(&b[..4]) as usize;
            if len < 16 || len > b.len() {
                break;
            }
            let one = &b[..len];
            let kind = o.u16(&one[4..]);
            let flags = o.u16(&one[6..]);
            let seq = o.u32(&one[8..12]);
            let all = flags & DUMP == DUMP;
            if flags & 1 != 0 && kind >= 16 {
                let r = self.link_answer(m, proto, kind, all, &one[16..])?;
                self.link_reply(m, s, r, one, flags, seq, pid)
            }
            b = &b[len.next_multiple_of(4).min(b.len())..]
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn link_reply(
        &mut self,
        m: &mut Machine,
        s: u32,
        r: Result<Vec<Msg>, i32>,
        asked: &[u8],
        flags: u16,
        seq: u32,
        pid: u32,
    ) {
        let (o, codes) = (Order::here(m), Abi::here(m).facts());
        let all = flags & DUMP == DUMP;
        let mut send = |k: &mut Linux, data: Vec<u8>| {
            let p = Packet { data: data.into(), from: Some(Addr::Link(0, 0)), rights: vec![], cred: [0; 3] };
            k.deliver(m, s, p)
        };
        let error = |e: i32| {
            let mut body = o.of(-(codes.to(Fact::Errno, e as u32) as i32)).to_vec();
            body.extend(if e == 0 { &asked[..16] } else { asked });
            Msg { order: o, kind: ERROR, body }.bytes(0, seq, pid)
        };
        match r {
            Err(e) => send(self, error(e)),
            Ok(list) => {
                let parts: Vec<Vec<u8>> = list.iter().map(|x| x.bytes(if all { MULTI } else { 0 }, seq, pid)).collect();
                for p in parts.chunks(8) {
                    send(self, p.concat())
                }
                if all {
                    send(self, Msg { order: o, kind: DONE, body: vec![0; 4] }.bytes(MULTI, seq, pid))
                } else if flags & 4 != 0 {
                    send(self, error(0))
                }
            }
        }
    }

    fn link_answer(
        &mut self,
        m: &mut Machine,
        proto: u32,
        kind: u16,
        all: bool,
        body: &[u8],
    ) -> Result<Result<Vec<Msg>, i32>, Out> {
        let o = Order::here(m);
        let family = body.first().copied().unwrap_or(0);
        let me = m.sys.world.me.clone();
        Ok(match (proto, kind) {
            (0, 18) => {
                let index = body.get(4..8).map_or(0, |b| o.u32(b));
                let a = attrs(o, body.get(16..).unwrap_or(&[]));
                let name = a.iter().find(|a| a.0 == 3 || a.0 == 53).map(|a| a.1.split(|c| *c == 0).next().unwrap());
                if all {
                    Ok(cards(&me).iter().map(|c| link(o, c)).collect())
                } else if index == 0 && name.is_none() {
                    Err(EINVAL)
                } else {
                    let all = cards(&me);
                    let c =
                        all.iter()
                            .find(|c| if index != 0 { c.index == index } else { Some(c.name.as_bytes()) == name });
                    c.map(|c| vec![link(o, c)]).ok_or(ENODEV)
                }
            }
            (0, 22) if all => Ok(if matches!(family, 0 | 2 | 10) {
                cards(&me).iter().flat_map(|c| addresses(o, c, family)).collect()
            } else {
                vec![]
            }),
            (0, 26) if all => {
                Ok(if matches!(family, 0 | 2) { routes(&me).iter().map(|r| route(o, r)).collect() } else { vec![] })
            }
            (0, 26) if family == 2 => {
                let a = attrs(o, body.get(12..).unwrap_or(&[]));
                let to: [u8; 4] = a.iter().find(|a| a.0 == 1).and_then(|a| a.1.try_into().ok()).unwrap_or([0; 4]);
                let hit = |r: &&Route| {
                    r.to.is_none_or(|(n, len)| {
                        (u32::from_be_bytes(n) ^ u32::from_be_bytes(to)).checked_shr(32 - len as u32).unwrap_or(0) == 0
                    })
                };
                let list = routes(&me);
                let r = list.iter().filter(hit).max_by_key(|r| r.to.map_or(0, |t| t.1)).unwrap();
                Ok(vec![route(o, &Route { to: Some((to, 32)), via: r.via, from: r.from, metric: 0, ..*r })])
            }
            (0, 26) => Err(ENETUNREACH),
            (0, 30) if all => Ok(if matches!(family, 0 | 2) { vec![neighbour(o, &me)] } else { vec![] }),
            (0, 34 | 38 | 42 | 46 | 66 | 74 | 78 | 82) if all => {
                m.note("the lists of network rules and queues are empty", Sure::Partial);
                Ok(vec![])
            }
            (0, k) if k >= 16 && k % 4 != 2 => Err(EPERM),
            (0, _) => Err(EOPNOTSUPP),
            (4, _) => Err(ENOENT),
            (9 | 12, _) => Err(EPERM),
            (16, _) => Err(ENOENT),
            _ => {
                return Err(Out::Unknown(format!(
                    "netlink messages of type {kind} to protocol {proto} are not supported"
                )))
            }
        })
    }
}
