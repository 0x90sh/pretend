//! The network store interface, which serves adapters, addresses, routes and ports as tables. A row
//! has a key and up to three parts: settable, dynamic and static data.

use super::control::Control;
use super::rpc::{Held, In, Ndr, No, Service};
use super::*;
use crate::net::SERVER;
use crate::owner::{self, Owner};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const LEASE: u32 = 86_400;
pub const FOREVER: u32 = u32::MAX;

pub struct Card {
    pub index: u32,
    pub luid: u64,
    kind: u32,
    pub name: &'static str,
    pub text: &'static str,
    pub mtu: u32,
    pub speed: u64,
    pub metric: u32,
}

pub const LOOP: Card = Card {
    index: 1,
    luid: 24 << 48,
    kind: 24,
    name: "Loopback Pseudo-Interface 1",
    text: "Software Loopback Interface 1",
    mtu: FOREVER,
    speed: 1_073_741_824,
    metric: 75,
};

pub const ETHERNET: Card = Card {
    index: 12,
    luid: 6 << 48 | 0x8000 << 24,
    kind: 6,
    name: "Ethernet",
    text: "Intel(R) Ethernet Controller I226-V",
    mtu: 1500,
    speed: 1_000_000_000,
    metric: 25,
};

const CARDS: [&Card; 2] = [&LOOP, &ETHERNET];
impl Card {
    fn mac<'a>(&self, m: &'a Machine) -> &'a [u8] {
        if self.kind == 6 {
            &m.sys.world.me.mac
        } else {
            &[]
        }
    }

    pub fn guid(&self, m: &Machine) -> [u8; 16] {
        owner::guid(if self.kind == 6 { m.sys.world.me.card } else { 0x2c705ae1_9311_11ef_b13e_806e6f6e6963 })
    }
}

const COMPARTMENT: [u8; 16] =
    [0x82, 0x29, 0x06, 0xb1, 0x18, 0x2b, 0x4f, 0x4b, 0xb3, 0xd5, 0xa7, 0x8d, 0xdb, 0x9c, 0xdd, 0x49];

pub struct Row {
    pub key: Vec<u8>,
    parts: [Vec<u8>; 3],
}

impl Row {
    pub fn new(key: Bytes, set: Bytes, live: Bytes, fixed: Bytes) -> Row {
        Row { key: key.0, parts: [set.0, live.0, fixed.0] }
    }
}

pub fn none() -> Bytes {
    Bytes::new()
}

fn named(b: Bytes, s: &str) -> Bytes {
    let t = to_wide(s);
    b.u16(t.len() as u16).raw(&t)
}

fn address(b: Bytes, mac: &[u8]) -> Bytes {
    b.u16(mac.len() as u16).raw(mac)
}

pub fn traffic(m: &Machine, c: &Card) -> [u64; 4] {
    let s = 50_000 + m.now() / 1_000_000_000;
    if c.kind == 24 {
        [0; 4]
    } else {
        [41_873_902 + s * 911, 51_330 + s * 3, 6_204_118 + s * 207, 32_771 + s * 2]
    }
}

fn kind(b: Bytes, c: &Card, m: &Machine) -> Bytes {
    b.to(0x208).u32(c.kind).u32(if c.kind == 6 { 2 } else { 1 }).u32(0).u32(1).raw(&c.guid(m))
}

fn medium(b: Bytes, c: &Card) -> Bytes {
    if c.kind == 6 {
        b.u32(1).u32(0).u32(14)
    } else {
        b.u32(0).u32(17).u32(0)
    }
}

fn cards(m: &Machine) -> Vec<Row> {
    let row = |c: &&Card| {
        let [octets, packets, out, out_packets] = traffic(m, c);
        let set = address(named(none().raw(&COMPARTMENT).u32(1), c.name).to(0x218), c.mac(m)).to(1092);
        let live = none()
            .u32(1)
            .u32(0)
            .u32(1)
            .u32(2)
            .u32(c.mtu)
            .u32(0)
            .u64(c.speed)
            .u64(c.speed)
            .to(0x50)
            .u64(octets)
            .u64(packets);
        let live =
            live.to(0x70).u64(out).u64(out_packets).to(0xa0).u64(octets).to(0xb8).u64(out).to(0xd0).u32(1).to(216);
        let fixed = kind(named(none().u32(c.index), c.text), c, m).u16(0);
        Row::new(none().u64(c.luid), set, live, medium(address(fixed, c.mac(m)).to(0x24c), c).to(600))
    };
    CARDS.iter().map(row).collect()
}

fn short_cards(m: &Machine) -> Vec<Row> {
    let row = |c: &&Card| {
        let live = named(none().u32(1).raw(&COMPARTMENT), c.name).to(0x218).u32(1).u32(0).u32(c.mtu);
        let live = address(address(live, c.mac(m)).to(0x246), c.mac(m))
            .to(0x268)
            .u32(1)
            .u32(0)
            .u64(c.speed)
            .u64(c.speed)
            .u32(0)
            .u32(1)
            .u32(2);
        let fixed = kind(named(none().u32(c.index), c.text), c, m).to(0x22c);
        Row::new(none().u64(c.luid), none(), live.to(656), medium(fixed, c).to(568))
    };
    CARDS.iter().map(row).collect()
}

fn protocol_cards(m: &Machine, v6: bool) -> Vec<Row> {
    let row = |c: &&Card| {
        let mut b = none().to(240);
        let ether = c.kind == 6;
        let all = [
            (4, if v6 { 0x1_0100 } else { 0x1_0000 }),
            (8, if v6 { 0 } else { 0x101_0000 }),
            (0x10, FOREVER),
            (0x14, 2 - v6 as u32),
            (0x1c, c.metric),
            (0x20, 30_000),
            (0x24, 1000),
            (0x28, 600_000),
            (0x2c, if ether { 3 - 2 * v6 as u32 } else { 0 }),
            (0x30, 1 + v6 as u32),
            (0x34, if v6 { 0 } else { 0x1964 }),
            (0x38, c.index),
            (0x3c, c.index),
            (0x40, c.index),
            (0x44, c.index),
            (0x74, 1),
            (0x78, c.mtu),
            (0x7c, 64),
            (0x9c, 1800),
            (0xa0, 1),
            (0xb8, 3),
            (0xd0, if ether { !v6 as u32 } else { FOREVER }),
            (0xd8, 1000),
            (0xe0, 1),
            (0xe4, if v6 { 0x101_0000 } else { 0 }),
            (0xe8, 1),
        ];
        all.iter().for_each(|&(at, v)| b.put32(at, v));
        (0x48..0x70).step_by(4).for_each(|at| b.put32(at, 1));
        if v6 && ether {
            b.0[0x88..0x98].copy_from_slice(&m.sys.world.me.link_local.octets())
        }
        let fixed = none()
            .u32(if ether { 0x1_0101 } else { 0x1_0000 })
            .u32(c.kind)
            .to(0x10)
            .u64(if ether { c.luid } else { 0 })
            .to(32);
        Row::new(none().u64(c.luid), b, none(), fixed)
    };
    CARDS.iter().map(row).collect()
}

fn addresses(m: &Machine, v6: bool) -> Vec<Row> {
    let since = filetime(m.unix() - m.now()) - 40 * 10_000_000;
    let row = |c: &Card, ip: &[u8], origin: [u32; 2], bits: u32, life: u32| {
        let set = none().u32(life).u32(life).u32(origin[0]).u32(origin[1]).u32(bits).to(28);
        Row::new(none().u64(c.luid).raw(ip).pad(8), set, none().u32(0).u32(4), none().u64(since))
    };
    match v6 {
        false => vec![
            row(&LOOP, &[127, 0, 0, 1], [2, 2], 8, FOREVER),
            row(&ETHERNET, &m.sys.world.me.ip.octets(), [3, 3], 24, left(m)),
        ],
        true => vec![
            row(&LOOP, &Ipv6Addr::LOCALHOST.octets(), [2, 2], 128, FOREVER),
            row(&ETHERNET, &m.sys.world.me.link_local.octets(), [2, 4], 64, FOREVER),
        ],
    }
}

fn groups(me: &Owner, v6: bool) -> Vec<Row> {
    let row = |c: &Card, ip: &[u8]| Row::new(none().u64(c.luid).raw(ip).pad(8), none(), none(), none());
    if !v6 {
        let ether = [[224, 0, 0, 1], [224, 0, 0, 251], [224, 0, 0, 252], [239, 255, 255, 250]];
        return [row(&LOOP, &ether[3])].into_iter().chain(ether.iter().map(|ip| row(&ETHERNET, ip))).collect();
    }
    let group = |first: u16, last: [u16; 2]| {
        Ipv6Addr::new(first, 0, 0, 0, 0, if last[0] > 0xff00 { 1 } else { 0 }, last[0], last[1]).octets()
    };
    let own = me.link_local.segments();
    let ether = [
        (0xff01, [0, 1]),
        (0xff02, [0, 1]),
        (0xff02, [0, 12]),
        (0xff02, [0, 0xfb]),
        (0xff02, [1, 3]),
        (0xff02, [0xff00 | own[6] & 0xff, own[7]]),
    ];
    [row(&LOOP, &group(0xff02, [0, 12]))]
        .into_iter()
        .chain(ether.iter().map(|&(first, last)| row(&ETHERNET, &group(first, last))))
        .collect()
}

pub fn left(m: &Machine) -> u32 {
    LEASE - (m.now() / 1_000_000_000 % (LEASE as u64 / 2)) as u32
}

struct Way {
    to: Vec<u8>,
    bits: u8,
    card: &'static Card,
    next: Vec<u8>,
    own: bool,
}

impl Way {
    fn wide(&self) -> bool {
        self.to.len() == 16
    }

    fn key(&self) -> Bytes {
        let b = none().u32(1).raw(&self.to).u8(self.bits).to(if self.wide() { 0x28 } else { 0x18 });
        b.u64(self.card.luid).u64(self.card.luid).raw(&self.next).to(if self.wide() { 72 } else { 48 })
    }

    fn set(&self, m: &Machine) -> Bytes {
        let far = self.next.iter().any(|x| *x != 0);
        let life = if far { left(m) } else { FOREVER };
        let b = none().u32(0).u32(life).u32(life).u32(if far { 0 } else { 256 }).u32(if far { 3 } else { 2 });
        b.raw(&[self.own as u8, 1, 0, far as u8, 1, 1, !far as u8, 0]).to(32)
    }

    fn age(m: &Machine) -> u32 {
        (40 + m.now() / 1_000_000_000) as u32
    }

    fn near(&self) -> &[u8] {
        if self.own {
            &self.to
        } else {
            &self.next
        }
    }

    fn row(&self, m: &Machine) -> Row {
        let group = self.to[0] == if self.wide() { 0xff } else { 0xe0 };
        let live = none().u32(Way::age(m)).to(16).raw(self.near());
        Row::new(self.key(), self.set(m), live, none().u32(group as u32).u32(self.card.index))
    }

    fn fits(&self, ip: &[u8]) -> bool {
        (0..self.bits as usize).all(|i| (self.to[i / 8] ^ ip[i / 8]) >> (7 - i % 8) & 1 == 0)
    }
}

fn ways(me: &Owner, v6: bool) -> Vec<Way> {
    let way = |to: &[u8], bits, card, next: &[u8], own| Way { to: to.to_vec(), bits, card, next: next.to_vec(), own };
    if v6 {
        let zero = [0; 16];
        let (mut subnet, mut group) = (zero, zero);
        (subnet[0], subnet[1], group[0]) = (0xfe, 0x80, 0xff);
        return vec![
            way(&Ipv6Addr::LOCALHOST.octets(), 128, &LOOP, &zero, true),
            way(&subnet, 64, &ETHERNET, &zero, false),
            way(&me.link_local.octets(), 128, &ETHERNET, &zero, true),
            way(&group, 8, &LOOP, &zero, false),
            way(&group, 8, &ETHERNET, &zero, false),
        ];
    }
    let zero = [0; 4];
    let [a, b, c, _] = me.ip.octets();
    vec![
        way(&zero, 0, &ETHERNET, &SERVER.octets(), false),
        way(&[127, 0, 0, 0], 8, &LOOP, &zero, true),
        way(&[127, 0, 0, 1], 32, &LOOP, &zero, true),
        way(&[127, 255, 255, 255], 32, &LOOP, &zero, true),
        way(&[a, b, c, 0], 24, &ETHERNET, &zero, false),
        way(&me.ip.octets(), 32, &ETHERNET, &zero, true),
        way(&[a, b, c, 255], 32, &ETHERNET, &zero, true),
        way(&[224, 0, 0, 0], 4, &LOOP, &zero, false),
        way(&[224, 0, 0, 0], 4, &ETHERNET, &zero, false),
        way(&[255; 4], 32, &LOOP, &zero, true),
        way(&[255; 4], 32, &ETHERNET, &zero, true),
    ]
}

pub struct Route {
    pub to: IpAddr,
    pub bits: u8,
    pub card: &'static Card,
    pub next: IpAddr,
}

pub fn routes(me: &Owner, v6: bool) -> Vec<Route> {
    let ip = |b: &[u8]| match <[u8; 16]>::try_from(b) {
        Ok(b) => IpAddr::from(b),
        Err(_) => IpAddr::from(<[u8; 4]>::try_from(b).unwrap()),
    };
    ways(me, v6).iter().map(|w| Route { to: ip(&w.to), bits: w.bits, card: w.card, next: ip(&w.next) }).collect()
}

fn best(m: &Machine, v6: bool, ip: &[u8]) -> Option<Row> {
    let me = &m.sys.world.me;
    let all = ways(me, v6);
    let way = all.iter().filter(|w| w.fits(ip)).max_by_key(|w| (w.bits, FOREVER - w.card.metric))?;
    let from: Vec<u8> = match (v6, way.card.kind) {
        (false, 24) => vec![127, 0, 0, 1],
        (false, _) => me.ip.octets().to_vec(),
        (true, 24) => Ipv6Addr::LOCALHOST.octets().to_vec(),
        (true, _) => me.link_local.octets().to_vec(),
    };
    let near = if way.next.iter().any(|x| *x != 0) { way.next.clone() } else { ip.to_vec() };
    let b = none().raw(&way.key().0).raw(&way.set(m).0[..28]).u32(Way::age(m)).raw(&near).u32(0);
    let b = b.u32(way.card.index).u32(0).raw(&from).to(if v6 { 152 } else { 104 });
    Some(Row::new(none(), none(), b, none()))
}

fn neighbours(m: &Machine, v6: bool) -> Vec<Row> {
    let row = |c: &Card, ip: &[u8], mac: &[u8], state: u32| {
        let live = none().u32(state).u32((m.now() / 1_000_000) as u32 + 61_200).u16(0).u16(mac.len() as u16).u32(1);
        Row::new(none().u64(c.luid).u64(c.luid).raw(ip).pad(8), none().raw(mac).to(32), live, none())
    };
    if v6 {
        let mut group = [0; 16];
        (group[0], group[1], group[15]) = (0xff, 2, 0x16);
        return vec![row(&LOOP, &group, &[], 6), row(&ETHERNET, &group, &[0x33, 0x33, 0, 0, 0, 0x16], 6)];
    }
    let me = &m.sys.world.me;
    let [a, b, c, _] = me.ip.octets();
    vec![
        row(&LOOP, &[224, 0, 0, 22], &[], 6),
        row(&ETHERNET, &SERVER.octets(), &me.router, 5),
        row(&ETHERNET, &[a, b, c, 255], &[0xff; 6], 6),
        row(&ETHERNET, &[224, 0, 0, 22], &[1, 0, 0x5e, 0, 0, 22], 6),
        row(&ETHERNET, &[224, 0, 0, 251], &[1, 0, 0x5e, 0, 0, 251], 6),
        row(&ETHERNET, &[239, 255, 255, 250], &[1, 0, 0x5e, 0x7f, 0xff, 0xfa], 6),
    ]
}

pub const WATCH: Service = Service {
    id: "7ea70bcf-48af-4f6a-8968-6a440754d5fa",
    name: "network settings",
    port: "LRPC-90d3b15e7c284fa6ed",
    call: watch,
};

fn watch(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let o = Ndr::new();
    match op {
        5 => {
            a.raw(8)?;
            let table = a.u32()?;
            let id = a.raw(24)?;
            Ok(o.raw(&w.rpc.add(Held::Watch { pid: m.pid(), part: id[8], table })).u32(0))
        }
        6 => {
            a.raw(0x24)?;
            let h = a.handle()?;
            w.rpc.remove(&h);
            Ok(o.raw(&[0; 20]).u32(0))
        }
        7 => Err(No::Later(a.handle()?)),
        _ => Err(No::Unknown("".into())),
    }
}

fn table(w: &Windows, m: &Machine, module: u8, kind: u32, key: &[u8]) -> Option<Vec<Row>> {
    let v6 = module == 1;
    Some(match (module, kind) {
        (0x11, 0) => cards(m),
        (0x11, 1) => short_cards(m),
        (0x11, 2) => CARDS.iter().map(|c| Row::new(none().u32(c.index), none(), none(), none().u64(c.luid))).collect(),
        (0x11, 7) => vec![Row::new(
            none().u32(1),
            none().u32(0x0668_03ad).u32(1).to(0x654).raw(&COMPARTMENT).u32(0),
            none(),
            none(),
        )],
        (0x11, 8) => vec![Row::new(none(), none().u64(1), none(), none())],
        (0x11, 11) => vec![Row::new(none().raw(&COMPARTMENT), none(), none(), none().u32(1))],
        (0 | 1, 0) => key.get(4..if v6 { 20 } else { 8 }).and_then(|ip| best(m, v6, ip)).into_iter().collect(),
        (0 | 1, 2) => {
            let live = none()
                .u32(CARDS.len() as u32)
                .u32(addresses(m, v6).len() as u32)
                .u32(0)
                .u32(ways(&m.sys.world.me, v6).len() as u32);
            vec![Row::new(none().u32(0), none().u32(1).u32(0).u32(128).u32(0), live, none())]
        }
        (0 | 1, 3) => vec![Row::new(none(), none(), ports::messages(m, v6), none())],
        (0 | 1, 6) => {
            let [set, live, fixed] = ports::protocol(m, v6);
            vec![Row::new(none(), set, live, fixed)]
        }
        (0 | 1, 7) => protocol_cards(m, v6),
        (0 | 1, 8) => vec![],
        (0 | 1, 9) => groups(&m.sys.world.me, v6),
        (0 | 1, 10) => addresses(m, v6),
        (0 | 1, 11) => neighbours(m, v6),
        (0 | 1, 16) => ways(&m.sys.world.me, v6).iter().map(|w| w.row(m)).collect(),
        (2 | 3, 0) => ports::counters(w, m, module == 3),
        (2, 1) => ports::datagrams(w, m),
        (3, 3 | 4 | 5 | 35) => ports::streams(w, m, kind),
        (0x1e, _) => vec![],
        _ => return None,
    })
}

fn way(m: &Machine, to: IpAddr) -> Option<(u32, u32)> {
    let me = &m.sys.world.me;
    match to {
        t if t.is_loopback() || t == IpAddr::V4(me.ip) || t == IpAddr::V6(me.link_local) => Some((0, 0)),
        IpAddr::V4(SERVER) => Some((1, 1)),
        IpAddr::V4(t) => m.sys.world.net.reaches(t).then_some((24, 11)),
        IpAddr::V6(_) => None,
    }
}

fn ttl(way: u32) -> u32 {
    match way {
        0 => 128,
        1 => 64,
        n => 64 - n,
    }
}

pub fn answers(m: &Machine, to: Ipv4Addr) -> Option<(u32, u32)> {
    way(m, to.into()).map(|(ms, way)| (ms, ttl(way)))
}

fn echo(w: &mut Windows, m: &mut Machine, part: u8, key: Vec<u8>, at: u64) -> R {
    let v6 = part == 1;
    let b = m.cpu.read_vec(at, if v6 { 0x58 } else { 0x48 })?;
    let u32_at = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
    let u64_at = |i: usize| u32_at(i) as u64 | (u32_at(i + 4) as u64) << 32;
    let (len, data, back, room) = (u32_at(0), u64_at(8), u64_at(0x10), u32_at(4));
    let to: IpAddr = match v6 {
        true => <[u8; 16]>::try_from(&b[0x48..0x58]).unwrap().into(),
        false => <[u8; 4]>::try_from(&b[0x40..0x44]).unwrap().into(),
    };
    if matches!(to, IpAddr::V6(t) if !t.is_loopback() && t.segments()[0] & 0xffc0 != 0xfe80) {
        return Ok(st::NETWORK_UNREACHABLE);
    }
    let far = way(m, to);
    let most = u32_at(0x34).max(1);
    let name = m.sys.world.net.host_of(to);
    let (status, ms, left, from) = match far {
        Some((ms, way)) if most >= way => (st::SUCCESS, ms, ttl(way), to),
        Some((ms, way)) => (st::HOPLIMIT_EXCEEDED, ms * most / way + 1, 0, router(most)),
        None => (st::TIMEOUT, u32_at(0x1c), 0, ANYBODY[v6 as usize]),
    };
    let end = match status {
        st::SUCCESS => "answered".into(),
        st::TIMEOUT => "no answer".into(),
        _ => format!("expires after {most} hops"),
    };
    m.event(What::Net { text: format!("echo request to {name}: {end}").into() });
    let answered = status == st::SUCCESS;
    if answered {
        let sent = m.cpu.read_vec(data, len as usize)?;
        let head = if v6 {
            0x24
        } else if w.proc(m).bits == 32 {
            0x1c
        } else {
            0x28
        };
        if back != 0 && room >= len + head {
            m.cpu.write(back + head as u64, &sent)?
        }
    }
    let told = none().u32(status).to(0x10).u32(if answered { len } else { 0 }).u32(left).u32(if far.is_some() {
        ms
    } else {
        0
    });
    let (told, size) = match from {
        IpAddr::V4(ip) => (told.raw(&ip.octets()), 0x24),
        IpAddr::V6(ip) => (told.raw(&ip.octets()), 0x30),
    };
    let words = Ndr::new()
        .ptr(true)
        .u32(0x20)
        .sized(&key)
        .u32(1)
        .ptr(true)
        .u32(size)
        .u32(0)
        .sized(&told.to(size as usize).0)
        .u32(0)
        .u32(0);
    let pid = m.pid();
    let due = m.now() + ms as u64 * 1_000_000;
    w.rpc.tell(|h| matches!(h, Held::Watch { pid: p, part: q, table: ECHO } if (*p, *q) == (pid, part)), due, &words.b);
    w.settle(m);
    Ok(st::SUCCESS)
}

const ANYBODY: [IpAddr; 2] = [IpAddr::V4(Ipv4Addr::UNSPECIFIED), IpAddr::V6(Ipv6Addr::UNSPECIFIED)];
fn router(n: u32) -> IpAddr {
    match n {
        1 => SERVER,
        2..=4 => Ipv4Addr::new(100, 64, n as u8, 1),
        _ => Ipv4Addr::new(198, 18, n as u8, 1),
    }
    .into()
}

const ECHO: u32 = 4;

struct Fields {
    b: Vec<u8>,
    at: usize,
    wide: usize,
}

impl Fields {
    fn u32(&mut self) -> u32 {
        let v = self.b.get(self.at..self.at + 4).map_or(0, |x| u32::from_le_bytes(x.try_into().unwrap()));
        self.at += 4;
        v
    }

    fn word(&mut self) -> u64 {
        let low = self.u32() as u64;
        if self.wide == 8 {
            low | (self.u32() as u64) << 32
        } else {
            low
        }
    }

    fn room(&mut self) -> (u64, usize) {
        (self.word(), self.word() as u32 as usize)
    }
}

pub const CHANGES: u32 = 0x12_003f;
pub const CANCEL: u32 = 0x12_0040;

pub fn control(w: &mut Windows, m: &mut Machine, c: &Control) -> Result<(u32, u64), Out> {
    let b = c.read(m)?;
    let wide = match (c.code, b.len()) {
        (0x12_0013, 0x48) => 8,
        (0x12_0007 | 0x12_000b, 0x50) | (0x12_000f, 0x68) | (0x12_001b, 0x70) => 8,
        (0x12_0013, 0x28) | (0x12_0007 | 0x12_000b, 0x30) | (0x12_000f, 0x38) | (0x12_001b, 0x3c) => 4,
        _ => return c.unknown(m, "the network settings"),
    };
    let mut f = Fields { b, at: 2 * wide, wide };
    let (module, kind, store, action) = (f.word(), f.word() as u32, f.u32(), f.u32());
    let id = m.cpu.read_vec(module, 24)?;
    // module identifiers differ in a single byte: {eb004aNN-9b1a-11d4-9123-0050047759bc}
    if id[9..] != [0x4a, 0, 0xeb, 0x1a, 0x9b, 0xd4, 0x11, 0x91, 0x23, 0, 0x50, 4, 0x77, 0x59, 0xbc] {
        return c.unknown(m, "an unknown part of the network settings");
    }
    let what = format!("the network settings, part {:#x}, table {kind}, store {store}, action {action}", id[8]);
    let kept = store == 0 && c.code == 0x12_001b && matches!((id[8], kind), (0 | 1, 10 | 11 | 16));
    if store != 1 && !kept {
        return Ok((st::INVALID_PARAMETER, 0));
    }
    if c.code == 0x12_000b {
        return Ok((st::ACCESS_DENIED, 0));
    }
    let (key, key_len) = f.room();
    if c.code == 0x12_0013 {
        let (at, size) = f.room();
        let key = m.cpu.read_vec(key, key_len.min(256))?;
        return match (kind, action, size) {
            (ECHO, 6, 0x48 | 0x58) if key.len() == 0x20 && size == if id[8] == 1 { 0x58 } else { 0x48 } => {
                Ok((echo(w, m, id[8], key, at)?, c.out_len))
            }
            (ECHO, 7, _) => Ok((st::NOT_FOUND, 0)),
            _ => c.unknown(m, &what),
        };
    }
    if c.code == 0x12_001b {
        let wanted = [(key, key_len), f.room(), f.room(), f.room()];
        let count_at = c.input + f.at as u64;
        let rows = if kept { Some(vec![]) } else { table(w, m, id[8], kind, &[]) };
        let Some(rows) = rows else { return c.unknown(m, &what) };
        let nothing = wanted.iter().all(|w| w.0 == 0);
        let max = if nothing { u64::MAX } else { f.word() };
        for (i, row) in rows.iter().enumerate().take(max.min(1 << 20) as usize) {
            for (part, (at, size)) in std::iter::once(&row.key).chain(&row.parts).zip(wanted) {
                if at != 0 && size < part.len() {
                    return Ok((st::BUFFER_TOO_SMALL, 0));
                }
                if at != 0 {
                    m.cpu.write(at.wrapping_add((i * size) as u64), part)?
                }
            }
        }
        m.cpu.write_n(count_at, max.min(rows.len() as u64), wide)?;
        return Ok((if max < rows.len() as u64 { st::MORE_ENTRIES } else { st::SUCCESS }, c.out_len));
    }
    let key = if key == 0 { vec![] } else { m.cpu.read_vec(key, key_len.min(256))? };
    let Some(rows) = table(w, m, id[8], kind, &key) else { return c.unknown(m, &what) };
    let Some(row) = rows.into_iter().find(|r| r.key.is_empty() || r.key == key) else {
        return Ok((if id[8] == 0x11 { st::OBJECT_NAME_NOT_FOUND } else { st::NOT_FOUND }, 0));
    };
    if c.code == 0x12_0007 {
        let (part, at, size, from) = (f.word() as u32 as usize, f.word(), f.u32() as usize, f.u32() as usize);
        let found = row.parts.get(part).and_then(|p| p.get(from..from.checked_add(size)?));
        let Some(b) = found else { return Ok((st::INVALID_PARAMETER, 0)) };
        m.cpu.write(at, b)?;
        return Ok((st::SUCCESS, c.out_len));
    }
    for part in &row.parts {
        let (at, size) = f.room();
        if at != 0 && size < part.len() {
            return Ok((st::BUFFER_TOO_SMALL, 0));
        }
        if at != 0 {
            m.cpu.write(at, part)?
        }
    }
    Ok((st::SUCCESS, c.out_len))
}
