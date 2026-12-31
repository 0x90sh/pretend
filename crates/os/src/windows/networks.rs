//! The network list service (`INetworkListManager`), called by `netprofm.dll`. It reports the single
//! network of this machine.

use super::dcom::{self, object, reply};
use super::nsi::ETHERNET;
use super::rpc::{In, Ndr, No, Service};
use super::*;

const MANAGER: &str = "d0074ffd-570f-4a9b-8d69-199fdba5723b";
const NETWORKS: &str = "26656eaa-54eb-4e6f-8f85-4f0ef901a406";
const NETWORK: &str = "8a40a45d-055c-4b62-abd7-6d613e2ceaec";
const LINKS: &str = "bcd1de7e-2db1-418b-b047-4a74e101f8c1";
const LINK: &str = "2a1c9eb2-df62-4154-b800-63278fcb8037";
const POINTS: &str = "b196b284-bab4-101a-b69c-00aa00341d07";
const POINT: &str = "b196b286-bab4-101a-b69c-00aa00341d07";
const CHANGES: &str = "1299cf18-c4f5-4b6a-bb0f-2299f0398e27";
const START: &str = "a47979d2-c419-11d9-a5b4-001185ad2b89";
type Call = fn(&mut Windows, &mut Machine, u32, &mut In) -> Result<Ndr, No>;
const fn service(id: &'static str, name: &'static str, call: Call) -> Service {
    Service { id, name, port: dcom::PORT, call }
}

pub const ALL: [Service; 7] = [
    service(MANAGER, "network list manager", manager),
    service(NETWORKS, "network list", networks),
    service(NETWORK, "network", network),
    service(LINKS, "network connection list", links),
    service(LINK, "network connection", link),
    service(POINTS, "network events", points),
    service(POINT, "network events", point),
];

pub const NOTES: Service = Service {
    id: "bd6ca954-842e-468f-8b07-89cbfa9522dc",
    name: "network usage",
    port: "LRPC-e4076b1fd95c8a2f30",
    call: note,
};

fn note(_: &mut Windows, _: &mut Machine, op: u32, _: &mut In) -> Result<Ndr, No> {
    match op {
        0 => Ok(Ndr::new()),
        _ => Err(No::Unknown("".into())),
    }
}

pub fn refused(w: &mut Windows, m: &mut Machine, interface: &[u8; 16]) {
    const PROFILES: [&str; 3] = [
        "5df486f8-50eb-427e-8da3-7122ccaf9415",
        "84d31176-4a5a-4419-b07f-809fba936a0a",
        "85d85ddf-7da6-499e-ba87-b58af906435f",
    ];
    if PROFILES.contains(&rpc::uuid_text(interface).as_str()) {
        w.partial(
            m,
            "connection profiles of the Windows Runtime are not reported, so a program may assume that it is offline",
        )
    }
}

#[derive(Clone, Keep)]
pub enum Thing {
    Manager,
    Networks(u32),
    Network,
    Links(u32),
    Link,
    Point,
}

impl Thing {
    pub fn first(class: &str) -> Option<Thing> {
        (class == START).then_some(Thing::Manager)
    }

    pub fn has(&self, interface: &str) -> bool {
        match self {
            Thing::Manager => interface == MANAGER || interface == POINTS,
            Thing::Networks(_) => interface == NETWORKS,
            Thing::Network => interface == NETWORK,
            Thing::Links(_) => interface == LINKS,
            Thing::Link => interface == LINK,
            Thing::Point => interface == POINT,
        }
    }
}

#[derive(Clone, Keep)]
pub struct Book {
    name: String,
    text: String,
    /// 0 public, 1 private.
    category: u32,
    listeners: u32,
}

impl Default for Book {
    fn default() -> Book {
        Book { name: "Network".into(), text: "Network".into(), category: 1, listeners: 0 }
    }
}

const FALSE: u32 = 1;
const DENIED: u32 = 0x8007_0005;
const INVALID: u32 = 0x8007_0057;
const UNEXPECTED: u32 = 0x8000_ffff;

fn reach(m: &Machine) -> u32 {
    1 | if m.sys.world.net.internet() { 8 } else { 4 }
}

fn id(m: &Machine) -> [u8; 16] {
    crate::owner::guid(crate::owner::Dice(m.sys.world.me.card as u64 ^ 0x6e65_7477).uuid())
}

fn mine(w: &mut Windows, a: &mut In) -> Result<Thing, No> {
    match w.offered(a)? {
        dcom::Thing::Net(t) => Ok(t),
        _ => Err(No::Garbled),
    }
}

fn one(w: &mut Windows, m: &Machine, what: Thing, interface: &str) -> Result<Ndr, No> {
    let b = w.offer(m, what, interface)?;
    Ok(object(reply(), &b).u32(0))
}

fn manager(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    mine(w, a)?;
    match op {
        // 1 connected, 2 disconnected, 3 all
        4 => {
            let which = a.u32()?;
            if !(1..4).contains(&which) {
                return Ok(reply().ptr(false).u32(INVALID));
            }
            one(w, m, Thing::Networks((which & 1 == 0) as u32), NETWORKS)
        }
        5 => one(w, m, Thing::Links(0), LINKS),
        6 if a.raw(16)? == id(m) => one(w, m, Thing::Network, NETWORK),
        6 => Ok(reply().ptr(false).u32(UNEXPECTED)),
        15 => Ok(reply().u16(if m.sys.world.net.internet() { u16::MAX } else { 0 }).align(4).u32(0)),
        16 => Ok(reply().u16(u16::MAX).align(4).u32(0)),
        17 => Ok(reply().u32(reach(m)).u32(0)),
        _ => Err(No::Unknown("".into())),
    }
}

fn points(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    mine(w, a)?;
    match op {
        4 if a.raw(16)? == rpc::uuid(CHANGES) => one(w, m, Thing::Point, POINT),
        // CONNECT_E_NOCONNECTION
        4 => Ok(reply().ptr(false).u32(0x8004_0200)),
        _ => Err(No::Unknown("".into())),
    }
}

fn point(w: &mut Windows, _: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    mine(w, a)?;
    match op {
        5 => {
            let b = Arc::make_mut(&mut w.networks);
            b.listeners += 1;
            Ok(reply().u32(b.listeners).u32(0))
        }
        6 => Ok(reply().u32(0)),
        _ => Err(No::Unknown("".into())),
    }
}

fn list(
    w: &mut Windows,
    m: &mut Machine,
    op: u32,
    a: &mut In,
    at: u32,
    make: fn(u32) -> Thing,
    item: Thing,
    ids: [&str; 2],
) -> Result<Ndr, No> {
    let here = a.object;
    match op {
        3 => {
            let n = a.u32()?;
            let some = at == 0 && n > 0;
            let mut o = reply().u32s(&[n, 0, some as u32]);
            if some {
                let b = w.offer(m, item, ids[1])?;
                o = object(o, &b);
                w.now_is(&here, make(1))
            }
            Ok(o.u32(some as u32).u32(if some && n == 1 { 0 } else { FALSE }))
        }
        4 => {
            let n = a.u32()?;
            w.now_is(&here, make((at + n.min(1)).min(1)));
            Ok(reply().u32((n > 1 - at) as u32))
        }
        5 => {
            w.now_is(&here, make(0));
            Ok(reply().u32(0))
        }
        6 => one(w, m, make(at), ids[0]),
        _ => Err(No::Unknown("".into())),
    }
}

fn networks(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let Thing::Networks(at) = mine(w, a)? else { return Err(No::Garbled) };
    list(w, m, op, a, at, Thing::Networks, Thing::Network, [NETWORKS, NETWORK])
}

fn links(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let Thing::Links(at) = mine(w, a)? else { return Err(No::Garbled) };
    list(w, m, op, a, at, Thing::Links, Thing::Link, [LINKS, LINK])
}

fn network(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    mine(w, a)?;
    let text = |s: &str| Ok(reply().ptr(true).text(s).align(4).u32(0));
    match op {
        3 => text(&w.networks.name),
        4 => text(&w.networks.text),
        6 => Ok(reply().raw(&id(m)).u32(0)),
        5 | 7 | 14 => {
            if !w.acting(m).has(&token::sid(5, &[32, 544]), false) {
                return Ok(reply().u32(DENIED));
            }
            let given = if op == 14 { Err(a.u32()?) } else { Ok(a.text()?) };
            let b = Arc::make_mut(&mut w.networks);
            match given {
                Err(c @ (0 | 1)) => b.category = c,
                Err(_) => return Ok(reply().u32(INVALID)),
                Ok(t) if op == 5 => b.name = t,
                Ok(t) => b.text = t,
            }
            Ok(reply().u32(0))
        }
        10 => Ok(reply().u32(0).u32(0)),
        11 => {
            let times = [root::INSTALLED, m.unix() - m.now()].map(filetime);
            let o = times.iter().fold(reply(), |o, t| o.u32s(&[*t as u32, (*t >> 32) as u32]));
            Ok(o.u32(0))
        }
        12 => Ok(reply().u32(reach(m)).u32(0)),
        13 => Ok(reply().u32(w.networks.category).u32(0)),
        15 => one(w, m, Thing::Links(0), LINKS),
        _ => Err(No::Unknown("".into())),
    }
}

fn mark(m: &Machine) -> Vec<u8> {
    let b = Bytes::new()
        .u32(0x54)
        .raw(&ETHERNET.guid(m))
        .raw(&id(m))
        .u32(0x3_0101)
        .u32(0xf000_000f)
        .u32(8)
        .u32(0xf000_000f);
    b.raw(&[0; 32]).0
}

fn link(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    mine(w, a)?;
    match op {
        3 => {
            let b = mark(m);
            Ok(reply().u32(b.len() as u32).ptr(true).sized(&b).align(4).u32(0))
        }
        4 => Ok(reply().raw(&ETHERNET.guid(m)).u32(0)),
        5 => Ok(reply().raw(&id(m)).u32(0)),
        6 => Ok(reply().u32(0).u32(0)),
        7 => Ok(reply().u32(reach(m)).u32(0)),
        _ => Err(No::Unknown("".into())),
    }
}
