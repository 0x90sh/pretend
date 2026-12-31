//! The DNS client service behind `dnsapi.dll`. Names resolve against the simulated network.

use super::rpc::{In, Ndr, No, Service};
use super::*;
use crate::net::{self, Looked, SERVER};
use crate::owner;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const RESOLVER: Service =
    Service { id: "45776b01-5956-4485-9f80-f428f7d60129", name: "name resolver", port: "DNSResolver", call };

pub const DOMAIN: &str = "home";
const NAME_ERROR: u32 = 9003;
const NO_RECORDS: u32 = 9501;
const TIMEOUT: u32 = 1460;
const NOT_KNOWN: u32 = 9701;
const NO_NAME: u32 = 123;
const KEEP: u32 = 300;

const A: u16 = 1;
const PTR: u16 = 12;
const AAAA: u16 = 28;
/// `DNS_QUERY_DUAL_ADDR`: IPv4 addresses are returned as mapped IPv6, `::ffff:1.2.3.4`.
const BOTH: u64 = 0x4000;
/// `DNS_QUERY_NO_WIRE_QUERY`.
const NO_WIRE: u64 = 0x10;

fn call(_: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let o = Ndr::new();
    match op {
        1 => {
            let me = m.sys.world.me.clone();
            let guid = format!("{{{}}}", owner::text(me.card).to_uppercase());
            let up = (m.now() / 1_000_000_000) as u32 + 41;
            let o = o
                .ptr(true)
                .u32s(&[1, 0, 0, 0])
                .ptr(true)
                .ptr(true)
                .u32s(&[1, up, 3, 0, 0x1a4_0e31, 0, 0, 1, 1])
                .u32s(&[0; 6]);
            let o = o.ptr(true).ptr(true).ptr(true).u32(0).ptr(true).ptr(true).u32s(&[
                nsi::ETHERNET.index,
                0,
                0xc5,
                6,
                1,
                0xb0_8029,
            ]);
            let o = o.u32s(&[0; 7]).raw(&owner::guid(me.card)).u32(0).ptr(true).u32s(&[0; 4]);
            let o = o
                .text(&m.sys.world.host)
                .u32s(&[0; 5])
                .text(&guid)
                .text(DOMAIN)
                .u32s(&[1, 1, 1, 0, 0])
                .ptr(true)
                .u32(0)
                .text(DOMAIN);
            let own = Bytes::new().u16(2).u16(0).raw(&me.ip.octets()).to(32).u32(16).u32(24).u32(1).to(64);
            let o = servers(servers(o, &[own.0]), &[router().0]).text(nsi::ETHERNET.name);
            let mut b = [0u32; 107];
            SETTINGS.iter().for_each(|&(i, v)| b[i] = v);
            Ok(o.ptr(true).u32s(&b).u32(0))
        }
        4 => {
            let name = if a.ptr()? { a.text()? } else { return Err(No::Garbled) };
            let kind = a.u16()?;
            for _ in 0..6 {
                a.u32()?;
            }
            let flags = a.u64()?;
            let (records, code) = match near(m, &name, kind, flags & BOTH != 0) {
                Some(r) => r,
                None if name.parse::<Ipv4Addr>().is_ok() && kind == AAAA => (vec![], NO_NAME),
                None if flags & NO_WIRE != 0 => (vec![], NOT_KNOWN),
                None => ask(m, &name, kind, flags & BOTH != 0),
            };
            let o = o.u64(flags).ptr(!records.is_empty());
            Ok(written(o, &name, kind, &records).u32s(&[0; 6]).u32(code))
        }
        19 => {
            let guid = a.raw(16)?;
            let form = a.u32()?;
            let o = o.u32s(&[form, 0, 0, 0]);
            if form != 1 || guid != nsi::ETHERNET.guid(m) {
                return Ok(o.u32s(&[0; 15]).u32(if form != 1 { 87 } else { 2 }));
            }
            let o = o.ptr(true).ptr(true).ptr(false).u32s(&[1, 0, 1, 1, 0]).u32s(&[0; 7]);
            Ok(o.text("").text("").u32(0))
        }
        40 => {
            let what = a.u64()?;
            let o = o.ptr(true).align(8).u32(1).align(8).u64(what).ptr(true).u32s(&[0; 7]);
            let o = o.align(8).u32(1).align(8).u64(0x3ff).u32s(&[0; 10]).u32(1);
            Ok(o.u32s(&[0; 6]).u32(0))
        }
        23 => {
            for _ in 0..4 {
                a.u32()?;
            }
            let n = a.u32()?;
            a.u32()?;
            let mut cards = vec![];
            for i in 0..n.min(64) {
                cards.push(a.raw(8)?[6] == 6);
                if i + 1 < n {
                    a.raw(0x58)?;
                }
            }
            let o = cards
                .iter()
                .fold(o.ptr(true).u32(cards.len() as u32), |o, ether| o.ptr(*ether).u32(0).ptr(true).u32(1).u32(0));
            let o = cards.iter().fold(o, |o, ether| {
                if *ether {
                    return servers(o.text(DOMAIN), &[router().0]);
                }
                // without a configured server Windows reports the three deprecated site-local
                // addresses
                let old = |i| Ipv6Addr::new(0xfec0, 0, 0, 0xffff, 0, 0, 0, i);
                servers(
                    o,
                    &[1, 2, 3].map(|i| Bytes::new().u16(23).to(8).raw(&old(i).octets()).u32(1).to(32).u32(28).to(64).0),
                )
            });
            Ok(o.u32(0))
        }
        _ => Err(No::Unknown("".into())),
    }
}

const SETTINGS: &[(usize, u32)] = &[
    (8, 1),
    (9, 1),
    (10, u32::MAX),
    (11, 1),
    (14, 17),
    (15, 1),
    (16, 1),
    (17, 1),
    (18, 1),
    (20, 1),
    (22, 2),
    (25, 1),
    (26, 1),
    (27, 0x1010_0000),
    (28, 1),
    (32, 4096),
    (33, 65_535),
    (36, 1),
    (37, 1),
    (41, 1),
    (44, 1),
    (45, 1),
    (46, 1),
    (47, 5),
    (48, 1),
    (50, 10_000),
    (51, 10_000),
    (52, 500),
    (53, 30),
    (56, 1),
    (57, 1),
    (58, 1),
    (60, 1),
    (61, 1),
    (62, 1),
    (63, 1200),
    (64, 86_400),
    (67, 1),
    (69, 1),
    (72, 1),
    (74, 1),
    (75, 1),
    (77, 1),
    (82, 4096),
    (83, 86_400),
    (84, 10),
    (85, 5),
    (86, 5),
    (87, 600),
    (88, 300),
    (89, 10),
    (90, 10),
    (91, 10_000),
    (92, 100),
    (93, 10),
    (95, 1),
    (98, 410),
    (99, 3),
    (100, 1),
    (101, 3),
    (102, 1),
    (103, 1),
];

fn router() -> Bytes {
    Bytes::new().u16(2).u16(0).raw(&SERVER.octets()).to(32).u32(16).to(64)
}

fn servers(o: Ndr, all: &[Vec<u8>]) -> Ndr {
    let n = all.len() as u32;
    all.iter().fold(o.u32s(&[n, n, n, 0, 0, 0, 0, 0, 0]), |o, s| o.raw(s))
}

enum Record {
    Address(Ipv4Addr),
    Wide(Ipv6Addr),
    Name(String),
}

fn turned(name: &str) -> Option<IpAddr> {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    if let Some(n) = name.strip_suffix(".in-addr.arpa") {
        let parts: Vec<u8> = n.split('.').map(|x| x.parse().ok()).collect::<Option<_>>()?;
        return <[u8; 4]>::try_from(parts).ok().map(|[d, c, b, a]| Ipv4Addr::new(a, b, c, d).into());
    }
    let halves: Vec<u8> = name
        .strip_suffix(".ip6.arpa")?
        .split('.')
        .map(|x| u8::from_str_radix(x, 16).ok().filter(|h| *h < 16))
        .collect::<Option<_>>()?;
    let bytes: Vec<u8> = halves.rchunks(2).map(|h| h[h.len() - 1] << 4 | h[0]).collect();
    (halves.len() == 32).then(|| <[u8; 16]>::try_from(bytes).map(|b| Ipv6Addr::from(b).into()).ok())?
}

fn near(m: &mut Machine, name: &str, kind: u16, both: bool) -> Option<(Vec<Record>, u32)> {
    let (host, me) = (m.sys.world.host.clone(), m.sys.world.me.clone());
    let short = name.trim_end_matches('.');
    let short = short.strip_suffix(&format!(".{DOMAIN}")).unwrap_or(short);
    if short.eq_ignore_ascii_case(&host) {
        m.event(What::Net { text: format!("looked up {name}: the emulated machine, {}", me.ip).into() });
        return Some(match kind {
            A => (vec![Record::Address(me.ip)], 0),
            AAAA if both => (vec![Record::Wide(me.ip.to_ipv6_mapped())], 0),
            _ => (vec![], NO_RECORDS),
        });
    }
    let ip = turned(name).filter(|_| kind == PTR)?;
    let own: [IpAddr; 4] = [me.ip.into(), me.link_local.into(), Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()];
    own.contains(&ip).then(|| {
        m.event(What::Net { text: format!("looked up the name of {ip}: the emulated machine").into() });
        (vec![Record::Name(host.to_string())], 0)
    })
}

fn ask(m: &mut Machine, name: &str, kind: u16, both: bool) -> (Vec<Record>, u32) {
    if kind == AAAA && both {
        let (found, code) = ask(m, name, A, false);
        let wide = |r| if let Record::Address(ip) = r { Record::Wide(ip.to_ipv6_mapped()) } else { r };
        return (found.into_iter().map(wide).collect(), code);
    }
    if kind == PTR {
        let Some(ip) = turned(name) else { return (vec![], NAME_ERROR) };
        let host = m.sys.world.net.host_of(ip);
        let known = host != ip.to_string();
        let text = if known { host.clone() } else { "no such name".into() };
        m.event(What::Net { text: format!("looked up the name of {ip}: {text}").into() });
        return if known { (vec![Record::Name(host)], 0) } else { (vec![], NAME_ERROR) };
    }
    match net::resolve(m, name, kind) {
        Looked::Is(ip) if kind == A => (vec![Record::Address(ip)], 0),
        Looked::Is(_) => (vec![], NO_RECORDS),
        Looked::No => (vec![], NAME_ERROR),
        Looked::Down => (vec![], TIMEOUT),
    }
}

fn written(o: Ndr, name: &str, kind: u16, all: &[Record]) -> Ndr {
    let Some((r, rest)) = all.split_first() else { return o };
    let len = match r {
        Record::Address(_) => 4,
        Record::Wide(_) => 16,
        Record::Name(_) => 8,
    };
    let flags = 0x2009 | (matches!(r, Record::Name(_)) as u32) << 12;
    let o = o.align(8).ptr(!rest.is_empty()).ptr(true).u16(kind).u16(len).u32s(&[flags, KEEP, 1]).u16(kind);
    let o = match r {
        Record::Address(ip) => o.align(4).raw(&ip.octets()),
        Record::Wide(ip) => o.align(8).raw(&ip.octets()),
        Record::Name(_) => o.ptr(true),
    };
    let o = written(o, name, kind, rest).text(name);
    match r {
        Record::Address(_) | Record::Wide(_) => o,
        Record::Name(host) => o.text(host),
    }
}
