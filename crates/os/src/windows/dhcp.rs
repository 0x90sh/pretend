//! The DHCP client service.

use super::dns::DOMAIN;
use super::nsi::{left, ETHERNET, LEASE};
use super::rpc::{In, Ndr, No, Service};
use super::*;
use crate::net::SERVER;
use crate::owner::Owner;
use std::net::Ipv4Addr;

pub const DHCP: Service =
    Service { id: "3c4728c5-f0ab-448b-bda1-6ce01eb0a6d5", name: "DHCP client", port: "dhcpcsvc", call };
pub const DHCP6: Service = Service {
    id: "3c4728c5-f0ab-448b-bda1-6ce01eb0a6d6",
    name: "DHCP client for IPv6",
    port: "dhcpcsvc6",
    call: call6,
};

const NOTHING_THERE: u32 = 2;

fn call(_: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let o = Ndr::new();
    match op {
        16 => Ok(o.u32(1).ptr(true).u32s(&[1, 0]).u64(ETHERNET.luid).u32s(&[1, 0, 0])),
        12 => {
            if a.ptr()? {
                a.text()?;
            }
            a.u64()?;
            if a.ptr()? {
                return Err(No::Unknown("options for a class are not supported".into()));
            }
            if a.ptr()? && a.u32()? + a.u32()? != 0 {
                return Err(No::Unknown("options with data to send are not supported".into()));
            }
            let n = a.u32()? as usize;
            a.u32s(4)?;
            let wanted = a.raw(n)?;
            if let Some(o) = wanted.iter().find(|o| matches!(o, 1 | 3 | 6 | 15 | 51 | 54 | 58 | 59)) {
                return Err(No::Unknown(format!("router option {o} is not supported")));
            }
            Ok(o.u32(0).ptr(false).u32(NOTHING_THERE))
        }
        17 => {
            a.u32()?;
            if a.u64()? != ETHERNET.luid {
                return Err(No::Unknown("a network adapter without such an address is not supported".into()));
            }
            Ok(lease(o, m).u32(1).u32s(&[0; 9]))
        }
        18 => {
            a.u32()?;
            let cards = asked(a, 3, 0x60)?;
            let n = cards.len() as u32;
            let lent = |luid: &u64| *luid == ETHERNET.luid;
            let o =
                cards.iter().fold(o.u32(n).ptr(true).u32(n), |o, luid| o.u32(lent(luid) as u32).ptr(true).ptr(true));
            let o = cards.iter().fold(o, |o, luid| {
                let o = o.align(8).u64(*luid);
                if !lent(luid) {
                    return o.u32s(&[0; 22]);
                }
                lease(o, m)
            });
            Ok(o.u32(0))
        }
        _ => Err(No::Unknown("".into())),
    }
}

fn lease(o: Ndr, m: &Machine) -> Ndr {
    let since = (m.unix() / 1_000_000_000) as u32 - (LEASE - left(m));
    let ip = |ip: Ipv4Addr| u32::from_le_bytes(ip.octets());
    let o = o.u32s(&[ip(m.sys.world.me.ip), 0xff_ffff, ip(SERVER), LEASE, since, LEASE / 2, LEASE / 8 * 7]);
    let o = o.u32s(&[0x101_0100, 0, 1, 0, 0, 0, 0, 0x1_0100, 2, 2, 0, DOMAIN.len() as u32]).ptr(true).u32(1).ptr(true);
    o.sized(DOMAIN.as_bytes()).u32(1).u32(ip(SERVER))
}

pub fn duid(me: &Owner) -> Vec<u8> {
    let since_2000 = root::INSTALLED / 1_000_000_000 - 946_684_800;
    [&[0, 1, 0, 1][..], &(since_2000 as u32).to_be_bytes(), &me.mac].concat()
}

pub fn iaid(me: &Owner) -> u32 {
    u32::from_be_bytes([0x0e, me.mac[0], me.mac[1], me.mac[2]])
}

fn call6(_: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    match op {
        10 => {
            a.u32()?;
            let cards = asked(a, 7, 0xd0)?;
            let (n, me, asks) = (cards.len() as u32, &m.sys.world.me, |luid: &u64| *luid == ETHERNET.luid);
            let heads = cards.iter().fold(Ndr::new().u32(n).ptr(true).u32(n), |o, luid| {
                let o = o.u32(asks(luid) as u32).ptr(true).ptr(true);
                o.u32s(&[0, 0, 0, if asks(luid) { iaid(me) } else { 0 }])
            });
            let all = cards.iter().fold(heads, |o, luid| {
                let o = o.align(8).u64(*luid);
                if !asks(luid) {
                    return o.u32s(&[0; 49]);
                }
                let id = duid(me);
                let o = o.u32(2).u32s(&[0; 36]).u32(id.len() as u32).ptr(true).sized(&id).align(4);
                o.u32s(&[1, 0x80]).u32s(&[0; 8])
            });
            Ok(all.u32(0))
        }
        _ => Err(No::Unknown("".into())),
    }
}

fn asked(a: &mut In, words: usize, size: usize) -> Result<Vec<u64>, No> {
    let n = a.u32()? as usize;
    a.u32()?;
    if a.u32()? as usize != n || n > 64 {
        return Err(No::Garbled);
    }
    a.raw(n * words * 4)?;
    let mut cards = vec![];
    for i in 0..n {
        cards.push(a.u64()?);
        if i + 1 < n {
            a.raw(size - 8)?;
        }
    }
    Ok(cards)
}
