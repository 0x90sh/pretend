//! PCI configuration space, built from the same device list as the registry so that hal functions,
//! ports 0xcf8/0xcfc and the registry agree. The layout follows the PCI Local Bus and PCI Express
//! specifications.

use super::*;
use crate::windows::devices;

const WHOLE: u32 = 0x1000;
const USED: usize = 0x100;
const PCI: u32 = 4;
const WINDOW: u32 = 0x9000_0000;

#[derive(Clone, Default, Keep)]
pub struct State {
    cards: Option<Arc<Vec<Card>>>,
    pub address: u32,
}

#[derive(Clone, Keep)]
pub struct Card {
    place: u32,
    name: Arc<str>,
    bytes: Vec<u8>,
}

fn place(bus: u32, device: u32, func: u32) -> u32 {
    bus << 8 | device << 3 | func
}

fn number(id: &str, word: &str) -> Option<u32> {
    let rest = &id[id.find(word)? + word.len()..];
    let end = rest.find(|c: char| !c.is_ascii_hexdigit()).unwrap_or(rest.len());
    u32::from_str_radix(&rest[..end], 16).ok()
}

fn place_of(location: &str) -> Option<[u32; 3]> {
    let l: Vec<u32> =
        location.rsplit_once(";(")?.1.trim_end_matches(')').split(',').filter_map(|p| p.parse().ok()).collect();
    l.try_into().ok()
}

fn cards(m: &Machine) -> Vec<Card> {
    let list = devices::list(&m.sys.world.me, &m.cpu.profile);
    let all: Vec<(usize, [u32; 3])> = list
        .iter()
        .enumerate()
        .filter(|d| d.1.id.starts_with(r"PCI\"))
        .filter_map(|(i, d)| Some((i, place_of(&d.location)?)))
        .collect();
    let mut out = vec![];
    for (n, (i, [bus, device, func])) in all.iter().enumerate() {
        let d = &list[*i];
        let (ven, dev) = (number(&d.id, "VEN_").unwrap_or(0xffff), number(&d.id, "DEV_").unwrap_or(0xffff));
        let class = d
            .compatible
            .iter()
            .chain(&d.hardware)
            .filter_map(|c| c.split_once("CC_"))
            .map(|c| c.1)
            .filter(|c| c.len() >= 4)
            .max_by_key(|c| c.len());
        let class = class.and_then(|c| u32::from_str_radix(&format!("{c:0<6}")[..6], 16).ok()).unwrap_or(0);
        let (bridge, host) = (class >> 8 == 0x0604, class >> 8 == 0x0600);
        let more = *func == 0 && all.iter().any(|(_, a)| a[0] == *bus && a[1] == *device && a[2] != 0);
        let mut b = Bytes::new()
            .u16(ven as u16)
            .u16(dev as u16)
            .u16(0x0406)
            .u16(0x0010)
            .u32(class << 8 | number(&d.id, "REV_").unwrap_or(0));
        b = b.u8(0x10).u8(0).u8(bridge as u8 | (more as u8) << 7).u8(0).to(USED);
        let memory = WINDOW + n as u32 * 0x10_0000;
        if bridge {
            let below: Vec<u32> = all.iter().filter(|(j, _)| list[*j].up == *i).map(|(_, a)| a[0]).collect();
            let (first, last) = (below.iter().min().copied().unwrap_or(0), below.iter().max().copied().unwrap_or(0));
            b.put32(0x18, *bus | first << 8 | last << 16);
            b.put32(0x1c, 0x0000_00f0);
            let ends: Vec<u32> = (0..all.len())
                .filter(|k| below.contains(&all[*k].1[0]))
                .map(|k| WINDOW + k as u32 * 0x10_0000)
                .collect();
            let (low, high) =
                ends.iter().fold((0xfff0_0000, 0), |x, a| (a.min(&x.0).to_owned(), a.max(&x.1).to_owned()));
            b.put32(0x20, low >> 16 | high & 0xfff0_0000);
            b.put32(0x24, 0x0001_fff1)
        } else {
            b.put32(0x10, if host { 0 } else { memory | 4 });
            let sub = number(&d.id, "SUBSYS_").unwrap_or(0);
            b.put32(0x2c, sub)
        }
        if !host {
            b.put32(0x34, 0x40);
            b.put32(0x40, 0x0003_5001);
            b.put32(0x44, 0x0000_0008);
            b.put32(0x50, 0x0081_7005);
            b.put32(0x54, 0xfee0_0000);
            b.put32(0x5c, 0x0040_0000 | 0x4000 + n as u32);
            // root port, endpoint, or root complex integrated endpoint
            let kind = if bridge {
                0x0142
            } else if *bus > 0 {
                0x0002
            } else {
                0x0092
            };
            b.put32(0x70, kind << 16 | 0x10);
            b.put32(0x74, 0x0000_8fc1);
            if *bus > 0 || bridge {
                b.put32(0x7c, 0x0000_0c13);
                b.put32(0x80, 0x1013_0000)
            }
            b.put32(0x3c, 0x0000_01ff)
        }
        out.push(Card { place: place(*bus, *device, *func), name: d.id.as_str().into(), bytes: b.0 })
    }
    out
}

impl Windows {
    fn pci_cards(&mut self, m: &Machine) -> &mut Vec<Card> {
        if self.ke().pci.cards.is_none() {
            let new = cards(m);
            self.k().pci.cards = Some(Arc::new(new))
        }
        Arc::make_mut(self.k().pci.cards.as_mut().unwrap())
    }

    fn pci_read(&mut self, m: &Machine, at: u32, from: u32, len: u32) -> Option<Vec<u8>> {
        let c = self.pci_cards(m).iter().find(|c| c.place == at)?;
        Some((from..from + len).map(|i| c.bytes.get(i as usize).copied().unwrap_or(0)).collect())
    }

    fn pci_write(&mut self, m: &mut Machine, at: u32, from: u32, new: &[u8]) -> bool {
        let Some(c) = self.pci_cards(m).iter_mut().find(|c| c.place == at) else { return false };
        let bridge = c.bytes[0xe] & 0x7f == 1;
        for (i, v) in new.iter().enumerate() {
            let i = from as usize + i;
            if i >= c.bytes.len() {
                break;
            }
            // a BAR is aligned to its size (1 MB) and keeps its type bits, which is how drivers find
            // the size (PCI Local Bus Specification 6.2.5.1). Unused BARs stay 0
            c.bytes[i] = match i {
                0..=3 | 6..=0xb | 0xe | 0x2c..=0x2f => c.bytes[i],
                0x10..=0x27 if !bridge => match i {
                    0x12 if c.bytes[0x10] & 4 != 0 => *v & 0xf0,
                    0x13..=0x17 if c.bytes[0x10] & 4 != 0 => *v,
                    _ => c.bytes[i],
                },
                _ => *v,
            }
        }
        let name = c.name.clone();
        m.note(
            format!("the driver writes {} bytes at {from:#x} to the configuration space of {name}", new.len()),
            Sure::Exact,
        );
        true
    }

    pub fn pci_port(&mut self, m: &Machine, port: u16, len: u8) -> u64 {
        let a = self.ke().pci.address;
        let all = if len >= 8 { u64::MAX } else { (1u64 << (8 * len as u32)) - 1 };
        if a >> 31 == 0 {
            return all;
        }
        let from = (a & 0xfc) + (port as u32 & 3);
        self.pci_read(m, a >> 8 & 0xffff, from, len as u32)
            .map_or(all, |b| b.iter().rev().fold(0, |v, b| v << 8 | *b as u64))
    }

    pub fn pci_port_write(&mut self, m: &mut Machine, port: u16, b: &[u8]) {
        let a = self.ke().pci.address;
        if a >> 31 != 0 {
            self.pci_write(m, a >> 8 & 0xffff, (a & 0xfc) + (port as u32 & 3), b);
        }
    }
}

fn bus_data(w: &mut Windows, m: &mut Machine, a: &[u64], write: bool) -> Ans {
    let [kind, bus, slot, buf, from, len] = a[..6] else { unreachable!() };
    let (kind, bus, slot, from, len) = (kind as u32, bus as u32, slot as u32, from as u32, len as u32);
    if kind != PCI {
        return unknown(format!("bus data of type {kind} is not supported, only PCI (4)"));
    }
    // `PCI_SLOT_NUMBER`: five bits for the device, then three for the function
    let at = place(bus, slot & 31, slot >> 5 & 7);
    if bus > 0xff || from >= WHOLE || len == 0 {
        return Ok(0);
    }
    let len = len.min(WHOLE - from);
    if write {
        let mut b = vec![0; len as usize];
        m.cpu.peek(buf, &mut b);
        return Ok(if w.pci_write(m, at, from, &b) { len as u64 } else { 0 });
    }
    match w.pci_read(m, at, from, len) {
        Some(b) => {
            m.cpu.poke(buf, &b);
            Ok(len as u64)
        }
        // the bus exists but the device does not: the invalid vendor ID, two bytes
        None if w.pci_cards(m).iter().any(|c| c.place >> 8 == bus) => {
            m.cpu.poke(buf, &[0xff; 2][..len.min(2) as usize]);
            Ok(2)
        }
        None => Ok(0),
    }
}

pub const ROWS: Rows = &[
    ("HalGetBusDataByOffset", |w, m, a| bus_data(w, m, a, false)),
    ("HalSetBusDataByOffset", |w, m, a| bus_data(w, m, a, true)),
    ("HalGetBusData", |w, m, a| bus_data(w, m, &[a[0], a[1], a[2], a[3], 0, a[4]], false)),
    ("HalSetBusData", |w, m, a| bus_data(w, m, &[a[0], a[1], a[2], a[3], 0, a[4]], true)),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_come_out_of_the_names() {
        let id = r"PCI\VEN_8086&DEV_125C&SUBSYS_87D21043&REV_06\0011";
        assert_eq!(
            ["VEN_", "DEV_", "SUBSYS_", "REV_"].map(|w| number(id, w)),
            [Some(0x8086), Some(0x125c), Some(0x87d2_1043), Some(6)]
        );
        assert_eq!(number(id, "CC_"), None);
        assert_eq!(
            place_of(r"@System32\drivers\pci.sys,#65536;PCI bus %1, device %2, function %3;(2,0,1)"),
            Some([2, 0, 1])
        );
        assert_eq!(place_of("Port_#0001.Hub_#0001"), None);
    }
}
