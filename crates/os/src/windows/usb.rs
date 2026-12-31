//! The USB hub of the machine and its answers about the devices at its ports, as declared in
//! `usbioctl.h`. Browsers query every device when they start.

use super::control::Control;
use super::devices::Device;
use super::*;

const PORTS: u8 = 24;

fn parts(product: u16) -> &'static [(u16, u16)] {
    if product == 0xc31c {
        &[(65, 8), (159, 4)]
    } else {
        &[(46, 4)]
    }
}

fn number(x: &Device, key: &str) -> u16 {
    let at = x.hardware.iter().find_map(|h| h.split_once(key)).map_or("0", |h| h.1.get(..4).unwrap_or("0"));
    u16::from_str_radix(at, 16).unwrap_or(0)
}

fn device(x: &Device) -> Vec<u8> {
    let (maker, product, version) = (number(x, "VID_"), number(x, "PID_"), number(x, "REV_"));
    Bytes::new()
        .u8(18)
        .u8(1)
        .u16(0x110)
        .u8(0)
        .u8(0)
        .u8(0)
        .u8(8)
        .u16(maker)
        .u16(product)
        .u16(version)
        .u8(1)
        .u8(2)
        .u8(0)
        .u8(1)
        .0
}

fn end(i: usize, size: u16) -> Bytes {
    Bytes::new().u8(7).u8(5).u8(0x81 + i as u8).u8(3).u16(size).u8(10)
}

fn configuration(x: &Device) -> Vec<u8> {
    let product = number(x, "PID_");
    let parts = parts(product);
    let mut b =
        Bytes::new().u8(9).u8(2).u16(9 + 25 * parts.len() as u16).u8(parts.len() as u8).u8(1).u8(0).u8(0xa0).u8(50);
    for (i, (about, size)) in parts.iter().enumerate() {
        let (first, kind) = ((i == 0) as u8, if product == 0xc31c { 1 } else { 2 });
        b = b.u8(9).u8(4).u8(i as u8).u8(0).u8(1).u8(3).u8(first).u8(first * kind).u8(0);
        b = b.u8(9).u8(0x21).u16(0x110).u8(0).u8(1).u8(0x22).u16(*about).raw(&end(i, *size).0)
    }
    b.0
}

pub fn control(m: &mut Machine, all: &[Device], hub: usize, c: &Control) -> Result<(u32, u64), Out> {
    let input = c.read(m)?;
    let word = |i: usize| input.get(i..i + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
    let half = |i: usize| input.get(i..i + 2).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]));
    match c.code {
        0x22_0408 => return c.give(m, &Bytes::new().u32(0).u8(9).u8(0x29).u8(PORTS).u16(0).u8(2).u8(0).u8(0).to(76).0),
        0x22_0450 => return c.give(m, &0x12u32.to_le_bytes()),
        _ => {}
    }
    let port = match word(0) {
        Some(p) if (1..=PORTS as u32).contains(&p) => p,
        None if input.is_empty() => return Ok((st::BUFFER_TOO_SMALL, 0)),
        _ => return Ok((st::INVALID_PARAMETER, 0)),
    };
    let at = |d: &&Device| d.up == hub && d.bus() == "USB" && d.address == Some(port);
    let Some(x) = all.iter().find(at) else {
        return match c.code {
            0x22_0448 => c.give(m, &Bytes::new().u32(port).to(35).0),
            0x22_0410 | 0x22_0420 | 0x22_0414 => Ok((st::UNSUCCESSFUL, 0)),
            _ => c.unknown(m, "an empty port of the USB hub"),
        };
    };
    let mut some = |b: Vec<u8>, least: usize| match (b.len() as u64).min(c.out_len) as usize {
        n if n < least => Ok((st::BUFFER_TOO_SMALL, 0)),
        n => c.give(m, &b[..n]),
    };
    let name = |t: &str| {
        Bytes::new().u32(port).u32(10 + if t.is_empty() { 0 } else { wide0(t).len() as u32 }).raw(&wide0(t)).0
    };
    match c.code {
        // USB_NODE_CONNECTION_INFORMATION_EX: port, descriptor, configuration, speed, whether it is
        // a hub, address, open pipes, status, pipes
        0x22_0448 => {
            let ends = parts(number(x, "PID_"));
            let b =
                Bytes::new().u32(port).raw(&device(x)).u8(1).u8(0).u8(0).u16(port as u16).u32(ends.len() as u32).u32(1);
            some(ends.iter().enumerate().fold(b, |b, (i, p)| b.raw(&end(i, p.1).0).u32(0)).0, 35)
        }
        // USB_DESCRIPTOR_REQUEST: port, the setup packet for the device, then its answer
        0x22_0410 => {
            let (value, long) = (half(6), half(10) as usize);
            if input.len() < 12 || c.out_len < 12 + long as u64 {
                return Ok((st::BUFFER_TOO_SMALL, 0));
            }
            let text = |t: &str| Bytes::new().u8(2 + t.len() as u8 * 2).u8(3).raw(&to_wide(t)).0;
            let b = match (value >> 8, value as u8) {
                (1, _) => device(x),
                (2, _) => configuration(x),
                (3, 0) => vec![4, 3, 9, 4],
                (3, 1) => text("Logitech"),
                (3, 2) => text(hid::product(x)),
                _ => return Ok((st::UNSUCCESSFUL, 0)),
            };
            let b = Bytes(input[..12].to_vec()).raw(&b[..b.len().min(long)]);
            c.give(m, &b.0)
        }
        0x22_045c => some(Bytes::new().u32(port).u32(16).u32(3).u32(0).0, 16),
        0x22_0420 => some(name(&x.driver), 10),
        0x22_0414 => some(name(""), 10),
        _ => c.unknown(m, "the USB hub"),
    }
}
