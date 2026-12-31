//! Socket options, and requests that go to the transport below.

use super::control::Parts;
use super::*;

pub(super) fn way(m: &Machine, to: SocketAddr) -> Vec<u8> {
    let from = match plain(to.ip()) {
        ip if ip.is_loopback() => ip,
        IpAddr::V4(_) => m.sys.world.me.ip.into(),
        IpAddr::V6(_) => m.sys.world.me.link_local.into(),
    };
    address_bytes(SocketAddr::new(from, 0))
}

fn refused(m: &Machine, level: u32, name: u32, v: &[u8]) -> Option<u32> {
    let v = v.first_chunk().map_or(0, |b| i32::from_le_bytes(*b));
    let good = match (level, name) {
        (0 | 41, 4 | 10) => (-1..256).contains(&v),
        (0, 3) => v & 3 == 0 && (0..256).contains(&v),
        // `TCP_KEEPIDLE`, `TCP_KEEPINTVL`, `TCP_KEEPCNT`
        (6, 3 | 17) => v != 0,
        (6, 16) => (0..256).contains(&v),
        // `IP_MULTICAST_IF`: address or index of an interface
        (0, 9) if v as u8 != 0 && !is_own(m, IpAddr::from(v.to_le_bytes())) => {
            return Some(st::INVALID_ADDRESS_COMPONENT)
        }
        _ => true,
    };
    (!good).then_some(st::INVALID_PARAMETER)
}

#[rustfmt::skip]
const OPTIONS: &[(u32, u32, &str)] = &[
    (1, 0xffff, "8=00 10=00 3003=00 3005=00000000 3006=00 3007=00"),
    (1, 6, "1=00 2=00 3=201c0000 5=00000000 6=00 7=00 8=00 9=00 a=00 c=00000000 d=00 e=00000000 f=00 10=0a000000 11=01000000 12=00"),
    (1, 0, "1= 3=00000000 4=80000000 e=01000000 17=0a000000 1c=00000000 1f=00000000 20= 27=00000000 47=00000000 4c=ffffffff"),
    (1, 41, "1= 3=00000000 4=80000000 e=01000000 17=0a000000 1b=01000000 1c=00000000 1f=00000000 20= 27=00000000 47=00000000 4c=ffffffff"),
    (2, 0xffff, "10=00 20=00000000 3005=00 3011=00"),
    (2, 17, "1=00 2=00000000 3=00000000"),
    (2, 0, "1= 3=00000000 4=80000000 9=00000000 a=01000000 b=01000000 e=00000000 13=00000000 15=00000000 16=01000000 17=0a000000 18=00000000 \
        19=00000000 1c=00000000 1f=00000000 20= 26=00000000 27=00000000 28=00000000 2f=00000000 32=00000000 33=00000000 3c=00000000 46=00000000 \
        47=00000000 4b=00000000 4c=ffffffff"),
    (2, 41, "1= 3=00000000 4=80000000 9=00000000 a=01000000 b=01000000 e=00000000 13=00000000 15=00000000 16=01000000 17=0a000000 18=00000000 \
        19=00000000 1b=01 1c=00000000 1f=00000000 20= 26=00000000 27=00000000 28=00000000 2f=00000000 32=00000000 33=00000000 3c=00000000 \
        46=00000000 47=00000000 4b=00000000 4c=ffffffff"),
];

fn first_value(kind: u32, level: u32, name: u32) -> Option<Vec<u8>> {
    let all = OPTIONS.iter().find(|x| (x.0, x.1) == (kind, level))?.2;
    let hex = all
        .split_whitespace()
        .filter_map(|x| x.split_once('='))
        .find(|(n, _)| u32::from_str_radix(n, 16) == Ok(name))?
        .1;
    (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()).collect()
}

fn is_group(level: u32, name: u32) -> bool {
    matches!((level, name), (0 | 41, 41..=46) | (0, 15 | 16))
}

pub(super) fn options(
    w: &mut Windows,
    m: &mut Machine,
    id: u32,
    c: &Control,
    p: &mut Parts,
) -> Result<(u32, u64), Out> {
    let (what, level, name) = (p.u32()?, p.u32()?, p.u32()?);
    p.u32()?;
    let (at, len) = (p.ptr()?, p.ptr()?);
    let s = w.sock(id).unwrap();
    let (kind, family, open) = (s.kind, s.family, s.state == State::Open);
    let none =
        Ok((if kind == STREAM && matches!(level, 6 | 0xffff) { st::NOT_SUPPORTED } else { st::INVALID_PARAMETER }, 0));
    match what {
        1 => {
            let mut v = m.cpu.read_vec(at, len.min(1024) as usize)?;
            if matches!((level, name), (0 | 41, 12 | 13)) {
                return Ok((w.group(m, id, name == 12, &v), 0));
            }
            if kind != STREAM && is_group(level, name) {
                w.partial(m, "joining a group with selected senders is accepted, but their packets never arrive");
                return Ok((st::SUCCESS, 0));
            }
            let Some(old) = first_value(kind, level, name) else { return none };
            v.resize(old.len(), 0);
            if old.len() == 1 {
                v[0] = (v[0] != 0) as u8
            }
            if let Some(why) = refused(m, level, name, &v) {
                return Ok((why, 0));
            }
            Arc::make_mut(&mut w.sock_mut(id).options).insert((level, name), v);
            Ok((st::SUCCESS, 0))
        }
        2 => {
            let Some(v) = s.options.get(&(level, name)).cloned().or_else(|| first_value(kind, level, name)) else {
                return none;
            };
            c.give(m, &v)
        }
        3 => match name {
            // `SIO_ADDRESS_LIST_SORT`: there is only one route, so the order stays
            0xc800_0019 => {
                let v = m.cpu.read_vec(at, len.min(1 << 16) as usize)?;
                c.give(m, &v)
            }
            // `SIO_ADDRESS_LIST_QUERY`
            0x4800_0016 => {
                let a = address_bytes(SocketAddr::new(
                    if family == V6 { m.sys.world.me.link_local.into() } else { m.sys.world.me.ip.into() },
                    0,
                ));
                let word = |v: u64| v.to_le_bytes()[..p.ptr].to_vec();
                let b = Bytes::new().raw(&word(1)).raw(&word(c.out + p.ptr as u64 * 3)).raw(&word(a.len() as u64));
                c.give(m, &b.raw(&a).0)
            }
            // `SIO_ROUTING_INTERFACE_QUERY`
            0xc800_0014 => {
                let v = m.cpu.read_vec(at, len.min(128) as usize)?;
                let Some(to) = address(&v) else { return none };
                c.give(m, &way(m, to))
            }
            // `SIO_GET_INTERFACE_LIST`
            0x4004_747f if family == V4 => {
                let one = |b: Bytes, flags: u32, a: [[u8; 4]; 3]| {
                    a.iter().fold(b.u32(flags), |b, ip| b.raw(&address_bytes(SocketAddr::new((*ip).into(), 0))).u64(0))
                };
                let b = one(Bytes::new(), 0x13, [m.sys.world.me.ip.octets(), [255; 4], [255, 255, 255, 0]]);
                c.give(m, &one(b, 0x15, [[127, 0, 0, 1], [255; 4], [255, 0, 0, 0]]).0)
            }
            // `SIO_IDEAL_SEND_BACKLOG_QUERY`
            0x4004_747b if !open => Err(Out::St(st::INVALID_CONNECTION)),
            0x4004_747b => c.give(m, &0x1_0000u32.to_le_bytes()),
            // `SIO_KEEPALIVE_VALS`, `SIO_UDP_CONNRESET`, `SIO_UDP_NETRESET`,
            // `SIO_TCP_SET_ACK_FREQUENCY`
            0x9800_0004 | 0x9800_000c | 0x9800_000f | 0x9800_0017 => Ok((st::SUCCESS, 0)),
            // `SIO_LOOPBACK_FAST_PATH`, `SIO_TCP_INITIAL_RTO`
            0x9800_0010 => Ok((if open { st::NOT_SUPPORTED } else { st::SUCCESS }, 0)),
            0x9800_0011 => Ok((if open { st::INVALID_PARAMETER } else { st::SUCCESS }, 0)),
            // `SIO_TCP_INFO`
            0xd800_0027 if !open || kind != STREAM => Ok((st::NOT_SUPPORTED, 0)),
            0xd800_0027 => {
                let v = m.cpu.read_vec(at, len.min(4) as usize)?;
                let s = w.sock(id).unwrap();
                let inside = s.peer.is_some_and(|p| is_own(m, p.ip()));
                let count = |p: u32| m.sys.world.pipes.get(p).map_or(0, |p| p.total);
                let (mss, rtt) = if inside { (0xffd7, 0x40) } else { (1460, 24_000) };
                let b =
                    Bytes::new().u32(4).u32(mss).u64((m.now() - s.opened) / 1_000_000).u32(0).u32(rtt).u32(rtt).u32(0);
                let b = b.u32(mss * 10).u32(0xffff).u32(0xffff).u32(0xffff).u64(count(s.tx)).u64(count(s.rx)).to(0x58);
                match v[..] {
                    [0, 0, 0, 0] => c.give(m, &b.0),
                    [1, 0, 0, 0] => c.give(m, &b.to(0x88).0),
                    _ => Err(Out::St(st::INVALID_PARAMETER)),
                }
            }
            n if !matches!(n & 0xffff, 1..=0x18 | 0x64..=0x66 | 0xc8..=0xeb) => Ok((st::NOT_SUPPORTED, 0)),
            _ => {
                let v = m.cpu.read_vec(at, len.min(64) as usize)?;
                unknown(format!("unsupported socket request {name:#x} with {v:x?}"))
            }
        },
        _ => c.unknown(m, "a socket"),
    }
}
