//! Datagrams and multicast groups.

use super::*;

impl Windows {
    fn deliver(&mut self, m: &mut Machine, id: u32, p: Packet) {
        if self.keep(m, p.data.len() + 100).is_err() {
            return;
        }
        let s = self.sock_mut(id);
        let there: usize = s.packets.iter().map(|p| p.data.len() + 1).sum();
        if there + p.data.len() <= PACKET_ROOM || there == 0 {
            s.packets.push_back(p)
        }
    }

    pub(super) fn packet(&mut self, m: &mut Machine, id: u32, data: Vec<u8>, to: SocketAddr) -> R {
        if data.len() > 65_507 {
            return Ok(st::INVALID_BUFFER_SIZE);
        }
        let s = self.sock(id).unwrap();
        if s.local.is_none() {
            let any = s.any();
            self.bind(m, id, any, 0)?
        }
        let ip = plain(to.ip());
        let clear = SocketAddr::new(ip, to.port());
        let to_all = matches!(ip, IpAddr::V4(v) if v.is_broadcast());
        if to_all && self.sock(id).unwrap().options.get(&(0xffff, 0x20)).is_none_or(|v| v.iter().all(|x| *x == 0)) {
            return Ok(st::ACCESS_DENIED);
        }
        let from = self.source(m, id, ip);
        let here = ip.is_multicast() && self.to_group(m, from, clear, &data);
        if is_own(m, ip) {
            if !self.arrives(m, from, clear, data) {
                self.nobody_there(m, id, to)
            }
            return Ok(st::SUCCESS);
        }
        if ip.is_ipv6() {
            return Ok(if here { st::SUCCESS } else { st::NETWORK_UNREACHABLE });
        }
        let answers = match net::datagram(m, from, clear, &data) {
            Ok(x) => x,
            Err(Reach::Refused) => {
                self.nobody_there(m, id, to);
                return Ok(st::SUCCESS);
            }
            Err(Reach::Ask) => return unknown(net::nobody(m, clear)),
            Err(_) => return Ok(if here { st::SUCCESS } else { st::NETWORK_UNREACHABLE }),
        };
        for a in answers {
            self.deliver(m, id, Packet { data: Arc::new(a), from: to, status: st::SUCCESS })
        }
        Ok(st::SUCCESS)
    }

    pub(crate) fn arrives(&mut self, m: &mut Machine, from: SocketAddr, to: SocketAddr, data: Vec<u8>) -> bool {
        let fits = |x: &Sock| x.peer.is_none_or(|p| plain(p.ip()) == from.ip() && p.port() == from.port());
        let there = self
            .socks()
            .filter(|(_, x)| !x.is_stream() && x.takes(to) && fits(x))
            .max_by_key(|(_, x)| x.peer.is_some())
            .map(|x| x.0);
        let Some(t) = there else { return false };
        let from = self.sock(t).unwrap().dressed(from);
        self.deliver(m, t, Packet { data: Arc::new(data), from, status: st::SUCCESS });
        true
    }

    fn to_group(&mut self, m: &mut Machine, from: SocketAddr, to: SocketAddr, data: &[u8]) -> bool {
        let group = match to.ip() {
            IpAddr::V4(ip) => ip.octets().to_vec(),
            IpAddr::V6(ip) => ip.octets().to_vec(),
        };
        let member =
            |x: &Sock| x.local.is_some_and(|l| l.port() == to.port()) && x.groups.iter().any(|g| g.starts_with(&group));
        let all: Vec<u32> = self.socks().filter(|(_, x)| member(x)).map(|x| x.0).collect();
        for id in &all {
            let from = self.sock(*id).unwrap().dressed(from);
            self.deliver(m, *id, Packet { data: Arc::new(data.to_vec()), from, status: st::SUCCESS })
        }
        !all.is_empty()
    }

    pub(super) fn group(&mut self, m: &mut Machine, id: u32, join: bool, b: &[u8]) -> u32 {
        let s = self.sock(id).unwrap();
        if s.is_stream() {
            return st::INVALID_PARAMETER;
        }
        let six = s.family == V6;
        let len = if six { 20 } else { 8 };
        if b.len() < len {
            return st::BUFFER_TOO_SMALL;
        }
        let four = |at: usize| Ipv4Addr::new(b[at], b[at + 1], b[at + 2], b[at + 3]);
        let (ip, card): (IpAddr, bool) = if six {
            (Ipv6Addr::from(<[u8; 16]>::try_from(&b[..16]).unwrap()).into(), b[17..20] == [0; 3])
        } else {
            (four(0).into(), b[4] == 0 || is_own(m, four(4).into()))
        };
        if !ip.is_multicast() || !card {
            return st::INVALID_ADDRESS_COMPONENT;
        }
        let s = self.sock_mut(id);
        match join {
            true if !s.groups.insert(b[..len].to_vec()) => st::INVALID_PARAMETER,
            false if !s.groups.remove(&b[..len]) => st::INVALID_ADDRESS_COMPONENT,
            _ => {
                m.event(What::Net { text: format!("{} the group {ip}", if join { "joins" } else { "leaves" }).into() });
                st::SUCCESS
            }
        }
    }

    fn nobody_there(&mut self, m: &mut Machine, id: u32, to: SocketAddr) {
        self.deliver(m, id, Packet { data: Arc::default(), from: to, status: st::PORT_UNREACHABLE })
    }
}

pub(super) fn send_packet(w: &mut Windows, m: &mut Machine, r: &Req, data: Vec<u8>, to: SocketAddr) -> R {
    let (pid, tid, n) = (m.pid(), m.tid(), data.len() as u64);
    let (s, late) = (w.packet(m, r.file, data, to)?, r.apc > 1);
    w.end_io(m, r, pid, tid, s, if s == st::SUCCESS { n } else { 0 }, late && s == st::SUCCESS);
    w.stir(m);
    Ok(if late && s == st::SUCCESS { st::PENDING } else { s })
}
