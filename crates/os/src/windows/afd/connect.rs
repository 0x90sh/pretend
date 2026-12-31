//! Addresses and connections: binding, connecting, accepting, closing.

use super::*;

impl Windows {
    pub(super) fn bind(&mut self, m: &mut Machine, id: u32, a: SocketAddr, share: u32) -> Result<(), Out> {
        let s = self.sock(id).unwrap();
        if s.local.is_some() {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        if a.is_ipv6() != (s.family == V6) || !is_own(m, a.ip()) && !a.ip().is_multicast() {
            return Err(Out::St(st::INVALID_ADDRESS_COMPONENT));
        }
        let (kind, shared) = (s.kind, share == 1);
        let user = |w: &Windows, port: u16| {
            w.socks().any(|(o, x)| {
                let Some(l) = x.local.filter(|l| o != id && x.kind == kind && l.port() == port) else { return false };
                let takes = x.state != State::Open || x.called;
                let same = l.ip() == a.ip()
                    || l.is_ipv4() == a.is_ipv4() && l.ip().is_unspecified() == a.ip().is_unspecified();
                takes && !(shared && x.shared) && same
            })
        };
        let used = |w: &Windows, port: u16| user(w, port) || ports::taken(port, kind == STREAM);
        let port = match a.port() {
            0 => loop {
                let p = m.sys.world.net.free_port();
                if !used(self, p) {
                    break p;
                }
            },
            p if shared && user(self, p) => return Err(Out::St(st::ACCESS_DENIED)),
            p if used(self, p) => return Err(Out::St(st::ADDRESS_ALREADY_EXISTS)),
            p => p,
        };
        let s = self.sock_mut(id);
        (s.local, s.shared) = (Some(SocketAddr::new(a.ip(), port)), shared);
        Ok(())
    }

    pub(super) fn start_connect(&mut self, m: &mut Machine, id: u32, to: SocketAddr) -> Result<(), Out> {
        let s = self.sock(id).unwrap();
        if to.is_ipv6() != (s.family == V6) {
            return Err(Out::St(st::INVALID_ADDRESS_COMPONENT));
        }
        if !s.is_stream() {
            let off = to.port() == 0 && to.ip().is_unspecified();
            let s = self.sock_mut(id);
            s.peer = (!off).then_some(to);
            s.state = if off { State::Fresh } else { State::Open };
            return Ok(());
        }
        match s.state {
            State::Fresh | State::Failed(_) => {}
            State::Open => return Err(Out::St(st::CONNECTION_ACTIVE)),
            _ => return Err(Out::St(st::INVALID_PARAMETER)),
        }
        if to.port() == 0 {
            return Err(Out::St(st::INVALID_ADDRESS_COMPONENT));
        }
        if s.local.is_none() {
            let any = s.any();
            self.bind(m, id, any, 0)?
        }
        let ip = match plain(to.ip()) {
            IpAddr::V4(ip) if ip.is_unspecified() => Ipv4Addr::LOCALHOST.into(),
            IpAddr::V6(ip) if ip.is_unspecified() => Ipv6Addr::LOCALHOST.into(),
            ip => ip,
        };
        let to = SocketAddr::new(ip, to.port());
        let from = self.source(m, id, ip);
        let now = m.now();
        let there = self
            .socks()
            .find(|(_, x)| x.state == State::Listening && x.takes(to))
            .map(|(i, x)| (i, x.callers.len() <= x.backlog));
        if let Some((there, free)) = there.filter(|_| is_own(m, ip)) {
            if !free {
                m.event(What::Net { text: format!("connect to {to}: refused, too many pending connections").into() });
                self.sock_mut(id).state = State::Connecting(now + REFUSAL, st::CONNECTION_REFUSED);
                return Ok(());
            }
            m.event(What::Net { text: format!("connect to {to}: the program itself").into() });
            let conn = net::pair(m, from, to);
            self.attach(m, id, conn, 0, from, to);
            let l = self.sock_mut(there);
            l.count += 1;
            l.callers.push_back(Caller { number: l.count, conn, from, to });
            return Ok(());
        }
        let state = if ip.is_ipv6() && !is_own(m, ip) {
            m.event(What::Net { text: format!("connect to {to}: unreachable, there is no IPv6 network").into() });
            State::Connecting(now, st::NETWORK_UNREACHABLE)
        } else {
            match net::connect(m, Some(from), to) {
                Reach::Open(conn) => {
                    self.attach(m, id, conn, 0, from, to);
                    State::Connecting(now + FAR, st::SUCCESS)
                }
                Reach::Refused => State::Connecting(now + REFUSAL, st::CONNECTION_REFUSED),
                Reach::Unreachable => State::Connecting(now, st::NETWORK_UNREACHABLE),
                Reach::Ask => return unknown(net::nobody(m, to)),
            }
        };
        self.sock_mut(id).state = state;
        Ok(())
    }

    pub(super) fn source(&self, m: &Machine, id: u32, to: IpAddr) -> SocketAddr {
        let local = self.sock(id).unwrap().local.unwrap();
        let own = if is_own(m, to) { to } else { m.sys.world.me.ip.into() };
        SocketAddr::new(if local.ip().is_unspecified() { own } else { plain(local.ip()) }, local.port())
    }

    pub(super) fn attach(
        &mut self,
        m: &mut Machine,
        id: u32,
        conn: u32,
        side: usize,
        own: SocketAddr,
        other: SocketAddr,
    ) {
        let w = &mut m.sys.world;
        let pipes = w.net.conns.get(conn).unwrap().pipes;
        if let Some(p) = w.pipes.get_mut(pipes[side]) {
            p.cap = ROOM
        }
        let opened = m.now();
        let s = self.sock_mut(id);
        (s.conn, s.rx, s.tx, s.state, s.opened, s.called) =
            (conn, pipes[side], pipes[1 - side], State::Open, opened, side == 0);
        (s.local, s.peer) = (Some(s.dressed(own)), Some(s.dressed(other)));
    }

    pub(super) fn take_caller(&mut self, m: &mut Machine, into: u32, c: Caller) -> Result<(), Out> {
        let s = self.sock(into).ok_or(Out::St(st::INVALID_HANDLE))?;
        if s.state != State::Fresh || !s.is_stream() {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        let side = if m.sys.world.net.conns.get(c.conn).is_some_and(|c| c.outside) { 0 } else { 1 };
        self.attach(m, into, c.conn, side, c.to, c.from);
        self.sock_mut(into).called = false;
        Ok(())
    }

    pub(crate) fn listening(&self) -> Vec<u16> {
        self.socks().filter(|(_, x)| x.state == State::Listening).filter_map(|(_, x)| Some(x.local?.port())).collect()
    }

    pub(crate) fn called(
        &mut self,
        m: &mut Machine,
        conn: u32,
        from: SocketAddr,
        to: SocketAddr,
    ) -> Result<(), String> {
        let Some(there) = self.socks().find(|(_, x)| x.state == State::Listening && x.takes(to)).map(|x| x.0) else {
            return Err(net::no_listener(to.port(), self.listening()));
        };
        let l = self.sock_mut(there);
        l.count += 1;
        l.callers.push_back(Caller { number: l.count, conn, from, to });
        m.yield_now();
        Ok(())
    }

    pub(super) fn hang_up(&mut self, m: &mut Machine, conn: u32, rx: u32, tx: u32, broken: bool) {
        let w = &mut m.sys.world;
        let left = w.pipes.get(rx).is_some_and(|p| !p.is_empty());
        if let Some(p) = w.pipes.get_mut(rx) {
            p.readers = 0
        }
        if let Some(p) = w.pipes.get_mut(tx) {
            p.writers = 0
        }
        let alone = w.pipes.get(tx).is_none_or(|p| p.readers == 0);
        if alone || w.net.conns.get(conn).is_none_or(|c| c.outside) {
            net::left(m, conn);
            m.sys.world.pipes.remove(rx);
            m.sys.world.pipes.remove(tx);
        } else if left || broken {
            let other = self.socks().find(|(_, x)| x.state == State::Open && x.conn == conn && x.rx == tx).map(|x| x.0);
            if let Some(o) = other {
                self.sock_mut(o).reset = true
            }
        }
    }
}
