//! Requests that may have to wait: receiving, sending, connecting, accepting, polling.

use super::*;

impl Windows {
    fn receive(
        &mut self,
        m: &mut Machine,
        id: u32,
        to: &Rooms,
        flags: u32,
        from: u64,
        from_len: u64,
    ) -> Result<Option<(u32, u64)>, Out> {
        const PEEK: u32 = 0x80;
        const ALL: u32 = 0x4000;
        let (peek, room) = (flags & PEEK != 0, to.iter().map(|x| x.1).sum::<u64>());
        self.untell(id, RECEIVE);
        let s = self.sock(id).ok_or(Out::St(st::FILE_CLOSED))?;
        if s.shut[0] {
            return Ok(Some((st::PIPE_DISCONNECTED, 0)));
        }
        if !s.is_stream() {
            let Some(p) = s.packets.front().cloned() else { return Ok(None) };
            if !peek {
                self.sock_mut(id).packets.pop_front();
            }
            if p.status != st::SUCCESS {
                return Ok(Some((p.status, 0)));
            }
            let n = room.min(p.data.len() as u64);
            fill(m, to, &p.data[..n as usize], |at| Place::Stream(1 << 31 | id, at))?;
            if from != 0 && from_len != 0 {
                let a = address_bytes(p.from);
                let k = m.cpu.read_u32(from_len)? as usize;
                m.cpu.write(from, &a[..a.len().min(k)])?;
                m.cpu.write_u32(from_len, a.len() as u32)?;
            }
            return Ok(Some((if n < p.data.len() as u64 { st::BUFFER_OVERFLOW } else { st::SUCCESS }, n)));
        }
        if s.state != State::Open {
            return Ok(Some((st::INVALID_CONNECTION, 0)));
        }
        if s.reset {
            return Ok(Some((st::CONNECTION_RESET, 0)));
        }
        let rx = s.rx;
        let Some(p) = m.sys.world.pipes.get_mut(rx) else { return Ok(Some((st::SUCCESS, 0))) };
        let (there, over, pos) = (p.len() as u64, p.writers == 0, p.pos());
        if !over && (there == 0 || flags & ALL != 0 && there < room.min(ROOM as u64)) {
            return Ok(None);
        }
        let n = there.min(room) as usize;
        let data = if peek { p.peek(n) } else { p.pull(n) };
        fill(m, to, &data, |at| Place::Stream(rx, pos + at))?;
        Ok(Some((st::SUCCESS, n as u64)))
    }

    pub(super) fn send(&mut self, m: &mut Machine, id: u32, data: &Arc<Vec<u8>>) -> Result<Option<(u32, u64)>, Out> {
        let s = self.sock(id).ok_or(Out::St(st::FILE_CLOSED))?;
        let n = data.len() as u64;
        if s.shut[1] {
            return Ok(Some((st::PIPE_DISCONNECTED, 0)));
        }
        if !s.is_stream() {
            let Some(to) = s.peer else { return Ok(Some((st::INVALID_CONNECTION, 0))) };
            let status = self.packet(m, id, data.to_vec(), to)?;
            return Ok(Some((status, if status == st::SUCCESS { n } else { 0 })));
        }
        if s.state != State::Open {
            return Ok(Some((st::INVALID_CONNECTION, 0)));
        }
        if s.reset {
            return Ok(Some((st::CONNECTION_RESET, 0)));
        }
        let (conn, tx) = (s.conn, s.tx);
        let Some(p) = m.sys.world.pipes.get_mut(tx).filter(|p| p.readers > 0) else {
            self.sock_mut(id).reset = true;
            return Ok(Some((st::SUCCESS, n)));
        };
        if p.room() == 0 && n > 0 {
            return Ok(None);
        }
        if self.keep(m, data.len()).is_err() {
            return Ok(Some((st::INSUFFICIENT_RESOURCES, 0)));
        }
        let p = m.sys.world.pipes.get_mut(tx).unwrap();
        if data.len() < 1 << 16 {
            p.push(data)
        } else {
            p.push_all(data.clone())
        }
        net::sent(m, conn);
        m.yield_now();
        Ok(Some((st::SUCCESS, n)))
    }
}

fn fill(m: &mut Machine, to: &Rooms, data: &[u8], place: impl Fn(u64) -> Place) -> Result<(), Out> {
    let mut at = 0;
    for (p, n) in to.iter() {
        let k = (*n as usize).min(data.len() - at);
        if k > 0 {
            m.cpu.write(*p, &data[at..at + k])?;
            m.flow(*p, k as u64, true, place(at as u64));
            at += k
        }
    }
    Ok(())
}

pub fn step(w: &mut Windows, m: &mut Machine, r: &Req, o: &Op) -> Result<Step, Out> {
    let id = r.file;
    let changes = sync::Cond::Socks(w.socks_changed);
    let not = |on: &str| Ok(Step::Not(changes.clone(), on.into()));
    let who = |w: &Windows| w.sock(id).and_then(|s| s.peer).map_or("a socket".into(), |a| a.to_string());
    match o {
        Op::Connect(s, data, _) => {
            match w.sock(*s).map(|x| x.state) {
                None => return Ok(Step::Done(st::CANCELLED, 0)),
                Some(State::Connecting(t, _)) if t > m.now() => return not("a reply to a connection request"),
                Some(State::Connecting(_, st::SUCCESS)) => w.sock_mut(*s).state = State::Open,
                Some(State::Connecting(_, e)) => {
                    w.sock_mut(*s).state = State::Failed(e);
                    return Ok(Step::Done(e, 0));
                }
                Some(State::Failed(e)) => return Ok(Step::Done(e, 0)),
                Some(_) => {}
            }
            if data.is_empty() {
                return Ok(Step::Done(st::SUCCESS, 0));
            }
            match w.send(m, *s, data)? {
                Some((s, n)) => Ok(Step::Done(s, n)),
                None => not("room to send"),
            }
        }
        Op::Listen(to) => {
            let s = w.sock_mut(id);
            if s.state != State::Listening {
                return Ok(Step::Done(st::INVALID_PARAMETER, 0));
            }
            s.told &= !ACCEPT;
            let Some(c) = s.callers.pop_front() else { return not("an incoming connection") };
            s.offered.push(c);
            let b = Bytes::new().u32(c.number).raw(&address_bytes(s.dressed(c.from)));
            m.cpu.write(*to, &b.0)?;
            Ok(Step::Done(st::SUCCESS, b.0.len() as u64))
        }
        Op::Accept(into, to, len, rooms, new) => {
            if w.sock(*into).is_none_or(|x| x.state != State::Open) {
                w.untell(id, ACCEPT);
                if w.sock(id).unwrap().state != State::Listening {
                    return Ok(Step::Done(st::INVALID_PARAMETER, 0));
                }
                let Some(c) = w.sock_mut(id).callers.pop_front() else { return not("an incoming connection") };
                w.take_caller(m, *into, c)?;
            }
            let mut n = 0;
            if *len > 0 {
                match w.receive(m, *into, &Arc::new(vec![(*to, *len)]), 0, 0, 0)? {
                    Some((st::SUCCESS, k)) => n = k,
                    Some((e, _)) => return Ok(Step::Done(e, 0)),
                    None => return not("the first data from a client"),
                }
            }
            let s = w.sock(*into).unwrap();
            let mut at = to + len;
            for (i, (a, room)) in [s.local, s.peer].into_iter().zip(rooms).enumerate() {
                let a = address_bytes(a.unwrap());
                let b = match new {
                    true => Bytes::new().raw(&a).to(*room as usize - 2).u16(a.len() as u16),
                    false => Bytes::new().to(4 - 4 * i).u32(1).u16(a.len() as u16 - 2).raw(&a),
                };
                m.cpu.write(at, &b.0)?;
                at += room
            }
            Ok(Step::Done(st::SUCCESS, n))
        }
        Op::Receive(to, flags, from, from_len) => match w.receive(m, id, to, *flags, *from, *from_len)? {
            Some((s, n)) => Ok(Step::Done(s, n)),
            None => not(&format!("data from {}", who(w))),
        },
        Op::Send(data) => match w.send(m, id, data)? {
            Some((s, n)) => Ok(Step::Done(s, n)),
            None => not(&format!("room to send to {}", who(w))),
        },
        Op::End(again) => {
            let s = w.sock(id).unwrap();
            let (conn, rx, tx) = (s.conn, s.rx, s.tx);
            if !s.reset && m.sys.world.pipes.get(rx).is_some_and(|p| p.writers > 0) {
                return not("the other side to close the connection");
            }
            if *again {
                w.hang_up(m, conn, rx, tx, false);
                let s = w.sock_mut(id);
                (s.state, s.peer, s.shut, s.reset) = (State::Fresh, None, [false; 2], false)
            }
            Ok(Step::Done(st::SUCCESS, 0))
        }
        Op::Poll(until, list, to, ptr) => {
            let hit = |(h, s, mask): &(u64, u32, u32)| {
                let level = w.level(m, *s) & (mask | LOCAL_CLOSE);
                let status = match w.sock(*s).map(|x| x.state) {
                    Some(State::Failed(e)) => e,
                    _ => st::SUCCESS,
                };
                (level != 0).then_some((*h, level, status))
            };
            let hit: Vec<_> = list.iter().filter_map(hit).collect();
            if hit.is_empty() && until.is_none_or(|u| u > m.now()) {
                return not("a socket");
            }
            m.cpu.write_u32(to + 8, hit.len() as u32)?;
            let b = hit
                .iter()
                .fold(Bytes::new(), |b, (h, bits, status)| b.raw(&h.to_le_bytes()[..*ptr]).u32(*bits).u32(*status));
            m.cpu.write(to + 16, &b.0)?;
            let status = if hit.is_empty() && *until != Some(0) { st::TIMEOUT } else { st::SUCCESS };
            Ok(Step::Done(status, 16 + b.0.len() as u64))
        }
    }
}

pub fn read(w: &mut Windows, m: &mut Machine, r: Req, buf: u64, len: u64) -> R {
    act(w, m, r, Op::Receive(Arc::new(vec![(buf, len)]), 0, 0, 0), true)
}

pub fn write(w: &mut Windows, m: &mut Machine, r: Req, b: Vec<u8>) -> R {
    act(w, m, r, Op::Send(Arc::new(b)), true)
}

pub(super) fn act(w: &mut Windows, m: &mut Machine, r: Req, op: Op, patient: bool) -> R {
    let id = r.file;
    let x = if patient || w.sock(id).is_some_and(|s| !s.nonblocking) {
        w.request(m, r, FileOp::Sock(op))
    } else {
        step(w, m, &r, &op).map(|x| {
            let (s, n) = match x {
                Step::Done(s, n) => (s, n),
                Step::Not(..) => {
                    if matches!(op, Op::Send(_)) {
                        w.untell(id, SEND)
                    }
                    (st::DEVICE_NOT_READY, 0)
                }
            };
            let (pid, tid) = (m.pid(), m.tid());
            w.end_io(m, &r, pid, tid, s, n, false);
            s
        })
    };
    if !matches!(x, Err(Out::Wait(_) | Out::Unknown(_))) {
        w.stir(m)
    }
    w.sock_due = w.next_sock(m.now()).unwrap_or(u64::MAX);
    x
}
