//! Control requests to the AFD device and the layout of their arguments.

use super::options::{options, way};
use super::packets::send_packet;
use super::steps::act;
use super::*;

const MOST_SENT: u64 = 1 << 28;

pub(super) struct Parts<'a> {
    pub(super) b: &'a [u8],
    pub(super) at: usize,
    pub(super) ptr: usize,
}

impl Parts<'_> {
    pub(super) fn u32(&mut self) -> Result<u32, Out> {
        self.take(4).map(|x| x as u32)
    }

    pub(super) fn ptr(&mut self) -> Result<u64, Out> {
        self.take(self.ptr)
    }

    pub(super) fn take(&mut self, n: usize) -> Result<u64, Out> {
        self.at = self.at.next_multiple_of(n);
        let b = self.b.get(self.at..self.at + n).ok_or(Out::St(st::INVALID_PARAMETER))?;
        self.at += n;
        Ok(b.iter().rev().fold(0, |v, x| v << 8 | *x as u64))
    }

    pub(super) fn address(&self) -> Result<SocketAddr, Out> {
        self.b.get(self.at..).and_then(address).ok_or(Out::St(st::INVALID_ADDRESS_COMPONENT))
    }
}

fn rooms(m: &mut Machine, p: &mut Parts, write: bool) -> Result<Rooms, Out> {
    let (at, n) = (p.ptr()?, p.u32()?);
    if at == 0 || n == 0 || n > 1024 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let b = m.cpu.read_vec(at, n as usize * p.ptr * 2)?;
    let mut q = Parts { b: &b, at: 0, ptr: p.ptr };
    let mut all = vec![];
    for _ in 0..n {
        let (len, at) = (q.u32()? as u64, q.ptr()?);
        if len > 1 << 30 {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        if write {
            m.cpu.probe_write(at, len as usize)?
        }
        all.push((at, len))
    }
    Ok(Arc::new(all))
}

fn append(m: &mut Machine, v: &mut Vec<u8>, at: u64, n: usize) -> Result<(), Out> {
    if n > 0 {
        let from = v.len();
        v.resize(from + n, 0);
        m.cpu.read(at, &mut v[from..])?
    }
    Ok(())
}

/// Collects the data of a send. The size is charged first, because all buffers can name the same memory.
fn gather(w: &Windows, m: &mut Machine, id: u32, tx: Option<u32>, from: &Rooms) -> Result<Vec<u8>, Out> {
    let len = from.iter().map(|x| x.1).sum::<u64>();
    if len > MOST_SENT {
        return Err(Out::St(st::INSUFFICIENT_RESOURCES));
    }
    w.keep(m, len as usize)?;
    let mut v = Vec::with_capacity(len as usize);
    let pos = tx.and_then(|t| m.sys.world.pipes.get(t)).map_or(0, |p| p.total);
    for (at, n) in from.iter() {
        let to = pos + v.len() as u64;
        append(m, &mut v, *at, *n as usize)?;
        m.flow(*at, *n, false, Place::Stream(tx.unwrap_or(1 << 31 | id), to))
    }
    Ok(v)
}

fn transmitted(w: &Windows, m: &mut Machine, overlapped: bool, p: &mut Parts) -> Result<Vec<u8>, Out> {
    let (from, len) = (p.take(8)?, p.take(8)?);
    p.u32()?;
    let h = p.ptr()?;
    let (head, head_len) = (p.ptr()?, p.u32()? as u64);
    let (tail, tail_len) = (p.ptr()?, p.u32()? as u64);
    let [head_len, tail_len] = [head_len, tail_len].map(|n| n.min(MOST_SENT) as usize);
    let mut file = None;
    if h != 0 {
        let f = w.file(m, h, 1)?.1;
        let (node, from) = (f.node().ok_or(Out::St(st::INVALID_PARAMETER))?, if overlapped { from } else { f.pos });
        let there = m.sys.world.files.get(node).and_then(|n| n.data()).map_or(0, |d| d.len()).saturating_sub(from);
        file = Some((node, from, if len == 0 { there } else { there.min(len) }.min(MOST_SENT) as usize))
    }
    let all = head_len + file.map_or(0, |f| f.2) + tail_len;
    w.keep(m, all)?;
    let mut data = Vec::with_capacity(all);
    append(m, &mut data, head, head_len)?;
    if let Some((node, from, size)) = file {
        let at = data.len();
        data.resize(at + size, 0);
        let n = m.file_read(node, from, &mut data[at..]);
        data.truncate(at + n)
    }
    append(m, &mut data, tail, tail_len)?;
    Ok(data)
}

pub fn control(w: &mut Windows, m: &mut Machine, r: Req, c: &Control) -> R {
    let id = r.file;
    if c.code >> 12 != 0x12 {
        return Err(Out::St(st::INVALID_DEVICE_REQUEST));
    }
    let op = (c.code & 0xfff) >> 2;
    let b = if op == 0x22 { vec![] } else { c.read(m)? };
    let ptr = if w.proc(m).bits == 32 { 4 } else { 8 };
    let mut p = Parts { b: &b, at: 0, ptr };
    let s = w.sock(id).unwrap().clone();
    let bad = Err(Out::St(st::INVALID_PARAMETER));
    if s.helper && op != 1 && op != 9 {
        return bad;
    }
    let patient = |flags: u32| flags & 2 != 0;
    let again = w.again.is_some();
    let answer: (u32, u64) = match op {
        // `AFD_BIND`
        0 => {
            let share = p.u32()?;
            let a = p.address()?;
            w.bind(m, id, a, share)?;
            let a = address_bytes(w.sock(id).unwrap().local.unwrap());
            let n = a.len().min(c.out_len as usize);
            m.cpu.write(c.out, &a[..n])?;
            (st::SUCCESS, n as u64)
        }
        // `AFD_CONNECT`
        1 => {
            p.ptr()?;
            p.ptr()?;
            let other = p.ptr()?;
            let to = p.address()?;
            let sock = if s.helper { w.sock_at(m, other)? } else { id };
            if !again {
                w.start_connect(m, sock, to)?
            }
            return act(w, m, r, Op::Connect(sock, Arc::default(), false), true);
        }
        // `AFD_SUPER_CONNECT`: flag, number of addresses, length of the first, address
        0x31 => {
            p.at = 10;
            let to = p.address()?;
            if s.local.is_none() {
                return bad;
            }
            let data = m.cpu.read_vec(c.out, c.out_len.min(1 << 24) as usize)?;
            if !again {
                w.start_connect(m, id, to)?
            }
            return act(w, m, r, Op::Connect(id, Arc::new(data), true), true);
        }
        // `AFD_START_LISTEN`
        2 => {
            p.u32()?;
            let backlog = p.u32()?;
            let Some(l) = s.local.filter(|_| s.is_stream() && matches!(s.state, State::Fresh | State::Listening))
            else {
                return bad;
            };
            if s.state == State::Fresh {
                m.event(What::Net { text: format!("listens on {l}").into() })
            }
            let s = w.sock_mut(id);
            (s.state, s.backlog) = (State::Listening, backlog.clamp(1, 200) as usize);
            (st::SUCCESS, 0)
        }
        // `AFD_WAIT_FOR_LISTEN`
        3 => {
            let need = if s.family == V6 { 32 } else { 20 };
            if c.out_len < need {
                return Err(Out::St(st::BUFFER_TOO_SMALL));
            }
            m.cpu.probe_write(c.out, need as usize)?;
            return act(w, m, r, Op::Listen(c.out), false);
        }
        // `AFD_ACCEPT`
        4 => {
            p.u32()?;
            let (number, h) = (p.u32()?, p.ptr()?);
            let into = w.sock_at(m, h)?;
            let Some(i) = s.offered.iter().position(|x| x.number == number) else { return bad };
            w.take_caller(m, into, s.offered[i])?;
            w.sock_mut(id).offered.remove(i);
            (st::SUCCESS, 0)
        }
        // `AFD_SUPER_ACCEPT`, with addresses and the first data
        0x20 => {
            p.u32()?;
            let h = p.ptr()?;
            let (len, local, remote) = (p.u32()? as u64, p.u32()? as u64, p.u32()? as u64);
            let into = w.sock_at(m, h)?;
            let need = if s.family == V6 { 38 } else { 26 };
            if s.state != State::Listening
                || into == id
                || local < need
                || remote < need
                || len + local + remote > c.out_len
            {
                return bad;
            }
            m.cpu.probe_write(c.out, (len + local + remote) as usize)?;
            return act(w, m, r, Op::Accept(into, c.out, len, [local, remote], b[1] != 0), true);
        }
        // `AFD_RECEIVE`, `AFD_RECEIVE_DATAGRAM`
        5 | 6 => {
            let quick = s.nonblocking && p.b.get(ptr + 4).is_some_and(|b| !patient(*b as u32));
            let to = rooms(m, &mut p, !quick)?;
            let (how, flags) = (p.u32()?, p.u32()?);
            let (from, len) = if op == 6 { (p.ptr()?, p.ptr()?) } else { (0, 0) };
            return act(w, m, r, Op::Receive(to, flags, from, len), patient(how));
        }
        // `AFD_SEND`
        7 => {
            let from = rooms(m, &mut p, false)?;
            let how = p.u32()?;
            let data = gather(w, m, id, s.is_stream().then_some(s.tx), &from)?;
            if let Some(to) = s.peer.filter(|_| !s.is_stream()) {
                return send_packet(w, m, &r, data, to);
            }
            return act(w, m, r, Op::Send(Arc::new(data)), patient(how));
        }
        // `AFD_SEND_DATAGRAM`
        8 => {
            let from = rooms(m, &mut p, false)?;
            p.at = if ptr == 8 { 0x58 } else { 0x30 };
            let (len, at) = (p.u32()?, p.ptr()?);
            let to = m.cpu.read_vec(at, len.min(128) as usize)?;
            let to = address(&to)
                .filter(|a| a.is_ipv6() == (s.family == V6))
                .ok_or(Out::St(st::INVALID_ADDRESS_COMPONENT))?;
            let data = gather(w, m, id, None, &from)?;
            return send_packet(w, m, &r, data, to);
        }
        // `AFD_POLL`
        9 => {
            let (time, n) = (p.take(8)? as i64, p.u32()?);
            p.u32()?;
            if n > 4096 || (c.out_len as usize) < 16 + n as usize * (ptr + 8) {
                return bad;
            }
            let mut list = vec![];
            for _ in 0..n {
                let (h, mask) = (p.ptr()?, p.u32()?);
                p.u32()?;
                list.push((h, w.sock_at(m, h)?, mask))
            }
            m.cpu.write(c.out, &b[..16])?;
            let until = match time {
                0 => Some(0),
                i64::MAX => None,
                t => due(m, t),
            };
            return act(w, m, r, Op::Poll(until, Arc::new(list), c.out, ptr), true);
        }
        // `AFD_PARTIAL_DISCONNECT`: 1 send, 2 receive, 4 and 8 the same with a reset
        0xa => {
            let how = p.u32()?;
            let open = s.state == State::Open && s.is_stream();
            if s.is_stream() && !open {
                return Err(Out::St(st::INVALID_CONNECTION));
            }
            let x = w.sock_mut(id);
            x.shut = [x.shut[0] || how & 10 != 0, x.shut[1] || how & 5 != 0];
            if open && how & 4 != 0 {
                w.hang_up(m, s.conn, s.rx, s.tx, true)
            } else if open && how & 1 != 0 {
                if let Some(p) = m.sys.world.pipes.get_mut(s.tx) {
                    p.writers = 0
                }
            }
            (st::SUCCESS, 0)
        }
        // `AFD_SUPER_DISCONNECT`
        0x32 => {
            let how = p.u32()?;
            if s.state != State::Open {
                return Err(Out::St(st::INVALID_CONNECTION));
            }
            w.sock_mut(id).shut[1] = true;
            if let Some(p) = m.sys.world.pipes.get_mut(s.tx) {
                p.writers = 0
            }
            return act(w, m, r, Op::End(how & 2 != 0), true);
        }
        // `AFD_TRANSMIT_FILE`
        0x1f => {
            let data = transmitted(w, m, r.context != 0, &mut p)?;
            return act(w, m, r, Op::Send(Arc::new(data)), true);
        }
        // `AFD_GET_ADDRESS`, `AFD_GET_REMOTE_ADDRESS`
        0xb => c.give(m, &address_bytes(s.local.ok_or(Out::St(st::INVALID_PARAMETER))?))?,
        0xf => c.give(m, &address_bytes(s.peer.ok_or(Out::St(st::INVALID_CONNECTION))?))?,
        // `AFD_QUERY_RECEIVE_INFO`
        0xc => {
            let n = match s.is_stream() {
                true => m.sys.world.pipes.get(s.rx).filter(|_| s.state == State::Open).map_or(0, |p| p.len()),
                false => s.packets.iter().map(|p| p.data.len()).sum(),
            };
            c.give(m, &Bytes::new().u32(n as u32).u32(0).0)?
        }
        // `AFD_QUERY_HANDLES`: the transport below has no handles here
        0xd => c.give(m, &[0xff; 16][..ptr * 2])?,
        // `AFD_SET_INFORMATION`
        0xe => {
            let kind = p.u32()?;
            let v = p.take(8)?;
            let s = w.sock_mut(id);
            match kind {
                1 => {}
                2 => s.nonblocking = v as u8 != 0,
                6 | 7 => s.windows[kind as usize - 6] = Some(v as u32),
                9..=12 => {}
                _ => return c.unknown(m, "a socket"),
            }
            (st::SUCCESS, 0)
        }
        // `AFD_GET_INFORMATION`
        0x1e => {
            let v = match p.u32()? {
                3 | 5 if s.is_stream() => u32::MAX as u64,
                3 | 5 => 65_507,
                4 => 0,
                k @ (6 | 7) => s.windows[k as usize - 6].unwrap_or(65_536) as u64,
                8 if s.state == State::Open => (m.now() - s.opened) / 1_000_000_000,
                8 => u32::MAX as u64,
                _ => return c.unknown(m, "a socket"),
            };
            c.give(m, &Bytes::new().raw(&b[..4]).to(8).u64(v).0)?
        }
        // `AFD_GET_CONTEXT`, `AFD_SET_CONTEXT`
        0x10 => {
            let n = s.context.len().min(c.out_len as usize);
            m.cpu.write(c.out, &s.context[..n])?;
            (if n < s.context.len() { st::BUFFER_OVERFLOW } else { st::SUCCESS }, s.context.len() as u64)
        }
        0x11 if b.len() <= 4096 => {
            w.keep(m, b.len())?;
            w.sock_mut(id).context = Arc::new(b.clone());
            (st::SUCCESS, 0)
        }
        // `AFD_EVENT_SELECT`
        0x21 => {
            let (h, mask) = (p.ptr()?, p.u32()?);
            let event = if h == 0 || mask == 0 { 0 } else { w.need(m, h, "Event", 2)? };
            if event != 0 {
                kind_of!(w, event, Ob::Event { .. } => ())?;
                w.hold(event)
            }
            let s = w.sock_mut(id);
            (s.wanted, s.news, s.told) = (mask, 0, 0);
            let old = std::mem::replace(&mut s.event, event);
            w.unref(m, old);
            (st::SUCCESS, 0)
        }
        // `AFD_ENUM_NETWORK_EVENTS`: the input is the event object to reset, not a buffer
        0x22 => {
            if c.input != 0 {
                let e = w.need(m, c.input, "Event", 2)?;
                *kind_mut!(w, e, Ob::Event { set, .. } => set)? = false
            }
            let mut out = Bytes::new().u32(s.news).to(0x38);
            if let State::Failed(e) = s.state {
                [6, 8].iter().for_each(|i| out.put32(4 + i * 4, e))
            }
            if s.reset {
                out.put32(4 + 4 * 4, st::CONNECTION_RESET)
            }
            w.sock_mut(id).news = 0;
            c.give(m, &out.0)?
        }
        // changes of routes and addresses never happen
        0x2b | 0x2d => {
            p.ptr()?;
            p.ptr()?;
            let (_, _, flags) = (p.u32()?, p.u32()?, p.u32()?);
            return if s.nonblocking && !patient(flags) {
                Err(Out::St(st::DEVICE_NOT_READY))
            } else {
                w.request(m, r, FileOp::Never)
            };
        }
        // `AFD_ROUTING_INTERFACE_QUERY`
        0x2a => {
            p.u32()?;
            let to = b.get(6..).and_then(address).ok_or(Out::St(st::INVALID_ADDRESS_COMPONENT))?;
            c.give(m, &way(m, to))?
        }
        // `AFD_ADDRESS_LIST_QUERY`: entries that fit are written even on failure
        0x2c => {
            let family = b.first_chunk().map(|f| u16::from_le_bytes(*f)).ok_or(Out::St(st::INVALID_PARAMETER))?;
            let mut a = match family {
                V4 => vec![address_bytes(SocketAddr::new(m.sys.world.me.ip.into(), 0))],
                V6 => vec![address_bytes(SocketAddr::new(m.sys.world.me.link_local.into(), 0))],
                _ => vec![],
            };
            if let Some(scope) = a.first_mut().and_then(|a| a.get_mut(24..)) {
                scope.copy_from_slice(&nsi::ETHERNET.index.to_le_bytes())
            }
            if c.out_len < 4 {
                return Err(Out::St(st::INVALID_PARAMETER));
            }
            let all = a.iter().fold(Bytes::new().u32(a.len() as u32), |b, a| b.u16(a.len() as u16 - 2).raw(a)).0;
            let fits = all.len() as u64 <= c.out_len;
            m.cpu.write(c.out, if fits { &all } else { &all[..4] })?;
            (if fits { st::SUCCESS } else { st::BUFFER_OVERFLOW }, all.len() as u64)
        }
        // `AFD_TRANSPORT_IOCTL`. `SIO_IDEAL_SEND_BACKLOG_CHANGE` never completes
        0x2f if b.get(8..12) == Some(&[0x7a, 0x74, 0, 0x20]) => return w.request(m, r, FileOp::Never),
        0x2f => options(w, m, id, c, &mut p)?,
        _ => return c.unknown(m, "a socket"),
    };
    let (pid, tid) = (m.pid(), m.tid());
    w.end_io(m, &r, pid, tid, answer.0, answer.1, false);
    w.stir(m);
    Ok(answer.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::Os;
    use crate::vfs::{Data, Kind, Node};
    use crate::world::World;
    use pretend_core::mem::{self, Mem};

    const AT: u64 = 0x10000;
    const NOWHERE: u64 = 0x5000_0000;

    fn machine() -> Machine {
        let mut memory = Mem::new();
        memory.map_zero(AT, 0x10000, mem::R | mem::W);
        let mut m = Machine::new(memory, Os::Bare, World::new(true));
        m.limit_memory(1 << 12);
        m.cpu.write(AT, b"first").unwrap();
        m.cpu.write(AT + 100, b"second").unwrap();
        m
    }

    fn is_refused(m: &Machine, r: Result<Vec<u8>, Out>) -> bool {
        matches!(r, Err(Out::St(st::INSUFFICIENT_RESOURCES))) && m.cpu.mem.full
    }

    #[test]
    fn a_send_is_charged_before_it_is_collected() {
        let (w, mut m) = (Windows::default(), machine());
        let some = Arc::new(vec![(AT, 5), (NOWHERE, 0), (AT + 100, 6)]);
        assert!(matches!(gather(&w, &mut m, 1, None, &some), Ok(v) if v == b"firstsecond"));
        let same = Arc::new(vec![(AT, 0x10000); 1024]);
        let r = gather(&w, &mut m, 1, None, &same);
        assert!(is_refused(&m, r))
    }

    #[test]
    fn a_transmitted_file_is_charged_with_its_head_and_tail() {
        let (mut w, mut m) = (Windows::default(), machine());
        w.procs.insert(m.pid(), Proc::empty(m.pid(), 0, 0, 0, 0));
        let node = m.sys.world.files.put("/C:/data", Node::new(Kind::File(Data::default()), 0)).unwrap();
        m.file_write(node, 0, b"abcdefgh").unwrap();
        let f = File::disk(&mut m, node, "data", "data", 1, 0);
        let obj = w.new_obj(Ob::File(Box::new(f)));
        let h = w.add_handle(m.pid(), Handle { obj, access: 1, inherit: false, protect: false });
        let ask = |from: u64, len: u64, h: u64, head: (u64, u32), tail: (u64, u32)| {
            let b = Bytes::new().u64(from).u64(len).u64(0).u64(h).u64(head.0).u64(head.1 as u64);
            b.u64(tail.0).u32(tail.1).0
        };
        let run = |m: &mut Machine, overlapped: bool, b: Vec<u8>| {
            transmitted(&w, m, overlapped, &mut Parts { b: &b, at: 0, ptr: 8 })
        };
        let (head, tail) = ((AT, 5), (AT + 100, 6));
        assert!(matches!(run(&mut m, true, ask(2, 3, h, head, tail)), Ok(v) if v == b"firstcdesecond"));
        assert!(matches!(run(&mut m, false, ask(2, 0, h, (0, 0), tail)), Ok(v) if v == b"abcdefghsecond"));
        let r = run(&mut m, true, ask(0, 0, 0, (NOWHERE, 20 << 20), (NOWHERE, 20 << 20)));
        assert!(is_refused(&m, r));
        m.cpu.mem.full = false;
        m.file_resize(node, 1 << 40).unwrap();
        let r = run(&mut m, true, ask(0, 0, h, (NOWHERE, 1), (0, 0)));
        assert!(is_refused(&m, r))
    }

    #[test]
    fn waiting_requests_count_their_lists() {
        assert_eq!(Op::Receive(Arc::new(vec![(AT, 1); 1024]), 0, 0, 0).keeps(), 16 << 10);
        assert_eq!(Op::Poll(None, Arc::new(vec![(4, 1, RECEIVE); 4096]), AT, 8).keeps(), 64 << 10);
        assert_eq!(Op::Send(Arc::new(vec![0; 100])).keeps(), 100)
    }
}
