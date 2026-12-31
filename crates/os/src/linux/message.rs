//! Socket calls: messages with ancillary data, options, addresses, and network interface ioctls.

use super::err::*;
use super::facts::Fact;
use super::io::{wanted, O_NONBLOCK, WAY};
use super::netlink::{cards, Card};
use super::order::{Order, Words};
use super::socket::*;
use super::{calls, no, ok, ret, show, unknown, Call, Linux, Open, Out, R};
use crate::event::Sure;
use crate::machine::Machine;
use crate::world::SEC;
use std::sync::Arc;

const SOL_SOCKET: u32 = 1;
const RIGHTS: u32 = 1;
const CREDENTIALS: u32 = 2;
/// `SCM_MAX_FD`.
const MOST_RIGHTS: usize = 253;
const MOST_TRAVELLING: u64 = 4096;
const MSG_CMSG_CLOEXEC: u32 = 0x4000_0000;

struct Head {
    name: u64,
    name_len: u32,
    parts: Vec<(u64, u64)>,
    control: u64,
    control_len: u64,
}

fn head(m: &mut Machine, c: &Call, at: u64) -> Result<Head, Out> {
    let w = c.word();
    let n = w as usize;
    let mut p = [0u64; 6];
    for (i, v) in p.iter_mut().enumerate() {
        *v = m.cpu.get_n(at + i as u64 * w, n)?
    }
    if p[3] > 1024 {
        return Err(Out::Err(EMSGSIZE));
    }
    let parts = Linux::parts(m, c, p[2], p[3])?;
    Ok(Head { name: p[0], name_len: p[1] as u32, parts, control: p[4], control_len: p[5] })
}

/// The buffer for ancillary data. What does not fit or cannot be written is left out and the message
/// still counts as received, as on Linux.
struct Control {
    at: u64,
    room: usize,
    used: usize,
    word: usize,
    short: bool,
}

impl Control {
    fn put(&mut self, m: &mut Machine, level: u32, kind: u32, body: &[u8]) {
        let (o, len) = (Order::here(m), self.word + 8 + body.len());
        if self.used + len > self.room {
            self.short = true;
            return;
        }
        let mut b = o.cut(len as u64, self.word).to_vec();
        b.extend(o.of(level));
        b.extend(o.of(kind));
        b.extend(body);
        if m.cpu.write(self.end(), &b).is_ok() {
            self.used = (self.used + len.next_multiple_of(self.word)).min(self.room)
        }
    }

    fn end(&self) -> u64 {
        self.at.wrapping_add(self.used as u64)
    }

    fn rights_that_fit(&self, m: &mut Machine, most: usize) -> usize {
        let head = self.word + 8;
        let most = most.min(self.room.saturating_sub(self.used + head) / 4);
        (1..=most).take_while(|n| m.cpu.probe_write(self.end(), head + 4 * n).is_ok()).count()
    }
}

fn sum(parts: &[(u64, u64)]) -> usize {
    parts.iter().fold(0u64, |a, p| a.saturating_add(p.1)).min(0x7fff_f000) as usize
}

impl Linux {
    fn with_flags(o: &Open, flags: u32) -> Open {
        let mut o = o.clone();
        if flags & MSG_DONTWAIT != 0 {
            o.flags |= O_NONBLOCK
        }
        o
    }

    pub(super) fn sendto(&mut self, m: &mut Machine, c: &Call, a: [u64; 6]) -> R {
        let [fd, buf, len, flags, addr, alen] = a;
        let (id, o, s) = self.sock_of(m, fd)?;
        let to = if addr != 0 { Some(read_addr(m, addr, alen)?.1) } else { None };
        self.send_parts(m, c, (id, &o, s), &[(buf, len)], flags as u32, to, vec![])
    }

    #[allow(clippy::too_many_arguments)]
    fn send_parts(
        &mut self,
        m: &mut Machine,
        c: &Call,
        (id, o, s): (u32, &Open, u32),
        parts: &[(u64, u64)],
        flags: u32,
        to: Option<Addr>,
        rights: Vec<u32>,
    ) -> R {
        if flags & 1 != 0 {
            return if self.sk(s).is_stream() {
                unknown("urgent data (MSG_OOB) is not supported")
            } else {
                no(EOPNOTSUPP)
            };
        }
        let o = Self::with_flags(o, flags);
        let done = c.waited().get(2).copied().unwrap_or(0);
        let data = Self::gather(m, parts, done, WAY)?;
        let len = wanted(parts, done, &data);
        if data.len() < (sum(parts) - done as usize).min(WAY) && !self.sk(s).is_stream() {
            return no(EFAULT);
        }
        let rights = if done > 0 { vec![] } else { rights };
        let r = self.sock_give(m, c, id, s, &data, flags, to, rights);
        self.finish_write(m, c, id, &o, parts, done, len, r.map(|(k, place)| (k, Some(place))))
    }

    fn control_in(&mut self, m: &mut Machine, c: &Call, h: &Head) -> Result<Vec<u32>, Out> {
        let (o, facts) = (Order::here(m), c.abi(m).facts());
        let mut v = vec![];
        if h.control == 0 || h.control_len == 0 {
            return Ok(v);
        }
        if h.control_len > 1 << 16 {
            return Err(Out::Err(ENOBUFS));
        }
        let w = c.word() as usize;
        let b = m.cpu.read_vec(h.control, h.control_len as usize)?;
        let u = |at: usize| o.u32(&b[at..at + 4]);
        let mut at = 0;
        while at + w + 8 <= b.len() {
            let len = o.num(&b[at..at + w]) as usize;
            let (level, kind) = (facts.from(Fact::Level, u(at + w)), u(at + w + 4));
            if len < w + 8 || len > b.len() - at {
                return Err(Out::Err(EINVAL));
            }
            let body = &b[at + w + 8..at + len];
            match (level, kind) {
                (SOL_SOCKET, RIGHTS) => {
                    for f in body.chunks_exact(4) {
                        let fd = o.u32(f);
                        v.push(self.fd(m, fd as u64)?.open);
                    }
                    if v.len() > MOST_RIGHTS {
                        return Err(Out::Err(EINVAL));
                    }
                }
                (SOL_SOCKET, CREDENTIALS) => {
                    if body.len() < 12 {
                        return Err(Out::Err(EINVAL));
                    }
                    let n = |i: usize| o.u32(&body[i * 4..][..4]);
                    let p = self.proc(m);
                    if p.uid[1] != 0 && (n(0) != p.pid || !p.uid[..3].contains(&n(1)) || !p.gid[..3].contains(&n(2))) {
                        return Err(Out::Err(EPERM));
                    }
                }
                (SOL_SOCKET, _) => return Err(Out::Err(EINVAL)),
                _ => m.note("ancillary data of a network message (address or segment size) is ignored", Sure::Partial),
            }
            at += len.next_multiple_of(w)
        }
        Ok(v)
    }

    pub(super) fn sendmsg(&mut self, m: &mut Machine, c: &Call, fd: u64, at: u64, flags: u64) -> R {
        let (id, o, s) = self.sock_of(m, fd)?;
        let h = head(m, c, at)?;
        let to = if h.name != 0 && h.name_len != 0 { Some(read_addr(m, h.name, h.name_len as u64)?.1) } else { None };
        let rights = self.control_in(m, c, &h)?;
        if !rights.is_empty() && self.sk(s).family != UNIX {
            return no(EINVAL);
        }
        if !rights.is_empty()
            && (self.travelling() + rights.len()) as u64 > self.proc(m).limits[7].0.min(MOST_TRAVELLING)
        {
            return no(ETOOMANYREFS);
        }
        self.send_parts(m, c, (id, &o, s), &h.parts, flags as u32, to, rights)
    }

    pub(super) fn recvfrom(&mut self, m: &mut Machine, c: &Call, a: [u64; 6]) -> R {
        let [fd, buf, len, flags, addr, alen] = a;
        let (id, _, s) = self.sock_of(m, fd)?;
        let (n, t, _) = self.receive(m, c, id, s, &[(buf, len)], flags as u32)?;
        if addr != 0 {
            write_addr(m, t.from.as_ref(), addr, alen)?
        }
        self.used(m, id, t.after, n.0);
        ret(n.1 as u64)
    }

    fn receive(
        &mut self,
        m: &mut Machine,
        c: &Call,
        id: u32,
        s: u32,
        parts: &[(u64, u64)],
        flags: u32,
    ) -> Result<((usize, usize), Taken, u64), Out> {
        if flags & 0x2000 != 0 {
            return Err(Out::Err(EAGAIN));
        }
        if flags & 1 != 0 {
            return Err(Out::Err(EINVAL));
        }
        let want = sum(parts).min(64 << 20);
        let k = self.sk(s).clone();
        let whole = flags & MSG_WAITALL != 0 && flags & MSG_PEEK == 0 && k.is_stream();
        let mut done = if whole { c.waited().get(2).copied().unwrap_or(0) as usize } else { 0 };
        loop {
            let t = match self.take_from(m, c, id, s, want - done, flags, done as u64) {
                Err(Out::Err(_)) if done > 0 => return Ok(((0, done), self.nothing(s), 0)),
                t => t?,
            };
            let mut rest = parts.to_vec();
            let mut skip = done as u64;
            for p in rest.iter_mut() {
                let k = skip.min(p.1);
                *p = (p.0.wrapping_add(k), p.1 - k);
                skip -= k
            }
            let n = match Self::scatter(m, &rest, &t.data, t.place) {
                Err(_) if done > 0 => return Ok(((0, done), self.nothing(s), 0)),
                n => n?,
            };
            if !whole || t.end || done + n >= want || n == 0 || !t.rights.is_empty() {
                let says = if flags & MSG_TRUNC != 0 && !k.is_stream() { t.full } else { done + n };
                return Ok(((n, says), t, done as u64));
            }
            self.used(m, id, t.after, n);
            done += n
        }
    }

    fn nothing(&mut self, s: u32) -> Taken {
        let cred = self.sk(s).peer_cred;
        let place = crate::machine::Place::Time;
        Taken {
            data: vec![],
            full: 0,
            from: None,
            rights: vec![],
            cred,
            place,
            after: super::io::After::Nothing,
            end: true,
        }
    }

    pub(super) fn recvmsg(&mut self, m: &mut Machine, c: &Call, fd: u64, at: u64, flags: u64) -> R {
        let (o, facts) = (Order::here(m), c.abi(m).facts());
        let (id, _, s) = self.sock_of(m, fd)?;
        let flags = flags as u32;
        let h = head(m, c, at)?;
        let w = c.word();
        let k = self.sk(s).clone();
        let (n, t, _) = self.receive(m, c, id, s, &h.parts, flags)?;
        let mut told = flags & MSG_CMSG_CLOEXEC;
        if !k.is_stream() && t.full > n.0 {
            told |= MSG_TRUNC
        }
        if k.kind == SEQPACKET && !t.end {
            told |= MSG_EOR
        }
        if h.name != 0 {
            let from = match &t.from {
                None if k.family == NETLINK => Some(Addr::Link(0, 0)),
                f => f.clone(),
            };
            let b = from.as_ref().map_or(vec![], |a| addr_bytes(o, a));
            m.cpu.write(h.name, &b[..b.len().min(h.name_len as usize)])?;
            m.cpu.set_u32(at + w, b.len() as u32)?;
        }
        // a call that fails leaves the message for the next one, which would hand out descriptors again
        m.cpu.probe_write(at + 5 * w, w as usize + 4)?;
        let room = if h.control == 0 { 0 } else { h.control_len.min(1 << 16) as usize };
        let mut out = Control { at: h.control, room, used: 0, word: w as usize, short: false };
        let level = |l| facts.to(Fact::Level, l);
        if k.is_net() && !k.is_stream() && !t.end {
            if k.opt(SOL_SOCKET, 29) != 0 {
                let now = m.unix();
                let b: Vec<u8> = [now / SEC, now % SEC / 1000].iter().flat_map(|v| o.cut(*v, w as usize)).collect();
                out.put(m, level(SOL_SOCKET), 29, &b)
            }
            if k.opt(0, 12) != 0 {
                out.put(m, level(0), 2, &o.of(64u32))
            }
            if k.opt(0, 8) != 0 {
                let local =
                    [t.from.as_ref()].into_iter().flatten().any(|a| matches!(a, Addr::Net(a) if a.ip().is_loopback()));
                let (i, ip) = if local { (1u32, [127, 0, 0, 1]) } else { (2, m.sys.world.me.ip.octets()) };
                let mut b = o.of(i).to_vec();
                b.extend(ip);
                b.extend(ip);
                out.put(m, level(0), 8, &b)
            }
        }
        if k.family == UNIX && k.opt(SOL_SOCKET, 16) != 0 && !t.end {
            let b: Vec<u8> = t.cred.iter().flat_map(|v| o.of(v)).collect();
            out.put(m, level(SOL_SOCKET), CREDENTIALS, &b)
        }
        if !t.rights.is_empty() {
            let most = out.rights_that_fit(m, t.rights.len());
            let mut fds: Vec<u8> = vec![];
            for r in t.rights.iter().take(most) {
                let Ok(fd) = self.fd_new(m, *r, flags & MSG_CMSG_CLOEXEC != 0, 0) else { break };
                fds.extend(o.of(fd))
            }
            out.short |= fds.len() < 4 * t.rights.len();
            if !fds.is_empty() {
                out.put(m, level(SOL_SOCKET), RIGHTS, &fds)
            }
        }
        if out.short {
            told |= MSG_CTRUNC
        }
        m.cpu.set_n(at + 5 * w, out.used as u64, w as usize)?;
        m.cpu.set_u32(at + 6 * w, told)?;
        self.used(m, id, t.after, n.0);
        ret(n.1 as u64)
    }

    fn many(
        &mut self,
        m: &mut Machine,
        c: &Call,
        one: impl Fn(&mut Linux, &mut Machine, &Call, u64, bool) -> R,
        until: Option<u64>,
        read: bool,
    ) -> R {
        let [_, at, n, ..] = c.a;
        let size = if c.bits == 64 { 64 } else { 32 };
        let start = c.waited().get(2).copied().unwrap_or(0);
        let mut done = start;
        let n = n.min(1024);
        while done < n {
            if done > 0 && until.is_some_and(|u| u <= m.now()) {
                break;
            }
            let here = at + done * size;
            let old = c.old.clone().filter(|_| read && done == start);
            match one(self, m, &Call { old, ..*c }, here, done > 0) {
                Ok(Out::Ret(k)) => {
                    let told = m.cpu.set_u32(here + if c.bits == 64 { 56 } else { 28 }, k as u32);
                    if told.is_err() && done > 0 {
                        break;
                    }
                    told?;
                    done += 1;
                    if m.sys.world.net.turn.is_some() {
                        break;
                    }
                }
                Ok(Out::Wait(mut w)) => {
                    let mut what = w.what.to_vec();
                    if what.len() > 2 {
                        what[2] = done
                    }
                    w.what = what.into();
                    return Ok(Out::Wait(w));
                }
                Ok(o) => return Ok(o),
                Err(_) if done > 0 => break,
                Err(e) => return Err(e),
            }
        }
        ret(done)
    }

    pub(super) fn sendmmsg(&mut self, m: &mut Machine, c: &Call) -> R {
        let [fd, _, _, flags, ..] = c.a;
        self.sock_of(m, fd)?;
        self.many(m, c, |l, m, c, at, _| l.sendmsg(m, c, fd, at, flags), None, false)
    }

    pub(super) fn recvmmsg(&mut self, m: &mut Machine, c: &Call) -> R {
        let [fd, _, _, flags, time, _] = c.a;
        self.sock_of(m, fd)?;
        // the timeout is only checked after a message has arrived, as on Linux
        let until = if time != 0 { Some(m.now().saturating_add(c.time(m, time)?)) } else { None };
        // `MSG_WAITFORONE`
        let one = flags & 0x10000 != 0;
        let flags = flags & !(0x10000 | MSG_WAITALL as u64);
        self.many(
            m,
            c,
            |l, m, c, at, rest| l.recvmsg(m, c, fd, at, if rest && one { flags | MSG_DONTWAIT as u64 } else { flags }),
            until,
            true,
        )
    }

    pub(super) fn sockname(&mut self, m: &mut Machine, fd: u64, at: u64, len: u64, peer: bool) -> R {
        let (_, _, s) = self.sock_of(m, fd)?;
        let k = self.sk(s).clone();
        let a = if peer {
            if k.state != State::Open || k.soon && k.err != 0 {
                return no(ENOTCONN);
            }
            k.peer.unwrap_or(Addr::Unix(vec![]))
        } else {
            k.local.unwrap_or(match k.family {
                INET => Addr::Net("0.0.0.0:0".parse().unwrap()),
                INET6 => Addr::Net("[::]:0".parse().unwrap()),
                NETLINK => Addr::Link(0, 0),
                _ => Addr::Unix(vec![]),
            })
        };
        if at == 0 || len == 0 {
            return no(EFAULT);
        }
        write_addr(m, Some(&a), at, len)?;
        ok()
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn setsockopt(
        &mut self,
        m: &mut Machine,
        c: &Call,
        fd: u64,
        level: u64,
        name: u64,
        at: u64,
        len: u64,
    ) -> R {
        let (_, _, s) = self.sock_of(m, fd)?;
        let (level, name, len) = (level as u32, name as u32, len as i32);
        if len < 0 {
            return no(EINVAL);
        }
        let k = self.sk(s).clone();
        let family_ok = match level {
            SOL_SOCKET => true,
            0 => k.is_net(),
            41 => k.family == INET6,
            6 => k.is_net() && k.is_stream(),
            17 => k.proto == 17,
            58 => k.proto == level,
            270 => k.family == NETLINK,
            _ => false,
        };
        if !family_ok {
            return no(if k.is_net() || k.family == NETLINK { ENOPROTOOPT } else { EOPNOTSUPP });
        }
        let word = c.word();
        match (level, name) {
            (SOL_SOCKET, 13) => {
                if len < 8 {
                    return no(EINVAL);
                }
                let v = [m.cpu.get_u32(at)?, m.cpu.get_u32(at + 4)?];
                let o = Arc::make_mut(&mut self.sk(s).opts);
                o.insert((1, 13), v[0] as i32);
                o.insert((1, 1013), v[1] as i32);
                return ok();
            }
            (SOL_SOCKET, 20 | 21 | 66 | 67) => {
                let w = if name > 60 { 8 } else { word };
                if (len as u64) < 2 * w {
                    return no(EINVAL);
                }
                let (sec, us) = (m.cpu.get_n(at, w as usize)?, m.cpu.get_n(at + w, w as usize)?);
                if us >= 1_000_000 {
                    return no(EDOM);
                }
                let sec = if w == 4 { sec as i32 as i64 } else { sec as i64 };
                let t = if sec < 0 {
                    0
                } else {
                    (sec as u64).saturating_mul(SEC).saturating_add(us * 1000).min(i64::MAX as u64)
                };
                self.sk(s).limit[(name % 2) as usize] = t;
                return ok();
            }
            (SOL_SOCKET, 25) => return if len == 0 { ok() } else { no(EPERM) },
            (SOL_SOCKET, 26 | 27 | 44 | 50 | 51 | 52) => {
                if name == 26 {
                    m.note("a socket packet filter is accepted but lets everything through", Sure::Partial)
                }
                return ok();
            }
            (0, 35 | 36) if len < 8 => return no(EINVAL),
            (0, 32 | 35..=46) | (41, 17 | 20 | 21 | 42..=48) => return ok(),
            (6, 13) => {
                let mut b = vec![0; len.min(15) as usize];
                m.cpu.read(at, &mut b)?;
                let name = b.split(|c| *c == 0).next().unwrap();
                return match name {
                    b"cubic" | b"reno" => ok(),
                    _ => no(ENOENT),
                };
            }
            (6, 14 | 31 | 38) => return no(if name == 31 { ENOENT } else { EPERM }),
            (0, 16 | 17) => return ok(),
            _ => {}
        }
        if len < 4 && !(level == 0 && len >= 1) {
            return no(EINVAL);
        }
        let v = if len >= 4 { m.cpu.get_u32(at)? as i32 } else { m.cpu.read_u8(at)? as i32 };
        let on = (v != 0) as i32;
        let v = match (level, name) {
            (SOL_SOCKET, 1) if v != 0 => return no(EACCES),
            (SOL_SOCKET, 1 | 2 | 5 | 6 | 9 | 10 | 15 | 16 | 29 | 34 | 35 | 40 | 41 | 43 | 45 | 63 | 64) => on,
            (SOL_SOCKET, 7) => (v.clamp(0, 212_992) * 2).max(4608),
            (SOL_SOCKET, 8) => (v.clamp(0, 212_992) * 2).max(2304),
            (SOL_SOCKET, 12) if !(0..=6).contains(&v) => return no(EPERM),
            (SOL_SOCKET, 12 | 18 | 37 | 42 | 46 | 47 | 49 | 60 | 65 | 68 | 69 | 70 | 73) => v,
            (SOL_SOCKET, 32 | 33 | 36) => return no(EPERM),
            (SOL_SOCKET, _) => return no(ENOPROTOOPT),
            (0, 1) => v & 0xff,
            (0, 2) if v != -1 && !(1..=255).contains(&v) => return no(EINVAL),
            (0, 2 | 5 | 10 | 11 | 15 | 23 | 24 | 33 | 34 | 49..=52) => v,
            (0, 3 | 6..=8 | 12 | 13 | 20 | 21) => on,
            (0, 19) => return no(EPERM),
            (0, 41 | 42) | (0, _) => return no(ENOPROTOOPT),
            (41, 26) if k.local.is_some() => return no(EINVAL),
            (41, 26 | 49 | 51 | 53..=58 | 66 | 74) => on,
            (41, 1 | 7 | 8 | 16 | 18 | 19 | 23..=25 | 29 | 62 | 67 | 70 | 72) => v,
            (41, _) => return no(ENOPROTOOPT),
            (6, 1 | 3 | 12) => on,
            (6, 2) if v != 0 && !(88..=32767).contains(&v) => return no(EINVAL),
            (6, 4 | 5) if !(1..=32767).contains(&v) => return no(EINVAL),
            (6, 6) if !(1..=127).contains(&v) => return no(EINVAL),
            (6, 7) if !(1..=127).contains(&v) => return no(EINVAL),
            (6, 2 | 4..=10 | 16..=18 | 23..=25 | 30 | 34 | 35..=37) => v,
            (6, _) => return no(ENOPROTOOPT),
            (17, 1 | 100 | 101 | 102 | 103 | 104) => {
                if name >= 103 && v != 0 {
                    return no(ENOPROTOOPT);
                }
                v
            }
            (270, 1 | 2) => return ok(),
            (270, _) if name <= 12 => on,
            _ => return no(ENOPROTOOPT),
        };
        Arc::make_mut(&mut self.sk(s).opts).insert((level, name), v);
        ok()
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn getsockopt(
        &mut self,
        m: &mut Machine,
        c: &Call,
        fd: u64,
        level: u64,
        name: u64,
        at: u64,
        len_at: u64,
    ) -> R {
        let o = Order::here(m);
        let (_, _, s) = self.sock_of(m, fd)?;
        let (level, name) = (level as u32, name as u32);
        let room = m.cpu.get_u32(len_at)? as i32;
        if room < 0 {
            return no(EINVAL);
        }
        let k = self.sk(s).clone();
        let have = |d: i32| k.opts.get(&(level, name)).copied().unwrap_or(d);
        let stream = k.is_stream() && k.is_net();
        let long = |v: &[u64], w: usize| v.iter().flat_map(|v| o.cut(*v, w)).collect::<Vec<u8>>();
        let mut told = None;
        let v = match (level, name) {
            (SOL_SOCKET, 3) => c.abi(m).facts().to(Fact::Type, k.kind) as i32,
            (SOL_SOCKET, 4) => {
                let e = std::mem::take(&mut self.sk(s).err);
                c.abi(m).facts().to(Fact::Errno, e as u32) as i32
            }
            (SOL_SOCKET, 7) => have(if stream {
                if k.state == State::Open {
                    2_626_560
                } else {
                    16_384
                }
            } else {
                212_992
            }),
            (SOL_SOCKET, 8) => have(if stream { 131_072 } else { 212_992 }),
            (SOL_SOCKET, 13) => {
                told = Some(long(&[k.opt(1, 13) as u32 as u64, k.opt(1, 1013) as u32 as u64], 4));
                0
            }
            (SOL_SOCKET, 17) => {
                told = Some(k.peer_cred.iter().flat_map(|v| o.of(v)).collect());
                0
            }
            (SOL_SOCKET, 18) => have(1),
            (SOL_SOCKET, 19) => 1,
            (SOL_SOCKET, 20 | 21 | 66 | 67) => {
                let t = k.limit[(name % 2) as usize];
                told = Some(long(&[t / SEC, t % SEC / 1000], if name > 60 { 8 } else { c.word() as usize }));
                0
            }
            (SOL_SOCKET, 28) => return self.sockname(m, fd, at, len_at, true),
            (SOL_SOCKET, 30) => (k.state == State::Listening) as i32,
            (SOL_SOCKET, 31) => {
                if k.family != UNIX {
                    return no(ENOPROTOOPT);
                }
                told = Some(b"unconfined\0".to_vec());
                0
            }
            (SOL_SOCKET, 38) => k.proto as i32,
            (SOL_SOCKET, 39) => k.family as i32,
            (SOL_SOCKET, 47) if room >= 8 => {
                told = Some(o.of(u64::MAX).to_vec());
                0
            }
            (SOL_SOCKET, 49) => have(-1),
            (SOL_SOCKET, 55) => {
                told = Some(long(&[0, 212_992, 0, 212_992, 0, 0, 0, 0, 0], 4));
                0
            }
            (SOL_SOCKET, 57) => {
                told = Some(o.of(0x1000 + s as u64).to_vec());
                0
            }
            (SOL_SOCKET, 59) => {
                told = Some(self.proc(m).groups.iter().flat_map(|g| o.of(g)).collect());
                0
            }
            (
                SOL_SOCKET,
                1 | 2 | 5 | 6 | 9 | 10 | 11 | 12 | 15 | 16 | 29 | 34..=37 | 40..=46 | 56 | 60 | 63..=65 | 68..=74,
            ) => have(0),
            (SOL_SOCKET, _) => return no(ENOPROTOOPT),
            _ if !k.is_net() && k.family != NETLINK => return no(EOPNOTSUPP),
            (0, 1) => have(0),
            (0, 2) => have(64),
            (0, 4) => {
                told = Some(vec![]);
                0
            }
            (0, 10) => have(1),
            (0, 14) => {
                if k.state != State::Open {
                    return no(ENOTCONN);
                }
                if matches!(k.peer, Some(Addr::Net(a)) if a.ip().is_loopback()) {
                    65536
                } else {
                    1500
                }
            }
            (0, 24 | 34) if name == 34 => have(1),
            (0, 33) => have(1),
            (0, 3 | 5..=8 | 11..=13 | 15 | 19..=21 | 23 | 24 | 32 | 49..=52) => have(0),
            (41, 16) => have(64),
            (41, 18 | 19) => have(1),
            (41, 23) => have(1),
            (41, 24) if k.state == State::Open => 1500,
            (41, 1 | 7 | 8 | 17 | 25 | 26 | 29 | 49 | 51 | 53..=58 | 62 | 66 | 67 | 70 | 72 | 74)
                if k.family == INET6 =>
            {
                have(0)
            }
            (6, _) if stream => match name {
                2 => have(if k.state == State::Open { 1448 } else { 536 }),
                1 | 3 | 9 | 10 | 16 | 17 | 18 | 23..=25 | 30 | 34..=37 => have(0),
                4 => have(7200),
                5 => have(75),
                6 => have(9),
                7 => have(6),
                8 => have(60),
                12 => have(1),
                11 => {
                    told = Some(tcp_info(o, &k));
                    0
                }
                13 => {
                    told = Some(b"cubic\0\0\0\0\0\0\0\0\0\0\0".to_vec());
                    0
                }
                _ => return no(ENOPROTOOPT),
            },
            (17, 1 | 100..=104) if k.proto == 17 => have(0),
            (270, 1..=12) if k.family == NETLINK => have(0),
            _ => return no(EOPNOTSUPP),
        };
        let b = told.unwrap_or(o.of(v).to_vec());
        if name == 59 && level == SOL_SOCKET && (room as usize) < b.len() {
            m.cpu.set_u32(len_at, b.len() as u32)?;
            return no(ERANGE);
        }
        let n = b.len().min(room as usize);
        m.cpu.write(at, &b[..n])?;
        m.cpu.set_u32(len_at, n as u32)?;
        ok()
    }

    pub(super) fn interface(&mut self, m: &mut Machine, cmd: u32, arg: u64, bits: u32) -> R {
        let o = Order::here(m);
        let size = if bits == 64 { 40 } else { 32 };
        let v4 = |ip: [u8; 4]| {
            let mut b = vec![2, 0, 0, 0];
            b.extend(ip);
            b.resize(16, 0);
            b
        };
        match cmd {
            0x8912 => {
                let w = bits as u64 / 8;
                let (room, to) = (m.cpu.get_u32(arg)? as usize, m.cpu.get_n(arg + w, w as usize)?);
                let mut b = vec![];
                for c in cards(&m.sys.world.me) {
                    let mut e = c.name.as_bytes().to_vec();
                    e.resize(16, 0);
                    e.extend(v4(c.ip));
                    e.resize(size, 0);
                    if to == 0 || b.len() + size <= room {
                        b.extend(e)
                    }
                }
                if to != 0 {
                    m.cpu.write(to, &b)?
                }
                m.cpu.set_u32(arg, b.len() as u32)?;
                return ok();
            }
            0x8906 | 0x8907 => return no(ENOENT),
            0x8901 | 0x8902 => return ok(),
            0x8903..=0x8905 => {
                m.cpu.set_u32(arg, 0)?;
                return ok();
            }
            0x8914 | 0x8916 | 0x8918 | 0x891a | 0x891c | 0x8922..=0x8924 | 0x890b..=0x890d => return no(EPERM),
            _ => {}
        }
        let b = m.cpu.read_vec(arg, 16)?;
        let name = b.split(|c| *c == 0).next().unwrap().to_vec();
        let all = cards(&m.sys.world.me);
        let card = if cmd == 0x8910 {
            let i = m.cpu.get_u32(arg + 16)?;
            all.iter().find(|c| c.index == i)
        } else {
            all.iter().find(|c| c.name.as_bytes() == name)
        };
        let known = matches!(
            cmd,
            0x8910
                | 0x8913
                | 0x8915
                | 0x8917
                | 0x8919
                | 0x891b
                | 0x891d
                | 0x8921
                | 0x8927
                | 0x8933
                | 0x8942
                | 0x8970
                | 0x8946
        );
        if !known {
            return no(if (0x8b00..=0x8bff).contains(&cmd) { EOPNOTSUPP } else { ENOTTY });
        }
        let Some(c) = card else { return no(ENODEV) };
        let out = match cmd {
            0x8910 => {
                let mut b = c.name.as_bytes().to_vec();
                b.resize(16, 0);
                m.cpu.write(arg, &b)?;
                return ok();
            }
            0x8913 => o.of(c.flags as u16).to_vec(),
            0x8915 | 0x8917 => v4(c.ip),
            0x8919 => v4(c.broadcast()),
            0x891b => v4(c.mask()),
            0x891d => vec![0; 4],
            0x8921 => o.of(c.mtu).to_vec(),
            0x8927 => {
                let mut b = o.of(c.kind).to_vec();
                b.extend(c.mac);
                b.resize(16, 0);
                b
            }
            0x8933 => o.of(c.index).to_vec(),
            0x8942 => o.of(1000u32).to_vec(),
            0x8970 => vec![0; 16],
            _ => return no(EOPNOTSUPP),
        };
        m.cpu.write(arg + 16, &out)?;
        ok()
    }

    pub(super) fn socketcall(&mut self, m: &mut Machine, c: &Call) -> R {
        let [nr, at, ..] = c.a;
        const NAMES: [(&str, usize); 20] = [
            ("socket", 3),
            ("bind", 3),
            ("connect", 3),
            ("listen", 2),
            ("accept", 3),
            ("getsockname", 3),
            ("getpeername", 3),
            ("socketpair", 4),
            ("send", 4),
            ("recv", 4),
            ("sendto", 6),
            ("recvfrom", 6),
            ("shutdown", 2),
            ("setsockopt", 5),
            ("getsockopt", 5),
            ("sendmsg", 3),
            ("recvmsg", 3),
            ("accept4", 4),
            ("recvmmsg", 5),
            ("sendmmsg", 4),
        ];
        let Some((name, n)) = NAMES.get((nr as usize).wrapping_sub(1)) else { return no(EINVAL) };
        let mut a = [0u64; 6];
        for (i, v) in a.iter_mut().take(*n).enumerate() {
            *v = m.cpu.get_n(at + i as u64 * c.word(), c.word() as usize)?
        }
        let abi = c.abi(m);
        if let Some(r) = show::named(abi, name).filter(|_| !abi.is_x86()) {
            abi.turn(r, &mut a)
        }
        let name = match *name {
            "send" => "sendto",
            "recv" => "recvfrom",
            n => n,
        };
        let inner = Call { name, nr: c.nr, bits: c.bits, a, old: c.old.clone(), cut: false };
        calls::find(name).expect("a call of the list")(self, m, &inner)
    }
}

fn tcp_info(o: Order, k: &Sock) -> Vec<u8> {
    let mut b = vec![0u8; 232];
    b[0] = match k.state {
        State::Open => 1,
        State::Listening => 10,
        State::Fresh => 7,
    };
    if k.state != State::Open {
        return b;
    }
    b[5] = 7;
    b[6] = 0x77;
    let mut put = |i: usize, v: u32| b[8 + i * 4..][..4].copy_from_slice(&o.of(v));
    for (i, v) in
        [204_000, 40_000, 1448, 536, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1500, 64_088, 412, 180, 65_535, 10, 1448, 3, 0, 14_480]
            .into_iter()
            .enumerate()
    {
        put(i, v)
    }
    b
}

impl Card {
    pub fn mask(&self) -> [u8; 4] {
        (!(u32::MAX >> self.prefix)).to_be_bytes()
    }

    pub fn broadcast(&self) -> [u8; 4] {
        if self.prefix == 8 {
            return [0; 4];
        }
        (u32::from_be_bytes(self.ip) | u32::MAX >> self.prefix).to_be_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::super::memory::tests::{call, machine, told};
    use super::*;
    use pretend_core::mem::{PAGE, R as PR, W as PW};

    /// The only mapped page.
    const AT: u64 = 0x10_0000;
    const PARTS: u64 = AT + 0x80;
    const HEAD: u64 = AT + 0x100;
    const DATA: u64 = AT + 0x200;
    const CONTROL: u64 = AT + 0x300;

    fn pair(kind: u32) -> (Linux, Machine, [u64; 2]) {
        let (mut l, mut m) = machine();
        m.cpu.mem.map_zero(AT, PAGE, PR | PW);
        told(l.socketpair(&mut m, UNIX as u64, kind as u64, 0, AT)).unwrap();
        let fds = [0, 4].map(|i| m.cpu.get_u32(AT + i).unwrap() as u64);
        (l, m, fds)
    }

    /// Writes a message header for one byte of data.
    fn header(m: &mut Machine, at: u64, control: u64, room: u64) {
        let words = [0, 0, PARTS, 1, control, room, 0].into_iter().enumerate();
        for (at, v) in words.map(|(i, v)| (at + 8 * i as u64, v)).chain([(PARTS, DATA), (PARTS + 8, 1)]) {
            m.cpu.set_u64(at, v).unwrap()
        }
    }

    /// Sends one byte and the descriptor it is sent with.
    fn give(l: &mut Linux, m: &mut Machine, by: u64) {
        header(m, HEAD, CONTROL, 24);
        for (i, v) in [20, 1 << 32 | 1, by].into_iter().enumerate() {
            m.cpu.set_u64(CONTROL + 8 * i as u64, v).unwrap()
        }
        assert_eq!(told(l.sendmsg(m, &call([0; 6]), by, HEAD, 0)), Ok(1))
    }

    fn take(l: &mut Linux, m: &mut Machine, by: u64, at: u64) -> Result<u64, i32> {
        told(l.recvmsg(m, &call([0; 6]), by, at, MSG_DONTWAIT as u64))
    }

    #[test]
    fn a_message_gives_its_descriptors_once() {
        let (mut l, mut m, [a, b]) = pair(DGRAM);
        let fixed = 2 * AT;
        m.cpu.mem.map_zero(fixed, PAGE, PR | PW);
        header(&mut m, fixed, CONTROL, 24);
        m.cpu.protect(fixed, PAGE, PR);
        give(&mut l, &mut m, a);
        for _ in 0..3 {
            assert_eq!(take(&mut l, &mut m, b, fixed), Err(EFAULT))
        }
        assert_eq!(l.proc(&m).fds.len(), 2);
        let flags = (MSG_DONTWAIT | MSG_CMSG_CLOEXEC) as u64;
        assert_eq!(told(l.recvmsg(&mut m, &call([0; 6]), b, HEAD, flags)), Ok(1));
        assert_eq!([40, 48].map(|i| m.cpu.get_u32(HEAD + i).unwrap()), [24, MSG_CMSG_CLOEXEC]);
        assert_eq!((l.proc(&m).fds.len(), m.cpu.get_u32(CONTROL + 16)), (3, Ok(2)));
        assert_eq!(take(&mut l, &mut m, b, HEAD), Err(EAGAIN))
    }

    #[test]
    fn no_descriptor_without_its_number() {
        let (mut l, mut m, [a, b]) = pair(DGRAM);
        for control in [AT + PAGE, AT + PAGE - 16] {
            give(&mut l, &mut m, a);
            header(&mut m, HEAD, control, 24);
            assert_eq!(take(&mut l, &mut m, b, HEAD), Ok(1));
            assert_eq!(l.proc(&m).fds.len(), 2);
            assert_eq!([40, 48].map(|i| m.cpu.get_u32(HEAD + i).unwrap()), [0, MSG_CTRUNC]);
            assert_eq!(take(&mut l, &mut m, b, HEAD), Err(EAGAIN))
        }
    }

    #[test]
    fn nothing_is_written_behind_the_control_buffer() {
        let (mut l, mut m, [a, b]) = pair(DGRAM);
        let c = call([0; 6]);
        m.cpu.set_u32(DATA, 1).unwrap();
        assert_eq!(told(l.setsockopt(&mut m, &c, b, SOL_SOCKET as u64, 16, DATA, 4)), Ok(0));
        assert_eq!(told(l.sendto(&mut m, &c, [a, DATA, 1, 0, 0, 0])), Ok(1));
        m.cpu.write(CONTROL, &[0xff; 32]).unwrap();
        // the length of a part with credentials, which is no multiple of 8
        header(&mut m, HEAD, CONTROL, 28);
        assert_eq!(take(&mut l, &mut m, b, HEAD), Ok(1));
        assert_eq!([40, 48].map(|i| m.cpu.get_u32(HEAD + i).unwrap()), [28, 0]);
        assert_eq!((m.cpu.get_u32(CONTROL), m.cpu.get_u32(CONTROL + 28)), (Ok(28), Ok(u32::MAX)))
    }

    #[test]
    fn bytes_that_were_received_are_not_lost_with_an_error() {
        let (mut l, mut m, [a, b]) = pair(STREAM);
        let c = call([0; 6]);
        assert_eq!(told(l.sendto(&mut m, &c, [a, DATA, 4, 0, 0, 0])), Ok(4));
        assert_eq!(told(l.recvfrom(&mut m, &c, [b, AT + PAGE - 2, 4, MSG_WAITALL as u64, 0, 0])), Ok(2));
        assert_eq!(told(l.recvfrom(&mut m, &c, [b, DATA, 4, MSG_DONTWAIT as u64, 0, 0])), Ok(2))
    }

    #[test]
    fn an_error_behind_the_first_message_keeps_the_count() {
        let (mut l, mut m, [a, b]) = pair(DGRAM);
        for _ in 0..2 {
            assert_eq!(told(l.sendto(&mut m, &call([0; 6]), [a, DATA, 1, 0, 0, 0])), Ok(1))
        }
        // the length of the second message would be written behind the page
        let list = AT + PAGE - 64 - 56;
        for i in 0..2 {
            header(&mut m, list + 64 * i, 0, 0)
        }
        assert_eq!(told(l.recvmmsg(&mut m, &call([b, list, 2, MSG_DONTWAIT as u64, 0, 0]))), Ok(1))
    }
}
