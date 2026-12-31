//! Reading, writing and controlling descriptors, whatever is behind them.

use super::err::*;
use super::facts::Fact;
use super::files::{special, IN_ACCESS, IN_MODIFY};
use super::order::{Order, Words};
use super::poll::{POLLIN, POLLOUT};
use super::signal::{Info, SIGPIPE};
use super::{lock, no, ok, ret, unknown, Abi, Call, Linux, Open, Out, Src, R};
use crate::event::{Sure, What};
use crate::machine::{Machine, Place, Wait};
use crate::vfs::{Id, Kind};
use crate::world::Pipe;
use std::sync::Arc;

pub const O_WRONLY: u32 = 1;
pub const O_RDWR: u32 = 2;
pub const O_CREAT: u32 = 0x40;
pub const O_EXCL: u32 = 0x80;
pub const O_TRUNC: u32 = 0x200;
pub const O_APPEND: u32 = 0x400;
pub const O_NONBLOCK: u32 = 0x800;
pub const O_DIRECT: u32 = 0x4000;
pub const O_LARGEFILE: u32 = 0x8000;
pub const O_DIRECTORY: u32 = 0x10000;
pub const O_NOFOLLOW: u32 = 0x20000;
pub const O_CLOEXEC: u32 = 0x80000;
pub const O_PATH: u32 = 0x200000;

/// `MAX_RW_COUNT` of the kernel.
const MOST: u64 = 0x7fff_f000;
const AT_ONCE: usize = 256 << 20;
const PIECE: usize = 1 << 20;
pub(super) const WAY: usize = 4 << 20;
pub const MAX_FILE: u64 = 16 << 30;
const PIPE_BUF: usize = 4096;

pub struct Got {
    pub data: Vec<u8>,
    pub place: Place,
    pub after: After,
}

pub enum After {
    Nothing,
    Pos,
    Input,
    Pipe(u32),
    Src(Src),
    Packet(u32),
    Stream(u32),
    Notes(usize),
    Tty(u32, bool),
}

fn sum(parts: &[(u64, u64)]) -> usize {
    parts.iter().fold(0u64, |a, p| a.saturating_add(p.1)).min(MOST) as usize
}

pub(super) fn wanted(parts: &[(u64, u64)], done: u64, data: &[u8]) -> usize {
    if data.len() < WAY {
        data.len()
    } else {
        sum(parts).saturating_sub(done as usize).max(WAY)
    }
}

fn behind(parts: &[(u64, u64)], mut skip: u64) -> Vec<(u64, u64)> {
    let less = |(at, len): &(u64, u64)| {
        let s = skip.min(*len);
        skip -= s;
        (at.wrapping_add(s), len - s)
    };
    parts.iter().map(less).filter(|p| p.1 > 0).collect()
}

impl Linux {
    pub(super) fn parts(m: &mut Machine, c: &Call, at: u64, n: u64) -> Result<Vec<(u64, u64)>, Out> {
        let o = Order::here(m);
        if n > 1024 {
            return Err(Out::Err(EINVAL));
        }
        let w = c.word() as usize;
        let b = m.cpu.read_vec(at, n as usize * 2 * w)?;
        let num = |i: usize| o.num(&b[i * w..][..w]) as u64;
        let v: Vec<_> = (0..n as usize).map(|i| (num(2 * i), num(2 * i + 1))).collect();
        let mut sum = 0u64;
        for (_, len) in &v {
            sum = sum.saturating_add(*len);
            if *len as i64 as i128 > i64::MAX as i128
                || (*len as i64) < 0
                || c.bits == 32 && *len as i32 <= -1
                || sum > i64::MAX as u64
            {
                return Err(Out::Err(EINVAL));
            }
        }
        Ok(v)
    }

    fn reach(m: &Machine, at: u64, n: u64) -> u64 {
        let mut to = at;
        while to - at < n {
            match m.cpu.mem.region(to) {
                Some(r) => to = r.end,
                None => break,
            }
        }
        (to - at).min(n)
    }

    /// Copies into the buffers. A fault in the middle ends the copy early, one at the start is an
    /// error.
    pub(super) fn scatter(m: &mut Machine, parts: &[(u64, u64)], data: &[u8], place: Place) -> Result<usize, Out> {
        let mut done = 0;
        for (at, len) in parts {
            let mut at = *at;
            let end = done + (*len as usize).min(data.len() - done);
            while done < end {
                let k = (4096 - at as usize % 4096).min(end - done);
                if m.cpu.write(at, &data[done..done + k]).is_err() {
                    return if done > 0 { Ok(done) } else { Err(Out::Err(EFAULT)) };
                }
                m.flow(at, k as u64, true, after(place, done as u64));
                done += k;
                at += k as u64;
            }
        }
        Ok(done)
    }

    pub(super) fn gather(m: &mut Machine, parts: &[(u64, u64)], mut skip: u64, most: usize) -> Result<Vec<u8>, Out> {
        let mut v = vec![];
        for (at, len) in parts {
            let s = skip.min(*len);
            skip -= s;
            let (at, len) = (at.wrapping_add(s), len - s);
            let n = (Self::reach(m, at, len) as usize).min(most - v.len());
            if n > 0 {
                match m.cpu.read_vec(at, n) {
                    Ok(b) => v.extend(b),
                    Err(_) => {
                        let mut a = at;
                        while let Ok(b) = m.cpu.read_vec(a, 4096 - a as usize % 4096) {
                            a += b.len() as u64;
                            v.extend(b)
                        }
                        return if v.is_empty() { Err(Out::Err(EFAULT)) } else { Ok(v) };
                    }
                }
            }
            if (n as u64) < len {
                return if v.is_empty() { Err(Out::Err(EFAULT)) } else { Ok(v) };
            }
        }
        Ok(v)
    }

    pub(super) fn read(&mut self, m: &mut Machine, c: &Call, parts: &[(u64, u64)], off: Option<u64>) -> R {
        let (id, o) = self.open_of(m, c.a[0])?;
        if o.flags & 3 == O_WRONLY || o.flags & O_PATH != 0 {
            return no(EBADF);
        }
        if let Some(p) = off {
            if (p as i64) < 0 {
                return no(EINVAL);
            }
            if !seekable(&o.src) {
                return no(ESPIPE);
            }
        }
        let want = parts.iter().fold(0u64, |a, p| a.saturating_add(p.1)).min(MOST);
        let room: u64 = parts.iter().map(|p| Self::reach(m, p.0, p.1).max(p.1.min(1))).sum();
        let all = (want.min(room) as usize).min(AT_ONCE);
        if all > PIECE && matches!(o.src, Src::Node(_)) {
            return self.read_long(m, c, parts, off, all);
        }
        let g = self.fetch(m, c, id, &o, all, off)?;
        let k = Self::scatter(m, parts, &g.data, g.place)?;
        self.used(m, id, g.after, k);
        ret(k as u64)
    }

    fn read_long(&mut self, m: &mut Machine, c: &Call, parts: &[(u64, u64)], off: Option<u64>, all: usize) -> R {
        let mut done = 0;
        while done < all {
            let (id, o) = self.open_of(m, c.a[0])?;
            let n = PIECE.min(all - done);
            let r = self.fetch(m, c, id, &o, n, off.map(|p| p.saturating_add(done as u64)));
            let r = r.and_then(|g| Ok((Self::scatter(m, &behind(parts, done as u64), &g.data, g.place)?, g.after)));
            match r {
                Ok((k, after)) => {
                    self.used(m, id, after, k);
                    done += k;
                    if k < n {
                        break;
                    }
                }
                Err(_) if done > 0 => break,
                Err(e) => return Err(e),
            }
        }
        ret(done as u64)
    }

    /// Data a reader would get now. Nothing is consumed before [`Linux::used`].
    pub(super) fn fetch(
        &mut self,
        m: &mut Machine,
        c: &Call,
        id: u32,
        o: &Open,
        n: usize,
        off: Option<u64>,
    ) -> Result<Got, Out> {
        let after = if off.is_none() { After::Pos } else { After::Nothing };
        let block = o.flags & O_NONBLOCK == 0;
        Ok(match &o.src {
            Src::Node(node) => {
                let node = *node;
                let pos = off.unwrap_or(o.pos);
                let kind = m.sys.world.files.get(node).map(|n| n.kind.clone());
                let data = match kind {
                    _ if self.queues.contains_key(&node) => {
                        self.queues[&node].text().bytes().skip(pos as usize).take(n).collect()
                    }
                    Some(Kind::File(d)) => {
                        let mut v = vec![0; n.min(d.len().saturating_sub(pos).min(AT_ONCE as u64) as usize)];
                        let k = m.file_read(node, pos, &mut v);
                        v.truncate(k);
                        if k > 0 {
                            self.was_read(m, node)
                        }
                        v
                    }
                    Some(Kind::Dir(_)) => return Err(Out::Err(EISDIR)),
                    _ if self.space_nr(node).is_some() => return Err(Out::Err(EINVAL)),
                    Some(Kind::Special(dev)) => match dev {
                        special::NULL | special::TTY => vec![],
                        special::ZERO | special::FULL => vec![0; n],
                        special::RANDOM | special::URANDOM => {
                            let v = random(m, n);
                            return Ok(Got { data: v, place: Place::Random, after: After::Nothing });
                        }
                        d if d & special::MADE != 0 => {
                            let t = match &o.text {
                                Some(t) if pos > 0 => t.clone(),
                                _ => {
                                    let t = Arc::new(self.made_text(m, d)?);
                                    self.opens.get_mut(id).unwrap().text = Some(t.clone());
                                    t
                                }
                            };
                            t.iter().skip(pos as usize).take(n).copied().collect()
                        }
                        _ => return Err(Out::Unknown("this device is not supported".into())),
                    },
                    _ => return Err(Out::Err(EBADF)),
                };
                Got { data, place: Place::File(node, pos), after }
            }
            Src::Stdin => {
                let i = &mut m.sys.world.input;
                let from = (i.pos as usize).min(i.data.len());
                let data: Vec<u8> = i.data[from..].iter().take(n).copied().collect();
                i.starved |= data.is_empty() && n > 0;
                Got { data, place: Place::Input(from as u64), after: After::Input }
            }
            Src::PipeR(p) | Src::PipeRW(p) => {
                let q = m.sys.world.pipes.get(*p).ok_or(Out::Err(EBADF))?;
                if q.is_empty() && q.writers > 0 && n > 0 {
                    return Err(if block {
                        self.wait_file(m, c, id, POLLIN, None, 0, format!("data in pipe {p}"))?
                    } else {
                        Out::Err(EAGAIN)
                    });
                }
                Got { data: q.peek(q.front(n).0), place: Place::Stream(*p, q.pos()), after: After::Pipe(*p) }
            }
            Src::Sock(s) => self.sock_fetch(m, c, id, *s, n, 0)?,
            Src::Event { count, one_by_one } => {
                if n < 8 {
                    return Err(Out::Err(EINVAL));
                }
                if *count == 0 {
                    return Err(if block {
                        self.wait_file(m, c, id, POLLIN, None, 0, "an event counter".into())?
                    } else {
                        Out::Err(EAGAIN)
                    });
                }
                let (v, left) = if *one_by_one { (1, count - 1) } else { (*count, 0) };
                Got {
                    data: Order::here(m).of(v).to_vec(),
                    place: Place::Time,
                    after: After::Src(Src::Event { count: left, one_by_one: *one_by_one }),
                }
            }
            Src::Timer(t) => {
                if n < 8 {
                    return Err(Out::Err(EINVAL));
                }
                let k = t.fired(m.now());
                if k == 0 {
                    return Err(if block {
                        self.wait_file(m, c, id, POLLIN, None, 0, "a timer".into())?
                    } else {
                        Out::Err(EAGAIN)
                    });
                }
                let mut t = t.clone();
                t.read += k;
                Got { data: Order::here(m).of(k).to_vec(), place: Place::Time, after: After::Src(Src::Timer(t)) }
            }
            Src::Signals(set) => {
                if n < 128 {
                    return Err(Out::Err(EINVAL));
                }
                let set = *set;
                if !self.has_signal(m.tid(), set) {
                    return Err(if block {
                        self.wait_file(m, c, id, POLLIN, None, 0, "a signal".into())?
                    } else {
                        Out::Err(EAGAIN)
                    });
                }
                let mut data = vec![];
                while data.len() + 128 <= n {
                    let Some(i) = self.pick_signal(m, set) else { break };
                    data.extend(signal_record(c.abi(m), &i));
                    self.opens.get_mut(id).unwrap().acts += 1
                }
                Got { data, place: Place::Time, after: After::Nothing }
            }
            Src::Notify(q) => {
                let Some(first) = q.events.first() else {
                    return Err(if block {
                        self.wait_file(m, c, id, POLLIN, None, 0, "file changes".into())?
                    } else {
                        Out::Err(EAGAIN)
                    });
                };
                if first.len() > n {
                    return Err(Out::Err(EINVAL));
                }
                let (mut data, mut k) = (vec![], 0);
                for e in q.events.iter().take_while(|e| e.len() <= n) {
                    if data.len() + e.len() > n {
                        break;
                    }
                    data.extend_from_slice(e);
                    k += 1
                }
                Got { data, place: Place::Time, after: After::Notes(k) }
            }
            Src::Memory(pid) => {
                let pos = off.unwrap_or(o.pos);
                let Some(space) = self.space_of(m, *pid) else {
                    return Ok(Got { data: vec![], place: Place::Time, after });
                };
                let mut b = vec![0; n.min(1 << 20)];
                let k = m.in_space(space, |m| m.cpu.peek(pos, &mut b));
                if k == 0 && n > 0 {
                    return Err(Out::Err(EIO));
                }
                b.truncate(k);
                Got { data: b, place: Place::File(0, pos), after }
            }
            Src::Tty { .. } => self.tty_fetch(m, c, id, o, n)?,
            Src::Out(_) | Src::PipeW(_) => return Err(Out::Err(EBADF)),
            Src::Epoll(_) | Src::Process(_) => return Err(Out::Err(EINVAL)),
        })
    }

    pub(super) fn used(&mut self, m: &mut Machine, id: u32, after: After, k: usize) {
        match after {
            After::Nothing => {}
            After::Pos => self.opens.get_mut(id).unwrap().pos += k as u64,
            After::Input => m.sys.world.input.pos += k as u64,
            After::Pipe(p) => {
                if k > 0 {
                    let q = m.sys.world.pipes.get_mut(p).unwrap();
                    let gone = if q.packs.is_empty() { k } else { q.front(k).1 };
                    q.pull(gone);
                    self.room_again(m, p);
                }
            }
            After::Src(s) => {
                let o = self.opens.get_mut(id).unwrap();
                o.src = s;
                o.acts += 1 << 32;
                self.changed(m)
            }
            After::Packet(s) => self.packet_used(m, s),
            After::Stream(s) => self.stream_used(m, s, k),
            After::Tty(n, master) => self.tty_used(m, n, master, k),
            After::Notes(k) => {
                let o = self.opens.get_mut(id).unwrap();
                if let Src::Notify(q) = &mut o.src {
                    Arc::make_mut(q).events.drain(..k);
                    o.acts += k as u64
                }
            }
        }
    }

    pub(super) fn room_again(&mut self, m: &mut Machine, _pipe: u32) {
        if m.sys.threads.len() > 1 {
            m.yield_now()
        }
    }

    fn was_read(&mut self, m: &mut Machine, node: Id) {
        self.tell(m, node, IN_ACCESS);
        let now = m.unix();
        let n = m.sys.world.files.get(node).unwrap();
        if n.times[0] <= n.times[1] || now.saturating_sub(n.times[0]) > 86400 * crate::world::SEC {
            m.sys.world.files.get_mut(node).unwrap().times[0] = now
        }
    }

    pub(super) fn write(&mut self, m: &mut Machine, c: &Call, parts: &[(u64, u64)], off: Option<u64>) -> R {
        let (id, o) = self.open_of(m, c.a[0])?;
        if o.flags & 3 == 0 || o.flags & O_PATH != 0 {
            return no(EBADF);
        }
        if let Some(p) = off {
            if (p as i64) < 0 {
                return no(EINVAL);
            }
            if !seekable(&o.src) {
                return no(ESPIPE);
            }
        }
        if matches!(o.src, Src::Node(_) | Src::Out(_)) {
            return self.write_long(m, c, parts, off);
        }
        let done = c.waited().get(2).copied().unwrap_or(0);
        let data = Self::gather(m, parts, done, WAY)?;
        let len = wanted(parts, done, &data);
        if let Src::Tty { .. } = o.src {
            let r = self.tty_give(m, c, id, &o, &data).map(|(k, runs)| {
                runs.into_iter().for_each(|(from, n, place)| flow_out(m, parts, done + from as u64, n as u64, place));
                (k, None)
            });
            return self.finish_write(m, c, id, &o, parts, done, len, r);
        }
        let r = self.give(m, c, id, &o, &data, off).map(|(k, place)| (k, Some(place)));
        self.finish_write(m, c, id, &o, parts, done, len, r)
    }

    fn write_long(&mut self, m: &mut Machine, c: &Call, parts: &[(u64, u64)], off: Option<u64>) -> R {
        let all = sum(parts).min(AT_ONCE);
        let mut done = 0;
        loop {
            let (id, o) = self.open_of(m, c.a[0])?;
            if let (Src::Node(n), true) = (&o.src, done > 0) {
                let len = m.sys.world.files.get(*n).map_or(0, |n| n.len());
                let at =
                    if o.flags & O_APPEND != 0 { len } else { off.map_or(o.pos, |p| p.saturating_add(done as u64)) };
                if at >= self.proc(m).limits[1].0 {
                    return ret(done as u64);
                }
            }
            let want = PIECE.min(all - done);
            let r = Self::gather(m, parts, done as u64, want).and_then(|d| {
                let (k, place) = self.give(m, c, id, &o, &d, off.map(|p| p.saturating_add(done as u64)))?;
                Ok((k, place, d.len()))
            });
            match r {
                Ok((k, place, had)) => {
                    flow_out(m, parts, done as u64, k as u64, place);
                    done += k;
                    if k < had || had < want || done >= all {
                        return ret(done as u64);
                    }
                }
                Err(_) if done > 0 => return ret(done as u64),
                Err(e) => return Err(e),
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn finish_write(
        &mut self,
        m: &mut Machine,
        c: &Call,
        id: u32,
        o: &Open,
        parts: &[(u64, u64)],
        done: u64,
        len: usize,
        r: Result<(usize, Option<Place>), Out>,
    ) -> R {
        match r {
            Ok((k, place)) => {
                if let Some(p) = place {
                    flow_out(m, parts, done, k as u64, p)
                }
                let sum = done + k as u64;
                if k < len
                    && k > 0
                    && o.flags & O_NONBLOCK == 0
                    && matches!(o.src, Src::PipeW(_) | Src::PipeRW(_) | Src::Sock(_) | Src::Tty { .. })
                {
                    return self.wait_file(m, c, id, POLLOUT, None, sum, "room to write".into());
                }
                ret(sum)
            }
            Err(Out::Wait(w)) => Ok(Out::Wait(still(w, done))),
            Err(_) if done > 0 => ret(done),
            Err(e) => Err(e),
        }
    }

    pub(super) fn give(
        &mut self,
        m: &mut Machine,
        c: &Call,
        id: u32,
        o: &Open,
        data: &[u8],
        off: Option<u64>,
    ) -> Result<(usize, Place), Out> {
        let n = data.len();
        let block = o.flags & O_NONBLOCK == 0;
        Ok(match &o.src {
            Src::Node(node) => {
                let node = *node;
                let f = m.sys.world.files.get(node).ok_or(Out::Err(EBADF))?;
                match f.kind {
                    _ if self.queues.contains_key(&node) => return Err(Out::Err(EINVAL)),
                    Kind::File(_) => {}
                    Kind::Special(special::FULL) => return Err(Out::Err(ENOSPC)),
                    Kind::Special(d) if d & special::MADE != 0 => {
                        return self.made_write(m, d, data).map(|n| (n, Place::File(node, 0)))
                    }
                    _ => return Ok((n, Place::File(node, 0))),
                }
                let len = f.len();
                let pos = if o.flags & O_APPEND != 0 { len } else { off.unwrap_or(o.pos) };
                let mut n = n as u64;
                let limit = self.proc(m).limits[1].0;
                if n > 0 && pos >= limit {
                    let own = Info { sig: 25, pid: m.pid(), ..Default::default() };
                    self.send(m, own.pid, Some(m.tid()), own);
                    return Err(Out::Err(EFBIG));
                }
                n = n.min(limit - pos.min(limit));
                if pos.saturating_add(n) > MAX_FILE {
                    m.note("a file of the program would exceed 16 GB, which is refused", Sure::Partial);
                    return Err(Out::Err(EFBIG));
                }
                let seal = self.seals.get(&node).copied().unwrap_or(0);
                if seal & 0x18 != 0 || seal & 4 != 0 && pos + n > len {
                    return Err(Out::Err(EPERM));
                }
                if n > 0 {
                    m.file_write(node, pos, &data[..n as usize])?;
                    let f = m.sys.world.files.get_mut(node).unwrap();
                    if f.mode & 0o6000 != 0 {
                        f.mode &= !0o4000 & if f.mode & 0o10 != 0 { !0o2000 } else { !0 }
                    }
                    if pos == 0 || self.noted_write != Some(node) {
                        self.noted_write = Some(node);
                        let path = m.sys.world.files.path_of(node);
                        m.event(What::File { what: "wrote".into(), path: path.into() })
                    }
                    self.tell(m, node, IN_MODIFY);
                }
                if off.is_none() {
                    self.opens.get_mut(id).unwrap().pos = pos + n
                }
                (n as usize, Place::File(node, pos))
            }
            Src::Out(k) => {
                m.may_write(n as u64)?;
                let d = &mut m.sys.world.out[*k as usize - 1];
                let from = d.len();
                d.write(from, data);
                m.event(What::Output { to: *k, from, len: n as u64 });
                (n, Place::Out(*k, from))
            }
            Src::PipeW(p) | Src::PipeRW(p) => {
                let q = m.sys.world.pipes.get_mut(*p).ok_or(Out::Err(EBADF))?;
                if q.readers == 0 {
                    self.broken_pipe(m);
                    return Err(Out::Err(EPIPE));
                }
                let room = q.room();
                if n > 0 && (room == 0 || n <= PIPE_BUF && room < n) {
                    q.full = true;
                    return Err(if block {
                        self.wait_file(m, c, id, POLLOUT, None, 0, format!("room in pipe {p}"))?
                    } else {
                        Out::Err(EAGAIN)
                    });
                }
                self.keep(m, n.min(room))?;
                let q = m.sys.world.pipes.get_mut(*p).unwrap();
                let from = q.total;
                q.push(&data[..n.min(room)]);
                if o.flags & O_DIRECT != 0 {
                    let packs = Arc::make_mut(&mut q.packs);
                    (from..q.total)
                        .step_by(PIPE_BUF)
                        .for_each(|a| packs.push_back((a, q.total.min(a + PIPE_BUF as u64))))
                }
                q.full |= n >= room;
                m.yield_now();
                (n.min(room), Place::Stream(*p, from))
            }
            Src::Sock(s) => self.sock_give(m, c, id, *s, data, 0, None, vec![])?,
            Src::Tty { .. } => {
                let (k, runs) = self.tty_give(m, c, id, o, data)?;
                (k, runs.first().map_or(Place::Time, |r| r.2))
            }
            Src::Event { count, one_by_one } => {
                if n < 8 {
                    return Err(Out::Err(EINVAL));
                }
                let v = Order::here(m).u64(data);
                if v == u64::MAX {
                    return Err(Out::Err(EINVAL));
                }
                if v > u64::MAX - 1 - count {
                    let seen = [super::on::CHANGE, self.changes];
                    return Err(if block {
                        c.wait(None, "room in an event counter", &seen)?
                    } else {
                        Out::Err(EAGAIN)
                    });
                }
                let src = Src::Event { count: count + v, one_by_one: *one_by_one };
                let o = self.opens.get_mut(id).unwrap();
                o.src = src;
                o.acts += 1;
                m.yield_now();
                (8, Place::Time)
            }
            Src::Memory(pid) => {
                let pos = off.unwrap_or(o.pos);
                let Some(space) = self.space_of(m, *pid) else { return Ok((0, Place::Time)) };
                let k = m.in_space(space, |m| m.cpu.poke(pos, data));
                if k == 0 && n > 0 {
                    return Err(Out::Err(EIO));
                }
                if off.is_none() {
                    self.opens.get_mut(id).unwrap().pos = pos + k as u64
                }
                (k, Place::Time)
            }
            Src::Stdin | Src::PipeR(_) => return Err(Out::Err(EBADF)),
            _ => return Err(Out::Err(EINVAL)),
        })
    }

    pub(super) fn broken_pipe(&mut self, m: &mut Machine) {
        let (pid, uid) = (m.pid(), self.proc(m).uid[0]);
        self.send(m, pid, Some(m.tid()), Info { sig: SIGPIPE, pid, uid, ..Default::default() })
    }

    pub(super) fn space_of(&self, m: &Machine, pid: u32) -> Option<u32> {
        m.sys.threads.iter().find(|t| t.pid == pid && !t.dead).map(|t| t.space)
    }

    pub(super) fn vector_at(&mut self, m: &mut Machine, c: &Call, write: bool) -> R {
        let two = c.name.ends_with('2');
        let off = c.pair(3);
        let mut flags = if two { c.a[5] as u32 } else { 0 };
        let off = if two && off == u64::MAX { None } else { Some(off) };
        if flags & !0x1f != 0 {
            return no(EOPNOTSUPP);
        }
        let v = Self::parts(m, c, c.a[1], c.a[2])?;
        let (id, o) = self.open_of(m, c.a[0])?;
        if write && flags & 0x10 != 0 && o.flags & O_APPEND == 0 {
            // `RWF_APPEND`
            self.opens.get_mut(id).unwrap().flags |= O_APPEND;
            let r = self.write(m, c, &v, off);
            self.opens.get_mut(id).unwrap().flags &= !O_APPEND;
            return r;
        }
        if flags & 8 != 0 && !write && !matches!(o.src, Src::Node(_)) && o.flags & O_NONBLOCK == 0 {
            // `RWF_NOWAIT`
            self.opens.get_mut(id).unwrap().flags |= O_NONBLOCK;
            let r = self.read(m, c, &v, off);
            self.opens.get_mut(id).unwrap().flags &= !O_NONBLOCK;
            return r;
        }
        flags &= 8;
        let _ = flags;
        if write {
            self.write(m, c, &v, off)
        } else {
            self.read(m, c, &v, off)
        }
    }

    pub(super) fn seek(&mut self, m: &mut Machine, fd: u64, off: i64, whence: u64) -> R {
        let (id, o) = self.open_of(m, fd)?;
        if o.flags & O_PATH != 0 {
            return no(EBADF);
        }
        let len = match &o.src {
            Src::Node(n) => match m.sys.world.files.get(*n).map(|n| (&n.kind, n.len())) {
                Some((Kind::File(_), l)) => l as i64,
                Some((Kind::Special(d), _)) if d & special::MADE == 0 => return ok(),
                Some((Kind::Special(_), _)) if whence == 2 => return no(EINVAL),
                Some((Kind::Dir(_), _)) => i64::MAX,
                _ => 0,
            },
            Src::Memory(_) => i64::MAX,
            Src::Event { .. } | Src::Timer(_) | Src::Signals(_) | Src::Epoll(_) | Src::Process(_) => return ok(),
            _ => return no(ESPIPE),
        };
        let hole = |data: bool| match &o.src {
            Src::Node(n) => m.sys.world.files.get(*n).and_then(|n| n.data()).map(|d| d.next(off as u64, data) as i64),
            _ => None,
        };
        let to = match whence {
            0 => Some(off),
            1 => (o.pos as i64).checked_add(off),
            2 => len.checked_add(off),
            3 | 4 if off >= 0 && off < len => match hole(whence == 3) {
                Some(to) if whence == 3 && to >= len => return no(ENXIO),
                to => to,
            },
            3 | 4 => return no(ENXIO),
            _ => return no(EINVAL),
        };
        match to {
            Some(to) if to >= 0 || matches!(o.src, Src::Memory(_)) => {
                self.opens.get_mut(id).unwrap().pos = to as u64;
                ret(to as u64)
            }
            Some(_) => no(EINVAL),
            None => no(EOVERFLOW),
        }
    }

    pub(super) fn seek_long(&mut self, m: &mut Machine, c: &Call) -> R {
        let [fd, high, low, to, whence, _] = c.a;
        match self.seek(m, fd, (high << 32 | low & 0xffff_ffff) as i64, whence)? {
            Out::Ret(v) => {
                m.cpu.set_u64(to, v)?;
                ok()
            }
            o => Ok(o),
        }
    }

    fn position(m: &mut Machine, at: u64, size: usize) -> Result<Option<u64>, Out> {
        if at == 0 {
            return Ok(None);
        }
        let v = m.cpu.get_n(at, size)?;
        if size == 8 && (v as i64) < 0 {
            return Err(Out::Err(EINVAL));
        }
        Ok(Some(v))
    }

    pub(super) fn sendfile(&mut self, m: &mut Machine, c: &Call) -> R {
        let [out, from, at, n, ..] = c.a;
        let size = if c.name == "sendfile32" { 4 } else { 8 };
        let (iid, i) = self.open_of(m, from)?;
        let (oid, o) = self.open_of(m, out)?;
        if i.flags & 3 == O_WRONLY || o.flags & 3 == 0 {
            return no(EBADF);
        }
        let off = Self::position(m, at, size)?;
        if off.is_some() && !seekable(&i.src) {
            return no(ESPIPE);
        }
        if !matches!(i.src, Src::Node(_)) || o.flags & O_APPEND != 0 && matches!(o.src, Src::Node(_)) {
            return no(EINVAL);
        }
        let done = c.waited().get(2).copied().unwrap_or(0);
        let g = self.fetch(m, c, iid, &i, ((n.min(MOST) - done) as usize).min(1 << 20), off)?;
        let r = self.give(m, c, oid, &o, &g.data, None);
        self.moved(m, c, (oid, &o), (iid, g.after, at, off, size), done, n.min(MOST), g.data.len(), r)
    }

    #[allow(clippy::too_many_arguments)]
    fn moved(
        &mut self,
        m: &mut Machine,
        c: &Call,
        (oid, o): (u32, &Open),
        (iid, after, at, off, size): (u32, After, u64, Option<u64>, usize),
        done: u64,
        n: u64,
        had: usize,
        r: Result<(usize, Place), Out>,
    ) -> R {
        let k = match r {
            Ok((k, _)) => k,
            Err(Out::Wait(w)) => return Ok(Out::Wait(still(w, done))),
            Err(_) if done > 0 => return ret(done),
            Err(e) => return Err(e),
        };
        if let Some(p) = off {
            m.cpu.set_n(at, p + k as u64, size)?;
        }
        self.used(m, iid, after, k);
        let sum = done + k as u64;
        if had > 0 && sum < n {
            let ready = if o.flags & O_NONBLOCK == 0 { POLLOUT } else { return ret(sum) };
            return self.wait_file(m, c, oid, ready, None, sum, "room to write".into());
        }
        ret(sum)
    }

    pub(super) fn splice(&mut self, m: &mut Machine, c: &Call) -> R {
        let [from, from_at, to, to_at, n, flags] = c.a;
        if flags & !0xf != 0 {
            return no(EINVAL);
        }
        if n == 0 {
            return ok();
        }
        let (iid, mut i) = self.open_of(m, from)?;
        let (oid, mut o) = self.open_of(m, to)?;
        if i.flags & 3 == O_WRONLY || o.flags & 3 == 0 {
            return no(EBADF);
        }
        let pipe = |s: &Src| match s {
            Src::PipeR(p) | Src::PipeW(p) | Src::PipeRW(p) => Some(*p),
            _ => None,
        };
        let (ip, op) = (pipe(&i.src), pipe(&o.src));
        if matches!(i.src, Src::Stdin) && matches!(o.src, Src::Out(_)) || ip.is_some() && ip == op {
            return no(EINVAL);
        }
        if ip.is_none() && op.is_none() && !matches!(i.src, Src::Stdin) && !matches!(o.src, Src::Out(_)) {
            return no(EINVAL);
        }
        if from_at != 0 && (ip.is_some() || matches!(i.src, Src::Stdin))
            || to_at != 0 && (op.is_some() || matches!(o.src, Src::Out(_)))
        {
            return no(ESPIPE);
        }
        if matches!(o.src, Src::Node(_)) && o.flags & O_APPEND != 0 {
            return no(EINVAL);
        }
        if flags & 2 != 0 {
            i.flags |= O_NONBLOCK;
            o.flags |= O_NONBLOCK
        }
        let (ioff, ooff) = (Self::position(m, from_at, 8)?, Self::position(m, to_at, 8)?);
        let room =
            op.and_then(|p| m.sys.world.pipes.get(p)).filter(|p| p.readers > 0).map_or(1 << 20, |p| p.room().max(1));
        let g = self.fetch(m, c, iid, &i, (n as usize).min(room).min(1 << 20), ioff)?;
        if g.data.is_empty() {
            return ok();
        }
        let mut data = &g.data[..];
        if let Some(q) = op.and_then(|p| m.sys.world.pipes.get(p)) {
            if q.room() > 0 {
                data = &data[..data.len().min(q.room())]
            }
        }
        let (k, _) = self.give(m, c, oid, &o, data, ooff)?;
        if let Some(p) = ioff {
            m.cpu.set_u64(from_at, p + k as u64)?;
        }
        if let Some(p) = ooff {
            m.cpu.set_u64(to_at, p + k as u64)?;
        }
        self.used(m, iid, g.after, k);
        ret(k as u64)
    }

    pub(super) fn tee(&mut self, m: &mut Machine, c: &Call) -> R {
        let [from, to, n, flags, ..] = c.a;
        let (iid, mut i) = self.open_of(m, from)?;
        let (oid, mut o) = self.open_of(m, to)?;
        let (Src::PipeR(a) | Src::PipeRW(a), Src::PipeW(b) | Src::PipeRW(b)) = (&i.src, &o.src) else {
            return no(if i.flags & 3 == O_WRONLY || o.flags & 3 == 0 { EBADF } else { EINVAL });
        };
        if a == b || flags & !0xf != 0 {
            return no(EINVAL);
        }
        let room = m.sys.world.pipes.get(*b).map_or(0, |p| p.room());
        if flags & 2 != 0 {
            i.flags |= O_NONBLOCK;
            o.flags |= O_NONBLOCK
        }
        let g = self.fetch(m, c, iid, &i, (n as usize).min(room.max(1)), None)?;
        let (k, _) = self.give(m, c, oid, &o, &g.data, None)?;
        ret(k as u64)
    }

    pub(super) fn vmsplice(&mut self, m: &mut Machine, c: &Call) -> R {
        let (_, o) = self.open_of(m, c.a[0])?;
        let v = Self::parts(m, c, c.a[1], c.a[2])?;
        match o.src {
            Src::PipeR(_) | Src::Stdin => self.read(m, c, &v, None),
            Src::PipeW(_) | Src::PipeRW(_) | Src::Out(_) => self.write(m, c, &v, None),
            _ => no(EBADF),
        }
    }

    pub(super) fn copy_range(&mut self, m: &mut Machine, c: &Call) -> R {
        let [from, from_at, to, to_at, n, flags] = c.a;
        if flags != 0 {
            return no(EINVAL);
        }
        let (iid, i) = self.open_of(m, from)?;
        let (oid, o) = self.open_of(m, to)?;
        if i.flags & 3 == O_WRONLY || o.flags & 3 == 0 || o.flags & O_APPEND != 0 {
            return no(EBADF);
        }
        let (Src::Node(a), Src::Node(b)) = (&i.src, &o.src) else { return no(EINVAL) };
        for id in [a, b] {
            match m.sys.world.files.get(*id).map(|n| &n.kind) {
                Some(Kind::File(_)) => {}
                Some(Kind::Dir(_)) => return no(EISDIR),
                _ => return no(EINVAL),
            }
        }
        let (ioff, ooff) = (Self::position(m, from_at, 8)?, Self::position(m, to_at, 8)?);
        if a == b {
            let (x, y) = (ioff.unwrap_or(i.pos), ooff.unwrap_or(o.pos));
            if x.abs_diff(y) < n {
                return no(EINVAL);
            }
        }
        let g = self.fetch(m, c, iid, &i, (n.min(MOST) as usize).min(AT_ONCE), ioff)?;
        let (k, _) = self.give(m, c, oid, &o, &g.data, ooff)?;
        if let Some(p) = ioff {
            m.cpu.set_u64(from_at, p + k as u64)?;
        }
        if let Some(p) = ooff {
            m.cpu.set_u64(to_at, p + k as u64)?;
        }
        self.used(m, iid, g.after, k);
        ret(k as u64)
    }

    pub(super) fn dup_to(&mut self, m: &mut Machine, c: &Call) -> R {
        let [from, to, flags, ..] = c.a;
        let three = c.name == "dup3";
        if three && (flags as u32 & !O_CLOEXEC != 0 || from as u32 == to as u32) {
            return no(EINVAL);
        }
        let f = self.fd(m, from)?;
        if to as u32 as u64 >= self.proc(m).limits[7].0 {
            return no(EBADF);
        }
        if from as u32 == to as u32 {
            return ret(to as u32 as u64);
        }
        // count the new reference first, the old descriptor may hold the last one
        self.opens.get_mut(f.open).unwrap().refs += 1;
        self.close_fd(m, to as u32);
        let r = self.fd_new(m, f.open, three && flags as u32 & O_CLOEXEC != 0, to as u32);
        self.opens.get_mut(f.open).unwrap().refs -= 1;
        ret(r? as u64)
    }

    pub(super) fn close_range(&mut self, m: &mut Machine, c: &Call) -> R {
        let (from, to, flags) = (c.a[0] as u32, c.a[1] as u32, c.a[2] as u32);
        if from > to || flags & !6 != 0 {
            return no(EINVAL);
        }
        let list: Vec<u32> = self.proc(m).fds.range(from..=to).map(|(k, _)| *k).collect();
        for fd in list {
            if flags & 4 != 0 {
                Arc::make_mut(&mut self.proc(m).fds).get_mut(&fd).unwrap().cloexec = true
            } else {
                self.close_fd(m, fd);
            }
        }
        ok()
    }

    pub(super) fn pipe(&mut self, m: &mut Machine, to: Option<u64>, flags: u32) -> R {
        if flags & !(O_NONBLOCK | O_CLOEXEC | O_DIRECT) != 0 {
            return no(EINVAL);
        }
        let p = m.sys.world.add_pipe(Pipe { readers: 1, writers: 1, came: [1, 1], ..Pipe::new() });
        let (keep, close) = (flags & (O_NONBLOCK | O_DIRECT), flags & O_CLOEXEC != 0);
        let name = format!("pipe:[{}]", pipe_ino(p));
        let r = self.open_new(m, Src::PipeR(p), keep, &name);
        let w = self.open_new(m, Src::PipeW(p), keep | O_WRONLY, &name);
        self.pair_out(m, to, [r, w], close)
    }

    pub(super) fn pair_out(&mut self, m: &mut Machine, to: Option<u64>, open: [u32; 2], cloexec: bool) -> R {
        let one = self.fd_new(m, open[0], cloexec, 0);
        let two = one.as_ref().ok().map(|_| self.fd_new(m, open[1], cloexec, 0));
        let r = match (&one, &two) {
            (Ok(a), Some(Ok(b))) => {
                let o = Order::here(m);
                match to {
                    Some(to) => m.cpu.write(to, &[o.of(*a), o.of(*b)].concat()).map_err(|_| EFAULT),
                    None => {
                        Abi::here(m).second_answer(&mut m.cpu.regs, *b as u64);
                        return ret(*a as u64);
                    }
                }
            }
            _ => Err(EMFILE),
        };
        let Err(e) = r else { return ok() };
        for (o, f) in open.into_iter().zip([one.ok(), two.and_then(|t| t.ok())]) {
            match f {
                Some(fd) => {
                    self.close_fd(m, fd);
                }
                None => {
                    self.opens.get_mut(o).unwrap().refs = 1;
                    self.release(m, o)
                }
            }
        }
        no(e)
    }

    pub(super) fn fcntl(&mut self, m: &mut Machine, c: &Call) -> R {
        let [fd, cmd, arg, ..] = c.a;
        let f = self.fd(m, fd)?;
        let o = self.opens.get(f.open).unwrap().clone();
        if o.flags & O_PATH != 0 && !matches!(cmd as u32, 0..=3 | 1030) {
            return no(EBADF);
        }
        match cmd as u32 {
            0 | 1030 => {
                if arg as u32 as u64 >= self.proc(m).limits[7].0 {
                    return no(EINVAL);
                }
                ret(self.fd_new(m, f.open, cmd == 1030, arg as u32)? as u64)
            }
            1 => ret(f.cloexec as u64),
            2 => {
                Arc::make_mut(&mut self.proc(m).fds).get_mut(&(fd as u32)).unwrap().cloexec = arg & 1 != 0;
                ok()
            }
            3 => {
                let large = matches!(o.src, Src::Node(_)) && self.proc(m).bits == 64;
                ret(c.abi(m).open_out((o.flags | if large { O_LARGEFILE } else { 0 }) as u64))
            }
            4 => {
                let may = O_APPEND | O_NONBLOCK | O_DIRECT | 0x2000 | 0x40000;
                let arg = c.abi(m).open_in(arg);
                let o = self.opens.get_mut(f.open).unwrap();
                o.flags = o.flags & !may | arg as u32 & may;
                ok()
            }
            5..=7 | 12..=14 | 36..=38 => self.lock_call(m, c, f.open, &o),
            8 | 10 => {
                if arg != 0 {
                    m.note("signals for readable files (SIGIO) are not sent", Sure::Partial)
                }
                ok()
            }
            9 | 11 => ok(),
            1024 => no(if arg == 2 { EAGAIN } else { EINVAL }),
            1025 => ret(2),
            1026 => {
                m.note("signals for directory changes (F_NOTIFY) are not sent", Sure::Partial);
                ok()
            }
            1031 | 1032 => {
                let (Src::PipeR(p) | Src::PipeW(p) | Src::PipeRW(p)) = o.src else {
                    return if matches!(o.src, Src::Stdin | Src::Out(_)) { ret(65536) } else { no(EBADF) };
                };
                let all: usize = if cmd == 1031 { m.sys.world.pipes.iter().map(|p| p.1.cap).sum() } else { 0 };
                let p = m.sys.world.pipes.get_mut(p).ok_or(Out::Err(EBADF))?;
                if cmd == 1031 {
                    let size = (arg as u32 as usize).max(4096).checked_next_power_of_two().unwrap_or(0);
                    if arg as u32 > 1 << 31 || size == 0 {
                        return no(EINVAL);
                    }
                    if size > 1 << 20 || size > p.cap && all + size > 64 << 20 {
                        return no(EPERM);
                    }
                    if size < p.len() {
                        return no(EBUSY);
                    }
                    p.cap = size
                }
                ret(p.cap as u64)
            }
            1033 | 1034 => {
                let Src::Node(id) = o.src else { return no(EINVAL) };
                let Some(have) = self.seals.get(&id).copied() else { return no(EINVAL) };
                if cmd == 1034 {
                    return ret(have as u64);
                }
                if o.flags & 3 == 0 || have & 1 != 0 {
                    return no(EPERM);
                }
                if arg & !0x3f != 0 {
                    return no(EINVAL);
                }
                Arc::make_mut(&mut self.seals).insert(id, have | arg as u32);
                ok()
            }
            1035..=1040 => ok(),
            _ => no(EINVAL),
        }
    }

    pub(super) fn flock(&mut self, m: &mut Machine, c: &Call) -> R {
        let (id, o) = self.open_of(m, c.a[0])?;
        let Src::Node(node) = o.src else { return no(EBADF) };
        self.flock_node(m, c, id, node)
    }

    pub(super) fn ioctl(&mut self, m: &mut Machine, c: &Call) -> R {
        let [fd, cmd, arg, ..] = c.a;
        let f = self.fd(m, fd)?;
        let o = self.opens.get(f.open).unwrap().clone();
        if o.flags & O_PATH != 0 {
            return no(EBADF);
        }
        if let Some(r) = self.tty_ioctl(m, c, &o)? {
            return Ok(r);
        }
        match cmd as u32 {
            0x5450 | 0x5451 => {
                Arc::make_mut(&mut self.proc(m).fds).get_mut(&(fd as u32)).unwrap().cloexec = cmd == 0x5451;
                ok()
            }
            0x5421 => {
                let on = m.cpu.get_u32(arg)? != 0;
                let o = self.opens.get_mut(f.open).unwrap();
                o.flags = o.flags & !O_NONBLOCK | if on { O_NONBLOCK } else { 0 };
                ok()
            }
            0x541b => {
                let n = match &o.src {
                    Src::PipeR(p) | Src::PipeW(p) | Src::PipeRW(p) => {
                        m.sys.world.pipes.get(*p).map_or(0, |p| p.len()) as u64
                    }
                    Src::Stdin => m.sys.world.input.data.len() as u64 - m.sys.world.input.pos,
                    Src::Node(id) => match m.sys.world.files.get(*id) {
                        Some(n) if matches!(n.kind, Kind::File(_)) => n.len().wrapping_sub(o.pos),
                        _ => return no(ENOTTY),
                    },
                    Src::Sock(s) => self.sock_waiting(m, *s) as u64,
                    Src::Notify(q) => q.events.iter().map(|e| e.len() as u64).sum(),
                    _ => return no(ENOTTY),
                };
                m.cpu.set_u32(arg, n as u32)?;
                ok()
            }
            0x5411 if matches!(o.src, Src::Sock(_)) => {
                m.cpu.set_u32(arg, 0)?;
                ok()
            }
            k @ (0x8900..=0x89ff) if matches!(o.src, Src::Sock(_)) => self.interface(m, k, arg, c.bits),
            2 => {
                m.cpu.set_u32(arg, 4096)?;
                ok()
            }
            // `FICLONE`, `FICLONERANGE`, `FS_IOC_FIEMAP`
            0x4004_9409 | 0x4020_940d | 0xc020_660b => no(EOPNOTSUPP),
            0x8008_6601 | 0x8004_6601 if matches!(o.src, Src::Node(_)) => {
                m.cpu.set_u32(arg, 0x80000)?;
                ok()
            }
            _ if !matches!(&o.src, Src::Node(id) if m.sys.world.files.get(*id).is_some_and(|n| matches!(n.kind, Kind::Special(_)))) => {
                no(ENOTTY)
            }
            0x5400..=0x54ff => no(ENOTTY),
            _ => unknown("this device ioctl is not supported"),
        }
    }

    pub(super) fn sync(&mut self, m: &mut Machine, c: &Call) -> R {
        let (_, o) = self.open_of(m, c.a[0])?;
        match o.src {
            _ if o.flags & O_PATH != 0 => no(EBADF),
            Src::Node(_) => ok(),
            _ if c.name == "syncfs" => ok(),
            _ if c.name == "sync_file_range" => no(ESPIPE),
            _ => no(EINVAL),
        }
    }

    pub(super) fn advise_file(&mut self, m: &mut Machine, c: &Call) -> R {
        let (_, o) = self.open_of(m, c.a[0])?;
        let advice = match (c.name, c.bits) {
            ("readahead", _) => 0,
            ("fadvise64", 64) => c.a[3],
            ("fadvise64", _) => c.a[4],
            _ => c.a[5],
        };
        match o.src {
            _ if c.name == "readahead" && o.flags & 3 == O_WRONLY => no(EBADF),
            Src::Node(_) if advice > 7 => no(EINVAL),
            Src::Node(_) => ok(),
            _ if c.name == "readahead" => no(EINVAL),
            _ => no(ESPIPE),
        }
    }

    pub(super) fn eventfd(&mut self, m: &mut Machine, count: u32, flags: u32) -> R {
        if flags & !(1 | O_NONBLOCK | O_CLOEXEC) != 0 {
            return no(EINVAL);
        }
        let src = Src::Event { count: count as u64, one_by_one: flags & 1 != 0 };
        ret(self.fd_for(m, src, O_RDWR | flags & O_NONBLOCK, flags & O_CLOEXEC != 0, "anon_inode:[eventfd]")? as u64)
    }

    pub(super) fn getrandom(&mut self, m: &mut Machine, c: &Call) -> R {
        let [at, n, flags, ..] = c.a;
        if flags & !7 != 0 || flags & 6 == 6 {
            return no(EINVAL);
        }
        let n = n.min(0x1ff_ffff);
        let mut done = 0;
        while done < n {
            let k = (n - done).min(65536);
            let v = random(m, k as usize);
            if m.cpu.write(at + done, &v).is_err() {
                return if done > 0 { ret(done) } else { no(EFAULT) };
            }
            done += k
        }
        m.flow(at, n, true, Place::Random);
        ret(n)
    }

    pub(super) fn drop_locks(&mut self, m: &mut Machine, id: Id, who: lock::Owner) {
        let old = self.locks.len();
        if self.locks.iter().any(|l| l.node == id && l.owner == who) {
            Arc::make_mut(&mut self.locks).retain(|l| l.node != id || l.owner != who);
        }
        if self.locks.len() != old {
            self.changed(m)
        }
    }
}

fn flow_out(m: &mut Machine, parts: &[(u64, u64)], mut skip: u64, mut n: u64, place: Place) {
    let mut at = 0;
    for (a, l) in parts {
        let s = skip.min(*l);
        skip -= s;
        let k = (l - s).min(n);
        m.flow(a + s, k, false, after(place, at));
        n -= k;
        at += k
    }
}

fn still(mut w: Wait, done: u64) -> Wait {
    let mut what = w.what.to_vec();
    if let Some(d) = what.get_mut(2) {
        *d = done
    }
    w.what = what.into();
    w
}

pub fn pipe_ino(p: u32) -> u64 {
    38_000 + p as u64
}

pub fn sock_ino(s: u32) -> u64 {
    51_000 + s as u64
}

pub fn random(m: &mut Machine, n: usize) -> Vec<u8> {
    let o = Order::here(m);
    (0..n.div_ceil(8)).flat_map(|_| o.of(m.cpu.random())).take(n).collect()
}

pub fn after(p: Place, n: u64) -> Place {
    match p {
        Place::Input(x) => Place::Input(x + n),
        Place::Out(k, x) => Place::Out(k, x + n),
        Place::File(f, x) => Place::File(f, x + n),
        Place::Stream(s, x) => Place::Stream(s, x + n),
        p => p,
    }
}

fn seekable(s: &Src) -> bool {
    matches!(s, Src::Node(_) | Src::Memory(_) | Src::Event { .. } | Src::Timer(_))
}

fn signal_record(abi: &Abi, i: &Info) -> [u8; 128] {
    let (o, facts) = (abi.order(), abi.facts());
    let mut b = [0u8; 128];
    let mut p = |at: usize, v: u64, n: usize| b[at..at + n].copy_from_slice(&o.cut(v, n));
    p(0, facts.to(Fact::Sig, i.sig) as u64, 4);
    p(8, facts.to(Fact::Code, i.code as u32) as u64, 4);
    if i.code > 0 && i.sig != 17 {
        p(64, i.value, 8);
        return b;
    }
    if i.code == super::signal::SI_TIMER {
        p(24, i.pid as u64, 4);
        p(32, i.uid as u64, 4);
    } else {
        p(12, i.pid as u64, 4);
        p(16, i.uid as u64, 4);
    }
    if i.sig == 17 {
        p(40, if i.code == 1 { i.value } else { facts.to(Fact::Sig, i.value as u32) as u64 }, 4);
        p(48, i.more[0], 8);
        p(56, i.more[1], 8);
    } else {
        p(44, abi.first_int(i.value) as u64, 4);
        p(48, i.value, 8);
    }
    b
}
