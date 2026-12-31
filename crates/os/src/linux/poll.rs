//! Readiness: poll, select, epoll, and signal descriptors.

use super::abi::Turn;
use super::err::*;
use super::facts::Fact;
use super::io::{O_CLOEXEC, O_NONBLOCK, O_PATH, O_RDWR};
use super::order::{Order, Words};
use super::{no, ok, on, ret, Call, Linux, Open, Out, Src, R};
use crate::machine::{Machine, Wait};
use crate::vfs::Kind;
use crate::world::SEC;
use pretend_keep::Keep;
use std::collections::BTreeMap;
use std::sync::Arc;

pub const POLLIN: u32 = 1;
pub const POLLPRI: u32 = 2;
pub const POLLOUT: u32 = 4;
pub const POLLERR: u32 = 8;
pub const POLLHUP: u32 = 0x10;
const POLLNVAL: u32 = 0x20;
pub const POLLRDNORM: u32 = 0x40;
const POLLRDBAND: u32 = 0x80;
pub const POLLWRNORM: u32 = 0x100;
const POLLWRBAND: u32 = 0x200;
pub const POLLRDHUP: u32 = 0x2000;
const ALWAYS: u32 = POLLERR | POLLHUP;
const READS: u32 = POLLIN | POLLPRI | POLLRDNORM | POLLRDBAND | POLLRDHUP;
const WRITES: u32 = POLLOUT | POLLWRNORM | POLLWRBAND;

const EXCLUSIVE: u32 = 1 << 28;
const ONESHOT: u32 = 1 << 30;
const EDGE: u32 = 1 << 31;
/// `EP_PRIVATE_BITS`: what remains of the event mask after `EPOLLONESHOT` has fired.
const HOW: u32 = 0xf000_0000;

#[derive(Clone, Default, Keep)]
pub struct Items {
    list: BTreeMap<(u32, u32), Item>,
}

#[derive(Clone, Keep)]
struct Item {
    events: u32,
    data: u64,
    seen: Option<[u64; 2]>,
    turn: u64,
}

impl Linux {
    pub(super) fn events(&self, m: &Machine, o: &Open, tid: u32) -> u32 {
        self.events_in(m, o, tid, 0)
    }

    fn events_in(&self, m: &Machine, o: &Open, tid: u32, depth: u32) -> u32 {
        const IN: u32 = POLLIN | POLLRDNORM;
        const OUT: u32 = POLLOUT | POLLWRNORM;
        let when = |b: bool, v: u32| if b { v } else { 0 };
        if o.flags & O_PATH != 0 {
            return POLLNVAL;
        }
        let read = |p: u32| {
            m.sys
                .world
                .pipes
                .get(p)
                .map_or(POLLHUP, |p| when(!p.is_empty(), IN) | when(p.writers == 0 && p.came[1] != o.pos, POLLHUP))
        };
        let write = |p: u32| {
            m.sys.world.pipes.get(p).map_or(POLLERR, |p| when(p.room() >= 4096, OUT) | when(p.readers == 0, POLLERR))
        };
        match &o.src {
            Src::Node(id) => self.queues.get(id).map_or(IN | OUT, |q| q.events()),
            Src::Memory(_) => IN | OUT,
            Src::Stdin => {
                let i = &m.sys.world.input;
                if i.pos < i.data.len() as u64 {
                    IN
                } else {
                    POLLHUP
                }
            }
            Src::Out(_) => OUT,
            Src::PipeR(p) => read(*p),
            Src::PipeW(p) => write(*p),
            Src::PipeRW(p) => read(*p) | write(*p),
            Src::Sock(s) => self.sock_events(m, *s),
            Src::Event { count, .. } => when(*count > 0, POLLIN) | when(*count < u64::MAX - 1, POLLOUT),
            Src::Timer(t) => when(t.fired(m.now()) > 0, POLLIN),
            Src::Signals(set) => when(self.has_signal(tid, *set), POLLIN),
            Src::Notify(q) => when(!q.events.is_empty(), IN),
            Src::Process(p) => when(self.procs.get(p).is_none_or(|p| p.gone.is_some()), IN),
            Src::Tty { pty, master, .. } => self.tty_events(m, *pty, *master),
            Src::Epoll(l) => {
                when(depth < 6 && l.list.iter().any(|(k, i)| self.item(m, k.1, i, tid, depth + 1) != 0), IN)
            }
        }
    }

    fn pulse(&self, m: &Machine, o: &Open, depth: u32) -> [u64; 2] {
        let read = |p: u32| m.sys.world.pipes.get(p).map_or(1, |p| p.total * 2 + (p.writers == 0) as u64);
        let write = |p: u32| m.sys.world.pipes.get(p).map_or(1, |p| p.freed * 2 + (p.readers == 0) as u64);
        match &o.src {
            Src::PipeR(p) => [read(*p), 0],
            Src::PipeW(p) => [0, write(*p)],
            Src::PipeRW(p) => [read(*p), write(*p)],
            Src::Stdin => [(m.sys.world.input.pos >= m.sys.world.input.data.len() as u64) as u64, 0],
            Src::Sock(s) => self.sock_pulse(m, *s),
            Src::Node(id) => self.queues.get(id).map_or([0, 0], |q| q.pulse()),
            Src::Tty { pty, master, .. } => self.tty_pulse(m, *pty, *master),
            Src::Event { .. } => [o.acts & 0xffff_ffff, o.acts >> 32],
            Src::Timer(t) => [(t.fired(m.now()) + t.read).wrapping_add(o.acts << 32), 0],
            Src::Signals(set) => {
                let waiting =
                    |p: &super::Proc| p.pending.iter().filter(|i| set & super::signal::bit(i.sig) != 0).count() as u64;
                let own: u64 = self.procs.values().map(waiting).sum();
                [o.acts + own, 0]
            }
            Src::Notify(q) => [o.acts + q.events.len() as u64, 0],
            Src::Process(p) => [self.procs.get(p).is_none_or(|p| p.gone.is_some()) as u64, 0],
            Src::Epoll(l) if depth < 6 => {
                let inner = l.list.keys().filter_map(|k| self.opens.get(k.1));
                [inner.fold(0, |a: u64, o| self.pulse(m, o, depth + 1).iter().fold(a, |a, p| a.wrapping_add(*p))), 0]
            }
            _ => [0, 0],
        }
    }

    fn item(&self, m: &Machine, open: u32, i: &Item, tid: u32, depth: u32) -> u32 {
        if i.events & !HOW == 0 {
            return 0;
        }
        let Some(o) = self.opens.get(open) else { return 0 };
        let now = self.events_in(m, o, tid, depth) & (i.events & !HOW | ALWAYS);
        if now == 0 || i.events & EDGE == 0 {
            return now;
        }
        let new = match i.seen {
            None => true,
            Some(old) => {
                let p = self.pulse(m, o, depth);
                p[0] != old[0] && i.events & READS != 0
                    || p[1] != old[1] && i.events & WRITES != 0
                    || now & ALWAYS != 0 && p != old
            }
        };
        if new {
            now
        } else {
            0
        }
    }

    fn next_expiry(&self, m: &Machine, open: u32, events: u32, depth: u32) -> Option<u64> {
        if events & READS == 0 {
            return None;
        }
        match &self.opens.get(open)?.src {
            Src::Timer(t) => t.next(m.now()),
            Src::Epoll(l) if depth < 6 => {
                l.list.iter().filter_map(|(k, i)| self.next_expiry(m, k.1, i.events, depth + 1)).min()
            }
            _ => None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn wait_file(
        &mut self,
        m: &mut Machine,
        c: &Call,
        open: u32,
        events: u32,
        until: Option<u64>,
        done: u64,
        on: String,
    ) -> R {
        let look = until.into_iter().chain(self.next_expiry(m, open, events, 0)).min();
        c.wait(look, on, &[on::POLL, until.unwrap_or(u64::MAX), done, open as u64, (events | ALWAYS) as u64])
    }

    fn wait_files(&mut self, m: &mut Machine, c: &Call, list: &[(u32, u32)], until: Option<u64>) -> R {
        let timers = list.iter().filter_map(|(o, e)| self.next_expiry(m, *o, *e, 0));
        let look = until.into_iter().chain(timers).min();
        let mut what = vec![on::POLL, until.unwrap_or(u64::MAX), 0];
        what.extend(list.iter().flat_map(|(o, e)| [*o as u64, *e as u64]));
        let mut names: Vec<String> = list.iter().take(6).map(|(o, _)| self.open_name(m, *o)).collect();
        if list.len() > 6 {
            names.push(format!("{} more", list.len() - 6))
        }
        let text = match names.len() {
            0 => "a timeout".into(),
            1 => names.remove(0),
            _ => format!("one of {}", names.join(", ")),
        };
        c.wait(look, text, &what)
    }

    fn wait_until(&self, m: &mut Machine, c: &Call, at: u64) -> Result<Option<u64>, Out> {
        if c.old.is_some() {
            return Ok(c.limit(None));
        }
        if at == 0 {
            return Ok(None);
        }
        Ok(Some(m.now().saturating_add(c.time(m, at)?)))
    }

    fn wait_ms(&self, m: &Machine, c: &Call, ms: u64) -> Option<u64> {
        let ms = ms as i32;
        c.limit(if ms < 0 { None } else { Some(m.now() + ms as u64 * 1_000_000) })
    }

    pub(super) fn time_left(&mut self, m: &mut Machine, c: &Call, until: Option<u64>) {
        let Some(u) = until else { return };
        let left = u.saturating_sub(m.now());
        let _ = match c.name {
            "ppoll" | "ppoll_time64" => c.write_time(m, c.a[2], left),
            "pselect6" | "pselect6_time64" => c.write_time(m, c.a[4], left),
            "select" => write_timeval(m, c, c.a[4], left),
            "old_select" => {
                let at = m.cpu.get_u32(c.a[0] + 16).unwrap_or(0) as u64;
                write_timeval(m, c, at, left)
            }
            _ => Ok(()),
        };
    }

    pub(super) fn poll(&mut self, m: &mut Machine, c: &Call) -> R {
        let (o, facts) = (Order::here(m), c.abi(m).facts());
        let [at, n, time, mask, size, _] = c.a;
        let n = n as u32 as usize;
        if n as u64 > self.proc(m).limits[7].0 {
            return no(EINVAL);
        }
        let until = if c.name == "poll" {
            self.wait_ms(m, c, time)
        } else {
            let u = self.wait_until(m, c, time)?;
            self.mask_for(m, c, mask, size)?;
            u
        };
        let mut b = m.cpu.read_vec(at, n * 8)?;
        let (mut hits, mut list) = (0, vec![]);
        let tid = m.tid();
        for p in b.chunks_mut(8) {
            let fd = o.i32(&p[..4]);
            let want = facts.flags_from(Fact::Poll, o.u16(&p[4..6]) as u32);
            let mut r = 0;
            if fd >= 0 {
                r = match self.open_of(m, fd as u64) {
                    Ok((id, o)) => {
                        list.push((id, want | ALWAYS));
                        self.events(m, &o, tid) & (want | ALWAYS | POLLNVAL)
                    }
                    Err(_) => POLLNVAL,
                }
            }
            p[6..].copy_from_slice(&o.of(facts.flags_to(Fact::Poll, r) as u16));
            hits += (r != 0) as u64
        }
        if hits == 0 && until.is_none_or(|u| u > m.now()) {
            return self.wait_files(m, c, &list, until);
        }
        for (i, p) in b.chunks(8).enumerate() {
            m.cpu.write(at + i as u64 * 8 + 6, &p[6..])?
        }
        self.time_left(m, c, until);
        ret(hits)
    }

    pub(super) fn select(&mut self, m: &mut Machine, c: &Call) -> R {
        let mut a = c.a;
        if c.name == "old_select" {
            for (i, v) in a[..5].iter_mut().enumerate() {
                *v = m.cpu.get_u32(c.a[0] + i as u64 * 4)? as u64
            }
        }
        let [n, r, w, e, time, mask] = a;
        if (n as i32) < 0 {
            return no(EINVAL);
        }
        let until = if c.old.is_some() {
            c.limit(None)
        } else if time == 0 {
            None
        } else if c.name.starts_with('p') {
            Some(m.now().saturating_add(c.time(m, time)?))
        } else {
            let size = c.word();
            let long = |v: u64| if size == 4 { v as i32 as i64 } else { v as i64 };
            let (s, us) = (long(m.cpu.get_n(time, size as usize)?), long(m.cpu.get_n(time + size, size as usize)?));
            if s < 0 || us < 0 {
                return no(EINVAL);
            }
            Some(
                m.now().saturating_add((s as u64).saturating_mul(SEC).saturating_add((us as u64).saturating_mul(1000))),
            )
        };
        if c.name.starts_with('p') && mask != 0 {
            let size = c.word();
            let (set, len) = (m.cpu.get_n(mask, size as usize)?, m.cpu.get_n(mask + size, size as usize)?);
            let len = c.abi(m).turned(Turn::Mask, len);
            self.mask_for(m, c, set, len)?;
        }
        let most = self.proc(m).fds.keys().next_back().map_or(64, |f| (f / 64 + 1) * 64).max(256);
        let n = (n as u32).min(most);
        let bytes = n.div_ceil(c.bits) as usize * c.word() as usize;
        let mut sets = [vec![], vec![], vec![]];
        for (s, at) in sets.iter_mut().zip([r, w, e]) {
            *s = if at == 0 { vec![0; bytes] } else { m.cpu.read_vec(at, bytes)? }
        }
        let turn = if Order::here(m).big() { c.word() as usize - 1 } else { 0 };
        let place = |fd: u32| fd as usize / 8 ^ turn;
        let has = |s: &[u8], fd: u32| s[place(fd)] >> (fd % 8) & 1 != 0;
        let (mut hits, mut list) = (0, vec![]);
        let mut out = [vec![0u8; bytes], vec![0u8; bytes], vec![0u8; bytes]];
        let kinds = [READS & !(POLLPRI | POLLRDHUP) | ALWAYS, WRITES | POLLERR, POLLPRI];
        let tid = m.tid();
        for fd in 0..n {
            let want: Vec<usize> = (0..3).filter(|k| has(&sets[*k], fd)).collect();
            if want.is_empty() {
                continue;
            }
            let (id, o) = self.open_of(m, fd as u64)?;
            let now = self.events(m, &o, tid);
            if now & POLLNVAL != 0 {
                return no(EBADF);
            }
            list.push((id, want.iter().fold(0, |a, k| a | kinds[*k])));
            for k in want {
                if now & kinds[k] != 0 {
                    out[k][place(fd)] |= 1 << (fd % 8);
                    hits += 1
                }
            }
        }
        if hits == 0 && until.is_none_or(|u| u > m.now()) {
            return self.wait_files(m, c, &list, until);
        }
        for (s, at) in out.iter().zip([r, w, e]) {
            if at != 0 {
                m.cpu.write(at, s)?
            }
        }
        self.time_left(m, c, until);
        ret(hits)
    }

    pub(super) fn epoll_create(&mut self, m: &mut Machine, flags: u32) -> R {
        if flags & !O_CLOEXEC != 0 {
            return no(EINVAL);
        }
        ret(self.fd_for(m, Src::Epoll(Default::default()), O_RDWR, flags != 0, "anon_inode:[eventpoll]")? as u64)
    }

    fn nested(&self, open: u32, me: u32, depth: u32) -> Option<u32> {
        if open == me || depth > 5 {
            return None;
        }
        let Some(Src::Epoll(l)) = self.opens.get(open).map(|o| &o.src) else { return Some(0) };
        let mut most = 0;
        for k in l.list.keys() {
            most = most.max(self.nested(k.1, me, depth + 1)?)
        }
        Some(most + 1)
    }

    pub(super) fn epoll_ctl(&mut self, m: &mut Machine, c: &Call) -> R {
        let [ep, op, fd, at, ..] = c.a;
        let (add, change) = (op == 1, op == 3);
        let (mut events, mut data) = (0, 0);
        if op != 2 {
            events = m.cpu.get_u32(at)?;
            data = m.cpu.get_u64(at + if c.abi(m).even() { 8 } else { 4 })?
        }
        let (own, e) = self.open_of(m, ep)?;
        let (id, o) = self.open_of(m, fd)?;
        if o.flags & O_PATH != 0 || e.flags & O_PATH != 0 {
            return no(EBADF);
        }
        if let Src::Node(n) = o.src {
            if !self.queues.contains_key(&n)
                && !matches!(m.sys.world.files.get(n).map(|n| &n.kind), Some(Kind::Special(d)) if matches!(*d, super::files::special::RANDOM | super::files::special::URANDOM))
            {
                return no(EPERM);
            }
        }
        let Src::Epoll(l) = &e.src else { return no(EINVAL) };
        if own == id || events & EXCLUSIVE != 0 && (change || matches!(o.src, Src::Epoll(_))) {
            return no(EINVAL);
        }
        let key = (fd as u32, id);
        let have = l.list.contains_key(&key);
        match op {
            1 if have => return no(EEXIST),
            1 if matches!(o.src, Src::Epoll(_)) && self.nested(id, own, 0).is_none_or(|d| d >= 5) => return no(ELOOP),
            1 => {}
            2 | 3 if !have => return no(ENOENT),
            2 | 3 => {}
            _ => return no(EINVAL),
        }
        let turn = self.turn_number();
        let gone: Vec<(u32, u32)> = l.list.keys().filter(|k| self.opens.get(k.1).is_none()).copied().collect();
        let Src::Epoll(l) = &mut self.opens.get_mut(own).unwrap().src else { unreachable!() };
        let list = &mut Arc::make_mut(l).list;
        for k in gone {
            list.remove(&k);
        }
        if op == 2 {
            list.remove(&key);
            return ok();
        }
        if add {
            list.insert(key, Item { events, data, seen: None, turn });
        } else {
            let i = list.get_mut(&key).unwrap();
            (i.events, i.data, i.seen) = (events, data, None)
        }
        if m.sys.threads.len() > 1 {
            self.look_again(m)
        }
        ok()
    }

    pub(super) fn epoll_wait(&mut self, m: &mut Machine, c: &Call) -> R {
        let [ep, at, max, time, mask, size] = c.a;
        let max = max as i32;
        if max <= 0 || max > i32::MAX / 12 {
            return no(EINVAL);
        }
        let until = match c.name {
            "epoll_pwait2" => self.wait_until(m, c, time)?,
            _ => self.wait_ms(m, c, time),
        };
        let (id, o) = self.open_of(m, ep)?;
        let Src::Epoll(l) = &o.src else { return no(EINVAL) };
        if c.name != "epoll_wait" {
            self.mask_for(m, c, mask, size)?
        }
        let tid = m.tid();
        let mut hits: Vec<(u64, (u32, u32), u32, u64)> = vec![];
        for (k, i) in &l.list {
            let now = self.item(m, k.1, i, tid, 1);
            if now != 0 {
                hits.push((i.turn, *k, now, i.data))
            }
        }
        if hits.is_empty() {
            if until.is_some_and(|u| u <= m.now()) {
                return ok();
            }
            let timer = self.next_expiry(m, id, POLLIN, 0);
            let look = until.into_iter().chain(timer).min();
            return c.wait(
                look,
                format!("epoll with {} files", l.list.len()),
                &[on::EPOLL, until.unwrap_or(u64::MAX), id as u64],
            );
        }
        hits.sort();
        let left: Vec<(u32, u32)> = hits.iter().skip(max as usize).map(|h| h.1).collect();
        hits.truncate(max as usize);
        let (mut b, by) = (vec![], Order::here(m));
        for (_, _, now, data) in &hits {
            b.extend(by.of(now));
            if c.abi(m).even() {
                b.extend([0; 4])
            }
            b.extend(by.of(data))
        }
        m.cpu.write(at, &b)?;
        // entries that stay ready queue up behind those that did not fit, and entries that become
        // ready later go last
        let mut order: Vec<_> = l.list.iter().filter(|(k, _)| !left.contains(k)).collect();
        order.sort_by_key(|(k, i)| (i.events & (EDGE | ONESHOT) != 0 || !hits.iter().any(|h| h.1 == **k), i.turn));
        for (k, _) in order {
            let hit = hits.iter().any(|h| h.1 == *k);
            let pulse = if hit { self.opens.get(k.1).map(|o| self.pulse(m, o, 1)) } else { None };
            let turn = self.turn_number();
            let Src::Epoll(l) = &mut self.opens.get_mut(id).unwrap().src else { unreachable!() };
            let i = Arc::make_mut(l).list.get_mut(k).unwrap();
            i.turn = turn;
            if hit {
                i.seen = pulse;
                if i.events & ONESHOT != 0 {
                    i.events &= HOW
                }
            }
        }
        ret(hits.len() as u64)
    }

    pub(super) fn epoll_text(&self, l: &Items) -> String {
        l.list
            .iter()
            .map(|(k, i)| format!("tfd: {:8} events: {:8x} data: {:16x}  pos:0 ino:0 sdev:0\n", k.0, i.events, i.data))
            .collect()
    }

    pub(super) fn signalfd(&mut self, m: &mut Machine, c: &Call) -> R {
        let [fd, set, size, flags, ..] = c.a;
        let flags = if c.name == "signalfd4" { flags as u32 } else { 0 };
        if size != 8 || flags & !(O_NONBLOCK | O_CLOEXEC) != 0 {
            return no(EINVAL);
        }
        let set = c.abi(m).get_mask(m, set)? & !super::signal::FIRM;
        if fd as i32 == -1 {
            return ret(self.fd_for(
                m,
                Src::Signals(set),
                O_RDWR | flags & O_NONBLOCK,
                flags & O_CLOEXEC != 0,
                "anon_inode:[signalfd]",
            )? as u64);
        }
        let f = self.fd(m, fd)?;
        let o = self.opens.get_mut(f.open).unwrap();
        if !matches!(o.src, Src::Signals(_)) {
            return no(EINVAL);
        }
        o.src = Src::Signals(set);
        m.yield_now();
        ret(fd as u32 as u64)
    }
}

pub fn end_of(w: &Wait) -> Option<u64> {
    match w.what.get(8..) {
        Some([on::POLL | on::EPOLL, u64::MAX, ..]) => None,
        Some([on::POLL | on::EPOLL, t, ..]) => Some(*t),
        _ => w.until,
    }
}

pub fn write_timeval(m: &mut Machine, c: &Call, at: u64, ns: u64) -> Result<(), Out> {
    let o = Order::here(m);
    if at == 0 {
        return Ok(());
    }
    let w = c.word() as usize;
    let mut b = o.cut(ns / SEC, w).to_vec();
    b.extend(o.cut(ns % SEC / 1000, w));
    Ok(m.cpu.write(at, &b)?)
}
