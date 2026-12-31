//! POSIX message queues. Each queue is a file in /dev/mqueue, its messages are kept here.

use super::err::*;
use super::io::{O_CREAT, O_EXCL, O_NONBLOCK};
use super::order::{Order, Words};
use super::path::At;
use super::poll::{POLLIN, POLLOUT, POLLRDNORM, POLLWRNORM};
use super::signal::Info;
use super::{no, ok, on, ret, show, unknown, Abi, Call, Linux, Open, Out, Src, R};
use crate::machine::Machine;
use crate::vfs::{Id, Kind};
use pretend_keep::Keep;
use std::collections::VecDeque;
use std::sync::Arc;

const FOLDER: &str = "/dev/mqueue";
const MOST_PRIO: u32 = 32768;
const MOST_QUEUES: usize = 256;
const CAP_SYS_RESOURCE: u32 = 24;
const SI_MESGQ: i32 = -3;

#[derive(Clone, Keep)]
pub struct Queue {
    most: usize,
    size: usize,
    uid: u32,
    list: VecDeque<(u32, Arc<[u8]>)>,
    count: [u64; 2],
    notice: Option<Notice>,
}

#[derive(Clone, Copy, Default, Keep)]
struct Notice {
    pid: u32,
    sig: u32,
    how: u32,
    value: u64,
}

impl Queue {
    fn bytes(most: usize, size: usize) -> u64 {
        most as u64 * (size as u64 + 8 + 48)
    }

    pub fn keeps(&self) -> usize {
        self.list.iter().map(|x| x.1.len() + 48).sum()
    }

    pub fn events(&self) -> u32 {
        let (some, room) = (!self.list.is_empty(), self.list.len() < self.most);
        (if some { POLLIN | POLLRDNORM } else { 0 }) | if room { POLLOUT | POLLWRNORM } else { 0 }
    }

    pub fn pulse(&self) -> [u64; 2] {
        self.count
    }

    pub fn text(&self) -> String {
        let size: usize = self.list.iter().map(|x| x.1.len()).sum();
        let n = self.notice.unwrap_or_default();
        format!("QSIZE:{size:<10} NOTIFY:{:<5} SIGNO:{:<5} NOTIFY_PID:{:<6}\n", n.how, n.sig, n.pid)
    }
}

fn numbers(o: Order, b: &[u8], w: usize) -> Vec<i64> {
    b.chunks_exact(w).map(|b| if w == 8 { o.i64(b) } else { o.i32(b) as i64 }).collect()
}

impl Linux {
    fn queue_at(&mut self, m: &mut Machine, name: u64) -> Result<At, Out> {
        let name = Self::path(m, name)?;
        if name.is_empty() {
            return Err(Out::Err(ENOENT));
        }
        if name.contains(&b'/') || matches!(&name[..], b"." | b"..") {
            return Err(Out::Err(EACCES));
        }
        if name.len() > 255 {
            return Err(Out::Err(ENAMETOOLONG));
        }
        let files = &m.sys.world.files;
        let dir = files.find(FOLDER).ok_or(Out::Err(ENOENT))?;
        Ok(At { dir, id: files.child(dir, &name), name, open: None, slash: false })
    }

    pub(super) fn mq_open(&mut self, m: &mut Machine, c: &Call) -> R {
        let o = Order::here(m);
        let [name, flags, mode, attr, ..] = c.a;
        let flags = flags as u32;
        let w = c.word() as usize;
        let (mut most, mut size) = (10, 8192);
        if attr != 0 {
            let n = numbers(o, &m.cpu.read_vec(attr, 8 * w)?, w);
            (most, size) = (n[1], n[2])
        }
        let at = self.queue_at(m, name)?;
        let who = self.who(m);
        let id = match at.id {
            Some(_) if flags & (O_CREAT | O_EXCL) == O_CREAT | O_EXCL => return no(EEXIST),
            Some(id) => {
                let access = match flags & 3 {
                    0 => 4,
                    1 => 2,
                    2 => 6,
                    _ => return no(EINVAL),
                };
                let n = m.sys.world.files.get(id).ok_or(Out::Err(ENOENT))?;
                if !who.may(n, access) {
                    return no(EACCES);
                }
                if !self.queues.contains_key(&id) {
                    return unknown("a file in /dev/mqueue that was not created with mq_open is not supported");
                }
                id
            }
            None if flags & O_CREAT == 0 => return no(ENOENT),
            None => {
                let root = who.cap(CAP_SYS_RESOURCE);
                if self.queues.len() >= if root { 16 * MOST_QUEUES } else { MOST_QUEUES } {
                    return no(ENOSPC);
                }
                let limit = if root { (65536, 16 << 20) } else { (10, 8192) };
                if most <= 0 || size <= 0 || most > limit.0 || size > limit.1 {
                    return no(EINVAL);
                }
                let (most, size) = (most as usize, size as usize);
                let uid = self.proc(m).uid[0];
                let used: u64 =
                    self.queues.values().filter(|q| q.uid == uid).map(|q| Queue::bytes(q.most, q.size)).sum();
                if used + Queue::bytes(most, size) > self.proc(m).limits[12].0 {
                    return no(EMFILE);
                }
                let id = self.make(m, &at, Kind::File(Default::default()), mode as u32)?;
                let q = Queue { most, size, uid, list: Default::default(), count: [0; 2], notice: None };
                Arc::make_mut(&mut self.queues).insert(id, q);
                id
            }
        };
        let path = format!("/{}", String::from_utf8_lossy(&at.name));
        ret(self.fd_for(m, Src::Node(id), flags & (3 | O_NONBLOCK), true, &path)? as u64)
    }

    pub(super) fn mq_unlink(&mut self, m: &mut Machine, name: u64) -> R {
        let at = self.queue_at(m, name)?;
        self.remove(m, &at, false)
    }

    fn queue_of(&mut self, m: &Machine, fd: u64) -> Result<(u32, Open, Id), Out> {
        let (open, o) = self.open_of(m, fd)?;
        match o.src {
            Src::Node(id) if self.queues.contains_key(&id) => Ok((open, o, id)),
            _ => Err(Out::Err(EBADF)),
        }
    }

    fn queue(&mut self, id: Id) -> &mut Queue {
        Arc::make_mut(&mut self.queues).get_mut(&id).expect("a queue that was just looked up")
    }

    fn queue_limit(&self, m: &mut Machine, c: &Call) -> Result<Option<u64>, Out> {
        if let Some(w) = &c.old {
            return Ok(w.until);
        }
        if c.a[4] == 0 {
            return Ok(None);
        }
        let t = c.time(m, c.a[4])?;
        Ok(Some(m.now().saturating_add(t.saturating_sub(m.unix()))))
    }

    fn queue_wait(&self, m: &Machine, c: &Call, o: &Open, until: Option<u64>, what: &str) -> R {
        if o.flags & O_NONBLOCK != 0 {
            return no(EAGAIN);
        }
        if until.is_some_and(|t| t <= m.now()) {
            return no(ETIMEDOUT);
        }
        c.wait(until, format!("{what} the queue {}", o.path), &[on::CHANGE, self.changes])
    }

    fn queue_has_reader(&self, m: &Machine, id: Id) -> bool {
        m.sys.threads.iter().filter(|t| !t.dead).any(|t| {
            let Some(w) = &t.wait else { return false };
            let abi = Abi::of(&t.regs, w.what[1] as u32);
            if !show::row(abi, w.what[0] as u32).is_some_and(|r| r.name.starts_with("mq_timedreceive")) {
                return false;
            }
            let open = self
                .procs
                .get(&t.pid)
                .and_then(|p| p.fds.get(&(w.what[2] as u32)))
                .and_then(|f| self.opens.get(f.open));
            matches!(open.map(|o| &o.src), Some(Src::Node(n)) if *n == id)
        })
    }

    pub(super) fn mq_send(&mut self, m: &mut Machine, c: &Call) -> R {
        let [fd, at, len, prio, ..] = c.a;
        let until = self.queue_limit(m, c)?;
        let prio = prio as u32;
        if prio >= MOST_PRIO {
            return no(EINVAL);
        }
        let (_, o, id) = self.queue_of(m, fd)?;
        if o.flags & 3 == 0 {
            return no(EBADF);
        }
        let q = &self.queues[&id];
        if len > q.size as u64 {
            return no(EMSGSIZE);
        }
        let text = m.cpu.read_vec(at, len as usize)?;
        if q.list.len() >= q.most {
            return self.queue_wait(m, c, &o, until, "room in");
        }
        let first = q.list.is_empty() && !self.queue_has_reader(m, id);
        self.keep(m, text.len()).map_err(|_| Out::Err(ENOMEM))?;
        let q = self.queue(id);
        let place = q.list.iter().position(|x| x.0 < prio).unwrap_or(q.list.len());
        q.list.insert(place, (prio, text.into()));
        q.count[0] += 1;
        let notice = if first { q.notice.take() } else { None };
        if let Some(n) = notice.filter(|n| n.sig != 0) {
            let info = Info {
                sig: n.sig,
                code: SI_MESGQ,
                pid: m.pid(),
                uid: self.proc(m).uid[0],
                value: n.value,
                ..Default::default()
            };
            self.send(m, n.pid, None, info)
        }
        self.queue_moved(m);
        ok()
    }

    pub(super) fn mq_receive(&mut self, m: &mut Machine, c: &Call) -> R {
        let [fd, at, len, prio, ..] = c.a;
        let until = self.queue_limit(m, c)?;
        let (_, o, id) = self.queue_of(m, fd)?;
        if o.flags & 3 == 1 {
            return no(EBADF);
        }
        let q = &self.queues[&id];
        if len < q.size as u64 {
            return no(EMSGSIZE);
        }
        let Some((p, text)) = q.list.front().cloned() else { return self.queue_wait(m, c, &o, until, "a message in") };
        let q = self.queue(id);
        q.list.pop_front();
        q.count[1] += 1;
        self.queue_moved(m);
        if prio != 0 {
            m.cpu.set_u32(prio, p)?
        }
        m.cpu.write(at, &text)?;
        ret(text.len() as u64)
    }

    fn queue_moved(&mut self, m: &mut Machine) {
        self.changed(m);
        self.look_again(m)
    }

    pub(super) fn mq_notify(&mut self, m: &mut Machine, c: &Call) -> R {
        let [fd, event, ..] = c.a;
        let pid = m.pid();
        let mut new = None;
        if event != 0 {
            let w = c.word();
            let value = m.cpu.get_n(event, w as usize)?;
            let (sig, how) = (c.abi(m).sig_in(m.cpu.get_u32(event + w)?), m.cpu.get_u32(event + w + 4)?);
            new = Some(match how {
                0 if sig <= 64 => Notice { pid, sig, how, value },
                1 => Notice { pid, sig: 0, how, value },
                2 => return unknown("starting a thread on a message (mq_notify with SIGEV_THREAD) is not supported"),
                _ => return no(EINVAL),
            })
        }
        let (_, _, id) = self.queue_of(m, fd)?;
        match (self.queues[&id].notice, new) {
            (Some(_), Some(_)) => return no(EBUSY),
            (Some(n), None) if n.pid != pid => {}
            _ => self.queue(id).notice = new,
        }
        ok()
    }

    pub(super) fn queue_closed(&mut self, id: Id, pid: u32) {
        if self.queues.get(&id).and_then(|q| q.notice).is_some_and(|n| n.pid == pid) {
            self.queue(id).notice = None
        }
    }

    pub(super) fn mq_getsetattr(&mut self, m: &mut Machine, c: &Call) -> R {
        let o = Order::here(m);
        let [fd, new, old, ..] = c.a;
        let w = c.word() as usize;
        let flags = if new == 0 {
            None
        } else {
            Some(c.abi(m).open_in(numbers(o, &m.cpu.read_vec(new, 8 * w)?, w)[0] as u64) as i64)
        };
        if flags.is_some_and(|f| f & !(O_NONBLOCK as i64) != 0) {
            return no(EINVAL);
        }
        let (open, file, id) = self.queue_of(m, fd)?;
        let q = &self.queues[&id];
        if old != 0 {
            let v = [
                c.abi(m).open_out((file.flags & O_NONBLOCK) as u64),
                q.most as u64,
                q.size as u64,
                q.list.len() as u64,
                0,
                0,
                0,
                0,
            ];
            let b: Vec<u8> = v.iter().flat_map(|v| o.cut(*v, w)).collect();
            m.cpu.write(old, &b)?
        }
        if let Some(f) = flags {
            let o = self.opens.get_mut(open).unwrap();
            o.flags = o.flags & !O_NONBLOCK | f as u32
        }
        ok()
    }
}
