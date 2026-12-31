//! System V shared memory, semaphores and message queues.

use super::err::*;
use super::order::{Order, Words};
use super::{no, ok, on, ret, show, unknown, Abi, Call, Linux, Out, R};
use crate::machine::Machine;
use crate::world::SEC;
use pretend_core::arch::Arch;
use pretend_core::mem::{Back, R as PR, W as PW, X as PX};
use pretend_keep::Keep;
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

const CREAT: u64 = 0x200;
const EXCL: u64 = 0x400;
const NOWAIT: u64 = 0x800;
const RMID: u64 = 0;
const SET: u64 = 1;
const STAT: u64 = 2;
const MOST: usize = 4096;
const QUEUE: u64 = 16384;

#[derive(Clone, Keep)]
pub struct Perm {
    pub key: u32,
    pub uid: u32,
    pub gid: u32,
    cuid: u32,
    cgid: u32,
    pub mode: u32,
    ctime: u64,
}

#[derive(Clone, Keep)]
pub struct Shm {
    pub perm: Perm,
    pub size: u64,
    object: u32,
    pub count: u32,
    times: [u64; 2],
    pub creator: u32,
    pub last: u32,
    gone: bool,
}

#[derive(Clone, Keep)]
pub struct Sems {
    pub perm: Perm,
    pub v: Vec<(i32, u32)>,
    otime: u64,
}

#[derive(Clone, Keep)]
pub struct Queue {
    pub perm: Perm,
    pub list: VecDeque<(i64, Arc<[u8]>)>,
    room: u64,
    times: [u64; 2],
    last: [u32; 2],
}

#[derive(Clone, Default, Keep)]
pub struct Ipc {
    pub shm: BTreeMap<u32, Shm>,
    pub sem: BTreeMap<u32, Sems>,
    pub msg: BTreeMap<u32, Queue>,
    next: [u32; 3],
    undo: BTreeMap<(u32, u32), Vec<i32>>,
}

fn by_key<'a, T: 'a>(
    list: impl Iterator<Item = (&'a u32, &'a T)>,
    perm: impl Fn(&T) -> &Perm,
    key: u32,
    flags: u64,
) -> Result<Option<(u32, &'a T)>, Out> {
    if key == 0 {
        return Ok(None);
    }
    let mut list = list;
    match list.find(|(_, x)| perm(x).key == key) {
        Some(_) if flags & (CREAT | EXCL) == CREAT | EXCL => Err(Out::Err(EEXIST)),
        Some((id, x)) => Ok(Some((*id, x))),
        None if flags & CREAT != 0 => Ok(None),
        None => Err(Out::Err(ENOENT)),
    }
}

impl Linux {
    fn ipc_now(m: &Machine) -> u64 {
        m.unix() / SEC
    }

    fn new_perm(&mut self, m: &Machine, key: u64, flags: u64) -> Perm {
        let p = self.proc(m);
        let (uid, gid) = (p.uid[1], p.gid[1]);
        Perm { key: key as u32, uid, gid, cuid: uid, cgid: gid, mode: flags as u32 & 0o777, ctime: Self::ipc_now(m) }
    }

    fn ipc_may(&mut self, m: &Machine, p: &Perm, want: u32) -> Result<(), Out> {
        let q = self.proc(m);
        let own = |g: u32| g == q.gid[1] || q.groups.contains(&g);
        let bits = if q.uid[1] == p.uid || q.uid[1] == p.cuid {
            p.mode >> 6
        } else if own(p.gid) || own(p.cgid) {
            p.mode >> 3
        } else {
            p.mode
        };
        if q.caps[0] >> 15 & 1 != 0 || bits & want == want {
            Ok(())
        } else {
            Err(Out::Err(EACCES))
        }
    }

    fn ipc_owner(&mut self, m: &Machine, p: &Perm) -> Result<(), Out> {
        let q = self.proc(m);
        if q.uid[1] == p.uid || q.uid[1] == p.cuid || q.caps[0] >> 21 & 1 != 0 {
            Ok(())
        } else {
            Err(Out::Err(EPERM))
        }
    }

    fn ipc_id(&mut self, kind: usize) -> u32 {
        let i = Arc::make_mut(&mut self.ipc);
        i.next[kind] = i.next[kind].wrapping_add(1) & 0x7fff_ffff;
        i.next[kind] - 1
    }

    fn stat_bytes(abi: &Abi, p: &Perm, id: u32, size: usize, more: &[(usize, usize, u64)]) -> Vec<u8> {
        let o = abi.order();
        let mut b: Vec<u8> = [p.key, p.uid, p.gid, p.cuid, p.cgid, p.mode].iter().flat_map(|v| o.of(*v)).collect();
        b.resize(size, 0);
        let count = match abi.arch {
            Arch::S390x => (26, 2),
            Arch::Ppc => (24, 4),
            _ => (24, 2),
        };
        for (at, n, v) in more.iter().chain([&(count.0, count.1, (id >> 15) as u64)]) {
            b[*at..at + n].copy_from_slice(&o.cut(*v, *n))
        }
        b
    }

    fn read_perm(m: &mut Machine, at: u64, p: &mut Perm) -> Result<(), Out> {
        let v = [m.cpu.get_u32(at + 4)?, m.cpu.get_u32(at + 8)?, m.cpu.get_u32(at + 20)?];
        (p.uid, p.gid) = (v[0], v[1]);
        p.mode = p.mode & !0o777 | v[2] & 0o777;
        p.ctime = Self::ipc_now(m);
        Ok(())
    }

    fn ipc_command(c: &Call, cmd: u64) -> Result<u64, Out> {
        if c.bits == 32 && cmd & 0x100 == 0 && matches!(cmd as u32, 1 | 2 | 13 | 18) {
            return Err(Out::Unknown("the oldest IPC structures are not supported".into()));
        }
        Ok(cmd as u32 as u64 & !0x100)
    }

    pub(super) fn shmget(&mut self, m: &mut Machine, key: u64, size: u64, flags: u64) -> R {
        let ipc = self.ipc.clone();
        if let Some((id, s)) = by_key(ipc.shm.iter(), |s| &s.perm, key as u32, flags)? {
            if size > s.size {
                return no(EINVAL);
            }
            self.ipc_may(m, &s.perm, flags as u32 >> 6 & 6)?;
            return ret(id as u64);
        }
        if size == 0 || size > 1 << 40 {
            return no(EINVAL);
        }
        if ipc.shm.len() >= MOST {
            return no(ENOSPC);
        }
        drop(ipc);
        let perm = self.new_perm(m, key, flags);
        let object = m.cpu.mem.new_object(size, None);
        let id = self.ipc_id(0);
        let s = Shm { perm, size, object, count: 0, times: [0; 2], creator: m.pid(), last: 0, gone: false };
        Arc::make_mut(&mut self.ipc).shm.insert(id, s);
        ret(id as u64)
    }

    pub(super) fn shmat(&mut self, m: &mut Machine, id: u64, at: u64, flags: u64, bits: u32) -> R {
        let Some(s) = self.ipc.shm.get(&(id as u32)).cloned() else { return no(EINVAL) };
        let read_only = flags & 0x1000 != 0;
        self.ipc_may(m, &s.perm, if read_only { 4 } else { 6 })?;
        let at = if flags & 0x2000 != 0 { at & !4095 } else { at };
        if at & 4095 != 0 || flags & 0x4000 != 0 && at == 0 {
            return no(EINVAL);
        }
        let size = s.size.next_multiple_of(4096);
        let fixed = if at != 0 {
            if flags & 0x4000 != 0 {
                0x10
            } else {
                0x10_0000
            }
        } else {
            0
        };
        let prot = 1 | if read_only { 0 } else { 2 } | if flags & 0x8000 != 0 { 4 } else { 0 };
        let r = self.mmap(m, [at, size, prot, 0x22 | fixed, u64::MAX, 0], 0, bits);
        let at = match r {
            Ok(Out::Ret(at)) => at,
            Err(Out::Err(EEXIST | EPERM)) => return no(EINVAL),
            r => return r,
        };
        let p = PR | if read_only { 0 } else { PW } | if prot & 4 != 0 { PX } else { 0 };
        m.cpu.map(at, size, p, Back::Shared(s.object), 0, 0, at);
        Arc::make_mut(&mut self.proc(m).shm).insert(at, id as u32);
        self.shm_count(id as u32, 1);
        let (now, pid) = (Self::ipc_now(m), m.pid());
        let s = Arc::make_mut(&mut self.ipc).shm.get_mut(&(id as u32)).unwrap();
        (s.times[0], s.last) = (now, pid);
        ret(at)
    }

    pub(super) fn shmdt(&mut self, m: &mut Machine, at: u64) -> R {
        let Some(id) = self.proc(m).shm.get(&at).copied() else { return no(EINVAL) };
        let size = self.ipc.shm.get(&id).map_or(4096, |s| s.size.next_multiple_of(4096));
        self.unmap(m, at, size);
        self.shm_gone(m, at);
        ok()
    }

    pub(super) fn shm_gone(&mut self, m: &mut Machine, at: u64) {
        let Some(id) = Arc::make_mut(&mut self.proc(m).shm).remove(&at) else { return };
        let (now, pid) = (Self::ipc_now(m), m.pid());
        if let Some(s) = Arc::make_mut(&mut self.ipc).shm.get_mut(&id) {
            (s.times[1], s.last) = (now, pid)
        }
        self.shm_count(id, -1)
    }

    pub(super) fn shm_count(&mut self, id: u32, by: i32) {
        let ipc = Arc::make_mut(&mut self.ipc);
        if let Some(s) = ipc.shm.get_mut(&id) {
            s.count = s.count.saturating_add_signed(by);
            if s.count == 0 && s.gone {
                ipc.shm.remove(&id);
            }
        }
    }

    pub(super) fn shmctl(&mut self, m: &mut Machine, c: &Call, id: u64, cmd: u64, at: u64) -> R {
        let cmd = Self::ipc_command(c, cmd)?;
        if matches!(cmd, 3 | 14) {
            return unknown("queries about all shared memory segments are not supported");
        }
        let id = id as u32;
        let Some(mut s) = self.ipc.shm.get(&id).cloned() else { return no(EINVAL) };
        let w = c.word() as usize;
        match cmd {
            STAT | 13 | 15 => {
                self.ipc_may(m, &s.perm, 4)?;
                let ([size, t0, t1, t2, by, last, count, all], t) = shm_places(c.abi(m));
                if s.gone {
                    s.perm.mode |= 0x200
                }
                let list = [
                    (size, w, s.size),
                    (t0, t, s.times[0]),
                    (t1, t, s.times[1]),
                    (t2, t, s.perm.ctime),
                    (by, 4, s.creator as u64),
                    (last, 4, s.last as u64),
                    (count, w, s.count as u64),
                ];
                let b = Self::stat_bytes(c.abi(m), &s.perm, id, all, &list);
                m.cpu.write(at, &b)?;
                return if cmd == STAT { ok() } else { ret(id as u64) };
            }
            RMID => {
                self.ipc_owner(m, &s.perm)?;
                let ipc = Arc::make_mut(&mut self.ipc);
                if s.count == 0 {
                    ipc.shm.remove(&id);
                    return ok();
                }
                (s.gone, s.perm.key) = (true, 0)
            }
            SET => {
                self.ipc_owner(m, &s.perm)?;
                Self::read_perm(m, at, &mut s.perm)?
            }
            11 | 12 => self.ipc_owner(m, &s.perm)?,
            _ => return no(EINVAL),
        }
        Arc::make_mut(&mut self.ipc).shm.insert(id, s);
        ok()
    }

    pub(super) fn semget(&mut self, m: &mut Machine, key: u64, n: u64, flags: u64) -> R {
        let n = n as i32;
        if !(0..=32000).contains(&n) {
            return no(EINVAL);
        }
        let ipc = self.ipc.clone();
        if let Some((id, s)) = by_key(ipc.sem.iter(), |s| &s.perm, key as u32, flags)? {
            if n as usize > s.v.len() {
                return no(EINVAL);
            }
            self.ipc_may(m, &s.perm, flags as u32 >> 6 & 6)?;
            return ret(id as u64);
        }
        if n == 0 {
            return no(EINVAL);
        }
        if ipc.sem.len() >= MOST {
            return no(ENOSPC);
        }
        drop(ipc);
        let perm = self.new_perm(m, key, flags);
        let id = self.ipc_id(1);
        Arc::make_mut(&mut self.ipc).sem.insert(id, Sems { perm, v: vec![(0, 0); n as usize], otime: 0 });
        ret(id as u64)
    }

    pub(super) fn semop(&mut self, m: &mut Machine, c: &Call, id: u64, ops: u64, n: u64, time: u64) -> R {
        let o = Order::here(m);
        let id = id as u32;
        if n as u32 == 0 {
            return no(EINVAL);
        }
        if n as u32 > 500 {
            return no(E2BIG);
        }
        let b = m.cpu.read_vec(ops, n as u32 as usize * 6)?;
        let ops: Vec<(usize, i32, u64)> =
            b.chunks_exact(6).map(|b| (o.u16(b) as usize, o.i16(&b[2..]) as i32, o.u16(&b[4..]) as u64)).collect();
        let until = c.deadline(m, time)?;
        let Some(s) = self.ipc.sem.get(&id).cloned() else { return no(if c.old.is_some() { EIDRM } else { EINVAL }) };
        if ops.iter().any(|o| o.0 >= s.v.len()) {
            return no(EFBIG);
        }
        self.ipc_may(m, &s.perm, if ops.iter().any(|o| o.1 != 0) { 2 } else { 4 })?;
        let mut v = s.v.clone();
        let pid = m.pid();
        for (i, by, flags) in &ops {
            let new = v[*i].0 + by;
            if *by == 0 && new != 0 || new < 0 {
                if flags & NOWAIT != 0 || until.is_some_and(|u| u <= m.now()) {
                    return no(EAGAIN);
                }
                return c.wait(until, "a semaphore", &[on::CHANGE, self.changes]);
            }
            if new > 32767 {
                return no(ERANGE);
            }
            v[*i] = (new, pid)
        }
        let now = Self::ipc_now(m);
        let ipc = Arc::make_mut(&mut self.ipc);
        for (i, by, _) in ops.iter().filter(|o| o.2 & 0x1000 != 0) {
            ipc.undo.entry((pid, id)).or_insert(vec![0; v.len()])[*i] -= by
        }
        let s = ipc.sem.get_mut(&id).unwrap();
        (s.v, s.otime) = (v, now);
        self.changed(m);
        ok()
    }

    pub(super) fn sem_undo(&mut self, m: &mut Machine, pid: u32) {
        let list: Vec<_> = self.ipc.undo.range((pid, 0)..=(pid, u32::MAX)).map(|(k, _)| *k).collect();
        if list.is_empty() {
            return;
        }
        let ipc = Arc::make_mut(&mut self.ipc);
        for k in list {
            let by = ipc.undo.remove(&k).unwrap();
            if let Some(s) = ipc.sem.get_mut(&k.1) {
                for (v, by) in s.v.iter_mut().zip(by).filter(|x| x.1 != 0) {
                    *v = ((v.0 + by).clamp(0, 32767), pid)
                }
            }
        }
        self.changed(m)
    }

    pub(super) fn semctl(&mut self, m: &mut Machine, c: &Call, id: u64, num: u64, cmd: u64, arg: u64) -> R {
        let o = Order::here(m);
        let cmd = Self::ipc_command(c, cmd)?;
        if matches!(cmd, 3 | 19) {
            return unknown("queries about all semaphores are not supported");
        }
        let (id, num, w) = (id as u32, num as u32 as usize, c.word() as usize);
        let Some(mut s) = self.ipc.sem.get(&id).cloned() else { return no(EINVAL) };
        if matches!(cmd, 11 | 12 | 14 | 15 | 16) && num >= s.v.len() {
            return no(EINVAL);
        }
        let pid = m.pid();
        match cmd {
            STAT | 18 | 20 => {
                self.ipc_may(m, &s.perm, 4)?;
                let ([t0, t1, count, all], t) = sem_places(c.abi(m));
                let b = Self::stat_bytes(
                    c.abi(m),
                    &s.perm,
                    id,
                    all,
                    &[(t0, t, s.otime), (t1, t, s.perm.ctime), (count, w, s.v.len() as u64)],
                );
                m.cpu.write(arg, &b)?;
                return if cmd == STAT { ok() } else { ret(id as u64) };
            }
            11..=15 => {
                self.ipc_may(m, &s.perm, 4)?;
                return match cmd {
                    11 => ret(s.v[num].1 as u64),
                    12 => ret(s.v[num].0 as u64),
                    13 => {
                        let b: Vec<u8> = s.v.iter().flat_map(|v| o.of(v.0 as u16)).collect();
                        m.cpu.write(arg, &b)?;
                        ok()
                    }
                    _ => ret(self.sem_waiting(m, id, num, cmd == 15)),
                };
            }
            16 | 17 => {
                self.ipc_may(m, &s.perm, 2)?;
                let new: Vec<i32> = if cmd == 16 {
                    vec![c.abi(m).first_int(arg) as i32]
                } else {
                    let b = m.cpu.read_vec(arg, s.v.len() * 2)?;
                    b.chunks_exact(2).map(|b| o.u16(b) as i32).collect()
                };
                if new.iter().any(|v| !(0..=32767).contains(v)) {
                    return no(ERANGE);
                }
                let from = if cmd == 16 { num } else { 0 };
                let ipc = Arc::make_mut(&mut self.ipc);
                for (i, v) in new.into_iter().enumerate() {
                    s.v[from + i] = (v, pid);
                    ipc.undo.iter_mut().filter(|(k, _)| k.1 == id).for_each(|(_, u)| u[from + i] = 0)
                }
                s.perm.ctime = Self::ipc_now(m)
            }
            RMID => {
                self.ipc_owner(m, &s.perm)?;
                let ipc = Arc::make_mut(&mut self.ipc);
                ipc.sem.remove(&id);
                ipc.undo.retain(|k, _| k.1 != id);
                self.changed(m);
                return ok();
            }
            SET => {
                self.ipc_owner(m, &s.perm)?;
                Self::read_perm(m, arg, &mut s.perm)?
            }
            _ => return no(EINVAL),
        }
        Arc::make_mut(&mut self.ipc).sem.insert(id, s);
        self.changed(m);
        ok()
    }

    fn sem_waiting(&self, m: &mut Machine, id: u32, num: usize, zero: bool) -> u64 {
        let list: Vec<_> = m
            .sys
            .threads
            .iter()
            .filter(|t| !t.dead)
            .filter_map(|t| {
                let w = t.wait.as_ref()?.what.clone();
                let regs = if t.id == m.tid() { &m.cpu.regs } else { &t.regs };
                let name = show::row(Abi::of(regs, *w.get(1)? as u32), w[0] as u32)?.name;
                Some((t.space, name, w))
            })
            .collect();
        let mut n = 0;
        for (space, name, w) in list {
            let at = match name {
                "semop" | "semtimedop" | "semtimedop_time64" if w[2] as u32 == id => w[3],
                "ipc" if matches!(w[2] & 0xffff, 1 | 4) && w[3] as u32 == id => w[6],
                _ => continue,
            };
            let first = m.in_space(space, |m| Some((m.cpu.get_u16(at).ok()?, m.cpu.get_u16(at + 2).ok()?)));
            n += first.is_some_and(|(at, by)| at as usize == num && (by == 0) == zero) as u64
        }
        n
    }

    pub(super) fn msgget(&mut self, m: &mut Machine, key: u64, flags: u64) -> R {
        let ipc = self.ipc.clone();
        if let Some((id, q)) = by_key(ipc.msg.iter(), |q| &q.perm, key as u32, flags)? {
            self.ipc_may(m, &q.perm, flags as u32 >> 6 & 6)?;
            return ret(id as u64);
        }
        if ipc.msg.len() >= MOST {
            return no(ENOSPC);
        }
        drop(ipc);
        let perm = self.new_perm(m, key, flags);
        let id = self.ipc_id(2);
        Arc::make_mut(&mut self.ipc)
            .msg
            .insert(id, Queue { perm, list: Default::default(), room: QUEUE, times: [0; 2], last: [0; 2] });
        ret(id as u64)
    }

    pub(super) fn msgsnd(&mut self, m: &mut Machine, c: &Call, id: u64, at: u64, n: u64, flags: u64) -> R {
        let (id, w) = (id as u32, c.word());
        if n > 8192 || id as i32 <= -1 {
            return no(EINVAL);
        }
        let kind = m.cpu.get_n(at, w as usize)?;
        let kind = if w == 4 { kind as i32 as i64 } else { kind as i64 };
        if kind < 1 {
            return no(EINVAL);
        }
        let data = m.cpu.read_vec(at + w, n as usize)?;
        let Some(q) = self.ipc.msg.get(&id).cloned() else { return no(if c.old.is_some() { EIDRM } else { EINVAL }) };
        self.ipc_may(m, &q.perm, 2)?;
        let used: u64 = q.list.iter().map(|x| x.1.len() as u64).sum();
        if used + n > q.room || q.list.len() as u64 + 1 > q.room {
            if flags & NOWAIT != 0 {
                return no(EAGAIN);
            }
            return c.wait(None, "room in a message queue", &[on::CHANGE, self.changes]);
        }
        self.keep(m, data.len()).map_err(|_| Out::Err(ENOMEM))?;
        let (now, pid) = (Self::ipc_now(m), m.pid());
        let q = Arc::make_mut(&mut self.ipc).msg.get_mut(&id).unwrap();
        q.list.push_back((kind, data.into()));
        (q.times[0], q.last[0]) = (now, pid);
        self.changed(m);
        ok()
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn msgrcv(&mut self, m: &mut Machine, c: &Call, id: u64, at: u64, n: u64, kind: u64, flags: u64) -> R {
        let (id, w) = (id as u32, c.word());
        if n as i64 as i128 > i64::MAX as i128 || (n as i64) < 0 {
            return no(EINVAL);
        }
        if flags & 0x4000 != 0 {
            return unknown("copying a message (MSG_COPY) is not supported");
        }
        let Some(q) = self.ipc.msg.get(&id).cloned() else { return no(if c.old.is_some() { EIDRM } else { EINVAL }) };
        self.ipc_may(m, &q.perm, 4)?;
        let kind = if w == 4 { kind as i32 as i64 } else { kind as i64 };
        let hit = match kind {
            0 => (!q.list.is_empty()).then_some(0),
            1.. if flags & 0x2000 != 0 => q.list.iter().position(|x| x.0 != kind),
            1.. => q.list.iter().position(|x| x.0 == kind),
            k => {
                let least = q.list.iter().map(|x| x.0).filter(|x| *x <= k.saturating_neg()).min();
                least.and_then(|l| q.list.iter().position(|x| x.0 == l))
            }
        };
        let Some(i) = hit else {
            if flags & NOWAIT != 0 {
                return no(ENOMSG);
            }
            return c.wait(None, "a message", &[on::CHANGE, self.changes]);
        };
        let (k, data) = &q.list[i];
        if data.len() as u64 > n && flags & 0x1000 == 0 {
            return no(E2BIG);
        }
        let take = data.len().min(n as usize);
        m.cpu.set_n(at, *k as u64, w as usize)?;
        m.cpu.write(at + w, &data[..take])?;
        let (now, pid) = (Self::ipc_now(m), m.pid());
        let q = Arc::make_mut(&mut self.ipc).msg.get_mut(&id).unwrap();
        q.list.remove(i);
        (q.times[1], q.last[1]) = (now, pid);
        self.changed(m);
        ret(take as u64)
    }

    pub(super) fn msgctl(&mut self, m: &mut Machine, c: &Call, id: u64, cmd: u64, at: u64) -> R {
        let id = id as u32;
        let cmd = Self::ipc_command(c, cmd)?;
        if matches!(cmd, 3 | 12) {
            return unknown("queries about all message queues are not supported");
        }
        let w = c.word() as usize;
        let Some(mut q) = self.ipc.msg.get(&id).cloned() else { return no(EINVAL) };
        match cmd {
            STAT | 11 | 13 => {
                self.ipc_may(m, &q.perm, 4)?;
                let used: u64 = q.list.iter().map(|x| x.1.len() as u64).sum();
                let ([t0, t1, t2, sum, n, room, by, last], all) = msg_places(c.abi(m));
                let list = [
                    (t0, 8, q.times[0]),
                    (t1, 8, q.times[1]),
                    (t2, 8, q.perm.ctime),
                    (sum, w, used),
                    (n, w, q.list.len() as u64),
                    (room, w, q.room),
                    (by, 4, q.last[0] as u64),
                    (last, 4, q.last[1] as u64),
                ];
                let b = Self::stat_bytes(c.abi(m), &q.perm, id, all, &list);
                m.cpu.write(at, &b)?;
                return if cmd == STAT { ok() } else { ret(id as u64) };
            }
            RMID => {
                self.ipc_owner(m, &q.perm)?;
                Arc::make_mut(&mut self.ipc).msg.remove(&id);
                self.changed(m);
                return ok();
            }
            SET => {
                self.ipc_owner(m, &q.perm)?;
                let room = m.cpu.get_n(at + if w == 8 { 88 } else { 68 }, w)?;
                if room > QUEUE && self.proc(m).caps[0] >> 24 & 1 == 0 {
                    return no(EPERM);
                }
                Self::read_perm(m, at, &mut q.perm)?;
                q.room = room.min(1 << 20)
            }
            _ => return no(EINVAL),
        }
        Arc::make_mut(&mut self.ipc).msg.insert(id, q);
        self.changed(m);
        ok()
    }

    pub(super) fn ipc_call(&mut self, m: &mut Machine, c: &Call) -> R {
        let [what, a, b, d, p, e] = c.a;
        let version = what as u32 >> 16;
        let w = c.word() as usize;
        match what & 0xffff {
            1 => self.semop(m, c, a, p, b, 0),
            2 => self.semget(m, a, b, d),
            3 => {
                let arg = m.cpu.get_n(p, w)?;
                self.semctl(m, c, a, b, d, arg)
            }
            4 => self.semop(m, c, a, p, b, if c.abi(m).arch == Arch::S390x { d } else { e }),
            11 => self.msgsnd(m, c, a, p, b, d),
            12 if version == 0 => {
                let (at, kind) = (m.cpu.get_n(p, w)?, m.cpu.get_n(p + w as u64, w)?);
                self.msgrcv(m, c, a, at, b, kind, d)
            }
            12 => self.msgrcv(m, c, a, p, b, e, d),
            13 => self.msgget(m, a, b),
            14 => self.msgctl(m, c, a, b, p),
            21 => {
                m.cpu.probe_write(d, w)?;
                let Out::Ret(at) = self.shmat(m, a, p, b, c.bits)? else { return ok() };
                m.cpu.set_n(d, at, w)?;
                ok()
            }
            22 => self.shmdt(m, p),
            23 => self.shmget(m, a, b, d),
            24 => self.shmctl(m, c, a, b, p),
            _ => no(ENOSYS),
        }
    }
}

/// Offsets in `shmid64_ds`: size, three times, two process IDs, attach count, total size. Then the
/// width of a time.
fn shm_places(a: &Abi) -> ([usize; 8], usize) {
    match (a.arch, a.bits) {
        (Arch::Mips, 32) => ([36, 40, 44, 48, 52, 56, 60, 72], 4),
        (Arch::Ppc, 32) => ([76, 48, 56, 64, 80, 84, 88, 104], 8),
        (Arch::Ppc, _) => ([72, 48, 56, 64, 80, 84, 88, 112], 8),
        (_, 32) => ([36, 40, 48, 56, 64, 68, 72, 84], 8),
        _ => ([48, 56, 64, 72, 80, 84, 88, 112], 8),
    }
}

/// Offsets in `semid64_ds`: two times, number of semaphores, total size.
fn sem_places(a: &Abi) -> ([usize; 4], usize) {
    match (a.arch, a.bits) {
        (Arch::Mips, 32) => ([36, 40, 44, 56], 4),
        (Arch::Ppc, 32) => ([48, 56, 64, 80], 8),
        (_, 32) => ([36, 44, 52, 64], 8),
        (Arch::X86, _) => ([48, 64, 80, 104], 8),
        _ => ([48, 56, 64, 88], 8),
    }
}

/// Offsets in `msqid64_ds`: three times, bytes, messages, capacity, two process IDs, total size.
fn msg_places(a: &Abi) -> ([usize; 8], usize) {
    match (a.arch, a.bits) {
        (Arch::Ppc, 32) => ([48, 56, 64, 72, 76, 80, 84, 88], 104),
        (_, 32) => ([36, 44, 52, 60, 64, 68, 72, 76], 88),
        _ => ([48, 56, 64, 72, 80, 88, 96, 100], 120),
    }
}
