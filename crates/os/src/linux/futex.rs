//! Futexes: waiting for a word in memory and waking those waiters.

use super::err::*;
use super::order::Words;
use super::{no, ok, on, ret, unknown, Call, Linux, Out, R};
use crate::machine::{Machine, Need, Wait};
use pretend_core::mem::SHARED_KEY;

const PRIVATE: u64 = 128;
const REALTIME: u64 = 256;
const WAITERS: u32 = 1 << 31;
const OWNER_DIED: u32 = 1 << 30;
const TID: u32 = OWNER_DIED - 1;

fn key(m: &Machine, at: u64, private: bool) -> [u64; 2] {
    let space = m.thread().space as u64;
    let page = m.cpu.mem.key(at >> 12);
    match private {
        true => [space | 1 << 40, at],
        false if page & SHARED_KEY != 0 => [page, at & 4095],
        false => [space, at],
    }
}

fn word(m: &mut Machine, at: u64) -> Result<u32, Out> {
    if at & 3 != 0 {
        return Err(Out::Err(EINVAL));
    }
    Ok(m.cpu.get_u32(at)?)
}

pub fn moment(m: &Machine, t: u64, realtime: bool) -> u64 {
    if realtime {
        t.saturating_sub(m.unix() - m.now())
    } else {
        t
    }
}

impl Linux {
    pub(super) fn futex(&mut self, m: &mut Machine, c: &Call) -> R {
        let [at, op, val, time, at2, val3] = c.a;
        let op = op as u32 as u64;
        let private = op & PRIVATE != 0;
        let (val, val3) = (val as u32, val3 as u32);
        match op & !(PRIVATE | REALTIME) {
            k @ (0 | 9) => {
                if c.old.is_some() {
                    return self.still_waits(m, c);
                }
                let mask = if k == 9 { val3 } else { u32::MAX };
                if mask == 0 {
                    return no(EINVAL);
                }
                let until = match time {
                    0 => None,
                    _ if k == 0 => Some(m.now().saturating_add(c.time(m, time)?)),
                    _ => {
                        let t = c.time(m, time)?;
                        Some(moment(m, t, op & REALTIME != 0))
                    }
                };
                if word(m, at)? != val {
                    return no(EAGAIN);
                }
                let [a, b] = key(m, at, private);
                let order = self.turn_number();
                let on = self.ends_at(m, at).map_or(format!("futex {at:#x}"), |t| format!("the end of thread {t}"));
                c.wait(until, on, &[on::FUTEX, 0, a, b, mask as u64, order])
            }
            k @ (1 | 10) => {
                let mask = if k == 10 { val3 } else { u32::MAX };
                if mask == 0 || at & 3 != 0 {
                    return no(EINVAL);
                }
                let key = key(m, at, private);
                ret(self.wake(m, key, val.max(1), mask) as u64)
            }
            k @ (3 | 4) => {
                let (n, move_n) = (val as i32, time as i32);
                if n < 0 || move_n < 0 {
                    return no(EINVAL);
                }
                let now = word(m, at)?;
                word(m, at2)?;
                if k == 4 && now != val3 {
                    return no(EAGAIN);
                }
                let (from, to) = (key(m, at, private), key(m, at2, private));
                let woken = if n > 0 { self.wake(m, from, n as u32, u32::MAX) } else { 0 };
                let moved = self.requeue(m, from, to, move_n as u32);
                ret((woken + if k == 4 || from != to { moved } else { 0 }) as u64)
            }
            5 => {
                let old = word(m, at2)?;
                word(m, at)?;
                let sext = |v: u32| (v << 20) as i32 >> 20;
                let (how, cmp) = (val3 >> 28 & 15, val3 >> 24 & 15);
                let (mut arg, with) = (sext(val3 >> 12 & 0xfff), sext(val3 & 0xfff));
                if how & 8 != 0 {
                    arg = 1i32.wrapping_shl(arg as u32)
                }
                let new = match how & 7 {
                    0 => arg as u32,
                    1 => old.wrapping_add(arg as u32),
                    2 => old | arg as u32,
                    3 => old & !(arg as u32),
                    4 => old ^ arg as u32,
                    _ => return no(ENOSYS),
                };
                let o = old as i32;
                let also = match cmp {
                    0 => o == with,
                    1 => o != with,
                    2 => o < with,
                    3 => o <= with,
                    4 => o > with,
                    5 => o >= with,
                    _ => return no(ENOSYS),
                };
                m.cpu.set_u32(at2, new)?;
                let (one, two) = (key(m, at, private), key(m, at2, private));
                let mut n = self.wake(m, one, val.max(1), u32::MAX);
                if also {
                    n += self.wake(m, two, (time as u32).max(1), u32::MAX)
                }
                ret(n as u64)
            }
            k @ (6 | 13) => self.lock_pi(m, c, private, k == 6 || op & REALTIME != 0),
            7 => {
                let w = word(m, at)?;
                if w & TID != m.tid() {
                    return no(EPERM);
                }
                let k = key(m, at, private);
                self.pass_on(m, at, k, 0)?;
                ok()
            }
            8 => {
                let w = word(m, at)?;
                match w & TID {
                    0 => {
                        m.cpu.set_u32(at, m.tid() | w & (WAITERS | OWNER_DIED))?;
                        ok()
                    }
                    t if t == m.tid() => no(EDEADLK),
                    _ => no(EAGAIN),
                }
            }
            11 | 12 => unknown("requeueing futex waiters to a priority-inheriting lock is not supported"),
            _ => no(ENOSYS),
        }
    }

    fn still_waits(&mut self, m: &mut Machine, c: &Call) -> R {
        let w = c.old.as_ref().unwrap();
        match c.waited().get(1) {
            Some(0) => {}
            Some(i) => return ret(if c.waited()[0] == on::FUTEXES { i - 1 } else { 0 }),
            None => return ok(),
        }
        if w.until.is_some_and(|u| u <= m.now()) {
            return no(ETIMEDOUT);
        }
        c.wait(w.until, &*w.on, c.waited())
    }

    fn ends_at(&self, m: &Machine, at: u64) -> Option<u32> {
        let pid = m.pid();
        self.tasks.iter().find(|(_, t)| t.clear_tid == at && t.pid == pid).map(|(id, _)| *id)
    }

    pub fn needs(&self, w: &Wait) -> Option<Need> {
        if w.what.get(8) != Some(&on::FUTEX) {
            return None;
        }
        match w.on.strip_prefix("the end of thread ") {
            Some(t) => t.parse().ok().map(Need::End),
            None => w.what.get(2).map(|at| Need::Word(*at)),
        }
    }

    fn lock_pi(&mut self, m: &mut Machine, c: &Call, private: bool, realtime: bool) -> R {
        if c.old.is_some() {
            return self.still_waits(m, c);
        }
        let (at, time) = (c.a[0], c.a[3]);
        let w = word(m, at)?;
        let owner = w & TID;
        if owner == 0 {
            m.cpu.set_u32(at, m.tid() | w & (WAITERS | OWNER_DIED))?;
            return ok();
        }
        if owner == m.tid() {
            return no(EDEADLK);
        }
        if !self.tasks.contains_key(&owner) {
            return no(ESRCH);
        }
        let until = match time {
            0 => None,
            _ => {
                let t = c.time(m, time)?;
                Some(moment(m, t, realtime))
            }
        };
        if until.is_some_and(|u| u <= m.now()) {
            return no(ETIMEDOUT);
        }
        m.cpu.set_u32(at, w | WAITERS)?;
        let [a, b] = key(m, at, private);
        let order = self.turn_number();
        c.wait(until, format!("the lock {at:#x} of thread {owner}"), &[on::FUTEX, 0, a, b, u32::MAX as u64, order])
    }

    fn pass_on(&mut self, m: &mut Machine, at: u64, k: [u64; 2], more: u32) -> Result<(), Out> {
        let list = self.waiting(m, k, u32::MAX);
        let word = match list.first() {
            Some((_, i)) => m.sys.threads[*i].id | more | if list.len() > 1 { WAITERS } else { 0 },
            None => more,
        };
        m.cpu.set_u32(at, word)?;
        self.wake(m, k, 1, u32::MAX);
        Ok(())
    }

    fn waiting(&self, m: &Machine, k: [u64; 2], mask: u32) -> Vec<(u64, usize)> {
        let mut v = vec![];
        for (i, t) in m.sys.threads.iter().enumerate().filter(|(_, t)| !t.dead) {
            let held = self.tasks.get(&t.id).and_then(|t| t.held.as_ref());
            match held.or(t.wait.as_ref()).and_then(|w| w.what.get(8..)) {
                Some([on::FUTEX, 0, a, b, own, order]) if [*a, *b] == k && *own as u32 & mask != 0 => {
                    v.push((*order, i))
                }
                Some([on::FUTEXES, 0, order, list @ ..]) if list.chunks(2).any(|w| w == k) => v.push((*order, i)),
                _ => {}
            }
        }
        v.sort_unstable();
        v
    }

    fn rewrite(&mut self, m: &mut Machine, i: usize, f: impl FnOnce(&mut [u64])) {
        let t = &mut m.sys.threads[i];
        let held = self.tasks.get_mut(&t.id).and_then(|t| t.held.as_mut());
        if let Some(w) = held.or(t.wait.as_mut()) {
            let mut v = w.what.to_vec();
            f(&mut v[8..]);
            w.what = v.into()
        }
    }

    fn wake(&mut self, m: &mut Machine, k: [u64; 2], n: u32, mask: u32) -> u32 {
        let list = self.waiting(m, k, mask);
        let n = (n as usize).min(list.len());
        for (_, i) in &list[..n] {
            self.rewrite(m, *i, |w| {
                w[1] = if w[0] == on::FUTEXES { 1 + w[3..].chunks(2).position(|x| x == k).unwrap() as u64 } else { 1 }
            })
        }
        if n > 0 {
            m.yield_now()
        }
        n as u32
    }

    pub(super) fn wake_shared(&mut self, m: &mut Machine, at: u64) {
        let k = key(m, at, false);
        self.wake(m, k, 1, u32::MAX);
    }

    fn requeue(&mut self, m: &mut Machine, from: [u64; 2], to: [u64; 2], n: u32) -> u32 {
        let list = self.waiting(m, from, u32::MAX);
        let mut k = 0;
        for (_, i) in list.iter().take(n as usize) {
            self.rewrite(m, *i, |w| {
                if w[0] == on::FUTEX {
                    (w[2], w[3]) = (to[0], to[1])
                }
            });
            k += 1
        }
        k
    }

    pub(super) fn robust(&mut self, m: &mut Machine, tid: u32) {
        let head = self.task(m).robust;
        if head == 0 {
            return;
        }
        let w = if self.proc(m).bits == 64 { 8usize } else { 4 };
        let mut one = |m: &mut Machine, entry: u64, offset: u64| {
            let at = (entry & !1).wrapping_add(offset);
            let Ok(v) = m.cpu.get_u32(at) else { return };
            if v & TID != tid || at & 3 != 0 {
                return;
            }
            let private = [false, true];
            if entry & 1 != 0 {
                for p in private {
                    let k = key(m, at, p);
                    if !self.waiting(m, k, u32::MAX).is_empty() {
                        let _ = self.pass_on(m, at, k, OWNER_DIED);
                        return;
                    }
                }
            }
            if m.cpu.set_u32(at, v & WAITERS | OWNER_DIED).is_ok() && v & WAITERS != 0 {
                self.wake_shared(m, at)
            }
        };
        let read = |m: &mut Machine, at: u64| m.cpu.get_n(at, w);
        let (Ok(mut at), Ok(offset), Ok(pending)) =
            (read(m, head), read(m, head.wrapping_add(w as u64)), read(m, head.wrapping_add(2 * w as u64)))
        else {
            return;
        };
        let offset = if w == 4 { offset as i32 as u64 } else { offset };
        for _ in 0..2048 {
            if at & !1 == head {
                break;
            }
            let next = read(m, at & !1);
            if at != pending {
                one(m, at, offset)
            }
            match next {
                Ok(n) => at = n,
                Err(_) => break,
            }
        }
        if pending != 0 {
            one(m, pending, offset)
        }
    }

    pub(super) fn futex_waitv(&mut self, m: &mut Machine, c: &Call) -> R {
        if c.old.is_some() {
            return self.still_waits(m, c);
        }
        let [list, n, flags, time, clock, _] = c.a;
        if flags != 0 || n == 0 || n > 128 || time != 0 && clock > 1 {
            return no(EINVAL);
        }
        let until = match time {
            0 => None,
            _ => {
                let t = self.long_time(m, time)?;
                Some(moment(m, t, clock == 0))
            }
        };
        let mut what = vec![on::FUTEXES, 0, 0];
        for i in 0..n {
            let at = list + i * 24;
            let (val, addr, f, zero) =
                (m.cpu.get_u64(at)?, m.cpu.get_u64(at + 8)?, m.cpu.get_u32(at + 16)?, m.cpu.get_u32(at + 20)?);
            if f & !0x83 != 0 || f & 3 != 2 || zero != 0 {
                return no(EINVAL);
            }
            if word(m, addr)? != val as u32 {
                return no(EAGAIN);
            }
            what.extend(key(m, addr, f & 128 != 0));
        }
        what[2] = self.turn_number();
        c.wait(until, "one of several futexes", &what)
    }

    fn long_time(&mut self, m: &mut Machine, at: u64) -> Result<u64, Out> {
        let (s, n) = (m.cpu.get_u64(at)?, m.cpu.get_u64(at + 8)?);
        if (s as i64) < 0 || n >= crate::world::SEC {
            return Err(Out::Err(EINVAL));
        }
        Ok(s.saturating_mul(crate::world::SEC).saturating_add(n))
    }

    pub(super) fn futex2_wake(&mut self, m: &mut Machine, c: &Call) -> R {
        let [at, mask, n, flags, ..] = c.a;
        if flags & !0x83 != 0 || flags & 3 != 2 || mask as u32 == 0 || at & 3 != 0 {
            return no(EINVAL);
        }
        let k = key(m, at, flags & 128 != 0);
        if n as i32 <= 0 {
            ok()
        } else {
            ret(self.wake(m, k, n as u32, mask as u32) as u64)
        }
    }

    pub(super) fn futex2_wait(&mut self, m: &mut Machine, c: &Call) -> R {
        if c.old.is_some() {
            return self.still_waits(m, c);
        }
        let [at, val, mask, flags, time, clock] = c.a;
        if flags & !0x83 != 0 || flags & 3 != 2 || mask as u32 == 0 || time != 0 && clock > 1 {
            return no(EINVAL);
        }
        let until = match time {
            0 => None,
            _ => {
                let t = self.long_time(m, time)?;
                Some(moment(m, t, clock == 0))
            }
        };
        if word(m, at)? != val as u32 {
            return no(EAGAIN);
        }
        let [a, b] = key(m, at, flags & 128 != 0);
        let order = self.turn_number();
        c.wait(until, format!("futex {at:#x}"), &[on::FUTEX, 0, a, b, mask as u32 as u64, order])
    }
}
