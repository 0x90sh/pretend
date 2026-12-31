//! File locks: `fcntl` (per process or per open file) and `flock`.

use super::err::*;
use super::facts::Fact;
use super::order::Words;
use super::{no, ok, on, Call, Linux, Open, Out, Src, R};
use crate::machine::Machine;
use crate::vfs::{Id, Kind};
use pretend_core::arch::Arch;
use pretend_keep::Keep;
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Keep)]
pub enum Owner {
    Process(u32),
    Open(u32),
}

#[derive(Clone, Copy, Keep)]
pub struct Lock {
    pub node: Id,
    pub owner: Owner,
    pub write: bool,
    pub whole: bool,
    pub start: u64,
    /// First byte after the range, `u64::MAX` for the end of the file wherever it is.
    pub end: u64,
    pub pid: u32,
}

struct Wish {
    kind: u16,
    start: u64,
    end: u64,
}

const READ: u16 = 0;
const WRITE: u16 = 1;
const NONE: u16 = 2;
const MOST: usize = 65536;

impl Linux {
    pub(super) fn lock_call(&mut self, m: &mut Machine, c: &Call, open: u32, o: &Open) -> R {
        let [_, cmd, at, ..] = c.a;
        let cmd = cmd as u32;
        let (s, sl, p, n) = match (c.bits, cmd) {
            (64, _) => (8, 16, 24, 8),
            (_, 5..=7) if c.abi(m).arch == Arch::Mips => (4, 8, 16, 4),
            (_, 5..=7) => (4, 8, 12, 4),
            _ if c.abi(m).even() => (8, 16, 24, 8),
            _ => (4, 12, 20, 8),
        };
        let by_open = cmd >= 36;
        let what = match cmd {
            5 | 12 | 36 => 0,
            6 | 13 | 37 => 1,
            _ => 2,
        };
        let facts = c.abi(m).facts();
        let (kind, whence) = (facts.from(Fact::Flock, m.cpu.get_u16(at)? as u32) as u16, m.cpu.get_u16(at + 2)?);
        let num = |m: &mut Machine, off: u64| -> Result<i64, Out> {
            let v = m.cpu.get_n(at + off, n)?;
            Ok(if n == 4 { v as i32 as i64 } else { v as i64 })
        };
        let (start, len) = (num(m, s)?, num(m, sl)?);
        if by_open && m.cpu.get_u32(at + p)? != 0 {
            return no(EINVAL);
        }
        let (node, size) = match o.src {
            Src::Node(id) => {
                (id, m.sys.world.files.get(id).map_or(0, |n| if matches!(n.kind, Kind::File(_)) { n.len() } else { 0 }))
            }
            _ => (1 << 62 | open as u64, 0),
        };
        let base = match whence {
            0 => 0,
            1 => o.pos as i64,
            2 => size as i64,
            _ => return no(EINVAL),
        };
        let Some(from) = base.checked_add(start) else { return no(EOVERFLOW) };
        let (from, to) = match len {
            0 => (from, i64::MAX),
            l if l > 0 => (from, from.saturating_add(l)),
            l => (from.saturating_add(l), from),
        };
        if from < 0 {
            return no(EINVAL);
        }
        let end = if len == 0 { u64::MAX } else { to as u64 };
        let w = Wish { kind, start: from as u64, end };
        let owner = if by_open { Owner::Open(open) } else { Owner::Process(m.pid()) };
        if what == 0 {
            if kind > WRITE {
                return no(EINVAL);
            }
            let Some(l) = self.in_the_way(node, owner, &w, false) else {
                m.cpu.set_n(at, facts.to(Fact::Flock, NONE as u32) as u64, 2)?;
                return ok();
            };
            m.cpu.set_n(at, facts.to(Fact::Flock, if l.write { WRITE } else { READ } as u32) as u64, 2)?;
            m.cpu.set_n(at + 2, 0, 2)?;
            m.cpu.set_n(at + s, l.start, n)?;
            m.cpu.set_n(at + sl, if l.end == u64::MAX { 0 } else { l.end - l.start }, n)?;
            m.cpu.set_u32(at + p, if let Owner::Open(_) = l.owner { u32::MAX } else { l.pid })?;
            return ok();
        }
        match kind {
            READ if o.flags & 3 == 1 => return no(EBADF),
            WRITE if o.flags & 3 == 0 => return no(EBADF),
            READ | WRITE | NONE => {}
            _ => return no(EINVAL),
        }
        if kind != NONE {
            if let Some(l) = self.in_the_way(node, owner, &w, false) {
                if what == 1 {
                    return no(EAGAIN);
                }
                return c.wait(None, format!("a lock of process {} on {}", l.pid, o.path), &[on::CHANGE, self.changes]);
            }
        }
        if self.locks.len() >= MOST && kind != NONE {
            return no(ENOLCK);
        }
        self.set_lock(m, node, owner, &w);
        ok()
    }

    fn in_the_way(&self, node: Id, owner: Owner, w: &Wish, whole: bool) -> Option<Lock> {
        self.locks
            .iter()
            .filter(|l| l.node == node && l.owner != owner && l.whole == whole && (l.write || w.kind == WRITE))
            .filter(|l| l.start < w.end && w.start < l.end)
            .min_by_key(|l| l.start)
            .copied()
    }

    fn set_lock(&mut self, m: &mut Machine, node: Id, owner: Owner, w: &Wish) {
        let (mut start, mut end) = (w.start, w.end);
        let write = w.kind == WRITE;
        let list = Arc::make_mut(&mut self.locks);
        let mut rest = vec![];
        list.retain(|l| {
            if l.node != node || l.owner != owner || l.whole {
                return true;
            }
            let same = w.kind != NONE && l.write == write;
            if same && l.start <= end && start <= l.end {
                (start, end) = (start.min(l.start), end.max(l.end));
                return false;
            }
            if l.start >= end || start >= l.end {
                return true;
            }
            if l.start < start {
                rest.push(Lock { end: start, ..*l })
            }
            if l.end > end {
                rest.push(Lock { start: end, ..*l })
            }
            false
        });
        list.extend(rest);
        if w.kind != NONE {
            list.push(Lock { node, owner, write, whole: false, start, end, pid: m.pid() })
        }
        self.changed(m)
    }

    pub(super) fn flock_node(&mut self, m: &mut Machine, c: &Call, open: u32, node: Id) -> R {
        let op = c.a[1] as u32;
        let kind = match op & !4 {
            1 => READ,
            2 => WRITE,
            8 => NONE,
            _ => return no(EINVAL),
        };
        let owner = Owner::Open(open);
        let old = self.locks.iter().position(|l| l.node == node && l.owner == owner && l.whole);
        if let Some(i) = old {
            if kind != NONE && self.locks[i].write == (kind == WRITE) {
                return ok();
            }
            Arc::make_mut(&mut self.locks).remove(i);
            self.changed(m)
        }
        if kind == NONE {
            return ok();
        }
        let w = Wish { kind, start: 0, end: u64::MAX };
        if let Some(l) = self.in_the_way(node, owner, &w, true) {
            if op & 4 != 0 {
                return no(EAGAIN);
            }
            return c.wait(None, format!("a lock of process {}", l.pid), &[on::CHANGE, self.changes]);
        }
        Arc::make_mut(&mut self.locks).push(Lock {
            node,
            owner,
            write: kind == WRITE,
            whole: true,
            start: 0,
            end: u64::MAX,
            pid: m.pid(),
        });
        ok()
    }

    pub(super) fn locks_text(&self) -> String {
        let row = |(i, l): (usize, &Lock)| {
            let by = if l.whole {
                "FLOCK "
            } else if let Owner::Open(_) = l.owner {
                "OFDLCK"
            } else {
                "POSIX "
            };
            let end = if l.end == u64::MAX { "EOF".into() } else { (l.end - 1).to_string() };
            let pid = if let (Owner::Open(_), false) = (l.owner, l.whole) { -1 } else { l.pid as i32 };
            format!(
                "{}: {by} ADVISORY  {} {pid} 08:03:{} {} {end}\n",
                i + 1,
                if l.write { "WRITE" } else { "READ " },
                l.node,
                l.start
            )
        };
        self.locks.iter().enumerate().map(row).collect()
    }
}
