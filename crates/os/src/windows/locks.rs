//! Byte range locks of files. A lock belongs to the file object, not to the handle or the process.

use super::request::{Op, Req, Sort, Step};
use super::*;
use crate::vfs::Id;
use pretend_keep::Keep;
use sync::Cond;

pub const CALLS: &[(&str, Call)] = &[("LockFile", lock), ("UnlockFile", unlock)];

const MOST: usize = 1 << 16;

#[derive(Clone, Copy, Debug, PartialEq, Keep)]
pub struct Lock {
    pub from: u64,
    pub len: u64,
    pub exclusive: bool,
    pub key: u32,
}

impl Lock {
    /// Whether the lock overlaps a range. A lock of length zero only conflicts with ranges that span
    /// its position.
    fn meets(&self, from: u64, len: u64) -> bool {
        let end = |f: u64, n: u64| f as u128 + n as u128;
        (from as u128) < end(self.from, self.len) && (self.from as u128) < end(from, len)
    }
}

impl Windows {
    fn locks(&self, node: Id) -> impl Iterator<Item = (u32, Lock)> + '_ {
        let of = move |o: &Obj| matches!(&o.kind, Ob::File(f) if f.node() == Some(node));
        let files = self.objs.iter().filter(move |(_, o)| of(o));
        files.flat_map(
            |(k, o)| if let Ob::File(f) = &o.kind { f.locks.iter().map(|l| (k, *l)).collect() } else { vec![] },
        )
    }

    pub fn locked(&self, own: u32, node: Id, from: u64, len: u64, write: bool) -> bool {
        self.locks(node).any(|(k, l)| (write && !l.exclusive || l.exclusive && k != own) && l.meets(from, len))
    }

    pub fn lock_free(&self, file: u32, l: &Lock) -> bool {
        let Some(Ob::File(f)) = self.ob(file) else { return true };
        let Some(node) = f.node() else { return true };
        !self.locks(node).any(|(_, x)| (l.exclusive || x.exclusive) && x.meets(l.from, l.len))
    }

    pub fn take_lock(&mut self, file: u32, l: Lock) -> Result<Step, Out> {
        if !self.lock_free(file, &l) {
            return Ok(Step::Not(Cond::Lock(file, l), "a locked part of a file".into()));
        }
        let have = &mut self.file_mut(file).locks;
        if have.len() >= MOST {
            return Err(Out::St(st::INSUFFICIENT_RESOURCES));
        }
        Arc::make_mut(have).push(l);
        Ok(Step::Done(st::SUCCESS, 0))
    }
}

fn refuse(w: &mut Windows, m: &mut Machine, iosb: u64, s: u32) -> Out {
    let r = Req { file: 0, event: 0, apc: 0, context: 0, iosb, to: iosb, sort: Sort::Other };
    w.put_iosb(m, m.pid(), &r, s, 0, false);
    Out::St(s)
}

fn lock(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, event, apc, context, iosb, off, size, key, now, exclusive, ..] = *a;
    let (id, f) = w.file(m, h, 0)?;
    let node = f.node();
    if w.handle(m, h)?.access & 3 == 0 {
        return Err(Out::St(st::ACCESS_DENIED));
    }
    let node = node.ok_or(Out::St(st::INVALID_DEVICE_REQUEST))?;
    let l = Lock {
        from: m.cpu.read_u64(off)?,
        len: m.cpu.read_u64(size)?,
        exclusive: exclusive as u8 != 0,
        key: key as u32,
    };
    let r = w.begin(m, id, event, apc, context, iosb)?;
    if m.sys.world.files.get(node).is_none_or(|n| n.is_dir()) {
        return Err(refuse(w, m, iosb, st::INVALID_PARAMETER));
    }
    if l.len > 1 && l.from.checked_add(l.len - 1).is_none() {
        return Err(refuse(w, m, iosb, st::INVALID_LOCK_RANGE));
    }
    if now as u8 != 0 && !w.lock_free(id, &l) {
        return Err(refuse(w, m, iosb, st::LOCK_NOT_GRANTED));
    }
    w.request(m, r, Op::Lock(l))
}

fn unlock(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, iosb, off, size, key, ..] = *a;
    let (id, f) = w.file(m, h, 0)?;
    f.node().ok_or(Out::St(st::INVALID_DEVICE_REQUEST))?;
    m.cpu.probe_write(iosb, 16)?;
    let (from, len) = (m.cpu.read_u64(off)?, m.cpu.read_u64(size)?);
    let l = &mut w.file_mut(id).locks;
    let Some(i) = l.iter().position(|x| (x.from, x.len, x.key) == (from, len, key as u32)) else {
        return Err(refuse(w, m, iosb, st::RANGE_NOT_LOCKED));
    };
    Arc::make_mut(l).remove(i);
    m.cpu.write(iosb, &[0; 16])?;
    w.poll_io(m);
    m.yield_now();
    Ok(st::SUCCESS)
}
