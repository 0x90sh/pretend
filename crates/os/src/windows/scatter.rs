//! Scatter and gather I/O (`ReadFileScatter`, `WriteFileGather`). Only files opened unbuffered and
//! overlapped support it.

use super::file::{place, Body, UNBUFFERED};
use super::request::{Req, Sort};
use super::*;
use crate::machine::Place;
use pretend_core::mem::PAGE;

pub const SECTOR: u64 = 512;
/// Upper bound for one call, because the segment list may name the same page many times.
const MOST: u64 = 64 << 20;

pub const CALLS: &[(&str, Call)] =
    &[("ReadFileScatter", |w, m, a| pages(w, m, a, false)), ("WriteFileGather", |w, m, a| pages(w, m, a, true))];

fn pages(w: &mut Windows, m: &mut Machine, a: &A, out: bool) -> R {
    let [h, event, apc, context, iosb, list, len, off, ..] = *a;
    let len = len as u32 as u64;
    let (id, f) = w.file(m, h, if out { 2 } else { 1 })?;
    let f = f.clone();
    let Body::Disk(node) = f.body else { return Err(Out::St(st::INVALID_DEVICE_REQUEST)) };
    let Some(size) = m.sys.world.files.get(node).and_then(|n| n.data()).map(|d| d.len()) else {
        return Err(Out::St(st::INVALID_DEVICE_REQUEST));
    };
    if f.waits() || f.options & UNBUFFERED == 0 || off == 0 || !len.is_multiple_of(SECTOR) {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let from = place(m, &f, off, size)?;
    if !from.is_multiple_of(SECTOR) {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    if len > MOST {
        return Err(Out::St(st::INSUFFICIENT_RESOURCES));
    }
    let mut parts = vec![];
    for i in 0..len.div_ceil(PAGE) {
        let at = m.cpu.read_u64(list.wrapping_add(i * 8))?;
        let n = PAGE.min(len - i * PAGE) as usize;
        if at & (PAGE - 1) != 0 {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        if out {
            m.cpu.read(at, &mut [0])?
        } else {
            m.cpu.probe_write(at, n)?
        }
        parts.push((at, n))
    }
    if out && from.checked_add(len).is_none_or(|e| e > 1 << 40) {
        return Err(Out::St(st::DISK_FULL));
    }
    if w.locked(id, node, from, len, out) {
        return Err(Out::St(st::FILE_LOCK_CONFLICT));
    }
    let r = Req { sort: if out { Sort::Write } else { Sort::Read }, ..w.begin(m, id, event, apc, context, iosb)? };
    let mut done = 0;
    if out {
        let before = m.sys.world.files.get(node).map(|n| n.times);
        for (at, n) in parts {
            let b = m.cpu.read_vec(at, n)?;
            m.file_write(node, from + done, &b)?;
            m.flow(at, n as u64, false, Place::File(node, from + done));
            done += n as u64
        }
        if len > 0 {
            w.touched(m, id, before, from + len > size)
        }
        return Ok(w.end_disk(m, &f, r, st::SUCCESS, done));
    }
    for (at, n) in parts {
        let mut b = vec![0; (n as u64).min(size.saturating_sub(from + done)) as usize];
        let k = m.file_read(node, from + done, &mut b);
        m.cpu.write(at, &b[..k])?;
        m.flow(at, k as u64, true, Place::File(node, from + done));
        done += k as u64
    }
    let status = if len > 0 && done == 0 { st::END_OF_FILE } else { st::SUCCESS };
    Ok(w.end_disk(m, &f, r, status, done))
}
