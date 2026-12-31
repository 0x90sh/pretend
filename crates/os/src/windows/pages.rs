//! Reading, writing, locking and flushing the memory of any process.

use super::mm::*;
use super::*;
use pretend_core::mem::{self, PAGE};

pub const CALLS: &[(&str, Call)] = &[
    ("ReadVirtualMemory", read_other),
    ("ReadVirtualMemoryEx", read_other),
    ("WriteVirtualMemory", write_other),
    ("LockVirtualMemory", |w, m, a| keep_in(w, m, a, true)),
    ("UnlockVirtualMemory", |w, m, a| keep_in(w, m, a, false)),
    ("FlushVirtualMemory", flush),
];

fn read_other(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, at, buf, len, done, ..] = *a;
    let pid = w.process(m, h, 0x10)?;
    if len > 1 << 30 || at.checked_add(len).is_none() {
        return Err(Out::St(st::ACCESS_VIOLATION));
    }
    if done != 0 {
        m.cpu.probe_write(done, 8)?;
    }
    // all or nothing: if any part is unreadable, no byte is copied
    let whole =
        w.inside(m, pid, |_, m| mem::split_pages(at, len as usize).all(|(from, _)| m.cpu.read_n(from, 1).is_ok()));
    let len = if whole { len } else { 0 };
    let mut sum = 0;
    for (from, n) in mem::split_pages(at, len as usize) {
        let b = w.inside(m, pid, |_, m| m.cpu.read_vec(from, n))?;
        m.cpu.write(buf + sum, &b)?;
        sum += n as u64
    }
    if done != 0 {
        m.cpu.write_u64(done, sum)?;
    }
    if whole {
        Ok(st::SUCCESS)
    } else {
        Err(Out::St(st::PARTIAL_COPY))
    }
}

fn keep_in(w: &mut Windows, m: &mut Machine, a: &A, yes: bool) -> R {
    let [h, base_at, size_at, kind, ..] = *a;
    let (base, size) = (m.cpu.read_u64(base_at)?, m.cpu.read_u64(size_at)?);
    m.cpu.probe_write(base_at, 8)?;
    m.cpu.probe_write(size_at, 8)?;
    let pid = w.process(m, h, 8)?;
    let end = base.checked_add(size).and_then(|e| e.checked_next_multiple_of(PAGE));
    let (Some(end), true) = (end, size != 0 && matches!(kind as u32, 1..=3)) else {
        return Err(Out::St(st::INVALID_PARAMETER));
    };
    let (first, n) = (base / PAGE, end / PAGE - base / PAGE);
    let p = &w.procs[&pid];
    let mine = p.locked.range(first..end / PAGE).count() as u64;
    if !yes && mine < n {
        return Err(Out::St(st::NOT_LOCKED));
    }
    if yes {
        let room = (p.working.0 / PAGE).saturating_sub(8);
        if end <= p.top && p.locked.len() as u64 + n - mine > room {
            return Err(Out::St(st::WORKING_SET_QUOTA));
        }
        w.inside(m, pid, |_, m| (first..first + n).try_for_each(|k| m.cpu.read_n(k * PAGE, 1).map(|_| ())))?;
    }
    let list = Arc::make_mut(&mut w.procs.get_mut(&pid).unwrap().locked);
    (first..first + n).for_each(|k| {
        if yes {
            list.insert(k)
        } else {
            list.remove(&k)
        };
    });
    m.cpu.write_u64(base_at, first * PAGE)?;
    m.cpu.write_u64(size_at, n * PAGE)?;
    Ok(if yes && mine > 0 { st::WAS_LOCKED } else { st::SUCCESS })
}

fn flush(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, base_at, size_at, iosb, ..] = *a;
    let (base, size) = (m.cpu.read_u64(base_at)?, m.cpu.read_u64(size_at)?);
    m.cpu.probe_write(base_at, 8)?;
    m.cpu.probe_write(size_at, 8)?;
    m.cpu.probe_write(iosb, 16)?;
    let pid = w.process(m, h, 8)?;
    let start = base / PAGE * PAGE;
    let end = match size {
        0 => w.inside(m, pid, |_, m| m.cpu.mem.region(start).map(|r| r.end)),
        n => base.checked_add(n).and_then(|e| e.checked_next_multiple_of(PAGE)),
    };
    let shown = w.inside(m, pid, |_, m| m.cpu.mem.region(start).is_some_and(|r| r.tag & 3 == MAP));
    let (true, Some(end)) = (shown, end) else { return Err(Out::St(st::NOT_MAPPED_VIEW)) };
    m.cpu.write_u64(base_at, start)?;
    m.cpu.write_u64(size_at, end - start)?;
    m.cpu.write(iosb, &[0; 16])?;
    Ok(st::SUCCESS)
}

fn write_other(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, at, buf, len, done, ..] = *a;
    let pid = w.process(m, h, 0x20)?;
    if len > 1 << 30 || at.checked_add(len).is_none() {
        return Err(Out::St(st::ACCESS_VIOLATION));
    }
    if done != 0 {
        m.cpu.probe_write(done, 8)?;
    }
    let mut sum = 0;
    let mut r = Ok(st::SUCCESS);
    for (from, n) in mem::split_pages(at, len as usize) {
        let part = m.cpu.read_vec(buf.wrapping_add(sum), n)?;
        if w.inside(m, pid, |_, m| m.cpu.write(from, &part)).is_err() {
            r = Err(Out::St(st::PARTIAL_COPY));
            break;
        }
        sum += n as u64
    }
    if done != 0 {
        m.cpu.write_u64(done, sum)?;
    }
    if pid != m.pid() && sum > 0 {
        m.event(What::Process { text: format!("wrote {sum:#x} bytes into process {pid} at {at:#x}").into() })
    }
    r
}
