//! Querying and setting process information, by `PROCESSINFOCLASS` value.

use super::info::*;
use super::sizes::{self, answer, Of};
use super::*;
use crate::world::TSC_PER_NS;

/// `ProcessDebugFlags`: 1 while the debugger of a process also gets the processes that it creates.
pub const DEBUG_FLAGS: u32 = 31;

pub const CALLS: &[(&str, Call)] = &[("QueryInformationProcess", query), ("SetInformationProcess", set)];

const GAPS: &[(u32, u32)] = &[
    (5, 6),
    (8, 9),
    (11, 11),
    (13, 13),
    (16, 17),
    (25, 25),
    (35, 35),
    (40, 41),
    (48, 48),
    (53, 53),
    (56, 57),
    (62, 63),
    (68, 68),
    (78, 78),
    (80, 80),
    (83, 83),
    (86, 86),
    (90, 91),
    (93, 93),
    (95, 95),
    (98, 105),
    (107, 108),
    (112, 113),
    (116, u32::MAX),
];

impl Proc {
    pub fn shares_debugger(&self) -> bool {
        self.kept.get(&DEBUG_FLAGS).is_none_or(|b| b[0] != 0)
    }
}

fn query(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, class, buf, size, needed, ..] = *a;
    let class = class as u32;
    query_start(m, matches!(class, 61 | 70), buf, needed)?;
    if gap(GAPS, class) {
        return Err(Out::St(st::INVALID_INFO_CLASS));
    }
    let pid = match sizes::before(m, Of::Process, h, [class, size as u32], needed)? {
        Some(right) => {
            let o = w.need(m, h, "Process", right)?;
            kind_of!(w, o, Ob::Process(p) => *p)?
        }
        None => m.pid(),
    };
    let Some(p) = w.procs.get(&pid).cloned() else { return query_other(w, m, pid, class, [buf, size, needed]) };
    let n32 = |v: u32| Bytes::new().u32(v);
    let n64 = |v: u64| Bytes::new().u64(v);
    let b = match class {
        c if c < 0x100 && p.kept.contains_key(&c) => Bytes(p.kept[&c].clone()),
        0 => {
            let code = p.exit.unwrap_or(st::PENDING);
            let b = Bytes::new()
                .u32(code)
                .u32(0)
                .u64(p.peb)
                .u64(w.affinity(m, pid))
                .u32(w.base(pid))
                .u32(0)
                .u64(pid as u64)
                .u64(p.parent as u64);
            if size as u32 == 0x40 {
                let flags = (p.bits == 32) as u32 * 2 | (p.exit.is_some()) as u32 * 4 | (p.frozen > 0) as u32 * 0x10;
                Bytes::new().u64(0x40).raw(&b.0).u32(flags).u32(0)
            } else {
                b
            }
        }
        1 => {
            let b = Bytes::new().u64(180_000).u64(24_000).u64(p.working.0).u64(p.working.1).u64(u64::MAX).u64(u64::MAX);
            if size as u32 == 0x58 {
                b.u64(u64::MAX).u64(0).u64(0).u64(0).u32(p.hard).u32(0)
            } else {
                b
            }
        }
        2 => [21, 4, 180, 81_200, 900, 3100].iter().zip(p.io).fold(Bytes::new(), |b, (was, n)| b.u64(was + n)),
        3 => {
            let end = if p.bits == 32 { 1 << 32 } else { u64::MAX };
            let (used, taken) = w.inside(m, pid, |_, m| {
                let taken: u64 = m.cpu.mem.regions().filter(|r| r.end < end).map(|r| r.end - r.start).sum();
                (m.cpu.mem.pages * 4096, taken)
            });
            // for 64-bit programs, control flow guard reserves a 2 TB bitmap
            let size_of_all = taken + if p.bits == 32 { 0 } else { 2 << 40 };
            let b = Bytes::new().u64(size_of_all).u64(size_of_all).u32((used / 2048) as u32).u32(0);
            let b = b
                .u64(used + (4 << 20))
                .u64(used + (4 << 20))
                .u64(180_000)
                .u64(170_000)
                .u64(24_000)
                .u64(21_000)
                .u64(used)
                .u64(used);
            match size as u32 {
                0x60 => b.u64(used),
                0x70 => b.u64(used).u64(used).u64(0),
                _ => b,
            }
        }
        4 => {
            let run = w.process_time(m, pid) / 100;
            let end = if p.exit.is_some() { filetime(p.ended) } else { 0 };
            n64(filetime(p.started)).u64(end).u64(run / 9 / 156_250 * 156_250).u64(run / 156_250 * 156_250)
        }
        // ProcessDebugPort, ProcessDebugObjectHandle
        7 => n64(if p.debug != 0 { u64::MAX } else { 0 }),
        30 if p.debug == 0 => {
            answer(m, Of::Process, class, [buf, size, needed], &[0; 8])?;
            return Err(Out::St(st::PORT_NOT_SET));
        }
        30 => {
            m.cpu.probe_write(buf, 8)?;
            let h = w.new_handle(m, p.debug, 0x1f_000f, 0);
            n64(h)
        }
        DEBUG_FLAGS => n32(p.shares_debugger() as u32),
        12 => n32(p.hard_errors),
        18 => Bytes::new().u8(0).u8(p.priority as u8),
        20 if size as u32 == 8 => {
            let n = p.handles.len() as u32;
            m.cpu.write(buf, &n32(n).u32(n).0)?;
            if needed != 0 {
                m.cpu.write_u32(needed, 4)?
            }
            return Ok(st::SUCCESS);
        }
        20 => n32(p.handles.len() as u32),
        14 => n64(180_000)
            .u64(170_000)
            .u64(1 << 40)
            .u64(24_000)
            .u64(21_000)
            .u64(1 << 40)
            .u64(9 << 20)
            .u64(8 << 20)
            .u64(u64::MAX),
        22 => n32(0),
        19 | 46 | 109 => n32(0),
        21 if size as u32 == 16 => {
            m.cpu.write(buf, &n64(w.affinity(m, pid)).u16(0).0)?;
            if needed != 0 {
                m.cpu.write_u32(needed, 16)?
            }
            return Ok(st::SUCCESS);
        }
        21 => n64(w.affinity(m, pid)),
        28 => n32(1),
        45 => n32(0),
        23 => {
            let more = root::more_drives(&m.sys.world.files);
            let all = more.iter().fold(4, |all, d| all | 1 << (d - b'A'));
            let mut b = Bytes::new().u32(all).to(if size as u32 == 0x30 { 0x30 } else { 0x24 });
            b.0[4 + 2] = 3;
            more.iter().for_each(|d| b.0[4 + (d - b'A') as usize] = 3);
            b
        }
        24 => n32(w.session(pid)),
        26 => n64(p.peb32),
        27 | 43 => {
            let t = if class == 43 { w.dos_path(&p.path) } else { p.path.to_string() };
            return counted(m, buf, size, needed, &t);
        }
        29 => n32(0),
        33 => n32(2),
        34 => {
            if pid != m.pid() {
                return Err(Out::St(st::INVALID_PARAMETER));
            }
            n32(0x0d)
        }
        36 => n32(p.cookie),
        37 => {
            let i = p.image.as_ref().and_then(|s| s.image.as_ref()).ok_or(Out::St(st::INVALID_PARAMETER))?;
            Bytes(section::image_info(&i.pe, p.base, i.from.len() as u64))
        }
        38 => n64(m.cpu.profile.cycles(w.process_time(m, pid) * TSC_PER_NS)).u64(0),
        39 => n32(5),
        47 if size as u32 == 0 => {
            if needed != 0 {
                m.cpu.write_u32(needed, 2)?
            }
            return Err(Out::St(st::BUFFER_TOO_SMALL));
        }
        47 if size & 1 != 0 => return Err(Out::St(st::INVALID_PARAMETER)),
        47 => Bytes::new().u16(0),
        // ProcessConsoleHostProcess, with a flag in the lowest bit
        49 => n64(if p.console != 0 { w.cons.get(&p.console).map_or(7204, |c| c.host as u64) | 1 } else { 0 }),
        // ProcessImageFileMapping: whether a file is the one the process was created from
        44 => {
            let h = m.cpu.read_u64(buf)?;
            let (_, f) = w.file(m, h, 0)?;
            if w.handle(m, h)?.access & 0x20 == 0 {
                return Err(Out::St(st::ACCESS_DENIED));
            }
            let same = matches!(f.body, file::Body::Disk(n) if *w.device_path_of(m, n) == *p.path);
            return if same { Ok(st::SUCCESS) } else { Err(Out::St(st::UNSUCCESSFUL)) };
        }
        51 => {
            let list = p.handles.iter().fold(n64(p.handles.len() as u64).u64(0), |b, (n, h)| {
                let kind = w.ob(h.obj).map_or(0, |o| kinds::index(o.type_name()));
                b.u64(*n as u64).u64(1).u64(1).u32(h.access).u32(kind as u32).u32(h.inherit as u32 * 2).u32(0)
            });
            list
        }
        52 => {
            let flags = w.guard_info(pid, m.cpu.read_u32(buf)?)?;
            m.cpu.write_u32(buf + 4, flags)?;
            return Ok(st::SUCCESS);
        }
        54 => n32(0),
        55 | 67 | 79 => n64(0),
        58 => {
            let mut b = p.handles.keys().fold(Bytes::new(), |b, h| b.u32(*h as u32));
            b.0.truncate(size as u32 as usize & !3);
            b
        }
        59 => n32(1),
        70 => Bytes::new().u8(p.kept.contains_key(&70) as u8),
        74 | 87 => Bytes::new().u8(0),
        96 => n32(0),
        73 => Bytes::new().to(3),
        97 => n64(0),
        106 => n32(0x10),
        60 => return counted(m, buf, size, needed, &p.command),
        61 => Bytes::new().u8(0),
        64 => {
            let since = m.now().saturating_sub(m.unix().saturating_sub(p.started)) / 100;
            return record(m, pid, [filetime(p.started), since], &w.dos_path(&p.path), &p.command, [buf, size, needed]);
        }
        32 => {
            let only = m.cpu.read_u64(buf)?;
            let (all, b) =
                obj::trace_list(&p, pid, only, size as u32 as usize).ok_or(Out::St(st::INVALID_PARAMETER))?;
            m.cpu.write(buf, &b)?;
            if needed != 0 {
                m.cpu.write_u32(needed, b.len() as u32)?
            }
            return if all { Ok(st::SUCCESS) } else { Err(Out::St(st::INFO_LENGTH_MISMATCH)) };
        }
        // ProcessJobMemoryInformation: shared, private and peak private usage, and the limits
        69 => {
            let used = w.inside(m, pid, |_, m| m.cpu.mem.pages) * 4096;
            Bytes::new().u64(1 << 20).u64(used).u64(used).u64(0).u64(0)
        }
        65 => {
            let ask = m.cpu.read_vec(buf, 32)?;
            return match ask[0..4] {
                [3, 0, 0, 0] if ask[8..16] == [0; 8] => Ok(st::SUCCESS),
                [3, 0, 0, 0] => Err(Out::St(st::INVALID_PARAMETER)),
                _ => Err(Out::St(st::REVISION_MISMATCH)),
            };
        }
        66 => n64(0),
        71 | 75 => n32(0),
        76 => return energy(m, [buf, size, needed]),
        82 => n32(0).u32(4).u32(1).to(0x90),
        77 => n32(1).u64(0),
        88 => {
            let (now, old) = (m.now() / 100, m.unix().saturating_sub(p.started) / 100);
            n64(now).u64(now).u64(0).u64(old).u64(old).u64(0).u64(0)
        }
        89 => n64(200),
        92 => n64(0x11_0000 + pid as u64),
        94 => n32(0xde).u32(1),
        50 => w.inside(m, pid, |_, m| {
            let of = m.cpu.read_u64(p.peb + 0x20)?;
            let (flags, len, at) =
                (m.cpu.read_u32(of + 0xa4)?, m.cpu.read_u32(of + 0xb0)? & 0xffff, m.cpu.read_u64(of + 0xb8)?);
            Ok::<_, Out>(Bytes::new().u32(flags).u16(len as u16).raw(&m.cpu.read_vec(at, len as usize)?))
        })?,
        110 => n32(2),
        111 => n32(5),
        114 => n64(0).u64(0),
        115 => {
            if m.cpu.read_u32(buf.wrapping_add(4))? != 0 {
                return Err(Out::St(st::INVALID_PARAMETER));
            }
            m.cpu.write_u32(buf, m.tid())?;
            if needed != 0 {
                m.cpu.write_u32(needed, 4)?
            }
            return Ok(st::SUCCESS);
        }
        15 | 42 => return Err(Out::St(st::UNSUCCESSFUL)),
        10 => return Err(Out::St(st::NOT_IMPLEMENTED)),
        72 => return Err(Out::St(st::OBJECT_TYPE_MISMATCH)),
        81 | 84 | 85 => return Err(Out::St(st::ACCESS_DENIED)),
        c => return unknown(format!("unsupported process information class {c}")),
    };
    answer(m, Of::Process, class, [buf, size, needed], &b.0)
}

fn energy(m: &mut Machine, [buf, size, needed]: [u64; 3]) -> R {
    let b = Bytes::new().to(0x20).u64(9 << 20).to(0x38).u64(8 << 20).to(0x1b0).0;
    m.cpu.write(buf, &b[..b.len().min(size as u32 as usize)])?;
    if needed != 0 {
        m.cpu.write_u32(needed, b.len() as u32)?
    }
    Ok(st::SUCCESS)
}

fn counted(m: &mut Machine, buf: u64, size: u64, needed: u64, t: &str) -> R {
    let t = to_wide(t);
    let n = t.len() as u16;
    let b = Bytes::new().u16(n).u16(n + 2).u32(0).u64(buf.wrapping_add(16)).raw(&t).u16(0);
    give(m, buf, size, needed, &b.0)
}

fn record(
    m: &mut Machine,
    pid: u32,
    [born, since]: [u64; 2],
    path: &str,
    command: &str,
    [buf, size, needed]: [u64; 3],
) -> R {
    let (path, command) = (to_wide(path), to_wide(command));
    let user = token::user_sid(&m.sys.world.me).bytes();
    let (boot, number) = (42, pid as u64 * 3 + 5000);
    let b = Bytes::new().u32(0x60).u32(pid).u64(boot << 48 | number).u64(born).u64(since).u64(since).u64(number);
    let b = b.u64(210_000_000).u32(1).u32(boot as u32).u32(0).u32(0);
    let at = 0x60 + user.len();
    let head = b.0.clone();
    let b = b.u32(0x60).u32(at as u32).u32(0).u32(0).u32((at + path.len() + 2) as u32).to(0x60);
    let b = b.raw(&user).raw(&path).u16(0).raw(&command).u16(0);
    if (0x60..b.0.len()).contains(&(size as u32 as usize)) {
        m.cpu.write(buf, &Bytes(head).to(0x60).0)?;
        if needed != 0 {
            m.cpu.write_u32(needed, b.0.len() as u32)?
        }
        return Err(Out::St(st::BUFFER_OVERFLOW));
    }
    answer(m, Of::Process, 64, [buf, size, needed], &b.0)
}

fn query_other(w: &Windows, m: &mut Machine, pid: u32, class: u32, [buf, size, needed]: [u64; 3]) -> R {
    let o = w.around.get(pid).ok_or(Out::St(st::INVALID_HANDLE))?;
    let place = o.place(m);
    let mem = (o.megabytes as u64) << 20;
    let b = match class {
        0 => {
            let b = Bytes::new()
                .u32(st::PENDING)
                .u32(0)
                .u64(0x41_a7d2_3000)
                .u64((1 << m.cpu.profile.cores) - 1)
                .u32(8)
                .u32(0)
                .u64(pid as u64)
                .u64(o.parent as u64);
            if size as u32 == 0x40 {
                Bytes::new().u64(0x40).raw(&b.0).u64(0)
            } else {
                b
            }
        }
        4 => {
            let [k, u] = times(m, pid, o.threads as u64);
            Bytes::new().u64(o.born(m)).u64(0).u64(k).u64(u)
        }
        1 => {
            let b = Bytes::new().u64(180_000).u64(24_000).u64(50 << 12).u64(345 << 12).u64(u64::MAX).u64(u64::MAX);
            if size as u32 == 0x58 {
                b.u64(u64::MAX).to(0x58)
            } else {
                b
            }
        }
        2 => [21, 4, 180, 81_200, 900, 3100].iter().fold(Bytes::new(), |b, n| b.u64(n * o.handles as u64)),
        3 => {
            let all = mem * 38 + (2 << 40);
            let b = Bytes::new().u64(all).u64(all).u32((mem / 2048) as u32).u32(0);
            let b = b
                .u64(mem * 12 / 10)
                .u64(mem)
                .u64(180_000)
                .u64(170_000)
                .u64(24_000)
                .u64(21_000)
                .u64(mem * 7 / 10)
                .u64(mem * 8 / 10);
            match size as u32 {
                0x60 => b.u64(mem * 7 / 10),
                0x70 => b.u64(mem * 7 / 10).u64(mem * 7 / 10).u64(0),
                _ => b,
            }
        }
        7 | 66 | 67 => Bytes::new().u64(0),
        97 => return Err(Out::St(st::INVALID_PARAMETER)),
        12 | 19 | 22 | 29 | 45 | 46 | 54 | 71 | 75 | 96 | 109 => Bytes::new().u32(0),
        14 => Bytes::new()
            .u64(180_000)
            .u64(170_000)
            .u64(1 << 40)
            .u64(24_000)
            .u64(21_000)
            .u64(1 << 40)
            .u64(9 << 20)
            .u64(8 << 20)
            .u64(u64::MAX),
        18 => Bytes::new().u8(0).u8(2),
        20 if size as u32 == 8 => {
            m.cpu.write(buf, &Bytes::new().u32(o.handles).u32(o.handles).0)?;
            if needed != 0 {
                m.cpu.write_u32(needed, 4)?
            }
            return Ok(st::SUCCESS);
        }
        20 => Bytes::new().u32(o.handles),
        21 if size as u32 == 16 => Bytes::new().u64((1 << m.cpu.profile.cores) - 1).u64(0),
        21 => Bytes::new().u64((1 << m.cpu.profile.cores) - 1),
        37 => {
            let files = &m.sys.world.files;
            let file = files.find(&format!("/C:{}", place.replace('\\', "/"))).and_then(|i| m.file_whole(i));
            let Some((d, pe)) = file.and_then(|d| crate::pe::Pe::read(&d).ok().map(|pe| (d, pe))) else {
                return unknown(format!(
                    "the image information of {} is not available because its file is missing",
                    o.name
                ));
            };
            Bytes(section::image_info(&pe, 0x7ff6_1a2b_0000, d.len() as u64))
        }
        50 => {
            let t = to_wide(&format!("C:{place}"));
            Bytes::new().u32(0).u16(t.len() as u16).raw(&t)
        }
        30 => {
            answer(m, Of::Process, class, [buf, size, needed], &[0; 8])?;
            return Err(Out::St(st::PORT_NOT_SET));
        }
        28 | 31 | 59 => Bytes::new().u32(1),
        34 => Bytes::new().u32(0x0d),
        47 if size as u32 >= 2 => Bytes::new().u16(0),
        52 => return Err(Out::St(st::NOT_SUPPORTED)),
        55 | 79 => Bytes::new().u64(0),
        69 => return Err(Out::St(st::PROCESS_NOT_IN_JOB_ERROR)),
        70 => Bytes::new().u8(0),
        73 => Bytes::new().to(3),
        76 => return energy(m, [buf, size, needed]),
        88 => {
            let (now, old) = (m.now() / 100, (filetime(m.unix())).saturating_sub(o.born(m)));
            Bytes::new().u64(now).u64(now).u64(0).u64(old).u64(old).u64(0).u64(0)
        }
        33 => Bytes::new().u32(2),
        38 => {
            let used = times(m, pid, o.threads as u64).iter().sum::<u64>() * 100;
            Bytes::new().u64(m.cpu.profile.cycles(used * TSC_PER_NS)).u64(0)
        }
        39 | 111 => Bytes::new().u32(5),
        49 => Bytes::new().u64(0),
        60 => return counted(m, buf, size, needed, &format!("C:{place}")),
        64 => {
            let since = o.born(m).saturating_sub(filetime(m.unix()) - m.now() / 100);
            return record(
                m,
                pid,
                [o.born(m), since],
                &format!("C:{place}"),
                &format!("C:{place}"),
                [buf, size, needed],
            );
        }
        74 | 87 => Bytes::new().u8(0),
        77 => Bytes::new().u32(1).u64(0),
        82 => Bytes::new().u32(0).u32(4).u32(1).to(0x90),
        92 => Bytes::new().u64(0x11_0000 + pid as u64),
        94 => Bytes::new().u32(0xde).u32(1),
        106 => Bytes::new().u32(0x10),
        110 => Bytes::new().u32(2),
        114 => Bytes::new().u64(0).u64(0),
        36 => return Err(Out::St(st::ACCESS_DENIED)),
        10 | 51 | 58 | 81 | 84 | 89 => return Err(Out::St(st::ACCESS_DENIED)),
        15 | 42 => return Err(Out::St(st::UNSUCCESSFUL)),
        23 => return Err(Out::St(st::INVALID_PARAMETER)),
        32 => return Err(Out::St(st::INVALID_PARAMETER)),
        44 => return Err(Out::St(st::INVALID_HANDLE)),
        115 => return Err(Out::St(st::INVALID_PARAMETER)),
        65 => {
            let ask = m.cpu.read_u32(buf)?;
            return if ask == 3 { Ok(st::SUCCESS) } else { Err(Out::St(st::REVISION_MISMATCH)) };
        }
        47 => return Err(Out::St(st::INFO_LENGTH_MISMATCH)),
        72 => return Err(Out::St(st::OBJECT_TYPE_MISMATCH)),
        85 => return Err(Out::St(st::NOT_SUPPORTED)),
        24 => Bytes::new().u32(1),
        26 => Bytes::new().u64(0),
        27 => return counted(m, buf, size, needed, &format!("{}{place}", root::VOLUME)),
        43 => return counted(m, buf, size, needed, &format!("C:{place}")),
        61 => Bytes::new().u8(0),
        c => return unknown(format!("unsupported process information class {c} for {}", o.name)),
    };
    answer(m, Of::Process, class, [buf, size, needed], &b.0)
}

fn set(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, class, buf, size, ..] = *a;
    let (class, size) = (class as u32, size as u32);
    let right = sizes::before_set(sizes::Of::Process, h, class, size)?;
    let pid = w.process(m, h, right)?;
    let need = |n: u32| if size == n { Ok(()) } else { Err(Out::St(st::INFO_LENGTH_MISMATCH)) };
    let mut b = m.cpu.read_vec(buf, size.min(1 << 16) as usize)?;
    match class {
        1 if matches!(size, 0x30 | 0x58) => {
            let at = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
            let flags = if size == 0x58 { at(0x50) as u32 } else { 0 };
            return working_set(w, pid, at(0x10), at(0x18), flags);
        }
        1 => return Err(Out::St(st::INFO_LENGTH_MISMATCH)),
        12 => {
            need(4)?;
            w.procs.get_mut(&pid).unwrap().hard_errors = m.cpu.read_u32(buf)?
        }
        32 if !matches!(size, 0 | 4 | 8) => return Err(Out::St(st::INFO_LENGTH_MISMATCH)),
        32 => w.procs.get_mut(&pid).unwrap().trace = (size != 0).then(VecDeque::new),
        9 => return Err(Out::St(st::PRIVILEGE_NOT_HELD)),
        // priority class; without the privilege, a request for realtime is lowered to high
        18 | 108 => {
            need(if class == 18 { 2 } else { 4 })?;
            let v = if class == 18 { b[1] } else { b[2] };
            if class == 18 || b[0] & 2 != 0 {
                if v > 6 {
                    return Err(Out::St(st::INVALID_PARAMETER));
                }
                if !w.job_decides(pid, true) {
                    w.procs.get_mut(&pid).unwrap().priority = if v == 4 { 3 } else { v as u32 }
                }
            }
        }
        22 => {
            need(4)?;
            let off = b != [0; 4];
            w.procs.get_mut(&pid).unwrap().kept.insert(class, vec![off as u8, 0, 0, 0]);
        }
        DEBUG_FLAGS => {
            need(4)?;
            if !matches!(b[..], [0 | 1, 0, 0, 0]) {
                return Err(Out::St(st::INVALID_PARAMETER));
            }
            w.procs.get_mut(&pid).unwrap().kept.insert(class, b);
        }
        34 => {
            need(4)?;
            return Err(Out::St(if w.procs[&pid].bits == 64 { st::NOT_SUPPORTED } else { st::ACCESS_DENIED }));
        }
        21 => {
            need(8)?;
            let v = u64::from_le_bytes(b[..8].try_into().unwrap());
            if v == 0 || v >> m.cpu.profile.cores != 0 {
                return Err(Out::St(st::INVALID_PARAMETER));
            }
            if !w.job_decides(pid, false) {
                w.set_processors(m, pid, v)
            }
        }
        35 => return set_tls(w, m, &b, buf),
        40 => {
            let (head, at) = match size {
                8 => (0, u64::from_le_bytes(b[..8].try_into().unwrap())),
                16 => {
                    (u64::from_le_bytes(b[..8].try_into().unwrap()), u64::from_le_bytes(b[8..16].try_into().unwrap()))
                }
                _ => return Err(Out::St(st::INFO_LENGTH_MISMATCH)),
            };
            if head as u32 != 0 {
                return Err(Out::St(st::UNKNOWN_REVISION));
            }
            if head != 0 || at < mm::GRAIN {
                return Err(Out::St(st::INVALID_PARAMETER));
            }
            let p = w.procs.get_mut(&pid).unwrap();
            p.instrument = at;
            if p.bits == 32 {
                w.partial(m, "the callback after every system call is only made in 64-bit programs")
            }
        }
        41 => return thread_stack(w, m, buf, size),
        52 => {
            need(8)?;
            let [kind, v] = [0, 4].map(|i| u32::from_le_bytes(b[i..i + 4].try_into().unwrap()));
            return w.set_guard(pid, kind, v);
        }
        70 => drop(w.procs.get_mut(&pid).unwrap().kept.insert(70, vec![1])),
        85 => {
            need(24)?;
            if u64::from_le_bytes(b[8..16].try_into().unwrap()) == 0 {
                return Err(Out::St(st::ACCESS_VIOLATION));
            }
        }
        97 => {
            need(8)?;
            if b[..4] != [0; 4] && b[..4] != [1, 0, 0, 0] {
                return Err(Out::St(st::INVALID_PARAMETER));
            }
            b[4..].fill(0);
            w.procs.get_mut(&pid).unwrap().kept.insert(class, b);
        }
        56 => return Err(Out::St(st::INVALID_PARAMETER)),
        72 => return Err(Out::St(st::OBJECT_TYPE_MISMATCH)),
        25 | 33 | 39 | 45 | 46 | 48 | 49 | 53 | 54 | 66 | 71 | 77 | 82 | 98 | 99 => {
            w.procs.get_mut(&pid).unwrap().kept.insert(class, b);
        }
        63 => need(8)?,
        112 => return Err(Out::St(st::NOT_SUPPORTED)),
        23 if size != 8 => return Err(Out::St(st::INFO_LENGTH_MISMATCH)),
        c => return unknown(format!("setting process information class {c} with {size} bytes is not supported")),
    }
    Ok(st::SUCCESS)
}

/// Sets the working set limits. Passing -1 twice empties the working set.
fn working_set(w: &mut Windows, pid: u32, least: u64, most: u64, flags: u32) -> R {
    let p = w.procs.get_mut(&pid).unwrap();
    let wrong = Err(Out::St(st::INVALID_PARAMETER));
    if flags & 3 == 3 || flags & 12 == 12 {
        return wrong;
    }
    if (least, most) == (u64::MAX, u64::MAX) {
        return Ok(st::SUCCESS);
    }
    let least = least.max((least != 0) as u64 * 20 * 4096) & !4095;
    let most = most.max((most != 0) as u64 * 20 * 4096) & !4095;
    if least == 0 || least > most || most > p.top || least / 4096 < p.locked.len() as u64 + 8 {
        return wrong;
    }
    p.working = (least, most);
    for pair in [3, 12].into_iter().filter(|pair| flags & pair != 0) {
        p.hard = p.hard & !pair | flags & pair
    }
    Ok(st::SUCCESS)
}

fn set_tls(w: &mut Windows, m: &mut Machine, b: &[u8], at: u64) -> R {
    let u32_at = |i: usize| b.get(i..i + 4).map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()));
    let u64_at = |i: usize| b.get(i..i + 8).map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap()));
    let (flags, op, count, index) = (u32_at(0), u32_at(4), u32_at(8) as usize, u32_at(12) as u64);
    let wow = flags == 1 && w.proc(m).bits == 32;
    let (place, one) = if wow { (thread::TEB + 0x2c, 4) } else { (0x58, 8) };
    if flags != wow as u32 || op > 1 {
        return unknown(format!(
            "changing thread-local storage with operation {op} and flags {flags:#x} is not supported"
        ));
    }
    if b.len() != 16 + count * 24 {
        return Ok(st::INFO_LENGTH_MISMATCH);
    }
    let pid = m.pid();
    let tebs: Vec<(u32, u64)> = w.tasks.values().filter(|t| t.pid == pid && !t.ended).map(|t| (t.tid, t.teb)).collect();
    let mut found = vec![];
    for (tid, teb) in tebs {
        let place = teb + place;
        let old = m.cpu.read_n(place, one)?;
        if found.len() < count && old != 0 {
            found.push((tid, place, old))
        }
    }
    let size = index as usize * one;
    // one entry: flags, the new value, which is replaced by the old one, and the thread ID
    let entry = |i: usize| (at + 16 + i as u64 * 24, u64_at(16 + i * 24 + 8));
    m.cpu.probe_write(at, b.len())?;
    for (i, (_, place, old)) in found.iter().enumerate() {
        if op == 0 {
            m.cpu.probe_write(old.wrapping_add(size as u64), one)?;
            continue;
        }
        m.cpu.probe_write(*place, one)?;
        if old != place {
            m.cpu.read_vec(*old, size)?;
            m.cpu.probe_write(entry(i).1, size)?
        }
    }
    for (i, (tid, place, old)) in found.into_iter().enumerate() {
        let (e, new) = entry(i);
        let back = if op == 0 {
            let slot = old.wrapping_add(size as u64);
            let had = m.cpu.read_n(slot, one)?;
            m.cpu.write(slot, &new.to_le_bytes()[..one])?;
            had
        } else {
            let had = if old == place { 0 } else { old };
            if had != 0 {
                let head = m.cpu.read_vec(had, size)?;
                m.cpu.write(new, &head)?;
            }
            m.cpu.write(place, &new.to_le_bytes()[..one])?;
            m.cpu.write_u64(e + 16, tid as u64)?;
            had
        };
        m.cpu.write_u64(e + 8, back)?;
        m.cpu.write_u32(e, 2)?
    }
    Ok(st::SUCCESS)
}

pub fn bits_of(w: &Windows, m: &Machine, h: u64) -> Result<bool, Out> {
    let pid = w.process(m, h, 0x1000)?;
    Ok(w.procs.get(&pid).is_some_and(|p| p.bits == 32))
}

fn thread_stack(w: &mut Windows, m: &mut Machine, buf: u64, size: u32) -> R {
    let at = match size {
        0x18 => buf,
        0x28 => buf + 0x10,
        _ => return unknown(format!("a new stack described by {size} bytes is not supported")),
    };
    let reserve = m.cpu.read_u64(at)?;
    m.cpu.probe_write(at + 16, 8)?;
    let pid = m.pid();
    let (base, _) = w.alloc_at(m, pid, 0, reserve, mm::RESERVE, mm::READWRITE, u64::MAX)?;
    m.cpu.write_u64(at + 16, base)?;
    Ok(st::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows::thread::tests::{args, counts, running, FIXED, ROOM};

    const OWN: u64 = u64::MAX;

    #[test]
    fn the_length_of_the_group_list_is_optional() {
        let (mut w, mut m) = running();
        for needed in [0, ROOM] {
            let r = query(&mut w, &mut m, &args(&[OWN, 47, 0, 0, needed]));
            assert!(matches!(r, Err(Out::St(st::BUFFER_TOO_SMALL))), "{needed:x}")
        }
        assert_eq!(m.cpu.read_u32(ROOM).unwrap(), 2)
    }

    #[test]
    fn a_buffer_at_the_end_of_the_address_space_is_a_bad_address() {
        let (mut w, mut m) = running();
        for (class, size) in [(43, 0x100), (115, 16)] {
            let r = query(&mut w, &mut m, &args(&[OWN, class, u64::MAX - 3, size, 0]));
            assert!(matches!(r, Err(Out::Fault(_))), "{class}")
        }
    }

    #[test]
    fn no_handle_is_opened_that_cannot_be_returned() {
        let (mut w, mut m) = running();
        let debugger = w.new_obj(Ob::Dir(Default::default()));
        w.proc(&m).debug = debugger;
        let before = counts(&w, &m);
        assert!(matches!(query(&mut w, &mut m, &args(&[OWN, 30, FIXED, 8, 0])), Err(Out::Fault(_))));
        assert_eq!(counts(&w, &m), before);
        assert!(matches!(query(&mut w, &mut m, &args(&[OWN, 30, ROOM, 8, 0])), Ok(st::SUCCESS)));
        let h = m.cpu.read_u64(ROOM).unwrap();
        assert_eq!(w.handle(&m, h).ok().map(|h| h.obj), Some(debugger))
    }

    #[test]
    fn debug_flags_stay_and_are_read_back() {
        let (mut w, mut m) = running();
        let flags = |w: &mut Windows, m: &mut Machine| {
            assert!(matches!(query(w, m, &args(&[OWN, 31, ROOM, 4, 0])), Ok(st::SUCCESS)));
            m.cpu.read_u32(ROOM).unwrap()
        };
        assert_eq!(flags(&mut w, &mut m), 1);
        for (v, good, after) in [(0, true, 0), (2, false, 0), (1, true, 1)] {
            m.cpu.write_u32(ROOM + 8, v).unwrap();
            let r = set(&mut w, &mut m, &args(&[OWN, 31, ROOM + 8, 4]));
            assert!(if good { r.is_ok() } else { matches!(r, Err(Out::St(st::INVALID_PARAMETER))) });
            assert_eq!(flags(&mut w, &mut m), after);
            assert_eq!(w.proc(&m).shares_debugger(), after != 0)
        }
    }

    #[test]
    fn thread_local_storage_changes_in_all_threads_or_in_none() {
        let (mut w, mut m) = running();
        let s = thread::Spec { start: ROOM, ..Default::default() };
        let pid = m.pid();
        w.new_thread(&mut m, pid, &s).ok().unwrap();
        let places: Vec<u64> = w.tasks.values().map(|t| t.teb + 0x58).collect();
        let lists = [ROOM + 0x100, ROOM + 0x200];
        for (place, list) in places.iter().zip(lists) {
            m.cpu.write_u64(*place, list).unwrap();
            m.cpu.write_u64(list + 8, 7).unwrap()
        }
        // slot 1 gets the values 8 and 9
        let b = Bytes::new().u32(0).u32(0).u32(2).u32(1).u64(0).u64(8).u64(0).u64(0).u64(9).u64(0).0;
        m.cpu.write(ROOM, &b).unwrap();
        m.cpu.poke(FIXED, &b);
        let mut replace = |m: &mut Machine, at: u64| set(&mut w, m, &args(&[OWN, 35, at, b.len() as u64]));
        let slots = |m: &mut Machine| lists.map(|at| m.cpu.read_u64(at + 8).unwrap());

        assert!(matches!(replace(&mut m, FIXED), Err(Out::Fault(_))));
        assert_eq!(slots(&mut m), [7, 7]);
        m.cpu.write_u64(places[1], FIXED).unwrap();
        assert!(matches!(replace(&mut m, ROOM), Err(Out::Fault(_))));
        assert_eq!(slots(&mut m), [7, 7]);
        m.cpu.write_u64(places[1], lists[1]).unwrap();
        assert!(matches!(replace(&mut m, ROOM), Ok(st::SUCCESS)));
        assert_eq!(slots(&mut m), [8, 9]);
        let given = [16, 24, 40, 48].map(|at| m.cpu.read_u64(ROOM + at).unwrap());
        assert_eq!(given, [2, 7, 2, 7])
    }
}
