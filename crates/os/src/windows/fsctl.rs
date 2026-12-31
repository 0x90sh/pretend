//! File system control requests for a single file: sparse ranges, compression, object IDs and
//! reparse points.

use super::alter::{COMPRESSED, SPARSE};
use super::control::Control;
use super::file::PIECE;
use super::root::{DISK_FREE, DISK_SIZE};
use super::*;
use crate::vfs::{Data, Id, Kind};

pub const UNIT: u64 = 0x1_0000;

pub fn control(w: &mut Windows, m: &mut Machine, node: Id, c: &Control, access: u32) -> Result<(u32, u64), Out> {
    let files = &m.sys.world.files;
    let n = files.get(node).ok_or(Out::St(st::FILE_INVALID))?;
    let (len, mode, dir) = (n.len(), n.mode, n.is_dir());
    let write = access & 0x102 != 0;
    match c.code {
        // FSCTL_SET_REPARSE_POINT, FSCTL_GET_REPARSE_POINT, FSCTL_DELETE_REPARSE_POINT
        0x9_00a8 => links::control(w, m, node, c),
        0x9_00ac if c.in_len != 8 => Ok((st::INVALID_PARAMETER, 0)),
        0x9_00a4 | 0x9_00ac if write => links::control(w, m, node, c),
        // FSCTL_SET_SPARSE: enabled unless a byte in the input says otherwise
        0x9_00c4 => {
            if dir {
                return Ok((st::INVALID_PARAMETER, 0));
            }
            let yes = c.in_len == 0 || m.cpu.read_n(c.input, 1)? != 0;
            if yes == (mode & SPARSE != 0) {
                return Ok((st::SUCCESS, 0));
            }
            if yes {
                let cost = n.data().map_or(0, |d| d.fill_needs(UNIT));
                m.may_write(cost)?
            }
            let x = m.sys.world.files.get_mut(node).unwrap();
            x.mode = x.mode & !SPARSE | if yes { SPARSE } else { 0 };
            if let (true, Kind::File(d)) = (yes, &mut x.kind) {
                d.fill(UNIT)
            }
            told(w, m, node);
            Ok((st::SUCCESS, 0))
        }
        // FSCTL_GET_COMPRESSION, FSCTL_SET_COMPRESSION
        0x9_003c => c.give(m, &[if mode & COMPRESSED != 0 { 2 } else { 0 }, 0]),
        0x9_c040 => {
            let b = c.read(m)?;
            let Some(kind @ 0..=2) = b.get(..2).map(|b| u16::from_le_bytes([b[0], b[1]])) else {
                return Ok((st::INVALID_PARAMETER, 0));
            };
            let x = m.sys.world.files.get_mut(node).unwrap();
            x.mode = x.mode & !COMPRESSED | if kind != 0 { COMPRESSED } else { 0 };
            told(w, m, node);
            Ok((st::SUCCESS, 0))
        }
        // FSCTL_GET_OBJECT_ID, FSCTL_CREATE_OR_GET_OBJECT_ID, FSCTL_DELETE_OBJECT_ID
        0x9_009c | 0x9_00c0 => {
            let old = w.file_ids.get(&node).copied();
            if old.is_none() && c.code == 0x9_009c {
                return Ok((st::OBJECT_NAME_NOT_FOUND, 0));
            }
            let id = old.unwrap_or_else(|| {
                let (id, volume) = ([m.cpu.random(), m.cpu.random()], m.sys.world.me.volume as u64);
                [id[0], id[1], volume, volume, id[0], id[1], 0, 0]
            });
            Arc::make_mut(&mut w.file_ids).insert(node, id);
            c.give(m, &id.iter().fold(Bytes::new(), |b, v| b.u64(*v)).0)
        }
        0x9_00a0 | 0x9_00a4 | 0x9_00ac | 0x9_00bc if !write => Ok((st::ACCESS_DENIED, 0)),
        0x9_00a0 => {
            Arc::make_mut(&mut w.file_ids).remove(&node);
            Ok((st::SUCCESS, 0))
        }
        0x9_00bc => {
            let b = c.read(m)?;
            let Some(id) = Arc::make_mut(&mut w.file_ids).get_mut(&node) else {
                return Ok((st::OBJECT_NAME_NOT_FOUND, 0));
            };
            if b.len() != 48 {
                return Ok((st::INVALID_PARAMETER, 0));
            }
            for (i, v) in b.chunks(8).enumerate() {
                id[2 + i] = u64::from_le_bytes(v.try_into().unwrap())
            }
            Ok((st::SUCCESS, 0))
        }
        0x9_0098 => Ok((st::ACCESS_DENIED, 0)),
        // oplocks are never granted
        0x9_0000 | 0x9_0004 | 0x9_0008 | 0x9_005c | 0x9_0240 => Ok((st::OPLOCK_NOT_GRANTED, 0)),
        0x9_4264 | 0x9_8268 => Ok((st::DEVICE_FEATURE_NOT_SUPPORTED, 0)),
        0x9_0310 | 0x9_0314 => Ok((st::OBJECT_NOT_EXTERNALLY_BACKED, 0)),
        0x9_027c | 0x9_c280 | 0x9_0390 => Ok((st::INVALID_DEVICE_REQUEST, 0)),
        0x9_0028 | 0x9_002c => Ok((st::SUCCESS, 0)),
        // FSCTL_LOCK_VOLUME, FSCTL_UNLOCK_VOLUME, FSCTL_DISMOUNT_VOLUME, FSCTL_GET_VOLUME_BITMAP:
        // only valid for volumes
        0x9_0018 | 0x9_001c | 0x9_0020 | 0x9_006f => Ok((st::NOT_SUPPORTED, 0)),
        // FSCTL_READ_USN_JOURNAL
        0x9_00bb => Ok((st::ACCESS_DENIED, 0)),
        // FSCTL_GET_NTFS_VOLUME_DATA
        0x9_0064 => {
            let (sectors, all, free) = (DISK_SIZE / 512, DISK_SIZE / 4096, DISK_FREE / 4096);
            let b = Bytes::new().u64(m.sys.world.me.volume as u64).u64(sectors - 1).u64(all).u64(free).u64(0);
            let b =
                b.u32(512).u32(4096).u32(1024).u32(0).u64(0x1000_0000).u64(0xc_0000).u64(2).u64(0xc_0000).u64(0xd_0000);
            let b = b.u32(32).u16(3).u16(1).u32(4096).u16(2).u16(0).u32(0).u32(0).u32(0).u32(0);
            c.give(m, &b.0)
        }
        // FSCTL_QUERY_USN_JOURNAL, FSCTL_WRITE_USN_CLOSE_RECORD: this volume has no change journal
        0x9_00f4 if c.out_len < 56 => Ok((st::INVALID_USER_BUFFER, 0)),
        0x9_00ef if c.out_len < 8 => Ok((st::INVALID_PARAMETER, 0)),
        0x9_00f4 | 0x9_00ef => Ok((st::JOURNAL_NOT_ACTIVE, 0)),
        // FSCTL_READ_FILE_USN_DATA
        0x9_00eb => {
            let name = to_wide(&String::from_utf8_lossy(&n.name));
            let b = Bytes::new().u16(2).u16(0).u64(about::file_id(node)).u64(about::file_id(n.parent)).to(48);
            let b = b.u32(about::attributes(n)).u16(name.len() as u16).u16(60).raw(&name);
            let len = (b.0.len() + 4).next_multiple_of(8);
            c.give(m, &Bytes::new().u32(len as u32).raw(&b.0).to(len).0)
        }
        // FSCTL_SET_ZERO_DATA: the end is exclusive
        0x9_80c8 => {
            let b = c.read(m)?;
            let Some([from, to]) = pair(&b).filter(|[a, b]| *a >= 0 && b >= a) else {
                return Ok((st::INVALID_PARAMETER, 0));
            };
            let (mut at, to) = (from as u64, (to as u64).min(len));
            if mode & SPARSE != 0 {
                let end = if to == len { to.next_multiple_of(UNIT) } else { to / UNIT * UNIT };
                let first = at.next_multiple_of(UNIT);
                if first < end {
                    if let Some(Kind::File(d @ Data::Parts { .. })) =
                        m.sys.world.files.get_mut(node).map(|n| &mut n.kind)
                    {
                        d.free(first, end);
                        zeros(m, node, at, first.min(to))?;
                        at = end.min(to)
                    }
                }
            }
            zeros(m, node, at, to)?;
            Ok((st::SUCCESS, 0))
        }
        // FSCTL_QUERY_ALLOCATED_RANGES
        0x9_40cf => {
            let all = match n.data() {
                Some(d) if mode & SPARSE != 0 => d.blocks(UNIT),
                _ => vec![(0, len)],
            };
            let b = c.read(m)?;
            let Some([from, asked]) = pair(&b).filter(|[a, b]| *a >= 0 && *b >= 0) else {
                return Ok((st::INVALID_PARAMETER, 0));
            };
            let (from, to) = (from as u64, (from as u64).saturating_add(asked as u64).min(len));
            let parts: Vec<(u64, u64)> =
                all.into_iter().map(|(a, b)| (a.max(from), b.min(to))).filter(|(a, b)| a < b).collect();
            let room = (c.out_len / 16) as usize;
            if room == 0 && !parts.is_empty() {
                return Ok((st::BUFFER_TOO_SMALL, 0));
            }
            let b = parts.iter().take(room).fold(Bytes::new(), |b, (from, to)| b.u64(*from).u64(to - from));
            m.cpu.write(c.out, &b.0)?;
            Ok((if parts.len() > room { st::BUFFER_OVERFLOW } else { st::SUCCESS }, b.0.len() as u64))
        }
        // FSCTL_HSM_CONTROL, used for cloud files
        0x9_03bc if c.in_len < 0x98 => Ok((st::CLOUD_FILE_INVALID_REQUEST, 0)),
        0x9_03bc => match m.cpu.read_u32(c.input + 4)? {
            0xc000_0004 => Ok((st::NOT_A_CLOUD_FILE, 0)),
            0xc000_0005..=0xc000_0007 => Ok((st::CLOUD_FILE_NOT_UNDER_SYNC_ROOT, 0)),
            _ => c.unknown(m, "a file on disk"),
        },
        _ if c.code >> 16 != 9 => Ok((st::INVALID_PARAMETER, 0)),
        _ => c.unknown(m, "a file on disk"),
    }
}

fn pair(b: &[u8]) -> Option<[i64; 2]> {
    b.get(..16).map(|b| [0, 8].map(|i| i64::from_le_bytes(b[i..i + 8].try_into().unwrap())))
}

fn zeros(m: &mut Machine, node: Id, mut at: u64, to: u64) -> Result<(), Out> {
    while at < to {
        let n = (to - at).min(PIECE);
        m.file_write(node, at, &vec![0; n as usize])?;
        at += n
    }
    Ok(())
}

fn told(w: &mut Windows, m: &mut Machine, node: Id) {
    let now = m.file_time();
    if let Some(n) = m.sys.world.files.get_mut(node) {
        n.times[2] = now
    }
    w.notice_of(m, node, watch::MODIFIED, watch::ATTRIBUTES);
    w.notice_all(m)
}
