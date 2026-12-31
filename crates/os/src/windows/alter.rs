//! Changes to open files: attributes, times, name, length, deletion, completion ports.

use super::about::attributes;
use super::file::{Body, Dev, File};
use super::names::good_name;
use super::*;
use crate::vfs::{Found, Id, No};

pub const CALLS: &[(&str, Call)] = &[
    ("SetInformationFile", set),
    ("SetVolumeInformationFile", |w, m, a| w.file(m, a[0], 0).and(Err(Out::St(st::ACCESS_DENIED)))),
];

/// Attributes that follow from the state of a file, such as sparse, compressed or encrypted, and
/// cannot be set.
pub const KEPT: u32 = 0x1_4e00;
pub const SPARSE: u32 = 0x200;
pub const COMPRESSED: u32 = 0x800;

fn set(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, iosb, buf, size, class, ..] = *a;
    let class = class as u32;
    let need = match class {
        4 => 0x100,
        10 | 13 | 40 | 64 | 65 => 0x1_0000,
        19 | 20 | 36 | 39 => 2,
        _ => 0,
    };
    let size = size as u32 as usize;
    let least = match class {
        4 => 40,
        10 | 11 | 65 | 72 => 24,
        13 => 1,
        14 | 19 | 20 | 23 | 27 | 39 | 40 => 8,
        30 | 36 | 61 => 16,
        _ => 4,
    };
    if size < least || size > 1 << 17 {
        return Err(Out::St(st::INFO_LENGTH_MISMATCH));
    }
    let (id, f) = w.file(m, h, need)?;
    let f = f.clone();
    m.cpu.probe_write(iosb, 16)?;
    let b = m.cpu.read_vec(buf, size)?;
    let u32_at = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
    let u64_at = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
    let on_disk = f.node().ok_or(Out::St(st::INVALID_PARAMETER));
    let is_dir = |m: &Machine, n: Id| m.sys.world.files.get(n).is_some_and(|n| n.is_dir());
    match class {
        4 => {
            let n = on_disk?;
            let now = m.file_time();
            let x = m.sys.world.files.get_mut(n).ok_or(Out::St(st::FILE_INVALID))?;
            let list = [(0, 3, watch::CREATION), (1, 0, watch::LAST_ACCESS), (2, 1, watch::LAST_WRITE), (3, 2, 0)];
            if list.iter().any(|(i, ..)| (u64_at(i * 8) as i64) < -2) {
                return Err(Out::St(st::INVALID_PARAMETER));
            }
            let (mut still, mut told) = (f.still, 0);
            x.times[2] = now;
            for (i, k, about) in list {
                match u64_at(i * 8) as i64 {
                    0 => {}
                    -2 => still &= !(1 << k),
                    -1 => still |= 1 << k,
                    v => {
                        x.times[k] = (v as u64).saturating_sub(116_444_736_000_000_000).saturating_mul(100);
                        still |= 1 << k;
                        told |= about
                    }
                }
            }
            let v = u32_at(32);
            if v != 0 {
                let link = x.mode & if links::tag(x) != 0 { 0x1_0400 } else { 0 };
                x.mode = link
                    | x.mode & KEPT
                    | match v & 0x3127 {
                        a if links::folder(x) => a | root::DIRECTORY,
                        0 => 0x80,
                        a => a,
                    };
                told |= watch::ATTRIBUTES
            }
            w.file_mut(id).still = still;
            w.notice_of(m, n, watch::MODIFIED, told);
            w.notice_all(m)
        }
        10 | 65 | 11 | 72 => {
            let flags = if class > 60 { u32_at(0) } else { b[0] as u32 & 1 };
            rename(w, m, &f, on_disk?, &b, flags, matches!(class, 11 | 72))?
        }
        13 | 64 => {
            let n = on_disk?;
            let flags = if class == 64 { u32_at(0) } else { b[0] as u32 & 1 };
            let yes = flags & 1 != 0;
            if yes {
                w.may_delete(m, &f, flags & POSIX != 0, flags & 0x10 != 0)?
            }
            if yes && flags & POSIX != 0 {
                w.remove_file(m, &f);
            } else {
                for k in w.open_as(n, &f.path) {
                    w.file_mut(k).delete = yes
                }
            }
        }
        14 => {
            if (u64_at(0) as i64) < 0 {
                return Err(Out::St(st::INVALID_PARAMETER));
            }
            w.file_mut(id).pos = u64_at(0)
        }
        // `FileAllocationInformation`: a smaller size truncates the file
        19 => {
            let n = on_disk?;
            let room = u64_at(0).checked_next_multiple_of(4096).ok_or(Out::St(st::INVALID_PARAMETER))?;
            if room < m.sys.world.files.get(n).map_or(0, |n| n.len()) {
                resize(w, m, id, n, room)?
            }
        }
        20 => {
            let n = on_disk?;
            if is_dir(m, n) || (u64_at(0) as i64) < 0 {
                return Err(Out::St(st::INVALID_PARAMETER));
            }
            resize(w, m, id, n, u64_at(0))?
        }
        // `FileValidDataLengthInformation` exposes old disk contents, so it requires an
        // administrator
        39 => return Err(Out::St(st::PRIVILEGE_NOT_HELD)),
        27 => {
            let Body::Mailslot { slot, server: true } = f.body else { return Err(Out::St(st::INVALID_PARAMETER)) };
            let wait = pipe::patience(m.cpu.read_u64(u64_at(0))? as i64);
            w.slots.get_mut(slot).ok_or(Out::St(st::FILE_INVALID))?.wait = wait
        }
        // `FileModeInformation`
        16 => {
            let (new, old) = (u32_at(0), f.options);
            let waits = new & 0x30;
            if new & !0x36 != 0 || (old & 0x30 != 0) != (waits != 0) || waits == 0x30 {
                return Err(Out::St(st::INVALID_PARAMETER));
            }
            let new = if old & 8 != 0 { new & !2 } else { new };
            if let Some(Ob::File(f)) = w.objs.get_mut(id).map(|o| &mut o.kind) {
                f.options = old & !0x36 | new
            }
        }
        23 => pipe::set_mode(w, &f.body, u32_at(0), u32_at(4))?,
        30 | 61 => {
            let (port, key) = (u64_at(0), u64_at(8));
            if f.waits() || f.port.is_some() && class == 30 {
                return Err(Out::St(st::INVALID_PARAMETER));
            }
            let new = if port == 0 { None } else { Some((w.need(m, port, "IoCompletion", 2)?, key)) };
            if let Some((p, _)) = new {
                kind_of!(w, p, Ob::Iocp(_) => ())?;
                w.hold(p)
            }
            w.file_mut(id).port = new;
            if let Some((p, _)) = f.port {
                w.unref(m, p)
            }
        }
        // `FileTrackingInformation`
        36 => {
            let to = u64_at(0);
            if to == 0 || u32_at(8) as usize + 16 > size {
                return Err(Out::St(st::INVALID_PARAMETER));
            }
            w.file(m, to, 2)?;
            if !w.file_ids.contains_key(&on_disk?) {
                return Err(Out::St(st::OBJECTID_NOT_FOUND));
            }
        }
        41 => w.file_mut(id).modes |= u32_at(0) & 7,
        // `FileShortNameInformation`
        40 => {
            let new = from_wide(b[4..].get(..u32_at(0) as usize).ok_or(Out::St(st::INVALID_PARAMETER))?);
            on_disk?;
            let (dir, name) = w.name_of(m, &f).ok_or(Out::St(st::FILE_INVALID))?;
            m.sys.world.files.set_short(dir, &name, &new).map_err(|e| match e {
                No::Invalid => Out::St(st::INVALID_PARAMETER),
                e => e.into(),
            })?
        }
        43 | 74 => {}
        71 => return Err(Out::St(st::NOT_SUPPORTED)),
        c => return unknown(format!("setting file information class {c} is not supported")),
    }
    m.cpu.write(iosb, &[0; 16])?;
    Ok(st::SUCCESS)
}

fn resize(w: &mut Windows, m: &mut Machine, file: u32, node: Id, len: u64) -> Result<(), Out> {
    let (before, old) = m.sys.world.files.get(node).map_or((None, 0), |n| (Some(n.times), n.len()));
    if len < old && w.mapped(node, false) {
        return Err(Out::St(st::USER_MAPPED_FILE));
    }
    if len == old {
        return Ok(());
    }
    w.set_file_size(m, node, len)?;
    w.touched(m, file, before, true);
    w.wrote(m, file);
    Ok(())
}

const REPLACE: u32 = 1;
const POSIX: u32 = 2;
const READ_ONLY_TOO: u32 = 0x40;

fn rename(w: &mut Windows, m: &mut Machine, f: &File, node: Id, b: &[u8], flags: u32, link: bool) -> Result<(), Out> {
    let root = u32::from_le_bytes(b[8..12].try_into().unwrap());
    let len = u32::from_le_bytes(b[16..20].try_into().unwrap()) as usize;
    let name = from_wide(b.get(20..20 + len.min(1 << 16)).ok_or(Out::St(st::INVALID_PARAMETER))?);
    if root == 0 && name.starts_with('\\') && matches!(w.walk(0, &name, true)?, obj::Walk::Free(..)) {
        return Err(Out::St(st::OBJECT_NAME_NOT_FOUND));
    }
    if link && streams::stream_owner(m, node).is_some() {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    if name.starts_with(':') {
        return if w.redirects(m) {
            Err(Out::St(st::OBJECT_NAME_INVALID))
        } else {
            streams::rename(w, m, node, &name, flags, link)
        };
    }
    if streams::stream_owner(m, node).is_some() {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let (dir, old) = w.name_of(m, f).ok_or(Out::St(st::FILE_INVALID))?;
    let files = &m.sys.world.files;
    let folder = files.get(node).is_some_and(|n| n.is_dir());
    if link && folder {
        return Err(Out::St(st::FILE_IS_A_DIRECTORY));
    }
    let mut found = if root == 0 && !name.starts_with('\\') {
        if name.contains(['\\', ':']) || !good_name(&name) {
            return Err(Out::St(st::OBJECT_NAME_INVALID));
        }
        Found { dir, name: name.clone().into_bytes(), id: files.child(dir, name.as_bytes()) }
    } else {
        let base = match root {
            0 => None,
            r => Some(w.file(m, r as u64, 0)?.1.node().ok_or(Out::St(st::INVALID_PARAMETER))?),
        };
        let (top, rest) = match base {
            Some(b) => (Some(b), name),
            None => match w.walk(0, &name, true)? {
                obj::Walk::Device(d, r) => match w.ob(d) {
                    Some(Ob::Device(Dev::Drive(l))) => (files.find(&format!("/{}:", *l as char)), r),
                    _ => (files.find("/C:"), r),
                },
                _ => return Err(Out::St(st::NOT_SAME_DEVICE)),
            },
        };
        let start = top.ok_or(Out::St(st::NO_SUCH_DEVICE))?;
        let drive = |id| files.path_of(id).get(..3).filter(|d| d.ends_with(':')).map(str::to_ascii_uppercase);
        if drive(start) != drive(dir) && drive(start).is_some() && drive(dir).is_some() {
            return Err(Out::St(st::NOT_SAME_DEVICE));
        }
        if rest.contains(':') {
            return Err(Out::St(st::OBJECT_NAME_INVALID));
        }
        names::reach(files, start, rest.trim_matches('\\'), false)?
    };
    let path = |w: &Windows, m: &Machine, f: &Found| {
        format!("{}\\{}", w.device_path_of(m, f.dir), String::from_utf8_lossy(&f.name))
    };
    let mut new_path = path(w, m, &found);
    if let Some(to) = w.own_copy(m, &w.dos_path(&new_path)) {
        w.begin_copy(m, &to, None)?;
        found = m.sys.world.files.walk(crate::vfs::ROOT, to.as_bytes(), false)?;
        new_path = path(w, m, &found)
    }
    let shown = w.dos_path(&new_path);
    if link || found.dir != dir {
        w.file_place(m, found.dir, None, folder, false)?;
        let sd = w.file_sd(m, node).bytes(0x1f);
        if let Some(n) = m.sys.world.files.get_mut(node) {
            n.sd.get_or_insert(Arc::new(sd));
        }
    }
    if folder && w.claimed_inside(m, node, true) {
        return Err(Out::St(st::CANT_BREAK_TRANSACTIONAL_DEPENDENCY));
    }
    if folder && w.open_inside(m, node) {
        return Err(Out::St(st::ACCESS_DENIED));
    }
    let known = String::from_utf8_lossy(&found.name).into_owned();
    let in_the_way = found.id.filter(|i| *i != node || link);
    if let Some(have) = in_the_way {
        if flags & REPLACE == 0 {
            return Err(Out::St(st::OBJECT_NAME_COLLISION));
        }
        w.file_access(m, have, 0x1_0000, false)?;
        let x = m.sys.world.files.get(have).ok_or(Out::St(st::OBJECT_NAME_NOT_FOUND))?;
        let holds = |f: &File| f.stands_on() == Some(have) && (flags & POSIX == 0 || f.share & 4 == 0);
        let open =
            have != node && w.objs.iter().any(|(_, o)| o.handles > 0 && matches!(&o.kind, Ob::File(f) if holds(f)));
        if x.is_dir() || x.mode & 1 != 0 && flags & READ_ONLY_TOO == 0 || open || w.mapped(have, true) {
            return Err(Out::St(st::ACCESS_DENIED));
        }
        w.may_touch(m, have, found.dir, &found.name, 0x1_0000, 7)?;
        w.touches(m, have, 0x1_0000)?
    }
    if !link {
        w.claim_name(m, dir, &old)?
    }
    w.claim_name(m, found.dir, &found.name)?;
    if link {
        m.may_name()?
    }
    let files = &mut m.sys.world.files;
    let before = format!("{}/{}", files.path_of(dir), String::from_utf8_lossy(&old));
    if let Some(have) = in_the_way {
        files.unlink(found.dir, &found.name, false)?;
        w.notice(m, found.dir, &known, have, watch::REMOVED, watch::FILE_NAME)
    }
    let files = &mut m.sys.world.files;
    if link {
        files.link(node, found.dir, &found.name)?
    } else {
        files.rename(dir, &old, found.dir, &found.name).map_err(|n| match n {
            No::Invalid => Out::St(st::INVALID_PARAMETER),
            n => n.into(),
        })?
    }
    let after = format!("{}/{known}", files.path_of(found.dir));
    if link {
        files.note(after, "created")
    } else {
        files.moved(before, after)
    }
    m.event(What::File {
        what: if link { "linked to" } else { "moved to" }.into(),
        path: format!("{shown} (was {})", f.path).into(),
    });
    let about = if folder { watch::DIR_NAME } else { watch::FILE_NAME };
    let was = String::from_utf8_lossy(&old).into_owned();
    if link || dir != found.dir {
        if !link {
            w.notice(m, dir, &was, node, watch::REMOVED, about);
            w.notice_all(m)
        }
        w.notice(m, found.dir, &known, node, watch::ADDED, about)
    } else {
        w.notice(m, dir, &was, node, watch::OLD_NAME, about);
        w.notice(m, dir, &known, node, watch::NEW_NAME, about)
    }
    if !link {
        let all: Vec<u32> = w
            .objs
            .iter()
            .filter(|(_, o)| matches!(&o.kind, Ob::File(x) if x.node() == Some(node) && x.path == f.path))
            .map(|x| x.0)
            .collect();
        for k in all {
            let f = w.file_mut(k);
            (f.nt, f.path) = (new_path.as_str().into(), shown.as_str().into())
        }
        w.changed(m, dir)
    }
    if dir != found.dir {
        w.notice_of(m, found.dir, watch::MODIFIED, watch::LAST_WRITE | watch::LAST_ACCESS);
        w.changed(m, found.dir)
    }
    let now = m.file_time();
    if let Some(n) = m.sys.world.files.get_mut(node) {
        n.times[2] = now;
        if !folder && attributes(n) & root::ARCHIVE == 0 {
            n.mode = n.mode & !0x80 | root::ARCHIVE;
            w.notice_of(m, node, watch::MODIFIED, watch::ATTRIBUTES)
        }
    }
    w.notice_all(m);
    Ok(())
}
