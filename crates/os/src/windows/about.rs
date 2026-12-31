//! Information queries for open files and volumes.

use super::alter::{COMPRESSED, SPARSE};
use super::file::{Body, Dev, File, Want, LINK_ITSELF, OPEN};
use super::root::{DISK_FREE, DISK_SIZE, VOLUME};
use super::*;
use crate::vfs::{Id, Node};

pub const CALLS: &[(&str, Call)] = &[
    ("QueryInformationFile", query),
    ("QueryAttributesFile", |w, m, a| query_attributes(w, m, a, false)),
    ("QueryFullAttributesFile", |w, m, a| query_attributes(w, m, a, true)),
    ("QueryInformationByName", query_by_name),
    ("QueryVolumeInformationFile", query_volume),
];

pub fn attributes(n: &Node) -> u32 {
    let a = match n.mode {
        0 | 0o644 | 0o755 | 0o777 | 0o600 | 0o700 => 0,
        a => a & 0x6_ffb7,
    };
    match (links::folder(n), a & !0x10) {
        (true, a) => a & !0x20 | root::DIRECTORY,
        (false, 0) => root::ARCHIVE,
        (false, a) => a,
    }
}

pub fn times(n: &Node) -> [u64; 4] {
    let t = |i: usize| filetime(if n.times[i] == 0 { root::INSTALLED } else { n.times[i] });
    [t(3), t(0), t(1), t(2)]
}

pub fn file_id(id: Id) -> u64 {
    0x3_0000_0000_0000 | (id * 7 + 41_000)
}

pub fn node_of(number: u64) -> Option<Id> {
    let id = (number & 0xffff_ffff_ffff).checked_sub(41_000)? / 7;
    (file_id(id) == number).then_some(id)
}

pub fn sizes(n: &Node) -> (u64, u64) {
    if n.data().is_none() {
        return (0, 0);
    }
    if let Some(d) = n.data().filter(|_| n.mode & SPARSE != 0) {
        return (n.len(), d.blocks(fsctl::UNIT).iter().map(|(a, b)| b - a).sum());
    }
    // a small file is stored in its MFT record and uses no cluster
    let small = n.len() + 2 * n.name.len() as u64 <= 736;
    (n.len(), n.len().next_multiple_of(if small { 8 } else { 4096 }))
}

fn no_question(class: u32) -> bool {
    matches!(class, 0..=3 | 10..=13 | 15 | 19 | 20 | 27 | 30 | 31 | 36..=40 | 42 | 50 | 52 | 56 | 57 | 60 | 61 | 63..=66 | 69 | 72 | 73 | 78..=81 | 83..)
}

fn basic(n: &Node) -> Bytes {
    times(n).iter().fold(Bytes::new(), |b, t| b.u64(*t)).u32(attributes(n)).u32(0)
}

fn basic_of_none(w: &Windows, b: &Body) -> Bytes {
    let made = match b {
        Body::Mailslot { slot, .. } => w.slots.get(*slot).map_or(0, |s| filetime(s.made)),
        _ => 0,
    };
    Bytes::new().u64(made).u64(made).u64(made).u64(made).u32(0x80).u32(0)
}

fn standard_of_none(w: &Windows, m: &Machine, b: &Body) -> Bytes {
    let input = &m.sys.world.input;
    let have =
        if matches!(b, Body::Std(0)) { input.data.len() as u64 - input.pos.min(input.data.len() as u64) } else { 0 };
    let room = match b {
        Body::Pipe(e) => w.pipes.get(e.pipe).map_or(0, |p| p.quota.iter().map(|q| *q as u64).sum()),
        Body::Dev(_) | Body::Mailslot { .. } => 0,
        _ => 4096,
    };
    let gone = matches!(b, Body::Std(_) | Body::Pipe(_) | Body::Mailslot { .. });
    Bytes::new().u64(room).u64(have).u32(1).u8(gone as u8).u8(0).u16(0)
}

struct Left {
    names: u32,
    all: u32,
    gone: bool,
}

fn left(w: &Windows, id: Id, n: &Node, f: &File) -> Left {
    let (mut marked, mut gone) = (BTreeSet::new(), BTreeSet::new());
    for (_, o) in w.objs.iter() {
        let Ob::File(x) = &o.kind else { continue };
        if x.node() == Some(id) && (x.delete || x.gone) {
            if x.gone { &mut gone } else { &mut marked }.insert(&*x.path);
        }
    }
    let there = if n.is_dir() { (n.links > 0) as u32 } else { n.links };
    Left {
        names: there.saturating_sub(marked.len() as u32),
        all: (there + gone.len() as u32).max(1),
        gone: f.delete || f.gone || there == 0,
    }
}

fn standard(n: &Node, l: &Left) -> Bytes {
    let (len, all) = sizes(n);
    Bytes::new().u64(all).u64(len).u32(l.names).u8(l.gone as u8).u8(links::folder(n) as u8).u16(0)
}

fn network_open(n: &Node) -> Bytes {
    let (len, all) = sizes(n);
    times(n).iter().fold(Bytes::new(), |b, t| b.u64(*t)).u64(all).u64(len).u32(attributes(n)).u32(0)
}

fn query(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, iosb, buf, size, class, ..] = *a;
    let e = w.handle(m, h)?;
    let (_, f) = w.file(m, h, 0)?;
    let f = f.clone();
    m.cpu.probe_write(iosb, 16)?;
    let node = f.node().and_then(|n| Some((n, m.sys.world.files.get(n)?.clone())));
    let class = class as u32;
    let bare = matches!(f.body, Body::Dev(_));
    if matches!(f.body, Body::Con(_)) && !matches!(class, 8 | 14 | 16 | 17) && !no_question(class) {
        return Err(Out::St(st::INVALID_DEVICE_REQUEST));
    }
    if no_question(class) || bare && !matches!(class, 5 | 8 | 14 | 16 | 17 | 41 | 43 | 47 | 48 | 51 | 53 | 58) {
        return Err(Out::St(st::INVALID_INFO_CLASS));
    }
    let need = match class {
        4 | 23..=25 | 34 | 35 | 41 | 45 | 47 | 51 | 67 | 68 | 74 | 76 | 77 | 82 => 0x80,
        43 | 44 | 70 => 1,
        _ => 0,
    };
    if Windows::too_little(m, e.access, need) {
        return Err(Out::St(st::ACCESS_DENIED));
    }
    let name = match f.nt.strip_prefix(VOLUME).or_else(|| root::on_drive(&f.nt).map(|d| d.1)) {
        Some("") => "\\".to_string(),
        Some(r) => r.to_string(),
        None => f.nt.splitn(4, '\\').nth(3).filter(|r| !r.is_empty()).map_or(String::new(), |r| format!("\\{r}")),
    };
    let named = |n: &str| {
        let t = to_wide(n);
        Bytes::new().u32(t.len() as u32).raw(&t)
    };
    let stat = |id: Id, n: &Node| {
        let (len, all) = sizes(n);
        times(n)
            .iter()
            .fold(Bytes::new().u64(file_id(id)), |b, t| b.u64(*t))
            .u64(all)
            .u64(len)
            .u32(attributes(n))
            .u32(links::tag(n))
            .u32(left(w, id, n, &f).names)
    };
    let volume = m.sys.world.me.volume as u64 | 0x8a4c_0000_0000_0000;
    let b = match (class, &node) {
        (4, Some((_, n))) => basic(n),
        (4, None) => basic_of_none(w, &f.body),
        (5, Some((id, n))) => standard(n, &left(w, *id, n, &f)),
        (5, None) if matches!(f.body, Body::Con(_)) => return Err(Out::St(st::INVALID_DEVICE_REQUEST)),
        (5, None) => standard_of_none(w, m, &f.body),
        (6, Some((id, _))) => Bytes::new().u64(file_id(*id)),
        (6, _) if matches!(f.body, Body::Pipe(_)) => Bytes::new().u64(e.obj as u64 * 0x1_0000 + 0x2_a4e1),
        (7, _) => Bytes::new().u32(0),
        (8, _) => Bytes::new().u32(e.access),
        (9, _) => named(&name),
        (48, _) => named(f.path.strip_prefix("C:").filter(|p| !p.is_empty()).unwrap_or(&name)),
        (14, _) => Bytes::new().u64(f.pos),
        (16, _) => Bytes::new().u32(f.options & 0x3e),
        (17, _) => Bytes::new().u32(if node.is_some() { 3 } else { 0 }),
        (18, Some((id, n))) => {
            let b = basic(n)
                .raw(&standard(n, &left(w, *id, n, &f)).0)
                .u64(file_id(*id))
                .u32(0)
                .u32(e.access)
                .u64(f.pos)
                .u32(f.options & 0x103e)
                .u32(1);
            b.raw(&named(&name).0)
        }
        (18, None) if matches!(f.body, Body::Pipe(_) | Body::Std(_) | Body::Mailslot { .. }) => {
            let b = basic_of_none(w, &f.body)
                .raw(&standard_of_none(w, m, &f.body).0)
                .u64(e.obj as u64 * 0x1_0000 + 0x2_a4e1);
            b.u32(0).u32(e.access).u64(f.pos).u32(f.options & 0x103e).u32(0).raw(&named(&name).0)
        }
        (21, Some(_)) => {
            return Err(Out::St(if (size as u32) < 8 { st::INFO_LENGTH_MISMATCH } else { st::NOT_SUPPORTED }))
        }
        (22, Some((id, n))) => streams::streams_of(m, *id, n),
        (26, None) => pipe::slot_information(w, &f.body)?,
        (23 | 24 | 25, None) => pipe::information(w, m, &f.body, class)?,
        // `FileCompressionInformation`
        (28, Some((_, n))) => {
            let b = Bytes::new().u64(sizes(n).1.min(n.len()));
            if n.mode & COMPRESSED != 0 {
                b.u16(2).u8(16).u8(12).u8(12).to(16)
            } else {
                b.to(16)
            }
        }
        (34, Some((_, n))) => network_open(n),
        (35, Some((_, n))) => Bytes::new().u32(attributes(n)).u32(links::tag(n)),
        (41, _) => Bytes::new().u32(f.modes),
        (43, _) => Bytes::new().u32(2),
        (44, Some((_, n))) if !n.is_dir() => return Err(Out::St(st::INVALID_DEVICE_REQUEST)),
        // `FileHardLinkInformation`
        (46, Some((_, n))) => {
            let mut b = Bytes::new();
            let names: Vec<_> =
                std::iter::once((n.parent, &n.name)).chain(n.also.iter().map(|x| (x.0, &x.1))).collect();
            for (i, (dir, name)) in names.iter().enumerate() {
                let t = to_wide(&String::from_utf8_lossy(name));
                let len = (20 + t.len()).next_multiple_of(8);
                let next = if i + 1 == names.len() { 0 } else { len as u32 };
                let one = Bytes::new().u32(next).u32(0).u64(file_id(*dir)).u32(t.len() as u32 / 2).raw(&t);
                b = b.raw(&if next == 0 { one } else { one.to(len) }.0)
            }
            Bytes::new().u32(b.0.len() as u32 + 8).u32(names.len() as u32).raw(&b.0)
        }
        (47, Some(_)) => Bytes::new().u64(0),
        (47, _) => {
            let own: Vec<u32> =
                w.procs.values().filter(|p| p.handles.values().any(|h| h.obj == e.obj)).map(|p| p.pid).collect();
            own.iter().fold(Bytes::new().u32(own.len() as u32).u32(0), |b, p| b.u64(*p as u64))
        }
        (54, Some((id, n))) => {
            let l = left(w, *id, n, &f);
            Bytes::new().u32(l.names).u32(l.all).u8(l.gone as u8).u8(links::folder(n) as u8).u16(0)
        }
        // `FileIsRemoteDeviceInformation`
        (51, _) => Bytes::new().u8(0),
        (53, Some(_)) => Bytes::new().u16(0),
        (53, None) => return Err(Out::St(st::NO_SUCH_DEVICE)),
        (58, _) => named(&f.nt.splitn(4, '\\').take(3).collect::<Vec<_>>().join("\\")),
        (59, Some((id, _))) => Bytes::new().u64(volume).u64(file_id(*id)).u64(0),
        (67, Some(_)) => Bytes::new().u64(0),
        (68, Some((id, n))) => stat(*id, n).u32(e.access),
        // `FileStatLxInformation`
        (70, Some((id, n))) => stat(*id, n).u32(e.access).to(96),
        (71 | 76, Some(_)) => Bytes::new().u32(0),
        (74, Some(_)) => Bytes::new().u64(2).u64(0),
        // `FileStatBasicInformation`
        (77, Some((id, n))) => stat(*id, n).u32(7).u32(0x2_0020).u32(0).u64(volume).u64(file_id(*id)).u64(0),
        (82, Some(_)) => Bytes::new().to(16),
        _ => return Err(Out::St(st::INVALID_PARAMETER)),
    };
    let cut = matches!(class, 9 | 18 | 22 | 46 | 48);
    let n = if cut { b.0.len().min(size as u32 as usize) } else { b.0.len() };
    let least = match class {
        9 | 48 => 8,
        18 => 104,
        22 | 46 => 24.min(b.0.len()),
        47 if node.is_some() => 0,
        74 => 4,
        _ => b.0.len(),
    };
    if (size as u32 as usize) < least {
        return Err(Out::St(st::INFO_LENGTH_MISMATCH));
    }
    let s = if n < b.0.len() { st::BUFFER_OVERFLOW } else { st::SUCCESS };
    m.cpu.write(buf, &b.0[..n])?;
    m.cpu.write(iosb, &Bytes::new().u64(s as u64).u64(n as u64).0)?;
    Ok(s)
}

fn find_node(w: &mut Windows, m: &mut Machine, at: &Attr) -> Result<(Id, Node), Out> {
    let want = Want { access: 0x80, share: 7, how: OPEN, options: LINK_ITSELF, ..Default::default() };
    let (f, _) = w.open_path(m, at, &want)?;
    let n = f.node();
    w.drop_node(m, &f);
    let n = n.ok_or(Out::St(st::INVALID_DEVICE_REQUEST))?;
    let x = m.sys.world.files.get(n).cloned().ok_or(Out::St(st::OBJECT_NAME_NOT_FOUND))?;
    Ok((n, x))
}

fn query_attributes(w: &mut Windows, m: &mut Machine, a: &A, full: bool) -> R {
    m.cpu.probe_write(a[1], if full { 56 } else { 40 })?;
    let at = attr(m, a[0])?;
    let (_, n) = find_node(w, m, &at)?;
    let b = if full { network_open(&n) } else { basic(&n) };
    m.cpu.write(a[1], &b.0)?;
    Ok(st::SUCCESS)
}

fn query_by_name(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [at, iosb, buf, size, class, ..] = *a;
    m.cpu.probe_write(iosb, 16)?;
    let at = attr(m, at)?;
    let (id, n) = find_node(w, m, &at)?;
    let b = match class as u32 {
        4 => basic(&n),
        34 => network_open(&n),
        35 => Bytes::new().u32(attributes(&n)).u32(links::tag(&n)),
        68 => {
            let (len, all) = sizes(&n);
            let b = times(&n).iter().fold(Bytes::new().u64(file_id(id)), |b, t| b.u64(*t));
            b.u64(all).u64(len).u32(attributes(&n)).u32(links::tag(&n)).u32(n.links.max(1)).u32(0x1f_01ff)
        }
        77 => {
            let (len, all) = sizes(&n);
            let b = times(&n).iter().fold(Bytes::new().u64(file_id(id)), |b, t| b.u64(*t));
            let b = b
                .u64(all)
                .u64(len)
                .u32(attributes(&n))
                .u32(links::tag(&n))
                .u32(n.links.max(1))
                .u32(7)
                .u32(0x20020)
                .u32(0);
            b.u64(m.sys.world.me.volume as u64 | 0x8a4c_0000_0000_0000).u64(file_id(id)).u64(0)
        }
        c => return unknown(format!("unsupported file information class {c} by name")),
    };
    if (size as u32 as usize) < b.0.len() {
        return Err(Out::St(st::INFO_LENGTH_MISMATCH));
    }
    m.cpu.write(buf, &b.0)?;
    m.cpu.write(iosb, &Bytes::new().u64(0).u64(b.0.len() as u64).0)?;
    Ok(st::SUCCESS)
}

fn volume_size(class: u32) -> Option<usize> {
    [24, 8, 24, 8, 16, 48, 32, 64, 12, 4, 28, 4, 16, 96, 4]
        .get(class.checked_sub(1)? as usize)
        .copied()
        .filter(|_| class != 2)
}

fn query_volume(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, iosb, buf, size, class, ..] = *a;
    let (class, size) = (class as u32, size as u32 as usize);
    let (e, f) = (w.handle(m, h)?, w.file(m, h, 0)?.1);
    m.cpu.probe_write(iosb, 16)?;
    let least = volume_size(class).ok_or(Out::St(st::INVALID_INFO_CLASS))?;
    if size < least {
        return Err(Out::St(st::INFO_LENGTH_MISMATCH));
    }
    let (device, flags) = match &f.body {
        // `FILE_REMOTE_DEVICE`
        Body::Disk(_) if f.nt.starts_with(root::NETWORK) => (7, 0x30),
        Body::Disk(_) | Body::Dev(Dev::Volume | Dev::Drive(_) | Dev::Disk) => (7, 0x2_0020),
        Body::Dev(Dev::Null) => (0x15, 0x100),
        Body::Con(_) => (0x50, 0x2_0000),
        Body::Std(_) | Body::Pipe(_) | Body::Dev(Dev::Pipes) => (0x11, 0x2_0000),
        Body::Mailslot { .. } | Body::Dev(Dev::Mailslots) => (0xc, 0),
        Body::Sock(_) | Body::Dev(Dev::Afd) => (0x11, 0),
        Body::Dev(Dev::Cng | Dev::Ksec) => (0x39, 0x100),
        Body::Dev(Dev::Mounts) => (0x12, 0x100),
        Body::Dev(Dev::Beep) => (1, 0x100),
        _ => (0x22, 0x100),
    };
    let pipe = matches!(f.body, Body::Std(_) | Body::Pipe(_) | Body::Dev(Dev::Pipes));
    let (unit, sector) = (8, 512);
    let (all, free) = (DISK_SIZE / (unit * sector), DISK_FREE / (unit * sector));
    let units = |b: Bytes| if pipe { b.u32(1).u32(1) } else { b.u32(unit as u32).u32(sector as u32) };
    let (all, free) = if pipe { (0, 0) } else { (all, free) };
    let named = |b: Bytes, name: &str| b.u32(to_wide(name).len() as u32).raw(&to_wide(name));
    let b = match (class, &f.body) {
        (4, _) => Bytes::new().u32(device).u32(flags),
        (6, _) if e.access & 1 == 0 => return Err(Out::St(st::ACCESS_DENIED)),
        // `FileFsDriverPathInformation`
        (9, b) if !matches!(b, Body::Dev(Dev::Mounts | Dev::Volume | Dev::Drive(_) | Dev::Disk)) => {
            match m.cpu.read_u32(buf + 4)? {
                0 => return Err(Out::St(st::OBJECT_NAME_INVALID)),
                _ => return unknown("volume information class 9 with a driver name is not supported"),
            }
        }
        (_, Body::Mailslot { .. }) => return Err(Out::St(st::INVALID_PARAMETER)),
        (1 | 3 | 5 | 7, _) if pipe => match class {
            1 => Bytes::new().u64(0).u32(0).u32(18).u16(0).raw(&to_wide("NamedPipe")),
            3 => units(Bytes::new().u64(0).u64(0)),
            5 => named(Bytes::new().u32(2).u32(u32::MAX), "NPFS"),
            _ => Bytes::new().to(32),
        },
        _ if pipe => return Err(Out::St(st::NOT_SUPPORTED)),
        (_, Body::Dev(_)) if e.access & 3 == 0 || device != 7 => return Err(Out::St(st::INVALID_DEVICE_REQUEST)),
        _ if device != 7 => return Err(Out::St(st::INVALID_DEVICE_REQUEST)),
        (1, _) => {
            let label = to_wide("Windows");
            Bytes::new()
                .u64(filetime(root::INSTALLED))
                .u32(m.sys.world.me.volume)
                .u32(label.len() as u32)
                .u8(1)
                .u8(0)
                .raw(&label)
        }
        (3, _) => units(Bytes::new().u64(all).u64(free)),
        (5, _) => named(Bytes::new().u32(0x3e7_2eff).u32(255), "NTFS"),
        // `FileFsControlInformation`: no quotas
        (6, _) => Bytes::new().to(24).u64(u64::MAX).u64(u64::MAX).u32(0x100).u32(0),
        (7, _) => units(Bytes::new().u64(all).u64(free).u64(free)),
        (8, _) => Bytes::new().u64(0x4c1b_90d2_7e55_a310).u64(0x7f02_c81e_66b9_0d4a).to(64),
        (11, _) => Bytes::new().u32(512).u32(4096).u32(4096).u32(4096).u32(7).u32(0).u32(0),
        (12, _) => Bytes::new().u32(1),
        // `FileFsFullSizeInformationEx`
        (14, _) => {
            let half = |b: Bytes| b.u64(all).u64(free).u64(0);
            units(half(half(Bytes::new())).u64(all - free).u64(0).u64(0).u64(0).u64(0))
        }
        _ => return Err(Out::St(st::INVALID_PARAMETER)),
    };
    let n = b.0.len().min(size);
    let s = if n < b.0.len() { st::BUFFER_OVERFLOW } else { st::SUCCESS };
    m.cpu.write(buf, &b.0[..n])?;
    m.cpu.write(iosb, &Bytes::new().u64(s as u64).u64(n as u64).0)?;
    Ok(s)
}
