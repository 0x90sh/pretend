//! The filter manager and the minifilters that ship with Windows, as listed through `\\.\FltMgr`. A
//! filter is loaded as long as its service runs.

use super::control::Control;
use super::file::{Body, File, Want};
use super::obj::Walk;
use super::reg::{Hive, DWORD, SZ};
use super::request::{Op, Req};
use super::services::win32;
use super::*;
use pretend_keep::Keep;

pub const DEVICE: &str = r"\FileSystem\Filters\FltMgr";
pub const DOOR: &str = r"\FileSystem\Filters\FltMgrMsg";

struct Filter {
    name: &'static str,
    altitude: &'static str,
    instance: &'static str,
    on: &'static [usize],
}

const fn f(name: &'static str, altitude: &'static str, instance: &'static str, on: &'static [usize]) -> Filter {
    Filter { name, altitude, instance, on }
}

const FILTERS: &[Filter] = &[
    f("bindflt", "409800", "bindflt Instance", &[1]),
    f("UCPD", "385250.5", "UCPD - Top Instance", &[0, 1, 2]),
    f("WdFilter", "328010", "WdFilter Instance", &[0, 1, 2]),
    f("storqosflt", "244000", "storqosflt", &[]),
    f("wcifs", "189900", "wcifs Instance", &[]),
    f("CldFlt", "180451", "CldFlt", &[1]),
    f("bfs", "150000", "bfs", &[0, 1, 2, 3, 4]),
    f("FileCrypt", "141100", "FileCrypt Instance", &[]),
    f("luafv", "135000", "luafv", &[1]),
    f("npsvctrig", "46000", "npsvctrig", &[3]),
    f("Wof", "40700", "Wof Instance", &[1]),
    f("FileInfo", "40500", "FileInfo", &[0, 1, 2]),
];

/// Volumes and their `FLT_FILESYSTEM_TYPE`.
const VOLUMES: [(&str, u32); 5] = [
    (r"\Device\Mup", 13),
    (root::VOLUME, 2),
    (r"\Device\HarddiskVolume1", 3),
    (r"\Device\NamedPipe", 25),
    (r"\Device\Mailslot", 26),
];

const PORTS: [(&str, &str); 8] = [
    (r"\BindFltPort", "bindflt"),
    (r"\CLDMSGPORT", "CldFlt"),
    (r"\MicrosoftMalwareProtectionAsyncPortWD", "WdFilter"),
    (r"\MicrosoftMalwareProtectionControlPortWD", "WdFilter"),
    (r"\MicrosoftMalwareProtectionPortWD", "WdFilter"),
    (r"\MicrosoftMalwareProtectionVeryLowIoPortWD", "WdFilter"),
    (r"\WcifsPort", "wcifs"),
    (r"\storqosfltport", "storqosflt"),
];

const PORT: &str = "FilterConnectionPort";
const EVERYBODY: u32 = 0x12_00a0;
const LOAD_DRIVER: u32 = 10;

#[derive(Clone, Copy, PartialEq, Debug, Keep)]
pub enum Of {
    Nothing,
    Filters(u32),
    Volumes(u32),
    Filter(u16, u32),
    Volume(u16, u32),
    Instance(u16, u16),
    Cloud(bool),
}

pub fn ports(w: &mut Windows) {
    for (name, _) in PORTS {
        w.put_obj(name, Ob::Plain(PORT));
    }
}

pub fn keys(h: &mut Hive, service: u32, name: &str) {
    let Some(f) = FILTERS.iter().find(|f| f.name == name) else { return };
    let above = if name == "wcifs" { h.add(service, "Parameters", root::INSTALLED) } else { service };
    let all = h.add(above, "Instances", root::INSTALLED);
    h.set(all, "DefaultInstance", SZ, wide0(f.instance));
    let k = h.add(all, f.instance, root::INSTALLED);
    h.set(k, "Altitude", SZ, wide0(f.altitude));
    h.set(k, "Flags", DWORD, vec![0; 4])
}

pub fn open(w: &Windows, m: &Machine, rest: &str, want: &Want) -> Result<(File, u32), Out> {
    let wide = secure::MOST | 0x2000_0000;
    if !w.elevated(m) && want.access & !(EVERYBODY | wide) != 0 {
        return Err(Out::St(st::ACCESS_DENIED));
    }
    let f = File::new(&format!("FltMgr{rest}"), DEVICE, Body::Filter(Of::Nothing));
    Ok((File { access: want.access, share: want.share, options: want.options, ..f }, file::OPEN))
}

/// Opens `\\.\FltMgrMsg`, which connects to the filter port named in an extended attribute.
pub fn connect(w: &mut Windows, m: &mut Machine, want: &Want) -> Result<(File, u32), Out> {
    let (at, len) = want.ea;
    let wide = w.procs[&m.pid()].bits == 64;
    let head = if at != 0 && len >= 0x18 { m.cpu.read_vec(at, 0x18)? } else { vec![] };
    if head.get(8..16) != Some(b"FLTPORT\0") {
        return Err(Out::St(st::ACCESS_DENIED));
    }
    let name = if wide { m.cpu.read_u64(at + 16)? } else { m.cpu.read_u32(at + 16)? as u64 };
    let size = m.cpu.read_u16(name)? as usize;
    let text = if wide { m.cpu.read_u64(name + 8)? } else { m.cpu.read_u32(name + 4)? as u64 };
    let port = from_wide(&m.cpu.read_vec(text, size)?);
    m.event(What::Process { text: format!("requests the port {port} of a file system filter").into() });
    if port.is_empty() {
        return Err(Out::St(st::OBJECT_NAME_INVALID));
    }
    let found = match w.walk(0, &port, true)? {
        Walk::Free(..) => return Err(Out::St(st::OBJECT_NAME_NOT_FOUND)),
        Walk::Is(o) if matches!(w.ob(o), Some(Ob::Plain(PORT))) => w.full_path(o),
        _ => return Err(Out::St(st::OBJECT_TYPE_MISMATCH)),
    };
    let of = PORTS.iter().find(|p| p.0 == found).map_or("", |p| p.1);
    match () {
        _ if !loaded(w, of) => Err(Out::St(st::OBJECT_NAME_NOT_FOUND)),
        // any user may connect to the cloud filter; file dialogs use it to show download progress
        _ if of == "CldFlt" => {
            let (said, head) = (m.cpu.read_u16(at + 6)? as u64, if wide { 0x18 } else { 0x10 });
            let b = if said >= head + 8 && len as u64 >= 0x10 + head + 8 {
                m.cpu.read_vec(at + 0x10 + head, 8)?
            } else {
                vec![]
            };
            let main = b.get(4..) == Some(&[1, 0, 0, 0][..]);
            let there = |w: &Windows| {
                let mut all = w.procs[&m.pid()].handles.values().filter_map(|h| w.ob(h.obj));
                all.any(|o| matches!(o, Ob::File(f) if matches!(f.body, Body::Filter(Of::Cloud(true)))))
            };
            if !b.starts_with(b"Clpc") || !main && !there(w) {
                return Err(Out::St(st::CLOUD_FILE_INVALID_REQUEST));
            }
            let f = File::new(&found, DOOR, Body::Filter(Of::Cloud(main)));
            Ok((File { access: want.access, share: want.share, options: want.options, ..f }, file::OPEN))
        }
        _ if !w.elevated(m) => Err(Out::St(st::ACCESS_DENIED)),
        _ => unknown(format!("unsupported connection to port {found} of filter {of}")),
    }
}

fn loaded(w: &Windows, name: &str) -> bool {
    services::info(w, name).is_some_and(|i| i.runs())
}

fn filter(w: &Windows, name: &str) -> Result<usize, u32> {
    FILTERS
        .iter()
        .position(|f| f.name.eq_ignore_ascii_case(name))
        .filter(|i| loaded(w, FILTERS[*i].name))
        .ok_or(st::FLT_FILTER_NOT_FOUND)
}

fn volume(name: &str) -> Result<usize, u32> {
    let name = name.trim_end_matches('\\');
    let bare = [r"\\?\", r"\\.\", r"\??\"].iter().find_map(|p| name.strip_prefix(p)).unwrap_or(name);
    let name = if ["C:", root::VOLUME_ID].iter().any(|n| n.eq_ignore_ascii_case(bare)) { root::VOLUME } else { name };
    VOLUMES.iter().position(|v| v.0.eq_ignore_ascii_case(name)).ok_or(st::FLT_VOLUME_NOT_FOUND)
}

struct Texts {
    b: Bytes,
    at: usize,
    texts: Vec<u8>,
}

impl Texts {
    fn new(b: Bytes, at: usize) -> Texts {
        Texts { b, at, texts: vec![] }
    }

    fn add(mut self, t: &str) -> Texts {
        let t = to_wide(t);
        self.b = self.b.u16(t.len() as u16).u16((self.at + self.texts.len()) as u16);
        self.texts.extend(t);
        self
    }

    fn end(self) -> Vec<u8> {
        self.b.to(self.at).raw(&self.texts).0
    }
}

fn about_filter(f: &Filter, class: u32) -> Option<Vec<u8>> {
    let (count, name) = (f.on.len() as u32, to_wide(f.name));
    Some(match class {
        0 => Bytes::new().u32(0).u32(0).u32(count).u16(name.len() as u16).raw(&name).0,
        1 => Texts::new(Bytes::new().u32(0).u32(1).u32(0).u32(count), 0x18).add(f.name).add(f.altitude).end(),
        2 => Texts::new(Bytes::new().u32(0).u32(1).u32(0).u32(0).u32(count), 0x1c).add(f.name).add(f.altitude).end(),
        _ => return None,
    })
}

fn about_volume(v: usize, class: u32) -> Option<Vec<u8>> {
    let (name, kind) = VOLUMES[v];
    let name = to_wide(name);
    Some(match class {
        0 => Bytes::new().u16(name.len() as u16).raw(&name).0,
        1 => Bytes::new().u32(0).u32(0).u32(0).u32(kind).u16(name.len() as u16).raw(&name).0,
        _ => return None,
    })
}

fn about_instance(f: &Filter, v: usize, class: u32) -> Option<Vec<u8>> {
    let (volume, kind) = VOLUMES[v];
    let b = Bytes::new().u32(0);
    Some(match class {
        0 => Texts::new(b, 8).add(f.instance).end(),
        1 => Texts::new(b, 12).add(f.instance).add(f.altitude).end(),
        2 => Texts::new(b, 20).add(f.instance).add(f.altitude).add(volume).add(f.name).end(),
        3 => {
            let mut t = Texts::new(b.u32(1).u32(0).u32(0).u32(kind), 0x28)
                .add(f.instance)
                .add(f.altitude)
                .add(volume)
                .add(f.name);
            t.b = t.b.u32(0xf);
            t.end()
        }
        _ => return None,
    })
}

fn attach(w: &Windows, b: &[u8]) -> Result<Of, u32> {
    let u32_at = |i: usize| b.get(i..i + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
    let (Some(kind), Some(at)) = (u32_at(0), u32_at(4)) else { return Err(st::INVALID_PARAMETER) };
    let names = b.get(at as usize..).unwrap_or(&[]);
    let u16_at = |i: usize| names.get(i..i + 2).map(|b| u16::from_le_bytes(b.try_into().unwrap()) as usize);
    let name = |i: usize| {
        let (len, from) = (u16_at(i)?, u16_at(i + 2)?);
        names.get(from..from + len).filter(|_| len <= 0x800).map(from_wide)
    };
    let need = |i: usize| name(i).ok_or(st::INVALID_PARAMETER);
    match kind {
        0 => Ok(Of::Filter(filter(w, &need(0)?)? as u16, 0)),
        1 => {
            let (name, at, called) = (need(0)?, need(4)?, need(8)?);
            let (of, v) = (filter(w, &name)?, volume(&at)?);
            let f = &FILTERS[of];
            match f.on.contains(&v) && (called.is_empty() || called.eq_ignore_ascii_case(f.instance)) {
                true => Ok(Of::Instance(of as u16, v as u16)),
                false => Err(st::FLT_INSTANCE_NOT_FOUND),
            }
        }
        2 => Ok(Of::Volume(volume(&need(0)?)? as u16, 0)),
        3 => Ok(Of::Filters(0)),
        4 => Ok(Of::Volumes(0)),
        _ => Err(st::INVALID_PARAMETER),
    }
}

fn next(w: &Windows, of: Of, class: u32) -> Result<Vec<u8>, u32> {
    let classes = match of {
        Of::Filters(_) => 3,
        Of::Volumes(_) => 2,
        Of::Filter(..) | Of::Volume(..) => 4,
        Of::Nothing | Of::Instance(..) | Of::Cloud(_) => return Err(st::INVALID_HANDLE),
    };
    if class >= classes {
        return Err(st::INVALID_PARAMETER);
    }
    let mut known = FILTERS.iter().filter(|f| loaded(w, f.name));
    let one = match of {
        Of::Filters(n) => known.nth(n as usize).and_then(|f| about_filter(f, class)),
        Of::Volumes(n) if (n as usize) < VOLUMES.len() => about_volume(n as usize, class),
        Of::Filter(f, n) => {
            let f = &FILTERS[f as usize];
            f.on.get(n as usize).and_then(|v| about_instance(f, *v, class))
        }
        Of::Volume(v, n) => known
            .filter(|f| f.on.contains(&(v as usize)))
            .nth(n as usize)
            .and_then(|f| about_instance(f, v as usize, class)),
        _ => None,
    };
    one.ok_or(st::NO_MORE_ENTRIES)
}

fn at(of: Of, n: impl Fn(u32) -> u32) -> Of {
    match of {
        Of::Filters(i) => Of::Filters(n(i)),
        Of::Volumes(i) => Of::Volumes(n(i)),
        Of::Filter(f, i) => Of::Filter(f, n(i)),
        Of::Volume(v, i) => Of::Volume(v, n(i)),
        o => o,
    }
}

pub fn control(w: &mut Windows, m: &mut Machine, id: u32, of: Of, r: &Req, c: &Control) -> R {
    if let Of::Cloud(_) = of {
        return match c.code {
            0x8_401f => w.request(m, *r, Op::Never),
            _ => c.unknown(m, "the cloud files filter"),
        };
    }
    if c.code & 0xc000 != 0 && !w.elevated(m) {
        return Err(Out::St(st::ACCESS_DENIED));
    }
    if c.code >> 16 == 9 {
        return Err(Out::St(st::INVALID_DEVICE_REQUEST));
    }
    let b = c.read(m)?;
    let class = b.get(..4).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
    let mut now = of;
    let answer: Result<Vec<u8>, u32> = match (c.code, class) {
        (_, None) => Err(st::INVALID_PARAMETER),
        (0x8_400c, _) if of == Of::Nothing => attach(w, &b).map(|n| {
            now = n;
            vec![]
        }),
        (0x8_4024, Some(class)) => {
            now = at(of, |_| 0);
            next(w, now, class)
        }
        (0x8_4028, Some(class)) if of != Of::Nothing => next(w, of, class),
        (0x8_402c, Some(class)) => match of {
            Of::Filter(f, _) => about_filter(&FILTERS[f as usize], class),
            Of::Instance(f, v) => about_instance(&FILTERS[f as usize], v as usize, class),
            _ => None,
        }
        .ok_or(st::INVALID_PARAMETER),
        (0x8_8004 | 0x8_8008, _) if !w.acting(m).may(LOAD_DRIVER) => Err(st::PRIVILEGE_NOT_HELD),
        (0x8_8004 | 0x8_8008, _) => {
            let len = u16::from_le_bytes([b[0], b[1]]) as usize;
            let s = match b.get(2..2 + len).filter(|_| len <= 0x1fe).map(from_wide) {
                Some(n) if c.code == 0x8_8004 => load(w, m, &n)?,
                Some(n) => unload(w, m, &n),
                None => st::INVALID_PARAMETER,
            };
            if s == st::SUCCESS {
                Ok(vec![])
            } else {
                Err(s)
            }
        }
        (0x8_8010 | 0x8_8014, _) => return c.unknown(m, "the filter manager about a filter on a volume"),
        _ => Err(st::INVALID_PARAMETER),
    };
    let (s, info) = match answer {
        Ok(a) if a.len() as u64 > c.out_len => (st::BUFFER_TOO_SMALL, a.len() as u64),
        Ok(a) => {
            m.cpu.write(c.out, &a)?;
            if matches!(c.code, 0x8_4024 | 0x8_4028) {
                now = at(now, |i| i + 1)
            }
            (st::SUCCESS, a.len() as u64)
        }
        Err(s) => (s, 0),
    };
    w.file_mut(id).body = Body::Filter(now);
    let (pid, tid) = (m.pid(), m.tid());
    if s >> 30 == 3 {
        w.put_iosb(m, pid, r, s, info, false)
    }
    w.end_io(m, r, pid, tid, s, info, false);
    Ok(s)
}

fn load(w: &mut Windows, m: &mut Machine, name: &str) -> Result<u32, Out> {
    if w.again.is_some() {
        if let Some(s) = w.driver_end(name) {
            return Ok(s);
        }
        return Err(w.sleep_until(m, sync::Cond::Driver(name.into()), false, None, format!("the driver {name}")));
    }
    m.event(What::Process { text: format!("loads the file system filter {name}").into() });
    Ok(match w.start_service(m, name, vec![], None, 0)? {
        Ok(false) if services::info(w, name).is_some_and(|i| i.driver()) => {
            return Err(w.sleep_until(m, sync::Cond::Driver(name.into()), false, None, format!("the driver {name}")))
        }
        Ok(_) => st::SUCCESS,
        Err(win32::ALREADY_RUNS) => st::IMAGE_ALREADY_LOADED,
        Err(win32::NO_SERVICE) => st::OBJECT_NAME_NOT_FOUND,
        Err(win32::NOT_SIGNED) => st::INVALID_IMAGE_HASH,
        Err(_) => st::UNSUCCESSFUL,
    })
}

fn unload(w: &mut Windows, m: &mut Machine, name: &str) -> u32 {
    m.event(What::Process { text: format!("unloads the file system filter {name}").into() });
    match filter(w, name) {
        Err(e) => e,
        Ok(f) if FILTERS[f].name == "WdFilter" => st::FLT_DO_NOT_DETACH,
        Ok(_) => match w.control_service(m, name, 1, [0; 20]) {
            Some(0) => st::SUCCESS,
            _ => st::FLT_DO_NOT_DETACH,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_the_top_to_the_bottom() {
        let height = |f: &Filter| f.altitude.parse::<f64>().unwrap();
        assert!(FILTERS.windows(2).all(|p| height(&p[0]) > height(&p[1])));
        assert!(FILTERS.iter().all(|f| f.on.iter().all(|v| *v < VOLUMES.len())));
        assert!(PORTS.iter().all(|p| FILTERS.iter().any(|f| f.name == p.1)));
    }

    #[test]
    fn volumes_by_all_their_names() {
        for n in ["c:", r"C:\", r"\\?\Volume{6F2B8D0C-51E7-4A39-9C04-D1B3A77E2F65}\", r"\device\harddiskvolume3"] {
            assert_eq!(volume(n), Ok(1), "{n}")
        }
        assert_eq!(volume("D:"), Err(st::FLT_VOLUME_NOT_FOUND));
    }
}
