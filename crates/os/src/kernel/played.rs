//! Drivers that are listed but never started, and the devices the machine provides itself (the disk,
//! `Null`, `KsecDD` and others). Requests to such a device are answered by the same rules as those
//! of programs.

use super::io::{irp, place};
use super::load::{Driver, Phase};
use super::ob::Thing;
use super::*;
use crate::windows::obj::Walk;

#[derive(Clone, Default, Keep)]
pub struct State {
    pub(super) devices: BTreeMap<u64, Arc<str>>,
}

const DOOR: &str = "played dispatch";
const FULL: Out = Out::St(st::INSUFFICIENT_RESOURCES);

const OWNERS: &[(&str, &str)] = &[
    (r"\device\harddiskvolume", "volmgr"),
    (r"\device\harddisk", "Disk"),
    (r"\device\null", "Null"),
    (r"\device\beep", "Beep"),
    (r"\device\ksecdd", "KSecDD"),
    (r"\device\cng", "CNG"),
    (r"\device\nsi", "nsiproxy"),
    (r"\device\afd", "AFD"),
    (r"\device\mountpointmanager", "mountmgr"),
    (r"\device\namedpipe", "Npfs"),
    (r"\device\mailslot", "Msfs"),
    (r"\device\condrv", "condrv"),
    (r"\device\deviceapi", "Win32k"),
    (r"\device\mup", "Mup"),
];

impl Windows {
    pub fn standing_driver(&mut self, m: &mut Machine, name: &str) -> Option<u64> {
        if let Some(d) = self
            .ke()
            .drivers
            .iter()
            .rfind(|d| d.name.eq_ignore_ascii_case(name) && d.phase == Phase::Runs && d.object != 0)
        {
            return Some(d.object);
        }
        if name.eq_ignore_ascii_case("PnpManager") {
            return self.manager(m);
        }
        let i =
            self.ke().images.iter().position(|i| {
                i.name.rsplit_once('.').is_some_and(|n| n.0.eq_ignore_ascii_case(name)) && i.start != 0
            })?;
        let x = self.ke().images[i].clone();
        let d = x.node.and_then(|n| m.file_whole(n))?;
        let funcs: Vec<u32> = crate::pe::Pe::read(&d).ok()?.functions(&d).iter().map(|f| f.0).collect();
        let place = |i: usize| x.base + funcs.get(i % funcs.len().max(1)).copied().unwrap_or(x.start) as u64;
        let door = place(0);
        Arc::make_mut(&mut self.k().rules).entry(door).or_insert(DOOR.into());
        self.build_doors(m);
        let n = self.ke().drivers.len();
        let short = x.name.rsplit_once('.').map_or(&x.name[..], |n| n.0).to_string();
        let at = self.new_object(m, "Driver", 0x1b0, Some((0, &short)), Thing::Driver(n as u32))?;
        let d = Driver {
            name: short.as_str().into(),
            path: x.path.clone(),
            object: at,
            base: x.base,
            phase: Phase::Runs,
            library: true,
            missing: Default::default(),
            leaving: false,
        };
        Arc::make_mut(&mut self.k().drivers).push(d);
        m.cpu.poke(
            at,
            &Bytes::new()
                .u16(4)
                .u16(0x150)
                .u32(0)
                .u64(0)
                .u32(0x12)
                .u32(0)
                .u64(x.base)
                .u32(x.size as u32)
                .u32(0)
                .u64(x.entry)
                .u64(at + 0x150)
                .0,
        );
        self.put_text(m, at + 0x38, &format!(r"\Driver\{short}"));
        m.cpu.poke(at + 0x58, &(x.base + x.start as u64).to_le_bytes());
        for i in 0..28 {
            m.cpu.poke(at + 0x70 + i * 8, &door.to_le_bytes());
        }
        m.cpu.poke(at + 0x150, &at.to_le_bytes());
        self.put_text(m, at + 0x168, &short);
        Arc::make_mut(&mut self.k().images)[i].driver = 0;
        self.say_once(m, format!("system driver {short} was not started. Its object exists without devices and with one function for all requests"), Sure::Partial);
        Some(at)
    }

    pub fn played_device(&mut self, m: &mut Machine, name: &str) -> Result<u64, Out> {
        let full = match self.walk(0, name, true) {
            Ok(Walk::Device(id, rest)) => format!("{}{rest}", self.full_path(id)),
            _ => name.to_string(),
        };
        let name = &full[..];
        let low = name.to_lowercase();
        if let Some(d) = self.ke().played.devices.iter().find(|d| d.1.eq_ignore_ascii_case(name)) {
            return Ok(*d.0);
        }
        let owner = OWNERS.iter().find(|o| low.starts_with(o.0)).map_or("PnpManager", |o| o.1);
        let driver = match self.standing_driver(m, owner) {
            Some(d) => d,
            None => self.manager(m).ok_or(FULL)?,
        };
        let kind = match owner {
            "Disk" | "volmgr" => 7,
            "Null" => 0x15,
            "Beep" => 1,
            "Npfs" => 0x11,
            "KSecDD" | "CNG" => 0x39,
            _ => 0x22,
        };
        let to = self.pool(m, 16, tag(b"Play"), false, true).ok_or(FULL)?;
        io::create_device(self, m, &[driver, 0, 0, kind, 0x100, 0, to])?;
        let at = peek_n(m, to, 8);
        self.free_pool(m, to);
        let flags = peek_n(m, at + 0x30, 4) as u32 & !0x80;
        m.cpu.poke(at + 0x30, &flags.to_le_bytes());
        self.k().played.devices.insert(at, name.into());
        self.name_known_device(at, name);
        Ok(at)
    }
}

pub struct Asked {
    pub major: u8,
    pub minor: u8,
    flags: u8,
    args: [u64; 4],
    from: u64,
    to: u64,
}

impl Asked {
    pub fn of(m: &Machine, at: u64, copied: impl Fn(u8) -> bool) -> Asked {
        let p = peek_n(m, at + irp::STACK, 8);
        let (major, minor, flags) = (peek_n(m, p, 1) as u8, peek_n(m, p + 1, 1) as u8, peek_n(m, p + 2, 1) as u8);
        let args = [0, 1, 2, 3].map(|i| peek_n(m, p + place::ARGS + i * 8, 8));
        let copy = peek_n(m, at + irp::SYSTEM, 8);
        let own = match peek_n(m, at + irp::MDL, 8) {
            0 => peek_n(m, at + irp::USER, 8),
            // `MappedSystemVa` if the MDL is mapped, otherwise the address the pages come from
            mdl if peek_n(m, mdl + 10, 2) & 5 != 0 => peek_n(m, mdl + 0x18, 8),
            mdl => peek_n(m, mdl + 0x20, 8) + peek_n(m, mdl + 0x2c, 4),
        };
        let (from, to) = match (major, args[2] & 3) {
            (13..=15, 0) => (copy, copy),
            (13..=15, 3) => (args[3], peek_n(m, at + irp::USER, 8)),
            (13..=15, _) => (copy, own),
            _ if copied(major) => (copy, copy),
            _ => (own, own),
        };
        Asked { major, minor, flags, args, from, to }
    }

    pub fn place(&self) -> u64 {
        self.args[2]
    }
}

impl Windows {
    pub fn by_rules(&mut self, m: &mut Machine, h: u64, q: &Asked) -> Result<(u32, u64), Out> {
        let room = self.pool(m, 0x40, tag(b"Io  "), false, true).ok_or(FULL)?;
        m.cpu.poke(room + 0x20, &q.args[2].to_le_bytes());
        let len = q.args[0] as u32 as u64;
        let mut a = [0u64; ARGS];
        let name = match q.major {
            3 | 4 => {
                a[..9].copy_from_slice(&[h, 0, 0, 0, room, q.from, len, room + 0x20, 0]);
                if q.major == 3 {
                    "ZwReadFile"
                } else {
                    "ZwWriteFile"
                }
            }
            5 | 6 | 10 | 11 => {
                a[..5].copy_from_slice(&[h, room, q.from, len, q.args[1] as u32 as u64]);
                match q.major {
                    5 => "ZwQueryInformationFile",
                    6 => "ZwSetInformationFile",
                    10 => "ZwQueryVolumeInformationFile",
                    _ => "ZwSetVolumeInformationFile",
                }
            }
            9 => {
                a[..2].copy_from_slice(&[h, room]);
                "ZwFlushBuffersFile"
            }
            12 if q.minor == 1 => {
                a[..11].copy_from_slice(&[
                    h,
                    0,
                    0,
                    0,
                    room,
                    q.to,
                    len,
                    q.args[2] as u32 as u64,
                    (q.flags & 2 != 0) as u64,
                    q.args[1],
                    (q.flags & 1 != 0) as u64,
                ]);
                "ZwQueryDirectoryFile"
            }
            13 | 14 => {
                a[..10].copy_from_slice(&[
                    h,
                    0,
                    0,
                    0,
                    room,
                    q.args[2] as u32 as u64,
                    q.from,
                    q.args[1] as u32 as u64,
                    q.to,
                    len,
                ]);
                if q.major == 13 {
                    "ZwFsControlFile"
                } else {
                    "ZwDeviceIoControlFile"
                }
            }
            _ => "",
        };
        let r = if name.is_empty() { Ok(st::INVALID_DEVICE_REQUEST as u64) } else { self.system_call(m, name, &a) };
        let info = peek_n(m, room + 8, 8);
        self.free_pool(m, room);
        match r {
            Ok(s) => Ok((s as u32, info)),
            Err(Out::St(s)) => Ok((s, if s >> 30 == 3 { 0 } else { info })),
            Err(e) => Err(e),
        }
    }
}

fn dispatch(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let at = a[1];
    let q = Asked::of(m, at, |major| !matches!(major, 3 | 4 | 12));
    let Some(name) = w.ke().played.devices.get(&a[0]).cloned() else {
        return io::end_irp(w, m, at, st::INVALID_DEVICE_REQUEST, 0);
    };
    if matches!(q.major, 0 | 2 | 18) {
        return io::end_irp(w, m, at, 0, 0);
    }
    let room = w.pool(m, 0x100, tag(b"Io  "), false, true).ok_or(FULL)?;
    w.put_text(m, room + 0x40, &name);
    m.cpu.poke(room, &Bytes::new().u32(0x30).u32(0).u64(0).u64(room + 0x40).u32(0x240).u32(0).u64(0).u64(0).0);
    let mut args = [0u64; ARGS];
    args[..11].copy_from_slice(&[room + 0x80, 0xc010_0080, room, room + 0x90, 0, 0, 7, 1, 0x20, 0, 0]);
    let opened = w.system_call(m, "ZwCreateFile", &args);
    let h = peek_n(m, room + 0x80, 8);
    w.free_pool(m, room);
    match opened {
        Ok(0) => {}
        Ok(s) => return io::end_irp(w, m, at, s as u32, 0),
        Err(Out::St(s)) => return io::end_irp(w, m, at, s, 0),
        e => return e,
    }
    let r = w.by_rules(m, h, &q);
    let _ = w.close_any(m, h);
    let (status, info) = r?;
    io::end_irp(w, m, at, status, info)
}

pub const ROWS: Rows = &[(DOOR, dispatch)];

pub const THREADS: &[&str] = &[
    "ExpWorkerThread",
    "ExpWorkerThread",
    "ExpWorkerThread",
    "ExpWorkerThread",
    "ExpWorkerThread",
    "ExpWorkerThread",
    "ExpWorkerThread",
    "MiZeroPageThread",
    "KeBalanceSetManager",
    "KeSwapProcessOrStack",
    "CcQueueLazyWriteScanThread",
    "PopIrpWorker",
    "PopIrpWorker",
    "PopIrpWorkerControl",
    "MiModifiedPageWriter",
    "MiMappedPageWriter",
    "MiDereferenceSegmentThread",
    "CmpDummyThreadRoutine",
    "CmpLazyWriteWorker",
    "FsRtlWorkerThread",
    "FsRtlWorkerThread",
    "EtwpLogger",
    "EtwpLogger",
    "EtwpLogger",
    "MiRebalanceZeroFreeLists",
    "SmKmStoreHelperWorker",
];
