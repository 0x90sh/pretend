//! System and process information. The simulated machine is fixed, and the values agree with CPUID,
//! the shared user page and the registry.

use super::sizes::{answer, Of};
use super::*;
use crate::kernel::SYSTEM;
use crate::owner::{self, Dice, Owner};
use pretend_core::cpu::Profile;
use pretend_core::model::Cache;

pub const CALLS: &[(&str, Call)] = &[
    ("QuerySystemInformation", |w, m, a| query_system(w, m, a[0] as u32, None, [a[1], a[2], a[3]])),
    ("QuerySystemInformationEx", |w, m, a| {
        let n = (a[2] as usize).min(256);
        let input = m.cpu.read_vec(a[1], n)?;
        query_system(w, m, a[0] as u32, Some(input), [a[3], a[4], a[5]])
    }),
    ("SetSystemInformation", set_system),
];

pub const EXPLORER: u32 = 5316;
pub const CSRSS: u32 = 880;
pub const WMI: u32 = 4932;
/// 16 GB in pages, minus the share reserved for graphics.
pub const PAGES: u64 = 4_161_782;
const INSTALLED_PAGES: u64 = (16 << 30) / 4096;
const PROMISED: u64 = 1_821_300;
const PEAK: u64 = 2_010_442;

/// The pages of memory that programs see.
pub fn pages(m: &Machine) -> u64 {
    m.sys.world.ram.map_or(PAGES, |r| r / 4096 - (INSTALLED_PAGES - PAGES))
}

fn free(m: &Machine) -> u64 {
    pages(m) / 2
}

/// Pages in use and the most so far. Both fit into the memory and the page file of the machine.
fn promised(m: &Machine) -> [u64; 2] {
    let most = pages(m) + SWAP as u64;
    [PROMISED.min(most / 4 * 3), PEAK.min(most / 5 * 4)]
}

#[derive(Clone, Copy, Keep)]
pub struct Other {
    pub pid: u32,
    pub parent: u32,
    pub name: &'static str,
    pub system: bool,
    pub threads: u32,
    pub handles: u32,
    pub megabytes: u32,
}

impl Other {
    pub fn place(&self, m: &Machine) -> String {
        match self.name {
            "explorer.exe" => r"\Windows\explorer.exe".into(),
            "firefox.exe" => r"\Program Files\Mozilla Firefox\firefox.exe".into(),
            "OneDrive.exe" => format!(r"\Users\{}\AppData\Local\Microsoft\OneDrive\OneDrive.exe", m.sys.world.me.user),
            "WmiPrvSE.exe" => r"\Windows\System32\wbem\WmiPrvSE.exe".into(),
            n => format!(r"\Windows\System32\{n}"),
        }
    }

    pub fn session(&self) -> u32 {
        (!self.system || matches!(self.name, "winlogon.exe" | "dwm.exe")) as u32
    }

    pub fn born(&self, m: &Machine) -> u64 {
        filetime(m.unix()) - m.now() / 100 + self.pid as u64 * 9_131
    }
}

const fn o(
    pid: u32,
    parent: u32,
    name: &'static str,
    system: bool,
    threads: u32,
    handles: u32,
    megabytes: u32,
) -> Other {
    Other { pid, parent, name, system, threads, handles, megabytes }
}

const OTHERS: &[Other] = &[
    o(0, 0, "", true, 4, 0, 0),
    o(4, 0, "System", true, 214, 5120, 1),
    o(132, 4, "Registry", true, 4, 0, 74),
    o(556, 4, "smss.exe", true, 2, 59, 1),
    o(780, 768, "csrss.exe", true, 12, 640, 6),
    o(872, 768, "wininit.exe", true, 2, 165, 7),
    o(CSRSS, 864, "csrss.exe", true, 14, 720, 7),
    o(964, 864, "winlogon.exe", true, 5, 276, 12),
    o(1008, 872, "services.exe", true, 8, 812, 11),
    o(1028, 872, "lsass.exe", true, 11, 1688, 27),
    o(1156, 1008, "svchost.exe", true, 21, 1540, 34),
    o(1184, 872, "fontdrvhost.exe", true, 5, 38, 3),
    o(1192, 964, "fontdrvhost.exe", true, 5, 38, 7),
    o(1280, 1008, "svchost.exe", true, 13, 1512, 18),
    o(1332, 1008, "svchost.exe", true, 5, 340, 9),
    o(1432, 964, "dwm.exe", true, 23, 1390, 118),
    o(1540, 1008, "svchost.exe", true, 3, 172, 7),
    o(1632, 1008, "svchost.exe", true, 6, 280, 12),
    o(1712, 1008, "svchost.exe", true, 2, 214, 9),
    o(1836, 1008, "svchost.exe", true, 9, 412, 17),
    o(1968, 1008, "svchost.exe", true, 4, 226, 10),
    o(2092, 1008, "svchost.exe", true, 7, 501, 21),
    o(2240, 1008, "svchost.exe", true, 5, 190, 8),
    o(2388, 1008, "svchost.exe", true, 11, 388, 19),
    o(2612, 1008, "spoolsv.exe", true, 9, 480, 15),
    o(2796, 1008, "svchost.exe", true, 14, 460, 28),
    o(2984, 1008, "MsMpEng.exe", true, 31, 890, 214),
    o(3140, 1008, "svchost.exe", true, 6, 233, 11),
    o(3476, 1008, "SearchIndexer.exe", true, 14, 830, 39),
    o(4120, 1156, "sihost.exe", false, 10, 640, 31),
    o(4168, 1008, "svchost.exe", false, 6, 390, 22),
    o(4404, 1836, "taskhostw.exe", false, 8, 310, 18),
    o(4688, 2092, "ctfmon.exe", true, 11, 470, 23),
    o(WMI, 1156, "WmiPrvSE.exe", true, 9, 214, 13),
    o(EXPLORER, 5268, "explorer.exe", false, 62, 2710, 182),
    o(5820, 1156, "SearchHost.exe", false, 34, 1420, 136),
    o(5896, 1156, "StartMenuExperienceHost.exe", false, 12, 690, 74),
    o(6044, 1156, "RuntimeBroker.exe", false, 4, 360, 27),
    o(6328, 1156, "RuntimeBroker.exe", false, 5, 420, 31),
    o(6652, EXPLORER, "SecurityHealthSystray.exe", false, 2, 180, 9),
    o(6716, 1008, "SecurityHealthService.exe", true, 8, 330, 16),
    o(6884, EXPLORER, "OneDrive.exe", false, 24, 910, 88),
    o(7136, 1156, "dllhost.exe", false, 5, 210, 12),
    o(7480, EXPLORER, "firefox.exe", false, 71, 1830, 344),
    o(7612, 7480, "firefox.exe", false, 21, 320, 96),
    o(7740, 7480, "firefox.exe", false, 24, 330, 121),
];

/// The processes that only exist in lists, with the numbers that they have on this machine.
#[derive(Clone, Keep)]
pub struct Around {
    list: Arc<[Other]>,
    /// Where the numbers of programs begin, above those of the list and of its threads.
    pub next: u32,
}

impl Default for Around {
    fn default() -> Around {
        Around { list: OTHERS.into(), next: 0x1a34 }
    }
}

impl Around {
    pub fn of(me: &Owner) -> Around {
        if me.chance == 0 {
            return Around::default();
        }
        let mut d = Dice(me.chance ^ 0x7072_6f63_6573);
        let mut here: BTreeMap<u32, u32> = OTHERS.iter().flat_map(|o| [o.pid, o.parent]).map(|n| (n, n)).collect();
        let mut last = (SYSTEM, SYSTEM);
        for (usual, new) in here.iter_mut().filter(|n| *n.0 > SYSTEM) {
            let steps = (*usual - last.0) as u64 / 4;
            *new = last.1 + 4 * (1 + d.below(2 * steps - 1) as u32);
            last = (*usual, *new)
        }
        let mut about = |n: u32| (n as u64 * (85 + d.below(31))).div_ceil(100) as u32;
        let list: Arc<[Other]> = OTHERS
            .iter()
            .map(|o| Other {
                pid: here[&o.pid],
                parent: here[&o.parent],
                handles: about(o.handles),
                megabytes: about(o.megabytes),
                ..*o
            })
            .collect();
        let top = list.iter().map(|o| o.pid + 8 + o.threads * 12).max().unwrap_or(0);
        Around { list, next: top + 4 * d.below(256) as u32 }
    }

    pub fn list(&self) -> &[Other] {
        &self.list
    }

    pub fn get(&self, pid: u32) -> Option<&Other> {
        self.list.iter().find(|o| o.pid == pid && pid != 0)
    }

    /// The number of the process that has the number `usual` on the usual machine.
    pub fn number(&self, usual: u32) -> u32 {
        OTHERS.iter().position(|o| o.pid == usual).and_then(|i| self.list.get(i)).map_or(usual, |o| o.pid)
    }
}

/// Unassigned information classes of this Windows version, as first..=last.
const SYSTEM_GAPS: &[(u32, u32)] = &[
    (20, 20),
    (26, 27),
    (30, 30),
    (32, 32),
    (34, 34),
    (38, 41),
    (46, 49),
    (52, 52),
    (54, 54),
    (67, 68),
    (71, 71),
    (74, 75),
    (78, 78),
    (82, 82),
    (84, 85),
    (89, 89),
    (93, 94),
    (97, 97),
    (104, 104),
    (107, 107),
    (110, 111),
    (121, 121),
    (125, 125),
    (127, 127),
    (129, 132),
    (142, 142),
    (146, 146),
    (152, 152),
    (155, 155),
    (161, 161),
    (168, 168),
    (170, 170),
    (176, 177),
    (180, 180),
    (187, 187),
    (191, 191),
    (203, 205),
    (210, 212),
    (217, 220),
    (222, 226),
    (233, 233),
    (238, 240),
    (242, 242),
    (245, 246),
    (248, 249),
    (251, 251),
    (254, 255),
    (257, u32::MAX),
];

/// Classes that never return data, with their status and the length they report.
const REFUSED: &[(u32, u32, Option<u32>)] = &[
    (6, st::NOT_SUPPORTED, None),
    (13, st::NOT_IMPLEMENTED, Some(0)),
    (14, st::NOT_IMPLEMENTED, Some(0)),
    (15, st::NOT_IMPLEMENTED, Some(0)),
    (19, st::NOT_IMPLEMENTED, Some(0)),
    (56, st::ACCESS_DENIED, Some(0)),
    (69, st::NOT_SUPPORTED, Some(0)),
    (72, st::INVALID_PARAMETER, None),
    (95, st::NOT_SUPPORTED, None),
    (106, st::INVALID_INFO_CLASS, Some(0)),
    (148, st::ACCESS_DENIED, Some(0)),
    (160, st::INVALID_PARAMETER, None),
    (162, st::ACCESS_DENIED, Some(0)),
    (167, st::ACCESS_DENIED, Some(0)),
    (178, st::INVALID_PARAMETER, None),
    (185, st::INVALID_PARAMETER, Some(0)),
    (194, st::PRIVILEGE_NOT_HELD, Some(0)),
    (209, st::ACCESS_DENIED, Some(0)),
    (215, st::PRIVILEGE_NOT_HELD, Some(0)),
    (232, st::NOT_SUPPORTED, Some(0)),
    (235, st::ACCESS_DENIED, Some(0)),
    (236, st::NOT_SUPPORTED, Some(0)),
    (237, st::NOT_SUPPORTED, Some(0)),
    (247, st::PRIVILEGE_NOT_HELD, Some(0)),
    (256, st::ACCESS_DENIED, Some(0)),
];

pub const THREAD_GAPS: &[(u32, u32)] = &[
    (2, 5),
    (7, 8),
    (10, 10),
    (13, 13),
    (15, 15),
    (19, 19),
    (27, 28),
    (31, 31),
    (46, 48),
    (50, 53),
    (56, 56),
    (60, u32::MAX),
];

pub fn gap(list: &[(u32, u32)], class: u32) -> bool {
    list.iter().any(|(a, b)| (*a..=*b).contains(&class))
}

const BOOT: [u8; 16] = [0x3b, 0x7c, 0x10, 0x9e, 0x52, 0xaf, 0x1f, 0x4e, 0x8c, 0x0b, 0xd2, 0x61, 0x77, 0x40, 0xe9, 0x35];

/// The boot identifier of this machine.
pub fn boot(me: &Owner) -> [u8; 16] {
    if me.chance == 0 {
        BOOT
    } else {
        owner::guid(me.boot)
    }
}

/// Answers `NtQuerySystemInformation`. `class` is a `SYSTEM_INFORMATION_CLASS` value.
fn query_system(
    w: &mut Windows,
    m: &mut Machine,
    class: u32,
    input: Option<Vec<u8>>,
    [buf, size, needed]: [u64; 3],
) -> R {
    query_start(m, class == 35, buf, needed)?;
    if size as u32 != 0 {
        m.cpu.probe_write(buf, (size as u32 as usize).min(1 << 20))?
    }
    let cores = m.cpu.profile.cores;
    let up = m.now() / 100;
    let far = if class == 62 { w.proc(m).far } else { 0x7fff_ffff_0000 };
    if input.is_none() && matches!(class, 107 | 210 | 211 | 231) {
        return Err(Out::St(st::INVALID_INFO_CLASS));
    }
    if class == 88 {
        return image_name(w, m, buf, size as u32, needed);
    }
    let b = match class {
        0 | 62 | 114 => Bytes::new()
            .u32(0)
            .u32(156_250)
            .u32(4096)
            .u32(pages(m) as u32)
            .u32(1)
            .u32(pages(m) as u32 + 0x3_8000)
            .u32(0x1_0000)
            .to(0x20)
            .u64(0x1_0000)
            .u64(far - 1)
            .u64((1 << cores) - 1)
            .u8(cores as u8)
            .to(0x40),
        1 | 63 => {
            let kind = if class == 1 { 9 } else { 0 };
            let has = 0xb11b_bdff | (m.cpu.profile.avx as u32) << 23;
            let (family, model, step) = m.cpu.profile.model().numbers();
            Bytes::new().u16(kind).u16(family as u16).u16((model << 8 | step) as u16).u16(cores as u16).u32(has)
        }
        2 => performance(m),
        7 => Bytes::new().u32(1).to(0x18),
        9 => Bytes::new().u32(0),
        24 => Bytes::new().u32(0).u32(4).u32(3).u32(20).u32(20),
        28 if size as u32 == 24 => Bytes::new().u64(10_000_000).u64(10_000_000).u8(0).to(24),
        28 => Bytes::new().u32(156_250).u32(156_250).u8(0).to(12),
        // SystemSupportedProcessorArchitectures: the machine, then bits for kernel, user, native,
        // this process and WoW64
        181 | 230 => {
            let Some(h) = input.as_deref().and_then(|b| b.get(..8)) else { return Ok(st::INVALID_PARAMETER) };
            let h = u64::from_le_bytes(h.try_into().unwrap());
            let mine = if h == 0 { None } else { Some(procinfo::bits_of(w, m, h)?) };
            let bit = |wow| (mine == Some(wow)) as u16 * 8;
            Bytes::new().u16(0x8664).u16(7 | bit(false)).u16(0x14c).u16(0x12 | bit(true)).u32(0)
        }
        3 => {
            let now = filetime(m.unix());
            Bytes::new().u64(now - up).u64(now).u64(0).u32(1).u32(0).u64(0).u64(0)
        }
        5 | 57 | 252 => {
            let mut b = processes(w, m, buf, class == 57);
            if class == 252 {
                b = names_only(&b, buf)
            }
            if (size as u32 as usize) < b.0.len() {
                if needed != 0 {
                    m.cpu.write_u32(needed, b.0.len() as u32 + 0x800)?;
                }
                return Err(Out::St(st::INFO_LENGTH_MISMATCH));
            }
            b
        }
        // SystemPageFileInformation: size, in use and peak, in pages
        18 | 144 => {
            let (name, more) = (to_wide("\\??\\C:\\pagefile.sys\0"), if class == 144 { 8 } else { 0 });
            let b = Bytes::new()
                .u32(0)
                .u32(SWAP)
                .u32(30_211)
                .u32(41_870)
                .u16(name.len() as u16 - 2)
                .u16(name.len() as u16)
                .u32(0)
                .u64(buf.wrapping_add(32 + more));
            if class == 144 { b.u32(SWAP).u32(SWAP * 3) } else { b }.raw(&name)
        }
        // SystemProcessorPerformanceInformation: kernel time includes idle time
        8 => (0..cores as u64).fold(Bytes::new(), |b, i| {
            let idle = up / 100 * (91 + i);
            b.u64(idle)
                .u64(idle + up / 100 * 3)
                .u64(up / 100 * 4)
                .u64(up / 2000)
                .u64(up / 3000)
                .u32((up / 6000) as u32)
                .u32(0)
        }),
        66 if w.ke.is_some() => {
            let open = Windows::in_kernel(m);
            let l: Vec<(u64, u64, u32, bool)> =
                w.ke().pool.pieces.iter().filter(|p| p.1.big).map(|(at, p)| (*at, p.size, p.tag, p.paged)).collect();
            l.iter().fold(Bytes::new().u32(l.len() as u32).u32(0), |b, (at, size, tag, paged)| {
                b.u64(if open { at | !paged as u64 } else { 0 }).u64(*size).u32(*tag).u32(0)
            })
        }
        11 if w.ke.is_some() => {
            let open = Windows::in_kernel(m);
            let l: Vec<(String, u64, u32)> = w
                .ke()
                .images
                .iter()
                .map(|i| (i.path.to_string(), if open { i.base } else { 0 }, i.size as u32))
                .collect();
            modules(l.iter().map(|x| (&x.0[..], x.1, x.2)))
        }
        // SystemModuleInformationEx: offset of the next entry, the entry, then checksum, timestamp
        // and preferred base
        77 if w.ke.is_some() => {
            let open = Windows::in_kernel(m);
            let l: Vec<(String, u64, u32)> =
                w.ke().images.iter().map(|i| (i.path.to_string(), i.base, i.size as u32)).collect();
            let one = modules(l.iter().map(|x| (&x.0[..], if open { x.1 } else { 0 }, x.2))).0;
            longer(&one, |i| {
                let mut head = [0; 0x400];
                m.cpu.peek(l[i].1, &mut head);
                let n = |at: usize| head.get(at..at + 4).map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()));
                let pe = n(0x3c) as usize;
                [n(pe + 0x58), n(pe + 8), n(pe + 0x30), n(pe + 0x34)]
            })
        }
        11 => modules(LIST.iter().map(|x| (x.0, 0, x.1))),
        77 => longer(&modules(LIST.iter().map(|x| (x.0, 0, x.1))).0, |_| [0; 4]),
        // SystemBootEntropyInformation, for drivers only
        117 if w.ke.is_some() && Windows::in_kernel(m) => {
            let mut b = Bytes::new().u32(10).u32(0);
            for i in 0..10u32 {
                let good = matches!(i, 0 | 2 | 3 | 4 | 6);
                b = b
                    .u32(i + 1)
                    .u32(0)
                    .u64(0)
                    .u32(if good { 4 } else { 2 })
                    .u32(if good { 0 } else { st::NOT_FOUND })
                    .u64(if good { 31_000 + m.cpu.random() % 9000 } else { 0 })
                    .u32(if good { 64 } else { 0 });
                let kept = if i == 0 {
                    w.reg
                        .find(r"\Registry\Machine\SYSTEM\RNG")
                        .and_then(|k| w.reg.value(k, "Seed"))
                        .map(|v| v.data.to_vec())
                } else {
                    None
                };
                b = match kept.filter(|k| k.len() == 76) {
                    Some(k) => b.raw(&k[12..]),
                    None => (0..8).fold(b, |b, _| b.u64(if good { m.cpu.random() } else { 0 })),
                }
                .u32(0)
            }
            (0..6).fold(b, |b, _| b.u64(m.cpu.random()))
        }
        // SystemPhysicalMemoryInformation: total bytes, lowest and highest address
        184 if w.ke.is_some() && Windows::in_kernel(m) => {
            Bytes::new().u64(pages(m) * 4096).u64(0x1000).u64((pages(m) + 0x8_0000) << 12 | 0xfff)
        }
        // SystemPoolZeroingInformation, queried by ExInitializeDriverRuntime in wdm.h
        227 if w.ke.is_some() && Windows::in_kernel(m) => Bytes::new().u8(1),
        16 | 64 => handles(w, m, class == 64),
        21 | 81 | 119 | 120 => Bytes::new()
            .u64(210 << 20)
            .u64(388 << 20)
            .u32(512_000)
            .u32(0)
            .u64(0x100)
            .u64(1 << 40)
            .u64(210 << 8)
            .u64(388 << 8)
            .u64(0),
        23 => (0..cores)
            .fold(Bytes::new(), |b, i| b.u32(912_331 + i * 7131).u32(81_200).u32(8).u32(156_250).u32(0).u32(0)),
        33 => Bytes::new().u32(1821).u32(1804).u32(0).u32(0),
        35 => Bytes::new().u8(0).u8(1),
        36 => Bytes::new().u32((up / 4000) as u32).to(0x30),
        37 => Bytes::new().u32(u32::MAX / 2).u32(94_371_840).u64(0x40_0000),
        44 => time_zone(),
        98 | 99 => {
            let t = to_wide(if class == 98 { r"\Device\HarddiskVolume1" } else { r"\Device\Harddisk0\DR0" });
            Bytes::new().u16(t.len() as u16).u16(t.len() as u16 + 2).u32(0).u64(buf.wrapping_add(16)).raw(&t).u16(0)
        }
        // SYSTEM_HYPERVISOR_QUERY_INFORMATION: none is present, in agreement with CPUID
        91 if size as u32 == 16 => Bytes::new().u64(0).u64(0),
        91 => return Err(Out::St(0xc000_00f0)),
        101 if size as u32 >= 8 => Bytes::new().u32(m.cpu.read_u32(buf)?).u16(0).u16(0),
        102 => time_zone().to(0xac).raw(&to_wide("GMT Standard Time")).to(0x1ac).u8(0).to(0x1b0),
        45 => Bytes::new(),
        51 => Bytes::new().to(if (size as u32) < 144 { 144 } else { 0 }),
        // SystemNumaProcessorMap: highest node and the processor mask of each, as far as the buffer
        // allows
        55 if size as u32 >= 24 => Bytes::new().u64(0).u64((1 << cores) - 1).u64(0),
        60 if size as u32 >= 16 => Bytes::new().u64(0).u64(free(m) * 4096),
        55 | 60 => Bytes::new().u32(0),
        50 => Bytes::new().u64(0xffff_8000_0000_0000),
        73 => processors(&m.cpu.profile),
        76 => firmware::tables(m, buf, size, needed)?,
        // SystemBootEnvironmentInformation: boot identifier, firmware type (UEFI) and flags
        90 => {
            let b = Bytes::new().raw(&boot(&m.sys.world.me)).u32(2).u32(0).u64(0);
            if (20..32).contains(&(size as u32)) {
                Bytes(b.0[..20].to_vec())
            } else {
                b
            }
        }
        103 => match m.cpu.read_u32(buf) {
            // 2: test mode
            Ok(8) if size as u32 == 8 => Bytes::new().u32(8).u32(0x2001 | (w.test_mode() as u32) << 1),
            _ => {
                if needed != 0 {
                    m.cpu.write_u32(needed, 8)?
                }
                return Err(Out::St(st::INFO_LENGTH_MISMATCH));
            }
        },
        105 => Bytes::new().raw(m.cpu.profile.model().brand.as_bytes()).to(0x31),
        107 => {
            let kind = match input.as_ref().map(|i| i.get(..4)) {
                Some(Some(b)) => u32::from_le_bytes(b.try_into().unwrap()),
                Some(None) => return Err(Out::St(st::INVALID_PARAMETER)),
                None => 0xffff,
            };
            if kind > 7 && kind != 0xffff {
                return Err(Out::St(st::UNSUCCESSFUL));
            }
            groups(&m.cpu.profile, kind, (1 << cores) - 1)
        }
        231 => {
            let (kind, group, number) = match input.as_deref() {
                Some(&[a, b, c, d, g, h, n, _]) => {
                    (u32::from_le_bytes([a, b, c, d]), u16::from_le_bytes([g, h]), n as u32)
                }
                _ => return Err(Out::St(st::INVALID_PARAMETER)),
            };
            if group != 0 || number >= cores {
                return Err(Out::St(st::INVALID_PARAMETER));
            }
            if kind > 7 {
                return Err(Out::St(st::UNSUCCESSFUL));
            }
            groups(&m.cpu.profile, kind, 1 << number)
        }
        83 | 108 => {
            let (rate, more) = if class == 83 { (270, 40_000) } else { (291, 41_000) };
            let p = &m.cpu.profile;
            (0..cores as u64).fold(Bytes::new(), |b, i| b.u64(p.cycles(up * rate + i * more)))
        }
        // SystemBasicPerformanceInformation, in pages
        123 => {
            let [now, most] = promised(m);
            Bytes::new().u64(free(m)).u64(now).u64(pages(m) + SWAP as u64).u64(most)
        }
        143 => Bytes::new().raw(&rpc::uuid("77fa9abd-0359-4d32-bd60-28f4e78f784b")).u32(1).u32(0),
        145 => Bytes::new().u8(1).u8(1),
        163 => Bytes::new().u8(0),
        149 => Bytes::new().u8(0).u8(0).u8(0),
        164 => Bytes::new().u32(0x4000_4001).u32(0).u32(0).u32(0xa_73ab).to(0x20),
        // SystemMemoryUsageInformation, in bytes
        182 => {
            let all = pages(m) * 4096;
            let mb = |n: u64| (n << 20) / PAGES * pages(m);
            Bytes::new()
                .u64(all)
                .u64(mb(9731))
                .u64(mb(9402))
                .u64(mb(7104))
                .u64(mb(812))
                .u64(all + mb(2432))
                .u64(mb(8213))
        }
        189 => Bytes::new(),
        165 => Bytes::new().u8(0).to(16),
        175 => (0..cores).fold(Bytes::new(), |b, i| {
            let core = i - i % m.cpu.profile.threads();
            b.u32(0x20).u32(0).u32(0x100 + i).u16(0).u8(i as u8).u8(core as u8).to(0x20 * (i as usize + 1))
        }),
        // SystemFlushInformation: clflush, clflushopt and clwb, with 64-byte lines
        192 => Bytes::new().u32(7).u32(64).u64(0).u64(0).u64(0),
        197 => Bytes::new().u64(load::HYPER),
        // SystemSpeculationControlInformation of a fully patched system
        201 if (4..8).contains(&(size as u32)) => {
            Bytes::new().raw(&0x25_0381_19fdu64.to_le_bytes()[..size as usize & 7])
        }
        201 => Bytes::new().u32(0x0381_19fd).u32(0x25),
        206 => Bytes::new().u64(1),
        210 => Bytes::new().u64(1).u64(0),
        211 => Bytes::new().to(0x50),
        221 => Bytes::new().u32(3 * (pretend_core::model::cpuid(&m.cpu, 7, 0)[2] >> 7 & 1)),
        250 => Bytes::new().u64(0).u64(0),
        253 => {
            let (all, mut at, mut sum) = (processes(w, m, 0, false).0, 0, [0u32; 3]);
            let word = |at: usize| u32::from_le_bytes(all[at..at + 4].try_into().unwrap());
            loop {
                (sum[0], sum[1], sum[2]) = (sum[0] + 1, sum[1] + word(at + 4), sum[2] + word(at + 0x60));
                match word(at) {
                    0 => break,
                    n => at += n as usize,
                }
            }
            if size as u32 >= 12 {
                for (i, s) in sum.iter_mut().enumerate() {
                    *s = s.wrapping_add(m.cpu.read_u32(buf + i as u64 * 4)?)
                }
            }
            sum.iter().fold(Bytes::new(), |b, s| b.u32(*s))
        }
        c if gap(SYSTEM_GAPS, c) => return Err(Out::St(st::INVALID_INFO_CLASS)),
        c if REFUSED.iter().any(|r| r.0 == c) => {
            let r = REFUSED.iter().find(|r| r.0 == c).unwrap();
            if let (Some(n), true) = (r.2, needed != 0) {
                m.cpu.write_u32(needed, n)?
            }
            return Err(Out::St(r.1));
        }
        4 | 10 | 25 | 29 | 96 => return Err(Out::St(st::NOT_IMPLEMENTED)),
        133 | 150 | 214 => return Err(Out::St(st::PRIVILEGE_NOT_HELD)),
        173 => return Err(Out::St(st::ACCESS_DENIED)),
        134 if size as u32 != 32 => {
            if needed != 0 {
                m.cpu.write_u32(needed, 32)?
            }
            return Err(Out::St(st::INFO_LENGTH_MISMATCH));
        }
        134 => {
            w.partial(m, "queries about the system license are rejected");
            return Err(Out::St(st::NOT_SUPPORTED));
        }
        58 => Bytes::new().u32(64),
        118 if size as u32 == 0 => {
            if needed != 0 {
                m.cpu.write_u32(needed, 272)?
            }
            return Err(Out::St(st::INFO_LENGTH_MISMATCH));
        }
        118 => Bytes::new(),
        185 => return Err(Out::St(st::INVALID_PARAMETER)),
        42 => (0..cores).fold(Bytes::new(), |b, i| {
            b.u64(up).u64(up / 2).u64(up / 3).u32(8_800 + i * 210).u32(6_100).u32(0).to((i as usize + 1) * 48)
        }),
        61 => {
            (0..cores as usize).fold(Bytes::new(), |b, i| b.u32(100).u32(0x500_0000).u32(100).u32(1).to((i + 1) * 80))
        }
        80 => [
            4_310,
            free(m) / 2,
            21_300,
            109,
            0,
            5_100,
            6_300,
            38_000,
            9_400,
            71_000,
            260_000,
            31_000,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ]
        .iter()
        .fold(Bytes::new(), |b, n| b.u64(*n)),
        116 => [675_250, 700_112, 13_009, 1_201, 42_277, 51_101, 527, 2, 2_073, 120_410]
            .iter()
            .fold(Bytes::new(), |b, n| b.u32(*n)),
        126 if size as u32 != 32 => {
            if needed != 0 {
                m.cpu.write_u32(needed, 32)?
            }
            return Err(Out::St(st::INFO_LENGTH_MISMATCH));
        }
        126 => Bytes::new()
            .u64(0)
            .u32(user::WIDTH as u32)
            .u32(user::HEIGHT as u32)
            .u32(user::WIDTH as u32)
            .u32(0)
            .u32(4)
            .u32(0),
        101 if size as u32 >= 8 && m.cpu.read_u32(buf)? != 0 => return Err(Out::St(st::NOT_FOUND)),
        101 => Bytes::new().u64(0),
        122 | 124 => {
            let (least, fits) = if class == 122 { (8, size as u32 == 8) } else { (12, size as u32 >= 4) };
            if needed != 0 {
                m.cpu.write_u32(needed, least)?
            }
            return Err(Out::St(if fits { st::NOT_SUPPORTED } else { st::INFO_LENGTH_MISMATCH }));
        }
        174 if (size as u32) < 4 => return Err(Out::St(st::BUFFER_TOO_SMALL)),
        174 => Bytes::new().u32(0),
        c => {
            return plain::system(m, class, [buf, size, needed])
                .unwrap_or_else(|| unknown(format!("unsupported system information class {c}")))
        }
    };
    if input.is_none() && class == 175 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let head = match class {
        16 | 18 => 0x20,
        64 => 0x38,
        144 => 0x28,
        _ => 0,
    };
    if (size as u32) < head {
        if needed != 0 {
            m.cpu.write_u32(needed, head)?
        }
        return Err(Out::St(st::INFO_LENGTH_MISMATCH));
    }
    if matches!(class, 98 | 99) && (size as usize) < b.0.len() || matches!(class, 83 | 108) && size < 8 {
        if needed != 0 {
            m.cpu.write_u32(needed, b.0.len() as u32)?
        }
        return Err(Out::St(st::BUFFER_TOO_SMALL));
    }
    if class == 11 && (8..b.0.len()).contains(&(size as u32 as usize)) {
        let n = size as u32 as usize;
        m.cpu.write(buf, &b.0[..n - (n - 8) % 0x128])?;
    }
    if let (16 | 64, true) = (class, (size as u32 as usize) < b.0.len()) {
        let (head, one) = if class == 16 { (8, 24) } else { (16, 40) };
        let n = size as u32 as usize;
        m.cpu.write(buf, &b.0[..n - (n - head) % one])?;
    }
    if class == 3 && size as u32 <= 0x30 || class == 2 && size as u32 >= 0x138 {
        return give(m, buf, size, needed, &b.0[..b.0.len().min(size as u32 as usize)]);
    }
    if class == 8 && size as u32 >= 0x30 && size as u32 % 0x30 == 0 {
        let n = b.0.len().min(size as u32 as usize);
        return give(m, buf, size, needed, &b.0[..n]);
    }
    answer(m, Of::System, class, [buf, size, needed], &b.0)
}

fn image_name(w: &Windows, m: &mut Machine, buf: u64, size: u32, needed: u64) -> R {
    let short = |m: &mut Machine, s: u32| {
        if needed != 0 {
            m.cpu.write_u32(needed, 24)?
        }
        Err(Out::St(s))
    };
    if size != 24 {
        return short(m, st::INFO_LENGTH_MISMATCH);
    }
    let (pid, lens, to) = (m.cpu.read_u64(buf)? as u32, m.cpu.read_u32(buf + 8)?, m.cpu.read_u64(buf + 16)?);
    if lens as u16 != 0 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let name = match (w.procs.get(&pid), w.around.get(pid)) {
        (Some(p), _) => p.path.to_string(),
        (_, Some(o)) => Some(o)
            .filter(|o| o.name.ends_with(".exe"))
            .map_or(String::new(), |o| format!("{}{}", root::VOLUME, o.place(m))),
        _ => return Err(Out::St(st::INVALID_CID)),
    };
    let text = wide0(&name);
    let n = if name.is_empty() { 0 } else { text.len() as u32 };
    if n > lens >> 16 {
        m.cpu.write_u32(buf + 8, n << 16)?;
        return short(m, st::INFO_LENGTH_MISMATCH);
    }
    if n > 0 {
        m.cpu.write(to, &text)?
    }
    m.cpu.write_u32(buf + 8, n.saturating_sub(2) | n << 16)?;
    if needed != 0 {
        m.cpu.write_u32(needed, 24)?
    }
    Ok(st::SUCCESS)
}

pub const SWAP: u32 = 1_245_184;
fn performance(m: &Machine) -> Bytes {
    let up = m.now() / 100;
    let [now, most] = promised(m);
    let mut b = Bytes::new().to(0x178);
    b.put64(0, up * 3);
    b.put64(0x8, 4_312_770_048);
    b.put64(0x10, 2_120_448_000);
    b.put64(0x18, 88_120_331);
    for (at, v) in [
        (0x20, 131_204),
        (0x24, 78_311),
        (0x28, 902_115),
        (0x2c, free(m) as u32),
        (0x30, now as u32),
        (0x34, pages(m) as u32 + SWAP),
        (0x38, most as u32),
        (0x3c, (up / 900) as u32),
        (0x40, (up / 9000) as u32),
        (0x44, 0),
        (0x48, (up / 2600) as u32),
        (0x4c, 0),
        (0x50, (up / 1700) as u32),
        (0x54, 191_404),
        (0x74, 130_422),
        (0x78, 82_151),
    ] {
        b.put32(at, v)
    }
    b
}

fn time_zone() -> Bytes {
    let b = Bytes::new().u32(0).raw(&to_wide("@tzres.dll,-262")).to(0x44).u16(0).u16(10).u16(5).u16(2).to(0x54).u32(0);
    b.raw(&to_wide("@tzres.dll,-261")).to(0x98).u16(0).u16(3).u16(5).u16(1).to(0xa8).u32(-60i32 as u32)
}

pub fn times(m: &Machine, pid: u32, all: u64) -> [u64; 2] {
    let up = m.now() / 100;
    let part = up / 40_000 * all;
    [(part + pid as u64 * 11) / 3 / 156_250 * 156_250, part / 156_250 * 156_250]
}

fn processes(w: &Windows, m: &Machine, at: u64, long: bool) -> Bytes {
    let one = if long { 0x88 } else { 0x50 };
    let mut out = Bytes::new();
    let mut last = 0;
    let mut add = |pid: u32,
                   parent: u32,
                   name: &str,
                   born: u64,
                   session: u32,
                   handles: u32,
                   mem: u64,
                   prio: u32,
                   threads: Vec<(u32, u64, u32, u64)>,
                   ran: Option<u64>| {
        last = out.0.len();
        let base = at.wrapping_add(last as u64);
        let [kernel, user] = ran.map_or_else(
            || times(m, pid, threads.len() as u64),
            |t| [t / 900 / 156_250 * 156_250, t / 100 / 156_250 * 156_250],
        );
        let text = to_wide(name);
        let head = 0x100 + threads.len() * one;
        let mut b = Bytes::new().to(0x100);
        b.put32(4, threads.len() as u32);
        b.put64(8, mem * 6 / 10);
        b.put32(0x14, threads.len() as u32 + 3);
        b.put64(0x18, m.cpu.profile.cycles((kernel + user) * 320));
        b.put64(0x20, born);
        b.put64(0x28, user);
        b.put64(0x30, kernel);
        if !text.is_empty() {
            b.put32(0x38, text.len() as u32 | (text.len() as u32 + 2) << 16);
            b.put64(0x40, base.wrapping_add(head as u64));
        }
        b.put32(0x48, prio);
        b.put64(0x50, pid as u64);
        b.put64(0x58, parent as u64);
        b.put32(0x60, handles);
        b.put32(0x64, session);
        for (i, v) in [
            mem * 40 + (2 << 40),
            mem * 38 + (2 << 40),
            mem / 2048,
            mem * 12 / 10,
            mem,
            180_000,
            170_000,
            24_000,
            21_000,
            mem * 7 / 10,
            mem * 8 / 10,
            mem * 7 / 10,
        ]
        .iter()
        .enumerate()
        {
            b.put64(0x70 + i * 8, *v)
        }
        for (tid, start, state, teb) in &threads {
            let from = b.0.len();
            b = b.u64(kernel / 7).u64(user / 7).u64(born).u32(0).u32(0).u64(*start).u64(pid as u64).u64(*tid as u64);
            b = b
                .u32(prio)
                .u32(prio)
                .u32(41 + tid % 911)
                .u32(if *state == 0 { 2 } else { 5 })
                .u32(if *state == 0 { 0 } else { *state })
                .u32(0);
            if long {
                b = b.u64(0).u64(0).u64(*start).u64(*teb).u64(0).u64(0).u64(0)
            }
            debug_assert_eq!(b.0.len() - from, one);
        }
        b = b.raw(&text);
        if !text.is_empty() {
            b = b.u16(0)
        }
        let len = b.0.len().next_multiple_of(8);
        b = b.to(len);
        b.put32(0, len as u32);
        out.0.extend(b.0)
    };
    for x in w.around.list().iter().filter(|x| !w.procs.contains_key(&x.pid)) {
        let start = if !x.system {
            0x7ffb_c1d0_9c40
        } else {
            w.ke.as_ref().and_then(|_| w.symbol("ExpWorkerThread")).unwrap_or(0xffff_f806_2f40_11b0)
        };
        let threads = (0..x.threads)
            .map(|i| (if x.pid == 0 { 0 } else { x.pid + 8 + i * 12 }, start, 6 + 9 * (i % 2), 0))
            .collect();
        add(
            x.pid,
            x.parent,
            x.name,
            if x.pid == 0 { 0 } else { x.born(m) },
            x.session(),
            x.handles,
            (x.megabytes as u64) << 20,
            if x.pid == 0 { 0 } else { 8 },
            threads,
            None,
        )
    }
    for p in w.procs.values().filter(|p| p.exit.is_none()) {
        let threads = w.tasks.values().filter(|t| t.pid == p.pid && !t.ended);
        let threads = threads.map(|t| (t.tid, t.start, if t.wait.is_some() { 6 } else { 0 }, t.teb)).collect();
        add(
            p.pid,
            p.parent,
            &p.name,
            filetime(p.started),
            w.session(p.pid),
            p.handles.len() as u32,
            9 << 20,
            8,
            threads,
            Some(w.process_time(m, p.pid)),
        )
    }
    out.put32(last, 0);
    out
}

fn names_only(list: &Bytes, at: u64) -> Bytes {
    let num = |i: usize, n: usize| list.0[i..i + n].iter().rev().fold(0u64, |v, b| v << 8 | *b as u64);
    let (mut out, mut i) = (Bytes::new(), 0);
    loop {
        let (next, len) = (num(i, 4) as usize, num(i + 0x38, 2) as usize);
        let name = if len == 0 { 0 } else { num(i + 0x40, 8).wrapping_sub(at) as usize };
        let from = out.0.len();
        let room = if len == 0 { 0 } else { (len + 2).next_multiple_of(8) };
        let text = if len == 0 { 0 } else { at.wrapping_add(from as u64 + 0x30) };
        out = out
            .u32(if next == 0 { 0 } else { (0x30 + room) as u32 })
            .u32(0)
            .u64(num(i + 0x50, 8))
            .u64(num(i + 0x58, 8));
        out = out
            .u64(num(i + 0x50, 8) / 4)
            .u16(len as u16)
            .u16(room as u16)
            .u32(0)
            .u64(text)
            .raw(&list.0[name..name + len])
            .to(from + 0x30 + room);
        if next == 0 {
            return out;
        }
        i += next
    }
}

const LIST: &[(&str, u32)] = &[
    (r"\SystemRoot\system32\ntoskrnl.exe", 0x114_f000),
    (r"\SystemRoot\system32\hal.dll", 0x6000),
    (r"\SystemRoot\system32\kd.dll", 0xb000),
    (r"\SystemRoot\system32\mcupdate_GenuineIntel.dll", 0x34_c000),
    (r"\SystemRoot\System32\drivers\CLFS.SYS", 0x7_d000),
    (r"\SystemRoot\System32\drivers\tm.sys", 0x2_8000),
    (r"\SystemRoot\system32\PSHED.dll", 0x1_b000),
    (r"\SystemRoot\System32\drivers\FLTMGR.SYS", 0x8_4000),
    (r"\SystemRoot\System32\drivers\ksecdd.sys", 0x2_a000),
    (r"\SystemRoot\system32\CI.dll", 0x12_5000),
    (r"\SystemRoot\System32\drivers\cng.sys", 0xd_1000),
    (r"\SystemRoot\System32\drivers\Wdf01000.sys", 0xd_b000),
    (r"\SystemRoot\System32\drivers\ACPI.sys", 0xd_9000),
    (r"\SystemRoot\System32\drivers\pci.sys", 0x9_1000),
    (r"\SystemRoot\System32\drivers\volmgr.sys", 0x1_c000),
    (r"\SystemRoot\System32\drivers\stornvme.sys", 0x3_c000),
    (r"\SystemRoot\System32\drivers\storport.sys", 0xd_e000),
    (r"\SystemRoot\System32\Drivers\Ntfs.sys", 0x33_9000),
    (r"\SystemRoot\System32\drivers\ndis.sys", 0x18_c000),
    (r"\SystemRoot\System32\drivers\tcpip.sys", 0x32_a000),
    (r"\SystemRoot\system32\drivers\afd.sys", 0xb_4000),
    (r"\SystemRoot\System32\win32k.sys", 0x9_c000),
    (r"\SystemRoot\System32\win32kbase.sys", 0x3f_1000),
    (r"\SystemRoot\System32\win32kfull.sys", 0x3e_9000),
    (r"\SystemRoot\System32\drivers\dxgkrnl.sys", 0x51_3000),
    (r"\SystemRoot\system32\drivers\HTTP.sys", 0x1b_1000),
];

fn modules<'a>(list: impl ExactSizeIterator<Item = (&'a str, u64, u32)>) -> Bytes {
    let mut b = Bytes::new().u32(list.len() as u32).u32(0);
    for (i, (path, base, size)) in list.enumerate() {
        let path = &path.as_bytes()[..path.len().min(255)];
        let from = b.0.len();
        b = b
            .u64(0)
            .u64(0)
            .u64(base)
            .u32(size)
            .u32(0x0880_4000)
            .u16(i as u16)
            .u16(i as u16)
            .u16(1)
            .u16(path.iter().rposition(|c| *c == b'\\').map_or(0, |i| i as u16 + 1));
        b = b.raw(path).to(from + 0x128)
    }
    b
}

fn longer(list: &[u8], file: impl Fn(usize) -> [u32; 4]) -> Bytes {
    let b = list[8..]
        .chunks(0x128)
        .enumerate()
        .fold(Bytes::new(), |b, (i, x)| file(i).iter().fold(b.u64(0x140).raw(x), |b, n| b.u32(*n)));
    b.u16(0)
}

fn handles(w: &mut Windows, m: &mut Machine, long: bool) -> Bytes {
    let list: Vec<(u32, u32, Handle)> =
        w.procs.values().flat_map(|p| p.handles.iter().map(|(n, h)| (p.pid, *n, *h))).collect();
    let open = w.ke.is_some() && Windows::in_kernel(m);
    let mut b =
        if long { Bytes::new().u64(list.len() as u64).u64(0) } else { Bytes::new().u32(list.len() as u32).u32(0) };
    for (pid, n, h) in &list {
        let kind = w.ob(h.obj).map_or(0, |o| kinds::index(o.type_name()));
        let at = if open { w.show_object(m, h.obj).unwrap_or(0) } else { 0 };
        let flags = h.inherit as u32 * 2 | h.protect as u32;
        b = if long {
            b.u64(at).u64(*pid as u64).u64(*n as u64).u32(h.access).u16(0).u16(kind as u16).u32(flags).u32(0)
        } else {
            b.u16(*pid as u16).u16(0).u8(kind as u8).u8(flags as u8).u16(*n as u16).u64(at).u32(h.access).u32(0)
        }
    }
    b
}

fn cores_of(p: &Profile) -> impl Iterator<Item = u64> {
    let (n, all) = (p.threads(), (1u64 << p.cores) - 1);
    (0..p.cores).step_by(n as usize).map(move |i| ((1 << n) - 1) << i & all)
}

fn caches(p: &Profile) -> impl Iterator<Item = (u64, Vec<(&'static Cache, u32, u32)>)> + '_ {
    let all = (1u64 << p.cores) - 1;
    let of = |last: bool| {
        p.model()
            .caches()
            .iter()
            .filter(move |c| (c.level == 3) == last)
            .map(|c| (c, c.size() << 10, (3 - c.kind) % 3))
            .collect::<Vec<_>>()
    };
    cores_of(p).map(move |c| (c, of(false))).chain([(all, of(true))])
}

fn processors(p: &Profile) -> Bytes {
    let all = (1u64 << p.cores) - 1;
    let mut b = Bytes::new().u64(all).u32(3).u32(0).u32(0).pad(32);
    for (mask, list) in caches(p) {
        if list.first().is_some_and(|c| c.0.level == 1) {
            b = b.u64(mask).u32(0).u32(0).u8((p.threads() > 1) as u8).pad(32);
        }
        for (c, size, kind) in list {
            b = b.u64(mask).u32(2).u32(0).u8(c.level as u8).u8(c.ways as u8).u16(64).u32(size).u32(kind).u32(0)
        }
    }
    b.u64(all).u32(1).u32(0).u32(0).pad(32)
}

fn groups(p: &Profile, kind: u32, of: u64) -> Bytes {
    let all = (1u64 << p.cores) - 1;
    let want = |k: u32| kind == k || kind == 0xffff;
    let entry = |k: u32, size: u32| Bytes::new().u32(k).u32(size);
    let some = |k: u32, flags: u8, mask: u64| entry(k, 0x30).u8(flags).to(0x1e).u16(1).u64(mask).to(0x30);
    let mut list = vec![];
    if want(3) {
        list.push(some(3, 0, all))
    }
    for (mask, l) in caches(p).filter(|c| c.0 & of != 0) {
        let core = l.first().is_some_and(|c| c.0.level == 1);
        if core && want(0) {
            list.push(some(0, (p.threads() > 1) as u8, mask))
        }
        if core && want(7) {
            list.push(some(7, 0, mask))
        }
        if want(2) {
            list.extend(l.iter().map(|(c, size, kind)| {
                entry(2, 0x38)
                    .u8(c.level as u8)
                    .u8(c.ways as u8)
                    .u16(64)
                    .u32(*size)
                    .u32(*kind)
                    .to(0x26)
                    .u16(1)
                    .u64(mask)
                    .to(0x38)
            }))
        }
    }
    match kind {
        5 => list.push(some(5, 0, all)),
        1 | 6 | 0xffff => list.push(some(1, 0, all)),
        _ => {}
    }
    if want(4) {
        list.push(entry(4, 0x50).u16(1).u16(1).to(0x20).u8(p.cores as u8).u8(p.cores as u8).to(0x48).u64(all))
    }
    list.iter().fold(Bytes::new(), |b, e| b.raw(&e.0))
}

fn set_system(_: &mut Windows, m: &mut Machine, a: &A) -> R {
    m.cpu.read_vec(a[1], (a[2] as usize).min(4096))?;
    match a[0] as u32 {
        177 => Ok(st::SUCCESS),
        9 | 21 | 26 | 27 | 28 | 37 | 38 | 44 | 47 | 80 | 81 | 102 => Err(Out::St(st::PRIVILEGE_NOT_HELD)),
        c => unknown(format!("setting system information class {c} is not supported")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::Os;
    use crate::world::World;
    use pretend_core::mem::{Mem, R, W};

    #[test]
    fn every_machine_has_its_own_process_numbers() {
        let of = |seed| Around::of(&Owner::new(true, seed, None));
        let numbers = |a: &Around| a.list().iter().map(|o| o.pid).collect::<Vec<_>>();
        let usual = of(1);
        let listed: Vec<u32> = OTHERS.iter().map(|o| o.pid).collect();
        assert_eq!((numbers(&usual), usual.next), (listed, 0x1a34));
        for seed in 2..200 {
            let a = of(seed);
            let all = numbers(&a);
            assert_eq!((&all, a.next), (&numbers(&of(seed)), of(seed).next));
            assert!(all[..2] == [0, SYSTEM] && all.windows(2).all(|n| n[0] < n[1]) && all.iter().all(|n| n % 4 == 0));
            for (o, usual) in a.list().iter().zip(OTHERS) {
                assert_eq!((o.name, o.threads, o.system), (usual.name, usual.threads, usual.system));
                assert_eq!((o.pid, a.number(usual.pid)), (a.number(usual.pid), o.pid));
                assert!(o.parent <= o.pid && a.next >= o.pid + 8 + o.threads * 12);
                let up = OTHERS.iter().any(|x| x.pid == usual.parent);
                assert_eq!(all.contains(&o.parent), up, "{} {}", o.name, o.parent);
                assert!(!up || o.parent == a.number(usual.parent));
                assert_eq!((o.handles == 0, o.megabytes == 0), (usual.handles == 0, usual.megabytes == 0))
            }
            let other = numbers(&of(seed + 1));
            assert!(all[3..].iter().zip(&other[3..]).filter(|(a, b)| a == b).count() < 5, "{seed}")
        }
    }

    #[test]
    fn listed_processes_are_named_by_the_numbers_of_the_machine() {
        for seed in [1, 7] {
            let w = Windows { around: Around::of(&Owner::new(true, seed, None)), ..Default::default() };
            let names = [0, SYSTEM, w.around.number(EXPLORER), 3].map(|pid| w.process_name(pid));
            assert_eq!(names, ["Idle", "System", "explorer.exe", ""])
        }
    }

    #[test]
    fn programs_never_get_the_number_of_a_listed_process() {
        for seed in 1..50 {
            let around = Around::of(&Owner::new(true, seed, None));
            let mut w = Windows { next_id: around.next, around, ..Default::default() };
            for _ in 0..2000 {
                let id = w.new_id();
                assert!(w.around.get(id).is_none(), "{seed} {id}")
            }
        }
    }

    #[test]
    fn the_length_is_also_known_for_a_buffer_at_the_end_of_memory() {
        let mut w = Windows::default();
        let mut m = Machine::new(Mem::new(), Os::Bare, World::new(true));
        for class in [5, 18, 57, 144, 252] {
            let r = query_system(&mut w, &mut m, class, None, [!7, 0, 0]);
            assert!(matches!(r, Err(Out::St(st::INFO_LENGTH_MISMATCH))), "{class}")
        }
    }

    /// Cycles of the first listed process, of the first idle processor and of the second processor.
    #[test]
    fn cycle_times_have_the_speed_of_the_model() {
        const AT: u64 = 0x10_0000;
        let cycles = |model: &str, class: u32, size: u64, at: u64| {
            let (mut w, mut m) = (Windows::default(), Machine::new(Mem::new(), Os::Bare, World::new(true)));
            assert!(m.cpu.profile.set_model(model));
            m.cpu.profile.cores = 4;
            m.cpu.mem.map_zero(AT, 0x10_0000, R | W);
            assert!(query_system(&mut w, &mut m, class, None, [AT, size, 0]).is_ok(), "{class}");
            m.cpu.read_u64(AT + at).unwrap()
        };
        for (class, size, at) in [(5, 0x10_0000, 0x18), (83, 32, 0), (108, 32, 8)] {
            let [usual, slower] = ["alderlake", "epyc"].map(|model| cycles(model, class, size, at));
            assert!(usual != 0 && slower == usual * 2200 / 3000, "{class}: {usual} and {slower}")
        }
    }
}
