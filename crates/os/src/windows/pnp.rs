//! `\Device\DeviceApi`, through which cfgmgr32 and setupapi query the plug and play manager. Every
//! request starts with its size, which also identifies 32-bit callers.

use super::control::Control;
use super::devices::{self, Device, Interface};
use super::reg::{BINARY, DWORD, MULTI, SZ};
use super::*;
use crate::owner;

struct Ask {
    b: Vec<u8>,
    at: usize,
    wide: bool,
}

impl Ask {
    fn u32(&mut self) -> Result<u32, Out> {
        let v = self.b.get(self.at..self.at + 4).ok_or(Out::St(st::INVALID_PARAMETER))?;
        self.at += 4;
        Ok(u32::from_le_bytes(v.try_into().unwrap()))
    }

    fn ptr(&mut self) -> Result<u64, Out> {
        if !self.wide {
            return Ok(self.u32()? as u64);
        }
        self.at = self.at.next_multiple_of(8);
        Ok(self.u32()? as u64 | (self.u32()? as u64) << 32)
    }

    fn guid(&mut self) -> Result<[u8; 16], Out> {
        let v = self.b.get(self.at..self.at + 16).ok_or(Out::St(st::INVALID_PARAMETER))?;
        self.at += 16;
        Ok(v.try_into().unwrap())
    }

    fn text(&mut self, m: &mut Machine) -> Result<String, Out> {
        let (at, len) = (self.ptr()?, self.u32()?);
        if at == 0 || len == 0 {
            return Ok(String::new());
        }
        if len > 0x1_0000 {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        let t = from_wide(&m.cpu.read_vec(at, len as usize & !1)?);
        Ok(t.split('\0').next().unwrap().to_string())
    }
}

fn answer(m: &mut Machine, c: &Control, s: u32, kind: u32, data: &[u8]) -> Result<(u32, u64), Out> {
    let small = s == st::SUCCESS && c.out_len < 20 + data.len() as u64;
    let s = if small { st::BUFFER_TOO_SMALL } else { s };
    let b = Bytes::new().u32(20).u32(s).u32(data.len() as u32).u32(kind);
    c.give(m, &if small { b } else { b.raw(data) }.to(20 + if small { 0 } else { data.len() }).0)
}

fn texts<'a>(all: impl Iterator<Item = &'a str>) -> Vec<u8> {
    all.flat_map(wide0).chain([0, 0]).collect()
}

fn guid_text(b: &[u8]) -> String {
    format!("{{{}}}", owner::text(u128::from_be_bytes(owner::guid(u128::from_be_bytes(b.try_into().unwrap())))))
}

fn guid_of(t: &str) -> Option<[u8; 16]> {
    u128::from_str_radix(&t.trim_matches(['{', '}']).replace('-', ""), 16).ok().map(owner::guid)
}

struct All {
    list: Vec<Device>,
}

impl All {
    fn find(&self, id: &str) -> Option<usize> {
        self.list.iter().position(|x| x.id.eq_ignore_ascii_case(id))
    }

    fn below(&self, i: usize) -> impl Iterator<Item = usize> + '_ {
        (1..self.list.len()).filter(move |k| self.list[*k].up == i)
    }

    fn interface(&self, path: &str) -> Option<(usize, &Interface)> {
        let p = path.get(4..)?;
        self.list
            .iter()
            .enumerate()
            .find_map(|(i, x)| Some((i, x.interfaces.iter().find(|f| f.path.eq_ignore_ascii_case(p))?)))
    }
}

/// Type and data of a device property, numbered like `CM_DRP_*`.
fn property(w: &Windows, all: &All, i: usize, n: u32) -> Option<(u32, Vec<u8>)> {
    let x = &all.list[i];
    let text = |t: &str| Some((SZ, wide0(t)));
    let number = |v: u32| Some((DWORD, v.to_le_bytes().to_vec()));
    let kept = |name: &str| {
        let k = w.reg.find(&format!(r"{}\{}", devices::ENUM, x.id))?;
        w.reg.value(k, name).map(|v| (v.kind, v.data.to_vec()))
    };
    match n {
        1 => kept("DeviceDesc"),
        2 => kept("HardwareID"),
        3 => kept("CompatibleIDs"),
        5 => kept("Service"),
        8 if !x.class.is_empty() => text(&x.class),
        9 => kept("ClassGUID"),
        0xa => kept("Driver"),
        0xb => kept("ConfigFlags"),
        0xc => kept("Mfg"),
        0xd => kept("FriendlyName"),
        0xe => kept("LocationInformation"),
        0xf if i > 0 => text(&x.object),
        0x10 => kept("Capabilities"),
        0x11 if matches!(x.bus(), "HDAUDIO" | "HTREE") => number(0),
        0x12 => kept("UpperFilters"),
        0x13 => kept("LowerFilters"),
        0x14 => x.bus_kind().map(|b| (BINARY, b.0.to_vec())),
        0x15 => number(x.bus_kind()?.1),
        0x16 => number(match x.location.split_once(";(") {
            Some((_, at)) if x.bus() == "PCI" => at.split(',').next()?.parse().ok()?,
            _ => x.bus_kind().map(|_| 0)?,
        }),
        0x17 => text(x.bus()),
        0x18 => kept("Security"),
        0x1a => kept("DeviceType").or((x.class == "MEDIA").then(|| (DWORD, vec![0x1d, 0, 0, 0]))),
        0x1b => kept("Exclusive"),
        0x1c => kept("DeviceCharacteristics"),
        0x1d => kept("Address"),
        0x1e => kept("UINumberDescFormat"),
        0x1f => Some((BINARY, Bytes::new().u32(56).u32(1).u32(9).to(56).0)),
        0x20 | 0x21 => number(x.removal()),
        0x22 => kept("RemovalPolicy"),
        0x23 => number(0),
        0x24 if !x.paths.is_empty() => Some((MULTI, texts(x.paths.iter().map(|p| p.as_str())))),
        0x25 => kept("ContainerID"),
        _ => None,
    }
}

const TEXT: u32 = 0x12;
/// `DEVPROP_TYPE_STRING_INDIRECT`.
const NAMED: u32 = 0x19;
const TEXTS: u32 = 0x2012;
const GUID: u32 = 0xd;
const TIME: u32 = 0x10;
const YES: u32 = 0x11;

fn as_property((kind, data): (u32, Vec<u8>)) -> (u32, Vec<u8>) {
    let kind = match kind {
        MULTI => TEXTS,
        DWORD => 7,
        BINARY => 0x1003,
        _ if data.starts_with(&[b'@', 0]) => NAMED,
        _ => TEXT,
    };
    (kind, data)
}

fn device_property(w: &Windows, m: &Machine, all: &All, i: usize, family: u128, n: u32) -> Option<(u32, Vec<u8>)> {
    let x = &all.list[i];
    let text = |t: &str| Some((TEXT, wide0(t)));
    let yes = |v: bool| Some((YES, vec![if v { 0xff } else { 0 }]));
    let number = |v: u32| Some((7, v.to_le_bytes().to_vec()));
    let ids = |v: Vec<usize>| (!v.is_empty()).then(|| (TEXTS, texts(v.iter().map(|k| all.list[*k].id.as_str()))));
    let drv = |name: &str| {
        let k = w.reg.find(&format!(r"{}\{}", devices::CLASSES, x.driver)).filter(|_| !x.driver.is_empty())?;
        w.reg.value(k, name).map(|v| v.data.to_vec())
    };
    let drv_text = |name: &str| drv(name).map(|d| (TEXT, d));
    match (family, n) {
        (0xa45c254e_df1c_4efd_8020_67d146a850e0, 10 | 38) => {
            Some((GUID, guid_of(from_wide(&property(w, all, i, n - 1)?.1).trim_end_matches('\0'))?.to_vec()))
        }
        (0xa45c254e_df1c_4efd_8020_67d146a850e0, 21) => Some((GUID, property(w, all, i, 20)?.1)),
        (0xa45c254e_df1c_4efd_8020_67d146a850e0, 2..=38) => property(w, all, i, n - 1).map(as_property),
        (0xb725f130_47ef_101a_a5f1_02608c9eebac, 10) => {
            property(w, all, i, 0xd).or_else(|| property(w, all, i, 1)).map(as_property)
        }
        (0x78c34fc8_104a_4aca_9ea4_524d52996e57, 256) => text(&x.id),
        (0x4340a6c5_93fa_4706_972c_7b648008a5a7, 2) => number(x.status()),
        (0x4340a6c5_93fa_4706_972c_7b648008a5a7, 3 | 12) => number(0),
        (0x4340a6c5_93fa_4706_972c_7b648008a5a7, 5) if x.class == "DiskDrive" => {
            ids((0..all.list.len()).filter(|k| all.list[*k].class == "Volume").collect())
        }
        (0x4340a6c5_93fa_4706_972c_7b648008a5a7, 7 | 9) => ids(all.below(i).collect()),
        (0x4340a6c5_93fa_4706_972c_7b648008a5a7, 8) if i > 0 => text(&all.list[x.up].id),
        (0x4340a6c5_93fa_4706_972c_7b648008a5a7, 10) if i > 0 => ids(all.below(x.up).filter(|k| *k != i).collect()),
        (0x80497100_8c73_48b9_aad9_ce387e19c56e, 2) => yes(x.bus() == "ROOT"),
        (0x80497100_8c73_48b9_aad9_ce387e19c56e, 3) => yes(false),
        (0x80497100_8c73_48b9_aad9_ce387e19c56e, 6) => number(0),
        (0x8c7ed206_3f8a_4827_b3ab_ae9e1faefc6c, 2) => {
            device_property(w, m, all, i, 0xa45c254e_df1c_4efd_8020_67d146a850e0, 38)
        }
        (0x8c7ed206_3f8a_4827_b3ab_ae9e1faefc6c, 4) => yes(x.container == all.list[0].container),
        (0x540b947e_8b40_45bc_a8a2_6a0b894cbda2, 4) => match x.bus() {
            "SCSI" => text(&x.name),
            "DISPLAY" => text("DELL P2419H"),
            "HDAUDIO" => text("Audio Device on High Definition Audio Bus"),
            "USB" if x.class != "USB" || x.service == "usbccgp" => {
                text(if x.id.contains("C077") { "USB Optical Mouse" } else { "USB Keyboard" })
            }
            _ => None,
        },
        (0x540b947e_8b40_45bc_a8a2_6a0b894cbda2, 5) => yes(true),
        (0x540b947e_8b40_45bc_a8a2_6a0b894cbda2, 6 | 16) | (0xafd97640_86a3_4210_b67c_289c41aabe55, 2) => yes(false),
        (0x540b947e_8b40_45bc_a8a2_6a0b894cbda2, 14) if !x.service.is_empty() => {
            Some((TEXTS, texts([format!(r"\Driver\{}", x.service.rsplit('\\').next().unwrap()).as_str()].into_iter())))
        }
        (0x83da6326_97a6_4088_9453_a1923f573b29, 10) => (i > 0).then(|| (TEXT, wide0(&all.list[x.up].id))),
        (0x83da6326_97a6_4088_9453_a1923f573b29, 15) => yes(i > 0),
        (0x83da6326_97a6_4088_9453_a1923f573b29, 100 | 101) if i > 0 => {
            Some((TIME, filetime(root::INSTALLED).to_le_bytes().to_vec()))
        }
        (0x83da6326_97a6_4088_9453_a1923f573b29, 102) if i > 0 => {
            Some((TIME, (filetime(m.unix()) - m.now() / 100).to_le_bytes().to_vec()))
        }
        (0xa8b865dd_2e3d_4094_ad97_e593a70c75d6, 2) => drv("DriverDateData").map(|d| (TIME, d)),
        (0xa8b865dd_2e3d_4094_ad97_e593a70c75d6, 3..=9) => {
            let names = [
                "DriverVersion",
                "DriverDesc",
                "InfPath",
                "InfSection",
                "InfSectionExt",
                "MatchingDeviceId",
                "ProviderName",
            ];
            let whole = || {
                Some(
                    from_wide(&drv("InfSection")?).trim_end_matches('\0').to_string()
                        + from_wide(&drv("InfSectionExt").unwrap_or_default()).trim_end_matches('\0'),
                )
            };
            if n == 6 {
                whole().and_then(|t| text(&t))
            } else {
                drv_text(names[n as usize - 3])
            }
        }
        (0x3464f7a4_2444_40b1_980a_e0903cb6d912, 10) if i > 0 => number(3),
        _ => None,
    }
}

const FAMILIES: [(u128, std::ops::RangeInclusive<u32>); 11] = [
    (0xa45c254e_df1c_4efd_8020_67d146a850e0, 2..=38),
    (0xb725f130_47ef_101a_a5f1_02608c9eebac, 10..=10),
    (0x78c34fc8_104a_4aca_9ea4_524d52996e57, 256..=256),
    (0x4340a6c5_93fa_4706_972c_7b648008a5a7, 2..=12),
    (0xafd97640_86a3_4210_b67c_289c41aabe55, 2..=2),
    (0x8c7ed206_3f8a_4827_b3ab_ae9e1faefc6c, 2..=4),
    (0x540b947e_8b40_45bc_a8a2_6a0b894cbda2, 4..=16),
    (0x3464f7a4_2444_40b1_980a_e0903cb6d912, 10..=10),
    (0x80497100_8c73_48b9_aad9_ce387e19c56e, 2..=6),
    (0x83da6326_97a6_4088_9453_a1923f573b29, 10..=102),
    (0xa8b865dd_2e3d_4094_ad97_e593a70c75d6, 2..=9),
];

fn class_property(w: &Windows, k: u32, family: u128, n: u32) -> Option<(u32, Vec<u8>)> {
    let kept = |name: &str| w.reg.value(k, name).map(|v| (v.kind, v.data.to_vec()));
    let yes = |name: &str| kept(name).map(|(_, d)| (YES, vec![if d.first() == Some(&b'1') { 0xff } else { 0 }]));
    match (family, n) {
        (0x259abffc_50a7_47ce_af08_68c9a7d73366, 2) | (0xb725f130_47ef_101a_a5f1_02608c9eebac, 10) => {
            kept("ClassDesc").map(as_property)
        }
        (0x259abffc_50a7_47ce_af08_68c9a7d73366, 3) => kept("Class").map(as_property),
        (0x259abffc_50a7_47ce_af08_68c9a7d73366, 4) => kept("Icon").map(as_property),
        (0x259abffc_50a7_47ce_af08_68c9a7d73366, 5) => kept("Installer32").map(as_property),
        (0x259abffc_50a7_47ce_af08_68c9a7d73366, 6) => kept("EnumPropPages32").map(as_property),
        (0x259abffc_50a7_47ce_af08_68c9a7d73366, 7) => yes("NoInstallClass"),
        (0x259abffc_50a7_47ce_af08_68c9a7d73366, 8) => yes("NoDisplayClass"),
        (0x259abffc_50a7_47ce_af08_68c9a7d73366, 9) => yes("SilentInstall"),
        (0x259abffc_50a7_47ce_af08_68c9a7d73366, 10) => yes("NoUseClass"),
        (0x259abffc_50a7_47ce_af08_68c9a7d73366, 11) => kept("Default Service").map(as_property),
        (0x259abffc_50a7_47ce_af08_68c9a7d73366, 12) => kept("IconPath").map(as_property),
        (0x4321918b_f69e_470d_a5de_4d88c75ad24b, 19) => kept("UpperFilters").map(as_property),
        (0x4321918b_f69e_470d_a5de_4d88c75ad24b, 20) => kept("LowerFilters").map(as_property),
        (0x4321918b_f69e_470d_a5de_4d88c75ad24b, 25) => kept("Security").map(as_property),
        _ => None,
    }
}

fn class_value(n: u32) -> Option<&'static str> {
    Some(match n {
        0x12 => "UpperFilters",
        0x13 => "LowerFilters",
        0x18 => "Security",
        0x1a => "DeviceType",
        0x1b => "Exclusive",
        0x1c => "DeviceCharacteristics",
        _ => return None,
    })
}

fn interface_property(all: &All, (i, f): (usize, &Interface), family: u128, n: u32) -> Option<(u32, Vec<u8>)> {
    let guid = |t: &str| Some((GUID, guid_of(t)?.to_vec()));
    match (family, n) {
        (0x78c34fc8_104a_4aca_9ea4_524d52996e57, 256) => Some((TEXT, wide0(&all.list[i].id))),
        (0x8c7ed206_3f8a_4827_b3ab_ae9e1faefc6c, 2) => guid(&all.list[i].container),
        (0x026e516e_b814_414b_83cd_856d6fef4822, 3) => Some((YES, vec![0xff])),
        (0x026e516e_b814_414b_83cd_856d6fef4822, 4) => guid(&f.class),
        (0x026e516e_b814_414b_83cd_856d6fef4822, 5) if !f.name.is_empty() => Some((TEXT, wide0(&f.name))),
        _ => None,
    }
}

pub fn control(w: &mut Windows, m: &mut Machine, c: &Control) -> Result<(u32, u64), Out> {
    let b = c.read(m)?;
    let mut q = Ask { b, at: 0, wide: false };
    match c.code {
        0x47_0800 if c.out_len >= 8 => {
            let name = w.state_name(3, 4);
            w.own_state(name);
            return c.give(m, &name.to_le_bytes());
        }
        0x47_080c => return Ok((st::SUCCESS, 0)),
        _ => {}
    }
    let size = q.u32()?;
    let flags = q.u32()?;
    let long = match c.code {
        0x47_0803 => 24,
        0x47_0807 | 0x47_080f | 0x47_0823 | 0x47_0827 | 0x47_082b | 0x47_083f | 0x47_0843 => 40,
        0x47_080b => 0,
        0x47_0813 => 72,
        0x47_081b => 56,
        0x47_0853 | 0x47_085b => 48,
        _ => return c.unknown(m, "the Plug and Play service"),
    };
    q.wide = size == long;
    let all = All { list: devices::list(&m.sys.world.me, &m.cpu.profile) };
    match c.code {
        // list devices by enumerator, service, class or relation
        0x47_0803 => {
            let name = q.text(m)?;
            if flags & 1 != 0 && name.matches('\\').count() > 1 {
                return answer(m, c, st::INVALID_PARAMETER, 0, &[]);
            }
            let of = |f: &dyn Fn(&Device) -> bool| (0..all.list.len()).filter(|i| f(&all.list[*i])).collect::<Vec<_>>();
            let found = match flags & 0xffff {
                0 => of(&|x| x.bus() != "HTREE"),
                1 => of(&|x| {
                    x.id.get(..name.len()).is_some_and(|s| s.eq_ignore_ascii_case(&name))
                        && x.id[name.len()..].starts_with('\\')
                }),
                2 => of(&|x| x.service.eq_ignore_ascii_case(&name)),
                0x80 => of(&|x| !x.driver.is_empty() && x.driver[..38].eq_ignore_ascii_case(&name)),
                0x20 => match all.find(&name) {
                    Some(i) if all.below(i).next().is_some() => all.below(i).collect(),
                    _ => return answer(m, c, st::OBJECT_NAME_NOT_FOUND, 0, &[]),
                },
                4 | 8 | 0x10 | 0x40 => return answer(m, c, st::OBJECT_NAME_NOT_FOUND, 0, &[]),
                _ => return c.unknown(m, "the Plug and Play service"),
            };
            answer(m, c, st::SUCCESS, 0, &texts(found.iter().map(|i| all.list[*i].id.as_str())))
        }
        // list the interfaces of a class
        0x47_0807 => {
            let class = guid_text(&q.guid()?);
            let id = q.text(m)?;
            let found =
                all.list.iter().filter(|x| id.is_empty() || x.id.eq_ignore_ascii_case(&id)).flat_map(|x| &x.interfaces);
            let found: Vec<String> =
                found.filter(|f| f.class.eq_ignore_ascii_case(&class)).map(|f| format!(r"\\?\{}", f.path)).collect();
            answer(m, c, st::SUCCESS, 0, &texts(found.iter().map(|p| p.as_str())))
        }
        0x47_080b => {
            let (kind, i) = (q.u32()?, q.u32()? as usize);
            let name = match kind {
                1 => {
                    let mut v: Vec<&str> = all.list.iter().map(|x| x.bus()).collect();
                    v.sort();
                    v.dedup();
                    v.get(i).map(|s| s.to_string())
                }
                2 | 3 => {
                    let k = w
                        .reg
                        .find(if kind == 2 { devices::CLASSES } else { devices::INTERFACES })
                        .and_then(|k| w.reg.keys.get(k));
                    let k = k.and_then(|k| k.subs.values().nth(i).copied()).and_then(|k| w.reg.keys.get(k));
                    k.map(|k| k.name.to_string())
                }
                _ => return c.unknown(m, "the Plug and Play service"),
            };
            match name {
                Some(n) => answer(m, c, st::SUCCESS, 0, &wide0(&n)),
                None => answer(m, c, st::NO_MORE_ENTRIES, 0, &[]),
            }
        }
        0x47_080f => {
            let kind = q.u32()?;
            let name = q.text(m)?;
            let mut out = Bytes::new();
            let mut all_of = |has: &dyn Fn(u128, u32) -> bool| {
                for (family, numbers) in FAMILIES {
                    for n in numbers.filter(|n| has(family, *n)) {
                        out.0.extend(Bytes::new().raw(&owner::guid(family)).u32(n).0)
                    }
                }
            };
            match kind {
                1 => {
                    let Some(i) = all.find(&name) else { return answer(m, c, st::NO_SUCH_DEVICE, 0, &[]) };
                    all_of(&|f, n| device_property(w, m, &all, i, f, n).is_some())
                }
                4 => {
                    let Some(x) = all.interface(&name) else { return answer(m, c, st::NO_SUCH_DEVICE, 0, &[]) };
                    all_of(&|f, n| interface_property(&all, x, f, n).is_some())
                }
                _ => return c.unknown(m, "the Plug and Play service"),
            }
            answer(m, c, st::SUCCESS, 0, &out.0)
        }
        // get a property of a device, a class or an interface
        0x47_0813 => {
            let kind = q.u32()?;
            let name = q.text(m)?;
            let family = u128::from_be_bytes(owner::guid(u128::from_be_bytes(q.guid()?)));
            let n = q.u32()?;
            let found = match kind {
                1 => {
                    let Some(i) = all.find(&name) else { return answer(m, c, st::NO_SUCH_DEVICE, 0, &[]) };
                    device_property(w, m, &all, i, family, n)
                }
                2 => {
                    let Some(k) = w.reg.find(&format!(r"{}\{name}", devices::CLASSES)) else {
                        return answer(m, c, st::OBJECT_NAME_NOT_FOUND, 0, &[]);
                    };
                    class_property(w, k, family, n)
                }
                3 => None,
                4 => {
                    let Some(x) = all.interface(&name) else { return answer(m, c, st::OBJECT_NAME_NOT_FOUND, 0, &[]) };
                    interface_property(&all, x, family, n)
                }
                _ => return c.unknown(m, "the Plug and Play service"),
            };
            match found {
                Some((kind, data)) => answer(m, c, st::SUCCESS, kind, &data),
                None => answer(m, c, st::NOT_FOUND, 0, &[]),
            }
        }
        0x47_081b => {
            let kind = q.u32()?;
            let name = q.text(m)?;
            let n = q.u32()?;
            let found = match kind {
                1 => {
                    let Some(i) = all.find(&name) else { return answer(m, c, st::NO_SUCH_DEVICE, 0, &[]) };
                    property(w, &all, i, n)
                }
                2 => {
                    let Some(k) = w.reg.find(&format!(r"{}\{name}", devices::CLASSES)) else {
                        return answer(m, c, st::OBJECT_NAME_NOT_FOUND, 0, &[]);
                    };
                    class_value(n).and_then(|n| w.reg.value(k, n)).map(|v| (v.kind, v.data.to_vec()))
                }
                _ => return c.unknown(m, "the Plug and Play service"),
            };
            match found {
                Some((kind, data)) => answer(m, c, st::SUCCESS, kind, &data),
                None => answer(m, c, st::NOT_FOUND, 0, &[]),
            }
        }
        // get the parent, first child or next sibling
        0x47_0823 => {
            q.u32()?;
            let name = q.text(m)?;
            let which = q.u32()?;
            let Some(i) = all.find(&name) else { return answer(m, c, st::NO_SUCH_DEVICE, 0, &[]) };
            let to = match which {
                1 => (i > 0).then(|| all.list[i].up),
                2 => all.below(i).next(),
                _ => all.below(all.list[i].up).find(|k| *k > i && i > 0),
            };
            match to {
                Some(k) => answer(m, c, st::SUCCESS, 0, &wide0(&all.list[k].id)),
                None => answer(m, c, st::NO_SUCH_DEVICE, 0, &[]),
            }
        }
        0x47_0827 | 0x47_082b | 0x47_0843 => {
            q.u32()?;
            let name = q.text(m)?;
            let i = all.find(&name);
            let s = if i.is_some() {
                st::SUCCESS
            } else if c.code == 0x47_0843 {
                st::OBJECT_NAME_NOT_FOUND
            } else {
                st::NO_SUCH_DEVICE
            };
            let head = |n: u32| Bytes::new().u32(n).u32(s);
            let b = match c.code {
                0x47_0827 => head(20).u32(i.map_or(0, |i| all.list[i].status())).u32(0).u32(0),
                0x47_082b => head(12).u32(
                    std::iter::successors(i.filter(|i| *i > 0), |i| Some(all.list[*i].up).filter(|i| *i > 0)).count()
                        as u32,
                ),
                _ => head(8),
            };
            c.give(m, &b.0)
        }
        0x47_083f => {
            let class = guid_text(&q.guid()?);
            let path = q.text(m)?;
            let Some((i, f)) = all.interface(&path) else { return answer(m, c, st::NO_SUCH_DEVICE, 0, &[]) };
            match all.list[i].interfaces.iter().find(|g| g.class.eq_ignore_ascii_case(&class) && g.name == f.name) {
                Some(g) => answer(m, c, st::SUCCESS, 0, &wide0(&format!(r"\\?\{}", g.path))),
                None => answer(m, c, 0xc000_02b9, 0, &[]),
            }
        }
        _ => {
            q.u32()?;
            let name = q.text(m)?;
            let access = q.u32()?;
            let give = |m: &mut Machine, s: u32, h: u64| c.give(m, &Bytes::new().u32(16).u32(s).u64(h).0);
            if c.code == 0x47_0853 {
                if q.u32()? != 2 {
                    return c.unknown(m, "the Plug and Play service");
                }
                if !name.starts_with(r"\\") {
                    return give(m, st::INVALID_PARAMETER, 0);
                }
                let path = all.interface(&name).map(|(_, f)| format!(r"{}\Device Parameters", f.key()));
                let h = path.map_or(Err(Out::St(st::OBJECT_NAME_NOT_FOUND)), |p| w.key_handle(m, &p, access));
                return match h {
                    Ok(h) => give(m, st::SUCCESS, h),
                    Err(Out::St(s)) => give(m, s, 0),
                    Err(e) => Err(e),
                };
            }
            let Some(i) = all.find(&name) else { return give(m, st::NO_SUCH_DEVICE, 0) };
            let x = &all.list[i];
            let path = match flags & 0xf {
                1 => format!(r"{}\{}\Device Parameters", devices::ENUM, x.id),
                2 if !x.driver.is_empty() => format!(r"{}\{}", devices::CLASSES, x.driver),
                2 => return give(m, st::OBJECT_NAME_NOT_FOUND, 0),
                _ => return c.unknown(m, "the Plug and Play service"),
            };
            match w.key_handle(m, &path, access) {
                Ok(h) => give(m, st::SUCCESS, h),
                Err(Out::St(s)) => give(m, s, 0),
                Err(e) => Err(e),
            }
        }
    }
}
