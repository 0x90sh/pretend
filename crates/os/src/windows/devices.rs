//! The hardware of the emulated computer, see `devices.txt`. The registry, the plug and play
//! service, the display and WMI all take their devices from here.

use super::reg::{Hive, BINARY, DWORD, EXPAND, MULTI, SZ};
use super::*;
use crate::owner::{self, Dice, Owner};
use pretend_core::cpu::Profile;

const TEXT: &str = include_str!("devices.txt");
pub const ENUM: &str = r"\Registry\Machine\SYSTEM\ControlSet001\Enum";
pub const CLASSES: &str = r"\Registry\Machine\SYSTEM\ControlSet001\Control\Class";
pub const INTERFACES: &str = r"\Registry\Machine\SYSTEM\ControlSet001\Control\DeviceClasses";
/// Container ID of everything that is built into the computer.
const INSIDE: &str = "{00000000-0000-0000-ffff-ffffffffffff}";

#[derive(Default, Debug)]
pub struct Device {
    pub id: String,
    pub up: usize,
    pub class: String,
    pub service: String,
    pub desc: String,
    pub maker: String,
    pub name: String,
    pub hardware: Vec<String>,
    pub compatible: Vec<String>,
    pub interfaces: Vec<Interface>,
    pub location: String,
    pub paths: Vec<String>,
    pub address: Option<u32>,
    pub container: String,
    pub object: String,
    pub driver: String,
    driver_info: Vec<String>,
    more: Vec<(String, String)>,
}

const SOUND: &str = "{6994ad04-93ef-11d0-a3cc-00a0c9223196}";
#[derive(Debug)]
pub struct Interface {
    pub class: String,
    pub name: String,
    pub path: String,
}

impl Interface {
    fn base(&self) -> String {
        format!(r"{INTERFACES}\{}\##?#{}", self.class, self.path.split('\\').next().unwrap())
    }

    pub fn key(&self) -> String {
        format!(r"{}\#{}", self.base(), self.name)
    }
}

fn part(name: &str) -> impl Iterator<Item = &'static str> {
    let at = TEXT.find(name).unwrap() + name.len() + 1;
    TEXT[at..].lines().take_while(|l| !l.is_empty())
}

fn class_id(name: &str) -> String {
    let row = part("[classes]").find(|l| l.split('|').nth(1) == Some(name));
    row.map_or(String::new(), |l| format!("{{{}}}", &l[..36]))
}

fn word<'a>(id: &'a str, key: &str) -> &'a str {
    id.split(['\\', '&']).find_map(|p| p.strip_prefix(key)).unwrap_or("")
}

fn processors(cpu: &Profile) -> String {
    let m = cpu.model();
    let (family, model, _) = m.numbers();
    let intel = m.vendor() == "GenuineIntel";
    let base = format!("{}_-_{}_Family_{family}", m.vendor(), if intel { "Intel64" } else { "AMD64" });
    let brand = m.brand.trim().split_whitespace().collect::<Vec<_>>().join("_");
    let (service, desc, maker) = match intel {
        true => ("intelppm", "@cpu.inf,%intelppm.devicedesc%;Intel Processor", "@cpu.inf,%intel%;Intel"),
        false => ("amdppm", "@cpu.inf,%amdppm.devicedesc%;AMD Processor", "@cpu.inf,%amd%;Advanced Micro Devices"),
    };
    let short = base.split("_Family").next().unwrap();
    let hw =
        [format!("{base}_Model_{model}"), base.clone(), short.to_string()].map(|b| format!(r"ACPI\{b},*{b}")).join(",");
    let line = |i: u32| {
        let id = format!(r"   ACPI\{base}_Model_{model}_-_{brand}\{i:x}");
        format!(
            r"{id}|Processor|{service}|{desc}|{maker}|{}|{service}_Inst.NT;ACPI\{short}|hw=ACPI\VEN_ACPI&DEV_0007,{hw} co=ACPI\Processor if=processor",
            m.brand.trim()
        )
    };
    (0..cpu.cores).map(line).collect::<Vec<_>>().join("\n")
}

pub fn list(me: &Owner, cpu: &Profile) -> Vec<Device> {
    let number = |i: u64| Dice(me.place as u64 ^ (i << 40)).next();
    let uuid = |i: u64| owner::text(Dice(me.place as u64 ^ (i << 40)).uuid());
    let fill = |l: &str| {
        let mut l = l.to_string();
        for i in (1..=10).rev().filter(|_| l.contains("{n")).collect::<Vec<u64>>() {
            l = l.replace(&format!("{{n{i}}}"), &format!("{:x}", number(i) as u32 & 0x3fff_ffff))
        }
        l = l.replace("{place}", &format!("{:x}", me.place)).replace("{mac}", &card(me));
        l = l.replace("{card}", &format!("{{{}}}", owner::text(me.card).to_uppercase())).replace("{edid}", &edid(me));
        l.replace("{speaker}", &format!("{{{}}}", speaker(me)))
            .replace("{microphone}", &format!("{{{}}}", microphone(me)))
            .replace("{volumes}", &format!("{{{}}}", uuid(23)))
    };
    let mut out: Vec<Device> = vec![];
    let mut path: Vec<usize> = vec![];
    let mut in_class: std::collections::BTreeMap<String, u32> = Default::default();
    let lines = TEXT.split("\n\n").next().unwrap().lines().filter(|l| !l.starts_with('#'));
    let lines = lines.flat_map(|l| {
        if l.ends_with("{cpus}") {
            processors(cpu).lines().map(|l| l.to_string()).collect()
        } else {
            vec![if l.contains('{') { fill(l) } else { l.to_string() }]
        }
    });
    for l in lines {
        if let Some(v) = l.strip_prefix(':') {
            let (kind, v) = v.split_once(' ').unwrap();
            out.last_mut().unwrap().more.push((kind.into(), v.into()));
            continue;
        }
        let deep = l.len() - l.trim_start().len();
        let mut r = l.trim_start().split('|');
        let mut next = || r.next().unwrap_or("").to_string();
        let mut x = Device {
            id: next(),
            class: next(),
            service: next(),
            desc: next(),
            maker: next(),
            name: next(),
            ..Default::default()
        };
        x.driver_info = next().split(';').map(|s| s.to_string()).collect();
        let rest = next();
        let n = out.len();
        path.truncate(deep);
        x.up = path.last().copied().unwrap_or(0);
        path.push(n);
        let mut key = std::collections::BTreeMap::new();
        rest.split(' ').filter_map(|p| p.split_once('=')).for_each(|(k, v)| {
            key.insert(k, v);
        });
        let has = |k: &str| key.get(k).copied().unwrap_or("");
        let all = |k: &str| has(k).split(',').filter(|s| !s.is_empty()).map(|s| s.to_string()).collect::<Vec<_>>();
        (x.hardware, x.compatible) = ids(&x.id, &key);
        x.hardware = if has("hw").is_empty() { x.hardware } else { all("hw") };
        x.compatible.extend(all("co"));
        x.location = has("loc").replace('_', " ");
        let up = out.get(x.up);
        x.paths = up.map_or(vec![], |u| u.paths.clone());
        let mut deeper = |s: String| x.paths.iter_mut().for_each(|p| *p += &s);
        let mi = word(&x.id, "MI_").to_string();
        if !has("at").is_empty() {
            let at: Vec<u32> = has("at").split(',').map(|v| v.parse().unwrap()).collect();
            x.address = Some(at[1] << 16 | at[2]);
            x.location = format!(
                r"@System32\drivers\pci.sys,#65536;PCI bus %1, device %2, function %3;({},{},{})",
                at[0], at[1], at[2]
            );
            deeper(format!("#PCI({:02X}{:02X})", at[1], at[2]))
        } else if let Some(port) = key.get("port") {
            x.address = Some(if mi.is_empty() { port.parse().unwrap() } else { 0 });
            x.location = if mi.is_empty() {
                format!("Port_#{port:0>4}.Hub_#0001")
            } else {
                format!("0000.0014.0000.{port:0>3}.000.000.000.000.000")
            };
            deeper(if mi.is_empty() {
                format!("#USB({port})")
            } else {
                format!("#USBMI({})", mi.trim_start_matches('0').parse().unwrap_or(0))
            })
        } else if x.id.starts_with(r"ACPI\PNP0A08") {
            x.paths = vec!["PCIROOT(0)".into()]
        } else if x.id.starts_with(r"USB\ROOT_HUB") {
            deeper("#USBROOT(0)".into())
        } else {
            x.paths.clear()
        }
        x.container = match up {
            _ if key.contains_key("port") && mi.is_empty() || x.class == "Monitor" => {
                format!("{{{}}}", uuid(100 + n as u64))
            }
            Some(u) => u.container.clone(),
            None => INSIDE.into(),
        };
        x.object = match has("pdo") {
            "" if key.contains_key("at") => format!(r"\Device\NTPNP_PCI{n:04}"),
            "" => format!(r"\Device\{:08x}", n + 0x10),
            p => p.into(),
        };
        for i in all("if") {
            let (class, name) = i.split_once('/').unwrap_or((&i, ""));
            let class = part("[interfaces]").find_map(|l| l.strip_prefix(class)?.strip_prefix(' ')).unwrap();
            let path =
                format!("{}#{{{class}}}{}{name}", x.id.replace('\\', "#"), if name.is_empty() { "" } else { "\\" });
            x.interfaces.push(Interface { class: format!("{{{class}}}"), name: name.into(), path })
        }
        if !x.class.is_empty() {
            let i = in_class.entry(x.class.clone()).or_default();
            x.driver = format!(r"{}\{i:04}", class_id(&x.class));
            *i += 1
        }
        out.push(x)
    }
    out
}

fn ids(id: &str, key: &std::collections::BTreeMap<&str, &str>) -> (Vec<String>, Vec<String>) {
    let mut p = id.split('\\');
    let (bus, name) = (p.next().unwrap(), p.next().unwrap());
    let has = |k: &str| key.get(k).copied().unwrap_or("");
    let bus = |v: &[String]| v.iter().map(|x| format!("{bus}\\{x}")).collect::<Vec<_>>();
    match bus(&[String::new()])[0].as_str() {
        "PCI\\" => {
            let (ven, dev, rev, cc) = (word(name, "VEN_"), word(name, "DEV_"), word(name, "REV_"), has("cc"));
            let (it, kind) = (format!("VEN_{ven}&DEV_{dev}"), &cc[..4]);
            let hw = [
                name.to_string(),
                name.split("&REV").next().unwrap().into(),
                format!("{it}&CC_{cc}"),
                format!("{it}&CC_{kind}"),
            ];
            let co = [
                format!("{it}&REV_{rev}"),
                it.clone(),
                format!("VEN_{ven}&CC_{cc}"),
                format!("VEN_{ven}&CC_{kind}"),
                format!("VEN_{ven}"),
                format!("CC_{cc}"),
                format!("CC_{kind}"),
            ];
            (bus(&hw), bus(&co))
        }
        "ACPI\\" => {
            let split = name.len().saturating_sub(4);
            let known = split >= 3 && name[split..].bytes().all(|b| b.is_ascii_hexdigit());
            let first = known.then(|| format!(r"ACPI\VEN_{}&DEV_{}", &name[..split], &name[split..]));
            (first.into_iter().chain([format!(r"ACPI\{name}"), format!("*{name}")]).collect(), vec![])
        }
        b @ ("USB\\" | "HID\\") => {
            let it = format!("VID_{}&PID_{}", word(name, "VID_"), word(name, "PID_"));
            let tail = &name[it.len().min(name.len())..];
            let mut hw = bus(&[format!("{it}&REV_{}{tail}", has("rev")), name.to_string()]);
            if b == "HID\\" {
                let (page, usage) = has("use").split_once(',').unwrap();
                let system = match (page, usage) {
                    ("0001", "0006") => "KEYBOARD",
                    ("0001", "0002") => "MOUSE",
                    ("0001", "0080") => "CONTROL",
                    _ => "CONSUMER",
                };
                hw.push(format!(r"HID\VID_{}&UP:{page}_U:{usage}", word(name, "VID_")));
                hw.extend([
                    format!("HID_DEVICE_SYSTEM_{system}"),
                    format!("HID_DEVICE_UP:{page}_U:{usage}"),
                    "HID_DEVICE".into(),
                ]);
                return (hw, vec![]);
            }
            let c: Vec<&str> = has("usb").split(',').collect();
            if c.len() < 3 {
                return (hw, vec![]);
            }
            let dev = if tail.is_empty() && c[0] == "00" { "Dev" } else { "" };
            let kinds = [
                format!("{dev}Class_{}&SubClass_{}&Prot_{}", c[0], c[1], c[2]),
                format!("{dev}Class_{}&SubClass_{}", c[0], c[1]),
                format!("{dev}Class_{}", c[0]),
            ];
            let vendor = kinds.clone().map(|k| format!("COMPAT_VID_{}&{k}", word(name, "VID_")));
            let mut co = bus(&[vendor, kinds].concat());
            if !dev.is_empty() {
                co.push(r"USB\COMPOSITE".into())
            }
            (hw, co)
        }
        _ => (bus(&[name.to_string()]), vec![]),
    }
}

pub fn speaker(me: &Owner) -> String {
    owner::text(Dice(me.place as u64 ^ (21 << 40)).uuid())
}

pub fn microphone(me: &Owner) -> String {
    owner::text(Dice(me.place as u64 ^ (22 << 40)).uuid())
}

/// The last part of the network card's ID: its MAC address with FFFF in the middle.
pub fn card(me: &Owner) -> String {
    let [a, b, c, d, e, f] = me.mac;
    format!("{a:02X}{b:02X}{c:02X}FFFF{d:02X}{e:02X}{f:02X}00")
}

fn edid(me: &Owner) -> String {
    let serial = Dice(me.place as u64 ^ (24 << 40)).next() as u32 & 0x00ff_ffff | 0x4c00_0000;
    let text = |kind: u8, t: &str| {
        Bytes::new().u32(0).0[..3]
            .iter()
            .copied()
            .chain([kind, 0])
            .chain(format!("{t}\n            ").bytes().take(13))
            .collect::<Vec<u8>>()
    };
    let b = Bytes::new()
        .raw(&[0, 255, 255, 255, 255, 255, 255, 0, 0x10, 0xac, 0xd9, 0xd0])
        .u32(serial)
        .raw(&[0x14, 0x1d, 1, 3]);
    let b = b.raw(&[
        0x80, 0x35, 0x1e, 0x78, 0xea, 0x9e, 0xe5, 0xa5, 0x54, 0x4f, 0x9d, 0x26, 0x10, 0x50, 0x54, 0xa5, 0x4b, 0,
    ]);
    let b = b.raw(&[0x71, 0x4f, 0x81, 0x80, 0xa9, 0xc0, 0xd1, 0xc0]).raw(&[1; 8]);
    let b = b.raw(&[0x02, 0x3a, 0x80, 0x18, 0x71, 0x38, 0x2d, 0x40, 0x58, 0x2c, 0x45, 0, 0x0f, 0x28, 0x21, 0, 0, 0x1e]);
    let b = b.raw(&text(0xff, &format!("{serial:08X}"))).raw(&text(0xfc, "DELL P2419H"));
    let mut b = b.raw(&[0, 0, 0, 0xfd, 0, 0x38, 0x4c, 0x1e, 0x53, 0x11, 0, 0x0a]).raw(b"      ").u8(0).0;
    b.push(b.iter().fold(0u8, |s, x| s.wrapping_sub(*x)));
    b.iter().fold("x:".to_string(), |s, x| s + &format!("{x:02x}"))
}

impl Device {
    pub fn bus(&self) -> &str {
        self.id.split('\\').next().unwrap()
    }

    /// `CM_DEVCAP_*`: removable, unique ID, silent install, raw device, surprise removal.
    pub fn abilities(&self) -> u32 {
        let own = !self.id.rsplit('\\').next().unwrap().contains('&');
        let raw = if self.service.is_empty() && !self.driver.is_empty()
            || matches!(self.class.as_str(), "DiskDrive" | "Volume" | "Monitor")
        {
            0x40
        } else {
            0
        };
        match self.bus() {
            "HTREE" => 0x70,
            "ROOT" | "PCI" => 0,
            "ACPI" | "ACPI_HAL" => 0x20 | if own { 0x10 } else { 0 },
            "HID" => 0xa0 | raw,
            "USB" => 0x80 | if self.address.is_some() && !self.id.contains("&MI_") { 4 } else { 0 },
            "DISPLAY" => 0xa4 | raw,
            "STORAGE" => 0xb0,
            "SWD" => 0xd0,
            _ => 0x20 | raw,
        }
    }

    /// Removal policy: 1 for no removal, 3 for surprise removal.
    pub fn removal(&self) -> u32 {
        match self.bus() {
            "DISPLAY" => 2,
            "HID" => 3,
            "USB" if self.address.is_some() => 3,
            _ => 1,
        }
    }

    /// `DN_*`: started with a driver, can be disabled, can be removed, hidden.
    pub fn status(&self) -> u32 {
        let raw = self.driver_info[0].starts_with("NO_DRV") && self.abilities() & 0x40 == 0;
        let may = !matches!(self.class.as_str(), "" | "Keyboard" | "Computer" | "Volume" | "Processor")
            && self.bus() != "ACPI_HAL";
        let hidden = matches!(self.class.as_str(), "" | "Volume") || self.id == r"ROOT\volmgr\0000";
        let mut s = if raw { 0x180_0000 } else { 0x180_000a };
        s |= (self.bus() == "ROOT") as u32
            | if may { 0x2000 } else { 0 }
            | if self.abilities() & 4 != 0 { 0x4000 } else { 0 };
        s | if hidden { 0x4000_0000 } else { 0 }
    }

    pub fn bus_kind(&self) -> Option<([u8; 16], u32)> {
        let (id, kind) = match self.bus() {
            "ACPI" => (0xd7b46895_001a_4942_891f_a7d46610a843, 0x11),
            "PCI" => (0xc8ebdfb0_b510_11d0_80e5_00a0c92542e3, 5),
            "USB" => (0x9d7debbc_c85d_11d1_9eb4_006008c3a19a, 15),
            "HID" => (0xeeaf37d0_1963_47c4_aa48_72476db7cf49, 15),
            "SWD" => (0x06d10322_7de0_4cef_8e25_197d0e7442e2, 15),
            "HDAUDIO" => (0xbbd1a745_add6_4575_9c2e_9b428d1c3266, 5),
            "DISPLAY" => (0xc6ca0d74_e43b_4abd_a63a_4bd2ad319d60, 15),
            _ => return None,
        };
        Some((owner::guid(id), kind))
    }
}

pub fn fill(h: &mut Hive, me: &Owner, cpu: &Profile, build: (u16, u16)) {
    let text = |v: &str| (if v.starts_with('%') { EXPAND } else { SZ }, wide0(v));
    let many = |v: &[String]| (MULTI, v.iter().flat_map(|s| wide0(s)).chain([0, 0]).collect::<Vec<u8>>());
    let number = |v: u32| (DWORD, v.to_le_bytes().to_vec());
    for l in part("[classes]") {
        let mut r = l.split('|');
        let mut next = || r.next().unwrap();
        let k = h.make(&format!(r"{CLASSES}\{{{}}}", next()));
        h.set(k, "Class", SZ, wide0(next()));
        h.set(k, "ClassDesc", SZ, wide0(next()));
        let icon = next();
        let icon =
            if icon.starts_with('-') { format!(r"%SystemRoot%\System32\setupapi.dll,{icon}") } else { icon.into() };
        let (kind, b) = many(&[icon]);
        h.set(k, "IconPath", kind, b);
        for (name, v) in r.filter_map(|p| p.split_once('=')) {
            let (kind, b) = if name.ends_with("Filters") {
                many(&v.split(',').map(|s| s.to_string()).collect::<Vec<_>>())
            } else {
                (SZ, wide0(v))
            };
            h.set(k, name, kind, b)
        }
    }
    for x in list(me, cpu) {
        if x.id.starts_with("HDAUDIO") {
            audio::fill(h, me, &x.id)
        }
        let k = h.make(&format!(r"{ENUM}\{}", x.id));
        let mut set = |name: &str, (kind, b): (u32, Vec<u8>)| h.set(k, name, kind, b);
        set("Capabilities", number(x.abilities()));
        set("ConfigFlags", number(0));
        set("ContainerID", text(&x.container));
        for (name, v) in [("HardwareID", &x.hardware), ("CompatibleIDs", &x.compatible)] {
            if !v.is_empty() && !x.class.is_empty() {
                set(name, many(v))
            }
        }
        for (name, v) in [
            ("DeviceDesc", &x.desc),
            ("Mfg", &x.maker),
            ("FriendlyName", &x.name),
            ("Service", &x.service),
            ("LocationInformation", &x.location),
            ("Driver", &x.driver),
        ] {
            if !v.is_empty() {
                set(name, text(v))
            }
        }
        if let Some(a) = x.address {
            set("Address", number(a))
        }
        if !x.class.is_empty() {
            set("ClassGUID", text(&class_id(&x.class)))
        }
        let par = h.make(&format!(r"{ENUM}\{}\Device Parameters", x.id));
        if x.class.is_empty() {
            continue;
        }
        let drv = h.make(&format!(r"{CLASSES}\{}", x.driver));
        let file = x.desc.trim_start_matches('@').split(',').next().unwrap();
        let version = format!("10.0.{}.{}", build.0, build.1);
        let i: Vec<&str> = x.driver_info.iter().map(|s| s.as_str()).collect();
        let [maker, date, version, file, section, matched] = match i[..] {
            [section, matched] => ["Microsoft", "6-21-2006", &version, file, section, matched],
            [a, b, c, d, e, f] => [a, b, c, d, e, f],
            _ => panic!("the driver of {}", x.id),
        };
        let mut d = date.split('-').map(|v| v.parse::<i64>().unwrap());
        let (month, day, year) = (d.next().unwrap(), d.next().unwrap(), d.next().unwrap());
        let made = Bytes::new().u64(days(year, month, day) * 864_000_000_000).0;
        let (section, end) = section.split_once('.').map_or((section, String::new()), |(s, e)| (s, format!(".{e}")));
        let shown = x.desc.rsplit(';').find(|s| !s.starts_with('(')).unwrap_or(&x.desc);
        for (name, v) in [
            ("DriverDesc", shown),
            ("ProviderName", maker),
            ("DriverDate", date),
            ("DriverVersion", version),
            ("InfPath", file),
            ("InfSection", section),
            ("InfSectionExt", &end),
            ("MatchingDeviceId", matched),
        ] {
            if !v.is_empty() {
                h.set(drv, name, SZ, wide0(v))
            }
        }
        h.set(drv, "DriverDateData", BINARY, made);
        for (kind, v) in &x.more {
            let (name, v) = v.split_once('=').unwrap();
            let (t, b) = reg::parse(v);
            h.set(if kind == "drv" { drv } else { par }, name, t, b)
        }
        for i in &x.interfaces {
            let base = i.base();
            let k = h.make(&base);
            h.set(k, "DeviceInstance", SZ, wide0(&x.id));
            let k = h.make(&i.key());
            h.set(k, "SymbolicLink", SZ, wide0(&format!(r"\\?\{}", i.path)));
            if i.class.eq_ignore_ascii_case(SOUND) {
                let k = h.make(&format!(r"{}\Device Parameters", i.key()));
                h.set(k, "CLSID", SZ, wide0("{17CCA71B-ECD7-11D0-B908-00A0C9223196}"));
                h.set(k, "FriendlyName", SZ, wide0(shown))
            }
            let k = h.make(&format!(r"{base}\Control"));
            h.set(k, "Linked", DWORD, vec![1, 0, 0, 0]);
        }
    }
}

fn days(year: i64, month: i64, day: i64) -> u64 {
    let (y, m) = if month > 2 { (year, month) } else { (year - 1, month + 12) };
    (365 * y + y / 4 - y / 100 + y / 400 + (153 * m - 457) / 5 + day - 584_695) as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_plausible_pc() {
        assert_eq!((days(1601, 1, 1), days(1601, 3, 1), days(2006, 6, 21)), (0, 59, 148_094));
        let all = list(&Owner::usual(true), &Profile::default());
        let find = |s: &str| all.iter().find(|x| x.id.starts_with(s)).unwrap();
        for (i, x) in all.iter().enumerate() {
            assert!(all[..i].iter().all(|y| !y.id.eq_ignore_ascii_case(&x.id) && y.object != x.object), "{}", x.id);
            assert!(x.up < i || i == 0);
            assert!(i == 0 || !x.driver.is_empty() && !x.hardware.is_empty(), "{x:?}");
        }
        let disk = find("SCSI");
        assert_eq!(disk.driver, r"{4d36e967-e325-11ce-bfc1-08002be10318}\0000");
        assert_eq!(all[disk.up].paths, ["PCIROOT(0)#PCI(0600)#PCI(0000)"]);
        assert_eq!(
            find(r"HID\VID_046D&PID_C31C&MI_00").interfaces[0].path.split('#').nth(3),
            Some("{4d1e55b2-f16f-11cf-88cb-001111000030}\\KBD")
        );
        assert_eq!(find(r"ACPI\PNP0C0C").hardware, [r"ACPI\VEN_PNP&DEV_0C0C", r"ACPI\PNP0C0C", "*PNP0C0C"]);
        assert_eq!(find(r"PCI\VEN_8086&DEV_7AE0").compatible[5], r"PCI\CC_0C0330");
        let screen = edid(&Owner::usual(true));
        assert_eq!(screen.len(), 2 + 256);
    }
}
