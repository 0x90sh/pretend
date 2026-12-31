//! The file system of the simulated machine: the system files of a real Windows, and generated user
//! folders.

use super::{pack, pick, themes};
use crate::owner::{Dice, Owner};
use crate::vfs::{Data, HostFile, Id, Kind, Node, Vfs};
use crate::world::World;
use pretend_core::model::Model;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

pub const VOLUME: &str = r"\Device\HarddiskVolume3";
const VOLUMES: &str = r"\Device\HarddiskVolume";
/// The device behind paths like `\\server\share`.
pub const NETWORK: &str = r"\Device\Mup";
pub const VOLUME_ID: &str = "Volume{6f2b8d0c-51e7-4a39-9c04-d1b3a77e2f65}";
pub const DISK_SIZE: u64 = 510_770_802_688;
pub const DISK_FREE: u64 = 356_124_360_704;

pub const DIRECTORY: u32 = 0x10;
pub const ARCHIVE: u32 = 0x20;

pub const DAY: u64 = 86_400_000_000_000;
/// Installation date of the system, 2025-11-14.
pub const INSTALLED: u64 = 20_406 * DAY + 58_211_402_311_700;

/// Loads the system files of a Windows installation, whose contents are read on demand. `from` is a
/// pack, a Windows drive, or a folder with such files; `keep` caches the file list.
pub fn from_host(from: &Path, keep: Option<&Path>) -> Result<Vfs, String> {
    let mut v = Vfs::new(true);
    let root = v.put("/C:", folder(INSTALLED)).unwrap();
    let list = from.join("files.txt");
    let on_drive =
        |l: Vec<pick::Picked>| l.into_iter().map(|p| (p.place, HostFile::new(from.join(p.from), p.len))).collect();
    if from.is_file() {
        plant(&mut v, root, twigs(pack::read(from)?))
    } else if let Some(l) = pick::read(from, &list) {
        plant(&mut v, root, twigs(on_drive(l)))
    } else if from.join("Windows/System32/config").exists() {
        plant(&mut v, root, twigs(on_drive(pick::listed(from, keep)?)))
    } else {
        add(&mut v, root, from, 0).map_err(|e| format!("cannot read {}: {e}", from.display()))?
    }
    let _ = v.unlink(root, b"files.txt", false);
    let kept = v.child(root, themes::NAME.as_bytes()).and_then(|i| match v.get(i)?.kind {
        Kind::File(Data::Host(ref f)) => Some(f.clone()),
        _ => None,
    });
    let _ = v.unlink(root, themes::NAME.as_bytes(), false);
    for path in [
        "Program Files",
        "Program Files (x86)",
        "ProgramData",
        "Program Files/Common Files",
        "Program Files (x86)/Common Files",
    ] {
        let id = v.put(&format!("/C:/{path}"), folder(INSTALLED)).unwrap();
        let n = v.get(id).unwrap();
        let (up, name) = (n.parent, n.name.clone());
        v.give_short(up, &name)
    }
    v.shorten = true;
    let beside = from.join(themes::NAME);
    let there = || Some(beside.metadata().ok().filter(|m| m.is_file())?.len());
    let kept = kept.or_else(|| Some(Arc::new(HostFile::new(beside.clone(), there()?))));
    v.themes = Some(Arc::new(themes::Source::new(&v, kept, keep.map(|k| k.with_extension("theme")))));
    Ok(v)
}

#[derive(Default)]
struct Twig {
    files: BTreeMap<String, HostFile>,
    dirs: BTreeMap<String, Twig>,
}

pub fn only(l: Vec<(String, HostFile)>) -> Vfs {
    let mut v = Vfs::new(true);
    let root = v.put("/C:", folder(INSTALLED)).unwrap();
    plant(&mut v, root, twigs(l));
    v
}

fn twigs(l: Vec<(String, HostFile)>) -> Twig {
    let mut t = Twig::default();
    for (place, f) in l {
        let (up, name) = place.rsplit_once('/').unwrap_or(("", &place));
        let at = up.split('/').filter(|p| !p.is_empty()).fold(&mut t, |at, p| at.dirs.entry(p.into()).or_default());
        at.files.insert(name.into(), f);
    }
    t
}

fn plant(v: &mut Vfs, to: Id, t: Twig) {
    for (name, t) in t.dirs {
        let id = v.child(to, name.as_bytes()).or_else(|| v.add(to, name.as_bytes(), folder(time_of(&name))).ok());
        if let Some(id) = id {
            plant(v, id, t)
        }
    }
    for (name, f) in t.files {
        let _ = v.add(to, name.as_bytes(), file(f, time_of(&name)));
    }
}

fn time_of(name: &str) -> u64 {
    let sum = name.bytes().fold(7u64, |a, b| a.wrapping_mul(131).wrapping_add(b as u64));
    INSTALLED - 30 * DAY + sum % (28 * DAY)
}

fn file(f: HostFile, t: u64) -> Node {
    let mut n = Node::new(Kind::File(Data::Host(Arc::new(f))), ARCHIVE);
    n.times = [t; 4];
    n
}

fn add(v: &mut Vfs, to: Id, dir: &Path, depth: u32) -> std::io::Result<()> {
    let mut list: Vec<_> = std::fs::read_dir(dir)?.collect::<Result<_, _>>()?;
    list.sort_by_key(|e| e.file_name());
    for e in list {
        let (name, meta) = (e.file_name(), e.metadata()?);
        let name = name.to_string_lossy();
        if depth == 0 && name.eq_ignore_ascii_case("linux") {
            continue;
        }
        let t = time_of(&name);
        if meta.is_dir() {
            if let Ok(id) = v.add(to, name.as_bytes(), folder(t)) {
                if depth < 12 {
                    add(v, id, &e.path(), depth + 1)?
                }
            }
        } else if meta.is_file() {
            let _ = v.add(to, name.as_bytes(), file(HostFile::new(e.path(), meta.len()), t));
        }
    }
    Ok(())
}

/// Letters of the drives that exist because files were put on them. The first two belong to floppy disks.
pub fn more_drives(files: &Vfs) -> Vec<u8> {
    let letter = |n: &[u8]| match n {
        [l, b':'] => Some(l.to_ascii_uppercase()).filter(|l| (b'D'..=b'Z').contains(l)),
        _ => None,
    };
    files.list(crate::vfs::ROOT).iter().filter_map(|e| letter(&e.name)).collect()
}

/// The device of a drive. C: is the third partition of the disk, and the others follow.
pub fn drive(letter: u8) -> String {
    format!("{VOLUMES}{}", letter - b'A' + 1)
}

/// The letter of an added drive and the rest of the path, which is empty or begins with a backslash.
pub fn on_drive(path: &str) -> Option<(char, &str)> {
    let rest = path.strip_prefix(VOLUMES)?;
    let (n, rest) = rest.split_at(rest.find('\\').unwrap_or(rest.len()));
    let n = n.parse::<u8>().ok().filter(|n| (4..=26).contains(n))?;
    Some(((b'A' + n - 1) as char, rest))
}

pub fn folder(t: u64) -> Node {
    let mut n = Node::dir(DIRECTORY);
    n.times = [t; 4];
    n
}

const SYSTEM: &[&str] = &[
    "/C:/Windows/Temp",
    "/C:/Windows/System32/drivers/etc",
    "/C:/Windows/SysWOW64/drivers",
    "/C:/Windows/System32/config",
    "/C:/Windows/System32/spool/drivers/color",
    "/C:/Windows/System32/CatRoot/{127D0A1D-4EF2-11D1-8608-00C04FC295EE}",
    "/C:/Windows/System32/catroot2/{127D0A1D-4EF2-11D1-8608-00C04FC295EE}",
    "/C:/Windows/System32/catroot2/{F750E6C3-38EE-11D1-85E5-00C04FC295EE}",
    "/C:/Windows/System32/WindowsPowerShell/v1.0",
    "/C:/Windows/Fonts",
    "/C:/Windows/Prefetch",
    "/C:/Windows/Tasks",
    "/C:/Windows/Logs/CBS",
    "/C:/Windows/Logs/DISM",
    "/C:/Windows/INF",
    "/C:/Windows/LiveKernelReports",
    "/C:/Windows/SystemTemp",
    "/C:/Windows/ServiceProfiles/LocalService",
    "/C:/Windows/ServiceProfiles/NetworkService",
    "/C:/Windows/System32/LogFiles/WMI",
    "/C:/Windows/System32/winevt/Logs",
    "/C:/Windows/System32/drivers/UMDF",
    "/C:/Windows/System32/Tasks",
    "/C:/Program Files/Common Files",
    "/C:/Program Files/Windows Defender",
    "/C:/Program Files/Mozilla Firefox",
    "/C:/Program Files/7-Zip",
    "/C:/Program Files (x86)/Common Files",
    "/C:/Program Files (x86)/Microsoft/Edge/Application",
    "/C:/ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp",
    "/C:/ProgramData/Package Cache",
    "/C:/Users/Public/Desktop",
    "/C:/Users/Public/Documents",
    "/C:/Users/Public/Downloads",
    "/C:/Users/Public/Libraries",
    "/C:/Users/Public/Music",
    "/C:/Users/Public/Pictures",
    "/C:/Users/Public/Videos",
    "/C:/ProgramData/Microsoft/Windows/Start Menu/Programs/Administrative Tools",
    "/C:/ProgramData/Microsoft/Windows/Templates",
    "/C:/Users/Default",
    "/C:/PerfLogs",
    "/C:/$Recycle.Bin",
];

const OWN: &[&str] = &[
    "Desktop",
    "Downloads",
    "Documents",
    "Pictures/Screenshots",
    "Music",
    "Videos",
    "Contacts",
    "Favorites",
    "Links",
    "Saved Games",
    "Searches",
    "OneDrive",
    "AppData/Local/Temp",
    "AppData/Local/Microsoft/Windows/INetCache",
    "AppData/Local/Microsoft/Windows/INetCookies",
    "AppData/Local/Microsoft/Windows/History",
    "AppData/Local/Microsoft/Windows/Explorer",
    "AppData/Local/Programs/Common",
    "AppData/Local/Mozilla/Firefox",
    "AppData/LocalLow/Microsoft",
    "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup",
    "AppData/Roaming/Microsoft/Windows/Recent",
    "AppData/Roaming/Microsoft/Windows/Templates",
    "AppData/Roaming/Microsoft/Windows/SendTo",
    "AppData/Roaming/Microsoft/Windows/Network Shortcuts",
    "AppData/Roaming/Microsoft/Windows/Printer Shortcuts",
    "AppData/Roaming/Microsoft/Windows/Libraries",
    "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Administrative Tools",
    "AppData/Roaming/Mozilla/Firefox",
];

const HOSTS: &[u8] = b"# Copyright (c) 1993-2009 Microsoft Corp.\r\n#\r\n\
# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.\r\n\r\n\
# localhost name resolution is handled within DNS itself.\r\n\
#\t127.0.0.1       localhost\r\n#\t::1             localhost\r\n";
fn files(me: &Owner) -> Vec<(String, String)> {
    let name = me.name();
    let old = |p: &str, t: &str| (p.to_string(), t.to_string());
    let mut all = vec![old(
        "Pictures/desktop.ini",
        "[.ShellClassInfo]\nIconResource=%SystemRoot%\\system32\\imageres.dll,-113\n",
    )];
    if me.chance == 0 {
        all.extend([
            old(
                "Desktop/notes.txt",
                "call Tom about the invoice\nrenew the car insurance before Friday\nprinter is on 192.168.1.40\n",
            ),
            old(
                "Documents/budget 2026.csv",
                "month,rent,food,car,other\nJanuary,1140,412.80,96.10,233.45\nFebruary,1140,388.25,131.70,190.02\n",
            ),
            old(
                "Documents/letter landlord.txt",
                &format!(
                    "Dear Mr. Hansen,\n\nthe heating in the bathroom is still not working.\n\nKind regards\n{name}\n"
                ),
            ),
            old("Documents/recipes.txt", "Pancakes: 250 g flour, 3 eggs, 500 ml milk, a bit of salt\n"),
            old("Downloads/ticket 4471.txt", "Train 4471, coach 12, seat 58\n"),
            old("AppData/Local/Temp/wct4E1B.tmp", ""),
        ]);
        return all;
    }
    let d = &mut Dice(me.chance);
    let friend = |d: &mut Dice| {
        d.pick(&["Tom", "Maria", "Jan", "Lena", "Peter", "Sophie", "Nils", "Carla", "Mike", "Judith"]).to_string()
    };
    let family = d
        .pick(&["Hansen", "Weber", "Miller", "Novak", "Jensen", "Rossi", "Clarke", "Martin", "Bauer", "Lopez"])
        .to_string();
    let notes = [
        format!("call {} about the invoice", friend(d)),
        format!("birthday present for {}", friend(d)),
        "renew the car insurance before Friday".into(),
        format!("printer is on 192.168.1.{}", 201 + d.below(50)),
        format!("dentist on the {}. at {}:30", 2 + d.below(26), 8 + d.below(9)),
        "bring back the books".into(),
        format!("give {} the keys", friend(d)),
        "new tyres in October".into(),
        format!("meter reading {}", 10_000 + d.below(60_000)),
    ];
    let start = d.below(9) as usize;
    let some: String = (0..2 + d.below(3) as usize).map(|i| format!("{}\n", notes[(start + i * 2) % 9])).collect();
    all.push((format!("Desktop/{}.txt", d.pick(&["notes", "todo", "list", "remember", "new 1"])), some));
    let rent = 600 + d.below(120) * 10;
    let months: String = ["January", "February", "March", "April"][..2 + d.below(3) as usize]
        .iter()
        .map(|m| {
            format!(
                "{m},{rent},{}.{:02},{}.{:02},{}.{:02}\n",
                250 + d.below(300),
                d.below(100),
                40 + d.below(160),
                d.below(100),
                60 + d.below(400),
                d.below(100)
            )
        })
        .collect();
    let columns =
        *d.pick(&["month,rent,food,car,other", "month,flat,food,transport,fun", "month,rent,groceries,fuel,rest"]);
    all.push((
        format!("Documents/{}.csv", d.pick(&["budget 2026", "expenses", "money 2026", "household"])),
        format!("{columns}\n{months}"),
    ));
    let letters = [
        ("letter landlord", "the heating in the bathroom is still not working."),
        ("complaint", "the parcel arrived with a broken box, and two parts are missing."),
        ("cancel gym", "please cancel my contract at the next possible date and confirm it in writing."),
        ("application", "thank you for the friendly talk on the phone. My documents are in the attachment."),
    ];
    let (file, text) = *d.pick(&letters);
    all.push((
        format!("Documents/{file}.txt"),
        format!("Dear {} {family},\n\n{text}\n\nKind regards\n{name}\n", d.pick(&["Mr.", "Ms."])),
    ));
    let dishes = [
        "Pancakes: 250 g flour, 3 eggs, 500 ml milk, a bit of salt",
        "Tomato soup: 1 kg tomatoes, 2 onions, garlic, 400 ml stock, basil",
        "Banana bread: 3 bananas, 200 g flour, 100 g butter, 2 eggs, 1 h at 170 C",
        "Curry: 400 g chickpeas, coconut milk, 2 tablespoons of paste, rice",
    ];
    let first = d.below(4) as usize;
    let some: String = (0..1 + d.below(3) as usize).map(|i| format!("{}\n", dishes[(first + i) % 4])).collect();
    all.push((format!("Documents/{}.txt", d.pick(&["recipes", "cooking", "food"])), some));
    let train = 100 + d.below(8900);
    all.push((
        format!("Downloads/ticket {train}.txt"),
        format!("Train {train}, coach {}, seat {}\n", 1 + d.below(14), 11 + d.below(88)),
    ));
    all.push((format!("AppData/Local/Temp/wct{:04X}.tmp", d.below(1 << 16)), String::new()));
    all
}

pub fn basics(v: &mut Vfs) {
    for (i, d) in SYSTEM.iter().enumerate() {
        put_folder(v, d, INSTALLED + i as u64 * 611_000_000_000)
    }
    let mut n = Node::file(HOSTS.to_vec(), ARCHIVE);
    n.times = [INSTALLED + 60 * DAY; 4];
    let _ = v.put("/C:/Windows/System32/drivers/etc/hosts", n);
}

pub fn person(w: &mut World) {
    let (home, v) = (format!("/C:/Users/{}", w.me.user), &mut w.files);
    for (i, d) in OWN.iter().enumerate() {
        put_folder(v, &format!("{home}/{d}"), INSTALLED + (SYSTEM.len() + i) as u64 * 611_000_000_000)
    }
    for (i, (p, t)) in files(&w.me).into_iter().enumerate() {
        let mut n = Node::file(t.replace('\n', "\r\n").into_bytes(), ARCHIVE);
        n.times = [INSTALLED + (64 + i as u64 * 4) * DAY + w.me.chance % (3 * DAY); 4];
        let _ = v.put(&format!("{home}/{p}"), n);
    }
}

pub fn put_folder(v: &mut Vfs, path: &str, t: u64) {
    let mut at = String::new();
    for p in path.split('/').filter(|p| !p.is_empty()) {
        at = format!("{at}/{p}");
        if v.find(&at).is_none() {
            let _ = v.put(&at, folder(t));
        }
    }
}

/// Environment of a program started by the user. `~` is the user's folder, `<user>` and `<pc>` are
/// replaced by the names.
const ENV: &[(&str, &str)] = &[
    ("ALLUSERSPROFILE", r"C:\ProgramData"),
    ("APPDATA", r"~\AppData\Roaming"),
    ("CommonProgramFiles", r"C:\Program Files\Common Files"),
    ("CommonProgramFiles(x86)", r"C:\Program Files (x86)\Common Files"),
    ("CommonProgramW6432", r"C:\Program Files\Common Files"),
    ("COMPUTERNAME", "<pc>"),
    ("ComSpec", r"C:\WINDOWS\system32\cmd.exe"),
    ("DriverData", r"C:\Windows\System32\Drivers\DriverData"),
    ("HOMEDRIVE", "C:"),
    ("HOMEPATH", r"\Users\<user>"),
    ("LOCALAPPDATA", r"~\AppData\Local"),
    ("LOGONSERVER", r"\\<pc>"),
    ("OneDrive", r"~\OneDrive"),
    ("OS", "Windows_NT"),
    (
        "Path",
        r"C:\WINDOWS\system32;C:\WINDOWS;C:\WINDOWS\System32\Wbem;C:\WINDOWS\System32\WindowsPowerShell\v1.0\;C:\WINDOWS\System32\OpenSSH\;~\AppData\Local\Microsoft\WindowsApps;",
    ),
    ("PATHEXT", ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC"),
    ("PROCESSOR_ARCHITECTURE", "AMD64"),
    ("ProgramData", r"C:\ProgramData"),
    ("ProgramFiles", r"C:\Program Files"),
    ("ProgramFiles(x86)", r"C:\Program Files (x86)"),
    ("ProgramW6432", r"C:\Program Files"),
    ("PSModulePath", r"C:\Program Files\WindowsPowerShell\Modules;C:\WINDOWS\system32\WindowsPowerShell\v1.0\Modules"),
    ("PUBLIC", r"C:\Users\Public"),
    ("SESSIONNAME", "Console"),
    ("SystemDrive", "C:"),
    ("SystemRoot", r"C:\WINDOWS"),
    ("TEMP", r"~\AppData\Local\Temp"),
    ("TMP", r"~\AppData\Local\Temp"),
    ("USERDOMAIN", "<pc>"),
    ("USERDOMAIN_ROAMINGPROFILE", "<pc>"),
    ("USERNAME", "<user>"),
    ("USERPROFILE", "~"),
    ("windir", r"C:\WINDOWS"),
];

pub fn processor_env(m: &Model, cores: u32) -> [(&'static str, String); 4] {
    let (family, model, step) = m.numbers();
    [
        ("NUMBER_OF_PROCESSORS", cores.to_string()),
        ("PROCESSOR_IDENTIFIER", format!("{}, {}", processor(m), m.vendor())),
        ("PROCESSOR_LEVEL", family.to_string()),
        ("PROCESSOR_REVISION", format!("{model:02x}{step:02x}")),
    ]
}

pub fn processor(m: &Model) -> String {
    let (family, model, step) = m.numbers();
    format!(
        "{} Family {family} Model {model} Stepping {step}",
        if m.vendor() == "GenuineIntel" { "Intel64" } else { "AMD64" }
    )
}

pub fn default_env(w: &World) -> Vec<(String, String)> {
    let m = w.cpu.and_then(pretend_core::model::find).unwrap_or(&pretend_core::model::MODELS[0]);
    let full = |v: &str| v.replace('~', &w.me.home()).replace("<user>", &w.me.user).replace("<pc>", &w.host);
    let mut v: Vec<_> = ENV.iter().map(|(k, v)| (k.to_string(), full(v))).collect();
    if let Some(flat) = w.me.flat() {
        for (k, v) in v.iter_mut() {
            match k.as_str() {
                "USERDOMAIN" | "USERDOMAIN_ROAMINGPROFILE" => *v = flat.clone(),
                "LOGONSERVER" => *v = format!(r"\\{}", crate::owner::CONTROLLER),
                _ => {}
            }
        }
        v.push(("USERDNSDOMAIN".into(), w.me.domain.to_uppercase()))
    }
    v.extend(processor_env(m, w.cores.unwrap_or(m.count())).map(|(k, v)| (k.to_string(), v)));
    v
}
