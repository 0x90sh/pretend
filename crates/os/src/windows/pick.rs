//! Selects the files of a Windows installation that the machine needs: Microsoft's own programs,
//! libraries, drivers and fonts, .NET and PowerShell. User folders, the registry, logs and
//! third-party files are never included.

use crate::pe::Pe;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Clone, Debug, PartialEq)]
pub struct Picked {
    pub place: String,
    pub from: String,
    pub len: u64,
}

const KINDS: &[&str] =
    &["sys", "dll", "exe", "cpl", "ocx", "tlb", "drv", "com", "acm", "ax", "tsp", "ime", "scr", "rll", "msc", "nls"];
const LARGEST: u64 = 150 << 20;
const OTHERS: &[&str] = &[
    "Windows/System32/*.nls",
    "Windows/Globalization/Sorting/*.nls",
    "Windows/Globalization/Sorting/*.dll",
    "Windows/Globalization/ICU/*",
    "Windows/Resources/Themes/*.theme",
    "Windows/Resources/Themes/aero/*.msstyles",
    "Windows/Resources/Themes/aero/Shell/NormalColor/*.dll",
    "Windows/WindowsShell.Manifest",
    "Windows/win.ini",
    "Windows/system.ini",
    "Windows/uus/*.json",
    "Windows/System32/drivers/etc/services",
    "Windows/System32/drivers/etc/protocol",
    // revoked signers and blocked drivers; signature checks do not start without the first two
    "Windows/System32/CodeIntegrity/driver.stl",
    "Windows/System32/CodeIntegrity/previous.driver.stl",
    "Windows/System32/CodeIntegrity/driversipolicy.p7b",
    "Windows/Media/Windows*.wav",
    "Windows/System32/drivers/gm.dls",
    "Windows/System32/spool/drivers/color/sRGB Color Space Profile.icm",
    "Windows/System32/spool/drivers/color/RSWOP.icm",
    "Windows/System32/spool/drivers/color/*.camp",
    "Windows/System32/spool/drivers/color/*.cdmp",
    "Windows/System32/spool/drivers/color/*.gmmp",
    "Windows/System32/downlevel/*.dll",
    "Windows/SysWOW64/downlevel/*.dll",
    "Windows/SystemResources/*.mun",
    "Windows/WinSxS/*_microsoft.windows.common-controls_6595b64144ccf1df_*/comctl32.dll",
    "Windows/WinSxS/*_microsoft.windows.gdiplus_6595b64144ccf1df_*/gdiplus.dll",
    "Windows/WinSxS/*_microsoft.vc80.crt_1fc8b3b9a1e18e3b_8*/*.dll",
];

const BELOW: &[&str] = &[
    "wbem",
    "Com",
    "Speech/Common",
    "Speech/Engines",
    "Speech_OneCore/Common",
    "Dism",
    "oobe",
    "migration",
    "spool/tools",
];

const SHARED: &[&str] = &[
    "Common Files/System",
    "Common Files/microsoft shared/DAO",
    "Common Files/microsoft shared/TextConv",
    "Common Files/microsoft shared/ink",
    "Common Files/microsoft shared/VGX",
    "Common Files/microsoft shared/MSInfo",
    "Common Files/microsoft shared/Triedit",
    "Internet Explorer",
    "Windows NT",
];

const FONTS: &str = "arial arialbd ariali arialbi consola consolab consolai consolaz cour courbd couri courbi lucon marlett micross \
    segoeui segoeuib segoeuii segoeuiz segoeuil segoeuisl seguisb seguisym symbol tahoma tahomabd times timesbd timesi timesbi \
    verdana verdanab verdanai verdanaz webdings wingding";
const POINTS: &str = "vgasys vgafix vgaoem coure courf serife seriff sserife sseriff smalle smallf dosapp ega40woa ega80woa cga40woa cga80woa";
const RUNTIME: &str = "clr.dll clrjit.dll compatjit.dll clrcompression.dll clretwrc.dll mscoreei.dll mscoreeis.dll mscorrc.dll mscordacwks.dll \
    mscordbi.dll mscorpehost.dll mscorpe.dll mscorsecimpl.dll mscorsn.dll fusion.dll Culture.dll nlssorting.dll diasymreader.dll \
    alink.dll peverify.dll SOS.dll System.EnterpriseServices.Thunk.dll System.EnterpriseServices.Wrapper.dll WMINet_Utils.dll \
    csc.exe csc.rsp vbc.exe vbc.rsp jsc.exe cvtres.exe ilasm.exe ngen.exe default.win32manifest InstallUtil.exe RegAsm.exe \
    RegSvcs.exe MSBuild.exe AppLaunch.exe CasPol.exe aspnet_compiler.exe AddInProcess.exe AddInProcess32.exe *.exe.config \
    *.nlp 1033/*.dll";
const OLDER: &str = "mscorwks.dll mscorjit.dll mscordacwks.dll mscordbi.dll mscorrc.dll mscorsn.dll mscorsec.dll mscorpe.dll mscoreei.dll mscorpjt.dll \
    shfusion.dll fusion.dll Culture.dll diasymreader.dll alink.dll cscomp.dll cscompmgd.dll csc.exe csc.rsp vbc.exe vbc.rsp cvtres.exe \
    InstallUtil.exe RegAsm.exe RegSvcs.exe MSBuild.exe AppLaunch.exe CasPol.exe aspnet_compiler.exe jsc.exe ngen.exe \
    default.win32manifest *.exe.config *.nlp 1033/*.dll";
const COMPILED: &[&str] = &[
    "mscorlib",
    "System",
    "System.Core",
    "System.Configuration",
    "System.Xml",
    "System.Xml.Linq",
    "System.Drawing",
    "System.Windows.Forms",
    "System.Numerics",
    "System.Net.Http",
    "System.Security",
    "System.Management",
    "System.Runteb92aa12#",
    "Microsoft.CSharp",
];

const SHELL: &[&str] = &[
    "System.Management.Automation",
    "Microsoft.Management.Infrastructure",
    "Microsoft.PowerShell.ConsoleHost",
    "Microsoft.PowerShell.Security",
    "Microsoft.PowerShell.Commands.Utility",
    "Microsoft.PowerShell.Commands.Management",
    "Microsoft.PowerShell.Commands.Diagnostics",
];

/// Public key tokens of the assemblies that belong to Windows.
const KEYS: [&str; 3] = ["31bf3856ad364e35", "b03f5f7f11d50a3a", "b77a5c561934e089"];
pub const CATALOGUES: &str = "Windows/System32/CatRoot/{F750E6C3-38EE-11D1-85E5-00C04FC295EE}";

fn rare(name: &str) -> bool {
    let n = name.to_lowercase();
    let begins =
        ["system.activities", "system.workflow", "system.data.entity", "system.data.services", "system.servicemodel."];
    let build = ["build", "transactions", "workflow", "visualbasic.activities", "visualbasic.compatibility"];
    n.ends_with(".design")
        || begins.iter().any(|b| n.starts_with(b))
        || n.contains("datavisualization")
        || n.contains("workflowservices")
        || n.strip_prefix("microsoft.").is_some_and(|n| build.iter().any(|b| n.starts_with(b)))
}

fn foreign(name: &str) -> bool {
    let n = name.to_lowercase();
    let of = ["office", "visualstudio", "smartdevice", "virtualization", "hyperv", "hostcompute", "hostguardian"];
    n.ends_with(".resources")
        || n == "vmconnect"
        || n.starts_with("inspectvhd")
        || n.strip_prefix("microsoft.").is_some_and(|n| of.iter().any(|b| n.starts_with(b)))
}

fn like(name: &str, pattern: &str) -> bool {
    if !pattern.contains('*') {
        return name.eq_ignore_ascii_case(pattern);
    }
    let (n, p) = (name.to_lowercase(), pattern.to_lowercase());
    let mut parts = p.split('*');
    let Some(mut left) = n.strip_prefix(parts.next().unwrap()) else { return false };
    let mut parts: Vec<_> = parts.collect();
    let last = parts.pop().unwrap_or_default();
    for p in parts {
        let Some(i) = left.find(p) else { return false };
        left = &left[i + p.len()..]
    }
    left.ends_with(last)
}

struct Item {
    name: String,
    dir: bool,
}

struct Drive<'a> {
    root: &'a Path,
    seen: HashMap<String, Rc<Vec<Item>>>,
    want: BTreeMap<String, (String, String)>,
}

impl Drive<'_> {
    fn list(&mut self, dir: &str) -> Rc<Vec<Item>> {
        if let Some(l) = self.seen.get(dir) {
            return l.clone();
        }
        let all = std::fs::read_dir(self.root.join(dir)).into_iter().flatten().flatten();
        let all = all.filter_map(|e| Some((e.file_type().ok()?, e))).filter(|(t, _)| t.is_file() || t.is_dir());
        let mut l: Vec<_> =
            all.map(|(t, e)| Item { name: e.file_name().to_string_lossy().into_owned(), dir: t.is_dir() }).collect();
        l.sort_by(|a, b| a.name.cmp(&b.name));
        self.seen.entry(dir.into()).or_insert(Rc::new(l)).clone()
    }

    fn find(&mut self, pattern: &str, dirs: bool) -> Vec<String> {
        let mut found = vec![String::new()];
        let parts: Vec<_> = pattern.split('/').collect();
        for (i, p) in parts.iter().enumerate() {
            let want = i + 1 < parts.len() || dirs;
            let mut next = vec![];
            for d in found {
                let up = if d.is_empty() { d.clone() } else { format!("{d}/") };
                next.extend(
                    self.list(&d)
                        .iter()
                        .filter(|e| e.dir == want && like(&e.name, p))
                        .map(|e| format!("{up}{}", e.name)),
                )
            }
            found = next
        }
        found
    }

    fn add(&mut self, place: String, from: String) {
        self.want.entry(place.to_lowercase()).or_insert((place, from));
    }

    fn plain(&mut self, pattern: &str) {
        for p in self.find(pattern, false) {
            self.add(p.clone(), p)
        }
    }

    fn below(&mut self, dir: &str, each: &mut impl FnMut(&str, &str)) {
        for e in self.list(dir).iter() {
            if e.dir {
                self.below(&format!("{dir}/{}", e.name), each)
            } else {
                each(dir, &e.name)
            }
        }
    }
}

#[cfg(windows)]
fn look(p: &Path) -> Option<(u64, u32)> {
    use std::os::windows::io::AsRawHandle;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFileInformationByHandle(h: std::os::windows::io::RawHandle, info: *mut [u32; 13]) -> i32;
    }
    let f = std::fs::File::open(p).ok()?;
    let mut info = [0; 13];
    let ok = unsafe { GetFileInformationByHandle(f.as_raw_handle(), &mut info) } != 0;
    ok.then_some(((info[8] as u64) << 32 | info[9] as u64, info[10]))
}

#[cfg(unix)]
fn look(p: &Path) -> Option<(u64, u32)> {
    let m = std::fs::metadata(p).ok()?;
    Some((m.len(), std::os::unix::fs::MetadataExt::nlink(&m) as u32))
}

fn company(p: &Path) -> Option<String> {
    let b = std::fs::read(p).ok()?;
    Some(Pe::read(&b).ok()?.version(&b)?.1.into_iter().find(|t| t.0 == "CompanyName")?.1)
}

pub fn foreign_there(p: &Path) -> bool {
    look(p).is_some_and(|(_, links)| company(p).map_or(links < 2, |c| !c.starts_with("Microsoft")))
}

pub fn each<T: Send>(n: usize, job: impl Fn(usize) -> T + Sync) -> Vec<T> {
    let next = AtomicUsize::new(0);
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get()).min(16);
    let mut all: Vec<(usize, T)> = std::thread::scope(|s| {
        let work = || {
            let mut own = vec![];
            loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= n {
                    return own;
                }
                own.push((i, job(i)))
            }
        };
        let t: Vec<_> = (0..threads).map(|_| s.spawn(work)).collect();
        t.into_iter().flat_map(|t| t.join().unwrap()).collect()
    });
    all.sort_by_key(|x| x.0);
    all.into_iter().map(|x| x.1).collect()
}

pub fn pick(root: &Path) -> Result<Vec<Picked>, String> {
    let mut d = Drive { root, seen: HashMap::new(), want: BTreeMap::new() };
    if d.find("Windows/System32/ntdll.dll", false).is_empty() {
        return Err(format!("{} has no Windows/System32/ntdll.dll", root.display()));
    }
    let langs: Vec<String> = d
        .find("Windows/System32/*/kernelbase.dll.mui", false)
        .iter()
        .map(|p| p.split('/').nth(2).unwrap().to_string())
        .collect();
    let lang = langs.iter().find(|l| *l == "en-US").or(langs.first()).cloned().unwrap_or("en-US".into());

    // possibly third-party: Windows files have a second hard link or name Microsoft as their company
    let mut ask: Vec<String> = vec![];
    let kind = |n: &str| n.rsplit_once('.').is_some_and(|(_, e)| KINDS.contains(&e.to_lowercase().as_str()));
    let mut own = |d: &mut Drive, dir: &str| {
        for dir in d.find(dir, true) {
            ask.extend(d.list(&dir).iter().filter(|e| !e.dir && kind(&e.name)).map(|e| format!("{dir}/{}", e.name)))
        }
    };
    own(&mut d, "Windows");
    own(&mut d, "Windows/System32/drivers");
    own(&mut d, "Windows/uus/*");
    for sys in ["Windows/System32", "Windows/SysWOW64"] {
        own(&mut d, sys);
        BELOW.iter().for_each(|b| own(&mut d, &format!("{sys}/{b}")))
    }
    for pf in ["Program Files", "Program Files (x86)"] {
        for s in SHARED {
            for dir in d.find(&format!("{pf}/{s}"), true) {
                d.below(&dir, &mut |dir, n| ask.extend(kind(n).then(|| format!("{dir}/{n}"))))
            }
        }
    }
    let mut drivers = HashSet::new();
    d.below("Windows/System32/DriverStore/FileRepository", &mut |_, n| {
        drivers.insert(n.to_lowercase());
    });
    // Windows hard links its own files into WinSxS, but a copied installation loses those links
    let copy = look(&root.join("Windows/System32/ntdll.dll")).is_some_and(|l| l.1 < 2);
    let good = each(ask.len(), |i| {
        let p = root.join(&ask[i]);
        let Some((len, links)) = look(&p).filter(|l| l.0 <= LARGEST) else { return None };
        let driver = drivers.contains(&ask[i].rsplit('/').next().unwrap().to_lowercase());
        if !driver && links > 1 {
            return Some(len);
        }
        company(&p).map_or(copy && !driver, |c| c.starts_with("Microsoft")).then_some(len)
    });

    let mut sizes = HashMap::new();
    for (p, len) in ask.into_iter().zip(good).filter_map(|x| Some((x.0, x.1?))) {
        sizes.insert(p.clone(), len);
        let (dir, name) = p.rsplit_once('/').unwrap();
        d.plain(&format!("{dir}/{lang}/{name}.mui"));
        d.add(p.clone(), p)
    }
    OTHERS.iter().for_each(|p| d.plain(p));
    d.plain(&format!("Windows/{lang}/*.mui"));
    for dir in ["aero", "aero/Shell/NormalColor"] {
        d.plain(&format!("Windows/Resources/Themes/{dir}/{lang}/*.mui"))
    }
    d.plain(&format!("{CATALOGUES}/*.cat"));
    for (now, first) in [("perfc", "perfd"), ("perfh", "perfi")] {
        for from in d.find(&format!("Windows/System32/{first}009.dat"), false) {
            d.add(from.replace(first, now), from)
        }
    }
    FONTS.split_whitespace().for_each(|f| d.plain(&format!("Windows/Fonts/{f}.ttf")));
    POINTS.split_whitespace().for_each(|f| d.plain(&format!("Windows/Fonts/{f}.fon")));

    let net = "Windows/Microsoft.NET";
    let names = |d: &mut Drive, dir: &str| -> Vec<String> {
        d.find(&format!("{dir}/*.dll"), false)
            .iter()
            .map(|p| p[dir.len() + 1..p.len() - 4].to_string())
            .filter(|n| !rare(n))
            .collect()
    };
    for bits in ["32", "64"] {
        let dir = format!("{net}/Framework{}/v4.0.30319", if bits == "64" { bits } else { "" });
        RUNTIME.split_whitespace().for_each(|f| d.plain(&format!("{dir}/{f}")));
        for n in names(&mut d, &dir) {
            d.plain(&format!("{dir}/{n}.dll"));
            ["MSIL", bits].iter().for_each(|k| d.plain(&format!("{net}/assembly/GAC_{k}/{n}/v4.0_*/*")))
        }
        COMPILED.iter().for_each(|n| d.plain(&format!("Windows/assembly/NativeImages_v4.0.30319_{bits}/{n}/*/*")));
        d.plain(&format!("{dir}/WPF/*"));
        let dir = dir.replace("v4.0.30319", "v2.0.50727");
        if !d.find(&format!("{dir}/mscorwks.dll"), false).is_empty() {
            OLDER.split_whitespace().for_each(|f| d.plain(&format!("{dir}/{f}")));
            let more = [
                "System.Core",
                "System.Xml.Linq",
                "System.Data.Linq",
                "System.Data.DataSetExtensions",
                "System.Web.Extensions",
            ];
            for n in names(&mut d, &dir).into_iter().chain(more.map(String::from)) {
                ["MSIL", bits].iter().for_each(|k| d.plain(&format!("Windows/assembly/GAC_{k}/{n}/*__*/*")))
            }
        }
    }
    for kind in ["MSIL", "32", "64"] {
        for e in d.list(&format!("{net}/assembly/GAC_{kind}")).iter().filter(|e| e.dir && !foreign(&e.name)) {
            KEYS.iter().for_each(|k| d.plain(&format!("{net}/assembly/GAC_{kind}/{}/v4.0_*__{k}/*", e.name)))
        }
    }
    for sys in ["System32", "SysWOW64"] {
        let ps = format!("Windows/{sys}/WindowsPowerShell/v1.0");
        for f in ["powershell.exe", "powershell.exe.config", "*.ps1xml", "PSEvents.dll", "pwrshmsg.dll"] {
            d.plain(&format!("{ps}/{f}"))
        }
        d.plain(&format!("{ps}/{lang}/powershell.exe.mui"));
        d.plain(&format!("{ps}/{lang}/*.dll.mui"));
        for n in ["Utility", "Management", "Security", "Diagnostics", "Archive"] {
            for f in ["*.psd1", "*.psm1", &format!("{lang}/*.psd1")] {
                d.plain(&format!("{ps}/Modules/Microsoft.PowerShell.{n}/{f}"))
            }
        }
        for n in [
            "CimCmdlets",
            "Defender",
            "DnsClient",
            "NetAdapter",
            "NetConnection",
            "NetTCPIP",
            "PnpDevice",
            "ScheduledTasks",
            "SmbShare",
            "Storage",
        ] {
            for f in ["*.psd1", "*.psm1", "*.cdxml", "*.ps1xml", "*.dll", &format!("{lang}/*")] {
                d.plain(&format!("{ps}/Modules/{n}/{f}"))
            }
        }
    }
    let mut compiled: HashMap<String, Vec<String>> = HashMap::new();
    for bits in ["32", "64"] {
        d.below(&format!("Windows/assembly/NativeImages_v4.0.30319_{bits}"), &mut |dir, n| {
            if let Some(i) = n.find(".ni.dll") {
                compiled.entry(n[..i].to_lowercase()).or_default().push(format!("{dir}/{n}"))
            }
        })
    }
    let whole = |d: &mut Drive, n: &str| {
        ["MSIL", "32", "64"].iter().for_each(|k| d.plain(&format!("{net}/assembly/GAC_{k}/{n}/v4.0_*/*")));
        compiled.get(&n.to_lowercase()).into_iter().flatten().for_each(|p| d.add(p.clone(), p.clone()))
    };
    SHELL.iter().for_each(|n| whole(&mut d, n));
    // a precompiled assembly is only used when everything it was compiled against is present, which
    // the file next to it lists
    let mut needs = BTreeSet::new();
    for (_, from) in d.want.values().filter(|w| w.1.ends_with(".ni.dll.aux")) {
        let b = std::fs::read(root.join(from)).unwrap_or_default();
        needs.extend(compiled_with(&b))
    }
    needs.iter().for_each(|n: &String| whole(&mut d, n));
    for dir in d.find("Windows/WinSxS/*_microsoft.windows.common-controls_6595b64144ccf1df_*", true) {
        let p: Vec<_> = dir.rsplit('/').next().unwrap().split('_').collect();
        let version: Vec<_> = p[3].split('.').take(2).collect();
        let texts = format!("Windows/WinSxS/{}_microsoft.windows.c..-controls.resources_6595b64144ccf1df_{}.*_{lang}_*/comctl32.dll.mui", p[0], version.join("."));
        if let Some(from) = d.find(&texts, false).pop() {
            d.add(format!("{dir}/{lang}/comctl32.dll.mui"), from)
        }
    }
    for from in d.find(&format!("{net}/Framework*/v*/Config/*.config.default"), false) {
        d.add(from.trim_end_matches(".default").into(), from)
    }

    let list: Vec<_> = d.want.into_values().collect();
    let sizes =
        each(list.len(), |i| sizes.get(&list[i].1).copied().or_else(|| look(&root.join(&list[i].1)).map(|l| l.0)));
    Ok(list.into_iter().zip(sizes).filter_map(|((place, from), len)| Some(Picked { place, from, len: len? })).collect())
}

fn compiled_with(b: &[u8]) -> Vec<String> {
    let t: String = b.iter().map(|c| if c.is_ascii() { *c as char } else { '?' }).collect();
    let mut found = vec![];
    for (i, _) in t.match_indices(", Version=") {
        let name = t[..i].rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.')).next().unwrap();
        let rest = &t[i + 10..];
        let own = rest.split(", ").nth(2).is_some_and(|k| k.starts_with("PublicKeyToken=31bf"));
        if !name.is_empty() && (rest.starts_with('4') || own) {
            found.push(name.into())
        }
    }
    found
}

fn stamp(root: &Path) -> String {
    let when = |d: &str| {
        std::fs::metadata(root.join(d))
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
    };
    let when = |d: &str| when(d).map_or(0, |t| t.as_nanos() / 100);
    let rules = include_bytes!("pick.rs").iter().fold(7u32, |a, b| a.wrapping_mul(16_777_619) ^ *b as u32);
    format!("# {rules:08x} {} {}", when("Windows/System32"), when("Windows/SysWOW64"))
}

pub fn read(root: &Path, list: &Path) -> Option<Vec<Picked>> {
    let t = std::fs::read_to_string(list).ok()?;
    let mut lines = t.lines();
    (lines.next()? == stamp(root)).then_some(())?;
    lines.map(line).collect()
}

pub fn line(l: &str) -> Option<Picked> {
    let (len, p) = l.split_once(' ')?;
    let (place, from) = p.split_once('\t').unwrap_or((p, p));
    Some(Picked { place: place.into(), from: from.into(), len: len.parse().ok()? })
}

pub fn listed(root: &Path, keep: Option<&Path>) -> Result<Vec<Picked>, String> {
    if let Some(l) = keep.and_then(|k| read(root, k)) {
        return Ok(l);
    }
    let head = stamp(root);
    let l = pick(root)?;
    if let Some(k) = keep {
        let more = |p: &Picked| if p.from == p.place { String::new() } else { format!("\t{}", p.from) };
        let t: String = l.iter().map(|p| format!("{} {}{}\n", p.len, p.place, more(p))).collect();
        let part = k.with_extension(format!("{}", std::process::id()));
        let _ = k.parent().map(std::fs::create_dir_all);
        let _ = std::fs::write(&part, format!("{head}\n{t}")).and_then(|_| std::fs::rename(&part, k));
    }
    Ok(l)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn patterns() {
        assert!(like("AMD64_microsoft.windows.gdiplus_6595_1.1", "*_microsoft.windows.gdiplus_*"));
        assert!(
            like("ntdll.dll", "NTDLL.DLL")
                && !like("ntdll.dll.mui", "ntdll.dll")
                && like("a.nls", "*.nls")
                && like("x", "*")
        );
        assert!(!like("ab", "ab*b") && like("abb", "ab*b"));
    }

    #[test]
    fn a_list_goes_there_and_back() {
        let p = Picked { place: "Windows/a b.config".into(), from: "Windows/a b.config.default".into(), len: 7 };
        assert_eq!(line("7 Windows/a b.config\tWindows/a b.config.default"), Some(p));
        assert_eq!(line("9 Windows/x.dll").unwrap().from, "Windows/x.dll");
    }

    #[test]
    fn names_beside_compiled_code() {
        let t = b"\x01\0System.Xml, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089\0\x09Other, Version=2.0.0.0, Culture=neutral, PublicKeyToken=1234\0Shell.X, Version=3.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35";
        assert_eq!(compiled_with(t), ["System.Xml", "Shell.X"]);
    }
}
