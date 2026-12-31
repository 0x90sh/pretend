//! The registry. Its initial content is synthetic, see `hive.txt`.

use super::request::{Req, Sort};
use super::*;
use crate::owner::{self, RID};
use crate::world::World;
use pretend_core::cpu::Profile;
use pretend_keep::Keep;

pub const CALLS: &[(&str, Call)] = &[
    ("CreateKey", |w, m, a| create(w, m, a, a[6])),
    ("CreateKeyTransacted", |w, m, a| create(w, m, a, a[7])),
    ("OpenKey", |w, m, a| open(w, m, a, 0)),
    ("OpenKeyEx", |w, m, a| open(w, m, a, a[3] as u32)),
    ("OpenKeyTransacted", |w, m, a| open(w, m, a, 0)),
    ("OpenKeyTransactedEx", |w, m, a| open(w, m, a, a[3] as u32)),
    ("DeleteKey", delete),
    ("DeleteValueKey", delete_value),
    ("SetValueKey", set_value),
    ("QueryValueKey", query_value),
    ("QueryMultipleValueKey", query_values),
    ("EnumerateValueKey", enum_value),
    ("EnumerateKey", enum_key),
    ("QueryKey", |w, m, a| {
        let (k, _) = w.key(m, a[0], if matches!(a[1] as u32, 3 | 7 | 9..) { 0 } else { 1 })?;
        w.all_faces(m, k);
        describe(w, m, k, a[1] as u32, a[2], a[3], a[4])
    }),
    ("SetInformationKey", set_key),
    ("RenameKey", rename),
    ("FlushKey", |w, m, a| w.key(m, a[0], 0).and(Ok(st::SUCCESS))),
    ("CompressKey", |w, m, a| w.key(m, a[0], 0).and(Ok(st::SUCCESS))),
    ("NotifyChangeKey", |w, m, a| notify(w, m, a[0], &a[1..], None)),
    ("NotifyChangeMultipleKeys", |w, m, a| {
        let other = other_key(w, m, a[0], a[1] as u32, a[2])?;
        notify(w, m, a[0], &a[3..], other)
    }),
    ("QueryOpenSubKeys", |_, m, a| m.cpu.write_u32(a[1], 0).map(|_| 0).map_err(Out::from)),
    ("SaveKey", |_, _, _| Err(Out::St(st::PRIVILEGE_NOT_HELD))),
    ("SaveKeyEx", |_, _, _| Err(Out::St(st::PRIVILEGE_NOT_HELD))),
    ("RestoreKey", |_, _, _| Err(Out::St(st::PRIVILEGE_NOT_HELD))),
    ("LoadKey", |_, _, _| Err(Out::St(st::PRIVILEGE_NOT_HELD))),
    ("LoadKey2", |_, _, _| Err(Out::St(st::PRIVILEGE_NOT_HELD))),
    ("LoadKeyEx", |_, _, _| Err(Out::St(st::PRIVILEGE_NOT_HELD))),
    ("ReplaceKey", |_, _, _| Err(Out::St(st::PRIVILEGE_NOT_HELD))),
    ("UnloadKey", |_, _, _| Err(Out::St(st::PRIVILEGE_NOT_HELD))),
    ("UnloadKey2", |_, _, _| Err(Out::St(st::PRIVILEGE_NOT_HELD))),
    ("InitializeRegistry", |_, _, _| Err(Out::St(st::ACCESS_DENIED))),
    ("FreezeRegistry", |_, _, _| Err(Out::St(st::PRIVILEGE_NOT_HELD))),
    ("ThawRegistry", |_, _, _| Err(Out::St(st::PRIVILEGE_NOT_HELD))),
];

pub const SZ: u32 = 1;
pub const EXPAND: u32 = 2;
pub const BINARY: u32 = 3;
pub const DWORD: u32 = 4;
pub const MULTI: u32 = 7;
pub const QWORD: u32 = 11;

#[derive(Clone, Keep)]
pub struct Value {
    pub name: Arc<str>,
    pub kind: u32,
    pub data: Arc<Vec<u8>>,
}

#[derive(Clone, Keep)]
pub struct Key {
    pub name: Arc<str>,
    pub parent: u32,
    /// Indexed by uppercase name, which is also the order of enumeration.
    pub subs: Arc<BTreeMap<Box<str>, u32>>,
    pub values: Arc<Vec<Value>>,
    pub class: Arc<str>,
    pub written: u64,
    pub gone: bool,
    pub opens: u32,
    pub link: Option<Arc<str>>,
    pub volatile: bool,
    pub flags: u32,
    pub wow: u32,
    pub sd: Option<Arc<Vec<u8>>>,
}

/// A change notification on an open key. The first filter stays in effect until the key is closed; a
/// second key only counts for the call that names it.
#[derive(Clone, Keep)]
struct Watch {
    first: Wish,
    other: Option<Wish>,
    late: bool,
    waits: Vec<Waiter>,
}

#[derive(Clone, Copy, Keep)]
struct Wish {
    key: u32,
    filter: u32,
    tree: bool,
}

#[derive(Clone, Keep)]
struct Waiter {
    other: Option<Wish>,
    req: Req,
    pid: u32,
    tid: u32,
}

#[derive(Clone, Default, Keep)]
pub struct Hive {
    pub keys: Table<Key>,
    root: u32,
    watches: BTreeMap<u32, Watch>,
    wished: BTreeMap<u32, u32>,
    /// Whether the COM classes are loaded. There are many of them, so this happens on first access.
    classes: bool,
    faces: bool,
    runtime: bool,
    times: bool,
    power: bool,
}

const LINES: &str = include_str!("hive.txt");
const FOLDERS: &str = include_str!("folders.txt");
const ZONES: &str = include_str!("zones.txt");
const USERS: &str = r"\Registry\User\";

/// Links that the lookup of one path follows. A link can lead to a path with several links, so a limit for the depth
/// alone allows exponential time.
const MOST_LINKS: u32 = 64;

const PROTOCOLS: &str = r"\Registry\Machine\SYSTEM\ControlSet001\Services\WinSock2\Parameters\Protocol_Catalog9";

fn protocols() -> Vec<Vec<u8>> {
    let mut out = vec![];
    for (family, size, id, text) in
        [(23, 28, "c0b0eaf9d426d011bbbf00aa006c34e4", 60200), (2, 16, "a01a0fe78babcf118ca300805f48a192", 60100)]
    {
        for (i, (flags, how, kind, number, last, longest)) in
            [(0x20066, 8, 1, 6, 0, 0), (0x20609, 8, 2, 17, 0, 65527), (0x20609, 12, 3, 0, 255, 32768)]
                .into_iter()
                .enumerate()
        {
            let id: Vec<u8> = (0..16).map(|i| u8::from_str_radix(&id[i * 2..i * 2 + 2], 16).unwrap()).collect();
            let mut b = Bytes::new().raw(br"%SystemRoot%\system32\mswsock.dll").to(260);
            b = b.u32(flags).raw(&[0; 12]).u32(how).raw(&id).u32(1001 + out.len() as u32).u32(1).raw(&[0; 28]);
            for v in [2, family, size, size, kind, number, last, 0, 0, longest, 0] {
                b = b.u32(v)
            }
            let name = format!(r"@%SystemRoot%\System32\mswsock.dll,-{}", text + i);
            out.push(b.raw(&to_wide(&name)).to(888).0)
        }
    }
    out
}

impl Hive {
    pub fn new(
        cpu: &Profile,
        build: (u16, u16),
        lang: &(u16, String),
        pc: &World,
        there: impl Fn(&str) -> bool,
    ) -> Hive {
        let mut h = Hive::empty();
        services::fill(&mut h);
        devices::fill(&mut h, &pc.me, cpu, build);
        let me = &pc.me;
        let user = token::user_sid(me).text();
        let lsass = info::Around::of(me).number(1028).to_string();
        let mut at = h.root;
        let mut copies = vec![];
        let mut gone = vec![];
        let mut each = vec![];
        let mut skip = false;
        let fill = |s: &str| {
            let s = s
                .replace("{build}", &build.0.to_string())
                .replace("{ubr}", &build.1.to_string())
                .replace("{sid}", &user);
            let s = s
                .replace("{lang}", &lang.1)
                .replace("{lcid}", &lang.0.to_string())
                .replace("{language}", &format!("{:04x}", lang.0));
            let s = s
                .replace("{user}", &me.user)
                .replace("{computer}", &pc.host)
                .replace("{realm}", &me.realm(&pc.host))
                .replace("{domain}", &me.domain)
                .replace("{flat}", &me.flat().unwrap_or_default())
                .replace("{controller}", me.flat().map_or(&*pc.host, |_| crate::owner::CONTROLLER))
                .replace("{home}", &me.home())
                .replace("{ip}", &me.ip.to_string());
            let s = s
                .replace("{card}", &format!("{{{}}}", owner::text(me.card).to_uppercase()))
                .replace("{machine}", &owner::text(me.machine));
            s.replace("{place}", &format!("{:x}", me.place))
                .replace("{product}", &me.product)
                .replace("{mac}", &devices::card(me))
                .replace("{duid}", &obj::hex(&dhcp::duid(me)))
                .replace("{iaid}", &dhcp::iaid(me).to_string())
                .replace("{lsass}", &lsass)
        };
        let mut group = String::new();
        for l in LINES.lines().chain(FOLDERS.lines()).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            let l = fill(l);
            if let Some(file) = l.strip_prefix("when ") {
                skip = !there(file);
                continue;
            }
            if l == "end" || skip {
                skip &= l != "end";
                continue;
            }
            if let Some(p) = l.strip_prefix('[') {
                let p = p.trim_end_matches(']');
                at = match p.strip_prefix('+') {
                    Some(p) => h.make(&format!(r"{group}\{p}")),
                    None => {
                        group = expand(p, &user);
                        h.make(&group)
                    }
                }
            } else if let Some(names) = l.strip_prefix("each ") {
                each = names.split('|').map(|n| n.trim_start_matches('@').to_string()).collect()
            } else if let Some(row) = l.strip_prefix('+') {
                let mut row = row.split('|');
                let path = row.next().unwrap().split('\\');
                let k = path.fold(at, |at, name| h.sub(at, name).unwrap_or_else(|| h.add(at, name, root::INSTALLED)));
                for (n, v) in each.iter().zip(row) {
                    let (kind, data) = parse(v);
                    h.set(k, n, kind, data)
                }
            } else if let Some(c) = l.strip_prefix("copy ") {
                let (from, to) = c.split_once(" to ").unwrap();
                copies.push((expand(from, &user), expand(to, &user)));
            } else if let Some(k) = l.strip_prefix("without ") {
                gone.push(expand(k, &user));
            } else if let Some(to) = l.strip_prefix("link ") {
                h.keys.get_mut(at).unwrap().link = Some(expand(to, &user).as_str().into())
            } else {
                let (name, v) = l.split_once('=').unwrap_or((&l, ""));
                let (kind, data) = parse(v);
                h.set(at, if name == "@" { "" } else { name }, kind, data)
            }
        }
        for i in 0..cpu.cores {
            let k = h.make(&format!(r"\Registry\Machine\HARDWARE\DESCRIPTION\System\CentralProcessor\{i}"));
            h.set(k, "Component Information", BINARY, vec![0; 16]);
            h.set(k, "Identifier", SZ, wide0(&super::root::processor(cpu.model())));
            h.set(k, "Configuration Data", 9, [vec![255; 8], vec![0; 8]].concat());
            h.set(k, "ProcessorNameString", SZ, wide0(cpu.model().brand));
            h.set(k, "VendorIdentifier", SZ, wide0(cpu.model().vendor()));
            h.set(k, "FeatureSet", DWORD, 0x7dcd_fbffu32.to_le_bytes().to_vec());
            h.set(k, "~MHz", DWORD, cpu.model().speeds().0.to_le_bytes().to_vec());
            h.set(k, "Update Revision", BINARY, vec![0, 0, 0, 0, 0x32, 0, 0, 0]);
            h.set(k, "Update Status", DWORD, vec![2, 0, 0, 0]);
            h.set(k, "Previous Update Revision", BINARY, vec![0, 0, 0, 0, 0x2e, 0, 0, 0]);
            h.set(k, "Platform Specific Field 1", DWORD, vec![2, 0, 0, 0]);
        }
        let k = h.make(r"\Registry\Machine\SYSTEM\CurrentControlSet\Control\Session Manager\Environment");
        super::root::processor_env(cpu.model(), cpu.cores).iter().for_each(|(name, v)| h.set(k, name, SZ, wide0(v)));
        h.zones(&user);
        for (i, item) in protocols().into_iter().enumerate() {
            let k = h.make(&format!(r"{PROTOCOLS}\Catalog_Entries64\{:012}", i + 1));
            let name = from_wide(&item[376..]).split('\0').next().unwrap().to_string();
            h.set(k, "PackedCatalogItem", BINARY, item);
            h.set(k, "ProtocolName", SZ, wide0(&name));
        }
        let (name, blob) = crate::tls::cert::Issuer::of(pc.me.chance).blob();
        let k = h.make(&format!(r"\Registry\Machine\SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates\{name}"));
        h.set(k, "Blob", BINARY, blob);
        for (name, blob, microsoft) in crate::tls::cert::usual_roots() {
            let store = if microsoft { "ROOT" } else { "AuthRoot" };
            let k = h
                .make(&format!(r"\Registry\Machine\SOFTWARE\Microsoft\SystemCertificates\{store}\Certificates\{name}"));
            h.set(k, "Blob", BINARY, blob);
        }
        copies.push((format!(r"{PROTOCOLS}\Catalog_Entries64"), format!(r"{PROTOCOLS}\Catalog_Entries")));
        for (from, to) in copies {
            if let Some(from) = h.find(&from) {
                let to = h.make(&to);
                h.copy(from, to)
            }
        }
        for k in gone {
            let (up, name) = k.rsplit_once('\\').unwrap();
            let up = h.make(up);
            Arc::make_mut(&mut h.keys.get_mut(up).unwrap().subs).remove(name.to_uppercase().as_str());
        }
        h
    }

    fn zones(&mut self, user: &str) {
        let mut keys = [[0; 5]; 4];
        for (who, base) in ["HKLM\\SOFTWARE", "HKCU\\Software"].into_iter().enumerate() {
            for (g, kind) in ["Zones", "Lockdown_Zones"].into_iter().enumerate() {
                for (z, k) in keys[who * 2 + g].iter_mut().enumerate() {
                    *k = self.make(&expand(
                        &format!(r"{base}\Microsoft\Windows\CurrentVersion\Internet Settings\{kind}\{z}"),
                        user,
                    ));
                }
            }
        }
        let mut before = "";
        for l in ZONES.lines().filter(|l| !l.starts_with('#')) {
            let text = l.contains('|');
            let mut row = l.split(if text { '|' } else { ' ' });
            let name = row.next().unwrap();
            for (i, v) in row.enumerate().filter(|(_, v)| *v != "-") {
                let (g, z) = if text { ((name == before) as usize, i) } else { (i / 5, i % 5) };
                let (kind, data) = if text {
                    (SZ, wide0(v))
                } else {
                    (DWORD, u32::from_str_radix(v, 16).unwrap().to_le_bytes().to_vec())
                };
                if text || matches!(name, "CurrentLevel" | "Flags") {
                    self.set(keys[2 + g][z], name, kind, data.clone())
                }
                self.set(keys[g][z], name, kind, data)
            }
            before = if text { name } else { "" };
        }
    }

    pub fn empty() -> Hive {
        let mut h = Hive::default();
        h.root = h.keys.add(h.fresh("REGISTRY", 0, root::INSTALLED));
        h
    }

    fn fresh(&self, name: &str, parent: u32, t: u64) -> Key {
        Key {
            name: name.into(),
            parent,
            subs: Default::default(),
            values: Default::default(),
            class: "".into(),
            written: filetime(t),
            gone: false,
            opens: 0,
            link: None,
            volatile: false,
            flags: 0,
            wow: 0,
            sd: None,
        }
    }

    fn copy(&mut self, from: u32, to: u32) {
        let k = self.keys.get(from).unwrap().clone();
        let there: Vec<Arc<str>> = self.keys.get(to).unwrap().values.iter().map(|v| v.name.clone()).collect();
        for v in k.values.iter().filter(|v| !there.iter().any(|t| same(t, &v.name))) {
            self.set(to, &v.name, v.kind, v.data.to_vec())
        }
        for s in k.subs.values() {
            let name = self.keys.get(*s).unwrap().name.clone();
            let n = self.sub(to, &name).unwrap_or_else(|| self.add(to, &name, root::INSTALLED));
            self.copy(*s, n)
        }
    }

    pub fn sub(&self, k: u32, name: &str) -> Option<u32> {
        self.keys.get(k)?.subs.get(name.to_uppercase().as_str()).copied()
    }

    pub fn add(&mut self, parent: u32, name: &str, t: u64) -> u32 {
        let first = if parent == self.root { name.to_uppercase() } else { name.to_string() };
        let k = self.fresh(&first, parent, t);
        let id = self.keys.add(k);
        let p = self.keys.get_mut(parent).unwrap();
        Arc::make_mut(&mut p.subs).insert(name.to_uppercase().into(), id);
        id
    }

    pub fn make(&mut self, path: &str) -> u32 {
        self.make_at(path, &mut { MOST_LINKS })
    }

    fn make_at(&mut self, path: &str, links: &mut u32) -> u32 {
        let mut at = self.root;
        for p in path.split('\\').filter(|p| !p.is_empty()).skip(1) {
            at = match self.sub(at, p) {
                Some(k) => match self.keys.get(k).unwrap().link.clone() {
                    Some(to) if *links > 0 => {
                        *links -= 1;
                        self.make_at(&to, links)
                    }
                    _ => k,
                },
                None => {
                    let days = (self.keys.len() as u64 * 7919) % 97;
                    self.add(at, p, root::INSTALLED + days * 86_400_000_000_000 + self.keys.len() as u64 * 1_310_071)
                }
            }
        }
        at
    }

    pub fn find(&self, path: &str) -> Option<u32> {
        self.walk(path.split('\\').filter(|p| !p.is_empty()).skip(1), true).ok()
    }

    /// The key at the end of `parts`, or the last key that exists and the rest of the path.
    fn walk<'a>(&self, parts: impl Iterator<Item = &'a str>, last: bool) -> Result<u32, (u32, Vec<&'a str>)> {
        self.walk_links(parts, last, &mut { MOST_LINKS })
    }

    fn walk_links<'a>(
        &self,
        parts: impl Iterator<Item = &'a str>,
        last: bool,
        links: &mut u32,
    ) -> Result<u32, (u32, Vec<&'a str>)> {
        let mut at = self.root;
        let mut parts = parts.peekable();
        while let Some(p) = parts.next() {
            let Some(k) = self.sub(at, p) else { return Err((at, std::iter::once(p).chain(parts).collect())) };
            at = k;
            if let Some(to) = self.keys.get(k).and_then(|k| k.link.clone()) {
                if (last || parts.peek().is_some()) && *links > 0 {
                    *links -= 1;
                    let to: Vec<&str> = to.split('\\').filter(|p| !p.is_empty()).skip(1).collect();
                    match self.walk_links(to.into_iter(), true, links) {
                        Ok(k) => at = k,
                        Err(_) => return Err((k, parts.collect())),
                    }
                }
            }
        }
        Ok(at)
    }

    pub fn set(&mut self, k: u32, name: &str, kind: u32, data: Vec<u8>) {
        let Some(k) = self.keys.get_mut(k) else { return };
        let v = Value { name: name.into(), kind, data: Arc::new(data) };
        let list = Arc::make_mut(&mut k.values);
        match list.iter_mut().find(|x| same(&x.name, name)) {
            Some(x) => *x = Value { name: x.name.clone(), ..v },
            None => list.push(v),
        }
    }

    pub fn value(&self, k: u32, name: &str) -> Option<&Value> {
        self.keys.get(k)?.values.iter().find(|x| same(&x.name, name))
    }

    pub fn text(&self, path: &str, name: &str) -> Option<String> {
        let v = self.value(self.find(path)?, name)?;
        Some(from_wide(&v.data).trim_end_matches('\0').to_string())
    }

    pub fn path(&self, k: u32) -> String {
        path_in(&self.keys, k)
    }

    pub fn told_path(&self, k: u32) -> String {
        let p = self.path(k);
        let head = p.match_indices('\\').nth(2).map_or(p.len(), |x| x.0);
        p[..head].to_uppercase() + &p[head..]
    }

    pub fn closed(&mut self, k: u32) {
        let Some(x) = self.keys.get_mut(k) else { return };
        x.opens = x.opens.saturating_sub(1);
        if x.gone && x.opens == 0 {
            self.keys.remove(k);
        }
    }

    fn is_below(&self, mut k: u32, above: u32) -> bool {
        while k != 0 {
            if k == above {
                return true;
            }
            k = self.keys.get(k).map_or(0, |k| k.parent)
        }
        false
    }
}

pub fn same(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b) || !a.is_ascii() && a.to_uppercase() == b.to_uppercase()
}

fn expand(p: &str, user: &str) -> String {
    let (head, rest) = p.split_once('\\').unwrap_or((p, ""));
    let head = match head {
        "HKLM" => r"\Registry\Machine".to_string(),
        "HKCU" => format!("{USERS}{user}"),
        "HKU" => r"\Registry\User".into(),
        "HKCR" => r"\Registry\Machine\SOFTWARE\Classes".into(),
        h => h.into(),
    };
    format!("{head}\\{rest}")
}

/// Parses a value: `d:5`, `x:00ff`, `e:%SystemRoot%`, `m:a|b` and `q:1` are typed, everything else
/// is a string.
pub fn parse(v: &str) -> (u32, Vec<u8>) {
    let hex = |s: &str| (0..s.len() / 2).map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap()).collect();
    let num = |s: &str| match s.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16).unwrap(),
        None => s.parse().unwrap(),
    };
    match v.split_at_checked(2) {
        Some(("d:", n)) => (DWORD, (num(n) as u32).to_le_bytes().to_vec()),
        Some(("q:", n)) => (QWORD, num(n).to_le_bytes().to_vec()),
        Some(("x:", h)) => (BINARY, hex(h)),
        Some(("e:", t)) => (EXPAND, wide0(t)),
        Some(("m:", t)) => (MULTI, t.split('|').filter(|t| !t.is_empty()).flat_map(wide0).chain([0, 0]).collect()),
        _ => (SZ, wide0(v)),
    }
}

pub fn short(p: &str) -> String {
    if let Some(rest) = p.get(..USERS.len()).filter(|h| h.eq_ignore_ascii_case(USERS)).and(p.get(USERS.len()..)) {
        let id = rest.split('\\').next().unwrap();
        if id.starts_with("S-1-5-21-") && id.ends_with(&format!("-{RID}")) {
            return format!("HKCU{}", &rest[id.len()..]);
        }
    }
    for (long, s) in [(r"\Registry\Machine", "HKLM"), (r"\Registry\User", "HKU")] {
        if let (Some(head), Some(rest)) = (p.get(..long.len()), p.get(long.len()..)) {
            if head.eq_ignore_ascii_case(long) && (rest.is_empty() || rest.starts_with('\\')) {
                return format!("{s}{rest}");
            }
        }
    }
    p.into()
}

fn shown(kind: u32, d: &[u8]) -> String {
    match kind {
        SZ | EXPAND | MULTI => format!("{:?}", from_wide(&d[..d.len().min(400)]).trim_end_matches('\0')),
        DWORD if d.len() == 4 => format!("{:#x}", u32::from_le_bytes(d.try_into().unwrap())),
        _ => {
            let hex: Vec<String> = d.iter().take(32).map(|b| format!("{b:02x}")).collect();
            format!("{} bytes {}", d.len(), hex.join(" "))
        }
    }
}

const SHARED: &[&str] = &[
    r"CLASSES\APPID",
    r"CLIENTS",
    r"MICROSOFT\COM3",
    r"MICROSOFT\CRYPTOGRAPHY\CALAIS",
    r"MICROSOFT\CRYPTOGRAPHY\SERVICES",
    r"MICROSOFT\CTF\SYSTEMSHARED",
    r"MICROSOFT\CTF\TIP",
    r"MICROSOFT\DFRG",
    r"MICROSOFT\ENTERPRISECERTIFICATES",
    r"MICROSOFT\EVENTSYSTEM",
    r"MICROSOFT\MSMQ",
    r"MICROSOFT\NON-DRIVER SIGNING",
    r"MICROSOFT\NOTEPAD\DEFAULTFONTS",
    r"MICROSOFT\OLE",
    r"MICROSOFT\RAS",
    r"MICROSOFT\RPC",
    r"MICROSOFT\SHARED TOOLS\MSINFO",
    r"MICROSOFT\SYSTEMCERTIFICATES",
    r"MICROSOFT\TERMSERVLICENSING",
    r"MICROSOFT\TRANSACTION SERVER",
    r"MICROSOFT\WINDOWS\CURRENTVERSION\CONTROL PANEL\CURSORS\SCHEMES",
    r"MICROSOFT\WINDOWS\CURRENTVERSION\EXPLORER\AUTOPLAYHANDLERS",
    r"MICROSOFT\WINDOWS\CURRENTVERSION\EXPLORER\DRIVEICONS",
    r"MICROSOFT\WINDOWS\CURRENTVERSION\EXPLORER\KINDMAP",
    r"MICROSOFT\WINDOWS\CURRENTVERSION\GROUP POLICY",
    r"MICROSOFT\WINDOWS\CURRENTVERSION\POLICIES",
    r"MICROSOFT\WINDOWS\CURRENTVERSION\PREVIEWHANDLERS",
    r"MICROSOFT\WINDOWS\CURRENTVERSION\SETUP",
    r"MICROSOFT\WINDOWS\CURRENTVERSION\TELEPHONY\LOCATIONS",
    r"MICROSOFT\WINDOWS NT\CURRENTVERSION\CONSOLE",
    r"MICROSOFT\WINDOWS NT\CURRENTVERSION\FONTDPI",
    r"MICROSOFT\WINDOWS NT\CURRENTVERSION\FONTLINK",
    r"MICROSOFT\WINDOWS NT\CURRENTVERSION\FONTMAPPER",
    r"MICROSOFT\WINDOWS NT\CURRENTVERSION\FONTS",
    r"MICROSOFT\WINDOWS NT\CURRENTVERSION\FONTSUBSTITUTES",
    r"MICROSOFT\WINDOWS NT\CURRENTVERSION\GRE_INITIALIZE",
    r"MICROSOFT\WINDOWS NT\CURRENTVERSION\IMAGE FILE EXECUTION OPTIONS",
    r"MICROSOFT\WINDOWS NT\CURRENTVERSION\LANGUAGE PACK",
    r"MICROSOFT\WINDOWS NT\CURRENTVERSION\NETWORKCARDS",
    r"MICROSOFT\WINDOWS NT\CURRENTVERSION\PERFLIB",
    r"MICROSOFT\WINDOWS NT\CURRENTVERSION\PORTS",
    r"MICROSOFT\WINDOWS NT\CURRENTVERSION\PRINT",
    r"MICROSOFT\WINDOWS NT\CURRENTVERSION\PROFILELIST",
    r"MICROSOFT\WINDOWS NT\CURRENTVERSION\TIME ZONES",
    r"POLICIES",
    r"REGISTEREDAPPLICATIONS",
    r"WOW6432NODE",
];

const OWN_CLASSES: &[&str] = &["CLSID", "DIRECTSHOW", "INTERFACE", "MEDIA TYPE", "MEDIAFOUNDATION", "TYPELIB"];

/// The rest of `path` below `up`, which is empty or starts with a backslash. Only ASCII letters match in both cases:
/// other letters can have a different length in the other case, so that a position in a converted copy is wrong here.
pub fn below<'a>(path: &'a str, up: &str) -> Option<&'a str> {
    let (head, rest) = path.split_at_checked(up.len())?;
    (head.eq_ignore_ascii_case(up) && (rest.is_empty() || rest.starts_with('\\'))).then_some(rest)
}

/// Keys below `WOW6432Node` that are shared with 64-bit programs. 32-bit libraries spell out this
/// name themselves.
fn shared(p: &str) -> Option<String> {
    let rest = below(p, r"\REGISTRY\MACHINE\SOFTWARE\WOW6432NODE")?.trim_start_matches('\\');
    let whole = |d: &&str| !d.starts_with("CLASSES") && !d.starts_with("WOW");
    SHARED
        .iter()
        .filter(|d| whole(d))
        .any(|d| below(rest, d).is_some())
        .then(|| format!(r"\Registry\Machine\SOFTWARE\{rest}"))
}

fn redirect(p: &str) -> Option<String> {
    if let Some(rest) = below(p, r"\REGISTRY\MACHINE\SOFTWARE\WOW6432NODE\WOW6432NODE") {
        return Some(format!(r"\Registry\Machine\SOFTWARE\WOW6432Node{rest}"));
    }
    let tail = below(p, r"\REGISTRY\MACHINE\SOFTWARE")?;
    let rest = tail.trim_start_matches('\\');
    if SHARED.iter().any(|d| below(rest, d).is_some()) {
        return None;
    }
    if let Some(rest) = below(rest, "CLASSES") {
        let first = rest.trim_start_matches('\\').split('\\').next().unwrap();
        let own = OWN_CLASSES.iter().any(|c| c.eq_ignore_ascii_case(first));
        return own.then(|| format!(r"\Registry\Machine\SOFTWARE\Classes\WOW6432Node{rest}"));
    }
    Some(format!(r"\Registry\Machine\SOFTWARE\WOW6432Node{tail}"))
}

const WANT_64: u32 = 0x100;
const WANT_32: u32 = 0x200;

pub fn path_in(keys: &Table<Key>, k: u32) -> String {
    let parts: Vec<_> = std::iter::successors(keys.get(k), |k| keys.get(k.parent)).map(|k| k.name.clone()).collect();
    parts.iter().rev().fold(String::new(), |s, p| s + "\\" + p)
}

const FACE: usize = 12;
const BACKUP: u32 = 4;

impl Windows {
    fn key(&self, m: &Machine, h: u64, access: u32) -> Result<(u32, u32), Out> {
        let e = self.handle(m, h)?;
        let k = kind_of!(self, e.obj, Ob::Key(k) => *k)?;
        if Self::too_little(m, e.access, access) {
            return Err(Out::St(st::ACCESS_DENIED));
        }
        if self.reg.keys.get(k).is_none_or(|k| k.gone) {
            return Err(Out::St(st::KEY_DELETED));
        }
        if self.txn.over(e.obj) {
            return Err(Out::St(st::TRANSACTION_NOT_ACTIVE));
        }
        Ok((k, e.access))
    }

    pub fn fill_late(&mut self, m: &mut Machine, path: &str) {
        let face = path.as_bytes().windows(FACE).position(|p| p.eq_ignore_ascii_case(br"\Interface\{"));
        if face.is_none() && self.reg.classes && self.reg.runtime && self.reg.times && self.reg.power {
            return;
        }
        let was = self.view(m, 0);
        self.fill_now(m, &path.to_ascii_uppercase(), face);
        self.view(m, was);
    }

    fn fill_now(&mut self, m: &mut Machine, path: &str, face: Option<usize>) {
        if !self.reg.power && path.contains(r"\CONTROL\POWER") {
            self.reg.power = true;
            power::fill(&mut self.reg)
        }
        if !self.reg.times && path.contains(r"\CURRENTVERSION\TIME ZONES") {
            self.reg.times = true;
            let names = format!("/C:/Windows/System32/{}/tzres.dll.mui", self.sys.lang.1);
            let names = m.sys.world.files.find(&names).and_then(|id| m.file_whole(id));
            times::fill(&mut self.reg, names.as_ref().map(|d| &d[..]))
        }
        let there = |f: &str| m.sys.world.files.find(&format!("/{}", f.replace('\\', "/"))).is_some();
        if !self.reg.classes && path.contains(r"\SOFTWARE\CLASSES") {
            self.reg.classes = true;
            classes::fill(&mut self.reg, there)
        }
        if !self.reg.runtime && path.contains(r"\MICROSOFT\WINDOWSRUNTIME") {
            self.reg.runtime = true;
            classes::runtime(&mut self.reg, there)
        }
        if let Some(at) = face.filter(|_| self.reg.classes && !self.reg.faces) {
            classes::faces(&mut self.reg, path.get(at + FACE - 1..at + FACE + 37))
        }
    }

    fn all_faces(&mut self, m: &mut Machine, k: u32) {
        let interfaces = |k: &Key| same(&k.name, "Interface");
        if self.reg.classes && !self.reg.faces && self.reg.keys.get(k).is_some_and(interfaces) {
            self.reg.faces = true;
            let was = self.view(m, 0);
            classes::faces(&mut self.reg, None);
            self.view(m, was);
        }
    }

    fn key_path(&self, m: &Machine, at: &Attr, access: u32) -> Result<String, Out> {
        let name = at.name.as_deref().unwrap_or("");
        let path = if at.root == 0 {
            if !name.get(..9).is_some_and(|n| n.eq_ignore_ascii_case("\\Registry"))
                || name.as_bytes().get(9).is_some_and(|c| *c != b'\\')
            {
                return Err(Out::St(if name.starts_with('\\') {
                    st::OBJECT_TYPE_MISMATCH
                } else {
                    st::OBJECT_PATH_SYNTAX_BAD
                }));
            }
            name.to_string()
        } else {
            let (k, _) = self.key(m, at.root as u64, 0)?;
            if name.starts_with('\\') {
                return Err(Out::St(st::OBJECT_PATH_SYNTAX_BAD));
            }
            format!("{}\\{name}", self.reg.path(k))
        };
        Ok(self.key_view(m, path, access))
    }

    pub fn key_view(&self, m: &Machine, path: String, access: u32) -> String {
        let narrow = self.procs.get(&m.pid()).is_some_and(|p| p.bits == 32);
        let other = if access & WANT_32 != 0 || narrow && access & WANT_64 == 0 { redirect(&path) } else { None };
        other.or_else(|| shared(&path)).unwrap_or(path)
    }

    fn give_key(&mut self, m: &mut Machine, a: &A, at: &Attr, k: u32, rights: (u32, u32)) -> Result<(), Out> {
        let (access, wished) = rights;
        self.reg.keys.get_mut(k).unwrap().opens += 1;
        let id = self.new_obj(Ob::Key(k));
        if wished != 0 {
            self.reg.wished.insert(id, wished);
        }
        let h = self.new_handle(m, id, access & !(WANT_32 | WANT_64), at.flags);
        m.cpu.write_u64(a[0], h)?;
        Ok(())
    }

    pub fn key_handle(&mut self, m: &mut Machine, path: &str, access: u32) -> Result<u64, Out> {
        let k = self.reg.find(path).ok_or(Out::St(st::OBJECT_NAME_NOT_FOUND))?;
        let real = self.key_access(m, k, access, 0)?;
        self.reg.keys.get_mut(k).unwrap().opens += 1;
        let id = self.new_obj(Ob::Key(k));
        Ok(self.new_handle(m, id, real, 0))
    }

    pub fn key_access(&self, m: &Machine, k: u32, want: u32, options: u32) -> Result<u32, Out> {
        let want = want & !(WANT_32 | WANT_64);
        let t = self.acting(m);
        // REG_OPTION_BACKUP_RESTORE bypasses the ACL for holders of the backup or restore privilege
        if options & BACKUP != 0 && (t.may(token::BACKUP) || t.may(token::RESTORE)) {
            let read = if t.may(token::BACKUP) { 0x102_0019 } else { 0 };
            return Ok(read | if t.may(token::RESTORE) { 0x10f_0006 } else { 0 });
        }
        self.judge(m, &self.key_sd(m, k), want, &kinds::map("Key"), 0).map_err(|o| match o {
            Out::St(st::PRIVILEGE_NOT_HELD) => Out::St(st::ACCESS_DENIED),
            o => o,
        })
    }

    fn only_a_copy(&self, m: &Machine, h: u64) -> Result<Option<u32>, Out> {
        let (k, access) = self.key(m, h, 0)?;
        let wished = self.reg.wished.get(&self.handle(m, h)?.obj).map_or(0, |w| secure::widen(&kinds::map("Key"), *w));
        Ok((access & 2 == 0 && wished & 2 != 0).then_some(k))
    }

    /// Notifies everyone who watches the key. `what` is 1 for names and 4 for values.
    pub fn key_changed(&mut self, m: &mut Machine, k: u32, what: u32) {
        // changes in a transaction are reported and timestamped when it commits
        if self.txn.inside() {
            return;
        }
        let now = m.unix();
        if let Some(k) = self.reg.keys.get_mut(k) {
            k.written = filetime(now)
        }
        let hits = |x: &Wish| x.filter & what != 0 && (x.key == k || x.tree && self.reg.is_below(k, x.key));
        let hit: Vec<u32> = self.reg.watches.iter().filter(|(_, x)| hits(&x.first)).map(|x| *x.0).collect();
        let second: Vec<Wish> = self
            .reg
            .watches
            .values()
            .flat_map(|x| x.waits.iter().filter_map(|x| x.other).chain(x.other))
            .filter(hits)
            .collect();
        for id in hit {
            self.tell_watch(m, id, st::NOTIFY_ENUM_DIR)
        }
        self.tell_second(m, |x| second.iter().any(|s| (s.key, s.filter, s.tree) == (x.key, x.filter, x.tree)))
    }

    fn tell_second(&mut self, m: &mut Machine, hit: impl Fn(&Wish) -> bool) {
        let mut told = vec![];
        for x in self.reg.watches.values_mut() {
            x.late |= x.other.take_if(|o| hit(o)).is_some();
            let (go, stay) = std::mem::take(&mut x.waits).into_iter().partition(|x| x.other.as_ref().is_some_and(&hit));
            x.waits = stay;
            told.extend::<Vec<Waiter>>(go)
        }
        self.tell_waiters(m, told, st::NOTIFY_ENUM_DIR)
    }

    fn tell_watch(&mut self, m: &mut Machine, id: u32, status: u32) {
        let Some(x) = self.reg.watches.get_mut(&id) else { return };
        let waits = std::mem::take(&mut x.waits);
        x.late |= waits.is_empty();
        self.tell_waiters(m, waits, status)
    }

    fn tell_waiters(&mut self, m: &mut Machine, waits: Vec<Waiter>, status: u32) {
        for x in waits {
            self.put_iosb(m, x.pid, &x.req, status, 0, true);
            if x.req.event != 0 {
                self.set_event(m, x.req.event);
                self.unref(m, x.req.event)
            }
            if x.req.apc > 1 {
                self.queue_apc(m, x.tid, Apc { routine: x.req.apc, args: [x.req.context, x.req.to, 0], special: false })
            }
        }
    }

    pub fn key_closed(&mut self, m: &mut Machine, id: u32) {
        self.tell_watch(m, id, st::NOTIFY_CLEANUP);
        self.reg.watches.remove(&id);
        self.reg.wished.remove(&id);
        self.key_object_gone(m, id)
    }

    pub fn key_news(&self, id: u32) -> bool {
        self.reg.watches.get(&id).is_none_or(|x| x.late)
    }

    pub fn drop_key(&mut self, m: &mut Machine, k: u32) {
        let Some(x) = self.reg.keys.get(k) else { return };
        let (up, name, path, subs) = (x.parent, x.name.clone(), self.reg.path(k), x.subs.clone());
        self.others_lose(m, k, txn::WHOLE);
        subs.values().for_each(|s| self.drop_key(m, *s));
        let x = self.reg.keys.get_mut(k).unwrap();
        x.gone = true;
        if x.opens == 0 {
            self.reg.keys.remove(k);
        }
        if let Some(p) = self.reg.keys.get_mut(up) {
            Arc::make_mut(&mut p.subs).remove(name.to_uppercase().as_str());
        }
        self.key_is_gone(m, k);
        self.key_changed(m, up, 1);
        self.note_key(m, "deleted registry key", short(&path))
    }

    pub fn key_is_gone(&mut self, m: &mut Machine, k: u32) {
        if self.txn.inside() {
            return;
        }
        let hit: Vec<u32> = self.reg.watches.iter().filter(|(_, x)| x.first.key == k).map(|x| *x.0).collect();
        hit.iter().for_each(|x| self.tell_watch(m, *x, st::NOTIFY_CLEANUP));
        self.tell_second(m, |x| x.key == k)
    }

    pub fn make_key(
        &mut self,
        m: &mut Machine,
        path: &str,
        options: u32,
        given: Option<&secure::Sd>,
        class: &str,
    ) -> Result<(u32, bool), Out> {
        self.fill_late(m, path);
        let parts = path.split('\\').filter(|p| !p.is_empty()).skip(1);
        let (up, rest) = match self.reg.walk(parts, options & 8 == 0) {
            Ok(k) => return Ok((k, false)),
            Err((_, rest)) if rest.len() > 1 => return Err(Out::St(st::OBJECT_NAME_NOT_FOUND)),
            Err(x) => x,
        };
        let above = self.reg.path(up);
        if up == self.reg.root
            || above.eq_ignore_ascii_case(r"\Registry\Machine")
            || above.eq_ignore_ascii_case(r"\Registry\User")
        {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        self.key_access(m, up, if options & 2 != 0 { 0x24 } else { 4 }, options)?;
        let sd = secure::fresh(&self.acting(m), given, Some(&self.key_sd(m, up)), "Key", true)?;
        if self.reg.keys.get(up).is_some_and(|k| k.volatile) && options & 1 == 0 {
            return Err(Out::St(st::CHILD_MUST_BE_VOLATILE));
        }
        if rest[0].len() > 510 || self.reg.keys.len() > 200_000 {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        self.claim_new_key(m, up, rest[0])?;
        let now = m.unix();
        m.sys.world.files.may_name()?;
        let above_flags = self.reg.keys.get(up).map_or(0, |k| k.flags);
        let k = self.reg.add(up, rest[0], now);
        let x = self.reg.keys.get_mut(k).unwrap();
        x.class = class.into();
        x.sd = Some(Arc::new(sd.bytes(0x1f)));
        x.volatile = options & 1 != 0;
        x.flags = if above_flags & redirect::BELOW_TOO != 0 { above_flags } else { 0 };
        if options & 2 != 0 {
            x.link = Some("".into())
        }
        self.key_changed(m, up, 1);
        let p = short(&self.reg.path(k));
        self.note_key(m, "created registry key", p);
        Ok((k, true))
    }

    pub fn drop_value(&mut self, m: &mut Machine, k: u32, name: &str) -> bool {
        self.others_lose(m, k, txn::VALUES);
        let list = Arc::make_mut(&mut self.reg.keys.get_mut(k).unwrap().values);
        let Some(i) = list.iter().position(|v| same(&v.name, name)) else { return false };
        list.remove(i);
        self.key_changed(m, k, 4);
        let p = short(&self.reg.path(k));
        self.note_key(m, "deleted registry value", format!("{p}\\{name}"));
        true
    }

    pub fn write_value(&mut self, m: &mut Machine, k: u32, name: &str, kind: u32, b: Vec<u8>) {
        self.others_lose(m, k, txn::VALUES);
        let p = short(&self.reg.path(k));
        let shown = format!("{p}\\{} = {}", if name.is_empty() { "(default)" } else { name }, shown(kind, &b));
        self.reg.set(k, name, kind, b);
        self.key_changed(m, k, 4);
        self.note_key(m, "set registry value", shown)
    }

    fn note_key(&mut self, m: &mut Machine, what: &'static str, text: String) {
        m.event(What::File { what: what.into(), path: text.into() })
    }
}

fn open(w: &mut Windows, m: &mut Machine, a: &A, options: u32) -> R {
    m.cpu.probe_write(a[0], 8)?;
    let at = attr(m, a[2])?;
    let access = a[1] as u32;
    let path = w.key_path(m, &at, access)?;
    w.fill_late(m, &path);
    let last = options & 8 == 0;
    let parts = path.split('\\').filter(|p| !p.is_empty()).skip(1);
    let k = match w.reg.walk(parts, last) {
        Ok(k) => k,
        Err(_) if w.own_key(m, &path).is_some() => w.own_key(m, &path).unwrap(),
        Err((up, rest)) => {
            let below = w.reg.keys.get(up).is_some_and(|k| same(&k.name, "CLSID"));
            let whole = |id: &str| w.reg.find(&format!(r"\Registry\Machine\SOFTWARE\Classes\CLSID\{id}")).is_some();
            if below && rest.first().is_some_and(|id| classes::missing(id) && !whole(id)) {
                let id = rest[0].to_uppercase();
                w.partial(m, format!("COM class {id} is part of Windows, but not installed in this configuration"))
            }
            return Err(Out::St(st::OBJECT_NAME_NOT_FOUND));
        }
    };
    let rights = w.rights_or_copy(m, k, access, options)?;
    w.give_key(m, a, &at, k, rights)?;
    Ok(st::SUCCESS)
}

fn create(w: &mut Windows, m: &mut Machine, a: &A, disposition: u64) -> R {
    let (class, options) = (a[4], a[5] as u32);
    if options & !0x7f != 0 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    m.cpu.probe_write(a[0], 8)?;
    if disposition != 0 {
        m.cpu.probe_write(disposition, 4)?;
    }
    let at = attr(m, a[2])?;
    let access = a[1] as u32;
    let class = if class == 0 { String::new() } else { text(m, class)? };
    let path = w.key_path(m, &at, access)?;
    let given = secure::given(m, &at)?;
    let path = w.place_for_copy(m, &path)?.unwrap_or(path);
    let (k, made) = w.make_key(m, &path, options, given.as_ref(), &class)?;
    let rights = if made { (access & !(WANT_32 | WANT_64), 0) } else { w.rights_or_copy(m, k, access, options)? };
    w.give_key(m, a, &at, k, rights)?;
    if disposition != 0 {
        m.cpu.write_u32(disposition, if made { 1 } else { 2 })?;
    }
    Ok(st::SUCCESS)
}

fn delete(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let (k, _) = w.key(m, a[0], 0x1_0000)?;
    w.key_is_free(k, txn::WHOLE)?;
    let x = w.reg.keys.get(k).unwrap();
    if !x.subs.is_empty() {
        return Err(Out::St(st::CANNOT_DELETE));
    }
    let up = x.parent;
    w.claim_key(m, k, txn::WHOLE)?;
    w.claim_key(m, up, txn::BELOW)?;
    w.drop_key(m, k);
    Ok(st::SUCCESS)
}

fn rename(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let (k, _) = w.key(m, a[0], 6)?;
    let new = text(m, a[1])?;
    let x = w.reg.keys.get(k).unwrap();
    let (up, old) = (x.parent, x.name.clone());
    if w.txn.inside() {
        return Err(Out::St(st::NOT_IMPLEMENTED));
    }
    if new.is_empty() || new.contains('\\') {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    if w.reg.sub(up, &new).is_some() {
        return Err(Out::St(st::CANNOT_DELETE));
    }
    w.claim_key(m, k, txn::WHOLE)?;
    w.claim_new_key(m, up, &new)?;
    let p = w.reg.keys.get_mut(up).ok_or(Out::St(st::ACCESS_DENIED))?;
    let subs = Arc::make_mut(&mut p.subs);
    subs.remove(old.to_uppercase().as_str());
    subs.insert(new.to_uppercase().into(), k);
    w.reg.keys.get_mut(k).unwrap().name = new.as_str().into();
    w.key_changed(m, up, 1);
    let p = short(&w.reg.path(k));
    w.note_key(m, "renamed registry key", format!("{p} (was {old})"));
    Ok(st::SUCCESS)
}

fn set_value(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, name, _, kind, data, size, ..] = *a;
    let k = match w.only_a_copy(m, h)? {
        Some(k) => w.make_copy(m, k)?,
        None => w.key(m, h, 2)?.0,
    };
    let name = if name == 0 { String::new() } else { text(m, name)? };
    if size as u32 > 1 << 24 {
        return Err(Out::St(st::INSUFFICIENT_RESOURCES));
    }
    m.may_write(size as u32 as u64 + name.len() as u64 + 100)?;
    let b = m.cpu.read_vec(data, size as u32 as usize)?;
    let kind = kind as u32;
    w.claim_key(m, k, txn::VALUES)?;
    if kind == 6 && name.eq_ignore_ascii_case("SymbolicLinkValue") {
        w.reg.keys.get_mut(k).unwrap().link = Some(from_wide(&b).as_str().into())
    }
    w.write_value(m, k, &name, kind, b);
    Ok(st::SUCCESS)
}

fn delete_value(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let name = text(m, a[1])?;
    let there = match w.only_a_copy(m, a[0])? {
        Some(k) => {
            let own = w.own_key(m, &w.reg.path(k)).filter(|k| w.reg.value(*k, &name).is_some());
            if own.is_none() && w.reg.value(k, &name).is_some() {
                return Err(Out::St(st::ACCESS_DENIED));
            }
            own
        }
        None => Some(w.key(m, a[0], 2)?.0),
    };
    if let Some(k) = there.filter(|k| w.reg.value(*k, &name).is_some()) {
        w.claim_key(m, k, txn::VALUES)?
    }
    if !there.is_some_and(|k| w.drop_value(m, k, &name)) {
        return Err(Out::St(st::OBJECT_NAME_NOT_FOUND));
    }
    Ok(st::SUCCESS)
}

fn part(m: &mut Machine, buf: u64, size: u64, needed: u64, b: &[u8], least: usize) -> R {
    let size = size as u32 as usize;
    if needed != 0 {
        m.cpu.write_u32(needed, b.len() as u32)?;
    }
    if size < least {
        return Err(Out::St(st::BUFFER_TOO_SMALL));
    }
    m.cpu.write(buf, &b[..size.min(b.len())])?;
    Ok(if size < b.len() { st::BUFFER_OVERFLOW } else { st::SUCCESS })
}

fn give_value(m: &mut Machine, v: &Value, class: u32, buf: u64, size: u64, needed: u64) -> R {
    let name = to_wide(&v.name);
    let (n, len) = (name.len() as u32, v.data.len() as u32);
    let (b, least) = match class {
        0 => (Bytes::new().u32(0).u32(v.kind).u32(n).raw(&name), 12),
        1 | 3 => {
            let at = (20 + name.len()).next_multiple_of(if class == 3 { 8 } else { 4 });
            (Bytes::new().u32(0).u32(v.kind).u32(at as u32).u32(len).u32(n).raw(&name).to(at).raw(&v.data), 20)
        }
        2 => (Bytes::new().u32(0).u32(v.kind).u32(len).raw(&v.data), 12),
        4 => (Bytes::new().u32(v.kind).u32(len).raw(&v.data), 8),
        _ => return Err(Out::St(st::INVALID_PARAMETER)),
    };
    part(m, buf, size, needed, &b.0, least)
}

fn query_value(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let (k, _) = w.key(m, a[0], 1)?;
    let name = if a[1] == 0 { String::new() } else { text(m, a[1])? };
    let v = w
        .seen_key(m, k)
        .values
        .iter()
        .find(|v| same(&v.name, &name))
        .cloned()
        .ok_or(Out::St(st::OBJECT_NAME_NOT_FOUND))?;
    give_value(m, &v, a[2] as u32, a[3], a[4], a[5])
}

fn enum_value(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let (k, _) = w.key(m, a[0], 1)?;
    let v = w.seen_key(m, k).values.get(a[1] as u32 as usize).cloned().ok_or(Out::St(st::NO_MORE_ENTRIES))?;
    give_value(m, &v, a[2] as u32, a[3], a[4], a[5])
}

/// Nothing is written if a value is missing. If the buffer is too small, it gets the values up to the first one that
/// does not fit, and the entries of the others are cleared.
fn query_values(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    const MOST: u32 = 0x1_0000;
    let [h, list, count, buf, size_at, needed, ..] = *a;
    let (k, _) = w.key(m, h, 1)?;
    if count as u32 > MOST {
        return Err(Out::St(st::INSUFFICIENT_RESOURCES));
    }
    let room = m.cpu.read_u32(size_at)? as u64;
    let entry = |i: u64| list.wrapping_add(i * 24);
    let seen = w.seen_key(m, k);
    // a search through all values for each name would be quadratic
    let mut names: BTreeMap<String, Vec<&Value>> = BTreeMap::new();
    seen.values.iter().for_each(|v| names.entry(v.name.to_uppercase()).or_default().push(v));
    let mut found: Vec<&Value> = vec![];
    for i in 0..count as u32 as u64 {
        let p = m.cpu.read_u64(entry(i))?;
        let name = text(m, p)?;
        let Some(v) = names.get(&name.to_uppercase()).and_then(|all| all.iter().find(|v| same(&v.name, &name))) else {
            if needed != 0 {
                m.cpu.write_u32(needed, 0)?
            }
            return Err(Out::St(st::OBJECT_NAME_NOT_FOUND));
        };
        found.push(v)
    }
    let (mut end, mut used) = (0u64, 0u64);
    for (i, v) in (0..).zip(&found) {
        let at = end.next_multiple_of(4);
        let gap = (at - end) as usize;
        end = at + v.data.len() as u64;
        let told = if end <= room {
            m.cpu.write(buf.wrapping_add(used), &[0; 4][..gap])?;
            m.cpu.write(buf.wrapping_add(at), &v.data)?;
            used = end;
            Bytes::new().u32(v.data.len() as u32).u32(at as u32).u32(v.kind)
        } else {
            Bytes::new().to(12)
        };
        m.cpu.write(entry(i).wrapping_add(8), &told.0)?
    }
    if !found.is_empty() {
        m.cpu.write_u32(size_at, used as u32)?
    }
    if needed != 0 {
        // as on Windows, the sum is cut to 32 bits
        m.cpu.write_u32(needed, end as u32)?
    }
    Ok(if end > room { st::BUFFER_OVERFLOW } else { st::SUCCESS })
}

fn enum_key(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let (k, _) = w.key(m, a[0], 8)?;
    w.all_faces(m, k);
    let s = w.seen_key(m, k).subs.values().nth(a[1] as u32 as usize).copied().ok_or(Out::St(st::NO_MORE_ENTRIES))?;
    if a[2] as u32 > 2 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    describe(w, m, s, a[2] as u32, a[3], a[4], a[5])
}

fn describe(w: &Windows, m: &mut Machine, k: u32, class: u32, buf: u64, size: u64, needed: u64) -> R {
    let x = w.seen_key(m, k);
    let (name, group) = (to_wide(&x.name), to_wide(&x.class));
    let wide = |s: &str| s.encode_utf16().count() as u32 * 2;
    let subs = || x.subs.values().filter_map(|s| w.reg.keys.get(*s));
    let longest_sub = subs().map(|s| wide(&s.name)).max().unwrap_or(0);
    let longest_name = x.values.iter().map(|v| wide(&v.name)).max().unwrap_or(0);
    let longest_data = x.values.iter().map(|v| v.data.len() as u32).max().unwrap_or(0);
    let none = u32::MAX;
    let (b, least) = match class {
        0 => (Bytes::new().u64(x.written).u32(0).u32(name.len() as u32).raw(&name), 16),
        1 => {
            let at = (24 + name.len()).next_multiple_of(4) as u32;
            let b = Bytes::new()
                .u64(x.written)
                .u32(0)
                .u32(if group.is_empty() { none } else { at })
                .u32(group.len() as u32)
                .u32(name.len() as u32)
                .raw(&name);
            (if group.is_empty() { b } else { b.to(at as usize).raw(&group) }, 24)
        }
        2 => {
            let b = Bytes::new()
                .u64(x.written)
                .u32(0)
                .u32(if group.is_empty() { none } else { 44 })
                .u32(group.len() as u32);
            let b = b.u32(x.subs.len() as u32).u32(longest_sub).u32(subs().map(|s| wide(&s.class)).max().unwrap_or(0));
            (b.u32(x.values.len() as u32).u32(longest_name).u32(longest_data).raw(&group), 44)
        }
        3 => {
            let p = to_wide(&w.reg.told_path(k));
            (Bytes::new().u32(p.len() as u32).raw(&p), 4)
        }
        4 => {
            let b =
                Bytes::new().u64(x.written).u32(0).u32(x.subs.len() as u32).u32(longest_sub).u32(x.values.len() as u32);
            (b.u32(longest_name).u32(longest_data).u32(name.len() as u32).to(40), 40)
        }
        5 => (Bytes::new().u32(x.wow).u32(x.volatile as u32).u32(w.key_flags(k)), 12),
        6 => (Bytes::new().u32(w.about_copies(m, k)), 4),
        7 => (Bytes::new().u32(0), 4),
        8 => (Bytes::new().u32(w.reg.path(k).get(..17).is_some_and(|p| same(p, r"\REGISTRY\Machine")) as u32), 4),
        9 => (Bytes::new().u32(0), 4),
        _ => return Err(Out::St(st::INVALID_PARAMETER)),
    };
    part(m, buf, size, needed, &b.0, least)
}

fn set_key(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let (k, _) = w.key(m, a[0], 0)?;
    let b = m.cpu.read_vec(a[2], (a[3] as usize).min(64))?;
    if (a[1] as u32) < 3 {
        w.claim_key(m, k, txn::VALUES)?
    }
    match a[1] as u32 {
        0 if b.len() == 8 => {
            w.key(m, a[0], 2)?;
            w.reg.keys.get_mut(k).unwrap().written = u64::from_le_bytes(b.try_into().unwrap())
        }
        1 if b.len() == 4 => w.reg.keys.get_mut(k).unwrap().wow = u32::from_le_bytes(b.try_into().unwrap()),
        2 if b.len() == 4 => w.reg.keys.get_mut(k).unwrap().flags = u32::from_le_bytes(b.try_into().unwrap()),
        3 | 4 if b.len() == 4 => {
            if b != [0; 4] {
                w.partial(m, "virtualization and debug flags of a registry key are not stored")
            }
        }
        5 if b.len() == 4 => {}
        6.. => return Err(Out::St(st::INVALID_INFO_CLASS)),
        _ => return Err(Out::St(st::INFO_LENGTH_MISMATCH)),
    }
    Ok(st::SUCCESS)
}

fn other_key(w: &mut Windows, m: &mut Machine, h: u64, count: u32, at: u64) -> Result<Option<u32>, Out> {
    let (first, _) = w.key(m, h, 0x10)?;
    if count == 0 {
        return Ok(None);
    }
    let at = attr(m, at)?;
    let path = w.key_path(m, &at, 0x10)?;
    w.fill_late(m, &path);
    let parts = path.split('\\').filter(|p| !p.is_empty()).skip(1);
    let other = w.reg.walk(parts, true).map_err(|_| Out::St(st::OBJECT_NAME_NOT_FOUND))?;
    w.rights_or_copy(m, other, 0x10, 0)?;
    let hive = |k: u32| w.reg.path(k).split('\\').take(4).collect::<Vec<_>>().join("\\").to_uppercase();
    if count > 1 || hive(first) == hive(other) {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    Ok(Some(other))
}

fn notify(w: &mut Windows, m: &mut Machine, h: u64, a: &[u64], other: Option<u32>) -> R {
    let (k, _) = w.key(m, h, 0x10)?;
    m.cpu.probe_write(a[3], 16)?;
    let id = w.handle(m, h)?.obj;
    let wish = |key: u32| Wish { key, filter: a[4] as u32, tree: a[5] as u8 != 0 };
    let x = w.reg.watches.entry(id).or_insert(Watch { first: wish(k), other: None, late: false, waits: vec![] });
    if std::mem::take(&mut x.late) {
        if a[0] != 0 {
            let e = w.need(m, a[0], "Event", 2)?;
            w.set_event(m, e)
        }
        m.cpu.write_u32(a[3], st::NOTIFY_ENUM_DIR)?;
        return Ok(if a[8] as u8 == 0 { st::NOTIFY_ENUM_DIR } else { st::SUCCESS });
    }
    if a[8] as u8 == 0 {
        x.other = other.map(wish);
        return Err(w.sleep_until(
            m,
            sync::Cond::Changed(id),
            false,
            None,
            format!("a change of {}", short(&w.reg.path(k))),
        ));
    }
    let event = if a[0] == 0 { 0 } else { w.need(m, a[0], "Event", 2)? };
    if event != 0 {
        *kind_mut!(w, event, Ob::Event { set, .. } => set)? = false;
        w.hold(event)
    }
    let to = a[3];
    let req = Req { file: 0, event, apc: a[1], context: a[2], iosb: a[3], to, sort: Sort::Other };
    let one = Waiter { other: other.map(wish), req, pid: m.pid(), tid: m.tid() };
    w.reg.watches.get_mut(&id).unwrap().waits.push(one);
    m.cpu.write_u32(a[3], st::PENDING)?;
    Ok(st::PENDING)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::Os;
    use pretend_core::mem::{Mem, R, W};

    const LIST: u64 = 0x10_0000;
    const NAMES: u64 = 0x18_0000;
    const DATA: u64 = 0x1a_0000;
    const SIZE: u64 = 0x1b_0000;
    const NEEDED: u64 = SIZE + 8;

    /// A process with a handle to a key that has these values.
    fn with_values(values: &[(&str, Vec<u8>)]) -> (Windows, Machine, u64) {
        let mut mem = Mem::new();
        mem.map_zero(LIST, 0x10_0000, R | W);
        let m = Machine::new(mem, Os::Bare, World::new(true));
        let mut w = Windows { reg: Hive::empty(), ..Default::default() };
        let process = w.new_obj(Ob::Process(1));
        w.procs.insert(1, Proc::empty(1, 0, process, 0, 0));
        let k = w.reg.make(r"\Registry\User\Test");
        values.iter().for_each(|(name, b)| w.reg.set(k, name, BINARY, b.clone()));
        let obj = w.new_obj(Ob::Key(k));
        let h = w.add_handle(1, Handle { obj, access: 1, inherit: false, protect: false });
        (w, m, h)
    }

    /// Status, used size, needed size, and size, offset and type of each entry.
    fn query(w: &mut Windows, m: &mut Machine, h: u64, names: &[&str], room: u32) -> (u32, u32, u32, Vec<[u32; 3]>) {
        for (i, name) in (0..).zip(names) {
            let (at, b) = (NAMES + i * 0x40, to_wide(name));
            m.cpu.poke(at, &Bytes::new().u16(b.len() as u16).u16(b.len() as u16).u32(0).u64(at + 0x10).raw(&b).0);
            m.cpu.poke(LIST + i * 24, &Bytes::new().u64(at).u32(7).u32(7).u32(7).0);
        }
        m.cpu.poke(SIZE, &Bytes::new().u32(room).u32(0).u32(7).0);
        let mut a = [0; MAX_ARGS];
        a[..6].copy_from_slice(&[h, LIST, names.len() as u64, DATA, SIZE, NEEDED]);
        let status = match query_values(w, m, &a) {
            Ok(s) | Err(Out::St(s)) => s,
            Err(_) => panic!("the call does not return"),
        };
        let mut u32_at = |at: u64| m.cpu.read_u32(at).ok().unwrap();
        let entries = (0..names.len() as u64).map(|i| [8, 12, 16].map(|o| u32_at(LIST + i * 24 + o))).collect();
        (status, u32_at(SIZE), u32_at(NEEDED), entries)
    }

    #[test]
    fn several_values_at_once() {
        let (mut w, mut m, h) = with_values(&[("One", vec![1; 6]), ("Two", vec![2; 4])]);
        m.cpu.poke(DATA, &[9; 16]);
        let all = vec![[6, 0, BINARY], [4, 8, BINARY]];
        assert_eq!(query(&mut w, &mut m, h, &["one", "TWO"], 12), (st::SUCCESS, 12, 12, all));
        assert_eq!(m.cpu.read_vec(DATA, 13).ok().unwrap(), [1, 1, 1, 1, 1, 1, 0, 0, 2, 2, 2, 2, 9]);

        m.cpu.poke(DATA, &[9; 16]);
        let first = vec![[6, 0, BINARY], [0; 3]];
        assert_eq!(query(&mut w, &mut m, h, &["One", "Two"], 11), (st::BUFFER_OVERFLOW, 6, 12, first));
        assert_eq!(m.cpu.read_vec(DATA, 8).ok().unwrap(), [1, 1, 1, 1, 1, 1, 9, 9]);

        let untouched = vec![[7; 3]; 2];
        assert_eq!(query(&mut w, &mut m, h, &["One", "Three"], 12), (st::OBJECT_NAME_NOT_FOUND, 12, 0, untouched));
        assert_eq!(query(&mut w, &mut m, h, &[], 12), (st::SUCCESS, 12, 0, vec![]));

        // the capital letter of U+017F is S, but these are different names
        let (mut w, mut m, h) = with_values(&[("S", vec![1]), ("\u{e4}", vec![2])]);
        assert_eq!(query(&mut w, &mut m, h, &["\u{c4}"], 4), (st::SUCCESS, 1, 1, vec![[1, 0, BINARY]]));
        assert_eq!(query(&mut w, &mut m, h, &["\u{17f}"], 4).0, st::OBJECT_NAME_NOT_FOUND)
    }

    #[test]
    fn large_values_without_room_for_them_are_only_counted() {
        const BIG: usize = 1 << 24;
        let (mut w, mut m, h) = with_values(&[("Big", vec![1; BIG])]);
        let (status, used, needed, entries) = query(&mut w, &mut m, h, &["Big"; 1024], 0);
        // 16 GB, of which the low 32 bits are zero
        assert_eq!((status, used, needed), (st::BUFFER_OVERFLOW, 0, 0));
        assert!(entries.iter().all(|e| *e == [0; 3]));

        let mut a = [0; MAX_ARGS];
        a[..6].copy_from_slice(&[h, LIST, 0x1_0001, DATA, SIZE, NEEDED]);
        assert!(matches!(query_values(&mut w, &mut m, &a), Err(Out::St(st::INSUFFICIENT_RESOURCES))))
    }

    #[test]
    fn paths_of_32_bit_programs() {
        for (path, to) in [
            (r"\Registry\Machine\Software", Some(r"\Registry\Machine\SOFTWARE\WOW6432Node")),
            (r"\REGISTRY\machine\software\Test\a", Some(r"\Registry\Machine\SOFTWARE\WOW6432Node\Test\a")),
            (r"\Registry\Machine\Software\wow6432node\Test", None),
            (
                r"\Registry\Machine\Software\wow6432node\Wow6432Node\Test",
                Some(r"\Registry\Machine\SOFTWARE\WOW6432Node\Test"),
            ),
            (r"\Registry\Machine\Software\Classes", None),
            (r"\Registry\Machine\Software\Classes\.txt", None),
            (
                r"\Registry\Machine\Software\Classes\clsid\{1}",
                Some(r"\Registry\Machine\SOFTWARE\Classes\WOW6432Node\clsid\{1}"),
            ),
            (
                r"\Registry\Machine\Software\\Classes\CLSID",
                Some(r"\Registry\Machine\SOFTWARE\Classes\WOW6432Node\CLSID"),
            ),
            (r"\Registry\Machine\Software\Microsoft\Ole\a", None),
            (
                r"\Registry\Machine\Software\Microsoft\OleX",
                Some(r"\Registry\Machine\SOFTWARE\WOW6432Node\Microsoft\OleX"),
            ),
            (r"\Registry\Machine\System", None),
        ] {
            assert_eq!(redirect(path).as_deref(), to, "{path}")
        }
        let narrow = |rest: &str| shared(&format!(r"\Registry\Machine\Software\Wow6432Node{rest}"));
        assert_eq!(narrow(r"\Microsoft\Ole\a").as_deref(), Some(r"\Registry\Machine\SOFTWARE\Microsoft\Ole\a"));
        assert_eq!([narrow(""), narrow(r"\Classes\AppID"), narrow(r"\Test")], [None, None, None])
    }

    #[test]
    fn letters_with_another_length_in_the_other_case() {
        // U+017F and U+0131 have the capital letters S and I, U+212A has the small letter k
        for (path, to) in [
            ("\\Registry\\Machine\\Software\\Classe\u{17f}\\CLSID", Some("\\Classe\u{17f}\\CLSID")),
            ("\\Registry\\Machine\\Software\\C\u{131}\u{df}\\\u{17f}", Some("\\C\u{131}\u{df}\\\u{17f}")),
            ("\\Registry\\Machine\\Software\\M\u{131}crosoft\\Ole", Some("\\M\u{131}crosoft\\Ole")),
            ("\\Registry\\Machine\\\u{17f}oftware\\\u{e9}", None),
            ("\\Reg\u{131}stry\\Machine\\Software\\\u{e9}\u{e9}", None),
        ] {
            let to = to.map(|rest| format!(r"\Registry\Machine\SOFTWARE\WOW6432Node{rest}"));
            assert_eq!(redirect(path), to, "{path}");
            assert_eq!(shared(&path.replace("Software", "Software\\Wow6432Node")), None, "{path}")
        }
        assert_eq!(below("\\\u{212a}ey", r"\k"), None);
        assert_eq!(below("\\K\\\u{212a}", r"\k"), Some("\\\u{212a}"))
    }

    #[test]
    fn links_to_paths_with_many_links() {
        const MANY: usize = 16;
        let mut r = Hive::empty();
        let base = r"\Registry\User\S";
        let to = format!("{base}{}", r"\L".repeat(MANY));
        let mut k = r.make(base);
        for i in 0..=MANY {
            k = r.add(k, "L", 0);
            if i == 0 || i == MANY {
                r.keys.get_mut(k).unwrap().link = Some(to.as_str().into())
            }
        }
        assert_eq!(r.find(&to), None);
        r.make(&to);
    }

    #[test]
    fn links_in_a_circle() {
        let mut r = Hive::empty();
        let (a, b) = (r"\Registry\Machine\A", r"\Registry\Machine\B");
        let (x, y) = (r.make(a), r.make(b));
        r.keys.get_mut(x).unwrap().link = Some(b.into());
        r.keys.get_mut(y).unwrap().link = Some(a.into());
        let k = r.make(&format!(r"{a}\Below\More"));
        assert!(r.keys.get(k).is_some());
        r.find(&format!(r"{a}\Below\More"));
    }
}
