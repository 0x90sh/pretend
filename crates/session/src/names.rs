//! Names for addresses. The tables come from the files, not from the memory of the program, so a
//! program cannot hide or fake them.

use crate::managed::{self, Event, Hidden, Made};
use crate::mangled::{self, is_mangled, Much};
use crate::meta::Meta;
use crate::stack::{Cfi, Unwind, Walker};
use crate::stubs::{self, To};
use pretend_os::elf::Elf;
use pretend_os::linux::Abi;
use pretend_os::machine::IMAGES;
use pretend_os::pe::Pe;
use pretend_os::vfs::Id;
use pretend_os::{Machine, Os};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

#[derive(Clone, Debug)]
pub struct Module {
    pub name: String,
    pub path: String,
    pub base: u64,
    pub size: u64,
    pub bias: u64,
    pub file: Id,
}

/// What recovered code calls `sub_140001000` or `g_140004010`, by the address in the file.
fn by_address(m: &mut Machine, mods: &[Module], name: &str) -> Option<u64> {
    let at = u64::from_str_radix(name.strip_prefix("sub_").or(name.strip_prefix("g_"))?, 16).ok()?;
    Some(in_memory(m, mods, at).unwrap_or(at)).filter(|a| m.cpu.mem.prot(*a).is_some())
}

/// Where an address in the file of one of these modules is in memory.
pub fn in_memory(m: &mut Machine, mods: &[Module], at: u64) -> Option<u64> {
    mods.iter().find_map(|x| {
        let base = Names::bytes_of(m, x).and_then(|d| Some(Pe::read(&d).ok()?.base));
        let there = at.wrapping_add(base.map_or(x.bias, |b| x.base.wrapping_sub(b)));
        x.has(there).then_some(there)
    })
}

impl Module {
    pub fn has(&self, at: u64) -> bool {
        at.wrapping_sub(self.base) < self.size
    }

    /// It exists only in memory.
    pub fn is_image(&self) -> bool {
        self.file >= IMAGES
    }
}

#[derive(Default)]
struct Table {
    by_addr: Vec<(u64, u64, String)>,
    by_name: HashMap<String, u64>,
    shown: HashMap<String, String>,
    short: HashSet<u64>,
    forward: HashMap<String, String>,
    from: HashMap<String, String>,
    /// IFUNC resolvers of the C library, sorted.
    choosers: Vec<(u64, String)>,
    choices: Vec<(u64, u64)>,
    bits: u32,
    entry: u64,
    code: (u16, bool),
    tables: Vec<(u64, u64)>,
    net: Option<Arc<Net>>,
    bytes: usize,
}

pub struct Net {
    pub meta: Arc<Meta>,
    by_place: HashMap<u32, usize>,
    alone: bool,
    makes: bool,
    code: crate::ready::List,
    flat: Option<Pe>,
    size: u64,
}

impl Net {
    fn new(meta: Arc<Meta>, alone: bool) -> Net {
        let by_place = meta.methods.iter().enumerate().filter(|(_, x)| x.rva != 0).map(|(i, x)| (x.rva, i)).collect();
        let makes = meta.uses("System.Reflection.Emit.DynamicMethod");
        Net { meta, by_place, alone, makes, code: vec![], flat: None, size: 0 }
    }

    pub fn place(&self, rva: u32) -> u64 {
        match &self.flat {
            Some(pe) => pe.offset(rva).unwrap_or(0) as u64,
            None => rva as u64,
        }
    }

    fn method(&self, at: u64) -> Option<usize> {
        let at = u32::try_from(at).ok()?;
        let at = match &self.flat {
            Some(pe) => {
                pe.sections.iter().find(|s| at >= s.raw && at - s.raw < s.raw_size).map(|s| at - s.raw + s.rva)?
            }
            None => at,
        };
        [1, 12].iter().find_map(|n| self.by_place.get(&at.checked_sub(*n)?)).copied()
    }
}

pub struct Found {
    pub name: String,
    pub net: Arc<Net>,
    pub method: usize,
    pub base: u64,
    pub file: Option<Module>,
    pub made: Option<Made>,
    pub ready: Option<u64>,
}

impl Net {
    fn ready(&self, i: usize) -> Option<u64> {
        self.code
            .iter()
            .filter(|c| c.2 == i)
            .min_by_key(|c| c.3.trim_matches(['<', '>']).split(", ").filter(|t| !t.is_empty() && *t != "class").count())
            .map(|c| c.0 as u64)
    }
}

impl Table {
    fn add(&mut self, at: u64, size: u64, name: String) {
        self.bytes += name.len() + 60;
        if self.bytes < ONE_TABLE {
            self.by_addr.push((at, size, name))
        }
    }

    fn call(&mut self, name: &str, at: u64) {
        if self.bytes < ONE_TABLE && !self.by_name.contains_key(name) {
            self.bytes += name.len() + 60;
            self.by_name.insert(name.into(), at);
        }
    }

    fn show<'a>(&'a self, name: &'a str) -> &'a str {
        self.shown.get(name).map_or(name, |n| n)
    }

    fn has(&self, name: &str, part: &str) -> bool {
        like(name, part) || self.shown.get(name).is_some_and(|n| like(n, part))
    }

    fn unmangle(&mut self) {
        let mut left: Vec<(u64, String)> =
            self.by_addr.iter().filter(|s| is_mangled(&s.2)).map(|s| (s.0, s.2.clone())).collect();
        if left.is_empty() {
            return;
        }
        left.sort();
        let mut whose: HashMap<String, Option<u64>> =
            self.by_addr.iter().filter(|s| !is_mangled(&s.2)).map(|s| (s.2.clone(), Some(s.0))).collect();
        for much in [Much::Name, Much::Params, Much::All, Much::Kind] {
            let made: Vec<Option<String>> = left.iter().map(|(_, n)| mangled::read(n, much)).collect();
            for ((at, _), n) in left.iter().zip(&made) {
                if let Some(n) = n {
                    let w = whose.entry(n.clone()).or_insert(Some(*at));
                    *w = w.filter(|w| w == at)
                }
            }
            let mut rest = vec![];
            for ((at, raw), n) in left.into_iter().zip(made) {
                match n.filter(|n| whose[n] == Some(at) && (much == Much::Name || n.len() <= LONG)) {
                    Some(n) => self.shows(at, raw, n),
                    None => rest.push((at, raw)),
                }
            }
            left = rest
        }
        let mut last: HashMap<String, (u64, u32)> = HashMap::new();
        for (at, raw) in left {
            let Some(n) = mangled::read(&raw, Much::Name) else { continue };
            let k = last.entry(n.clone()).or_default();
            if k.0 != at {
                *k = (at, k.1 + 1)
            }
            let (n, end) = n.split_at(n.find('@').unwrap_or(n.len()));
            let n = format!("{n}[{}]{end}", k.1);
            self.shows(at, raw, n)
        }
    }

    fn shows(&mut self, at: u64, raw: String, n: String) {
        self.call(&n, at);
        self.bytes += raw.len() + n.len() + 60;
        if self.bytes < ONE_TABLE {
            if let Some(d) = raw.strip_suffix("@iat").and_then(|r| self.from.get(r)).cloned() {
                self.from.insert(n.trim_end_matches("@iat").into(), d);
            }
            self.shown.insert(raw, n);
        }
    }
}

#[derive(Default, Clone)]
struct Real {
    whole: bool,
    by: HashMap<u64, u64>,
    names: Vec<(u64, String)>,
}

const ONE_TABLE: usize = 256 << 20;
const LONG: usize = 120;
const ALL_TABLES: usize = 768 << 20;
const MOST_CODE: usize = 512 << 20;

fn take(room: &mut usize, n: usize) -> bool {
    let good = *room >= n;
    *room = room.saturating_sub(n);
    good
}

#[derive(Default, Clone)]
pub struct Names {
    tables: HashMap<(Id, String), Arc<Table>>,
    bytes: usize,
    known: Option<Arc<HashSet<String>>>,
    own: HashMap<(Id, u64), Own>,
    real: HashMap<(Id, u64), Arc<Real>>,
    unwind: HashMap<(Id, String), Arc<Unwind>>,
    mains: HashMap<(Id, u64), (u64, u64)>,
    made: Arc<BTreeMap<u64, Made>>,
    list: managed::List,
    managed: HashMap<(u64, u64), (Arc<str>, bool)>,
    hidden: BTreeMap<u64, Arc<Net>>,
    nets: HashMap<usize, (Arc<Hidden>, Arc<Net>)>,
    methods: Arc<HashMap<u64, u64>>,
    pub found: Arc<crate::named::List>,
    /// Names from the user, with the size of what they stand for. They come before all others.
    pub given: Arc<crate::clean::given::Shown>,
}

#[derive(Clone, Debug, Default)]
pub struct Own {
    main: Option<(u64, u64)>,
    lib: Arc<Vec<(u64, u64)>>,
    /// The other loaded files, sorted. Code in none of them was generated by the program itself, as
    /// packers do.
    others: Arc<Vec<(u64, u64)>>,
    made: Option<(Arc<Vec<(u64, u64)>>, bool)>,
    /// Sections in which a packer or protector keeps its code, and from when on they work for the program itself.
    protector: (u64, Arc<Vec<(u64, u64)>>),
}

impl Own {
    /// Code that carries out protected functions of the program. It belongs to the program, but its pieces are no
    /// functions.
    pub fn in_protector(&self, pc: u64, now: u64) -> bool {
        now >= self.protector.0 && self.protector.1.iter().any(|r| pc >= r.0 && pc < r.1)
    }

    pub fn is_driver(&self) -> bool {
        self.main.is_some_and(|m| m.0 >> 63 != 0)
    }

    pub fn has(&self, pc: u64) -> bool {
        let Some(m) = self.main else { return true };
        if self.is_driver() && pc >> 63 == 0 {
            return false;
        }
        if let Some((v, alone)) = &self.made {
            let i = v.partition_point(|r| r.0 <= pc);
            if i > 0 && pc < v[i - 1].1 || *alone {
                return i > 0 && pc < v[i - 1].1;
            }
        }
        let list = if pc >= m.0 && pc < m.1 { &self.lib } else { &self.others };
        let i = list.partition_point(|r| r.0 <= pc);
        i == 0 || pc >= list[i - 1].1
    }

    pub fn script(m: &Machine) -> Option<Own> {
        let all = modules(m);
        let named = |x: &Module, l: &[&str]| l.iter().any(|n| x.name.eq_ignore_ascii_case(n));
        if !all.first().is_some_and(|x| named(x, &["wscript.exe", "cscript.exe", "mshta.exe"])) {
            return None;
        }
        let range = |x: &Module| (x.base, x.base.saturating_add(x.size));
        let engine =
            all.iter().find(|x| named(x, &["jscript.dll", "vbscript.dll", "jscript9.dll", "jscript9legacy.dll"]));
        let main = engine.map_or((0, 0), range);
        let mut others: Vec<(u64, u64)> = all.iter().map(range).filter(|r| *r != main).collect();
        others.sort();
        Some(Own { main: Some(main), others: Arc::new(others), ..Own::default() })
    }

    pub fn others(&self) -> &[(u64, u64)] {
        &self.others
    }

    /// Whether an address is in the program file, no matter whose code it is.
    pub fn is_inside(&self, at: u64) -> bool {
        self.main.is_some_and(|m| m.0 <= at && at < m.1)
    }

    pub fn is_other(&self, at: u64) -> bool {
        let i = self.others.partition_point(|r| r.0 <= at);
        i > 0 && at < self.others[i - 1].1
    }

    pub fn loaded(&mut self, m: &Machine) {
        if let Some(main) = self.main {
            let mine = asked_drivers(m);
            let mut v: Vec<(u64, u64)> = modules(m)
                .into_iter()
                .filter(|x| x.base != main.0 && !x.is_image() && !mine.iter().any(|d| d.0 == x.base))
                .map(|x| (x.base, x.base.saturating_add(x.size)))
                .collect();
            v.sort();
            self.others = Arc::new(v)
        }
    }
}

pub(crate) fn flat(mut list: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    list.sort();
    let mut v: Vec<(u64, u64)> = vec![];
    for r in list {
        match v.last_mut() {
            Some(l) if r.0 <= l.1 => l.1 = l.1.max(r.1),
            _ => v.push(r),
        }
    }
    v
}

fn like(name: &str, part: &str) -> bool {
    let n = name.to_lowercase();
    if n.contains(part) || !part.contains('*') {
        return n.contains(part);
    }
    let mut left = &n[..];
    let mut pieces = part.split('*');
    let (first, last) = (pieces.next().unwrap(), pieces.next_back().unwrap());
    let Some(l) = left.strip_prefix(first) else { return false };
    left = l;
    for p in pieces {
        match left.find(p) {
            Some(i) => left = &left[i + p.len()..],
            None => return false,
        }
    }
    left.ends_with(last)
}

fn of_language(n: &str) -> bool {
    if let Some(z) = n.strip_prefix("_ZN").or(n.strip_prefix("_Z")) {
        let z = z.trim_start_matches(['K', 'S', 't', 'T', 'V', 'I']);
        return n.starts_with("_ZNS")
            || n.starts_with("_ZNKS")
            || n.starts_with("_ZS")
            || ["3std", "4core", "5alloc", "9__gnu_cxx", "10__cxxabiv1", "6__rust"].iter().any(|p| z.starts_with(p));
    }
    if n.starts_with("_R") {
        return false;
    }
    n.starts_with('_') || crate::golang::library(n)
}

/// Files that came with the program: itself and the libraries next to it. A self-contained .NET
/// program also ships the runtime there, which does not count.
pub(crate) fn came_along(mods: &[Module]) -> Vec<bool> {
    let folder =
        |x: &Module| x.path.to_lowercase().rsplit_once(['\\', '/']).map_or(String::new(), |p| p.0.replace('\\', "/"));
    let Some(home) = mods.first().map(folder) else { return vec![] };
    let system = home.trim_start_matches("c:").trim_start_matches('/').starts_with("windows") || home.is_empty();
    let foreign = |x: &Module| {
        let n = x.name.to_lowercase();
        [
            "system.",
            "microsoft.",
            "windowsbase",
            "presentation",
            "netstandard",
            "mscor",
            "coreclr",
            "clrjit",
            "hostfxr",
            "hostpolicy",
        ]
        .iter()
        .any(|p| n.starts_with(p))
    };
    mods.iter()
        .enumerate()
        .map(|(i, x)| {
            i == 0
                || x.is_image()
                || !system && !foreign(x) && format!("{}/", folder(x)).starts_with(&format!("{home}/"))
        })
        .collect()
}

pub fn go_code(m: &Machine, d: &[u8]) -> (u64, u64) {
    let none = (0, 0);
    if !crate::golang::registers(d) {
        return none;
    }
    let Some(x) = modules(m).into_iter().next() else { return none };
    let (mut lo, mut hi) = (u64::MAX, 0);
    let mut tell = |_, at: u64, size: u64| (lo, hi) = (lo.min(at), hi.max(at.saturating_add(size)));
    if d.starts_with(b"MZ") {
        let Ok(p) = Pe::read(d) else { return none };
        let text = p.sections.iter().find(|s| s.flags & pretend_os::pe::S_EXEC != 0).map_or(0, |s| s.rva as u64);
        crate::golang::names(d, p.bits, p.entry as u64, text, p.base, &mut tell)
    } else {
        let Ok(e) = Elf::parse(Arc::new(d.to_vec())) else { return none };
        let text = e.loads().find(|s| s.flags & 1 != 0).map_or(0, |s| s.addr);
        let text = e.sections.iter().find(|s| s.name == ".text").map_or(text, |s| s.addr);
        crate::golang::names(d, e.bits, e.entry, text, 0, &mut tell)
    }
    if lo >= hi {
        return none;
    }
    (lo.wrapping_add(x.bias), hi.wrapping_add(x.bias))
}

pub fn asked_drivers(m: &Machine) -> Vec<(u64, u64)> {
    let Os::Windows(w) = &m.sys.os else { return vec![] };
    let Some(k) = &w.ke else { return vec![] };
    let asked = k.drivers.iter().filter(|d| !d.library);
    asked.filter_map(|d| k.images.iter().find(|i| i.base == d.base)).map(|i| (i.base, i.base + i.size)).collect()
}

/// What a driver has told the kernel to call: for requests, to start devices, and to unload it.
pub fn driver_routines(m: &Machine, base: u64) -> Vec<u64> {
    /// The parts of `DRIVER_OBJECT` from `DriverStartIo` to the end of `MajorFunction`.
    const ROUTINES: std::ops::Range<u64> = 0x60..0x150;
    let Os::Windows(w) = &m.sys.os else { return vec![] };
    let Some(d) = w.ke.as_ref().and_then(|k| k.drivers.iter().find(|d| d.base == base)) else { return vec![] };
    let mut b = [0; (ROUTINES.end - ROUTINES.start) as usize];
    let n = m.cpu.mem.peek(d.object.wrapping_add(ROUTINES.start), &mut b);
    b[..n].chunks_exact(8).map(|c| u64::from_le_bytes(c.try_into().unwrap())).filter(|a| *a != 0).collect()
}

/// The loaded files, the program first, and the images that exist only in memory.
pub fn modules(m: &Machine) -> Vec<Module> {
    let mut v = loaded(m);
    let pid = m.pid();
    for x in m.images.iter().filter(|x| x.pid == pid) {
        if let Some(y) = v.iter_mut().find(|y| y.base == x.base) {
            (y.file, y.bias) = (x.file, x.bias);
            continue;
        }
        let first = x.leads.is_some_and(|n| m.cpu.icount >= n);
        let at = if first { 0 } else { v.len() };
        v.insert(
            at,
            Module {
                name: x.name.to_string(),
                path: x.name.to_string(),
                base: x.base,
                size: x.size,
                bias: x.bias,
                file: x.file,
            },
        )
    }
    v
}

pub fn loaded(m: &Machine) -> Vec<Module> {
    match &m.sys.os {
        Os::Linux(l) => l
            .procs
            .get(&m.pid())
            .map(|p| &p.modules)
            .filter(|p| !p.is_empty())
            .unwrap_or(&l.last_modules)
            .iter()
            .map(|x| Module {
                name: x.path.rsplit('/').next().unwrap_or("").into(),
                path: x.path.to_string(),
                base: x.base,
                size: x.size,
                bias: x.bias,
                file: x.node,
            })
            .collect(),
        Os::Windows(w) => {
            let (name, command, base, list) = match (w.procs.get(&m.pid()), &w.ended) {
                (Some(p), _) if p.exit.is_none() => (&p.name[..], &p.command[..], p.base, w.modules(p.pid)),
                (_, Some(e)) => (&e.name[..], &e.command[..], e.base, e.modules.clone()),
                _ => return vec![],
            };
            let base = asked_drivers(m).first().filter(|_| pretend_os::kernel::is_alone(m)).map_or(base, |d| d.0);
            let mut v: Vec<Module> = list
                .into_iter()
                .map(|x| Module {
                    name: x.path.rsplit(['\\', '/']).next().unwrap_or("").into(),
                    path: x.path.replacen(r"\Device\HarddiskVolume3", "C:", 1),
                    base: x.base,
                    size: x.size,
                    bias: x.base,
                    file: x.node,
                })
                .collect();
            let first = match name.eq_ignore_ascii_case(crate::open::HOST) {
                true => command.split('"').nth(3).and_then(|d| {
                    let d = d.split_once(':').map_or(d, |x| x.1).to_lowercase();
                    v.iter().position(|x| x.path.to_lowercase().ends_with(&d))
                }),
                false => v.iter().position(|x| x.base == base),
            };
            // modern .NET: the program is a library loaded by a starter of the same name, or by
            // `dotnet`
            let first = match v.iter().any(|x| x.name.eq_ignore_ascii_case("coreclr.dll")) {
                true => {
                    let (stem, command) =
                        (name.rsplit_once('.').map_or(name, |n| n.0).to_lowercase(), command.to_lowercase());
                    let ours = |x: &Module| {
                        let n = x.name.to_lowercase();
                        n.strip_suffix(".dll").is_some_and(|n| n == stem)
                            || stem == "dotnet" && command.contains(&format!("\\{n}"))
                    };
                    v.iter().position(ours).or(first)
                }
                false => first,
            };
            if let Some(i) = first {
                v[..=i].rotate_right(1)
            }
            v
        }
        Os::Raw(r) => vec![Module {
            name: r.name.clone(),
            path: format!("/{}", r.name),
            base: r.base,
            size: r.size,
            bias: r.bias,
            file: r.node,
        }],
        Os::Bare => vec![],
    }
}

fn symbols(d: &[u8], t: &mut Table) {
    let Some(f) = Pe::read(d).ok().and_then(|p| pretend_os::kernel::pdb::Known::of(&p, d).facts) else { return };
    let have: HashSet<u64> = t.by_addr.iter().map(|x| x.0).collect();
    for (rva, name) in f.names.iter().filter(|n| !n.1.starts_with("__imp_")) {
        t.call(name, *rva as u64);
        if !have.contains(&(*rva as u64)) {
            t.add(*rva as u64, 0, name.clone())
        }
    }
}

fn pe_table(d: &[u8], t: &mut Table) {
    let Ok(p) = Pe::read(d) else { return };
    (t.bits, t.entry) = (p.runs_as(), p.entry as u64);
    if let Some(cli) = p.offset(p.dirs[pretend_os::pe::DOTNET].rva).filter(|_| p.is_dotnet()) {
        t.net = Meta::read(d, cli, |rva| p.offset(rva)).map(|x| {
            let mut n = Net::new(Arc::new(x), p.il_only());
            n.code = crate::ready::methods(&p, d, cli, &n.meta);
            n.code.sort();
            for (at, size, i, of) in &n.code {
                if let Some(y) = n.meta.methods.get(*i) {
                    let name = format!("{}{of}", y.name);
                    t.call(&name, *at as u64);
                    t.add(*at as u64, *size as u64, name)
                }
            }
            Arc::new(n)
        });
        t.bytes += t.net.as_ref().map_or(0, |n| n.meta.bytes())
    }
    let code = |rva: u32| {
        p.sections.iter().any(|s| s.flags & pretend_os::pe::S_EXEC != 0 && rva >= s.rva && rva - s.rva < s.span())
    };
    let mut funcs = p.functions(d);
    funcs.sort();
    let size = |rva: u32| {
        let i = funcs.partition_point(|f| f.0 <= rva);
        match (funcs[..i].last(), funcs.get(i)) {
            (Some(f), _) if rva < f.1 => (f.1 - rva) as u64,
            (_, Some(f)) => (f.0 - rva).min(4096) as u64,
            (Some(_), None) => 16,
            _ => 0,
        }
    };
    let add = |t: &mut Table, name: String, rva: u32| {
        t.call(&name, rva as u64);
        t.add(rva as u64, if code(rva) { size(rva) } else { 8 }, name)
    };
    for e in p.exports(d) {
        let name = e.name.unwrap_or(format!("#{}", e.ordinal));
        match e.forward {
            Some(f) => {
                t.forward.insert(name, f);
            }
            None => add(t, name, e.rva),
        }
    }
    // COFF symbol table, left in by gcc and clang
    let word = |at: usize, n: usize| d.get(at..at + n).map_or(0, crate::expr::num);
    let nt = p.nt as usize;
    let (at, n) = (word(nt + 12, 4) as usize, word(nt + 16, 4) as usize);
    let text = |b: &[u8]| String::from_utf8_lossy(&b[..b.iter().position(|c| *c == 0).unwrap_or(b.len())]).into_owned();
    let strings = at.saturating_add(n.saturating_mul(18));
    let mut i = 0;
    while at != 0 && i < n.min(4_000_000) {
        let Some(s) = d.get(at + i * 18..at + i * 18 + 18) else { break };
        i += 1 + s[17] as usize;
        let sect = u16::from_le_bytes([s[12], s[13]]) as usize;
        let kind = u16::from_le_bytes([s[14], s[15]]);
        // defined here: IMAGE_SYM_CLASS_EXTERNAL, or IMAGE_SYM_CLASS_STATIC with a function type
        if sect == 0 || sect > p.sections.len() || !(s[16] == 2 || s[16] == 3 && kind == 0x20) {
            continue;
        }
        let name = if s[..4] == [0; 4] {
            d.get(strings.saturating_add(crate::expr::num(&s[4..8]) as usize)..)
                .map(|b| text(&b[..b.len().min(4096)]))
                .unwrap_or_default()
        } else {
            text(&s[..8])
        };
        let name = if p.bits == 32 { name.strip_prefix('_').unwrap_or(&name).to_string() } else { name };
        if name.is_empty()
            || name.starts_with(".")
            || name.contains("__imp_")
            || name.contains("_head_")
            || name.contains("_iname")
        {
            continue;
        }
        add(t, name, p.sections[sect - 1].rva.wrapping_add(crate::expr::num(&s[8..12]) as u32))
    }
    if p.entry != 0 && !t.by_name.contains_key("entry") {
        t.call("entry", p.entry as u64);
        t.add(p.entry as u64, size(p.entry), "entry".into())
    }
    let text = p.sections.iter().find(|s| s.flags & pretend_os::pe::S_EXEC != 0).map_or(0, |s| s.rva as u64);
    crate::golang::names(d, p.bits, p.entry as u64, text, p.base, &mut |n, at, size| {
        t.call(&n, at);
        t.add(at, size, n)
    });
    let mut slots = HashMap::new();
    for l in p.imports(d) {
        for (n, rva) in l.names {
            let n = if n.starts_with('#') {
                format!("{}{n}@iat", l.dll.split('.').next().unwrap())
            } else {
                format!("{n}@iat")
            };
            t.add(rva as u64, p.bits as u64 / 8, n.clone());
            if t.bytes < ONE_TABLE {
                t.from.insert(n.trim_end_matches("@iat").into(), l.dll.clone());
            }
            slots.insert(rva, n);
        }
    }
    if slots.is_empty() {
        return;
    }
    let mut room = MOST_CODE;
    for s in p.sections.iter().filter(|s| s.flags & pretend_os::pe::S_EXEC != 0) {
        let c = d
            .get(s.raw as usize..(s.raw as usize).saturating_add(s.raw_size.min(s.span()) as usize).min(d.len()))
            .unwrap_or(&[]);
        if !take(&mut room, c.len()) {
            break;
        }
        for (i, x) in c.windows(6).enumerate().filter(|(_, x)| x[0] == 0xff && x[1] == 0x25) {
            let v = u32::from_le_bytes([x[2], x[3], x[4], x[5]]);
            let at = s.rva.wrapping_add(i as u32);
            let slot = if p.bits == 64 { at.wrapping_add(6).wrapping_add(v) } else { v.wrapping_sub(p.base as u32) };
            if let Some(n) = slots.get(&slot) {
                t.add(at as u64, 6, n.replace("@iat", "@plt"))
            }
        }
    }
}

impl Names {
    fn table(&mut self, m: &mut Machine, x: &Module) -> Arc<Table> {
        let key = (x.file, x.path.clone());
        if let Some(t) = self.tables.get(&key) {
            return t.clone();
        }
        let mut t = Table::default();
        let data = m.file_whole(x.file);
        if let Some(d) = data.as_ref().filter(|d| d.starts_with(b"MZ")) {
            pe_table(d, &mut t);
            if x.base >> 63 != 0 {
                symbols(d, &mut t)
            }
            t.unmangle();
            t.by_addr.sort_by(|a, b| order(a).cmp(&order(b)));
        } else if let Some(e) = data.and_then(|d| Elf::parse(d).ok()) {
            (t.bits, t.entry, t.code) = (e.bits, e.entry, stubs::code(&e));
            for s in e.symbols().into_iter().filter(|s| s.here) {
                t.call(&s.name, s.addr);
                if s.chooses && t.choosers.len() < 10_000 {
                    let bare = s.name.split('@').next().unwrap().to_string();
                    t.choosers.push((s.addr, bare))
                }
                if s.short {
                    t.short.insert(s.addr);
                }
                if s.func || s.size > 0 {
                    let stub =
                        stubs::by_linker(&s.name).filter(|_| matches!(e.machine, 20 | 21)).map(|n| format!("{n}@plt"));
                    t.add(s.addr, s.size, stub.unwrap_or(s.name))
                }
            }
            if e.entry != 0 {
                t.call("entry", e.entry)
            }
            if !t.by_name.contains_key("runtime.main") {
                let text = e.loads().find(|s| s.flags & 1 != 0).map_or(0, |s| s.addr);
                let text = e.sections.iter().find(|s| s.name == ".text").map_or(text, |s| s.addr);
                crate::golang::names(&e.data, e.bits, e.entry, text, 0, &mut |n, at, size| {
                    t.call(&n, at);
                    t.add(at, size, n)
                });
            }
            jump_table(&e, &mut t);
            t.tables = address_tables(&e);
            t.unmangle();
            t.by_addr.sort_by(|a, b| order(a).cmp(&order(b)));
            t.choosers.sort();
            t.choosers.dedup();
            if !t.choosers.is_empty() {
                t.choices = choices(&e)
            }
        }
        let t = Arc::new(t);
        if self.bytes + t.bytes > ALL_TABLES {
            (self.tables, self.bytes) = Default::default()
        }
        self.bytes += t.bytes + 1000;
        self.tables.insert(key, t.clone());
        t
    }

    pub fn walker(&mut self, m: &mut Machine) -> Walker {
        let mut w = Walker::default();
        for x in modules(m) {
            let key = (x.file, x.path.clone());
            let u = match self.unwind.get(&key) {
                Some(u) => u.clone(),
                None => {
                    let u = Arc::new(match m.file_whole(x.file) {
                        Some(d) if d.starts_with(b"MZ") => match Pe::read(&d) {
                            Ok(pe) if pe.bits == 64 => {
                                let mut list = pe.functions(&d);
                                list.sort();
                                Unwind::Pe { d, pe, list }
                            }
                            _ => Unwind::None,
                        },
                        Some(d) => Elf::parse(d).ok().and_then(|e| Cfi::read(&e)).map_or(Unwind::None, Unwind::Elf),
                        None => Unwind::None,
                    });
                    if self.unwind.len() >= 300 {
                        self.unwind.clear()
                    }
                    self.unwind.insert(key, u.clone());
                    u
                }
            };
            w.files.push((x.base, x.size, x.bias, u))
        }
        w
    }

    fn real(&mut self, m: &mut Machine, x: &Module, t: &Table) -> Option<Arc<Real>> {
        if t.choosers.is_empty() {
            return None;
        }
        let key = (x.file, x.base);
        let old = self.real.get(&key).cloned();
        if old.as_ref().is_some_and(|r| r.whole) {
            return old;
        }
        let w = m.cpu.regs.bits as usize / 8;
        // one is enough: the processor features are known before the first choice, and glibc has a
        // resolver that never chooses
        let ready = t.choices.iter().any(|(at, first)| {
            let v = crate::expr::peek_n(&mut m.cpu, at.wrapping_add(x.bias), w).unwrap_or(0);
            v != 0 && v != *first && v != first.wrapping_add(x.bias)
        });
        if !ready {
            return old;
        }
        let mut r = Real { whole: true, ..Default::default() };
        for (at, name) in &t.choosers {
            let real = match r.by.get(at) {
                Some(r) => Some(*r),
                None => m
                    .cpu
                    .aside(at.wrapping_add(x.bias), 100_000)
                    .filter(|v| m.cpu.mem.region(*v).is_some_and(|g| g.prot & pretend_core::mem::X != 0)),
            };
            if let Some(v) = real {
                r.by.insert(*at, v);
                r.names.push((v, name.clone()))
            }
        }
        r.names.sort_by(|a, b| (a.0, a.1.starts_with('_'), &a.1).cmp(&(b.0, b.1.starts_with('_'), &b.1)));
        let r = Arc::new(r);
        self.real.insert(key, r.clone());
        Some(r)
    }

    pub fn is_chosen(&mut self, m: &mut Machine, at: u64) -> bool {
        let Some(x) = Names::module_of(m, at) else { return false };
        let t = self.table(m, &x);
        self.real(m, &x, &t).is_some_and(|r| r.names.iter().any(|n| n.0 == at))
    }

    pub fn choose_here(&mut self, m: &mut Machine) -> bool {
        let pc = m.cpu.regs.at();
        let Some(x) = Names::module_of(m, pc) else { return false };
        let t = self.table(m, &x);
        let at = pc.wrapping_sub(x.bias);
        let i = t.choosers.partition_point(|c| c.0 < at);
        let Some((_, name)) = t.choosers.get(i).filter(|c| c.0 == at) else { return false };
        let key = (x.file, x.base);
        if self.real.get(&key).is_some_and(|r| r.by.contains_key(&at)) {
            return true;
        }
        let Some(v) = m.cpu.aside(pc, 1_000_000) else { return false };
        let r = Arc::make_mut(self.real.entry(key).or_default());
        r.by.insert(at, v);
        r.names.push((v, name.clone()));
        r.names.sort();
        true
    }

    pub fn own(&mut self, m: &mut Machine) -> Own {
        let Some(x) = modules(m).into_iter().next() else { return Own::default() };
        let key = (x.file, x.base);
        if let Some(mut o) = self.own.get(&key).cloned() {
            o.loaded(m);
            o.made = self.own_made(m, &x);
            self.add_found(m, &x, &mut o);
            return o;
        }
        let known = self.known.get_or_insert_with(|| Arc::new(library_names(m))).clone();
        let t = self.table(m, &x);
        let mut lib: Vec<(u64, u64)> = vec![];
        if ["__libc_start_main", "runtime.main", "__tmainCRTStartup"].iter().any(|n| t.by_name.contains_key(*n)) {
            let (mut next, mut last) = (None, None);
            for (at, size, name) in t.by_addr.iter().rev() {
                if last != Some(*at) {
                    (next, last) = (last, Some(*at))
                }
                let bare = name.split('@').next().unwrap();
                if known.contains(bare) || of_language(bare) {
                    let next = next.unwrap_or(at.saturating_add(16));
                    let own = at.saturating_add(*size);
                    let end = if *size > 0 {
                        own.checked_next_multiple_of(16).unwrap_or(own).min(next.max(own))
                    } else {
                        next
                    };
                    lib.push((at.wrapping_add(x.bias), end.wrapping_add(x.bias)))
                }
            }
        }
        let mut o = Own {
            main: Some((x.base, x.base.saturating_add(x.size))),
            lib: Arc::new(flat(lib)),
            others: Default::default(),
            made: None,
            protector: Default::default(),
        };
        self.own.insert(key, o.clone());
        o.loaded(m);
        o.made = self.own_made(m, &x);
        self.add_found(m, &x, &mut o);
        o
    }

    /// What the run and the recognized functions tell about the code of a program.
    fn add_found(&self, m: &Machine, x: &Module, o: &mut Own) {
        let more = self.runtime_in(x);
        if !more.is_empty() {
            o.lib = Arc::new(flat(o.lib.iter().copied().chain(more).collect()))
        }
        let image = m.images.iter().find(|i| i.file == x.file && !i.packer.is_empty());
        let since = image.and_then(|i| i.leads).unwrap_or(0);
        let packer = image.map_or(&[][..], |i| &i.packer[..]);
        o.protector = (since, Arc::new(flat(packer.iter().chain(&self.found.guarded).copied().collect())))
    }

    /// Whether the code at an address is 32-bit or 64-bit. Beneath a 32-bit Windows program runs
    /// 64-bit system code.
    pub fn bits_at(&mut self, m: &mut Machine, at: u64) -> u32 {
        if !matches!(m.sys.os, Os::Windows(_)) {
            return m.cpu.regs.bits;
        }
        if let Some(x) = Names::module_of(m, at) {
            let b = self.table(m, &x).bits;
            if b != 0 {
                return b;
            }
        }
        if at >> 32 == 0 {
            self.bits(m)
        } else {
            64
        }
    }

    pub fn bits(&mut self, m: &mut Machine) -> u32 {
        let now = m.cpu.regs.bits;
        if !matches!(m.sys.os, Os::Windows(_)) || now == 32 {
            return now;
        }
        let Some(x) = modules(m).into_iter().next() else { return now };
        match self.table(m, &x).bits {
            0 => now,
            b => b,
        }
    }

    pub fn sized(&mut self, m: &mut Machine, at: u64) -> Option<(u64, u64)> {
        if let Some(x) = self.made_at(at) {
            return Some((x.code, x.code + x.size));
        }
        let x = Names::module_of(m, at)?;
        if let Some(f) = self.mains.get(&(x.file, x.base)).filter(|f| at >= f.0 && at < f.1 && f.1 - f.0 > 1) {
            return Some(*f);
        }
        if matches!(m.sys.os, Os::Windows(_)) {
            return None;
        }
        let t = self.table(m, &x);
        let a = at.wrapping_sub(x.bias);
        let k = t.by_addr.partition_point(|s| s.0 <= a);
        let s = t.by_addr[..k].iter().rev().take(100).find(|s| s.1 > 0 && a - s.0 < s.1 && !s.2.contains('@'))?;
        Some((s.0.wrapping_add(x.bias), s.0.wrapping_add(s.1).wrapping_add(x.bias)))
    }

    pub fn starts(&mut self, m: &mut Machine, at: u64) -> Vec<u64> {
        let Some(x) = Names::module_of(m, at) else { return vec![] };
        let arch = m.cpu.regs.arch;
        self.table(m, &x).by_addr.iter().map(|s| arch.code_at(s.0.wrapping_add(x.bias))).collect()
    }

    pub fn tables_of(&mut self, m: &mut Machine, x: &Module) -> Vec<(u64, u64)> {
        self.table(m, x).tables.iter().map(|t| (t.0.wrapping_add(x.bias), t.1.wrapping_add(x.bias))).collect()
    }

    pub fn start_of(&mut self, m: &mut Machine, x: &Module) -> Option<u64> {
        Some(self.table(m, x).entry).filter(|e| *e != 0).map(|e| e.wrapping_add(x.bias))
    }

    pub fn entry(&mut self, m: &mut Machine) -> Option<u64> {
        let x = modules(m).into_iter().next()?;
        let t = self.table(m, &x);
        if t.net.as_ref().is_some_and(|n| n.alone) {
            return self.main(m).map(|a| a.0);
        }
        let e = t.entry;
        if let Os::Raw(r) = &m.sys.os {
            return Some(r.entry);
        }
        (e != 0).then(|| e.wrapping_add(x.bias))
    }

    pub fn main(&mut self, m: &mut Machine) -> Option<(u64, bool)> {
        let x = modules(m).into_iter().next()?;
        if let Some(a) = self.mains.get(&(x.file, x.base)) {
            return Some((a.0, true));
        }
        let t = self.table(m, &x);
        if x.base >> 63 != 0 && t.entry != 0 {
            return Some((t.by_name.get("DriverEntry").copied().unwrap_or(t.entry).wrapping_add(x.bias), true));
        }
        if let Some(n) = t.net.as_ref().filter(|n| n.meta.main != 0) {
            let i = n.meta.main as usize - 1;
            let at = n.meta.methods.get(i)?.rva as u64 + x.base;
            let made = self.made.values().find(|x| x.il == at + 1 || x.il == at + 12).map(|x| x.code);
            return made.or_else(|| n.code.iter().find(|c| c.2 == i).map(|c| c.0 as u64 + x.base)).map(|a| (a, true));
        }
        if let Some(a) = t.by_name.get("main.main") {
            return Some((a.wrapping_add(x.bias), true));
        }
        let named = ["main", "wmain", "WinMain", "wWinMain"].iter().find_map(|n| t.by_name.get(*n));
        named.map(|a| (a.wrapping_add(x.bias), false))
    }

    pub fn same_mains(&mut self, other: &Names) {
        self.mains.clone_from(&other.mains)
    }

    pub fn set_main(&mut self, m: &Machine, at: (u64, u64)) {
        if let Some(x) = modules(m).into_iter().next() {
            self.mains.insert((x.file, x.base), at);
        }
    }

    pub fn module_of(m: &Machine, at: u64) -> Option<Module> {
        modules(m).into_iter().find(|x| at >= x.base && at - x.base < x.size)
    }

    pub fn of(&mut self, m: &mut Machine, at: u64) -> Option<String> {
        self.of_in(m, at, 0)
    }

    fn of_in(&mut self, m: &mut Machine, at: u64, jumps: u32) -> Option<String> {
        let plus = |n: u64| if n == 0 { String::new() } else { format!("+{n:#x}") };
        if let Some((from, (size, name))) = self.given.range(..=at).next_back() {
            if at - from < (*size).max(1) {
                return Some(format!("{name}{}", plus(at - from)));
            }
        }
        let mods = modules(m);
        if let Some(f) = mods.first().and_then(|x| self.mains.get(&(x.file, x.base))).filter(|f| at >= f.0 && at < f.1)
        {
            return Some(format!("main{}", plus(at - f.0)));
        }
        if let Some(x) = self.made_at(at) {
            return Some(format!("{}{}", self.name_of(m, &x).0, plus(at - x.code)));
        }
        let Some(i) = mods.iter().position(|x| at >= x.base && at - x.base < x.size) else {
            let found = self.recognized(m, at).map(|f| format!("{}{}", f.name, plus(at - f.at)));
            return found.or_else(|| self.behind(m, at).map(|x| self.name_of(m, &x).0.to_string()));
        };
        let x = &mods[i];
        let t = self.table(m, x);
        let a = at.wrapping_sub(x.bias);
        let k = t.by_addr.partition_point(|s| s.0 <= a);
        let hit = t.by_addr[..k].last().map(|s| s.0).and_then(|start| {
            let from = t.by_addr.partition_point(|s| s.0 < start);
            t.by_addr[from..k]
                .iter()
                .take(1000)
                .find(|s| a - s.0 < s.1.max(1) || s.1 == 0 && a - s.0 < 4096 && s.2 != "entry")
        });
        if hit.is_none_or(|s| a - s.0 >= s.1.max(1)) {
            if let Some(f) = self.recognized(m, at) {
                let name = format!("{}{}", f.name, plus(at - f.at));
                return Some(if i == 0 { name } else { format!("{}!{name}", x.name) });
            }
            let below = t.by_addr[..k].last().map_or(0, |s| s.0.wrapping_add(x.bias));
            if let Some(r) = self.real(m, x, &t) {
                let n = r.names.partition_point(|s| s.0 <= at);
                if let Some(start) = r.names[..n].last().map(|s| s.0).filter(|s| at - s < 4096 && *s >= below) {
                    let first = r.names.partition_point(|s| s.0 < start);
                    let name = format!("{}{}", r.names[first].1, plus(at - start));
                    return Some(if i == 0 { name } else { format!("{}!{name}", x.name) });
                }
            }
        }
        if jumps < 4 && hit.is_none_or(|s| s.1 == 0 && a != s.0) && !t.choosers.is_empty() {
            if let Some(v) = stub(&mut m.cpu, at, t.code) {
                if v != at && m.cpu.mem.region(v).is_some_and(|g| g.prot & pretend_core::mem::X != 0) {
                    let real = self.real(m, x, &t).and_then(|r| {
                        Some(r.names[r.names.partition_point(|n| n.0 < v)..].first().filter(|n| n.0 == v)?.1.clone())
                    });
                    let name = real.or_else(|| self.of_in(m, v, jumps + 1))?;
                    if !name.contains("+0x") {
                        return Some(name);
                    }
                }
            }
        }
        Some(match hit {
            Some(s) if i == 0 => format!("{}{}", t.show(&s.2), plus(a - s.0)),
            Some(s) => format!("{}!{}{}", x.name, t.show(&s.2), plus(a - s.0)),
            None => format!("{}{}", x.name, plus(at - x.base)),
        })
    }

    pub fn show(&mut self, m: &mut Machine, at: u64) -> String {
        match self.of(m, at) {
            Some(n) => format!("{at:#x} {n}"),
            None => format!("{at:#x}"),
        }
    }

    pub fn short(&mut self, m: &mut Machine, at: u64) -> Option<bool> {
        let x = modules(m).into_iter().find(|x| at >= x.base && at - x.base < x.size)?;
        let t = self.table(m, &x);
        let a = at.wrapping_sub(x.bias);
        let s = t.by_addr[..t.by_addr.partition_point(|s| s.0 <= a)].last().filter(|s| a - s.0 < s.1.max(1))?;
        Some(t.short.contains(&s.0))
    }

    pub fn find(&mut self, m: &mut Machine, name: &str) -> Option<u64> {
        self.search(m, name, false, 0)
    }

    /// The functions of all libraries that define this name, for a name without its library.
    pub fn all_named(&mut self, m: &mut Machine, name: &str) -> Vec<u64> {
        let (module, func) = in_module(name);
        if module.is_some() {
            return vec![];
        }
        let mods = modules(m);
        mods.iter().filter_map(|x| Some(self.table(m, x).by_name.get(func)?.wrapping_add(x.bias))).collect()
    }

    /// All functions with a fitting name, in every file and among those recognized without one.
    pub fn all_that(&mut self, m: &mut Machine, fits: impl Fn(&str) -> bool) -> Vec<u64> {
        let found = self.found.by_at.values().filter(|f| f.is_name() && fits(&f.name)).map(|f| f.at);
        let mut v: Vec<u64> = found.collect();
        for x in modules(m) {
            let t = self.table(m, &x);
            v.extend(t.by_name.iter().filter(|n| fits(n.0)).map(|n| n.1.wrapping_add(x.bias)))
        }
        v.sort();
        v.dedup();
        v
    }

    pub fn find_soon(&mut self, m: &mut Machine, name: &str) -> Option<u64> {
        self.search(m, name, false, 0).or_else(|| self.search(m, name, true, 0))
    }

    pub fn comes_later(&mut self, m: &mut Machine, name: &str) -> bool {
        let mods = modules(m);
        let Some(first) = mods.first() else { return false };
        let elsewhere = self.table(m, first).from.get(name).is_some_and(|d| !d.eq_ignore_ascii_case("ntdll.dll"));
        elsewhere
            && !mods[1..].iter().filter(|x| !x.name.eq_ignore_ascii_case("ntdll.dll")).any(|x| {
                let t = self.table(m, x);
                t.by_name.contains_key(name) || t.forward.contains_key(name)
            })
    }

    fn search(&mut self, m: &mut Machine, name: &str, soon: bool, over: u32) -> Option<u64> {
        let (name, plus) = match name.rsplit_once('+').and_then(|(n, p)| Some((n, crate::expr::number(p)?))) {
            Some(x) => x,
            None => (name, 0),
        };
        if let Some(x) = self.given.iter().find(|x| x.1 .1 == name) {
            return Some(x.0.wrapping_add(plus));
        }
        let mods = modules(m);
        let (module, func) = in_module(name);
        // for a plain name the program comes first, then the real definition: kernel32 only forwards
        // to kernelbase
        let mut order: Vec<&Module> = mods.iter().filter(|x| module.is_none_or(|n| same_module(n, &x.name))).collect();
        if module.is_none() && !order.is_empty() {
            let asked = self
                .table(m, order[0])
                .from
                .get(func)
                .filter(|d| !d.eq_ignore_ascii_case("kernel32.dll"))
                .cloned()
                .unwrap_or_default();
            order[1..].sort_by_key(|x| {
                (
                    !x.name.eq_ignore_ascii_case(&asked),
                    ["kernelbase.dll", "ucrtbase.dll", "kernel32.dll", "vcruntime140.dll", "msvcrt.dll"]
                        .iter()
                        .position(|n| x.name.eq_ignore_ascii_case(n))
                        .unwrap_or(9),
                )
            });
        }
        let mut leads = None;
        for x in order {
            let t = self.table(m, x);
            if let Some(a) = t.by_name.get(func) {
                if !soon && t.choosers.binary_search_by_key(a, |c| c.0).is_ok() {
                    return self.real(m, x, &t)?.by.get(a).map(|r| r.wrapping_add(plus));
                }
                return Some(a.wrapping_add(x.bias).wrapping_add(plus));
            }
            if leads.is_none() {
                leads = t.forward.get(func).cloned()
            }
            if func.contains('@') {
                if let Some(s) = t.by_addr.iter().find(|s| s.2 == func) {
                    return Some(s.0.wrapping_add(x.bias).wrapping_add(plus));
                }
            }
            if func == "main" && x.base == mods[0].base {
                if let Some(f) = self.main(m) {
                    return Some(f.0.wrapping_add(plus));
                }
            }
            let (from, to) = (x.base, x.base.saturating_add(x.size));
            if x.base == mods[0].base || module.is_some() {
                let within = |a: u64| module.is_none() || (from..to).contains(&a);
                if let Some(a) = self.found.find(func, within) {
                    return Some(a.wrapping_add(plus));
                }
            }
        }
        if !self.made.is_empty() {
            let v = self.methods(m, name);
            let made = v.iter().filter_map(|f| f.made).min_by_key(|x| x.when).map(|x| x.code);
            if let Some(at) = made.or_else(|| v.iter().find_map(|f| f.ready)) {
                return Some(at.wrapping_add(plus));
            }
        }
        // `NTDLL.RtlAllocateHeap`, or an API set, which is not a file
        if let Some((l, f)) = leads.as_deref().and_then(|l| l.rsplit_once('.')) {
            let there = if l.to_lowercase().starts_with("api-") || l.to_lowercase().starts_with("ext-") {
                f.to_string()
            } else {
                format!("{l}!{f}")
            };
            if there != name && over < 8 {
                return self.search(m, &there, soon, over + 1).map(|a| a.wrapping_add(plus));
            }
        }
        let named = mods.iter().find(|x| same_module(name, &x.name)).filter(|_| module.is_none()).map(|x| x.base);
        let there = |x: &Module, i: usize| module.map_or(came_along(&mods)[i], |w| same_module(w, &x.name));
        let ours: Vec<Module> = mods.iter().enumerate().filter(|(i, x)| there(x, *i)).map(|x| x.1.clone()).collect();
        named.or_else(|| by_address(m, &ours, func)).map(|a| a.wrapping_add(plus))
    }

    pub fn like(&mut self, m: &mut Machine, part: &str, max: usize) -> Vec<String> {
        self.having(m, part, max).into_iter().map(|x| x.0).collect()
    }

    pub fn having(&mut self, m: &mut Machine, part: &str, max: usize) -> Vec<(String, u64)> {
        let (module, name) = in_module(part);
        let mods = modules(m);
        let ours = came_along(&mods);
        if module.is_none() && !name.is_empty() && mods.iter().zip(&ours).any(|(x, o)| *o && same_module(name, &x.name))
        {
            return self.having(m, &format!("{name}!"), max);
        }
        let part = name.to_lowercase();
        let mut v = vec![];
        if module.is_none() && !part.is_empty() {
            let fits = self.given.iter().filter(|x| like(&x.1 .1, &part)).take(max);
            v.extend(fits.map(|x| (x.1 .1.clone(), *x.0)))
        }
        let all = |i: &usize| module.map_or(ours[*i] || !part.is_empty(), |n| same_module(n, &mods[*i].name));
        let mut order: Vec<usize> = (0..mods.len()).filter(all).collect();
        order.sort_by_key(|i| !ours[*i]);
        for (k, i) in order.into_iter().enumerate() {
            let x = &mods[i];
            if k == 1 && module.is_none() {
                self.hidden_having(&part, &mut v)
            }
            let t = self.table(m, x);
            if let Some(net) = t.net.clone().filter(|_| ours[i] || module.is_some()) {
                let code: HashMap<u64, u64> = self.made.values().map(|x| (x.il, x.code)).collect();
                let ready: HashSet<usize> = net.code.iter().map(|c| c.2).collect();
                for (k, y) in net.meta.methods.iter().enumerate().filter(|(_, y)| like(&y.name, &part)) {
                    let il = x.base + y.rva as u64;
                    let at = code.get(&(il + 1)).or(code.get(&(il + 12))).copied().unwrap_or(0);
                    if at == 0 && ready.contains(&k) {
                        continue;
                    }
                    v.push((if i == 0 { y.name.clone() } else { format!("{}!{}", x.name, y.name) }, at));
                    if v.len() >= max {
                        return v;
                    }
                }
            }
            for f in self.found.clone().by_at.values().filter(|f| f.is_name() && like(&f.name, &part)) {
                let loose = i == 0 && !mods.iter().any(|x| f.at >= x.base && f.at - x.base < x.size);
                if loose || f.at >= x.base && f.at - x.base < x.size {
                    v.push((if i == 0 { f.name.clone() } else { format!("{}!{}", x.name, f.name) }, f.at))
                }
            }
            for (at, _, n) in t.by_addr.iter().filter(|s| t.has(&s.2, &part)) {
                let n = t.show(n);
                let one = (if i == 0 { n.into() } else { format!("{}!{n}", x.name) }, at.wrapping_add(x.bias));
                if v.last() == Some(&one) {
                    continue;
                }
                v.push(one);
                if v.len() >= max {
                    return v;
                }
            }
        }
        if v.is_empty() && module.is_none() && mods.iter().any(|x| same_module(name, &x.name)) {
            return self.having(m, &format!("{name}!"), max);
        }
        v
    }

    pub fn foreign(m: &Machine) -> u64 {
        came_along(&modules(m)).iter().filter(|o| !**o).count() as u64
    }

    pub fn know(&mut self, list: &managed::List) {
        if !Arc::ptr_eq(&self.list, list) {
            (self.made, self.methods) = Default::default();
            self.managed.clear();
            self.hidden.clear();
            self.compiled(list);
            self.list = list.clone();
        }
    }

    pub fn compiled(&mut self, new: &[(u64, Event)]) {
        for (_, e) in new {
            match e {
                Event::Made(x) if x.code != 0 => {
                    Arc::make_mut(&mut self.made).insert(x.code, *x);
                    Arc::make_mut(&mut self.methods).insert(x.method, x.code);
                }
                Event::File(f) => {
                    let read = || {
                        let n = Net::new(f.meta.clone(), true);
                        (f.clone(), Arc::new(Net { flat: f.flat.then(|| f.pe.clone()), size: f.size, ..n }))
                    };
                    let n = self.nets.entry(Arc::as_ptr(f) as usize).or_insert_with(read).1.clone();
                    self.hidden.insert(f.base, n);
                }
                _ => {}
            }
        }
    }

    fn made_at(&self, at: u64) -> Option<Made> {
        self.made.range(..=at).next_back().map(|x| *x.1).filter(|x| at - x.code < x.size)
    }

    fn hidden_having(&self, part: &str, v: &mut Vec<(String, u64)>) {
        let code: HashMap<u64, u64> = self.made.values().map(|x| (x.il, x.code)).collect();
        for (base, net) in &self.hidden {
            for y in net.meta.methods.iter().filter(|y| like(&y.name, part)) {
                let il = base + net.place(y.rva);
                v.push((
                    format!("{} (library at {base:#x}, only in memory)", y.name),
                    code.get(&(il + 1)).or(code.get(&(il + 12))).copied().unwrap_or(0),
                ))
            }
        }
    }

    fn behind(&self, m: &mut Machine, at: u64) -> Option<Made> {
        if self.made.is_empty() {
            return None;
        }
        let mut b = [0; 5];
        if m.cpu.peek(at, &mut b) == 5 && b[0] == 0xe9 {
            let to = at.wrapping_add(5).wrapping_add_signed(i32::from_le_bytes(b[1..].try_into().unwrap()) as i64);
            if let Some(x) = self.made.get(&to) {
                return Some(*x);
            }
        }
        let code = self.methods.get(&managed::stub_of(&mut m.cpu, at)?)?;
        self.made.get(code).copied()
    }

    pub fn is_managed(&self) -> bool {
        !self.made.is_empty()
    }

    fn net_at(&mut self, m: &mut Machine, at: u64) -> Option<(u64, Arc<Net>, Option<(bool, bool, Module)>)> {
        let mods = modules(m);
        if let Some(i) = mods.iter().position(|x| at >= x.base && at - x.base < x.size) {
            let x = mods[i].clone();
            return Some((x.base, self.table(m, &x).net.clone()?, Some((i == 0, came_along(&mods)[i], x))));
        }
        let (base, n) = self.hidden.range(..=at).next_back().filter(|(b, n)| at - **b < n.size)?;
        Some((*base, n.clone(), None))
    }

    fn name_of(&mut self, m: &mut Machine, x: &Made) -> (Arc<str>, bool) {
        if let Some(n) = self.managed.get(&(x.il, x.len)) {
            return n.clone();
        }
        let r = match self.net_at(m, x.il) {
            Some((base, net, file)) => {
                let name =
                    net.method(x.il - base).map_or(format!("method@{:#x}", x.il), |i| net.meta.methods[i].name.clone());
                match file {
                    Some((false, ours, f)) => (format!("{}!{name}", f.name).into(), ours),
                    _ => (name.into(), true),
                }
            }
            None => {
                let first = modules(m).into_iter().next();
                let own = first.and_then(|f| self.table(m, &f).net.clone()).is_some_and(|n| n.makes)
                    || self.hidden.values().any(|n| n.makes);
                (format!("dynamic@{:#x}", x.il).into(), own)
            }
        };
        self.managed.insert((x.il, x.len), r.clone());
        r
    }

    fn own_made(&mut self, m: &mut Machine, x: &Module) -> Option<(Arc<Vec<(u64, u64)>>, bool)> {
        let alone = self.table(m, x).net.as_ref()?.alone;
        let made = self.made.clone();
        let v = made.values().filter(|x| self.name_of(m, x).1).map(|x| (x.code, x.code + x.size)).collect();
        Some((Arc::new(v), alone))
    }

    /// The metadata that may describe the type with a method table: that of the file it is in, or of
    /// all files of the program.
    pub fn nets_of(&mut self, m: &mut Machine, table: u64) -> Vec<Arc<Net>> {
        let mods = modules(m);
        if let Some(x) = mods.iter().find(|x| table >= x.base && table - x.base < x.size) {
            return self.table(m, x).net.iter().cloned().collect();
        }
        let own: Vec<Module> = came_along(&mods).into_iter().zip(&mods).filter(|x| x.0).map(|x| x.1.clone()).collect();
        let mut v: Vec<Arc<Net>> = own.iter().filter_map(|x| self.table(m, x).net.clone()).collect();
        v.extend(self.hidden.values().cloned());
        v
    }

    pub fn exception_type(&mut self, m: &mut Machine, at: u64) -> Option<String> {
        let row = crate::expr::peek_n(&mut m.cpu, at + 10, 2)? as usize;
        let mods = modules(m);
        let inside = mods.iter().find(|x| at >= x.base && at - x.base < x.size);
        if let Some(x) = inside {
            return self.table(m, x).net.as_ref()?.meta.type_name(row);
        }
        let nets: Vec<Arc<Net>> = self.hidden.values().cloned().collect();
        let own = mods.first().and_then(|x| self.table(m, x).net.clone());
        own.iter().chain(&nets).find_map(|n| n.meta.exception(row))
    }

    pub fn methods(&mut self, m: &mut Machine, name: &str) -> Vec<Found> {
        let (module, want) = name.split_once('!').map_or((None, name), |(a, b)| (Some(a), b));
        let mut want = want.replace("::", ".");
        let all = module.is_some() && want.is_empty() || want.ends_with('*');
        if all {
            want.truncate(want.trim_end_matches('*').trim_end_matches('.').len())
        }
        let inside = format!(".{want}.");
        let fits = |n: &str| {
            all && (want.is_empty() || n.contains(&inside) || n.starts_with(&inside[1..]))
                || !all && n == want
                || !all
                    && n.len() > want.len()
                    && n.ends_with(&want)
                    && (want.starts_with('.') || n.as_bytes()[n.len() - want.len() - 1] == b'.')
        };
        let mut v = vec![];
        let mods = modules(m);
        let ours = came_along(&mods);
        for (i, x) in mods.iter().enumerate().filter(|(i, x)| module.map_or(ours[*i], |w| same_module(w, &x.name))) {
            let Some(net) = self.table(m, x).net.clone() else { continue };
            for (k, y) in net.meta.methods.iter().enumerate().filter(|(_, y)| fits(&y.name)) {
                let il = x.base + y.rva as u64;
                let made =
                    self.made.values().filter(|x| x.il == il + 1 || x.il == il + 12).min_by_key(|x| x.when).copied();
                let name = if i == 0 { y.name.clone() } else { format!("{}!{}", x.name, y.name) };
                let ready = net.ready(k).map(|a| x.base + a);
                v.push(Found { name, net: net.clone(), method: k, base: x.base, file: Some(x.clone()), made, ready })
            }
        }
        if module.is_none() {
            for (base, net) in self.hidden.clone() {
                for (k, y) in net.meta.methods.iter().enumerate().filter(|(_, y)| fits(&y.name)) {
                    let il = base + net.place(y.rva);
                    let made = self
                        .made
                        .values()
                        .filter(|x| x.il == il + 1 || x.il == il + 12)
                        .min_by_key(|x| x.when)
                        .copied();
                    v.push(Found {
                        name: y.name.clone(),
                        net: net.clone(),
                        method: k,
                        base,
                        file: None,
                        made,
                        ready: None,
                    })
                }
            }
        }
        v
    }

    pub fn method_at(&mut self, m: &mut Machine, at: u64) -> Option<(String, Made, Option<Arc<Net>>)> {
        let x = self.made_at(at)?;
        let name = self.name_of(m, &x).0.to_string();
        let net = match self.net_at(m, x.il) {
            Some(n) => Some(n.1),
            None => {
                let first = modules(m).into_iter().next()?;
                self.table(m, &first).net.clone()
            }
        };
        Some((name, x, net))
    }

    /// The metadata of the method at an address, its index, and the type that generic code was made for.
    fn method_of(&mut self, m: &mut Machine, at: u64) -> Option<(Arc<Net>, usize, String)> {
        if let Some(x) = self.made_at(at).or_else(|| self.behind(m, at)) {
            let (base, net, _) = self.net_at(m, x.il)?;
            let i = net.method(x.il - base)?;
            return Some((net, i, String::new()));
        }
        let (base, net, _) = self.net_at(m, at)?;
        let k = net.code.binary_search_by_key(&(at - base), |c| c.0 as u64).ok()?;
        let (i, of) = (net.code[k].2, net.code[k].3.clone());
        Some((net, i, of))
    }

    /// The names of the parameters of a method, for each of its [`Names::kinds`].
    pub fn parameters(&mut self, m: &mut Machine, at: u64) -> Vec<String> {
        let Some((kinds, _)) = self.kinds(m, at) else { return vec![] };
        let Some((net, i, _)) = self.method_of(m, at) else { return vec![] };
        let named = net.meta.parameters(i);
        let hidden = kinds.iter().take(2).filter(|k| *k == "hidden").count();
        let this = net.meta.methods.get(i).is_some_and(|y| y.of_object) as usize;
        let first = hidden + this;
        (0..kinds.len())
            .map(|k| match k.checked_sub(first) {
                Some(k) => named.get(k).cloned().unwrap_or_default(),
                None => {
                    if this > 0 {
                        "this".into()
                    } else {
                        String::new()
                    }
                }
            })
            .collect()
    }

    /// Parameters and return type of a compiled method. Shared generic code takes an extra argument
    /// that names the type, shown as "hidden".
    pub fn kinds(&mut self, m: &mut Machine, at: u64) -> Option<(Vec<String>, String)> {
        let (net, i, of) = self.method_of(m, at)?;
        let y = net.meta.methods.get(i)?;
        let (mut v, back, general) = net.meta.kinds(y)?;
        let hides = general || y.name.contains('`') && (!y.of_object || y.of_value);
        if hides && of.is_empty() {
            return None;
        }
        if hides && of.contains("class") {
            v.insert(0, "hidden".into())
        }
        if y.of_object {
            v.insert(0, "object".into())
        }
        Some((v, back))
    }

    pub fn bytes_of(m: &mut Machine, x: &Module) -> Option<Arc<Vec<u8>>> {
        m.file_whole(x.file)
    }

    pub fn functions(&mut self, m: &mut Machine, x: &Module) -> Vec<(u64, String)> {
        let t = self.table(m, x);
        let mut v: Vec<(u64, String)> =
            t.by_addr.iter().filter(|s| !s.2.contains('@')).map(|s| (s.0.wrapping_add(x.bias), s.2.clone())).collect();
        v.extend(self.real(m, x, &t).iter().flat_map(|r| r.names.iter().cloned()));
        for (name, to) in &t.forward {
            let Some((file, f)) = to.rsplit_once('.') else { continue };
            if let Some(y) = modules(m).into_iter().find(|y| same_module(file, &y.name)) {
                if let Some(at) = self.table(m, &y).by_name.get(f) {
                    v.push((at.wrapping_add(y.bias), name.clone()))
                }
            }
        }
        v
    }

    pub fn imports(&mut self, m: &mut Machine) -> Vec<(String, u64)> {
        modules(m).into_iter().next().map_or(vec![], |x| self.imports_of(m, &x))
    }

    pub fn imports_of(&mut self, m: &mut Machine, x: &Module) -> Vec<(String, u64)> {
        let t = self.table(m, x);
        let iat = t.by_addr.iter().any(|s| s.2.ends_with("@iat"));
        let end = if iat { "@iat" } else { "@plt" };
        t.by_addr
            .iter()
            .filter(|s| s.2.ends_with(end))
            .map(|s| (t.show(&s.2).into(), s.0.wrapping_add(x.bias)))
            .collect()
    }
}

fn in_module(name: &str) -> (Option<&str>, &str) {
    match name.split_once('!') {
        Some((x, f)) if !x.contains("::") && !x.contains(['(', '<']) && !x.ends_with("operator") => (Some(x), f),
        _ => (None, name),
    }
}

pub(crate) fn same_module(want: &str, name: &str) -> bool {
    let (w, n) = (want.to_lowercase(), name.to_lowercase());
    w == n
        || n.split('.').next() == Some(&w)
        || n.strip_suffix(".dll") == Some(&w)
        || n.strip_suffix(".exe") == Some(&w)
}

/// Sorts by address. Of several names for one place the plain one comes first: `write` before
/// `__write`.
fn order(s: &(u64, u64, String)) -> (u64, bool, u64, usize, &str) {
    (s.0, s.2.starts_with('_') || s.2 == "FatalExit", s.1, s.2.len(), &s.2)
}

fn stub(c: &mut pretend_core::Cpu, at: u64, code: (u16, bool)) -> Option<u64> {
    let mut b = [0; 16];
    let n = c.peek(at, &mut b);
    let w = c.regs.bits as usize / 8;
    if !matches!(code.0, 3 | 62) {
        return match stubs::one(code, 0, &b[..n], at)?.0 {
            To::Slot(slot) => crate::expr::peek_n(c, slot, w),
            To::Name(_) => None,
        };
    }
    let mut i = if b.starts_with(&[0xf3, 0x0f, 0x1e]) { 4 } else { 0 };
    if b[i] == 0xf2 {
        i += 1
    }
    if n < 16 || b[i..i + 2] != [0xff, 0x25] {
        return None;
    }
    let d = i32::from_le_bytes(b[i + 2..i + 6].try_into().unwrap());
    let slot = if w == 8 { at.wrapping_add(i as u64 + 6).wrapping_add_signed(d as i64) } else { d as u32 as u64 };
    crate::expr::peek_n(c, slot, w)
}

fn choices(e: &Elf) -> Vec<(u64, u64)> {
    let w = e.bits as usize / 8;
    let num = |at: u64, n: usize| pretend_os::elf::number(&e.data, e.big, at, n);
    let chosen = match e.machine {
        62 => 37,
        3 => 42,
        183 => 1032,
        40 => 160,
        243 => 58,
        20 | 21 => 248,
        22 => 61,
        _ => return vec![],
    };
    let mut v = vec![];
    let mut rows = 1_000_000;
    for s in e.sections.iter().filter(|s| matches!(s.kind, 4 | 9) && s.flags & 2 != 0) {
        let step = (2 + (s.kind == 4) as u64) * w as u64;
        for i in 0..s.size / step {
            if !take(&mut rows, 1) {
                return v;
            }
            let p = s.off.saturating_add(i * step);
            let (Some(slot), Some(info)) = (num(p, w), num(p.saturating_add(w as u64), w)) else { break };
            let kind = if w == 8 { info & 0xffff_ffff } else { info & 0xff };
            if kind == chosen {
                v.push((slot, e.file_off(slot).and_then(|o| num(o, w)).unwrap_or(0)))
            }
        }
    }
    v
}

fn address_tables(e: &Elf) -> Vec<(u64, u64)> {
    let mut v: Vec<(u64, u64)> = e
        .sections
        .iter()
        .filter(|s| [".got", ".got.plt", ".got2", ".toc"].contains(&&s.name[..]))
        .map(|s| (s.addr, s.addr.saturating_add(s.size)))
        .collect();
    let dy = e.dynamic();
    let get = |t: u64| dy.iter().find(|x| x.0 == t).map(|x| x.1);
    // DT_PLTGOT holds the local entries, then one for each symbol from the first GOT symbol on
    if let (8, Some(at), Some(own), Some(all), Some(first)) =
        (e.machine, get(3), get(0x7000_000a), get(0x7000_0011), get(0x7000_0013))
    {
        let n = own.saturating_add(all.saturating_sub(first)).min(1 << 20);
        v.push((at, at.saturating_add(n * e.bits as u64 / 8)))
    }
    v
}

fn jump_table(e: &Elf, t: &mut Table) {
    let d = &e.data[..];
    let num = |at: u64, n: usize| pretend_os::elf::number(d, e.big, at, n);
    let dy = e.dynamic();
    let get = |t: u64| dy.iter().find(|x| x.0 == t).map(|x| x.1);
    let off = |t: u64| get(t).and_then(|a| e.file_off(a));
    let (Some(syms), Some(strs)) = (off(6), off(5)) else { return };
    let wide = e.bits == 64;
    let w = e.bits as usize / 8;
    let mut slots: HashMap<u64, String> = HashMap::new();
    let mut names = 64 << 20;
    let name_of = |sym: u64| {
        let name = num(syms.saturating_add(sym * if wide { 24 } else { 16 }), 4).filter(|n| sym > 0 && *n > 0)?;
        let b = d.get(strs.saturating_add(name) as usize..)?;
        let n = b.iter().take(4096).position(|c| *c == 0).unwrap_or(0);
        Some(format!("{}@plt", String::from_utf8_lossy(&b[..n])))
    };
    // jump relocations, and the ordinary ones for programs that bind everything at start
    for (table, size, with_addend) in [(23, 2, get(20) == Some(7)), (7, 8, true), (17, 18, false)] {
        let (Some(at), Some(size)) = (off(table), get(size)) else { continue };
        let step = (2 + with_addend as u64) * w as u64;
        for i in 0..(size / step).min(200_000) {
            let p = at.saturating_add(i * step);
            let (Some(slot), Some(info)) = (num(p, w), num(p.saturating_add(w as u64), w)) else { break };
            if let Some(n) = name_of(if wide { info >> 32 } else { info >> 8 }) {
                if !take(&mut names, n.len() + 55) {
                    break;
                }
                slots.insert(slot, n);
            }
        }
    }
    let got = get(3).unwrap_or(0);
    let mut room = MOST_CODE;
    for s in e.loads().filter(|s| s.flags & 1 != 0) {
        let Some(code) = s.off.checked_add(s.file).and_then(|e| d.get(s.off as usize..e as usize)) else { continue };
        if !take(&mut room, code.len()) {
            break;
        }
        if !matches!(e.machine, 3 | 62) {
            stubs::all(e, code, s.addr, |to, at, len| {
                let name = match to {
                    To::Slot(a) => slots.get(&a).cloned(),
                    To::Name(n) => name_of(n),
                };
                if let Some(n) = name.filter(|n| take(&mut names, n.len() + 55)) {
                    t.add(at, len, n)
                }
            });
            continue;
        }
        for (i, x) in code.windows(6).enumerate().filter(|(_, x)| x[0] == 0xff && (x[1] == 0x25 || x[1] == 0xa3)) {
            let rel = i32::from_le_bytes([x[2], x[3], x[4], x[5]]);
            let at = s.addr.wrapping_add(i as u64);
            let slot = match (wide, x[1]) {
                (true, 0x25) => at.wrapping_add(6).wrapping_add(rel as i64 as u64),
                (false, 0x25) => rel as u32 as u64,
                (false, _) => got.wrapping_add(rel as i64 as u64) & 0xffff_ffff,
                _ => continue,
            };
            if let Some(n) = slots.get(&slot) {
                let start = if code[..i].ends_with(&[0xf3, 0x0f, 0x1e, 0xfa])
                    || code[..i].ends_with(&[0xf3, 0x0f, 0x1e, 0xfb])
                {
                    at.wrapping_sub(4)
                } else {
                    at
                };
                t.add(start, 16, n.clone())
            }
        }
    }
}

fn library_names(m: &mut Machine) -> HashSet<String> {
    let mut v = HashSet::new();
    if matches!(m.sys.os, Os::Windows(_)) {
        for p in ["/C:/Windows/System32/msvcrt.dll", "/C:/Windows/System32/ucrtbase.dll"] {
            if let Some(d) = m.sys.world.files.find(p).and_then(|i| m.file_whole(i)) {
                if let Ok(p) = Pe::read(&d) {
                    v.extend(p.exports(&d).into_iter().filter_map(|e| e.name))
                }
            }
        }
        v.extend("atexit WinMainCRTStartup mainCRTStartup matherr register_frame_ctor pre_c_init pre_cpp_init my_lconv_init mark_section_writable tls_callback_0 tls_callback_1 pseudo_reloc_list".split(' ').map(String::from))
    }
    if matches!(m.sys.os, Os::Linux(_)) {
        let all = ["x86_64-linux-gnu", "i386-linux-gnu"].map(|d| format!("/lib/{d}"));
        for p in Abi::here(m).lib_dirs().into_iter().chain(all).map(|d| format!("{d}/libc.so.6")) {
            let e = m.sys.world.files.find(&p).and_then(|i| m.file_whole(i)).and_then(|d| Elf::parse(d).ok());
            if let Some(e) = e {
                v.extend(
                    e.symbols()
                        .into_iter()
                        .filter(|s| s.here && s.func)
                        .map(|s| s.name.split('@').next().unwrap().to_string()),
                );
                break;
            }
        }
    }
    v
}
