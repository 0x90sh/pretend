//! `trace asks`: what the program learns about the machine without a system call, as checks for
//! debuggers and emulators do: `cpuid`, the time stamp counter, fields of the PEB, the code of
//! system functions, its own code.

use crate::names::{Module, Names};
use crate::say::{count, some, Reply};
use crate::session::{Res, Session};
use crate::survey::Wish;
use crate::timeline::Moment;
use pretend_core::asks::{Ask, Asks, Row};
use pretend_core::cpu::Watch;
use pretend_os::machine::Stop;
use pretend_os::{Machine, Os};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};

/// `KUSER_SHARED_DATA`, at the same address in every process.
const SHARED: u64 = 0x7ffe_0000;
/// The same page as the kernel sees it.
const SHARED_KERNEL: u64 = 0xffff_f780_0000_0000;
const KERNEL: &str = "kernel";

type Fields = &'static [(u64, u64, &'static str)];

const PEB64: Fields = &[
    (0x2, 1, "BeingDebugged"),
    (0x3, 1, "BitField"),
    (0x10, 8, "ImageBaseAddress"),
    (0x18, 8, "Ldr, the loaded modules"),
    (0x20, 8, "ProcessParameters"),
    (0x30, 8, "ProcessHeap"),
    (0x38, 8, "FastPebLock"),
    (0x50, 4, "CrossProcessFlags"),
    (0x68, 8, "ApiSetMap"),
    (0x78, 8, "TlsBitmap"),
    (0xb8, 4, "NumberOfProcessors"),
    (0xbc, 4, "NtGlobalFlag"),
    (0xe8, 4, "NumberOfHeaps"),
    (0xf0, 8, "ProcessHeaps"),
    (0x110, 8, "LoaderLock"),
    (0x118, 4, "OSMajorVersion"),
    (0x11c, 4, "OSMinorVersion"),
    (0x120, 2, "OSBuildNumber"),
    (0x122, 2, "OSCSDVersion"),
    (0x128, 4, "ImageSubsystem"),
    (0x2c0, 4, "SessionId"),
];

const PEB32: Fields = &[
    (0x2, 1, "BeingDebugged"),
    (0x3, 1, "BitField"),
    (0x8, 4, "ImageBaseAddress"),
    (0xc, 4, "Ldr, the loaded modules"),
    (0x10, 4, "ProcessParameters"),
    (0x18, 4, "ProcessHeap"),
    (0x64, 4, "NumberOfProcessors"),
    (0x68, 4, "NtGlobalFlag"),
    (0x88, 4, "NumberOfHeaps"),
    (0xa4, 4, "OSMajorVersion"),
    (0xa8, 4, "OSMinorVersion"),
    (0xac, 2, "OSBuildNumber"),
    (0x1d4, 4, "SessionId"),
];

const TEB64: Fields = &[
    (0x0, 8, "ExceptionList"),
    (0x8, 8, "StackBase"),
    (0x10, 8, "StackLimit"),
    (0x30, 8, "Self"),
    (0x40, 8, "process id"),
    (0x48, 8, "thread id"),
    (0x58, 8, "ThreadLocalStoragePointer"),
    (0x60, 8, "PEB address"),
    (0x68, 4, "LastErrorValue"),
];

const TEB32: Fields = &[
    (0x0, 4, "ExceptionList"),
    (0x4, 4, "StackBase"),
    (0x8, 4, "StackLimit"),
    (0x18, 4, "Self"),
    (0x20, 4, "process id"),
    (0x24, 4, "thread id"),
    (0x2c, 4, "ThreadLocalStoragePointer"),
    (0x30, 4, "PEB address"),
    (0x34, 4, "LastErrorValue"),
    (0xc0, 4, "WOW32Reserved"),
];

const USER: Fields = &[
    (0x4, 4, "TickCountMultiplier"),
    (0x8, 12, "InterruptTime"),
    (0x14, 12, "SystemTime"),
    (0x20, 12, "TimeZoneBias"),
    (0x30, 0x208, "NtSystemRoot"),
    (0x260, 4, "NtBuildNumber"),
    (0x264, 4, "NtProductType"),
    (0x26c, 4, "NtMajorVersion"),
    (0x270, 4, "NtMinorVersion"),
    (0x274, 64, "ProcessorFeatures"),
    (0x2d0, 4, "SuiteMask"),
    (0x2d4, 1, "KdDebuggerEnabled"),
    (0x2d5, 1, "MitigationPolicies"),
    (0x2d8, 4, "ActiveConsoleId"),
    (0x2e8, 4, "NumberOfPhysicalPages"),
    (0x2ec, 1, "SafeBootMode"),
    (0x2f0, 4, "SharedDataFlags"),
    (0x300, 8, "QpcFrequency"),
    (0x308, 4, "SystemCall"),
    (0x320, 12, "TickCount"),
    (0x330, 4, "Cookie"),
    (0x3b0, 24, "clock settings"),
    (0x3c0, 4, "ActiveProcessorCount"),
    (0x3d8, 64, "XState"),
];

/// Heap flags, which differ under a debugger.
const HEAP64: Fields = &[(0x70, 4, "Flags"), (0x74, 4, "ForceFlags")];
const HEAP32: Fields = &[(0x40, 4, "Flags"), (0x44, 4, "ForceFlags")];

#[derive(Clone, Copy)]
struct Place {
    from: u64,
    to: u64,
    name: &'static str,
    fields: Fields,
}

pub struct Question {
    /// 0 an instruction, 1 a field, 2 code of a library, 3 its own code, 4 code outside of any file.
    pub kind: u8,
    pub name: String,
    pub at: u64,
    pub len: u64,
    pub row: Row,
}

pub struct Questions {
    pub list: Vec<Question>,
    pub left: u64,
    pub missed: u64,
    pub end: Moment,
}

#[derive(Default)]
struct Group {
    times: u64,
    first: Option<Row>,
    last: Option<Row>,
    spots: u64,
    from: u64,
    to: u64,
}

impl Group {
    fn add(&mut self, r: &Row, at: u64, len: u64) {
        if self.first.is_none_or(|f| r.first < f.first) {
            self.first = Some(*r)
        }
        if self.last.is_none_or(|l| r.last > l.last) {
            self.last = Some(*r)
        }
        (self.from, self.to) =
            if self.spots == 0 { (at, at + len) } else { (self.from.min(at), self.to.max(at + len)) };
        self.times += r.times;
        self.spots += 1;
    }
}

fn places(m: &mut Machine) -> Vec<Place> {
    let pid = m.pid();
    let Os::Windows(w) = &m.sys.os else { return vec![] };
    let mut v = vec![Place { from: SHARED, to: SHARED + 0x1000, name: "shared page", fields: USER }];
    if let Some(k) = &w.ke {
        v.push(Place { from: SHARED_KERNEL, to: SHARED_KERNEL + 0x1000, name: "shared page", fields: USER });
        let of = |a: u64, n: u64| Place { from: a, to: a + n, name: KERNEL, fields: &[] };
        v.extend(k.veils.iter().map(|(a, x)| of(*a, x.len as u64)));
        v.extend(k.images.iter().map(|i| of(i.base, i.size)))
    }
    let Some(p) = w.procs.get(&pid) else { return v };
    let (peb, peb32) = (p.peb, p.peb32);
    let narrow = p.bits == 32 && peb32 == 0;
    v.push(Place { from: peb, to: peb + 0x7c8, name: "PEB", fields: if narrow { PEB32 } else { PEB64 } });
    if peb32 != 0 {
        v.push(Place { from: peb32, to: peb32 + 0x480, name: "PEB", fields: PEB32 })
    }
    for t in w.tasks.values().filter(|t| t.pid == pid) {
        let teb = t.teb;
        v.push(Place { from: teb, to: teb + 0x70, name: "TEB", fields: if narrow { TEB32 } else { TEB64 } });
        if peb32 != 0 {
            v.push(Place { from: teb + 0x2000, to: teb + 0x20c4, name: "TEB", fields: TEB32 })
        }
    }
    for (at, n, fields) in [(peb + 0x30, 8, HEAP64), (peb32 + 0x18, 4, HEAP32)] {
        if at < 0x1000 {
            continue;
        }
        let heap = crate::expr::peek_n(&mut m.cpu, at, n).unwrap_or(0);
        if heap != 0 {
            let (a, b) = (fields[0].0, fields[1].0 + 4);
            v.push(Place { from: heap + a, to: heap + b, name: "heap", fields })
        }
    }
    v
}

fn ranges(p: &[Place]) -> Vec<(u64, u64)> {
    let mut v: Vec<(u64, u64)> = p.iter().map(|p| (p.from, p.to)).collect();
    v.sort_unstable();
    let mut few: Vec<(u64, u64)> = vec![];
    for r in v {
        match few.last_mut() {
            Some(l) if r.0 <= l.1.saturating_add(0x1000) && r.0 >= SHARED_KERNEL => l.1 = l.1.max(r.1),
            _ => few.push(r),
        }
    }
    few
}

/// Records questions while the machine runs at full speed.
pub struct Asking(Vec<Place>);

impl Asking {
    pub fn start(m: &mut Machine) -> Asking {
        let places = places(m);
        m.cpu.asks = Some(Box::new(Asks::new(ranges(&places))));
        m.cpu.flush();
        Asking(places)
    }

    /// The next look for new places, which come soon while the program is loading.
    pub fn step(&self) -> u64 {
        if self.0.len() < 4 {
            200_000
        } else {
            20_000_000
        }
    }

    pub fn more(&mut self, m: &mut Machine) {
        let known: HashSet<(u64, u64)> = self.0.iter().map(|p| (p.from, p.to)).collect();
        let new: Vec<_> = places(m).into_iter().filter(|n| !known.contains(&(n.from, n.to))).collect();
        if !new.is_empty() {
            self.0.extend(new);
            if let Some(a) = &mut m.cpu.asks {
                a.ranges = ranges(&self.0)
            }
            m.cpu.flush()
        }
    }

    pub fn stop(self, m: &mut Machine) -> Asked {
        let asks = m.cpu.asks.take().map(|a| *a).unwrap_or_default();
        m.cpu.flush();
        Asked { places: self.0, asks }
    }
}

#[derive(Default)]
pub struct Asked {
    places: Vec<Place>,
    asks: Asks,
}

impl Asked {
    pub fn join(&mut self, later: Asked) {
        for p in later.places {
            if !self.places.iter().any(|x| (x.from, x.to) == (p.from, p.to)) {
                self.places.push(p)
            }
        }
        self.asks.join(later.asks)
    }
}

impl Session {
    pub fn questions(&mut self, from: Moment, to: Moment, inside: bool) -> Res<Questions> {
        let s = self.survey(from, to, Wish { asks: true, ..Wish::default() }, vec![])?;
        self.goto(s.end)?;
        Ok(self.asked(&s.asked, s.end, inside))
    }

    pub fn asked(&mut self, asked: &Asked, end: Moment, inside: bool) -> Questions {
        let Asked { places, asks } = asked;
        let modules = self.modules();
        let own = self.names.own(&mut self.m);
        let of = |at: u64| modules.iter().find(|m| at >= m.base && at < m.base + m.size);
        let drivers: Option<Vec<(u64, u64)>> = match &self.m.sys.os {
            Os::Windows(w) => w.ke.as_ref().map(|k| {
                let asked = |b: u64| k.drivers.iter().any(|d| d.base == b && !d.library);
                k.images.iter().filter(|i| asked(i.base)).map(|i| (i.base, i.base + i.size)).collect()
            }),
            _ => None,
        };
        let in_driver = |at: u64| drivers.as_ref().is_some_and(|d| d.iter().any(|r| at >= r.0 && at < r.1));
        let mine = |pc: u64| {
            inside
                || of(pc).is_none() && (!own.is_driver() || pc >> 63 != 0)
                || if drivers.is_some() && pc >= SHARED_KERNEL { in_driver(pc) } else { own.has(pc) }
        };
        let main = modules.first().map(|m| m.base).filter(|_| drivers.is_none());
        let mut left = 0u64;
        let mut list = vec![];
        let mut parts: std::collections::HashMap<u64, Vec<(u64, String)>> = Default::default();
        for r in &asks.rows {
            if !mine(r.pc) {
                left += r.times;
                continue;
            }
            let (key, at, len) = match r.ask {
                Ask::Insn("cpuid", leaf, sub) => ((0, format!("cpuid {}", leaf_name(leaf, sub))), 0, 0),
                Ask::Insn(n @ ("cr" | "dr"), nr, _) => ((0, format!("{n}{nr}")), 0, 8),
                Ask::Insn(n @ ("msr" | "port"), nr, _) => ((0, format!("{n} {nr:#x}")), 0, 8),
                Ask::Insn("ports", nr, _) => ((0, format!("port {nr:#x} into memory")), 0, 0),
                Ask::Insn(n, ..) => ((0, n.to_string()), 0, 0),
                Ask::Read(at, n) if places.iter().any(|p| p.name == KERNEL && at < p.to && at + n as u64 > p.from) => {
                    if in_driver(at) {
                        continue;
                    }
                    let Os::Windows(w) = &self.m.sys.os else { continue };
                    let name = w.field_name(at);
                    let far = name.split_once('+').is_some_and(|x| {
                        u64::from_str_radix(x.1.trim_start_matches("0x"), 16).is_ok_and(|o| o >= 0x1000)
                    });
                    let whole = match of(at) {
                        Some(m) if far || name.contains("__NULL_IMPORT_DESCRIPTOR") => {
                            let l = parts.entry(m.base).or_insert_with(|| {
                                let d = self.m.file_whole(m.file);
                                let pe = d.as_ref().and_then(|d| pretend_os::pe::Pe::head(d).ok());
                                pe.map_or(vec![], |p| {
                                    p.0.sections
                                        .iter()
                                        .map(|s| (m.base + s.rva as u64, s.name.trim_end_matches('\0').to_string()))
                                        .collect()
                                })
                            });
                            match l.iter().rev().find(|s| s.0 <= at) {
                                Some(s) => format!("{} {}", m.name, s.1),
                                None => m.name.clone(),
                            }
                        }
                        Some(_) => name.split('+').next().unwrap_or(&name).to_string(),
                        None => name,
                    };
                    ((1, whole), at, n as u64)
                }
                Ask::Read(at, n) => {
                    let Some(p) = places.iter().find(|p| at < p.to && at + n as u64 > p.from) else { continue };
                    let off = at.saturating_sub(p.from) + if p.name == "heap" { p.fields[0].0 } else { 0 };
                    let name = match p.fields.iter().find(|f| off >= f.0 && off < f.0 + f.1) {
                        Some(f) => f.2.to_string(),
                        None => format!("+{off:#x}"),
                    };
                    ((1, format!("{}: {name}", p.name)), at, n as u64)
                }
                Ask::Code(at, n) => match of(at) {
                    Some(m) if Some(m.base) == main || in_driver(at) => ((3, "its own code".to_string()), at, n as u64),
                    Some(m) if of(r.pc).is_some_and(|x| x.base == m.base) => continue,
                    Some(m) => {
                        ((2, format!("code of {}", function(&mut self.names, &mut self.m, m, at))), at, n as u64)
                    }
                    None => ((4, "code outside of files".to_string()), at, n as u64),
                },
            };
            list.push(Question { kind: key.0, name: key.1, at, len, row: *r })
        }
        Questions { list, left, missed: asks.missed, end }
    }

    pub fn trace_asks(&mut self, a: &Value, max: usize) -> Res<Reply> {
        let to = self.end_of(a)?;
        let from = self.from_or_start(a, to)?;
        let Questions { list, left, missed, end } = self.questions(from, to, a["inside"] == true)?;
        let show: Vec<String> =
            a["show"].as_array().into_iter().flatten().filter_map(|s| s.as_str()).map(String::from).collect();
        let mut groups: BTreeMap<(u8, String, u64), Group> = BTreeMap::new();
        for q in list {
            let (key, at, len, r) = ((q.kind, q.name), q.at, q.len, &q.row);
            if !show.is_empty() {
                if show.iter().any(|s| key.1.contains(s.as_str())) {
                    let spot = if key.0 < 2 { r.pc } else { r.pc ^ at.rotate_left(32) };
                    groups.entry((key.0, key.1, spot)).or_default().add(r, at, len)
                }
                continue;
            }
            groups.entry((key.0, key.1, 0)).or_default().add(r, at, len)
        }
        let mut per: BTreeMap<String, u32> = BTreeMap::new();
        for k in
            groups.keys().filter(|k| k.0 == 2 && show.is_empty()).map(|k| k.1.split('!').next().unwrap().to_string())
        {
            *per.entry(k).or_default() += 1
        }
        for (lib, n) in per.into_iter().filter(|x| x.1 > 12) {
            let mut all = Group::default();
            let names: Vec<_> =
                groups.keys().filter(|k| k.0 == 2 && k.1.split('!').next() == Some(&lib)).cloned().collect();
            for k in names {
                let g = groups.remove(&k).unwrap();
                for (r, at) in [(g.first, g.from), (g.last, g.to)] {
                    all.add(&r.unwrap(), at, 0)
                }
                (all.times, all.spots) = (all.times + g.times - 2, all.spots + g.spots - 2)
            }
            groups.insert((2, format!("{lib}, {n} functions"), 0), all);
        }
        let of_kernel =
            |k: &(u8, String, u64)| if k.0 == 1 { k.1.find(['!', '.']).map(|i| k.1[..=i].to_string()) } else { None };
        let mut per: BTreeMap<String, u32> = BTreeMap::new();
        for k in groups.keys().filter(|_| show.is_empty()).filter_map(of_kernel) {
            *per.entry(k).or_default() += 1
        }
        for (lib, n) in per.into_iter().filter(|x| x.1 > 24) {
            let mut all = Group::default();
            let names: Vec<_> = groups.keys().filter(|k| of_kernel(k).as_ref() == Some(&lib)).cloned().collect();
            for k in names {
                let g = groups.remove(&k).unwrap();
                let (times, spots) = (all.times + g.times, all.spots + g.spots);
                for (r, at) in [(g.first, g.from), (g.last, g.to)] {
                    all.add(&r.unwrap(), at, 0)
                }
                (all.times, all.spots) = (times, spots)
            }
            groups.insert((2, format!("{lib}*, {n} names"), 0), all);
        }
        let mut list: Vec<_> = groups.into_iter().collect();
        list.sort_by_key(|(k, g)| (k.0, g.first.unwrap().first));

        let mut r = Reply::new(format!(
            "{} to the machine without a system call, {} to {}",
            some(list.len() as u64, "question"),
            self.name(from),
            self.full(end)
        ));
        let mut rows = vec![];
        for (i, ((kind, name, _), g)) in list.iter().enumerate() {
            let (f, l) = (g.first.unwrap(), g.last.unwrap());
            let (at, pc) = if i < max { self.exactly(to.branch, &f) } else { (f.first, f.pc) };
            let place = self.show_addr(pc);
            let mut t = format!("{name:<34} ");
            match kind {
                0 if g.to != 0 => {
                    t += &format!("{:#x}", f.value);
                    if l.latest != f.value {
                        t += &format!(", last {:#x}", l.latest)
                    }
                }
                1 => {
                    t += &format!("{:#x}", f.value & bits(g.to - g.from));
                    if l.latest != f.value {
                        t += &format!(", last {:#x}", l.latest & bits(g.to - g.from))
                    }
                }
                2..=4 => t += &format!("{:#x} to {:#x}, {}", g.from, g.to, some(g.spots, "place")),
                _ => {}
            }
            if !show.is_empty() && f.first != l.last {
                t += &format!("   last at {}", count(l.last))
            }
            let times = if g.times == 1 { "once".into() } else { format!("{} x", count(g.times)) };
            r.line(format!("{:>14}  {:>9}  {}   by {place}", count(at), times, t.trim_end()));
            rows.push(json!({"what": name, "times": g.times, "first": at, "pc": pc, "value": f.value, "from": g.from, "to": g.to}));
        }
        r.put("rows", rows);
        r.cut(max, "--lines");
        r.sure = "exact for this run".into();
        if left > 0 {
            r.gaps.push(format!("{} by libraries, shown with --inside", some(left, "question")))
        }
        if show.is_empty() && !list.is_empty() {
            r.next(format!("pretend trace {} asks --show rdtsc   every place that asks for it", self.id));
        }
        if missed > 0 {
            r.partly("the list was full, further places in its own code are missing");
        }
        if end.at < to.at {
            self.cut_off(end, to)
        }
        if let Some(x) = list.first() {
            r.next(format!(
                "pretend look {} code --at {}",
                self.id,
                Session::branch_name(to.branch) + "@" + &x.1.first.unwrap().first.to_string()
            ));
        }
        Ok(r)
    }

    fn exactly(&mut self, branch: u32, r: &Row) -> (u64, u64) {
        let other = (r.first, r.pc);
        if self.goto(Moment { branch, at: r.first }).is_err() {
            return other;
        }
        let pc = self.m.cpu.regs.at();
        match r.ask {
            Ask::Insn(name, ..) => {
                let word = name.split(' ').next().unwrap();
                let i = self.insns(pc, 64).into_iter().position(|x| x.2.starts_with(word));
                match i {
                    Some(i) => (r.first + i as u64, self.insns(pc, i + 1)[i].0),
                    None => other,
                }
            }
            Ask::Read(at, n) | Ask::Code(at, n) => {
                self.here = None;
                self.m.cpu.set_watch(vec![Watch { from: at, to: at + n as u64, read: true, write: false }]);
                let stop = self.m.run(r.first + 200);
                self.m.cpu.set_watch(vec![]);
                let now = self.m.cpu.icount.saturating_sub(1);
                if !matches!(stop, Stop::Watch { .. }) || self.goto(Moment { branch, at: now }).is_err() {
                    return other;
                }
                (now, self.m.cpu.regs.at())
            }
        }
    }
}

fn bits(n: u64) -> u64 {
    if n >= 8 {
        u64::MAX
    } else {
        (1 << (n * 8)) - 1
    }
}

fn function(names: &mut Names, m: &mut pretend_os::Machine, lib: &Module, at: u64) -> String {
    match names.of(m, at) {
        Some(n) => n.split("+0x").next().unwrap_or("").to_string(),
        None => lib.name.clone(),
    }
}

fn leaf_name(leaf: u32, sub: u32) -> String {
    let t = match leaf {
        0 => "vendor",
        1 => "model, features, hypervisor bit",
        2 | 4 => "caches",
        7 => "extended features",
        0xb | 0x1f => "cores",
        0xd => "extended state",
        0x15 | 0x16 => "frequency",
        0x4000_0000..=0x4000_00ff => "hypervisor name",
        0x8000_0002..=0x8000_0004 => "processor name",
        _ => "",
    };
    let t = if t.is_empty() { t.into() } else { format!(" ({t})") };
    if sub != 0 {
        format!("{leaf:#x},{sub}{t}")
    } else {
        format!("{leaf:#x}{t}")
    }
}
