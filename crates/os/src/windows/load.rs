//! Boots the simulated machine and builds processes the way the kernel does: image and ntdll mapped,
//! PEB, TEB, parameters and a stack. The real loader does the rest.

use super::root::{NETWORK, VOLUME};
use super::*;
use crate::machine::{Os, Thread};
use crate::pe::{self, Pe};
use crate::vfs::{Id, Vfs, SHARES};
use crate::world::World;
use pretend_core::cpu::Profile;
use pretend_core::help::{places, supported};
use pretend_core::mem::{Mem, PAGE};
use pretend_core::model::Has;
use pretend_keep::Keep;

#[derive(Default, Clone, Keep)]
pub struct System {
    pub build: (u16, u16),
    pub lang: (u16, String),
    pub at: Places,
    pub at32: Places32,
    pub apiset: Arc<Vec<u8>>,
    pub ntdll: Option<Id>,
    pub ntdll32: Option<Id>,
    /// Whether test mode was on when the machine started, nothing before the first instruction.
    pub test_mode: Option<bool>,
}

#[derive(Default, Clone, Debug, Keep)]
pub struct Places {
    pub base: u64,
    pub init: u64,
    pub start: u64,
    pub exception: u64,
    pub apc: u64,
    pub callback: u64,
    pub raise: u64,
    /// `LdrSystemDllInitBlock`, which the kernel fills in.
    pub block: u64,
}

/// In the order of `Wow64SharedInformation`.
#[derive(Default, Clone, Debug, Keep)]
pub struct Places32 {
    pub base: u64,
    pub list: [u64; 9],
}

const SHARED32: [&str; 9] = [
    "LdrInitializeThunk",
    "KiUserExceptionDispatcher",
    "KiUserApcDispatcher",
    "KiUserCallbackDispatcher",
    "RtlUserThreadStart",
    "RtlpQueryProcessDebugInformationRemote",
    "",
    "LdrSystemDllInitBlock",
    "RtlpFreezeTimeBias",
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Streams {
    Console,
    Pipes,
}

#[derive(Clone, Debug)]
pub struct Start {
    pub path: String,
    pub command: String,
    pub env: Vec<(String, String)>,
    pub cwd: String,
    pub streams: Streams,
    pub admin: Option<bool>,
    pub service: Option<String>,
}

pub const SHARED: u64 = 0x7ffe_0000;
pub const HYPER: u64 = 0x7ffe_a000;

pub struct Origin {
    pub parent: u32,
    pub token: u32,
    pub handles: BTreeMap<u32, Handle>,
    pub path: Arc<str>,
    pub command: Arc<str>,
    pub job: u32,
    pub hard_errors: u32,
    pub priority: u32,
}

pub fn power_on(mut world: World) -> Result<(Windows, Machine), String> {
    let sys = system(&world.files)?;
    let numbers = numbers(&world.files)?;
    world.clock.up += TICK - world.clock.up % TICK;
    let around = info::Around::of(&world.me);
    let (numbers, sys, next_id) = (Arc::new(numbers), Arc::new(sys), around.next);
    let mut w = Windows { numbers, sys, around, next_id, ..Default::default() };
    let mut m = Machine::new(Mem::new(), Os::Bare, world);
    if let Some(n) = m.sys.world.cpu {
        m.cpu.become_model(n);
    }
    m.cpu.profile.cores = m.sys.world.cores.unwrap_or(m.cpu.profile.cores);
    let chance = m.sys.world.me.chance;
    m.cpu.profile.rng ^= chance;
    for (i, most) in [0xff, 0x3ff, 0xffff, 0xffff].iter().enumerate() {
        w.next_image[i] -= ((chance >> (i * 16) & most) + m.sys.world.away) * mm::GRAIN
    }
    w.sam = Arc::new(sam::Book::new(&m.sys.world.me));
    let there = |file: &str| m.sys.world.files.find(&format!("/{}", file.replace('\\', "/"))).is_some();
    w.reg = reg::Hive::new(&m.cpu.profile, w.sys.build, &w.sys.lang, &m.sys.world, there);
    w.names(&mut m);
    w.shared_page = m.cpu.mem.new_object(PAGE, None);
    w.hyper_page = m.cpu.mem.new_object(PAGE, None);
    let page = shared_data(&m, w.sys.build, w.around.number(info::EXPLORER));
    m.cpu.object_write(w.shared_page, 0, &page);
    let hyper = Bytes::new().u32(1).u32(0).u64(counter_scale(&m.cpu.profile)).u64(0).0;
    m.cpu.object_write(w.hyper_page, 0, &hyper);
    w.tick(&mut m);
    Ok((w, m))
}

/// Cycles of the time stamp counter times this, divided by 2^64, are the performance counter of 10 MHz.
pub fn counter_scale(p: &Profile) -> u64 {
    ((10u128 << 64) / p.model().speeds().0 as u128) as u64
}

pub fn open(world: World, s: &Start) -> Result<Machine, String> {
    let (mut w, mut m) = power_on(world)?;
    let pid = w.new_id();
    w.first = pid;
    m.sys.threads[0] = Thread { id: 0, pid, space: pid, ..m.sys.threads[0].clone() };
    let node = m.sys.world.files.find(&vfs_path(&s.path)).ok_or(format!("{} does not exist", s.path))?;
    let fail = |o: Out| match o {
        Out::St(s) => format!("Windows does not start this file: {}", show::status(s as u64)),
        _ => "the process could not be created".into(),
    };
    if let Some(name) = &s.service {
        if crate::windows::services::info(&w, name).is_some()
            || w.reg.find(&format!("{}\\{name}", crate::windows::services::ROOT)).is_some()
        {
            return Err(format!(
                "this Windows version already has a service {name}, choose another name for the program"
            ));
        }
        w.make_service(&mut m, name, &s.command);
        match w.start_service(&mut m, name, vec![], None, 0) {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => return Err(format!("the service manager does not start this file: Windows error {e}")),
            Err(o) => return Err(fail(o)),
        }
        m.switch(1);
        let none = m.sys.threads.remove(0).space;
        m.sys.cur = 0;
        Arc::make_mut(&mut m.sys.parked).remove(&none);
        w.first = m.sys.threads[0].pid;
        m.sys.os = Os::Windows(Arc::new(w));
        m.sys.turn_end = 0;
        return Ok(m);
    }
    let nt = w.device_path_of(&m, node);
    let image = w.image_section(&mut m, node, &nt).map_err(fail)?;
    let level = m
        .file_whole(node)
        .and_then(|d| manifest::Manifest::read(image.image.as_ref()?.pe.manifest(&d)?))
        .map_or(0, |x| x.level);
    let wants = level >= 2;
    let mut who = token::Token::user(&m.sys.world.me, 0x3_e7a1);
    if s.admin.unwrap_or(wants) {
        who = who.raised();
        if s.admin.is_none() {
            m.event(What::Process { text: "runs as administrator, as its manifest requests".into() })
        }
    }
    who.virtualize = level == 0 && who.integrity < 12288 && image.image.as_ref().is_some_and(|i| i.pe.bits == 32);
    let token = w.new_obj(Ob::Token(Arc::new(who)));
    let mut origin = Origin {
        parent: w.around.number(info::EXPLORER),
        token,
        handles: BTreeMap::new(),
        path: nt.as_str().into(),
        command: s.command.as_str().into(),
        job: 0,
        hard_errors: 0,
        priority: 2,
    };
    let std = w.streams(&mut m, s.streams, &mut origin.handles);
    let env = env_block(&s.env);
    let p = Params {
        flags: 0x4001,
        console: std.console,
        std: std.handles,
        cwd: with_slash(&s.cwd),
        cwd_handle: 0,
        image: s.path.clone(),
        command: s.command.clone(),
        title: s.path.clone(),
        desktop: r"WinSta0\Default".into(),
        group: pid,
        // STARTF_USESTDHANDLES
        start: if s.streams == Streams::Pipes { 0x100 } else { 0 },
        show: 1,
        ..Default::default()
    };
    w.new_process(&mut m, pid, &image, origin, &mut |at| (p.block(at), env.clone())).map_err(fail)?;
    let spec = thread::Spec::first(&image);
    let tid = w.new_thread(&mut m, pid, &spec).map_err(fail)?;
    m.sys.threads.remove(0);
    m.sys.cur = 0;
    m.cpu.regs = (*m.sys.threads[0].regs).clone();
    debug_assert_eq!(m.tid(), tid);
    m.sys.os = Os::Windows(Arc::new(w));
    m.sys.turn_end = 0;
    Ok(m)
}

fn with_slash(p: &str) -> String {
    if p.ends_with('\\') {
        p.into()
    } else {
        format!("{p}\\")
    }
}

pub fn vfs_path(p: &str) -> String {
    format!("/{}", p.replace('\\', "/"))
}

fn numbers(files: &Vfs) -> Result<Numbers, String> {
    let mut list = vec![];
    for dll in ["ntdll.dll", "win32u.dll"] {
        let (d, p) = library(files, "System32", dll)?;
        list.extend(calls_of(&d, &p))
    }
    if list.len() < 400 {
        return Err(
            "the ntdll.dll in the Windows system files contains no system calls, is it the original file?".into()
        );
    }
    Ok(Numbers::new(list))
}

/// The system calls of one library with their numbers. A stub starts with `mov r10, rcx; mov eax,
/// number`, perhaps after an `endbr64`; stubs are in number order, so a patched one gets its number
/// from its neighbors.
fn calls_of(d: &[u8], p: &Pe) -> Vec<(String, u32)> {
    let mut all = BTreeMap::<u32, Vec<String>>::new();
    for e in p.exports(d) {
        if let Some(name) = e.name.filter(|n| n.starts_with("Nt") && e.forward.is_none()) {
            all.entry(e.rva).or_default().push(name)
        }
    }
    let number = |rva: u32| {
        let b = p.slice(d, rva);
        match b.strip_prefix(&[0xf3, 0x0f, 0x1e, 0xfa]).unwrap_or(b) {
            [0x4c, 0x8b, 0xd1, 0xb8, a, b, c, d, ..] => Some(u32::from_le_bytes([*a, *b, *c, *d])),
            _ => None,
        }
    };
    let (mut list, mut between, mut last) = (vec![], vec![], None);
    for (rva, names) in all {
        let Some(n) = number(rva) else {
            between.push(names);
            continue;
        };
        if last.is_some_and(|l: u32| l.checked_add(between.len() as u32 + 1) == Some(n)) {
            let from = n - between.len() as u32;
            list.extend(between.drain(..).zip(from..).flat_map(|(names, n)| names.into_iter().map(move |x| (x, n))))
        }
        between.clear();
        last = Some(n);
        list.extend(names.into_iter().map(|x| (x, n)))
    }
    list
}

fn library(files: &Vfs, dir: &str, name: &str) -> Result<(Arc<Vec<u8>>, Pe), String> {
    let path = format!("/C:/Windows/{dir}/{name}");
    let node = files.find(&path).and_then(|i| files.get(i)?.data());
    let d = node.ok_or(format!("{name} is missing from the Windows system files"))?.whole();
    let p = Pe::read(&d).map_err(|b| format!("{name} in the Windows system files is damaged: {b:?}"))?;
    Ok((d, p))
}

fn system(files: &Vfs) -> Result<System, String> {
    let (d, p) = library(files, "System32", "ntdll.dll")?;
    let build = p.version(&d).map_or((26100, 0), |v| (v.0[2], v.0[3]));
    let (a, ap) = library(files, "System32", "apisetschema.dll")?;
    let map = ap.sections.iter().find(|s| s.name == ".apiset").ok_or("apisetschema.dll contains no API set map")?;
    let apiset = ap.slice(&a, map.rva);
    let apiset = apiset
        .get(..map.vsize as usize)
        .ok_or("the map in apisetschema.dll is truncated, is it the original file?")?
        .to_vec();
    Ok(System {
        build,
        lang: language(files),
        apiset: Arc::new(apiset),
        ntdll: files.find("/C:/Windows/System32/ntdll.dll"),
        ntdll32: files.find("/C:/Windows/SysWOW64/ntdll.dll"),
        ..Default::default()
    })
}

fn language(files: &Vfs) -> (u16, String) {
    let sys = files.find("/C:/Windows/System32").map(|d| files.list(d)).unwrap_or_default();
    let names = sys.iter().map(|e| String::from_utf8_lossy(&e.name).into_owned());
    let mut all: Vec<_> =
        names.filter_map(|n| Some((files.find(&format!("/C:/Windows/System32/{n}/kernelbase.dll.mui"))?, n))).collect();
    all.sort_by_key(|x| !x.1.eq_ignore_ascii_case("en-US"));
    let read = |id| {
        let d = files.get(id)?.data()?.whole();
        Some(Pe::read(&d).ok()?.resources(&d).first()?.lang as u16)
    };
    all.into_iter().find_map(|(id, n)| Some((read(id)?, n))).unwrap_or((0x409, "en-US".into()))
}

fn params32(b: &[u8], at: u64, to: u64) -> Vec<u8> {
    let u64_at = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
    let u32_at = |i: usize| u64_at(i) as u32;
    let mut o = Bytes::new().to(0x2c8);
    let words =
        [(8, 8), (0xc, 0xc), (0x10, 0x10), (0x18, 0x14), (0x20, 0x18), (0x28, 0x1c), (0x30, 0x20), (0x48, 0x2c)];
    let more = [(0x3f0, 0x290), (0x3f8, 0x294), (0x408, 0x29c), (0x40c, 0x2a0), (0x43c, 0x2bc)];
    let places = (0..9).map(|i| (0x88 + i * 4, 0x4c + i * 4));
    for (from, x) in words.into_iter().chain(more).chain(places) {
        o.put32(x, u32_at(from))
    }
    let texts = [
        (0x38, 0x24),
        (0x50, 0x30),
        (0x60, 0x38),
        (0x70, 0x40),
        (0xb0, 0x70),
        (0xc0, 0x78),
        (0xd0, 0x80),
        (0xe0, 0x88),
        (0x410, 0x2a4),
    ];
    for (from, x) in texts {
        let (len, room, p) = (u32_at(from) & 0xffff, u32_at(from) >> 16, u64_at(from + 8));
        if p == 0 {
            continue;
        }
        let i = p.wrapping_sub(at) as usize;
        let Some(t) = b.get(i..i.saturating_add(room as usize)) else { continue };
        let place = o.0.len();
        o = o.raw(t).pad(4);
        o.put32(x, len | room << 16);
        o.put32(x + 4, (to + place as u64) as u32)
    }
    let end = o.0.len() as u32;
    o.put32(0, end);
    o.put32(4, end);
    o.put32(0x48, (to + end as u64) as u32);
    let env = u64_at(0x80).wrapping_sub(at) as usize;
    o.raw(b.get(env..).unwrap_or(&[])).0
}

const FEATURES: [usize; 8] = [2, 3, 6, 8, 9, 10, 12, 23];
const NEWER: [(usize, Has); 14] = [
    (13, Has::Sse3),
    (14, Has::Cx16),
    (17, Has::Xsave),
    (22, Has::Fsgsbase),
    (28, Has::Rdrand),
    (32, Has::Rdtscp),
    (33, Has::Rdpid),
    (36, Has::Ssse3),
    (37, Has::Sse41),
    (38, Has::Sse42),
    (39, Has::Avx),
    (40, Has::Avx2),
    (42, Has::Erms),
    (60, Has::Bmi2),
];

fn shared_data(m: &Machine, build: (u16, u16), explorer: u32) -> Vec<u8> {
    let p = &m.cpu.profile;
    let mut b = Bytes::new().to(PAGE as usize);
    let mut put16 = |at: usize, v: u16| b.0[at..at + 2].copy_from_slice(&v.to_le_bytes());
    put16(0x2c, pe::AMD64);
    put16(0x2e, pe::AMD64);
    put16(0x26a, 9);
    put16(0x2d6, 0x6b);
    put16(0x36a, p.cores as u16);
    // ntdll calculates the performance counter with RDTSCP, or with LFENCE and RDTSC
    put16(0x3c6, if p.model().can(Has::Rdtscp) { 0x83 } else { 0x23 });
    let root = to_wide(r"C:\WINDOWS");
    b.0[0x30..0x30 + root.len()].copy_from_slice(&root);
    let has = |h: Has| p.model().can(h) && (p.avx || !matches!(h, Has::Avx | Has::Avx2));
    for f in FEATURES.into_iter().chain(NEWER.into_iter().filter(|f| has(f.1)).map(|f| f.0)) {
        b.0[0x274 + f] = 1
    }
    if p.has_avx512() {
        // PF_AVX512F_INSTRUCTIONS_AVAILABLE
        b.0[0x274 + 41] = 1
    }
    let pages = info::pages(m) as u32;
    for (at, v) in [
        (0x4, 0x0fa0_0000),
        (0x240, 1),
        (0x244, 0x20_0000),
        (0x250, 0x2c),
        (0x25c, 2),
        (0x260, build.0 as u32),
        (0x264, 1),
        (0x268, 1 | 9 << 16),
        (0x26c, 10),
        (0x2b4, 0x7ffe_ffff),
        (0x2b8, 0x8000_0000),
        (0x2c4, 47),
        (0x2d0, 0x110),
        (0x2d8, 1),
        (0x2e0, 1),
        (0x2e8, pages),
        (0x2f0, 0x98f),
        (0x2f8, 0xc3),
        (0x300, 10_000_000),
        (0x310, pages),
        (0x330, 0x7c1b_90e5),
        (0x338, explorer),
        (0x37c, 3),
        (0x3a4, 1),
        (0x3c0, p.cores),
    ] {
        b.put32(at, v)
    }
    b.0[0x2d5] = 0x0a;
    b.0[0x3c4] = 1;
    (b.0[0x368], b.0[0x369]) = (1, 1);
    b.put64(0x358, 1 << 63);
    b.put64(0x360, 1 << 63);
    b.put64(0x3d0, filetime(m.unix()) + 200 * 864_000_000_000);
    let on = supported(p);
    b.put64(0x3d8, on as u64);
    b.put64(0x3e0, on as u64);
    let (parts, size) = places(on, false);
    b.put32(0x3e8, size as u32);
    // the compacted format, from which programs derive the size of a CONTEXT
    let compact = places(on, true).1 as u32;
    b.put32(0x600, compact);
    b.put32(0x718, compact);
    b.put32(0x3ec, 3);
    for (i, len, off) in [(0, 0xa0, 0), (1, 0x100, 0xa0)].into_iter().chain(parts) {
        b.put32(0x3f0 + i as usize * 8, off as u32);
        b.put32(0x3f4 + i as usize * 8, len as u32);
        b.put32(0x604 + i as usize * 4, len as u32)
    }
    b.put32(0x720, 1);
    b.0
}

pub fn clock_page(m: &mut Machine, page: u32, up: u64, unix: u64) {
    if page == 0 {
        return;
    }
    let triple = |v: u64| Bytes::new().u32(v as u32).u32((v >> 32) as u32).u32((v >> 32) as u32).0;
    let ticks = up / TICK;
    m.cpu.object_write(page, 8, &triple(up / 100));
    m.cpu.object_write(page, 0x14, &triple(filetime(unix)));
    m.cpu.object_write(page, 0x320, &triple(ticks));
    let qpc = up / 100;
    m.cpu.object_write(page, 0x340, &Bytes::new().u64(ticks * 2).u64(qpc).u64(qpc).0);
}

#[derive(Default, Clone)]
pub struct Params {
    pub flags: u32,
    pub console: u64,
    pub std: [u64; 3],
    pub cwd: String,
    pub cwd_handle: u64,
    pub image: String,
    pub command: String,
    pub title: String,
    pub desktop: String,
    pub group: u32,
    pub start: u32,
    pub show: u32,
}

const PARAMS: usize = 0x450;

impl Params {
    pub fn block(&self, at: u64) -> Vec<u8> {
        let mut b = Bytes::new().to(PARAMS);
        b.put32(8, self.flags);
        b.put64(0x10, self.console);
        b.put32(0x18, 1);
        (0..3).for_each(|i| b.put64(0x20 + i * 8, self.std[i]));
        b.put64(0x48, self.cwd_handle);
        b.put32(0xa4, self.start);
        b.put32(0xa8, self.show);
        b.put32(0x408, self.group);
        let texts = [
            (0x38, &self.cwd),
            (0x60, &self.image),
            (0x70, &self.command),
            (0xb0, &self.title),
            (0xc0, &self.desktop),
            (0xd0, &String::new()),
        ];
        for (i, (place, t)) in texts.iter().enumerate() {
            let t = to_wide(t);
            let room = if i == 0 { 0x208 } else { t.len() + 2 };
            b.put32(*place, t.len() as u32 | (room as u32) << 16);
            b.put64(place + 8, at + b.0.len() as u64);
            let end = b.0.len() + room;
            b = b.raw(&t).to(end)
        }
        let n = b.0.len() as u32;
        b.put32(0, n);
        b.put32(4, n);
        b.0
    }
}

pub fn env_block(env: &[(String, String)]) -> Vec<u8> {
    let mut list: Vec<_> = env.iter().collect();
    list.sort_by_key(|x| x.0.to_uppercase());
    let mut b = Bytes::new();
    for (k, v) in list {
        b = b.raw(&to_wide(&format!("{k}={v}"))).u16(0)
    }
    b.u16(0).0
}

impl Windows {
    pub fn new_process(
        &mut self,
        m: &mut Machine,
        pid: u32,
        image: &Arc<mm::Sect>,
        o: Origin,
        params: &mut dyn FnMut(u64) -> (Vec<u8>, Vec<u8>),
    ) -> R {
        let i = image.image.as_ref().ok_or(Out::St(st::SECTION_NOT_IMAGE))?;
        let pe = i.pe.clone();
        let name: Arc<str> = o.path.rsplit('\\').next().unwrap_or("").into();
        let obj = self.new_obj(Ob::Process(pid));
        let bits = pe.runs_as();
        let wide = bits == 64 && pe.dll_flags & 0x20 != 0 && !pe.il_only();
        let aware = pe.flags & 0x20 != 0 || pe.bits != bits;
        let top = match (bits, aware) {
            (64, false) => 0x7fff_0000,
            _ => 0x7fff_ffff_0000,
        };
        let far = match (bits, aware) {
            (32, false) => 0x7fff_0000,
            (32, true) => 0xffff_0000,
            _ => top,
        };
        // each process gets its own address layout, derived from its ID
        let mix = (pid as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ m.sys.world.me.chance;
        let (low, stacks) = match wide {
            true => (
                (0x100 | mix >> 56) << 32 | (mix >> 24 & 0xfff) << 20,
                (0x20 + (mix >> 48 & 0x7f)) << 32 | (mix >> 36 & 0xfff) << 20,
            ),
            false => ((mix >> 56) << 16 | 0x40_0000, (mix >> 56) << 16 | 0x40_0000),
        };
        let who = kind_of!(self, o.token, Ob::Token(t) => t.clone())?;
        let old = bits == 32 && who.integrity < 12288;
        let level = |d: &Arc<Vec<u8>>| manifest::Manifest::read(pe.manifest(d)?).map(|x| x.level);
        let knows = !old || level(&i.from).is_some_and(|l| l > 0);
        let token = self.add_token(token::Token { virtualize: !knows, ..(*who).clone() });
        let now = m.unix();
        let p = Proc {
            pid,
            parent: o.parent,
            obj,
            bits,
            name,
            path: o.path,
            command: o.command,
            handles: Arc::new(o.handles),
            free: Default::default(),
            views: Default::default(),
            peb: 0,
            peb32: 0,
            wishes: Default::default(),
            news: None,
            goes_down: (0x280, 0),
            frozen: 0,
            trace: None,
            io: [0; 6],
            image: Some(image.clone()),
            base: 0,
            token,
            low,
            stacks,
            top,
            far,
            tebs: 0,
            exit: None,
            started: now,
            used: 0,
            ended: 0,
            cookie: mix as u32 ^ 0x5bd1_e995,
            debug: 0,
            announced: false,
            job: o.job,
            too_big: false,
            console: 0,
            hard_errors: o.hard_errors,
            priority: o.priority,
            last_fault: None,
            no_runtime: None,
            instrument: 0,
            kept: self
                .procs
                .get(&o.parent)
                .and_then(|p| p.kept.get(&21))
                .map(|b| (21, b.clone()))
                .into_iter()
                .collect(),
            locked: Default::default(),
            working: (50 * 4096, 345 * 4096),
            hard: 10,
            messages: 0,
            mirrored: false,
            desktop: None,
            seat: (0, 0),
            idle: false,
        };
        self.procs.insert(pid, p);
        self.hold(obj);
        self.hold(token);
        for h in self.procs[&pid].handles.clone().values() {
            if let Some(o) = self.objs.get_mut(h.obj) {
                o.handles += 1
            }
        }
        self.tell_of_program(m, pid, None);
        let r = self.inside(m, pid, |w, m| w.fill(m, pid, image, &pe, params));
        if r.is_ok() {
            let parent = self.procs[&pid].parent;
            self.tell_drivers(m, crate::kernel::news::Fact::Process { pid, parent, begins: true })
        }
        r
    }

    fn fill(
        &mut self,
        m: &mut Machine,
        pid: u32,
        image: &Arc<mm::Sect>,
        pe: &Pe,
        params: &mut dyn FnMut(u64) -> (Vec<u8>, Vec<u8>),
    ) -> R {
        for (at, page) in [(SHARED, self.shared_page), (HYPER, self.hyper_page)] {
            mm::system_page(m, at, page)
        }
        let (base, _) = self.map_image(m, pid, image, 0, u64::MAX)?;
        let sys = self.sys.clone();
        let wow = pe.runs_as() == 32;
        if wow {
            let end = self.procs[&pid].far;
            mm::reserve(m, end, (1 << 32) - end)
        }
        let ntdll = sys.ntdll.unwrap();
        let path = self.device_path_of(m, ntdll);
        let nt = self.image_section(m, ntdll, &path)?;
        let (nt_base, _) = self.map_image(m, pid, &nt, 0, u64::MAX)?;
        if sys.at.base == 0 {
            self.find_places(m, &nt, nt_base)
        }
        let mut nt32 = 0;
        if wow {
            let node = sys.ntdll32.ok_or(Out::St(st::INVALID_IMAGE_WIN_32))?;
            let path = self.device_path_of(m, node);
            let s = self.image_section(m, node, &path)?;
            nt32 = self.map_image(m, pid, &s, 0, u64::MAX)?.0;
            if self.sys.at32.base == 0 {
                self.find_places32(m, &s, nt32)
            }
        }
        let map = sys.apiset.clone();
        let len = map.len() as u64;
        let api = mm::system_data(self, m, pid, map, len);
        let (stacks, top) = (self.procs[&pid].stacks, self.procs[&pid].top);
        let blocks = m.cpu.mem.find_free(stacks, top, 0x20_0000, 0x20_0000).ok_or(Out::St(st::NO_MEMORY))?;
        mm::reserve(m, blocks, 0x20_0000);
        let peb = blocks + 0x5_6000 + (self.procs[&pid].cookie as u64 % 64) * 0x1000;
        let peb32 = if wow { peb + 0x1000 } else { 0 };
        mm::commit(m, peb, peb + if wow { 0x2000 } else { 0x1000 }, mm::READWRITE);
        {
            let p = self.procs.get_mut(&pid).unwrap();
            (p.base, p.peb, p.peb32) = (base, peb, peb32);
            p.tebs = peb + if wow { 0x2000 } else { 0x1000 };
        }
        let (at, _) = self.alloc_at(m, pid, 0, 0x2_0000, mm::COMMIT | mm::RESERVE, mm::READWRITE, u64::MAX)?;
        let (mut block, env) = params(at);
        let n = block.len();
        block[0x80..0x88].copy_from_slice(&(at + n as u64).to_le_bytes());
        block[0x3f0..0x3f8].copy_from_slice(&(env.len() as u64).to_le_bytes());
        block.extend(&env);
        if block.len() > 0x2_0000 {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        m.cpu.write(at, &block)?;
        let b = self.peb(m, pid, pe, base, at, api);
        m.cpu.write(peb, &b)?;
        if wow {
            let size = (0x2d0 + block.len() as u64).next_multiple_of(0x1000);
            let (at32, _) = self.alloc_at(m, pid, 0, size, mm::COMMIT | mm::RESERVE, mm::READWRITE, 0x7fff_0000)?;
            m.cpu.write(at32, &params32(&block, at, at32))?;
            let b = self.peb_32(m, pid, pe, base, api, at32);
            m.cpu.write(peb32, &b)?
        }
        self.init_block(m, nt32);
        if let Some(node) = image.file() {
            self.first_context(m, pid, node, pe)?;
            self.check_runtime(m, pid, node, pe)
        }
        Ok(st::SUCCESS)
    }

    fn check_runtime(&mut self, m: &mut Machine, pid: u32, node: Id, pe: &Pe) {
        let Some(version) = m.file_whole(node).and_then(|d| pe.runtime(&d)) else { return };
        let dir = if pe.runs_as() == 32 { "Framework" } else { "Framework64" };
        let (dir, file) = match version.starts_with("v4") {
            true => (format!("{dir}/v4.0.30319"), "clr.dll"),
            false => (format!("{dir}/v2.0.50727"), "mscorwks.dll"),
        };
        if m.sys.world.files.find(&format!("/C:/Windows/Microsoft.NET/{dir}/{file}")).is_none() {
            m.note(format!("this program requires .NET runtime {version}, which this Windows version does not have, so its own code will not run"), Sure::Partial);
            self.procs.get_mut(&pid).unwrap().no_runtime = Some(version.as_str().into())
        }
    }

    fn find_places(&mut self, m: &mut Machine, nt: &mm::Sect, base: u64) {
        let names = self.sect_exports(m, nt);
        let find = |n: &str| names.get(n).map_or(0, |rva| base + *rva as u64);
        let sys = Arc::make_mut(&mut self.sys);
        sys.at = Places {
            base,
            init: find("LdrInitializeThunk"),
            start: find("RtlUserThreadStart"),
            exception: find("KiUserExceptionDispatcher"),
            apc: find("KiUserApcDispatcher"),
            callback: find("KiUserCallbackDispatcher"),
            raise: find("KiRaiseUserExceptionDispatcher"),
            block: find("LdrSystemDllInitBlock"),
        };
    }

    fn find_places32(&mut self, m: &mut Machine, nt: &mm::Sect, base: u64) {
        let names = self.sect_exports(m, nt);
        let mut list = SHARED32.map(|n| names.get(n).map_or(0, |rva| base + *rva as u64));
        list[6] = base;
        Arc::make_mut(&mut self.sys).at32 = Places32 { base, list };
    }

    fn sect_exports(&self, m: &mut Machine, s: &mm::Sect) -> HashMap<String, u32> {
        let d = s.node.and_then(|n| m.file_whole(n)).unwrap_or_default();
        let list = s.image.as_ref().map_or(vec![], |i| i.pe.exports(&d));
        list.into_iter().filter_map(|e| Some((e.name?, e.rva))).collect()
    }

    fn peb(&self, m: &Machine, pid: u32, pe: &Pe, base: u64, params: u64, api: u64) -> Vec<u8> {
        let cores = m.cpu.profile.cores;
        let mut b = Bytes::new().to(0x7d8);
        // BitField: IsImageDynamicallyRelocated
        b.0[3] = ((base != pe.base && !pe.il_only()) as u8) << 2;
        b.put64(8, u64::MAX);
        b.put64(0x10, base);
        b.put64(0x20, params);
        b.put32(0x50, (self.procs[&pid].job != 0) as u32);
        b.put64(0x68, api);
        b.put32(0xb8, cores);
        b.put64(0xc0, 0xffff_e86d_079b_8000);
        for (at, v) in [(0xc8, 0x10_0000), (0xd0, 0x2000), (0xd8, 0x1_0000), (0xe0, 0x1000)] {
            b.put64(at, v)
        }
        let (major, minor) = pe.sub_version;
        for (at, v) in [
            (0x118, 10),
            (0x120, self.sys.build.0 as u32),
            (0x124, 2),
            (0x128, pe.subsystem as u32),
            (0x12c, major as u32),
            (0x130, minor as u32),
            (0x138, (1 << cores) - 1),
            (0x2c0, self.session(pid)),
            (0x34c, 1252 | 437 << 16),
            (0x350, 0x6a5),
        ] {
            b.put32(at, v)
        }
        b.0
    }

    fn peb_32(&self, m: &Machine, pid: u32, pe: &Pe, base: u64, api: u64, params: u64) -> Vec<u8> {
        let cores = m.cpu.profile.cores;
        let mut b = Bytes::new().to(0x480);
        b.0[3] = ((base != pe.base && !pe.il_only()) as u8) << 2;
        let (major, minor) = pe.sub_version;
        for (at, v) in [
            (4, u32::MAX),
            (8, base as u32),
            (0x10, params as u32),
            (0x28, (self.procs[&pid].job != 0) as u32),
            (0x38, api as u32),
            (0x64, cores),
            (0x70, 0x079b_8000),
            (0x74, 0xffff_e86d),
            (0x78, 0x10_0000),
            (0x7c, 0x2000),
            (0x80, 0x1_0000),
            (0x84, 0x1000),
            (0xa4, 10),
            (0xac, self.sys.build.0 as u32),
            (0xb0, 2),
            (0xb4, pe.subsystem as u32),
            (0xb8, major as u32),
            (0xbc, minor as u32),
            (0xc0, (1 << cores) - 1),
            (0x1d4, self.session(pid)),
            (0x228, 1252 | 437 << 16),
            (0x22c, 0x6a5),
        ] {
            b.put32(at, v)
        }
        b.0
    }

    fn init_block(&self, m: &mut Machine, nt32: u64) {
        let at = self.sys.at.block;
        if at == 0 {
            return;
        }
        let mut b = Bytes::new().to(0xf0);
        b.put32(0, 0x128);
        b.put32(0x98, 0x3c6e_f372 ^ m.cpu.profile.rng as u32);
        // mitigation options of every process: DEP, ASLR, high entropy
        b.put64(0xa0, 0x100_0021_1111);
        if nt32 != 0 {
            for (i, v) in self.sys.at32.list.iter().enumerate() {
                b.put64(0x18 + i * 8, *v)
            }
        }
        m.cpu.poke(at, &b.0);
    }

    pub fn device_path_of(&self, m: &Machine, node: Id) -> String {
        let files = &m.sys.world.files;
        let name = |id: Id| files.get(id).map_or(Default::default(), |n| String::from_utf8_lossy(&n.name));
        match streams::stream_owner(m, node) {
            Some(of) => format!("{}:{}", self.path_now(m, Some(of), ""), name(node)),
            None => self.device_path(&files.path_of(node)),
        }
    }

    pub fn device_path(&self, p: &str) -> String {
        match p.get(..3) {
            Some("/C:") => format!("{VOLUME}{}", p[3..].replace('/', "\\")),
            Some(d) if d.ends_with(':') && matches!(d.as_bytes()[1].to_ascii_uppercase(), b'D'..=b'Z') => {
                format!("{}{}", root::drive(d.as_bytes()[1].to_ascii_uppercase()), p[3..].replace('/', "\\"))
            }
            Some("/UN") if p.starts_with(SHARES) => format!(r"{NETWORK}\{}", p[SHARES.len()..].replace('/', "\\")),
            _ => p.replace('/', "\\"),
        }
    }

    pub fn dos_path(&self, p: &str) -> String {
        match (p.strip_prefix(VOLUME), p.strip_prefix(NETWORK)) {
            (Some(rest), _) => format!("C:{rest}"),
            (_, Some(rest)) if rest.starts_with('\\') => format!("\\{rest}"),
            _ => root::on_drive(p).map_or(p.into(), |(d, rest)| format!("{d}:{rest}")),
        }
    }

    /// Makes the drives known on which files were put.
    pub fn add_drives(&mut self, files: &crate::vfs::Vfs) {
        for d in root::more_drives(files) {
            let (link, device) = (format!(r"\GLOBAL??\{}:", d as char), root::drive(d));
            if matches!(self.walk(0, &device, true), Ok(super::obj::Walk::Free(..))) {
                self.put_obj(&device, Ob::Device(file::Dev::Drive(d)));
                self.put_obj(&link, Ob::Link(device.as_str().into()));
            }
        }
    }

    fn names(&mut self, m: &mut Machine) {
        self.root = self.new_obj(Ob::Dir(Default::default()));
        self.borders = self.new_obj(Ob::Dir(Default::default()));
        for id in [self.root, self.borders] {
            self.objs.get_mut(id).unwrap().permanent = true
        }
        for d in DIRS {
            self.put_obj(d, Ob::Dir(Default::default()));
        }
        for (from, to) in LINKS {
            self.put_obj(from, Ob::Link((*to).into()));
        }
        for (path, dev) in file::DEVICES {
            self.put_obj(path, Ob::Device(*dev));
        }
        self.add_drives(&m.sys.world.files);
        self.put_obj(&ports::netbios(&m.sys.world.me), Ob::Device(file::Dev::NetBt));
        filters::ports(self);
        for (i, x) in devices::list(&m.sys.world.me, &m.cpu.profile).iter().enumerate().skip(1) {
            if !file::DEVICES.iter().any(|(path, _)| *path == x.object) {
                self.put_obj(
                    &x.object,
                    Ob::Device(if x.bus() == "SCSI" { file::Dev::Disk } else { file::Dev::Pnp(i as u16) }),
                );
            }
            for f in &x.interfaces {
                self.put_obj(
                    &format!(r"\GLOBAL??\{}", f.path.split('\\').next().unwrap()),
                    Ob::Link(x.object.as_str().into()),
                );
            }
        }
        for e in EVENTS {
            self.put_obj(e, Ob::Event { auto: false, set: true });
        }
        self.put_obj(r"\BaseNamedObjects\CfProgressEvent", Ob::Event { auto: false, set: false });
        self.put_obj(r"\KernelObjects\SystemErrorPortReady", Ob::Event { auto: false, set: true });
        for kind in ["Memory", "PagedPool", "NonPagedPool"] {
            for (level, set) in [("High", true), ("Low", false)] {
                self.put_obj(&format!(r"\KernelObjects\{level}{kind}Condition"), Ob::Event { auto: false, set });
            }
        }
        for e in [
            "LowCommitCondition",
            "HighCommitCondition",
            "MaximumCommitCondition",
            "MemoryErrors",
            "PhysicalMemoryChange",
        ] {
            self.put_obj(&format!(r"\KernelObjects\{e}"), Ob::Event { auto: false, set: false });
        }
        for (dir, sys) in [("KnownDlls", "System32"), ("KnownDlls32", "SysWOW64")] {
            for n in KNOWN {
                if let Some(node) = m.sys.world.files.find(&format!("/C:/Windows/{sys}/{n}.dll")) {
                    self.put_obj(&format!(r"\{dir}\{n}.dll"), Ob::Known(node));
                }
            }
            self.put_obj(&format!(r"\{dir}\KnownDllPath"), Ob::Link(format!(r"C:\WINDOWS\{sys}").as_str().into()));
        }
        if m.sys.world.files.themes.as_ref().is_some_and(|t| t.there()) {
            for (i, n) in themes::names(m).iter().enumerate() {
                self.put_obj(n, Ob::Theme(i));
            }
        }
        self.new_station();
        self.csrss(m);
        self.running_objects(m)
    }
}

const DIRS: &[&str] = &[
    r"\??",
    r"\ArcName",
    r"\BaseNamedObjects\Restricted",
    r"\Callback",
    r"\Device",
    r"\Driver",
    r"\DriverStore\Nodes",
    r"\DriverStores",
    r"\FileSystem\Filters",
    r"\GLOBAL??",
    r"\KernelObjects",
    r"\Nls",
    r"\ObjectTypes",
    r"\RPC Control",
    r"\Security",
    r"\Sessions\0\DosDevices",
    r"\Sessions\1\AppContainerNamedObjects",
    r"\Sessions\1\BaseNamedObjects\Restricted",
    r"\Sessions\1\DosDevices",
    r"\Sessions\1\Windows\WindowStations",
    r"\Sessions\BNOLINKS",
    r"\UMDFCommunicationPorts",
    r"\Windows\WindowStations",
];

const LINKS: &[(&str, &str)] = &[
    (r"\BaseNamedObjects\Global", r"\BaseNamedObjects"),
    (r"\BaseNamedObjects\Local", r"\BaseNamedObjects"),
    (r"\BaseNamedObjects\Session", r"\Sessions\BNOLINKS"),
    (r"\DosDevices", r"\??"),
    (r"\DriverStore\Nodes\SYSTEM", r"\SystemRoot"),
    (r"\DriverStores\SYSTEM", r"\SystemRoot"),
    (r"\GLOBAL??\AUX", r"\DosDevices\COM1"),
    (r"\GLOBAL??\C:", VOLUME),
    (r"\GLOBAL??\CON", r"\Device\ConDrv\Console"),
    (r"\GLOBAL??\CONIN$", r"\Device\ConDrv\CurrentIn"),
    (r"\GLOBAL??\CONOUT$", r"\Device\ConDrv\CurrentOut"),
    (r"\GLOBAL??\FltMgr", filters::DEVICE),
    (r"\GLOBAL??\FltMgrMsg", filters::DOOR),
    (r"\GLOBAL??\GLOBALROOT", ""),
    (r"\GLOBAL??\Global", r"\GLOBAL??"),
    (r"\GLOBAL??\MAILSLOT", r"\Device\Mailslot"),
    (r"\GLOBAL??\MountPointManager", r"\Device\MountPointManager"),
    (r"\GLOBAL??\NUL", r"\Device\Null"),
    (r"\GLOBAL??\Nsi", r"\Device\Nsi"),
    (r"\GLOBAL??\PIPE", r"\Device\NamedPipe"),
    (r"\GLOBAL??\PRN", r"\DosDevices\LPT1"),
    (r"\GLOBAL??\PhysicalDrive0", r"\Device\Harddisk0\DR0"),
    (r"\GLOBAL??\UNC", r"\Device\Mup"),
    (r"\GLOBAL??\WMIDataDevice", r"\Device\WMIDataDevice"),
    (r"\GLOBAL??\Volume{6f2b8d0c-51e7-4a39-9c04-d1b3a77e2f65}", VOLUME),
    (r"\Sessions\1\BaseNamedObjects\Global", r"\BaseNamedObjects"),
    (r"\Sessions\1\BaseNamedObjects\Local", r"\Sessions\1\BaseNamedObjects"),
    (r"\Sessions\1\BaseNamedObjects\Session", r"\Sessions\BNOLINKS"),
    (r"\Sessions\BNOLINKS\0", r"\BaseNamedObjects"),
    (r"\Sessions\BNOLINKS\1", r"\Sessions\1\BaseNamedObjects"),
    (r"\SystemRoot", r"\Device\HarddiskVolume3\Windows"),
];

const EVENTS: &[&str] = &[
    r"\BaseNamedObjects\SvcctrlStartEvent_A3752DX",
    r"\BaseNamedObjects\TermSrvReadyEvent",
    r"\SECURITY\LSA_AUTHENTICATION_INITIALIZED",
    r"\BaseNamedObjects\ScmCreatedEvent",
];

const KNOWN: &[&str] = &[
    "advapi32",
    "bcryptPrimitives",
    "cfgmgr32",
    "clbcatq",
    "combase",
    "COMDLG32",
    "gdi32",
    "gdi32full",
    "gdiplus",
    "IMAGEHLP",
    "IMM32",
    "kernel.appcore",
    "kernel32",
    "kernelbase",
    "MSCTF",
    "msvcp_win",
    "MSVCRT",
    "NORMALIZ",
    "NSI",
    "ntdll",
    "ole32",
    "OLEAUT32",
    "PSAPI",
    "rpcrt4",
    "sechost",
    "Setupapi",
    "SHCORE",
    "SHELL32",
    "SHLWAPI",
    "ucrtbase",
    "user32",
    "win32u",
    "WLDAP32",
    "wow64",
    "wow64base",
    "wow64con",
    "wow64cpu",
    "wow64win",
    "WS2_32",
];

pub fn account(m: &Machine) -> String {
    format!("{}\\{}", m.sys.world.me.realm(&m.sys.world.host), m.sys.world.me.user)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::world::TSC_PER_NS;

    fn library(names: &[&str], code: &[Vec<u8>]) -> Vec<u8> {
        let mut d = crate::pe::tests::small(64);
        let u32_at = |d: &[u8], at: usize| u32::from_le_bytes(d[at..at + 4].try_into().unwrap());
        let pe = u32_at(&d, 0x3c) as usize;
        let s = pe + 24 + u16::from_le_bytes([d[pe + 20], d[pe + 21]]) as usize;
        let (rva, raw) = (u32_at(&d, s + 12), u32_at(&d, s + 20) as usize);
        d.resize(raw + 0x4000, 0);
        let mut put = |at: usize, v: &[u8]| d[at..at + v.len()].copy_from_slice(v);
        put(s + 8, &0x4000u32.to_le_bytes());
        put(s + 16, &0x4000u32.to_le_bytes());
        put(pe + 24 + 56, &(rva + 0x4000).to_le_bytes());
        put(pe + 24 + 112, &[(rva + 0x2000).to_le_bytes(), 0x1000u32.to_le_bytes()].concat());
        let n = names.len() as u32;
        let lists = [0x2100, 0x2400, 0x2700].map(|x| rva + x);
        put(raw + 0x2000 + 16, &[1, n, n, lists[0], lists[1], lists[2]].map(u32::to_le_bytes).concat());
        for (i, (name, code)) in names.iter().zip(code).enumerate() {
            put(raw + i * 32, code);
            put(raw + 0x2100 + i * 4, &(rva + i as u32 * 32).to_le_bytes());
            put(raw + 0x2400 + i * 4, &(rva + 0x3000 + i as u32 * 32).to_le_bytes());
            put(raw + 0x2700 + i * 2, &(i as u16).to_le_bytes());
            put(raw + 0x3000 + i * 32, name.as_bytes())
        }
        d
    }

    /// The library calculates what the kernel answers, with cycles of the model.
    #[test]
    fn the_performance_counter_runs_at_10_mhz_on_every_model() {
        const HOUR: u64 = 3_600_000_000_000;
        for m in pretend_core::model::MODELS.iter().filter(|m| m.can(Has::Lm)) {
            let mut p = Profile::default();
            assert!(p.set_model(m.name));
            let counter = |ns: u64| ((p.cycles(ns * TSC_PER_NS) as u128 * counter_scale(&p) as u128) >> 64) as u64;
            for ns in [0, 100, 12_345_600, HOUR, 1000 * HOUR] {
                assert!((ns / 100).abs_diff(counter(ns)) <= 1, "{} after {ns} ns", m.name);
                assert!(counter(ns + 100) >= counter(ns), "{}", m.name)
            }
        }
        assert_eq!(counter_scale(&Profile::default()), ((1u128 << 64) / 300) as u64)
    }

    #[test]
    fn the_performance_counter_needs_only_instructions_of_the_model() {
        for (name, how) in [("alderlake", 0x83), ("epyc", 0x83), ("penryn", 0x23)] {
            let mut m = Machine::new(Mem::new(), Os::Bare, World::new(true));
            assert!(m.cpu.profile.set_model(name));
            assert_eq!(shared_data(&m, (26100, 0), 1)[0x3c6..0x3c8], [how, 0], "{name}")
        }
    }

    #[test]
    fn numbers_behind_jumps() {
        let stub = |n: u8| {
            vec![0x4c, 0x8b, 0xd1, 0xb8, n, 0, 0, 0, 0xf6, 4, 0x25, 8, 3, 0xfe, 0x7f, 1, 0x75, 3, 0x0f, 5, 0xc3]
        };
        let jump = vec![0xe9, 1, 2, 3, 4, 0, 0, 0, 0xf6, 4, 0x25];
        let names = ["NtA", "NtB", "NtC", "NtD", "NtE", "NtF", "NtG"];
        let marked = [vec![0xf3, 0x0f, 0x1e, 0xfa], stub(6)].concat();
        let d = library(&names, &[stub(5), marked, jump.clone(), jump.clone(), stub(9), jump.clone(), stub(20)]);
        let p = Pe::read(&d).unwrap();
        let want = [("NtA", 5), ("NtB", 6), ("NtC", 7), ("NtD", 8), ("NtE", 9), ("NtG", 20)];
        assert_eq!(calls_of(&d, &p), want.map(|(n, x)| (n.to_string(), x)));
    }

    #[test]
    fn the_real_one_with_jumps() {
        let Some(root) = std::env::var_os("PRETEND_SYSROOT") else { return };
        let Ok(d) = std::fs::read(std::path::Path::new(&root).join("Windows/System32/ntdll.dll")) else { return };
        let p = Pe::read(&d).unwrap();
        let real = calls_of(&d, &p);
        let (first, last) = (real.iter().map(|x| x.1).min().unwrap(), real.iter().map(|x| x.1).max().unwrap());
        let mut hooked = d.clone();
        for e in p.exports(&d) {
            let n = e.name.as_ref().and_then(|n| real.iter().find(|x| x.0 == *n)).map(|x| x.1);
            if n.is_some_and(|n| n % 5 == 0 && n != first && n != last) {
                let at = p.offset(e.rva).unwrap();
                hooked[at..at + 5].copy_from_slice(&[0xe9, 0x78, 0x56, 0x34, 0x12])
            }
        }
        assert!(hooked != d && calls_of(&hooked, &p) == real && real.len() > 400);
    }
}
