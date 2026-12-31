//! Calls the kernel functions with hostile arguments, as a malicious driver would. No call may
//! panic, hang or use unbounded memory.

use pretend_os::kernel::{boot, outside::Do, pdb, Ans};
use pretend_os::machine::Os;
use pretend_os::owner::Owner;
use pretend_os::vfs::Node;
use pretend_os::windows::{load, root, Windows};
use pretend_os::world::World;
use pretend_os::{Machine, Stop};
use std::alloc::{GlobalAlloc, Layout, System};
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct Counted;
static NOW: AtomicUsize = AtomicUsize::new(0);
static MOST: AtomicUsize = AtomicUsize::new(0);
// SAFETY: forwards every call to the system allocator
unsafe impl GlobalAlloc for Counted {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let n = NOW.fetch_add(l.size(), Relaxed) + l.size();
        MOST.fetch_max(n, Relaxed);
        System.alloc(l)
    }

    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        let n = NOW.fetch_add(l.size(), Relaxed) + l.size();
        MOST.fetch_max(n, Relaxed);
        System.alloc_zeroed(l)
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        NOW.fetch_sub(l.size(), Relaxed);
        System.dealloc(p, l)
    }
}

#[global_allocator]
static TAKEN: Counted = Counted;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ z >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ z >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ z >> 31
    }

    fn of(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    fn pick(&mut self, l: &[u64]) -> u64 {
        l[self.of(l.len())]
    }
}

static GIVEN: Mutex<Vec<u64>> = Mutex::new(vec![]);
static CALLS: AtomicU64 = AtomicU64::new(0);

fn probe(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let done = |w: &mut Windows, m: &mut Machine, a: &[u64]| -> Ans {
        GIVEN.lock().unwrap().push(*a.last().unwrap());
        w.job_done(m)
    };
    CALLS.fetch_add(1, Relaxed);
    Err(w.cut_in(m, "IopProcessWorkItem", "a probe", a[0], &a[2..], done, &[], a[1], None))
}

struct Kit {
    small: Vec<u64>,
    places: Vec<u64>,
    things: Vec<u64>,
    handles: Vec<u64>,
    devices: Vec<u64>,
    function: u64,
    buffer: u64,
}

const SIZE: u64 = 0x8000;
fn kit(m: &mut Machine) -> Kit {
    let mut small = vec![
        0,
        1,
        2,
        3,
        4,
        7,
        8,
        16,
        0x28,
        64,
        0xff,
        0x100,
        0xfe1,
        0xfff,
        0x1000,
        0x1001,
        0xffff,
        0x1_0000,
        0x7fff_ffff,
        0x8000_0000,
        0xffff_fffe,
        0xffff_ffff,
        0x1_0000_0000,
    ];
    small.extend([
        1 << 40,
        u64::MAX,
        u64::MAX - 1,
        u64::MAX - 0xfff,
        i64::MIN as u64,
        i64::MAX as u64,
        0xffff_8000_0000_0000,
        0x7fff_ffff_f000,
    ]);
    let mut os = std::mem::replace(&mut m.sys.os, Os::Bare);
    let Os::Windows(w) = &mut os else { panic!("a Windows") };
    let w = Arc::make_mut(w);
    let buffer = w.pool(m, SIZE, 0x3154_5645, false, true).expect("pool");
    let last = w.pool(m, 0x1000, 0x3154_5645, false, true).expect("pool");
    let (mut things, mut devices) = (vec![], vec![]);
    let mut kinds = std::collections::BTreeMap::new();
    for (at, t) in w.ke().things.iter() {
        let text = format!("{t:?}");
        let n = kinds.entry(text.split(['(', ' ']).next().unwrap_or("").to_string()).or_insert(0);
        *n += 1;
        if *n <= 4 {
            things.push(*at)
        }
        if text.starts_with("Driver") || text.starts_with("Device") {
            devices.push(*at)
        }
    }
    let function = w.symbol("KeFlushWriteBuffer").or(w.symbol("IopInvalidDeviceRequest")).unwrap_or(0);
    let handles: Vec<u64> = w.procs[&4]
        .handles
        .keys()
        .map(|h| *h as u64 | 0xffff_ffff_8000_0000)
        .chain([u64::MAX, u64::MAX - 1, 4, 0xffff_ffff_8000_0ffc])
        .collect();
    let mut places = vec![
        last + 0xff8,
        last + 0xffc,
        last + 0xfff,
        buffer + 1,
        w.ke().layout.nt,
        w.ke().layout.nt + 0x1000,
        w.ke().cores[0].prcb,
        w.ke().cores[0].pcr,
        0x10,
        0x7ffe_0000,
        0xffff_f780_0000_0000,
    ];
    places.extend(
        [
            "PsLoadedModuleList",
            "PsInitialSystemProcess",
            "MmHighestUserAddress",
            "KeBugCheckEx",
            "IopInvalidDeviceRequest",
        ]
        .iter()
        .filter_map(|n| w.symbol(n)),
    );
    places.extend(w.ke().veils.keys().step_by(w.ke().veils.len() / 12 + 1));
    m.sys.os = os;
    Kit { small, places, things, handles, devices, function, buffer }
}

/// Functions that create objects, with valid arguments. B is the buffer, O an output pointer, D a
/// device or driver, N a UNICODE_STRING, A attributes with a name, F a function.
const MAKERS: &[(&str, &[u64])] = &[
    ("IoAllocateIrp", &[3, 0]),
    ("IoAllocateMdl", &[B, 0x2000, 0, 0, 0]),
    ("ExAllocatePool2", &[0x40, 0x100, 0x3154_5645]),
    ("ExAllocatePoolWithTag", &[1, 0x1800, 0x3154_5645]),
    ("IoCreateDevice", &[D, 0x40, 0, 0x22, 0, 0, O]),
    ("IoCreateDevice", &[D, 0x40, N, 0x22, 0, 0, O]),
    ("PsCreateSystemThread", &[O, 0x1f_ffff, 0, 0, 0, F, B]),
    ("ExAllocateTimer", &[F, B, 0]),
    ("IoAllocateWorkItem", &[D]),
    ("MmAllocatePagesForMdlEx", &[0, u64::MAX, 0, 0x3000, 1, 0]),
    ("MmAllocateContiguousMemory", &[0x3000, u64::MAX]),
    ("IoBuildDeviceIoControlRequest", &[0x22_2000, D, B, 0x40, B, 0x40, 0, B, B]),
    ("IoGetDeviceObjectPointer", &[N, 0x80, O, O]),
    ("ZwCreateFile", &[O, 0x12_0089, A, B, 0, 0, 7, 1, 0x20, 0, 0]),
    ("ZwOpenKey", &[O, 0x2_0019, A]),
    ("ZwCreateSection", &[O, 0xf_001f, 0, 0, 4, 0x800_0000, 0]),
    ("ZwCreateEvent", &[O, 0x1f_0003, 0, 0, 0]),
    ("PsLookupProcessByProcessId", &[4, O]),
    ("CmRegisterCallbackEx", &[F, N, D, B, O, 0]),
    ("PsSetCreateProcessNotifyRoutine", &[F, 0]),
    ("IoRegisterShutdownNotification", &[D]),
    ("ExCreateCallback", &[O, A, 1, 1]),
    ("ObOpenObjectByPointer", &[D, 0x200, 0, 0, 0, 0, O]),
    ("KeInitializeTimerEx", &[B, 0]),
    ("KeInitializeDpc", &[B, F, B]),
    ("ExInitializeResourceLite", &[B]),
    ("fwpkclnt!FwpmEngineOpen0", &[0, 10, 0, 0, O]),
    ("IoReportDetectedDevice", &[D, 5, 0xffff_ffff, 0xffff_ffff, 0, 0, 0, O]),
];

const B: u64 = 1 << 56;
const O: u64 = 2 << 56;
const D: u64 = 3 << 56;
const N: u64 = 4 << 56;
const A: u64 = 5 << 56;
const F: u64 = 6 << 56;

impl Kit {
    fn right(&self, r: &mut Rng, a: &[u64]) -> Vec<u64> {
        let of = |r: &mut Rng, x: u64| match x {
            B => self.buffer + 0x800 + r.of(16) as u64 * 0x80,
            O => self.buffer + r.of(16) as u64 * 8,
            D => r.pick(&self.devices),
            N => self.buffer + 0x6000 + r.of(7) as u64 * 0x10,
            A => self.buffer + 0x6200 + r.of(7) as u64 * 0x30,
            F => self.function,
            x => x,
        };
        a.iter().map(|x| of(r, *x)).collect()
    }

    fn fill(&self, m: &mut Machine, r: &mut Rng) {
        let b = self.buffer;
        let mut all = vec![0u8; SIZE as usize];
        let mut put = |at: u64, v: u64| all[at as usize..at as usize + 8].copy_from_slice(&v.to_le_bytes());
        for i in 0..SIZE / 8 {
            let at = i * 8;
            let v = match at >> 12 {
                0 => 0,
                1 => b + at,
                2 => b + 0x2000 + (at + 0x20) % 0x1000,
                3 => u64::MAX,
                4 => match r.of(4) {
                    0 => r.pick(&self.small),
                    1 => b + r.next() % SIZE,
                    2 => r.pick(&self.things),
                    _ => r.next(),
                },
                5 => r.next() % 20,
                _ => 0,
            };
            put(at, v)
        }
        let texts = [
            r"\Registry\Machine\System\CurrentControlSet\Services\Null",
            r"\Device\Null",
            r"\??\C:\Windows\win.ini",
            r"\Driver\Null",
            r"\??\Probe",
            "Name",
            r"\Callback\PowerState",
        ];
        let mut to = 0x7000;
        for (i, t) in texts.iter().enumerate() {
            let w: Vec<u8> = t.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
            all[to..to + w.len()].copy_from_slice(&w);
            let n = w.len() as u64;
            let head = 0x6000 + i * 0x10;
            all[head..head + 8].copy_from_slice(&(n | (n + 2) << 16).to_le_bytes());
            all[head + 8..head + 16].copy_from_slice(&(b + to as u64).to_le_bytes());
            let oa = 0x6200 + i * 0x30;
            for (k, v) in [0x30u64, 0, b + head as u64, 0x240, 0, 0].iter().enumerate() {
                all[oa + k * 8..oa + k * 8 + 8].copy_from_slice(&v.to_le_bytes())
            }
            to += w.len() + 2
        }
        for (i, (len, p)) in
            [(0xfffeu64, b + 0x4000), (0xffff, b + 0x4001), (0xfffe, b + SIZE - 8), (2, 0), (0xfffc, u64::MAX - 5)]
                .iter()
                .enumerate()
        {
            let head = 0x6100 + i * 0x10;
            all[head..head + 8].copy_from_slice(&(len | len << 16).to_le_bytes());
            all[head + 8..head + 16].copy_from_slice(&p.to_le_bytes())
        }
        m.cpu.poke(b, &all);
    }

    fn arg(&self, r: &mut Rng, given: &[u64]) -> u64 {
        match r.of(16) {
            0..=3 => r.pick(&self.small),
            4 => r.pick(&self.places),
            5 | 6 => r.pick(&self.things),
            7 => r.pick(&self.handles),
            8 => self.buffer + 0x6000 + r.of(7) as u64 * 0x10,
            9 => self.buffer + 0x6200 + r.of(7) as u64 * 0x30,
            10 => self.buffer + 0x6100 + r.of(5) as u64 * 0x10,
            11 if !given.is_empty() => r.pick(given),
            _ => self.buffer + (r.next() % 6 << 12) + r.pick(&[0, 0, 0x100, 0x800, 0xf00, 0xff8]),
        }
    }
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut value = |n: &str| {
        args.iter().position(|a| a == n).map(|i| {
            args.remove(i);
            args.remove(i)
        })
    };
    let part = value("--part").unwrap_or("0/1".into());
    let (part, parts) =
        part.split_once('/').map(|(a, b)| (a.parse::<usize>().unwrap(), b.parse::<usize>().unwrap())).expect("i/n");
    let mut n = |name: &str, usual: u64| value(name).map_or(usual, |v| v.parse().expect("a number"));
    let (tries, chain, from, seed) =
        (n("--tries", 20) as usize, n("--chain", 0) as usize, n("--from", 0) as usize, n("--seed", 1));
    let only = value("--only");
    let show = args.iter().position(|a| a == "--show").map(|i| args.remove(i)).is_some();

    let sys = std::env::var("PRETEND_SYSROOT").unwrap_or("C:/".into());
    let sym = std::env::var("PRETEND_SYMBOLS").unwrap_or("target/symbols".into());
    pdb::look_in(sym.split(';').map(|s| s.into()).collect());
    let mut files = root::from_host(Path::new(&sys), Some(Path::new("target/windows.txt"))).expect("files of Windows");
    root::basics(&mut files);
    let mut names = vec![];
    for f in &args {
        let name = f.rsplit(['/', '\\']).next().unwrap().to_string();
        files
            .put(
                &load::vfs_path(&format!(r"C:\Windows\System32\drivers\{name}")),
                Node::file(std::fs::read(f).expect("the driver"), root::ARCHIVE),
            )
            .expect("room");
        names.push(name)
    }
    let mut w = World::of(Owner::new(true, 1, None), true);
    w.files = files;
    root::person(&mut w);
    let mut m = boot::open(w).expect("a machine");
    m.run(1_000_000);
    for name in &names {
        let service = name.rsplit_once('.').unwrap().0;
        if let Os::Windows(w) = &mut m.sys.os {
            Arc::make_mut(w).driver_service(service, &format!(r"System32\drivers\{name}"))
        }
        m.kernel_do(&Do::Load(service.into())).expect("a Windows");
        let s = m.run(50_000_000);
        assert!(matches!(s, Stop::Stuck(_) | Stop::Ticks(_)), "{name} did not load: {s:?}")
    }
    let kit = kit(&mut m);
    let doors: Vec<(u64, String)> = match &m.sys.os {
        Os::Windows(w) => w.ke().rules.iter().map(|(a, n)| (*a, n.to_string())).collect(),
        _ => vec![],
    };
    let start = m.snap();
    println!("{} rules, {} objects", doors.len(), kit.things.len());

    let now: Arc<Mutex<(String, Instant, usize)>> = Arc::new(Mutex::new((String::new(), Instant::now(), 0)));
    {
        let now = now.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_millis(200));
            let n = now.lock().unwrap();
            if !n.0.is_empty() && n.1.elapsed().as_secs() >= 20 {
                println!("ENDLESS {} (more than 20 s), go on with --from {}", n.0, n.2 + 1);
                std::process::exit(3)
            }
        });
    }
    std::panic::set_hook(Box::new(|i| {
        let at = i.location().map_or(String::new(), |l| format!("{}:{}", l.file(), l.line()));
        let t = i
            .payload()
            .downcast_ref::<String>()
            .cloned()
            .or(i.payload().downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_default();
        *PANIC.lock().unwrap() = format!("{at}: {}", t.lines().next().unwrap_or(""))
    }));
    let (mut bad, mut runs) = (0, 0);
    let t0 = Instant::now();
    let count = if chain > 0 { tries } else { doors.len() };
    for i in (from..count).filter(|i| i % parts == part) {
        let mine = if chain > 0 { None } else { Some(&doors[i]) };
        if mine.is_some_and(|d| only.as_ref().is_some_and(|o| !d.1.eq_ignore_ascii_case(o))) {
            continue;
        }
        for t in 0..if chain > 0 { 1 } else { tries } {
            let mut r = Rng(seed.wrapping_mul(0x1_0001) ^ (i as u64) << 24 ^ t as u64);
            m.restore(&start);
            GIVEN.lock().unwrap().clear();
            kit.fill(&mut m, &mut r);
            let mut story = vec![];
            for k in 0..chain.max(1) {
                let mut given = GIVEN.lock().unwrap().clone();
                let mut back = vec![0u8; 0x80];
                m.cpu.peek(kit.buffer, &mut back);
                given.extend(
                    back.chunks(8).map(|c| u64::from_le_bytes(c.try_into().unwrap())).filter(|v| v >> 47 == 0x1ffff),
                );
                given.retain(|v| *v != 0);
                let maker = (chain > 0 && (k < 4 || r.of(4) == 0))
                    .then(|| &MAKERS[r.of(MAKERS.len())])
                    .and_then(|x| Some((doors.iter().find(|d| d.1 == x.0)?, x.1)));
                let (at, name) = maker.map(|x| x.0).or(mine).unwrap_or_else(|| &doors[r.of(doors.len())]);
                if chain > 0 && k >= 4 {
                    for _ in 0..r.of(4) {
                        let to = if given.is_empty() || r.of(3) == 0 { r.pick(&kit.things) } else { r.pick(&given) };
                        let (off, v) = (r.next() % 0x40 * 8, kit.arg(&mut r, &given));
                        m.cpu.poke(to.wrapping_add(off), &v.to_le_bytes());
                        story.push(format!("[{to:#x}+{off:#x}]={v:#x}"))
                    }
                }
                let irql = if maker.is_none() && r.of(5) == 0 { 2 } else { 0 };
                let mut data = vec![*at, irql];
                match maker {
                    Some((_, a)) => data.extend(kit.right(&mut r, a)),
                    None => data.extend((0..10).map(|_| kit.arg(&mut r, &given))),
                }
                data.resize(12, 0);
                let text = format!(
                    "{name}({}) at IRQL {irql}",
                    data[2..].iter().map(|a| format!("{a:#x}")).collect::<Vec<_>>().join(", ")
                );
                story.push(text.clone());
                *now.lock().unwrap() = (story.join("; "), Instant::now(), i);
                let before = NOW.load(Relaxed);
                MOST.store(before, Relaxed);
                let begin = Instant::now();
                let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let mut os = std::mem::replace(&mut m.sys.os, Os::Bare);
                    if let Os::Windows(w) = &mut os {
                        Arc::make_mut(w).add_job(&mut m, probe, "", &data)
                    }
                    m.sys.os = os;
                    let end = m.cpu.icount + 150_000;
                    m.run(end)
                }));
                runs += 1;
                let more = MOST.load(Relaxed).saturating_sub(before) >> 20;
                let took = begin.elapsed();
                let line = match &out {
                    Err(_) => Some(format!("PANIC {}", PANIC.lock().unwrap())),
                    Ok(_) if took.as_secs() >= 3 => Some(format!("SLOW {took:.1?}")),
                    Ok(_) if more > 400 => Some(format!("MEMORY {more} MB")),
                    _ => None,
                };
                if show {
                    println!(
                        "{text}: {:?}",
                        out.as_ref().ok().map(|s| format!("{s:?}").chars().take(160).collect::<String>())
                    )
                }
                if let Some(l) = line {
                    bad += 1;
                    println!("{l} | {} | number {i}, try {t}", story[story.len().saturating_sub(9)..].join("; "));
                    break;
                }
                if !matches!(out, Ok(Stop::Stuck(_) | Stop::Ticks(_) | Stop::Limit)) {
                    break;
                }
            }
        }
    }
    *now.lock().unwrap() = (String::new(), Instant::now(), 0);
    println!("{runs} runs, {} calls, {bad} bad, {:.0?}", CALLS.load(Relaxed), t0.elapsed())
}

static PANIC: Mutex<String> = Mutex::new(String::new());
