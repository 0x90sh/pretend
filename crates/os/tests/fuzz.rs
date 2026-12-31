//! Every system call of the Linux layer with random and hostile arguments: no panic, no endless
//! loop, bounded memory, and deterministic runs. `PRETEND_FUZZ` sets the number of rounds,
//! `PRETEND_SEED` the first seed, and `PRETEND_CALLS` selects calls by name.

use pretend_core::mem::Back;
use pretend_os::linux::{load, root};
use pretend_os::machine::{Machine, Stop};
use pretend_os::vfs::Node;
use pretend_os::world::World;
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Mutex;
use std::time::{Duration, Instant};

struct Counted;
static USED: AtomicU64 = AtomicU64::new(0);
static MOST: AtomicU64 = AtomicU64::new(0);
unsafe impl GlobalAlloc for Counted {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let now = USED.fetch_add(l.size() as u64, Relaxed) + l.size() as u64;
        MOST.fetch_max(now, Relaxed);
        System.alloc(l)
    }

    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        let now = USED.fetch_add(l.size() as u64, Relaxed) + l.size() as u64;
        MOST.fetch_max(now, Relaxed);
        System.alloc_zeroed(l)
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        USED.fetch_sub(l.size() as u64, Relaxed);
        System.dealloc(p, l)
    }
}

#[global_allocator]
static COUNTED: Counted = Counted;

const ROOM: u64 = 3 << 30;
const SLOW: Duration = Duration::from_secs(30);

const CODE: u64 = 0x40_0000;
const DATA: u64 = 0x1000_0000;
const DATA_LEN: u64 = 0x1_0000;
const READ_ONLY: u64 = 0x1002_0000;

const TABLE: &str = include_str!("../src/linux/table.txt");
const PATHS: &[&str] = &[
    "/tmp/a",
    "/tmp/b",
    "/tmp/d",
    "/tmp/d/e",
    "/tmp/link",
    "/tmp/loop",
    "/tmp/fifo",
    "/tmp/sock",
    "/",
    ".",
    "..",
    "",
    "a",
    "/bin/x",
    "/etc/passwd",
    "/dev/null",
    "/dev/zero",
    "/dev/urandom",
    "/dev/full",
    "/dev/tty",
    "/dev/shm/x",
    "/proc/self/maps",
    "/proc/self/mem",
    "/proc/self/exe",
    "/proc/self/fd/0",
    "/proc/self/status",
    "/proc/self/comm",
    "/proc/1/stat",
    "/proc/self/task",
    "/proc/self/ns/net",
    "/proc/sys/kernel/pid_max",
    "/proc/net/tcp",
    "/proc",
    "/sys/devices/system/cpu/online",
    "/sys",
    "user.x",
    "security.selinux",
    "ext4",
    "SHA256",
    "x/../../../y",
    "//tmp//a/",
    "/dev/ptmx",
    "/dev/pts/0",
    "/dev/pts/1",
    "/dev/pts",
];

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 8) % n
    }

    fn of<T: Copy>(&mut self, v: &[T]) -> T {
        v[self.below(v.len() as u64) as usize]
    }
}

fn program() -> Vec<u8> {
    let mut f = vec![0u8; 4096];
    f[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    let mut put = |at: usize, v: u64, n: usize| f[at..at + n].copy_from_slice(&v.to_le_bytes()[..n]);
    put(16, 2, 2);
    put(18, 62, 2);
    put(20, 1, 4);
    put(24, CODE + 0x200, 8);
    put(32, 64, 8);
    put(52, 64, 2);
    put(54, 56, 2);
    put(56, 1, 2);
    put(64, 1, 4);
    put(68, 7, 4);
    put(80, CODE, 8);
    put(88, CODE, 8);
    put(96, 4096, 8);
    put(104, 4096, 8);
    put(112, 4096, 8);
    f[0x200..0x204].copy_from_slice(&[0x0f, 0x05, 0xeb, 0xfe]);
    f[0x210..0x214].copy_from_slice(&[0xcd, 0x80, 0xeb, 0xfe]);
    f
}

fn start() -> Machine {
    let mut w = World::new(false);
    root::basics(&mut w.files);
    root::person(&mut w);
    w.files.put("/bin/x", Node::file(program(), 0o755)).unwrap();
    w.files.put("/bin/script", Node::file(b"#!/bin/x a b\n".to_vec(), 0o755)).unwrap();
    let tmp = w.files.find("/tmp").unwrap_or_else(|| w.files.put("/tmp", Node::dir(0o1777)).unwrap());
    for (name, n) in [
        ("a", Node::file((0..9000u32).map(|i| i as u8).collect(), 0o666)),
        ("d", Node::dir(0o777)),
        ("link", Node::new(pretend_os::vfs::Kind::Link(b"a".as_slice().into()), 0o777)),
        ("loop", Node::new(pretend_os::vfs::Kind::Link(b"loop".as_slice().into()), 0o777)),
    ] {
        let id = w.files.add(tmp, name.as_bytes(), n).unwrap();
        let n = w.files.get_mut(id).unwrap();
        (n.uid, n.gid) = (1000, 1000)
    }
    let st = load::Start {
        path: "/bin/x".into(),
        args: vec![b"x".to_vec()],
        env: vec![b"A=b".to_vec()],
        cwd: "/tmp".into(),
    };
    let mut m = load::open(w, &st, 1).unwrap();
    m.cpu.map(DATA, DATA_LEN, 3, Back::Zero, 0, 0, DATA);
    m.cpu.map(READ_ONLY, 0x1000, 1, Back::Zero, 0, 0, READ_ONLY);
    objects(&mut m);
    m
}

struct Row {
    name: &'static str,
    nr: [Option<u32>; 2],
    args: Vec<(&'static str, &'static str)>,
}

fn rows() -> Vec<Row> {
    let row = |l: &'static str| {
        let mut p = l.split_whitespace();
        let nr = [p.next()?.parse().ok(), p.next()?.parse().ok()];
        Some(Row { name: p.next()?, nr, args: p.map(|a| a.split_once(':').unwrap_or((a, a))).collect() })
    };
    TABLE.lines().filter(|l| !l.starts_with('#')).filter_map(row).collect()
}

fn hostile(r: &mut Rng) -> u64 {
    match r.below(12) {
        0 => 0,
        1 => u64::MAX,
        2 => r.below(16),
        3 => 1 << r.below(64),
        4 => (1u64 << r.below(64)).wrapping_sub(1),
        5 => (1u64 << r.below(64)).wrapping_neg(),
        6 => r.next(),
        7 => r.next() as u32 as u64,
        8 => i64::MAX as u64 - r.below(3),
        9 => 0x7fff_ffff - r.below(2) + r.below(3),
        10 => r.of(&[4095, 4096, 4097, 0x7fff_ffff_f000, 0x8000_0000_0000, 0xffff_ffff_ff60_0000]),
        _ => r.below(70_000),
    }
}

fn pointer(r: &mut Rng) -> u64 {
    match r.below(16) {
        0 => 0,
        1 => 8,
        2 => DATA + DATA_LEN - 1 - r.below(40),
        3 => READ_ONLY + r.below(4090),
        4 => CODE + r.below(0x300),
        5 => r.next(),
        6 => DATA + r.below(DATA_LEN),
        _ => DATA + r.below(0x400) * 16,
    }
}

const PATH_AT: u64 = DATA;
const ZERO_AT: u64 = DATA + 0x1000;
const SMALL_AT: u64 = DATA + 0x1400;
const VEC_AT: u64 = DATA + 0x1800;
const ADDR_AT: u64 = DATA + 0x1c00;
const FREE_AT: u64 = DATA + 0x2000;

fn plausible(r: &mut Rng, name: &str, kind: &str) -> u64 {
    let slot = |r: &mut Rng, at: u64| at + r.below(16) * 64;
    match (name, kind) {
        (_, "fd") => r.below(OBJECTS),
        (_, "at") => r.of(&[-100i64 as u64, 4]),
        (_, "s") => PATH_AT + r.below(PATHS.len() as u64) * 64,
        (_, "o") => r.of(&[0o600, 0o644, 0o755, 0o700]),
        ("cmd", "x") => match r.below(4) {
            0 => r.of(&[
                0x4004_5431,
                0x8004_5430,
                0x8004_5432,
                0x8004_5438,
                0x802c_542a,
                0x402c_542b,
                0x402c_542d,
                0x4004_5436,
            ]),
            1 => r.of(&[0x5410, 0x540e, 0x5420, 0x5414]),
            _ => 0x5400 + r.below(0x60),
        },
        (_, "sig") => r.of(&[0, 10, 12, 17, 18, 28, 34]),
        (_, "clock") => r.below(12),
        (_, "whence") => r.below(5),
        (_, "prot") => r.below(8),
        (_, "map") => r.of(&[0x22, 0x21, 0x32, 0x02, 0x01, 0x100022]),
        (_, "open") => r.of(&[0, 1, 2, 0x42, 0x241, 0x442, 0x10000, 0x80000, 0x800, 0x200000]),
        (_, "family") => r.of(&[1, 2, 10, 16]),
        (_, "sock") => r.of(&[1, 2, 5, 0x801]),
        (_, "futex") => r.of(&[0, 1, 3, 4, 5, 6, 7, 9, 10, 128, 129]),
        ("pid" | "tid" | "who", _) => r.of(&[0, 0, 4242, 4243, 1]),
        ("n" | "len" | "size" | "max", "u" | "x" | "d") => r.of(&[0, 1, 4, 8, 8, 16, 24, 56, 64, 144, 512, 4096, 8192]),
        ("timeout" | "time" | "left", "p") => r.of(&[0, ZERO_AT, ZERO_AT, SMALL_AT]),
        ("vec" | "iov" | "msg" | "msgs" | "argv" | "env" | "list", "p") => {
            r.of(&[0, VEC_AT, VEC_AT + 64, VEC_AT + 128, ZERO_AT])
        }
        ("addr", "p") => slot(r, ADDR_AT),
        ("at", "p") => r.of(&[0, FREE_AT, FREE_AT + 0x1000, FREE_AT + 0x3000, SMALL_AT, MAPPED, MAPPED + 0x2000]),
        ("flags", _) => match r.below(3) {
            0 => 1 << r.below(20),
            1 => r.below(16),
            _ => 0,
        },
        (_, "p") => match r.below(8) {
            0 => 0,
            1 => slot(r, SMALL_AT),
            2 => slot(r, ZERO_AT),
            3 => slot(r, VEC_AT),
            4 => slot(r, ADDR_AT),
            _ => slot(r, FREE_AT),
        },
        (_, k) if k.starts_with("b:") => slot(r, FREE_AT),
        _ => match r.below(4) {
            0 => 1 << r.below(16),
            1 => 0,
            _ => r.below(40),
        },
    }
}

fn argument(r: &mut Rng, name: &str, kind: &str, wild: u64) -> u64 {
    match r.below(100) {
        n if n >= wild => plausible(r, name, kind),
        n if n % 2 == 0 => pointer(r),
        _ => hostile(r),
    }
}

fn fill(m: &mut Machine, r: &mut Rng) {
    let mut put = |at: u64, b: &[u8]| {
        let _ = m.cpu.write(at, b);
    };
    for (i, p) in PATHS.iter().enumerate() {
        put(PATH_AT + i as u64 * 64, &[p.as_bytes(), b"\0"].concat())
    }
    put(ZERO_AT, &[0; 1024]);
    let small: Vec<u8> = (0..256).flat_map(|_| (r.below(2) as u32 * r.below(40) as u32).to_le_bytes()).collect();
    put(SMALL_AT, &small);
    for i in 0..64 {
        let at = if r.below(9) == 0 { pointer(r) } else { FREE_AT + r.below(64) * 64 };
        let n = if r.below(9) == 0 { hostile(r) } else { r.below(300) };
        put(VEC_AT + i * 16, &[at.to_le_bytes(), n.to_le_bytes()].concat())
    }
    for i in 0..16 {
        let mut b = vec![];
        match r.below(4) {
            0 | 1 => {
                b.extend_from_slice(&[2, 0]);
                b.extend_from_slice(&(r.below(4) as u16 + 2000).to_be_bytes());
                b.extend_from_slice(&r.of(&[[127, 0, 0, 1], [127, 0, 0, 1], [0; 4], [8; 4], [192, 168, 1, 1]]))
            }
            2 => b.extend_from_slice(b"\x01\0/tmp/sock"),
            _ => {
                b.extend_from_slice(&[10, 0, 7, 209]);
                b.extend_from_slice(&[0; 19]);
                b.push(1)
            }
        }
        b.resize(64, 0);
        put(ADDR_AT + i * 64, &b)
    }
    let any: Vec<u8> =
        (0..64).flat_map(|_| if r.below(3) == 0 { hostile(r) } else { r.below(4) }.to_le_bytes()).collect();
    put(FREE_AT + r.below(8) * 512, &any)
}

fn call(m: &mut Machine, nr: u64, a: &[u64]) -> i64 {
    m.cpu.regs.r[0] = nr;
    for (i, reg) in [7, 6, 2, 10, 8, 9].into_iter().enumerate() {
        m.cpu.regs.r[reg] = a.get(i).copied().unwrap_or(0)
    }
    m.cpu.regs.pc = CODE + 0x200;
    let s = m.run(m.cpu.icount + 300);
    assert!(matches!(s, Stop::Limit), "{nr}: {s:?}");
    m.cpu.regs.r[0] as i64
}

const OBJECTS: u64 = 24;
const MAPPED: u64 = 0x2000_0000;
fn objects(m: &mut Machine) {
    fill(m, &mut Rng(5));
    let path = |p: &str| PATH_AT + PATHS.iter().position(|x| *x == p).unwrap() as u64 * 64;
    let address = ADDR_AT + 0x400 - 64;
    m.cpu.write(address, &[2, 0, 7, 208, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]).unwrap();
    let calls: [(u64, Vec<u64>); 22] = [
        (2, vec![path("/tmp/a"), 2]),
        (2, vec![path("/tmp/d"), 0x10000]),
        (22, vec![FREE_AT]),
        (53, vec![1, 1, 0, FREE_AT]),
        (41, vec![2, 1, 0]),
        (49, vec![9, address, 16]),
        (50, vec![9, 5]),
        (41, vec![2, 2, 0]),
        (41, vec![10, 1, 0]),
        (291, vec![0]),
        (284, vec![3]),
        (283, vec![1, 0]),
        (289, vec![u64::MAX, ZERO_AT, 8, 0]),
        (294, vec![0]),
        (319, vec![path("a"), 2]),
        (2, vec![path("/proc/self/maps"), 0]),
        (41, vec![16, 3, 0]),
        (2, vec![path("/dev/ptmx"), 2]),
        (16, vec![20, 0x4004_5431, ZERO_AT]),
        (2, vec![path("/dev/pts/0"), 2]),
        (240, vec![path("a"), 0x42, 0o600, 0]),
        (9, vec![MAPPED, 0x4000, 3, 0x32, u64::MAX, 0]),
    ];
    for (nr, a) in calls {
        let v = call(m, nr, &a);
        assert!(v >= 0, "call {nr} answers {v}")
    }
}

static NOW: Mutex<(String, Option<Instant>)> = Mutex::new((String::new(), None));

fn round(rows: &[Row], base: &mut Machine, seed: u64, cut: bool, done: &mut BTreeSet<&'static str>) -> (u64, String) {
    let mut r = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let mut m = Machine::from_snap(&base.snap());
    let mut told = String::new();
    for step in 0..60 {
        if step % 12 == 0 {
            fill(&mut m, &mut r)
        }
        let mut row = &rows[r.below(rows.len() as u64) as usize];
        while matches!(
            row.name,
            "exit" | "exit_group" | "sigreturn" | "rt_sigreturn" | "pause" | "sigsuspend" | "rt_sigsuspend"
        ) && r.below(40) != 0
        {
            row = &rows[r.below(rows.len() as u64) as usize]
        }
        let wild = r.of(&[0, 0, 10, 25, 70]);
        let old = r.below(3) == 0;
        let nr = match row.nr[old as usize].or(row.nr[!old as usize]) {
            Some(n) if r.below(200) != 0 => n,
            _ => r.next() as u32,
        };
        let old = if row.nr[old as usize].is_some() { old } else { !old };
        let kinds = (0..6).map(|i| row.args.get(i).copied().unwrap_or(("", "x")));
        let a: Vec<u64> = kinds.map(|(name, kind)| argument(&mut r, name, kind, wild)).collect();
        let text = format!("round {seed} step {step}: {}{}({a:#x?})", row.name, if old { " (32 bit)" } else { "" })
            .replace('\n', "");
        *NOW.lock().unwrap() = (text.clone(), Some(Instant::now()));
        let g = &mut m.cpu.regs;
        g.r[0] = nr as u64;
        // rdi rsi rdx r10 r8 r9, and ebx ecx edx esi edi ebp
        let order = if old { [3, 1, 2, 6, 7, 5] } else { [7, 6, 2, 10, 8, 9] };
        order.iter().zip(&a).for_each(|(i, v)| g.r[*i] = *v);
        g.pc = CODE + if old { 0x210 } else { 0x200 };
        let before = USED.load(Relaxed);
        MOST.store(before, Relaxed);
        let stop = m.run(m.cpu.icount + 300);
        let more = MOST.load(Relaxed).saturating_sub(before);
        assert!(more < ROOM, "{text} took {} MB", more >> 20);
        told.push_str(&format!("{} {:x} {stop:?}\n", m.cpu.icount, m.cpu.regs.r[0]));
        if matches!(stop, Stop::Limit) && !(-4095..0).contains(&(m.cpu.regs.r[0] as i32)) {
            done.insert(row.name);
        }
        match stop {
            Stop::Ended | Stop::Stuck(_) | Stop::Ticks(_) => break,
            _ => {}
        }
        if cut && r.below(3) == 0 {
            let s = m.snap();
            m = Machine::from_snap(&s)
        } else if !cut {
            r.below(3);
        }
    }
    NOW.lock().unwrap().1 = None;
    for e in m.sys.log.iter() {
        told.push_str(&format!("{e:?}\n"))
    }
    (m.cpu.icount, told)
}

#[test]
fn hostile_calls_are_survived() {
    let env = |n: &str, d: u64| std::env::var(n).ok().and_then(|v| v.parse().ok()).unwrap_or(d);
    let (first, n) = (env("PRETEND_SEED", 1), env("PRETEND_FUZZ", 3000));
    std::thread::spawn(|| loop {
        std::thread::sleep(Duration::from_millis(500));
        let now = NOW.lock().unwrap_or_else(|e| e.into_inner());
        if now.1.is_some_and(|t| t.elapsed() > SLOW) {
            eprintln!("hangs in {}", now.0);
            std::process::abort()
        }
    });
    let mut rows = rows();
    let only = std::env::var("PRETEND_CALLS").unwrap_or_default();
    rows.retain(|r| only.is_empty() || only.split(',').any(|n| n == r.name));
    let mut base = start();
    let (mut bad, mut done) = (vec![], BTreeSet::new());
    for seed in first..first + n {
        let mut run = |cut| {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| round(&rows, &mut base, seed, cut, &mut done)))
        };
        match (run(false), run(true)) {
            (Ok(a), Ok(b)) if a == b => {}
            (Ok(a), Ok(b)) => {
                let d = a.1.lines().zip(b.1.lines()).find(|(x, y)| x != y);
                bad.push(format!("round {seed} differs when it is saved and loaded: {d:?}"))
            }
            _ => bad.push(format!("panic in {}", NOW.lock().unwrap_or_else(|e| e.into_inner()).0)),
        }
        if bad.len() > 20 {
            break;
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
    // a run in which every call fails at its first check would prove nothing
    assert!(n < 3000 || !only.is_empty() || done.len() > 250, "only {} calls ever worked", done.len())
}
