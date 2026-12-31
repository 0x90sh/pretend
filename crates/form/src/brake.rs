//! Stops a command from outside: its caller is gone, its time is over, or this process uses too much
//! memory. One thread watches all running commands.

use crate::say::count;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, Weak};
use std::time::{Duration, Instant};

pub fn lock<T: ?Sized>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

#[derive(Default)]
struct State {
    why: Option<(String, bool)>,
    help: String,
    end: Option<(Instant, String)>,
}

#[derive(Clone, Default)]
pub struct Brake {
    on: Arc<AtomicBool>,
    state: Arc<Mutex<State>>,
    held: Arc<AtomicU64>,
}

impl Brake {
    pub fn on(&self) -> bool {
        self.on.load(Ordering::Relaxed)
    }

    pub fn flag(&self) -> Arc<AtomicBool> {
        self.on.clone()
    }

    pub fn why(&self) -> String {
        lock(&self.state).why.as_ref().map_or("your request".into(), |w| w.0.clone())
    }

    /// What can be done about it, empty if there is nothing to say.
    pub fn help(&self) -> String {
        lock(&self.state).help.clone()
    }

    pub fn told(&self) -> String {
        let help = self.help();
        format!("stopped by {}{}{help}", self.why(), if help.is_empty() { "" } else { ". " })
    }

    pub fn check(&self) -> Result<(), String> {
        if self.on() {
            return Err(self.told());
        }
        Ok(())
    }

    /// The bytes that the snapshots of the session hold.
    pub fn held(&self) -> u64 {
        self.held.load(Ordering::Relaxed)
    }

    pub fn holds(&self, bytes: u64) {
        self.held.store(bytes, Ordering::Relaxed)
    }

    pub fn pull(&self, why: &str) {
        self.pull_for(&mut lock(&self.state), why, false)
    }

    fn pull_for(&self, s: &mut State, why: &str, time: bool) {
        // the end of a time limit takes its reason away, which must not undo a stop that came later
        if s.why.as_ref().is_none_or(|w| w.1 && !time) {
            s.why = Some((why.into(), time))
        }
        self.on.store(true, Ordering::SeqCst)
    }

    pub fn free(&self) {
        let mut s = lock(&self.state);
        *s = State::default();
        self.on.store(false, Ordering::SeqCst)
    }

    pub fn within(&self, time: Duration) -> Span {
        let end = Instant::now().checked_add(time).map(|e| (e, limit(time)));
        let mut s = lock(&self.state);
        Span { brake: self.clone(), old: std::mem::replace(&mut s.end, end) }
    }

    fn look(&self, now: Instant) {
        let mut s = lock(&self.state);
        if let Some((_, w)) = s.end.clone().filter(|e| e.0 <= now) {
            self.pull_for(&mut s, &w, true)
        }
    }
}

pub fn limit(t: Duration) -> String {
    let short = || format!("{:.2}", t.as_secs_f64()).trim_end_matches('0').trim_end_matches('.').to_string();
    format!("the time limit of {} s", if t < Duration::from_secs(10) { short() } else { count(t.as_secs()) })
}

pub struct Span {
    brake: Brake,
    old: Option<(Instant, String)>,
}

impl Drop for Span {
    fn drop(&mut self) {
        let mut s = lock(&self.brake.state);
        s.end = self.old.take();
        if s.why.as_ref().is_some_and(|w| w.1) {
            s.why = None;
            self.brake.on.store(false, Ordering::SeqCst)
        }
    }
}

pub struct Watched(u64);
struct Guard {
    running: Mutex<Vec<(u64, Brake)>>,
    wake: Condvar,
}

static GUARD: OnceLock<Guard> = OnceLock::new();

pub fn watch(b: &Brake) -> Watched {
    static N: AtomicU64 = AtomicU64::new(0);
    let g = GUARD.get_or_init(|| {
        std::thread::spawn(guard);
        Guard { running: Mutex::new(vec![]), wake: Condvar::new() }
    });
    let n = N.fetch_add(1, Ordering::Relaxed);
    lock(&g.running).push((n, b.clone()));
    g.wake.notify_one();
    Watched(n)
}

impl Drop for Watched {
    fn drop(&mut self) {
        if let Some(g) = GUARD.get() {
            lock(&g.running).retain(|r| r.0 != self.0)
        }
    }
}

/// Something that holds memory which it can also calculate again.
pub trait Holder: Send + Sync {
    /// Frees a part of it. Returns whether there was anything to free.
    fn give(&self) -> bool;

    /// What holds the most and how to free it.
    fn who(&self) -> Option<String>;
}

static HOLDERS: Mutex<Vec<Weak<dyn Holder>>> = Mutex::new(vec![]);
/// Counts how often memory was scarce. Running commands thin out their snapshots each time.
static SCARCE: AtomicU64 = AtomicU64::new(0);

pub fn add_holder(h: Weak<dyn Holder>) {
    let mut v = lock(&HOLDERS);
    v.retain(|h| h.strong_count() > 0);
    v.push(h)
}

pub fn scarce() -> u64 {
    SCARCE.load(Ordering::Relaxed)
}

#[derive(Clone, Copy, PartialEq, PartialOrd, Debug)]
enum Need {
    Nothing,
    /// Free what can be calculated again, nothing has to stop.
    Soon,
    /// The same, and running commands stop if it does not help.
    Now,
    Stop,
}

fn need(own: u64, most: u64, left: u64, least: u64) -> Need {
    match () {
        _ if left < least / 3 || own > most / 8 * 9 => Need::Stop,
        _ if left < least || own > most => Need::Now,
        _ if left < least * 3 => Need::Soon,
        _ => Need::Nothing,
    }
}

fn shortage(own: u64, most: u64) -> (String, String) {
    let who = lock(&HOLDERS).iter().filter_map(|h| h.upgrade()?.who()).next();
    let who = who.map_or(String::new(), |w| format!(". {w}"));
    if own > most {
        let why = format!("the memory limit of the engine process for all sessions, {} MB", count(most >> 20));
        return (why, format!("PRETEND_MEMORY=MB sets another limit{who}"));
    }
    let (left, all) = (count(system::left() >> 20), count(system::promised() >> 20));
    let mut help =
        format!("{left} of {all} MB are left for all programs, {} MB belong to this process", count(own >> 20));
    if own < system::promised() / 10 {
        help += ", other programs hold the rest"
    }
    ("low memory on the host".into(), help + &who)
}

const PATIENCE: Duration = Duration::from_secs(1);
const OFTEN: Duration = Duration::from_millis(250);

fn guard() {
    let g = GUARD.wait();
    let (mut since, mut last) = (None, None::<Instant>);
    loop {
        let idle = {
            let mut v = lock(&g.running);
            if v.is_empty() {
                v = g.wake.wait_timeout(v, Duration::from_secs(5)).unwrap_or_else(|p| p.into_inner()).0
            }
            let now = Instant::now();
            v.iter().for_each(|(_, b)| b.look(now));
            v.is_empty()
        };
        let (own, most) = (memory(), most());
        let need = need(own, most, system::left(), least());
        if need < Need::Now {
            since = None
        }
        if need > Need::Nothing && last.is_none_or(|l| l.elapsed() > OFTEN) {
            last = Some(Instant::now());
            SCARCE.fetch_add(1, Ordering::Relaxed);
            let all: Vec<_> = lock(&HOLDERS).iter().filter_map(|h| h.upgrade()).collect();
            if all.iter().any(|h| h.give()) {
                give_back()
            }
        }
        if need >= Need::Now && !idle {
            let since = *since.get_or_insert_with(Instant::now);
            if need == Need::Stop || since.elapsed() > PATIENCE {
                let (why, help) = shortage(own, most);
                for (_, b) in lock(&g.running).iter() {
                    lock(&b.state).help = help.clone();
                    b.pull(&why)
                }
            }
        }
        std::thread::sleep(Duration::from_millis(50))
    }
}

/// The memory limit in bytes: three quarters of what the computer or container has, at most 16 GB.
/// `PRETEND_MEMORY` sets another one, in MB.
pub fn most() -> u64 {
    static MOST: OnceLock<u64> = OnceLock::new();
    *MOST.get_or_init(|| {
        let own = std::env::var("PRETEND_MEMORY").ok().and_then(|m| m.trim().parse::<u64>().ok());
        own.map_or((system::all() / 4 * 3).min(16 << 30), |m| m.saturating_mul(1 << 20)).max(256 << 20)
    })
}

/// The memory that stays free on the whole computer. A failed allocation would end this process and
/// all its sessions.
fn least() -> u64 {
    static LEAST: OnceLock<u64> = OnceLock::new();
    *LEAST.get_or_init(|| (system::all() / 32).min(512 << 20))
}

pub fn memory() -> u64 {
    system::used()
}

/// The bytes that this process may still use.
pub fn spare() -> u64 {
    most().saturating_sub(memory()).min(system::left().saturating_sub(least()))
}

/// Whether the computer comes close to the point where commands are stopped.
pub fn tight() -> bool {
    system::left() < 3 * least()
}

pub fn give_back() {
    system::give_back()
}

#[cfg(target_os = "linux")]
mod system {
    pub fn used() -> u64 {
        let s = std::fs::read_to_string("/proc/self/statm").unwrap_or_default();
        s.split(' ').nth(1).and_then(|n| n.parse::<u64>().ok()).unwrap_or(0) * 4096
    }

    pub fn all() -> u64 {
        let s = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
        let kb = s.lines().next().and_then(|l| l.split_whitespace().nth(1)).and_then(|n| n.parse::<u64>().ok());
        let own = ["/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"]
            .iter()
            .find_map(|f| std::fs::read_to_string(f).ok()?.trim().parse::<u64>().ok());
        kb.map_or(8 << 30, |k| k * 1024).min(own.unwrap_or(u64::MAX))
    }

    pub fn promised() -> u64 {
        all()
    }

    pub fn left() -> u64 {
        let s = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
        let kb =
            s.lines().find_map(|l| l.strip_prefix("MemAvailable:")?.split_whitespace().next()?.parse::<u64>().ok());
        kb.map_or(u64::MAX, |k| k * 1024)
    }

    pub fn give_back() {
        #[cfg(target_env = "gnu")]
        {
            extern "C" {
                fn malloc_trim(keep: usize) -> i32;
            }
            unsafe { malloc_trim(0) };
        }
    }
}

#[cfg(windows)]
mod system {
    #[repr(C)]
    #[derive(Default)]
    struct Counters {
        size: u32,
        faults: u32,
        peak: usize,
        now: usize,
        pools: [usize; 4],
        promised: usize,
        most_promised: usize,
    }

    #[repr(C)]
    #[derive(Default)]
    struct Status {
        size: u32,
        load: u32,
        all: u64,
        free: u64,
        promised: u64,
        left: u64,
        rest: [u64; 3],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> isize;
        fn K32GetProcessMemoryInfo(p: isize, c: *mut Counters, size: u32) -> i32;
        fn GlobalMemoryStatusEx(s: *mut Status) -> i32;
        fn GetProcessHeap() -> isize;
        fn HeapCompact(heap: isize, flags: u32) -> usize;
    }

    pub fn used() -> u64 {
        let mut c = Counters { size: size_of::<Counters>() as u32, ..Default::default() };
        unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut c, size_of::<Counters>() as u32) };
        // Windows charges memory before it is touched, and refuses once the commit limit is reached
        c.now.max(c.promised) as u64
    }

    fn status() -> Option<Status> {
        let mut s = Status { size: size_of::<Status>() as u32, ..Default::default() };
        (unsafe { GlobalMemoryStatusEx(&mut s) } != 0).then_some(s)
    }

    pub fn all() -> u64 {
        status().map_or(8 << 30, |s| s.all)
    }

    pub fn left() -> u64 {
        status().map_or(u64::MAX, |s| s.left)
    }

    /// Memory and page file, which is what Windows can promise to all programs together.
    pub fn promised() -> u64 {
        status().map_or(8 << 30, |s| s.promised)
    }

    pub fn give_back() {
        // free blocks inside the heap stay charged to this process until it is compacted
        unsafe { HeapCompact(GetProcessHeap(), 0) };
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod system {
    pub fn used() -> u64 {
        0
    }

    pub fn all() -> u64 {
        8 << 30
    }

    pub fn left() -> u64 {
        u64::MAX
    }

    pub fn promised() -> u64 {
        all()
    }

    pub fn give_back() {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_ends_only_its_own_part() {
        let b = Brake::default();
        let _w = watch(&b);
        let wait = |b: &Brake| {
            let t = Instant::now();
            while !b.on() && t.elapsed() < Duration::from_secs(5) {
                std::thread::sleep(Duration::from_millis(5))
            }
        };
        let s = b.within(Duration::from_millis(1));
        wait(&b);
        assert_eq!(b.check(), Err("stopped by the time limit of 0 s".into()));
        drop(s);
        assert!(b.check().is_ok());
        let s = b.within(Duration::from_secs(1000));
        b.pull("your request");
        drop(s);
        assert!(b.on());
        b.free();
        assert!(!b.on());
    }

    #[test]
    fn a_stop_outlives_a_time_limit_that_struck_before() {
        let b = Brake::default();
        let s = b.within(Duration::ZERO);
        b.look(Instant::now());
        b.pull("your request");
        b.pull("the end of the session");
        drop(s);
        assert_eq!(b.check(), Err("stopped by your request".into()))
    }

    #[test]
    fn scarce_memory_stops_commands_last() {
        let mb = |own: u64, left: u64| need(own << 20, 16000 << 20, left << 20, 512 << 20);
        assert_eq!(mb(100, 20_000), Need::Nothing);
        assert_eq!(mb(100, 1500), Need::Soon);
        assert_eq!(mb(100, 500), Need::Now);
        assert_eq!(mb(100, 100), Need::Stop);
        assert_eq!(mb(16_100, 20_000), Need::Now);
        assert_eq!(mb(19_000, 20_000), Need::Stop);
        let (why, help) = shortage(100 << 20, 16000 << 20);
        assert!(why == "low memory on the host" && help.contains("100 MB belong to this process, other"), "{help}");
        let b = Brake::default();
        b.pull(&why);
        lock(&b.state).help = help.clone();
        assert_eq!(b.check(), Err(format!("stopped by {why}. {help}")));
        b.free();
        assert!(b.check().is_ok() && b.help().is_empty())
    }

    #[test]
    fn memory_is_known() {
        assert!(memory() > 0 && most() >= 256 << 20 && system::left() > least());
        let (before, big) = (memory(), std::hint::black_box(Vec::<u8>::with_capacity(1 << 30)));
        assert!(!cfg!(windows) || memory() >= before + (1 << 29), "{before} {}", big.capacity());
        assert_eq!(limit(Duration::from_secs(60)), "the time limit of 60 s");
        assert_eq!(limit(Duration::from_millis(500)), "the time limit of 0.5 s");
    }
}
