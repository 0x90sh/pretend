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
struct Running {
    n: u64,
    brake: Brake,
    /// When it began, if it is only a part of a command that can fail without the others.
    part: Option<Instant>,
}

struct Guard {
    running: Mutex<Vec<Running>>,
    wake: Condvar,
}

static GUARD: OnceLock<Guard> = OnceLock::new();

pub fn watch(b: &Brake) -> Watched {
    add(b, None)
}

/// The same for a part of a command. If memory is short, the part that began first stops before the command does:
/// nothing tells how much each of them holds, but one that grows without an end outlasts the others.
pub fn watch_part(b: &Brake) -> Watched {
    add(b, Some(Instant::now()))
}

fn add(b: &Brake, part: Option<Instant>) -> Watched {
    static N: AtomicU64 = AtomicU64::new(0);
    let g = GUARD.get_or_init(|| {
        std::thread::spawn(guard);
        Guard { running: Mutex::new(vec![]), wake: Condvar::new() }
    });
    let n = N.fetch_add(1, Ordering::Relaxed);
    lock(&g.running).push(Running { n, brake: b.clone(), part });
    g.wake.notify_one();
    Watched(n)
}

impl Drop for Watched {
    fn drop(&mut self) {
        if let Some(g) = GUARD.get() {
            lock(&g.running).retain(|r| r.n != self.0)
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

/// What is left once commands have stopped, if memory is used up as fast as since the last look.
fn left_soon(left: u64, last: Option<(Instant, u64)>, now: Instant) -> u64 {
    let Some((then, was)) = last else { return left };
    let time = now.saturating_duration_since(then).max(Duration::from_millis(1));
    let lost = was.saturating_sub(left) as u128 * REACTION.as_micros() / time.as_micros();
    left.saturating_sub(lost.min(u64::MAX as u128) as u64)
}

/// What has to stop while memory is short.
#[derive(PartialEq, Debug)]
enum Stops {
    Nothing,
    /// Nothing more for now: a part has ended, and its memory can be given back.
    Ended,
    Part(u64),
    All,
}

#[derive(Default, PartialEq, Debug)]
struct Shortage {
    began: Option<Instant>,
    /// When something was done about it.
    since: Option<Instant>,
    /// A part was told to stop and has not ended yet.
    ending: bool,
}

impl Shortage {
    fn stops(&mut self, need: Need, now: Instant, running: &[Running]) -> Stops {
        if need < Need::Now || running.is_empty() {
            *self = Shortage::default();
            return Stops::Nothing;
        }
        let began = *self.began.get_or_insert(now);
        let ending = running.iter().any(|r| r.part.is_some() && r.brake.on());
        if std::mem::replace(&mut self.ending, ending) && !ending && need < Need::Stop {
            self.since = Some(now);
            return Stops::Ended;
        }
        let since = *self.since.get_or_insert(now);
        if need == Need::Stop {
            return Stops::All;
        }
        if now.saturating_duration_since(since) <= if ending { ENDING } else { PATIENCE } {
            return Stops::Nothing;
        }
        // one that began later is not the reason
        let first = running.iter().find(|r| r.part.is_some_and(|p| p <= began) && !r.brake.on());
        let Some(r) = first else { return Stops::All };
        (self.since, self.ending) = (Some(now), true);
        Stops::Part(r.n)
    }
}

fn shortage(own: u64, most: u64) -> (String, String) {
    let who = lock(&HOLDERS).iter().filter_map(|h| h.upgrade()?.who()).next();
    let who = who.map_or(String::new(), |w| format!(". {w}"));
    if own > most {
        let why = format!("the memory limit of the engine process for all sessions, {} MB", count(most >> 20));
        return (why, more(most) + &who);
    }
    let (left, all) = (count(system::left() >> 20), count(system::promised() >> 20));
    let mut help =
        format!("{left} of {all} MB are left for all programs, {} MB belong to this process", count(own >> 20));
    if own < system::promised() / 10 {
        help += ", other programs hold the rest"
    }
    let place = if system::is_group_short() { "in the container" } else { "on the host" };
    (format!("low memory {place}"), help + &who)
}

const PATIENCE: Duration = Duration::from_secs(1);
/// How long a part may take to end and give its memory back.
const ENDING: Duration = Duration::from_secs(5);
/// How long it takes until the guard looks again and commands notice that they have to stop.
const REACTION: Duration = Duration::from_millis(150);
const OFTEN: Duration = Duration::from_millis(250);

fn guard() {
    let g = GUARD.wait();
    let (mut short, mut freed, mut last) = (Shortage::default(), None::<Instant>, None);
    loop {
        let idle = {
            let mut v = lock(&g.running);
            if v.is_empty() {
                v = g.wake.wait_timeout(v, Duration::from_secs(5)).unwrap_or_else(|p| p.into_inner()).0;
                last = None
            }
            let now = Instant::now();
            v.iter().for_each(|r| r.brake.look(now));
            v.is_empty()
        };
        let (own, most, left, now) = (memory(), most(), system::left(), Instant::now());
        let need = need(own, most, left_soon(left, last, now), least());
        last = (!idle).then_some((now, left));
        let stops = short.stops(need, now, &lock(&g.running));
        // before anything is freed, which takes time
        match stops {
            Stops::Nothing => {}
            Stops::Ended => give_back(),
            Stops::Part(_) | Stops::All => {
                let (why, help) = shortage(own, most);
                for r in lock(&g.running).iter().filter(|r| stops == Stops::All || stops == Stops::Part(r.n)) {
                    lock(&r.brake.state).help = help.clone();
                    r.brake.pull(&why)
                }
            }
        }
        if need > Need::Nothing && freed.is_none_or(|l| l.elapsed() > OFTEN) {
            freed = Some(Instant::now());
            SCARCE.fetch_add(1, Ordering::Relaxed);
            let all: Vec<_> = lock(&HOLDERS).iter().filter_map(|h| h.upgrade()).collect();
            if all.iter().any(|h| h.give()) {
                give_back()
            }
        }
        std::thread::sleep(Duration::from_millis(50))
    }
}

/// The memory limit in bytes: three quarters of what the computer or container has, at most 16 GB.
/// `PRETEND_MEMORY` sets another one, in MB.
pub fn most() -> u64 {
    static MOST: OnceLock<u64> = OnceLock::new();
    *MOST.get_or_init(|| allowed(asked(), system::all(), system::group()))
}

/// The limit that the user asked for, in MB.
pub fn asked() -> Option<u64> {
    std::env::var("PRETEND_MEMORY").ok().and_then(|m| m.trim().parse::<u64>().ok())
}

/// The system ends a process in a container that is full, and the largest one is the engine with all its sessions.
/// A quarter stays for the solver and Python, which count there as well.
fn allowed(asked: Option<u64>, all: u64, group: Option<u64>) -> u64 {
    let usual = (all / 4 * 3).min(16 << 30);
    let most = asked.map_or(usual, |m| m.saturating_mul(1 << 20)).max(256 << 20);
    group.map_or(most, |g| most.min(g / 4 * 3))
}

/// Says that `PRETEND_MEMORY` is more than the container allows, if it is.
pub fn lowered() -> Option<String> {
    let (asked, all, most) = (asked()?, system::group()? >> 20, most() >> 20);
    let text = "is too much for a container of";
    (asked > most).then(|| format!("PRETEND_MEMORY={asked} {text} {} MB, the limit is {} MB", count(all), count(most)))
}

/// How to get more memory for the engine.
fn more(most: u64) -> String {
    match system::group() {
        Some(g) if most >= g / 4 * 3 => {
            lowered().unwrap_or_else(|| format!("a container of {} MB allows no more", count(g >> 20)))
        }
        _ => "PRETEND_MEMORY=MB sets another limit".into(),
    }
}

/// The memory that stays free on the whole computer, and in the container. A failed allocation would end this
/// process and all its sessions.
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

/// The memory of a group of processes on Linux, such as a container.
#[cfg(any(target_os = "linux", test))]
mod group {
    #[derive(PartialEq, Debug)]
    pub struct Group {
        pub most: u64,
        pub used: u64,
    }

    /// The limit, the use and the kinds of memory in version 2 and 1, and how version 1 names those of all processes.
    const FILES: [([&str; 3], &str); 2] = [
        (["memory.max", "memory.current", "memory.stat"], ""),
        (["memory/memory.limit_in_bytes", "memory/memory.usage_in_bytes", "memory/memory.stat"], "total_"),
    ];

    /// Nothing without a limit below `all`, the memory of the computer.
    pub fn read(all: u64, file: impl Fn(&str) -> Option<String>) -> Option<Group> {
        FILES.iter().find_map(|([most, used, kinds], name)| {
            let number = |f: &str| file(f)?.trim().parse::<u64>().ok();
            let most = number(most).filter(|m| *m < all)?;
            let kinds = file(kinds).unwrap_or_default();
            // the system drops these files itself before it runs out of memory
            let files = |l: &str| {
                let (k, n) = l.strip_prefix(name)?.split_once(' ')?;
                matches!(k, "inactive_file" | "active_file").then(|| n.trim().parse::<u64>().ok())?
            };
            let files = kinds.lines().filter_map(files).fold(0, u64::saturating_add);
            Some(Group { most, used: number(used).unwrap_or(0).saturating_sub(files) })
        })
    }
}

#[cfg(target_os = "linux")]
mod system {
    use super::group::{self, Group};
    use std::fs::read_to_string;

    pub fn used() -> u64 {
        let s = read_to_string("/proc/self/statm").unwrap_or_default();
        s.split(' ').nth(1).and_then(|n| n.parse::<u64>().ok()).unwrap_or(0) * 4096
    }

    /// A line of the computer's own numbers, in bytes.
    fn computer(name: &str) -> Option<u64> {
        let s = read_to_string("/proc/meminfo").ok()?;
        let kb = s.lines().find_map(|l| l.strip_prefix(name)?.split_whitespace().next()?.parse::<u64>().ok())?;
        Some(kb * 1024)
    }

    fn here() -> Option<Group> {
        group::read(computer("MemTotal:")?, |f| read_to_string(format!("/sys/fs/cgroup/{f}")).ok())
    }

    /// The limit of the container, if there is one.
    pub fn group() -> Option<u64> {
        here().map(|g| g.most)
    }

    pub fn all() -> u64 {
        group().or_else(|| computer("MemTotal:")).unwrap_or(8 << 30)
    }

    pub fn promised() -> u64 {
        all()
    }

    fn lefts() -> [u64; 2] {
        let group = here().map_or(u64::MAX, |g| g.most.saturating_sub(g.used));
        [group, computer("MemAvailable:").unwrap_or(u64::MAX)]
    }

    pub fn left() -> u64 {
        let [group, computer] = lefts();
        group.min(computer)
    }

    /// Whether the container has less left than the computer.
    pub fn is_group_short() -> bool {
        let [group, computer] = lefts();
        group < computer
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

    pub fn group() -> Option<u64> {
        None
    }

    pub fn is_group_short() -> bool {
        false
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

    pub fn group() -> Option<u64> {
        None
    }

    pub fn is_group_short() -> bool {
        false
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
        assert!(why.starts_with("low memory ") && help.contains("100 MB belong to this process, other"), "{help}");
        let b = Brake::default();
        b.pull(&why);
        lock(&b.state).help = help.clone();
        assert_eq!(b.check(), Err(format!("stopped by {why}. {help}")));
        b.free();
        assert!(b.check().is_ok() && b.help().is_empty())
    }

    #[test]
    fn a_container_keeps_room_for_helpers() {
        let mb = |asked, all: u64, group: Option<u64>| allowed(asked, all << 20, group.map(|g| g << 20)) >> 20;
        assert_eq!([mb(None, 12_288, Some(12_288)), mb(None, 64_000, None)], [9_216, 16_384]);
        assert_eq!([mb(Some(27_000), 18_432, Some(18_432)), mb(Some(27_000), 64_000, None)], [13_824, 27_000]);
        assert_eq!([mb(Some(4_000), 12_288, Some(12_288)), mb(Some(1), 300, Some(300))], [4_000, 225]);
        assert_eq!(mb(Some(u64::MAX), 12_288, Some(12_288)), 9_216);
    }

    #[test]
    fn a_container_is_read_in_both_versions() {
        let read =
            |files: &[(&str, &str)]| group::read(1 << 40, |f| files.iter().find(|x| x.0 == f).map(|x| x.1.to_string()));
        let kinds = "anon 500\nfile 400\nshmem 100\ninactive_file 200\nactive_file 100\nworkingset_refault_file 9\n";
        let new = [("memory.max", "1000\n"), ("memory.current", "900\n"), ("memory.stat", kinds)];
        assert_eq!(read(&new), Some(group::Group { most: 1000, used: 600 }));
        let kinds = "cache 5\ninactive_file 1\ntotal_inactive_file 300\ntotal_active_file 50\n";
        let old = [
            ("memory/memory.limit_in_bytes", "1000\n"),
            ("memory/memory.usage_in_bytes", "900\n"),
            ("memory/memory.stat", kinds),
        ];
        assert_eq!(read(&old), Some(group::Group { most: 1000, used: 550 }));
        assert_eq!(read(&old[..2]), Some(group::Group { most: 1000, used: 900 }));
        assert_eq!(read(&[("memory.max", "max\n"), ("memory.current", "900\n")]), None);
        let none =
            [("memory/memory.limit_in_bytes", "9223372036854771712\n"), ("memory/memory.usage_in_bytes", "900\n")];
        assert_eq!((read(&none), read(&[])), (None, None));
    }

    #[test]
    fn memory_that_goes_fast_is_short_earlier() {
        let now = Instant::now();
        let ago = |ms: u64, was: u64| Some((now - Duration::from_millis(ms), was));
        assert_eq!([left_soon(1000, None, now), left_soon(1000, ago(50, 900), now)], [1000, 1000]);
        assert_eq!([left_soon(1000, ago(50, 1100), now), left_soon(1000, ago(1500, 1100), now)], [700, 990]);
        assert_eq!([left_soon(1000, ago(50, 2000), now), left_soon(0, ago(0, u64::MAX), now)], [0, 0]);
    }

    #[test]
    fn one_part_of_a_command_stops_before_all_of_it() {
        let t = Instant::now();
        let at = |s: u64| t + Duration::from_secs(s);
        let work = |n: u64, part: Option<u64>| Running { n, brake: Brake::default(), part: part.map(at) };
        let mut all = vec![work(0, None), work(1, Some(1)), work(2, Some(2)), work(3, Some(20))];
        let mut s = Shortage::default();
        assert_eq!(s.stops(Need::Soon, at(9), &all), Stops::Nothing);
        assert_eq!(s.stops(Need::Now, at(10), &all), Stops::Nothing);
        assert_eq!(s.stops(Need::Now, at(12), &all), Stops::Part(1));
        all[1].brake.pull("memory");
        assert_eq!(s.stops(Need::Now, at(15), &all), Stops::Nothing);
        all.remove(1);
        assert_eq!(s.stops(Need::Now, at(16), &all), Stops::Ended);
        assert_eq!(s.stops(Need::Now, at(17), &all), Stops::Nothing);
        assert_eq!(s.stops(Need::Now, at(18), &all), Stops::Part(2));
        all[1].brake.pull("memory");
        // it does not end, and the last part began when memory was short already
        assert_eq!(s.stops(Need::Now, at(23), &all), Stops::Nothing);
        assert_eq!(s.stops(Need::Now, at(24), &all), Stops::All);
        assert_eq!(s.stops(Need::Nothing, at(25), &all), Stops::Nothing);
        assert_eq!(s, Shortage::default());
        assert_eq!(s.stops(Need::Stop, at(26), &all), Stops::All);
        assert_eq!(s.stops(Need::Stop, at(27), &[]), Stops::Nothing)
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
