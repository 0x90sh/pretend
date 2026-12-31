//! Operating system support for the compiler: executable memory and thread priority.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};

pub static LIVE: AtomicUsize = AtomicUsize::new(0);

/// Machine code is packed into areas of this size. With a page per region, large programs would
/// spend much of their time on TLB misses.
const AREA: usize = 2 << 20;

struct Area {
    at: usize,
    way: usize,
    len: usize,
    free: BTreeMap<usize, usize>,
}

static AREAS: Mutex<Vec<Area>> = Mutex::new(vec![]);

fn areas() -> MutexGuard<'static, Vec<Area>> {
    AREAS.lock().unwrap_or_else(|e| e.into_inner())
}

impl Area {
    fn new(len: usize) -> Option<Area> {
        let len = len.next_multiple_of(AREA);
        let (at, way) = unsafe { below::map(len) }?;
        Some(Area { at, way, len, free: BTreeMap::from([(0, len)]) })
    }

    fn take(&mut self, len: usize) -> Option<usize> {
        let (off, have) = self.free.iter().find(|(_, n)| **n >= len).map(|(a, n)| (*a, *n))?;
        self.free.remove(&off);
        if have > len {
            self.free.insert(off + len, have - len);
        }
        Some(self.at + off)
    }

    fn give(&mut self, at: usize, len: usize) {
        let (mut off, mut len) = (at - self.at, len);
        if let Some(n) = self.free.remove(&(off + len)) {
            len += n
        }
        if let Some((a, n)) = self.free.range(..off).next_back().map(|(a, n)| (*a, *n)).filter(|(a, n)| a + n == off) {
            (off, len) = (a, n + len)
        }
        self.free.insert(off, len);
    }
}

/// Finished machine code, readable and executable. It is never writable at the address where it
/// runs.
pub struct Code {
    pub at: *const u8,
    pub len: usize,
}

unsafe impl Send for Code {}
unsafe impl Sync for Code {}

impl Code {
    pub fn new(bytes: &[u8]) -> Result<Code, String> {
        let len = bytes.len().max(1).next_multiple_of(64);
        let made = Code::packed(bytes, len).or_else(|| Code::alone(bytes));
        let (at, len) = made.ok_or("the system does not allow machine code to be made")?;
        LIVE.fetch_add(len, Ordering::Relaxed);
        Ok(Code { at: at as *const u8, len })
    }

    fn packed(bytes: &[u8], len: usize) -> Option<(usize, usize)> {
        let mut all = areas();
        let (i, at) = match all.iter_mut().enumerate().find_map(|(i, a)| Some((i, a.take(len)?))) {
            Some(x) => x,
            None => {
                let mut a = Area::new(len)?;
                let at = a.take(len).unwrap();
                all.push(a);
                (all.len() - 1, at)
            }
        };
        if !unsafe { below::write(at - all[i].at + all[i].way, bytes) } {
            all[i].give(at, len);
            return None;
        }

        unsafe { is_new(at, bytes.len()) };
        Some((at, len))
    }

    fn alone(bytes: &[u8]) -> Option<(usize, usize)> {
        let len = bytes.len().max(1).next_multiple_of(PAGE);
        let at = unsafe { below::alone(bytes, len) }?;
        unsafe { is_new(at, bytes.len()) };
        Some((at, len))
    }
}

impl Drop for Code {
    fn drop(&mut self) {
        LIVE.fetch_sub(self.len, Ordering::Relaxed);
        let (at, mut all) = (self.at as usize, areas());
        let Some(i) = all.iter().position(|a| at >= a.at && at < a.at + a.len) else {
            return unsafe { below::free(at, self.len) };
        };
        all[i].give(at, self.len);
        if all.len() > 1 && all[i].free.get(&0) == Some(&all[i].len) {
            let a = all.swap_remove(i);
            unsafe { below::unmap(a.at, a.way, a.len) }
        }
    }
}

const PAGE: usize = if cfg!(target_arch = "aarch64") { 0x1_0000 } else { 0x1000 };

unsafe fn is_new(at: usize, len: usize) {
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetCurrentProcess() -> isize;
            fn FlushInstructionCache(process: isize, at: *const u8, len: usize) -> i32;
        }
        FlushInstructionCache(GetCurrentProcess(), at as *const u8, len);
    }

    #[cfg(all(target_arch = "aarch64", not(windows)))]
    {
        use std::arch::asm;
        let sizes: usize;
        asm!("mrs {}, ctr_el0", out(reg) sizes);
        let (data, code) = (4usize << (sizes >> 16 & 15), 4usize << (sizes & 15));
        (at & !(data - 1)..at + len).step_by(data).for_each(|a| asm!("dc cvau, {}", in(reg) a));
        asm!("dsb ish");
        (at & !(code - 1)..at + len).step_by(code).for_each(|a| asm!("ic ivau, {}", in(reg) a));
        asm!("dsb ish", "isb");
    }
    let _ = (at, len);
}

/// Must be called before a thread runs code written by another one, since its processor may have
/// prefetched stale instructions.
#[inline(always)]
pub fn look_again() {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        std::arch::asm!("isb")
    }
}

#[cfg(unix)]
mod below {
    extern "C" {
        fn mmap(at: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut u8;
        fn munmap(at: *mut u8, len: usize) -> i32;
        fn mprotect(at: *mut u8, len: usize, prot: i32) -> i32;
    }

    const RW: i32 = 1 | 2;
    const RX: i32 = 1 | 4;
    /// MAP_PRIVATE | MAP_ANONYMOUS, whose value depends on the system.
    const OWN: i32 = 2 | if cfg!(target_os = "linux") { 0x20 } else { 0x1000 };

    /// Maps executable memory that is written through `/proc/self/mem`, so no page is ever writable.
    /// A second shared view would stay shared after a fork, and both processes would overwrite each
    /// other's code.
    #[cfg(target_os = "linux")]
    pub unsafe fn map(len: usize) -> Option<(usize, usize)> {
        extern "C" {
            fn madvise(at: *mut u8, len: usize, what: i32) -> i32;
        }
        let all = mmap(std::ptr::null_mut(), len + super::AREA, RX, OWN, -1, 0) as usize;
        if all == usize::MAX {
            return None;
        }
        let at = all.next_multiple_of(super::AREA);
        if at > all {
            munmap(all as *mut u8, at - all);
        }
        munmap((at + len) as *mut u8, all + super::AREA - at);
        // MADV_HUGEPAGE, optional
        madvise(at as *mut u8, len, 14);
        Some((at, at))
    }

    #[cfg(target_os = "linux")]
    pub unsafe fn write(way: usize, bytes: &[u8]) -> bool {
        use std::os::unix::fs::FileExt;
        // opened every time: after a fork, an old handle still refers to the memory of the other
        // process
        let file = std::fs::OpenOptions::new().write(true).open("/proc/self/mem");
        file.and_then(|f| f.write_all_at(bytes, way as u64)).is_ok()
    }

    #[cfg(not(target_os = "linux"))]
    pub unsafe fn map(_: usize) -> Option<(usize, usize)> {
        None
    }

    #[cfg(not(target_os = "linux"))]
    pub unsafe fn write(_: usize, _: &[u8]) -> bool {
        false
    }

    pub unsafe fn unmap(at: usize, _: usize, len: usize) {
        munmap(at as *mut u8, len);
    }

    pub unsafe fn alone(bytes: &[u8], len: usize) -> Option<usize> {
        let at = mmap(std::ptr::null_mut(), len, RW, OWN, -1, 0);
        if at as usize == usize::MAX {
            return None;
        }
        at.copy_from_nonoverlapping(bytes.as_ptr(), bytes.len());
        if mprotect(at, len, RX) != 0 {
            free(at as usize, len);
            return None;
        }
        Some(at as usize)
    }

    pub unsafe fn free(at: usize, len: usize) {
        munmap(at as *mut u8, len);
    }
}

#[cfg(windows)]
mod below {
    use std::ptr::{null, null_mut};
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileMappingW(
            file: isize,
            rights: *const u8,
            prot: u32,
            high: u32,
            low: u32,
            name: *const u16,
        ) -> isize;
        fn MapViewOfFile(section: isize, access: u32, high: u32, low: u32, len: usize) -> *mut u8;
        fn UnmapViewOfFile(at: *const u8) -> i32;
        fn CloseHandle(h: isize) -> i32;
        fn VirtualAlloc(at: *mut u8, len: usize, kind: u32, prot: u32) -> *mut u8;
        fn VirtualFree(at: *mut u8, len: usize, kind: u32) -> i32;
        fn VirtualProtect(at: *mut u8, len: usize, prot: u32, old: *mut u32) -> i32;
    }

    const RW: u32 = 4;
    const RX: u32 = 0x20;
    const RWX: u32 = 0x40;
    const VIEW_W: u32 = 2;
    const VIEW_RX: u32 = 4 | 0x20;

    pub unsafe fn map(len: usize) -> Option<(usize, usize)> {
        let section = CreateFileMappingW(-1, null(), RWX, (len as u64 >> 32) as u32, len as u32, null());
        if section == 0 {
            return None;
        }
        let (at, way) = (MapViewOfFile(section, VIEW_RX, 0, 0, len), MapViewOfFile(section, VIEW_W, 0, 0, len));
        CloseHandle(section);
        if at.is_null() || way.is_null() {
            unmap(at as usize, way as usize, len);
            return None;
        }
        Some((at as usize, way as usize))
    }

    pub unsafe fn write(way: usize, bytes: &[u8]) -> bool {
        (way as *mut u8).copy_from_nonoverlapping(bytes.as_ptr(), bytes.len());
        true
    }

    pub unsafe fn unmap(at: usize, way: usize, _: usize) {
        for view in [at, way].into_iter().filter(|a| *a != 0) {
            UnmapViewOfFile(view as *const u8);
        }
    }

    pub unsafe fn alone(bytes: &[u8], len: usize) -> Option<usize> {
        // MEM_RESERVE | MEM_COMMIT
        let at = VirtualAlloc(null_mut(), len, 0x3000, RW);
        if at.is_null() {
            return None;
        }
        at.copy_from_nonoverlapping(bytes.as_ptr(), bytes.len());
        let mut old = 0;
        if VirtualProtect(at, len, RX, &mut old) == 0 {
            free(at as usize, len);
            return None;
        }
        Some(at as usize)
    }

    pub unsafe fn free(at: usize, _: usize) {
        // MEM_RELEASE
        VirtualFree(at as *mut u8, 0, 0x8000);
    }
}

pub fn step_back() {
    #[cfg(target_os = "linux")]
    {
        extern "C" {
            fn nice(by: i32) -> i32;
        }

        unsafe { nice(5) };
    }

    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetCurrentThread() -> isize;
            fn SetThreadPriority(thread: isize, to: i32) -> i32;
        }
        // THREAD_PRIORITY_BELOW_NORMAL
        unsafe { SetThreadPriority(GetCurrentThread(), -1) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gives(n: u32, len: usize) -> Vec<u8> {
        let mut b = vec![];
        if cfg!(target_arch = "aarch64") {
            b.extend((0x5280_0000 | n << 5).to_le_bytes());
            b.extend(0xd65f_03c0u32.to_le_bytes());
        } else {
            b.push(0xb8);
            b.extend(n.to_le_bytes());
            b.push(0xc3);
        }
        b.resize(len.max(b.len()), 0xcc);
        b
    }

    fn make(n: u32, len: usize) -> Code {
        Code::new(&gives(n, len)).unwrap()
    }

    fn run(at: usize) -> u32 {
        look_again();
        unsafe { std::mem::transmute::<usize, extern "C" fn() -> u32>(at)() }
    }

    static ONE_BY_ONE: Mutex<()> = Mutex::new(());

    #[test]
    fn code_is_packed_and_its_place_used_again() {
        let _one = ONE_BY_ONE.lock();
        let run = |c: &Code| run(c.at as usize);
        let mut all: Vec<Option<Code>> = (0..3000).map(|i| Some(make(i, 6 + (i as usize * 97) % 5000))).collect();
        let mut x = 1u32;
        for round in 0..20_000u32 {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let i = (x >> 12) as usize % all.len();
            match all[i].take() {
                Some(c) => assert_eq!(run(&c), i as u32, "round {round}"),
                None => all[i] = Some(make(i as u32, 6 + (x as usize >> 8) % 9000)),
            }
        }
        let mut ends: Vec<_> = all.iter().flatten().map(|c| (c.at as usize, c.len)).collect();
        ends.sort_unstable();
        assert!(ends.windows(2).all(|w| w[0].0 + w[0].1 <= w[1].0));
        let used: usize = ends.iter().map(|x| x.1).sum();
        let have: usize = areas().iter().map(|a| a.len).sum();
        assert!(have < 2 * used + 2 * AREA, "{have} bytes for {used}");
        assert!(all.iter().enumerate().all(|(i, c)| c.as_ref().is_none_or(|c| run(c) == i as u32)));
        assert_eq!(run(&make(7, 3 * AREA)), 7);
    }

    #[test]
    fn code_in_pages_of_its_own() {
        for n in 0..50 {
            let (at, len) = Code::alone(&gives(n, 5000)).unwrap();
            assert_eq!(run(at), n);
            unsafe { below::free(at, len) }
        }
    }

    #[cfg(target_os = "linux")]
    fn both() -> Vec<String> {
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        let rights = |l: &str| l.split_whitespace().nth(1).unwrap_or("").to_string();
        maps.lines().filter(|l| rights(l).contains('w') && rights(l).contains('x')).map(String::from).collect()
    }

    #[cfg(windows)]
    fn both() -> Vec<String> {
        #[link(name = "kernel32")]
        extern "system" {
            fn VirtualQuery(at: usize, what: *mut u64, len: usize) -> usize;
        }
        let (mut at, mut q, mut out) = (0, [0u64; 6], vec![]);
        while unsafe { VirtualQuery(at, q.as_mut_ptr(), 48) } != 0 {
            // MEM_COMMIT, and PAGE_EXECUTE_READWRITE or PAGE_EXECUTE_WRITECOPY
            if q[4] as u32 == 0x1000 && q[4] >> 32 & 0xc0 != 0 {
                out.push(format!("{:x} {:x}", q[0], q[3]))
            }
            at = (q[0] + q[3]) as usize
        }
        out
    }

    #[test]
    #[cfg(any(target_os = "linux", windows))]
    fn no_page_can_be_written_and_executed() {
        let _one = ONE_BY_ONE.lock();
        let end = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                let mut n = 0;
                while !end.load(Ordering::Relaxed) {
                    n = (n + 1) % 60_000;
                    assert_eq!(run(make(n, 3000).at as usize), n)
                }
            });
            let bad = (0..300).map(|_| both()).find(|b| !b.is_empty());
            end.store(true, Ordering::Relaxed);
            assert_eq!(bad, None)
        });
    }
}
