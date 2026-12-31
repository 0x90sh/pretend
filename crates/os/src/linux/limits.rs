//! Credentials, resource limits, scheduling, and what a process can ask about the system.

use super::err::*;
use super::order::{Order, Words};
use super::process::ALL_CAPS;
use super::{no, ok, ret, unknown, Call, Linux, Out, R};
use crate::event::Sure;
use crate::machine::Machine;
use crate::owner::Dice;
use crate::world::{World, SEC};
use pretend_core::arch::mips::own;
use pretend_core::arch::Arch;
use std::sync::Arc;

pub const RELEASE: &str = "6.8.0-52-generic";
pub const VERSION: &str = "#53-Ubuntu SMP PREEMPT_DYNAMIC Sat Jan 11 00:06:25 UTC 2025";
const RAM: u64 = super::memory::RAM_PAGES * 4096;
pub const RAM_FREE: u64 = 9_213_992 << 10;
pub const RAM_BUFFERS: u64 = 312_440 << 10;
pub const RAM_SHARED: u64 = 401_128 << 10;
pub const SWAP: u64 = 4_194_300 << 10;
/// What the kernel leaves of the installed memory.
pub fn ram(w: &World) -> u64 {
    w.ram.map_or(RAM, |r| r - ((16 << 30) - RAM))
}

fn dice(w: &World, what: u64) -> Option<Dice> {
    (w.me.chance != 0).then(|| Dice(w.me.chance ^ what))
}

/// A number of bytes of the usual machine, in proportion to the memory of this one and to what its
/// programs use. The result is a number of whole pages, because the kernel counts in pages.
pub fn share(w: &World, bytes: u64) -> u64 {
    let used = dice(w, 0x7573_6564).map_or(1000, |mut d| 800 + d.below(200));
    let pages = (bytes >> 12) as u128 * ram(w) as u128 * used as u128 / (RAM as u128 * 1000);
    (pages as u64) << 12
}

/// The load of the last 1, 5 and 15 minutes, in hundredths.
pub fn load(w: &World) -> [u64; 3] {
    dice(w, 0x6c6f_6164).map_or([18, 22, 19], |mut d| [(); 3].map(|_| 6 + d.below(40)))
}

/// How many processes run besides the emulated ones.
pub fn others(w: &World) -> u64 {
    dice(w, 0x6f74_6865_7273).map_or(412, |mut d| 340 + d.below(150))
}

const CAP_SETGID: u32 = 6;
const CAP_SETUID: u32 = 7;

fn endless(c: &Call, m: &Machine) -> u64 {
    let abi = c.abi(m);
    match abi.bits {
        64 => u64::MAX,
        _ if c.name == "old_getrlimit" || abi.arch == Arch::Mips => 0x7fff_ffff,
        _ => 0xffff_ffff,
    }
}

impl Linux {
    pub(super) fn three_ids(&mut self, m: &mut Machine, c: &Call, v: [u32; 4]) -> R {
        for (at, v) in c.a.iter().zip(&v[..3]) {
            m.cpu.set_u32(*at, *v)?
        }
        ok()
    }

    pub(super) fn set_ids(&mut self, m: &mut Machine, c: &Call) -> R {
        let group = c.name.contains("gid");
        let p = self.proc(m);
        let may = p.caps[0] >> if group { CAP_SETGID } else { CAP_SETUID } & 1 != 0;
        let old = if group { p.gid } else { p.uid };
        let mut new = old;
        let wide = |v: u64| if c.name.ends_with("16") && v as u16 == u16::MAX { u32::MAX } else { v as u32 };
        let a = [wide(c.a[0]), wide(c.a[1]), wide(c.a[2])];
        match &c.name[3..] {
            "uid" | "gid" | "uid16" | "gid16" => {
                if a[0] == u32::MAX {
                    return no(EINVAL);
                }
                if may {
                    new = [a[0]; 4]
                } else if a[0] == old[0] || a[0] == old[2] {
                    (new[1], new[3]) = (a[0], a[0])
                } else {
                    return no(EPERM);
                }
            }
            "fsuid" | "fsgid" => {
                if may || old.contains(&a[0]) {
                    new[3] = a[0]
                }
            }
            k => {
                let n = if k.starts_with("res") { 3 } else { 2 };
                for i in 0..n {
                    if a[i] == u32::MAX {
                        continue;
                    }
                    let known = if n == 3 {
                        old[..3].contains(&a[i])
                    } else {
                        a[i] == old[0] || a[i] == old[1] || i == 1 && a[i] == old[2]
                    };
                    if !may && !known {
                        return no(EPERM);
                    }
                    new[i] = a[i]
                }
                if n == 2 && (a[0] != u32::MAX || a[1] != u32::MAX && a[1] != old[0]) {
                    new[2] = new[1]
                }
                new[3] = new[1]
            }
        }
        let p = self.proc(m);
        if group {
            p.gid = new
        } else {
            p.uid = new;
            let was = old[..3].contains(&0);
            let is = new[..3].contains(&0);
            if was && !is && !p.keep_caps {
                (p.caps[0], p.caps[1], p.caps[4]) = (0, 0, 0)
            } else if old[1] == 0 && new[1] != 0 {
                p.caps[0] = 0
            } else if old[1] != 0 && new[1] == 0 {
                p.caps[0] = p.caps[1]
            }
        }
        if old != new {
            p.dumpable = 0
        }
        ret(if c.name.contains("fs") { old[3] as u64 } else { 0 })
    }

    pub(super) fn getgroups(&mut self, m: &mut Machine, n: u64, to: u64) -> R {
        let o = Order::here(m);
        let g = self.proc(m).groups.clone();
        if (n as i32) < 0 {
            return no(EINVAL);
        }
        if n != 0 {
            if (n as usize) < g.len() {
                return no(EINVAL);
            }
            let b: Vec<u8> = g.iter().flat_map(|g| o.of(g)).collect();
            m.cpu.write(to, &b)?;
        }
        ret(g.len() as u64)
    }

    pub(super) fn setgroups(&mut self, m: &mut Machine, c: &Call) -> R {
        let o = Order::here(m);
        if self.proc(m).caps[0] >> CAP_SETGID & 1 == 0 {
            return no(EPERM);
        }
        if c.a[0] > 65536 {
            return no(EINVAL);
        }
        let b = m.cpu.read_vec(c.a[1], c.a[0] as usize * 4)?;
        let mut g: Vec<u32> = b.chunks(4).map(|b| o.u32(b)).collect();
        g.sort_unstable();
        self.proc(m).groups = Arc::new(g);
        ok()
    }

    fn cap_parts(m: &mut Machine, head: u64) -> Result<(usize, u32), Out> {
        let v = m.cpu.get_u32(head)?;
        let pid = m.cpu.get_u32(head + 4)?;
        let n = match v {
            0x1998_0330 => 1,
            0x2007_1026 | 0x2008_0522 => 2,
            _ => {
                m.cpu.set_u32(head, 0x2008_0522)?;
                return Err(Out::Err(EINVAL));
            }
        };
        Ok((n, pid))
    }

    pub(super) fn capget(&mut self, m: &mut Machine, head: u64, to: u64) -> R {
        let (n, pid) = match Self::cap_parts(m, head) {
            Err(Out::Err(EINVAL)) if to == 0 => return ok(),
            r => r?,
        };
        let pid = if pid == 0 { m.pid() } else { pid };
        if (pid as i32) < 0 {
            return no(EINVAL);
        }
        let Some(p) = self.procs.get(&pid) else {
            return if self.pfs.ghost(pid).is_some() { self.caps_out(m, to, n, [0; 5]) } else { no(ESRCH) };
        };
        let caps = p.caps;
        self.caps_out(m, to, n, caps)
    }

    fn caps_out(&mut self, m: &mut Machine, to: u64, n: usize, caps: [u64; 5]) -> R {
        let o = Order::here(m);
        if to != 0 {
            let b: Vec<u8> = (0..n)
                .flat_map(|i| [caps[0], caps[1], caps[2]].map(|c| (c >> (32 * i)) as u32))
                .flat_map(|v| o.of(v))
                .collect();
            m.cpu.write(to, &b)?;
        }
        ok()
    }

    pub(super) fn capset(&mut self, m: &mut Machine, head: u64, from: u64) -> R {
        let o = Order::here(m);
        let (n, pid) = Self::cap_parts(m, head)?;
        if pid != 0 && pid != m.pid() {
            return no(EPERM);
        }
        let b = m.cpu.read_vec(from, n * 12)?;
        let mut v = [0u64; 3];
        for (i, w) in b.chunks(4).enumerate() {
            v[i % 3] |= (o.u32(w) as u64) << (32 * (i / 3))
        }
        let [e, p, i] = v.map(|v| v & ALL_CAPS);
        let c = &mut self.proc(m).caps;
        if p & !c[1] != 0 || e & !p != 0 || i & !(c[2] | c[1]) != 0 {
            return no(EPERM);
        }
        (c[0], c[1], c[2]) = (e, p, i);
        c[4] &= p & i;
        ok()
    }

    pub(super) fn personality(&mut self, m: &Machine, new: u32) -> R {
        let p = self.proc(m);
        let old = p.personality;
        if new != u32::MAX {
            p.personality = new
        }
        ret(old as u64)
    }

    pub(super) fn prctl(&mut self, m: &mut Machine, c: &Call) -> R {
        let [option, a, b, d, e, _] = c.a;
        let abi = c.abi(m);
        let int = a as u32;
        let zero = b == 0 && d == 0 && e == 0;
        match option as u32 {
            1 if abi.sig_in(int) > 64 => no(EINVAL),
            1 => {
                self.task(m).parent_signal = abi.sig_in(int);
                ok()
            }
            2 => {
                let s = abi.sig_out(self.task(m).parent_signal);
                m.cpu.set_u32(a, s)?;
                ok()
            }
            3 => ret(self.proc(m).dumpable as u64),
            4 if int > 1 => no(EINVAL),
            4 => {
                self.proc(m).dumpable = int;
                ok()
            }
            7 => ret(self.proc(m).keep_caps as u64),
            8 if int > 1 => no(EINVAL),
            8 => {
                self.proc(m).keep_caps = int != 0;
                ok()
            }
            13 => ok(),
            14 => {
                if int == 0 {
                    ok()
                } else {
                    no(EINVAL)
                }
            }
            15 => {
                let mut b = [0u8; 16];
                for (i, x) in b[..15].iter_mut().enumerate() {
                    *x = m.cpu.read_u8(a + i as u64)?;
                    if *x == 0 {
                        break;
                    }
                }
                let n = b.iter().position(|b| *b == 0).unwrap();
                self.task(m).name = String::from_utf8_lossy(&b[..n]).as_ref().into();
                ok()
            }
            16 => {
                let mut b = [0u8; 16];
                let n = self.task(m).name.clone();
                let n = &n.as_bytes()[..n.len().min(15)];
                b[..n.len()].copy_from_slice(n);
                m.cpu.write(a, &b)?;
                ok()
            }
            19 | 20 => ok(),
            21 => ret(if self.task(m).strict {
                1
            } else if self.task(m).filters.is_empty() {
                0
            } else {
                2
            }),
            22 => match a {
                1 => self.seccomp(m, 0, 0, 0),
                2 => self.seccomp(m, 1, 0, b),
                _ => no(EINVAL),
            },
            23 if a > 40 => no(EINVAL),
            23 => ret(self.proc(m).caps[3] >> a & 1),
            24 if a > 40 => no(EINVAL),
            24 => {
                let p = self.proc(m);
                if p.caps[0] >> 8 & 1 == 0 {
                    return no(EPERM);
                }
                p.caps[3] &= !(1 << a);
                ok()
            }
            25 => {
                m.cpu.set_u32(a, 1)?;
                ok()
            }
            26 => no(if int == 1 { EPERM } else { EINVAL }),
            27 => ok(),
            28 => no(EPERM),
            29 => {
                self.task(m).slack = if a == 0 { 50_000 } else { a };
                ok()
            }
            30 => ret(self.task(m).slack),
            // `PR_TASK_PERF_EVENTS_DISABLE`, `PR_TASK_PERF_EVENTS_ENABLE`
            31 | 32 => ok(),
            33 => no(if a == 1 { EPERM } else { EINVAL }),
            34 => ret(2),
            35 => no(EPERM),
            36 => {
                self.proc(m).subreaper = a != 0;
                ok()
            }
            37 => {
                let v = self.proc(m).subreaper as u32;
                m.cpu.set_u32(a, v)?;
                ok()
            }
            38 if a != 1 || !zero => no(EINVAL),
            38 => {
                self.proc(m).no_new_privs = true;
                ok()
            }
            39 if a != 0 || !zero => no(EINVAL),
            39 => ret(self.proc(m).no_new_privs as u64),
            40 => {
                m.cpu.set_u64(a, 0)?;
                ok()
            }
            // `PR_SET_THP_DISABLE`, `PR_GET_THP_DISABLE`
            41 | 42 => ok(),
            // `PR_SET_FP_MODE`, `PR_GET_FP_MODE`
            45 | 46 if abi.arch == Arch::Mips => {
                let now = (m.cpu.regs.mode & own::FR != 0 || abi.bits == 64) as u64;
                if option == 46 {
                    ret(now)
                } else if a == now {
                    ok()
                } else {
                    no(EOPNOTSUPP)
                }
            }
            43 | 44 | 45 | 46 | 50 | 51 | 63 | 64 => no(EINVAL),
            47 => match a {
                4 if zero => {
                    self.proc(m).caps[4] = 0;
                    ok()
                }
                1..=3 if b <= 40 && d == 0 && e == 0 => {
                    let p = self.proc(m);
                    let bit = 1 << b;
                    match a {
                        1 => return ret((p.caps[4] & bit != 0) as u64),
                        2 if p.caps[1] & p.caps[2] & bit == 0 => return no(EPERM),
                        2 => p.caps[4] |= bit,
                        _ => p.caps[4] &= !bit,
                    }
                    ok()
                }
                _ => no(EINVAL),
            },
            // `PR_GET_SPECULATION_CTRL`, `PR_SET_SPECULATION_CTRL`: not vulnerable
            52 | 53 => match a {
                0 | 1 if option == 52 => ret(3),
                0 | 1 => ok(),
                _ => no(ENODEV),
            },
            55 | 56 => no(EINVAL),
            57 | 58 => no(EPERM),
            59 => no(EINVAL),
            62 => no(EINVAL),
            65 => no(EINVAL),
            67 | 68 => ok(),
            // `PR_SET_VMA`
            0x5356_4d41 => {
                if a != 0 {
                    no(EINVAL)
                } else {
                    ok()
                }
            }
            0x5961_6d61 => {
                if a != u64::MAX && a != 0 && !self.procs.contains_key(&int) {
                    return no(EINVAL);
                }
                self.proc(m).tracer_ok = int;
                ok()
            }
            _ => no(EINVAL),
        }
    }

    fn set_limit(&mut self, m: &mut Machine, pid: u32, what: u64, soft: u64, hard: u64) -> R {
        let root = self.proc(m).uid[1] == 0;
        let p = self.procs.get_mut(&pid).unwrap();
        if soft > hard {
            return no(EINVAL);
        }
        if what == 7 && hard > 1 << 20 || hard > p.limits[what as usize].1 && !root {
            return no(EPERM);
        }
        Arc::make_mut(&mut p.limits)[what as usize] = (soft, hard);
        ok()
    }

    pub(super) fn prlimit(&mut self, m: &mut Machine, pid: u32, what: u64, new: u64, old: u64) -> R {
        if what as u32 >= 16 {
            return no(EINVAL);
        }
        let what = what as u32 as u64;
        let pid = if pid == 0 { m.pid() } else { self.tasks.get(&pid).ok_or(Out::Err(ESRCH))?.pid };
        let own = self.proc(m).uid;
        let p = self.procs.get(&pid).ok_or(Out::Err(ESRCH))?;
        if pid != m.pid() && own[1] != 0 && p.uid[..3].iter().any(|u| *u != own[0]) {
            return no(EPERM);
        }
        let was = p.limits[what as usize];
        let set = if new != 0 { Some((m.cpu.get_u64(new)?, m.cpu.get_u64(new + 8)?)) } else { None };
        if old != 0 {
            m.cpu.probe_write(old, 16)?
        }
        if let Some((soft, hard)) = set {
            self.set_limit(m, pid, what, soft, hard)?;
        }
        if old != 0 {
            m.cpu.set_u64(old, was.0)?;
            m.cpu.set_u64(old + 8, was.1)?;
        }
        ok()
    }

    pub(super) fn getrlimit(&mut self, m: &mut Machine, c: &Call) -> R {
        let [what, to, ..] = c.a;
        if what as u32 >= 16 {
            return no(EINVAL);
        }
        let (soft, hard) = self.proc(m).limits[what as u32 as usize];
        let w = c.word() as usize;
        let max = endless(c, m);
        m.cpu.set_n(to, soft.min(max), w)?;
        m.cpu.set_n(to + w as u64, hard.min(max), w)?;
        ok()
    }

    pub(super) fn setrlimit(&mut self, m: &mut Machine, c: &Call) -> R {
        let [what, from, ..] = c.a;
        if what as u32 >= 16 {
            return no(EINVAL);
        }
        let w = c.word() as usize;
        let max = endless(c, m);
        let wide = |v: u64| if v >= max { u64::MAX } else { v };
        let (soft, hard) = (wide(m.cpu.get_n(from, w)?), wide(m.cpu.get_n(from + w as u64, w)?));
        let pid = m.pid();
        self.set_limit(m, pid, what as u32 as u64, soft, hard)
    }

    pub(super) fn usage(&self, m: &Machine, used: u64, bits: u32) -> Vec<u8> {
        let o = Order::here(m);
        let w = bits as usize / 8;
        let mut v = vec![];
        for t in [used - used / 8, used / 8] {
            v.extend([t / SEC, t % SEC / 1000])
        }
        let pages = m.cpu.mem.pages;
        v.extend([pages * 4 + 1200, 0, 0, 0, pages + 90, 0, 0, 0, 0, 0, 0, 0, used / 4_000_000 + 1, used / 50_000_000]);
        v.iter().flat_map(|v| o.cut(*v, w)).collect()
    }

    pub(super) fn getrusage(&mut self, m: &mut Machine, c: &Call) -> R {
        let used = match c.a[0] as i32 {
            0 => self.process_time(m, m.pid()),
            1 => self.thread_time(m, m.tid()),
            -1 => self.proc(m).used_children,
            _ => return no(EINVAL),
        };
        let b = self.usage(m, used, c.bits);
        m.cpu.write(c.a[1], &b)?;
        ok()
    }

    pub(super) fn times(&mut self, m: &mut Machine, c: &Call) -> R {
        let o = Order::here(m);
        let tick = SEC / 100;
        if c.a[0] != 0 {
            let own = self.process_time(m, m.pid());
            let kids = self.proc(m).used_children;
            let b: Vec<u8> = [own - own / 8, own / 8, kids - kids / 8, kids / 8]
                .iter()
                .flat_map(|t| o.cut(t / tick, c.word() as usize))
                .collect();
            m.cpu.write(c.a[0], &b)?;
        }
        ret(m.now() / tick + 4_294_937_296)
    }

    pub(super) fn uname(&mut self, m: &mut Machine, c: &Call) -> R {
        let old = c.name == "oldolduname";
        let n = if old { 9 } else { 65 };
        let abi = c.abi(m).seen(self.home);
        let p = self.proc(m);
        let machine = if abi.is_x86() && p.personality & 0xff == 8 { "i686" } else { abi.machine };
        let host = m.sys.world.host.clone();
        let mut v = vec!["Linux", &*host, RELEASE, VERSION, machine];
        if c.name == "uname" {
            v.push("(none)")
        }
        let mut b = vec![0u8; n * v.len()];
        for (i, s) in v.iter().enumerate() {
            let s = &s.as_bytes()[..s.len().min(n - 1)];
            b[i * n..][..s.len()].copy_from_slice(s)
        }
        m.cpu.write(c.a[0], &b)?;
        ok()
    }

    pub(super) fn sysinfo(&mut self, m: &mut Machine, c: &Call) -> R {
        let o = Order::here(m);
        let w = c.word() as usize;
        let mut b: Vec<u8> = vec![];
        let mut p = |v: u64, n: usize| b.extend(o.cut(v, n));
        p(m.now().div_ceil(SEC), w);
        for l in load(&m.sys.world) {
            p(l * 65536 / 100, w)
        }
        let unit = if w == 8 { 1 } else { 4096 };
        let world = &m.sys.world;
        let [free, shared, buffers] = [RAM_FREE, RAM_SHARED, RAM_BUFFERS].map(|b| share(world, b));
        for v in [ram(world), free, shared, buffers, SWAP, SWAP] {
            p(v / unit, w)
        }
        p(others(world) * 3 + self.tasks.len() as u64, 2);
        p(0, if w == 8 { 6 } else { 2 });
        p(0, w);
        p(0, w);
        p(unit, 4);
        b.resize(if w == 8 { 112 } else { 64 }, 0);
        m.cpu.write(c.a[0], &b)?;
        ok()
    }

    pub(super) fn getpriority(&mut self, m: &mut Machine, c: &Call) -> R {
        let [kind, who, ..] = c.a;
        let who = who as u32;
        let list: Vec<i32> = match kind {
            0 => vec![self.tasks.get(&if who == 0 { m.tid() } else { who }).ok_or(Out::Err(ESRCH))?.nice],
            1 => {
                let g = if who == 0 { self.proc(m).pgid } else { who };
                self.tasks
                    .values()
                    .filter(|t| self.procs.get(&t.pid).is_some_and(|p| p.pgid == g))
                    .map(|t| t.nice)
                    .collect()
            }
            2 => {
                let u = if who == 0 { self.proc(m).uid[0] } else { who };
                self.tasks
                    .values()
                    .filter(|t| self.procs.get(&t.pid).is_some_and(|p| p.uid[0] == u))
                    .map(|t| t.nice)
                    .collect()
            }
            _ => return no(EINVAL),
        };
        match list.iter().min() {
            Some(n) => ret((20 - n) as u64),
            None => no(ESRCH),
        }
    }

    pub(super) fn setpriority(&mut self, m: &mut Machine, c: &Call) -> R {
        let [kind, who, value, ..] = c.a;
        if kind > 2 {
            return no(EINVAL);
        }
        let new = (value as i32).clamp(-20, 19);
        let who = if who == 0 && kind == 0 { m.tid() } else { who as u32 };
        let root = self.proc(m).uid[1] == 0;
        let t = match kind {
            0 => self.tasks.get_mut(&who).ok_or(Out::Err(ESRCH))?,
            _ => self.task(m),
        };
        if new < t.nice && !root {
            return no(EACCES);
        }
        t.nice = new;
        ok()
    }

    pub(super) fn get_affinity(&mut self, m: &mut Machine, c: &Call) -> R {
        let [pid, n, to, ..] = c.a;
        if n < 8 || n % c.word() != 0 {
            return no(EINVAL);
        }
        let id = if pid as u32 == 0 { m.tid() } else { pid as u32 };
        let a = self.tasks.get(&id).ok_or(Out::Err(ESRCH))?.affinity;
        let b = Order::here(m).bits(a, c.word() as usize);
        m.cpu.write(to, &b)?;
        ret(8)
    }

    pub(super) fn set_affinity(&mut self, m: &mut Machine, c: &Call) -> R {
        let o = Order::here(m);
        let [pid, n, from, ..] = c.a;
        let mut b = m.cpu.read_vec(from, n.min(8) as usize)?;
        b.resize(8, 0);
        let mask = o.from_bits(&b, c.word() as usize) & ((1 << m.cpu.profile.cores) - 1);
        let id = if pid as u32 == 0 { m.tid() } else { pid as u32 };
        let t = self.tasks.get_mut(&id).ok_or(Out::Err(ESRCH))?;
        if mask == 0 {
            return no(EINVAL);
        }
        t.affinity = mask;
        m.cpu.profile.tsc_aux = self.cpu_of(m, m.tid());
        // the C library reads the processor number from this area
        if let Some((at, _)) = self.task(m).rseq {
            self.sequence_ids(m, at)?
        }
        ok()
    }

    pub(super) fn cpu_of(&self, m: &Machine, tid: u32) -> u32 {
        let own = m.cpu.profile.tsc_aux & 0xfff;
        let a = self.tasks.get(&tid).map_or(1, |t| t.affinity);
        if a >> own & 1 != 0 {
            own
        } else {
            a.trailing_zeros()
        }
    }

    pub(super) fn getcpu(&mut self, m: &mut Machine, c: &Call) -> R {
        let cpu = self.cpu_of(m, m.tid());
        if c.a[0] != 0 {
            m.cpu.set_u32(c.a[0], cpu)?
        }
        if c.a[1] != 0 {
            m.cpu.set_u32(c.a[1], 0)?
        }
        ok()
    }

    pub(super) fn scheduler(&mut self, m: &mut Machine, c: &Call) -> R {
        let o = Order::here(m);
        let [pid, a, b, d, ..] = c.a;
        if (pid as i32) < 0 {
            return no(EINVAL);
        }
        let id = if pid as u32 == 0 { m.tid() } else { pid as u32 };
        let root = self.proc(m).uid[1] == 0;
        let t = self.tasks.get(&id).ok_or(Out::Err(ESRCH))?.clone();
        let check = |policy: u32, prio: u32| match policy & !0x4000_0000 {
            0 | 3 | 5 if prio != 0 => Err(EINVAL),
            1 | 2 if !(1..=99).contains(&prio) => Err(EINVAL),
            0 | 3 | 5 => Ok(()),
            1 | 2 | 6 if !root => Err(EPERM),
            1 | 2 => Ok(()),
            _ => Err(EINVAL),
        };
        let new = match c.name {
            "sched_getscheduler" => return ret(t.policy.0 as u64),
            "sched_getparam" => {
                m.cpu.set_u32(a, t.policy.1)?;
                return ok();
            }
            "sched_setparam" => (t.policy.0, m.cpu.get_u32(a)?),
            "sched_setscheduler" => (a as u32, m.cpu.get_u32(b)?),
            "sched_getattr" => {
                if b < 48 || d != 0 {
                    return no(EINVAL);
                }
                let mut v = [0u8; 56];
                v[0] = 56;
                v[4..8].copy_from_slice(&o.of(t.policy.0));
                v[16..20].copy_from_slice(&o.of(t.nice));
                v[20..24].copy_from_slice(&o.of(t.policy.1));
                m.cpu.write(a, &v[..b.min(56) as usize])?;
                return ok();
            }
            _ if a >> 47 != 0 => return no(EFAULT),
            _ => {
                let (policy, nice, prio) =
                    (m.cpu.get_u32(a + 4)?, m.cpu.get_u32(a + 16)? as i32, m.cpu.get_u32(a + 20)?);
                if !(-20..=19).contains(&nice) {
                    return no(EINVAL);
                }
                if nice < t.nice && !root {
                    return no(EPERM);
                }
                check(policy, prio).map_err(Out::Err)?;
                self.tasks.get_mut(&id).unwrap().nice = nice;
                (policy, prio)
            }
        };
        check(new.0, new.1).map_err(Out::Err)?;
        self.tasks.get_mut(&id).unwrap().policy = (new.0 & !0x4000_0000, new.1);
        ok()
    }

    pub(super) fn rr_interval(&mut self, m: &mut Machine, c: &Call) -> R {
        let id = if c.a[0] as u32 == 0 { m.tid() } else { c.a[0] as u32 };
        if !self.tasks.contains_key(&id) {
            return no(ESRCH);
        }
        c.write_time(m, c.a[1], 4_000_000)?;
        ok()
    }

    pub(super) fn unshare(&mut self, m: &mut Machine, flags: u64) -> R {
        if flags & !(0x7e02_0000 | 0x10f00 | 0x40000 | 0x80) != 0 {
            return no(EINVAL);
        }
        if flags & 0x7e02_0000 != 0 {
            return no(EPERM);
        }
        if flags & 0x10900 != 0 && self.tasks.values().filter(|t| t.pid == m.pid()).count() > 1 {
            return no(EINVAL);
        }
        ok()
    }

    pub(super) fn keys(&mut self, m: &mut Machine, c: &Call) -> R {
        if c.name == "keyctl" && c.a[0] == 0 {
            m.note("the user's keyrings are empty", Sure::Partial);
            return ret(dice(&m.sys.world, 0x6b65_7973).map_or(0x1d3a_5b07, |mut d| 1 + d.below(0x3fff_ffff)));
        }
        if c.name == "request_key" {
            return no(ENOKEY);
        }
        unknown("the kernel keyrings are not supported")
    }

    pub(super) fn get_robust(&mut self, m: &mut Machine, c: &Call) -> R {
        let id = if c.a[0] as u32 == 0 { m.tid() } else { c.a[0] as u32 };
        let t = self.tasks.get(&id).ok_or(Out::Err(ESRCH))?.clone();
        if !self.may_trace(m, t.pid) {
            return no(EPERM);
        }
        let w = c.word();
        m.cpu.set_n(c.a[2], 3 * w, w as usize)?;
        m.cpu.set_n(c.a[1], t.robust, w as usize)?;
        ok()
    }

    pub(super) fn rseq(&mut self, m: &mut Machine, c: &Call) -> R {
        let [at, len, flags, sig, ..] = c.a;
        let have = self.task(m).rseq;
        if flags & 1 != 0 {
            if flags != 1 {
                return no(EINVAL);
            }
            return match have {
                Some((a, s)) if a == at && s == sig as u32 => {
                    m.cpu.write(at, &[0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff])?;
                    self.task(m).rseq = None;
                    ok()
                }
                Some((a, _)) if a == at => no(EPERM),
                _ => no(EINVAL),
            };
        }
        if flags != 0 {
            return no(EINVAL);
        }
        if let Some((a, s)) = have {
            return no(if a != at {
                EINVAL
            } else if s != sig as u32 {
                EPERM
            } else {
                EBUSY
            });
        }
        if len < 32 || at & 31 != 0 {
            return no(EINVAL);
        }
        self.task(m).rseq = Some((at, sig as u32));
        self.sequence_ids(m, at)?;
        ok()
    }

    pub(super) fn hwprobe(m: &mut Machine, c: &Call) -> R {
        let [at, n, _, _, flags, _] = c.a;
        if flags != 0 {
            return no(EINVAL);
        }
        for i in 0..n {
            let at = at.wrapping_add(16 * i);
            let v = match m.cpu.get_u64(at)? {
                0..=2 | 6 => 0,
                3 => 1,
                // F, D, C, Zba, Zbb, Zbs, Zicond
                4 => 0x3b | 1 << 35,
                5 => 3,
                _ => {
                    m.cpu.set_u64(at, u64::MAX)?;
                    0
                }
            };
            m.cpu.set_u64(at + 8, v)?
        }
        ok()
    }

    fn sequence_ids(&mut self, m: &mut Machine, at: u64) -> Result<(), Out> {
        let o = Order::here(m);
        let cpu = self.cpu_of(m, m.tid());
        let mut b = [0u8; 8];
        b[..4].copy_from_slice(&o.of(cpu));
        b[4..].copy_from_slice(&o.of(cpu));
        m.cpu.write(at, &b)?;
        Ok(m.cpu.write(at + 20, &[0; 8])?)
    }

    pub(super) fn leave_sequence(&mut self, m: &mut Machine) {
        let Some((at, sig)) = self.task(m).rseq else { return };
        if self.sequence_ids(m, at).is_err() {
            return;
        }
        let Ok(cs) = m.cpu.get_u64(at + 8) else { return };
        if cs == 0 {
            return;
        }
        let _ = m.cpu.set_u64(at + 8, 0);
        let [start, len, abort] = [8, 16, 24].map(|n| m.cpu.get_u64(cs.wrapping_add(n)));
        let (Ok(start), Ok(len), Ok(abort)) = (start, len, abort) else { return };
        if m.cpu.regs.at().wrapping_sub(start) < len {
            if m.cpu.get_u32(abort.wrapping_sub(4)).is_ok_and(|s| s == sig) {
                m.cpu.regs.pc = abort
            } else {
                self.force(
                    m,
                    super::Info { sig: 11, code: super::KERNEL, ..Default::default() },
                    "a restartable sequence with an invalid signature",
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::Os;
    use crate::owner::Owner;
    use pretend_core::mem::{self, Mem};

    #[test]
    fn a_sequence_at_the_end_of_memory_is_ignored() {
        let mut memory = Mem::new();
        memory.map_zero(0x1000, 0x1000, mem::R | mem::W);
        let (mut k, mut m) = (Linux::default(), Machine::new(memory, Os::Bare, World::new(false)));
        k.task(&m).rseq = Some((0x1000, 0));
        m.cpu.poke(0x1008, &[0xff; 8]);
        k.leave_sequence(&mut m);
        assert_eq!(m.cpu.get_u64(0x1008).ok(), Some(0))
    }

    #[test]
    fn memory_in_use_belongs_to_the_machine() {
        let world = |seed, ram| World { ram, ..World::of(Owner::new(false, seed, None), false) };
        let (usual, half) = (world(1, None), world(1, Some(8 << 30)));
        assert_eq!((share(&usual, RAM_FREE), load(&usual), others(&usual)), (RAM_FREE, [18, 22, 19], 412));
        assert_eq!(share(&half, RAM), ram(&half));
        for seed in 2..60 {
            let w = world(seed, None);
            let [free, buffers, cached] = [RAM_FREE, RAM_BUFFERS, 4_902_716 << 10].map(|b| share(&w, b));
            assert!(free < RAM_FREE && free + buffers + cached < ram(&w), "{seed}");
            assert_eq!([free, buffers, cached].map(|b| b % 4096), [0; 3], "{seed}");
            assert_eq!((free, load(&w), others(&w)), {
                let again = world(seed, None);
                (share(&again, RAM_FREE), load(&again), others(&again))
            })
        }
    }
}
