//! The /proc and /sys file systems. Directories are real nodes that are refreshed when they are
//! entered or listed, file contents are generated on read.

use super::err::*;
use super::files::special::MADE;
use super::io::{sock_ino, O_CLOEXEC};
use super::limits::{load, others, ram, share, RAM_BUFFERS, RAM_FREE, RAM_SHARED, RELEASE, SWAP, VERSION};
use super::load::{FIRST, TAG_FILE, TAG_HEAP, TAG_STACK, TAG_SYSTEM};
use super::netlink::{self, traffic};
use super::order::Order;
use super::ptrace::Trace;
use super::socket::{Addr, State, UNIX};
use super::{Abi, Linux, Out, Src};
use crate::event::Sure;
use crate::machine::Machine;
use crate::owner::{self, Dice, Owner};
use crate::vfs::{Id, Kind, Node, Vfs};
use crate::world::SEC;
use pretend_core::cpu::Profile;
use pretend_core::mem::{Back, Region, R as PR, W as PW, X as PX};
use pretend_keep::Keep;
use std::collections::BTreeMap;
use std::fmt::Write;
use std::net::SocketAddr;
use std::sync::Arc;

pub const SHELL: u32 = 4200;
const KTHREADD: u32 = 2;
const LISTED: usize = 9;

#[derive(Clone, Copy)]
pub struct Ghost {
    pub pid: u32,
    parent: u32,
    pub group: u32,
    pub uid: u32,
    name: &'static str,
    exe: &'static str,
    args: &'static str,
}

#[rustfmt::skip]
const GHOSTS: [Ghost; LISTED] = [
    Ghost { pid: 1, parent: 0, group: 1, uid: 0, name: "systemd", exe: "/usr/lib/systemd/systemd", args: "/sbin/init splash" },
    Ghost { pid: 2, parent: 0, group: 0, uid: 0, name: "kthreadd", exe: "", args: "" },
    Ghost { pid: 611, parent: 1, group: 611, uid: 0, name: "systemd-journal", exe: "/usr/lib/systemd/systemd-journald", args: "/usr/lib/systemd/systemd-journald" },
    Ghost { pid: 1021, parent: 1, group: 1021, uid: 101, name: "dbus-daemon", exe: "/usr/bin/dbus-daemon", args: "@dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only" },
    Ghost { pid: 1043, parent: 1, group: 1043, uid: 0, name: "cron", exe: "/usr/sbin/cron", args: "/usr/sbin/cron -f -P" },
    Ghost { pid: 1188, parent: 1, group: 1188, uid: 0, name: "NetworkManager", exe: "/usr/sbin/NetworkManager", args: "/usr/sbin/NetworkManager --no-daemon" },
    Ghost { pid: 2318, parent: 1, group: 2318, uid: 1000, name: "systemd", exe: "/usr/lib/systemd/systemd", args: "/usr/lib/systemd/systemd --user" },
    Ghost { pid: 4187, parent: 2318, group: 4187, uid: 1000, name: "gnome-terminal-", exe: "/usr/libexec/gnome-terminal-server", args: "/usr/libexec/gnome-terminal-server" },
    Ghost { pid: SHELL, parent: 4187, group: SHELL, uid: 1000, name: "bash", exe: "/usr/bin/bash", args: "bash" },
];

impl Ghost {
    fn shift(&self) -> u64 {
        (self.pid as u64 * 0x9e37_79b9 & 0xffff) << 12
    }
}

#[derive(Clone, Copy, PartialEq, Debug, Keep)]
pub enum Magic {
    Fd(u32, u32),
    Exe(u32),
    Cwd(u32),
    Root,
    Other(u8),
}

const SPACES: [(&str, u32); 10] = [
    ("cgroup", 4_026_531_835),
    ("ipc", 4_026_531_839),
    ("mnt", 4_026_531_841),
    ("net", 4_026_531_840),
    ("pid", 4_026_531_836),
    ("pid_for_children", 4_026_531_836),
    ("time", 4_026_531_834),
    ("time_for_children", 4_026_531_834),
    ("user", 4_026_531_837),
    ("uts", 4_026_531_838),
];

pub fn space_text(i: u8) -> String {
    let (name, nr) = SPACES[i as usize];
    format!("{}:[{nr}]", name.trim_end_matches("_for_children"))
}

pub fn space_ino(i: u8) -> u64 {
    SPACES[i as usize].1 as u64
}

#[derive(Clone, Copy, Keep)]
enum Folder {
    Top,
    Fds(u32),
    FdInfo(u32),
    Tasks(u32),
}

#[derive(Clone, Keep)]
pub struct Pfs {
    dirs: Arc<BTreeMap<Id, Folder>>,
    links: Arc<BTreeMap<Id, Magic>>,
    spaces: Arc<BTreeMap<Id, u8>>,
    /// The process numbers of `GHOSTS` on this machine.
    numbers: [u32; LISTED],
}

impl Default for Pfs {
    fn default() -> Pfs {
        Pfs {
            dirs: Default::default(),
            links: Default::default(),
            spaces: Default::default(),
            numbers: GHOSTS.map(|g| g.pid),
        }
    }
}

/// Generated files: mode and name. The index is the file number.
#[rustfmt::skip]
const FILES: &[(u32, &str)] = &[
    (0o644, "comm"), (0o444, "cmdline"), (0o400, "environ"), (0o444, "status"), (0o444, "stat"), (0o444, "statm"),
    (0o444, "maps"), (0o444, "smaps"), (0o444, "smaps_rollup"), (0o444, "mounts"), (0o444, "mountinfo"), (0o444, "limits"),
    (0o444, "cgroup"), (0o400, "auxv"), (0o400, "io"), (0o644, "sched"), (0o444, "schedstat"), (0o444, "wchan"),
    (0o400, "syscall"), (0o400, "stack"), (0o400, "personality"), (0o644, "oom_adj"), (0o444, "oom_score"),
    (0o644, "oom_score_adj"), (0o644, "loginuid"), (0o444, "sessionid"), (0o644, "setgroups"), (0o644, "uid_map"),
    (0o644, "gid_map"), (0o644, "projid_map"), (0o600, "mem"), (0o400, "pagemap"), (0o200, "clear_refs"), (0o444, "cpuset"),
    (0o444, "numa_maps"), (0o444, "arch_status"), (0o444, "children"),
    (0o400, "mountstats"), (0o644, "coredump_filter"), (0o444, "timers"), (0o666, "timerslack_ns"), (0o644, "autogroup"),
    (0o444, "net/dev"), (0o444, "net/route"), (0o444, "net/tcp"), (0o444, "net/tcp6"), (0o444, "net/udp"), (0o444, "net/udp6"),
    (0o444, "net/unix"), (0o444, "net/arp"), (0o444, "net/if_inet6"), (0o444, "net/ipv6_route"), (0o444, "net/netlink"),
    (0o444, "net/raw"), (0o444, "net/raw6"), (0o444, "net/icmp"), (0o444, "net/packet"), (0o444, "net/sockstat"),
    (0o444, "net/protocols"), (0o444, "net/wireless"), (0o444, "net/dev_mcast"), (0o444, "net/igmp"),
    (0o444, "/cpuinfo"), (0o444, "/meminfo"), (0o444, "/stat"), (0o444, "/uptime"), (0o444, "/loadavg"), (0o444, "/version"),
    (0o444, "/locks"), (0o444, "/vmstat"), (0o444, "/interrupts"), (0o444, "/softirqs"), (0o444, "/sysvipc/shm"),
    (0o444, "/sysvipc/sem"), (0o444, "/sysvipc/msg"), (0o444, "/sys/kernel/random/uuid"), (0o444, "fdinfo"),
];

const WHOLE_ONLY: [&str; 5] = ["mountstats", "coredump_filter", "timers", "timerslack_ns", "autogroup"];
const THREAD: u64 = 1 << 27;

fn code(name: &str) -> u64 {
    FILES.iter().position(|f| f.1 == name).unwrap() as u64
}

fn made(code: u64, id: u32) -> Kind {
    Kind::Special(MADE | code << 32 | id as u64)
}

fn plain(s: &str) -> Vec<u8> {
    let mut s = s.replace("\\n", "\n").replace("\\t", "\t");
    if !s.ends_with('\n') {
        s.push('\n')
    }
    s.into_bytes()
}

impl Pfs {
    pub fn new(v: &mut Vfs, me: &Owner, host: &str) -> Pfs {
        let mut p = Pfs::default();
        let [a, b, c, d, e, f] = me.mac;
        let uuid = format!("03{b:02x}02{a:02x}-04{c:02x}-05{d:02x}-{e:02x}06-{f:02x}0700080009");
        let all = include_str!("fixed.txt")
            .replace("{host}", host)
            .replace("{boot}", &owner::text(me.boot))
            .replace("{uuid}", &uuid);
        for l in all.lines().filter(|l| !l.starts_with('#')) {
            let mut w = l.splitn(3, ' ');
            let (mode, path, text) = (w.next().unwrap(), w.next().unwrap(), w.next().unwrap());
            let _ = v.put(path, Node::file(plain(text), u32::from_str_radix(mode, 8).unwrap()));
        }
        for (i, (mode, name)) in FILES.iter().enumerate().filter(|f| f.1 .1.starts_with('/')) {
            let _ = v.put(&format!("/proc{name}"), Node::new(made(i as u64, 0), *mode));
        }
        let link = |v: &mut Vfs, at: &str, to: &str| {
            let _ = v.put(at, Node::new(Kind::Link(to.as_bytes().into()), 0o777));
        };
        link(v, "/proc/self", "self");
        link(v, "/proc/thread-self", "self");
        link(v, "/proc/mounts", "self/mounts");
        link(v, "/proc/net", "self/net");
        cards(v, me);
        for at in [
            "/sys/bus",
            "/sys/dev",
            "/sys/firmware",
            "/sys/class/power_supply",
            "/sys/class/drm",
            "/sys/kernel/debug",
            "/proc/driver",
            "/proc/irq",
            "/proc/bus",
        ] {
            let _ = v.put(at, Node::dir(if at.ends_with("debug") { 0o700 } else { 0o755 }));
        }
        for at in ["/proc", "/sys"] {
            dirs_only_read(v, v.find(at).unwrap())
        }
        Arc::make_mut(&mut p.dirs).insert(v.find("/proc").unwrap(), Folder::Top);
        p
    }

    /// Gives the listed processes the numbers of this machine. Returns the number of the first program.
    pub fn renumber(&mut self, me: &Owner) -> u32 {
        if me.chance == 0 {
            return FIRST;
        }
        let mut d = Dice(me.chance ^ 0x7072_6f63_6573);
        let mut last = (KTHREADD, KTHREADD);
        let mut next = |usual: u32| {
            last = (usual, last.1 + 1 + d.below(2 * (usual - last.0) as u64 - 1) as u32);
            last.1
        };
        for (g, n) in GHOSTS.iter().zip(&mut self.numbers).filter(|x| x.0.pid > KTHREADD) {
            *n = next(g.pid)
        }
        next(FIRST)
    }

    fn here(&self, usual: u32) -> u32 {
        GHOSTS.iter().position(|g| g.pid == usual).map_or(usual, |i| self.numbers[i])
    }

    /// The shell that started the first program.
    pub fn shell(&self) -> u32 {
        self.here(SHELL)
    }

    fn ghosts(&self) -> impl Iterator<Item = Ghost> + '_ {
        GHOSTS.iter().map(move |g| Ghost {
            pid: self.here(g.pid),
            parent: self.here(g.parent),
            group: self.here(g.group),
            ..*g
        })
    }

    pub fn ghost(&self, pid: u32) -> Option<Ghost> {
        self.ghosts().find(|g| g.pid == pid)
    }
}

fn dirs_only_read(v: &mut Vfs, id: Id) {
    let list = v.list(id);
    if let Some(n) = v.get_mut(id) {
        if n.mode == 0o755 {
            n.mode = 0o555
        }
    }
    for e in list {
        if v.get(e.id).is_some_and(|n| n.is_dir()) {
            dirs_only_read(v, e.id)
        }
    }
}

/// `memory` is what the kernel has and how much of it is free, in bytes.
pub fn processors(v: &mut Vfs, p: &Profile, threads: u32, memory: [u64; 2]) {
    let at = "/sys/devices/system";
    let (model, n, last) = (p.model(), p.cores, p.cores - 1);
    let (base, turbo) = model.speeds();
    let (family, nr, _) = model.numbers();
    let vendor = match model.vendor() {
        "GenuineIntel" => 0,
        "AuthenticAMD" => 2,
        _ => 9,
    };
    let mut put = |path: String, text: String| {
        let _ = v.put(&format!("{at}/{path}"), Node::file((text + "\n").into_bytes(), 0o444));
    };
    let row = |a: u32, b: u32| if a == b { a.to_string() } else { format!("{a}-{b}") };
    let all = row(0, last);
    let mask = format!("{:x}", (1u64 << n) - 1);
    for f in ["online", "possible", "present"] {
        put(format!("cpu/{f}"), all.clone())
    }
    put("cpu/offline".into(), String::new());
    put("cpu/isolated".into(), String::new());
    put("cpu/kernel_max".into(), "8191".into());
    put(
        "cpu/modalias".into(),
        format!("cpu:type:x86,ven{vendor:04X}fam{family:04X}mod{nr:04X}:feature:,0000,0002,0004,0005,0006,0008"),
    );
    put("cpu/smt/active".into(), (threads - 1).to_string());
    put("cpu/smt/control".into(), if threads > 1 { "on" } else { "notsupported" }.into());
    for (name, text) in [
        ("meltdown", "Not affected"),
        ("mds", "Not affected"),
        ("l1tf", "Not affected"),
        ("spec_store_bypass", "Mitigation; Speculative Store Bypass disabled via prctl"),
        ("spectre_v1", "Mitigation; usercopy/swapgs barriers and __user pointer sanitization"),
        ("spectre_v2", "Mitigation; Enhanced / Automatic IBRS; IBPB conditional; RSB filling; PBRSB-eIBRS SW sequence; BHI BHI_DIS_S"),
        ("retbleed", "Not affected"),
    ] {
        put(format!("cpu/vulnerabilities/{name}"), text.into())
    }
    for i in 0..n {
        let first = i / threads * threads;
        let (one, ones) = (format!("{:x}", ((1u64 << threads) - 1) << first), row(first, first + threads - 1));
        let core = p.number(i) / threads;
        for (name, text) in [
            ("core_id", core.to_string()),
            ("physical_package_id", "0".into()),
            ("die_id", "0".into()),
            ("cluster_id", (i / threads).to_string()),
            ("thread_siblings", one.clone()),
            ("thread_siblings_list", ones.clone()),
            ("core_cpus", one.clone()),
            ("core_cpus_list", ones.clone()),
            ("core_siblings", mask.clone()),
            ("core_siblings_list", all.clone()),
            ("package_cpus", mask.clone()),
            ("package_cpus_list", all.clone()),
        ] {
            put(format!("cpu/cpu{i}/topology/{name}"), text)
        }
        for (k, c) in model.caches().iter().enumerate() {
            let id = [0, core, i / threads, 0][c.level as usize];
            for (name, text) in [
                ("level", c.level.to_string()),
                ("type", ["", "Data", "Instruction", "Unified"][c.kind as usize].into()),
                ("size", format!("{}K", c.size())),
                ("coherency_line_size", "64".into()),
                ("number_of_sets", c.sets.to_string()),
                ("ways_of_associativity", c.ways.to_string()),
                ("physical_line_partition", "1".into()),
                ("id", id.to_string()),
                ("shared_cpu_map", if c.level == 3 { mask.clone() } else { one.clone() }),
                ("shared_cpu_list", if c.level == 3 { all.clone() } else { ones.clone() }),
            ] {
                put(format!("cpu/cpu{i}/cache/index{k}/{name}"), text)
            }
        }
        for (name, text) in [
            ("cpuinfo_max_freq", format!("{turbo}000")),
            ("cpuinfo_min_freq", format!("{}000", base.min(800))),
            ("scaling_max_freq", format!("{turbo}000")),
            ("scaling_min_freq", format!("{}000", base.min(800))),
            ("scaling_cur_freq", format!("{base}000")),
            ("base_frequency", format!("{base}000")),
            ("scaling_governor", "powersave".into()),
            ("scaling_available_governors", "performance powersave".into()),
            ("scaling_driver", "intel_pstate".into()),
            ("energy_performance_preference", "balance_performance".into()),
        ] {
            put(format!("cpu/cpu{i}/cpufreq/{name}"), text)
        }
        if i > 0 {
            put(format!("cpu/cpu{i}/online"), "1".into())
        }
    }
    for f in ["online", "possible", "has_cpu", "has_memory", "has_normal_memory"] {
        put(format!("node/{f}"), "0".into())
    }
    put("node/node0/cpulist".into(), all);
    put("node/node0/cpumap".into(), mask);
    put("node/node0/distance".into(), "10".into());
    put(
        "node/node0/meminfo".into(),
        format!(
            "Node 0 MemTotal:       {} kB\nNode 0 MemFree:        {} kB\nNode 0 MemUsed:        {} kB",
            memory[0] >> 10,
            memory[1] >> 10,
            (memory[0] - memory[1]) >> 10
        ),
    );
    dirs_only_read(v, v.find("/sys/devices").unwrap());
}

const CARD: &str = "enp3s0";
fn cards(v: &mut Vfs, me: &Owner) {
    for c in &netlink::cards(me) {
        let up = c.kind == 1;
        let t = traffic(c);
        for (name, text) in [
            ("address", mac(&c.mac)),
            ("broadcast", if up { "ff:ff:ff:ff:ff:ff".into() } else { mac(&[0; 6]) }),
            ("mtu", c.mtu.to_string()),
            ("operstate", if up { "up" } else { "unknown" }.into()),
            ("type", c.kind.to_string()),
            ("flags", format!("{:#x}", c.flags & 0xffff & !0x40)),
            ("ifindex", c.index.to_string()),
            ("iflink", c.index.to_string()),
            ("carrier", "1".into()),
            ("addr_len", "6".into()),
            ("speed", if up { "1000" } else { "" }.into()),
            ("duplex", if up { "full" } else { "" }.into()),
            ("tx_queue_len", "1000".into()),
            ("statistics/rx_bytes", t[0].to_string()),
            ("statistics/rx_packets", t[1].to_string()),
            ("statistics/tx_bytes", t[2].to_string()),
            ("statistics/tx_packets", t[3].to_string()),
            ("statistics/rx_errors", "0".into()),
            ("statistics/tx_errors", "0".into()),
        ] {
            if !text.is_empty() {
                let _ =
                    v.put(&format!("/sys/class/net/{}/{name}", c.name), Node::file((text + "\n").into_bytes(), 0o444));
            }
        }
    }
    let _ = v.put("/sys/class/net/enp3s0/device/vendor", Node::file(b"0x10ec\n".to_vec(), 0o444));
    let _ = v.put("/sys/class/net/enp3s0/device/device", Node::file(b"0x8125\n".to_vec(), 0o444));
}

fn mac(m: &[u8; 6]) -> String {
    m.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

fn clear(v: &mut Vfs, p: &mut Pfs, dir: Id, name: &[u8]) {
    let Some(id) = v.child(dir, name) else { return };
    for e in v.list(id) {
        clear(v, p, id, &e.name)
    }
    let folder = v.get(id).is_some_and(|n| n.is_dir());
    let _ = v.unlink(dir, name, folder);
    if p.dirs.contains_key(&id) {
        Arc::make_mut(&mut p.dirs).remove(&id);
    }
    if p.links.contains_key(&id) {
        Arc::make_mut(&mut p.links).remove(&id);
    }
}

impl Linux {
    pub(super) fn magic(&self, id: Id) -> Option<Magic> {
        self.pfs.links.get(&id).copied()
    }

    pub(super) fn magic_text(&self, m: &Machine, g: Magic) -> Option<Vec<u8>> {
        let path = |id: Id, or: &str| {
            Some(match m.sys.world.files.get(id) {
                Some(n) if n.links > 0 => m.sys.world.files.path_of(id),
                _ => format!("{or} (deleted)"),
            })
        };
        let s = match g {
            Magic::Fd(pid, fd) => Some(self.open_name(m, self.procs.get(&pid)?.fds.get(&fd)?.open)),
            Magic::Exe(pid) => match self.procs.get(&pid) {
                Some(p) => path(p.exe_id, &p.exe),
                None => self.pfs.ghost(pid).map(|g| g.exe.to_string()),
            },
            Magic::Cwd(pid) => match self.procs.get(&pid) {
                Some(p) => path(p.cwd, "/"),
                None => self.pfs.ghost(pid).map(|_| format!("/home/{}", m.sys.world.me.user)),
            },
            Magic::Root => Some("/".into()),
            Magic::Other(i) => Some(space_text(i)),
        };
        s.map(String::into_bytes)
    }

    pub(super) fn space_file(&mut self, m: &mut Machine, i: u8) -> Id {
        let i = SPACES.iter().position(|s| s.1 == SPACES[i as usize].1).unwrap() as u8;
        if let Some((id, _)) = self.pfs.spaces.iter().find(|(_, n)| **n == i) {
            return *id;
        }
        let v = &mut m.sys.world.files;
        let id = v.loose(Node {
            name: space_text(i).into_bytes().into(),
            ..Node::new(Kind::File(Default::default()), 0o444)
        });
        v.get_mut(id).unwrap().opens += 1;
        Arc::make_mut(&mut self.pfs.spaces).insert(id, i);
        id
    }

    pub(super) fn space_nr(&self, id: Id) -> Option<u8> {
        self.pfs.spaces.get(&id).copied()
    }

    pub(super) fn pfs_moved(&mut self, _m: &Machine, id: Id) -> bool {
        self.pfs.dirs.contains_key(&id)
    }

    pub(super) fn refresh(&mut self, m: &mut Machine, dir: Id, name: Option<&Vec<u8>>) {
        let Some(f) = self.pfs.dirs.get(&dir).copied() else { return };
        let number = |n: &Vec<u8>| {
            std::str::from_utf8(n).ok()?.parse::<u32>().ok().filter(|v| v.to_string().as_bytes() == &n[..])
        };
        let (want, now): (Vec<u32>, bool) = match name {
            Some(n) if n == b"self" || n == b"thread-self" => {
                if let Folder::Top = f {
                    self.own_links(m, dir)
                }
                return;
            }
            Some(n) => match number(n) {
                Some(n) => (vec![n], false),
                None => return,
            },
            None => {
                if let Folder::Top = f {
                    self.own_links(m, dir)
                }
                let all = match f {
                    Folder::Top => self.pfs.ghosts().map(|g| g.pid).chain(self.procs.keys().copied()).collect(),
                    Folder::Fds(p) | Folder::FdInfo(p) => {
                        self.procs.get(&p).map_or(vec![], |p| p.fds.keys().copied().collect())
                    }
                    Folder::Tasks(p) if self.pfs.ghost(p).is_some() => vec![p],
                    Folder::Tasks(p) => self.tasks.iter().filter(|(_, t)| t.pid == p).map(|(k, _)| *k).collect(),
                };
                (all, true)
            }
        };
        let there = |k: &Linux, n: u32| match f {
            Folder::Top => k.procs.contains_key(&n) || k.pfs.ghost(n).is_some() || !now && k.tasks.contains_key(&n),
            Folder::Fds(p) | Folder::FdInfo(p) => k.procs.get(&p).is_some_and(|p| p.fds.contains_key(&n)),
            Folder::Tasks(p) => n == p && k.pfs.ghost(p).is_some() || k.tasks.get(&n).is_some_and(|t| t.pid == p),
        };
        let have: Vec<u32> = match name {
            Some(_) => want.clone(),
            None => m.sys.world.files.list(dir).iter().filter_map(|e| number(&e.name.to_vec())).collect(),
        };
        for n in have {
            if !there(self, n) {
                clear(&mut m.sys.world.files, &mut self.pfs, dir, n.to_string().as_bytes())
            }
        }
        for n in want {
            if there(self, n) && m.sys.world.files.child(dir, n.to_string().as_bytes()).is_none() {
                self.add_entry(m, dir, f, n)
            }
        }
    }

    fn own_links(&mut self, m: &mut Machine, dir: Id) {
        let (pid, tid) = (m.pid(), m.tid());
        for (name, to) in [("self", pid.to_string()), ("thread-self", format!("{pid}/task/{tid}"))] {
            let v = &mut m.sys.world.files;
            let Some(id) = v.child(dir, name.as_bytes()) else { continue };
            if !matches!(&v.get(id).unwrap().kind, Kind::Link(l) if l[..] == *to.as_bytes()) {
                v.get_mut(id).unwrap().kind = Kind::Link(to.into_bytes().into())
            }
        }
    }

    fn seen_owner(&self, pid: u32) -> (u32, u32) {
        match self.procs.get(&pid) {
            Some(p) if p.dumpable == 1 => (p.uid[1], p.gid[1]),
            Some(_) => (0, 0),
            None => self.pfs.ghost(pid).map_or((0, 0), |g| (g.uid, g.uid)),
        }
    }

    fn add_entry(&mut self, m: &mut Machine, dir: Id, f: Folder, n: u32) {
        let name = n.to_string();
        let v = &mut m.sys.world.files;
        match f {
            Folder::Fds(pid) => {
                let flags = self
                    .procs
                    .get(&pid)
                    .and_then(|p| p.fds.get(&n))
                    .and_then(|f| self.opens.get(f.open))
                    .map_or(0, |o| o.flags & 3);
                let mut l =
                    Node::new(Kind::Link(b"fd".as_slice().into()), [0o500, 0o300, 0o700, 0o700][flags as usize]);
                (l.uid, l.gid) = self.seen_owner(pid);
                if let Ok(id) = v.add(dir, name.as_bytes(), l) {
                    Arc::make_mut(&mut self.pfs.links).insert(id, Magic::Fd(pid, n));
                }
            }
            Folder::FdInfo(pid) => {
                let mut x = Node::new(made(code("fdinfo") | (n as u64) << 7, pid), 0o444);
                (x.uid, x.gid) = self.seen_owner(pid);
                let _ = v.add(dir, name.as_bytes(), x);
            }
            Folder::Top | Folder::Tasks(_) => {
                let thread = matches!(f, Folder::Tasks(_));
                self.process_folder(m, dir, n, thread)
            }
        }
    }

    fn process_folder(&mut self, m: &mut Machine, dir: Id, id: u32, thread: bool) {
        let pid = self.tasks.get(&id).map_or(id, |t| t.pid);
        let owner = self.seen_owner(pid);
        let v = &mut m.sys.world.files;
        let own = |mut n: Node| {
            (n.uid, n.gid) = owner;
            n
        };
        let Ok(at) = v.add(dir, id.to_string().as_bytes(), own(Node::dir(0o555))) else { return };
        let mark = if thread { THREAD } else { 0 };
        for (i, (mode, name)) in FILES.iter().enumerate() {
            if name.contains('/') || *name == "fdinfo" || thread && WHOLE_ONLY.contains(name) {
                continue;
            }
            let _ = v.add(at, name.as_bytes(), own(Node::new(made(i as u64 | mark, id), *mode)));
        }
        let links = Arc::make_mut(&mut self.pfs.links);
        for (name, g) in [("exe", Magic::Exe(pid)), ("cwd", Magic::Cwd(pid)), ("root", Magic::Root)] {
            if let Ok(l) = v.add(at, name.as_bytes(), own(Node::new(Kind::Link(name.as_bytes().into()), 0o777))) {
                links.insert(l, g);
            }
        }
        if let Ok(ns) = v.add(at, b"ns", own(Node::dir(0o511))) {
            for (i, (name, _)) in SPACES.iter().enumerate() {
                if let Ok(l) = v.add(ns, name.as_bytes(), own(Node::new(Kind::Link(b"ns".as_slice().into()), 0o777))) {
                    links.insert(l, Magic::Other(i as u8));
                }
            }
        }
        if let Ok(net) = v.add(at, b"net", own(Node::dir(0o555))) {
            for (i, (mode, name)) in FILES.iter().enumerate() {
                if let Some(name) = name.strip_prefix("net/") {
                    let _ = v.add(net, name.as_bytes(), Node::new(made(i as u64, id), *mode));
                }
            }
        }
        if let Ok(a) = v.add(at, b"attr", own(Node::dir(0o555))) {
            for name in ["current", "prev", "exec", "fscreate", "keycreate", "sockcreate"] {
                let text = if name == "current" { b"unconfined\n".to_vec() } else { vec![] };
                let _ = v.add(a, name.as_bytes(), own(Node::file(text, if name == "prev" { 0o444 } else { 0o666 })));
            }
        }
        let dirs = Arc::make_mut(&mut self.pfs.dirs);
        for (name, f) in [("fd", Folder::Fds(pid)), ("fdinfo", Folder::FdInfo(pid))] {
            if let Ok(d) = v.add(at, name.as_bytes(), own(Node::dir(0o500))) {
                dirs.insert(d, f);
            }
        }
        if !thread {
            if let Ok(d) = v.add(at, b"task", own(Node::dir(0o555))) {
                dirs.insert(d, Folder::Tasks(pid));
            }
            let _ = v.add(at, b"map_files", own(Node::dir(0o500)));
        }
    }

    fn may_look(&mut self, m: &Machine, pid: u32) -> bool {
        let own = self.proc(m).clone();
        if pid == own.pid || own.caps[0] >> 19 & 1 != 0 {
            return true;
        }
        match self.procs.get(&pid) {
            Some(p) => {
                p.dumpable == 1
                    && p.uid[..3].iter().all(|u| *u == own.uid[3])
                    && p.gid[..3].iter().all(|g| *g == own.gid[3])
            }
            None => self.pfs.ghost(pid).is_some_and(|g| g.uid == own.uid[3]),
        }
    }

    pub(super) fn made_open(&mut self, m: &mut Machine, d: u64, write: bool) -> Result<Option<Src>, Out> {
        let (name, _, id) = file_of(d);
        let pid = self.tasks.get(&id).map_or(id, |t| t.pid);
        match name {
            "mem" => {
                if !self.may_trace(m, pid) {
                    return Err(Out::Err(EACCES));
                }
                Ok(Some(Src::Memory(pid)))
            }
            "maps" | "smaps" | "smaps_rollup" | "environ" | "auxv" | "numa_maps" | "stack" | "personality"
            | "syscall" | "io" | "pagemap" | "timers"
                if !write =>
            {
                if self.may_look(m, pid) {
                    Ok(None)
                } else {
                    Err(Out::Err(EACCES))
                }
            }
            _ => Ok(None),
        }
    }

    pub(super) fn made_write(&mut self, m: &mut Machine, d: u64, data: &[u8]) -> Result<usize, Out> {
        let (name, _, id) = file_of(d);
        let no = |e| Err(Out::Err(e));
        let Some(pid) = self.tasks.get(&id).map(|t| t.pid) else { return no(ESRCH) };
        let text = String::from_utf8_lossy(data).trim().to_string();
        let number = || text.parse::<i64>().map_err(|_| Out::Err(EINVAL));
        match name {
            "comm" => {
                if pid != m.pid() {
                    return no(EINVAL);
                }
                let end = data.iter().position(|c| *c == 0 || *c == b'\n').unwrap_or(data.len()).min(15);
                self.tasks.get_mut(&id).unwrap().name = String::from_utf8_lossy(&data[..end]).as_ref().into()
            }
            "oom_score_adj" | "oom_adj" => {
                let v = number()?;
                let most = if name == "oom_adj" { -17..=15 } else { -1000..=1000 };
                if !most.contains(&v) {
                    return no(EINVAL);
                }
                let v = if name == "oom_adj" { v * 1000 / 17 } else { v } as i32;
                let may = self.proc(m).caps[0] >> 24 & 1 != 0;
                let p = self.procs.get_mut(&pid).unwrap();
                if v < p.oom_adj && v < 0 && !may {
                    return no(EACCES);
                }
                p.oom_adj = v
            }
            "timerslack_ns" => self.tasks.get_mut(&id).unwrap().slack = number()?.max(0) as u64,
            "coredump_filter" | "clear_refs" | "autogroup" | "sched" => {}
            "loginuid" | "setgroups" | "uid_map" | "gid_map" | "projid_map" => return no(EPERM),
            _ => return no(EINVAL),
        }
        Ok(data.len())
    }

    pub(super) fn made_text(&mut self, m: &mut Machine, d: u64) -> Result<Vec<u8>, Out> {
        let (name, thread, id) = file_of(d);
        if name == "fdinfo" {
            return self.fd_info(m, id, (d >> 39) as u32 & 0xf_ffff);
        }
        let system = name.starts_with('/') || name.starts_with("net/");
        if system {
            return Ok(self.system_text(m, name)?.into_bytes());
        }
        if !self.procs.contains_key(&id) && !self.tasks.contains_key(&id) {
            return match self.pfs.ghost(id) {
                Some(g) => self.ghost_text(m, &g, name),
                None => Err(Out::Err(ESRCH)),
            };
        }
        self.process_text(m, name, id, thread)
    }

    fn resident(&self, m: &Machine, pid: u32) -> u64 {
        let own = if self.space_of(m, pid) == Some(m.thread().space) { Some(m.cpu.mem.pages) } else { None };
        let pages = own.or_else(|| m.sys.parked.get(&self.space_of(m, pid)?).map(|p| p.pages));
        pages.map_or(0, |p| p * 4 + 1200)
    }

    fn regions(&self, m: &mut Machine, pid: u32) -> Vec<Region> {
        let Some(space) = self.space_of(m, pid) else { return vec![] };
        m.in_space(space, |m| m.cpu.mem.regions().cloned().collect())
    }

    fn map_lines(&self, m: &mut Machine, pid: u32) -> Vec<(Region, String)> {
        let p = &self.procs[&pid];
        let shared: BTreeMap<u64, u32> = p.shm.iter().map(|(at, id)| (*at, *id)).collect();
        let mut v: Vec<(Region, String)> = vec![];
        for r in self.regions(m, pid) {
            let name = if r.tag & 15 == TAG_FILE {
                let id = (r.tag >> 4) as Id;
                match m.sys.world.files.get(id) {
                    Some(n) if n.links > 0 => m.sys.world.files.path_of(id),
                    _ => p
                        .modules
                        .iter()
                        .find(|x| x.node == id)
                        .map_or("/memfd: (deleted)".into(), |x| format!("{} (deleted)", x.path)),
                }
            } else if let Some(id) = shared.get(&r.start) {
                format!("/SYSV{:08x} (deleted)", self.ipc.shm.get(id).map_or(0, |s| s.perm.key))
            } else if matches!(r.back, Back::Shared(_)) {
                "/dev/zero (deleted)".into()
            } else if r.tag == TAG_SYSTEM {
                if r.start == 0xffff_0000 { "[vectors]" } else { "[vdso]" }.into()
            } else if r.tag == TAG_HEAP {
                "[heap]".into()
            } else if r.tag == TAG_STACK && (r.start..r.end).contains(&p.stack) {
                "[stack]".into()
            } else {
                String::new()
            };
            if let Some((last, n)) = v.last_mut() {
                let goes_on = match (&last.back, &r.back) {
                    (Back::Zero, Back::Zero) => last.tag == r.tag,
                    (Back::Shared(a), Back::Shared(b)) => a == b && last.off + (last.end - last.start) == r.off,
                    (Back::File(a), Back::File(b)) => a.is(b) && last.off + (last.end - last.start) == r.off,
                    _ => false,
                };
                if goes_on && last.end == r.start && last.prot == r.prot && *n == name {
                    last.end = r.end;
                    continue;
                }
            }
            v.push((r, name))
        }
        v
    }

    fn map_line(&self, m: &Machine, r: &Region, name: &str) -> String {
        let p = r.prot;
        let c = |b: u8, c: char| if p & b != 0 { c } else { '-' };
        let kind = if matches!(r.back, Back::Shared(_)) { 's' } else { 'p' };
        let (off, dev, ino) = if r.tag & 15 == TAG_FILE {
            let id = (r.tag >> 4) as Id;
            (r.off, self.disk(m, id).dev(), id + 131_072)
        } else if kind == 's' {
            (r.off, 1, 1024 + (r.start >> 12 & 0xfff))
        } else {
            (0, 0, 0)
        };
        let s = format!(
            "{:08x}-{:08x} {}{}{}{kind} {off:08x} {:02x}:{:02x} {ino} ",
            r.start,
            r.end,
            c(PR, 'r'),
            c(PW, 'w'),
            c(PX, 'x'),
            dev >> 8,
            dev & 0xff
        );
        if name.is_empty() {
            s
        } else {
            format!("{s:<73}{name}")
        }
    }

    fn maps(&mut self, m: &mut Machine, pid: u32, long: bool) -> String {
        let mut s = String::new();
        if long {
            m.note("smaps uses a simplified page count that treats files as fully resident", Sure::Partial)
        }
        for (r, name) in self.map_lines(m, pid) {
            s += &self.map_line(m, &r, &name);
            s.push('\n');
            if long {
                s += &details(&r, self.used_pages(m, pid, &r))
            }
        }
        if self.procs[&pid].bits == 64 && Abi::here(m).is_x86() {
            s += &format!("{:<73}[vsyscall]\n", "ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0 ");
            if long {
                let page = Region { start: 0, end: 4096, prot: PX, back: Back::Zero, off: 0, tag: 0, base: 0 };
                s += &details(&page, 0)
            }
        }
        s
    }

    fn used_pages(&self, m: &mut Machine, pid: u32, r: &Region) -> u64 {
        let all = (r.end - r.start) / 4096;
        if r.tag & 15 == TAG_FILE {
            return all;
        }
        let Some(space) = self.space_of(m, pid) else { return 0 };
        let (from, n) = (r.start, all.min(16384));
        m.in_space(space, |m| {
            let mut b = [0u8; 4096];
            (0..n).filter(|i| m.cpu.mem.peek(from + i * 4096, &mut b) > 0 && b.iter().any(|b| *b != 0)).count() as u64
        })
    }

    fn state(&self, m: &Machine, id: u32) -> (char, &'static str) {
        let Some(t) = m.sys.threads.iter().find(|t| t.id == id && !t.dead) else { return ('Z', "zombie") };
        if self.trace_held(id) {
            return ('t', "tracing stop");
        }
        if self.tasks.get(&id).is_some_and(|t| t.stopped) {
            return ('T', "stopped");
        }
        if t.wait.is_some() {
            ('S', "sleeping")
        } else {
            ('R', "running")
        }
    }

    fn process_text(&mut self, m: &mut Machine, name: &str, id: u32, thread: bool) -> Result<Vec<u8>, Out> {
        let pid = self.tasks.get(&id).map_or(id, |t| t.pid);
        let p = self.procs.get(&pid).ok_or(Out::Err(ESRCH))?.clone();
        let alive = p.gone.is_none();
        let t = self.tasks.get(&id).cloned().unwrap_or_default();
        let mut s = String::new();
        let from_memory = |k: &Linux, m: &mut Machine, a: u64, b: u64| -> Vec<u8> {
            let Some(space) = k.space_of(m, pid).filter(|_| alive && b > a) else { return vec![] };
            let mut v = vec![0; (b - a).min(4 << 20) as usize];
            let n = m.in_space(space, |m| m.cpu.peek(a, &mut v));
            v.truncate(n);
            v
        };
        match name {
            "comm" => s = format!("{}\n", t.name),
            "cmdline" => {
                let mut v = from_memory(self, m, p.arg_at[0], p.arg_at[1]);
                if v.last().is_some_and(|c| *c != 0) {
                    v.extend(from_memory(self, m, p.arg_at[2], p.arg_at[3]));
                    let end = v.iter().position(|c| *c == 0).unwrap_or(v.len());
                    v.truncate(end)
                }
                return Ok(v);
            }
            "environ" => return Ok(from_memory(self, m, p.arg_at[2], p.arg_at[3])),
            "auxv" => return Ok(if alive { p.auxv.to_vec() } else { vec![] }),
            "maps" => s = if alive { self.maps(m, pid, false) } else { s },
            "smaps" => s = if alive { self.maps(m, pid, true) } else { s },
            "smaps_rollup" => {
                let rss = self.resident(m, pid);
                s = format!("{:08x}-7ffffffff000 ---p 00000000 00:00 0                                  [rollup]\n", p.modules.first().map_or(0, |x| x.base));
                for (k, v) in [("Rss", rss), ("Pss", rss), ("Shared_Clean", 0), ("Shared_Dirty", 0), ("Private_Clean", 1200), ("Private_Dirty", rss.saturating_sub(1200)), ("Referenced", rss), ("Anonymous", rss.saturating_sub(1200)), ("Swap", 0), ("SwapPss", 0), ("Locked", 0)] {
                    let _ = writeln!(s, "{:<15} {v:8} kB", format!("{k}:"));
                }
            }
            "stat" => return Ok(self.stat_line(m, &p, id, &t, thread).into_bytes()),
            "statm" => {
                let total: u64 = self.regions(m, pid).iter().map(|r| (r.end - r.start) / 4096).sum();
                let rss = self.resident(m, pid) / 4;
                let code = p.modules.first().map_or(1, |x| x.size / 4096 + 1);
                s = format!("{total} {} {} {code} 0 {} 0\n", rss.min(total), 300.min(total), total.saturating_sub(code))
            }
            "status" => s = self.status(m, &p, id, &t),
            "limits" => s = limits(&p.limits),
            "cgroup" => {
                let me = &m.sys.world.me;
                let tab = if me.chance == 0 { 0x1c0de0b8_37f1_4a0e_9f0b_9f1cc3e8a2d1 } else { Dice(me.chance ^ 0x0074_6162).uuid() };
                s = format!("0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.gnome.Terminal.slice/vte-spawn-{}.scope\n", owner::text(tab))
            }
            "io" => s = "rchar: 41822\nwchar: 1204\nsyscr: 61\nsyscw: 12\nread_bytes: 0\nwrite_bytes: 0\ncancelled_write_bytes: 0\n".into(),
            "sched" => {
                let used = self.thread_time(m, id);
                s = format!(
                    "{} ({id}, #threads: {})\n-------------------------------------------------------------------\nse.exec_start                                : {:>20}.{:06}\nse.sum_exec_runtime                          : {:>20}.{:06}\nnr_switches                                  : {:>20}\npolicy                                       : {:>20}\nprio                                         : {:>20}\n",
                    t.name, self.tasks.values().filter(|x| x.pid == pid).count(), m.now() / 1_000_000, m.now() % 1_000_000, used / 1_000_000, used % 1_000_000,
                    used / 4_000_000 + 1, t.policy.0, 120 + t.nice
                )
            }
            "schedstat" => {
                let used = self.thread_time(m, id);
                s = format!("{used} {} {}\n", used / 200, used / 4_000_000 + 1)
            }
            "wchan" => return Ok(b"0".to_vec()),
            "syscall" => {
                let w = m.sys.threads.iter().find(|t| t.id == id).and_then(|t| t.wait.clone());
                s = match w.filter(|w| w.what.len() > 8 && w.what[8] != super::on::STOP) {
                    Some(w) => {
                        let a: Vec<String> = w.what[2..8].iter().map(|v| format!("{v:#x}")).collect();
                        let r = m.sys.threads.iter().find(|t| t.id == id).map(|t| t.regs.clone()).unwrap();
                        format!("{} {} {:#x} {:#x}\n", w.what[0], a.join(" "), r.sp(), r.at())
                    }
                    None => "running\n".into(),
                }
            }
            "stack" => return Err(Out::Err(EACCES)),
            "personality" => s = format!("{:08x}\n", p.personality),
            "oom_score" => s = format!("{}\n", 666 + p.oom_adj * 2 / 3),
            "oom_score_adj" => s = format!("{}\n", p.oom_adj),
            "oom_adj" => s = format!("{}\n", p.oom_adj * 17 / 1000),
            "loginuid" => return Ok(b"1000".to_vec()),
            "sessionid" => return Ok(b"2".to_vec()),
            "pagemap" => return Err(Out::Unknown("/proc/pid/pagemap is not supported".into())),
            "numa_maps" => return Err(Out::Unknown("/proc/pid/numa_maps is not supported".into())),
            "children" => {
                let list: Vec<String> = self.procs.values().filter(|c| c.ppid == pid && id == pid).map(|c| format!("{} ", c.pid)).collect();
                s = list.concat()
            }
            "timers" => return if p.timers.is_empty() { Ok(vec![]) } else { Err(Out::Unknown("/proc/pid/timers is not supported".into())) },
            "timerslack_ns" => s = format!("{}\n", t.slack),
            _ => s = same_for_all(name).ok_or(Out::Err(EINVAL))?,
        }
        Ok(s.into_bytes())
    }

    fn stat_line(&self, m: &mut Machine, p: &super::Proc, id: u32, t: &super::Task, thread: bool) -> String {
        let pid = p.pid;
        let regions = self.regions(m, pid);
        let size: u64 = regions.iter().map(|r| r.end - r.start).sum();
        let rss = self.resident(m, pid) / 4;
        let used = if thread { self.thread_time(m, id) } else { self.process_time(m, pid) } / 10_000_000;
        let kids = p.used_children / 10_000_000;
        let (mut signals, mut ignored, mut caught) = (0u64, 0u64, 0u64);
        t.pending.iter().for_each(|i| signals |= 1 << (i.sig - 1));
        for (i, a) in p.acts.iter().enumerate().take(65).skip(1) {
            match a.handler {
                0 => {}
                1 => ignored |= 1 << (i - 1),
                _ => caught |= 1 << (i - 1),
            }
        }
        let x = p.modules.first();
        let (from, to) = x.map_or((0, 0), |x| (x.base, x.base + x.size));
        let look = p.gone.is_none();
        let hide = |v: u64| if look { v } else { 0 };
        let (state, _) = self.state(m, id);
        let threads = self.tasks.values().filter(|t| t.pid == pid).count().max(1);
        let start = if thread { t.started } else { p.started } / 10_000_000;
        let small = |v: u64| v & 0x7fff_ffff;
        let tty = self.tty_numbers(pid);
        let name = if t.name.is_empty() { super::load::short_name(&p.exe) } else { t.name.clone() };
        format!(
            "{id} ({name}) {state} {} {} {} {} {} {} {} 0 0 0 {} {} {} {} {} {} {threads} 0 {start} {} {} {} {} {} {} 0 0 {} {} {} {} 0 0 0 {} {} {} {} 0 0 0 {} {} {} {} {} {} {} {}\n",
            p.ppid, p.pgid, p.sid, tty.0, tty.1, 0x40_0000, rss + 90, used - used / 8, used / 8, kids - kids / 8, kids / 8, 20 + t.nice, t.nice,
            hide(size), hide(rss), p.limits[5].0, hide(from), hide(to), hide(p.stack), small(signals), small(t.mask), small(ignored), small(caught),
            if thread && id != pid { -1 } else { p.end_signal as i32 }, self.cpu_of(m, id), t.policy.1, t.policy.0, hide(to), hide(p.brk_start), hide(p.brk_start),
            hide(p.arg_at[0]), hide(p.arg_at[1]), hide(p.arg_at[2]), hide(p.arg_at[3]), p.gone.unwrap_or(0)
        )
    }

    fn status(&self, m: &mut Machine, p: &super::Proc, id: u32, t: &super::Task) -> String {
        let pid = p.pid;
        let mut s = String::new();
        let (c, word) = self.state(m, id);
        let ids = |v: [u32; 4]| v.map(|v| v.to_string()).join("\t");
        let groups: String = p.groups.iter().map(|g| format!("{g} ")).collect();
        let name = if t.name.is_empty() { super::load::short_name(&p.exe) } else { t.name.clone() };
        let tracer = self.traces.get(&id).map_or(0, |t: &Trace| t.by);
        let _ = writeln!(s, "Name:\t{name}");
        if p.gone.is_none() {
            let _ = writeln!(s, "Umask:\t{:04o}", p.umask);
        }
        let _ = write!(
            s,
            "State:\t{c} ({word})\nTgid:\t{pid}\nNgid:\t0\nPid:\t{id}\nPPid:\t{}\nTracerPid:\t{tracer}\nUid:\t{}\nGid:\t{}\nFDSize:\t{}\nGroups:\t{groups}\nNStgid:\t{pid}\nNSpid:\t{id}\nNSpgid:\t{}\nNSsid:\t{}\n",
            p.ppid, ids(p.uid), ids(p.gid), if p.gone.is_some() { 0 } else { (p.fds.keys().last().map_or(0, |f| f + 1)).next_power_of_two().max(256) }, p.pgid, p.sid
        );
        if p.gone.is_none() {
            let regions = self.regions(m, pid);
            let kb = |f: &dyn Fn(&Region) -> bool| {
                regions.iter().filter(|r| f(r)).map(|r| (r.end - r.start) >> 10).sum::<u64>()
            };
            let size = kb(&|_| true);
            let rss = self.resident(m, pid);
            let own = p.modules.first().map_or(0, |x| x.node);
            let code = |r: &Region| r.prot & PX != 0 && r.tag & 15 == TAG_FILE;
            let exe = kb(&|r| code(r) && (r.tag >> 4) as Id == own);
            for (k, v) in [
                ("VmPeak", size),
                ("VmSize", size),
                ("VmLck", 0),
                ("VmPin", 0),
                ("VmHWM", rss),
                ("VmRSS", rss),
                ("RssAnon", rss.saturating_sub(1200)),
                ("RssFile", rss.min(1200)),
                ("RssShmem", 0),
                ("VmData", kb(&|r| r.prot & PW != 0 && !matches!(r.back, Back::Shared(_)) && r.tag != TAG_STACK)),
                ("VmStk", kb(&|r| r.tag == TAG_STACK)),
                ("VmExe", exe),
                ("VmLib", kb(&code).saturating_sub(exe)),
                ("VmPTE", 44 + size / 2048),
                ("VmSwap", 0),
                ("HugetlbPages", 0),
            ] {
                let _ = writeln!(s, "{k}:\t{v:8} kB");
            }
            s += "CoreDumping:\t0\nTHP_enabled:\t1\nuntag_mask:\t0xffffffffffffffff\n"
        }
        let set = |v: &[super::Info]| v.iter().fold(0u64, |a, i| a | 1 << (i.sig - 1));
        let acts = |f: &dyn Fn(u64) -> bool| {
            p.acts
                .iter()
                .enumerate()
                .take(65)
                .skip(1)
                .filter(|(_, a)| f(a.handler))
                .fold(0u64, |s, (i, _)| s | 1 << (i - 1))
        };
        let abi = Abi::here(m);
        let sigs = |v: u64| format!("{:0w$x}", abi.facts().signals_to(v), w = 2 * abi.mask_len());
        let threads = self.tasks.values().filter(|t| t.pid == pid).count().max(1);
        let waiting: usize =
            self.tasks.values().filter(|t| t.pid == pid).map(|t| t.pending.len()).sum::<usize>() + p.pending.len();
        let cores = m.cpu.profile.cores;
        let cpus: Vec<u32> = (0..cores).filter(|c| t.affinity >> c & 1 != 0).collect();
        let used = self.thread_time(m, id);
        let _ = write!(
            s,
            "Threads:\t{threads}\nSigQ:\t{waiting}/{}\nSigPnd:\t{}\nShdPnd:\t{}\nSigBlk:\t{}\nSigIgn:\t{}\nSigCgt:\t{}\nCapInh:\t{:016x}\nCapPrm:\t{:016x}\nCapEff:\t{:016x}\nCapBnd:\t{:016x}\nCapAmb:\t{:016x}\nNoNewPrivs:\t{}\nSeccomp:\t{}\nSeccomp_filters:\t{}\nSpeculation_Store_Bypass:\tthread vulnerable\nSpeculationIndirectBranch:\tconditional enabled\nCpus_allowed:\t{:x}\nCpus_allowed_list:\t{}\nMems_allowed:\t00000000,00000001\nMems_allowed_list:\t0\nvoluntary_ctxt_switches:\t{}\nnonvoluntary_ctxt_switches:\t{}\n",
            p.limits[11].0, sigs(set(&t.pending)), sigs(set(&p.pending)), sigs(t.mask), sigs(acts(&|h| h == 1)), sigs(acts(&|h| h > 1)), p.caps[2], p.caps[1], p.caps[0], p.caps[3], p.caps[4],
            p.no_new_privs as u32, if t.strict { 1 } else if t.filters.is_empty() { 0 } else { 2 }, t.filters.len(), t.affinity & ((1u64 << cores) - 1), ranges(&cpus),
            used / 4_000_000 + 1, used / 50_000_000
        );
        s
    }

    fn fd_info(&mut self, m: &mut Machine, pid: u32, fd: u32) -> Result<Vec<u8>, Out> {
        let f = self.procs.get(&pid).and_then(|p| p.fds.get(&fd)).copied().ok_or(Out::Err(ENOENT))?;
        let o = self.opens.get(f.open).cloned().ok_or(Out::Err(ENOENT))?;
        let ino = self.info(m, &o.src).ino;
        let flags = o.flags | if f.cloexec { O_CLOEXEC } else { 0 };
        let mut s = format!(
            "pos:\t{}\nflags:\t0{flags:o}\nmnt_id:\t{}\nino:\t{ino}\n",
            o.pos,
            if let Src::Node(_) = o.src { 29 } else { 14 }
        );
        match &o.src {
            Src::Event { count, .. } => {
                let _ = writeln!(s, "eventfd-count: {count:16x}");
            }
            Src::Timer(t) => s += &t.text(m.now()),
            Src::Epoll(l) => s += &self.epoll_text(l),
            Src::Signals(set) => {
                let _ = writeln!(s, "sigmask:\t{set:016x}");
            }
            Src::Process(p) => {
                let _ = write!(s, "Pid:\t{p}\nNSpid:\t{p}\n");
            }
            Src::Notify(n) => {
                for (w, id, mask) in &n.watches {
                    let _ = writeln!(
                        s,
                        "inotify wd:{w:x} ino:{:x} sdev:800003 mask:{mask:x} ignored_mask:0 ",
                        id + 131_072
                    );
                }
            }
            _ => {}
        }
        Ok(s.into_bytes())
    }

    fn ghost_maps(&self, m: &Machine, g: &Ghost) -> String {
        let v = &m.sys.world.files;
        let mut lines = BTreeMap::new();
        let mut put = |start: u64, pages: u64, prot: u8, off: u64, tag: u32, name: &str| {
            let r =
                Region { start, end: start + pages * 4096, prot, back: Back::Zero, off: off * 4096, tag, base: start };
            lines.insert(start, self.map_line(m, &r, name) + "\n");
        };
        let shift = g.shift();
        let mut file = |at: u64, name: &str, code: u64, data: u64| {
            let tag = v.find(name).map_or(0, |id| (id as u32) << 4 | TAG_FILE);
            let first = code / 5 + 2;
            for (from, n, prot) in [
                (0, first, PR),
                (first, code, PR | PX),
                (first + code, code / 3 + 1, PR),
                (first + code + code / 3 + 1, 4, PR),
                (first + code + code / 3 + 5, data, PR | PW),
            ] {
                put(at + from * 4096, n, prot, from, tag, name)
            }
        };
        let exe = 0x5555_5555_4000 + shift;
        file(exe, g.exe, 220, 9);
        file(0x7f5a_1c00_0000 + shift, "/usr/lib/x86_64-linux-gnu/libc.so.6", 392, 2);
        file(0x7f5a_1c40_0000 + shift, "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", 43, 2);
        put(exe + 0x100_0000, 412, PR | PW, 0, 0, "[heap]");
        put(0x7ffc_6b00_0000 + shift, 33, PR | PW, 0, 0, "[stack]");
        lines.into_values().collect()
    }

    fn ghost_text(&self, m: &Machine, g: &Ghost, name: &str) -> Result<Vec<u8>, Out> {
        let start = 310 + g.pid as u64;
        let rss = 5200 + g.pid as u64 % 97 * 44;
        let sid = if g.pid == 2 { 0 } else { g.group };
        Ok(match name {
            "comm" => format!("{}\n", g.name),
            "cmdline" if g.pid == 1 => format!("{}\0", g.args.replace(' ', "\0")),
            "cmdline" if g.args.is_empty() => String::new(),
            "cmdline" => format!("{}\0", g.args.replace(' ', "\0")),
            "stat" => format!(
                "{} ({}) S {} {} {sid} 0 -1 4194560 1204 3310 0 0 4 2 11 6 20 0 1 0 {start} 10510336 {} 18446744073709551615 1 1 0 0 0 0 65536 3670020 1266777851 1 0 0 17 {} 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
                g.pid, g.name, g.parent, g.group, rss / 4, g.pid % 4
            ),
            "statm" => format!("2566 {} 896 229 0 312 0\n", rss / 4),
            "status" => {
                let u = g.uid;
                format!(
                    "Name:\t{}\nUmask:\t0002\nState:\tS (sleeping)\nTgid:\t{p}\nNgid:\t0\nPid:\t{p}\nPPid:\t{}\nTracerPid:\t0\nUid:\t{u}\t{u}\t{u}\t{u}\nGid:\t{u}\t{u}\t{u}\t{u}\nFDSize:\t256\nGroups:\t{}\nNStgid:\t{p}\nNSpid:\t{p}\nNSpgid:\t{}\nNSsid:\t{sid}\nVmPeak:\t   10396 kB\nVmSize:\t   10264 kB\nVmLck:\t       0 kB\nVmPin:\t       0 kB\nVmHWM:\t{rss:8} kB\nVmRSS:\t{rss:8} kB\nThreads:\t1\nSigQ:\t0/63704\nCapEff:\t{:016x}\nCapBnd:\t000001ffffffffff\nNoNewPrivs:\t0\nSeccomp:\t0\nSeccomp_filters:\t0\nCpus_allowed:\tf\nCpus_allowed_list:\t0-3\n",
                    g.name, g.parent, if u == 1000 { "27 1000 " } else { " " }, g.group, if u == 0 { super::process::ALL_CAPS } else { 0 }, p = g.pid
                )
            }
            "cgroup" if g.uid == 1000 => "0::/user.slice/user-1000.slice/user@1000.service/init.scope\n".into(),
            "cgroup" => "0::/init.scope\n".into(),
            "wchan" => "0".into(),
            "oom_score" => "666\n".into(),
            "oom_score_adj" | "oom_adj" => "0\n".into(),
            "loginuid" => if g.uid == 1000 { "1000" } else { "4294967295" }.into(),
            "sessionid" => if g.uid == 1000 { "2" } else { "4294967295" }.into(),
            "limits" => limits(&super::new_proc(g.pid, 64).limits),
            "environ" => super::root::default_env(&m.sys.world.me).iter().map(|v| String::from_utf8_lossy(v).into_owned() + "\0").collect(),
            "maps" => self.ghost_maps(m, g),
            "io" => format!("rchar: {}\nwchar: 90112\nsyscr: 1480\nsyscw: 233\nread_bytes: 0\nwrite_bytes: 0\ncancelled_write_bytes: 0\n", rss * 512),
            "schedstat" => format!("{} 1204811 311\n", rss * 9133),
            "stack" => return Err(Out::Err(EACCES)),
            "syscall" => {
                let (nr, x, sp) = (if g.pid == self.pfs.shell() { 61 } else { 232 }, g.shift(), 0x7ffc_6b01_e2a8 + g.shift());
                format!("{nr} 0x4 {:#x} 0xe 0xffffffff 0x0 0x0 {sp:#x} {:#x}\n", sp + 0x68, 0x7f5a_1c0f_12b7 + x)
            }
            "personality" => "00000000\n".into(),
            "children" => self.pfs.ghosts().filter(|c| c.parent == g.pid).map(|c| format!("{} ", c.pid)).collect(),
            "timerslack_ns" => "50000\n".into(),
            "timers" => String::new(),
            _ => match same_for_all(name) {
                Some(s) => s,
                None => return Err(Out::Unknown(format!("/proc/{}/{name} of a simulated process is not supported", g.pid))),
            },
        }
        .into_bytes())
    }

    fn system_text(&mut self, m: &mut Machine, name: &str) -> Result<String, Out> {
        let up = m.now();
        let cores = m.cpu.profile.cores as u64;
        let tick = |ns: u64| ns / 10_000_000;
        let mut s = String::new();
        match name {
            "/cpuinfo" if !self.home.is_x86() => s = Abi::here(m).seen(self.home).cpu_text(cores),
            "/cpuinfo" => {
                let c = m.cpu.profile.model();
                let ((family, model, step), leaf) = (c.numbers(), pretend_core::model::highest(&m.cpu));
                let flags = c.flags().map_or_else(|| flags(&m.cpu.profile), |f| f + " cpuid");
                let (mhz, threads) = (c.speeds().0, m.cpu.profile.threads());
                let cache = c.caches().last().map_or(0, |c| c.size());
                let wide = pretend_core::model::cpuid(&m.cpu, 0x8000_0008, 0)[0];
                for i in 0..cores as u32 {
                    let nr = m.cpu.profile.number(i);
                    let _ = write!(
                        s,
                        "processor\t: {i}\nvendor_id\t: {}\ncpu family\t: {family}\nmodel\t\t: {model}\nmodel name\t: {}\nstepping\t: {step}\nmicrocode\t: 0x38\ncpu MHz\t\t: {mhz}.000\ncache size\t: {cache} KB\nphysical id\t: 0\nsiblings\t: {cores}\ncore id\t\t: {}\ncpu cores\t: {}\napicid\t\t: {nr}\ninitial apicid\t: {nr}\nfpu\t\t: yes\nfpu_exception\t: yes\ncpuid level\t: {leaf}\nwp\t\t: yes\nflags\t\t: {flags}\nbugs\t\t: spectre_v1 spectre_v2 spec_store_bypass swapgs eibrs_pbrsb rfds bhi\nbogomips\t: {}.00\nclflush size\t: 64\ncache_alignment\t: 64\naddress sizes\t: {} bits physical, {} bits virtual\npower management:\n\n",
                        c.vendor(),
                        if c.brand.is_empty() { c.name } else { c.brand },
                        nr / threads,
                        cores as u32 / threads,
                        mhz * 2,
                        wide & 0xff,
                        wide >> 8 & 0xff,
                    );
                }
            }
            "/meminfo" => {
                let world = &m.sys.world;
                let part = |kb: u64| share(world, kb << 10) >> 10;
                let (all, free, cached) = (ram(world) >> 10, part(RAM_FREE >> 10), part(4_902_716));
                let [anon, active, inactive, back, stays] = [1_310_220, 1_893_892, 2_911_040, 201_448, 139_764].map(part);
                for (k, v) in [
                    ("MemTotal", all), ("MemFree", free), ("MemAvailable", free + cached - part(300_000)), ("Buffers", part(RAM_BUFFERS >> 10)), ("Cached", cached), ("SwapCached", 0),
                    ("Active", anon + active), ("Inactive", inactive), ("Active(anon)", anon), ("Inactive(anon)", 0), ("Active(file)", active), ("Inactive(file)", inactive), ("Unevictable", part(64)),
                    ("Mlocked", part(64)), ("SwapTotal", SWAP >> 10), ("SwapFree", SWAP >> 10), ("Zswap", 0), ("Zswapped", 0), ("Dirty", part(412)), ("Writeback", 0), ("AnonPages", part(1_300_004)), ("Mapped", part(512_208)),
                    ("Shmem", part(RAM_SHARED >> 10)), ("KReclaimable", back), ("Slab", back + stays), ("SReclaimable", back), ("SUnreclaim", stays), ("KernelStack", part(12_640)), ("PageTables", part(24_120)),
                    ("SecPageTables", 0), ("NFS_Unstable", 0), ("Bounce", 0), ("WritebackTmp", 0), ("CommitLimit", (SWAP >> 10) + all / 2), ("Committed_AS", 6_120_448), ("VmallocTotal", 34_359_738_367),
                    ("VmallocUsed", 70_412), ("VmallocChunk", 0), ("Percpu", 8_192), ("HardwareCorrupted", 0), ("AnonHugePages", 0), ("ShmemHugePages", 0), ("ShmemPmdMapped", 0), ("FileHugePages", 0),
                    ("FilePmdMapped", 0), ("Unaccepted", 0),
                ] {
                    let _ = writeln!(s, "{:<16}{v:8} kB", format!("{k}:"));
                }
                for k in ["HugePages_Total", "HugePages_Free", "HugePages_Rsvd", "HugePages_Surp"] {
                    let _ = writeln!(s, "{:<16}{:8}", format!("{k}:"), 0);
                }
                s += "Hugepagesize:       2048 kB\nHugetlb:               0 kB\nDirectMap4k:      214316 kB\nDirectMap2M:     6924288 kB\nDirectMap1G:     9437184 kB\n"
            }
            "/stat" => {
                let own = tick(m.busy());
                let line = |n: u64| {
                    let all = tick(up) * n;
                    let user = all / 60 + own * n / cores;
                    let kernel = all / 170;
                    format!("{user} {} {kernel} {} {} 0 {} 0 0 0", 14 * n, all.saturating_sub(user + kernel + 60 * n), 40 * n, 6 * n)
                };
                let _ = writeln!(s, "cpu  {}", line(cores));
                for i in 0..cores {
                    let _ = writeln!(s, "cpu{i} {}", line(1));
                }
                let running = m.sys.threads.iter().filter(|t| !t.dead && t.wait.is_none()).count();
                let _ = write!(
                    s,
                    "intr {} 0 9 0 0 0 0 0 0 1 0 0 0 0 0 0 0\nctxt {}\nbtime {}\nprocesses {}\nprocs_running {}\nprocs_blocked 0\nsoftirq {} 14 {} 21 {} 5120 0 2204 {} 3 {}\n",
                    up / 2_000_000, up / 900_000, m.sys.world.clock.start.saturating_sub(m.sys.world.clock.up) / SEC, self.next_pid - 1, running.max(1),
                    up / 3_000_000, up / 9_000_000, up / 50_000_000, up / 8_000_000, up / 12_000_000
                );
            }
            "/uptime" => {
                let idle = up / 100 * 97 * cores;
                s = format!("{}.{:02} {}.{:02}\n", up / SEC, up % SEC / 10_000_000, idle / SEC, idle % SEC / 10_000_000)
            }
            "/loadavg" => {
                let running = m.sys.threads.iter().filter(|t| !t.dead && t.wait.is_none()).count().max(1);
                let l = load(&m.sys.world).map(|l| format!("{}.{:02}", l / 100, l % 100)).join(" ");
                s = format!("{l} {running}/{} {}\n", others(&m.sys.world) * 3 + self.tasks.len() as u64, self.next_pid - 1)
            }
            "/version" => {
                s = format!("Linux version {RELEASE} (buildd@lcy02-amd64-099) (x86_64-linux-gnu-gcc-13 (Ubuntu 13.3.0-6ubuntu2~24.04) 13.3.0, GNU ld (GNU Binutils for Ubuntu) 2.42) {VERSION}\n")
            }
            "/locks" => s = self.locks_text(),
            "/vmstat" => {
                let part = |pages: u64| share(&m.sys.world, pages << 12) >> 12;
                for (k, v) in [
                    ("nr_free_pages", part(RAM_FREE >> 12)), ("nr_zone_inactive_anon", 0), ("nr_zone_active_anon", part(327_555)), ("nr_zone_inactive_file", part(727_760)), ("nr_zone_active_file", part(473_473)), ("nr_mlock", part(16)),
                    ("nr_dirty", part(103)), ("nr_writeback", 0), ("pgpgin", 1_552_113), ("pgpgout", 851_325), ("pswpin", 0), ("pswpout", 0), ("pgfault", up / 4_000), ("pgmajfault", 4_120), ("oom_kill", 0),
                ] {
                    let _ = writeln!(s, "{k} {v}");
                }
            }
            "/interrupts" | "/softirqs" => {
                s += if name == "/interrupts" { "     " } else { "                    " };
                (0..cores).for_each(|i| s += &format!("       CPU{i}"));
                s.push('\n');
                let rows: &[(&str, u64, &str)] = if name == "/interrupts" {
                    &[("  0:", 9, "  IR-IO-APIC    2-edge      timer"), ("  8:", 0, "  IR-IO-APIC    8-edge      rtc0"), ("  9:", 3, "  IR-IO-APIC    9-fasteoi   acpi"), ("124:", 41_920, "  IR-PCI-MSI 1572864-edge      enp3s0"), ("125:", 61_022, "  IR-PCI-MSI 376832-edge      ahci[0000:00:17.0]"), ("LOC:", up / 4_000_000, "   Local timer interrupts")]
                } else {
                    &[("          HI:", 3, ""), ("       TIMER:", up / 9_000_000, ""), ("      NET_TX:", 21, ""), ("      NET_RX:", 41_920, ""), ("       BLOCK:", 5120, ""), ("       SCHED:", up / 8_000_000, ""), ("         RCU:", up / 12_000_000, "")]
                };
                for (k, v, text) in rows {
                    s += k;
                    (0..cores).for_each(|i| s += &format!(" {:10}", if text.contains("Local") || text.is_empty() || i == 0 { *v } else { 0 }));
                    s += text;
                    s.push('\n')
                }
            }
            "/sys/kernel/random/uuid" => {
                let v = (m.cpu.random(), m.cpu.random());
                let (a, b) = (v.0 & !0xf000 | 0x4000, v.1 & !(3 << 62) | 2 << 62);
                s = format!("{:08x}-{:04x}-{:04x}-{:04x}-{:012x}\n", a >> 32, a >> 16 & 0xffff, a & 0xffff, b >> 48, b & 0xffff_ffff_ffff)
            }
            "/sysvipc/shm" => {
                s = "       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  cgid      atime      dtime      ctime                   rss                  swap\n".into();
                for (id, x) in &self.ipc.shm {
                    let p = &x.perm;
                    let _ = writeln!(s, "{:10} {id:10}  {:4o} {:21} {:5} {:5}  {:5} {:5} {:5} {:5} {:5} {:10} {:10} {:10} {:21} {:21}", p.key as i32, p.mode, x.size, x.creator, x.last, x.count, p.uid, p.gid, p.uid, p.gid, 0, 0, 0, 0, 0);
                }
            }
            "/sysvipc/sem" => {
                s = "       key      semid perms      nsems   uid   gid  cuid  cgid      otime      ctime\n".into();
                for (id, x) in &self.ipc.sem {
                    let p = &x.perm;
                    let _ = writeln!(s, "{:10} {id:10}  {:4o} {:10} {:5} {:5} {:5} {:5} {:10} {:10}", p.key as i32, p.mode, x.v.len(), p.uid, p.gid, p.uid, p.gid, 0, 0);
                }
            }
            "/sysvipc/msg" => {
                s = "       key      msqid perms      cbytes       qnum lspid lrpid   uid   gid  cuid  cgid      stime      rtime      ctime\n".into();
                for (id, x) in &self.ipc.msg {
                    let p = &x.perm;
                    let bytes: usize = x.list.iter().map(|l| l.1.len()).sum();
                    let _ = writeln!(s, "{:10} {id:10}  {:4o}  {bytes:10} {:10} {:5} {:5} {:5} {:5} {:5} {:5} {:10} {:10} {:10}", p.key as i32, p.mode, x.list.len(), 0, 0, p.uid, p.gid, p.uid, p.gid, 0, 0, 0);
                }
            }
            n => s = self.net_text(m, n),
        }
        Ok(s)
    }

    fn net_text(&self, m: &Machine, name: &str) -> String {
        let o = Order::here(m);
        let mut s = String::new();
        let ip = |a: [u8; 4]| format!("{:08X}", o.u32(&a));
        match name {
            "net/dev" => {
                s = "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n".into();
                for c in &netlink::cards(&m.sys.world.me) {
                    let t = traffic(c);
                    let _ = writeln!(s, "{:>6}: {:7} {:7}    0    0    0     0          0         0 {:8} {:7}    0    0    0     0       0          0", c.name, t[0], t[1], t[2], t[3]);
                }
            }
            "net/route" => {
                let c = &netlink::cards(&m.sys.world.me)[1];
                let mut net = c.ip;
                net[3] = 0;
                s = format!("{:<127}\n", "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT");
                for l in [
                    format!("{}\t00000000\t{}\t0003\t0\t0\t100\t00000000\t0\t0\t0", c.name, ip(crate::net::SERVER.octets())),
                    format!("{}\t{}\t00000000\t0001\t0\t0\t100\t{}\t0\t0\t0", c.name, ip(net), ip(c.mask())),
                ] {
                    let _ = writeln!(s, "{l:<127}");
                }
            }
            "net/arp" => {
                s = "IP address       HW type     Flags       HW address            Mask     Device\n".into();
                let _ = writeln!(s, "{:<16} 0x1         0x2         {}     *        {}", crate::net::SERVER.to_string(), mac(&m.sys.world.me.router), CARD);
            }
            "net/if_inet6" => {
                for c in netlink::cards(&m.sys.world.me).iter().rev() {
                    let a: String = c.ip6.iter().map(|b| format!("{b:02x}")).collect();
                    let _ = writeln!(s, "{a} {:02x} {:02x} {} 80 {:>8}", c.index, c.prefix6, if c.kind == 1 { "20" } else { "10" }, c.name);
                }
            }
            "net/ipv6_route" => {
                let zero = "0".repeat(32);
                let _ = writeln!(s, "fe800000000000000000000000000000 40 {zero} 00 {zero} 00000400 00000001 00000000 00000001 {:>8}", CARD);
                let _ = writeln!(s, "{}1 80 {zero} 00 {zero} 00000000 00000003 00000000 80200001 {:>8}", "0".repeat(31), "lo");
            }
            "net/tcp" | "net/tcp6" | "net/udp" | "net/udp6" | "net/icmp" | "net/raw" | "net/raw6" => {
                let six = name.ends_with('6');
                let kind = if name.contains("tcp") { 6 } else if name.contains("udp") { 17 } else if name.contains("icmp") { 1 } else { 0 };
                s = if six {
                    "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode".into()
                } else {
                    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode".into()
                };
                if kind != 6 {
                    s += " ref pointer drops"
                }
                s = format!("{s:<width$}\n", width = if six { 0 } else if kind == 6 { 149 } else { 127 });
                let show = |a: Option<SocketAddr>| match a {
                    Some(SocketAddr::V4(a)) => format!("{}:{:04X}", ip(a.ip().octets()), a.port()),
                    Some(SocketAddr::V6(a)) => {
                        let b = a.ip().octets();
                        let w: String = b.chunks(4).map(|c| ip(c.try_into().unwrap())).collect();
                        format!("{w}:{:04X}", a.port())
                    }
                    None => format!("{}:0000", if six { "0".repeat(32) } else { "0".repeat(8) }),
                };
                let list = self.socks.iter().filter(|(_, k)| k.is_net() && k.proto == kind && (k.family == 10) == six && k.local.is_some());
                for (i, (id, k)) in list.enumerate() {
                    let state = match k.state {
                        State::Listening => 10,
                        State::Open if kind == 6 => 1,
                        State::Open => 1,
                        State::Fresh => 7,
                    };
                    let far = match k.peer {
                        Some(Addr::Net(a)) => Some(a),
                        _ => None,
                    };
                    let waiting = m.sys.world.pipes.get(k.rx).map_or(k.bytes, |p| p.len());
                    let mut l = format!("{i:4}: {} {} {state:02X} 00000000:{waiting:08X} 00:00000000 00000000 {:5}        0 {}", show(k.net_local()), show(far), k.cred[1], sock_ino(id));
                    l += if kind == 6 { " 1 0000000000000000 100 0 0 10 0" } else { " 2 0000000000000000 0" };
                    let _ = writeln!(s, "{l:<width$}", width = if six { 0 } else if kind == 6 { 149 } else { 127 });
                }
            }
            "net/unix" => {
                s = "Num       RefCount Protocol Flags    Type St Inode Path\n".into();
                for (id, k) in self.socks.iter().filter(|(_, k)| k.family == UNIX) {
                    let listen = k.state == State::Listening;
                    let st = if k.state == State::Open { 3 } else { 1 };
                    let path = match &k.local {
                        Some(Addr::Unix(p)) if !p.is_empty() => format!(" {}", super::socket::shown(p)),
                        _ => String::new(),
                    };
                    let _ = writeln!(s, "0000000000000000: {:08X} 00000000 {:08X} {:04X} {st:02X} {:5}{path}", 2 + listen as u32, (listen as u32) << 16, k.kind, sock_ino(id));
                }
            }
            "net/netlink" => s = "sk               Eth Pid        Groups   Rmem     Wmem     Dump  Locks    Drops    Inode\n".into(),
            "net/packet" => s = "sk               RefCnt Type Proto  Iface R Rmem   User   Inode\n".into(),
            "net/sockstat" => {
                let n = |f: u32, p: u32| self.socks.iter().filter(|(_, k)| k.family == f && k.proto == p).count();
                s = format!("sockets: used {}\nTCP: inuse {} orphan 0 tw 0 alloc {} mem 1\nUDP: inuse {} mem 0\nUDPLITE: inuse 0\nRAW: inuse 0\nFRAG: inuse 0 memory 0\n", others(&m.sys.world) as usize + self.socks.len(), n(2, 6), n(2, 6) + 4, n(2, 17))
            }
            "net/protocols" => s = "protocol  size sockets  memory press maxhdr  slab module     cl co di ac io in de sh ss gs se re sp bi br ha uh gp em\n".into(),
            "net/wireless" => s = "Inter-| sta-|   Quality        |   Discarded packets               | Missed | WE\n face | tus | link level noise |  nwid  crypt   frag  retry   misc | beacon | 22\n".into(),
            "net/dev_mcast" => s = format!("2    {:<15} 1     0     01005e000001\n", CARD),
            "net/igmp" => s = format!("Idx\tDevice    : Count Querier\tGroup    Users Timer\tReporter\n1\tlo        :     1      V3\n\t\t\t\t010000E0     1 0:00000000\t\t0\n2\t{:<10}:     1      V3\n\t\t\t\t010000E0     1 0:00000000\t\t0\n", CARD),
            _ => {}
        }
        s
    }
}

fn file_of(d: u64) -> (&'static str, bool, u32) {
    let code = d >> 32 & 0xfff_ffff;
    let file = FILES.get(code as usize & 0x7f).map_or("", |f| f.1);
    (file, file != "fdinfo" && code & THREAD != 0, d as u32)
}

fn details(r: &Region, pages: u64) -> String {
    let size = (r.end - r.start) >> 10;
    let rss = pages * 4;
    let file = r.tag & 15 == TAG_FILE;
    let dirty = if file && r.prot & PW == 0 { 0 } else { rss };
    let mut s = String::new();
    for (k, v) in [
        ("Size", size),
        ("KernelPageSize", 4),
        ("MMUPageSize", 4),
        ("Rss", rss),
        ("Pss", rss),
        ("Pss_Dirty", dirty),
        ("Shared_Clean", 0),
        ("Shared_Dirty", 0),
        ("Private_Clean", rss - dirty),
        ("Private_Dirty", dirty),
        ("Referenced", rss),
        ("Anonymous", if file { dirty } else { rss }),
        ("KSM", 0),
        ("LazyFree", 0),
        ("AnonHugePages", 0),
        ("ShmemPmdMapped", 0),
        ("FilePmdMapped", 0),
        ("Shared_Hugetlb", 0),
        ("Private_Hugetlb", 0),
        ("Swap", 0),
        ("SwapPss", 0),
        ("Locked", 0),
    ] {
        let _ = writeln!(s, "{:<16}{v:8} kB", format!("{k}:"));
    }
    let mut f = String::new();
    for (b, n) in [(PR, "rd "), (PW, "wr "), (PX, "ex ")] {
        if r.prot & b != 0 {
            f += n
        }
    }
    let _ = write!(
        s,
        "THPeligible:           0\nVmFlags: {f}mr mw me {}ac sd \n",
        if r.tag == TAG_STACK { "gd " } else { "" }
    );
    s
}

pub fn flags(p: &pretend_core::cpu::Profile) -> String {
    let all = "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush dts acpi mmx fxsr sse sse2 ss ht tm pbe syscall nx pdpe1gb rdtscp lm \
               constant_tsc art arch_perfmon pebs bts rep_good nopl xtopology nonstop_tsc cpuid aperfmperf tsc_known_freq pni pclmulqdq dtes64 monitor ds_cpl vmx est tm2 ssse3 \
               sdbg +fma cx16 xtpr pdcm pcid sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave +avx +f16c rdrand lahf_lm abm 3dnowprefetch cpuid_fault epb ssbd ibrs \
               ibpb stibp ibrs_enhanced tpr_shadow flexpriority ept vpid ept_ad fsgsbase tsc_adjust bmi1 +avx2 smep bmi2 erms invpcid rdseed adx smap clflushopt clwb intel_pt \
               sha_ni xsaveopt xsavec xgetbv1 xsaves split_lock_detect +avx_vnni dtherm ida arat pln pts hwp hwp_notify hwp_act_window hwp_epp hwp_pkg_req vnmi umip gfni +vaes \
               +vpclmulqdq rdpid movdiri fsrm md_clear serialize arch_lbr ibt flush_l1d arch_capabilities";
    let list = all.split_whitespace().filter(|f| p.avx || !f.starts_with('+')).map(|f| f.trim_start_matches('+'));
    let wider = pretend_core::model::WIDER.iter().filter(|_| p.has_avx512()).map(|w| w.0);
    list.chain(wider).collect::<Vec<_>>().join(" ")
}

fn ranges(v: &[u32]) -> String {
    let mut out: Vec<(u32, u32)> = vec![];
    for x in v {
        match out.last_mut() {
            Some(l) if l.1 + 1 == *x => l.1 = *x,
            _ => out.push((*x, *x)),
        }
    }
    let show = |(a, b): &(u32, u32)| if a == b { a.to_string() } else { format!("{a}-{b}") };
    out.iter().map(show).collect::<Vec<_>>().join(",")
}

const LIMITS: [(&str, &str); 16] = [
    ("Max cpu time", "seconds"),
    ("Max file size", "bytes"),
    ("Max data size", "bytes"),
    ("Max stack size", "bytes"),
    ("Max core file size", "bytes"),
    ("Max resident set", "bytes"),
    ("Max processes", "processes"),
    ("Max open files", "files"),
    ("Max locked memory", "bytes"),
    ("Max address space", "bytes"),
    ("Max file locks", "locks"),
    ("Max pending signals", "signals"),
    ("Max msgqueue size", "bytes"),
    ("Max nice priority", ""),
    ("Max realtime priority", ""),
    ("Max realtime timeout", "us"),
];

/// Mount ID, parent ID, mount point, source, type, options, device.
#[rustfmt::skip]
const MOUNTS: [(u32, u32, &str, &str, &str, &str, &str); 11] = [
    (24, 29, "/sys", "sysfs", "sysfs", "rw,nosuid,nodev,noexec,relatime", "0:22"),
    (25, 29, "/proc", "proc", "proc", "rw,nosuid,nodev,noexec,relatime", "0:23"),
    (26, 29, "/dev", "udev", "devtmpfs", "rw,nosuid,relatime,size=8012348k,nr_inodes=2003087,mode=755,inode64", "0:5"),
    (27, 26, "/dev/pts", "devpts", "devpts", "rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000", "0:25"),
    (28, 29, "/run", "tmpfs", "tmpfs", "rw,nosuid,nodev,noexec,relatime,size=1608364k,mode=755,inode64", "0:24"),
    (29, 1, "/", "/dev/sda3", "ext4", "rw,relatime,errors=remount-ro", "8:3"),
    (31, 26, "/dev/shm", "tmpfs", "tmpfs", "rw,nosuid,nodev,inode64", "0:26"),
    (35, 26, "/dev/mqueue", "mqueue", "mqueue", "rw,nosuid,nodev,noexec,relatime", "0:20"),
    (32, 28, "/run/lock", "tmpfs", "tmpfs", "rw,nosuid,nodev,noexec,relatime,size=5120k,inode64", "0:27"),
    (33, 24, "/sys/fs/cgroup", "cgroup2", "cgroup2", "rw,nosuid,nodev,noexec,relatime,nsdelegate,memory_recursiveprot", "0:28"),
    (412, 28, "/run/user/1000", "tmpfs", "tmpfs", "rw,nosuid,nodev,relatime,size=1608360k,nr_inodes=402090,mode=700,uid=1000,gid=1000,inode64", "0:49"),
];

fn same_for_all(name: &str) -> Option<String> {
    Some(match name {
        "mounts" => mounts(),
        "mountinfo" => mount_info(),
        "mountstats" => {
            MOUNTS.iter().map(|x| format!("device {} mounted on {} with fstype {}\n", x.3, x.2, x.4)).collect()
        }
        "setgroups" => "allow\n".into(),
        "uid_map" | "gid_map" | "projid_map" => format!("{:10} {:10} {:10}\n", 0, 0, u32::MAX),
        "cpuset" => "/user.slice\n".into(),
        "arch_status" => "AVX512_elapsed_ms:\t-1\n".into(),
        "coredump_filter" => "00000033\n".into(),
        "autogroup" => "/autogroup-142 nice 0\n".into(),
        _ => return None,
    })
}

fn mounts() -> String {
    MOUNTS.iter().map(|x| format!("{} {} {} {} 0 0\n", x.3, x.2, x.4, x.5)).collect()
}

fn mount_info() -> String {
    let one = |x: &(u32, u32, &str, &str, &str, &str, &str)| {
        let (of, own) = x.5.split_at(x.5.find(",relatime").map_or(x.5.len(), |i| i + 9));
        let more = if own.is_empty() { String::new() } else { format!(",{}", own.trim_start_matches(',')) };
        format!("{} {} {} / {} {of} shared:{} - {} {} rw{more}\n", x.0, x.1, x.6, x.2, x.0 - 20, x.4, x.3)
    };
    MOUNTS.iter().map(one).collect()
}

fn limits(l: &[(u64, u64); 16]) -> String {
    let mut s = format!("{:<26}{:<21}{:<21}{:<10}\n", "Limit", "Soft Limit", "Hard Limit", "Units");
    let show = |v: u64| if v == u64::MAX { "unlimited".into() } else { v.to_string() };
    for ((name, unit), l) in LIMITS.iter().zip(l) {
        let _ = writeln!(s, "{name:<26}{:<21}{:<21}{unit:<10}", show(l.0), show(l.1));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::Os;
    use crate::world::World;
    use pretend_core::{cpu::Cpu, mem::Mem};

    #[test]
    fn every_machine_has_its_own_process_numbers() {
        let of = |seed| {
            let mut p = Pfs::default();
            let first = p.renumber(&Owner::new(false, seed, None));
            (p, first)
        };
        let (usual, first) = of(1);
        assert_eq!((usual.numbers, first), (GHOSTS.map(|g| g.pid), FIRST));
        let mut seen = std::collections::BTreeSet::new();
        for seed in 2..100 {
            let ((p, first), again) = (of(seed), of(seed));
            assert_eq!((p.numbers, first), (again.0.numbers, again.1));
            assert!(p.numbers[..2] == [1, 2] && p.numbers.windows(2).all(|n| n[0] < n[1]) && p.shell() < first);
            assert!(p.ghosts().all(|g| g.parent == 0 || p.ghost(g.parent).is_some()));
            assert!(p.ghosts().all(|g| g.group == g.pid || g.pid == KTHREADD));
            assert_eq!(p.ghost(p.shell()).unwrap().name, "bash");
            assert!(seen.insert(p.numbers), "{seed}")
        }
    }

    #[test]
    fn files_of_listed_processes_agree() {
        for seed in [1, 7] {
            let mut k = Linux::default();
            let m = Machine::new(Mem::new(), Os::Bare, World::of(Owner::new(false, seed, None), false));
            k.pfs.renumber(&m.sys.world.me);
            let text = |g: &Ghost, name: &str| String::from_utf8(k.ghost_text(&m, g, name).ok().unwrap()).unwrap();
            let bash = k.pfs.ghost(k.pfs.shell()).unwrap();
            let up = k.pfs.ghost(bash.parent).unwrap();
            assert!(text(&bash, "status").contains(&format!("\nPid:\t{}\nPPid:\t{}\n", bash.pid, up.pid)));
            assert!(text(&bash, "stat").starts_with(&format!("{} (bash) S {} {} ", bash.pid, up.pid, bash.pid)));
            assert_eq!(text(&up, "children"), format!("{} ", bash.pid));
            assert!(text(&bash, "syscall").starts_with("61 ") && text(&up, "syscall").starts_with("232 "))
        }
    }

    #[test]
    fn numbers_of_memory_agree() {
        for seed in [1, 7, 8] {
            let mut k = Linux::default();
            let mut m = Machine::new(Mem::new(), Os::Bare, World::of(Owner::new(false, seed, None), false));
            let mut read = |name: &str| -> BTreeMap<String, u64> {
                let text = k.system_text(&mut m, name).ok().unwrap();
                let row = |l: &str| {
                    let mut w = l.split_whitespace();
                    Some((w.next()?.trim_end_matches(':').to_string(), w.next()?.parse::<u64>().ok()?))
                };
                text.lines().filter_map(row).collect()
            };
            let (kb, pages) = (read("/meminfo"), read("/vmstat"));
            for (a, b) in [
                ("MemFree", "nr_free_pages"),
                ("Active(anon)", "nr_zone_active_anon"),
                ("Active(file)", "nr_zone_active_file"),
                ("Inactive(file)", "nr_zone_inactive_file"),
                ("Mlocked", "nr_mlock"),
                ("Dirty", "nr_dirty"),
            ] {
                assert_eq!(kb[a], 4 * pages[b], "{seed} {a}")
            }
            assert_eq!(kb["Active"], kb["Active(anon)"] + kb["Active(file)"], "{seed}");
            assert_eq!(kb["Slab"], kb["SReclaimable"] + kb["SUnreclaim"], "{seed}");
            assert_eq!((kb["MemFree"], kb["Active"]) == (9_213_992, 3_204_112), seed == 1, "{seed}")
        }
    }

    /// Feature bits: leaf, subleaf, register (eax 0, ecx 1, edx 2, ebx 3), then bit and name. `pku`
    /// is left out because this kernel does not use it.
    const BITS: &[(u32, u32, usize, &str)] = &[
        (1, 0, 2, "0 fpu 2 de 4 tsc 5 msr 6 pae 8 cx8 11 sep 13 pge 15 cmov 16 pat 17 pse36 19 clflush 23 mmx 24 fxsr 25 sse 26 sse2 28 ht"),
        (
            1,
            0,
            1,
            "0 pni 1 pclmulqdq 9 ssse3 12 fma 13 cx16 17 pcid 19 sse4_1 20 sse4_2 21 x2apic 22 movbe 23 popcnt 25 aes 26 xsave 28 avx 29 f16c 30 rdrand 31 hypervisor",
        ),
        (
            7,
            0,
            3,
            "0 fsgsbase 3 bmi1 5 avx2 8 bmi2 9 erms 16 avx512f 18 rdseed 19 adx 23 clflushopt 24 clwb 29 sha_ni",
        ),
        (7, 0, 1, "2 umip 5 waitpkg 8 gfni 9 vaes 10 vpclmulqdq 22 rdpid 27 movdiri 28 movdir64b"),
        (7, 0, 2, "4 fsrm 14 serialize"),
        (7, 1, 0, "4 avx_vnni"),
        (0xd, 1, 0, "0 xsaveopt 1 xsavec 2 xgetbv1 3 xsaves"),
        (0x8000_0001, 0, 1, "0 lahf_lm 5 abm 8 3dnowprefetch"),
        (0x8000_0001, 0, 2, "11 syscall 20 nx 26 pdpe1gb 27 rdtscp 29 lm"),
    ];

    #[test]
    fn features_are_those_of_cpuid() {
        for (avx, avx512) in [(true, false), (false, false), (true, true)] {
            let mut c = Cpu::new(Mem::new());
            (c.profile.avx, c.profile.avx512) = (avx, avx512);
            c.map(0x1000, 0x1000, 7, Back::Zero, 0, 0, 0x1000);
            c.write(0x1000, &[0x0f, 0xa2, 0xeb, 0xfe]).unwrap();
            let text = flags(&c.profile);
            let told: Vec<&str> = text.split(' ').collect();
            for (leaf, sub, reg, names) in BITS {
                (c.regs.r[0], c.regs.r[1], c.regs.pc) = (*leaf as u64, *sub as u64, 0x1000);
                c.run(c.icount + 1);
                let names: Vec<&str> = names.split(' ').collect();
                for p in names.chunks(2) {
                    let has = c.regs.r[*reg] >> p[0].parse::<u32>().unwrap() & 1 != 0;
                    assert_eq!(told.contains(&p[1]), has, "{} with avx {avx}", p[1])
                }
            }
        }
    }
}
