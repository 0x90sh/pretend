//! Formats system calls: names, arguments, error numbers.

use super::abi::{self, Abi, Of, Turn, ALL};
use super::calls;
use super::order::Order;
use crate::machine::{Arg, Machine};
use pretend_core::Cpu;
use std::collections::HashMap;
use std::sync::OnceLock;

pub struct Row {
    pub name: &'static str,
    pub own: &'static str,
    pub args: Vec<(&'static str, &'static str)>,
    pub f: Option<calls::F>,
    pub wide: &'static [usize],
    pub turns: Vec<(usize, Turn)>,
}

impl Row {
    fn new(name: &'static str, own: &'static str, args: Vec<(&'static str, &'static str)>) -> Row {
        let turns = args.iter().enumerate().filter_map(|(i, a)| Some((i, Turn::of(a.1)?))).collect();
        Row {
            name,
            own,
            args,
            f: calls::find(if own == "mmap_bytes" { own } else { name }),
            wide: abi::wide_at(own),
            turns,
        }
    }
}

const OWN: [(&str, &str); 3] =
    [("fadvise_first", "fadvise64_64"), ("sync_file_range2", "sync_file_range"), ("mmap_bytes", "mmap")];

fn rows() -> &'static [HashMap<u32, Row>; ALL.len()] {
    static T: OnceLock<[HashMap<u32, Row>; ALL.len()]> = OnceLock::new();
    T.get_or_init(|| {
        let lines = |t: &'static str| t.lines().filter(|l| !l.starts_with('#') && !l.is_empty());
        let mut t = [const { None }; ALL.len()].map(|_: Option<()>| HashMap::new());
        let mut known = HashMap::new();
        for l in lines(include_str!("table.txt")) {
            let mut w = l.split(' ');
            let nr = [w.next().unwrap(), w.next().unwrap()];
            let name = w.next().unwrap();
            let args: Vec<_> = w.map(|a| a.split_once(':').unwrap()).collect();
            for (m, n) in t.iter_mut().zip(nr) {
                if let Ok(n) = n.parse() {
                    m.insert(n, Row::new(name, name, args.clone()));
                }
            }
            known.insert(name, args);
        }
        let text = include_str!("numbers.txt");
        let head: Vec<&str> = text.lines().next().unwrap().rsplit("name ").next().unwrap().split(' ').collect();
        for l in lines(text) {
            let w: Vec<&'static str> = l.split(' ').collect();
            let own = w[0];
            let name = OWN.iter().find(|x| x.0 == own).map_or(own, |x| x.1);
            for (a, m) in ALL.iter().zip(&mut t).filter(|x| !x.0.is_x86()) {
                let n = head.iter().position(|h| *h == a.column).and_then(|i| w[1 + i].parse().ok());
                if let (Some(n), Some(args)) = (n, known.get(name)) {
                    let args = if own == "pipe" && a.pipe_in_regs() { vec![] } else { args.clone() };
                    m.insert(n, Row::new(name, own, args));
                }
            }
        }
        t
    })
}

pub fn row(a: &Abi, nr: u32) -> Option<&'static Row> {
    rows()[a.number()].get(&nr)
}

pub fn named(a: &Abi, name: &str) -> Option<&'static Row> {
    rows()[a.number()].values().find(|r| r.name == name)
}

const ERR: &[(i32, &str)] = &[
    (1, "EPERM"),
    (2, "ENOENT"),
    (3, "ESRCH"),
    (4, "EINTR"),
    (5, "EIO"),
    (6, "ENXIO"),
    (7, "E2BIG"),
    (8, "ENOEXEC"),
    (9, "EBADF"),
    (10, "ECHILD"),
    (11, "EAGAIN"),
    (12, "ENOMEM"),
    (13, "EACCES"),
    (14, "EFAULT"),
    (16, "EBUSY"),
    (17, "EEXIST"),
    (18, "EXDEV"),
    (19, "ENODEV"),
    (20, "ENOTDIR"),
    (21, "EISDIR"),
    (22, "EINVAL"),
    (23, "ENFILE"),
    (24, "EMFILE"),
    (25, "ENOTTY"),
    (26, "ETXTBSY"),
    (27, "EFBIG"),
    (28, "ENOSPC"),
    (29, "ESPIPE"),
    (30, "EROFS"),
    (31, "EMLINK"),
    (32, "EPIPE"),
    (33, "EDOM"),
    (34, "ERANGE"),
    (36, "ENAMETOOLONG"),
    (38, "ENOSYS"),
    (39, "ENOTEMPTY"),
    (40, "ELOOP"),
    (61, "ENODATA"),
    (75, "EOVERFLOW"),
    (88, "ENOTSOCK"),
    (89, "EDESTADDRREQ"),
    (90, "EMSGSIZE"),
    (91, "EPROTOTYPE"),
    (92, "ENOPROTOOPT"),
    (93, "EPROTONOSUPPORT"),
    (94, "ESOCKTNOSUPPORT"),
    (95, "EOPNOTSUPP"),
    (97, "EAFNOSUPPORT"),
    (98, "EADDRINUSE"),
    (99, "EADDRNOTAVAIL"),
    (100, "ENETDOWN"),
    (101, "ENETUNREACH"),
    (103, "ECONNABORTED"),
    (104, "ECONNRESET"),
    (105, "ENOBUFS"),
    (106, "EISCONN"),
    (107, "ENOTCONN"),
    (109, "ETOOMANYREFS"),
    (110, "ETIMEDOUT"),
    (111, "ECONNREFUSED"),
    (112, "EHOSTDOWN"),
    (113, "EHOSTUNREACH"),
    (114, "EALREADY"),
    (115, "EINPROGRESS"),
];

pub fn err_name(e: i32) -> &'static str {
    ERR.iter().find(|x| x.0 == e).map_or("E?", |x| x.1)
}

const SIG: [&str; 32] = [
    "0",
    "SIGHUP",
    "SIGINT",
    "SIGQUIT",
    "SIGILL",
    "SIGTRAP",
    "SIGABRT",
    "SIGBUS",
    "SIGFPE",
    "SIGKILL",
    "SIGUSR1",
    "SIGSEGV",
    "SIGUSR2",
    "SIGPIPE",
    "SIGALRM",
    "SIGTERM",
    "SIGSTKFLT",
    "SIGCHLD",
    "SIGCONT",
    "SIGSTOP",
    "SIGTSTP",
    "SIGTTIN",
    "SIGTTOU",
    "SIGURG",
    "SIGXCPU",
    "SIGXFSZ",
    "SIGVTALRM",
    "SIGPROF",
    "SIGWINCH",
    "SIGIO",
    "SIGPWR",
    "SIGSYS",
];

pub fn sig_name(s: u32) -> String {
    match SIG.get(s as usize) {
        Some(n) => n.to_string(),
        None => format!("SIGRT{s}"),
    }
}

fn visible(c: char) -> bool {
    matches!(c, ' '..='~') || c as u32 > 0xa0 && c.escape_debug().len() == 1
}

pub fn quote(b: &[u8], max: usize) -> String {
    let mut s = String::from("\"");
    for part in b[..b.len().min(max)].utf8_chunks() {
        for c in part.valid().chars() {
            match c {
                '\n' => s.push_str("\\n"),
                '\r' => s.push_str("\\r"),
                '\t' => s.push_str("\\t"),
                '"' => s.push_str("\\\""),
                '\\' => s.push_str("\\\\"),
                _ if visible(c) => s.push(c),
                _ => c.encode_utf8(&mut [0; 4]).bytes().for_each(|c| s.push_str(&format!("\\x{c:02x}"))),
            }
        }
        part.invalid().iter().for_each(|c| s.push_str(&format!("\\x{c:02x}")))
    }
    s.push('"');
    if b.len() > max {
        s.push_str(&format!("... ({})", b.len()))
    }
    s
}

pub fn data(b: &[u8], max: usize, all: u64) -> String {
    let b = &b[..b.len().min(max)];
    let odd: usize = b
        .utf8_chunks()
        .map(|p| {
            p.invalid().len()
                + p.valid()
                    .chars()
                    .filter(|c| !visible(*c) && !matches!(c, '\n' | '\r' | '\t'))
                    .map(char::len_utf8)
                    .sum::<usize>()
        })
        .sum();
    if odd * 4 <= b.len() {
        return quote(b, max) + &if all > b.len() as u64 { format!("... ({all})") } else { String::new() };
    }
    let k = b.len().min(24);
    let hex: Vec<String> = b[..k].iter().map(|c| format!("{c:02x}")).collect();
    let more = if all > k as u64 { format!(" ... ({all})") } else { String::new() };
    format!("<{}{more}>", hex.join(" "))
}

fn names(mut v: u64, t: &[(u64, &str)], zero: &str) -> String {
    let mut s: Vec<String> = vec![];
    for (m, n) in t {
        if *m != 0 && v & m == *m {
            s.push(n.to_string());
            v &= !m
        }
    }
    if v != 0 {
        s.push(format!("{v:#x}"))
    }
    if s.is_empty() {
        zero.into()
    } else {
        s.join("|")
    }
}

fn one(c: &mut Cpu, kind: &str, v: u64, all: &[u64; 6]) -> String {
    let int = v as i32;
    match kind {
        "d" => (v as i64).to_string().replace(&u32::MAX.to_string(), "-1"),
        "limit" => RLIMIT.get(v as usize).map_or(v.to_string(), |n| format!("RLIMIT_{n}")),
        "may" => names(v, &[(4, "R_OK"), (2, "W_OK"), (1, "X_OK")], "F_OK"),
        "u" | "how" | "fcntl" | "level" | "option" | "mask" => v.to_string(),
        "x" => format!("{v:#x}"),
        "p" if v == 0 => "NULL".into(),
        "p" => format!("{v:#x}"),
        "o" => format!("{v:#o}"),
        "fd" => int.to_string(),
        "at" if int == -100 => "AT_FDCWD".into(),
        "at" => int.to_string(),
        "s" if v == 0 => "NULL".into(),
        "s" => {
            let mut b = [0u8; 200];
            let n = c.peek(v, &mut b);
            if n == 0 {
                return format!("{v:#x} (not readable)");
            }
            let end = b[..n].iter().position(|x| *x == 0).unwrap_or(n);
            quote(&b[..end], 120)
        }
        k if k.starts_with("b:") => {
            let len = all[k[2..].parse::<usize>().unwrap_or(0) % 6];
            let mut b = vec![0u8; len.min(48) as usize];
            let n = c.peek(v, &mut b);
            data(&b[..n], 48, len)
        }
        "open" => {
            let how = ["O_RDONLY", "O_WRONLY", "O_RDWR", "O_ACCMODE"][v as usize & 3];
            let t = [
                (0x40, "O_CREAT"),
                (0x80, "O_EXCL"),
                (0x100, "O_NOCTTY"),
                (0x200, "O_TRUNC"),
                (0x400, "O_APPEND"),
                (0x800, "O_NONBLOCK"),
                (0x410000, "O_TMPFILE"),
                (0x10000, "O_DIRECTORY"),
                (0x20000, "O_NOFOLLOW"),
                (0x80000, "O_CLOEXEC"),
                (0x200000, "O_PATH"),
            ];
            let rest = names(v & !3, &t, "");
            if rest.is_empty() {
                how.into()
            } else {
                format!("{how}|{rest}")
            }
        }
        "prot" => names(v, &[(1, "PROT_READ"), (2, "PROT_WRITE"), (4, "PROT_EXEC")], "PROT_NONE"),
        "map" => {
            let t = [
                (3, "MAP_SHARED_VALIDATE"),
                (1, "MAP_SHARED"),
                (2, "MAP_PRIVATE"),
                (0x100000, "MAP_FIXED_NOREPLACE"),
                (0x10, "MAP_FIXED"),
                (0x20, "MAP_ANONYMOUS"),
                (0x40, "MAP_32BIT"),
                (0x100, "MAP_GROWSDOWN"),
                (0x800, "MAP_DENYWRITE"),
                (0x4000, "MAP_NORESERVE"),
                (0x8000, "MAP_POPULATE"),
                (0x20000, "MAP_STACK"),
                (0x40000, "MAP_HUGETLB"),
            ];
            names(v, &t, "0")
        }
        "sig" => sig_name(v as u32),
        "clock" => {
            let t = [
                "CLOCK_REALTIME",
                "CLOCK_MONOTONIC",
                "CLOCK_PROCESS_CPUTIME_ID",
                "CLOCK_THREAD_CPUTIME_ID",
                "CLOCK_MONOTONIC_RAW",
                "CLOCK_REALTIME_COARSE",
                "CLOCK_MONOTONIC_COARSE",
                "CLOCK_BOOTTIME",
            ];
            t.get(v as usize).map_or(v.to_string(), |s| s.to_string())
        }
        "whence" => ["SEEK_SET", "SEEK_CUR", "SEEK_END", "SEEK_DATA", "SEEK_HOLE"]
            .get(v as usize)
            .map_or(v.to_string(), |s| s.to_string()),
        "family" => match v {
            1 => "AF_UNIX".into(),
            2 => "AF_INET".into(),
            10 => "AF_INET6".into(),
            16 => "AF_NETLINK".into(),
            17 => "AF_PACKET".into(),
            _ => v.to_string(),
        },
        "sock" => {
            let k = ["0", "SOCK_STREAM", "SOCK_DGRAM", "SOCK_RAW"].get(v as usize & 15).copied().unwrap_or("?");
            let rest = names(v & !15, &[(0x80000, "SOCK_CLOEXEC"), (0x800, "SOCK_NONBLOCK")], "");
            if rest.is_empty() {
                k.into()
            } else {
                format!("{k}|{rest}")
            }
        }
        "futex" => {
            let t = [
                "WAIT",
                "WAKE",
                "FD",
                "REQUEUE",
                "CMP_REQUEUE",
                "WAKE_OP",
                "LOCK_PI",
                "UNLOCK_PI",
                "TRYLOCK_PI",
                "WAIT_BITSET",
                "WAKE_BITSET",
                "WAIT_REQUEUE_PI",
                "CMP_REQUEUE_PI",
                "LOCK_PI2",
            ];
            let k = t.get(v as usize & 127).copied().unwrap_or("?");
            format!("{k}{}{}", if v & 128 != 0 { "|PRIVATE" } else { "" }, if v & 256 != 0 { "|REALTIME" } else { "" })
        }
        "got" | "time" | "words" | "stat" | "pair" | "limits" | "statfs" | "cpus" | "sysinfo" | "usage" | "int"
        | "name" | "timeval" | "statx"
            if v == 0 =>
        {
            "NULL".into()
        }
        _ => format!("{v:#x}"),
    }
}

const RLIMIT: [&str; 16] = [
    "CPU",
    "FSIZE",
    "DATA",
    "STACK",
    "CORE",
    "RSS",
    "NPROC",
    "NOFILE",
    "MEMLOCK",
    "AS",
    "LOCKS",
    "SIGPENDING",
    "MSGQUEUE",
    "NICE",
    "RTPRIO",
    "RTTIME",
];

/// `n` words of the program.
fn list(c: &mut Cpu, at: u64, n: usize, wide: bool) -> Option<Vec<u64>> {
    let o = Order::by(&c.regs);
    let w = if wide { 8 } else { 4 };
    let mut b = vec![0; n * w];
    let all = c.peek(at, &mut b) == b.len();
    all.then(|| b.chunks(w).map(|x| if wide { o.u64(x) } else { o.u32(x) as u64 }).collect())
}

fn span(c: &mut Cpu, at: u64, wide: bool) -> Option<String> {
    let mut b = [0u8; 16];
    let n = if wide { 16 } else { 8 };
    if at == 0 || c.peek(at, &mut b[..n]) < n {
        return None;
    }
    let o = Order::by(&c.regs);
    let half = |b: &[u8]| if wide { o.i64(b) } else { o.i32(b) as i64 };
    let (s, ns) = (half(&b[..n / 2]), half(&b[n / 2..n]) as i32);
    let t = format!("{s}.{ns:09}");
    Some(format!("{} s", t.trim_end_matches('0').trim_end_matches('.')))
}

pub fn after(m: &mut Machine, abi: &Abi, nr: u32, a: &[u64; 6], ret: u64, args: &mut [Arg]) {
    let o = Order::here(m);
    let Some(r) = row(abi, nr) else { return };
    if (-4095..0).contains(&(ret as i64)) {
        return;
    }
    let c = &mut m.cpu;
    let word = |c: &mut Cpu, at: u64| {
        let mut b = [0; 4];
        (c.peek(at, &mut b) == 4).then(|| o.u32(&b))
    };
    let wide = abi.bits == 64 || r.name.ends_with("64");
    if let (Some(i), Some(len)) = (r.args.iter().position(|x| x.1 == "name"), word(c, a[2])) {
        let text = super::socket::read_addr(m, a[i], len as u64).ok().and_then(|x| match x.1 {
            super::socket::Addr::Net(n) => Some(n.to_string()),
            _ => None,
        });
        if let (Some(t), Some(x)) = (text, args.get_mut(i)) {
            x.text = t
        }
        return;
    }
    let c = &mut m.cpu;
    for (i, (_, kind)) in r.args.iter().enumerate() {
        let v = a[i];
        let t = match *kind {
            _ if v == 0 => None,
            "got" => {
                let long = if r.name == "getcwd" { ret.saturating_sub(1) } else { ret };
                let mut b = vec![0; long.min(48) as usize];
                let n = c.peek(v, &mut b);
                Some(data(&b[..n], 48, long))
            }
            "time" => span(c, v, wide),
            "limits" => list(c, v, 2, wide).map(|l| {
                let max = if wide { u64::MAX } else { u32::MAX as u64 };
                let one = |x: u64| if x == max { "unlimited".to_string() } else { x.to_string() };
                format!("{{soft {}, hard {}}}", one(l[0]), one(l[1]))
            }),
            "statfs" if r.name.ends_with("64") && abi.bits != 64 => None,
            "statfs" => list(c, v, 5, abi.bits == 64).map(|l| {
                let bytes = |n: u64| n.saturating_mul(l[1]);
                format!("{{type {:#x}, {} bytes, {} bytes free}}", l[0], bytes(l[2]), bytes(l[4]))
            }),
            "statx" => {
                let mut b = [0; 48];
                let all = c.peek(v, &mut b) == b.len();
                all.then(|| format!("{{mode {:o}, {} bytes}}", o.u16(&b[28..]), o.u64(&b[40..])))
            }
            "usage" => list(c, v, 5, abi.bits == 64)
                .map(|l| format!("{{user {}.{:06} s, system {}.{:06} s, memory {} KB}}", l[0], l[1], l[2], l[3], l[4])),
            "int" => word(c, v).map(|n| (n as i32).to_string()),
            "timeval" => list(c, v, 2, abi.bits == 64).map(|l| format!("{}.{:06} s", l[0], l[1])),
            "cpus" => list(c, v, 1, abi.bits == 64).map(|l| format!("{:#x}", l[0])),
            "sysinfo" => list(c, v, 6, abi.bits == 64)
                .map(|l| format!("{{up {} s, memory {} bytes, {} free}}", l[0], l[4], l[5])),
            "pair" => word(c, v).zip(word(c, v + 4)).map(|(a, b)| format!("[{}, {}]", a as i32, b as i32)),
            "words" => {
                let mut b = [0u8; 65 * 5];
                (c.peek(v, &mut b) == b.len()).then(|| {
                    let w: Vec<String> =
                        b.chunks(65).map(|w| quote(w.split(|x| *x == 0).next().unwrap(), 65)).collect();
                    format!("{{{}}}", w.join(", "))
                })
            }
            "stat" => {
                let (mode, size) = (abi.stat_at(Of::Mode), abi.stat_at(Of::Size));
                let mut b = [0; 8];
                let size = (c.peek(v + size, &mut b) == 8).then(|| o.u64(&b));
                word(c, v + mode).zip(size).map(|(m, size)| {
                    let kinds = [
                        "?",
                        "pipe",
                        "character device",
                        "?",
                        "folder",
                        "?",
                        "block device",
                        "?",
                        "file",
                        "?",
                        "link",
                        "?",
                        "socket",
                    ];
                    let k = kinds.get(m as usize >> 12 & 15).copied().unwrap_or("?");
                    if k == "file" {
                        format!("{{file {:o}, {size} bytes}}", m & 0o7777)
                    } else {
                        format!("{{{k} {:o}}}", m & 0o7777)
                    }
                })
            }
            _ => None,
        };
        if let (Some(t), Some(a)) = (t, args.get_mut(i)) {
            a.text = t
        }
    }
}

pub fn args(m: &mut Machine, abi: &Abi, nr: u32, a: &[u64; 6]) -> Vec<Arg> {
    match row(abi, nr) {
        Some(r) => {
            r.args
                .iter()
                .enumerate()
                .map(|(i, (name, kind))| {
                    let v = a.get(i).copied().unwrap_or(0);
                    let wide = abi.bits == 64 || r.name.ends_with("64");
                    let text = match *kind {
                        "span" => span(&mut m.cpu, v, wide),
                        "sa" if v != 0 => super::socket::read_addr(m, v, a.get(i + 1).copied().unwrap_or(0))
                            .ok()
                            .and_then(|x| match x.1 {
                                super::socket::Addr::Net(n) => Some(n.to_string()),
                                super::socket::Addr::Unix(p) if !p.is_empty() => Some(quote(&p, 108)),
                                _ => None,
                            }),
                        _ => None,
                    };
                    Arg { name: (*name).into(), value: v, text: text.unwrap_or_else(|| one(&mut m.cpu, kind, v, a)) }
                })
                .collect()
        }
        None => a.iter().map(|v| Arg { name: "".into(), value: *v, text: format!("{v:#x}") }).collect(),
    }
}

pub fn line(args: &[Arg]) -> String {
    let v: Vec<String> = args
        .iter()
        .map(|a| if a.name.is_empty() { a.text.clone() } else { format!("{}={}", a.name, a.text) })
        .collect();
    v.join(", ")
}

pub fn ret(v: u64) -> String {
    let i = v as i64;
    match i {
        -4095..=-1 => format!("-1 {}", err_name(-i as i32)),
        0..=9999 => i.to_string(),
        _ => format!("{v:#x}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_whole() {
        for (a, nr, name) in [
            (0, 0, "read"),
            (1, 3, "read"),
            (0, 257, "openat"),
            (1, 102, "socketcall"),
            (2, 63, "read"),
            (3, 222, "mmap"),
            (4, 192, "mmap"),
        ] {
            assert_eq!(row(&ALL[a], nr).unwrap().name, name);
        }
        for t in rows() {
            assert!(t.len() > 300);
            assert_eq!(t.len(), t.values().map(|r| r.own).collect::<std::collections::HashSet<_>>().len())
        }
        for r in rows().iter().flat_map(|t| t.values()) {
            assert!(r.args.len() <= 6, "{}", r.name)
        }
    }

    #[test]
    fn program_text_is_quoted() {
        assert_eq!(quote(b"a\n\x1b[31m\"x", 100), "\"a\\n\\x1b[31m\\\"x\"");
        assert_eq!(quote(b"abcdef", 3), "\"abc\"... (6)");
        assert_eq!(ret(-2i64 as u64), "-1 ENOENT");
    }
}
