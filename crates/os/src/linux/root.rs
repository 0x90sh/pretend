//! The file system of a Linux program: read-only system directories of a real installation, and
//! generated files wherever the real ones would identify the user.

use crate::md5::md5;
use crate::owner::Owner;
use crate::tls::cert;
use crate::vfs::{Data, HostFile, Id, Kind, Node, Vfs};
use crate::world::World;
use std::path::Path;
use std::sync::Arc;

pub const SYSTEM: &[&str] = &[
    "/bin",
    "/sbin",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/usr/bin",
    "/usr/sbin",
    "/usr/lib",
    "/usr/lib32",
    "/usr/lib64",
    "/usr/libexec",
    "/usr/include",
    "/usr/share",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/alternatives",
    "/etc/python3",
    "/etc/perl",
    "/etc/terminfo",
    "/var/lib/dpkg",
];

/// Paths that identify the user or the computer, or are secret. They must never enter the machine.
pub const PRIVATE: &[&str] =
    &["/etc/environment", "/etc/localtime", "/etc/ssl/private", "/etc/ssl/certs", "/etc/hostname", "/etc/machine-id"];

pub fn from_host(root: &Path, which: &[&str]) -> Vfs {
    let mut v = Vfs::new(false);
    for w in which {
        let host = root.join(w.trim_start_matches('/'));
        put_host(&mut v, &host, w);
    }
    settings(&mut v, root);
    packaged(&mut v, root);
    v
}

/// Adds configuration files that still match the checksum in the package database, so that nothing
/// edited by the user gets in.
fn packaged(v: &mut Vfs, root: &Path) {
    let list = std::fs::read(root.join("var/lib/dpkg/status")).unwrap_or_default();
    for line in String::from_utf8_lossy(&list).lines().filter(|l| l.starts_with(" /etc/")) {
        let mut words = line.split_whitespace();
        let (Some(path), Some(sum), None) = (words.next(), words.next(), words.next()) else { continue };
        let host = root.join(path.trim_start_matches('/'));
        let Some(n) = node(&host).filter(|n| matches!(n.kind, Kind::File(_)) && n.mode & 4 != 0 && n.len() < 1 << 20)
        else {
            continue;
        };
        if v.find(path).is_none() && std::fs::read(&host).is_ok_and(|b| md5(&b) == sum) {
            v.newest = v.newest.max(n.times[0]);
            let _ = v.put(path, n);
        }
    }
}

pub fn other_libs(v: &mut Vfs, root: &Path, folder: &str) {
    let to = format!("/usr/lib/{folder}");
    let from = root.join(format!("usr/{folder}/lib"));
    if v.find(&format!("{to}/libc.so.6")).is_some() || !from.is_dir() {
        return;
    }
    let Some(dir) = put_host(v, &from, &to) else { return };
    for e in std::fs::read_dir(root.join(format!("usr/{folder}/lib64"))).into_iter().flatten().flatten() {
        if e.file_type().is_ok_and(|t| t.is_file()) {
            put_host(v, &e.path(), &format!("{to}/{}", e.file_name().to_string_lossy()));
        }
    }
    let names: Vec<String> = v
        .list(dir)
        .iter()
        .map(|e| String::from_utf8_lossy(&e.name).into_owned())
        .filter(|n| n.starts_with("ld") && n.contains(".so."))
        .collect();
    for path in names.iter().flat_map(|n| [format!("/lib/{n}"), format!("/lib64/{n}")]) {
        if v.find(&path).is_none() {
            let n = path.rsplit('/').next().unwrap();
            let _ = v.put(&path, Node::new(Kind::Link(format!("{to}/{n}").into_bytes().into()), 0o777));
        }
    }
}

fn settings(v: &mut Vfs, root: &Path) {
    let mut wanted = std::collections::BTreeSet::new();
    let mut todo: Vec<Id> = v.find("/usr").into_iter().collect();
    while let Some(dir) = todo.pop() {
        for e in v.list(dir) {
            match v.get(e.id).map(|n| &n.kind) {
                Some(Kind::Dir(_)) => todo.push(e.id),
                Some(Kind::Link(to)) if to.starts_with(b"/etc/") && !to.windows(2).any(|w| w == b"..") => {
                    wanted.insert(String::from_utf8_lossy(to).into_owned());
                }
                _ => {}
            }
        }
    }
    for path in wanted.iter().filter(|p| !PRIVATE.iter().any(|x| Path::new(p).starts_with(x))) {
        let host = root.join(path.trim_start_matches('/'));
        let n = node(&host).filter(|n| matches!(n.kind, Kind::File(_)) && n.mode & 4 != 0);
        if let (Some(n), None) = (n, v.find(path)) {
            let _ = v.put(path, n);
        }
    }
}

pub fn put_host(v: &mut Vfs, host: &Path, path: &str) -> Option<Id> {
    let n = node(host)?;
    let dir = n.is_dir();
    v.newest = v.newest.max(n.times[0]);
    let id = v.put(path, n).ok()?;
    if dir {
        fill(v, id, host, 0, disk(host))
    }
    Some(id)
}

fn node(host: &Path) -> Option<Node> {
    let md = std::fs::symlink_metadata(host).ok()?;
    let t = md.file_type();
    let mut n = if t.is_symlink() {
        let to = std::fs::read_link(host).ok()?;
        Node::new(Kind::Link(to.to_string_lossy().replace('\\', "/").into_bytes().into()), 0o777)
    } else if t.is_dir() {
        Node::dir(0o755)
    } else if t.is_file() {
        Node::new(Kind::File(Data::Host(Arc::new(HostFile::new(host.to_path_buf(), md.len())))), 0o755)
    } else {
        return None;
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        n.mode = md.permissions().mode() & 0o7777;
    }
    let made = md.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok());
    n.times = [made.map_or(0, |d| d.as_nanos() as u64); 4];
    Some(n)
}

fn disk(host: &Path) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(host).map_or(0, |m| m.dev())
    }

    #[cfg(not(unix))]
    {
        let _ = host;
        0
    }
}

fn fill(v: &mut Vfs, dir: Id, host: &Path, depth: u32, on: u64) {
    let Ok(list) = std::fs::read_dir(host) else { return };
    let mut names: Vec<_> = list.flatten().map(|e| e.file_name()).collect();
    names.sort();
    for name in names {
        let h = host.join(&name);
        let Some(n) = node(&h) else { continue };
        let sub = n.is_dir();
        if sub && disk(&h) != on {
            continue;
        }
        v.newest = v.newest.max(n.times[0]);
        if let Ok(id) = v.add(dir, name.to_string_lossy().as_bytes(), n) {
            if sub && depth < 24 {
                fill(v, id, &h, depth + 1, on)
            }
        }
    }
}

fn release(v: &mut Vfs) {
    const OWN: &str = "PRETTY_NAME=\"Ubuntu 24.04.2 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nVERSION=\"24.04.2 LTS (Noble Numbat)\"\n\
                       VERSION_CODENAME=noble\nID=ubuntu\nID_LIKE=debian\n";
    let theirs = v
        .find("/usr/lib/os-release")
        .and_then(|id| v.get(id)?.data())
        .map(|d| String::from_utf8_lossy(&d.whole()).into_owned());
    let text = theirs.clone().unwrap_or(OWN.into());
    let field = |name: &str| {
        text.lines().find_map(|l| l.strip_prefix(name)?.strip_prefix('=')).unwrap_or("").trim_matches('"').to_string()
    };
    let (name, full) = (field("NAME"), field("PRETTY_NAME"));
    let lsb = format!(
        "DISTRIB_ID={name}\nDISTRIB_RELEASE={}\nDISTRIB_CODENAME={}\nDISTRIB_DESCRIPTION=\"{full}\"\n",
        field("VERSION_ID"),
        field("VERSION_CODENAME")
    );
    let _ = v.put("/etc/lsb-release", Node::file(lsb.into(), 0o644));
    let _ = v.put("/etc/issue", Node::file(format!("{full} \\n \\l\n\n").into(), 0o644));
    let own = match theirs {
        Some(_) => Node::new(Kind::Link(b"../usr/lib/os-release".as_slice().into()), 0o777),
        None => Node::file(OWN.into(), 0o644),
    };
    let _ = v.put("/etc/os-release", own);
    let vendor = field("ID");
    if v.find(&format!("/etc/dpkg/origins/{vendor}")).is_some() {
        let _ = v.put("/etc/dpkg/origins/default", Node::new(Kind::Link(vendor.into_bytes().into()), 0o777));
    }
}

pub fn basics(v: &mut Vfs) {
    release(v);
    let mut text = |p: &str, t: &str| {
        let _ = v.put(p, Node::file(t.as_bytes().to_vec(), 0o644));
    };
    text(
        "/etc/passwd",
        "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
         nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n",
    );
    text("/etc/resolv.conf", "nameserver 192.168.1.1\n");
    text(
        "/etc/nsswitch.conf",
        "passwd: files\ngroup: files\nshadow: files\nhosts: files dns\nservices: files\nprotocols: files\n",
    );
    text("/etc/timezone", "Etc/UTC\n");
    text("/etc/host.conf", "multi on\n");
    text("/etc/networks", "default 0.0.0.0\nloopback 127.0.0.0\nlink-local 169.254.0.0\n");
    text("/etc/shells", "/bin/sh\n/usr/bin/sh\n/bin/bash\n/usr/bin/bash\n/bin/dash\n/usr/bin/dash\n");
    text(
        "/etc/environment",
        "PATH=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin\"\n",
    );
    text("/etc/default/apport", "enabled=0\n");
    text(
        "/etc/fonts/fonts.conf",
        "<?xml version=\"1.0\"?>\n<!DOCTYPE fontconfig SYSTEM \"urn:fontconfig:fonts.dtd\">\n<fontconfig>\n\t<dir>/usr/share/fonts</dir>\n\
         \t<cachedir>/var/cache/fontconfig</cachedir>\n\t<cachedir prefix=\"xdg\">fontconfig</cachedir>\n</fontconfig>\n",
    );
    text("/etc/debian_version", "trixie/sid\n");
    text(
        "/etc/protocols",
        "ip\t0\tIP\nicmp\t1\tICMP\nigmp\t2\tIGMP\ntcp\t6\tTCP\nudp\t17\tUDP\ndccp\t33\tDCCP\nipv6\t41\tIPv6\n\
         gre\t47\tGRE\nesp\t50\tIPSEC-ESP\nah\t51\tIPSEC-AH\nipv6-icmp\t58\tIPv6-ICMP\nsctp\t132\tSCTP\nudplite\t136\tUDPLite\n",
    );
    text(
        "/etc/services",
        "echo\t\t7/tcp\necho\t\t7/udp\ndiscard\t\t9/tcp\t\tsink null\ndiscard\t\t9/udp\t\tsink null\ndaytime\t\t13/tcp\nftp-data\t20/tcp\n\
         ftp\t\t21/tcp\nssh\t\t22/tcp\ntelnet\t\t23/tcp\nsmtp\t\t25/tcp\t\tmail\ntime\t\t37/tcp\t\ttimserver\ndomain\t\t53/tcp\ndomain\t\t53/udp\n\
         bootps\t\t67/udp\nbootpc\t\t68/udp\ntftp\t\t69/udp\nhttp\t\t80/tcp\t\twww\nkerberos\t88/tcp\nkerberos\t88/udp\npop3\t\t110/tcp\t\tpop-3\n\
         sunrpc\t\t111/tcp\nsunrpc\t\t111/udp\nntp\t\t123/udp\nnetbios-ssn\t139/tcp\nimap2\t\t143/tcp\t\timap\nsnmp\t\t161/udp\nirc\t\t194/tcp\n\
         ldap\t\t389/tcp\nldap\t\t389/udp\nhttps\t\t443/tcp\nhttps\t\t443/udp\nmicrosoft-ds\t445/tcp\nsubmission\t587/tcp\nldaps\t\t636/tcp\n\
         domain-s\t853/tcp\nimaps\t\t993/tcp\npop3s\t\t995/tcp\nsocks\t\t1080/tcp\nmysql\t\t3306/tcp\npostgresql\t5432/tcp\nx11\t\t6000/tcp\n\
         redis\t\t6379/tcp\nhttp-alt\t8080/tcp\n",
    );
    let mut n = Node::file(b"root:*:20148:0:99999:7:::\n".to_vec(), 0o640);
    n.gid = 42;
    let _ = v.put("/etc/shadow", n);
    for (p, dev, mode) in [
        ("null", 0x103, 0o666),
        ("zero", 0x105, 0o666),
        ("full", 0x107, 0o666),
        ("random", 0x108, 0o666),
        ("urandom", 0x109, 0o666),
        ("tty", 0x500, 0o666),
        ("ptmx", 0x502, 0o666),
        ("pts/ptmx", 0x502, 0),
        ("console", 0x501, 0o600),
        ("mem", 0x101, 0o640),
        ("kmsg", 0x10b, 0o640),
    ] {
        let gid = if matches!(p, "tty" | "ptmx") { 5 } else { 0 };
        let _ = v.put(&format!("/dev/{p}"), Node { gid, ..Node::new(Kind::Special(dev), mode) });
    }
    for (p, to) in [
        ("/dev/fd", "/proc/self/fd"),
        ("/dev/stdin", "/proc/self/fd/0"),
        ("/dev/stdout", "/proc/self/fd/1"),
        ("/dev/stderr", "/proc/self/fd/2"),
        ("/etc/mtab", "../proc/self/mounts"),
        ("/etc/localtime", "/usr/share/zoneinfo/Etc/UTC"),
        ("/var/run", "/run"),
        ("/var/lock", "/run/lock"),
    ] {
        let _ = v.put(p, Node::new(Kind::Link(to.as_bytes().into()), 0o777));
    }
    for (p, mode, uid) in [
        ("/tmp", 0o1777, 0),
        ("/var/tmp", 0o1777, 0),
        ("/dev/shm", 0o1777, 0),
        ("/dev/pts", 0o755, 0),
        ("/dev/mqueue", 0o1777, 0),
        ("/run/lock", 0o1777, 0),
        ("/run/user", 0o755, 0),
        ("/usr/local/bin", 0o755, 0),
        ("/usr/local/lib", 0o755, 0),
        ("/opt", 0o755, 0),
        ("/mnt", 0o755, 0),
        ("/srv", 0o755, 0),
        ("/boot", 0o755, 0),
        ("/var/log", 0o775, 0),
        ("/var/lib", 0o755, 0),
        ("/var/cache", 0o755, 0),
        ("/lost+found", 0o700, 0),
        ("/root", 0o700, 0),
        ("/run/user/1000", 0o700, 1000),
        ("/proc", 0o555, 0),
        ("/sys", 0o555, 0),
    ] {
        let mut n = Node::dir(mode);
        (n.uid, n.gid) = (uid, uid);
        let _ = v.put(p, n);
    }
}

pub fn person(w: &mut World) {
    let (me, host, v) = (w.me.clone(), w.host.clone(), &mut w.files);
    let (user, name) = (&me.user, me.name());
    let passwd = v
        .find("/etc/passwd")
        .and_then(|i| Some(String::from_utf8_lossy(&v.get(i)?.data()?.whole()).into_owned()))
        .unwrap_or_default();
    for (p, t) in [
        ("/etc/passwd", format!("{passwd}{user}:x:1000:1000:{name}:/home/{user}:/bin/bash\n")),
        ("/etc/group", format!("root:x:0:\ndaemon:x:1:\nsudo:x:27:{user}\nnogroup:x:65534:\n{user}:x:1000:\n")),
        ("/etc/hosts", format!("127.0.0.1 localhost\n127.0.1.1 {host}\n::1 localhost ip6-localhost\n")),
        ("/etc/hostname", format!("{host}\n")),
        ("/etc/machine-id", format!("{:032x}\n", me.machine)),
    ] {
        let _ = v.put(p, Node::file(t.into_bytes(), 0o644));
    }
    trust(v, me.chance);
    let _ = v.put(&format!("/home/{user}"), Node { uid: 1000, gid: 1000, ..Node::dir(0o750) });
}

fn trust(v: &mut Vfs, chance: u64) {
    let issuer = cert::Issuer::of(chance);
    let (ours, (file, link)) = (issuer.pem(), issuer.files());
    let mut lists = vec!["/etc/ssl/certs/ca-certificates.crt"];
    if v.find("/usr/lib64/libc.so.6").is_some() && v.find("/usr/lib/x86_64-linux-gnu").is_none() {
        lists.push("/etc/pki/tls/certs/ca-bundle.crt")
    }
    for p in lists {
        let mut all = v.find(p).and_then(|id| Some(v.get(id)?.data()?.whole().to_vec())).unwrap_or_default();
        if !all.is_empty() && !all.ends_with(b"\n") {
            all.push(b'\n')
        }
        all.extend(ours.as_bytes());
        let _ = v.put(p, Node::file(all, 0o644));
    }
    let _ = v.put(&format!("/etc/ssl/certs/{file}"), Node::file(ours.into_bytes(), 0o644));
    let _ = v.put(&format!("/etc/ssl/certs/{link}"), Node::new(Kind::Link(file.as_bytes().into()), 0o777));
}

pub fn default_env(me: &Owner) -> Vec<Vec<u8>> {
    let user = &me.user;
    [
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into(),
        format!("HOME=/home/{user}"),
        format!("USER={user}"),
        format!("LOGNAME={user}"),
        "SHELL=/bin/bash".into(),
        "LANG=C.UTF-8".into(),
        "TERM=xterm-256color".into(),
    ]
    .map(String::into_bytes)
    .into()
}
