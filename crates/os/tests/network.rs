//! The simulated network as seen by ordinary programs of the host: names, web pages, plain
//! connections, refusals. Nothing leaves the machine, and programs that are not installed are
//! skipped.
#![cfg(target_os = "linux")]

use pretend_os::linux::{load, root};
use pretend_os::net::{Mode, Rule};
use pretend_os::vfs::Vfs;
use pretend_os::world::World;
use pretend_os::Stop;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::{Arc, OnceLock};

fn files() -> Vfs {
    static BASE: OnceLock<Vfs> = OnceLock::new();
    let make = || {
        let mut v = root::from_host(Path::new("/"), root::SYSTEM);
        root::basics(&mut v);
        v
    };
    BASE.get_or_init(make).clone()
}

fn run(mode: Mode, rules: &[Rule], line: &str) -> (String, String) {
    let mut w = World::new(false);
    w.files = files();
    root::person(&mut w);
    w.net.mode = mode;
    w.net.rules = Arc::new(rules.to_vec());
    let args = ["/bin/sh", "-c", line].map(|s| s.as_bytes().to_vec()).to_vec();
    let st = load::Start { path: "/bin/sh".into(), args, env: root::default_env(&w.me), cwd: "/home/alex".into() };
    let mut m = load::open(w, &st, 1).unwrap();
    let end = match m.run(3_000_000_000) {
        Stop::Ended => m.sys.ended.as_ref().unwrap().text.to_string(),
        s => format!("{s:?}"),
    };
    let text =
        [&m.sys.world.out[0], &m.sys.world.out[1]].map(|o| String::from_utf8_lossy(&o.whole()).into_owned()).concat();
    (text, end)
}

fn have(names: &[&str]) -> bool {
    let all = names.iter().all(|n| Path::new("/usr/bin").join(n).exists());
    if !all {
        eprintln!("skipped, {names:?} are not installed")
    }
    all
}

fn name(glob: &str, ip: Option<[u8; 4]>) -> Rule {
    Rule::Name { glob: glob.into(), ip: ip.map(Ipv4Addr::from) }
}

fn page(glob: &str, status: u16, body: &str) -> Rule {
    Rule::Http {
        glob: glob.into(),
        status,
        headers: vec![("X-From".into(), "rule".into())],
        body: Arc::new(body.as_bytes().to_vec()),
    }
}

#[test]
fn names() {
    if !have(&["getent", "python3"]) {
        return;
    }
    let rules = [name("known.test", Some([203, 0, 113, 7])), name("gone.test", None)];
    assert_eq!(run(Mode::Off, &[], "getent hosts known.test"), ("".into(), "exit code 2".into()));
    let (text, end) = run(Mode::Off, &rules, "getent ahostsv4 known.test | head -1; getent hosts gone.test; echo $?");
    assert!(text.starts_with("203.0.113.7") && text.ends_with("\n2\n"), "{text}");
    assert_eq!(end, "exit code 0");
    let ask = r#"python3 -c 'import socket
for n in ("known.test", "gone.test", "localhost"):
    try: print(sorted({a[4][0] for a in socket.getaddrinfo(n, 80, socket.AF_INET)}))
    except socket.gaierror as e: print(e.errno)'"#;
    assert_eq!(run(Mode::Off, &rules, ask).0, "['203.0.113.7']\n-2\n['127.0.0.1']\n");
}

#[test]
fn web_pages() {
    if !have(&["curl"]) {
        return;
    }
    let rules = [
        name("*.test", Some([203, 0, 113, 7])),
        page("a.test/x*", 200, "the page\n"),
        page("a.test/none", 404, "no\n"),
        Rule::Refuse { glob: "b.test*".into() },
    ];
    assert_eq!(run(Mode::Off, &rules, "curl -s http://a.test/x1").0, "the page\n");
    let (text, _) = run(
        Mode::Off,
        &rules,
        "curl -s -i http://a.test/none | tr -d '\\r' | grep -i 'HTTP\\|x-from\\|no'; curl -s http://other/; echo $?",
    );
    assert!(text.contains("404") && text.contains("rule") && text.ends_with("\n6\n"), "{text}");
    let (text, _) = run(Mode::Play, &[], "curl -s -o /dev/null -w '%{http_code}\\n' http://anything.test/at/all; curl -s --data abc http://1.2.3.4/post; echo $?");
    assert_eq!(text, "200\n0\n");
}

#[test]
fn connections() {
    if !have(&["bash", "cat"]) {
        return;
    }
    let rules = [
        Rule::Tcp { glob: "198.51.100.1:99".into(), data: Arc::new(b"greetings\n".to_vec()), close: true },
        Rule::Refuse { glob: "198.51.100.2*".into() },
        Rule::Ask { glob: "198.51.100.3*".into() },
    ];
    assert_eq!(
        run(Mode::Off, &rules, "bash -c 'exec 3<>/dev/tcp/198.51.100.1/99; echo hello >&3; cat <&3'").0,
        "greetings\n"
    );
    let (text, _) = run(
        Mode::Off,
        &rules,
        "bash -c 'exec 3<>/dev/tcp/198.51.100.2/99' 2>&1; bash -c 'exec 3<>/dev/tcp/198.51.100.9/99' 2>&1",
    );
    assert!(text.contains("Connection refused") && text.contains("unreachable"), "{text}");
    let (_, end) = run(Mode::Off, &rules, "bash -c 'exec 3<>/dev/tcp/198.51.100.3/99'");
    assert!(end.contains("Unknown"), "{end}");
}

#[test]
fn own_cards() {
    if !have(&["python3"]) {
        return;
    }
    let ask = r#"python3 -c 'import socket
print([n for _, n in socket.if_nameindex()], socket.gethostname())
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("8.8.8.8", 53)); print(s.getsockname()[0])'"#;
    let (text, _) = run(Mode::Off, &[], ask);
    assert_eq!(text, "['lo', 'enp3s0'] workstation\n192.168.1.37\n");
}
