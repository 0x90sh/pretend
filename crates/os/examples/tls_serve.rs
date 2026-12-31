//! Puts the emulated TLS server behind a socket on 127.0.0.1, to test it with real clients:
//! `tls_serve PORT [--say TEXT] [--record FILE] [--now SECONDS]`. `root` prints the root
//! certificate, `blob` its form in the Windows registry.

use pretend_os::tls::{begins, cert, Begin, Tls};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

/// Fixed, so that a recorded client can be replayed.
const SEED: [u8; 32] = [7; 32];

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    if a.first().is_some_and(|a| a == "root") {
        return print!("{}", cert::root_pem());
    }
    if a.first().is_some_and(|a| a == "blob") {
        let (name, blob) = cert::root_blob();
        return println!("{name} {}", hex(&blob));
    }
    let after = |n: &str| a.iter().position(|x| x == n).and_then(|i| a.get(i + 1)).cloned();
    let real = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let now = after("--now").map_or(real, |n| n.parse().expect("--now takes seconds since 1970"));
    let port: u16 = a.first().and_then(|p| p.parse().ok()).expect("a port");
    let l = TcpListener::bind(("127.0.0.1", port)).unwrap();
    eprintln!("listening on 127.0.0.1:{port}");
    for (i, s) in l.incoming().enumerate() {
        let (say, record) = (after("--say"), after("--record"));
        std::thread::spawn(move || {
            let mut all = vec![];
            let s = s.unwrap();
            if let Err(e) = serve(s, now, say.unwrap_or_default().as_bytes(), &mut all) {
                println!("{i}: {e}")
            }
            if let Some(f) = record {
                let mut f = std::fs::OpenOptions::new().append(true).create(true).open(f).unwrap();
                writeln!(f, "{}", hex(&all)).unwrap()
            }
        });
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn serve(mut s: TcpStream, now: u64, say: &[u8], all: &mut Vec<u8>) -> std::io::Result<()> {
    s.set_nodelay(true)?;
    s.set_read_timeout(Some(Duration::from_secs(20)))?;
    let mut t = Tls::new(SEED, now, None, s.local_addr()?.ip());
    t.say(say);
    let mut buf = vec![0; 1 << 16];
    let (mut heard, mut begun) = (vec![], false);
    loop {
        let n = match s.read(&mut buf) {
            Ok(n) => n,
            Err(e) => {
                t.left().iter().for_each(|n| println!("{}{n}", t.name));
                return Err(e);
            }
        };
        if n == 0 {
            t.left().iter().for_each(|n| println!("{}{n}", t.name));
            return Ok(());
        }
        all.extend(&buf[..n]);
        let mut new = buf[..n].to_vec();
        if !begun {
            match begins(all) {
                Begin::Wait => continue,
                Begin::No => return s.write_all(b"that is not encrypted\n"),
                Begin::Yes => (begun, new) = (true, all.clone()),
            }
        }
        let got = t.take(&new);
        got.news.iter().for_each(|n| println!("{}{n}", t.name));
        s.write_all(&got.out)?;
        heard.extend(got.plain);
        if heard.starts_with(b"GET ") {
            while let Some(end) = heard.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&heard.drain(..end + 4).collect::<Vec<_>>()).into_owned();
                let path = head.split(' ').nth(1).unwrap_or("/");
                let page = match path.strip_prefix("/big/").and_then(|n| n.parse::<usize>().ok()) {
                    Some(n) => (0..n).map(|i| b'a' + (i % 23) as u8).collect(),
                    None => format!("{} asked for {path}\n", t.version()).into_bytes(),
                };
                let head =
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/plain\r\n\r\n", page.len());
                let out = t.say(&[head.as_bytes(), &page].concat());
                s.write_all(&out)?
            }
        } else if !heard.is_empty() {
            let out = t.say(&std::mem::take(&mut heard).to_ascii_uppercase());
            s.write_all(&out)?
        }
        if got.bye || got.dead {
            let out = t.close().0;
            let _ = s.write_all(&out);
            return Ok(());
        }
    }
}
