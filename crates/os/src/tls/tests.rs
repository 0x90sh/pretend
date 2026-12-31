//! `clients.txt` holds what OpenSSL 3.0 clients sent to `examples/tls_serve.rs`. The server is
//! deterministic for a seed, so the recordings can be replayed.

use super::*;
use std::net::Ipv4Addr;

fn clients() -> Vec<(&'static str, Vec<u8>)> {
    let hex = |h: &str| {
        h.as_bytes().chunks(2).map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap()).collect()
    };
    include_str!("clients.txt").lines().map(|l| l.split_once(' ').unwrap()).map(|(n, h)| (n, hex(h))).collect()
}

fn server() -> Tls {
    Tls::new([7; 32], 1_772_442_867, None, Ipv4Addr::LOCALHOST.into())
}

/// A server whose connection has just opened, and what the client sent to it until then.
pub(crate) fn opened(name: &str) -> (Tls, Vec<u8>) {
    let (_, data) = clients().into_iter().find(|c| c.0 == name).unwrap();
    let (mut t, mut at) = (server(), 0);
    while t.state != State::Open {
        let n = 5 + u16::from_be_bytes([data[at + 3], data[at + 4]]) as usize;
        t.take(&data[at..at + n]);
        at += n
    }
    (t, data[..at].to_vec())
}

/// What the client of an open connection sends, one record for each part.
pub(crate) fn sealed(t: &Tls, kind: u8, parts: &[Vec<u8>]) -> Vec<u8> {
    let mut c = t.read.clone().unwrap();
    let outer = if t.version == TLS13 { DATA } else { kind };
    let mut all = vec![];
    for p in parts {
        let v = c.seal(kind, p);
        all.extend(head(outer, t.version, v.len()));
        all.extend(v)
    }
    all
}

fn play(t: &mut Tls, data: &[u8], n: usize) -> Got {
    let mut all = Got::default();
    for d in data.chunks(n) {
        let g = t.take(d);
        all.out.extend(g.out);
        all.plain.extend(g.plain);
        all.news.extend(g.news);
        all.bye |= g.bye;
        all.dead |= g.dead;
    }
    all
}

#[test]
fn real_clients_are_understood() {
    let all = clients();
    assert_eq!(all.len(), 21);
    for (name, data) in &all {
        let whole = play(&mut server(), data, usize::MAX);
        let version = if name.contains('-') { &name[..5] } else { "" };
        if let Some(v) = version.strip_prefix("tls1") {
            assert_eq!(whole.news, [format!(" (TLS 1.{v}), simulated")], "{name}");
            assert_eq!(whole.plain, b"GET /x HTTP/1.1\r\nHost: a\r\n\r\n", "{name}");
            assert!(whole.bye && !whole.dead, "{name}");
        }
        for n in [1, 7, 100] {
            let parts = play(&mut server(), data, n);
            assert_eq!(
                (parts.out, parts.plain, parts.news),
                (whole.out.clone(), whole.plain.clone(), whole.news.clone()),
                "{name} in pieces of {n}"
            );
        }
    }
}

#[test]
fn a_copy_goes_on_like_the_original() {
    for (name, data) in clients() {
        for cut in [data.len() / 3, data.len() / 2, data.len() - 40] {
            let mut a = server();
            play(&mut a, &data[..cut], usize::MAX);
            let mut b = a.clone();
            let (x, y) = (play(&mut a, &data[cut..], usize::MAX), play(&mut b, &data[cut..], 9));
            assert_eq!((x.out, x.plain, a.say(b"abc")), (y.out, y.plain, b.say(b"abc")), "{name}");
        }
    }
}

#[test]
fn under_way() {
    let of = |n: &str| clients().into_iter().find(|c| c.0 == n).unwrap().1;
    let g = play(&mut server(), &of("update"), 50);
    assert_eq!(g.plain, b"GET /a HTTP/1.1\r\n\r\nGET /b HTTP/1.1\r\n\r\nGET /c HTTP/1.1\r\n\r\n");
    let g = play(&mut server(), &of("again"), 50);
    assert_eq!(g.plain, b"GET /a HTTP/1.1\r\n\r\n");
    assert_eq!(g.news[1], ": the program ended the connection with alert \"handshake failure\"");
    for n in ["refused-tls1_2", "refused-tls1_3"] {
        let mut t = server();
        let g = play(&mut t, &of(n), 50);
        assert_eq!(
            g.news[1],
            ": the program rejected the certificate (alert \"unknown ca\"), it may expect a specific one"
        );
        assert!(g.dead && t.left().is_none());
    }
    let mut t = server();
    let data = of("tls13-aes128");
    t.take(&data[..300]);
    assert!(t.left().unwrap().contains("right after the certificate"));
    assert!(t.left().is_none());
}

#[test]
fn what_is_said_early_comes_after_the_handshake() {
    let (_, data) = clients().remove(0);
    let mut t = server();
    assert!(t.say(b"welcome").is_empty());
    assert_eq!(t.close(), (vec![], false));
    let without = play(&mut server(), &data, usize::MAX).out.len();
    let g = play(&mut t, &data, usize::MAX);
    assert_eq!(g.out.len(), without + 5 + 7 + 17 + 5 + 2 + 17);
    assert!(g.dead && t.say(b"more").is_empty());
}

#[test]
fn beginnings() {
    for (_, data) in clients() {
        let n = 5 + u16::from_be_bytes([data[3], data[4]]) as usize;
        for i in 0..n {
            assert_eq!(begins(&data[..i]), Begin::Wait);
        }
        assert_eq!(begins(&data[..n]), Begin::Yes);
    }
    for no in [
        &b"GET / HTTP/1.1"[..],
        b"\x16\x03\x01\x00\x05\x02",
        b"\x17\x03\x03",
        b"\x16\x03\x03\x00\x00",
        b"\x80\x05\x02",
        b"\x16\x03\x01\x00\x06\x01\x00\x00\x02\x03\x03",
    ] {
        assert_eq!(begins(no), Begin::No, "{no:x?}");
    }
    let old = [&[0x80, 9 + 6 + 16, 1, 3, 1, 0, 6, 0, 0, 0, 16, 0, 0, 0x2f, 7, 0, 0xc0][..], &[9; 16]].concat();
    assert_eq!(begins(&old[..20]), Begin::Wait);
    assert_eq!(begins(&old), Begin::Yes);
    let mut t = server();
    let g = t.take(&old);
    assert_eq!((g.news[0].as_str(), t.state, t.suite.id), (" (TLS 1.0), simulated", State::Key, 0x2f));
    assert_eq!(t.messages[..old.len() - 2], old[2..]);
}

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
        ((self.0 >> 33) as usize) % n.max(1)
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.below(256) as u8).collect()
    }
}

/// Damaged and hostile clients must not cause a panic, an endless loop or unbounded output.
/// `PRETEND_FUZZ` sets the number of rounds.
#[test]
fn hostile_clients() {
    let rounds = std::env::var("PRETEND_FUZZ").ok().and_then(|n| n.parse().ok()).unwrap_or(1500);
    let all = clients();
    let mut r = Rng(1);
    for _ in 0..rounds {
        let mut data = all[r.below(all.len())].1.clone();
        let near = if r.below(3) == 0 { data.len() } else { 300.min(data.len()) };
        for _ in 0..1 + r.below(4) {
            let at = r.below(near.min(data.len()));
            match r.below(6) {
                0 => data[at] = r.below(256) as u8,
                1 => data[at] ^= 1 << r.below(8),
                2 => data.truncate(at + 1),
                3 => {
                    let n = r.below(40);
                    data.splice(at..at, r.bytes(n));
                }
                4 => {
                    let to = (at + r.below(200)).min(data.len());
                    let part = data[at..to].to_vec();
                    data.splice(at..at, part);
                }
                _ => {
                    let to = (at + r.below(60)).min(data.len());
                    data.drain(at..to);
                    if data.is_empty() {
                        data.push(0)
                    }
                }
            }
        }
        begins(&data);
        let mut t = server();
        let n = 1 + r.below(2000);
        let g = play(&mut t, &data, n);
        assert!(g.out.len() < 8000 + 40 * data.len());
        t.say(b"hello");
        t.left();
        t.close();
    }
}

#[test]
fn what_is_held_is_counted() {
    let (_, data) = clients().remove(0);
    let mut t = server();
    t.take(&data[..200]);
    t.say(b"welcome");
    assert_eq!(t.keeps(), 207);
    let (t, _) = opened("tls12-ECDHE-RSA-AES256-GCM-SHA384");
    assert_eq!(t.keeps(), 0);
    let h = Hello { alpn: vec![vec![b'a']; 1000], suites: vec![1; 10], ..Default::default() };
    assert!(h.keeps() >= 1000 * (1 + size_of::<Vec<u8>>()) + 20)
}

#[test]
fn hostile_inside() {
    let all = clients();
    let mut r = Rng(2);
    let mut open = 0;
    for i in 0..600 {
        let (name, data) = &all[i % 17];
        let mut ends = vec![0];
        while let Some(h) = data.get(*ends.last().unwrap()..).filter(|d| d.len() > 5) {
            ends.push(ends.last().unwrap() + 5 + u16::from_be_bytes([h[3], h[4]]) as usize)
        }
        let mut t = server();
        t.take(&data[..ends[1 + r.below(ends.len() - 2)]]);
        open += (t.state == State::Open) as u32;
        for _ in 0..r.below(12) {
            let n = r.below(80);
            let mut body = r.bytes(n);
            let kind = [CHANGE, ALERT, HANDSHAKE, HANDSHAKE, DATA, 0][r.below(6)];
            if kind == HANDSHAKE && body.len() >= 4 {
                body[0] = [1, 16, 20, 24, 24][r.below(5)];
                let n = body.len() - 4;
                body[1..4].copy_from_slice(&[0, 0, n as u8]);
                if body[0] == 24 {
                    body = message(24, &[r.below(3) as u8])
                }
            }
            let Some(c) = &t.read else { break };
            let v = c.clone().seal(kind, &body);
            let outer = if t.version == TLS13 { DATA } else { kind };
            let g = t.take(&[&head(outer, t.version, v.len())[..], &v].concat());
            assert!(g.out.len() < 400, "{name}");
        }
    }
    assert!(open > 100, "{open}");
}

#[test]
fn the_usual_roots_are_whole() {
    let all = cert::usual_roots();
    assert_eq!(all.len(), 32);
    assert_eq!(all.iter().filter(|r| r.2).count(), 6);
    assert!(all.iter().any(|r| r.0 == "3B1EFD3A66EA28B16697394703A72CA340A05BD5"));
}

#[test]
fn certificates() {
    let find = |d: &[u8], what: &[u8]| d.windows(what.len()).any(|w| w == what);
    assert_eq!(root(), root());
    let (name, blob) = cert::root_blob();
    assert_eq!(name, "87B18FE49C53FCE0F778097254F220059E1D149F");
    assert!(blob.ends_with(root()) && blob[..12] == [3, 0, 0, 0, 1, 0, 0, 0, 20, 0, 0, 0]);
    let (c, _) = cert::server(Kind::Ecdsa, Some("a.example"), None, 1_772_442_867);
    assert!(find(&c, b"\x82\x09a.example") && (find(&c, b"\x17\x0d2601") || find(&c, b"\x17\x0d2602")));
    let (c, _) = cert::server(Kind::Rsa, None, Some(Ipv4Addr::new(1, 2, 3, 4).into()), 4_102_444_800);
    assert!(find(&c, b"\x87\x04\x01\x02\x03\x04") && find(&c, b"1.2.3.4") && find(&c, b"\x18\x0f2099"));
    let (old, new) =
        (cert::server(Kind::Rsa, None, None, 1_772_442_867).0, cert::server(Kind::Rsa, None, None, 1_798_000_000).0);
    let wrap = |tag: u8, parts: &[&[u8]]| {
        [&[tag, 0x82][..], &(parts.concat().len() as u16).to_be_bytes(), &parts.concat()].concat()
    };
    let signed = wrap(0x30, &[&[2, 1, 1], &wrap(0x31, &[]), &wrap(0x30, &[]), &wrap(0xa0, &[&old, &new])]);
    let whole = wrap(0x30, &[&[6, 1, 1], &wrap(0xa0, &[&signed])]);
    let from = cert::read(&new).unwrap().from;
    assert!(from > cert::read(&old).unwrap().from);
    assert_eq!(cert::good_from(&whole), Some(from));
    assert!((0..whole.len()).all(|n| cert::good_from(&whole[..n]).is_none()));
    cert::server(Kind::Rsa, Some(&"a.".repeat(120)), None, 0);
}

fn root() -> &'static [u8] {
    cert::root()
}

#[test]
fn every_machine_trusts_only_its_own_servers() {
    use client::{Client, Stop};
    const NOW: u64 = 1_772_442_867;
    let refused = |ours: u64, theirs: u64| {
        let mut c = Client::new([9; 32], NOW, "a.example", vec![], false, Some(true));
        let mut s = Tls::new([7; 32], NOW, Some("a.example"), Ipv4Addr::LOCALHOST.into());
        (c.owner, s.owner) = (ours, theirs);
        let first = c.hello();
        match c.take(&s.take(&first).out) {
            Err(Stop::Refused(d)) => Some(d),
            r => r.err().map(|e| panic!("{e:?}")),
        }
    };
    let stranger = Some(cert::Doubt::Stranger);
    assert_eq!([refused(5, 5), refused(0, 5), refused(5, 0)], [None, stranger, stranger])
}

/// Values from RFC 8448, section 3.
#[test]
fn keys_from_secrets() {
    let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let h = Hash::Sha256;
    let early = h.mac(&[0; 32], &[&[0; 32]]);
    assert_eq!(hex(&early), "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a");
    assert_eq!(
        hex(&h.derive(&early, "derived", &[])),
        "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba"
    );
}

#[test]
fn our_client_understands_our_server() {
    use client::{Client, Stop};
    const NOW: u64 = 1_772_442_867;
    let hello = |name: &str, status, check| {
        let mut c = Client::new([9; 32], NOW, name, vec![b"h2".to_vec(), b"http/1.1".to_vec()], status, check);
        let h = c.hello();
        (c, h)
    };
    for (n, status) in [(usize::MAX, false), (1, true), (700, true)] {
        let (mut c, first) = hello("www.example.com", status, Some(true));
        let mut s = server();
        let mut to_client = s.take(&first).out;
        while !c.open() {
            let part = to_client.len().min(n);
            let (back, used) = match c.take(&to_client[..part]) {
                Ok(r) => r,
                Err(Stop::Short(more)) => c.take(&to_client[..part + more]).or_else(|_| c.take(&to_client)).unwrap(),
                Err(e) => panic!("{e:?}"),
            };
            to_client.drain(..used);
            to_client.extend(s.take(&back).out)
        }
        assert_eq!((c.suite(), c.group, c.chosen.as_deref()), (0xc02b, X25519, Some(HTTP)));
        assert_eq!(c.keys().map(|(k, i)| (k.len(), i.len())), [(16, 4); 2]);
        assert!(s.take(&c.bye(1)).bye);
    }
    let refused = |name: &str, by: &str, now| {
        let mut c = Client::new([9; 32], now, name, vec![], false, Some(true));
        let first = c.hello();
        let mut s = Tls::new([7; 32], NOW, Some(by), Ipv4Addr::LOCALHOST.into());
        match c.take(&s.take(&first).out) {
            Err(Stop::Refused(d)) => Some(d),
            r => r.err().map(|e| panic!("{e:?}")),
        }
    };
    assert_eq!(refused("a.example", "a.example", NOW), None);
    assert_eq!(refused("a.example", "a.example", NOW + 400 * 86_400), Some(cert::Doubt::Time));
    let own = cert::server(Kind::Rsa, Some("*.example.com"), None, NOW).0;
    let check = |name| cert::check(std::slice::from_ref(&own), name, NOW);
    assert_eq!(
        [check("a.example.com"), check("A.Example.COM."), check("a.b.example.com"), check("example.com"), check("")],
        [Ok(()), Ok(()), Err(cert::Doubt::Name), Err(cert::Doubt::Name), Ok(())]
    );
    let mut other = own.clone();
    let n = other.len();
    other[n - 1] ^= 1;
    assert_eq!(cert::check(&[other], "a.example.com", NOW), Err(cert::Doubt::Stranger));
    for i in 0..own.len() {
        for x in [0x80, 1, 0xff] {
            let mut c = own.clone();
            c[i] ^= x;
            let _ = cert::check(&[c], "a.example.com", NOW);
        }
        let _ = cert::read(&own[..i]);
    }
}
