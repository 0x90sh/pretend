//! TLS 1.2 client, for programs that leave the handshake to the system and then encrypt with
//! [`Client::keys`]. Like the server it is plain data without sockets, clock or real random numbers.

use super::hello::{Take, LONGEST, P256, X25519};
use super::*;
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use pretend_keep::Keep;

/// Cipher suites a Windows client offers, in its order.
const OFFER: &[u16] = &[
    0xc02c, 0xc02b, 0xc030, 0xc02f, 0xc024, 0xc023, 0xc028, 0xc027, 0xc00a, 0xc009, 0xc014, 0xc013, 0x9d, 0x9c, 0x3d,
    0x3c, 0x35, 0x2f,
];

const GROUPS: &[u16] = &[X25519, P256, 0x18];
const SCHEMES: &[u16] =
    &[0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0201, 0x0403, 0x0503, 0x0203, 0x0202, 0x0601, 0x0603];

#[derive(Debug)]
pub enum Stop {
    Short(usize),
    Alert(u8),
    Wrong(String),
    Unknown(String),
    Refused(cert::Doubt),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Keep)]
enum At {
    Hello,
    Certificate,
    Status,
    Key,
    Done,
    Change,
    Finished,
    Open,
}

#[derive(Clone, Debug, Keep)]
pub struct Client {
    /// `Owner::chance` of the machine, which selects the trusted issuer.
    pub owner: u64,
    dice: Dice,
    now: u64,
    pub name: String,
    alpn: Vec<Vec<u8>>,
    status: bool,
    check: Option<bool>,
    at: At,
    part: Vec<u8>,
    messages: Vec<u8>,
    random: [[u8; 32]; 2],
    suite: Suite,
    long_master: bool,
    stapled: bool,
    asked: bool,
    pub group: u16,
    half: Vec<u8>,
    secret: Vec<u8>,
    master: Vec<u8>,
    pub chain: Vec<Vec<u8>>,
    pub chosen: Option<Vec<u8>>,
    pub unique: Vec<u8>,
    read: Option<Cipher>,
    write: Option<Cipher>,
}

impl Client {
    pub fn new(seed: [u8; 32], now: u64, name: &str, alpn: Vec<Vec<u8>>, status: bool, check: Option<bool>) -> Client {
        Client {
            owner: 0,
            dice: Dice::new(seed),
            now,
            name: name.into(),
            alpn,
            status,
            check,
            at: At::Hello,
            part: vec![],
            messages: vec![],
            random: [[0; 32]; 2],
            suite: SUITES[0],
            long_master: false,
            stapled: false,
            asked: false,
            group: 0,
            half: vec![],
            secret: vec![],
            master: vec![],
            chain: vec![],
            chosen: None,
            unique: vec![],
            read: None,
            write: None,
        }
    }

    pub fn open(&self) -> bool {
        self.at == At::Open
    }

    pub fn suite(&self) -> u16 {
        self.suite.id
    }

    pub fn keys(&self) -> [(&[u8], &[u8]); 2] {
        [&self.read, &self.write].map(|c| c.as_ref().map_or((&[][..], &[][..]), |c| (&c.key[..], &c.iv[..])))
    }

    pub fn bye(&self, count: u64) -> Vec<u8> {
        let Some(c) = &self.write else { return vec![] };
        let v = Cipher { count, ..c.clone() }.seal(ALERT, &[1, alert::CLOSE]);
        [&head(ALERT, TLS12, v.len())[..], &v].concat()
    }

    fn send(&mut self, kind: u8, body: &[u8], out: &mut Vec<u8>) {
        let m = message(kind, body);
        self.messages.extend(&m);
        let v = match &mut self.write {
            Some(c) => c.seal(HANDSHAKE, &m),
            None => m,
        };
        out.extend(head(HANDSHAKE, TLS12, v.len()));
        out.extend(v)
    }

    pub fn hello(&mut self) -> Vec<u8> {
        self.random[0] = self.dice.roll();
        self.random[0][..4].copy_from_slice(&(self.now as u32).to_be_bytes());
        let list = |v: &[u16]| long(&v.iter().flat_map(|x| x.to_be_bytes()).collect::<Vec<u8>>());
        let mut ext = vec![];
        if !self.name.is_empty() && self.name.parse::<IpAddr>().is_err() {
            ext.extend(extension(0, &long(&[&[0][..], &long(self.name.as_bytes())].concat())))
        }
        if self.status {
            ext.extend(extension(5, &[1, 0, 0, 0, 0]))
        }
        ext.extend(extension(10, &list(GROUPS)));
        ext.extend(extension(11, &[1, 0]));
        ext.extend(extension(13, &list(SCHEMES)));
        ext.extend(extension(35, &[]));
        if !self.alpn.is_empty() {
            ext.extend(extension(16, &long(&self.alpn.iter().flat_map(|a| short(a)).collect::<Vec<u8>>())))
        }
        ext.extend(extension(23, &[]));
        ext.extend(extension(0xff01, &[0]));
        let body = [&TLS12.to_be_bytes()[..], &self.random[0], &[0], &list(OFFER), &[1, 0], &long(&ext)].concat();
        let mut out = vec![];
        self.send(msg::CLIENT_HELLO, &body, &mut out);
        out
    }

    pub fn take(&mut self, data: &[u8]) -> Result<(Vec<u8>, usize), Stop> {
        let (mut out, mut used) = (vec![], 0);
        while !self.open() {
            let rest = &data[used..];
            if rest.first().is_some_and(|k| !(CHANGE..=DATA).contains(k)) {
                return Err(wrong("data that is not TLS"));
            }
            let whole = rest.get(..5).map_or(5, |h| 5 + u16::from_be_bytes([h[3], h[4]]) as usize);
            let Some(r) = rest.get(..whole).filter(|_| rest.len() >= 5) else {
                if used == 0 {
                    return Err(Stop::Short(whole - rest.len()));
                }
                break;
            };
            self.record(r[0], &r[5..], &mut out)?;
            used += whole
        }
        Ok((out, used))
    }

    fn record(&mut self, kind: u8, body: &[u8], out: &mut Vec<u8>) -> Result<(), Stop> {
        let (kind, body) = match &mut self.read {
            Some(c) => c.open(kind, body).map_err(|_| wrong("a record that cannot be decrypted"))?,
            None => (kind, body.to_vec()),
        };
        match (kind, &body[..]) {
            (ALERT, [1, n]) if *n != alert::CLOSE => Ok(()),
            (ALERT, [_, n]) => Err(Stop::Alert(*n)),
            (CHANGE, [1]) if self.at == At::Change && self.part.is_empty() => {
                self.read = Some(self.cipher(1));
                self.at = At::Finished;
                Ok(())
            }
            (HANDSHAKE, _) => {
                self.part.extend(body);
                let all = std::mem::take(&mut self.part);
                let mut t = Take(&all);
                while let Some(h) = t.0.get(..4) {
                    let n = u32::from_be_bytes([0, h[1], h[2], h[3]]) as usize;
                    if n > LONGEST {
                        return Err(wrong("an oversized message"));
                    }
                    let Some(m) = t.some(4 + n) else { break };
                    self.message(m, out)?
                }
                self.part = t.0.to_vec();
                Ok(())
            }
            _ => Err(late()),
        }
    }

    fn message(&mut self, m: &[u8], out: &mut Vec<u8>) -> Result<(), Stop> {
        let (kind, body) = (m[0], &m[4..]);
        if kind == msg::HELLO_REQUEST {
            return Ok(());
        }
        if kind == msg::FINISHED && self.at == At::Finished {
            let h = self.suite.hash;
            if body != h.prf(&self.master, "server finished", &h.of(&self.messages), 12) {
                return Err(wrong("keys that do not match"));
            }
            self.at = At::Open;
            (self.messages, self.secret) = Default::default();
            return Ok(());
        }
        self.messages.extend(m);
        let mut t = Take(body);
        match (self.at, kind) {
            (At::Hello, msg::SERVER_HELLO) => return self.chosen(&mut t),
            (At::Certificate, msg::CERTIFICATE) => {
                let mut list = t.longer().map(Take).ok_or_else(damaged)?;
                while !list.0.is_empty() {
                    self.chain.push(list.longer().ok_or_else(damaged)?.to_vec())
                }
                if self.chain.is_empty() {
                    return Err(wrong("no certificate"));
                }
                self.at = if self.stapled { At::Status } else { At::Key }
            }
            (At::Status, msg::STATUS) => self.at = At::Key,
            (At::Status | At::Key, msg::SERVER_KEY) => return self.key(&mut t),
            (At::Done, msg::CERTIFICATE_REQUEST) => self.asked = true,
            (At::Done, msg::SERVER_DONE) => self.answer(out),
            (At::Change, msg::TICKET) => {}
            _ => return Err(late()),
        }
        Ok(())
    }

    fn chosen(&mut self, t: &mut Take) -> Result<(), Stop> {
        let v = t.u16().ok_or_else(damaged)?;
        if v != TLS12 {
            return Err(Stop::Unknown(format!("TLS version {v:#x} is not supported for clients")));
        }
        self.random[1] = t.some(32).ok_or_else(damaged)?.try_into().unwrap();
        t.short().ok_or_else(damaged)?;
        let id = t.u16().ok_or_else(damaged)?;
        if t.u8() != Some(0) || !OFFER.contains(&id) {
            return Err(wrong("a parameter that was not offered"));
        }
        let s = SUITES.iter().find(|s| {
            s.id == id && matches!(s.alg, Alg::Aes128Gcm | Alg::Aes256Gcm) && matches!(s.exchange, Exchange::Ecdhe(_))
        });
        self.suite =
            *s.ok_or_else(|| Stop::Unknown(format!("TLS cipher suite {id:#06x} is not supported for clients")))?;
        let mut ext = Take(if t.0.is_empty() { &[] } else { t.long().ok_or_else(damaged)? });
        while !ext.0.is_empty() {
            let (Some(kind), Some(b)) = (ext.u16(), ext.long()) else { return Err(damaged()) };
            match kind {
                5 => self.stapled = true,
                16 => self.chosen = Some(Take(b).long().and_then(|l| Take(l).short()).ok_or_else(damaged)?.to_vec()),
                23 => self.long_master = true,
                _ => {}
            }
        }
        self.at = At::Certificate;
        Ok(())
    }

    fn key(&mut self, t: &mut Take) -> Result<(), Stop> {
        let all = t.0;
        let (Some(3), Some(group), Some(theirs)) = (t.u8(), t.u16(), t.short()) else { return Err(damaged()) };
        let said = &all[..all.len() - t.0.len()];
        let (Some(scheme), Some(sig)) = (t.u16(), t.long()) else { return Err(damaged()) };
        let d = [&self.random[0][..], &self.random[1], said].concat();
        let c = cert::read(&self.chain[0]).ok_or_else(|| wrong("a damaged certificate"))?;
        if !signed(&c, scheme, &d, sig).ok_or_else(|| {
            Stop::Unknown(format!("TLS signature algorithm {scheme:#06x} is not supported for clients"))
        })? {
            return Err(wrong("an invalid signature"));
        }
        if let Some(by_name) = self.check {
            cert::Issuer::of(self.owner)
                .check(&self.chain, if by_name { &self.name } else { "" }, self.now)
                .map_err(Stop::Refused)?;
            if self.status && !self.stapled {
                return Err(Stop::Refused(cert::Doubt::Silent));
            }
        }
        let (half, secret) = self.exchange(group, theirs)?;
        (self.group, self.half, self.secret, self.at) = (group, half, secret, At::Done);
        Ok(())
    }

    fn exchange(&mut self, group: u16, theirs: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Stop> {
        let none = || wrong("an invalid key");
        if group == X25519 {
            let k: [u8; 32] = theirs.try_into().map_err(|_| none())?;
            let s = x25519_dalek::StaticSecret::from(self.dice.roll());
            return Ok((
                x25519_dalek::PublicKey::from(&s).to_bytes().to_vec(),
                s.diffie_hellman(&k.into()).to_bytes().to_vec(),
            ));
        }
        if group != P256 {
            return Err(Stop::Unknown(format!("TLS key exchange group {group:#x} is not supported for clients")));
        }
        let k = p256::PublicKey::from_sec1_bytes(theirs).map_err(|_| none())?;
        loop {
            let Ok(s) = p256::SecretKey::from_slice(&self.dice.roll()) else { continue };
            let half = s.public_key().to_sec1_point(false).as_bytes().to_vec();
            return Ok((half, s.diffie_hellman(&k).raw_secret_bytes().to_vec()));
        }
    }

    fn answer(&mut self, out: &mut Vec<u8>) {
        if self.asked {
            self.send(msg::CERTIFICATE, &longer(&[]), out)
        }
        let half = short(&std::mem::take(&mut self.half));
        self.send(msg::CLIENT_KEY, &half, out);
        let h = self.suite.hash;
        self.master = if self.long_master {
            h.prf(&self.secret, "extended master secret", &h.of(&self.messages), 48)
        } else {
            h.prf(&self.secret, "master secret", &self.random.concat(), 48)
        };
        out.extend(head(CHANGE, TLS12, 1));
        out.push(1);
        self.write = Some(self.cipher(0));
        self.unique = h.prf(&self.master, "client finished", &h.of(&self.messages), 12);
        let u = self.unique.clone();
        self.send(msg::FINISHED, &u, out);
        self.at = At::Change
    }

    fn cipher(&self, who: usize) -> Cipher {
        let (alg, h) = (self.suite.alg, self.suite.hash);
        let (k, i) = (alg.key_len(), alg.iv_len(TLS12));
        let b = h.prf(&self.master, "key expansion", &[self.random[1], self.random[0]].concat(), 2 * (k + i));
        Cipher {
            alg,
            version: TLS12,
            key: b[who * k..][..k].to_vec(),
            iv: b[2 * k + who * i..][..i].to_vec(),
            mac: vec![],
            count: 0,
        }
    }
}

fn wrong(what: &str) -> Stop {
    Stop::Wrong(format!("the peer sent {what}"))
}

fn damaged() -> Stop {
    wrong("a damaged message")
}

fn late() -> Stop {
    wrong("an unexpected message")
}

fn signed(c: &cert::Info, scheme: u16, d: &[u8], sig: &[u8]) -> Option<bool> {
    let hash = match scheme >> 8 {
        2 => Sha1::digest(d).to_vec(),
        4 => Sha256::digest(d).to_vec(),
        5 => Sha384::digest(d).to_vec(),
        6 => Sha512::digest(d).to_vec(),
        _ => vec![],
    };
    match &c.key {
        cert::Public::Ec(k) if scheme & 0xff == 3 && !hash.is_empty() => {
            let (Ok(k), Ok(s)) = (p256::ecdsa::VerifyingKey::from_sec1_bytes(k), p256::ecdsa::Signature::from_der(sig))
            else {
                return Some(false);
            };
            Some(k.verify_prehash(&hash, &s).is_ok())
        }
        cert::Public::Rsa(k) => {
            let r = match scheme {
                0x0804 => k.pss_verify_prehash::<Sha256>(&Sha256::digest(d), sig),
                0x0805 => k.pss_verify_prehash::<Sha384>(&Sha384::digest(d), sig),
                0x0806 => k.pss_verify_prehash::<Sha512>(&Sha512::digest(d), sig),
                0x0201 => k.pkcs1v15_verify_prehash::<Sha1>(&hash, sig),
                0x0401 => k.pkcs1v15_verify_prehash::<Sha256>(&hash, sig),
                0x0501 => k.pkcs1v15_verify_prehash::<Sha384>(&hash, sig),
                0x0601 => k.pkcs1v15_verify_prehash::<Sha512>(&hash, sig),
                _ => return None,
            };
            Some(r.is_ok())
        }
        _ => None,
    }
}
