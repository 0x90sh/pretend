//! TLS server for versions 1.0 to 1.3, written from RFC 8446, 5246, 4346, 2246, 8422, 7627 and 5746.
//! It is plain data without sockets, clock or real random numbers, so a copy continues exactly like
//! the original.

pub mod cert;
pub mod client;
pub(crate) mod hash;
mod hello;
mod record;

use cert::Kind;
use hash::{Dice, Hash};
pub use hello::{begins, Begin};
use hello::{Hello, Take, LONGEST, P256, X25519};
use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::elliptic_curve::sec1::ToSec1Point;
use pretend_keep::Keep;
use record::{head, Alg, Cipher, ALERT, CHANGE, DATA, HANDSHAKE, MOST};
use rsa::pkcs1v15::Pkcs1v15Sign;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::net::IpAddr;

const TLS10: u16 = 0x301;
const TLS11: u16 = 0x302;
const TLS12: u16 = 0x303;
const TLS13: u16 = 0x304;

mod msg {
    pub const HELLO_REQUEST: u8 = 0;
    pub const CLIENT_HELLO: u8 = 1;
    pub const SERVER_HELLO: u8 = 2;
    pub const TICKET: u8 = 4;
    pub const EXTENSIONS: u8 = 8;
    pub const CERTIFICATE: u8 = 11;
    pub const SERVER_KEY: u8 = 12;
    pub const CERTIFICATE_REQUEST: u8 = 13;
    pub const SERVER_DONE: u8 = 14;
    pub const VERIFY: u8 = 15;
    pub const CLIENT_KEY: u8 = 16;
    pub const STATUS: u8 = 22;
    pub const FINISHED: u8 = 20;
    pub const KEY_UPDATE: u8 = 24;
    /// `message_hash`, which replaces the first hello when there is a second one.
    pub const HASH: u8 = 254;
}

mod alert {
    pub const CLOSE: u8 = 0;
    pub const UNEXPECTED: u8 = 10;
    pub const BAD_MAC: u8 = 20;
    pub const TOO_LONG: u8 = 22;
    pub const NO_COMMON: u8 = 40;
    pub const ILLEGAL: u8 = 47;
    pub const DECODE: u8 = 50;
    pub const DECRYPT: u8 = 51;
    pub const VERSION: u8 = 70;
    pub const CANCELED: u8 = 90;
    pub const NO_RENEGOTIATION: u8 = 100;
}

fn alert_name(n: u8) -> String {
    match n {
        10 => "unexpected message",
        20 => "bad record mac",
        21 => "decryption failed",
        22 => "record overflow",
        40 => "handshake failure",
        41 => "no certificate",
        42 => "bad certificate",
        43 => "unsupported certificate",
        44 => "certificate revoked",
        45 => "certificate expired",
        46 => "certificate unknown",
        47 => "illegal parameter",
        48 => "unknown ca",
        49 => "access denied",
        50 => "decode error",
        51 => "decrypt error",
        70 => "protocol version",
        71 => "insufficient security",
        80 => "internal error",
        86 => "inappropriate fallback",
        90 => "user canceled",
        109 => "missing extension",
        110 => "unsupported extension",
        113 => "bad certificate status response",
        120 => "no application protocol",
        n => return format!("number {n}"),
    }
    .into()
}

fn about_certificate(n: u8) -> bool {
    matches!(n, 40..=46 | 48 | 49 | 113)
}

struct Bad(u8, String);
type Res<T> = Result<T, Bad>;
fn bad(alert: u8, why: impl Into<String>) -> Bad {
    Bad(alert, why.into())
}

fn garbled() -> Bad {
    bad(alert::DECODE, "the program sent a malformed message")
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Keep)]
enum Exchange {
    Tls13,
    Ecdhe(Kind),
    Rsa,
}

#[derive(Clone, Copy, Debug, Keep)]
struct Suite {
    id: u16,
    exchange: Exchange,
    alg: Alg,
    hash: Hash,
}

const fn suite(id: u16, exchange: Exchange, alg: Alg, hash: Hash) -> Suite {
    Suite { id, exchange, alg, hash }
}

const SUITES: &[Suite] = {
    use Alg::*;
    use Exchange::*;
    use Hash::{Sha1, Sha256, Sha384};
    use Kind::*;
    &[
        suite(0x1301, Tls13, Aes128Gcm, Sha256),
        suite(0x1302, Tls13, Aes256Gcm, Sha384),
        suite(0x1303, Tls13, ChaCha, Sha256),
        suite(0xc02b, Ecdhe(Ecdsa), Aes128Gcm, Sha256),
        suite(0xc02f, Ecdhe(Kind::Rsa), Aes128Gcm, Sha256),
        suite(0xc02c, Ecdhe(Ecdsa), Aes256Gcm, Sha384),
        suite(0xc030, Ecdhe(Kind::Rsa), Aes256Gcm, Sha384),
        suite(0xcca9, Ecdhe(Ecdsa), ChaCha, Sha256),
        suite(0xcca8, Ecdhe(Kind::Rsa), ChaCha, Sha256),
        suite(0xc023, Ecdhe(Ecdsa), Aes128Cbc(Sha256), Sha256),
        suite(0xc027, Ecdhe(Kind::Rsa), Aes128Cbc(Sha256), Sha256),
        suite(0xc024, Ecdhe(Ecdsa), Aes256Cbc(Sha384), Sha384),
        suite(0xc028, Ecdhe(Kind::Rsa), Aes256Cbc(Sha384), Sha384),
        suite(0xc009, Ecdhe(Ecdsa), Aes128Cbc(Sha1), Sha256),
        suite(0xc013, Ecdhe(Kind::Rsa), Aes128Cbc(Sha1), Sha256),
        suite(0xc00a, Ecdhe(Ecdsa), Aes256Cbc(Sha1), Sha256),
        suite(0xc014, Ecdhe(Kind::Rsa), Aes256Cbc(Sha1), Sha256),
        suite(0x009c, Exchange::Rsa, Aes128Gcm, Sha256),
        suite(0x009d, Exchange::Rsa, Aes256Gcm, Sha384),
        suite(0x003c, Exchange::Rsa, Aes128Cbc(Sha256), Sha256),
        suite(0x003d, Exchange::Rsa, Aes256Cbc(Sha256), Sha256),
        suite(0x002f, Exchange::Rsa, Aes128Cbc(Sha1), Sha256),
        suite(0x0035, Exchange::Rsa, Aes256Cbc(Sha1), Sha256),
    ]
};

const FOR_ECDSA: &[u16] = &[0x0403, 0x0203];
const FOR_RSA: &[u16] = &[0x0804, 0x0401, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201];

#[derive(Clone, Copy, PartialEq, Eq, Debug, Keep)]
enum State {
    Hello,
    Again,
    Key,
    Change,
    Finished,
    Open,
    Over,
}

#[derive(Default)]
pub struct Got {
    pub out: Vec<u8>,
    pub plain: Vec<u8>,
    pub news: Vec<String>,
    pub bye: bool,
    pub dead: bool,
}

#[derive(Clone, Debug, Keep)]
pub struct Tls {
    /// `Owner::chance` of the machine, which selects the issuer.
    pub owner: u64,
    dice: Dice,
    now: u64,
    host: Option<String>,
    ip: IpAddr,
    pub name: String,
    state: State,
    raw: Vec<u8>,
    part: Vec<u8>,
    messages: Vec<u8>,
    version: u16,
    suite: Suite,
    hello: Hello,
    random: [u8; 32],
    secret: Option<(u16, [u8; 32])>,
    master: Vec<u8>,
    traffic: [Vec<u8>; 2],
    expected: Vec<u8>,
    read: Option<Cipher>,
    write: Option<Cipher>,
    ready: Option<[Cipher; 2]>,
    most: usize,
    waiting: Vec<u8>,
    closing: bool,
    closed: bool,
    used: bool,
}

impl Tls {
    pub fn new(seed: [u8; 32], now: u64, host: Option<&str>, ip: IpAddr) -> Tls {
        Tls {
            owner: 0,
            dice: Dice::new(seed),
            now,
            host: host.map(String::from),
            ip,
            name: host.map_or(ip.to_string(), String::from),
            state: State::Hello,
            raw: vec![],
            part: vec![],
            messages: vec![],
            version: TLS10,
            suite: SUITES[0],
            hello: Hello::default(),
            random: [0; 32],
            secret: None,
            master: vec![],
            traffic: Default::default(),
            expected: vec![],
            read: None,
            write: None,
            ready: None,
            most: MOST,
            waiting: vec![],
            closing: false,
            closed: false,
            used: false,
        }
    }

    pub fn version(&self) -> &'static str {
        match self.version {
            TLS10 => "TLS 1.0",
            TLS11 => "TLS 1.1",
            TLS12 => "TLS 1.2",
            _ => "TLS 1.3",
        }
    }

    pub fn keeps(&self) -> usize {
        let bytes = [&self.raw, &self.part, &self.messages, &self.waiting].map(|b| b.len());
        bytes.iter().sum::<usize>() + self.hello.keeps()
    }

    pub fn take(&mut self, data: &[u8]) -> Got {
        let mut got = Got::default();
        let mut all = std::mem::take(&mut self.raw);
        all.extend(data);
        let mut t = Take(&all);
        while self.state != State::Over {
            match self.record(&mut t, &mut got) {
                Ok(true) => {}
                Ok(false) => {
                    self.raw = t.0.to_vec();
                    break;
                }
                Err(Bad(n, why)) => {
                    got.out.extend(self.pack(ALERT, &[2, n]));
                    got.news.push(format!(": {why}, connection closed"));
                    self.over(&mut got)
                }
            }
        }
        got
    }

    pub fn say(&mut self, data: &[u8]) -> Vec<u8> {
        match self.state {
            State::Over => vec![],
            State::Open if self.closed => vec![],
            State::Open => {
                self.used |= !data.is_empty();
                self.pack(DATA, data)
            }
            _ => {
                self.waiting.extend(data);
                vec![]
            }
        }
    }

    pub fn close(&mut self) -> (Vec<u8>, bool) {
        match self.state {
            State::Over => (vec![], true),
            State::Open => {
                let first = !std::mem::replace(&mut self.closed, true);
                (if first { self.pack(ALERT, &[1, alert::CLOSE]) } else { vec![] }, true)
            }
            _ => {
                self.closing = true;
                (vec![], false)
            }
        }
    }

    pub fn left(&mut self) -> Option<String> {
        let silent = !std::mem::replace(&mut self.used, true);
        match self.state {
            State::Key | State::Change | State::Finished if silent => Some(": the program closed the connection right after the certificate, it may expect a specific one".into()),
            State::Open if silent && !self.closed => Some(": the program closed the connection after the handshake without sending anything, it may expect a specific certificate".into()),
            _ => None,
        }
    }

    fn over(&mut self, got: &mut Got) {
        (self.state, self.used, got.dead) = (State::Over, true, true)
    }

    fn pack(&mut self, kind: u8, data: &[u8]) -> Vec<u8> {
        let mut out = vec![];
        for part in data.chunks(self.most) {
            let v = match &mut self.write {
                Some(c) => c.seal(kind, part),
                None => part.to_vec(),
            };
            let kind = if self.version == TLS13 && self.write.is_some() { DATA } else { kind };
            out.extend(head(kind, self.version, v.len()));
            out.extend(v)
        }
        out
    }

    fn send(&mut self, kind: u8, body: &[u8], out: &mut Vec<u8>) {
        let m = message(kind, body);
        self.messages.extend(&m);
        out.extend(self.pack(HANDSHAKE, &m))
    }

    fn record(&mut self, t: &mut Take, got: &mut Got) -> Res<bool> {
        if self.state == State::Hello && t.0.first().is_some_and(|b| b & 0x80 != 0) && self.messages.is_empty() {
            return self.old_hello(t, got);
        }
        let Some(h) = t.0.get(..5) else { return Ok(false) };
        let (kind, n) = (h[0], u16::from_be_bytes([h[3], h[4]]) as usize);
        if !(CHANGE..=DATA).contains(&kind) || h[1] != 3 {
            return Err(bad(alert::UNEXPECTED, "the program sent data that is not TLS"));
        }
        if n > MOST + 2048 {
            return Err(bad(alert::TOO_LONG, "the program sent an oversized record"));
        }
        let Some(body) = t.0.get(5..5 + n) else { return Ok(false) };
        t.0 = &t.0[5 + n..];
        let bare = self.version == TLS13
            && (kind == CHANGE && body == [1] || kind == ALERT && n == 2 && self.state != State::Open);
        if bare && kind == CHANGE {
            return Ok(true);
        }
        let (kind, body) = match &mut self.read {
            Some(c) if !bare => c.open(kind, body)?,
            _ if n > MOST => return Err(bad(alert::TOO_LONG, "the program sent an oversized record")),
            _ => (kind, body.to_vec()),
        };
        match kind {
            HANDSHAKE => {
                self.part.extend(body);
                let all = std::mem::take(&mut self.part);
                let mut t = Take(&all);
                while let Some(h) = t.0.get(..4) {
                    let n = u32::from_be_bytes([0, h[1], h[2], h[3]]) as usize;
                    if n > LONGEST {
                        return Err(garbled());
                    }
                    let Some(m) = t.some(4 + n) else { break };
                    self.message(m, got)?;
                    if self.state == State::Over {
                        return Ok(true);
                    }
                }
                self.part = t.0.to_vec()
            }
            ALERT => self.alert(&body, got)?,
            CHANGE if self.state == State::Change && body == [1] && self.part.is_empty() => {
                self.read = self.ready.as_ref().map(|r| r[0].clone());
                self.state = State::Finished
            }
            DATA if self.state == State::Open => {
                self.used |= !body.is_empty();
                got.plain.extend(body)
            }
            _ => return Err(bad(alert::UNEXPECTED, "the program sent an unexpected message")),
        }
        Ok(true)
    }

    fn alert(&mut self, body: &[u8], got: &mut Got) -> Res<()> {
        let &[level, n] = body else { return Err(garbled()) };
        if n == alert::CLOSE {
            got.news.extend(self.left());
            if self.state == State::Open {
                got.bye = true
            } else {
                self.over(got)
            }
            return Ok(());
        }
        if n == alert::CANCELED || level == 1 && self.version != TLS13 {
            return Ok(());
        }
        let shown = matches!(self.state, State::Key | State::Change | State::Finished)
            || self.state == State::Open && !self.used;
        got.news.push(if shown && about_certificate(n) {
            format!(
                ": the program rejected the certificate (alert \"{}\"), it may expect a specific one",
                alert_name(n)
            )
        } else {
            format!(": the program ended the connection with alert \"{}\"", alert_name(n))
        });
        self.over(got);
        Ok(())
    }

    fn message(&mut self, m: &[u8], got: &mut Got) -> Res<()> {
        let body = &m[4..];
        match (self.state, m[0]) {
            (State::Hello | State::Again, msg::CLIENT_HELLO) => {
                let h = Hello::read(body).ok_or_else(garbled)?;
                self.answer(h, m, got)
            }
            (State::Key, msg::CLIENT_KEY) => {
                self.messages.extend(m);
                self.keys(body)
            }
            (State::Finished, msg::FINISHED) => self.finished(m, got),
            (State::Open, msg::KEY_UPDATE) if self.version == TLS13 => self.update(body, got),
            (State::Open, msg::CLIENT_HELLO) if self.version != TLS13 => {
                got.out.extend(self.pack(ALERT, &[1, alert::NO_RENEGOTIATION]));
                Ok(())
            }
            _ => Err(bad(alert::UNEXPECTED, "the program sent an unexpected message")),
        }
    }

    fn old_hello(&mut self, t: &mut Take, got: &mut Got) -> Res<bool> {
        let Some(h) = t.0.get(..2) else { return Ok(false) };
        let n = 2 + ((h[0] as usize & 0x7f) << 8 | h[1] as usize);
        let Some(m) = t.some(n) else { return Ok(false) };
        let h = Hello::read_old(m).ok_or_else(garbled)?;
        self.answer(h, &m[2..], got).map(|_| true)
    }

    fn answer(&mut self, h: Hello, m: &[u8], got: &mut Got) -> Res<()> {
        let again = self.state == State::Again;
        let v = [TLS13, TLS12, TLS11, TLS10].into_iter().find(|v| h.speaks(*v) && self.choose(*v, &h).is_some());
        let Some(v) = v.filter(|v| !again || *v == TLS13) else {
            return Err(if [TLS13, TLS12, TLS11, TLS10].iter().any(|v| h.speaks(*v)) {
                let list: Vec<String> = h.suites.iter().take(12).map(|s| format!("{s:#06x}")).collect();
                bad(
                    alert::NO_COMMON,
                    format!("the program offers nothing that is supported (ciphers {})", list.join(", ")),
                )
            } else {
                bad(alert::VERSION, "the program only speaks SSL 3.0 or older, which is not supported")
            });
        };
        if let Some(n) = &h.name {
            self.name = n.clone()
        }
        self.version = v;
        self.suite = self.choose(v, &h).unwrap();
        self.most = h.small.map_or(MOST, |n| 256 << n);
        self.random = self.dice.roll();
        self.messages.extend(m);
        if !again {
            let odd = !h.alpn.is_empty() && !h.alpn.iter().any(|a| a == HTTP);
            let odd = if odd {
                let list: Vec<String> = h.alpn.iter().take(4).map(|a| crate::linux::show::quote(a, 40)).collect();
                format!(". The program requests {}, only http/1.1 is offered", list.join(", "))
            } else {
                String::new()
            };
            got.news.push(format!(" ({}), simulated{odd}", self.version()));
        }
        self.hello = h;
        if v == TLS13 {
            self.answer13(got)
        } else {
            self.answer12(got)
        }
    }

    fn choose(&self, v: u16, h: &Hello) -> Option<Suite> {
        SUITES
            .iter()
            .find(|s| {
                h.suites.contains(&s.id)
                    && match s.exchange {
                        Exchange::Tls13 => {
                            v == TLS13
                                && group(h).is_some()
                                && [Kind::Ecdsa, Kind::Rsa].iter().any(|k| scheme(*k, v, h).is_some())
                        }
                        _ if v == TLS13
                            || v < TLS12
                                && !matches!(s.alg, Alg::Aes128Cbc(Hash::Sha1) | Alg::Aes256Cbc(Hash::Sha1)) =>
                        {
                            false
                        }
                        Exchange::Ecdhe(k) => {
                            group(h).is_some()
                                && scheme(k, v, h).is_some()
                                && (k == Kind::Rsa || h.groups.as_ref().is_none_or(|g| g.contains(&P256)))
                        }
                        Exchange::Rsa => true,
                    }
            })
            .copied()
    }

    fn certificate(&self, k: Kind) -> (Vec<u8>, Option<Vec<u8>>) {
        let issuer = cert::Issuer::of(self.owner);
        let asked = self.hello.name.as_deref().map(|n| n.trim_end_matches('.'));
        let (c, serial) = match asked.or(self.host.as_deref()) {
            Some(n) if n.parse::<IpAddr>().is_err() => {
                issuer.server(k, Some(n), asked.is_none().then_some(self.ip), self.now)
            }
            n => issuer.server(k, None, Some(n.and_then(|n| n.parse().ok()).unwrap_or(self.ip)), self.now),
        };
        (c, self.hello.status.then(|| [&[1][..], &longer(&issuer.still_good(&serial, self.now))].concat()))
    }

    fn half(&mut self, group: u16) -> Vec<u8> {
        loop {
            let s = self.dice.roll();
            let public = if group == X25519 {
                x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(s)).to_bytes().to_vec()
            } else {
                let Ok(k) = p256::SecretKey::from_slice(&s) else { continue };
                k.public_key().to_sec1_point(false).as_bytes().to_vec()
            };
            self.secret = Some((group, s));
            return public;
        }
    }

    fn shared(&self, theirs: &[u8]) -> Res<Vec<u8>> {
        let wrong = || bad(alert::ILLEGAL, "the program sent an invalid key");
        let (group, s) = self.secret.ok_or_else(wrong)?;
        if group == X25519 {
            let k: [u8; 32] = theirs.try_into().map_err(|_| wrong())?;
            let r = x25519_dalek::StaticSecret::from(s).diffie_hellman(&k.into());
            return if r.was_contributory() { Ok(r.to_bytes().to_vec()) } else { Err(wrong()) };
        }
        let k = p256::PublicKey::from_sec1_bytes(theirs).map_err(|_| wrong())?;
        Ok(p256::SecretKey::from_slice(&s).unwrap().diffie_hellman(&k).raw_secret_bytes().to_vec())
    }

    fn sign(&mut self, k: Kind, scheme: u16, d: &[u8]) -> Vec<u8> {
        let issuer = cert::Issuer::of(self.owner);
        if k == Kind::Ecdsa {
            let hash = if scheme == 0x0403 { Hash::Sha256 } else { Hash::Sha1 }.of(d);
            let s: p256::ecdsa::Signature = issuer.ec.sign_prehash(&hash).expect("the hash is long enough");
            return s.to_der().as_bytes().to_vec();
        }
        let key = &issuer.rsa;
        let dice = &mut self.dice;
        match scheme {
            0x0804 => key.pss_sign_prehash_with_rng::<Sha256, _>(dice, &Sha256::digest(d)),
            0x0805 => key.pss_sign_prehash_with_rng::<Sha384, _>(dice, &Sha384::digest(d)),
            0x0806 => key.pss_sign_prehash_with_rng::<Sha512, _>(dice, &Sha512::digest(d)),
            0x0401 => key.pkcs1v15_sign_prehash::<Sha256>(&Sha256::digest(d)),
            0x0501 => key.pkcs1v15_sign_prehash::<Sha384>(&Sha384::digest(d)),
            0x0601 => key.pkcs1v15_sign_prehash::<Sha512>(&Sha512::digest(d)),
            0x0201 => key.pkcs1v15_sign_prehash::<Sha1>(&Sha1::digest(d)),
            _ => key.sign(Pkcs1v15Sign::new_unprefixed(), &Hash::Both.of(d)),
        }
        .expect("the key is big enough")
    }

    fn open(&mut self, got: &mut Got) {
        self.state = State::Open;
        (self.messages, self.hello, self.secret) = Default::default();
        let w = std::mem::take(&mut self.waiting);
        got.out.extend(self.say(&w));
        if self.closing {
            got.out.extend(self.close().0);
            got.dead = true
        }
    }

    fn finished(&mut self, m: &[u8], got: &mut Got) -> Res<()> {
        if self.version == TLS13 {
            if m[4..] != self.expected {
                return Err(bad(alert::DECRYPT, "the keys of the program do not match"));
            }
            self.read = Some(self.cipher13(0));
        } else {
            let hash = self.hash();
            let end = |s: &Tls, label| hash.prf(&s.master, label, &hash.of(&s.messages), 12);
            if m[4..] != end(self, "client finished") {
                return Err(bad(alert::DECRYPT, "the keys of the program do not match"));
            }
            self.messages.extend(m);
            got.out.extend(self.pack(CHANGE, &[1]));
            self.write = self.ready.take().map(|[_, w]| w);
            let end = end(self, "server finished");
            self.send(msg::FINISHED, &end, &mut got.out)
        }
        self.open(got);
        Ok(())
    }

    fn hash(&self) -> Hash {
        if self.version < TLS12 {
            Hash::Both
        } else {
            self.suite.hash
        }
    }

    fn cipher13(&self, who: usize) -> Cipher {
        self.cipher_of(&self.traffic[who])
    }

    fn cipher_of(&self, s: &[u8]) -> Cipher {
        let (a, h) = (self.suite.alg, self.suite.hash);
        Cipher {
            alg: a,
            version: TLS13,
            key: h.expand(s, "key", &[], a.key_len()),
            iv: h.expand(s, "iv", &[], 12),
            mac: vec![],
            count: 0,
        }
    }

    fn answer13(&mut self, got: &mut Got) -> Res<()> {
        let h = self.suite.hash;
        let again = self.state == State::Again;
        let share = [X25519, P256].iter().find_map(|g| self.hello.shares.iter().find(|s| s.0 == *g)).cloned();
        let (random, key) = match &share {
            Some((g, _)) => (self.random, self.half(*g)),
            None if again => return Err(bad(alert::ILLEGAL, "the program did not send the requested key")),
            None => {
                let first = message(msg::HASH, &h.of(&self.messages));
                self.messages = first;
                (AGAIN, vec![])
            }
        };
        let g = share.as_ref().map_or_else(|| group(&self.hello).unwrap(), |s| s.0);
        let mut ext = extension(43, &TLS13.to_be_bytes());
        ext.extend(extension(
            51,
            &if share.is_some() { [&g.to_be_bytes()[..], &long(&key)].concat() } else { g.to_be_bytes().to_vec() },
        ));
        let hello = [
            &TLS12.to_be_bytes()[..],
            &random,
            &short(&self.hello.session),
            &self.suite.id.to_be_bytes(),
            &[0],
            &long(&ext),
        ]
        .concat();
        self.send(msg::SERVER_HELLO, &hello, &mut got.out);
        if !again && !self.hello.session.is_empty() {
            // middleboxes expect to see this
            got.out.extend(self.pack(CHANGE, &[1]))
        }
        let Some((_, theirs)) = share else {
            self.state = State::Again;
            return Ok(());
        };
        let zero = vec![0; h.len()];
        let start = h.derive(&h.mac(&zero, &[&zero]), "derived", &[]);
        let secret = h.mac(&start, &[&self.shared(&theirs)?]);
        let [client, server] = ["c hs traffic", "s hs traffic"].map(|l| h.derive(&secret, l, &self.messages));
        self.read = Some(self.cipher_of(&client));
        self.write = Some(self.cipher_of(&server));
        let ext = long(&self.extras());
        self.send(msg::EXTENSIONS, &ext, &mut got.out);
        let (kind, scheme) =
            [Kind::Ecdsa, Kind::Rsa].iter().find_map(|k| Some((*k, scheme(*k, TLS13, &self.hello)?))).unwrap();
        let (c, good) = self.certificate(kind);
        let good = long(&good.map_or(vec![], |g| extension(5, &g)));
        self.send(msg::CERTIFICATE, &[&[0][..], &longer(&[longer(&c), good].concat())].concat(), &mut got.out);
        let what = [&[b' '; 64][..], b"TLS 1.3, server CertificateVerify\0", &h.of(&self.messages)].concat();
        let sig = self.sign(kind, scheme, &what);
        self.send(msg::VERIFY, &[&scheme.to_be_bytes()[..], &long(&sig)].concat(), &mut got.out);
        let end = |s: &Tls, secret: &[u8]| h.mac(&h.expand(secret, "finished", &[], h.len()), &[&h.of(&s.messages)]);
        let ours = end(self, &server);
        self.send(msg::FINISHED, &ours, &mut got.out);
        self.expected = end(self, &client);
        let master = h.mac(&h.derive(&secret, "derived", &[]), &[&zero]);
        self.traffic = ["c ap traffic", "s ap traffic"].map(|l| h.derive(&master, l, &self.messages));
        self.write = Some(self.cipher13(1));
        self.state = State::Finished;
        Ok(())
    }

    fn update(&mut self, body: &[u8], got: &mut Got) -> Res<()> {
        let h = self.suite.hash;
        let next = |s: &[u8]| h.expand(s, "traffic upd", &[], h.len());
        if !matches!(body, [0 | 1]) {
            return Err(garbled());
        }
        self.traffic[0] = next(&self.traffic[0]);
        self.read = Some(self.cipher13(0));
        if body == [1] && !self.closed {
            got.out.extend(self.pack(HANDSHAKE, &message(msg::KEY_UPDATE, &[0])));
            self.traffic[1] = next(&self.traffic[1]);
            self.write = Some(self.cipher13(1))
        }
        Ok(())
    }

    fn extras(&self) -> Vec<u8> {
        let mut v = vec![];
        if let Some(n) = self.hello.small {
            v.extend(extension(1, &[n]))
        }
        if self.hello.alpn.iter().any(|a| a == HTTP) {
            v.extend(extension(16, &long(&short(HTTP))))
        }
        v
    }

    fn answer12(&mut self, got: &mut Got) -> Res<()> {
        let mut ext = self.extras();
        if self.hello.renegotiation {
            ext.extend(extension(0xff01, &[0]))
        }
        if self.hello.long_master {
            ext.extend(extension(23, &[]))
        }
        let curve = matches!(self.suite.exchange, Exchange::Ecdhe(_));
        if curve && self.hello.points {
            ext.extend(extension(11, &[1, 0]))
        }
        if self.hello.status {
            ext.extend(extension(5, &[]))
        }
        let ext = if ext.is_empty() { vec![] } else { long(&ext) };
        let hello =
            [&self.version.to_be_bytes()[..], &self.random, &[0], &self.suite.id.to_be_bytes(), &[0], &ext].concat();
        self.send(msg::SERVER_HELLO, &hello, &mut got.out);
        let kind = if let Exchange::Ecdhe(k) = self.suite.exchange { k } else { Kind::Rsa };
        let (c, good) = self.certificate(kind);
        self.send(msg::CERTIFICATE, &longer(&longer(&c)), &mut got.out);
        if let Some(g) = good {
            self.send(msg::STATUS, &g, &mut got.out)
        }
        if curve {
            let g = group(&self.hello).unwrap();
            let key = [&[3][..], &g.to_be_bytes(), &short(&self.half(g))].concat();
            let s = scheme(kind, self.version, &self.hello).unwrap();
            let sig = self.sign(kind, s, &[&self.hello.random[..], &self.random, &key].concat());
            let s = if self.version == TLS12 { s.to_be_bytes().to_vec() } else { vec![] };
            self.send(msg::SERVER_KEY, &[&key[..], &s, &long(&sig)].concat(), &mut got.out)
        }
        self.send(msg::SERVER_DONE, &[], &mut got.out);
        self.state = State::Key;
        Ok(())
    }

    fn keys(&mut self, body: &[u8]) -> Res<()> {
        let mut t = Take(body);
        let first = if self.suite.exchange == Exchange::Rsa {
            let made = cert::Issuer::of(self.owner).rsa.pkcs1v15_decrypt(t.long().ok_or_else(garbled)?);
            // a wrong key only fails later, so that the server cannot be used as an oracle
            made.ok().filter(|k| k.len() == 48).unwrap_or([self.dice.roll(), self.dice.roll()].concat()[..48].to_vec())
        } else {
            self.shared(t.short().ok_or_else(garbled)?)?
        };
        if !t.0.is_empty() {
            return Err(garbled());
        }
        let (h, v) = (self.hash(), self.version);
        self.master = if self.hello.long_master {
            h.prf(&first, "extended master secret", &h.of(&self.messages), 48)
        } else {
            h.prf(&first, "master secret", &[self.hello.random, self.random].concat(), 48)
        };
        let alg = self.suite.alg;
        let sizes = [alg.mac_len(), alg.key_len(), alg.iv_len(v)];
        let block = h.prf(
            &self.master,
            "key expansion",
            &[self.random, self.hello.random].concat(),
            2 * sizes.iter().sum::<usize>(),
        );
        let mut t = Take(&block);
        let [macs, keys, ivs] = sizes.map(|n| [0, 1].map(|_| t.some(n).unwrap().to_vec()));
        self.ready = Some([0, 1].map(|i| Cipher {
            alg,
            version: v,
            key: keys[i].clone(),
            iv: ivs[i].clone(),
            mac: macs[i].clone(),
            count: 0,
        }));
        self.state = State::Change;
        Ok(())
    }
}

const HTTP: &[u8] = b"http/1.1";
/// The random value that marks a `HelloRetryRequest`.
const AGAIN: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11,
    0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

fn group(h: &Hello) -> Option<u16> {
    match &h.groups {
        Some(l) => [X25519, P256].into_iter().find(|g| l.contains(g)),
        None => Some(P256),
    }
}

fn scheme(k: Kind, v: u16, h: &Hello) -> Option<u16> {
    let old = if k == Kind::Rsa { 0x0201 } else { 0x0203 };
    match &h.schemes {
        _ if v < TLS12 => Some(0),
        None => (v == TLS12).then_some(old),
        Some(l) => {
            let ours = if k == Kind::Rsa { FOR_RSA } else { FOR_ECDSA };
            ours.iter().find(|s| l.contains(s) && (v == TLS12 || matches!(**s, 0x0403 | 0x0804..=0x0806))).copied()
        }
    }
}

fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    [&[kind][..], &longer(body)].concat()
}

fn extension(kind: u16, body: &[u8]) -> Vec<u8> {
    [&kind.to_be_bytes()[..], &long(body)].concat()
}

fn short(b: &[u8]) -> Vec<u8> {
    [&[b.len() as u8][..], b].concat()
}

fn long(b: &[u8]) -> Vec<u8> {
    [&(b.len() as u16).to_be_bytes()[..], b].concat()
}

fn longer(b: &[u8]) -> Vec<u8> {
    [&(b.len() as u32).to_be_bytes()[1..], b].concat()
}

#[cfg(test)]
pub(crate) mod tests;
