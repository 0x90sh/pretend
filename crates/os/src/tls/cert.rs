//! Certificates of the simulated servers. The keys are part of the program and not secret: they only
//! count inside the emulated machine, which trusts the root of its own [`Issuer`].

use crate::owner::Dice;
use p256::ecdsa::SigningKey;
use pretend_keep::Keep;
use rsa::traits::PublicKeyParts;
use rsa::{BoxedUint, PrivateKey, PublicKey};
use sha1::{Digest, Sha1};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};

/// Two RSA primes each for the root and the servers, then the P-256 key of the servers.
const KEYS: &[u8; 544] = include_bytes!("keys.bin");
/// RSA primes for the other machines. Searching for new ones would delay every start.
const PRIMES: &[u8; 64 * 128] = include_bytes!("primes.bin");

const DAY: u64 = 86_400;
const NAME: &str = "Server Authentication Root CA 3";
const ORG: &str = "Server Certification Authority";
const PLACES: &[&str] = &[
    "Atlantic",
    "Central",
    "Continental",
    "Eastern",
    "National",
    "Nordic",
    "Pacific",
    "Southern",
    "United",
    "Western",
];
const TASKS: &[&str] = &[
    "Certification",
    "Electronic Identity",
    "Network Security",
    "Secure Server",
    "Signature",
    "Trusted Server",
    "Validation",
];
const KINDS: &[&str] = &["Alliance", "Authority", "Center", "Services"];

#[derive(Clone, Copy, PartialEq, Eq, Debug, Keep)]
pub enum Kind {
    Rsa,
    Ecdsa,
}

fn rsa(p: &[u8], q: &[u8]) -> PrivateKey {
    let [p, q] = [p, q].map(BoxedUint::from_be_slice_vartime);
    PrivateKey::from_p_q(p, q, BoxedUint::from(65_537u64)).expect("the primes are fixed")
}

fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let n: usize = parts.iter().map(|p| p.len()).sum();
    let mut v = vec![tag];
    if n < 128 {
        v.push(n as u8)
    } else {
        let b = n.to_be_bytes();
        let b = &b[b.iter().take_while(|x| **x == 0).count()..];
        v.push(0x80 | b.len() as u8);
        v.extend(b)
    }
    parts.iter().for_each(|p| v.extend(*p));
    v
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, parts)
}

fn int(b: &[u8]) -> Vec<u8> {
    let b = &b[b.iter().take_while(|x| **x == 0).count().min(b.len() - 1)..];
    tlv(2, &[if b[0] & 0x80 != 0 { &[0] } else { &[] }, b])
}

fn bits(b: &[u8]) -> Vec<u8> {
    tlv(3, &[&[0], b])
}

fn oid(b: &[u8]) -> Vec<u8> {
    tlv(6, &[b])
}

const NULL: &[u8] = &[5, 0];
const TRUE: &[u8] = &[1, 1, 0xff];
const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1];
const RSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11];
const EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1];
const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7];
const SHA1: &[u8] = &[0x2b, 14, 3, 2, 26];
const FOR_SERVERS: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 3, 1];
const STATUS: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 48, 1, 1];

fn time(t: u64, whole: bool) -> Vec<u8> {
    let z = t / DAY + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    let y = era * 400 + yoe + (m <= 2) as u64;
    let s = t % DAY;
    let rest = format!("{m:02}{d:02}{:02}{:02}{:02}Z", s / 3600, s / 60 % 60, s % 60);
    if y < 2050 && !whole {
        tlv(0x17, &[format!("{:02}", y % 100).as_bytes(), rest.as_bytes()])
    } else {
        tlv(0x18, &[format!("{:04}", y.min(9999)).as_bytes(), rest.as_bytes()])
    }
}

fn name(org: Option<&str>, cn: &str) -> Vec<u8> {
    let part = |id: u8, t: &str| tlv(0x31, &[&seq(&[&oid(&[0x55, 4, id]), &tlv(0x0c, &[t.as_bytes()])])]);
    seq(&[&org.map_or(vec![], |o| part(10, o)), &part(3, cn)])
}

fn ext(id: u8, critical: bool, value: &[u8]) -> Vec<u8> {
    seq(&[&oid(&[0x55, 0x1d, id]), if critical { TRUE } else { &[] }, &tlv(4, &[value])])
}

/// A public key as certificates hold it, and its identifier.
fn public(kind: &[&[u8]], key: &[u8]) -> (Vec<u8>, Vec<u8>) {
    (seq(&[&seq(kind), &bits(key)]), Sha1::digest(key).to_vec())
}

fn rsa_public(k: &PrivateKey) -> (Vec<u8>, Vec<u8>) {
    public(&[&oid(RSA), NULL], &seq(&[&int(&k.n().to_be_bytes()), &int(&k.e().to_be_bytes())]))
}

fn ec_public(k: &SigningKey) -> (Vec<u8>, Vec<u8>) {
    public(&[&oid(EC), &oid(P256)], k.verifying_key().to_sec1_point(false).as_bytes())
}

/// The authority that signs for the simulated servers of a machine, and the keys of these servers.
pub struct Issuer {
    key: PrivateKey,
    pub rsa: PrivateKey,
    pub ec: SigningKey,
    org: String,
    name: String,
    id: Vec<u8>,
    der: Vec<u8>,
}

impl Issuer {
    /// The issuer of the machine whose owner has this `chance`. The usual machine has 0.
    pub fn of(chance: u64) -> Arc<Issuer> {
        const MOST: usize = 64;
        static KNOWN: Mutex<BTreeMap<u64, Arc<Issuer>>> = Mutex::new(BTreeMap::new());
        if chance == 0 {
            return usual().clone();
        }
        let mut known = KNOWN.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(i) = known.get(&chance) {
            return i.clone();
        }
        if known.len() >= MOST {
            known.clear()
        }
        let i = Arc::new(Issuer::new(chance));
        known.insert(chance, i.clone());
        i
    }

    fn new(chance: u64) -> Issuer {
        if chance == 0 {
            let ec = SigningKey::from_slice(&KEYS[512..]).expect("the key is fixed");
            let [key, rsa] = [0, 256].map(|at| rsa(&KEYS[at..at + 128], &KEYS[at + 128..at + 256]));
            return Issuer::with([key, rsa], ec, [ORG.into(), NAME.into()], [1_452_556_800, 2_399_328_000]);
        }
        let d = &mut Dice(chance ^ 0x6973_7375_6572);
        let mut left: Vec<&[u8]> = PRIMES.chunks(128).collect();
        let keys = [(); 2].map(|_| {
            let [p, q] = [(); 2].map(|_| left.swap_remove(d.below(left.len() as u64) as usize));
            rsa(p, q)
        });
        let ec = loop {
            let k: Vec<u8> = (0..4).flat_map(|_| d.next().to_be_bytes()).collect();
            if let Ok(k) = SigningKey::from_slice(&k) {
                break k;
            }
        };
        let who = format!("{} {}", d.pick(PLACES), d.pick(TASKS));
        let name = format!("{who} Root CA {}", d.pick(&["1", "2", "3", "G2", "G3", "R1", "R4"]));
        let from = 1_136_073_600 + d.below(3652 * DAY);
        let org = format!("{who} {}", d.pick(KINDS));
        Issuer::with(keys, ec, [org, name], [from, from / DAY * DAY + 10_957 * DAY])
    }

    fn with([key, rsa]: [PrivateKey; 2], ec: SigningKey, [org, name]: [String; 2], [from, to]: [u64; 2]) -> Issuer {
        let (public, id) = rsa_public(&key);
        let exts = [
            ext(19, true, &seq(&[TRUE])),
            // `keyCertSign`, `cRLSign`
            ext(15, true, &[3, 2, 1, 6]),
            ext(14, false, &tlv(4, &[&id])),
        ];
        let mut i = Issuer { key, rsa, ec, org, name, id, der: vec![] };
        i.der = i.signed(&Sha256::digest(&i.id)[..15], &i.subject(), [from, to], &public, &exts);
        i
    }

    fn subject(&self) -> Vec<u8> {
        name(Some(&self.org), &self.name)
    }

    fn seal(&self, body: &[u8]) -> Vec<u8> {
        let sig = self.key.pkcs1v15_sign_prehash::<Sha256>(&Sha256::digest(body)).expect("the key is big enough");
        seq(&[body, &seq(&[&oid(RSA_SHA256), NULL]), &bits(&sig)])
    }

    fn signed(&self, serial: &[u8], subject: &[u8], [from, to]: [u64; 2], key: &[u8], exts: &[Vec<u8>]) -> Vec<u8> {
        self.seal(&seq(&[
            &tlv(0xa0, &[&int(&[2])]),
            &int(serial),
            &seq(&[&oid(RSA_SHA256), NULL]),
            &self.subject(),
            &seq(&[&time(from, false), &time(to, false)]),
            subject,
            key,
            &tlv(0xa3, &[&seq(&[&exts.concat()])]),
        ]))
    }

    /// The root certificate.
    pub fn root(&self) -> &[u8] {
        &self.der
    }

    /// A certificate for a server, and its serial number.
    pub fn server(&self, kind: Kind, host: Option<&str>, ip: Option<IpAddr>, now: u64) -> (Vec<u8>, Vec<u8>) {
        let mut alt = vec![];
        if let Some(h) = host {
            alt.extend(tlv(0x82, &[h.as_bytes()]))
        }
        match ip {
            Some(IpAddr::V4(v)) => alt.extend(tlv(0x87, &[&v.octets()])),
            Some(IpAddr::V6(v)) => alt.extend(tlv(0x87, &[&v.octets()])),
            None => {}
        }
        let shown = host.map(String::from).or(ip.map(|i| i.to_string())).unwrap_or_default();
        let shown = shown.get(shown.len().saturating_sub(64)..).unwrap_or("").trim_start_matches('.');
        let day = now / DAY * DAY;
        let mut serial = Sha256::digest([shown.as_bytes(), &day.to_le_bytes(), &[kind as u8]].concat())[..16].to_vec();
        serial[0] = serial[0] & 0x3f | 0x40;
        let from = day.saturating_sub((10 + serial[1] as u64 % 40) * DAY);
        let (key, id) = if kind == Kind::Ecdsa { ec_public(&self.ec) } else { rsa_public(&self.rsa) };
        let exts = [
            ext(19, true, &seq(&[])),
            // `digitalSignature`, with RSA also `keyEncipherment`
            ext(15, true, if kind == Kind::Rsa { &[3, 2, 5, 0xa0] } else { &[3, 2, 7, 0x80] }),
            ext(37, false, &seq(&[&oid(FOR_SERVERS)])),
            ext(14, false, &tlv(4, &[&id])),
            ext(35, false, &seq(&[&tlv(0x80, &[&self.id])])),
            ext(17, false, &seq(&[&alt])),
        ];
        (self.signed(&serial, &name(None, shown), [from, from + 90 * DAY], &key, &exts), serial)
    }

    /// The OCSP response that a certificate is not revoked. Windows asks for it, and some programs do
    /// not continue without.
    pub fn still_good(&self, serial: &[u8], now: u64) -> Vec<u8> {
        let day = now / DAY * DAY;
        let root = self.subject();
        let which =
            seq(&[&seq(&[&oid(SHA1), NULL]), &tlv(4, &[&Sha1::digest(&root)]), &tlv(4, &[&self.id]), &int(serial)]);
        let one = seq(&[&which, &[0x80, 0], &time(day, true), &tlv(0xa0, &[&time(day + 7 * DAY, true)])]);
        // GnuTLS finds the signer only by its name
        let all = self.seal(&seq(&[&tlv(0xa1, &[&root]), &time(day, true), &seq(&[&one])]));
        seq(&[&[10, 1, 0], &tlv(0xa0, &[&seq(&[&oid(STATUS), &tlv(4, &[&all])])])])
    }

    pub fn pem(&self) -> String {
        const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut b = String::new();
        for c in self.der.chunks(3) {
            let n = c.iter().fold(0u32, |n, x| n << 8 | *x as u32) << (8 * (3 - c.len()));
            (0..4).for_each(|i| b.push(if i <= c.len() { ABC[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' }))
        }
        let lines: Vec<&str> = (0..b.len()).step_by(64).map(|i| &b[i..b.len().min(i + 64)]).collect();
        format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", lines.join("\n"))
    }

    /// Names of the root in a certificate directory: its file, and the link that OpenSSL looks for.
    /// The link is named after a hash of the lowercase subject without its outer header.
    pub fn files(&self) -> (String, String) {
        let subject = name(Some(&self.org.to_lowercase()), &self.name.to_lowercase());
        let hash = Sha1::digest(Der(&subject).want(0x30).unwrap_or(&[]));
        let hash = u32::from_le_bytes([hash[0], hash[1], hash[2], hash[3]]);
        (self.name.replace(' ', "_") + ".pem", format!("{hash:08x}.0"))
    }

    /// The entry below `HKLM\SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates`: the key name,
    /// which is the SHA-1 of the certificate, and its `Blob` value.
    pub fn blob(&self) -> (String, Vec<u8>) {
        blob(&self.der, Some(&self.id))
    }

    pub fn check(&self, chain: &[Vec<u8>], name: &str, now: u64) -> Result<(), Doubt> {
        let all: Vec<Info> = chain.iter().take(16).map_while(|c| read(c)).collect();
        let trusted = read(&self.der).expect("our own");
        let mut c = all.first().ok_or(Doubt::Stranger)?;
        for _ in 0..all.len() {
            if now < c.from || now > c.to {
                return Err(Doubt::Time);
            }
            if c.signed_by(&trusted) {
                return if name.is_empty() || all[0].is_for(name) { Ok(()) } else { Err(Doubt::Name) };
            }
            c = all.iter().find(|o| c.signed_by(o)).ok_or(Doubt::Stranger)?
        }
        Err(Doubt::Stranger)
    }
}

fn usual() -> &'static Arc<Issuer> {
    static USUAL: OnceLock<Arc<Issuer>> = OnceLock::new();
    USUAL.get_or_init(|| Arc::new(Issuer::new(0)))
}

pub fn root() -> &'static [u8] {
    usual().root()
}

pub fn server(kind: Kind, host: Option<&str>, ip: Option<IpAddr>, now: u64) -> (Vec<u8>, Vec<u8>) {
    usual().server(kind, host, ip, now)
}

pub fn root_pem() -> String {
    usual().pem()
}

pub fn root_blob() -> (String, Vec<u8>) {
    usual().blob()
}

pub fn check(chain: &[Vec<u8>], name: &str, now: u64) -> Result<(), Doubt> {
    usual().check(chain, name, now)
}

pub fn print(der: &[u8]) -> Vec<u8> {
    Sha1::digest(der).to_vec()
}

fn blob(cert: &[u8], key: Option<&[u8]>) -> (String, Vec<u8>) {
    let print = print(cert);
    let mut v = vec![];
    // property IDs: SHA-1 hash, key identifier, certificate
    for (id, data) in [(3u32, Some(&print[..])), (20, key), (32, Some(cert))] {
        let Some(data) = data else { continue };
        v.extend(id.to_le_bytes());
        v.extend(1u32.to_le_bytes());
        v.extend((data.len() as u32).to_le_bytes());
        v.extend(data)
    }
    (print.iter().map(|b| format!("{b:02X}")).collect(), v)
}

pub fn usual_roots() -> Vec<(String, Vec<u8>, bool)> {
    let mut d = Der(include_bytes!("roots.der"));
    let all = std::iter::from_fn(|| d.next());
    let one = |(_, _, c): (u8, &[u8], &[u8])| {
        let (name, blob) = blob(c, None);
        (name, blob, c.windows(9).any(|w| w == b"Microsoft"))
    };
    all.map(one).collect()
}

struct Der<'a>(&'a [u8]);
impl<'a> Der<'a> {
    fn next(&mut self) -> Option<(u8, &'a [u8], &'a [u8])> {
        let (tag, first) = (*self.0.first()?, *self.0.get(1)?);
        let (head, n) = if first < 0x80 {
            (2, first as usize)
        } else {
            let k = (first & 0x7f) as usize;
            let n = self.0.get(2..2 + k).filter(|_| (1..=4).contains(&k))?;
            (2 + k, n.iter().fold(0, |n, b| n << 8 | *b as usize))
        };
        let (all, rest) = self.0.split_at_checked(head.checked_add(n)?)?;
        self.0 = rest;
        Some((tag, &all[head..], all))
    }

    fn want(&mut self, tag: u8) -> Option<&'a [u8]> {
        self.next().filter(|v| v.0 == tag).map(|v| v.1)
    }

    fn seq(&mut self) -> Option<Der<'a>> {
        self.want(0x30).map(Der)
    }

    fn find(&mut self, tag: u8) -> Option<&'a [u8]> {
        loop {
            let v = self.next()?;
            if v.0 == tag {
                return Some(v.1);
            }
        }
    }
}

pub enum Public {
    Rsa(PublicKey),
    Ec(Vec<u8>),
    Other,
}

pub struct Info {
    pub key: Public,
    body: Vec<u8>,
    known: bool,
    sig: Vec<u8>,
    issuer: Vec<u8>,
    subject: Vec<u8>,
    pub(super) from: u64,
    pub to: u64,
    names: Vec<String>,
    ips: Vec<Vec<u8>>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Doubt {
    Stranger,
    Time,
    Name,
    Silent,
}

fn when(tag: u8, t: &[u8]) -> Option<u64> {
    let n = |a: usize, b: usize| std::str::from_utf8(t.get(a..b)?).ok()?.parse::<u64>().ok();
    let (y, at) = match tag {
        0x17 => (n(0, 2).map(|y| if y < 50 { 2000 + y } else { 1900 + y })?, 2),
        0x18 => (n(0, 4)?, 4),
        _ => return None,
    };
    let (m, d) = (n(at, at + 2)?, n(at + 2, at + 4)?);
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return Some(0);
    }
    let (y, m) = if m > 2 { (y, m - 3) } else { (y - 1, m + 9) };
    let days = y * 365 + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + d - 1 - 719_468;
    Some(days * DAY + n(at + 4, at + 6)? * 3600 + n(at + 6, at + 8)? * 60 + n(at + 8, at + 10).unwrap_or(0))
}

pub fn read(der: &[u8]) -> Option<Info> {
    let mut c = Der(der).seq()?;
    let (_, inner, body) = c.next()?;
    let known = c.seq()?.want(6)? == RSA_SHA256;
    let sig = c.want(3)?.get(1..)?.to_vec();
    let mut t = Der(inner);
    t.find(2)?;
    t.seq()?;
    let issuer = t.next()?.2.to_vec();
    let mut time = t.seq()?;
    let mut day = || time.next().and_then(|(tag, t, _)| when(tag, t));
    let (from, to) = (day()?, day()?);
    let (_, who, subject) = t.next()?;
    let mut key = t.seq()?;
    let mut kind = key.seq()?;
    let (kind, curve) = (kind.want(6)?, kind.next());
    let bits = key.want(3)?.get(1..)?;
    let key = if kind == RSA {
        let mut k = Der(bits).seq()?;
        let mut n = || k.want(2).map(BoxedUint::from_be_slice_vartime);
        PublicKey::new(n()?, n()?).map_or(Public::Other, Public::Rsa)
    } else if kind == EC && curve.is_some_and(|c| c.1 == P256) {
        Public::Ec(bits.to_vec())
    } else {
        Public::Other
    };
    let (mut names, mut ips, mut alt) = (vec![], vec![], false);
    let text = |b: &[u8]| String::from_utf8_lossy(b).to_lowercase();
    let mut exts = t.find(0xa3).and_then(|e| Der(e).seq()).unwrap_or(Der(&[]));
    while let Some(mut e) = exts.seq() {
        if e.want(6)? != [0x55, 0x1d, 17] {
            continue;
        }
        let mut l = Der(e.find(4)?).seq()?;
        alt = true;
        while let Some((tag, v, _)) = l.next() {
            match tag {
                0x82 => names.push(text(v)),
                0x87 => ips.push(v.to_vec()),
                _ => {}
            }
        }
    }
    let mut parts = Der(if alt { &[] } else { who });
    while let Some(mut p) = parts.want(0x31).and_then(|p| Der(p).seq()) {
        if p.want(6)? == [0x55, 4, 3] {
            names.push(text(p.next()?.1))
        }
    }
    Some(Info { key, body: body.to_vec(), known, sig, issuer, subject: subject.to_vec(), from, to, names, ips })
}

pub fn good_from(signature: &[u8]) -> Option<u64> {
    let mut data = Der(Der(signature).seq()?.find(0xa0)?).seq()?;
    let mut all = Der(data.find(0xa0)?);
    let mut last = None;
    for _ in 0..32 {
        let Some((_, _, c)) = all.next() else { break };
        last = last.max(read(c).map(|c| c.from))
    }
    last
}

impl Info {
    pub fn signer(&self) -> String {
        let (mut parts, mut out) = (Der(&self.issuer).seq().unwrap_or(Der(&[])), vec![]);
        while let Some(mut p) = parts.want(0x31).and_then(|p| Der(p).seq()) {
            let (Some(id), Some((tag, v, _))) = (p.want(6), p.next()) else { break };
            let id = match id {
                [0x55, 4, 3] => "CN",
                [0x55, 4, 6] => "C",
                [0x55, 4, 7] => "L",
                [0x55, 4, 8] => "S",
                [0x55, 4, 10] => "O",
                [0x55, 4, 11] => "OU",
                [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 1] => "E",
                [.., 100, 1, 25] => "DC",
                _ => "OID",
            };
            let v = if tag == 0x1e {
                String::from_utf16_lossy(
                    &v.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect::<Vec<_>>(),
                )
            } else {
                String::from_utf8_lossy(v).into()
            };
            let special = v.is_empty()
                || v.starts_with(' ')
                || v.ends_with(' ')
                || v.contains([',', '+', '=', '"', '\n', '<', '>', '#', ';']);
            out.push(if special { format!("{id}=\"{}\"", v.replace('"', "\"\"")) } else { format!("{id}={v}") })
        }
        out.join(", ")
    }

    fn signed_by(&self, other: &Info) -> bool {
        let Public::Rsa(k) = &other.key else { return false };
        self.issuer == other.subject
            && self.known
            && k.pkcs1v15_verify_prehash::<Sha256>(&Sha256::digest(&self.body), &self.sig).is_ok()
    }

    fn is_for(&self, name: &str) -> bool {
        match name.parse() {
            Ok(IpAddr::V4(v)) => return self.ips.iter().any(|i| i[..] == v.octets()),
            Ok(IpAddr::V6(v)) => return self.ips.iter().any(|i| i[..] == v.octets()),
            Err(_) => {}
        }
        let name = name.trim_end_matches('.').to_lowercase();
        let rest = name.split_once('.').map(|n| n.1);
        self.names.iter().any(|n| *n == name || n.strip_prefix("*.").is_some_and(|n| Some(n) == rest))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_772_442_867;

    #[test]
    fn every_machine_trusts_its_own_root() {
        let usual = Issuer::of(0);
        assert_eq!(usual.files(), ("Server_Authentication_Root_CA_3.pem".into(), "7590ec9e.0".into()));
        assert_eq!((usual.root(), usual.blob()), (root(), root_blob()));
        let all = [0, 0x5bd1_e995, 0x1234_5678_9abc_def1].map(Issuer::of);
        for (i, a) in all.iter().enumerate() {
            let info = read(a.root()).unwrap();
            assert!(info.from < NOW && info.to > NOW && info.signer().contains(&a.name));
            for kind in [Kind::Rsa, Kind::Ecdsa] {
                let (c, serial) = a.server(kind, Some("a.example"), None, NOW);
                assert!(a.still_good(&serial, NOW).windows(a.id.len()).any(|w| w == a.id));
                for (k, b) in all.iter().enumerate() {
                    let want = if i == k { Ok(()) } else { Err(Doubt::Stranger) };
                    assert_eq!(b.check(std::slice::from_ref(&c), "a.example", NOW), want, "{kind:?} {i} {k}")
                }
            }
            for b in &all[..i] {
                assert!(a.name != b.name && a.id != b.id && a.files().1 != b.files().1 && a.blob().0 != b.blob().0);
                assert!(rsa_public(&a.rsa) != rsa_public(&b.rsa) && ec_public(&a.ec) != ec_public(&b.ec))
            }
        }
        assert_eq!(Issuer::new(0x5bd1_e995).pem(), all[1].pem());
    }

    #[test]
    fn primes_are_different_and_of_full_size() {
        let mut all: Vec<&[u8]> = PRIMES.chunks(128).collect();
        assert!(all.iter().all(|p| p[0] >= 0xc0 && p[127] & 1 == 1));
        all.sort();
        all.dedup();
        assert_eq!(all.len(), 64)
    }
}
