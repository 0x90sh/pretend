//! Authenticode signatures of driver files. The kernel ignores the certificate stores and trusts the public keys in its
//! code integrity library, so they are read from the library of the simulated system.

use md5::Md5;
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature, VerifyingKey};
use rsa::pkcs1v15::Pkcs1v15Sign;
use rsa::{BoxedUint, PublicKey};
use sha1::{Digest, Sha1};
use sha2::{Sha256, Sha384, Sha512};
use std::sync::Arc;

pub mod listed;

/// Certificates of one signature and keys of the library that are looked at.
const MOST: usize = 32;
const SIGNATURES: usize = 8;

#[derive(Clone, Copy)]
struct Item<'a> {
    tag: u8,
    body: &'a [u8],
    all: &'a [u8],
}

struct Der<'a>(&'a [u8]);
impl<'a> Der<'a> {
    fn next(&mut self) -> Option<Item<'a>> {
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
        Some(Item { tag, body: &all[head..], all })
    }

    fn want(&mut self, tag: u8) -> Option<&'a [u8]> {
        self.next().filter(|v| v.tag == tag).map(|v| v.body)
    }

    fn maybe(&mut self, tag: u8) -> Option<&'a [u8]> {
        if self.0.first() == Some(&tag) {
            self.want(tag)
        } else {
            None
        }
    }

    fn seq(&mut self) -> Option<Der<'a>> {
        self.want(0x30).map(Der)
    }
}

const SIGNED: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 2];
const CONTENT_TYPE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 3];
const DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 4];
/// `SPC_INDIRECT_DATA`, which holds the hash of the file.
const INDIRECT: &[u8] = &[0x2b, 6, 1, 4, 1, 0x82, 0x37, 2, 1, 4];
/// Further signatures, usually with another hash algorithm.
const NESTED: &[u8] = &[0x2b, 6, 1, 4, 1, 0x82, 0x37, 2, 4, 1];
/// Key usages for code, for hardware drivers and for parts of Windows.
const FOR_CODE: [&[u8]; 3] = [
    &[0x2b, 6, 1, 5, 5, 7, 3, 3],
    &[0x2b, 6, 1, 4, 1, 0x82, 0x37, 10, 3, 5],
    &[0x2b, 6, 1, 4, 1, 0x82, 0x37, 10, 3, 6],
];

const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1];
const EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1];
const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Hash {
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

const HASHES: [(&[u8], Hash); 5] = [
    (&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 2, 5], Hash::Md5),
    (&[0x2b, 14, 3, 2, 26], Hash::Sha1),
    (&[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1], Hash::Sha256),
    (&[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 2], Hash::Sha384),
    (&[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 3], Hash::Sha512),
];

impl Hash {
    fn named(oid: &[u8]) -> Option<Hash> {
        HASHES.iter().find(|h| h.0 == oid).map(|h| h.1)
    }

    fn of(self, parts: &[&[u8]]) -> Vec<u8> {
        fn go<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
            let mut d = D::new();
            for p in parts {
                d.update(p)
            }
            d.finalize().to_vec()
        }
        match self {
            Hash::Md5 => go::<Md5>(parts),
            Hash::Sha1 => go::<Sha1>(parts),
            Hash::Sha256 => go::<Sha256>(parts),
            Hash::Sha384 => go::<Sha384>(parts),
            Hash::Sha512 => go::<Sha512>(parts),
        }
    }

    /// The `DigestInfo` that an RSA signature contains.
    fn info(self, parts: &[&[u8]]) -> Vec<u8> {
        let oid = HASHES.iter().find(|h| h.1 == self).expect("every hash is listed").0;
        let sum = self.of(parts);
        let (a, n) = (oid.len() as u8, sum.len() as u8);
        [&[0x30, a + 8 + n, 0x30, a + 4, 6, a][..], oid, &[5, 0, 4, n], &sum].concat()
    }
}

/// How a signature was made: whether with an elliptic curve, and the hash.
type Way = Option<(bool, Hash)>;

fn way(oid: &[u8], hash: Option<Hash>) -> Way {
    const RSA_WITH: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1];
    const EC_WITH: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 4];
    if oid == RSA || oid == EC {
        return Some((oid == EC, hash?));
    }
    if oid == [0x2b, 14, 3, 2, 29] {
        return Some((false, Hash::Sha1));
    }
    match (oid.strip_prefix(RSA_WITH), oid.strip_prefix(EC_WITH)) {
        (Some([4]), _) => Some((false, Hash::Md5)),
        (Some([5]), _) => Some((false, Hash::Sha1)),
        (Some([11]), _) => Some((false, Hash::Sha256)),
        (Some([12]), _) => Some((false, Hash::Sha384)),
        (Some([13]), _) => Some((false, Hash::Sha512)),
        (_, Some([1])) => Some((true, Hash::Sha1)),
        (_, Some([3, 2])) => Some((true, Hash::Sha256)),
        (_, Some([3, 3])) => Some((true, Hash::Sha384)),
        (_, Some([3, 4])) => Some((true, Hash::Sha512)),
        _ => None,
    }
}

enum Key {
    Rsa(PublicKey),
    Ec(VerifyingKey),
    /// Not supported, with whether it belongs to an elliptic curve.
    Other(bool),
}

impl Key {
    fn read(d: &mut Der) -> Option<Key> {
        let mut k = d.seq()?;
        let mut kind = k.seq()?;
        let (oid, curve) = (kind.want(6)?, kind.next());
        let bits = k.want(3)?.get(1..)?;
        if oid == RSA {
            let mut parts = Der(bits).seq()?;
            let (n, e) = (parts.want(2)?, parts.want(2)?);
            let number = BoxedUint::from_be_slice_vartime;
            return Some(PublicKey::new(number(n), number(e)).map_or(Key::Other(false), Key::Rsa));
        }
        if oid == EC && curve.is_some_and(|c| c.body == P256) {
            return Some(VerifyingKey::from_sec1_bytes(bits).map_or(Key::Other(true), Key::Ec));
        }
        Some(Key::Other(oid == EC))
    }

    /// Whether this key made a signature, nothing if the key or the algorithm is not supported.
    fn made(&self, way: Way, parts: &[&[u8]], sig: &[u8]) -> Option<bool> {
        let (curve, hash) = way?;
        match self {
            Key::Rsa(k) => Some(!curve && k.verify(Pkcs1v15Sign::new_unprefixed(), &hash.info(parts), sig).is_ok()),
            Key::Ec(k) => {
                let good = |s: Signature| k.verify_prehash(&hash.of(parts), &s).is_ok();
                Some(curve && Signature::from_der(sig).is_ok_and(good))
            }
            Key::Other(c) => (*c != curve).then_some(false),
        }
    }
}

struct Cert<'a> {
    body: &'a [u8],
    way: Way,
    sig: &'a [u8],
    serial: &'a [u8],
    issuer: &'a [u8],
    subject: &'a [u8],
    key: Key,
    signs_others: bool,
    signs_code: bool,
}

impl<'a> Cert<'a> {
    fn read(d: &'a [u8]) -> Option<Cert<'a>> {
        let mut c = Der(d).seq()?;
        let body = c.next()?;
        let way = way(c.seq()?.want(6)?, None);
        let sig = c.want(3)?.get(1..)?;
        let mut t = Der(body.body);
        t.maybe(0xa0);
        let serial = t.want(2)?;
        t.seq()?;
        let issuer = t.next()?.all;
        t.seq()?;
        let subject = t.next()?.all;
        let key = Key::read(&mut t)?;
        let (mut signs_others, mut signs_code) = (false, true);
        t.maybe(0x81);
        t.maybe(0x82);
        let mut more = t.maybe(0xa3).and_then(|e| Der(e).seq()).unwrap_or(Der(&[]));
        while let Some(mut e) = more.seq() {
            let oid = e.want(6)?;
            e.maybe(1);
            let value = e.want(4)?;
            match oid {
                [0x55, 0x1d, 19] => {
                    signs_others = Der(value).seq()?.maybe(1).is_some_and(|b| b.first().is_some_and(|b| *b != 0))
                }
                [0x55, 0x1d, 37] => {
                    let mut uses = Der(value).seq()?;
                    signs_code = std::iter::from_fn(|| uses.want(6)).any(|u| FOR_CODE.contains(&u))
                }
                _ => {}
            }
        }
        Some(Cert { body: body.all, way, sig, serial, issuer, subject, key, signs_others, signs_code })
    }
}

/// The common name, or the organization if there is none.
fn called(name: &[u8]) -> String {
    let mut parts = Der(name).seq().unwrap_or(Der(&[]));
    let (mut common, mut org) = (None, None);
    while let Some(mut p) = parts.want(0x31).and_then(|p| Der(p).seq()) {
        match (p.want(6), p.next()) {
            (Some([0x55, 4, 3]), v) => common = v,
            (Some([0x55, 4, 10]), v) => org = v,
            _ => {}
        }
    }
    let Some(v) = common.or(org) else { return "an issuer without a name".into() };
    let text = if v.tag == 0x1e {
        let units: Vec<u16> = v.body.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(v.body).into_owned()
    };
    text.chars().filter(|c| !c.is_control()).take(100).collect()
}

/// The values of an attribute of a signature.
fn attribute<'a>(list: &'a [u8], wanted: &[u8]) -> Option<&'a [u8]> {
    let mut list = Der(list);
    while let Some(mut a) = list.seq() {
        if a.want(6)? == wanted {
            return a.want(0x31);
        }
    }
    None
}

enum End<'a> {
    Root(&'a [u8]),
    /// The root is known by its name, but a signature on the way uses an algorithm that is not supported.
    Unchecked(&'a [u8]),
    Stranger(&'a [u8]),
}

struct Message<'a> {
    kind: &'a [u8],
    content: &'a [u8],
    certs: Vec<Cert<'a>>,
    issuer: &'a [u8],
    serial: &'a [u8],
    hash: Hash,
    attributes: Option<Item<'a>>,
    way: Way,
    sig: &'a [u8],
    unsigned: &'a [u8],
}

impl<'a> Message<'a> {
    fn read(d: &'a [u8]) -> Option<Message<'a>> {
        let mut outer = Der(d).seq()?;
        if outer.want(6)? != SIGNED {
            return None;
        }
        let mut m = Der(outer.want(0xa0)?).seq()?;
        m.want(2)?;
        m.want(0x31)?;
        let mut inner = m.seq()?;
        let (kind, value) = (inner.want(6)?, inner.want(0xa0)?);
        let content = Der(value).next()?.body;
        let mut list = Der(m.maybe(0xa0).unwrap_or(&[]));
        let certs = std::iter::from_fn(|| list.next()).take(MOST).filter_map(|c| Cert::read(c.all)).collect();
        m.maybe(0xa1);
        let mut s = Der(m.want(0x31)?).seq()?;
        s.want(2)?;
        let mut who = s.seq()?;
        let (issuer, serial) = (who.next()?.all, who.want(2)?);
        let hash = Hash::named(s.seq()?.want(6)?)?;
        let attributes = if s.0.first() == Some(&0xa0) { s.next() } else { None };
        let way = way(s.seq()?.want(6)?, Some(hash));
        let sig = s.want(4)?;
        let unsigned = s.maybe(0xa1).unwrap_or(&[]);
        Some(Message { kind, content, certs, issuer, serial, hash, attributes, way, sig, unsigned })
    }

    /// Whether the holder of the certificate signed the content, nothing if the algorithm is not supported.
    fn holds(&self, by: &Cert) -> Option<bool> {
        let Some(all) = self.attributes else { return by.key.made(self.way, &[self.content], self.sig) };
        let sum = attribute(all.body, DIGEST).and_then(|v| Der(v).want(4));
        let kind = attribute(all.body, CONTENT_TYPE).and_then(|v| Der(v).want(6));
        if sum != Some(&self.hash.of(&[self.content])[..]) || kind != Some(self.kind) {
            return Some(false);
        }
        // signed with the tag of a set, stored with the tag of a field
        by.key.made(self.way, &[&[0x31], &all.all[1..]], self.sig)
    }

    fn of_file(&self) -> Option<(Hash, &'a [u8])> {
        if self.kind != INDIRECT {
            return None;
        }
        let mut c = Der(self.content);
        c.seq()?;
        let mut d = c.seq()?;
        Some((Hash::named(d.seq()?.want(6)?)?, d.want(4)?))
    }

    fn chain(&self, signer: usize, roots: &Roots) -> End<'a> {
        let mut seen = vec![false; self.certs.len()];
        let (mut next, mut end, mut unchecked) = (vec![(signer, true)], self.issuer, None);
        seen[signer] = true;
        while let Some((i, sure)) = next.pop() {
            let c = &self.certs[i];
            let by = |k: &Key| k.made(c.way, &[c.body], c.sig);
            end = c.issuer;
            if !is_for_tests(c.issuer) {
                if roots.keys.iter().any(|k| by(k) == Some(true)) {
                    if sure {
                        return End::Root(c.issuer);
                    }
                    unchecked = Some(c.issuer)
                } else if (c.way.is_none() || roots.keys.iter().any(|k| by(k).is_none())) && roots.names(c.issuer) {
                    unchecked = Some(c.issuer)
                }
            }
            for (j, o) in self.certs.iter().enumerate() {
                if seen[j] || !o.signs_others || o.subject != c.issuer {
                    continue;
                }
                let made = by(&o.key);
                if made != Some(false) {
                    seen[j] = true;
                    next.push((j, sure && made == Some(true)))
                }
            }
        }
        unchecked.map_or(End::Stranger(end), End::Unchecked)
    }
}

/// The library also holds the keys of test and preview builds, which count only with a boot option.
fn is_for_tests(root: &[u8]) -> bool {
    let name = called(root);
    ["Test", "Development", "preview"].iter().any(|w| name.contains(w))
}

/// The keys that the kernel trusts.
#[derive(Default)]
pub struct Roots {
    keys: Vec<Key>,
    library: Arc<Vec<u8>>,
}

impl Roots {
    pub fn read(library: Arc<Vec<u8>>) -> Roots {
        // the signature of the library itself also contains keys
        let end = Parts::of(&library).map_or(library.len(), |p| p.at);
        let d = &library[..end];
        let heads = [[&[6u8, 9][..], RSA].concat(), [&[6u8, 7][..], EC].concat()];
        let starts = (0..d.len()).filter(|i| d[*i] == 6 && heads.iter().any(|h| d[*i..].starts_with(h)));
        // a key begins with the headers of two sequences, the first with one to three bytes of length
        let key = |i: usize| (4..=6).find_map(|n| Key::read(&mut Der(&d[i.checked_sub(n)?..])));
        let keys = starts.filter_map(key).take(MOST).collect();
        Roots { keys, library }
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    fn names(&self, name: &[u8]) -> bool {
        self.library.windows(name.len().max(1)).any(|w| w == name)
    }
}

struct Parts<'a> {
    /// The offset of the signatures.
    at: usize,
    signatures: &'a [u8],
    /// What is signed: all but the checksum in the header, the directory entry of the signatures and the signatures.
    signed: [&'a [u8]; 4],
}

impl<'a> Parts<'a> {
    fn of(d: &'a [u8]) -> Option<Parts<'a>> {
        let word = |at: usize| Some(u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?) as usize);
        let pe = word(0x3c)?;
        let wide = d.get(pe + 24..pe + 26)? == [0x0b, 2];
        let first = pe + 24 + if wide { 112 } else { 96 };
        let (sum, entry) = (pe + 24 + 64, first + 4 * 8);
        if word(first - 4)? < 5 {
            return None;
        }
        let (at, n) = (word(entry)?, word(entry + 4)?);
        let signatures = d.get(at..at.checked_add(n)?).filter(|s| s.len() > 8 && at > entry + 8)?;
        let signed = [d.get(..sum)?, d.get(sum + 4..entry)?, d.get(entry + 8..at)?, &d[at + n..]];
        Some(Parts { at, signatures, signed })
    }

    fn messages(&self) -> Vec<&'a [u8]> {
        const PKCS7: [u8; 2] = [2, 0];
        let (mut left, mut out) = (self.signatures, vec![]);
        while let Some(head) = left.first_chunk::<8>().filter(|_| out.len() < SIGNATURES) {
            let n = u32::from_le_bytes([head[0], head[1], head[2], head[3]]) as usize;
            let Some(one) = left.get(8..n) else { break };
            if head[6..] == PKCS7 {
                out.push(one)
            }
            left = left.get(n.next_multiple_of(8)..).unwrap_or(&[])
        }
        out
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Verdict {
    Unsigned,
    Invalid(&'static str),
    Changed { signer: String },
    Stranger { signer: String, root: String },
    Unchecked { signer: String, root: String },
    Good { signer: String, root: String },
}

impl Verdict {
    fn rank(&self) -> u32 {
        match self {
            Verdict::Unsigned => 0,
            Verdict::Invalid(_) => 1,
            Verdict::Changed { .. } => 2,
            Verdict::Stranger { .. } => 3,
            Verdict::Unchecked { .. } => 4,
            Verdict::Good { .. } => 5,
        }
    }
}

fn judge(m: &Message, has: impl FnOnce(Hash, &[u8]) -> bool, roots: &Roots) -> Verdict {
    let Some(i) = m.certs.iter().position(|c| c.issuer == m.issuer && c.serial == m.serial) else {
        return Verdict::Invalid("it does not contain the certificate of its signer");
    };
    let (c, Some((hash, sum))) = (&m.certs[i], m.of_file()) else {
        return Verdict::Invalid("it contains no hash of a file");
    };
    let holds = m.holds(c);
    if holds == Some(false) {
        return Verdict::Invalid("it was not made with the key of its certificate");
    }
    let signer = called(c.subject);
    if !has(hash, sum) {
        return Verdict::Changed { signer };
    }
    if !c.signs_code {
        return Verdict::Invalid("its certificate does not allow signing code");
    }
    match m.chain(i, roots) {
        End::Root(n) if holds == Some(true) => Verdict::Good { signer, root: called(n) },
        End::Root(n) | End::Unchecked(n) => Verdict::Unchecked { signer, root: called(n) },
        End::Stranger(n) => Verdict::Stranger { signer, root: called(n) },
    }
}

/// The best result of all signatures in a file, because one that the kernel accepts is enough.
pub fn check(d: &[u8], roots: &Roots) -> Verdict {
    let mut best = Verdict::Unsigned;
    let Some(parts) = Parts::of(d) else { return best };
    let mut sums: Vec<(Hash, Vec<u8>)> = vec![];
    let mut all = parts.messages();
    let mut i = 0;
    while let Some(one) = all.get(i).copied().filter(|_| i < SIGNATURES) {
        i += 1;
        let v = match Message::read(one) {
            Some(m) => {
                let mut nested = Der(attribute(m.unsigned, NESTED).unwrap_or(&[]));
                all.extend(std::iter::from_fn(|| nested.next()).take(SIGNATURES).map(|x| x.all));
                let has = |h: Hash, sum: &[u8]| {
                    if !sums.iter().any(|s| s.0 == h) {
                        sums.push((h, h.of(&parts.signed)))
                    }
                    sums.iter().any(|s| s.0 == h && s.1 == sum)
                };
                judge(&m, has, roots)
            }
            None => Verdict::Invalid("it is damaged"),
        };
        if v.rank() > best.rank() {
            best = v
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    use p256::ecdsa::SigningKey;
    use rsa::traits::PublicKeyParts;
    use rsa::PrivateKey;
    use std::sync::OnceLock;

    /// Behind the first key are two primes and a key for P-256.
    const KEYS: &[u8; 544] = include_bytes!("../../tls/keys.bin");

    fn rsa_key() -> &'static PrivateKey {
        static KEY: OnceLock<PrivateKey> = OnceLock::new();
        let prime = |at: usize| BoxedUint::from_be_slice_vartime(&KEYS[at..at + 128]);
        KEY.get_or_init(|| PrivateKey::from_p_q(prime(256), prime(384), BoxedUint::from(65_537u64)).unwrap())
    }

    fn ec_key() -> SigningKey {
        SigningKey::from_slice(&KEYS[512..]).unwrap()
    }

    const NULL: &[u8] = &[5, 0];
    const RSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11];
    const EC_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2];
    const SHA256: &[u8] = &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1];

    fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
        let body = parts.concat();
        let n = body.len();
        let head = if n < 128 { vec![tag, n as u8] } else { vec![tag, 0x82, (n >> 8) as u8, n as u8] };
        [head, body].concat()
    }

    fn seq(parts: &[&[u8]]) -> Vec<u8> {
        tlv(0x30, parts)
    }

    fn oid(b: &[u8]) -> Vec<u8> {
        tlv(6, &[b])
    }

    fn name(n: &str) -> Vec<u8> {
        seq(&[&tlv(0x31, &[&seq(&[&oid(&[0x55, 4, 3]), &tlv(0x0c, &[n.as_bytes()])])])])
    }

    #[derive(Clone, Copy)]
    enum Who {
        Rsa,
        Ec,
    }

    impl Who {
        fn public(self) -> Vec<u8> {
            let (kind, key) = match self {
                Who::Rsa => {
                    let k = rsa_key();
                    let (n, e) = (k.n().to_be_bytes(), k.e().to_be_bytes());
                    let start = e.iter().take_while(|b| **b == 0).count();
                    (seq(&[&oid(RSA), NULL]), seq(&[&tlv(2, &[&[0], &n]), &tlv(2, &[&e[start..]])]))
                }
                Who::Ec => {
                    let point = ec_key().verifying_key().to_sec1_point(false).as_bytes().to_vec();
                    (seq(&[&oid(EC), &oid(P256)]), point)
                }
            };
            seq(&[&kind, &tlv(3, &[&[0], &key])])
        }

        fn algorithm(self) -> Vec<u8> {
            match self {
                Who::Rsa => seq(&[&oid(RSA_SHA256), NULL]),
                Who::Ec => seq(&[&oid(EC_SHA256)]),
            }
        }

        fn signs(self, d: &[u8]) -> Vec<u8> {
            let sum = Sha256::digest(d);
            match self {
                Who::Rsa => rsa_key().pkcs1v15_sign_prehash::<Sha256>(&sum).unwrap(),
                Who::Ec => {
                    let sig: Signature = ec_key().sign_prehash(&sum).unwrap();
                    sig.to_der().as_bytes().to_vec()
                }
            }
        }
    }

    fn certificate(issuer: &str, by: Who, subject: &str, key: Who, authority: bool) -> Vec<u8> {
        let ext = |id: u8, value: &[u8]| seq(&[&oid(&[0x55, 0x1d, id]), &tlv(4, &[value])]);
        let exts = if authority { ext(19, &seq(&[&[1, 1, 0xff]])) } else { ext(37, &seq(&[&oid(FOR_CODE[0])])) };
        let days = seq(&[&tlv(0x17, &[b"200101000000Z"]), &tlv(0x17, &[b"300101000000Z"])]);
        let body = seq(&[
            &tlv(0xa0, &[&[2, 1, 2]]),
            &[2, 1, 7],
            &by.algorithm(),
            &name(issuer),
            &days,
            &name(subject),
            &key.public(),
            &tlv(0xa3, &[&seq(&[&exts])]),
        ]);
        seq(&[&body, &by.algorithm(), &tlv(3, &[&[0], &by.signs(&body)])])
    }

    /// A signature by the subject of the first certificate, and what else is attached to it.
    fn signature(file: &[u8], issuer: &str, key: Who, certs: &[Vec<u8>], nested: &[u8]) -> Vec<u8> {
        let how = seq(&[&oid(SHA256), NULL]);
        let content = [seq(&[&oid(&[0x2b, 6])]), seq(&[&how, &tlv(4, &[&Sha256::digest(file)])])].concat();
        let field = |id: &[u8], value: &[u8]| seq(&[&oid(id), &tlv(0x31, &[value])]);
        let fields =
            [field(CONTENT_TYPE, &oid(INDIRECT)), field(DIGEST, &tlv(4, &[&Sha256::digest(&content)]))].concat();
        let sig = key.signs(&tlv(0x31, &[&fields]));
        let more = if nested.is_empty() { vec![] } else { tlv(0xa1, &[&field(NESTED, nested)]) };
        let signer = seq(&[
            &[2, 1, 1],
            &seq(&[&name(issuer), &[2, 1, 7]]),
            &how,
            &tlv(0xa0, &[&fields]),
            &key.algorithm(),
            &tlv(4, &[&sig]),
            &more,
        ]);
        let inner = seq(&[&oid(INDIRECT), &tlv(0xa0, &[&seq(&[&content])])]);
        let all =
            seq(&[&[2, 1, 1], &tlv(0x31, &[&how]), &inner, &tlv(0xa0, &[&certs.concat()]), &tlv(0x31, &[&signer])]);
        seq(&[&oid(SIGNED), &tlv(0xa0, &[&all])])
    }

    const SUM: usize = 0x80 + 24 + 64;
    const ENTRY: usize = 0x80 + 24 + 112 + 32;

    fn plain() -> Vec<u8> {
        let mut d: Vec<u8> = (0..0x400).map(|i| (i * 7) as u8).collect();
        d[..2].copy_from_slice(b"MZ");
        d[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        d[0x80..0x84].copy_from_slice(b"PE\0\0");
        d[0x98..0x9a].copy_from_slice(&[0x0b, 2]);
        d[ENTRY - 36..ENTRY - 32].copy_from_slice(&16u32.to_le_bytes());
        d
    }

    fn covered(d: &[u8]) -> Vec<u8> {
        [&d[..SUM], &d[SUM + 4..ENTRY], &d[ENTRY + 8..]].concat()
    }

    fn attach(mut d: Vec<u8>, message: &[u8]) -> Vec<u8> {
        let (at, n) = (d.len() as u32, (message.len() + 8) as u32);
        d[ENTRY..ENTRY + 4].copy_from_slice(&at.to_le_bytes());
        d[ENTRY + 4..ENTRY + 8].copy_from_slice(&n.to_le_bytes());
        [&d[..], &n.to_le_bytes(), &[0, 2, 2, 0], message].concat()
    }

    fn library() -> Roots {
        Roots::read(Arc::new([&name("Kernel Root")[..], &[0x30, 0x82, 6, 9], &Who::Rsa.public(), &[0; 40]].concat()))
    }

    /// The certificates of a maker, whose authority `root` has certified.
    fn makers(root: &str, by: Who) -> Vec<Vec<u8>> {
        vec![
            certificate("Authority", Who::Ec, "Maker", Who::Rsa, false),
            certificate(root, by, "Authority", Who::Ec, true),
        ]
    }

    fn stranger(root: &str) -> Verdict {
        Verdict::Stranger { signer: "Maker".into(), root: root.into() }
    }

    fn good() -> Verdict {
        Verdict::Good { signer: "Maker".into(), root: "Kernel Root".into() }
    }

    #[test]
    fn only_a_chain_to_a_key_of_the_kernel_is_good() {
        let (d, roots) = (plain(), library());
        assert_eq!(roots.keys.len(), 1);
        let with = |certs: &[Vec<u8>]| {
            check(&attach(d.clone(), &signature(&covered(&d), "Authority", Who::Rsa, certs, &[])), &roots)
        };
        assert_eq!(with(&makers("Kernel Root", Who::Rsa)), good());
        assert_eq!(with(&makers("Other Root", Who::Ec)), stranger("Other Root"));
        assert_eq!(with(&makers("Kernel Testing Root", Who::Rsa)), stranger("Kernel Testing Root"));
        assert_eq!(with(&makers("Kernel Root", Who::Rsa)[..1]), stranger("Authority"));
        assert!(matches!(with(&makers("Kernel Root", Who::Rsa)[1..]), Verdict::Invalid(_)));
        // a certificate for code cannot certify others
        let mut certs = makers("Kernel Root", Who::Rsa);
        certs[1] = certificate("Kernel Root", Who::Rsa, "Authority", Who::Ec, false);
        assert_eq!(with(&certs), stranger("Authority"));
    }

    #[test]
    fn a_hash_without_a_signature_is_worth_nothing() {
        let (d, roots) = (plain(), library());
        assert_eq!(check(&d, &roots), Verdict::Unsigned);
        let sum = Sha256::digest(covered(&d));
        assert_eq!(check(&attach(d.clone(), &sum), &roots), Verdict::Invalid("it is damaged"));
        // the attributes of the signer name another content
        let mut m = signature(&covered(&d), "Authority", Who::Rsa, &makers("Kernel Root", Who::Rsa), &[]);
        let at = m.windows(32).position(|w| w == &sum[..]).unwrap();
        m[at] ^= 1;
        assert!(matches!(check(&attach(d, &m), &roots), Verdict::Invalid(_)));
    }

    #[test]
    fn a_change_of_the_file_is_noticed() {
        let (d, roots) = (plain(), library());
        let m = signature(&covered(&d), "Authority", Who::Rsa, &makers("Kernel Root", Who::Rsa), &[]);
        let mut file = attach(d, &m);
        file[SUM] ^= 1;
        assert_eq!(check(&file, &roots), good());
        file[0x300] ^= 1;
        assert_eq!(check(&file, &roots), Verdict::Changed { signer: "Maker".into() });
    }

    #[test]
    fn one_good_signature_is_enough() {
        let (d, roots) = (plain(), library());
        let inner = signature(&covered(&d), "Authority", Who::Rsa, &makers("Kernel Root", Who::Rsa), &[]);
        let outer = signature(&covered(&d), "Authority", Who::Rsa, &makers("Other Root", Who::Ec), &inner);
        assert_eq!(check(&attach(d, &outer), &roots), good());
    }

    #[test]
    fn an_unknown_algorithm_counts_only_under_a_known_root() {
        let (d, roots) = (plain(), library());
        let with = |root: &str| {
            let mut certs = makers(root, Who::Rsa);
            let at = certs[1].windows(RSA_SHA256.len()).rposition(|w| w == RSA_SHA256).unwrap();
            // RSASSA-PSS
            certs[1][at + 8] = 10;
            check(&attach(d.clone(), &signature(&covered(&d), "Authority", Who::Rsa, &certs, &[])), &roots)
        };
        let unchecked = Verdict::Unchecked { signer: "Maker".into(), root: "Kernel Root".into() };
        assert_eq!(with("Kernel Root"), unchecked);
        assert_eq!(with("Other Root"), stranger("Other Root"));
    }

    #[test]
    fn keys_in_the_signature_of_the_library_do_not_count() {
        let d = plain();
        let m = signature(&covered(&d), "Authority", Who::Rsa, &makers("Kernel Root", Who::Rsa), &[]);
        assert!(Roots::read(Arc::new(attach(d, &m))).is_empty());
    }

    #[test]
    fn damaged_signatures_are_only_invalid() {
        let (d, roots) = (plain(), library());
        let m = signature(&covered(&d), "Authority", Who::Rsa, &makers("Kernel Root", Who::Rsa), &[]);
        for n in (0..m.len()).step_by(29) {
            assert!(
                matches!(check(&attach(d.clone(), &m[..n]), &roots), Verdict::Unsigned | Verdict::Invalid(_)),
                "{n}"
            );
        }
        for at in [0, 4, ENTRY, ENTRY + 4] {
            let mut file = attach(d.clone(), &m);
            file[at..at + 4].fill(0xff);
            check(&file, &roots);
            file.truncate(ENTRY + 6);
            check(&file, &roots);
        }
    }
}
