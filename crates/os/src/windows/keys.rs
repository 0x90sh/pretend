//! RSA and P-256 keys, with the blob formats and error codes of the software key storage provider.

use super::keyiso::{
    BAD_ALGORITHM, BAD_DATA, BAD_KEY, BAD_STATE, BAD_TYPE, NOT_FOUND, NOT_SUPPORTED, NOT_VALID, NO_KEY, PARAMETER,
    PERMISSION,
};
use super::*;
use crate::tls::hash::Dice;
use p256::ecdsa::signature::hazmat::{PrehashVerifier, RandomizedPrehashSigner};
use p256::elliptic_curve::sec1::ToSec1Point;
use pretend_keep::Keep;
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use rsa::{BoxedUint, Oaep, Pkcs1v15Encrypt, Pkcs1v15Sign, PrivateKey, Pss, PublicKey};

macro_rules! by_hash {
    ($name:expr, $d:ident => $e:expr) => {
        match $name {
            "MD5" => {
                type $d = md5::Md5;
                Some($e)
            }
            "SHA1" => {
                type $d = sha1::Sha1;
                Some($e)
            }
            "SHA256" => {
                type $d = sha2::Sha256;
                Some($e)
            }
            "SHA384" => {
                type $d = sha2::Sha384;
                Some($e)
            }
            "SHA512" => {
                type $d = sha2::Sha512;
                Some($e)
            }
            _ => None,
        }
    };
}

pub(super) use by_hash;

pub enum Pad {
    None,
    Pkcs1(String),
    Oaep(String, Vec<u8>),
    Pss(String, u32),
}

pub enum Blob {
    Is(Box<Key>),
    Bad(u32),
    Unknown,
}

#[derive(Clone, Default, Keep)]
pub struct Key {
    pub alg: String,
    pub name: String,
    pub machine: bool,
    pub ready: bool,
    pub bits: u32,
    asked: Option<u32>,
    kept: BTreeMap<String, Vec<u8>>,
    /// Export policy: 1 exportable, 2 also in plain text.
    policy: u32,
    /// Key usage: 1 decrypt, 2 sign, 4 key agreement.
    usage: u32,
    private: bool,
    /// RSA: exponent, modulus, two primes. P-256: X, Y and the private scalar. All big-endian.
    parts: Vec<Vec<u8>>,
}

const ALL_USES: u32 = 0xff_ffff;
const P256: usize = 32;
/// Curve parameters of P-256: prime, a, b, base point and order.
const CURVE: &str = "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff\
ffffffff00000001000000000000000000000000fffffffffffffffffffffffc\
5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b\
6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296\
4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5\
ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63255101";

fn curve() -> Vec<u8> {
    let numbers = Bytes::new().u32(1).u32(1).u32(0).u32(32).u32(32).u32(1).u32(0);
    numbers
        .raw(
            &CURVE
                .as_bytes()
                .chunks(2)
                .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
                .collect::<Vec<_>>(),
        )
        .0
}

fn fit(b: &[u8], n: usize) -> Vec<u8> {
    let b = &b[b.iter().take_while(|x| **x == 0).count().min(b.len())..];
    [vec![0; n.saturating_sub(b.len())], b.to_vec()].concat()
}

fn trim(b: &BoxedUint) -> Vec<u8> {
    let b = b.to_be_bytes();
    fit(&b, 1)
}

fn big(b: &[u8]) -> BoxedUint {
    BoxedUint::from_be_slice_vartime(b)
}

fn tlv(tag: u8, b: &[u8]) -> Vec<u8> {
    let n = b.len();
    let len = match n {
        0..=127 => vec![n as u8],
        128..=255 => vec![0x81, n as u8],
        _ => vec![0x82, (n >> 8) as u8, n as u8],
    };
    [&[tag][..], &len, b].concat()
}

fn int(b: &[u8]) -> Vec<u8> {
    let b = fit(b, 1);
    tlv(2, &if b[0] & 0x80 != 0 { [&[0][..], &b].concat() } else { b })
}

fn part<'a>(b: &mut &'a [u8]) -> Option<(u8, &'a [u8])> {
    let (tag, first) = (*b.first()?, *b.get(1)? as usize);
    let (at, n) = match first {
        0x81 => (3, *b.get(2)? as usize),
        0x82 => (4, (*b.get(2)? as usize) << 8 | *b.get(3)? as usize),
        n if n < 0x80 => (2, n),
        _ => return None,
    };
    let r = b.get(at..at + n)?;
    *b = &b[at + n..];
    Some((tag, r))
}

const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1];
const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7];
const OID_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];

impl Key {
    pub fn new(alg: &str) -> Option<Key> {
        let bits = match alg {
            "RSA" => 1024,
            "ECDSA_P256" | "ECDH_P256" => 256,
            _ => return None,
        };
        Some(Key { alg: alg.into(), bits, usage: ALL_USES, ..Default::default() })
    }

    pub fn rsa(&self) -> bool {
        self.alg == "RSA"
    }

    pub fn make(&mut self, seed: [u8; 32]) {
        let mut dice = Dice::new(seed);
        self.parts = if self.rsa() {
            let k = PrivateKey::new_unchecked(&mut dice, self.bits as usize).expect("the length was checked");
            let p = k.primes();
            vec![trim(k.e()), trim(k.n()), trim(&p[0]), trim(&p[1])]
        } else {
            let k = loop {
                if let Ok(k) = p256::SecretKey::from_slice(&dice.roll()) {
                    break k;
                }
            };
            point(&k.public_key(), &k.to_bytes())
        };
        (self.ready, self.private) = (true, true)
    }

    fn public(&self) -> Result<PublicKey, u32> {
        PublicKey::new_with_size_limits(big(&self.parts[1]), big(&self.parts[0]), 512..=16384).map_err(|_| BAD_KEY)
    }

    fn secret(&self, usage: u32) -> Result<PrivateKey, u32> {
        self.allowed(usage)?;
        PrivateKey::from_p_q(big(&self.parts[2]), big(&self.parts[3]), big(&self.parts[0])).map_err(|_| BAD_KEY)
    }

    fn allowed(&self, usage: u32) -> Result<(), u32> {
        match () {
            _ if self.usage & usage == 0 => Err(PERMISSION),
            _ if !self.private => Err(NO_KEY),
            _ => Ok(()),
        }
    }

    fn curve_secret(&self) -> Result<p256::SecretKey, u32> {
        p256::SecretKey::from_slice(&self.parts[2]).map_err(|_| BAD_KEY)
    }

    fn curve_public(&self) -> Result<p256::PublicKey, u32> {
        p256::PublicKey::from_sec1_bytes(&[&[4][..], &self.parts[0], &self.parts[1]].concat()).map_err(|_| BAD_KEY)
    }

    pub fn signature(&self) -> usize {
        self.bits.div_ceil(8) as usize * if self.rsa() { 1 } else { 2 }
    }

    pub fn keep(&mut self, name: &str, v: &[u8]) {
        self.kept.insert(name.into(), v.into());
    }

    pub fn property(&self, name: &str) -> Result<Vec<u8>, u32> {
        let n = |v: u32| Ok(Bytes::new().u32(v).0);
        let text = |t: &str| Ok(to_wide(&format!("{t}\0")));
        let group = self.alg.split('_').next().unwrap();
        match name {
            "Algorithm Name" => text(&self.alg),
            "Algorithm Group" => text(group),
            "Length" => n(self.asked.unwrap_or(self.bits)),
            "PublicKeyLength" => n(self.bits),
            "Lengths" if self.rsa() => Ok(Bytes::new().u32(512).u32(16384).u32(8).u32(1024).0),
            "Lengths" => Ok(Bytes::new().u32(256).u32(256).u32(0).u32(256).0),
            "Block Length" if self.rsa() => n(self.bits.div_ceil(8)),
            "SignatureLength" if group != "ECDH" => n(self.signature() as u32),
            "SignatureLength" => Err(NOT_VALID),
            "Export Policy" => n(self.policy),
            "Key Usage" => n(self.usage),
            "Key Type" => n(if self.machine { 0x20 } else { 0 }),
            "Virtual Iso" => n(0),
            "Name" | "Unique Name" if !self.name.is_empty() => text(&self.name),
            "ECCParameters" if !self.rsa() => Ok(curve()),
            "Security Descr" if self.name.is_empty() => Err(BAD_STATE),
            "HWND Handle" | "Modified" | "Use Context" | "SmartCardKeyCertificate" => {
                self.kept.get(name).cloned().ok_or(NOT_FOUND)
            }
            "ECCCurveName" | "UI Policy" | "Security Descr" => Err(NOT_FOUND),
            _ => Err(NOT_SUPPORTED),
        }
    }

    pub fn change(&mut self, name: &str, v: &[u8]) -> Result<(), u32> {
        let n = v.try_into().map(u32::from_le_bytes).map_err(|_| BAD_DATA);
        match name {
            "Length" => {
                let n = n?;
                self.asked = Some(n);
                if !self.rsa() && n != 256 || self.rsa() && (!(512..=16384).contains(&n) || n % 64 != 0) {
                    return Err(NOT_SUPPORTED);
                }
                if !self.ready {
                    self.bits = n
                }
            }
            "Export Policy" if !self.ready || self.name.is_empty() => match n? {
                n if n & !0xf != 0 => return Err(NOT_SUPPORTED),
                n => self.policy = n,
            },
            "Key Usage" => self.usage = n?,
            "SmartCardKeyCertificate" if v.first() != Some(&0x30) => return Err(PARAMETER),
            "HWND Handle" | "Use Context" | "SmartCardKeyCertificate" => self.keep(name, v),
            "UI Policy" | "Security Descr" => {}
            _ => return Err(NOT_SUPPORTED),
        }
        Ok(())
    }

    pub fn sign(&self, hash: &[u8], pad: &Pad, seed: [u8; 32]) -> Result<Vec<u8>, u32> {
        let mut dice = Dice::new(seed);
        self.allowed(2)?;
        if !self.rsa() {
            if !matches!(pad, Pad::None) {
                return Err(PARAMETER);
            }
            let k: p256::ecdsa::SigningKey = self.curve_secret()?.into();
            let s: p256::ecdsa::Signature = k.sign_prehash_with_rng(&mut dice, &long(hash)).map_err(|_| PARAMETER)?;
            return Ok(s.to_bytes().to_vec());
        }
        let k = self.secret(2)?;
        match pad {
            Pad::Pkcs1(h) => k.sign(pkcs1(h, hash)?, hash),
            Pad::Pss(h, salt) => {
                pss_size(h, hash)?;
                let salt = *salt as usize;
                by_hash!(&**h, D => k.sign_with_rng(&mut dice, Pss::<D>::new_with_salt(salt), hash))
                    .ok_or(NOT_SUPPORTED)?
            }
            _ => return Err(PARAMETER),
        }
        .map_err(|_| PARAMETER)
    }

    pub fn check(&self, hash: &[u8], sign: &[u8], pad: &Pad) -> Result<(), u32> {
        let wrong = 0x8009_0006;
        if sign.len() != self.signature() {
            return Err(PARAMETER);
        }
        if !self.rsa() {
            let k = p256::ecdsa::VerifyingKey::from(self.curve_public()?);
            let s = p256::ecdsa::Signature::from_slice(sign).map_err(|_| wrong)?;
            return k.verify_prehash(&long(hash), &s).map_err(|_| wrong);
        }
        let k = self.public()?;
        match pad {
            Pad::Pkcs1(h) => k.verify(pkcs1(h, hash)?, hash, sign),
            Pad::Pss(h, salt) => {
                pss_size(h, hash)?;
                by_hash!(&**h, D => k.verify(Pss::<D>::new_with_salt(*salt as usize), hash, sign))
                    .ok_or(NOT_SUPPORTED)?
            }
            _ => return Err(PARAMETER),
        }
        .map_err(|_| wrong)
    }

    pub fn encrypt(&self, data: &[u8], pad: &Pad, seed: [u8; 32]) -> Result<Vec<u8>, u32> {
        if !self.rsa() {
            return Err(BAD_ALGORITHM);
        }
        let (k, mut dice) = (self.public()?, Dice::new(seed));
        match pad {
            Pad::Oaep(h, label) => {
                by_hash!(&**h, D => k.encrypt(&mut dice, Oaep::<D>::new_with_label(label.clone()), data))
                    .ok_or(NOT_SUPPORTED)?
            }
            _ => k.encrypt(&mut dice, Pkcs1v15Encrypt, data),
        }
        .map_err(|_| PARAMETER)
    }

    pub fn decrypt(&self, data: &[u8], pad: &Pad) -> Result<Vec<u8>, u32> {
        if !self.rsa() {
            return Err(BAD_ALGORITHM);
        }
        let k = self.secret(1)?;
        match pad {
            Pad::Oaep(h, label) => {
                by_hash!(&**h, D => k.decrypt(Oaep::<D>::new_with_label(label.clone()), data)).ok_or(NOT_SUPPORTED)?
            }
            _ => k.decrypt(Pkcs1v15Encrypt, data),
        }
        .map_err(|_| PARAMETER)
    }

    pub fn agree(&self, other: &Key) -> Result<Vec<u8>, u32> {
        if self.rsa() || other.rsa() {
            return Err(NOT_SUPPORTED);
        }
        self.allowed(4)?;
        Ok(self.curve_secret()?.diffie_hellman(&other.curve_public()?).raw_secret_bytes().to_vec())
    }

    fn head(&self, magic: &[u8; 4], more: &[u32]) -> Vec<u8> {
        more.iter().fold(Bytes::new().raw(magic), |b, v| b.u32(*v)).0
    }

    fn numbers(&self) -> Result<Vec<Vec<u8>>, u32> {
        let k =
            PrivateKey::from_p_q(big(&self.parts[2]), big(&self.parts[3]), big(&self.parts[0])).map_err(|_| BAD_KEY)?;
        let (n, half) = (self.bits.div_ceil(8) as usize, self.bits.div_ceil(16) as usize);
        let short = |v: Option<&BoxedUint>| v.map(|v| fit(&trim(v), half)).ok_or(BAD_KEY);
        let (e, p) = (&self.parts, |i: usize| fit(&self.parts[i], half));
        let q = k.crt_coefficient().ok_or(BAD_KEY)?;
        Ok(vec![
            e[0].clone(),
            fit(&e[1], n),
            p(2),
            p(3),
            short(k.dp())?,
            short(k.dq())?,
            fit(&trim(&q), half),
            fit(&trim(k.d()), n),
        ])
    }

    pub fn blob(&self, kind: &str) -> Result<Vec<u8>, u32> {
        let secret = matches!(
            kind,
            "PRIVATEBLOB"
                | "RSAPRIVATEBLOB"
                | "RSAFULLPRIVATEBLOB"
                | "CAPIPRIVATEBLOB"
                | "ECCPRIVATEBLOB"
                | "ECCFULLPRIVATEBLOB"
                | "PKCS8_PRIVATEKEY"
                | "PKCS7_ENVELOPE"
        );
        let curve_only = kind.starts_with("ECC");
        if curve_only && self.rsa() || (kind.starts_with("RSA") || kind.starts_with("CAPI")) && !self.rsa() {
            return Err(BAD_TYPE);
        }
        if secret && !self.private {
            return Err(NO_KEY);
        }
        if secret && self.policy & 3 != 3 {
            return Err(NOT_SUPPORTED);
        }
        if self.rsa() {
            return self.rsa_blob(kind);
        }
        let [x, y] = [0, 1].map(|i| &self.parts[i][..]);
        let d = self.parts.get(2).map_or(&[][..], |d| d);
        let ecdh = self.alg.starts_with("ECDH");
        let magic: [&[u8; 4]; 2] = if ecdh { [b"ECK1", b"ECK2"] } else { [b"ECS1", b"ECS2"] };
        match kind {
            "PUBLICBLOB" | "ECCPUBLICBLOB" => Ok([&self.head(magic[0], &[32]), x, y].concat()),
            "PRIVATEBLOB" | "ECCPRIVATEBLOB" => Ok([&self.head(magic[1], &[32]), x, y, d].concat()),
            "ECCFULLPUBLICBLOB" => Ok([&magic[0][..], &curve(), x, y].concat()),
            "ECCFULLPRIVATEBLOB" => Ok([&magic[1][..], &curve(), x, y, d].concat()),
            "PKCS8_PRIVATEKEY" => {
                let id = tlv(0x30, &[tlv(6, OID_EC), tlv(6, OID_P256)].concat());
                let point = tlv(0xa1, &tlv(3, &[&[0, 4], x, y].concat()));
                let inner = tlv(0x30, &[int(&[1]), tlv(4, d), tlv(0xa0, &tlv(6, OID_P256)), point].concat());
                let uses = tlv(3, if ecdh { &[3, 8] } else { &[0, 0x80] });
                let more = tlv(0xa0, &tlv(0x30, &[tlv(6, OID_USAGE), tlv(0x31, &uses)].concat()));
                Ok(tlv(0x30, &[int(&[0]), id, tlv(4, &inner), more].concat()))
            }
            "OpaqueTransport" => Err(0x8009_000b),
            _ => Err(PARAMETER),
        }
    }

    fn rsa_blob(&self, kind: &str) -> Result<Vec<u8>, u32> {
        let n = self.bits.div_ceil(8);
        let e = self.parts[0].len() as u32;
        let back = |all: &[Vec<u8>]| {
            all.iter().flat_map(|p| p.iter().rev().copied().collect::<Vec<u8>>()).collect::<Vec<u8>>()
        };
        let modulus = fit(&self.parts[1], n as usize);
        let exponent = fit(&self.parts[0], 4);
        let old = |kind: u8, magic: &[u8; 4], all: &[Vec<u8>]| {
            let head = [&[kind, 2, 0, 0, 0, 0xa4, 0, 0][..], magic, &self.bits.to_le_bytes()].concat();
            Ok([head, back(std::slice::from_ref(&exponent)), back(all)].concat())
        };
        let full = |k: &Key| k.numbers();
        match kind {
            "PUBLICBLOB" | "RSAPUBLICBLOB" => {
                Ok([self.head(b"RSA1", &[self.bits, e, n, 0, 0]), self.parts[0].clone(), modulus].concat())
            }
            "PRIVATEBLOB" | "RSAPRIVATEBLOB" => {
                Ok([self.head(b"RSA2", &[self.bits, e, n, n / 2, n / 2]), full(self)?[..4].concat()].concat())
            }
            "RSAFULLPRIVATEBLOB" => {
                Ok([self.head(b"RSA3", &[self.bits, e, n, n / 2, n / 2]), full(self)?.concat()].concat())
            }
            "CAPIPUBLICBLOB" => old(6, b"RSA1", &[modulus]),
            "CAPIPRIVATEBLOB" => old(7, b"RSA2", &full(self)?[1..]),
            "PKCS8_PRIVATEKEY" => {
                let v = full(self)?;
                let order = [1, 0, 7, 2, 3, 4, 5, 6].map(|i| int(&v[i])).concat();
                let id = tlv(0x30, &[tlv(6, OID_RSA), vec![5, 0]].concat());
                Ok(tlv(0x30, &[int(&[0]), id, tlv(4, &tlv(0x30, &[int(&[0]), order].concat()))].concat()))
            }
            "OpaqueTransport" => Err(0x8009_000b),
            _ => Err(PARAMETER),
        }
    }

    pub fn from_blob(kind: &str, b: &[u8]) -> Blob {
        let k = match kind {
            "PUBLICBLOB" | "RSAPUBLICBLOB" | "PRIVATEBLOB" | "RSAPRIVATEBLOB" | "RSAFULLPRIVATEBLOB"
            | "ECCPUBLICBLOB" | "ECCPRIVATEBLOB" => plain(b),
            "CAPIPUBLICBLOB" | "CAPIPRIVATEBLOB" => old(b),
            "PKCS8_PRIVATEKEY" => pkcs8(b),
            "ECCFULLPUBLICBLOB" | "ECCFULLPRIVATEBLOB" | "OpaqueTransport" | "PKCS7_ENVELOPE" | "KeyDataBlob" => {
                return Blob::Unknown
            }
            _ => return Blob::Bad(NOT_SUPPORTED),
        };
        let fits = |k: &Key| {
            if k.rsa() {
                k.public().is_ok() && (!k.private || k.secret(ALL_USES).is_ok())
            } else {
                k.curve_public().is_ok()
            }
        };
        match k {
            Some(k) if fits(&k) => Blob::Is(Box::new(k)),
            _ => Blob::Bad(NOT_SUPPORTED),
        }
    }

    fn of(alg: &str, bits: u32, parts: Vec<Vec<u8>>, private: bool) -> Option<Key> {
        Some(Key { ready: true, bits, parts, private, ..Key::new(alg)? })
    }
}

fn point(k: &p256::PublicKey, d: &[u8]) -> Vec<Vec<u8>> {
    let p = k.to_sec1_point(false);
    let b = p.as_bytes();
    vec![b[1..33].to_vec(), b[33..65].to_vec(), d.to_vec()]
}

fn plain(b: &[u8]) -> Option<Key> {
    let n = |i: usize| b.get(i..i + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize);
    let magic = b.get(..4)?;
    if let Some(private) = [b"RSA1", b"RSA2", b"RSA3"].iter().position(|m| magic == *m) {
        let (bits, sizes) = (n(4)?, [n(8)?, n(12)?, n(16)?, n(20)?]);
        if bits > 16384 || sizes.iter().any(|s| *s > 2048) {
            return None;
        }
        let mut at = 24;
        let mut parts = vec![];
        for s in &sizes[..if private > 0 { 4 } else { 2 }] {
            parts.push(b.get(at..at + s)?.to_vec());
            at += s
        }
        return Key::of("RSA", bits as u32, parts, private > 0);
    }
    let (alg, private) = match magic {
        b"ECS1" => ("ECDSA_P256", false),
        b"ECS2" => ("ECDSA_P256", true),
        b"ECK1" => ("ECDH_P256", false),
        b"ECK2" => ("ECDH_P256", true),
        _ => return None,
    };
    let want = 8 + P256 * if private { 3 } else { 2 };
    if n(4)? != P256 || b.len() < want {
        return None;
    }
    Key::of(alg, 256, b[8..want].chunks(P256).map(|c| c.to_vec()).collect(), private)
}

fn old(b: &[u8]) -> Option<Key> {
    let private = match (*b.first()?, b.get(8..12)?) {
        (6, b"RSA1") => false,
        (7, b"RSA2") => true,
        _ => return None,
    };
    let bits = u32::from_le_bytes(b.get(12..16)?.try_into().unwrap());
    if bits > 16384 {
        return None;
    }
    let n = bits.div_ceil(8) as usize;
    let mut at = 16;
    let mut next = |len: usize| {
        at += len;
        b.get(at - len..at).map(|p| p.iter().rev().copied().collect::<Vec<u8>>())
    };
    let mut parts = vec![fit(&next(4)?, 1), next(n)?];
    if private {
        parts.extend([next(n / 2)?, next(n / 2)?])
    }
    Key::of("RSA", bits, parts, private)
}

fn pkcs8(mut b: &[u8]) -> Option<Key> {
    let (_, mut all) = part(&mut b)?;
    part(&mut all)?;
    let (_, mut id) = part(&mut all)?;
    let (_, mut inner) = part(&mut all)?;
    let (_, mut key) = part(&mut inner)?;
    let what = part(&mut id)?.1;
    part(&mut key)?;
    if what == OID_RSA {
        let mut next = || part(&mut key).map(|p| fit(p.1, 1));
        let (n, e, _, p, q) = (next()?, next()?, next()?, next()?, next()?);
        let bits = (n.len() * 8) as u32 - n[0].leading_zeros();
        return Key::of("RSA", bits, vec![e, n, p, q], true);
    }
    if what != OID_EC || part(&mut id)?.1 != OID_P256 {
        return None;
    }
    let k = p256::SecretKey::from_slice(&fit(part(&mut key)?.1, P256)).ok()?;
    let agrees = all.ends_with(&[3, 8]);
    Key::of(if agrees { "ECDH_P256" } else { "ECDSA_P256" }, 256, point(&k.public_key(), &k.to_bytes()), true)
}

/// Pads a hash shorter than half a curve coordinate with leading zeros.
fn long(hash: &[u8]) -> Vec<u8> {
    fit(hash, P256.max(hash.len()))
}

fn hash_size(name: &str) -> Option<usize> {
    use sha2::Digest;
    by_hash!(name, D => <D as Digest>::output_size())
}

fn pss_size(name: &str, hash: &[u8]) -> Result<(), u32> {
    match hash_size(name) {
        Some(n) if n == hash.len() => Ok(()),
        Some(_) => Err(PARAMETER),
        None => Err(NOT_SUPPORTED),
    }
}

fn pkcs1(name: &str, hash: &[u8]) -> Result<Pkcs1v15Sign, u32> {
    const SHA: &[u8] = &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2];
    let id: Vec<u8> = match name {
        "" => return Ok(Pkcs1v15Sign::new_unprefixed()),
        "MD5" => vec![0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 2, 5],
        "SHA1" => vec![0x2b, 0x0e, 3, 2, 0x1a],
        "SHA256" => [SHA, &[1]].concat(),
        "SHA384" => [SHA, &[2]].concat(),
        "SHA512" => [SHA, &[3]].concat(),
        _ => return Err(NOT_SUPPORTED),
    };
    if hash_size(name) != Some(hash.len()) {
        return Err(PARAMETER);
    }
    let all = tlv(0x30, &[tlv(0x30, &[tlv(6, &id), vec![5, 0]].concat()), tlv(4, hash)].concat());
    Ok(Pkcs1v15Sign { hash_len: Some(hash.len()), prefix: all[..all.len() - hash.len()].into() })
}
