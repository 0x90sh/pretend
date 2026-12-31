//! The kernel part of the cryptography services, which tells programs what each provider supports.
//! Random numbers and algorithms themselves run in `bcryptprimitives.dll` inside the program.

use super::control::Control;
use super::*;

const CONFIG: u32 = 0x39_0400;
const MAGIC: u32 = 0x1a2b_3c4d;
const NONE: u64 = u64::MAX;
const PROVIDER: &str = "Microsoft Primitive Provider";

/// Encrypts memory or decrypts it again, in chained blocks of eight bytes so that a prefix can be
/// read alone. The result differs from a real system, whose key is new at every start anyway.
pub fn hide(b: &mut [u8], who: u32, back: bool) {
    use sha2::{Digest, Sha256};
    let key = Sha256::new().chain_update(b"memory of ").chain_update(who.to_le_bytes()).finalize();
    let mix = |half: u32, round: u8| {
        let d = Sha256::new().chain_update(key).chain_update([round]).chain_update(half.to_le_bytes()).finalize();
        u32::from_le_bytes([d[0], d[1], d[2], d[3]])
    };
    let mut before = 0u64;
    for c in b.chunks_exact_mut(8) {
        let old = u64::from_le_bytes((&*c).try_into().unwrap());
        let new = if back {
            let (mut l, mut r) = ((old >> 32) as u32, old as u32);
            (0..8).rev().for_each(|i| (l, r) = (r ^ mix(l, i), l));
            ((l as u64) << 32 | r as u64) ^ before
        } else {
            let v = old ^ before;
            let (mut l, mut r) = ((v >> 32) as u32, v as u32);
            (0..8).for_each(|i| (l, r) = (r, l ^ mix(r, i)));
            (l as u64) << 32 | r as u64
        };
        before = if back { old } else { new };
        c.copy_from_slice(&new.to_le_bytes())
    }
}

/// Algorithms of the default provider: kind, name, usual key length. Kinds are 1 cipher, 2 hash, 3
/// asymmetric cipher, 4 secret agreement, 5 signature, 6 random, 7 key derivation.
const ALGORITHMS: &[(u32, &str, u32)] = &[
    (1, "AES", 128),
    (1, "3DES", 128),
    (1, "3DES_112", 112),
    (1, "XTS-AES", 0),
    (1, "DESX", 128),
    (1, "DES", 128),
    (1, "RC2", 128),
    (1, "RC4", 128),
    (1, "CHACHA20_POLY1305", 0),
    (2, "SHA256", 0),
    (2, "SHA384", 0),
    (2, "SHA512", 0),
    (2, "SHA3-256", 0),
    (2, "SHA3-384", 0),
    (2, "SHA3-512", 0),
    (2, "CSHAKE128", 0),
    (2, "CSHAKE256", 0),
    (2, "KMAC128", 0),
    (2, "KMAC256", 0),
    (2, "SHAKE128", 0),
    (2, "SHAKE256", 0),
    (2, "SHA1", 0),
    (2, "MD5", 0),
    (2, "MD4", 0),
    (2, "MD2", 0),
    (2, "AES-GMAC", 0),
    (2, "AES-CMAC", 0),
    (3, "RSA", 1024),
    (4, "DH", 1024),
    (4, "ECDH_P256", 256),
    (4, "ECDH_P384", 384),
    (4, "ECDH_P521", 521),
    (4, "ECDH", 0),
    (5, "RSA_SIGN", 1024),
    (5, "ECDSA_P256", 256),
    (5, "ECDSA_P384", 384),
    (5, "ECDSA_P521", 521),
    (5, "ECDSA", 0),
    (5, "DSA", 1024),
    (5, "ML-DSA", 0),
    (5, "Composite-ML-DSA", 0),
    (6, "RNG", 0),
    (6, "FIPS186DSARNG", 0),
    (6, "DUALECRNG", 0),
    (7, "SP800_108_CTR_HMAC", 0),
    (7, "SP800_56A_CONCAT", 0),
    (7, "PBKDF2", 0),
    (7, "CAPI_KDF", 0),
    (7, "TLS1_1_KDF", 0),
    (7, "TLS1_2_KDF", 0),
    (7, "HKDF", 0),
];

const TLS: &str = "Microsoft SSL Protocol Provider";
const PROTECT: &str = "Microsoft Key Protection Provider";
const PROVIDERS: &[&str] = &[
    PROTECT,
    "Microsoft Passport Key Storage Provider",
    "Microsoft Platform Crypto Provider",
    "Microsoft Pluton Cryptographic Provider",
    PROVIDER,
    "Microsoft Smart Card Key Storage Provider",
    "Microsoft Software Key Storage Provider",
    TLS,
    "Windows Client Key Protection Provider",
];

const OTHERS: &[(u32, &str, &str)] = &[
    (0x1_0001, "KEY_STORAGE", "Microsoft Software Key Storage Provider"),
    (0x1_0002, "TLS_AES_256_GCM_SHA384", TLS),
    (0x1_0002, "TLS_AES_128_GCM_SHA256", TLS),
    (0x1_0002, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", TLS),
    (0x1_0002, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", TLS),
    (0x1_0002, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", TLS),
    (0x1_0002, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", TLS),
    (0x1_0002, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", TLS),
    (0x1_0002, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", TLS),
    (0x1_0002, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", TLS),
    (0x1_0002, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", TLS),
    (0x1_0002, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", TLS),
    (0x1_0002, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", TLS),
    (0x1_0002, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", TLS),
    (0x1_0002, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", TLS),
    (0x1_0002, "TLS_RSA_WITH_AES_256_GCM_SHA384", TLS),
    (0x1_0002, "TLS_RSA_WITH_AES_128_GCM_SHA256", TLS),
    (0x1_0002, "TLS_RSA_WITH_AES_256_CBC_SHA256", TLS),
    (0x1_0002, "TLS_RSA_WITH_AES_128_CBC_SHA256", TLS),
    (0x1_0002, "TLS_RSA_WITH_AES_256_CBC_SHA", TLS),
    (0x1_0002, "TLS_RSA_WITH_AES_128_CBC_SHA", TLS),
    (0x1_0002, "TLS_RSA_WITH_NULL_SHA256", TLS),
    (0x1_0002, "TLS_RSA_WITH_NULL_SHA", TLS),
    (0x1_0002, "TLS_PSK_WITH_AES_256_GCM_SHA384", TLS),
    (0x1_0002, "TLS_PSK_WITH_AES_128_GCM_SHA256", TLS),
    (0x1_0002, "TLS_PSK_WITH_AES_256_CBC_SHA384", TLS),
    (0x1_0002, "TLS_PSK_WITH_AES_128_CBC_SHA256", TLS),
    (0x1_0002, "TLS_PSK_WITH_NULL_SHA384", TLS),
    (0x1_0002, "TLS_PSK_WITH_NULL_SHA256", TLS),
    (0x1_0004, "SID", PROTECT),
    (0x1_0004, "SDDL", PROTECT),
    (0x1_0004, "LOCAL", PROTECT),
    (0x1_0004, "WEBCREDENTIALS", PROTECT),
    (0x1_0004, "MSIDCRL", "Windows Client Key Protection Provider"),
    (0x1_0004, "DRACERTIFICATE", PROTECT),
    (0x1_0004, "CERTIFICATE", PROTECT),
    (0x1_0004, "VAULTCREDENTIALS", PROTECT),
    (0x1_0004, "KEYFILE", PROTECT),
    (0x1_0004, "LOCKEDCREDENTIALS", "Windows Client Key Protection Provider"),
];

fn files(kind: u32, name: &str, provider: &str) -> ((&'static str, u64), Option<&'static str>) {
    match kind {
        0..=7 => (("bcryptprimitives.dll", 1), (name != "DSA").then_some("cng.sys")),
        0x1_0001 => (("ncryptprov.dll", 0x1_0000), None),
        0x1_0002 => (("ncryptsslp.dll", 0), Some("cng.sys")),
        _ if provider == PROTECT => (("mskeyprotect.dll", 0x1_0000), None),
        _ => (("mskeyprotcli.dll", 0x1_0000), None),
    }
}

/// A request: magic number, function number, arguments. Strings follow and are referenced by offset.
struct Request(Vec<u8>);
impl Request {
    fn u32(&self, at: usize) -> u32 {
        self.0.get(at..at + 4).map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()))
    }

    fn text(&self, at: usize) -> Option<String> {
        let start = (self.u32(at) as u64 | (self.u32(at + 4) as u64) << 32) as usize;
        let b = self.0.get(start..)?;
        let units: Vec<u16> =
            b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|c| *c != 0).collect();
        Some(String::from_utf16_lossy(&units))
    }
}

pub fn control(w: &mut Windows, m: &mut Machine, c: &Control) -> Result<(u32, u64), Out> {
    if c.code != CONFIG || c.in_len < 8 {
        return c.unknown(m, "the cryptography driver");
    }
    let r = Request(c.read(m)?);
    let answer = match r.u32(4) {
        _ if r.u32(0) != MAGIC => Err(st::INVALID_PARAMETER),
        0x2_0000 => providers(&r),
        3 => Ok(names(3, PROVIDERS)),
        op @ 0x1_0202 => {
            let kind = r.u32(0x18);
            let all = ALGORITHMS.iter().map(|a| (a.0, a.1)).chain(OTHERS.iter().map(|o| (o.0, o.1)));
            let list: Vec<&str> = all.filter(|a| a.0 == kind).map(|a| a.1).collect();
            let known = r.u32(8) == 1 && r.text(0x10).is_some_and(|t| t.eq_ignore_ascii_case("Default"));
            if known && !list.is_empty() {
                Ok(names(op, &list))
            } else {
                Err(st::NOT_FOUND)
            }
        }
        0x1_0500 => {
            w.need(m, r.u32(0x60) as u64, "Event", 2)?;
            return Ok((st::SUCCESS, 0));
        }
        _ => return c.unknown(m, "the cryptography driver"),
    };
    let b = match answer {
        Ok(b) if b.len() as u64 <= c.out_len => {
            m.cpu.write(c.out, &b)?;
            return Ok((st::SUCCESS, b.len() as u64));
        }
        Ok(b) => Bytes::new().u32(st::BUFFER_TOO_SMALL).u32(b.len() as u32).0,
        Err(status) => Bytes::new().u32(status).0,
    };
    if c.out_len < b.len() as u64 {
        return Ok((st::BUFFER_TOO_SMALL, 0));
    }
    m.cpu.write(c.out, &b)?;
    Ok((st::BUFFER_OVERFLOW, b.len() as u64))
}

fn names(op: u32, list: &[&str]) -> Vec<u8> {
    let mut b = Bytes::new().u32(list.len() as u32).u32(op).u64(0x10).to(0x10 + 8 * list.len());
    for (i, p) in list.iter().enumerate() {
        let at = b.0.len() as u64;
        b.put64(0x10 + 8 * i, at);
        b = b.raw(&to_wide(p)).u16(0)
    }
    b.0
}

fn providers(r: &Request) -> Result<Vec<u8>, u32> {
    let (kind, name, mode, flags) = (r.u32(0x10), r.text(0x18), r.u32(0x28), r.u32(0x2c));
    let same = |t: Option<String>, x: &str| t.is_none_or(|t| t.eq_ignore_ascii_case(x));
    if !matches!(mode, 1..=3)
        || flags & !3 != 0
        || !matches!(kind, 0..=7 | 0x1_0001..=0x1_0004)
        || (kind == 0 && name.is_none())
    {
        return Err(st::INVALID_PARAMETER);
    }
    let all = flags & 1 != 0 || name.is_some();
    let list = ALGORITHMS
        .iter()
        .map(|(k, n, bits)| (*k, *n, *bits, PROVIDER))
        .chain(OTHERS.iter().map(|(k, n, p)| (*k, *n, 0, *p)));
    let by = r.text(0x20);
    let mut found: Vec<_> = list
        .filter(|(k, n, _, p)| {
            (kind == 0 || *k == kind)
                && name.as_deref().is_none_or(|x| x.eq_ignore_ascii_case(n))
                && same(by.clone(), p)
        })
        .filter(|(k, n, _, p)| mode & 2 == 0 || files(*k, n, p).1.is_some() || mode == 3 && *n == "DSA")
        .collect();
    let whole = kind == 0x1_0002 && name.is_none() && by.is_some();
    if !all || whole {
        found.truncate(1);
    }
    if found.is_empty() || !same(r.text(8), "Default") {
        return Err(st::NOT_FOUND);
    }
    let text = |b: Bytes, t: &str| b.raw(&to_wide(t)).u16(0).pad(8);
    let mut b = Bytes::new().u64(found.len() as u64).u64(0x10).to(0x10 + 8 * found.len());
    for (i, (kind, name, bits, provider)) in found.into_iter().enumerate() {
        let at = b.0.len();
        b.put64(0x10 + 8 * i, at as u64);
        b = b.u64(kind as u64).to(at + 0x38);
        if whole {
            b.put64(at + 8, NONE)
        } else {
            b.put64(at + 8, b.0.len() as u64);
            b = text(b, name)
        }
        b.put64(at + 0x10, b.0.len() as u64);
        b = text(b, provider);
        b.put64(at + 0x20, NONE);
        if bits != 0 {
            let p = b.0.len() as u64;
            b.put64(at + 0x18, 1);
            b.put64(at + 0x20, p);
            b = b.u64(p + 8).u64(p + 0x20).u64(4).u64(p + 0x38);
            b = text(b, "KeyLength").u64(bits as u64);
        }
        let (library, driver) = files(kind, name, provider);
        for (side, file) in [(1, Some(library)), (2, driver.map(|d| (d, 1)))] {
            let to = at + 0x20 + 8 * side;
            let Some((file, flags)) = file.filter(|_| mode & side as u32 != 0) else {
                b.put64(to, NONE);
                continue;
            };
            let p = b.0.len() as u64;
            b.put64(to, p);
            b = text(b.u64(p + 0x10).u64(flags), file);
        }
    }
    Ok(b.0)
}
