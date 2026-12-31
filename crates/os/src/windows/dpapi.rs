//! The DPAPI service behind `CryptProtectData`. Blobs use the Windows format, and the master key
//! depends only on the machine and the account, so a later run can decrypt them.

use super::rpc::{In, Ndr, No, Service};
use super::*;
use crate::event::What;
use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha512};

pub const PROTECT: Service =
    Service { id: "11220835-5b26-4d94-ae86-c3e475a809de", name: "protected storage", port: "protected_storage", call };

const PROVIDER: &str = "df9d8cd0-1501-11d1-8c7a-00c04fc297eb";
const AES_256: u32 = 0x6610;
const SHA_512: u32 = 0x800e;
/// `CRYPTPROTECT_LOCAL_MACHINE`.
const FOR_ALL: u32 = 4;
/// `CRYPTPROTECT_UI_FORBIDDEN`, which is not stored in the blob.
const NOT_KEPT: u32 = 1;
const INVALID_DATA: u32 = 13;
const INVALID_PARAMETER: u32 = 87;
const NO_KEY: u32 = 0x8009_000b;
const LOGON: u32 = 1;

fn master(w: &Windows, m: &Machine, all: bool) -> ([u8; 16], [u8; 20]) {
    let who = if all { token::sid(5, &[18]) } else { w.acting(m).user.clone() };
    let one = |what: &[u8]| {
        Sha512::new()
            .chain_update(what)
            .chain_update(m.sys.world.me.chance.to_le_bytes())
            .chain_update(who.bytes())
            .finalize()
    };
    let mut id: [u8; 16] = one(b"number of the master key")[..16].try_into().unwrap();
    (id[7], id[8]) = (id[7] & 0xf | 0x40, id[8] & 0x3f | 0x80);
    (id, sha1::Sha1::digest(one(b"master key")).into())
}

fn mac(key: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    let mut h = <Hmac<Sha512> as KeyInit>::new_from_slice(key).unwrap();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into_bytes().into()
}

fn cipher(key: &[u8], salt: &[u8], extra: &[&[u8]]) -> aes::Aes256 {
    let k = mac(key, &[&[salt], extra].concat());
    aes::Aes256::new_from_slice(&k[..32]).unwrap()
}

fn protect(w: &Windows, m: &mut Machine, data: &[u8], what: &str, extra: &[&[u8]], flags: u32) -> Vec<u8> {
    let (id, key) = master(w, m, flags & FOR_ALL != 0);
    let mut chance = || (0..4).flat_map(|_| m.cpu.random().to_le_bytes()).collect::<Vec<u8>>();
    let (salt, second) = (chance(), chance());
    let aes = cipher(&key, &salt, extra);
    let pad = 16 - data.len() % 16;
    let mut d = [data, &vec![pad as u8; pad]].concat();
    let mut before = [0u8; 16];
    for c in d.chunks_exact_mut(16) {
        c.iter_mut().zip(before).for_each(|(c, b)| *c ^= b);
        aes.encrypt_block((&mut *c).try_into().unwrap());
        before = (&*c).try_into().unwrap()
    }
    let what = to_wide(&format!("{what}\0"));
    let n = |v: usize| (v as u32).to_le_bytes();
    let b = [
        &n(1)[..],
        &id,
        &(flags & !NOT_KEPT).to_le_bytes(),
        &n(what.len()),
        &what,
        &AES_256.to_le_bytes(),
        &n(256),
        &n(32),
        &salt,
        &n(0),
        &SHA_512.to_le_bytes(),
        &n(512),
        &n(32),
        &second,
        &n(d.len()),
        &d,
    ]
    .concat();
    let sign = mac(&key, &[&[&second[..]], extra, &[&b[..]]].concat());
    [&n(1)[..], &rpc::uuid(PROVIDER), &b, &n(64), &sign].concat()
}

struct Blob<'a>(&'a [u8]);
impl Blob<'_> {
    fn raw(&mut self, n: usize) -> Result<Vec<u8>, u32> {
        let (a, b) = self.0.split_at_checked(n).ok_or(INVALID_DATA)?;
        self.0 = b;
        Ok(a.to_vec())
    }

    fn n(&mut self) -> Result<u32, u32> {
        Ok(u32::from_le_bytes(self.raw(4)?.try_into().unwrap()))
    }

    fn part(&mut self) -> Result<Vec<u8>, u32> {
        let n = self.n()?;
        self.raw(n as usize)
    }

    fn must(&mut self, all: &[u32]) -> Result<(), u32> {
        for v in all {
            if self.n()? != *v {
                return Err(INVALID_DATA);
            }
        }
        Ok(())
    }
}

fn show(w: &Windows, m: &Machine, blob: &[u8], extra: &[&[u8]]) -> Result<(Vec<u8>, String), u32> {
    let mut b = Blob(blob);
    if blob.len() < 60 {
        return Err(INVALID_PARAMETER);
    }
    b.must(&[1])?;
    b.raw(16)?;
    b.must(&[1])?;
    let id = b.raw(16)?;
    b.n()?;
    let what = b.part()?;
    let known = [false, true].map(|all| master(w, m, all));
    let Some((_, key)) = known.iter().find(|k| k.0[..] == id) else { return Err(NO_KEY) };
    b.must(&[AES_256, 256])?;
    let (salt, _) = (b.part()?, b.part()?);
    b.must(&[SHA_512, 512])?;
    let (second, mut d) = (b.part()?, b.part()?);
    let signed = &blob[20..blob.len() - b.0.len()];
    if b.part()? != mac(key, &[&[&second[..]], extra, &[signed]].concat()) || d.is_empty() || d.len() % 16 != 0 {
        return Err(INVALID_DATA);
    }
    let aes = cipher(key, &salt, extra);
    let mut before = [0u8; 16];
    for c in d.chunks_exact_mut(16) {
        let old: [u8; 16] = (&*c).try_into().unwrap();
        aes.decrypt_block((&mut *c).try_into().unwrap());
        c.iter_mut().zip(before).for_each(|(c, b)| *c ^= b);
        before = old
    }
    let pad = d[d.len() - 1] as usize;
    d.truncate(d.len() - pad.min(16));
    Ok((d, from_wide(&what).trim_end_matches('\0').into()))
}

fn bytes(a: &mut In) -> Result<Vec<u8>, No> {
    let n = a.u32()? as usize;
    a.raw(n)
}

fn call(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let hides = match op {
        0 => true,
        1 => false,
        _ => return Err(No::Unknown(String::new())),
    };
    let maybe = |a: &mut In| if a.ptr()? { bytes(a) } else { Ok(vec![]) };
    let mut data = bytes(a)?;
    a.u32()?;
    let what = if hides { a.text()? } else { String::new() };
    let salt = maybe(a)?;
    a.u32()?;
    let asks = a.ptr()? && {
        a.u32()?;
        a.u32()? != 0
    };
    let flags = a.u32()?;
    let secret = maybe(a)?;
    if asks {
        w.partial(m, "the program requests user confirmation before data is protected or decrypted, which is skipped")
    }
    let extra = [&salt[..], &secret[..]];
    let o = Ndr::new();
    if hides {
        if data.is_empty() || data.len() % 8 != 0 {
            return Err(No::Garbled);
        }
        cng::hide(&mut data, LOGON, true);
        let pad = data[data.len() - 1] as usize;
        data.truncate(data.len() - pad.min(8));
        let whose = if flags & FOR_ALL != 0 { "every account of the machine" } else { "the user" };
        m.event(What::Process { text: format!("protects {} bytes of data for {whose}", data.len()).into() });
        let b = protect(w, m, &data, &what, &extra, flags);
        return Ok(o.ptr(true).sized(&b).u32(b.len() as u32).u32(0));
    }
    Ok(match show(w, m, &data, &extra) {
        Ok((mut d, what)) => {
            m.event(What::Process {
                text: format!("decrypts {} bytes of protected data, named {what:?}", d.len()).into(),
            });
            let pad = 8 - d.len() % 8;
            d.extend(vec![pad as u8; pad]);
            cng::hide(&mut d, LOGON, false);
            o.ptr(true).sized(&d).u32(d.len() as u32).ptr(true).text(&what).u32(0)
        }
        Err(e) => o.ptr(false).u32(0).ptr(false).u32(e),
    })
}
