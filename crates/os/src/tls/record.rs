//! TLS records: framing and encryption.

use super::hash::Hash;
use super::{alert, bad, Res, TLS10, TLS13};
use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt};
use aes::{Aes128, Aes256};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::ChaCha20Poly1305;
use pretend_keep::Keep;

pub const MOST: usize = 1 << 14;

pub const CHANGE: u8 = 20;
pub const ALERT: u8 = 21;
pub const HANDSHAKE: u8 = 22;
pub const DATA: u8 = 23;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Keep)]
pub enum Alg {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha,
    Aes128Cbc(Hash),
    Aes256Cbc(Hash),
}

impl Alg {
    pub fn key_len(self) -> usize {
        match self {
            Alg::Aes128Gcm | Alg::Aes128Cbc(_) => 16,
            _ => 32,
        }
    }

    pub fn mac_len(self) -> usize {
        match self {
            Alg::Aes128Cbc(h) | Alg::Aes256Cbc(h) => h.len(),
            _ => 0,
        }
    }

    pub fn iv_len(self, version: u16) -> usize {
        match self {
            Alg::ChaCha => 12,
            _ if version == TLS13 => 12,
            Alg::Aes128Gcm | Alg::Aes256Gcm => 4,
            _ if version == TLS10 => 16,
            _ => 0,
        }
    }

    fn seal(self, key: &[u8], nonce: &[u8; 12], aad: &[u8], msg: &[u8]) -> Vec<u8> {
        let p = Payload { msg, aad };
        match self {
            Alg::Aes128Gcm => Aes128Gcm::new_from_slice(key).unwrap().encrypt(nonce.into(), p),
            Alg::Aes256Gcm => Aes256Gcm::new_from_slice(key).unwrap().encrypt(nonce.into(), p),
            _ => ChaCha20Poly1305::new_from_slice(key).unwrap().encrypt(nonce.into(), p),
        }
        .expect("a record is never too long")
    }

    fn open(self, key: &[u8], nonce: &[u8; 12], aad: &[u8], msg: &[u8]) -> Option<Vec<u8>> {
        let p = Payload { msg, aad };
        match self {
            Alg::Aes128Gcm => Aes128Gcm::new_from_slice(key).unwrap().decrypt(nonce.into(), p),
            Alg::Aes256Gcm => Aes256Gcm::new_from_slice(key).unwrap().decrypt(nonce.into(), p),
            _ => ChaCha20Poly1305::new_from_slice(key).unwrap().decrypt(nonce.into(), p),
        }
        .ok()
    }
}

fn chain(key: &[u8], iv: &mut [u8; 16], data: &mut [u8], encrypt: bool) {
    fn go<C: KeyInit + BlockCipherEncrypt<BlockSize = aes::cipher::consts::U16> + BlockCipherDecrypt>(
        key: &[u8],
        iv: &mut [u8; 16],
        data: &mut [u8],
        encrypt: bool,
    ) {
        let c = C::new_from_slice(key).unwrap();
        for b in data.chunks_exact_mut(16) {
            let mut x: [u8; 16] = (&*b).try_into().unwrap();
            if encrypt {
                x.iter_mut().zip(&*iv).for_each(|(x, i)| *x ^= i);
                c.encrypt_block((&mut x).into());
                *iv = x
            } else {
                let next = x;
                c.decrypt_block((&mut x).into());
                x.iter_mut().zip(&*iv).for_each(|(x, i)| *x ^= i);
                *iv = next
            }
            b.copy_from_slice(&x)
        }
    }
    if key.len() == 16 {
        go::<Aes128>(key, iv, data, encrypt)
    } else {
        go::<Aes256>(key, iv, data, encrypt)
    }
}

#[derive(Clone, Debug, Keep)]
pub struct Cipher {
    pub alg: Alg,
    pub version: u16,
    pub key: Vec<u8>,
    pub iv: Vec<u8>,
    pub mac: Vec<u8>,
    pub count: u64,
}

impl Cipher {
    fn nonce(&self) -> [u8; 12] {
        let mut n = [0; 12];
        n[..self.iv.len()].copy_from_slice(&self.iv);
        n[4..].iter_mut().zip(self.count.to_be_bytes()).for_each(|(n, c)| *n ^= c);
        n
    }

    fn about(&self, kind: u8, len: usize) -> Vec<u8> {
        [&self.count.to_be_bytes()[..], &[kind], &self.version.to_be_bytes(), &(len as u16).to_be_bytes()].concat()
    }

    pub fn seal(&mut self, kind: u8, data: &[u8]) -> Vec<u8> {
        let v = match self.alg {
            _ if self.version == TLS13 => {
                let inner = [data, &[kind]].concat();
                let head = head(DATA, TLS13, inner.len() + 16);
                self.alg.seal(&self.key, &self.nonce(), &head, &inner)
            }
            Alg::Aes128Cbc(h) | Alg::Aes256Cbc(h) => {
                let mac = h.mac(&self.mac, &[&self.about(kind, data.len()), data]);
                let mut v = [data, &mac].concat();
                let pad = 15 - v.len() % 16;
                v.resize(v.len() + pad + 1, pad as u8);
                if self.version == TLS10 {
                    let mut iv = self.iv[..].try_into().unwrap();
                    chain(&self.key, &mut iv, &mut v, true);
                    self.iv = iv.to_vec();
                    v
                } else {
                    let mut iv: [u8; 16] =
                        h.mac(&self.mac, &[b"iv", &self.count.to_be_bytes()])[..16].try_into().unwrap();
                    let first = iv;
                    chain(&self.key, &mut iv, &mut v, true);
                    [&first[..], &v].concat()
                }
            }
            a => {
                let v = a.seal(&self.key, &self.nonce(), &self.about(kind, data.len()), data);
                if a == Alg::ChaCha {
                    v
                } else {
                    [&self.count.to_be_bytes()[..], &v].concat()
                }
            }
        };
        self.count += 1;
        v
    }

    pub fn open(&mut self, kind: u8, body: &[u8]) -> Res<(u8, Vec<u8>)> {
        let wrong = || bad(alert::BAD_MAC, "the program sent a record that cannot be decrypted");
        let r = match self.alg {
            _ if self.version == TLS13 => {
                if kind != DATA {
                    return Err(bad(alert::UNEXPECTED, "the program sent an unencrypted record"));
                }
                let head = head(kind, TLS13, body.len());
                let mut v = self.alg.open(&self.key, &self.nonce(), &head, body).ok_or_else(wrong)?;
                while v.last() == Some(&0) {
                    v.pop();
                }
                let Some(kind) = v.pop() else {
                    return Err(bad(alert::UNEXPECTED, "the program sent an empty record"));
                };
                (kind, v)
            }
            Alg::Aes128Cbc(h) | Alg::Aes256Cbc(h) => {
                let (iv, data) = if self.version == TLS10 {
                    (&self.iv[..], body)
                } else {
                    body.split_at_checked(16).ok_or_else(wrong)?
                };
                let mut iv = iv.try_into().unwrap();
                let mut v = data.to_vec();
                if v.is_empty() || v.len() % 16 != 0 {
                    return Err(wrong());
                }
                chain(&self.key, &mut iv, &mut v, false);
                if self.version == TLS10 {
                    self.iv = iv.to_vec()
                }
                let pad = *v.last().unwrap() as usize + 1;
                let n = v.len().checked_sub(pad + h.len()).ok_or_else(wrong)?;
                let (data, rest) = v.split_at(n);
                let mac = h.mac(&self.mac, &[&self.about(kind, n), data]);
                if rest[..h.len()] != mac || rest[h.len()..].iter().any(|b| *b as usize + 1 != pad) {
                    return Err(wrong());
                }
                v.truncate(n);
                (kind, v)
            }
            Alg::ChaCha => {
                let n = body.len().checked_sub(16).ok_or_else(wrong)?;
                (kind, self.alg.open(&self.key, &self.nonce(), &self.about(kind, n), body).ok_or_else(wrong)?)
            }
            _ => {
                let n = body.len().checked_sub(24).ok_or_else(wrong)?;
                let nonce = [&self.iv, &body[..8]].concat().try_into().unwrap();
                (kind, self.alg.open(&self.key, &nonce, &self.about(kind, n), &body[8..]).ok_or_else(wrong)?)
            }
        };
        self.count += 1;
        if r.1.len() > MOST {
            return Err(bad(alert::TOO_LONG, "the program sent an oversized record"));
        }
        Ok(r)
    }
}

pub fn head(kind: u8, version: u16, len: usize) -> [u8; 5] {
    let ([a, b], [c, d]) = (version.min(super::TLS12).to_be_bytes(), (len as u16).to_be_bytes());
    [kind, a, b, c, d]
}
