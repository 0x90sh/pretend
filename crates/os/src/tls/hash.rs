//! Hashes and key derivation.

use hmac::{Hmac, KeyInit, Mac};
use md5::Md5;
use pretend_keep::Keep;
use rsa::rand_core::{TryCryptoRng, TryRng};
use sha1::{Digest, Sha1};
use sha2::{Sha256, Sha384};
use std::convert::Infallible;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Keep)]
pub enum Hash {
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Both,
}

impl Hash {
    pub fn of(self, d: &[u8]) -> Vec<u8> {
        match self {
            Hash::Md5 => Md5::digest(d).to_vec(),
            Hash::Sha1 => Sha1::digest(d).to_vec(),
            Hash::Sha256 => Sha256::digest(d).to_vec(),
            Hash::Sha384 => Sha384::digest(d).to_vec(),
            Hash::Both => [Hash::Md5.of(d), Hash::Sha1.of(d)].concat(),
        }
    }

    pub fn len(self) -> usize {
        match self {
            Hash::Md5 => 16,
            Hash::Sha1 => 20,
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
            Hash::Both => 36,
        }
    }

    pub fn mac(self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        fn go<M: Mac + KeyInit>(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
            let mut m = <M as KeyInit>::new_from_slice(key).expect("any length is a key");
            parts.iter().for_each(|p| m.update(p));
            m.finalize().into_bytes().to_vec()
        }
        match self {
            Hash::Md5 => go::<Hmac<Md5>>(key, parts),
            Hash::Sha1 => go::<Hmac<Sha1>>(key, parts),
            Hash::Sha256 => go::<Hmac<Sha256>>(key, parts),
            Hash::Sha384 => go::<Hmac<Sha384>>(key, parts),
            Hash::Both => unreachable!("only a plain hash"),
        }
    }

    pub fn expand(self, secret: &[u8], label: &str, context: &[u8], n: usize) -> Vec<u8> {
        debug_assert!(n <= self.len());
        let head = [
            &(n as u16).to_be_bytes()[..],
            &[6 + label.len() as u8],
            b"tls13 ",
            label.as_bytes(),
            &[context.len() as u8],
        ]
        .concat();
        let mut v = self.mac(secret, &[&head, context, &[1]]);
        v.truncate(n);
        v
    }

    pub fn derive(self, secret: &[u8], label: &str, messages: &[u8]) -> Vec<u8> {
        self.expand(secret, label, &self.of(messages), self.len())
    }

    fn stretch(self, secret: &[u8], seed: &[u8], n: usize) -> Vec<u8> {
        let (mut a, mut v) = (seed.to_vec(), vec![]);
        while v.len() < n {
            a = self.mac(secret, &[&a]);
            v.extend(self.mac(secret, &[&a, seed]))
        }
        v.truncate(n);
        v
    }

    pub fn prf(self, secret: &[u8], label: &str, seed: &[u8], n: usize) -> Vec<u8> {
        let seed = [label.as_bytes(), seed].concat();
        if self != Hash::Both {
            return self.stretch(secret, &seed, n);
        }
        let half = secret.len().div_ceil(2);
        let a = Hash::Md5.stretch(&secret[..half], &seed, n);
        let b = Hash::Sha1.stretch(&secret[secret.len() - half..], &seed, n);
        a.iter().zip(b).map(|(a, b)| a ^ b).collect()
    }
}

#[derive(Clone, Debug, Keep)]
pub struct Dice {
    seed: [u8; 32],
    count: u64,
}

impl Dice {
    pub fn new(seed: [u8; 32]) -> Dice {
        Dice { seed, count: 0 }
    }

    pub fn roll(&mut self) -> [u8; 32] {
        self.count += 1;
        Sha256::new().chain_update(self.seed).chain_update(self.count.to_le_bytes()).finalize().into()
    }
}

impl TryRng for Dice {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(u32::from_le_bytes(self.roll()[..4].try_into().unwrap()))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(u64::from_le_bytes(self.roll()[..8].try_into().unwrap()))
    }

    fn try_fill_bytes(&mut self, to: &mut [u8]) -> Result<(), Infallible> {
        to.chunks_mut(32).for_each(|c| c.copy_from_slice(&self.roll()[..c.len()]));
        Ok(())
    }
}

impl TryCryptoRng for Dice {}
