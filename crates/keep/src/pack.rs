//! Compression for the memory of programs. Format: the total length, then repeatedly a literal
//! count, the literals, a match length and its distance, with numbers as in [`crate::State`].

use crate::{Bad, In, Out, State};

const LEAST: usize = 6;
const FAR: usize = 1 << 20;
const BITS: u32 = 16;

pub fn pack(b: &[u8]) -> Vec<u8> {
    let mut o = Out::default();
    o.count(b.len());
    let mut last = vec![0usize; 1 << BITS];
    let word = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
    let (mut i, mut from) = (0, 0);
    while i + 8 <= b.len() {
        let w = word(i);
        let slot = &mut last[((w << 16).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> (64 - BITS)) as usize];
        let old = std::mem::replace(slot, i);
        if old >= i || i - old > FAR || (word(old) ^ w) << 16 != 0 {
            // skip faster through data that does not compress
            i += 1 + ((i - from) >> 6);
            continue;
        }
        let mut n = LEAST;
        while i + n + 8 <= b.len() && word(old + n) == word(i + n) {
            n += 8
        }
        while i + n < b.len() && b[old + n] == b[i + n] {
            n += 1
        }
        o.count(i - from);
        o.raw(&b[from..i]);
        o.count(n);
        o.count(i - old);
        i += n;
        from = i
    }
    o.count(b.len() - from);
    o.raw(&b[from..]);
    o.done()
}

pub fn unpack(b: &[u8], most: usize) -> Result<Vec<u8>, Bad> {
    let mut i = In::plain(b);
    let len = i.count()?;
    if len > most {
        return Err(Bad);
    }
    let mut v = vec![];
    v.try_reserve_exact(len).map_err(|_| Bad)?;
    loop {
        let n = i.count()?;
        v.extend_from_slice(i.raw(n)?);
        if i.is_empty() {
            return if v.len() == len { Ok(v) } else { Err(Bad) };
        }
        let (mut n, far) = (usize::get(&mut i)?, usize::get(&mut i)?);
        if far == 0 || far > v.len() || v.len() > len || n > len - v.len() {
            return Err(Bad);
        }
        let at = v.len() - far;
        while n > 0 {
            let k = n.min(v.len() - at);
            v.extend_from_within(at..at + k);
            n -= k
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wrong_length_is_an_error() {
        for len in [1 << 62, usize::MAX] {
            let mut o = Out::default();
            o.count(len);
            o.count(0);
            assert!(unpack(&o.done(), usize::MAX).is_err())
        }
    }

    #[test]
    fn everything_comes_back() {
        let mut x = 5u64;
        let mut next = move || {
            x = x.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            x >> 33
        };
        for len in (0..40).chain([4096, 100_000, 3_000_000]) {
            let mut b: Vec<u8> = vec![];
            while b.len() < len {
                match next() % 4 {
                    0 => b.extend((0..next() % 50).map(|_| next() as u8)),
                    1 => b.extend(std::iter::repeat_n(next() as u8, next() as usize % 5000)),
                    2 if !b.is_empty() => {
                        let at = next() as usize % b.len();
                        let n = (next() as usize % 300).min(b.len() - at);
                        b.extend_from_within(at..at + n)
                    }
                    _ => b.extend(b"abcabcabd"),
                }
            }
            b.truncate(len);
            let p = pack(&b);
            assert!(unpack(&p, len).unwrap() == b);
            assert!(len < 1000 || p.len() < len / 2, "{} of {len}", p.len());
            assert!(len == 0 || unpack(&p, len - 1).is_err());
            for _ in 0..200 {
                let mut q = p.clone();
                let at = next() as usize % q.len();
                q[at] ^= next() as u8 | 1;
                let _ = unpack(&q, len + 100);
                let _ = unpack(&p[..at], len);
            }
        }
    }
}
