//! Checksums, digests and ciphers to compare functions of the program with. The parameters of a
//! checksum are solved from its results, so that a changed polynomial or start value is reported as
//! what it is.

use sha2::block_api::{compress256, compress512};

pub fn turn(x: u64, by: u32, bits: u32) -> u64 {
    match bits {
        32 => (x as u32).rotate_right(by) as u64,
        _ => x.rotate_right(by),
    }
}

fn cut(v: u64, bits: u32) -> u64 {
    v & (u64::MAX >> (64 - bits))
}

/// The inverse of an odd number modulo a power of two.
fn inverse(x: u64) -> u64 {
    (0..6).fold(x, |i, _| i.wrapping_mul(2u64.wrapping_sub(x.wrapping_mul(i))))
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Step {
    /// `h = h * m + byte`
    MulAdd(u64),
    /// `h = h * m ^ byte`
    MulXor(u64),
    /// `h = (h ^ byte) * m`
    XorMul(u64),
    /// `h = (h + byte) * m`
    AddMul(u64),
    TurnAdd(u32),
    AddTurn(u32),
    TurnXor(u32),
    Reflected(u64),
    Forward(u64),
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Sum {
    pub step: Step,
    pub bits: u32,
    /// The value before the first byte. `None` if the results do not reveal it.
    pub start: Option<u64>,
    /// Combined with the last value by XOR.
    pub end: u64,
    pub lower: bool,
    pub upper: bool,
}

impl Sum {
    fn one(&self, h: u64, b: u8) -> u64 {
        let b = match b {
            b if self.lower => b.to_ascii_lowercase(),
            b if self.upper => b.to_ascii_uppercase(),
            b => b,
        } as u64;
        let n = self.bits;
        let v = match self.step {
            Step::MulAdd(m) => h.wrapping_mul(m).wrapping_add(b),
            Step::MulXor(m) => cut(h.wrapping_mul(m), n) ^ b,
            Step::XorMul(m) => (h ^ b).wrapping_mul(m),
            Step::AddMul(m) => h.wrapping_add(b).wrapping_mul(m),
            Step::TurnAdd(r) => turn(h, r, n).wrapping_add(b),
            Step::AddTurn(r) => turn(cut(h.wrapping_add(b), n), r, n),
            Step::TurnXor(r) => turn(h, r, n) ^ b,
            Step::Reflected(p) => (0..8).fold(h ^ b, |c, _| c >> 1 ^ if c & 1 != 0 { p } else { 0 }),
            Step::Forward(p) => {
                (0..8).fold(h ^ b << (n - 8), |c, _| cut(c << 1, n) ^ if c >> (n - 1) & 1 != 0 { p } else { 0 })
            }
        };
        cut(v, n)
    }

    pub fn of(&self, d: &[u8]) -> u64 {
        d.iter().fold(self.start.unwrap_or(0), |h, b| self.one(h, *b)) ^ self.end
    }

    fn agrees(&self, get: &mut dyn FnMut(&[u8]) -> Option<u64>, slow: bool) -> Option<()> {
        const TEXTS: [&str; 5] =
            ["ABCxyz.0189", "a", "zz", "KernelBase.dll", "a longer text with more than 32 characters 0123456789"];
        for t in &TEXTS[..if slow { 4 } else { 5 }] {
            let t = t.replace(' ', "x");
            if cut(get(t.as_bytes())?, self.bits) != self.of(t.as_bytes()) {
                return None;
            }
        }
        Some(())
    }

    /// Finds the rule behind a function from its results. None of the messages contains a zero, for
    /// functions that take a terminated text. With `slow` they stay short, because a byte can cost
    /// hundreds of thousands of instructions in the virtual machine of a protector.
    pub fn solve(get: &mut dyn FnMut(&[u8]) -> Option<u64>, slow: bool) -> Option<Sum> {
        let [a, b, c, d, f] = [get(&[1])?, get(&[2])?, get(&[1, 1])?, get(&[2, 1])?, get(&[1, 2])?];
        if a == b || a == c && c == d {
            return None;
        }
        let wide = get(b"all bits")?;
        let (x, y) = (get(b"A")?, get(b"a")?);
        let all = [a, b, c, d, f, wide, x, y];
        let sizes: &[u32] = match all.iter().fold(0, |m, v| m | v) {
            m if m >> 32 != 0 && all.iter().all(|v| *v as i64 as i32 as i64 != *v as i64) => &[64],
            m if m >> 32 != 0 => &[32, 64],
            m if m >> 16 != 0 => &[32],
            _ => &[16, 32],
        };
        for bits in sizes.iter().copied() {
            let [a, b, c, d, f] = [a, b, c, d, f].map(|v| cut(v, bits));
            let odd = |p: u64, q: u64, by: u64, less: u64| {
                (by.wrapping_sub(less) & 1 != 0)
                    .then(|| cut(p.wrapping_sub(q).wrapping_mul(inverse(by.wrapping_sub(less))), bits))
            };
            let mut steps =
                vec![Step::MulAdd(cut(d.wrapping_sub(c), bits)), Step::AddMul(cut(b.wrapping_sub(a), bits))];
            steps.extend(odd(c ^ 1, d ^ 1, a, b).map(Step::MulXor));
            steps.extend(odd(c, f, a ^ 1, a ^ 2).map(Step::XorMul));
            if bits >= 32 {
                steps.extend((1..bits).flat_map(|r| [Step::TurnAdd(r), Step::AddTurn(r), Step::TurnXor(r)]));
            }
            for step in steps {
                let mut s = Sum { step, bits, start: None, end: 0, lower: false, upper: false };
                if s.one(a, 1) != c || s.one(b, 1) != d || s.one(a, 2) != f {
                    continue;
                }
                let Some(start) = s.begin(a) else { continue };
                s.start = Some(start);
                if x == y {
                    s.lower = s.of(b"a") == cut(y, bits);
                    s.upper = !s.lower
                }
                if s.of(&[1]) == a && s.of(&[2]) == b && s.agrees(get, slow).is_some() {
                    return Some(s);
                }
            }
            if let Some(s) = Sum::crc(get, bits, slow) {
                return Some(s);
            }
        }
        None
    }

    /// The value before the first byte, when a message of the byte 1 gives `a`.
    fn begin(&self, a: u64) -> Option<u64> {
        let n = self.bits;
        let back = |v: u64, m: u64| (m & 1 != 0).then(|| cut(v.wrapping_mul(inverse(m)), n));
        match self.step {
            Step::MulAdd(m) => back(a.wrapping_sub(1), m),
            Step::MulXor(m) => back(a ^ 1, m),
            Step::XorMul(m) => back(a, m).map(|v| v ^ 1),
            Step::AddMul(m) => back(a, m).map(|v| cut(v.wrapping_sub(1), n)),
            Step::TurnAdd(r) => Some(turn(cut(a.wrapping_sub(1), n), n - r, n)),
            Step::AddTurn(r) => Some(cut(turn(a, n - r, n).wrapping_sub(1), n)),
            Step::TurnXor(r) => Some(turn(a ^ 1, n - r, n)),
            _ => None,
        }
    }

    fn crc(get: &mut dyn FnMut(&[u8]) -> Option<u64>, bits: u32, slow: bool) -> Option<Sum> {
        let of = |v: Option<u64>| v.map(|v| cut(v, bits));
        let mut each = |x: u8, y: u8| Some(of(get(&[x]))? ^ of(get(&[y]))?);
        let (last, first, some) = (each(0x81, 1)?, each(3, 2)?, each(0x5b, 0x18)?);
        for (step, p) in [(Step::Reflected(last), last), (Step::Forward(first), first)] {
            let mut s = Sum { step, bits, start: Some(0), end: 0, lower: false, upper: false };
            if p >> (bits / 4) == 0 || s.of(&[0x43]) != some {
                continue;
            }
            for start in [0, cut(u64::MAX, bits)] {
                s.start = Some(start);
                s.end = 0;
                s.end = of(get(&[7]))? ^ s.of(&[7]);
                if s.agrees(get, slow).is_some() {
                    return Some(s);
                }
            }
            // two messages of one length differ by the checksum of their difference, whatever the
            // start value is
            (s.start, s.end) = (Some(0), 0);
            let (m, n) = (b"some message", b"other bytes!");
            let both: Vec<u8> = m.iter().zip(n).map(|(a, b)| a ^ b).collect();
            if of(get(m))? ^ of(get(n))? == s.of(&both) {
                s.start = None;
                return Some(s);
            }
        }
        None
    }

    /// Name, description, and whether it is exactly the well-known one.
    pub fn told(&self) -> (String, String, bool) {
        let start = self.start;
        let ones = cut(u64::MAX, self.bits);
        let case = match (self.lower, self.upper) {
            (true, _) => ", in lower case",
            (_, true) => ", in upper case",
            _ => "",
        };
        let from = start.map_or(", start value unknown".into(), |s| format!(", start value {s:#x}"));
        let own = |name: &str, what: String| (name.to_string(), format!("{what}{from}{case}"), true);
        match (self.step, self.bits) {
            (Step::Reflected(p) | Step::Forward(p), n) => {
                let back = matches!(self.step, Step::Reflected(_));
                let (name, known) = match (n, back, p) {
                    (32, true, 0xedb8_8320) => ("crc32", "CRC-32"),
                    (32, true, 0x82f6_3b78) => ("crc32c", "CRC-32C (Castagnoli)"),
                    (32, true, 0xeb31_d82e) => ("crc32k", "CRC-32K (Koopman)"),
                    (32, false, 0x04c1_1db7) => {
                        ("crc32_forward", "CRC-32 with the highest bit first, as in bzip2 and MPEG-2")
                    }
                    (16, true, 0xa001) => ("crc16", "CRC-16 (ARC, Modbus)"),
                    (16, true, 0x8408) => ("crc16_x25", "CRC-16 of X.25, CCITT with the lowest bit first"),
                    (16, false, 0x1021) => ("crc16_ccitt", "CRC-16 CCITT"),
                    (64, true, 0xc96c_5795_d787_0f42) => ("crc64_xz", "CRC-64 of xz"),
                    (64, true, 0xd800_0000_0000_0000) => ("crc64_iso", "CRC-64 of ISO 3309"),
                    (64, false, 0x42f0_e1eb_a9ea_3693) => ("crc64", "CRC-64 ECMA-182"),
                    (n, back, p) => {
                        let order = if back { "lowest" } else { "highest" };
                        let text =
                            format!("like a CRC-{n}, but with the unusual polynomial {p:#x}, {order} bit first{from}");
                        return (format!("like_crc{n}"), text, false);
                    }
                };
                let usual = n != 32 || (start, self.end) == (Some(ones), ones);
                let text = match (start, self.end) {
                    _ if usual && n == 32 => known.to_string(),
                    (Some(0), 0) => format!("{known}, starts with 0"),
                    (Some(s), 0) if s == ones => format!("{known}, starts with {s:#x}"),
                    (Some(s), e) => format!("{known}, starts with {s:#x}, result ^ {e:#x}"),
                    _ => format!("{known}, with a start value of its own"),
                };
                let plain = start.is_some_and(|s| s == 0 || s == ones) && (self.end == 0 || self.end == ones);
                match plain {
                    true => (name.into(), text, true),
                    false => (format!("like_{name}"), format!("like {text}"), false),
                }
            }
            (Step::XorMul(m) | Step::MulXor(m), n) if m == prime(n) || start == Some(basis(n)) => {
                let (name, known) = match self.step {
                    Step::XorMul(_) => ("fnv1a", "FNV-1a"),
                    _ => ("fnv1", "FNV-1"),
                };
                let name = if n == 64 { format!("{name}_64") } else { name.into() };
                let mut but = vec![];
                if start != Some(basis(n)) {
                    but.push(format!("starts with {:#x} instead of {:#x}", start.unwrap_or(0), basis(n)))
                }
                if m != prime(n) {
                    but.push(format!("multiplies by {m:#x} instead of {:#x}", prime(n)))
                }
                match but.is_empty() {
                    true => (name, format!("{known}, {n} bits{case}"), true),
                    false => (
                        format!("like_{name}"),
                        format!("like {known} with {n} bits, but {}{case}", but.join(" and ")),
                        false,
                    ),
                }
            }
            (Step::MulAdd(33), 32) if start == Some(5381) => own("djb2", "djb2, h = h * 33 + byte".into()),
            (Step::MulXor(33), 32) if start == Some(5381) => own("djb2a", "djb2a, h = h * 33 ^ byte".into()),
            (Step::MulAdd(65599), 32) if start == Some(0) => own("sdbm", "sdbm, h = h * 65599 + byte".into()),
            (Step::MulAdd(1), _) => own("byte_sum", "sum of all bytes".into()),
            (Step::MulXor(1), _) => own("byte_xor", "XOR of all bytes".into()),
            (Step::MulAdd(m), _) => own(&format!("hash_{m}"), format!("text hash, h = h * {m} + byte")),
            (Step::MulXor(m), _) => own(&format!("hash_{m}x"), format!("text hash, h = h * {m} ^ byte")),
            (Step::XorMul(m), _) => own("hash_xor_mul", format!("text hash, h = (h ^ byte) * {m:#x}")),
            (Step::AddMul(m), _) => own("hash_add_mul", format!("text hash, h = (h + byte) * {m:#x}")),
            (Step::TurnAdd(r), n) => own(&turned(r, n, "add"), format!("text hash, h = {} + byte", turns("h", r, n))),
            (Step::TurnXor(r), n) => own(&turned(r, n, "xor"), format!("text hash, h = {} ^ byte", turns("h", r, n))),
            (Step::AddTurn(r), n) => {
                own(&format!("hash_{}", turned(r, n, "after")), format!("text hash, h = {}", turns("h + byte", r, n)))
            }
        }
    }
}

fn turned(r: u32, n: u32, how: &str) -> String {
    if r > n / 2 {
        format!("rol{}_{how}", n - r)
    } else {
        format!("ror{r}_{how}")
    }
}

fn turns(of: &str, r: u32, n: u32) -> String {
    if r > n / 2 {
        format!("rol({of}, {})", n - r)
    } else {
        format!("ror({of}, {r})")
    }
}

fn prime(bits: u32) -> u64 {
    if bits == 64 {
        0x100_0000_01b3
    } else {
        0x0100_0193
    }
}

fn basis(bits: u32) -> u64 {
    if bits == 64 {
        0xcbf2_9ce4_8422_2325
    } else {
        0x811c_9dc5
    }
}

fn words(d: &[u8]) -> Vec<u32> {
    d.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect()
}

pub fn adler(start: u32, d: &[u8]) -> u32 {
    let (a, b) = d.iter().fold((start & 0xffff, start >> 16), |(a, b), x| {
        let a = (a + *x as u32) % 65521;
        (a, (a + b) % 65521)
    });
    b << 16 | a
}

/// Fletcher's checksum over 16-bit words, or over bytes with half the width.
fn fletcher(d: &[u8], unit: usize) -> u32 {
    let most = (1u32 << (8 * unit)) - 1;
    let (a, b) = d.chunks(unit).fold((0u32, 0u32), |(a, b), c| {
        let a = (a + c.iter().rev().fold(0, |v, x| v << 8 | *x as u32)) % most;
        (a, (a + b) % most)
    });
    b << (8 * unit) | a
}

fn murmur3(d: &[u8]) -> u32 {
    let mix = |k: u32| k.wrapping_mul(0xcc9e_2d51).rotate_left(15).wrapping_mul(0x1b87_3593);
    let mut h = 0u32;
    for c in d.chunks(4) {
        let mut b = [0; 4];
        b[..c.len()].copy_from_slice(c);
        h ^= mix(u32::from_le_bytes(b));
        if c.len() == 4 {
            h = h.rotate_left(13).wrapping_mul(5).wrapping_add(0xe654_6b64)
        }
    }
    h ^= d.len() as u32;
    h = (h ^ h >> 16).wrapping_mul(0x85eb_ca6b);
    h = (h ^ h >> 13).wrapping_mul(0xc2b2_ae35);
    h ^ h >> 16
}

fn murmur2(d: &[u8]) -> u32 {
    const M: u32 = 0x5bd1_e995;
    let mut h = d.len() as u32;
    let parts = d.chunks_exact(4);
    let rest = parts.remainder();
    for k in words(d) {
        let k = k.wrapping_mul(M);
        h = h.wrapping_mul(M) ^ (k ^ k >> 24).wrapping_mul(M)
    }
    if !rest.is_empty() {
        h = (h ^ rest.iter().rev().fold(0, |v, b| v << 8 | *b as u32)).wrapping_mul(M)
    }
    h = (h ^ h >> 13).wrapping_mul(M);
    h ^ h >> 15
}

fn jenkins(d: &[u8]) -> u32 {
    let h = d.iter().fold(0u32, |h, b| {
        let h = h.wrapping_add(*b as u32);
        let h = h.wrapping_add(h << 10);
        h ^ h >> 6
    });
    let h = h.wrapping_add(h << 3);
    let h = h ^ h >> 11;
    h.wrapping_add(h << 15)
}

fn xxh32(d: &[u8]) -> u32 {
    const P: [u32; 5] = [0x9e37_79b1, 0x85eb_ca77, 0xc2b2_ae3d, 0x27d4_eb2f, 0x1656_67b1];
    let round = |a: u32, x: u32| a.wrapping_add(x.wrapping_mul(P[1])).rotate_left(13).wrapping_mul(P[0]);
    let mut h = P[4];
    let whole = d.len() / 16 * 16;
    if whole > 0 {
        let mut v = [P[0].wrapping_add(P[1]), P[1], 0, 0u32.wrapping_sub(P[0])];
        for c in words(&d[..whole]).chunks(4) {
            v.iter_mut().zip(c).for_each(|(v, x)| *v = round(*v, *x))
        }
        h = v.iter().zip([1, 7, 12, 18]).fold(0u32, |h, (v, r)| h.wrapping_add(v.rotate_left(r)))
    }
    h = h.wrapping_add(d.len() as u32);
    let rest = &d[whole..];
    for x in words(rest) {
        h = h.wrapping_add(x.wrapping_mul(P[2])).rotate_left(17).wrapping_mul(P[3])
    }
    for b in &rest[rest.len() / 4 * 4..] {
        h = h.wrapping_add((*b as u32).wrapping_mul(P[4])).rotate_left(11).wrapping_mul(P[0])
    }
    h = (h ^ h >> 15).wrapping_mul(P[1]);
    h = (h ^ h >> 13).wrapping_mul(P[2]);
    h ^ h >> 16
}

pub type Mixer = (&'static str, &'static str, fn(&[u8]) -> u32);

/// Hashes that work on more than a byte at a time, all with the seed 0.
pub const MIXERS: [Mixer; 7] = [
    ("murmur3", "MurmurHash3, 32 bits, seed 0", murmur3),
    ("murmur2", "MurmurHash2, seed 0", murmur2),
    ("jenkins", "one-at-a-time hash of Jenkins", jenkins),
    ("xxh32", "xxHash, 32 bits, seed 0", xxh32),
    ("adler32", "Adler-32", |d| adler(1, d)),
    ("fletcher32", "Fletcher-32, sums of 16-bit words", |d| fletcher(d, 2)),
    ("fletcher16", "Fletcher-16, sums of bytes", |d| fletcher(d, 1)),
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Digest {
    Md5,
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

const SHA224: [u32; 8] =
    [0xc105_9ed8, 0x367c_d507, 0x3070_dd17, 0xf70e_5939, 0xffc0_0b31, 0x6858_1511, 0x64f9_8fa7, 0xbefa_4fa4];
const SHA256: [u32; 8] =
    [0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19];
const SHA384: [u64; 8] = [
    0xcbbb_9d5d_c105_9ed8,
    0x629a_292a_367c_d507,
    0x9159_015a_3070_dd17,
    0x152f_ecd8_f70e_5939,
    0x6733_2667_ffc0_0b31,
    0x8eb4_4a87_6858_1511,
    0xdb0c_2e0d_64f9_8fa7,
    0x47b5_481d_befa_4fa4,
];
const SHA512: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];
const SHA1: [u32; 5] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476, 0xc3d2_e1f0];

impl Digest {
    pub const ALL: [Digest; 6] =
        [Digest::Md5, Digest::Sha1, Digest::Sha224, Digest::Sha256, Digest::Sha384, Digest::Sha512];

    pub fn name(self) -> (&'static str, &'static str) {
        match self {
            Digest::Md5 => ("md5", "MD5"),
            Digest::Sha1 => ("sha1", "SHA-1"),
            Digest::Sha224 => ("sha224", "SHA-224"),
            Digest::Sha256 => ("sha256", "SHA-256"),
            Digest::Sha384 => ("sha384", "SHA-384"),
            Digest::Sha512 => ("sha512", "SHA-512"),
        }
    }

    pub fn block(self) -> usize {
        match self {
            Digest::Sha384 | Digest::Sha512 => 128,
            _ => 64,
        }
    }

    pub fn state(self) -> usize {
        match self {
            Digest::Md5 => 16,
            Digest::Sha1 => 20,
            Digest::Sha224 | Digest::Sha256 => 32,
            _ => 64,
        }
    }

    /// The initial state as it lies in the memory of a little-endian processor.
    pub fn first(self) -> Vec<u8> {
        let small = |v: &[u32]| v.iter().flat_map(|x| x.to_le_bytes()).collect();
        let large = |v: &[u64]| v.iter().flat_map(|x| x.to_le_bytes()).collect();
        match self {
            Digest::Md5 => small(&SHA1[..4]),
            Digest::Sha1 => small(&SHA1),
            Digest::Sha224 => small(&SHA224),
            Digest::Sha256 => small(&SHA256),
            Digest::Sha384 => large(&SHA384),
            Digest::Sha512 => large(&SHA512),
        }
    }

    /// Adds one block to a state in native byte order.
    pub fn compress(self, state: &mut [u8], block: &[u8]) {
        let mut w = words(state);
        match self {
            Digest::Md5 => md5::block_api::compress(w.as_mut_slice().try_into().unwrap(), &[block.try_into().unwrap()]),
            Digest::Sha1 => {
                sha1::block_api::compress(w.as_mut_slice().try_into().unwrap(), &[block.try_into().unwrap()])
            }
            Digest::Sha224 | Digest::Sha256 => {
                compress256(w.as_mut_slice().try_into().unwrap(), &[block.try_into().unwrap()])
            }
            _ => {
                let mut l: [u64; 8] =
                    std::array::from_fn(|i| u64::from_le_bytes(state[8 * i..][..8].try_into().unwrap()));
                compress512(&mut l, &[block.try_into().unwrap()]);
                state.iter_mut().zip(l.iter().flat_map(|x| x.to_le_bytes())).for_each(|(s, b)| *s = b);
                return;
            }
        }
        state.iter_mut().zip(w.iter().flat_map(|x| x.to_le_bytes())).for_each(|(s, b)| *s = b)
    }

    pub fn of(self, d: &[u8]) -> Vec<u8> {
        let (n, wide) = (self.block(), self.block() == 128);
        let mut t = d.to_vec();
        t.push(0x80);
        t.resize((t.len() + n / 8).next_multiple_of(n) - 8, 0);
        let bits = 8 * d.len() as u64;
        t.extend(if self == Digest::Md5 { bits.to_le_bytes() } else { bits.to_be_bytes() });
        let mut s = self.first();
        t.chunks(n).for_each(|b| self.compress(&mut s, b));
        if self != Digest::Md5 {
            s.chunks_mut(if wide { 8 } else { 4 }).for_each(|w| w.reverse())
        }
        s.truncate(match self {
            Digest::Sha224 => 28,
            Digest::Sha384 => 48,
            _ => 64,
        });
        s
    }

    pub fn keyed(self, key: &[u8], d: &[u8]) -> Vec<u8> {
        let mut k = if key.len() > self.block() { self.of(key) } else { key.to_vec() };
        k.resize(self.block(), 0);
        let with = |x: u8, d: &[u8]| self.of(&k.iter().map(|b| b ^ x).chain(d.iter().copied()).collect::<Vec<_>>());
        with(0x5c, &with(0x36, d))
    }
}

pub const TURNS: [u32; 4] = [16, 12, 8, 7];

fn quarter(x: &mut [u32; 16], [a, b, c, d]: [usize; 4], r: [u32; 4]) {
    for (i, n) in r.into_iter().enumerate() {
        let (p, q, s) = if i % 2 == 0 { (a, b, d) } else { (c, d, b) };
        x[p] = x[p].wrapping_add(x[q]);
        x[s] = (x[s] ^ x[p]).rotate_left(n)
    }
}

pub fn chacha(s: &[u32; 16], rounds: u32, r: [u32; 4], add: bool) -> [u32; 16] {
    let mut x = *s;
    for _ in 0..rounds / 2 {
        for i in 0..4 {
            quarter(&mut x, [i, i + 4, i + 8, i + 12], r)
        }
        for i in 0..4 {
            quarter(&mut x, [i, (i + 1) % 4 + 4, (i + 2) % 4 + 8, (i + 3) % 4 + 12], r)
        }
    }
    if add {
        x.iter_mut().zip(s).for_each(|(x, s)| *x = x.wrapping_add(*s))
    }
    x
}

pub fn salsa(s: &[u32; 16], rounds: u32) -> [u32; 16] {
    let mut x = *s;
    let mut quarter = |a: usize, b: usize, c: usize, d: usize| {
        for (t, p, q, r) in [(b, a, d, 7), (c, b, a, 9), (d, c, b, 13), (a, d, c, 18)] {
            x[t] ^= x[p].wrapping_add(x[q]).rotate_left(r)
        }
    };
    for _ in 0..rounds / 2 {
        for i in 0..4 {
            quarter(5 * i, (5 * i + 4) % 16, (5 * i + 8) % 16, (5 * i + 12) % 16)
        }
        for i in 0..4 {
            let row = |k: usize| 4 * i + (i + k) % 4;
            quarter(row(0), row(1), row(2), row(3))
        }
    }
    x.iter_mut().zip(s).for_each(|(x, s)| *x = x.wrapping_add(*s));
    x
}

pub fn state(d: &[u8]) -> Option<[u32; 16]> {
    words(d.get(..64)?).try_into().ok()
}

pub fn plain(x: &[u32]) -> Vec<u8> {
    x.iter().flat_map(|x| x.to_le_bytes()).collect()
}

const SIGMA: &[u8; 16] = b"expand 32-byte k";

fn chacha_state(key: &[u8], tail: &[u8]) -> [u32; 16] {
    let d: Vec<u8> = SIGMA.iter().chain(&key[..32]).chain(tail).copied().collect();
    words(&d).try_into().unwrap()
}

pub fn rc4_table(key: &[u8]) -> [u8; 256] {
    let mut s: [u8; 256] = std::array::from_fn(|i| i as u8);
    let mut j = 0u8;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize)
    }
    s
}

pub fn rc4_stream(s: &mut [u8; 256], n: usize) -> Vec<u8> {
    let mut j = 0u8;
    (1..=n)
        .map(|i| {
            let i = i % 256;
            j = j.wrapping_add(s[i]);
            s.swap(i, j as usize);
            s[s[i].wrapping_add(s[j as usize]) as usize]
        })
        .collect()
}

fn double(x: u8) -> u8 {
    x << 1 ^ (x >> 7) * 0x1b
}

fn times(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0;
    while b != 0 {
        if b & 1 != 0 {
            r ^= a
        }
        a = double(a);
        b >>= 1
    }
    r
}

pub fn sbox() -> &'static [u8; 256] {
    static S: std::sync::OnceLock<[u8; 256]> = std::sync::OnceLock::new();
    S.get_or_init(|| {
        let mut s = [0x63; 256];
        let (mut p, mut q) = (1u8, 1u8);
        loop {
            p ^= double(p);
            q ^= q << 1;
            q ^= q << 2;
            q ^= q << 4;
            q ^= (q >> 7) * 9;
            s[p as usize] = (0..5).fold(0x63, |v, i| v ^ q.rotate_left(i));
            if p == 1 {
                return s;
            }
        }
    })
}

/// The round keys of AES, 16 bytes for each round and one more.
pub fn aes_keys(key: &[u8]) -> Vec<u8> {
    let (s, nk) = (sbox(), key.len() / 4);
    let mut w: Vec<[u8; 4]> = key.chunks(4).map(|c| c.try_into().unwrap()).collect();
    let mut round = 1;
    for i in nk..4 * (nk + 7) {
        let mut t = w[i - 1];
        if i % nk == 0 {
            t = [s[t[1] as usize] ^ round, s[t[2] as usize], s[t[3] as usize], s[t[0] as usize]];
            round = double(round)
        } else if nk > 6 && i % nk == 4 {
            t = t.map(|b| s[b as usize])
        }
        w.push(std::array::from_fn(|k| w[i - nk][k] ^ t[k]))
    }
    w.concat()
}

fn aes_mix(s: &mut [u8; 16], by: [u8; 4]) {
    for c in s.chunks_mut(4) {
        let q: [u8; 4] = c.try_into().unwrap();
        for (j, x) in c.iter_mut().enumerate() {
            *x = (0..4).fold(0, |v, k| v ^ times(q[(j + k) % 4], by[k]))
        }
    }
}

pub fn aes(keys: &[u8], block: &[u8], encrypt: bool) -> [u8; 16] {
    let table = sbox();
    let last = keys.len() / 16 - 1;
    let mix = |s: &mut [u8; 16], r: usize| s.iter_mut().zip(&keys[16 * r..]).for_each(|(s, k)| *s ^= k);
    let mut s: [u8; 16] = block[..16].try_into().unwrap();
    if encrypt {
        mix(&mut s, 0);
        for r in 1..=last {
            s = std::array::from_fn(|i| table[s[(i + 4 * (i % 4)) % 16] as usize]);
            if r < last {
                aes_mix(&mut s, [2, 3, 1, 1])
            }
            mix(&mut s, r)
        }
        return s;
    }
    let mut back = [0u8; 256];
    table.iter().enumerate().for_each(|(i, x)| back[*x as usize] = i as u8);
    mix(&mut s, last);
    for r in (0..last).rev() {
        s = std::array::from_fn(|i| back[s[(i + 16 - 4 * (i % 4)) % 16] as usize]);
        mix(&mut s, r);
        if r > 0 {
            aes_mix(&mut s, [14, 11, 13, 9])
        }
    }
    s
}

/// TEA and XTEA with 32 cycles, on two words.
pub fn tea(v: &[u8], key: &[u8], extended: bool) -> Vec<u8> {
    const DELTA: u32 = 0x9e37_79b9;
    let (k, v) = (words(key), words(v));
    let (mut a, mut b, mut sum) = (v[0], v[1], 0u32);
    for _ in 0..32 {
        if extended {
            a = a.wrapping_add((b << 4 ^ b >> 5).wrapping_add(b) ^ sum.wrapping_add(k[sum as usize & 3]));
            sum = sum.wrapping_add(DELTA);
            b = b.wrapping_add((a << 4 ^ a >> 5).wrapping_add(a) ^ sum.wrapping_add(k[(sum >> 11) as usize & 3]))
        } else {
            sum = sum.wrapping_add(DELTA);
            let half =
                |x: u32, p: u32, q: u32| (x << 4).wrapping_add(p) ^ x.wrapping_add(sum) ^ (x >> 5).wrapping_add(q);
            a = a.wrapping_add(half(b, k[0], k[1]));
            b = b.wrapping_add(half(a, k[2], k[3]))
        }
    }
    plain(&[a, b])
}

pub struct Cipher {
    pub name: String,
    pub what: String,
    /// The first bytes of the output for the given input.
    pub out: Vec<u8>,
}

/// What the known ciphers make of the data with this key and nonce. `counters` are the values a
/// function without a parameter for it may start with.
pub fn ciphers(key: &[u8], short: usize, nonce: &[u8], data: &[u8], counters: &[u32]) -> Vec<Cipher> {
    let mut v = vec![];
    let xor = |s: Vec<u8>| -> Vec<u8> { s.iter().zip(data).map(|(a, b)| a ^ b).collect() };
    let mut add = |name: String, what: String, out: Vec<u8>| v.push(Cipher { name, what, out });
    let mut starts: Vec<(Vec<u8>, String)> = vec![];
    for c in counters {
        starts.push(([&c.to_le_bytes()[..], &nonce[..12]].concat(), format!("12-byte nonce, counter {c}")));
        starts.push(([&(*c as u64).to_le_bytes()[..], &nonce[..8]].concat(), format!("8-byte nonce, counter {c}")))
    }
    starts.push((nonce[..16].to_vec(), "counter and nonce as one block of 16 bytes".into()));
    for (tail, how) in starts {
        for rounds in [20, 12, 8] {
            let s = chacha_state(key, &tail);
            add(
                format!("chacha{rounds}"),
                format!("ChaCha{rounds}, 32-byte key, {how}"),
                xor(plain(&chacha(&s, rounds, TURNS, true))),
            )
        }
        if how.starts_with('8') {
            let (k, g) = (words(key), words(SIGMA));
            let t = words(&tail);
            let s = [g[0], k[0], k[1], k[2], k[3], g[1], t[2], t[3], t[0], t[1], g[2], k[4], k[5], k[6], k[7], g[3]];
            add("salsa20".into(), format!("Salsa20, 32-byte key, {how}"), xor(plain(&salsa(&s, 20))))
        }
    }
    let s = chacha(&chacha_state(key, &nonce[..16]), 20, TURNS, false);
    let inner = plain(&[&s[..4], &s[12..]].concat());
    for c in counters {
        let tail = [&c.to_le_bytes()[..], &[0; 4], &nonce[16..24]].concat();
        let out = xor(plain(&chacha(&chacha_state(&inner, &tail), 20, TURNS, true)));
        add("xchacha20".into(), format!("XChaCha20, 32-byte key, 24-byte nonce, counter {c}"), out)
    }
    for n in [short, 16, 32] {
        add("rc4".into(), "RC4".into(), xor(rc4_stream(&mut rc4_table(&key[..n]), 64)))
    }
    let block = &data[..16];
    let mixed: Vec<u8> = block.iter().zip(nonce).map(|(a, b)| a ^ b).collect();
    for bits in [128, 192, 256] {
        let k = aes_keys(&key[..bits / 8]);
        let name = format!("aes{bits}");
        let after = |b: [u8; 16], n: &[u8]| -> Vec<u8> { b.iter().zip(n).map(|(a, b)| a ^ b).collect() };
        add(
            format!("{name}_ecb_encrypt"),
            format!("AES-{bits} encryption without chaining (ECB)"),
            aes(&k, block, true).to_vec(),
        );
        add(
            format!("{name}_ecb_decrypt"),
            format!("AES-{bits} decryption without chaining (ECB)"),
            aes(&k, block, false).to_vec(),
        );
        add(
            format!("{name}_cbc_encrypt"),
            format!("AES-{bits} encryption in CBC mode"),
            aes(&k, &mixed, true).to_vec(),
        );
        add(
            format!("{name}_cbc_decrypt"),
            format!("AES-{bits} decryption in CBC mode"),
            after(aes(&k, block, false), nonce),
        );
        add(format!("{name}_ctr"), format!("AES-{bits} in counter mode"), after(aes(&k, nonce, true), block))
    }
    for (x, name, what) in [(false, "tea_encrypt", "TEA"), (true, "xtea_encrypt", "XTEA")] {
        add(name.into(), format!("{what} encryption of 8 bytes with 32 cycles"), tea(&data[..8], &key[..16], x))
    }
    v
}

/// The beginning of tables that programs make at run time, with a name and a description.
pub fn tables() -> Vec<(&'static str, &'static str, Vec<u8>)> {
    let crc = |step: Step| -> Vec<u8> {
        let s = Sum { step, bits: 32, start: Some(0), end: 0, lower: false, upper: false };
        (0..32u8).flat_map(|b| (s.of(&[b]) as u32).to_le_bytes()).collect()
    };
    vec![
        ("aes_make_sbox", "makes the S-box of AES", sbox().to_vec()),
        ("crc32_make_table", "makes the table of CRC-32", crc(Step::Reflected(0xedb8_8320))),
        ("crc32c_make_table", "makes the table of CRC-32C", crc(Step::Reflected(0x82f6_3b78))),
        ("crc32_forward_make_table", "makes the table of CRC-32, highest bit first", crc(Step::Forward(0x04c1_1db7))),
    ]
}

pub fn base64(d: &[u8], alphabet: &[u8], fill: bool) -> Vec<u8> {
    let mut v = vec![];
    for c in d.chunks(3) {
        let n = (0..3).fold(0u32, |n, i| n << 8 | c.get(i).copied().unwrap_or(0) as u32);
        for i in 0..4 {
            match i <= c.len() {
                true => v.push(alphabet[(n >> (18 - 6 * i) & 63) as usize]),
                false if fill => v.push(b'='),
                false => {}
            }
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(d: &[u8]) -> String {
        d.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn digests() {
        assert_eq!(hex(&Digest::Md5.of(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(hex(&Digest::Sha1.of(b"abc")), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert!(hex(&Digest::Sha224.of(b"abc")).starts_with("23097d223405d822"));
        assert!(hex(&Digest::Sha256.of(b"abc")).starts_with("ba7816bf8f01cfea"));
        assert!(hex(&Digest::Sha384.of(b"abc")).starts_with("cb00753f45a35e8b"));
        assert!(hex(&Digest::Sha512.of(b"abc")).starts_with("ddaf35a193617aba"));
        assert!(hex(&Digest::Sha256.of(&[b'a'; 119])).starts_with("31eba51c313a5c08"));
        assert_eq!(
            hex(&Digest::Md5.keyed(b"Jefe", b"what do ya want for nothing?")),
            "750c783e6ab0b503eaa86e310a5db738"
        );
    }

    #[test]
    fn block_ciphers() {
        let key: Vec<u8> = (0..32).collect();
        let text: Vec<u8> = (0..16).map(|i| i * 0x11).collect();
        for (n, want) in [
            (16, "69c4e0d86a7b0430d8cdb78070b4c55a"),
            (24, "dda97ca4864cdfe06eaf70a0ec0d7191"),
            (32, "8ea2b7ca516745bfeafc49904b496089"),
        ] {
            let k = aes_keys(&key[..n]);
            let c = aes(&k, &text, true);
            assert_eq!(hex(&c), want);
            assert_eq!(aes(&k, &c, false)[..], text)
        }
        assert_eq!(hex(&tea(&[0; 8], &[0; 16], false)), "0a3aea4140a9ba94");
        assert_eq!(plain(&words(&tea(&[0; 8], &[0; 16], true))), [0xd8, 0xd4, 0xe9, 0xde, 0xd9, 0x1e, 0x13, 0xf7]);
    }

    #[test]
    fn streams() {
        let key: Vec<u8> = (0..32).collect();
        let nonce = [0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0];
        let s = chacha_state(&key, &[&[1, 0, 0, 0][..], &nonce[..]].concat());
        assert!(hex(&plain(&chacha(&s, 20, TURNS, true))).starts_with("10f1e7e4d13b5915500fdd1fa32071c4"));
        assert_eq!(hex(&rc4_stream(&mut rc4_table(b"Key"), 10)), "eb9f7781b734ca72a719");
        let s: [u32; 16] = std::array::from_fn(|i| i as u32);
        assert_ne!(salsa(&s, 20), s);
        assert_eq!(salsa(&[0; 16], 20), [0; 16]);
    }

    #[test]
    fn checksums_are_solved() {
        let sums = [
            (Step::Reflected(0xedb8_8320), 32, u32::MAX as u64, u32::MAX as u64, "crc32", true),
            (Step::Reflected(0x82f6_3b78), 32, 0, 0, "crc32c", true),
            (Step::Reflected(0xedb8_8321), 32, 0, 0, "like_crc32", false),
            (Step::Forward(0x04c1_1db7), 32, u32::MAX as u64, 0, "crc32_forward", true),
            (Step::Forward(0x1021), 16, 0xffff, 0, "crc16_ccitt", true),
            (Step::Reflected(0xa001), 16, 0, 0, "crc16", true),
            (Step::Reflected(0xedb8_8320), 32, 0x1234_5678, 0, "like_crc32", false),
            (Step::XorMul(0x0100_0193), 32, 0x811c_9dc5, 0, "fnv1a", true),
            (Step::XorMul(0x0100_0193), 32, 0x811c_9dc4, 0, "like_fnv1a", false),
            (Step::XorMul(0x100_0000_01b3), 64, 0xcbf2_9ce4_8422_2325, 0, "fnv1a_64", true),
            (Step::MulXor(0x0100_0193), 32, 0x811c_9dc5, 0, "fnv1", true),
            (Step::MulAdd(33), 32, 5381, 0, "djb2", true),
            (Step::MulAdd(31), 32, 0, 0, "hash_31", true),
            (Step::MulAdd(65599), 32, 0, 0, "sdbm", true),
            (Step::TurnAdd(13), 32, 0, 0, "ror13_add", true),
            (Step::TurnXor(25), 32, 7, 0, "rol7_xor", true),
            (Step::MulAdd(1), 32, 0, 0, "byte_sum", true),
        ];
        for (step, bits, start, end, name, usual) in sums {
            for lower in [false, true] {
                if lower && matches!(step, Step::Reflected(_) | Step::Forward(_)) {
                    continue;
                }
                let s = Sum { step, bits, start: Some(start), end, lower, upper: false };
                let got = Sum::solve(&mut |d| Some(s.of(d)), lower).unwrap_or_else(|| panic!("{name}")).told();
                assert_eq!((&got.0[..], got.2), (name, usual), "{}", got.1);
                assert_eq!(got.1.contains("lower case"), lower, "{}", got.1)
            }
        }
        assert!(Sum::solve(&mut |d| Some(d.len() as u64), false).is_none());
        assert!(Sum::solve(&mut |d| Some(murmur3(d) as u64), false).is_none());
    }

    #[test]
    fn mixers() {
        assert_eq!(murmur3(b"hello"), 0x248b_fa47);
        assert_eq!(jenkins(b"a"), 0xca2e_9442);
        assert_eq!(xxh32(b"abc"), 0x32d1_53ff);
        assert_eq!(adler(1, b"Wikipedia"), 0x11e6_0398);
        assert_eq!((fletcher(b"abcde", 1), fletcher(b"abcde", 2)), (0xc8f0, 0xf04f_c729));
        assert_eq!(base64(b"any carnal pleas", crate::look::B64, true), b"YW55IGNhcm5hbCBwbGVhcw==");
    }
}
