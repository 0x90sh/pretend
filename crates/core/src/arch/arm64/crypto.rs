//! Hashes and ciphers on whole vector registers, and the QARMA cipher used for pointer
//! authentication.

use super::lanes::{at, get, put, set, B};
use crate::cpu::Cpu;
use crate::ir::Op;

fn words(v: B) -> [u32; 4] {
    std::array::from_fn(|i| at::<4>(&v, i) as u32)
}

fn longs(v: B) -> [u64; 2] {
    std::array::from_fn(|i| at::<8>(&v, i))
}

fn put_words(c: &mut Cpu, o: &Op, w: [u32; 4]) -> bool {
    let mut r = [0; 16];
    w.into_iter().enumerate().for_each(|(i, v)| set::<4>(&mut r, i, v as u64));
    put(c, o, r);
    false
}

fn put_longs(c: &mut Cpu, o: &Op, w: [u64; 2]) -> bool {
    let mut r = [0; 16];
    w.into_iter().enumerate().for_each(|(i, v)| set::<8>(&mut r, i, v));
    put(c, o, r);
    false
}

fn three(c: &Cpu, o: &Op) -> [[u32; 4]; 3] {
    [o.d, o.a, o.b].map(|r| words(get(c, r)))
}

fn three_long(c: &Cpu, o: &Op) -> [[u64; 2]; 3] {
    [o.d, o.a, o.b].map(|r| longs(get(c, r)))
}

fn pick(by: u32, yes: u32, no: u32) -> u32 {
    by & yes | !by & no
}

fn most(a: u32, b: u32, c: u32) -> u32 {
    a & b | a & c | b & c
}

pub unsafe fn sha1_hash(c: &mut Cpu, o: &Op) -> bool {
    let [mut x, y, w] = three(c, o);
    let mut y = y[0];
    for w in w {
        let [a, b, c, d] = x;
        let t = match o.imm {
            0 => pick(b, c, d),
            1 => b ^ c ^ d,
            _ => most(b, c, d),
        };
        let new = y.wrapping_add(a.rotate_left(5)).wrapping_add(t).wrapping_add(w);
        y = d;
        x = [new, a, b.rotate_left(30), c]
    }
    put_words(c, o, x)
}

pub unsafe fn sha1_h(c: &mut Cpu, o: &Op) -> bool {
    let v = words(get(c, o.a))[0].rotate_left(30);
    put_words(c, o, [v, 0, 0, 0])
}

pub unsafe fn sha1_su0(c: &mut Cpu, o: &Op) -> bool {
    let [d, n, m] = three_long(c, o);
    put_longs(c, o, [d[1] ^ d[0] ^ m[0], n[0] ^ d[1] ^ m[1]])
}

pub unsafe fn sha1_su1(c: &mut Cpu, o: &Op) -> bool {
    let (d, n) = (words(get(c, o.d)), words(get(c, o.a)));
    let t = [d[0] ^ n[1], d[1] ^ n[2], d[2] ^ n[3], d[3]];
    let mut r = t.map(|v| v.rotate_left(1));
    r[3] ^= t[0].rotate_left(2);
    put_words(c, o, r)
}

pub unsafe fn sha256_hash(c: &mut Cpu, o: &Op) -> bool {
    let [d, n, w] = three(c, o);
    let first = o.imm == 4;
    let (mut x, mut y) = if first { (d, n) } else { (n, d) };
    for w in w {
        let s1 = y[0].rotate_right(6) ^ y[0].rotate_right(11) ^ y[0].rotate_right(25);
        let s0 = x[0].rotate_right(2) ^ x[0].rotate_right(13) ^ x[0].rotate_right(22);
        let t = y[3].wrapping_add(s1).wrapping_add(pick(y[0], y[1], y[2])).wrapping_add(w);
        let (e, a) = (x[3].wrapping_add(t), t.wrapping_add(s0).wrapping_add(most(x[0], x[1], x[2])));
        x = [a, x[0], x[1], x[2]];
        y = [e, y[0], y[1], y[2]]
    }
    put_words(c, o, if first { x } else { y })
}

pub unsafe fn sha256_su0(c: &mut Cpu, o: &Op) -> bool {
    let (d, n) = (words(get(c, o.d)), words(get(c, o.a)));
    let t = [d[1], d[2], d[3], n[0]];
    put_words(
        c,
        o,
        std::array::from_fn(|i| d[i].wrapping_add(t[i].rotate_right(7) ^ t[i].rotate_right(18) ^ t[i] >> 3)),
    )
}

pub unsafe fn sha256_su1(c: &mut Cpu, o: &Op) -> bool {
    let [d, n, m] = three(c, o);
    let t = [n[1], n[2], n[3], m[0]];
    let mut r = [0u32; 4];
    for i in 0..4 {
        let v = if i < 2 { m[2 + i] } else { r[i - 2] };
        r[i] = d[i].wrapping_add(t[i]).wrapping_add(v.rotate_right(17) ^ v.rotate_right(19) ^ v >> 10)
    }
    put_words(c, o, r)
}

pub unsafe fn sha512_h(c: &mut Cpu, o: &Op) -> bool {
    let [w, x, y] = three_long(c, o);
    let sum = |v: u64| v.rotate_right(14) ^ v.rotate_right(18) ^ v.rotate_right(41);
    let high = (y[1] & x[0] ^ !y[1] & x[1]).wrapping_add(sum(y[1])).wrapping_add(w[1]);
    let t = high.wrapping_add(y[0]);
    let low = (t & y[1] ^ !t & x[0]).wrapping_add(sum(t)).wrapping_add(w[0]);
    put_longs(c, o, [low, high])
}

pub unsafe fn sha512_h2(c: &mut Cpu, o: &Op) -> bool {
    let [w, x, y] = three_long(c, o);
    let sum = |v: u64| v.rotate_right(28) ^ v.rotate_right(34) ^ v.rotate_right(39);
    let most = |a: u64, b: u64, c: u64| a & b ^ a & c ^ b & c;
    let high = most(x[0], y[1], y[0]).wrapping_add(sum(y[0])).wrapping_add(w[1]);
    let low = most(high, y[0], y[1]).wrapping_add(sum(high)).wrapping_add(w[0]);
    put_longs(c, o, [low, high])
}

pub unsafe fn sha512_su0(c: &mut Cpu, o: &Op) -> bool {
    let (w, x) = (longs(get(c, o.d)), longs(get(c, o.a)));
    let sum = |v: u64| v.rotate_right(1) ^ v.rotate_right(8) ^ v >> 7;
    put_longs(c, o, [w[0].wrapping_add(sum(w[1])), w[1].wrapping_add(sum(x[0]))])
}

pub unsafe fn sha512_su1(c: &mut Cpu, o: &Op) -> bool {
    let [w, x, y] = three_long(c, o);
    let sum = |v: u64| v.rotate_right(19) ^ v.rotate_right(61) ^ v >> 6;
    put_longs(c, o, std::array::from_fn(|i| w[i].wrapping_add(sum(x[i])).wrapping_add(y[i])))
}

pub unsafe fn rol64(c: &mut Cpu, o: &Op) -> bool {
    let v = longs(get(c, o.a)).map(|v| v.rotate_left(o.imm as u32));
    put_longs(c, o, v)
}

pub unsafe fn sm3_ss1(c: &mut Cpu, o: &Op) -> bool {
    let [n, m, a] = [o.a, o.b, o.c].map(|r| words(get(c, r))[3]);
    put_words(c, o, [0, 0, 0, n.rotate_left(12).wrapping_add(m).wrapping_add(a).rotate_left(7)])
}

pub unsafe fn sm3_tt(c: &mut Cpu, o: &Op) -> bool {
    let [d, n, m] = three(c, o);
    let (second, late, w) = (o.imm & 2 != 0, o.imm & 1 != 0, m[o.imm as usize >> 2]);
    let t = match (second, late) {
        (_, false) => d[1] ^ d[3] ^ d[2],
        (false, _) => most(d[3], d[1], d[2]),
        _ => pick(d[3], d[2], d[1]),
    };
    let t = t.wrapping_add(d[0]).wrapping_add(w);
    if second {
        let t = t.wrapping_add(n[3]);
        put_words(c, o, [d[1], d[2].rotate_left(19), d[3], t ^ t.rotate_left(9) ^ t.rotate_left(17)])
    } else {
        put_words(c, o, [d[1], d[2].rotate_left(9), d[3], t.wrapping_add(n[3] ^ d[3].rotate_left(12))])
    }
}

fn mix(v: u32) -> u32 {
    v ^ v.rotate_left(15) ^ v.rotate_left(23)
}

pub unsafe fn sm3_partw1(c: &mut Cpu, o: &Op) -> bool {
    let [d, n, m] = three(c, o);
    let mut r = [0u32; 4];
    for i in 0..4 {
        let w: u32 = if i < 3 { m[i + 1] } else { r[0] };
        r[i] = mix(d[i] ^ n[i] ^ w.rotate_left(15))
    }
    put_words(c, o, r)
}

pub unsafe fn sm3_partw2(c: &mut Cpu, o: &Op) -> bool {
    let [d, n, m] = three(c, o);
    let t: [u32; 4] = std::array::from_fn(|i| n[i] ^ m[i].rotate_left(7));
    let mut r: [u32; 4] = std::array::from_fn(|i| d[i] ^ t[i]);
    r[3] ^= mix(t[0].rotate_left(15));
    put_words(c, o, r)
}

/// The SM4 S-box: inversion in GF(2^8) modulo x^8+x^7+x^6+x^5+x^4+x^2+1 between two identical affine
/// transforms.
static SM4: [u8; 256] = {
    const fn mixed(v: u8) -> u8 {
        v ^ v.rotate_left(1) ^ v.rotate_left(3) ^ v.rotate_left(6) ^ v.rotate_left(7) ^ 0xd3
    }

    const fn times(mut a: u32, mut b: u32) -> u32 {
        let mut r = 0;
        while b != 0 {
            if b & 1 != 0 {
                r ^= a
            }
            a <<= 1;
            if a & 0x100 != 0 {
                a ^= 0x1f5
            }
            b >>= 1
        }
        r
    }
    let mut t = [0; 256];
    let mut i = 0;
    while i < 256 {
        let v = mixed(i as u8) as u32;
        // the inverse of v is v^254, and 0 maps to 0
        let (mut r, mut power, mut k) = (1, v, 0);
        while k < 7 {
            power = times(power, power);
            r = times(r, power);
            k += 1
        }
        t[i] = mixed(r as u8);
        i += 1
    }
    t
};

fn sm4(mut x: [u32; 4], keys: [u32; 4], last: impl Fn(u32) -> u32) -> [u32; 4] {
    for k in keys {
        let v = u32::from_le_bytes((x[1] ^ x[2] ^ x[3] ^ k).to_le_bytes().map(|b| SM4[b as usize]));
        x = [x[1], x[2], x[3], x[0] ^ last(v)]
    }
    x
}

pub unsafe fn sm4e(c: &mut Cpu, o: &Op) -> bool {
    let r = sm4(words(get(c, o.d)), words(get(c, o.a)), |v| {
        v ^ v.rotate_left(2) ^ v.rotate_left(10) ^ v.rotate_left(18) ^ v.rotate_left(24)
    });
    put_words(c, o, r)
}

pub unsafe fn sm4ekey(c: &mut Cpu, o: &Op) -> bool {
    let r = sm4(words(get(c, o.a)), words(get(c, o.b)), |v| v ^ v.rotate_left(13) ^ v.rotate_left(23));
    put_words(c, o, r)
}

type Cells = [u8; 16];
fn cells(v: u64) -> Cells {
    std::array::from_fn(|i| (v >> (60 - 4 * i)) as u8 & 15)
}

fn number(c: Cells) -> u64 {
    c.into_iter().fold(0, |v, c| v << 4 | c as u64)
}

const SHUFFLE: [usize; 16] = [0, 11, 6, 13, 10, 1, 12, 7, 5, 14, 3, 8, 15, 4, 9, 2];
const TWEAK: [usize; 16] = [6, 5, 14, 15, 0, 1, 2, 3, 7, 12, 13, 4, 8, 9, 10, 11];
const MOVING: [usize; 7] = [0, 1, 3, 4, 8, 11, 13];
const SUB: [u8; 16] = [11, 6, 8, 15, 12, 0, 9, 14, 3, 7, 4, 5, 13, 2, 1, 10];

fn order(v: u64, by: &[usize; 16]) -> u64 {
    let c = cells(v);
    number(by.map(|i| c[i]))
}

fn back(v: u64, by: &[usize; 16]) -> u64 {
    let c = cells(v);
    let mut r = [0; 16];
    by.iter().zip(c).for_each(|(i, c)| r[*i] = c);
    number(r)
}

fn sub(v: u64) -> u64 {
    number(cells(v).map(|c| SUB[c as usize]))
}

fn sub_back(v: u64) -> u64 {
    number(cells(v).map(|c| SUB.iter().position(|s| *s == c).unwrap() as u8))
}

fn columns(v: u64) -> u64 {
    let c = cells(v);
    let turn = |v: u8, n: u32| (v << n | v >> (4 - n)) & 15;
    number(std::array::from_fn(|i| turn(c[(i + 4) % 16], 1) ^ turn(c[(i + 8) % 16], 2) ^ turn(c[(i + 12) % 16], 1)))
}

fn tweak(v: u64) -> u64 {
    let mut c = cells(order(v, &TWEAK));
    MOVING.iter().for_each(|i| c[*i] = c[*i] >> 1 | ((c[*i] ^ c[*i] >> 1) & 1) << 3);
    number(c)
}

fn tweak_back(v: u64) -> u64 {
    let mut c = cells(v);
    MOVING.iter().for_each(|i| c[*i] = c[*i] << 1 & 15 | (c[*i] ^ c[*i] >> 3) & 1);
    back(number(c), &TWEAK)
}

/// QARMA5 with 4-bit cells, `ComputePAC` in the manual.
pub fn qarma(data: u64, modifier: u64, (white, core): (u64, u64)) -> u64 {
    const ROUND: [u64; 5] =
        [0, 0x1319_8a2e_0370_7344, 0xa409_3822_299f_31d0, 0x082e_fa98_ec4e_6c89, 0x4528_21e6_38d0_1377];
    const TURN: u64 = 0xc0ac_29b7_c97c_50dd;
    let last = white.rotate_right(1) ^ white >> 63;
    let mut t = modifier;
    let mut v = data ^ white;
    for (i, c) in ROUND.into_iter().enumerate() {
        v ^= core ^ t ^ c;
        if i > 0 {
            v = columns(order(v, &SHUFFLE))
        }
        v = sub(v);
        t = tweak(t)
    }
    v = sub(columns(order(v ^ last ^ t, &SHUFFLE)));
    v = columns(order(v, &SHUFFLE)) ^ core;
    v = back(v, &SHUFFLE);
    v = back(columns(sub_back(v)), &SHUFFLE) ^ white ^ t;
    for (i, c) in ROUND.into_iter().enumerate().rev() {
        v = sub_back(v);
        if i > 0 {
            v = back(columns(v), &SHUFFLE)
        }
        t = tweak_back(t);
        v ^= core ^ t ^ c ^ TURN
    }
    v ^ last
}
