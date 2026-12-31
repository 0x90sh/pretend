//! AES, SHA, carry-less multiplication and GF(2^8) arithmetic, after FIPS 197, FIPS 180-4 and
//! Intel's manual.

use super::*;

/// Product modulo the AES polynomial x^8 + x^4 + x^3 + x + 1.
pub const fn gf_mul(a: u8, b: u8) -> u8 {
    let (mut a, mut b, mut r) = (a, b, 0);
    let mut i = 0;
    while i < 8 {
        r ^= a & (b & 1).wrapping_neg();
        a = a << 1 ^ (a >> 7) * 0x1b;
        b >>= 1;
        i += 1;
    }
    r
}

const fn gf_inv(x: u8) -> u8 {
    let (mut r, mut p, mut i) = (1, x, 0);
    while i < 7 {
        p = gf_mul(p, p);
        r = gf_mul(r, p);
        i += 1;
    }
    r
}

struct Tables {
    inv: [u8; 256],
    sub: [u8; 256],
    back: [u8; 256],
}

static T: Tables = {
    let mut t = Tables { inv: [0; 256], sub: [0; 256], back: [0; 256] };
    let mut i = 0;
    while i < 256 {
        let v = gf_inv(i as u8);
        let s = v ^ v.rotate_left(1) ^ v.rotate_left(2) ^ v.rotate_left(3) ^ v.rotate_left(4) ^ 0x63;
        t.inv[i] = v;
        t.sub[i] = s;
        t.back[s as usize] = i as u8;
        i += 1;
    }
    t
};

type B = [u8; 16];
#[allow(unnecessary_transmutes)]
unsafe fn bytes(c: &mut Cpu, o: &Op, f: impl Fn(B, B) -> B) -> bool {
    halves(c, o, |x, y| unsafe { transmute(f(transmute::<X, B>(x), transmute::<X, B>(y))) })
}

fn xor(a: B, b: B) -> B {
    (u128::from_ne_bytes(a) ^ u128::from_ne_bytes(b)).to_ne_bytes()
}

fn rows(x: B, back: bool) -> B {
    std::array::from_fn(|i| {
        let from = if back { i + 16 - i % 4 * 4 } else { i + i % 4 * 4 };
        (if back { &T.back } else { &T.sub })[x[from % 16] as usize]
    })
}

fn columns(x: B, row: [u8; 4]) -> B {
    std::array::from_fn(|i| (0..4).fold(0, |s, k| s ^ gf_mul(row[(k + 4 - i % 4) % 4], x[i / 4 * 4 + k])))
}

const MIX: [u8; 4] = [2, 3, 1, 1];
const UNMIX: [u8; 4] = [14, 11, 13, 9];

pub unsafe fn aesenc(c: &mut Cpu, o: &Op) -> bool {
    bytes(c, o, |x, k| xor(columns(rows(x, false), MIX), k))
}

pub unsafe fn aesenclast(c: &mut Cpu, o: &Op) -> bool {
    bytes(c, o, |x, k| xor(rows(x, false), k))
}

pub unsafe fn aesdec(c: &mut Cpu, o: &Op) -> bool {
    bytes(c, o, |x, k| xor(columns(rows(x, true), UNMIX), k))
}

pub unsafe fn aesdeclast(c: &mut Cpu, o: &Op) -> bool {
    bytes(c, o, |x, k| xor(rows(x, true), k))
}

pub unsafe fn aesimc(c: &mut Cpu, o: &Op) -> bool {
    bytes(c, o, |x, _| columns(x, UNMIX))
}

pub unsafe fn aeskeygen(c: &mut Cpu, o: &Op) -> bool {
    let round = o.imm as u8 as u32;
    words(c, o, |x, _, _| {
        let s = |v: u32| u32::from_le_bytes(v.to_le_bytes().map(|b| T.sub[b as usize]));
        let (a, b) = (s(x[1]), s(x[3]));
        [a, a.rotate_right(8) ^ round, b, b.rotate_right(8) ^ round]
    })
}

fn clmul64(a: u64, b: u64) -> u128 {
    (0..64).fold(0, |r, i| r ^ (a as u128) << i & ((b >> i & 1) as u128).wrapping_neg())
}

pub unsafe fn clmul(c: &mut Cpu, o: &Op) -> bool {
    let (i, k) = ((o.imm & 1) as usize, (o.imm >> 4 & 1) as usize);
    halves(c, o, |x, y| unsafe { transmute(clmul64(transmute::<X, [u64; 2]>(x)[i], transmute::<X, [u64; 2]>(y)[k])) })
}

pub unsafe fn gf_affine<const INV: bool>(c: &mut Cpu, o: &Op) -> bool {
    let (x, m) = (*get(c, o.a).bytes(), *get(c, o.b).bytes());
    let mut r = V::default();
    for i in 0..o.sz as usize {
        let v = if INV { T.inv[x[i] as usize] } else { x[i] };
        let b = (0..8).fold(0, |s, k| s | ((m[i / 8 * 8 + 7 - k] & v).count_ones() as u8 & 1) << k);
        r.bytes_mut()[i] = b ^ o.imm as u8;
    }
    put(c, o, r);
    false
}

type W = [u32; 4];
unsafe fn words(c: &mut Cpu, o: &Op, f: impl Fn(W, W, W) -> W) -> bool {
    let (x, y, z) = (pair(c, o.a), pair(c, o.b), pair(c, o.c));
    let r = f(transmute(x[0]), transmute(y[0]), transmute(z[0]));
    put(c, o, transmute::<[W; 2], V>([r, [0; 4]]));
    false
}

pub unsafe fn sha1nexte(c: &mut Cpu, o: &Op) -> bool {
    words(c, o, |x, y, _| [y[0], y[1], y[2], y[3].wrapping_add(x[3].rotate_left(30))])
}

pub unsafe fn sha1msg1(c: &mut Cpu, o: &Op) -> bool {
    words(c, o, |x, y, _| [y[2] ^ x[0], y[3] ^ x[1], x[0] ^ x[2], x[1] ^ x[3]])
}

pub unsafe fn sha1msg2(c: &mut Cpu, o: &Op) -> bool {
    words(c, o, |x, y, _| {
        let first = (x[3] ^ y[2]).rotate_left(1);
        [(x[0] ^ first).rotate_left(1), (x[1] ^ y[0]).rotate_left(1), (x[2] ^ y[1]).rotate_left(1), first]
    })
}

pub unsafe fn sha1rnds4(c: &mut Cpu, o: &Op) -> bool {
    let kind = o.imm & 3;
    words(c, o, |x, y, _| {
        let [mut d, mut cc, mut b, mut a] = x;
        let mut e = 0u32;
        for w in y.iter().rev() {
            let (f, k) = match kind {
                0 => (b & cc | !b & d, 0x5a82_7999),
                1 => (b ^ cc ^ d, 0x6ed9_eba1),
                2 => (b & cc | b & d | cc & d, 0x8f1b_bcdc),
                _ => (b ^ cc ^ d, 0xca62_c1d6u32),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*w);
            (e, d, cc, b, a) = (d, cc, b.rotate_left(30), a, t);
        }
        [d, cc, b, a]
    })
}

pub unsafe fn sha256rnds2(c: &mut Cpu, o: &Op) -> bool {
    words(c, o, |x, y, z| {
        let ([mut h, mut g, mut d, mut cc], [mut f, mut e, mut b, mut a]) = (x, y);
        for w in &z[..2] {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let t = h.wrapping_add(s1).wrapping_add(e & f ^ !e & g).wrapping_add(*w);
            let u = s0.wrapping_add(a & b ^ a & cc ^ b & cc);
            (h, g, f, e, d, cc, b, a) = (g, f, e, d.wrapping_add(t), cc, b, a, t.wrapping_add(u));
        }
        let _ = (h, g, d, cc);
        [f, e, b, a]
    })
}

pub unsafe fn sha256msg1(c: &mut Cpu, o: &Op) -> bool {
    let s = |v: u32| v.rotate_right(7) ^ v.rotate_right(18) ^ v >> 3;
    words(c, o, |x, y, _| std::array::from_fn(|i| x[i].wrapping_add(s(if i == 3 { y[0] } else { x[i + 1] }))))
}

pub unsafe fn sha256msg2(c: &mut Cpu, o: &Op) -> bool {
    let s = |v: u32| v.rotate_right(17) ^ v.rotate_right(19) ^ v >> 10;
    words(c, o, |x, y, _| {
        let (a, b) = (x[0].wrapping_add(s(y[2])), x[1].wrapping_add(s(y[3])));
        [a, b, x[2].wrapping_add(s(a)), x[3].wrapping_add(s(b))]
    })
}

#[cfg(all(test, target_arch = "x86_64", not(feature = "plain")))]
mod tests {
    use super::*;
    use crate::vec::{handler, VOp};
    use crate::{ir::K, Mem};

    #[test]
    fn own_code_is_like_the_host() {
        if !is_x86_feature_detected!("aes") || !is_x86_feature_detected!("pclmulqdq") {
            return;
        }
        let list: [(VOp, H); 6] = [
            (VOp::Aesenc, aesenc),
            (VOp::Aesenclast, aesenclast),
            (VOp::Aesdec, aesdec),
            (VOp::Aesdeclast, aesdeclast),
            (VOp::Aesimc, aesimc),
            (VOp::Clmul, clmul),
        ];
        let mut c = Cpu::new(Mem::new());
        for (v, own) in list {
            for n in 0..2000 {
                for k in 0..8 {
                    c.regs.v[k / 4].0[k % 4] = c.random()
                }
                let mut o = Op::new(K::V, 32, 3, 0, 1);
                (o.fl, o.imm) = (1, [0, 1, 16, 17][n % 4]);
                let mut run = |f: H| unsafe {
                    f(&mut c, &o);
                    c.regs.v[3]
                };
                assert_eq!(run(handler(v)), run(own), "{v:?}");
            }
        }
    }
}
