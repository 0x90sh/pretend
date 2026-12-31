//! Vector instructions of opcode 4 (AltiVec, VMX), Book I chapter 6. A register is a 128-bit number
//! with element 0 at the top, so elements in the order of the manual are taken from the top down.

use super::*;
use crate::soft::{Class, Env, Own, Pick, Round, S};
use crate::vec::VOp;

/// Bits 24 to 27 of imm select, for d, a, b and c, the lower half of the register (v0 to v31, that
/// is vs32 to vs63).
pub const LOW: u32 = 24;
pub const ALL_LOW: i64 = 15 << LOW;

#[inline]
pub unsafe fn half(c: &Cpu, r: u8, low: bool) -> u128 {
    let v = &c.regs.v.get_unchecked(r as usize).0;
    let at = if low { 0 } else { 2 };
    v[at] as u128 | (v[at + 1] as u128) << 64
}

#[inline]
pub unsafe fn put_half(c: &mut Cpu, r: u8, low: bool, x: u128) {
    let v = &mut c.regs.v.get_unchecked_mut(r as usize).0;
    let at = if low { 0 } else { 2 };
    (v[at], v[at + 1]) = (x as u64, (x >> 64) as u64)
}

macro_rules! q {
    ($c:expr, $o:expr, d) => {
        half($c, $o.d, $o.imm >> LOW & 1 != 0)
    };
    ($c:expr, $o:expr, a) => {
        half($c, $o.a, $o.imm >> (LOW + 1) & 1 != 0)
    };
    ($c:expr, $o:expr, b) => {
        half($c, $o.b, $o.imm >> (LOW + 2) & 1 != 0)
    };
    ($c:expr, $o:expr, c) => {
        half($c, $o.c, $o.imm >> (LOW + 3) & 1 != 0)
    };
}

pub(super) use q;

pub fn b16(v: u128) -> [u8; 16] {
    v.to_be_bytes()
}

pub fn h8(v: u128) -> [u16; 8] {
    std::array::from_fn(|i| (v >> (112 - 16 * i)) as u16)
}

pub fn w4(v: u128) -> [u32; 4] {
    std::array::from_fn(|i| (v >> (96 - 32 * i)) as u32)
}

pub fn d2(v: u128) -> [u64; 2] {
    [(v >> 64) as u64, v as u64]
}

pub fn of_b(v: [u8; 16]) -> u128 {
    u128::from_be_bytes(v)
}

pub fn of_h(v: [u16; 8]) -> u128 {
    v.iter().fold(0, |r, x| r << 16 | *x as u128)
}

pub fn of_w(v: [u32; 4]) -> u128 {
    v.iter().fold(0, |r, x| r << 32 | *x as u128)
}

pub fn of_d(v: [u64; 2]) -> u128 {
    (v[0] as u128) << 64 | v[1] as u128
}

fn nb(f: impl FnMut(usize) -> u8) -> u128 {
    of_b(std::array::from_fn(f))
}

fn nh(f: impl FnMut(usize) -> u16) -> u128 {
    of_h(std::array::from_fn(f))
}

fn nw(f: impl FnMut(usize) -> u32) -> u128 {
    of_w(std::array::from_fn(f))
}

fn nd(f: impl FnMut(usize) -> u64) -> u128 {
    of_d(std::array::from_fn(f))
}

macro_rules! each {
    ($t:ty, $a:expr, $b:expr, |$x:ident, $y:ident| $e:expr) => {{
        const N: usize = 16 / size_of::<$t>();
        let (a, b): ([$t; N], [$t; N]) = unsafe { (std::mem::transmute_copy(&$a), std::mem::transmute_copy(&$b)) };
        let r: [$t; N] = std::array::from_fn(|i| {
            let ($x, $y) = (a[i], b[i]);
            $e
        });
        unsafe { std::mem::transmute_copy::<[$t; N], u128>(&r) }
    }};
}

macro_rules! cut {
    ($t:ty, $v:expr, $s:expr) => {{
        let v = $v;
        let r = v.clamp(<$t>::MIN as _, <$t>::MAX as _);
        *$s |= r != v;
        r as $t
    }};
}

fn from(a: u128, b: u128, n: u32) -> u128 {
    match n {
        0 => a,
        n => a << (8 * n) | b >> (128 - 8 * n),
    }
}

fn clmul(a: u64, b: u64) -> u128 {
    (0..64).filter(|i| b >> i & 1 != 0).fold(0, |r, i| r ^ (a as u128) << i)
}

fn wide_mul(a: u64, b: u64) -> u128 {
    a as u128 * b as u128
}

fn mask(n: u32, mb: u32, me: u32) -> u64 {
    let all = !0u64 >> (64 - n);
    let (x, y) = (all >> mb, all << (n - 1 - me) & all);
    if mb <= me {
        x & y
    } else {
        x | y
    }
}

const fn gf(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0;
    while b != 0 {
        if b & 1 != 0 {
            r ^= a
        }
        a = a << 1 ^ if a & 0x80 != 0 { 0x1b } else { 0 };
        b >>= 1
    }
    r
}

/// The AES S-box, the inverse in GF(2^8) followed by an affine transform (FIPS 197, 5.1.1). [0] is
/// forward, [1] inverse.
static SBOX: [[u8; 256]; 2] = {
    let mut t = [[0; 256]; 2];
    // the powers of 3 and of its inverse 0xf6 enumerate all pairs of inverses
    let (mut p, mut q) = (1u8, 1u8);
    t[0][0] = 0x63;
    t[1][0x63] = 0;
    let mut i = 0;
    while i < 255 {
        let s = q ^ q.rotate_left(1) ^ q.rotate_left(2) ^ q.rotate_left(3) ^ q.rotate_left(4) ^ 0x63;
        t[0][p as usize] = s;
        t[1][s as usize] = p;
        p = gf(p, 3);
        q = gf(q, 0xf6);
        i += 1
    }
    t
};

fn columns(v: [u8; 16], row: [u8; 4]) -> [u8; 16] {
    std::array::from_fn(|i| (0..4).fold(0, |r, k| r ^ gf(v[i & 12 | (i + k) & 3], row[k])))
}

fn aes(xo: u32, a: u128, b: u128) -> u128 {
    let x = b16(a);
    match xo {
        1288 | 1289 => {
            let r = std::array::from_fn(|i| SBOX[0][x[(i + 4 * (i & 3)) & 15] as usize]);
            of_b(if xo == 1288 { columns(r, [2, 3, 1, 1]) } else { r }) ^ b
        }
        1352 | 1353 => {
            let r = of_b(std::array::from_fn(|i| SBOX[1][x[(i + 16 - 4 * (i & 3)) & 15] as usize])) ^ b;
            if xo == 1352 {
                of_b(columns(b16(r), [14, 11, 13, 9]))
            } else {
                r
            }
        }
        _ => of_b(x.map(|x| SBOX[0][x as usize])),
    }
}

fn sigma(wide: bool, a: u128, how: u32) -> u128 {
    let big = how & 16 != 0;
    if wide {
        let f = |v: u64, two: bool| match (big, two) {
            (false, false) => v.rotate_right(1) ^ v.rotate_right(8) ^ v >> 7,
            (false, true) => v.rotate_right(19) ^ v.rotate_right(61) ^ v >> 6,
            (true, false) => v.rotate_right(28) ^ v.rotate_right(34) ^ v.rotate_right(39),
            _ => v.rotate_right(14) ^ v.rotate_right(18) ^ v.rotate_right(41),
        };
        let x = d2(a);
        return nd(|i| f(x[i], how >> (3 - 2 * i) & 1 != 0));
    }
    let f = |v: u32, two: bool| match (big, two) {
        (false, false) => v.rotate_right(7) ^ v.rotate_right(18) ^ v >> 3,
        (false, true) => v.rotate_right(17) ^ v.rotate_right(19) ^ v >> 10,
        (true, false) => v.rotate_right(2) ^ v.rotate_right(13) ^ v.rotate_right(22),
        _ => v.rotate_right(6) ^ v.rotate_right(11) ^ v.rotate_right(25),
    };
    let x = w4(a);
    nw(|i| f(x[i], how >> (3 - i) & 1 != 0))
}

/// Two-operand instructions, `None` for an unknown one. `d` is the old value of the target, `n` the
/// VRA field as a number, and `sat` is set if a result was saturated.
#[allow(clippy::cognitive_complexity)]
pub fn two(xo: u32, a: u128, b: u128, d: u128, n: u32, sat: &mut bool) -> Option<u128> {
    let s = sat;
    macro_rules! mul {
        ($get:ident, $t:ty, $w:ty, $new:ident, $odd:expr) => {{
            let (x, y) = ($get(a), $get(b));
            $new(|i| ((x[2 * i + $odd] as $t as $w).wrapping_mul(y[2 * i + $odd] as $t as $w)) as _)
        }};
    }

    macro_rules! pack {
        ($get:ident, $new:ident, $half:expr, |$x:ident| $e:expr) => {{
            let (x, y) = ($get(a), $get(b));
            $new(|i| {
                let $x = if i < $half { x[i] } else { y[i - $half] };
                $e
            })
        }};
    }

    macro_rules! merge {
        ($get:ident, $new:ident, |$i:ident| $at:expr) => {{
            let (x, y) = ($get(a), $get(b));
            $new(|i| {
                let $i = i / 2;
                if i & 1 == 0 {
                    x[$at]
                } else {
                    y[$at]
                }
            })
        }};
    }
    Some(match xo {
        0 => each!(u8, a, b, |x, y| x.wrapping_add(y)),
        64 => each!(u16, a, b, |x, y| x.wrapping_add(y)),
        128 => each!(u32, a, b, |x, y| x.wrapping_add(y)),
        192 => each!(u64, a, b, |x, y| x.wrapping_add(y)),
        256 => a.wrapping_add(b),
        320 => a.overflowing_add(b).1 as u128,
        384 => each!(u32, a, b, |x, y| x.overflowing_add(y).1 as u32),
        512 => each!(u8, a, b, |x, y| cut!(u8, x as i32 + y as i32, s)),
        576 => each!(u16, a, b, |x, y| cut!(u16, x as i32 + y as i32, s)),
        640 => each!(u32, a, b, |x, y| cut!(u32, x as i64 + y as i64, s)),
        768 => each!(i8, a, b, |x, y| cut!(i8, x as i32 + y as i32, s)),
        832 => each!(i16, a, b, |x, y| cut!(i16, x as i32 + y as i32, s)),
        896 => each!(i32, a, b, |x, y| cut!(i32, x as i64 + y as i64, s)),
        1024 => each!(u8, a, b, |x, y| x.wrapping_sub(y)),
        1088 => each!(u16, a, b, |x, y| x.wrapping_sub(y)),
        1152 => each!(u32, a, b, |x, y| x.wrapping_sub(y)),
        1216 => each!(u64, a, b, |x, y| x.wrapping_sub(y)),
        1280 => a.wrapping_sub(b),
        1344 => (a >= b) as u128,
        1408 => each!(u32, a, b, |x, y| (x >= y) as u32),
        1536 => each!(u8, a, b, |x, y| cut!(u8, x as i32 - y as i32, s)),
        1600 => each!(u16, a, b, |x, y| cut!(u16, x as i32 - y as i32, s)),
        1664 => each!(u32, a, b, |x, y| cut!(u32, x as i64 - y as i64, s)),
        1792 => each!(i8, a, b, |x, y| cut!(i8, x as i32 - y as i32, s)),
        1856 => each!(i16, a, b, |x, y| cut!(i16, x as i32 - y as i32, s)),
        1920 => each!(i32, a, b, |x, y| cut!(i32, x as i64 - y as i64, s)),
        1544 | 1800 => {
            let (x, y) = (b16(a), w4(b));
            nw(|i| {
                if xo == 1544 {
                    let t: i64 = x[4 * i..4 * i + 4].iter().map(|b| *b as i64).sum();
                    cut!(u32, t + y[i] as i64, s)
                } else {
                    let t: i64 = x[4 * i..4 * i + 4].iter().map(|b| *b as i8 as i64).sum();
                    cut!(i32, t + y[i] as i32 as i64, s) as u32
                }
            })
        }
        1608 => {
            let (x, y) = (h8(a), w4(b));
            nw(|i| cut!(i32, x[2 * i] as i16 as i64 + x[2 * i + 1] as i16 as i64 + y[i] as i32 as i64, s) as u32)
        }
        1672 | 1928 => {
            let (x, y) = (w4(a).map(|x| x as i32 as i64), w4(b).map(|x| x as i32 as i64));
            if xo == 1672 {
                nw(|i| if i & 1 == 0 { 0 } else { cut!(i32, x[i - 1] + x[i] + y[i], s) as u32 })
            } else {
                cut!(i32, x.iter().sum::<i64>() + y[3], s) as u32 as u128
            }
        }
        2 => each!(u8, a, b, |x, y| x.max(y)),
        66 => each!(u16, a, b, |x, y| x.max(y)),
        130 => each!(u32, a, b, |x, y| x.max(y)),
        194 => each!(u64, a, b, |x, y| x.max(y)),
        258 => each!(i8, a, b, |x, y| x.max(y)),
        322 => each!(i16, a, b, |x, y| x.max(y)),
        386 => each!(i32, a, b, |x, y| x.max(y)),
        450 => each!(i64, a, b, |x, y| x.max(y)),
        514 => each!(u8, a, b, |x, y| x.min(y)),
        578 => each!(u16, a, b, |x, y| x.min(y)),
        642 => each!(u32, a, b, |x, y| x.min(y)),
        706 => each!(u64, a, b, |x, y| x.min(y)),
        770 => each!(i8, a, b, |x, y| x.min(y)),
        834 => each!(i16, a, b, |x, y| x.min(y)),
        898 => each!(i32, a, b, |x, y| x.min(y)),
        962 => each!(i64, a, b, |x, y| x.min(y)),
        1026 => each!(u8, a, b, |x, y| ((x as u32 + y as u32 + 1) >> 1) as u8),
        1090 => each!(u16, a, b, |x, y| ((x as u32 + y as u32 + 1) >> 1) as u16),
        1154 => each!(u32, a, b, |x, y| ((x as u64 + y as u64 + 1) >> 1) as u32),
        1282 => each!(i8, a, b, |x, y| ((x as i32 + y as i32 + 1) >> 1) as i8),
        1346 => each!(i16, a, b, |x, y| ((x as i32 + y as i32 + 1) >> 1) as i16),
        1410 => each!(i32, a, b, |x, y| ((x as i64 + y as i64 + 1) >> 1) as i32),
        1027 => each!(u8, a, b, |x, y| x.abs_diff(y)),
        1091 => each!(u16, a, b, |x, y| x.abs_diff(y)),
        1155 => each!(u32, a, b, |x, y| x.abs_diff(y)),
        8 => mul!(b16, u8, u16, nh, 1),
        72 => mul!(h8, u16, u32, nw, 1),
        136 => mul!(w4, u32, u64, nd, 1),
        200 => wide_mul(a as u64, b as u64),
        264 => mul!(b16, i8, i16, nh, 1),
        328 => mul!(h8, i16, i32, nw, 1),
        392 => mul!(w4, i32, i64, nd, 1),
        456 => (a as i64 as i128 * b as i64 as i128) as u128,
        520 => mul!(b16, u8, u16, nh, 0),
        584 => mul!(h8, u16, u32, nw, 0),
        648 => mul!(w4, u32, u64, nd, 0),
        712 => wide_mul((a >> 64) as u64, (b >> 64) as u64),
        776 => mul!(b16, i8, i16, nh, 0),
        840 => mul!(h8, i16, i32, nw, 0),
        904 => mul!(w4, i32, i64, nd, 0),
        968 => (((a >> 64) as i64 as i128) * ((b >> 64) as i64 as i128)) as u128,
        137 => each!(u32, a, b, |x, y| x.wrapping_mul(y)),
        457 => each!(u64, a, b, |x, y| x.wrapping_mul(y)),
        649 => each!(u32, a, b, |x, y| ((x as u64 * y as u64) >> 32) as u32),
        713 => each!(u64, a, b, |x, y| (wide_mul(x, y) >> 64) as u64),
        905 => each!(i32, a, b, |x, y| ((x as i64 * y as i64) >> 32) as i32),
        969 => each!(i64, a, b, |x, y| ((x as i128 * y as i128) >> 64) as i64),
        1032 => {
            let (x, y) = (b16(a), b16(b));
            nh(|i| (clmul(x[2 * i] as u64, y[2 * i] as u64) ^ clmul(x[2 * i + 1] as u64, y[2 * i + 1] as u64)) as u16)
        }
        1096 => {
            let (x, y) = (h8(a), h8(b));
            nw(|i| (clmul(x[2 * i] as u64, y[2 * i] as u64) ^ clmul(x[2 * i + 1] as u64, y[2 * i + 1] as u64)) as u32)
        }
        1160 => {
            let (x, y) = (w4(a), w4(b));
            nd(|i| (clmul(x[2 * i] as u64, y[2 * i] as u64) ^ clmul(x[2 * i + 1] as u64, y[2 * i + 1] as u64)) as u64)
        }
        1224 => clmul((a >> 64) as u64, (b >> 64) as u64) ^ clmul(a as u64, b as u64),
        139 => each!(u32, a, b, |x, y| x.checked_div(y).unwrap_or(0)),
        203 => each!(u64, a, b, |x, y| x.checked_div(y).unwrap_or(0)),
        11 => a.checked_div(b).unwrap_or(0),
        395 => each!(i32, a, b, |x, y| x.checked_div(y).unwrap_or(0)),
        459 => each!(i64, a, b, |x, y| x.checked_div(y).unwrap_or(0)),
        267 => (a as i128).checked_div(b as i128).unwrap_or(0) as u128,
        651 => each!(u32, a, b, |x, y| ((x as u64) << 32).checked_div(y as u64).unwrap_or(0) as u32),
        715 => each!(u64, a, b, |x, y| ((x as u128) << 64).checked_div(y as u128).unwrap_or(0) as u64),
        907 => each!(i32, a, b, |x, y| ((x as i64) << 32).checked_div(y as i64).unwrap_or(0) as i32),
        971 => each!(i64, a, b, |x, y| ((x as i128) << 64).checked_div(y as i128).unwrap_or(0) as i64),
        1675 => each!(u32, a, b, |x, y| x.checked_rem(y).unwrap_or(0)),
        1739 => each!(u64, a, b, |x, y| x.checked_rem(y).unwrap_or(0)),
        1547 => a.checked_rem(b).unwrap_or(0),
        1931 => each!(i32, a, b, |x, y| x.checked_rem(y).unwrap_or(0)),
        1995 => each!(i64, a, b, |x, y| x.checked_rem(y).unwrap_or(0)),
        1803 => (a as i128).checked_rem(b as i128).unwrap_or(0) as u128,
        4 => each!(u8, a, b, |x, y| x.rotate_left(y as u32 & 7)),
        68 => each!(u16, a, b, |x, y| x.rotate_left(y as u32 & 15)),
        132 => each!(u32, a, b, |x, y| x.rotate_left(y & 31)),
        196 => each!(u64, a, b, |x, y| x.rotate_left(y as u32 & 63)),
        260 => each!(u8, a, b, |x, y| x << (y & 7)),
        324 => each!(u16, a, b, |x, y| x << (y & 15)),
        388 => each!(u32, a, b, |x, y| x << (y & 31)),
        1476 => each!(u64, a, b, |x, y| x << (y & 63)),
        516 => each!(u8, a, b, |x, y| x >> (y & 7)),
        580 => each!(u16, a, b, |x, y| x >> (y & 15)),
        644 => each!(u32, a, b, |x, y| x >> (y & 31)),
        1732 => each!(u64, a, b, |x, y| x >> (y & 63)),
        772 => each!(i8, a, b, |x, y| x >> (y & 7)),
        836 => each!(i16, a, b, |x, y| x >> (y & 15)),
        900 => each!(i32, a, b, |x, y| x >> (y & 31)),
        964 => each!(i64, a, b, |x, y| x >> (y & 63)),
        452 => a << (b & 7),
        708 => a >> (b & 7),
        1036 => a << (b & 0x78),
        1100 => a >> (b & 0x78),
        1860 => {
            let (x, y) = (b16(a), b16(b));
            nb(|i| ((((x[i] as u32) << 8 | if i < 15 { x[i + 1] as u32 } else { 0 }) << (y[i] & 7)) >> 8) as u8)
        }
        1796 => {
            let (x, y) = (b16(a), b16(b));
            nb(|i| ((if i > 0 { (x[i - 1] as u32) << 8 } else { 0 } | x[i] as u32) >> (y[i] & 7)) as u8)
        }
        133 | 389 => {
            let (x, y, z) = (w4(a), w4(b), w4(d));
            nw(|i| {
                let m = mask(32, y[i] >> 16 & 31, y[i] >> 8 & 31) as u32;
                x[i].rotate_left(y[i] & 31) & m | if xo == 133 { z[i] & !m } else { 0 }
            })
        }
        197 | 453 => {
            let (x, y, z) = (d2(a), d2(b), d2(d));
            nd(|i| {
                let v = y[i] as u32;
                let m = mask(64, v >> 16 & 63, v >> 8 & 63);
                x[i].rotate_left(v & 63) & m | if xo == 197 { z[i] & !m } else { 0 }
            })
        }
        5 => a.rotate_left((b >> 64) as u32 & 127),
        261 => a << ((b >> 64) & 127),
        517 => a >> ((b >> 64) & 127),
        773 => (a as i128 >> ((b >> 64) & 127)) as u128,
        1028 => a & b,
        1092 => a & !b,
        1156 => a | b,
        1220 => a ^ b,
        1284 => !(a | b),
        1348 => a | !b,
        1412 => !(a & b),
        1668 => !(a ^ b),
        1794 => each!(u8, b, b, |x, _y| x.leading_zeros() as u8),
        1858 => each!(u16, b, b, |x, _y| x.leading_zeros() as u16),
        1922 => each!(u32, b, b, |x, _y| x.leading_zeros()),
        1986 => each!(u64, b, b, |x, _y| x.leading_zeros() as u64),
        1795 => each!(u8, b, b, |x, _y| x.count_ones() as u8),
        1859 => each!(u16, b, b, |x, _y| x.count_ones() as u16),
        1923 => each!(u32, b, b, |x, _y| x.count_ones()),
        1987 => each!(u64, b, b, |x, _y| x.count_ones() as u64),
        1538 => match n {
            6 => each!(u32, b, b, |x, _y| x.wrapping_neg()),
            7 => each!(u64, b, b, |x, _y| x.wrapping_neg()),
            8 => each!(u32, b, b, |x, _y| (x & 0x0101_0101).count_ones() & 1),
            9 => each!(u64, b, b, |x, _y| (x & 0x0101_0101_0101_0101).count_ones() as u64 & 1),
            10 => (b & 0x0101_0101_0101_0101_0101_0101_0101_0101).count_ones() as u128 & 1,
            16 => each!(u32, b, b, |x, _y| x as i8 as u32),
            17 => each!(u32, b, b, |x, _y| x as i16 as u32),
            24 => each!(u64, b, b, |x, _y| x as i8 as u64),
            25 => each!(u64, b, b, |x, _y| x as i16 as u64),
            26 => each!(u64, b, b, |x, _y| x as i32 as u64),
            27 => b as i64 as u128,
            28 => each!(u8, b, b, |x, _y| x.trailing_zeros() as u8),
            29 => each!(u16, b, b, |x, _y| x.trailing_zeros() as u16),
            30 => each!(u32, b, b, |x, _y| x.trailing_zeros()),
            31 => each!(u64, b, b, |x, _y| x.trailing_zeros() as u64),
            _ => return None,
        },
        1292 => {
            each!(u64, b, b, |x, _y| {
                let v = x.to_be_bytes();
                u64::from_be_bytes(std::array::from_fn(|j| (0..8).fold(0, |r, k| r | (v[k] >> (7 - j) & 1) << (7 - k))))
            })
        }
        1356 => {
            let y = b16(b);
            (0..16).fold(0u128, |r, i| r << 1 | if y[i] < 128 { a >> (127 - y[i]) & 1 } else { 0 }) << 64
        }
        1484 => {
            let (x, y) = (d2(a), b16(b));
            nd(|i| (0..8).fold(0, |r, j| r << 1 | if y[8 * i + j] < 64 { x[i] >> (63 - y[8 * i + j]) & 1 } else { 0 }))
        }
        12 => merge!(b16, nb, |i| i),
        76 => merge!(h8, nh, |i| i),
        140 => merge!(w4, nw, |i| i),
        268 => merge!(b16, nb, |i| 8 + i),
        332 => merge!(h8, nh, |i| 4 + i),
        396 => merge!(w4, nw, |i| 2 + i),
        1676 => merge!(w4, nw, |i| 2 * i + 1),
        1932 => merge!(w4, nw, |i| 2 * i),
        524 => nb(|_| b16(b)[n as usize & 15]),
        588 => nh(|_| h8(b)[n as usize & 7]),
        652 => nw(|_| w4(b)[n as usize & 3]),
        525 | 589 | 653 | 717 => {
            let k = 1 << ((xo - 525) >> 6);
            let v = b << (8 * (n & 15)) >> (128 - 8 * k);
            v << 64
        }
        781 | 845 | 909 | 973 => {
            let k = 1 << ((xo - 781) >> 6);
            let n = n & 15;
            let m = if k == 16 { !0 } else { !0u128 << (128 - 8 * k) } >> (8 * n);
            let v = (b >> 64) << (128 - 8 * k) >> (8 * n);
            d & !m | v & m
        }
        14 => pack!(h8, nb, 8, |x| x as u8),
        78 => pack!(w4, nh, 4, |x| x as u16),
        1102 => pack!(d2, nw, 2, |x| x as u32),
        142 => pack!(h8, nb, 8, |x| cut!(u8, x as i64, s)),
        206 => pack!(w4, nh, 4, |x| cut!(u16, x as i64, s)),
        1230 => pack!(d2, nw, 2, |x| cut!(u32, x as i128, s)),
        270 => pack!(h8, nb, 8, |x| cut!(u8, x as i16 as i64, s)),
        334 => pack!(w4, nh, 4, |x| cut!(u16, x as i32 as i64, s)),
        1358 => pack!(d2, nw, 2, |x| cut!(u32, x as i64 as i128, s)),
        398 => pack!(h8, nb, 8, |x| cut!(i8, x as i16 as i64, s) as u8),
        462 => pack!(w4, nh, 4, |x| cut!(i16, x as i32 as i64, s) as u16),
        1486 => pack!(d2, nw, 2, |x| cut!(i32, x as i64 as i128, s) as u32),
        782 => pack!(w4, nh, 4, |x| (x >> 9 & 0xfc00 | x >> 6 & 0x3e0 | x >> 3 & 0x1f) as u16),
        526 | 654 => {
            let x = b16(b);
            nh(|i| x[i + if xo == 526 { 0 } else { 8 }] as i8 as u16)
        }
        590 | 718 => {
            let x = h8(b);
            nw(|i| x[i + if xo == 590 { 0 } else { 4 }] as i16 as u32)
        }
        1614 | 1742 => {
            let x = w4(b);
            nd(|i| x[i + if xo == 1614 { 0 } else { 2 }] as i32 as u64)
        }
        846 | 974 => {
            let x = h8(b);
            nw(|i| {
                let v = x[i + if xo == 846 { 0 } else { 4 }] as u32;
                (v as u16 as i16 >> 15) as u8 as u32 * (1 << 24) | (v >> 10 & 31) << 16 | (v >> 5 & 31) << 8 | v & 31
            })
        }
        1288 | 1289 | 1352 | 1353 | 1480 => aes(xo, a, b),
        1 | 65 | 513 | 577 => {
            let digit = if xo & 64 != 0 { b & 15 } else { 0 };
            let (hi, lo) = ((a >> 64) * 10, (a as u64 as u128) * 10 + digit);
            let hi = hi + (lo >> 64);
            if xo < 512 {
                hi >> 64
            } else {
                hi << 64 | lo as u64 as u128
            }
        }
        _ => return None,
    })
}

pub fn cmp(xo: u32, a: u128, b: u128, flush: bool) -> Option<u128> {
    macro_rules! all {
        ($t:ty, |$x:ident, $y:ident| $e:expr) => {
            each!($t, a, b, |$x, $y| if $e { !0 } else { 0 })
        };
    }
    Some(match xo {
        6 => all!(u8, |x, y| x == y),
        70 => all!(u16, |x, y| x == y),
        134 => all!(u32, |x, y| x == y),
        199 => all!(u64, |x, y| x == y),
        518 => all!(u8, |x, y| x > y),
        582 => all!(u16, |x, y| x > y),
        646 => all!(u32, |x, y| x > y),
        711 => all!(u64, |x, y| x > y),
        774 => all!(i8, |x, y| x > y),
        838 => all!(i16, |x, y| x > y),
        902 => all!(i32, |x, y| x > y),
        967 => all!(i64, |x, y| x > y),
        7 => all!(u8, |x, y| x != y),
        71 => all!(u16, |x, y| x != y),
        135 => all!(u32, |x, y| x != y),
        263 => all!(u8, |x, y| x != y || x == 0),
        327 => all!(u16, |x, y| x != y || x == 0),
        391 => all!(u32, |x, y| x != y || x == 0),
        455 if a == b => !0,
        647 if a > b => !0,
        903 if a as i128 > b as i128 => !0,
        455 | 647 | 903 => 0,
        _ => return float_cmp(xo, a, b, flush),
    })
}

fn float_cmp(xo: u32, a: u128, b: u128, flush: bool) -> Option<u128> {
    let get = |v: u128| w4(v).map(|v| f32::from_bits(if flush && v & 0x7f80_0000 == 0 { v & 1 << 31 } else { v }));
    let (x, y) = (get(a), get(b));
    let ones = |v: bool| if v { !0 } else { 0 };
    Some(match xo {
        198 => nw(|i| ones(x[i] == y[i])),
        454 => nw(|i| ones(x[i] >= y[i])),
        710 => nw(|i| ones(x[i] > y[i])),
        966 => nw(|i| (!(x[i] <= y[i]) as u32) << 31 | (!(x[i] >= -y[i]) as u32) << 30),
        _ => return None,
    })
}

pub fn three(xo: u32, a: u128, b: u128, c: u128, n: u32, s: &mut bool) -> Option<u128> {
    Some(match xo {
        32 | 33 => {
            let (x, y, z) = (h8(a), h8(b), h8(c));
            let r = if xo == 33 { 0x4000 } else { 0 };
            nh(|i| cut!(i16, ((x[i] as i16 as i32 * y[i] as i16 as i32 + r) >> 15) + z[i] as i16 as i32, s) as u16)
        }
        34 => {
            let (x, y, z) = (h8(a), h8(b), h8(c));
            nh(|i| x[i].wrapping_mul(y[i]).wrapping_add(z[i]))
        }
        35 => wide_mul((a >> 64) as u64, (b >> 64) as u64).wrapping_add(wide_mul(a as u64, b as u64)).wrapping_add(c),
        23 => {
            let (p, q) = (wide_mul((a >> 64) as u64, (b >> 64) as u64), wide_mul(a as u64, b as u64));
            let (r, c1) = p.overflowing_add(q);
            c1 as u128 + r.overflowing_add(c).1 as u128
        }
        36 | 37 => {
            let (x, y, z) = (b16(a), b16(b), w4(c));
            nw(|i| {
                (4 * i..4 * i + 4).fold(z[i], |r, k| {
                    r.wrapping_add(if xo == 36 {
                        x[k] as u32 * y[k] as u32
                    } else {
                        (x[k] as i8 as i32 * y[k] as i32) as u32
                    })
                })
            })
        }
        38..=41 => {
            let (x, y, z) = (h8(a), h8(b), w4(c));
            nw(|i| {
                let p = |k: usize| {
                    if xo < 40 {
                        x[k] as i64 * y[k] as i64
                    } else {
                        x[k] as i16 as i64 * y[k] as i16 as i64
                    }
                };
                let t = p(2 * i) + p(2 * i + 1);
                match xo {
                    39 => cut!(u32, t + z[i] as i64, s),
                    41 => cut!(i32, t + z[i] as i32 as i64, s) as u32,
                    _ => (t as u32).wrapping_add(z[i]),
                }
            })
        }
        42 => a & !c | b & c,
        43 | 59 => {
            let (x, y, z) = (b16(a), b16(b), b16(c));
            nb(|i| {
                let k = if xo == 43 { z[i] } else { !z[i] } as usize & 31;
                if k < 16 {
                    x[k]
                } else {
                    y[k - 16]
                }
            })
        }
        44 => from(a, b, n & 15),
        45 => {
            let (x, y, z) = (b16(a), b16(b), b16(c));
            nb(|i| x[z[i] as usize >> 4] ^ y[z[i] as usize & 15])
        }
        60 => a.wrapping_add(b).wrapping_add(c & 1),
        62 => a.wrapping_add(!b).wrapping_add(c & 1),
        61 | 63 => {
            let (r, c1) = a.overflowing_add(if xo == 61 { b } else { !b });
            (c1 || r.overflowing_add(c & 1).1) as u128
        }
        _ => return None,
    })
}

fn float(xo: u32, a: u128, b: u128, c: u128, n: u32, flush: bool, s: &mut bool) -> Option<u128> {
    let mut e = Env {
        pick: Pick::First,
        own: Own::Top,
        tiny_before: true,
        flush_in: flush,
        flush_out: flush,
        loose: true,
        ..Default::default()
    };
    let (x, y, z) = (w4(a), w4(b), w4(c));
    let guess = |e: &mut Env, v: u32, f: &dyn Fn(f64) -> f64| {
        let k = e.open(S, v as u128);
        match k.c {
            Class::Nan => e.nan_of(S, &[k]) as u32,
            Class::Zero => (f(if k.neg { -0. } else { 0. }) as f32).to_bits(),
            _ => {
                let r = f(f32::from_bits(v) as f64);
                let v = (r as f32).to_bits();
                if r.is_nan() {
                    0x7fc0_0000
                } else if flush && v & 0x7f80_0000 == 0 {
                    v & 1 << 31
                } else {
                    v
                }
            }
        }
    };
    Some(match xo {
        10 => nw(|i| e.add(S, x[i] as u128, y[i] as u128) as u32),
        74 => nw(|i| e.sub(S, x[i] as u128, y[i] as u128) as u32),
        46 => nw(|i| e.fma(S, x[i] as u128, z[i] as u128, y[i] as u128, [0, 2, 1]) as u32),
        47 => nw(|i| {
            let nan = |v: u32| v << 1 > 0xff00_0000;
            let r =
                e.fma(S, x[i] as u128, z[i] as u128, if nan(y[i]) { y[i] } else { y[i] ^ 1 << 31 } as u128, [0, 2, 1])
                    as u32;
            if nan(r) {
                r
            } else {
                r ^ 1 << 31
            }
        }),
        266 => nw(|i| guess(&mut e, y[i], &|v| 1. / v)),
        330 => nw(|i| guess(&mut e, y[i], &|v| 1. / v.sqrt())),
        394 => nw(|i| guess(&mut e, y[i], &f64::exp2)),
        458 => nw(|i| guess(&mut e, y[i], &f64::log2)),
        522 | 586 | 650 | 714 => {
            e.round = [Round::Even, Round::Zero, Round::Up, Round::Down][(xo as usize - 522) >> 6];
            nw(|i| e.round_int(S, y[i] as u128) as u32)
        }
        778 => nw(|i| e.from_int(S, y[i] as i128, n as i32) as u32),
        842 => nw(|i| e.from_int(S, y[i] as i32 as i128, n as i32) as u32),
        906 | 970 => {
            e.round = Round::Zero;
            let signed = xo == 970;
            nw(|i| {
                use crate::soft::Bad;
                match e.to_int(S, y[i] as u128, 32, signed, n as i32) {
                    Ok(v) => v as u32,
                    Err(Bad::Nan) => 0,
                    Err(b) => {
                        *s = true;
                        match (b == Bad::TooBig, signed) {
                            (true, true) => i32::MAX as u32,
                            (true, false) => u32::MAX,
                            (false, true) => i32::MIN as u32,
                            _ => 0,
                        }
                    }
                }
            })
        }
        1034 | 1098 => nw(|i| {
            let k = [e.open(S, x[i] as u128), e.open(S, y[i] as u128)];
            if k.iter().any(|k| k.c == Class::Nan) {
                return e.nan_of(S, &k) as u32;
            }
            e.best(S, x[i] as u128, y[i] as u128, xo == 1034, false, crate::soft::Best::Nan) as u32
        }),
        _ => return None,
    })
}

fn sated(c: &mut Cpu, s: bool) {
    if s {
        c.regs.fsr |= SAT
    }
}

pub unsafe fn v_two(c: &mut Cpu, o: &Op) -> bool {
    let (d, a, b) = (q!(c, o, d), q!(c, o, a), q!(c, o, b));
    let mut s = false;
    let v = two(o.imm as u32 & 0x7ff, a, b, d, o.imm as u32 >> 12 & 31, &mut s).unwrap_or(0);
    put_half(c, o.d, o.imm >> LOW & 1 != 0, v);
    sated(c, s);
    false
}

pub unsafe fn v_three(c: &mut Cpu, o: &Op) -> bool {
    let (a, b, z) = (q!(c, o, a), q!(c, o, b), q!(c, o, c));
    let mut s = false;
    let v = three(o.imm as u32 & 63, a, b, z, o.imm as u32 >> 12 & 31, &mut s).unwrap_or(0);
    put_half(c, o.d, o.imm >> LOW & 1 != 0, v);
    sated(c, s);
    false
}

pub unsafe fn v_perm(c: &mut Cpu, o: &Op) -> bool {
    let (a, b, n) = (q!(c, o, a), q!(c, o, b), q!(c, o, c));
    let v = crate::vec::unit::pick(a, b, if o.imm & 1 == 0 { !n } else { n });
    put_half(c, o.d, o.imm >> LOW & 1 != 0, v);
    false
}

pub unsafe fn v_cmp(c: &mut Cpu, o: &Op) -> bool {
    let v = cmp(o.imm as u32 & 0x3ff, q!(c, o, a), q!(c, o, b), c.regs.fsr & NJ != 0).unwrap_or(0);
    put_half(c, o.d, true, v);
    false
}

pub unsafe fn v_all(c: &mut Cpu, o: &Op) -> bool {
    let v = q!(c, o, a);
    reg!(c, o.d) = if v == 0 {
        2
    } else if v == !0 && o.imm & 1 == 0 {
        8
    } else {
        0
    };
    false
}

pub unsafe fn v_sigma(c: &mut Cpu, o: &Op) -> bool {
    let v = sigma(o.imm & 32 != 0, q!(c, o, a), o.imm as u32 & 31);
    put_half(c, o.d, true, v);
    false
}

pub unsafe fn v_float(c: &mut Cpu, o: &Op) -> bool {
    let (a, b, z) = (q!(c, o, a), q!(c, o, b), q!(c, o, c));
    let mut s = false;
    let v = float(o.imm as u32 & 0x7ff, a, b, z, o.imm as u32 >> 12 & 31, c.regs.fsr & NJ != 0, &mut s).unwrap_or(0);
    put_half(c, o.d, true, v);
    sated(c, s);
    false
}

pub unsafe fn v_status(c: &mut Cpu, o: &Op) -> bool {
    if o.imm & 1 == 0 {
        put_half(c, o.d, true, (c.regs.fsr >> 32) as u128);
    } else {
        let v = q!(c, o, b) as u64;
        c.regs.fsr = c.regs.fsr & 0xffff_ffff | (v & 0x1_0001) << 32;
    }
    false
}

pub unsafe fn v_to_gpr(c: &mut Cpu, o: &Op) -> bool {
    let (v, n) = (q!(c, o, b), reg!(c, o.a) as u32 & 15);
    let ends = v & 0x0101_0101_0101_0101_0101_0101_0101_0101;
    reg!(c, o.d) = match o.imm & 0x7ff {
        0 => ends.leading_zeros().min(128) as u64 / 8,
        1 => ends.trailing_zeros().min(128) as u64 / 8,
        xo => {
            let k = 8 << (xo >> 6 & 3);
            let v = if xo & 256 == 0 { v << (8 * n) >> (128 - k) } else { v >> (8 * n) & ((1 << k) - 1) };
            v as u64
        }
    };
    false
}

pub unsafe fn v_from_ea(c: &mut Cpu, o: &Op) -> bool {
    let n = reg!(c, o.a) as u8 & 15;
    let from = if o.imm & 1 == 0 { n } else { 16 - n };
    put_half(c, o.d, true, nb(|i| from + i as u8));
    false
}

pub unsafe fn v_splat(c: &mut Cpu, o: &Op) -> bool {
    let v = (o.imm as i32) << 27 >> 27;
    let v = match o.imm >> 8 & 15 {
        1 => nb(|_| v as u8),
        2 => nh(|_| v as u16),
        _ => nw(|_| v as u32),
    };
    put_half(c, o.d, o.imm >> LOW & 1 != 0, v);
    false
}

pub const VV3: u8 = arg::of(arg::VV, arg::V, arg::V, arg::V);
pub const VV2: u8 = arg::of(arg::VV, arg::V, arg::V, arg::NO);
pub const VV0: u8 = arg::of(arg::VV, arg::NO, arg::NO, arg::NO);
const R_V: u8 = arg::of(arg::R, arg::V, arg::NO, arg::NO);

pub fn vop(l: &mut Lifter, k: VOp, d: u8, a: u8, b: u8, imm: i64) {
    let o = l.op(K::V, 16, d, a, b);
    (o.v, o.c, o.imm) = (k as u16, a, imm)
}

fn plain(xo: u32) -> Option<(VOp, bool)> {
    use VOp::*;
    Some(match xo {
        0 => (Addb, false),
        64 => (Addw, false),
        128 => (Addd, false),
        192 => (Addq, false),
        1024 => (Subb, false),
        1088 => (Subw, false),
        1152 => (Subd, false),
        1216 => (Subq, false),
        1028 => (And, false),
        1092 => (Andn, true),
        1156 => (Or, false),
        1220 => (Xor, false),
        2 => (Maxu8, false),
        66 => (Maxu16, false),
        130 => (Maxu32, false),
        258 => (Maxi8, false),
        322 => (Maxi16, false),
        386 => (Maxi32, false),
        514 => (Minu8, false),
        578 => (Minu16, false),
        642 => (Minu32, false),
        770 => (Mini8, false),
        834 => (Mini16, false),
        898 => (Mini32, false),
        1026 => (Avgb, false),
        1090 => (Avgw, false),
        137 => (Mulld, false),
        12 => (Unpckhbw, true),
        76 => (Unpckhwd, true),
        140 => (Unpckhdq, true),
        268 => (Unpcklbw, true),
        332 => (Unpcklwd, true),
        396 => (Unpckldq, true),
        _ => return None,
    })
}

fn plain_cmp(xo: u32) -> Option<VOp> {
    use VOp::*;
    Some(match xo {
        6 => Eqb,
        70 => Eqw,
        134 => Eqd,
        199 => Eqq,
        774 => Gtb,
        838 => Gtw,
        902 => Gtd,
        967 => Gtq,
        _ => return None,
    })
}

pub fn vector(l: &mut Lifter, w: Word) -> Done {
    use fpu::v;
    let (d, a, b, c) = (v(w.d()), v(w.a()), v(w.b()), v(w.c()));
    let xo = w.0 & 0x7ff;
    let six = xo & 63;
    match six {
        51 if l.bits == 32 => {
            l.op(K::Mul, 4, T0, g(w.a()), g(w.b()));
            l.op(K::Add, 4, g(w.d()), T0, g(w.c()));
            return Done::Next;
        }
        48 | 49 | 51 if l.bits == 64 => {
            let (x, y, z, d) = (g(w.a()), g(w.b()), g(w.c()), g(w.d()));
            l.op(K::Mul, 8, T0, x, y);
            if six == 51 {
                l.op(K::Add, 8, d, T0, z);
                return Done::Next;
            }
            l.op(if six == 48 { K::MulhS } else { K::MulhU }, 8, T1, x, y);
            l.op(K::Carry, 8, T2, T0, z).c = ZERO;
            if six == 48 {
                l.opi(K::Sar, 8, T3, z, 63);
                l.op(K::Add, 8, T1, T1, T3);
            }
            l.op(K::Add, 8, d, T1, T2);
            return Done::Next;
        }
        42 => {
            vop(l, VOp::And, V0, b, c, 0);
            vop(l, VOp::Andn, V0 + 1, c, a, 0);
            vop(l, VOp::Or, d, V0, V0 + 1, 0);
            return Done::Next;
        }
        43 | 59 => {
            l.call(F::v_perm.number(), VV3, d, a, b, ALL_LOW | (six == 59) as i64).c = c;
            return Done::Next;
        }
        44 => {
            vop(l, VOp::Alignr, d, a, b, 16 - (w.c() & 15) as i64);
            return Done::Next;
        }
        46 | 47 => {
            l.call(F::v_float.number(), VV3, d, a, b, ALL_LOW | six as i64).c = c;
            return Done::Next;
        }
        6 | 7 => {
            let ten = xo & 0x3ff;
            if cmp(ten, 0, 0, false).is_none() {
                return invalid(l);
            }
            match plain_cmp(ten) {
                Some(k) => vop(l, k, d, a, b, 0),
                None => {
                    l.call(F::v_cmp.number(), VV2, d, a, b, ALL_LOW | ten as i64);
                }
            }
            if xo >> 10 != 0 {
                l.call(F::v_all.number(), R_V, cr(6), d, ZERO, 15 << LOW | (ten == 966) as i64);
            }
            return Done::Next;
        }
        23 | 32.. => {
            if three(six, 0, 0, 0, 0, &mut false).is_none() {
                return invalid(l);
            }
            l.call(F::v_three.number(), VV3, d, a, b, ALL_LOW | six as i64 | (w.c() as i64) << 12).c = c;
            return Done::Next;
        }
        _ => {}
    }
    match xo {
        1540 => {
            l.call(F::v_status.number(), VV0, d, ZERO, ZERO, ALL_LOW);
        }
        1604 => {
            l.call(F::v_status.number(), arg::of(arg::NO, arg::NO, arg::V, arg::NO), ZERO, ZERO, b, ALL_LOW | 1);
        }
        1156 if a == b => vop(l, VOp::Mov, d, a, a, 0),
        1284 | 1668 | 1412 | 1348 => {
            vop(l, VOp::Eqb, V0, V0, V0, 0);
            match xo {
                1284 | 1412 | 1668 => {
                    vop(
                        l,
                        [VOp::Or, VOp::And, VOp::Xor][[1284, 1412, 1668].iter().position(|x| *x == xo).unwrap()],
                        V0 + 1,
                        a,
                        b,
                        0,
                    );
                    vop(l, VOp::Xor, d, V0 + 1, V0, 0)
                }
                _ => {
                    vop(l, VOp::Xor, V0 + 1, b, V0, 0);
                    vop(l, VOp::Or, d, a, V0 + 1, 0)
                }
            }
        }
        780 | 844 | 908 => {
            let n = 1i64 << ((xo - 780) >> 6);
            l.call(F::v_splat.number(), VV0, d, ZERO, ZERO, ALL_LOW | n << 8 | w.a() as i64);
        }
        652 => {
            let i = 3 - (w.a() & 3) as i64;
            vop(l, VOp::Shufd, d, b, b, i * 0x55)
        }
        10 | 74 | 266 | 330 | 394 | 458 | 522 | 586 | 650 | 714 | 778 | 842 | 906 | 970 | 1034 | 1098 => {
            l.call(F::v_float.number(), VV3, d, a, b, ALL_LOW | xo as i64 | (w.a() as i64) << 12).c = b;
        }
        1666 | 1730 => {
            l.call(
                F::v_sigma.number(),
                arg::of(arg::VV, arg::V, arg::NO, arg::NO),
                d,
                a,
                ZERO,
                ALL_LOW | w.b() as i64 | if xo == 1730 { 32 } else { 0 },
            );
        }
        1538 if w.a() < 2 => {
            l.call(
                F::v_to_gpr.number(),
                arg::of(arg::R, arg::R, arg::V, arg::NO),
                g(w.d()),
                ZERO,
                b,
                ALL_LOW | w.a() as i64,
            );
        }
        1549 | 1613 | 1677 | 1805 | 1869 | 1933 => {
            l.call(
                F::v_to_gpr.number(),
                arg::of(arg::R, arg::R, arg::V, arg::NO),
                g(w.d()),
                g(w.a()),
                b,
                ALL_LOW | xo as i64,
            );
        }
        257 | 321 => return quad_compare(l, w),
        833 => return decimal_vector(l, w),
        _ if xo & 0x43f == 0x401 => return decimal_vector(l, w),
        589 | 653 | 717 | 845 | 909 | 973 if w.a() > 16 - (1 << (xo >> 6 & 3)) => return invalid(l),
        _ => {
            if let Some((k, turn)) = plain(xo) {
                if turn {
                    vop(l, k, d, b, a, 0)
                } else {
                    vop(l, k, d, a, b, 0)
                }
                return Done::Next;
            }
            if two(xo, 0, 0, 0, w.a(), &mut false).is_none() {
                return invalid(l);
            }
            l.call(F::v_two.number(), VV2, d, a, b, ALL_LOW | xo as i64 | (w.a() as i64) << 12);
        }
    }
    Done::Next
}

fn quad_compare(l: &mut Lifter, w: Word) -> Done {
    if w.d() & 3 != 0 {
        return invalid(l);
    }
    let imm = ALL_LOW | (w.0 as i64 >> 6 & 1) | 2;
    l.call(
        F::v_order.number(),
        arg::of(arg::R, arg::V, arg::V, arg::NO),
        cr(w.d() >> 2),
        fpu::v(w.a()),
        fpu::v(w.b()),
        imm,
    );
    Done::Next
}

pub unsafe fn v_order(c: &mut Cpu, o: &Op) -> bool {
    let (a, b) = (q!(c, o, a), q!(c, o, b));
    reg!(c, o.d) = if o.imm & 1 != 0 { fpu::order(a as i128, b as i128) } else { fpu::order(a, b) };
    false
}

pub fn vector_memory(l: &mut Lifter, w: Word) -> Done {
    let (xo, d, sz) = (w.xo(), fpu::v(w.d()), l.word());
    l.op(K::Add, sz, T3, g0(w.a()), g(w.b()));
    match xo {
        6 | 38 => {
            l.call(
                F::v_from_ea.number(),
                arg::of(arg::VV, arg::R, arg::NO, arg::NO),
                d,
                T3,
                ZERO,
                ALL_LOW | (xo >> 5) as i64,
            );
        }
        103 | 359 => {
            l.opi(K::And, sz, T3, T3, !15);
            l.op(K::VLoad, 16, d, T3, ZERO).c = 16;
            if l.big() {
                vop(l, VOp::Revb, d, d, d, 0)
            }
        }
        231 | 487 => {
            l.opi(K::And, sz, T3, T3, !15);
            let mut v = d;
            if l.big() {
                vop(l, VOp::Revb, V0, d, d, 0);
                v = V0
            }
            l.op(K::VStore, 16, v, T3, ZERO).c = 16;
        }
        _ => {
            let n = 1u8 << (xo >> 5 & 3);
            l.opi(K::And, sz, T3, T3, -(n as i64));
            l.opi(K::And, 8, T2, T3, 15);
            if l.big() {
                l.opi(K::Xor, 8, T2, T2, 16 - n as i64);
            }
            let f = arg::of(arg::VV, arg::R, arg::R, arg::NO);
            if xo < 128 {
                l.read(n, false, T0, T3, 0);
                l.call(F::v_element.number(), f, d, T2, T0, n as i64);
            } else {
                l.call(F::v_element_of.number(), arg::of(arg::R, arg::V, arg::R, arg::NO), T0, d, T2, n as i64);
                l.write(n, T0, T3, 0, T4)
            }
        }
    }
    Done::Next
}

pub unsafe fn v_element(c: &mut Cpu, o: &Op) -> bool {
    let (at, m) = ((reg!(c, o.a) as u32 & 15) * 8, crate::cpu::mask(o.imm as u8) as u128);
    let v = half(c, o.d, true) & !(m << at) | (reg!(c, o.b) as u128 & m) << at;
    put_half(c, o.d, true, v);
    false
}

pub unsafe fn v_element_of(c: &mut Cpu, o: &Op) -> bool {
    let at = (reg!(c, o.b) as u32 & 15) * 8;
    reg!(c, o.d) = (half(c, o.a, true) >> at) as u64 & crate::cpu::mask(o.imm as u8);
    false
}

fn from_bcd(v: u128) -> (i128, bool) {
    let mut m = 0i128;
    let mut good = v & 15 > 9;
    for i in (1..32).rev() {
        let d = (v >> (4 * i) & 15) as i128;
        good &= d < 10;
        m = m * 10 + d
    }
    (if matches!(v & 15, 11 | 13) { -m } else { m }, good)
}

fn digits(mut m: u128) -> u128 {
    let mut r = 0;
    for i in 0..32 {
        r |= m % 10 << (4 * i);
        m /= 10
    }
    r
}

fn sign_code(neg: bool, ps: bool) -> u128 {
    if neg {
        13
    } else if ps {
        15
    } else {
        12
    }
}

const MOST: i128 = 9_999_999_999_999_999_999_999_999_999_999;
fn bcd(xo: u32, n: u32, a: u128, b: u128) -> Option<(u128, u64)> {
    let ps = xo >> 9 & 1 != 0;
    let xo = if xo >> 10 != 0 { xo & 0x1ff } else { xo };
    let say = |v: i128, more: bool| {
        (if v < 0 {
            8
        } else if v > 0 {
            4
        } else {
            2
        }) | more as u64
    };
    let ((x, good_a), (y, good_b)) = (from_bcd(a), from_bcd(b));
    let give =
        |v: i128| (digits(v.unsigned_abs()) << 4 | sign_code(v < 0, ps), say(v, v.unsigned_abs() > MOST as u128));
    const BAD: Option<(u128, u64)> = Some((0, 1));
    Some(match xo {
        1 | 65 => {
            if !good_a || !good_b {
                return BAD;
            }
            give(if xo == 1 { x + y } else { x - y })
        }
        833 => {
            if !good_a || !good_b {
                return BAD;
            }
            (
                a & !15 | b & 15,
                say(
                    if x == 0 {
                        0
                    } else if y < 0 || matches!(b & 15, 11 | 13) {
                        -1
                    } else {
                        1
                    },
                    false,
                ),
            )
        }
        385 => match n {
            0 => {
                if !good_b {
                    return BAD;
                }
                (y as u128, say(y, false))
            }
            2 => give(b as i128),
            7 => {
                let h = h8(b);
                if h[..7].iter().any(|c| !(0x30..=0x39).contains(c)) || !matches!(h[7], 0x2b | 0x2d) {
                    return BAD;
                }
                let v = h[..7].iter().fold(0i128, |r, c| r * 10 + (c & 15) as i128);
                give(if h[7] == 0x2d { -v } else { v })
            }
            5 => {
                if !good_b {
                    return BAD;
                }
                let v = nh(|i| {
                    if i == 7 {
                        if y < 0 || b & 15 == 13 || b & 15 == 11 {
                            0x2d
                        } else {
                            0x2b
                        }
                    } else {
                        0x30 | (b >> (4 * (7 - i)) & 15) as u16
                    }
                });
                (v, say(y, b >> 32 != 0))
            }
            6 => {
                let v = b16(b);
                let zone = if ps { 15 } else { 3 };
                let s = v[15] >> 4;
                if v[..15].iter().any(|c| c >> 4 != zone) || v.iter().any(|c| c & 15 > 9) || ps && s < 10 {
                    return BAD;
                }
                let m = v.iter().fold(0i128, |r, c| r * 10 + (c & 15) as i128);
                let neg = if ps { matches!(s, 11 | 13) } else { s & 4 != 0 };
                (digits(m as u128) << 4 | if neg { 13 } else { 12 }, say(if neg { -m } else { m }, false))
            }
            4 => {
                if !good_b {
                    return BAD;
                }
                let neg = matches!(b & 15, 11 | 13);
                let zone = if ps { 0xf0 } else { 0x30 };
                let last = match (ps, neg) {
                    (false, false) => 0x30,
                    (false, true) => 0x70,
                    (true, false) => 0xc0,
                    _ => 0xd0,
                };
                (nb(|i| (b >> (4 * (16 - i)) & 15) as u8 | if i == 15 { last } else { zone }), say(y, b >> 68 != 0))
            }
            31 => {
                if !good_b {
                    return BAD;
                }
                (b & !15 | sign_code(matches!(b & 15, 11 | 13), ps), say(y, false))
            }
            _ => return None,
        },
        193 | 449 | 129 => {
            let by = (a >> 64) as i8 as i32;
            let signed = xo != 129;
            let v = if signed { b >> 4 } else { b };
            let all: u128 = if signed { !0 >> 4 } else { !0 };
            if signed && !good_b || !signed && (0..32).any(|i| b >> (4 * i) & 15 > 9) {
                return BAD;
            }
            let k = by.unsigned_abs().min(if signed { 31 } else { 32 }) * 4;
            let (mut r, mut lost) = (v, false);
            if by > 0 {
                r = if k == 128 { 0 } else { v << k & all };
                lost = if k == 128 { v != 0 } else { (r >> k) != v }
            } else if by < 0 {
                r = if k == 128 { 0 } else { v >> k };
                if xo == 449 && v >> (k - 4) & 15 > 4 {
                    r = digits(value(r) + 1)
                }
            }
            let neg = signed && matches!(b & 15, 11 | 13);
            let s = if r == 0 {
                0
            } else if neg {
                -1
            } else {
                1
            };
            (if signed { r << 4 | sign_code(neg, ps) } else { r }, say(s, lost))
        }
        257 | 321 => {
            let signed = xo == 257;
            let n = (a >> 64) as u16 as u32;
            let most = if signed { 31 } else { 32 };
            if signed && !good_b || !signed && (0..32).any(|i| b >> (4 * i) & 15 > 9) {
                return BAD;
            }
            let v = if signed { b >> 4 } else { b };
            let r = if n >= most { v } else { v & ((1 << (4 * n)) - 1) };
            let neg = signed && matches!(b & 15, 11 | 13);
            let s = if v == 0 {
                0
            } else if neg {
                -1
            } else {
                1
            };
            (
                if signed { r << 4 | sign_code(neg, ps) } else { r },
                say(
                    if r == v {
                        s
                    } else if r == 0 {
                        0
                    } else {
                        s
                    },
                    r != v,
                ),
            )
        }
        _ => return None,
    })
}

fn value(v: u128) -> u128 {
    (0..32).rev().fold(0, |r, i| r * 10 + (v >> (4 * i) & 15))
}

pub unsafe fn v_bcd(c: &mut Cpu, o: &Op) -> bool {
    let (a, b) = (q!(c, o, a), q!(c, o, b));
    let r = bcd(o.imm as u32 & 0x7ff, o.imm as u32 >> 12 & 31, a, b);
    put_half(c, o.d, true, r.unwrap_or((0, 0)).0);
    false
}

pub unsafe fn v_bcd_says(c: &mut Cpu, o: &Op) -> bool {
    let (a, b) = (q!(c, o, a), q!(c, o, b));
    let r = bcd(o.imm as u32 & 0x7ff, o.imm as u32 >> 12 & 31, a, b);
    reg!(c, o.d) = r.unwrap_or((0, 0)).1;
    false
}

fn decimal_vector(l: &mut Lifter, w: Word) -> Done {
    let (d, a, b) = (fpu::v(w.d()), fpu::v(w.a()), fpu::v(w.b()));
    if bcd(w.0 & 0x7ff, w.a(), 0, 12).is_none() {
        return invalid(l);
    }
    let imm = ALL_LOW | (w.0 & 0x7ff) as i64 | (w.a() as i64) << 12;
    l.call(F::v_bcd_says.number(), arg::of(arg::R, arg::V, arg::V, arg::NO), cr(6), a, b, imm);
    l.call(F::v_bcd.number(), VV2, d, a, b, imm);
    Done::Next
}
