//! Integer helpers for general registers and vector lanes. The layout of imm is described in `simd`.

use crate::cpu::{Cpu, V};
use crate::ir::Op;

pub type B = [u8; 16];

macro_rules! reg {
    ($c:expr, $i:expr) => {
        $c.regs.r[$i as usize]
    };
}

pub(super) fn get(c: &Cpu, r: u8) -> B {
    let v = &c.regs.v[r as usize].0;
    ((v[1] as u128) << 64 | v[0] as u128).to_le_bytes()
}

pub(super) fn put(c: &mut Cpu, o: &Op, v: B) {
    let v = u128::from_le_bytes(v) & if o.sz >= 16 { !0 } else { (1 << (o.sz as u32 * 8)) - 1 };
    c.regs.v[o.d as usize] = V([v as u64, (v >> 64) as u64, 0, 0])
}

#[inline(always)]
pub(super) fn at<const N: usize>(v: &B, i: usize) -> u64 {
    let p = i * N;
    match N {
        1 => v[p] as u64,
        2 => u16::from_le_bytes([v[p], v[p + 1]]) as u64,
        4 => u32::from_le_bytes(v[p..p + 4].try_into().unwrap()) as u64,
        _ => u64::from_le_bytes(v[p..p + 8].try_into().unwrap()),
    }
}

#[inline(always)]
pub(super) fn set<const N: usize>(v: &mut B, i: usize, x: u64) {
    v[i * N..i * N + N].copy_from_slice(&x.to_le_bytes()[..N])
}

#[inline(always)]
fn num<const N: usize>(x: u64, u: bool) -> i128 {
    if u {
        return x as i128;
    }
    let s = 64 - N as u32 * 8;
    ((x << s) as i64 >> s) as i128
}

#[inline(always)]
fn fit<const N: usize>(v: i128, u: bool) -> (u64, bool) {
    let bits = N as u32 * 8;
    let (low, high) = if u { (0, (1i128 << bits) - 1) } else { (-(1i128 << (bits - 1)), (1i128 << (bits - 1)) - 1) };
    let r = v.clamp(low, high);
    (r as u64, r != v)
}

macro_rules! sized {
    ($es:expr, $f:ident($($a:expr),*)) => {
        match $es & 15 {
            1 => $f::<1>($($a),*),
            2 => $f::<2>($($a),*),
            4 => $f::<4>($($a),*),
            _ => $f::<8>($($a),*),
        }
    };
}

pub(super) use sized;

#[inline(always)]
fn both<const N: usize>(c: &mut Cpu, o: &Op, f: impl Fn(i128, i128) -> i128) {
    let (x, y, u) = (get(c, o.a), get(c, o.b), o.imm >> 4 & 1 == 1);
    let mut r = [0; 16];
    (0..o.sz as usize / N)
        .for_each(|i| set::<N>(&mut r, i, f(num::<N>(at::<N>(&x, i), u), num::<N>(at::<N>(&y, i), u)) as u64));
    put(c, o, r)
}

#[inline(always)]
fn both_fit<const N: usize>(c: &mut Cpu, o: &Op, to_u: bool, f: impl Fn(i128, i128) -> i128) {
    let (x, y, u) = (get(c, o.a), get(c, o.b), o.imm >> 4 & 1 == 1);
    let (mut r, mut q) = ([0; 16], false);
    for i in 0..o.sz as usize / N {
        let (v, cut) = fit::<N>(f(num::<N>(at::<N>(&x, i), u), num::<N>(at::<N>(&y, i), u)), to_u);
        set::<N>(&mut r, i, v);
        q |= cut
    }
    saturated(c, q);
    put(c, o, r)
}

fn saturated(c: &mut Cpu, q: bool) {
    c.regs.fsr |= (q as u64) << 27
}

macro_rules! both {
    ($($n:ident $f:expr;)*) => {
        $(pub unsafe fn $n(c: &mut Cpu, o: &Op) -> bool {
            sized!(o.imm, both(c, o, $f));
            false
        })*
    };
}
both! {
    halving |a, b| (a + b) >> 1;
    halving_sub |a, b| (a - b) >> 1;
    rhadd |a, b| (a + b + 1) >> 1;
    mul8 |a, b| a.wrapping_mul(b);
}

pub unsafe fn qadd(c: &mut Cpu, o: &Op) -> bool {
    let u = o.imm >> 4 & 1 == 1;
    sized!(o.imm, both_fit(c, o, u, |a, b| a + b));
    false
}

pub unsafe fn qsub(c: &mut Cpu, o: &Op) -> bool {
    let u = o.imm >> 4 & 1 == 1;
    sized!(o.imm, both_fit(c, o, u, |a, b| a - b));
    false
}

pub unsafe fn qmixed(c: &mut Cpu, o: &Op) -> bool {
    fn go<const N: usize>(c: &mut Cpu, o: &Op) {
        let (x, y, u) = (get(c, o.d), get(c, o.a), o.imm >> 4 & 1 == 1);
        let (mut r, mut q) = ([0; 16], false);
        for i in 0..o.sz as usize / N {
            let (v, cut) = fit::<N>(num::<N>(at::<N>(&x, i), u) + num::<N>(at::<N>(&y, i), !u), u);
            set::<N>(&mut r, i, v);
            q |= cut
        }
        saturated(c, q);
        put(c, o, r)
    }
    sized!(o.imm, go(c, o));
    false
}

#[inline(always)]
fn right(a: i128, n: u32, round: bool) -> i128 {
    if n > 65 {
        return if a < 0 && !round { -1 } else { 0 };
    }
    (a + if round && n > 0 { 1 << (n - 1) } else { 0 }) >> n
}

/// Shifts by the signed lowest byte of each lane of b. Bit 5: saturate, bit 6: round.
pub unsafe fn vshl(c: &mut Cpu, o: &Op) -> bool {
    fn go<const N: usize>(c: &mut Cpu, o: &Op) {
        let (x, y) = (get(c, o.a), get(c, o.b));
        let (u, round, fits) = (o.imm >> 4 & 1 == 1, o.imm >> 5 & 1 == 1, o.imm >> 6 & 1 == 1);
        let (mut r, mut q) = ([0; 16], false);
        for i in 0..o.sz as usize / N {
            let (a, n) = (num::<N>(at::<N>(&x, i), u), at::<N>(&y, i) as i8 as i32);
            let v = if n < 0 {
                right(a, -n as u32, round)
            } else if fits {
                let (v, cut) = fit::<N>(if n > 62 && a != 0 { a.signum() << 100 } else { a << n.min(62) }, u);
                q |= cut;
                v as i128
            } else if n >= N as i32 * 8 {
                0
            } else {
                a << n
            };
            set::<N>(&mut r, i, v as u64);
        }
        saturated(c, q);
        put(c, o, r)
    }
    sized!(o.imm, go(c, o));
    false
}

#[inline(always)]
fn paired<const N: usize>(c: &mut Cpu, o: &Op, f: impl Fn(i128, i128) -> i128) {
    let (x, y, u) = (get(c, o.a), get(c, o.b), o.imm >> 4 & 1 == 1);
    let n = o.sz as usize / N;
    let mut r = [0; 16];
    for i in 0..n {
        let (v, k) = if i < n / 2 { (&x, i) } else { (&y, i - n / 2) };
        set::<N>(&mut r, i, f(num::<N>(at::<N>(v, 2 * k), u), num::<N>(at::<N>(v, 2 * k + 1), u)) as u64)
    }
    put(c, o, r)
}

pub unsafe fn pairwise_best(c: &mut Cpu, o: &Op) -> bool {
    if o.imm >> 5 & 1 == 1 {
        sized!(o.imm, paired(c, o, i128::min))
    } else {
        sized!(o.imm, paired(c, o, i128::max))
    }
    false
}

pub unsafe fn pairwise_add(c: &mut Cpu, o: &Op) -> bool {
    sized!(o.imm, paired(c, o, |a, b| a + b));
    false
}

fn carryless(a: u64, b: u64) -> u64 {
    (0..8).filter(|i| b >> i & 1 == 1).fold(0, |p, i| p ^ a << i)
}

pub unsafe fn pmul8(c: &mut Cpu, o: &Op) -> bool {
    let (x, y) = (get(c, o.a), get(c, o.b));
    put(c, o, std::array::from_fn(|i| carryless(x[i] as u64, y[i] as u64) as u8));
    false
}

pub unsafe fn pmull8(c: &mut Cpu, o: &Op) -> bool {
    let (x, y, from) = (get(c, o.a), get(c, o.b), if o.imm == 1 { 8 } else { 0 });
    let mut r = [0; 16];
    (0..8).for_each(|i| set::<2>(&mut r, i, carryless(x[from + i] as u64, y[from + i] as u64)));
    put(c, o, r);
    false
}

pub unsafe fn qdmulh(c: &mut Cpu, o: &Op) -> bool {
    fn go<const N: usize>(c: &mut Cpu, o: &Op) {
        let half = if o.imm >> 5 & 1 == 1 { 1 << (N * 8 - 1) } else { 0 };
        both_fit::<N>(c, o, false, |a, b| (2 * a * b + half) >> (N * 8))
    }
    sized!(o.imm, go(c, o));
    false
}

pub unsafe fn qrdmlah(c: &mut Cpu, o: &Op) -> bool {
    fn go<const N: usize>(c: &mut Cpu, o: &Op) {
        let (x, y, z) = (get(c, o.a), get(c, o.b), get(c, o.d));
        let (mut r, mut q) = ([0; 16], false);
        for i in 0..o.sz as usize / N {
            let p = 2 * num::<N>(at::<N>(&x, i), false) * num::<N>(at::<N>(&y, i), false);
            let s = (num::<N>(at::<N>(&z, i), false) << (N * 8)) + if o.imm >> 5 & 1 == 1 { -p } else { p };
            let (v, cut) = fit::<N>((s + (1 << (N * 8 - 1))) >> (N * 8), false);
            set::<N>(&mut r, i, v);
            q |= cut
        }
        saturated(c, q);
        put(c, o, r)
    }
    sized!(o.imm, go(c, o));
    false
}

/// SQDMULL: bits 5 and 6 select 0 plain, 1 added to d, 2 subtracted from d, and bit 7 the upper
/// halves.
pub unsafe fn qdmull(c: &mut Cpu, o: &Op) -> bool {
    fn go<const N: usize, const W: usize>(c: &mut Cpu, o: &Op) {
        let (x, y, z) = (get(c, o.a), get(c, o.b), get(c, o.d));
        let (n, how) = (o.sz as usize / W, o.imm >> 5 & 3);
        let from = if o.imm >> 7 & 1 == 1 { n } else { 0 };
        let (mut r, mut q) = ([0; 16], false);
        for i in 0..n {
            let (mut v, cut) =
                fit::<W>(2 * num::<N>(at::<N>(&x, from + i), false) * num::<N>(at::<N>(&y, from + i), false), false);
            q |= cut;
            if how != 0 {
                let p = num::<W>(v, false);
                let (s, cut) = fit::<W>(num::<W>(at::<W>(&z, i), false) + if how == 1 { p } else { -p }, false);
                q |= cut;
                v = s
            }
            set::<W>(&mut r, i, v)
        }
        saturated(c, q);
        put(c, o, r)
    }
    if o.imm & 15 == 2 {
        go::<2, 4>(c, o)
    } else {
        go::<4, 8>(c, o)
    }
    false
}

pub unsafe fn count(c: &mut Cpu, o: &Op) -> bool {
    fn go<const N: usize>(c: &mut Cpu, o: &Op) {
        let x = get(c, o.a);
        let mut r = [0; 16];
        let free = 64 - N as u32 * 8;
        for i in 0..o.sz as usize / N {
            let v = at::<N>(&x, i);
            let v = match o.imm >> 5 {
                0 => {
                    let v = num::<N>(v, false) as i64;
                    ((v ^ v >> 63) as u64).leading_zeros() - free - 1
                }
                1 => v.leading_zeros() - free,
                2 => v.count_ones(),
                _ => (v as u8).reverse_bits() as u32,
            };
            set::<N>(&mut r, i, v as u64)
        }
        put(c, o, r)
    }
    sized!(o.imm, go(c, o));
    false
}

unsafe fn alone(c: &mut Cpu, o: &Op, f: impl Fn(i128) -> i128) -> bool {
    let o = &Op { b: o.a, imm: o.imm & 15, ..*o };
    sized!(o.imm, both_fit(c, o, false, |a, _| f(a)));
    false
}

pub unsafe fn qabs(c: &mut Cpu, o: &Op) -> bool {
    alone(c, o, |a| a.abs())
}

pub unsafe fn qneg(c: &mut Cpu, o: &Op) -> bool {
    alone(c, o, |a| -a)
}

pub unsafe fn addlp(c: &mut Cpu, o: &Op) -> bool {
    fn go<const N: usize, const W: usize>(c: &mut Cpu, o: &Op) {
        let (x, z, u) = (get(c, o.a), get(c, o.d), o.imm >> 4 & 1 == 1);
        let mut r = [0; 16];
        for i in 0..o.sz as usize / W {
            let s = num::<N>(at::<N>(&x, 2 * i), u) + num::<N>(at::<N>(&x, 2 * i + 1), u);
            set::<W>(&mut r, i, (s as u64).wrapping_add(if o.imm >> 5 & 1 == 1 { at::<W>(&z, i) } else { 0 }))
        }
        put(c, o, r)
    }
    match o.imm & 15 {
        1 => go::<1, 2>(c, o),
        2 => go::<2, 4>(c, o),
        _ => go::<4, 8>(c, o),
    }
    false
}

#[inline(always)]
fn all<const N: usize>(c: &mut Cpu, o: &Op, to: u8, f: impl Fn(i128, i128) -> i128) {
    let (x, u) = (get(c, o.a), o.imm >> 4 & 1 == 1);
    let v = (1..o.sz as usize / N).fold(num::<N>(at::<N>(&x, 0), u), |v, i| f(v, num::<N>(at::<N>(&x, i), u)));
    put(c, &Op { sz: to, ..*o }, (v as u128).to_le_bytes())
}

pub unsafe fn across_add(c: &mut Cpu, o: &Op) -> bool {
    sized!(o.imm, all(c, o, o.imm as u8 & 15, |a, b| a + b));
    false
}

pub unsafe fn across_long(c: &mut Cpu, o: &Op) -> bool {
    sized!(o.imm, all(c, o, 2 * (o.imm as u8 & 15), |a, b| a + b));
    false
}

pub unsafe fn across_best(c: &mut Cpu, o: &Op) -> bool {
    let to = o.imm as u8 & 15;
    if o.imm >> 5 & 1 == 1 {
        sized!(o.imm, all(c, o, to, i128::min))
    } else {
        sized!(o.imm, all(c, o, to, i128::max))
    }
    false
}

pub unsafe fn shift_round(c: &mut Cpu, o: &Op) -> bool {
    fn go<const N: usize>(c: &mut Cpu, o: &Op) {
        let (x, z, u, n) = (get(c, o.a), get(c, o.d), o.imm >> 4 & 1 == 1, o.imm as u32 >> 8);
        let mut r = [0; 16];
        for i in 0..o.sz as usize / N {
            let v = right(num::<N>(at::<N>(&x, i), u), n, true) as u64;
            set::<N>(&mut r, i, v.wrapping_add(if o.imm >> 5 & 1 == 1 { at::<N>(&z, i) } else { 0 }))
        }
        put(c, o, r)
    }
    sized!(o.imm, go(c, o));
    false
}

pub unsafe fn qshl_imm(c: &mut Cpu, o: &Op) -> bool {
    let (n, to_u) = (o.imm as u32 >> 8, o.imm >> 5 & 1 == 1);
    let o = &Op { b: o.a, ..*o };
    sized!(o.imm, both_fit(c, o, to_u, |a, _| a << n));
    false
}

/// Narrowing right shift by bits 8 and above. Bit 4: a is unsigned, bit 5: the result is unsigned,
/// bit 6: write the upper half of d, bit 7: round.
pub unsafe fn qnarrow(c: &mut Cpu, o: &Op) -> bool {
    fn go<const N: usize, const W: usize>(c: &mut Cpu, o: &Op) {
        let (x, z) = (get(c, o.a), get(c, o.d));
        let (u, to_u, high, round, n) =
            (o.imm >> 4 & 1 == 1, o.imm >> 5 & 1 == 1, o.imm >> 6 & 1 == 1, o.imm >> 7 & 1 == 1, o.imm as u32 >> 8);
        let (mut r, mut q) = ([0; 8], false);
        for i in 0..o.sz as usize / N {
            let (v, cut) = fit::<N>(right(num::<W>(at::<W>(&x, i), u), n, round), to_u);
            r[i * N..i * N + N].copy_from_slice(&v.to_le_bytes()[..N]);
            q |= cut
        }
        saturated(c, q);
        half(c, o, high, z, r)
    }
    match o.imm & 15 {
        1 => go::<1, 2>(c, o),
        2 => go::<2, 4>(c, o),
        _ => go::<4, 8>(c, o),
    }
    false
}

pub(super) fn half(c: &mut Cpu, o: &Op, high: bool, old: B, v: [u8; 8]) {
    let mut r = [0; 16];
    if high {
        r[..8].copy_from_slice(&old[..8]);
        r[8..].copy_from_slice(&v)
    } else {
        r[..8].copy_from_slice(&v)
    }
    put(c, &Op { sz: 16, ..*o }, r)
}

fn bytes_of(o: &Op) -> (impl Fn(u8) -> i32, impl Fn(u8) -> i32) {
    let one = |u: bool| move |v: u8| if u { v as i32 } else { v as i8 as i32 };
    (one(o.imm >> 4 & 1 == 1), one(o.imm >> 5 & 1 == 1))
}

pub unsafe fn dot(c: &mut Cpu, o: &Op) -> bool {
    let (x, y, mut z) = (get(c, o.a), get(c, o.b), get(c, o.d));
    let (f, g) = bytes_of(o);
    for i in 0..4 {
        let s: i32 = (4 * i..4 * i + 4).map(|k| f(x[k]) * g(y[k])).sum();
        let v = (at::<4>(&z, i) as i32).wrapping_add(s);
        set::<4>(&mut z, i, v as u64)
    }
    put(c, o, z);
    false
}

pub unsafe fn mmla(c: &mut Cpu, o: &Op) -> bool {
    let (x, y, mut z) = (get(c, o.a), get(c, o.b), get(c, o.d));
    let (f, g) = bytes_of(o);
    for i in 0..4 {
        let s: i32 = (0..8).map(|k| f(x[i / 2 * 8 + k]) * g(y[i % 2 * 8 + k])).sum();
        let v = (at::<4>(&z, i) as i32).wrapping_add(s);
        set::<4>(&mut z, i, v as u64)
    }
    put(c, o, z);
    false
}

fn look(c: &Cpu, o: &Op, mut r: B) -> B {
    let (x, y, at) = (get(c, o.a), get(c, o.c), get(c, o.b));
    let from = (o.imm as usize & 15) * 16;
    for i in 0..16 {
        match (at[i] as usize).wrapping_sub(from) {
            k @ 0..=15 => r[i] = x[k],
            k @ 16..=31 if o.imm >> 4 & 1 == 1 => r[i] = y[k - 16],
            _ => {}
        }
    }
    r
}

pub unsafe fn tbl(c: &mut Cpu, o: &Op) -> bool {
    let r = look(c, o, [0; 16]);
    put(c, o, r);
    false
}

pub unsafe fn tbx(c: &mut Cpu, o: &Op) -> bool {
    let r = look(c, o, get(c, o.d));
    put(c, o, r);
    false
}

pub unsafe fn pick3(c: &mut Cpu, o: &Op) -> bool {
    let all = [get(c, o.a), get(c, o.b), get(c, o.c)];
    let (es, first) = (o.imm as usize & 15, o.imm as usize >> 4);
    let r = std::array::from_fn(|i| {
        let p = (i / es * 3 + first) * es + i % es;
        if i < o.sz as usize {
            all[p / 16][p % 16]
        } else {
            0
        }
    });
    put(c, o, r);
    false
}

pub unsafe fn weave3(c: &mut Cpu, o: &Op) -> bool {
    let all = [get(c, o.a), get(c, o.b), get(c, o.c)];
    let (es, part) = (o.imm as usize & 15, o.imm as usize >> 4);
    let r = std::array::from_fn(|i| {
        let p = part * 16 + i;
        let e = p / es;
        let at = e / 3 * es + p % es;
        if at < o.sz as usize {
            all[e % 3][at]
        } else {
            0
        }
    });
    put(c, &Op { sz: 16, ..*o }, r);
    false
}

pub unsafe fn rbit(c: &mut Cpu, o: &Op) -> bool {
    let v = reg!(c, o.a);
    reg!(c, o.d) = if o.sz == 8 { v.reverse_bits() } else { (v as u32).reverse_bits() as u64 };
    false
}

pub unsafe fn crc32(c: &mut Cpu, o: &Op) -> bool {
    const fn table(poly: u32) -> [u32; 256] {
        let mut t = [0; 256];
        let mut i = 0;
        while i < 256 {
            let mut v = i as u32;
            let mut k = 0;
            while k < 8 {
                v = v >> 1 ^ if v & 1 == 1 { poly } else { 0 };
                k += 1;
            }
            t[i] = v;
            i += 1;
        }
        t
    }

    static T: [[u32; 256]; 2] = [table(0xedb8_8320), table(0x82f6_3b78)];
    let t = &T[o.imm as usize >> 2 & 1];
    let v = reg!(c, o.b).to_le_bytes();
    reg!(c, o.d) =
        v[..1 << (o.imm & 3)].iter().fold(reg!(c, o.a) as u32, |s, b| s >> 8 ^ t[(s as u8 ^ b) as usize]) as u64;
    false
}
