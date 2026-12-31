//! Vector arithmetic on 128-bit numbers with element 0 at the top.

use super::*;
use crate::cpu::V;

pub(super) fn wide(c: &Cpu, r: u8) -> u128 {
    let v = &c.regs.v[r as usize].0;
    (v[1] as u128) << 64 | v[0] as u128
}

pub(super) fn put_wide(c: &mut Cpu, r: u8, v: u128) {
    c.regs.v[r as usize] = V([v as u64, (v >> 64) as u64, 0, 0])
}

pub(super) fn at(v: u128, w: u32, i: u32) -> u64 {
    (v >> (128 - w * (i + 1))) as u64 & !0 >> (64 - w)
}

pub(super) fn signed(v: u64, w: u32) -> i64 {
    (v << (64 - w)) as i64 >> (64 - w)
}

fn each(w: u32, f: impl Fn(u32) -> u64) -> u128 {
    if w == 64 {
        return (f(0) as u128) << 64 | f(1) as u128;
    }
    (0..128 / w).fold(0, |v, i| v << w | (f(i) & !0 >> (64 - w)) as u128)
}

fn two(w: u32, x: u128, y: u128, f: impl Fn(u64, u64) -> u64) -> u128 {
    each(w, |i| f(at(x, w, i), at(y, w, i)))
}

fn widen(w: u32, x: u128, y: u128, odd: u32, f: impl Fn(u64, u64) -> u64) -> u128 {
    let h = w / 2;
    each(w, |i| f(at(x, h, 2 * i + odd), at(y, h, 2 * i + odd)))
}

fn clmul(a: u64, b: u64) -> u128 {
    (0..64).filter(|i| b >> i & 1 == 1).fold(0, |v, i| v ^ (a as u128) << i)
}

pub(super) const IN: u32 = 8;
pub(super) const RT: u32 = 4;
pub(super) const ZS: u32 = 2;
pub(super) const CS: u32 = 1;

/// Result of a string search: the byte index of the first match (16 for none) in byte 7, and the
/// condition code. `hit` and `zero` are element indices.
fn found(w: u32, hit: Option<u32>, zero: Option<u32>) -> (u128, u64) {
    let first = hit.into_iter().chain(zero).min().map_or(16, |i| i * w / 8);
    let cc = match (hit, zero) {
        (None, None) => 3,
        (Some(_), None) => 1,
        (Some(h), Some(z)) if h < z => 2,
        _ => 0,
    };
    ((first as u128) << 64, cc)
}

fn any_of(w: u32, x: u128, m: u32, f: impl Fn(u64) -> bool) -> (u128, u64) {
    let n = 128 / w;
    let yes = |i: u32| f(at(x, w, i)) != (m & IN != 0);
    let zero = (0..n).find(|i| m & ZS != 0 && at(x, w, *i) == 0);
    let (v, cc) = found(w, (0..n).find(|i| yes(*i)), zero);
    if m & RT != 0 {
        (each(w, |i| if yes(i) { !0 } else { 0 }), cc)
    } else {
        (v, cc)
    }
}

fn text(op: u8, w: u32, m: u32, x: u128, y: u128, z: u128) -> (u128, u64) {
    let n = 128 / w;
    let zero = (0..n).find(|i| at(x, w, *i) == 0);
    match op {
        0x80 => found(w, (0..n).find(|i| at(x, w, *i) == at(y, w, *i)), zero.filter(|_| m & ZS != 0)),
        0x81 => {
            let other = (0..n).find(|i| at(x, w, *i) != at(y, w, *i));
            let zero = zero.filter(|z| m & ZS != 0 && other.is_none_or(|o| *z < o));
            let first = zero.or(other).map_or(16, |i| i * w / 8);
            let cc = match (zero, other) {
                (Some(_), _) => 0,
                (None, Some(o)) => 1 + (at(x, w, o) > at(y, w, o)) as u64,
                _ => 3,
            };
            ((first as u128) << 64, cc)
        }
        0x82 => any_of(w, x, m, |e| (0..n).any(|i| at(y, w, i) == e)),
        0x8a => any_of(w, x, m, |e| {
            let fits = |i: u32| {
                let (limit, how) = (at(y, w, i), at(z, w, i) >> (w - 3));
                let o = e.cmp(&limit);
                how & [2, 4, 1][(o as i8 + 1) as usize] != 0
            };
            (0..n / 2).any(|i| fits(2 * i) && fits(2 * i + 1))
        }),
        0x5c => match zero {
            Some(i) => (if i == 0 { 0 } else { x & !0 << (128 - i * w) }, 0),
            None => (x, 3),
        },
        _ => {
            let mut len = (at(z, 8, 7) as u32).min(16) * 8 / w;
            let mut end = n;
            if m & ZS != 0 {
                len = (0..len).find(|i| at(y, w, *i) == 0).unwrap_or(len);
                end = zero.unwrap_or(n)
            }
            let stopped = m & ZS != 0 && zero.is_some();
            let none = (16u128 << 64, stopped as u64);
            if len == 0 {
                return (0, 2);
            }
            for i in 0..end {
                let k = len.min(end - i);
                if (0..k).any(|j| at(x, w, i + j) != at(y, w, j)) {
                    continue;
                }
                if k == len {
                    return ((i as u128 * w as u128 / 8) << 64, 2);
                }
                if stopped {
                    return none;
                }
                return ((i as u128 * w as u128 / 8) << 64, 3);
            }
            none
        }
    }
}

/// Shifts the whole register. Every byte of y holds the bit count for its byte, and bits are shifted
/// in from the adjacent byte.
fn bit_shift(op: u8, x: u128, y: u128) -> u128 {
    let fill = if op == 0x7e && x >> 127 == 1 { 0xff } else { 0 };
    each(8, |i| {
        let n = at(y, 8, i) & 7;
        if op == 0x74 {
            let right = if i < 15 { at(x, 8, i + 1) } else { 0 };
            (at(x, 8, i) << 8 | right) << n >> 8
        } else {
            let left = if i > 0 { at(x, 8, i - 1) } else { fill };
            (left << 8 | at(x, 8, i)) >> n
        }
    })
}

fn calculate(op: u8, es: u32, m: u32, x: u128, y: u128, z: u128) -> (u128, u64) {
    let w = 8 << es;
    let q = es == 4;
    let part = |v: u64| signed(v, w.min(64));
    let mask = !0u64 >> (64 - w.min(64));
    let v = match op {
        0xf3 => x.wrapping_add(y),
        0xf7 => x.wrapping_sub(y),
        0xf1 if q => x.checked_add(y).is_none() as u128,
        0xf1 => two(w, x, y, |a, b| (b > mask - a) as u64),
        0xf5 if q => (x >= y) as u128,
        0xf5 => two(w, x, y, |a, b| (a >= b) as u64),
        0xbb => x.wrapping_add(y).wrapping_add(z & 1),
        0xbf => x.wrapping_add(!y).wrapping_add(z & 1),
        0xb9 | 0xbd => {
            let y = if op == 0xbd { !y } else { y };
            let (s, a) = x.overflowing_add(y);
            (a || s.overflowing_add(z & 1).1) as u128
        }
        0xf0 => two(w, x, y, |a, b| ((a as u128 + b as u128 + 1) >> 1) as u64),
        0xf2 => two(w, x, y, |a, b| ((part(a) as i128 + part(b) as i128 + 1) >> 1) as u64),
        0xfc => two(w, x, y, |a, b| a.min(b)),
        0xfd => two(w, x, y, |a, b| a.max(b)),
        0xfe => two(w, x, y, |a, b| part(a).min(part(b)) as u64),
        0xff => two(w, x, y, |a, b| part(a).max(part(b)) as u64),
        0xf8 => two(w, x, y, |a, b| if a == b { !0 } else { 0 }),
        0xf9 => two(w, x, y, |a, b| if a > b { !0 } else { 0 }),
        0xfb => two(w, x, y, |a, b| if part(a) > part(b) { !0 } else { 0 }),
        0x70 => two(w, x, y, |a, b| a << (b & (w as u64 - 1))),
        0x78 => two(w, x, y, |a, b| a >> (b & (w as u64 - 1))),
        0x7a => two(w, x, y, |a, b| (part(a) >> (b & (w as u64 - 1))) as u64),
        0x73 | 0x72 => {
            let turn = |a: u64, n: u64| {
                let n = n & (w as u64 - 1);
                if n == 0 {
                    a
                } else {
                    a << n | a >> (w as u64 - n)
                }
            };
            if op == 0x73 {
                two(w, x, y, turn)
            } else {
                each(w, |i| turn(at(x, w, i), m as u64)) & y | z & !y
            }
        }
        0x74 | 0x7c | 0x7e => bit_shift(op, x, y),
        0x75 | 0x7d | 0x7f => {
            let n = (at(y, 8, 7) >> 3 & 15) as u32 * 8;
            match op {
                0x75 => x << n,
                0x7d => x >> n,
                _ => (x as i128 >> n) as u128,
            }
        }
        0x77 => join(x, y, m * 8),
        0x86 => join(x, y, m & 7),
        0x87 if m & 7 == 0 => y,
        0x87 => x << (128 - (m & 7)) | y >> (m & 7),
        0x85 => {
            let bit = |i: u32| {
                let n = at(y, 8, i) as u32;
                if n < 128 {
                    (x >> (127 - n)) as u64 & 1
                } else {
                    0
                }
            };
            (0..16).fold(0u128, |v, i| v << 1 | bit(i) as u128) << 64
        }
        0x8c => each(8, |i| {
            let n = at(z, 8, i) as u32 & 31;
            if n < 16 {
                at(x, 8, n)
            } else {
                at(y, 8, n - 16)
            }
        }),
        0xa1 | 0xa9 => {
            let more = |i: u32| if op == 0xa9 { at(z, w, i) } else { 0 };
            each(w, |i| ((at(x, w, i) as u128 * at(y, w, i) as u128 + more(i) as u128) >> w) as u64)
        }
        0xa3 | 0xab => {
            let more = |i: u32| if op == 0xab { part(at(z, w, i)) } else { 0 };
            each(w, |i| ((part(at(x, w, i)) as i128 * part(at(y, w, i)) as i128 + more(i) as i128) >> w) as u64)
        }
        0xa2 => two(w, x, y, u64::wrapping_mul),
        0xaa => each(w, |i| at(x, w, i).wrapping_mul(at(y, w, i)).wrapping_add(at(z, w, i))),
        0xa4 | 0xa5 => widen(2 * w, x, y, op as u32 & 1, |a, b| a * b),
        0xa6 | 0xa7 => widen(2 * w, x, y, op as u32 & 1, |a, b| (part(a) * part(b)) as u64),
        0xac..=0xaf => {
            let (v, _) = calculate(op - 8, es, 0, x, y, 0);
            two(2 * w, v, z, u64::wrapping_add)
        }
        0xb8 => {
            let part = |v: u128, i: u32| at(v, 64, i) as u128 & ((1 << 56) - 1);
            let (a, b) = (part(x, 0) * part(y, 0), part(x, 1) * part(y, 1));
            (a << (m >> 3 & 1)).wrapping_add(b << (m >> 2 & 1)).wrapping_add(z)
        }
        0xb4 | 0xbc => {
            let v = match es {
                3 => clmul(at(x, 64, 0), at(y, 64, 0)) ^ clmul(at(x, 64, 1), at(y, 64, 1)),
                _ => {
                    widen(2 * w, x, y, 0, |a, b| clmul(a, b) as u64) ^ widen(2 * w, x, y, 1, |a, b| clmul(a, b) as u64)
                }
            };
            if op == 0xbc {
                v ^ z
            } else {
                v
            }
        }
        0x64 | 0x65 => {
            let to = if op == 0x64 { 32 } else { 64 };
            let n = to / w;
            each(to, |i| (0..n).fold(at(y, w, n * i + n - 1), |s, j| s.wrapping_add(at(x, w, n * i + j))))
        }
        0x67 => (0..128 / w).fold(y & mask as u128, |s, i| s + at(x, w, i) as u128),
        0x66 => {
            let s = (0..4).fold(at(y, 32, 1), |s, i| s + at(x, 32, i));
            let s = (s >> 32) + (s & 0xffff_ffff);
            ((s >> 32) + (s & 0xffff_ffff)) as u32 as u128 * (1 << 64)
        }
        0x50 => each(w, |i| at(x, w, i).count_ones() as u64),
        0x52 => each(w, |i| at(x, w, i).trailing_zeros().min(w) as u64),
        0x53 => each(w, |i| (at(x, w, i).leading_zeros() + w - 64) as u64),
        0x5f => each(64, |i| part(at(x, w, (i + 1) * 64 / w - 1)) as u64),
        0xde => each(w, |i| at(x, w, i).wrapping_neg()),
        0xdf => each(w, |i| part(at(x, w, i)).wrapping_abs() as u64),
        0x94 | 0x95 | 0x97 => {
            let h = w / 2;
            let n = 128 / w;
            let from = |i: u32| if i < n { at(x, w, i) } else { at(y, w, i - n) };
            let (lo, hi) = (-(1i64 << (h - 1)), (1i64 << (h - 1)) - 1);
            let cut = |v: u64| match op {
                0x94 => v,
                0x95 => v.min(!0 >> (64 - h)),
                _ => part(v).clamp(lo, hi) as u64 & mask,
            };
            let lost = (0..2 * n).filter(|i| op != 0x94 && cut(from(*i)) != from(*i)).count() as u32;
            return (
                each(h, |i| cut(from(i))),
                if lost == 0 {
                    0
                } else if lost < 2 * n {
                    1
                } else {
                    3
                },
            );
        }
        _ => return text(op, w, m, x, y, z),
    };
    (v, 0)
}

fn join(x: u128, y: u128, n: u32) -> u128 {
    if n == 0 {
        x
    } else {
        x << n | y >> (128 - n)
    }
}

pub(super) fn how(op: u32, es: u32, m: u32, cc: bool) -> i64 {
    (op | es << 8 | (cc as u32) << 12 | m << 16) as i64
}

pub unsafe fn v_calc(c: &mut Cpu, o: &Op) -> bool {
    let i = o.imm as u32;
    let (r, cc) = calculate(i as u8, i >> 8 & 15, i >> 16, wide(c, o.a), wide(c, o.b), wide(c, o.c));
    if i >> 12 & 1 == 1 {
        c.regs.fsr = cc
    }
    put_wide(c, o.d, r);
    false
}

pub unsafe fn v_shift(c: &mut Cpu, o: &Op) -> bool {
    let i = o.imm as u32;
    let (es, n) = (i >> 8 & 15, reg!(c, o.b).wrapping_add(o.imm as u64 >> 16));
    let y = each(8 << es, |_| n);
    let (r, _) = calculate(i as u8 | 0x40, es, 0, wide(c, o.a), y, 0);
    put_wide(c, o.d, r);
    false
}

pub unsafe fn v_test(c: &mut Cpu, o: &Op) -> bool {
    let (x, m) = (wide(c, o.a), wide(c, o.b));
    reg!(c, o.d) = if x & m == 0 {
        0
    } else if x & m == m {
        3
    } else {
        1
    };
    false
}

pub unsafe fn v_get(c: &mut Cpu, o: &Op) -> bool {
    let w = 8u32 << o.sz;
    let n = reg!(c, o.b).wrapping_add(o.imm as u64) as u32 & (128 / w - 1);
    reg!(c, o.d) = at(wide(c, o.a), w, n);
    false
}

pub unsafe fn v_put(c: &mut Cpu, o: &Op) -> bool {
    let w = 8u32 << o.sz;
    let n = reg!(c, o.b).wrapping_add(o.imm as u64) as u32 & (128 / w - 1);
    let (m, s) = (!0u64 >> (64 - w), 128 - w * (n + 1));
    let v = wide(c, o.d) & !((m as u128) << s) | ((reg!(c, o.a) & m) as u128) << s;
    put_wide(c, o.d, v);
    false
}

pub unsafe fn v_swap(c: &mut Cpu, o: &Op) -> bool {
    let v = &c.regs.v[o.a as usize].0;
    let f = |v: u64| match o.sz {
        1 => (v & 0xff00_ff00_ff00_ff00) >> 8 | (v & 0x00ff_00ff_00ff_00ff) << 8,
        2 => v.swap_bytes().rotate_left(32),
        _ => v.swap_bytes(),
    };
    c.regs.v[o.d as usize] = V([f(v[0]), f(v[1]), 0, 0]);
    false
}

/// Loads and stores with a length. a: address, b: length register, d: vector register, imm: 0
/// left-aligned, 1 right-aligned, 2 several registers, plus 4 for a store, and from bit 8 on a value
/// added to b.
pub unsafe fn v_mem(c: &mut Cpu, o: &Op) -> bool {
    let r = with_length(c, o);
    end(c, r)
}

fn with_length(c: &mut Cpu, o: &Op) -> Res {
    let (from, store) = (address(c, o.a), o.imm & 4 != 0);
    if o.imm & 3 == 2 {
        let n = (o.imm >> 8 & 255) as usize;
        let mut b = [0; 256];
        let place = |i: usize| super::super::vr(((o.imm >> 16) as usize + i) as u8 & 31);
        if store {
            for i in 0..n {
                b[16 * i..16 * i + 16].copy_from_slice(&wide(c, place(i)).to_be_bytes())
            }
            return c.write(from, &b[..16 * n]);
        }
        c.read(from, &mut b[..16 * n])?;
        for i in 0..n {
            let v = u128::from_be_bytes(b[16 * i..16 * i + 16].try_into().unwrap());
            put_wide(c, place(i), v)
        }
        return Ok(());
    }
    let n = (c.regs.r[o.b as usize] as u32 as u64 + (o.imm as u64 >> 8) + 1).min(16) as usize;
    let right = o.imm & 1 == 1;
    let part = if right { 16 - n..16 } else { 0..n };
    if store {
        let b = wide(c, o.d).to_be_bytes();
        return c.write(from, &b[part]);
    }
    let mut b = [0; 16];
    c.read(from, &mut b[part])?;
    put_wide(c, o.d, u128::from_be_bytes(b));
    Ok(())
}

pub unsafe fn v_gather(c: &mut Cpu, o: &Op) -> bool {
    let (i, w) = ((o.imm >> 13) as u32 & 3, if o.imm >> 16 & 1 == 1 { 64 } else { 32 });
    let from =
        (c.regs.r[o.a as usize].wrapping_add(o.imm as u64 & 0xfff).wrapping_add(at(wide(c, o.b), w, i))) & mask_of(c);
    let n = w as usize / 8;
    let r = if o.imm >> 17 & 1 == 1 {
        let v = at(wide(c, o.d), w, i);
        write_num(c, from, v, n)
    } else {
        read_num(c, from, n).map(|v| {
            let (m, s) = (!0u64 >> (64 - w), 128 - w * (i + 1));
            let v = wide(c, o.d) & !((m as u128) << s) | (v as u128) << s;
            put_wide(c, o.d, v)
        })
    };
    end(c, r)
}
