//! Vendor extensions: Loongson 2E and 2F, NEC VR5400.

use super::*;

/// Loongson multimedia instructions on 8-byte vectors in floating point registers. imm: bits 0 to 3
/// function, from bit 4 on the format field minus 24.
pub unsafe fn x_mmi(c: &mut Cpu, o: &Op) -> bool {
    let (a, b) = (c.regs.v[o.a as usize].0[0], c.regs.v[o.b as usize].0[0]);
    let (f, k) = (o.imm as u32 & 15, o.imm as u32 >> 4);
    let s = |v: u64, n: u32| ((v << (64 - n)) as i64) >> (64 - n);
    let low = |n: u32| if n == 64 { !0 } else { (1u64 << n) - 1 };
    let part = |v: u64, n: u32, i: u32| v >> (i * n) & low(n);
    let each = |n: u32, f: &dyn Fn(u64, u64) -> u64| {
        (0..64 / n).map(|i| (f(part(a, n, i), part(b, n, i)) & low(n)) << (i * n)).sum::<u64>()
    };
    let clamp = |v: i64, lo: i64, hi: i64| v.clamp(lo, hi) as u64;
    let pack = |n: u32, lo: i64, hi: i64| {
        let count = 64 / n;
        (0..2 * count)
            .map(|i| {
                (clamp(s(part(if i < count { a } else { b }, n, i % count), n), lo, hi) & low(n / 2)) << (i * n / 2)
            })
            .sum::<u64>()
    };
    let mix = |n: u32, from: u32| {
        (0..32 / n)
            .map(|i| part(a, n, i + from) << (2 * i * n) | part(b, n, i + from) << ((2 * i + 1) * n))
            .sum::<u64>()
    };
    let ones = |v: bool| if v { !0 } else { 0 };
    let by = b & 0x7f;
    let shift = |n: u32, f: &dyn Fn(u64) -> u64| if by >= n as u64 { 0 } else { each(n, &|x, _| f(x)) };
    let r = match (f, k) {
        (0 | 1, 0 | 1 | 4 | 5) => {
            let n = if k < 4 { 16 } else { 8 };
            each(n, &|x, y| {
                let sign = k & 1 == 0;
                let (x, y) = if sign { (s(x, n), s(y, n)) } else { (x as i64, y as i64) };
                let v = if f == 0 { x + y } else { x - y };
                if sign {
                    clamp(v, -(1 << (n - 1)), (1 << (n - 1)) - 1)
                } else {
                    clamp(v, 0, low(n) as i64)
                }
            })
        }
        (0, _) => each([16, 32, 0, 0, 8, 64][k as usize - 2], &|x, y| x.wrapping_add(y)),
        (1, _) => each([16, 32, 0, 0, 8, 64][k as usize - 2], &|x, y| x.wrapping_sub(y)),
        (2, 0) => (0..4).map(|i| part(a, 16, (b >> (2 * i)) as u32 & 3) << (16 * i)).sum(),
        (2, 1) => pack(32, -0x8000, 0x7fff),
        (2, 2) => pack(16, -0x80, 0x7f),
        (2, 3) => pack(16, 0, 0xff),
        (2, 4) => a ^ b,
        (2, 5) => !(a | b),
        (2, 6) => a & b,
        (2, _) => !a & b,
        (3, 0) => mix(16, 0),
        (3, 1) => mix(16, 2),
        (3, 2) => mix(8, 0),
        (3, 3) => mix(8, 4),
        (3, _) => a & !(0xffff << (16 * (k - 4))) | (b & 0xffff) << (16 * (k - 4)),
        (8, 0) => each(16, &|x, y| x + y + 1 >> 1),
        (8, 1) => each(8, &|x, y| x + y + 1 >> 1),
        (8, 2) => each(16, &|x, y| s(x, 16).max(s(y, 16)) as u64),
        (8, 3) => each(16, &|x, y| s(x, 16).min(s(y, 16)) as u64),
        (8, 4) => each(8, &|x, y| x.max(y)),
        (8, _) => each(8, &|x, y| x.min(y)),
        (9, _) => {
            let n = 32 >> (k >> 1);
            each(n, &|x, y| ones(if k & 1 == 0 { x == y } else { s(x, n) > s(y, n) }))
        }
        (10, 0) => shift(32, &|x| x << by),
        (10, 1) => shift(16, &|x| x << by),
        (10, 2) => each(16, &|x, y| x.wrapping_mul(y)),
        (10, 3) => each(16, &|x, y| (s(x, 16) * s(y, 16) >> 16) as u64),
        (10, 4) => part(a, 32, 0) * part(b, 32, 0),
        (10, _) => each(16, &|x, y| x * y >> 16),
        (11, 0) => shift(32, &|x| x >> by),
        (11, 1) => shift(16, &|x| x >> by),
        (11, 2) => each(32, &|x, _| (s(x, 32) >> by.min(31)) as u64),
        (11, 3) => each(16, &|x, _| (s(x, 16) >> by.min(15)) as u64),
        (11, 4) => a & 0xffff_ffff | b << 32,
        (11, _) => a >> 32 | b >> 32 << 32,
        (12, 0) => (a as i32).wrapping_add(b as i32) as i64 as u64,
        (12, 1) => a | b,
        (12, 2) => {
            let Some(v) = (a as i32).checked_add(b as i32) else {
                c.fault = Some(Fault::Overflow);
                return true;
            };
            v as i64 as u64
        }
        (12, 3) => a.wrapping_add(b),
        (13, 0) => (a as i32).wrapping_sub(b as i32) as i64 as u64,
        (13, 1) => each(8, &|x, y| x.abs_diff(y)),
        (13, 2) => {
            let Some(v) = (a as i32).checked_sub(b as i32) else {
                c.fault = Some(Fault::Overflow);
                return true;
            };
            v as i64 as u64
        }
        (13, 3) => a.wrapping_sub(b),
        (14, 0) => (a << (by & 31)) as i32 as i64 as u64,
        (14, 1) => a << (by & 63),
        (14, 2) => part(a, 16, b as u32 & 3),
        (14, 3) => {
            let p = |i| s(part(a, 16, i), 16) * s(part(b, 16, i), 16);
            (p(0) + p(1)) as u32 as u64 | ((p(2) + p(3)) as u32 as u64) << 32
        }
        (15, 0) => (a as u32 >> (by & 31)) as i32 as i64 as u64,
        (15, 1) => a >> (by & 63),
        (15, 2) => (a as i32 >> (by & 31)) as i64 as u64,
        (15, 3) => (a as i64 >> (by & 63)) as u64,
        (15, 4) => (0..8).map(|i| part(a, 8, i)).sum(),
        _ => (0..8).map(|i| part(a, 8, i) >> 7 << i).sum(),
    };
    c.regs.v[o.d as usize].0[0] = r;
    false
}

pub unsafe fn x_compare(c: &mut Cpu, o: &Op) -> bool {
    let (a, b) = (c.regs.v[o.a as usize].0[0], c.regs.v[o.b as usize].0[0]);
    let order = if o.imm & 4 != 0 { (a as i64).cmp(&(b as i64)) } else { a.cmp(&b) };
    reg!(c, o.d) = match o.imm & 3 {
        0 => order.is_eq(),
        1 => order.is_lt(),
        _ => order.is_le(),
    } as u64;
    false
}

pub fn cop2(l: &mut Lifter, w: u32) -> Done {
    if l.feat & feat::LOONGSON_F == 0 || l.mode & own::NO_FP != 0 {
        return raise(l, why::NO_UNIT);
    }
    let (k, t, s, d, f) = (w >> 21 & 31, w >> 16 & 31, w >> 11 & 31, w >> 6 & 31, w & 63);
    let (vd, va, vb) = (vr(d as u8), vr(s as u8), vr(t as u8));
    if k < 24 || !matches!(f, 0..=3 | 8..=15) || f >= 8 && k >= 30 || l.mode & own::FR == 0 {
        return invalid(l);
    }
    let k = k - 24;
    if matches!((f, k), (12..=14, 4 | 5)) {
        let how = (f - 12) | if k == 5 { 4 } else { 0 };
        l.call(F::x_compare.number(), crate::arch::RVV, T0, va, vb, how as i64);
        let cc = d as i64 >> 2;
        l.opi(K::Shl, 8, T0, T0, cc);
        l.opi(K::And, 8, T1, FCC, !(1 << cc));
        l.op(K::Or, 8, FCC, T1, T0);
        return Done::Next;
    }
    l.call(F::x_mmi.number(), arg::of(arg::VV, arg::V, arg::V, arg::NO), vd, va, vb, (f | k << 4) as i64).im = true;
    Done::Next
}

fn loongson(l: &mut Lifter, w: u32, k: u32) -> Done {
    let (a, b, d) = (rd(w >> 21 & 31), rd(w >> 16 & 31), wr(w >> 11 & 31));
    let sz = if k & 8 != 0 { 8 } else { 4 };
    if sz > l.word() || w >> 6 & 31 != 0 {
        return invalid(l);
    }
    if k & 3 == 0 {
        l.op(K::Mul, sz, T0, a, b);
    } else {
        divide(l, sz, k & 4 == 0, a, b);
        l.is_imm(4, sz, T2, b, 0);
        l.pick(8, T0, T2, ZERO, if k & 3 == 1 { T0 } else { T1 });
    }
    if sz == 4 {
        w32(l, d, T0)
    } else {
        l.op(K::Mov, 8, d, T0, ZERO);
    }
    Done::Next
}

pub fn loongson_e(l: &mut Lifter, w: u32) -> Option<Done> {
    let k = match w & 63 {
        0x18 => 0,
        0x19 => 4,
        0x1a => 1,
        0x1b => 5,
        0x1c => 8,
        0x1d => 12,
        0x1e => 9,
        0x1f => 13,
        0x22 => 2,
        0x23 => 6,
        0x26 => 10,
        0x27 => 14,
        _ => return None,
    };
    Some(loongson(l, w, k))
}

pub fn special2(l: &mut Lifter, w: u32) -> Done {
    if l.feat & feat::LOONGSON_F == 0 {
        return invalid(l);
    }
    let k = match w & 63 {
        0x10 => 0,
        0x11 => 8,
        0x12 => 4,
        0x13 => 12,
        0x14 => 1,
        0x15 => 9,
        0x16 => 5,
        0x17 => 13,
        0x1c => 2,
        0x1d => 10,
        0x1e => 6,
        0x1f => 14,
        _ => return invalid(l),
    };
    loongson(l, w, k)
}

pub fn vr54(l: &mut Lifter, w: u32) -> Done {
    let (a, b, d, k) = (rd(w >> 21 & 31), rd(w >> 16 & 31), wr(w >> 11 & 31), w >> 6 & 31);
    if k & 1 == 0 || k > 15 {
        return invalid(l);
    }
    let signed = w & 1 == 0;
    if k & 4 == 0 {
        l.movi(HI, 0);
        l.movi(LO, 0);
    }
    madd(l, signed, k & 2 != 0, a, b);
    l.op(K::Mov, l.bits as u8 / 8, d, if k & 8 != 0 { HI } else { LO }, ZERO);
    Done::Next
}

pub fn memory2(l: &mut Lifter, _: u32) -> Done {
    raise(l, why::NO_UNIT)
}
