//! Vectors and floating point, chapter C4 of the manual, "Data Processing -- Scalar Floating-Point
//! and Advanced SIMD".
//!
//! The imm of a helper holds the lane size in the lower 4 bits, bit 4 for unsigned, and its own
//! fields above. `sz` is the size of the result, and everything beyond it is zeroed.

use super::*;
use crate::arch::{RV, VR, VV, VVV, VVVV};
use crate::vec::VOp;

pub fn v2(l: &mut Lifter, op: VOp, d: u8, a: u8, b: u8) {
    vi2(l, op, d, a, b, 0)
}

fn vi2(l: &mut Lifter, op: VOp, d: u8, a: u8, b: u8, imm: i64) {
    let o = l.op(K::V, 16, d, a, b);
    (o.v, o.fl, o.c, o.imm) = (op as u16, 1, a, imm);
}

fn vi(l: &mut Lifter, op: VOp, d: u8, a: u8, imm: i64) {
    vi2(l, op, d, a, a, imm)
}

pub fn zero(l: &mut Lifter, d: u8) {
    v2(l, VOp::Xor, d, d, d)
}

fn ones(l: &mut Lifter, d: u8) {
    v2(l, VOp::Eqb, d, d, d)
}

fn not(l: &mut Lifter, d: u8, a: u8, t: u8) {
    ones(l, t);
    v2(l, VOp::Xor, d, a, t)
}

fn constant(l: &mut Lifter, d: u8, low: u64, high: u64) {
    l.movi(T0, low);
    l.to_vec(d, T0);
    if high == low {
        vi(l, VOp::Dupq, d, d, 0)
    } else if high != 0 {
        l.movi(T0, high);
        mem::set_item(l, d, d, T0, 8, 1)
    }
}

fn every(l: &mut Lifter, d: u8, es: u8, v: u64) {
    let v = repeat(es, v);
    constant(l, d, v, v)
}

fn repeat(es: u8, v: u64) -> u64 {
    let bits = es as u32 * 8;
    (0..64 / bits).fold(0, |r, i| r | (v & crate::cpu::mask(es)) << (i * bits))
}

fn cut(l: &mut Lifter, d: u8, sz: u8) {
    if sz == 8 {
        vi(l, VOp::Movq, d, d, 0)
    }
}

pub fn shuffle(l: &mut Lifter, d: u8, a: u8, t: u8, from: impl Fn(u8) -> u8) {
    let half = |h: u8| u64::from_le_bytes(std::array::from_fn(|i| from(h + i as u8)));
    let (low, high) = (half(0), half(8));
    constant(l, t, low, high);
    v2(l, VOp::Shufb, d, a, t)
}

pub fn zip_op(es: u8, high: bool) -> VOp {
    let o = [
        [VOp::Unpcklbw, VOp::Unpckhbw],
        [VOp::Unpcklwd, VOp::Unpckhwd],
        [VOp::Unpckldq, VOp::Unpckhdq],
        [VOp::Unpcklqdq, VOp::Unpckhqdq],
    ];
    o[es.ilog2() as usize][high as usize]
}

pub fn unzip(l: &mut Lifter, d: u8, a: u8, b: u8, es: u8, odd: bool, t: [u8; 2]) {
    match es {
        8 => v2(l, zip_op(8, odd), d, a, b),
        4 => vi2(l, VOp::Shufps, d, a, b, if odd { 0xdd } else { 0x88 }),
        _ => {
            constant(l, t[0], u64::from_le_bytes(std::array::from_fn(|i| other(i as u8, es, odd))), !0);
            v2(l, VOp::Shufb, t[1], b, t[0]);
            v2(l, VOp::Shufb, t[0], a, t[0]);
            v2(l, VOp::Unpcklqdq, d, t[0], t[1])
        }
    }
}

fn other(i: u8, es: u8, odd: bool) -> u8 {
    i / es * 2 * es + i % es + if odd { es } else { 0 }
}

pub fn unzip_low(l: &mut Lifter, d: u8, a: u8, es: u8, odd: bool, t: u8) {
    shuffle(l, d, a, t, |i| if i < 8 { other(i, es, odd) } else { 128 })
}

pub fn spread(l: &mut Lifter, d: u8, a: u8, es: u8, i: u32, q: bool) {
    let mut a = a;
    if i != 0 {
        vi(l, VOp::Srldq, d, a, i as i64 * es as i64);
        a = d
    }
    vi(l, [VOp::Dupb, VOp::Dupw, VOp::Dupd, VOp::Dupq][es.ilog2() as usize], d, a, 0);
    cut(l, d, if q { 16 } else { 8 })
}

fn widen(l: &mut Lifter, d: u8, a: u8, es: u8, u: bool, high: bool) {
    let zip = zip_op(es, high);
    if u {
        zero(l, V7);
        v2(l, zip, d, a, V7)
    } else if es == 4 {
        vi(l, VOp::Sradi, V7, a, 31);
        v2(l, zip, d, a, V7)
    } else {
        v2(l, zip, d, a, a);
        vi(l, if es == 1 { VOp::Srawi } else { VOp::Sradi }, d, d, es as i64 * 8)
    }
}

fn narrow(l: &mut Lifter, d: u8, a: u8, es: u8, t: u8) {
    unzip_low(l, d, a, es, false, t)
}

fn put_half(l: &mut Lifter, d: u8, v: u8, high: bool) {
    if high {
        v2(l, VOp::Unpcklqdq, d, d, v)
    } else {
        vi(l, VOp::Movq, d, v, 0)
    }
}

const V3: u8 = V0 + 3;
const V4: u8 = V0 + 4;
const V5: u8 = V0 + 5;
const V6: u8 = V0 + 6;
const V7: u8 = V0 + 7;

macro_rules! by_size {
    ($n:ident $a:ident $b:ident $c:ident $d:ident) => {
        const $n: [VOp; 4] = [VOp::$a, VOp::$b, VOp::$c, VOp::$d];
    };
}
by_size!(ADD Addb Addw Addd Addq);
by_size!(SUB Subb Subw Subd Subq);
by_size!(EQ Eqb Eqw Eqd Eqq);
by_size!(GT Gtb Gtw Gtd Gtq);
by_size!(MAXU Maxu8 Maxu16 Maxu32 Mov);
by_size!(MINU Minu8 Minu16 Minu32 Mov);
by_size!(MAXI Maxi8 Maxi16 Maxi32 Mov);
by_size!(MINI Mini8 Mini16 Mini32 Mov);

#[derive(Clone, Copy)]
struct I {
    w: u32,
    one: bool,
    q: bool,
    u: bool,
    size: u32,
    d: u8,
    a: u8,
    b: u8,
}

impl I {
    fn es(&self) -> u8 {
        1 << self.size
    }

    fn sz(&self) -> u8 {
        self.bytes(self.es())
    }

    fn bytes(&self, es: u8) -> u8 {
        if self.one {
            es
        } else if self.q {
            16
        } else {
            8
        }
    }

    fn op(&self, t: [VOp; 4]) -> VOp {
        t[self.size as usize]
    }
}

type Known = Option<()>;
const YES: Known = Some(());
fn want(b: bool) -> Known {
    b.then_some(())
}

#[allow(clippy::too_many_arguments)]
fn call(l: &mut Lifter, f: F, how: u8, d: u8, a: u8, b: u8, sz: u8, imm: i64) {
    l.call(f.number(), how, d, a, b, imm).sz = sz
}

const D: u8 = arg::of(arg::VV, arg::V, arg::V, arg::NO);
const D1: u8 = arg::of(arg::VV, arg::V, arg::NO, arg::NO);
const D3: u8 = arg::of(arg::VV, arg::V, arg::V, arg::V);

pub fn simd(l: &mut Lifter, w: u32) -> Done {
    let n = l.ops.len();
    let known = match bits(w, 31, 28) {
        0b0001 | 0b1001 | 0b0011 | 0b1011 => float(l, w),
        0b1100 => hashes(l, w),
        k if k < 8 => vectors(l, w),
        _ => None,
    };
    if known.is_some() {
        return Done::Next;
    }
    l.ops.truncate(n);
    invalid(l)
}

fn vectors(l: &mut Lifter, w: u32) -> Known {
    let i = I {
        w,
        one: bit(w, 28),
        q: bit(w, 30),
        u: bit(w, 29),
        size: bits(w, 23, 22),
        d: vr(bits(w, 4, 0) as u8),
        a: vr(bits(w, 9, 5) as u8),
        b: vr(bits(w, 20, 16) as u8),
    };
    let i = &i;
    match (bit(w, 24), bit(w, 21), bit(w, 10)) {
        (false, false, false) => match (i.one, bit(w, 15), bits(w, 11, 10)) {
            (true, false, 0) => sha(l, i),
            (false, false, 0) if !i.u && i.size == 0 => table(l, i),
            (false, false, 2) if !i.u => permute(l, i),
            (false, false, _) if i.u && i.size == 0 => extract(l, i),
            _ => None,
        },
        (false, false, true) => match (bit(w, 15), i.size) {
            (true, _) => extension(l, i),
            (false, 0) => copy(l, i),
            (false, 1 | 3) if !bit(w, 14) => float_three(l, i, bits(w, 13, 11), 2),
            _ => None,
        },
        (false, true, true) => three_same(l, i),
        (false, true, false) if bit(w, 11) => match (bits(w, 20, 17), i.one) {
            (0, _) => misc(l, i),
            (8, false) => across(l, i),
            (8, true) => pair_of_one(l, i),
            (12, _) if bit(w, 22) => misc_half(l, i),
            (4, true) if !i.u => sha_two(l, i),
            (4, false) if !i.u && i.q && i.size == 0 => aes(l, i),
            _ => None,
        },
        (false, true, false) => three_different(l, i, bits(w, 15, 12), i.b),
        (true, _, false) => by_element(l, i),
        (true, _, true) if bit(w, 23) => None,
        (true, _, true) if bits(w, 22, 19) != 0 => shift(l, i),
        (true, _, true) if !i.one => immediate(l, i),
        _ => None,
    }
}

fn table(l: &mut Lifter, i: &I) -> Known {
    let (len, keep, sz) = (bits(i.w, 14, 13), bit(i.w, 12), i.sz_q());
    let reg = |k: u32| vr(((bits(i.w, 9, 5) + k) & 31) as u8);
    if len == 0 && !keep {
        // indices above 15 get their top bit set, for which the shuffle returns 0
        every(l, V7, 1, 0x70);
        v2(l, VOp::Addusb, V7, V7, i.b);
        v2(l, VOp::Shufb, i.d, i.a, V7);
        cut(l, i.d, sz);
        return YES;
    }
    if keep {
        v2(l, VOp::Mov, V6, i.d, i.d)
    }
    for k in (0..=len).step_by(2) {
        let two = (k < len) as u32;
        let (f, how) = if keep || k > 0 { (F::tbx, D3) } else { (F::tbl, VVVV) };
        let o = l.call(f.number(), how, V6, reg(k), i.b, k as i64 | (two as i64) << 4);
        (o.c, o.sz) = (reg(k + two), sz)
    }
    v2(l, VOp::Mov, i.d, V6, V6);
    YES
}

fn permute(l: &mut Lifter, i: &I) -> Known {
    let (k, es) = (bits(i.w, 14, 12), i.es());
    want(k & 3 != 0 && (es < 8 || i.q))?;
    let second = k & 4 != 0;
    match (k & 3, i.q) {
        (1, true) => unzip(l, i.d, i.a, i.b, es, second, [V6, V7]),
        (1, false) => {
            v2(l, VOp::Unpcklqdq, V6, i.a, i.b);
            unzip_low(l, i.d, V6, es, second, V7)
        }
        (2, _) => {
            if es == 8 {
                v2(l, zip_op(8, second), i.d, i.a, i.b);
                return YES;
            }
            let from = move |j: u8, odd: bool| {
                if (j / es & 1 == 1) != odd {
                    128
                } else {
                    j - odd as u8 * es + second as u8 * es
                }
            };
            shuffle(l, V6, i.b, V7, |j| from(j, true));
            shuffle(l, V5, i.a, V7, |j| from(j, false));
            v2(l, VOp::Or, i.d, V5, V6);
            cut(l, i.d, i.sz_q())
        }
        (_, true) => v2(l, zip_op(es, second), i.d, i.a, i.b),
        (_, false) => {
            v2(l, zip_op(es, false), i.d, i.a, i.b);
            if second {
                vi(l, VOp::Srldq, i.d, i.d, 8)
            } else {
                cut(l, i.d, 8)
            }
        }
    }
    YES
}

fn extract(l: &mut Lifter, i: &I) -> Known {
    let at = bits(i.w, 14, 11) as i64;
    want(!bit(i.w, 10) && (i.q || at < 8))?;
    if !i.q {
        v2(l, VOp::Unpcklqdq, V6, i.a, i.b);
        vi(l, VOp::Srldq, i.d, V6, at);
        cut(l, i.d, 8)
    } else if at == 0 {
        v2(l, VOp::Mov, i.d, i.a, i.a)
    } else {
        vi(l, VOp::Slldq, V6, i.b, 16 - at);
        vi(l, VOp::Srldq, V7, i.a, at);
        v2(l, VOp::Or, i.d, V6, V7)
    }
    YES
}

fn copy(l: &mut Lifter, i: &I) -> Known {
    let (imm5, imm4) = (bits(i.w, 20, 16), bits(i.w, 14, 11));
    let k = imm5.trailing_zeros();
    want(k <= 3)?;
    let (es, at) = (1u8 << k, imm5 >> (k + 1));
    let (d, n) = (bits(i.w, 4, 0), bits(i.w, 9, 5));
    if i.one {
        want(!i.u && imm4 == 0)?;
        mem::get_item(l, T0, i.a, es, at);
        l.to_vec(i.d, T0);
        return YES;
    }
    if i.u {
        want(i.q)?;
        mem::get_item(l, T0, i.a, es, imm4 >> k);
        mem::set_item(l, i.d, i.d, T0, es, at);
        return YES;
    }
    match imm4 {
        0 => {
            want(es < 8 || i.q)?;
            spread(l, i.d, i.a, es, at, i.q)
        }
        1 => {
            want(es < 8 || i.q)?;
            l.to_vec(i.d, rz(n));
            spread(l, i.d, i.d, es, 0, i.q)
        }
        3 => {
            want(i.q)?;
            mem::set_item(l, i.d, i.d, rz(n), es, at)
        }
        5 => {
            want(es < 4 || es == 4 && i.q)?;
            let word = if i.q { 8 } else { 4 };
            mem::get_item(l, T0, i.a, es, at);
            l.op([K::Sext8, K::Sext16, K::Sext32][k as usize], word, wz(d), T0, ZERO);
        }
        7 => {
            want((es == 8) == i.q)?;
            mem::get_item(l, wz(d), i.a, es, at)
        }
        _ => return None,
    }
    YES
}

fn immediate(l: &mut Lifter, i: &I) -> Known {
    let (cmode, half, op) = (bits(i.w, 15, 12), bit(i.w, 11), i.u);
    let imm = (bits(i.w, 18, 16) << 5 | bits(i.w, 9, 5)) as u64;
    let v = match cmode {
        15 if half => {
            want(!op)?;
            repeat(2, float_constant(2, imm))
        }
        _ if half => return None,
        0..=7 => repeat(4, imm << (cmode / 2 * 8)),
        8..=11 => repeat(2, imm << ((cmode & 2) * 4)),
        12 => repeat(4, imm << 8 | 0xff),
        13 => repeat(4, imm << 16 | 0xffff),
        14 if op => (0..8).filter(|b| imm >> b & 1 == 1).fold(0, |v, b| v | 0xff << (b * 8)),
        14 => repeat(1, imm),
        _ if op => {
            want(i.q)?;
            float_constant(8, imm)
        }
        _ => repeat(4, float_constant(4, imm)),
    };
    let high = if i.q { v } else { 0 };
    if cmode < 12 && cmode & 1 == 1 {
        constant(l, V7, v, high);
        if op {
            v2(l, VOp::Andn, i.d, V7, i.d)
        } else {
            v2(l, VOp::Or, i.d, V7, i.d)
        }
        cut(l, i.d, i.sz_q())
    } else {
        let v = if op && cmode < 14 { !v } else { v };
        constant(l, i.d, v, if i.q { v } else { 0 })
    }
    YES
}

fn float_constant(es: u8, imm: u64) -> u64 {
    let (e, m) = [(5, 10), (8, 23), (11, 52)][es.ilog2() as usize - 1];
    let b = imm >> 6 & 1;
    let exp = (b ^ 1) << (e - 1) | if b == 1 { ((1 << (e - 3)) - 1) << 2 } else { 0 } | imm >> 4 & 3;
    (imm >> 7) << (e + m) | exp << m | (imm & 15) << (m - 4)
}

impl I {
    fn sz_q(&self) -> u8 {
        if self.q {
            16
        } else {
            8
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Is {
    Equal,
    Greater,
    GreaterEqual,
    Higher,
    HigherSame,
    Meets,
}

fn compare(l: &mut Lifter, k: Is, d: u8, a: u8, b: u8, size: u32) {
    let s = size as usize;
    let best = |l: &mut Lifter, op: [VOp; 4], with: u8| {
        v2(l, op[s], V6, a, b);
        v2(l, EQ[s], d, V6, with)
    };
    match k {
        Is::Equal => v2(l, EQ[s], d, a, b),
        Is::Greater => v2(l, GT[s], d, a, b),
        Is::Meets => {
            v2(l, VOp::And, V6, a, b);
            zero(l, V7);
            v2(l, EQ[s], V6, V6, V7);
            not(l, d, V6, V7)
        }
        Is::GreaterEqual if s < 3 => best(l, MAXI, a),
        Is::HigherSame if s < 3 => best(l, MAXU, a),
        Is::Higher if s < 3 => {
            v2(l, MAXU[s], V6, a, b);
            v2(l, EQ[s], V6, V6, b);
            not(l, d, V6, V7)
        }
        Is::GreaterEqual => {
            v2(l, GT[s], V6, b, a);
            not(l, d, V6, V7)
        }
        _ => {
            every(l, V7, 8, 1 << 63);
            v2(l, VOp::Xor, V6, a, V7);
            v2(l, VOp::Xor, V7, b, V7);
            if k == Is::Higher {
                v2(l, GT[s], d, V6, V7)
            } else {
                v2(l, GT[s], V6, V7, V6);
                not(l, d, V6, V7)
            }
        }
    }
}

fn multiply(l: &mut Lifter, d: u8, a: u8, b: u8, size: u32) {
    match size {
        0 => call(l, F::mul8, VVV, d, a, b, 16, 1),
        1 => v2(l, VOp::Mullw, d, a, b),
        _ => v2(l, VOp::Mulld, d, a, b),
    }
}

fn distance(l: &mut Lifter, d: u8, a: u8, b: u8, size: u32, u: bool) {
    let s = size as usize;
    v2(l, if u { MAXU } else { MAXI }[s], V6, a, b);
    v2(l, if u { MINU } else { MINI }[s], V7, a, b);
    v2(l, SUB[s], d, V6, V7)
}

fn three_same(l: &mut Lifter, i: &I) -> Known {
    let (op, s, es, sz, u) = (bits(i.w, 15, 11), i.size, i.es(), i.sz(), i.u);
    if op >= 24 {
        return float_three(l, i, op & 7, if s & 1 == 1 { 8 } else { 4 });
    }
    let (d, a, b) = (i.d, i.a, i.b);
    if op == 3 {
        want(!i.one)?;
        logic(l, i);
        cut(l, d, i.sz_q());
        return YES;
    }
    // scalars are 64 bits wide, only the saturating operations allow other sizes
    want(if i.one { s == 3 || matches!(op, 1 | 5 | 9 | 11 | 22) } else { s < 3 || i.q })?;
    let imm = es as i64 | (u as i64) << 4;
    let more = |n: i64| imm | n << 5;
    match op {
        0 | 2 | 4 => {
            want(s < 3 && !i.one)?;
            if op == 2 && u && s < 2 {
                v2(l, if s == 0 { VOp::Avgb } else { VOp::Avgw }, d, a, b);
                cut(l, d, sz)
            } else {
                call(l, [F::halving, F::rhadd, F::halving_sub][op as usize / 2], VVV, d, a, b, sz, imm)
            }
        }
        1 => call(l, F::qadd, VVV, d, a, b, sz, imm),
        5 => call(l, F::qsub, VVV, d, a, b, sz, imm),
        6 | 7 | 17 => {
            let k = match (op, u) {
                (6, false) => Is::Greater,
                (6, _) => Is::Higher,
                (7, false) => Is::GreaterEqual,
                (7, _) => Is::HigherSame,
                (_, false) => Is::Meets,
                _ => Is::Equal,
            };
            compare(l, k, d, a, b, s);
            cut(l, d, sz)
        }
        8..=11 => call(l, F::vshl, VVV, d, a, b, sz, more((op as i64 >> 1 & 1) | (op as i64 & 1) << 1)),
        12..=15 => {
            want(s < 3 && !i.one)?;
            match op {
                12 => v2(l, i.op(if u { MAXU } else { MAXI }), d, a, b),
                13 => v2(l, i.op(if u { MINU } else { MINI }), d, a, b),
                14 => distance(l, d, a, b, s, u),
                _ => {
                    distance(l, V6, a, b, s, u);
                    v2(l, i.op(ADD), d, d, V6)
                }
            }
            cut(l, d, sz)
        }
        16 => {
            v2(l, i.op(if u { SUB } else { ADD }), d, a, b);
            cut(l, d, sz)
        }
        18 => {
            want(s < 3 && !i.one)?;
            multiply(l, V6, a, b, s);
            v2(l, i.op(if u { SUB } else { ADD }), d, d, V6);
            cut(l, d, sz)
        }
        19 => {
            want(if u { s == 0 } else { s < 3 } && !i.one)?;
            if u {
                call(l, F::pmul8, VVV, d, a, b, sz, 1)
            } else {
                multiply(l, d, a, b, s);
                cut(l, d, sz)
            }
        }
        20 | 21 => {
            want(s < 3 && !i.one)?;
            call(l, F::pairwise_best, VVV, d, a, b, sz, more(op as i64 & 1))
        }
        22 => {
            want(s == 1 || s == 2)?;
            call(l, F::qdmulh, VVV, d, a, b, sz, es as i64 | (u as i64) << 5)
        }
        23 => {
            want(!u && !i.one)?;
            pairs(l, i)
        }
        _ => return None,
    }
    YES
}

fn pairs(l: &mut Lifter, i: &I) {
    let (d, mut a, mut b) = (i.d, i.a, i.b);
    if !i.q {
        v2(l, VOp::Unpcklqdq, V6, a, b);
        (a, b) = (V6, V6)
    }
    match i.size {
        0 => call(l, F::pairwise_add, VVV, d, a, b, 16, 1),
        1 => v2(l, VOp::Haddw, d, a, b),
        2 => v2(l, VOp::Haddd, d, a, b),
        _ => {
            v2(l, VOp::Unpckhqdq, V7, a, b);
            v2(l, VOp::Unpcklqdq, V6, a, b);
            v2(l, VOp::Addq, d, V6, V7)
        }
    }
    cut(l, d, i.sz_q())
}

fn logic(l: &mut Lifter, i: &I) {
    let (d, a, b) = (i.d, i.a, i.b);
    match (i.u, i.size) {
        (false, 0) => v2(l, VOp::And, d, a, b),
        (false, 1) => v2(l, VOp::Andn, d, b, a),
        (false, 2) if a == b => v2(l, VOp::Mov, d, a, a),
        (false, 2) => v2(l, VOp::Or, d, a, b),
        (false, _) => {
            not(l, V6, b, V7);
            v2(l, VOp::Or, d, a, V6)
        }
        (_, 0) => v2(l, VOp::Xor, d, a, b),
        (_, k) => {
            let (by, yes, no) = [(d, a, b), (b, a, d), (b, d, a)][k as usize - 1];
            v2(l, VOp::And, V6, by, yes);
            v2(l, VOp::Andn, V7, by, no);
            v2(l, VOp::Or, d, V6, V7)
        }
    }
}

fn misc(l: &mut Lifter, i: &I) -> Known {
    let (op, s, es, sz, u) = (bits(i.w, 16, 12), i.size, i.es(), i.sz(), i.u);
    let (d, a) = (i.d, i.a);
    let imm = es as i64 | (u as i64) << 4;
    if op >= 12 && !matches!(op, 18..=20) {
        return float_misc(l, i, op, if s & 1 == 1 { 8 } else { 4 });
    }
    let whole = s < 3 || i.q;
    match op {
        0 | 1 => {
            let group = if op == 1 {
                2
            } else if u {
                4
            } else {
                8
            };
            want(es < group && !i.one && !(op == 1 && u))?;
            shuffle(l, d, a, V7, |j| j / group * group + (group - es - j % group / es * es) + j % es);
            cut(l, d, sz)
        }
        2 | 6 => {
            want(s < 3 && !i.one)?;
            call(l, F::addlp, if op == 6 { D1 } else { VV }, d, a, ZERO, sz, imm | (op as i64 & 4) << 3)
        }
        3 => {
            want(whole)?;
            call(l, F::qmixed, D1, d, a, ZERO, sz, imm)
        }
        4 => {
            want(s < 3 && !i.one)?;
            call(l, F::count, VV, d, a, ZERO, sz, es as i64 | (u as i64) << 5)
        }
        5 => {
            want(!i.one && s <= u as u32)?;
            if u && s == 0 {
                not(l, d, a, V7);
                cut(l, d, sz)
            } else {
                call(l, F::count, VV, d, a, ZERO, sz, 1 | if u { 3 } else { 2 } << 5)
            }
        }
        7 => {
            want(whole)?;
            call(l, if u { F::qneg } else { F::qabs }, VV, d, a, ZERO, sz, imm)
        }
        8..=11 => {
            want(if i.one { s == 3 } else { whole } && !(op == 10 && u))?;
            zero(l, V5);
            match (op, u) {
                (8, false) => compare(l, Is::Greater, d, a, V5, s),
                (8, _) => compare(l, Is::GreaterEqual, d, a, V5, s),
                (9, false) => compare(l, Is::Equal, d, a, V5, s),
                (9, _) => compare(l, Is::GreaterEqual, d, V5, a, s),
                (10, _) => compare(l, Is::Greater, d, V5, a, s),
                (_, true) => v2(l, i.op(SUB), d, V5, a),
                _ => {
                    v2(l, i.op(GT), V7, V5, a);
                    v2(l, VOp::Xor, V6, a, V7);
                    v2(l, i.op(SUB), d, V6, V7)
                }
            }
            cut(l, d, sz)
        }
        18 if !u => {
            want(s < 3 && !i.one)?;
            narrow(l, V6, a, es, V7);
            put_half(l, d, V6, i.q)
        }
        18 | 20 => {
            want(s < 3)?;
            squeeze(l, i, es, 0, false, op == 20 && u, op == 18 || u)
        }
        19 => {
            want(u && s < 3 && !i.one)?;
            zero(l, V7);
            v2(l, zip_op(es, i.q), d, V7, a)
        }
        _ => return None,
    }
    YES
}

#[allow(clippy::too_many_arguments)]
fn squeeze(l: &mut Lifter, i: &I, es: u8, n: u32, round: bool, from_u: bool, to_u: bool) {
    let high = i.q && !i.one;
    let imm = es as i64
        | (from_u as i64) << 4
        | (to_u as i64) << 5
        | (high as i64) << 6
        | (round as i64) << 7
        | (n as i64) << 8;
    call(l, F::qnarrow, if high { D1 } else { VV }, i.d, i.a, ZERO, if i.one { es } else { 8 }, imm)
}

fn across(l: &mut Lifter, i: &I) -> Known {
    let (op, s, es) = (bits(i.w, 16, 12), i.size, i.es());
    let sz = i.sz_q();
    let imm = es as i64 | (i.u as i64) << 4;
    match op {
        12 | 15 => {
            let k = if op == 12 { [Two::MaxNum, Two::MinNum] } else { [Two::Max, Two::Min] }[s as usize >> 1];
            want(s & 1 == 0 && (!i.u || i.q))?;
            let es = if i.u { 4 } else { 2 };
            call(l, F::f_across, VV, i.d, i.a, ZERO, sz, es | (k as i64) << 4);
            return YES;
        }
        3 | 10 | 26 | 27 => want(s < 2 || s == 2 && i.q)?,
        _ => return None,
    }
    match op {
        3 => call(l, F::across_long, VV, i.d, i.a, ZERO, sz, imm),
        27 => {
            want(!i.u)?;
            call(l, F::across_add, VV, i.d, i.a, ZERO, sz, imm)
        }
        _ => call(l, F::across_best, VV, i.d, i.a, ZERO, sz, imm | (op as i64 >> 4) << 5),
    }
    YES
}

fn three_different(l: &mut Lifter, i: &I, op: u32, b: u8) -> Known {
    let (s, es, u, high, d, a) = (i.size, i.es(), i.u, i.q, i.d, i.a);
    let wide = s as usize + 1;
    if op == 14 {
        want(!u && !i.one)?;
        match s {
            0 => call(l, F::pmull8, VVV, d, a, b, 16, high as i64),
            3 => vi2(l, VOp::Clmul, d, a, b, if high { 0x11 } else { 0 }),
            _ => return None,
        }
        return YES;
    }
    want(s < 3)?;
    if let 9 | 11 | 13 = op {
        want(!u && s > 0)?;
        let k = [1, 2, 0][(op as usize - 9) / 2];
        let high = high && !i.one;
        call(
            l,
            F::qdmull,
            if k == 0 { VVV } else { D },
            d,
            a,
            b,
            if i.one { 2 * es } else { 16 },
            es as i64 | k << 5 | (high as i64) << 7,
        );
        return YES;
    }
    want(!i.one)?;
    match op {
        0 | 2 => {
            widen(l, V6, a, es, u, high);
            widen(l, V5, b, es, u, high);
            v2(l, if op == 0 { ADD } else { SUB }[wide], d, V6, V5)
        }
        1 | 3 => {
            widen(l, V5, b, es, u, high);
            v2(l, if op == 1 { ADD } else { SUB }[wide], d, a, V5)
        }
        4 | 6 => {
            v2(l, if op == 4 { ADD } else { SUB }[wide], V6, a, b);
            if u {
                every(l, V7, 2 * es, 1 << (es * 8 - 1));
                v2(l, ADD[wide], V6, V6, V7)
            }
            upper(l, V6, V6, 2 * es, es as i64 * 8);
            narrow(l, V6, V6, es, V7);
            put_half(l, d, V6, high)
        }
        5 | 7 => {
            distance(l, V5, a, b, s, u);
            widen(l, V6, V5, es, true, high);
            v2(l, if op == 5 { ADD[wide] } else { VOp::Mov }, d, if op == 5 { d } else { V6 }, V6)
        }
        8 | 10 | 12 => {
            let to = if op == 12 { d } else { V6 };
            product(l, to, a, b, es, u, high);
            if op != 12 {
                v2(l, if op == 8 { ADD } else { SUB }[wide], d, d, V6)
            }
        }
        _ => return None,
    }
    YES
}

fn product(l: &mut Lifter, d: u8, a: u8, b: u8, es: u8, u: bool, high: bool) {
    if es == 4 {
        v2(l, zip_op(4, high), V4, a, a);
        v2(l, zip_op(4, high), V5, b, b);
        v2(l, if u { VOp::Muludq } else { VOp::Muldq }, d, V4, V5)
    } else {
        widen(l, V4, a, es, u, high);
        widen(l, V5, b, es, u, high);
        v2(l, if es == 1 { VOp::Mullw } else { VOp::Mulld }, d, V4, V5)
    }
}

fn upper(l: &mut Lifter, d: u8, a: u8, es: u8, n: i64) {
    vi(l, [VOp::Srlwi, VOp::Srldi, VOp::Srlqi][es.ilog2() as usize - 1], d, a, n)
}

fn shift(l: &mut Lifter, i: &I) -> Known {
    let (immh, imm, op, u) = (bits(i.w, 22, 19), bits(i.w, 22, 16), bits(i.w, 15, 11), i.u);
    let size = immh.ilog2();
    let i = &I { size, ..*i };
    let (es, sz, d, a) = (i.es(), i.sz(), i.d, i.a);
    let bits_of = es as u32 * 8;
    let (right, left) = (2 * bits_of - imm, imm - bits_of);
    let whole = if i.one { size == 3 } else { size < 3 || i.q };
    match op {
        0 | 2 => {
            want(whole)?;
            let to = if op == 2 { V6 } else { d };
            if u {
                shift_right(l, to, a, es, right)
            } else {
                shift_sign(l, to, a, es, right)
            }
            if op == 2 {
                v2(l, i.op(ADD), d, d, V6)
            }
            cut(l, d, sz)
        }
        4 | 6 => {
            want(whole)?;
            call(
                l,
                F::shift_round,
                if op == 6 { D1 } else { VV },
                d,
                a,
                ZERO,
                sz,
                es as i64 | (u as i64) << 4 | (op as i64 & 2) << 4 | (right as i64) << 8,
            )
        }
        8 | 10 => {
            want(whole && (u || op == 10))?;
            let to = if u { V6 } else { d };
            let all = crate::cpu::mask(es);
            if op == 8 {
                shift_right(l, to, a, es, right)
            } else {
                shift_left(l, to, a, es, left)
            }
            if u {
                let new = if op == 8 { all.checked_shr(right).unwrap_or(0) } else { all << left & all };
                every(l, V7, es, new);
                v2(l, VOp::Andn, V7, V7, d);
                v2(l, VOp::Or, d, V6, V7)
            }
            cut(l, d, sz)
        }
        12 | 14 => {
            want((op == 14 || u) && (i.one || size < 3 || i.q))?;
            let from_u = op == 14 && u;
            call(
                l,
                F::qshl_imm,
                VV,
                d,
                a,
                ZERO,
                sz,
                es as i64 | (from_u as i64) << 4 | (u as i64) << 5 | (left as i64) << 8,
            )
        }
        16 | 17 if !u => {
            want(size < 3 && !i.one)?;
            let mut from = a;
            if op == 17 {
                every(l, V7, 2 * es, 1 << (right - 1));
                v2(l, ADD[size as usize + 1], V6, a, V7);
                from = V6
            }
            upper(l, V6, from, 2 * es, right as i64);
            narrow(l, V6, V6, es, V7);
            put_half(l, d, V6, i.q)
        }
        16..=19 => {
            want(size < 3)?;
            squeeze(l, i, es, right, op & 1 == 1, op >= 18 && u, u)
        }
        20 => {
            want(size < 3 && !i.one)?;
            widen(l, d, a, es, u, i.q);
            if left != 0 {
                shift_left(l, d, d, 2 * es, left)
            }
        }
        28 | 31 => {
            want(size > 0 && (i.one || size < 3 || i.q))?;
            let k = Whole { to: es, u, scale: right as u8, round: 3, reg: false };
            call(l, if op == 28 { F::f_from_int } else { F::f_to_int }, VV, d, a, ZERO, sz, k.imm(es))
        }
        _ => return None,
    }
    YES
}

fn shift_left(l: &mut Lifter, d: u8, a: u8, es: u8, n: u32) {
    match es {
        1 => {
            vi(l, VOp::Sllwi, d, a, n as i64);
            every(l, V7, 1, 0xff << n);
            v2(l, VOp::And, d, d, V7)
        }
        _ => vi(l, [VOp::Sllwi, VOp::Slldi, VOp::Sllqi][es.ilog2() as usize - 1], d, a, n as i64),
    }
}

fn shift_right(l: &mut Lifter, d: u8, a: u8, es: u8, n: u32) {
    if es > 1 {
        return upper(l, d, a, es, n as i64);
    }
    vi(l, VOp::Srlwi, d, a, n as i64);
    every(l, V7, 1, 0xff >> n);
    v2(l, VOp::And, d, d, V7)
}

fn shift_sign(l: &mut Lifter, d: u8, a: u8, es: u8, n: u32) {
    if let 2 | 4 = es {
        return vi(l, if es == 2 { VOp::Srawi } else { VOp::Sradi }, d, a, n as i64);
    }
    // logical shift, then the shifted sign bit is flipped and subtracted to extend it
    let n = n.min(es as u32 * 8 - 1);
    shift_right(l, d, a, es, n);
    every(l, V7, es, 1 << (es as u32 * 8 - 1 - n));
    v2(l, VOp::Xor, d, d, V7);
    v2(l, if es == 1 { VOp::Subb } else { VOp::Subq }, d, d, V7)
}

fn extension(l: &mut Lifter, i: &I) -> Known {
    let (op, s, es, sz) = (bits(i.w, 14, 11), i.size, i.es(), i.sz());
    let (d, a, b) = (i.d, i.a, i.b);
    if let (0 | 1, true) = (op, i.u) {
        want(s == 1 || s == 2)?;
        call(l, F::qrdmlah, D, d, a, b, sz, es as i64 | (op as i64) << 5);
        return YES;
    }
    want(!i.one)?;
    let signs = |a: bool, b: bool| (a as i64) << 4 | (b as i64) << 5;
    match (op, i.u, s) {
        (2, u, 2) => call(l, F::dot, D, d, a, b, sz, 4 | signs(u, u)),
        (3, false, 2) => call(l, F::dot, D, d, a, b, sz, 4 | signs(true, false)),
        (4, u, 2) if i.q => call(l, F::mmla, D, d, a, b, 16, 4 | signs(u, u)),
        (5, false, 2) if i.q => call(l, F::mmla, D, d, a, b, 16, 4 | signs(true, false)),
        (8..=11, true, 1..) => {
            want(s < 3 || i.q)?;
            call(l, F::f_cmla, D, d, a, b, sz, es as i64 | (op as i64 & 3) << 4)
        }
        (12 | 14, true, 1..) => {
            want(s < 3 || i.q)?;
            call(l, F::f_cadd, VVV, d, a, b, sz, es as i64 | (op as i64 >> 1 & 1) << 4)
        }
        (13, true, 1) if i.q => call(l, F::bf_mmla, D, d, a, b, 16, 4),
        (15, true, 1) => call(l, F::bf_dot, D, d, a, b, sz, 4),
        (15, true, 3) => call(l, F::bf_long, D, d, a, b, 16, 4 | (i.q as i64) << 4),
        _ => return None,
    }
    YES
}

fn by_element(l: &mut Lifter, i: &I) -> Known {
    let (op, s, u) = (bits(i.w, 15, 12), i.size, i.u);
    let (h, ll, m) = (bits(i.w, 11, 11), bits(i.w, 21, 21), bits(i.w, 20, 20));
    let low = vr(bits(i.w, 19, 16) as u8);
    let two = (2u8, low, h << 2 | ll << 1 | m);
    let four = (4u8, i.b, h << 1 | ll);
    let take = |l: &mut Lifter, (es, r, at): (u8, u8, u32)| spread(l, V3, r, es, at, true);
    let sz = i.sz_q();
    let whole = |s: u32| if s == 1 { Some(two) } else { (s == 2).then_some(four) };
    match (u, op) {
        (false, 1 | 5 | 9) | (true, 9) => {
            let from = match s {
                0 => two,
                2 => four,
                3 => {
                    want(ll == 0 && i.q)?;
                    (8, i.b, h)
                }
                _ => return None,
            };
            take(l, from);
            let sz = i.bytes(from.0);
            match op {
                9 => call(
                    l,
                    F::f_two,
                    VVV,
                    i.d,
                    i.a,
                    V3,
                    sz,
                    from.0 as i64 | (if u { Two::Mulx } else { Two::Mul } as i64) << 4,
                ),
                _ => fused(l, i.d, i.a, V3, i.d, sz, from.0, op == 5, false),
            }
        }
        (true, 1 | 3 | 5 | 7) => {
            want(!i.one && (s == 1 && (i.q || h == 0) || s == 2 && ll == 0 && i.q))?;
            let es = i.es();
            if s == 1 {
                spread(l, V3, i.b, 4, h << 1 | ll, true)
            } else {
                spread(l, V3, i.b, 8, h, true)
            }
            call(l, F::f_cmla, D, i.d, i.a, V3, sz, es as i64 | (op as i64 >> 1) << 4)
        }
        (false, 0 | 4) | (true, 8 | 12) => {
            want(s == 2 && !i.one)?;
            take(l, two);
            call(l, F::f_long_fused, D, i.d, i.a, V3, sz, 4 | (bit(op, 2) as i64) << 4 | (u as i64) << 5)
        }
        (_, 14) => {
            want(s == 2 && !i.one)?;
            take(l, four);
            call(l, F::dot, D, i.d, i.a, V3, sz, 4 | (u as i64) * 0x30)
        }
        (false, 15) => {
            want(!i.one)?;
            if s == 3 {
                take(l, two);
                call(l, F::bf_long, D, i.d, i.a, V3, 16, 4 | (i.q as i64) << 4)
            } else {
                take(l, four);
                match s {
                    1 => call(l, F::bf_dot, D, i.d, i.a, V3, sz, 4),
                    _ => call(l, F::dot, D, i.d, i.a, V3, sz, 4 | if s == 0 { 0x20 } else { 0x10 }),
                }
            }
        }
        (true, 13 | 15) => {
            take(l, whole(s)?);
            call(l, F::qrdmlah, D, i.d, i.a, V3, i.sz(), i.es() as i64 | (op as i64 >> 1 & 1) << 5)
        }
        (true, 0 | 4) | (false, 8) => {
            want(!i.one)?;
            take(l, whole(s)?);
            multiply(l, V6, i.a, V3, s);
            match op {
                8 => v2(l, VOp::Mov, i.d, V6, V6),
                0 => v2(l, i.op(ADD), i.d, i.d, V6),
                _ => v2(l, i.op(SUB), i.d, i.d, V6),
            }
            cut(l, i.d, sz)
        }
        (_, 2 | 6 | 10) => {
            want(!i.one)?;
            take(l, whole(s)?);
            return three_different(l, i, [8, 10, 12][op as usize / 4], V3);
        }
        (false, 3 | 7 | 11) => {
            take(l, whole(s)?);
            return three_different(l, i, op / 4 * 2 + 9, V3);
        }
        (false, 12 | 13) => {
            take(l, whole(s)?);
            call(l, F::qdmulh, VVV, i.d, i.a, V3, i.sz(), i.es() as i64 | (op as i64 & 1) << 5)
        }
        _ => return None,
    }
    YES
}

fn float_three(l: &mut Lifter, i: &I, k: u32, es: u8) -> Known {
    let (second, sz) = (bit(i.w, 23), i.bytes(es));
    if es == 4 && !i.one && (k, i.u) == (5, false) || es == 4 && !i.one && (k, i.u) == (1, true) {
        call(l, F::f_long_fused, D, i.d, i.a, i.b, sz, 4 | (second as i64) << 4 | (i.u as i64) << 5);
        return YES;
    }
    want(es < 8 || i.q || i.one)?;
    let two = |l: &mut Lifter, k: Two| call(l, F::f_two, VVV, i.d, i.a, i.b, sz, es as i64 | (k as i64) << 4);
    let pair = |l: &mut Lifter, k: Two| call(l, F::f_pair, VVV, i.d, i.a, i.b, sz, es as i64 | (k as i64) << 4);
    let test = |l: &mut Lifter, k: Test| call(l, F::f_compare, VVV, i.d, i.a, i.b, sz, es as i64 | (k as i64) << 4);
    if i.one {
        want(matches!(
            (i.u, second, k),
            (false, false, 3 | 4 | 7) | (false, true, 7) | (true, _, 4 | 5) | (true, true, 2)
        ))?;
    }
    match (i.u, second, k) {
        (false, false, 0) => two(l, Two::MaxNum),
        (false, true, 0) => two(l, Two::MinNum),
        (false, _, 1) => fused(l, i.d, i.a, i.b, i.d, sz, es, second, false),
        (false, false, 2) => two(l, Two::Add),
        (false, true, 2) => two(l, Two::Sub),
        (false, false, 3) => two(l, Two::Mulx),
        (false, false, 4) => test(l, Test::Equal),
        (false, false, 6) => two(l, Two::Max),
        (false, true, 6) => two(l, Two::Min),
        (false, false, 7) => two(l, Two::Recps),
        (false, true, 7) => two(l, Two::Rsqrts),
        (true, false, 0) => pair(l, Two::MaxNum),
        (true, true, 0) => pair(l, Two::MinNum),
        (true, false, 2) => pair(l, Two::Add),
        (true, true, 2) => two(l, Two::Abd),
        (true, false, 3) => two(l, Two::Mul),
        (true, false, 4) => test(l, Test::GreaterEqual),
        (true, true, 4) => test(l, Test::Greater),
        (true, false, 5) => test(l, Test::SizeGreaterEqual),
        (true, true, 5) => test(l, Test::SizeGreater),
        (true, false, 6) => pair(l, Two::Max),
        (true, true, 6) => pair(l, Two::Min),
        (true, false, 7) => two(l, Two::Div),
        _ => return None,
    }
    YES
}

#[allow(clippy::too_many_arguments)]
fn fused(l: &mut Lifter, d: u8, a: u8, b: u8, c: u8, sz: u8, es: u8, less: bool, turn: bool) {
    let o = l.call(F::f_fused.number(), VVVV, d, a, b, es as i64 | (less as i64) << 4 | (turn as i64) << 5);
    (o.c, o.sz) = (c, sz);
}

fn misc_half(l: &mut Lifter, i: &I) -> Known {
    let op = bits(i.w, 16, 12);
    want(!matches!(op, 22 | 23 | 30) && !(op == 31 && !bit(i.w, 23)) && !(op == 28 && bit(i.w, 23)))?;
    float_misc(l, i, op, 2)
}

fn float_misc(l: &mut Lifter, i: &I, op: u32, es: u8) -> Known {
    let (second, u, d, a) = (bit(i.w, 23), i.u, i.d, i.a);
    let sz = i.bytes(es);
    let whole = es < 8 || i.q || i.one;
    let round = |l: &mut Lifter, how: i64, more: i64| {
        call(l, F::f_one, VV, d, a, ZERO, sz, es as i64 | (One::Round as i64) << 4 | how << 8 | more << 12)
    };
    match (op, second, u) {
        (12..=14, true, _) => {
            want(whole && !(op == 14 && u))?;
            let (k, swap) = [
                [(Test::Greater, 0), (Test::GreaterEqual, 0)],
                [(Test::Equal, 0), (Test::GreaterEqual, 1)],
                [(Test::Greater, 1); 2],
            ][op as usize - 12][u as usize];
            call(l, F::f_compare, VV, d, a, ZERO, sz, es as i64 | (k as i64) << 4 | 1 << 8 | swap << 9)
        }
        (15, true, _) => {
            want(whole && !i.one)?;
            let sign = 1u64 << (es as u32 * 8 - 1);
            every(l, V7, es, sign);
            v2(l, if u { VOp::Xor } else { VOp::Andn }, d, if u { a } else { V7 }, if u { V7 } else { a });
            cut(l, d, sz)
        }
        (22, false, _) => {
            let to = es / 2;
            want(if u { to == 4 } else { !i.one })?;
            let high = i.q && !i.one;
            call(
                l,
                F::f_narrow,
                if high { D1 } else { VV },
                d,
                a,
                ZERO,
                if i.one { 4 } else { 8 },
                to as i64 | (high as i64) << 4 | (u as i64) << 5,
            )
        }
        (22, true, false) if es == 4 && !i.one => {
            call(l, F::bf_narrow, if i.q { D1 } else { VV }, d, a, ZERO, 8, 2 | (i.q as i64) << 4)
        }
        (23, false, false) if !i.one => call(l, F::f_long, VV, d, a, ZERO, 16, es as i64 / 2 | (i.q as i64) << 4),
        (24 | 25, _, _) => {
            want(whole && !i.one)?;
            let how = match (op, second, u) {
                (24, false, false) => (0, 0),
                (24, true, false) => (1, 0),
                (25, false, false) => (2, 0),
                (25, true, false) => (3, 0),
                (24, false, true) => (4, 0),
                (25, false, true) => (7, 1),
                (25, true, true) => (7, 0),
                _ => return None,
            };
            round(l, how.0, how.1)
        }
        (30 | 31, false, _) if !i.one => {
            want(whole && es > 2)?;
            round(l, if u { 7 } else { 3 }, if op == 30 { 2 } else { 3 })
        }
        (26 | 27 | 28, _, _) if !(op == 28 && second) => {
            want(whole)?;
            let how = if op == 28 { 4 } else { (op as u8 - 26) * 2 + second as u8 };
            let k = Whole { to: es, u, scale: 0, round: how, reg: false };
            call(l, F::f_to_int, VV, d, a, ZERO, sz, k.imm(es))
        }
        (28, true, _) => {
            want(!i.one && es == 4)?;
            call(l, F::estimate_int, VV, d, a, ZERO, sz, 4 | (u as i64) << 4)
        }
        (29, false, _) => {
            want(whole)?;
            let k = Whole { to: es, u, scale: 0, round: 7, reg: false };
            call(l, F::f_from_int, VV, d, a, ZERO, sz, k.imm(es))
        }
        (29, true, _) => {
            want(whole)?;
            call(l, F::f_estimate, VV, d, a, ZERO, sz, es as i64 | (u as i64) << 4)
        }
        (31, true, true) => {
            want(whole && !i.one)?;
            call(l, F::f_one, VV, d, a, ZERO, sz, es as i64 | (One::Sqrt as i64) << 4)
        }
        (31, true, false) if i.one => call(l, F::f_one, VV, d, a, ZERO, sz, es as i64 | (One::Recpx as i64) << 4),
        _ => return None,
    }
    YES
}

fn pair_of_one(l: &mut Lifter, i: &I) -> Known {
    let (op, second) = (bits(i.w, 16, 12), bit(i.w, 23));
    if op == 27 {
        want(!i.u && i.size == 3)?;
        vi(l, VOp::Srldq, V6, i.a, 8);
        v2(l, VOp::Addq, i.d, i.a, V6);
        cut(l, i.d, 8);
        return YES;
    }
    let es: u8 = match (i.u, bit(i.w, 22)) {
        (false, false) => 2,
        (false, true) => return None,
        (_, d) => 4 << d as u8,
    };
    let k = match (op, second) {
        (12, false) => Two::MaxNum,
        (12, true) => Two::MinNum,
        (13, false) => Two::Add,
        (15, false) => Two::Max,
        (15, true) => Two::Min,
        _ => return None,
    };
    call(l, F::f_pair, VVV, i.d, i.a, i.a, es, es as i64 | (k as i64) << 4);
    YES
}

fn aes(l: &mut Lifter, i: &I) -> Known {
    let (d, a) = (i.d, i.a);
    match bits(i.w, 16, 12) {
        k @ (4 | 5) => {
            zero(l, V7);
            v2(l, VOp::Xor, V6, d, a);
            v2(l, if k == 4 { VOp::Aesenclast } else { VOp::Aesdeclast }, d, V6, V7)
        }
        6 => {
            zero(l, V7);
            v2(l, VOp::Aesdeclast, V6, a, V7);
            v2(l, VOp::Aesenc, d, V6, V7)
        }
        7 => vi(l, VOp::Aesimc, d, a, 0),
        _ => return None,
    }
    YES
}

fn sha(l: &mut Lifter, i: &I) -> Known {
    want(!i.u && i.size == 0)?;
    let k = bits(i.w, 14, 12);
    let f = match k {
        0..=2 => F::sha1_hash,
        3 => F::sha1_su0,
        4 | 5 => F::sha256_hash,
        6 => F::sha256_su1,
        _ => return None,
    };
    call(l, f, D, i.d, i.a, i.b, 16, k as i64);
    YES
}

fn sha_two(l: &mut Lifter, i: &I) -> Known {
    want(i.size == 0)?;
    match bits(i.w, 16, 12) {
        0 => call(l, F::sha1_h, VV, i.d, i.a, ZERO, 4, 0),
        1 => call(l, F::sha1_su1, D1, i.d, i.a, ZERO, 16, 0),
        2 => call(l, F::sha256_su0, D1, i.d, i.a, ZERO, 16, 0),
        _ => return None,
    }
    YES
}

fn hashes(l: &mut Lifter, w: u32) -> Known {
    let r = |hi: u32, lo: u32| vr(bits(w, hi, lo) as u8);
    let (d, a, b, c) = (r(4, 0), r(9, 5), r(20, 16), r(14, 10));
    let (k, low) = (bits(w, 14, 14), bits(w, 11, 10));
    match (bits(w, 24, 21), bit(w, 15)) {
        (0b0000, false) => {
            v2(l, VOp::Xor, V6, b, c);
            v2(l, VOp::Xor, d, a, V6)
        }
        (0b0001, false) => {
            v2(l, VOp::Andn, V6, c, b);
            v2(l, VOp::Xor, d, a, V6)
        }
        (0b0010, false) => {
            let o = l.call(F::sm3_ss1.number(), VVVV, d, a, b, 0);
            (o.c, o.sz) = (c, 16)
        }
        (0b0010, true) if k == 0 => call(l, F::sm3_tt, D, d, a, b, 16, (bits(w, 13, 12) << 2 | low) as i64),
        (0b0011, true) if bits(w, 13, 12) == 0 => {
            let (f, how) = match (k, low) {
                (0, 0) => (F::sha512_h, D),
                (0, 1) => (F::sha512_h2, D),
                (0, 2) => (F::sha512_su1, D),
                (0, _) => {
                    call(l, F::rol64, VV, V6, b, ZERO, 16, 1);
                    v2(l, VOp::Xor, d, a, V6);
                    return YES;
                }
                (_, 0) => (F::sm3_partw1, D),
                (_, 1) => (F::sm3_partw2, D),
                (_, 2) => (F::sm4ekey, VVV),
                _ => return None,
            };
            call(l, f, how, d, a, b, 16, 0)
        }
        (0b0100, _) => {
            v2(l, VOp::Xor, V6, a, b);
            call(l, F::rol64, VV, d, V6, ZERO, 16, 64 - bits(w, 15, 10) as i64)
        }
        (0b0110, true) if bits(w, 20, 12) == 0b0_0000_1000 => match low {
            0 => call(l, F::sha512_su0, D1, d, a, ZERO, 16, 0),
            1 => call(l, F::sm4e, D1, d, a, ZERO, 16, 0),
            _ => return None,
        },
        _ => return None,
    }
    YES
}

fn format(w: u32) -> Option<u8> {
    [Some(4), Some(8), None, Some(2)][bits(w, 23, 22) as usize]
}

fn float(l: &mut Lifter, w: u32) -> Known {
    want(!bit(w, 29))?;
    let sf = bit(w, 31);
    let r = |hi: u32, lo: u32| vr(bits(w, hi, lo) as u8);
    let (d, a, b) = (r(4, 0), r(9, 5), r(20, 16));
    if bit(w, 24) {
        want(!sf)?;
        let es = format(w)?;
        let (turn, less) = (bit(w, 21), bit(w, 15));
        fused(l, d, a, b, r(14, 10), es, es, less != turn, turn);
        return YES;
    }
    if !bit(w, 21) || bits(w, 15, 10) == 0 {
        return float_int(l, w);
    }
    want(!sf)?;
    let es = format(w);
    if bits(w, 14, 10) == 0b10000 {
        return float_one(l, w);
    }
    let es = es?;
    let imm = es as i64;
    if bits(w, 13, 10) == 0b1000 {
        want(bits(w, 15, 14) == 0 && bits(w, 2, 0) == 0)?;
        flags_of(l, a, b, imm | (bits(w, 4, 4) as i64) << 4 | (bits(w, 3, 3) as i64) << 5, None);
        return YES;
    }
    if bits(w, 12, 10) == 0b100 {
        want(bits(w, 9, 5) == 0)?;
        l.movi(T0, float_constant(es, bits(w, 20, 13) as u64));
        l.to_vec(d, T0);
        return YES;
    }
    match bits(w, 11, 10) {
        1 => {
            let (c, not) = cond(l, bits(w, 15, 12));
            l.opi(K::Xor, 8, T4, c, not as i64);
            flags_of(l, a, b, imm | (bits(w, 4, 4) as i64) << 4 | (bits(w, 3, 0) as i64) << 8, Some(T4))
        }
        2 => {
            let k = [Two::Mul, Two::Div, Two::Add, Two::Sub, Two::Max, Two::Min, Two::MaxNum, Two::MinNum, Two::Nmul]
                .get(bits(w, 15, 12) as usize)?;
            call(l, F::f_two, VVV, d, a, b, es, imm | (*k as i64) << 4)
        }
        3 => {
            mem::get_item(l, T1, a, es, 0);
            mem::get_item(l, T2, b, es, 0);
            choose(l, 8, T1, bits(w, 15, 12), T1, T2);
            l.to_vec(d, T1)
        }
        _ => return None,
    }
    YES
}

fn flags_of(l: &mut Lifter, a: u8, b: u8, imm: i64, c: Option<u8>) {
    let o = l.call(
        F::f_flags.number(),
        arg::of(arg::R, arg::V, arg::V, if c.is_some() { arg::R } else { arg::NO }),
        T0,
        a,
        b,
        imm | (c.is_some() as i64) << 6,
    );
    o.c = c.unwrap_or(ZERO);
    for (f, n) in [(FN, 3), (FZ, 2), (FC, 1), (FV, 0)] {
        l.opi(K::Shr, 8, T1, T0, n);
        l.opi(K::And, 8, f, T1, 1);
    }
}

fn float_one(l: &mut Lifter, w: u32) -> Known {
    let (d, a, op) = (vr(bits(w, 4, 0) as u8), vr(bits(w, 9, 5) as u8), bits(w, 20, 15));
    let es = format(w)?;
    let one = |l: &mut Lifter, k: One, more: i64| {
        call(l, F::f_one, VV, d, a, ZERO, es, es as i64 | (k as i64) << 4 | more << 8)
    };
    let sign = 1i64 << (es as u32 * 8 - 1);
    match op {
        0 if es == 8 => vi(l, VOp::Movq, d, a, 0),
        0..=2 => {
            mem::get_item(l, T0, a, es, 0);
            match op {
                1 => _ = l.opi(K::And, 8, T0, T0, sign.wrapping_sub(1)),
                2 => _ = l.opi(K::Xor, 8, T0, T0, sign),
                _ => {}
            }
            l.to_vec(d, T0)
        }
        3 => one(l, One::Sqrt, 0),
        4 | 5 | 7 => {
            let to = [4, 8, 0, 2][op as usize & 3];
            want(to != es)?;
            call(l, F::f_convert, VV, d, a, ZERO, to, es as i64 | (to as i64) << 4)
        }
        6 => {
            want(es == 8)?;
            call(l, F::bf_convert, VV, d, a, ZERO, 2, 4)
        }
        8..=12 => one(l, One::Round, op as i64 - 8),
        14 => one(l, One::Round, 7 | 1 << 4),
        15 => one(l, One::Round, 7),
        16..=19 => {
            want(es > 2)?;
            one(l, One::Round, if op & 1 == 1 { 7 } else { 3 } | (2 + (op as i64 >> 1 & 1)) << 4)
        }
        _ => return None,
    }
    YES
}

fn float_int(l: &mut Lifter, w: u32) -> Known {
    let (sf, rmode, op, fixed) = (bit(w, 31), bits(w, 20, 19), bits(w, 18, 16), !bit(w, 21));
    let (d, n, scale) = (bits(w, 4, 0), bits(w, 9, 5), bits(w, 15, 10));
    let (vd, vn) = (vr(d as u8), vr(n as u8));
    let word = if sf { 8 } else { 4 };
    if !fixed && op >= 6 {
        let part = bits(w, 23, 22);
        let es = match (part, rmode, sf) {
            (0, 0, false) => 4,
            (1, 0, true) => 8,
            (3, 0, _) => 2,
            (2, 1, true) => {
                if op == 6 {
                    mem::get_item(l, wz(d), vn, 8, 1)
                } else {
                    mem::set_item(l, vd, vd, rz(n), 8, 1)
                }
                return YES;
            }
            (1, 3, false) if op == 6 => {
                l.call(F::f_js.number(), RV, T0, vn, ZERO, 8);
                l.opi(K::Shr, 8, FZ, T0, 32);
                l.op(K::Mov, 4, wz(d), T0, ZERO);
                [FN, FC, FV].into_iter().for_each(|f| l.movi(f, 0));
                return YES;
            }
            _ => return None,
        };
        if op == 6 {
            mem::get_item(l, wz(d), vn, es, 0)
        } else {
            l.op(K::Mov, es, T0, rz(n), ZERO);
            l.to_vec(vd, T0)
        }
        return YES;
    }
    let es = format(w)?;
    if fixed {
        want(sf || scale >= 32)?;
    }
    let mut k = Whole {
        to: word,
        u: op & 1 == 1,
        scale: if fixed { 64 - scale as u8 } else { 0 },
        round: rmode as u8,
        reg: true,
    };
    match (op, rmode) {
        (2 | 3, 0) => {
            l.call(F::f_from_int.number(), VR, vd, rz(n), ZERO, k.imm(es)).sz = es;
            return YES;
        }
        (0 | 1, 3) => {}
        (0 | 1, _) if !fixed => {}
        (4 | 5, 0) if !fixed => k.round = 4,
        _ => return None,
    }
    l.call(F::f_to_int.number(), RV, wz(d), vn, ZERO, k.imm(es)).sz = word;
    YES
}
