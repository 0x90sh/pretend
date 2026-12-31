//! Integer instructions, loads, stores and system instructions: Book I chapter 3, Books II and III.

use super::*;
use crate::arch::{RR, RRR};

const T5: u8 = T0 + 5;
const T6: u8 = T0 + 6;
const T7: u8 = T0 + 7;
const TRAP: i64 = 0x1_0000 | TRAP_WORD;

fn mask(mb: u32, me: u32) -> u64 {
    let (x, y) = (!0u64 >> mb, !0u64 << (63 - me));
    if mb <= me {
        x & y
    } else {
        x | y
    }
}

pub fn whole(l: &mut Lifter, w: Word, op: u32) -> Done {
    let (d, a) = (g(w.d()), g(w.a()));
    let sz = l.word();
    let wide = sz == 8;
    match op {
        2 if wide => return trap(l, w, 8, Err(w.si())),
        3 => return trap(l, w, 4, Err(w.si())),
        7 => {
            l.opi(K::Mul, sz, d, a, w.si());
        }
        8 => {
            let v = w.si();
            l.movi(T0, if wide { v as u64 } else { v as u32 as u64 });
            carry32(l, |l, d| l.is(3, 4, d, T0, a));
            l.is(3, sz, T1, T0, a);
            l.op(K::Sub, sz, d, T0, a);
            l.op(K::Mov, 8, CA, T1, ZERO);
        }
        9 if l.feat & feat::OLD != 0 => {
            l.call(F::old_way.number(), RR, d, a, ZERO, w.ui() << 16 | 1264);
        }
        10 | 11 => {
            let n = if w.0 >> 21 & 1 == 0 { 4 } else { 8 };
            if n > sz || w.d() & 2 != 0 {
                return invalid(l);
            }
            compare(l, cr(w.d() >> 2), op == 11, n, a, Err(if op == 11 { w.si() } else { w.ui() }));
        }
        12 | 13 => {
            let v = w.si();
            let carry = |l: &mut Lifter, n: u8, d: u8| {
                let o = l.opi(K::Carry, n, d, a, v);
                (o.b, o.c) = (ZERO, ZERO)
            };
            carry32(l, |l, d| carry(l, 4, d));
            carry(l, sz, T1);
            l.opi(K::Add, sz, d, a, v);
            l.op(K::Mov, 8, CA, T1, ZERO);
            if op == 13 {
                compare(l, cr(0), true, sz, d, Err(0))
            }
        }
        14 | 15 => {
            let v = if op == 14 { w.si() } else { w.si() << 16 };
            if w.a() == 0 {
                l.movi(d, if wide { v as u64 } else { v as u32 as u64 })
            } else {
                l.opi(K::Add, sz, d, a, v);
            }
        }
        20 => rotate(l, w, Err(w.b())),
        21 => rotate(l, w, Err(w.b())),
        22 if l.feat & feat::OLD != 0 => rotate(l, Word(w.0 & 0x3ff_ffff | 20 << 26), Ok(g(w.b()))),
        23 => rotate(l, w, Ok(g(w.b()))),
        24..=29 => {
            let v = if op & 1 == 0 { w.ui() } else { w.ui() << 16 };
            let k = [K::Or, K::Xor, K::And][(op as usize - 24) / 2];
            if w.0 == 0x6000_0000 {
                return Done::Next;
            }
            l.opi(k, sz, a, d, v);
            if op >= 28 {
                compare(l, cr(0), true, sz, a, Err(0))
            }
        }
        30 if wide => return rotate_long(l, w),
        31 => return extended(l, w),
        32..=45 => {
            let up = op & 1 != 0;
            let (n, store, signed) = match op {
                32 | 33 => (4, false, false),
                34 | 35 => (1, false, false),
                36 | 37 => (4, true, false),
                38 | 39 => (1, true, false),
                40 | 41 => (2, false, false),
                42 | 43 => (2, false, true),
                _ => (2, true, false),
            };
            return memory(l, w, n, store, signed, up, Err(w.si()), false);
        }
        46 | 47 => return multiple(l, w, op == 47),
        56 if wide => return quad(l, w, false, w.si() & !15),
        58 if wide => {
            return match w.0 & 3 {
                0 => memory(l, w, 8, false, false, false, Err(w.si() & !3), false),
                1 => memory(l, w, 8, false, false, true, Err(w.si() & !3), false),
                2 => memory(l, w, 4, false, true, false, Err(w.si() & !3), false),
                _ => invalid(l),
            }
        }
        62 if wide => {
            return match w.0 & 3 {
                0 => memory(l, w, 8, true, false, false, Err(w.si() & !3), false),
                1 => memory(l, w, 8, true, false, true, Err(w.si() & !3), false),
                2 => quad(l, w, true, w.si() & !3),
                _ => invalid(l),
            }
        }
        _ => return invalid(l),
    }
    Done::Next
}

fn carry32(l: &mut Lifter, f: impl Fn(&mut Lifter, u8)) {
    if l.bits == 64 {
        f(l, CA32)
    }
}

fn add(l: &mut Lifter, w: Word, d: u8, a: u8, b: Result<u8, i64>, c: u8, carries: bool) {
    let sz = l.word();
    let step = |l: &mut Lifter, k: K, sz: u8, d: u8| {
        let o = match b {
            Ok(b) => l.op(k, sz, d, a, b),
            Err(v) => l.opi(k, sz, d, a, v),
        };
        o.c = c
    };
    let oe = w.0 >> 10 & 1 != 0;
    match b {
        Ok(b) => l.op(K::Add, sz, T5, a, b),
        Err(v) => l.opi(K::Add, sz, T5, a, v),
    };
    if c != ZERO {
        l.op(K::Add, sz, T5, T5, c);
    }
    if oe {
        step(l, K::Over, sz, T6);
        if sz == 8 {
            step(l, K::Over, 4, T7)
        }
    }
    if carries {
        carry32(l, |l, _| step(l, K::Carry, 4, T0));
        step(l, K::Carry, sz, CA);
        carry32(l, |l, d| {
            l.op(K::Mov, 8, d, T0, ZERO);
        });
    }
    l.op(K::Mov, sz, d, T5, ZERO);
    if oe {
        overflow(l, T6, if sz == 8 { T7 } else { ZERO })
    }
    record(l, w, d)
}

pub fn overflow(l: &mut Lifter, ov: u8, ov32: u8) {
    l.call(F::ov_put.number(), RRR, SO, ov, ov32, 0).c = SO;
    l.ops.last_mut().unwrap().fl = arg::of(arg::R, arg::R, arg::R, arg::R)
}

fn rotate(l: &mut Lifter, w: Word, by: Result<u8, u32>) {
    let (s, a, sz) = (g(w.d()), g(w.a()), l.word());
    let (mb, me, insert) = (w.c(), w.0 >> 1 & 31, w.0 >> 26 == 20);
    let around = mb > me;
    let m = if sz == 8 { mask(mb + 32, me + 32) } else { mask(mb + 32, me + 32) as u32 as u64 };
    if let (Err(n), false) = (by, insert) {
        let k = if n != 0 && mb == 0 && me == 31 - n {
            Some((K::Shl, n))
        } else if n != 0 && me == 31 && mb == 32 - n {
            Some((K::Shr, mb))
        } else {
            None
        };
        if let Some((k, n)) = k {
            l.opi(k, 4, a, s, n as i64);
            return record(l, w, a);
        }
    }
    let mut v = s;
    match by {
        Err(0) if sz == 8 && around => {
            l.op(K::Mov, 4, T3, s, ZERO);
            v = T3
        }
        Err(0) => {}
        Err(n) => {
            l.opi(K::Rol, 4, T3, s, n as i64);
            v = T3
        }
        Ok(b) => {
            l.op(K::Rol, 4, T3, s, b);
            v = T3
        }
    }
    if sz == 8 && around {
        l.op(K::Lea, 8, T3, v, v).c = 32;
        v = T3
    }
    if insert {
        l.opi(K::And, sz, T4, v, m as i64);
        l.opi(K::And, sz, T3, a, !m as i64);
        l.op(K::Or, sz, a, T3, T4);
    } else if m == 0xffff_ffff {
        l.op(K::Mov, 4, a, v, ZERO);
    } else {
        l.opi(K::And, sz, a, v, m as i64);
    }
    record(l, w, a)
}

fn rotate_long(l: &mut Lifter, w: Word) -> Done {
    let (s, a) = (g(w.d()), g(w.a()));
    let sh = w.b() | (w.0 >> 1 & 1) << 5;
    let mb = w.c() | w.0 & 0x20;
    let kind = w.0 >> 1 & 15;
    let (m, by) = match kind {
        0 | 1 => (mask(mb, 63), Some(sh)),
        2 | 3 => (mask(0, mb), Some(sh)),
        4 | 5 => (mask(mb, 63 - sh), Some(sh)),
        6 | 7 => (mask(mb, 63 - sh), Some(sh)),
        8 => (mask(mb, 63), None),
        9 => (mask(0, mb), None),
        _ => return invalid(l),
    };
    let shift = match by {
        Some(n) if n != 0 && kind < 4 && m == !0 << n => Some((K::Shl, n)),
        Some(n) if n != 0 && kind < 4 && m == !0 >> (64 - n) => Some((K::Shr, 64 - n)),
        _ => None,
    };
    if let Some((k, n)) = shift {
        l.opi(k, 8, a, s, n as i64);
        record(l, w, a);
        return Done::Next;
    }
    let v = match by {
        Some(0) => s,
        Some(n) => {
            l.opi(K::Rol, 8, T3, s, n as i64);
            T3
        }
        None => {
            l.op(K::Rol, 8, T3, s, g(w.b()));
            T3
        }
    };
    if kind == 6 || kind == 7 {
        l.opi(K::And, 8, T4, v, m as i64);
        l.opi(K::And, 8, T3, a, !m as i64);
        l.op(K::Or, 8, a, T3, T4);
    } else {
        l.opi(K::And, 8, a, v, m as i64);
    }
    record(l, w, a);
    Done::Next
}

fn trap(l: &mut Lifter, w: Word, sz: u8, b: Result<u8, i64>) -> Done {
    let to = w.d();
    let ask = |l: &mut Lifter, d: u8, cc: u8| match b {
        Ok(b) => l.is(cc, sz, d, g(w.a()), b),
        Err(v) => l.is_imm(cc, sz, d, g(w.a()), v),
    };
    let (s, u, eq) = (to >> 3 & 3, to & 3, to >> 2 & 1 != 0);
    if s == 3 && eq || u == 3 && eq {
        always(l, TRAP);
        return Done::Break;
    }
    let cc = |two: u32, less: u8, more: u8, eq: bool| match (two, eq) {
        (2, false) => less,
        (2, true) => more ^ 1,
        (1, false) => more,
        (1, true) => less ^ 1,
        (3, _) => 5,
        _ => 4,
    };
    match (s, u) {
        (0, 0) if !eq => return Done::Next,
        (_, 0) => ask(l, T0, cc(s, 12, 15, eq)),
        (0, _) => ask(l, T0, cc(u, 2, 7, eq)),
        _ => {
            ask(l, T0, cc(s, 12, 15, eq));
            ask(l, T1, cc(u, 2, 7, eq));
            l.op(K::Or, 8, T0, T0, T1);
        }
    }
    l.raise_if(T0, TRAP);
    Done::Next
}

#[allow(clippy::too_many_arguments)]
fn memory(
    l: &mut Lifter,
    w: Word,
    n: u8,
    store: bool,
    signed: bool,
    update: bool,
    off: Result<u8, i64>,
    turned: bool,
) -> Done {
    let (d, a, sz) = (g(w.d()), g0(w.a()), l.word());
    if update && (w.a() == 0 || !store && w.a() == w.d()) {
        return invalid(l);
    }
    let (b, imm) = match off {
        Ok(b) => (b, 0),
        Err(v) => (ZERO, v),
    };
    let old = l.mode;
    if turned {
        l.mode ^= mode::BIG
    }
    let first = update && !store && b == d;
    if first {
        l.op(K::Add, sz, T3, a, b);
    }
    if store {
        l.write_at(n, d, a, b, 0, imm, T4)
    } else {
        l.read_at(n, signed, d, a, b, 0, imm)
    }
    l.mode = old;
    if first {
        l.op(K::Mov, sz, a, T3, ZERO);
    } else if update {
        match off {
            Ok(b) => l.op(K::Add, sz, a, a, b),
            Err(v) => l.opi(K::Add, sz, a, a, v),
        };
    }
    Done::Next
}

fn always(l: &mut Lifter, what: i64) {
    l.movi(T0, 1);
    l.raise_if(T0, what)
}

/// A little-endian supervisor gets an alignment interrupt from string and multiple instructions. For
/// user programs the operating system emulates them.
fn no_rows(l: &mut Lifter) -> bool {
    let no = !l.big() && !user(l);
    if no {
        always(l, 5)
    }
    no
}

fn multiple(l: &mut Lifter, w: Word, store: bool) -> Done {
    let (d, a, imm) = (w.d(), w.a(), w.si());
    if !store && a >= d && a != 0 || !store && d == 0 {
        return invalid(l);
    }
    if no_rows(l) {
        return Done::Break;
    }
    l.at(T3, g0(a), imm);
    let at = |i: u32| (i - d) as i64 * 4;
    if store {
        // probe the whole range first, so that a fault changes no register
        l.op(K::Probe, 8, ZERO, T3, 4 * (32 - d) as u8);
        (d..32).for_each(|i| l.write(4, g(i), T3, at(i), T4));
        return Done::Next;
    }
    l.read(4, false, T1, T3, 0);
    if d < 31 {
        l.read(4, false, T2, T3, at(31));
        (d + 1..31).for_each(|i| l.read(4, false, g(i), T3, at(i)));
        l.op(K::Mov, 8, g(31), T2, ZERO);
    }
    l.op(K::Mov, 8, g(d), T1, ZERO);
    Done::Next
}

fn quad(l: &mut Lifter, w: Word, store: bool, imm: i64) -> Done {
    let (d, a) = (w.d(), w.a());
    if d & 1 != 0 || !store && d == a {
        return invalid(l);
    }
    l.at(T3, g0(a), imm);
    l.check_aligned(T3, 16);
    let (hi, lo) = if l.big() { (0, 8) } else { (8, 0) };
    if store {
        let o = l.op(K::Probe, 8, ZERO, T3, 16);
        o.b = 16;
        l.write(8, g(d), T3, hi, T4);
        l.write(8, g(d + 1), T3, lo, T4);
    } else {
        l.read(8, false, T0, T3, hi);
        l.read(8, false, g(d + 1), T3, lo);
        l.op(K::Mov, 8, g(d), T0, ZERO);
    }
    Done::Next
}

fn extended(l: &mut Lifter, w: Word) -> Done {
    let sz = l.word();
    let wide = sz == 8;
    let (d, a, b) = (g(w.d()), g(w.a()), g(w.b()));
    let xo = w.xo();
    let vectors = l.feat & (feat::SPE | feat::MAC) == 0;
    if l.feat & feat::SPE != 0 {
        let plain = [
            (31, 23),
            (95, 87),
            (287, 279),
            (159, 151),
            (223, 215),
            (415, 407),
            (63, 54),
            (319, 278),
            (255, 246),
            (127, 86),
            (1023, 1014),
            (991, 982),
        ];
        if let Some((_, n)) = plain.iter().find(|p| p.0 == xo) {
            return if user(l) { invalid(l) } else { extended(l, Word(w.0 & !(0x3ff << 1) | n << 1)) };
        }
    }
    let logic = |l: &mut Lifter, k: K| {
        l.op(k, sz, a, d, b);
        record(l, w, a);
        Done::Next
    };
    let bits = |l: &mut Lifter, what: Bits, to: u8, x: u8, y: u8| {
        l.call(F::bitwise.number(), RRR, to, x, y, what as i64);
        Done::Next
    };
    if w.0 & 0x3f == 30 {
        let (c, no) = condition(l, w.c(), false);
        debug_assert!(!no);
        l.pick(sz, d, c, g0(w.a()), b);
        return Done::Next;
    }
    if xo & 0x1ff != xo && xo != 0x3ff && is_sum(xo & 0x1ff) || is_sum(xo) {
        return sums(l, w, xo & 0x1ff);
    }
    match xo {
        0 | 32 => {
            let n = if w.0 >> 21 & 1 == 0 { 4 } else { 8 };
            if n > sz || w.d() & 2 != 0 {
                return invalid(l);
            }
            compare(l, cr(w.d() >> 2), xo == 0, n, a, Ok(b));
        }
        4 => return trap(l, w, 4, Ok(b)),
        68 if wide => return trap(l, w, 8, Ok(b)),
        28 => return logic(l, K::And),
        444 if d == b => {
            l.op(K::Mov, sz, a, d, ZERO);
            record(l, w, a)
        }
        444 => return logic(l, K::Or),
        316 if d == b => {
            l.movi(a, 0);
            record(l, w, a)
        }
        316 => return logic(l, K::Xor),
        476 | 124 | 284 => {
            let k = [K::And, K::Or, K::Xor][[476, 124, 284].iter().position(|x| *x == xo).unwrap()];
            l.op(k, sz, T0, d, b);
            l.op(K::Not, sz, a, T0, ZERO);
            record(l, w, a)
        }
        60 | 412 => {
            l.op(K::Not, sz, T0, b, ZERO);
            l.op(if xo == 60 { K::And } else { K::Or }, sz, a, d, T0);
            record(l, w, a)
        }
        24 | 536 => {
            let mut v = d;
            if wide {
                l.op(K::Mov, 4, T0, d, ZERO);
                v = T0
            }
            if xo == 24 {
                l.op(K::Shl, 8, T0, v, b);
                l.op(K::Mov, 4, a, T0, ZERO);
            } else {
                l.op(K::Shr, 8, a, v, b);
            }
            record(l, w, a)
        }
        792 => {
            l.op(K::Sext32, 8, T0, d, ZERO);
            l.op(K::Sar, 8, T1, T0, b);
            l.op(K::Shl, 8, T2, T1, b);
            l.is(5, 8, T2, T2, T0);
            shifted(l, w, a, T0, T1, T2)
        }
        824 => {
            let n = w.b();
            l.op(K::Sext32, 8, T0, d, ZERO);
            shift_right(l, w, a, T0, n)
        }
        826 | 827 if wide => shift_right(l, w, a, d, w.b() | (xo & 1) << 5),
        27 | 539 if wide => {
            l.op(if xo == 27 { K::Shl } else { K::Shr }, 8, T0, d, b);
            l.opi(K::And, 8, T1, b, 64);
            l.pick(8, a, T1, ZERO, T0);
            record(l, w, a)
        }
        794 if wide => {
            l.op(K::Sar, 8, T1, d, b);
            l.op(K::Shl, 8, T2, T1, b);
            l.is(5, 8, T2, T2, d);
            l.opi(K::And, 8, T3, b, 64);
            l.opi(K::Sar, 8, T0, d, 63);
            l.pick(8, T1, T3, T0, T1);
            l.op(K::Or, 8, T2, T2, T3);
            l.is_imm(5, 8, T2, T2, 0);
            shifted(l, w, a, d, T1, T2)
        }
        890 | 891 if wide => {
            l.op(K::Sext32, 8, T0, d, ZERO);
            l.opi(K::Shl, 8, a, T0, (w.b() | (xo & 1) << 5) as i64);
            record(l, w, a)
        }
        954 | 922 | 986 => {
            let n = [1, 2, 4][[954, 922, 986].iter().position(|x| *x == xo).unwrap()];
            if n == 4 && !wide {
                return invalid(l);
            }
            l.extend(n, true, a, d);
            record(l, w, a)
        }
        26 | 58 | 538 | 570 => {
            let n = if xo & 32 == 0 { 4 } else { 8 };
            if n > sz {
                return invalid(l);
            }
            l.pure(if xo < 512 { Pure::Lzcnt } else { Pure::Tzcnt }, n, a, d, ZERO).fl = 0;
            record(l, w, a)
        }
        506 if wide => {
            l.pure(Pure::Popcnt, 8, a, d, ZERO).fl = 0;
        }
        378 => return bits(l, Bits::Popcntw, a, d, ZERO),
        122 => return bits(l, if wide { Bits::Popcntb } else { Bits::Popcntb4 }, a, d, ZERO),
        154 => return bits(l, Bits::Prtyw, a, d, ZERO),
        186 if wide => return bits(l, Bits::Prtyd, a, d, ZERO),
        508 => return bits(l, if wide { Bits::Cmpb } else { Bits::Cmpb4 }, a, d, b),
        252 if wide => return bits(l, Bits::Bpermd, a, d, b),
        282 => return bits(l, Bits::Cdtbcd, a, d, ZERO),
        314 => return bits(l, Bits::Cbcdtd, a, d, ZERO),
        74 => return bits(l, Bits::Addg6s, d, a, b),
        192 => {
            let one = w.0 >> 21 & 1 == 0;
            return bits(l, if one { Bits::Cmprb } else { Bits::Cmprb2 }, cr(w.d() >> 2), a, b);
        }
        224 if wide => return bits(l, Bits::Cmpeqb, cr(w.d() >> 2), a, b),
        59 if wide => return bits(l, Bits::Cntlzdm, a, d, b),
        571 if wide => return bits(l, Bits::Cnttzdm, a, d, b),
        220 if wide => return bits(l, Bits::Cfuged, a, d, b),
        156 | 188 if wide => {
            l.pure(if xo == 156 { Pure::Pdep } else { Pure::Pext }, 8, a, d, b).fl = 0;
        }
        219 if wide => return bits(l, Bits::Brh, a, d, ZERO),
        155 if wide => {
            l.op(K::Bswap, 8, T0, d, ZERO);
            l.opi(K::Rol, 8, a, T0, 32);
        }
        187 if wide => l.swap(8, a, d),
        384 | 416 | 448 | 480 if wide => {
            let (c, _) = condition(l, w.a(), false);
            l.is_imm(if xo & 32 == 0 { 5 } else { 4 }, 8, d, c, 0);
            if xo & 64 != 0 {
                l.op(K::Neg, 8, d, d, ZERO);
            }
        }
        128 => {
            let f = cr(w.a() >> 2);
            l.opi(K::Shr, 8, T0, f, 3);
            l.op(K::Neg, sz, T1, T0, ZERO);
            l.opi(K::Shr, 8, T2, f, 2);
            l.opi(K::And, 8, T2, T2, 1);
            l.pick(8, d, T0, T1, T2);
        }
        755 if wide => {
            l.call(F::random.number(), arg::R, d, ZERO, ZERO, (w.a() & 3) as i64);
        }
        23 => return memory(l, w, 4, false, false, false, Ok(b), false),
        55 => return memory(l, w, 4, false, false, true, Ok(b), false),
        87 => return memory(l, w, 1, false, false, false, Ok(b), false),
        119 => return memory(l, w, 1, false, false, true, Ok(b), false),
        279 => return memory(l, w, 2, false, false, false, Ok(b), false),
        311 => return memory(l, w, 2, false, false, true, Ok(b), false),
        343 => return memory(l, w, 2, false, true, false, Ok(b), false),
        375 => return memory(l, w, 2, false, true, true, Ok(b), false),
        21 if wide => return memory(l, w, 8, false, false, false, Ok(b), false),
        53 if wide => return memory(l, w, 8, false, false, true, Ok(b), false),
        341 if wide => return memory(l, w, 4, false, true, false, Ok(b), false),
        373 if wide => return memory(l, w, 4, false, true, true, Ok(b), false),
        151 => return memory(l, w, 4, true, false, false, Ok(b), false),
        183 => return memory(l, w, 4, true, false, true, Ok(b), false),
        215 => return memory(l, w, 1, true, false, false, Ok(b), false),
        247 => return memory(l, w, 1, true, false, true, Ok(b), false),
        407 => return memory(l, w, 2, true, false, false, Ok(b), false),
        439 => return memory(l, w, 2, true, false, true, Ok(b), false),
        149 if wide => return memory(l, w, 8, true, false, false, Ok(b), false),
        181 if wide => return memory(l, w, 8, true, false, true, Ok(b), false),
        534 => return memory(l, w, 4, false, false, false, Ok(b), true),
        790 => return memory(l, w, 2, false, false, false, Ok(b), true),
        662 => return memory(l, w, 4, true, false, false, Ok(b), true),
        918 => return memory(l, w, 2, true, false, false, Ok(b), true),
        532 if wide => return memory(l, w, 8, false, false, false, Ok(b), true),
        660 if wide => return memory(l, w, 8, true, false, false, Ok(b), true),
        533 | 597 | 661 | 725 => {
            if no_rows(l) {
                return Done::Break;
            }
            let f = if xo < 640 { F::load_string } else { F::store_string };
            let imm =
                w.d() as i64 | (w.a() as i64) << 8 | (w.b() as i64) << 16 | if xo & 64 != 0 { 1 << 24 } else { 0 };
            l.call_big(f.number(), ZERO, ZERO, ZERO, imm);
        }
        52 | 116 | 20 | 84 | 276 => {
            let n = [1, 2, 4, 8, 16][[52, 116, 20, 84, 276].iter().position(|x| *x == xo).unwrap()];
            if n >= 8 && !wide {
                return invalid(l);
            }
            return reserve(l, w, n);
        }
        694 | 726 | 150 | 214 | 182 => {
            let n = [1, 2, 4, 8, 16][[694, 726, 150, 214, 182].iter().position(|x| *x == xo).unwrap()];
            if n >= 8 && !wide || !w.rc() {
                return invalid(l);
            }
            return store_reserved(l, w, n);
        }
        582 | 614 | 710 | 742 if wide => {
            let n = if xo & 32 == 0 { 4 } else { 8 };
            l.at(T3, g0(w.a()), 0);
            let imm = w.d() as i64 | (w.b() as i64) << 8 | (n as i64) << 16 | if xo >= 640 { 1 << 24 } else { 0 };
            l.call_big(F::old_way.number(), ZERO, T3, ZERO, imm | 1 << 32);
        }
        86 | 54 | 982 | 470 => {
            if xo == 470 && user(l) {
                return invalid(l);
            }
            let o = l.op(K::Load, 1, T4, g0(w.a()), b);
            o.im = !wide
        }
        278 | 246 | 22 | 758 | 598 | 854 | 30 | 62 | 566 | 342 | 374 | 822 => {
            if xo == 566 && user(l) {
                return invalid(l);
            }
        }
        1014 => {
            let line = if wide { 128 } else { 32 };
            l.op(K::Add, sz, T3, g0(w.a()), b);
            l.opi(K::And, sz, T3, T3, -line);
            let o = l.op(K::Probe, 8, ZERO, T3, ZERO);
            o.b = line as u8;
            for i in 0..line / 8 {
                l.write(1.max(8), ZERO, T3, 8 * i, T4)
            }
        }
        486 if l.feat & feat::MAC != 0 => return Done::NoRule,
        486 | 166 | 134 | 390 | 230 if !vectors => {}
        966 | 454 if !vectors => {
            if user(l) {
                return invalid(l);
            }
        }
        306 | 370 | 978 | 1010 | 946 | 914 | 786 | 18 if !wide => {
            if user(l) {
                return invalid(l);
            }
            return entry(l, w);
        }
        306 | 274 | 402 | 434 | 466 | 498 | 851 | 915 | 979 if wide && l.feat & feat::UNIT != feat::NONE => {
            if user(l) {
                return invalid(l);
            }
            let how = if xo == 498 { (w.d() as i64 & 7) << 16 } else { 0 };
            l.call_big(F::slb.number(), if matches!(xo, 851 | 915 | 979) { d } else { ZERO }, b, d, xo as i64 | how);
            if xo == 979 && w.rc() {
                l.op(K::Lea, 8, cr(0), SO, T0).c = 1;
            }
            if !matches!(xo, 851 | 915 | 979) {
                return Done::Break;
            }
        }
        306 | 274 | 434 | 498 | 370 | 402 | 978 | 1010 | 786 | 18 | 338 | 850 | 206 | 238 | 142 | 174 | 838 => {
            if user(l) && xo != 838 {
                return invalid(l);
            }
        }
        946 | 914 => return if user(l) { invalid(l) } else { Done::NoRule },
        19 => {
            if w.0 >> 20 & 1 == 0 {
                l.op(K::Lea, 8, T0, cr(1), cr(0)).c = 4;
                for i in 2..8 {
                    l.op(K::Lea, 8, T0, cr(i), T0).c = 4;
                }
                l.op(K::Mov, sz, d, T0, ZERO);
            } else {
                let m = w.0 >> 12 & 0xff;
                if m.count_ones() != 1 {
                    return Done::Next;
                }
                let i = 7 - m.trailing_zeros();
                l.opi(K::Shl, 8, T0, cr(i), 28 - 4 * i as i64);
                l.op(K::Mov, sz, d, T0, ZERO);
            }
        }
        144 => {
            let m = w.0 >> 12 & 0xff;
            if w.0 >> 20 & 1 != 0 && m.count_ones() != 1 {
                return Done::Next;
            }
            for i in (0..8).filter(|i| m >> (7 - i) & 1 != 0) {
                l.opi(K::Shr, 8, T0, d, 28 - 4 * i as i64);
                l.opi(K::And, 8, cr(i), T0, 15);
            }
        }
        512 if !wide => {
            l.call(F::xer_get.number(), arg::of(arg::R, arg::R, arg::R, arg::R), T0, CA, SO, 0).c = CA32;
            l.opi(K::Shr, 8, cr(w.d() >> 2), T0, 28);
            l.opi(K::And, 8, T0, T0, 0xfff_ffff);
            l.call(F::xer_put.number(), arg::of(arg::NO, arg::R, arg::NO, arg::NO), ZERO, T0, ZERO, 0);
            l.movi(CA, 0);
            l.movi(SO, 0);
        }
        576 if wide => {
            l.call(F::xer_get.number(), arg::of(arg::R, arg::R, arg::R, arg::R), T0, CA, SO, 0).c = CA32;
            l.opi(K::Shr, 8, T1, T0, 27);
            l.opi(K::And, 8, T1, T1, 8);
            l.opi(K::Shr, 8, T0, T0, 17);
            l.opi(K::And, 8, T0, T0, 4);
            l.op(K::Or, 8, T0, T0, T1);
            l.op(K::Lea, 8, T0, T0, CA).c = 1;
            l.op(K::Add, 8, cr(w.d() >> 2), T0, CA32);
        }
        339 | 371 => return from_spr(l, w),
        467 => return to_spr(l, w),
        83 => {
            if user(l) {
                return invalid(l);
            }
            l.call(F::msr_get.number(), arg::R, d, ZERO, ZERO, 0);
        }
        146 | 178 | 131 | 163 => {
            if user(l) || xo == 178 && !wide {
                return invalid(l);
            }
            let imm = match xo {
                131 => 3,
                163 => 4 | (w.0 as i64 >> 15 & 1) << 8,
                _ if w.0 >> 16 & 1 != 0 => 2,
                146 => 0,
                _ => 1,
            };
            l.call_big(F::msr_put.number(), ZERO, d, ZERO, imm | one_order(l)).im = true;
            return Done::Break;
        }
        210 | 595 if !wide => {
            if user(l) {
                return invalid(l);
            }
            let i = (w.a() & 15) as i64;
            if xo == 210 {
                l.call_big(F::segment_put.number(), ZERO, d, ZERO, i);
            } else {
                get_sys(l, SEGS as i64 + i, d)
            }
        }
        242 | 659 if !wide => {
            if user(l) {
                return invalid(l);
            }
            if xo == 242 {
                l.call_big(F::segment_put.number(), ZERO, d, b, 16);
            } else {
                l.call(F::old_way.number(), arg::of(arg::R, arg::NO, arg::R, arg::NO), d, d, b, xo as i64);
            }
        }
        310 | 438 if !wide && l.feat & !feat::UNIT == 0 => return Done::NoRule,
        774 | 902 | 654 | 686 | 718 | 750 | 782 | 814 | 846 | 878 | 910 | 942 | 1006 if wide => return Done::NoRule,
        78 => {
            l.call(F::old_way.number(), arg::of(arg::R, arg::R, arg::R, arg::NO), T0, d, b, 78);
            l.op(K::Mov, 4, a, T0, ZERO);
            l.call(F::old_way.number(), arg::of(arg::NO, arg::R, arg::NO, arg::NO), ZERO, T0, ZERO, 79);
            if w.rc() {
                l.call(F::old_way.number(), arg::of(arg::R, arg::R, arg::R, arg::R), cr(0), d, b, 80).c = SO;
            }
        }
        535 | 567 | 599 | 631 | 663 | 695 | 727 | 759 | 983 | 855 | 887 | 791 | 919 => return point_memory(l, w),
        6 | 7 | 38 | 39 | 71 | 103 | 135 | 167 | 199 | 231 | 359 | 487 if vectors => return vector_memory(l, w),
        _ if l.feat & feat::SPE != 0 && matches!(xo, 799 | 927) => return signal_memory(l, w),
        _ if l.feat & feat::OLD != 0 => return old(l, w),
        _ if vectors => return vsx_memory(l, w),
        _ => return invalid(l),
    }
    Done::Next
}

pub fn one_order(l: &Lifter) -> i64 {
    if l.feat & (feat::SPE | feat::MAC | feat::OLD) != 0 {
        1 << 20
    } else {
        0
    }
}

fn entry(l: &mut Lifter, w: Word) -> Done {
    let (unit, a, b, d) = (l.feat & feat::UNIT, g(w.a()), g(w.b()), g(w.d()));
    let mine = matches!(unit, feat::ZONES | feat::E440);
    match (w.xo(), unit) {
        (306, 0 | feat::SOFT) => l.call_big(F::tlb_drop.number(), ZERO, b, ZERO, 0),
        (370, feat::ZONES) => l.call_big(F::tlb_none.number(), ZERO, ZERO, ZERO, 0),
        (978 | 1010, 0 | feat::SOFT) => l.call_big(F::tlb_load.number(), ZERO, b, ZERO, (w.xo() == 1010) as i64),
        (978, _) if mine => l.call_big(F::tlb_put.number(), ZERO, a, d, w.b() as i64),
        (946, _) if mine => l.call_big(F::tlb_get.number(), d, a, ZERO, w.b() as i64),
        (978, feat::E500) => l.call_big(F::mas.number(), ZERO, ZERO, ZERO, 0),
        (946, feat::E500) => l.call_big(F::mas.number(), ZERO, ZERO, ZERO, 1),
        (914 | 786 | 18, _) => {
            l.op(K::Add, 4, T3, g0(w.a()), b);
            if mine && w.xo() == 914 {
                l.call_big(F::tlb_find.number(), T0, T3, ZERO, 0);
                l.op(K::Mov, 4, d, T0, ZERO);
                if w.rc() {
                    l.opi(K::Shr, 8, T0, T0, 32);
                    l.op(K::Lea, 8, cr(0), SO, T0).c = 1;
                }
                return Done::Next;
            }
            let how = match w.xo() {
                _ if unit != feat::E500 => return Done::NoRule,
                914 => 2,
                786 => 3,
                _ => 4 | (w.d() as i64 & 3) << 8,
            };
            l.call_big(F::mas.number(), ZERO, T3, ZERO, how)
        }
        (946, _) | (978 | 1010, feat::NONE) => return Done::NoRule,
        _ => return Done::Next,
    };
    Done::Break
}

fn get_sys(l: &mut Lifter, at: i64, d: u8) {
    l.call(F::spr_get.number(), arg::R, d, ZERO, ZERO, at);
}

fn from_spr(l: &mut Lifter, w: Word) -> Done {
    let (n, d, sz) = ((w.a() | w.b() << 5) as u16, g(w.d()), l.word());
    let wide = sz == 8;
    if n & 16 != 0 && user(l) {
        return invalid(l);
    }
    match n {
        1 => {
            l.call(F::xer_get.number(), arg::of(arg::R, arg::R, arg::R, arg::R), d, CA, SO, 0).c = CA32;
        }
        8 => {
            l.op(K::Mov, sz, d, LR, ZERO);
        }
        9 => {
            l.op(K::Mov, sz, d, CTR, ZERO);
        }
        268 | 269 | 526 | 527 => {
            l.call_big(F::spr_time.number(), d, ZERO, ZERO, (n & 1) as i64);
            return Done::Alone;
        }
        4 | 5 if l.feat & feat::OLD != 0 => {
            l.call_big(F::spr_time.number(), d, ZERO, ZERO, n as i64);
            return Done::Alone;
        }
        6 if l.feat & feat::OLD != 0 => get_sys(l, place(22, wide).unwrap() as i64, d),
        // 32 KB caches with 8 ways and 32-byte lines; programs use this register to size their loops
        515 | 516 if l.feat & feat::SPE != 0 => l.movi(d, 0x3820),
        _ => match place(n, wide) {
            Some(p) => get_sys(l, p as i64, d),
            // these numbers request emulation assistance, all others are no-ops
            None if matches!(n, 0 | 4 | 5 | 6) || user(l) => return invalid(l),
            None => {}
        },
    }
    Done::Next
}

fn to_spr(l: &mut Lifter, w: Word) -> Done {
    let (n, s, sz) = ((w.a() | w.b() << 5) as u16, g(w.d()), l.word());
    let wide = sz == 8;
    if n & 16 != 0 && user(l) {
        return invalid(l);
    }
    match n {
        1 => {
            l.call(F::xer_put.number(), arg::of(arg::NO, arg::R, arg::NO, arg::NO), ZERO, s, ZERO, 0);
            for (d, b) in [(SO, 31), (CA, 29), (CA32, 18)] {
                if d != CA32 || wide {
                    l.opi(K::Shr, 8, T0, s, b);
                    l.opi(K::And, 8, d, T0, 1);
                }
            }
        }
        8 | 9 => {
            l.op(K::Mov, sz, if n == 8 { LR } else { CTR }, s, ZERO);
        }
        287 | 1023 | 259..=263 | 268 | 269 | 3 if !(wide && n == 3) => {
            if user(l) {
                return invalid(l);
            }
        }
        768..=783 if wide => {}
        928..=930 | 936..=942 | 688 | 689 if !wide => {}
        284 | 285 | 286 => {}
        _ => match place(n, wide) {
            Some(p) if tables::matters(n, wide) => {
                l.call_big(F::spr_maps.number(), ZERO, s, ZERO, p as i64 | (n as i64) << 16);
                return Done::Break;
            }
            Some(p) => {
                l.call(
                    F::spr_put.number(),
                    arg::of(arg::NO, arg::R, arg::NO, arg::NO),
                    ZERO,
                    s,
                    ZERO,
                    p as i64 | (n as i64) << 16,
                );
            }
            None if matches!(n, 0 | 4 | 5 | 6) || user(l) => return invalid(l),
            None => {}
        },
    }
    Done::Next
}

fn reserve(l: &mut Lifter, w: Word, n: u8) -> Done {
    let (sz, d) = (l.word(), w.d());
    if n == 16 && (d & 1 != 0 || d == w.a() || d == w.b()) {
        return invalid(l);
    }
    l.op(K::Add, sz, T3, g0(w.a()), g(w.b()));
    l.check_aligned(T3, n);
    let how = arg::of(arg::NO, arg::R, arg::R, arg::R);
    if n == 16 {
        l.op(K::Load, 8, T0, T3, ZERO);
        l.op(K::Load, 8, T1, T3, ZERO).imm = 8;
        l.call(F::reserve.number(), how, ZERO, T3, T1, 16).c = T0;
        let (hi, lo) = if l.big() { (T0, T1) } else { (T1, T0) };
        let k = if l.big() { K::Bswap } else { K::Mov };
        l.op(k, 8, g(d), hi, ZERO);
        l.op(k, 8, g(d + 1), lo, ZERO);
    } else {
        l.op(K::Load, n, T0, T3, ZERO);
        l.call(F::reserve.number(), how, ZERO, T3, T0, n as i64).c = ZERO;
        if l.big() {
            l.swap(n, g(d), T0)
        } else {
            l.op(K::Mov, 8, g(d), T0, ZERO);
        }
    }
    Done::Next
}

fn store_reserved(l: &mut Lifter, w: Word, n: u8) -> Done {
    let (sz, d) = (l.word(), w.d());
    if n == 16 && d & 1 != 0 {
        return invalid(l);
    }
    l.op(K::Add, sz, T3, g0(w.a()), g(w.b()));
    l.check_aligned(T3, n);
    l.call(F::reserved_at.number(), RR, T2, T3, ZERO, n as i64);
    // the store only succeeds if memory still holds the value that was read, since another thread
    // may have run
    l.movi(T0, 0);
    l.movi(T1, 0);
    let part = n.min(8);
    let mut o = l.op(K::LoadIf, part, T1, T3, ZERO);
    o.c = T2;
    if n == 16 {
        o.d = T0;
        o = l.op(K::LoadIf, 8, T1, T3, ZERO);
        (o.c, o.imm) = (T2, 8);
    }
    l.call(F::reserved_is.number(), arg::of(arg::R, arg::R, arg::R, arg::R), T2, T2, T1, 0).c = T0;
    if n == 16 {
        let (first, second) = if l.big() { (d, d + 1) } else { (d + 1, d) };
        let o = l.op(K::Probe, 8, ZERO, T3, ZERO);
        (o.b, o.c, o.im) = (16, T2, true);
        for (r, at) in [(first, 0), (second, 8)] {
            if l.big() {
                l.swap(8, T4, g(r))
            } else {
                l.op(K::Mov, 8, T4, g(r), ZERO);
            }
            let o = l.op(K::StoreIf, 8, T4, T3, ZERO);
            (o.c, o.imm) = (T2, at);
        }
    } else {
        if l.big() {
            l.swap(n, T4, g(d))
        } else {
            l.op(K::Mov, 8, T4, g(d), ZERO);
        }
        l.op(K::StoreIf, n, T4, T3, ZERO).c = T2;
    }
    l.call(F::reserve_end.number(), 0, ZERO, ZERO, ZERO, 0);
    l.op(K::Lea, 8, cr(0), SO, T2).c = 1;
    Done::Next
}

fn shift_right(l: &mut Lifter, w: Word, a: u8, v: u8, n: u32) {
    let sz = l.word();
    l.opi(K::And, 8, T1, v, (1 << 63 | (1u64 << n) - 1) as i64);
    l.opi(K::Sar, 8, T0, v, n as i64);
    l.op(K::Mov, sz, a, T0, ZERO);
    l.is_imm(7, 8, CA, T1, i64::MIN);
    if sz == 8 {
        l.op(K::Mov, 8, CA32, CA, ZERO);
    }
    record(l, w, a)
}

fn shifted(l: &mut Lifter, w: Word, a: u8, v: u8, r: u8, lost: u8) {
    let sz = l.word();
    l.opi(K::Shr, 8, T4, v, 63);
    l.op(K::And, 8, CA, T4, lost);
    l.op(K::Mov, sz, a, r, ZERO);
    if sz == 8 {
        l.op(K::Mov, 8, CA32, CA, ZERO);
    }
    record(l, w, a)
}

fn is_sum(xo: u32) -> bool {
    matches!(
        xo,
        266 | 40
            | 10
            | 8
            | 138
            | 136
            | 234
            | 232
            | 202
            | 200
            | 104
            | 235
            | 233
            | 75
            | 11
            | 73
            | 9
            | 491
            | 459
            | 489
            | 457
            | 427
            | 395
            | 425
            | 393
            | 170
            | 267
            | 265
    )
}

fn sums(l: &mut Lifter, w: Word, xo: u32) -> Done {
    let sz = l.word();
    let wide = sz == 8;
    let (d, a, b) = (g(w.d()), g(w.a()), g(w.b()));
    let oe = w.0 >> 10 & 1 != 0;
    let not = |l: &mut Lifter| {
        l.op(K::Not, sz, T4, a, ZERO);
        T4
    };
    match xo {
        266 | 10 => {
            if xo == 266 && !oe {
                l.op(K::Add, sz, d, a, b);
                record(l, w, d)
            } else {
                add(l, w, d, a, Ok(b), ZERO, xo == 10)
            }
        }
        40 | 8 if !oe => {
            if xo == 8 {
                carry32(l, |l, _| l.is(3, 4, T0, b, a));
                l.is(3, sz, T1, b, a);
            }
            l.op(K::Sub, sz, d, b, a);
            if xo == 8 {
                carry32(l, |l, d| {
                    l.op(K::Mov, 8, d, T0, ZERO);
                });
                l.op(K::Mov, 8, CA, T1, ZERO);
            }
            record(l, w, d)
        }
        40 | 8 => {
            let n = not(l);
            l.movi(T3, 1);
            add(l, w, d, n, Ok(b), T3, xo == 8)
        }
        138 => add(l, w, d, a, Ok(b), CA, true),
        136 => {
            let n = not(l);
            add(l, w, d, n, Ok(b), CA, true)
        }
        234 => add(l, w, d, a, Err(-1), CA, true),
        232 => {
            let n = not(l);
            add(l, w, d, n, Err(-1), CA, true)
        }
        202 => add(l, w, d, a, Err(0), CA, true),
        200 => {
            let n = not(l);
            add(l, w, d, n, Err(0), CA, true)
        }
        104 => {
            if oe {
                l.opi(K::Shl, 4, T1, a, 1);
                l.is_imm(4, sz, T0, a, if wide { i64::MIN } else { i32::MIN as i64 });
                if wide {
                    l.is_imm(4, 4, T1, a, i32::MIN as i64)
                }
            }
            l.op(K::Neg, sz, d, a, ZERO);
            if oe {
                overflow(l, T0, if wide { T1 } else { ZERO })
            }
            record(l, w, d)
        }
        170 if wide => {
            if oe || w.0 >> 9 & 1 != 0 {
                return invalid(l);
            }
            l.call(F::xer_get.number(), arg::of(arg::R, arg::R, arg::R, arg::R), T0, CA, SO, 0).c = CA32;
            l.opi(K::Shr, 8, T0, T0, 30);
            l.opi(K::And, 8, T0, T0, 1);
            l.op(K::Carry, 8, T1, a, b).c = T0;
            l.op(K::Carry, 4, T2, a, b).c = T0;
            l.op(K::Add, 8, T3, a, b);
            l.op(K::Add, 8, d, T3, T0);
            l.call(F::ov_put.number(), RRR, T4, T1, T2, 0);
        }
        235 | 233 => {
            let n = if xo == 235 { 4 } else { 8 };
            if n > sz {
                return invalid(l);
            }
            if n == 4 && (wide || oe) {
                l.op(K::Sext32, 8, T0, a, ZERO);
                l.op(K::Sext32, 8, T1, b, ZERO);
                l.op(K::Mul, 8, T2, T0, T1);
                if oe {
                    l.op(K::Sext32, 8, T3, T2, ZERO);
                    l.is(5, 8, T3, T3, T2);
                }
                l.op(K::Mov, sz, d, T2, ZERO);
            } else {
                if oe {
                    l.op(K::MulhS, 8, T0, a, b);
                    l.op(K::Mul, 8, T1, a, b);
                    l.opi(K::Sar, 8, T1, T1, 63);
                    l.is(5, 8, T3, T0, T1);
                }
                l.op(K::Mul, sz, d, a, b);
            }
            if oe {
                overflow(l, T3, if wide { T3 } else { ZERO })
            }
            record(l, w, d)
        }
        75 | 11 | 73 | 9 => {
            let n = if xo & 2 != 0 { 4 } else { 8 };
            if n > sz || oe {
                return invalid(l);
            }
            l.op(if xo > 64 { K::MulhS } else { K::MulhU }, n, d, a, b);
            record(l, w, d)
        }
        491 | 459 | 489 | 457 | 427 | 395 | 425 | 393 => {
            let (n, signed, long) = (if xo & 2 != 0 { 4 } else { 8 }, xo & 32 != 0, xo < 428);
            if n > sz {
                return invalid(l);
            }
            let kind = n as i64 | (signed as i64) << 8;
            if long {
                if oe {
                    l.call(F::divide_wide.number(), RRR, T3, a, b, kind | 1 << 9);
                }
                l.call(F::divide_wide.number(), RRR, d, a, b, kind);
            } else {
                if oe {
                    l.is_imm(4, n, T3, b, 0);
                    if signed {
                        l.is_imm(4, n, T0, a, if n == 8 { i64::MIN } else { i32::MIN as i64 });
                        l.is_imm(4, n, T1, b, -1);
                        l.op(K::And, 8, T0, T0, T1);
                        l.op(K::Or, 8, T3, T3, T0);
                    }
                }
                // division by zero is undefined in the manual, here the result is the dividend
                l.op(if signed { K::DivS } else { K::DivU }, n, T1, a, b);
                l.pick(n, d, b, T1, a);
            }
            if oe {
                overflow(l, T3, if wide { T3 } else { ZERO })
            }
            record(l, w, d)
        }
        267 | 265 if wide || xo == 267 => {
            let n = if xo == 267 { 4 } else { 8 };
            l.op(if oe { K::RemS } else { K::RemU }, n, T1, a, b);
            l.pick(n, d, b, T1, ZERO);
            if oe && n == 4 && wide {
                l.op(K::Sext32, 8, d, d, ZERO);
            }
        }
        _ => return invalid(l),
    }
    Done::Next
}

#[derive(Clone, Copy, PartialEq)]
#[repr(u8)]
enum Bits {
    Popcntb,
    Popcntb4,
    Popcntw,
    Prtyw,
    Prtyd,
    Cmpb,
    Cmpb4,
    Bpermd,
    Cdtbcd,
    Cbcdtd,
    Addg6s,
    Cmprb,
    Cmprb2,
    Cmpeqb,
    Cntlzdm,
    Cnttzdm,
    Cfuged,
    Brh,
    LAST,
}

pub unsafe fn bitwise(c: &mut Cpu, o: &Op) -> bool {
    debug_assert!(o.imm < Bits::LAST as i64);
    let k: Bits = std::mem::transmute(o.imm as u8);
    let (a, b) = (reg!(c, o.a), reg!(c, o.b));
    let bytes = |f: &dyn Fn(u8) -> u8| u64::from_le_bytes(a.to_le_bytes().map(f));
    let equal = |a: u64, b: u64| u64::from_le_bytes((a ^ b).to_le_bytes().map(|x| if x == 0 { 255 } else { 0 }));
    let low = a & 0xff;
    let inside = |lo: u32, hi: u32| (b >> lo & 0xff..=b >> hi & 0xff).contains(&low);
    let v = match k {
        Bits::Popcntb | Bits::Popcntb4 => bytes(&|x| x.count_ones() as u8),
        Bits::Popcntw => (a as u32).count_ones() as u64 | (((a >> 32) as u32).count_ones() as u64) << 32,
        Bits::Prtyw => {
            (a & 0x0101_0101).count_ones() as u64 & 1 | ((a >> 32 & 0x0101_0101).count_ones() as u64 & 1) << 32
        }
        Bits::Prtyd => (a & 0x0101_0101_0101_0101).count_ones() as u64 & 1,
        Bits::Cmpb => equal(a, b),
        Bits::Cmpb4 => equal(a, b) & 0xffff_ffff,
        Bits::Bpermd => (0..8).fold(0, |v, i| {
            let n = a >> (8 * i) & 0xff;
            v | if n < 64 { (b >> (63 - n) & 1) << i } else { 0 }
        }),
        Bits::Cdtbcd | Bits::Cbcdtd => {
            let one = |v: u64| {
                let v = v as u32;
                (0..2).fold(0u64, |r, i| {
                    r | if k == Bits::Cdtbcd {
                        (from_dpd(v >> (10 * i) & 0x3ff) as u64) << (12 * i)
                    } else {
                        (to_dpd(v >> (12 * i) & 0xfff) as u64) << (10 * i)
                    }
                })
            };
            one(a) | one(a >> 32) << 32
        }
        Bits::Addg6s => (0..16).fold(0, |v, i| {
            let m = if i == 15 { !0 } else { (1u64 << (4 * i + 4)) - 1 };
            let (s, c) = (a & m).overflowing_add(b & m);
            let carry = if i == 15 { c } else { s >> (4 * i + 4) & 1 != 0 };
            v | if carry { 0 } else { 6 << (4 * i) }
        }),
        Bits::Cmprb => (inside(0, 8) as u64) << 2,
        Bits::Cmprb2 => ((inside(0, 8) || inside(16, 24)) as u64) << 2,
        Bits::Cmpeqb => ((equal(b, low * 0x0101_0101_0101_0101) != 0) as u64) << 2,
        Bits::Cntlzdm => (0..64).rev().filter(|i| b >> i & 1 != 0).take_while(|i| a >> i & 1 == 0).count() as u64,
        Bits::Cnttzdm => (0..64).filter(|i| b >> i & 1 != 0).take_while(|i| a >> i & 1 == 0).count() as u64,
        Bits::Cfuged => {
            let (mut r, mut l, mut nl) = (0, 0, 0);
            let mut nr = 0;
            for i in 0..64 {
                let x = a >> i & 1;
                if b >> i & 1 != 0 {
                    r |= x << nr;
                    nr += 1
                } else {
                    l |= x << nl;
                    nl += 1
                }
            }
            r | if nr < 64 { l << nr } else { 0 }
        }
        Bits::Brh => (a & 0x00ff_00ff_00ff_00ff) << 8 | a >> 8 & 0x00ff_00ff_00ff_00ff,
        Bits::LAST => 0,
    };
    reg!(c, o.d) = if c.regs.bits == 32 { v & 0xffff_ffff } else { v };
    false
}

pub unsafe fn divide_wide(c: &mut Cpu, o: &Op) -> bool {
    let (a, b) = (reg!(c, o.a), reg!(c, o.b));
    let (small, signed) = (o.imm & 0xff == 4, o.imm >> 8 & 1 != 0);
    let v = match (small, signed) {
        _ if b == 0 || small && b as u32 == 0 => None,
        (true, true) => {
            let q = ((a as u32 as i32 as i64) << 32) as i128 / (b as i32 as i128);
            (q as i32 as i128 == q).then_some(q as u64)
        }
        (true, false) => {
            let q = (a << 32) / (b as u32 as u64);
            (q >> 32 == 0).then_some(q)
        }
        (_, true) => {
            let q = ((a as i64 as i128) << 64).checked_div(b as i64 as i128);
            q.filter(|q| *q as i64 as i128 == *q).map(|q| q as u64)
        }
        _ => {
            let q = ((a as u128) << 64) / b as u128;
            (q >> 64 == 0).then_some(q as u64)
        }
    };
    let v = if o.imm >> 9 != 0 { v.is_none() as u64 } else { v.unwrap_or(0) };
    reg!(c, o.d) = if c.regs.bits == 32 { v & 0xffff_ffff } else { v };
    false
}

pub unsafe fn random(c: &mut Cpu, o: &Op) -> bool {
    let v = c.random();
    reg!(c, o.d) = match o.imm {
        0 => v & 0xffff_ffff,
        3 => !0,
        _ => v & !(1 << 63),
    };
    false
}

pub unsafe fn load_string(c: &mut Cpu, o: &Op) -> bool {
    let (d, at, n) = string_place(c, o);
    let regs = n.div_ceil(4);
    let within = |r: u32| (r + 32 - d) % 32 < regs as u32;
    let (a, b, fixed) = (o.imm as u32 >> 8 & 31, o.imm as u32 >> 16 & 31, o.imm >> 24 & 1 != 0);
    if n > 0 && (within(a) && a != 0 || !fixed && within(b)) {
        return bad(c, Fault::Invalid);
    }
    let mut v = [0; 128];
    if n == 0 {
        return false;
    }
    if let Err(f) = c.read(at, &mut v[..n]) {
        return bad(c, f);
    }
    for i in 0..regs {
        let x: [u8; 4] = v[4 * i..4 * i + 4].try_into().unwrap();
        reg!(c, g((d + i as u32) % 32)) = u32::from_be_bytes(x) as u64
    }
    false
}

pub unsafe fn store_string(c: &mut Cpu, o: &Op) -> bool {
    let (d, at, n) = string_place(c, o);
    let mut v = [0; 128];
    for i in 0..n.div_ceil(4) {
        let x = reg!(c, g((d + i as u32) % 32)) as u32;
        v[4 * i..4 * i + 4].copy_from_slice(&x.to_be_bytes())
    }
    match c.write(at, &v[..n]) {
        _ if n == 0 => false,
        Ok(()) => false,
        Err(f) => bad(c, f),
    }
}

unsafe fn string_place(c: &mut Cpu, o: &Op) -> (u32, u64, usize) {
    let (d, a, b, fixed) = (o.imm as u32 & 31, o.imm as u32 >> 8 & 31, o.imm as u32 >> 16 & 31, o.imm >> 24 & 1 != 0);
    let base = if a == 0 { 0 } else { reg!(c, g(a)) };
    let (at, n) = if fixed {
        (base, if b == 0 { 32 } else { b as usize })
    } else {
        (base.wrapping_add(reg!(c, g(b))), c.regs.fsr as usize & 127)
    };
    (d, if c.regs.bits == 32 { at as u32 as u64 } else { at }, n)
}

/// Rare instructions of single processors: mfsrin, dlmzb, the POWER leftovers of the 601, and with
/// bit 32 of imm the atomic memory operations of version 3.0.
pub unsafe fn old_way(c: &mut Cpu, o: &Op) -> bool {
    if o.imm >> 32 & 1 != 0 {
        return in_memory(c, o);
    }
    let (a, b) = (reg!(c, o.a), reg!(c, o.b));
    let (x, y) = (a as u32, b as u32);
    let imm = (o.imm >> 16) as u32;
    let mq = place(0, false).unwrap();
    let seg = SEGS + (b >> 28 & 15) as usize;
    let q = c.regs.sys[mq] as u32;
    let n = y & 31;
    let long = y >> 5 & 1 != 0;
    let mut mq_new = q;
    let v = match o.imm & 0xffff {
        659 => c.regs.sys[seg],
        78 => (a << 32 | b & 0xffff_ffff).to_be_bytes().iter().position(|b| *b == 0).map_or(8, |i| i as u64 + 1),
        79 => {
            c.regs.fsr = c.regs.fsr & !127 | a;
            return false;
        }
        80 => {
            let at = (a << 32 | b & 0xffff_ffff).to_be_bytes().iter().position(|b| *b == 0);
            at.map_or(2, |i| if i < 4 { 4 } else { 8 }) | reg!(c, o.c)
        }
        277 => {
            let (to, n, last) = (imm & 31, c.regs.fsr as usize & 127, (c.regs.fsr >> 8) as u8);
            let mut m = [0u8; 128];
            let mut len = 0;
            while len < n {
                if let Err(f) = c.read(x.wrapping_add(len as u32) as u64, &mut m[len..len + 1]) {
                    return bad(c, f);
                }
                len += 1;
                if m[len - 1] == last {
                    break;
                }
            }
            let found = len > 0 && m[len - 1] == last;
            for i in 0..len.div_ceil(4) as u32 {
                let r = (to + i) % 32;
                if r != imm >> 11 & 31 && (r != imm >> 6 & 31 || r == 0) {
                    reg!(c, g(r)) = u32::from_be_bytes(m[4 * i as usize..][..4].try_into().unwrap()) as u64
                }
            }
            c.regs.fsr = c.regs.fsr & !127 | len as u64;
            if imm >> 5 & 1 != 0 {
                reg!(c, cr(0)) = (found as u64) << 1 | reg!(c, SO)
            }
            return false;
        }
        2264 => (x as i32 <= y as i32 && (y.wrapping_sub(x) as i32) < 0) as u64,
        2360 => (x == 1 << 31) as u64,
        2107 => {
            let p = x as i32 as i64 * y as i32 as i64;
            (p != p as i32 as i64) as u64
        }
        2331 | 2363 => {
            let p = if o.imm & 0xffff == 2331 { (x as u64) << 32 | q as u64 } else { x as i32 as i64 as u64 } as i64;
            p.checked_div(y as i32 as i64).is_none_or(|v| v != v as i32 as i64) as u64
        }
        2952 | 2920 | 2921 => {
            let n = if long && o.imm & 0xffff == 2920 { 32 } else { n };
            ((x as i32) < 0 && x.checked_shl(32 - n).map_or(false, |v| v != 0)) as u64
        }
        1264 => {
            let v = imm as i16 as i32;
            (if x as i32 > v { 0 } else { v.wrapping_sub(x as i32) }) as u32 as u64
        }
        264 => (if x as i32 > y as i32 { 0 } else { y.wrapping_sub(x) }) as u64,
        360 => (x as i32).unsigned_abs() as u64,
        488 => (x as i32).unsigned_abs().wrapping_neg() as u64,
        107 => {
            let p = x as i32 as i64 * y as i32 as i64;
            mq_new = p as u32;
            p as u64 >> 32
        }
        331 | 363 => {
            let p = if o.imm & 0xffff == 331 { (x as u64) << 32 | q as u64 } else { x as i32 as i64 as u64 } as i64;
            if y == 0 {
                return false;
            }
            mq_new = p.wrapping_rem(y as i32 as i64) as u32;
            p.wrapping_div(y as i32 as i64) as u32 as u64
        }
        29 => mask(32 + (x & 31), 32 + n) as u32 as u64,
        153 | 217 | 152 | 184 => {
            let (t, m) = (x.rotate_left(n), (!0u32) << n);
            mq_new = t;
            match o.imm & 0xffff {
                217 => (t & m | q & !m) as u64,
                152 if long => 0,
                _ => (t & m) as u64,
            }
        }
        248 | 216 => {
            let (t, m) = (x.rotate_left(n), (!0u32) << n);
            let r = if long && o.imm & 0xffff == 216 { q & m } else { t & m | q & !m };
            if o.imm & 0xffff == 248 {
                mq_new = t
            }
            r as u64
        }
        665 | 729 | 664 | 696 => {
            let (t, m) = (x.rotate_right(n), (!0u32) >> n);
            mq_new = t;
            match o.imm & 0xffff {
                729 => (t & m | q & !m) as u64,
                664 if long => 0,
                _ => (t & m) as u64,
            }
        }
        760 | 728 => {
            let (t, m) = (x.rotate_right(n), (!0u32) >> n);
            let r = if long && o.imm & 0xffff == 728 { q & m } else { t & m | q & !m };
            if o.imm & 0xffff == 760 {
                mq_new = t
            }
            r as u64
        }
        952 | 920 | 921 => {
            mq_new = x.rotate_right(n);
            let n = if long && o.imm & 0xffff == 920 { 31 } else { n };
            (x as i32 >> n) as u32 as u64
        }
        _ => return bad(c, Fault::Invalid),
    };
    c.regs.sys[mq] = mq_new as u64;
    reg!(c, o.d) = v & 0xffff_ffff;
    false
}

fn old(l: &mut Lifter, w: Word) -> Done {
    let (d, a, b, xo) = (g(w.d()), g(w.a()), g(w.b()), w.xo());
    let mut run = |to: u8, x: u8, y: u8, imm: i64| {
        l.call(F::old_way.number(), RRR, to, x, y, imm);
    };
    match xo & 511 {
        n @ (264 | 107 | 331 | 363 | 360 | 488) => {
            if xo > 511 && n != 488 {
                run(T3, a, b, 2000 + n as i64)
            }
            run(d, a, b, n as i64);
            if matches!(n, 331 | 363) {
                let o = l.ops.last_mut().unwrap();
                (o.c, o.fl) = (d, o.fl | arg::R << 6)
            }
            if xo > 511 {
                overflow(l, if n == 488 { ZERO } else { T3 }, ZERO)
            }
            record(l, w, d);
            return Done::Next;
        }
        _ => {}
    }
    match xo {
        29 | 153 | 217 | 152 | 216 | 665 | 729 | 664 | 728 | 920 | 921 => {
            if xo > 900 {
                run(CA, d, b, 2000 + xo as i64)
            }
            run(a, d, b, xo as i64);
            record(l, w, a)
        }
        184 | 248 | 696 | 760 | 952 => {
            l.movi(T1, w.b() as u64);
            if xo == 952 {
                l.call(F::old_way.number(), RRR, CA, d, T1, 2952);
            }
            l.call(F::old_way.number(), RRR, a, d, T1, xo as i64);
            record(l, w, a)
        }
        537 => {
            l.opi(K::And, 4, T0, b, 31);
            l.opi(K::Shr, 4, T1, d, 31);
            l.opi(K::Shl, 4, T1, T1, 31);
            l.op(K::Shr, 4, T1, T1, T0);
            l.movi(T2, 1 << 31);
            l.op(K::Shr, 4, T2, T2, T0);
            l.op(K::Not, 4, T2, T2, ZERO);
            l.op(K::And, 4, T2, a, T2);
            l.op(K::Or, 4, a, T1, T2);
            record(l, w, a)
        }
        541 => {
            l.op(K::And, 4, T0, d, b);
            l.op(K::Not, 4, T1, b, ZERO);
            l.op(K::And, 4, T1, a, T1);
            l.op(K::Or, 4, a, T0, T1);
            record(l, w, a)
        }
        531 => l.movi(d, 64),
        277 => {
            l.op(K::Add, 4, T3, g0(w.a()), b);
            let imm = 277 | (w.d() as i64 | (w.rc() as i64) << 5 | (w.a() as i64) << 6 | (w.b() as i64) << 11) << 16;
            l.call_big(F::old_way.number(), ZERO, T3, ZERO, imm);
        }
        _ => return invalid(l),
    }
    Done::Next
}

unsafe fn in_memory(c: &mut Cpu, o: &Op) -> bool {
    let (d, what, n, store) =
        (o.imm as u32 & 31, o.imm as u32 >> 8 & 31, (o.imm >> 16 & 15) as usize, o.imm >> 24 & 1 != 0);
    let (at, big) = (reg!(c, o.a), c.regs.big());
    if if store { !matches!(what, 0..=7 | 24) } else { !matches!(what, 0..=8 | 16 | 24 | 25 | 28) } {
        return bad(c, Fault::Protection);
    }
    if at % n as u64 != 0 {
        let f = c.not_aligned(at, n as u64, Access::Write);
        return bad(c, f);
    }
    let pair = matches!(what, 24 | 25 | 28);
    if at & 31 > 32 - n as u64 * if pair { 2 } else { 1 } {
        let f = c.not_aligned(at, n as u64, Access::Write);
        return bad(c, f);
    }
    let mut b = [0u8; 16];
    let len = if pair { 2 * n } else { n };
    let from = if what == 28 { at.wrapping_sub(n as u64) } else { at };
    if let Err(f) = c.read(from, &mut b[..len]) {
        return bad(c, f);
    }
    let num = |b: &[u8]| {
        let mut v = [0; 8];
        v[..n].copy_from_slice(&b[..n]);
        if big {
            v[..n].reverse()
        }
        u64::from_le_bytes(v)
    };
    let (x, y) = (num(&b), if pair { num(&b[n..]) } else { 0 });
    let (x, y) = if what == 28 { (y, x) } else { (x, y) };
    let m = crate::cpu::mask(n as u8);
    let sign = |v: u64| if n == 4 { v as i32 as i64 } else { v as i64 };
    let (s, s2) = (reg!(c, g((d + 1) % 32)) & m, reg!(c, g((d + 2) % 32)) & m);
    let s = if store { reg!(c, g(d)) & m } else { s };
    let least = if n == 4 { 1 << 31 } else { 1 << 63 };
    let (new, back) = match what {
        0 => (Some(x.wrapping_add(s) & m), x),
        1 => (Some(x ^ s), x),
        2 => (Some(x | s), x),
        3 => (Some(x & s), x),
        4 => (Some(x.max(s)), x),
        5 => (Some(if sign(x) > sign(s) { x } else { s }), x),
        6 => (Some(x.min(s)), x),
        7 => (Some(if sign(x) < sign(s) { x } else { s }), x),
        8 if !store => (Some(s), x),
        16 if !store => ((x != s).then_some(s2), x),
        24 if !store => {
            if x != y {
                (Some(x.wrapping_add(1) & m), x)
            } else {
                (None, least)
            }
        }
        25 if !store => {
            if x == y {
                (Some(x.wrapping_add(1) & m), x)
            } else {
                (None, least)
            }
        }
        28 if !store => {
            if x != y {
                (Some(x.wrapping_sub(1) & m), x)
            } else {
                (None, least)
            }
        }
        24 => {
            if x == y {
                let v = if big { &s.to_be_bytes()[8 - n..] } else { &s.to_le_bytes()[..n] };
                let two = [v, v].concat();
                if let Err(f) = c.write(at, &two) {
                    return bad(c, f);
                }
            }
            return false;
        }
        _ => return bad(c, Fault::Protection),
    };
    if let Some(v) = new {
        let v = if big { v.to_be_bytes()[8 - n..].to_vec() } else { v.to_le_bytes()[..n].to_vec() };
        if let Err(f) = c.write(at, &v) {
            return bad(c, f);
        }
    }
    if !store {
        reg!(c, g(d)) = back
    }
    false
}
