//! Opcode 4 of the embedded processors: the signal processing engine of the e500 with its floating
//! point ("Signal Processing Engine Programming Environments Manual"), and the multiply-accumulate
//! instructions of the 405 and 440 ("PPC440 Core User's Manual", chapter 9).
//!
//! The upper halves of the 64-bit general registers are kept in the lowest 4 bytes of the vector
//! registers, so that other instructions leave them unchanged.

use super::*;
use crate::arch::RRR;
use crate::soft::{ex, Bad, Class, Env, Fmt, Num, Round, D, S};

pub fn ev(r: &Regs, i: u32) -> u64 {
    r.v[vr(i as u8) as usize].0[0] << 32 | r.r[g(i) as usize] & 0xffff_ffff
}

pub fn set_ev(r: &mut Regs, i: u32, v: u64) {
    r.v[vr(i as u8) as usize].0[0] = v >> 32;
    r.r[g(i) as usize] = v & 0xffff_ffff
}

const fn pair(h: u32, l: u32) -> u64 {
    (h as u64) << 32 | l as u64
}

const fn halves(v: u64) -> (u32, u32) {
    ((v >> 32) as u32, v as u32)
}

// SPEFSCR bits for the lower element. Those for the upper one are 16 bits higher, the sticky bits
// are above FINXE.
const FG: u32 = 1 << 13;
const FX: u32 = 1 << 12;
const FINV: u32 = 1 << 11;
const FDBZ: u32 = 1 << 10;
const FUNF: u32 = 1 << 9;
const FOVF: u32 = 1 << 8;
const ALL: u32 = FG | FX | FINV | FDBZ | FUNF | FOVF;
const OV: u32 = 1 << 14;
const SOV: u32 = 1 << 15;
const INX: u32 = 1;
const TRAP_DATA: u32 = 0x2100;
const TRAP_ROUND: u32 = 0x2200;

fn told(c: &mut Cpu, high: Option<u32>, low: u32) -> bool {
    let s = &mut c.regs.sys[SPEFSCR_AT];
    let mut v = *s as u32 & !ALL | low & ALL;
    if let Some(h) = high {
        v = v & !(ALL << 16) | (h & ALL) << 16
    }
    let any = high.unwrap_or(0) | low;
    v |= (any & (FINV | FDBZ | FUNF | FOVF)) << 9 | (any & INX) << 21;
    *s = v as u64;
    if (any & (FINV | FDBZ | FUNF | FOVF)) >> 6 & v != 0 {
        c.fault = Some(Fault::Trap(TRAP_DATA));
        return true;
    }
    if v & 1 << 6 != 0 && any & INX != 0 {
        c.fault = Some(Fault::Trap(TRAP_ROUND));
        return true;
    }
    false
}

fn rules(c: &Cpu) -> Env {
    let round = [Round::Even, Round::Zero, Round::Up, Round::Down][c.regs.sys[SPEFSCR_AT] as usize & 3];
    Env { round, ..Default::default() }
}

fn far(f: Fmt, v: u128) -> bool {
    v & f.inf() == f.inf()
}

fn wrong(f: Fmt, v: u128) -> bool {
    far(f, v) || v & f.inf() == 0 && !f.is_zero(v)
}

fn open(f: Fmt, v: u128) -> Num {
    Env::default().open(f, if v & f.inf() == 0 { v & f.sign() } else { v })
}

fn most(f: Fmt, neg: bool) -> u128 {
    f.max() | if neg { f.sign() } else { 0 }
}

fn rest(m: u128, drop: u32) -> u32 {
    let m = m << (128 - drop);
    (if m >> 127 != 0 { FG } else { 0 }) | if m << 1 != 0 { FX } else { 0 }
}

/// There are no infinities and no denormals: overflow gives the largest number, underflow zero with
/// the sign in `none`.
fn close(mut e: Env, f: Fmt, n: Num, none: bool) -> (u128, u32) {
    match n.c {
        Class::Zero => return (Env::zero(f, n.neg), 0),
        Class::Num => {}
        _ => return (most(f, n.neg), 0),
    }
    if n.e < 2 - (1 << (f.e - 1)) {
        return (Env::zero(f, none), FUNF | INX);
    }
    let v = e.pack(f, n);
    if e.ex & ex::OVERFLOW != 0 {
        return (most(f, n.neg), FOVF | INX);
    }
    (v, rest(n.m, 127 - f.m) | if e.ex & ex::INEXACT != 0 { INX } else { 0 })
}

fn calc(e: Env, f: Fmt, k: u32, a: u128, b: u128) -> (u128, u32) {
    let b = if k == 1 { b ^ f.sign() } else { b };
    let (na, nb) = (a & f.sign() != 0, b & f.sign() != 0);
    let bad = if wrong(f, a) || wrong(f, b) { FINV } else { 0 };
    let (x, y) = (open(f, a), open(f, b));
    let (v, how) = match k {
        0 | 1 if far(f, a) => (most(f, na), 0),
        0 | 1 if far(f, b) => (most(f, nb), 0),
        0 | 1 => close(e, f, e.sum(x, y).unwrap(), e.round == Round::Down),
        8 if x.c == Class::Zero || y.c == Class::Zero => (Env::zero(f, na != nb), 0),
        8 if far(f, a) || far(f, b) => (most(f, na != nb), 0),
        8 => close(e, f, Env::product(&x, &y).unwrap(), na != nb),
        _ if far(f, b) => (Env::zero(f, na != nb), 0),
        _ if y.c == Class::Zero => {
            let both = x.c == Class::Zero;
            (
                most(f, na != nb),
                if bad != 0 {
                    0
                } else if both {
                    FINV
                } else {
                    FDBZ
                },
            )
        }
        _ if far(f, a) => (most(f, na != nb), 0),
        _ => close(e, f, { e }.ratio(&x, &y, false).unwrap(), na != nb),
    };
    (v, if bad != 0 { bad } else { how })
}

/// 0 is a > b, 1 is a < b, 2 is a = b. NaN and infinity patterns are compared as ordinary numbers.
fn compare(f: Fmt, k: u32, a: u128, b: u128) -> bool {
    let n = |v: u128| {
        let m = (v & (f.sign() - 1)) as i128;
        if v & f.sign() != 0 {
            -m
        } else {
            m
        }
    };
    match k {
        0 => n(a) > n(b),
        1 => n(a) < n(b),
        _ => n(a) == n(b),
    }
}

fn of_int(e: Env, f: Fmt, k: u32, v: u32) -> (u128, u32) {
    let n = if k & 1 != 0 { v as i32 as i128 } else { v as i128 };
    close(e, f, Env::number(n, [0, 0, 32, 31][k as usize & 3]), false)
}

fn to_int(mut e: Env, f: Fmt, k: u32, v: u128) -> (u32, u32) {
    let (mut signed, mut scale) = (k & 1 != 0, [0, 0, 32, 31][k as usize & 3]);
    if k & 8 != 0 {
        e.round = Round::Zero;
        (signed, scale) = (k & 2 != 0, 0)
    }
    let bad = if wrong(f, v) { FINV } else { 0 };
    let n = open(f, v);
    if !signed && n.neg && n.c != Class::Zero {
        return (0, FINV);
    }
    match e.whole(&n, 32, signed, scale) {
        Ok(r) => {
            let at = n.e + scale;
            let more = match n.c {
                Class::Num if at >= 0 => rest(n.m, 127 - at as u32),
                Class::Num => {
                    if at == -1 {
                        rest(n.m, 128)
                    } else {
                        FX
                    }
                }
                _ => 0,
            };
            (r as u32, if bad != 0 { bad } else { more | if e.ex & ex::INEXACT != 0 { INX } else { 0 } })
        }
        Err(Bad::Nan) => (0, FINV),
        Err(Bad::TooBig) => (if signed { i32::MAX as u32 } else { !0 }, FINV),
        Err(_) => (if signed { 1 << 31 } else { 0 }, FINV),
    }
}

fn to_long(signed: bool, v: u128) -> (u64, u32) {
    let mut e = Env { round: Round::Zero, ..Default::default() };
    let n = open(D, v);
    if wrong(D, v) && !far(D, v) || !signed && n.neg && n.c != Class::Zero {
        return (0, FINV);
    }
    match e.whole(&n, 64, signed, 0) {
        Ok(r) => (
            r as u64,
            if n.c != Class::Num {
                0
            } else if n.e < -1 {
                FX | INX
            } else {
                rest(n.m, (127 - n.e).max(1) as u32) | if e.ex & ex::INEXACT != 0 { INX } else { 0 }
            },
        ),
        Err(Bad::Nan) => (0, FINV),
        Err(Bad::TooBig) => (if signed { i64::MAX as u64 } else { !0 }, FINV),
        Err(_) => (if signed { 1 << 63 } else { 0 }, FINV),
    }
}

pub unsafe fn e_single(c: &mut Cpu, o: &Op) -> bool {
    let (a, b) = (reg!(c, o.a) as u32 as u128, reg!(c, o.b) as u32 as u128);
    let k = o.imm as u32;
    let e = rules(c);
    let (v, how) = match k {
        0 | 1 | 8 | 9 => {
            let (v, how) = calc(e, S, k, a, b);
            (v as u32, how)
        }
        12..=14 => {
            reg!(c, o.d) = (compare(S, k & 3, a, b) as u64) << 2;
            return told(c, None, if wrong(S, a) || wrong(S, b) { FINV } else { 0 });
        }
        28..=30 => {
            reg!(c, o.d) = (compare(S, k & 3, a, b) as u64) << 2;
            return false;
        }
        16..=19 => {
            let (v, how) = of_int(e, S, k, b as u32);
            (v as u32, how)
        }
        _ => to_int(e, S, k, b),
    };
    if told(c, None, how) {
        return true;
    }
    reg!(c, o.d) = v as u64;
    false
}

/// The product of two 16-bit halves and whether it saturated. Bit 0 of `k`: signed, bit 1:
/// fractional, bit 3 clear: saturating.
fn product(k: u32, a: u32, b: u32) -> (u32, bool) {
    let (x, y) = (a as u16 as i16 as i32, b as u16 as i16 as i32);
    match k & 11 {
        3 if x == -0x8000 && y == -0x8000 => (0x7fff_ffff, true),
        3 | 11 => ((x * y << 1) as u32, false),
        1 | 9 => ((x * y) as u32, false),
        _ => ((a & 0xffff) * (b & 0xffff), false),
    }
}

fn gather(k: u32, minus: bool, acc: u32, v: u32) -> (u32, bool) {
    if k & 8 != 0 {
        return (if minus { acc.wrapping_sub(v) } else { acc.wrapping_add(v) }, false);
    }
    if k & 1 == 0 {
        let (r, o) = if minus { acc.overflowing_sub(v) } else { acc.overflowing_add(v) };
        return (
            if !o {
                r
            } else if minus {
                0
            } else {
                !0
            },
            o,
        );
    }
    let r = if minus { acc as i32 as i64 - v as i32 as i64 } else { acc as i32 as i64 + v as i32 as i64 };
    let s = r.clamp(i32::MIN as i64, i32::MAX as i64);
    (s as u32, s != r)
}

fn overflowed(c: &mut Cpu, h: bool, l: bool) {
    let s = &mut c.regs.sys[SPEFSCR_AT];
    let bit = |on: bool, b: u32| if on { b as u64 } else { 0 };
    *s = *s & !(OV as u64 | (OV as u64) << 16) | bit(h, (OV | SOV) << 16) | bit(l, OV | SOV)
}

pub unsafe fn e_all(c: &mut Cpu, o: &Op) -> bool {
    let w = Word(o.imm as u32);
    let xo = w.0 & 0x7ff;
    let (a, b, n) = (ev(&c.regs, w.a()), ev(&c.regs, w.b()), w.b());
    let ((ah, al), (bh, bl)) = (halves(a), halves(b));
    let both = |f: &dyn Fn(u32, u32) -> u32| pair(f(ah, bh), f(al, bl));
    let e = rules(c);
    let acc = c.regs.sys[ACC_AT];
    let shift = |v: u32, n: u32, k: u32| match k {
        0 => v.checked_shr(n).unwrap_or(0),
        1 => (v as i32 >> n.min(31)) as u32,
        2 => v.checked_shl(n).unwrap_or(0),
        _ => v.rotate_left(n & 31),
    };
    let v = match xo {
        512 => both(&|x, y| x.wrapping_add(y)),
        514 => both(&|_, y| y.wrapping_add(w.a())),
        516 => both(&|x, y| y.wrapping_sub(x)),
        518 => both(&|_, y| y.wrapping_sub(w.a())),
        520 => both(&|x, _| (x as i32).wrapping_abs() as u32),
        521 => both(&|x, _| x.wrapping_neg()),
        522 => both(&|x, _| x as i8 as u32),
        523 => both(&|x, _| x as i16 as u32),
        524 => both(&|x, _| x.wrapping_add(0x8000) & 0xffff_0000),
        525 => both(&|x, _| x.leading_zeros()),
        526 => both(&|x, _| if x >> 31 != 0 { x.leading_ones() } else { x.leading_zeros() }),
        527 => {
            let m = bl & 0xffff;
            let d = ((al | !m) as u16).reverse_bits().wrapping_add(1).reverse_bits() as u32;
            pair(ev(&c.regs, w.d()).wrapping_shr(32) as u32, al & 0xffff_0000 | d & m)
        }
        529 => a & b,
        530 => a & !b,
        534 => a ^ b,
        535 => a | b,
        536 => !(a | b),
        537 => !(a ^ b),
        539 => a | !b,
        542 => !(a & b),
        544 => both(&|x, y| shift(x, y & 63, 0)),
        545 => both(&|x, y| shift(x, y & 63, 1)),
        546 => both(&|x, _| shift(x, n, 0)),
        547 => both(&|x, _| shift(x, n, 1)),
        548 => both(&|x, y| shift(x, y & 63, 2)),
        550 => both(&|x, _| shift(x, n, 2)),
        552 => both(&|x, y| shift(x, y, 3)),
        554 => both(&|x, _| shift(x, n, 3)),
        553 => both(&|_, _| ((w.a() << 27) as i32 >> 27) as u32),
        555 => both(&|_, _| w.a() << 27),
        556 => pair(ah, bh),
        557 => pair(al, bl),
        558 => pair(ah, bl),
        559 => pair(al, bh),
        560..=564 | 652..=654 | 668..=670 | 748..=750 | 764..=766 => {
            let test = |x: u32, y: u32| match xo {
                560 => x > y,
                561 => x as i32 > y as i32,
                562 => x < y,
                563 => (x as i32) < y as i32,
                564 => x == y,
                _ => compare(S, xo & 3, x as u128, y as u128),
            };
            let bad = |f, x: u128, y: u128| if wrong(f, x) || wrong(f, y) { FINV } else { 0 };
            if xo > 700 {
                reg!(c, cr(w.d() >> 2)) = (compare(D, xo & 3, a as u128, b as u128) as u64) << 2;
                return xo < 760 && told(c, None, bad(D, a as u128, b as u128));
            }
            let (h, l) = (test(ah, bh), test(al, bl));
            reg!(c, cr(w.d() >> 2)) = (h as u64) << 3 | (l as u64) << 2 | ((h | l) as u64) << 1 | (h & l) as u64;
            return matches!(xo, 652..=654)
                && told(c, Some(bad(S, ah as u128, bh as u128)), bad(S, al as u128, bl as u128));
        }
        632..=639 => {
            let f = reg!(c, cr(xo & 7));
            pair(if f & 8 != 0 { ah } else { bh }, if f & 4 != 0 { al } else { bl })
        }
        640 | 641 | 648 | 649 | 656..=659 | 660..=664 | 666 => {
            let one = |x: u32, y: u32| match xo & 63 {
                k @ (0 | 1 | 8 | 9) => {
                    let (v, how) = calc(e, S, k, x as u128, y as u128);
                    (v as u32, how)
                }
                k @ 16..=19 => {
                    let (v, how) = of_int(e, S, k, y);
                    (v as u32, how)
                }
                k => to_int(e, S, k, y as u128),
            };
            let ((h, hh), (l, hl)) = (one(ah, bh), one(al, bl));
            if told(c, Some(hh), hl) {
                return true;
            }
            pair(h, l)
        }
        644 => a & 0x7fff_ffff_7fff_ffff,
        645 => a | 0x8000_0000_8000_0000,
        646 => a ^ 0x8000_0000_8000_0000,
        719 => {
            let x = open(D, b as u128);
            let (r, how) = if far(D, b as u128) { (most(S, x.neg), 0) } else { close(e, S, x, x.neg) };
            if told(c, None, if wrong(D, b as u128) { FINV } else { how }) {
                return true;
            }
            pair((ev(&c.regs, w.d()) >> 32) as u32, r as u32)
        }
        738 | 739 => {
            let (r, how) = close(e, D, Env::number(if xo & 1 != 0 { b as i64 as i128 } else { b as i128 }, 0), false);
            if told(c, None, how) {
                return true;
            }
            r as u64
        }
        746 | 747 => {
            let (r, how) = to_long(xo & 1 != 0, b as u128);
            if told(c, None, how) {
                return true;
            }
            r
        }
        736 | 737 | 744 | 745 | 751 | 752..=755 | 756..=760 | 762 => {
            let k = xo & 31;
            let (r, how) = match xo {
                751 => {
                    let v = bl as u128;
                    let x = open(S, v);
                    (if far(S, v) { most(D, x.neg) } else { { e }.pack(D, x) }, if wrong(S, v) { FINV } else { 0 })
                }
                752..=755 => of_int(e, D, k, bl),
                756..=762 => {
                    let (r, how) = to_int(e, D, k, b as u128);
                    if told(c, None, how) {
                        return true;
                    }
                    reg!(c, g(w.d())) = r as u64;
                    return false;
                }
                _ => calc(e, D, k, a as u128, b as u128),
            };
            if told(c, None, how) {
                return true;
            }
            r as u64
        }
        740 => a & !(1 << 63),
        741 => a | 1 << 63,
        742 => a ^ 1 << 63,
        1024.. => {
            let v = multiply(c, xo, a, b, acc);
            if xo & 32 != 0 || xo >= 1216 {
                c.regs.sys[ACC_AT] = v
            }
            v
        }
        _ => return bad(c, Fault::Invalid),
    };
    set_ev(&mut c.regs, w.d(), v);
    false
}

fn multiply(c: &mut Cpu, xo: u32, a: u64, b: u64, acc: u64) -> u64 {
    let ((ah, al), (bh, bl), (ch, cl)) = (halves(a), halves(b), halves(acc));
    let k = xo & 15;
    let minus = xo >> 7 & 1 != 0;
    match xo {
        1024..=1087 | 1280..=1295 | 1408..=1423 => {
            let s = if k & 4 != 0 { 0 } else { 16 };
            let ((h, oh), (l, ol)) = (product(k, ah >> s, bh >> s), product(k, al >> s, bl >> s));
            if xo < 1280 {
                if k & 8 == 0 {
                    overflowed(c, oh, ol)
                }
                return pair(h, l);
            }
            let ((h, vh), (l, vl)) = (gather(k, minus, ch, h), gather(k, minus, cl, l));
            if k & 8 == 0 {
                overflowed(c, oh | vh, ol | vl)
            }
            pair(h, l)
        }
        1320..=1327 | 1448..=1455 => {
            let s = if k & 4 != 0 { 0 } else { 16 };
            let (x, y) = (al >> s, bl >> s);
            let (sx, sy) = (x as u16 as i16 as i64, y as u16 as i16 as i64);
            let p = match k & 3 {
                0 => (x & 0xffff) as u64 * (y & 0xffff) as u64,
                1 => (sx * sy) as u64,
                _ => (sx * sy << 1) as u64,
            };
            if minus {
                acc.wrapping_sub(p)
            } else {
                acc.wrapping_add(p)
            }
        }
        1095 | 1127 | 1103 | 1135 | 1100 | 1132 | 1101 | 1133 | 1096 | 1128 => {
            let one = |x: u32, y: u32| {
                let p = x as i32 as i64 * y as i32 as i64;
                match k {
                    7 if p == 1 << 62 => (0x7fff_ffff, true),
                    7 | 15 => ((p >> 31) as u32, false),
                    13 => ((p >> 32) as u32, false),
                    12 => ((x as u64 * y as u64 >> 32) as u32, false),
                    _ => (x.wrapping_mul(y), false),
                }
            };
            let ((h, oh), (l, ol)) = (one(ah, bh), one(al, bl));
            if k == 7 {
                overflowed(c, oh, ol)
            }
            pair(h, l)
        }
        1344..=1353 | 1472..=1481 => {
            let ((h, vh), (l, vl)) =
                (gather(k, minus, ch, ah.wrapping_mul(bh)), gather(k, minus, cl, al.wrapping_mul(bl)));
            if k & 8 == 0 {
                overflowed(c, vh, vl)
            }
            pair(h, l)
        }
        1107..=1115 | 1139..=1147 | 1363..=1371 | 1491..=1499 => {
            let p = al as i32 as i64 * bl as i32 as i64;
            let whole = k == 3 && p == 1 << 62;
            let p = match k {
                3 if whole => i64::MAX as u64,
                3 | 11 => (p << 1) as u64,
                9 => p as u64,
                _ => al as u64 * bl as u64,
            };
            let sum = xo >= 1280;
            let r = if !sum {
                p
            } else if minus {
                acc.wrapping_sub(p)
            } else {
                acc.wrapping_add(p)
            };
            if k == 3 {
                let y = if minus { !p } else { p };
                overflowed(c, false, whole || sum && (acc ^ r) & (y ^ r) >> 63 != 0)
            }
            r
        }
        1216..=1219 | 1224..=1227 => {
            let (k, minus) = (k & 9, k & 2 != 0);
            let ((h, vh), (l, vl)) = (gather(k, minus, ch, ah), gather(k, minus, cl, al));
            if k & 8 == 0 {
                overflowed(c, vh, vl)
            }
            pair(h, l)
        }
        1220 => a,
        _ => {
            let one = |x: u32, y: u32| match (xo & 1 == 0, y) {
                (false, 0) => (!0, true),
                (false, _) => (x / y, false),
                (true, 0) => (if x >> 31 != 0 { 1 << 31 } else { i32::MAX as u32 }, true),
                _ => (x as i32).checked_div(y as i32).map_or((i32::MAX as u32, true), |v| (v as u32, false)),
            };
            let ((h, vh), (l, vl)) = (one(ah, bh), one(al, bl));
            overflowed(c, vh, vl);
            pair(h, l)
        }
    }
}

fn has_signal(xo: u32) -> Option<bool> {
    Some(match xo {
        520..=526 | 644..=646 | 708..=710 | 740..=742 | 1216..=1220 | 1224..=1227 | 553 | 555 => true,
        512
        | 514
        | 516
        | 518
        | 527
        | 529
        | 530
        | 534..=537
        | 539
        | 542
        | 544..=548
        | 550
        | 552
        | 554
        | 556..=564
        | 632..=641
        | 648
        | 649
        | 652..=654
        | 668..=670 => false,
        704 | 705 | 712 | 713 | 716..=718 | 732..=734 | 736 | 737 | 744 | 745 | 748..=750 | 764..=766 => false,
        656..=664 | 666 | 719..=728 | 730 | 738 | 739 | 746 | 747 | 751..=760 | 762 => false,
        1024..=1087 if matches!(xo & 15, 3 | 7 | 8 | 9 | 11 | 12 | 13 | 15) && xo & 16 == 0 => false,
        1095 | 1127 | 1103 | 1135 | 1100 | 1132 | 1101 | 1133 | 1096 | 1128 => false,
        1107 | 1112 | 1113 | 1115 | 1139 | 1144 | 1145 | 1147 | 1363 | 1368 | 1369 | 1371 | 1491 | 1496 | 1497
        | 1499 => false,
        1222 | 1223 | 1344 | 1345 | 1352 | 1353 | 1472 | 1473 | 1480 | 1481 => false,
        1280..=1295 | 1408..=1423 if !matches!(xo & 15, 2 | 6 | 10 | 14) => false,
        1320..=1327 | 1448..=1455 if xo & 3 != 2 => false,
        _ => return None,
    })
}

pub fn signal(l: &mut Lifter, w: Word) -> Done {
    let xo = w.0 & 0x7ff;
    if matches!(xo, 768..=830) {
        return signal_memory(l, w);
    }
    match has_signal(xo) {
        None => return invalid(l),
        Some(true) if w.b() != 0 => return invalid(l),
        _ => {}
    }
    let (d, a, b) = (g(w.d()), g(w.a()), g(w.b()));
    match xo {
        708 => l.opi(K::And, 4, d, a, 0x7fff_ffff),
        709 => l.opi(K::Or, 4, d, a, 1 << 31),
        710 => l.opi(K::Xor, 4, d, a, 1 << 31),
        704..=734 if xo != 719 => {
            let d = if matches!(xo, 716..=718 | 732..=734) { cr(w.d() >> 2) } else { d };
            l.call(F::e_single.number(), RRR, d, a, b, (xo & 63) as i64)
        }
        _ => l.call_big(F::e_all.number(), ZERO, ZERO, ZERO, w.0 as i64),
    };
    Done::Next
}

pub unsafe fn e_memory(c: &mut Cpu, o: &Op) -> bool {
    let w = Word(o.imm as u32);
    let xo = if w.0 >> 26 == 4 {
        w.0 & 0x7ff
    } else if w.xo() == 799 {
        768
    } else {
        800
    };
    let base = if w.a() == 0 { 0 } else { reg!(c, g(w.a())) };
    let (n, one) = match xo & !1 {
        768 | 800 => (8, 8),
        770 | 802 => (8, 4),
        772 | 804 => (8, 2),
        776..=782 => (2, 2),
        792 | 824 | 828 => (4, 4),
        _ => (4, 2),
    };
    let off = if xo & 1 != 0 { w.b() as u64 * n as u64 } else { reg!(c, g(w.b())) };
    let at = base.wrapping_add(off) as u32 as u64;
    let little = !c.regs.big();
    let mut m = [0u8; 8];
    let turn = |m: &mut [u8; 8]| {
        if little {
            m[..n].chunks_mut(one).for_each(|e| e.reverse())
        }
    };
    let v = ev(&c.regs, w.d());
    if xo >= 800 {
        let x = match xo & !1 {
            816 => (v >> 32 & 0xffff_0000 | v >> 16 & 0xffff) << 32,
            820 => (v >> 16 & 0xffff_0000 | v & 0xffff) << 32,
            828 => v << 32,
            _ => v,
        };
        m = x.to_be_bytes();
        turn(&mut m);
        return match c.write(at, &m[..n]) {
            Ok(()) => false,
            Err(f) => bad(c, f),
        };
    }
    if let Err(f) = c.read(at, &mut m[..n]) {
        return bad(c, f);
    }
    turn(&mut m);
    let x = u64::from_be_bytes(m);
    let (h, l) = ((x >> 48) as u32, (x >> 32) as u32 & 0xffff);
    let v = match xo & !1 {
        776 => pair(h << 16, h << 16),
        780 => pair(h, h),
        782 => pair(h as i16 as u32, h as i16 as u32),
        784 => pair(h << 16, l << 16),
        788 => pair(h, l),
        790 => pair(h as i16 as u32, l as i16 as u32),
        792 => x >> 32 | x,
        796 => pair(h << 16 | h, l << 16 | l),
        _ => x,
    };
    set_ev(&mut c.regs, w.d(), v);
    false
}

pub fn signal_memory(l: &mut Lifter, w: Word) -> Done {
    let xo = w.0 & 0x7ff;
    let there = matches!(
        xo & !1,
        768 | 770 | 772 | 776 | 780 | 782 | 784 | 788 | 790 | 792 | 796 | 800 | 802 | 804 | 816 | 820 | 824 | 828
    );
    if if w.0 >> 26 == 4 { !there } else { user(l) } {
        return invalid(l);
    }
    l.call_big(F::e_memory.number(), ZERO, ZERO, ZERO, w.0 as i64);
    Done::Next
}

pub fn multiply_add(l: &mut Lifter, w: Word) -> Done {
    let (d, a, b, xo) = (g(w.d()), g(w.a()), g(w.b()), w.xo());
    let oe = xo >> 9 & 1 != 0;
    let (signed, sum, minus, stop) = (xo & 32 != 0, xo & 4 != 0, xo & 2 != 0, xo & 64 != 0);
    let (upper_a, upper_b) = match xo >> 7 & 3 {
        0 => (true, true),
        1 => (false, true),
        3 => (false, false),
        _ => return invalid(l),
    };
    if !matches!(xo & 0x7f, 8 | 40 | 12 | 44 | 46 | 76 | 108 | 110) || oe && !sum {
        return invalid(l);
    }
    for (t, r, upper) in [(T0, a, upper_a), (T1, b, upper_b)] {
        let mut r = r;
        if upper {
            l.opi(K::Shr, 4, t, r, 16);
            r = t
        }
        l.extend(2, signed, t, r);
        if signed {
            l.op(K::Sext32, 8, t, t, ZERO);
        }
    }
    l.op(K::Mul, 8, T0, T0, T1);
    if !sum {
        l.op(K::Mov, 4, d, T0, ZERO);
        record(l, w, d);
        return Done::Next;
    }
    l.op(if signed { K::Sext32 } else { K::Mov }, if signed { 8 } else { 4 }, T1, d, ZERO);
    l.op(if minus { K::Sub } else { K::Add }, 8, T0, T1, T0);
    if signed {
        l.op(K::Sext32, 8, T2, T0, ZERO);
        l.is(5, 8, T2, T2, T0);
    } else {
        l.opi(K::Shr, 8, T2, T0, 32);
    }
    if stop {
        if signed {
            l.opi(K::Sar, 8, T3, T1, 63);
            l.opi(K::Xor, 4, T3, T3, 0x7fff_ffff);
        } else {
            l.movi(T3, 0xffff_ffff);
        }
        l.pick(4, d, T2, T3, T0);
    } else {
        l.op(K::Mov, 4, d, T0, ZERO);
    }
    if oe {
        overflow(l, T2, ZERO)
    }
    record(l, w, d);
    Done::Next
}
