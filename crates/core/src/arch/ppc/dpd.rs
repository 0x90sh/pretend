//! Decimal floating point (Book I chapter 5) and densely packed decimals (Book I, appendix B).
//! Digits are stored one per byte, since speed does not matter here.

use super::fpu::{note, record_point, v};
use super::*;
use crate::soft::{ex, Class};

pub fn from_dpd(v: u32) -> u32 {
    let b = |i: u32| v >> i & 1;
    let (pq, r, st, u, v3, wx, y) = (v >> 8 & 3, b(7), v >> 5 & 3, b(4), b(3), v >> 1 & 3, b(0));
    let (small, big) = (|two: u32, one: u32| two << 1 | one, |one: u32| 8 | one);
    let (h, t, o) = if v3 == 0 {
        (small(pq, r), small(st, u), small(wx, y))
    } else {
        match (wx, st) {
            (0, _) => (small(pq, r), small(st, u), big(y)),
            (1, _) => (small(pq, r), big(u), small(st, y)),
            (2, _) => (big(r), small(st, u), small(pq, y)),
            (_, 0) => (big(r), big(u), small(pq, y)),
            (_, 1) => (big(r), small(pq, u), big(y)),
            (_, 2) => (small(pq, r), big(u), big(y)),
            _ => (big(r), big(u), big(y)),
        }
    };
    h << 8 | t << 4 | o
}

pub fn to_dpd(v: u32) -> u32 {
    let (h, t, o) = (v >> 8 & 15, v >> 4 & 15, v & 15);
    let (two, one) = (|d: u32| d >> 1 & 3, |d: u32| d & 1);
    let put = |pq: u32, r: u32, st: u32, u: u32, v: u32, wx: u32, y: u32| {
        pq << 8 | r << 7 | st << 5 | u << 4 | v << 3 | wx << 1 | y
    };
    let (r, u, y) = (one(h), one(t), one(o));
    match (h > 7, t > 7, o > 7) {
        (false, false, false) => put(two(h), r, two(t), u, 0, two(o), y),
        (false, false, true) => put(two(h), r, two(t), u, 1, 0, y),
        (false, true, false) => put(two(h), r, two(o), u, 1, 1, y),
        (true, false, false) => put(two(o), r, two(t), u, 1, 2, y),
        (true, true, false) => put(two(o), r, 0, u, 1, 3, y),
        (true, false, true) => put(two(t), r, 1, u, 1, 3, y),
        (false, true, true) => put(two(h), r, 2, u, 1, 3, y),
        (true, true, true) => put(0, r, 3, u, 1, 3, y),
    }
}

/// Parameters of a format: digits, exponent of the smallest unit, largest biased exponent, exponent
/// bits after the first two, 10-bit groups.
#[derive(Clone, Copy, PartialEq)]
struct Dfp {
    bits: u32,
    p: usize,
    bias: i32,
    max: i32,
    more: u32,
    groups: u32,
}

const D32: Dfp = Dfp { bits: 32, p: 7, bias: 101, max: 191, more: 6, groups: 2 };
const D64: Dfp = Dfp { bits: 64, p: 16, bias: 398, max: 767, more: 8, groups: 5 };
const D128: Dfp = Dfp { bits: 128, p: 34, bias: 6176, max: 12287, more: 12, groups: 11 };

#[derive(Clone)]
struct Dec {
    neg: bool,
    c: Class,
    sig: bool,
    e: i32,
    m: Vec<u8>,
}

fn trim(m: &mut Vec<u8>) {
    while m.last() == Some(&0) {
        m.pop();
    }
}

fn open(f: Dfp, x: u128) -> Dec {
    let t = 10 * f.groups;
    let g = (x >> (t + f.more)) as u32 & 31;
    let low = (x >> t) as i32 & ((1 << f.more) - 1);
    let mut m = Vec::with_capacity(f.p);
    for i in 0..f.groups {
        let d = from_dpd((x >> (10 * i)) as u32 & 0x3ff);
        m.extend([d as u8 & 15, (d >> 4) as u8 & 15, (d >> 8) as u8 & 15]);
    }
    let (high, first) = if g >> 3 == 3 { (g >> 1 & 3, 8 | g & 1) } else { (g >> 3, g & 7) };
    let c = match g {
        31 => Class::Nan,
        30 => Class::Inf,
        _ => {
            m.push(first as u8);
            Class::Num
        }
    };
    trim(&mut m);
    Dec {
        neg: x >> (f.bits - 1) & 1 != 0,
        c,
        sig: c == Class::Nan && low >> (f.more - 1) & 1 != 0,
        e: ((high << f.more) as i32 | low) - f.bias,
        m,
    }
}

fn close(f: Dfp, n: &Dec) -> u128 {
    let d = |i: usize| *n.m.get(i).unwrap_or(&0) as u32;
    let mut x = if n.neg { 1u128 << (f.bits - 1) } else { 0 };
    for i in 0..f.groups as usize {
        x |= (to_dpd(d(3 * i + 2) << 8 | d(3 * i + 1) << 4 | d(3 * i)) as u128) << (10 * i)
    }
    let e = (n.e + f.bias) as u32;
    let (first, high) = (d(f.p - 1), e >> f.more);
    let (g, low) = match n.c {
        Class::Nan => (31, (n.sig as u32) << (f.more - 1)),
        Class::Inf => (30, 0),
        _ => (if first > 7 { 24 | high << 1 | first & 1 } else { high << 3 | first }, e & ((1 << f.more) - 1)),
    };
    x | ((g << f.more | low) as u128) << (10 * f.groups)
}

impl Dec {
    fn zero(&self) -> bool {
        self.c == Class::Num && self.m.is_empty()
    }

    fn kind(&self, f: Dfp) -> u64 {
        (match (self.c, self.neg) {
            (Class::Nan, _) => 0b10001,
            (Class::Inf, true) => 0b01001,
            (Class::Inf, _) => 0b00101,
            _ if self.m.is_empty() => 0b00010 | (self.neg as u64) << 4,
            _ if self.small(f) => 0b10100 ^ (self.neg as u64 * 0b01100),
            (_, true) => 0b01000,
            _ => 0b00100,
        }) << 12
    }

    fn small(&self, f: Dfp) -> bool {
        self.e + (self.m.len() as i32) < f.p as i32 - f.bias
    }
}

fn place_of(cut: &[u8], more: bool) -> u32 {
    let below = more || cut.iter().rev().skip(1).any(|d| *d != 0);
    match (cut.last().copied().unwrap_or(0), below) {
        (0, false) => 0,
        (5, false) => 2,
        (d, _) if d >= 5 => 3,
        _ => 1,
    }
}

/// Whether the magnitude is rounded up. `how` is DRN: 0 half even, 1 to zero, 2 up, 3 down, 4 half
/// up, 5 half down, 6 away from zero, 7 prepare for shorter precision.
fn goes_up(how: u32, neg: bool, last: u8, at: u32) -> bool {
    at != 0
        && match how {
            0 => at == 3 || at == 2 && last & 1 != 0,
            1 => false,
            2 => !neg,
            3 => neg,
            4 => at >= 2,
            5 => at == 3,
            6 => true,
            _ => last == 0 || last == 5,
        }
}

fn add_one(m: &mut Vec<u8>) {
    for d in m.iter_mut() {
        if *d < 9 {
            *d += 1;
            return;
        }
        *d = 0
    }
    m.push(1)
}

fn cut(n: &mut Dec, k: usize, more: bool, how: u32) -> u32 {
    if k == 0 {
        return 0;
    }
    n.m.resize(n.m.len().max(k), 0);
    let rest: Vec<u8> = n.m.drain(..k).collect();
    n.e += k as i32;
    let at = place_of(&rest, more);
    let up = goes_up(how, n.neg, n.m.first().copied().unwrap_or(0), at);
    if up {
        add_one(&mut n.m)
    }
    trim(&mut n.m);
    (if at != 0 { ex::INEXACT } else { 0 }) | if up { ex::UP } else { 0 }
}

fn finish(f: Dfp, mut n: Dec, more: bool, best: i32, fcr: u64) -> (Dec, u32) {
    let how = (fcr >> 32) as u32 & 7;
    let (least, most) = (-f.bias, f.max - f.bias);
    if n.m.is_empty() && !more {
        n.e = best.clamp(least, most);
        return (n, 0);
    }
    let mut x = 0;
    let tiny = n.small(f);
    // with the exception enabled, the exponent is adjusted into the range of the format instead
    let far = [192, 576, 9216][f.groups as usize / 5];
    let moved = tiny && fcr & 1 << 5 != 0;
    if moved {
        n.e += far;
        x |= ex::UNDERFLOW
    }
    let len = n.m.len() as i32;
    let q = n.e.max(n.e + len - f.p as i32).max(least);
    let drop = (q - n.e) as usize;
    x |= cut(&mut n, drop, more, how);
    if n.m.len() > f.p {
        n.m.remove(0);
        n.e += 1
    }
    let not_exact = x & ex::INEXACT != 0;
    if tiny && not_exact {
        x |= ex::UNDERFLOW
    }
    let best = if moved { best + far } else { best };
    let over = |n: &Dec| n.e + n.m.len() as i32 > most + f.p as i32;
    if over(&n) {
        x |= ex::OVERFLOW;
        if fcr & 1 << 6 != 0 {
            n.e -= far
        } else {
            x |= ex::INEXACT;
            let up = goes_up(how, n.neg, 9, 3) && how != 7;
            x = if up { x | ex::UP } else { x & !ex::UP };
            let c = if up { Class::Inf } else { Class::Num };
            return (Dec { c, e: most, m: if up { vec![] } else { vec![9; f.p] }, ..n }, x);
        }
    }
    let to = if not_exact { least } else { best.clamp(least, most) };
    while n.e < to && n.m.first() == Some(&0) {
        n.m.remove(0);
        n.e += 1
    }
    while n.e > to && n.m.len() < f.p {
        n.m.insert(0, 0);
        n.e -= 1
    }
    (n, x)
}

fn order_of(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    a.len().cmp(&b.len()).then_with(|| a.iter().rev().cmp(b.iter().rev()))
}

fn minus(a: &mut Vec<u8>, b: &[u8]) {
    let mut take = 0;
    for i in 0..a.len() {
        let d = a[i] as i8 - *b.get(i).unwrap_or(&0) as i8 - take;
        take = (d < 0) as i8;
        a[i] = (d + 10 * take) as u8
    }
    trim(a)
}

fn plus(a: &mut Vec<u8>, b: &[u8]) {
    let mut carry = 0;
    for i in 0..a.len().max(b.len()) {
        if i == a.len() {
            a.push(0)
        }
        let d = a[i] + *b.get(i).unwrap_or(&0) + carry;
        carry = d / 10;
        a[i] = d % 10
    }
    if carry != 0 {
        a.push(1)
    }
}

fn shifted_up(m: &[u8], n: usize) -> Vec<u8> {
    let mut v = vec![0; if m.is_empty() { 0 } else { n }];
    v.extend_from_slice(m);
    v
}

fn infinite(neg: bool) -> Dec {
    Dec { neg, c: Class::Inf, sig: false, e: 0, m: vec![] }
}

type Out3 = Result<(Dec, u32), u32>;
fn sum(f: Dfp, a: &Dec, b: &Dec, fcr: u64) -> Out3 {
    if a.c == Class::Inf || b.c == Class::Inf {
        return if a.c == b.c && a.neg != b.neg {
            Err(ex::INF_SUB_INF)
        } else {
            Ok((infinite(if a.c == Class::Inf { a.neg } else { b.neg }), 0))
        };
    }
    let best = a.e.min(b.e);
    let down = fcr >> 32 & 7 == 3;
    if a.zero() || b.zero() {
        let mut n = if a.zero() { b.clone() } else { a.clone() };
        if a.zero() && b.zero() && a.neg != b.neg {
            n.neg = down
        }
        return Ok(finish(f, n, false, best, fcr));
    }
    let (hi, lo) = if a.e >= b.e { (a, b) } else { (b, a) };
    let room = 2 * f.p + 3;
    let d = (hi.e - lo.e) as usize;
    let near = d <= room;
    let mut x = shifted_up(&hi.m, d.min(room));
    let (y, e) = if near { (lo.m.clone(), lo.e) } else { (vec![1], hi.e - room as i32) };
    let mut neg = hi.neg;
    if hi.neg == lo.neg {
        plus(&mut x, &y)
    } else if order_of(&x, &y).is_ge() {
        minus(&mut x, &y)
    } else {
        let mut z = y;
        minus(&mut z, &x);
        (x, neg) = (z, lo.neg)
    }
    if x.is_empty() {
        neg = down
    }
    Ok(finish(f, Dec { neg, c: Class::Num, sig: false, e, m: x }, false, best, fcr))
}

fn times(f: Dfp, a: &Dec, b: &Dec, fcr: u64) -> Out3 {
    let neg = a.neg != b.neg;
    if a.c == Class::Inf || b.c == Class::Inf {
        return if a.zero() || b.zero() { Err(ex::INF_MUL_ZERO) } else { Ok((infinite(neg), 0)) };
    }
    let mut r = vec![0u32; a.m.len() + b.m.len()];
    for (i, x) in a.m.iter().enumerate() {
        for (j, y) in b.m.iter().enumerate() {
            r[i + j] += *x as u32 * *y as u32
        }
    }
    let mut carry = 0;
    let mut m: Vec<u8> = r
        .iter()
        .map(|d| {
            let d = d + carry;
            carry = d / 10;
            (d % 10) as u8
        })
        .collect();
    trim(&mut m);
    Ok(finish(f, Dec { neg, c: Class::Num, sig: false, e: a.e + b.e, m }, false, a.e + b.e, fcr))
}

fn divided(f: Dfp, a: &Dec, b: &Dec, fcr: u64) -> Out3 {
    let neg = a.neg != b.neg;
    let plain = |c, e| Dec { neg, c, sig: false, e, m: vec![] };
    let best = a.e - b.e;
    match (a.c == Class::Inf, b.c == Class::Inf) {
        (true, true) => return Err(ex::INF_DIV_INF),
        (true, _) => return Ok((plain(Class::Inf, 0), 0)),
        (_, true) => return Ok((plain(Class::Num, -f.bias), 0)),
        _ => {}
    }
    match (a.zero(), b.zero()) {
        (true, true) => return Err(ex::ZERO_DIV_ZERO),
        (_, true) => return Ok((plain(Class::Inf, 0), ex::DIVZERO)),
        (true, _) => return Ok(finish(f, plain(Class::Num, 0), false, best, fcr)),
        _ => {}
    }
    let k = f.p + 2 + b.m.len() - a.m.len().min(b.m.len());
    let mut rest: Vec<u8> = vec![];
    let mut q = vec![];
    for d in std::iter::repeat_n(&0, k).chain(a.m.iter()).rev() {
        rest.insert(0, *d);
        trim(&mut rest);
        let mut n = 0;
        while order_of(&rest, &b.m).is_ge() {
            minus(&mut rest, &b.m);
            n += 1
        }
        q.push(n)
    }
    q.reverse();
    trim(&mut q);
    Ok(finish(f, Dec { neg, c: Class::Num, sig: false, e: best - k as i32, m: q }, !rest.is_empty(), best, fcr))
}

fn with_exponent(f: Dfp, b: &Dec, e: i32, how: u32) -> Option<(Dec, u32)> {
    let mut n = b.clone();
    if n.m.is_empty() {
        n.e = e;
        return Some((n, 0));
    }
    if n.e >= e {
        let k = (n.e - e) as usize;
        if n.m.len() + k > f.p {
            return None;
        }
        n.m = shifted_up(&n.m, k);
        n.e = e;
        return Some((n, 0));
    }
    let k = (e - n.e) as usize;
    let small = k > n.m.len() + 1;
    let x = if small {
        n.m = vec![1];
        cut(&mut n, 2, false, how)
    } else {
        cut(&mut n, k, false, how)
    };
    n.e = e;
    (n.m.len() <= f.p).then_some((n, x))
}

fn chosen(rmc: u32, fcr: u64) -> u32 {
    [0, 1, 4, (fcr >> 32) as u32 & 7, 2, 3, 6, 5][rmc as usize & 7]
}

unsafe fn f_get(c: &Cpu, i: u32) -> u64 {
    num(c, v(i), false)
}

unsafe fn get(c: &Cpu, i: u32, f: Dfp) -> u128 {
    if f == D128 {
        (f_get(c, i) as u128) << 64 | f_get(c, i + 1 & 31) as u128
    } else {
        f_get(c, i) as u128
    }
}

unsafe fn put(c: &mut Cpu, i: u32, f: Dfp, x: u128) {
    if f == D128 {
        put_num(c, v(i), false, (x >> 64) as u64);
        put_num(c, v(i + 1), false, x as u64)
    } else {
        put_num(c, v(i), false, x as u64)
    }
}

pub unsafe fn decimals(c: &mut Cpu, o: &Op) -> bool {
    let w = Word(o.imm as u32);
    let f = if w.0 >> 26 == 63 { D128 } else { D64 };
    let (xo, d) = (w.xo(), w.d());
    let fcr = c.regs.fcr;
    let rmc = w.0 >> 9 & 3;
    let b = open(f, get(c, w.b(), f));
    let says = |c: &mut Cpu, v: u64| {
        reg!(c, cr(d >> 2)) = v;
        c.regs.fcr = c.regs.fcr & !(15 << 12) | v << 12;
    };
    match xo {
        354 => {
            let e = match b.c {
                Class::Inf => -1,
                Class::Nan => {
                    if b.sig {
                        -3
                    } else {
                        -2
                    }
                }
                _ => (b.e + f.bias) as i64,
            };
            put_num(c, v(d), false, e as u64);
            return false;
        }
        866 => {
            let e = f_get(c, w.a()) as i64;
            let class = match e {
                -1 => Class::Inf,
                e if (0..=f.max as i64).contains(&e) => Class::Num,
                _ => Class::Nan,
            };
            let n = Dec {
                neg: b.neg,
                c: class,
                sig: e == -3,
                e: if class == Class::Num { e as i32 - f.bias } else { 0 },
                m: if class == Class::Num { b.m } else { vec![] },
            };
            let groups = if class == Class::Num { 0 } else { get(c, w.b(), f) & ((1 << (10 * f.groups)) - 1) };
            put(c, d, f, close(f, &n) | groups);
            return false;
        }
        322 => {
            let sp = w.0 >> 19 & 3;
            let mut x =
                b.m.iter().take(f.bits as usize / 4 - (sp > 1) as usize).rev().fold(0u128, |x, d| x << 4 | *d as u128);
            if sp > 1 {
                x = x << 4
                    | if b.neg {
                        13
                    } else if sp == 2 {
                        12
                    } else {
                        15
                    }
            }
            put(c, d, f, x);
            return false;
        }
        834 => {
            let x = get(c, w.b(), f);
            let signed = w.0 >> 20 & 1 != 0;
            let sign = x as u32 & 15;
            let digits = if signed { x >> 4 } else { x };
            let mut m: Vec<u8> = (0..f.bits / 4).map(|i| (digits >> (4 * i)) as u8 & 15).collect();
            if signed && sign < 10 || m.iter().any(|d| *d > 9) {
                return invalid_one(c, d, f, ex::CONVERT);
            }
            trim(&mut m);
            let n = Dec { neg: signed && matches!(sign, 11 | 13), c: Class::Num, sig: false, e: 0, m };
            put(c, d, f, close(f, &n));
            return note(c, 0, Some(n.kind(f)));
        }
        258 => {
            let n =
                if f == D64 { open(D32, f_get(c, w.b()) as u32 as u128) } else { open(D64, f_get(c, w.b()) as u128) };
            return changed(c, d, f, n, f == D128);
        }
        770 => {
            let to = if f == D64 { D32 } else { D64 };
            if b.c == Class::Num {
                let best = b.e;
                let (n, x) = finish(to, b, false, best, fcr);
                put(c, d, f, close(to, &n) << if f == D128 { 64 } else { 0 });
                return note(c, x, Some(about(&n, to, x)));
            }
            if f == D128 && b.sig && fcr & 1 << 7 != 0 {
                return note(c, ex::SNAN, None);
            }
            let mut n = if b.c == Class::Inf { infinite(b.neg) } else { b };
            n.m.truncate(to.p - 1);
            trim(&mut n.m);
            let x = if f == D128 && n.sig { ex::SNAN } else { 0 };
            n.sig &= f == D64;
            put(c, d, f, close(to, &n) << if f == D128 { 64 } else { 0 });
            return note(c, x, Some(n.kind(to)));
        }
        802 => {
            let i = f_get(c, w.b()) as i64;
            let mut u = i.unsigned_abs();
            let mut m = vec![];
            while u != 0 {
                m.push((u % 10) as u8);
                u /= 10
            }
            let (n, x) = finish(f, Dec { neg: i < 0, c: Class::Num, sig: false, e: 0, m }, false, 0, fcr);
            put(c, d, f, close(f, &n));
            return note(c, x, Some(about(&n, f, x)));
        }
        290 => {
            let old = fcr & (31 << 12);
            let far = |neg| if neg { i64::MIN } else { i64::MAX };
            let (r, x) = match b.c {
                Class::Nan => (i64::MIN, ex::CONVERT | if b.sig { ex::SNAN } else { 0 }),
                Class::Inf => (far(b.neg), ex::CONVERT),
                _ if b.e > 19 && !b.m.is_empty() => (far(b.neg), ex::CONVERT),
                _ => {
                    let (n, x) = if b.e > 0 {
                        (Dec { m: shifted_up(&b.m, b.e as usize), ..b.clone() }, 0)
                    } else {
                        with_exponent(Dfp { p: 40, ..f }, &b, 0, chosen(3, fcr)).unwrap()
                    };
                    let u = if n.m.len() > 30 {
                        1 << 100
                    } else {
                        n.m.iter().rev().fold(0i128, |x, d| x * 10 + *d as i128)
                    };
                    let s = if b.neg { -u } else { u };
                    if s as i64 as i128 == s {
                        (s as i64, x)
                    } else {
                        (far(b.neg), ex::CONVERT)
                    }
                }
            };
            if x & ex::CONVERT != 0 && fcr & 1 << 7 != 0 {
                return note(c, x, None);
            }
            put_num(c, v(d), false, r as u64);
            return note(c, x, Some(old | bits_about(x)));
        }
        66 | 98 | 578 | 610 => {
            let mut n = open(f, get(c, w.a(), f));
            let k = (w.0 >> 10 & 63) as usize;
            let room = if n.c == Class::Num { f.p } else { f.p - 1 };
            if xo & 32 == 0 {
                n.m = shifted_up(&n.m, k);
                n.m.truncate(room)
            } else {
                n.m.drain(..k.min(n.m.len()));
            }
            trim(&mut n.m);
            put(c, d, f, close(f, &n));
            return false;
        }
        194 | 226 | 706 | 738 => {
            let n = open(f, get(c, w.a(), f));
            let edge = n.e == -f.bias || n.e == f.max - f.bias;
            let class = match n.c {
                Class::Nan if xo & 32 == 0 => {
                    if n.sig {
                        5
                    } else {
                        4
                    }
                }
                Class::Inf if xo & 32 == 0 => 3,
                Class::Nan | Class::Inf => 5,
                _ if xo & 32 == 0 => {
                    if n.m.is_empty() {
                        0
                    } else if n.small(f) {
                        1
                    } else {
                        2
                    }
                }
                _ if n.m.is_empty() => edge as u32,
                _ if n.small(f) || edge => 2,
                _ => {
                    if n.m.len() == f.p {
                        4
                    } else {
                        3
                    }
                }
            };
            let hit = w.0 >> (15 - class) & 1 != 0;
            says(c, (n.neg as u64) << 3 | (hit as u64) << 1);
            return false;
        }
        674 | 675 => {
            let k = if xo == 674 { f_get(c, w.a()) as usize & 63 } else { w.0 as usize >> 16 & 63 };
            says(
                c,
                if b.c != Class::Num {
                    1
                } else if k == 0 {
                    4
                } else {
                    fpu::order(k, b.m.len())
                },
            );
            return false;
        }
        _ => {}
    }
    let single = matches!(xo & 255, 35);
    let round_one = matches!(xo & 255, 99 | 227 | 67);
    let a = if round_one {
        b.clone()
    } else {
        open(f, if single { (f_get(c, w.a()) as u128) << if f == D128 { 64 } else { 0 } } else { get(c, w.a(), f) })
    };
    if xo == 162 {
        let v = if a.c != Class::Num || b.c != Class::Num {
            if a.c == b.c {
                2
            } else {
                1
            }
        } else {
            fpu::order(a.e, b.e)
        };
        says(c, v);
        return false;
    }
    let nan = |n: &Dec| n.c == Class::Nan;
    if matches!(xo, 130 | 642) {
        let (mut v, mut x) = (1, 0);
        if nan(&a) || nan(&b) {
            if a.sig || b.sig {
                x |= ex::SNAN
            }
            if xo == 130 && (x == 0 || fcr & 1 << 7 == 0) {
                x |= ex::COMPARE
            }
        } else {
            v = compare(f, &a, &b)
        }
        says(c, v);
        return note(c, if x != 0 { x | ex::INVALID } else { 0 }, None);
    }
    if !single && nan(&a) || nan(&b) {
        let n = if !single && nan(&a) { &a } else { &b };
        let n = if !single && !n.sig && b.sig { &b } else { n };
        let sig = !single && a.sig || b.sig;
        if sig && fcr & 1 << 7 != 0 {
            return note(c, ex::SNAN | ex::INVALID, Some(fcr & 31 << 12));
        }
        let n = Dec { sig: false, ..n.clone() };
        put(c, d, f, close(f, &n));
        return note(c, if sig { ex::SNAN | ex::INVALID } else { 0 }, Some(n.kind(f)));
    }
    let r = match xo {
        2 => sum(f, &a, &b, fcr),
        514 => sum(f, &a, &Dec { neg: !b.neg, ..b.clone() }, fcr),
        34 => times(f, &a, &b, fcr),
        546 => divided(f, &a, &b, fcr),
        _ => match xo & 255 {
            3 | 67 => {
                let imm = xo & 255 == 67;
                let e = if imm { (w.a() << 27) as i32 >> 27 } else { a.e };
                let how = chosen(rmc, fcr);
                match (!imm && a.c == Class::Inf, b.c == Class::Inf) {
                    (true, true) => Ok((infinite(b.neg), 0)),
                    (true, _) | (_, true) => Err(ex::CONVERT),
                    _ => with_exponent(f, &b, e, how).ok_or(ex::CONVERT),
                }
            }
            35 => {
                let k = f_get(c, w.a()) as usize & 63;
                let mut n = b.clone();
                if n.c == Class::Inf {
                    Ok((infinite(n.neg), 0))
                } else if k == 0 || n.m.len() <= k {
                    Ok((n, 0))
                } else {
                    let drop = n.m.len() - k;
                    let x = cut(&mut n, drop, false, chosen(rmc, fcr));
                    if n.m.len() > k {
                        n.m.remove(0);
                        n.e += 1
                    }
                    if n.e > f.max - f.bias {
                        Err(ex::CONVERT)
                    } else {
                        Ok((n, x))
                    }
                }
            }
            _ => {
                let how = chosen(rmc | (w.0 >> 16 & 1) << 2, fcr);
                if b.c == Class::Inf {
                    Ok((infinite(b.neg), 0))
                } else if b.e >= 0 {
                    Ok((b.clone(), 0))
                } else {
                    let (n, x) = with_exponent(f, &b, 0, how).unwrap();
                    Ok((n, if xo & 255 == 99 { x } else { 0 }))
                }
            }
        },
    };
    match r {
        Err(why) => invalid_one(c, d, f, why),
        Ok((_, ex::DIVZERO)) if fcr & 1 << 4 != 0 => note(c, ex::DIVZERO, Some(fcr & 31 << 12)),
        Ok((n, x)) => {
            put(c, d, f, close(f, &n));
            note(c, x, Some(about(&n, f, x)))
        }
    }
}

fn bits_about(x: u32) -> u64 {
    (if x & ex::INEXACT != 0 { 1 << 17 } else { 0 }) | if x & ex::UP != 0 && x & ex::INEXACT != 0 { 1 << 18 } else { 0 }
}

fn about(n: &Dec, f: Dfp, x: u32) -> u64 {
    bits_about(x) | n.kind(f)
}

fn compare(f: Dfp, a: &Dec, b: &Dec) -> u64 {
    if a.zero() && b.zero() {
        return 2;
    }
    let size = |n: &Dec| {
        if n.c == Class::Inf {
            i32::MAX
        } else if n.m.is_empty() {
            i32::MIN
        } else {
            n.e + n.m.len() as i32
        }
    };
    let m = if a.c == Class::Inf && b.c == Class::Inf {
        std::cmp::Ordering::Equal
    } else {
        let full = |n: &Dec| shifted_up(&n.m, f.p - n.m.len().min(f.p));
        size(a).cmp(&size(b)).then_with(|| order_of(&full(a), &full(b)))
    };
    match (a.neg && !a.zero(), b.neg && !b.zero()) {
        (true, false) => 8,
        (false, true) => 4,
        (neg, _) => fpu::order(if neg { m.reverse() } else { m }, std::cmp::Ordering::Equal),
    }
}

unsafe fn invalid_one(c: &mut Cpu, d: u32, f: Dfp, why: u32) -> bool {
    let x = why | ex::INVALID;
    if c.regs.fcr & 1 << 7 != 0 {
        let old = c.regs.fcr & 31 << 12;
        return note(c, x, Some(old));
    }
    let n = Dec { neg: false, c: Class::Nan, sig: false, e: 0, m: vec![] };
    put(c, d, f, close(f, &n));
    note(c, x, Some(n.kind(f)))
}

unsafe fn changed(c: &mut Cpu, d: u32, f: Dfp, mut n: Dec, loud: bool) -> bool {
    let x = if loud && n.sig { ex::SNAN | ex::INVALID } else { 0 };
    if x != 0 && c.regs.fcr & 1 << 7 != 0 {
        let old = c.regs.fcr & 31 << 12;
        return note(c, x, Some(old));
    }
    n.sig &= !loud;
    if n.c == Class::Inf {
        n = infinite(n.neg)
    }
    put(c, d, f, close(f, &n));
    note(c, x, Some(n.kind(f)))
}

pub fn decimal(l: &mut Lifter, w: Word, op: u32) -> Done {
    let xo = w.xo();
    let q = op == 63;
    let pair = |i: u32| q && i & 1 != 0;
    let (d, a, b) = (pair(w.d()), pair(w.a()), pair(w.b()));
    let (bad, tells) = match (xo, xo & 255) {
        (2 | 34 | 514 | 546, _) => (d | a | b, false),
        (130 | 642 | 162, _) => (a | b, true),
        (674 | 675, _) => (b, true),
        (194 | 226 | 706 | 738, _) => (a, true),
        (66 | 98 | 578 | 610, _) => (d | a, false),
        (258 | 802, _) => (d, false),
        (290 | 354, _) => (b, false),
        (322 | 770 | 834, _) => (d | b, false),
        (866, _) | (_, 35) => (d | b, false),
        (_, 3) => (d | a | b, false),
        (_, 67 | 99 | 227) => (d | b, false),
        (994, _) if q => return Done::NoRule,
        _ => return invalid(l),
    };
    if bad || tells && w.rc() {
        return invalid(l);
    }
    l.call_big(F::decimals.number(), ZERO, ZERO, ZERO, w.0 as i64);
    record_point(l, w);
    Done::Next
}
