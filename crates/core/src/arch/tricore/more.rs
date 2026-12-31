//! TriCore helpers: packed arithmetic, fractions, division, context areas and core registers.

use super::feat;
use super::regs::*;
use crate::arch::uses;
use crate::cpu::{Access, Cpu, Fault, V};
use crate::ir::Op;

macro_rules! reg {
    ($c:expr, $i:expr) => {
        *$c.regs.r.get_unchecked_mut($i as usize)
    };
}

fn bad(c: &mut Cpu, f: Fault) -> bool {
    c.fault = Some(f);
    true
}

pub const fn number(class: u32, tin: u32) -> u32 {
    class << 8 | tin
}

fn trap(c: &mut Cpu, class: u32, tin: u32) -> bool {
    bad(c, Fault::Trap(number(class, tin)))
}

fn out(v: u32, over: bool, high: bool) -> u64 {
    v as u64 | (over as u64) << 32 | (high as u64) << 63
}

fn high(v: u32) -> bool {
    (v ^ v << 1) >> 31 == 1
}

macro_rules! plain {
    ($($n:ident |$a:ident, $b:ident, $c:ident, $i:ident| $e:expr;)*) => {$(
        pub unsafe fn $n(c: &mut Cpu, o: &Op) -> bool {
            let ($a, $b, $c, $i) = (reg!(c, o.a), reg!(c, o.b), reg!(c, o.c), o.imm);
            let _ = ($a, $b, $c, $i);
            reg!(c, o.d) = $e as u64;
            false
        }
    )*};
}
plain! {
    sh |a, b, _c, _i| shift(a as u32, count(b, 6), 32, false);
    sha |a, b, _c, _i| {
        let (a, n) = (a as u32 as i32, count(b, 6));
        let full = if n >= 0 { (a as i64) << n } else { a as i64 >> -n };
        let lost = if n >= 0 { a as u32 as u64 >> (32 - n) != 0 } else { a as u32 as u64 & ((1 << -n) - 1) != 0 };
        let v = full as u32;
        out(v, full != v as i32 as i64, high(v)) | (lost as u64) << 33
    };
    shas |a, b, _c, _i| {
        let (a, n) = (a as u32 as i32, count(b, 6));
        let full = if n >= 0 { (a as i64) << n } else { a as i64 >> -n };
        let v = full.clamp(i32::MIN as i64, i32::MAX as i64);
        out(v as u32, full != v, high(full as u32))
    };
    sh_h |a, b, _c, _i| two(a, |x| shift(x, count(b, 5), 16, false));
    sha_h |a, b, _c, _i| two(a, |x| shift(x, count(b, 5), 16, true));
    lead |a, _b, _c, i| ahead(a as u32, i);
    lead_h |a, _b, _c, i| two(a, |x| ahead(x << 16 | if i == 2 { 0xffff } else { 0 } | if i == 1 { signs(x) } else { 0 }, i).min(16 - (i == 1) as u32));
    parity |a, _b, _c, _i| (0..4).fold(0, |v, i| v | ((a >> (8 * i)) as u8).count_ones() << (8 * i) & 1 << (8 * i));
    popcnt |a, _b, _c, _i| (a as u32).count_ones();
    bmerge |a, b, _c, _i| (0..16).fold(0, |v, i| v | (b >> i & 1) << (2 * i) | (a >> i & 1) << (2 * i + 1));
    bsplit |a, _b, _c, _i| (0..16).fold(0, |v, i| v | (a >> (2 * i) & 1) << i | (a >> (2 * i + 1) & 1) << (32 + i));
    shuffle |a, _b, _c, i| (0..4).fold(0, |v, k| {
        let x = (a >> (8 * (i as u64 >> (2 * k) & 3))) as u8;
        v | (if i & 0x100 != 0 { x.reverse_bits() } else { x } as u64) << (8 * k)
    });
    crc32 |a, b, _c, i| {
        let n = i as usize & 7;
        let mut d = (b as u32).to_le_bytes();
        if i & 16 != 0 {
            d[..n].reverse()
        }
        !d[..n].iter().fold(!(a as u32), |v, x| (0..8).fold(v ^ *x as u32, |v, _| v >> 1 ^ if v & 1 != 0 { 0xedb8_8320 } else { 0 }))
    };
    turned |a, _b, _c, _i| {
        let (i, step) = (a as u16, (a >> 16) as u16);
        a & 0xffff_0000 | i.reverse_bits().wrapping_add(step.reverse_bits()).reverse_bits() as u64
    };
    pack |a, b, c, _i| {
        let (m, e) = (a as u32, (a >> 32) as i32);
        let round = m >> 7 & 1 == 1 && (m & 0x17f != 0 || c != 0);
        let v = if m >> 31 == 0 && e == 255 {
            0xff << 23 | m >> 8 & 0x7f_ffff
        } else if m >> 31 == 1 && e >= 127 {
            0xff << 23
        } else if m >> 31 == 1 && e <= -128 || m == 0 {
            0
        } else {
            (if m >> 31 == 1 { (e + 128) as u32 } else { 0 } << 23 | m >> 8 & 0x7f_ffff) + round as u32
        };
        v & !0 >> 1 | b as u32 >> 31 << 31
    };
    unpack |a, _b, _c, _i| {
        let (e, m) = (a as u32 >> 23 & 0xff, (a as u32 & 0x7f_ffff) << 7);
        let (e, m) = match e {
            255 => (255, m),
            0 => (if m == 0 { -127 } else { -126 }, m),
            e => (e as i32 - 127, m | 1 << 30),
        };
        (e as u32 as u64) << 32 | m as u64
    };
    div_step |a, b, _c, i| step(a, b as u32, i != 0);
    div_adjust |a, b, _c, _i| adjust(a, b as u32);
    best |a, b, _c, i| {
        let v = |x: u64| if i & 1 != 0 { x as u16 as i32 } else { x as i16 as i32 };
        let wins = |x: i32, y: i32| if i & 2 != 0 { x > y } else { x < y };
        let (n, l, h, now) = (a as u16, v(b), v(b >> 16), v(a >> 32));
        let next = n.wrapping_add(2) as u64;
        if !wins(h, l) && wins(l, now) {
            next | (n as u64) << 16 | (l as u16 as u64) << 32
        } else if wins(h, l) && wins(h, now) {
            next | (n.wrapping_add(1) as u64) << 16 | (h as u16 as u64) << 32
        } else {
            next | a & 0xffff_ffff_0000
        }
    };
    packed |a, b, _c, i| lanes(a as u32, b as u32, i as u32);
}

fn count(b: u64, bits: u32) -> i32 {
    (b as i32) << (32 - bits) >> (32 - bits)
}

fn shift(x: u32, n: i32, w: u32, signed: bool) -> u32 {
    let m = (u32::MAX >> (32 - w)) as u64;
    let v = if n >= 0 {
        (x as u64) << n
    } else if signed {
        ((x << (32 - w)) as i32 as i64 >> (32 - w) as i64 >> -n) as u64
    } else {
        x as u64 >> -n
    };
    (v & m) as u32
}

fn two(a: u64, f: impl Fn(u32) -> u32) -> u32 {
    f(a as u16 as u32) & 0xffff | f((a >> 16) as u16 as u32) << 16
}

fn signs(x: u32) -> u32 {
    if x >> 15 & 1 == 1 {
        0xffff
    } else {
        0
    }
}

fn ahead(a: u32, i: i64) -> u32 {
    match i {
        0 => a.leading_ones(),
        1 => (a ^ (a as i32 >> 31) as u32).leading_zeros() - 1,
        _ => a.leading_zeros(),
    }
}

fn lanes(a: u32, b: u32, op: u32) -> u64 {
    let w = if op & 0x20 == 0 { 8 } else { 16 };
    let k = op & 0x1f;
    let mask = (1u32 << w) - 1;
    let no_sign = matches!(k, 3 | 11 | 0x13 | 0x19 | 0x1b);
    let lane = |v: u32, i: u32| {
        let x = v >> i & mask;
        if no_sign {
            x as i32
        } else {
            (x << (32 - w)) as i32 >> (32 - w)
        }
    };
    let (min, max) = if no_sign { (0, mask as i32) } else { (-(1 << (w - 1)), (1 << (w - 1)) - 1) };
    let (mut v, mut over, mut top, mut any) = (0u32, false, false, false);
    for i in (0..32).step_by(w as usize) {
        let (x, y) = (lane(a, i), lane(b, i));
        let r = match k {
            0 | 2 | 3 => x + y,
            8 | 10 | 11 => x - y,
            14 | 15 => (x - y).abs(),
            0x1c | 0x1d => x.abs(),
            0x10 | 0x16 => -((x == y) as i32),
            0x12 | 0x13 => -((x < y) as i32),
            0x18 | 0x19 => x.min(y),
            _ => x.max(y),
        };
        any |= r != 0;
        over |= r > max || r < min;
        top |= (r ^ r << 1) >> (w - 1) & 1 == 1;
        let r = if matches!(k, 2 | 3 | 10 | 11 | 15 | 0x1d) { r.clamp(min, max) } else { r };
        v |= (r as u32 & mask) << i
    }
    match k {
        0x16 => any as u64,
        0x10..=0x1b => v as u64,
        _ => out(v, over, top),
    }
}

pub unsafe fn extract(c: &mut Cpu, o: &Op) -> bool {
    let (p, w) = (reg!(c, o.b) as u32 & 31, reg!(c, o.c) as u32 & 31);
    if w == 0 || p + w > 32 {
        return bad(c, Fault::Invalid);
    }
    let v = (reg!(c, o.a) as u32) << (32 - p - w);
    reg!(c, o.d) = if o.imm != 0 { (v as i32 >> (32 - w)) as u32 } else { v >> (32 - w) } as u64;
    false
}

pub unsafe fn insert(c: &mut Cpu, o: &Op) -> bool {
    let e = reg!(c, o.c);
    let (p, w) = (e as u32 & 31, (e >> 32) as u32 & 31);
    if p + w > 32 {
        return bad(c, Fault::Invalid);
    }
    let m = ((1u32 << w) - 1) << p;
    let (a, b) = (reg!(c, o.a) as u32, reg!(c, o.b) as u32);
    reg!(c, o.d) = (a & !m | b << p & m) as u64;
    false
}

fn step(e: u64, b: u32, signed: bool) -> u64 {
    let (mut q, mut rest) = (e as u32, (e >> 32) as u32);
    if signed {
        let (neg, other) = (e >> 63 == 1, (e >> 63 == 1) != (b >> 31 == 1));
        let add = if other { b } else { b.wrapping_neg() };
        for _ in 0..8 {
            rest = rest << 1 | q >> 31;
            q <<= 1;
            let t = rest.wrapping_add(add);
            let fits = (t >> 31 == 1) == neg;
            if fits {
                rest = t
            }
            q |= (fits != other) as u32
        }
    } else {
        for _ in 0..8 {
            let r = (rest as u64) << 1 | q as u64 >> 31;
            q <<= 1;
            rest = r as u32;
            if rest >= b {
                rest -= b;
                q |= 1
            }
        }
    }
    (rest as u64) << 32 | q as u64
}

fn adjust(e: u64, b: u32) -> u64 {
    let (q, rest) = (e as u32, (e >> 32) as u32);
    let neg = rest >> 31 == 1;
    let other = neg != (b >> 31 == 1);
    let pos = neg && rest == b;
    let minus = neg && rest == b.wrapping_neg();
    let q = if other && !minus || pos { q.wrapping_add(1) } else { q };
    (if pos || minus { 0 } else { rest } as u64) << 32 | q as u64
}

/// Quotient a / b, or the start values of DVSTEP. imm: bit 0 signed, bits 1 and 2 limit the quotient
/// to 16 or 8 bits, bit 3 divides completely.
pub unsafe fn divide(c: &mut Cpu, o: &Op) -> bool {
    let (a, b) = (reg!(c, o.a) as u32, reg!(c, o.b) as u32);
    let (signed, kind) = (o.imm & 1 != 0, o.imm >> 1 & 3);
    let (x, y) = (a as i32, b as i32);
    let f = c.profile.feat;
    let new = f == 0 || f & feat::V131 != 0;
    let (v, over) = if o.imm & 8 != 0 {
        if signed {
            match (x, y) {
                (_, 0) => (if x < 0 { 0x8000_0000 } else { 0x7fff_ffff }, true),
                (i32::MIN, -1) => (0x7fff_ffff, true),
                _ => ((x / y) as u32 as u64 | ((x % y) as u32 as u64) << 32, false),
            }
        } else if b == 0 {
            (0xffff_ffff, true)
        } else {
            ((a / b) as u64 | ((a % b) as u64) << 32, false)
        }
    } else {
        let places = [0, 16, 24][kind as usize];
        let wide = if signed { x as i64 as u64 } else { a as u64 };
        let fill = if signed && kind != 0 && (x < 0) != (y < 0) { (1u64 << places) - 1 } else { 0 };
        let over = if new || kind == 0 {
            b == 0 || signed && y == -1 && x == [i32::MIN, -0x8000, -0x80][kind as usize]
        } else if signed {
            (x.unsigned_abs() as u64 >> [31, 15, 7][kind as usize]) >= y.unsigned_abs() as u64
        } else {
            (a as u64 >> [32, 16, 8][kind as usize]) >= b as u64
        };
        (wide << places | fill, over)
    };
    c.regs.v[o.d as usize] = V([v, over as u64, 0, 0]);
    false
}

pub mod m {
    pub const WORDS: i64 = 0;
    pub const SUM: i64 = 1 << 4;
    pub const HALVES: i64 = 2 << 4;
    pub const HALVES_WIDE: i64 = 3 << 4;
    pub const FULL: i64 = 4 << 4;
    pub const FULL_WIDE: i64 = 5 << 4;
    pub const PART: i64 = 6 << 4;
    pub const PART_WIDE: i64 = 7 << 4;
    pub const HALF: i64 = 8 << 4;
    pub const HALF_WIDE: i64 = 9 << 4;
    pub const HALF_ROUND: i64 = 10 << 4;
    pub const LIMIT: i64 = 1 << 8;
    pub const MINUS1: i64 = 1 << 9;
    pub const MINUS0: i64 = 1 << 10;
    pub const ONLY: i64 = 1 << 11;
}

pub unsafe fn mac(c: &mut Cpu, o: &Op) -> bool {
    let (a, b, acc) = (reg!(c, o.a) as u32, reg!(c, o.b) as u32, reg!(c, o.c));
    let i = o.imm;
    let (n, sel, kind) = (i & 3, i >> 2 & 3, i & 0xf0);
    let lo = |v: u32| v as i16 as i64;
    let hi = |v: u32| v as i32 as i64 >> 16;
    let half = |x: i64, y: i64| if n == 1 && x == -0x8000 && y == -0x8000 { 0x7fff_ffff } else { (x * y) << n };
    let limit = i & m::LIMIT != 0;
    let (mut over, mut top) = (false, false);
    let mut word = |v: i64| {
        let s = v.clamp(i32::MIN as i64, i32::MAX as i64);
        over |= s != v;
        top |= high(v as u32);
        if limit {
            s as u32
        } else {
            v as u32
        }
    };
    let sign = |p: i64, bit: i64| if i & bit != 0 { -p } else { p };
    let (a0, a1) = (acc as i32 as i64, (acc >> 32) as i32 as i64);
    let wide = |v: i128| {
        let s = v.clamp(i64::MIN as i128, i64::MAX as i128);
        (if limit { s } else { v } as u64, s != v, (v ^ v << 1) >> 63 & 1 == 1)
    };
    let v = if kind <= m::HALVES_WIDE {
        let (p1, p0) = match sel {
            0 => (half(hi(a), hi(b)), half(lo(a), lo(b))),
            1 => (half(hi(a), lo(b)), half(lo(a), hi(b))),
            2 => (half(hi(a), lo(b)), half(lo(a), lo(b))),
            _ => (half(lo(a), hi(b)), half(hi(a), hi(b))),
        };
        let (p1, p0) = (sign(p1, m::MINUS1), sign(p0, m::MINUS0));
        match kind {
            m::WORDS => word(a0 + p0) as u64 | (word(a1 + p1) as u64) << 32,
            m::SUM => {
                let (v, o, t) = wide(acc as i64 as i128 + (((p1 + p0) as i128) << 16));
                (over, top) = (o, t);
                v
            }
            _ => {
                let round = |p: i64| if i & m::ONLY != 0 && n == 1 && p == 0x7fff_ffff { 0 } else { 0x8000 };
                let (x1, x0) = if kind == m::HALVES { (hi(acc as u32) << 16, lo(acc as u32) << 16) } else { (a1, a0) };
                (word(x0 + p0 + round(p0)) >> 16 | word(x1 + p1 + round(p1)) & 0xffff_0000) as u64
            }
        }
    } else {
        let part = if sel & 1 == 0 { hi(b) } else { lo(b) };
        let same = if sel & 1 == 0 { half(hi(a), hi(b)) } else { half(lo(a), lo(b)) };
        let full = (a as i32 as i128 * b as i32 as i128) << n;
        let some = (a as i32 as i64 * part) << n;
        match kind {
            // truncated after the sum, not the product: the manual's formula for MSUB.Q differs from
            // this by one
            m::FULL => word(a0 + if i & m::MINUS0 != 0 { (-full >> 32) as i64 } else { (full >> 32) as i64 }) as u64,
            m::PART => word(a0 + (sign(some, m::MINUS0) >> 16)) as u64,
            m::HALF => word(a0 + sign(same, m::MINUS0)) as u64,
            m::HALF_ROUND => {
                let round = if i & m::ONLY != 0 && n == 1 && same == 0x7fff_ffff { 0 } else { 0x8000 };
                word(a0 + sign(same, m::MINUS0) + round) as u64 & 0xffff_0000
            }
            _ => {
                let p = match kind {
                    m::FULL_WIDE => full,
                    m::PART_WIDE => some as i128,
                    _ => (same as i128) << 16,
                };
                let (v, o, t) = wide(acc as i64 as i128 + if i & m::MINUS0 != 0 { -p } else { p });
                (over, top) = (o, t);
                v
            }
        }
    };
    c.regs.v[o.d as usize] = V([v, over as u64 | (top as u64) << 31, 0, 0]);
    false
}

const fn list(v: [u8; 14], kind: [u8; 14]) -> [u8; 14] {
    let mut r = v;
    let mut i = 0;
    while i < 14 {
        r[i] = if kind[i] == 1 { a(v[i]) } else { v[i] };
        i += 1
    }
    r
}

const UPPER: [u8; 14] =
    list([10, 11, 8, 9, 10, 11, 12, 13, 14, 15, 12, 13, 14, 15], [1, 1, 0, 0, 0, 0, 1, 1, 1, 1, 0, 0, 0, 0]);
const LOWER: [u8; 14] = list([2, 3, 0, 1, 2, 3, 4, 5, 6, 7, 4, 5, 6, 7], [1, 1, 0, 0, 0, 0, 1, 1, 1, 1, 0, 0, 0, 0]);
const LINK: u32 = 0xf_ffff;

fn area(link: u32) -> u64 {
    ((link & 0xf_0000) << 12 | (link & 0xffff) << 6) as u64
}

fn words(c: &Cpu, upper: bool) -> [u8; 64] {
    let mut b = [0; 64];
    let second = if upper { psw(&c.regs) } else { c.regs.r[a(11) as usize] as u32 };
    b[..4].copy_from_slice(&(c.regs.sys[PCXI] as u32).to_le_bytes());
    b[4..8].copy_from_slice(&second.to_le_bytes());
    for (i, r) in if upper { UPPER } else { LOWER }.into_iter().enumerate() {
        b[8 + 4 * i..12 + 4 * i].copy_from_slice(&(c.regs.r[r as usize] as u32).to_le_bytes())
    }
    b
}

fn take(c: &mut Cpu, b: &[u8; 64], upper: bool) {
    for (r, w) in if upper { UPPER } else { LOWER }.into_iter().zip(b[8..].chunks(4)) {
        c.regs.r[r as usize] = u32::from_le_bytes([w[0], w[1], w[2], w[3]]) as u64
    }
}

fn word(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]])
}

pub fn context_regs(upper: bool) -> [u8; 14] {
    if upper {
        UPPER
    } else {
        LOWER
    }
}

pub fn moves(o: &Op, name: &str, first: impl Fn(bool) -> Option<u64>) -> Vec<uses::Move> {
    use uses::{mem, one, part, r, How};
    let upper = matches!(name, "call" | "ret") || name == "context" && o.imm & 1 == 1;
    let load = matches!(name, "ret" | "restore_lower") || name == "context" && o.imm & 2 != 0;
    let mut l = vec![];
    if name == "ret" {
        l.push(one(r(a(11)), r(o.d), How::Same))
    }
    let link = (!upper && (name != "context" || !load)).then_some((4, a(11)));
    let regs = context_regs(upper).into_iter().enumerate().map(|(i, x)| (8 + 4 * i as u64, x));
    if let Some(at) = first(!load) {
        l.extend(link.into_iter().chain(regs).map(|(i, x)| {
            let (m, x) = (mem(at + i, 4), part(r(x), 0, 4));
            if load {
                one(m, x, How::Same)
            } else {
                one(x, m, How::Same)
            }
        }));
        if upper && (!load || name == "ret") {
            l.extend(super::FLAGS.into_iter().enumerate().map(|(i, x)| {
                let (m, x) = (mem(at + 7, 1), r(x));
                if load {
                    one(m, x, How::Mixed)
                } else {
                    uses::Move { also: i > 0, ..one(x, m, How::Mixed) }
                }
            }))
        }
    }
    l
}

fn save(c: &mut Cpu, upper: bool) -> bool {
    let fcx = c.regs.sys[FCX] as u32;
    if fcx & LINK == 0 {
        return trap(c, 3, 4);
    }
    if (fcx ^ c.regs.sys[LCX] as u32) & LINK == 0 {
        return trap(c, 3, 1);
    }
    let (at, mut next) = (area(fcx), [0; 4]);
    let b = words(c, upper);
    if let Err(e) = c.read(at, &mut next).and_then(|_| c.write(at, &b)) {
        return bad(c, e);
    }
    let (p, icr) = (bits(c.profile.feat), c.regs.sys[ICR] as u32);
    let old = (icr & 0xff) << p.pcpn | (icr >> p.ie & 1) << p.pie | (upper as u32) << p.ul;
    c.regs.sys[PCXI] = (old | fcx & LINK) as u64;
    c.regs.sys[FCX] = (fcx & !LINK | u32::from_le_bytes(next) & LINK) as u64;
    false
}

fn restore(c: &mut Cpu, upper: bool) -> Result<u32, ()> {
    let pcxi = c.regs.sys[PCXI] as u32;
    let p = bits(c.profile.feat);
    if pcxi & LINK == 0 {
        trap(c, 3, 5);
        return Err(());
    }
    if (pcxi >> p.ul & 1 == 1) != upper {
        trap(c, 3, 6);
        return Err(());
    }
    let (at, mut b) = (area(pcxi), [0; 64]);
    let fcx = c.regs.sys[FCX] as u32;
    if let Err(e) = c.read(at, &mut b).and_then(|_| c.write(at, &fcx.to_le_bytes())) {
        bad(c, e);
        return Err(());
    }
    take(c, &b, upper);
    c.regs.sys[FCX] = (fcx & !LINK | pcxi & LINK) as u64;
    c.regs.sys[PCXI] = word(&b, 0) as u64;
    Ok(word(&b, 1))
}

fn depth(psw: u32) -> Option<u32> {
    let n = (psw << 25).leading_ones();
    (n < 7).then(|| (1 << (6 - n.min(6))) - 1)
}

fn interrupts(c: &mut Cpu, pcxi: u32) {
    let p = bits(c.profile.feat);
    let icr = c.regs.sys[ICR] as u32 & !(0xff | 1 << p.ie);
    c.regs.sys[ICR] = (icr | pcxi >> p.pcpn & 0xff | (pcxi >> p.pie & 1) << p.ie) as u64
}

pub unsafe fn call(c: &mut Cpu, o: &Op) -> bool {
    into(c, o.imm as u64)
}

pub fn enter(c: &mut Cpu, back: u64) -> bool {
    let stuck = into(c, back);
    c.fault = c.fault.take().filter(|_| !stuck);
    !stuck
}

fn into(c: &mut Cpu, back: u64) -> bool {
    let old = c.regs.sys[PSW] as u32;
    let mut new = old | CDE;
    if old & CDE != 0 && c.regs.sys[FCX] as u32 & LINK != 0 {
        if let Some(m) = depth(old) {
            if (old + 1) & m == 0 {
                return trap(c, 3, 2);
            }
            new += 1
        }
    }
    if save(c, true) {
        return true;
    }
    c.regs.sys[PSW] = new as u64;
    c.regs.r[a(11) as usize] = back;
    false
}

pub unsafe fn ret(c: &mut Cpu, o: &Op) -> bool {
    let Some(to) = out_of(c, o.imm != 0) else { return true };
    c.regs.r[o.d as usize] = to;
    false
}

pub fn leave(c: &mut Cpu) -> Option<u64> {
    let to = out_of(c, false);
    c.fault = c.fault.take().filter(|_| to.is_some());
    to
}

fn out_of(c: &mut Cpu, rfe: bool) -> Option<u64> {
    let now = c.regs.sys[PSW] as u32;
    let zero = depth(now).is_some_and(|m| now & m == 0);
    if !rfe && now & CDE != 0 && zero {
        trap(c, 3, 3);
        return None;
    }
    let pcxi = c.regs.sys[PCXI] as u32;
    let to = c.regs.r[a(11) as usize] & !1;
    if rfe
        && now & CDE != 0
        && depth(now).is_some()
        && !zero
        && pcxi & LINK != 0
        && pcxi >> bits(c.profile.feat).ul & 1 == 1
    {
        trap(c, 3, 7);
        return None;
    }
    let psw = restore(c, true).ok()?;
    if rfe {
        interrupts(c, pcxi)
    }
    set_psw(&mut c.regs, if rfe { psw } else { psw & !(3 << 24) | now & 3 << 24 });
    Some(to)
}

pub unsafe fn save_lower(c: &mut Cpu, o: &Op) -> bool {
    if save(c, false) {
        return true;
    }
    if o.imm >= 0 {
        let p = bits(c.profile.feat);
        c.regs.sys[ICR] = c.regs.sys[ICR] & !0xff | (o.imm as u64 & 0xff) | 1 << p.ie
    }
    false
}

pub unsafe fn restore_lower(c: &mut Cpu, _: &Op) -> bool {
    let Ok(v) = restore(c, false) else { return true };
    c.regs.r[a(11) as usize] = v as u64;
    false
}

pub unsafe fn context(c: &mut Cpu, o: &Op) -> bool {
    let (at, upper) = (reg!(c, o.a), o.imm & 1 != 0);
    if at & 63 != 0 {
        let f = c.not_aligned(at, 64, if o.imm & 2 == 0 { Access::Write } else { Access::Read });
        return bad(c, f);
    }
    if o.imm & 2 == 0 {
        let b = words(c, upper);
        return match c.write(at, &b) {
            Ok(()) => false,
            Err(e) => bad(c, e),
        };
    }
    let mut b = [0; 64];
    if let Err(e) = c.read(at, &mut b) {
        return bad(c, e);
    }
    take(c, &b, upper);
    false
}

pub unsafe fn core_get(c: &mut Cpu, o: &Op) -> bool {
    reg!(c, o.d) = match o.imm as usize {
        PSW => psw(&c.regs) as u64,
        i => c.regs.sys[i],
    };
    false
}

pub unsafe fn core_set(c: &mut Cpu, o: &Op) -> bool {
    let v = reg!(c, o.a);
    match o.imm as usize {
        PSW => set_psw(&mut c.regs, v as u32),
        i => c.regs.sys[i] = v,
    }
    false
}

/// d = the previous state. imm: 0 disables, 1 enables, 2 takes bit 0 of a.
pub unsafe fn enable(c: &mut Cpu, o: &Op) -> bool {
    let b = bits(c.profile.feat).ie;
    let new = if o.imm == 2 { reg!(c, o.a) & 1 } else { o.imm as u64 };
    let old = c.regs.sys[ICR];
    if o.d != crate::cpu::reg::ZERO {
        reg!(c, o.d) = old >> b & 1
    }
    c.regs.sys[ICR] = old & !(1 << b) | new << b;
    false
}
