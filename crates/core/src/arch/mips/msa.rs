//! MIPS SIMD Architecture with 128-bit vectors. Element 0 is the lowest one in both byte orders, and
//! `df` 0 to 3 are elements of 1, 2, 4 and 8 bytes.

use super::*;
use crate::cpu::V;
use crate::soft::{ex, Bad, Best, Class, Env, Fmt, Own, Round, D, H, S};
use crate::vec::VOp;
use cp0::MSACSR;

const D_AB: u8 = arg::of(arg::VV, arg::V, arg::V, arg::NO);
const D_A: u8 = arg::of(arg::VV, arg::V, arg::NO, arg::NO);

type E = [u64; 16];
unsafe fn elements(c: &Cpu, r: u8, df: u32) -> E {
    let b = c.regs.v[r as usize].0;
    let n = 8 << df;
    let m = low(n);
    let mut e = [0; 16];
    for i in 0..16 >> df {
        let at = i as u32 * n;
        e[i] = b[at as usize / 64] >> (at % 64) & m
    }
    e
}

unsafe fn put(c: &mut Cpu, r: u8, df: u32, e: E) {
    let n = 8 << df;
    let m = low(n);
    let mut b = [0; 2];
    for (i, e) in e.iter().enumerate().take(16 >> df) {
        let at = i as u32 * n;
        b[at as usize / 64] |= (e & m) << (at % 64)
    }
    let d: &mut V = &mut c.regs.v[r as usize];
    (d.0[0], d.0[1]) = (b[0], b[1])
}

fn low(n: u32) -> u64 {
    if n >= 64 {
        !0
    } else {
        (1 << n) - 1
    }
}

fn sg(v: u64, n: u32) -> i64 {
    ((v << (64 - n)) as i64) >> (64 - n)
}

fn clamp_s(v: i128, n: u32) -> u64 {
    let most = (1i128 << (n - 1)) - 1;
    v.clamp(-most - 1, most) as u64
}

fn clamp_u(v: i128, n: u32) -> u64 {
    v.clamp(0, low(n) as i128) as u64
}

/// Three-operand integer instructions. imm: group times 8 (0 is the group of SLL) plus the opcode
/// within it, `df` from bit 8 on.
pub unsafe fn m_three(c: &mut Cpu, o: &Op) -> bool {
    let df = o.imm as u32 >> 8;
    let (a, b, d) = (elements(c, o.a, df), elements(c, o.b, df), elements(c, o.d, df));
    let r = three(o.imm as u32 & 255, df, a, b, d);
    put(c, o.d, df, r);
    false
}

pub unsafe fn m_imm(c: &mut Cpu, o: &Op) -> bool {
    let df = o.imm as u32 >> 8 & 3;
    let (a, d) = (elements(c, o.a, df), elements(c, o.d, df));
    let r = three(o.imm as u32 & 255, df, a, [(o.imm >> 16) as u64 & low(8 << df); 16], d);
    put(c, o.d, df, r);
    false
}

fn three(k: u32, df: u32, a: E, b: E, d: E) -> E {
    let n = 8u32 << df;
    let count = 16 >> df;
    let each = |f: &dyn Fn(u64, u64, u64) -> u64| {
        let mut r = [0; 16];
        for i in 0..count {
            r[i] = f(a[i], b[i], d[i])
        }
        r
    };
    let signed = |f: &dyn Fn(i128, i128) -> u64| each(&|x, y, _| f(sg(x, n) as i128, sg(y, n) as i128));
    let plain = |f: &dyn Fn(i128, i128) -> u64| each(&|x, y, _| f(x as i128, y as i128));
    let h = n / 2;
    let part = |v: u64, up: bool, sign: bool| {
        let v = if up { v >> h } else { v & low(h) };
        if sign {
            sg(v, h) as i128
        } else {
            v as i128
        }
    };
    let dot = |sign: bool, x: u64, y: u64| {
        (part(x, true, sign) * part(y, true, sign)).wrapping_add(part(x, false, sign) * part(y, false, sign)) as u64
    };
    let s = |y: u64| y as u32 & (n - 1);
    let round = |x: i128, s: u32| if s == 0 { x } else { (x >> (s - 1)) + 1 >> 1 };
    let ones = |v: bool| if v { !0 } else { 0 };
    let least = -(1i128 << (n - 1));
    match k {
        0 => each(&|x, y, _| x << s(y)),
        1 => each(&|x, y, _| (sg(x, n) >> s(y)) as u64),
        2 => each(&|x, y, _| x >> s(y)),
        3 => each(&|x, y, _| x & !(1 << s(y))),
        4 => each(&|x, y, _| x | 1 << s(y)),
        5 => each(&|x, y, _| x ^ 1 << s(y)),
        6 => each(&|x, y, z| {
            let m = low(n) << (n - 1 - s(y)) & low(n);
            x & m | z & !m
        }),
        7 => each(&|x, y, z| {
            let m = low(s(y) + 1);
            x & m | z & !m
        }),
        8 => each(&|x, y, _| x.wrapping_add(y)),
        9 => each(&|x, y, _| x.wrapping_sub(y)),
        10 => signed(&|x, y| x.max(y) as u64),
        11 => plain(&|x, y| x.max(y) as u64),
        12 => signed(&|x, y| x.min(y) as u64),
        13 => plain(&|x, y| x.min(y) as u64),
        14 => signed(&|x, y| if x.abs() > y.abs() { x } else { y } as u64),
        15 => signed(&|x, y| if x.abs() < y.abs() { x } else { y } as u64),
        16 => each(&|x, y, _| ones(x == y)),
        18 => signed(&|x, y| ones(x < y)),
        19 => plain(&|x, y| ones(x < y)),
        20 => signed(&|x, y| ones(x <= y)),
        21 => plain(&|x, y| ones(x <= y)),
        24 => signed(&|x, y| (x.abs() + y.abs()) as u64),
        25 => signed(&|x, y| clamp_s(clamp_s(x.abs(), n) as i128 + clamp_s(y.abs(), n) as i128, n)),
        26 => signed(&|x, y| clamp_s(x + y, n)),
        27 => plain(&|x, y| clamp_u(x + y, n)),
        28 => signed(&|x, y| (x + y >> 1) as u64),
        29 => plain(&|x, y| (x + y >> 1) as u64),
        30 => signed(&|x, y| (x + y + 1 >> 1) as u64),
        31 => plain(&|x, y| (x + y + 1 >> 1) as u64),
        32 => signed(&|x, y| clamp_s(x - y, n)),
        33 => plain(&|x, y| clamp_u(x - y, n)),
        34 => each(&|x, y, _| clamp_u(x as i128 - sg(y, n) as i128, n)),
        35 => plain(&|x, y| clamp_s(x - y, n)),
        36 => signed(&|x, y| (x - y).abs() as u64),
        37 => plain(&|x, y| (x - y).abs() as u64),
        40 => each(&|x, y, _| x.wrapping_mul(y)),
        41 => each(&|x, y, z| z.wrapping_add(x.wrapping_mul(y))),
        42 => each(&|x, y, z| z.wrapping_sub(x.wrapping_mul(y))),
        44 => signed(&|x, y| {
            if y == 0 {
                if x >= 0 {
                    !0
                } else {
                    1
                }
            } else {
                (x / y) as u64
            }
        }),
        45 => plain(&|x, y| if y == 0 { !0 } else { (x / y) as u64 }),
        46 => signed(&|x, y| if y == 0 { x } else { x % y } as u64),
        47 => plain(&|x, y| if y == 0 { x } else { x % y } as u64),
        48 | 49 => each(&|x, y, _| dot(k == 48, x, y)),
        50 | 51 => each(&|x, y, z| z.wrapping_add(dot(k == 50, x, y))),
        52 | 53 => each(&|x, y, z| z.wrapping_sub(dot(k == 52, x, y))),
        58..=63 => {
            let mut r = [0; 16];
            let half = count / 2;
            for i in 0..half {
                match k {
                    58 | 59 => (r[i], r[i + half]) = (b[2 * i + (k as usize & 1)], a[2 * i + (k as usize & 1)]),
                    _ => {
                        let j = match k {
                            60 => i + half,
                            61 => i,
                            62 => 2 * i,
                            _ => 2 * i + 1,
                        };
                        (r[2 * i], r[2 * i + 1]) = (b[j], a[j])
                    }
                }
            }
            r
        }
        64 => {
            let mut r = [0; 16];
            for i in 0..count {
                let j = d[i] as usize & (2 * count - 1);
                r[i] = if d[i] & 0xc0 != 0 {
                    0
                } else if j < count {
                    b[j]
                } else {
                    a[j - count]
                }
            }
            r
        }
        65 => each(&|x, y, _| round(sg(x, n) as i128, s(y)) as u64),
        66 => each(&|x, y, _| round(x as i128, s(y)) as u64),
        68 | 69 => each(&|x, y, _| (part(x, true, k == 68) + part(y, false, k == 68)) as u64),
        70 | 71 => each(&|x, y, _| (part(x, true, k == 70) - part(y, false, k == 70)) as u64),
        72 => each(&|x, y, _| clamp_s(sg(x, n) as i128, s(y) + 1)),
        73 => each(&|x, y, _| clamp_u(x as i128, s(y) + 1)),
        80..=85 => each(&|x, y, z| {
            let (x, y, z) = (sg(x, n) as i128, sg(y, n) as i128, sg(z, n) as i128);
            let more = if k >= 83 { 1i128 << (n - 2) } else { 0 };
            let p = x * y;
            match k {
                80 | 83 if x == least && y == least => (-least - 1) as u64,
                80 | 83 => (p + more >> (n - 1)) as u64,
                _ => {
                    let z = z << (n - 1);
                    clamp_s((if k % 3 == 0 { z + p } else { z - p }) + more >> (n - 1), n)
                }
            }
        }),
        _ => {
            let mut r = [0; 16];
            for i in 0..count {
                r[i] = a[i & !3 | (b[0] >> (2 * (i & 3)) & 3) as usize]
            }
            r
        }
    }
}

const MADDR_Q: u32 = 84;
const MSUBR_Q: u32 = 85;
const SHF: u32 = 96;

pub unsafe fn m_two(c: &mut Cpu, o: &Op) -> bool {
    let df = o.imm as u32 >> 8;
    let n = 8 << df;
    let r = elements(c, o.a, df).map(|x| {
        (match o.imm & 3 {
            1 => x.count_ones(),
            2 => (sg(x, n) as u64).leading_ones().saturating_sub(64 - n),
            _ => x.leading_zeros() + n - 64,
        }) as u64
    });
    put(c, o.d, df, r);
    false
}

pub unsafe fn m_vec(c: &mut Cpu, o: &Op) -> bool {
    let (a, b, d) = (c.regs.v[o.a as usize].0, c.regs.v[o.b as usize].0, c.regs.v[o.d as usize].0);
    let r = [0, 1].map(|i| {
        let (x, y, z) = (a[i], b[i], d[i]);
        match o.imm {
            2 => !(x | y),
            4 => x & y | z & !y,
            5 => x & !y | z & y,
            _ => x & !z | y & z,
        }
    });
    let d = &mut c.regs.v[o.d as usize].0;
    (d[0], d[1]) = (r[0], r[1]);
    false
}

pub unsafe fn m_elm(c: &mut Cpu, o: &Op) -> bool {
    let df = o.imm as u32 & 3;
    let i = if o.imm & 4 != 0 { reg!(c, o.b) } else { o.imm as u64 >> 8 } as usize & (16 >> df) - 1;
    let v = elements(c, o.a, df)[i];
    put(c, o.d, df, [v; 16]);
    false
}

pub unsafe fn m_fill(c: &mut Cpu, o: &Op) -> bool {
    let v = reg!(c, o.a);
    put(c, o.d, o.imm as u32 & 3, [v; 16]);
    false
}

pub unsafe fn m_slide(c: &mut Cpu, o: &Op) -> bool {
    let row = 16usize >> (o.imm & 3);
    let n = if o.imm & 4 != 0 { reg!(c, o.b) } else { o.imm as u64 >> 8 } as usize & (row - 1);
    let (a, d) = (elements(c, o.a, 0), elements(c, o.d, 0));
    let mut r = [0; 16];
    for i in 0..16 {
        let (at, j) = (i & !(row - 1), (i & (row - 1)) + n);
        r[i] = if j < row { a[at + j] } else { d[at + j - row] }
    }
    put(c, o.d, 0, r);
    false
}

pub unsafe fn m_swap(c: &mut Cpu, o: &Op) -> bool {
    let n = 8 << o.imm;
    let r = elements(c, o.a, o.imm as u32).map(|x| x.swap_bytes() >> (64 - n));
    put(c, o.d, o.imm as u32, r);
    false
}

pub unsafe fn m_test(c: &mut Cpu, o: &Op) -> bool {
    let v = c.regs.v[o.a as usize].0;
    reg!(c, o.d) =
        (if o.imm == 4 { v[0] | v[1] == 0 } else { elements(c, o.a, o.imm as u32)[..16 >> o.imm].contains(&0) }) as u64;
    false
}

pub unsafe fn m_control(c: &mut Cpu, o: &Op) -> bool {
    const PLAIN: u64 = 0x0107_ffff;
    if o.imm & 1 == 0 {
        reg!(c, o.d) = [0x300, 0, c.regs.sys[MSACSR], 0, 0][o.imm as usize & 7];
        return false;
    }
    let v = reg!(c, o.a) & PLAIN;
    c.regs.sys[MSACSR] = v;
    if v >> 12 & (v >> 7 | 32) & 63 != 0 {
        c.fault = Some(MSA_TRAP);
        return true;
    }
    false
}

const F: [Fmt; 4] = [H, H, S, D];

/// Applies `f` to every element and accumulates the exceptions. With `calculated` and the underflow
/// trap enabled, exact subnormal results trap too.
unsafe fn each(c: &mut Cpu, d: u8, df: u32, calculated: bool, mut f: impl FnMut(&mut Env, usize) -> u64) -> bool {
    let ctl = c.regs.sys[MSACSR];
    let flush = ctl >> 24 & 1 == 1;
    let env = Env { round: fpu::rounding(ctl), own: Own::Top, flush_in: flush, flush_out: flush, ..Env::default() };
    let on = ctl >> 7 & 31 | 32;
    let quiet = ctl >> 18 & 1 == 1;
    let (mut r, mut all) = ([0; 16], 0);
    for (i, r) in r.iter_mut().enumerate().take(16 >> df) {
        let mut e = env;
        *r = f(&mut e, i);
        if on & 2 != 0 && fpu::tiny(F[df as usize], *r) && calculated {
            e.ex |= ex::UNDERFLOW
        }
        let mut v = fpu::causes(e.ex);
        if e.ex & ex::IN_FLUSHED != 0 {
            v |= 1
        }
        if e.ex & ex::OUT_FLUSHED != 0 {
            v |= 3
        }
        if v & on != 0 && quiet {
            // instead of the result, the element gets a signaling NaN that holds the cause bits
            *r = F[df as usize].inf() as u64 | v;
            continue;
        }
        all |= v
    }
    let ctl = ctl & !(63 << 12);
    if all & on != 0 && !quiet {
        c.regs.sys[MSACSR] = ctl | all << 12;
        c.fault = Some(MSA_TRAP);
        return true;
    }
    c.regs.sys[MSACSR] = ctl | all << 12 | (all & 31) << 2;
    put(c, d, df, r);
    false
}

pub unsafe fn m_fp3(c: &mut Cpu, o: &Op) -> bool {
    let (df, k) = (o.imm as u32 >> 8, o.imm as u32 & 255);
    let f = F[df as usize];
    let (a, b, d) = (elements(c, o.a, df), elements(c, o.b, df), elements(c, o.d, df));
    match k {
        8 | 10 => {
            let half = 8 >> df;
            let (a, b) = (elements(c, o.a, df + 1), elements(c, o.b, df + 1));
            let (from, bits) = (F[df as usize + 1], 8 << df);
            return each(c, o.d, df, k == 8, |e, i| {
                let x = if i < half { b[i] } else { a[i - half] } as u128;
                if k == 8 {
                    return e.convert(from, f, x) as u64;
                }
                match e.to_int(from, x, bits, true, bits as i32 - 1) {
                    Ok(v) => v as u64,
                    Err(b) => {
                        if b != Bad::Nan {
                            e.ex = ex::OVERFLOW | ex::INEXACT
                        }
                        match b {
                            Bad::Nan => 0,
                            Bad::TooSmall => 1 << (bits - 1),
                            Bad::TooBig => low(bits - 1),
                        }
                    }
                }
            });
        }
        _ => {}
    }
    each(c, o.d, df, k < 12, |e, i| {
        let (x, y, z) = (a[i] as u128, b[i] as u128, d[i] as u128);
        (match k {
            0 => e.add(f, x, y),
            1 => e.sub(f, x, y),
            2 => e.mul(f, x, y),
            3 => e.div(f, x, y),
            4 | 5 => e.fma(f, if k == 5 && !f.is_nan(x) { x ^ f.sign() } else { x }, y, z, [2, 0, 1]),
            7 => power(e, f, x, y),
            12 | 13 => e.best(f, x, y, false, k == 13, Best::Number),
            14 | 15 => e.best(f, x, y, true, k == 15, Best::Number),
            _ => {
                let r = fpu::test(e, f, x, y, k & 15) != (k & 32 != 0);
                e.ex &= !ex::IN_FLUSHED;
                if r {
                    low(f.bits()) as u128
                } else {
                    0
                }
            }
        }) as u64
    })
}

fn power(e: &mut Env, f: Fmt, x: u128, n: u128) -> u128 {
    let mut v = e.open(f, x);
    if v.c == Class::Nan {
        return e.nan_of(f, &[v]);
    }
    v.e = v.e.saturating_add(sg(n as u64, f.bits()).clamp(-0x10000, 0x10000) as i32);
    e.pack(f, v)
}

pub unsafe fn m_fp2(c: &mut Cpu, o: &Op) -> bool {
    let (df, k) = (o.imm as u32 >> 8, o.imm as u32 & 255);
    let f = F[df as usize];
    let bits = 8 << df;
    let a = elements(c, o.a, df);
    if k == 0 {
        let r = a.map(|x| fpu::class(f, x as u128) as u64);
        put(c, o.d, df, r);
        return false;
    }
    if (8..12).contains(&k) {
        let half = 16 >> df;
        let a = elements(c, o.a, df - 1);
        let (from, h) = (F[df as usize - 1], bits / 2);
        if k >= 10 {
            let mut e = Env::default();
            let r = std::array::from_fn(|i| {
                e.from_int(f, sg(a[(i + if k == 10 { half } else { 0 }) & 15], h) as i128, h as i32 - 1) as u64
            });
            put(c, o.d, df, r);
            return false;
        }
        return each(c, o.d, df, false, |e, i| {
            let x = a[i + if k & 1 == 0 { half } else { 0 }];
            e.convert(from, f, x as u128) as u64
        });
    }
    each(c, o.d, df, false, |e, i| {
        let x = a[i] as u128;
        let one = f.inf() >> 1 & f.inf();
        (match k {
            1 | 2 | 12 | 13 => {
                if k < 12 {
                    e.round = Round::Zero
                }
                let sign = k & 1 == if k < 12 { 1 } else { 0 };
                let r = e.to_int(f, x, bits, sign, 0);
                match r {
                    Ok(v) => v as u128,
                    Err(Bad::Nan) => 0,
                    Err(Bad::TooSmall) => {
                        if sign {
                            1 << (bits - 1)
                        } else {
                            0
                        }
                    }
                    Err(Bad::TooBig) => low(bits - sign as u32) as u128,
                }
            }
            3 => e.sqrt(f, x),
            // the manual allows an approximation, so every result counts as inexact
            4 | 5 => {
                let r = if k == 4 { e.sqrt(f, x) } else { x };
                let r = e.div(f, one, r);
                if e.ex & (ex::INVALID | ex::DIVZERO) == 0 && !f.is_nan(x) && !f.is_inf(x) {
                    e.ex = ex::INEXACT
                }
                r
            }
            6 => e.round_int(f, x),
            7 => {
                let n = e.open(f, x);
                match n.c {
                    Class::Nan => e.nan_of(f, &[n]),
                    Class::Zero => {
                        e.ex |= ex::DIVZERO;
                        f.sign() | f.inf()
                    }
                    _ if n.neg => {
                        e.ex |= ex::INVALID;
                        e.default_nan(f)
                    }
                    Class::Inf => f.inf(),
                    _ => e.from_int(f, n.e as i128, 0),
                }
            }
            14 => e.from_int(f, sg(a[i], bits) as i128, 0),
            _ => e.from_int(f, a[i] as i128, 0),
        }) as u64
    })
}

fn on(l: &mut Lifter) -> bool {
    if l.mode & own::FR == 0 {
        l.raise(why::INVALID);
        return false;
    }
    if l.mode & own::MSA == 0 {
        l.raise(why::NO_MSA);
        return false;
    }
    true
}

fn v(l: &mut Lifter, k: VOp, d: u8, a: u8, b: u8, imm: i64) {
    let o = l.op(K::V, 16, d, a, b);
    (o.v, o.imm) = (k as u16, imm)
}

pub fn branch(l: &mut Lifter, p: &Place, s: u32, t: u32, to: u64) -> Done {
    if !on(l) {
        return Done::Break;
    }
    let whole = s < 16;
    l.call(F_TEST, crate::arch::RV, COND, vr(t as u8), ZERO, if whole { 4 } else { s as i64 & 3 });
    if s & 4 != 0 {
        l.opi(K::Xor, 8, COND, COND, 1);
    }
    jump(l, p, Some(COND), to, How::Slot, Flow::Jump, false)
}

const F_TEST: u16 = super::F::m_test.number();

/// Element size and immediate share one field: the number of leading ones gives the size, with none
/// for doublewords.
fn width(m: u32) -> Option<(u32, u32)> {
    Some(match m {
        0..=0x3f => (3, m),
        0x40..=0x5f => (2, m & 31),
        0x60..=0x6f => (1, m & 15),
        0x70..=0x77 => (0, m & 7),
        _ => return None,
    })
}

fn element(m: u32) -> Option<(u32, u32)> {
    Some(match m {
        0..=0x1f => (0, m & 15),
        0x20..=0x2f => (1, m & 7),
        0x30..=0x37 => (2, m & 3),
        0x38..=0x3b => (3, m & 1),
        _ => return None,
    })
}

pub fn msa(l: &mut Lifter, _: &Place, w: u32) -> Done {
    if !on(l) {
        return Done::Break;
    }
    let (t, s, d, f) = (w >> 16 & 31, w >> 11 & 31, w >> 6 & 31, w & 63);
    let (vd, va, vb) = (vr(d as u8), vr(s as u8), vr(t as u8));
    let df = w >> 21 & 3;
    let op = w >> 23 & 7;
    let wide = l.word() == 8;
    use super::F as Fn;
    let imm = |l: &mut Lifter, k: u32, df: u32, v: i64| {
        _ = l.call(Fn::m_imm.number(), D_A, vd, va, ZERO, k as i64 | (df as i64) << 8 | v << 16)
    };
    let three = |l: &mut Lifter, k: u32, df: u32| {
        _ = l.call(Fn::m_three.number(), D_AB, vd, va, vb, k as i64 | (df as i64) << 8)
    };
    match f {
        0..=2 => {
            let (k, i) = (w >> 24 & 3, w >> 16 & 255);
            if f == 2 {
                if k == 3 {
                    return invalid(l);
                }
                imm(l, SHF, k, i as i64);
                return Done::Next;
            }
            if f == 1 && k == 3 {
                return invalid(l);
            }
            l.movi(T0, i as u64 * 0x0101_0101_0101_0101);
            l.call(Fn::m_fill.number(), crate::arch::VR, V_TEMP, T0, ZERO, 3);
            match (f, k) {
                (0, 0) => v(l, VOp::And, vd, va, V_TEMP, 0),
                (0, 1) => v(l, VOp::Or, vd, va, V_TEMP, 0),
                (0, 3) => v(l, VOp::Xor, vd, va, V_TEMP, 0),
                _ => {
                    let k = if f == 0 { 2 } else { 4 + k };
                    l.call(Fn::m_vec.number(), D_AB, vd, va, V_TEMP, k as i64);
                }
            }
        }
        6 | 7 => {
            let (u5, s5) = (t as i64, sx(t, 5));
            match (f, op) {
                (7, 6) => {
                    let i = sx(w >> 11, 10);
                    l.movi(T0, i as u64);
                    l.call(Fn::m_fill.number(), crate::arch::VR, vd, T0, ZERO, df as i64);
                }
                (6, 0 | 1) => imm(l, 8 + op, df, u5),
                (6, 2..=5) => imm(l, 8 + op, df, if op & 1 == 0 { s5 } else { u5 }),
                (7, 0 | 2 | 4) => imm(l, 16 + op, df, s5),
                (7, 3 | 5) => imm(l, 16 + op, df, u5),
                _ => return invalid(l),
            }
        }
        9 | 0xa => {
            let Some((df, m)) = width(w >> 16 & 127) else { return invalid(l) };
            let k = match (f, op) {
                (9, 0..=7) => op,
                (_, 0) => 72,
                (_, 1) => 73,
                (_, 2) => 65,
                (_, 3) => 66,
                _ => return invalid(l),
            };
            let host = match (k, df) {
                (0, 1) => Some(VOp::Sllwi),
                (0, 2) => Some(VOp::Slldi),
                (0, 3) => Some(VOp::Sllqi),
                (1, 1) => Some(VOp::Srawi),
                (1, 2) => Some(VOp::Sradi),
                (2, 1) => Some(VOp::Srlwi),
                (2, 2) => Some(VOp::Srldi),
                (2, 3) => Some(VOp::Srlqi),
                _ => None,
            };
            match host {
                Some(h) => v(l, h, vd, va, ZERO, m as i64),
                None => imm(l, k, df, m as i64),
            }
        }
        0xd..=0x13 => {
            let k = (f - 0xd) * 8 + op;
            if matches!(k, 17 | 22 | 23 | 38 | 39 | 43 | 54 | 55) || k >= 48 && df == 0 {
                return invalid(l);
            }
            let df_ = df as usize;
            use VOp::*;
            let host = match k {
                8 => Some([Addb, Addw, Addd, Addq][df_]),
                9 => Some([Subb, Subw, Subd, Subq][df_]),
                10 if df < 3 => Some([Maxi8, Maxi16, Maxi32][df_]),
                11 if df < 3 => Some([Maxu8, Maxu16, Maxu32][df_]),
                12 if df < 3 => Some([Mini8, Mini16, Mini32][df_]),
                13 if df < 3 => Some([Minu8, Minu16, Minu32][df_]),
                16 => Some([Eqb, Eqw, Eqd, Eqq][df_]),
                26 if df < 2 => Some([Addsb, Addsw][df_]),
                27 if df < 2 => Some([Addusb, Addusw][df_]),
                32 if df < 2 => Some([Subsb, Subsw][df_]),
                33 if df < 2 => Some([Subusb, Subusw][df_]),
                31 if df < 2 => Some([Avgb, Avgw][df_]),
                40 if df == 1 || df == 2 => Some([Mullw, Mulld][df_ - 1]),
                _ => None,
            };
            if k == 18 {
                v(l, [Gtb, Gtw, Gtd, Gtq][df_], vd, vb, va, 0)
            } else if let Some(h) = host {
                v(l, h, vd, va, vb, 0)
            } else {
                three(l, k, df)
            }
        }
        0x14 => {
            use VOp::*;
            let r = rd(t);
            match op {
                0 => {
                    _ = l.call(
                        Fn::m_slide.number(),
                        arg::of(arg::VV, arg::V, arg::R, arg::NO),
                        vd,
                        va,
                        r,
                        df as i64 | 4,
                    )
                }
                1 => _ = l.call(Fn::m_elm.number(), arg::of(arg::V, arg::V, arg::R, arg::NO), vd, va, r, df as i64 | 4),
                4 => v(l, [Unpckhbw, Unpckhwd, Unpckhdq, Unpckhqdq][df as usize], vd, vb, va, 0),
                5 => v(l, [Unpcklbw, Unpcklwd, Unpckldq, Unpcklqdq][df as usize], vd, vb, va, 0),
                _ => three(l, 56 + op, df),
            }
        }
        0x15 => {
            if op == 3 || op >= 4 && df == 0 {
                return invalid(l);
            }
            three(l, 64 + op, df)
        }
        0x19 => return elm(l, w, vd, va),
        0x1a => {
            let df = 2 + (w >> 21 & 1);
            compare(l, vd, va, vb, w >> 22 & 15, df, false)
        }
        0x1b => {
            let (k, one) = (w >> 22 & 15, w >> 21 & 1);
            if matches!(k, 6 | 9 | 11) {
                return invalid(l);
            }
            let df = one + if k == 8 || k == 10 { 1 } else { 2 };
            l.call(Fn::m_fp3.number(), D_AB, vd, va, vb, k as i64 | (df as i64) << 8).im = true
        }
        0x1c => {
            let (k, one) = (w >> 22 & 15, w >> 21 & 1);
            match k {
                1..=3 => compare(l, vd, va, vb, k, 2 + one, true),
                9..=11 => compare(l, vd, va, vb, k, 2 + one, true),
                4..=6 => three(l, 76 + k, 1 + one),
                12 => three(l, 83, 1 + one),
                13 => three(l, MADDR_Q, 1 + one),
                14 => three(l, MSUBR_Q, 1 + one),
                _ => return invalid(l),
            }
        }
        0x1e => return vec(l, w, vd, va, vb),
        0x20..=0x27 => {
            let df = w & 3;
            let imm = sx(w >> 16, 10) << df;
            l.at(TA, rd(s), imm);
            if f < 0x24 {
                let o = l.op(K::VLoad, 16, vd, TA, ZERO);
                o.c = 16;
                if l.big() && df != 0 {
                    l.call(Fn::m_swap.number(), D_A, vd, vd, ZERO, df as i64);
                }
            } else {
                let mut r = vd;
                if l.big() && df != 0 {
                    l.call(Fn::m_swap.number(), D_A, V_TEMP, vd, ZERO, df as i64);
                    r = V_TEMP
                }
                let o = l.op(K::VStore, 16, r, TA, ZERO);
                o.c = 16
            }
        }
        _ => return invalid(l),
    }
    let _ = wide;
    Done::Next
}

const V_TEMP: u8 = 16;

fn compare(l: &mut Lifter, d: u8, a: u8, b: u8, k: u32, df: u32, not: bool) {
    let k = if not { k | 32 } else { k };
    l.call(super::F::m_fp3.number(), D_AB, d, a, b, (k | 16) as i64 | (df as i64) << 8).im = true
}

fn elm(l: &mut Lifter, w: u32, vd: u8, va: u8) -> Done {
    use super::F as Fn;
    let (op, m) = (w >> 22 & 15, w >> 16 & 63);
    let (s, d) = (w >> 11 & 31, w >> 6 & 31);
    let wide = l.word() == 8;
    if m == 0x3e {
        match op {
            0 => {
                if d == 1 {
                    l.call(Fn::m_control.number(), arg::of(arg::NO, arg::R, arg::NO, arg::NO), ZERO, rd(s), ZERO, 1)
                        .im = true
                }
            }
            1 => {
                l.call(
                    Fn::m_control.number(),
                    arg::of(arg::R, arg::NO, arg::NO, arg::NO),
                    T0,
                    ZERO,
                    ZERO,
                    if s == 0 {
                        0
                    } else if s == 1 {
                        2
                    } else {
                        4
                    },
                );
                w32(l, wr(d), T0)
            }
            2 => v(l, VOp::Mov, vd, va, ZERO, 0),
            _ => return invalid(l),
        }
        return Done::Next;
    }
    let Some((df, n)) = element(m) else { return invalid(l) };
    use VOp::*;
    let (out, into) = ([Pextrb, Pextrw, Pextrd, Pextrq][df as usize], [Pinsrb, Pinsrw, Pinsrd, Pinsrq][df as usize]);
    match op {
        0 => _ = l.call(Fn::m_slide.number(), D_A, vd, va, ZERO, df as i64 | (n as i64) << 8),
        1 => _ = l.call(Fn::m_elm.number(), VV, vd, va, ZERO, df as i64 | (n as i64) << 8),
        2 | 3 => {
            if !wide && (df == 3 || df == 2 && op == 3) {
                return invalid(l);
            }
            v(l, out, T0, va, ZERO, n as i64);
            if df == 3 {
                l.op(K::Mov, 8, wr(d), T0, ZERO);
            } else {
                l.extend(1 << df, op == 2, wr(d), T0)
            }
        }
        4 => {
            if df == 3 && !wide {
                return invalid(l);
            }
            v(l, into, vd, vd, rd(s), n as i64)
        }
        5 => {
            v(l, out, T0, va, ZERO, 0);
            v(l, into, vd, vd, T0, n as i64)
        }
        _ => return invalid(l),
    }
    Done::Next
}
use crate::arch::VV;

fn vec(l: &mut Lifter, w: u32, vd: u8, va: u8, vb: u8) -> Done {
    use super::F as Fn;
    let op = w >> 21 & 31;
    match op {
        0 => v(l, VOp::And, vd, va, vb, 0),
        1 => v(l, VOp::Or, vd, va, vb, 0),
        3 => v(l, VOp::Xor, vd, va, vb, 0),
        2 | 4 | 5 | 6 => _ = l.call(Fn::m_vec.number(), D_AB, vd, va, vb, op as i64),
        0x18 => {
            let df = w >> 16 & 3;
            match w >> 18 & 7 {
                0 => {
                    if df == 3 && l.word() == 4 {
                        return invalid(l);
                    }
                    l.call(Fn::m_fill.number(), crate::arch::VR, vd, rd(w >> 11 & 31), ZERO, df as i64);
                }
                k @ 1..=3 => _ = l.call(Fn::m_two.number(), VV, vd, va, ZERO, k as i64 | (df as i64) << 8),
                _ => return invalid(l),
            }
        }
        0x19 => {
            let (k, df) = (w >> 17 & 15, 2 + (w >> 16 & 1));
            l.call(Fn::m_fp2.number(), D_A, vd, va, ZERO, k as i64 | (df as i64) << 8).im = true
        }
        _ => return invalid(l),
    }
    Done::Next
}
