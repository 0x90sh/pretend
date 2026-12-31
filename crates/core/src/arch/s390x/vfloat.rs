//! Binary floating point in vector registers.

use super::*;
use crate::soft::{ex, Best, Env, Fmt, Round, D, Q, S};
use std::cmp::Ordering;

const ONE: u32 = 8;

struct How {
    op: u8,
    es: u32,
    s: u32,
    t: u32,
}

fn element(v: u128, f: Fmt, i: u32) -> u128 {
    let w = f.bits();
    v << (w * i) >> (128 - w)
}

fn put(r: &mut u128, f: Fmt, i: u32, v: u128) {
    *r |= v << (128 - f.bits() * (i + 1))
}

const fn fmt(es: u32) -> Fmt {
    match es {
        2 => S,
        3 => D,
        _ => Q,
    }
}

pub unsafe fn vf_calc(c: &mut Cpu, o: &Op) -> bool {
    let i = o.imm as u32;
    let h = How { op: i as u8, es: i >> 8 & 15, s: i >> 12 & 15, t: i >> 16 };
    let r = by_element(c, &h, wide(c, o.a), wide(c, o.b), wide(c, o.c));
    match r {
        Ok(v) => {
            put_wide(c, o.d, v);
            false
        }
        Err(f) => fail(c, f),
    }
}

fn note_all(c: &mut Cpu, all: &[u32]) -> Res {
    let masks = c.regs.fcr >> 27 & 31;
    for (i, e) in all.iter().enumerate() {
        let hit = (0..5).find(|k| e >> k & 1 == 1 && masks >> (4 - k) & 1 == 1);
        if let Some(k) = hit {
            let vxc = (i as u32) << 4 | (k + 1);
            c.regs.fcr = c.regs.fcr & !0xff00 | (vxc as u64) << 8;
            return Err(Fault::Trap(0x1b | vxc << 8));
        }
    }
    note(c, all.iter().fold(0, |v, e| v | e))
}

fn negated(f: Fmt, v: u128) -> u128 {
    if f.is_nan(v) {
        v
    } else {
        v ^ f.sign()
    }
}

fn by_element(c: &mut Cpu, h: &How, x: u128, y: u128, z: u128) -> Res<u128> {
    let f = fmt(h.es);
    let n = if h.s & ONE != 0 { 1 } else { 128 / f.bits() };
    let mut r = 0;
    let mut all = [0; 4];
    let mut hits = 0;
    let quiet = h.s & 4 != 0;
    let round = match h.op {
        0xc0..=0xc3 | 0xc5 | 0xc7 => rounding(c, h.t),
        _ => rounding(c, 0),
    };
    let ones = !0u128 >> (128 - f.bits());
    let n = match h.op {
        0xc4 => n.div_ceil(2),
        _ => n,
    };
    for i in 0..n {
        let mut e = env(c, round);
        let (a, b, d) = (element(x, f, i), element(y, f, i), element(z, f, i));
        let v = match h.op {
            0xe3 => e.add(f, a, b),
            0xe2 => e.sub(f, a, b),
            0xe7 => e.mul(f, a, b),
            0xe5 => e.div(f, a, b),
            0xce => e.sqrt(f, a),
            0xc7 => e.round_int(f, a),
            0x8e | 0x8f | 0x9e | 0x9f => {
                let d = if h.op & 1 == 0 { negated(f, d) } else { d };
                let v = super::float::fused(&mut e, f, a, b, d);
                if h.op >= 0x9e {
                    negated(f, v)
                } else {
                    v
                }
            }
            0xe8 | 0xea | 0xeb => {
                let o = e.compare(f, a, b, h.s & 4 != 0);
                let yes = match h.op {
                    0xe8 => o == Some(Ordering::Equal),
                    0xea => matches!(o, Some(Ordering::Equal | Ordering::Greater)),
                    _ => o == Some(Ordering::Greater),
                };
                hits += yes as u32;
                if yes {
                    ones
                } else {
                    0
                }
            }
            0x4a => {
                let yes = class_bit(f, a) & h.t as u64 != 0;
                hits += yes as u32;
                if yes {
                    ones
                } else {
                    0
                }
            }
            0xcc => match h.t {
                0 => a ^ f.sign(),
                1 => a | f.sign(),
                _ => a & !f.sign(),
            },
            0xee | 0xef => best(&mut e, f, a, b, h.op == 0xef, h.t),
            0xc3 | 0xc1 => {
                let v = a as u64;
                e.from_int(f, if h.op == 0xc1 { v as i128 } else { vcalc::signed(v, f.bits()) as i128 }, 0)
            }
            0xc2 | 0xc0 => to_whole(&mut e, f, a, f.bits(), h.op == 0xc2).0 as u128,
            0xc4 => {
                let to = fmt(h.es + 1);
                let v = e.convert(f, to, element(x, f, 2 * i));
                all[i as usize] = e.ex;
                put(&mut r, to, i, v);
                continue;
            }
            _ => {
                let to = fmt(h.es - 1);
                let v = e.convert(f, to, a);
                all[i as usize] = if quiet { e.ex & !ex::INEXACT } else { e.ex };
                put(&mut r, to, 2 * i, v);
                continue;
            }
        };
        let exact = quiet && matches!(h.op, 0xc0..=0xc3 | 0xc7);
        all[i as usize] = if exact { e.ex & !ex::INEXACT } else { e.ex };
        put(&mut r, f, i, v)
    }
    note_all(c, &all)?;
    if matches!(h.op, 0xe8 | 0xea | 0xeb | 0x4a) {
        c.regs.fsr = if hits == n {
            0
        } else if hits == 0 {
            3
        } else {
            1
        }
    }
    Ok(r)
}

/// Minimum or maximum. `how`: 0 IEEE 754, 1 Java, 2 the C macro, 3 C++, 4 `fmin` and `fmax`, plus 8
/// to compare magnitudes.
fn best(e: &mut Env, f: Fmt, a: u128, b: u128, max: bool, how: u32) -> u128 {
    let size = how & 8 != 0;
    match how & 7 {
        1 => e.best(f, a, b, max, size, Best::Nan),
        2 | 3 => {
            let cut = |v: u128| if size && !f.is_nan(v) { v & !f.sign() } else { v };
            let o = e.compare(f, cut(a), cut(b), true);
            let first = if max { Ordering::Greater } else { Ordering::Less };
            let second = how & 7 == 3;
            match o {
                Some(o) if o == first => a,
                Some(Ordering::Equal) | None => {
                    if second {
                        a
                    } else {
                        b
                    }
                }
                _ => b,
            }
        }
        _ => e.best(f, a, b, max, size, Best::Number),
    }
}

pub unsafe fn vf_compare(c: &mut Cpu, o: &Op) -> bool {
    let f = fmt(o.sz as u32);
    let mut e = env(c, Round::Even);
    let (a, b) = (element(wide(c, o.a), f, 0), element(wide(c, o.b), f, 0));
    let r = order_cc(e.compare(f, a, b, o.imm == 1));
    if let Err(f) = note_all(c, &[e.ex]) {
        return fail(c, f);
    }
    reg!(c, o.d) = r;
    false
}

pub(super) fn vector_float(l: &mut Lifter, i: I) -> Done {
    let op = i.b(40, 8);
    let (v1, v2, v3, v4) = (i.v(1), i.v(2), i.v(3), i.v(4));
    let (m32, m28, m24, m20) = (i.b(32, 4), i.b(28, 4), i.b(24, 4), i.b(20, 4));
    let fused = matches!(op, 0x8e | 0x8f | 0x9e | 0x9f);
    let es = if fused { m20 } else { m32 };
    let sizes = match op {
        0xc0..=0xc4 => 2..=3,
        0xc5 => 3..=4,
        _ => 2..=4,
    };
    let fits = match op {
        0xc0..=0xc3 | 0xc5 | 0xc7 => known_rounding(m24) && m28 & 3 == 0,
        0xe8 | 0xea | 0xeb => m28 & 3 == 0 && m24 & !1 == 0,
        0xcc => m24 < 3 && m28 & 7 == 0,
        0xee | 0xef => matches!(m24, 0..=4 | 8..=12) && m28 & 7 == 0,
        0xca | 0xcb => m28 == 0,
        _ => m28 & 7 == 0,
    };
    if !sizes.contains(&es) || !fits {
        return spec(l);
    }
    if matches!(op, 0xca | 0xcb) {
        let o = l.call(F::vf_compare.number(), super::super::RVV, T0, v1, v2, (op == 0xca) as i64);
        (o.sz, o.im) = (es as u8, true);
        l.cc_from(T0);
        return Done::Next;
    }
    let t = if op == 0x4a { i.b(16, 12) } else { m24 };
    let cc = op == 0x4a || matches!(op, 0xe8 | 0xea | 0xeb) && m24 & 1 == 1;
    let two = matches!(op, 0xe2 | 0xe3 | 0xe5 | 0xe7 | 0xe8 | 0xea | 0xeb | 0xee | 0xef) || fused;
    let (b, c) = (if two { v3 } else { v2 }, if fused { v4 } else { v2 });
    let o = l.call(F::vf_calc.number(), super::super::VVVV, v1, v2, b, (op | es << 8 | m28 << 12 | t << 16) as i64);
    (o.c, o.im) = (c, true);
    if cc {
        l.cc_waits()
    }
    Done::Next
}
