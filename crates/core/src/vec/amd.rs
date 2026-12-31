//! 3DNow! and SSE4a of older AMD processors. 3DNow! has no infinities or denormals: overflow gives
//! the largest number and underflow zero; approximations are exact here, so the refinement steps
//! pass them through.

use super::*;
use crate::soft::{Bad, Env, Fmt, Round, S};
use std::cmp::Ordering;

const SIGN: u32 = 0x8000_0000;
const TOP: u32 = 0x7f7f_ffff;
const EXP: u32 = 0x7f80_0000;
const ONE: u128 = 0x3f80_0000;

fn flush(v: u32) -> u32 {
    if v & EXP == 0 {
        v & SIGN
    } else {
        v
    }
}

/// 3DNow! neither obeys MXCSR nor changes it, but the unit of the host is under its control. With
/// `flush_in` everything is calculated without that unit.
fn env() -> Env {
    Env { flush_in: true, ..Env::default() }
}

fn calc(f: fn(&mut Env, Fmt, u128, u128) -> u128, a: u32, b: u32) -> u32 {
    let v = f(&mut env(), S, flush(a) as u128, flush(b) as u128) as u32;
    if v & !SIGN == EXP {
        v & SIGN | TOP
    } else {
        flush(v)
    }
}

fn add(a: u32, b: u32) -> u32 {
    calc(Env::add, a, b)
}

fn sub(a: u32, b: u32) -> u32 {
    calc(Env::sub, a, b)
}

fn inverse(b: u32) -> u32 {
    if flush(b) & !SIGN == 0 {
        b & SIGN | TOP
    } else {
        calc(Env::div, ONE as u32, b)
    }
}

fn order(a: u32, b: u32) -> Option<Ordering> {
    env().compare(S, a as u128, b as u128, false)
}

/// Cuts off the fraction. Numbers that do not fit become the nearest one that does.
fn whole(v: u32, bits: u32) -> u32 {
    let most = i32::MAX >> (32 - bits);
    let n = match (Env { round: Round::Zero, ..env() }).to_int(S, v as u128, bits, true, 0) {
        Ok(n) => n as i32,
        Err(Bad::Nan) => 0,
        Err(Bad::TooSmall) => !most,
        Err(Bad::TooBig) => most,
    };
    n as u32
}

fn set(x: bool) -> u32 {
    (x as u32).wrapping_neg()
}

fn from(v: i32) -> u32 {
    env().from_int(S, v as i128, 0) as u32
}

fn words(a: u32, b: u32, f: fn(i32, i32) -> i32) -> u32 {
    let g = |s: u32| f((a >> s) as i16 as i32, (b >> s) as i16 as i32) as u32 & 0xffff;
    g(0) | g(16) << 16
}

fn average(a: u32, b: u32) -> u32 {
    let (a, b) = (a.to_le_bytes(), b.to_le_bytes());
    u32::from_le_bytes(std::array::from_fn(|i| (a[i] as u16 + b[i] as u16).div_ceil(2) as u8))
}

pub unsafe fn now(c: &mut Cpu, o: &Op) -> bool {
    let two = |v: V| [v.0[0] as u32, (v.0[0] >> 32) as u32];
    let (a, b) = (two(get(c, o.a)), two(get(c, o.b)));
    let each = |f: fn(u32, u32) -> u32| [f(a[0], b[0]), f(a[1], b[1])];
    let [r0, r1] = match o.imm as u8 {
        0x0c => b.map(|v| from(v as i16 as i32)),
        0x0d => b.map(|v| from(v as i32)),
        0x1c => b.map(|v| whole(v, 16)),
        0x1d => b.map(|v| whole(v, 32)),
        0x8a => [sub(a[0], a[1]), sub(b[0], b[1])],
        0x8e => [sub(a[0], a[1]), add(b[0], b[1])],
        0xae => [add(a[0], a[1]), add(b[0], b[1])],
        0x90 => each(|a, b| set(order(a, b).is_some_and(Ordering::is_ge))),
        0xa0 => each(|a, b| set(order(a, b).is_some_and(Ordering::is_gt))),
        0xb0 => each(|a, b| set(order(a, b).is_some_and(Ordering::is_eq))),
        0x94 => each(|a, b| flush(if order(b, a).is_some_and(Ordering::is_lt) { b } else { a })),
        0xa4 => each(|a, b| flush(if order(b, a).is_some_and(Ordering::is_gt) { b } else { a })),
        0x96 => [inverse(b[0]); 2],
        0x97 => {
            let root = env().sqrt(S, flush(b[0] & !SIGN) as u128) as u32;
            [b[0] & SIGN | inverse(root); 2]
        }
        0x9a => each(sub),
        0xaa => each(|a, b| sub(b, a)),
        0x9e => each(add),
        0xb4 => each(|a, b| calc(Env::mul, a, b)),
        0xa6 | 0xa7 | 0xb6 => b,
        0xb7 => each(|a, b| words(a, b, |a, b| (a * b + 0x8000) >> 16)),
        0xbb => [b[1], b[0]],
        _ => each(average),
    };
    put(c, o, V([r0 as u64 | (r1 as u64) << 32, 0, 0, 0]));
    false
}

/// Position and mask of a field, described by 6 bits of length and 6 bits of position in the next
/// byte.
fn field(v: u64) -> (u64, u64) {
    let len = v & 63;
    (v >> 8 & 63, if len == 0 { !0 } else { (1 << len) - 1 })
}

pub unsafe fn extrq(c: &mut Cpu, o: &Op) -> bool {
    let (at, mask) = field(if o.imm != 0 { o.imm as u64 } else { get(c, o.b).0[0] });
    let old = get(c, o.a);
    put(c, o, V([old.0[0] >> at & mask, old.0[1], 0, 0]));
    false
}

pub unsafe fn insertq(c: &mut Cpu, o: &Op) -> bool {
    let b = get(c, o.b);
    let (at, mask) = field(if o.imm != 0 { o.imm as u64 } else { b.0[1] });
    let old = get(c, o.a);
    put(c, o, V([old.0[0] & !(mask << at) | (b.0[0] & mask) << at, old.0[1], 0, 0]));
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{fpu, ir::K, Mem};

    #[test]
    fn the_control_register_of_sse_does_not_matter() {
        const NAN: u32 = 0x7fc0_0000;
        const TINY: u32 = 0x0da2_4260;
        const ALL: u32 = u32::MAX;
        let f = |v: f32| v.to_bits();
        let cases = [
            (0x9e, [f(1.0), f(1.0)], [TINY, f(2.0)], [f(1.0), f(3.0)]),
            (0x9a, [f(-3.0), f(1.0)], [TINY, f(1.0)], [f(-3.0), 0]),
            (0xb4, [TINY, f(f32::MAX)], [TINY, f(2.0)], [0, TOP]),
            (0x96, [0; 2], [f(-3.0), 0], [0xbeaa_aaab; 2]),
            (0x97, [0; 2], [f(2.0), 0], [0x3f35_04f3; 2]),
            (0x0d, [0; 2], [0x100_0001, 7], [0x4b80_0000, f(7.0)]),
            (0x1d, [0; 2], [f(-1.5), f(1e20)], [-1i32 as u32, i32::MAX as u32]),
            (0x1d, [0; 2], [f(-1e20), NAN], [i32::MIN as u32, 0]),
            (0x1c, [0; 2], [f(40000.0), f(-40000.5)], [0x7fff, -0x8000i32 as u32]),
            (0x1c, [0; 2], [f(-32768.5), 1], [-0x8000i32 as u32, 0]),
            (0x90, [f(1.0), NAN], [f(1.0), f(1.0)], [ALL, 0]),
            (0xa0, [f(-1.0), f(2.0)], [f(-2.0), NAN], [ALL, 0]),
            (0xb0, [SIGN, 1], [0, 0], [ALL, ALL]),
            (0x94, [f(-1.0), NAN], [f(-2.0), f(1.0)], [f(-2.0), NAN]),
            (0xa4, [f(-1.0), 1], [f(-2.0), SIGN], [f(-1.0), 0]),
        ];
        let mut c = Cpu::new(Mem::new());
        // rounding up or down, denormal numbers are zero
        for mx in [0x1f80, 0xdfc0, 0xbfc0] {
            for (code, a, b, want) in cases {
                for (v, x) in [(1, a), (2, b)] {
                    c.regs.v[v] = V([x[0] as u64 | (x[1] as u64) << 32, 0, 0, 0])
                }
                let mut o = Op::new(K::V, 16, 0, 1, 2);
                o.imm = code;
                let host = fpu::enter(mx);
                unsafe { now(&mut c, &o) };
                let after = fpu::read();
                drop(host);
                let r = c.regs.v[0].0[0];
                assert_eq!([r as u32, (r >> 32) as u32], want, "{code:x} {mx:x}");
                assert_eq!(after, mx, "{code:x} raised a flag")
            }
        }
    }
}
