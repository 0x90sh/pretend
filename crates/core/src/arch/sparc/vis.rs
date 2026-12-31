//! SPARC VIS 1 and 2, and VIS 3 without CMASK and FLCMP.

use super::fpu::{FROM, TO, UP_A, UP_B, UP_C, UP_D};
use super::*;

const ALIGN: u64 = 7;
const SCALE: u32 = 3;
const MASK: u32 = 32;

fn pieces(n: u32, f: impl Fn(u32) -> u64) -> u64 {
    let bits = 64 / n;
    (0..n).fold(0, |v, i| v | (f(i) & (!0 >> (64 - bits))) << (i * bits))
}

fn b8(v: u64, i: u32) -> i64 {
    (v >> (8 * i)) as u8 as i64
}

fn s16(v: u64, i: u32) -> i64 {
    (v >> (16 * i)) as i16 as i64
}

fn s32(v: u64, i: u32) -> i64 {
    (v >> (32 * i)) as i32 as i64
}

fn clip(v: i64, least: i64, most: i64) -> u64 {
    v.clamp(least, most) as u64
}

fn scaled(a: i64, b: i64) -> u64 {
    (a * b + 0x80 >> 8) as u64
}

pub unsafe fn v_two(c: &mut Cpu, o: &Op) -> bool {
    let k = o.imm as u32 & 511;
    let g = c.regs.sys[state::GSR];
    let half = |r: u8, up: u32| c.regs.v[r as usize].0[0] >> (32 * (o.imm >> (up + 8) & 1)) & 0xffff_ffff;
    let all = |r: u8| c.regs.v[r as usize].0[0];
    let old = all(o.d);
    let single = k & 1 != 0 && (0x50..0x80).contains(&k);
    let (a, b) = if single { (half(o.a, UP_A), half(o.b, UP_B)) } else { (all(o.a), all(o.b)) };
    let r = match k {
        0x31 => {
            let a = half(o.a, UP_A);
            pieces(4, |i| scaled(b8(a, i), s16(b, i)))
        }
        0x33 | 0x35 => {
            let (a, b) = (half(o.a, UP_A), s16(half(o.b, UP_B), (k == 0x33) as u32));
            pieces(4, |i| scaled(b8(a, i), b))
        }
        0x36 => pieces(4, |i| scaled(s16(a, i) >> 8, s16(b, i))),
        0x37 => pieces(4, |i| ((s16(a, i) & 255) * s16(b, i) + 0x8000 >> 16) as u64),
        0x38 | 0x39 => {
            let (a, b) = (half(o.a, UP_A), half(o.b, UP_B));
            pieces(
                2,
                |i| if k == 0x38 { (s16(a, i) >> 8) * s16(b, i) << 8 } else { (s16(a, i) & 255) * s16(b, i) } as u64,
            )
        }
        0x3a => {
            let s = g >> SCALE & 31;
            a << 8 & 0xffff_ff00_ffff_ff00 | pieces(2, |i| clip(s32(b, i) << s >> 23, 0, 255))
        }
        0x3b => (0..4).fold(0, |v, i| v | clip(s16(b, i) << (g >> SCALE & 15) >> 7, 0, 255) << (8 * i)),
        0x3d => (0..2)
            .fold(0, |v, i| v | (clip(s32(b, i) << (g >> SCALE & 31) >> 16, -0x8000, 0x7fff) & 0xffff) << (16 * i)),
        0x3e => (0..8).fold(old, |v, i| v.wrapping_add(b8(a, i).abs_diff(b8(b, i)))),
        0x48 => (((a as u128) << 64 | b as u128) << (8 * (g & ALIGN)) >> 64) as u64,
        0x4b => {
            let (a, b) = (half(o.a, UP_A), half(o.b, UP_B));
            pieces(8, |i| b8(if i & 1 != 0 { a } else { b }, i / 2) as u64)
        }
        0x4c => {
            let ab = (a as u128) << 64 | b as u128;
            pieces(8, |i| (ab >> (8 * (15 - (g >> (MASK + 4 * i) & 15)))) as u64)
        }
        0x4d => {
            let b = half(o.b, UP_B);
            pieces(4, |i| (b8(b, i) as u64) << 4)
        }
        0x21 => pieces(4, |i| (s16(a, i) << (s16(b, i) & 15)) as u64),
        0x23 => pieces(4, |i| (s16(a, i) & 0xffff) as u64 >> (s16(b, i) & 15)),
        0x25 => pieces(2, |i| (s32(a, i) << (s32(b, i) & 31)) as u64),
        0x27 => pieces(2, |i| (s32(a, i) & 0xffff_ffff) as u64 >> (s32(b, i) & 31)),
        0x29 => pieces(4, |i| clip(s16(a, i) << (s16(b, i) & 15), -0x8000, 0x7fff)),
        0x2b => pieces(4, |i| (s16(a, i) >> (s16(b, i) & 15)) as u64),
        0x2d => pieces(2, |i| clip(s32(a, i) << (s32(b, i) & 31), -0x8000_0000, 0x7fff_ffff)),
        0x2f => pieces(2, |i| (s32(a, i) >> (s32(b, i) & 31)) as u64),
        0x40 => pieces(4, |i| (s16(a, i) + s16(b, i) + 1 >> 1) as u64),
        0x42 => a.wrapping_add(b),
        0x44 => pieces(4, |i| {
            let v = (s16(a, i) & 0xffff) + (s16(b, i) & 0xffff);
            (v + (v >> 16)) as u64
        }),
        0x46 => a.wrapping_sub(b),
        0x58 | 0x59 => pieces(4, |i| clip(s16(a, i) + s16(b, i), -0x8000, 0x7fff)),
        0x5a | 0x5b => pieces(2, |i| clip(s32(a, i) + s32(b, i), -0x8000_0000, 0x7fff_ffff)),
        0x5c | 0x5d => pieces(4, |i| clip(s16(a, i) - s16(b, i), -0x8000, 0x7fff)),
        0x5e | 0x5f => pieces(2, |i| clip(s32(a, i) - s32(b, i), -0x8000_0000, 0x7fff_ffff)),
        0x50 | 0x51 => pieces(4, |i| (s16(a, i) + s16(b, i)) as u64),
        0x52 | 0x53 => pieces(2, |i| (s32(a, i) + s32(b, i)) as u64),
        0x54 | 0x55 => pieces(4, |i| (s16(a, i) - s16(b, i)) as u64),
        0x56 | 0x57 => pieces(2, |i| (s32(a, i) - s32(b, i)) as u64),
        0x60 | 0x61 => 0,
        0x62 | 0x63 => !(a | b),
        0x64 | 0x65 => a & !b,
        0x66 | 0x67 => !b,
        0x68 | 0x69 => !a & b,
        0x6a | 0x6b => !a,
        0x6c | 0x6d => a ^ b,
        0x6e | 0x6f => !(a & b),
        0x70 | 0x71 => a & b,
        0x72 | 0x73 => !(a ^ b),
        0x74 | 0x75 => a,
        0x76 | 0x77 => a | !b,
        0x78 | 0x79 => b,
        0x7a | 0x7b => !a | b,
        0x7c | 0x7d => a | b,
        0x7e | 0x7f => !0,
        _ => {
            c.fault = Some(Fault::Invalid);
            return true;
        }
    };
    c.regs.v[o.d as usize].0[0] = if single || matches!(k, 0x3b | 0x3d) {
        let s = 32 * (o.imm >> (UP_D + 8) & 1);
        old & !(0xffff_ffff << s) | (r & 0xffff_ffff) << s
    } else {
        r
    };
    false
}

pub fn kind(k: u32) -> Option<[bool; 3]> {
    Some(match k {
        0x31 => [false, true, false],
        0x33 | 0x35 | 0x38 | 0x39 | 0x4b => [false, true, true],
        0x36 | 0x37 | 0x3a | 0x3e | 0x48 | 0x4c => [false; 3],
        0x21 | 0x23 | 0x25 | 0x27 | 0x29 | 0x2b | 0x2d | 0x2f | 0x40 | 0x42 | 0x44 | 0x46 => [false; 3],
        0x3b | 0x3d => [true, false, false],
        0x4d => [false, false, true],
        0x50..=0x7f => [k & 1 != 0; 3],
        _ => return None,
    })
}

pub unsafe fn v_cmp(c: &mut Cpu, o: &Op) -> bool {
    let (a, b) = (c.regs.v[o.a as usize].0[0], c.regs.v[o.b as usize].0[0]);
    let k = o.imm as u32;
    if k == 0x3f {
        reg!(c, o.d) = (0..8).map(|i| b8(a, i).abs_diff(b8(b, i))).sum();
        return false;
    }
    let test = |x: i64, y: i64| match k >> 1 & 5 {
        0 => x <= y,
        1 => x != y,
        4 => x > y,
        _ => x == y,
    };
    reg!(c, o.d) = if k & 4 == 0 {
        (0..4).fold(0, |v, i| v | (test(s16(a, i), s16(b, i)) as u64) << i)
    } else {
        (0..2).fold(0, |v, i| v | (test(s32(a, i), s32(b, i)) as u64) << i)
    };
    false
}

/// Edge masks. imm bits 1 and 2: 0 bytes, 2 for 16 bit, 4 for 32 bit elements; bit 3: the lowest
/// address is the lowest mask bit; bit 4: 32 bit addresses.
pub unsafe fn v_edge(c: &mut Cpu, o: &Op) -> bool {
    let (a, b) = (reg!(c, o.a), reg!(c, o.b));
    let size = o.imm as u32 >> 1 & 3;
    let n = 8u32 >> size;
    let all = (1u64 << n) - 1;
    let (l, r) = (a as u32 >> size & (n - 1), b as u32 >> size & (n - 1));
    let (left, right) = if o.imm & 8 != 0 { (all << l, all >> (n - 1 - r)) } else { (all >> l, all << (n - 1 - r)) };
    let line = if o.imm & 16 != 0 { 0xffff_fff8 } else { !7 };
    reg!(c, o.d) = all & left & if (a ^ b) & line == 0 { right } else { !0 };
    false
}

pub unsafe fn v_array(c: &mut Cpu, o: &Op) -> bool {
    let (a, n) = (reg!(c, o.a), reg!(c, o.b).min(5));
    let part = |from: u32, bits: u64, to: u64| (a >> from & ((1 << bits) - 1)) << to;
    let r = part(11, 2, 0) | part(33, 2, 2) | part(55, 1, 4) | part(13, 4, 5) | part(35, 4, 9) | part(56, 4, 13);
    let r = r | part(17, n, 17) | part(39, n, 17 + n) | part(60, 4, 17 + 2 * n);
    reg!(c, o.d) = r << o.imm;
    false
}

pub unsafe fn v_note(c: &mut Cpu, o: &Op) -> bool {
    let a = reg!(c, o.a);
    let g = &mut c.regs.sys[state::GSR];
    *g = match o.imm {
        0 => *g & !ALIGN | a & 7,
        1 => *g & !ALIGN | a.wrapping_neg() & 7,
        2 => *g & 0xffff_ffff | a << MASK,
        n => *g & !(7 << 25) | (n as u64 & 7) << 25,
    };
    false
}

pub unsafe fn v_mul(c: &mut Cpu, o: &Op) -> bool {
    let (a, b) = (reg!(c, o.a), reg!(c, o.b));
    let no_carry = || (0..64).filter(|i| b >> i & 1 != 0).fold(0u128, |v, i| v ^ (a as u128) << i);
    reg!(c, o.d) = match o.imm {
        0 => (a as u128 * b as u128 >> 64) as u64,
        1 => no_carry() as u64,
        _ => (no_carry() >> 64) as u64,
    };
    false
}

pub fn formats(to: u32, from: u32, d: u32, a: u32, b: u32, c: u32) -> i64 {
    let up = |f: u32, r: u32, at: u32| ((f == 0 && r & 1 == 0) as i64) << at;
    (to << TO | from << FROM) as i64 | up(to, d, UP_D) | up(from, a, UP_A) | up(from, b, UP_B) | up(from, c, UP_C)
}
