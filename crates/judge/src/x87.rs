//! Start states for x87: every kind of 80 bit number, any stack depth, pending status bits, unmasked
//! exceptions, and critical values per instruction.

use crate::gen::Rng;
use crate::native::{State, REGION, REGION_SIZE};
use iced_x86::{Instruction, MemorySize, Mnemonic, OpKind};

type F80 = (u16, u64);

const NOWHERE: u64 = REGION + REGION_SIZE as u64 + 0x1000;
const TOP: u64 = 1 << 63;

fn mant(rng: &mut Rng) -> u64 {
    let v = rng.next();
    TOP | match rng.below(8) {
        0 => 0,
        1 => u64::MAX << rng.below(64),
        2 => v & u64::MAX << rng.below(64),
        3 => v & u64::MAX << 40,
        4 => v & u64::MAX << 11 | 1 << 10,
        5 => rng.below(4),
        _ => v,
    }
}

fn sign(rng: &mut Rng) -> u16 {
    (rng.below(2) as u16) << 15
}

fn normal(rng: &mut Rng, from: i64, to: i64) -> F80 {
    let e = from + rng.below((to - from + 1) as u64) as i64;
    ((e + 16383).clamp(0, 32767) as u16 | sign(rng), mant(rng))
}

fn payload(rng: &mut Rng) -> u64 {
    match rng.below(4) {
        0 => rng.below(3),
        1 => 1 << rng.below(62),
        _ => rng.next() >> 2,
    }
}

pub fn any(rng: &mut Rng) -> F80 {
    let s = sign(rng);
    match rng.below(40) {
        0..=1 => (s, 0),
        2..=3 => (0x3fff | s, TOP),
        4..=5 => (0x7fff | s, TOP),
        6..=7 => (0x7fff | s, 3 << 62 | payload(rng)),
        8..=9 => (0x7fff | s, TOP | payload(rng).max(1)),
        10..=11 => (s, rng.next() >> rng.below(63).max(1)),
        12 => (s, mant(rng)),
        13 => (0x7fff | s, payload(rng)),
        14 => (1 + rng.below(32766) as u16 | s, mant(rng) & !TOP),
        15 => (0xffff, 3 << 62),
        16 => normal(rng, 16383, 16383),
        17 => normal(rng, -16382, -16382),
        18..=19 => normal(rng, -16382, 16383),
        20 => {
            let e = [-1074, -1022, 1023, -149, -126, 127][rng.below(6) as usize];
            normal(rng, e - 2, e + 2)
        }
        21..=25 => integer(rng),
        26..=30 => normal(rng, -40, 40),
        _ => normal(rng, -4, 4),
    }
}

fn integer(rng: &mut Rng) -> F80 {
    let bits = [2, 4, 8, 14, 15, 16, 30, 31, 32, 59, 62, 63, 64][rng.below(13) as usize];
    let v = match rng.below(3) {
        0 => rng.next() >> (64 - bits),
        1 => (1u64 << (bits - 1)).wrapping_add(rng.below(5)).wrapping_sub(2),
        _ => rng.below(100),
    };
    if v == 0 {
        return (sign(rng), 0);
    }
    let z = v.leading_zeros();
    let below = (1u64 << z) - 1;
    let low = match rng.below(5) {
        0 => below / 2 + 1,
        1 => below / 4 * 3,
        2 => 1,
        _ => 0,
    };
    (16383 + 63 - z as u16 | sign(rng), v << z | low & below)
}

fn near_pi(rng: &mut Rng) -> F80 {
    const P: u128 = 0xc90f_daa2_2168_c234_c4c6_628b_80dc_1cd1;
    let n = (rng.next() >> (2 + rng.below(61))).max(1) as u128;
    let v = (P >> 64) * n + ((P as u64 as u128 * n) >> 64);
    let z = v.leading_zeros();
    let m = ((v << z) >> 64) as u64;
    let m = m.wrapping_add(rng.below(5)).wrapping_sub(2);
    ((16383 + 64 - z as i32) as u16 | sign(rng), m | TOP)
}

fn near_one(rng: &mut Rng) -> F80 {
    let k = 1 + rng.below(63);
    let d = TOP >> k | rng.next() >> k >> rng.below(64 - k);
    if rng.below(2) == 0 {
        (0x3fff, TOP | d)
    } else {
        (0x3ffe, (d << 1).wrapping_neg() | TOP)
    }
}

fn border(rng: &mut Rng) -> F80 {
    let v = 1 + rng.below(63);
    let z = v.leading_zeros();
    let (e, m) = (16383 + 58 - z as u16, v << z);
    match rng.below(3) {
        0 => (e | sign(rng), m),
        1 => (e | sign(rng), m + 1),
        _ => ((e - (m == TOP) as u16) | sign(rng), m - 1 | TOP),
    }
}

fn special(rng: &mut Rng, m: Mnemonic, st: &mut [F80; 8]) {
    use Mnemonic::*;
    let s = sign(rng);
    match m {
        Fprem | Fprem1 => {
            let d = match rng.below(4) {
                0 => rng.below(4) as i64 - 2,
                1 => 60 + rng.below(8) as i64,
                2 => rng.below(70) as i64,
                _ => rng.below(33000) as i64,
            };
            let e = rng.below(32765) as i64 - 16382;
            st[1] = normal(rng, e, e);
            st[0] = normal(rng, (e + d).min(16383), (e + d).min(16383));
            match rng.below(6) {
                0 => {
                    let e = (st[1].0 & 0x7fff) + rng.below(66) as u16;
                    st[0] = (e.min(0x7ffe) | s, st[1].1)
                }
                1 => {
                    let e = rng.below(3) as u16;
                    st[1] = (e | s, rng.next() >> rng.below(63) | if e > 0 { TOP } else { 0 });
                    st[0] = normal(rng, -16382, -16240);
                }
                _ => {}
            }
        }
        Fsin | Fcos | Fsincos | Fptan => {
            st[0] = match rng.below(8) {
                0..=2 => near_pi(rng),
                3 => normal(rng, 60, 65),
                4 => normal(rng, -72, -65),
                5 => normal(rng, -68, 0),
                6 => normal(rng, 0, 62),
                _ => border(rng),
            }
        }
        F2xm1 => {
            st[0] = match rng.below(6) {
                0 => normal(rng, -72, -65),
                1 => normal(rng, 0, 3),
                2 => near_one(rng),
                3 => border(rng),
                _ => normal(rng, -12, -1),
            }
        }
        Fyl2x | Fyl2xp1 => {
            st[0] = match rng.below(6) {
                0 | 1 if m == Fyl2x => near_one(rng),
                0 | 1 => normal(rng, -70, 0),
                2 if m == Fyl2x => (1 + rng.below(32766) as u16, TOP),
                2 => normal(rng, -3, 66),
                3 if m == Fyl2x => ((1 + rng.below(32766)) as u16, border(rng).1),
                3 => border(rng),
                _ => normal(rng, -4, 1),
            };
            if m == Fyl2x && rng.below(8) != 0 {
                st[0].0 &= 0x7fff
            }
            if rng.below(3) != 0 {
                st[1] = normal(rng, -20, 20)
            }
        }
        Fpatan => {
            let e = rng.below(200) as i64 - 100;
            st[0] = normal(rng, e, e);
            let d = if rng.below(3) == 0 { 70 } else { 4 };
            st[1] = normal(rng, e - d, e + d);
            match rng.below(6) {
                0 => st[1] = (st[0].0 ^ s, st[0].1),
                1 | 2 => {
                    let k = 1 + 2 * rng.below(33);
                    let v = (st[0].1 >> 7) as u128 * k as u128;
                    st[0].1 &= !127;
                    let z = v.leading_zeros() - 64;
                    let m = (v << z) as u64;
                    let e = (st[0].0 & 0x7fff) + 1 - z as u16;
                    st[1] = (e | s, m.wrapping_add(rng.below(3)).wrapping_sub(1) | TOP);
                    if rng.below(2) == 0 {
                        st.swap(0, 1)
                    }
                }
                _ => {}
            }
        }
        Fscale => {
            st[1] = match rng.below(6) {
                0 => normal(rng, 13, 16),
                1 => normal(rng, -3, 17),
                _ => integer(rng),
            }
        }
        Fbstp => {
            let v = 10u64.pow(18) - 3 + rng.below(6);
            let z = v.leading_zeros();
            let part = if rng.below(2) == 0 { rng.next() } else { 1 << (z - 1) } & (1 << z) - 1;
            st[0] = (16383 + 63 - z as u16 | s, v << z | part);
            if rng.below(2) == 0 {
                st[0] = normal(rng, 0, 60)
            }
        }
        Frndint | Fist | Fistp | Fisttp => st[0] = if rng.below(2) == 0 { integer(rng) } else { normal(rng, -3, 66) },
        Fst | Fstp => {
            let (e, drop) = [(-126, 40), (-1022, 11), (127, 40), (1023, 11)][rng.below(4) as usize];
            st[0] = normal(rng, e - 2, e);
            if rng.below(2) == 0 {
                st[0].1 = (u64::MAX << drop) + if rng.below(2) == 0 { 0 } else { 1 << rng.below(drop) }
            }
        }
        _ => {
            let i = 1 + rng.below(4) as usize;
            let a = st[0];
            let e = (a.0 & 0x7fff) as i64 - 16383;
            st[i] = match rng.below(4) {
                0 => (a.0 ^ s, a.1),
                1 => (a.0 ^ s, a.1.wrapping_add(rng.below(3)).wrapping_sub(1)),
                _ => normal(rng, e - 70, e + 70),
            }
        }
    }
}

pub fn state(rng: &mut Rng, s: &mut State, m: Mnemonic) {
    let mut st = [(0, 0); 8];
    st.fill_with(|| any(rng));
    if rng.below(2) == 0 {
        special(rng, m, &mut st)
    }
    let mut cw = 0x37fu16;
    if rng.below(2) == 0 {
        cw = cw & !0xf00 | (rng.below(16) as u16) << 8
    }
    if rng.below(4) == 0 {
        cw = cw & !0x3f | rng.below(64) as u16
    }
    let mut sw = (rng.below(8) as u16) << 11;
    if rng.below(4) == 0 {
        let keep = if rng.below(4) == 0 { 0xffff } else { !0x3f | cw };
        sw |= rng.next() as u16 & 0x47ff & keep
    }
    let top = sw >> 11 & 7;
    let depth = match rng.below(4) {
        0 => rng.below(9) as u16,
        1 => 2,
        _ => 5,
    };
    let mut used = (0..depth).fold(0u8, |a, i| a | 1 << ((top + i) & 7));
    if rng.below(8) == 0 {
        used = rng.next() as u8
    }
    let fx = &mut s.fx;
    fx[0..2].copy_from_slice(&cw.to_le_bytes());
    fx[2..4].copy_from_slice(&sw.to_le_bytes());
    fx[4] = used;
    fx[6..8].copy_from_slice(&(rng.next() as u16 & 0x7ff).to_le_bytes());
    fx[8..16].copy_from_slice(&(rng.next() >> 17).to_le_bytes());
    fx[16..24].copy_from_slice(&(rng.next() >> 17).to_le_bytes());
    for (i, v) in st.iter().enumerate() {
        fx[32 + 16 * i..40 + 16 * i].copy_from_slice(&v.1.to_le_bytes());
        fx[40 + 16 * i..42 + 16 * i].copy_from_slice(&v.0.to_le_bytes());
    }
}

pub fn lose_memory(rng: &mut Rng, s: &mut State, fixed: &[(usize, u64)]) {
    if rng.below(16) == 0 {
        fixed.iter().for_each(|f| s.r[f.0] = NOWHERE)
    }
}

pub fn memory(rng: &mut Rng, mem: &mut [u8], ins: &Instruction) {
    use MemorySize as Z;
    if !(0..ins.op_count()).any(|i| ins.op_kind(i) == OpKind::Memory) {
        return;
    }
    let kind = ins.memory_size();
    let step = match kind {
        Z::Float32 => 4,
        Z::Float80 | Z::Bcd => 16,
        _ => 8,
    };
    for (n, p) in mem.chunks_exact_mut(step).enumerate() {
        let mut put = |v: &[u8]| p[..v.len()].copy_from_slice(v);
        match kind {
            Z::Float32 => {
                let (se, m) = any(rng);
                let e = match (se & 0x7fff) as i32 - 16383 + 127 {
                    e if e > 16000 => 255,
                    e @ 0..=254 => e,
                    _ => rng.below(255) as i32,
                };
                put(&((se as u32 >> 15) << 31 | (e as u32) << 23 | (m << 1 >> 41) as u32).to_le_bytes())
            }
            Z::Float64 => {
                let (se, m) = any(rng);
                let e = match (se & 0x7fff) as i32 - 16383 + 1023 {
                    e if e > 17000 => 2047,
                    e @ 0..=2046 => e,
                    _ => rng.below(3) as i32,
                };
                put(&((se as u64 >> 15) << 63 | (e as u64) << 52 | m << 1 >> 12).to_le_bytes())
            }
            Z::Float80 => {
                let (se, m) = any(rng);
                let mut b = [0; 10];
                b[..8].copy_from_slice(&m.to_le_bytes());
                b[8..].copy_from_slice(&se.to_le_bytes());
                put(&b)
            }
            Z::Bcd => {
                let mut v = rng.next() as u128 | (rng.next() as u128) << 64;
                if rng.below(4) != 0 {
                    v = (0..18).fold(v & 0xff << 72, |a, i| a | (rng.below(10) as u128) << (4 * i));
                }
                if rng.below(3) == 0 {
                    v &= !0 >> rng.below(128) | 0x80 << 72
                }
                put(&v.to_le_bytes()[..10])
            }
            Z::Int16 | Z::Int32 | Z::Int64 => {
                const B: [u64; 4] = [0x8000_8000_8000_8000, 0x7fff_7fff_7fff_7fff, 0x8000_0000_8000_0000, 0];
                let v = if rng.below(4) == 0 { B[rng.below(4) as usize] } else { rng.gpr() };
                put(&v.to_le_bytes())
            }
            _ => {
                let v = rng.next();
                put(&match (n % 4, rng.below(2)) {
                    (3, 0) => v & !0xffff_0000,
                    (_, 0) => v & !0xffff | 0x37f,
                    _ => v,
                }
                .to_le_bytes())
            }
        }
    }
}

pub fn show(s: &State) -> String {
    let w = |i: usize| u16::from_le_bytes([s.fx[i], s.fx[i + 1]]);
    let q = |i: usize| u64::from_le_bytes(s.fx[i..i + 8].try_into().unwrap());
    let mut t = format!("cw {:x} sw {:x} used {:02x} op {:x} ip {:x} dp {:x}", w(0), w(2), s.fx[4], w(6), q(8), q(16));
    for i in 0..8 {
        t += &format!(" {:04x}:{:016x}", w(40 + 16 * i), q(32 + 16 * i));
    }
    t
}
