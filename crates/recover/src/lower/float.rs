//! Instructions on floating-point numbers with an exact counterpart, for one number or for all lanes of a
//! vector. Only the bits of a result that is not a number can differ. The others stay instructions, such as
//! conversions to integers, which limit the result to what fits.

use pretend_ssa::{Float, Round, Ty};

/// Registers have the numbers of the instruction, the target first.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Calc {
    Copy([u8; 2]),
    One(Float, [u8; 2]),
    /// The sign of the result is turned around if the flag is set.
    Two(Float, bool, [u8; 3]),
    Three(Float, [u8; 4]),
    /// The second register if a condition holds, by the number of the condition.
    Pick(u32, [u8; 3]),
    /// Sets the flags. Without a second register it is 0.
    Compare(u8, Option<u8>),
    /// From a number of this type.
    Convert(Ty, [u8; 2]),
    /// From a general register with an integer of this type, and whether that has a sign.
    Whole(Ty, bool, [u8; 2]),
    /// On all lanes, with the target as a third source if the flag is set.
    Lanes(Float, bool, [u8; 3]),
}

const fn field(w: u32, low: u32, n: u32) -> u32 {
    w >> low & ((1 << n) - 1)
}

/// The type of the numbers, and what is done with them. The encodings are those of "Data Processing -- Scalar
/// Floating-Point and Advanced SIMD" in the manual.
pub fn of(w: u32) -> Option<(Ty, Calc)> {
    let r = |low: u32| field(w, low, 5) as u8;
    let (d, a, b, c) = (r(0), r(5), r(16), r(10));
    let lanes = match w & 0xffa0_fc00 {
        0x4e20_d400 => Some((Float::Add, false)),
        0x4ea0_d400 => Some((Float::Sub, false)),
        0x6e20_dc00 => Some((Float::Mul, false)),
        0x6e20_fc00 => Some((Float::Div, false)),
        0x4e20_cc00 => Some((Float::Fma, true)),
        0x4ea0_cc00 => Some((Float::Fnma, true)),
        _ => None,
    };
    if let Some((op, more)) = lanes {
        let ty = if field(w, 22, 1) == 0 { Ty::F32 } else { Ty::F64 };
        return Some((ty, Calc::Lanes(op, more, [d, a, b])));
    }
    let ty = [Ty::F32, Ty::F64].into_iter().nth(field(w, 22, 2) as usize)?;
    if w & 0x7f3e_fc00 == 0x1e22_0000 {
        let from = if w >> 31 == 0 { Ty::I32 } else { Ty::I64 };
        return Some((ty, Calc::Whole(from, field(w, 16, 1) == 0, [d, a])));
    }
    if w >> 24 == 0x1f {
        let op = [Float::Fma, Float::Fnma, Float::Fnms, Float::Fms];
        let op = op[(field(w, 21, 1) << 1 | field(w, 15, 1)) as usize];
        return Some((ty, Calc::Three(op, [d, a, b, c])));
    }
    if w >> 24 != 0x1e || field(w, 21, 1) == 0 {
        return None;
    }
    let four = field(w, 12, 4);
    let calc = match field(w, 10, 2) {
        2 => match four {
            0 => Calc::Two(Float::Mul, false, [d, a, b]),
            1 => Calc::Two(Float::Div, false, [d, a, b]),
            2 => Calc::Two(Float::Add, false, [d, a, b]),
            3 => Calc::Two(Float::Sub, false, [d, a, b]),
            8 => Calc::Two(Float::Mul, true, [d, a, b]),
            _ => return None,
        },
        3 => Calc::Pick(four, [d, a, b]),
        0 if field(w, 10, 5) == 0b10000 => {
            let to = [d, a];
            match field(w, 15, 6) {
                0 => Calc::Copy(to),
                1 => Calc::One(Float::Abs, to),
                2 => Calc::One(Float::Neg, to),
                3 => Calc::One(Float::Sqrt, to),
                4 if ty == Ty::F64 => return Some((Ty::F32, Calc::Convert(ty, to))),
                5 if ty == Ty::F32 => return Some((Ty::F64, Calc::Convert(ty, to))),
                8 => Calc::One(Float::Round(Round::Near), to),
                9 => Calc::One(Float::Round(Round::Up), to),
                10 => Calc::One(Float::Round(Round::Down), to),
                11 => Calc::One(Float::Round(Round::Zero), to),
                14 | 15 => Calc::One(Float::Round(Round::Now), to),
                _ => return None,
            }
        }
        0 if field(w, 10, 6) == 0b001000 && field(w, 0, 3) == 0 => match field(w, 3, 1) {
            0 => Calc::Compare(a, Some(b)),
            _ if b == 0 => Calc::Compare(a, None),
            _ => return None,
        },
        _ => return None,
    };
    Some((ty, calc))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodings() {
        let all = [
            // fadd d0, d1, d2; fnmul s3, s4, s5; fmsub d0, d1, d2, d3; fcsel s0, s1, s2, gt
            (0x1e62_2820, Ty::F64, Calc::Two(Float::Add, false, [0, 1, 2])),
            (0x1e25_8883, Ty::F32, Calc::Two(Float::Mul, true, [3, 4, 5])),
            (0x1f42_8c20, Ty::F64, Calc::Three(Float::Fnma, [0, 1, 2, 3])),
            (0x1e22_cc20, Ty::F32, Calc::Pick(12, [0, 1, 2])),
            // fcmp d8, d9; fcmpe s1, 0
            (0x1e69_2100, Ty::F64, Calc::Compare(8, Some(9))),
            (0x1e20_2038, Ty::F32, Calc::Compare(1, None)),
            // fcvt d0, s1; fcvt s0, d1; scvtf d0, w1; ucvtf s2, x3
            (0x1e22_c020, Ty::F64, Calc::Convert(Ty::F32, [0, 1])),
            (0x1e62_4020, Ty::F32, Calc::Convert(Ty::F64, [0, 1])),
            (0x1e62_0020, Ty::F64, Calc::Whole(Ty::I32, true, [0, 1])),
            (0x9e23_0062, Ty::F32, Calc::Whole(Ty::I64, false, [2, 3])),
            // fmla v0.4s, v1.4s, v2.4s; fsub v0.2d, v1.2d, v2.2d
            (0x4e22_cc20, Ty::F32, Calc::Lanes(Float::Fma, true, [0, 1, 2])),
            (0x4ee2_d420, Ty::F64, Calc::Lanes(Float::Sub, false, [0, 1, 2])),
        ];
        for (w, ty, calc) in all {
            assert_eq!(of(w), Some((ty, calc)), "{w:#x}")
        }
        // fcvtzs x0, d0; fmax d0, d1, d2; fccmp; fmov d0, 1; fadd v0.2s; fadd h0, h1, h2; add x0, x1, x2
        for w in [0x9e78_0000, 0x1e62_4820, 0x1e62_0420, 0x1e6e_1000, 0x0e22_d420, 0x1ee2_2820, 0x8b02_0020] {
            assert_eq!(of(w), None, "{w:#x}")
        }
    }
}
