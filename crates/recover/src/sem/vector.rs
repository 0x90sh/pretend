//! Operands of vector instructions, and the instructions that only move them.

use super::parts::{constant, lane, put, zeros};
use super::table::{what, whole};
use super::{int, Cx, Next};
use iced_x86::{CpuidFeature, EncodingKind, Instruction, Mnemonic as M, OpKind, Register};
use pretend_ssa::{Level, Op, Ty, Val};

pub fn level_of(i: &Instruction) -> Level {
    use CpuidFeature::*;
    let one = |f: &CpuidFeature| match f {
        SSE3 | SSSE3 | SSE4_1 | SSE4_2 | POPCNT => Level::Sse4,
        AVX => Level::Avx,
        // the encoding of TZCNT runs on every processor
        BMI1 if i.mnemonic() == M::Tzcnt => Level::Sse2,
        AVX2 | FMA | F16C | BMI1 | BMI2 | LZCNT | MOVBE => Level::Avx2,
        AVX512F | AVX512VL | AVX512BW | AVX512DQ | AVX512CD | AVX512_VBMI | AVX512_VBMI2 | AVX512_BITALG
        | AVX512_VPOPCNTDQ | AVX512_IFMA | AVX512_VNNI | AVX512_BF16 => Level::Avx512,
        _ => Level::Sse2,
    };
    if i.code().encoding() == EncodingKind::EVEX {
        return Level::Avx512;
    }
    i.cpuid_features().iter().map(one).max().unwrap_or_default()
}

impl Cx<'_, '_, '_> {
    pub fn is_vex(&self) -> bool {
        self.i.code().encoding() != EncodingKind::Legacy
    }

    /// The first source operand, which the short form shares with the destination.
    pub fn first(&self) -> u32 {
        (self.is_vex() && self.i.op_count() > 2) as u32
    }

    pub fn from_memory(&self, n: u32) -> bool {
        self.i.op_kind(n) == OpKind::Memory
    }

    /// The type of a vector operand.
    pub fn size_of(&self, n: u32) -> Ty {
        match self.i.op_kind(n) {
            OpKind::Register => super::native::ty_of(self.i.op_register(n)),
            _ if self.i.is_broadcast() => self.length(),
            _ => Ty::of_bytes(self.i.memory_size().size() as u32).unwrap_or(Ty::V128),
        }
    }

    /// The vector in an operand, or the lowest part of it. Memory has the size of the part.
    pub fn low(&mut self, n: u32, ty: Ty) -> Val {
        if self.from_memory(n) {
            return self.from_lanes(ty, ty.bytes());
        }
        self.slice(self.i.op_register(n), 0, ty)
    }

    pub fn slice(&mut self, r: Register, at: u32, ty: Ty) -> Val {
        if r.is_gpr() {
            let v = self.read(r);
            return self.b.fit(v, ty);
        }
        let v = self.p.vec(self.b, r.number() as u8);
        lane(self.b, v, at, ty)
    }

    /// The lowest bytes of an operand as a vector, with zeros above what memory gives.
    pub fn some(&mut self, n: u32, bytes: u32) -> Val {
        let ty = Ty::of_bytes(bytes.max(16)).unwrap_or(Ty::V128);
        if self.from_memory(n) && self.i.is_broadcast() {
            return self.from_lanes(ty, bytes);
        }
        if self.from_memory(n) && bytes < 16 {
            let v = self.low(n, int(bytes as usize));
            return self.only(v);
        }
        self.low(n, ty)
    }

    /// A vector with one value in the lowest place and zeros above.
    pub fn only(&mut self, v: Val) -> Val {
        let zero = zeros(self.b, Ty::V128);
        put(self.b, zero, 0, v)
    }

    fn pair(&mut self, low: Val, high: Val) -> Val {
        let zero = zeros(self.b, Ty::V128);
        let v = put(self.b, zero, 0, low);
        put(self.b, v, 8, high)
    }

    /// The value in the lowest place of the destination, with the rest of the first source.
    pub fn scalar(&mut self, v: Val) {
        let v = self.masked_one(v);
        let old = self.low(self.first(), Ty::V128);
        let v = put(self.b, old, 0, v);
        self.set_xmm(self.i.op0_register(), v, self.is_vex())
    }

    /// Writes the destination, which has lanes of this type.
    pub fn out(&mut self, lane: Ty, v: Val) {
        self.out_some(lane, v, u32::MAX)
    }

    /// The same if only `count` lanes are results, and zeros follow.
    pub fn out_some(&mut self, lane: Ty, v: Val, count: u32) {
        let v = self.masked(lane, v, count);
        self.set_xmm(self.i.op0_register(), v, self.is_vex())
    }

    /// Writes a vector register. VEX instructions clear what is above the result.
    pub fn set_xmm(&mut self, r: Register, v: Val, vex: bool) {
        let n = r.number() as u8;
        let full = self.p.full();
        let old = if self.b.f.ty(v) == full {
            v
        } else if vex {
            zeros(self.b, full)
        } else {
            self.p.vec(self.b, n)
        };
        let v = put(self.b, old, 0, v);
        self.p.set_vec(self.b, n, v)
    }

    pub fn vector(&mut self, m: M) -> Next {
        let i = self.i;
        let is_mm = (0..i.op_count()).any(|n| i.op_kind(n) == OpKind::Register && i.op_register(n).is_mm());
        if is_mm {
            return self.native();
        }
        let done = match what(m) {
            Some(w) => self.with_modes(w),
            None => self.moves_bytes(m),
        };
        if done {
            Next::On
        } else {
            self.native()
        }
    }

    /// Returns false if the instruction does more than that.
    fn moves_bytes(&mut self, m: M) -> bool {
        use M::*;
        let i = self.i;
        let vex = self.is_vex();
        let to = i.op0_register();
        let to_memory = i.op0_kind() == OpKind::Memory;
        let count = i.op_count();
        let first = self.first();
        let v = match m {
            Vmovss | Vmovsd if i.op_mask() != Register::None => {
                return self.move_one(if m == Vmovss { Ty::F32 } else { Ty::F64 })
            }
            Movss | Vmovss | Movntss | Movsd | Vmovsd | Movntsd => {
                let ty = if matches!(m, Movss | Vmovss | Movntss) { Ty::F32 } else { Ty::F64 };
                let v = self.low(count - 1, ty);
                if to_memory {
                    v
                } else if self.from_memory(count - 1) {
                    self.only(v)
                } else {
                    let old = self.low(first, Ty::V128);
                    put(self.b, old, 0, v)
                }
            }
            Movd | Vmovd | Movq | Vmovq => {
                let ty = if matches!(m, Movd | Vmovd) { Ty::I32 } else { Ty::I64 };
                let v = self.low(1, ty);
                if to_memory || to.is_gpr() {
                    v
                } else {
                    self.only(v)
                }
            }
            Movlps | Movlpd | Vmovlps | Vmovlpd | Movhps | Movhpd | Vmovhps | Vmovhpd => {
                let at = if matches!(m, Movhps | Movhpd | Vmovhps | Vmovhpd) { 8 } else { 0 };
                let ty = if matches!(m, Movlpd | Vmovlpd | Movhpd | Vmovhpd) { Ty::F64 } else { Ty::I64 };
                if to_memory {
                    self.slice(i.op1_register(), at, ty)
                } else {
                    let v = self.low(count - 1, ty);
                    let old = self.low(first, Ty::V128);
                    put(self.b, old, at, v)
                }
            }
            Movhlps | Vmovhlps => {
                let v = self.slice(i.op_register(first + 1), 8, Ty::I64);
                let old = self.low(first, Ty::V128);
                put(self.b, old, 0, v)
            }
            Movlhps | Vmovlhps => {
                let v = self.slice(i.op_register(first + 1), 0, Ty::I64);
                let old = self.low(first, Ty::V128);
                put(self.b, old, 8, v)
            }
            Pextrb | Vpextrb | Pextrw | Vpextrw | Pextrd | Vpextrd | Pextrq | Vpextrq | Extractps | Vextractps => {
                let ty = match m {
                    Pextrb | Vpextrb => Ty::I8,
                    Pextrw | Vpextrw => Ty::I16,
                    Pextrq | Vpextrq => Ty::I64,
                    _ => Ty::I32,
                };
                let at = i.immediate8() as u32 * ty.bytes() & 15;
                let v = self.slice(i.op1_register(), at, ty);
                if to_memory {
                    v
                } else {
                    self.b.fit(v, super::native::ty_of(to))
                }
            }
            Pinsrb | Vpinsrb | Pinsrw | Vpinsrw | Pinsrd | Vpinsrd | Pinsrq | Vpinsrq => {
                let ty = match m {
                    Pinsrb | Vpinsrb => Ty::I8,
                    Pinsrw | Vpinsrw => Ty::I16,
                    Pinsrq | Vpinsrq => Ty::I64,
                    _ => Ty::I32,
                };
                let at = i.immediate8() as u32 * ty.bytes() & 15;
                let v = self.low(first + 1, ty);
                let old = self.low(first, Ty::V128);
                put(self.b, old, at, v)
            }
            Vzeroupper | Vzeroall => {
                let full = self.p.full();
                let zero = zeros(self.b, full);
                for n in 0..if self.bits == 64 { 16 } else { 8 } {
                    let v = if m == Vzeroall {
                        zero
                    } else {
                        let v = self.p.vec(self.b, n);
                        let v = lane(self.b, v, 0, Ty::V128);
                        put(self.b, zero, 0, v)
                    };
                    self.p.set_vec(self.b, n, v)
                }
                return true;
            }
            _ => return false,
        };
        if to_memory {
            let (space, at) = self.ea();
            self.p.store(self.b, space, at, v)
        } else if to.is_gpr() {
            self.write(to, v)
        } else {
            self.set_xmm(to, v, vex)
        }
        true
    }

    /// Bytes of two vectors of the same type by their numbers, 255 for zero. Halves of 16 bytes that
    /// stay whole are written as such, because values of 64 bits are moved like that.
    pub fn mix(&mut self, x: Val, y: Val, mut list: Vec<u8>) -> Val {
        let ty = self.b.f.ty(x);
        let half = ty.bytes() as u8;
        let in_x = |p: &u8| *p < half;
        let in_y = |p: &u8| *p >= half && *p != 255;
        if !list.iter().any(|p| *p != 255) {
            return zeros(self.b, ty);
        }
        let (mut x, mut y) = (x, y);
        if x == y || !list.iter().any(in_x) {
            list.iter_mut().filter(|p| in_y(p)).for_each(|p| *p -= half);
            x = y
        } else if !list.iter().any(in_y) {
            y = x
        }
        if ty == Ty::V128 {
            let run = |s: &[u8]| s[0] % 8 == 0 && s.iter().zip(s[0]..).all(|(p, n)| *p == n);
            let empty = |s: &[u8]| s.iter().all(|p| *p == 255);
            if list.chunks(8).all(|s| empty(s) || run(s)) {
                let mut part = |s: &[u8]| match s[0] {
                    255 => self.b.con(Ty::I64, 0),
                    p => {
                        let v = lane(self.b, if p < 16 { x } else { y }, p as u32 & 15, Ty::I64);
                        match self.b.f.op(v) {
                            Op::Raw => self.b.f.args(v)[0],
                            _ => v,
                        }
                    }
                };
                let (low, high) = (part(&list[..8]), part(&list[8..]));
                if list[..8] == [0, 1, 2, 3, 4, 5, 6, 7] {
                    return put(self.b, x, 8, high);
                }
                if list[8..] == [24, 25, 26, 27, 28, 29, 30, 31] {
                    return put(self.b, y, 0, low);
                }
                return self.pair(low, high);
            }
        }
        self.b.shuffle(ty, x, y, list)
    }

    /// The same number in all lanes.
    pub fn in_lanes(&mut self, ty: Ty, lane: Ty, v: u64) -> Val {
        let mut b = [0; 64];
        let n = lane.bytes() as usize;
        b.chunks_mut(n).for_each(|c| c.copy_from_slice(&v.to_le_bytes()[..n]));
        constant(self.b, ty, b)
    }

    /// A vector whose lanes are all ones where the mask has a bit.
    pub fn spread(&mut self, ty: Ty, lane: Ty, mask: Val) -> Val {
        self.b.pure(Op::Spread(whole(lane)), ty, &[mask])
    }
}
