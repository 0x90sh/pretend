//! Decoder of the vector facility; the arithmetic is in `vcalc.rs` and `vfloat.rs`. Decimal
//! instructions on vector registers are recognized but not implemented.

use super::*;

const VVVV: u8 = super::super::VVVV;
const W0: u8 = V0;
const W1: u8 = V0 + 1;

impl I {
    pub(super) fn v(&self, n: u32) -> u8 {
        let from = [8, 12, 16, 32][n as usize - 1];
        super::super::vr((self.b(from, 4) | self.b(35 + n, 1) << 4) as u8)
    }
}

impl Lifter {
    pub(super) fn vec(&mut self, k: VOp, d: u8, a: u8, b: u8, imm: i64) {
        let o = self.op(K::V, 16, d, a, b);
        (o.v, o.fl, o.imm) = (k as u16, 1, imm)
    }

    fn load_whole(&mut self, d: u8, e: Ea) {
        self.load_plain(d, e);
        self.vec(VOp::Revb, d, d, ZERO_V, 0)
    }

    fn load_plain(&mut self, d: u8, e: Ea) {
        let o = self.op(K::VLoad, 16, d, e.a, e.b);
        (o.c, o.fl, o.imm) = (16, 1, e.imm)
    }

    fn store_whole(&mut self, v: u8, e: Ea) {
        self.vec(VOp::Revb, W0, v, ZERO_V, 0);
        self.store_plain(W0, e)
    }

    fn store_plain(&mut self, v: u8, e: Ea) {
        let o = self.op(K::VStore, 16, v, e.a, e.b);
        (o.c, o.imm) = (16, e.imm)
    }

    fn element(&mut self, es: u32, d: u8, v: u8, i: u32) {
        let k = [VOp::Pextrb, VOp::Pextrw, VOp::Pextrd, VOp::Pextrq][es as usize];
        self.vec(k, d, v, ZERO, ((16 >> es) - 1 - i) as i64)
    }

    fn set_element(&mut self, es: u32, v: u8, r: u8, i: u32) {
        let k = [VOp::Pinsrb, VOp::Pinsrw, VOp::Pinsrd, VOp::Pinsrq][es as usize];
        self.vec(k, v, v, r, ((16 >> es) - 1 - i) as i64)
    }

    fn fill(&mut self, es: u32, d: u8, r: u8) {
        self.vec(VOp::Fromq, W0, ZERO_V, r, 0);
        self.vec([VOp::Dupb, VOp::Dupw, VOp::Dupd, VOp::Dupq][es as usize], d, W0, ZERO_V, 0)
    }

    fn vector_const(&mut self, d: u8, v: u128) {
        if v == 0 {
            return self.vec(VOp::Xor, d, d, d, 0);
        }
        if v == !0 {
            return self.vec(VOp::Eqd, d, d, d, 0);
        }
        self.movi(T0, v as u64);
        if (v >> 64) as u64 == v as u64 {
            return self.fill(3, d, T0);
        }
        self.movi(T1, (v >> 64) as u64);
        self.vec(VOp::Fromq, W0, ZERO_V, T0, 0);
        self.vec(VOp::Pinsrq, d, W0, T1, 1)
    }

    fn turned(&mut self, d: u8, a: u8) {
        self.vec(VOp::Eqd, W0, W0, W0, 0);
        self.vec(VOp::Xor, d, a, W0, 0)
    }

    #[allow(clippy::too_many_arguments)]
    fn calc(&mut self, op: u32, es: u32, m: u32, cc: bool, d: u8, a: u8, b: u8, c: u8) {
        self.call(F::v_calc.number(), VVVV, d, a, b, how(op, es, m, cc)).c = c;
        if cc {
            self.cc_waits()
        }
    }

    pub(super) fn cc_mask(&mut self, v: u8) {
        self.vec(VOp::Movmskb, T0, v, ZERO_V, 0);
        self.is_imm(4, 4, C0, T0, 0xffff);
        self.is_imm(4, 4, C3, T0, 0);
        self.op(K::Or, 1, T1, C0, C3);
        self.opi(K::Xor, 1, C1, T1, 1);
        self.movi(C2, 0)
    }
}

const ZERO_V: u8 = V0 + 7;

fn largest(op: u32) -> u32 {
    match op {
        0xf1 | 0xf3 | 0xf5 | 0xf7 => 4,
        0xa1..=0xaf | 0xd4..=0xd7 | 0x5f => 2,
        _ => 3,
    }
}

pub(super) fn vector(l: &mut Lifter, i: I) -> Done {
    if i.b(0, 8) == 0xe6 {
        return more(l, i);
    }
    let op = i.b(40, 8);
    let (v1, v2, v3, v4) = (i.v(1), i.v(2), i.v(3), i.v(4));
    let (m32, m24, m20) = (i.b(32, 4), i.b(24, 4), i.b(20, 4));
    let es = m32;
    match op {
        0x00..=0x03 | 0x08..=0x0b => {
            let es = [0, 1, 3, 2][op as usize & 3];
            if m32 >= 16 >> es {
                return spec(l);
            }
            let e = l.rx(i);
            if op < 8 {
                l.load_from(1 << es, false, T0, e);
                l.set_element(es, v1, T0, m32)
            } else {
                l.element(es, T0, v1, m32);
                l.store_to(1 << es, T0, e)
            }
        }
        0x04 => {
            if es > 3 && es != 6 {
                return spec(l);
            }
            let e = l.rx(i);
            l.load_from(1 << (es & 3), false, T0, e);
            if es == 6 {
                l.opi(K::Shl, 8, T0, T0, 32);
            }
            l.vec(VOp::Xor, v1, v1, v1, 0);
            l.set_element(3, v1, T0, 0)
        }
        0x05 => {
            if es > 3 {
                return spec(l);
            }
            let e = l.rx(i);
            l.load_from(1 << es, false, T0, e);
            l.fill(es, v1, T0)
        }
        0x06 => {
            let e = l.rx(i);
            l.load_whole(v1, e)
        }
        0x0e => {
            let e = l.rx(i);
            l.store_whole(v1, e)
        }
        0x07 | 0x27 => {
            if m32 > 6 {
                return spec(l);
            }
            let e = l.rx(i);
            let at = l.whole(e, TA);
            let size = 64i64 << m32;
            l.opi(K::And, 8, T1, at, size - 1);
            l.movi(T2, size as u64);
            l.op(K::Sub, 8, T1, T2, T1);
            if op == 0x07 {
                l.opi(K::Sub, 8, T1, T1, 1);
                return big(l, F::v_mem, v1, at, T1, 0);
            }
            l.is_imm(3, 8, T2, T1, 16);
            l.movi(T3, 16);
            l.pick(8, T0, T2, T3, T1);
            l.low(i.r1(), T0);
            l.op(K::Mov, 1, C0, T2, ZERO);
            l.opi(K::Xor, 1, C3, T2, 1);
            l.movi(C1, 0);
            l.movi(C2, 0)
        }
        0x12 | 0x13 | 0x1a | 0x1b => {
            let wide = op & 1 == 0;
            if m32 >= if wide { 2 } else { 4 } {
                return spec(l);
            }
            let imm = i.b(20, 12) as i64 | (m32 as i64) << 13 | (wide as i64) << 16 | ((op >= 0x1a) as i64) << 17;
            return big(l, F::v_gather, v1, zr(i.b(16, 4)), v2, imm);
        }
        0x36 | 0x3e => {
            let (a, b) = (i.b(8, 4) | i.b(36, 1) << 4, i.b(12, 4) | i.b(37, 1) << 4);
            if b < a || b - a > 15 {
                return spec(l);
            }
            let (n, store) = (b - a + 1, op == 0x3e);
            let e = l.rs(i);
            let at = |k: u32| Ea { imm: e.imm + 16 * k as i64, ..e };
            let r = |k: u32| super::super::vr((a + k) as u8);
            if n > 6 {
                let from = l.whole(e, TA);
                return big(
                    l,
                    F::v_mem,
                    ZERO,
                    from,
                    ZERO,
                    2 | (store as i64) << 2 | (n as i64) << 8 | (a as i64) << 16,
                );
            }
            if store {
                if n > 1 {
                    l.op(K::Probe, 8, ZERO, e.a, (16 * n) as u8).imm = e.imm;
                }
                for k in 0..n {
                    l.store_whole(r(k), at(k))
                }
            } else {
                // load all registers before changing the first one, so that a fault leaves the state
                // unchanged
                for k in 0..n {
                    l.load_plain(W0 + k as u8, at(k))
                }
                for k in 0..n {
                    l.vec(VOp::Revb, r(k), W0 + k as u8, ZERO_V, 0)
                }
            }
        }
        0x37 | 0x3f => {
            let e = l.rs(i);
            let at = l.whole(e, TA);
            return big(l, F::v_mem, v1, at, i.r2(), if op == 0x37 { 0 } else { 4 });
        }

        0x21 | 0x22 => {
            if es > 3 {
                return spec(l);
            }
            let (b, d) = (i.b(16, 4), i.b(20, 12));
            let n = d & ((16 >> es) - 1);
            match (op, b) {
                (0x21, 0) => l.element(es, i.r1(), i.v(2), n),
                (0x21, _) => {
                    l.call(
                        F::v_get.number(),
                        arg::of(arg::R, arg::V, arg::R, arg::NO),
                        i.r1(),
                        i.v(2),
                        b as u8,
                        d as i64,
                    )
                    .sz = es as u8
                }
                (_, 0) => l.set_element(es, v1, i.r2(), n),
                _ => {
                    l.call(
                        F::v_put.number(),
                        arg::of(arg::VV, arg::R, arg::R, arg::NO),
                        v1,
                        i.r2(),
                        b as u8,
                        d as i64,
                    )
                    .sz = es as u8
                }
            }
        }
        0x62 => {
            l.vec(VOp::Fromq, v1, ZERO_V, i.b(16, 4) as u8, 0);
            l.vec(VOp::Pinsrq, v1, v1, i.r2(), 1)
        }
        0x40..=0x43 => {
            let es = [0, 1, 3, 2][op as usize & 3];
            if m32 >= 16 >> es {
                return spec(l);
            }
            l.movi(T0, i.s(16, 16) as u64);
            l.set_element(es, v1, T0, m32)
        }
        0x44 => {
            let m = i.b(16, 16);
            let v = (0..16).fold(0u128, |v, k| v << 8 | if m >> (15 - k) & 1 == 1 { 0xff } else { 0 });
            l.vector_const(v1, v)
        }
        0x45 | 0x46 => {
            if es > 3 {
                return spec(l);
            }
            let w = 8 << es;
            let one = if op == 0x45 {
                i.s(16, 16) as u64 & !0 >> (64 - w)
            } else {
                let (from, to) = (i.b(16, 8) & (w - 1), i.b(24, 8) & (w - 1));
                let bit = |k: u32| if from <= to { k >= from && k <= to } else { k >= from || k <= to };
                (0..w).fold(0, |v, k| v << 1 | bit(k) as u64)
            };
            l.vector_const(v1, (0..128 / w).fold(0, |v, _| v.checked_shl(w).unwrap_or(0) | one as u128))
        }
        0x4d => {
            let n = i.b(16, 16);
            if es > 3 || n >= 16 >> es {
                return spec(l);
            }
            l.element(es, T0, i.v(2), n);
            l.fill(es, v1, T0)
        }

        0x56 => l.vec(VOp::Mov, v1, v2, ZERO_V, 0),
        0x60 | 0x61 => {
            if es > 3 {
                return spec(l);
            }
            let k = match op {
                0x60 => [VOp::Unpcklbw, VOp::Unpcklwd, VOp::Unpckldq, VOp::Unpcklqdq],
                _ => [VOp::Unpckhbw, VOp::Unpckhwd, VOp::Unpckhdq, VOp::Unpckhqdq],
            };
            l.vec(k[es as usize], v1, v3, v2, 0)
        }
        0x77 => {
            let n = i.b(24, 8);
            if n > 15 {
                return spec(l);
            }
            l.vec(VOp::Alignr, v1, v2, v3, 16 - n as i64)
        }
        0x84 => l.vec(VOp::Shufpd, v1, v3, v2, (m32 as i64 & 1 ^ 1) | (m32 as i64 >> 2 & 1 ^ 1) << 1),
        0x94 | 0x95 | 0x97 => {
            if !(1..4).contains(&es) || op != 0x94 && m24 & !1 != 0 {
                return spec(l);
            }
            let cc = op != 0x94 && m24 & 1 == 1;
            if op == 0x97 && es < 3 && !cc {
                l.vec(if es == 1 { VOp::Packsswb } else { VOp::Packssdw }, v1, v3, v2, 0)
            } else {
                l.calc(op, es, 0, cc, v1, v2, v3, ZERO_V)
            }
        }
        0xd4..=0xd7 => {
            if es > 2 {
                return spec(l);
            }
            let from = if op & 1 == 1 {
                l.vec(VOp::Unpckhqdq, W0, v2, v2, 0);
                W0
            } else {
                v2
            };
            let k = if op < 0xd6 {
                [VOp::Movzxbw, VOp::Movzxwd, VOp::Movzxdq]
            } else {
                [VOp::Movsxbw, VOp::Movsxwd, VOp::Movsxdq]
            };
            l.vec(k[es as usize], v1, from, ZERO_V, 0)
        }

        0x68 => l.vec(VOp::And, v1, v2, v3, 0),
        0x69 => l.vec(VOp::Andn, v1, v3, v2, 0),
        0x6a => l.vec(VOp::Or, v1, v2, v3, 0),
        0x6d => l.vec(VOp::Xor, v1, v2, v3, 0),
        0x6b | 0x6c | 0x6e => {
            l.vec([VOp::Or, VOp::Xor, VOp::And, VOp::And][op as usize - 0x6b], W1, v2, v3, 0);
            l.turned(v1, W1)
        }
        0x6f => {
            l.turned(W1, v3);
            l.vec(VOp::Or, v1, v2, W1, 0)
        }
        0x8d => {
            l.vec(VOp::And, W0, v2, v4, 0);
            l.vec(VOp::Andn, W1, v4, v3, 0);
            l.vec(VOp::Or, v1, W0, W1, 0)
        }
        0xd8 => {
            l.call(F::v_test.number(), super::super::RVV, T0, v1, v2, 0);
            l.cc_from(T0)
        }

        0xf0..=0xf3 | 0xf5 | 0xf7 | 0xf8 | 0xf9 | 0xfb | 0xfc..=0xff | 0x70 | 0x73 | 0x78 | 0x7a => {
            if es > largest(op) || matches!(op, 0xf8 | 0xf9 | 0xfb) && m24 & !1 != 0 {
                return spec(l);
            }
            match plain(op, es) {
                Some(k) => l.vec(k, v1, v2, v3, 0),
                None => l.calc(op, es, 0, false, v1, v2, v3, ZERO_V),
            }
            if matches!(op, 0xf8 | 0xf9 | 0xfb) && m24 & 1 == 1 {
                l.cc_mask(v1)
            }
        }
        0x30 | 0x33 | 0x38 | 0x3a => {
            if es > 3 {
                return spec(l);
            }
            let (b, n) = (i.b(16, 4), i.b(20, 12) as i64);
            let k = match op {
                0x30 => [None, Some(VOp::Sllwi), Some(VOp::Slldi), Some(VOp::Sllqi)],
                0x38 => [None, Some(VOp::Srlwi), Some(VOp::Srldi), Some(VOp::Srlqi)],
                0x3a => [None, Some(VOp::Srawi), Some(VOp::Sradi), None],
                _ => [None; 4],
            };
            match k[es as usize] {
                Some(k) if b == 0 => l.vec(k, v1, v2, ZERO_V, n & ((8 << es) - 1)),
                _ => {
                    l.call(
                        F::v_shift.number(),
                        arg::of(arg::V, arg::V, arg::R, arg::NO),
                        v1,
                        v2,
                        zr(b),
                        how(op, es, n as u32, false),
                    );
                }
            }
        }
        0x72 => {
            if es > 3 {
                return spec(l);
            }
            l.calc(op, es, i.b(24, 8), false, v1, v2, v3, v1)
        }
        0x74 | 0x75 | 0x7c..=0x7f | 0x85 => l.calc(op, 0, 0, false, v1, v2, v3, ZERO_V),
        0x86 | 0x87 => {
            if i.b(24, 8) > 7 {
                return spec(l);
            }
            l.calc(op, 0, i.b(24, 8), false, v1, v2, v3, ZERO_V)
        }
        0x8c => l.calc(op, 0, 0, false, v1, v2, v3, v4),
        0xb4 | 0xa1..=0xa7 | 0x64..=0x67 => {
            let fits = match op {
                0x64 => es < 2,
                0x65 => es == 1 || es == 2,
                0x67 => es == 2 || es == 3,
                0x66 => true,
                _ => es <= largest(op),
            };
            if !fits {
                return spec(l);
            }
            l.calc(op, es & 3, 0, false, v1, v2, v3, ZERO_V)
        }
        0xa9..=0xaf | 0xbc | 0xb8 | 0xb9 | 0xbb | 0xbd | 0xbf => {
            let fits = match op {
                0xb8 => m20 == 3 && m24 & 3 == 0,
                0xb9 | 0xbb | 0xbd | 0xbf => m20 == 4,
                _ => m20 <= largest(op),
            };
            if !fits {
                return spec(l);
            }
            l.calc(op, m20, m24, false, v1, v2, v3, v4)
        }
        0x50 | 0x52 | 0x53 | 0x5f | 0xde | 0xdf => {
            if es > largest(op) {
                return spec(l);
            }
            match (op, es) {
                (0xdf, 0..=2) => l.vec([VOp::Absb, VOp::Absw, VOp::Absd][es as usize], v1, v2, ZERO_V, 0),
                _ => l.calc(op, es, 0, false, v1, v2, ZERO_V, ZERO_V),
            }
        }
        0xd9 | 0xdb => {
            if es > 3 {
                return spec(l);
            }
            let n = (8 >> es) - 1;
            l.element(es, T5, v1, n);
            l.element(es, T6, v2, n);
            l.compare(op == 0xdb, 1 << es, T5, Val::R(T6))
        }

        0x80 | 0x81 | 0x82 | 0x5c => {
            let right = match op {
                0x82 => true,
                0x5c => m24 & !CS == 0,
                _ => m24 & (IN | RT) == 0,
            };
            if es > 2 || !right {
                return spec(l);
            }
            l.calc(op, es, m24, m24 & CS != 0, v1, v2, if op == 0x5c { v2 } else { v3 }, ZERO_V)
        }
        0x8a => {
            if m20 > 2 {
                return spec(l);
            }
            l.calc(op, m20, m24, m24 & CS != 0, v1, v2, v3, v4)
        }
        0x8b => {
            if m20 > 2 || m24 & !ZS != 0 {
                return spec(l);
            }
            l.calc(op, m20, m24, true, v1, v2, v3, v4)
        }

        0x4a
        | 0x8e
        | 0x8f
        | 0x9e
        | 0x9f
        | 0xc0..=0xc5
        | 0xc7
        | 0xca..=0xcc
        | 0xce
        | 0xe2
        | 0xe3
        | 0xe5
        | 0xe7
        | 0xe8
        | 0xea
        | 0xeb
        | 0xee
        | 0xef => return vector_float(l, i),
        _ => return invalid(l),
    }
    Done::Next
}

fn plain(op: u32, es: u32) -> Option<VOp> {
    let all: [Option<VOp>; 4] = match op {
        0xf3 => [Some(VOp::Addb), Some(VOp::Addw), Some(VOp::Addd), Some(VOp::Addq)],
        0xf7 => [Some(VOp::Subb), Some(VOp::Subw), Some(VOp::Subd), Some(VOp::Subq)],
        0xf8 => [Some(VOp::Eqb), Some(VOp::Eqw), Some(VOp::Eqd), Some(VOp::Eqq)],
        0xfb => [Some(VOp::Gtb), Some(VOp::Gtw), Some(VOp::Gtd), Some(VOp::Gtq)],
        0xf0 => [Some(VOp::Avgb), Some(VOp::Avgw), None, None],
        0xfc => [Some(VOp::Minu8), Some(VOp::Minu16), Some(VOp::Minu32), None],
        0xfd => [Some(VOp::Maxu8), Some(VOp::Maxu16), Some(VOp::Maxu32), None],
        0xfe => [Some(VOp::Mini8), Some(VOp::Mini16), Some(VOp::Mini32), None],
        0xff => [Some(VOp::Maxi8), Some(VOp::Maxi16), Some(VOp::Maxi32), None],
        _ => [None; 4],
    };
    all.get(es as usize).copied().flatten()
}

fn more(l: &mut Lifter, i: I) -> Done {
    let op = i.b(40, 8);
    let (v1, m32) = (i.v(1), i.b(32, 4));
    match op {
        0x01..=0x03 | 0x09..=0x0b => {
            let es = [0, 1, 3, 2][op as usize & 3];
            if m32 >= 16 >> es {
                return spec(l);
            }
            let e = l.rx(i);
            if op < 8 {
                l.op(K::Load, 1 << es, T0, e.a, e.b).imm = e.imm;
                l.set_element(es, v1, T0, m32)
            } else {
                l.element(es, T0, v1, m32);
                l.op(K::Store, 1 << es, T0, e.a, e.b).imm = e.imm
            }
        }
        0x04 | 0x05 => {
            if !(1..4).contains(&m32) && (m32, op) != (6, 4) {
                return spec(l);
            }
            let e = l.rx(i);
            l.op(K::Load, 1 << (m32 & 3), T0, e.a, e.b).imm = e.imm;
            if op == 0x05 {
                l.fill(m32, v1, T0);
                return Done::Next;
            }
            if m32 == 6 {
                l.opi(K::Shl, 8, T0, T0, 32);
            }
            l.vec(VOp::Xor, v1, v1, v1, 0);
            l.set_element(3, v1, T0, 0)
        }
        0x06 | 0x07 | 0x0e | 0x0f => {
            let whole = op & 1 == 0;
            if !(1..if whole { 5 } else { 4 }).contains(&m32) {
                return spec(l);
            }
            let e = l.rx(i);
            let load = op < 8;
            if load {
                if whole && m32 < 4 {
                    l.load_whole(W0, e)
                } else {
                    l.load_plain(W0, e)
                }
            }
            let (from, to) = if load { (W0, v1) } else { (v1, W1) };
            if m32 == 4 {
                l.vec(VOp::Mov, to, from, ZERO_V, 0)
            } else {
                l.call(F::v_swap.number(), super::super::VV, to, from, 0, 0).sz = m32 as u8
            }
            if !load {
                if whole && m32 < 4 {
                    l.store_whole(W1, e)
                } else {
                    l.store_plain(W1, e)
                }
            }
        }
        0x35 | 0x3d => {
            let n = i.b(8, 8);
            if n > 15 {
                return spec(l);
            }
            let e = l.rs(i);
            let at = l.whole(e, TA);
            return big(l, F::v_mem, i.v(4), at, ZERO, if op == 0x35 { 1 } else { 5 } | (n as i64) << 8);
        }
        0x37 | 0x3f => {
            let e = l.rs(i);
            let at = l.whole(e, TA);
            return big(l, F::v_mem, i.v(4), at, i.r2(), if op == 0x37 { 1 } else { 5 });
        }
        0x34 | 0x3c | 0x49 | 0x50 | 0x52 | 0x58..=0x5b | 0x5f | 0x71 | 0x73 | 0x77..=0x7b | 0x7e => {
            return Done::NoRule
        }
        _ => return invalid(l),
    }
    Done::Next
}
