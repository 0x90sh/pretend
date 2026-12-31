//! Advanced SIMD. All instruction words are in A32 form. Registers are counted in halves, d0 to d31,
//! followed by the temporaries of the engine from 32 on.

use super::simd::*;
use super::*;
use crate::vec::VOp;

const VA: u32 = 2 * V0 as u32;
const VB: u32 = VA + 2;
const VC: u32 = VA + 4;
const VD: u32 = VA + 6;

fn by<T: Copy>(sz: u8, all: [T; 4]) -> T {
    all[sz.trailing_zeros() as usize & 3]
}

fn fill(sz: u8, v: u64) -> u64 {
    match sz {
        1 => (v & 255) * 0x0101_0101_0101_0101,
        2 => (v & 0xffff) * 0x0001_0001_0001_0001,
        4 => (v & 0xffff_ffff) * 0x0000_0001_0000_0001,
        _ => v,
    }
}

impl Cx<'_> {
    fn v_in(&mut self, d: u32, q: bool, t: u32) -> u8 {
        let v = (d / 2) as u8;
        if q || d % 2 == 0 {
            return v;
        }
        let t = (t / 2) as u8;
        self.vop(VOp::Movhlps, t, v, v, 0);
        t
    }

    fn v_to(&self, d: u32, q: bool) -> u8 {
        if q && self.c == ZERO {
            (d / 2) as u8
        } else {
            (VD / 2) as u8
        }
    }

    fn v_out(&mut self, d: u32, q: bool, t: u8) -> Done {
        let v = (d / 2) as u8;
        if self.c != ZERO {
            for i in 0..1 + q as u32 {
                self.vop(VOp::Pextrq, T0 + 4, t, t, i as i64);
                self.put_d(d + i, T0 + 4)
            }
        } else if q {
            if v != t {
                self.vop(VOp::Mov, v, t, t, 0)
            }
        } else if d % 2 == 0 {
            self.vop(VOp::Movsd, v, v, t, 0)
        } else {
            self.vop(VOp::Unpcklqdq, v, v, t, 0)
        }
        Done::Next
    }

    fn v2(&mut self, v: VOp, d: u32, a: u32, b: u32, q: bool) -> Done {
        let (a, b, t) = (self.v_in(a, q, VA), self.v_in(b, q, VB), self.v_to(d, q));
        self.vop(v, t, a, b, 0);
        self.v_out(d, q, t)
    }

    fn ones(&mut self, t: u32) -> u8 {
        let t = (t / 2) as u8;
        self.vop(VOp::Eqd, t, t, t, 0);
        t
    }

    fn zeros(&mut self, t: u32) -> u8 {
        let t = (t / 2) as u8;
        self.vop(VOp::Xor, t, t, t, 0);
        t
    }

    fn v_not(&mut self, d: u32, q: bool, t: u8) -> Done {
        let (o, r) = (self.ones(VC), self.v_to(d, q));
        self.vop(VOp::Xor, r, t, o, 0);
        self.v_out(d, q, r)
    }

    fn v_fill(&mut self, d: u32, q: bool, v: u64) {
        self.l.movi(T0, v);
        self.put_d(d, T0);
        if q {
            self.put_d(d + 1, T0)
        }
    }

    fn spread(&mut self, sz: u8, m: u32, i: u32, t: u32) {
        let (v, i, to) = ((m / 2) as u8, i + m % 2 * 8 / sz as u32, (t / 2) as u8);
        if sz == 4 {
            return self.vop(VOp::Shufd, to, v, v, i as i64 * 0x55);
        }
        self.vop(VOp::Srldq, to, v, v, (i * sz as u32) as i64);
        self.vop(if sz == 1 { VOp::Dupb } else { VOp::Dupw }, to, to, to, 0)
    }

    fn nf(&mut self, f: F, sz: u8, d: (u32, bool), a: u32, b: u32, imm: i64) -> Done {
        let at = |i: u32| (i % 2 * 2) as i64;
        let imm = imm | at(d.0) << 8 | at(a) << 10 | at(b) << 12 | if d.1 { Q } else { 0 };
        self.fun(f, arg::of(arg::VV, arg::V, arg::V, arg::NO), (d.0 / 2) as u8, (a / 2) as u8, (b / 2) as u8, imm).sz =
            sz;
        Done::Next
    }

    #[allow(clippy::too_many_arguments)]
    fn three(&mut self, k: Three, sz: u8, d: u32, a: u32, b: u32, q: bool, u: bool) -> Done {
        self.nf(F::n_three, sz, (d, q), a, b, k as i64 | if u { UNSIGNED } else { 0 })
    }

    fn floats(&mut self, k: Floats, sz: u8, d: u32, a: u32, b: u32, q: bool) -> Done {
        self.nf(F::n_floats, sz, (d, q), a, b, k as i64)
    }

    #[allow(clippy::too_many_arguments)]
    fn one(&mut self, k: One, sz: u8, d: u32, m: u32, q: bool, u: bool, n: u32) -> Done {
        self.nf(F::n_one, sz, (d, q), m, m, k as i64 | if u { UNSIGNED } else { 0 } | (n as i64) << 16)
    }

    fn hash(&mut self, k: Hash, d: u32, n: u32, m: u32) -> Done {
        self.nf(F::n_hash, 16, (d, true), n, m, k as i64)
    }

    pub fn neon(&mut self, w: u32) -> Done {
        if self.is_m() || self.l.feat & feat::NO_FP != 0 {
            return self.undef();
        }
        self.fp_ready();
        let (d, n, m) = (vnum(w >> 12, w >> 22, 8), vnum(w >> 16, w >> 7, 8), vnum(w, w >> 5, 8));
        let (u, q, size, op) = (w >> 24 & 1 == 1, w >> 6 & 1 == 1, w >> 20 & 3, w >> 8 & 15);
        if w >> 23 & 1 == 0 {
            if q && (d | n | m) & 1 == 1 {
                return self.undef();
            }
            return self.n_same(op << 1 | w >> 4 & 1, u, size, q, d, n, m);
        }
        if w >> 4 & 1 == 1 {
            return self.n_shift(w, u, q, d, m);
        }
        if size < 3 {
            return if q { self.n_by_lane(w, op, u, size, d, n) } else { self.n_wide(op, u, 1 << size, d, n, m) };
        }
        if !u {
            if q && (d | n | m) & 1 == 1 || !q && op > 7 {
                return self.undef();
            }
            let t = self.v_to(d, q);
            if q {
                self.vop(VOp::Alignr, t, (m / 2) as u8, (n / 2) as u8, op as i64);
            } else {
                let (a, b, x) = (self.v_in(n, false, VA), self.v_in(m, false, VB), (VC / 2) as u8);
                self.vop(VOp::Unpcklqdq, x, a, b, 0);
                self.vop(VOp::Srldq, t, x, x, op as i64);
            }
            return self.v_out(d, q, t);
        }
        match op {
            0..=7 => self.n_misc(w, q, d, m),
            8..=11 => {
                let count = (op & 3) + 1;
                if n + count > 32 {
                    return self.undef();
                }
                self.big(F::n_table, ZERO, ZERO, ZERO, (d | n << 6 | m << 12 | count << 18 | (q as u32) << 21) as i64);
                Done::Next
            }
            12 if w >> 7 & 1 == 0 => {
                let k = w >> 16 & 15;
                if k & 7 == 0 || q && d & 1 == 1 {
                    return self.undef();
                }
                let sz = 1 << k.trailing_zeros();
                self.spread(sz, m, k >> (k.trailing_zeros() + 1), VA);
                self.v_out(d, q, (VA / 2) as u8)
            }
            _ => self.undef(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn n_same(&mut self, op: u32, u: bool, size: u32, q: bool, d: u32, n: u32, m: u32) -> Done {
        use VOp::*;
        let sz = 1u8 << size;
        let f = if size & 1 == 1 { 2 } else { 4 };
        let second = size & 2 == 2;
        let long = size == 3;
        match op {
            0 | 2 | 4 | 12..=15 | 18 if long => self.undef(),
            0 => self.three(Three::Hadd, sz, d, n, m, q, u),
            2 if u && size < 2 => self.v2(if size == 0 { Avgb } else { Avgw }, d, n, m, q),
            2 => self.three(Three::Rhadd, sz, d, n, m, q, u),
            4 => self.three(Three::Hsub, sz, d, n, m, q, u),
            1 => self.three(Three::Qadd, sz, d, n, m, q, u),
            5 => self.three(Three::Qsub, sz, d, n, m, q, u),
            3 => match (u, size) {
                (false, 0) => self.v2(And, d, n, m, q),
                (false, 1) => self.v2(Andn, d, m, n, q),
                (false, 2) if n == m => {
                    let t = self.v_in(m, q, VA);
                    self.v_out(d, q, t)
                }
                (false, 2) => self.v2(Or, d, n, m, q),
                (false, _) => {
                    let (o, a, b, t) = (self.ones(VC), self.v_in(n, q, VA), self.v_in(m, q, VB), self.v_to(d, q));
                    let x = (VC / 2) as u8;
                    self.vop(Xor, x, b, o, 0);
                    self.vop(Or, t, a, x, 0);
                    self.v_out(d, q, t)
                }
                (true, 0) => self.v2(Xor, d, n, m, q),
                (true, _) => {
                    let (ask, yes, no) = [(d, n, m), (m, n, d), (m, d, n)][size as usize - 1];
                    let (ask, yes, no) = (self.v_in(ask, q, VA), self.v_in(yes, q, VB), self.v_in(no, q, VC));
                    let (x, t) = ((VC / 2) as u8 + 2, self.v_to(d, q));
                    self.vop(And, x, ask, yes, 0);
                    self.vop(Andn, (VC / 2) as u8, ask, no, 0);
                    self.vop(Or, t, x, (VC / 2) as u8, 0);
                    self.v_out(d, q, t)
                }
            },
            6 | 7 if long => self.undef(),
            6 if !u => self.v2(by(sz, [Gtb, Gtw, Gtd, Gtq]), d, n, m, q),
            7 if !u => {
                let (a, b, x) = (self.v_in(n, q, VA), self.v_in(m, q, VB), (VD / 2) as u8);
                self.vop(by(sz, [Gtb, Gtw, Gtd, Gtq]), x, b, a, 0);
                self.v_not(d, q, x)
            }
            6 | 7 => {
                let (a, b, x) = (self.v_in(n, q, VA), self.v_in(m, q, VB), (VD / 2) as u8);
                self.vop(
                    by(sz, if op == 6 { [Minu8, Minu16, Minu32, Minu32] } else { [Maxu8, Maxu16, Maxu32, Maxu32] }),
                    x,
                    a,
                    b,
                    0,
                );
                self.vop(by(sz, [Eqb, Eqw, Eqd, Eqq]), x, x, a, 0);
                if op == 6 {
                    self.v_not(d, q, x)
                } else {
                    self.v_out(d, q, x)
                }
            }
            8..=11 => {
                self.three([Three::Shl, Three::Qshl, Three::Rshl, Three::Qrshl][op as usize - 8], sz, d, m, n, q, u)
            }
            12 | 13 => self.v2(self.best(op == 12, u, sz), d, n, m, q),
            14 | 15 => {
                let x = self.apart(sz, u, n, m, q);
                if op == 14 {
                    return self.v_out(d, q, x);
                }
                let (a, t) = (self.v_in(d, q, VA), self.v_to(d, q));
                self.vop(by(sz, [Addb, Addw, Addd, Addq]), t, a, x, 0);
                self.v_out(d, q, t)
            }
            16 => {
                self.v2(if u { by(sz, [Subb, Subw, Subd, Subq]) } else { by(sz, [Addb, Addw, Addd, Addq]) }, d, n, m, q)
            }
            17 if long => self.undef(),
            17 if u => self.v2(by(sz, [Eqb, Eqw, Eqd, Eqq]), d, n, m, q),
            17 => {
                let (a, b, x) = (self.v_in(n, q, VA), self.v_in(m, q, VB), (VD / 2) as u8);
                self.vop(And, x, a, b, 0);
                let o = self.zeros(VC);
                self.vop(by(sz, [Eqb, Eqw, Eqd, Eqq]), x, x, o, 0);
                self.v_not(d, q, x)
            }
            18 => {
                if size == 0 {
                    return self.three(if u { Three::Mls } else { Three::Mla }, sz, d, n, m, q, u);
                }
                self.mul_add(sz, u, d, n, m, q)
            }
            19 if u => {
                if size == 0 {
                    self.three(Three::Pmul, 1, d, n, m, q, true)
                } else {
                    self.undef()
                }
            }
            19 if long => self.undef(),
            19 if size == 0 => self.three(Three::Mul, 1, d, n, m, q, true),
            19 => self.v2(if size == 1 { Mullw } else { Mulld }, d, n, m, q),
            20 | 21 if q || long => self.undef(),
            20 => self.three(Three::Pmax, sz, d, n, m, q, u),
            21 => self.three(Three::Pmin, sz, d, n, m, q, u),
            22 if size == 0 || long => self.undef(),
            25 if u && (size == 0 || long) => self.undef(),
            22 => self.three(if u { Three::Qrdmulh } else { Three::Qdmulh }, sz, d, n, m, q, false),
            23 if u && (size == 0 || long) => self.undef(),
            23 if u => self.three(Three::Qrdmlah, sz, d, n, m, q, false),
            23 if q || long => self.undef(),
            23 => self.three(Three::Padd, sz, d, n, m, q, false),
            24 => {
                let k = match (u, size) {
                    (false, _) => [Hash::Sha1c, Hash::Sha1p, Hash::Sha1m, Hash::Sha1su0][size as usize],
                    (true, 0..=2) => [Hash::Sha256h, Hash::Sha256h2, Hash::Sha256su1][size as usize],
                    _ => return self.undef(),
                };
                if q {
                    self.hash(k, d, n, m)
                } else {
                    self.undef()
                }
            }
            25 if u => self.three(Three::Qrdmlsh, sz, d, n, m, q, false),
            _ => self.n_float(op, u, second, f, q, d, n, m),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn n_float(&mut self, op: u32, u: bool, second: bool, f: u8, q: bool, d: u32, n: u32, m: u32) -> Done {
        use Floats::*;
        let k = match (op, u, second) {
            (25, false, _) => [Fma, Fms][second as usize],
            (26, false, _) => [Add, Sub][second as usize],
            (26, true, false) if !q => Padd,
            (26, true, true) => Abd,
            (27, false, _) => [Mla, Mls][second as usize],
            (27, true, false) => Mul,
            (28, false, false) => Eq,
            (28, true, _) => [Ge, Gt][second as usize],
            (29, true, _) => [Age, Agt][second as usize],
            (30, false, _) => [Max, Min][second as usize],
            (30, true, _) if !q => [Pmax, Pmin][second as usize],
            (31, false, _) => [Recps, Rsqrts][second as usize],
            (31, true, _) => [Maxnm, Minnm][second as usize],
            _ => return self.undef(),
        };
        self.floats(k, f, d, n, m, q)
    }

    fn best(&self, max: bool, u: bool, sz: u8) -> VOp {
        use VOp::*;
        by(
            sz,
            match (max, u) {
                (true, true) => [Maxu8, Maxu16, Maxu32, Maxu32],
                (true, false) => [Maxi8, Maxi16, Maxi32, Maxi32],
                (false, true) => [Minu8, Minu16, Minu32, Minu32],
                (false, false) => [Mini8, Mini16, Mini32, Mini32],
            },
        )
    }

    fn apart(&mut self, sz: u8, u: bool, n: u32, m: u32, q: bool) -> u8 {
        use VOp::*;
        let (a, b, x, y) = (self.v_in(n, q, VA), self.v_in(m, q, VB), (VD / 2) as u8, (VC / 2) as u8);
        self.vop(self.best(true, u, sz), y, a, b, 0);
        self.vop(self.best(false, u, sz), x, a, b, 0);
        self.vop(by(sz, [Subb, Subw, Subd, Subq]), x, y, x, 0);
        x
    }

    fn mul_add(&mut self, sz: u8, minus: bool, d: u32, n: u32, m: u32, q: bool) -> Done {
        use VOp::*;
        let (a, b, x) = (self.v_in(n, q, VA), self.v_in(m, q, VB), (VD / 2) as u8 + 1);
        self.vop(if sz == 2 { Mullw } else { Mulld }, x, a, b, 0);
        let (o, t) = (self.v_in(d, q, VC), self.v_to(d, q));
        self.vop(if minus { by(sz, [Subb, Subw, Subd, Subq]) } else { by(sz, [Addb, Addw, Addd, Addq]) }, t, o, x, 0);
        self.v_out(d, q, t)
    }

    fn widen(&mut self, sz: u8, u: bool, m: u32, t: u32) -> u8 {
        use VOp::*;
        let (v, t) = (self.v_in(m, false, t), (t / 2) as u8);
        self.vop(
            by(sz, if u { [Movzxbw, Movzxwd, Movzxdq, Movzxdq] } else { [Movsxbw, Movsxwd, Movsxdq, Movsxdq] }),
            t,
            v,
            v,
            0,
        );
        t
    }

    fn wide_mull(&mut self, sz: u8, u: bool, n: u32, m: u32) -> u8 {
        let x = (VC / 2) as u8;
        if sz < 4 {
            let (a, b) = (self.widen(sz, u, n, VA), self.widen(sz, u, m, VB));
            self.vop(if sz == 1 { VOp::Mullw } else { VOp::Mulld }, x, a, b, 0);
            return x;
        }
        let (a, b) = (self.v_in(n, false, VA), self.v_in(m, false, VB));
        let (ta, tb) = ((VA / 2) as u8, (VB / 2) as u8);
        // VMULL takes its operands from the even lanes
        self.vop(VOp::Shufd, ta, a, a, 0x50);
        self.vop(VOp::Shufd, tb, b, b, 0x50);
        self.vop(if u { VOp::Muludq } else { VOp::Muldq }, x, ta, tb, 0);
        x
    }

    fn n_wide(&mut self, op: u32, u: bool, sz: u8, d: u32, n: u32, m: u32) -> Done {
        use VOp::*;
        let (add, sub) = (by(2 * sz, [Addb, Addw, Addd, Addq]), by(2 * sz, [Subb, Subw, Subd, Subq]));
        let narrow = matches!(op, 4 | 6);
        if !narrow && d & 1 == 1 || (narrow || matches!(op, 1 | 3)) && n & 1 == 1 || narrow && m & 1 == 1 {
            return self.undef();
        }
        match op {
            0..=3 => {
                let a = if op & 1 == 0 { self.widen(sz, u, n, VA) } else { (n / 2) as u8 };
                let (b, t) = (self.widen(sz, u, m, VB), self.v_to(d, true));
                self.vop(if op < 2 { add } else { sub }, t, a, b, 0);
                self.v_out(d, true, t)
            }
            4 | 6 => {
                let k =
                    [[Narrow::Addhn, Narrow::Raddhn], [Narrow::Subhn, Narrow::Rsubhn]][(op == 6) as usize][u as usize];
                self.nf(F::n_narrow, sz, (d, false), n, m, k as i64)
            }
            5 | 7 => {
                let x = self.apart(sz, u, n, m, false);
                let x = self.widen(sz, true, 2 * x as u32, VC);
                if op == 7 {
                    return self.v_out(d, true, x);
                }
                let t = self.v_to(d, true);
                self.vop(add, t, (d / 2) as u8, x, 0);
                self.v_out(d, true, t)
            }
            8 | 10 | 12 => {
                let x = self.wide_mull(sz, u, n, m);
                if op == 12 {
                    return self.v_out(d, true, x);
                }
                let t = self.v_to(d, true);
                self.vop(if op == 8 { add } else { sub }, t, (d / 2) as u8, x, 0);
                self.v_out(d, true, t)
            }
            9 | 11 | 13 if !u && sz > 1 => {
                let k = [Long::Qdmlal, Long::Qdmlsl, Long::Qdmull][(op as usize - 9) / 2];
                self.nf(F::n_long, sz, (d, true), n, m, k as i64)
            }
            14 if !u && sz == 1 => self.nf(F::n_long, sz, (d, true), n, m, Long::Pmull as i64),
            14 if !u && sz == 4 => {
                let (a, b, t) = (self.v_in(n, false, VA), self.v_in(m, false, VB), self.v_to(d, true));
                self.vop(Clmul, t, a, b, 0);
                self.v_out(d, true, t)
            }
            _ => self.undef(),
        }
    }

    fn n_by_lane(&mut self, w: u32, op: u32, q: bool, size: u32, d: u32, n: u32) -> Done {
        let (vm, h, k) = (w & 15, w >> 5 & 1, w >> 8 & 3);
        let is_long = matches!(op, 2 | 3 | 6 | 7 | 10 | 11);
        let float = matches!(op, 1 | 5 | 9);
        if size == 0 || !is_long && q && (d | n) & 1 == 1 || is_long && d & 1 == 1 || k == 3 && is_long && q {
            return self.undef();
        }
        let sz = 1u8 << size;
        let t = VD + 4;
        if size == 1 {
            self.spread(2, vm & 7, h << 1 | vm >> 3, t)
        } else {
            self.spread(4, vm, h, t)
        }
        match op {
            0 | 4 => self.mul_add(sz, op == 4, d, n, t, q),
            8 => self.v2(if sz == 2 { VOp::Mullw } else { VOp::Mulld }, d, n, t, q),
            _ if float => self.floats([Floats::Mla, Floats::Mls, Floats::Mul][op as usize / 4], sz, d, n, t, q),
            _ if is_long => self.n_wide([8, 9, 8, 8, 10, 11, 8, 8, 12, 13][op as usize - 2], q, sz, d, n, t),
            _ => self.three(
                [Three::Qdmulh, Three::Qrdmulh, Three::Qrdmlah, Three::Qrdmlsh][op as usize - 12],
                sz,
                d,
                n,
                t,
                q,
                false,
            ),
        }
    }

    fn n_shift(&mut self, w: u32, u: bool, q: bool, d: u32, m: u32) -> Done {
        use VOp::*;
        let (imm, op, wide) = (w >> 16 & 63, w >> 8 & 15, w >> 7 & 1 == 1);
        if !wide && imm < 8 {
            return self.n_number(w, q, d);
        }
        let sz: u8 = if wide { 8 } else { 1 << (31 - imm.leading_zeros() - 3) };
        let bits = sz as u32 * 8;
        let (right, left) = if wide { (64 - imm, imm) } else { (2 * bits - imm, imm - bits) };
        if op < 8 {
            if q && (d | m) & 1 == 1 {
                return self.undef();
            }
            let logic = u || op == 5;
            let v = match sz {
                2 if op == 5 => Some(Sllwi),
                2 => Some(if logic { Srlwi } else { Srawi }),
                4 if op == 5 => Some(Slldi),
                4 => Some(if logic { Srldi } else { Sradi }),
                8 if op == 5 => Some(Sllqi),
                8 if logic => Some(Srlqi),
                _ => None,
            };
            let n = if op == 5 { left } else { right };
            if let (0 | 1, Some(v)) | (5, Some(v)) = (op, v) {
                if op != 5 || !u {
                    let (a, x) = (self.v_in(m, q, VA), if op == 1 { (VD / 2) as u8 } else { self.v_to(d, q) });
                    self.vop(v, x, a, a, n as i64);
                    if op != 1 {
                        return self.v_out(d, q, x);
                    }
                    let (a, t) = (self.v_in(d, q, VB), self.v_to(d, q));
                    self.vop(by(sz, [Addb, Addw, Addd, Addq]), t, a, x, 0);
                    return self.v_out(d, q, t);
                }
            }
            let k = match (op, u) {
                (0, _) => One::Shr,
                (1, _) => One::Sra,
                (2, _) => One::Rshr,
                (3, _) => One::Rsra,
                (4, true) => One::Sri,
                (5, false) => One::Shl,
                (5, true) => One::Sli,
                (6, true) => One::Qshlu,
                (7, _) => One::Qshl,
                _ => return self.undef(),
            };
            return self.one(k, sz, d, m, q, u, if op < 5 { right } else { left });
        }
        if wide {
            return self.undef();
        }
        match (op, q) {
            (8 | 9, _) => {
                if m & 1 == 1 || sz > 4 {
                    return self.undef();
                }
                let k = match (op, u, q) {
                    (8, false, false) => {
                        let (a, x) = ((m / 2) as u8, (VA / 2) as u8);
                        self.vop(by(sz, [Srlwi, Srldi, Srlqi, Srlqi]), x, a, a, right as i64);
                        return self.shorten(sz, d, x);
                    }
                    (8, false, true) => Narrow::Rshrn,
                    (8, true, false) => Narrow::Qshrun,
                    (8, true, true) => Narrow::Qrshrun,
                    (_, _, false) => Narrow::Qshrn,
                    _ => Narrow::Qrshrn,
                };
                let sign = if u && op == 9 { UNSIGNED } else { 0 };
                self.nf(F::n_narrow, sz, (d, false), m, m, k as i64 | sign | (right as i64) << 16)
            }
            (10, false) => {
                if d & 1 == 1 {
                    return self.undef();
                }
                let x = self.widen(sz, u, m, VA);
                if left > 0 {
                    self.vop(by(sz, [Sllwi, Slldi, Sllqi, Sllqi]), x, x, x, left as i64)
                }
                self.v_out(d, true, x)
            }
            (12..=15, _) => {
                let f: u8 = if op < 14 { 2 } else { 4 };
                let point = if f == 2 { 32 - (imm & 31) } else { 64 - imm };
                if q && (d | m) & 1 == 1 || f == 2 && imm < 48 || imm < 32 {
                    return self.undef();
                }
                let (k, how) = if op & 1 == 0 { (Float::FromInt, 0) } else { (Float::ToInt, 5) };
                let point = if f == 2 { 64 - imm } else { point };
                self.n_f(k, f, d, m, q, u, how | point << 8)
            }
            _ => self.undef(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn n_f(&mut self, k: Float, sz: u8, d: u32, m: u32, q: bool, u: bool, n: u32) -> Done {
        self.nf(F::n_float, sz, (d, q), m, m, k as i64 | if u { UNSIGNED } else { 0 } | (n as i64) << 16)
    }

    fn shorten(&mut self, sz: u8, d: u32, x: u8) -> Done {
        use VOp::*;
        match sz {
            1 => {
                self.vop(Sllwi, x, x, x, 8);
                self.vop(Srlwi, x, x, x, 8);
                self.vop(Packuswb, x, x, x, 0)
            }
            2 => {
                self.vop(Slldi, x, x, x, 16);
                self.vop(Sradi, x, x, x, 16);
                self.vop(Packssdw, x, x, x, 0)
            }
            _ => self.vop(Shufd, x, x, x, 8),
        }
        self.v_out(d, false, x)
    }

    fn n_number(&mut self, w: u32, q: bool, d: u32) -> Done {
        let (mode, op) = (w >> 8 & 15, w >> 5 & 1 == 1);
        let v = (w >> 17 & 128 | w >> 12 & 112 | w & 15) as u64;
        if q && d & 1 == 1 || mode == 15 && op {
            return self.undef();
        }
        let n = match mode {
            0..=7 => fill(4, v << (4 * (mode & 6))),
            8..=11 => fill(2, v << (4 * (mode & 2))),
            12 => fill(4, v << 8 | 255),
            13 => fill(4, v << 16 | 0xffff),
            14 if op => (0..8).fold(0, |r, i| r | if v >> i & 1 == 1 { 255 << (8 * i) } else { 0 }),
            14 => fill(1, v),
            _ => fill(4, expand_f(v as u32, crate::soft::S)),
        };
        if mode < 12 && mode & 1 == 1 {
            for i in 0..1 + q as u32 {
                self.get_d(T0, d + i);
                self.l.movi(T1, if op { !n } else { n });
                self.l.op(if op { K::And } else { K::Or }, 8, T0, T0, T1);
                self.put_d(d + i, T0)
            }
            return Done::Next;
        }
        self.v_fill(d, q, if op && mode != 14 { !n } else { n });
        Done::Next
    }

    fn n_misc(&mut self, w: u32, q: bool, d: u32, m: u32) -> Done {
        use VOp::*;
        let (size, a, b) = (w >> 18 & 3, w >> 16 & 3, w >> 7 & 15);
        let sz = 1u8 << size;
        let even = !q || (d | m) & 1 == 0;
        let f = if size == 1 { 2 } else { 4 };
        let is_float = matches!(size, 1 | 2);
        match (a, b) {
            (0, 0..=2) => {
                if size + b >= 3 || !even {
                    return self.undef();
                }
                self.reverse(sz, 8 >> b, d, m, q)
            }
            (0, 4 | 5) | (0, 12 | 13) if size < 3 && even => {
                self.one(if b < 8 { One::Paddl } else { One::Padal }, sz, d, m, q, b & 1 == 1, 0)
            }
            (0, 6 | 7) if size == 0 && (d | m) & 1 == 0 => {
                let (d, m, x, t) = ((d / 2) as u8, (m / 2) as u8, (VA / 2) as u8, self.v_to(d, true));
                let o = self.zeros(VC);
                match (b, q) {
                    (6, dec) => {
                        self.vop(Xor, x, d, m, 0);
                        self.vop(if dec { Aesdeclast } else { Aesenclast }, t, x, o, 0)
                    }
                    (_, false) => {
                        // AESDECLAST cancels ShiftRows and SubBytes of the AESENC after it, which
                        // leaves only MixColumns
                        self.vop(Aesdeclast, x, m, o, 0);
                        self.vop(Aesenc, t, x, o, 0)
                    }
                    _ => self.vop(Aesimc, t, m, m, 0),
                }
                self.v_out(2 * d as u32, true, t)
            }
            (0, 8 | 9) if size < 3 && even => self.one(if b == 8 { One::Cls } else { One::Clz }, sz, d, m, q, false, 0),
            (0, 10) if size == 0 && even => self.one(One::Cnt, 1, d, m, q, true, 0),
            (0, 11) if size == 0 && even => {
                let v = self.v_in(m, q, VA);
                self.v_not(d, q, v)
            }
            (0, 14 | 15) if size < 3 && even => {
                self.one(if b == 14 { One::Qabs } else { One::Qneg }, sz, d, m, q, false, 0)
            }
            (1, 5) if size == 2 && q && (d | m) & 1 == 0 => self.hash(Hash::Sha1h, d, d, m),
            (1, 0..=4) if size < 3 && even => {
                let gt = by(sz, [Gtb, Gtw, Gtd, Gtq]);
                let (v, o, x) = (self.v_in(m, q, VA), self.zeros(VB), (VD / 2) as u8);
                match b {
                    0 | 3 => self.vop(gt, x, v, o, 0),
                    1 | 4 => self.vop(gt, x, o, v, 0),
                    _ => self.vop(by(sz, [Eqb, Eqw, Eqd, Eqq]), x, v, o, 0),
                }
                if matches!(b, 1 | 3) {
                    self.v_not(d, q, x)
                } else {
                    self.v_out(d, q, x)
                }
            }
            (1, 6) if size < 3 && even => {
                let (v, t) = (self.v_in(m, q, VA), self.v_to(d, q));
                self.vop(by(sz, [Absb, Absw, Absd, Absd]), t, v, v, 0);
                self.v_out(d, q, t)
            }
            (1, 7) if size < 3 && even => {
                let (v, o, t) = (self.v_in(m, q, VA), self.zeros(VB), self.v_to(d, q));
                self.vop(by(sz, [Subb, Subw, Subd, Subq]), t, o, v, 0);
                self.v_out(d, q, t)
            }
            (1, 8..=12) if is_float && even => {
                let k = [Float::Gt0, Float::Ge0, Float::Eq0, Float::Le0, Float::Lt0][b as usize - 8];
                self.n_f(k, f, d, m, q, false, 0)
            }
            (1, 14 | 15) if is_float && even => {
                let top = fill(f, 1 << (8 * f as u32 - 1));
                for i in 0..1 + q as u32 {
                    self.get_d(T0 + 2 * i as u8, m + i);
                    self.l.movi(T1, if b == 14 { !top } else { top });
                    self.l.op(if b == 14 { K::And } else { K::Xor }, 8, T0 + 2 * i as u8, T0 + 2 * i as u8, T1);
                }
                self.put_d(d, T0);
                if q {
                    self.put_d(d + 1, T0 + 2)
                }
                Done::Next
            }
            (2, 0) if size == 0 && even => {
                for i in 0..1 + q as u32 {
                    self.get_d(T0, d + i);
                    self.get_d(T1, m + i);
                    self.put_d(d + i, T1);
                    self.put_d(m + i, T0)
                }
                Done::Next
            }
            (2, 1..=3) if size < 3 && even && (b == 1 || q || size < 2) => {
                let k = [Mix::Trn, Mix::Uzp, Mix::Zip][b as usize - 1];
                if k == Mix::Zip && q {
                    let (a, b) = ((d / 2) as u8, (m / 2) as u8);
                    let (lo, hi) = by(
                        sz,
                        [(Unpcklbw, Unpckhbw), (Unpcklwd, Unpckhwd), (Unpckldq, Unpckhdq), (Unpckldq, Unpckhdq)],
                    );
                    self.vop(lo, (VA / 2) as u8, a, b, 0);
                    self.vop(hi, (VB / 2) as u8, a, b, 0);
                } else {
                    for (i, t) in [VA, VB].into_iter().enumerate() {
                        let c = std::mem::replace(&mut self.c, ZERO);
                        self.nf(F::n_mix, sz, (t, q), d, m, k as i64 | (i as i64) << 16);
                        self.c = c
                    }
                }
                self.v_out(d, q, (VA / 2) as u8);
                self.v_out(m, q, (VB / 2) as u8)
            }
            (2, 4) if size < 3 && !q && m & 1 == 0 => {
                let x = (VA / 2) as u8;
                self.vop(Mov, x, (m / 2) as u8, (m / 2) as u8, 0);
                self.shorten(sz, d, x)
            }
            (2, 4 | 5) if size < 3 && m & 1 == 0 => {
                let k = if b == 4 { Narrow::Qshrun } else { Narrow::Qshrn };
                self.nf(F::n_narrow, sz, (d, false), m, m, k as i64 | if b == 5 && q { UNSIGNED } else { 0 })
            }
            (2, 6) if size < 3 && !q && d & 1 == 0 => {
                let x = self.widen(sz, true, m, VA);
                self.vop(by(sz, [Sllwi, Slldi, Sllqi, Sllqi]), x, x, x, 8 * sz as i64);
                self.v_out(d, true, x)
            }
            (2, 7) if size == 2 && (d | m) & 1 == 0 => {
                self.hash(if q { Hash::Sha256su0 } else { Hash::Sha1su1 }, d, d, m)
            }
            (2, 8..=11 | 13 | 15) if is_float && even => {
                let how = match b {
                    8 => 1,
                    9 => 1 | 8,
                    10 => 0,
                    11 => 5,
                    13 => 3,
                    _ => 2,
                };
                self.n_f(Float::Rint, f, d, m, q, false, how)
            }
            (2, 12) if size == 1 && !q && m & 1 == 0 => self.nf(F::n_change, 4, (d, false), m, m, 0),
            (2, 12) if size == 1 && m & 1 == 0 && self.c == ZERO => Done::NoRule,
            (2, 14) if size == 1 && !q && d & 1 == 0 => self.nf(F::n_change, 4, (d, true), m, m, 1 << 16),
            (3, 0..=7) if is_float && even => self.n_f(Float::ToInt, f, d, m, q, b & 1 == 1, b >> 1),
            (3, 8 | 9) if size == 2 && even => {
                self.one(if b == 8 { One::Recpe } else { One::Rsqrte }, 4, d, m, q, true, 0)
            }
            (3, 10 | 11) if is_float && even => {
                self.n_f(if b == 10 { Float::Recpe } else { Float::Rsqrte }, f, d, m, q, false, 0)
            }
            (3, 12 | 13) if is_float && even => self.n_f(Float::FromInt, f, d, m, q, b == 13, 0),
            (3, _) if is_float && even => self.n_f(Float::ToInt, f, d, m, q, b == 15, 5),
            _ => self.undef(),
        }
    }

    fn reverse(&mut self, sz: u8, group: u8, d: u32, m: u32, q: bool) -> Done {
        use VOp::*;
        let (mut v, t) = (self.v_in(m, q, VA), self.v_to(d, q));
        if sz == 1 {
            let (x, y) = ((VB / 2) as u8, (VC / 2) as u8);
            self.vop(Sllwi, x, v, v, 8);
            self.vop(Srlwi, y, v, v, 8);
            self.vop(Or, t, x, y, 0);
            v = t
        }
        match (group, sz) {
            (8, 4) => self.vop(Shufd, t, v, v, 0xb1),
            (4 | 8, _) => {
                let n = if group == 8 { 0x1b } else { 0xb1 };
                self.vop(Shuflw, t, v, v, n);
                self.vop(Shufhw, t, t, t, n)
            }
            _ => {}
        }
        self.v_out(d, q, t)
    }

    pub fn neon_more(&mut self, w: u32) -> Done {
        if self.l.feat & feat::NO_FP != 0 {
            return self.undef();
        }
        let (d, n, m) = (vnum(w >> 12, w >> 22, 8), vnum(w >> 16, w >> 7, 8), vnum(w, w >> 5, 8));
        let (q, b4, cp) = (w >> 6 & 1 == 1, w >> 4 & 1, w >> 8 & 15);
        let (b20, b23) = (w >> 20 & 1, w >> 23 & 1);
        let lane = w >> 24 & 2 == 2;
        let odd = |all: u32| q && all & 1 == 1;
        let vm = w & 15;
        self.fp_ready();
        match (cp, lane) {
            (13, false) if w >> 23 & 3 == 0 && w >> 20 & 3 == 2 && !odd(d | n | m) => {
                self.nf(F::n_dot, 4, (d, q), n, m, (b4 as i64 * 3) << 16)
            }
            (13, true) if w >> 23 & 1 == 0 && w >> 20 & 3 == 2 && !odd(d | n) => {
                self.spread(4, vm, w >> 5 & 1, VA);
                self.nf(F::n_dot, 4, (d, q), n, VA, (b4 as i64 * 3) << 16)
            }
            (8, true) if b4 == 0 && !odd(d | n) => {
                let (turn, m5) = ((w >> 20 & 3) as i64, w >> 5 & 1);
                if b23 == 0 {
                    self.spread(4, vm, m5, VA);
                    return self.nf(F::n_complex, 2, (d, q), n, VA, turn << 16);
                }
                let (v, t) = (self.v_in(m, false, VB), (VA / 2) as u8);
                self.vop(VOp::Unpcklqdq, t, v, v, 0);
                self.nf(F::n_complex, 4, (d, q), n, VA, turn << 16)
            }
            (8, true) if b23 == 0 && w >> 21 & 1 == 0 && !(q && d & 1 == 1) => {
                let (m, i) =
                    if q { (vm & 7, w >> 4 & 2 | w >> 3 & 1) } else { ((vm & 7) / 2, (vm & 1) << 1 | w >> 3 & 1) };
                let (m, i) = if q { (m, i) } else { ((vm & 7) << 1 | w >> 5 & 1, i & 1) };
                if q {
                    self.spread(2, m, i, VA)
                } else {
                    self.spread(2, m / 2, (m & 1) << 1 | i, VA)
                }
                self.fmal(w, q, d, b20, None)
            }
            (8, false) if b4 == 0 && w >> 21 & 1 == 1 && !odd(d | n | m) => {
                self.nf(F::n_complex, 2 << b20, (d, q), n, m, (w as i64 >> 23 & 3) << 16)
            }
            (8, false) if b4 == 0 && b23 == 1 && !odd(d | n | m) => {
                let turn = if w >> 24 & 1 == 1 { 3 } else { 1 };
                self.nf(F::n_complex, 2 << b20, (d, q), n, m, (4 | turn) << 16)
            }
            (8, false) if b4 == 1 && w >> 24 & 1 == 0 && w >> 20 & 3 == 2 && !(q && d & 1 == 1) => {
                self.fmal(w, q, d, b23, Some(w))
            }
            // BF16 and matrix products are later than ARMv8.4 and not implemented, and are not
            // allowed inside an IT block
            (13, _) if w >> 24 & 1 == 0 && b20 == 0 && self.c == ZERO => Done::NoRule,
            (12, false) if w >> 23 & 3 == 0 && q && b20 == 0 && self.c == ZERO => Done::NoRule,
            (8, _) if b4 == 1 && b23 == 0 && w >> 24 & 1 == 0 && w >> 20 & 3 == 3 && self.c == ZERO => Done::NoRule,
            _ => self.undef(),
        }
    }

    fn fmal(&mut self, w: u32, q: bool, d: u32, minus: u32, m: Option<u32>) -> Done {
        let place = |four: u32, one: u32| {
            if q {
                let i = vnum(four, one, 8);
                (i / 2, i % 2 * 2)
            } else {
                let i = vnum(four, one, 4);
                (i / 4, i % 4)
            }
        };
        let (a, b) = (place(w >> 16, w >> 7), m.map_or((VA / 2, 0), |w| place(w, w >> 5)));
        let imm = (d as i64 % 2 * 2) << 8
            | (a.1 as i64) << 10
            | (b.1 as i64) << 12
            | if q { Q } else { 0 }
            | (minus as i64) << 16;
        self.fun(F::n_halves, arg::of(arg::VV, arg::V, arg::V, arg::NO), (d / 2) as u8, a.0 as u8, b.0 as u8, imm).sz =
            4;
        Done::Next
    }

    pub fn neon_mem(&mut self, w: u32) -> Done {
        if self.l.feat & feat::NO_FP != 0 || self.is_m() {
            return self.undef();
        }
        let (d, n, m) = (vnum(w >> 12, w >> 22, 8), w >> 16 & 15, w & 15);
        let (load, kind, low) = (w >> 21 & 1 == 1, w >> 8 & 15, w >> 4 & 15);
        if w >> 20 & 1 == 1 {
            return self.undef();
        }
        self.fp_ready();
        let a = self.r(n);
        if w >> 23 & 1 == 0 {
            let (each, inc, sets) = match kind {
                7 => (1, 1, 1),
                10 => (1, 1, 2),
                6 => (1, 1, 3),
                2 => (1, 1, 4),
                8 => (2, 1, 1),
                9 => (2, 2, 1),
                3 => (2, 2, 2),
                4 => (3, 1, 1),
                5 => (3, 2, 1),
                0 => (4, 1, 1),
                1 => (4, 2, 1),
                _ => return self.undef(),
            };
            let sz = 1u8 << (low >> 2);
            let (size, align) = (low >> 2, low & 3);
            let bad = match kind {
                7 | 6 | 4 | 5 => align > 1,
                10 | 8 | 9 => align == 3,
                _ => false,
            };
            if bad || each > 1 && size == 3 || matches!(kind, 4 | 5) && align > 1 {
                return self.undef();
            }
            if d + (each - 1) * inc + sets > 32 {
                return self.undef();
            }
            if each == 1 && self.c == ZERO && (!self.l.big() || sz == 8) && !self.l.big() {
                self.many_d(load, a, d, sets, 8)
            } else {
                self.n_memory(load, sz, a, d | each << 6 | inc << 9 | sets << 11)
            }
            return self.n_base(n, m, 8 * each * sets);
        }
        let each = (kind & 3) + 1;
        if kind >> 2 == 3 {
            let (size, more, hint) = (low >> 2, low >> 1 & 1, low & 1);
            if !load
                || size == 3 && !(each == 4 && hint == 1)
                || each == 1 && size == 0 && hint == 1
                || each == 3 && hint == 1
            {
                return self.undef();
            }
            let sz = if size == 3 { 4 } else { 1 << size };
            // `more` is the register count for a single element, otherwise the register stride
            let (inc, copies) = if each == 1 { (1, 1 + more) } else { (1 + more, 1) };
            if d + (each - 1) * inc + copies > 32 {
                return self.undef();
            }
            self.n_memory(load, sz, a, d | each << 6 | inc << 9 | 15 << 14 | copies << 19);
            return self.n_base(n, m, sz as u32 * each);
        }
        let size = kind >> 2;
        let (sz, i) = (1u8 << size, low >> (size + 1));
        let inc = if size > 0 && low >> size & 1 == 1 { 2 } else { 1 };
        let hint = low & ((1 << size) - 1);
        let bad = match (each, size) {
            (1, 0) => low & 1 == 1,
            (1, 1) => low & 2 == 2,
            (1, _) => low & 4 == 4 || !matches!(hint, 0 | 3),
            (2, 2) => low & 2 == 2,
            (3, 0) => low & 1 == 1,
            (3, 1) => low & 1 == 1,
            (3, _) => hint != 0,
            (4, 2) => hint == 3,
            _ => false,
        };
        if bad || d + (each - 1) * inc + 1 > 32 {
            return self.undef();
        }
        self.n_lane(load, sz, a, d, i, each, inc);
        self.n_base(n, m, sz as u32 * each)
    }

    #[allow(clippy::too_many_arguments)]
    fn n_lane(&mut self, load: bool, sz: u8, a: u8, d: u32, i: u32, each: u32, inc: u32) {
        if each > 1 || self.c != ZERO {
            return self.n_memory(load, sz, a, d | each << 6 | inc << 9 | i << 14);
        }
        let (v, at) = ((d / 2) as u8, (i + d % 2 * 8 / sz as u32) as i64);
        let e = Ea { a, b: ZERO, s: 0, imm: 0 };
        if load {
            self.load(sz, false, T0, e);
            self.vop(by(sz, [VOp::Pinsrb, VOp::Pinsrw, VOp::Pinsrd, VOp::Pinsrq]), v, v, T0, at)
        } else {
            self.vop(by(sz, [VOp::Pextrb, VOp::Pextrw, VOp::Pextrd, VOp::Pextrq]), T0, v, v, at);
            self.store(sz, T0, e)
        }
    }

    fn n_memory(&mut self, load: bool, sz: u8, a: u8, imm: u32) {
        let o = self.big(F::n_mem, ZERO, a, ZERO, (imm | (load as u32) << 18) as i64);
        o.sz = sz
    }

    fn n_base(&mut self, n: u32, m: u32, size: u32) -> Done {
        if m == 15 {
            return Done::Next;
        }
        let a = self.r(n);
        let o = self.l.op(K::Lea, 4, T0 + 7, a, if m == 13 { ZERO } else { m as u8 });
        o.imm = if m == 13 { size as i64 } else { 0 };
        self.put(n, T0 + 7)
    }
}
