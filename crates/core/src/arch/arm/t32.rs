//! Thumb: the 16-bit instructions (T16) and the 32-bit instructions (T32).

use super::*;

fn expand(i: u32) -> (u32, Cy) {
    let b = i & 255;
    if i >> 10 == 0 {
        let v = match i >> 8 {
            0 => b,
            1 => b * 0x0001_0001,
            2 => b * 0x0100_0100,
            _ => b * 0x0101_0101,
        };
        return (v, Cy::Old);
    }
    let v = (b | 128).rotate_right(i >> 7);
    (v, Cy::N(v >> 31 == 1))
}

impl Cx<'_> {
    pub fn t16(&mut self, h: u32) -> Done {
        let s = !self.it;
        let (d, n, m) = (h & 7, h >> 3 & 7, h >> 6 & 7);
        let (d8, imm8, imm5) = (h >> 8 & 7, h & 255, h >> 6 & 31);
        match h >> 11 {
            0..=2 => {
                let (v, c) = self.shift(n, h >> 11, imm5, s);
                self.alu(Alu::Mov, s, d, ZERO, v, c)
            }
            3 => {
                let v = if h >> 10 & 1 == 1 { Val::N(m) } else { Val::R(m as u8) };
                self.alu(if h >> 9 & 1 == 1 { Alu::Sub } else { Alu::Add }, s, d, n as u8, v, Cy::Old)
            }
            k @ 4..=7 => {
                let op = [Alu::Mov, Alu::Cmp, Alu::Add, Alu::Sub][k as usize - 4];
                self.alu(op, s || op == Alu::Cmp, d8, d8 as u8, Val::N(imm8), Cy::Old)
            }
            8 if h >> 10 & 1 == 0 => self.t16_calc(h >> 6 & 15, s, d, n),
            8 => self.t16_high(h),
            9 => self.single(true, 4, false, d8, 15, Off::N(imm8 as i64 * 4), true, false),
            10 | 11 => {
                let (sz, load, signed) = [
                    (4, false, false),
                    (2, false, false),
                    (1, false, false),
                    (1, true, true),
                    (4, true, false),
                    (2, true, false),
                    (1, true, false),
                    (2, true, true),
                ][(h >> 9 & 7) as usize];
                self.single(load, sz, signed, d, n, Off::R(m as u8, 0), true, false)
            }
            k @ 12..=15 => {
                let sz = if k < 14 { 4 } else { 1 };
                self.single(k & 1 == 1, sz, false, d, n, Off::N(imm5 as i64 * sz as i64), true, false)
            }
            k @ (16 | 17) => self.single(k == 17, 2, false, d, n, Off::N(imm5 as i64 * 2), true, false),
            k @ (18 | 19) => self.single(k == 19, 4, false, d8, 13, Off::N(imm8 as i64 * 4), true, false),
            20 => self.alu(Alu::Mov, false, d8, ZERO, Val::N((self.pc() & !3).wrapping_add(imm8 * 4)), Cy::Old),
            21 => self.alu(Alu::Add, false, d8, 13, Val::N(imm8 * 4), Cy::Old),
            22 | 23 => self.t16_misc(h),
            k @ (24 | 25) => {
                if imm8 == 0 {
                    return self.undef();
                }
                self.multi(k == 25, d8, imm8, k == 24 || imm8 >> d8 & 1 == 0, true, false, false)
            }
            26 | 27 => match h >> 8 & 15 {
                14 => self.undef(),
                15 => self.svc(),
                cond => {
                    let to = self.pc().wrapping_add((imm8 as i8 as i32 * 2) as u32) as u64 | 1;
                    self.jump_if(cond as u8, to)
                }
            },
            _ => {
                let to = self.pc().wrapping_add(((h << 21) as i32 >> 20) as u32) as u64 | 1;
                self.jump(to, false)
            }
        }
    }

    fn jump_if(&mut self, cond: u8, to: u64) -> Done {
        if self.it {
            return self.jump(to, false);
        }
        let ((r, not), next) = (self.cond_of(cond), self.next());
        let (a, b) = if not { (next, to) } else { (to, next) };
        Done::End(Term::IfReg(r, a, b), Flow::Jump)
    }

    fn t16_calc(&mut self, op: u32, s: bool, d: u32, m: u32) -> Done {
        let (r, v) = (d as u8, Val::R(m as u8));
        let op = match op {
            2 | 3 | 4 | 7 => {
                let (v, c) = self.shift_reg(d, if op == 7 { 3 } else { op - 2 }, m, s);
                return self.alu(Alu::Mov, s, d, ZERO, v, c);
            }
            9 => return self.alu(Alu::Rsb, s, d, m as u8, Val::N(0), Cy::Old),
            13 => return self.mul(s, d, m, d, None, false),
            0 => Alu::And,
            1 => Alu::Eor,
            5 => Alu::Adc,
            6 => Alu::Sbc,
            8 => return self.alu(Alu::Tst, true, d, r, v, Cy::Old),
            10 => return self.alu(Alu::Cmp, true, d, r, v, Cy::Old),
            11 => return self.alu(Alu::Cmn, true, d, r, v, Cy::Old),
            12 => Alu::Orr,
            14 => Alu::Bic,
            _ => Alu::Mvn,
        };
        self.alu(op, s, d, r, v, Cy::Old)
    }

    fn t16_high(&mut self, h: u32) -> Done {
        let (d, m) = (h >> 4 & 8 | h & 7, h >> 3 & 15);
        if h >> 8 & 3 == 3 {
            let link = h >> 7 & 1 == 1;
            if self.is_m() && h & 7 == 4 {
                return self.bxns(m, link);
            }
            if link && m == 15 {
                return self.undef();
            }
            return self.bx(m, link);
        }
        let b = self.r(m);
        match h >> 8 & 3 {
            0 => {
                let a = self.r(d);
                self.alu(Alu::Add, false, d, a, Val::R(b), Cy::Old)
            }
            1 => {
                let a = self.r(d);
                self.alu(Alu::Cmp, true, 0, a, Val::R(b), Cy::Old)
            }
            _ if d == 15 && m == 14 => self.go(14, How::Alu, Flow::Ret),
            _ => self.alu(Alu::Mov, false, d, ZERO, Val::R(b), Cy::Old),
        }
    }

    fn t16_misc(&mut self, h: u32) -> Done {
        let (d, m) = (h & 7, h >> 3 & 7);
        match h >> 8 & 15 {
            0 => self.alu(
                if h >> 7 & 1 == 1 { Alu::Sub } else { Alu::Add },
                false,
                13,
                13,
                Val::N((h & 127) * 4),
                Cy::Old,
            ),
            k @ (1 | 3 | 9 | 11) => {
                let (to, next) = (self.pc().wrapping_add(h >> 3 & 64 | h >> 2 & 62) as u64 | 1, self.next());
                if self.c != ZERO {
                    // the manual leaves this combination undefined, both conditions are evaluated
                    self.l.is_imm(if k < 8 { 4 } else { 5 }, 4, T0, d as u8, 0);
                    let c = self.c;
                    self.l.op(K::And, 4, T0, T0, c);
                    return Done::End(Term::IfReg(T0, to, next), Flow::Jump);
                }
                Done::End(
                    if k < 8 { Term::IfReg(d as u8, next, to) } else { Term::IfReg(d as u8, to, next) },
                    Flow::Jump,
                )
            }
            2 => {
                let k = h >> 6 & 3;
                self.extend_add(d, None, m, 0, if k & 1 == 1 { 2 } else { 3 }, k > 1)
            }
            4 | 5 => {
                let list = h & 255 | (h & 256) << 6;
                if list == 0 {
                    return self.undef();
                }
                self.multi(false, 13, list, true, false, true, false)
            }
            12 | 13 => {
                let list = h & 255 | (h & 256) << 7;
                if list == 0 {
                    return self.undef();
                }
                self.multi(true, 13, list, true, true, false, false)
            }
            6 if h & 0xf7 == 0x50 && !self.is_m() => self.setend(h >> 3 & 1 == 1),
            6 if h & 0xe8 == 0x60 => self.cps(2 | h >> 4 & 1, false, h & 7, 0),
            10 => match h >> 6 & 3 {
                0 => self.turn(d, m, 0),
                1 => self.turn(d, m, 1),
                3 => self.turn(d, m, 3),
                _ => self.undef(),
            },
            14 => self.trap(3),
            15 if h & 15 == 0 => self.hint(h >> 4 & 15),
            15 => match own_of(h as u8, is_short(self.before)) {
                Some(own) => {
                    self.read_as(with_own(self.before, own));
                    Done::Next
                }
                None => Done::NoRule,
            },
            _ => self.undef(),
        }
    }

    pub fn t32(&mut self, w: u32) -> Done {
        if w >> 26 & 1 == 1 && w >> 27 & 3 != 2 {
            return match w >> 24 {
                0xef | 0xff => self.neon(0xf200_0000 | w >> 4 & 0x0100_0000 | w & 0x00ff_ffff),
                _ => self.coproc(w),
            };
        }
        let (n, d) = (w >> 16 & 15, w >> 8 & 15);
        match (w >> 27 & 3, w >> 25 & 3) {
            (1, 0) if w >> 22 & 1 == 0 => self.t32_multi(w),
            (1, 0) => self.t32_dual(w),
            (1, _) => self.t32_shifted(w),
            (2, _) if w >> 15 & 1 == 1 => self.t32_branch(w),
            (2, 0 | 2) => {
                let (v, c) = expand(w >> 15 & 0x800 | w >> 4 & 0x700 | w & 255);
                self.t32_calc(w >> 21 & 15, w >> 20 & 1 == 1, d, n, v, c)
            }
            (2, _) => self.t32_plain(w),
            (_, 0) if w >> 24 & 1 == 1 && w >> 20 & 1 == 0 => {
                if self.is_m() {
                    return self.undef();
                }
                self.neon_mem(0xf400_0000 | w & 0x00ff_ffff)
            }
            (_, 0) => self.t32_mem(w),
            _ if w >> 24 & 1 == 0 => self.t32_reg(w),
            _ => self.t32_mul(w),
        }
    }

    fn t32_multi(&mut self, w: u32) -> Done {
        let (n, wb, load) = (w >> 16 & 15, w >> 21 & 1 == 1, w >> 20 & 1 == 1);
        let (list, up) = (w & 0xffff, w >> 23 & 1 == 1);
        if w >> 23 & 1 == w >> 24 & 1 {
            return match load {
                _ if self.is_m() => self.undef(),
                true => self.rfe(n, wb, up, !up),
                false => self.srs(w & 31, wb, up, !up),
            };
        }
        if n == 15 || list == 0 {
            return self.undef();
        }
        self.multi(load, n, list, wb, up, !up, false)
    }

    fn t32_dual(&mut self, w: u32) -> Done {
        let (n, t, t2, m) = (w >> 16 & 15, w >> 12 & 15, w >> 8 & 15, w & 15);
        let (pre, up, wb, load) = (w >> 24 & 1 == 1, w >> 23 & 1 == 1, w >> 21 & 1 == 1, w >> 20 & 1 == 1);
        let imm = (w & 255) as i64 * 4;
        if w == 0xe97f_e97f && self.is_m() {
            return self.sg();
        }
        if pre || wb {
            let off = Off::N(if up { imm } else { -imm });
            if n == 15 && wb {
                return self.undef();
            }
            return self.double(load, t, t2, n, off, pre, wb);
        }
        if !up {
            if load {
                return self.load_ex(4, t, 0, n, imm, true);
            }
            if t == 15 && w & 63 == 0 && self.is_m() {
                return self.tt(t2, n, w >> 6 & 3);
            }
            return self.store_ex(4, t2, t, 0, n, imm);
        }
        let op = w >> 4 & 15;
        let sz = [1, 2, 4, 8][(op & 3) as usize];
        match (op, load) {
            (0 | 1, true) => {
                let (a, b) = (self.r(n), m as u8);
                let sz = op as u8 + 1;
                self.load(sz, false, T0 + 6, Ea { a, b, s: op as u8, imm: 0 });
                let pc = self.pc() as i64;
                let o = self.l.op(K::Lea, 4, TR, ZERO, T0 + 6);
                (o.c, o.imm) = (1, pc);
                self.go(TR, How::Stay, Flow::Jump)
            }
            (4 | 5 | 7 | 12..=15, true) => self.load_ex(sz, t, t2, n, 0, true),
            (4 | 5 | 7 | 12..=15, false) => self.store_ex(sz, m, t, t2, n, 0),
            (8..=10, true) => self.load_ex(sz, t, 0, n, 0, false),
            (8..=10, false) => self.store_rel(sz, t, n),
            _ => self.undef(),
        }
    }

    fn t32_shifted(&mut self, w: u32) -> Done {
        let (n, d, m) = (w >> 16 & 15, w >> 8 & 15, w & 15);
        let (op, s, ty, imm) = (w >> 21 & 15, w >> 20 & 1 == 1, w >> 4 & 3, w >> 10 & 28 | w >> 6 & 3);
        if op == 2 && s && self.is_m() {
            if w >> 14 & 3 == 2 {
                return self.choose(w >> 12 & 3, d, n, m, w >> 4 & 15);
            }
            if m == 15 {
                return Done::NoRule;
            }
        }
        if w >> 15 & 1 == 1 {
            return self.undef();
        }
        if op == 6 {
            if s || ty & 1 == 1 {
                return self.undef();
            }
            let v = self.shift(m, ty, imm, false).0;
            return self.pack(d, n, v, ty == 2);
        }
        let (v, c) = self.shift(m, ty, imm, s);
        self.t32_calc2(op, s, d, n, v, c)
    }

    fn t32_calc(&mut self, op: u32, s: bool, d: u32, n: u32, v: u32, c: Cy) -> Done {
        self.t32_calc2(op, s, d, n, Val::N(v), c)
    }

    fn t32_calc2(&mut self, op: u32, s: bool, d: u32, n: u32, v: Val, c: Cy) -> Done {
        let (test, one) = (s && d == 15, n == 15);
        let op = match op {
            0 if test => Alu::Tst,
            0 => Alu::And,
            1 => Alu::Bic,
            2 if one => Alu::Mov,
            2 => Alu::Orr,
            3 if one => Alu::Mvn,
            3 => Alu::Orn,
            4 if test => Alu::Teq,
            4 => Alu::Eor,
            8 if test => Alu::Cmn,
            8 => Alu::Add,
            10 => Alu::Adc,
            11 => Alu::Sbc,
            13 if test => Alu::Cmp,
            13 => Alu::Sub,
            14 => Alu::Rsb,
            _ => return self.undef(),
        };
        let compares = matches!(op, Alu::Tst | Alu::Teq | Alu::Cmn | Alu::Cmp);
        let a = if matches!(op, Alu::Mov | Alu::Mvn) { ZERO } else { self.r(n) };
        if d == 15 && !compares && !(s && op == Alu::Mov && !self.is_m()) {
            // deprecated by the manual, but implemented by processors
            self.alu_to(op, s, TR, a, v, c);
            return self.go(TR, How::Stay, Flow::Jump);
        }
        self.alu(op, s, d, a, v, c)
    }

    fn t32_plain(&mut self, w: u32) -> Done {
        let (n, d, low) = (w >> 16 & 15, w >> 8 & 15, w & 31);
        let imm = w >> 15 & 0x800 | w >> 4 & 0x700 | w & 255;
        let imm5 = w >> 10 & 28 | w >> 6 & 3;
        let op = w >> 20 & 31;
        match op {
            0 | 10 => {
                if n == 15 {
                    let at = self.pc() & !3;
                    let at = if op == 0 { at.wrapping_add(imm) } else { at.wrapping_sub(imm) };
                    return self.alu(Alu::Mov, false, d, ZERO, Val::N(at), Cy::Old);
                }
                self.alu(if op == 0 { Alu::Add } else { Alu::Sub }, false, d, n as u8, Val::N(imm), Cy::Old)
            }
            4 => self.alu(Alu::Mov, false, d, ZERO, Val::N(n << 12 | imm), Cy::Old),
            12 => self.upper(d, n << 12 | imm),
            18 | 26 if imm5 == 0 => {
                if w >> 4 & 3 != 0 {
                    return self.undef();
                }
                let v = self.r(n);
                self.sat_to(d, v, (w & 15) + (op == 18) as u32, op == 26, true)
            }
            16 | 18 | 24 | 26 => {
                let v = self.shift(n, op & 2, imm5, false).0;
                let v = self.in_reg(v, T1);
                self.sat_to(d, v, low + (op < 20) as u32, op > 20, false)
            }
            20 | 28 => self.field(d, n, imm5, low + 1, op == 20),
            22 => self.insert(d, if n == 15 { None } else { Some(n) }, imm5, low),
            _ => self.undef(),
        }
    }

    fn t32_branch(&mut self, w: u32) -> Done {
        let (s, j1, j2) = (w >> 26 & 1, w >> 13 & 1, w >> 11 & 1);
        let low = (w & 0x7ff) << 1;
        let (n, d) = (w >> 16 & 15, w >> 8 & 15);
        if w >> 12 & 5 != 0 {
            // J1 and J2 are inverted for positive offsets
            let (i1, i2) = (j1 ^ s ^ 1, j2 ^ s ^ 1);
            let off = s.wrapping_neg() << 24 | i1 << 23 | i2 << 22 | (w >> 16 & 0x3ff) << 12 | low;
            let (link, other) = (w >> 14 & 1 == 1, w >> 12 & 1 == 0);
            if other {
                if w & 1 == 1 || self.is_m() {
                    return self.undef();
                }
                return self.jump((self.pc() & !3).wrapping_add(off) as u64, true);
            }
            return self.jump(self.pc().wrapping_add(off) as u64 | 1, link);
        }
        if w >> 23 & 7 != 7 {
            let off = s.wrapping_neg() << 20 | j2 << 19 | j1 << 18 | (w >> 16 & 63) << 12 | low;
            return self.jump_if((w >> 22 & 15) as u8, self.pc().wrapping_add(off) as u64 | 1);
        }
        let upper = w >> 20 & 1 == 1;
        match w >> 20 & 0x7f {
            0x38 | 0x39 if self.is_m() => self.m_msr(w & 255, n, w >> 10 & 3),
            0x38 | 0x39 if w >> 5 & 1 == 1 => self.banked(w & 16 | d, upper, None, n),
            0x38 | 0x39 => {
                let v = self.r(n);
                self.msr(v, d, upper)
            }
            0x3a if w >> 8 & 7 == 0 => self.hint(w & 255),
            0x3a if !self.is_m() => self.cps(w >> 9 & 3, w >> 8 & 1 == 1, w >> 5 & 7, w & 31),
            0x3b => match w >> 4 & 15 {
                2 => self.barrier(1),
                k @ 4..=7 => self.barrier(k),
                _ => self.undef(),
            },
            0x3c if !self.is_m() => self.bx(n, false),
            0x3d if !self.is_m() => {
                if w & 255 == 0 {
                    return self.eret();
                }
                self.alu(Alu::Sub, true, 15, 14, Val::N(w & 255), Cy::Old)
            }
            0x3e | 0x3f if self.is_m() => self.m_mrs(w & 255, d),
            0x3e | 0x3f if w >> 5 & 1 == 1 => self.banked(w & 16 | n, upper, Some(d), 0),
            0x3e | 0x3f => self.mrs(d, upper),
            0x7e if !self.is_m() && w >> 12 & 7 == 0 => self.trap(11),
            0x7f if self.kernel() && !self.is_m() && w >> 12 & 7 == 0 => self.trap(13),
            _ => self.undef(),
        }
    }

    fn t32_mem(&mut self, w: u32) -> Done {
        let (n, t, m) = (w >> 16 & 15, w >> 12 & 15, w & 15);
        let (signed, up, size, load) = (w >> 24 & 1 == 1, w >> 23 & 1 == 1, w >> 21 & 3, w >> 20 & 1 == 1);
        if size == 3 || signed && size == 2 || !load && (signed || n == 15) {
            return self.undef();
        }
        let sz = 1 << size;
        let imm = (w & 0xfff) as i64;
        let imm8 = (w & 255) as i64;
        let how = w >> 8 & 7;
        let (off, pre, wb) = if n == 15 {
            (Off::N(if up { imm } else { -imm }), true, false)
        } else if up {
            (Off::N(imm), true, false)
        } else if w >> 11 & 1 == 0 {
            if w >> 6 & 31 != 0 {
                return self.undef();
            }
            (Off::R(m as u8, (w >> 4 & 3) as u8), true, false)
        } else {
            if how & 5 == 0 {
                return self.undef();
            }
            (Off::N(if how & 2 != 0 { imm8 } else { -imm8 }), how & 4 != 0, how & 1 != 0)
        };
        if load && t == 15 && size < 2 && !wb && (up || n == 15 || w >> 8 & 15 != 14) {
            return Done::Next;
        }
        if n != 15 && !up && w >> 8 & 15 == 14 {
            return self.as_program(n, imm8, |s| s.single(load, sz, signed, t, n, off, pre, wb));
        }
        self.single(load, sz, signed, t, n, off, pre, wb)
    }

    fn t32_reg(&mut self, w: u32) -> Done {
        let (n, d, m) = (w >> 16 & 15, w >> 8 & 15, w & 15);
        let (op, op2) = (w >> 20 & 15, w >> 4 & 15);
        if w >> 12 & 15 != 15 {
            return self.undef();
        }
        match (op, op2) {
            (0..=7, 0) => {
                let s = op & 1 == 1;
                let (v, c) = self.shift_reg(n, op >> 1, m, s);
                self.alu(Alu::Mov, s, d, ZERO, v, c)
            }
            (0..=5, 8..=11) => self.extend_add(
                d,
                if n == 15 { None } else { Some(n) },
                m,
                op2 & 3,
                [3, 0, 2][op as usize / 2],
                op & 1 == 1,
            ),
            (8..=15, 0..=7) => {
                let which = [4, 0, 1, 8, 7, 3, 2, 8][op as usize - 8];
                self.parallel(d, n, m, op2 + 1, which)
            }
            (8, 8..=11) => self.sat_add(d, m, n, op2 & 2 != 0, op2 & 1 == 1),
            (9, 8..=11) => self.turn(d, m, op2 & 3),
            (10, 8) => self.select(d, n, m),
            (11, 8) => self.turn(d, m, 4),
            (12 | 13, 8..=10) => self.crc_of(d, n, m, op2 & 3, op == 13),
            _ => self.undef(),
        }
    }

    fn t32_mul(&mut self, w: u32) -> Done {
        let (n, a, d, m) = (w >> 16 & 15, w >> 12 & 15, w >> 8 & 15, w & 15);
        let (op, op2) = (w >> 20 & 7, w >> 4 & 15);
        let (x, y) = (op2 & 2 != 0, op2 & 1 == 1);
        let more = if a == 15 { None } else { Some(a) };
        if w >> 23 & 1 == 0 {
            return match (op, op2) {
                (0, 0) => self.mul(false, d, n, m, more, false),
                (0, 1) => self.mul(false, d, n, m, Some(a), true),
                (1, 0..=3) => self.half_mul(d, n, m, more, x, y),
                (2 | 4, 0 | 1) => self.dual_mul(d, n, m, more, y, op == 4),
                (3, 0 | 1) => self.wide_mul(d, n, m, more, y),
                (5, 0 | 1) => self.top_mul(d, n, m, more, false, y),
                (6, 0 | 1) => self.top_mul(d, n, m, more, a != 15, y),
                (7, 0) => self.abs_sum(d, n, m, more),
                _ => self.undef(),
            };
        }
        match (op, op2) {
            (0 | 2 | 4 | 6, 0) => self.mull(op & 2 == 0, op & 4 != 0, false, a, d, n, m),
            (1 | 3, 15) => self.divide(op == 1, d, n, m),
            (4, 8..=11) => self.half_mull(a, d, n, m, x, y),
            (4 | 5, 12 | 13) => self.dual_mull(a, d, n, m, y, op == 5),
            (6, 6) => self.umaal(a, d, n, m),
            _ => self.undef(),
        }
    }
}
