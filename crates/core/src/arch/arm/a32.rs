//! A32, the 32-bit wide instructions.

use super::*;

impl Cx<'_> {
    pub fn a32(&mut self, w: u32) -> Done {
        if self.at & 2 != 0 {
            self.l.movi(T0, 1);
            self.l.raise_if(T0, 5);
            return Done::Break;
        }
        let cond = (w >> 28) as u8;
        if cond == 15 {
            return self.a32_always(w);
        }
        if w >> 25 & 7 == 5 {
            let to = self.pc().wrapping_add(((w << 8) as i32 >> 6) as u32) as u64;
            if cond < 14 && w >> 24 & 1 == 0 {
                let ((r, not), next) = (self.cond_of(cond), self.next());
                let (a, b) = if not { (next, to) } else { (to, next) };
                return Done::End(Term::IfReg(r, a, b), Flow::Jump);
            }
            self.when(cond);
            return self.jump(to, w >> 24 & 1 == 1);
        }
        self.when(cond);
        let (n, d, m) = (w >> 16 & 15, w >> 12 & 15, w & 15);
        match w >> 25 & 7 {
            0 if w & 0x90 == 0x90 => self.a32_mul_mem(w),
            0 if w >> 20 & 0x19 == 0x10 => self.a32_misc(w),
            0 => {
                let (op, s) = (Alu::a32(w >> 21), w >> 20 & 1 == 1);
                let (v, c) = if w & 16 == 0 {
                    self.shift(m, w >> 5 & 3, w >> 7 & 31, s)
                } else {
                    self.shift_reg(m, w >> 5 & 3, w >> 8 & 15, s)
                };
                if op == Alu::Mov && d == 15 && !s && v == Val::R(14) {
                    return self.go(14, How::Alu, Flow::Ret);
                }
                let a = if matches!(op, Alu::Mov | Alu::Mvn) { ZERO } else { self.r(n) };
                self.alu(op, s, d, a, v, c)
            }
            1 => self.a32_imm(w),
            2 => {
                let imm = (w & 0xfff) as i64;
                self.a32_mem(w, Off::N(if w >> 23 & 1 == 1 { imm } else { -imm }))
            }
            3 if w & 16 != 0 => self.a32_media(w),
            3 => {
                let off = self.offset(m, w >> 5 & 3, w >> 7 & 31, w >> 23 & 1 == 1);
                self.a32_mem(w, off)
            }
            4 => {
                let (load, wb, up, before) = (w >> 20 & 1 == 1, w >> 21 & 1 == 1, w >> 23 & 1 == 1, w >> 24 & 1 == 1);
                let list = w & 0xffff;
                if n == 15 || list == 0 {
                    return self.undef();
                }
                if w >> 22 & 1 == 0 {
                    return self.multi(load, n, list, wb, up, before, false);
                }
                if !self.kernel() {
                    return self.undef();
                }
                if load && list >> 15 == 1 {
                    if !self.first {
                        return Done::Alone;
                    }
                    return self.multi(load, n, list, wb, up, before, true);
                }
                let f = if load { F::ldm_user } else { F::stm_user };
                let (pc, size) = (self.r(15), 4 * list.count_ones() as i64);
                self.l.op(K::Lea, 4, TF, n as u8, ZERO).imm = if up { size } else { -size };
                self.big(f, ZERO, n as u8, pc, (list | (up as u32) << 16 | (before as u32) << 17) as i64);
                if wb {
                    self.put(n, TF)
                } else {
                    Done::Next
                }
            }
            7 if w >> 24 & 1 == 1 => self.svc(),
            _ => self.coproc(w),
        }
    }

    pub fn svc(&mut self) -> Done {
        let next = self.next();
        if self.c == ZERO {
            return Done::End(Term::Out(Out::Syscall, next), Flow::Jump);
        }
        self.l.op(K::Mov, 8, NEXT, self.c, ZERO);
        Done::End(Term::Out(Out::SyscallIf(NEXT), next), Flow::Jump)
    }

    pub fn jump(&mut self, to: u64, link: bool) -> Done {
        let next = self.next();
        if link {
            self.l.movi(T0, next);
            self.put(14, T0);
        }
        let flow = if link { Flow::Call } else { Flow::Jump };
        Done::End(if self.c == ZERO { Term::Jump(to) } else { Term::IfReg(self.c, to, next) }, flow)
    }

    pub fn bx(&mut self, m: u32, link: bool) -> Done {
        let v = self.r(m);
        if !link {
            self.check_ret(v)
        }
        if link {
            self.l.op(K::Mov, 4, T0 + 5, v, ZERO);
            let next = self.next();
            self.l.movi(T0, next);
            self.put(14, T0);
            return self.go(T0 + 5, How::Bx, Flow::Call);
        }
        self.go(v, How::Bx, if m == 14 { Flow::Ret } else { Flow::Jump })
    }

    pub fn trap(&mut self, n: u8) -> Done {
        if self.c != ZERO {
            self.l.raise_if(self.c, 1 << 16 | n as i64);
            return Done::Break;
        }
        Done::End(Term::Out(Out::Int(n), self.next()), Flow::Jump)
    }

    pub fn hint(&mut self, n: u32) -> Done {
        if n == 3 && self.c == ZERO {
            return Done::End(Term::Out(Out::Halt, self.next()), Flow::Jump);
        }
        Done::Next
    }

    fn a32_mem(&mut self, w: u32, off: Off) -> Done {
        let (pre, wb) = (w >> 24 & 1 == 1, w >> 21 & 1 == 1);
        let sz = if w >> 22 & 1 == 1 { 1 } else { 4 };
        let (load, t, n) = (w >> 20 & 1 == 1, w >> 12 & 15, w >> 16 & 15);
        if wb && !pre {
            return self.as_program(n, 0, |s| s.single(load, sz, false, t, n, off, pre, true));
        }
        self.single(load, sz, false, t, n, off, pre, wb || !pre)
    }

    fn a32_imm(&mut self, w: u32) -> Done {
        let (n, d) = (w >> 16 & 15, w >> 12 & 15);
        let wide = n << 12 | w & 0xfff;
        let rot = w >> 7 & 30;
        let v = (w & 255).rotate_right(rot);
        match w >> 20 & 0x1f {
            0x10 => {
                self.l.movi(TR, wide as u64);
                self.put(d, TR)
            }
            0x14 => self.upper(d, wide),
            0x12 if n == 0 => self.hint(w & 255),
            0x12 | 0x16 => {
                self.l.movi(T0, v as u64);
                self.msr(T0, n, w >> 22 & 1 == 1)
            }
            _ => {
                let (op, s) = (Alu::a32(w >> 21), w >> 20 & 1 == 1);
                if n == 15 && !s && d != 15 && matches!(op, Alu::Add | Alu::Sub) {
                    let at = if op == Alu::Add { self.pc().wrapping_add(v) } else { self.pc().wrapping_sub(v) };
                    return self.alu(Alu::Mov, false, d, ZERO, Val::N(at), Cy::Old);
                }
                let a = if matches!(op, Alu::Mov | Alu::Mvn) { ZERO } else { self.r(n) };
                let c = if rot == 0 { Cy::Old } else { Cy::N(v >> 31 == 1) };
                self.alu(op, s, d, a, Val::N(v), c)
            }
        }
    }

    pub fn upper(&mut self, d: u32, v: u32) -> Done {
        let old = self.r(d);
        self.l.op(K::Mov, 2, TR, old, ZERO);
        self.l.opi(K::Or, 4, TR, TR, (v << 16) as i32 as i64);
        self.put(d, TR)
    }

    fn a32_mul_mem(&mut self, w: u32) -> Done {
        let (x, y, s, m) = (w >> 16 & 15, w >> 12 & 15, w >> 8 & 15, w & 15);
        let (load, up) = (w >> 20 & 1 == 1, w >> 23 & 1 == 1);
        if w >> 5 & 3 != 0 {
            let (pre, wb) = (w >> 24 & 1 == 1, w >> 21 & 1 == 1);
            let program = wb && !pre;
            let wb = wb || !pre;
            let imm = (s << 4 | m) as i64;
            let off = if w >> 22 & 1 == 1 { Off::N(if up { imm } else { -imm }) } else { self.offset(m, 0, 0, up) };
            let one = match (w >> 5 & 3, load) {
                (1, _) => Some((2, false)),
                (2, true) => Some((1, true)),
                (3, true) => Some((2, true)),
                _ => None,
            };
            return match (w >> 5 & 3, one) {
                (_, Some((sz, sign))) if program => {
                    self.as_program(x, 0, |s| s.single(load, sz, sign, y, x, off, pre, wb))
                }
                (_, Some((sz, sign))) => self.single(load, sz, sign, y, x, off, pre, wb),
                _ if y & 1 == 1 => self.undef(),
                (k, _) => self.double(k == 2, y, y + 1, x, off, pre, wb),
            };
        }
        if w >> 24 & 1 == 0 {
            let f = w >> 20 & 1 == 1;
            return match w >> 21 & 7 {
                0 => self.mul(f, x, m, s, None, false),
                1 => self.mul(f, x, m, s, Some(y), false),
                2 if !f => self.umaal(y, x, m, s),
                3 if !f => self.mul(false, x, m, s, Some(y), true),
                k @ 4..=7 => self.mull(k & 2 != 0, k & 1 == 1, f, y, x, m, s),
                _ => self.undef(),
            };
        }
        if w >> 23 & 1 == 0 {
            if w & 0x0030_0f00 != 0 {
                return self.undef();
            }
            return self.swp(if w >> 22 & 1 == 1 { 1 } else { 4 }, y, m, x);
        }
        let sz = [4, 8, 1, 2][(w >> 21 & 3) as usize];
        match (s, load) {
            (12, _) if sz == 8 => self.undef(),
            (12, true) => self.load_ex(sz, y, 0, x, 0, false),
            (12, false) => self.store_rel(sz, m, x),
            (14 | 15, true) if sz == 8 && y & 1 == 1 => self.undef(),
            (14 | 15, false) if sz == 8 && m & 1 == 1 => self.undef(),
            (14 | 15, true) => self.load_ex(sz, y, y + 1, x, 0, true),
            (14 | 15, false) => self.store_ex(sz, y, m, m + 1, x, 0),
            _ => self.undef(),
        }
    }

    pub fn store_rel(&mut self, sz: u8, t: u32, n: u32) -> Done {
        let (a, v) = (self.r(n), self.r(t));
        self.aligned(a, sz);
        self.store(sz, v, Ea { a, b: ZERO, s: 0, imm: 0 });
        Done::Next
    }

    fn a32_misc(&mut self, w: u32) -> Done {
        let (x, y, s, m, op) = (w >> 16 & 15, w >> 12 & 15, w >> 8 & 15, w & 15, w >> 21 & 3);
        if w & 0x80 != 0 {
            let (n5, n6) = (w >> 5 & 1 == 1, w >> 6 & 1 == 1);
            return match op {
                0 => self.half_mul(x, m, s, Some(y), n5, n6),
                1 => self.wide_mul(x, m, s, if n5 { None } else { Some(y) }, n6),
                2 => self.half_mull(y, x, m, s, n5, n6),
                _ => self.half_mul(x, m, s, None, n5, n6),
            };
        }
        match (w >> 4 & 7, op) {
            (0, _) if w >> 9 & 1 == 1 => {
                self.banked(w >> 4 & 16 | x, op & 2 != 0, if op & 1 == 0 { Some(y) } else { None }, m)
            }
            (0, 0 | 2) => self.mrs(y, op == 2),
            (0, _) => {
                let v = self.r(m);
                self.msr(v, x, op == 3)
            }
            // without Jazelle, BXJ behaves like BX
            (1 | 2, 1) => self.bx(m, false),
            (3, 1) => self.bx(m, true),
            (1, 3) => self.turn(y, m, 4),
            (4, k) => self.crc_of(y, x, m, k, w >> 9 & 1 == 1),
            (5, k) => self.sat_add(y, m, x, k & 1 == 1, k & 2 != 0),
            (6, 3) => self.eret(),
            (7, 1) => self.trap(3),
            (7, 2) => self.trap(11),
            (7, 3) if self.kernel() => self.trap(13),
            _ => self.undef(),
        }
    }

    fn a32_media(&mut self, w: u32) -> Done {
        let (x, y, s, m) = (w >> 16 & 15, w >> 12 & 15, w >> 8 & 15, w & 15);
        let (op, op2, imm5) = (w >> 20 & 31, w >> 5 & 7, w >> 7 & 31);
        let more = |r: u32| if r == 15 { None } else { Some(r) };
        match (op, op2) {
            (0..=7, _) => self.parallel(y, x, m, op, op2),
            (8, 0 | 2 | 4 | 6) => {
                let top = op2 & 2 != 0;
                let v = self.shift(m, if top { 2 } else { 0 }, imm5, false).0;
                self.pack(y, x, v, top)
            }
            (8, 5) => self.select(y, x, m),
            (10 | 11 | 14 | 15, 0 | 2 | 4 | 6) => {
                let v = self.shift(m, op2 & 2, imm5, false).0;
                let v = self.in_reg(v, T1);
                let u = op >= 14;
                self.sat_to(y, v, (w >> 16 & 31) + !u as u32, u, false)
            }
            (10 | 14, 1) => {
                let v = self.r(m);
                self.sat_to(y, v, x + (op == 10) as u32, op == 14, true)
            }
            (8 | 10 | 11 | 12 | 14 | 15, 3) => self.extend_add(y, more(x), m, w >> 10 & 3, op & 3, op >= 12),
            (11, 1) => self.turn(y, m, 0),
            (11, 5) => self.turn(y, m, 1),
            (15, 1) => self.turn(y, m, 2),
            (15, 5) => self.turn(y, m, 3),
            (16, 0..=3) => self.dual_mul(x, m, s, more(y), op2 & 1 == 1, op2 & 2 != 0),
            (20, 0..=3) => self.dual_mull(y, x, m, s, op2 & 1 == 1, op2 & 2 != 0),
            (21, 0 | 1) => self.top_mul(x, m, s, more(y), false, op2 & 1 == 1),
            (21, 6 | 7) => self.top_mul(x, m, s, more(y), y != 15, op2 & 1 == 1),
            (17 | 19, 0) => self.divide(op == 17, x, m, s),
            (24, 0) => self.abs_sum(x, m, s, more(y)),
            (26 | 27 | 30 | 31, 2 | 6) => self.field(y, m, imm5, (w >> 16 & 31) + 1, op < 30),
            (28 | 29, 0 | 4) => self.insert(y, more(m), imm5, w >> 16 & 31),
            _ => self.undef(),
        }
    }

    fn a32_always(&mut self, w: u32) -> Done {
        let (op, n) = (w >> 20 & 255, w >> 16 & 15);
        match op {
            0x10 if w & 0x0001_0020 == 0 => self.cps(w >> 18 & 3, w >> 17 & 1 == 1, w >> 6 & 7, w & 31),
            0x10 if w & 0x0001_00f0 == 0x0001_0000 => self.setend(w >> 9 & 1 == 1),
            0x20..=0x3f => self.neon(w),
            0x40..=0x4f if op & 1 == 0 => self.neon_mem(w),
            0x41 | 0x45 | 0x49 | 0x4d | 0x51 | 0x55 | 0x59 | 0x5d => Done::Next,
            0x61 | 0x65 | 0x69 | 0x6d | 0x71 | 0x75 | 0x79 | 0x7d if w & 16 == 0 => Done::Next,
            0x57 => self.barrier(w >> 4 & 15),
            0x80..=0x9f if op & 5 == 4 => self.srs(w & 31, op & 2 != 0, op & 8 != 0, op & 16 != 0),
            0x80..=0x9f if op & 5 == 1 && n != 15 => self.rfe(n, op & 2 != 0, op & 8 != 0, op & 16 != 0),
            0xa0..=0xbf => {
                let to = self.pc().wrapping_add(((w << 8) as i32 >> 6) as u32 | w >> 23 & 2) as u64;
                self.jump(to | 1, true)
            }
            0xc0..=0xef => self.coproc(w),
            _ => self.undef(),
        }
    }

    pub fn barrier(&mut self, n: u32) -> Done {
        match n {
            1 => {
                self.no_ex();
                Done::Next
            }
            6 => Done::Break,
            4 | 5 | 7 => Done::Next,
            _ => self.undef(),
        }
    }
}
