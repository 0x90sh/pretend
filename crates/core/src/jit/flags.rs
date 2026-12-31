//! Arithmetic flags inside a region. The kind of the last operation is mostly known at compile time,
//! so a compare and its branch become one comparison and unread flags cost nothing;
//! [`crate::cpu::cond`] and [`crate::cpu::flags_of`] are the reference.

use super::build::{ty, Gen};
use crate::cpu::{mask, Fk, ALL};
use cranelift_codegen::ir::condcodes::{CondCode, IntCC};
use cranelift_codegen::ir::{types, InstBuilder, Value};

#[derive(Clone, Copy)]
pub struct Fl {
    pub kind: Option<(Fk, u8)>,
    pub k: Value,
    pub a: Value,
    pub b: Value,
    pub r: Value,
}

pub fn compare(cc: u8) -> IntCC {
    let c = match cc >> 1 {
        1 => IntCC::UnsignedLessThan,
        2 => IntCC::Equal,
        3 => IntCC::UnsignedLessThanOrEqual,
        6 => IntCC::SignedLessThan,
        _ => IntCC::SignedLessThanOrEqual,
    };
    if cc & 1 == 1 {
        c.complement()
    } else {
        c
    }
}

impl Gen<'_> {
    pub fn known(&mut self, k: Fk, sz: u8, a: Value, b: Value, r: Value) -> Fl {
        let kv = self.int(k as i64 | (sz as i64) << 8);
        Fl { kind: Some((k, sz)), k: kv, a, b, r }
    }

    fn is(&mut self, c: IntCC, a: Value, b: Value) -> Value {
        let v = self.b.ins().icmp(c, a, b);
        self.b.ins().uextend(types::I64, v)
    }

    fn bit(&mut self, v: Value, n: i64) -> Value {
        let v = self.b.ins().ushr_imm_u(v, n);
        self.b.ins().band_imm_u(v, 1)
    }

    fn cf(&mut self, f: &Fl) -> Value {
        let (k, sz) = f.kind.unwrap();
        let bits = sz as i64 * 8;
        match k {
            Fk::Bits => self.b.ins().band_imm_u(f.r, 1),
            Fk::Add => self.is(IntCC::UnsignedLessThan, f.r, f.a),
            Fk::Sub => self.is(IntCC::UnsignedLessThan, f.a, f.b),
            Fk::Adc | Fk::Sbb => {
                let a = if k == Fk::Adc { f.a } else { self.b.ins().bnot(f.a) };
                let r = if k == Fk::Adc { self.b.ins().bnot(f.r) } else { f.r };
                let (both, any) = (self.b.ins().band(a, f.b), self.b.ins().bor(a, f.b));
                let v = self.b.ins().band(any, r);
                let v = self.b.ins().bor(both, v);
                self.bit(v, bits - 1)
            }
            Fk::Inc | Fk::Dec | Fk::Mul => f.a,
            Fk::Logic => self.int(0),
            Fk::Shl => {
                let n = self.int(bits);
                let s = self.b.ins().isub(n, f.b);
                let v = self.b.ins().ushr(f.a, s);
                let v = self.b.ins().band_imm_u(v, 1);
                if sz >= 4 {
                    return v;
                }
                let far = self.b.ins().icmp(IntCC::UnsignedGreaterThan, f.b, n);
                let z = self.int(0);
                self.b.ins().select(far, z, v)
            }
            Fk::Shr | Fk::Sar => {
                let a = if k == Fk::Sar { self.signed(f.a, sz) } else { f.a };
                let s = self.b.ins().iadd_imm_s(f.b, -1);
                let v = self.b.ins().ushr(a, s);
                self.b.ins().band_imm_u(v, 1)
            }
        }
    }

    fn zf(&mut self, f: &Fl) -> Value {
        let z = self.int(0);
        match f.kind.unwrap().0 {
            Fk::Bits => self.bit(f.r, 6),
            Fk::Mul => z,
            _ => self.is(IntCC::Equal, f.r, z),
        }
    }

    fn sf(&mut self, f: &Fl) -> Value {
        let (k, sz) = f.kind.unwrap();
        self.bit(f.r, if k == Fk::Bits { 7 } else { sz as i64 * 8 - 1 })
    }

    fn pf(&mut self, f: &Fl) -> Value {
        if f.kind.unwrap().0 == Fk::Bits {
            return self.bit(f.r, 2);
        }
        let v = self.b.ins().ireduce(types::I8, f.r);
        let v = self.b.ins().popcnt(v);
        let v = self.b.ins().uextend(types::I64, v);
        let v = self.b.ins().bnot(v);
        self.b.ins().band_imm_u(v, 1)
    }

    fn of(&mut self, f: &Fl) -> Value {
        let (k, sz) = f.kind.unwrap();
        let top = sz as i64 * 8 - 1;
        match k {
            Fk::Bits => self.bit(f.r, 11),
            Fk::Add | Fk::Adc | Fk::Sub | Fk::Sbb => {
                let other = if matches!(k, Fk::Add | Fk::Adc) { f.r } else { f.a };
                let (x, y) = (self.b.ins().bxor(f.a, f.r), self.b.ins().bxor(f.b, other));
                let v = self.b.ins().band(x, y);
                self.bit(v, top)
            }
            Fk::Inc | Fk::Dec => {
                let edge = if k == Fk::Inc { 1u64 << top } else { mask(sz) >> 1 };
                let e = self.int(edge as i64);
                self.is(IntCC::Equal, f.r, e)
            }
            Fk::Shl => {
                let v = self.b.ins().ishl_imm_u(f.a, 1);
                let v = self.b.ins().bxor(v, f.a);
                self.bit(v, top)
            }
            Fk::Shr => self.bit(f.a, top),
            Fk::Mul => f.a,
            Fk::Sar | Fk::Logic => self.int(0),
        }
    }

    fn af(&mut self, f: &Fl) -> Value {
        match f.kind.unwrap().0 {
            Fk::Bits => self.bit(f.r, 4),
            Fk::Add | Fk::Adc | Fk::Sub | Fk::Sbb => {
                let v = self.b.ins().bxor(f.a, f.b);
                let v = self.b.ins().bxor(v, f.r);
                self.bit(v, 4)
            }
            k @ (Fk::Inc | Fk::Dec) => {
                let v = self.b.ins().band_imm_u(f.r, 15);
                let e = self.int(if k == Fk::Inc { 0 } else { 15 });
                self.is(IntCC::Equal, v, e)
            }
            _ => self.int(0),
        }
    }

    pub fn arith(&mut self) -> Value {
        let f = self.flags();
        match f.kind {
            None => self.plain_call(super::arith_c as *const u8, &[f.k, f.a, f.b, f.r]),
            Some((Fk::Bits, _)) => f.r,
            Some(_) => {
                let mut v = self.cf(&f);
                let rest = [(2, self.pf(&f)), (4, self.af(&f)), (6, self.zf(&f)), (7, self.sf(&f)), (11, self.of(&f))];
                for (n, x) in rest {
                    let x = self.b.ins().ishl_imm_u(x, n);
                    v = self.b.ins().bor(v, x);
                }
                v
            }
        }
    }

    pub fn carry(&mut self) -> Value {
        let f = self.flags();
        if f.kind.is_some() {
            self.cf(&f)
        } else {
            self.cond(2)
        }
    }

    pub fn cond(&mut self, cc: u8) -> Value {
        let f = self.flags();
        let no = cc & 1 == 1;
        let Some((k, sz)) = f.kind else {
            let c = self.int(cc as i64);
            return self.plain_call(super::cond_c as *const u8, &[f.k, f.a, f.b, f.r, c]);
        };
        let one = match (k, cc >> 1) {
            (Fk::Sub, 1 | 2 | 3 | 6 | 7) => Some((compare(cc), f.a, Some(f.b))),
            (Fk::Bits | Fk::Mul, 2) => None,
            (Fk::Logic, 3) => Some((compare(cc & 1 | 4), f.r, None)),
            (_, 2) | (Fk::Logic, 7) => Some((compare(cc), f.r, None)),
            (Fk::Bits, _) => None,
            (_, 4) | (Fk::Logic, 6) => Some((compare(cc & 1 | 12), f.r, None)),
            _ => None,
        };
        if let Some((c, x, y)) = one {
            let x = self.narrow(x, sz);
            let y = match y {
                Some(y) => self.narrow(y, sz),
                None => self.b.ins().iconst(ty(sz), 0),
            };
            return self.b.ins().icmp(c, x, y);
        }
        if k == Fk::Bits && cc < 12 {
            let bits = [0x800, 1, 0x40, 0x41, 0x80, 4][cc as usize >> 1];
            let v = self.b.ins().band_imm_u(f.r, bits);
            return self.b.ins().icmp_imm_u(if no { IntCC::Equal } else { IntCC::NotEqual }, v, 0);
        }
        let v = match cc >> 1 {
            0 => self.of(&f),
            1 => self.cf(&f),
            2 => self.zf(&f),
            3 => {
                let (c, z) = (self.cf(&f), self.zf(&f));
                self.b.ins().bor(c, z)
            }
            4 => self.sf(&f),
            5 => self.pf(&f),
            n => {
                let (s, o) = (self.sf(&f), self.of(&f));
                let less = self.b.ins().bxor(s, o);
                if n == 6 {
                    less
                } else {
                    let z = self.zf(&f);
                    self.b.ins().bor(less, z)
                }
            }
        };
        if no {
            self.b.ins().bxor_imm_u(v, 1)
        } else {
            v
        }
    }

    pub fn some_flags(&mut self, sets: u64, v: Value) -> Fl {
        let mut r = self.b.ins().band_imm_u(v, sets as i64);
        if sets != ALL {
            let old = self.arith();
            let old = self.b.ins().band_imm_u(old, (ALL & !sets) as i64);
            r = self.b.ins().bor(old, r);
        }
        let z = self.int(0);
        self.known(Fk::Bits, 8, z, z, r)
    }

    pub fn flags_if(&mut self, c: Value, then: Fl) -> Fl {
        let old = self.flags();
        let mut pick = |x, y| self.b.ins().select(c, x, y);
        Fl {
            kind: None,
            k: pick(then.k, old.k),
            a: pick(then.a, old.a),
            b: pick(then.b, old.b),
            r: pick(then.r, old.r),
        }
    }
}
