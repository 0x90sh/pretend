//! The enhanced multiply-accumulate unit of ColdFire with four 48-bit accumulators, each kept as one
//! integer. In integer mode a register reads the lowest 32 bits, in fractional mode there are 8 more
//! bits below them.

use super::*;

const LOW: u64 = (1 << 48) - 1;
const SAT: u64 = 0x80;
const UNSIGNED: u64 = 0x40;
const FRACTION: u64 = 0x20;
const ROUND: u64 = 0x10;

fn sext48(v: u64) -> i64 {
    (v << 16) as i64 >> 16
}

fn nearest(v: i64, n: u32) -> i64 {
    let (r, rest, half) = (v >> n, v & ((1 << n) - 1), 1 << (n - 1));
    r + (rest > half || rest == half && r & 1 == 1) as i64
}

pub(super) fn get(r: &Regs, i: usize) -> u32 {
    (r.sys[ACC + i] >> if r.sys[MACSR] & FRACTION != 0 { 8 } else { 0 }) as u32
}

pub(super) fn set(r: &mut Regs, i: usize, v: u32) {
    let s = v as i32 as i64;
    r.sys[ACC + i] = LOW
        & match r.sys[MACSR] & (FRACTION | UNSIGNED) {
            0 => s as u64,
            UNSIGNED => v as u64,
            _ => (s << 8) as u64,
        }
}

pub(super) fn get_ext(r: &Regs, i: usize) -> u32 {
    let one =
        |v: u64| (if r.sys[MACSR] & FRACTION != 0 { v >> 32 & 0xff00 | v & 255 } else { v >> 32 & 0xffff }) as u32;
    one(r.sys[ACC + 2 * i]) | one(r.sys[ACC + 2 * i + 1]) << 16
}

pub(super) fn set_ext(r: &mut Regs, i: usize, v: u32) {
    let frac = r.sys[MACSR] & FRACTION != 0;
    for (a, x) in [(2 * i, v & 0xffff), (2 * i + 1, v >> 16)] {
        let (x, old) = (x as u64, &mut r.sys[ACC + a]);
        *old = if frac { *old & 0xff_ffff_ff00 | (x & 0xff00) << 32 | x & 255 } else { *old & 0xffff_ffff | x << 32 }
    }
}

fn taken(s: u64, v: u64) -> u32 {
    let a = sext48(v);
    let sat = s & SAT != 0;
    let limit = |a: i64, most: i64| if sat { a.clamp(-most - 1, most) } else { a };
    match (s & FRACTION != 0, s & UNSIGNED != 0) {
        (false, false) => limit(a, i32::MAX as i64) as u32,
        (false, true) if sat && v >> 32 != 0 => u32::MAX,
        (false, true) => v as u32,
        (true, false) => limit(if s & ROUND != 0 { nearest(a, 8) } else { a >> 8 }, i32::MAX as i64) as u32,
        (true, true) => limit(nearest(a, 24), i16::MAX as i64) as u16 as u32,
    }
}

fn flags(r: &mut Regs, i: usize) {
    let v = r.sys[ACC + i];
    let mut s = r.sys[MACSR] & !15;
    s |= (v >> 47 & 1) << 3 | ((v == 0) as u64) << 2 | (s >> (8 + i) & 1) << 1;
    let a = sext48(v);
    s |= match s & (FRACTION | UNSIGNED) {
        0 => a != a as i32 as i64,
        UNSIGNED => v >> 32 != 0,
        _ => a >> 39 != 0 && a >> 39 != -1,
    } as u64;
    r.sys[MACSR] = s
}

fn add(r: &mut Regs, i: usize, (p, too_large): (i64, Option<bool>), less: bool) {
    let s = r.sys[MACSR];
    let pav = 1 << (8 + i);
    // a saturated accumulator keeps its value until it is written again
    if s & SAT != 0 && s & pav != 0 {
        return flags(r, i);
    }
    let p = if less { -p } else { p };
    let unsigned = s & (FRACTION | UNSIGNED) == UNSIGNED;
    let old = r.sys[ACC + i];
    let mut v = if unsigned { old as i64 } else { sext48(old) } + p;
    if too_large.is_some() || if unsigned { !(0..=LOW as i64).contains(&v) } else { v != sext48(v as u64) } {
        r.sys[MACSR] |= pav;
        if s & SAT != 0 {
            let below = too_large.map_or(v < 0, |neg| neg != less);
            v = match (s & (FRACTION | UNSIGNED), below) {
                (0, true) => -0x8000_0000,
                (0, false) => 0x7fff_ffff,
                (UNSIGNED, true) => 0,
                (UNSIGNED, false) => LOW as i64,
                (_, true) => -0x80_0000_0000,
                (_, false) => 0x7f_ffff_ff00,
            }
        }
    }
    r.sys[ACC + i] = v as u64 & LOW;
    flags(r, i)
}

pub(super) unsafe fn m_acc(c: &mut Cpu, o: &Op) -> bool {
    let (x, r) = (o.imm as u64, &mut c.regs);
    let s = r.sys[MACSR];
    let (a, b) = (r.r[o.a as usize] as u32, r.r[o.b as usize] as u32);
    let half = |v: u32, up: bool| if up { v >> 16 } else { v & 0xffff };
    let words = x & 0x800 == 0;
    let (a, b) = if words { (half(a, x & 0x80 != 0), half(b, x & 0x40 != 0)) } else { (a, b) };
    let scale = |p: i64| match x >> 9 & 3 {
        1 => p << 1,
        3 => p >> 1,
        _ => p,
    };
    let p = match (s & (FRACTION | UNSIGNED), words) {
        (0, true) => (scale(a as i16 as i64 * b as i16 as i64), None),
        (0, false) => {
            let p = a as i32 as i64 * b as i32 as i64;
            let q = p << 24 >> 24;
            (scale(q), (p != q).then_some(p < 0))
        }
        (UNSIGNED, _) => {
            let p = a as u64 * b as u64;
            (scale((p & 0xff_ffff_ffff) as i64), (p >> 40 != 0).then_some(false))
        }
        _ => {
            let up = if words { 16 } else { 0 };
            let p = (a << up) as i32 as i64 * (b << up) as i32 as i64;
            (if s & ROUND != 0 { nearest(p, 23) } else { p >> 23 }, None)
        }
    };
    let less = x & 0x100 != 0;
    let i = (x >> 4 & 1) << 1 | x >> 16 & 1;
    add(r, i as usize, p, less);
    if x & 1 != 0 {
        add(r, (x >> 2 & 3) as usize, p, less != (x & 2 != 0))
    }
    false
}

/// d = a register of the unit. imm: 0 to 3 accumulator, 4 to 7 accumulator and clear, 8 and 9
/// extension words, 10 MACSR, 11 MASK.
pub(super) unsafe fn m_get(c: &mut Cpu, o: &Op) -> bool {
    let r = &mut c.regs;
    let n = o.imm as usize;
    r.r[o.d as usize] = match n {
        0..=7 => {
            let v = taken(r.sys[MACSR], r.sys[ACC + (n & 3)]);
            if n > 3 {
                r.sys[ACC + (n & 3)] = 0;
                r.sys[MACSR] &= !(1 << (8 + (n & 3)))
            }
            v
        }
        8 | 9 => get_ext(r, n - 8),
        10 => r.sys[MACSR] as u32,
        _ => r.sys[MASK] as u32 | 0xffff_0000,
    } as u64;
    false
}

pub(super) unsafe fn m_set(c: &mut Cpu, o: &Op) -> bool {
    let v = reg!(c, o.a) as u32;
    let r = &mut c.regs;
    let n = o.imm as usize;
    match n {
        0..=3 => {
            set(r, n, v);
            r.sys[MACSR] &= !(1 << (8 + n));
            flags(r, n);
            r.sys[MACSR] &= !3
        }
        8 | 9 => set_ext(r, n - 8, v),
        10 => r.sys[MACSR] = v as u64 & 0xfff,
        11 => r.sys[MASK] = v as u64 & 0xffff,
        _ => {
            let (from, to) = (n >> 2 & 3, n & 3);
            r.sys[ACC + to] = r.sys[ACC + from];
            let s = r.sys[MACSR];
            r.sys[MACSR] = s & !(1 << (8 + to)) | (s >> (8 + from) & 1) << (8 + to);
            flags(r, to)
        }
    }
    false
}

const TO: u8 = arg::of(arg::R, arg::NO, arg::NO, arg::NO);
const FROM: u8 = arg::of(arg::NO, arg::R, arg::NO, arg::NO);

impl I<'_> {
    pub(super) fn line_a(&mut self, w: u16) -> R<Done> {
        let (n, m) = (w >> 9 & 7, w >> 6 & 7);
        if m == 5 && self.has(feat::CF_B) {
            let e = self.ea(w, 4, ALT)?;
            let v = if n == 0 { u32::MAX } else { n as u32 };
            self.store(e, 4, V::I(v));
            self.logic(4, V::I(v));
            match e {
                Ea::D(r) => self.l.movi(r, v as u64),
                Ea::A(_) => {
                    let t = self.reg(V::I(v));
                    self.set_a(w & 7, t)
                }
                _ => {}
            }
            return Ok(Done::Next);
        }
        if !self.has(feat::EMAC) {
            return Err(No::Raise(trap(10)));
        }
        if w & 0x100 == 0 {
            return self.mac(w);
        }
        let r = (w & 15) as u8;
        let which = match n {
            0..=3 => n as i64,
            4 => 10,
            5 => 8,
            6 => 11,
            _ => 9,
        };
        match m {
            4 if n < 4 && w & 0x3c == 0x10 => {
                self.l.call(
                    F::m_set.number(),
                    arg::of(arg::NO, arg::NO, arg::NO, arg::NO),
                    ZERO,
                    ZERO,
                    ZERO,
                    (16 | (w & 3) << 2 | n) as i64,
                );
            }
            4 => {
                let e = self.ea(w, 4, DN | AN | IMM)?;
                let v = self.load(e, 4);
                self.l.call(F::m_set.number(), FROM, ZERO, v, ZERO, which);
            }
            7 if w == 0xa9c0 => {
                let t = self.t();
                self.l.call(F::m_get.number(), TO, t, ZERO, ZERO, 10);
                self.ccr_from(t);
                self.set(FX, false)
            }
            6 | 7 if w & 0x30 == 0 && (m == 6 || n < 4) => {
                self.l.call(F::m_get.number(), TO, r, ZERO, ZERO, if m == 7 { which + 4 } else { which });
            }
            _ => return Err(ILLEGAL),
        }
        Ok(Done::Next)
    }

    fn mac(&mut self, w: u16) -> R<Done> {
        let mut x = self.w();
        let r = (w >> 9 & 7 | w >> 3 & 8) as u8;
        let mut acc = w >> 7 & 1;
        let (mut a, mut b, mut load) = (r, (w & 15) as u8, None);
        if w & 0x30 != 0 {
            acc ^= 1;
            let e = self.ea(w, 4, IND | INC | DEC | OFF)?;
            let mut at = self.place(e)?;
            if x & 0x20 != 0 {
                // MASK implements ring buffers. With (An)+ it is applied to the incremented address
                let (m, t, n) = (self.t(), self.t(), w as usize & 7);
                self.l.call(F::m_get.number(), TO, m, ZERO, ZERO, 11);
                let inc = w & 0x38 == 0x18;
                self.l.op(K::And, 4, t, if inc { self.new[n] } else { at }, m);
                if self.new[n] != ZERO {
                    self.new[n] = t
                }
                if !inc {
                    at = t
                }
            }
            let v = self.t();
            self.l.read(4, false, v, at, 0);
            (a, b, load) = ((x >> 12) as u8, (x & 15) as u8, Some(v));
            x &= !15
        }
        self.l.call(
            F::m_acc.number(),
            arg::of(arg::NO, arg::R, arg::R, arg::NO),
            ZERO,
            a,
            b,
            x as i64 | (acc as i64) << 16,
        );
        match load {
            Some(v) if r > 7 => self.set_a(r as u16, v),
            Some(v) => self.mov(4, r, v),
            None => {}
        }
        Ok(Done::Next)
    }
}
