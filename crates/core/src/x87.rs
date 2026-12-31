//! The x87 unit around `softfpu`: register stack, exceptions and their unmasked behavior. Every
//! instruction checks for a pending exception, calculates, writes memory, which may fault, and only
//! then changes registers and the status word.

use crate::cpu::*;
use crate::ir::Op;
use softfpu::x86::{
    extended as ext, transcendental as tr, Computed, Double, Extended, Flags, Precision, Relation, Rounded, Rounding,
    Single, Unrounded,
};
use softfpu::Tininess;

type Res = Result<(), Fault>;

pub const IE: u16 = 1;
pub const DE: u16 = 2;
pub const ZE: u16 = 4;
pub const OE: u16 = 8;
pub const UE: u16 = 0x10;
pub const PE: u16 = 0x20;
pub const SF: u16 = 0x40;
pub const ES: u16 = 0x80;
pub const C0: u16 = 0x100;
pub const C1: u16 = 0x200;
pub const C2: u16 = 0x400;
pub const C3: u16 = 0x4000;
pub const BUSY: u16 = 0x8000;
const CC: u16 = C0 | C1 | C2 | C3;
const BEFORE: u16 = IE | DE | ZE;
const EMPTY: u16 = IE | SF;
const UNORDERED: u16 = C0 | C2 | C3;
const FULL: u16 = IE | SF | C1;

/// `Op::imm` holds the last 11 bits of the opcode as in FOP, these two flags, and from bit 16 on the
/// address of the instruction.
pub const WAITS: i64 = 0x800;
pub const NOTES: i64 = 0x1000;

const INDEF: Extended = ext::DEFAULT_NAN;
const ZERO: Extended = Extended { sign_exponent: 0, significand: 0 };
const ONE: Extended = Extended { sign_exponent: 0x3fff, significand: 1 << 63 };

type Opd = (Extended, bool);

impl X87 {
    pub fn status(&self) -> u16 {
        self.sw | (self.top as u16) << 11
    }

    pub fn set_status(&mut self, v: u16) {
        self.top = (v >> 11 & 7) as u8;
        self.sw = v & 0x477f;
        self.summary()
    }

    pub fn set_control(&mut self, v: u16) {
        self.cw = v & 0x1f3f | 0x40;
        self.summary()
    }

    fn summary(&mut self) {
        self.sw = self.sw & 0x477f | if self.sw & !self.cw & 0x3f != 0 { ES | BUSY } else { 0 }
    }

    #[inline(always)]
    fn at(&self, i: u8) -> usize {
        (self.top.wrapping_add(i) & 7) as usize
    }

    #[inline(always)]
    fn empty(&self, i: u8) -> bool {
        self.used >> self.at(i) & 1 == 0
    }

    #[inline(always)]
    fn get(&self, i: u8) -> Extended {
        let v = &self.st[self.at(i)];
        Extended { sign_exponent: v.se, significand: v.m }
    }

    #[inline(always)]
    fn reg(&self, i: u8) -> Option<Opd> {
        let v = self.get(i);
        if self.empty(i) {
            None
        } else {
            Some((v, denormal(v)))
        }
    }

    #[inline(always)]
    fn put(&mut self, i: u8, v: Extended) {
        let at = self.at(i);
        self.st[at] = F80 { m: v.significand, se: v.sign_exponent, pad: [0; 3] };
        self.used |= 1 << at;
    }

    #[inline(always)]
    fn free(&mut self, i: u8) {
        self.used &= !(1 << self.at(i))
    }

    #[inline(always)]
    fn pop(&mut self, n: u8) {
        for _ in 0..n {
            self.free(0);
            self.top = self.top + 1 & 7
        }
    }

    #[inline(always)]
    fn push(&mut self, v: Extended) {
        self.top = self.top.wrapping_sub(1) & 7;
        self.put(0, v)
    }

    #[inline(always)]
    fn rounding(&self) -> Rounding {
        [Rounding::Nearest, Rounding::Down, Rounding::Up, Rounding::TowardZero][(self.cw >> 10 & 3) as usize]
    }

    #[inline(always)]
    fn precision(&self) -> Precision {
        match self.cw >> 8 & 3 {
            0 => Precision::Single,
            2 => Precision::Double,
            _ => Precision::Extended,
        }
    }

    #[inline(always)]
    fn masked(&self, f: u16) -> bool {
        f & !self.cw & 0x3f == 0
    }

    #[inline(always)]
    fn raise(&mut self, f: u16) -> bool {
        let go = self.masked(f & BEFORE);
        self.sw = self.sw & !C1 | if go || f & SF != 0 { f } else { f & !(OE | UE | PE | C1) };
        if !self.masked(f) {
            self.sw |= ES | BUSY
        }
        go
    }

    fn raise_cc(&mut self, f: u16) -> bool {
        self.sw &= !CC;
        self.raise(f)
    }

    #[inline(always)]
    fn finish(&self, r: Computed<Extended>, pc: Precision) -> (Extended, u16) {
        match r {
            Computed::Finished(v, f) => (no_pseudo(v), bits(f)),
            Computed::Unfinished(u) => {
                self.open(u, ext::round(u, self.rounding(), pc), |u, rc| ext::round_unmasked(u, rc, pc))
            }
        }
    }

    fn finish_tr(&self, r: Computed<Extended>) -> (Extended, u16) {
        match r {
            Computed::Finished(v, f) => (v, bits(f)),
            Computed::Unfinished(u) => self.open(u, tr::round(u, self.rounding()), tr::round_unmasked),
        }
    }

    /// An unmasked overflow or underflow stores the result with a shifted exponent, so that the
    /// program can continue with it.
    #[inline(always)]
    fn open(
        &self,
        u: Unrounded<Extended>,
        r: Rounded<Extended>,
        again: impl Fn(Unrounded<Extended>, Rounding) -> Rounded<Extended>,
    ) -> (Extended, u16) {
        let mut r = r;
        if r.tiny && self.cw & UE == 0 || r.flags.contains(Flags::OVERFLOW) && self.cw & OE == 0 {
            r = again(u, self.rounding())
        }
        (r.value, bits(r.flags) | up(r.rounded_up))
    }
}

#[inline(always)]
fn up(v: bool) -> u16 {
    if v {
        C1
    } else {
        0
    }
}

#[inline(always)]
fn bits(f: Flags) -> u16 {
    if f == Flags::NONE {
        return 0;
    }
    [
        (Flags::INVALID, IE),
        (Flags::DIVIDE_BY_ZERO, ZE),
        (Flags::OVERFLOW, OE),
        (Flags::UNDERFLOW, UE),
        (Flags::INEXACT, PE),
    ]
    .iter()
    .fold(0, |a, (f1, b)| if f.contains(*f1) { a | b } else { a })
}

/// Encodings of the 8087 that all later processors refuse.
#[inline(always)]
fn odd(v: Extended) -> bool {
    v.sign_exponent & 0x7fff != 0 && v.significand >> 63 == 0
}

#[inline(always)]
fn denormal(v: Extended) -> bool {
    v.sign_exponent & 0x7fff == 0 && v.significand != 0
}

fn no_pseudo(v: Extended) -> Extended {
    if denormal(v) && v.significand >> 63 == 1 {
        Extended { sign_exponent: v.sign_exponent + 1, ..v }
    } else {
        v
    }
}

#[inline(always)]
fn nothing_to_do(a: Extended, b: Extended) -> Option<(Extended, u16)> {
    if odd(a) || odd(b) {
        return Some((INDEF, IE));
    }
    if a.is_nan() || b.is_nan() {
        let (v, f) = ext::propagate_nan(a, b);
        return Some((v, bits(f)));
    }
    None
}

#[inline(always)]
fn with_denormal(r: (Extended, u16), d: bool) -> (Extended, u16) {
    if d && r.1 & (IE | ZE) == 0 {
        (r.0, r.1 | DE)
    } else {
        r
    }
}

#[inline(always)]
fn calc(x: &X87, how: u8, a: Opd, b: Opd) -> (Extended, u16) {
    if let Some(r) = nothing_to_do(a.0, b.0) {
        return r;
    }
    let rc = x.rounding();
    let r = match how {
        0 => ext::add(a.0, b.0, rc),
        1 => ext::multiply(a.0, b.0),
        4 => ext::subtract(a.0, b.0, rc),
        5 => ext::subtract(b.0, a.0, rc),
        6 => ext::divide(a.0, b.0),
        _ => ext::divide(b.0, a.0),
    };
    with_denormal(x.finish(r, x.precision()), a.1 || b.1)
}

fn relation(a: Opd, b: Opd, quiet: bool) -> u16 {
    if odd(a.0) || odd(b.0) {
        return UNORDERED | IE;
    }
    let (r, f) = ext::compare(no_pseudo(a.0), no_pseudo(b.0), !quiet);
    let d = if (a.1 || b.1) && r != Relation::Unordered { DE } else { 0 };
    d | bits(f)
        | match r {
            Relation::Greater => 0,
            Relation::Less => C0,
            Relation::Equal => C3,
            Relation::Unordered => UNORDERED,
        }
}

fn read<const N: usize>(c: &mut Cpu, at: u64) -> Result<[u8; N], Fault> {
    let v = if c.seen.is_some() || c.outside.telling {
        let mut v = V::default();
        c.read(at, &mut v.bytes_mut()[..N])?;
        v
    } else {
        unsafe { crate::interp::vload(c, at, N)? }
    };
    let mut b = [0; N];
    b.copy_from_slice(&v.bytes()[..N]);
    Ok(b)
}

fn write(c: &mut Cpu, o: &Op, at: u64, b: &[u8]) -> Res {
    if o.c != 0 {
        Err(Fault::Protection)
    } else {
        c.write(at, b)
    }
}

fn read80(c: &mut Cpu, at: u64) -> Result<Extended, Fault> {
    Ok(Extended::from_bytes(read::<10>(c, at)?))
}

/// Number in memory: 0 float, 1 int32, 2 double, 3 int16 as in the opcode, and 4 int64.
#[inline(always)]
fn operand(c: &mut Cpu, at: u64, kind: u8) -> Result<Opd, Fault> {
    Ok(match kind {
        0 => {
            let v = Single(u32::from_le_bytes(read(c, at)?));
            (ext::widen_single(v), v.is_denormal())
        }
        2 => {
            let v = Double(u64::from_le_bytes(read(c, at)?));
            (ext::widen_double(v), v.is_denormal())
        }
        1 => (Extended::from_i64(i32::from_le_bytes(read(c, at)?) as i64), false),
        3 => (Extended::from_i64(i16::from_le_bytes(read(c, at)?) as i64), false),
        _ => (Extended::from_i64(i64::from_le_bytes(read(c, at)?)), false),
    })
}

fn load(x: &mut X87, v: Extended, f: u16) {
    if !x.empty(7) {
        if x.raise(FULL) {
            x.push(INDEF)
        }
    } else {
        x.raise(f);
        if x.masked(f & IE) {
            x.push(v)
        }
    }
}

fn compare(x: &mut X87, b: Option<Opd>, quiet: bool, pops: u8) {
    let f = match (x.reg(0), b) {
        (Some(a), Some(b)) => relation(a, b, quiet),
        _ => EMPTY | UNORDERED,
    };
    if x.raise_cc(f) {
        x.pop(pops)
    }
}

#[inline(always)]
fn arith(x: &mut X87, how: u8, b: Option<Opd>, to: u8, pops: u8) {
    if how & 6 == 2 {
        return compare(x, b, false, how & 1);
    }
    let (v, f) = match (x.reg(0), b) {
        (Some(a), Some(b)) => calc(x, how, a, b),
        _ => (INDEF, EMPTY),
    };
    if x.raise(f) {
        x.put(to, v);
        x.pop(pops)
    }
}

fn narrow(x: &X87, kind: u8, toward_zero: bool) -> ([u8; 10], usize, u16) {
    let mut b = [0u8; 10];
    let rc = if toward_zero { Rounding::TowardZero } else { x.rounding() };
    let v = x.get(0);
    let hole = x.empty(0);
    let bad = hole || odd(v);
    let why = if hole { EMPTY } else { IE };
    macro_rules! int {
        ($t:ty, $f:path, $n:expr) => {{
            let r = if bad { Rounded::exact(<$t>::MIN, Flags::INVALID) } else { $f(v, rc) };
            b[..$n].copy_from_slice(&r.value.to_le_bytes());
            ($n, if bad { why } else { bits(r.flags) | up(r.rounded_up) })
        }};
    }

    macro_rules! float {
        ($t:ident, $f:path, $n:expr, $indef:expr) => {{
            let (r, f) = if bad {
                ($t($indef), why)
            } else {
                match $f(v) {
                    Computed::Finished(v, f) => (v, bits(f)),
                    Computed::Unfinished(u) => {
                        let r = u.round(rc, Tininess::AfterRounding);
                        // unmasked, even an exact denormal result is an underflow
                        let tiny = if r.tiny && x.cw & UE == 0 { UE } else { 0 };
                        (r.value, bits(r.flags) | up(r.rounded_up) | tiny)
                    }
                }
            };
            b[..$n].copy_from_slice(&r.0.to_le_bytes());
            ($n, f)
        }};
    }
    let (n, f) = match kind {
        0 => float!(Single, ext::to_single, 4, 0xffc0_0000),
        2 => float!(Double, ext::to_double, 8, 0xfff8_0000_0000_0000),
        1 => int!(i32, ext::to_i32, 4),
        3 => int!(i16, ext::to_i16, 2),
        4 => int!(i64, ext::to_i64, 8),
        5 => {
            b = if hole { INDEF } else { v }.to_bytes();
            (10, if hole { EMPTY } else { 0 })
        }
        _ => {
            let r = if bad { Rounded::exact(ext::BCD_INDEFINITE, Flags::INVALID) } else { ext::to_bcd(v, rc) };
            b = r.value;
            (10, if bad { why } else { bits(r.flags) | up(r.rounded_up) })
        }
    };
    (b, n, f)
}

fn store(c: &mut Cpu, o: &Op, at: u64, kind: u8, toward_zero: bool, pops: u8) -> Res {
    let (b, n, f) = narrow(&c.regs.x87, kind, toward_zero);
    // memory stays unchanged if an exception other than inexact is unmasked
    let go = c.regs.x87.masked(f & !PE);
    if go {
        write(c, o, at, &b[..n])?
    }
    let x = &mut c.regs.x87;
    if go {
        x.raise(f);
        x.pop(pops)
    } else {
        x.raise(f & !(PE | C1));
    }
    Ok(())
}

fn unary(x: &mut X87, f: impl Fn(&X87, Extended) -> (Extended, u16)) {
    let (v, f) = match x.reg(0) {
        Some((v, d)) => nothing_to_do(v, v).unwrap_or_else(|| with_denormal(f(x, v), d)),
        None => (INDEF, EMPTY),
    };
    if x.raise(f) {
        x.put(0, v)
    }
}

fn binary(x: &mut X87, to: u8, pops: u8, f: impl Fn(&X87, Extended, Extended) -> (Extended, u16)) {
    let (v, f) = match (x.reg(0), x.reg(1)) {
        (Some((a, d)), Some((b, e))) => nothing_to_do(a, b).unwrap_or_else(|| with_denormal(f(x, a, b), d || e)),
        _ => (INDEF, EMPTY),
    };
    if x.raise(f) {
        x.put(to, v);
        x.pop(pops)
    }
}

fn two(x: &mut X87, f: impl Fn(&X87, Extended) -> Option<(Extended, Extended, u16)>) {
    let (a, b, f) = if x.empty(0) {
        (INDEF, INDEF, EMPTY)
    } else if !x.empty(7) {
        (INDEF, INDEF, FULL)
    } else {
        let v = x.get(0);
        match nothing_to_do(v, v) {
            Some((n, f)) => (n, n, f),
            None => match f(x, v) {
                Some((a, b, f)) => (a, b, with_denormal((a, f), denormal(v)).1),
                None => {
                    x.raise(C2);
                    return;
                }
            },
        }
    };
    if x.raise(f) {
        x.put(0, a);
        x.push(b)
    }
}

fn trig(x: &mut X87, f: impl Fn(&X87, Extended) -> Option<(Extended, Extended, u16)>) {
    x.sw &= !C2;
    two(x, f)
}

fn remainder(x: &mut X87, nearest: bool) {
    let mut quotient = None;
    let (v, f) = match (x.reg(0), x.reg(1)) {
        (Some((a, d)), Some((b, e))) => nothing_to_do(a, b).unwrap_or_else(|| {
            let (r, how) = if nearest { ext::remainder_nearest(a, b) } else { ext::remainder(a, b) };
            quotient = how;
            let (v, f) = x.finish(r, Precision::Extended);
            with_denormal((v, f & !C1), d || e)
        }),
        _ => (INDEF, EMPTY),
    };
    x.sw &= !C2;
    if x.raise(f) {
        x.put(0, v);
        match quotient {
            Some(ext::Reduction::Complete(q)) => {
                let bit = |n: u64, c: u16| if q & n != 0 { c } else { 0 };
                x.sw = x.sw & !CC | bit(1, C1) | bit(2, C3) | bit(4, C0)
            }
            Some(ext::Reduction::Partial) => x.sw = x.sw & !CC | C2,
            None => {}
        }
    }
}

fn examine(x: &mut X87) {
    let v = x.get(0);
    let e = v.sign_exponent & 0x7fff;
    let class = if x.empty(0) {
        C3 | C0
    } else if odd(v) {
        0
    } else if e == 0x7fff {
        if v.significand << 1 == 0 {
            C2 | C0
        } else {
            C0
        }
    } else if v.significand == 0 {
        C3
    } else if e == 0 {
        C3 | C2
    } else {
        C2
    };
    x.sw = x.sw & !CC | class | up(v.negative())
}

fn fcomi(c: &mut Cpu, i: u8, quiet: bool, pops: u8) {
    let x = &mut c.regs.x87;
    let (f, c1) = match (x.reg(0), x.reg(i)) {
        (Some(a), Some(b)) => (relation(a, b, quiet), x.sw & C1),
        _ => (EMPTY | UNORDERED, 0),
    };
    if x.raise(f & !CC) {
        x.pop(pops)
    }
    x.sw |= c1;
    let set = |bit, flag| if f & bit != 0 { flag } else { 0 };
    c.regs.set_arith(set(C0, CF) | set(C2, PF) | set(C3, ZF))
}

fn tags(x: &X87) -> u16 {
    (0..8).fold(0, |a, i| {
        let v = &x.st[i];
        let e = v.se & 0x7fff;
        let t = if x.used >> i & 1 == 0 {
            3
        } else if e == 0 && v.m == 0 {
            1
        } else if e == 0 || e == 0x7fff || v.m >> 63 == 0 {
            2
        } else {
            0
        };
        a | t << (2 * i)
    })
}

fn to_image(x: &X87, b: &mut [u8], wide: bool) {
    let words = [x.cw, x.status(), tags(x)];
    if wide {
        let d = [
            0xffff_0000 | words[0] as u32,
            0xffff_0000 | words[1] as u32,
            0xffff_0000 | words[2] as u32,
            x.ip as u32,
            (x.op as u32) << 16,
            x.dp as u32,
            0xffff_0000,
        ];
        d.iter().enumerate().for_each(|(i, v)| b[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes()))
    } else {
        let d = [words[0], words[1], words[2], x.ip as u16, 0, x.dp as u16, 0];
        d.iter().enumerate().for_each(|(i, v)| b[2 * i..2 * i + 2].copy_from_slice(&v.to_le_bytes()))
    }
}

fn from_image(x: &mut X87, b: &[u8], wide: bool) {
    let w = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
    let s = if wide { 4 } else { 2 };
    x.set_control(w(0));
    x.set_status(w(s));
    let t = w(2 * s);
    x.used = (0..8).fold(0, |a, i| if t >> (2 * i) & 3 == 3 { a } else { a | 1 << i });
    if wide {
        x.ip = w(12) as u64 | (w(14) as u64) << 16;
        x.op = w(18) & 0x7ff;
        x.dp = w(20) as u64 | (w(22) as u64) << 16;
    } else {
        (x.ip, x.op, x.dp) = (w(6) as u64, 0, w(10) as u64)
    }
}

fn environment(c: &mut Cpu, o: &Op, at: u64, all: bool, save: bool) -> Res {
    let wide = o.sz == 4;
    let mut b = [0u8; 108];
    let n = if wide { 28 } else { 14 };
    let size = if all { n + 80 } else { n };
    if save {
        to_image(&c.regs.x87, &mut b, wide);
        for i in 0..8 {
            b[n + 10 * i..n + 10 * i + 10].copy_from_slice(&c.regs.x87.get(i as u8).to_bytes())
        }
        write(c, o, at, &b[..size])?;
        let x = &mut c.regs.x87;
        if all {
            init(x)
        } else {
            x.set_control(x.cw | 0x3f)
        }
        return Ok(());
    }
    c.read(at, &mut b[..size])?;
    let x = &mut c.regs.x87;
    from_image(x, &b, wide);
    if all {
        for i in 0..8 {
            let v = Extended::from_bytes(b[n + 10 * i..n + 10 * i + 10].try_into().unwrap());
            let p = x.at(i as u8);
            (x.st[p].m, x.st[p].se) = (v.significand, v.sign_exponent)
        }
    }
    Ok(())
}

fn init(x: &mut X87) {
    *x = X87 { st: x.st, ..X87::default() }
}

pub fn run(c: &mut Cpu, o: &Op) -> Res {
    if o.imm & WAITS != 0 && c.regs.x87.sw & ES != 0 {
        return Err(Fault::X87);
    }
    let code = o.imm as u16 & 0x7ff;
    let at = c.regs.r[o.a as usize];
    if o.imm & NOTES == 0 {
        return control(c, o, code, at);
    }
    if code as u8 >= 0xc0 {
        registers(c, code)
    } else {
        memory(c, o, code, at)?;
    }
    let dp = at.wrapping_sub(c.regs.r[o.b as usize]) & if c.regs.bits != 64 { u32::MAX as u64 } else { u64::MAX };
    let x = &mut c.regs.x87;
    x.ip = (o.imm >> 16) as u64;
    if x.sw & ES != 0 {
        // newer Intel processors update these two only for unmasked exceptions
        x.op = code;
        if (code as u8) < 0xc0 {
            x.dp = dp
        }
    }
    Ok(())
}

fn memory(c: &mut Cpu, o: &Op, code: u16, at: u64) -> Res {
    let (group, how) = ((code >> 8) as u8, code as u8 >> 3 & 7);
    if group & 1 == 0 {
        let v = operand(c, at, group >> 1)?;
        arith(&mut c.regs.x87, how, Some(v), 0, 0);
        return Ok(());
    }
    let kind = group >> 1;
    match (group, how) {
        (7, 4) => {
            let b = read::<10>(c, at)?;
            load(&mut c.regs.x87, ext::from_bcd(b), 0)
        }
        (3, 5) => {
            let v = read80(c, at)?;
            load(&mut c.regs.x87, v, 0)
        }
        (_, 0) | (7, 5) => {
            let (v, d) = operand(c, at, if how == 5 { 4 } else { kind })?;
            let (v, f) = if v.is_nan() { ext::propagate_nan(v, v) } else { (v, Flags::NONE) };
            load(&mut c.regs.x87, v, bits(f) | if d { DE } else { 0 })
        }
        (5, 1) => store(c, o, at, 4, true, 1)?,
        (_, 1) => store(c, o, at, kind, true, 1)?,
        (_, 2 | 3) => store(c, o, at, kind, false, how - 2)?,
        (3, 7) => store(c, o, at, 5, false, 1)?,
        (7, 6) => store(c, o, at, 6, false, 1)?,
        (7, 7) => store(c, o, at, 4, false, 1)?,
        _ => unreachable!(),
    }
    Ok(())
}

fn registers(c: &mut Cpu, code: u16) {
    let (group, how, i) = ((code >> 8) as u8, code as u8 >> 3 & 7, code as u8 & 7);
    let cond = |c: &Cpu, n: u8| c.regs.cond([2, 4, 6, 10][n as usize]);
    if let (3, 5 | 6) | (7, 5 | 6) = (group, how) {
        return fcomi(c, i, how == 5, group >> 2);
    }
    if let (2 | 3, 0..=3) = (group, how) {
        // FCMOV: an empty register is a stack fault even if nothing is moved
        let yes = cond(c, how) == (group == 2);
        let x = &mut c.regs.x87;
        if x.empty(0) || x.empty(i) {
            if x.raise(EMPTY) {
                x.put(0, INDEF)
            }
            return;
        }
        if yes {
            x.put(0, x.get(i))
        }
        return;
    }
    let x = &mut c.regs.x87;
    match (group, how) {
        (0, _) => arith(x, how, x.reg(i), 0, 0),
        (2, 5) | (6, 3) => compare(x, x.reg(1), group == 2, 2),
        (4, _) => arith(x, how, x.reg(i), i, 0),
        (6, 2) => compare(x, x.reg(i), false, 1),
        (6, _) => arith(x, how, x.reg(i), i, 1),
        (1, 0) if x.empty(i) => {
            if x.raise(EMPTY) {
                x.push(INDEF)
            }
        }
        (1, 0) => load(x, x.get(i), 0),
        (1, 1) | (5, 1) | (7, 1) => {
            let f = if x.empty(0) || x.empty(i) { EMPTY } else { 0 };
            if x.raise(f) {
                let a = if x.empty(0) { INDEF } else { x.get(0) };
                let b = if x.empty(i) { INDEF } else { x.get(i) };
                x.put(0, b);
                x.put(i, a)
            }
        }
        (1, 2) => {}
        (1, 3) if x.empty(0) => {
            x.raise(0);
            x.pop(1)
        }
        (1, 3) | (5, 2 | 3) | (7, 2 | 3) => {
            let (v, f) = if x.empty(0) { (INDEF, EMPTY) } else { (x.get(0), 0) };
            if x.raise(f) {
                x.put(i, v);
                x.pop(!(group == 5 && how == 2) as u8)
            }
        }
        (5 | 7, 0) => {
            x.raise(0);
            x.free(i);
            x.pop((group == 7) as u8)
        }
        (5, 4 | 5) => compare(x, x.reg(i), true, how - 4),
        (1, _) => alone(x, code as u8),
        _ => unreachable!(),
    }
}

fn alone(x: &mut X87, code: u8) {
    let flip = |x: &mut X87, f: fn(u16) -> u16| {
        if x.empty(0) {
            if x.raise(EMPTY) {
                x.put(0, INDEF)
            }
        } else {
            x.raise(0);
            let at = x.at(0);
            x.st[at].se = f(x.st[at].se)
        }
    };
    match code {
        0xe0 => flip(x, |v| v ^ 0x8000),
        0xe1 => flip(x, |v| v & 0x7fff),
        0xe4 => compare(x, Some((ZERO, false)), false, 0),
        0xe5 => examine(x),
        0xe8..=0xee => {
            use ext::Constant::*;
            let k = [One, Log2Ten, Log2E, Pi, Log10Two, Ln2, Zero][code as usize - 0xe8];
            load(x, k.rounded(x.rounding()).value, 0)
        }
        0xf0 => unary(x, |x, v| x.finish_tr(tr::exp2m1(v))),
        0xf1 => binary(x, 1, 1, |x, a, b| x.finish_tr(tr::y_log2(a, b))),
        0xf2 => trig(x, |x, v| {
            let (t, f) = x.finish_tr(tr::tan(v)?);
            Some((t, if f & IE != 0 { t } else { ONE }, f))
        }),
        0xf3 => binary(x, 1, 1, |x, a, b| x.finish_tr(tr::atan2(b, a))),
        0xf4 => two(x, |_, v| {
            let (e, m, f) = ext::extract(v);
            Some((e, m, bits(f)))
        }),
        0xf5 => remainder(x, true),
        0xf6 => {
            x.raise(0);
            x.top = x.top.wrapping_sub(1) & 7
        }
        0xf7 => {
            x.raise(0);
            x.top = x.top + 1 & 7
        }
        0xf8 => remainder(x, false),
        0xf9 => binary(x, 1, 1, |x, a, b| x.finish_tr(tr::y_log2p1(a, b))),
        0xfa => unary(x, |x, v| x.finish(ext::sqrt(v), x.precision())),
        0xfb => trig(x, |x, v| {
            let (s, c) = tr::sin_cos(v)?;
            let ((s, f), (c, g)) = (x.finish_tr(s), x.finish_tr(c));
            Some((s, c, f & !C1 | g))
        }),
        0xfc => unary(x, |x, v| {
            let r = ext::round_to_integral(v, x.rounding());
            (r.value, bits(r.flags) | up(r.rounded_up))
        }),
        0xfd => binary(x, 0, 0, |x, a, b| x.finish(ext::scale(a, b), Precision::Extended)),
        0xfe | 0xff => {
            let (f, v) = (if code == 0xfe { tr::sin } else { tr::cos }, x.get(0));
            x.sw &= !C2;
            if !x.empty(0) && !odd(v) && (0x3fff + 63..0x7fff).contains(&v.exponent()) {
                x.raise(C2);
                return;
            }
            unary(x, |x, v| x.finish_tr(f(v).unwrap()))
        }
        _ => unreachable!(),
    }
}

fn control(c: &mut Cpu, o: &Op, code: u16, at: u64) -> Res {
    match ((code >> 8) as u8, code as u8 >> 3 & 7, code as u8 >= 0xc0) {
        (1, 4, false) => environment(c, o, at, false, false),
        (1, 5, false) => {
            let v = u16::from_le_bytes(read(c, at)?);
            c.regs.x87.set_control(v);
            Ok(())
        }
        (1, 6, false) => environment(c, o, at, false, true),
        (1, 7, false) => write(c, o, at, &c.regs.x87.cw.to_le_bytes()),
        (5, 4, false) => environment(c, o, at, true, false),
        (5, 6, false) => environment(c, o, at, true, true),
        (5, 7, false) => write(c, o, at, &c.regs.x87.status().to_le_bytes()),
        (7, 4, true) => {
            let r = &mut c.regs.r[o.d as usize];
            *r = *r & !0xffff | c.regs.x87.status() as u64;
            Ok(())
        }
        (3, 4, true) => {
            match code as u8 {
                0xe2 => c.regs.x87.sw &= CC,
                0xe3 => init(&mut c.regs.x87),
                _ => {}
            }
            Ok(())
        }
        _ => Ok(()),
    }
}
