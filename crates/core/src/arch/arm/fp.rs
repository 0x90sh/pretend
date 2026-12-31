//! VFP: scalar floating point, its loads, stores and register transfers.

use super::*;
use crate::cpu::{Cpu, Fault, V};
use crate::soft::{ex, Bad, Best, Class, Env, Fmt, Num, Pick, Round, D, H, S};
use crate::vec::VOp;

const QC: u64 = 1 << 27;
const AHP: u64 = 1 << 26;
const DN: u64 = 1 << 25;
const FZ_ON: u64 = 1 << 24;
const FZ16: u64 = 1 << 19;
const KEPT: u64 = 0x0ff7_0000 | FZ16;

fn fpscr_low(r: &Regs) -> u64 {
    let e = r.fpe;
    let tiny = (e & ex::OUT_FLUSHED != 0) as u64;
    r.fcr | (e & 31) as u64 | tiny << 3 | ((e & ex::IN_FLUSHED) as u64) << 2
}

pub fn fpscr(r: &Regs) -> u64 {
    fpscr_low(r) | r.r[FPF as usize] << 28
}

pub fn set_fpscr(r: &mut Regs, v: u64) -> bool {
    let m = r.mode & kind::M != 0;
    r.r[FPF as usize] = v >> 28 & 15;
    r.fcr = v & if m { KEPT & !0x37_0000 } else { KEPT };
    r.fpe = (v & 31 | v >> 2 & 32) as u32;
    let short = r.fcr >> 16 & 7 != 0;
    match own_of(it_of(own(r.mode)), short) {
        Some(o) => {
            r.mode = with_own(r.mode, o);
            true
        }
        None => false,
    }
}

pub(super) unsafe fn fpscr_read(c: &mut Cpu, o: &Op) -> bool {
    reg!(c, o.d) = fpscr_low(&c.regs);
    false
}

/// Ends the block, since the length of short vectors changes how code is decoded.
pub(super) unsafe fn fpscr_write(c: &mut Cpu, o: &Op) -> bool {
    let old = c.regs.mode;
    if it_of(own(old)) != 0 {
        c.regs.mode = it_next(old)
    }
    if o.c == ZERO || reg!(c, o.c) != 0 {
        let v = reg!(c, o.a);
        if !set_fpscr(&mut c.regs, v) {
            c.regs.mode = old;
            return bad(c, Fault::Invalid);
        }
    }
    false
}

pub(super) unsafe fn fp_on(c: &mut Cpu, o: &Op) -> bool {
    if c.regs.mode & kind::M != 0 {
        // the first use after an exception or reset starts with a fresh FPSCR
        let runs = o.c == ZERO || reg!(c, o.c) != 0;
        reg!(c, o.d) = if runs && sys::fp_first(&mut c.regs) { 0 } else { reg!(c, o.a) };
        return false;
    }
    only!(c, o);
    if sys::fp_is_on(&c.regs) {
        false
    } else {
        bad(c, Fault::Invalid)
    }
}

pub(super) unsafe fn fp_sys(c: &mut Cpu, o: &Op) -> bool {
    only!(c, o);
    let i = o.imm as usize & 255;
    if o.imm >> 8 & 1 == 1 {
        let v = reg!(c, o.a);
        c.regs.sys[i] = if i == sys::FPEXC { v & 0x4000_0000 } else { v }
    } else {
        reg!(c, o.d) = c.regs.sys[i]
    }
    false
}

pub(super) fn rounding(c: &Cpu) -> Round {
    [Round::Even, Round::Up, Round::Down, Round::Zero][(c.regs.fcr >> 22 & 3) as usize]
}

pub(super) fn env(c: &Cpu, f: Fmt) -> Env {
    let fcr = c.regs.fcr;
    let small = fcr & if f == H { FZ16 } else { FZ_ON } != 0;
    Env {
        round: rounding(c),
        pick: if fcr & DN != 0 { Pick::Default } else { Pick::SnanFirst },
        tiny_before: true,
        flush_in: small,
        flush_out: small,
        loose: c.regs.fpe & ex::INEXACT != 0,
        ..Env::default()
    }
}

pub(super) fn env_n(c: &Cpu, f: Fmt) -> Env {
    let small = f != H || c.regs.fcr & FZ16 != 0;
    Env { round: Round::Even, pick: Pick::Default, flush_in: small, flush_out: small, ..env(c, f) }
}

pub(super) fn fmt(sz: u8) -> Fmt {
    match sz {
        2 => H,
        4 => S,
        _ => D,
    }
}

pub(super) fn get(v: &V, at: u32, sz: u8) -> u128 {
    (v.0[at as usize / 2 & 1] >> (32 * (at & 1)) & crate::cpu::mask(sz)) as u128
}

fn set(v: &mut V, at: u32, sz: u8, x: u128) {
    let w = &mut v.0[at as usize / 2 & 1];
    *w = if sz == 8 { x as u64 } else { *w & !(0xffff_ffff << (32 * (at & 1))) | (x as u64) << (32 * (at & 1)) }
}

#[derive(Clone, Copy, PartialEq, Debug)]
#[repr(u8)]
enum Two {
    Mla,
    Mls,
    Nmls,
    Nmla,
    Mul,
    Nmul,
    Add,
    Sub,
    Div,
    Fnms,
    Fnma,
    Fma,
    Fms,
    MaxNm,
    MinNm,
    Mov,
    Abs,
    Neg,
    Sqrt,
}

const TWO: [Two; 19] = {
    use Two::*;
    [Mla, Mls, Nmls, Nmla, Mul, Nmul, Add, Sub, Div, Fnms, Fnma, Fma, Fms, MaxNm, MinNm, Mov, Abs, Neg, Sqrt]
};

fn work(e: &mut Env, f: Fmt, k: Two, d: u128, a: u128, b: u128) -> u128 {
    let s = f.sign();
    match k {
        Two::Mla | Two::Mls | Two::Nmls | Two::Nmla => {
            let p = e.mul(f, a, b);
            let p = if matches!(k, Two::Mls | Two::Nmla) { p ^ s } else { p };
            e.add(f, if matches!(k, Two::Nmls | Two::Nmla) { d ^ s } else { d }, p)
        }
        Two::Mul => e.mul(f, a, b),
        Two::Nmul => e.mul(f, a, b) ^ s,
        Two::Add => e.add(f, a, b),
        Two::Sub => e.sub(f, a, b),
        Two::Div => e.div(f, a, b),
        Two::Fnms => fma(e, f, d ^ s, a, b),
        Two::Fnma => fma(e, f, d ^ s, a ^ s, b),
        Two::Fma => fma(e, f, d, a, b),
        Two::Fms => fma(e, f, d, a ^ s, b),
        Two::MaxNm => e.best(f, a, b, true, false, Best::Number),
        Two::MinNm => e.best(f, a, b, false, false, Best::Number),
        Two::Mov => b,
        Two::Abs => b & !s,
        Two::Neg => b ^ s,
        Two::Sqrt => e.sqrt(f, b),
    }
}

/// d + a * b, rounded once. The addend is checked for NaN first, and infinity times zero gives the
/// default NaN even if the addend is a quiet NaN.
pub(super) fn fma(e: &mut Env, f: Fmt, d: u128, a: u128, b: u128) -> u128 {
    let quiet = f.is_nan(d) && d >> (f.m - 1) & 1 == 1;
    if quiet && inf_zero(e, f, a, b) {
        e.ex |= ex::INVALID;
        return e.default_nan(f);
    }
    e.fma(f, a, b, d, [2, 0, 1])
}

pub(super) fn inf_zero(e: &mut Env, f: Fmt, a: u128, b: u128) -> bool {
    let (a, b) = (e.open(f, a).c, e.open(f, b).c);
    (a, b) == (Class::Inf, Class::Zero) || (a, b) == (Class::Zero, Class::Inf)
}

fn places(imm: i64) -> (u32, u32, u32) {
    (imm as u32 >> 8 & 3, imm as u32 >> 10 & 3, imm as u32 >> 12 & 3)
}

macro_rules! vreg {
    ($c:expr, $i:expr) => {
        *$c.regs.v.get_unchecked_mut($i as usize)
    };
}

pub(super) use vreg;

pub(super) unsafe fn f_two(c: &mut Cpu, o: &Op) -> bool {
    only!(c, o);
    let (f, (pd, pa, pb)) = (fmt(o.sz), places(o.imm));
    let mut e = env(c, f);
    let (d, a, b) = (get(&vreg!(c, o.d), pd, o.sz), get(&vreg!(c, o.a), pa, o.sz), get(&vreg!(c, o.b), pb, o.sz));
    let v = work(&mut e, f, TWO[o.imm as usize & 255], d, a, b);
    c.regs.fpe |= e.ex;
    set(&mut vreg!(c, o.d), pd, o.sz, v);
    false
}

pub(super) unsafe fn f_short(c: &mut Cpu, o: &Op) -> bool {
    only!(c, o);
    let (f, k) = (fmt(o.sz), TWO[o.imm as usize & 255]);
    let n = |s: u32| o.imm as u32 >> s & 63;
    let (mut d, mut a, mut b) = (n(8), n(14), n(20));
    // short vectors wrap around within their bank, and the first bank holds scalars
    let (size, all) = if o.sz == 8 { (4, 15) } else { (8, 31) };
    let first = |i: u32| i & all & !(size - 1) == 0;
    let step = if c.regs.fcr >> 20 & 3 == 3 { 2 } else { 1 };
    let count = if first(d) { 1 } else { (c.regs.fcr >> 16 & 7) + 1 };
    let same = first(b);
    let next = |i: u32| i & !(size - 1) | (i + step) & (size - 1);
    let place = |i: u32| if o.sz == 8 { (i as usize / 2, i % 2 * 2) } else { (i as usize / 4, i % 4) };
    let mut e = env(c, f);
    for _ in 0..count {
        let take = |c: &Cpu, i: u32| get(&c.regs.v[place(i).0], place(i).1, o.sz);
        let (x, y, z) = (take(c, d), take(c, a), take(c, b));
        let v = work(&mut e, f, k, x, y, z);
        set(&mut c.regs.v[place(d).0], place(d).1, o.sz, v);
        (d, a) = (next(d), next(a));
        if !same {
            b = next(b)
        }
    }
    c.regs.fpe |= e.ex;
    false
}

pub(super) unsafe fn f_cmp(c: &mut Cpu, o: &Op) -> bool {
    reg!(c, o.d) = 0;
    only!(c, o);
    let (f, (_, pa, pb)) = (fmt(o.sz), places(o.imm));
    let mut e = env(c, f);
    let b = if o.imm & 2 != 0 { 0 } else { get(&vreg!(c, o.b), pb, o.sz) };
    let r = e.compare(f, get(&vreg!(c, o.a), pa, o.sz), b, o.imm & 1 == 1);
    c.regs.fpe |= e.ex;
    reg!(c, o.d) = match r {
        Some(r) if r.is_lt() => 8,
        Some(r) if r.is_eq() => 6,
        Some(_) => 2,
        None => 3,
    };
    false
}

/// Rounds to an integer in the same format. imm: 0 nearest away, 1 nearest even, 2 up, 3 down, 4
/// current mode, 5 towards zero, 6 current mode with INEXACT.
pub(super) unsafe fn f_rint(c: &mut Cpu, o: &Op) -> bool {
    only!(c, o);
    let (f, (pd, _, pb)) = (fmt(o.sz), places(o.imm));
    let mut e = env(c, f);
    let k = o.imm as usize & 255;
    e.round = way(k, e.round);
    let v = e.round_int(f, get(&vreg!(c, o.b), pb, o.sz));
    c.regs.fpe |= e.ex & if k == 6 { !0 } else { !ex::INEXACT };
    set(&mut vreg!(c, o.d), pd, o.sz, v);
    false
}

pub(super) fn way(k: usize, now: Round) -> Round {
    match k {
        0 => Round::Away,
        1 => Round::Even,
        2 => Round::Up,
        3 => Round::Down,
        5 => Round::Zero,
        _ => now,
    }
}

/// Converts to a 32 or 16-bit integer. imm: rounding as above, bit 3 unsigned, bit 4 16 bits, from
/// bit 16 on the fraction bits.
pub(super) unsafe fn f_to_int(c: &mut Cpu, o: &Op) -> bool {
    only!(c, o);
    let (f, (pd, _, pb)) = (fmt(o.sz), places(o.imm));
    let mut e = env(c, f);
    e.round = way(o.imm as usize & 7, e.round);
    let (unsigned, bits) = (o.imm >> 3 & 1 == 1, if o.imm >> 4 & 1 == 1 { 16 } else { 32 });
    let v = whole(&mut e, f, get(&vreg!(c, o.b), pb, o.sz), bits, unsigned, (o.imm >> 16) as i32);
    c.regs.fpe |= e.ex;
    let v = v as u32;
    let (n, v) = if o.imm >> 5 & 1 == 1 && o.sz == 8 { (8, v as i32 as i64 as u64) } else { (4, v as u64) };
    let v = if unsigned && n == 8 { v as u32 as u64 } else { v };
    set(&mut vreg!(c, o.d), pd, n, v as u128);
    false
}

pub(super) fn whole(e: &mut Env, f: Fmt, v: u128, bits: u32, unsigned: bool, point: i32) -> i64 {
    let (lo, hi) = if unsigned { (0, (1i64 << bits) - 1) } else { (-(1i64 << (bits - 1)), (1i64 << (bits - 1)) - 1) };
    match e.to_int(f, v, bits, !unsigned, point) {
        Ok(v) => v as i64,
        Err(Bad::Nan) => 0,
        Err(Bad::TooBig) => hi,
        Err(Bad::TooSmall) => lo,
    }
}

pub(super) unsafe fn f_from_int(c: &mut Cpu, o: &Op) -> bool {
    only!(c, o);
    let (f, (pd, _, pb)) = (fmt(o.sz), places(o.imm));
    let mut e = env(c, f);
    if o.imm >> 5 & 1 == 1 {
        e.round = Round::Even
    }
    let v = get(&vreg!(c, o.b), pb, 4) as u32;
    let v = match (o.imm >> 3 & 1 == 1, o.imm >> 4 & 1 == 1) {
        (true, true) => v as u16 as i128,
        (true, false) => v as i128,
        (false, true) => v as i16 as i128,
        (false, false) => v as i32 as i128,
    };
    let v = e.from_int(f, v, (o.imm >> 16) as i32);
    c.regs.fpe |= e.ex;
    set(&mut vreg!(c, o.d), pd, o.sz, v);
    false
}

pub(super) unsafe fn f_js(c: &mut Cpu, o: &Op) -> bool {
    only!(c, o);
    let (pd, _, pb) = places(o.imm);
    let mut e = env(c, D);
    e.round = Round::Zero;
    let n = e.open(D, get(&vreg!(c, o.b), pb, 8));
    let raw = get(&vreg!(c, o.b), pb, 8) as u64;
    let mut v = 0u32;
    let lost;
    match n.c {
        Class::Zero => lost = raw >> 63 == 1,
        Class::Num => {
            let m = n.m >> 64;
            let whole = if n.e < 0 {
                0
            } else if n.e <= 63 {
                (m >> (63 - n.e)) as u64
            } else if n.e < 96 {
                ((m as u64) << (n.e - 63)) as u32 as u64
            } else {
                0
            };
            v = if n.neg { (whole as u32).wrapping_neg() } else { whole as u32 };
            let back = v as i32 as f64;
            let exact = back == f64::from_bits(raw);
            lost = !exact;
            if n.e >= 32 || (v as i32 as i64) != if n.neg { -(whole as i64) } else { whole as i64 } {
                e.ex |= ex::INVALID
            } else if !exact {
                e.ex |= ex::INEXACT
            }
        }
        _ => {
            e.ex |= ex::INVALID;
            lost = true
        }
    }
    c.regs.fpe |= e.ex;
    set(&mut vreg!(c, o.d), pd, 4, v as u128);
    reg!(c, FPF) = (!lost as u64) << 2;
    false
}

/// The alternative half precision format of ARM has no infinity and no NaN.
fn open_alt(v: u128) -> Num {
    if v >> 10 & 31 == 31 {
        return Num { neg: v >> 15 & 1 == 1, c: Class::Num, e: 16, m: 1 << 127 | (v & 0x3ff) << 117, sig: false };
    }
    Env::default().open(H, v)
}

fn close_alt(e: &mut Env, n: Num) -> u128 {
    let s = (n.neg as u128) << 15;
    let most = |e: &mut Env, v| {
        e.ex |= ex::INVALID;
        s | v
    };
    match n.c {
        Class::Nan => most(e, 0),
        Class::Inf => most(e, 0x7fff),
        Class::Num if n.e > 0 => {
            let old = e.ex;
            let v = e.pack(H, Num { e: n.e - 1, ..n });
            if e.ex & !old & ex::OVERFLOW != 0 || H.is_inf(v) {
                e.ex = old;
                return most(e, 0x7fff);
            }
            v + 0x400
        }
        _ => e.pack(H, n),
    }
}

pub(super) fn change(c: &Cpu, e: &mut Env, from: Fmt, to: Fmt, v: u128) -> u128 {
    let alt = c.regs.fcr & AHP != 0;
    let flush = e.flush_out;
    if from == H {
        e.flush_in = false;
        if alt {
            let n = open_alt(v);
            return e.pack(to, n);
        }
        return e.convert(from, to, v);
    }
    if to == H {
        let n = e.open(from, v);
        e.flush_out = false;
        let v = if alt {
            close_alt(e, n)
        } else if n.c == Class::Nan {
            e.nan_of(to, &[n])
        } else {
            e.pack(to, n)
        };
        e.flush_out = flush;
        return v;
    }
    e.convert(from, to, v)
}

pub(super) unsafe fn f_change(c: &mut Cpu, o: &Op) -> bool {
    only!(c, o);
    let (pd, _, pb) = places(o.imm);
    let (na, nd) = (o.imm as u8 & 15, o.imm as u8 >> 4);
    let mut v = get(&vreg!(c, o.b), pb, na.max(4));
    if na == 2 {
        v = v >> (o.imm >> 14 & 1) * 16 & 0xffff
    }
    let mut e = env(c, S);
    let v = change(c, &mut e, fmt(na), fmt(nd), v);
    c.regs.fpe |= e.ex;
    if nd == 2 {
        let at = (o.imm as u32 >> 15 & 1) * 16;
        let old = get(&vreg!(c, o.d), pd, 4);
        set(&mut vreg!(c, o.d), pd, 4, old & !(0xffff << at) | v << at)
    } else {
        set(&mut vreg!(c, o.d), pd, nd, v)
    }
    false
}

pub(super) unsafe fn v_multi(c: &mut Cpu, o: &Op) -> bool {
    only!(c, o);
    let (first, n) = (o.imm as usize & 63, o.imm as usize >> 6 & 63);
    let (double, load) = (o.imm >> 12 & 1 == 1, o.imm >> 13 & 1 == 1);
    let mut b = [0u8; 256];
    let b = &mut b[..4 * n];
    let at = reg!(c, o.a);
    let big = c.regs.big();
    let unit = if double { 8 } else { 4 };
    let turn = |b: &mut [u8]| {
        if big {
            b.chunks_mut(unit).for_each(|x| x.reverse())
        }
    };
    c.row_of(unit);
    if load {
        if let Err(f) = c.read(at, b) {
            return bad(c, f);
        }
        turn(b);
        for i in 0..n {
            let r = (first + i) & 63;
            c.regs.v[r / 4].bytes_mut()[r % 4 * 4..][..4].copy_from_slice(&b[4 * i..4 * i + 4])
        }
        return false;
    }
    for i in 0..n {
        let r = (first + i) & 63;
        b[4 * i..4 * i + 4].copy_from_slice(&c.regs.v[r / 4].bytes()[r % 4 * 4..][..4])
    }
    turn(b);
    match c.write(at, b) {
        Ok(()) => false,
        Err(f) => bad(c, f),
    }
}

pub(super) fn expand_f(i: u32, f: Fmt) -> u64 {
    let (s, b, low) = (i as u64 >> 7 & 1, i as u64 >> 6 & 1, i as u64 & 63);
    let e = f.e - 3;
    let ones = if b == 1 { (1u64 << e) - 1 } else { 0 };
    let exp = (b ^ 1) << (f.e - 1) | ones << 2;
    s << (f.e + f.m) | exp << f.m | low << (f.m - 4)
}

impl Cx<'_> {
    pub fn vop(&mut self, v: VOp, d: u8, a: u8, b: u8, imm: i64) {
        let o = self.l.op(K::V, 16, d, a, b);
        (o.v, o.c, o.fl, o.imm) = (v as u16, a, 1, imm)
    }

    pub fn get_s(&mut self, t: u8, i: u32) {
        let v = (i / 4) as u8;
        self.vop(VOp::Pextrd, t, v, v, i as i64 % 4)
    }

    pub fn get_d(&mut self, t: u8, i: u32) {
        let v = (i / 2) as u8;
        self.vop(VOp::Pextrq, t, v, v, i as i64 % 2)
    }

    pub fn put_s(&mut self, i: u32, t: u8) {
        let (v, mut t) = ((i / 4) as u8, t);
        if self.c != ZERO {
            self.get_s(T0 + 5, i);
            self.l.pick(4, T0 + 5, self.c, t, T0 + 5);
            t = T0 + 5
        }
        self.vop(VOp::Pinsrd, v, v, t, i as i64 % 4)
    }

    pub fn put_d(&mut self, i: u32, t: u8) {
        let (v, mut t) = ((i / 2) as u8, t);
        if self.c != ZERO {
            self.get_d(T0 + 5, i);
            self.l.pick(8, T0 + 5, self.c, t, T0 + 5);
            t = T0 + 5
        }
        self.vop(VOp::Pinsrq, v, v, t, i as i64 % 2)
    }

    fn get_f(&mut self, t: u8, i: u32, sz: u8) {
        if sz == 8 {
            self.get_d(t, i)
        } else {
            self.get_s(t, i)
        }
    }

    fn put_f(&mut self, i: u32, t: u8, sz: u8) {
        if sz == 8 {
            self.put_d(i, t)
        } else {
            self.put_s(i, t)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn vf(&mut self, f: F, sz: u8, d: (u32, u8), a: (u32, u8), b: (u32, u8), imm: i64) {
        let at = |(i, sz): (u32, u8)| {
            if sz == 8 {
                ((i / 2) as u8, (i % 2 * 2) as i64)
            } else {
                ((i / 4) as u8, (i % 4) as i64)
            }
        };
        let ((vd, pd), (va, pa), (vb, pb)) = (at(d), at(a), at(b));
        let imm = imm | pd << 8 | pa << 10 | pb << 12;
        self.fun(f, arg::of(arg::VV, arg::V, arg::V, arg::NO), vd, va, vb, imm).sz = sz
    }

    pub fn fp_ready(&mut self) {
        let f = F::fp_on.number();
        if self.l.ops.iter().any(|o| o.k == K::Fn && o.v == f && o.c == ZERO) {
            return;
        }
        if self.is_m() {
            self.fun(F::fp_on, arg::of(arg::R, arg::R, arg::NO, arg::NO), FPF, FPF, ZERO, 0);
            return;
        }
        self.fun(F::fp_on, arg::of(arg::NO, arg::NO, arg::NO, arg::NO), ZERO, ZERO, ZERO, 0).im = true
    }

    pub fn fp(&mut self, w: u32) -> Done {
        if self.l.feat & feat::NO_FP != 0 {
            return self.undef();
        }
        let cp = w >> 8 & 15;
        if w >> 28 == 15 {
            if w >> 24 & 15 == 14 && matches!(cp, 9..=11) && w & 16 == 0 {
                return self.fp_always(w);
            }
            return if self.is_m() { self.undef() } else { self.neon_more(w) };
        }
        if !matches!(cp, 9..=11) {
            return self.undef();
        }
        let sz = [2, 4, 8][cp as usize - 9];
        if w >> 24 & 15 != 14 {
            return self.fp_mem(w, sz);
        }
        if w & 16 != 0 {
            return self.fp_move(w, cp);
        }
        self.fp_ready();
        let (n, m) = (vnum(w >> 16, w >> 7, sz), vnum(w, w >> 5, sz));
        let d = vnum(w >> 12, w >> 22, sz);
        let op6 = w >> 6 & 1;
        let k = match (w >> 23 & 1, w >> 20 & 3) {
            (0, k) => TWO[(2 * k + op6) as usize],
            (_, 0) if op6 == 0 => Two::Div,
            (_, 1) => TWO[(9 + op6) as usize],
            (_, 2) => TWO[(11 + op6) as usize],
            (_, 3) => return self.fp_other(w, sz, d, m),
            _ => return self.undef(),
        };
        self.fp_two(k, sz, d, n, m);
        Done::Next
    }

    fn fp_two(&mut self, k: Two, sz: u8, d: u32, n: u32, m: u32) {
        if is_short(self.before)
            && sz != 2
            && !matches!(k, Two::Fma | Two::Fms | Two::Fnma | Two::Fnms | Two::MaxNm | Two::MinNm)
        {
            self.big(F::f_short, ZERO, ZERO, ZERO, k as i64 | (d as i64) << 8 | (n as i64) << 14 | (m as i64) << 20)
                .sz = sz;
            return;
        }
        self.vf(F::f_two, sz, (d, sz), (n, sz), (m, sz), k as i64)
    }

    fn fp_other(&mut self, w: u32, sz: u8, d: u32, m: u32) -> Done {
        let (op, b7) = (w >> 16 & 15, w >> 7 & 1);
        let short = is_short(self.before) && sz != 2;
        if w >> 6 & 1 == 0 {
            if b7 == 1 || w >> 5 & 1 == 1 {
                return self.undef();
            }
            let v = expand_f(op << 4 | w & 15, fmt(sz));
            if short {
                return self.short_imm(d, v, sz);
            }
            self.l.movi(T0, v);
            self.put_f(d, T0, sz);
            return Done::Next;
        }
        let (ds, ms) = (vnum(w >> 12, w >> 22, 4), vnum(w, w >> 5, 4));
        let whole = |u: u32| ((u ^ 1) as i64) << 3;
        match (op, b7) {
            (0, 0) | (0, 1) | (1, 0) if short => {
                self.fp_two([[Two::Mov, Two::Abs], [Two::Neg, Two::Neg]][op as usize][b7 as usize], sz, d, d, m)
            }
            (0 | 1, _) if (op, b7) != (1, 1) => {
                if sz == 2 && (op, b7) == (0, 0) {
                    return self.undef();
                }
                self.get_f(T0, m, sz);
                let top = 1i64 << (sz as u32 * 8 - 1);
                if sz == 2 {
                    self.l.op(K::Mov, 2, T0, T0, ZERO);
                }
                let wide = if sz == 8 { 8 } else { 4 };
                match (op, b7) {
                    (0, 0) => {}
                    (0, _) => {
                        self.l.opi(K::And, wide, T0, T0, if sz == 8 { i64::MAX } else { top - 1 });
                    }
                    _ => {
                        self.l.opi(K::Xor, wide, T0, T0, if sz == 8 { i64::MIN } else { top as u32 as i32 as i64 });
                    }
                }
                self.put_f(d, T0, sz)
            }
            (1, _) => self.fp_two(Two::Sqrt, sz, d, d, m),
            (2, t) if sz != 2 => {
                self.vf(F::f_change, 8, (d, sz), (d, sz), (ms, 4), 2 | (sz as i64) << 4 | (t as i64) << 14)
            }
            (3, _) if sz == 2 => return Done::NoRule,
            (3, t) => self.vf(F::f_change, 8, (ds, 4), (ds, 4), (m, sz), sz as i64 | 2 << 4 | (t as i64) << 15),
            (4 | 5, e) => {
                if op == 5 && w & 0x2f != 0 {
                    return self.undef();
                }
                let at = |i: u32| {
                    if sz == 8 {
                        ((i / 2) as u8, (i % 2 * 2) as i64)
                    } else {
                        ((i / 4) as u8, (i % 4) as i64)
                    }
                };
                let ((va, pa), (vb, pb)) = (at(d), at(m));
                let imm = e as i64 | (op as i64 & 1) << 1 | pa << 10 | pb << 12;
                self.fun(F::f_cmp, arg::of(arg::R, arg::V, arg::V, arg::NO), TR, va, vb, imm).sz = sz;
                self.put_own(FPF, TR)
            }
            (6, k) => self.vf(F::f_rint, sz, (d, sz), (d, sz), (m, sz), 4 + k as i64),
            (7, 0) => self.vf(F::f_rint, sz, (d, sz), (d, sz), (m, sz), 6),
            (7, _) if sz == 4 => self.vf(F::f_change, 8, (vnum(w >> 12, w >> 22, 8), 8), (0, 8), (m, 4), 4 | 8 << 4),
            (7, _) if sz == 8 => self.vf(F::f_change, 8, (ds, 4), (0, 4), (m, 8), 8 | 4 << 4),
            (8, s) => self.vf(F::f_from_int, sz, (d, sz), (d, sz), (ms, 4), whole(s)),
            (9, 1) if sz == 8 => {
                self.vf(F::f_js, sz, (ds, 4), (ds, 4), (m, 8), 0);
                let o = *self.l.ops.last().unwrap();
                self.l.ops.pop();
                let n = self.l.call_big(o.v, o.d, o.a, o.b, o.imm);
                n.c = if self.c == ZERO { ZERO } else { self.c }
            }
            (12 | 13, z) => {
                self.vf(F::f_to_int, sz, (ds, 4), (ds, 4), (m, sz), if z == 1 { 5 } else { 4 } | whole(op & 1))
            }
            (10 | 11 | 14 | 15, long) => {
                let bits = if long == 1 { 32 } else { 16 };
                let point = bits - ((w & 15) << 1 | w >> 5 & 1) as i64;
                let imm = (op as i64 & 1) << 3 | (long as i64 ^ 1) << 4 | 1 << 5 | point << 16;
                if op < 12 {
                    self.vf(F::f_from_int, sz, (d, sz), (d, sz), (d, sz), imm)
                } else {
                    self.vf(F::f_to_int, sz, (d, sz), (d, sz), (d, sz), imm | 5)
                }
            }
            _ => return self.undef(),
        }
        Done::Next
    }

    fn short_imm(&mut self, d: u32, v: u64, sz: u8) -> Done {
        self.l.movi(T0, v);
        self.big(F::f_fill, ZERO, T0, ZERO, d as i64).sz = sz;
        Done::Next
    }

    fn fp_always(&mut self, w: u32) -> Done {
        let sz = [2, 4, 8][(w >> 8 & 15) as usize - 9];
        let (d, n, m) = (vnum(w >> 12, w >> 22, sz), vnum(w >> 16, w >> 7, sz), vnum(w, w >> 5, sz));
        let (op, op6) = (w >> 20 & 3, w >> 6 & 1);
        self.fp_ready();
        if w >> 23 & 1 == 0 {
            if op6 == 1 {
                return self.undef();
            }
            if self.c != ZERO {
                self.l.op(K::Mov, 8, T0 + 4, self.c, ZERO);
                self.c = T0 + 4
            }
            let (c, not) = self.cond_of([0, 6, 10, 12][op as usize]);
            self.get_f(T0, n, sz);
            self.get_f(T1, m, sz);
            let (a, b) = if not { (T1, T0) } else { (T0, T1) };
            self.l.pick(8, T0, c, a, b);
            if sz == 2 {
                self.l.op(K::Mov, 2, T0, T0, ZERO);
            }
            self.put_f(d, T0, sz);
            return Done::Next;
        }
        match (op, w >> 16 & 15) {
            (0, _) => self.vf(F::f_two, sz, (d, sz), (n, sz), (m, sz), Two::MaxNm as i64 + op6 as i64),
            (3, 0) if sz == 4 && op6 == 1 => {
                self.get_s(T0, m);
                if w >> 7 & 1 == 0 {
                    self.l.opi(K::Shr, 4, T0, T0, 16);
                } else {
                    self.get_s(T1, d);
                    self.l.op(K::Mov, 2, T1, T1, ZERO);
                    self.l.opi(K::Shl, 4, T0, T0, 16);
                    self.l.op(K::Or, 4, T0, T0, T1);
                }
                self.put_s(d, T0)
            }
            (3, k @ 8..=11) if w >> 6 & 3 == 1 => self.vf(F::f_rint, sz, (d, sz), (d, sz), (m, sz), k as i64 & 3),
            (3, k @ 12..=15) if op6 == 1 => {
                let ds = vnum(w >> 12, w >> 22, 4);
                self.vf(F::f_to_int, sz, (ds, 4), (ds, 4), (m, sz), k as i64 & 3 | (w as i64 >> 7 & 1 ^ 1) << 3)
            }
            _ => return self.undef(),
        }
        Done::Next
    }

    fn fp_move(&mut self, w: u32, cp: u32) -> Done {
        let (t, load) = (w >> 12 & 15, w >> 20 & 1 == 1);
        let (op, op2) = (w >> 21 & 7, w >> 5 & 3);
        if cp != 11 && op == 7 {
            return if cp == 10 { self.fp_status(w >> 16 & 15, t, load) } else { self.undef() };
        }
        self.fp_ready();
        let from = if load { 0 } else { self.r(t) };
        if cp != 11 {
            if op != 0 {
                return self.undef();
            }
            let n = vnum(w >> 16, w >> 7, 4);
            if load {
                self.get_s(TR, n)
            } else {
                self.l.op(K::Mov, 4, TR, from, ZERO);
            }
            if cp == 9 {
                self.l.op(K::Mov, 2, TR, TR, ZERO);
            }
            if load {
                return self.put(t, TR);
            }
            self.put_s(n, TR);
            return Done::Next;
        }
        let n = vnum(w >> 16, w >> 7, 8);
        if !load && op & 4 != 0 {
            let (b, e, q) = (w >> 22 & 1, w >> 5 & 1, w >> 21 & 1);
            if w >> 6 & 1 == 1 || b & e == 1 || q == 1 && n & 1 == 1 || self.is_m() {
                return self.undef();
            }
            let one = match (b, e) {
                (1, _) => {
                    self.l.op(K::Mov, 1, T0, from, ZERO);
                    0x0101_0101_0101_0101
                }
                (_, 1) => {
                    self.l.op(K::Mov, 2, T0, from, ZERO);
                    0x0001_0001_0001_0001
                }
                _ => {
                    self.l.op(K::Mov, 4, T0, from, ZERO);
                    0x0000_0001_0000_0001
                }
            };
            self.l.movi(T1, one);
            self.l.op(K::Mul, 8, T0, T0, T1);
            self.put_d(n, T0);
            if q == 1 {
                self.put_d(n + 1, T0)
            }
            return Done::Next;
        }
        let i = op & 1;
        let (sz, i) = match (op & 2, op2) {
            (2, k) => (1, i << 2 | k),
            (_, 1 | 3) => (2, i << 1 | op2 >> 1),
            (_, 0) if op & 4 == 0 => (4, i),
            _ => return self.undef(),
        };
        if sz != 4 && self.is_m() {
            return self.undef();
        }
        let v = (n / 2) as u8;
        let at = (i + n % 2 * 8 / sz) as i64;
        let (out, into) = match sz {
            1 => (VOp::Pextrb, VOp::Pinsrb),
            2 => (VOp::Pextrw, VOp::Pinsrw),
            _ => (VOp::Pextrd, VOp::Pinsrd),
        };
        if load {
            self.vop(out, TR, v, v, at);
            if op & 4 == 0 && sz < 4 {
                self.l.extend(sz as u8, true, TR, TR)
            }
            return self.put(t, TR);
        }
        let mut r = from;
        if self.c != ZERO {
            self.vop(out, T0, v, v, at);
            self.l.pick(4, T0, self.c, r, T0);
            r = T0
        }
        self.vop(into, v, v, r, at);
        Done::Next
    }

    fn fp_status(&mut self, n: u32, t: u32, load: bool) -> Done {
        if t == 15 && !(load && n == 1) {
            return self.undef();
        }
        if n == 1 {
            self.fp_ready();
            if !load {
                self.big(F::fpscr_write, ZERO, t as u8, ZERO, 0).im = true;
                return Done::Alone;
            }
            if t == 15 {
                for (i, f) in [FV, FC, FZ, FN].into_iter().enumerate() {
                    let to = self.flag(f);
                    self.l.opi(K::Shr, 4, to, FPF, i as i64);
                    self.l.opi(K::And, 4, to, to, 1);
                }
                self.keep(&[FN, FZ, FC, FV]);
                return Done::Next;
            }
            self.l.call(F::fpscr_read.number(), arg::of(arg::R, arg::NO, arg::NO, arg::NO), TR, ZERO, ZERO, 0);
            self.l.opi(K::Shl, 4, T0, FPF, 28);
            self.l.op(K::Or, 4, TR, TR, T0);
            return self.put(t, TR);
        }
        if self.is_m() || !self.kernel() {
            return self.undef();
        }
        if let Some(k) = sys::fp_id(n) {
            if load {
                self.l.call(F::cp_read.number(), arg::of(arg::R, arg::NO, arg::NO, arg::NO), TR, ZERO, ZERO, k);
                return self.put(t, TR);
            }
            return Done::Next;
        }
        if !matches!(n, 8..=10) {
            return self.undef();
        }
        let i = (sys::FPEXC + n as usize - 8) as i64;
        if load {
            self.l.call(F::fp_sys.number(), arg::of(arg::R, arg::NO, arg::NO, arg::NO), TR, ZERO, ZERO, i);
            return self.put(t, TR);
        }
        self.fun(F::fp_sys, arg::of(arg::NO, arg::R, arg::NO, arg::NO), ZERO, t as u8, ZERO, i | 1 << 8);
        Done::Break
    }

    fn fp_pair_pc(&mut self, sz: u8, m: u32, t: u32, n: u32, load: bool) -> Done {
        if sz == 4 && m == 31 {
            return self.undef();
        }
        let word = |i| if sz == 8 { 2 * m + i } else { m + i };
        if !load {
            for (i, r) in [t, n].into_iter().enumerate() {
                let r = self.r(r);
                self.put_s(word(i as u32), r)
            }
            return Done::Next;
        }
        self.get_s(T0, word(0));
        self.get_s(T1, word(1));
        let ((a, x), (b, y)) = if t == 15 { ((n, T1), (t, T0)) } else { ((t, T0), (n, T1)) };
        if a != 15 {
            self.put(a, x);
        }
        self.put(b, y)
    }

    fn fp_mem(&mut self, w: u32, sz: u8) -> Done {
        let (n, t, load) = (w >> 16 & 15, w >> 12 & 15, w >> 20 & 1 == 1);
        let (pre, up, wb) = (w >> 24 & 1 == 1, w >> 23 & 1 == 1, w >> 21 & 1 == 1);
        let d = vnum(w >> 12, w >> 22, sz);
        let imm = w & 255;
        if !pre && !up && !wb {
            if w >> 22 & 1 == 0 || w & 0xd0 != 0x10 || sz == 2 {
                return self.undef();
            }
            self.fp_ready();
            let m = vnum(w, w >> 5, sz);
            if t == 15 || n == 15 {
                return self.fp_pair_pc(sz, m, t, n, load);
            }
            if sz == 8 {
                if load {
                    self.get_d(T0, m);
                    return self.split(t, n, T0);
                }
                self.pair_of(T0, t, n);
                self.put_d(m, T0);
                return Done::Next;
            }
            if m == 31 {
                return self.undef();
            }
            if load {
                self.get_s(T0, m);
                self.get_s(T1, m + 1);
                self.put(t, T0);
                return self.put(n, T1);
            }
            self.put_s(m, t as u8);
            self.put_s(m + 1, n as u8);
            return Done::Next;
        }
        if pre && !wb {
            self.fp_ready();
            let off = imm as i64 * if sz == 2 { 2 } else { 4 };
            let e = self.ea(n, Off::N(if up { off } else { -off }));
            if load {
                self.load(sz, false, T0, e);
                self.put_f(d, T0, sz)
            } else {
                self.get_f(T0, d, sz);
                self.store(sz, T0, e)
            }
            return Done::Next;
        }
        if self.is_m() && !pre && !up && wb && w & 0x0040_ffff == 0x0a00 {
            // VLSTM and VLLDM save the state for the secure world, which does not exist here
            return if n == 15 { self.undef() } else { Done::Next };
        }
        if self.is_m() && load && n == 15 && !pre && up && !wb {
            return Done::NoRule;
        }
        if sz == 2 || pre == up || n == 15 && wb || imm == 0 {
            return self.undef();
        }
        let (first, count) = if sz == 8 { (2 * d, imm & !1) } else { (d, imm) };
        if count == 0 || count > 32 || first + count > if sz == 8 { 64 } else { 32 } {
            return self.undef();
        }
        self.fp_ready();
        let size = 4 * imm as i64;
        let e = self.ea(n, Off::N(if up { 0 } else { -size }));
        let a = self.flat(e);
        if self.c != ZERO || self.l.big() || first % 2 == 1 || count % 2 == 1 {
            self.big(
                F::v_multi,
                ZERO,
                a,
                ZERO,
                (first | count << 6 | (sz as u32 / 8) << 12 | (load as u32) << 13) as i64,
            );
        } else {
            self.many_d(load, a, first / 2, count / 2, sz)
        }
        if wb {
            self.l.op(K::Lea, 4, T0 + 7, n as u8, ZERO).imm = if up { size } else { -size };
            self.put(n, T0 + 7);
        }
        Done::Next
    }

    pub fn many_d(&mut self, load: bool, a: u8, first: u32, count: u32, unit: u8) {
        let mut parts = vec![];
        let mut i = first;
        while i < first + count {
            let two = i % 2 == 0 && i + 1 < first + count;
            parts.push((i, two));
            i += 1 + two as u32
        }
        if !load && parts.len() > 1 {
            self.l.op(K::Probe, 8, ZERO, a, (8 * count) as u8);
        }
        for (k, (i, two)) in parts.iter().enumerate() {
            let at = 8 * (i - first) as i64;
            let last = k + 1 == parts.len();
            let q = (i / 2) as u8;
            match (load, two) {
                (true, true) => {
                    let o = self.l.op(K::VLoad, 16, if last { q } else { V0 + k as u8 }, a, ZERO);
                    (o.c, o.fl, o.imm) = (16, 1, at);
                    o.in_parts(unit)
                }
                (true, false) => {
                    let o = self.l.op(K::Load, 8, T0 + (k > 0) as u8, a, ZERO);
                    o.imm = at;
                    o.in_parts(unit)
                }
                (false, true) => {
                    let o = self.l.op(K::VStore, 16, q, a, ZERO);
                    (o.c, o.imm) = (16, at);
                    o.in_parts(unit)
                }
                (false, false) => {
                    self.get_d(T0, *i);
                    let o = self.l.op(K::Store, 8, T0, a, ZERO);
                    o.imm = at;
                    o.in_parts(unit)
                }
            }
        }
        if load {
            for (k, (i, two)) in parts.iter().enumerate() {
                match two {
                    true if k + 1 == parts.len() => {}
                    true => self.vop(VOp::Mov, (i / 2) as u8, V0 + k as u8, V0 + k as u8, 0),
                    false => self.put_d(*i, T0 + (k > 0) as u8),
                }
            }
        }
    }
}

/// The fifth bit of a register number is the lowest bit for single and the highest for double
/// registers.
pub(super) fn vnum(four: u32, one: u32, sz: u8) -> u32 {
    if sz == 8 {
        (one & 1) << 4 | four & 15
    } else {
        (four & 15) << 1 | one & 1
    }
}

pub(super) unsafe fn f_fill(c: &mut Cpu, o: &Op) -> bool {
    only!(c, o);
    let mut d = o.imm as u32;
    let (size, all) = if o.sz == 8 { (4, 15) } else { (8, 31) };
    let step = if c.regs.fcr >> 20 & 3 == 3 { 2 } else { 1 };
    let count = if d & all & !(size - 1) == 0 { 1 } else { (c.regs.fcr >> 16 & 7) + 1 };
    for _ in 0..count {
        let (v, at) = if o.sz == 8 { (d as usize / 2, d % 2 * 2) } else { (d as usize / 4, d % 4) };
        set(&mut c.regs.v[v], at, o.sz, reg!(c, o.a) as u128);
        d = d & !(size - 1) | (d + step) & (size - 1)
    }
    false
}

pub(super) fn sat_flag(c: &mut Cpu, yes: bool) {
    if yes {
        c.regs.fcr |= QC
    }
}
