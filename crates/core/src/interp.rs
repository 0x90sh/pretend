//! The interpreter: one specialized function per operation and width, called through a pointer. It
//! is the reference that compiled code has to match.

use crate::arch::{mode, Arch};
use crate::code::{Block, Step, H};
use crate::cpu::*;
use crate::fpu;
use crate::ir::*;
use crate::jit;
use crate::points::STEP;
use crate::shade::{of_op, touch, Regset};
use std::sync::atomic::Ordering;

macro_rules! reg {
    ($c:expr, $i:expr) => {
        *$c.regs.r.get_unchecked_mut($i as usize)
    };
}

#[inline(always)]
pub unsafe fn ea<const A32: bool>(c: &mut Cpu, o: &Op) -> u64 {
    let v = reg!(c, o.a).wrapping_add(reg!(c, o.b) << o.c).wrapping_add(o.imm as u64);
    if A32 {
        v as u32 as u64
    } else {
        v
    }
}

pub fn address(c: &mut Cpu, o: &Op) -> u64 {
    unsafe {
        match o.k {
            K::VLoad | K::VStore => reg!(c, o.a).wrapping_add(reg!(c, o.b)).wrapping_add(o.imm as u64),
            K::LoadIf | K::StoreIf => reg!(c, o.a).wrapping_add(o.imm as u64),
            _ if o.im => ea::<true>(c, o),
            _ => ea::<false>(c, o),
        }
    }
}

#[cold]
#[inline(never)]
unsafe fn slow_load(c: &mut Cpu, d: u8, at: u64, sz: usize) -> bool {
    match c.read_n(at, sz) {
        Ok(v) => {
            reg!(c, d) = v;
            c.noted
        }
        Err(f) => {
            c.fault = Some(f);
            true
        }
    }
}

unsafe fn load<const S: u8, const A32: bool>(c: &mut Cpu, o: &Op) -> bool {
    let at = ea::<A32>(c, o);
    let e = c.tlb.get_unchecked((at >> 12) as usize & (TLB - 1));
    if e.r != at.wrapping_add(S as u64 - 1) & !4095 {
        return slow_load(c, o.d, at, S as usize);
    }
    let p = at.wrapping_add(e.add);
    reg!(c, o.d) = match S {
        1 => *(p as *const u8) as u64,
        2 => (p as *const u16).read_unaligned() as u64,
        4 => (p as *const u32).read_unaligned() as u64,
        _ => (p as *const u64).read_unaligned(),
    };
    false
}

#[cold]
#[inline(never)]
unsafe fn slow_store(c: &mut Cpu, at: u64, v: u64, sz: usize) -> bool {
    if let Err(f) = c.write_n(at, v, sz) {
        c.fault = Some(f);
        return true;
    }
    c.code_hit || c.noted
}

unsafe fn store<const S: u8, const A32: bool>(c: &mut Cpu, o: &Op) -> bool {
    let at = ea::<A32>(c, o);
    let v = reg!(c, o.d);
    let e = c.tlb.get_unchecked((at >> 12) as usize & (TLB - 1));
    if e.w != at.wrapping_add(S as u64 - 1) & !4095 {
        return slow_store(c, at, v, S as usize);
    }
    let p = at.wrapping_add(e.add);
    match S {
        1 => *(p as *mut u8) = v as u8,
        2 => (p as *mut u16).write_unaligned(v as u16),
        4 => (p as *mut u32).write_unaligned(v as u32),
        _ => (p as *mut u64).write_unaligned(v),
    }
    false
}

unsafe fn load_if(c: &mut Cpu, o: &Op) -> bool {
    if reg!(c, o.c) == 0 {
        return false;
    }
    let at = reg!(c, o.a).wrapping_add(o.imm as u64);
    let e = c.tlb.get_unchecked((at >> 12) as usize & (TLB - 1));
    if e.r != at.wrapping_add(o.sz as u64 - 1) & !4095 {
        return slow_load(c, o.d, at, o.sz as usize);
    }
    let mut v = [0; 8];
    std::ptr::copy_nonoverlapping(at.wrapping_add(e.add) as *const u8, v.as_mut_ptr(), o.sz as usize);
    reg!(c, o.d) = u64::from_le_bytes(v);
    false
}

unsafe fn store_if(c: &mut Cpu, o: &Op) -> bool {
    if reg!(c, o.c) == 0 {
        return false;
    }
    let at = reg!(c, o.a).wrapping_add(o.imm as u64);
    let v = reg!(c, o.d);
    slow_store(c, at, v, o.sz as usize)
}

unsafe fn probe(c: &mut Cpu, o: &Op) -> bool {
    if o.im && reg!(c, o.c) == 0 {
        return false;
    }
    let at = reg!(c, o.a).wrapping_add(o.imm as u64);
    if o.v == crate::lift::TARGET {
        let good = crate::x86sys::canonical(&c.regs, at);
        if !good {
            c.fault = Some(Fault::Page { at, access: Access::Run, why: crate::mem::Why::NonCanonical })
        }
        return !good;
    }
    match c.probe_write(at, o.b as usize) {
        Ok(()) => false,
        Err(f) => {
            c.fault = Some(f);
            true
        }
    }
}

#[inline(always)]
pub unsafe fn vload(c: &mut Cpu, at: u64, n: usize) -> Result<V, Fault> {
    let mut v = V::default();
    let e = c.tlb.get_unchecked((at >> 12) as usize & (TLB - 1));
    if e.r == at.wrapping_add(n as u64 - 1) & !4095 {
        let p = at.wrapping_add(e.add) as *const u8;
        match n {
            16 => std::ptr::copy_nonoverlapping(p, v.bytes_mut().as_mut_ptr(), 16),
            32 => std::ptr::copy_nonoverlapping(p, v.bytes_mut().as_mut_ptr(), 32),
            8 => v.0[0] = (p as *const u64).read_unaligned(),
            4 => v.0[0] = (p as *const u32).read_unaligned() as u64,
            _ => std::ptr::copy_nonoverlapping(p, v.bytes_mut().as_mut_ptr(), n),
        }
    } else {
        c.read(at, &mut v.bytes_mut()[..n])?;
    }
    Ok(v)
}

unsafe fn vload_op(c: &mut Cpu, o: &Op) -> bool {
    let at = reg!(c, o.a).wrapping_add(reg!(c, o.b)).wrapping_add(o.imm as u64);
    if o.im && at & (o.c as u64 - 1) != 0 {
        c.fault = Some(Fault::Protection);
        return true;
    }
    match vload(c, at, o.c as usize) {
        Ok(v) => {
            let d = &mut c.regs.v[o.d as usize];
            if o.c == 32 || o.fl & 1 != 0 {
                *d = v
            } else {
                (d.0[0], d.0[1]) = (v.0[0], v.0[1])
            }
            c.noted
        }
        Err(f) => {
            c.fault = Some(f);
            true
        }
    }
}

unsafe fn vstore_op(c: &mut Cpu, o: &Op) -> bool {
    let at = reg!(c, o.a).wrapping_add(reg!(c, o.b)).wrapping_add(o.imm as u64);
    let n = o.c as usize;
    if o.im && at & (n as u64 - 1) != 0 {
        c.fault = Some(Fault::Protection);
        return true;
    }
    let v = c.regs.v[o.d as usize];
    let e = c.tlb.get_unchecked((at >> 12) as usize & (TLB - 1));
    if e.w == at.wrapping_add(n as u64 - 1) & !4095 {
        let p = at.wrapping_add(e.add) as *mut u8;
        match n {
            16 => std::ptr::copy_nonoverlapping(v.bytes().as_ptr(), p, 16),
            8 => (p as *mut u64).write_unaligned(v.0[0]),
            _ => std::ptr::copy_nonoverlapping(v.bytes().as_ptr(), p, n),
        }
        return false;
    }
    if let Err(f) = c.write(at, &v.bytes()[..n]) {
        c.fault = Some(f);
        return true;
    }
    c.code_hit || c.noted
}

#[inline(always)]
unsafe fn set_fl(c: &mut Cpu, k: Fk, sz: u8, a: u64, b: u64, r: u64) {
    c.regs.fl_k = k as u64 | (sz as u64) << 8;
    c.regs.fl_a = a;
    c.regs.fl_b = b;
    c.regs.fl_r = r;
}

#[inline(always)]
fn carry(c: &Cpu) -> u64 {
    c.regs.cond(2) as u64
}

#[inline(always)]
pub fn calc(k: K, sz: u8, a: u64, b: u64) -> u64 {
    let v = match k {
        K::Add => a.wrapping_add(b),
        K::Sub => a.wrapping_sub(b),
        K::And => a & b,
        K::Or => a | b,
        K::Xor => a ^ b,
        K::Shl => a.wrapping_shl(b as u32),
        K::Shr => a.wrapping_shr(b as u32),
        K::Sar => (sext(a, sz) >> (b & 63)) as u64,
        K::Mul => a.wrapping_mul(b),
        K::MulhU => return (a as u128 * b as u128 >> (sz as u32 * 8)) as u64 & mask(sz),
        K::MulhS => return (sext(a, sz) as i128 * sext(b, sz) as i128 >> (sz as u32 * 8)) as u64 & mask(sz),
        _ => 0,
    };
    v & mask(sz)
}

unsafe fn alu<const KI: u8, const S: u8, const F: bool, const I: bool>(c: &mut Cpu, o: &Op) -> bool {
    let k: K = std::mem::transmute(KI);
    let shift = matches!(k, K::Shl | K::Shr | K::Sar);
    let a = reg!(c, o.a) & mask(S);
    let mut b = if I { o.imm as u64 } else { reg!(c, o.b) } & mask(S);
    if shift {
        b &= if S == 8 { 63 } else { 31 }
    }
    let v = calc(k, S, a, b);
    if F && !(shift && b == 0) {
        let kind = match k {
            K::Add => Fk::Add,
            K::Sub => Fk::Sub,
            K::Shl => Fk::Shl,
            K::Shr => Fk::Shr,
            K::Sar => Fk::Sar,
            _ => Fk::Logic,
        };
        set_fl(c, kind, S, a, b, v)
    }
    reg!(c, o.d) = v;
    false
}

unsafe fn adc_sbb<const SBB: bool>(c: &mut Cpu, o: &Op) -> bool {
    let m = mask(o.sz);
    let (a, b) = (reg!(c, o.a) & m, if o.im { o.imm as u64 } else { reg!(c, o.b) } & m);
    let cf = carry(c);
    let v = if SBB { a.wrapping_sub(b).wrapping_sub(cf) } else { a.wrapping_add(b).wrapping_add(cf) } & m;
    if o.fl != 0 {
        set_fl(c, if SBB { Fk::Sbb } else { Fk::Adc }, o.sz, a, b, v)
    }
    reg!(c, o.d) = v;
    false
}

/// Value, CF and OF of a rotate. `n` is already masked and not 0; OF is always that of a rotate by
/// 1.
pub fn rotate(k: K, sz: u8, a: u64, n: u32, cf: u64) -> (u64, u64, u64) {
    let bits = sz as u32 * 8;
    let m = mask(sz);
    let top = |v: u64| v >> (bits - 1) & 1;
    match k {
        K::Rol => {
            let s = n % bits;
            let v = if s == 0 { a } else { (a << s | a >> (bits - s)) & m };
            (v, v & 1, top(a ^ a << 1))
        }
        K::Ror => {
            let s = n % bits;
            let v = if s == 0 { a } else { (a >> s | a << (bits - s)) & m };
            (v, top(v), top(a) ^ a & 1)
        }
        _ => {
            let wide = bits + 1;
            let s = n % wide;
            let x = a as u128 | (cf as u128) << bits;
            let s = if k == K::Rcl { s } else { (wide - s) % wide };
            let x = (x << s | x >> (wide - s)) & ((1u128 << wide) - 1);
            let of = if k == K::Rcl { top(a ^ a << 1) } else { top(a) ^ cf };
            (x as u64 & m, (x >> bits) as u64 & 1, of)
        }
    }
}

unsafe fn rot(c: &mut Cpu, o: &Op) -> bool {
    let a = reg!(c, o.a) & mask(o.sz);
    let n = if o.im { o.imm as u64 } else { reg!(c, o.b) } as u32 & if o.sz == 8 { 63 } else { 31 };
    if n == 0 || matches!(o.k, K::Rcl | K::Rcr) && n % (o.sz as u32 * 8 + 1) == 0 {
        reg!(c, o.d) = a;
        return false;
    }
    let cf = if matches!(o.k, K::Rcl | K::Rcr) { carry(c) } else { 0 };
    let (v, cf, of) = rotate(o.k, o.sz, a, n, cf);
    if o.fl != 0 {
        let sets = if o.keeps_of() { CF } else { CF | OF };
        let old = if o.fl & !fl::small(sets) != 0 { c.regs.arith() } else { 0 };
        c.regs.set_arith(old & !sets | (cf | of << 11) & sets);
    }
    reg!(c, o.d) = v;
    false
}

unsafe fn incdec<const S: u8, const DEC: bool>(c: &mut Cpu, o: &Op) -> bool {
    let a = reg!(c, o.a) & mask(S);
    let v = if DEC { a.wrapping_sub(1) } else { a.wrapping_add(1) } & mask(S);
    if o.fl != 0 {
        let cf = if o.fl & fl::C != 0 { carry(c) } else { 0 };
        set_fl(c, if DEC { Fk::Dec } else { Fk::Inc }, S, cf, 0, v)
    }
    reg!(c, o.d) = v;
    false
}

unsafe fn neg<const S: u8>(c: &mut Cpu, o: &Op) -> bool {
    let a = reg!(c, o.a) & mask(S);
    let v = a.wrapping_neg() & mask(S);
    if o.fl != 0 {
        set_fl(c, Fk::Sub, S, 0, a, v)
    }
    reg!(c, o.d) = v;
    false
}

macro_rules! simple {
    ($name:ident, $c:ident, $o:ident, $a:ident, $body:expr) => {
        unsafe fn $name<const S: u8>($c: &mut Cpu, $o: &Op) -> bool {
            let $a = reg!($c, $o.a);
            reg!($c, $o.d) = $body;
            false
        }
    };
}
simple!(mov, c, o, a, a & mask(S));
simple!(sext8, c, o, a, a as i8 as i64 as u64 & mask(S));
simple!(sext16, c, o, a, a as i16 as i64 as u64 & mask(S));
simple!(sext32, c, o, a, a as i32 as i64 as u64 & mask(S));
simple!(merge8, c, o, a, reg!(c, o.d) & !0xff | a & 0xff);
simple!(merge8h, c, o, a, reg!(c, o.d) & !0xff00 | (a & 0xff) << 8);
simple!(merge16, c, o, a, reg!(c, o.d) & !0xffff | a & 0xffff);
simple!(merge32, c, o, a, reg!(c, o.d) & !0xffff_ffff | a & 0xffff_ffff);
simple!(high8, c, o, a, a >> 8 & 0xff);
simple!(not, c, o, a, !a & mask(S));
// 16 bit BSWAP is undefined and gives zero on Intel
simple!(bswap, c, o, a, if S == 2 { 0 } else { a.swap_bytes() >> (64 - S as u32 * 8) });

unsafe fn movi(c: &mut Cpu, o: &Op) -> bool {
    reg!(c, o.d) = o.imm as u64;
    false
}

unsafe fn lea<const S: u8, const A32: bool>(c: &mut Cpu, o: &Op) -> bool {
    reg!(c, o.d) = ea::<A32>(c, o) & mask(S);
    false
}

unsafe fn setcc(c: &mut Cpu, o: &Op) -> bool {
    reg!(c, o.d) = c.regs.cond(o.c) as u64;
    false
}

unsafe fn cmov<const S: u8>(c: &mut Cpu, o: &Op) -> bool {
    let from = if c.regs.cond(o.c) { o.a } else { o.b };
    reg!(c, o.d) = reg!(c, from) & mask(S);
    false
}

unsafe fn selz<const S: u8>(c: &mut Cpu, o: &Op) -> bool {
    let from = if reg!(c, o.c) & mask(S) == 0 { o.a } else { o.b };
    reg!(c, o.d) = reg!(c, from) & mask(S);
    false
}

unsafe fn fl_op(c: &mut Cpu, o: &Op) -> bool {
    if o.fl != 0 {
        let (a, b, r) = (reg!(c, o.a), reg!(c, o.b), reg!(c, o.d));
        let m = mask(o.sz);
        c.regs.fl_k = o.v as u64 | (o.sz as u64) << 8;
        (c.regs.fl_a, c.regs.fl_b, c.regs.fl_r) = (a & m, b & m, r & m);
    }
    false
}

unsafe fn setfl(c: &mut Cpu, o: &Op) -> bool {
    if o.fl != 0 {
        let v = reg!(c, o.a);
        let m = o.imm as u64;
        let old = if m == ALL { 0 } else { c.regs.arith() };
        c.regs.set_arith(old & !m | v & m);
    }
    false
}

unsafe fn getfl(c: &mut Cpu, o: &Op) -> bool {
    reg!(c, o.d) = c.regs.arith();
    false
}

unsafe fn pure_op(c: &mut Cpu, o: &Op) -> bool {
    let (a, b, x) = (reg!(c, o.a), if o.im { o.imm as u64 } else { reg!(c, o.b) }, reg!(c, o.c));
    let old = if o.fl != 0 || o.pure().reads_flags() { c.regs.arith() } else { 0 };
    let (v, f) = crate::pure::pure(o.pure(), o.sz, a, b, x, old);
    if o.fl != 0 {
        c.regs.set_arith(f)
    }
    reg!(c, o.d) = v;
    false
}

macro_rules! by_size {
    ($s:expr, $f:ident $(, $t:tt)*) => {
        match $s { 1 => $f::<1 $(, $t)*> as H, 2 => $f::<2 $(, $t)*> as H, 4 => $f::<4 $(, $t)*> as H, _ => $f::<8 $(, $t)*> as H }
    };
}

macro_rules! alus {
    ($o:expr, $($k:ident)*) => {
        match ($o.k, $o.sz, $o.fl != 0, $o.im) {
            $(
            (K::$k, 1, false, false) => alu::<{K::$k as u8}, 1, false, false> as H, (K::$k, 1, true, false) => alu::<{K::$k as u8}, 1, true, false>,
            (K::$k, 1, false, true) => alu::<{K::$k as u8}, 1, false, true>, (K::$k, 1, true, true) => alu::<{K::$k as u8}, 1, true, true>,
            (K::$k, 2, false, false) => alu::<{K::$k as u8}, 2, false, false>, (K::$k, 2, true, false) => alu::<{K::$k as u8}, 2, true, false>,
            (K::$k, 2, false, true) => alu::<{K::$k as u8}, 2, false, true>, (K::$k, 2, true, true) => alu::<{K::$k as u8}, 2, true, true>,
            (K::$k, 4, false, false) => alu::<{K::$k as u8}, 4, false, false>, (K::$k, 4, true, false) => alu::<{K::$k as u8}, 4, true, false>,
            (K::$k, 4, false, true) => alu::<{K::$k as u8}, 4, false, true>, (K::$k, 4, true, true) => alu::<{K::$k as u8}, 4, true, true>,
            (K::$k, _, false, false) => alu::<{K::$k as u8}, 8, false, false>, (K::$k, _, true, false) => alu::<{K::$k as u8}, 8, true, false>,
            (K::$k, _, false, true) => alu::<{K::$k as u8}, 8, false, true>, (K::$k, _, true, true) => alu::<{K::$k as u8}, 8, true, true>,
            )*
            _ => unreachable!(),
        }
    };
}

pub fn compare(cc: u8, sz: u8, a: u64, b: u64) -> bool {
    let (a, b) = (a & mask(sz), b & mask(sz));
    let v = match cc >> 1 {
        1 => a < b,
        2 => a == b,
        3 => a <= b,
        6 => sext(a, sz) < sext(b, sz),
        7 => sext(a, sz) <= sext(b, sz),
        _ => unreachable!("a comparison"),
    };
    v != (cc & 1 == 1)
}

unsafe fn is_op(c: &mut Cpu, o: &Op) -> bool {
    let b = if o.im { o.imm as u64 } else { reg!(c, o.b) };
    reg!(c, o.d) = compare(o.c, o.sz, reg!(c, o.a), b) as u64;
    false
}

pub fn sum(sz: u8, a: u64, b: u64, c: u64) -> (u64, bool, bool) {
    let (a, b) = (a & mask(sz), b & mask(sz));
    let s = a as u128 + b as u128 + c as u128;
    let r = s as u64 & mask(sz);
    let top = sz * 8 - 1;
    (r, s >> (sz as u32 * 8) != 0, ((a ^ r) & (b ^ r)) >> top & 1 != 0)
}

unsafe fn carry_op(c: &mut Cpu, o: &Op) -> bool {
    let b = if o.im { o.imm as u64 } else { reg!(c, o.b) };
    reg!(c, o.d) = sum(o.sz, reg!(c, o.a), b, reg!(c, o.c)).1 as u64;
    false
}

unsafe fn over_op(c: &mut Cpu, o: &Op) -> bool {
    let b = if o.im { o.imm as u64 } else { reg!(c, o.b) };
    reg!(c, o.d) = sum(o.sz, reg!(c, o.a), b, reg!(c, o.c)).2 as u64;
    false
}

unsafe fn div_op(c: &mut Cpu, o: &Op) -> bool {
    let b = if o.im { o.imm as u64 } else { reg!(c, o.b) };
    let (a, b) = (reg!(c, o.a) & mask(o.sz), b & mask(o.sz));
    let (sa, sb) = (sext(a, o.sz), sext(b, o.sz));
    let v = match (o.k, b) {
        (K::DivU | K::DivS, 0) => 0,
        (_, 0) => a,
        (K::DivU, _) => a / b,
        (K::RemU, _) => a % b,
        (K::DivS, _) => sa.wrapping_div(sb) as u64,
        _ => sa.wrapping_rem(sb) as u64,
    };
    reg!(c, o.d) = v & mask(o.sz);
    false
}

pub fn handler(o: &Op) -> H {
    match o.k {
        K::Movi => movi,
        K::Mov => by_size!(o.sz, mov),
        K::Sext8 => by_size!(o.sz, sext8),
        K::Sext16 => by_size!(o.sz, sext16),
        K::Sext32 => by_size!(o.sz, sext32),
        K::Merge8 => merge8::<8>,
        K::Merge8h => merge8h::<8>,
        K::Merge16 => merge16::<8>,
        K::Merge32 => merge32::<8>,
        K::High8 => high8::<8>,
        K::Lea if o.im => by_size!(o.sz, lea, true),
        K::Lea => by_size!(o.sz, lea, false),
        K::Load if o.im => by_size!(o.sz, load, true),
        K::Load => by_size!(o.sz, load, false),
        K::Store if o.im => by_size!(o.sz, store, true),
        K::Store => by_size!(o.sz, store, false),
        K::Probe => probe,
        K::Adc => adc_sbb::<false>,
        K::Sbb => adc_sbb::<true>,
        K::Rol | K::Ror | K::Rcl | K::Rcr => rot,
        K::Neg => by_size!(o.sz, neg),
        K::Not => by_size!(o.sz, not),
        K::Bswap => by_size!(o.sz, bswap),
        K::Inc => by_size!(o.sz, incdec, false),
        K::Dec => by_size!(o.sz, incdec, true),
        K::Setcc => setcc,
        K::Cmov => by_size!(o.sz, cmov),
        K::Selz => by_size!(o.sz, selz),
        K::Fl => fl_op,
        K::SetFl => setfl,
        K::GetFl => getfl,
        K::Pure => pure_op,
        K::Help => crate::help::help,
        K::VLoad => vload_op,
        K::VStore => vstore_op,
        K::V => crate::vec::handler(o.vop()),
        K::LoadIf => load_if,
        K::StoreIf => store_if,
        K::Is => is_op,
        K::Carry => carry_op,
        K::Over => over_op,
        K::DivU | K::DivS | K::RemU | K::RemS => div_op,
        K::Fn if o.v == crate::arch::WIDE => crate::vec::wide::handler_of(o),
        K::Fn | K::Big => crate::arch::fun(o.v).1,
        _ => alus!(o, Add Sub And Or Xor Shl Shr Sar Mul MulhU MulhS),
    }
}

pub(crate) enum Way {
    /// 0 for taken or fall through, 1 for not taken.
    Link(usize),
    Reg,
    Far,
    Out(Exit),
}

/// Methods that get the processor find the exact MXCSR in its registers and calculate with the
/// settings of the host.
pub trait Observer {
    fn insn(&mut self, _c: &mut Cpu, _b: &Block, _n: usize) -> bool {
        false
    }

    fn before(&mut self, _c: &mut Cpu, _o: &Op) {}
    fn after(&mut self, _c: &mut Cpu, _o: &Op, _seen: &[Seen]) {}
    fn end(&mut self, _c: &mut Cpu, _b: &Block) {}
    const OPS: bool = true;

    /// `insn` is only called for the first instruction of a block, which with `OPS` off is much faster.
    const BLOCKS: bool = false;

    /// Only [`Observer::crossed`] is called: at the first block of another zone, see
    /// [`crate::zones`], and at every block while `near` is true.
    const BORDERS: bool = false;
    fn near(&self) -> bool {
        false
    }

    fn crossed(&mut self, _c: &mut Cpu, _was: u16, _now: u16) -> bool {
        false
    }

    const SPARSE: bool = false;
    fn live(&self) -> Regset {
        Regset::ALL
    }

    fn passed(&mut self, _new: Regset) {}
}

struct Crossing<'a, O>(&'a mut O);
impl<O: Observer> Observer for Crossing<'_, O> {
    fn near(&self) -> bool {
        self.0.near()
    }

    fn crossed(&mut self, c: &mut Cpu, was: u16, now: u16) -> bool {
        fpu::with_host(c, |c| self.0.crossed(c, was, now))
    }
}

impl Cpu {
    /// Runs until `limit` instructions since the start of the machine, or until an event. A break
    /// address at the current `pc` is passed.
    pub fn run(&mut self, limit: u64) -> Exit {
        self.enter(limit, |c| unsafe { c.go::<()>(None) })
    }

    pub fn run_observed<O: Observer>(&mut self, limit: u64, obs: &mut O) -> Exit {
        if O::SPARSE {
            return self.enter(limit, |c| unsafe { c.go_sparse(obs) });
        }
        self.enter(limit, |c| unsafe { c.go(Some(&mut *obs)) })
    }

    fn enter(&mut self, limit: u64, mut f: impl FnMut(&mut Cpu) -> Exit) -> Exit {
        self.limit = limit.min(self.wakes_at());
        self.fault = None;
        (self.code_hit, self.again) = (false, false);
        self.watch_hit = None;
        (self.noted, self.trapped, self.points.hits) = (false, 0, 0);
        if self.regs.sys.used() || !self.code.points.is_empty() || self.points.data() {
            self.load_points()
        }
        (self.outside.used, self.outside.had, self.outside.as_user) = (0, 0, None);
        self.depth += 1;
        loop {
            if self.depth == 1 {
                self.code.sweep()
            }
            if self.code.full() {
                self.code.clear();
                self.epoch += 1;
                self.flush_writes();
                if self.depth == 1 {
                    self.code.sweep()
                }
            }
            self.regs.mxcsr &= fpu::REAL;
            let host = fpu::enter(self.regs.mxcsr);
            self.asking(true);
            let e = f(self);
            self.asking(false);
            fpu::sync(self);
            drop(host);
            if e != Exit::Limit || self.icount >= self.limit {
                self.depth -= 1;
                return e;
            }
            self.pass = false
        }
    }

    fn asking(&mut self, on: bool) {
        if let Some(a) = &mut self.asks {
            a.on = on
        }
    }

    fn passes(&mut self) -> bool {
        let Some(g) = self.gate.take() else { return false };
        let r = fpu::with_host(self, &g);
        self.gate = Some(g);
        r
    }

    unsafe fn go<O: Observer>(&mut self, mut obs: Option<&mut O>) -> Exit {
        let mut b: *mut Block = std::ptr::null_mut();
        let mut first = self.pass;
        let mut turns = 0u32;
        let mut left_code = false;
        let fast = (O::BORDERS || obs.is_none()) && self.code.jit.is_some();
        loop {
            if self.icount >= self.limit {
                return self.nowhere(None);
            }
            turns = turns.wrapping_add(1);
            if turns & 1023 == 0 {
                if self.ask.load(Ordering::Relaxed) {
                    return Exit::Asked;
                }
                if self.code.full() {
                    return Exit::Limit;
                }
            }
            let pc = self.regs.pc;
            if b.is_null()
                || (*b).epoch.get() != self.epoch
                || (*b).pc != pc
                || (*b).key != crate::code::key(pc, self.regs.kind())
            {
                b = match self.block(pc) {
                    Ok(b) => b,
                    Err(_) if first && self.point_at(pc) => return Exit::Fault(Fault::Trap(1)),
                    Err(f) if first => return Exit::Fault(f),
                    Err(f) => return self.nowhere(Some(f)),
                }
            }
            let mut k = &*b;
            if k.brk {
                if let Some(e) = self.marked(k.at, first) {
                    return e;
                }
            }
            if self.new_area {
                return Exit::Break;
            }
            first = false;
            let left = self.limit - self.icount;
            let odd = self.regs.fx & (TF | RF);
            let trap = odd & TF != 0;
            let trap_later = trap && crate::lost::holds_step(self, pc);
            let part;
            if k.n() > left || odd != 0 && k.n() > 1 {
                part = match self.make_block(pc, if odd != 0 { 1 } else { left as usize }) {
                    Ok(b) => b,
                    Err(f) => return Exit::Fault(f),
                };
                k = &part;
                b = std::ptr::null_mut();
            }
            let mut near = false;
            if let Some(o) = obs.as_mut().filter(|_| O::BORDERS) {
                if self.crosses(k, &mut Crossing(&mut **o)) {
                    return Exit::Asked;
                }
                near = o.near()
            }
            let mut way = None;
            self.midway = false;
            if odd & RF != 0 {
                self.regs.fx &= !RF
            }
            if fast && odd == 0 && !near {
                way = self.compiled(k, b.is_null(), &mut left_code, Regset::NONE);
                if left_code {
                    turns |= 1023;
                }
            }
            let way = match (way, &mut obs) {
                (Some(w), _) => w,
                (None, Some(o)) if !O::BORDERS => fpu::with_host(self, |c| unsafe { c.block_watched(k, *o) }),
                _ => {
                    let n = self.icount;
                    let way = self.block_once(k);
                    if O::BORDERS {
                        self.leaves_trail(k, self.icount - n == k.n())
                    }
                    way
                }
            };
            if O::BORDERS && matches!(way, Way::Out(Exit::Fault(_))) {
                self.trail.zone = 0
            }
            match way {
                Way::Out(e) => return self.leaves(e, odd, trap && !trap_later),
                w if trap && !trap_later => {
                    if matches!(w, Way::Reg) {
                        self.from = k.last_pc();
                        let e = self.nowhere(None);
                        if e != Exit::Limit {
                            return e;
                        }
                    }
                    self.trapped = STEP;
                    return self.leaves(Exit::Step, odd, false);
                }
                Way::Link(i) if !b.is_null() => {
                    let next = (*b).link.get()[i];
                    if !next.is_null() {
                        b = next
                    } else {
                        let from = b;
                        b = match self.block(self.regs.pc) {
                            Ok(b) => b,
                            Err(f) => return self.nowhere(Some(f)),
                        };
                        (*from).follow(i, b);
                    }
                }
                Way::Reg if !b.is_null() => {
                    let (from, pc) = (b, self.regs.pc);
                    b = (*from).link.get()[0];
                    if b.is_null() || (*b).pc != pc || (*b).epoch.get() != self.epoch {
                        b = match self.block(pc) {
                            Ok(b) => b,
                            Err(f) => {
                                self.from = (*from).last_pc();
                                return self.nowhere(Some(f));
                            }
                        };
                        (*from).follow(0, b);
                        (*from).went(pc);
                    }
                }
                w => {
                    if matches!(w, Way::Reg) {
                        self.from = k.last_pc()
                    }
                    turns |= 1023;
                    b = std::ptr::null_mut()
                }
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn marked(&mut self, at: u64, first: bool) -> Option<Exit> {
        if !first
            && (self.code.breaks.contains(&at) || !self.code.stops.is_empty() && self.stops_at(at))
            && !self.passes()
        {
            return Some(Exit::Break);
        }
        if self.code.is_door(at) && std::mem::take(&mut self.through) != at {
            return Some(Exit::Door);
        }
        self.point_at(at).then_some(Exit::Fault(Fault::Trap(1)))
    }

    #[cold]
    #[inline(never)]
    fn leaves(&mut self, e: Exit, odd: u64, trap: bool) -> Exit {
        if trap && matches!(e, Exit::Step | Exit::Watch { .. }) {
            self.trapped |= STEP
        }
        match e {
            Exit::Step | Exit::Watch { .. } if self.trapped != 0 => self.trapped |= self.point_bits(self.regs.pc),
            // the instruction did not complete, so RF still applies to it
            Exit::Fault(f) if f != Fault::Overflow => self.regs.fx |= odd & RF,
            Exit::Unknown => self.regs.fx |= odd & RF,
            _ => {}
        }
        e
    }

    unsafe fn go_sparse<O: Observer>(&mut self, obs: &mut O) -> Exit {
        let mut b: *mut Block = std::ptr::null_mut();
        let (mut first, mut look, mut left_code) = (self.pass, false, false);
        let mut turns = 0u32;
        let fast = self.code.jit.is_some();
        loop {
            if self.icount >= self.limit {
                return self.nowhere(None);
            }
            turns = turns.wrapping_add(1);
            if turns & 1023 == 0 {
                if self.ask.load(Ordering::Relaxed) {
                    return Exit::Asked;
                }
                if self.code.full() {
                    return Exit::Limit;
                }
            }
            let pc = self.regs.pc;
            if b.is_null()
                || (*b).epoch.get() != self.epoch
                || (*b).pc != pc
                || (*b).key != crate::code::key(pc, self.regs.kind())
            {
                b = match self.block(pc) {
                    Ok(b) => b,
                    Err(_) if first && self.point_at(pc) => return Exit::Fault(Fault::Trap(1)),
                    Err(f) if first => return Exit::Fault(f),
                    Err(f) => return self.nowhere(Some(f)),
                }
            }
            let mut k = &*b;
            if k.brk {
                if let Some(e) = self.marked(k.at, first) {
                    return e;
                }
            }
            first = false;
            let left = self.limit - self.icount;
            let odd = self.regs.fx & (TF | RF);
            let trap = odd & TF != 0;
            let trap_later = trap && crate::lost::holds_step(self, pc);
            let part;
            if k.n() > left || odd != 0 && k.n() > 1 {
                part = match self.make_block(pc, if odd != 0 { 1 } else { left as usize }) {
                    Ok(b) => b,
                    Err(f) => return Exit::Fault(f),
                };
                k = &part;
                b = std::ptr::null_mut();
            }
            if odd & RF != 0 {
                self.regs.fx &= !RF
            }
            let t = *k.touch.get_or_init(|| touch(&k.steps, Some(&k.term)));
            let live = obs.live();
            let way = if std::mem::take(&mut look) || t.look || t.reads.meets(live) {
                left_code = false;
                fpu::with_host(self, |c| unsafe { c.block_sparse(k, obs) })
            } else {
                let from = self.icount;
                self.arm();
                let mut way = None;
                if fast && odd == 0 {
                    way = self.compiled(k, b.is_null(), &mut left_code, live);
                    if left_code {
                        turns |= 1023
                    }
                }
                let compiled = way.is_some();
                let way = way.unwrap_or_else(|| self.block_once(k));
                let hit = self.disarm();
                let new = if compiled {
                    Regset::NONE
                } else if self.icount - from == k.n() {
                    t.writes
                } else {
                    let n = (self.icount - from) as usize;
                    touch(&k.steps[..k.marks.get(n).map_or(k.steps.len(), |m| m.op as usize)], None).writes
                };
                obs.passed(new);
                if hit && matches!(way, Way::Out(Exit::Fault(_))) {
                    look = true;
                    b = std::ptr::null_mut();
                    continue;
                }
                way
            };
            match way {
                Way::Out(e) => {
                    if matches!(e, Exit::Syscall) {
                        let (pc, n) = (self.regs.pc, self.icount);
                        (self.regs.pc, self.icount) = (self.sys_old[0], n - 1);
                        fpu::with_host(self, |c| obs.insn(c, k, 0));
                        (self.regs.pc, self.icount) = (pc, n)
                    }
                    return self.leaves(e, odd, trap && !trap_later);
                }
                w if trap && !trap_later => {
                    if matches!(w, Way::Reg) {
                        self.from = k.last_pc();
                        let e = self.nowhere(None);
                        if e != Exit::Limit {
                            return e;
                        }
                    }
                    self.trapped = STEP;
                    return self.leaves(Exit::Step, odd, false);
                }
                Way::Link(i) if !b.is_null() => {
                    let next = (*b).link.get()[i];
                    if !next.is_null() {
                        b = next
                    } else {
                        let from = b;
                        b = match self.block(self.regs.pc) {
                            Ok(b) => b,
                            Err(f) => return self.nowhere(Some(f)),
                        };
                        (*from).follow(i, b);
                    }
                }
                w => {
                    if matches!(w, Way::Reg) {
                        self.from = k.last_pc()
                    }
                    turns |= 1023;
                    b = std::ptr::null_mut()
                }
            }
        }
    }

    /// Kept out of `go`, whose loop needs all host registers for itself. Code that touches one of the
    /// registers in `live` is left to the interpreter.
    #[inline(never)]
    unsafe fn compiled(&mut self, k: &Block, part: bool, left: &mut bool, live: Regset) -> Option<Way> {
        if k.place().is_none() {
            k.heat.set(k.heat.get().saturating_add(1));
            if *left {
                jit::left_at(self, k)
            }
            if part {
                jit::alone(self, k)
            } else if k.heat.get() > k.need.get() {
                jit::warm(self, k)
            }
        }
        *left = k.place().is_some_and(|p| live.is_empty() || !p.region.touch.meets(live));
        if !*left {
            return None;
        }
        if live.is_empty() {
            return jit::run_region(self, k);
        }
        let key = std::mem::replace(&mut self.zones.key, crate::zones::ALONE);
        let way = jit::run_region(self, k);
        self.zones.key = key;
        way
    }

    #[inline(always)]
    unsafe fn block_once(&mut self, k: &Block) -> Way {
        for (i, s) in k.steps.iter().enumerate() {
            if (s.f)(self, &s.op) {
                return self.interrupted(k, i);
            }
        }
        self.icount += k.n();
        self.end(k)
    }

    #[inline(always)]
    pub(crate) unsafe fn end(&mut self, k: &Block) -> Way {
        match k.term {
            Term::Jump(t) => {
                self.regs.pc = t;
                Way::Link(0)
            }
            Term::Cond(cc, yes, no) => {
                if self.regs.cond(cc) {
                    self.regs.pc = yes;
                    Way::Link(0)
                } else {
                    self.regs.pc = no;
                    Way::Link(1)
                }
            }
            Term::IfReg(r, yes, no) => {
                let t = self.regs.r[r as usize] != 0;
                self.regs.pc = if t { yes } else { no };
                Way::Link(!t as usize)
            }
            Term::Reg(r) => {
                self.regs.pc = self.regs.r[r as usize];
                Way::Reg
            }
            Term::Out(o, next) => {
                if o == Out::Unknown {
                    let n = k.marks.len() - 1;
                    self.icount -= 1;
                    self.regs.pc = k.insn_pc(n);
                    if k.marks[n].slot {
                        self.regs.mode |= mode::DELAY
                    }
                    return Way::Out(Exit::Unknown);
                }
                if matches!(o, Out::SyscallIf(r) if self.regs.r[r as usize] == 0) {
                    self.regs.pc = next;
                    return Way::Far;
                }
                self.sys_old = [k.insn_pc(k.marks.len() - 1), self.regs.r[1], self.regs.r[11]];
                self.regs.pc = next;
                Way::Out(match o {
                    Out::Syscall | Out::SyscallIf(_) => {
                        if self.regs.arch == Arch::X86 {
                            self.regs.r[reg::RCX as usize] = next;
                            self.regs.r[11] = self.regs.eflags();
                        }
                        Exit::Syscall
                    }
                    Out::Sysenter => Exit::Sysenter,
                    Out::Int(n) => Exit::Int(n),
                    Out::Halt => Exit::Halt,
                    Out::Unknown => unreachable!(),
                })
            }
        }
    }

    /// A fault leaves the state from before the instruction, any other stop lets the instruction
    /// finish.
    #[cold]
    #[inline(never)]
    pub(crate) unsafe fn interrupted(&mut self, k: &Block, i: usize) -> Way {
        self.interrupted_by::<(), false>(k, i, &mut ())
    }

    /// A read-modify-write instruction faults as a write.
    #[inline(always)]
    fn fault_of(&mut self, o: &Op) -> Option<Fault> {
        let mut f = self.fault.take()?;
        if let (Fault::Page { access: a @ Access::Read, .. }, K::Load, 1) = (&mut f, o.k, o.v & 1) {
            *a = Access::Write
        }
        Some(f)
    }

    unsafe fn interrupted_by<O: Observer, const WATCHED: bool>(&mut self, k: &Block, i: usize, obs: &mut O) -> Way {
        let n = k.insn_of(i);
        let (mut i, end) = (i, k.ops_of(n).end);
        loop {
            if let Some(f) = self.fault_of(&k.steps[i].op) {
                self.icount += n as u64;
                self.stand(k, n);
                return Way::Out(Exit::Fault(f));
            }
            i += 1;
            while i < end {
                let s = &k.steps[i];
                let stop = if WATCHED { self.run_op(s) } else { (s.f)(self, &s.op) };
                if stop {
                    break;
                }
                i += 1
            }
            if i >= end {
                if n + 1 == k.marks.len() {
                    self.regs.pc = k.insn_pc(n);
                    obs.end(self, k)
                }
                return self.after_insn(k, n);
            }
        }
    }

    #[inline(always)]
    fn stand(&mut self, k: &Block, n: usize) {
        self.regs.pc = k.insn_pc(n);
        if let Some(m) = k.marks.get(n) {
            let how = m.mode & mode::CODE & !mode::DELAY;
            self.regs.mode = self.regs.mode & !mode::CODE | how | if m.slot { mode::DELAY } else { 0 }
        }
    }

    unsafe fn after_insn(&mut self, k: &Block, n: usize) -> Way {
        self.icount += n as u64 + !std::mem::take(&mut self.outside.paused) as u64;
        let way = if std::mem::take(&mut self.again) {
            self.stand(k, n);
            self.midway = true;
            if self.points_on() {
                self.regs.fx |= RF
            }
            Way::Far
        } else if n + 1 == k.marks.len() {
            self.end(k)
        } else {
            self.stand(k, n + 1);
            Way::Far
        };
        self.code_hit = false;
        if self.noted {
            self.noticed(k, way)
        } else {
            way
        }
    }

    unsafe fn noticed(&mut self, k: &Block, way: Way) -> Way {
        self.noted = false;
        if let Some(f) = self.late.take() {
            return Way::Out(Exit::Fault(f));
        }
        self.trapped = std::mem::take(&mut self.points.hits);
        if let Some((at, write)) = self.watch_hit.take() {
            return Way::Out(Exit::Watch { at, write });
        }
        if matches!(way, Way::Reg) {
            self.from = k.last_pc();
            let e = self.nowhere(None);
            if e != Exit::Limit {
                return Way::Out(e);
            }
        }
        Way::Out(Exit::Step)
    }

    /// Runs an operation inside of [`fpu::with_host`].
    #[inline(always)]
    unsafe fn run_op(&mut self, s: &Step) -> bool {
        let floats = match s.op.k {
            K::V => s.op.vop().info().fp,
            K::Help | K::Fn | K::Big => self.regs.arch == Arch::X86,
            _ => false,
        };
        if floats {
            fpu::with_guest(self, |c| unsafe { (s.f)(c, &s.op) })
        } else {
            (s.f)(self, &s.op)
        }
    }

    unsafe fn block_sparse<O: Observer>(&mut self, k: &Block, obs: &mut O) -> Way {
        let touches = k.touches.get_or_init(|| k.steps.iter().map(|s| of_op(&s.op)).collect());
        self.arm();
        let mut armed = true;
        let last = k.marks.len() - 1;
        for n in 0..=last {
            let mut happened = false;
            let mut told = false;
            for i in k.ops_of(n) {
                let (s, t) = (k.steps.get_unchecked(i), touches.get_unchecked(i));
                let live = obs.live();
                if !t.look && !t.reads.meets(live) {
                    if !armed {
                        self.arm();
                        armed = true
                    }
                    let stop = self.run_op(s);
                    if stop && self.fault.is_some() {
                        armed = false;
                        if !self.disarm() {
                            self.icount += n as u64;
                            self.stand(k, n);
                            return Way::Out(Exit::Fault(self.fault_of(&s.op).unwrap()));
                        }
                        self.fault = None;
                    } else {
                        happened |= stop;
                        if t.writes.meets(live) {
                            obs.passed(t.writes)
                        }
                        continue;
                    }
                }
                if armed {
                    self.disarm();
                    armed = false
                }
                if !told {
                    told = true;
                    self.regs.pc = k.insn_pc(n);
                    if obs.insn(self, k, n) {
                        self.icount += n as u64;
                        self.stand(k, n);
                        return Way::Out(Exit::Asked);
                    }
                }
                happened |= self.op_watched(s, obs);
                if let Some(f) = self.fault_of(&s.op) {
                    self.icount += n as u64;
                    self.stand(k, n);
                    return Way::Out(Exit::Fault(f));
                }
            }
            if n == last {
                if armed {
                    self.disarm();
                    armed = false
                }
                if !told && touch(&[], Some(&k.term)).reads.meets(obs.live()) {
                    self.regs.pc = k.insn_pc(n);
                    obs.insn(self, k, n);
                }
                obs.end(self, k)
            }
            if happened {
                if armed {
                    self.disarm();
                }
                return self.after_insn(k, n);
            }
        }
        self.icount += k.n();
        self.end(k)
    }

    #[inline]
    unsafe fn op_watched<O: Observer>(&mut self, s: &Step, obs: &mut O) -> bool {
        obs.before(self, &s.op);
        let mem = match s.op.k {
            K::Load | K::Store | K::VLoad | K::VStore => true,
            K::LoadIf | K::StoreIf => self.regs.r[s.op.c as usize] != 0,
            _ => false,
        };
        if mem {
            let at = address(self, &s.op);
            let len = if s.op.is_int() { s.op.sz } else { s.op.c };
            let mut old = V::default();
            if !O::SPARSE {
                self.quick_peek(at, &mut old.bytes_mut()[..len as usize])
            }
            let write = matches!(s.op.k, K::Store | K::VStore | K::StoreIf);
            let telling = std::mem::take(&mut self.outside.telling);
            let r = (s.f)(self, &s.op);
            self.outside.telling = telling;
            if self.fault.is_none() {
                obs.after(self, &s.op, &[Seen { at, len, write, old }])
            }
            r
        } else if matches!(s.op.k, K::Help | K::Big) {
            self.seen = Some(vec![]);
            let r = self.run_op(s);
            let seen = self.seen.take().unwrap();
            obs.after(self, &s.op, &seen);
            r
        } else {
            let r = self.run_op(s);
            if self.fault.is_none() {
                obs.after(self, &s.op, &[])
            }
            r
        }
    }

    unsafe fn block_told<O: Observer>(&mut self, k: &Block, obs: &mut O) -> Way {
        self.regs.pc = k.insn_pc(0);
        if obs.insn(self, k, 0) {
            self.stand(k, 0);
            return Way::Out(Exit::Asked);
        }
        for (i, s) in k.steps.iter().enumerate() {
            if self.run_op(s) {
                return self.interrupted_by::<O, true>(k, i, obs);
            }
        }
        self.regs.pc = k.last_pc();
        obs.end(self, k);
        self.icount += k.n();
        self.end(k)
    }

    unsafe fn block_watched<O: Observer>(&mut self, k: &Block, obs: &mut O) -> Way {
        if O::BLOCKS {
            return self.block_told(k, obs);
        }
        for n in 0..k.marks.len() {
            self.regs.pc = k.insn_pc(n);
            if obs.insn(self, k, n) {
                self.icount += n as u64;
                self.stand(k, n);
                return Way::Out(Exit::Asked);
            }
            let mut happened = false;
            for s in &k.steps[k.ops_of(n)] {
                happened |= if O::OPS { self.op_watched(s, obs) } else { self.run_op(s) };
                if let Some(f) = self.fault_of(&s.op) {
                    self.icount += n as u64;
                    self.stand(k, n);
                    return Way::Out(Exit::Fault(f));
                }
            }
            if happened {
                if n + 1 == k.marks.len() {
                    obs.end(self, k)
                }
                return self.after_insn(k, n);
            }
        }
        obs.end(self, k);
        self.icount += k.n();
        self.end(k)
    }

    #[inline(always)]
    unsafe fn quick_peek(&mut self, at: u64, buf: &mut [u8]) {
        let e = self.tlb.get_unchecked((at >> 12) as usize & (TLB - 1));
        let page = at.wrapping_add(buf.len() as u64 - 1) & !4095;
        if e.r == page || at & !4095 == page && e.slow & !SLOW_W == page | SLOW_R {
            let p = at.wrapping_add(e.add) as *const u8;
            std::ptr::copy_nonoverlapping(p, buf.as_mut_ptr(), buf.len())
        } else {
            self.peek(at, buf);
        }
    }
}

impl Observer for () {
    const OPS: bool = false;
}
