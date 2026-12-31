//! Vector operations, mostly one host SSE instruction per 16 bytes; `plain` replaces them on other
//! processors. The table at the end is the only list of operations and drives the interpreter, the
//! compiler and data flow tracking.

#![cfg_attr(any(feature = "plain", not(target_arch = "x86_64")), allow(unused_unsafe))]

mod amd;
mod crypto;
mod fma;
mod fp;
mod mem;
mod num;
#[cfg(any(test, feature = "plain", not(target_arch = "x86_64")))]
#[cfg_attr(test, allow(unused))]
mod plain;
mod shuffle;
#[cfg(all(target_arch = "x86_64", not(feature = "plain")))]
mod sse;
mod status;
mod text;
pub mod wide;

use crate::code::H;
use crate::cpu::*;
use crate::ir::Op;
use std::mem::transmute;
use unit::*;

pub mod unit {
    #[cfg(any(feature = "plain", not(target_arch = "x86_64")))]
    pub use super::plain::*;
    #[cfg(all(target_arch = "x86_64", not(feature = "plain")))]
    pub use super::sse::*;
}

pub use mem::{memory, Kind, Work};
pub use status::Step;
pub use text::WIDE;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Info {
    pub name: &'static str,
    /// Lane size in bytes if a lane of the result depends only on the same lane of the inputs. 0 if
    /// anything can influence anything, 255 for a copy of a.
    pub lane: u8,
    pub fp: bool,
    pub to_gpr: bool,
    pub gpr_b: bool,
    pub flags: bool,
    pub no_a: bool,
    pub lens: bool,
    pub mm_a: bool,
    pub mm_d: bool,
    pub step: Step,
    pub width: u8,
    pub one: bool,
}

pub const VV: Info = Info {
    name: "",
    lane: 0,
    fp: false,
    to_gpr: false,
    gpr_b: false,
    flags: false,
    no_a: false,
    lens: false,
    mm_a: false,
    mm_d: false,
    step: Step::None,
    width: 0,
    one: false,
};

const fn lane(n: u8) -> Info {
    Info { lane: n, ..VV }
}

const fn float(n: u8) -> Info {
    Info { lane: n, fp: true, ..VV }
}

const fn calc(lane: u8, step: Step, width: u8) -> Info {
    Info { step, width, ..float(lane) }
}

const fn one(step: Step, width: u8) -> Info {
    Info { one: true, ..calc(width, step, width) }
}

const L1: Info = lane(1);
const L2: Info = lane(2);
const L4: Info = lane(4);
const L8: Info = lane(8);
const L16: Info = lane(16);
const GPR: Info = Info { to_gpr: true, ..VV };
const FROM: Info = Info { gpr_b: true, ..VV };
const FLAGS: Info = Info { flags: true, ..VV };

macro_rules! vops {
    ($($name:ident: $func:expr, $info:expr;)*) => {
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        #[repr(u16)]
        pub enum VOp { $($name),* }
        const INFO: &[Info] = &[$(Info { name: stringify!($name), ..$info }),*];
        pub fn handler(v: VOp) -> H {
            match v { $(VOp::$name => $func as H),* }
        }
    };
}

#[cfg(test)]
pub(crate) fn all() -> impl Iterator<Item = VOp> {
    (0..INFO.len() as u16).map(|v| unsafe { transmute::<u16, VOp>(v) })
}

impl VOp {
    pub fn info(self) -> &'static Info {
        &INFO[self as usize]
    }

    /// Whether the result goes to a vector register and not to a general one or only to the flags.
    pub fn writes_vector(self) -> bool {
        let i = self.info();
        !i.to_gpr && !i.mm_d && (!i.flags || matches!(self, VOp::Pcmpistrm | VOp::Pcmpestrm))
    }
}

#[inline(always)]
unsafe fn get(c: &Cpu, n: u8) -> V {
    debug_assert!((n as usize) < reg::VECS);
    *c.regs.v.get_unchecked(n as usize)
}

#[inline(always)]
unsafe fn pair(c: &Cpu, n: u8) -> [X; 2] {
    transmute(get(c, n))
}

/// Writes a result of `sz` bytes. VEX forms clear the bits above it, SSE forms preserve them.
#[inline(always)]
pub fn put(c: &mut Cpu, o: &Op, v: V) {
    let d = &mut c.regs.v[o.d as usize];
    if o.sz == 32 {
        *d = v
    } else {
        (d.0[0], d.0[1]) = (v.0[0], v.0[1]);
        if o.fl & 1 != 0 {
            (d.0[2], d.0[3]) = (0, 0)
        }
    }
}

#[inline(always)]
unsafe fn halves(c: &mut Cpu, o: &Op, f: impl Fn(X, X) -> X) -> bool {
    let (x, y) = (pair(c, o.a), pair(c, o.b));
    let lo = f(x[0], y[0]);
    let hi = if o.sz == 32 { f(x[1], y[1]) } else { _mm_setzero_si128() };
    put(c, o, transmute::<[X; 2], V>([lo, hi]));
    false
}

macro_rules! two {
    ($ins:literal) => {{
        unsafe fn f(c: &mut Cpu, o: &Op) -> bool {
            halves(c, o, |x, y| unsafe { host!($ins, x, y) })
        }
        f
    }};
}

macro_rules! one {
    ($ins:literal) => {{
        unsafe fn f(c: &mut Cpu, o: &Op) -> bool {
            halves(c, o, |x, _| unsafe { host!($ins, x, x) })
        }
        f
    }};
}

macro_rules! shift {
    ($ins:literal) => {{
        unsafe fn f(c: &mut Cpu, o: &Op) -> bool {
            let n = pair(c, o.b)[0];
            halves(c, o, |x, _| unsafe { host!($ins, x, n) })
        }
        f
    }};
    ($ins:literal imm) => {{
        unsafe fn f(c: &mut Cpu, o: &Op) -> bool {
            let n = _mm_cvtsi32_si128(o.imm as i32);
            halves(c, o, |x, _| unsafe { host!($ins, x, n) })
        }
        f
    }};
}

macro_rules! widen {
    ($ins:literal $n:literal) => {{
        unsafe fn f(c: &mut Cpu, o: &Op) -> bool {
            let x = pair(c, o.a)[0];
            let r = [host!($ins, x, x), host!($ins, x, _mm_srli_si128::<$n>(x))];
            put(c, o, transmute::<[X; 2], V>(r));
            false
        }
        f
    }};
}

macro_rules! each {
    ($t:ty, |$a:ident, $b:ident, $c:ident| $e:expr) => {{
        unsafe fn f(c: &mut Cpu, o: &Op) -> bool {
            const N: usize = 32 / size_of::<$t>();
            let x: [$t; N] = transmute(get(c, o.a));
            let y: [$t; N] = transmute(get(c, o.b));
            let z: [$t; N] = transmute(get(c, o.c));
            let mut r = x;
            for i in 0..N {
                let ($a, $b, $c) = (x[i], y[i], z[i]);
                r[i] = $e;
            }
            put(c, o, transmute::<[$t; N], V>(r));
            false
        }
        f
    }};
}

unsafe fn mov(c: &mut Cpu, o: &Op) -> bool {
    let v = get(c, o.a);
    put(c, o, v);
    false
}

unsafe fn movq(c: &mut Cpu, o: &Op) -> bool {
    let v = get(c, o.a);
    put(c, o, V([v.0[0], 0, 0, 0]));
    false
}

unsafe fn from_gpr<const N: u8>(c: &mut Cpu, o: &Op) -> bool {
    let v = c.regs.r[o.b as usize] & mask(N);
    put(c, o, V([v, 0, 0, 0]));
    false
}

unsafe fn pextr<const N: usize>(c: &mut Cpu, o: &Op) -> bool {
    let at = (o.imm as usize * N) & 15;
    let v = get(c, o.a).0[at / 8] >> (at % 8 * 8);
    c.regs.r[o.d as usize] = v & mask(N as u8);
    false
}

unsafe fn getq(c: &mut Cpu, o: &Op) -> bool {
    c.regs.r[o.d as usize] = get(c, o.a).0[o.imm as usize & 3];
    false
}

unsafe fn putq(c: &mut Cpu, o: &Op) -> bool {
    let (mut v, at) = (get(c, o.a), o.imm as usize & 3);
    (v.0[at], v.0[at ^ 1]) = (c.regs.r[o.b as usize], 0);
    c.regs.v[o.d as usize] = v;
    false
}

unsafe fn pinsr<const N: usize>(c: &mut Cpu, o: &Op) -> bool {
    let at = (o.imm as usize * N) & 15;
    let mut v = get(c, o.a);
    let (w, s, m) = (&mut v.0[at / 8], at % 8 * 8, mask(N as u8));
    *w = *w & !(m << s) | (c.regs.r[o.b as usize] & m) << s;
    put(c, o, v);
    false
}

unsafe fn movmsk<const N: usize>(c: &mut Cpu, o: &Op) -> bool {
    let x = pair(c, o.a);
    c.regs.r[o.d as usize] = top_bits::<N>(x[0]) | if o.sz == 32 { top_bits::<N>(x[1]) << (16 / N) } else { 0 };
    false
}

unsafe fn test<const M: u64>(c: &mut Cpu, o: &Op) -> bool {
    let (x, y) = (get(c, o.a).0, get(c, o.b).0);
    let (mut z, mut n) = (0, 0);
    for i in 0..o.sz as usize / 8 {
        z |= x[i] & y[i];
        n |= !x[i] & y[i];
    }
    c.regs.set_arith(((z & M == 0) as u64) << 6 | (n & M == 0) as u64);
    false
}

unsafe fn mpsadbw(c: &mut Cpu, o: &Op) -> bool {
    let (x, y) = (*get(c, o.a).bytes(), *get(c, o.b).bytes());
    let mut r = [0u16; 16];
    for h in 0..o.sz as usize / 16 {
        let imm = o.imm as usize >> (3 * h);
        let (from, with) = (16 * h + (imm >> 2 & 1) * 4, 16 * h + (imm & 3) * 4);
        for i in 0..8 {
            r[8 * h + i] = (0..4).map(|j| x[from + i + j].abs_diff(y[with + j]) as u16).sum()
        }
    }
    put(c, o, transmute::<[u16; 16], V>(r));
    false
}

/// A pending x87 exception is also reported by the next MMX instruction.
unsafe fn mm_check(c: &mut Cpu, _: &Op) -> bool {
    if c.regs.x87.sw & !c.regs.x87.cw & 0x3f != 0 {
        c.fault = Some(Fault::X87);
        return true;
    }
    false
}

unsafe fn mm_get(c: &mut Cpu, o: &Op) -> bool {
    c.regs.v[o.d as usize] = V([c.regs.x87.st[o.a as usize & 7].m, 0, 0, 0]);
    false
}

/// Every MMX instruction marks all x87 registers as in use and sets TOP to 0.
unsafe fn mm_state(c: &mut Cpu, _: &Op) -> bool {
    (c.regs.x87.top, c.regs.x87.used) = (0, 0xff);
    false
}

unsafe fn mm_top(c: &mut Cpu, _: &Op) -> bool {
    c.regs.x87.top = 0;
    false
}

unsafe fn mm_put(c: &mut Cpu, o: &Op) -> bool {
    let m = get(c, o.a).0[0];
    let s = &mut c.regs.x87.st[o.d as usize & 7];
    (s.m, s.se) = (m, 0xffff);
    mm_state(c, o)
}

unsafe fn emms(c: &mut Cpu, _: &Op) -> bool {
    (c.regs.x87.top, c.regs.x87.used) = (0, 0);
    false
}

fn busd(a: u32, b: u32) -> i32 {
    let (a, b) = (a.to_le_bytes(), b.to_le_bytes());
    (0..4).map(|i| a[i] as i32 * b[i] as i8 as i32).sum()
}

fn wssd(a: u32, b: u32) -> i64 {
    let p = |s: u32| (a >> s) as i16 as i64 * (b >> s) as i16 as i64;
    p(0) + p(16)
}

fn cut(v: i64) -> u32 {
    v.clamp(i32::MIN as i64, i32::MAX as i64) as i32 as u32
}

vops! {
    Mov: mov, lane(255);
    Movq: movq, L8;
    Movss: shuffle::movss, L4;
    Movsd: shuffle::movsd, L8;
    Movhlps: shuffle::movhlps, VV;
    Fromd: from_gpr::<4>, Info { no_a: true, ..FROM };
    Fromq: from_gpr::<8>, Info { no_a: true, ..FROM };
    Pextrb: pextr::<1>, GPR;
    Pextrw: pextr::<2>, GPR;
    Pextrd: pextr::<4>, GPR;
    Pextrq: pextr::<8>, GPR;
    Pinsrb: pinsr::<1>, FROM;
    Pinsrw: pinsr::<2>, FROM;
    Pinsrd: pinsr::<4>, FROM;
    Pinsrq: pinsr::<8>, FROM;
    Movmskb: movmsk::<1>, GPR;
    Movmskps: movmsk::<4>, GPR;
    Movmskpd: movmsk::<8>, GPR;
    Mmcheck: mm_check, Info { fp: true, ..VV };
    Mmget: mm_get, Info { mm_a: true, ..lane(255) };
    Mmput: mm_put, Info { mm_d: true, ..lane(255) };
    Mmstate: mm_state, Info { mm_d: true, ..VV };
    Mmtop: mm_top, Info { mm_d: true, ..VV };
    Emms: emms, Info { mm_d: true, ..VV };
    And: two!("pand"), L1;
    Andn: two!("pandn"), L1;
    Or: two!("por"), L1;
    Xor: two!("pxor"), L1;
    Test: test::<{ u64::MAX }>, FLAGS;
    Testps: test::<0x8000_0000_8000_0000>, FLAGS;
    Testpd: test::<0x8000_0000_0000_0000>, FLAGS;
    Addb: two!("paddb"), L1;
    Addw: two!("paddw"), L2;
    Addd: two!("paddd"), L4;
    Addq: two!("paddq"), L8;
    Subb: two!("psubb"), L1;
    Subw: two!("psubw"), L2;
    Subd: two!("psubd"), L4;
    Subq: two!("psubq"), L8;
    Addsb: two!("paddsb"), L1;
    Addsw: two!("paddsw"), L2;
    Addusb: two!("paddusb"), L1;
    Addusw: two!("paddusw"), L2;
    Subsb: two!("psubsb"), L1;
    Subsw: two!("psubsw"), L2;
    Subusb: two!("psubusb"), L1;
    Subusw: two!("psubusw"), L2;
    Mullw: two!("pmullw"), L2;
    Mulhw: two!("pmulhw"), L2;
    Mulhuw: two!("pmulhuw"), L2;
    Mulhrsw: two!("pmulhrsw"), L2;
    Mulld: two!("pmulld"), L4;
    Muludq: two!("pmuludq"), L8;
    Muldq: two!("pmuldq"), L8;
    Maddwd: two!("pmaddwd"), L4;
    Maddubsw: two!("pmaddubsw"), L2;
    Avgb: two!("pavgb"), L1;
    Avgw: two!("pavgw"), L2;
    Sadbw: two!("psadbw"), L8;
    Mpsadbw: mpsadbw, L16;
    Minu8: two!("pminub"), L1;
    Minu16: two!("pminuw"), L2;
    Minu32: two!("pminud"), L4;
    Mini8: two!("pminsb"), L1;
    Mini16: two!("pminsw"), L2;
    Mini32: two!("pminsd"), L4;
    Maxu8: two!("pmaxub"), L1;
    Maxu16: two!("pmaxuw"), L2;
    Maxu32: two!("pmaxud"), L4;
    Maxi8: two!("pmaxsb"), L1;
    Maxi16: two!("pmaxsw"), L2;
    Maxi32: two!("pmaxsd"), L4;
    Minposuw: one!("phminposuw"), VV;
    Absb: one!("pabsb"), L1;
    Absw: one!("pabsw"), L2;
    Absd: one!("pabsd"), L4;
    Signb: two!("psignb"), L1;
    Signw: two!("psignw"), L2;
    Signd: two!("psignd"), L4;
    Eqb: two!("pcmpeqb"), L1;
    Eqw: two!("pcmpeqw"), L2;
    Eqd: two!("pcmpeqd"), L4;
    Eqq: two!("pcmpeqq"), L8;
    Gtb: two!("pcmpgtb"), L1;
    Gtw: two!("pcmpgtw"), L2;
    Gtd: two!("pcmpgtd"), L4;
    Gtq: two!("pcmpgtq"), L8;
    Haddw: two!("phaddw"), L16;
    Haddd: two!("phaddd"), L16;
    Haddsw: two!("phaddsw"), L16;
    Hsubw: two!("phsubw"), L16;
    Hsubd: two!("phsubd"), L16;
    Hsubsw: two!("phsubsw"), L16;
    Sllw: shift!("psllw"), VV;
    Slld: shift!("pslld"), VV;
    Sllq: shift!("psllq"), VV;
    Srlw: shift!("psrlw"), VV;
    Srld: shift!("psrld"), VV;
    Srlq: shift!("psrlq"), VV;
    Sraw: shift!("psraw"), VV;
    Srad: shift!("psrad"), VV;
    Sllwi: shift!("psllw" imm), L2;
    Slldi: shift!("pslld" imm), L4;
    Sllqi: shift!("psllq" imm), L8;
    Srlwi: shift!("psrlw" imm), L2;
    Srldi: shift!("psrld" imm), L4;
    Srlqi: shift!("psrlq" imm), L8;
    Srawi: shift!("psraw" imm), L2;
    Sradi: shift!("psrad" imm), L4;
    Sllvd: each!(u32, |a, b, _c| if b < 32 { a << b } else { 0 }), L4;
    Sllvq: each!(u64, |a, b, _c| if b < 64 { a << b } else { 0 }), L8;
    Srlvd: each!(u32, |a, b, _c| if b < 32 { a >> b } else { 0 }), L4;
    Srlvq: each!(u64, |a, b, _c| if b < 64 { a >> b } else { 0 }), L8;
    Sravd: each!(u32, |a, b, _c| (a as i32 >> b.min(31)) as u32), L4;
    Dpbusd: each!(u32, |a, b, c| c.wrapping_add(busd(a, b) as u32)), L4;
    Dpbusds: each!(u32, |a, b, c| cut(c as i32 as i64 + busd(a, b) as i64)), L4;
    Dpwssd: each!(u32, |a, b, c| c.wrapping_add(wssd(a, b) as u32)), L4;
    Dpwssds: each!(u32, |a, b, c| cut(c as i32 as i64 + wssd(a, b))), L4;
    Packsswb: two!("packsswb"), L16;
    Packssdw: two!("packssdw"), L16;
    Packuswb: two!("packuswb"), L16;
    Packusdw: two!("packusdw"), L16;
    Unpcklbw: two!("punpcklbw"), L16;
    Unpcklwd: two!("punpcklwd"), L16;
    Unpckldq: two!("punpckldq"), L16;
    Unpcklqdq: two!("punpcklqdq"), L16;
    Unpckhbw: two!("punpckhbw"), L16;
    Unpckhwd: two!("punpckhwd"), L16;
    Unpckhdq: two!("punpckhdq"), L16;
    Unpckhqdq: two!("punpckhqdq"), L16;
    Movsxbw: widen!("pmovsxbw" 8), VV;
    Movsxbd: widen!("pmovsxbd" 4), VV;
    Movsxbq: widen!("pmovsxbq" 2), VV;
    Movsxwd: widen!("pmovsxwd" 8), VV;
    Movsxwq: widen!("pmovsxwq" 4), VV;
    Movsxdq: widen!("pmovsxdq" 8), VV;
    Movzxbw: widen!("pmovzxbw" 8), VV;
    Movzxbd: widen!("pmovzxbd" 4), VV;
    Movzxbq: widen!("pmovzxbq" 2), VV;
    Movzxwd: widen!("pmovzxwd" 8), VV;
    Movzxwq: widen!("pmovzxwq" 4), VV;
    Movzxdq: widen!("pmovzxdq" 8), VV;
    Shufb: two!("pshufb"), L16;
    Shufd: shuffle::shufd, L16;
    Shuflw: shuffle::shuflw, L16;
    Shufhw: shuffle::shufhw, L16;
    Shufps: shuffle::shufps, L16;
    Shufpd: shuffle::shufpd, L16;
    Slldq: shuffle::slldq, L16;
    Srldq: shuffle::srldq, L16;
    Alignr: shuffle::alignr, L16;
    Revb: shuffle::revb, L16;
    Insertps: shuffle::insertps, L16;
    Blend2: shuffle::blend2, L2;
    Blend4: shuffle::blend4, L4;
    Blend8: shuffle::blend8, L8;
    Blendvb: shuffle::blendvb, L1;
    Blendvps: shuffle::blendvps, L4;
    Blendvpd: shuffle::blendvpd, L8;
    Dupb: shuffle::dup::<1>, VV;
    Dupw: shuffle::dup::<2>, VV;
    Dupd: shuffle::dup::<4>, VV;
    Dupq: shuffle::dup::<8>, VV;
    Dup128: shuffle::dup::<16>, VV;
    Permilps: shuffle::permilps, L16;
    Permilpd: shuffle::permilpd, L16;
    Permd: shuffle::permd, VV;
    Permq: shuffle::permq, VV;
    Perm128: shuffle::perm128, VV;
    Addps: fp::two!("addps"), calc(4, Step::Add, 4);
    Addpd: fp::two!("addpd"), calc(8, Step::Add, 8);
    Addss: fp::two!("addss"), one(Step::Add, 4);
    Addsd: fp::two!("addsd"), one(Step::Add, 8);
    Subps: fp::two!("subps"), calc(4, Step::Sub, 4);
    Subpd: fp::two!("subpd"), calc(8, Step::Sub, 8);
    Subss: fp::two!("subss"), one(Step::Sub, 4);
    Subsd: fp::two!("subsd"), one(Step::Sub, 8);
    Mulps: fp::two!("mulps"), calc(4, Step::Mul, 4);
    Mulpd: fp::two!("mulpd"), calc(8, Step::Mul, 8);
    Mulss: fp::two!("mulss"), one(Step::Mul, 4);
    Mulsd: fp::two!("mulsd"), one(Step::Mul, 8);
    Divps: fp::two!("divps"), calc(4, Step::Div, 4);
    Divpd: fp::two!("divpd"), calc(8, Step::Div, 8);
    Divss: fp::two!("divss"), one(Step::Div, 4);
    Divsd: fp::two!("divsd"), one(Step::Div, 8);
    Minps: fp::two!("minps"), float(4);
    Minpd: fp::two!("minpd"), float(8);
    Minss: fp::two!("minss"), float(4);
    Minsd: fp::two!("minsd"), float(8);
    Maxps: fp::two!("maxps"), float(4);
    Maxpd: fp::two!("maxpd"), float(8);
    Maxss: fp::two!("maxss"), float(4);
    Maxsd: fp::two!("maxsd"), float(8);
    Addsubps: fp::two!("addsubps"), calc(4, Step::Addsub, 4);
    Addsubpd: fp::two!("addsubpd"), calc(8, Step::Addsub, 8);
    Haddps: fp::two!("haddps"), calc(16, Step::Hadd, 4);
    Haddpd: fp::two!("haddpd"), calc(16, Step::Hadd, 8);
    Hsubps: fp::two!("hsubps"), calc(16, Step::Hsub, 4);
    Hsubpd: fp::two!("hsubpd"), calc(16, Step::Hsub, 8);
    Dpps: fp::dpps, float(16);
    Dppd: fp::dppd, float(16);
    Sqrtps: fp::two!("sqrtps"), float(4);
    Sqrtpd: fp::two!("sqrtpd"), float(8);
    Sqrtss: fp::two!("sqrtss"), float(4);
    Sqrtsd: fp::two!("sqrtsd"), float(8);
    Rcpps: fp::approx::<4, false>, L4;
    Rcpss: fp::approx::<1, false>, L4;
    Rsqrtps: fp::approx::<4, true>, L4;
    Rsqrtss: fp::approx::<1, true>, L4;
    Cmpps: fp::cmp!("ps"), float(4);
    Cmppd: fp::cmp!("pd"), float(8);
    Cmpss: fp::cmp!("ss"), float(4);
    Cmpsd: fp::cmp!("sd"), float(8);
    Roundps: fp::round!("roundps"), float(4);
    Roundpd: fp::round!("roundpd"), float(8);
    Roundss: fp::round!("roundss"), float(4);
    Roundsd: fp::round!("roundsd"), float(8);
    Comiss: fp::comis!("comiss"), Info { fp: true, ..FLAGS };
    Comisd: fp::comis!("comisd"), Info { fp: true, ..FLAGS };
    Ucomiss: fp::comis!("ucomiss"), Info { fp: true, ..FLAGS };
    Ucomisd: fp::comis!("ucomisd"), Info { fp: true, ..FLAGS };
    Cvtdq2ps: fp::two!("cvtdq2ps"), float(4);
    Cvtps2dq: fp::two!("cvtps2dq"), float(4);
    Cvttps2dq: fp::two!("cvttps2dq"), float(4);
    Cvtdq2pd: fp::wider!("cvtdq2pd"), float(0);
    Cvtps2pd: fp::wider!("cvtps2pd"), float(0);
    Cvtpd2ps: fp::narrower!("cvtpd2ps"), calc(0, Step::Narrow, 4);
    Cvtpd2dq: fp::narrower!("cvtpd2dq"), float(0);
    Cvttpd2dq: fp::narrower!("cvttpd2dq"), float(0);
    Cvtss2sd: fp::two!("cvtss2sd"), float(8);
    Cvtsd2ss: fp::two!("cvtsd2ss"), Info { lane: 8, ..one(Step::Narrow, 4) };
    Cvtsi2ss: fp::from_int!("cvtsi2ss", 4), Info { fp: true, ..FROM };
    Cvtsi2ssq: fp::from_int!("cvtsi2ss", 8), Info { fp: true, ..FROM };
    Cvtsi2sd: fp::from_int!("cvtsi2sd", 4), Info { fp: true, ..FROM };
    Cvtsi2sdq: fp::from_int!("cvtsi2sd", 8), Info { fp: true, ..FROM };
    Cvtss2si: fp::to_int!("cvtss2si", 4), Info { fp: true, ..GPR };
    Cvtss2siq: fp::to_int!("cvtss2si", 8), Info { fp: true, ..GPR };
    Cvtsd2si: fp::to_int!("cvtsd2si", 4), Info { fp: true, ..GPR };
    Cvtsd2siq: fp::to_int!("cvtsd2si", 8), Info { fp: true, ..GPR };
    Cvttss2si: fp::to_int!("cvttss2si", 4), Info { fp: true, ..GPR };
    Cvttss2siq: fp::to_int!("cvttss2si", 8), Info { fp: true, ..GPR };
    Cvttsd2si: fp::to_int!("cvttsd2si", 4), Info { fp: true, ..GPR };
    Cvttsd2siq: fp::to_int!("cvttsd2si", 8), Info { fp: true, ..GPR };
    Cvtph2ps: has!("f16c", fp::wider!("vcvtph2ps"), fma::ph2ps), float(0);
    Cvtps2ph: has!("f16c", ps2ph, fma::ps2ph), calc(0, Step::Half, 2);
    // imm selects the form 132, 213 or 231 (0, 1, 2); a, b and c are its operands in order
    Maddps: fma!("vfmadd", "ps", MADD, 4), calc(4, Step::Fma(fma::MADD), 4);
    Maddpd: fma!("vfmadd", "pd", MADD, 2), calc(8, Step::Fma(fma::MADD), 8);
    Maddss: fma!("vfmadd", "ss", MADD, 4 ONE), one(Step::Fma(fma::MADD), 4);
    Maddsd: fma!("vfmadd", "sd", MADD, 2 ONE), one(Step::Fma(fma::MADD), 8);
    Msubps: fma!("vfmsub", "ps", MSUB, 4), calc(4, Step::Fma(fma::MSUB), 4);
    Msubpd: fma!("vfmsub", "pd", MSUB, 2), calc(8, Step::Fma(fma::MSUB), 8);
    Msubss: fma!("vfmsub", "ss", MSUB, 4 ONE), one(Step::Fma(fma::MSUB), 4);
    Msubsd: fma!("vfmsub", "sd", MSUB, 2 ONE), one(Step::Fma(fma::MSUB), 8);
    Nmaddps: fma!("vfnmadd", "ps", NMADD, 4), calc(4, Step::Fma(fma::NMADD), 4);
    Nmaddpd: fma!("vfnmadd", "pd", NMADD, 2), calc(8, Step::Fma(fma::NMADD), 8);
    Nmaddss: fma!("vfnmadd", "ss", NMADD, 4 ONE), one(Step::Fma(fma::NMADD), 4);
    Nmaddsd: fma!("vfnmadd", "sd", NMADD, 2 ONE), one(Step::Fma(fma::NMADD), 8);
    Nmsubps: fma!("vfnmsub", "ps", NMSUB, 4), calc(4, Step::Fma(fma::NMSUB), 4);
    Nmsubpd: fma!("vfnmsub", "pd", NMSUB, 2), calc(8, Step::Fma(fma::NMSUB), 8);
    Nmsubss: fma!("vfnmsub", "ss", NMSUB, 4 ONE), one(Step::Fma(fma::NMSUB), 4);
    Nmsubsd: fma!("vfnmsub", "sd", NMSUB, 2 ONE), one(Step::Fma(fma::NMSUB), 8);
    Maddsubps: fma!("vfmaddsub", "ps", MADDSUB, 4), calc(4, Step::Fma(fma::MADDSUB), 4);
    Maddsubpd: fma!("vfmaddsub", "pd", MADDSUB, 2), calc(8, Step::Fma(fma::MADDSUB), 8);
    Msubaddps: fma!("vfmsubadd", "ps", MSUBADD, 4), calc(4, Step::Fma(fma::MSUBADD), 4);
    Msubaddpd: fma!("vfmsubadd", "pd", MSUBADD, 2), calc(8, Step::Fma(fma::MSUBADD), 8);
    Aesenc: has!("aes", two!("aesenc"), crypto::aesenc), L16;
    Aesenclast: has!("aes", two!("aesenclast"), crypto::aesenclast), L16;
    Aesdec: has!("aes", two!("aesdec"), crypto::aesdec), L16;
    Aesdeclast: has!("aes", two!("aesdeclast"), crypto::aesdeclast), L16;
    Aesimc: has!("aes", one!("aesimc"), crypto::aesimc), L16;
    Aeskeygen: crypto::aeskeygen, L16;
    Clmul: has!("pclmulqdq", clmul, crypto::clmul), L16;
    Sha1rnds4: crypto::sha1rnds4, L16;
    Sha1nexte: crypto::sha1nexte, L16;
    Sha1msg1: crypto::sha1msg1, L16;
    Sha1msg2: crypto::sha1msg2, L16;
    Sha256rnds2: crypto::sha256rnds2, L16;
    Sha256msg1: crypto::sha256msg1, L16;
    Sha256msg2: crypto::sha256msg2, L16;
    Gfmulb: each!(u8, |a, b, _c| crypto::gf_mul(a, b)), L1;
    Gfaffine: crypto::gf_affine::<false>, L8;
    Gfaffineinv: crypto::gf_affine::<true>, L8;
    Now: amd::now, VV;
    Extrq: amd::extrq, VV;
    Insertq: amd::insertq, VV;
    Pcmpistri: text::pcmpstr::<false, false>, Info { flags: true, ..GPR };
    Pcmpistrm: text::pcmpstr::<false, true>, FLAGS;
    Pcmpestri: text::pcmpstr::<true, false>, Info { flags: true, lens: true, ..GPR };
    Pcmpestrm: text::pcmpstr::<true, true>, Info { lens: true, ..FLAGS };
    Getq: getq, GPR;
    Putq: putq, FROM;
}
