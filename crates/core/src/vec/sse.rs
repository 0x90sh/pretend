//! The host instructions behind the vector unit on x86; `plain` has the same names for other
//! processors.

use super::fp::watched;
use super::*;

pub use std::arch::asm;
pub use std::arch::x86_64::*;
pub type X = __m128i;

macro_rules! host {
    ($ins:literal, $r:expr, $y:expr) => {{
        let mut r: $crate::vec::sse::X = $r;
        std::arch::asm!(concat!($ins, " {r}, {y}"), r = inout(xmm_reg) r, y = in(xmm_reg) $y, options(pure, nomem, nostack, preserves_flags));
        r
    }};
}

/// `ins r, y` or `ins r, y, imm`. Not `pure`, because it sets the sticky bits.
macro_rules! float {
    ($ins:expr, $r:expr, $y:expr) => {{
        let mut r: $crate::vec::sse::X = $r;
        std::arch::asm!(concat!($ins, " {r}, {y}"), r = inout(xmm_reg) r, y = in(xmm_reg) $y, options(nomem, nostack));
        r
    }};
    ($ins:expr, $r:expr, $y:expr, $imm:literal) => {{
        let mut r: $crate::vec::sse::X = $r;
        std::arch::asm!(concat!($ins, " {r}, {y}, ", $imm), r = inout(xmm_reg) r, y = in(xmm_reg) $y, options(nomem, nostack));
        r
    }};
}

macro_rules! order {
    ($ins:literal, $x:expr, $y:expr) => {{
        let flags: u64;
        std::arch::asm!(concat!($ins, " {x}, {y}"), "pushfq", "pop {f}", x = in(xmm_reg) $x, y = in(xmm_reg) $y, f = out(reg) flags);
        flags & 0x45
    }};
}

macro_rules! from_whole {
    ($ins:literal, 4, $x:expr, $n:expr) => {
        $crate::vec::sse::from_whole!(concat!($ins, " {r}, {n:e}"); $x, $n)
    };
    ($ins:literal, 8, $x:expr, $n:expr) => {
        $crate::vec::sse::from_whole!(concat!($ins, " {r}, {n:r}"); $x, $n)
    };
    ($text:expr; $x:expr, $n:expr) => {{
        let mut r: $crate::vec::sse::X = $x;
        std::arch::asm!($text, r = inout(xmm_reg) r, n = in(reg) $n, options(nomem, nostack));
        r
    }};
}

macro_rules! to_whole {
    ($ins:literal, 4, $x:expr) => {
        $crate::vec::sse::to_whole!(concat!($ins, " {n:e}, {x}"); $x) & 0xffff_ffff
    };
    ($ins:literal, 8, $x:expr) => {
        $crate::vec::sse::to_whole!(concat!($ins, " {n:r}, {x}"); $x)
    };
    ($text:expr; $x:expr) => {{
        let n: u64;
        std::arch::asm!($text, n = out(reg) n, x = in(xmm_reg) $x, options(nomem, nostack));
        n
    }};
}

macro_rules! has {
    ($feature:tt, $host:expr, $own:expr) => {
        if is_x86_feature_detected!($feature) {
            $host as H
        } else {
            $own as H
        }
    };
}

macro_rules! fma {
    ($ins:literal, $t:literal, $kind:ident, $n:literal) => {
        fma!($ins, $t, $kind, $n, false)
    };
    ($ins:literal, $t:literal, $kind:ident, $n:literal ONE) => {
        fma!($ins, $t, $kind, $n, true)
    };
    ($ins:literal, $t:literal, $kind:ident, $n:literal, $one:literal) => {
        has!("fma", fma!($ins, $t), fma::own::<{ fma::$kind }, $n, $one>)
    };
    ($ins:literal, $t:literal) => {{
        unsafe fn f(c: &mut Cpu, o: &Op) -> bool {
            fp::watched!(c, o, f);
            let (mut x, y, z) = (pair(c, o.a), pair(c, o.b), pair(c, o.c));
            macro_rules! run {
                ($form:literal) => {
                    for i in 0..o.sz as usize / 16 {
                        std::arch::asm!(concat!($ins, $form, $t, " {x}, {y}, {z}"), x = inout(xmm_reg) x[i], y = in(xmm_reg) y[i],
                            z = in(xmm_reg) z[i], options(nomem, nostack))
                    }
                };
            }
            match o.imm {
                0 => run!("132"),
                1 => run!("213"),
                _ => run!("231"),
            }
            put(c, o, transmute::<[X; 2], V>(x));
            false
        }
        f
    }};
}

pub(crate) use {float, fma, from_whole, has, host, order, to_whole};

pub fn load(v: u32) {
    unsafe { asm!("ldmxcsr [{}]", in(reg) &v, options(nostack, readonly)) }
}

pub fn read() -> u32 {
    let mut v = 0u32;
    unsafe { asm!("stmxcsr [{}]", in(reg) &mut v, options(nostack)) }
    v
}

pub fn good_enough() -> bool {
    is_x86_feature_detected!("sse4.2")
}

pub fn has_fma() -> bool {
    is_x86_feature_detected!("fma")
}

#[target_feature(enable = "fma")]
pub unsafe fn fma64(a: f64, b: f64, c: f64) -> f64 {
    a.mul_add(b, c)
}

#[target_feature(enable = "fma")]
pub unsafe fn fma32(a: f32, b: f32, c: f32) -> f32 {
    a.mul_add(b, c)
}

#[target_feature(enable = "sse4.1,ssse3")]
pub unsafe fn pick(a: u128, b: u128, n: u128) -> u128 {
    let (a, b, n): (X, X, X) = transmute((a, b, n));
    let low = _mm_and_si128(n, _mm_set1_epi8(15));
    let from_a = _mm_slli_epi16::<3>(n);
    transmute(_mm_blendv_epi8(_mm_shuffle_epi8(b, low), _mm_shuffle_epi8(a, low), from_a))
}

#[inline(always)]
pub unsafe fn top_bits<const N: usize>(x: X) -> u64 {
    match N {
        1 => _mm_movemask_epi8(x) as u32 as u64,
        4 => _mm_movemask_ps(_mm_castsi128_ps(x)) as u64,
        _ => _mm_movemask_pd(_mm_castsi128_pd(x)) as u64,
    }
}

pub unsafe fn clmul(c: &mut Cpu, o: &Op) -> bool {
    halves(c, o, |x, y| unsafe {
        let x = if o.imm & 1 != 0 { _mm_unpackhi_epi64(x, x) } else { x };
        let y = if o.imm & 16 != 0 { _mm_unpackhi_epi64(y, y) } else { y };
        float!("pclmulqdq", x, y, 0)
    })
}

macro_rules! ps2ph {
    ($($n:literal)*) => {
        pub unsafe fn ps2ph(c: &mut Cpu, o: &Op) -> bool {
            watched!(c, o, ps2ph);
            let x = pair(c, o.a);
            macro_rules! run {
                ($i:literal) => {{
                    let mut r = float!("vcvtps2ph", x[0], x[0], $i);
                    if o.sz == 32 {
                        r = _mm_unpacklo_epi64(r, float!("vcvtps2ph", x[1], x[1], $i))
                    }
                    r
                }};
            }
            let r = match o.imm & 7 {
                $($n => run!($n),)*
                _ => unreachable!(),
            };
            put(c, o, transmute::<[X; 2], V>([r, _mm_setzero_si128()]));
            false
        }
    };
}
ps2ph!(0 1 2 3 4 5 6 7);
