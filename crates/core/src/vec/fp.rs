//! Floating point through explicit host instructions. With Rust operators the compiler could swap
//! operands and thereby return the wrong NaN.

use super::status::unmasked;
use super::*;
use crate::fpu::MASKS;
use softfpu::x86::{reciprocal, reciprocal_sqrt, Single};

/// Must begin every handler that can raise an exception. The host masks all of them, so only guests
/// that unmask one take the slow path.
macro_rules! watched {
    ($c:ident, $o:ident, $f:expr) => {
        if $c.regs.mxcsr & crate::fpu::MASKS != crate::fpu::MASKS {
            return status::unmasked($c, $o, $f);
        }
    };
}

macro_rules! two {
    ($ins:literal) => {{
        unsafe fn f(c: &mut Cpu, o: &Op) -> bool {
            fp::watched!(c, o, f);
            halves(c, o, |x, y| unsafe { float!($ins, x, y) })
        }
        f
    }};
}

macro_rules! wider {
    ($ins:literal) => {{
        unsafe fn f(c: &mut Cpu, o: &Op) -> bool {
            fp::watched!(c, o, f);
            let x = pair(c, o.a)[0];
            let mut r = [float!($ins, x, x); 2];
            if o.sz == 32 {
                r[1] = float!($ins, x, _mm_srli_si128::<8>(x))
            }
            put(c, o, transmute::<[X; 2], V>(r));
            false
        }
        f
    }};
}

macro_rules! narrower {
    ($ins:literal) => {{
        unsafe fn f(c: &mut Cpu, o: &Op) -> bool {
            fp::watched!(c, o, f);
            let x = pair(c, o.a);
            let mut r = float!($ins, x[0], x[0]);
            if o.sz == 32 {
                r = _mm_unpacklo_epi64(r, float!($ins, x[1], x[1]))
            }
            put(c, o, transmute::<[X; 2], V>([r, _mm_setzero_si128()]));
            false
        }
        f
    }};
}

macro_rules! round {
    ($ins:literal) => {
        fp::round!($ins; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15)
    };
    ($ins:literal; $($n:literal)*) => {{
        unsafe fn f(c: &mut Cpu, o: &Op) -> bool {
            fp::watched!(c, o, f);
            match o.imm & 15 {
                $($n => halves(c, o, |x, y| unsafe { float!($ins, x, y, $n) }),)*
                _ => unreachable!(),
            }
        }
        f
    }};
}

macro_rules! cmp {
    ($t:literal) => {
        fp::cmp!($t; 0 1 2 3 4 5 6 7)
    };
    ($t:literal; $($n:literal)*) => {{
        unsafe fn f(c: &mut Cpu, o: &Op) -> bool {
            fp::watched!(c, o, f);
            match o.imm & 31 {
                $($n => halves(c, o, |x, y| unsafe { float!(concat!("cmp", $t), x, y, $n) }),)*
                n => {
                    let calculated = fp::lanes($t);
                    halves(c, o, |x, y| unsafe {
                        fp::compare(
                            n,
                            calculated,
                            x,
                            y,
                            |x, y| float!(concat!("cmp", $t), x, y, 0),
                            |x, y| float!(concat!("cmp", $t), x, y, 1),
                            |x, y| float!(concat!("cmp", $t), x, y, 3),
                        )
                    })
                }
            }
        }
        f
    }};
}

macro_rules! comis {
    ($ins:literal) => {{
        unsafe fn f(c: &mut Cpu, o: &Op) -> bool {
            fp::watched!(c, o, f);
            c.regs.set_arith(order!($ins, pair(c, o.a)[0], pair(c, o.b)[0]));
            false
        }
        f
    }};
}

macro_rules! from_int {
    ($ins:literal, $sz:tt) => {{
        unsafe fn f(c: &mut Cpu, o: &Op) -> bool {
            fp::watched!(c, o, f);
            let n = c.regs.r[o.b as usize];
            halves(c, o, |x, _| unsafe { from_whole!($ins, $sz, x, n) })
        }
        f
    }};
}

macro_rules! to_int {
    ($ins:literal, $sz:tt) => {{
        unsafe fn f(c: &mut Cpu, o: &Op) -> bool {
            fp::watched!(c, o, f);
            c.regs.r[o.d as usize] = to_whole!($ins, $sz, pair(c, o.a)[0]);
            false
        }
        f
    }};
}

pub(super) use {cmp, comis, from_int, narrower, round, to_int, two, watched, wider};

pub fn lanes(t: &str) -> X {
    unsafe {
        match t {
            "ss" => _mm_setr_epi32(-1, 0, 0, 0),
            "sd" => _mm_setr_epi32(-1, -1, 0, 0),
            _ => _mm_set1_epi32(-1),
        }
    }
}

#[inline(always)]
pub unsafe fn compare(
    n: i64,
    calculated: X,
    x: X,
    y: X,
    eq: impl Fn(X, X) -> X,
    lt: impl Fn(X, X) -> X,
    unordered: impl Fn(X, X) -> X,
) -> X {
    // per predicate: 1 less, 2 equal, 4 greater, 8 unordered; 16 to 31 repeat 0 to 15 with the
    // opposite signaling of quiet NaNs
    const TRUTH: [u8; 16] = [2, 1, 3, 8, 13, 14, 12, 7, 10, 9, 11, 0, 5, 6, 4, 15];
    let truth = TRUTH[n as usize & 15];
    if matches!(n & 3, 1 | 2) != (n >= 16) {
        lt(x, y);
    }
    let un = unordered(x, y);
    let (a, b) = (_mm_andnot_si128(un, x), _mm_andnot_si128(un, y));
    let (l, e) = (lt(a, b), _mm_andnot_si128(un, eq(a, b)));
    let g = _mm_andnot_si128(_mm_or_si128(_mm_or_si128(l, e), un), _mm_set1_epi32(-1));
    let mut r = _mm_setzero_si128();
    for (bit, v) in [(1, l), (2, e), (4, g), (8, un)] {
        if truth & bit != 0 {
            r = _mm_or_si128(r, v)
        }
    }
    _mm_or_si128(_mm_and_si128(calculated, r), _mm_andnot_si128(calculated, x))
}

unsafe fn chosen(n: i64, wide: bool) -> X {
    let m = if wide { _mm_setr_epi32(1, 1, 2, 2) } else { _mm_setr_epi32(1, 2, 4, 8) };
    _mm_cmpeq_epi32(_mm_and_si128(_mm_set1_epi32(n as i32), m), m)
}

pub unsafe fn dpps(c: &mut Cpu, o: &Op) -> bool {
    if c.regs.mxcsr & MASKS != MASKS {
        return dp_steps(c, o, false);
    }
    let (from, to) = (chosen(o.imm >> 4, false), chosen(o.imm, false));
    halves(c, o, |x, y| unsafe {
        let p = float!("mulps", _mm_and_si128(x, from), _mm_and_si128(y, from));
        let s = float!("addps", _mm_shuffle_epi32::<0b10_11_00_01>(p), p);
        _mm_and_si128(to, float!("addps", s, _mm_shuffle_epi32::<0b01_00_11_10>(s)))
    })
}

pub unsafe fn dppd(c: &mut Cpu, o: &Op) -> bool {
    if c.regs.mxcsr & MASKS != MASKS {
        return dp_steps(c, o, true);
    }
    let (from, to) = (chosen(o.imm >> 4, true), chosen(o.imm, true));
    halves(c, o, |x, y| unsafe {
        let p = float!("mulpd", _mm_and_si128(x, from), _mm_and_si128(y, from));
        _mm_and_si128(to, float!("addpd", p, _mm_shuffle_epi32::<0b01_00_11_10>(p)))
    })
}

#[cold]
unsafe fn dp_steps(c: &mut Cpu, o: &Op, wide: bool) -> bool {
    let (from, to) = (chosen(o.imm >> 4, wide), chosen(o.imm, wide));
    let both = |x: V, f: fn(X) -> X| {
        let x: [X; 2] = transmute(x);
        transmute::<[X; 2], V>([f(x[0]), f(x[1])])
    };
    let only = |x: V, m: X| {
        let x: [X; 2] = transmute(x);
        transmute::<[X; 2], V>([_mm_and_si128(x[0], m), _mm_and_si128(x[1], m)])
    };
    let old = (c.regs.v[0], c.regs.v[1]);
    let step = |c: &mut Cpu, v: VOp, x: V, y: V| {
        (c.regs.v[0], c.regs.v[1]) = (x, y);
        let mut s = Op::new(crate::ir::K::V, o.sz, 0, 0, 1);
        (s.v, s.fl) = (v as u16, 1);
        let stop = unmasked(c, &s, handler(v));
        let r = c.regs.v[0];
        (c.regs.v[0], c.regs.v[1]) = old;
        if stop {
            None
        } else {
            Some(r)
        }
    };
    let (mul, add) = if wide { (VOp::Mulpd, VOp::Addpd) } else { (VOp::Mulps, VOp::Addps) };
    let (x, y) = (only(get(c, o.a), from), only(get(c, o.b), from));
    let Some(mut r) = step(c, mul, x, y) else { return true };
    if !wide {
        let near = both(r, |x| unsafe { _mm_shuffle_epi32::<0b10_11_00_01>(x) });
        let Some(s) = step(c, add, near, r) else { return true };
        r = s
    }
    let far = both(r, |x| unsafe { _mm_shuffle_epi32::<0b01_00_11_10>(x) });
    let Some(r) = step(c, add, r, far) else { return true };
    put(c, o, only(r, to));
    false
}

/// RCPPS, RSQRTPS and their scalar forms with Intel's values, which differ between vendors.
pub unsafe fn approx<const N: usize, const ROOT: bool>(c: &mut Cpu, o: &Op) -> bool {
    let (mut r, y): ([u32; 8], [u32; 8]) = (transmute(get(c, o.a)), transmute(get(c, o.b)));
    let n = if N == 1 { 1 } else { o.sz as usize / 4 };
    for i in 0..n {
        r[i] = if ROOT { reciprocal_sqrt(Single(y[i])).0 } else { reciprocal(Single(y[i])).0 }
    }
    put(c, o, transmute::<[u32; 8], V>(r));
    false
}

#[cfg(all(test, target_arch = "x86_64", not(feature = "plain")))]
mod tests {
    use super::*;

    /// Checks all 2^32 inputs on an Intel processor: `cargo test --release -p pretend-core --
    /// --ignored`
    #[test]
    #[ignore]
    fn approximations_are_those_of_intel() {
        for n in (0..1u64 << 32).step_by(4) {
            let x: [u32; 4] = std::array::from_fn(|i| n as u32 + i as u32);
            let (a, b): ([u32; 4], [u32; 4]) = unsafe {
                let x: X = transmute(x);
                (transmute(float!("rcpps", x, x)), transmute(float!("rsqrtps", x, x)))
            };
            for i in 0..4 {
                assert_eq!((a[i], b[i]), (reciprocal(Single(x[i])).0, reciprocal_sqrt(Single(x[i])).0), "{:x}", x[i])
            }
        }
    }
}
