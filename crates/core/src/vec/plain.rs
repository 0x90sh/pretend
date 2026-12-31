//! Portable counterpart of `sse`, with functions named after its instructions. The feature `plain`
//! selects it on x86 as well.

#![allow(unnecessary_transmutes)]

use crate::soft::{ex, Env, Fmt, Pick, Round, D, S};
use std::cell::Cell;
use std::cmp::Ordering;
use std::mem::transmute;

pub type X = u128;

macro_rules! host {
    ($ins:expr, $r:expr, $y:expr) => {{
        const F: fn(X, X) -> X = $crate::vec::plain::integer($ins);
        F($r, $y)
    }};
}

macro_rules! float {
    ($ins:expr, $r:expr, $y:expr) => {
        $crate::vec::plain::float!($ins, $r, $y, 0)
    };
    ($ins:expr, $r:expr, $y:expr, $imm:literal) => {{
        const F: fn(X, X, u32) -> X = $crate::vec::plain::number($ins);
        F($r, $y, $imm)
    }};
}

macro_rules! order {
    ($ins:literal, $x:expr, $y:expr) => {{
        const K: ($crate::soft::Fmt, bool) = $crate::vec::plain::scalar($ins);
        $crate::vec::plain::ordered(K, $x, $y)
    }};
}

macro_rules! from_whole {
    ($ins:literal, $sz:literal, $x:expr, $n:expr) => {{
        const K: ($crate::soft::Fmt, bool) = $crate::vec::plain::scalar($ins);
        $crate::vec::plain::enter(K.0, $sz, $x, $n)
    }};
}

macro_rules! to_whole {
    ($ins:literal, $sz:literal, $x:expr) => {{
        const K: ($crate::soft::Fmt, bool) = $crate::vec::plain::scalar($ins);
        $crate::vec::plain::leave(K, $sz, $x)
    }};
}

macro_rules! has {
    ($feature:tt, $host:expr, $own:expr) => {
        $own as H
    };
}

macro_rules! fma {
    ($ins:literal, $t:literal, $kind:ident, $n:literal) => {
        fma::own::<{ fma::$kind }, $n, false> as H
    };
    ($ins:literal, $t:literal, $kind:ident, $n:literal ONE) => {
        fma::own::<{ fma::$kind }, $n, true> as H
    };
}

pub(crate) use {float, fma, from_whole, has, host, order, to_whole};

thread_local! {
    static CONTROL: Cell<u32> = const { Cell::new(0x1f80) };
}

pub fn load(v: u32) {
    CONTROL.set(v)
}

pub fn read() -> u32 {
    CONTROL.get()
}

pub fn good_enough() -> bool {
    true
}

pub fn has_fma() -> bool {
    cfg!(target_arch = "aarch64")
}

pub unsafe fn fma64(a: f64, b: f64, c: f64) -> f64 {
    a.mul_add(b, c)
}

pub unsafe fn fma32(a: f32, b: f32, c: f32) -> f32 {
    a.mul_add(b, c)
}

/// Each byte of n selects a source byte: bits 0 to 3 the position, bit 4 set for a, clear for b.
pub unsafe fn pick(a: u128, b: u128, n: u128) -> u128 {
    let (a, b) = (a.to_le_bytes(), b.to_le_bytes());
    u128::from_le_bytes(n.to_le_bytes().map(|n| if n & 16 != 0 { a } else { b }[n as usize & 15]))
}

pub fn _mm_setzero_si128() -> X {
    0
}

pub fn _mm_and_si128(a: X, b: X) -> X {
    a & b
}

pub fn _mm_or_si128(a: X, b: X) -> X {
    a | b
}

pub fn _mm_andnot_si128(a: X, b: X) -> X {
    !a & b
}

pub fn _mm_set1_epi8(v: i8) -> X {
    v as u8 as u128 * (u128::MAX / 0xff)
}

pub fn _mm_set1_epi16(v: i16) -> X {
    v as u16 as u128 * (u128::MAX / 0xffff)
}

pub fn _mm_set1_epi32(v: i32) -> X {
    v as u32 as u128 * (u128::MAX / 0xffff_ffff)
}

pub fn _mm_setr_epi32(a: i32, b: i32, c: i32, d: i32) -> X {
    unsafe { transmute([a, b, c, d]) }
}

#[allow(clippy::too_many_arguments)]
pub fn _mm_setr_epi16(a: i16, b: i16, c: i16, d: i16, e: i16, f: i16, g: i16, h: i16) -> X {
    unsafe { transmute([a, b, c, d, e, f, g, h]) }
}

pub fn _mm_cvtsi32_si128(v: i32) -> X {
    v as u32 as u128
}

pub fn _mm_cvtsi128_si32(v: X) -> i32 {
    v as i32
}

pub fn _mm_cmpeq_epi16(a: X, b: X) -> X {
    integer("pcmpeqw")(a, b)
}

pub fn _mm_cmpeq_epi32(a: X, b: X) -> X {
    integer("pcmpeqd")(a, b)
}

pub fn _mm_cmpgt_epi8(a: X, b: X) -> X {
    integer("pcmpgtb")(a, b)
}

pub fn _mm_srai_epi32<const N: i32>(a: X) -> X {
    integer("psrad")(a, N as u128)
}

pub fn _mm_srli_si128<const N: i32>(a: X) -> X {
    a >> (8 * N)
}

pub fn _mm_shuffle_epi32<const N: i32>(a: X) -> X {
    (0..4).fold(0, |r, i| r | (a >> (32 * (N >> (2 * i) & 3)) & 0xffff_ffff) << (32 * i))
}

pub fn _mm_unpacklo_epi64(a: X, b: X) -> X {
    a as u64 as u128 | b << 64
}

pub unsafe fn _mm_loadu_si128(p: *const X) -> X {
    p.read_unaligned()
}

pub fn top_bits<const N: usize>(x: X) -> u64 {
    (0..16 / N).fold(0, |r, i| r | ((x >> (8 * N * (i + 1) - 1)) as u64 & 1) << i)
}

macro_rules! each {
    ($t:ty, |$a:ident, $b:ident| $e:expr) => {
        |x: X, y: X| {
            const N: usize = 16 / size_of::<$t>();
            let (mut r, y): ([$t; N], [$t; N]) = unsafe { (transmute(x), transmute(y)) };
            for i in 0..N {
                let ($a, $b) = (r[i], y[i]);
                r[i] = $e;
            }
            unsafe { transmute::<[$t; N], X>(r) }
        }
    };
}

macro_rules! neighbours {
    ($t:ty => $to:ty, |$a:ident, $b:ident| $e:expr) => {
        |x: X, y: X| {
            const N: usize = 32 / size_of::<$t>();
            let v: [$t; N] = unsafe { transmute([x, y]) };
            let r: [$to; N / 2] = std::array::from_fn(|i| {
                let ($a, $b) = (v[2 * i], v[2 * i + 1]);
                $e
            });
            unsafe { transmute::<[$to; N / 2], X>(r) }
        }
    };
}

macro_rules! pairs {
    ($t:ty, $u:ty => $to:ty, |$a:ident, $b:ident| $e:expr) => {
        |x: X, y: X| {
            const N: usize = 16 / size_of::<$t>();
            let (x, y): ([$t; N], [$u; N]) = unsafe { (transmute(x), transmute(y)) };
            let r: [$to; N / 2] = std::array::from_fn(|i| {
                let ($a, $b) = ([x[2 * i], x[2 * i + 1]], [y[2 * i], y[2 * i + 1]]);
                $e
            });
            unsafe { transmute::<[$to; N / 2], X>(r) }
        }
    };
}

macro_rules! shift {
    ($t:ty, $f:expr) => {
        |x: X, y: X| {
            const N: usize = 16 / size_of::<$t>();
            let x: [$t; N] = unsafe { transmute(x) };
            let n = (y as u64).min(64) as u32;
            unsafe { transmute::<[$t; N], X>(x.map(|v| $f(v, n))) }
        }
    };
}

macro_rules! pack {
    ($t:ty => $to:ty) => {
        |x: X, y: X| {
            const N: usize = 32 / size_of::<$t>();
            let v: [$t; N] = unsafe { transmute([x, y]) };
            unsafe { transmute::<[$to; N], X>(v.map(|v| v.clamp(<$to>::MIN as $t, <$to>::MAX as $t) as $to)) }
        }
    };
}

macro_rules! weave {
    ($t:ty, $from:expr) => {
        |x: X, y: X| {
            const N: usize = 16 / size_of::<$t>();
            let (x, y): ([$t; N], [$t; N]) = unsafe { (transmute(x), transmute(y)) };
            let from = if $from { N / 2 } else { 0 };
            let r: [$t; N] = std::array::from_fn(|i| if i % 2 == 0 { x[from + i / 2] } else { y[from + i / 2] });
            unsafe { transmute::<[$t; N], X>(r) }
        }
    };
}

macro_rules! widen {
    ($t:ty => $to:ty) => {
        |_: X, y: X| {
            const N: usize = 16 / size_of::<$t>();
            let y: [$t; N] = unsafe { transmute(y) };
            let r: [$to; 16 / size_of::<$to>()] = std::array::from_fn(|i| y[i] as $to);
            unsafe { transmute::<[$to; 16 / size_of::<$to>()], X>(r) }
        }
    };
}

fn smallest(_: X, y: X) -> X {
    let y: [u16; 8] = unsafe { transmute(y) };
    let i = (0..8).min_by_key(|i| y[*i]).unwrap();
    y[i] as u128 | (i as u128) << 16
}

fn bytes_by_number(x: X, y: X) -> X {
    let x = x.to_le_bytes();
    u128::from_le_bytes(y.to_le_bytes().map(|n| if n & 0x80 != 0 { 0 } else { x[n as usize & 15] }))
}

fn sum_of_distances(x: X, y: X) -> X {
    let (x, y) = (x.to_le_bytes(), y.to_le_bytes());
    let sum = |from: usize| (from..from + 8).map(|i| x[i].abs_diff(y[i]) as u128).sum::<u128>();
    sum(0) | sum(8) << 64
}

pub const fn integer(name: &str) -> fn(X, X) -> X {
    match name.as_bytes() {
        b"pand" => |x, y| x & y,
        b"pandn" => |x, y| !x & y,
        b"por" => |x, y| x | y,
        b"pxor" => |x, y| x ^ y,
        b"paddb" => each!(u8, |a, b| a.wrapping_add(b)),
        b"paddw" => each!(u16, |a, b| a.wrapping_add(b)),
        b"paddd" => each!(u32, |a, b| a.wrapping_add(b)),
        b"paddq" => each!(u64, |a, b| a.wrapping_add(b)),
        b"psubb" => each!(u8, |a, b| a.wrapping_sub(b)),
        b"psubw" => each!(u16, |a, b| a.wrapping_sub(b)),
        b"psubd" => each!(u32, |a, b| a.wrapping_sub(b)),
        b"psubq" => each!(u64, |a, b| a.wrapping_sub(b)),
        b"paddsb" => each!(i8, |a, b| a.saturating_add(b)),
        b"paddsw" => each!(i16, |a, b| a.saturating_add(b)),
        b"paddusb" => each!(u8, |a, b| a.saturating_add(b)),
        b"paddusw" => each!(u16, |a, b| a.saturating_add(b)),
        b"psubsb" => each!(i8, |a, b| a.saturating_sub(b)),
        b"psubsw" => each!(i16, |a, b| a.saturating_sub(b)),
        b"psubusb" => each!(u8, |a, b| a.saturating_sub(b)),
        b"psubusw" => each!(u16, |a, b| a.saturating_sub(b)),
        b"pmullw" => each!(u16, |a, b| a.wrapping_mul(b)),
        b"pmulhw" => each!(i16, |a, b| (a as i32 * b as i32 >> 16) as i16),
        b"pmulhuw" => each!(u16, |a, b| (a as u32 * b as u32 >> 16) as u16),
        b"pmulhrsw" => each!(i16, |a, b| ((a as i32 * b as i32 >> 14) + 1 >> 1) as i16),
        b"pmulld" => each!(u32, |a, b| a.wrapping_mul(b)),
        b"pmuludq" => each!(u64, |a, b| (a as u32 as u64) * (b as u32 as u64)),
        b"pmuldq" => each!(i64, |a, b| (a as i32 as i64) * (b as i32 as i64)),
        b"pmaddwd" => {
            pairs!(i16, i16 => i32, |a, b| (a[0] as i32 * b[0] as i32).wrapping_add(a[1] as i32 * b[1] as i32))
        }
        b"pmaddubsw" => {
            pairs!(u8, i8 => i16, |a, b| (a[0] as i16 * b[0] as i16).saturating_add(a[1] as i16 * b[1] as i16))
        }
        b"pavgb" => each!(u8, |a, b| (a as u16 + b as u16 + 1 >> 1) as u8),
        b"pavgw" => each!(u16, |a, b| (a as u32 + b as u32 + 1 >> 1) as u16),
        b"psadbw" => sum_of_distances,
        b"pminub" => each!(u8, |a, b| if b < a { b } else { a }),
        b"pminuw" => each!(u16, |a, b| if b < a { b } else { a }),
        b"pminud" => each!(u32, |a, b| if b < a { b } else { a }),
        b"pminsb" => each!(i8, |a, b| if b < a { b } else { a }),
        b"pminsw" => each!(i16, |a, b| if b < a { b } else { a }),
        b"pminsd" => each!(i32, |a, b| if b < a { b } else { a }),
        b"pmaxub" => each!(u8, |a, b| if b > a { b } else { a }),
        b"pmaxuw" => each!(u16, |a, b| if b > a { b } else { a }),
        b"pmaxud" => each!(u32, |a, b| if b > a { b } else { a }),
        b"pmaxsb" => each!(i8, |a, b| if b > a { b } else { a }),
        b"pmaxsw" => each!(i16, |a, b| if b > a { b } else { a }),
        b"pmaxsd" => each!(i32, |a, b| if b > a { b } else { a }),
        b"phminposuw" => smallest,
        b"pabsb" => each!(i8, |_a, b| b.wrapping_abs()),
        b"pabsw" => each!(i16, |_a, b| b.wrapping_abs()),
        b"pabsd" => each!(i32, |_a, b| b.wrapping_abs()),
        b"psignb" => each!(i8, |a, b| if b < 0 {
            a.wrapping_neg()
        } else if b == 0 {
            0
        } else {
            a
        }),
        b"psignw" => each!(i16, |a, b| if b < 0 {
            a.wrapping_neg()
        } else if b == 0 {
            0
        } else {
            a
        }),
        b"psignd" => each!(i32, |a, b| if b < 0 {
            a.wrapping_neg()
        } else if b == 0 {
            0
        } else {
            a
        }),
        b"pcmpeqb" => each!(i8, |a, b| -((a == b) as i8)),
        b"pcmpeqw" => each!(i16, |a, b| -((a == b) as i16)),
        b"pcmpeqd" => each!(i32, |a, b| -((a == b) as i32)),
        b"pcmpeqq" => each!(i64, |a, b| -((a == b) as i64)),
        b"pcmpgtb" => each!(i8, |a, b| -((a > b) as i8)),
        b"pcmpgtw" => each!(i16, |a, b| -((a > b) as i16)),
        b"pcmpgtd" => each!(i32, |a, b| -((a > b) as i32)),
        b"pcmpgtq" => each!(i64, |a, b| -((a > b) as i64)),
        b"phaddw" => neighbours!(i16 => i16, |a, b| a.wrapping_add(b)),
        b"phaddd" => neighbours!(i32 => i32, |a, b| a.wrapping_add(b)),
        b"phaddsw" => neighbours!(i16 => i16, |a, b| a.saturating_add(b)),
        b"phsubw" => neighbours!(i16 => i16, |a, b| a.wrapping_sub(b)),
        b"phsubd" => neighbours!(i32 => i32, |a, b| a.wrapping_sub(b)),
        b"phsubsw" => neighbours!(i16 => i16, |a, b| a.saturating_sub(b)),
        b"psllw" => shift!(u16, |v: u16, n| v.checked_shl(n).unwrap_or(0)),
        b"pslld" => shift!(u32, |v: u32, n| v.checked_shl(n).unwrap_or(0)),
        b"psllq" => shift!(u64, |v: u64, n| v.checked_shl(n).unwrap_or(0)),
        b"psrlw" => shift!(u16, |v: u16, n| v.checked_shr(n).unwrap_or(0)),
        b"psrld" => shift!(u32, |v: u32, n| v.checked_shr(n).unwrap_or(0)),
        b"psrlq" => shift!(u64, |v: u64, n| v.checked_shr(n).unwrap_or(0)),
        b"psraw" => shift!(i16, |v: i16, n: u32| v >> n.min(15)),
        b"psrad" => shift!(i32, |v: i32, n: u32| v >> n.min(31)),
        b"packsswb" => pack!(i16 => i8),
        b"packssdw" => pack!(i32 => i16),
        b"packuswb" => pack!(i16 => u8),
        b"packusdw" => pack!(i32 => u16),
        b"punpcklbw" => weave!(u8, false),
        b"punpcklwd" => weave!(u16, false),
        b"punpckldq" => weave!(u32, false),
        b"punpcklqdq" => weave!(u64, false),
        b"punpckhbw" => weave!(u8, true),
        b"punpckhwd" => weave!(u16, true),
        b"punpckhdq" => weave!(u32, true),
        b"punpckhqdq" => weave!(u64, true),
        b"pmovsxbw" => widen!(i8 => i16),
        b"pmovsxbd" => widen!(i8 => i32),
        b"pmovsxbq" => widen!(i8 => i64),
        b"pmovsxwd" => widen!(i16 => i32),
        b"pmovsxwq" => widen!(i16 => i64),
        b"pmovsxdq" => widen!(i32 => i64),
        b"pmovzxbw" => widen!(u8 => u16),
        b"pmovzxbd" => widen!(u8 => u32),
        b"pmovzxbq" => widen!(u8 => u64),
        b"pmovzxwd" => widen!(u16 => u32),
        b"pmovzxwq" => widen!(u16 => u64),
        b"pmovzxdq" => widen!(u32 => u64),
        b"pshufb" => bytes_by_number,
        _ => panic!("no such instruction here"),
    }
}

const DAZ: u32 = 0x40;
const FTZ: u32 = 0x8000;
const DENORMAL: u32 = 2;

struct Unit {
    env: Env,
    sticky: u32,
}

impl Unit {
    fn new(mx: u32) -> Unit {
        let env = Env {
            round: way(mx >> 13),
            pick: Pick::First,
            own_neg: true,
            flush_in: mx & DAZ != 0,
            flush_out: mx & FTZ != 0,
            loose: mx & 32 != 0,
            ..Env::default()
        };
        Unit { env, sticky: 0 }
    }

    fn on<R>(&mut self, f: Fmt, all: &[u128], g: impl FnOnce(&mut Env) -> R) -> R {
        self.env.ex = 0;
        let r = g(&mut self.env);
        let x = self.env.ex;
        self.sticky |= x & ex::INVALID | (x & (ex::DIVZERO | ex::OVERFLOW | ex::UNDERFLOW | ex::INEXACT)) << 1;
        if x & ex::OUT_FLUSHED != 0 {
            self.sticky |= 0x30
        }
        let worse = x & (ex::INVALID | ex::DIVZERO) != 0 || all.iter().any(|v| f.is_nan(*v));
        if !self.env.flush_in && !worse && all.iter().any(|v| small(f, *v)) {
            self.sticky |= DENORMAL
        }
        r
    }

    fn two(&mut self, k: Two, f: Fmt, a: u128, b: u128) -> u128 {
        self.on(f, &[if matches!(k, Two::Sqrt) { b } else { a }, b], |e| match k {
            Two::Add => e.add(f, a, b),
            Two::Sub => e.sub(f, a, b),
            Two::Mul => e.mul(f, a, b),
            Two::Div => e.div(f, a, b),
            Two::Sqrt => e.sqrt(f, b),
            Two::Min | Two::Max => {
                // MIN and MAX return the second operand unless the first is strictly smaller or
                // larger
                let want = if matches!(k, Two::Min) { Ordering::Less } else { Ordering::Greater };
                let r = if e.compare(f, a, b, true) == Some(want) { a } else { b };
                if e.flush_in && small(f, r) {
                    r & f.sign()
                } else {
                    r
                }
            }
        })
    }

    fn holds(&mut self, n: u32, f: Fmt, a: u128, b: u128) -> bool {
        let o = self.on(f, &[a, b], |e| e.compare(f, a, b, matches!(n & 3, 1 | 2)));
        let r = match n & 3 {
            0 => o == Some(Ordering::Equal),
            1 => o == Some(Ordering::Less),
            2 => matches!(o, Some(Ordering::Less | Ordering::Equal)),
            _ => o.is_none(),
        };
        r != (n & 4 != 0)
    }

    fn whole(&mut self, f: Fmt, v: u128, bits: u32, cut: bool) -> u64 {
        let round = self.env.round;
        if cut {
            self.env.round = Round::Zero
        }
        self.env.ex = 0;
        let r = self.env.to_int(f, v, bits, true, 0);
        self.env.round = round;
        match r {
            Ok(n) => {
                self.sticky |= (self.env.ex & ex::INEXACT) << 1;
                n as u64 & (u64::MAX >> (64 - bits))
            }
            Err(_) => {
                self.sticky |= 1;
                1 << (bits - 1)
            }
        }
    }

    fn number(&mut self, f: Fmt, n: i64) -> u128 {
        self.on(f, &[], |e| e.from_int(f, n as i128, 0))
    }

    fn convert(&mut self, from: Fmt, to: Fmt, v: u128) -> u128 {
        self.on(from, &[v], |e| e.convert(from, to, v))
    }
}

#[derive(Clone, Copy)]
enum Two {
    Add,
    Sub,
    Mul,
    Div,
    Sqrt,
    Min,
    Max,
}

fn way(n: u32) -> Round {
    [Round::Even, Round::Down, Round::Up, Round::Zero][n as usize & 3]
}

fn small(f: Fmt, v: u128) -> bool {
    v & f.inf() == 0 && !f.is_zero(v)
}

fn with<R>(g: impl FnOnce(&mut Unit) -> R) -> R {
    let mx = read();
    let mut u = Unit::new(mx);
    let r = g(&mut u);
    load(mx | u.sticky);
    r
}

fn at(f: Fmt, x: X, i: u32) -> u128 {
    x >> (i * f.bits()) & (u128::MAX >> (128 - f.bits()))
}

fn lanes(f: Fmt, n: u32, x: X, mut g: impl FnMut(u32) -> u128) -> X {
    let all = u128::MAX >> (128 - f.bits());
    (0..n).fold(x, |r, i| r & !(all << (i * f.bits())) | g(i) << (i * f.bits()))
}

macro_rules! two {
    ($k:ident, $f:expr, $n:literal) => {
        |x, y, _| with(|u| lanes($f, $n, x, |i| u.two(Two::$k, $f, at($f, x, i), at($f, y, i))))
    };
}

macro_rules! turns {
    ($f:expr, $n:literal) => {
        |x, y, _| {
            with(|u| {
                lanes($f, $n, x, |i| {
                    u.two(if i % 2 == 0 { Two::Sub } else { Two::Add }, $f, at($f, x, i), at($f, y, i))
                })
            })
        }
    };
}

macro_rules! beside {
    ($k:ident, $f:expr, $n:literal) => {
        |x, y, _| {
            with(|u| {
                lanes($f, $n, x, |i| {
                    let (v, i) = if i < $n / 2 { (x, 2 * i) } else { (y, 2 * i - $n) };
                    u.two(Two::$k, $f, at($f, v, i), at($f, v, i + 1))
                })
            })
        }
    };
}

macro_rules! cmp {
    ($f:expr, $n:literal) => {
        |x, y, k| {
            with(|u| {
                lanes($f, $n, x, |i| {
                    if u.holds(k, $f, at($f, x, i), at($f, y, i)) {
                        u128::MAX >> (128 - $f.bits())
                    } else {
                        0
                    }
                })
            })
        }
    };
}

macro_rules! round {
    ($f:expr, $n:literal) => {
        |x, y, k| {
            with(|u| {
                if k & 4 == 0 {
                    u.env.round = way(k)
                }
                u.env.loose = false;
                lanes($f, $n, x, |i| {
                    u.env.ex = 0;
                    let v = u.env.round_int($f, at($f, y, i));
                    u.sticky |= u.env.ex & ex::INVALID | if k & 8 == 0 { (u.env.ex & ex::INEXACT) << 1 } else { 0 };
                    v
                })
            })
        }
    };
}

pub const fn number(name: &str) -> fn(X, X, u32) -> X {
    match name.as_bytes() {
        b"addps" => two!(Add, S, 4),
        b"addpd" => two!(Add, D, 2),
        b"addss" => two!(Add, S, 1),
        b"addsd" => two!(Add, D, 1),
        b"subps" => two!(Sub, S, 4),
        b"subpd" => two!(Sub, D, 2),
        b"subss" => two!(Sub, S, 1),
        b"subsd" => two!(Sub, D, 1),
        b"mulps" => two!(Mul, S, 4),
        b"mulpd" => two!(Mul, D, 2),
        b"mulss" => two!(Mul, S, 1),
        b"mulsd" => two!(Mul, D, 1),
        b"divps" => two!(Div, S, 4),
        b"divpd" => two!(Div, D, 2),
        b"divss" => two!(Div, S, 1),
        b"divsd" => two!(Div, D, 1),
        b"minps" => two!(Min, S, 4),
        b"minpd" => two!(Min, D, 2),
        b"minss" => two!(Min, S, 1),
        b"minsd" => two!(Min, D, 1),
        b"maxps" => two!(Max, S, 4),
        b"maxpd" => two!(Max, D, 2),
        b"maxss" => two!(Max, S, 1),
        b"maxsd" => two!(Max, D, 1),
        b"sqrtps" => two!(Sqrt, S, 4),
        b"sqrtpd" => two!(Sqrt, D, 2),
        b"sqrtss" => two!(Sqrt, S, 1),
        b"sqrtsd" => two!(Sqrt, D, 1),
        b"addsubps" => turns!(S, 4),
        b"addsubpd" => turns!(D, 2),
        b"haddps" => beside!(Add, S, 4),
        b"haddpd" => beside!(Add, D, 2),
        b"hsubps" => beside!(Sub, S, 4),
        b"hsubpd" => beside!(Sub, D, 2),
        b"cmpps" => cmp!(S, 4),
        b"cmppd" => cmp!(D, 2),
        b"cmpss" => cmp!(S, 1),
        b"cmpsd" => cmp!(D, 1),
        b"roundps" => round!(S, 4),
        b"roundpd" => round!(D, 2),
        b"roundss" => round!(S, 1),
        b"roundsd" => round!(D, 1),
        b"cvtdq2ps" => |x, y, _| with(|u| lanes(S, 4, x, |i| u.number(S, at(S, y, i) as i32 as i64))),
        b"cvtps2dq" => |x, y, _| with(|u| lanes(S, 4, x, |i| u.whole(S, at(S, y, i), 32, false) as u128)),
        b"cvttps2dq" => |x, y, _| with(|u| lanes(S, 4, x, |i| u.whole(S, at(S, y, i), 32, true) as u128)),
        b"cvtdq2pd" => |x, y, _| with(|u| lanes(D, 2, x, |i| u.number(D, at(S, y, i) as i32 as i64))),
        b"cvtps2pd" => |x, y, _| with(|u| lanes(D, 2, x, |i| u.convert(S, D, at(S, y, i)))),
        b"cvtpd2ps" => |_, y, _| with(|u| lanes(S, 2, 0, |i| u.convert(D, S, at(D, y, i)))),
        b"cvtpd2dq" => |_, y, _| with(|u| lanes(S, 2, 0, |i| u.whole(D, at(D, y, i), 32, false) as u128)),
        b"cvttpd2dq" => |_, y, _| with(|u| lanes(S, 2, 0, |i| u.whole(D, at(D, y, i), 32, true) as u128)),
        b"cvtss2sd" => |x, y, _| with(|u| lanes(D, 1, x, |_| u.convert(S, D, at(S, y, 0)))),
        b"cvtsd2ss" => |x, y, _| with(|u| lanes(S, 1, x, |_| u.convert(D, S, at(D, y, 0)))),
        _ => panic!("no such instruction here"),
    }
}

pub const fn scalar(name: &str) -> (Fmt, bool) {
    match name.as_bytes() {
        b"comiss" => (S, true),
        b"comisd" => (D, true),
        b"ucomiss" | b"cvtsi2ss" | b"cvtss2si" => (S, false),
        b"ucomisd" | b"cvtsi2sd" | b"cvtsd2si" => (D, false),
        b"cvttss2si" => (S, true),
        b"cvttsd2si" => (D, true),
        _ => panic!("no such instruction here"),
    }
}

pub fn ordered((f, loud): (Fmt, bool), x: X, y: X) -> u64 {
    let (a, b) = (at(f, x, 0), at(f, y, 0));
    match with(|u| u.on(f, &[a, b], |e| e.compare(f, a, b, loud))) {
        None => 0x45,
        Some(Ordering::Less) => 1,
        Some(Ordering::Equal) => 0x40,
        Some(Ordering::Greater) => 0,
    }
}

pub fn enter(f: Fmt, sz: u32, x: X, n: u64) -> X {
    with(|u| lanes(f, 1, x, |_| u.number(f, if sz == 4 { n as i32 as i64 } else { n as i64 })))
}

pub fn leave((f, cut): (Fmt, bool), sz: u32, x: X) -> u64 {
    with(|u| u.whole(f, at(f, x, 0), 8 * sz, cut))
}

#[cfg(all(test, target_arch = "x86_64", not(feature = "plain")))]
mod tests {
    use super::*;
    use crate::vec::sse;

    fn random(r: &mut u64, f: Fmt) -> u128 {
        let mut next = || {
            *r ^= *r << 13;
            *r ^= *r >> 7;
            *r ^= *r << 17;
            r.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 3
        };
        let mut v = 0;
        for i in 0..128 / f.bits() {
            let (kind, a, b) = (next() % 9, next(), next());
            let top = (1u64 << f.e) - 1;
            let e = match kind {
                0 => 0,
                1 => top,
                2 => a >> 8 & top,
                3 => a >> 8 & 63,
                4 => top - 1 - (a >> 8 & 3),
                5 => top / 2 + 28 + (a >> 8) % 38,
                _ => top / 2 - 20 + (a >> 8) % 40,
            };
            let m = match a >> 40 & 3 {
                0 => 0,
                1 => 1 << (b % f.m as u64),
                2 => u64::MAX << (b % f.m as u64),
                _ => b,
            } & ((1 << f.m) - 1);
            v |= (((a & 1) << (f.e + f.m) | e << f.m | m) as u128) << (i * f.bits())
        }
        v
    }

    #[test]
    fn whole_numbers_are_like_the_host() {
        macro_rules! all {
            ($($ins:literal)*) => { [$(($ins, integer($ins), (|x, y| unsafe { transmute(sse::host!($ins, transmute::<u128, sse::X>(x), transmute::<u128, sse::X>(y))) }) as fn(u128, u128) -> u128)),*] };
        }
        let list = all!("pand" "pandn" "por" "pxor" "paddb" "paddw" "paddd" "paddq" "psubb" "psubw" "psubd" "psubq" "paddsb" "paddsw" "paddusb"
            "paddusw" "psubsb" "psubsw" "psubusb" "psubusw" "pmullw" "pmulhw" "pmulhuw" "pmulhrsw" "pmulld" "pmuludq" "pmuldq" "pmaddwd"
            "pmaddubsw" "pavgb" "pavgw" "psadbw" "pminub" "pminuw" "pminud" "pminsb" "pminsw" "pminsd" "pmaxub" "pmaxuw" "pmaxud" "pmaxsb"
            "pmaxsw" "pmaxsd" "phminposuw" "pabsb" "pabsw" "pabsd" "psignb" "psignw" "psignd" "pcmpeqb" "pcmpeqw" "pcmpeqd" "pcmpeqq"
            "pcmpgtb" "pcmpgtw" "pcmpgtd" "pcmpgtq" "phaddw" "phaddd" "phaddsw" "phsubw" "phsubd" "phsubsw" "psllw" "pslld" "psllq" "psrlw"
            "psrld" "psrlq" "psraw" "psrad" "packsswb" "packssdw" "packuswb" "packusdw" "punpcklbw" "punpcklwd" "punpckldq" "punpcklqdq"
            "punpckhbw" "punpckhwd" "punpckhdq" "punpckhqdq" "pmovsxbw" "pmovsxbd" "pmovsxbq" "pmovsxwd" "pmovsxwq" "pmovsxdq" "pmovzxbw"
            "pmovzxbd" "pmovzxbq" "pmovzxwd" "pmovzxwq" "pmovzxdq" "pshufb");
        let mut r = 0x1234_5678_9abc_def1;
        for (name, own, host) in list {
            for i in 0..5000 {
                let x = random(&mut r, S);
                let y = match i % 5 {
                    0 => x,
                    1 => random(&mut r, S) % 70,
                    2 => random(&mut r, S) & x,
                    _ => random(&mut r, D),
                };
                assert_eq!(own(x, y), host(x, y), "{name} {x:x} {y:x}")
            }
        }
    }

    #[test]
    fn floats_are_like_the_host() {
        type F = fn(u128, u128) -> u128;
        macro_rules! all {
            ($($ins:literal $($imm:literal)?;)*) => { [$((concat!($ins $(, " ", $imm)?),
                (|x, y| number($ins)(x, y, 0 $(+ $imm)?)) as F,
                (|x, y| unsafe { transmute(sse::float!($ins, transmute::<u128, sse::X>(x), transmute::<u128, sse::X>(y) $(, $imm)?)) }) as F)),*] };
        }
        let list = all!("addps"; "addpd"; "addss"; "addsd"; "subps"; "subpd"; "subss"; "subsd"; "mulps"; "mulpd"; "mulss"; "mulsd"; "divps"; "divpd";
            "divss"; "divsd"; "minps"; "minpd"; "minss"; "minsd"; "maxps"; "maxpd"; "maxss"; "maxsd"; "sqrtps"; "sqrtpd"; "sqrtss"; "sqrtsd";
            "addsubps"; "addsubpd"; "haddps"; "haddpd"; "hsubps"; "hsubpd"; "cvtdq2ps"; "cvtps2dq"; "cvttps2dq"; "cvtdq2pd"; "cvtps2pd";
            "cvtpd2ps"; "cvtpd2dq"; "cvttpd2dq"; "cvtss2sd"; "cvtsd2ss";
            "cmpps" 0; "cmpps" 1; "cmpps" 2; "cmpps" 3; "cmpps" 4; "cmpps" 5; "cmpps" 6; "cmpps" 7; "cmppd" 0; "cmppd" 1; "cmppd" 2; "cmpsd" 5; "cmpss" 6;
            "roundps" 0; "roundps" 1; "roundps" 2; "roundps" 3; "roundps" 4; "roundps" 8; "roundps" 12; "roundpd" 0; "roundpd" 4; "roundpd" 9;
            "roundss" 2; "roundsd" 3; "roundsd" 15;);
        let mut r = 0x1234_5678_9abc_def1;
        for (name, own, host) in list {
            for i in 0..20_000u32 {
                same(&mut r, i, name, |x, y| own(x, y), |x, y| host(x, y))
            }
        }

        macro_rules! single {
            ($($ins:literal)*) => { $(for i in 0..20_000 {
                same(&mut r, i, $ins, |x, y| ordered(scalar($ins), x, y) as u128, |x, y| unsafe { sse::order!($ins, transmute::<u128, sse::X>(x), transmute::<u128, sse::X>(y)) as u128 });
            })* };
        }
        single!("comiss" "comisd" "ucomiss" "ucomisd");
        macro_rules! whole {
            ($sz:tt: $($ins:literal)*) => { $(for i in 0..20_000 {
                same(&mut r, i, $ins, |x, _| leave(scalar($ins), $sz, x) as u128, |x, _| unsafe { sse::to_whole!($ins, $sz, transmute::<u128, sse::X>(x)) as u128 });
            })* };
        }
        whole!(4: "cvtss2si" "cvtsd2si" "cvttss2si" "cvttsd2si");
        whole!(8: "cvtss2si" "cvtsd2si" "cvttss2si" "cvttsd2si");
        macro_rules! back {
            ($sz:tt: $($ins:literal)*) => { $(for i in 0..20_000 {
                same(&mut r, i, $ins, |x, y| enter(scalar($ins).0, $sz, x, (y >> (i % 60)) as u64), |x, y| unsafe { transmute(sse::from_whole!($ins, $sz, transmute::<u128, sse::X>(x), (y >> (i % 60)) as u64)) });
            })* };
        }
        back!(4: "cvtsi2ss" "cvtsi2sd");
        back!(8: "cvtsi2ss" "cvtsi2sd");
    }

    fn same(r: &mut u64, i: u32, name: &str, own: impl Fn(u128, u128) -> u128, host: impl Fn(u128, u128) -> u128) {
        let f = if name.contains("pd") || name.contains("sd") { D } else { S };
        let mx = 0x1f80 | (i & 3) << 13 | (i >> 2 & 1) << 6 | (i >> 3 & 1) << 15 | (i >> 4 & 1) << 5;
        let (x, y) = (random(r, f), random(r, f));
        let mine = (load(mx), own(x, y), read());
        let old = sse::read();
        sse::load(mx);
        let v = host(x, y);
        let status = sse::read();
        sse::load(old);
        assert_eq!(
            (mine.1, mine.2),
            (v, status),
            "{name} {x:x} {y:x} control {mx:x}: {:x} {:x}, host {v:x} {status:x}",
            mine.1,
            mine.2
        )
    }

    #[test]
    fn bytes_out_of_two() {
        let mut r = 77;
        for _ in 0..2000 {
            let (a, b, n) = (random(&mut r, S), random(&mut r, S), random(&mut r, S));
            unsafe { assert_eq!(pick(a, b, n), sse::pick(a, b, n)) }
        }
    }
}
