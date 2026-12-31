use super::*;

#[repr(align(16))]
struct Al<T>(T);

/// `pshufb` masks equivalent to the immediates of pshufd, pshuflw and pshufhw. `W` is the element
/// width, `FROM` the first byte of the shuffled part.
const fn masks<const W: usize, const FROM: usize>() -> Al<[[u8; 16]; 256]> {
    let mut t = [[0u8; 16]; 256];
    let mut i = 0;
    while i < 256 {
        let mut b = 0;
        while b < 16 {
            let inside = b >= FROM && b < FROM + 4 * W;
            t[i][b] = if inside { FROM + (i >> (2 * ((b - FROM) / W)) & 3) * W + b % W } else { b } as u8;
            b += 1;
        }
        i += 1;
    }
    Al(t)
}

static SHUFD: Al<[[u8; 16]; 256]> = masks::<4, 0>();
static SHUFLW: Al<[[u8; 16]; 256]> = masks::<2, 0>();
static SHUFHW: Al<[[u8; 16]; 256]> = masks::<2, 8>();

#[inline(always)]
unsafe fn table(t: &Al<[[u8; 16]; 256]>, imm: i64) -> X {
    _mm_loadu_si128(t.0[imm as usize & 255].as_ptr() as *const X)
}

pub unsafe fn shufd(c: &mut Cpu, o: &Op) -> bool {
    let m = table(&SHUFD, o.imm);
    halves(c, o, |x, _| host!("pshufb", x, m))
}

pub unsafe fn shuflw(c: &mut Cpu, o: &Op) -> bool {
    let m = table(&SHUFLW, o.imm);
    halves(c, o, |x, _| host!("pshufb", x, m))
}

pub unsafe fn shufhw(c: &mut Cpu, o: &Op) -> bool {
    let m = table(&SHUFHW, o.imm);
    halves(c, o, |x, _| host!("pshufb", x, m))
}

#[allow(unnecessary_transmutes)]
pub unsafe fn revb(c: &mut Cpu, o: &Op) -> bool {
    let m = transmute::<[u8; 16], X>(std::array::from_fn(|i| 15 - i as u8));
    halves(c, o, |x, _| host!("pshufb", x, m))
}

pub unsafe fn shufps(c: &mut Cpu, o: &Op) -> bool {
    let (m, n) = (table(&SHUFD, o.imm), table(&SHUFD, o.imm >> 4 & 15));
    halves(c, o, |x, y| _mm_unpacklo_epi64(host!("pshufb", x, m), host!("pshufb", y, n)))
}

pub unsafe fn shufpd(c: &mut Cpu, o: &Op) -> bool {
    let (x, y, i) = (get(c, o.a).0, get(c, o.b).0, o.imm as usize);
    put(c, o, V([x[i & 1], y[i >> 1 & 1], x[2 + (i >> 2 & 1)], y[2 + (i >> 3 & 1)]]));
    false
}

static WINDOW: Al<[u8; 48]> = {
    let mut t = [0x80u8; 48];
    let mut i = 0;
    while i < 16 {
        t[16 + i] = i as u8;
        i += 1;
    }
    Al(t)
};

#[inline(always)]
unsafe fn down(x: X, n: i64) -> X {
    let m = _mm_loadu_si128(WINDOW.0.as_ptr().offset(16 + n as isize) as *const X);
    host!("pshufb", x, m)
}

pub unsafe fn slldq(c: &mut Cpu, o: &Op) -> bool {
    let n = o.imm.min(16);
    halves(c, o, |x, _| down(x, -n))
}

pub unsafe fn srldq(c: &mut Cpu, o: &Op) -> bool {
    let n = o.imm.min(16);
    halves(c, o, |x, _| down(x, n))
}

pub unsafe fn alignr(c: &mut Cpu, o: &Op) -> bool {
    let n = o.imm.min(32);
    if n > 16 {
        halves(c, o, |x, _| down(x, n - 16))
    } else {
        halves(c, o, |x, y| _mm_or_si128(down(y, n), down(x, n - 16)))
    }
}

pub unsafe fn movss(c: &mut Cpu, o: &Op) -> bool {
    let (mut v, w) = (get(c, o.a), get(c, o.b));
    v.0[0] = v.0[0] & !0xffff_ffff | w.0[0] & 0xffff_ffff;
    put(c, o, v);
    false
}

pub unsafe fn movsd(c: &mut Cpu, o: &Op) -> bool {
    let (v, w) = (get(c, o.a), get(c, o.b));
    put(c, o, V([w.0[0], v.0[1], 0, 0]));
    false
}

pub unsafe fn movhlps(c: &mut Cpu, o: &Op) -> bool {
    let (v, w) = (get(c, o.a), get(c, o.b));
    put(c, o, V([w.0[1], v.0[1], 0, 0]));
    false
}

pub unsafe fn insertps(c: &mut Cpu, o: &Op) -> bool {
    let (mut r, y): ([u32; 8], [u32; 8]) = (transmute(get(c, o.a)), transmute(get(c, o.b)));
    let i = o.imm as usize;
    r[i >> 4 & 3] = y[i >> 6 & 3];
    for k in 0..4 {
        if i >> k & 1 == 1 {
            r[k] = 0
        }
    }
    put(c, o, transmute::<[u32; 8], V>(r));
    false
}

#[inline(always)]
unsafe fn mix(m: X, x: X, y: X) -> X {
    _mm_or_si128(_mm_andnot_si128(m, x), _mm_and_si128(m, y))
}

#[inline(always)]
unsafe fn blend(c: &mut Cpu, o: &Op, bits: X, high: i64) -> bool {
    let f = |n: i64, x, y| {
        let m = _mm_cmpeq_epi16(_mm_and_si128(_mm_set1_epi16(n as i16), bits), bits);
        mix(m, x, y)
    };
    let (x, y) = (pair(c, o.a), pair(c, o.b));
    put(c, o, transmute::<[X; 2], V>([f(o.imm, x[0], y[0]), f(high, x[1], y[1])]));
    false
}

pub unsafe fn blend2(c: &mut Cpu, o: &Op) -> bool {
    blend(c, o, _mm_setr_epi16(1, 2, 4, 8, 16, 32, 64, 128), o.imm)
}

pub unsafe fn blend4(c: &mut Cpu, o: &Op) -> bool {
    blend(c, o, _mm_setr_epi16(1, 1, 2, 2, 4, 4, 8, 8), o.imm >> 4)
}

pub unsafe fn blend8(c: &mut Cpu, o: &Op) -> bool {
    blend(c, o, _mm_setr_epi16(1, 1, 1, 1, 2, 2, 2, 2), o.imm >> 2)
}

#[inline(always)]
unsafe fn blendv(c: &mut Cpu, o: &Op, m: impl Fn(X) -> X) -> bool {
    let (x, y, z) = (pair(c, o.a), pair(c, o.b), pair(c, o.c));
    let r = [mix(m(z[0]), x[0], y[0]), mix(m(z[1]), x[1], y[1])];
    put(c, o, transmute::<[X; 2], V>(r));
    false
}

pub unsafe fn blendvb(c: &mut Cpu, o: &Op) -> bool {
    blendv(c, o, |z| _mm_cmpgt_epi8(_mm_setzero_si128(), z))
}

pub unsafe fn blendvps(c: &mut Cpu, o: &Op) -> bool {
    blendv(c, o, |z| _mm_srai_epi32::<31>(z))
}

pub unsafe fn blendvpd(c: &mut Cpu, o: &Op) -> bool {
    blendv(c, o, |z| _mm_shuffle_epi32::<0xf5>(_mm_srai_epi32::<31>(z)))
}

pub unsafe fn dup<const N: usize>(c: &mut Cpu, o: &Op) -> bool {
    let x = pair(c, o.a)[0];
    let r = match N {
        1 => _mm_set1_epi8(_mm_cvtsi128_si32(x) as i8),
        2 => _mm_set1_epi16(_mm_cvtsi128_si32(x) as i16),
        4 => _mm_shuffle_epi32::<0>(x),
        8 => _mm_unpacklo_epi64(x, x),
        _ => x,
    };
    put(c, o, transmute::<[X; 2], V>([r, r]));
    false
}

pub unsafe fn permilps(c: &mut Cpu, o: &Op) -> bool {
    let (x, y): ([u32; 8], [u32; 8]) = (transmute(get(c, o.a)), transmute(get(c, o.b)));
    let r: [u32; 8] = std::array::from_fn(|i| x[(i & 4) + (y[i] & 3) as usize]);
    put(c, o, transmute::<[u32; 8], V>(r));
    false
}

pub unsafe fn permilpd(c: &mut Cpu, o: &Op) -> bool {
    let (x, y) = (get(c, o.a).0, get(c, o.b).0);
    put(c, o, V(std::array::from_fn(|i| x[(i & 2) + (y[i] >> 1 & 1) as usize])));
    false
}

pub unsafe fn permd(c: &mut Cpu, o: &Op) -> bool {
    let (x, y): ([u32; 8], [u32; 8]) = (transmute(get(c, o.a)), transmute(get(c, o.b)));
    let r: [u32; 8] = std::array::from_fn(|i| y[(x[i] & 7) as usize]);
    put(c, o, transmute::<[u32; 8], V>(r));
    false
}

pub unsafe fn permq(c: &mut Cpu, o: &Op) -> bool {
    let (x, i) = (get(c, o.a).0, o.imm as usize);
    put(c, o, V([x[i & 3], x[i >> 2 & 3], x[i >> 4 & 3], x[i >> 6 & 3]]));
    false
}

pub unsafe fn perm128(c: &mut Cpu, o: &Op) -> bool {
    let (x, y) = (pair(c, o.a), pair(c, o.b));
    let all = [x[0], x[1], y[0], y[1]];
    let f = |i: usize| if i & 8 != 0 { _mm_setzero_si128() } else { all[i & 3] };
    put(c, o, transmute::<[X; 2], V>([f(o.imm as usize), f(o.imm as usize >> 4)]));
    false
}
