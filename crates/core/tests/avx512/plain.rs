//! What AVX2 has no twin for, once more per element after the published description and without
//! regard to speed.

use super::float::*;

pub type Zmm = [u8; 64];

pub fn get(b: &[u8], n: usize, i: usize) -> u64 {
    b[i * n..][..n].iter().rev().fold(0, |v, b| v << 8 | *b as u64)
}

pub fn put(b: &mut [u8], n: usize, i: usize, v: u64) {
    (0..n).for_each(|k| b[i * n + k] = (v >> (8 * k)) as u8)
}

fn signed(v: u64, n: usize) -> i64 {
    (v << (64 - 8 * n)) as i64 >> (64 - 8 * n)
}

/// Bytes of a lane of the result and of the last source, read off the name.
pub fn widths(name: &str) -> (usize, usize) {
    let last = |s: &str| match s.chars().last() {
        Some('b' | 'r') => 1,
        Some('w') => 2,
        Some('d') => 4,
        _ => 8,
    };
    let kind = |t: &str| match t {
        "w" | "uw" | "ph" | "sh" | "phx" | "bf16" => 2,
        "dq" | "udq" | "ps" | "ss" | "psx" | "neps" => 4,
        _ => 8,
    };
    if let Some(rest) = name.strip_prefix("vcvt").filter(|r| *r != "ne2ps2bf16") {
        let (from, to) = rest.strip_prefix('t').unwrap_or(rest).split_once('2').unwrap();
        return (kind(to), kind(from));
    }
    if let Some(rest) = name.strip_prefix("vpmov").filter(|r| !r.contains(['m', '2'])) {
        let (from, to) = rest.split_at(rest.len() - 1);
        return (last(to), last(from));
    }
    if let Some(rest) = name.strip_prefix("vpmov").and_then(|n| n.strip_suffix("2m")) {
        return (last(rest), last(rest));
    }
    if let Some(rest) = name.strip_prefix("vpunpck") {
        return if rest.len() == 4 { (8, 8) } else { (last(&rest[..2]), last(&rest[..2])) };
    }
    let end = |list: &[&str]| list.iter().any(|e| name.ends_with(e));
    let n = if name.contains("32x") || name.starts_with("vpdp") || end(&["cph", "csh", "bf16ps"]) {
        4
    } else if name.contains("64x") {
        8
    } else if let Some(size) = ["qu8", "16", "32", "64"].iter().position(|e| name.ends_with(e)) {
        1 << size
    } else if end(&["ps", "shdup", "sldup"]) {
        4
    } else if end(&["pd", "ddup"]) && name != "vpcmpd" {
        8
    } else if name.starts_with("vp") || name == "vdbpsadbw" || name.starts_with("valign") {
        last(name)
    } else if end(&["ss"]) {
        4
    } else if end(&["ph", "sh"]) {
        2
    } else if name.starts_with("vgf2") {
        1
    } else {
        8
    };
    (n, n)
}

pub struct In<'a> {
    pub imm: u8,
    /// Bytes of the vectors, and whether only the lowest lane is calculated.
    pub size: usize,
    pub scalar: bool,
    pub mode: u8,
    pub a: &'a Zmm,
    pub b: &'a Zmm,
    pub old: &'a Zmm,
}

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Out {
    Vector(Zmm),
    Mask(u64),
}

/// The result without a mask and the exceptions, or `None` for a name that is not here.
pub fn run(name: &str, x: &In) -> Option<(Out, u32)> {
    let mut u = Unit { mode: x.mode, seen: 0 };
    integers(name, x).or_else(|| across(name, x)).or_else(|| floats(name, x, &mut u)).map(|r| (r, u.seen))
}

fn vector(n: usize, lanes: usize, mut f: impl FnMut(usize) -> u64) -> Out {
    let mut r = [0; 64];
    (0..lanes).for_each(|i| put(&mut r, n, i, f(i)));
    Out::Vector(r)
}

fn mask(lanes: usize, f: impl Fn(usize) -> bool) -> Out {
    Out::Mask((0..lanes).filter(|i| f(*i)).fold(0, |m, i| m | 1 << i))
}

fn integers(name: &str, x: &In) -> Option<Out> {
    let (n, s) = widths(name);
    let w = 8 * n as u32;
    let lanes = x.size / n.max(s);
    let ones = u64::MAX >> (64 - w);
    let imm = x.imm as u32;
    let by_imm = x.a == x.b;
    let each = |f: &dyn Fn(u64, u64, u64) -> u64| {
        Some(vector(n, lanes, |i| f(get(x.a, n, i), get(x.b, s, i), get(x.old, n, i))))
    };
    let test = |f: &dyn Fn(u64, u64) -> bool| Some(mask(lanes, |i| f(get(x.a, n, i), get(x.b, n, i))));
    let rotated = |v: u64, by: u32| (0..w).fold(0, |r, i| r | (v >> i & 1) << ((i + by) % w));
    let joined = |high: u64, low: u64| (high as u128) << w | low as u128;
    let low52 = |v: u64| (v % (1 << 52)) as u128;
    let base =
        if name.starts_with("vpmov") { name.trim_end_matches(['b', 'w', 'd', 'q']) } else { &name[..name.len() - 1] };
    match base {
        "vpmins" if n == 8 => each(&|a, b, _| (a as i64).min(b as i64) as u64),
        "vpmaxs" if n == 8 => each(&|a, b, _| (a as i64).max(b as i64) as u64),
        "vpminu" if n == 8 => each(&|a, b, _| a.min(b)),
        "vpmaxu" if n == 8 => each(&|a, b, _| a.max(b)),
        "vpabs" if n == 8 => each(&|_, b, _| (b as i64).wrapping_abs() as u64),
        "vpmull" if n == 8 => each(&|a, b, _| (a as u128 * b as u128) as u64),
        "vpsllv" if n == 2 => each(&|a, b, _| if b < 16 { a << b } else { 0 }),
        "vpsrlv" if n == 2 => each(&|a, b, _| if b < 16 { a >> b } else { 0 }),
        "vpsrav" if n != 4 => each(&|a, b, _| (signed(a, n) >> b.min(63)) as u64),
        "vpsra" if n == 8 && by_imm => each(&|_, b, _| (b as i64 >> imm.min(63)) as u64),
        "vpsra" if n == 8 => {
            let count = get(x.b, 8, 0).min(63);
            Some(vector(8, lanes, |i| (get(x.a, 8, i) as i64 >> count) as u64))
        }
        "vprolv" => each(&|a, b, _| rotated(a, (b % w as u64) as u32)),
        "vprorv" => each(&|a, b, _| rotated(a, w - (b % w as u64) as u32)),
        "vprol" => each(&|_, b, _| rotated(b, imm % w)),
        "vpror" => each(&|_, b, _| rotated(b, w - imm % w)),
        "vpshld" => each(&|a, b, _| (joined(a, b) << (imm % w) >> w) as u64),
        "vpshrd" => each(&|a, b, _| (joined(b, a) >> (imm % w)) as u64),
        "vpshldv" => each(&|a, b, c| (joined(c, a) << (b % w as u64) >> w) as u64),
        "vpshrdv" => each(&|a, b, c| (joined(a, c) >> (b % w as u64)) as u64),
        "vplzcnt" => each(&|_, b, _| (0..w).rev().take_while(|i| b >> i & 1 == 0).count() as u64),
        "vpopcnt" => each(&|_, b, _| (0..w).filter(|i| b >> i & 1 != 0).count() as u64),
        "vpternlog" => each(&|a, b, c| {
            (0..w).fold(0, |r, i| r | (x.imm as u64 >> ((c >> i & 1) << 2 | (a >> i & 1) << 1 | b >> i & 1) & 1) << i)
        }),
        "vpandn" => each(&|a, b, _| !a & b),
        "vpand" => each(&|a, b, _| a & b),
        "vpor" => each(&|a, b, _| a | b),
        "vpxor" => each(&|a, b, _| a ^ b),
        "vpmadd52lu" => each(&|a, b, c| ((low52(a) * low52(b) % (1 << 52)) as u64).wrapping_add(c)),
        "vpmadd52hu" => each(&|a, b, c| ((low52(a) * low52(b) >> 52) as u64).wrapping_add(c)),
        "vptestm" => test(&|a, b| a & b != 0),
        "vptestnm" => test(&|a, b| a & b == 0),
        "vpcmp" | "vpcmpu" => test(&|a, b| {
            let less = if base == "vpcmpu" { a < b } else { signed(a, n) < signed(b, n) };
            [a == b, less, less || a == b, false, a != b, !less, !less && a != b, true][x.imm as usize & 7]
        }),
        "vpmov" | "vpmovs" | "vpmovus" | "vpmovsx" | "vpmovzx" if n != s => each(&|_, b, _| {
            let low = (1i64 << (w - 1)).wrapping_neg();
            match base {
                "vpmovs" => signed(b, s).clamp(low, !low) as u64,
                "vpmovus" => b.min(ones),
                "vpmovsx" => signed(b, s) as u64,
                _ => b,
            }
        }),
        _ => None,
    }
}

fn across(name: &str, x: &In) -> Option<Out> {
    let (n, _) = widths(name);
    let lanes = x.size / n;
    let (a, b, old) = (x.a, x.b, x.old);
    let imm = x.imm as usize;
    let both = |low: &Zmm, high: &Zmm, at: usize| if at < lanes { get(low, n, at) } else { get(high, n, at - lanes) };
    let copied = |from: &dyn Fn(usize) -> (Zmm, usize)| {
        vector(1, x.size, |i| {
            let (v, at) = from(i);
            v[at] as u64
        })
    };
    let last = name.chars().last()?;
    Some(match name {
        "vpermb" | "vpermw" | "vpermd" | "vpermps" => vector(n, lanes, |i| get(b, n, get(a, n, i) as usize % lanes)),
        "vpermq" | "vpermpd" if a != b => vector(n, lanes, |i| get(b, n, get(a, n, i) as usize % lanes)),
        "vpermq" | "vpermpd" => vector(8, lanes, |i| get(b, 8, i / 4 * 4 + (imm >> (2 * (i % 4)) & 3))),
        _ if name.starts_with("vpermi2") => vector(n, lanes, |i| both(a, b, get(old, n, i) as usize % (2 * lanes))),
        _ if name.starts_with("vpermt2") => vector(n, lanes, |i| both(old, b, get(a, n, i) as usize % (2 * lanes))),
        "valignd" | "valignq" => vector(n, lanes, |i| both(b, a, i + imm % lanes)),
        _ if name.starts_with("vshuf") && name.contains('x') => copied(&|i| {
            let (part, parts) = (i / 16, x.size / 16);
            let pick = if parts == 2 { imm >> part & 1 } else { imm >> (2 * part) & 3 };
            (if part < parts / 2 { *a } else { *b }, pick * 16 + i % 16)
        }),
        _ if name.starts_with("vinsert") && name.contains('x') => {
            let part = n * last.to_digit(10)? as usize;
            let at = imm % (x.size / part) * part;
            copied(&|i| if (at..at + part).contains(&i) { (*b, i - at) } else { (*a, i) })
        }
        _ if name.starts_with("vextract") && name.contains('x') => {
            let part = n * last.to_digit(10)? as usize;
            let at = imm % (x.size / part) * part;
            vector(1, part, |i| b[at + i] as u64)
        }
        _ if name.starts_with("vbroadcast") && name.contains('x') => {
            let part = n * last.to_digit(10)? as usize;
            copied(&|i| (*b, i % part))
        }
        "vpconflictd" | "vpconflictq" => {
            vector(n, lanes, |i| (0..i).fold(0, |m, j| m | ((get(b, n, i) == get(b, n, j)) as u64) << j))
        }
        "vpmultishiftqb" => vector(1, x.size, |i| {
            let q = get(b, 8, i / 8);
            (0..8).fold(0, |r, k| r | (q >> ((a[i] as u32 + k) % 64) & 1) << k)
        }),
        "vpshufbitqmb" => mask(x.size, |i| get(a, 8, i / 8) >> (b[i] % 64) & 1 != 0),
        "vdbpsadbw" => {
            let mut t = [0u8; 64];
            for d in 0..x.size / 4 {
                let from = d / 4 * 4 + (imm >> (2 * (d % 4)) & 3);
                t[4 * d..4 * d + 4].copy_from_slice(&b[4 * from..4 * from + 4])
            }
            vector(2, x.size / 2, |i| {
                let (q, w) = (i / 4 * 8, i % 4);
                (0..4).map(|k| (a[q + w / 2 * 4 + k] as i32 - t[q + w + k] as i32).unsigned_abs() as u64).sum()
            })
        }
        "vpblendmb" | "vpblendmw" | "vpblendmd" | "vpblendmq" | "vblendmps" | "vblendmpd" | "vmovaps" | "vmovapd"
        | "vmovups" | "vmovupd" => copied(&|i| (*b, i)),
        _ if name.starts_with("vmovdq") => copied(&|i| (*b, i)),
        "vmovsh" => copied(&|i| (if i < 2 { *b } else { *a }, i)),
        "vpbroadcastmb2q" => vector(8, lanes, |_| b[0] as u64),
        "vpbroadcastmw2d" => vector(4, lanes, |_| get(b, 2, 0)),
        "vpbroadcastb" | "vpbroadcastw" | "vpbroadcastd" | "vpbroadcastq" => vector(n, lanes, |_| get(b, n, 0)),
        "vbroadcastss" => vector(4, x.size / 4, |_| get(b, 4, 0)),
        "vbroadcastsd" => vector(8, x.size / 8, |_| get(b, 8, 0)),
        "vpmovm2b" | "vpmovm2w" | "vpmovm2d" | "vpmovm2q" => {
            vector(n, lanes, |i| if b[i / 8] >> (i % 8) & 1 != 0 { u64::MAX } else { 0 })
        }
        _ if name.starts_with("vpmov") && name.ends_with("2m") => mask(x.size / n, |i| b[n * i + n - 1] >> 7 != 0),
        _ => return None,
    })
}

fn floats(name: &str, x: &In, u: &mut Unit) -> Option<Out> {
    let (n, s) = widths(name);
    let lanes = if x.scalar { 1 } else { x.size / n.max(s) };
    let (f, g) = (shape(n.max(2)), shape(s.max(2)));
    let mut each = |k: &dyn Fn(&mut Unit, u64, u64, u64, usize) -> u64| {
        let mut r = [0; 64];
        if x.scalar {
            let added = ["132sh", "213sh", "231sh"].iter().any(|e| name.ends_with(e));
            r[n..16].copy_from_slice(&if added { x.old } else { x.a }[n..16])
        }
        for i in 0..lanes {
            let mut own = Unit { seen: 0, ..*u };
            let v = k(&mut own, get(x.a, n, i), get(x.b, s, i), get(x.old, n, i), i);
            put(&mut r, n, i, v);
            u.seen |= own.seen
        }
        Some(Out::Vector(r))
    };
    let half = n == 2;
    let ends = ["ph", "sh", "ps", "ss", "pd", "sd"].iter().any(|e| name.ends_with(e));
    let base = if ends { &name[..name.len() - 2] } else { name };
    if let Some(rest) = name.strip_prefix("vcvt").filter(|r| *r != "ne2ps2bf16") {
        let cut = rest.starts_with('t');
        let (from, to) = rest.trim_start_matches('t').split_once('2')?;
        let int = |t: &str| t.ends_with('q') || t.ends_with('w');
        if to == "bf16" {
            return each(&|_, _, b, _, _| brain(b as u32));
        }
        if int(to) {
            let mode = if cut { 3 } else { u.mode };
            let unsigned = to.starts_with('u');
            return each(&|u, _, b, _, _| {
                u.mode = mode;
                g.to_int(u, b, 8 * n as u32, !unsigned)
            });
        }
        if int(from) {
            let unsigned = from.starts_with('u');
            return each(&|u, _, b, _, _| {
                let v = if unsigned { b as i128 } else { signed(b, s) as i128 };
                f.pack(u, v < 0, v.unsigned_abs(), 0, false)
            });
        }
        return each(&|u, _, b, _, _| {
            if name == "vcvtps2ph" && x.imm & 4 == 0 {
                u.mode = x.imm & 3
            }
            let v = g.convert(u, f, b);
            // the only conversion that does not mention denormal numbers
            u.seen &= if name == "vcvtph2ps" { !DE } else { u32::MAX };
            v
        });
    }
    if half {
        if let Some((kind, order)) = ["132", "213", "231"].iter().find_map(|o| base.strip_suffix(o).map(|k| (k, *o))) {
            return each(&|u, a, b, c, i| {
                let (p, q, r) = match order {
                    "132" => (c, b, a),
                    "213" => (a, c, b),
                    _ => (a, b, c),
                };
                let less = match kind {
                    "vfmsub" | "vfnmsub" => true,
                    "vfmaddsub" => i % 2 == 0,
                    "vfmsubadd" => i % 2 != 0,
                    _ => false,
                };
                // a NaN keeps its sign, so only numbers are negated
                let turn = |v: u64, on: bool| if on && !f.is_nan(v) { v ^ f.sign() } else { v };
                let first = [a, b, c];
                if let Some(n) = f.nans(&mut Unit::default(), &first_nan(order, first)) {
                    f.fma(u, turn(p, false), q, r);
                    return n;
                }
                f.fma(u, turn(p, kind.starts_with("vfn")), q, turn(r, less))
            });
        }
        match base {
            "vadd" => return each(&|u, a, b, _, _| f.add(u, a, b)),
            "vsub" => {
                return each(&|u, a, b, _, _| f.add(u, a, if f.is_nan(b) { b } else { b ^ f.sign() }));
            }
            "vmul" => return each(&|u, a, b, _, _| f.mul(u, a, b)),
            "vdiv" => return each(&|u, a, b, _, _| f.div(u, a, b)),
            "vsqrt" => return each(&|u, _, b, _, _| f.sqrt(u, b)),
            "vmin" | "vmax" => {
                return each(&|u, a, b, _, _| {
                    if f.nans(u, &[a, b]).is_some() {
                        u.seen |= IE;
                        return b;
                    }
                    let (p, q) = (real(f, a), real(f, b));
                    if if base == "vmin" { p < q } else { p > q } {
                        a
                    } else {
                        b
                    }
                })
            }
            "vcmp" => {
                let scale = |u: &mut Unit, i: usize| {
                    let (a, b) = (get(x.a, 2, i), get(x.b, 2, i));
                    let nan = f.nans(u, &[a, b]).is_some();
                    let (p, q) = (real(f, a), real(f, b));
                    let quiet = [0, 3, 4, 7, 8, 11, 12, 15].contains(&(x.imm & 15)) != (x.imm & 16 != 0);
                    if nan && !quiet {
                        u.seen |= IE
                    }
                    // less, equal, greater, unordered
                    let truth = [2, 1, 3, 8, 13, 14, 12, 7, 10, 9, 11, 0, 5, 6, 4, 15][x.imm as usize & 15];
                    let bit = if nan { 3 } else { [p < q, p == q, p > q].iter().position(|b| *b).unwrap() };
                    truth >> bit & 1 != 0
                };
                let on: Vec<bool> = (0..lanes).map(|i| scale(u, i)).collect();
                return Some(mask(lanes, |i| on[i]));
            }
            _ => {}
        }
    }
    match base {
        "vfmulc" | "vfcmulc" | "vfmaddc" | "vfcmaddc" => {
            let f = shape(2);
            let turned = base.starts_with("vfc");
            return each(&|u, a, b, c, _| {
                let (ar, ai, br, bi) = (a & 0xffff, a >> 16, b & 0xffff, b >> 16);
                let start = |u: &mut Unit, p: u64, c: u64| {
                    let mut own = Unit { seen: 0, ..*u };
                    let r = if base.contains("madd") { f.fma(&mut own, p, br, c) } else { f.mul(&mut own, p, br) };
                    u.seen |= own.seen;
                    r
                };
                let (re, im) = (start(u, ar, c & 0xffff), start(u, ai, c >> 16));
                let step = |u: &mut Unit, p: u64, less: bool, c: u64| {
                    let mut own = Unit { seen: 0, ..*u };
                    let r = match f.nans(&mut Unit::default(), &[p, bi, c]) {
                        Some(n) => {
                            f.fma(&mut own, p, bi, c);
                            n
                        }
                        None => f.fma(&mut own, if less { p ^ f.sign() } else { p }, bi, c),
                    };
                    u.seen |= own.seen;
                    r
                };
                step(u, ai, !turned, re) | step(u, ar, turned, im) << 16
            });
        }
        _ => {}
    }
    match base {
        "vgetexp" => each(&|u, _, b, _, _| match (f.nans(u, &[b]), f.num(b)) {
            (Some(n), _) => n,
            (_, Num::Inf(_)) => f.inf(),
            (_, Num::Fin(_, 0, _)) => f.signed(true, f.inf()),
            (_, Num::Fin(_, m, e)) => {
                let p = f.power(m, e);
                f.pack(u, p < 0, p.unsigned_abs() as u128, 0, false)
            }
            _ => unreachable!(),
        }),
        "vgetmant" => each(&|u, _, b, _, _| {
            if let Some(n) = f.nans(u, &[b]) {
                return n;
            }
            let (neg, m, e) = match f.num(b) {
                Num::Fin(neg, 0, _) => (neg, 0, 0),
                Num::Fin(neg, m, e) => (neg, m, e),
                Num::Inf(neg) => (neg, 0, 0),
                _ => unreachable!(),
            };
            if neg && x.imm & 8 != 0 && b != f.sign() {
                return f.invalid(u);
            }
            let sign = neg && x.imm & 4 == 0;
            if m == 0 {
                return f.signed(sign, f.one());
            }
            let p = f.power(m, e);
            let lower = match x.imm & 3 {
                0 => false,
                1 => p % 2 != 0,
                2 => true,
                _ => m << 1 >> (127 - m.leading_zeros()) & 1 != 0,
            };
            f.pack(u, sign, m, e - p - lower as i32, false)
        }),
        "vscalef" => each(&|u, a, b, _, _| scaled(f, u, a, b)),
        "vrange" => each(&|u, a, b, _, _| ranged(f, u, a, b, x.imm)),
        "vrndscale" => each(&|u, _, b, _, _| f.places(u, b, x.imm)),
        "vreduce" => each(&|u, _, b, _, _| reduced(f, u, b, x.imm)),
        "vfixupimm" => each(&|u, a, b, c, _| fixed(f, u, a, b as u32, c, x.imm)),
        "vfpclass" => {
            let class = |i: usize| {
                let v = get(x.b, n, i);
                let neg = v & f.sign() != 0;
                let is = [
                    f.num(v) == Num::Quiet,
                    v == 0,
                    v == f.sign(),
                    v == f.inf(),
                    v == f.sign() | f.inf(),
                    f.is_denormal(v),
                    neg && matches!(f.num(v), Num::Fin(_, m, _) if m != 0),
                    f.num(v) == Num::Signaling,
                ];
                (0..8).any(|k| x.imm >> k & 1 != 0 && is[k])
            };
            Some(mask(lanes, class))
        }
        "vdpbf16" => each(&|_, a, b, c, _| {
            let flush = |v: f32| if v.is_subnormal() { 0f32.copysign(v) } else { v };
            let wide = |v: u64, s: u32| flush(f32::from_bits((v >> s << 16) as u32));
            let mut sum = f32::from_bits(c as u32);
            for s in [16, 0] {
                let all = [(a >> s << 16) as u32, (b >> s << 16) as u32, sum.to_bits()];
                if let Some(n) = shape(4).nans(&mut Unit::default(), &all.map(|v| v as u64)) {
                    sum = f32::from_bits(n as u32);
                    continue;
                }
                let r = wide(a, s).mul_add(wide(b, s), flush(sum));
                sum = if r.is_nan() { f32::from_bits(0xffc0_0000) } else { flush(r) }
            }
            sum.to_bits() as u64
        }),
        "vcvtne2ps2bf16" => {
            let half = x.size / 4;
            Some(vector(2, 2 * half, |i| brain(if i < half { get(x.b, 4, i) } else { get(x.a, 4, i - half) } as u32)))
        }
        _ => None,
    }
}

/// Operands in the order in which a NaN among them is the result.
fn first_nan(order: &str, [a, b, c]: [u64; 3]) -> [u64; 3] {
    match order {
        "132" => [c, b, a],
        "213" => [a, c, b],
        _ => [a, b, c],
    }
}

/// m * 2^e in two steps, because some systems calculate `powi` of a very small exponent as 1 / infinity.
pub fn times_power(m: f64, e: i32) -> f64 {
    m * 2f64.powi(e / 2) * 2f64.powi(e - e / 2)
}

fn real(f: Shape, v: u64) -> f64 {
    match f.num(v) {
        Num::Inf(neg) => f64::INFINITY * if neg { -1.0 } else { 1.0 },
        Num::Fin(neg, m, e) => times_power(m as f64, e) * if neg { -1.0 } else { 1.0 },
        _ => f64::NAN,
    }
}

fn brain(v: u32) -> u64 {
    let f = f32::from_bits(v);
    if f.is_nan() {
        return (v >> 16 | 0x40) as u64;
    }
    if f.is_subnormal() || f == 0.0 {
        return (v >> 31 << 15) as u64;
    }
    let (Num::Fin(neg, m, e), b) = (shape(4).num(v as u64), Shape { bits: 16, frac: 7 }) else {
        return (v >> 16) as u64;
    };
    b.pack(&mut Unit::default(), neg, m, e, false)
}

fn scaled(f: Shape, u: &mut Unit, a: u64, b: u64) -> u64 {
    use Num::*;
    let neg = a & f.sign() != 0;
    if [a, b].iter().any(|v| f.num(*v) == Signaling) {
        u.seen |= IE
    }
    match (f.num(a), f.num(b)) {
        (Quiet, Inf(false)) => return f.inf(),
        (Quiet, Inf(true)) => return 0,
        (Quiet | Signaling, _) => return a | f.quiet(),
        (_, Quiet | Signaling) => return b | f.quiet(),
        (Inf(_), Inf(true)) | (Fin(_, 0, _), Inf(false)) => return f.invalid(u),
        _ => {}
    }
    // a denormal exponent is not mentioned
    if f.is_denormal(a) {
        u.seen |= DE
    }
    match f.num(b) {
        Inf(false) => return f.signed(neg, f.inf()),
        Inf(true) => return f.signed(neg, 0),
        _ => {}
    }
    match f.num(a) {
        Fin(_, 0, _) | Inf(_) => a,
        Fin(_, m, e) => f.pack(u, neg, m, e + real(f, b).floor().clamp(-1e4, 1e4) as i32, false),
        _ => unreachable!(),
    }
}

fn ranged(f: Shape, u: &mut Unit, a: u64, b: u64, imm: u8) -> u64 {
    for v in [a, b] {
        if f.num(v) == Num::Signaling {
            u.seen |= IE;
            return v | f.quiet();
        }
    }
    let absolute = |v: u64| v & !f.sign();
    // negative zero is below positive zero
    let below = |p: u64, q: u64| (real(f, p), p & f.sign() == 0) < (real(f, q), q & f.sign() == 0);
    let r = if f.is_nan(b) {
        a
    } else if f.is_nan(a) {
        b
    } else {
        if f.is_denormal(a) || f.is_denormal(b) {
            u.seen |= DE
        }
        match imm & 3 {
            0 if below(b, a) => b,
            1 if below(a, b) => b,
            2 if absolute(b) < absolute(a) => b,
            3 if absolute(b) > absolute(a) => b,
            // equal but for the sign
            2 if absolute(a) == absolute(b) => a | b & f.sign(),
            3 if absolute(a) == absolute(b) => a & (b | !f.sign()),
            _ => a,
        }
    };
    match imm >> 2 & 3 {
        0 => absolute(r) | a & f.sign(),
        1 => r,
        2 => absolute(r),
        _ => r | f.sign(),
    }
}

fn reduced(f: Shape, u: &mut Unit, v: u64, imm: u8) -> u64 {
    if let Some(n) = f.nans(u, &[v]) {
        return n;
    }
    u.seen &= !DE;
    let Num::Fin(neg, m, e) = f.num(v) else { return 0 };
    let mode = if imm & 4 != 0 { u.mode } else { imm & 3 };
    let near = f.places(&mut Unit { mode, seen: 0 }, v, imm);
    let Num::Fin(_, k, g) = f.num(near) else { unreachable!() };
    let exact = near == v;
    let zero = f.signed(mode == 1, 0);
    if exact {
        return zero;
    }
    if imm & 8 == 0 {
        u.seen |= PE
    }
    // both are multiples of the smaller unit, and rounding never crosses zero
    let low = e.min(g);
    if k == 0 {
        return f.pack(&mut Unit { mode, seen: 0 }, neg, m, e, false);
    }
    if g - low > 64 {
        return f.pack(&mut Unit { mode, seen: 0 }, !neg, (k << 64) - 1, g - 64, true);
    }
    let (p, q) = (m << (e - low), k << (g - low));
    let neg = neg != (q > p);
    f.pack(&mut Unit { mode, seen: 0 }, neg, p.abs_diff(q), low, false)
}

fn fixed(f: Shape, u: &mut Unit, a: u64, table: u32, old: u64, imm: u8) -> u64 {
    let neg = a & f.sign() != 0;
    let (token, flags) = match f.num(a) {
        Num::Quiet => (0, (0, 0)),
        Num::Signaling => (1, (0, 1 << 4)),
        Num::Fin(_, 0, _) => (2, (1, 2)),
        _ if a == f.one() => (3, (4, 8)),
        Num::Inf(true) => (4, (0, 1 << 5)),
        Num::Inf(false) => (5, (0, 1 << 7)),
        Num::Fin(true, ..) => (6, (0, 1 << 6)),
        _ => (7, (0, 0)),
    };
    if imm & flags.0 != 0 {
        u.seen |= ZE
    }
    if imm & flags.1 != 0 {
        u.seen |= IE
    }
    let from = |v: f64| if f.bits == 64 { v.to_bits() } else { (v as f32).to_bits() as u64 };
    match table >> (4 * token) & 15 {
        0 => old,
        1 => a,
        2 => a | f.inf() | f.quiet(),
        3 => f.nan(),
        4 => f.signed(true, f.inf()),
        5 => f.inf(),
        6 => f.signed(neg, f.inf()),
        7 => f.sign(),
        8 => 0,
        9 => from(-1.0),
        10 => from(1.0),
        11 => from(0.5),
        12 => from(90.0),
        13 => from(std::f64::consts::FRAC_PI_2),
        14 => f.inf() - 1,
        _ => f.signed(true, f.inf() - 1),
    }
}
