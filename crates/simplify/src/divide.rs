//! Division by constants, which compilers turn into a multiplication and shifts. The quotient is only
//! restored if it is the same for every dividend.

use crate::edit::{is, Edit, To};
use pretend_ssa::fold::signed;
use pretend_ssa::{Op, Ty, Val};

/// The divisor `d` for which `n * m / 2^p`, rounded down, is `n / d` for all `n` up to `most`. For
/// negative dividends the product is rounded away from 0 and then moved by 1, which allows the error
/// to reach the whole number.
fn divisor(m: u128, p: u32, most: u64, negative: bool) -> Option<(u64, u128)> {
    if p > 120 || m < 2 || m.is_power_of_two() {
        return None;
    }
    let one = 1u128 << p;
    let d = one.div_ceil(m);
    if d < 2 || d > most as u128 {
        return None;
    }
    let over = m.checked_mul(d)? - one;
    let small = |n: u128, most: u128| n.checked_mul(over).is_some_and(|x| x < most || negative && x == most);
    // the rounding error matters first for the largest dividend with the remainder d - 1
    let edge = most as u128 - (most as u128 + 1) % d;
    let fits = small(most as u128, one) || small(edge, one) && small(edge + d, 2 * one);
    fits.then_some((d as u64, over))
}

fn upper(e: &Edit, v: Val, op: Op) -> Option<(Val, u64)> {
    if let Some(x) = e.with(v, op) {
        return Some(x);
    }
    let ty = e.ty(v);
    let (p, k) = wide(e, v, op)?;
    (k == ty.bits() as u64).then_some(())?;
    let (x, m) = e.with(p, Op::Mul)?;
    let x = e.one(x, if op == Op::HighU { Op::Zext } else { Op::Sext }).filter(|x| e.ty(*x) == ty)?;
    let fits = if op == Op::HighU { m & !ty.mask() == 0 } else { signed(m & ty.mask(), ty) as u64 == m };
    (fits && e.ty(p) == Ty::I64).then_some((x, m & ty.mask()))
}

/// The narrow part of a wide value that starts at a bit.
fn wide(e: &Edit, v: Val, op: Op) -> Option<(Val, u64)> {
    let x = e.one(v, Op::Trunc)?;
    let (p, k) = e.with(x, Op::Shr).or(e.with(x, Op::Sar).filter(|_| op == Op::HighS))?;
    Some((p, k))
}

/// `a >> k`, where `a` holds a product.
pub fn high(e: &mut Edit, op: Op, a: Val, k: u64, ty: Ty) -> Option<To> {
    let w = ty.bits();
    if ty == Ty::I1 {
        return None;
    }
    if op == Op::Sar {
        let n = biased(e, a, k, ty)?;
        return e.is_k(Op::DivS, n, 1 << k);
    }
    let found = if let Some((x, m)) = upper(e, a, Op::HighU) {
        Some((x, m as u128, w + k as u32))
    } else if let Some((x, m)) = e.with(a, Op::Mul) {
        let fits = (e.may(x) as u128 * m as u128) >> w == 0;
        fits.then_some((x, m as u128, k as u32))
    } else {
        // (((x - t) >> 1) + t) >> s, for a factor with one bit more than the type
        let (p, q) = e.two(a, Op::Add)?;
        [(p, q), (q, p)].into_iter().find_map(|(h, t)| {
            let (x, m) = upper(e, t, Op::HighU)?;
            let (d, _) = e.with(h, Op::Shr).filter(|h| h.1 == 1)?;
            (e.two(d, Op::Sub)? == (x, t)).then_some((x, (1u128 << w) + m as u128, w + k as u32 + 1))
        })
    };
    let (x, m, p) = found?;
    let (d, _) = divisor(m, p, e.may(x), false)?;
    e.is_k(Op::DivU, x, d)
}

/// The upper half of a product that is a quotient without a shift.
pub fn whole(e: &mut Edit, a: Val, b: Val, ty: Ty) -> Option<To> {
    let (d, _) = divisor(e.con(b)? as u128, ty.bits(), e.may(a), false)?;
    e.is_k(Op::DivU, a, d)
}

/// `n` plus `2^k - 1` if it is negative, so that a shift rounds towards zero.
fn biased(e: &Edit, v: Val, k: u64, ty: Ty) -> Option<Val> {
    let w = ty.bits() as u64;
    if k == 0 || k > w - 2 {
        return None;
    }
    if let Some((p, q)) = e.two(v, Op::Add) {
        return [(p, q), (q, p)].into_iter().find(|(n, b)| is_bias(e, *n, *b, k, w)).map(|x| x.0);
    }
    if e.op(v) != Op::Select {
        return None;
    }
    let [c, a, b] = e.f.inst(v).a;
    let (x, y) = e.two(c, Op::Slt)?;
    let (n, more) = match (e.con(y), e.con(x)) {
        (Some(0), _) if x == b => (b, a),
        (_, Some(m)) if m == ty.mask() && y == a => (a, b),
        _ => return None,
    };
    (e.with(more, Op::Add)? == (n, (1 << k) - 1)).then_some(n)
}

fn is_bias(e: &Edit, n: Val, b: Val, k: u64, w: u64) -> bool {
    let sign = |v: Val| e.with(v, Op::Sar) == Some((n, w - 1));
    e.with(b, Op::Shr).is_some_and(|(s, c)| c == w - k && (sign(s) || k == 1 && s == n))
        || e.with(b, Op::And).is_some_and(|(s, m)| m == (1 << k) - 1 && sign(s))
}

/// A value that is `n * m / 2^p`, rounded down, for a signed `n`.
fn scaled(e: &Edit, v: Val) -> Option<(Val, i128, u32)> {
    let ty = e.ty(v);
    let w = ty.bits();
    if let Some((x, m)) = upper(e, v, Op::HighS) {
        return Some((x, signed(m, ty) as i128, w));
    }
    if let Some((p, q)) = e.two(v, Op::Add) {
        return [(p, q), (q, p)].into_iter().find_map(|(h, n)| {
            let (x, m) = upper(e, h, Op::HighS)?;
            // with a positive factor the sum overflows for large dividends
            let m = signed(m, ty) as i128;
            (x == n && m < 0).then_some((x, m + (1i128 << w), w))
        });
    }
    if let Some((x, k)) = e.with(v, Op::Sar).filter(|x| x.1 < w as u64 - 1) {
        let (n, m, p) = scaled(e, x)?;
        return Some((n, m, p + k as u32));
    }
    let (p, k) = wide(e, v, Op::HighS)?;
    let (x, m) = e.with(p, Op::Mul)?;
    let x = e.one(x, Op::Sext).filter(|x| e.ty(*x) == ty)?;
    let m = signed(m, e.ty(p)) as i128;
    let whole = k + w as u64 <= 64 || e.op(e.one(v, Op::Trunc)?) == Op::Sar;
    (e.ty(p) == Ty::I64 && whole && k < 64 && m > 0 && m <= 1 << k && m << (w - 1) < 1 << 63)
        .then_some((x, m, k as u32))
}

/// 1 or -1 if the value is that for a negative `n` and 0 otherwise.
fn sign(e: &Edit, v: Val, n: Val) -> Option<i32> {
    let w = e.ty(v).bits() as u64;
    let negative = |c: Val| e.with(c, Op::Slt) == Some((n, 0));
    let of = |x: Val| x == n || scaled(e, x).is_some_and(|s| s.0 == n && s.1 > 0);
    if let Some((x, _)) = e.with(v, Op::Shr).filter(|x| x.1 == w - 1) {
        return of(x).then_some(1);
    }
    if let Some((x, _)) = e.with(v, Op::Sar).filter(|x| x.1 == w - 1) {
        return of(x).then_some(-1);
    }
    if let Some(c) = e.one(v, Op::Zext) {
        return negative(c).then_some(1);
    }
    if let Some(c) = e.one(v, Op::Sext) {
        return negative(c).then_some(-1);
    }
    let (p, k) = wide(e, v, Op::HighU)?;
    let (x, m) = e.with(p, Op::Mul)?;
    let fits = k == 63 && signed(m, e.ty(p)) > 0 && m < 1 << 32 && e.ty(v) == Ty::I32;
    (fits && e.one(x, Op::Sext) == Some(n)).then_some(1)
}

fn by(e: &Edit, q: Val) -> Option<(Val, u64)> {
    let (n, m, p) = scaled(e, q)?;
    let most = 1u64 << (e.ty(q).bits() - 1);
    let m = u128::try_from(m).ok()?;
    let (d, over) = divisor(m, p, most, true)?;
    (over > 0 && d < most && divisor(m, p, most - 1, false)?.0 == d).then_some((n, d))
}

/// The quotient of a signed division is the shifted product plus 1 for a negative dividend.
pub fn sum(e: &mut Edit, a: Val, b: Val) -> Option<To> {
    for (q, s) in [(a, b), (b, a)] {
        if !matches!(e.op(s), Op::Shr | Op::Zext | Op::Trunc) {
            continue;
        }
        if let Some((n, d)) = by(e, q) {
            if sign(e, s, n) == Some(1) {
                return e.is_k(Op::DivS, n, d);
            }
        }
    }
    None
}

pub fn rest(e: &mut Edit, a: Val, b: Val, ty: Ty) -> Option<To> {
    if ty == Ty::I1 {
        return None;
    }
    if matches!(e.op(b), Op::Sar | Op::Sext) {
        if let Some((n, d)) = by(e, a) {
            if sign(e, b, n) == Some(-1) {
                return e.is_k(Op::DivS, n, d);
            }
        }
    }
    if matches!(e.op(a), Op::Sar | Op::Sext) {
        if let Some((n, d)) = by(e, b) {
            if sign(e, a, n) == Some(-1) {
                return e.is_k(Op::DivS, n, d.wrapping_neg());
            }
        }
    }
    let shifted = e.with(b, Op::Shl).filter(|x| x.1 < ty.bits() as u64).map(|x| (x.0, 1 << x.1));
    if let Some((q, d)) = e.with(b, Op::Mul).or(shifted) {
        for (div, rem) in [(Op::DivU, Op::RemU), (Op::DivS, Op::RemS)] {
            if e.with(q, div) == Some((a, d)) {
                return e.is_k(rem, a, d);
            }
        }
    }
    let w = ty.bits() as u64;
    if let Some((s, m)) = e.with(b, Op::And) {
        let k = m.trailing_zeros() as u64;
        if k < w && m == ty.mask() << k & ty.mask() && biased(e, s, k, ty) == Some(a) {
            return e.is_k(Op::RemS, a, 1 << k);
        }
    }
    if let Some((s, m)) = e.with(a, Op::And).filter(|x| x.1 & (x.1.wrapping_add(1)) == 0) {
        let k = m.count_ones() as u64;
        let (p, q) = e.two(s, Op::Add)?;
        for (n, t) in [(p, q), (q, p)] {
            if t == b && k > 0 && k < w - 1 && is_bias(e, n, t, k, w) {
                return e.is_k(Op::RemS, n, 1 << k);
            }
        }
    }
    None
}

pub fn rule(e: &mut Edit, op: Op, a: Val, b: Val, ty: Ty) -> Option<To> {
    if ty == Ty::I1 {
        return None;
    }
    let (is_signed, quotient) = (matches!(op, Op::DivS | Op::RemS), matches!(op, Op::DivU | Op::DivS));
    let plain = if quotient { Op::DivU } else { Op::RemU };
    if is_signed && e.positive(a) && e.positive(b) {
        return is(plain, &[a, b]);
    }
    let ext = if is_signed { Op::Sext } else { Op::Zext };
    let Some(k) = e.con(b) else {
        // the quotient of the lowest and -1 fits only the wide type
        let (x, y) = (e.one(a, Op::Zext)?, e.one(b, Op::Zext)?);
        if is_signed || e.ty(x) != e.ty(y) {
            return None;
        }
        let r = e.bin(op, x, y);
        return is(Op::Zext, &[r]);
    };
    if k == 0 {
        return None;
    }
    if let Some(x) = e.one(a, ext) {
        let t = e.ty(x);
        let n = k & t.mask();
        let back = if is_signed { signed(n, t) as u64 & ty.mask() } else { n };
        if back == k && t != Ty::I1 && !(is_signed && n == t.mask()) {
            let r = e.bin_k(op, x, n);
            return is(ext, &[r]);
        }
    }
    let m = ty.mask();
    match op {
        Op::RemS if k == 1 || k == m => return e.is_con(0),
        Op::RemS if signed(k, ty) < 0 && k != 1 << (ty.bits() - 1) => return e.is_k(op, a, k.wrapping_neg()),
        Op::DivU | Op::RemU if e.may(a) < k => return if quotient { e.is_con(0) } else { Some(To::Same(a)) },
        Op::DivU if k.is_power_of_two() => return e.is_k(Op::Shr, a, k.trailing_zeros() as u64),
        Op::RemU if k.is_power_of_two() => return e.is_k(Op::And, a, k - 1),
        Op::DivU => {
            let before = e.with(a, Op::DivU).or(e.with(a, Op::Shr).map(|x| (x.0, 1 << x.1.min(63))));
            if let Some((x, n)) = before.filter(|x| x.1 > 0) {
                let all = n as u128 * k as u128;
                return if all <= m as u128 { e.is_k(op, x, all as u64) } else { e.is_con(0) };
            }
        }
        _ => {}
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{simplify, Settings};
    use pretend_ssa::abi::Conv;
    use pretend_ssa::eval::{run, word};
    use pretend_ssa::random::Around;
    use pretend_ssa::{text, Build, End, Func, ENTRY};

    fn built(ty: Ty, make: impl Fn(&mut Build, Val) -> Val) -> String {
        let mut f = Func::new(0x1000, 64);
        f.abi = Conv::Win64.abi(&[ty], Some(ty));
        let n = f.new_param(ENTRY, ty);
        let v = make(&mut Build::new(&mut f, ENTRY), n);
        f.block_mut(ENTRY).end = End::Ret(vec![v]);
        let old = f.clone();
        simplify(&mut f, &Settings::default()).unwrap();
        for x in [0, 1, 2, 7, 1000, !0, !6, 1 << 31, (1 << 31) - 1, 1 << 63, (1 << 63) - 1, 0x1234_5678_9abc_def1] {
            let run = |f: &Func| run(f, &[word(x & ty.mask())], &mut Around::new(0, 64), 100);
            assert_eq!(run(&old), run(&f), "{x:#x}\n{}", text::print(&f))
        }
        text::print(&f)
    }

    /// The upper half of a product, for small types by a wider multiplication.
    fn upper_half(b: &mut Build, n: Val, m: u64, ty: Ty, op: Op) -> Val {
        if ty == Ty::I64 {
            return b.with(op, n, m);
        }
        let (n, m, shift) = if op == Op::HighU {
            (b.zext(n, Ty::I64), m, Op::Shr)
        } else {
            (b.sext(n, Ty::I64), signed(m, ty) as u64, Op::Sar)
        };
        let p = b.with(Op::Mul, n, m);
        let h = b.with(shift, p, ty.bits() as u64);
        b.trunc(h, ty)
    }

    fn unsigned(b: &mut Build, n: Val, d: u64, ty: Ty) -> Val {
        let w = ty.bits();
        let (m, s) = (w..2 * w)
            .map(|p| ((1u128 << p).div_ceil(d as u128), p - w))
            .find(|(m, s)| m * d as u128 - (1u128 << (s + w)) <= 1 << s)
            .unwrap();
        let low = m as u64 & ty.mask();
        if m >> w == 0 {
            let h = upper_half(b, n, low, ty, Op::HighU);
            return b.with(Op::Shr, h, s as u64);
        }
        let even = d.trailing_zeros();
        if even > 0 {
            let n = b.with(Op::Shr, n, even as u64);
            return unsigned_small(b, n, d >> even, even, ty);
        }
        let t = upper_half(b, n, low, ty, Op::HighU);
        let r = b.bin(Op::Sub, n, t);
        let r = b.with(Op::Shr, r, 1);
        let r = b.bin(Op::Add, r, t);
        b.with(Op::Shr, r, s as u64 - 1)
    }

    /// For a dividend with some upper bits that are 0.
    fn unsigned_small(b: &mut Build, n: Val, d: u64, zeros: u32, ty: Ty) -> Val {
        let w = ty.bits();
        let (m, s) = (w..2 * w)
            .map(|p| ((1u128 << p).div_ceil(d as u128), p - w))
            .find(|(m, s)| m * d as u128 - (1u128 << (s + w)) <= 1 << (s + zeros))
            .unwrap();
        let h = upper_half(b, n, m as u64, ty, Op::HighU);
        b.with(Op::Shr, h, s as u64)
    }

    fn signed_by(b: &mut Build, n: Val, d: u64, ty: Ty, from_dividend: bool) -> Val {
        let w = ty.bits();
        let (m, s) = (w..2 * w)
            .map(|p| ((1u128 << p) / d as u128 + 1, p - w))
            .find(|(m, s)| m * d as u128 - (1u128 << (s + w)) <= 1 << (s + 1))
            .unwrap();
        let mut h = upper_half(b, n, m as u64 & ty.mask(), ty, Op::HighS);
        if m >> (w - 1) != 0 {
            h = b.bin(Op::Add, h, n)
        }
        let q = b.with(Op::Sar, h, s as u64);
        let sign = b.with(Op::Shr, if from_dividend { n } else { q }, w as u64 - 1);
        b.bin(Op::Add, q, sign)
    }

    #[test]
    fn found_divisors_are_exact() {
        let mut found = 0;
        for most in [100u64, 127, 128, 200, 255] {
            for (m, p) in (2..700u128).flat_map(|m| (6..15).map(move |p| (m, p))) {
                if let Some((d, _)) = divisor(m, p, most, false) {
                    found += 1;
                    (0..=most).for_each(|n| assert_eq!((n as u128 * m >> p) as u64, n / d, "{n} {m} {p}"))
                }
                if let Some((d, over)) = divisor(m, p, most, true).filter(|x| x.1 > 0) {
                    let away = |n: u64| (n as u128 * m).div_ceil(1 << p) as u64;
                    (1..=most).for_each(|n| assert_eq!(away(n) - 1, n / d, "{n} {m} {p} {over}"))
                }
            }
        }
        assert!(found > 100)
    }

    #[test]
    fn every_divisor_comes_back() {
        let list = (3..130).chain([255, 641, 1000, 3600, 10_000, 86_400, 1_000_000, 0x7fff_ffff]);
        let mut missed = vec![];
        for d in list.filter(|d: &u64| !d.is_power_of_two()) {
            for ty in [Ty::I32, Ty::I64] {
                let mut see = |what: &str, op: &str, all: String| {
                    let has = |k: u64| all.contains(&format!("con {k:#x} "));
                    if !all.contains(&format!("= {op} ")) || !has(d) || all.contains("mul") || all.contains("high") {
                        missed.push(format!("{what} {} {d}\n{all}", text::name_of(ty)))
                    }
                };
                see("unsigned", "divu", built(ty, |b, n| unsigned(b, n, d, ty)));
                see("signed", "divs", built(ty, |b, n| signed_by(b, n, d, ty, true)));
                see("signed", "divs", built(ty, |b, n| signed_by(b, n, d, ty, false)));
                see("rest", "remu", {
                    built(ty, |b, n| {
                        let q = unsigned(b, n, d, ty);
                        let p = b.with(Op::Mul, q, d);
                        b.bin(Op::Sub, n, p)
                    })
                })
            }
        }
        assert!(missed.is_empty(), "{} missed\n{}", missed.len(), missed.join("\n"))
    }

    /// `n * (1 + m / 2^w)` does not fit for large dividends, so it is no quotient of them.
    #[test]
    fn sums_that_overflow_are_no_division() {
        for (ty, third) in [(Ty::I32, 0x5555_5556), (Ty::I64, 0x5555_5555_5555_5556)] {
            for (m, from_dividend) in [(third, true), (third, false), (2, true), (2, false)] {
                let all = built(ty, |b, n| {
                    let h = upper_half(b, n, m, ty, Op::HighS);
                    let h = b.bin(Op::Add, h, n);
                    let q = b.with(Op::Sar, h, 2);
                    let sign = b.with(Op::Shr, if from_dividend { n } else { q }, ty.bits() as u64 - 1);
                    b.bin(Op::Add, q, sign)
                });
                assert!(!all.contains("= divs "), "{m:#x}\n{all}")
            }
        }
    }

    #[test]
    fn powers_of_two_with_a_sign() {
        for (k, op) in [(1, "divs"), (3, "divs"), (31, "divs"), (4, "rems")] {
            let all = built(Ty::I32, |b, n| {
                let s = b.with(Op::Sar, n, 31);
                let s = b.with(Op::Shr, s, 32 - k);
                let t = b.bin(Op::Add, n, s);
                if op == "divs" {
                    return b.with(Op::Sar, t, k);
                }
                let t = b.with(Op::And, t, (1 << k) - 1);
                b.bin(Op::Sub, t, s)
            });
            // the lowest number is the only one that 2^31 divides
            assert_eq!(all.contains(&format!("= {op} ")), k != 31, "{k}\n{all}")
        }
    }
}
