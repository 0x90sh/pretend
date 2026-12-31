//! Decimal numbers in memory: packed has two digits per byte with the sign in the last four bits,
//! zoned one digit per byte with the sign in the upper half of the last one.

use super::*;

const BAD_DIGIT: Fault = data(0);

#[derive(Clone, Copy, Default)]
struct Dec {
    neg: bool,
    v: u128,
}

fn is_minus(sign: u8) -> bool {
    sign == 0xb || sign == 0xd
}

fn unpack(b: &[u8]) -> Res<Dec> {
    let mut v = 0u128;
    let (last, all) = b.split_last().unwrap();
    for b in all {
        if b >> 4 > 9 || b & 15 > 9 {
            return Err(BAD_DIGIT);
        }
        v = v * 100 + ((b >> 4) * 10 + (b & 15)) as u128
    }
    if last >> 4 > 9 || last & 15 < 10 {
        return Err(BAD_DIGIT);
    }
    Ok(Dec { neg: is_minus(last & 15), v: v * 10 + (last >> 4) as u128 })
}

fn pack(d: Dec, n: usize) -> [u8; 16] {
    let mut b = [0; 16];
    let mut v = d.v;
    for i in (0..n).rev() {
        let low = if i == n - 1 {
            0xc | d.neg as u8
        } else {
            let x = (v % 10) as u8;
            v /= 10;
            x
        };
        b[i] = (v % 10) as u8 * 16 | low;
        v /= 10
    }
    b
}

const fn ten(n: u32) -> u128 {
    10u128.pow(n)
}

fn sign_cc(d: Dec) -> u64 {
    if d.v == 0 {
        0
    } else {
        2 - d.neg as u64
    }
}

fn put_number(c: &mut Cpu, at: u64, n: usize, d: Dec) -> Res {
    let room = ten(2 * n as u32 - 1);
    let over = d.v >= room;
    let mut r = Dec { v: d.v % room, ..d };
    if r.v == 0 && !over {
        r.neg = false
    }
    if over && c.regs.mode & DECIMAL != 0 {
        return Err(DECIMAL_OVERFLOW);
    }
    c.write(at, &pack(r, n)[..n])?;
    set_cc(&mut c.regs, if over { 3 } else { sign_cc(r) });
    Ok(())
}

fn get_number(c: &mut Cpu, at: u64, n: usize) -> Res<Dec> {
    let mut b = [0; 16];
    c.read(at, &mut b[..n])?;
    unpack(&b[..n])
}

struct Two {
    op: u8,
    n1: usize,
    n2: usize,
    to: u64,
    from: u64,
}

fn two_imm(i: I) -> i64 {
    (i.b(0, 8) | i.b(8, 4) << 8 | i.b(12, 4) << 12 | i.b(20, 12) << 16) as i64 | (i.b(36, 12) as i64) << 28
}

fn one_length(v: i64) -> usize {
    (v >> 4 & 0xf0 | v >> 12 & 15) as usize + 1
}

fn two_of(c: &Cpu, o: &Op) -> Two {
    let v = o.imm;
    let n = |s: u32| (v >> s & 15) as usize + 1;
    Two { op: v as u8, n1: n(8), n2: n(12), to: place(c, o.a, v >> 16 & 0xfff), from: place(c, o.b, v >> 28 & 0xfff) }
}

pub unsafe fn decimal_op(c: &mut Cpu, o: &Op) -> bool {
    let t = two_of(c, o);
    let r = calculate(c, &t);
    end(c, r)
}

fn calculate(c: &mut Cpu, t: &Two) -> Res {
    if matches!(t.op, 0xfc | 0xfd) && (t.n2 > 8 || t.n2 >= t.n1) {
        return Err(SPEC);
    }
    let b = get_number(c, t.from, t.n2);
    if t.op == 0xf8 {
        return put_number(c, t.to, t.n1, b?);
    }
    let a = get_number(c, t.to, t.n1);
    let (a, b) = match (a, b) {
        // access faults take priority over data exceptions
        (Err(f @ Fault::Page { .. }), _) | (_, Err(f)) | (Err(f), _) => return Err(f),
        (Ok(a), Ok(b)) => (a, b),
    };
    match t.op {
        0xf9 => {
            let (x, y) = (signed(a), signed(b));
            set_cc(&mut c.regs, if x == y { 0 } else { 1 + (x > y) as u64 });
            Ok(())
        }
        0xfa | 0xfb => {
            let s = if t.op == 0xfa { signed(a) + signed(b) } else { signed(a) - signed(b) };
            put_number(c, t.to, t.n1, Dec { neg: s < 0, v: s.unsigned_abs() })
        }
        0xfc => {
            if a.v >= ten(2 * (t.n1 - t.n2) as u32 - 1) {
                return Err(BAD_DIGIT);
            }
            c.write(t.to, &pack(Dec { neg: a.neg != b.neg, v: a.v * b.v }, t.n1)[..t.n1])
        }
        _ => {
            let n = t.n1 - t.n2;
            if b.v == 0 || a.v / b.v >= ten(2 * n as u32 - 1) {
                return Err(DECIMAL_DIVIDE);
            }
            let mut r = [0; 16];
            r[..n].copy_from_slice(&pack(Dec { neg: a.neg != b.neg, v: a.v / b.v }, n)[..n]);
            r[n..t.n1].copy_from_slice(&pack(Dec { neg: a.neg, v: a.v % b.v }, t.n2)[..t.n2]);
            c.write(t.to, &r[..t.n1])
        }
    }
}

fn signed(d: Dec) -> i128 {
    if d.neg {
        -(d.v as i128)
    } else {
        d.v as i128
    }
}

pub unsafe fn shift_decimal(c: &mut Cpu, o: &Op) -> bool {
    let v = o.imm;
    let at = place(c, o.a, v >> 16 & 0xfff);
    let by = (c.regs.r[o.b as usize].wrapping_add((v >> 28 & 0xfff) as u64) as i64) << 58 >> 58;
    let r = shift_digits(c, at, (v & 15) as usize + 1, by, (v >> 8 & 15) as u128);
    end(c, r)
}

fn shift_digits(c: &mut Cpu, at: u64, n: usize, by: i64, round: u128) -> Res {
    let d = get_number(c, at, n)?;
    if round > 9 {
        return Err(BAD_DIGIT);
    }
    let v = match by {
        0 => d.v,
        1.. => {
            let (room, by) = (ten(2 * n as u32 - 1), by as u32);
            let stay = if by > 2 * n as u32 - 1 { 1 } else { room / ten(by) };
            let lost = d.v >= stay;
            let v = if by > 2 * n as u32 - 1 { 0 } else { d.v % stay * ten(by) };
            if lost {
                v + room
            } else {
                v
            }
        }
        _ => {
            let by = by.unsigned_abs() as u32;
            if by > 32 {
                0
            } else {
                (d.v / ten(by - 1) + round) / 10
            }
        }
    };
    put_number(c, at, n, Dec { v, ..d })
}

pub unsafe fn zoned(c: &mut Cpu, o: &Op) -> bool {
    let t = two_of(c, o);
    let n = one_length(o.imm);
    let r = match t.op {
        0xf1..=0xf3 => reorder(c, &t),
        0xe1 | 0xe9 => from_text(c, &t, n),
        _ => to_text(c, &t, n),
    };
    end(c, r)
}

fn reorder(c: &mut Cpu, t: &Two) -> Res {
    let (mut x, mut y) = ([0u8; 16], [0u8; 16]);
    c.read(t.from, &mut y[..t.n2])?;
    // processed from right to left byte by byte, so that overlapping operands behave as on the
    // processor
    let shift = t.to.wrapping_sub(t.from) as i64;
    let src = |y: &[u8; 16], k: usize| if k < t.n2 { y[t.n2 - 1 - k] } else { 0 };
    let mut kept = 0;
    for i in 0..t.n1 {
        let b = match t.op {
            0xf1 if i == 0 => {
                let mut old = [0];
                c.read(t.to.wrapping_add(t.n1 as u64 - 1), &mut old)?;
                kept = src(&y, 0);
                kept << 4 | old[0] & 15
            }
            0xf1 => {
                let new = src(&y, i);
                let b = new << 4 | kept >> 4;
                kept = new;
                b
            }
            0xf2 if i == 0 => src(&y, 0).rotate_left(4),
            0xf2 => src(&y, 2 * i) << 4 | src(&y, 2 * i - 1) & 15,
            _ if i == 0 => src(&y, 0).rotate_left(4),
            _ if i & 1 == 1 => {
                kept = src(&y, i.div_ceil(2));
                0xf0 | kept & 15
            }
            _ => 0xf0 | kept >> 4,
        };
        let to = t.n1 - 1 - i;
        x[to] = b;
        let at = to as i64 + shift;
        if (0..t.n2 as i64).contains(&at) {
            y[at as usize] = b
        }
    }
    c.write(t.to, &x[..t.n1])
}

fn from_text(c: &mut Cpu, t: &Two, n: usize) -> Res {
    let size = if t.op == 0xe1 { 2 } else { 1 };
    if n > 32 * size || n % size != 0 {
        return Err(SPEC);
    }
    let mut y = [0; 64];
    c.read(t.from, &mut y[..n])?;
    let digit = |k: usize| if k * size < n { y[n - 1 - k * size] & 15 } else { 0 };
    let mut x = [0; 16];
    for i in 0..16 {
        x[15 - i] = if i == 0 { digit(0) << 4 | 0xc } else { digit(2 * i) << 4 | digit(2 * i - 1) }
    }
    c.write(t.to, &x)
}

fn to_text(c: &mut Cpu, t: &Two, n: usize) -> Res {
    let size = if t.op == 0xe2 { 2 } else { 1 };
    if n > 32 * size || n % size != 0 {
        return Err(SPEC);
    }
    let mut y = [0; 16];
    c.read(t.from, &mut y)?;
    let mut x = [0; 64];
    for i in 0..n / size {
        let k = i + 1;
        x[n - 1 - i * size] = 0x30 | if k < 32 { y[15 - k / 2] >> (4 * (k & 1)) & 15 } else { 0 }
    }
    c.write(t.to, &x[..n])?;
    let sign = y[15] & 15;
    set_cc(&mut c.regs, if sign < 10 { 3 } else { is_minus(sign) as u64 });
    Ok(())
}

pub unsafe fn test_decimal(c: &mut Cpu, o: &Op) -> bool {
    let at = place(c, o.a, o.imm >> 16 & 0xfff);
    let n = (o.imm >> 8 & 15) as usize + 1;
    let mut b = [0; 16];
    if let Err(f) = c.read(at, &mut b[..n]) {
        return fail(c, f);
    }
    let bad = b[..n - 1].iter().any(|b| b >> 4 > 9 || b & 15 > 9) || b[n - 1] >> 4 > 9;
    set_cc(&mut c.regs, (bad as u64) << 1 | (b[n - 1] & 15 < 10) as u64);
    end(c, Ok(()))
}

pub unsafe fn edit(c: &mut Cpu, o: &Op) -> bool {
    let (to, from) = (place(c, o.a, o.imm >> 16 & 0xfff), place(c, o.b, o.imm >> 28 & 0xfff));
    let r = fill_pattern(c, to, from, one_length(o.imm), o.imm as u8 == 0xdf);
    end(c, r)
}

fn fill_pattern(c: &mut Cpu, to: u64, mut from: u64, n: usize, mark: bool) -> Res {
    let mut p = [0; 256];
    c.read(to, &mut p[..n])?;
    let fill = p[0];
    let (mut on, mut any) = (false, false);
    let mut wait: Option<u8> = None;
    let mut first = None;
    for i in 0..n {
        match p[i] {
            sel @ (0x20 | 0x21) => {
                let mut sign = 0;
                let d = match wait.take() {
                    Some(b) => b,
                    None => {
                        let b = read_num(c, from, 1)? as u8;
                        from = from.wrapping_add(1) & mask_of(c);
                        if b >> 4 > 9 {
                            return Err(BAD_DIGIT);
                        }
                        if b & 15 > 9 {
                            sign = b & 15
                        } else {
                            wait = Some(b & 15)
                        }
                        b >> 4
                    }
                };
                let was_on = on;
                if d != 0 {
                    (any, on) = (true, true);
                }
                if !was_on && d != 0 {
                    first = Some(i)
                }
                p[i] = if was_on || d != 0 { 0xf0 | d } else { fill };
                if sel == 0x21 {
                    on = true
                }
                if sign != 0 && !is_minus(sign) {
                    on = false
                }
            }
            0x22 => {
                (on, any) = (false, false);
                p[i] = fill
            }
            _ if !on && i > 0 => p[i] = fill,
            _ => {}
        }
    }
    c.write(to, &p[..n])?;
    if let Some(i) = first.filter(|_| mark) {
        let m = mask_of(c);
        let keep = if m == 0x7fff_ffff { 0xffff_ffff } else { m };
        let r1 = &mut c.regs.r[1];
        *r1 = *r1 & !keep | to.wrapping_add(i as u64) & m
    }
    set_cc(
        &mut c.regs,
        if !any {
            0
        } else if on {
            1
        } else {
            2
        },
    );
    Ok(())
}

pub unsafe fn to_decimal(c: &mut Cpu, o: &Op) -> bool {
    let v = c.regs.r[o.d as usize];
    let v = if o.imm == 4 { v as i32 as i64 } else { v as i64 };
    let n = 2 * o.imm as usize;
    let at = address(c, o.a);
    let r = c.write(at, &pack(Dec { neg: v < 0, v: v.unsigned_abs() as u128 }, n)[..n]);
    end(c, r)
}

pub unsafe fn to_binary(c: &mut Cpu, o: &Op) -> bool {
    let at = address(c, o.a);
    let d = match get_number(c, at, 2 * o.imm as usize) {
        Ok(d) => signed(d),
        Err(f) => return fail(c, f),
    };
    let fits = if o.imm == 4 { i32::try_from(d).is_ok() } else { i64::try_from(d).is_ok() };
    if !fits {
        return fail(c, Fault::Divide);
    }
    let r = &mut c.regs.r[o.d as usize];
    if o.imm == 4 {
        put_low(r, d as u32)
    } else {
        *r = d as u64
    }
    end(c, Ok(()))
}

pub(super) fn decimal_number(l: &mut Lifter, r: u8, e: Ea, store: bool, sz: i64) -> Done {
    let at = l.whole(e, TA);
    big(l, if store { F::to_decimal } else { F::to_binary }, r, at, ZERO, sz)
}

pub(super) fn decimal(l: &mut Lifter, i: I) -> Done {
    let f = match i.b(0, 8) {
        0xde | 0xdf => F::edit,
        0xe1 | 0xe2 | 0xe9 | 0xea | 0xf1..=0xf3 => F::zoned,
        0xf8..=0xfd => F::decimal_op,
        0xf0 => {
            let d = two_imm(i) as u64 >> 16 << 16 | (i.b(8, 4) | i.b(12, 4) << 8) as u64;
            return big(l, F::shift_decimal, ZERO, zr(i.b(16, 4)), zr(i.b(32, 4)), d as i64);
        }
        0xeb => {
            let v = (i.b(8, 4) << 8 | i.b(20, 12) << 16) as i64;
            return big(l, F::test_decimal, ZERO, zr(i.b(16, 4)), ZERO, v);
        }
        _ => return invalid(l),
    };
    big(l, f, ZERO, zr(i.b(16, 4)), zr(i.b(32, 4)), two_imm(i))
}
