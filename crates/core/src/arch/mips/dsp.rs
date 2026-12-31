//! The DSP module, revisions 1 and 2, for 32 and 64 bit: packed fractional and integer arithmetic
//! with saturation and four accumulators.
//!
//! One helper covers a whole group of instructions, and `imm` holds the opcode within the group as
//! in the manual.

use super::*;
use cp0::{acc, set_acc, DSPC};

const ADD_OVER: u32 = 20;
const MUL_OVER: u32 = 21;
const SHIFT_OVER: u32 = 22;
const EXTRACT_OVER: u32 = 23;
const CARRY: u64 = 1 << 13;
const FAILED: u64 = 1 << 14;
const COMPARED: u32 = 24;

fn on(l: &mut Lifter) -> bool {
    if l.mode & own::DSP == 0 {
        l.raise(why::NO_DSP);
        return false;
    }
    true
}

fn sg(v: u64, n: u32) -> i64 {
    ((v << (64 - n)) as i64) >> (64 - n)
}

fn low(n: u32) -> u64 {
    if n >= 64 {
        !0
    } else {
        (1 << n) - 1
    }
}

fn parts(sz: u8, n: u32, a: u64, b: u64, mut f: impl FnMut(u64, u64) -> u64) -> u64 {
    let m = low(n);
    (0..sz as u32 * 8 / n).map(|i| (f(a >> (i * n) & m, b >> (i * n) & m) & m) << (i * n)).sum()
}

fn part(v: u64, n: u32, i: u32) -> u64 {
    v >> (i * n) & low(n)
}

fn clamp(v: i128, n: u32, over: &mut bool) -> u64 {
    let most = (1i128 << (n - 1)) - 1;
    let r = v.clamp(-most - 1, most);
    *over |= r != v;
    r as u64 & low(n)
}

/// The doubled product of two fractions. Only the product of the two smallest values overflows.
fn fraction(x: i64, y: i64, n: u32, over: &mut bool) -> i128 {
    let least = -(1i64 << (n - 1));
    if x == least && y == least {
        *over = true;
        return (1i128 << (2 * n - 1)) - 1;
    }
    (x as i128 * y as i128) << 1
}

unsafe fn flag(c: &mut Cpu, bit: u32, on: bool) {
    if on {
        c.regs.sys[DSPC] |= 1 << bit
    }
}

unsafe fn give(c: &mut Cpu, o: &Op, v: u64) -> bool {
    reg!(c, o.d) = if c.regs.bits == 32 {
        v as u32 as u64
    } else if o.sz == 4 {
        v as u32 as i32 as i64 as u64
    } else {
        v
    };
    false
}

const G10: u32 = 0;
const G11: u32 = 32;
const G18: u32 = 64;

pub unsafe fn d_two(c: &mut Cpu, o: &Op) -> bool {
    let (a, b, sz) = (reg!(c, o.a), reg!(c, o.b), o.sz);
    let k = o.imm as u32;
    let mut over = false;
    let mut bit = ADD_OVER;
    let r = match k {
        0 | 1 | 4 | 5 | 8 | 9 | 0xc | 0xd => {
            let n = if k & 8 == 0 { 8 } else { 16 };
            parts(sz, n, a, b, |x, y| {
                let v = if k & 1 == 0 { x + y } else { x.wrapping_sub(y) };
                let out = v >> n != 0;
                over |= out;
                if out && k & 4 != 0 {
                    if k & 1 == 0 {
                        !0
                    } else {
                        0
                    }
                } else {
                    v
                }
            })
        }
        0xa | 0xb | 0xe | 0xf | 0x12 | 0x13 | 0x16 | 0x17 => {
            let n = if k & 16 == 0 { 16 } else { 32 };
            parts(sz, n, a, b, |x, y| {
                let (x, y) = (sg(x, n), sg(y, n));
                let v = if k & 1 == 0 { x + y } else { x - y };
                let s = clamp(v as i128, n, &mut over);
                if k & 4 != 0 {
                    s
                } else {
                    v as u64
                }
            })
        }
        6 | 7 => {
            bit = MUL_OVER;
            let (half, mut r) = (sz as u32 / 2, 0);
            for i in 0..half {
                let v = part(a, 8, i + if k == 6 { half } else { 0 }) * part(b, 16, i);
                over |= v > 0xffff;
                r |= v.min(0xffff) << (16 * i)
            }
            r
        }
        0x10 => {
            let v = a as u32 as u64 + b as u32 as u64;
            let d = &mut c.regs.sys[DSPC];
            *d = *d & !CARRY | (v >> 32) << 13;
            v
        }
        0x11 => {
            let v = sg(a, 32) + sg(b, 32) + (c.regs.sys[DSPC] >> 13 & 1) as i64;
            clamp(v as i128, 32, &mut over);
            v as u64
        }
        MODSUB => {
            if a == 0 {
                b >> 8 & 0xffff
            } else {
                a.wrapping_sub(b & 0xff)
            }
        }
        0x14 => (0..sz as u32).map(|i| part(a, 8, i)).sum(),
        0x1c | 0x1d => {
            bit = MUL_OVER;
            let (half, mut r) = (sz as u32 / 4, 0);
            for i in 0..half {
                let j = i + if k == 0x1c { half } else { 0 };
                let v = fraction(sg(part(a, 16, j), 16), sg(part(b, 16, j), 16), 16, &mut over);
                r |= (v as u64 & 0xffff_ffff) << (32 * i)
            }
            r
        }
        0x1e | 0x1f => {
            bit = MUL_OVER;
            parts(sz, 16, a, b, |x, y| {
                let mut full = false;
                let v = fraction(sg(x, 16), sg(y, 16), 16, &mut full);
                over |= full;
                if full {
                    0x7fff
                } else {
                    (v + if k == 0x1f { 0x8000 } else { 0 } >> 16) as u64
                }
            })
        }
        _ if (G11..G18).contains(&k) => {
            bit = SHIFT_OVER;
            let half = sz as u32 * 4;
            let mut take = |v: u64| match k - G11 {
                0xc => shrink(v, half, 16, |v| v >> 8),
                0xd => shrink(v, half, 16, |v| v),
                0xf => shrink(v, half, 16, |v| {
                    let s = sg(v, 16);
                    over |= !(0..=0x7f80).contains(&s);
                    if s < 0 {
                        0
                    } else if s > 0x7f80 {
                        0xff
                    } else {
                        v >> 7
                    }
                }),
                0x14 => shrink(v, half, 32, |v| v >> 16),
                0x15 => shrink(v, half, 32, |v| clamp(sg(v, 32) as i128 + 0x8000, 32, &mut over) >> 16),
                LOW_HALVES => shrink(v, half, 32, |v| v),
                _ => v >> 32,
            };
            match k - G11 {
                0xe => a << half | (b & low(2 * half)) >> half,
                _ => {
                    let hi = take(a);
                    hi << half | take(b)
                }
            }
        }
        _ => {
            let k = k - G18;
            match k {
                0..=3 => parts(sz, 8, a, b, |x, y| {
                    (if k & 1 == 0 { x + y } else { x.wrapping_sub(y) }).wrapping_add(k as u64 >> 1) >> 1
                }),
                8..=11 | 16..=19 => {
                    let n = if k & 16 == 0 { 16 } else { 32 };
                    parts(sz, n, a, b, |x, y| {
                        let (x, y) = (sg(x, n), sg(y, n));
                        ((if k & 1 == 0 { x + y } else { x - y }) + (k as i64 >> 1 & 1) >> 1) as u64
                    })
                }
                0xc | 0xe => {
                    bit = MUL_OVER;
                    parts(sz, 16, a, b, |x, y| {
                        let v = sg(x, 16) * sg(y, 16);
                        let s = clamp(v as i128, 16, &mut over);
                        if k == 0xe {
                            s
                        } else {
                            v as u64
                        }
                    })
                }
                _ => {
                    bit = MUL_OVER;
                    let v = fraction(sg(a, 32), sg(b, 32), 32, &mut over);
                    if over {
                        0x7fff_ffff
                    } else {
                        (v + if k == 0x17 { 1i128 << 31 } else { 0 } >> 32) as u64
                    }
                }
            }
        }
    };
    flag(c, bit, over);
    give(c, o, r)
}

const MODSUB: u32 = 0x20 + 0x1f;

fn shrink(v: u64, half: u32, n: u32, mut f: impl FnMut(u64) -> u64) -> u64 {
    (0..2 * half / n).map(|i| (f(part(v, n, i)) & low(n / 2)) << (i * n / 2)).sum()
}

pub unsafe fn d_one(c: &mut Cpu, o: &Op) -> bool {
    let (b, sz, k) = (reg!(c, o.b), o.sz, o.imm as u32);
    let bytes = sz as u32;
    let mut over = false;
    let pick = |i: u32| match k & 3 {
        0 => i + bytes / 2,
        1 => i,
        2 => 2 * i + 1,
        _ => 2 * i,
    };
    let r = match k {
        1 | 9 | 0x11 => {
            let n = 8 << (k >> 3);
            parts(sz, n, b, 0, |x, _| clamp(sg(x, n).unsigned_abs() as i128, n, &mut over))
        }
        3 => parts(sz, 8, 0, 0, |_, _| b),
        0xb => parts(sz, 16, 0, 0, |_, _| b),
        0x13 => parts(sz, 32, 0, 0, |_, _| b),
        4..=7 | 0x1c..=0x1f => {
            let up = if k < 16 { 7 } else { 0 };
            (0..bytes / 2).map(|i| part(b, 8, pick(i)) << up << (16 * i)).sum()
        }
        0xc..=0xf if sz == 8 => {
            (0..2).map(|i| part(b, 16, [i + 2, i, 2 * i + 1, 2 * i][k as usize & 3]) << 16 << (32 * i)).sum()
        }
        0xc => b >> 16 << 16,
        0xd => b << 16,
        0x14 => b >> 32 << 32,
        0x15 => b << 32,
        _ => (b as u16).reverse_bits() as u64,
    };
    flag(c, ADD_OVER, over);
    give(c, o, r)
}

pub unsafe fn d_shift(c: &mut Cpu, o: &Op) -> bool {
    let (b, sz, k) = (reg!(c, o.b), o.sz, o.imm as u32);
    let n: u32 = match k {
        0..=7 => 8,
        8..=15 | 0x19 | 0x1b => 16,
        _ => 32,
    };
    let s = reg!(c, o.a) as u32 & (n - 1);
    let mut over = false;
    let r = parts(sz, n, 0, b, |_, x| match k {
        0 | 2 => {
            over |= x << s >> n != 0;
            x << s
        }
        1 | 3 | 0x19 | 0x1b => x >> s,
        4 | 6 | 9 | 0xb | 0x11 | 0x13 => (sg(x, n) >> s) as u64,
        5 | 7 | 0xd | 0xf | 0x15 | 0x17 => (if s == 0 { sg(x, n) } else { (sg(x, n) >> (s - 1)) + 1 >> 1 }) as u64,
        _ => {
            let r = clamp((sg(x, n) as i128) << s, n, &mut over);
            if k & 4 != 0 {
                r
            } else {
                x << s
            }
        }
    });
    flag(c, SHIFT_OVER, over);
    give(c, o, r)
}

/// Compares packed values. imm: bits 0 and 1 equal, less, less or equal, bits 2 and 3 element size,
/// bit 4: write the result to d, bit 5: also to DSPControl.
pub unsafe fn d_cmp(c: &mut Cpu, o: &Op) -> bool {
    let (a, b, k) = (reg!(c, o.a), reg!(c, o.b), o.imm as u32);
    let n = 8 << (k >> 2 & 3);
    let count = o.sz as u32 * 8 / n;
    let test = |i: u32| {
        let (x, y) = (part(a, n, i), part(b, n, i));
        let (x, y) = if n == 8 { (x as i64, y as i64) } else { (sg(x, n), sg(y, n)) };
        match k & 3 {
            0 => x == y,
            1 => x < y,
            _ => x <= y,
        }
    };
    let r: u64 = (0..count).map(|i| (test(i) as u64) << i).sum();
    reg!(c, o.d) = r;
    if k & 32 != 0 {
        let d = &mut c.regs.sys[DSPC];
        *d = *d & !(low(count) << COMPARED) | r << COMPARED
    }
    false
}

pub unsafe fn d_control(c: &mut Cpu, o: &Op) -> bool {
    let (a, k) = (reg!(c, o.a), o.imm >> 8);
    let wide = c.regs.bits == 64;
    let mask: u64 = {
        let pos = if wide { 0x7f } else { 0x3f };
        let all = [pos, 0x1f80, CARRY, 0xff_0000, if wide { 0xff00_0000 } else { 0xf00_0000 }, FAILED];
        all.iter().enumerate().map(|(i, m)| if k >> i & 1 == 1 { *m } else { 0 }).sum()
    };
    let v = c.regs.sys[DSPC];
    let r = match o.imm & 7 {
        0 => {
            let (b, n, ask) = (reg!(c, o.b), k as u32, v >> COMPARED);
            let mut i = 0;
            parts(o.sz, n, a, b, |x, y| {
                i += 1;
                if ask >> (i - 1) & 1 == 1 {
                    x
                } else {
                    y
                }
            })
        }
        1 => v & mask,
        2 => {
            c.regs.sys[DSPC] = v & !mask | a & mask;
            return false;
        }
        _ => (v & 0x7f >= k as u64) as u64,
    };
    give(c, o, r)
}

pub unsafe fn d_insv(c: &mut Cpu, o: &Op) -> bool {
    let v = c.regs.sys[DSPC];
    let (pos, n) = (v as u32 & if o.sz == 8 { 0x7f } else { 0x1f }, (v >> 7 & 0x3f) as u32);
    let (a, d) = (reg!(c, o.a), reg!(c, o.d));
    let all = o.sz as u32 * 8;
    if n == 0 {
        return false;
    }
    let r = if pos + n > all {
        d
    } else {
        let m = low(n) << pos;
        d & !m | a << pos & m
    };
    give(c, o, r)
}

unsafe fn sum_of(c: &Cpu, n: usize) -> i64 {
    let (h, l) = acc(&c.regs, n);
    (h << 32 | l as u32 as u64) as i64
}

unsafe fn put_sum(c: &mut Cpu, n: usize, v: i64) {
    set_acc(&mut c.regs, n, (v >> 32) as u64, v as i32 as i64 as u64)
}

pub unsafe fn d_acc(c: &mut Cpu, o: &Op) -> bool {
    let (a, b, k, n) = (reg!(c, o.a), reg!(c, o.b), o.imm as u32 & 255, o.imm as usize >> 8);
    let old = sum_of(c, n);
    let h = |v: u64, i: u32| sg(part(v, 16, i), 16);
    let mut over = false;
    let new = match k {
        0 | 1 | 2 | 8 | 9 => {
            let x = (k >> 3) & 1;
            let (p, q) = (h(a, 1) * h(b, 1 - x), h(a, 0) * h(b, x));
            match k {
                0 | 8 => old.wrapping_add(p + q),
                2 => old.wrapping_add(p - q),
                _ => old.wrapping_sub(p + q),
            }
        }
        3 | 7 | 0xb | 0xf => {
            let from = if k & 4 == 0 { 2 } else { 0 };
            let p = (0..2).map(|i| part(a, 8, from + i) * part(b, 8, from + i)).sum::<u64>() as i64;
            if k & 8 == 0 {
                old.wrapping_add(p)
            } else {
                old.wrapping_sub(p)
            }
        }
        4 | 5 | 6 | 0x18..=0x1b => {
            let x = (k >> 4) & 1;
            let p = fraction(h(a, 1), h(b, 1 - x), 16, &mut over) as i64;
            let q = fraction(h(a, 0), h(b, x), 16, &mut over) as i64;
            let v = match k {
                6 => old.wrapping_add(p - q),
                _ if k & 1 == 0 => old.wrapping_add(p + q),
                _ => old.wrapping_sub(p + q),
            };
            if k >= 0x1a {
                sg(clamp(v as i128, 32, &mut over), 32)
            } else {
                v
            }
        }
        0xc | 0xd => {
            let p = fraction(sg(a, 32), sg(b, 32), 32, &mut over);
            clamp(if k == 0xc { old as i128 + p } else { old as i128 - p }, 64, &mut over) as i64
        }
        _ => {
            let i = (k & 2 == 0) as u32;
            let v = old.wrapping_add(fraction(h(a, i), h(b, i), 16, &mut over) as i64);
            // the accumulator is treated as a 33-bit value here
            if k & 4 == 0 {
                sg(clamp(sg(v as u64, 33) as i128, 32, &mut over), 32)
            } else {
                v
            }
        }
    };
    put_sum(c, n, new);
    flag(c, 16 + n as u32, over);
    false
}

mod m {
    pub const MULT: u32 = 0;
    pub const MULTU: u32 = 1;
    pub const MADD: u32 = 2;
    pub const MADDU: u32 = 3;
    pub const MSUB: u32 = 4;
    pub const MSUBU: u32 = 5;
    pub const TO_HI: u32 = 6;
    pub const TO_LO: u32 = 7;
    pub const TO_BOTH: u32 = 8;
    pub const SHIFT: u32 = 9;
}

pub unsafe fn d_mul(c: &mut Cpu, o: &Op) -> bool {
    let (a, b, k, n) = (reg!(c, o.a), reg!(c, o.b), o.imm as u32 & 255, o.imm as usize >> 8);
    let (hi, lo) = acc(&c.regs, n);
    let p = if k & 1 == 0 { sg(a, 32).wrapping_mul(sg(b, 32)) } else { (a as u32 as u64 * b as u32 as u64) as i64 };
    let old = sum_of(c, n);
    match k {
        m::MULT | m::MULTU => put_sum(c, n, p),
        m::MADD | m::MADDU => put_sum(c, n, old.wrapping_add(p)),
        m::MSUB | m::MSUBU => put_sum(c, n, old.wrapping_sub(p)),
        m::TO_HI => set_acc(&mut c.regs, n, a, lo),
        m::TO_LO => set_acc(&mut c.regs, n, hi, a),
        m::TO_BOTH => {
            set_acc(&mut c.regs, n, lo as i32 as i64 as u64, a as i32 as i64 as u64);
            let d = &mut c.regs.sys[DSPC];
            let m = if c.regs.bits == 64 { 0x7f } else { 0x3f };
            *d = *d & !m | (*d + 32) & m
        }
        _ => {
            let s = sg(a, 6);
            if s == 0 {
                return false;
            }
            put_sum(c, n, if s >= 0 { (old as u64 >> s) as i64 } else { old << -s })
        }
    }
    false
}

pub unsafe fn d_extract(c: &mut Cpu, o: &Op) -> bool {
    let (s, k, n) = (reg!(c, o.b), o.imm as u32 & 255, o.imm as usize >> 8);
    let (hi, lo) = acc(&c.regs, n);
    let v = sum_of(c, n);
    let s = s as u32 & 31;
    let r = match k {
        0x20 => hi,
        0x21 => lo,
        2 | 3 | 0xa | 0xb => {
            let ctl = c.regs.sys[DSPC];
            let pos = ctl as i32 & 0x7f;
            let from = pos - s as i32 - 1;
            if from < -1 || pos > 63 {
                c.regs.sys[DSPC] |= FAILED;
                0
            } else {
                let mut new = ctl & !FAILED;
                if k & 8 != 0 {
                    new = new & !0x7f | from as u64 & if c.regs.bits == 64 { 0x7f } else { 0x3f }
                }
                c.regs.sys[DSPC] = new;
                v as u64 >> (from + 1) & low(s + 1)
            }
        }
        0xe | 0xf => {
            let mut over = false;
            let r = clamp((v >> s) as i128, 16, &mut over);
            flag(c, EXTRACT_OVER, over);
            sg(r, 16) as u64
        }
        _ => {
            let t = (v as i128) << 1 >> s;
            let fits =
                |t: i128| (t >> 32) as i64 & 0x1_ffff_ffff == 0 || (t >> 32) as i64 & 0x1_ffff_ffff == 0x1_ffff_ffff;
            let up = t + 1;
            let over = !fits(t) || !fits(up);
            flag(c, EXTRACT_OVER, over);
            match k {
                0 | 1 => (t >> 1) as u64,
                4 | 5 => (up >> 1) as u64,
                _ if fits(up) => (up >> 1) as u64,
                _ => {
                    if t >> 64 & 1 == 0 {
                        0x7fff_ffff
                    } else {
                        0x8000_0000
                    }
                }
            }
        }
    };
    if k >= 0x20 || matches!(k, 2 | 3 | 0xa | 0xb) {
        reg!(c, o.d) = r;
        return false;
    }
    give(c, o, r)
}

pub unsafe fn d_wide(c: &mut Cpu, o: &Op) -> bool {
    let (a, b, k, n) = (reg!(c, o.a), reg!(c, o.b), o.imm as u32 & 255, o.imm as usize >> 8);
    let (hi, lo) = acc(&c.regs, n);
    let old = ((hi as u128) << 64 | lo as u128) as i128;
    let h = |v: u64, i: u32| sg(part(v, 16, i), 16);
    let w = |v: u64, i: u32| sg(part(v, 32, i), 32);
    let mut over = false;
    let mut half = |i: u32| fraction(h(a, i), h(b, i), 16, &mut over);
    let sum = match k {
        0 | 1 => (0..4).map(|i| h(a, i) * h(b, i)).sum::<i64>() as i128,
        3 | 7 | 0xb | 0xf => {
            let from = if k & 4 == 0 { 4 } else { 0 };
            (from..from + 4).map(|i| part(a, 8, i) * part(b, 8, i)).sum::<u64>() as i128
        }
        4 | 5 => (0..4).map(&mut half).sum(),
        6 => half(3) - half(2) + half(1) - half(0),
        0x10..=0x17 => half(3 - (k & 3)),
        0xc | 0xd => fraction(w(a, 1), w(b, 1), 32, &mut over) + fraction(w(a, 0), w(b, 0), 32, &mut over),
        0xe => fraction(w(a, 1), w(b, 1), 32, &mut over) - fraction(w(a, 0), w(b, 0), 32, &mut over),
        0x1c | 0x1e => fraction(w(a, (k == 0x1c) as u32), w(b, (k == 0x1c) as u32), 32, &mut over),
        0x19 | 0x1b => w(a, 1) as i128 * w(b, 1) as i128 + w(a, 0) as i128 * w(b, 0) as i128,
        _ => part(a, 32, 1) as i128 * part(b, 32, 1) as i128 + part(a, 32, 0) as i128 * part(b, 32, 0) as i128,
    };
    let new =
        if matches!(k, 1 | 5 | 0xb | 0xd | 0xf | 0x1b | 0x1f) { old.wrapping_sub(sum) } else { old.wrapping_add(sum) };
    let new = match k {
        0x10..=0x13 => sg(clamp(sg(new as u64, 33) as i128, 32, &mut over), 32) as i128,
        0xc | 0xd => {
            let (mut out, one) = (false, new << 63 >> 63);
            let r = clamp(one, 64, &mut out) as i64 as i128;
            over |= out;
            if out {
                r
            } else {
                new
            }
        }
        _ => new,
    };
    set_acc(&mut c.regs, n, (new >> 64) as u64, new as u64);
    flag(c, 16 + n as u32, over);
    false
}

pub unsafe fn d_extract_wide(c: &mut Cpu, o: &Op) -> bool {
    let (a, k, n) = (reg!(c, o.a), o.imm as u32 & 255, o.imm as usize >> 8);
    let (hi, lo) = acc(&c.regs, n);
    let v = ((hi as u128) << 64 | lo as u128) as i128;
    let ctl = c.regs.sys[DSPC];
    let mut over = false;
    let r = match k {
        0x1f => {
            set_acc(&mut c.regs, n, lo, a);
            c.regs.sys[DSPC] = ctl & !0x7f | (ctl + 64) & 0x7f;
            return false;
        }
        0x1a | 0x1b => {
            let s = sg(a, 7);
            let new = if s >= 0 { (v as u128 >> s) as i128 } else { v << -s };
            set_acc(&mut c.regs, n, (new >> 64) as u64, new as u64);
            return false;
        }
        2 | 3 | 0xa | 0xb => {
            let (size, pos) = (a as u32 & 63, ctl as i32 & 0x7f);
            let from = pos - size as i32 - 1;
            if from < -1 {
                c.regs.sys[DSPC] |= FAILED;
                0
            } else {
                let new = ctl & !FAILED;
                c.regs.sys[DSPC] = if k & 8 != 0 { new & !0x7f | from as u64 & 0x7f } else { new };
                (v as u128 >> (from + 1)) as u64 & low(size + 1)
            }
        }
        _ => {
            let s = a as u32 & 63;
            let (t, half) = (v >> s, if s == 0 { 0 } else { v >> (s - 1) & 1 });
            let size = if k & 0xe == 0xe {
                16
            } else if k & 0x10 != 0 {
                64
            } else {
                32
            };
            match k & 0xe {
                0xe => sg(clamp(t, 16, &mut over), 16) as u64,
                how => {
                    let up = clamp(t + half, size, &mut over);
                    clamp(t, size, &mut over);
                    match how {
                        0 => t as u64,
                        4 => (t + half) as u64,
                        _ => up,
                    }
                }
            }
        }
    };
    flag(c, EXTRACT_OVER, over);
    reg!(c, o.d) = if matches!(k, 0 | 1 | 4..=7) { r as i32 as i64 as u64 } else { r };
    false
}

pub fn move_acc(l: &mut Lifter, w: u32) -> Done {
    if !on(l) {
        return Done::Break;
    }
    if w & 1 == 0 {
        l.call_big(
            F::d_extract.number(),
            wr(w >> 11 & 31),
            ZERO,
            ZERO,
            (w as i64 >> 21 & 3) << 8 | 0x20 | (w as i64 >> 1 & 1),
        )
        .sz = 4;
    } else {
        let k = if w & 2 == 0 { m::TO_HI } else { m::TO_LO };
        l.call_big(F::d_mul.number(), ZERO, rd(w >> 21 & 31), ZERO, (w as i64 >> 11 & 3) << 8 | k as i64);
    }
    Done::Next
}

pub fn other_thread(l: &mut Lifter, to: bool, own: u32, n: u32) -> Done {
    if !on(l) {
        return Done::Break;
    }
    let ac = (n as i64 >> 2) << 8;
    match (to, n) {
        (true, 16) => {
            _ = l.call(
                F::d_control.number(),
                arg::of(arg::NO, arg::R, arg::NO, arg::NO),
                ZERO,
                rd(own),
                ZERO,
                63 << 8 | 2,
            )
        }
        (false, 16) => {
            l.call(
                F::d_control.number(),
                arg::of(arg::R, arg::NO, arg::NO, arg::NO),
                wr(own),
                ZERO,
                ZERO,
                63 << 8 | 1,
            )
            .sz = 4
        }
        (true, _) => {
            _ = l.call_big(
                F::d_mul.number(),
                ZERO,
                rd(own),
                ZERO,
                ac | if n & 1 == 1 { m::TO_HI } else { m::TO_LO } as i64,
            )
        }
        (false, _) => l.call_big(F::d_extract.number(), wr(own), ZERO, ZERO, ac | 0x20 | (n as i64 & 1 ^ 1)).sz = 4,
    }
    Done::Next
}

pub fn mult_acc(l: &mut Lifter, w: u32) -> Done {
    if !on(l) {
        return Done::Break;
    }
    let k = match (w >> 26, w & 63) {
        (0, 0x18) => m::MULT,
        (0, 0x19) => m::MULTU,
        (0x1c, 0) => m::MADD,
        (0x1c, 1) => m::MADDU,
        (0x1c, 4) => m::MSUB,
        (0x1c, 5) => m::MSUBU,
        _ => return invalid(l),
    };
    products(l, k, w >> 11 & 3, rd(w >> 21 & 31), rd(w >> 16 & 31));
    Done::Next
}

fn products(l: &mut Lifter, k: u32, ac: u32, a: u8, b: u8) {
    l.call_big(F::d_mul.number(), ZERO, a, b, (ac as i64) << 8 | k as i64);
}

pub fn branch_pos(l: &mut Lifter, p: &Place, n: u32, to: u64) -> Done {
    if n > l.bits {
        return invalid(l);
    }
    if !on(l) {
        return Done::Break;
    }
    if l.slot {
        return invalid(l);
    }
    l.call(F::d_control.number(), arg::of(arg::R, arg::NO, arg::NO, arg::NO), COND, ZERO, ZERO, (n as i64) << 8 | 3);
    jump(l, p, Some(COND), to, How::Slot, Flow::Jump, false)
}

pub fn dsp(l: &mut Lifter, w: u32) -> Done {
    let (s, t, d, k, f) = (w >> 21 & 31, w >> 16 & 31, w >> 11 & 31, w >> 6 & 31, w & 63);
    let wide = matches!(f, 0xd | 0x14..=0x17 | 0x34 | 0x35 | 0x3c);
    if !matches!(f, 0xa | 0xc | 0xd | 0x10..=0x18 | 0x30 | 0x31 | 0x34 | 0x35 | 0x38 | 0x3c) || wide && l.word() == 4 {
        return invalid(l);
    }
    if !on(l) {
        return Done::Break;
    }
    group(
        l,
        f & !if f >= 0x30 {
            4
        } else if f == 0xd {
            1
        } else if wide {
            4
        } else {
            0
        },
        k,
        [s, t, d],
        wide,
    )
}

pub fn group(l: &mut Lifter, f: u32, k: u32, [s, t, d]: [u32; 3], wide: bool) -> Done {
    let (a, b, to) = (rd(s), rd(t), wr(d));
    let sz = if wide { 8 } else { 4 };
    let two = |l: &mut Lifter, k: u32| l.call(F::d_two.number(), RRR, to, a, b, k as i64).sz = sz;
    match f {
        0xa => {
            let (n, signed) = match k {
                0 => (4, true),
                4 => (2, true),
                6 => (1, false),
                8 if l.word() == 8 => (8, false),
                _ => return invalid(l),
            };
            l.op(K::Lea, l.bits as u8 / 8, TA, a, b);
            load(l, n, signed, to, TA, 0)
        }
        0xc => {
            if d != 0 || k != 0 {
                return invalid(l);
            }
            l.op(K::Mov, 8, T0, b, ZERO);
            l.call(F::d_insv.number(), arg::of(arg::R, arg::R, arg::R, arg::NO), T0, a, T0, 0).sz = sz;
            l.op(K::Mov, l.bits as u8 / 8, wr(t), T0, ZERO);
        }
        0x10 => match k {
            0x18..=0x1b if wide => two(l, G18 + (k & 3)),
            2 | 3 | 0x15 | 0x18..=0x1b => return invalid(l),
            0x12 if !wide => l.call(F::d_two.number(), RRR, to, a, b, MODSUB as i64).sz = l.word(),
            0x10 | 0x11 | 0x13 | 0x1e if (k == 0x13) != wide || k == 0x1e && wide => return invalid(l),
            0x14 if t != 0 => return invalid(l),
            _ => two(l, G10 + k),
        },
        0x11 => {
            let how = match k {
                0..=2 | 8..=10 => 32,
                0x10..=0x12 if wide => 32,
                4..=6 => 16,
                0x18..=0x1a => 48,
                _ => 0,
            };
            if how != 0 {
                let size = if how == 32 { k >> 3 } else { 0 };
                if how == 32 && d != 0 {
                    return invalid(l);
                }
                let (to, wants) = if how & 16 != 0 { (to, arg::R) } else { (ZERO, arg::NO) };
                l.call(
                    F::d_cmp.number(),
                    arg::of(wants, arg::R, arg::R, arg::NO),
                    to,
                    a,
                    b,
                    (k & 3 | size << 2 | how) as i64,
                )
                .sz = sz;
                return Done::Next;
            }
            match k {
                3 | 0xb | 0x13 => {
                    let n = 8 << (k >> 3);
                    if n == 32 && !wide {
                        return invalid(l);
                    }
                    l.call(F::d_control.number(), RRR, to, a, b, n << 8).sz = sz
                }
                0xc..=0xf | 0x14 | 0x15 => two(l, G11 + k),
                0x1c if wide => two(l, G11 + k),
                0x1e | 0x1f => {
                    let r = (k & 1) as i64;
                    l.movi(T0, d as u64);
                    for (x, v) in [(T1, b), (T2, a)] {
                        l.call(F::d_shift.number(), RRR, x, T0, v, 0x11 + 4 * r).sz = sz
                    }
                    l.call(F::d_two.number(), RRR, wr(t), T1, T2, (G11 + LOW_HALVES) as i64).sz = sz
                }
                _ => return invalid(l),
            }
        }
        0x12 => match k {
            2 | 0xa | 0x12 => {
                let v = s << 5 | t;
                let (n, v) = if k == 2 {
                    (8, v as u64 & 255)
                } else {
                    (if k == 0xa { 16 } else { 32 }, sg(v as u64, 10) as u64)
                };
                if n == 32 && !wide {
                    return invalid(l);
                }
                let v = parts(sz, n, 0, 0, |_, _| v);
                let v = if wide { v } else { cut(l, v as u32 as i32 as i64 as u64) };
                l.movi(to, v)
            }
            0 | 8 | 0x10 | 0x16..=0x1a => return invalid(l),
            0x13..=0x15 | 0xe | 0xf if !wide => return invalid(l),
            0x1b if wide => return invalid(l),
            _ if s != 0 => return invalid(l),
            _ => l.call(F::d_one.number(), arg::of(arg::R, arg::NO, arg::R, arg::NO), to, ZERO, b, k as i64).sz = sz,
        },
        0x13 => {
            let by_reg = matches!(k, 2 | 3 | 6 | 7 | 0xa | 0xb | 0xe | 0xf | 0x12 | 0x13 | 0x16 | 0x17 | 0x1b);
            if k >= 0x18 && k != 0x19 && k != 0x1b || matches!(k, 0x10..=0x13) && !wide {
                return invalid(l);
            }
            if !by_reg {
                l.movi(T0, s as u64)
            }
            l.call(F::d_shift.number(), RRR, to, if by_reg { a } else { T0 }, b, k as i64).sz = sz
        }
        0x18 => {
            if matches!(k, 4..=7 | 0xd | 0xf | 0x14 | 0x15 | 0x18..) {
                return invalid(l);
            }
            two(l, G18 + k)
        }
        0x30 => {
            if matches!(k, 0xa | 0xe | 0x11 | 0x13 | 0x15 | 0x17 | 0x1c..) && !wide {
                return invalid(l);
            }
            if wide && matches!(k, 2 | 8..=0xa | 0x18 | 0x1a) {
                return invalid(l);
            }
            l.call_big(if wide { F::d_wide } else { F::d_acc }.number(), ZERO, a, b, (d as i64 & 3) << 8 | k as i64);
        }
        0x31 => {
            if wide {
                return join(l, k, d, [a, b, wr(t)]);
            }
            let n = if k == 0x10 { (d & 3) * 8 } else { d };
            match k {
                0 | 0x10 => {
                    if n == 0 || k == 0x10 && d & 1 == 0 {
                        w32(l, wr(t), b);
                        return Done::Next;
                    }
                    l.opi(K::Shl, 4, T0, b, n as i64);
                    if k == 0 {
                        l.opi(K::And, 4, T1, a, low(n) as i64);
                    } else {
                        l.opi(K::Shr, 4, T1, a, 32 - n as i64);
                    }
                }
                1 => {
                    if n == 0 {
                        w32(l, wr(t), b);
                        return Done::Next;
                    }
                    l.opi(K::Shr, 4, T0, b, n as i64);
                    l.opi(K::Shl, 4, T1, a, 32 - n as i64);
                }
                _ => return invalid(l),
            }
            l.op(K::Or, 4, T0, T0, T1);
            w32(l, wr(t), T0)
        }
        0x38 => {
            if wide {
                if !matches!(k, 0..=7 | 0xa | 0xb | 0xe..=0x11 | 0x14..=0x17 | 0x1a | 0x1b | 0x1f) {
                    return invalid(l);
                }
                let by = if k == 0x1f || k & 1 == 1 { a } else { T0 };
                if by == T0 {
                    l.movi(T0, if k == 0x1a { s << 2 | t >> 3 } else { s } as u64)
                }
                l.call_big(
                    F::d_extract_wide.number(),
                    if k >= 0x1a { ZERO } else { wr(t) },
                    by,
                    ZERO,
                    (d as i64 & 3) << 8 | k as i64,
                );
                return Done::Next;
            }
            match k {
                0..=7 | 0xa | 0xb | 0xe | 0xf => {
                    let mut by = a;
                    if k & 1 == 0 {
                        l.movi(T0, s as u64);
                        by = T0
                    }
                    l.call_big(F::d_extract.number(), wr(t), ZERO, by, (d as i64 & 3) << 8 | k as i64).sz = 4
                }
                0x12 => {
                    l.call(
                        F::d_control.number(),
                        arg::of(arg::R, arg::NO, arg::NO, arg::NO),
                        to,
                        ZERO,
                        ZERO,
                        (((s << 5 | t) & 63) as i64) << 8 | 1,
                    )
                    .sz = 4
                }
                0x13 => {
                    _ = l.call(
                        F::d_control.number(),
                        arg::of(arg::NO, arg::R, arg::NO, arg::NO),
                        ZERO,
                        a,
                        ZERO,
                        (((t << 5 | d) & 63) as i64) << 8 | 2,
                    )
                }
                0x1a | 0x1b | 0x1f => {
                    let mut by = a;
                    if k == 0x1a {
                        l.movi(T0, (s << 1 | t >> 4) as u64);
                        by = T0
                    }
                    products(l, if k == 0x1f { m::TO_BOTH } else { m::SHIFT }, d & 3, by, ZERO)
                }
                _ => return invalid(l),
            }
        }
        _ => return invalid(l),
    }
    Done::Next
}

fn join(l: &mut Lifter, k: u32, n: u32, [a, b, to]: [u8; 3]) -> Done {
    let n = match k {
        0 | 1 => n,
        3 => n + 32,
        0x10 if matches!(n & 7, 0 | 2 | 4) => 0,
        0x10 => (n & 7) * 8,
        _ => return invalid(l),
    } as i64;
    if n == 0 {
        return Done::Next;
    }
    let (keep, fill) = if matches!(k, 1 | 3) { (K::Shr, K::Shl) } else { (K::Shl, K::Shr) };
    if k == 0 {
        l.opi(K::Shl, 8, T1, a, 64 - n);
        l.opi(K::Shr, 8, T1, T1, 64 - n);
    } else {
        l.opi(fill, 8, T1, a, 64 - n);
    }
    l.opi(keep, 8, T0, b, n);
    l.op(K::Or, 8, to, T0, T1);
    Done::Next
}

const LOW_HALVES: u32 = 0x1d;
