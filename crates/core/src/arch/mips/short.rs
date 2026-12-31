//! MIPS16e, after "The MIPS16e Application-Specific Extension to the MIPS32 Architecture". The
//! 64-bit instructions are not implemented.

use super::{micro::SMALL, *};

const T: u8 = gpr(24);
const FROM: u8 = X0 + 5;

pub fn one(l: &mut Lifter, at: u64, n: usize) -> (u8, Done) {
    if n < 2 {
        return (2, Done::NoRule);
    }
    let h = half(l, 0);
    let long = matches!(h >> 11, 0b11110 | 0b00011);
    let size = if long { 4 } else { 2 };
    if n < size as usize {
        return (size, Done::NoRule);
    }
    let next = cut(l, at.wrapping_add(size as u64));
    let p = Place { at, next, after: cut(l, next.wrapping_add(2)), shift: 1 };
    if h >> 11 == 0b00011 {
        let index = (h & 31) << 21 | (h >> 5 & 31) << 16 | half(l, 1);
        let to = p.next & !0xfff_ffff | (index as u64) << 2 | (h >> 10 & 1 ^ 1) as u64;
        if l.slot {
            return (4, invalid(l));
        }
        l.movi(wr(31), p.after);
        l.movi(FROM, at.wrapping_add(2));
        return (4, jump(l, &p, None, to, How::Slot, Flow::Call, false));
    }
    let ext = long.then_some(h);
    let h = if long { half(l, 1) } else { h };
    (size, word(l, &p, h, ext))
}

fn frame(l: &mut Lifter, h: u32, ext: Option<u32>) -> Done {
    let save = h & 0x80 != 0;
    let mut size = h & 15;
    if let Some(e) = ext {
        size |= e & 0xf0
    } else if size == 0 {
        size = 16
    }
    let size = 8 * size as i64;
    let (more, args) = ext.map_or((0, 0), |e| (e >> 8 & 7, e & 15));
    let (given, kept) = match args {
        0..=3 => (0, args),
        4..=6 => (1, args - 4),
        8 | 9 => (2, args - 8),
        11 => (0, 4),
        12 => (3, 0),
        14 => (4, 0),
        _ => return invalid(l),
    };
    let mut list = vec![];
    if h & 0x40 != 0 {
        list.push(31)
    }
    if more == 7 {
        list.push(30)
    }
    list.extend((18..18 + more.min(6)).rev());
    if h & 0x10 != 0 {
        list.push(17)
    }
    if h & 0x20 != 0 {
        list.push(16)
    }
    list.extend((8 - kept..8).rev());
    let word = l.word();
    let sp = rd(29);
    if !list.is_empty() || save && given != 0 {
        l.check_aligned(sp, 4)
    }
    let top = if save { 0 } else { size };
    if save {
        for i in 0..given {
            l.write(4, rd(4 + i), sp, 4 * i as i64, T4)
        }
    }
    for (i, &r) in list.iter().enumerate() {
        let at = top - 4 * (i as i64 + 1);
        if save {
            l.write(4, rd(r), sp, at, T4)
        } else {
            l.read(4, true, wr(r), sp, at)
        }
    }
    add_imm(l, word, wr(29), sp, if save { -size } else { size });
    Done::Next
}

fn word(l: &mut Lifter, p: &Place, h: u32, ext: Option<u32>) -> Done {
    let (x, y, z) = (SMALL[h as usize >> 8 & 7], SMALL[h as usize >> 5 & 7], SMALL[h as usize >> 2 & 7]);
    let (a, b) = (rd(x), rd(y));
    let word = l.word();
    let op = h >> 11;
    let wide = ext.map(|e| ((e & 31) << 11 | e & 0x7e0 | h & 31) as u16);
    let by8 = |n: i64| wide.map_or((h & 255) as i64 * n, |v| v as i16 as i64);
    let by5 = |n: i64| wide.map_or((h & 31) as i64 * n, |v| v as i16 as i64);
    let signed8 = |n: i64| wide.map_or(sx(h, 8) * n, |v| v as i16 as i64);
    let far = |l: &Lifter, off: i64| cut(l, p.next.wrapping_add((wide.map_or(off, |v| v as i16 as i64) << 1) as u64));
    match op {
        0 => add_imm(l, 4, wr(x), rd(29), by8(4)),
        1 | 0x16 => {
            // in a delay slot, pc-relative addresses are based on the jump
            if l.slot {
                l.opi(K::And, word, T0, FROM, !3);
            } else {
                l.movi(T0, p.at & !3)
            }
            if op == 1 {
                add_imm(l, 4, wr(x), T0, by8(4))
            } else {
                load(l, 4, true, wr(x), T0, by8(4))
            }
        }
        2 => {
            let to = far(l, sx(h, 11));
            return jump(l, p, None, to, How::Compact, Flow::Jump, false);
        }
        4 | 5 => {
            let to = far(l, sx(h, 8));
            l.is(op as u8, word, COND, a, ZERO);
            return jump(l, p, Some(COND), to, How::Compact, Flow::Jump, false);
        }
        6 => {
            let n = match ext {
                Some(e) => e >> 6 & 31,
                None if h >> 2 & 7 == 0 => 8,
                None => h >> 2 & 7,
            };
            let k = match h & 3 {
                0 => K::Shl,
                2 => K::Shr,
                3 => K::Sar,
                _ if word == 8 => return Done::NoRule,
                _ => return invalid(l),
            };
            alu32i(l, k, wr(x), b, n as i64)
        }
        8 if h & 16 == 0 => {
            let n = ext.map_or(sx(h, 4), |e| sx((e & 15) << 11 | e & 0x7f0 | h & 15, 15));
            add_imm(l, 4, wr(y), a, n)
        }
        9 => add_imm(l, 4, wr(x), a, signed8(1)),
        0xa => l.is_imm(12, word, T, a, by8(1)),
        0xb => l.is_imm(2, word, T, a, by8(1)),
        0xc => match h >> 8 & 7 {
            k @ (0 | 1) => {
                let to = far(l, sx(h, 8));
                l.is(4 + k as u8, word, COND, T, ZERO);
                return jump(l, p, Some(COND), to, How::Compact, Flow::Jump, false);
            }
            2 => store(l, 4, rd(31), rd(29), by8(4)),
            3 => add_imm(l, word, wr(29), rd(29), signed8(8)),
            4 => return frame(l, h, ext),
            5 => _ = l.op(K::Mov, word, wr(h >> 5 & 7 | h & 0x18), rd(SMALL[h as usize & 7]), ZERO),
            7 => _ = l.op(K::Mov, word, wr(y), rd(h & 31), ZERO),
            _ => return invalid(l),
        },
        0xd => l.movi(wr(x), wide.map_or(h as u64 & 255, |v| v as u64)),
        0xe => _ = l.opi(K::Xor, word, T, a, wide.map_or(h as i64 & 255, |v| v as i64)),
        0x10 => load(l, 1, true, wr(y), a, by5(1)),
        0x11 => load(l, 2, true, wr(y), a, by5(2)),
        0x12 => load(l, 4, true, wr(x), rd(29), by8(4)),
        0x13 => load(l, 4, true, wr(y), a, by5(4)),
        0x14 => load(l, 1, false, wr(y), a, by5(1)),
        0x15 => load(l, 2, false, wr(y), a, by5(2)),
        0x18 => store(l, 1, b, a, by5(1)),
        0x19 => store(l, 2, b, a, by5(2)),
        0x1a => store(l, 4, a, rd(29), by8(4)),
        0x1b => store(l, 4, b, a, by5(4)),
        0x1c if h & 1 == 1 => alu32(l, if h & 2 == 0 { K::Add } else { K::Sub }, wr(z), a, b),
        0x1d => return two(l, p, h, x, y),
        _ => {
            return if matches!(op, 7 | 8 | 0xf | 0x17 | 0x1c | 0x1f) && word == 8 { Done::NoRule } else { invalid(l) }
        }
    }
    Done::Next
}

fn two(l: &mut Lifter, p: &Place, h: u32, x: u32, y: u32) -> Done {
    let (a, b) = (rd(x), rd(y));
    let word = l.word();
    let stop = |n: u8| Done::End(Term::Out(Out::Int(n), p.next), Flow::Jump);
    match h & 31 {
        0 => {
            let k = h >> 5 & 7;
            let how = if k & 4 == 0 { How::Slot } else { How::Compact };
            if k & 4 == 0 {
                l.movi(FROM, p.at)
            }
            return match k & 3 {
                0 => jump_reg(l, a, 0, None, how, Flow::Jump),
                1 if h >> 8 & 7 == 0 => jump_reg(l, rd(31), 0, None, how, Flow::Ret),
                2 => jump_reg(l, a, 0, Some((31, if k & 4 == 0 { p.after } else { p.next })), how, Flow::Call),
                _ => invalid(l),
            };
        }
        1 => return stop(1),
        5 => return stop(3),
        2 => l.is(12, word, T, a, b),
        3 => l.is(2, word, T, a, b),
        4 => alu32(l, K::Shl, wr(y), b, a),
        6 => alu32(l, K::Shr, wr(y), b, a),
        7 => alu32(l, K::Sar, wr(y), b, a),
        0xa => _ = l.op(K::Xor, word, T, a, b),
        0xb => alu32(l, K::Sub, wr(x), ZERO, b),
        0xc => _ = l.op(K::And, word, wr(x), a, b),
        0xd => _ = l.op(K::Or, word, wr(x), a, b),
        0xe => _ = l.op(K::Xor, word, wr(x), a, b),
        0xf => _ = l.op(K::Not, word, wr(x), b, ZERO),
        0x10 | 0x12 => _ = l.op(K::Mov, word, wr(x), if h & 2 == 0 { HI } else { LO }, ZERO),
        0x11 => match h >> 5 & 7 {
            k @ (0 | 1 | 4 | 5) => l.extend(1 << (k & 1), k & 4 != 0, wr(x), a),
            2 | 6 if word == 8 => return Done::NoRule,
            _ => return invalid(l),
        },
        0x18 | 0x19 => {
            product(l, 4, h & 1 == 0, a, b);
            hi_lo(l, 4)
        }
        0x1a | 0x1b => {
            divide(l, 4, h & 1 == 0, a, b);
            hi_lo(l, 4)
        }
        _ => return if word == 8 { Done::NoRule } else { invalid(l) },
    }
    Done::Next
}
