//! microMIPS, after "microMIPS32 Instruction Set" of Release 5 and Release 6. 32-bit words are
//! translated to standard words, see [`super::words`], and 16-bit words are decoded here.

use super::{words::*, *};

pub const SMALL: [u32; 8] = [16, 17, 2, 3, 4, 5, 6, 7];
const STORED: [u32; 8] = [0, 17, 2, 3, 4, 5, 6, 7];

fn reg(h: u32, from: u32) -> u32 {
    SMALL[(h >> from & 7) as usize]
}

fn short(h: u32) -> bool {
    matches!(h >> 10 & 7, 1..=3)
}

pub fn one(l: &mut Lifter, at: u64, n: usize) -> (u8, Done) {
    if n < 2 {
        return (2, Done::NoRule);
    }
    let h = half(l, 0);
    let size = if short(h) { 2 } else { 4 };
    if n < size as usize {
        return (size, Done::NoRule);
    }
    let known = n >= size as usize + 2;
    let slot = if known && short(half(l, size as usize / 2)) { 2 } else { 4 };
    let next = cut(l, at.wrapping_add(size as u64));
    let p = Place { at, next, after: cut(l, next.wrapping_add(slot)), shift: 1 };
    let done = if size == 2 {
        if r6(l) {
            small6(l, &p, h)
        } else {
            small(l, &p, h, known)
        }
    } else {
        let w = h << 16 | half(l, 1);
        large(l, &p, w, known)
    };
    (size, done)
}

/// Linking jumps fix the size of the instruction in their delay slot. Any other size is a reserved
/// instruction.
fn fixed(l: &mut Lifter, p: &Place, size: u64, known: bool) -> Option<Place> {
    let after = cut(l, p.next.wrapping_add(size));
    if known && after != p.after {
        l.raise(why::INVALID);
        return None;
    }
    Some(Place { after, ..*p })
}

fn many(l: &mut Lifter, store: bool, list: &[u32], a: u8, off: i64) {
    let (a, off) = exact(l, 4, a, off);
    for (i, &r) in list.iter().enumerate() {
        let off = off + 4 * i as i64;
        if store {
            l.write(4, rd(r), a, off, T4)
        } else {
            l.read(4, true, wr(r), a, off)
        }
    }
}

fn saved(n: u32) -> Vec<u32> {
    (16..=16 + n).chain([31]).collect()
}

fn back(l: &mut Lifter, imm: u32) -> Done {
    let done = jump_reg(l, rd(31), 0, None, How::Compact, Flow::Ret);
    if matches!(done, Done::End(..)) {
        let w = l.word();
        add_imm(l, w, wr(29), rd(29), 4 * imm as i64)
    }
    done
}

fn movep(l: &mut Lifter, to: u32, rs: u32, rt: u32) {
    const FROM: [u32; 8] = [0, 17, 2, 3, 16, 18, 19, 20];
    let (d, e) = [(5, 6), (5, 7), (6, 7), (4, 21), (4, 22), (4, 5), (4, 6), (4, 7)][to as usize];
    l.op(K::Mov, 8, T0, rd(FROM[rt as usize]), ZERO);
    l.op(K::Mov, 8, wr(d), rd(FROM[rs as usize]), ZERO);
    l.op(K::Mov, 8, wr(e), T0, ZERO);
}

fn both(l: &mut Lifter, p: &Place, h: u32) -> Option<Done> {
    let word = l.word();
    let (d, s) = (reg(h, 7), reg(h, 4));
    let (a, low) = (rd(s), h as i64 & 15);
    match h >> 10 {
        9 => {
            let n = if h >> 1 & 7 == 0 { 8 } else { h as i64 >> 1 & 7 };
            alu32i(l, if h & 1 == 0 { K::Shl } else { K::Shr }, wr(d), a, n)
        }
        0x13 if h & 1 == 0 => add_imm(l, 4, wr(h >> 5 & 31), rd(h >> 5 & 31), sx(h >> 1, 4)),
        0x13 => {
            let n = match h >> 1 & 511 {
                v @ (0 | 1) => 256 + v as i64,
                v @ (510 | 511) => v as i64 - 768,
                v => sx(v, 9),
            };
            add_imm(l, word, wr(29), rd(29), 4 * n)
        }
        0x1b if h & 1 == 0 => add_imm(l, 4, wr(d), a, [1, 4, 8, 12, 16, 20, 24, -1][h as usize >> 1 & 7]),
        0x1b => add_imm(l, 4, wr(d), rd(29), 4 * (h as i64 >> 1 & 63)),
        2 => load(l, 1, false, wr(d), a, if low == 15 { -1 } else { low }),
        0xa => load(l, 2, false, wr(d), a, 2 * low),
        0x1a => load(l, 4, true, wr(d), a, 4 * low),
        0x12 => load(l, 4, true, wr(h >> 5 & 31), rd(29), 4 * (h as i64 & 31)),
        0x32 => store(l, 4, rd(h >> 5 & 31), rd(29), 4 * (h as i64 & 31)),
        0x19 => load(l, 4, true, wr(d), rd(28), 4 * sx(h, 7)),
        0x22 | 0x2a | 0x3a => {
            let v = rd(STORED[h as usize >> 7 & 7]);
            let n = match h >> 10 {
                0x22 => 1,
                0x2a => 2,
                _ => 4,
            };
            store(l, n, v, a, n as i64 * low)
        }
        3 => _ = l.op(K::Mov, word, wr(h >> 5 & 31), rd(h & 31), ZERO),
        0xb => {
            _ = l.opi(
                K::And,
                word,
                wr(d),
                a,
                [128, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 255, 32768, 65535][low as usize],
            )
        }
        0x3b => {
            let v = if h & 127 == 127 { cut(l, !0) } else { h as u64 & 127 };
            l.movi(wr(d), v)
        }
        0x23 | 0x2b | 0x33 => {
            let how = if r6(l) { How::Compact } else { How::Slot };
            let off = if h >> 10 == 0x33 { sx(h, 10) } else { sx(h, 7) };
            let to = cut(l, p.next.wrapping_add((off << 1) as u64));
            if h >> 10 == 0x33 {
                return Some(jump(l, p, None, to, how, Flow::Jump, false));
            }
            l.is(if h >> 10 == 0x23 { 4 } else { 5 }, word, COND, rd(d), ZERO);
            return Some(jump(l, p, Some(COND), to, how, Flow::Jump, false));
        }
        _ => return None,
    }
    Some(Done::Next)
}

fn stop(p: &Place, n: u8) -> Done {
    Done::End(Term::Out(Out::Int(n), p.next), Flow::Jump)
}

fn small(l: &mut Lifter, p: &Place, h: u32, known: bool) -> Done {
    if let Some(done) = both(l, p, h) {
        return done;
    }
    let word = l.word();
    let (d, s) = (reg(h, 3), reg(h, 0));
    let r = h & 31;
    match h >> 10 {
        1 => alu32(l, if h & 1 == 0 { K::Add } else { K::Sub }, wr(reg(h, 7)), rd(reg(h, 1)), rd(reg(h, 4))),
        0x21 if h & 1 == 0 => movep(l, h >> 7 & 7, h >> 1 & 7, h >> 4 & 7),
        0x11 => match h >> 6 & 15 {
            0 => _ = l.op(K::Not, word, wr(d), rd(s), ZERO),
            k @ 1..=3 => _ = l.op([K::Xor, K::And, K::Or][k as usize - 1], word, wr(d), rd(d), rd(s)),
            k @ (4 | 5) => many(l, k == 5, &saved(h >> 4 & 3), rd(29), 4 * (h as i64 & 15)),
            6 => {
                let flow = if r == 31 { Flow::Ret } else { Flow::Jump };
                return jump_reg(l, rd(r), 0, None, if h & 32 == 0 { How::Slot } else { How::Compact }, flow);
            }
            7 => {
                let Some(p) = fixed(l, p, if h & 32 == 0 { 4 } else { 2 }, known) else { return Done::Break };
                return jump_reg(l, rd(r), 0, Some((31, p.after)), How::Slot, Flow::Call);
            }
            k @ (8 | 9) if h & 32 == 0 => _ = l.op(K::Mov, word, wr(r), if k == 8 { HI } else { LO }, ZERO),
            10 if h & 0x30 == 0 => return stop(p, 3),
            11 if h & 0x30 == 0 => return stop(p, 1),
            12 if h & 32 == 0 => return back(l, r),
            _ => return invalid(l),
        },
        _ => return invalid(l),
    }
    Done::Next
}

fn small6(l: &mut Lifter, p: &Place, h: u32) -> Done {
    if let Some(done) = both(l, p, h) {
        return done;
    }
    let word = l.word();
    let (d, s) = (reg(h, 7), reg(h, 4));
    let r = h >> 5 & 31;
    match h >> 10 {
        1 => alu32(l, if h & 1 == 0 { K::Add } else { K::Sub }, wr(reg(h, 1)), rd(d), rd(s)),
        0x11 if h & 4 != 0 => movep(l, h >> 7 & 7, h & 3 | h >> 1 & 4, h >> 4 & 7),
        0x11 => match h & 15 {
            0 => _ = l.op(K::Not, word, wr(d), rd(s), ZERO),
            1 => _ = l.op(K::And, word, wr(d), rd(d), rd(s)),
            8 => _ = l.op(K::Xor, word, wr(d), rd(d), rd(s)),
            9 => _ = l.op(K::Or, word, wr(d), rd(d), rd(s)),
            k @ (2 | 10) => many(l, k == 10, &saved(h >> 8 & 3), rd(29), 4 * (h as i64 >> 4 & 15)),
            3 if h & 16 != 0 => return back(l, r),
            3 => return jump_reg(l, rd(r), 0, None, How::Compact, if r == 31 { Flow::Ret } else { Flow::Jump }),
            11 if h & 16 == 0 => return jump_reg(l, rd(r), 0, Some((31, p.next)), How::Compact, Flow::Call),
            11 => return stop(p, if h & 32 == 0 { 3 } else { 1 }),
            _ => return invalid(l),
        },
        _ => return invalid(l),
    }
    Done::Next
}

fn large(l: &mut Lifter, p: &Place, w: u32, known: bool) -> Done {
    let new = r6(l);
    let (t, s) = (w >> 21 & 31, w >> 16 & 31);
    let a = rd(s);
    let low = w & 0xffff;
    let far = sx(w, 12);
    let std = |op: u32, s: u32, t: u32| op << 26 | s << 21 | t << 16 | low;
    let near = cut(l, p.next.wrapping_add((sx(w, 16) << 1) as u64));
    match w >> 26 {
        0 if matches!(low, 0xf3c | 0x1f3c) || !new && matches!(low, 0x4f3c | 0x5f3c) => {
            let flow = if t != 0 {
                Flow::Call
            } else if s == 31 {
                Flow::Ret
            } else {
                Flow::Jump
            };
            if new {
                return jump_reg(l, a, 0, Some((t, p.next)), How::Compact, flow);
            }
            if t == 0 {
                return jump_reg(l, a, 0, None, How::Slot, flow);
            }
            let Some(p) = fixed(l, p, if w & 0x4000 == 0 { 4 } else { 2 }, known) else { return Done::Break };
            return jump_reg(l, a, 0, Some((t, p.after)), How::Slot, flow);
        }
        0 if w & 0x7ff == 0x118 => {
            let sz = l.word();
            l.op(K::Lea, sz, TA, a, rd(t)).c = 2;
            let (b, i) = mem(l, 4, TA, 0);
            l.read(4, true, wr(w >> 11 & 31), b, i);
            return Done::Next;
        }
        8 => match w >> 12 & 15 {
            k @ (1 | 9) => {
                if t == 31 || k == 1 && s == t {
                    return invalid(l);
                }
                if k == 9 {
                    many(l, true, &[t, t + 1], a, far);
                } else {
                    let (a, off) = exact(l, 4, a, far);
                    l.read(4, true, T1, a, off);
                    l.read(4, true, wr(t + 1), a, off + 4);
                    l.op(K::Mov, 8, wr(t), T1, ZERO);
                }
                return Done::Next;
            }
            k @ (5 | 13) => {
                if t & 15 > 9 || t == 0 {
                    return invalid(l);
                }
                let mut list: Vec<u32> = (16..16 + (t & 15).min(8)).collect();
                if t & 15 == 9 {
                    list.push(30)
                }
                if t & 16 != 0 {
                    list.push(31)
                }
                many(l, k == 13, &list, a, far);
                return Done::Next;
            }
            6 if !new => return cp0::cache(l),
            0 | 2 | 8 | 10 => return raise(l, why::NO_UNIT),
            6 => {}
            _ => return if l.word() == 8 { Done::NoRule } else { invalid(l) },
        },
        0x18 if !new => {
            let op = match w >> 12 & 15 {
                0 => 0x22,
                1 => 0x26,
                2 => 0x33,
                3 => 0x30,
                8 => 0x2a,
                9 => 0x2e,
                11 => 0x38,
                6 | 10 => 0,
                _ => return if l.word() == 8 { Done::NoRule } else { invalid(l) },
            };
            if op != 0 {
                return whole(l, p, op << 26 | s << 21 | t << 16 | far as u16 as u32, false);
            }
        }
        0x1e if new => return whole(l, p, 0xec00_0000 | w & 0x3ff_ffff, false),
        0x1e => {
            let v = cut(l, (p.at & !3).wrapping_add((sx(w, 23) << 2) as u64));
            l.movi(wr(reg(w, 23)), v);
            return Done::Next;
        }
        0x17 if l.word() == 8 => return Done::NoRule,
        0x25 | 0x2d if !new => return whole(l, p, std(if w >> 26 == 0x25 { 4 } else { 5 }, s, t), false),
        k @ (0x35 | 0x3d | 0x1d) if !new => {
            let to = p.next & !0x7ff_ffff | ((w & 0x3ff_ffff) as u64) << 1 | 1;
            return call(l, p, to, (k != 0x35).then_some(if k == 0x3d { 4 } else { 2 }), known);
        }
        0x3c if !new => {
            let to = p.next & !0xfff_ffff | ((w & 0x3ff_ffff) as u64) << 2;
            return call(l, p, to, Some(4), known);
        }
        k @ (0x25 | 0x2d) => return whole(l, p, if k == 0x25 { 0x32 } else { 0x3a } << 26 | w & 0x3ff_ffff, false),
        k @ (0x1d | 0x1f | 0x35 | 0x3d | 0x38 | 0x30) if new => {
            let op = match k {
                0x1d => 8,
                0x1f => 0x18,
                0x35 => 0x17,
                0x3d => 0x16,
                0x38 => 7,
                _ => 6,
            };
            return whole(l, p, std(op, s, t), false);
        }
        k @ (0x20 | 0x28) if new => {
            // register 0 encodes a jump to a register, for which the two opcodes are swapped
            let op = if (k == 0x20) == (t != 0) { 0x36 } else { 0x3e };
            return whole(l, p, op << 26 | w & 0x3ff_ffff, false);
        }
        0x10 if new => match t {
            8 | 9 => {
                let done = whole(l, p, 0x11 << 26 | if t == 8 { 9 } else { 13 } << 21 | s << 16 | low, false);
                return no_slot(done, p);
            }
            10 | 11 => return raise(l, why::NO_UNIT),
            0x19 => {
                let done = dsp::branch_pos(l, p, 32, near);
                return no_slot(done, p);
            }
            _ => {}
        },
        0x10 => match t {
            0..=3 => {
                let p = if t & 1 == 0 { Some(*p) } else { fixed(l, p, 4, known) };
                let Some(p) = p else { return Done::Break };
                return whole(l, &p, std(1, s, [0, 16, 1, 17][t as usize]), false);
            }
            0x11 | 0x13 => {
                let Some(p) = fixed(l, p, 2, known) else { return Done::Break };
                return whole(l, &p, std(1, s, if t == 0x11 { 16 } else { 17 }), false);
            }
            4 | 6 => return whole(l, p, std(if t == 4 { 6 } else { 7 }, s, 0), false),
            5 | 7 => {
                let sz = l.word();
                l.is(if t == 7 { 4 } else { 5 }, sz, COND, a, ZERO);
                return jump(l, p, Some(COND), near, How::Compact, Flow::Jump, false);
            }
            0x14 | 0x15 => return raise(l, why::NO_UNIT),
            0x1a | 0x1b if s == 0 => return whole(l, p, std(1, 0, if t == 0x1a { 0x1d } else { 0x1c }), false),
            0x1c | 0x1d if s & 3 == 0 => return whole(l, p, 0x11 << 26 | 8 << 21 | (s | t & 1) << 16 | low, false),
            0x1c..=0x1f if s & 3 == 1 => {
                return whole(
                    l,
                    p,
                    0x11 << 26 | if t < 0x1e { 9 } else { 10 } << 21 | (s & 28 | t & 1) << 16 | low,
                    false,
                )
            }
            _ => {}
        },
        _ => {}
    }
    match find(&[BOTH, if new { NEW } else { OLD }], w) {
        Some(w) => whole(l, p, w, false),
        None if l.word() == 8 => Done::NoRule,
        None => invalid(l),
    }
}

fn no_slot(done: Done, p: &Place) -> Done {
    match done {
        Done::Slot(Term::IfReg(c, to, _), flow) => Done::End(Term::IfReg(c, to, p.next), flow),
        d => d,
    }
}

fn call(l: &mut Lifter, p: &Place, to: u64, link: Option<u64>, known: bool) -> Done {
    if l.slot {
        return invalid(l);
    }
    let Some(size) = link else { return jump(l, p, None, to, How::Slot, Flow::Jump, false) };
    let Some(p) = fixed(l, p, size, known) else { return Done::Break };
    l.movi(wr(31), p.after);
    jump(l, &p, None, to, How::Slot, Flow::Call, false)
}
