//! Clock, facility list, PSW and control instructions; address translation is in [`super::unit`].
//! Storage keys, channels, the linkage stack and multiprocessing are not implemented.

use super::*;
use unit::{changed, view};

/// The TOD clock on 2024-01-01: 1900 to 1970, then to 2024, in units of 1/4096 microsecond.
const DAY_ONE: u64 = 0x7d91_048b_ca00_0000 + 1_704_067_200_000_000 * 4096;

fn now(c: &Cpu) -> u64 {
    (DAY_ONE + (c.tsc() as u128 * 4096 / 3000) as u64).wrapping_add(c.regs.sys[CLOCK])
}

pub unsafe fn clock(c: &mut Cpu, o: &Op) -> bool {
    let t = now(c);
    let mut b = [0; 16];
    let n = o.imm as usize;
    if n == 8 {
        // the clock has to return a different value every time
        b[..8].copy_from_slice(&(t & !63 | c.icount & 63).to_be_bytes())
    } else {
        b[1..9].copy_from_slice(&t.to_be_bytes());
        b[9..11].copy_from_slice(&(c.icount as u16 | 1).to_be_bytes());
        b[14..].copy_from_slice(&(c.regs.sys[TODPR] as u16).to_be_bytes())
    }
    let at = address(c, o.a);
    let r = c.write(at, &b[..n]);
    if r.is_ok() {
        set_cc(&mut c.regs, 0)
    }
    end(c, r)
}

const FACTS: [u8; 33] = [
    0, 1, 2, 3, 7, 16, 18, 19, 21, 22, 24, 25, 26, 30, 31, 32, 33, 34, 35, 37, 40, 41, 45, 49, 52, 53, 58, 61, 75, 129,
    130, 135, 148,
];

const fn facts_word(n: u8) -> u64 {
    let (mut v, mut i) = (0, 0);
    while i < FACTS.len() {
        if FACTS[i] / 64 == n {
            v |= 1 << (63 - FACTS[i] % 64)
        }
        i += 1
    }
    v
}

static WORDS: [u64; 3] = [facts_word(0), facts_word(1), facts_word(2)];

pub unsafe fn facts(c: &mut Cpu, o: &Op) -> bool {
    if o.imm == 1 {
        let r = unit::write_real(c, 200, WORDS[0] >> 32, 4);
        return end(c, r);
    }
    let at = address(c, o.a);
    if at & 7 != 0 {
        return fail(c, SPEC);
    }
    let n = (c.regs.r[0] as u8 as usize + 1).min(WORDS.len());
    let mut b = [0; 24];
    for i in 0..n {
        b[8 * i..8 * i + 8].copy_from_slice(&WORDS[i].to_be_bytes())
    }
    let r = c.write(at, &b[..8 * n]);
    if r.is_ok() {
        let all = c.regs.r[0] as u8 as usize + 1 >= WORDS.len();
        c.regs.r[0] = c.regs.r[0] & !255 | (WORDS.len() as u64 - 1);
        set_cc(&mut c.regs, if all { 0 } else { 3 })
    }
    end(c, r)
}

pub fn sound(w: u64, to: u64) -> bool {
    let far = match w >> 31 & 3 {
        0 => 0xff_ffff,
        1 => 0x7fff_ffff,
        2 => return false,
        _ => !0,
    };
    w & 0xb808_00fe_7fff_ffff == 0 && to & !far == 0
}

pub unsafe fn load_psw(c: &mut Cpu, o: &Op) -> bool {
    let at = address(c, o.a);
    let r = (|| {
        if at & 7 != 0 {
            return Err(SPEC);
        }
        let mut w = read_num(c, at, 8)?;
        let to = if o.imm == 16 {
            read_num(c, at.wrapping_add(8), 8)?
        } else {
            let to = w & 0x7fff_ffff;
            // bit 12 is set in the short format and has to be cleared in the long one
            if w >> 51 & 1 == 0 {
                return Err(SPEC);
            }
            w = (w ^ 1 << 51) & !0x7fff_ffff;
            to
        };
        if sound(w, to) {
            Ok((w, to))
        } else {
            Err(SPEC)
        }
    })();
    match r {
        Ok((w, to)) => {
            let before = view(&c.regs);
            set_psw(&mut c.regs, w);
            c.regs.r[NEXT as usize] = to;
            changed(c, before);
            end(c, Ok(()))
        }
        Err(f) => fail(c, f),
    }
}

pub unsafe fn control(c: &mut Cpu, o: &Op) -> bool {
    let r = other(c, o);
    end(c, r)
}

fn other(c: &mut Cpu, o: &Op) -> Res {
    let (at, code, more) = (address(c, o.a), o.imm as u32 & 0xffff, o.imm as u32 >> 16);
    let before = view(&c.regs);
    let aligned = |n: u64| if at & (n - 1) != 0 { Err(SPEC) } else { Ok(()) };
    let s = |c: &mut Cpu, i: usize| write_num(c, at, c.regs.sys[i], 8);
    match code {
        0x80 | 0xac | 0xad => {
            let w = psw(&c.regs);
            let new = match code {
                0x80 => read_num(c, at, 1)?,
                _ => {
                    write_num(c, at, w >> 56, 1)?;
                    if code == 0xac {
                        w >> 56 & o.b as u64
                    } else {
                        w >> 56 | o.b as u64
                    }
                }
            };
            if new & 0xb8 != 0 {
                return Err(SPEC);
            }
            c.regs.sys[PSW] = c.regs.sys[PSW] & !(255 << 56) | new << 56;
            changed(c, before)
        }
        0xb7 | 0xb6 | 0xeb2f | 0xeb25 => {
            let (sz, n) = (if code < 0x100 { 4 } else { 8 }, (o.b.wrapping_sub(o.d) & 15) as usize + 1);
            aligned(sz as u64)?;
            let mut b = [0; 128];
            let which = |i: usize| (o.d as usize + i) & 15;
            if code == 0xb6 || code == 0xeb25 {
                for i in 0..n {
                    b[sz * i..sz * (i + 1)].copy_from_slice(&c.regs.sys[which(i)].to_be_bytes()[8 - sz..])
                }
                return c.write(at, &b[..sz * n]);
            }
            c.read(at, &mut b[..sz * n])?;
            for i in 0..n {
                let v = number(&b[sz * i..sz * (i + 1)]);
                let d = &mut c.regs.sys[which(i)];
                if sz == 8 {
                    *d = v
                } else {
                    put_low(d, v as u32)
                }
            }
            changed(c, before)
        }
        0xaf => {
            if o.b > 15 {
                return Err(SPEC);
            }
            if c.regs.sys[8] >> (15 - o.b) & 1 == 1 {
                return Err(Fault::Trap(0x40));
            }
        }
        0xb202 => {
            aligned(8)?;
            let kind = super::super::models::chosen(c).map_or(0x8561, |m| m.number);
            write_num(c, at, 1 << 32 | kind << 16, 8)?
        }
        0xb212 => {
            aligned(2)?;
            write_num(c, at, 0, 2)?
        }
        0xb204 => {
            aligned(8)?;
            let v = read_num(c, at, 8)?;
            let t = now(c).wrapping_sub(c.regs.sys[CLOCK]);
            c.regs.sys[CLOCK] = v.wrapping_sub(t);
            set_cc(&mut c.regs, 0)
        }
        0xb206 | 0xb208 | 0xb210 => {
            aligned(if code == 0xb210 { 4 } else { 8 })?;
            let v = read_num(c, at, if code == 0xb210 { 4 } else { 8 })?;
            match code {
                0xb206 => c.regs.sys[COMPARE] = v,
                0xb208 => c.regs.sys[TIMER] = v,
                _ => {
                    c.regs.sys[PREFIX] = v & 0x7fff_e000;
                    changed(c, before)
                }
            }
        }
        0xb207 | 0xb209 => {
            aligned(8)?;
            s(c, if code == 0xb207 { COMPARE } else { TIMER })?
        }
        0xb211 => {
            aligned(4)?;
            write_num(c, at, c.regs.sys[PREFIX], 4)?
        }
        0x0107 => {
            let v = c.regs.r[0];
            if v as u32 >> 16 != 0 {
                return Err(SPEC);
            }
            c.regs.sys[TODPR] = v & 0xffff
        }
        0xb20a => c.regs.sys[PSW] = c.regs.sys[PSW] & !(15 << 52) | (at >> 4 & 15) << 52,
        0xb20b => {
            let key = c.regs.sys[PSW] >> 52 & 15;
            c.regs.r[2] = c.regs.r[2] & !255 | key << 4
        }
        0xb219 | 0xb279 => unit::set_space(c, at >> 8 & 15)?,
        0xda | 0xdb => unit::between(c, at, address(c, o.b), more, code == 0xdb)?,
        0xb224 => {
            let bits = (c.regs.sys[PSW] >> 46 & 3) as usize;
            let space = [0, 2, 1, 3][bits];
            let d = &mut c.regs.r[o.d as usize];
            *d = *d & !0xff00 | space << 8;
            set_cc(&mut c.regs, space)
        }
        0xb226 | 0xb227 => {
            let v = c.regs.sys[if code == 0xb226 { 4 } else { 3 }] & 0xffff;
            put_low(&mut c.regs.r[o.d as usize], v as u32)
        }
        0xb225 => {
            let v = c.regs.r[o.d as usize] & 0xffff;
            c.regs.sys[3] = c.regs.sys[3] & !0xffff | v
        }
        0xb246 | 0xb925 => {
            let n = if code == 0xb246 { 4 } else { 8 };
            aligned(n)?;
            unit::write_real(c, at, c.regs.r[o.d as usize], n as usize)?
        }
        0xb24b | 0xb905 => {
            let n = if code == 0xb24b { 4 } else { 8 };
            aligned(n)?;
            let v = unit::read_real(c, at, n as usize)?;
            let d = &mut c.regs.r[o.d as usize];
            if n == 8 {
                *d = v
            } else {
                put_low(d, v as u32)
            }
        }
        0xb221 => unit::end_page(c, c.regs.r[o.d as usize], c.regs.r[o.a as usize])?,
        0xb98e => unit::end_entries(c, c.regs.r[o.d as usize], c.regs.r[o.a as usize])?,
        0xb20d => c.flush(),
        0xb98d => {
            let w = psw(&c.regs);
            put_low(&mut c.regs.r[o.d as usize], (w >> 32) as u32);
            if o.b != 0 {
                put_low(&mut c.regs.r[o.b as usize], w as u32)
            }
        }
        0xb1 | 0xe313 | 0xe303 => unit::real_address(c, o.d, at, code == 0xe303)?,
        0xe501 => unit::test(c, at)?,
        0xb280 => {
            aligned(8)?;
            c.regs.sys[PARAMETER] = read_num(c, at, 8)?
        }
        0xb250 | 0xb98a => {
            let sz = if code == 0xb250 { 4 } else { 8 };
            let at = at & !(sz as u64 - 1);
            let (old, new) = (c.regs.r[o.d as usize], c.regs.r[o.d as usize + 1]);
            let v = read_num(c, at, sz)?;
            c.probe_write(at, sz)?;
            let same = v == old & !0 >> (64 - 8 * sz);
            if same {
                write_num(c, at, new, sz)?;
                c.flush()
            } else if sz == 8 {
                c.regs.r[o.d as usize] = v
            } else {
                put_low(&mut c.regs.r[o.d as usize], v as u32)
            }
            set_cc(&mut c.regs, !same as u64)
        }
        0xc801 => {
            let (a, b) = (read_num(c, at, 8)?, address(c, o.b));
            let b = read_num(c, b, 8)?;
            let far = read_num(c, address(c, o.d), 8)?;
            c.regs.r[0] = a.wrapping_sub(c.regs.sys[TIMER]);
            c.regs.r[1] = b;
            c.regs.r[o.d as usize] = far
        }
        _ => {
            let (level, kind) = (at >> 1 & 7, at >> 4 & 15);
            let v = match kind {
                0 => 0x0404_0000_0000_0000,
                1 if level < 4 => 256,
                2 if level < 4 => 128 << 10 << (3 * level),
                3 if level < 4 => 8,
                _ => !0,
            };
            c.regs.r[o.d as usize] = v
        }
    }
    Ok(())
}

pub(super) fn call_control(l: &mut Lifter, code: u32, d: u8, a: u8, b: u8) -> Done {
    big(l, F::control, d, a, b, code as i64)
}

fn call_change(l: &mut Lifter, code: u32, d: u8, a: u8, b: u8) -> Done {
    l.call_big(F::control.number(), d, a, b, code as i64).im = true;
    Done::Break
}

pub(super) fn control_op(l: &mut Lifter, i: I) -> Done {
    let op = i.b(8, 8);
    let (r1, r2) = (i.b(24, 4) as u8, i.b(28, 4) as u8);
    match op {
        0x41 | 0x54 | 0x55 | 0x5d | 0x5e | 0xa5 | 0xa6 | 0xa7 => return storage_registers(l, i),
        0x22 => {
            l.cc_number(T0);
            l.opi(K::Shl, 8, T0, T0, 28);
            l.opi(K::Or, 8, T0, T0, (l.mode as i64 >> MASK & 15) << 24);
            l.opi(K::And, 8, r1, r1, !0xff00_0000);
            l.op(K::Or, 8, r1, r1, T0);
        }
        0x4d => l.op(K::Mov, 8, AR + r1, AR + r2, ZERO).d = AR + r1,
        0x4e => l.op(K::Mov, 4, AR + r1, r2, ZERO).d = AR + r1,
        0x4f => l.low(r1, AR + r2),
        0x52 => {
            l.op(K::Mul, 4, T0, r1, r2);
            l.low(r1, T0)
        }
        0x99 | 0xb8 | 0xb9 | 0x9c | 0x9d | 0xbd => return float_control(l, i),
        0xe8 | 0xfa => {}
        0x05 | 0x7c | 0x78 => {
            let e = l.rs(i);
            let at = l.whole(e, TA);
            l.call_big(F::clock.number(), ZERO, at, ZERO, if op == 0x78 { 16 } else { 8 });
            return Done::Alone;
        }
        0xb0 => {
            let e = l.rs(i);
            let at = l.whole(e, TA);
            return big(l, F::facts, ZERO, at, ZERO, 0);
        }
        _ => return system(l, i),
    }
    Done::Next
}

pub(super) fn system(l: &mut Lifter, i: I) -> Done {
    let (op, op2) = (i.b(0, 8), i.b(8, 8));
    let code = match op {
        0xb2 | 0xb9 | 0xe5 => op << 8 | op2,
        0xeb | 0xe3 => op << 8 | i.b(40, 8),
        0x01 => 0x0107,
        _ => op,
    };
    let (r1, r2) = (i.b(24, 4) as u8, i.b(28, 4) as u8);
    match code {
        0xb98d => return call_control(l, code, r1, ZERO, r2),
        0xb224 => return call_control(l, code, r1, ZERO, ZERO),
        0xeb4c => {
            let e = l.rsy(i);
            let at = l.whole(e, TA);
            return call_control(l, code, i.r1(), at, ZERO);
        }
        0xaf => {
            return call_control(l, code, ZERO, ZERO, i.b(8, 8) as u8);
        }
        0xb219 | 0xb279 => {
            let e = l.rs(i);
            let at = l.whole(e, TA);
            return call_change(l, code, ZERO, at, ZERO);
        }
        0xb91e | 0xb928 | 0xb92a..=0xb92f | 0xb93c | 0xb93e | 0xb93f => {
            return big(l, F::cipher, ZERO, ZERO, ZERO, 0x80);
        }
        0xb929 | 0xb93a | 0xb938 | 0xb939 => return Done::NoRule,
        _ => {}
    }
    let known = matches!(
        code,
        0x80 | 0x82 | 0xac | 0xad | 0xb6 | 0xb7 | 0xeb25 | 0xeb2f | 0x0107 | 0xb202 | 0xb204 | 0xb206..=0xb20b | 0xb20d | 0xb210..=0xb212
            | 0xb221 | 0xb225..=0xb227 | 0xb246 | 0xb248 | 0xb24b | 0xb2b1 | 0xb2b2 | 0xb905 | 0xb925
            | 0xb1 | 0xe303 | 0xe313 | 0xb250 | 0xb98a | 0xb98e | 0xb280 | 0xe501
    );
    let more = matches!(
        code,
        0x83 | 0x99 | 0xae | 0xeb0f | 0xeb8a | 0xebd1..=0xebd4 | 0xeb60..=0xeb61
            | 0xb214 | 0xb218 | 0xb21a | 0xb220 | 0xb223 | 0xb228..=0xb22c | 0xb22e | 0xb22f | 0xb230..=0xb240 | 0xb244 | 0xb245 | 0xb247 | 0xb249
            | 0xb24a | 0xb24c | 0xb257 | 0xb258 | 0xb25a | 0xb25f | 0xb263 | 0xb274 | 0xb276 | 0xb277 | 0xb27d | 0xb281..=0xb287 | 0xb28e
            | 0xb2e0..=0xb2e5 | 0xb2ec | 0xb2ed | 0xb2f8 | 0xb2fc | 0xb2ff
            | 0xb90e | 0xb98b | 0xb98f | 0xb99a..=0xb99b | 0xb99d..=0xb99f | 0xb9a0..=0xb9a4 | 0xb9aa | 0xb9ac | 0xb9ae | 0xb9af
            | 0xb9d0..=0xb9d3 | 0xe3d0 | 0xe3d4 | 0xebd0
    );
    if !known {
        return if more { Done::NoRule } else { invalid(l) };
    }
    let some = matches!(code, 0xb20a | 0xb20b | 0xb226 | 0xb227);
    if !l.kernel() {
        if some {
            return Done::NoRule;
        }
        l.raise(0);
        return Done::Break;
    }
    match code {
        0x82 | 0xb2b2 => {
            let e = l.rs(i);
            let at = l.whole(e, TA);
            l.call_big(F::load_psw.number(), ZERO, at, ZERO, if op == 0x82 { 8 } else { 16 }).im = true;
            return Done::End(Term::Reg(NEXT), Flow::Jump);
        }
        0xb2b1 => return big(l, F::facts, ZERO, ZERO, ZERO, 1),
        0xb248 => {}
        0x0107 => return call_control(l, code, ZERO, ZERO, ZERO),
        0xb20b => return call_control(l, code, ZERO, ZERO, ZERO),
        0xb20d | 0xb221 | 0xb98e => return call_change(l, code, r1, r2, ZERO),
        0xb246 | 0xb925 | 0xb24b | 0xb905 | 0xb225..=0xb227 => return call_control(l, code, r1, r2, ZERO),
        0xb1 | 0xe303 | 0xe313 => {
            let e = if op == 0xb1 { l.rx(i) } else { l.rxy(i) };
            let at = l.whole(e, TA);
            return call_control(l, code, i.r1(), at, ZERO);
        }
        0xb250 | 0xb98a if r1 & 1 != 0 => return spec(l),
        0xb250 | 0xb98a => return call_change(l, code, r1, r2, ZERO),
        0xeb25 | 0xeb2f | 0xb6 | 0xb7 => {
            let e = if op == 0xeb { l.rsy(i) } else { l.rs(i) };
            let at = l.whole(e, TA);
            let f = if matches!(code, 0xeb2f | 0xb7) { call_change } else { call_control };
            return f(l, code, i.r1(), at, i.r2());
        }
        _ => {
            let e = l.rs(i);
            let at = l.whole(e, TA);
            let f = if matches!(code, 0x80 | 0xac | 0xad | 0xb210) { call_change } else { call_control };
            return f(l, code, ZERO, at, i.b(8, 8) as u8);
        }
    }
    Done::Next
}
