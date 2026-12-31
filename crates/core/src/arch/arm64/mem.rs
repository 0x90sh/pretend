//! Loads and stores, chapter C4 of the manual.
//!
//! Atomic instructions are plain accesses because only one thread runs at a time, but they fault on
//! misaligned addresses, as on a processor without FEAT_LSE2.

use super::simd::{self, v2};
use super::*;
use crate::arch::VVVV;
use crate::vec::VOp;

#[derive(Clone, Copy)]
pub struct At {
    pub a: u8,
    b: u8,
    shift: u8,
    pub imm: i64,
}

impl At {
    pub fn plain(a: u8) -> At {
        At { a, b: ZERO, shift: 0, imm: 0 }
    }

    fn with(a: u8, imm: i64) -> At {
        At { a, b: ZERO, shift: 0, imm }
    }

    fn on(self, n: i64) -> At {
        At { imm: self.imm + n, ..self }
    }
}

fn single(l: &mut Lifter, p: At) -> At {
    if p.b == ZERO {
        return p;
    }
    let o = l.op(K::Lea, 8, TA, p.a, p.b);
    (o.c, o.imm) = (p.shift, p.imm);
    At::plain(TA)
}

pub fn clean(l: &mut Lifter, p: At) -> At {
    let (low, high) = (l.mode & own::TAG_LOW != 0, l.mode & own::TAG_HIGH != 0);
    if !low && !high {
        return p;
    }
    let mut a = p.a;
    if p.b != ZERO || p.imm != 0 {
        let o = l.op(K::Lea, 8, TA, p.a, p.b);
        (o.c, o.imm) = (p.shift, p.imm);
        a = TA
    }
    if low && !high && !kernel(l) {
        l.opi(K::And, 8, TA, a, !0 >> 8);
    } else {
        drop_byte(l, TA, a, low, high)
    }
    At::plain(TA)
}

/// d = a with the top byte replaced by copies of bit 55, only in the halves of the address space
/// where it is ignored.
pub fn drop_byte(l: &mut Lifter, d: u8, a: u8, low: bool, high: bool) {
    l.opi(K::Shl, 8, T3, a, 8);
    l.opi(K::Sar, 8, T3, T3, 8);
    if !low || !high {
        l.opi(K::And, 8, T4, a, 1 << 55);
        let (yes, no) = if low { (a, T3) } else { (T3, a) };
        l.pick(8, T3, T4, yes, no)
    }
    l.op(K::Mov, 8, d, T3, ZERO);
}

fn aligned(l: &mut Lifter, a: u8, n: u8) -> u8 {
    let p = clean(l, At::plain(a));
    l.check_aligned(p.a, n);
    p.a
}

fn load(l: &mut Lifter, sz: u8, sign: bool, d: u8, p: At) {
    l.read_at(sz, sign, d, p.a, p.b, p.shift, p.imm)
}

fn store(l: &mut Lifter, sz: u8, v: u8, p: At, t: u8) {
    l.write_at(sz, v, p.a, p.b, p.shift, p.imm, t)
}

fn probe(l: &mut Lifter, p: At, n: u8, c: Option<u8>) {
    let o = l.op(K::Probe, 8, ZERO, p.a, n);
    o.imm = p.imm;
    if let Some(c) = c {
        (o.im, o.c) = (true, c)
    }
}

fn load_v(l: &mut Lifter, n: u8, d: u8, p: At) {
    if !l.big() {
        let p = if p.shift != 0 { single(l, p) } else { p };
        let o = l.op(K::VLoad, 16, d, p.a, p.b);
        (o.c, o.imm, o.fl) = (n, p.imm, 1);
    } else if n < 16 {
        load(l, n, false, T0, p);
        l.to_vec(d, T0)
    } else {
        let p = single(l, p);
        load(l, 8, false, T1, p);
        load(l, 8, false, T0, p.on(8));
        l.to_vec(d, T0);
        set_item(l, d, d, T1, 8, 1)
    }
}

fn store_v(l: &mut Lifter, n: u8, v: u8, p: At) {
    if !l.big() {
        let p = if p.shift != 0 { single(l, p) } else { p };
        let o = l.op(K::VStore, 16, v, p.a, p.b);
        (o.c, o.imm) = (n, p.imm);
        return;
    }
    l.from_vec(T0, v, false);
    if n < 16 {
        return store(l, n, T0, p, T2);
    }
    let p = single(l, p);
    l.from_vec(T1, v, true);
    probe(l, p, 16, None);
    store(l, 8, T1, p, T2);
    store(l, 8, T0, p.on(8), T2);
}

pub fn set_item(l: &mut Lifter, d: u8, v: u8, r: u8, n: u8, i: u32) {
    let op = [VOp::Pinsrb, VOp::Pinsrw, VOp::Pinsrd, VOp::Pinsrq][n.ilog2() as usize];
    let o = l.op(K::V, 16, d, v, r);
    (o.v, o.fl, o.imm) = (op as u16, 1, i as i64);
}

pub fn get_item(l: &mut Lifter, d: u8, v: u8, n: u8, i: u32) {
    let op = [VOp::Pextrb, VOp::Pextrw, VOp::Pextrd, VOp::Pextrq][n.ilog2() as usize];
    let o = l.op(K::V, 16, d, v, ZERO);
    (o.v, o.imm) = (op as u16, i as i64);
}

fn move_base(l: &mut Lifter, n: u8, by: i64) {
    l.at(n, n, by)
}

pub fn memory(l: &mut Lifter, w: u32, at: u64) -> Done {
    let v = bit(w, 26);
    match (bits(w, 29, 28), bits(w, 24, 23)) {
        (0, _) if !v => exclusive(l, w),
        (0, _) if !bit(w, 31) => structures(l, w),
        (1, 0 | 1) => literal(l, w, at),
        (1, _) if !v => ordered(l, w),
        (2, _) => pair(l, w),
        (3, 2 | 3) => {
            let size = bits(w, 31, 30);
            let scale = if v && bit(w, 23) { 4 } else { size };
            one(l, w, At::with(rs(bits(w, 9, 5)), (bits(w, 21, 10) as i64) << scale), None)
        }
        (3, _) => single_register(l, w),
        _ => invalid(l),
    }
}

fn literal(l: &mut Lifter, w: u32, at: u64) -> Done {
    let (opc, t) = (bits(w, 31, 30), bits(w, 4, 0));
    let p = At::with(ZERO, at.wrapping_add((signed(bits(w, 23, 5), 19) << 2) as u64) as i64);
    match (bit(w, 26), opc) {
        (false, 3) => {}
        (false, _) => load(l, if opc == 1 { 8 } else { 4 }, opc == 2, wz(t), p),
        (true, 3) => return invalid(l),
        (true, _) => load_v(l, 4 << opc, vr(t as u8), p),
    }
    Done::Next
}

fn one(l: &mut Lifter, w: u32, p: At, back: Option<(u8, i64)>) -> Done {
    let (size, opc, t) = (bits(w, 31, 30), bits(w, 23, 22), bits(w, 4, 0));
    let n = 1u8 << size;
    let twice = back.filter(|(r, _)| !bit(w, 26) && opc != 0 && wz(t) == *r);
    if let Some((r, by)) = twice {
        l.at(T4, r, by)
    }
    if bit(w, 26) {
        let n = match (opc, size) {
            (0 | 1, _) => n,
            (_, 0) => 16,
            _ => return invalid(l),
        };
        let p = clean(l, p);
        if opc & 1 == 1 {
            load_v(l, n, vr(t as u8), p)
        } else {
            store_v(l, n, vr(t as u8), p)
        }
    } else {
        match (opc, size) {
            (2, 3) if back.is_none() => return Done::Next,
            (2 | 3, 3) | (3, 2) => return invalid(l),
            _ => {}
        }
        let p = clean(l, p);
        match opc {
            0 => store(l, n, rz(t), p, T0),
            1 => load(l, n, false, wz(t), p),
            2 => load(l, n, true, wz(t), p),
            _ => {
                load(l, n, true, wz(t), p);
                l.op(K::Mov, 4, wz(t), wz(t), ZERO);
            }
        }
    }
    if let Some((r, _)) = twice {
        l.op(K::Mov, 8, r, T4, ZERO);
    } else if let Some((r, by)) = back {
        move_base(l, r, by)
    }
    Done::Next
}

fn single_register(l: &mut Lifter, w: u32) -> Done {
    let n = rs(bits(w, 9, 5));
    let (v, size) = (bit(w, 26), bits(w, 31, 30));
    let by = signed(bits(w, 20, 12), 9);
    match (bit(w, 21), bits(w, 11, 10)) {
        (false, 0) => one(l, w, At::with(n, by), None),
        (false, 1) => one(l, w, At::plain(n), Some((n, by))),
        (false, 2) if !v => {
            if size == 3 && bits(w, 23, 22) == 2 {
                return invalid(l);
            }
            if !kernel(l) {
                return one(l, w, At::with(n, by), None);
            }
            let p = clean(l, At::with(n, by));
            l.at(T0, p.a, p.imm);
            l.call_big(F::as_user.number(), ZERO, T0, ZERO, 0);
            one(l, w, At::with(n, by), None);
            l.call_big(F::as_before.number(), ZERO, ZERO, ZERO, 0);
            Done::Next
        }
        (false, 3) => one(l, w, At::with(n, by), Some((n, by))),
        (true, 0) if !v => atomic(l, w),
        (true, 2) => {
            let kind = bits(w, 15, 13);
            if kind & 2 == 0 {
                return invalid(l);
            }
            let scale = if !bit(w, 12) {
                0
            } else if v && bit(w, 23) {
                4
            } else {
                size as u8
            };
            let m = rz(bits(w, 20, 16));
            let b = if kind & 1 == 1 {
                m
            } else {
                l.extend(4, kind & 4 != 0, T1, m);
                T1
            };
            if scale == 4 {
                l.opi(K::Shl, 8, T1, b, 4);
                return one(l, w, At { a: n, b: T1, shift: 0, imm: 0 }, None);
            }
            one(l, w, At { a: n, b, shift: scale, imm: 0 }, None)
        }
        (true, 1 | 3) if !v && size == 3 => {
            let (key, by) = (2 + bits(w, 23, 23), signed(bits(w, 22, 22) << 9 | bits(w, 20, 12), 10) * 8);
            authenticate(l, T2, n, ZERO, key);
            let p = clean(l, At::with(T2, by));
            load(l, 8, false, if bit(w, 11) { T0 } else { wz(bits(w, 4, 0)) }, p);
            if bit(w, 11) {
                l.op(K::Mov, 8, wz(bits(w, 4, 0)), T0, ZERO);
                l.at(n, T2, by)
            }
            Done::Next
        }
        _ => invalid(l),
    }
}

fn pair(l: &mut Lifter, w: u32) -> Done {
    let (opc, v, how, is_load) = (bits(w, 31, 30), bit(w, 26), bits(w, 24, 23), bit(w, 22));
    let (t2, n, t) = (bits(w, 14, 10), rs(bits(w, 9, 5)), bits(w, 4, 0));
    let sz = match (v, opc) {
        (_, 3) => return invalid(l),
        (true, _) => 4u8 << opc,
        (false, 1) if how == 0 => return invalid(l),
        (false, 1) if !is_load => return Done::NoRule,
        (false, 1) => 4,
        (false, _) => 4 << (opc >> 1),
    };
    let by = signed(bits(w, 21, 15), 7) * sz as i64;
    let p = clean(l, At::with(n, if how == 1 { 0 } else { by }));
    // the result is unpredictable when a register is written twice. Here the base wins, then the
    // first register, and with vectors the second
    let twice = how & 1 == 1 && is_load && !v && n != SP && (wz(t) == n || wz(t2) == n);
    if twice {
        l.at(T4, n, by)
    }
    match (v, is_load) {
        (false, true) => {
            load(l, sz, opc == 1, T0, p);
            load(l, sz, opc == 1, if t == t2 { T1 } else { wz(t2) }, p.on(sz as i64));
            l.op(K::Mov, 8, wz(t), T0, ZERO);
        }
        (false, false) => {
            probe(l, p, 2 * sz, None);
            store(l, sz, rz(t), p, T0);
            store(l, sz, rz(t2), p.on(sz as i64), T0);
        }
        (true, true) => {
            load_v(l, sz, V0, p);
            load_v(l, sz, if t == t2 { V0 } else { vr(t2 as u8) }, p.on(sz as i64));
            v2(l, VOp::Mov, vr(t as u8), V0, V0);
        }
        (true, false) if sz < 16 && !l.big() => {
            v2(l, if sz == 4 { VOp::Unpckldq } else { VOp::Unpcklqdq }, V0, vr(t as u8), vr(t2 as u8));
            store_v(l, 2 * sz, V0, p)
        }
        (true, false) => {
            probe(l, p, 2 * sz, None);
            store_v(l, sz, vr(t as u8), p);
            store_v(l, sz, vr(t2 as u8), p.on(sz as i64));
        }
    }
    if twice {
        l.op(K::Mov, 8, n, T4, ZERO);
    } else if how & 1 == 1 {
        move_base(l, n, by)
    }
    Done::Next
}

fn ordered(l: &mut Lifter, w: u32) -> Done {
    let (size, opc, t) = (bits(w, 31, 30), bits(w, 23, 22), bits(w, 4, 0));
    match (bit(w, 21), bits(w, 11, 10)) {
        (false, 0) => {
            if size == 3 && opc >= 2 || size == 2 && opc == 3 {
                return invalid(l);
            }
            l.at(TA, rs(bits(w, 9, 5)), signed(bits(w, 20, 12), 9));
            let (n, a) = (1 << size, aligned(l, TA, 1 << size));
            let p = At::plain(a);
            match opc {
                0 => store(l, n, rz(t), p, T0),
                _ => load(l, n, opc != 1, wz(t), p),
            }
            if opc == 3 {
                l.op(K::Mov, 4, wz(t), wz(t), ZERO);
            }
            Done::Next
        }
        (false, 1) => Done::NoRule,
        (true, _) if size == 3 => Done::NoRule,
        _ => invalid(l),
    }
}

fn exclusive(l: &mut Lifter, w: u32) -> Done {
    if bit(w, 24) {
        return invalid(l);
    }
    let (size, is_load, s, t2, t) = (bits(w, 31, 30), bit(w, 22), bits(w, 20, 16), bits(w, 14, 10), bits(w, 4, 0));
    let (sz, n) = (1u8 << size, rs(bits(w, 9, 5)));
    match (bit(w, 23), bit(w, 21)) {
        (false, false) if is_load => {
            let a = aligned(l, n, sz);
            l.op(K::Load, sz, T0, a, ZERO);
            l.op(K::Mov, 8, RES, a, ZERO);
            l.op(K::Mov, 8, RES_V, T0, ZERO);
            turn(l, sz, T0, T0);
            l.op(K::Mov, 8, wz(t), T0, ZERO);
        }
        // a store without a reservation does nothing, whatever the address is
        (false, false) => {
            let a = clean(l, At::plain(n)).a;
            reserved(l, sz, a);
            store_if(l, sz, rz(t), At::plain(a), T1, T2);
            done(l, s)
        }
        (false, true) if size >= 2 => {
            let n2 = 2 * sz;
            let a = if is_load { aligned(l, n, n2) } else { clean(l, At::plain(n)).a };
            if is_load {
                l.op(K::Load, 8, T0, a, ZERO);
                if sz == 8 {
                    l.op(K::Load, 8, T1, a, ZERO).imm = 8;
                    l.op(K::Mov, 8, RES_W, T1, ZERO);
                }
                l.op(K::Mov, 8, RES, a, ZERO);
                l.op(K::Mov, 8, RES_V, T0, ZERO);
                halves(l, sz, T0, T1);
                l.op(K::Mov, 8, wz(t), T0, ZERO);
                l.op(K::Mov, 8, wz(t2), T1, ZERO);
            } else {
                reserved(l, 8, a);
                if sz == 8 {
                    l.op(K::Mov, 8, T2, RES_W, ZERO);
                    let o = l.op(K::LoadIf, 8, T2, a, ZERO);
                    (o.imm, o.c) = (8, T1);
                    l.is(4, 8, T2, T2, RES_W);
                    l.op(K::And, 8, T1, T1, T2);
                }
                store_two(l, sz, rz(t), rz(t2), a);
                done(l, s)
            }
        }
        (false, true) if t2 == 31 && (s | t) & 1 == 0 => {
            let sz = 4u8 << size;
            let a = aligned(l, n, 2 * sz);
            l.op(K::Load, 8, T0, a, ZERO);
            if sz == 8 {
                l.op(K::Load, 8, T4, a, ZERO).imm = 8;
            }
            halves(l, sz, T0, T4);
            l.is(4, sz, T1, T0, rz(s));
            l.is(4, sz, T2, T4, rz(s + 1));
            l.op(K::And, 8, T1, T1, T2);
            store_two(l, sz, rz(t), rz(t + 1), a);
            l.op(K::Mov, 8, wz(s + 1), T4, ZERO);
            l.op(K::Mov, 8, wz(s), T0, ZERO);
        }
        (true, true) if t2 == 31 => {
            let a = aligned(l, n, sz);
            load(l, sz, false, T0, At::plain(a));
            l.is(4, sz, T1, T0, rz(s));
            store_if(l, sz, rz(t), At::plain(a), T1, T2);
            l.op(K::Mov, 8, wz(s), T0, ZERO);
        }
        (true, false) => {
            let a = aligned(l, n, sz);
            if is_load {
                load(l, sz, false, wz(t), At::plain(a))
            } else {
                store(l, sz, rz(t), At::plain(a), T0)
            }
        }
        _ => return invalid(l),
    }
    Done::Next
}

fn turn(l: &mut Lifter, sz: u8, d: u8, v: u8) {
    if l.big() && sz > 1 {
        l.swap(sz, d, v)
    } else if d != v {
        l.op(K::Mov, sz, d, v, ZERO);
    }
}

fn halves(l: &mut Lifter, sz: u8, a: u8, b: u8) {
    if sz == 4 {
        l.opi(K::Shr, 8, b, a, 32);
        l.op(K::Mov, 4, a, a, ZERO);
    }
    turn(l, sz, a, a);
    turn(l, sz, b, b);
}

/// T1 = whether the last exclusive load was from this address and memory still holds the value it
/// read.
fn reserved(l: &mut Lifter, sz: u8, a: u8) {
    l.is(4, 8, T1, a, RES);
    l.op(K::Mov, 8, T0, RES_V, ZERO);
    l.op(K::LoadIf, sz, T0, a, ZERO).c = T1;
    l.is(4, sz, T0, T0, RES_V);
    l.op(K::And, 8, T1, T1, T0);
}

fn done(l: &mut Lifter, s: u32) {
    l.opi(K::Xor, 4, wz(s), T1, 1);
    l.movi(RES, !0);
}

fn store_if(l: &mut Lifter, sz: u8, v: u8, p: At, c: u8, t: u8) {
    turn(l, sz, t, v);
    let o = l.op(K::StoreIf, sz, t, p.a, ZERO);
    (o.c, o.imm) = (c, p.imm);
}

fn store_two(l: &mut Lifter, sz: u8, x: u8, y: u8, a: u8) {
    if sz == 4 {
        turn(l, 4, T2, x);
        turn(l, 4, T3, y);
        l.opi(K::Shl, 8, T3, T3, 32);
        l.op(K::Or, 8, T2, T2, T3);
        l.op(K::StoreIf, 8, T2, a, ZERO).c = T1;
        return;
    }
    let p = At::plain(a);
    probe(l, p, 16, Some(T1));
    store_if(l, 8, x, p, T1, T2);
    store_if(l, 8, y, p.on(8), T1, T2);
}

fn atomic(l: &mut Lifter, w: u32) -> Done {
    let (size, order, s, o3, opc, t) =
        (bits(w, 31, 30), bits(w, 23, 22), bits(w, 20, 16), bit(w, 15), bits(w, 14, 12), bits(w, 4, 0));
    let (sz, n) = (1u8 << size, rs(bits(w, 9, 5)));
    match (o3, opc) {
        (false, _) | (true, 0) => {}
        (true, 4) if order == 2 && s == 31 => {
            let a = aligned(l, n, sz);
            load(l, sz, false, wz(t), At::plain(a));
            return Done::Next;
        }
        (true, 1 | 2 | 3 | 5) if size == 3 && order == 0 => return Done::NoRule,
        _ => return invalid(l),
    }
    let a = aligned(l, n, sz);
    load(l, sz, false, T0, At::plain(a));
    let v = rz(s);
    let new = if o3 { v } else { T1 };
    match opc {
        _ if o3 => {}
        0 => _ = l.op(K::Add, sz, T1, T0, v),
        1 => {
            l.op(K::Not, sz, T1, v, ZERO);
            l.op(K::And, sz, T1, T0, T1);
        }
        2 => _ = l.op(K::Xor, sz, T1, T0, v),
        3 => _ = l.op(K::Or, sz, T1, T0, v),
        _ => {
            l.is([15, 12, 7, 2][opc as usize - 4], sz, T1, T0, v);
            l.pick(sz, T1, T1, T0, v)
        }
    }
    store(l, sz, new, At::plain(a), T2);
    if t != 31 {
        l.op(K::Mov, 8, gpr(t as u8), T0, ZERO);
    }
    Done::Next
}

fn structures(l: &mut Lifter, w: u32) -> Done {
    let (q, post, is_load, m, n) = (bit(w, 30), bit(w, 23), bit(w, 22), bits(w, 20, 16), rs(bits(w, 9, 5)));
    let first = bits(w, 4, 0);
    let reg = |i: u32| vr(((first + i) & 31) as u8);
    let size = bits(w, 11, 10);
    if !post && m != 0 {
        return invalid(l);
    }
    let bytes = if bit(w, 24) {
        let (r, op) = (bits(w, 21, 21), bits(w, 15, 13));
        let count = ((op & 1) << 1 | r) + 1;
        let at = bits(w, 30, 30) << 3 | bits(w, 12, 12) << 2 | size;
        let (es, i) = match op >> 1 {
            0 => (1u8, at),
            1 if size & 1 == 0 => (2, at >> 1),
            2 if size == 0 => (4, at >> 2),
            2 if size == 1 && !bit(w, 12) => (8, at >> 3),
            3 if is_load && !bit(w, 12) => (1 << size, 0),
            _ => return invalid(l),
        };
        let p = clean(l, At::plain(n));
        let place = |i: u32| p.on(i as i64 * es as i64);
        if op >> 1 == 3 {
            (0..count).for_each(|k| load(l, es, false, T0 + k as u8, place(k)));
            for k in 0..count {
                l.to_vec(reg(k), T0 + k as u8);
                simd::spread(l, reg(k), reg(k), es, 0, q)
            }
        } else if is_load {
            (0..count).for_each(|k| load(l, es, false, T0 + k as u8, place(k)));
            (0..count).for_each(|k| set_item(l, reg(k), reg(k), T0 + k as u8, es, i));
        } else {
            if count > 1 {
                probe(l, p, count as u8 * es, None)
            }
            for k in 0..count {
                get_item(l, T0, reg(k), es, i);
                store(l, es, T0, place(k), T1)
            }
        }
        count * es as u32
    } else {
        let (count, each) = match bits(w, 15, 12) {
            0 => (4, 4),
            2 => (4, 1),
            4 => (3, 3),
            6 => (3, 1),
            7 => (1, 1),
            8 => (2, 2),
            10 => (2, 1),
            _ => return invalid(l),
        };
        if bit(w, 21) || size == 3 && !q && each > 1 {
            return invalid(l);
        }
        let es = 1u8 << size;
        let len = count * if q { 16 } else { 8 };
        let p = clean(l, At::plain(n));
        if is_load {
            load_many(l, &reg, count, each, es, q, p)
        } else {
            store_many(l, &reg, count, each, es, q, p)
        }
        len
    };
    if post && m == 31 {
        move_base(l, n, bytes as i64)
    } else if post {
        l.op(K::Add, 8, n, n, gpr(m as u8));
    }
    Done::Next
}

fn turn_items(l: &mut Lifter, d: u8, v: u8, es: u8) {
    if l.big() && es > 1 {
        simd::shuffle(l, d, v, V0 + 7, |i| i / es * es + es - 1 - i % es)
    } else if d != v {
        v2(l, VOp::Mov, d, v, v)
    }
}

#[allow(clippy::too_many_arguments)]
fn load_many(l: &mut Lifter, reg: &dyn Fn(u32) -> u8, count: u32, each: u32, es: u8, q: bool, p: At) {
    let step = if q || each > 1 { 16 } else { 8 };
    let len = count * if q { 16 } else { 8 };
    if count == 1 && !l.big() {
        return load_v(l, step as u8, reg(0), p);
    }
    for i in 0..len.div_ceil(step) {
        let n = (len - i * step).min(step);
        let o = l.op(K::VLoad, 16, V0 + i as u8, p.a, ZERO);
        (o.c, o.imm, o.fl) = (n as u8, p.imm + (i * step) as i64, 1);
        turn_items(l, V0 + i as u8, V0 + i as u8, es)
    }
    let two = |l: &mut Lifter, d: u8, a: u8, b: u8, odd: bool, whole: bool| {
        let t = if d == V0 + 4 || d == V0 + 5 { [V0 + 6, V0 + 7] } else { [V0, V0 + 1] };
        if whole {
            simd::unzip(l, d, a, b, es, odd, t)
        } else {
            simd::unzip_low(l, d, a, es, odd, t[0])
        }
    };
    match each {
        1 => (0..count).for_each(|i| v2(l, VOp::Mov, reg(i), V0 + i as u8, V0)),
        2 => {
            two(l, V0 + 4, V0, V0 + 1, false, q);
            two(l, V0 + 5, V0, V0 + 1, true, q);
            (0..2).for_each(|i| v2(l, VOp::Mov, reg(i), V0 + 4 + i as u8, V0));
        }
        3 => (0..3).for_each(|i| {
            let o = l.call(F::pick3.number(), VVVV, V0 + 4 + i as u8, V0, V0 + 1, es as i64 | (i as i64) << 4);
            (o.c, o.sz) = (V0 + 2, if q { 16 } else { 8 });
            v2(l, VOp::Mov, reg(i), V0 + 4 + i as u8, V0)
        }),
        _ => {
            let (a, b, c, d) = (V0 + 4, V0 + 5, V0 + 6, V0 + 7);
            if q {
                two(l, a, V0, V0 + 1, false, true);
                two(l, b, V0, V0 + 1, true, true);
                two(l, c, V0 + 2, V0 + 3, false, true);
                two(l, d, V0 + 2, V0 + 3, true, true);
            } else {
                two(l, a, V0, V0 + 1, false, true);
                two(l, b, V0, V0 + 1, true, true);
            }
            two(l, reg(0), a, c, false, q);
            two(l, reg(2), a, c, true, q);
            two(l, reg(1), b, d, false, q);
            two(l, reg(3), b, d, true, q);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn store_many(l: &mut Lifter, reg: &dyn Fn(u32) -> u8, count: u32, each: u32, es: u8, q: bool, p: At) {
    let zip = |l: &mut Lifter, d: u8, a: u8, b: u8, high: bool| v2(l, simd::zip_op(es, high), d, a, b);
    let plain = each == 1 && !l.big();
    match each {
        _ if plain => {}
        1 => (0..count).for_each(|i| v2(l, VOp::Mov, V0 + i as u8, reg(i), V0)),
        2 => {
            zip(l, V0, reg(0), reg(1), false);
            if q {
                zip(l, V0 + 1, reg(0), reg(1), true)
            }
        }
        3 => (0..3).for_each(|i| {
            let o = l.call(F::weave3.number(), VVVV, V0 + i as u8, reg(0), reg(1), es as i64 | (i as i64) << 4);
            (o.c, o.sz) = (reg(2), if q { 16 } else { 8 })
        }),
        _ => {
            let (a, b, c, d) = (V0 + 4, V0 + 5, V0 + 6, V0 + 7);
            zip(l, a, reg(0), reg(2), false);
            zip(l, c, reg(1), reg(3), false);
            zip(l, V0, a, c, false);
            zip(l, V0 + 1, a, c, true);
            if q {
                zip(l, b, reg(0), reg(2), true);
                zip(l, d, reg(1), reg(3), true);
                zip(l, V0 + 2, b, d, false);
                zip(l, V0 + 3, b, d, true);
            }
        }
    }
    let step = if q || each > 1 { 16 } else { 8 };
    let len = count * if q { 16 } else { 8 };
    let pieces = len.div_ceil(step);
    if pieces > 1 {
        probe(l, p, len as u8, None)
    }
    for i in 0..pieces {
        let v = if plain { reg(i) } else { V0 + i as u8 };
        turn_items(l, v, v, es);
        let o = l.op(K::VStore, 16, v, p.a, ZERO);
        (o.c, o.imm) = ((len - i * step).min(step) as u8, p.imm + (i * step) as i64);
    }
}
