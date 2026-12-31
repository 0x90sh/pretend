//! The remaining integer instructions: bits, bit fields, shifts, BCD, long products and quotients,
//! MOVEM and privileged instructions.

use super::*;

/// Rotates a by b places through X, which is in c. imm: width in bits | left << 8. The last bit
/// shifted out is bit 32 of the result.
pub(super) unsafe fn rox(c: &mut Cpu, o: &Op) -> bool {
    let bits = o.imm as u32 & 63;
    let v = (reg!(c, o.a) & ((1 << bits) - 1)) as u128 | (reg!(c, o.c) as u128) << bits;
    let n = reg!(c, o.b) as u32 & 63;
    let n = n % (bits + 1);
    let n = if o.imm >> 8 & 1 == 1 { n } else { (bits + 1 - n) % (bits + 1) };
    let r = v << n | v >> (bits + 1 - n);
    reg!(c, o.d) = r as u64 & ((1 << bits) - 1) | (r >> bits & 1) as u64 * (1 << 32);
    false
}

/// BCD a + b + c and a - b - c, with the carry in bit 8 of the result. Invalid digits behave as on
/// the processor.
pub(super) unsafe fn abcd(c: &mut Cpu, o: &Op) -> bool {
    let (a, b, x) = (reg!(c, o.a) & 255, reg!(c, o.b) & 255, reg!(c, o.c));
    let s = a + b + x;
    let over = ((s + 0x66 ^ s) >> 1 | a & b | !s & (a | b)) & 0x88;
    let r = s + (over - (over >> 2));
    reg!(c, o.d) = r & 255 | (over >> 7 | s >> 8 & 1) << 8;
    false
}

pub(super) unsafe fn sbcd(c: &mut Cpu, o: &Op) -> bool {
    let (a, b, x) = (reg!(c, o.a) & 255, reg!(c, o.b) & 255, reg!(c, o.c));
    let s = a.wrapping_sub(b).wrapping_sub(x);
    let under = (!a & b | s & !a | s & b) & 0x88;
    let r = s.wrapping_sub(under - (under >> 2));
    let borrow = under >> 7 | (!s & r) >> 7 & 1;
    reg!(c, o.d) = r & 255 | borrow << 8;
    false
}

pub(super) unsafe fn sr_get(c: &mut Cpu, o: &Op) -> bool {
    reg!(c, o.d) = get_sr(&c.regs) as u64 & 0xff00;
    false
}

pub(super) fn sr_bits(feat: u64) -> u16 {
    if feat == 0 || feat & feat::M20 != 0 && feat & feat::M68 != 0 {
        0xf71f
    } else if feat & feat::M68 != 0 {
        0xa71f
    } else {
        0xb71f
    }
}

pub(super) unsafe fn sr_set(c: &mut Cpu, o: &Op) -> bool {
    let v = reg!(c, o.a) as u16 & sr_bits(c.profile.feat);
    one_stack(c);
    new_rights(c, v);
    false
}

fn new_rights(c: &mut Cpu, v: u16) {
    let before = c.regs.mode;
    set_sr(&mut c.regs, v);
    if c.paged() && (before ^ c.regs.mode) & mode::KERNEL != 0 {
        c.empty()
    }
}

pub(super) fn one_stack(c: &mut Cpu) {
    let f = c.profile.feat;
    c.regs.sys[ONE_STACK] = if f == 0 || f & feat::MSP != 0 {
        0
    } else if f & feat::M68 != 0 || f & feat::USP != 0 && c.regs.sys[control_at(2)] & 0x20 != 0 {
        1
    } else {
        2
    }
}

pub(super) unsafe fn movec_from(c: &mut Cpu, o: &Op) -> bool {
    reg!(c, o.d) = match o.imm {
        0x800 => special(&c.regs, S_STACK),
        0x803 => special(&c.regs, S_STACK + 1),
        0x804 => special(&c.regs, S_STACK + 2),
        n => c.regs.sys[control_at(n as u16)],
    };
    false
}

pub(super) unsafe fn movec_to(c: &mut Cpu, o: &Op) -> bool {
    let v = reg!(c, o.a);
    let r = &mut c.regs;
    match o.imm {
        0x800 => set_special(r, S_STACK, v),
        0x803 => set_special(r, S_STACK + 1, v),
        0x804 => set_special(r, S_STACK + 2, v),
        n => {
            r.sys[control_at(n as u16)] = match n {
                0 | 1 => v & 7,
                _ => v,
            };
            if matches!(n, 3..=7 | 0x806 | 0x807) {
                entered(c)
            }
        }
    }
    false
}

pub(super) unsafe fn rte(c: &mut Cpu, _: &Op) -> bool {
    let f = c.profile.feat;
    one_stack(c);
    loop {
        let sp = c.regs.r[A7 as usize];
        let mut b = [0; 8];
        let cold = f != 0 && f & feat::M68 == 0;
        let short = f != 0 && !cold && f & feat::M10 == 0;
        if let Err(e) = c.read(sp, &mut b[..if short { 6 } else { 8 }]) {
            c.fault = Some(e);
            return true;
        }
        let half = |i: usize| u16::from_be_bytes([b[i], b[i + 1]]);
        let long = |i: usize| (half(i) as u64) << 16 | half(i + 2) as u64;
        // ColdFire frames start with the format word, which also holds the stack alignment
        let (sr, pc, size) = if cold {
            let n = half(0) >> 12;
            if !(4..8).contains(&n) {
                c.fault = Some(Fault::Trap(14));
                return true;
            }
            (half(2), long(4), 8 + (n as u64 - 4))
        } else if short {
            (half(0), long(2), 6)
        } else {
            let size = match half(6) >> 12 {
                0 | 1 => 8,
                2 | 3 => 12,
                4 => 16,
                7 => 60,
                8 => 58,
                9 => 20,
                10 => 32,
                11 => 92,
                _ => {
                    c.fault = Some(Fault::Trap(14));
                    return true;
                }
            };
            (half(0), long(2), size)
        };
        c.regs.r[A7 as usize] = (sp + size) as u32 as u64;
        new_rights(c, sr & sr_bits(f));
        c.regs.r[NEXT as usize] = pc;
        if cold || short || half(6) >> 12 != 1 || c.regs.mode & mode::KERNEL == 0 {
            return false;
        }
    }
}

pub(super) unsafe fn movem(c: &mut Cpu, o: &Op) -> bool {
    let sz = if o.imm >> 16 & 1 == 1 { 4 } else { 2 };
    let (at, mut b) = (reg!(c, o.a), [0u8; 64]);
    if let Err(e) = c.read(at, &mut b[..(o.imm as u16).count_ones() as usize * sz]) {
        c.fault = Some(e);
        return true;
    }
    for (r, v) in (0..16).filter(|i| o.imm >> i & 1 == 1).zip(b.chunks(sz)) {
        c.regs.r[r] =
            if sz == 4 { u32::from_be_bytes([v[0], v[1], v[2], v[3]]) } else { i16::from_be_bytes([v[0], v[1]]) as u32 }
                as u64
    }
    false
}

pub(super) unsafe fn fields(c: &mut Cpu, o: &Op) -> bool {
    let x = o.imm as u32;
    let of = |c: &Cpu, bit: u32, at: u32| {
        if x >> bit & 1 == 1 {
            c.regs.r[(x >> at & 7) as usize] as u32
        } else {
            x >> at & 31
        }
    };
    let off = of(c, 11, 6) as i32;
    let width = (of(c, 5, 0).wrapping_sub(1) & 31) + 1;
    let at = reg!(c, o.a).wrapping_add((off >> 3) as i64 as u64) as u32 as u64;
    let first = off as u32 & 7;
    let n = ((first + width + 7) / 8) as usize;
    let mut b = [0; 8];
    if let Err(e) = c.read(at, &mut b[..n]) {
        c.fault = Some(e);
        return true;
    }
    let v = u64::from_be_bytes(b);
    let (shift, mask) = (64 - first - width, (1u64 << width) - 1);
    let f = v >> shift & mask;
    let d = (x >> 12 & 7) as usize;
    let put = c.regs.r[d] & mask;
    let mut shown = f;
    let new = match x >> 16 {
        2 => v ^ mask << shift,
        4 => v & !(mask << shift),
        6 => v | mask << shift,
        7 => {
            shown = put;
            v & !(mask << shift) | put << shift
        }
        _ => v,
    };
    if matches!(x >> 16, 2 | 4 | 6 | 7) {
        if let Err(e) = c.write(at, &new.to_be_bytes()[..n]) {
            c.fault = Some(e);
            return true;
        }
    }
    let sign = 32 - width;
    match x >> 16 {
        1 => c.regs.r[d] = f,
        3 => c.regs.r[d] = ((f as i32) << sign >> sign) as u32 as u64,
        5 => {
            c.regs.r[d] =
                (off as u32).wrapping_add(if f == 0 { width } else { ((f as u32) << sign).leading_zeros() }) as u64
        }
        _ => {}
    }
    let r = &mut c.regs.r;
    (r[FN as usize], r[FZ as usize], r[FV as usize], r[FC as usize]) =
        (shown >> (width - 1) & 1, (shown == 0) as u64, 0, 0);
    c.code_hit || c.noted
}

pub(super) unsafe fn bitrev(c: &mut Cpu, o: &Op) -> bool {
    reg!(c, o.d) = (reg!(c, o.a) as u32).reverse_bits() as u64;
    false
}

const CONTROLS: u16 = CONTROL_ALT | PCR;

impl I<'_> {
    pub(super) fn bits(&mut self, w: u16) -> R<Done> {
        let (which, n) = (w >> 9 & 7, w >> 6 & 3);
        if w & 0x100 != 0 {
            if w >> 3 & 7 == 1 {
                return self.movep(w);
            }
            return self.bit(w, V::R(which as u8));
        }
        if which == 4 {
            let k = self.w();
            return self.bit(w, V::I(k as u32));
        }
        if n == 3 {
            return match which {
                0..=2 if w & 0x38 == 0 => self.turned(w, which),
                0..=2 => self.bounds(w, 1 << which),
                3 if self.has(feat::CALLM) => Err(No::NoRule),
                3 => Err(ILLEGAL),
                _ if w & 0x3f == 0x3c => self.cas2(w),
                _ => self.cas(w, 1 << (which - 5)),
            };
        }
        if which == 7 {
            return self.moves_space(w, 1 << n);
        }
        let k = [K::Or, K::And, K::Sub, K::Add, K::Or, K::Xor, K::Sub][which as usize];
        if w & 0x3f == 0x3c && matches!(which, 0 | 1 | 5) {
            self.need(feat::M68)?;
            let v = self.w();
            return match n {
                0 => {
                    for (i, f) in [FC, FV, FZ, FN, FX].into_iter().enumerate() {
                        match (which, v >> i & 1) {
                            (0, 1) => self.set(f, true),
                            (1, 0) => self.set(f, false),
                            (5, 1) => self.opi(K::Xor, 8, f, f, 1),
                            _ => {}
                        }
                    }
                    Ok(Done::Next)
                }
                1 => {
                    self.kernel()?;
                    let t = self.whole_sr();
                    self.opi(k, 4, t, t, v as i64);
                    self.new_sr(t)
                }
                _ => Err(ILLEGAL),
            };
        }
        let sz = 1 << n;
        self.small(sz, if which == 6 { feat::M68 | feat::CF_B | feat::CF_C } else { feat::M68 })?;
        let v = match sz {
            1 => self.w() as u8 as u32,
            2 => self.w() as u32,
            _ => self.long(),
        };
        if which == 6 {
            let e = self.ea(w, sz, DATA_ALT | if self.has(feat::M20) { PCR } else { 0 })?;
            let a = self.load(e, sz);
            return self.compare(sz, a, V::I(v));
        }
        let e = self.ea(w, sz, DATA_ALT)?;
        self.change(k, sz, e, V::I(v))
    }

    fn bit(&mut self, w: u16, n: V) -> R<Done> {
        let how = w >> 6 & 3;
        let kinds = match (how, n) {
            (0, V::R(_)) => DATA,
            (0, V::I(_)) => DATA & !IMM,
            _ => DATA_ALT,
        };
        let e = self.ea(w, 1, kinds)?;
        let sz = if matches!(e, Ea::D(_)) { 4 } else { 1 };
        let e = self.fixed(e)?;
        let a = self.load(e, sz);
        let most = sz as u32 * 8 - 1;
        let (n, mask) = match n {
            V::I(n) => (V::I(n & most), V::I(1 << (n & most))),
            V::R(n) => {
                let (t, m) = (self.t(), self.t());
                self.opi(K::And, 4, t, n, most as i64);
                if how != 0 {
                    self.l.movi(m, 1);
                    self.l.op(K::Shl, 4, m, m, t);
                }
                (V::R(t), V::R(m))
            }
        };
        let r = self.t();
        match (how, mask) {
            (0, _) => {}
            (1, m) => self.op(K::Xor, sz, r, a, m),
            (2, V::I(m)) => self.opi(K::And, sz, r, a, !m as i64),
            (2, V::R(m)) => {
                self.l.op(K::Not, 4, m, m, ZERO);
                self.l.op(K::And, sz, r, a, m);
            }
            (_, m) => self.op(K::Or, sz, r, a, m),
        }
        if how != 0 {
            self.store(e, sz, V::R(r))
        }
        let t = self.t();
        self.op(K::Shr, sz, t, a, n);
        self.opi(K::And, 4, t, t, 1);
        self.opi(K::Xor, 4, FZ, t, 1);
        if how != 0 {
            self.keep(e, sz, r)
        }
        Ok(Done::Next)
    }

    fn movep(&mut self, w: u16) -> R<Done> {
        self.need(feat::NOT60)?;
        let (d, long, store) = ((w >> 9 & 7) as u8, w & 0x40 != 0, w & 0x80 != 0);
        let e = self.ea(w & 7 | 0x28, 1, OFF)?;
        let a = self.place(e)?;
        let n = if long { 4 } else { 2 };
        let t = self.t();
        if store {
            self.l.op(K::Probe, 8, ZERO, a, n * 2 - 1);
            for i in 0..n {
                self.opi(K::Shr, 4, t, d, (n - 1 - i) as i64 * 8);
                self.l.write(1, t, a, i as i64 * 2, t)
            }
            return Ok(Done::Next);
        }
        let v = self.t();
        for i in 0..n {
            self.l.read(1, false, t, a, i as i64 * 2);
            if i == 0 {
                self.mov(4, v, t)
            } else {
                self.opi(K::Shl, 4, v, v, 8);
                self.l.op(K::Or, 4, v, v, t);
            }
        }
        self.keep(Ea::D(d), n, v);
        Ok(Done::Next)
    }

    fn turned(&mut self, w: u16, which: u16) -> R<Done> {
        self.need(feat::CF_AP | feat::CF_C)?;
        let d = (w & 7) as u8;
        match which {
            0 => _ = self.l.call(F::bitrev.number(), RR, d, d, ZERO, 0),
            1 => self.l.swap(4, d, d),
            _ => {
                self.nz(4, d);
                self.l.pure(Pure::Lzcnt, 4, d, d, ZERO).fl = 0;
                self.set(FV, false);
                self.set(FC, false)
            }
        }
        Ok(Done::Next)
    }

    fn bounds(&mut self, w: u16, sz: u8) -> R<Done> {
        self.need(feat::M20)?;
        self.need(feat::NOT60)?;
        let x = self.w();
        let e = self.ea(w, sz, CONTROLS)?;
        let a = self.place(e)?;
        let (lo, hi) = (self.t(), self.t());
        self.l.read(sz, true, lo, a, 0);
        self.l.read(sz, true, hi, a, sz as i64);
        let n = x >> 12 & 7;
        let (r, sz) = if x >> 15 == 1 { (self.a(n), 4) } else { (n as u8, sz) };
        let (s, t) = (self.t(), self.t());
        self.l.is(4, sz, s, r, lo);
        self.l.is(4, sz, t, r, hi);
        let z = self.t();
        self.l.op(K::Or, 8, z, s, t);
        self.l.op(K::Sub, sz, s, r, lo);
        self.l.op(K::Sub, sz, t, hi, lo);
        let out = self.t();
        self.l.is(7, sz, out, s, t);
        if x & 0x800 != 0 {
            self.l.raise_if(out, trap(6))
        }
        self.mov(8, FZ, z);
        self.mov(8, FC, out);
        Ok(Done::Next)
    }

    fn cas(&mut self, w: u16, sz: u8) -> R<Done> {
        self.need(feat::M20)?;
        let x = self.w();
        let (old, new) = ((x & 7) as u8, (x >> 6 & 7) as u8);
        let e = self.ea(w, sz, MEM_ALT)?;
        let a = self.place(e)?;
        let (m, ok, t) = (self.t(), self.t(), self.t());
        self.l.read(sz, false, m, a, 0);
        self.l.is(4, sz, ok, m, old);
        self.l.swap(sz, t, new);
        self.l.op(K::StoreIf, sz, t, a, ZERO).c = ok;
        self.compare(sz, m, V::R(old))?;
        self.l.pick(4, t, ok, old, m);
        self.keep(Ea::D(old), sz, t);
        Ok(Done::Next)
    }

    fn cas2(&mut self, w: u16) -> R<Done> {
        let sz = match w >> 9 & 7 {
            6 => 2,
            7 => 4,
            _ => return Err(ILLEGAL),
        };
        self.need(feat::M20)?;
        self.need(feat::NOT60)?;
        let x = [self.w(), self.w()];
        let old = x.map(|x| (x & 7) as u8);
        let new = x.map(|x| (x >> 6 & 7) as u8);
        let at = x.map(|x| (x >> 12) as u8);
        let m = [self.t(), self.t()];
        let is = [self.t(), self.t()];
        for i in 0..2 {
            self.l.read(sz, false, m[i], at[i], 0);
            self.l.is(4, sz, is[i], m[i], old[i])
        }
        let ok = self.t();
        self.l.op(K::And, 8, ok, is[0], is[1]);
        let t = self.t();
        for a in at {
            let o = self.l.op(K::Probe, 8, ZERO, a, sz);
            (o.im, o.c) = (true, ok)
        }
        for i in 0..2 {
            self.l.swap(sz, t, new[i]);
            self.l.op(K::StoreIf, sz, t, at[i], ZERO).c = ok
        }
        let (a, b) = (self.t(), self.t());
        self.l.pick(4, a, is[0], m[1], m[0]);
        self.l.pick(4, b, is[0], old[1], old[0]);
        self.compare(sz, a, V::R(b))?;
        for i in [1, 0] {
            self.l.pick(4, t, ok, old[i], m[i]);
            self.keep(Ea::D(old[i]), sz, t)
        }
        Ok(Done::Next)
    }

    fn moves_space(&mut self, w: u16, sz: u8) -> R<Done> {
        self.need(feat::M10)?;
        self.kernel()?;
        let x = self.w();
        let n = x >> 12 & 7;
        let e = self.ea(w, sz, MEM_ALT)?;
        let at = self.place(e)?;
        let (e, to) = (Ea::M(at, ZERO, 0, 0), x >> 11 & 1);
        self.l.call_big(F::moves.number(), ZERO, at, ZERO, to as i64);
        if to == 1 {
            let r = if x >> 15 == 0 { n as u8 } else { self.a(n) };
            self.store(e, sz, V::R(r));
            self.l.call_big(F::as_before.number(), ZERO, ZERO, ZERO, 0);
            return Ok(Done::Next);
        }
        let v = self.load(e, sz);
        self.l.call_big(F::as_before.number(), ZERO, ZERO, ZERO, 0);
        if x >> 15 == 0 {
            self.keep(Ea::D(n as u8), sz, v)
        } else {
            self.l.extend(sz, true, v, v);
            self.set_a(n, v)
        }
        Ok(Done::Next)
    }

    pub(super) fn mixed(&mut self, w: u16) -> R<Done> {
        let (m, r) = (w >> 3 & 7, w & 7);
        if w & 0x1c0 == 0x1c0 {
            if m == 0 && w >> 9 & 7 == 4 {
                self.need(feat::M20 | feat::CF_A)?;
                self.l.extend(1, true, r as u8, r as u8);
                self.logic(4, V::R(r as u8));
                return Ok(Done::Next);
            }
            let e = self.ea(w, 4, CONTROLS)?;
            let a = self.place(e)?;
            self.set_a(w >> 9, a);
            return Ok(Done::Next);
        }
        if w & 0x100 != 0 {
            return self.check(w);
        }
        let sz = 1 << (w >> 6 & 3);
        match w >> 6 & 0x3f {
            k @ (0 | 1 | 2 | 0x10 | 0x11 | 0x12) => {
                self.small(sz, feat::M68)?;
                let e = self.ea(w, sz, DATA_ALT)?;
                let e = self.fixed(e)?;
                let a = self.load(e, sz);
                if k < 3 {
                    return self.x_sum(sz, K::Sub, e, ZERO, a);
                }
                let t = self.t();
                self.l.op(K::Sub, sz, t, ZERO, a);
                self.store(e, sz, V::R(t));
                self.subbed(sz, ZERO, V::R(a), t);
                self.x_is_c();
                self.keep(e, sz, t);
                Ok(Done::Next)
            }
            0x18..=0x1a => {
                self.small(sz, feat::M68)?;
                let e = self.ea(w, sz, DATA_ALT)?;
                let e = self.fixed(e)?;
                let (a, t) = (self.load(e, sz), self.t());
                self.l.op(K::Not, sz, t, a, ZERO);
                self.store(e, sz, V::R(t));
                self.logic(sz, V::R(t));
                self.keep(e, sz, t);
                Ok(Done::Next)
            }
            8..=0xa => {
                let e = self.ea(w, sz, DATA_ALT)?;
                self.store(e, sz, V::R(ZERO));
                self.logic(sz, V::I(0));
                self.keep(e, sz, ZERO);
                Ok(Done::Next)
            }
            k @ (3 | 0xb) => {
                if k == 0xb {
                    self.need(feat::M10 | feat::CF_A)?
                } else if self.has(feat::M10 | feat::CF_A) {
                    self.kernel()?
                }
                if m != 0 {
                    self.need(feat::M68)?
                }
                let e = self.ea(w, 2, DATA_ALT)?;
                let t = if k == 3 { self.whole_sr() } else { self.ccr() };
                self.store(e, 2, V::R(t));
                self.keep(e, 2, t);
                Ok(Done::Next)
            }
            0x13 => {
                let e = self.ea(w, 2, if self.has(feat::M68) { DATA } else { DN | IMM })?;
                match self.get(e, 2) {
                    V::I(v) => (0..5).for_each(|i| self.set([FC, FV, FZ, FN, FX][i], v >> i & 1 == 1)),
                    V::R(r) => self.ccr_from(r),
                }
                Ok(Done::Next)
            }
            0x1b => {
                self.kernel()?;
                let e = self.ea(w, 2, if self.has(feat::M68) { DATA } else { DN | IMM })?;
                let v = self.load(e, 2);
                self.new_sr(v)
            }
            0x20 if m == 1 => {
                self.need(feat::M20)?;
                let d = self.long();
                self.link(r, d)
            }
            0x20 => self.negated(w),
            0x21 if m == 0 => {
                self.opi(K::Rol, 4, r as u8, r as u8, 16);
                self.logic(4, V::R(r as u8));
                Ok(Done::Next)
            }
            0x21 if m == 1 => {
                self.need(feat::M10)?;
                Ok(Done::End(Term::Out(Out::Int(3), self.next() as u64), Flow::Jump))
            }
            0x21 => {
                let e = self.ea(w, 4, CONTROLS)?;
                let a = self.place(e)?;
                self.push(V::R(a));
                Ok(Done::Next)
            }
            k @ (0x22 | 0x23) if m == 0 => {
                let (r, t) = (r as u8, self.t());
                if k == 0x22 {
                    self.l.extend(1, true, t, r);
                    self.keep(Ea::D(r), 2, t);
                    self.logic(2, V::R(t))
                } else {
                    self.l.extend(2, true, r, r);
                    self.logic(4, V::R(r))
                }
                Ok(Done::Next)
            }
            0x22 | 0x23 => self.many(w, false),
            0x28..=0x2a => {
                let more = if self.has(feat::M20 | feat::CF_A) { PCR | IMM | if sz == 1 { 0 } else { AN } } else { 0 };
                let e = self.ea(w, sz, DATA_ALT | more)?;
                let v = self.get(e, sz);
                self.logic(sz, v);
                Ok(Done::Next)
            }
            0x2b => match w {
                0x4afc => Err(ILLEGAL),
                0x4ac8 if self.has(feat::CF_A) => {
                    self.kernel()?;
                    Ok(Done::End(Term::Out(Out::Halt, self.next() as u64), Flow::Jump))
                }
                0x4acc if self.has(feat::CF_A) => Ok(Done::Next),
                _ => {
                    self.need(feat::M68 | feat::CF_B)?;
                    let e = self.ea(w, 1, DATA_ALT)?;
                    let e = self.fixed(e)?;
                    let (a, t) = (self.load(e, 1), self.t());
                    self.opi(K::Or, 1, t, a, 0x80);
                    self.store(e, 1, V::R(t));
                    self.logic(1, V::R(a));
                    self.keep(e, 1, t);
                    Ok(Done::Next)
                }
            },
            0x30 => self.long_product(w),
            0x31 => self.long_quotient(w),
            0x32 if m == 0 => {
                self.need(feat::CF_B)?;
                let (r, t) = (r as u8, self.t());
                self.opi(K::Sar, 4, t, r, 31);
                self.opi(K::Xor, 4, t, t, 0x8000_0000);
                self.l.pick(4, r, FV, t, r);
                self.logic(4, V::R(r));
                Ok(Done::Next)
            }
            0x32 | 0x33 => self.many(w, true),
            0x39 => self.control(w),
            k @ (0x3a | 0x3b) => {
                let e = self.ea(w, 4, CONTROLS)?;
                let term = match e {
                    Ea::M(ZERO, ZERO, _, to) => Term::Jump(to as u32 as u64),
                    e => {
                        let a = self.place(e)?;
                        self.mov(4, NEXT, a);
                        Term::Reg(NEXT)
                    }
                };
                if k == 0x3b {
                    return Ok(Done::End(term, Flow::Jump));
                }
                let back = self.next();
                self.push(V::I(back));
                Ok(Done::End(term, Flow::Call))
            }
            _ => Err(ILLEGAL),
        }
    }

    fn check(&mut self, w: u16) -> R<Done> {
        self.need(feat::M68)?;
        let sz = match w >> 6 & 3 {
            2 => 2,
            0 => {
                self.need(feat::M20)?;
                4
            }
            _ => return Err(ILLEGAL),
        };
        let d = (w >> 9 & 7) as u8;
        let e = self.ea(w, sz, DATA)?;
        let v = self.load(e, sz);
        let (x, y) = (self.t(), self.t());
        self.opi(K::Shr, sz, x, d, sz as i64 * 8 - 1);
        self.l.is(15, sz, y, d, v);
        self.l.op(K::Or, 8, y, x, y);
        self.l.raise_if(y, trap(6));
        self.mov(8, FN, x);
        self.set(FC, false);
        Ok(Done::Next)
    }

    fn ccr(&mut self) -> u8 {
        let (t, x) = (self.t(), self.t());
        self.mov(4, t, FC);
        for (i, f) in [(1, FV), (2, FZ), (3, FN), (4, FX)] {
            self.opi(K::Shl, 4, x, f, i);
            self.l.op(K::Or, 4, t, t, x);
        }
        t
    }

    pub(super) fn ccr_from(&mut self, r: u8) {
        let t = self.t();
        self.mov(2, t, r);
        for (i, f) in [FC, FV, FZ, FN, FX].into_iter().enumerate() {
            self.opi(K::Shr, 4, f, t, i as i64);
            self.opi(K::And, 4, f, f, 1)
        }
    }

    fn whole_sr(&mut self) -> u8 {
        let (t, x) = (self.ccr(), self.t());
        self.l.call(F::sr_get.number(), arg::of(arg::R, arg::NO, arg::NO, arg::NO), x, ZERO, ZERO, 0);
        self.l.op(K::Or, 4, t, t, x);
        t
    }

    fn new_sr(&mut self, v: u8) -> R<Done> {
        self.commit();
        self.l.call_big(F::sr_set.number(), ZERO, v, ZERO, 0).im = true;
        Ok(Done::Break)
    }

    fn link(&mut self, r: u16, d: u32) -> R<Done> {
        let (sp, t) = (self.a(7), self.t());
        self.l.at(t, sp, -4);
        let old = self.a(r);
        self.store(Ea::M(t, ZERO, 0, 0), 4, V::R(old));
        self.set_a(r, t);
        let new = self.t();
        self.l.at(new, t, d as i32 as i64);
        self.set_a(7, new);
        Ok(Done::Next)
    }

    fn control(&mut self, w: u16) -> R<Done> {
        let r = w & 7;
        let sp = Ea::M(A7, ZERO, 0, 0);
        match w & 0x3f {
            0 => Ok(Done::End(Term::Out(Out::Syscall, self.next() as u64), Flow::Jump)),
            n @ 1..=15 => Ok(Done::End(Term::Out(Out::Int(32 + n as u8), self.next() as u64), Flow::Jump)),
            0x10..=0x17 => {
                let d = self.w() as i16 as u32;
                self.link(r, d)
            }
            0x18..=0x1f => {
                let a = self.a(r);
                let v = self.load(Ea::M(a, ZERO, 0, 0), 4);
                let t = self.t();
                self.l.at(t, a, 4);
                self.set_a(r, v);
                self.set_a(7, t);
                Ok(Done::Next)
            }
            k @ 0x20..=0x2f => {
                self.need(feat::USP)?;
                self.kernel()?;
                if k < 0x28 {
                    self.l.call_big(F::movec_to.number(), ZERO, 8 + r as u8, ZERO, 0x800);
                } else {
                    self.l.call(
                        F::movec_from.number(),
                        arg::of(arg::R, arg::NO, arg::NO, arg::NO),
                        8 + r as u8,
                        ZERO,
                        ZERO,
                        0x800,
                    );
                }
                Ok(Done::Next)
            }
            0x30 => {
                self.need(feat::M68)?;
                self.kernel()?;
                Ok(Done::Next)
            }
            0x31 => Ok(Done::Next),
            0x32 => {
                self.kernel()?;
                let v = self.w();
                let t = self.reg(V::I(v as u32));
                self.l.call_big(F::sr_set.number(), ZERO, t, ZERO, 0).im = true;
                Ok(Done::End(Term::Out(Out::Halt, self.next() as u64), Flow::Jump))
            }
            0x33 => {
                self.kernel()?;
                self.l.call_big(F::rte.number(), ZERO, ZERO, ZERO, 0).im = true;
                Ok(Done::End(Term::Reg(NEXT), Flow::Ret))
            }
            k @ (0x34 | 0x35 | 0x37) => {
                let mut size = 4;
                if k == 0x34 {
                    self.need(feat::M10)?;
                    size += self.w() as i16 as i64
                }
                let mut from = sp;
                if k == 0x37 {
                    self.need(feat::M68)?;
                    from = Ea::M(A7, ZERO, 0, 2);
                    size += 2
                }
                let flags = if k == 0x37 { self.load(sp, 2) } else { ZERO };
                let (v, t) = (self.load(from, 4), self.t());
                self.mov(4, NEXT, v);
                if k == 0x37 {
                    self.ccr_from(flags)
                }
                self.l.at(t, A7, size);
                self.set_a(7, t);
                Ok(Done::End(Term::Reg(NEXT), Flow::Ret))
            }
            0x36 => {
                self.need(feat::M68)?;
                self.l.raise_if(FV, trap(7));
                Ok(Done::Next)
            }
            k @ (0x3a | 0x3b) => {
                self.need(if k == 0x3a { feat::M10 } else { feat::M10 | feat::CF_A })?;
                self.kernel()?;
                let x = self.w();
                let (n, r) = (x & 0xfff, (x >> 12) as u8);
                if !self.has_control(n) {
                    return Err(ILLEGAL);
                }
                if k == 0x3a {
                    self.l.call_big(F::movec_from.number(), r, ZERO, ZERO, n as i64);
                } else {
                    self.l.call_big(F::movec_to.number(), ZERO, r, ZERO, n as i64);
                }
                Ok(Done::Next)
            }
            _ => Err(ILLEGAL),
        }
    }

    fn has_control(&self, n: u16) -> bool {
        use feat::*;
        let which = match n {
            0 | 1 => M10,
            2 => M20 | CF_A,
            3..=7 => M40 | CF_A,
            8 => M60 | CF_A,
            9 => CF_A,
            0x800 | 0x801 => M10 | CF_A,
            0x802 => CALLM | M30,
            0x803 | 0x804 => MSP,
            0x805..=0x807 => M40,
            0x808 => M60,
            0x80f | 0xc00..=0xc0f => CF_A,
            _ => return false,
        };
        self.has(which)
    }

    fn many(&mut self, w: u16, load: bool) -> R<Done> {
        let sz = if w & 0x40 == 0 { 2 } else { 4 };
        self.small(sz, feat::M68)?;
        let mask = self.w();
        let kinds = match (self.has(feat::M68), load) {
            (true, true) => CONTROLS | INC,
            (true, false) => CONTROL_ALT | DEC,
            _ => IND | OFF,
        };
        let size = mask.count_ones() as i64 * sz as i64;
        let (m, r) = (w >> 3 & 7, w & 7);
        let me = 8 + r as u8;
        let (mut a, mut mask, mut own) = (me, mask, ZERO);
        match m {
            3 | 4 if kinds >> m & 1 == 1 => {
                let t = self.t();
                self.l.at(t, me, if load { size } else { -size });
                self.set_a(r, t);
                if !load {
                    // predecrement reverses the mask, and since the 68020 the base register is
                    // stored decremented by one operand
                    (a, mask) = (t, mask.reverse_bits());
                    own = me;
                    if self.has(feat::M20) && mask >> me & 1 == 1 {
                        own = self.t();
                        self.l.at(own, me, -(sz as i64))
                    }
                }
            }
            _ => {
                let e = self.ea(w, sz, kinds)?;
                a = self.place(e)?
            }
        }
        let regs = (0..16u8).filter(|i| mask >> i & 1 == 1);
        let n = regs.clone().count();
        if n == 0 {
            return Ok(Done::Next);
        }
        self.even(sz, Ea::M(a, ZERO, 0, 0));
        if load && n + self.temps as usize > 15 {
            self.l.call_big(F::movem.number(), ZERO, a, ZERO, mask as i64 | (sz as i64 & 4) << 14);
            return Ok(Done::Next);
        }
        if load {
            let ts: Vec<u8> = regs.clone().map(|_| self.t()).collect();
            for (i, t) in ts.iter().enumerate() {
                self.l.read(sz, true, *t, a, i as i64 * sz as i64)
            }
            for (r, t) in regs.zip(ts) {
                self.mov(4, r, t)
            }
            return Ok(Done::Next);
        }
        if n > 1 {
            self.l.op(K::Probe, 8, ZERO, a, size as u8);
        }
        let t = self.t();
        for (i, r) in regs.enumerate() {
            let v = if own != ZERO && r == me { own } else { r };
            self.l.write(sz, v, a, i as i64 * sz as i64, t)
        }
        Ok(Done::Next)
    }

    fn long_product(&mut self, w: u16) -> R<Done> {
        self.need(feat::M20 | feat::CF_A)?;
        let x = self.w();
        let (lo, hi, signed, quad) = ((x >> 12 & 7) as u8, (x & 7) as u8, x & 0x800 != 0, x & 0x400 != 0);
        if quad {
            self.need(feat::M68)?;
            self.need(feat::NOT60)?
        }
        let e = self.ea(w, 4, DATA)?;
        let v = self.load(e, 4);
        let (a, b, p) = (self.t(), self.t(), self.t());
        let k = if signed { K::Sext32 } else { K::Mov };
        let sz = if signed { 8 } else { 4 };
        self.l.op(k, sz, a, lo, ZERO);
        self.l.op(k, sz, b, v, ZERO);
        self.l.op(K::Mul, 8, p, a, b);
        if quad {
            self.opi(K::Shr, 8, a, p, 32);
            self.nz(8, p);
            self.set(FV, false);
            self.mov(4, hi, a);
            self.mov(4, lo, p)
        } else {
            self.nz(4, p);
            if self.has(feat::M68) {
                self.l.op(k, sz, a, p, ZERO);
                self.l.is(5, 8, FV, a, p)
            } else {
                self.set(FV, false)
            }
            self.mov(4, lo, p)
        }
        self.set(FC, false);
        Ok(Done::Next)
    }

    fn long_quotient(&mut self, w: u16) -> R<Done> {
        self.need(feat::M20 | feat::CF_A)?;
        let x = self.w();
        let (dq, dr, signed, quad) = ((x >> 12 & 7) as u8, (x & 7) as u8, x & 0x800 != 0, x & 0x400 != 0);
        if quad {
            self.need(feat::M68)?;
            self.need(feat::NOT60)?
        }
        let e = self.ea(w, 4, DATA)?;
        let v = self.load(e, 4);
        let (a, b, q, r, ok) = (self.t(), self.t(), self.t(), self.t(), self.t());
        self.l.is_imm(4, 4, a, v, 0);
        self.l.raise_if(a, 4);
        let (k, sz) = if signed { (K::Sext32, 8) } else { (K::Mov, 4) };
        self.l.op(k, sz, b, v, ZERO);
        if quad {
            self.opi(K::Shl, 8, a, dr, 32);
            self.l.op(K::Or, 8, a, a, dq);
        } else {
            self.l.op(k, sz, a, dq, ZERO);
        }
        let (div, rem) = if signed { (K::DivS, K::RemS) } else { (K::DivU, K::RemU) };
        self.l.op(div, 8, q, a, b);
        self.l.op(rem, 8, r, a, b);
        self.l.op(k, sz, a, q, ZERO);
        self.l.is(4, 8, ok, a, q);
        self.quotient(4, ok, q);
        if self.has(feat::M68) {
            if dr != dq {
                self.l.pick(4, dr, ok, r, dr)
            }
            self.l.pick(4, dq, ok, q, dq)
        } else if dr == dq {
            self.l.pick(4, dq, ok, q, dq)
        } else {
            self.l.pick(4, dr, ok, r, dr)
        }
        Ok(Done::Next)
    }

    pub(super) fn decimal(&mut self, w: u16) -> R<Done> {
        self.need(feat::M68)?;
        let (e, a, b) = self.pair(w, 1)?;
        self.digits(if w >> 12 == 8 { F::sbcd } else { F::abcd }, e, a, b)
    }

    fn negated(&mut self, w: u16) -> R<Done> {
        self.need(feat::M68)?;
        let e = self.ea(w, 1, DATA_ALT)?;
        let e = self.fixed(e)?;
        let a = self.load(e, 1);
        self.digits(F::sbcd, e, ZERO, a)
    }

    fn digits(&mut self, f: F, e: Ea, a: u8, b: u8) -> R<Done> {
        let (t, z) = (self.t(), self.t());
        self.l.call(f.number(), arg::of(arg::R, arg::R, arg::R, arg::R), t, a, b, 0).c = FX;
        self.store(e, 1, V::R(t));
        self.l.is_imm(4, 1, z, t, 0);
        self.l.op(K::And, 8, FZ, FZ, z);
        self.opi(K::Shr, 4, FC, t, 8);
        self.x_is_c();
        self.keep(e, 1, t);
        Ok(Done::Next)
    }

    pub(super) fn pack(&mut self, w: u16) -> R<Done> {
        self.need(feat::M20)?;
        let by = self.w();
        let bits = if w & 8 == 0 { 0 } else { 0x20 };
        let (from, to) = if w & 0x40 != 0 { (2, 1) } else { (1, 2) };
        let e = self.ea(w & 7 | bits, from, DN | DEC)?;
        let (v, t, x) = (self.load(e, from), self.t(), self.t());
        if to == 1 {
            self.opi(K::Add, 2, t, v, by as i64);
            self.opi(K::Shr, 2, x, t, 4);
            self.opi(K::And, 4, x, x, 0xf0);
            self.opi(K::And, 4, t, t, 15);
            self.l.op(K::Or, 4, t, t, x);
        } else {
            self.opi(K::Shl, 4, x, v, 4);
            self.opi(K::And, 4, x, x, 0xf00);
            self.opi(K::And, 4, t, v, 15);
            self.l.op(K::Or, 4, t, t, x);
            self.opi(K::Add, 2, t, t, by as i64)
        }
        let e = self.ea(w >> 9 & 7 | bits, to, DN | DEC)?;
        self.store(e, to, V::R(t));
        self.keep(e, to, t);
        Ok(Done::Next)
    }

    pub(super) fn shifts(&mut self, w: u16) -> R<Done> {
        let left = w & 0x100 != 0;
        if w >> 6 & 3 == 3 {
            self.need(feat::M68)?;
            let e = self.ea(w, 2, MEM_ALT)?;
            let e = self.fixed(e)?;
            let a = self.load(e, 2);
            let fl = [self.t(), self.t(), self.t()];
            let r = self.shift(w >> 9 & 3, left, 2, a, V::I(1), fl);
            self.store(e, 2, V::R(r));
            self.nz(2, r);
            for (d, t) in [FC, FV, FX].into_iter().zip(fl) {
                self.mov(8, d, t)
            }
            return Ok(Done::Next);
        }
        let (d, kind, n) = ((w & 7) as u8, w >> 3 & 3, w >> 9 & 7);
        let sz = self.size(w >> 6 & 3)?;
        if kind > 1 {
            self.need(feat::M68)?
        }
        let n = if w & 0x20 != 0 {
            let t = self.t();
            self.opi(K::And, 8, t, n as u8, 63);
            V::R(t)
        } else {
            V::I(if n == 0 { 8 } else { n as u32 })
        };
        let r = self.shift(kind, left, sz, d, n, [FC, FV, FX]);
        self.nz(sz, r);
        self.keep(Ea::D(d), sz, r);
        Ok(Done::Next)
    }

    fn shift(&mut self, kind: u16, left: bool, sz: u8, a: u8, n: V, [c, v, x]: [u8; 3]) -> u8 {
        let bits = sz as i64 * 8;
        let r = self.t();
        // ColdFire does not detect a change of the sign
        let over = kind == 0 && left && self.has(feat::M68);
        match (kind, n) {
            (0 | 1, V::I(n)) => {
                let n = n as i64;
                let k = if left {
                    K::Shl
                } else if kind == 0 {
                    K::Sar
                } else {
                    K::Shr
                };
                self.opi(k, sz, r, a, n);
                if over {
                    let t = self.t();
                    self.opi(K::Sar, sz, t, r, n);
                    self.l.is(5, sz, v, t, a)
                }
                self.opi(K::Shr, sz, c, a, if left { bits - n } else { n - 1 });
                self.opi(K::And, 8, c, c, 1);
                self.mov(8, x, c)
            }
            (0 | 1, V::R(n)) => {
                let (wide, t) = (self.t(), self.t());
                let sext = match sz {
                    1 => K::Sext8,
                    2 => K::Sext16,
                    _ => K::Sext32,
                };
                if kind == 0 {
                    self.l.op(sext, 8, wide, a, ZERO);
                } else {
                    self.mov(sz, wide, a)
                }
                if left {
                    self.l.op(K::Shl, 8, t, wide, n);
                    self.mov(sz, r, t);
                    if over {
                        let y = self.t();
                        self.l.op(sext, 8, y, r, ZERO);
                        self.l.op(K::Sar, 8, y, y, n);
                        self.l.is(5, 8, v, y, wide)
                    }
                    if kind == 0 {
                        self.mov(sz, t, a);
                        self.l.op(K::Shl, 8, t, t, n);
                    }
                    self.opi(K::Shr, 8, c, t, bits)
                } else {
                    self.opi(K::Shl, 8, wide, wide, 1);
                    self.l.op(if kind == 0 { K::Sar } else { K::Shr }, 8, t, wide, n);
                    self.opi(K::Shr, 8, r, t, 1);
                    self.mov(sz, r, r);
                    self.mov(8, c, t)
                }
                self.opi(K::And, 8, c, c, 1);
                self.l.pick(8, x, n, c, FX)
            }
            (2, V::I(n)) => {
                let n = n as i64;
                let t = self.t();
                let (go, back, last) = if left { (K::Shl, K::Shr, n - 1) } else { (K::Shr, K::Shl, bits - n) };
                self.opi(go, sz, r, a, n);
                self.opi(K::Shl, sz, t, FX, last);
                self.l.op(K::Or, sz, r, r, t);
                if n > 1 {
                    self.opi(back, sz, t, a, bits + 1 - n);
                    self.l.op(K::Or, sz, r, r, t);
                }
                self.opi(K::Shr, sz, c, a, if left { bits - n } else { n - 1 });
                self.opi(K::And, 8, c, c, 1);
                self.mov(8, x, c)
            }
            (2, V::R(n)) => {
                self.l
                    .call(F::rox.number(), arg::of(arg::R, arg::R, arg::R, arg::R), r, a, n, bits | (left as i64) << 8)
                    .c = FX;
                self.opi(K::Shr, 8, c, r, 32);
                self.mov(4, r, r);
                self.mov(8, x, c)
            }
            (_, n) => {
                self.op(if left { K::Rol } else { K::Ror }, sz, r, a, n);
                if left {
                    self.opi(K::And, 8, c, r, 1)
                } else {
                    self.opi(K::Shr, sz, c, r, bits - 1)
                }
                if let V::R(n) = n {
                    self.l.pick(8, c, n, c, ZERO)
                }
                if x != FX {
                    self.mov(8, x, FX)
                }
            }
        }
        if !over {
            self.set(v, false)
        }
        r
    }

    pub(super) fn bit_field(&mut self, w: u16) -> R<Done> {
        self.need(feat::M20)?;
        let x = self.w();
        let (how, d) = (w >> 8 & 7, (x >> 12 & 7) as u8);
        let changes = matches!(how, 2 | 4 | 6 | 7);
        let e = self.ea(w, 4, DN | if changes { CONTROL_ALT } else { CONTROLS })?;
        let off = if x & 0x800 != 0 { V::R((x >> 6 & 7) as u8) } else { V::I((x >> 6 & 31) as u32) };
        let width = if x & 0x20 != 0 { V::R((x & 7) as u8) } else { V::I(((x & 31) as u32).wrapping_sub(1) % 32 + 1) };
        let v = match e {
            Ea::D(v) => v,
            e => {
                let a = self.place(e)?;
                if let (V::I(off), V::I(width)) = (off, width) {
                    return self.field_at(how, d, a, off, width);
                }
                self.l.call_big(F::fields.number(), ZERO, a, ZERO, x as i64 | (how as i64) << 16);
                return Ok(Done::Next);
            }
        };
        let s = match width {
            V::I(n) => V::I(32 - n),
            V::R(n) => {
                let t = self.t();
                self.l.op(K::Sub, 4, t, ZERO, n);
                self.opi(K::And, 4, t, t, 31);
                V::R(t)
            }
        };
        let (f, t) = (self.t(), self.t());
        let src = if how == 7 { d } else { v };
        if how == 7 {
            self.op(K::Shl, 4, f, src, s)
        } else {
            self.op(K::Rol, 4, f, src, off);
            self.op(K::Shr, 4, f, f, s);
            self.op(K::Shl, 4, f, f, s)
        }
        self.nz(4, f);
        self.set(FV, false);
        self.set(FC, false);
        match how {
            0 => {}
            1 => self.op(K::Shr, 4, d, f, s),
            3 => self.op(K::Sar, 4, d, f, s),
            5 => {
                let n = self.t();
                self.l.movi(n, 32);
                self.op(K::Sub, 4, n, n, s);
                self.l.pure(Pure::Lzcnt, 4, t, f, ZERO).fl = 0;
                self.l.pick(4, t, f, t, n);
                let off = match off {
                    V::R(r) => {
                        self.opi(K::And, 4, n, r, 31);
                        V::R(n)
                    }
                    v => v,
                };
                self.op(K::Add, 4, d, t, off)
            }
            _ => {
                let m = self.t();
                self.l.movi(m, 0xffff_ffff);
                self.op(K::Shl, 4, m, m, s);
                self.op(K::Ror, 4, m, m, off);
                if how == 2 {
                    self.l.op(K::Xor, 4, v, v, m);
                } else if how == 6 {
                    self.l.op(K::Or, 4, v, v, m);
                } else {
                    self.l.op(K::Not, 4, m, m, ZERO);
                    self.op(K::Ror, 4, f, f, off);
                    self.l.op(K::And, 4, v, v, m);
                    if how == 7 {
                        self.l.op(K::Or, 4, v, v, f);
                    }
                }
            }
        }
        Ok(Done::Next)
    }

    fn field_at(&mut self, how: u16, d: u8, a: u8, off: u32, width: u32) -> R<Done> {
        let (first, at) = (off & 7, off as i64 / 8);
        let n = first.wrapping_add(width).div_ceil(8);
        let (one, two) = match n {
            1 | 2 | 4 => (n as u8, false),
            n => (n as u8 - 1, true),
        };
        let (v, t, f) = (self.t(), self.t(), self.t());
        self.l.read(one, false, v, a, at);
        if two {
            self.l.read(1, false, t, a, at + one as i64);
            self.opi(K::Shl, 8, v, v, 8);
            self.l.op(K::Or, 8, v, v, t);
        }
        let (shift, mask) = ((n * 8 - first - width) as i64, (1u64 << width) - 1);
        self.opi(K::Shr, 8, f, v, shift);
        self.opi(K::And, 8, f, f, mask as i64);
        if how == 7 {
            self.opi(K::And, 8, f, d, mask as i64)
        }
        if matches!(how, 2 | 4 | 6 | 7) {
            let m = (mask << shift) as i64;
            match how {
                2 => self.opi(K::Xor, 8, v, v, m),
                6 => self.opi(K::Or, 8, v, v, m),
                _ => self.opi(K::And, 8, v, v, !m),
            }
            if how == 7 {
                self.opi(K::Shl, 8, t, f, shift);
                self.l.op(K::Or, 8, v, v, t);
            }
            if two {
                self.l.op(K::Probe, 8, ZERO, a, n as u8).imm = at;
                self.l.write(1, v, a, at + one as i64, t);
                self.opi(K::Shr, 8, v, v, 8)
            }
            self.l.write(one, v, a, at, t)
        }
        self.opi(K::Shr, 8, FN, f, width as i64 - 1);
        self.l.is_imm(4, 8, FZ, f, 0);
        self.set(FV, false);
        self.set(FC, false);
        match how {
            1 => self.mov(4, d, f),
            3 => {
                self.opi(K::Shl, 4, t, f, 32 - width as i64);
                self.opi(K::Sar, 4, d, t, 32 - width as i64)
            }
            5 => {
                self.opi(K::Shl, 4, t, f, 32 - width as i64);
                self.l.pure(Pure::Lzcnt, 4, t, t, ZERO).fl = 0;
                let none = self.t();
                self.l.movi(none, width as u64);
                self.l.pick(4, t, f, t, none);
                self.opi(K::Add, 4, d, t, off as i64)
            }
            _ => {}
        }
        Ok(Done::Next)
    }
}
