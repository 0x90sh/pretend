//! Instructions that were chosen before registers are: operands from memory, results in the register
//! of an argument, masks, and the few that stand for more than one instruction.

use crate::codes::{cc, move_vector};
use crate::lower::{pvec, Low, Res, MASK, P};
use crate::mach::{Addr, Base, K};
use crate::table::{evex, masked_lanes, shape, Chosen};
use iced_x86::Code::{self, *};
use pretend_ssa::real::{Order, Round};
use pretend_ssa::{Level, Op, Place, Ty, Val};
use regalloc2::VReg;

/// The size of the lanes that this instruction takes from one of two vectors.
fn blended(c: Code) -> Option<u32> {
    Some(match c {
        EVEX_Vpblendmb_xmm_k1z_xmm_xmmm128
        | EVEX_Vpblendmb_ymm_k1z_ymm_ymmm256
        | EVEX_Vpblendmb_zmm_k1z_zmm_zmmm512 => 1,
        EVEX_Vpblendmw_xmm_k1z_xmm_xmmm128
        | EVEX_Vpblendmw_ymm_k1z_ymm_ymmm256
        | EVEX_Vpblendmw_zmm_k1z_zmm_zmmm512 => 2,
        EVEX_Vpblendmd_xmm_k1z_xmm_xmmm128b32
        | EVEX_Vpblendmd_ymm_k1z_ymm_ymmm256b32
        | EVEX_Vpblendmd_zmm_k1z_zmm_zmmm512b32 => 4,
        EVEX_Vpblendmq_xmm_k1z_xmm_xmmm128b64
        | EVEX_Vpblendmq_ymm_k1z_ymm_ymmm256b64
        | EVEX_Vpblendmq_zmm_k1z_zmm_zmmm512b64 => 8,
        _ => return None,
    })
}

impl Low<'_> {
    /// Bytes of the register that an instruction names for a value of this type.
    fn register_size(ty: Ty) -> u8 {
        match ty {
            Ty::V512 => 64,
            Ty::V256 => 32,
            Ty::I64 => 8,
            t if t.is_int() => 4,
            _ => 16,
        }
    }

    /// Whether a value can be read from the constants of the function. Zeros and ones are made.
    fn is_data(&self, v: Val) -> bool {
        let size = self.f.ty(v).bytes() as usize;
        match self.f.op(v) {
            Op::Real(n) => n != 0,
            Op::Wide(n) => ![0, 0xff].iter().any(|k| self.f.wide[n as usize][..size].iter().all(|b| b == k)),
            _ => false,
        }
    }

    /// A value for an instruction that reads `size` bytes of it, from memory if that is possible.
    fn vector_rm(&mut self, v: Val, size: u8) -> P {
        let ty = self.f.ty(v);
        let whole = ty.bytes() as u8;
        let named = Self::register_size(ty);
        // without the newer encodings an address has to be a multiple of 16
        let loose = size <= 8 || self.f.level >= Level::Avx;
        if loose && whole >= size {
            if let (Op::Load(m), true) = (self.f.op(v), self.foldable(v, whole)) {
                let at = self.addr(self.f.inst(v).a[0], m.space);
                return P::Mem(at);
            }
            if self.is_data(v) {
                let b = self.constant_bytes(v);
                return P::Mem(Addr::of(Base::Data(self.datum(b, whole)), 0));
            }
        }
        let r = self.reg(v);
        if loose && whole >= size && !self.is_mask(v) {
            P::Any(r, named)
        } else {
            P::Use(r, named)
        }
    }

    pub fn constant_bytes(&self, v: Val) -> [u8; 64] {
        let mut b = [0; 64];
        match self.f.op(v) {
            Op::Real(n) | Op::Con(n) => b[..8].copy_from_slice(&n.to_le_bytes()),
            Op::Wide(n) => b = self.f.wide[n as usize],
            _ => {}
        }
        b
    }

    fn comes_from_memory(&self, v: Val, size: u8) -> bool {
        let whole = self.f.ty(v).bytes() as u8;
        (size <= 8 || self.f.level >= Level::Avx) && whole >= size && (self.foldable(v, whole) || self.is_data(v))
    }

    /// Makes an instruction whose code is known already.
    pub fn chosen(&mut self, v: Val, n: u32, c: Chosen) -> Res<()> {
        let n = &self.f.natives[n as usize];
        let gets = self.gets.get(&v).cloned().unwrap_or_default();
        let gets: Vec<(u32, Val)> = gets.into_iter().filter(|g| self.need[g.1 .0 as usize]).collect();
        let get = gets.first().map(|g| g.1);
        if n.ins.first() == Some(&Place::Address(0)) {
            return self.masked_memory(get, n, c);
        }
        if c.code == Ldmxcsr_m32 {
            self.vector_rounding(c.imm.unwrap_or(8));
            return Ok(());
        }
        let Some(get) = get else { return Ok(()) };
        if self.is_long(get) {
            self.make_long(get);
            return Ok(());
        }
        match c.code {
            INVALID => {
                let (d, r) = (self.own(get), self.reg(n.args[0]));
                self.copy(d, r)
            }
            Fistp_m64int => {
                let all = [Round::Now, Round::Near, Round::Down, Round::Up, Round::Zero];
                let r = all[c.imm.unwrap_or(0).min(4) as usize];
                self.whole(get, r, n.args[0])
            }
            Blendvps_xmm_xmmm128 | Blendvpd_xmm_xmmm128 | Pblendvb_xmm_xmmm128 => {
                let d = self.own(get);
                let [y, x, m] = [0, 1, 2].map(|i| self.reg(n.args[i]));
                self.op(c.code, &[P::Tied(d, y, 16), P::Use(x, 16), P::In(m, pvec(0))])
            }
            Movdqa_xmm_xmmm128 => self.pack(&n.args, &gets, c.imm.unwrap_or(1)),
            _ if c.masked && self.merge(get, &n.args, c) => {}
            _ => self.plain(get, n, c)?,
        }
        Ok(())
    }

    /// Lets an operation change only some lanes, where these are chosen right behind it.
    fn merge(&mut self, get: Val, args: &[Val], c: Chosen) -> bool {
        let Some(lane) = blended(c.code) else { return false };
        let &[rest, x, mask] = args else { return false };
        let i = self.f.inst(x);
        let (Op::Get(0), true) = (i.op, self.is_used_once(x)) else { return false };
        let Op::Native(n) = self.f.op(i.a[0]) else { return false };
        let n = &self.f.natives[n as usize];
        let Some(o) = Chosen::of(n).filter(|o| !o.masked && masked_lanes(o.code) == Some(lane)) else { return false };
        if self.gets.get(&i.a[0]).is_none_or(|g| g.len() != 1) || self.f.effects(i.a[0]).state && !self.is_quiet(x) {
            return false;
        }
        let kind = |v: Val| match self.f.ty(v) {
            Ty::V128 => b'x',
            Ty::V256 => b'y',
            Ty::V512 => b'z',
            _ => 0,
        };
        let mut letters: Vec<u8> = [x].iter().chain(&n.args).map(|v| kind(*v)).collect();
        letters.extend(o.imm.map(|_| b'i'));
        let Some((code, false)) = evex(o.code, &letters) else { return false };
        if !code.op_code().can_use_op_mask_register() {
            return false;
        }
        let mut list = n.args.clone();
        let size = code.op_code().memory_size().size() as u8;
        if o.commutes && self.comes_from_memory(list[0], size) && !self.comes_from_memory(list[1], size) {
            list.swap(0, 1)
        }
        let (d, out) = (self.own(get), Self::register_size(i.ty));
        let zero = matches!(self.f.op(rest), Op::Wide(_)) && self.constant_bytes(rest) == [0; 64];
        let mut parts = vec![if zero { P::Def(d, out) } else { P::Tied(d, self.reg(rest), out) }];
        for (k, a) in list.iter().enumerate() {
            parts.push(match k + 1 == list.len() {
                true => self.vector_rm(*a, size),
                false => P::Use(self.reg(*a), Self::register_size(self.f.ty(*a))),
            })
        }
        parts.extend(o.imm.map(|n| Self::imm(n as i64)));
        parts.push(P::Masked(self.reg(mask), zero));
        self.op(code, &parts);
        true
    }

    fn plain(&mut self, get: Val, n: &pretend_ssa::Native, c: Chosen) -> Res<()> {
        let mut args = n.args.clone();
        let mask = if c.masked { args.pop() } else { None };
        let info = c.code.op_code();
        let places = shape(c.code).ok_or_else(|| format!("nothing is known about {:?}", c.code))?;
        let count = (info.op_count() as usize).saturating_sub(c.imm.is_some() as usize);
        let tied = args.len() == count;
        if !tied && args.len() + 1 != count {
            return Err(format!("{:?} does not take {} values", c.code, args.len()));
        }
        let first = !tied as usize;
        let size = info.memory_size().size() as u8;
        let is_open = |i: usize| places[i + first].is_ascii_uppercase();
        if c.commutes && args.len() == 2 && is_open(1) && !self.comes_from_memory(args[1], size) {
            let better = tied && !self.dies(args[0]) && self.dies(args[1]);
            if better || self.comes_from_memory(args[0], size) {
                args.swap(0, 1)
            }
        }
        let d = self.own(get);
        let out = if self.is_mask(get) { 8 } else { Self::register_size(self.f.ty(get)) };
        let mut parts = vec![];
        if !tied {
            parts.push(P::Def(d, out))
        }
        for (i, a) in args.iter().enumerate() {
            let named = if self.is_mask(*a) { 8 } else { Self::register_size(self.f.ty(*a)) };
            parts.push(if i == 0 && tied {
                P::Tied(d, self.reg(*a), named)
            } else if is_open(i) && !self.is_mask(*a) {
                self.vector_rm(*a, size)
            } else {
                P::Use(self.reg(*a), named)
            })
        }
        parts.extend(c.imm.map(|n| Self::imm(n as i64)));
        if let Some(m) = mask {
            parts.push(P::Masked(self.reg(m), c.zero))
        }
        self.op(c.code, &parts);
        Ok(())
    }

    /// Loads or stores the lanes of a mask.
    fn masked_memory(&mut self, get: Option<Val>, n: &pretend_ssa::Native, c: Chosen) -> Res<()> {
        let (mask, x) = (n.args[1], n.args[2]);
        let ty = self.f.ty(x);
        let size = Self::register_size(ty);
        let at = P::Mem(self.addr(n.args[0], c.space));
        let m = self.reg(mask);
        let loads = !n.outs.is_empty();
        let d = match get {
            Some(g) => self.own(g),
            None => self.temp(ty),
        };
        let parts = match (loads, c.masked) {
            (true, true) => vec![P::Tied(d, self.reg(x), size), at, P::Masked(m, c.zero)],
            (true, false) => vec![P::Def(d, size), P::Use(m, size), at],
            (false, true) => vec![at, P::Use(self.reg(x), size), P::Masked(m, false)],
            (false, false) => vec![at, P::Use(m, size), P::Use(self.reg(x), size)],
        };
        self.op(c.code, &parts);
        Ok(())
    }

    /// Moves lanes with a loop, from one copy of the vector in memory to another one.
    fn pack(&mut self, args: &[Val], gets: &[(u32, Val)], how: u8) {
        let (lane, packs) = (how & 15, how & 16 != 0);
        let vectors: Vec<Val> = args.iter().copied().filter(|v| self.f.ty(*v).is_vector()).collect();
        let masks = &args[vectors.len()..];
        let size = vectors.first().map_or(16, |v| self.f.ty(*v).bytes());
        let total = size * vectors.len() as u32;
        self.temp = self.temp.max(2 * total as i64 + 8);
        let place = |n: u32| Addr::of(Base::Temp, n as i64);
        for (i, v) in vectors.iter().enumerate() {
            self.store_to(place(i as u32 * size), *v)
        }
        let mut parts: Vec<P> = [4, 4, if lane == 1 { 1 } else { 4 }]
            .map(|s| {
                let t = self.fresh(crate::lower::INT, self.word);
                P::ScratchArg(t, s)
            })
            .to_vec();
        if masks.len() == 1 {
            let m = self.reg(masks[0]);
            parts.push(P::LateUse(m))
        } else {
            for (i, m) in masks.iter().enumerate() {
                self.store_to(place(2 * total + 4 * i as u32), *m)
            }
        }
        parts.push(P::Mem(place(0)));
        self.push(K::Pack(lane, (total / lane as u32) as u8, packs), &parts);
        for (i, g) in gets {
            let d = self.own(*g);
            self.load_from(d, self.f.ty(*g), place(total + i * size))
        }
    }

    /// Sets the flags for two floating-point numbers and returns the condition.
    pub fn compare_real(&mut self, o: Order, a: Val, b: Val) -> u8 {
        let less = matches!(o, Order::Lt | Order::Le);
        let (x, y) = if less { (b, a) } else { (a, b) };
        match self.f.ty(a) {
            Ty::F80 => self.compare_long(x, y),
            ty => {
                let single = ty == Ty::F32;
                let c = match (less, single) {
                    (true, true) => Comiss_xmm_xmmm32,
                    (true, _) => Comisd_xmm_xmmm64,
                    (_, true) => Ucomiss_xmm_xmmm32,
                    _ => Ucomisd_xmm_xmmm64,
                };
                let r = self.reg(x);
                let y = self.vector_rm(y, ty.bytes() as u8);
                self.op(c, &[P::Use(r, 16), y])
            }
        }
        match o {
            Order::Eq => cc::SAME,
            Order::Lt => cc::A,
            Order::Le => cc::AE,
            Order::Un => cc::P,
        }
    }

    /// Moves between memory and a vector register.
    pub fn load_vector(&mut self, d: VReg, bytes: u8, at: P) {
        self.op(move_vector(bytes, false), &[P::Def(d, bytes.max(16)), at])
    }

    pub fn store_vector(&mut self, at: P, r: VReg, bytes: u8) {
        self.op(move_vector(bytes, true), &[at, P::Use(r, bytes.max(16))])
    }

    pub fn is_mask(&self, v: Val) -> bool {
        self.class(v) == MASK
    }
}
