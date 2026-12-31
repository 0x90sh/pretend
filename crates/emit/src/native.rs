//! Instructions that are kept as they are, with other registers, and conditions on their flags.

use crate::lower::{pmask, preg, pvec, Low, Special, INT, MASK, P, SYSTEM, VEC};
use crate::mach::{Addr, Arg, Base, K};
use crate::x87;
use iced_x86::{
    Code, Decoder, DecoderOptions, Encoder, EncodingKind, FlowControl, Instruction, InstructionInfoFactory, OpAccess,
    OpKind, Register,
};
use pretend_ssa::fold::{number, signed};
use pretend_ssa::{Level, Native, Op, Place, Space, Spot, Ty, Val};
use regalloc2::{PReg, VReg};

#[derive(Clone, Debug)]
pub struct Plan {
    pub inst: Instruction,
    /// Operand of the instruction, operand of the allocator, size of the register in bytes.
    pub regs: Vec<(u32, u8, u8)>,
    /// A vector of addresses stays, only its base is replaced.
    pub vsib: bool,
}

pub fn decode(n: &Native, bits: u32) -> Result<Instruction, String> {
    let i = Decoder::with_ip(bits, &n.code, n.at, DecoderOptions::NONE).decode();
    if i.is_invalid() || i.len() != n.code.len() {
        return Err(format!("the bytes kept from {:#x} are no single instruction", n.at));
    }
    Ok(i)
}

/// What the processor needs for the instruction beyond the usual.
pub fn level(n: &Native, bits: u32) -> Option<Level> {
    let i = decode(n, bits).ok()?;
    match i.code().encoding() {
        EncodingKind::VEX => Some(Level::Avx),
        EncodingKind::EVEX => Some(Level::Avx512),
        _ => None,
    }
}

/// Size of a register that the allocator knows.
fn size(r: Register) -> Option<u8> {
    match r.size() {
        n @ (1 | 2 | 4 | 8) if r.is_gpr() => Some(n as u8),
        n @ (16 | 32 | 64) if r.is_vector_register() => Some(n as u8),
        _ if r.is_k() => Some(8),
        _ => None,
    }
}

fn is_high(r: Register) -> bool {
    matches!(r, Register::AH | Register::CH | Register::DH | Register::BH)
}

fn number_of(r: Register) -> PReg {
    let full = r.full_register();
    if r.is_gpr() {
        preg(if is_high(r) { r.number() as u8 & 3 } else { full.number() as u8 })
    } else if r.is_k() {
        pmask(r.number() as u8)
    } else {
        pvec(full.number() as u8)
    }
}

fn writes(a: OpAccess) -> bool {
    matches!(a, OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite)
}

/// Whether the operand can name another register.
fn is_replaceable(i: &Instruction, op: u32, bits: u32) -> bool {
    let r = i.op_register(op);
    if r.is_k() {
        return false;
    }
    let first = if r.is_gpr() { crate::codes::gpr(1, r.size() as u8) } else { crate::codes::vector(1, r.size() as u8) };
    [first, first + 1u32].iter().filter(|x| **x != r).any(|x| {
        let mut j = *i;
        if is_high(r) {
            // the rest of the instruction may need a prefix that excludes the high bytes
            for k in 0..j.op_count() {
                if j.op_kind(k) == OpKind::Register && j.op_register(k) == r {
                    j.set_op_register(k, Register::CL)
                }
            }
        }
        j.set_op_register(op, *x);
        Encoder::new(bits).encode(&j, i.ip()).is_ok()
    })
}

/// A listed operand with the same register as this one.
fn free_of(
    i: &Instruction,
    op: u32,
    given: &dyn Fn(Place) -> Option<Val>,
    result: &dyn Fn(Place) -> Option<(u32, Ty)>,
) -> Option<u32> {
    let full = i.op_register(op).full_register();
    (0..i.op_count()).find(|k| {
        let p = Place::Operand(*k as u8);
        *k != op
            && i.op_kind(*k) == OpKind::Register
            && i.op_register(*k).full_register() == full
            && (given(p).is_some() || result(p).is_some())
    })
}

type Res<T> = Result<T, String>;

impl Low<'_> {
    /// Adds the instruction. A copy only sets the flags.
    pub fn native(&mut self, v: Val, n: u32, copy: bool) -> Res<()> {
        let bits = self.f.bits;
        let n = &self.f.natives[n as usize];
        let inst = decode(n, bits)?;
        // the stack is only the way that the flags take
        if matches!(inst.code(), Code::Pushfq | Code::Pushfd) {
            let all = self.gets.get(&v).into_iter().flatten();
            let get = all.map(|g| g.1).find(|g| !copy && self.need[g.0 as usize]);
            if let Some(g) = get {
                let d = self.own(g);
                self.push(K::FlagsOut, &[P::Def(d, self.word)])
            }
            return Ok(());
        }
        if let (Code::Popfq | Code::Popfd, Some(a)) = (inst.code(), n.args.first()) {
            let r = self.reg(*a);
            self.push(K::FlagsIn(SYSTEM), &[P::Use(r, self.word)]);
            return Ok(());
        }
        let vector = matches!(inst.code(), Code::Ldmxcsr_m32 | Code::VEX_Vldmxcsr_m32);
        if let ([Place::Fixed(Spot::Control | Spot::Mxcsr)], true) =
            (&n.ins[..], vector || inst.code() == Code::Fldcw_m2byte)
        {
            // the memory operand is only an example
            self.write_control(n.args[0], vector);
            return Ok(());
        }
        let bad = |s: &str| Err(format!("the instruction at {:#x} {s}", n.at));
        if self.stack.exact && n.ins.iter().any(|p| matches!(p, Place::Fixed(Spot::Stack(_)))) {
            // such a frame has no room that belongs to nobody
            return bad("takes arguments from the stack in a function whose calls find theirs at fixed places");
        }
        if matches!(inst.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64)
            || matches!(inst.op0_kind(), OpKind::FarBranch16 | OpKind::FarBranch32)
            || matches!(
                inst.flow_control(),
                FlowControl::Return | FlowControl::IndirectBranch | FlowControl::IndirectCall
            )
        {
            return bad("jumps");
        }
        let mut factory = InstructionInfoFactory::new();
        let info = factory.info(&inst).clone();
        let used = info.used_registers();
        if used.iter().any(|u| u.register().full_register32() == Register::ESP) {
            return bad("uses the stack pointer");
        }
        let gets = if copy { vec![] } else { self.gets.get(&v).cloned().unwrap_or_default() };
        let given = |p: Place| n.ins.iter().position(|q| *q == p).map(|k| n.args[k]);
        let result = |p: Place| n.outs.iter().position(|q| q.0 == p).map(|k| (k as u32, n.outs[k].1));
        for p in n.ins.iter().chain(n.outs.iter().map(|o| &o.0)) {
            let ok = match p {
                Place::Operand(k) => {
                    let k = *k as u32;
                    k < inst.op_count() && inst.op_kind(k) == OpKind::Register && size(inst.op_register(k)).is_some()
                }
                Place::Address(k) => (*k as u32) < inst.op_count() && inst.op_kind(*k as u32) == OpKind::Memory,
                Place::Fixed(Spot::Stack(at)) => !self.narrow() && (0..1 << 12).contains(at) && result(*p).is_none(),
                Place::Fixed(Spot::Flags | Spot::St(0..=7) | Spot::Status | Spot::Control | Spot::Mxcsr) => true,
                Place::Fixed(Spot::Mask(0)) => self.f.level == Level::Avx512,
                Place::Fixed(s) => self.fixed(*s).is_ok(),
            };
            if !ok {
                return bad("has an operand that does not fit");
            }
        }

        // registers that the instruction needs where they are
        let mut fixed_in: Vec<(PReg, Val)> = vec![];
        let mut fixed_out: Vec<(PReg, u32, Ty)> = vec![];
        let mut free: Vec<(u32, u8, Option<Val>, Option<(u32, Ty)>)> = vec![];
        let mut stays_high = false;
        // operands that name the register of another one
        let mut copies: Vec<(u32, u32)> = vec![];
        for k in 0..inst.op_count() {
            if inst.op_kind(k) != OpKind::Register {
                continue;
            }
            let r = inst.op_register(k);
            let (a, o) = (given(Place::Operand(k as u8)), result(Place::Operand(k as u8)));
            if a.is_none() && o.is_none() {
                match free_of(&inst, k, &given, &result) {
                    Some(other) => copies.push((k, other)),
                    None => stays_high |= is_high(r),
                }
                continue;
            }
            if is_replaceable(&inst, k, bits) {
                free.push((k, size(r).unwrap_or(8), a, o))
            } else if is_high(r) {
                return bad("needs the second byte of a register");
            } else {
                fixed_in.extend(a.map(|a| (number_of(r), a)));
                fixed_out.extend(o.map(|(n, t)| (number_of(r), n, t)))
            }
        }
        let (mut flags, mut special, mut on_stack) = (None, Special::default(), 0);
        for (p, a) in n.ins.iter().zip(&n.args) {
            match p {
                Place::Fixed(Spot::Flags) => flags = Some(*a),
                // the system reads further arguments above the stack pointer
                Place::Fixed(Spot::Stack(at)) => {
                    self.out = self.out.max(*at as i64 + 8);
                    self.store_to(Addr::of(Base::Out, *at as i64), *a)
                }
                Place::Fixed(s) if self.special_in(*s, *a, &mut special) => {}
                Place::Fixed(s) => fixed_in.push((self.fixed(*s)?, *a)),
                _ => {}
            }
        }
        for (k, (p, t)) in n.outs.iter().enumerate() {
            if let Place::Fixed(s @ (Spot::Reg(_) | Spot::Vec(_) | Spot::Mask(1..))) = p {
                fixed_out.push((self.fixed(*s)?, k as u32, *t))
            }
        }
        // the register that the allocator does not know
        fixed_in.retain(|x| {
            let known = x.0 != pmask(0);
            if !known {
                self.others.add(Spot::Mask(0));
                let r = self.as_mask(x.1);
                self.op(Code::VEX_Kmovq_kr_km64, &[P::K0, P::Use(r, 8)])
            }
            known
        });
        let zeroth = fixed_out.iter().position(|x| x.0 == pmask(0)).map(|k| fixed_out.remove(k));
        let mut killed: Vec<PReg> = vec![];
        for u in used.iter().filter(|u| writes(u.access())) {
            let r = u.register();
            if size(r.full_register32()).is_none() && size(r).is_none() {
                continue;
            }
            let at = number_of(r);
            if at == pmask(0) {
                self.others.add(Spot::Mask(0))
            }
            let named = free.iter().any(|f| number_of(inst.op_register(f.0)) == at && writes(info.op_access(f.0)));
            if !named && !fixed_out.iter().any(|o| o.0 == at) && !killed.contains(&at) && at != pmask(0) {
                killed.push(at)
            }
        }

        self.legacy = stays_high;
        let mut parts: Vec<P> = vec![];
        let mut later: Vec<(VReg, Ty, VReg)> = vec![];
        let mut regs = vec![];
        let mut vsib = false;
        for k in 0..inst.op_count() {
            if inst.op_kind(k) != OpKind::Memory {
                continue;
            }
            vsib = inst.is_vsib();
            let base = inst.memory_base();
            if vsib && bits == 64 && (base.is_gpr32() || base == Register::None && inst.memory_displ_size() == 4) {
                self.legacy = false;
                return bad("calculates its addresses with 32 bits");
            }
            match given(Place::Address(k as u8)) {
                Some(a) if vsib => {
                    // the place of the index is taken by the vector
                    let i = *self.f.inst(a);
                    let far = if i.op == Op::Add { self.f.con(i.a[1]) } else { None };
                    let far = far.and_then(|n| i32::try_from(signed(n, i.ty)).ok());
                    let r = self.reg(if far.is_some() { i.a[0] } else { a });
                    parts.push(P::Mem(Addr::of(Base::Reg(r), far.unwrap_or(0) as i64)))
                }
                Some(a) => {
                    let a = self.addr(a, Space::Flat);
                    parts.push(P::Mem(a))
                }
                None if inst.is_ip_rel_memory_operand() => {
                    let at = inst.ip_rel_memory_address();
                    parts.push(P::Mem(crate::mach::Addr::of(Base::Image(at), 0)))
                }
                None if inst.memory_base() == Register::None && inst.memory_index() == Register::None => {}
                None => {
                    self.legacy = false;
                    return bad("has an address without a value");
                }
            }
        }
        let mut taken: Vec<PReg> = fixed_in.iter().map(|x| x.0).chain(fixed_out.iter().map(|x| x.0)).collect();
        taken.extend(&killed);
        // the allocator does not take a register that is read and written in place next to a fixed
        // one that is too
        let crowded = self.legacy
            || self.narrow() && free.iter().any(|f| f.1 == 1)
            || fixed_in.iter().any(|i| killed.contains(&i.0) || fixed_out.iter().any(|o| o.0 == i.0));
        // it does not limit such a register either, and only one encoding knows the upper half
        let low = self.high && inst.code().encoding() != EncodingKind::EVEX;
        // the processor refuses a gather whose vectors share a register
        let mut apart: Vec<usize> = if vsib { fixed_in.iter().map(|x| self.root(x.1)).collect() } else { vec![] };
        for (k, s, a, o) in free {
            let vector = s >= 16;
            let changes = writes(info.op_access(k));
            let d = o.map(|(n, t)| {
                let get = gets.iter().find(|g| g.0 == n && self.need[g.1 .0 as usize]);
                self.result_place(get.map(|g| g.1), t, vector, &mut later)
            });
            let mut x = a.map(|a| if vector { self.as_vec(a) } else { self.reg(a) });
            if let (true, Some(v), Some(r)) = (vsib && changes, a, x) {
                if apart.contains(&self.root(v)) {
                    let t = self.fresh(r.class(), self.m.width[r.vreg()]);
                    self.copy(t, r);
                    x = Some(t)
                }
                apart.push(self.root(v))
            }
            let spare = |l: &mut Self| {
                if vector {
                    l.fresh(VEC, s)
                } else {
                    l.temp(l.f.word())
                }
            };
            let part = match (x, d) {
                (Some(x), None) if !changes => P::Use(x, s),
                (Some(x), d) => {
                    let d = d.unwrap_or_else(|| spare(self));
                    if crowded || low && vector {
                        let all = if vector { [5, 4, 3, 2, 1, 0, 6, 7] } else { [1, 2, 0, 3, 6, 7, 5, 5] };
                        let at = all.iter().map(|n| if vector { pvec(*n) } else { preg(*n) });
                        let Some(at) = at.into_iter().find(|r| !taken.contains(r)) else {
                            self.legacy = false;
                            return bad("needs more registers than there are");
                        };
                        taken.push(at);
                        parts.push(P::In(x, at));
                        P::OutArg(d, at, s)
                    } else {
                        P::Tied(d, x, s)
                    }
                }
                (None, Some(d)) if vsib => P::ScratchArg(d, s),
                (None, Some(d)) => P::Def(d, s),
                (None, None) => continue,
            };
            regs.push((k, parts.len() as u8, s));
            parts.push(part)
        }
        for (at, a) in fixed_in {
            let x = match at.class() {
                MASK => self.as_mask(a),
                VEC => self.as_vec(a),
                _ => self.reg(a),
            };
            parts.push(P::In(x, at))
        }
        for (at, n, t) in fixed_out {
            match gets.iter().find(|g| g.0 == n && self.need[g.1 .0 as usize]) {
                Some(g) if at.class() == MASK => {
                    let d = self.mask_place(g.1, t, &mut later);
                    parts.push(P::Out(d, at))
                }
                Some(g) => {
                    let d = self.result_place(Some(g.1), t, at.class() != INT, &mut later);
                    parts.push(P::Out(d, at))
                }
                None => parts.push(P::Kill(at)),
            }
        }
        if let Some(last) = special.long.iter().map(|x| x.0 as i32).max() {
            on_stack = 1 + last
        }
        self.write_special(special);
        parts.extend(killed.into_iter().map(P::Kill));
        if let Some(v) = flags {
            let is_flags = |k: u32| n.outs[k as usize].0 == Place::Fixed(Spot::Flags);
            let kept = copy || gets.iter().any(|g| is_flags(g.0));
            // a count of zero leaves all flags as they were
            let maybe = inst.has_rep_prefix()
                || inst.has_repne_prefix()
                || (1..inst.op_count())
                    .any(|k| inst.op_kind(k) == OpKind::Register && inst.op_register(k) == Register::CL);
            let matter = match kept {
                true if maybe => u32::MAX,
                true => inst.rflags_read() | !(inst.rflags_written() | inst.rflags_cleared() | inst.rflags_set()),
                false => inst.rflags_read(),
            };
            let bits = [(1, 0x800), (2, 0x80), (4, 0x40), (8, 0x10), (16, 1), (32, 4)];
            // in the order of RflagsBits: OF, SF, ZF, AF, CF, PF
            let mask = bits.iter().filter(|b| matter & b.0 != 0).map(|b| b.1).sum();
            self.flags_in(v, mask)
        }
        self.evex = inst.code().encoding() == EncodingKind::EVEX;
        self.push(K::Native(self.natives.len() as u32), &parts);
        self.evex = false;
        let made = self.cur.last_mut().unwrap();
        made.args = [Arg::None; 4];
        for r in &mut regs {
            r.1 = self.slots[r.1 as usize]
        }
        for (k, other) in copies {
            if let Some(r) = regs.iter().find(|r| r.0 == other).copied() {
                regs.push((k, r.1, size(inst.op_register(k)).unwrap_or(8)))
            }
        }
        self.legacy = false;
        self.natives.push(Plan { inst, regs, vsib });
        let mut left = vec![];
        for (k, (p, _)) in n.outs.iter().enumerate() {
            let Place::Fixed(s) = p else { continue };
            let get = gets.iter().find(|g| g.0 == k as u32 && self.need[g.1 .0 as usize]).map(|g| g.1);
            if let Some(n) = x87::number(*s) {
                on_stack = on_stack.max(n as i32 + inst.fpu_stack_increment_info().increment() + 1);
                left.extend(get.map(|g| (n, g)))
            } else if let (Spot::Status | Spot::Control | Spot::Mxcsr | Spot::Mask(0), Some(g)) = (*s, get) {
                let d = self.own(g);
                self.special_out(d, *s)
            }
        }
        if n.ins.iter().chain(n.outs.iter().map(|o| &o.0)).any(|p| matches!(p, Place::Fixed(Spot::St(_)))) {
            let count = on_stack - inst.fpu_stack_increment_info().increment();
            self.drain(count.clamp(0, 8) as u8, &left)
        }
        if let Some((_, k, t)) = zeroth {
            if let Some(g) = gets.iter().find(|g| g.0 == k && self.need[g.1 .0 as usize]) {
                let d = self.mask_place(g.1, t, &mut later);
                self.op(Code::VEX_Kmovq_kr_km64, &[P::Def(d, 8), P::K0])
            }
        }
        for (k, (p, _)) in n.outs.iter().enumerate() {
            if *p == Place::Fixed(Spot::Flags) {
                if let Some(g) = gets.iter().find(|g| g.0 == k as u32 && self.need[g.1 .0 as usize]) {
                    let d = self.own(g.1);
                    self.flags_out(d)
                }
            }
        }
        for (d, ty, raw) in later {
            match raw.class() {
                INT => self.op(crate::codes::AND.imm8[2], &[P::Tied(d, raw, 4), Self::imm(1)]),
                MASK => self.from_mask(d, raw, ty),
                _ => self.from_vec(d, ty, raw),
            }
        }
        Ok(())
    }

    /// The value in a mask register.
    fn as_mask(&mut self, v: Val) -> VReg {
        let r = self.reg(v);
        if r.class() == MASK {
            return r;
        }
        let t = self.fresh(MASK, 8);
        if r.class() == INT {
            let (c, s) =
                if self.f.ty(v) == Ty::I64 { (Code::VEX_Kmovq_kr_r64, 8) } else { (Code::VEX_Kmovd_kr_r32, 4) };
            self.op(c, &[P::Def(t, 8), P::Use(r, s)]);
            return t;
        }
        self.temp = self.temp.max(8);
        let at = P::Mem(Addr::of(Base::Temp, 0));
        self.store_vector(at, r, 8);
        self.op(Code::VEX_Kmovq_kr_km64, &[P::Def(t, 8), at]);
        t
    }

    fn from_mask(&mut self, d: VReg, r: VReg, ty: Ty) {
        if d.class() == INT {
            let (c, s) = if ty == Ty::I64 { (Code::VEX_Kmovq_r64_kr, 8) } else { (Code::VEX_Kmovd_r32_kr, 4) };
            return self.op(c, &[P::Def(d, s), P::Use(r, 8)]);
        }
        self.temp = self.temp.max(8);
        let at = P::Mem(Addr::of(Base::Temp, 0));
        self.op(Code::VEX_Kmovq_m64_kr, &[at, P::Use(r, 8)]);
        self.load_vector(d, 8, at)
    }

    /// Where a result in a mask register goes at first.
    fn mask_place(&mut self, get: Val, t: Ty, later: &mut Vec<(VReg, Ty, VReg)>) -> VReg {
        let d = self.own(get);
        if d.class() == MASK {
            return d;
        }
        let raw = self.fresh(MASK, 8);
        later.push((d, t, raw));
        raw
    }

    /// Where a result goes at first. It is moved later if its type needs that.
    fn result_place(&mut self, get: Option<Val>, t: Ty, vector: bool, later: &mut Vec<(VReg, Ty, VReg)>) -> VReg {
        let spare = if vector {
            if t.bytes() > 16 {
                t
            } else {
                Ty::V128
            }
        } else {
            self.f.word()
        };
        let Some(get) = get else { return self.temp(spare) };
        let d = self.own(get);
        if vector && t.is_int() && !self.is_vec(get) || t == Ty::I1 {
            let raw = self.temp(spare);
            later.push((d, t, raw));
            return raw;
        }
        d
    }

    /// The flags of a native instruction and the condition on them that a bit is equal to.
    fn flag_condition(&self, c: Val) -> Option<(Val, u8)> {
        let mut nodes: Vec<Val> = vec![];
        let mut source: Option<Val> = None;
        let mut work = vec![(c, false)];
        while let Some((v, done)) = work.pop() {
            if nodes.contains(&v) {
                continue;
            }
            if done {
                nodes.push(v);
                continue;
            }
            let op = self.f.op(v);
            if let Op::Get(n) = op {
                let Op::Native(k) = self.f.op(self.f.inst(v).a[0]) else { return None };
                if self.f.natives[k as usize].outs[n as usize].0 != Place::Fixed(Spot::Flags) {
                    return None;
                }
                if source.replace(v).is_some_and(|s| self.root(s) != self.root(v)) {
                    return None;
                }
                continue;
            }
            let fits = op.is_pure() && self.f.ty(v).is_int() && !matches!(op, Op::Stack(_) | Op::Image(_) | Op::Undef);
            if !fits || nodes.len() + work.len() > 24 {
                return None;
            }
            work.push((v, true));
            work.extend(self.f.args(v).iter().map(|a| (*a, false)))
        }
        let source = source?;
        let mut all = u16::MAX;
        let mut known: Vec<u64> = vec![0; nodes.len()];
        for n in 0..64u32 {
            let flags =
                [(0, 0), (1, 2), (2, 4), (3, 6), (4, 7), (5, 11)].iter().map(|b| (n >> b.0 & 1) << b.1).sum::<u32>();
            for (k, v) in nodes.iter().enumerate() {
                let i = self.f.inst(*v);
                let mut a = [0; 3];
                for (x, a) in a.iter_mut().zip(self.f.args(*v)).map(|(x, a)| (a, x)) {
                    *a = match nodes.iter().position(|n| n == x) {
                        Some(p) => known[p],
                        None => flags as u64,
                    }
                }
                known[k] = match i.op {
                    Op::Con(n) => n,
                    op => number(op, i.ty, self.f.ty(i.a[0]), a[0], a[1], a[2])?,
                }
            }
            let yes = known[nodes.iter().position(|v| *v == c)?] & 1 != 0;
            for k in 0..16 {
                if crate::codes::cc::holds(k, flags) != yes {
                    all &= !(1 << k)
                }
            }
        }
        (all != 0).then(|| (source, all.trailing_zeros() as u8))
    }

    /// Whether nothing may be calculated between the flags for a bit and their use.
    pub fn is_flag_condition(&self, c: Val) -> bool {
        self.flag_condition(c).is_some()
    }

    /// Whether the value is a condition on the flags that are kept for later instructions.
    pub fn is_from_hold(&self, v: Val) -> bool {
        self.f.ty(v) == Ty::I1
            && self.f.op(v).is_pure()
            && self.flag_condition(v).is_some_and(|c| Some(self.f.inst(c.0).a[0]) == self.hold)
    }

    /// Makes the flags available for a bit that depends on nothing else.
    pub fn from_flags(&mut self, c: Val) -> Option<u8> {
        let (get, cc) = self.flag_condition(c)?;
        let of = self.f.inst(get).a[0];
        if let Some(h) = self.hold {
            if h != of {
                return None;
            }
            self.keep_flags();
            return Some(cc);
        }
        let near = self.home[of.0 as usize] == Some(self.bb) && (self.pos[of.0 as usize] as usize) < self.cursor;
        if near && self.is_clear(of, get) {
            self.hold = Some(of);
            self.keep_flags();
            return Some(cc);
        }
        // an instruction without effects can be repeated
        let e = self.f.effects(of);
        if e.writes || e.state || e.stops || e.reads && !(near && self.is_quiet(of)) {
            return None;
        }
        let Op::Native(n) = self.f.op(of) else { return None };
        self.native(of, n, true).ok()?;
        Some(cc)
    }

    /// Zeros that were made for the current instruction may not change the flags any more.
    fn keep_flags(&mut self) {
        for m in &mut self.cur {
            if m.k == K::Plain(Code::Xor_r32_rm32) && m.args[0] == m.args[1] {
                m.k = K::Plain(Code::Mov_r32_imm32);
                m.args[1] = Arg::Imm
            }
        }
    }

    /// Whether everything between the native instruction and the current one can be made before it.
    fn is_clear(&self, of: Val, flags: Val) -> bool {
        let Op::Native(n) = self.f.op(of) else { return false };
        let need = |v: Val| self.need[self.root(v)];
        let bits = self.gets.get(&of).into_iter().flatten().any(|g| self.f.ty(g.1) == Ty::I1 && need(g.1));
        if need(flags) || bits || self.f.natives[n as usize].code.is_empty() {
            return false;
        }
        let from = self.pos[of.0 as usize] as usize + 1;
        let mut tainted: Vec<Val> = vec![of];
        // the values that still wait for a later instruction would be made before this one as well
        for v in self.f.block(self.bb).insts[from..self.cursor].iter().chain(self.delayed.iter().rev()) {
            if !self.live[v.0 as usize] || pretend_ssa::shape::is_free(self.f.op(*v)) {
                continue;
            }
            if self.f.effects(*v).state {
                return false;
            }
            let is_get = matches!(self.f.op(*v), Op::Get(_));
            if self.f.args(*v).iter().any(|a| tainted.contains(a)) {
                tainted.push(*v);
                if is_get {
                    continue;
                }
                let same = self.f.ty(*v) == Ty::I1
                    && self.flag_condition(*v).is_some_and(|c| self.root(c.0) == self.root(flags));
                if need(*v) && !same || !self.f.op(*v).is_pure() {
                    return false;
                }
            } else if !is_get && !self.f.op(*v).is_pure() {
                return false;
            }
        }
        true
    }
}
