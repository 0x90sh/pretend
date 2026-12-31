//! Instructions that are kept as they are. Their operands become values, and memory that is only
//! read or written as a whole is loaded and stored separately, so that it can be known.

use super::flags::{places, C, Z};
use super::parts::{bit, known, lane, part, put, zeros};
use super::{int, number, run, Cx, Next, Touch, TOO_LARGE};
use iced_x86::{
    CpuidFeature, Encoder, EncodingKind, FlowControl, Instruction, InstructionInfoFactory, Mnemonic as M, OpAccess,
    OpCodeOperandKind as Kind, OpKind, Register,
};
use pretend_ssa::{Effects, Native, Op, Place, Spot, Ty, Val};
use std::cell::RefCell;

const FLAGS: [u8; 6] = [C, 2, 4, 6, 7, 11];

thread_local! {
    static INFO: RefCell<InstructionInfoFactory> = RefCell::new(InstructionInfoFactory::new());
}

fn reads(a: OpAccess) -> bool {
    !matches!(a, OpAccess::Write | OpAccess::None | OpAccess::NoMemAccess)
}

fn writes(a: OpAccess) -> bool {
    matches!(a, OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite)
}

/// Whether a value is written only in some cases, so that the old one is needed.
fn may_stay(a: OpAccess) -> bool {
    matches!(a, OpAccess::CondWrite | OpAccess::ReadCondWrite)
}

fn is_plain(r: Register) -> bool {
    r.is_gpr() || r.is_xmm() || r.is_ymm() || r.is_zmm()
}

/// The operand is named in the encoding, so another register can take its place.
fn is_free(i: &Instruction, n: u32) -> bool {
    i.op_kind(n) == OpKind::Register
        && is_plain(i.op_register(n))
        && !matches!(i.code().op_code().op_kind(n), Kind::al | Kind::cl | Kind::ax | Kind::dx | Kind::eax | Kind::rax)
}

pub fn ty_of(r: Register) -> Ty {
    match r.size() {
        16 => Ty::V128,
        32 => Ty::V256,
        64 => Ty::V512,
        n => int(n),
    }
}

/// Register `n` of the same kind.
fn alike(r: Register, n: u32) -> Register {
    let first = match ty_of(r) {
        Ty::V128 => Register::XMM0,
        Ty::V256 => Register::YMM0,
        Ty::V512 => Register::ZMM0,
        Ty::I8 => return Register::R8L + (n - 8),
        Ty::I16 => Register::AX,
        Ty::I32 => Register::EAX,
        _ => Register::RAX,
    };
    first + n
}

/// Uses only values, no other state of the processor.
fn is_pure(i: &Instruction) -> bool {
    use M::*;
    let m = i.mnemonic();
    let mut regs = (0..i.op_count()).filter(|n| i.op_kind(*n) == OpKind::Register).map(|n| i.op_register(n));
    let vector = regs.clone().any(|r| r.is_vector_register());
    let known =
        vector || matches!(m, Pdep | Pext | Crc32 | Div | Idiv | Aaa | Aas | Aam | Aad | Daa | Das | Shld | Shrd);
    known && regs.all(|r| is_plain(r) || r.is_k()) && !i.has_lock_prefix() && !is_rounded(i)
}

/// Kept, although the result depends on the control register.
fn is_rounded(i: &Instruction) -> bool {
    use M::*;
    match i.mnemonic() {
        Dpps | Vdpps | Dppd | Vdppd | Cvtpi2ps | Vfrczps | Vfrczpd | Vfrczss | Vfrczsd => true,
        // rounded up or down, a denormal that is taken as zero has another result
        Vcvtps2ph => !matches!(i.immediate8() & 7, 0 | 3),
        // the ones for integers all have a P, the others look at the control register for denormals
        _ if i.code().encoding() == EncodingKind::EVEX => !is_for_integers(i.mnemonic()),
        _ => i.cpuid_features().contains(&CpuidFeature::FMA4),
    }
}

fn is_for_integers(m: M) -> bool {
    use M::*;
    let name = format!("{m:?}");
    name.starts_with("Vp") || name.starts_with("Vgf2p8") || name.starts_with("Vaes") || m == Vdbpsadbw
}

/// A register that is used without a free operand.
struct Extra {
    at: Spot,
    ty: Ty,
    read: bool,
    write: bool,
}

struct Uses {
    ops: [OpAccess; 5],
    extra: Vec<Extra>,
    reads: bool,
    writes: bool,
}

/// The address is a value of its own, except for a vector of distances.
fn uses(i: &Instruction) -> Uses {
    let mut k = *i;
    let mut busy = if i.is_vsib() { 1u32 << (i.memory_index().number() & 31) } else { 0 };
    // different registers, because equal ones can mean that the old value does not matter
    let mut own = 0u32;
    for n in (0..i.op_count()).filter(|n| is_free(i, *n)) {
        let r = (8..16).rev().find(|r| busy >> r & 1 == 0).unwrap_or(15);
        busy |= 1 << r;
        own |= 1 << r;
        k.set_op_register(n, alike(i.op_register(n), r))
    }
    k.set_memory_base(Register::None);
    if !i.is_vsib() {
        k.set_memory_index(Register::None)
    }
    INFO.with_borrow_mut(|f| {
        let u = f.info(&k);
        let mut extra: Vec<Extra> = vec![];
        for r in u.used_registers() {
            let (reg, a) = (r.register(), r.access());
            let vector = reg.is_vector_register();
            if reg.is_k() {
                let at = Spot::Mask(reg.number() as u8);
                extra.push(Extra { at, ty: Ty::I64, read: reads(a) || may_stay(a), write: writes(a) });
                continue;
            }
            if !vector && !reg.is_gpr() {
                continue;
            }
            let n = if vector { reg.number() as u8 } else { number(reg) };
            if own >> n & 1 == 1 {
                continue;
            }
            let at = if vector { Spot::Vec(n) } else { Spot::Reg(n) };
            // a part is replaced together with what is next to it
            let short = reg.size() < 2;
            let ty = if reg.size() > 32 && !reads(a) {
                Ty::V128
            } else {
                ty_of(if short { reg.full_register() } else { reg })
            };
            let ty = if short { Ty::I16 } else { ty };
            let (read, write) = (reads(a) || may_stay(a) || short, writes(a));
            match extra.iter_mut().find(|e| e.at == at) {
                Some(e) => {
                    e.ty = e.ty.max(ty);
                    e.read |= read;
                    e.write |= write
                }
                None => extra.push(Extra { at, ty, read, write }),
            }
        }
        let used = |f: fn(OpAccess) -> bool| u.used_memory().iter().any(|m| f(m.access()));
        let mut ops: [OpAccess; 5] =
            std::array::from_fn(|n| if (n as u32) < i.op_count() { u.op_access(n as u32) } else { OpAccess::None });
        if i.mnemonic() == M::Insertq {
            // the bits around the field stay
            ops[0] = OpAccess::ReadWrite
        }
        Uses { ops, extra, reads: used(reads), writes: used(writes) }
    })
}

impl Cx<'_, '_, '_> {
    pub fn segment(&mut self, r: Register) -> Val {
        let code = vec![0x8c, 0xc0 | (r as u8 - Register::ES as u8) << 3];
        let v = self.place(code, vec![], &[(Place::Operand(0), Ty::I32)], Effects::NONE, &[]);
        self.b.get(v, 0, Ty::I32)
    }

    pub fn set_segment(&mut self, r: Register, v: Val) -> Next {
        let v = part(self.b, v, 0, Ty::I16);
        let v = self.b.zext(v, Ty::I32);
        let code = vec![0x8e, 0xc0 | (r as u8 - Register::ES as u8) << 3];
        self.place(code, vec![(Place::Operand(1), v)], &[], Effects { state: true, ..Effects::NONE }, &[]);
        Next::On
    }

    pub fn place(
        &mut self,
        code: Vec<u8>,
        ins: Vec<(Place, Val)>,
        outs: &[(Place, Ty)],
        effects: Effects,
        memory: &[Touch],
    ) -> Val {
        let (ins, args) = ins.into_iter().unzip();
        let n = Native { code, at: self.at, ins, args, outs: outs.to_vec(), effects };
        self.p.native(self.b, n, memory)
    }

    /// The same instruction with a register instead of the memory operand, if it has such a form.
    fn in_register(&self, n: u32) -> Option<Instruction> {
        let i = &self.i;
        if i.op_mask() != Register::None {
            return None;
        }
        let vector = match i.code().op_code().op_kind(n) {
            Kind::zmm_or_mem => Some(Register::ZMM0),
            Kind::xmm_or_mem => Some(Register::XMM0),
            Kind::ymm_or_mem => Some(Register::YMM0),
            Kind::r8_or_mem | Kind::r16_or_mem | Kind::r32_or_mem | Kind::r64_or_mem => None,
            _ => return None,
        };
        // the numbers that other operands or the instruction itself use
        let mut taken = 0u32;
        for r in (0..i.op_count()).filter(|n| i.op_kind(*n) == OpKind::Register).map(|n| i.op_register(n)) {
            if r.is_k() {
                continue;
            }
            if !is_plain(r) {
                return None;
            }
            taken |= 1 << if r.is_gpr() { number(r) } else { r.number() as u8 };
        }
        let fixed = uses(i).extra;
        for e in fixed {
            match e.at {
                Spot::Reg(r) | Spot::Vec(r) => taken |= 1 << r,
                _ => {}
            }
        }
        let free = [1u8, 3, 2, 0, 5, 6, 7].into_iter().find(|r| taken >> r & 1 == 0)?;
        let r = match (vector, i.code().op_code().op_kind(n)) {
            (Some(r), _) => r + free as u32,
            (_, Kind::r8_or_mem) if free < 4 => Self::named(free, Ty::I8),
            (_, Kind::r8_or_mem) => return None,
            (_, Kind::r16_or_mem) => Self::named(free, Ty::I16),
            (_, Kind::r32_or_mem) => Self::named(free, Ty::I32),
            _ => Self::named(free, Ty::I64),
        };
        let mut j = *i;
        j.set_op_kind(n, OpKind::Register);
        j.set_op_register(n, r);
        j.set_memory_base(Register::None);
        j.set_memory_index(Register::None);
        j.set_memory_displ_size(0);
        j.set_segment_prefix(Register::None);
        j.set_is_broadcast(false);
        if matches!(i.mnemonic(), M::Insertps | M::Vinsertps) {
            // selects a part of the source, which memory does not have
            j.set_immediate8(i.immediate8() & 0x3f)
        }
        Some(j)
    }

    /// Adds the registers that instructions for the whole state move without naming them. What they
    /// save of the control registers is in place already.
    fn saved(&mut self, to: &mut Vec<Extra>) {
        use M::*;
        let mut mode = |at: Spot, ty: Ty| to.push(Extra { at, ty, read: false, write: true });
        if matches!(self.i.mnemonic(), Fxrstor | Fxrstor64 | Xrstor | Xrstor64 | Ldmxcsr | Vldmxcsr)
            && self.p.mxcsr(self.b).is_some()
        {
            mode(Spot::Mxcsr, Ty::I32)
        }
        if matches!(self.i.mnemonic(), Fxrstor | Fxrstor64 | Xrstor | Xrstor64 | Frstor | Fldenv | Fnsave)
            && self.p.control(self.b).is_some()
        {
            mode(Spot::Control, Ty::I16)
        }
        let (ty, read, write) = match self.i.mnemonic() {
            Fxsave | Fxsave64 => (Ty::V128, true, false),
            Fxrstor | Fxrstor64 => (Ty::V128, false, true),
            Xsave | Xsave64 | Xsaveopt | Xsaveopt64 | Xsavec | Xsavec64 => (Ty::V256, true, false),
            Xrstor | Xrstor64 => (Ty::V256, true, true),
            _ => return,
        };
        let count = if self.bits == 64 { 16 } else { 8 };
        to.extend((0..count).map(|n| Extra { at: Spot::Vec(n), ty, read, write }))
    }

    /// Keeps the instruction and connects it with the values around it.
    pub fn native(&mut self) -> Next {
        let i = self.i;
        let m = i.mnemonic();
        if !matches!(i.flow_control(), FlowControl::Next | FlowControl::Call | FlowControl::Interrupt) {
            return Next::Unknown;
        }
        let pure = is_pure(&i);
        let memory = (0..i.op_count()).find(|n| i.op_kind(*n) == OpKind::Memory);
        // the operand that is loaded before or stored after the instruction
        let mut moved = None;
        let mut j = i;
        if let (Some(n), true) = (memory, pure) {
            if let (Some(ty), Some(k)) = (Ty::of_bytes(i.memory_size().size() as u32), self.in_register(n)) {
                j = k;
                let (space, at) = self.ea();
                moved = Some((n, space, at, ty))
            }
        }
        let code = if moved.is_some() {
            let mut e = Encoder::new(self.bits);
            match e.encode(&j, self.at) {
                Ok(_) => e.take_buffer(),
                Err(_) => {
                    (j, moved) = (i, None);
                    self.raw().to_vec()
                }
            }
        } else {
            self.raw().to_vec()
        };
        let mut u = uses(&j);
        self.saved(&mut u.extra);
        let mut ins: Vec<(Place, Val)> = vec![];
        let mut outs: Vec<(Place, Ty)> = vec![];
        let mut touch = vec![];
        let whole = self.loads_all();
        for n in 0..j.op_count() {
            let a = u.ops[n as usize];
            if j.op_kind(n) == OpKind::Memory {
                let (mem, at) = self.ea();
                ins.push((Place::Address(n as u8), at));
                // what is used through a vector of distances can be anywhere
                if i.is_vsib() {
                    continue;
                }
                let len = i.memory_size().size() as u32;
                if reads(a) {
                    touch.push(Touch { mem, at, len, write: false })
                }
                if writes(a) {
                    touch.push(Touch { mem, at, len, write: true })
                }
                continue;
            }
            if !is_free(&j, n) {
                continue;
            }
            let r = j.op_register(n);
            if (reads(a) || may_stay(a)) && !(n == 0 && whole) {
                let v = match moved {
                    Some((k, space, at, ty)) if k == n => {
                        let v = self.p.load(self.b, space, ty, at);
                        if i.is_broadcast() {
                            self.b.pure(Op::Splat, ty_of(r), &[v])
                        } else {
                            self.widened(v, ty_of(r))
                        }
                    }
                    _ => self.read_any(r),
                };
                ins.push((Place::Operand(n as u8), v))
            }
            if writes(a) {
                outs.push((Place::Operand(n as u8), ty_of(r)))
            }
        }
        for e in &u.extra {
            if e.read {
                let v = match e.at {
                    Spot::Vec(n) => {
                        let v = self.p.vec(self.b, n);
                        lane(self.b, v, 0, e.ty)
                    }
                    Spot::Reg(n) => {
                        let v = self.p.reg(self.b, n);
                        let ty = e.ty.min(self.word);
                        part(self.b, v, 0, ty)
                    }
                    Spot::Mask(n) => self.whole_mask(n),
                    _ => continue,
                };
                ins.push((Place::Fixed(e.at), v))
            }
            if e.write {
                let named = matches!(e.at, Spot::Reg(_));
                let ty = if named { e.ty.min(self.word) } else { e.ty };
                outs.push((Place::Fixed(e.at), ty))
            }
        }
        // a count of zero leaves the flags as they are
        if places(i.rflags_read()) != 0 || matches!(m, M::Shld | M::Shrd) {
            let v = self.pack(Ty::I32, &FLAGS, 0);
            ins.push((Place::Fixed(Spot::Flags), v))
        }
        // these leave alone what the manual calls undefined
        let exact = matches!(m, M::Bts | M::Btr | M::Btc | M::Div | M::Idiv);
        let sets = places(i.rflags_modified() & if exact { !i.rflags_undefined() } else { u32::MAX });
        if sets != 0 {
            outs.push((Place::Fixed(Spot::Flags), Ty::I32))
        }
        let effects = Effects {
            reads: u.reads && moved.is_none(),
            writes: u.writes && moved.is_none(),
            stops: false,
            state: !pure,
        };
        let system = i.is_privileged() || i.flow_control() != FlowControl::Next;
        let effects = if system { Effects::ALL } else { effects };
        let fixed = pure && !effects.reads && !effects.writes && ins.iter().all(|x| self.is_constant(x.1));
        let done = if fixed { self.calculated(&j, &code, &ins, &outs) } else { None };
        if fixed && done.is_none() && matches!(m, M::Div | M::Idiv) {
            // zero as the divisor was seen before
            return Next::Trap(TOO_LARGE);
        }
        let all: Vec<Val> = match done {
            Some(all) => all,
            None => {
                let v = self.place(code, ins, &outs, effects, &touch);
                outs.iter().enumerate().map(|(n, o)| self.b.get(v, n as u32, o.1)).collect()
            }
        };
        let vex = self.is_vex();
        // without a valid selector the whole register stays, not only the half that is an operand
        if matches!(m, M::Lar | M::Lsl) && self.word == Ty::I64 && ty_of(i.op0_register()) == Ty::I32 {
            let flags = all[all.len() - 1];
            let ok = bit(self.b, flags, Z as u32);
            let n = number(i.op0_register());
            let old = self.p.reg(self.b, n);
            let new = self.b.zext(all[0], Ty::I64);
            let v = self.b.select(ok, new, old);
            self.p.set_reg(self.b, n, v);
            self.unpack(flags, &[Z]);
            return Next::On;
        }
        for ((at, _), v) in outs.iter().zip(all) {
            match *at {
                Place::Operand(n) => match moved {
                    Some((k, space, at, ty)) if k == n as u32 => {
                        let v = lane(self.b, v, 0, ty);
                        self.p.store(self.b, space, at, v)
                    }
                    _ => {
                        let r = j.op_register(n as u32);
                        if r.is_gpr() {
                            self.write(r, v)
                        } else {
                            self.set_xmm(r, v, vex)
                        }
                    }
                },
                Place::Fixed(Spot::Reg(n)) => self.write(Self::named(n, self.b.f.ty(v)), v),
                Place::Fixed(Spot::Vec(n)) => self.set_xmm(Register::XMM0 + n as u32, v, vex),
                Place::Fixed(Spot::Mask(n)) => self.p.set_mask(self.b, n, v),
                Place::Fixed(Spot::Mxcsr) => self.set_mode(v),
                Place::Fixed(Spot::Control) => self.set_word(v),
                Place::Fixed(Spot::Flags) => {
                    let some: Vec<u8> = FLAGS.into_iter().filter(|f| sets >> f & 1 == 1).collect();
                    self.unpack(v, &some)
                }
                _ => {}
            }
        }
        self.after_kept(m);
        Next::On
    }

    /// A gather that loads every element, so that nothing of the old content of its target stays.
    fn loads_all(&mut self) -> bool {
        let i = self.i;
        if !i.is_vsib() || i.op0_kind() != OpKind::Register {
            return false;
        }
        if i.op_mask() != Register::None {
            let lanes = i.op0_register().size() / i.memory_size().size().max(1);
            let v = self.whole_mask(i.op_mask().number() as u8);
            return self.b.f.con(v).is_some_and(|m| m.trailing_ones() as usize >= lanes);
        }
        let r = i.op2_register();
        let v = self.read_any(r);
        match self.b.f.op(v) {
            Op::Wide(n) => self.b.f.wide[n as usize][..r.size()].iter().all(|b| *b == 0xff),
            _ => false,
        }
    }

    fn read_any(&mut self, r: Register) -> Val {
        if r.is_gpr() {
            return self.read(r);
        }
        let v = self.p.vec(self.b, r.number() as u8);
        lane(self.b, v, 0, ty_of(r))
    }

    fn widened(&mut self, v: Val, ty: Ty) -> Val {
        if ty.is_int() {
            return self.b.fit(v, ty);
        }
        let zero = zeros(self.b, ty);
        put(self.b, zero, 0, v)
    }

    fn is_constant(&self, v: Val) -> bool {
        matches!(self.b.f.op(v), Op::Con(_) | Op::Wide(_))
    }

    /// The results of an instruction whose values are all constants.
    fn calculated(
        &mut self,
        i: &Instruction,
        code: &[u8],
        ins: &[(Place, Val)],
        outs: &[(Place, Ty)],
    ) -> Option<Vec<Val>> {
        let args = ins.iter().map(|x| Some((x.0, known(self.b.f, x.1)?))).collect::<Option<Vec<_>>>()?;
        let all = run::alone(self.bits, i, code, &args, outs)?;
        Some(all.into_iter().zip(outs).map(|(v, o)| super::parts::constant(self.b, o.1, v)).collect())
    }
}
