//! Lifts guest instructions to the intermediate representation; nothing else defines what an
//! instruction does. Integer instructions are here, vectors in `simd`, x87 and MMX in `x87`.

mod simd;
mod sys;
#[cfg(test)]
mod tests;
mod x87;

use crate::arch::{mode, Family};
use crate::cpu::{reg::*, Cpu, Fault, Fk, AF, ALL, CF, DF, PF, SF, ZF};
use crate::ir::*;
use iced_x86::{Code as Ic, Decoder, Instruction, Mnemonic as M, OpKind, Register};

#[derive(Clone, Copy)]
pub struct Addr {
    pub a: u8,
    pub b: u8,
    pub c: u8,
    pub cut: bool,
    pub imm: i64,
}

pub struct Lifter {
    pub ops: Vec<Op>,
    pub bits: u32,
    pub raw: [u8; RAW],
    pub avx: bool,
    pub avx512: bool,
    pub mode: u16,
    pub feat: u64,
    pub slot: bool,
}

pub const RAW: usize = 24;

/// In `imm` of [`Help::FarJump`]: faults like the jump, but changes nothing.
pub const ONLY_CHECK: i64 = 2;

/// In `v` of [`K::Probe`]: `a` is where a call goes and not where something is written. It is checked
/// if `c` is set, before the return address is pushed.
pub const TARGET: u16 = 1;

pub fn gpr(r: Register) -> u8 {
    if r == Register::None {
        return ZERO;
    }
    r.full_register() as u8 - Register::RAX as u8
}

fn is_high(r: Register) -> bool {
    matches!(r, Register::AH | Register::BH | Register::CH | Register::DH)
}

pub fn seg_index(r: Register) -> u8 {
    r as u8 - Register::ES as u8
}

pub fn width(i: &Instruction, n: u32) -> u8 {
    match i.op_kind(n) {
        OpKind::Register => i.op_register(n).size() as u8,
        OpKind::Memory => i.memory_size().size() as u8,
        _ => 8,
    }
}

impl Lifter {
    pub fn push(&mut self, o: Op) -> &mut Op {
        self.ops.push(o);
        self.ops.last_mut().unwrap()
    }

    pub fn op(&mut self, k: K, sz: u8, d: u8, a: u8, b: u8) -> &mut Op {
        self.push(Op::new(k, sz, d, a, b))
    }

    pub fn opi(&mut self, k: K, sz: u8, d: u8, a: u8, imm: i64) -> &mut Op {
        let o = self.op(k, sz, d, a, ZERO);
        (o.im, o.imm) = (true, imm);
        o
    }

    pub fn movi(&mut self, d: u8, v: u64) {
        self.op(K::Movi, 8, d, ZERO, ZERO).imm = v as i64;
    }

    pub fn help(&mut self, h: Help, sz: u8, d: u8, a: u8, b: u8, imm: i64) -> &mut Op {
        let o = self.op(K::Help, sz, d, a, b);
        (o.v, o.imm) = (h as u16, imm);
        o
    }

    pub fn pure(&mut self, p: Pure, sz: u8, d: u8, a: u8, b: u8) -> &mut Op {
        let o = self.op(K::Pure, sz, d, a, b);
        (o.v, o.fl) = (p as u16, fl::ALL);
        o
    }

    pub fn flags(&mut self, k: Fk, sz: u8, d: u8, a: u8, b: u8) {
        let o = self.op(K::Fl, sz, d, a, b);
        (o.v, o.fl) = (k as u16, fl::ALL);
    }

    pub fn setfl(&mut self, mask: u64, a: u8) {
        let o = self.op(K::SetFl, 8, ZERO, a, ZERO);
        (o.imm, o.fl) = (mask as i64, fl::ALL);
    }

    fn save_state(&mut self, i: &Instruction) {
        let m = i.mnemonic();
        let h = match m {
            M::Fxsave | M::Fxsave64 => Help::Fxsave,
            M::Fxrstor | M::Fxrstor64 => Help::Fxrstor,
            M::Xrstor | M::Xrstor64 | M::Xrstors | M::Xrstors64 => Help::Xrstor,
            _ => Help::Xsave,
        };
        let a = self.addr_reg(i);
        let wide = i.code().op_code().operand_size() == 64;
        let compact = matches!(m, M::Xsavec | M::Xsavec64 | M::Xsaves | M::Xsaves64);
        self.help(h, if wide { 8 } else { 4 }, ZERO, a, ZERO, compact as i64);
    }

    pub fn raise(&mut self, what: i64) {
        self.help(Help::Raise, 8, ZERO, ZERO, ZERO, what);
    }

    pub fn addr(&mut self, i: &Instruction) -> Addr {
        let seg = self.seg(i.memory_segment());
        if i.is_ip_rel_memory_operand() {
            return Addr { a: seg, b: ZERO, c: 0, cut: false, imm: i.ip_rel_memory_address() as i64 };
        }
        let (b, x) = (i.memory_base(), i.memory_index());
        let disp = i.memory_displacement64();
        let sz = if b != Register::None {
            b.size()
        } else if x != Register::None {
            x.size()
        } else {
            8
        };
        let c = i.memory_index_scale().trailing_zeros() as u8;
        if b == Register::None && x == Register::None {
            return Addr { a: seg, b: ZERO, c: 0, cut: self.bits != 64 && seg != ZERO, imm: disp as i64 };
        }
        let (b, x) = (gpr(b), gpr(x));
        if sz == 8 && (seg == ZERO || x == ZERO) {
            return if seg == ZERO {
                Addr { a: b, b: x, c, cut: false, imm: disp as i64 }
            } else {
                Addr { a: seg, b, c: 0, cut: false, imm: disp as i64 }
            };
        }
        if sz == 4 && seg == ZERO {
            return Addr { a: b, b: x, c, cut: true, imm: disp as i64 };
        }
        let o = self.op(K::Lea, sz as u8, TA, b, x);
        (o.c, o.imm) = (c, disp as i64);
        if sz == 2 {
            o.im = true
        }
        Addr { a: seg, b: TA, c: 0, cut: self.bits != 64, imm: 0 }
    }

    fn inner_addr(&mut self, i: &Instruction) -> (Addr, u8) {
        let seg = self.seg(i.memory_segment());
        let mut j = *i;
        j.set_segment_prefix(Register::None);
        let mode = self.mode;
        self.mode &= !crate::x86sys::SEGS;
        let a = self.addr(&j);
        self.mode = mode;
        (a, seg)
    }

    pub fn addr_reg(&mut self, i: &Instruction) -> u8 {
        let a = self.addr(i);
        if a.b == ZERO && a.imm == 0 && !a.cut {
            return a.a;
        }
        let o = self.op(K::Lea, 8, TA, a.a, a.b);
        (o.c, o.im, o.imm) = (a.c, a.cut, a.imm);
        TA
    }

    pub fn load(&mut self, a: Addr, sz: u8, d: u8) {
        let o = self.op(K::Load, sz, d, a.a, a.b);
        (o.c, o.im, o.imm) = (a.c, a.cut, a.imm);
    }

    pub fn store(&mut self, a: Addr, sz: u8, v: u8) {
        let o = self.op(K::Store, sz, v, a.a, a.b);
        (o.c, o.im, o.imm) = (a.c, a.cut, a.imm);
    }

    pub fn get(&mut self, i: &Instruction, n: u32, sz: u8, t: u8) -> u8 {
        match i.op_kind(n) {
            OpKind::Register => {
                let r = i.op_register(n);
                if is_high(r) {
                    self.op(K::High8, 8, t, r as u8 - Register::AH as u8, ZERO);
                    return t;
                }
                if r.is_segment_register() {
                    self.help(Help::GetSeg, 8, t, ZERO, ZERO, 0).c = seg_index(r);
                    return t;
                }
                gpr(r)
            }
            OpKind::Memory => {
                let a = self.addr(i);
                self.load(a, sz, t);
                t
            }
            _ => {
                self.movi(t, i.immediate(n));
                t
            }
        }
    }

    pub fn set(&mut self, r: Register, v: u8) {
        match r.size() {
            1 if is_high(r) => self.op(K::Merge8h, 8, r as u8 - Register::AH as u8, v, ZERO),
            1 => self.op(K::Merge8, 8, gpr(r), v, ZERO),
            2 => self.op(K::Merge16, 8, gpr(r), v, ZERO),
            s => self.op(K::Mov, s as u8, gpr(r), v, ZERO),
        };
    }

    fn dest(&mut self, i: &Instruction, sz: u8, t: u8) -> (Option<Addr>, u8) {
        if i.op_kind(0) == OpKind::Memory {
            let a = self.addr(i);
            self.load(a, sz, t);
            (Some(a), t)
        } else {
            (None, self.get(i, 0, sz, t))
        }
    }

    fn put(&mut self, i: &Instruction, to: Option<Addr>, sz: u8, v: u8) {
        match to {
            Some(a) => self.store(a, sz, v),
            None => self.set(i.op0_register(), v),
        }
    }

    fn sp(&self) -> u8 {
        self.bits as u8 / 8
    }

    pub fn push_reg(&mut self, v: u8, sz: u8) {
        let s = self.sp();
        let cut = self.bits != 64;
        self.store(Addr { a: RSP, b: ZERO, c: 0, cut, imm: -(sz as i64) }, sz, v);
        self.op(K::Lea, s, RSP, RSP, ZERO).imm = -(sz as i64);
    }

    pub fn top(&mut self, sz: u8, t: u8) {
        let cut = self.bits != 64;
        self.load(Addr { a: RSP, b: ZERO, c: 0, cut, imm: 0 }, sz, t);
    }

    pub fn drop_stack(&mut self, n: i64) {
        let s = self.sp();
        self.op(K::Lea, s, RSP, RSP, ZERO).imm = n;
    }

    fn alu(&mut self, i: &Instruction, k: K, keep: bool) {
        let sz = width(i, 0);
        let by_imm = !matches!(i.op1_kind(), OpKind::Register | OpKind::Memory);
        let shift = matches!(k, K::Shl | K::Shr | K::Sar | K::Rol | K::Ror | K::Rcl | K::Rcr);
        let src = if by_imm { ZERO } else { self.get(i, 1, if shift { 1 } else { sz }, T1) };
        let (to, a) = self.dest(i, sz, T0);
        let direct = keep && to.is_none() && sz >= 4;
        let d = if direct { gpr(i.op0_register()) } else { T2 };
        if to.is_some() && keep {
            // flags may change only after the store has succeeded
            self.op(k, sz, d, a, src);
            self.imm(by_imm, i);
            self.store(to.unwrap(), sz, T2);
            self.op(k, sz, T3, a, src).fl = fl::ALL;
            self.imm(by_imm, i);
            return;
        }
        self.op(k, sz, d, a, src).fl = fl::ALL;
        self.imm(by_imm, i);
        if keep && !direct {
            self.put(i, to, sz, T2)
        }
    }

    fn imm(&mut self, yes: bool, i: &Instruction) {
        if yes {
            let o = self.ops.last_mut().unwrap();
            (o.im, o.imm) = (true, i.immediate(1) as i64);
            if matches!(o.k, K::Rol | K::Ror) {
                o.c = (i.op0_kind() == OpKind::Memory) as u8
            }
        }
    }

    fn unary(&mut self, i: &Instruction, k: K) {
        let sz = width(i, 0);
        let (to, a) = self.dest(i, sz, T0);
        self.op(k, sz, T2, a, ZERO);
        match to {
            Some(at) => {
                self.store(at, sz, T2);
                if k != K::Not {
                    self.op(k, sz, T3, a, ZERO).fl = fl::ALL
                }
            }
            None => {
                self.ops.last_mut().unwrap().fl = if k == K::Not { 0 } else { fl::ALL };
                self.set(i.op0_register(), T2)
            }
        }
    }

    fn bit(&mut self, i: &Instruction, how: K) {
        let sz = width(i, 0);
        let bits = sz as u64 * 8;
        let mut at = None;
        let n = if i.op1_kind() == OpKind::Register {
            let n = gpr(i.op1_register());
            if i.op0_kind() == OpKind::Memory {
                let own = i.memory_base().size().max(i.memory_index().size()).max(i.memory_displ_size() as usize);
                let narrow = self.bits != 64 && (own == 2 || self.mode & crate::x86sys::SEGS != 0)
                    || self.bits == 64 && own == 4;
                let (a, seg) = if narrow { self.inner_addr(i) } else { (self.addr(i), ZERO) };
                let base = if a.b == ZERO && a.imm == 0 && !a.cut {
                    a.a
                } else {
                    let o = self.op(K::Lea, 8, TA, a.a, a.b);
                    (o.c, o.im, o.imm) = (a.c, a.cut, a.imm);
                    TA
                };
                let sx = match sz {
                    2 => K::Sext16,
                    4 => K::Sext32,
                    _ => K::Mov,
                };
                self.op(sx, 8, T1, n, ZERO);
                self.opi(K::Sar, 8, T1, T1, bits.trailing_zeros() as i64);
                let cut = self.bits != 64;
                at = Some(if narrow {
                    let o = self.op(K::Lea, own as u8, TA, base, T1);
                    (o.c, o.im) = (sz.trailing_zeros() as u8, own == 2);
                    Addr { a: seg, b: TA, c: 0, cut, imm: 0 }
                } else {
                    Addr { a: base, b: T1, c: sz.trailing_zeros() as u8, cut, imm: 0 }
                });
            }
            self.opi(K::And, 8, T1 + 1, n, bits as i64 - 1);
            T1 + 1
        } else {
            self.movi(T1 + 1, i.immediate(1) & (bits - 1));
            T1 + 1
        };
        let v = if i.op0_kind() == OpKind::Memory {
            let a = at.unwrap_or_else(|| self.addr(i));
            self.load(a, sz, T0);
            at = Some(a);
            T0
        } else {
            gpr(i.op0_register())
        };
        self.op(K::Shr, 8, T3, v, n);
        if how != K::Mov {
            self.movi(T4, 1);
            self.op(K::Shl, 8, T4, T4, n);
            if how == K::And {
                self.op(K::Not, 8, T4, T4, ZERO);
            }
            self.op(how, sz, T0, v, T4);
            match at {
                Some(a) => self.store(a, sz, T0),
                None => self.set(i.op0_register(), T0),
            }
        }
        self.setfl(CF, T3);
    }

    fn mul(&mut self, i: &Instruction, signed: bool) {
        let sz = width(i, 0);
        let hi = if signed { K::MulhS } else { K::MulhU };
        if i.op_count() > 1 {
            let (a, b);
            if i.op_count() == 3 {
                a = self.get(i, 1, sz, T0);
                b = self.get(i, 2, sz, T1);
            } else {
                b = self.get(i, 1, sz, T1);
                a = gpr(i.op0_register());
            }
            self.op(K::Mul, sz, T2, a, b);
            self.op(hi, sz, T3, a, b);
            self.mul_flags(sz, true);
            self.set(i.op0_register(), T2);
            return;
        }
        let v = self.get(i, 0, sz, T0);
        self.op(K::Mul, sz, T2, RAX, v);
        self.op(hi, sz, T3, RAX, v);
        self.mul_flags(sz, signed);
        if sz == 1 {
            self.op(K::Merge8h, 8, T2, T3, ZERO);
            self.op(K::Merge16, 8, RAX, T2, ZERO);
        } else {
            let (lo, hi) = match sz {
                2 => (Register::AX, Register::DX),
                4 => (Register::EAX, Register::EDX),
                _ => (Register::RAX, Register::RDX),
            };
            self.set(lo, T2);
            self.set(hi, T3);
        }
    }

    fn mul_flags(&mut self, sz: u8, signed: bool) {
        if signed {
            self.opi(K::Sar, sz, T4, T2, sz as i64 * 8 - 1);
            self.op(K::Sub, sz, T4, T3, T4);
        } else {
            self.op(K::Mov, sz, T4, T3, ZERO);
        }
        self.movi(T4 + 1, 1);
        let o = self.op(K::Selz, sz, T4, ZERO, T4 + 1);
        o.c = T4;
        self.flags(Fk::Mul, sz, T2, T4, ZERO);
    }

    fn string(&mut self, i: &Instruction, which: u8, sz: u8) {
        let rep = if i.has_repne_prefix() { 2 } else { i.has_rep_prefix() as i64 };
        let seg = self.seg(if i.segment_prefix() == Register::None { Register::DS } else { i.segment_prefix() });
        let es = self.seg(Register::ES);
        let kind = (0..i.op_count()).map(|n| i.op_kind(n)).find_map(|k| match k {
            OpKind::MemorySegSI | OpKind::MemoryESDI => Some(16),
            OpKind::MemorySegESI | OpKind::MemoryESEDI => Some(32),
            OpKind::MemorySegRSI | OpKind::MemoryESRDI => Some(64),
            _ => None,
        });
        let abits = kind.unwrap_or(self.bits as i64);
        self.help(Help::Str, sz, ZERO, ZERO, ZERO, abits | rep << 8 | (seg as i64) << 16 | (es as i64) << 24).c = which;
    }
}

pub mod str {
    pub const MOVS: u8 = 0;
    pub const CMPS: u8 = 1;
    pub const STOS: u8 = 2;
    pub const LODS: u8 = 3;
    pub const SCAS: u8 = 4;
}

pub fn cc(c: iced_x86::ConditionCode) -> u8 {
    use iced_x86::ConditionCode::*;
    match c {
        o => 0,
        no => 1,
        b => 2,
        ae => 3,
        e => 4,
        ne => 5,
        be => 6,
        a => 7,
        s => 8,
        ns => 9,
        p => 10,
        np => 11,
        l => 12,
        ge => 13,
        le => 14,
        g => 15,
        None => 255,
    }
}

/// Marks the loads of read-modify-write instructions, whose faults are reported as write faults.
fn will_write(ops: &mut [Op]) {
    for s in 1..ops.len() {
        let (before, o) = ops.split_at_mut(s);
        if o[0].k == K::Store {
            let to = (o[0].a, o[0].b, o[0].c, o[0].im, o[0].imm);
            before.iter_mut().filter(|l| l.k == K::Load && (l.a, l.b, l.c, l.im, l.imm) == to).for_each(|l| l.v = 1)
        }
    }
}

pub enum Done {
    Next,
    End(Term, Flow),
    Break,
    Alone,
    NoRule,
    /// A jump with a delay slot, not for x86. Its target goes into `NEXT` whether it is taken or
    /// not, and the term must not name temporaries, since the next instruction uses them too.
    Slot(Term, Flow),
}

pub const KEPT: usize = 64;

/// Decodes and lifts from `pc` until a jump, `max` instructions or the end of readable code. A full
/// block ends at its roundest address, so that runs that stopped at different places soon share
/// blocks again.
pub fn lift(c: &mut Cpu, pc: u64, max: usize) -> Result<Code, Fault> {
    if let Some(f) = c.regs.arch.family() {
        return family(c, f, pc, max);
    }
    let bits = c.regs.bits;
    let mut l = Lifter {
        ops: Vec::with_capacity(48),
        bits,
        raw: [0; RAW],
        avx: c.profile.avx,
        avx512: c.profile.has_avx512(),
        mode: c.regs.mode,
        feat: c.profile.feat,
        slot: false,
    };
    let options = crate::model::decoder(l.feat);
    let cut = |v: u64| if bits != 64 { v as u32 as u64 } else { v };
    let mut marks: Vec<Mark> = vec![];
    let mut at = pc;
    let mut flow = Flow::On;
    let mut bad = 0;
    let mut round = (0, 0, 0, pc);
    let term = loop {
        // the offsets of a block count up from its start, so it ends where addresses start again at 0
        if !marks.is_empty() && (at < pc || c.code.begins(at)) {
            break Term::Jump(at);
        }
        let mut bytes = [0u8; 15];
        let n = match c.fetch(at, &mut bytes) {
            Ok(n) => n,
            Err(f) if marks.is_empty() => return Err(f),
            Err(_) => break Term::Jump(at),
        };
        l.raw[..15].copy_from_slice(&bytes);
        let mut dec = Decoder::with_ip(bits, &bytes[..n], at, options);
        let i = dec.decode();
        if i.is_invalid() && dec.last_error() == iced_x86::DecoderError::NoMoreBytes && n < 15 {
            if !marks.is_empty() {
                break Term::Jump(at);
            }
            let mut b = [0u8; 15];
            return Err(c.fetch(cut(at.wrapping_add(n as u64)), &mut b).err().unwrap_or(Fault::Invalid));
        }
        if !c.code.stops.is_empty() && !marks.is_empty() && c.code.stops.iter().any(|s| s.x86(&i)) {
            break Term::Jump(at);
        }
        let (ops, had) = (l.ops.len(), marks.len());
        // any byte may be what makes an instruction invalid, so the block covers them all
        let len = if i.is_invalid() { n as u8 } else { i.len() as u8 };
        marks.push(Mark { op: ops as u16, len, off: (at - pc) as u16, slot: false, mode: c.regs.mode & mode::CODE });
        let next = cut(at.wrapping_add(len as u64));
        let done = if i.is_invalid() {
            bad = len - (i.len() as u8).clamp(1, len);
            // an instruction of more than 15 bytes faults before it is decoded
            let mut dec = Decoder::with_ip(bits, &bytes[1..n], at, options);
            let _ = dec.decode();
            l.raise(if n == 15 && dec.last_error() == iced_x86::DecoderError::NoMoreBytes { 0 } else { 1 });
            Done::Break
        } else {
            l.one(&i, next)
        };
        will_write(&mut l.ops[ops..]);
        let alone = matches!(done, Done::Alone | Done::NoRule);
        if alone && had > 0 {
            l.ops.truncate(ops);
            marks.pop();
            bad = 0;
            break Term::Jump(at);
        }
        match done {
            Done::Next => {}
            Done::End(t, f) => {
                flow = f;
                at = next;
                break t;
            }
            Done::Break | Done::Alone => {
                at = next;
                if l.ops.last().is_some_and(|o| o.k == K::Help && o.v == Help::Raise as u16) {
                    flow = Flow::Jump
                }
                break Term::Jump(next);
            }
            Done::NoRule => {
                l.ops.truncate(ops);
                at = next;
                break Term::Out(Out::Unknown, next);
            }
            Done::Slot(..) => unreachable!("x86 has no delayed jumps"),
        }
        let line = next >> 6;
        if max == KEPT && line != at >> 6 && line.trailing_zeros() >= round.0 {
            round = (line.trailing_zeros(), marks.len(), l.ops.len(), next)
        }
        at = next;
        if marks.len() >= max || l.ops.len() > 400 {
            if round.1 > 0 {
                marks.truncate(round.1);
                l.ops.truncate(round.2);
                at = round.3
            }
            break Term::Jump(at);
        }
    };
    if !c.exact {
        live_flags(&mut l.ops)
    }
    drop_dead(&mut l.ops, &mut marks, &term);
    Ok(Code { pc, kind: c.regs.kind(), ops: l.ops, marks, term, flow, len: at.wrapping_sub(pc) as u32, extra: bad })
}

fn family(c: &mut Cpu, f: &'static Family, pc: u64, max: usize) -> Result<Code, Fault> {
    let r = &c.regs;
    let (bits, start, arch) = (r.bits, r.mode, f.arch);
    let mut l = Lifter {
        ops: Vec::with_capacity(48),
        bits,
        raw: [0; RAW],
        avx: false,
        avx512: false,
        mode: start,
        feat: c.profile.feat,
        slot: false,
    };
    l.slot = start & mode::DELAY != 0;
    if arch.code_at(pc) % f.insn.0 as u64 != 0 {
        return Err(Fault::Align);
    }
    let cut = |v: u64| if bits == 32 { v as u32 as u64 } else { v };
    let mut marks: Vec<Mark> = vec![];
    let mut at = pc;
    let mut flow = Flow::On;
    let first = l.slot || arch.slot_tag(pc) & pc != 0;
    let mut wait: Option<(Term, Flow)> = first.then_some((Term::Reg(NEXT), Flow::Jump));
    let term = loop {
        let some = !marks.is_empty();
        let stop = |l: &mut Lifter| {
            if l.mode != start || l.slot && some {
                let new = l.mode & !mode::DELAY | if l.slot { mode::DELAY } else { 0 };
                let o = l.op(K::Big, 8, ZERO, ZERO, ZERO);
                (o.v, o.im, o.imm) = (crate::arch::SET_MODE, true, new as i64)
            }
        };
        if !marks.is_empty() && (at < pc || c.code.breaks.contains(&arch.code_at(at)))
            || marks.len() >= max
            || l.ops.len() > 400
        {
            stop(&mut l);
            break Term::Jump(at);
        }
        l.raw = [0; RAW];
        let mut bytes = [0; RAW];
        let n = match c.fetch(arch.code_at(at), &mut bytes[..f.insn.1 as usize]) {
            Ok(n) => n,
            Err(f) if marks.is_empty() => return Err(f),
            Err(_) => {
                stop(&mut l);
                break Term::Jump(at);
            }
        };
        l.raw = bytes;
        if !c.code.stops.is_empty() && !marks.is_empty() && c.code.stops.iter().any(|s| s.word(&bytes, n)) {
            stop(&mut l);
            break Term::Jump(at);
        }
        let (ops, old) = (l.ops.len(), l.mode);
        let here = at & !arch.slot_tag(at);
        let slot = l.slot;
        l.slot |= here != at;
        let (len, done) = (f.one)(&mut l, here, n);
        l.slot = slot;
        if len as usize > n {
            (l.mode, _) = (old, l.ops.truncate(ops));
            if !marks.is_empty() {
                stop(&mut l);
                break Term::Jump(at);
            }
            let rest = cut(arch.code_at(at).wrapping_add(n as u64));
            return Err(c.fetch(rest, &mut [0]).err().unwrap_or(Fault::Invalid));
        }
        if matches!(done, Done::Alone | Done::NoRule) && !marks.is_empty() {
            (l.mode, _) = (old, l.ops.truncate(ops));
            stop(&mut l);
            break Term::Jump(at);
        }
        let in_slot = std::mem::take(&mut l.slot);
        marks.push(Mark { op: ops as u16, len, off: at.wrapping_sub(pc) as u16, slot: in_slot, mode: old });
        let next = cut(here.wrapping_add(len as u64));
        at = next;
        if matches!(done, Done::NoRule) {
            l.ops.truncate(ops);
            break Term::Out(Out::Unknown, next);
        }
        if let Some((t, f)) = wait.take() {
            flow = f;
            if start & mode::DELAY != 0 {
                let new = l.mode & !mode::DELAY;
                let o = l.op(K::Big, 8, ZERO, ZERO, ZERO);
                (o.v, o.im, o.imm) = (crate::arch::SET_MODE, true, new as i64)
            }
            break match done {
                Done::End(Term::Out(o, _), _) => Term::Out(o, next),
                Done::End(t, f) => {
                    flow = f;
                    t
                }
                _ => t,
            };
        }
        match done {
            Done::Next => {}
            Done::Slot(t, f) => {
                match arch.slot_tag(at) {
                    0 => l.slot = true,
                    tag => at |= tag,
                }
                wait = Some((t, f));
            }
            Done::End(t, f) => {
                flow = f;
                stop(&mut l);
                break t;
            }
            Done::Break | Done::Alone => {
                stop(&mut l);
                break Term::Jump(next);
            }
            Done::NoRule => unreachable!(),
        }
    };
    if !c.exact {
        drop_unread(&mut l.ops, &mut marks, &term);
    }
    Ok(Code { pc, kind: c.regs.kind(), ops: l.ops, marks, term, flow, len: at.wrapping_sub(pc) as u32, extra: 0 })
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum On {
    Next,
    Branch,
    Jump,
    Call,
    Ret,
    System,
}

#[derive(Clone, Debug)]
pub struct Told {
    pub len: u8,
    pub on: On,
    pub to: Option<u64>,
    pub by: Option<u8>,
    pub delayed: bool,
    pub ops: Vec<Op>,
}

pub fn tell(r: &crate::cpu::Regs, feat: u64, pc: u64, bytes: &[u8]) -> Option<Told> {
    let f = r.arch.family()?;
    let mut l = Lifter {
        ops: vec![],
        bits: r.bits,
        raw: [0; RAW],
        avx: false,
        avx512: false,
        mode: r.mode & !mode::DELAY,
        feat,
        slot: false,
    };
    let n = bytes.len().min(f.insn.1 as usize);
    l.raw[..n].copy_from_slice(&bytes[..n]);
    let pc = pc & !r.arch.slot_tag(pc);
    if r.arch.code_at(pc) % f.insn.0 as u64 != 0 {
        return None;
    }
    let (len, done) = (f.one)(&mut l, pc, n);
    let invalid = |o: &Op| o.k == K::Help && o.v == Help::Raise as u16 && o.imm == 1;
    if len as usize > n || matches!(done, Done::NoRule) || l.ops.last().is_some_and(invalid) {
        return None;
    }
    let cut = |v: u64| if r.bits == 32 { v as u32 as u64 } else { v };
    let next = cut(pc.wrapping_add(len as u64));
    let near = |v: u64| v.wrapping_sub(next) <= 4 || v < 0x100;
    let puts = |to_next: bool| {
        l.ops
            .iter()
            .filter(move |o| o.k == K::Movi && (o.d == NEXT) == to_next)
            .map(|o| cut(o.imm as u64))
            .find(|v| !near(*v))
    };
    let put = puts(true).or_else(|| puts(false));
    let of = |t: Term, f: Flow, delayed: bool| {
        let to = match t {
            _ if delayed => put,
            Term::Jump(a) => Some(a),
            Term::Cond(_, a, b) | Term::IfReg(_, a, b) => Some(if a == next { b } else { a }),
            _ => None,
        };
        let on = match (t, f) {
            (Term::Out(..), _) => On::System,
            (_, Flow::Call) => On::Call,
            (_, Flow::Ret) => On::Ret,
            (Term::Cond(..) | Term::IfReg(..), _) => On::Branch,
            (_, Flow::On) => On::Next,
            _ => On::Jump,
        };
        (on, to.filter(|_| !matches!(on, On::Next | On::System)))
    };
    let by = match done {
        Done::End(Term::Reg(r), _) => Some(r),
        Done::Slot(..) => Some(NEXT),
        _ => None,
    };
    let (on, to, delayed) = match done {
        Done::End(t, f) => {
            let (on, to) = of(t, f, false);
            (on, to, false)
        }
        Done::Slot(t, f) => {
            let (on, to) = of(t, f, true);
            let picked = l.ops.iter().any(|o| o.d == NEXT && o.k != K::Movi);
            (if picked && on == On::Jump && to.is_some() { On::Branch } else { on }, to, true)
        }
        _ => (On::Next, None, false),
    };
    Some(Told { len, on, to: to.map(cut), by, delayed, ops: l.ops })
}

/// Removes calculations whose result is never read, mostly flags that the next instruction
/// overwrites. Everything that can fault counts as a reader of all lasting state.
fn drop_unread(ops: &mut Vec<Op>, marks: &mut [Mark], term: &Term) {
    const TEMPS: u64 = 0xffff << T0;
    let ends: std::collections::HashSet<usize> = marks.iter().map(|m| m.op as usize).collect();
    let mut live = !TEMPS
        | match term {
            Term::Reg(r) | Term::IfReg(r, ..) => 1 << r,
            _ => 0,
        };
    let mut keep = vec![true; ops.len()];
    for (i, o) in ops.iter().enumerate().rev() {
        if ends.contains(&(i + 1)) {
            live &= !TEMPS
        }
        let t = crate::shade::of_op(o);
        if o.is_int() && !o.can_fault() && t.writes.r != 0 && t.writes.r & live == 0 {
            keep[i] = false;
            continue;
        }
        if o.can_fault() {
            live |= !TEMPS
        }
        live = if o.k == K::Big { !0 } else { live & !t.writes.r | t.reads.r };
    }
    remove(ops, marks, &keep)
}

fn live_flags(ops: &mut [Op]) {
    let mut live = fl::ALL;
    for o in ops.iter_mut().rev() {
        let changes = match o.k {
            _ if o.fl == 0 || !o.is_int() => 0,
            K::Inc | K::Dec => fl::ALL & !fl::C,
            K::Rol | K::Ror if o.keeps_of() => fl::C,
            K::Rol | K::Ror | K::Rcl | K::Rcr => fl::C | fl::O,
            K::SetFl => fl::small(o.imm as u64),
            _ => fl::ALL,
        };
        let by = o.imm as u32 & if o.sz == 8 { 63 } else { 31 };
        let sure = match o.k {
            K::Shl | K::Shr | K::Sar | K::Rol | K::Ror => o.im && by != 0,
            // CF takes part in the rotation, so a whole turn has one bit more and leaves the flags alone
            K::Rcl | K::Rcr => o.im && by % (o.sz as u32 * 8 + 1) != 0,
            K::Pure => !matches!(o.pure(), Pure::Shld | Pure::Shrd),
            _ => true,
        };
        if changes != 0 {
            o.fl = if live & changes != 0 { live } else { 0 };
            if o.fl != 0 && sure {
                live &= !changes
            }
        }
        if o.k == K::Pure && (o.fl != 0 || o.pure().reads_flags()) {
            live = fl::ALL
        }
        if matches!(o.k, K::Setcc | K::Cmov | K::GetFl) || o.can_fault() {
            live = fl::ALL
        }
        if matches!(o.k, K::Adc | K::Sbb | K::Rcl | K::Rcr) {
            live |= fl::C
        }
    }
}

fn drop_dead(ops: &mut Vec<Op>, marks: &mut [Mark], term: &Term) {
    let bit = |r: u8| if (16..32).contains(&r) { 1u32 << (r - 16) } else { 0 };
    let mut live = match term {
        Term::Reg(r) | Term::IfReg(r, ..) => bit(*r),
        _ => 0,
    };
    let mut keep = vec![true; ops.len()];
    for (i, o) in ops.iter().enumerate().rev() {
        let uses = bit(o.a) | bit(o.b) | bit(o.c);
        if o.k == K::Help {
            live = u32::MAX;
            continue;
        }
        if !o.is_int() || matches!(o.k, K::Store | K::StoreIf | K::Fl | K::SetFl | K::Probe) {
            live |= uses | bit(o.d);
            continue;
        }
        if bit(o.d) != 0 && live & bit(o.d) == 0 && o.fl == 0 && o.k != K::Load {
            keep[i] = false;
            continue;
        }
        if !matches!(o.k, K::Merge8 | K::Merge8h | K::Merge16) {
            live &= !bit(o.d)
        }
        live |= uses;
    }
    remove(ops, marks, &keep)
}

fn remove(ops: &mut Vec<Op>, marks: &mut [Mark], keep: &[bool]) {
    if keep.iter().all(|k| *k) {
        return;
    }
    let mut gone = 0;
    let mut m = 0;
    for (i, k) in keep.iter().enumerate() {
        while m < marks.len() && marks[m].op as usize == i {
            marks[m].op -= gone;
            m += 1;
        }
        gone += !k as u16;
    }
    for x in &mut marks[m..] {
        x.op -= gone
    }
    let mut it = keep.iter();
    ops.retain(|_| *it.next().unwrap());
}

/// In 32 bit code the code segment is never writable. x87 instructions check this themselves,
/// because a pending x87 exception comes first.
fn writes_code_segment(i: &Instruction) -> bool {
    use iced_x86::OpAccess::*;
    if i.segment_prefix() != Register::CS
        || i.is_ip_rel_memory_operand()
        || i.cpuid_features().iter().any(|f| format!("{f:?}").starts_with("FPU"))
    {
        return false;
    }
    let mut f = iced_x86::InstructionInfoFactory::new();
    f.info(i)
        .used_memory()
        .iter()
        .any(|m| m.segment() == Register::CS && matches!(m.access(), Write | CondWrite | ReadWrite | ReadCondWrite))
}

impl Lifter {
    fn one(&mut self, i: &Instruction, next: u64) -> Done {
        use Done::*;
        if simd::missing(self, i) {
            self.raise(1);
            return Break;
        }
        if self.mode & mode::KERNEL != 0 {
            if let Some(d) = self.sys(i, next) {
                return d;
            }
        } else if self.bits == 32 && writes_code_segment(i) {
            self.raise(0);
            return Break;
        }
        let m = i.mnemonic();
        let p = self.sp();
        match m {
            M::Mov => {
                if let OpKind::Register = i.op0_kind() {
                    let r = i.op0_register();
                    if r.is_segment_register() {
                        let v = self.get(i, 1, 2, T0);
                        self.help(Help::SetSeg, 8, ZERO, v, ZERO, 0).c = seg_index(r);
                        return Break;
                    }
                    if r.is_cr() || r.is_dr() || r.is_tr() {
                        self.raise(0);
                        return Break;
                    }
                    let sz = r.size() as u8;
                    if sz >= 4 {
                        match i.op1_kind() {
                            OpKind::Memory => {
                                let a = self.addr(i);
                                self.load(a, sz, gpr(r));
                            }
                            OpKind::Register if i.op1_register().is_gpr() => {
                                self.op(K::Mov, sz, gpr(r), gpr(i.op1_register()), ZERO);
                            }
                            OpKind::Register if i.op1_register().is_segment_register() => {
                                let v = self.get(i, 1, 2, T0);
                                self.set(r, v)
                            }
                            OpKind::Register => {
                                self.raise(0);
                                return Break;
                            }
                            _ => self.movi(gpr(r), i.immediate(1) & crate::cpu::mask(sz)),
                        }
                        return Next;
                    }
                }
                let sz = width(i, 0);
                let v = self.get(i, 1, sz, T0);
                if i.op0_kind() == OpKind::Memory {
                    let a = self.addr(i);
                    self.store(a, sz, v)
                } else {
                    self.set(i.op0_register(), v)
                }
            }
            M::Movzx | M::Movsx | M::Movsxd => {
                let from = width(i, 1);
                let r = i.op0_register();
                let sz = r.size() as u8;
                let v = self.get(i, 1, from, T0);
                let k = match (m, from) {
                    (M::Movzx, _) => K::Mov,
                    (_, 1) => K::Sext8,
                    (_, 2) => K::Sext16,
                    _ => K::Sext32,
                };
                let d = if sz >= 4 { gpr(r) } else { T0 };
                self.op(k, if k == K::Mov { from } else { sz.max(4) }, d, v, ZERO);
                if sz < 4 {
                    self.set(r, T0)
                }
            }
            M::Lea => {
                let r = i.op0_register();
                let a = self.inner_addr(i).0;
                let sz = r.size() as u8;
                let o = self.op(K::Lea, sz, if sz >= 4 { gpr(r) } else { T0 }, a.a, a.b);
                (o.c, o.im, o.imm) = (a.c, a.cut, a.imm);
                if sz < 4 {
                    self.set(r, T0)
                }
            }
            M::Add => self.alu(i, K::Add, true),
            M::Sub => self.alu(i, K::Sub, true),
            M::And => self.alu(i, K::And, true),
            M::Or => self.alu(i, K::Or, true),
            M::Xor => {
                let r = i.op0_register();
                if i.op0_kind() == OpKind::Register
                    && i.op1_kind() == OpKind::Register
                    && r == i.op1_register()
                    && r.size() >= 4
                {
                    self.movi(gpr(r), 0);
                    self.flags(Fk::Logic, 8, ZERO, ZERO, ZERO);
                    return Next;
                }
                self.alu(i, K::Xor, true)
            }
            M::Cmp => self.alu(i, K::Sub, false),
            M::Test => self.alu(i, K::And, false),
            M::Adc => self.alu(i, K::Adc, true),
            M::Sbb => self.alu(i, K::Sbb, true),
            M::Shl | M::Sal => self.alu(i, K::Shl, true),
            M::Shr => self.alu(i, K::Shr, true),
            M::Sar => self.alu(i, K::Sar, true),
            M::Rol => self.alu(i, K::Rol, true),
            M::Ror => self.alu(i, K::Ror, true),
            M::Rcl => self.alu(i, K::Rcl, true),
            M::Rcr => self.alu(i, K::Rcr, true),
            M::Inc => self.unary(i, K::Inc),
            M::Dec => self.unary(i, K::Dec),
            M::Neg => self.unary(i, K::Neg),
            M::Not => self.unary(i, K::Not),
            M::Bswap => {
                let r = i.op0_register();
                self.op(K::Bswap, r.size() as u8, T0, gpr(r), ZERO);
                self.set(r, T0)
            }
            M::Movbe => {
                let sz = width(i, 0);
                let v = self.get(i, 1, sz, T0);
                self.op(K::Bswap, 8, T1, v, ZERO);
                self.opi(K::Shr, 8, T1, T1, 64 - sz as i64 * 8);
                if i.op0_kind() == OpKind::Memory {
                    let a = self.addr(i);
                    self.store(a, sz, T1)
                } else {
                    self.set(i.op0_register(), T1)
                }
            }
            M::Movnti => {
                let sz = width(i, 0);
                let a = self.addr(i);
                self.store(a, sz, gpr(i.op1_register()))
            }
            M::Imul => self.mul(i, true),
            M::Mul => self.mul(i, false),
            M::Div | M::Idiv => {
                let sz = width(i, 0);
                let v = self.get(i, 0, sz, T0);
                self.help(Help::Div, sz, ZERO, v, ZERO, 0).c = (m == M::Idiv) as u8;
            }
            M::Cbw => {
                self.op(K::Sext8, 4, T0, RAX, ZERO);
                self.set(Register::AX, T0)
            }
            M::Cwde => {
                self.op(K::Sext16, 4, RAX, RAX, ZERO);
            }
            M::Cdqe => {
                self.op(K::Sext32, 8, RAX, RAX, ZERO);
            }
            M::Cwd => {
                self.opi(K::Sar, 2, T0, RAX, 15);
                self.set(Register::DX, T0)
            }
            M::Cdq => {
                self.opi(K::Sar, 4, RDX, RAX, 31);
            }
            M::Cqo => {
                self.opi(K::Sar, 8, RDX, RAX, 63);
            }
            M::Xchg => {
                let sz = width(i, 0);
                let (to, a) = self.dest(i, sz, T0);
                let b = self.get(i, 1, sz, T1);
                self.op(K::Mov, 8, T2, a, ZERO);
                self.put(i, to, sz, b);
                self.set(i.op1_register(), T2)
            }
            M::Xadd => {
                let sz = width(i, 0);
                let (to, a) = self.dest(i, sz, T0);
                let b = self.get(i, 1, sz, T1);
                self.op(K::Mov, 8, T2, a, ZERO);
                self.op(K::Mov, 8, T3, b, ZERO);
                self.op(K::Add, sz, T4, T2, T3);
                if let Some(at) = to {
                    self.store(at, sz, T4)
                }
                self.op(K::Add, sz, T4, T2, T3).fl = fl::ALL;
                self.set(i.op1_register(), T2);
                if to.is_none() {
                    self.set(i.op0_register(), T4)
                }
            }
            M::Cmpxchg => {
                let sz = width(i, 0);
                let (to, a) = self.dest(i, sz, T0);
                let b = self.get(i, 1, sz, T1);
                self.op(K::Mov, sz, T2, a, ZERO);
                self.op(K::Sub, sz, T3, RAX, T2);
                self.op(K::Selz, sz, T4, b, T2).c = T3;
                if let Some(at) = to {
                    self.store(at, sz, T4)
                }
                self.op(K::Mov, sz, T4 + 1, RAX, ZERO);
                self.op(K::Sub, sz, T3, T4 + 1, T2).fl = fl::ALL;
                self.op(K::Mov, 8, T4 + 2, RAX, ZERO);
                self.op(K::Mov, 8, T4 + 3, RAX, ZERO);
                match sz {
                    1 => {
                        self.op(K::Merge8, 8, T4 + 2, T2, ZERO);
                    }
                    2 => {
                        self.op(K::Merge16, 8, T4 + 2, T2, ZERO);
                    }
                    _ => {
                        self.op(K::Mov, sz, T4 + 2, T2, ZERO);
                    }
                }
                if to.is_none() {
                    self.op(K::Selz, sz, T4, b, T2).c = T3;
                    self.op(K::Selz, 8, RAX, T4 + 3, T4 + 2).c = T3;
                    if sz == 4 {
                        let d = gpr(i.op0_register());
                        self.op(K::Mov, 8, T4 + 4, d, ZERO);
                        self.op(K::Selz, 8, d, T4, T4 + 4).c = T3;
                    } else {
                        self.set(i.op0_register(), T4)
                    }
                } else {
                    self.op(K::Selz, 8, RAX, T4 + 3, T4 + 2).c = T3;
                }
            }
            M::Cmpxchg8b | M::Cmpxchg16b => {
                let a = self.addr_reg(i);
                self.help(Help::Cmpxchg2, if m == M::Cmpxchg8b { 8 } else { 16 }, ZERO, a, ZERO, 0);
            }
            M::Push => {
                let sz = (-i.stack_pointer_increment()) as u8;
                let r = i.op0_register();
                let v = match i.op0_kind() {
                    OpKind::Register if r.is_segment_register() => self.get(i, 0, 2, T0),
                    OpKind::Register | OpKind::Memory => self.get(i, 0, sz, T0),
                    _ => {
                        self.movi(T0, i.immediate(0) & crate::cpu::mask(sz));
                        T0
                    }
                };
                if i.op0_kind() == OpKind::Register && r.is_segment_register() && sz == 4 {
                    let cut = self.bits != 64;
                    self.store(Addr { a: RSP, b: ZERO, c: 0, cut, imm: -4 }, 2, v);
                    self.drop_stack(-4);
                } else {
                    self.push_reg(v, sz)
                }
            }
            M::Pop => {
                let sz = i.stack_pointer_increment() as u8;
                self.top(sz, T0);
                if i.op0_kind() == OpKind::Memory {
                    // POP calculates an address with RSP after the increment
                    let mut j = *i;
                    if matches!(i.memory_base(), Register::RSP | Register::ESP) {
                        let d = i.memory_displacement64().wrapping_add(sz as u64);
                        j.set_memory_displacement64(if self.bits == 32 { d as u32 as u64 } else { d });
                    }
                    let a = self.addr(&j);
                    self.store(a, sz, T0);
                    self.drop_stack(sz as i64);
                } else if i.op0_register().is_segment_register() {
                    self.help(Help::SetSeg, 8, ZERO, T0, ZERO, 0).c = seg_index(i.op0_register());
                    self.drop_stack(sz as i64);
                    return Break;
                } else {
                    self.drop_stack(sz as i64);
                    self.set(i.op0_register(), T0);
                }
            }
            M::Pushfq | M::Pushfd | M::Pushf => {
                self.help(Help::GetFx, 8, T0, ZERO, ZERO, 0);
                self.push_reg(T0, (-i.stack_pointer_increment()) as u8)
            }
            M::Popfq | M::Popfd | M::Popf => {
                let sz = i.stack_pointer_increment() as u8;
                self.top(sz, T0);
                self.drop_stack(sz as i64);
                self.help(Help::Popf, sz, ZERO, T0, ZERO, 0);
                return Break;
            }
            M::Pushad | M::Pusha => {
                self.help(Help::Pusha, if m == M::Pusha { 2 } else { 4 }, ZERO, ZERO, ZERO, 0);
            }
            M::Popad | M::Popa => {
                self.help(Help::Popa, if m == M::Popa { 2 } else { 4 }, ZERO, ZERO, ZERO, 0);
            }
            M::Enter => {
                let short = i.code() == iced_x86::Code::Enterw_imm16_imm8;
                self.help(
                    Help::Enter,
                    if short { 2 } else { p },
                    ZERO,
                    ZERO,
                    ZERO,
                    (i.immediate16() as i64) | (i.immediate8_2nd() as i64) << 16,
                );
            }
            M::Leave => {
                let cut = self.bits != 64;
                let short = i.code() == iced_x86::Code::Leavew;
                let n = if short { 2 } else { p };
                self.load(Addr { a: RBP, b: ZERO, c: 0, cut, imm: 0 }, n, T0);
                self.op(K::Lea, p, RSP, RBP, ZERO).imm = n as i64;
                self.op(if short { K::Merge16 } else { K::Mov }, p, RBP, T0, ZERO);
            }
            M::Call => {
                let near = matches!(i.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64);
                if i.is_call_far_indirect() || i.is_call_far() {
                    self.far(i, next, true);
                    return End(Term::Reg(T0), Flow::Call);
                }
                let to = if near { None } else { Some(self.get(i, 0, p, T1)) };
                if let Some(r) = to {
                    self.op(K::Mov, p, T1, r, ZERO);
                    if p == 8 {
                        // a cheap test that good addresses pass, except for some with 57 bits
                        self.opi(K::Sar, 8, T2, T1, 47);
                        self.opi(K::Sar, 8, T3, T1, 63);
                        self.op(K::Xor, 8, T2, T2, T3);
                        let o = self.op(K::Probe, 8, ZERO, T1, ZERO);
                        (o.c, o.im, o.v) = (T2, true, TARGET)
                    }
                }
                self.movi(T0, next);
                self.push_reg(T0, p);
                let t = if near { Term::Jump(i.near_branch_target()) } else { Term::Reg(T1) };
                return End(t, Flow::Call);
            }
            M::Jmp => {
                if i.is_jmp_far_indirect() || i.is_jmp_far() {
                    self.far(i, next, false);
                    return End(Term::Reg(T0), Flow::Jump);
                }
                if i.is_jmp_near_indirect() {
                    let r = self.get(i, 0, p, T0);
                    self.op(K::Mov, p, T1, r, ZERO);
                    return End(Term::Reg(T1), Flow::Jump);
                }
                return End(Term::Jump(i.near_branch_target()), Flow::Jump);
            }
            M::Ret => {
                self.top(p, T1);
                let more = if i.op_count() == 1 { i.immediate16() as i64 } else { 0 };
                self.drop_stack(p as i64 + more);
                return End(Term::Reg(T1), Flow::Ret);
            }
            M::Retf => {
                let sz = match i.code() {
                    Ic::Retfq | Ic::Retfq_imm16 => 8,
                    Ic::Retfw | Ic::Retfw_imm16 => 2,
                    _ => 4,
                };
                let more = if i.op_count() == 1 { i.immediate16() as i64 } else { 0 };
                self.top(sz, T0);
                let cut = self.bits != 64;
                self.load(Addr { a: RSP, b: ZERO, c: 0, cut, imm: sz as i64 }, sz, T1);
                self.op(K::Lea, p, T2, RSP, ZERO).imm = 2 * sz as i64 + more;
                self.help(Help::FarJump, p, ZERO, T0, T1, 0);
                self.op(K::Mov, p, RSP, T2, ZERO);
                self.op(K::Mov, 8, T1, T0, ZERO);
                return End(Term::Reg(T1), Flow::Ret);
            }
            M::Iretq | M::Iretd | M::Iret => {
                let sz = match m {
                    M::Iretq => 8,
                    M::Iretd => 4,
                    _ => 2,
                };
                self.help(Help::Iret, sz, T1, ZERO, ZERO, 0);
                return End(Term::Reg(T1), Flow::Ret);
            }
            M::Jcxz | M::Jecxz | M::Jrcxz => {
                let sz = match m {
                    M::Jcxz => 2,
                    M::Jecxz => 4,
                    _ => 8,
                };
                self.op(K::Mov, sz, T0, RCX, ZERO);
                return End(Term::IfReg(T0, next, i.near_branch_target()), Flow::Jump);
            }
            M::Loop | M::Loope | M::Loopne => {
                let name = format!("{:?}", i.code());
                let sz = if name.ends_with("_RCX") {
                    8
                } else if name.ends_with("_ECX") {
                    4
                } else {
                    2
                };
                self.op(K::Lea, sz, T0, RCX, ZERO).imm = -1;
                if m != M::Loop {
                    self.op(K::Setcc, 8, T1, ZERO, ZERO).c = if m == M::Loope { 4 } else { 5 };
                    self.op(K::Selz, 8, T1, ZERO, T0).c = T1;
                } else {
                    self.op(K::Mov, 8, T1, T0, ZERO);
                }
                self.set([Register::CX, Register::ECX, Register::RCX][sz.trailing_zeros() as usize - 1], T0);
                return End(Term::IfReg(T1, i.near_branch_target(), next), Flow::Jump);
            }
            M::Nop
            | M::Endbr64
            | M::Endbr32
            | M::Rdsspd
            | M::Rdsspq
            | M::Lfence
            | M::Mfence
            | M::Sfence
            | M::Prefetchnta
            | M::Prefetcht0
            | M::Prefetcht1
            | M::Prefetcht2
            | M::Prefetchw
            | M::Prefetchwt1
            | M::Serialize
            | M::Cldemote
            | M::Prefetch
            | M::Prefetchit0
            | M::Prefetchit1
            | M::Reservednop => {}
            M::Clflush | M::Clflushopt | M::Clwb => {
                let a = self.addr(i);
                self.load(a, 1, T0)
            }
            M::Clc => self.setfl(CF, ZERO),
            M::Stc => {
                self.movi(T0, 1);
                self.setfl(CF, T0)
            }
            M::Cmc => {
                self.op(K::Setcc, 8, T0, ZERO, ZERO).c = 3;
                self.setfl(CF, T0)
            }
            M::Cld | M::Std => {
                self.movi(T0, if m == M::Std { DF } else { 0 });
                self.help(Help::SetFx, 8, ZERO, T0, ZERO, DF as i64);
            }
            M::Lahf => {
                self.op(K::GetFl, 8, T0, ZERO, ZERO);
                self.opi(K::Or, 8, T0, T0, 2);
                self.op(K::Merge8h, 8, RAX, T0, ZERO);
            }
            M::Sahf => {
                self.op(K::High8, 8, T0, RAX, ZERO);
                self.setfl(CF | PF | AF | ZF | SF, T0)
            }
            M::Salc => {
                self.op(K::Setcc, 8, T0, ZERO, ZERO).c = 2;
                self.op(K::Neg, 8, T0, T0, ZERO);
                self.op(K::Merge8, 8, RAX, T0, ZERO);
            }
            M::Xlatb => {
                self.op(K::Mov, 1, T0, RAX, ZERO);
                let seg =
                    self.seg(if i.segment_prefix() == Register::None { Register::DS } else { i.segment_prefix() });
                let sz = if i.memory_base() == Register::EBX {
                    4
                } else if i.memory_base() == Register::BX {
                    2
                } else {
                    8
                };
                self.op(K::Lea, sz, T0, RBX, T0);
                self.load(Addr { a: seg, b: T0, c: 0, cut: self.bits != 64, imm: 0 }, 1, T1);
                self.op(K::Merge8, 8, RAX, T1, ZERO);
            }
            M::Bt => self.bit(i, K::Mov),
            M::Bts => self.bit(i, K::Or),
            M::Btr => self.bit(i, K::And),
            M::Btc => self.bit(i, K::Xor),
            M::Bsf | M::Bsr | M::Tzcnt | M::Lzcnt | M::Popcnt => {
                let sz = width(i, 0);
                let v = self.get(i, 1, sz, T0);
                let k = match m {
                    M::Bsf => Pure::Bsf,
                    M::Bsr => Pure::Bsr,
                    M::Tzcnt => Pure::Tzcnt,
                    M::Lzcnt => Pure::Lzcnt,
                    _ => Pure::Popcnt,
                };
                let old = gpr(i.op0_register());
                if sz == 2 {
                    self.pure(k, sz, T1, v, old);
                    self.set(i.op0_register(), T1)
                } else {
                    self.pure(k, sz, old, v, old);
                }
            }
            M::Shld | M::Shrd => {
                let sz = width(i, 0);
                let (to, a) = self.dest(i, sz, T0);
                let b = gpr(i.op1_register());
                let n = if i.op2_kind() == OpKind::Register {
                    RCX
                } else {
                    self.movi(T1, i.immediate(2));
                    T1
                };
                let k = if m == M::Shld { Pure::Shld } else { Pure::Shrd };
                let o = self.pure(k, sz, T2, a, b);
                o.c = n;
                if let Some(at) = to {
                    self.ops.last_mut().unwrap().fl = 0;
                    self.store(at, sz, T2);
                    self.pure(k, sz, T2, a, b).c = n;
                } else {
                    self.set(i.op0_register(), T2)
                }
            }
            M::Andn => self.pure3(i, Pure::Andn),
            M::Bextr => self.pure3(i, Pure::Bextr),
            M::Bzhi => self.pure3(i, Pure::Bzhi),
            M::Pdep => self.pure3(i, Pure::Pdep),
            M::Pext => self.pure3(i, Pure::Pext),
            M::Blsi | M::Blsmsk | M::Blsr => {
                let sz = width(i, 0);
                let v = self.get(i, 1, sz, T0);
                let k = match m {
                    M::Blsi => Pure::Blsi,
                    M::Blsmsk => Pure::Blsmsk,
                    _ => Pure::Blsr,
                };
                self.pure(k, sz, gpr(i.op0_register()), v, ZERO);
            }
            M::Rorx => {
                let sz = width(i, 0);
                let v = self.get(i, 1, sz, T0);
                self.opi(K::Ror, sz, gpr(i.op0_register()), v, i.immediate(2) as i64);
            }
            M::Sarx | M::Shlx | M::Shrx => {
                let sz = width(i, 0);
                let v = self.get(i, 1, sz, T0);
                let k = match m {
                    M::Sarx => K::Sar,
                    M::Shlx => K::Shl,
                    _ => K::Shr,
                };
                self.op(k, sz, gpr(i.op0_register()), v, gpr(i.op2_register()));
            }
            M::Mulx => {
                let sz = width(i, 0);
                let v = self.get(i, 2, sz, T0);
                self.op(K::Mov, sz, T1, v, ZERO);
                self.op(K::Mov, sz, T2, RDX, ZERO);
                self.op(K::Mul, sz, gpr(i.op1_register()), T1, T2);
                self.op(K::MulhU, sz, gpr(i.op0_register()), T1, T2);
            }
            M::Adcx | M::Adox => {
                let sz = width(i, 0);
                let v = self.get(i, 1, sz, T0);
                let d = gpr(i.op0_register());
                self.pure(if m == M::Adcx { Pure::Adcx } else { Pure::Adox }, sz, d, d, v);
            }
            M::Crc32 => {
                let from = width(i, 1);
                let v = self.get(i, 1, from, T0);
                let d = gpr(i.op0_register());
                self.pure(Pure::Crc32, from, d, d, v).fl = 0;
            }
            M::Aaa | M::Aas | M::Daa | M::Das | M::Aam | M::Aad => {
                let k = match m {
                    M::Aaa => Pure::Aaa,
                    M::Aas => Pure::Aas,
                    M::Daa => Pure::Daa,
                    M::Das => Pure::Das,
                    M::Aam => Pure::Aam,
                    _ => Pure::Aad,
                };
                let n = if matches!(m, M::Aam | M::Aad) { i.immediate(0) & 0xff } else { 0 };
                if m == M::Aam && n == 0 {
                    self.raise(4);
                    return Break;
                }
                self.movi(T0, n);
                self.pure(k, 4, T1, RAX, T0);
                self.set(Register::AX, T1)
            }
            M::Movsb => self.string(i, str::MOVS, 1),
            M::Movsw => self.string(i, str::MOVS, 2),
            M::Movsd if i.is_string_instruction() => self.string(i, str::MOVS, 4),
            M::Movsq => self.string(i, str::MOVS, 8),
            M::Cmpsb => self.string(i, str::CMPS, 1),
            M::Cmpsw => self.string(i, str::CMPS, 2),
            M::Cmpsd if i.is_string_instruction() => self.string(i, str::CMPS, 4),
            M::Cmpsq => self.string(i, str::CMPS, 8),
            M::Stosb => self.string(i, str::STOS, 1),
            M::Stosw => self.string(i, str::STOS, 2),
            M::Stosd => self.string(i, str::STOS, 4),
            M::Stosq => self.string(i, str::STOS, 8),
            M::Lodsb => self.string(i, str::LODS, 1),
            M::Lodsw => self.string(i, str::LODS, 2),
            M::Lodsd => self.string(i, str::LODS, 4),
            M::Lodsq => self.string(i, str::LODS, 8),
            M::Scasb => self.string(i, str::SCAS, 1),
            M::Scasw => self.string(i, str::SCAS, 2),
            M::Scasd => self.string(i, str::SCAS, 4),
            M::Scasq => self.string(i, str::SCAS, 8),
            M::Cpuid => {
                self.help(Help::Cpuid, 8, ZERO, ZERO, ZERO, 0);
                return Alone;
            }
            M::Pause => {
                self.help(Help::Pause, 8, ZERO, ZERO, ZERO, 0);
                return Alone;
            }
            M::Rdtsc => {
                self.help(Help::Rdtsc, 8, ZERO, ZERO, ZERO, 0);
                return Alone;
            }
            M::Rdtscp => {
                self.help(Help::Rdtscp, 8, ZERO, ZERO, ZERO, 0);
                return Alone;
            }
            M::Rdrand | M::Rdseed => {
                let r = i.op0_register();
                self.help(if m == M::Rdrand { Help::Rdrand } else { Help::Rdseed }, r.size() as u8, T0, ZERO, ZERO, 0);
                self.set(r, T0);
                self.movi(T1, 1);
                self.setfl(ALL, T1);
            }
            M::Rdpid => {
                self.help(Help::Rdpid, 8, T0, ZERO, ZERO, 0);
                self.set(i.op0_register(), T0)
            }
            M::Xgetbv => {
                self.help(Help::Xgetbv, 8, ZERO, ZERO, ZERO, 0);
            }
            M::Rdfsbase | M::Rdgsbase => {
                let s = if m == M::Rdfsbase { FSB } else { GSB };
                self.set(i.op0_register(), s)
            }
            M::Wrfsbase | M::Wrgsbase => {
                let r = i.op0_register();
                self.op(K::Mov, r.size() as u8, if m == M::Wrfsbase { FSB } else { GSB }, gpr(r), ZERO);
            }
            M::Sgdt | M::Sidt | M::Sldt | M::Str | M::Smsw => {
                let which = match m {
                    M::Sgdt => 0,
                    M::Sidt => 1,
                    M::Sldt => 2,
                    M::Str => 3,
                    _ => 4,
                };
                if i.op0_kind() == OpKind::Memory {
                    let a = self.addr_reg(i);
                    self.help(Help::SysTable, p, ZERO, a, ZERO, which | 8);
                } else {
                    self.help(Help::SysTable, p, T0, ZERO, ZERO, which);
                    self.set(i.op0_register(), T0)
                }
            }
            M::Lsl | M::Lar | M::Verr | M::Verw => {
                let n = if matches!(m, M::Lsl | M::Lar) { 1 } else { 0 };
                let v = self.get(i, n, 2, T0);
                let which = match m {
                    M::Lsl => 16,
                    M::Lar => 17,
                    M::Verr => 18,
                    _ => 19,
                };
                self.help(Help::SysTable, p, T1, v, ZERO, which);
                self.opi(K::Shl, 8, T3, T2, 6);
                if n == 1 {
                    let r = i.op0_register();
                    self.op(K::Selz, r.size() as u8, T1, gpr(r), T1).c = T2;
                    if r.size() == 4 {
                        self.op(K::Mov, 8, T4, gpr(r), ZERO);
                        self.op(K::Selz, 8, gpr(r), T4, T1).c = T2;
                    } else {
                        self.set(r, T1)
                    }
                }
                self.setfl(ZF, T3);
            }
            M::Arpl => self.arpl(i),
            M::Bound => {
                let sz = i.op0_register().size() as u8;
                let a = self.addr_reg(i);
                self.load(Addr { a, b: ZERO, c: 0, cut: false, imm: 0 }, sz, T0);
                self.load(Addr { a, b: ZERO, c: 0, cut: false, imm: sz as i64 }, sz, T1);
                self.help(Help::Raise, sz, T1, T0, gpr(i.op0_register()), 5);
            }
            M::Syscall => {
                if self.bits == 32 && self.mode & crate::arch::mode::KERNEL == 0 {
                    self.raise(1);
                    return Break;
                }
                return End(Term::Out(Out::Syscall, next), Flow::Jump);
            }
            M::Sysenter => return End(Term::Out(Out::Sysenter, next), Flow::Jump),
            M::Int => return End(Term::Out(Out::Int(i.immediate8()), next), Flow::Jump),
            M::Int3 => return End(Term::Out(Out::Int(3), next), Flow::Jump),
            M::Int1 => return End(Term::Out(Out::Int(1), next), Flow::Jump),
            M::Into => {
                self.op(K::Setcc, 8, T0, ZERO, ZERO).c = 0;
                self.help(Help::Raise, 8, ZERO, T0, ZERO, 2);
            }
            M::Ud0 | M::Ud1 | M::Ud2 => {
                self.raise(1);
                return Break;
            }
            M::Hlt
            | M::In
            | M::Out
            | M::Insb
            | M::Insw
            | M::Insd
            | M::Outsb
            | M::Outsw
            | M::Outsd
            | M::Cli
            | M::Sti
            | M::Clts
            | M::Invd
            | M::Wbinvd
            | M::Invlpg
            | M::Lgdt
            | M::Lidt
            | M::Lldt
            | M::Ltr
            | M::Lmsw
            | M::Rdmsr
            | M::Wrmsr
            | M::Sysret
            | M::Sysretq
            | M::Sysexit
            | M::Sysexitq
            | M::Swapgs
            | M::Xsetbv
            | M::Xsaves
            | M::Xsaves64
            | M::Xrstors
            | M::Xrstors64
            | M::Rdpmc
            | M::Clac
            | M::Stac
            | M::Invpcid
            | M::Monitor
            | M::Mwait
            | M::Wbnoinvd => {
                self.raise(if matches!(m, M::Clac | M::Stac | M::Monitor | M::Mwait) { 1 } else { 0 });
                return Break;
            }
            M::Vmcall
            | M::Vmlaunch
            | M::Vmresume
            | M::Vmxoff
            | M::Vmmcall
            | M::Vmrun
            | M::Xbegin
            | M::Xend
            | M::Xabort
            | M::Xtest
            | M::Encls
            | M::Enclu
            | M::Enclv
            | M::Getsec
            | M::Rsm
            | M::Ptwrite
            | M::Rdpru
            | M::Clzero
            | M::Monitorx
            | M::Mwaitx
            | M::Rdpkru
            | M::Wrpkru
            | M::Umonitor
            | M::Umwait
            | M::Tpause
            | M::Vmread
            | M::Vmwrite
            | M::Vmptrld
            | M::Vmptrst
            | M::Vmclear
            | M::Vmxon
            | M::Invept
            | M::Invvpid
            | M::Vmfunc
            | M::Vmload
            | M::Vmsave
            | M::Skinit
            | M::Clgi
            | M::Stgi
            | M::Invlpga
            | M::Invlpgb
            | M::Tlbsync
            | M::Psmash
            | M::Pvalidate
            | M::Pconfig
            | M::Hreset
            | M::Uiret
            | M::Senduipi
            | M::Wrssd
            | M::Wrssq
            | M::Wrussd
            | M::Wrussq
            | M::Incsspd
            | M::Incsspq
            | M::Rstorssp
            | M::Saveprevssp
            | M::Setssbsy
            | M::Clrssbsy => {
                self.raise(1);
                return Break;
            }
            M::Lds | M::Les | M::Lss | M::Lfs | M::Lgs => {
                let r = i.op0_register();
                let sz = r.size() as u8;
                let a = self.addr_reg(i);
                self.load(Addr { a, b: ZERO, c: 0, cut: false, imm: 0 }, sz, T0);
                self.load(Addr { a, b: ZERO, c: 0, cut: false, imm: sz as i64 }, 2, T1);
                let s = match m {
                    M::Les => 0,
                    M::Lss => 2,
                    M::Lds => 3,
                    M::Lfs => 4,
                    _ => 5,
                };
                self.help(Help::SetSeg, 8, ZERO, T1, ZERO, 0).c = s;
                self.set(r, T0);
                return Break;
            }
            M::Fxsave
            | M::Fxsave64
            | M::Fxrstor
            | M::Fxrstor64
            | M::Xsave
            | M::Xsave64
            | M::Xsaveopt
            | M::Xsaveopt64
            | M::Xsavec
            | M::Xsavec64
            | M::Xrstor
            | M::Xrstor64 => self.save_state(i),
            M::Ldmxcsr | M::Vldmxcsr => {
                let a = self.addr(i);
                self.load(a, 4, T0);
                self.help(Help::Ldmxcsr, 8, ZERO, T0, ZERO, 0);
            }
            M::Stmxcsr | M::Vstmxcsr => {
                self.help(Help::Stmxcsr, 8, T0, ZERO, ZERO, 0);
                let a = self.addr(i);
                self.store(a, 4, T0);
            }
            M::Vzeroupper | M::Vzeroall => {
                self.help(Help::Vzero, 8, ZERO, ZERO, ZERO, (m == M::Vzeroall) as i64);
            }
            M::Movdiri => {
                let sz = width(i, 0);
                let a = self.addr(i);
                self.store(a, sz, gpr(i.op1_register()))
            }
            _ if i.is_jcc_short_or_near() => {
                return End(Term::Cond(cc(i.condition_code()), i.near_branch_target(), next), Flow::Jump)
            }
            _ if cc(i.condition_code()) != 255 && i.op_count() == 1 => {
                self.op(K::Setcc, 8, T0, ZERO, ZERO).c = cc(i.condition_code());
                if i.op0_kind() == OpKind::Memory {
                    let a = self.addr(i);
                    self.store(a, 1, T0)
                } else {
                    self.set(i.op0_register(), T0)
                }
            }
            _ if cc(i.condition_code()) != 255 && i.op_count() == 2 && i.op0_register().is_gpr() => {
                let r = i.op0_register();
                let sz = r.size() as u8;
                let v = self.get(i, 1, sz, T0);
                let d = if sz >= 4 { gpr(r) } else { T1 };
                self.op(K::Cmov, sz, d, v, gpr(r)).c = cc(i.condition_code());
                if sz < 4 {
                    self.set(r, T1)
                }
            }
            _ => {
                if let Some(d) = x87::lift(self, i, next) {
                    return d;
                }
                if let Some(d) = simd::lift(self, i) {
                    return d;
                }
                return NoRule;
            }
        }
        Next
    }

    fn pure3(&mut self, i: &Instruction, k: Pure) {
        let sz = width(i, 0);
        let a = self.get(i, 1, sz, T0);
        let b = self.get(i, 2, sz, T1);
        let o = self.pure(k, sz, gpr(i.op0_register()), a, b);
        if matches!(k, Pure::Pdep | Pure::Pext) {
            o.fl = 0
        }
    }

    fn far(&mut self, i: &Instruction, next: u64, call: bool) {
        let p = self.sp();
        if i.op0_kind() == OpKind::Memory {
            let sz = i.memory_size().size() as u8 - 2;
            let a = self.addr_reg(i);
            self.load(Addr { a, b: ZERO, c: 0, cut: false, imm: 0 }, sz, T0);
            self.load(Addr { a, b: ZERO, c: 0, cut: false, imm: sz as i64 }, 2, T1);
        } else {
            self.movi(T0, i.far_branch32() as u64);
            self.movi(T1, i.far_branch_selector() as u64);
        }
        if !call {
            self.help(Help::FarJump, p, ZERO, T0, T1, 1);
            return;
        }
        // the operand size decides about the width of the return address, also in 64-bit code
        let n = (-i.stack_pointer_increment() / 2) as u8;
        self.help(Help::FarJump, p, ZERO, T0, T1, ONLY_CHECK);
        for (t, from) in [(T4, n as i64), (T4 + 1, 2 * n as i64)] {
            self.op(K::Lea, p, t, RSP, ZERO).imm = -from;
            self.op(K::Probe, 8, ZERO, t, n);
        }
        self.help(Help::GetSeg, 8, T2, ZERO, ZERO, 0).c = 1;
        self.movi(T3, next);
        self.store(Addr { a: T4, b: ZERO, c: 0, cut: false, imm: 0 }, n, T2);
        self.store(Addr { a: T4 + 1, b: ZERO, c: 0, cut: false, imm: 0 }, n, T3);
        self.help(Help::FarJump, p, ZERO, T0, T1, 1);
        self.drop_stack(-2 * n as i64);
    }
}
