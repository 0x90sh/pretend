//! Numbers in the 80-bit format. The stack of x87 is empty between two operations: a value that is
//! used once is calculated where it is needed, all others have a place in the frame.

use crate::codes::*;
use crate::lower::{preg, Low, P};
use crate::mach::{Addr, Arg, Base, K, M};
use crate::stack::Stack;
use crate::table::Chosen;
use iced_x86::Code::{self, *};
use pretend_ssa::real::{Float, Round, Turn};
use pretend_ssa::{Level, Mem, Op, Spot, Ty, Val, ENTRY};
use regalloc2::VReg;

/// Registers of the stack, and operations that are calculated in one go.
const MOST: u8 = 8;
const LONGEST: u8 = 60;
const NONE: u32 = u32::MAX;

#[derive(Default)]
pub struct Long {
    /// The place in the frame of each value, if it has one.
    slot: Vec<u32>,
    count: u32,
    /// Numbers of the places after those with a short life share one, and how many keep theirs.
    color: Vec<u32>,
    fixed: u32,
    /// Registers that a value takes if everything it depends on is calculated with it, and the number
    /// of operations.
    height: Vec<u8>,
    length: Vec<u8>,
    /// Values on the stack at this moment.
    depth: u8,
    /// The control register of the vector unit while another one is set.
    saved: Option<u32>,
}

fn at(slot: u32, disp: i64) -> P {
    P::Mem(Addr::of(Base::Ten(slot), disp))
}

/// A number that an instruction takes from memory.
enum Source {
    Mem(Addr),
    Data(u64),
}

impl Low<'_> {
    pub fn is_long(&self, v: Val) -> bool {
        self.f.ty(v) == Ty::F80
    }

    /// The instruction behind a value and its first argument, if it was chosen before.
    fn behind(&self, v: Val) -> Option<(Chosen, Val)> {
        let i = self.f.inst(v);
        let Op::Get(_) = i.op else { return None };
        let Op::Native(n) = self.f.op(i.a[0]) else { return None };
        let n = &self.f.natives[n as usize];
        Some((Chosen::of(n)?, *n.args.first()?))
    }

    /// How much of the stack every value takes.
    pub fn measure(&mut self) {
        let n = self.f.insts.len();
        self.long = Long { slot: vec![NONE; n], height: vec![1; n], length: vec![1; n], ..Long::default() };
        if !self.f.insts.iter().any(|i| i.ty == Ty::F80) {
            return;
        }
        for b in &self.shape.order {
            for v in &self.f.block(*b).insts {
                let i = self.f.inst(*v);
                if i.ty != Ty::F80 || !i.op.is_pure() {
                    continue;
                }
                let (mut height, mut length) = (1, 1u8);
                for (k, a) in self.f.args(*v).iter().filter(|a| self.is_long(**a)).enumerate() {
                    let a = a.0 as usize;
                    height = height.max(self.long.height[a] + k as u8);
                    length = length.saturating_add(self.long.length[a])
                }
                let more = match i.op {
                    Op::Float(Float::Tan | Float::Exponent | Float::Significand | Float::Scale) => 1,
                    Op::Select => 2,
                    _ => 0,
                };
                let fits = height + more < MOST && length < LONGEST;
                self.long.height[v.0 as usize] = if fits { height + more } else { MOST };
                self.long.length[v.0 as usize] = length
            }
        }
    }

    fn new_ten(&mut self) -> u32 {
        self.long.count += 1;
        self.long.count - 1
    }

    fn slot(&mut self, v: Val) -> u32 {
        let r = self.root(v);
        if self.long.slot[r] == NONE {
            self.long.slot[r] = self.new_ten()
        }
        self.long.slot[r]
    }

    /// The number of the place that belongs to a value alone, for the debug information.
    pub fn long_home(&self, v: Val) -> Option<u32> {
        let n = *self.long.slot.get(self.root(v))?;
        self.long.color.get(n as usize).copied().filter(|c| *c < self.long.fixed)
    }

    /// Where a value is in memory.
    pub fn long_place(&mut self, v: Val) -> Addr {
        if let Op::Wide(_) | Op::Undef = self.f.op(v) {
            let mut b = [0; 64];
            if let Op::Wide(n) = self.f.op(v) {
                b[..10].copy_from_slice(&self.f.wide[n as usize][..10])
            }
            return Addr::of(Base::Data(self.datum(b, 16)), 0);
        }
        if let Some(a) = self.stays_above(v) {
            return a;
        }
        let r = self.root(v);
        self.need[r] = true;
        Addr::of(Base::Ten(self.slot(v)), 0)
    }

    /// The place of a parameter that nothing overwrites.
    fn stays_above(&self, v: Val) -> Option<Addr> {
        let i = self.f.inst(v);
        match (i.op, self.f.op(i.a.first().copied().filter(|a| *a != Val::NONE)?)) {
            (Op::Load(m), Op::Stack(n)) if self.settled && m == Mem::FLAT && n >= 0 => Some(Stack::slot(n)),
            _ => None,
        }
    }

    /// Half of an integer with 64 bits that x87 leaves in memory, in 32-bit code.
    pub fn half(&mut self, v: Val, n: u8) -> Option<Addr> {
        let r = Val(self.root(v) as u32);
        let (c, _) = self.behind(r)?;
        if c.code != Fistp_m64int || n % 4 != 0 {
            return None;
        }
        self.need[r.0 as usize] = true;
        Some(Addr::of(Base::Ten(self.slot(r)), n as i64))
    }

    fn is_in_place(&self, v: Val) -> bool {
        let n = v.0 as usize;
        let i = self.f.inst(v);
        let made = i.op.is_pure() || matches!(i.op, Op::Load(m) if !m.hard) || self.behind(v).is_some();
        let stays = matches!(i.op, Op::Load(_)) || self.f.effects(v).state;
        // what is calculated before a condition may change the flags that it comes from
        let flags = i.op == Op::Select && self.is_flag_condition(i.a[0]);
        made && self.is_used_once(v)
            && self.long.height[n] < MOST
            && self.long.height[n] + self.long.depth <= MOST
            && (!stays || self.is_quiet(v))
            && !flags
    }

    /// Puts a value on the stack.
    pub fn load_long(&mut self, v: Val) {
        match self.f.op(v) {
            Op::Undef => self.op(Fldz, &[]),
            Op::Wide(n) => {
                let (bits, top) = self.parts_of_long(n);
                match (bits, top, short_number(bits, top)) {
                    (0, 0, _) => self.op(Fldz, &[]),
                    (0x8000_0000_0000_0000, 0x3fff, _) => self.op(Fld1, &[]),
                    (_, _, Some((k, size))) => {
                        let m = self.number_at(k, size);
                        self.op(if size == 4 { Fld_m32fp } else { Fld_m64fp }, &[m])
                    }
                    _ => {
                        let m = self.long_place(v);
                        self.op(Fld_m80fp, &[P::Mem(m)])
                    }
                }
            }
            _ if self.is_in_place(v) => self.calculate(v),
            _ => {
                let m = self.long_place(v);
                self.op(Fld_m80fp, &[P::Mem(m)])
            }
        }
        self.long.depth += 1
    }

    fn parts_of_long(&self, n: u32) -> (u64, u16) {
        let b = &self.f.wide[n as usize];
        (u64::from_le_bytes(b[..8].try_into().unwrap_or_default()), u16::from_le_bytes([b[8], b[9]]))
    }

    fn number_at(&mut self, bits: u64, size: u8) -> P {
        let mut b = [0; 64];
        b[..8].copy_from_slice(&bits.to_le_bytes());
        P::Mem(Addr::of(Base::Data(self.datum(b, size)), 0))
    }

    /// Takes the value from the top of the stack to a place in memory.
    fn pop(&mut self, c: Code, to: P) {
        self.op(c, &[to]);
        self.long.depth -= 1
    }

    fn keep(&mut self, v: Val) {
        let n = self.slot(v);
        self.pop(Fstp_m80fp, at(n, 0))
    }

    fn source(&mut self, v: Val) -> Option<Source> {
        let size = self.f.ty(v).bytes() as u8;
        match self.f.op(v) {
            Op::Real(n) => Some(Source::Data(n)),
            Op::Load(m) if self.foldable(v, size) => Some(Source::Mem(self.addr(self.f.inst(v).a[0], m.space))),
            _ => None,
        }
    }

    /// The operand of an instruction that takes a shorter number from memory.
    fn short_operand(&mut self, v: Val) -> Option<(P, bool)> {
        let i = *self.f.inst(v);
        if i.op == Op::Turn(Turn::Real) && self.is_in_place(v) {
            let single = self.f.ty(i.a[0]) == Ty::F32;
            return match self.source(i.a[0])? {
                Source::Mem(a) => Some((P::Mem(a), single)),
                Source::Data(n) => Some((self.number_at(n, if single { 4 } else { 8 }), single)),
            };
        }
        let Op::Wide(n) = i.op else { return None };
        let (bits, top) = self.parts_of_long(n);
        let (k, size) = short_number(bits, top)?;
        Some((self.number_at(k, size), size == 4))
    }

    /// Calculates a value on the top of the stack.
    fn calculate(&mut self, v: Val) {
        self.done[v.0 as usize] = true;
        let depth = self.long.depth;
        let i = *self.f.inst(v);
        let [a, b, c] = i.a;
        if let Some((c, bits)) = self.behind(v) {
            let t = self.new_ten();
            self.store_to(Addr::of(Base::Ten(t), 0), bits);
            if c.code == Fld_m80fp {
                self.op(Mov_rm16_imm16, &[at(t, 8), Self::imm(crate::scalar::BIG as i64)])
            }
            return self.op(c.code, &[at(t, 0)]);
        }
        match i.op {
            Op::Load(m) => {
                let from = self.addr(a, m.space);
                self.op(Fld_m80fp, &[P::Mem(from)])
            }
            Op::Turn(t) => self.from_other(t, a),
            Op::Float(o) => self.arithmetic(o, a, b),
            Op::Select => self.choose(a, b, c),
            _ => {
                let m = self.long_place(v);
                self.op(Fld_m80fp, &[P::Mem(m)])
            }
        }
        self.long.depth = depth
    }

    fn choose(&mut self, c: Val, x: Val, y: Val) {
        let actual = self.long.depth;
        if self.is_flag_condition(c) {
            self.long.depth = MOST
        }
        self.load_long(y);
        self.load_long(x);
        self.long.depth = MOST - 2;
        let cc = self.cond(c);
        self.long.depth = actual;
        // the value below the top is taken if the condition does not hold
        let c = match cc {
            cc::B => Fcmovnb_st0_sti,
            cc::AE => Fcmovb_st0_sti,
            cc::E => Fcmovne_st0_sti,
            cc::NE => Fcmove_st0_sti,
            cc::BE => Fcmovnbe_st0_sti,
            cc::A => Fcmovbe_st0_sti,
            cc::P => Fcmovnu_st0_sti,
            cc::NP => Fcmovu_st0_sti,
            cc => {
                let t = self.temp(Ty::I32);
                self.set(t, cc);
                self.op(TEST[0], &[P::Use(t, 1), P::Again]);
                Fcmove_st0_sti
            }
        };
        self.op(c, &[P::St(0), P::St(1)]);
        self.op(Fstp_sti, &[P::St(1)])
    }

    fn from_other(&mut self, t: Turn, x: Val) {
        let ty = self.f.ty(x);
        let real = t == Turn::Real;
        let c = match (real, ty) {
            (true, Ty::F80) => return self.load_long(x),
            (true, Ty::F32) => Fld_m32fp,
            (true, _) => Fld_m64fp,
            (_, Ty::I16) => Fild_m16int,
            (_, Ty::I32) => Fild_m32int,
            _ => Fild_m64int,
        };
        match self.source(x) {
            Some(Source::Mem(a)) => return self.op(c, &[P::Mem(a)]),
            Some(Source::Data(n)) => {
                let m = self.number_at(n, ty.bytes() as u8);
                return self.op(c, &[m]);
            }
            None => {}
        }
        let t = self.new_ten();
        self.store_to(Addr::of(Base::Ten(t), 0), x);
        self.op(c, &[at(t, 0)])
    }

    fn arithmetic(&mut self, o: Float, a: Val, b: Val) {
        // with a shorter number from memory as the second or the first argument, on the same register,
        // and with the arguments in both orders on the stack
        let rows = match o {
            Float::Add => [Fadd_m32fp, Fadd_m64fp, Fadd_m32fp, Fadd_m64fp, Fadd_st0_sti, Faddp_sti_st0, Faddp_sti_st0],
            Float::Mul => [Fmul_m32fp, Fmul_m64fp, Fmul_m32fp, Fmul_m64fp, Fmul_st0_sti, Fmulp_sti_st0, Fmulp_sti_st0],
            Float::Sub => {
                [Fsub_m32fp, Fsub_m64fp, Fsubr_m32fp, Fsubr_m64fp, Fsub_st0_sti, Fsubp_sti_st0, Fsubrp_sti_st0]
            }
            Float::Div => {
                [Fdiv_m32fp, Fdiv_m64fp, Fdivr_m32fp, Fdivr_m64fp, Fdiv_st0_sti, Fdivp_sti_st0, Fdivrp_sti_st0]
            }
            _ => return self.function(o, a, b),
        };
        if a == b {
            self.load_long(a);
            return self.op(rows[4], &[P::St(0), P::St(0)]);
        }
        for (x, y, row) in [(a, b, 0), (b, a, 2)] {
            if let Some((m, single)) = self.short_operand(y) {
                self.load_long(x);
                return self.op(rows[row + !single as usize], &[m]);
            }
        }
        let height = |v: Val| if self.is_in_place(v) { self.long.height[v.0 as usize] } else { 1 };
        let turned = height(b) > height(a);
        let (x, y) = if turned { (b, a) } else { (a, b) };
        self.load_long(x);
        self.load_long(y);
        self.op(rows[5 + turned as usize], &[P::St(1), P::St(0)])
    }

    fn function(&mut self, o: Float, a: Val, b: Val) {
        let c = match o {
            Float::Atan | Float::Log | Float::Log1 => {
                self.load_long(a);
                self.load_long(b);
                match o {
                    Float::Atan => Fpatan,
                    Float::Log => Fyl2x,
                    _ => Fyl2xp1,
                }
            }
            Float::Scale => {
                self.load_long(b);
                self.load_long(a);
                self.op(Fscale, &[]);
                return self.op(Fstp_sti, &[P::St(1)]);
            }
            _ => {
                self.load_long(a);
                match o {
                    Float::Tan => return self.push(K::Tan, &[P::Kill(preg(0))]),
                    Float::Exponent | Float::Significand => {
                        self.op(Fxtract, &[]);
                        return self.op(Fstp_sti, &[P::St((o == Float::Significand) as u8)]);
                    }
                    Float::Round(r) => return self.with_rounding(r, |l| l.op(Frndint, &[])),
                    Float::Sqrt => Fsqrt,
                    Float::Neg => Fchs,
                    Float::Abs => Fabs,
                    Float::Sin => Fsin,
                    Float::Cos => Fcos,
                    _ => F2xm1,
                }
            }
        };
        self.op(c, &[])
    }

    /// Runs instructions while the control word asks for another way of rounding.
    fn with_rounding(&mut self, r: Round, run: impl FnOnce(&mut Self)) {
        let how = match r {
            Round::Now => return run(self),
            Round::Near => 0,
            Round::Down => 0x400,
            Round::Up => 0x800,
            Round::Zero => 0xc00,
        };
        let t = self.new_ten();
        let (x, y, z) = (self.temp(Ty::I32), self.temp(Ty::I32), self.temp(Ty::I32));
        self.op(Fnstcw_m2byte, &[at(t, 0)]);
        self.op(Movzx_r32_rm16, &[P::Def(x, 4), at(t, 0)]);
        let mut last = x;
        if how != 0xc00 {
            self.op(AND.imm[2], &[P::Tied(y, last, 4), Self::imm(0xf3ff)]);
            last = y
        }
        if how != 0 {
            self.op(OR.imm[2], &[P::Tied(z, last, 4), Self::imm(how)]);
            last = z
        }
        self.op(Mov_rm16_r16, &[at(t, 2), P::Use(last, 2)]);
        self.op(Fldcw_m2byte, &[at(t, 2)]);
        run(self);
        self.op(Fldcw_m2byte, &[at(t, 0)])
    }

    /// The same for the vector unit. Its end is an operation of its own, with a number above 3.
    pub fn vector_rounding(&mut self, how: u8) {
        let n = match self.long.saved {
            Some(n) => n,
            None => {
                let n = self.new_ten();
                *self.long.saved.insert(n)
            }
        };
        if how > 3 {
            return self.op(Ldmxcsr_m32, &[at(n, 0)]);
        }
        let (x, y, z) = (self.temp(Ty::I32), self.temp(Ty::I32), self.temp(Ty::I32));
        self.op(Stmxcsr_m32, &[at(n, 0)]);
        self.op(Mov_r32_rm32, &[P::Def(x, 4), at(n, 0)]);
        self.op(AND.imm[2], &[P::Tied(y, x, 4), Self::imm(!0x6000)]);
        self.op(OR.imm[2], &[P::Tied(z, y, 4), Self::imm((how as i64) << 13)]);
        self.op(Mov_rm32_r32, &[at(n, 4), P::Use(z, 4)]);
        self.op(Ldmxcsr_m32, &[at(n, 4)])
    }

    /// Takes the number from the top of the stack to memory, as this type.
    fn shorten(&mut self, t: Turn, ty: Ty, to: P) {
        let Turn::ToS(r) = t else {
            let c = match ty {
                Ty::F32 => Fstp_m32fp,
                Ty::F64 => Fstp_m64fp,
                _ => Fstp_m80fp,
            };
            return self.pop(c, to);
        };
        let cuts = r == Round::Zero && self.f.level >= Level::Sse4;
        let c = match (ty, cuts) {
            (Ty::I16, true) => Fisttp_m16int,
            (Ty::I32, true) => Fisttp_m32int,
            (_, true) => Fisttp_m64int,
            (Ty::I16, _) => Fistp_m16int,
            (Ty::I32, _) => Fistp_m32int,
            _ => Fistp_m64int,
        };
        self.with_rounding(if cuts { Round::Now } else { r }, |l| l.op(c, &[to]));
        self.long.depth -= 1
    }

    /// An operation whose result has 80 bits.
    pub fn make_long(&mut self, v: Val) {
        self.calculate(v);
        self.long.depth += 1;
        self.keep(v)
    }

    /// The same in memory for its halves, and in a register if something else uses it.
    pub fn whole(&mut self, v: Val, r: Round, x: Val) {
        let n = self.long.slot[self.root(v)];
        let used = self.vreg[self.root(v)] != VReg::invalid();
        if n == NONE {
            let d = self.own(v);
            return self.from_long(d, Ty::F64, Turn::ToS(r), x);
        }
        self.load_long(x);
        self.shorten(Turn::ToS(r), Ty::I64, at(n, 0));
        if used {
            let d = self.own(v);
            self.load_from(d, Ty::F64, Addr::of(Base::Ten(n), 0))
        }
    }

    /// From 80 bits to another type.
    pub fn from_long(&mut self, d: VReg, ty: Ty, t: Turn, x: Val) {
        let n = self.new_ten();
        self.load_long(x);
        // an integer with 64 bits can be asked for in a vector register
        let to = if matches!(t, Turn::ToS(_)) && ty == Ty::F64 { Ty::I64 } else { ty };
        self.shorten(t, to, at(n, 0));
        self.load_from(d, ty, Addr::of(Base::Ten(n), 0))
    }

    /// Stores a number that comes from this stack without a register in between.
    pub fn store_long(&mut self, to: Addr, v: Val) -> bool {
        let i = *self.f.inst(v);
        let (x, t, ty) = match i.op {
            _ if i.ty == Ty::F80 => (v, Turn::Real, Ty::F80),
            Op::Turn(t) if self.is_long(i.a[0]) => (i.a[0], t, i.ty),
            _ => return false,
        };
        if x != v && (!self.is_used_once(v) || self.f.effects(v).state && !self.is_quiet(v)) {
            return false;
        }
        self.done[v.0 as usize] = true;
        self.load_long(x);
        self.shorten(t, ty, P::Mem(to));
        true
    }

    /// Sets the flags for two numbers.
    pub fn compare_long(&mut self, x: Val, y: Val) {
        self.load_long(y);
        self.load_long(x);
        self.op(Fucomip_st0_sti, &[P::St(0), P::St(1)]);
        self.op(Fstp_sti, &[P::St(0)]);
        self.long.depth -= 2
    }

    /// Takes a number from memory to its own place.
    pub fn take_long(&mut self, v: Val, from: Addr) {
        self.op(Fld_m80fp, &[P::Mem(from)]);
        self.long.depth += 1;
        self.keep(v)
    }

    /// Leaves these values on the stack, number 0 at the top.
    pub fn fill(&mut self, all: &[(u8, Val)]) {
        let Some(last) = all.iter().map(|x| x.0).max() else { return };
        for n in (0..=last.min(7)).rev() {
            match all.iter().find(|x| x.0 == n) {
                Some(x) => self.load_long(x.1),
                None => {
                    self.op(Fldz, &[]);
                    self.long.depth += 1
                }
            }
        }
        self.long.depth = 0
    }

    /// Empties the stack after something left this many values there.
    pub fn drain(&mut self, count: u8, all: &[(u8, Val)]) {
        for n in 0..count.min(8) {
            self.long.depth = 1;
            match all.iter().find(|x| x.0 == n) {
                Some(x) => self.keep(x.1),
                None => self.pop(Fstp_sti, P::St(0)),
            }
        }
    }

    /// Takes the parameters of the function from the stack.
    pub fn long_entry(&mut self) {
        let list = self.f.abi.params.iter().zip(&self.f.block(ENTRY).params);
        let mut list: Vec<(u8, Val)> = list.filter_map(|(p, v)| Some((number(p.at)?, *v))).collect();
        let count = list.iter().map(|x| x.0 + 1).max().unwrap_or(0);
        list.retain(|x| self.need[self.root(x.1)]);
        self.drain(count, &list)
    }

    /// Gives the parameters of the next block their values, all at the same time.
    pub fn long_edge(&mut self, mut all: Vec<(Val, Val)>) {
        all.retain(|x| x.0 != x.1);
        let mut kept = vec![];
        while all.len() > 7 {
            // what is overwritten later has to be read before
            for (p, v) in all.drain(..7) {
                let t = self.new_ten();
                self.load_long(v);
                self.pop(Fstp_m80fp, at(t, 0));
                kept.push((p, t))
            }
        }
        all.iter().for_each(|x| self.load_long(x.1));
        all.iter().rev().for_each(|x| self.keep(x.0));
        for (p, t) in kept {
            self.take_long(p, Addr::of(Base::Ten(t), 0))
        }
    }

    /// The control register of x87 or of the vector unit as a value.
    pub fn read_control(&mut self, d: VReg, vector: bool) {
        let n = self.new_ten();
        let (get, load) = if vector { (Stmxcsr_m32, Mov_r32_rm32) } else { (Fnstcw_m2byte, Movzx_r32_rm16) };
        self.op(get, &[at(n, 0)]);
        self.op(load, &[P::Def(d, 4), at(n, 0)])
    }

    pub fn write_control(&mut self, v: Val, vector: bool) {
        let a = self.control_place(v);
        self.op(if vector { Ldmxcsr_m32 } else { Fldcw_m2byte }, &[P::Mem(a)])
    }

    /// Puts a value for a control register into memory.
    pub fn control_place(&mut self, v: Val) -> Addr {
        let a = Addr::of(Base::Ten(self.new_ten()), 0);
        self.store_to(a, v);
        a
    }

    /// Numbers the places in the frame so that those with a short life share one, and returns how
    /// many there are.
    pub fn color_tens(&mut self) -> u32 {
        let n = self.long.count as usize;
        if n == 0 {
            return 0;
        }
        let used: Vec<Vec<(u32, bool)>> = self.m.insts.iter().map(|m| self.tens(m)).collect();
        // a place that is read first got its value in another block
        let (mut home, mut shared) = (vec![NONE; n], vec![false; n]);
        for (b, p) in self.m.blocks.iter().enumerate() {
            for (t, writes) in used[p.insts.0 as usize..p.insts.1 as usize].iter().flatten() {
                let t = *t as usize;
                shared[t] |= if home[t] == NONE { !writes } else { home[t] != b as u32 };
                home[t] = b as u32
            }
        }
        let mut color = vec![NONE; n];
        let mut fixed = 0;
        for t in (0..n).filter(|t| shared[*t]) {
            color[t] = fixed;
            fixed += 1
        }
        let (mut most, mut last) = (fixed, vec![0; n]);
        for p in &self.m.blocks {
            let range = p.insts.0 as usize..p.insts.1 as usize;
            for i in range.clone() {
                used[i].iter().for_each(|x| last[x.0 as usize] = i)
            }
            let (mut free, mut next) = (vec![], fixed);
            for i in range {
                for (t, _) in used[i].iter().filter(|x| !shared[x.0 as usize]) {
                    let t = *t as usize;
                    if color[t] == NONE {
                        color[t] = free.pop().unwrap_or(next);
                        next = next.max(color[t] + 1)
                    }
                }
                for (t, _) in used[i].iter().filter(|x| !shared[x.0 as usize]) {
                    if std::mem::replace(&mut last[*t as usize], usize::MAX) == i {
                        free.push(color[*t as usize])
                    }
                }
            }
            most = most.max(next)
        }
        let rename = |a: &mut Option<Addr>| {
            if let Some(Addr { base: Base::Ten(t), .. }) = a {
                *t = color[*t as usize]
            }
        };
        self.m.insts.iter_mut().for_each(|m| rename(&mut m.mem));
        self.calls.iter_mut().flat_map(|c| &mut c.pushes).for_each(|p| rename(&mut p.mem));
        (self.long.color, self.long.fixed) = (color, fixed);
        most
    }

    /// The places in the frame that an instruction uses, and whether it writes them.
    fn tens(&self, m: &M) -> Vec<(u32, bool)> {
        let one = |a: &Option<Addr>| match a {
            Some(Addr { base: Base::Ten(t), .. }) => Some(*t),
            _ => None,
        };
        let stores = |c| m.args[0] == Arg::Mem && (m.args[1] != Arg::None || is_store(c));
        match m.k {
            K::Call(n) => self.calls[n as usize].pushes.iter().filter_map(|p| Some((one(&p.mem)?, false))).collect(),
            K::Plain(c) => one(&m.mem).into_iter().map(|t| (t, stores(c))).collect(),
            _ => one(&m.mem).into_iter().map(|t| (t, false)).collect(),
        }
    }
}

/// The number of a place on this stack.
pub fn number(s: Spot) -> Option<u8> {
    match s {
        Spot::St(n) => Some(n),
        _ => None,
    }
}

fn is_store(c: Code) -> bool {
    matches!(c, Fstp_m80fp | Fstp_m64fp | Fstp_m32fp | Fnstcw_m2byte | Stmxcsr_m32)
        || matches!(c, Fistp_m16int | Fistp_m32int | Fistp_m64int | Fisttp_m16int | Fisttp_m32int | Fisttp_m64int)
}

/// The same number with 32 or 64 bits and its size in bytes, if it has one.
fn short_number(bits: u64, top: u16) -> Option<(u64, u8)> {
    let (sign, e) = ((top >> 15) as u64, (top & 0x7fff) as i64 - 16383);
    if bits == 0 && top & 0x7fff == 0 {
        return Some((sign << 31, 4));
    }
    if bits >> 63 == 0 {
        return None;
    }
    let rest = bits << 1;
    if rest << 23 == 0 && (-126..=127).contains(&e) {
        return Some((sign << 31 | ((e + 127) as u64) << 23 | rest >> 41, 4));
    }
    if rest << 52 == 0 && (-1022..=1023).contains(&e) {
        return Some((sign << 63 | ((e + 1023) as u64) << 52 | rest >> 12, 8));
    }
    None
}
