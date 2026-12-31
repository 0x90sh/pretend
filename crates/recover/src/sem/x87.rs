//! The x87 unit while the register on top of its stack is known. Exceptions are taken as masked, and
//! the stack as used correctly where nothing shows which registers are in use.

use super::parts::{constant, known};
use super::{run, Cx, Next, Touch};
use iced_x86::{Decoder, DecoderOptions, Instruction, MemorySize, Mnemonic as M, OpKind, Register};
use pretend_ssa::eval::word;
use pretend_ssa::{Effects, Float, Op, Order, Place, Round, Spot, Turn, Ty, Val};

/// Bits of the status word that hold C0 to C3.
const CONDITIONS: [u32; 4] = [8, 9, 10, 14];
const MASKED: u16 = 0x7f;

impl Cx<'_, '_, '_> {
    /// The number of a register by its distance from the top.
    fn own(&self, n: u8) -> u8 {
        self.p.top().unwrap_or(0).wrapping_add(n) & 7
    }

    fn is_full(&self, n: u8) -> bool {
        self.p.in_use().0 >> self.own(n) & 1 == 1
    }

    fn is_empty(&self, n: u8) -> bool {
        self.p.in_use().1 >> self.own(n) & 1 == 1
    }

    fn mark(&mut self, n: u8, holds: bool) {
        let (bit, (full, empty)) = (1u8 << self.own(n), self.p.in_use());
        if holds {
            self.p.set_in_use(full | bit, empty & !bit)
        } else {
            self.p.set_in_use(full & !bit, empty | bit)
        }
    }

    /// The indefinite number, which is what comes out of an empty register.
    fn nothing(&mut self) -> Val {
        self.number_f80(0xffff, 3 << 62)
    }

    fn st(&mut self, n: u8) -> Val {
        if self.is_empty(n) {
            return self.nothing();
        }
        let r = self.own(n);
        self.p.st(self.b, r)
    }

    fn set_st(&mut self, n: u8, v: Val) {
        self.mark(n, true);
        let r = self.own(n);
        self.p.set_st(self.b, r, v)
    }

    fn turn_top(&mut self, n: i8) {
        let top = self.p.top().map(|t| t.wrapping_add_signed(n) & 7);
        self.p.set_top(top)
    }

    fn push_st(&mut self, v: Val) {
        self.turn_top(-1);
        self.set_st(0, v)
    }

    fn pop_st(&mut self, n: u8) {
        for _ in 0..n {
            self.mark(0, false);
            self.turn_top(1)
        }
    }

    /// An instruction that puts a number on the stack where there certainly is no room, or that certainly takes it
    /// from an empty register. Nothing if it is none of these.
    fn misused(&mut self, m: M) -> Option<()> {
        use M::*;
        let (two, missing) = match m {
            Fld if self.i.op0_kind() == OpKind::Register => {
                (false, self.is_empty(self.i.op0_register().number() as u8))
            }
            Fld | Fild | Fbld | Fld1 | Fldz | Fldpi | Fldl2t | Fldl2e | Fldlg2 | Fldln2 => (false, false),
            Fxtract | Fsincos | Fptan => (true, self.is_empty(0)),
            _ => return None,
        };
        if !missing && !self.is_full(7) {
            return None;
        }
        let v = self.nothing();
        if two {
            self.set_st(0, v)
        }
        self.push_st(v);
        let (zero, full) = (self.b.con(Ty::I1, 0), self.b.con(Ty::I1, !missing as u64));
        self.p.set_status(self.b, 1, full);
        if matches!(m, Fsincos | Fptan) {
            self.p.set_status(self.b, 2, zero)
        }
        Some(())
    }

    fn real_f80(&mut self, op: Float, a: &[Val]) -> Val {
        self.b.pure(Op::Float(op), Ty::F80, a)
    }

    fn number_f80(&mut self, exponent: u16, significand: u64) -> Val {
        let mut v = [0; 64];
        v[..8].copy_from_slice(&significand.to_le_bytes());
        v[8..10].copy_from_slice(&exponent.to_le_bytes());
        constant(self.b, Ty::F80, v)
    }

    fn order_f80(&mut self, o: Order, x: Val, y: Val) -> Val {
        self.b.pure(Op::Fcmp(o), Ty::I1, &[x, y])
    }

    /// The type of the number in memory, and whether it is an integer.
    fn in_memory(&self) -> Option<Ty> {
        Some(match self.i.memory_size() {
            MemorySize::Float32 => Ty::F32,
            MemorySize::Float64 => Ty::F64,
            MemorySize::Float80 => Ty::F80,
            MemorySize::Int16 => Ty::I16,
            MemorySize::Int32 => Ty::I32,
            MemorySize::Int64 => Ty::I64,
            _ => return None,
        })
    }

    /// An operand as the unit calculates with it.
    fn operand_f80(&mut self, n: u32) -> Option<Val> {
        if self.i.op_kind(n) == OpKind::Register {
            let r = self.i.op_register(n);
            return r.is_st().then(|| self.st(r.number() as u8));
        }
        let ty = self.in_memory()?;
        let (space, at) = self.ea();
        let v = self.p.load(self.b, space, ty, at);
        let how = if ty.is_int() { Turn::FromS } else { Turn::Real };
        Some(self.b.pure(Op::Turn(how), Ty::F80, &[v]))
    }

    /// How the unit rounds at this moment.
    fn rounding_f80(&mut self) -> Round {
        let v = self.p.control(self.b);
        v.and_then(|v| super::round_of(self.b.f, v, 10)).unwrap_or(Round::Now)
    }

    fn save(&mut self, round: Round, pop: bool) -> Option<()> {
        let v = self.st(0);
        if self.i.op0_kind() == OpKind::Register {
            self.set_st(self.i.op0_register().number() as u8, v)
        } else {
            let ty = self.in_memory()?;
            let how = if ty.is_int() { Turn::ToS(round) } else { Turn::Real };
            let v = self.b.pure(Op::Turn(how), ty, &[v]);
            let (space, at) = self.ea();
            self.p.store(self.b, space, at, v)
        }
        if pop {
            self.pop_st(1)
        }
        Some(())
    }

    fn conditions(&mut self, of: [Val; 4]) {
        of.into_iter().enumerate().for_each(|(n, v)| self.p.set_status(self.b, n as u8, v))
    }

    fn compare_f80(&mut self, x: Val, y: Val) {
        let un = self.order_f80(Order::Un, x, y);
        let (less, same) = (self.order_f80(Order::Lt, x, y), self.order_f80(Order::Eq, x, y));
        let (less, same) = (self.b.bin(Op::Or, un, less), self.b.bin(Op::Or, un, same));
        let zero = self.b.con(Ty::I1, 0);
        self.conditions([less, zero, un, same])
    }

    /// The kind of a number and its sign.
    fn examine(&mut self) {
        // an empty register still shows the sign of what it had
        let r = self.own(0);
        let x = self.p.st(self.b, r);
        let sign = self.b.pure(Op::Turn(Turn::Real), Ty::F64, &[x]);
        let sign = self.b.pure(Op::Raw, Ty::I64, &[sign]);
        let sign = self.negative(sign);
        if self.is_empty(0) {
            let (no, yes) = (self.b.con(Ty::I1, 0), self.b.con(Ty::I1, 1));
            return self.conditions([yes, sign, no, yes]);
        }
        if self.b.f.op(x) == Op::Param && !self.is_full(0) {
            self.remark("the x87 register that fxam looks at is taken as not empty")
        }
        let a = self.real_f80(Float::Abs, &[x]);
        let (zero, infinite) = (self.number_f80(0, 0), self.number_f80(0x7fff, 1 << 63));
        let least = self.number_f80(1, 1 << 63);
        let (un, inf) = (self.order_f80(Order::Un, a, infinite), self.order_f80(Order::Eq, a, infinite));
        let c0 = self.b.bin(Op::Or, un, inf);
        let c2 = self.order_f80(Order::Lt, zero, a);
        let c3 = self.order_f80(Order::Lt, a, least);
        self.conditions([c0, sign, c2, c3])
    }

    /// Sine and its relatives leave a number alone that is too large, and say so in C2.
    fn too_large(&mut self, x: Val) -> Val {
        let a = self.real_f80(Float::Abs, &[x]);
        let (most, infinite) = (self.number_f80(0x3fff + 63, 1 << 63), self.number_f80(0x7fff, 1 << 63));
        let (above, finite) = (self.order_f80(Order::Le, most, a), self.order_f80(Order::Lt, a, infinite));
        self.b.bin(Op::And, above, finite)
    }

    fn remark(&mut self, what: &str) {
        let note = format!("{what} at {:#x}", self.at);
        if !self.b.f.notes.contains(&note) {
            self.b.f.notes.push(note)
        }
    }

    /// The angle of an instruction that pushes another number. Nothing if it is certainly too large,
    /// because such an instruction only sets C2. An unknown one would make the top unknown.
    fn angle(&mut self) -> Option<Val> {
        let x = self.st(0);
        let number = known(self.b.f, x);
        let large = number.is_some_and(|v| {
            let exponent = u16::from_le_bytes([v[8], v[9]]) & 0x7fff;
            v[7] >> 7 == 1 && (0x3fff + 63..0x7fff).contains(&exponent)
        });
        let c2 = self.b.con(Ty::I1, large as u64);
        self.p.set_status(self.b, 2, c2);
        if number.is_none() {
            self.remark("the angle is taken as less than 2^63")
        }
        (!large).then_some(x)
    }

    /// Whether one of the two registers is certainly empty. C1 says then that nothing was there, these instructions
    /// leave it alone otherwise.
    fn misses(&mut self, other: Register) -> bool {
        let missing = self.is_empty(0) || self.is_empty(other.number() as u8);
        if missing {
            let zero = self.b.con(Ty::I1, 0);
            self.p.set_status(self.b, 1, zero)
        }
        missing
    }

    fn known_number(&mut self) -> Option<Val> {
        let round = self.rounding_f80();
        if round == Round::Now && !matches!(self.i.mnemonic(), M::Fld1 | M::Fldz) {
            self.remark("the constant is taken as rounded to the nearest number")
        }
        let field = [Round::Near, Round::Down, Round::Up, Round::Zero].iter().position(|r| *r == round).unwrap_or(0);
        let cw = pretend_ssa::eval::bytes(&word(0x300 | MASKED as u64 | (field as u64) << 10));
        let ins = [(Place::Fixed(Spot::Control), cw)];
        let v = run::alone(self.bits, &self.i, self.raw(), &ins, &[(Place::Fixed(Spot::St(0)), Ty::F80)])?;
        Some(constant(self.b, Ty::F80, v[0]))
    }

    fn status_word(&mut self) -> Val {
        let top = self.p.top().unwrap_or(0) as u64;
        let mut all = self.b.con(Ty::I16, top << 11);
        for (n, at) in CONDITIONS.into_iter().enumerate() {
            let v = self.p.status(self.b, n as u8);
            let v = self.b.zext(v, Ty::I16);
            let v = self.b.with(Op::Shl, v, at as u64);
            all = self.b.bin(Op::Or, all, v)
        }
        all
    }

    /// Whether the next instruction only looks at the conditions in the status word.
    fn only_conditions(&self) -> bool {
        if self.i.op0_kind() != OpKind::Register {
            return false;
        }
        let i = Decoder::with_ip(self.bits, &self.code[self.i.len()..], self.next, DecoderOptions::NONE).decode();
        let masks = |i: &Instruction| {
            matches!(i.mnemonic(), M::Test | M::And)
                && i.op1_kind() != OpKind::Register
                && i.op1_kind() != OpKind::Memory
        };
        match i.op0_register() {
            _ if i.mnemonic() == M::Sahf => true,
            Register::AH => matches!(i.mnemonic(), M::Test | M::And | M::Cmp),
            Register::AX | Register::EAX if masks(&i) => i.immediate(1) & 0x80ff == 0,
            _ => false,
        }
    }

    /// An instruction without an operation of its own that takes numbers from the stack.
    fn kept_f80(
        &mut self,
        ins: Vec<(Place, Val)>,
        outs: &[(Place, Ty)],
        effects: Effects,
        memory: &[Touch],
    ) -> Vec<Val> {
        let v = self.place(self.raw().to_vec(), ins, outs, effects, memory);
        outs.iter().enumerate().map(|(n, o)| self.b.get(v, n as u32, o.1)).collect()
    }

    fn remainder(&mut self) {
        if self.is_empty(0) || self.is_empty(1) {
            let (v, zero) = (self.nothing(), self.b.con(Ty::I1, 0));
            self.set_st(0, v);
            return [1, 2].into_iter().for_each(|n| self.p.set_status(self.b, n, zero));
        }
        let (x, y) = (self.st(0), self.st(1));
        let at = |n: u8| Place::Fixed(Spot::St(n));
        let outs = [(at(0), Ty::F80), (Place::Fixed(Spot::Status), Ty::I16)];
        let all = self.kept_f80(vec![(at(0), x), (at(1), y)], &outs, Effects::NONE, &[]);
        self.set_st(0, all[0]);
        let of = CONDITIONS.map(|k| super::parts::bit(self.b, all[1], k));
        self.conditions(of)
    }

    fn decimal(&mut self, store: bool) {
        let (mem, at) = self.ea();
        let touch = [Touch { mem, at, len: 10, write: store }];
        let top = Place::Fixed(Spot::St(0));
        let mut ins = vec![(Place::Address(0), at)];
        if store {
            ins.push((top, self.st(0)));
            // rounds as the control word says
            let effects = Effects { writes: true, state: true, ..Effects::NONE };
            self.kept_f80(ins, &[], effects, &touch);
            self.pop_st(1)
        } else {
            let effects = Effects { reads: true, ..Effects::NONE };
            let v = self.kept_f80(ins, &[(top, Ty::F80)], effects, &touch)[0];
            self.push_st(v)
        }
    }

    /// Instructions of the unit. Nothing if it is none of them, or if it has to be kept.
    pub fn x87(&mut self, m: M) -> Option<Next> {
        use M::*;
        match m {
            Wait | Fnop | Fneni | Fndisi | Fnsetpm | Feni | Fdisi | Fsetpm => return Some(Next::On),
            Fldcw => {
                self.p.control(self.b)?;
                let (space, at) = self.ea();
                let v = self.p.load(self.b, space, Ty::I16, at);
                self.set_word(v);
                return Some(Next::On);
            }
            Fnstcw | Fstcw => {
                let v = self.p.control(self.b)?;
                let (space, at) = self.ea();
                self.p.store(self.b, space, at, v);
                return Some(Next::On);
            }
            Fninit | Finit => {
                if self.p.control(self.b).is_some() {
                    let v = self.b.con(Ty::I16, 0x37f);
                    self.set_word(v);
                    let zero = self.b.con(Ty::I1, 0);
                    self.conditions([zero; 4]);
                    self.p.set_top(Some(0));
                    self.p.set_in_use(0, 0xff);
                    return Some(Next::On);
                }
                return None;
            }
            _ => {}
        }
        if self.p.top().is_none() {
            // what the instruction does to the registers is not followed
            self.p.set_in_use(0, 0);
            return None;
        }
        if self.misused(m).is_some() {
            return Some(Next::On);
        }
        let i = self.i;
        let memory = i.op_count() == 1 && i.op0_kind() == OpKind::Memory;
        match m {
            Fld | Fild => {
                let v = self.operand_f80(0)?;
                self.push_st(v)
            }
            Fld1 | Fldz | Fldpi | Fldl2t | Fldl2e | Fldlg2 | Fldln2 => {
                let v = self.known_number()?;
                self.push_st(v)
            }
            Fstpnce if self.is_empty(0) => self.pop_st(1),
            Fst | Fstp | Fstpnce => self.save(Round::Now, m != Fst)?,
            Fist | Fistp => {
                let how = self.rounding_f80();
                self.save(how, m == Fistp)?
            }
            Fisttp => self.save(Round::Zero, true)?,
            Fbld | Fbstp => self.decimal(m == Fbstp),
            Fxch => {
                let n = i.op1_register().number() as u8;
                let (x, y) = (self.st(0), self.st(n));
                self.set_st(0, y);
                self.set_st(n, x)
            }
            Fadd | Faddp | Fiadd | Fmul | Fmulp | Fimul | Fsub | Fsubp | Fisub | Fsubr | Fsubrp | Fisubr | Fdiv
            | Fdivp | Fidiv | Fdivr | Fdivrp | Fidivr => {
                let to = if memory { 0 } else { i.op0_register().number() as u8 };
                let missing = self.is_empty(to) || !memory && self.is_empty(i.op1_register().number() as u8);
                let x = self.st(to);
                let y = self.operand_f80(if memory { 0 } else { 1 })?;
                let (op, a) = match m {
                    Fadd | Faddp | Fiadd => (Float::Add, [x, y]),
                    Fmul | Fmulp | Fimul => (Float::Mul, [x, y]),
                    Fsub | Fsubp | Fisub => (Float::Sub, [x, y]),
                    Fsubr | Fsubrp | Fisubr => (Float::Sub, [y, x]),
                    Fdiv | Fdivp | Fidiv => (Float::Div, [x, y]),
                    _ => (Float::Div, [y, x]),
                };
                let v = if missing { self.nothing() } else { self.real_f80(op, &a) };
                self.set_st(to, v);
                if matches!(m, Faddp | Fmulp | Fsubp | Fsubrp | Fdivp | Fdivrp) {
                    self.pop_st(1)
                }
            }
            Fcom | Fcomp | Fcompp | Fucom | Fucomp | Fucompp | Ficom | Ficomp => {
                let x = self.st(0);
                let y = match i.op_count() {
                    0 => self.st(1),
                    n => self.operand_f80(n - 1)?,
                };
                self.compare_f80(x, y);
                self.pop_st(match m {
                    Fcompp | Fucompp => 2,
                    Fcom | Fucom | Ficom => 0,
                    _ => 1,
                })
            }
            Ftst => {
                let (x, y) = (self.st(0), self.number_f80(0, 0));
                self.compare_f80(x, y)
            }
            Fcomi | Fcomip | Fucomi | Fucomip => {
                self.misses(i.op1_register());
                let (x, y) = (self.st(0), self.operand_f80(1)?);
                self.by_order(x, y);
                if matches!(m, Fcomip | Fucomip) {
                    self.pop_st(1)
                }
            }
            Fcmovb | Fcmove | Fcmovbe | Fcmovu | Fcmovnb | Fcmovne | Fcmovnbe | Fcmovnu => {
                let cc = match m {
                    Fcmovb | Fcmovnb => 2,
                    Fcmove | Fcmovne => 4,
                    Fcmovbe | Fcmovnbe => 6,
                    _ => 10,
                };
                let negated = matches!(m, Fcmovnb | Fcmovne | Fcmovnbe | Fcmovnu);
                let c = self.cond(cc | negated as u8);
                let missing = self.misses(i.op1_register());
                let (x, y) = (self.operand_f80(1)?, self.st(0));
                // it takes both registers, even if it moves nothing
                let v = if missing { self.nothing() } else { self.b.select(c, x, y) };
                self.set_st(0, v)
            }
            Fchs | Fabs | Fsqrt | F2xm1 | Frndint => {
                let op = match m {
                    Fchs => Float::Neg,
                    Fabs => Float::Abs,
                    Fsqrt => Float::Sqrt,
                    F2xm1 => Float::Exp1,
                    _ => Float::Round(self.rounding_f80()),
                };
                let x = self.st(0);
                let v = if self.is_empty(0) { x } else { self.real_f80(op, &[x]) };
                self.set_st(0, v)
            }
            Fsin | Fcos => {
                let x = self.st(0);
                let large = self.too_large(x);
                self.p.set_status(self.b, 2, large);
                let op = if m == Fsin { Float::Sin } else { Float::Cos };
                let v = if self.is_empty(0) { x } else { self.real_f80(op, &[x]) };
                self.set_st(0, v)
            }
            Fsincos => {
                if let Some(x) = self.angle() {
                    let (sin, cos) = (self.real_f80(Float::Sin, &[x]), self.real_f80(Float::Cos, &[x]));
                    self.set_st(0, sin);
                    self.push_st(cos)
                }
            }
            Fptan => {
                if let Some(x) = self.angle() {
                    let v = self.real_f80(Float::Tan, &[x]);
                    self.set_st(0, v);
                    // a 1, or the same value again if it is not a number
                    let one = self.number_f80(0x3fff, 1 << 63);
                    let un = self.order_f80(Order::Un, v, v);
                    let v = self.b.select(un, v, one);
                    self.push_st(v)
                }
            }
            Fxtract => {
                let x = self.st(0);
                let (e, s) = (self.real_f80(Float::Exponent, &[x]), self.real_f80(Float::Significand, &[x]));
                self.set_st(0, e);
                self.push_st(s)
            }
            Fscale => {
                let missing = self.is_empty(0) || self.is_empty(1);
                let a = [self.st(0), self.st(1)];
                let v = if missing { self.nothing() } else { self.real_f80(Float::Scale, &a) };
                self.set_st(0, v)
            }
            Fpatan | Fyl2x | Fyl2xp1 => {
                let op = match m {
                    Fpatan => Float::Atan,
                    Fyl2x => Float::Log,
                    _ => Float::Log1,
                };
                let missing = self.is_empty(0) || self.is_empty(1);
                let a = [self.st(1), self.st(0)];
                let v = if missing { self.nothing() } else { self.real_f80(op, &a) };
                self.set_st(1, v);
                self.pop_st(1)
            }
            Fprem | Fprem1 => self.remainder(),
            Fxam => self.examine(),
            Fnstsw | Fstsw => {
                if !self.only_conditions() {
                    self.unseen()
                }
                let v = self.status_word();
                self.set(v)
            }
            Ffree => self.mark(i.op0_register().number() as u8, false),
            Ffreep => {
                self.mark(i.op0_register().number() as u8, false);
                self.pop_st(1)
            }
            Fincstp => self.turn_top(1),
            Fdecstp => self.turn_top(-1),
            _ => return None,
        }
        let keeps = matches!(m, Fxam | Fprem | Fprem1 | Fnstsw | Fstsw | Fcomi | Fcomip | Fucomi | Fucomip)
            || matches!(m, Fcmovb | Fcmove | Fcmovbe | Fcmovu | Fcmovnb | Fcmovne | Fcmovnbe | Fcmovnu);
        if !keeps {
            // it also says that a result was rounded up, which is not followed
            let zero = self.b.con(Ty::I1, 0);
            self.p.set_status(self.b, 1, zero)
        }
        Some(Next::On)
    }

    /// What a kept instruction does to the stack.
    pub fn after_kept(&mut self, m: M) {
        use M::*;
        match m {
            Frstor | Fldenv | Fxrstor | Fxrstor64 | Xrstor | Xrstor64 => {
                self.p.set_top(None);
                self.p.set_in_use(0, 0)
            }
            Fnsave | Fsave => {
                let zero = self.b.con(Ty::I1, 0);
                self.conditions([zero; 4]);
                self.p.set_top(Some(0));
                self.p.set_in_use(0, 0xff);
                self.remark("the numbers of the x87 stack are not followed into the memory written")
            }
            _ => {}
        }
        let i = self.i;
        let mut uses = matches!(m, Emms | Femms);
        for n in (0..i.op_count()).filter(|n| i.op_kind(*n) == OpKind::Register && i.op_register(*n).is_mm()) {
            uses = true;
            if n == 0 {
                let v = self.b.undef(Ty::F80);
                self.p.set_st(self.b, i.op_register(0).number() as u8, v)
            }
        }
        if uses {
            let (full, empty) = match m {
                Emms | Femms => (0, 0xff),
                // the engine leaves them alone, unlike the manual
                _ if i.op0_kind() == OpKind::Memory => (0, 0),
                _ => (0xff, 0),
            };
            self.p.set_in_use(full, empty);
            if self.p.top().is_some() {
                self.p.set_top(Some(0))
            }
        }
    }
}
