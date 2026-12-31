//! Writes the finished instructions: registers from the allocator, the frame, jumps, and the data
//! behind the code.

use crate::codes::*;
use crate::legal::Pair;
use crate::lower::{preg, CallPlan, Goal, LostPlan, Low, INT, MASK, SYSTEM};
use crate::mach::{Addr, Arg, Base, Im, K, M};
use crate::native::Plan;
use crate::stack::Frame;
use crate::table;
use crate::{Emitted, Fix, Kind, Target};
use iced_x86::{
    BlockEncoder, BlockEncoderOptions as How, Code, Code::*, EncodingKind, FlowControl, IcedError, Instruction,
    InstructionBlock, MemoryOperand, Mnemonic, OpKind, Register,
};
use pretend_ssa::abi::RegSet;
use pretend_ssa::{Bb, End, Level, Space, Spot};
use regalloc2::{Allocation, Edit, Inst, InstPosition, Output, PReg, ProgPoint};

type Res<T> = Result<T, String>;

/// The code is encoded here, and everything outside of it seems to be far away.
const HERE: u64 = 0x1000_0000;
const FAR: u64 = 0x5000_0000;

#[derive(Clone, Copy, Debug)]
enum Op {
    Reg(Register),
    Mem(MemoryOperand, Option<Goes>),
    Imm(i64),
    Image(u64),
}

/// What a field of an instruction refers to.
#[derive(Clone, Copy, Debug)]
enum Goes {
    At(u64),
    /// A constant and a distance from its start.
    Data(u32, u32),
    Table(Bb),
    /// The same relative to the start of the image.
    TableInImage(Bb),
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Field {
    Address,
    Number,
    Branch,
}

#[derive(Clone, Copy, Debug)]
enum To {
    Block(Bb),
    Local(u32),
}

/// A step of the prologue for the unwinder, after the instruction with this number.
#[derive(Clone, Copy, Debug)]
enum Step {
    Push(u8),
    Take(i64),
    /// A register has the value of the stack pointer from here on.
    Point,
    Save(u8, i64),
    SaveVec(u8, i64),
}

/// How the caller is found in the middle of the function.
#[derive(Clone, Copy, PartialEq, Debug)]
struct Caller {
    /// The stack pointer of the caller after the return is `far` above this register.
    base: u8,
    far: i64,
    /// How far below that place each register is saved, or 0.
    saved: [i64; 16],
}

pub struct Writer<'a, 'f> {
    l: &'a Low<'f>,
    out: &'a Output,
    frame: &'a Frame,
    narrow: bool,
    code: Vec<Instruction>,
    from: Vec<u64>,
    at: u64,
    fields: Vec<(u32, Field, Goes)>,
    jumps: Vec<(u32, To)>,
    locals: Vec<u32>,
    /// Where the last of them is.
    joined: u32,
    steps: Vec<(u32, Step)>,
    caller: Caller,
    /// The number of an instruction, and how the caller is found from there on. Only without the
    /// unwinder of Windows, which knows the end of a function by its instructions.
    ways: Vec<(u32, Caller)>,
    /// The stack pointer changed in a way that has no description.
    is_lost: bool,
    /// How far the stack pointer is below its usual place.
    low: i64,
    /// How far its usual place can be below the last memory that was used, less than a page.
    dry: i64,
    /// Registers that the prologue and the end change besides those of the allocator.
    taken: u16,
    allocs: &'a [Allocation],
    m: M,
    /// First and last machine instruction of each instruction for the allocator.
    pub marks: Vec<(u32, u32)>,
    prologue: u32,
    /// Blocks that are written already.
    placed: Vec<bool>,
    /// Blocks that only return, without a frame to remove.
    bare: Vec<bool>,
}

/// Bytes that count in every register and spill slot.
#[derive(Clone, Default)]
struct Widths(Vec<u8>);

impl Widths {
    fn index(a: Allocation) -> usize {
        match (a.as_reg(), a.as_stack()) {
            (Some(r), _) => r.index(),
            (_, Some(s)) => 192 + s.index(),
            _ => 0,
        }
    }

    fn get(&self, a: Allocation) -> u8 {
        self.0.get(Self::index(a)).copied().unwrap_or(0)
    }

    fn set(&mut self, a: Allocation, n: u8) {
        let i = Self::index(a);
        if self.0.len() <= i {
            self.0.resize(i + 1, 0)
        }
        self.0[i] = n
    }
}

fn make(c: Code, ops: &[Op]) -> Option<Result<Instruction, IcedError>> {
    use Op::{Imm as I, Mem, Reg as R};
    let n = |n: i64| n as i32;
    Some(match *ops {
        [] => Ok(Instruction::with(c)),
        [R(a)] => Instruction::with1(c, a),
        [Mem(a, _)] => Instruction::with1(c, a),
        [I(a)] => Instruction::with1(c, n(a)),
        [R(a), R(b)] => Instruction::with2(c, a, b),
        [R(a), Mem(b, _)] => Instruction::with2(c, a, b),
        [Mem(a, _), R(b)] => Instruction::with2(c, a, b),
        [R(a), I(b)] if c == Mov_r64_imm64 => Instruction::with2(c, a, b),
        [R(a), I(b)] => Instruction::with2(c, a, n(b)),
        [Mem(a, _), I(b)] => Instruction::with2(c, a, n(b)),
        [R(a), R(b), R(d)] => Instruction::with3(c, a, b, d),
        [R(a), R(b), Mem(d, _)] => Instruction::with3(c, a, b, d),
        [R(a), R(b), I(d)] => Instruction::with3(c, a, b, n(d)),
        [R(a), Mem(b, _), I(d)] => Instruction::with3(c, a, b, n(d)),
        [Mem(a, _), R(b), I(d)] => Instruction::with3(c, a, b, n(d)),
        [Mem(a, _), R(b), R(d)] => Instruction::with3(c, a, b, d),
        [R(a), R(b), R(d), I(e)] => Instruction::with4(c, a, b, d, n(e)),
        [R(a), R(b), Mem(d, _), I(e)] => Instruction::with4(c, a, b, d, n(e)),
        [R(a), R(b), R(d), R(e)] => Instruction::with4(c, a, b, d, e),
        [R(a), R(b), Mem(d, _), R(e)] => Instruction::with4(c, a, b, d, e),
        _ => return None,
    })
}

/// The letter of an operand in the table of vector instructions.
fn letter(o: &Op) -> u8 {
    match o {
        Op::Mem(..) => b'm',
        Op::Imm(_) | Op::Image(_) => b'i',
        Op::Reg(r) if r.is_xmm() => b'x',
        Op::Reg(r) if r.is_ymm() => b'y',
        Op::Reg(r) if r.is_zmm() => b'z',
        Op::Reg(r) if r.is_k() => b'k',
        Op::Reg(r) if r.is_gpr64() => b'q',
        Op::Reg(_) => b'd',
    }
}

/// A move between registers, or between a register and memory at any address.
fn move_whole(bytes: u8, registers: bool, stores: bool) -> Code {
    match (registers, bytes) {
        (true, 64) => EVEX_Vmovaps_zmm_k1z_zmmm512,
        (true, 32) => VEX_Vmovaps_ymm_ymmm256,
        (true, _) => Movaps_xmm_xmmm128,
        _ => move_vector(bytes, stores),
    }
}

/// Forms without a ModRM byte for the accumulator.
fn short(c: Code) -> Option<Code> {
    Some(match c {
        Add_rm32_imm32 => Add_EAX_imm32,
        Sub_rm32_imm32 => Sub_EAX_imm32,
        And_rm32_imm32 => And_EAX_imm32,
        Or_rm32_imm32 => Or_EAX_imm32,
        Xor_rm32_imm32 => Xor_EAX_imm32,
        Cmp_rm32_imm32 => Cmp_EAX_imm32,
        Test_rm32_imm32 => Test_EAX_imm32,
        Add_rm64_imm32 => Add_RAX_imm32,
        Sub_rm64_imm32 => Sub_RAX_imm32,
        And_rm64_imm32 => And_RAX_imm32,
        Or_rm64_imm32 => Or_RAX_imm32,
        Xor_rm64_imm32 => Xor_RAX_imm32,
        Cmp_rm64_imm32 => Cmp_RAX_imm32,
        Test_rm64_imm32 => Test_RAX_imm32,
        Add_rm8_imm8 => Add_AL_imm8,
        Sub_rm8_imm8 => Sub_AL_imm8,
        And_rm8_imm8 => And_AL_imm8,
        Or_rm8_imm8 => Or_AL_imm8,
        Xor_rm8_imm8 => Xor_AL_imm8,
        Cmp_rm8_imm8 => Cmp_AL_imm8,
        Test_rm8_imm8 => Test_AL_imm8,
        _ => return None,
    })
}

/// Instructions that leave the zero and the sign flag as a comparison of the result with 0 does.
fn sets_flags(c: Code) -> bool {
    [&ADD, &SUB, &AND, &OR, &XOR, &ADC, &SBB]
        .iter()
        .any(|t| [t.reg, t.mem, t.imm, t.imm8].iter().any(|r| r.contains(&c)))
        || NEG.contains(&c)
}

impl<'a, 'f> Writer<'a, 'f> {
    pub fn new(l: &'a Low<'f>, out: &'a Output, frame: &'a Frame) -> Writer<'a, 'f> {
        Writer {
            l,
            out,
            frame,
            narrow: l.narrow(),
            code: Vec::with_capacity(l.m.insts.len() + 32),
            from: vec![],
            at: 0,
            fields: vec![],
            jumps: vec![],
            locals: vec![],
            joined: 0,
            steps: vec![],
            caller: Caller { base: 4, far: l.word as i64, saved: [0; 16] },
            ways: vec![],
            is_lost: false,
            low: 0,
            dry: 0,
            taken: 0,
            allocs: &[],
            m: M {
                k: K::Entry,
                args: [Arg::None; 4],
                mem: None,
                imm: Im { n: 0, image: false },
                ops: (0, 0),
                kills: Default::default(),
                from: 0,
                mask: None,
            },
            marks: vec![(0, 0); l.m.insts.len()],
            prologue: 0,
            placed: vec![false; l.f.blocks.len()],
            bare: vec![false; l.f.blocks.len()],
        }
    }

    fn word(&self) -> i64 {
        self.l.word as i64
    }

    /// Whether the system finds the callers with the description of the prologue.
    fn unwinds(&self) -> bool {
        self.l.o.windows && !self.narrow
    }

    fn gpr(&self, n: u8) -> Register {
        gpr(n as usize, self.l.word)
    }

    fn sp(&self) -> Register {
        self.gpr(4)
    }

    fn mem(base: Register, disp: i64) -> Op {
        let size = (disp != 0) as u32;
        Op::Mem(MemoryOperand::new(base, Register::None, 1, disp, size, false, Register::None), None)
    }

    /// Register with the stack pointer after the prologue, and how far away it is at the moment.
    fn base(&self) -> (Register, i64) {
        match self.frame.pointer {
            Some(r) if self.frame.grows => (self.gpr(r), 0),
            _ => (self.sp(), self.low),
        }
    }

    /// Memory at a distance from the stack pointer after the prologue.
    fn own(&self, n: i64) -> Op {
        let (base, low) = self.base();
        Self::mem(base, n + low)
    }

    /// Memory at a distance from the stack pointer at the entry.
    fn above(&self, n: i64) -> Op {
        self.own(n + self.frame.size)
    }

    /// The encoding that the level and the registers of a vector instruction ask for.
    fn newest(&self, c: Code, ops: &[Op]) -> Res<(Code, bool)> {
        let e = c.op_code().encoding();
        let high = ops.iter().any(|o| matches!(o, Op::Reg(r) if r.is_vector_register() && r.number() > 15));
        let old = e == EncodingKind::Legacy && self.l.f.level >= Level::Avx;
        if !old && (!high || e == EncodingKind::EVEX) {
            return Ok((c, false));
        }
        match c {
            Ldmxcsr_m32 => return Ok((VEX_Vldmxcsr_m32, false)),
            Stmxcsr_m32 => return Ok((VEX_Vstmxcsr_m32, false)),
            _ => {}
        }
        let letters: Vec<u8> = ops.iter().map(letter).collect();
        if high {
            return table::evex(c, &letters).ok_or_else(|| format!("{c:?} does not know register {ops:?}"));
        }
        Ok(table::vex(c, &letters).unwrap_or((c, false)))
    }

    fn add(&mut self, c: Code, ops: &[Op]) -> Res<()> {
        let (c, twice) = self.newest(c, ops)?;
        let n = self.code.len() as u32;
        let mut list = [Op::Imm(0); 5];
        let first = twice as usize;
        list[0] = ops.first().copied().unwrap_or(list[0]);
        list[first..first + ops.len()].copy_from_slice(ops);
        let list = &mut list[..first + ops.len()];
        self.write(c, list, n)
    }

    fn write(&mut self, c: Code, list: &mut [Op], n: u32) -> Res<()> {
        for o in &mut *list {
            match *o {
                Op::Image(a) => {
                    self.fields.push((n, Field::Number, Goes::At(a)));
                    // large enough that no short form is chosen
                    *o = Op::Imm(0x7fff_ffff)
                }
                Op::Mem(_, Some(g)) => self.fields.push((n, Field::Address, g)),
                _ => {}
            }
        }
        let mut c = c;
        if let ([Op::Reg(r), Op::Imm(_), ..], Some(s)) = (&*list, short(c)) {
            if r.number() == 0 && !matches!(r, Register::AH) {
                c = s
            }
        }
        let i = make(c, list).ok_or_else(|| format!("{c:?} with {list:?}"))?;
        let i = i.map_err(|e| format!("{c:?} with {list:?}: {e}"))?;
        self.push(i);
        Ok(())
    }

    fn push(&mut self, mut i: Instruction) {
        i.set_ip(self.code.len() as u64 + 1);
        self.code.push(i);
        self.from.push(self.at);
        self.follow(&i)
    }

    /// Keeps the way to the caller right after an instruction that moves the stack pointer.
    fn follow(&mut self, i: &Instruction) {
        let Caller { base, far, .. } = self.caller;
        let number = |n: u64| if self.narrow { n as i32 as i64 } else { n as i64 };
        let far = if i.op_count() > 0 && i.op0_kind() == OpKind::Register && i.op0_register() == self.sp() {
            let amount = i.try_immediate(1).map(number);
            match (i.mnemonic(), amount) {
                (Mnemonic::Mov, _) if i.op1_register() == self.gpr(base) => far,
                (Mnemonic::Lea, _) if i.memory_base() == self.gpr(base) && i.memory_index() == Register::None => {
                    far - number(i.memory_displacement64())
                }
                // another register leads to the caller, and it stays as it is
                _ if base != 4 => return,
                (Mnemonic::Add, Ok(n)) => far - n,
                (Mnemonic::Sub, Ok(n)) => far + n,
                _ => {
                    self.is_lost = true;
                    return;
                }
            }
        } else if base == 4 && i.flow_control() == FlowControl::Next && i.is_stack_instruction() {
            far - i.stack_pointer_increment() as i64
        } else {
            return;
        };
        (self.caller.base, self.caller.far) = (4, far);
        self.note()
    }

    fn note(&mut self) {
        if !self.l.o.windows {
            self.ways.push((self.code.len() as u32, self.caller))
        }
    }

    /// A register is saved, so far below the stack pointer that the caller gets back.
    fn saves(&mut self, r: u8, below: i64) {
        self.caller.saved[r as usize & 15] = below;
        self.note()
    }

    /// A register has the value of the caller again.
    fn gives(&mut self, r: u8) {
        self.saves(r, 0)
    }

    fn branch(&mut self, c: Code, to: To) -> Res<()> {
        self.jumps.push((self.code.len() as u32, to));
        self.push(Instruction::with_branch(c, 0).map_err(|e| e.to_string())?);
        Ok(())
    }

    /// A call or jump to an address of the program.
    fn leave(&mut self, c: Code, to: u64) -> Res<()> {
        self.fields.push((self.code.len() as u32, Field::Branch, Goes::At(to)));
        self.push(Instruction::with_branch(c, FAR).map_err(|e| e.to_string())?);
        Ok(())
    }

    fn jump(&self) -> Code {
        if self.narrow {
            Jmp_rel32_32
        } else {
            Jmp_rel32_64
        }
    }

    fn jcc(&self, cc: u8) -> Code {
        if self.narrow {
            JCC32[cc as usize]
        } else {
            JCC64[cc as usize]
        }
    }

    fn local(&mut self) -> u32 {
        self.locals.push(0);
        self.locals.len() as u32 - 1
    }

    fn here(&mut self, l: u32) {
        self.joined = self.code.len() as u32;
        self.locals[l as usize] = self.joined
    }

    fn register(a: Allocation, bytes: u8) -> Option<Register> {
        let r = a.as_reg()?;
        Some(match r.class() {
            INT => gpr(r.hw_enc(), bytes),
            MASK => Register::K0 + r.hw_enc() as u32,
            _ => vector(r.hw_enc(), bytes),
        })
    }

    fn spill(&self, index: usize) -> i64 {
        self.frame.spills + index as i64 * self.word()
    }

    fn place(&self, a: Allocation, bytes: u8) -> Op {
        match (Self::register(a, bytes), a.as_stack()) {
            (Some(r), _) => Op::Reg(r),
            (_, s) => self.above(self.spill(s.map_or(0, |s| s.index()))),
        }
    }

    fn slot(&self, n: u8, bytes: u8) -> Op {
        self.place(self.allocs[n as usize], bytes)
    }

    fn address(&self, a: &Addr) -> Res<Op> {
        let word = self.l.word;
        let reg = |slot: u8| Self::register(self.allocs[slot as usize], word).ok_or("an address without a register");
        let mut goes = None;
        let mut disp = a.disp;
        let mut fixed = |g: Goes| {
            goes = Some(g);
            if self.narrow {
                Register::None
            } else {
                Register::RIP
            }
        };
        let base = match a.base {
            Base::None => Register::None,
            Base::Reg(_) => reg(a.slots[0])?,
            Base::Out => {
                disp = disp.wrapping_add(self.low);
                self.sp()
            }
            Base::Own | Base::Above | Base::Temp | Base::Ten(_) => {
                let more = match a.base {
                    Base::Own => self.frame.place(a.disp) - a.disp + self.frame.size,
                    Base::Above => self.frame.size,
                    Base::Temp => self.frame.temp + self.frame.size,
                    Base::Ten(n) => self.frame.tens + 16 * n as i64 + self.frame.size,
                    _ => 0,
                };
                let (base, low) = self.base();
                // what is too long after this is found below
                disp = disp.wrapping_add(low + more);
                base
            }
            Base::Data(n) => fixed(Goes::Data(n, a.disp as u32)),
            Base::Image(a) => fixed(Goes::At(a)),
            Base::Start => fixed(Goes::At(self.l.o.base)),
            Base::Table(b) => fixed(Goes::Table(b)),
            Base::StartTable(_, b) => {
                goes = Some(Goes::TableInImage(b));
                reg(a.slots[0])?
            }
        };
        let (index, scale) = match a.index {
            Some((_, s)) => (reg(a.slots[1])?, s as u32),
            None => (Register::None, 1),
        };
        if let Some(Goes::At(_)) = goes.filter(|_| self.narrow && index == Register::None) {
            // the constant offset comes later
        }
        let size = match goes {
            Some(_) => 4 * (1 + (!self.narrow) as u32),
            None if base == Register::None => 4 * (1 + (!self.narrow) as u32),
            None => (disp != 0) as u32,
        };
        if goes.is_some() {
            disp = if base == Register::RIP { FAR as i64 } else { 0x7fff_ffff }
        } else if self.narrow {
            disp = disp as i32 as i64
        }
        if i32::try_from(disp).is_err() {
            return Err(format!("the distance {disp:#x} is too long for an address"));
        }
        let segment = match a.space {
            Space::Flat => Register::None,
            Space::Fs => Register::FS,
            Space::Gs => Register::GS,
        };
        if self.narrow {
            disp &= u32::MAX as i64
        }
        Ok(Op::Mem(MemoryOperand::new(base, index, scale, disp, size, false, segment), goes))
    }

    fn arg(&self, a: Arg) -> Res<Option<Op>> {
        Ok(Some(match a {
            Arg::None => return Ok(None),
            Arg::Slot(n, bytes) => self.slot(n, bytes),
            Arg::Mem => match &self.m.mem {
                Some(a) => self.address(a)?,
                None => return Err("an instruction without its address".into()),
            },
            Arg::Imm if self.m.imm.image => Op::Image(self.m.imm.n as u64 & u32::MAX as u64),
            Arg::Imm => Op::Imm(self.m.imm.n),
            Arg::Cl => Op::Reg(Register::CL),
            Arg::St(n) => Op::Reg(Register::ST0 + n as u32),
            Arg::K0 => Op::Reg(Register::K0),
        }))
    }

    fn args(&self) -> Res<Vec<Op>> {
        let mut all = vec![];
        for a in self.m.args {
            all.extend(self.arg(a)?)
        }
        Ok(all)
    }

    fn copy(&mut self, from: Allocation, to: Allocation, width: u8) -> Res<()> {
        if from == to {
            return Ok(());
        }
        let reg = from.as_reg().or(to.as_reg()).ok_or("a move between two places on the stack")?;
        let loads = to.is_reg();
        let moves = from.is_reg() && loads;
        let (c, s) = if reg.class() == INT {
            let s = if width == 4 { 4 } else { self.l.word };
            let k = s.trailing_zeros() as usize;
            (if loads { MOV_REG[k] } else { MOV_MEM[k] }, s)
        } else if reg.class() == MASK {
            (if loads { VEX_Kmovq_kr_km64 } else { VEX_Kmovq_m64_kr }, 8)
        } else {
            let s = if width == 0 { self.l.most } else { width };
            (move_whole(s, moves, !loads), s)
        };
        let ops = [self.place(to, s), self.place(from, s)];
        self.add(c, &ops)
    }

    /// Moves the stack pointer up, or down if negative.
    fn stack(&mut self, by: i64, keep_flags: bool) -> Res<()> {
        let k = if self.narrow { 2 } else { 3 };
        let sp = Op::Reg(self.sp());
        if by == 0 {
            return Ok(());
        }
        if keep_flags {
            return self.add(LEA[k], &[sp, Self::mem(self.sp(), by)]);
        }
        let (t, n) = if by < 0 { (&SUB, -by) } else { (&ADD, by) };
        // 128 fits into one byte with the other sign
        let (t, n) = if n == 128 { (if by < 0 { &ADD } else { &SUB }, -128) } else { (t, n) };
        let row = if i8::try_from(n).is_ok() { &t.imm8 } else { &t.imm };
        self.add(row[k], &[sp, Op::Imm(n)])
    }

    /// Uses memory at a distance from the stack pointer, so that the system adds its page.
    fn probe(&mut self, at: i64, keep_flags: bool) -> Res<()> {
        let (at, eax) = (Self::mem(self.sp(), at), Op::Reg(gpr(0, 4)));
        self.add(if keep_flags { Mov_rm32_r32 } else { Test_rm32_r32 }, &[at, eax])
    }

    /// Moves the stack pointer down for arguments. `dry` is how far it is below the last memory that
    /// was used, and stays less than a page on Windows, which adds only the page after that one.
    fn down(&mut self, by: i64, keep_flags: bool, dry: &mut i64) -> Res<()> {
        let mut left = by;
        while self.l.o.windows && *dry + left >= 0x1000 {
            let n = 0x1000 - *dry;
            self.stack(-n, keep_flags)?;
            self.probe(0, keep_flags)?;
            left -= n;
            *dry = 0
        }
        *dry += left;
        self.stack(-left, keep_flags)
    }

    fn push_code(&self) -> Code {
        if self.narrow {
            Push_r32
        } else {
            Push_r64
        }
    }

    fn step(&mut self, s: Step) {
        self.steps.push((self.code.len() as u32, s))
    }

    fn enter(&mut self) -> Res<()> {
        let frame = self.frame;
        let flags = self.l.f.abi.params.iter().any(|p| p.at == pretend_ssa::Spot::Flags);
        self.note();
        for r in &frame.pushes {
            self.add(self.push_code(), &[Op::Reg(self.gpr(*r))])?;
            self.step(Step::Push(*r));
            self.saves(*r, self.caller.far)
        }
        let rest = frame.size - self.word() * frame.pushes.len() as i64;
        if self.l.o.windows && rest >= 0x1000 {
            self.touch(rest / 0x1000, flags)?
        }
        self.dry = if frame.grows { frame.even } else { rest % 0x1000 };
        if rest != 0 {
            self.stack(-rest, flags)?;
            self.step(Step::Take(rest));
            // new memory is touched page by page from here on
            if frame.grows && self.l.o.windows {
                self.probe(0, flags)?
            }
        }
        let mov = MOV_MEM[if self.narrow { 2 } else { 3 }];
        // its own old value has to be saved before everything is found through it
        let (first, others): (Vec<_>, Vec<_>) = frame.moved.iter().partition(|m| Some(m.0) == frame.pointer);
        for &(r, at) in first {
            self.add(mov, &[Self::mem(self.sp(), at + frame.size), Op::Reg(self.gpr(r))])?;
            self.step(Step::Save(r, at + frame.size));
            self.saves(r, self.word() - at)
        }
        if let Some(r) = frame.pointer {
            // it is only saved if the convention keeps it
            if !self.l.keeps.contains(preg(r)) {
                self.taken |= 1 << r
            }
            self.add(MOV_REG[if self.narrow { 2 } else { 3 }], &[Op::Reg(self.gpr(r)), Op::Reg(self.sp())])?;
            self.step(Step::Point);
            self.caller.base = r;
            self.note()
        }
        for &(r, at) in others {
            self.add(mov, &[self.above(at), Op::Reg(self.gpr(r))])?;
            self.step(Step::Save(r, at + frame.size));
            self.saves(r, self.word() - at)
        }
        let mov = if self.narrow { Movups_xmmm128_xmm } else { Movaps_xmmm128_xmm };
        for (r, at) in &frame.vectors {
            self.add(mov, &[self.above(*at), Op::Reg(vector(*r as usize, 16))])?;
            self.step(Step::SaveVec(*r, at + frame.size))
        }
        if frame.even > 0 {
            if flags {
                return Err("a stack that has to be aligned in a function that takes the flags".into());
            }
            self.add(AND.imm8[if self.narrow { 2 } else { 3 }], &[Op::Reg(self.sp()), Op::Imm(-frame.even)])?
        }
        self.prologue = self.code.len() as u32;
        Ok(())
    }

    /// Uses the pages of a large frame in order, as the system adds only one at a time. What is left
    /// of the frame below them is less than a page and needs nothing.
    fn touch(&mut self, pages: i64, keep_flags: bool) -> Res<()> {
        if pages <= 8 {
            return (1..=pages).try_for_each(|n| self.probe(-0x1000 * n, keep_flags));
        }
        let used = |n: u8| {
            let at = pretend_ssa::Spot::Reg(n);
            self.l.f.abi.params.iter().any(|p| p.at == at) || self.l.keeps.contains(preg(n))
        };
        // a loop that leaves the flags alone needs rcx
        let all = if keep_flags { [1, 0, 10, 11, 2, 8, 9] } else { [0, 10, 11, 1, 2, 8, 9] };
        let free = all.into_iter().find(|n| (*n < 8 || !self.narrow) && !used(*n));
        let r = free.ok_or("no register is left to touch the pages of a large frame")?;
        self.taken |= 1 << r;
        let k = if self.narrow { 2 } else { 3 };
        let (to, eax) = (Op::Reg(self.gpr(r)), Op::Reg(gpr(0, 4)));
        let start = self.local();
        if keep_flags {
            let (rcx, end) = (self.gpr(1), self.local());
            if r != 1 {
                self.add(MOV_REG[k], &[to, Op::Reg(rcx)])?
            }
            self.add(Mov_r32_imm32, &[Op::Reg(gpr(1, 4)), Op::Imm(0x200 * pages)])?;
            self.here(start);
            let below = -0x1000 * (pages + 1);
            let at = MemoryOperand::new(self.sp(), rcx, 8, below, 1, false, Register::None);
            self.add(Mov_rm32_r32, &[Op::Mem(at, None), eax])?;
            self.add(LEA[k], &[Op::Reg(rcx), Self::mem(rcx, -0x200)])?;
            self.branch(if self.narrow { Jecxz_rel8_32 } else { Jrcxz_rel8_64 }, To::Local(end))?;
            self.branch(self.jump(), To::Local(start))?;
            self.here(end);
            return if r != 1 { self.add(MOV_REG[k], &[Op::Reg(rcx), to]) } else { Ok(()) };
        }
        self.add(if self.narrow { Mov_r32_imm32 } else { Mov_rm64_imm32 }, &[to, Op::Imm(-0x1000)])?;
        self.here(start);
        let at = MemoryOperand::new(self.sp(), self.gpr(r), 1, 0, 0, false, Register::None);
        self.add(Test_rm32_r32, &[Op::Mem(at, None), eax])?;
        self.add(SUB.imm[k], &[to, Op::Imm(0x1000)])?;
        self.add(CMP.imm[k], &[to, Op::Imm(-0x1000 * pages)])?;
        self.branch(self.jcc(cc::GE), To::Local(start))
    }

    /// Takes new memory from the stack. Windows adds only the page after the last one that was used,
    /// so none may be left out.
    fn grow(&mut self) -> Res<()> {
        let k = if self.narrow { 2 } else { 3 };
        let sp = Op::Reg(self.sp());
        let args = self.args()?;
        let to = *args.first().ok_or("new memory without a register")?;
        let windows = self.l.o.windows;
        let down = |w: &mut Self, by: Op| {
            match by {
                Op::Imm(n) => w.stack(-n, false)?,
                r => w.add(SUB.reg[k], &[sp, r])?,
            }
            let touch = [Self::mem(w.sp(), 0), Op::Reg(gpr(0, 4))];
            if windows {
                w.add(Test_rm32_r32, &touch)
            } else {
                Ok(())
            }
        };
        let page = Op::Imm(0x1000);
        match args.get(1) {
            Some(Op::Imm(n)) => {
                let mut left = *n;
                while windows && left > 0x1000 {
                    down(self, page)?;
                    left -= 0x1000
                }
                if left > 0 {
                    down(self, Op::Imm(left))?
                }
            }
            _ => {
                if windows {
                    let (start, end) = (self.local(), self.local());
                    self.add(CMP.imm[k], &[to, page])?;
                    self.branch(self.jcc(cc::B), To::Local(end))?;
                    self.here(start);
                    down(self, page)?;
                    self.add(SUB.imm[k], &[to, page])?;
                    self.add(CMP.imm[k], &[to, page])?;
                    self.branch(self.jcc(cc::AE), To::Local(start))?;
                    self.here(end)
                }
                down(self, to)?
            }
        }
        match self.frame.out {
            0 => self.add(MOV_REG[k], &[to, sp]),
            n => self.add(LEA[k], &[to, Self::mem(self.sp(), n)]),
        }
    }

    fn vector_back(&mut self, r: u8, at: i64) -> Res<()> {
        // nothing is known about the stack pointer with 32 bits
        let mov = if self.narrow { Movups_xmm_xmmm128 } else { Movaps_xmm_xmmm128 };
        self.add(mov, &[Op::Reg(vector(r as usize, 16)), self.above(at)])
    }

    /// A register whose value nobody needs at the end of the function.
    fn spare(&self) -> Option<u8> {
        let is_used = |r: PReg| self.l.keeps.contains(r) || self.allocs.contains(&Allocation::reg(r));
        [0, 10, 11, 1, 2, 8, 9].into_iter().find(|n| (*n < 8 || !self.narrow) && !is_used(preg(*n)))
    }

    fn exit(&mut self, flags: bool) -> Res<()> {
        let frame = self.frame;
        for (r, at) in &frame.vectors {
            self.vector_back(*r, *at)?
        }
        let k = if self.narrow { 2 } else { 3 };
        let (last, others): (Vec<_>, Vec<_>) = frame.moved.iter().partition(|m| Some(m.0) == frame.pointer);
        for &(r, at) in others {
            self.add(MOV_REG[k], &[Op::Reg(self.gpr(r)), self.above(at)])?;
            self.gives(r)
        }
        let rest = frame.size - self.word() * frame.pushes.len() as i64;
        // everything else is found through this register
        if let Some((own, at)) = last.first() {
            let (old, sp) = (self.gpr(*own), self.sp());
            let r = Op::Reg(old);
            // the unwinder knows `add` as the end of a function. Where that would change the flags, it
            // needs the register until the stack pointer has its last value.
            if let Some(t) = self.spare().filter(|_| flags && self.unwinds()) {
                self.taken |= 1 << t;
                let t = Op::Reg(self.gpr(t));
                self.add(MOV_REG[k], &[t, Self::mem(old, at + frame.size)])?;
                self.add(LEA[k], &[Op::Reg(sp), Self::mem(old, rest)])?;
                return self.add(MOV_REG[k], &[r, t]);
            }
            self.add(MOV_REG[k], &[Op::Reg(sp), r])?;
            self.add(MOV_REG[k], &[r, Self::mem(sp, at + frame.size)])?;
            self.gives(*own);
            return self.stack(rest, flags);
        }
        match frame.pointer {
            Some(r) if rest == 0 && !self.unwinds() => {
                self.add(MOV_REG[k], &[Op::Reg(self.sp()), Op::Reg(self.gpr(r))])?
            }
            // the form that the unwinder knows as the end of such a function
            Some(r) => self.add(LEA[k], &[Op::Reg(self.sp()), Self::mem(self.gpr(r), rest)])?,
            None => self.stack(rest, flags)?,
        }
        for r in frame.pushes.iter().rev() {
            self.add(if self.narrow { Pop_r32 } else { Pop_r64 }, &[Op::Reg(self.gpr(*r))])?;
            self.gives(*r)
        }
        Ok(())
    }

    fn go(&mut self, to: Goal, jumps: bool) -> Res<()> {
        let slot = |w: &Self, a| w.address(&Addr::of(Base::Image(a), 0));
        match (to, jumps) {
            (Goal::Code(a), true) => self.leave(self.jump(), a),
            (Goal::Code(a), false) => self.leave(if self.narrow { Call_rel32_32 } else { Call_rel32_64 }, a),
            (Goal::Slot(a), true) => self.add(if self.narrow { Jmp_rm32 } else { Jmp_rm64 }, &[slot(self, a)?]),
            (Goal::Slot(a), false) => self.add(if self.narrow { Call_rm32 } else { Call_rm64 }, &[slot(self, a)?]),
            (Goal::Operand, _) => {
                let a = self.arg(self.m.args[0])?.ok_or("a call without a target")?;
                if let (Op::Reg(r), true) = (a, jumps && self.unwinds() && self.frame.size > 0) {
                    // without the prefix the unwinder takes the jump for one in the middle of the function
                    let n = r.number() as u8;
                    self.push(Instruction::with_declare_byte_3(0x48 | n >> 3, 0xff, 0xe0 | n & 7));
                    return Ok(());
                }
                let c = match (self.narrow, jumps) {
                    (true, true) => Jmp_rm32,
                    (true, false) => Call_rm32,
                    (false, true) => Jmp_rm64,
                    (false, false) => Call_rm64,
                };
                self.add(c, &[a])
            }
            (Goal::Stack, _) => self.add(if self.narrow { Retnd } else { Retnq }, &[]),
        }
    }

    /// The callee removed its arguments, or left the stack pointer anywhere.
    fn returned(&mut self, p: &CallPlan, far: i64) {
        if self.caller.base == 4 {
            match p.own {
                Some(n) => (self.caller.base, self.caller.far) = (n, far),
                None => self.caller.far -= p.pops as i64,
            }
            self.note()
        }
    }

    fn call(&mut self, p: &CallPlan) -> Res<()> {
        let far = self.caller.far;
        let own = p.own.map(|n| Op::Reg(self.gpr(n)));
        if let Some(r) = own {
            self.add(Mov_r32_rm32, &[r, Op::Reg(self.sp())])?
        }
        if let Some(sp) = p.sp {
            let up = self.frame.place(sp) + self.frame.size;
            self.stack(up, p.flags)?;
            self.low = -up;
            self.clear(p.wide)?;
            self.go(p.to, false)?;
            self.returned(p, far);
            self.low = 0;
            return match own {
                Some(r) => self.add(Mov_r32_rm32, &[Op::Reg(self.sp()), r]),
                None => self.stack(-up - p.pops as i64, p.flags),
            };
        }
        let total = p.pushes.iter().map(|x| x.at as i64 + x.bytes as i64 + 3 & !3).max().unwrap_or(0);
        let even = if self.narrow && !self.l.o.windows { self.frame.even.max(16) } else { self.frame.even.max(1) };
        let pad = -total & (even - 1);
        let mut dry = self.dry;
        self.down(pad, p.flags, &mut dry)?;
        self.low = pad;
        let mut list: Vec<_> = p.pushes.iter().collect();
        list.sort_by_key(|x| -x.at);
        let mut left = total;
        for x in list {
            let (at, size) = (x.at as i64, (x.bytes as i64 + 3) & !3);
            if at + size > left {
                return Err("two arguments of a call at the same place".into());
            }
            let gap = left - at - size + if x.vector { size } else { 0 };
            self.down(gap, p.flags, &mut dry)?;
            self.low += gap;
            dry = 0;
            match x.slot {
                _ if x.mem.is_some() => {
                    // the number has 10 bytes, what is above them does not matter
                    let base = x.mem.ok_or("an argument without its place")?;
                    for n in (0..size / 4).rev() {
                        let part = self.address(&Addr { disp: base.disp + 4 * n, ..base })?;
                        self.add(Push_rm32, &[part])?;
                        self.low += 4
                    }
                }
                Some(n) if x.vector => {
                    let from = self.slot(n, x.bytes);
                    self.add(move_vector(x.bytes, true), &[Self::mem(self.sp(), 0), from])?
                }
                Some(n) => match self.slot(n, 4) {
                    r @ Op::Reg(_) => self.add(Push_r32, &[r])?,
                    m => self.add(Push_rm32, &[m])?,
                },
                None if x.imm.image => self.add(Pushd_imm32, &[Op::Image(x.imm.n as u64 & u32::MAX as u64)])?,
                None if i8::try_from(x.imm.n).is_ok() => self.add(Pushd_imm8, &[Op::Imm(x.imm.n)])?,
                None => self.add(Pushd_imm32, &[Op::Imm(x.imm.n)])?,
            }
            if !x.vector && x.mem.is_none() {
                self.low += 4
            }
            left = at
        }
        self.down(left, p.flags, &mut dry)?;
        self.low += left;
        self.clear(p.wide)?;
        self.go(p.to, false)?;
        self.returned(p, far);
        let pops = p.pops as i64;
        for (at, n, bytes) in &p.loads {
            let from = match p.own {
                Some(r) => Self::mem(self.gpr(r), *at as i64 - self.low),
                None => Self::mem(self.sp(), *at as i64 - pops),
            };
            let c = match bytes {
                1 => Movzx_r32_rm8,
                2 => Movzx_r32_rm16,
                _ => Mov_r32_rm32,
            };
            self.add(c, &[self.slot(*n, 4), from])?
        }
        let rest = std::mem::take(&mut self.low) - pops;
        match own {
            Some(r) => self.add(Mov_r32_rm32, &[Op::Reg(self.sp()), r]),
            None => self.stack(rest, p.flags),
        }
    }

    /// Code with the older encodings is slow while the higher parts of registers are in use.
    fn clear(&mut self, wide: bool) -> Res<()> {
        if wide || self.l.most < 32 || self.l.f.level < Level::Avx {
            return Ok(());
        }
        self.add(VEX_Vzeroupper, &[])
    }

    fn lost(&mut self, p: &LostPlan) -> Res<()> {
        let frame = self.frame;
        for (r, at) in &frame.vectors {
            if !p.listed.contains(crate::lower::pvec(*r)) {
                self.vector_back(*r, *at)?
            }
        }
        for (r, at) in &frame.moved {
            if !p.listed.contains(preg(*r)) {
                self.add(MOV_REG[if self.narrow { 2 } else { 3 }], &[Op::Reg(self.gpr(*r)), self.above(*at)])?;
                self.gives(*r)
            }
        }
        let below = if p.to == Goal::Stack { self.word() } else { 0 };
        self.stack(p.sp + frame.size - below, true)?;
        self.go(p.to, true)
    }

    fn native(&mut self, p: &Plan) -> Res<()> {
        let mut i = p.inst;
        for (k, n, s) in &p.regs {
            match self.slot(*n, *s) {
                Op::Reg(r) => i.set_op_register(*k, r),
                _ => return Err("an instruction needs a register".into()),
            }
        }
        if let Some(a) = &self.m.mem {
            let segment = i.segment_prefix();
            let Op::Mem(m, goes) = self.address(a)? else { return Err("an address without a register".into()) };
            i.set_memory_base(m.base);
            if !p.vsib {
                i.set_memory_index(m.index);
                i.set_memory_index_scale(m.scale)
            }
            i.set_memory_displacement64(m.displacement as u64);
            i.set_memory_displ_size(m.displ_size);
            i.set_segment_prefix(if m.segment_prefix == Register::None { segment } else { m.segment_prefix });
            if let Some(g) = goes {
                self.fields.push((self.code.len() as u32, Field::Address, g))
            }
        }
        let is_vector = |k: u32| i.op_kind(k) == iced_x86::OpKind::Register && i.op_register(k).is_vector_register();
        if self.l.f.level >= Level::Avx && (0..i.op_count()).any(is_vector) {
            // no mix of encodings, the operands are the same
            if let Some(j) = self.same_native(&i) {
                i = j
            }
        }
        self.push(i);
        Ok(())
    }

    /// A kept instruction with the encoding that the rest of the code uses.
    fn same_native(&self, i: &Instruction) -> Option<Instruction> {
        if i.code().op_code().encoding() != EncodingKind::Legacy {
            return None;
        }
        let mut ops = vec![];
        for k in 0..i.op_count() {
            ops.push(match i.op_kind(k) {
                OpKind::Register => Op::Reg(i.op_register(k)),
                OpKind::Memory => Op::Mem(
                    MemoryOperand::new(
                        i.memory_base(),
                        i.memory_index(),
                        i.memory_index_scale(),
                        i.memory_displacement64() as i64,
                        i.memory_displ_size(),
                        false,
                        i.segment_prefix(),
                    ),
                    None,
                ),
                OpKind::Immediate8 => Op::Imm(i.immediate8() as i64),
                _ => return None,
            })
        }
        let letters: Vec<u8> = ops.iter().map(letter).collect();
        let (c, twice) = table::vex(i.code(), &letters)?;
        if twice {
            ops.insert(0, ops[0])
        }
        make(c, &ops)?.ok()
    }

    fn shift(&mut self, p: Pair) -> Res<()> {
        let all = self.args()?;
        let (lo, hi, cl) = (all[0], all[1], Op::Reg(Register::CL));
        let left = p == Pair::Shl;
        let (near, far) = if left { (lo, hi) } else { (hi, lo) };
        let t = match p {
            Pair::Shl => &SHL,
            Pair::Shr => &SHR,
            _ => &SAR,
        };
        self.add(if left { Shld_rm32_r32_CL } else { Shrd_rm32_r32_CL }, &[far, near, cl])?;
        self.add(t.cl[2], &[near, cl])?;
        self.add(Test_rm8_imm8, &[cl, Op::Imm(32)])?;
        let end = self.local();
        self.branch(self.jcc(cc::E), To::Local(end))?;
        self.add(Mov_r32_rm32, &[far, near])?;
        if p == Pair::Sar {
            self.add(SAR.imm[2], &[near, Op::Imm(31)])?
        } else {
            self.add(XOR.reg[2], &[near, near])?
        }
        self.here(end);
        Ok(())
    }

    fn tangent(&mut self) -> Res<()> {
        let end = self.local();
        self.add(Fptan, &[])?;
        self.add(Fnstsw_AX, &[Op::Reg(Register::AX)])?;
        self.add(Test_rm8_imm8, &[Op::Reg(Register::AH), Op::Imm(4)])?;
        self.branch(self.jcc(cc::NE), To::Local(end))?;
        self.add(Fstp_sti, &[Op::Reg(Register::ST0)])?;
        self.here(end);
        Ok(())
    }

    /// Moves the lanes that a mask selects from the first copy of a vector to the second one.
    fn pack(&mut self, lane: u8, count: u8, packs: bool) -> Res<()> {
        let word = self.l.word;
        let reg = |w: &Self, n: usize, s: u8| match w.m.args[n] {
            Arg::Slot(k, _) => Self::register(w.allocs[k as usize], s).ok_or("a loop without its registers"),
            _ => Err("a loop without its registers"),
        };
        let total = lane as i64 * count as i64;
        let (i, k) = (Op::Reg(reg(self, 0, 4)?), Op::Reg(reg(self, 1, 4)?));
        let (i_word, k_word) = (reg(self, 0, word)?, reg(self, 1, word)?);
        let (base, low) = self.base();
        let below = self.frame.temp + self.frame.size + low;
        let place = |index: Register, at: i64| {
            Op::Mem(MemoryOperand::new(base, index, lane as u32, below + at, 1, false, Register::None), None)
        };
        let (from, to) = if packs { (i_word, k_word) } else { (k_word, i_word) };
        self.add(XOR.reg[2], &[i, i])?;
        self.add(XOR.reg[2], &[k, k])?;
        let start = self.local();
        self.here(start);
        match self.m.args[3] {
            Arg::Slot(..) => {
                let k = (word == 8) as usize;
                let (mask, i) = (reg(self, 3, word)?, reg(self, 0, word)?);
                self.add([Bt_rm32_r32, Bt_rm64_r64][k], &[Op::Reg(mask), Op::Reg(i)])?
            }
            // the bit can be in the next word
            _ => {
                let mask = MemoryOperand::with_base_displ(base, below + 2 * total);
                self.add(Bt_rm32_r32, &[Op::Mem(mask, None), i])?
            }
        }
        let halves = if lane as i64 > self.word() { 2 } else { 1 };
        for n in 0..halves {
            let (load, store, size) = match lane {
                1 => (Mov_r8_rm8, Mov_rm8_r8, 1),
                2 => (Mov_r16_rm16, Mov_rm16_r16, 2),
                8 if halves == 1 => (Mov_r64_rm64, Mov_rm64_r64, 8),
                _ => (Mov_r32_rm32, Mov_rm32_r32, 4),
            };
            let data = Op::Reg(reg(self, 2, size)?);
            self.add(load, &[data, place(from, 4 * n)])?;
            self.add(store, &[place(to, total + 4 * n), data])?
        }
        self.add(ADC.imm8[2], &[k, Op::Imm(0)])?;
        self.add(ADD.imm8[2], &[i, Op::Imm(1)])?;
        self.add(CMP.imm8[2], &[i, Op::Imm(count as i64)])?;
        self.branch(self.jcc(cc::NE), To::Local(start))
    }

    /// Divides edx:eax by ecx:ebx. The quotient goes to edx:eax and the remainder to edi:esi.
    fn divide(&mut self) -> Res<()> {
        let [eax, ecx, edx, ebx, _, _, esi, edi] = [0, 1, 2, 3, 4, 5, 6, 7].map(|n| Op::Reg(gpr(n, 4)));
        let old = |n| Self::mem(Register::ESP, n);
        let (big, less, fits, end) = (self.local(), self.local(), self.local(), self.local());
        let one = Op::Imm(1);
        self.add(Test_rm32_r32, &[ecx, ecx])?;
        self.branch(self.jcc(cc::NE), To::Local(big))?;
        self.add(Mov_r32_rm32, &[esi, eax])?;
        self.add(Mov_r32_rm32, &[eax, edx])?;
        self.add(Xor_r32_rm32, &[edx, edx])?;
        self.add(Div_rm32, &[ebx])?;
        self.add(Mov_r32_rm32, &[edi, eax])?;
        self.add(Mov_r32_rm32, &[eax, esi])?;
        self.add(Div_rm32, &[ebx])?;
        self.add(Mov_r32_rm32, &[esi, edx])?;
        self.add(Mov_r32_rm32, &[edx, edi])?;
        self.add(Xor_r32_rm32, &[edi, edi])?;
        self.branch(self.jump(), To::Local(end))?;

        // the quotient of the highest 32 bits is right or too large by one
        self.here(big);
        for r in [eax, edx, ebx, ecx] {
            self.add(Push_r32, &[r])?
        }
        self.add(Mov_r32_rm32, &[esi, ebx])?;
        self.add(Mov_r32_rm32, &[edi, ecx])?;
        self.add(Bsr_r32_rm32, &[ecx, ecx])?;
        self.add(Shr_rm32_1, &[edi, one])?;
        self.add(Rcr_rm32_1, &[esi, one])?;
        self.add(Shr_rm32_1, &[edx, one])?;
        self.add(Rcr_rm32_1, &[eax, one])?;
        let cl = Op::Reg(Register::CL);
        self.add(Shrd_rm32_r32_CL, &[esi, edi, cl])?;
        self.add(Shrd_rm32_r32_CL, &[eax, edx, cl])?;
        self.add(Shr_rm32_CL, &[edx, cl])?;
        self.add(Div_rm32, &[esi])?;
        self.add(Mov_r32_rm32, &[esi, eax])?;
        self.add(Mul_rm32, &[old(0)])?;
        self.add(Mov_r32_rm32, &[edi, eax])?;
        self.add(Mov_r32_rm32, &[ecx, edx])?;
        self.add(Mov_r32_rm32, &[eax, esi])?;
        self.add(Mul_rm32, &[old(4)])?;
        self.add(Add_r32_rm32, &[edx, edi])?;
        self.add(Adc_rm32_imm8, &[ecx, Op::Imm(0)])?;
        self.branch(self.jcc(cc::NE), To::Local(less))?;
        self.add(Cmp_r32_rm32, &[edx, old(8)])?;
        self.branch(self.jcc(cc::B), To::Local(fits))?;
        self.branch(self.jcc(cc::NE), To::Local(less))?;
        self.add(Cmp_r32_rm32, &[eax, old(12)])?;
        self.branch(self.jcc(cc::BE), To::Local(fits))?;
        self.here(less);
        self.add(Sub_rm32_imm8, &[esi, one])?;
        self.add(Sub_r32_rm32, &[eax, old(4)])?;
        self.add(Sbb_r32_rm32, &[edx, old(0)])?;
        self.here(fits);
        self.add(Mov_r32_rm32, &[ebx, old(12)])?;
        self.add(Mov_r32_rm32, &[edi, old(8)])?;
        self.add(Sub_r32_rm32, &[ebx, eax])?;
        self.add(Sbb_r32_rm32, &[edi, edx])?;
        self.add(Mov_r32_rm32, &[eax, esi])?;
        self.add(Xor_r32_rm32, &[edx, edx])?;
        self.add(Mov_r32_rm32, &[esi, ebx])?;
        self.add(Add_rm32_imm8, &[Op::Reg(Register::ESP), Op::Imm(16)])?;
        self.here(end);
        Ok(())
    }

    /// Where a block that only jumps leads to.
    fn resolve(&self, passes: &[Option<Bb>], mut b: Bb) -> Bb {
        let start = b;
        for _ in 0..passes.len() {
            match passes[b.0 as usize] {
                Some(to) => b = to,
                None => return b,
            }
        }
        start
    }

    fn inst(&mut self, i: usize, next: Option<Bb>, passes: &[Option<Bb>]) -> Res<()> {
        let m = self.l.m.insts[i];
        self.m = m;
        self.allocs = self.out.inst_allocs(Inst::new(i));
        self.at = m.from;
        match m.k {
            K::Plain(c) | K::Copy(c) => {
                let args = self.args()?;
                if let (K::Copy(_), [Op::Reg(a), Op::Reg(b)]) = (m.k, &args[..]) {
                    if a == b {
                        return Ok(());
                    }
                }
                if let (K::Copy(_), Some(Op::Mem(..))) = (m.k, args.first()) {
                    let c = match c {
                        Mov_r64_rm64 => Mov_rm64_r64,
                        Mov_r32_rm32 => Mov_rm32_r32,
                        Movaps_xmm_xmmm128 => Movups_xmmm128_xmm,
                        VEX_Vmovaps_ymm_ymmm256 => VEX_Vmovups_ymmm256_ymm,
                        VEX_Kmovq_kr_km64 => VEX_Kmovq_m64_kr,
                        _ => EVEX_Vmovups_zmmm512_k1z_zmm,
                    };
                    return self.add(c, &args);
                }
                // a spilled vector may be at any address
                let c = match (c, args.get(1)) {
                    (Movaps_xmm_xmmm128, Some(Op::Mem(..))) => Movups_xmm_xmmm128,
                    (VEX_Vmovaps_xmm_xmmm128, Some(Op::Mem(..))) => VEX_Vmovups_xmm_xmmm128,
                    (VEX_Vmovaps_ymm_ymmm256, Some(Op::Mem(..))) => VEX_Vmovups_ymm_ymmm256,
                    (EVEX_Vmovaps_zmm_k1z_zmmm512, Some(Op::Mem(..))) => EVEX_Vmovups_zmm_k1z_zmmm512,
                    _ => c,
                };
                if let (true, [Op::Reg(a), Op::Reg(b)]) = (TEST.contains(&c), &args[..]) {
                    if a == b && self.is_tested(i, *a) {
                        return Ok(());
                    }
                }
                if matches!(c, Mov_r64_rm64 | Movaps_xmm_xmmm128) {
                    if let [Op::Reg(a), Op::Reg(b)] = args[..] {
                        if a == b {
                            return Ok(());
                        }
                    }
                }
                self.add(c, &args)?;
                if let (Some((slot, zero)), Some(i)) = (m.mask, self.code.last_mut()) {
                    let k = self.allocs[slot as usize].as_reg().ok_or("a mask without a register")?;
                    i.set_op_mask(Register::K0 + k.hw_enc() as u32);
                    i.set_zeroing_masking(zero)
                }
                Ok(())
            }
            K::If(cc, x, y) => {
                let (x, y) = (self.resolve(passes, x), self.resolve(passes, y));
                if x == y {
                    return self.jump_to(x, next);
                }
                if cc >= cc::SAME {
                    // to `x` if one of the flags says that the numbers differ
                    let (x, y) = if cc == cc::SAME { (y, x) } else { (x, y) };
                    self.branch(self.jcc(cc::P), To::Block(x))?;
                    if next == Some(x) {
                        return self.branch(self.jcc(cc::E), To::Block(y));
                    }
                    self.branch(self.jcc(cc::NE), To::Block(x))?;
                    return self.jump_to(y, next);
                }
                if next == Some(x) {
                    return self.branch(self.jcc(cc ^ 1), To::Block(y));
                }
                let (cc, x, y) = if next != Some(y) && self.placed[y.0 as usize] { (cc ^ 1, y, x) } else { (cc, x, y) };
                self.branch(self.jcc(cc), To::Block(x))?;
                self.jump_to(y, next)
            }
            K::Jump(b) => self.jump_to(self.resolve(passes, b), next),
            K::Table(_) => {
                let args = self.args()?;
                self.add(if self.narrow { Jmp_rm32 } else { Jmp_rm64 }, &args)
            }
            K::Ret => {
                let is_wide = |p: &pretend_ssa::Part| matches!(p.at, Spot::Vec(_)) && p.ty.bytes() > 16;
                self.clear(self.l.f.abi.rets.iter().any(is_wide))?;
                self.exit(m.args[0] == Arg::Imm)?;
                self.back()
            }
            K::Stop => self.add(if self.l.o.windows { Int3 } else { Ud2 }, &[]),
            K::Tail(n) => {
                let l = self.l;
                let p = &l.calls[n as usize];
                self.clear(p.wide)?;
                self.exit(p.flags)?;
                self.go(p.to, true)
            }
            K::Lost(n) => {
                let l = self.l;
                self.lost(&l.lost[n as usize])
            }
            K::Call(n) => {
                let l = self.l;
                self.call(&l.calls[n as usize])
            }
            K::Native(n) => {
                let l = self.l;
                self.native(&l.natives[n as usize])
            }
            K::Entry => Ok(()),
            K::FlagsOut => {
                let to = self.slot(0, self.l.word);
                self.add(if self.narrow { Pushfd } else { Pushfq }, &[])?;
                self.add(if self.narrow { Pop_r32 } else { Pop_r64 }, &[to])
            }
            K::FlagsIn(SYSTEM) => {
                let from = self.slot(0, self.l.word);
                self.add(if self.narrow { Push_r32 } else { Push_r64 }, &[from])?;
                self.add(if self.narrow { Popfd } else { Popfq }, &[])
            }
            K::FlagsIn(matter) => {
                let (eax, al) = (Op::Reg(Register::EAX), Op::Reg(Register::AL));
                let over = matter & 0x800 != 0;
                let low = self.slot(1, 1);
                if over {
                    let t = self.slot(1, 4);
                    self.add(Mov_r32_rm32, &[t, eax])?;
                    self.add(SHR.imm[2], &[t, Op::Imm(11)])?;
                    self.add(AND.imm8[2], &[t, Op::Imm(1)])?
                }
                self.add(Mov_r8_rm8, &[Op::Reg(Register::AH), al])?;
                if over {
                    // only 1 plus the largest number overflows
                    self.add(Add_rm8_imm8, &[low, Op::Imm(0x7f)])?
                }
                self.add(Sahf, &[])
            }
            K::Pick(cc) => {
                let args = self.args()?;
                let (take, end) = (self.local(), self.local());
                match cc {
                    cc::SAME => {
                        self.branch(self.jcc(cc::P), To::Local(end))?;
                        self.branch(self.jcc(cc::NE), To::Local(end))?
                    }
                    cc::DIFFER => {
                        self.branch(self.jcc(cc::P), To::Local(take))?;
                        self.branch(self.jcc(cc::E), To::Local(end))?
                    }
                    _ => self.branch(self.jcc(cc ^ 1), To::Local(end))?,
                }
                self.here(take);
                let size = if let Arg::Slot(_, n) = m.args[0] { n } else { 16 };
                self.add(move_whole(size, matches!(args.get(1), Some(Op::Reg(_))), false), &args)?;
                self.here(end);
                Ok(())
            }
            K::Grow => self.grow(),
            K::KeepStack | K::ResetStack => {
                let (at, sp) = (self.arg(m.args[0])?.ok_or("a stack pointer without a place")?, Op::Reg(self.sp()));
                let (load, store) =
                    if self.narrow { (Mov_r32_rm32, Mov_rm32_r32) } else { (Mov_r64_rm64, Mov_rm64_r64) };
                match (m.k, &at) {
                    (K::ResetStack, _) => self.add(load, &[sp, at]),
                    (_, Op::Reg(_)) => self.add(load, &[at, sp]),
                    _ => self.add(store, &[at, sp]),
                }
            }
            K::Tan => self.tangent(),
            K::Pack(lane, count, packs) => self.pack(lane, count, packs),
            K::Shift64(p) => self.shift(p),
            K::Div64 => self.divide(),
        }
    }

    /// Whether the instruction before left the flags that a test of this register would give.
    fn is_tested(&self, i: usize, r: Register) -> bool {
        let Some(last) = self.code.last() else { return false };
        let next = self.l.m.insts.get(i + 1).map(|m| m.k);
        let zero = match next {
            Some(K::If(c, ..)) => c >> 1 == cc::E >> 1,
            Some(K::Plain(c)) => {
                [cc::E, cc::NE].iter().any(|n| [SETCC, CMOV32, CMOV64].iter().any(|t| t[*n as usize] == c))
            }
            _ => false,
        };
        // nothing may lead here from elsewhere, and nothing may have been written after it
        let here = self.code.len() as u32;
        let joined = self.joined == here || self.l.m.blocks.iter().any(|b| b.insts.0 as usize == i);
        let after = i > 0 && self.marks[i - 1].1 == here && self.marks[i - 1].0 < here;
        zero && !joined && after && last.op0_register() == r && sets_flags(last.code())
    }

    fn jump_to(&mut self, b: Bb, next: Option<Bb>) -> Res<()> {
        if next == Some(b) {
            return Ok(());
        }
        match self.bare[b.0 as usize] {
            true => self.back(),
            false => self.branch(self.jump(), To::Block(b)),
        }
    }

    fn back(&mut self) -> Res<()> {
        match (self.l.f.abi.pops, self.narrow) {
            (0, _) => self.go(Goal::Stack, true),
            (n, true) if n < 0x1_0000 => self.add(Retnd_imm16, &[Op::Imm(n as i64)]),
            _ => Err("the function removes more from the stack than it can".into()),
        }
    }

    pub fn run(mut self) -> Res<Emitted> {
        let (l, out) = (self.l, self.out);
        let order = &l.order;
        let mut passes: Vec<Option<Bb>> = vec![None; l.f.blocks.len()];
        let has_edit = |i: u32| {
            let at = ProgPoint::before(Inst::new(i as usize));
            let from = out.edits.partition_point(|e| e.0 < at);
            out.edits[from..].iter().take_while(|e| e.0.inst() == at.inst()).any(|e| {
                let Edit::Move { from, to } = e.1;
                from != to
            })
        };
        for (b, p) in order.iter().zip(&l.m.blocks) {
            if p.insts.1 != p.insts.0 + 1 || has_edit(p.insts.0) {
                continue;
            }
            match l.m.insts[p.insts.0 as usize].k {
                K::Jump(to) => passes[b.0 as usize] = Some(to),
                K::Ret => self.bare[b.0 as usize] = self.frame.size == 0 && !self.frame.grows,
                _ => {}
            }
        }
        let kept: Vec<usize> = (0..order.len()).filter(|i| self.resolve(&passes, order[*i]) == order[*i]).collect();
        self.enter()?;
        let body = self.caller;
        let mut starts = vec![0u32; l.f.blocks.len()];
        let mut widths: Vec<Option<Widths>> = vec![None; order.len()];
        let mut edit = 0;
        for (k, n) in kept.iter().enumerate() {
            let (b, p) = (order[*n], &l.m.blocks[*n]);
            starts[b.0 as usize] = self.code.len() as u32;
            self.placed[b.0 as usize] = true;
            // the block before this one may have ended the function
            if self.caller != body {
                self.caller = body;
                self.note()
            }
            let next = kept.get(k + 1).map(|n| order[*n]);
            let mut w = p.before.iter().find_map(|b| widths[b.index()].clone()).unwrap_or_default();
            for i in p.insts.0 as usize..p.insts.1 as usize {
                self.at = l.m.insts[i].from;
                while edit < out.edits.len() && out.edits[edit].0 < ProgPoint::before(Inst::new(i)) {
                    edit += 1
                }
                self.edits(&mut edit, ProgPoint::before(Inst::new(i)), &mut w)?;
                self.marks[i].0 = self.code.len() as u32;
                self.inst(i, next, &passes)?;
                self.marks[i].1 = self.code.len() as u32;
                let (from, to) = l.m.insts[i].ops;
                for (o, a) in l.m.ops[from as usize..to as usize].iter().zip(self.allocs) {
                    if o.kind() == regalloc2::OperandKind::Def {
                        w.set(*a, l.m.width[o.vreg().vreg()])
                    }
                }
                self.edits(&mut edit, ProgPoint::after(Inst::new(i)), &mut w)?
            }
            widths[*n] = Some(w)
        }
        // a block that only jumps can be a parameter of the debug information, it is empty
        for (i, b) in order.iter().enumerate() {
            if passes[b.0 as usize].is_some() && self.resolve(&passes, *b) != *b {
                let to = starts[self.resolve(&passes, *b).0 as usize];
                starts[b.0 as usize] = to;
                let p = &l.m.blocks[i];
                (p.insts.0..p.insts.1).for_each(|i| self.marks[i as usize] = (to, to))
            }
        }
        self.encode(&starts)
    }

    fn edits(&mut self, edit: &mut usize, at: ProgPoint, w: &mut Widths) -> Res<()> {
        let out = self.out;
        while let Some((p, Edit::Move { from, to })) = out.edits.get(*edit) {
            if *p != at {
                break;
            }
            *edit += 1;
            let n = w.get(*from);
            self.copy(*from, *to, n)?;
            w.set(*to, n)
        }
        Ok(())
    }

    fn encode(mut self, starts: &[u32]) -> Res<Emitted> {
        let l = self.l;
        let bits = l.f.bits;
        for (n, to) in &self.jumps {
            let to = match to {
                To::Block(b) => starts[b.0 as usize],
                To::Local(n) => self.locals[*n as usize],
            };
            let ip = to as u64 + 1;
            let i = &mut self.code[*n as usize];
            if self.narrow {
                i.set_near_branch32(ip as u32)
            } else {
                i.set_near_branch64(ip)
            }
        }
        let how = How::RETURN_NEW_INSTRUCTION_OFFSETS | How::RETURN_CONSTANT_OFFSETS;
        let r = BlockEncoder::encode(bits, InstructionBlock::new(&self.code, HERE), how).map_err(|e| e.to_string())?;
        let mut bytes = r.code_buffer;
        let mut places = r.new_instruction_offsets;
        if places.contains(&u32::MAX) {
            return Err("the function is too long for its jumps".into());
        }
        places.push(bytes.len() as u32);
        // data
        if !l.data.is_empty() || l.m.insts.iter().any(|m| matches!(m.k, K::Table(_))) {
            let size = l.data.iter().map(|d| d.1 as usize).max().unwrap_or(4);
            bytes.resize(bytes.len().next_multiple_of(size.max(4)), 0xcc)
        }
        let data = bytes.len() as u32;
        let mut constants = vec![0; l.data.len()];
        let mut sorted: Vec<usize> = (0..l.data.len()).collect();
        sorted.sort_by_key(|n| -(l.data[*n].1 as i32));
        for n in sorted {
            constants[n] = bytes.len() as u32;
            bytes.extend(&l.data[n].0[..l.data[n].1 as usize])
        }
        let mut fixes = vec![];
        let mut tables: Vec<(Bb, u32)> = vec![];
        for b in &l.order {
            let End::Switch(_, all, _) = &l.f.block(*b).end else { continue };
            let start = bytes.len() as u32;
            tables.push((*b, start));
            for (_, e) in all {
                let (at, to) = (bytes.len() as u32, places[starts[e.to.0 as usize] as usize]);
                let kind = match (self.narrow, l.o.windows && l.o.base != 0) {
                    (true, _) => Kind::Absolute32,
                    (_, true) => Kind::Image32,
                    _ => {
                        bytes.extend(to.wrapping_sub(start).to_le_bytes());
                        continue;
                    }
                };
                bytes.extend([0; 4]);
                fixes.push(Fix { at, kind, to: Target::Here(to) })
            }
        }
        for (n, field, goes) in &self.fields {
            let (from, end) = (places[*n as usize], places[*n as usize + 1]);
            let c = &r.constant_offsets[*n as usize];
            let at = match field {
                Field::Address => from + c.displacement_offset() as u32,
                Field::Number => from + c.immediate_offset() as u32,
                Field::Branch => end - 4,
            };
            let table = |b: &Bb| tables.iter().find(|t| t.0 == *b).map_or(0, |t| t.1);
            let to = match goes {
                Goes::At(a) => Target::At(*a),
                Goes::Data(n, more) => Target::Here(constants[*n as usize] + more),
                Goes::Table(b) | Goes::TableInImage(b) => Target::Here(table(b)),
            };
            let kind = match (field, goes) {
                (_, Goes::TableInImage(_)) => Kind::Image32,
                (Field::Branch, _) => Kind::Relative { more: 0 },
                _ if self.narrow => Kind::Absolute32,
                _ => Kind::Relative { more: (end - at - 4) as u8 },
            };
            let mut value = 0;
            match (kind, to) {
                (Kind::Relative { .. }, Target::Here(to)) => value = to.wrapping_sub(end),
                _ => fixes.push(Fix { at, kind, to }),
            }
            bytes[at as usize..at as usize + 4].copy_from_slice(&value.to_le_bytes())
        }
        fixes.sort_by_key(|f| f.at);
        let mut lines: Vec<(u32, u64)> = vec![];
        for (n, from) in self.from.iter().enumerate() {
            if *from != 0 && lines.last().is_none_or(|x| x.1 != *from) {
                lines.push((places[n], *from))
            }
        }
        let unwind = match l.o.windows {
            true if self.narrow => vec![],
            true => self.unwind(&places)?,
            false => self.ways(&places),
        };
        let vars = crate::vars::vars(l, self.out, self.frame, &self.marks, &places, data, self.prologue);
        Ok(Emitted {
            bytes,
            data,
            fixes,
            unwind,
            lines,
            vars,
            frame: self.frame.size as u32,
            pointer: self.frame.pointer,
            changes: RegSet::new(self.taken as u32, 0),
            ..Emitted::default()
        })
    }

    /// The changes of the way to the caller, for systems whose unwinder knows it at every instruction.
    /// Each one has a place in the code with 32 bits, a kind and a register with 8 bits, and a distance
    /// with 32 bits. The caller's stack pointer after the return is that far above the register (kind 0),
    /// the register is saved so far below it (1), or has the value of the caller again (2).
    fn ways(&self, places: &[u32]) -> Vec<u8> {
        if self.is_lost {
            return vec![];
        }
        let end = places[self.code.len()];
        let mut out = vec![];
        let mut last: Option<Caller> = None;
        for (k, (n, c)) in self.ways.iter().enumerate() {
            let at = places[*n as usize];
            if at >= end || self.ways.get(k + 1).is_some_and(|x| places[x.0 as usize] == at) {
                continue;
            }
            let mut step = |kind: u8, r: u8, n: i64| {
                out.extend(at.to_le_bytes());
                out.extend([kind, r]);
                out.extend((n as i32).to_le_bytes())
            };
            if last.is_none_or(|l| (l.base, l.far) != (c.base, c.far)) {
                step(0, c.base, c.far)
            }
            let old = last.map_or([0; 16], |l| l.saved);
            for r in (0..16u8).filter(|r| old[*r as usize] != c.saved[*r as usize]) {
                let n = c.saved[r as usize];
                step(if n == 0 { 2 } else { 1 }, r, n)
            }
            last = Some(*c)
        }
        out
    }

    /// UNWIND_INFO, its steps from the last one to the first.
    fn unwind(&self, places: &[u32]) -> Res<Vec<u8>> {
        let size = places[self.prologue as usize];
        let size = u8::try_from(size).map_err(|_| "the start of the function is too long to be described")?;
        let mut codes: Vec<u16> = vec![];
        for (n, s) in self.steps.iter().rev() {
            let at = places[*n as usize] as u16;
            let mut code = |op: u16, info: u16| codes.push(at | op << 8 | info << 12);
            let far = |n: i64| [n as u16, (n >> 16) as u16];
            match *s {
                Step::Push(r) => code(0, r as u16),
                Step::Point => code(3, 0),
                Step::Take(n) if n <= 128 => code(2, (n / 8 - 1) as u16),
                Step::Take(n) if n < 0x8_0000 => {
                    code(1, 0);
                    codes.push((n / 8) as u16)
                }
                Step::Take(n) => {
                    code(1, 1);
                    codes.extend(far(n))
                }
                Step::Save(r, n) if n < 0x8_0000 => {
                    code(4, r as u16);
                    codes.push((n / 8) as u16)
                }
                Step::Save(r, n) => {
                    code(5, r as u16);
                    codes.extend(far(n))
                }
                Step::SaveVec(r, n) if n < 0x10_0000 => {
                    code(8, r as u16);
                    codes.push((n / 16) as u16)
                }
                Step::SaveVec(r, n) => {
                    code(9, r as u16);
                    codes.extend(far(n))
                }
            }
        }
        let count = u8::try_from(codes.len()).map_err(|_| "too many steps for the unwinder")?;
        if codes.len() % 2 == 1 {
            codes.push(0)
        }
        let mut b = vec![1, size, count, self.frame.pointer.unwrap_or(0)];
        b.extend(codes.iter().flat_map(|c| c.to_le_bytes()));
        Ok(b)
    }
}

/// Registers that the finished code changes.
pub fn changed(l: &Low, out: &Output) -> regalloc2::PRegSet {
    let mut all = regalloc2::PRegSet::empty();
    let mut add = |r: Option<PReg>| r.into_iter().for_each(|r| all.add(r));
    for (i, m) in l.m.insts.iter().enumerate() {
        let allocs = out.inst_allocs(Inst::new(i));
        for (o, a) in l.m.ops[m.ops.0 as usize..m.ops.1 as usize].iter().zip(allocs) {
            if o.kind() == regalloc2::OperandKind::Def && m.k != K::Entry {
                add(a.as_reg())
            }
        }
        m.kills.into_iter().for_each(|r| add(Some(r)))
    }
    for (_, Edit::Move { to, .. }) in &out.edits {
        add(to.as_reg())
    }
    all
}

pub fn offset(p: ProgPoint, marks: &[(u32, u32)], places: &[u32]) -> u32 {
    let m = marks.get(p.inst().index());
    let n = match p.pos() {
        InstPosition::Before => m.map(|m| m.0),
        InstPosition::After => m.map(|m| m.1),
    };
    places[n.map_or(places.len() - 1, |n| n as usize)]
}
