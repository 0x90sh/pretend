//! Machine instructions before registers are chosen, in the shape that the register allocator reads.

use iced_x86::Code;
use pretend_ssa::{Bb, Space};
use regalloc2::{Block, Function, Inst, InstRange, Operand, PRegSet, RegClass, VReg};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Base {
    None,
    Reg(VReg),
    /// The stack of the function, with a distance from the stack pointer at its entry.
    Own,
    /// The same for the return address and what the caller put above it.
    Above,
    /// The arguments of the next call.
    Out,
    /// Memory for vectors that are taken apart.
    Temp,
    /// Places of their own for numbers with 80 bits, and for what x87 takes from memory.
    Ten(u32),
    /// Place in the constants.
    Data(u32),
    /// An address of the program, distance included.
    Image(u64),
    /// The first byte of the image.
    Start,
    /// The jump table of this block.
    Table(Bb),
    /// The same for a register that holds the start of the image.
    StartTable(VReg, Bb),
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Addr {
    pub base: Base,
    pub index: Option<(VReg, u8)>,
    pub disp: i64,
    pub space: Space,
    /// Numbers of the operands for base and index, set when the instruction is added.
    pub slots: [u8; 2],
}

impl Addr {
    pub fn of(base: Base, disp: i64) -> Addr {
        Addr { base, index: None, disp, space: Space::Flat, slots: [0; 2] }
    }
}

/// An immediate, which may be the address of something in the program.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Im {
    pub n: i64,
    pub image: bool,
}

/// An operand as it is written in the instruction.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Arg {
    None,
    /// Number of the operand for the allocator and size in bytes. Memory if it has no register.
    Slot(u8, u8),
    Mem,
    Imm,
    Cl,
    /// A register of x87, counted from the top.
    St(u8),
    /// The mask register that the allocator does not know.
    K0,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum K {
    Plain(Code),
    /// A move that may disappear.
    Copy(Code),
    /// Condition, target, target otherwise.
    If(u8, Bb, Bb),
    Jump(Bb),
    /// Jump through a register to one of the targets of this block.
    Table(Bb),
    Ret,
    Stop,
    Tail(u32),
    Lost(u32),
    Call(u32),
    Native(u32),
    /// Parameters appear in their registers.
    Entry,
    /// Flags to a register, and back with the flags that matter. [`crate::lower::SYSTEM`] stands for all of them.
    FlagsOut,
    FlagsIn(u32),
    /// The second operand over the first if the condition holds.
    Pick(u8),
    /// 64-bit shifts and division with halves in 32-bit registers.
    Shift64(crate::legal::Pair),
    Div64,
    /// Replaces the number at the top of x87 by its tangent, or leaves it if it is too large.
    Tan,
    /// Moves the stack pointer down by the second operand. The first one is the new memory.
    Grow,
    /// The stack pointer to a register or its place on the stack, and back.
    KeepStack,
    ResetStack,
    /// Moves lanes that a mask selects between two copies of a vector in memory: the bytes of a lane,
    /// their number, and whether they come together or go apart.
    Pack(u8, u8, bool),
}

#[derive(Clone, Copy, Debug)]
pub struct M {
    pub k: K,
    pub args: [Arg; 4],
    pub mem: Option<Addr>,
    pub imm: Im,
    pub ops: (u32, u32),
    pub kills: PRegSet,
    pub from: u64,
    /// Operand with the mask of the lanes that are written, and whether the others become 0.
    pub mask: Option<(u8, bool)>,
}

#[derive(Default)]
pub struct Place {
    pub insts: (u32, u32),
    pub next: Vec<Block>,
    pub before: Vec<Block>,
    pub params: Vec<VReg>,
    pub args: Vec<VReg>,
}

#[derive(Default)]
pub struct Machine {
    pub insts: Vec<M>,
    pub ops: Vec<Operand>,
    pub blocks: Vec<Place>,
    /// Bytes that count in each virtual register.
    pub width: Vec<u8>,
    pub labels: Vec<(VReg, Inst, Inst, u32)>,
    /// Words of a spilled vector.
    pub vector_words: usize,
    pub mask_words: usize,
}

impl Function for Machine {
    fn num_insts(&self) -> usize {
        self.insts.len()
    }
    fn num_blocks(&self) -> usize {
        self.blocks.len()
    }
    fn entry_block(&self) -> Block {
        Block::new(0)
    }
    fn block_insns(&self, b: Block) -> InstRange {
        let (from, to) = self.blocks[b.index()].insts;
        InstRange::new(Inst::new(from as usize), Inst::new(to as usize))
    }
    fn block_succs(&self, b: Block) -> &[Block] {
        &self.blocks[b.index()].next
    }
    fn block_preds(&self, b: Block) -> &[Block] {
        &self.blocks[b.index()].before
    }
    fn block_params(&self, b: Block) -> &[VReg] {
        &self.blocks[b.index()].params
    }
    fn is_ret(&self, i: Inst) -> bool {
        matches!(self.insts[i.index()].k, K::Ret | K::Stop | K::Tail(_) | K::Lost(_))
    }
    fn is_branch(&self, i: Inst) -> bool {
        matches!(self.insts[i.index()].k, K::If(..) | K::Jump(_) | K::Table(_))
    }
    fn branch_blockparams(&self, b: Block, _: Inst, _: usize) -> &[VReg] {
        &self.blocks[b.index()].args
    }
    fn inst_operands(&self, i: Inst) -> &[Operand] {
        let (from, to) = self.insts[i.index()].ops;
        &self.ops[from as usize..to as usize]
    }
    fn inst_clobbers(&self, i: Inst) -> PRegSet {
        self.insts[i.index()].kills
    }
    fn num_vregs(&self) -> usize {
        self.width.len()
    }
    fn debug_value_labels(&self) -> &[(VReg, Inst, Inst, u32)] {
        &self.labels
    }
    fn spillslot_size(&self, c: RegClass) -> usize {
        match c {
            RegClass::Int => 1,
            RegClass::Float => self.vector_words,
            RegClass::Vector => self.mask_words,
        }
    }
}
