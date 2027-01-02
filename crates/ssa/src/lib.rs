//! Functions in static single assignment form, shared by everything that recovers, simplifies,
//! shows and emits code. Blocks take parameters instead of phi instructions.

pub mod abi;
pub mod build;
pub mod check;
pub mod eval;
pub mod fold;
pub mod random;
pub mod real;
pub mod shape;
pub mod text;
pub mod wide;

pub use abi::{Abi, Part, RegSet, Spot};
pub use build::Build;
pub use real::{Control, Float, Order, Round, Turn};
pub use wide::{Alu, Cmp};

use pretend_keep::Keep;
use std::collections::BTreeMap;

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Keep)]
pub struct Val(pub u32);

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Keep)]
pub struct Bb(pub u32);

impl Val {
    pub const NONE: Val = Val(u32::MAX);
}

pub const ENTRY: Bb = Bb(0);

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Keep)]
#[repr(u8)]
pub enum Ty {
    I1,
    I8,
    I16,
    I32,
    I64,
    F32,
    F64,
    /// The registers of x87.
    F80,
    V128,
    V256,
    V512,
}

impl Ty {
    pub const fn bits(self) -> u32 {
        match self {
            Ty::I1 => 1,
            Ty::I8 => 8,
            Ty::I16 => 16,
            Ty::I32 | Ty::F32 => 32,
            Ty::I64 | Ty::F64 => 64,
            Ty::F80 => 80,
            Ty::V128 => 128,
            Ty::V256 => 256,
            Ty::V512 => 512,
        }
    }

    pub const fn bytes(self) -> u32 {
        self.bits().div_ceil(8)
    }

    pub const fn is_int(self) -> bool {
        matches!(self, Ty::I1 | Ty::I8 | Ty::I16 | Ty::I32 | Ty::I64)
    }

    pub const fn is_float(self) -> bool {
        matches!(self, Ty::F32 | Ty::F64 | Ty::F80)
    }

    pub const fn is_vector(self) -> bool {
        matches!(self, Ty::V128 | Ty::V256 | Ty::V512)
    }

    /// All bits of a number, everything for what is larger than 64 bits.
    pub const fn mask(self) -> u64 {
        if self.bits() >= 64 {
            u64::MAX
        } else {
            (1 << self.bits()) - 1
        }
    }

    pub const fn int(bits: u32) -> Option<Ty> {
        Some(match bits {
            1 => Ty::I1,
            8 => Ty::I8,
            16 => Ty::I16,
            32 => Ty::I32,
            64 => Ty::I64,
            _ => return None,
        })
    }

    pub const fn of_bytes(n: u32) -> Option<Ty> {
        match n {
            16 => Some(Ty::V128),
            32 => Some(Ty::V256),
            64 => Some(Ty::V512),
            1 | 2 | 4 | 8 => Ty::int(n * 8),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Keep)]
pub enum Space {
    Flat,
    Fs,
    Gs,
}

/// How memory is accessed. A `hard` access is never removed, merged or moved.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Keep)]
pub struct Mem {
    pub space: Space,
    pub hard: bool,
}

impl Mem {
    pub const FLAT: Mem = Mem { space: Space::Flat, hard: false };
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Keep)]
pub enum Op {
    /// A parameter of the block that lists it.
    Param,
    /// Never has bits above the width of its type.
    Con(u64),
    /// The bits of a constant with the type [`Ty::F32`] or [`Ty::F64`].
    Real(u64),
    /// A constant vector or [`Ty::F80`], number of [`Func::wide`].
    Wide(u32),
    /// Any value, but the same one for every use.
    Undef,
    /// The stack pointer at the entry of the function plus a distance. The return address is at 0.
    Stack(i64),
    /// An address inside of the program, which moves with it.
    Image(u64),
    Add,
    Sub,
    Mul,
    HighU,
    HighS,
    /// Division by zero and an overflowing quotient are undefined, a guard comes before if needed.
    DivU,
    DivS,
    RemU,
    RemS,
    /// These four work on whole vectors too.
    And,
    Or,
    Xor,
    Not,
    Neg,
    /// Both sides have the same type. A count of the width or more shifts everything out.
    Shl,
    Shr,
    Sar,
    /// The count is taken modulo the width.
    Rol,
    Ror,
    /// Of an integer that has whole bytes.
    Bswap,
    Popcnt,
    /// Leading and trailing zeros, the width for 0.
    Clz,
    Ctz,
    Eq,
    Ne,
    Ult,
    Ule,
    Slt,
    Sle,
    /// The first argument selects the second if 1 and the third if 0.
    Select,
    Zext,
    Sext,
    Trunc,
    /// The same bits as an integer or floating-point number of the same size.
    Raw,
    Float(Float),
    Fcmp(Order),
    /// Between integers and floating-point numbers, or between two floating-point types.
    Turn(Turn),
    /// The operation on every lane of this type.
    Each(Ty, Alu),
    /// The mask of the lanes for which the comparison is true.
    EachCmp(Ty, Cmp),
    /// Lanes of the first type to lanes of the second, as many as both sides have. The rest is 0.
    EachTurn(Ty, Ty, Turn),
    /// All bits of the lanes in a mask.
    Spread(Ty),
    /// The mask of the lanes whose highest bit is set.
    Signs(Ty),
    /// The first argument is a mask that selects lanes of the second if 1 and of the third if 0.
    Blend(Ty),
    /// The argument in every lane.
    Splat,
    /// Bytes from two vectors of the same type, by the list with this number in [`Func::shuffles`].
    Shuffle(u32),
    /// The first argument has the numbers of the lanes to take from the second, or from the second
    /// and the third as one list. Only the bits that are needed count.
    Pick(Ty),
    Pick2(Ty),
    /// For every byte the first argument has the number of a byte in the same 16 bytes of the second,
    /// or gives 0 if its highest bit is set.
    PickBytes,
    /// Mask, vector and the rest: the lanes of the mask next to each other from the lowest place, or
    /// from there back to their places.
    Compress(Ty),
    Expand(Ty),
    /// The part of a vector that starts at this byte.
    Lane(u8),
    /// The first argument with the second one written at this byte. The first may be [`Op::Undef`].
    Put(u8),
    /// The argument is the address.
    Load(Mem),
    /// Address and value. The type is that of the value, there is no result.
    Store(Mem),
    /// Address, mask, and the vector for the lanes that are not loaded.
    LoadMask(Mem, Ty),
    /// Address, mask and vector.
    StoreMask(Mem, Ty),
    /// The address of new memory on the stack with this many bytes, aligned to 16, or to 4 in 32-bit
    /// code. It lives until the function returns or releases it, and its content is undefined.
    Alloc,
    /// The argument is the result of an [`Op::Alloc`]. That memory and all that is newer is gone.
    Release,
    /// Number of [`Func::calls`]. The results are read with [`Op::Get`].
    Call(u32),
    /// Number of [`Func::natives`]. The results are read with [`Op::Get`].
    Native(u32),
    /// Result with this number of a call or native instruction.
    Get(u32),
}

impl Op {
    /// Arguments kept in the instruction itself.
    pub const fn count(self) -> usize {
        match self {
            Op::Param | Op::Con(_) | Op::Real(_) | Op::Wide(_) | Op::Undef | Op::Stack(_) | Op::Image(_) => 0,
            Op::Call(_) | Op::Native(_) => 0,
            Op::Not | Op::Neg | Op::Bswap | Op::Popcnt | Op::Clz | Op::Ctz => 1,
            Op::Zext | Op::Sext | Op::Trunc | Op::Lane(_) | Op::Load(_) | Op::Get(_) => 1,
            Op::Alloc | Op::Release => 1,
            Op::Raw | Op::Turn(_) | Op::EachTurn(..) | Op::Spread(_) | Op::Signs(_) | Op::Splat => 1,
            Op::Float(f) => f.count(),
            Op::Each(_, a) => a.count(),
            Op::Blend(_) | Op::Pick2(_) | Op::Compress(_) | Op::Expand(_) => 3,
            Op::Select | Op::LoadMask(..) | Op::StoreMask(..) => 3,
            _ => 2,
        }
    }

    pub const fn is_compare(self) -> bool {
        matches!(self, Op::Eq | Op::Ne | Op::Ult | Op::Ule | Op::Slt | Op::Sle)
    }

    pub const fn commutes(self) -> bool {
        matches!(self, Op::Add | Op::Mul | Op::HighU | Op::HighS | Op::And | Op::Or | Op::Xor | Op::Eq | Op::Ne)
            || matches!(self, Op::Each(_, a) if a.commutes())
    }

    /// The result depends on nothing but the arguments, and nothing else happens.
    pub const fn is_pure(self) -> bool {
        !matches!(self, Op::Param | Op::Load(_) | Op::Store(_) | Op::Call(_) | Op::Native(_) | Op::Get(_))
            && !matches!(self, Op::LoadMask(..) | Op::StoreMask(..) | Op::Alloc | Op::Release)
    }

    pub const fn has_result(self) -> bool {
        !matches!(self, Op::Store(_) | Op::StoreMask(..) | Op::Call(_) | Op::Native(_) | Op::Release)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Keep)]
pub struct Inst {
    pub op: Op,
    pub ty: Ty,
    pub a: [Val; 3],
    /// Address of the original instruction, 0 if there is none.
    pub from: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, Keep)]
pub struct Effects {
    pub reads: bool,
    pub writes: bool,
    /// Never comes back.
    pub stops: bool,
    /// Uses state without a value, such as x87 registers or MXCSR, and keeps its place in the order.
    pub state: bool,
}

impl Effects {
    pub const ALL: Effects = Effects { reads: true, writes: true, stops: false, state: true };
    pub const NONE: Effects = Effects { reads: false, writes: false, stops: false, state: false };
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Keep)]
pub enum To {
    /// A function of the program.
    Code(u64),
    /// A function of a library, by the address of the slot that holds its address.
    Import(u64),
    /// The first argument of the call, which has no entry in `abi.params`.
    Value,
}

#[derive(Clone, PartialEq, Eq, Debug, Keep)]
pub struct Call {
    pub to: To,
    pub abi: Abi,
    /// As in `abi.params`, after the target for [`To::Value`].
    pub args: Vec<Val>,
    /// The stack pointer before the call relative to the entry of this function. The callee may use
    /// what the function stored above it.
    pub sp: i64,
    pub effects: Effects,
}

/// Where a native instruction takes a value from or leaves it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Keep)]
pub enum Place {
    /// Register operand with this number, any register will do.
    Operand(u8),
    /// Address of the memory operand with this number, without the segment base. A vector of distances
    /// is not included, its register is a [`Place::Fixed`].
    Address(u8),
    /// A register that the instruction does not name in an operand, or that must stay the same.
    Fixed(Spot),
}

/// An instruction kept as it is, with other registers.
#[derive(Clone, PartialEq, Eq, Debug, Keep)]
pub struct Native {
    pub code: Vec<u8>,
    pub at: u64,
    pub ins: Vec<Place>,
    pub args: Vec<Val>,
    pub outs: Vec<(Place, Ty)>,
    pub effects: Effects,
}

impl Native {
    /// Writes the control word of x87. The memory operand of the code is only an example.
    pub fn control(at: u64, v: Val) -> Native {
        Native::mode(vec![0xd9, 0x2c, 0x24], at, Spot::Control, v)
    }

    /// The same for the control register of the vector unit.
    pub fn mxcsr(at: u64, v: Val) -> Native {
        Native::mode(vec![0x0f, 0xae, 0x14, 0x24], at, Spot::Mxcsr, v)
    }

    /// Whether it is `pushf`, which looks at the flags of the system and changes nothing.
    pub fn only_looks(&self) -> bool {
        self.code == [0x9c]
    }

    fn mode(code: Vec<u8>, at: u64, spot: Spot, v: Val) -> Native {
        let effects = Effects { state: true, ..Effects::NONE };
        Native { code, at, ins: vec![Place::Fixed(spot)], args: vec![v], outs: vec![], effects }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Keep)]
pub struct Edge {
    pub to: Bb,
    pub args: Vec<Val>,
}

impl Edge {
    pub fn new(to: Bb) -> Edge {
        Edge { to, args: vec![] }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Default, Keep)]
pub enum End {
    /// Not finished.
    #[default]
    Open,
    Jump(Edge),
    /// To the first edge if the value is 1.
    If(Val, Edge, Edge),
    /// Without a default the value is always one of the listed ones.
    Switch(Val, Vec<(u64, Edge)>, Option<Edge>),
    /// As in `abi.rets` of the function.
    Ret(Vec<Val>),
    /// The call with this number takes the place of the function and returns to its caller.
    Tail(u32),
    /// Never reached, for example after a call that does not return.
    Stop,
    /// A jump that was not resolved: the target, and the registers it needs. Emitted code continues
    /// in the original program.
    Lost(Val, Vec<(Spot, Val)>),
}

#[derive(Clone, PartialEq, Eq, Debug, Default, Keep)]
pub struct Block {
    pub params: Vec<Val>,
    pub insts: Vec<Val>,
    pub end: End,
    pub from: u64,
}

/// Vector instructions of a processor. Every level includes the ones before.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Default, Keep)]
pub enum Level {
    #[default]
    Sse2,
    Sse4,
    Avx,
    /// With FMA.
    Avx2,
    Avx512,
}

#[derive(Clone, PartialEq, Debug, Default, Keep)]
pub struct Func {
    pub at: u64,
    pub name: String,
    /// 32 or 64.
    pub bits: u32,
    /// The parameters of the first block are those of the function, in this order.
    pub abi: Abi,
    pub insts: Vec<Inst>,
    pub blocks: Vec<Block>,
    pub wide: Vec<[u8; 64]>,
    /// For every byte of the result the number of a byte in both arguments one after the other, or
    /// 255 for 0.
    pub shuffles: Vec<Vec<u8>>,
    /// What the original needs from the processor, the new code may use it too.
    pub level: Level,
    /// The function changes how numbers are rounded, so operations that depend on it keep their
    /// place in the order.
    pub modes: bool,
    /// The lowest distance of the original's own stack pointer from the entry, without memory whose
    /// size is only known at run time. An address of the stack that was calculated with may point
    /// anywhere from here on. 0 if it is not known.
    pub low: i64,
    pub calls: Vec<Call>,
    pub natives: Vec<Native>,
    pub names: BTreeMap<Val, String>,
    /// What is assumed or missing, for a reader.
    pub notes: Vec<String>,
}

impl Func {
    pub fn new(at: u64, bits: u32) -> Func {
        Func { at, bits, blocks: vec![Block { from: at, ..Block::default() }], ..Func::default() }
    }

    /// The type of an address.
    pub fn word(&self) -> Ty {
        if self.bits == 64 {
            Ty::I64
        } else {
            Ty::I32
        }
    }

    pub fn inst(&self, v: Val) -> &Inst {
        &self.insts[v.0 as usize]
    }

    pub fn op(&self, v: Val) -> Op {
        self.insts[v.0 as usize].op
    }

    pub fn ty(&self, v: Val) -> Ty {
        self.insts[v.0 as usize].ty
    }

    pub fn block(&self, b: Bb) -> &Block {
        &self.blocks[b.0 as usize]
    }

    pub fn block_mut(&mut self, b: Bb) -> &mut Block {
        &mut self.blocks[b.0 as usize]
    }

    pub fn ids(&self) -> impl Iterator<Item = Bb> {
        (0..self.blocks.len() as u32).map(Bb)
    }

    pub fn new_block(&mut self, from: u64) -> Bb {
        self.blocks.push(Block { from, ..Block::default() });
        Bb(self.blocks.len() as u32 - 1)
    }

    /// A new value that belongs to no block yet.
    pub fn new_inst(&mut self, op: Op, ty: Ty, args: &[Val], from: u64) -> Val {
        debug_assert_eq!(op.count(), args.len(), "{op:?}");
        let mut a = [Val::NONE; 3];
        a[..args.len()].copy_from_slice(args);
        self.insts.push(Inst { op, ty, a, from });
        Val(self.insts.len() as u32 - 1)
    }

    pub fn new_param(&mut self, b: Bb, ty: Ty) -> Val {
        let v = self.new_inst(Op::Param, ty, &[], self.block(b).from);
        self.block_mut(b).params.push(v);
        v
    }

    pub fn args(&self, v: Val) -> &[Val] {
        let i = self.inst(v);
        match i.op {
            Op::Call(n) => &self.calls[n as usize].args,
            Op::Native(n) => &self.natives[n as usize].args,
            op => &i.a[..op.count()],
        }
    }

    pub fn args_mut(&mut self, v: Val) -> &mut [Val] {
        let i = &mut self.insts[v.0 as usize];
        match i.op {
            Op::Call(n) => &mut self.calls[n as usize].args,
            Op::Native(n) => &mut self.natives[n as usize].args,
            op => &mut i.a[..op.count()],
        }
    }

    /// The operation for a constant of any type.
    pub fn constant(&mut self, ty: Ty, w: &eval::W) -> Op {
        if ty.is_int() {
            return Op::Con(w[0] & ty.mask());
        }
        if matches!(ty, Ty::F32 | Ty::F64) {
            return Op::Real(w[0] & ty.mask());
        }
        let v = eval::bytes(w);
        let n = self.wide.iter().position(|w| *w == v).unwrap_or_else(|| {
            self.wide.push(v);
            self.wide.len() - 1
        });
        Op::Wide(n as u32)
    }

    /// The number, if it is a constant integer.
    pub fn con(&self, v: Val) -> Option<u64> {
        match self.op(v) {
            Op::Con(n) => Some(n),
            _ => None,
        }
    }

    /// The result depends on nothing but the arguments, and nothing else happens.
    pub fn is_pure(&self, v: Val) -> bool {
        self.op(v).is_pure() && self.effects(v) == Effects::NONE
    }

    pub fn effects(&self, v: Val) -> Effects {
        match self.op(v) {
            Op::Load(m) => Effects { reads: true, state: m.hard, ..Effects::NONE },
            Op::Store(m) => Effects { writes: true, state: m.hard, ..Effects::NONE },
            Op::Call(n) => self.calls[n as usize].effects,
            Op::Native(n) => self.natives[n as usize].effects,
            Op::LoadMask(m, _) => Effects { reads: true, state: m.hard, ..Effects::NONE },
            Op::StoreMask(m, _) => Effects { writes: true, state: m.hard, ..Effects::NONE },
            Op::Alloc | Op::Release => Effects { state: true, ..Effects::NONE },
            op if self.modes && wide::uses_mode(op) => Effects { state: true, ..Effects::NONE },
            _ => Effects::NONE,
        }
    }

    /// An instruction without a use may be left out.
    pub fn may_drop(&self, v: Val) -> bool {
        let e = self.effects(v);
        let looks = matches!(self.op(v), Op::Native(n) if self.natives[n as usize].only_looks());
        self.op(v) == Op::Alloc || looks || !(e.writes || e.stops || e.state)
    }

    pub fn edges(&self, b: Bb) -> Vec<&Edge> {
        self.block(b).end.edges()
    }
}

impl End {
    pub fn edges(&self) -> Vec<&Edge> {
        match self {
            End::Jump(e) => vec![e],
            End::If(_, a, b) => vec![a, b],
            End::Switch(_, list, other) => list.iter().map(|x| &x.1).chain(other).collect(),
            _ => vec![],
        }
    }

    pub fn edges_mut(&mut self) -> Vec<&mut Edge> {
        match self {
            End::Jump(e) => vec![e],
            End::If(_, a, b) => vec![a, b],
            End::Switch(_, list, other) => list.iter_mut().map(|x| &mut x.1).chain(other).collect(),
            _ => vec![],
        }
    }

    /// Every value that is used here, those of the edges included. The arguments of a tail call are
    /// in [`Func::calls`].
    pub fn each_mut(&mut self, mut f: impl FnMut(&mut Val)) {
        match self {
            End::If(v, ..) | End::Switch(v, ..) => f(v),
            End::Ret(all) => all.iter_mut().for_each(&mut f),
            End::Lost(v, all) => {
                f(v);
                all.iter_mut().for_each(|x| f(&mut x.1))
            }
            _ => {}
        }
        self.edges_mut().into_iter().flat_map(|e| &mut e.args).for_each(f)
    }

    pub fn each(&self, mut f: impl FnMut(Val)) {
        match self {
            End::If(v, ..) | End::Switch(v, ..) => f(*v),
            End::Ret(all) => all.iter().for_each(|v| f(*v)),
            End::Lost(v, all) => {
                f(*v);
                all.iter().for_each(|x| f(x.1))
            }
            _ => {}
        }
        self.edges().into_iter().flat_map(|e| &e.args).for_each(|v| f(*v))
    }
}
