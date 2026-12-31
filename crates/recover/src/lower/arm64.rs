//! What is particular to 64-bit ARM: its instructions as operations of the core, its registers, and the
//! calling convention of the architecture (AAPCS64).

use super::float;
use super::write::lanes;
use pretend_core::arch::{gpr, vr, Arch};
use pretend_core::cpu::reg::{self, FC, FN, FV, FZ, VECS, ZERO};
use pretend_core::ir::{Flow, Op, Out, Pure, Term, K};
use pretend_core::lift::{Done, Lifter, RAW};
use pretend_core::shade::{of_op, Regset};
use pretend_core::vec::VOp;
use pretend_ssa::{Abi, Part, Spot, Ty};

/// Registers are named by their slots in the core, vector registers with this distance.
pub const VECTORS: u8 = 64;
pub const SLOTS: usize = VECTORS as usize + VECS;
pub const SP: u8 = gpr(31);
pub const LINK: u8 = gpr(30);
/// The registers for the first result.
pub const FIRST: [u8; 2] = [gpr(0), VECTORS + vr(0)];

/// The stack pointer at the entry as a distance of [`pretend_ssa::Op::Stack`], as if the call had put the
/// return address on the stack. Alignment and arguments on the stack then follow the rules for x86.
pub const ENTRY_SP: i64 = 8;

const fn regs(from: u8, to: u8) -> u64 {
    let (mut i, mut all) = (from, 0u64);
    while i <= to {
        all |= 1 << gpr(i);
        i += 1
    }
    all
}

const fn vecs(from: u8, to: u8) -> u64 {
    let (mut i, mut all) = (from, 0u64);
    while i <= to {
        all |= 1 << vr(i);
        i += 1
    }
    all
}

/// The flags and their bits in the register NZCV.
pub const FLAGS: [(u8, u64); 4] = [(FN, 31), (FZ, 30), (FC, 29), (FV, 28)];
pub const FLAG_SET: u64 = 1 << FN | 1 << FZ | 1 << FC | 1 << FV;

/// Everything that a value of the new function can be in.
pub const PLACES: Regset = Regset { r: regs(0, 31) | FLAG_SET, v: vecs(0, 31) };
/// With x8, which has the address for a large result.
pub const ARGS: Regset = Regset { r: regs(0, 8), v: vecs(0, 7) };
pub const RESULTS: Regset = Regset { r: regs(0, 1), v: vecs(0, 3) };
pub const KEPT: Regset = Regset { r: regs(19, 29), v: vecs(8, 15) };
/// Registers that a function may take something in, and those that it may leave something in, against the
/// convention as well. Compilers do that for pieces of code that several functions share.
pub const FREE: Regset = Regset { r: regs(0, 18), v: vecs(0, 7) | vecs(16, 31) };
pub const LEFT: Regset = Regset { r: regs(0, 29), v: vecs(0, 31) };
/// Registers without a certain value after a call. x18 belongs to the platform on most systems and is left out,
/// because code for the others does not use it after a call.
pub const CHANGED: Regset = Regset { r: regs(0, 17) | 1 << LINK | FLAG_SET, v: vecs(0, 7) | vecs(16, 31) };
/// What a system call of Linux or Darwin takes, and what it may change.
pub const ASKS: Regset = Regset { r: regs(0, 8) | 1 << gpr(16), v: 0 };
pub const ANSWERS: Regset = Regset { r: regs(0, 1) | FLAG_SET, v: 0 };
/// The register with the number of a system call, of Linux and of Darwin.
pub const NUMBERS: [u8; 2] = [gpr(8), gpr(16)];

pub fn only(a: Regset, b: Regset) -> Regset {
    Regset { r: a.r & b.r, v: a.v & b.v }
}

pub fn has(s: Regset, slot: u8) -> bool {
    slots(s).any(|r| r == slot)
}

pub fn slots(s: Regset) -> impl Iterator<Item = u8> {
    let of = |mut left: u64, add: u8| {
        std::iter::from_fn(move || {
            let i = left.trailing_zeros() as u8;
            (left != 0).then(|| {
                left &= left - 1;
                i + add
            })
        })
    };
    of(s.r & ((1 << reg::COUNT) - 1), 0).chain(of(s.v & ((1 << VECS) - 1), VECTORS))
}

/// The place of a slot in the new function, nothing for flags and for what is not a register of the program.
pub fn spot(slot: u8) -> Option<Spot> {
    const LAST: u8 = reg::V16 + 15;
    match slot {
        0..=15 => Some(Spot::Reg(slot)),
        reg::G16..=SP => Some(Spot::Reg(slot - reg::G16 + 16)),
        VECTORS.. => match slot - VECTORS {
            v @ 0..=15 => Some(Spot::Vec(v)),
            v @ reg::V16..=LAST => Some(Spot::Vec(v - reg::V16 + 16)),
            _ => None,
        },
        _ => None,
    }
}

pub fn slot(at: Spot) -> Option<u8> {
    match at {
        Spot::Reg(n @ 0..=31) => Some(gpr(n)),
        Spot::Vec(n @ 0..=31) => Some(VECTORS + vr(n)),
        _ => None,
    }
}

pub fn name(slot: u8) -> String {
    match spot(slot) {
        Some(Spot::Reg(31)) => "sp".into(),
        Some(Spot::Reg(n)) => format!("x{n}"),
        Some(Spot::Vec(n)) => format!("v{n}"),
        _ => "a flag".into(),
    }
}

/// The name of a register in the text of instructions.
pub fn name_of(at: Spot) -> String {
    match at {
        Spot::Reg(_) | Spot::Vec(_) => slot(at).map_or_else(|| at.to_string(), name),
        // the distance to the stack pointer at the entry
        Spot::Stack(n) => format!("stack{:+}", n as i64 - ENTRY_SP),
        Spot::Flags => "nzcv".into(),
        _ => at.to_string(),
    }
}

/// Where a function with these parameters takes them from, and where it leaves its result.
pub fn convention(params: &[Ty], ret: Option<Ty>, more: bool) -> Abi {
    let (mut ints, mut vecs, mut words) = (0, 0, 0);
    let mut place = |ty: Ty| {
        let next = if ty.is_int() { &mut ints } else { &mut vecs };
        if *next < 8 {
            *next += 1;
            return if ty.is_int() { Spot::Reg(*next - 1) } else { Spot::Vec(*next - 1) };
        }
        words += 1;
        Spot::Stack(ENTRY_SP as i32 + 8 * (words - 1))
    };
    let params = params.iter().map(|ty| Part { at: place(*ty), ty: *ty }).collect();
    let ret = ret.map(|ty| Part { at: if ty.is_int() { Spot::Reg(0) } else { Spot::Vec(0) }, ty });
    let keeps = slots(KEPT).filter_map(spot).collect();
    Abi { params, rets: ret.into_iter().collect(), keeps, more, ..Abi::default() }
}

/// The type of the values in a slot.
pub fn ty(slot: u8) -> Ty {
    match slot {
        VECTORS.. => Ty::V128,
        FN | FZ | FC | FV => Ty::I1,
        _ => Ty::I64,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// Its operations say everything about it.
    Plain,
    /// It stays an instruction.
    Kept,
    /// With the target if that is constant.
    Call(Option<u64>),
    System,
    Trap,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Then {
    On,
    Jump(u64),
    /// To the first address if this slot is not 0.
    If(u8, u64, u64),
    /// To the address in [`reg::NEXT`], as a return or not.
    Leave(bool),
    /// To one of several addresses that are known, by that address in [`reg::NEXT`].
    Table,
    Stop,
    /// It cannot be part of the new function.
    Open(&'static str),
}

pub struct Ins {
    pub at: u64,
    pub word: u32,
    pub ops: Vec<Op>,
    /// One bit for each operation whose constant is an address that moves with the program.
    pub moves: u64,
    pub kind: Kind,
    /// Takes the place of the operations where they only name a function of the core.
    pub calc: Option<(Ty, float::Calc)>,
    /// The registers that a call may change.
    pub changes: Regset,
    /// Of those, the ones whose value is read after the call.
    pub wants: Regset,
}

impl Ins {
    /// Registers whose old value matters, and those that have a new one afterwards.
    pub fn touch(&self) -> (Regset, Regset) {
        let (mut reads, mut writes) = (Regset::NONE, Regset::NONE);
        if self.kind == Kind::Trap {
            return (reads, writes);
        }
        for o in &self.ops {
            reads = reads.with(reads_of(o).without(writes));
            writes = writes.with(of_op(o).writes)
        }
        if let Some((_, float::Calc::Compare(a, None))) = self.calc {
            // the operation names a second register, which has nothing to do with it
            reads.v = 1 << vr(a)
        }
        let flags = writes.r & FLAG_SET;
        if self.kind == Kind::Kept && flags != 0 && flags != FLAG_SET {
            // the new function has them as one value
            reads.r |= FLAG_SET
        }
        (reads, writes)
    }

    /// Whether other threads, the system or the processor see more of it than its operations show.
    pub fn is_special(&self) -> bool {
        is_special(self.word)
    }
}

pub fn reads_of(o: &Op) -> Regset {
    if o.k != K::V {
        return of_op(o).reads;
    }
    match o.vop() {
        // these name registers that they do not read
        VOp::Fromq => Regset { r: 1 << o.b, v: 0 },
        VOp::Pextrb | VOp::Pextrw | VOp::Pextrd | VOp::Pextrq => Regset { r: 0, v: 1 << o.a },
        VOp::Pinsrb | VOp::Pinsrw | VOp::Pinsrd | VOp::Pinsrq => Regset { r: 1 << o.b, v: 1 << o.a },
        VOp::Xor | VOp::Eqb if o.a == o.b => Regset::NONE,
        _ => of_op(o).reads,
    }
}

fn lift(at: u64, word: u32) -> (Vec<Op>, Done) {
    let Some(f) = Arch::Arm64.family() else { return (vec![], Done::NoRule) };
    let mut raw = [0; RAW];
    raw[..4].copy_from_slice(&word.to_le_bytes());
    let mut l = Lifter { ops: vec![], bits: 64, raw, avx: false, avx512: false, mode: 0, feat: 0, slot: false };
    let (_, done) = (f.one)(&mut l, at, 4);
    (l.ops, done)
}

pub fn decode(at: u64, word: u32) -> (Ins, Then) {
    // a constant that is different at another address is an address itself
    const AWAY: u64 = 1 << 20;
    let (ops, done) = lift(at, word);
    let there = lift(at.wrapping_add(AWAY), word).0;
    let moved = ops.iter().zip(&there).take(64).enumerate().filter(|(_, (a, b))| a.imm != b.imm);
    let moves = moved.fold(0u64, |m, (i, _)| m | 1 << i);
    let next = at.wrapping_add(4);
    let simple = ops.iter().all(plain);
    let calc = float::of(word).filter(|_| matches!(done, Done::Next));
    let (kind, then) = match done {
        _ if calc.is_some() => (Kind::Plain, Then::On),
        Done::Next | Done::Break | Done::Alone => {
            if ops.last().is_some_and(|o| o.k == K::Help) {
                (Kind::Trap, Then::Stop)
            } else if simple && !is_special(word) {
                (Kind::Plain, Then::On)
            } else if ops.iter().any(|o| of_op(o).reads == Regset::ALL) {
                (Kind::Plain, Then::Open("the instruction uses the whole state of the processor"))
            } else if ops.iter().any(|o| of_op(o).writes.r >> SP & 1 != 0) {
                (Kind::Plain, Then::Open("the instruction changes the stack pointer besides something else"))
            } else {
                (Kind::Kept, Then::On)
            }
        }
        Done::End(Term::Out(Out::Syscall, _), _) => (Kind::System, Then::On),
        Done::End(Term::Out(Out::Int(_), _), _) => (Kind::Trap, Then::Stop),
        Done::End(t, f) if simple => match (t, f) {
            // only asks for its own address
            (Term::Jump(to), Flow::Call) if to == next => (Kind::Plain, Then::On),
            (Term::Jump(to), Flow::Call) => (Kind::Call(Some(to)), Then::On),
            (Term::Reg(_), Flow::Call) => (Kind::Call(None), Then::On),
            (Term::Jump(to), _) => (Kind::Plain, Then::Jump(to)),
            (Term::IfReg(_, a, b), _) if a == b => (Kind::Plain, Then::Jump(a)),
            (Term::IfReg(r, a, b), _) => (Kind::Plain, Then::If(r, a, b)),
            (Term::Reg(_), f) => (Kind::Plain, Then::Leave(f == Flow::Ret)),
            _ => (Kind::Plain, Then::Open("the instruction is not supported")),
        },
        _ => (Kind::Plain, Then::Open("the instruction is not supported")),
    };
    (Ins { at, word, ops, moves, kind, calc, changes: CHANGED, wants: Regset::NONE }, then)
}

/// Instructions with a meaning that their operations do not show: exclusive, ordered and atomic accesses,
/// barriers, events and system registers.
fn is_special(w: u32) -> bool {
    let system = w & 0xffc0_0000 == 0xd500_0000;
    let hint = w & 0xffff_f01f == 0xd503_201f;
    // from YIELD to DGH, and from ESB to CLRBHB
    let waits = matches!(w >> 5 & 127, 1..=6 | 16..=23);
    system && !(hint && !waits)
        || w & 0x3f00_0000 == 0x0800_0000
        || w & 0x3f20_0c00 == 0x3820_0000
        || w & 0x3f20_0c00 == 0x1900_0000
}

/// Whether an instruction changes how numbers are rounded, by writing FPCR.
pub fn sets_modes(w: u32) -> bool {
    w & 0xffff_ffe0 == 0xd51b_4400
}

/// Whether an operation has a counterpart in the new function, see [`super::write`].
fn plain(o: &Op) -> bool {
    match o.k {
        K::VLoad | K::VStore => !o.im && matches!(o.c, 1 | 2 | 4 | 8 | 16),
        K::V => o.sz == 16 && lanes::is_known(o.vop()),
        _ if o.fl != 0 => false,
        K::Lea | K::Load | K::Store => !o.im,
        K::Pure => matches!(o.pure(), Pure::Lzcnt | Pure::Tzcnt | Pure::Popcnt),
        K::Bswap => o.sz >= 4,
        K::Is => matches!(o.c, 2..=7 | 12..=15),
        K::Carry | K::Over => o.c == ZERO || ty(o.c) == Ty::I1,
        K::Movi | K::Mov | K::Sext8 | K::Sext16 | K::Sext32 | K::Probe | K::Selz | K::Neg | K::Not => true,
        K::Add | K::Sub | K::Mul | K::MulhU | K::MulhS | K::And | K::Or | K::Xor => true,
        K::Shl | K::Shr | K::Sar | K::Rol | K::Ror | K::DivU | K::DivS | K::RemU | K::RemS => true,
        _ => false,
    }
}
