//! Chooses instructions. Every block is read from its end, so that an instruction is only made for
//! a value that a later one asked for, and a comparison ends up directly before its branch.

use crate::codes::*;
use crate::legal::{pair, Pair};
use crate::mach::{Addr, Arg, Base, Im, Machine, Place, K, M};
use crate::order::{After, Loops};
use crate::stack::{is_near, Stack};
use crate::table::{has_evex, is_mask, Chosen};
use crate::x87::{number, Long};
use crate::Options;
use iced_x86::Code::{self, *};
use pretend_core::code::FxMap;
use pretend_ssa::fold::{bits, signed};
use pretend_ssa::shape::{is_free, Shape};
use pretend_ssa::wide::uses_mode;
use pretend_ssa::{Bb, End, Func, Level, Mem, Op, Part, RegSet, Space, Spot, To, Ty, Val, ENTRY};
use regalloc2::{Block, Operand, OperandConstraint, OperandKind, OperandPos, PReg, PRegSet, RegClass, VReg};
use std::collections::VecDeque;

/// An operand of a new instruction.
#[derive(Clone, Copy, Debug)]
pub enum P {
    Def(VReg, u8),
    /// Written to a register or to its place on the stack.
    DefAny(VReg, u8),
    Use(VReg, u8),
    /// A register or the memory where the value was spilled.
    Any(VReg, u8),
    /// Result in the register of the second value.
    Tied(VReg, VReg, u8),
    Mem(Addr),
    Imm(Im),
    Cl,
    /// The operand before once more.
    Again,
    /// Fixed registers, which the instruction does not name.
    In(VReg, PReg),
    Out(VReg, PReg),
    /// Still there after results were written.
    Late(VReg, PReg),
    Kill(PReg),
    /// The same with a name.
    InArg(VReg, PReg, u8),
    OutArg(VReg, PReg, u8),
    /// A register for the time of the instruction.
    Reserve(VReg, PReg),
    Scratch(VReg, u8),
    HiddenAny(VReg),
    HiddenUse(VReg),
    HiddenDef(VReg),
    /// The same with a name.
    ScratchArg(VReg, u8),
    /// Read after others were written.
    LateUse(VReg),
    /// A register of x87.
    St(u8),
    K0,
    /// The mask of the lanes that are written, and whether the others become 0.
    Masked(VReg, bool),
}

#[derive(Clone, Copy, Debug)]
pub enum Rm {
    Reg(VReg),
    Mem(Addr),
}

impl Rm {
    fn p(self, bytes: u8) -> P {
        match self {
            Rm::Reg(v) => P::Any(v, bytes),
            Rm::Mem(a) => P::Mem(a),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Goal {
    Code(u64),
    Slot(u64),
    /// In the first operand of the instruction.
    Operand,
    /// At the new end of the stack.
    Stack,
}

#[derive(Clone, Debug)]
pub struct Push {
    pub at: i32,
    pub bytes: u8,
    /// Operand, or an immediate.
    pub slot: Option<u8>,
    pub imm: Im,
    /// A number with 80 bits.
    pub mem: Option<Addr>,
    /// The operand is a vector register.
    pub vector: bool,
}

#[derive(Clone, Debug)]
pub struct CallPlan {
    pub to: Goal,
    /// Arguments that are pushed, by distance from the return address.
    pub pushes: Vec<Push>,
    pub loads: Vec<(i32, u8, u8)>,
    /// Where the stack pointer has to be, relative to the entry of the function.
    pub sp: Option<i64>,
    pub pops: u32,
    /// Register that has the stack pointer during a call that may leave it anywhere.
    pub own: Option<u8>,
    /// The flags are an argument or a result.
    pub flags: bool,
    /// An argument or a result needs a whole vector register.
    pub wide: bool,
}

/// Values for registers that the allocator does not know.
#[derive(Default)]
pub struct Special {
    /// Numbers for the stack of x87 with their distance from the top.
    pub long: Vec<(u8, Val)>,
    /// Values for the control registers, that of the vector unit marked.
    control: Vec<(bool, Val)>,
}

#[derive(Clone, Debug)]
pub struct LostPlan {
    pub to: Goal,
    pub sp: i64,
    /// Registers with a value for the original code.
    pub listed: PRegSet,
}

pub const INT: RegClass = RegClass::Int;
pub const VEC: RegClass = RegClass::Float;
pub const MASK: RegClass = RegClass::Vector;
pub const FLAGS: u32 = 0x8d5;
/// The flags that no operation sets and that `pushf` and `popf` of the kernel save: IF, IOPL, NT, AC and ID.
pub const SYSTEM: u32 = 0x24_7200;

pub fn preg(n: u8) -> PReg {
    PReg::new(n as usize, INT)
}

pub fn pvec(n: u8) -> PReg {
    PReg::new(n as usize, VEC)
}

pub fn pmask(n: u8) -> PReg {
    PReg::new(n as usize, MASK)
}

pub fn register(s: Spot) -> Option<PReg> {
    match s {
        Spot::Reg(n) => Some(preg(n)),
        Spot::Vec(n) => Some(pvec(n)),
        Spot::Mask(n) => Some(pmask(n)),
        _ => None,
    }
}

const RAX: u8 = 0;
const RCX: u8 = 1;
const RDX: u8 = 2;
const RBX: u8 = 3;

pub struct Low<'a> {
    pub f: &'a Func,
    pub o: Options,
    pub stack: &'a Stack,
    /// Bytes of an address.
    pub word: u8,
    pub order: Vec<Bb>,
    pub shape: Shape,
    pub live: Vec<bool>,
    uses: Vec<u32>,
    pub home: Vec<Option<Bb>>,
    pub pos: Vec<u32>,
    root: Vec<Val>,
    /// Used only as address, and only as condition.
    address: Vec<bool>,
    condition: Vec<bool>,
    after: After,
    /// Values that live across a call, by their root.
    across: Vec<bool>,
    pub gets: FxMap<Val, Vec<(u32, Val)>>,
    pub need: Vec<bool>,
    pub vreg: Vec<VReg>,
    /// Registers whose value lives across a call.
    far: Vec<bool>,
    span: Vec<u8>,
    /// Bytes of the largest vector.
    pub most: u8,
    /// There are 32 vector registers.
    pub high: bool,
    /// The instruction that is being made knows all of them.
    pub evex: bool,
    pub long: Long,
    /// Registers that callers want back.
    pub keeps: PRegSet,
    /// Registers that change although the allocator does not know them: the first mask, and what only
    /// called functions use.
    pub others: RegSet,

    pub bb: Bb,
    pub cursor: usize,
    barrier: Vec<u32>,
    below: Vec<u32>,
    /// The instruction that is being made has a second copy elsewhere.
    twice: bool,
    /// Registers that need a prefix are not possible.
    pub legacy: bool,
    pub from: u64,
    /// Native instruction whose flags are used directly by what follows.
    pub hold: Option<Val>,
    /// Values between that instruction and the use of its flags, the last one first. They are made before it.
    pub delayed: VecDeque<Val>,
    pub cur: Vec<M>,
    pub slots: Vec<u8>,
    pub code: Vec<Vec<M>>,
    /// Values for the parameters of the next block.
    pub args: Vec<Vec<VReg>>,
    /// Divisions whose result comes from an earlier one.
    joined: Vec<bool>,
    /// Calculated where the value is used.
    pub done: Vec<bool>,
    /// Stack pointers from before new memory that is released later.
    tops: FxMap<Val, VReg>,
    /// The parameters on the stack keep their values until the function ends.
    pub settled: bool,
    pub m: Machine,
    pub calls: Vec<CallPlan>,
    pub lost: Vec<LostPlan>,
    pub natives: Vec<crate::native::Plan>,
    pub data: Vec<([u8; 64], u8)>,
    /// Bytes at the end of the frame for arguments of calls.
    pub out: i64,
    /// Bytes of [`Base::Temp`].
    pub temp: i64,
    pub calls_any: bool,
    /// Values whose places are reported, and where the original function takes its parameters.
    pub wanted: Vec<crate::vars::Wanted>,
    pub param_spots: Vec<Spot>,
}

#[derive(Default, Debug)]
struct Parts {
    base: Option<Val>,
    index: Option<(Val, u8)>,
    disp: i64,
    own: Option<Base>,
    image: Option<u64>,
}

pub type Res<T> = Result<T, String>;

/// New memory with more pages than this is touched in a loop.
const MOST_PROBES: u64 = 4;

/// The sum of distances in an address stays below this, which leaves room for the frame.
const NEAR: u64 = 1 << 30;

/// Whether the instruction for it works on 32 bits and so clears the rest of a 64-bit register.
fn is_clean(op: Op, ty: Ty) -> bool {
    let other = matches!(
        op,
        Op::Param | Op::Con(_) | Op::Undef | Op::Trunc | Op::Get(_) | Op::Call(_) | Op::Native(_) | Op::Store(_)
    );
    ty == Ty::I32 && !other
}

/// Bytes of a value in its register.
fn width(ty: Ty, narrow: bool) -> u8 {
    match ty {
        Ty::V512 => 64,
        Ty::V256 => 32,
        Ty::V128 => 16,
        Ty::I64 if narrow => 16,
        Ty::I64 | Ty::F64 => 8,
        _ => 4,
    }
}

/// Whether an instruction only gives a register another type.
fn is_view(f: &Func, of: Val) -> Option<Val> {
    let Op::Native(n) = f.op(of) else { return None };
    let n = &f.natives[n as usize];
    Chosen::of(n).filter(|c| c.code == Code::INVALID)?;
    n.args.first().copied()
}

impl<'a> Low<'a> {
    pub fn new(f: &'a Func, o: Options, stack: &'a Stack) -> Low<'a> {
        let n = f.insts.len();
        let shape = Shape::of(f);
        let live = crate::legal::live(f, &shape.order);
        let order = crate::order::layout(f, &shape, &Loops::of(f, &shape));
        let (mut home, mut pos) = (vec![None; n], vec![0; n]);
        let mut root: Vec<Val> = (0..n as u32).map(Val).collect();
        let mut uses = vec![0; n];
        let mut places: Vec<Vec<Bb>> = vec![vec![]; n];
        let (mut address, mut condition) = (vec![true; n], vec![true; n]);
        let mut gets: FxMap<Val, Vec<(u32, Val)>> = FxMap::default();
        let mut span = vec![4; n];
        let mut most = 16;
        let narrow = f.bits == 32;
        for b in &shape.order {
            let x = f.block(*b);
            x.params.iter().for_each(|v| home[v.0 as usize] = Some(*b));
            for (i, v) in x.insts.iter().enumerate() {
                let k = v.0 as usize;
                if !live[k] {
                    continue;
                }
                (home[k], pos[k]) = (Some(*b), i as u32);
                let i = f.inst(*v);
                let mut a = i.a[0];
                let same = match i.op {
                    Op::Get(_) => match is_view(f, a) {
                        Some(x) => {
                            a = x;
                            true
                        }
                        None => false,
                    },
                    Op::Put(0) if f.op(a) == Op::Undef && !i.ty.is_int() => {
                        a = i.a[1];
                        !f.ty(a).is_int() || f.ty(a) == Ty::I64 && narrow
                    }
                    Op::Trunc => i.ty != Ty::I1,
                    Op::Zext => i.ty == f.ty(a) || i.ty == Ty::I64 && f.ty(a) == Ty::I32 && is_clean(f.op(a), Ty::I32),
                    Op::Sext => i.ty == f.ty(a),
                    Op::Lane(0) => !i.ty.is_int() || i.ty == Ty::I64 && f.bits == 32,
                    _ => false,
                };
                if same && !is_free(f.op(a)) {
                    root[k] = root[a.0 as usize];
                    continue;
                }
                if let Op::Get(n) = i.op {
                    let of = gets.entry(a).or_default();
                    match of.iter().find(|g| g.0 == n) {
                        Some(g) => root[k] = g.1,
                        None => {
                            of.push((n, *v));
                            (home[k], pos[k]) = (home[a.0 as usize], pos[a.0 as usize])
                        }
                    }
                }
            }
        }
        for (k, i) in f.insts.iter().enumerate() {
            let r = root[k].0 as usize;
            let size = width(i.ty, narrow && !is_mask(f, Val(k as u32)));
            if live[k] {
                most = most.max(size)
            }
            span[r] = span[r].max(size)
        }
        for b in &shape.order {
            let x = f.block(*b);
            for v in x.insts.iter().filter(|v| live[v.0 as usize]) {
                let i = f.inst(*v);
                for (n, a) in f.args(*v).iter().enumerate() {
                    uses[a.0 as usize] += 1;
                    let r = root[a.0 as usize].0 as usize;
                    if places[r].last() != Some(b) {
                        places[r].push(*b)
                    }
                    let at = n == 0 && matches!(i.op, Op::Load(_) | Op::Store(_))
                        || matches!(i.op, Op::Native(k) if matches!(f.natives[k as usize].ins[n], pretend_ssa::Place::Address(_)));
                    address[a.0 as usize] &= at;
                    condition[a.0 as usize] &= n == 0 && i.op == Op::Select
                }
            }
            x.end.each(|a| {
                uses[a.0 as usize] += 1;
                places[root[a.0 as usize].0 as usize].push(*b);
                address[a.0 as usize] = false;
                condition[a.0 as usize] &= matches!(x.end, End::If(..))
            });
            if let End::Tail(c) = x.end {
                for a in &f.calls[c as usize].args {
                    uses[a.0 as usize] += 1;
                    places[root[a.0 as usize].0 as usize].push(*b);
                    (address[a.0 as usize], condition[a.0 as usize]) = (false, false)
                }
            }
        }
        // a sum that is only used by loads and stores through a further constant is an address too
        for b in shape.order.iter().rev() {
            for v in f.block(*b).insts.iter().rev().filter(|v| live[v.0 as usize]) {
                let i = f.inst(*v);
                if i.op == Op::Add && f.con(i.a[1]).is_some() && address[v.0 as usize] && uses[i.a[0].0 as usize] == 1 {
                    address[i.a[0].0 as usize] = true
                }
            }
        }
        // a factor that is only used within addresses is a part of each of them
        let mut within = vec![0; n];
        let sums = (0..n).filter(|k| live[*k] && address[*k] && f.insts[*k].op == Op::Add);
        for a in sums.flat_map(|k| [f.insts[k].a[0], f.insts[k].a[1]]) {
            let s = f.inst(a);
            if s.op == Op::Shl && f.con(s.a[1]).is_some_and(|n| (1..=3).contains(&n)) {
                within[a.0 as usize] += 1
            }
        }
        (0..n).for_each(|k| address[k] |= within[k] > 0 && within[k] == uses[k]);
        let after = After::of(&shape, &places, &home);
        let across = crate::order::across(f, &shape, &after, &root, &home, &pos);
        let (high, count) = (f.level == Level::Avx512 && !narrow, if narrow { 8 } else { 16 });
        let is_known = |s: &Spot| match s {
            Spot::Reg(n) => *n != 4 && *n < count,
            Spot::Vec(n) => *n < count || high,
            _ => f.level == Level::Avx512,
        };
        let results: RegSet = f.abi.rets.iter().map(|p| p.at).collect();
        let mut keeps = PRegSet::empty();
        for r in f.abi.keeps.without(results).spots().filter(is_known).filter_map(register) {
            keeps.add(r)
        }
        Low {
            f,
            o,
            stack,
            word: f.bits as u8 / 8,
            order,
            shape,
            live,
            uses,
            home,
            pos,
            root,
            address,
            condition,
            after,
            across,
            gets,
            need: vec![false; n],
            vreg: vec![VReg::invalid(); n],
            far: vec![],
            span,
            most,
            high,
            evex: false,
            long: Long::default(),
            keeps,
            others: RegSet::default(),
            bb: ENTRY,
            cursor: 0,
            barrier: vec![],
            below: vec![0; n],
            twice: false,
            legacy: false,
            from: 0,
            hold: None,
            delayed: VecDeque::new(),
            cur: vec![],
            slots: vec![],
            code: vec![vec![]; f.blocks.len()],
            args: vec![vec![]; f.blocks.len()],
            joined: vec![false; n],
            done: vec![false; n],
            tops: FxMap::default(),
            settled: false,
            m: Machine {
                vector_words: most as usize / (f.bits as usize / 8),
                mask_words: 64 / f.bits as usize,
                ..Machine::default()
            },
            calls: vec![],
            lost: vec![],
            natives: vec![],
            data: vec![],
            out: 0,
            temp: 0,
            calls_any: false,
            wanted: vec![],
            param_spots: vec![],
        }
    }

    pub fn narrow(&self) -> bool {
        self.word == 4
    }

    pub fn root(&self, v: Val) -> usize {
        self.root[v.0 as usize].0 as usize
    }

    pub fn class(&self, v: Val) -> RegClass {
        let t = self.f.ty(v);
        if t.is_int() && is_mask(self.f, v) {
            MASK
        } else if !t.is_int() || t == Ty::I64 && self.narrow() {
            VEC
        } else {
            INT
        }
    }

    pub fn is_vec(&self, v: Val) -> bool {
        self.class(v) == VEC
    }

    /// Whether the value is used here and nowhere else.
    pub fn is_used_once(&self, v: Val) -> bool {
        let n = v.0 as usize;
        !self.twice && self.uses[n] == 1 && self.home[n] == Some(self.bb)
    }

    pub fn fresh(&mut self, class: RegClass, width: u8) -> VReg {
        self.m.width.push(width);
        self.far.push(false);
        VReg::new(self.m.width.len() - 1, class)
    }

    pub fn temp(&mut self, ty: Ty) -> VReg {
        let size = width(ty, self.narrow());
        let vector = !ty.is_int() || ty == Ty::I64 && self.narrow();
        self.fresh(if vector { VEC } else { INT }, size)
    }

    /// The register that holds a value from its definition on.
    pub fn own(&mut self, v: Val) -> VReg {
        let r = self.root(v);
        if self.vreg[r] == VReg::invalid() {
            let class = self.class(Val(r as u32));
            self.vreg[r] = self.fresh(class, self.span[r]);
            self.far[self.vreg[r].vreg()] = self.across[r]
        }
        self.vreg[r]
    }

    /// The register of a value that was asked for, if there is one.
    pub fn known(&self, v: Val) -> Option<VReg> {
        Some(self.vreg[self.root(v)]).filter(|r| *r != VReg::invalid())
    }

    /// Which registers an operand can have. `legacy` excludes those that need a prefix.
    fn constraint(legacy: bool, narrow: bool, low: bool, v: VReg, bytes: u8, any: bool) -> OperandConstraint {
        if v.class() == INT && (legacy || bytes == 1 && narrow) {
            OperandConstraint::Limit(if bytes == 1 { 4 } else { 8 })
        } else if low && v.class() == VEC {
            OperandConstraint::Limit(16)
        } else if any {
            OperandConstraint::Any
        } else {
            OperandConstraint::Reg
        }
    }

    /// Adds an instruction. `slots` has the number of the operand of each part afterwards.
    pub fn push(&mut self, k: K, parts: &[P]) {
        if parts.iter().any(|p| matches!(p, P::In(v, _) | P::InArg(v, ..) if self.far[v.vreg()])) {
            let legacy = std::mem::take(&mut self.legacy);
            let parts: Vec<P> = parts.iter().map(|p| self.apart(*p)).collect();
            self.legacy = legacy;
            return self.push(k, &parts);
        }
        use {OperandKind as Kind, OperandPos as Pos};
        let first = self.m.ops.len();
        let (legacy, narrow, word) = (self.legacy, self.narrow(), self.word);
        let knows_all = match k {
            K::Plain(c) | K::Copy(c) => !self.high || has_evex(c),
            K::Pick(_) => true,
            _ => !self.high || self.evex,
        };
        let limit = |v, bytes, any| Self::constraint(legacy, narrow, !knows_all, v, bytes, any);
        let mut m = M {
            k,
            args: [Arg::None; 4],
            mem: None,
            imm: Im { n: 0, image: false },
            ops: (first as u32, 0),
            kills: PRegSet::empty(),
            from: self.from,
            mask: None,
        };
        self.slots.clear();
        let mut n = 0;
        for p in parts {
            let slot = (self.m.ops.len() - first) as u8;
            let mut main = slot;
            let mut arg = None;
            let mut add = |v, c, k, at| self.m.ops.push(Operand::new(v, c, k, at));
            let fixed = OperandConstraint::FixedReg;
            match *p {
                P::Def(v, s) => {
                    let c = limit(v, s, false);
                    add(v, c, Kind::Def, Pos::Late);
                    arg = Some(Arg::Slot(slot, s))
                }
                P::DefAny(v, s) => {
                    add(v, OperandConstraint::Any, Kind::Def, Pos::Late);
                    arg = Some(Arg::Slot(slot, s))
                }
                P::Use(v, s) | P::Any(v, s) => {
                    let c = limit(v, s, matches!(p, P::Any(..)));
                    add(v, c, Kind::Use, Pos::Early);
                    arg = Some(Arg::Slot(slot, s))
                }
                P::Tied(d, v, s) => {
                    let c = limit(v, s, false);
                    add(v, c, Kind::Use, Pos::Early);
                    add(d, OperandConstraint::Reuse(slot as usize), Kind::Def, Pos::Late);
                    main = slot + 1;
                    arg = Some(Arg::Slot(main, s))
                }
                P::Mem(mut a) => {
                    if let Base::Reg(v) | Base::StartTable(v, _) = a.base {
                        let c = limit(v, word, false);
                        self.m.ops.push(Operand::new(v, c, Kind::Use, Pos::Early));
                        a.slots[0] = slot
                    }
                    if let Some((v, _)) = a.index {
                        a.slots[1] = (self.m.ops.len() - first) as u8;
                        let c = limit(v, word, false);
                        self.m.ops.push(Operand::new(v, c, Kind::Use, Pos::Early))
                    }
                    m.mem = Some(a);
                    arg = Some(Arg::Mem)
                }
                P::Imm(i) => {
                    m.imm = i;
                    arg = Some(Arg::Imm)
                }
                P::Cl => arg = Some(Arg::Cl),
                P::Again => arg = Some(m.args[n - 1]),
                P::In(v, r) => add(v, fixed(r), Kind::Use, Pos::Early),
                P::Out(v, r) => add(v, fixed(r), Kind::Def, Pos::Late),
                P::Late(v, r) => add(v, fixed(r), Kind::Use, Pos::Late),
                P::InArg(v, r, s) => {
                    add(v, fixed(r), Kind::Use, Pos::Early);
                    arg = Some(Arg::Slot(slot, s))
                }
                P::OutArg(v, r, s) => {
                    add(v, fixed(r), Kind::Def, Pos::Late);
                    arg = Some(Arg::Slot(slot, s))
                }
                P::Kill(r) => m.kills.add(r),
                P::Reserve(v, r) => add(v, fixed(r), Kind::Def, Pos::Early),
                P::Scratch(v, s) => {
                    let c = limit(v, s, false);
                    add(v, c, Kind::Def, Pos::Early)
                }
                P::ScratchArg(v, s) => {
                    let c = limit(v, s, false);
                    add(v, c, Kind::Def, Pos::Early);
                    arg = Some(Arg::Slot(slot, s))
                }
                P::LateUse(v) => {
                    add(v, OperandConstraint::Reg, Kind::Use, Pos::Late);
                    arg = Some(Arg::Slot(slot, word))
                }
                P::St(n) => arg = Some(Arg::St(n)),
                P::K0 => arg = Some(Arg::K0),
                P::Masked(v, zero) => {
                    add(v, OperandConstraint::Reg, Kind::Use, Pos::Early);
                    m.mask = Some((slot, zero))
                }
                P::HiddenAny(v) => add(v, OperandConstraint::Any, Kind::Use, Pos::Early),
                P::HiddenUse(v) => add(v, OperandConstraint::Reg, Kind::Use, Pos::Early),
                P::HiddenDef(v) => add(v, OperandConstraint::Reg, Kind::Def, Pos::Late),
            }
            if let Some(a) = arg {
                if n < 4 {
                    m.args[n] = a
                }
                n += 1
            }
            self.slots.push(main)
        }
        m.ops.1 = self.m.ops.len() as u32;
        self.cur.push(m)
    }

    /// The part with a copy of a value that should not be bound to a certain register.
    fn apart(&mut self, p: P) -> P {
        let mut copy = |v: VReg| {
            if !self.far[v.vreg()] {
                return v;
            }
            let t = self.fresh(v.class(), self.m.width[v.vreg()]);
            self.copy(t, v);
            t
        };
        match p {
            P::In(v, r) => P::In(copy(v), r),
            P::InArg(v, r, s) => P::InArg(copy(v), r, s),
            p => p,
        }
    }

    /// The register that the instruction writes for a value, and whether it is copied afterwards.
    fn raw(&mut self, d: VReg, ty: Ty) -> VReg {
        match (ty, self.far[d.vreg()]) {
            (Ty::I1, _) => self.temp(Ty::I32),
            (_, true) => self.fresh(d.class(), self.m.width[d.vreg()]),
            _ => d,
        }
    }

    /// Takes a value from the register where an instruction left it.
    fn take(&mut self, d: VReg, raw: VReg, ty: Ty) {
        match ty {
            Ty::I1 => self.op(AND.imm8[2], &[P::Tied(d, raw, 4), Self::imm(1)]),
            _ => {
                let n = self.m.width[d.vreg()];
                self.push(K::Copy(Self::copy_code(d.class(), n)), &[P::DefAny(d, n), P::Use(raw, n)])
            }
        }
    }

    pub fn op(&mut self, c: Code, parts: &[P]) {
        self.push(K::Plain(c), parts)
    }

    pub fn imm(n: i64) -> P {
        P::Imm(Im { n, image: false })
    }

    /// The value as immediate of an instruction on this many bytes.
    fn im(&self, v: Val, bytes: u8) -> Option<Im> {
        let i = self.f.inst(v);
        match i.op {
            Op::Con(n) => {
                let n = if i.ty == Ty::I1 { n as i64 } else { signed(n, i.ty) };
                (bytes < 8 || i32::try_from(n).is_ok()).then_some(Im { n, image: false })
            }
            Op::Undef if i.ty.is_int() => Some(Im { n: 0, image: false }),
            Op::Image(a) if self.narrow() && bytes == 4 => Some(Im { n: a as i64, image: true }),
            _ => None,
        }
    }

    pub fn number(&mut self, d: VReg, n: u64) {
        if n == 0 {
            self.op(XOR.reg[2], &[P::Def(d, 4), P::Again])
        } else if n <= u32::MAX as u64 {
            self.op(Mov_r32_imm32, &[P::Def(d, 4), Self::imm(n as u32 as i32 as i64)])
        } else if i32::try_from(n as i64).is_ok() {
            self.op(Mov_rm64_imm32, &[P::Def(d, 8), Self::imm(n as i64)])
        } else {
            self.op(Mov_r64_imm64, &[P::Def(d, 8), Self::imm(n as i64)])
        }
    }

    /// Makes a value that needs no place of its own.
    fn free(&mut self, v: Val, d: VReg) {
        let i = *self.f.inst(v);
        let lea = LEA[if self.narrow() { 2 } else { 3 }];
        match i.op {
            Op::Con(n) if self.is_vec(v) => {
                let mut b = [0; 64];
                b[..8].copy_from_slice(&n.to_le_bytes());
                self.constant(d, Ty::V128, b)
            }
            Op::Con(n) => self.number(d, n),
            Op::Undef if self.is_vec(v) => self.constant(d, i.ty, [0; 64]),
            Op::Real(_) => self.constant(d, i.ty, self.constant_bytes(v)),
            Op::Undef => self.number(d, 0),
            Op::Stack(n) if !is_near(n) => self.far(d, Addr::of(Base::Above, 0), n),
            Op::Image(a) if !self.is_close(a) => {
                // the function itself may get another place, the image keeps its start
                let near = if self.o.base != 0 { self.o.base } else { self.f.at };
                self.far(d, Addr::of(Base::Image(near), 0), a.wrapping_sub(near) as i64)
            }
            Op::Stack(n) => self.op(lea, &[P::Def(d, self.word), P::Mem(Stack::slot(n))]),
            Op::Image(a) if self.narrow() => {
                self.op(Mov_r32_imm32, &[P::Def(d, 4), P::Imm(Im { n: a as i64, image: true })])
            }
            Op::Image(a) => self.op(lea, &[P::Def(d, 8), P::Mem(Addr::of(Base::Image(a), 0))]),
            Op::Wide(n) => self.constant(d, i.ty, self.f.wide[n as usize]),
            _ => {}
        }
    }

    /// An address plus a number that does not fit into an instruction.
    fn far(&mut self, d: VReg, a: Addr, n: i64) {
        let word = self.word;
        let k = word.trailing_zeros() as usize;
        let (t, u) = (self.fresh(INT, word), self.fresh(INT, word));
        self.op(LEA[k], &[P::Def(t, word), P::Mem(a)]);
        self.number(u, n as u64 & self.f.word().mask());
        let sum = Addr { index: Some((u, 1)), ..Addr::of(Base::Reg(t), 0) };
        self.op(LEA[k], &[P::Def(d, word), P::Mem(sum)])
    }

    /// Whether an instruction of the new code reaches the address from where it stands.
    fn is_close(&self, a: u64) -> bool {
        self.narrow() || self.f.at == 0 || (a.wrapping_sub(self.f.at) as i64).unsigned_abs() < 1 << 30
    }

    fn constant(&mut self, d: VReg, ty: Ty, mut b: [u8; 64]) {
        let size = if ty.is_int() { 16 } else { ty.bytes() as usize };
        b[size..].fill(0);
        if b == [0; 64] {
            // the rest of a longer register becomes 0 too
            return self.op(Xorps_xmm_xmmm128, &[P::Def(d, 16), P::Again]);
        }
        if b[..size].iter().all(|b| *b == 0xff) {
            match size {
                16 => return self.op(Pcmpeqd_xmm_xmmm128, &[P::Def(d, 16), P::Again]),
                32 if self.f.level >= Level::Avx2 => {
                    return self.op(VEX_Vpcmpeqd_ymm_ymm_ymmm256, &[P::Def(d, 32), P::Again, P::Again])
                }
                64 => {
                    let c = EVEX_Vpternlogd_zmm_k1z_zmm_zmmm512b32_imm8;
                    return self.op(c, &[P::Def(d, 64), P::Again, P::Again, Self::imm(0xff)]);
                }
                _ => {}
            }
        }
        let at = P::Mem(Addr::of(Base::Data(self.datum(b, size as u8)), 0));
        self.load_vector(d, size as u8, at)
    }

    /// The number of a constant in the data of the function.
    pub fn datum(&mut self, b: [u8; 64], size: u8) -> u32 {
        let n = self.data.iter().position(|x| x.0 == b && x.1 == size).unwrap_or_else(|| {
            self.data.push((b, size));
            self.data.len() - 1
        });
        n as u32
    }

    fn is_free(&self, v: Val) -> bool {
        let op = self.f.op(v);
        is_free(op) || matches!(op, Op::Wide(_) | Op::Real(_))
    }

    /// A register with the value.
    pub fn reg(&mut self, v: Val) -> VReg {
        if self.is_free(v) {
            let t = self.temp(self.f.ty(v));
            self.free(v, t);
            return t;
        }
        let r = self.root(v);
        if self.is_free(Val(r as u32)) {
            // a part of a constant that was not folded
            return self.reg(Val(r as u32));
        }
        self.need[r] = true;
        self.below[r] = self.bb.0 + 1;
        self.own(v)
    }

    /// Whether the register of the value is free after the current instruction.
    pub fn dies(&self, v: Val) -> bool {
        let r = self.root(v);
        self.is_free(v) || self.below[r] != self.bb.0 + 1 && !self.after.has(self.bb, Val(r as u32))
    }

    /// Whether the load can become a part of the current instruction.
    pub fn foldable(&self, v: Val, bytes: u8) -> bool {
        let (i, n) = (self.f.inst(v), v.0 as usize);
        matches!(i.op, Op::Load(m) if !m.hard)
            && i.ty != Ty::I1
            && i.ty.bytes() == bytes as u32
            && !self.twice
            && self.uses[n] == 1
            && self.home[n] == Some(self.bb)
            && self.is_quiet(v)
    }

    /// Whether nothing between the instruction and the current one has an effect.
    pub fn is_quiet(&self, v: Val) -> bool {
        let at = self.pos[v.0 as usize] as usize;
        at < self.cursor && self.barrier[at + 1] == self.barrier[self.cursor]
    }

    fn rm(&mut self, v: Val, bytes: u8) -> Rm {
        if self.foldable(v, bytes) {
            let Op::Load(m) = self.f.op(v) else { unreachable!() };
            return Rm::Mem(self.addr(self.f.inst(v).a[0], m.space));
        }
        Rm::Reg(self.reg(v))
    }

    fn is_open(&self, v: Val) -> bool {
        self.uses[v.0 as usize] == 1 || self.address[v.0 as usize]
    }

    /// Takes constants off a sum. Nothing remains if it ends in the stack or the image.
    fn peel(&self, mut v: Val, p: &mut Parts, scale: i64, mut open: bool) -> Option<Val> {
        loop {
            let i = self.f.inst(v);
            let more = match i.op {
                Op::Stack(n) if scale == 1 && p.own.is_none() && p.image.is_none() => {
                    if !is_near(n) || p.disp.unsigned_abs() >= NEAR {
                        return Some(v);
                    }
                    p.own = Some(Stack::slot(n).base);
                    p.disp += n;
                    return None;
                }
                Op::Image(a) if scale == 1 && p.own.is_none() && p.image.is_none() && self.is_close(a) => {
                    p.image = Some(a);
                    return None;
                }
                Op::Con(n) => signed(n, i.ty),
                Op::Add | Op::Sub if open || self.is_open(v) || !self.dies(i.a[0]) => match self.f.con(i.a[1]) {
                    Some(n) if i.op == Op::Add => signed(n, i.ty),
                    Some(n) => signed(n, i.ty).wrapping_neg(),
                    None => return Some(v),
                },
                _ => return Some(v),
            };
            let sum = more.checked_mul(scale).and_then(|n| p.disp.checked_add(n));
            let whole = scale == 1 && p.own.is_none();
            match sum.filter(|n| n.unsigned_abs() < NEAR || whole && i32::try_from(*n).is_ok()) {
                Some(n) => p.disp = n,
                None => return Some(v),
            }
            if matches!(i.op, Op::Con(_)) {
                return None;
            }
            (v, open) = (i.a[0], false)
        }
    }

    fn scaled(&self, v: Val) -> Option<(Val, u8)> {
        let i = self.f.inst(v);
        let k = self.f.con(i.a.get(1).copied().filter(|a| *a != Val::NONE && i.op.count() == 2)?)?;
        match (i.op, k) {
            _ if !self.is_open(v) => None,
            (Op::Shl, 1..=3) => Some((i.a[0], 1 << k)),
            (Op::Mul, 2 | 4 | 8) => Some((i.a[0], k as u8)),
            _ => None,
        }
    }

    /// The value as sum that an address can express. `top` if the sum itself is to be made.
    fn parts(&self, v: Val, top: bool) -> Parts {
        let mut p = Parts::default();
        let Some(r) = self.peel(v, &mut p, 1, top) else { return p };
        let i = self.f.inst(r);
        let index = |p: &mut Parts, (z, s): (Val, u8)| {
            if let Some(z) = self.peel(z, p, s as i64, false) {
                p.index = Some((z, s))
            }
        };
        if i.op == Op::Add && (self.is_open(r) || top && r == v) {
            let (mut x, mut y) = (i.a[0], i.a[1]);
            if self.scaled(x).is_some() && self.scaled(y).is_none() {
                std::mem::swap(&mut x, &mut y)
            }
            match self.scaled(y) {
                Some(s) => index(&mut p, s),
                None => index(&mut p, (y, 1)),
            }
            let base = self.peel(x, &mut p, 1, false);
            p.base = base;
            if p.base.is_none() && matches!(p.index, Some((_, 1))) {
                p.base = p.index.take().map(|x| x.0)
            }
        } else if let Some(s) = self.scaled(r) {
            index(&mut p, s)
        } else {
            p.base = Some(r)
        }
        p
    }

    pub fn addr(&mut self, v: Val, space: Space) -> Addr {
        let p = self.parts(v, false);
        let mut a = self.place(p);
        a.space = space;
        a
    }

    fn place(&mut self, p: Parts) -> Addr {
        let mut a = Addr::of(Base::None, p.disp);
        let index = p.index.map(|(v, s)| (self.reg(v), s));
        let base = p.base.map(|v| self.reg(v));
        a.index = index;
        if let Some(b) = base {
            a.base = Base::Reg(b)
        }
        let lea = LEA[if self.narrow() { 2 } else { 3 }];
        if let Some(own) = p.own {
            a.base = own;
            if let (Some(b), None) = (base, index) {
                a.index = Some((b, 1))
            } else if let Some(b) = base {
                let t = self.fresh(INT, self.word);
                a.index = Some((b, 1));
                self.op(lea, &[P::Def(t, self.word), P::Mem(a)]);
                a = Addr { index, ..Addr::of(Base::Reg(t), 0) }
            }
        } else if let Some(i) = p.image {
            let sum = i.wrapping_add(p.disp as u64);
            let (i, rest) = if self.is_close(sum) { (sum, 0) } else { (i, p.disp) };
            if self.narrow() {
                // both a register and the address of the image fit into one operand here
                a.base = Base::Image(i & u32::MAX as u64);
                a.disp = 0;
                if let Some(b) = base {
                    match index {
                        None => a.index = Some((b, 1)),
                        Some(_) => {
                            let t = self.fresh(INT, 4);
                            a.index = Some((b, 1));
                            self.op(lea, &[P::Def(t, 4), P::Mem(a)]);
                            a = Addr { index, ..Addr::of(Base::Reg(t), 0) }
                        }
                    }
                }
            } else if base.is_none() && index.is_none() && rest == 0 {
                a = Addr::of(Base::Image(i), 0)
            } else {
                let t = self.fresh(INT, 8);
                self.op(lea, &[P::Def(t, 8), P::Mem(Addr::of(Base::Image(i), 0))]);
                a.disp = rest;
                a.base = Base::Reg(t);
                match (base, index) {
                    (Some(b), None) => a.index = Some((b, 1)),
                    (Some(b), Some(_)) => {
                        let u = self.fresh(INT, 8);
                        let sum = Addr { index: Some((b, 1)), ..Addr::of(Base::Reg(t), 0) };
                        self.op(lea, &[P::Def(u, 8), P::Mem(sum)]);
                        a.base = Base::Reg(u)
                    }
                    _ => {}
                }
            }
        } else if let (None, Some((i, 2))) = (base, index) {
            a.base = Base::Reg(i);
            a.index = Some((i, 1))
        }
        a
    }

    fn copy_code(class: RegClass, width: u8) -> Code {
        match (class, width) {
            (INT, 8) => Mov_r64_rm64,
            (INT, _) => Mov_r32_rm32,
            (MASK, _) => VEX_Kmovq_kr_km64,
            (_, 64) => EVEX_Vmovaps_zmm_k1z_zmmm512,
            (_, 32) => VEX_Vmovaps_ymm_ymmm256,
            _ => Movaps_xmm_xmmm128,
        }
    }

    pub fn copy(&mut self, d: VReg, v: VReg) {
        let n = self.m.width[d.vreg()];
        self.push(K::Copy(Self::copy_code(d.class(), n)), &[P::Def(d, n), P::Any(v, n)])
    }

    /// Lowers the whole function.
    pub fn run(&mut self) -> Res<()> {
        self.measure();
        for b in self.shape.order.clone().into_iter().rev() {
            self.block(b)?
        }
        Ok(())
    }

    /// Puts all blocks in the order of the finished code into the form for the allocator.
    pub fn finish(&mut self) {
        let mut place = vec![Block::new(0); self.f.blocks.len()];
        self.order.iter().enumerate().for_each(|(i, b)| place[b.0 as usize] = Block::new(i));
        let to = |b: &Bb| place[b.0 as usize];
        for b in self.order.clone() {
            let n = b.0 as usize;
            let from = self.m.insts.len() as u32;
            self.m.insts.append(&mut self.code[n]);
            let x = self.f.block(b);
            let is_param = |p: &Val| b != ENTRY && self.live[p.0 as usize] && !self.is_long(*p);
            let params: Vec<Val> = x.params.iter().copied().filter(is_param).collect();
            let params = params.into_iter().map(|p| self.own(p)).collect();
            let next = crate::order::unique(&x.end).iter().map(|e| to(&e.1.to)).collect();
            self.m.blocks.push(Place {
                insts: (from, self.m.insts.len() as u32),
                next,
                before: self.shape.before[n].iter().map(to).collect(),
                params,
                args: std::mem::take(&mut self.args[n]),
            })
        }
    }

    fn flush(&mut self, out: &mut Vec<M>) {
        out.extend(self.cur.drain(..).rev())
    }

    fn block(&mut self, b: Bb) -> Res<()> {
        let x = self.f.block(b);
        self.bb = b;
        self.barrier.clear();
        self.barrier.push(0);
        let mut n = 0;
        for v in &x.insts {
            let e = self.f.effects(*v);
            // operations that only depend on the control registers can change places with each other
            let depends = match self.f.op(*v) {
                Op::Native(n) => Chosen::of(&self.f.natives[n as usize]).is_some_and(|c| c.code != Ldmxcsr_m32),
                op => uses_mode(op),
            };
            n += (self.live[v.0 as usize] && (e.writes || e.state && !depends || e.stops)) as u32;
            self.barrier.push(n)
        }
        let mut out = vec![];
        self.cursor = x.insts.len();
        self.from = x.insts.iter().rev().map(|v| self.f.inst(*v).from).find(|a| *a != 0).unwrap_or(0);
        self.end(&x.end)?;
        self.flush(&mut out);
        for (i, v) in x.insts.iter().enumerate().rev() {
            self.cursor = i;
            self.from = self.f.inst(*v).from;
            if self.hold.is_some() && self.hold != Some(*v) && !self.is_from_hold(*v) {
                self.delayed.push_back(*v);
                continue;
            }
            self.maybe(*v)?;
            self.flush(&mut out);
            if self.hold == Some(*v) {
                self.hold = None;
                self.catch_up(&mut out)?
            }
        }
        if b == ENTRY {
            self.from = 0;
            self.entry()?;
            self.flush(&mut out)
        }
        out.reverse();
        self.code[b.0 as usize] = out;
        Ok(())
    }

    /// Makes the delayed values. One of them can use the flags of an earlier instruction, and then the
    /// rest has to stay out of the way of those too.
    fn catch_up(&mut self, out: &mut Vec<M>) -> Res<()> {
        let mut rest = VecDeque::new();
        while let Some(v) = self.delayed.pop_front() {
            if self.hold.is_some() && !self.is_from_hold(v) {
                rest.push_back(v);
                continue;
            }
            self.from = self.f.inst(v).from;
            self.maybe(v)?;
            self.flush(out)
        }
        self.delayed = rest;
        Ok(())
    }

    fn maybe(&mut self, v: Val) -> Res<()> {
        let n = v.0 as usize;
        if !self.live[n] || self.is_free(v) || self.root(v) != n || matches!(self.f.op(v), Op::Get(_)) {
            return Ok(());
        }
        let results = self.gets.get(&v).is_some_and(|g| g.iter().any(|g| self.need[g.1 .0 as usize]));
        if self.need[n] || results || self.hold == Some(v) || !self.f.may_drop(v) && !self.done[n] {
            self.inst(v)?
        }
        Ok(())
    }

    fn entry(&mut self) -> Res<()> {
        let mut parts = vec![];
        let mut later = vec![];
        let mut controls = vec![];
        for (p, v) in self.f.abi.params.iter().zip(&self.f.block(ENTRY).params) {
            if self.is_long(*v) || !self.need[self.root(*v)] {
                continue;
            }
            let d = self.own(*v);
            let raw = self.raw(d, p.ty);
            match p.at {
                Spot::Flags => later.push((raw, None, p.ty)),
                Spot::Mask(0) => controls.push((raw, p.at)),
                Spot::Control | Spot::Mxcsr => controls.push((raw, p.at)),
                _ => parts.push(P::Out(raw, self.fixed(p.at)?)),
            }
            if raw != d {
                later.push((d, Some(raw), p.ty))
            }
        }
        self.push(K::Entry, &parts);
        for (d, at) in controls {
            self.special_out(d, at)
        }
        self.long_entry();
        // nothing may change the flags before they are read
        later.sort_by_key(|x| x.1.is_some());
        for (d, raw, ty) in later {
            match raw {
                Some(raw) => self.take(d, raw, ty),
                None => self.flags_out(d),
            }
        }
        Ok(())
    }

    /// Reads a register that the allocator does not know.
    pub fn special_out(&mut self, d: VReg, at: Spot) {
        match at {
            Spot::Mask(_) => self.op(VEX_Kmovq_kr_km64, &[P::Def(d, 8), P::K0]),
            Spot::Status => {
                let t = self.temp(Ty::I32);
                self.op(Fnstsw_AX, &[P::OutArg(t, preg(RAX), 2)]);
                self.op(Movzx_r32_rm16, &[P::Def(d, 4), P::Use(t, 2)])
            }
            _ => self.read_control(d, at == Spot::Mxcsr),
        }
    }

    /// Writes a register that the allocator does not know, or keeps a value of x87 for later.
    pub fn special_in(&mut self, at: Spot, v: Val, to: &mut Special) -> bool {
        match at {
            Spot::St(n) => to.long.push((n, v)),
            Spot::Mask(0) => {
                self.others.add(at);
                let r = self.reg(v);
                self.op(VEX_Kmovq_kr_km64, &[P::K0, P::Use(r, 8)])
            }
            Spot::Control | Spot::Mxcsr => {
                // the register still has the value that it had at the entry
                let params = &self.f.block(ENTRY).params;
                let same = params.iter().zip(&self.f.abi.params).any(|(p, a)| *p == v && a.at == at);
                if self.f.modes || !same {
                    to.control.push((at == Spot::Mxcsr, v))
                }
            }
            _ => return false,
        }
        true
    }

    /// Sets the control registers last, because they change what is calculated on the way.
    pub fn write_special(&mut self, all: Special) {
        let ready: Vec<(bool, Addr)> = all.control.iter().map(|x| (x.0, self.control_place(x.1))).collect();
        self.fill(&all.long);
        for (vector, a) in ready {
            self.op(if vector { Ldmxcsr_m32 } else { Fldcw_m2byte }, &[P::Mem(a)])
        }
    }

    pub fn flags_out(&mut self, d: VReg) {
        let t = self.temp(Ty::I32);
        self.push(K::FlagsOut, &[P::Def(t, self.word)]);
        self.op(AND.imm[2], &[P::Tied(d, t, 4), Self::imm(FLAGS as i64)])
    }

    /// Sets those of the flags that matter.
    pub fn flags_in(&mut self, v: Val, matter: u32) {
        let r = self.reg(v);
        if matter & FLAGS == 1 {
            return self.op(BT_IMM[2], &[P::Any(r, 4), Self::imm(0)]);
        }
        let t = self.temp(Ty::I32);
        self.push(K::FlagsIn(matter), &[P::In(r, preg(RAX)), P::Scratch(t, 1), P::Kill(preg(RAX))])
    }

    pub fn fixed(&self, s: Spot) -> Res<PReg> {
        let most = if self.narrow() { 8 } else { 16 };
        let vectors = if self.high { 32 } else { most };
        match s {
            Spot::Reg(4) => Err("the stack pointer is used as an ordinary register".into()),
            Spot::Reg(n) if n < most => Ok(preg(n)),
            Spot::Vec(n) if n < vectors => Ok(pvec(n)),
            Spot::Mask(n @ 1..=7) if self.f.level == Level::Avx512 => Ok(pmask(n)),
            _ => Err(format!("{s} is no register here")),
        }
    }

    fn end(&mut self, end: &End) -> Res<()> {
        match end {
            End::Open => return Err("a block has no end".into()),
            End::Jump(e) => {
                let params = &self.f.block(e.to).params;
                let live = params.iter().copied().zip(e.args.iter().copied()).filter(|x| self.live[x.0 .0 as usize]);
                let (long, args): (Vec<(Val, Val)>, Vec<(Val, Val)>) = live.partition(|x| self.is_long(x.0));
                self.long_edge(long);
                let args = args.into_iter().map(|x| self.reg(x.1)).collect();
                self.push(K::Jump(e.to), &[]);
                self.args[self.bb.0 as usize] = args
            }
            End::If(c, x, y) => {
                let cc = self.cond(*c);
                self.push(K::If(cc, x.to, y.to), &[])
            }
            End::Switch(v, ..) => self.table(*v),
            End::Ret(all) => {
                let (mut parts, mut special) = (vec![], Special::default());
                let mut flags = None;
                for (p, v) in self.f.abi.rets.iter().zip(all) {
                    match p.at {
                        Spot::Stack(n) => self.store_to(Addr::of(Base::Above, n as i64), *v),
                        Spot::Flags => flags = Some(*v),
                        s if self.special_in(s, *v, &mut special) => {}
                        s => {
                            let r = self.reg(*v);
                            parts.push(P::In(r, self.fixed(s)?))
                        }
                    }
                }
                self.write_special(special);
                if let Some(v) = flags {
                    self.flags_in(v, FLAGS);
                    parts.push(Self::imm(1))
                }
                self.push(K::Ret, &parts)
            }
            End::Stop => self.push(K::Stop, &[]),
            End::Tail(n) => self.tail(*n)?,
            End::Lost(to, all) => self.leave(*to, all)?,
        }
        Ok(())
    }

    fn table(&mut self, v: Val) {
        let b = self.bb;
        let r = self.reg(v);
        let at = |base, index| Addr { index, ..Addr::of(base, 0) };
        if self.narrow() {
            return self.push(K::Table(b), &[P::Mem(at(Base::Table(b), Some((r, 4))))]);
        }
        let (start, t, u) = (self.temp(Ty::I64), self.temp(Ty::I64), self.temp(Ty::I64));
        if self.o.windows && self.o.base != 0 {
            self.op(Lea_r64_m, &[P::Def(start, 8), P::Mem(at(Base::Start, None))]);
            self.op(Mov_r32_rm32, &[P::Def(t, 4), P::Mem(at(Base::StartTable(start, b), Some((r, 4))))])
        } else {
            self.op(Lea_r64_m, &[P::Def(start, 8), P::Mem(at(Base::Table(b), None))]);
            self.op(Movsxd_r64_rm32, &[P::Def(t, 8), P::Mem(at(Base::Reg(start), Some((r, 4))))])
        }
        self.op(ADD.reg[3], &[P::Tied(u, t, 8), P::Any(start, 8)]);
        self.push(K::Table(b), &[P::Use(u, 8)])
    }

    pub fn store_to(&mut self, a: Addr, v: Val) {
        let ty = self.f.ty(v);
        if self.store_long(a, v) {
            return;
        }
        if self.is_vec(v) {
            if let (Op::Real(n), true) = (self.f.op(v), ty == Ty::F32) {
                return self.op(MOV_IMM[2], &[P::Mem(a), Self::imm(n as u32 as i32 as i64)]);
            }
            let r = self.reg(v);
            return self.store_vector(P::Mem(a), r, ty.bytes() as u8);
        }
        let s = ty.bytes() as u8;
        let k = s.trailing_zeros() as usize;
        match self.im(v, s) {
            Some(i) => self.op(MOV_IMM[k], &[P::Mem(a), P::Imm(i)]),
            None => {
                let r = self.reg(v);
                self.op(MOV_MEM[k], &[P::Mem(a), P::Use(r, s)])
            }
        }
    }

    pub fn load_from(&mut self, d: VReg, ty: Ty, a: Addr) {
        if d.class() == VEC {
            return self.load_vector(d, ty.bytes() as u8, P::Mem(a));
        }
        let (c, s) = match ty {
            Ty::I64 => (Mov_r64_rm64, 8),
            Ty::I32 => (Mov_r32_rm32, 4),
            Ty::I16 => (Movzx_r32_rm16, 4),
            _ => (Movzx_r32_rm8, 4),
        };
        if ty == Ty::I1 {
            let t = self.temp(Ty::I32);
            self.op(c, &[P::Def(t, s), P::Mem(a)]);
            return self.op(AND.imm8[2], &[P::Tied(d, t, 4), Self::imm(1)]);
        }
        self.op(c, &[P::Def(d, s), P::Mem(a)])
    }

    fn goal(&mut self, to: To, args: &[Val]) -> (Goal, Option<Val>) {
        match to {
            To::Code(a) => (Goal::Code(a), None),
            To::Import(a) => (Goal::Slot(a), None),
            To::Value => match self.f.op(args[0]) {
                Op::Image(a) if self.is_close(a) => (Goal::Code(a), None),
                _ => (Goal::Operand, Some(args[0])),
            },
        }
    }

    fn call(&mut self, v: Val, n: u32) -> Res<()> {
        let c = &self.f.calls[n as usize];
        self.calls_any = true;
        let (to, value) = self.goal(c.to, &c.args);
        let args = &c.args[(c.to == To::Value) as usize..];
        let exact = self.stack.sp(c);
        let word = self.word as i64;
        let wide = c.abi.params.iter().chain(&c.abi.rets).any(|p| matches!(p.at, Spot::Vec(_)) && p.ty.bytes() > 16);
        let mut plan =
            CallPlan { to, pushes: vec![], loads: vec![], sp: exact, pops: c.abi.pops, own: None, flags: false, wide };
        // target, pushed arguments and fixed registers, in this order
        let mut parts = vec![];
        if let Some(v) = value {
            parts.push(if exact.is_none() && !self.narrow() {
                self.rm(v, self.word).p(self.word)
            } else {
                P::Any(self.reg(v), self.word)
            })
        }
        let mut pushed = vec![];
        let mut flags = None;
        let mut fixed = vec![];
        let mut special = Special::default();
        for (p, a) in c.abi.params.iter().zip(args) {
            match p.at {
                Spot::Stack(at) => {
                    let off = at as i64 - word;
                    if off < 0 || off > 1 << 20 {
                        return Err(format!("an argument at {}", p.at));
                    }
                    if let Some(sp) = exact {
                        self.store_to(Addr::of(Base::Own, sp + off), *a)
                    } else if self.narrow() {
                        let size = p.ty.bytes().max(4) as u8;
                        let zero = Im { n: 0, image: false };
                        let mut push =
                            Push { at: off as i32, bytes: size, slot: None, imm: zero, mem: None, vector: false };
                        if p.ty == Ty::F80 {
                            push.mem = Some(self.long_place(*a))
                        } else if let Some(i) = self.im(*a, 4).filter(|_| p.ty.is_int()) {
                            push.imm = i
                        } else if let (Op::Real(n), Ty::F32) = (self.f.op(*a), p.ty) {
                            push.imm.n = n as u32 as i32 as i64
                        } else {
                            push.vector = !p.ty.is_int();
                            let r = self.reg(*a);
                            pushed.push((plan.pushes.len(), parts.len()));
                            parts.push(if push.vector { P::HiddenUse(r) } else { P::HiddenAny(r) })
                        }
                        plan.pushes.push(push)
                    } else {
                        self.out = self.out.max(off + p.ty.bytes() as i64);
                        self.store_to(Addr::of(Base::Out, off), *a)
                    }
                }
                Spot::Flags => flags = Some(*a),
                s if self.special_in(s, *a, &mut special) => {}
                s => {
                    let r = self.reg(*a);
                    fixed.push(P::In(r, self.fixed(s)?))
                }
            }
        }
        let home = if self.o.windows && !self.narrow() { 32 } else { 0 };
        self.out = self.out.max(home);
        let named = |n: i64| {
            let mut all = c.abi.params.iter().filter_map(|p| match p.at {
                Spot::Stack(at) => Some((at as i64 - word, p.ty.bytes() as i64)),
                _ => None,
            });
            all.any(|(at, size)| at < n + word && n < at + size)
        };
        for n in self.stack.passed(c.sp, home, word, &named) {
            let t = self.temp(self.f.word());
            self.load_from(t, self.f.word(), Addr::of(Base::Own, c.sp + n));
            if self.narrow() {
                pushed.push((plan.pushes.len(), parts.len()));
                parts.push(P::HiddenAny(t));
                let imm = Im { n: 0, image: false };
                plan.pushes.push(Push { at: n as i32, bytes: 4, slot: None, imm, mem: None, vector: false })
            } else {
                self.out = self.out.max(n + word);
                self.op(MOV_MEM[3], &[P::Mem(Addr::of(Base::Out, n)), P::Use(t, 8)])
            }
        }
        if exact.is_none() {
            self.reserve(&c.abi.rets, &mut plan.pushes)?
        }
        self.write_special(special);
        if let Some(v) = flags {
            plan.flags = true;
            self.flags_in(v, FLAGS)
        }
        parts.extend(fixed);
        let gets = self.gets.get(&v).cloned().unwrap_or_default();
        let (mut after, mut memory, mut made) = (vec![], vec![], PRegSet::empty());
        let (mut results, mut controls, mut count) = (vec![], vec![], 0);
        for (k, p) in c.abi.rets.iter().enumerate() {
            let get = gets.iter().find(|g| g.0 == k as u32 && self.need[g.1 .0 as usize]).map(|g| g.1);
            if let Some(n) = number(p.at) {
                count = count.max(n + 1);
                results.extend(get.map(|g| (n, g)));
                continue;
            }
            let Some(get) = get else {
                if let Spot::Reg(_) | Spot::Vec(_) | Spot::Mask(1..) = p.at {
                    parts.push(P::Kill(self.fixed(p.at)?))
                }
                continue;
            };
            if let (Spot::Stack(at), Ty::F80) = (p.at, p.ty) {
                if exact.is_none() && self.narrow() {
                    return Err(format!("a number with 80 bits as result at {}", p.at));
                }
                let off = at as i64 - word;
                memory.push((
                    None,
                    p.ty,
                    exact.map_or(Addr::of(Base::Out, off), |sp| Addr::of(Base::Own, sp + off)),
                    get,
                ));
                continue;
            }
            let d = self.own(get);
            let raw = self.raw(d, p.ty);
            match p.at {
                Spot::Flags => {
                    plan.flags = true;
                    after.push((raw, None, p.ty))
                }
                Spot::Stack(at) if exact.is_none() && self.narrow() => {
                    if !p.ty.is_int() {
                        return Err(format!("a vector as result at {}", p.at));
                    }
                    plan.loads.push((at - 4, parts.len() as u8, p.ty.bytes() as u8));
                    parts.push(P::HiddenDef(raw))
                }
                Spot::Stack(at) => {
                    let off = at as i64 - word;
                    let a = exact.map_or(Addr::of(Base::Out, off), |sp| Addr::of(Base::Own, sp + off));
                    memory.push((Some(d), p.ty, a, get));
                    continue;
                }
                s @ (Spot::Control | Spot::Mxcsr | Spot::Status | Spot::Mask(0)) => controls.push((raw, s)),
                s => {
                    let r = self.fixed(s)?;
                    if made.contains(r) {
                        return Err(format!("two results in {s}"));
                    }
                    made.add(r);
                    parts.push(P::Out(raw, r))
                }
            }
            if raw != d {
                after.push((d, Some(raw), p.ty))
            }
        }
        // nothing is needed any more behind a call that never comes back
        let lost = if c.effects.stops {
            0
        } else if self.narrow() {
            8
        } else {
            16
        };
        for n in 0..lost {
            if n != 4 && !c.abi.keeps.has(Spot::Reg(n)) && !made.contains(preg(n)) {
                parts.push(P::Kill(preg(n)))
            }
            if (self.most > 16 || !c.abi.keeps.has(Spot::Vec(n))) && !made.contains(pvec(n)) {
                parts.push(P::Kill(pvec(n)))
            }
        }
        let rest = RegSet::RARE.without(c.abi.keeps);
        for s in rest.spots().filter(|_| lost > 0) {
            let is_mask = matches!(s, Spot::Mask(_));
            if self.narrow() && !is_mask {
                continue;
            }
            let is_known = self.f.level == Level::Avx512 && s != Spot::Mask(0) && (self.high || is_mask);
            match register(s).filter(|_| is_known) {
                Some(r) if made.contains(r) => {}
                Some(r) => parts.push(P::Kill(r)),
                None => self.others.add(s),
            }
        }
        if c.abi.loose && self.narrow() {
            let taken = |n: u8| c.abi.params.iter().chain(&c.abi.rets).any(|p| p.at == Spot::Reg(n));
            let own = [6, 7, 3, 5].into_iter().find(|n| c.abi.keeps.has(Spot::Reg(*n)) && !taken(*n));
            let own =
                own.ok_or("no register is left for the stack pointer during a call that may leave it anywhere")?;
            let t = self.temp(Ty::I32);
            parts.push(P::Reserve(t, preg(own)));
            plan.own = Some(own)
        }
        self.push(K::Call(self.calls.len() as u32), &parts);
        for (push, part) in pushed {
            plan.pushes[push].slot = Some(self.slots[part])
        }
        for l in &mut plan.loads {
            l.1 = self.slots[l.1 as usize]
        }
        self.calls.push(plan);
        self.drain(count, &results);
        for (d, at) in controls {
            self.special_out(d, at)
        }
        // nothing may change the flags before they are read
        after.sort_by_key(|x| x.1.is_some());
        for (d, raw, ty) in after {
            match raw {
                Some(raw) => self.take(d, raw, ty),
                None => self.flags_out(d),
            }
        }
        for (d, ty, a, get) in memory {
            match d {
                Some(d) => self.load_from(d, ty, a),
                None => self.take_long(get, a),
            }
        }
        Ok(())
    }

    /// Makes room for the results that a callee leaves on the stack, also for those that nothing uses.
    fn reserve(&mut self, rets: &[Part], pushes: &mut Vec<Push>) -> Res<()> {
        let mut end = 0;
        for p in rets {
            let Spot::Stack(at) = p.at else { continue };
            let off = at as i64 - self.word as i64;
            if !(0..=1 << 20).contains(&off) {
                return Err(format!("a result at {}", p.at));
            }
            end = end.max(off + if p.ty == Ty::F80 { 16 } else { p.ty.bytes() as i64 })
        }
        if !self.narrow() {
            self.out = self.out.max(end);
            return Ok(());
        }
        let given = pushes.iter().map(|x| x.at as i64 + x.bytes as i64 + 3 & !3).max().unwrap_or(0);
        if end > given {
            let (at, imm) = (((end + 3 & !3) - 4) as i32, Im { n: 0, image: false });
            pushes.push(Push { at, bytes: 4, slot: None, imm, mem: None, vector: false })
        }
        Ok(())
    }

    /// A register for the target of a jump that leaves the function.
    fn spare(&self, taken: PRegSet) -> Option<PReg> {
        let all = [0, 10, 11, 9, 8, 2, 1, 6, 7, 3, 5, 12, 13, 14, 15];
        all.into_iter().filter(|n| *n < 8 || !self.narrow()).map(preg).find(|r| !taken.contains(*r))
    }

    fn tail(&mut self, n: u32) -> Res<()> {
        let c = &self.f.calls[n as usize];
        let (to, value) = self.goal(c.to, &c.args);
        let args = &c.args[(c.to == To::Value) as usize..];
        let mut taken = self.keeps;
        let (mut parts, mut special) = (vec![], Special::default());
        let mut flags = None;
        for (p, a) in c.abi.params.iter().zip(args) {
            match p.at {
                Spot::Stack(at) => self.store_to(Addr::of(Base::Above, at as i64), *a),
                Spot::Flags => flags = Some(*a),
                s if self.special_in(s, *a, &mut special) => {}
                s => {
                    let r = self.reg(*a);
                    let at = self.fixed(s)?;
                    if self.keeps.contains(at) {
                        return Err(format!("the last call takes {s}, which has to be restored before it"));
                    }
                    taken.add(at);
                    parts.push(P::In(r, at))
                }
            }
        }
        if let Some(v) = value {
            let at = self.spare(taken).ok_or("no register is left for the target of the last call")?;
            let r = self.reg(v);
            parts.push(P::InArg(r, at, self.word))
        }
        self.write_special(special);
        if let Some(v) = flags {
            self.flags_in(v, FLAGS)
        }
        self.push(K::Tail(self.calls.len() as u32), &parts);
        let flags = flags.is_some();
        let wide = c.abi.params.iter().any(|p| matches!(p.at, Spot::Vec(_)) && p.ty.bytes() > 16);
        self.calls.push(CallPlan { to, pushes: vec![], loads: vec![], sp: None, pops: 0, own: None, flags, wide });
        Ok(())
    }

    fn leave(&mut self, to: Val, all: &[(Spot, Val)]) -> Res<()> {
        let sp = all.iter().find(|x| x.0 == Spot::Reg(4)).map(|x| self.f.op(x.1));
        let sp = match sp {
            Some(Op::Stack(n)) if is_near(n) => n,
            Some(_) => return Err("the original code continues with a stack pointer that is not known".into()),
            None => return Err("the original code continues, but its stack pointer is not listed".into()),
        };
        let (mut parts, mut flags, mut listed) = (vec![], None, PRegSet::empty());
        let mut special = Special::default();
        for (s, v) in all {
            match s {
                Spot::Reg(4) => {}
                Spot::Stack(n) => self.store_to(Stack::slot(*n as i64), *v),
                Spot::Flags => flags = Some(*v),
                s if self.special_in(*s, *v, &mut special) => {}
                _ => {
                    let (r, at) = (self.reg(*v), self.fixed(*s)?);
                    listed.add(at);
                    parts.push(P::In(r, at))
                }
            }
        }
        let to = match self.f.op(to) {
            Op::Image(a) if self.is_close(a) => Goal::Code(a),
            _ => self.way_out(to, sp, listed, &mut parts),
        };
        self.write_special(special);
        if let Some(v) = flags {
            self.flags_in(v, FLAGS)
        }
        self.push(K::Lost(self.lost.len() as u32), &parts);
        self.lost.push(LostPlan { to, sp, listed });
        Ok(())
    }

    /// Continues at an address that is only known at run time. A processor with a shadow stack refuses a
    /// return to an address that no call stored, so that is only for the case that every register is in use.
    fn way_out(&mut self, to: Val, sp: i64, listed: PRegSet, parts: &mut Vec<P>) -> Goal {
        let known = self.known(to);
        let holds = |p: &&mut P| matches!(p, P::In(r, at) if at.class() == INT && Some(*r) == known);
        if let Some(p) = parts.iter_mut().find(holds) {
            if let P::In(r, at) = *p {
                *p = P::InArg(r, at, self.word)
            }
            return Goal::Operand;
        }
        let mut taken = self.keeps;
        taken.union_from(listed);
        if let Some(at) = self.spare(taken) {
            parts.push(P::InArg(self.reg(to), at, self.word));
            return Goal::Operand;
        }
        self.store_to(Stack::slot(sp - self.word as i64), to);
        Goal::Stack
    }

    /// Row of the operation and its size in bytes. Small values are calculated with 32 bits, what
    /// is above them does not matter.
    fn size(ty: Ty) -> (usize, u8) {
        if ty == Ty::I64 {
            (3, 8)
        } else {
            (2, 4)
        }
    }

    fn alu(&mut self, t: &Alu, d: VReg, ty: Ty, mut a: Val, mut b: Val, commutes: bool) {
        let (k, s) = Self::size(ty);
        let whole = ty.bytes() == s as u32;
        if let Some(i) = self.im(b, s) {
            let r = self.reg(a);
            let row = if !i.image && i8::try_from(i.n).is_ok() { &t.imm8 } else { &t.imm };
            return self.op(row[k], &[P::Tied(d, r, s), P::Imm(i)]);
        }
        if commutes && !(whole && self.foldable(b, s)) {
            let better = whole && self.foldable(a, s) || !self.dies(a) && self.dies(b) || self.is_free(b);
            if better {
                std::mem::swap(&mut a, &mut b)
            }
        }
        let r = self.reg(a);
        let y = if whole { self.rm(b, s) } else { Rm::Reg(self.reg(b)) };
        self.op(t.reg[k], &[P::Tied(d, r, s), y.p(s)])
    }

    fn lea(&mut self, d: VReg, ty: Ty, p: Parts) {
        let (k, s) = Self::size(ty);
        let a = self.place(p);
        self.op(LEA[k], &[P::Def(d, s), P::Mem(a)])
    }

    fn add(&mut self, v: Val, d: VReg, ty: Ty, a: Val, b: Val) {
        let s = Self::size(ty).1;
        let p = self.parts(v, true);
        let count = p.base.is_some() as u8 + p.index.is_some() as u8 + (p.disp != 0) as u8;
        let scaled = p.index.is_some_and(|i| i.1 > 1);
        let fits = ty.bytes() as u8 == self.word || p.image.is_none() && p.own.is_none();
        if fits && (scaled || count >= 3 || p.own.is_some() || p.image.is_some()) {
            return self.lea(d, ty, p);
        }
        if let Some(i) = self.im(b, s) {
            if !self.dies(a) && !i.image {
                return self.lea(d, ty, p);
            }
            if !i.image && i.n != i32::MIN as i64 {
                let r = self.reg(a);
                return self.add_number(d, r, s, i.n);
            }
        } else if !self.dies(a) && !self.dies(b) && !self.foldable(a, s) && !self.foldable(b, s) && fits {
            return self.lea(d, ty, p);
        }
        self.alu(&ADD, d, ty, a, b, true)
    }

    fn add_number(&mut self, d: VReg, r: VReg, s: u8, n: i64) {
        let k = s.trailing_zeros() as usize;
        // -128 is one byte, 128 is four
        let (t, n) = if n == 128 || n < 0 && n != -128 { (&SUB, -n) } else { (&ADD, n) };
        let row = if i8::try_from(n).is_ok() { &t.imm8 } else { &t.imm };
        self.op(row[k], &[P::Tied(d, r, s), Self::imm(n)])
    }

    fn shift(&mut self, t: &Shift, d: VReg, ty: Ty, x: Val, n: Val, exact: bool) {
        let (mut k, mut s) = Self::size(ty);
        if exact {
            s = ty.bytes() as u8;
            k = s.trailing_zeros() as usize
        }
        let r = self.reg(x);
        if s == 1 && self.narrow() {
            // the allocator does not limit a register that is read and written in place
            let (from, to) = (P::In(r, preg(RAX)), P::OutArg(d, preg(RAX), 1));
            return match self.f.con(n) {
                Some(n) => self.op(t.imm[0], &[from, to, Self::imm(n as i64 & 7)]),
                None => {
                    let n = self.reg(n);
                    self.op(t.cl[0], &[from, to, P::In(n, preg(RCX)), P::Cl])
                }
            };
        }
        if let Some(n) = self.f.con(n) {
            let n = n & if s == 8 { 63 } else { 31 };
            return match n {
                1 => self.op(t.one[k], &[P::Tied(d, r, s), Self::imm(1)]),
                _ => self.op(t.imm[k], &[P::Tied(d, r, s), Self::imm(n as i64)]),
            };
        }
        let n = self.count(n, if s == 8 { 63 } else { 31 });
        self.op(t.cl[k], &[P::Tied(d, r, s), P::In(n, preg(RCX)), P::Cl])
    }

    /// New memory on the stack.
    fn grow(&mut self, v: Val, size: Val) {
        let (d, word) = (self.own(v), self.word);
        if let Some(top) = self.tops.get(&v) {
            let top = P::DefAny(*top, word);
            self.push(K::KeepStack, &[top])
        }
        let usual: u64 = if self.narrow() && self.o.windows { 4 } else { 16 };
        // the next call finds the stack pointer where the new memory leaves it
        let even = usual.max(self.stack.even as u64);
        let most = if self.o.windows { MOST_PROBES * 0x1000 } else { i32::MAX as u64 & !(even - 1) };
        if let Some(n) = self.f.con(size).filter(|n| *n <= most) {
            let n = n + even - 1 & !(even - 1);
            return self.push(K::Grow, &[P::Def(d, word), Self::imm(n as i64)]);
        }
        let mut r = self.reg(size);
        if bits(self.f, size).zero & even - 1 != even - 1 {
            let k = word.trailing_zeros() as usize;
            let (t, u) = (self.fresh(INT, word), self.fresh(INT, word));
            self.op(LEA[k], &[P::Def(t, word), P::Mem(Addr::of(Base::Reg(r), even as i64 - 1))]);
            self.op(AND.imm8[k], &[P::Tied(u, t, word), Self::imm(-(even as i64))]);
            r = u
        }
        self.push(K::Grow, &[P::Tied(d, r, word)])
    }

    /// A shift count without the mask that the processor applies anyway.
    fn count(&mut self, n: Val, mask: u64) -> VReg {
        let i = self.f.inst(n);
        if i.op == Op::And && self.f.con(i.a[1]).is_some_and(|k| k & mask == mask) {
            return self.reg(i.a[0]);
        }
        self.reg(n)
    }

    fn inst(&mut self, v: Val) -> Res<()> {
        let i = *self.f.inst(v);
        let (ty, [a, b, c]) = (i.ty, i.a);
        match i.op {
            Op::Call(n) => return self.call(v, n),
            Op::Native(n) => {
                let native = &self.f.natives[n as usize];
                return match (pair(native), Chosen::of(native)) {
                    (Some(p), _) => self.pair(v, n, p),
                    (_, Some(c)) => self.chosen(v, n, c),
                    _ => self.native(v, n, false),
                };
            }
            Op::Store(m) => {
                self.store(v, m, a, b);
                return Ok(());
            }
            Op::Alloc => {
                self.grow(v, a);
                return Ok(());
            }
            Op::Release => {
                self.need[a.0 as usize] = true;
                let top = match self.tops.get(&a) {
                    Some(r) => *r,
                    None => self.fresh(INT, self.word),
                };
                self.tops.insert(a, top);
                self.push(K::ResetStack, &[P::Any(top, self.word)]);
                return Ok(());
            }
            _ => {}
        }
        if ty == Ty::F80 {
            self.make_long(v);
            return Ok(());
        }
        if let (Op::DivU | Op::DivS | Op::RemU | Op::RemS, false) = (i.op, ty == Ty::I1) {
            self.divide(v);
            return Ok(());
        }
        let d = self.own(v);
        if ty == Ty::I1 && i.op.is_pure() {
            if let Some(cc) = self.from_flags(v) {
                self.set(d, cc);
                return Ok(());
            }
        }
        let (k, s) = Self::size(ty);
        match i.op {
            Op::Load(m) => {
                let at = self.addr(a, m.space);
                self.load_from(d, ty, at)
            }
            Op::Add => self.add(v, d, ty, a, b),
            Op::Sub => match self.im(b, s) {
                Some(i) if !i.image && i.n != i32::MIN as i64 => {
                    if self.dies(a) {
                        let r = self.reg(a);
                        self.add_number(d, r, s, -i.n)
                    } else {
                        let p = self.parts(v, true);
                        self.lea(d, ty, p)
                    }
                }
                _ => self.alu(&SUB, d, ty, a, b, false),
            },
            Op::Mul => self.multiply(d, ty, a, b),
            Op::HighU | Op::HighS => {
                let (a, b) = if self.foldable(a, s) { (b, a) } else { (a, b) };
                let r = self.reg(a);
                let y = self.rm(b, s);
                let t = if i.op == Op::HighU { MUL_WIDE } else { IMUL_WIDE };
                self.op(t[k], &[y.p(s), P::In(r, preg(RAX)), P::Out(d, preg(RDX)), P::Kill(preg(RAX))])
            }
            Op::And => match self.f.con(b) {
                Some(0xff) if ty != Ty::I8 => {
                    let r = self.reg(a);
                    self.op(Movzx_r32_rm8, &[P::Def(d, 4), P::Any(r, 1)])
                }
                Some(0xffff) if ty != Ty::I16 => {
                    let r = self.reg(a);
                    self.op(Movzx_r32_rm16, &[P::Def(d, 4), P::Any(r, 2)])
                }
                Some(0xffff_ffff) if ty == Ty::I64 => {
                    let r = self.reg(a);
                    self.op(Mov_r32_rm32, &[P::Def(d, 4), P::Any(r, 4)])
                }
                Some(n) if ty == Ty::I64 && n < 1 << 32 => {
                    let r = self.reg(a);
                    let n = n as u32 as i32 as i64;
                    let row = if i8::try_from(n).is_ok() { &AND.imm8 } else { &AND.imm };
                    self.op(row[2], &[P::Tied(d, r, 4), Self::imm(n)])
                }
                _ => self.alu(&AND, d, ty, a, b, true),
            },
            Op::Or => self.alu(&OR, d, ty, a, b, true),
            Op::Xor => self.alu(&XOR, d, ty, a, b, true),
            Op::Not if ty == Ty::I1 => {
                let r = self.reg(a);
                self.op(XOR.imm8[2], &[P::Tied(d, r, 4), Self::imm(1)])
            }
            Op::Not | Op::Neg => {
                let r = self.reg(a);
                self.op(if i.op == Op::Not { NOT[k] } else { NEG[k] }, &[P::Tied(d, r, s)])
            }
            Op::Shl => match self.f.con(b) {
                Some(n @ 1..=3) if !self.dies(a) => {
                    let p = Parts { index: Some((a, 1 << n)), ..Parts::default() };
                    self.lea(d, ty, p)
                }
                _ => self.shift(&SHL, d, ty, a, b, false),
            },
            Op::Shr => self.shift(&SHR, d, ty, a, b, false),
            Op::Sar => self.shift(&SAR, d, ty, a, b, false),
            Op::Rol => self.shift(&ROL, d, ty, a, b, true),
            Op::Ror => self.shift(&ROR, d, ty, a, b, true),
            Op::Bswap => {
                let r = self.reg(a);
                self.op(if s == 8 { Bswap_r64 } else { Bswap_r32 }, &[P::Tied(d, r, s)])
            }
            Op::Popcnt => {
                let y = self.rm(a, s);
                self.op(POPCNT[k], &[P::Def(d, s), y.p(s)])
            }
            Op::Clz | Op::Ctz => self.scan(d, i.op, ty, a),
            op if op.is_compare() => {
                let cc = self.cond(v);
                self.set(d, cc)
            }
            Op::Fcmp(o) => {
                let cc = self.compare_real(o, a, b);
                self.set(d, cc)
            }
            Op::Turn(t) if self.is_long(a) => self.from_long(d, ty, t, a),
            Op::Select => self.select(d, ty, a, b, c),
            Op::Zext => self.extend(d, ty, a),
            Op::Sext => self.extend_sign(d, ty, a),
            Op::Trunc if ty != Ty::I1 => {
                let r = self.reg(a);
                self.op(Mov_r32_rm32, &[P::Def(d, 4), P::Any(r, 4)])
            }
            Op::Trunc => {
                let r = self.reg(a);
                self.op(AND.imm8[2], &[P::Tied(d, r, 4), Self::imm(1)])
            }
            Op::Lane(n) => self.lane(d, ty, a, n),
            Op::Put(n) => self.put(d, ty, a, b, n),
            op => return Err(format!("{op:?} is not possible here")),
        }
        Ok(())
    }

    pub fn set(&mut self, d: VReg, cc: u8) {
        if cc < cc::SAME {
            return self.op(SETCC[cc as usize], &[P::Def(d, 1)]);
        }
        let (t, u) = (self.temp(Ty::I32), self.temp(Ty::I32));
        let same = cc == cc::SAME;
        self.op(SETCC[if same { cc::NP } else { cc::P } as usize], &[P::Def(t, 1)]);
        self.op(SETCC[if same { cc::E } else { cc::NE } as usize], &[P::Def(u, 1)]);
        self.op(if same { AND.reg[2] } else { OR.reg[2] }, &[P::Tied(d, t, 4), P::Any(u, 4)])
    }

    fn multiply(&mut self, d: VReg, ty: Ty, a: Val, b: Val) {
        let (k, s) = Self::size(ty);
        let whole = ty.bytes() == s as u32;
        if let Some(i) = self.im(b, s).filter(|i| !i.image) {
            let n = self.f.con(b).unwrap_or(0);
            if let 3 | 5 | 9 = n {
                let r = self.reg(a);
                let at = Addr { index: Some((r, n as u8 - 1)), ..Addr::of(Base::Reg(r), 0) };
                return self.op(LEA[k], &[P::Def(d, s), P::Mem(at)]);
            }
            if n.is_power_of_two() {
                let r = self.reg(a);
                return self.op(SHL.imm[k], &[P::Tied(d, r, s), Self::imm(n.trailing_zeros() as i64)]);
            }
            let y = if whole { self.rm(a, s) } else { Rm::Reg(self.reg(a)) };
            let row = if i8::try_from(i.n).is_ok() { IMUL_IMM8 } else { IMUL_IMM };
            return self.op(row[k], &[P::Def(d, s), y.p(s), P::Imm(i)]);
        }
        let t = Alu { reg: IMUL, mem: IMUL, imm: IMUL, imm8: IMUL };
        // an image address as factor has no short form
        let (a, b) = if self.im(b, s).is_some() { (b, a) } else { (a, b) };
        if self.im(b, s).is_some() {
            let (x, y) = (self.reg(a), self.reg(b));
            return self.op(IMUL[k], &[P::Tied(d, x, s), P::Any(y, s)]);
        }
        self.alu(&t, d, ty, a, b, true)
    }

    /// Quotient and remainder of the same values come from one instruction.
    fn divide(&mut self, v: Val) {
        let i = *self.f.inst(v);
        let (k, s) = Self::size(i.ty);
        let sign = matches!(i.op, Op::DivS | Op::RemS);
        let rest = matches!(i.op, Op::RemU | Op::RemS);
        let other = match i.op {
            Op::DivU => Op::RemU,
            Op::RemU => Op::DivU,
            Op::DivS => Op::RemS,
            _ => Op::DivS,
        };
        let insts = &self.f.block(self.bb).insts;
        let at = self.pos[v.0 as usize] as usize;
        let is_other = |x: &&Val| {
            let j = self.f.inst(**x);
            j.op == other && j.ty == i.ty && j.a == i.a && self.live[x.0 as usize]
        };
        if let Some(x) = insts[..at].iter().rev().find(is_other).copied() {
            self.need[x.0 as usize] = true;
            self.joined[v.0 as usize] = true;
            return;
        }
        let second = insts[at + 1..].iter().find(is_other).copied().filter(|x| self.joined[x.0 as usize]);
        let (mut q, mut r) = (P::Kill(preg(RAX)), P::Kill(preg(RDX)));
        let mine = P::Out(self.own(v), preg(if rest { RDX } else { RAX }));
        let yours = second.map(|x| P::Out(self.own(x), preg(if rest { RAX } else { RDX })));
        if rest {
            (r, q) = (mine, yours.unwrap_or(q))
        } else {
            (q, r) = (mine, yours.unwrap_or(r))
        }
        let x = self.reg(i.a[0]);
        let y = self.rm(i.a[1], s);
        let t = self.temp(i.ty);
        if sign {
            self.op(if s == 8 { Cqo } else { Cdq }, &[P::In(x, preg(RAX)), P::Out(t, preg(RDX))])
        } else {
            self.number(t, 0)
        }
        let c = if sign { IDIV[k] } else { DIV[k] };
        self.op(c, &[y.p(s), P::In(x, preg(RAX)), P::In(t, preg(RDX)), q, r])
    }

    fn scan(&mut self, d: VReg, op: Op, ty: Ty, a: Val) {
        let (k, s) = Self::size(ty);
        let w = ty.bits() as u64;
        let sure = bits(self.f, a).one != 0;
        let y = self.rm(a, s);
        let zero = (!sure).then(|| {
            let t = self.temp(Ty::I32);
            self.number(t, if op == Op::Clz { 2 * w - 1 } else { w });
            t
        });
        let last = |l: &mut Self, r: VReg| {
            if op == Op::Clz {
                l.op(XOR.imm8[2], &[P::Tied(d, r, 4), Self::imm(w as i64 - 1)])
            }
        };
        let c = if op == Op::Clz { BSR[k] } else { BSF[k] };
        let end = if op == Op::Clz { self.temp(Ty::I32) } else { d };
        match zero {
            None => self.op(c, &[P::Def(end, s), y.p(s)]),
            Some(z) => {
                let r = self.temp(ty);
                self.op(c, &[P::Def(r, s), y.p(s)]);
                self.op(CMOV32[cc::E as usize], &[P::Tied(end, r, 4), P::Any(z, 4)])
            }
        }
        last(self, end)
    }

    fn extend(&mut self, d: VReg, ty: Ty, a: Val) {
        let from = self.f.ty(a);
        let _ = ty;
        let s = from.bytes() as u8;
        let y = self.rm(a, s);
        let c = match from {
            Ty::I1 | Ty::I8 => Movzx_r32_rm8,
            Ty::I16 => Movzx_r32_rm16,
            _ => Mov_r32_rm32,
        };
        self.op(c, &[P::Def(d, 4), y.p(s)])
    }

    fn extend_sign(&mut self, d: VReg, ty: Ty, a: Val) {
        let from = self.f.ty(a);
        let (k, s) = Self::size(ty);
        if from == Ty::I1 {
            let r = self.reg(a);
            let t = self.temp(ty);
            self.op(Movzx_r32_rm8, &[P::Def(t, 4), P::Any(r, 1)]);
            return self.op(NEG[k], &[P::Tied(d, t, s)]);
        }
        let y = self.rm(a, from.bytes() as u8);
        let c = match (from, s) {
            (Ty::I8, 8) => Movsx_r64_rm8,
            (Ty::I8, _) => Movsx_r32_rm8,
            (Ty::I16, 8) => Movsx_r64_rm16,
            (Ty::I16, _) => Movsx_r32_rm16,
            _ => Movsxd_r64_rm32,
        };
        self.op(c, &[P::Def(d, s), y.p(from.bytes() as u8)])
    }

    fn select(&mut self, d: VReg, ty: Ty, c: Val, mut x: Val, mut y: Val) {
        let mut flip = 0;
        if self.is_free(x) && !self.is_free(y) || self.dies(x) && !self.dies(y) && !self.is_free(y) {
            std::mem::swap(&mut x, &mut y);
            flip = 1
        }
        let t = self.reg(y);
        if self.is_vec(x) {
            let s = width(ty, self.narrow());
            let o = self.reg(x);
            let cc = self.cond(c) ^ flip;
            return self.push(K::Pick(cc), &[P::Tied(d, t, s), P::Any(o, s)]);
        }
        let (k, s) = Self::size(ty);
        let table = |cc: u8| if k == 3 { CMOV64[cc as usize] } else { CMOV32[cc as usize] };
        if self.is_equal_order(c) {
            let o = self.reg(x);
            let (t, o) = if self.cond(c) ^ flip == cc::SAME { (o, t) } else { (t, o) };
            let u = self.temp(ty);
            self.op(table(cc::NE), &[P::Tied(u, t, s), P::Any(o, s)]);
            return self.op(table(cc::P), &[P::Tied(d, u, s), P::Any(o, s)]);
        }
        let o = if ty.bytes() == s as u32 { self.rm(x, s) } else { Rm::Reg(self.reg(x)) };
        let cc = self.cond(c) ^ flip;
        self.op(table(cc), &[P::Tied(d, t, s), o.p(s)])
    }

    /// Whether [`Low::cond`] may need two flags for this bit.
    fn is_equal_order(&self, mut c: Val) -> bool {
        while self.f.op(c) == Op::Not {
            c = self.f.inst(c).a[0]
        }
        self.f.op(c) == Op::Fcmp(pretend_ssa::real::Order::Eq)
    }

    /// Sets the flags for a bit and returns the condition under which it is 1. Nothing that changes
    /// flags may be added between this and the instruction that uses them.
    pub fn cond(&mut self, mut c: Val) -> u8 {
        let mut flip = 0;
        let twice = self.twice;
        if let Some(cc) = self.from_flags(c) {
            return cc;
        }
        while self.f.op(c) == Op::Not {
            self.twice |= self.uses[c.0 as usize] > 1;
            c = self.f.inst(c).a[0];
            flip ^= 1
        }
        let here = self.home[c.0 as usize] == Some(self.bb);
        if here && self.is_quiet(c) || !self.f.effects(c).state && (here || self.condition[c.0 as usize]) {
            self.twice |= self.uses[c.0 as usize] > 1;
            let r = self.compare(c);
            self.twice = twice;
            if let Some(cc) = r {
                self.done[c.0 as usize] = true;
                return cc ^ flip;
            }
        }
        self.twice = twice;
        let r = self.reg(c);
        self.op(TEST[0], &[P::Use(r, 1), P::Again]);
        cc::NE ^ flip
    }

    fn compare(&mut self, c: Val) -> Option<u8> {
        let i = *self.f.inst(c);
        if i.op == Op::Trunc {
            return Some(self.test_bit(i.a[0]));
        }
        if let Op::Fcmp(o) = i.op {
            return Some(self.compare_real(o, i.a[0], i.a[1]));
        }
        if let Op::Get(0) = i.op {
            let Op::Native(n) = self.f.op(i.a[0]) else { return None };
            let n = &self.f.natives[n as usize];
            if pair(n)? == Pair::Odd {
                let r = self.reg(n.args[0]);
                self.op(TEST[0], &[P::Use(r, 1), P::Again]);
                return Some(cc::NP);
            }
            let cc = match pair(n)? {
                Pair::LtU => cc::B,
                Pair::LtS => cc::L,
                _ => return None,
            };
            let [al, bl, ah, bh] = [n.args[0], n.args[1], n.args[2], n.args[3]];
            let (x, y) = (self.reg(al), self.reg(ah));
            let (p, q) = (self.im(bl, 4), self.im(bh, 4));
            let p = p.map_or_else(|| self.rm(bl, 4).p(4), P::Imm);
            let q = q.map_or_else(|| self.rm(bh, 4).p(4), P::Imm);
            let t = self.temp(Ty::I32);
            let row = |t: &Alu, p| if matches!(p, P::Imm(_)) { t.imm[2] } else { t.reg[2] };
            self.op(row(&CMP, p), &[P::Use(x, 4), p]);
            self.op(row(&SBB, q), &[P::Tied(t, y, 4), q]);
            return Some(cc);
        }
        let mut cc = match i.op {
            Op::Eq => cc::E,
            Op::Ne => cc::NE,
            Op::Ult => cc::B,
            Op::Ule => cc::BE,
            Op::Slt => cc::L,
            Op::Sle => cc::LE,
            _ => return None,
        };
        let (mut a, mut b) = (i.a[0], i.a[1]);
        let s = self.f.ty(a).bytes() as u8;
        let k = s.trailing_zeros() as usize;
        if self.im(a, s).is_some() && self.im(b, s).is_none() {
            std::mem::swap(&mut a, &mut b);
            cc = cc::swapped(cc)
        }
        let Some(m) = self.im(b, s) else {
            if self.foldable(a, s) && !self.foldable(b, s) {
                let r = self.reg(b);
                let y = self.rm(a, s);
                self.op(CMP.mem[k], &[y.p(s), P::Use(r, s)])
            } else {
                let r = self.reg(a);
                let y = self.rm(b, s);
                self.op(CMP.reg[k], &[P::Use(r, s), y.p(s)])
            }
            return Some(cc);
        };
        if m.n != 0 || m.image || self.foldable(a, s) {
            let y = self.rm(a, s);
            let row = if !m.image && i8::try_from(m.n).is_ok() { &CMP.imm8 } else { &CMP.imm };
            self.op(row[k], &[y.p(s), P::Imm(m)]);
            return Some(cc);
        }
        // without a carry or an overflow the sign alone decides
        cc = match cc {
            cc::L => cc::S,
            cc::GE => cc::NS,
            cc::BE => cc::E,
            cc::A => cc::NE,
            cc => cc,
        };
        let j = *self.f.inst(a);
        if j.op == Op::And && self.uses[a.0 as usize] == 1 && self.home[a.0 as usize] == Some(self.bb) {
            self.test(j.a[0], j.a[1], s, matches!(cc, cc::E | cc::NE));
            return Some(cc);
        }
        let r = self.reg(a);
        self.op(TEST[k], &[P::Use(r, s), P::Again]);
        Some(cc)
    }

    /// Flags for the bits that both values have. `zero` if nothing but that they are 0 matters.
    fn test(&mut self, a: Val, b: Val, s: u8, zero: bool) {
        let k = s.trailing_zeros() as usize;
        if let (Some(n), true) = (self.f.con(b), zero) {
            let part = match n {
                0xff if s > 1 => 1,
                0xffff if s > 2 => 2,
                0xffff_ffff if s > 4 => 4,
                _ => 0,
            };
            if part != 0 {
                let r = self.reg(a);
                return self.op(TEST[(part as u8).trailing_zeros() as usize], &[P::Use(r, part), P::Again]);
            }
            if n < 1 << 31 && !self.foldable(a, s) {
                let short = n < 0x80 && !self.narrow();
                let (c, s) = if short { (TEST_IMM[0], 1) } else { (TEST_IMM[2], 4) };
                let r = self.reg(a);
                return self.op(c, &[P::Any(r, s), Self::imm(n as i64)]);
            }
        }
        if let Some(i) = self.im(b, s).filter(|i| !i.image) {
            let y = self.rm(a, s);
            return self.op(TEST_IMM[k], &[y.p(s), P::Imm(i)]);
        }
        let (a, b) = if self.foldable(b, s) { (b, a) } else { (a, b) };
        let y = self.rm(a, s);
        let r = self.reg(b);
        self.op(TEST[k], &[y.p(s), P::Use(r, s)])
    }

    fn test_bit(&mut self, v: Val) -> u8 {
        let i = *self.f.inst(v);
        let bit = match i.op {
            Op::Shr | Op::Sar if self.uses[v.0 as usize] == 1 || self.condition[v.0 as usize] => self.f.con(i.a[1]),
            _ => None,
        };
        match bit {
            Some(n) if n < i.ty.bits() as u64 => {
                let r = self.reg(i.a[0]);
                if n < 8 {
                    self.op(TEST_IMM[0], &[P::Any(r, 1), Self::imm(1i64 << n)])
                } else if n < 31 {
                    self.op(TEST_IMM[2], &[P::Any(r, 4), Self::imm(1 << n)])
                } else {
                    let (k, s) = Self::size(i.ty);
                    self.op(BT_IMM[k], &[P::Any(r, s), Self::imm(n as i64)]);
                    return cc::B;
                }
            }
            _ => {
                let r = self.reg(v);
                self.op(TEST_IMM[0], &[P::Any(r, 1), Self::imm(1)])
            }
        }
        cc::NE
    }

    fn store(&mut self, v: Val, m: Mem, p: Val, x: Val) {
        if !m.hard && self.change(v, m, p, x) {
            return;
        }
        let i = *self.f.inst(x);
        if let Op::Lane(n) = i.op {
            let c = match (i.ty, n) {
                (Ty::I32, 0) => Some(Movss_xmmm32_xmm),
                (Ty::I64, 0) => Some(Movsd_xmmm64_xmm),
                (Ty::I64 | Ty::F64, 8) => Some(Movhps_m64_xmm),
                _ => None,
            };
            if let Some(c) = c {
                let r = self.reg(i.a[0]);
                let at = self.addr(p, m.space);
                return self.op(c, &[P::Mem(at), P::Use(r, 16)]);
            }
        }
        let at = self.addr(p, m.space);
        self.store_to(at, x)
    }

    /// Arithmetic on a value in memory.
    fn change(&mut self, _: Val, m: Mem, p: Val, x: Val) -> bool {
        let i = *self.f.inst(x);
        let (ty, n) = (i.ty, x.0 as usize);
        if self.uses[n] != 1 || self.home[n] != Some(self.bb) || self.is_vec(x) || ty == Ty::I1 {
            return false;
        }
        let s = ty.bytes() as u8;
        let k = s.trailing_zeros() as usize;
        let loads = |v: Val| {
            let j = self.f.inst(v);
            j.op == Op::Load(m) && j.a[0] == p && self.foldable(v, s)
        };
        let t = match i.op {
            Op::Add => &ADD,
            Op::Sub => &SUB,
            Op::And => &AND,
            Op::Or => &OR,
            Op::Xor => &XOR,
            Op::Not | Op::Neg if loads(i.a[0]) => {
                let at = P::Mem(self.addr(p, m.space));
                self.op(if i.op == Op::Not { NOT[k] } else { NEG[k] }, &[at]);
                return true;
            }
            Op::Shl | Op::Shr | Op::Sar if s >= 4 && loads(i.a[0]) => {
                let Some(n) = self.f.con(i.a[1]) else { return false };
                let t = match i.op {
                    Op::Shl => SHL,
                    Op::Shr => SHR,
                    _ => SAR,
                };
                let at = P::Mem(self.addr(p, m.space));
                self.op(if n == 1 { t.one[k] } else { t.imm[k] }, &[at, Self::imm(n as i64)]);
                return true;
            }
            _ => return false,
        };
        let other = if loads(i.a[0]) {
            i.a[1]
        } else if i.op.commutes() && loads(i.a[1]) {
            i.a[0]
        } else {
            return false;
        };
        if let Some(i) = self.im(other, s) {
            let at = P::Mem(self.addr(p, m.space));
            let row = if !i.image && i8::try_from(i.n).is_ok() { &t.imm8 } else { &t.imm };
            self.op(row[k], &[at, P::Imm(i)])
        } else {
            let r = self.reg(other);
            let at = P::Mem(self.addr(p, m.space));
            self.op(t.mem[k], &[at, P::Use(r, s)])
        }
        true
    }

    /// The value in the lowest bits of a vector register.
    pub fn as_vec(&mut self, v: Val) -> VReg {
        if self.is_vec(v) {
            return self.reg(v);
        }
        let r = self.reg(v);
        let t = self.temp(Ty::V128);
        if self.f.ty(v) == Ty::I64 {
            self.op(Movq_xmm_rm64, &[P::Def(t, 16), P::Any(r, 8)])
        } else {
            self.op(Movd_xmm_rm32, &[P::Def(t, 16), P::Any(r, 4)])
        }
        t
    }

    pub fn from_vec(&mut self, d: VReg, ty: Ty, r: VReg) {
        match ty {
            Ty::I64 if self.narrow() => self.copy(d, r),
            Ty::I64 => self.op(Movq_rm64_xmm, &[P::Def(d, 8), P::Use(r, 16)]),
            Ty::I1 => {
                let t = self.temp(Ty::I32);
                self.op(Movd_rm32_xmm, &[P::Def(t, 4), P::Use(r, 16)]);
                self.op(AND.imm8[2], &[P::Tied(d, t, 4), Self::imm(1)])
            }
            _ => self.op(Movd_rm32_xmm, &[P::Def(d, 4), P::Use(r, 16)]),
        }
    }

    /// A quarter of a longer vector.
    fn quarter(&mut self, d: VReg, r: VReg, from: Ty, n: u8) {
        let (c, w) = match from {
            Ty::V512 => (EVEX_Vextractf32x4_xmmm128_k1z_zmm_imm8, 64),
            _ => (VEX_Vextractf128_xmmm128_ymm_imm8, 32),
        };
        self.op(c, &[P::Def(d, 16), P::Use(r, w), Self::imm(n as i64 / 16)])
    }

    fn lane(&mut self, d: VReg, ty: Ty, x: Val, n: u8) {
        if let (Ty::I32, Some(a)) = (ty, self.half(x, n)) {
            return self.load_from(d, ty, a);
        }
        let mut r = self.reg(x);
        let mut n = n;
        let from = self.f.ty(x);
        let s = ty.bytes() as u8;
        let vector = d.class() == VEC;
        if n == 0 && vector {
            return self.copy(d, r);
        }
        if ty == Ty::V256 && n == 32 {
            let c = EVEX_Vextractf64x4_ymmm256_k1z_zmm_imm8;
            return self.op(c, &[P::Def(d, 32), P::Use(r, 64), Self::imm(1)]);
        }
        if ty == Ty::V128 && n % 16 == 0 {
            return self.quarter(d, r, from, n);
        }
        if n >= 16 && n % 16 + s <= 16 {
            let t = if vector && n % 16 == 0 { d } else { self.temp(Ty::V128) };
            self.quarter(t, r, from, n);
            (r, n) = (t, n % 16);
            if t == d {
                return;
            }
        }
        if n == 0 && !vector {
            return self.from_vec(d, ty, r);
        }
        let new = self.f.level >= Level::Sse4;
        if s >= 4 && s <= 8 && n % 4 == 0 && n + s <= 16 {
            if new && !vector && n % s == 0 {
                let c = if s == 8 { Pextrq_rm64_xmm_imm8 } else { Pextrd_rm32_xmm_imm8 };
                return self.op(c, &[P::Def(d, s), P::Use(r, 16), Self::imm((n / s) as i64)]);
            }
            let order = if s == 8 { (n / 4) | (n / 4 + 1) << 2 } else { n / 4 };
            let t = if vector { d } else { self.temp(Ty::V128) };
            self.op(Pshufd_xmm_xmmm128_imm8, &[P::Def(t, 16), P::Use(r, 16), Self::imm(order as i64)]);
            if t != d {
                self.from_vec(d, ty, t)
            }
            return;
        }
        if s == 1 && new && ty != Ty::I1 && n < 16 {
            return self.op(Pextrb_r32m8_xmm_imm8, &[P::Def(d, 4), P::Use(r, 16), Self::imm(n as i64)]);
        }
        if s == 2 && n % 2 == 0 && n < 16 || s == 1 && n < 16 {
            let odd = n % 2 == 1;
            let last = odd || ty == Ty::I1;
            let mut t = if last { self.temp(Ty::I32) } else { d };
            self.op(Pextrw_r32_xmm_imm8, &[P::Def(t, 4), P::Use(r, 16), Self::imm(n as i64 / 2)]);
            if odd {
                let u = if ty == Ty::I1 { self.temp(Ty::I32) } else { d };
                self.op(SHR.imm[2], &[P::Tied(u, t, 4), Self::imm(8)]);
                t = u
            }
            if ty == Ty::I1 {
                self.op(AND.imm8[2], &[P::Tied(d, t, 4), Self::imm(1)])
            }
            return;
        }
        // across the boundaries of what the shuffles know, through memory
        let whole = from.bytes() as u8;
        self.temp = self.temp.max(whole as i64);
        self.store_vector(P::Mem(Addr::of(Base::Temp, 0)), r, whole);
        self.load_from(d, ty, Addr::of(Base::Temp, n as i64))
    }

    fn put(&mut self, d: VReg, ty: Ty, x: Val, y: Val, n: u8) {
        let part = self.f.ty(y);
        let s = part.bytes() as u8;
        let w = ty.bytes() as u8;
        let wide = w > 16;
        let all_zero = |v: Val| match self.f.op(v) {
            Op::Undef => true,
            Op::Wide(n) => self.f.wide[n as usize][..w as usize].iter().all(|b| *b == 0),
            _ => false,
        };
        let zero = all_zero(x);
        if part.is_vector() && w > s {
            if n == 0 && zero {
                if self.foldable(y, s) {
                    let Op::Load(m) = self.f.op(y) else { return };
                    let at = self.addr(self.f.inst(y).a[0], m.space);
                    return self.load_from(d, part, at);
                }
                let r = self.reg(y);
                let c = if s == 32 { VEX_Vmovaps_ymm_ymmm256 } else { VEX_Vmovaps_xmm_xmmm128 };
                return self.op(c, &[P::Def(d, s), P::Any(r, s)]);
            }
            if n % s == 0 {
                let c = match (w, s) {
                    (32, _) => VEX_Vinsertf128_ymm_ymm_xmmm128_imm8,
                    (_, 32) => EVEX_Vinsertf64x4_zmm_k1z_zmm_ymmm256_imm8,
                    _ => EVEX_Vinsertf32x4_zmm_k1z_zmm_xmmm128_imm8,
                };
                let r = self.reg(x);
                let y = self.rm(y, s);
                return self.op(c, &[P::Def(d, w), P::Use(r, w), y.p(s), Self::imm((n / s) as i64)]);
            }
        }
        let vector = self.is_vec(y);
        let new = self.f.level >= Level::Sse4;
        let load = self.foldable(y, s);
        let j = *self.f.inst(y);
        let lowest = match j.op {
            Op::Lane(0) if s >= 4 => Some(j.a[0]),
            _ => None,
        };
        let at = n as i64 / s as i64;
        match (n, s) {
            // the short forms clear the rest of the register
            (0, 4 | 8) if zero && load => {
                let y = self.rm(y, s);
                let c = if s == 4 { Movss_xmm_xmmm32 } else { Movsd_xmm_xmmm64 };
                self.op(c, &[P::Def(d, 16), y.p(16)])
            }
            (0, 8) if zero && (vector || lowest.is_some()) => {
                let r = self.reg(lowest.unwrap_or(y));
                self.op(Movq_xmm_xmmm64, &[P::Def(d, 16), P::Any(r, 16)])
            }
            (0, 4 | 8) if zero && !vector => {
                let r = self.reg(y);
                let c = if s == 4 { Movd_xmm_rm32 } else { Movq_xmm_rm64 };
                self.op(c, &[P::Def(d, 16), P::Any(r, s)])
            }
            (0 | 8, 8) if load && !wide => {
                let r = self.reg(x);
                let y = self.rm(y, s);
                self.op(if n == 0 { Movlps_xmm_m64 } else { Movhps_xmm_m64 }, &[P::Tied(d, r, 16), y.p(16)])
            }
            (0, 4 | 8) if !wide => {
                let r = self.reg(x);
                let t = match lowest {
                    Some(v) => self.reg(v),
                    None => self.as_vec(y),
                };
                let c = if s == 4 { Movss_xmm_xmmm32 } else { Movsd_xmm_xmmm64 };
                self.op(c, &[P::Tied(d, r, 16), P::Use(t, 16)])
            }
            (8, 8) if !wide => {
                let r = self.reg(x);
                if new && !vector && lowest.is_none() {
                    let y = self.reg(y);
                    return self.op(Pinsrq_xmm_rm64_imm8, &[P::Tied(d, r, 16), P::Any(y, 8), Self::imm(1)]);
                }
                let t = match lowest {
                    Some(v) => self.reg(v),
                    None => self.as_vec(y),
                };
                let c = if part == Ty::F64 { Movlhps_xmm_xmm } else { Punpcklqdq_xmm_xmmm128 };
                self.op(c, &[P::Tied(d, r, 16), P::Use(t, 16)])
            }
            (4 | 8 | 12, 4) if !wide && new => {
                let r = self.reg(x);
                let y = self.rm(y, s);
                let (c, k) = if vector { (Insertps_xmm_xmmm32_imm8, at << 4) } else { (Pinsrd_xmm_rm32_imm8, at) };
                self.op(c, &[P::Tied(d, r, 16), y.p(if vector { 16 } else { 4 }), Self::imm(k)])
            }
            (4, 4) if !wide && self.is_single(x) => {
                let r = self.reg(x);
                let t = self.as_vec(y);
                let c = if vector { Unpcklps_xmm_xmmm128 } else { Punpckldq_xmm_xmmm128 };
                self.op(c, &[P::Tied(d, r, 16), P::Use(t, 16)])
            }
            (0..=14, 2) if n % 2 == 0 && !wide => {
                let r = self.reg(x);
                let y = self.reg(y);
                self.op(Pinsrw_xmm_r32m16_imm8, &[P::Tied(d, r, 16), P::Use(y, 4), Self::imm(at)])
            }
            (0..=15, 1) if !wide && new => {
                let r = self.reg(x);
                let y = self.reg(y);
                self.op(Pinsrb_xmm_r32m8_imm8, &[P::Tied(d, r, 16), P::Use(y, 4), Self::imm(at)])
            }
            _ => {
                self.temp = self.temp.max(w as i64);
                let place = |n: u8| Addr::of(Base::Temp, n as i64);
                self.store_to(place(0), x);
                self.store_to(place(n), y);
                self.load_from(d, ty, place(0))
            }
        }
    }

    /// Whether nothing but the lowest 32 bits of a vector are set.
    fn is_single(&self, v: Val) -> bool {
        let i = self.f.inst(v);
        i.op == Op::Put(0)
            && self.f.ty(i.a[1]).bytes() <= 4
            && match self.f.op(i.a[0]) {
                Op::Undef => true,
                Op::Wide(n) => self.f.wide[n as usize][..16].iter().all(|b| *b == 0),
                _ => false,
            }
    }

    /// Operations on 64-bit values in two registers.
    fn pair(&mut self, v: Val, n: u32, p: Pair) -> Res<()> {
        let a = self.f.natives[n as usize].args.clone();
        let gets = self.gets.get(&v).cloned().unwrap_or_default();
        let mut outs = vec![None; 4];
        for (n, g) in gets {
            if self.need[g.0 as usize] {
                outs[n as usize] = Some(self.own(g))
            }
        }
        let dead = |l: &mut Self, n: usize| outs[n].unwrap_or_else(|| l.temp(Ty::I32));
        let four = P::Imm;
        match p {
            Pair::Add | Pair::Sub => {
                let (first, then) = if p == Pair::Add { (&ADD, &ADC) } else { (&SUB, &SBB) };
                let (d, e) = (dead(self, 0), dead(self, 1));
                let (mut x, mut y, mut z, mut w) = (a[0], a[1], a[2], a[3]);
                if p == Pair::Add && self.im(x, 4).is_some() && self.im(y, 4).is_none() {
                    std::mem::swap(&mut x, &mut y);
                    std::mem::swap(&mut z, &mut w)
                }
                let (x, z) = (self.reg(x), self.reg(z));
                let y = self.im(y, 4).map_or_else(|| self.rm(y, 4).p(4), four);
                let w = self.im(w, 4).map_or_else(|| self.rm(w, 4).p(4), four);
                let row = |t: &Alu, p| match p {
                    P::Imm(i) if !i.image && i8::try_from(i.n).is_ok() => t.imm8[2],
                    P::Imm(_) => t.imm[2],
                    _ => t.reg[2],
                };
                self.op(row(first, y), &[P::Tied(d, x, 4), y]);
                if outs[1].is_some() {
                    self.op(row(then, w), &[P::Tied(e, z, 4), w])
                }
            }
            Pair::Neg => {
                let (d, e) = (dead(self, 0), dead(self, 1));
                let (x, y) = (self.reg(a[0]), self.reg(a[1]));
                let t = self.temp(Ty::I32);
                self.op(NEG[2], &[P::Tied(d, x, 4)]);
                if outs[1].is_some() {
                    self.op(ADC.imm8[2], &[P::Tied(t, y, 4), Self::imm(0)]);
                    self.op(NEG[2], &[P::Tied(e, t, 4)])
                }
            }
            Pair::MulU | Pair::MulS => {
                let (x, y) = if self.foldable(a[0], 4) { (a[1], a[0]) } else { (a[0], a[1]) };
                let x = self.reg(x);
                let y = self.rm(y, 4);
                let c = if p == Pair::MulU { Mul_rm32 } else { Imul_rm32 };
                let (d, e) = (dead(self, 0), dead(self, 1));
                self.op(c, &[y.p(4), P::In(x, preg(RAX)), P::Out(d, preg(RAX)), P::Out(e, preg(RDX))])
            }
            Pair::Div => {
                let r: Vec<VReg> = a.iter().map(|v| self.reg(*v)).collect();
                let d: Vec<VReg> = (0..4).map(|n| dead(self, n)).collect();
                let parts = [
                    P::In(r[0], preg(RAX)),
                    P::In(r[1], preg(RDX)),
                    P::In(r[2], preg(RBX)),
                    P::In(r[3], preg(RCX)),
                    P::Out(d[0], preg(RAX)),
                    P::Out(d[1], preg(RDX)),
                    P::Out(d[2], preg(6)),
                    P::Out(d[3], preg(7)),
                    P::Kill(preg(RBX)),
                    P::Kill(preg(RCX)),
                ];
                self.push(K::Div64, &parts)
            }
            Pair::Shl | Pair::Shr | Pair::Sar => {
                let (x, y) = (self.reg(a[0]), self.reg(a[1]));
                let n = self.count(a[2], 63);
                let (d, e) = (dead(self, 0), dead(self, 1));
                self.push(K::Shift64(p), &[P::Tied(d, x, 4), P::Tied(e, y, 4), P::Late(n, preg(RCX))])
            }
            Pair::Shld | Pair::Shrd => {
                let (x, y) = (self.reg(a[0]), self.reg(a[1]));
                let n = self.f.con(a[2]).unwrap_or(0) as i64;
                let c = if p == Pair::Shld { Shld_rm32_r32_imm8 } else { Shrd_rm32_r32_imm8 };
                let d = dead(self, 0);
                self.op(c, &[P::Tied(d, x, 4), P::Use(y, 4), Self::imm(n)])
            }
            Pair::LtU | Pair::LtS | Pair::Odd => {
                if let Some(d) = outs[0] {
                    let get = self.gets[&v][0].1;
                    if let Some(cc) = self.compare(get) {
                        self.set(d, cc)
                    }
                }
            }
        }
        Ok(())
    }
}
