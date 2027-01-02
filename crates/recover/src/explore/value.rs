//! Values while code is followed: one large graph of expressions in which equal expressions are the
//! same value. Expressions that select between constants stay in that form through arithmetic.

use super::tables::Tables;
use crate::World;
use pretend_core::code::FxMap;
use pretend_ssa::eval::{bytes, from_bytes, word};
use pretend_ssa::fold::{self, signed, Bits};
use pretend_ssa::wide::Alu;
use pretend_ssa::{Build, Func, Inst, Mem, Op, Ty, Val};
use std::cell::Cell;
use std::collections::{BTreeSet, BinaryHeap};
use std::rc::Rc;

/// A place that holds a value.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub enum Slot {
    Reg(u8),
    /// The lowest bytes of a register. The rest is often left over from something else.
    Low(u8, u8),
    /// Number in [`FLAGS`].
    Flag(u8),
    Vec(u8),
    /// A register of x87 by its own number.
    St(u8),
    /// C0 to C3 of x87.
    Status(u8),
    /// What the control register of x87 and that of the vector unit have to be.
    Control,
    Mxcsr,
    /// What they are. Nothing is written to them before it makes a difference.
    Real(u8),
    Mask(u8),
    Stack(i64, u8),
    Private(u64, u8),
    /// What a room is, see [`Extent`]: its address, or what that was calculated as.
    Room(u16, bool),
}

/// Number of the places that most code never uses.
pub const MORE: usize = 40;
const HIGH: usize = 24;

impl Slot {
    /// Index of a place that most code never uses.
    pub fn more(self) -> Option<usize> {
        Some(match self {
            Slot::St(r) => r as usize & 7,
            Slot::Status(n) => 8 | n as usize & 3,
            Slot::Control => 12,
            Slot::Mxcsr => 13,
            Slot::Real(n) => 14 | n as usize & 1,
            Slot::Mask(k) => 16 | k as usize & 7,
            Slot::Vec(r) if r > 15 => HIGH + (r as usize & 15),
            _ => return None,
        })
    }

    pub fn of_more(i: usize) -> Slot {
        match i as u8 {
            r @ 0..=7 => Slot::St(r),
            n @ 8..=11 => Slot::Status(n - 8),
            12 => Slot::Control,
            13 => Slot::Mxcsr,
            n @ 14..=15 => Slot::Real(n - 14),
            k @ 16..=23 => Slot::Mask(k - 16),
            r => Slot::Vec(r - HIGH as u8 + 16),
        }
    }
}

/// An address in the code and the x87 register that is on top there, [`NO_TOP`] if that is not known. The upper half
/// of the second number is that of the content that the code has, see [`World::content`].
pub type Point = (u64, u8);

pub const NO_TOP: u8 = 8;

pub fn top_of(p: Point) -> u8 {
    p.1 & 15
}

pub fn content_of(p: Point) -> u8 {
    p.1 >> 4
}

/// Bits of the flags in EFLAGS.
pub const FLAGS: [u8; 7] = [0, 2, 4, 6, 7, 10, 11];

/// Values that no expression explains.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Leaf {
    /// At the start of the function.
    Start(Slot),
    /// Differs between the ways that lead to this node.
    Join(u32, Slot),
    /// Loaded by an instruction of a node from this address.
    Load(u32, u32, Val, Mem),
    /// Left by a native instruction of a node.
    Out(u32, u32),
    /// Left by one of the calls at the end of a node.
    After(u32, u8, Slot),
}

/// What is certain on a way.
#[derive(Debug)]
pub struct Fact {
    pub what: What,
    pub next: Facts,
    pub deep: u32,
}

pub type Facts = Option<Rc<Fact>>;

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum What {
    Is(Val, bool),
    In(Val, Rc<[u64]>),
    /// Loaded from the address that the second value came from, and nothing was written in between.
    /// Another thread or a device may have changed it, so this only counts for the targets of jumps,
    /// which would lead anywhere then.
    Like(Val, Val),
}

pub fn learn(old: &Facts, what: What) -> Facts {
    let deep = old.as_ref().map_or(0, |f| f.deep) + 1;
    Some(Rc::new(Fact { what, next: old.clone(), deep }))
}

/// The facts that both ways have in common.
pub fn common(a: &Facts, b: &Facts) -> Facts {
    let (mut a, mut b) = (a, b);
    // the start of a part that is the same up to the end
    let mut same: Option<&Facts> = None;
    while let (Some(x), Some(y)) = (a, b) {
        if Rc::ptr_eq(x, y) {
            return same.unwrap_or(a).clone();
        }
        if x.deep == y.deep && x.what == y.what {
            same = same.or(Some(a))
        } else {
            same = None
        }
        let (p, q) = (x.deep, y.deep);
        if p >= q {
            a = &x.next
        }
        if q >= p {
            b = &y.next
        }
    }
    same.cloned().flatten()
}

/// Bits of a value that became bits of another one.
#[derive(Clone, Copy)]
struct Piece {
    of: Val,
    from: u32,
    to: u32,
    n: u32,
}

/// Whether two ways know the same.
pub fn agree(a: &Facts, b: &Facts) -> bool {
    let deep = |f: &Facts| f.as_ref().map(|f| f.deep);
    deep(a) == deep(b) && deep(&common(a, b)) == deep(a)
}

/// How the value of an expression is told apart.
pub enum Choice {
    /// A condition, the value that depends on it, and that value if the condition holds or not.
    Bit(Val, Val, Val, Val),
    Many(Val, Vec<u64>),
}

pub const ANY: u8 = u8::MAX;
/// Values with up to this many possibilities count as known.
const FEW: u32 = 16;
/// Cases of a table.
pub const MOST_CASES: u64 = 1024;
/// Numbers that are told apart one by one where conditions select between them.
const MOST_NUMBERS: usize = 64;
/// Selections inside each other for which the condition of a number is put together.
const MOST_SELECTED: u32 = 8;
const DEEP: usize = 24;
/// How many operations are looked at to find out what a value is put together from.
const PIECES: usize = 32;
/// Distances from the stack pointer that no longer lead to the stack.
pub const FAR: u64 = 1 << 40;
/// Distance between parts of the stack that are apart by a number of bytes that is not constant.
const SPACE: i64 = fold::SPACE;
pub const MOST_ROOMS: usize = 1 << 12;
/// How often the lowest address of a pointer that runs downward is made exact.
const MOST_LOWER: u8 = 8;
/// Most values that are looked at to find an address in one word of a vector, or the size of an index.
const MOST_STEPS: u32 = 64;
/// The same for the places of the stack in an address.
const MOST_PLACES: u32 = 256;
/// Stacks are smaller than this, in code with 64 and with 32 bits. An address further away may be on the
/// other side of zero, where the order of two addresses is another one.
const MOST_STACK: [u64; 2] = [1 << 32, 1 << 26];
/// An index that is further away from zero leads out of every stack.
const MOST_INDEX: i64 = 1 << 31;

/// Which place counts if an address starts at another one on each way to it.
#[derive(Clone, Copy, PartialEq)]
enum Side {
    /// The lowest one, with everything that a loop subtracts.
    Lowest,
    /// The lowest one without that.
    First,
    /// The lowest one in the highest part of the stack, also without that.
    Top,
}

/// The lowest and the highest number, [`i64::MIN`] and [`i64::MAX`] where nothing bounds it.
type Span = (i64, i64);

/// An index of which nothing is known. The constant part of an address is where an array starts, so the
/// index counts from there on unless its definition leads below that.
const UNKNOWN: Span = (0, i64::MAX);

/// Without a limit on one side it is not certain either that the other one is beyond zero.
fn span_of(lo: i64, hi: i64) -> Span {
    let lo = if lo <= -MOST_INDEX { i64::MIN } else { lo };
    let hi = if hi >= MOST_INDEX { i64::MAX } else { hi };
    (if hi == i64::MAX { lo.min(0) } else { lo }, if lo == i64::MIN { hi.max(0) } else { hi })
}

fn plus(a: Span, b: Span) -> Span {
    // an unknown number that something is taken from is an unknown number again
    if a == UNKNOWN && b.1 != i64::MAX || b == UNKNOWN && a.1 != i64::MAX {
        return UNKNOWN;
    }
    let lo = if a.0 == i64::MIN || b.0 == i64::MIN { i64::MIN } else { a.0 + b.0 };
    let hi = if a.1 == i64::MAX || b.1 == i64::MAX { i64::MAX } else { a.1 + b.1 };
    span_of(lo, hi)
}

fn minus(a: Span) -> Span {
    let turn = |n: i64| match n {
        i64::MIN => i64::MAX,
        i64::MAX => i64::MIN,
        n => -n,
    };
    (turn(a.1), turn(a.0))
}

fn times(a: Span, k: i64) -> Span {
    let a = if k < 0 { minus(a) } else { a };
    let k = k.unsigned_abs().min(MOST_INDEX as u64) as i64;
    let side = |n: i64| if k != 0 && matches!(n, i64::MIN | i64::MAX) { n } else { n * k };
    span_of(side(a.0), side(a.1))
}

/// Stack that a function takes with a size that is only known at run time. Inside of the walk it has
/// a constant distance from the entry that nothing else comes near.
pub struct Room {
    /// Where the stack pointer was before.
    pub under: i64,
    /// Where the code takes it.
    pub sites: Vec<Point>,
    pub align: u64,
    /// The code aligns it itself, so nothing tells where it ends.
    pub loose: bool,
    /// The lowest distance from its start that belongs to the function.
    pub low: i64,
    /// The room whose memory this is, if the output has several names for it.
    pub of: usize,
    /// The address of the memory in the output.
    pub base: Val,
    /// The call that left the stack pointer there, for one that removes an unknown number of bytes.
    pub call: Option<super::pops::Site>,
}

/// What a room is on a way, by its number.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Extent {
    pub room: u16,
    /// What the stack pointer was calculated as when the room was made.
    pub value: Val,
    pub base: Val,
}

pub type Extents = Option<Rc<Vec<Extent>>>;

/// The room that a distance from the entry belongs to.
pub fn room_of(n: i64) -> Option<usize> {
    if n > -(FAR as i64) {
        return None;
    }
    let i = ((SPACE / 2).checked_sub(n)? / SPACE - 1) as usize;
    (i < MOST_ROOMS && n.abs_diff(first_of(i)) < FAR).then_some(i)
}

/// The distance that the stack pointer has right after a room was made. It is aligned like the
/// memory of [`Op::Alloc`].
pub fn first_of(room: usize) -> i64 {
    8i64.wrapping_sub((room as i64 + 1).wrapping_mul(SPACE))
}

pub fn is_near(n: i64) -> bool {
    n.unsigned_abs() < FAR || room_of(n).is_some()
}

/// The lowest addresses are never mapped, so the stack is not there.
pub const LOWEST: u64 = 1 << 16;

/// Whether a distance is so small that the address is on the same side of zero as the rest of the stack.
fn is_in_order(n: i64, word: Ty) -> bool {
    n.abs_diff(room_of(n).map_or(0, first_of)) < MOST_STACK[(word == Ty::I32) as usize]
}

/// Compares an address of the stack with a number that is no address.
fn low_and_stack(op: Op, a: Op, b: Op, word: Ty) -> Option<bool> {
    let stack_first = match (a, b) {
        (Op::Stack(n), Op::Con(k)) if is_in_order(n, word) && k <= LOWEST => true,
        (Op::Con(k), Op::Stack(n)) if is_in_order(n, word) && k < LOWEST => false,
        _ => return None,
    };
    match op {
        Op::Eq if stack_first => Some(false),
        Op::Ne if stack_first => Some(true),
        Op::Ult | Op::Ule => Some(!stack_first),
        _ => None,
    }
}

/// Where the part of the stack ends that a distance belongs to.
pub fn end_of(n: i64) -> i64 {
    match room_of(n) {
        Some(i) => first_of(i) + FAR as i64,
        None if n < 0 => 0,
        None => 1 << 20,
    }
}

pub struct Values<'a> {
    pub w: &'a dyn World,
    pub b: Build<'a>,
    pub word: Ty,
    /// The type of a whole vector register.
    pub full: Ty,
    leaves: FxMap<Val, Leaf>,
    ids: FxMap<Leaf, Val>,
    few: Vec<u8>,
    /// The known bits of the values that were asked for. The definition of a value never changes, and
    /// one that differs between ways is a new value without any.
    bits: Vec<Option<Bits>>,
    /// The lowest address of the stack that a value which differs between ways is made of.
    pub bases: FxMap<Val, i64>,
    /// The same for the words in values that are larger, by the byte that they start at.
    pub packed: FxMap<(Val, u32), i64>,
    /// Where the values in `bases` start before a loop makes them lower, see [`Values::starts_at`].
    pub firsts: FxMap<Val, [i64; 2]>,
    lowered: FxMap<Val, u8>,
    /// Values that start at a place of the stack and only get lower in a loop, nothing if one of them
    /// turned out to do something else.
    falls: FxMap<Val, Option<i64>>,
    /// The nodes that relied on such a place, or on a value that had none so far.
    leans: FxMap<Val, BTreeSet<u32>>,
    /// Values whose place turned out to be another one since the last look.
    fell: Vec<Val>,
    /// How far below zero a number starts that differs between ways, as a whole and in its lowest bits.
    starts: FxMap<Val, [i64; 2]>,
    /// The node that is followed.
    pub node: u32,
    /// Values of registers that differ between ways except for the lowest bytes: the unknown value
    /// that they are made of, and the bytes that are the same.
    pub mixed: FxMap<Val, (Val, Val)>,
    /// Constants that move with the program.
    pub moved: FxMap<u64, ()>,
    pub rooms: Vec<Room>,
    /// The room and the address that belong to new memory.
    pub made: FxMap<Val, (usize, Val)>,
    /// What the rooms are in the node that is followed.
    pub here: Extents,
    pub(super) tables: Tables,
}

fn is_plain(op: Op) -> bool {
    matches!(op, Op::Con(_) | Op::Real(_) | Op::Wide(_) | Op::Stack(_))
}

/// An operation of one function for use in another one.
pub fn carried(op: Op, from: &Func, to: &mut Func) -> Op {
    let Op::Shuffle(n) = op else { return op };
    let list = &from.shuffles[n as usize];
    let at = to.shuffles.iter().position(|s| s == list).unwrap_or_else(|| {
        to.shuffles.push(list.clone());
        to.shuffles.len() - 1
    });
    Op::Shuffle(at as u32)
}

pub fn flip(op: Op) -> Option<(Op, bool)> {
    Some(match op {
        Op::Eq => (Op::Ne, false),
        Op::Ne => (Op::Eq, false),
        Op::Ult => (Op::Ule, true),
        Op::Ule => (Op::Ult, true),
        Op::Slt => (Op::Sle, true),
        Op::Sle => (Op::Slt, true),
        _ => return None,
    })
}

impl<'a> Values<'a> {
    pub fn new(w: &'a dyn World, b: Build<'a>, full: Ty) -> Values<'a> {
        let word = b.f.word();
        Values {
            w,
            b,
            word,
            full,
            leaves: FxMap::default(),
            ids: FxMap::default(),
            few: vec![],
            bits: vec![],
            bases: FxMap::default(),
            packed: FxMap::default(),
            firsts: FxMap::default(),
            lowered: FxMap::default(),
            falls: FxMap::default(),
            leans: FxMap::default(),
            fell: vec![],
            starts: FxMap::default(),
            node: 0,
            mixed: FxMap::default(),
            moved: FxMap::default(),
            rooms: vec![],
            made: FxMap::default(),
            here: None,
            tables: Tables::default(),
        }
    }

    /// The room that an address belongs to. Calculations with the stack pointer and any number can give
    /// a distance that only looks like one of a room.
    pub fn room(&self, v: Val) -> Option<usize> {
        match self.b.f.op(v) {
            Op::Stack(n) => room_of(n).filter(|i| *i < self.rooms.len()),
            _ => None,
        }
    }

    /// The addresses in a room that something was calculated with, by their distance from its start.
    pub fn addresses(&self, room: usize) -> Vec<(i64, Val)> {
        let all = self.b.f.insts.iter().enumerate();
        all.filter_map(|(v, i)| match i.op {
            Op::Stack(n) if room_of(n) == Some(room) => Some((n - first_of(room), Val(v as u32))),
            _ => None,
        })
        .collect()
    }

    /// A value as it was calculated, without the constant distances of rooms.
    pub fn real(&mut self, v: Val) -> Val {
        let Some(here) = self.here.clone() else { return v };
        let (mut work, mut seen, mut new) = (vec![v], FxMap::default(), FxMap::default());
        while let Some(v) = work.pop() {
            if seen.insert(v, ()).is_some() || seen.len() > 1000 {
                continue;
            }
            let i = *self.inst(v);
            if let (Op::Stack(n), Some(r)) = (i.op, self.room(v)) {
                let Some(area) = here.iter().find(|a| a.room as usize == r) else { continue };
                let first = self.real(area.value);
                let to = self.offset(first, n.wrapping_sub(first_of(r)) as u64);
                new.insert(v, to);
            } else if self.leaf_of(v).is_none() {
                work.extend(&i.a[..i.op.count()])
            }
        }
        match new.keys().min().copied() {
            Some(least) => self.swap(v, &mut new, least),
            None => v,
        }
    }

    /// The bytes below the stack pointer that a function may use.
    pub fn free(&self) -> i64 {
        if self.w.bits() == 64 && !self.w.windows() {
            128
        } else {
            0
        }
    }

    /// The lowest address of a value that became lower once more. After some times it is the end of
    /// the stack in use, because a loop could go on with this forever.
    pub fn lower(&mut self, v: Val, had: i64, low: i64, end: Option<i64>) -> i64 {
        let times = self.lowered.entry(v).or_default();
        *times = times.saturating_add(1);
        if *times < MOST_LOWER {
            return low;
        }
        let end = end.map(|n| n - self.free());
        had.min(end.unwrap_or(room_of(had).map_or(0, first_of) - FAR as i64 / 2))
    }

    pub fn is_falling(&self, v: Val) -> bool {
        matches!(self.falls.get(&v), Some(Some(_)))
    }

    /// The nodes that relied on the place of something on the stack that was wrong since the last look.
    pub fn misled(&mut self) -> BTreeSet<u32> {
        let all = std::mem::take(&mut self.fell);
        all.iter().filter_map(|v| self.leans.remove(v)).flatten().collect()
    }

    /// Takes note of how far below zero an index starts that gets `x` from one of the ways. Returns whether that is
    /// further than before.
    pub fn starts_from(&mut self, v: Val, x: Val) -> bool {
        let ty = self.ty(x);
        if v == x || !ty.is_int() || self.base(x).is_some() {
            return false;
        }
        // the bits of all parts are kept, so that no part is looked at twice
        self.bits(x);
        let new = [ty, ty.min(Ty::I32)].map(|ty| self.index(x, ty, &Cell::new(MOST_STEPS)).0);
        if new.iter().all(|n| *n >= 0) {
            return false;
        }
        let own = self.mixed.get(&v).map_or(v, |m| m.0);
        let mut any = false;
        for (had, n) in self.starts.entry(own).or_default().iter_mut().zip(new).filter(|s| s.1 < *s.0) {
            // one that got lower twice may go on like that in each round
            *had = if *had < 0 { i64::MIN } else { n };
            any = true
        }
        any
    }

    /// Takes note of an index that nothing keeps above zero.
    pub fn starts_anywhere(&mut self, v: Val) {
        self.starts.insert(v, [i64::MIN; 2]);
    }

    /// The numbers whose sign counts for the one of another number, and whether something is taken from them. There
    /// are none if the number has a limit, because its definition shows how low it gets then.
    pub fn counts_from(&mut self, v: Val) -> Vec<(Val, bool)> {
        let i = *self.inst(v);
        if !i.ty.is_int() {
            return vec![];
        }
        self.bits(v);
        let span = |v: Val| self.index(v, i.ty, &Cell::new(MOST_STEPS));
        if span(v).1 != i64::MAX {
            return vec![];
        }
        match i.op {
            Op::Add => vec![(i.a[0], span(i.a[1]).0 < 0), (i.a[1], span(i.a[0]).0 < 0)],
            Op::Sub => vec![(i.a[0], span(i.a[1]).1 > 0)],
            Op::Mul | Op::And | Op::Or => vec![(i.a[0], false), (i.a[1], false)],
            Op::Select => vec![(i.a[1], false), (i.a[2], false)],
            Op::DivS | Op::RemS | Op::Shl | Op::Sar | Op::Sext | Op::Zext | Op::Trunc => vec![(i.a[0], false)],
            _ => vec![],
        }
    }

    /// Takes note of what a value that differs between ways gets from one of them.
    pub fn falls_from(&mut self, v: Val, x: Val) {
        self.starts_from(v, x);
        let i = *self.inst(x);
        let from = match i.op {
            Op::Sub if self.number(i.a[1]).is_some_and(|k| signed(k, i.ty) > 0) => i.a[0],
            _ => x,
        };
        if from == v {
            return;
        }
        let below = match (self.b.f.op(from), self.falls.get(&from)) {
            (Op::Stack(n), _) if from == x && is_near(n) => Some(n),
            (_, Some(n)) => *n,
            _ if matches!(self.leaf_of(from), Some(Leaf::Join(..))) => {
                self.lean(from);
                return;
            }
            _ => None,
        };
        if matches!(self.falls.get(&from), Some(Some(_))) {
            self.lean(from)
        }
        let old = self.falls.get(&v).copied();
        let new = match (below, old) {
            (_, Some(None)) => return,
            (Some(n), Some(Some(o))) if room_of(n) == room_of(o) => Some(n.max(o)),
            (n, None) => n,
            _ => None,
        };
        if old != Some(new) && self.leans.contains_key(&v) {
            self.fell.push(v)
        }
        self.falls.insert(v, new);
    }

    fn lean(&mut self, v: Val) {
        self.leans.entry(v).or_default().insert(self.node);
    }

    /// How far below a constant place of the stack an address is, and how it is aligned.
    pub fn below(&mut self, v: Val, deep: u32) -> Option<(i64, Val, u64)> {
        let mut top = None;
        let (n, size, align) = self.below_top(v, deep, &mut top)?;
        // what one round of a loop takes is part of the size
        let top = top.unwrap_or(n);
        Some((top, self.offset(size, top.wrapping_sub(n) as u64), align))
    }

    fn below_top(&mut self, v: Val, deep: u32, top: &mut Option<i64>) -> Option<(i64, Val, u64)> {
        let i = *self.inst(v);
        if let Op::Stack(n) = i.op {
            return Some((n, self.con(self.word, 0), 1));
        }
        if let Some(Some(n)) = self.falls.get(&v).copied() {
            let at = self.op(Op::Stack(n), self.word, &[]);
            self.lean(v);
            *top = Some(n);
            return Some((n, self.bin(Op::Sub, at, v), 1));
        }
        if deep == 0 || !matches!(i.op, Op::Add | Op::Sub | Op::And) {
            return None;
        }
        let k = self.number(i.a[1]);
        let (on, other) = if i.op == Op::Add && self.base(i.a[0]).is_none() { (1, 0) } else { (0, 1) };
        let (n, size, align) = self.below_top(i.a[on], deep - 1, top)?;
        match (i.op, k) {
            (Op::Add, Some(k)) => Some((n.wrapping_add(signed(k, i.ty)), size, align)),
            (Op::Sub, Some(k)) => Some((n.wrapping_sub(signed(k, i.ty)), size, align)),
            (Op::And, Some(k)) => {
                let unit = (!k & i.ty.mask()).wrapping_add(1);
                unit.is_power_of_two().then(|| (n, self.offset(size, unit - 1), align.max(unit)))
            }
            (Op::Add, None) if self.base(i.a[other]).is_none() => Some((n, self.bin(Op::Sub, size, i.a[other]), align)),
            (Op::Sub, None) if self.base(i.a[other]).is_none() => Some((n, self.bin(Op::Add, size, i.a[other]), align)),
            _ => None,
        }
    }

    /// How many bytes with a constant place are above a room, and where they start if no other room
    /// is between.
    pub fn above(&self, room: usize) -> (i64, Option<i64>) {
        let (mut sum, mut n) = (0, self.rooms[room].under);
        let under = room_of(n).is_none().then_some(n);
        while let Some(i) = room_of(n) {
            sum += (first_of(i) - n).max(0);
            if !self.rooms[i].loose {
                return (sum, under);
            }
            n = self.rooms[i].under
        }
        (sum + (-n).max(0), under)
    }

    pub fn size(&self) -> usize {
        self.b.f.insts.len()
    }

    pub fn inst(&self, v: Val) -> &Inst {
        self.b.f.inst(v)
    }

    pub fn ty(&self, v: Val) -> Ty {
        self.b.f.ty(v)
    }

    pub fn number(&self, v: Val) -> Option<u64> {
        self.b.f.con(v)
    }

    pub fn leaf(&mut self, l: Leaf, ty: Ty) -> Val {
        if let Some(v) = self.ids.get(&l) {
            if self.ty(*v) == ty {
                return *v;
            }
        }
        let v = self.b.f.new_inst(Op::Param, ty, &[], self.b.from);
        self.ids.insert(l, v);
        self.leaves.insert(v, l);
        v
    }

    pub fn leaf_of(&self, v: Val) -> Option<Leaf> {
        if self.b.f.op(v) == Op::Param {
            self.leaves.get(&v).copied()
        } else {
            None
        }
    }

    pub fn slot_type(&self, s: Slot) -> Ty {
        match s {
            Slot::Reg(_) | Slot::Room(..) => self.word,
            Slot::Flag(_) => Ty::I1,
            Slot::Vec(_) => self.full,
            Slot::St(_) => Ty::F80,
            Slot::Status(_) => Ty::I1,
            Slot::Control | Slot::Real(0) => Ty::I16,
            Slot::Mxcsr | Slot::Real(_) => Ty::I32,
            Slot::Mask(_) => Ty::I64,
            Slot::Low(_, n) | Slot::Stack(_, n) | Slot::Private(_, n) => Ty::of_bytes(n as u32).unwrap_or(Ty::I8),
        }
    }

    pub fn con(&mut self, ty: Ty, v: u64) -> Val {
        self.b.con(ty, v)
    }

    /// The place at the start of a node whose unknown value this is, and the lowest bytes if they
    /// are the same on all ways.
    pub fn joined(&self, v: Val, id: u32) -> Option<(Slot, Option<Val>)> {
        let (v, low) = self.mixed.get(&v).map_or((v, None), |m| (m.0, Some(m.1)));
        match self.leaf_of(v) {
            Some(Leaf::Join(n, s)) if n == id => Some((s, low)),
            _ => None,
        }
    }

    /// An operation, simplified as far as the arguments allow.
    pub fn op(&mut self, op: Op, ty: Ty, a: &[Val]) -> Val {
        if let Op::Image(at) = op {
            self.moved.insert(at, ());
            return self.con(ty, at);
        }
        if a.is_empty() || a.iter().all(|v| matches!(self.b.f.op(*v), Op::Con(_))) {
            return self.b.pure(op, ty, a);
        }
        let v = self.better(op, ty, a).unwrap_or_else(|| {
            let v = self.b.pure(op, ty, a);
            // an operation with a constant such as `x ^ -1` or `0 - x` became one of these
            match self.b.f.op(v) {
                o @ (Op::Not | Op::Neg) if o != op => self.op(o, ty, &[self.inst(v).a[0]]),
                _ => v,
            }
        });
        let v = self.through_tables(v);
        let r = self.by_bit(v);
        self.is_also(v, r);
        r
    }

    pub fn bin(&mut self, op: Op, a: Val, b: Val) -> Val {
        let ty = if op.is_compare() { Ty::I1 } else { self.ty(a) };
        self.op(op, ty, &[a, b])
    }

    pub fn with(&mut self, op: Op, a: Val, k: u64) -> Val {
        let k = self.con(self.ty(a), k);
        self.bin(op, a, k)
    }

    pub fn not(&mut self, v: Val) -> Val {
        self.op(Op::Not, self.ty(v), &[v])
    }

    /// A value with a single unknown bit as a selection by that bit, whatever way it was calculated.
    fn by_bit(&mut self, v: Val) -> Val {
        let i = *self.inst(v);
        if !matches!(i.op, Op::And | Op::Or | Op::Shr) || i.ty == Ty::I1 || self.number(i.a[1]).is_none() {
            return v;
        }
        let b = self.bits(v);
        let free = !b.zero & !b.one & i.ty.mask();
        if free.count_ones() != 1 {
            return v;
        }
        let c = self.bit(v, free.trailing_zeros(), 12);
        let (one, zero) = (self.con(i.ty, b.one & i.ty.mask() | free), self.con(i.ty, b.one & i.ty.mask()));
        self.op(Op::Select, i.ty, &[c, one, zero])
    }

    fn better(&mut self, op: Op, ty: Ty, a: &[Val]) -> Option<Val> {
        let x = a[0];
        let i = *self.inst(x);
        match op {
            Op::Lane(n) => return Some(self.lane(x, n as u32, ty)),
            Op::Put(n) => return Some(self.put(x, n as u32, a[1])),
            Op::Trunc => return Some(self.piece(x, 0, ty)),
            Op::Raw => return Some(self.raw(x, ty)),
            _ if !ty.is_int() || !i.ty.is_int() => return None,
            Op::Zext | Op::Sext if i.ty == Ty::I1 && ty != Ty::I1 => {
                let (one, zero) = (self.con(ty, if op == Op::Zext { 1 } else { u64::MAX }), self.con(ty, 0));
                return Some(self.b.select(x, one, zero));
            }
            Op::Select => return self.select(x, a[1], a[2]),
            _ => {}
        }
        if let Some(v) = self.through_select(op, ty, a) {
            return Some(v);
        }
        if op == Op::Not {
            if let Some((o, swap)) = flip(i.op) {
                let (p, q) = if swap { (i.a[1], i.a[0]) } else { (i.a[0], i.a[1]) };
                return Some(self.b.bin(o, p, q));
            }
            let under = |s: &Self, v: Val| (s.b.f.op(v) == Op::Not).then(|| s.inst(v).a[0]);
            return match i.op {
                // ~(~a - b) = a + b
                Op::Sub => under(self, i.a[0]).map(|p| self.bin(Op::Add, p, i.a[1])),
                Op::Neg => Some(self.offset(i.a[0], u64::MAX)),
                // ~(~a + b) = a - b
                Op::Add => match (under(self, i.a[0]), under(self, i.a[1])) {
                    (Some(p), _) => Some(self.bin(Op::Sub, p, i.a[1])),
                    (_, Some(q)) => Some(self.bin(Op::Sub, q, i.a[0])),
                    // ~(-a + b) = a - b - 1
                    _ if self.b.f.op(i.a[0]) == Op::Neg => {
                        let v = self.bin(Op::Sub, self.inst(i.a[0]).a[0], i.a[1]);
                        Some(self.offset(v, u64::MAX))
                    }
                    _ => None,
                },
                Op::And | Op::Or => {
                    let (p, q) = (under(self, i.a[0])?, under(self, i.a[1])?);
                    Some(self.bin(if i.op == Op::And { Op::Or } else { Op::And }, p, q))
                }
                _ => None,
            };
        }
        if op == Op::Neg {
            if i.op == Op::Not {
                return Some(self.offset(i.a[0], 1));
            }
            if !matches!(i.op, Op::Add | Op::Sub) {
                return None;
            }
            // -(-a + b) = a - b, -(-a - b) = a + b and the same with ~a = -a - 1
            let under = *self.inst(i.a[0]);
            if matches!(under.op, Op::Neg | Op::Not) {
                let v = self.bin(if i.op == Op::Add { Op::Sub } else { Op::Add }, under.a[0], i.a[1]);
                return Some(if under.op == Op::Not { self.offset(v, 1) } else { v });
            }
            return (i.op == Op::Sub).then(|| self.bin(Op::Sub, i.a[1], i.a[0]));
        }
        if a.len() < 2 {
            return None;
        }
        let y = a[1];
        let j = *self.inst(y);
        if let (Op::Stack(p), Op::Stack(q)) = (i.op, j.op) {
            if room_of(p) != room_of(q) {
                let (p, q) = (self.real(x), self.real(y));
                return ((p, q) != (x, y)).then(|| self.op(op, ty, &[p, q]));
            }
            let r = match op {
                Op::Eq => (p ^ q) as u64 & self.word.mask() == 0,
                Op::Ne => (p ^ q) as u64 & self.word.mask() != 0,
                _ if !is_in_order(p, self.word) || !is_in_order(q, self.word) => return None,
                Op::Ult | Op::Slt => p < q,
                Op::Ule | Op::Sle => p <= q,
                _ => return None,
            };
            return Some(self.con(Ty::I1, r as u64));
        }
        if let Some(truth) = low_and_stack(op, i.op, j.op, self.word) {
            return Some(self.con(Ty::I1, truth as u64));
        }
        if op.commutes() && is_plain(i.op) && !is_plain(j.op) {
            return Some(self.op(op, ty, &[y, x]));
        }
        if op == Op::Or {
            for (x, y) in [(x, y), (y, x)] {
                if let Some(v) = self.whole(x, y) {
                    return Some(v);
                }
            }
        }
        if matches!(op, Op::Or | Op::Xor | Op::Add) && j.op.count() > 0 {
            if let Some(v) = self.joined_pieces(x, y) {
                return Some(v);
            }
        }
        let k = match j.op {
            Op::Con(k) => k,
            Op::Stack(_) if op == Op::Add => return self.on_stack(x, y),
            _ => return self.pair(op, ty, x, y),
        };
        match op {
            Op::Add => Some(self.offset(x, k)),
            Op::Sub => Some(self.offset(x, k.wrapping_neg())),
            Op::And => {
                if let Op::Stack(n) = i.op {
                    let b = self.bits(x);
                    let gone = !k & ty.mask();
                    return ((b.zero | b.one) & gone == gone)
                        .then(|| self.b.stack(n.wrapping_sub((b.one & gone) as i64)));
                }
                let v = self.strip(x, k);
                if self.b.f.op(v) == Op::And {
                    let [v, c, _] = self.inst(v).a;
                    if let Some(c) = self.number(c) {
                        return Some(self.b.with(Op::And, v, c & k));
                    }
                }
                (v != x).then(|| self.op(Op::And, ty, &[v, y]))
            }
            Op::Or | Op::Xor if i.op == op => {
                let c = self.number(i.a[1])?;
                let k = if op == Op::Or { c | k } else { c ^ k };
                Some(self.b.with(op, i.a[0], k))
            }
            Op::Shr | Op::Shl if i.op == op => {
                let c = self.number(i.a[1])?.saturating_add(k);
                // the type may be too small for the sum
                Some(if c < ty.bits() as u64 { self.b.with(op, i.a[0], c) } else { self.con(ty, 0) })
            }
            Op::Eq | Op::Ne => match i.op {
                Op::Add => {
                    let c = self.number(i.a[1])?;
                    Some(self.with(op, i.a[0], k.wrapping_sub(c)))
                }
                Op::Sub if self.number(i.a[1]).is_some() => {
                    let c = self.number(i.a[1])?;
                    Some(self.with(op, i.a[0], k.wrapping_add(c)))
                }
                Op::Sub | Op::Xor if k == 0 => Some(self.bin(op, i.a[0], i.a[1])),
                Op::Xor => {
                    let c = self.number(i.a[1])?;
                    Some(self.with(op, i.a[0], k ^ c))
                }
                Op::Not => Some(self.with(op, i.a[0], !k)),
                Op::Zext => {
                    let from = self.ty(i.a[0]);
                    (k <= from.mask()).then(|| self.with(op, i.a[0], k))
                }
                _ => None,
            },
            _ => None,
        }
    }

    /// A value whose bits were taken apart and put together again: `x & !m | x & m`. The part may
    /// have been combined with a constant in between.
    fn whole(&mut self, x: Val, y: Val) -> Option<Val> {
        let i = *self.inst(x);
        let gone = match i.op {
            Op::And => !self.number(i.a[1])? & i.ty.mask(),
            _ => return None,
        };
        let at = gone.trailing_zeros();
        let part = Ty::int(gone.count_ones())?;
        if gone == 0 || gone >> at != part.mask() || gone == i.ty.mask() {
            return None;
        }
        let mut low = *self.inst(y);
        if at != 0 {
            if low.op != Op::Shl || self.number(low.a[1]) != Some(at as u64) {
                return None;
            }
            low = *self.inst(low.a[0]);
        }
        if low.op != Op::Zext || self.ty(low.a[0]) != part {
            return None;
        }
        let v = self.piece(i.a[0], at, part);
        if low.a[0] == v {
            return Some(i.a[0]);
        }
        let j = *self.inst(low.a[0]);
        if !matches!(j.op, Op::And | Op::Or | Op::Xor) || j.a[0] != v {
            return None;
        }
        let k = self.number(j.a[1])? << at;
        let k = if j.op == Op::And { k | !gone & i.ty.mask() } else { k };
        Some(self.with(j.op, i.a[0], k))
    }

    /// A value that was cut into pieces and put together again from them.
    fn joined_pieces(&mut self, x: Val, y: Val) -> Option<Val> {
        let ty = self.ty(x);
        if self.bits(x).may() & self.bits(y).may() & ty.mask() != 0 {
            return None;
        }
        let (mut all, mut left) = (vec![], PIECES);
        for v in [x, y] {
            self.pieces(v, Piece { of: v, from: 0, to: 0, n: ty.bits() }, &mut all, &mut left)?
        }
        all.sort_by_key(|p| p.to);
        let first = *all.first()?;
        let mut n = 0;
        for p in &all {
            if (p.of, p.from, p.to) != (first.of, first.from + n, n) {
                return None;
            }
            n += p.n
        }
        let v = self.piece(first.of, first.from, Ty::int(n)?);
        Some(if n == ty.bits() { v } else { self.op(Op::Zext, ty, &[v]) })
    }

    /// Finds out which bits of which values some bits of this one are. Bits that are 0 are left out.
    fn pieces(&mut self, v: Val, p: Piece, all: &mut Vec<Piece>, left: &mut usize) -> Option<()> {
        *left = left.checked_sub(1)?;
        let i = *self.inst(v);
        let part = |from: u32, to: u32, n: u32| Piece { of: v, from, to, n };
        let count = match i.op {
            Op::Shl | Op::Shr => self.number(i.a[1]).filter(|k| *k < i.ty.bits() as u64).map(|k| k as u32),
            _ => None,
        };
        let mask = u64::MAX >> (64 - p.n);
        if (self.bits(v).may() & i.ty.mask()) >> p.from & mask == 0 {
            return Some(());
        }
        match (i.op, count) {
            (Op::Con(_), _) => None,
            (Op::Trunc, _) => self.pieces(i.a[0], p, all, left),
            (Op::Zext, _) => {
                let n = p.n.min(self.ty(i.a[0]).bits().checked_sub(p.from)?);
                self.pieces(i.a[0], part(p.from, p.to, n), all, left)
            }
            (Op::Shr, Some(k)) => {
                let n = p.n.min(i.ty.bits().checked_sub(k + p.from)?);
                self.pieces(i.a[0], part(p.from + k, p.to, n), all, left)
            }
            (Op::Shl, Some(k)) => {
                let gone = k.saturating_sub(p.from);
                self.pieces(i.a[0], part(p.from + gone - k, p.to + gone, p.n.checked_sub(gone)?), all, left)
            }
            (Op::Or | Op::Xor | Op::Add, _) if self.bits(i.a[0]).may() & self.bits(i.a[1]).may() == 0 => {
                self.pieces(i.a[0], p, all, left)?;
                self.pieces(i.a[1], p, all, left)
            }
            (Op::And, _) if self.number(i.a[1]).is_some_and(|k| k >> p.from & mask != 0) => {
                let k = self.number(i.a[1])? >> p.from & mask;
                let from = k.trailing_zeros();
                let n = (k >> from).trailing_ones();
                if k >> from >> (n - 1) != 1 {
                    return None;
                }
                self.pieces(i.a[0], part(p.from + from, p.to + from, n), all, left)
            }
            _ => {
                all.push(Piece { of: v, ..p });
                Some(())
            }
        }
    }

    fn pair(&mut self, op: Op, ty: Ty, x: Val, y: Val) -> Option<Val> {
        let (i, j) = (*self.inst(x), *self.inst(y));
        match op {
            Op::And | Op::Or if j.op == Op::Select || i.op == Op::Select => self.masked(op, ty, x, y),
            Op::Xor if i.op == Op::Xor && i.a[1] == y => Some(i.a[0]),
            Op::Xor if i.op == Op::Xor && i.a[0] == y => Some(i.a[1]),
            Op::Xor if j.op == Op::Xor && j.a[1] == x => Some(j.a[0]),
            Op::Xor if j.op == Op::Xor && j.a[0] == x => Some(j.a[1]),
            Op::Sub if i.op == Op::Add && i.a[1] == y => Some(i.a[0]),
            Op::Sub if i.op == Op::Add && i.a[0] == y => Some(i.a[1]),
            Op::Add if i.op == Op::Sub && i.a[1] == y => Some(i.a[0]),
            Op::Add if j.op == Op::Sub && j.a[1] == x => Some(j.a[0]),
            // constants move to the outside, so that addresses with the same base are recognized
            Op::Add if matches!(i.op, Op::Add | Op::Sub) && self.number(i.a[1]).is_some() => {
                let k = self.number(i.a[1])?;
                let v = self.op(Op::Add, ty, &[i.a[0], y]);
                Some(self.offset(v, if i.op == Op::Add { k } else { k.wrapping_neg() }))
            }
            Op::Add if matches!(j.op, Op::Add | Op::Sub) && self.number(j.a[1]).is_some() => {
                let k = self.number(j.a[1])?;
                let v = self.op(Op::Add, ty, &[x, j.a[0]]);
                Some(self.offset(v, if j.op == Op::Add { k } else { k.wrapping_neg() }))
            }
            _ => None,
        }
    }

    /// Code without branches selects with a mask that has all bits or none.
    fn masked(&mut self, op: Op, ty: Ty, x: Val, y: Val) -> Option<Val> {
        let (i, j) = (*self.inst(x), *self.inst(y));
        if i.op == Op::Select && j.op == Op::Select && i.a[0] == j.a[0] {
            let zero = |s: &Self, v: Val| s.number(v) == Some(0);
            if op == Op::Or && (zero(self, i.a[1]) || zero(self, j.a[1])) && (zero(self, i.a[2]) || zero(self, j.a[2]))
            {
                let (yes, no) = (self.bin(op, i.a[1], j.a[1]), self.bin(op, i.a[2], j.a[2]));
                return Some(self.op(Op::Select, ty, &[i.a[0], yes, no]));
            }
        }
        for (s, other) in [(j, x), (i, y)] {
            if s.op != Op::Select {
                continue;
            }
            let (yes, no) = match (self.number(s.a[1]), self.number(s.a[2])) {
                (Some(0), Some(k)) if k == ty.mask() => (false, true),
                (Some(k), Some(0)) if k == ty.mask() => (true, false),
                _ => continue,
            };
            let side = |s: &mut Self, all: bool| match (op, all) {
                (Op::And, true) | (Op::Or, false) => other,
                _ => s.con(ty, if all { ty.mask() } else { 0 }),
            };
            let (yes, no) = (side(self, yes), side(self, no));
            return Some(self.op(Op::Select, ty, &[s.a[0], yes, no]));
        }
        None
    }

    /// Something added to an address of the stack, which stays the second argument.
    fn on_stack(&mut self, x: Val, y: Val) -> Option<Val> {
        let i = *self.inst(x);
        if !matches!(i.op, Op::Add | Op::Sub) {
            return None;
        }
        let k = self.number(i.a[1])?;
        let y = self.offset(y, if i.op == Op::Add { k } else { k.wrapping_neg() });
        Some(self.bin(Op::Add, i.a[0], y))
    }

    pub fn offset(&mut self, v: Val, k: u64) -> Val {
        let ty = self.ty(v);
        let i = *self.inst(v);
        let (mut x, mut k) = (v, k);
        if let (Op::Add | Op::Sub, Some(c)) =
            (i.op, i.a.get(1).filter(|v| **v != Val::NONE).and_then(|v| self.number(*v)))
        {
            x = i.a[0];
            k = if i.op == Op::Add { k.wrapping_add(c) } else { k.wrapping_sub(c) }
        } else if let (Op::Add, true) = (i.op, i.a[1] != Val::NONE && matches!(self.b.f.op(i.a[1]), Op::Stack(_))) {
            let base = self.offset(i.a[1], k);
            return self.b.bin(Op::Add, i.a[0], base);
        }
        let k = k & ty.mask();
        let s = signed(k, ty);
        if k == 0 {
            x
        } else if s < 0 && s != i64::MIN && matches!(ty, Ty::I32 | Ty::I64) {
            self.b.with(Op::Sub, x, s.unsigned_abs())
        } else {
            self.b.with(Op::Add, x, k)
        }
    }

    /// Without the parts of a bitwise expression that cannot reach any of these bits.
    fn strip(&mut self, mut v: Val, mask: u64) -> Val {
        for _ in 0..DEEP {
            let i = *self.inst(v);
            v = match i.op {
                Op::Or | Op::Xor if self.bits(i.a[1]).may() & mask == 0 => i.a[0],
                Op::Or | Op::Xor if self.bits(i.a[0]).may() & mask == 0 => i.a[1],
                Op::And if self.number(i.a[1]).is_some_and(|k| k & mask == mask) => i.a[0],
                _ => break,
            }
        }
        v
    }

    fn select(&mut self, c: Val, a: Val, b: Val) -> Option<Val> {
        let ty = self.ty(a);
        if a == b {
            return Some(a);
        }
        if ty == Ty::I1 {
            return match (self.number(a), self.number(b)) {
                (Some(1), Some(_)) => Some(c),
                (Some(_), Some(_)) => Some(self.not(c)),
                (Some(1), None) => Some(self.bin(Op::Or, c, b)),
                (Some(_), None) => {
                    let c = self.not(c);
                    Some(self.bin(Op::And, c, b))
                }
                (None, Some(0)) => Some(self.bin(Op::And, c, a)),
                (None, Some(_)) => {
                    let c = self.not(c);
                    Some(self.bin(Op::Or, c, a))
                }
                _ => None,
            };
        }
        // a side that asks the same question again
        let again =
            |s: &Self, v: Val, n: usize| (s.b.f.op(v) == Op::Select && s.inst(v).a[0] == c).then(|| s.inst(v).a[n]);
        let (x, y) = (again(self, a, 1).unwrap_or(a), again(self, b, 2).unwrap_or(b));
        (x != a || y != b).then(|| self.op(Op::Select, ty, &[c, x, y]))
    }

    /// An operation on constants and selections between constants with one condition.
    fn through_select(&mut self, op: Op, ty: Ty, a: &[Val]) -> Option<Val> {
        if !op.is_pure() || a.len() > 2 {
            return None;
        }
        let mut c = None;
        let mut sides = [[Val::NONE; 2]; 2];
        for (n, v) in a.iter().enumerate() {
            let i = self.inst(*v);
            if is_plain(i.op) {
                sides[0][n] = *v;
                sides[1][n] = *v;
                continue;
            }
            if i.op != Op::Select || c.is_some_and(|c| c != i.a[0]) {
                return None;
            }
            let i = *i;
            if !is_plain(self.b.f.op(i.a[1])) || !is_plain(self.b.f.op(i.a[2])) {
                return None;
            }
            c = Some(i.a[0]);
            sides[0][n] = i.a[1];
            sides[1][n] = i.a[2]
        }
        let c = c?;
        let yes = self.op(op, ty, &sides[0][..a.len()]);
        let no = self.op(op, ty, &sides[1][..a.len()]);
        if !is_plain(self.b.f.op(yes)) || !is_plain(self.b.f.op(no)) {
            return None;
        }
        Some(self.op(Op::Select, ty, &[c, yes, no]))
    }

    /// The bits of an integer from `at` on.
    pub fn piece(&mut self, v: Val, at: u32, ty: Ty) -> Val {
        self.part(v, at, ty, 4)
    }

    fn part(&mut self, mut v: Val, mut at: u32, ty: Ty, deep: u32) -> Val {
        let want = ty.mask();
        for _ in 0..DEEP {
            let i = *self.inst(v);
            let w = i.ty.bits();
            if at >= w {
                return self.con(ty, 0);
            }
            if at == 0 && i.ty == ty {
                return v;
            }
            let count = |s: &Self| s.number(i.a[1]).filter(|k| *k < w as u64).map(|k| k as u32);
            match i.op {
                Op::Con(k) => return self.con(ty, k >> at),
                Op::Zext => v = i.a[0],
                Op::Trunc if at + ty.bits() <= w => v = i.a[0],
                Op::Lane(k) if at % 8 == 0 && ty != Ty::I1 && at + ty.bits() <= w => {
                    let new = self.lane(i.a[0], k as u32 + at / 8, ty);
                    // several small parts of a result would make all of its register count as used
                    if matches!(self.b.f.op(new), Op::Lane(_)) {
                        break;
                    }
                    return new;
                }
                Op::Sext if at + ty.bits() <= self.ty(i.a[0]).bits() => v = i.a[0],
                Op::Shl => match count(self) {
                    Some(k) if at >= k && at + ty.bits() <= w => {
                        v = i.a[0];
                        at -= k
                    }
                    Some(k) if at + ty.bits() <= k => return self.con(ty, 0),
                    _ => break,
                },
                Op::Shr => match count(self) {
                    Some(k) if at + k + ty.bits() <= w || ty == Ty::I1 => {
                        v = i.a[0];
                        at += k
                    }
                    _ => break,
                },
                Op::And | Op::Or | Op::Xor => {
                    let s = self.strip(v, want << at);
                    if s == v {
                        break;
                    }
                    v = s
                }
                _ => break,
            }
        }
        let known = self.bits(v);
        if (known.zero | known.one) >> at & want == want {
            return self.con(ty, known.one >> at);
        }
        let i = *self.inst(v);
        // a sum in fewer bits than are wanted wraps around before it is extended
        let sum = at == 0 && ty.bits() <= i.ty.bits() && matches!(i.op, Op::Add | Op::Sub | Op::Mul);
        let each = sum || matches!(i.op, Op::And | Op::Or | Op::Xor);
        if each && ty != Ty::I1 && deep > 0 {
            let p = self.part(i.a[0], at, ty, deep - 1);
            if self.is_known(p) {
                let q = self.part(i.a[1], at, ty, deep - 1);
                if self.is_known(q) {
                    return self.bin(i.op, p, q);
                }
            }
        }
        if i.op == Op::Select && is_plain(self.b.f.op(i.a[1])) && is_plain(self.b.f.op(i.a[2])) {
            if let (Some(p), Some(q)) = (self.number(i.a[1]), self.number(i.a[2])) {
                let (p, q) = (self.con(ty, p >> at), self.con(ty, q >> at));
                return self.op(Op::Select, ty, &[i.a[0], p, q]);
            }
        }
        if ty == Ty::I1 {
            return self.bit(v, at, 4);
        }
        if at > 0 {
            v = self.b.with(Op::Shr, v, at as u64);
            v = self.through_tables(v)
        }
        if self.ty(v).bits() < ty.bits() {
            self.op(Op::Zext, ty, &[v])
        } else {
            let v = self.b.trunc(v, ty);
            self.through_tables(v)
        }
    }

    /// One bit of an integer as a condition.
    pub fn bit(&mut self, v: Val, at: u32, deep: u32) -> Val {
        let i = *self.inst(v);
        if i.ty == Ty::I1 {
            return v;
        }
        let known = self.bits(v);
        if (known.zero | known.one) >> at & 1 == 1 {
            return self.con(Ty::I1, known.one >> at & 1);
        }
        if deep > 0 {
            match i.op {
                Op::And | Op::Or | Op::Xor => {
                    let (x, y) = (self.bit(i.a[0], at, deep - 1), self.bit(i.a[1], at, deep - 1));
                    return self.bin(i.op, x, y);
                }
                Op::Not => {
                    let x = self.bit(i.a[0], at, deep - 1);
                    return self.not(x);
                }
                Op::Select => {
                    let (x, y) = (self.bit(i.a[1], at, deep - 1), self.bit(i.a[2], at, deep - 1));
                    return self.op(Op::Select, Ty::I1, &[i.a[0], x, y]);
                }
                Op::Zext | Op::Trunc if at < self.ty(i.a[0]).bits() => return self.bit(i.a[0], at, deep - 1),
                Op::Shr | Op::Shl => {
                    if let Some(k) = self.number(i.a[1]).filter(|k| *k < 64).map(|k| k as u32) {
                        if i.op == Op::Shr && at + k < i.ty.bits() {
                            return self.bit(i.a[0], at + k, deep - 1);
                        }
                        if i.op == Op::Shl && at >= k {
                            return self.bit(i.a[0], at - k, deep - 1);
                        }
                    }
                }
                _ => {}
            }
        }
        if at + 1 == i.ty.bits() {
            let v = self.b.with(Op::Slt, v, 0);
            return self.through_tables(v);
        }
        let mut v = v;
        if at > 0 {
            v = self.b.with(Op::Shr, v, at as u64);
            v = self.through_tables(v)
        }
        let v = self.b.trunc(v, Ty::I1);
        self.through_tables(v)
    }

    /// Bits that something else than the definition of a value tells.
    pub(super) fn learn_bits(&mut self, v: Val, b: Bits) {
        let n = self.b.f.insts.len();
        self.bits.resize(n, None);
        self.bits[v.0 as usize] = Some(b);
        if self.few.len() < n {
            self.few.resize(n, 0)
        }
        self.few[v.0 as usize] = ANY
    }

    fn content(&self, v: Val) -> Option<[u8; 64]> {
        match self.b.f.op(v) {
            Op::Con(k) | Op::Real(k) => Some(bytes(&word(k))),
            Op::Wide(n) => self.b.f.wide.get(n as usize).copied(),
            _ => None,
        }
    }

    pub fn constant(&mut self, ty: Ty, mut v: [u8; 64]) -> Val {
        if ty.is_int() {
            return self.con(ty, from_bytes(&v)[0]);
        }
        v[ty.bytes() as usize..].fill(0);
        self.b.wide(ty, v)
    }

    /// The same bits as an integer or floating-point number of the same size.
    pub fn raw(&mut self, v: Val, ty: Ty) -> Val {
        let i = *self.inst(v);
        if i.ty == ty {
            return v;
        }
        match i.op {
            Op::Raw => self.raw(i.a[0], ty),
            Op::Lane(_) => self.b.pure(i.op, ty, &i.a[..1]),
            Op::Undef => self.b.undef(ty),
            Op::Con(k) | Op::Real(k) => self.constant(ty, bytes(&word(k))),
            _ => self.b.pure(Op::Raw, ty, &[v]),
        }
    }

    /// The bytes of any value from `at` on. The registers of x87 have no parts.
    pub fn lane(&mut self, mut v: Val, mut at: u32, ty: Ty) -> Val {
        let n = ty.bytes();
        for _ in 0..DEEP {
            let i = *self.inst(v);
            if at == 0 && i.ty == ty {
                return v;
            }
            if i.ty.is_int() {
                let Some(int) = Ty::int(ty.bits()).filter(|_| ty.is_float()) else {
                    return self.piece(v, at * 8, ty);
                };
                let v = self.piece(v, at * 8, int);
                return self.raw(v, ty);
            }
            if i.ty.is_float() {
                let Some(int) = Ty::int(i.ty.bits()) else { return self.b.undef(ty) };
                v = self.raw(v, int);
                continue;
            }
            match i.op {
                Op::Wide(_) => {
                    let all = self.content(v).unwrap_or([0; 64]);
                    let mut some = [0; 64];
                    some[..n as usize].copy_from_slice(&all[at as usize..(at + n) as usize]);
                    return self.constant(ty, some);
                }
                Op::Undef => return self.b.undef(ty),
                Op::Lane(k) => (v, at) = (i.a[0], at + k as u32),
                Op::Put(k) => {
                    let (k, m) = (k as u32, self.ty(i.a[1]).bytes());
                    if at >= k && at + n <= k + m {
                        (v, at) = (i.a[1], at - k)
                    } else if at + n <= k || at >= k + m {
                        v = i.a[0]
                    } else {
                        break;
                    }
                }
                Op::Shuffle(l) => match self.taken(l, at, n) {
                    Some((side, from)) => (v, at) = (i.a[side], from),
                    None => break,
                },
                _ => break,
            }
        }
        self.b.pure(Op::Lane(at as u8), ty, &[v])
    }

    /// Which argument of a shuffle these bytes come from, and from where on, if they stay together.
    fn taken(&self, list: u32, at: u32, n: u32) -> Option<(usize, u32)> {
        let all = self.b.f.shuffles.get(list as usize)?;
        let some = all.get(at as usize..(at + n) as usize)?;
        let (first, size) = (*some.first()? as usize, all.len());
        let together = some.iter().enumerate().all(|(k, b)| *b as usize == first + k);
        let side = first / size;
        (together && side < 2 && (first + n as usize - 1) / size == side).then_some((side, (first % size) as u32))
    }

    pub fn put(&mut self, mut old: Val, at: u32, v: Val) -> Val {
        let (ty, n) = (self.ty(old), self.ty(v).bytes());
        if n == ty.bytes() {
            return v;
        }
        while let Op::Put(k) = self.b.f.op(old) {
            let a = self.inst(old).a;
            if (k as u32) < at || k as u32 + self.ty(a[1]).bytes() > at + n {
                break;
            }
            old = a[0]
        }
        if let (Some(mut all), Some(new)) = (self.content(old), self.content(v)) {
            all[at as usize..(at + n) as usize].copy_from_slice(&new[..n as usize]);
            return self.constant(ty, all);
        }
        if self.b.f.op(v) == Op::Lane(at as u8) && self.inst(v).a[0] == old {
            return old;
        }
        self.b.pure(Op::Put(at as u8), ty, &[old, v])
    }

    /// The bits of a value that are known, however long the way to them is. Code that writes the
    /// lowest byte of a register over and over makes the rest of it longer each time.
    pub fn bits(&mut self, v: Val) -> Bits {
        if let Some(b) = self.bits.get(v.0 as usize).copied().flatten() {
            return b;
        }
        self.bits.resize(self.b.f.insts.len(), None);
        let mut work = vec![v];
        let mut last = Bits::default();
        while let Some(v) = work.last().copied() {
            let (n, all) = (work.len(), &self.bits);
            last = fold::through(self.b.f, v, &mut |a| {
                all[a.0 as usize].unwrap_or_else(|| {
                    work.push(a);
                    Bits::default()
                })
            });
            if work.len() == n {
                self.bits[v.0 as usize] = Some(last);
                work.pop();
            }
        }
        last
    }

    /// How many values are possible, [`ANY`] if it is not known to be few.
    pub fn few(&mut self, v: Val) -> u8 {
        self.few_of(v, 12)
    }

    fn few_of(&mut self, v: Val, deep: u32) -> u8 {
        if let Some(n) = self.few.get(v.0 as usize).filter(|n| **n != 0) {
            return *n;
        }
        let i = *self.inst(v);
        let n = match i.op {
            Op::Con(_) | Op::Real(_) | Op::Stack(_) | Op::Wide(_) => 1,
            _ if i.ty == Ty::I1 => 2,
            Op::Param | Op::Undef => ANY,
            _ if deep == 0 => return ANY,
            _ => {
                let mut n = 1u32;
                for a in &i.a[..i.op.count()] {
                    let m = self.few_of(*a, deep - 1);
                    n = if m == ANY { 1000 } else { n.saturating_mul(m as u32).min(1000) }.max(n)
                }
                if n > FEW && i.ty.is_int() {
                    let b = self.bits(v);
                    let open = (b.may() & !b.one & i.ty.mask()).count_ones();
                    n = 1 << open.min(9)
                }
                if n > FEW {
                    ANY
                } else {
                    n as u8
                }
            }
        };
        if self.few.len() <= v.0 as usize {
            self.few.resize(self.b.f.insts.len().max(v.0 as usize + 1), 0)
        }
        self.few[v.0 as usize] = n;
        n
    }

    /// Whether the possible values are known.
    pub fn is_known(&mut self, v: Val) -> bool {
        self.few(v) != ANY
    }

    /// Fixed bytes of the program at a constant address.
    pub fn fixed(&mut self, at: u64, ty: Ty) -> Option<Val> {
        let mut all = [0; 64];
        if !self.w.fixed(at, &mut all[..ty.bytes() as usize]) {
            return None;
        }
        let v = self.constant(ty, all);
        if ty == self.word && self.w.moves(at) {
            self.moved.insert(from_bytes(&all)[0], ());
        }
        Some(v)
    }

    /// The value with others in place of some of its parts.
    pub fn swap(&mut self, v: Val, new: &mut FxMap<Val, Val>, least: Val) -> Val {
        if v < least {
            return v;
        }
        let mut work = vec![(v, false)];
        while let Some((v, ready)) = work.pop() {
            if new.contains_key(&v) {
                continue;
            }
            let i = *self.inst(v);
            let load = match self.leaf_of(v) {
                Some(Leaf::Load(_, _, at, m)) if m == Mem::FLAT => Some(at),
                _ => None,
            };
            let args: [Val; 3] = if let Some(at) = load { [at, Val::NONE, Val::NONE] } else { i.a };
            let n = if load.is_some() { 1 } else { i.op.count() };
            if n == 0 || args[..n].iter().all(|a| *a < least) {
                new.insert(v, v);
                continue;
            }
            if !ready {
                work.push((v, true));
                work.extend(args[..n].iter().filter(|a| **a >= least && !new.contains_key(a)).map(|a| (*a, false)));
                continue;
            }
            let to = args.map(|a| if a == Val::NONE { a } else { new.get(&a).copied().unwrap_or(a) });
            let r = if to == args {
                v
            } else if load.is_some() {
                match self.number(to[0]) {
                    Some(at) => self.fixed(at, i.ty),
                    None => self.from_table(to[0], i.ty),
                }
                .unwrap_or(v)
            } else {
                self.op(i.op, i.ty, &to[..n])
            };
            new.insert(v, r);
        }
        new[&v]
    }

    /// The values that follow if a condition is known.
    pub fn assume(&mut self, c: Val, truth: bool, new: &mut FxMap<Val, Val>) {
        let mut work = vec![(c, truth)];
        while let Some((c, truth)) = work.pop() {
            let i = *self.inst(c);
            if matches!(i.op, Op::Con(_)) {
                continue;
            }
            let k = self.con(Ty::I1, truth as u64);
            new.insert(c, k);
            match i.op {
                Op::Not => work.push((i.a[0], !truth)),
                Op::And if truth => work.extend([(i.a[0], true), (i.a[1], true)]),
                Op::Or if !truth => work.extend([(i.a[0], false), (i.a[1], false)]),
                Op::Eq | Op::Ne if truth == (i.op == Op::Eq) && self.number(i.a[1]).is_some() => {
                    new.insert(i.a[0], i.a[1]);
                }
                _ => {}
            }
            if let Some((o, swap)) = flip(i.op) {
                let (p, q) = if swap { (i.a[1], i.a[0]) } else { (i.a[0], i.a[1]) };
                let (other, k) = (self.b.bin(o, p, q), self.con(Ty::I1, !truth as u64));
                new.insert(other, k);
            }
        }
    }

    fn parts(&self, v: Val) -> ([Val; 3], usize) {
        match self.leaf_of(v) {
            Some(Leaf::Load(_, _, at, m)) if m == Mem::FLAT => ([at, Val::NONE, Val::NONE], 1),
            _ => (self.inst(v).a, self.inst(v).op.count()),
        }
    }

    /// The values that every way from an expression to an unknown part goes through, outer ones
    /// first, and a condition in it.
    fn necks(&self, t: Val) -> (Vec<Val>, Option<Val>) {
        let mut necks = vec![];
        let mut open = BinaryHeap::from([t]);
        let mut top = None;
        let mut budget = 4000;
        while let Some(v) = open.pop() {
            while open.peek() == Some(&v) {
                open.pop();
            }
            budget -= 1;
            if budget == 0 {
                break;
            }
            if open.is_empty() {
                necks.push(v)
            }
            if top.is_none() && v != t && self.ty(v) == Ty::I1 {
                top = Some(v)
            }
            let (a, n) = self.parts(v);
            let before = open.len();
            open.extend(a[..n].iter().filter(|a| !is_plain(self.b.f.op(**a))));
            if n == 0 || open.len() == before {
                break;
            }
        }
        (necks, top)
    }

    /// The parts of joined values that an expression depends on alone.
    pub fn joined_necks(&self, t: Val) -> Vec<Val> {
        let whole = |v: Val| if self.b.f.op(v) == Op::Trunc { self.inst(v).a[0] } else { v };
        let fits = |v: &Val| self.ty(*v).is_int() && matches!(self.leaf_of(whole(*v)), Some(Leaf::Join(..)));
        self.necks(t).0.into_iter().filter(fits).collect()
    }

    /// The best way to tell the possible values of an expression apart.
    pub fn choice(&mut self, t: Val, facts: &Facts) -> Option<Choice> {
        let (necks, top) = self.necks(t);
        let mut best: Option<Choice> = None;
        let mut least = MOST_CASES + 1;
        for v in necks {
            let ty = self.ty(v);
            if !ty.is_int() || is_plain(self.b.f.op(v)) {
                continue;
            }
            if ty == Ty::I1 {
                let (one, zero) = (self.con(ty, 1), self.con(ty, 0));
                best = Some(Choice::Bit(v, v, one, zero));
                least = 2;
                continue;
            }
            if let Some(list) = self.results(v, MOST_CASES as usize).filter(|l| l.len() as u64 <= least) {
                if let [no, yes] = list[..] {
                    let c = self.chooses(v, yes);
                    let (one, zero) = (self.con(ty, yes), self.con(ty, no));
                    best = Some(Choice::Bit(c, v, one, zero))
                } else {
                    best = Some(Choice::Many(v, list.clone()))
                }
                least = list.len() as u64;
                continue;
            }
            let b = self.bits(v);
            let free = b.may() & !b.one & ty.mask();
            if free.count_ones() == 1 && least >= 2 {
                let c = self.bit(v, free.trailing_zeros(), 12);
                if self.number(c).is_none() {
                    let (one, zero) = (self.con(ty, b.one | free), self.con(ty, b.one));
                    best = Some(Choice::Bit(c, v, one, zero));
                    least = 2
                }
                continue;
            }
            if least <= 2 {
                continue;
            }
            let mut list = self.allowed(v, facts, MOST_CASES);
            // conditions tell more about a way than the value that they select
            if let Some([no, yes]) = list.as_deref().filter(|_| self.inst(v).op == Op::Select) {
                let (one, zero) = (self.con(ty, *yes), self.con(ty, *no));
                let c = self.selects(v, *yes, MOST_SELECTED);
                best = Some(Choice::Bit(c, v, one, zero));
                least = 2;
                continue;
            }
            if list.is_none() && free.count_ones() <= 10 {
                let mut all = vec![];
                let mut part = 0u64;
                loop {
                    all.push(b.one | part);
                    part = part.wrapping_sub(free) & free;
                    if part == 0 {
                        break;
                    }
                }
                all.sort_unstable();
                list = Some(all)
            }
            if let Some(list) = list.filter(|l| l.len() as u64 <= least) {
                least = list.len() as u64;
                best = Some(Choice::Many(v, list))
            }
        }
        if best.is_none() {
            let v = top?;
            let (one, zero) = (self.con(Ty::I1, 1), self.con(Ty::I1, 0));
            best = Some(Choice::Bit(v, v, one, zero))
        }
        best
    }

    /// All numbers that selections between constants lead to, also after operations on them. The bits that these
    /// numbers have in common would allow many others.
    fn numbers(&self, v: Val, left: &Cell<u32>) -> Option<Vec<u64>> {
        let i = self.inst(v);
        if let Op::Con(k) = i.op {
            return Some(vec![k]);
        }
        if left.get() == 0 || !i.ty.is_int() || !i.op.is_pure() || i.op.count() == 0 {
            return None;
        }
        left.set(left.get() - 1);
        let mut all = vec![];
        if i.op == Op::Select {
            all = self.numbers(i.a[1], left)?;
            all.extend(self.numbers(i.a[2], left)?)
        } else {
            let from = self.ty(i.a[0]);
            if !from.is_int() || i.op.count() > 2 {
                return None;
            }
            let x = self.numbers(i.a[0], left)?;
            let y = if i.op.count() == 2 { self.numbers(i.a[1], left)? } else { vec![0] };
            for a in &x {
                for b in &y {
                    all.push(fold::number(i.op, i.ty, from, *a, *b, 0)? & i.ty.mask())
                }
            }
        }
        all.sort_unstable();
        all.dedup();
        (all.len() <= MOST_NUMBERS).then_some(all)
    }

    /// The condition for a number that selections lead to.
    fn selects(&mut self, v: Val, k: u64, deep: u32) -> Val {
        let i = *self.inst(v);
        match i.op {
            Op::Con(n) => self.con(Ty::I1, (n == k) as u64),
            Op::Select if deep > 0 => {
                let (a, b) = (self.selects(i.a[1], k, deep - 1), self.selects(i.a[2], k, deep - 1));
                self.op(Op::Select, Ty::I1, &[i.a[0], a, b])
            }
            _ => self.with(Op::Eq, v, k),
        }
    }

    /// Every value of `x` that agrees with the facts, if there are at most `most`.
    pub fn allowed(&self, x: Val, facts: &Facts, most: u64) -> Option<Vec<u64>> {
        let b = fold::bits(self.b.f, x);
        let mut set = self.range(x, facts)?;
        if let Some(all) = self.numbers(x, &Cell::new(MOST_STEPS)) {
            let some: Vec<u64> = all.iter().copied().filter(|n| set.iter().any(|r| r.0 <= *n && *n <= r.1)).collect();
            // none is left on a way that nothing can take
            return Some(if some.is_empty() { all } else { some }).filter(|l| l.len() as u64 <= most);
        }
        let mut at = facts;
        for _ in 0..200 {
            let Some(f) = at else { break };
            if let What::Like(v, first) = &f.what {
                if *v == x {
                    set = cut(&set, &self.range(*first, facts)?)
                }
            }
            at = &f.next
        }
        let many = set.iter().try_fold(0u64, |n, r| n.checked_add(r.1 - r.0)?.checked_add(1))?;
        if many > most {
            return None;
        }
        Some(set.iter().flat_map(|r| r.0..=r.1).filter(|n| n & b.zero == 0 && n & b.one == b.one).collect())
    }

    pub fn range(&self, x: Val, facts: &Facts) -> Option<Ranges> {
        let max = self.ty(x).mask();
        let b = fold::bits(self.b.f, x);
        let mut set: Ranges = vec![(b.one & max, b.may() & max)];
        let mut at = facts;
        for _ in 0..200 {
            let Some(f) = at else { break };
            match &f.what {
                What::In(v, list) if *v == x => {
                    set = cut(&set, &list.iter().map(|n| (*n, *n)).collect());
                }
                What::Is(c, truth) => {
                    if let Some(s) = self.where_bit(*c, 0, x, 12) {
                        let s = if *truth { s } else { rest(&s, max) };
                        set = cut(&set, &s)
                    }
                }
                _ => {}
            }
            at = &f.next
        }
        Some(set)
    }

    /// Whether the number of values that remain depends on reading memory twice.
    pub fn reads_twice(&self, x: Val, facts: &Facts) -> bool {
        let mut at = facts;
        while let Some(f) = at {
            if matches!(f.what, What::Like(v, _) if v == x) {
                return true;
            }
            at = &f.next
        }
        false
    }

    /// Bounds of a value, if something bounds it.
    pub fn limits(&self, v: Val, facts: &Facts, deep: u32) -> Option<(u64, u64)> {
        let i = self.inst(v);
        if let Op::Con(k) = i.op {
            return Some((k, k));
        }
        let b = fold::bits(self.b.f, v);
        let all = (b.one, b.may() & i.ty.mask());
        if let Some(set) = self.range(v, facts).filter(|s| !s.is_empty()) {
            let (lo, hi) = (set[0].0, set[set.len() - 1].1);
            if hi < all.1 {
                return Some((lo, hi));
            }
        }
        let of = |n: usize| if deep == 0 { None } else { self.limits(i.a[n], facts, deep - 1) };
        let inner = match i.op {
            Op::Zext => of(0),
            Op::Sext => of(0).filter(|r| r.1 <= self.ty(i.a[0]).mask() >> 1),
            Op::Shl | Op::Mul => {
                let k = self.number(i.a[1]).filter(|k| i.op == Op::Mul || *k < 32);
                let k = k.map(|k| if i.op == Op::Shl { 1 << k } else { k });
                of(0).zip(k).and_then(|(r, k)| Some((r.0.checked_mul(k)?, r.1.checked_mul(k)?)))
            }
            Op::Add => of(0).zip(of(1)).and_then(|(a, b)| Some((a.0.checked_add(b.0)?, a.1.checked_add(b.1)?))),
            _ => None,
        };
        let inner = inner.filter(|r| r.1 <= all.1);
        inner.or((all.1 < i.ty.mask()).then_some(all))
    }

    /// `x` or its negation plus a constant.
    fn line(&self, v: Val, x: Val, deep: u32) -> Option<(i8, u64)> {
        if v == x {
            return Some((1, 0));
        }
        let i = self.inst(v);
        if let Op::Con(k) = i.op {
            return Some((0, k));
        }
        if deep == 0 || i.ty != self.ty(x) {
            return None;
        }
        let of = |n: usize| self.line(i.a[n], x, deep - 1);
        let (s, k) = match i.op {
            Op::Add => {
                let (a, b) = (of(0)?, of(1)?);
                (a.0 + b.0, a.1.wrapping_add(b.1))
            }
            Op::Sub => {
                let (a, b) = (of(0)?, of(1)?);
                (a.0 - b.0, a.1.wrapping_sub(b.1))
            }
            Op::Not => {
                let a = of(0)?;
                (-a.0, !a.1)
            }
            Op::Neg => {
                let a = of(0)?;
                (-a.0, a.1.wrapping_neg())
            }
            _ => return None,
        };
        (s.abs() <= 1).then_some((s, k & i.ty.mask()))
    }

    /// The values of `x` for which this bit of an expression is set.
    fn where_bit(&self, v: Val, at: u32, x: Val, deep: u32) -> Option<Ranges> {
        let max = self.ty(x).mask();
        let i = self.inst(v);
        if let Op::Con(k) = i.op {
            return Some(if k >> at & 1 == 1 { vec![(0, max)] } else { vec![] });
        }
        if deep == 0 {
            return None;
        }
        let of = |n: usize, at: u32| self.where_bit(i.a[n], at, x, deep - 1);
        let count = || self.number(i.a[1]).filter(|k| *k < 64).map(|k| k as u32);
        Some(match i.op {
            Op::Not => rest(&of(0, at)?, max),
            Op::And => cut(&of(0, at)?, &of(1, at)?),
            Op::Or => join(&of(0, at)?, &of(1, at)?),
            Op::Xor => {
                let (a, b) = (of(0, at)?, of(1, at)?);
                join(&cut(&a, &rest(&b, max)), &cut(&b, &rest(&a, max)))
            }
            Op::Select => {
                let (c, a, b) = (of(0, 0)?, of(1, at)?, of(2, at)?);
                join(&cut(&c, &a), &cut(&rest(&c, max), &b))
            }
            Op::Zext if at >= self.ty(i.a[0]).bits() => vec![],
            Op::Zext | Op::Trunc => of(0, at)?,
            Op::Shr if at + count()? >= i.ty.bits() => vec![],
            Op::Shr => of(0, at + count()?)?,
            Op::Shl if at < count()? => vec![],
            Op::Shl => of(0, at - count()?)?,
            op if op.is_compare() => {
                let ty = self.ty(i.a[0]);
                if ty != self.ty(x) {
                    return None;
                }
                let (mut a, mut b) = (self.line(i.a[0], x, 8)?, self.line(i.a[1], x, 8)?);
                if matches!(op, Op::Slt | Op::Sle) {
                    let half = 1 << (ty.bits() - 1);
                    a.1 = a.1.wrapping_add(half) & max;
                    b.1 = b.1.wrapping_add(half) & max
                }
                let y: Ranges = match (a.0, b.0) {
                    (0, 0) => return None,
                    (_, 0) => match op {
                        Op::Eq => vec![(b.1, b.1)],
                        Op::Ne => rest(&vec![(b.1, b.1)], max),
                        Op::Ult | Op::Slt if b.1 == 0 => vec![],
                        Op::Ult | Op::Slt => vec![(0, b.1 - 1)],
                        _ => vec![(0, b.1)],
                    },
                    (0, _) => match op {
                        Op::Eq => vec![(a.1, a.1)],
                        Op::Ne => rest(&vec![(a.1, a.1)], max),
                        Op::Ult | Op::Slt if a.1 == max => vec![],
                        Op::Ult | Op::Slt => vec![(a.1 + 1, max)],
                        _ => vec![(a.1, max)],
                    },
                    (p, q) if p == q => {
                        // y < y + d holds unless the sum wraps around
                        let d = b.1.wrapping_sub(a.1) & max;
                        match op {
                            Op::Eq if d == 0 => vec![(0, max)],
                            Op::Eq => vec![],
                            Op::Ne if d == 0 => vec![],
                            Op::Ne => vec![(0, max)],
                            Op::Ult | Op::Slt if d == 0 => vec![],
                            _ if d == 0 => vec![(0, max)],
                            _ => vec![(0, max - d)],
                        }
                    }
                    _ => return None,
                };
                let (s, k) = if a.0 != 0 { a } else { b };
                back(&y, s, k, max)
            }
            _ if at + 1 == i.ty.bits() && i.ty == self.ty(x) => {
                let (s, k) = self.line(v, x, 8)?;
                if s == 0 {
                    return None;
                }
                back(&vec![(1 << at, max)], s, k, max)
            }
            _ => return None,
        })
    }

    /// The lowest constant address of the stack in an address that is otherwise unknown. The address itself
    /// can be below that, see [`Values::span`].
    pub fn base(&self, v: Val) -> Option<i64> {
        self.base_of(v, 16, Side::Lowest).filter(|n| is_near(*n))
    }

    /// Where an address starts that [`Values::base`] recognizes, without what a loop subtracts from it: the lowest of
    /// these places, and the lowest one in the highest part of the stack. That is another one if a pointer leads to a
    /// local on one way and to an argument on another.
    pub fn starts_at(&self, v: Val) -> Option<[i64; 2]> {
        let of = |side: Side| self.base_of(v, 16, side).filter(|n| is_near(*n));
        Some([of(Side::First)?, of(Side::Top)?])
    }

    /// The starts of an address that has these ones on two ways.
    pub fn both_starts(&self, a: Option<[i64; 2]>, b: Option<[i64; 2]>) -> Option<[i64; 2]> {
        match (a, b) {
            (Some(a), Some(b)) => Some([a[0].min(b[0]), self.higher(a[1], b[1])]),
            (a, b) => a.or(b),
        }
    }

    /// Takes note of where `v` starts on a way back with the value `x`, which was never joined because the start of the
    /// loop already differed. `from` are the values that differ between ways in it: what a loop adds or subtracts in
    /// every round is no other start. Returns whether that is new.
    pub fn starts_also(&mut self, v: Val, x: Val, from: &[Val]) -> bool {
        let (Some(had), Some(new)) = (self.firsts.get(&v).copied(), self.starts_at(x)) else { return false };
        let first = from.iter().filter_map(|w| self.firsts.get(w)).map(|f| f[0]).min().unwrap_or(new[0]);
        let top = if self.end_from(new[1]) > self.end_from(had[1]) { new[1] } else { had[1] };
        let now = [had[0].min(first), top];
        self.firsts.insert(v, now);
        now != had
    }

    /// Where the part of the stack ends that an address starts in. One right behind the frame belongs to the frame.
    pub fn end_from(&self, n: i64) -> i64 {
        if (0..self.word.bytes() as i64).contains(&n) {
            0
        } else {
            end_of(n)
        }
    }

    /// The lower one of two places in the same part of the stack, or the one in the higher part.
    fn higher(&self, a: i64, b: i64) -> i64 {
        if self.end_from(a) == self.end_from(b) {
            a.min(b)
        } else {
            a.max(b)
        }
    }

    /// The lowest and the highest distance from the stack pointer at the entry that an address recognized by
    /// [`Values::base`] can have, [`i64::MIN`] and [`i64::MAX`] where nothing bounds it. An index of which
    /// nothing is known leads upward from the constant part, and in both directions if it is subtracted. One
    /// that starts below zero or an address that is rounded down leads below the constant part. An address that
    /// differs between ways starts at its place in `bases`.
    pub fn span(&self, v: Val) -> Option<(i64, i64)> {
        let base = self.base(v)?;
        let left = Cell::new(MOST_PLACES);
        let parts = self.places(v, 16, &left).filter(|_| left.get() > 0);
        let (at, by) = parts.unwrap_or(((base, base), (i64::MIN, i64::MAX)));
        let lo = if by.0 == i64::MIN { i64::MIN } else { at.0.saturating_add(by.0) };
        let hi = if by.0 == i64::MIN || by.1 == i64::MAX { i64::MAX } else { at.1.saturating_add(by.1) };
        Some((lo, hi))
    }

    /// The constant places of the stack in an address, and what is added to them.
    fn places(&self, v: Val, deep: u32, left: &Cell<u32>) -> Option<(Span, Span)> {
        let i = self.inst(v);
        if let Op::Stack(n) = i.op {
            return Some(((n, n), (0, 0)));
        }
        if deep == 0 || left.get() == 0 || i.ty != self.word {
            return None;
        }
        left.set(left.get() - 1);
        let of = |n: usize| self.places(i.a[n], deep - 1, left);
        let index = |n: usize| self.index(i.a[n], i.ty, &Cell::new(MOST_STEPS));
        let both = |a: Span, b: Span| (a.0.min(b.0), a.1.max(b.1));
        let moved = |(at, by): (Span, Span), k: i64| ((at.0.wrapping_add(k), at.1.wrapping_add(k)), by);
        match i.op {
            Op::Param => self.bases.get(&v).map(|b| ((*b, *b), UNKNOWN)),
            Op::Add => match (of(0), of(1)) {
                // the distance between two places and a third one
                (Some(a), Some(b)) => Some((both(a.0, b.0), UNKNOWN)),
                (Some(a), None) => Some(match self.number(i.a[1]) {
                    Some(k) => moved(a, signed(k, i.ty)),
                    None => (a.0, plus(a.1, index(1))),
                }),
                (None, b) => b.map(|b| (b.0, plus(b.1, index(0)))),
            },
            Op::Sub => of(0).map(|a| match self.number(i.a[1]) {
                Some(k) => moved(a, signed(k, i.ty).wrapping_neg()),
                None => (a.0, plus(a.1, minus(index(1)))),
            }),
            // as in `base_of`
            Op::And if self.number(i.a[1]).is_some_and(|k| k < 1 << 12) => None,
            Op::And => {
                let (on, (at, by)) = of(0).map(|a| (0usize, a)).or_else(|| of(1).map(|a| (1, a)))?;
                Some(match self.number(i.a[1 - on]) {
                    // the highest bits are no part of an address, so only the lowest ones make it lower
                    Some(k) => {
                        let gone = self.known_bits(i.a[on]).may() & !k & (MOST_INDEX as u64 - 1);
                        ((at.0.wrapping_sub(gone as i64), at.1), by)
                    }
                    None => (at, span_of(i64::MIN, by.1)),
                })
            }
            Op::Or => {
                let (on, (at, by)) = of(0).map(|a| (0usize, a)).or_else(|| of(1).map(|a| (1, a)))?;
                let more = index(1 - on);
                Some((at, if more.0 >= 0 { plus(by, (0, more.1)) } else { span_of(by.0, i64::MAX) }))
            }
            Op::Select => match (of(1), of(2)) {
                (Some(a), Some(b)) => Some((both(a.0, b.0), both(a.1, b.1))),
                (a, b) => a.or(b),
            },
            Op::Trunc | Op::Lane(_) => {
                let b = self.word_in(v, 0, deep - 1, &Cell::new(MOST_STEPS))?;
                Some(((b, b), UNKNOWN))
            }
            _ => None,
        }
    }

    fn known_bits(&self, v: Val) -> Bits {
        self.bits.get(v.0 as usize).copied().flatten().unwrap_or_else(|| fold::bits(self.b.f, v))
    }

    /// What the lowest bits of an index can be, read as a number of this type with a sign.
    fn index(&self, v: Val, ty: Ty, left: &Cell<u32>) -> Span {
        let i = self.inst(v);
        if let Op::Con(k) = i.op {
            let k = signed(k, ty);
            return span_of(k, k);
        }
        if !i.ty.is_int() || left.get() == 0 {
            return UNKNOWN;
        }
        left.set(left.get() - 1);
        let b = self.known_bits(v);
        if (b.zero | b.one) >> (ty.bits() - 1) & 1 == 1 {
            return span_of(signed(b.one, ty), signed(b.may(), ty));
        }
        let of = |n: usize| self.index(i.a[n], ty, left);
        let is_finite = |a: Span| a.0 != i64::MIN && a.1 != i64::MAX;
        let half = 1i64 << (ty.bits().min(32) - 1);
        let fits = |a: Span| a.0 >= -half && a.1 < half;
        // all bits from the one of this number on are the same as the sign in both
        let signs = |a: Span, b: Span| {
            let all = [a.0, a.1, b.0, b.1].into_iter().map(|n| if n < 0 { !n } else { n });
            (all.fold(0, i64::max) as u64 + 1).next_power_of_two() as i64
        };
        let r = match i.op {
            Op::Param => (self.starts.get(&v).map_or(0, |s| s[(ty != i.ty) as usize]), i64::MAX),
            Op::Add => plus(of(0), of(1)),
            Op::Sub => plus(of(0), minus(of(1))),
            Op::Neg => minus(of(0)),
            Op::Not => plus(minus(of(0)), (-1, -1)),
            Op::Mul => match (self.number(i.a[1]), of(0)) {
                (Some(k), a) => times(a, signed(k, ty)),
                (None, a) => {
                    let b = of(1);
                    if is_finite(a) && is_finite(b) {
                        let all = [a.0 * b.0, a.0 * b.1, a.1 * b.0, a.1 * b.1];
                        (all.into_iter().fold(i64::MAX, i64::min), all.into_iter().fold(i64::MIN, i64::max))
                    } else {
                        UNKNOWN
                    }
                }
            },
            Op::Shl => match self.number(i.a[1]).filter(|k| *k < 31) {
                Some(k) => times(of(0), 1 << k),
                None => UNKNOWN,
            },
            Op::And => match (of(0), of(1)) {
                ((0.., p), (0.., q)) => (0, p.min(q)),
                ((0.., p), _) | (_, (0.., p)) => (0, p),
                // the bits that go away are at most those that are missing in the constant
                (a, (p, q)) if p == q => plus(a, (p + 1, 0)),
                (a, b) if is_finite(a) && is_finite(b) => (-signs(a, b), a.1.max(b.1)),
                (a, b) => (i64::MIN, a.1.max(b.1)),
            },
            Op::Or => match (of(0), of(1)) {
                (a, (0.., q)) | ((0.., q), a) => (a.0, if a.1 < 0 { -1 } else { plus(a, (0, q)).1 }),
                (a, b) if is_finite(a) && is_finite(b) => (a.0.min(b.0), signs(a, b) - 1),
                (a, b) => (a.0.min(b.0), if a.1.max(b.1) > 0 { i64::MAX } else { 0 }),
            },
            Op::Xor => match (of(0), of(1)) {
                ((0.., p), (0.., q)) => plus((0, p), (0, q)),
                (a, b) if is_finite(a) && is_finite(b) => (-signs(a, b), signs(a, b) - 1),
                ((0.., _), (_, i64::MIN..=-1)) | ((_, i64::MIN..=-1), (0.., _)) => (i64::MIN, -1),
                _ => UNKNOWN,
            },
            Op::Select => {
                let (a, b) = (of(1), of(2));
                (a.0.min(b.0), a.1.max(b.1))
            }
            Op::Sext => self.index(i.a[0], ty.min(self.ty(i.a[0])), left),
            Op::Zext | Op::Trunc if self.ty(i.a[0]) >= ty => of(0),
            // the lowest bits of these depend on the other ones
            Op::Sar | Op::DivS | Op::RemS | Op::Shr | Op::DivU | Op::RemU if ty != i.ty => {
                Some(self.index(v, i.ty, left)).filter(|r| ty == Ty::I32 || fits(*r)).unwrap_or(UNKNOWN)
            }
            Op::Sar | Op::DivS | Op::RemS => {
                let (lo, hi) = of(0);
                let turns = i.op == Op::DivS && self.number(i.a[1]).is_none_or(|k| signed(k, ty) < 0);
                let most = if turns && is_finite((lo, hi)) { lo.abs().max(hi.abs()) } else { 0 };
                (lo.min(-most), hi.max(most))
            }
            // without a sign the result is not larger than what it starts with
            Op::Shr | Op::DivU | Op::RemU => match of(0) {
                (0.., hi) => (0, hi),
                _ => UNKNOWN,
            },
            _ => UNKNOWN,
        };
        let r = span_of(r.0, r.1);
        // a number of 8 bits is never far away, and a small one that wraps around can be any one of its size
        if !fits(r) && (ty.bits() <= 8 || ty.bits() < 32 && is_finite(r)) {
            (-half, half - 1)
        } else {
            r
        }
    }

    fn base_of(&self, v: Val, deep: u32, side: Side) -> Option<i64> {
        let i = self.inst(v);
        if let Op::Stack(n) = i.op {
            return Some(n);
        }
        if deep == 0 || i.ty != self.word {
            return None;
        }
        let of = |n: usize| self.base_of(i.a[n], deep - 1, side);
        match i.op {
            Op::Param => {
                let first = match side {
                    Side::Lowest => None,
                    Side::First => self.firsts.get(&v).map(|f| f[0]),
                    Side::Top => self.firsts.get(&v).map(|f| f[1]),
                };
                first.or_else(|| self.bases.get(&v).copied())
            }
            Op::Add => {
                let (a, b) = (of(0), of(1));
                match (a, b, self.number(i.a[1])) {
                    (Some(a), None, Some(k)) => Some(a.wrapping_add(signed(k, i.ty))),
                    _ => a.or(b),
                }
            }
            Op::Sub => match (of(0), self.number(i.a[1])) {
                (Some(a), Some(k)) => Some(a.wrapping_sub(signed(k, i.ty))),
                (a, _) => a,
            },
            // the lowest bits alone are no address
            Op::And if self.number(i.a[1]).is_some_and(|k| k < 1 << 12) => None,
            Op::And | Op::Or => of(0).or_else(|| of(1)),
            Op::Select => match (of(1), of(2)) {
                (Some(a), Some(b)) if side == Side::Top => Some(self.higher(a, b)),
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            },
            Op::Trunc | Op::Lane(_) => self.word_in(v, 0, deep - 1, &Cell::new(MOST_STEPS)),
            _ => None,
        }
    }

    /// The addresses of the stack in a value and the bytes they start at. Two pointers are often
    /// put into one vector and stored together.
    pub fn bases_in(&self, v: Val) -> Vec<(i64, i64)> {
        let (word, size) = (self.word.bytes(), self.ty(v).bytes());
        if self.ty(v) == self.word {
            return self.base(v).map(|b| (0, b)).into_iter().collect();
        }
        if size <= word || self.ty(v) == Ty::F80 || self.content(v).is_some() {
            return vec![];
        }
        let find = |at| self.word_in(v, at, 16, &Cell::new(MOST_STEPS));
        let near = |at| find(at).filter(|b| is_near(*b)).map(|b| (at as i64, b));
        (0..=size - word).filter_map(near).collect()
    }

    /// The lowest address of the stack in the word at this byte of a value of any type.
    fn word_in(&self, v: Val, at: u32, deep: u32, left: &Cell<u32>) -> Option<i64> {
        let (i, word) = (self.inst(v), self.word.bytes());
        let size = i.ty.bytes();
        if deep == 0 || left.get() == 0 || at + word > size {
            return None;
        }
        left.set(left.get() - 1);
        if i.ty == self.word && !matches!(i.op, Op::Trunc | Op::Lane(_) | Op::Raw) {
            return self.base_of(v, deep, Side::Lowest);
        }
        let of = |n: usize, at: u32| self.word_in(i.a[n], at, deep - 1, left);
        let lowest = |a: Option<i64>, b: Option<i64>| a.into_iter().chain(b).min();
        let moved = || self.number(i.a[1]).filter(|k| k % 8 == 0 && *k < 8 * size as u64).map(|k| k as u32 / 8);
        match i.op {
            Op::Param => self.packed.get(&(v, at)).copied(),
            Op::Put(k) => {
                let (k, n) = (k as u32, self.ty(i.a[1]).bytes());
                if at >= k && at + word <= k + n {
                    of(1, at - k)
                } else if at + word <= k || at >= k + n {
                    of(0, at)
                } else {
                    None
                }
            }
            Op::Shuffle(l) => self.taken(l, at, word).and_then(|(side, from)| of(side, from)),
            Op::Splat => of(0, at % self.ty(i.a[0]).bytes()),
            Op::Lane(k) => of(0, at + k as u32),
            Op::Raw | Op::Trunc | Op::Zext | Op::Sext => of(0, at),
            Op::Shr => of(0, at + moved()?),
            Op::Shl => of(0, at.checked_sub(moved()?)?),
            Op::And | Op::Or | Op::Xor | Op::Add | Op::Sub => lowest(of(0, at), of(1, at)),
            Op::Select | Op::Blend(_) => lowest(of(1, at), of(2, at)),
            Op::Each(l, Alu::Add | Alu::Sub) if l == self.word && at % word == 0 => {
                let more = |n: usize| {
                    let k = from_bytes(&self.content(i.a[n])?[at as usize..])[0];
                    Some(signed(k & self.word.mask(), self.word))
                };
                match (of(0, at), of(1, at), more(0), more(1)) {
                    (Some(b), None, _, Some(k)) if i.op == Op::Each(l, Alu::Sub) => Some(b.wrapping_sub(k)),
                    (Some(b), None, _, Some(k)) | (None, Some(b), Some(k), _) => Some(b.wrapping_add(k)),
                    (a, b, ..) => lowest(a, b),
                }
            }
            _ => None,
        }
    }
}

/// Sorted ranges that do not touch, both ends included.
pub type Ranges = Vec<(u64, u64)>;

fn rest(a: &Ranges, max: u64) -> Ranges {
    let (mut r, mut from) = (vec![], Some(0));
    for (lo, hi) in a {
        let Some(f) = from else { break };
        if f < *lo {
            r.push((f, lo - 1))
        }
        from = hi.checked_add(1)
    }
    if let Some(f) = from.filter(|f| *f <= max) {
        r.push((f, max))
    }
    r
}

fn cut(a: &Ranges, b: &Ranges) -> Ranges {
    let (mut r, mut i, mut j) = (vec![], 0, 0);
    while i < a.len() && j < b.len() {
        let (lo, hi) = (a[i].0.max(b[j].0), a[i].1.min(b[j].1));
        if lo <= hi {
            r.push((lo, hi))
        }
        if a[i].1 < b[j].1 {
            i += 1
        } else {
            j += 1
        }
    }
    r
}

fn join(a: &Ranges, b: &Ranges) -> Ranges {
    let mut all: Ranges = a.iter().chain(b).copied().collect();
    all.sort_unstable();
    let mut r: Ranges = vec![];
    for (lo, hi) in all {
        match r.last_mut() {
            Some(l) if lo <= l.1.saturating_add(1) => l.1 = l.1.max(hi),
            _ => r.push((lo, hi)),
        }
    }
    r
}

/// The values `x` for which `s * x + k` is in the ranges.
fn back(y: &Ranges, s: i8, k: u64, max: u64) -> Ranges {
    let mut r = vec![];
    for (lo, hi) in y {
        let (a, b) =
            if s > 0 { (lo.wrapping_sub(k), hi.wrapping_sub(k)) } else { (k.wrapping_sub(*hi), k.wrapping_sub(*lo)) };
        let (a, b) = (a & max, b & max);
        if hi - lo == max {
            r = vec![(0, max)];
            break;
        }
        if a <= b {
            r = join(&r, &vec![(a, b)])
        } else {
            r = join(&r, &vec![(0, b), (a, max)])
        }
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::world::Plain;
    use pretend_ssa::eval::{self, Left, Outside, W};
    use pretend_ssa::{Call, End, Native, ENTRY};

    /// The stack pointer at the entry. Nothing else is there.
    struct Entry(u64);

    impl Outside for Entry {
        fn stack(&self) -> u64 {
            self.0
        }
        fn load(&mut self, _: Mem, at: u64, _: &mut [u8]) -> Result<(), String> {
            Err(format!("loads from {at:#x}"))
        }
        fn store(&mut self, _: Mem, at: u64, _: &[u8]) -> Result<(), String> {
            Err(format!("stores to {at:#x}"))
        }
        fn call(&mut self, _: &Func, _: &Call, _: &[W]) -> Result<Vec<W>, String> {
            Err("calls something".into())
        }
        fn native(&mut self, _: &Func, _: &Native, _: &[W]) -> Result<Vec<W>, String> {
            Err("a native instruction".into())
        }
    }

    fn world(bits: u32) -> Plain {
        Plain { bits, windows: false, parts: vec![] }
    }

    fn values<'a>(w: &'a Plain, f: &'a mut Func) -> Values<'a> {
        Values::new(w, Build::new(f, ENTRY), Ty::V256)
    }

    fn start(g: &mut Values, r: u8, ty: Ty) -> Val {
        g.leaf(Leaf::Start(if ty == Ty::I1 { Slot::Flag(r) } else { Slot::Reg(r) }), ty)
    }

    /// What these values are if the unknown ones have the given content.
    fn evaluated(g: &mut Values, known: &[(Val, u64)], stack: u64, all: &[Val]) -> Vec<u64> {
        let b = g.b.f.block_mut(ENTRY);
        b.params = known.iter().map(|k| k.0).collect();
        b.end = End::Ret(all.to_vec());
        let args: Vec<W> = known.iter().map(|k| word(k.1)).collect();
        match eval::run(g.b.f, &args, &mut Entry(stack), 1 << 20) {
            Ok(Left::Ret(r)) => r.iter().map(|w| w[0]).collect(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_narrow_sum_wraps_around_before_it_is_extended() {
        let w = world(64);
        for op in [Op::Add, Op::Sub, Op::Mul] {
            for (from, to) in [(Ty::I8, Ty::I16), (Ty::I8, Ty::I32), (Ty::I16, Ty::I32)] {
                let mut f = Func::new(0x1000, 64);
                let mut g = values(&w, &mut f);
                let (c, d) = (start(&mut g, 0, Ty::I1), start(&mut g, 1, Ty::I1));
                let (p, q) = ([200, 3], [from.mask() - 55, 100]);
                let mut one = |c: Val, k: [u64; 2]| {
                    let (yes, no) = (g.con(from, k[0]), g.con(from, k[1]));
                    g.op(Op::Select, from, &[c, yes, no])
                };
                let (x, y) = (one(c, p), one(d, q));
                let sum = g.bin(op, x, y);
                let whole = g.op(Op::Zext, Ty::I64, &[sum]);
                let part = g.op(Op::Trunc, to, &[whole]);
                for (i, j) in [(0, 0), (0, 1), (1, 0), (1, 1)] {
                    let is = fold::number(op, from, from, p[i], q[j], 0).unwrap();
                    let known = [(c, (i == 0) as u64), (d, (j == 0) as u64)];
                    assert_eq!(evaluated(&mut g, &known, 0, &[part]), [is], "{op:?} {from:?} {to:?} {i} {j}")
                }
            }
        }
    }

    #[test]
    fn numbers_that_conditions_select() {
        let w = world(64);
        let mut f = Func::new(0, 64);
        let mut g = values(&w, &mut f);
        let [c, d] = [0, 1].map(|r| start(&mut g, r, Ty::I1));
        let [x, y, z] = [0x4a132, 0x4a0ae, 0x4a008].map(|k| g.con(Ty::I64, k));
        let inner = g.op(Op::Select, Ty::I64, &[c, x, y]);
        let two = g.op(Op::Select, Ty::I64, &[d, x, inner]);
        let Some(Choice::Bit(by, of, one, zero)) = g.choice(two, &None) else { panic!("no condition") };
        assert_eq!((of, one, zero), (two, x, y));
        for k in 0..4 {
            let n = evaluated(&mut g, &[(c, k & 1), (d, k >> 1)], 0, &[by, two]);
            assert_eq!(n, [(k != 0) as u64, if k != 0 { 0x4a132 } else { 0x4a0ae }])
        }
        let inner = g.op(Op::Select, Ty::I64, &[c, z, y]);
        let three = g.op(Op::Select, Ty::I64, &[d, x, inner]);
        let moved = g.with(Op::Xor, three, 0xff00);
        assert_eq!(g.allowed(three, &None, MOST_CASES), Some(vec![0x4a008, 0x4a0ae, 0x4a132]));
        assert_eq!(g.allowed(moved, &None, MOST_CASES), Some(vec![0x45e32, 0x45f08, 0x45fae]));
        // what a condition on the way rules out is left out
        let is_last = g.with(Op::Eq, three, 0x4a132);
        let facts = learn(&None, What::Is(is_last, false));
        assert_eq!(g.allowed(three, &facts, MOST_CASES), Some(vec![0x4a008, 0x4a0ae]))
    }

    #[test]
    fn two_shifts_that_together_are_larger_than_the_type() {
        let w = world(64);
        for op in [Op::Shl, Op::Shr] {
            for (first, then, is) in [(3, 254, 0), (3, 4, if op == Op::Shl { 0x80 } else { 1 })] {
                let mut f = Func::new(0x1000, 64);
                let mut g = values(&w, &mut f);
                let x = start(&mut g, 0, Ty::I8);
                let v = g.with(op, x, first);
                let v = g.with(op, v, then);
                assert_eq!(evaluated(&mut g, &[(x, 0xff)], 0, &[v]), [is], "{op:?} by {first} and {then}")
            }
        }
    }

    #[test]
    fn addresses_far_from_the_stack_have_no_known_order() {
        const FAR_64: [i64; 6] =
            [i64::MIN, i64::MAX - 7, 0x7000_0000_0000_0000, -SPACE * 8, 1 << 47, -0x7ffd_0000_0000];
        const FAR_32: [i64; 4] = [i32::MIN as i64, 0x7fff_0000, -0x7000_0000, 0x1234_5678];
        let near = [-0x1028, -8, 0, 0x40];
        let ops = [Op::Eq, Op::Ne, Op::Ult, Op::Ule, Op::Slt, Op::Sle];
        for (bits, far, stacks) in [
            (64, &FAR_64[..], [0x14_fe48u64, 0x7ffd_1234_5678, 0xffff_8a81_1234_5678]),
            (32, &FAR_32[..], [0x19_ff04, 0x7000_1f04, 0xffff_d1ac]),
        ] {
            let w = world(bits);
            let mut f = Func::new(0x1000, bits);
            let mut g = values(&w, &mut f);
            let word = g.word;
            let (mut all, mut is): (Vec<Val>, Vec<(Op, i64, i64)>) = (vec![], vec![]);
            for op in ops {
                for p in near.iter().chain(far) {
                    for q in near.iter().chain(far) {
                        let (x, y) = (g.op(Op::Stack(*p), word, &[]), g.op(Op::Stack(*q), word, &[]));
                        let v = g.bin(op, x, y);
                        let is_near = near.contains(p) && near.contains(q);
                        assert!(!is_near || g.number(v).is_some(), "{op:?} of {p:#x} and {q:#x} is not known");
                        all.push(v);
                        is.push((op, *p, *q))
                    }
                }
            }
            for sp in stacks {
                let at = |n: i64| sp.wrapping_add(n as u64) & word.mask();
                let got = evaluated(&mut g, &[], sp, &all);
                for ((op, p, q), got) in is.iter().zip(got) {
                    let truth = fold::number(*op, Ty::I1, word, at(*p), at(*q), 0).unwrap();
                    assert_eq!(got, truth, "{op:?} of {p:#x} and {q:#x} from {sp:#x} with {bits} bits")
                }
            }
        }
    }

    #[test]
    fn a_far_address_may_be_a_low_one() {
        let w = world(32);
        let mut f = Func::new(0x1000, 32);
        let mut g = values(&w, &mut f);
        let (near, far) = (g.op(Op::Stack(-0x20), Ty::I32, &[]), g.op(Op::Stack(-0x7000_0000), Ty::I32, &[]));
        let (a, b) = (g.with(Op::Ult, near, 0x1000), g.with(Op::Ult, far, 0x1000));
        assert_eq!(g.number(a), Some(0));
        assert_eq!(evaluated(&mut g, &[], 0x7000_0f04, &[a, b]), [0, 1])
    }

    /// Memory with a size of run time is aligned to 16, or to 4 in code with 32 bits.
    #[test]
    fn rounding_the_start_of_a_room() {
        for (bits, own) in [(64, 16i64), (32, 4)] {
            let w = world(bits);
            let mut f = Func::new(0x1000, bits);
            let mut g = values(&w, &mut f);
            let sp = g.op(Op::Stack(first_of(0)), g.word, &[]);
            let (same, lower) = (g.with(Op::And, sp, -own as u64), g.with(Op::And, sp, (-2 * own) as u64));
            assert_eq!(same, sp);
            assert_eq!(g.inst(lower).op, Op::And)
        }
    }

    const OPEN: i64 = i64::MAX;
    const ENDLESS: i64 = i64::MIN;

    #[test]
    fn an_index_can_lead_below_the_constant_place() {
        let w = world(64);
        let mut f = Func::new(0x1000, 64);
        let mut g = values(&w, &mut f);
        let ty = Ty::I64;
        let s = g.op(Op::Stack(-0x40), ty, &[]);
        let (i, j, c) = (start(&mut g, 7, ty), start(&mut g, 6, ty), start(&mut g, 0, Ty::I1));
        let few = g.with(Op::And, i, 63);
        let up = g.bin(Op::Add, s, i);
        let down = g.bin(Op::Sub, s, i);
        let half = g.piece(i, 0, Ty::I32);
        let turned = g.op(Op::Neg, Ty::I32, &[half]);
        let (half, turned) = (g.op(Op::Sext, ty, &[half]), g.op(Op::Sext, ty, &[turned]));
        let other = g.op(Op::Stack(-0x100), ty, &[]);
        let byte = g.piece(i, 0, Ty::I8);
        let byte = g.op(Op::Sext, ty, &[byte]);
        let later = g.with(Op::Add, i, 100);
        let later = g.with(Op::Mul, later, 12);
        let part = g.with(Op::And, up, 15);
        let less = g.with(Op::DivS, few, -2i64 as u64);
        let mut turns = few;
        for r in 1..10 {
            let (x, y) = (start(&mut g, r, ty), start(&mut g, r + 6, ty));
            let (x, y) = (g.with(Op::And, x, 63), g.with(Op::And, y, 63));
            let v = g.bin(Op::Sub, x, y);
            turns = g.bin(Op::Xor, turns, v)
        }
        let all = [
            ("a constant place", s, (-0x40, -0x40)),
            ("an index", up, (-0x40, OPEN)),
            ("an index with a sign", g.bin(Op::Add, s, half), (-0x40, OPEN)),
            ("a negative index", g.bin(Op::Add, s, turned), (ENDLESS, OPEN)),
            ("a small index", g.bin(Op::Add, s, few), (-0x40, -1)),
            ("8 bits with a sign", g.bin(Op::Add, s, byte), (-0xc0, 0x3f)),
            ("an index that may be negative", g.bin(Op::Add, s, later), (-0x40, OPEN)),
            ("a part of an address", g.bin(Op::Add, other, part), (-0x100, -0xf1)),
            ("many small numbers", g.bin(Op::Add, s, turns), (-0x80, -1)),
            ("a quotient", g.bin(Op::Add, s, less), (-0x7f, -1)),
            ("without an index", down, (ENDLESS, OPEN)),
            ("without a small index", g.bin(Op::Sub, s, few), (-0x7f, -0x40)),
            ("the difference of two numbers", g.bin(Op::Add, down, j), (-0x40, OPEN)),
            ("a rounded address", g.with(Op::And, up, -32i64 as u64), (-0x5f, OPEN)),
            ("one of two places", g.op(Op::Select, ty, &[c, down, other]), (ENDLESS, OPEN)),
        ];
        for (what, v, is) in all {
            assert!(g.base(v).is_some(), "{what}");
            assert_eq!(g.span(v), Some(is), "{what}")
        }
        assert_eq!((g.span(i), g.span(few)), (None, None))
    }

    /// Every address that a calculation with small numbers gives is in the span.
    #[test]
    fn spans_contain_all_addresses() {
        const SP: u64 = 0x7ffd_1234_5678;
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move |n: u64| {
            seed = seed.wrapping_mul(0xd134_2543_de82_ef95).wrapping_add(1);
            (seed >> 33) % n
        };
        let (w, ty) = (world(64), Ty::I64);
        for round in 0..400 {
            let mut f = Func::new(0x1000, 64);
            let mut g = values(&w, &mut f);
            let leaves: Vec<Val> = (0..4).map(|r| start(&mut g, r, ty)).collect();
            let c = start(&mut g, 0, Ty::I1);
            let mut index: Vec<Val> = leaves.iter().map(|v| g.with(Op::And, *v, 63)).collect();
            for _ in 0..4 {
                let (x, y) = (index[next(index.len() as u64) as usize], index[next(index.len() as u64) as usize]);
                let v = match next(15) {
                    0 | 1 => g.bin(Op::Add, x, y),
                    2 | 3 => g.bin(Op::Sub, x, y),
                    4 => g.op(Op::Neg, ty, &[x]),
                    5 => g.not(x),
                    6 => g.with(Op::Mul, x, [3, 9, -5i64 as u64][next(3) as usize]),
                    7 => g.with(Op::Shl, x, 1 + next(3)),
                    8 => g.with(Op::Sar, x, 1 + next(3)),
                    9 => g.bin([Op::And, Op::Or, Op::Xor][next(3) as usize], x, y),
                    10 => g.with(Op::And, x, -8i64 as u64),
                    11 => g.op(Op::Select, ty, &[c, x, y]),
                    12 => g.with(Op::DivS, x, [3, -2i64 as u64][next(2) as usize]),
                    n => {
                        let low = g.piece(x, 0, if n == 13 { Ty::I8 } else { Ty::I32 });
                        g.op(Op::Sext, ty, &[low])
                    }
                };
                index.push(v)
            }
            let s = g.op(Op::Stack(-0x200), ty, &[]);
            let mut at = s;
            for _ in 0..3 {
                let v = index[next(index.len() as u64) as usize];
                at = match next(5) {
                    0 | 1 => g.bin(Op::Add, at, v),
                    2 | 3 => g.bin(Op::Sub, at, v),
                    _ => g.with(Op::And, at, -32i64 as u64),
                };
            }
            let (lo, hi) = g.span(at).unwrap();
            for _ in 0..8 {
                let mut known = vec![(c, next(2))];
                known.extend(leaves.iter().map(|v| (*v, next(1 << 20))));
                let is = evaluated(&mut g, &known, SP, &[at])[0].wrapping_sub(SP) as i64;
                assert!((lo..=hi).contains(&is), "round {round}: {is:#x} is not between {lo:#x} and {hi:#x}")
            }
        }
    }

    #[test]
    fn a_loop_that_starts_below_zero() {
        let w = world(64);
        let mut f = Func::new(0x1000, 64);
        let mut g = values(&w, &mut f);
        let ty = Ty::I64;
        let s = g.op(Op::Stack(-0x40), ty, &[]);
        let counts = [1, 2, 3, 4, 5].map(|r| g.leaf(Leaf::Join(1, Slot::Reg(r)), ty));
        let half = g.piece(counts[1], 0, Ty::I32);
        let half = g.op(Op::Sext, ty, &[half]);
        let next = g.with(Op::Add, counts[1], 8);
        let next = g.piece(next, 0, Ty::I32);
        let next = g.op(Op::Sext, ty, &[next]);
        let local = g.leaf(Leaf::Join(1, Slot::Stack(-0x20, 4)), Ty::I32);
        let two = g.con(Ty::I32, -2i64 as u64);
        g.starts_from(local, two);
        let local = g.op(Op::Sext, ty, &[local]);
        let n = start(&mut g, 7, ty);
        let less = g.op(Op::Neg, ty, &[n]);
        // as a whole, as 32 bits that a move extended, with a size that is not known, one that counts down
        // from there, and one that counts down to zero
        let firsts = [-0x20, 0xffff_fff0, 0, -1, 9].map(|k: i64| g.con(ty, k as u64));
        for (k, v) in counts.into_iter().enumerate() {
            g.falls_from(v, if k == 2 { less } else { firsts[k] });
            let next = g.with(Op::Add, if k < 3 { v } else { firsts[k] }, if k < 3 { 8 } else { u64::MAX });
            g.falls_from(v, next);
            let next = g.with(Op::Add, v, if k < 3 { 8 } else { u64::MAX });
            g.falls_from(v, next)
        }
        let at = [counts[0], half, next, local, counts[2], counts[3], counts[4]].map(|v| g.bin(Op::Add, s, v));
        let lowest = [-0x60, -0x50, -0x48, -0x42, ENDLESS, ENDLESS, -0x40].map(|n| Some((n, OPEN)));
        assert_eq!(at.map(|v| g.span(v)), lowest)
    }

    #[test]
    fn an_address_that_differs_between_ways() {
        let w = world(64);
        let mut f = Func::new(0x1000, 64);
        let mut g = values(&w, &mut f);
        let v = g.leaf(Leaf::Join(1, Slot::Reg(7)), Ty::I64);
        let down = g.with(Op::Sub, v, 8);
        assert_eq!(g.span(down), None);
        g.bases.insert(v, -0x40);
        assert_eq!((g.span(v), g.span(down)), (Some((-0x40, OPEN)), Some((-0x48, OPEN))))
    }
}
