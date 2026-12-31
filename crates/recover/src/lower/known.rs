//! What is certain about registers and words on the stack: distances to the stack pointer at the entry, and
//! values that are still those from the entry. A place that keeps a register for the caller is taken to be out
//! of reach for calls and calculated addresses, as in all compiled code.

use super::arm64::{has, only, reads_of, slots, spot, ty, Ins, Kind};
use super::arm64::{ANSWERS, ARGS, ENTRY_SP, KEPT, LEFT, LINK, SLOTS, SP, VECTORS};
use super::body::{Body, Out};
use crate::{Options, LIMITED};
use pretend_core::cpu::reg::{NEXT, V0, V16, X0, ZERO};
use pretend_core::ir::{Op, K};
use pretend_core::shade::{of_op, Regset};
use pretend_core::vec::VOp;
use pretend_ssa::Ty;
use std::collections::{BTreeMap, BTreeSet};

const MOST_CELLS: usize = 256;
/// Words on the stack that count as arguments of a function.
const MOST_PASSED: i64 = 32;
const FAR: i64 = 1 << 30;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Known {
    /// An address on the stack, as in [`pretend_ssa::Op::Stack`].
    Stack(i32),
    /// The value that this slot had at the entry.
    First(u8),
    /// Of what this vector register had there the lower half, which is all that functions keep, with zeros above.
    Low(u8),
    /// The same, and nothing tells what is above.
    Half(u8),
    /// The lower halves that two vector registers had there, one behind the other. Only the temporary has it that a
    /// store of two registers goes through.
    Pair(Option<u8>, Option<u8>),
    Other,
}

impl Known {
    fn at(n: i64) -> Known {
        if (-FAR..FAR).contains(&n) {
            Known::Stack(n as i32)
        } else {
            Known::Other
        }
    }

    fn is_for_caller(self) -> bool {
        match self {
            Known::First(r) if r < VECTORS => KEPT.r >> r & 1 != 0 || r == LINK,
            Known::Low(r) => has(KEPT, r),
            _ => false,
        }
    }

    /// Whether functions count a slot with this value as unchanged.
    pub fn keeps(self, slot: u8) -> bool {
        match self {
            Known::First(r) => r == slot,
            Known::Low(r) | Known::Half(r) => r == slot && has(KEPT, r),
            _ => false,
        }
    }

    /// The vector register whose lower half from the entry is the lower half of this.
    fn half(self) -> Option<u8> {
        match self {
            Known::First(r) if r >= VECTORS => Some(r),
            Known::Low(r) | Known::Half(r) => Some(r),
            _ => None,
        }
    }

    /// What holds for both.
    fn meet(self, o: Known) -> Known {
        match self.half() {
            _ if self == o => self,
            Some(r) if o.half() == Some(r) => Known::Half(r),
            _ => Known::Other,
        }
    }
}

#[derive(Clone)]
pub struct Facts {
    slots: [Known; SLOTS],
    /// Words of 8 bytes on the stack.
    cells: BTreeMap<i64, Known>,
}

impl Facts {
    pub fn entry() -> Facts {
        let first = |i: usize| match i as u8 {
            SP => Known::at(ENTRY_SP),
            s if spot(s).is_some() || ty(s) == Ty::I1 => Known::First(s),
            _ => Known::Other,
        };
        Facts { slots: std::array::from_fn(first), cells: BTreeMap::new() }
    }

    pub fn of(&self, slot: u8) -> Known {
        self.slots[slot as usize]
    }

    pub fn sp(&self) -> Option<i64> {
        match self.of(SP) {
            Known::Stack(n) => Some(n as i64),
            _ => None,
        }
    }

    /// Whether the stack pointer and the registers of the caller are as they were.
    pub fn is_start(&self) -> bool {
        self.sp() == Some(ENTRY_SP) && slots(KEPT).chain([LINK]).all(|r| self.of(r).keeps(r))
    }

    /// Whether an operation only brings a register to where it stays until the function returns, or back.
    fn puts_away(&self, o: &Op) -> bool {
        match o.k {
            K::Store => self.place(o).is_some_and(|(at, n)| n == 8 && at + n <= ENTRY_SP),
            // what is not remembered there may be used later
            K::VStore if self.stores(o) == [Known::Other; 2] => false,
            K::VStore => self.place(o).is_some_and(|(at, n)| at + n <= ENTRY_SP),
            // a copy, or two of them on the way to such a store
            K::V => o.sz == 16 && self.vector(o) != Known::Other,
            K::Mov => o.sz == 8 && o.d != NEXT && ARGS.r >> o.d & 1 == 0,
            _ => false,
        }
    }

    pub fn forget(&mut self, slot: u8) {
        self.set(slot, Known::Other)
    }

    fn set(&mut self, slot: u8, new: Known) {
        // other threads and the system change what is behind the first of these numbers
        let ours = slot != ZERO && !(X0..VECTORS).contains(&slot);
        self.slots[slot as usize] = if ours { new } else { Known::Other }
    }

    /// a + (b << shift) + imm
    fn sum(&self, o: &Op, shift: u8) -> Known {
        match (self.of(o.a), self.of(o.b)) {
            (Known::Stack(n), _) if o.b == ZERO => Known::at((n as i64).saturating_add(o.imm)),
            (_, Known::Stack(n)) if o.a == ZERO && shift == 0 => Known::at((n as i64).saturating_add(o.imm)),
            _ => Known::Other,
        }
    }

    /// Where on the stack a load or store goes, with its size.
    pub fn place(&self, o: &Op) -> Option<(i64, i64)> {
        let (shift, size) = match o.k {
            K::Load | K::Store if !o.im => (o.c, o.sz),
            K::LoadIf | K::StoreIf => (0, o.sz),
            K::VLoad | K::VStore => (0, o.c),
            _ => return None,
        };
        match self.sum(o, shift) {
            Known::Stack(n) => Some((n as i64, size as i64)),
            _ => None,
        }
    }

    pub fn loaded(&self, o: &Op) -> Known {
        let Some((at, 8)) = self.place(o) else { return Known::Other };
        match (o.k, self.cells.get(&at)) {
            (K::Load, Some(k @ (Known::Stack(_) | Known::First(_)))) => *k,
            (K::VLoad, Some(k @ Known::Low(_))) => *k,
            _ => Known::Other,
        }
    }

    /// What each word of 8 bytes in memory holds after a store of a register.
    fn stores(&self, o: &Op) -> [Known; 2] {
        let low = |r: Option<u8>| r.map_or(Known::Other, Known::Low);
        match (o.k, self.place(o)) {
            (K::Store, Some((_, 8))) => [self.of(o.d), Known::Other],
            (K::VStore, Some((_, 8))) => [low(self.of(VECTORS + o.d).half()), Known::Other],
            (K::VStore, Some((_, 16))) => match self.of(VECTORS + o.d) {
                Known::Pair(a, b) => [low(a), low(b)],
                _ => [Known::Other; 2],
            },
            _ => [Known::Other; 2],
        }
    }

    /// What a vector register has after an operation. Registers that are saved or restored two at a time go through
    /// a temporary.
    fn vector(&self, o: &Op) -> Known {
        let of = |r: u8| self.of(VECTORS + r);
        match o.vop() {
            VOp::Mov if !matches!(of(o.a), Known::Pair(..)) => of(o.a),
            VOp::Unpcklqdq if (V0..V16).contains(&o.d) => match (of(o.a).half(), of(o.b).half()) {
                (None, None) => Known::Other,
                (a, b) => Known::Pair(a, b),
            },
            _ => Known::Other,
        }
    }

    pub fn step(&mut self, o: &Op) {
        let new = match o.k {
            K::Mov if o.sz == 8 => self.of(o.a),
            K::Lea if o.sz == 8 && !o.im => self.sum(o, o.c),
            K::Add | K::Sub if o.sz == 8 && o.im => match self.of(o.a) {
                Known::Stack(n) if o.k == K::Add => Known::at((n as i64).saturating_add(o.imm)),
                Known::Stack(n) => Known::at((n as i64).saturating_sub(o.imm)),
                _ => Known::Other,
            },
            K::Load | K::VLoad => self.loaded(o),
            K::V if o.sz == 16 => self.vector(o),
            _ => Known::Other,
        };
        match o.k {
            K::Store | K::StoreIf | K::VStore => self.stored(o),
            K::Big => self.wild(),
            _ => {}
        }
        for s in slots(of_op(o).writes) {
            self.set(s, new)
        }
    }

    fn stored(&mut self, o: &Op) {
        let Some((at, n)) = self.place(o) else { return self.wild() };
        let hit: Vec<i64> = self.cells.range(at - 7..at + n).map(|c| *c.0).collect();
        for c in hit {
            self.cells.remove(&c);
        }
        for (at, v) in [at, at + 8].into_iter().zip(self.stores(o)) {
            if v != Known::Other && self.cells.len() < MOST_CELLS {
                self.cells.insert(at, v);
            }
        }
    }

    /// Something was written, and nothing tells where.
    fn wild(&mut self) {
        self.cells.retain(|_, v| v.is_for_caller())
    }

    /// What follows from an instruction besides its operations.
    pub fn after(&mut self, i: &Ins) {
        let changed = match i.kind {
            Kind::Call(_) => i.changes,
            Kind::System => ANSWERS,
            _ => return,
        };
        slots(changed).for_each(|s| self.forget(s));
        self.wild();
        if let (Kind::Call(_), Some(sp)) = (i.kind, self.sp()) {
            self.cells = self.cells.split_off(&sp)
        }
    }

    pub fn pass(&mut self, i: &Ins) {
        i.ops.iter().for_each(|o| self.step(o));
        self.after(i)
    }

    /// Keeps what holds on both ways, and says whether that is less than before.
    fn join(&mut self, o: &Facts) -> bool {
        let mut less = false;
        for (a, b) in self.slots.iter_mut().zip(&o.slots) {
            let both = a.meet(*b);
            less |= std::mem::replace(a, both) != both
        }
        let n = self.cells.len();
        self.cells.retain(|at, v| o.cells.get(at) == Some(&*v));
        less || self.cells.len() != n
    }
}

/// What is certain at the start of every block.
pub fn follow(body: &Body, o: &Options) -> Result<Vec<Facts>, String> {
    let mut all: Vec<Option<Facts>> = vec![None; body.blocks.len()];
    let mut place = vec![0; body.blocks.len()];
    body.order.iter().enumerate().for_each(|(i, b)| place[*b as usize] = i);
    all[body.entry as usize] = Some(Facts::entry());
    let mut work = BTreeSet::from([0]);
    let mut steps = 0;
    while let Some(i) = work.pop_first() {
        let b = &body.blocks[body.order[i] as usize];
        let Some(mut s) = all[body.order[i] as usize].clone() else { continue };
        b.ins.iter().for_each(|i| s.pass(i));
        o.brake.check()?;
        steps += b.ins.len() as u64;
        if steps > o.most_steps {
            return Err(format!("more than {} instructions were followed{LIMITED}", o.most_steps));
        }
        for to in &b.next {
            let less = match &mut all[*to as usize] {
                Some(x) => x.join(&s),
                x => {
                    *x = Some(s.clone());
                    true
                }
            };
            if less {
                work.insert(place[*to as usize]);
            }
        }
    }
    Ok(all.into_iter().map(|f| f.unwrap_or_else(Facts::entry)).collect())
}

/// The words of its caller's stack that a function reads, as the number of them, and whether it may read more.
pub fn passed(body: &Body, facts: &[Facts]) -> (u8, bool) {
    let (mut most, mut open) = (0, false);
    for (b, f) in body.blocks.iter().zip(facts) {
        let mut s = f.clone();
        for i in &b.ins {
            for o in &i.ops {
                if let Some((at, n)) = s.place(o).filter(|(at, n)| at + n > ENTRY_SP) {
                    most = most.max((at + n - ENTRY_SP + 7) / 8);
                    open |= at < ENTRY_SP
                }
                s.step(o);
                // the address of arguments, which something may count up
                let is_above = |r: u8| matches!(s.of(r), Known::Stack(n) if n as i64 >= ENTRY_SP);
                open |= slots(of_op(o).writes).any(|r| r != SP && spot(r).is_some() && is_above(r))
            }
            s.after(i)
        }
    }
    (most.min(MOST_PASSED) as u8, open || most > MOST_PASSED)
}

/// What a function does against the convention.
pub struct Habits {
    /// The registers of [`KEPT`] whose value from the caller it uses.
    pub used: Regset,
    /// Those that have another value when it returns.
    pub changed: Regset,
    /// It returns with another stack pointer, or to somewhere else.
    pub moved: bool,
}

/// `takes` has what a call reads, by the address of the function and what the code after the call wants.
pub fn habits(body: &Body, facts: &[Facts], mut takes: impl FnMut(Option<u64>, Regset) -> Regset) -> Habits {
    let one = |r: u8| if r < VECTORS { Regset { r: 1 << r, v: 0 } } else { Regset { r: 0, v: 1 << (r - VECTORS) } };
    let (mut used, mut changed, mut moved) = (Regset::NONE, Regset::NONE, false);
    for (b, f) in body.blocks.iter().zip(facts) {
        let mut s = f.clone();
        let mut uses = |v: Known| match v {
            Known::First(r) | Known::Low(r) | Known::Half(r) => used = used.with(one(r)),
            Known::Pair(a, b) => a.into_iter().chain(b).for_each(|r| used = used.with(one(r))),
            _ => {}
        };
        for i in b.ins.iter().filter(|i| i.kind != Kind::Trap) {
            for o in &i.ops {
                if !s.puts_away(o) {
                    slots(reads_of(o)).for_each(|r| uses(s.of(r)))
                }
                s.step(o)
            }
            if let Kind::Call(to) = i.kind {
                slots(takes(to, i.wants)).for_each(|r| uses(s.of(r)))
            }
            s.after(i)
        }
        match b.out {
            Out::If(r, ..) => uses(s.of(r)),
            Out::Tail(to) => slots(takes(Some(to), Regset::NONE)).for_each(|r| uses(s.of(r))),
            _ => {}
        }
        if !matches!(b.out, Out::Leave(true) | Out::Tail(_)) {
            continue;
        }
        // the caller finds them in another register then
        slots(LEFT).filter(|r| !s.of(*r).keeps(*r)).for_each(|r| uses(s.of(r)));
        match s.sp() {
            Some(ENTRY_SP) => {
                let new = slots(KEPT).filter(|r| !s.of(*r).keeps(*r));
                changed = new.fold(changed, |all, r| all.with(one(r)));
                moved |= s.of(LINK) != Known::First(LINK)
            }
            Some(_) => moved = true,
            // Nothing tells what was loaded from the stack. If the way back never was there, the stack pointer goes
            // back to the caller as something else.
            None => moved |= s.of(LINK) == Known::First(LINK),
        }
    }
    Habits { used: only(used, KEPT), changed, moved }
}

/// The lowest distance of the stack pointer, and the places on the stack that only keep registers for the caller.
pub fn frame(body: &Body, facts: &[Facts]) -> (i64, BTreeSet<i64>) {
    let (mut low, mut kept, mut used) = (0, BTreeSet::new(), BTreeSet::new());
    for (b, f) in body.blocks.iter().zip(facts) {
        let mut s = f.clone();
        for i in &b.ins {
            for o in &i.ops {
                if let Some((at, n)) = s.place(o) {
                    let words = match o.k {
                        K::Store | K::VStore => s.stores(o),
                        _ => [s.loaded(o), Known::Other],
                    };
                    let mut own = words.iter().take(n as usize / 8);
                    if matches!(n, 8 | 16) && own.all(|v| v.is_for_caller()) && i.kind == Kind::Plain {
                        kept.extend((at..at + n).step_by(8))
                    } else {
                        used.extend(at >> 3..=(at + n - 1) >> 3)
                    }
                }
                s.step(o)
            }
            s.after(i);
            low = low.min(s.sp().unwrap_or(0))
        }
    }
    let alone = |at: &i64| {
        let at = *at;
        at + 8 <= ENTRY_SP
            && used.range(at >> 3..=(at + 7) >> 3).next().is_none()
            && kept.range(at - 7..at + 8).count() == 1
    };
    let kept = kept.iter().copied().filter(alone).collect();
    (low, kept)
}
