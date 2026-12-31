//! Stretches of code without a branch. Each one is translated once with unknown registers and
//! simplified, and then carried out on every state that reaches it.

use super::gates::Gate;
use super::value::{content_of, top_of, Point, Slot, FLAGS, MORE, NO_TOP};
use crate::sem::{Next, Place, Touch};
use crate::World;
use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind};
use pretend_core::code::FxMap;
use pretend_ssa::fold::signed;
use pretend_ssa::{wide, Build, Func, Inst, Mem, Native, Op, Space, Ty, Val, ENTRY};
use std::cell::RefCell;
use std::rc::Rc;

pub type Step = fn(&mut Build, &mut dyn Place, u64, &[u8]) -> (usize, Next);

/// How a stretch ends. Values belong to [`Code::f`].
#[derive(Clone, PartialEq, Debug)]
pub enum End {
    Goto(u64),
    Jump(Val),
    If(Val, u64, u64),
    /// Target and return address.
    Call(Val, u64),
    Ret(Val),
    Trap(&'static str, u64),
    /// An instruction that has to be carried out on known values, and the address after it.
    Single(u64),
    Bad(String),
}

/// Where a value of a stretch comes from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum From {
    Slot(Slot),
    /// The lowest bytes of the result of this load.
    Load(Val, u8),
    /// These bits of a selection. Which side counts is different from node to node.
    Pick(Val, u64),
}

pub struct Code {
    pub at: Point,
    pub f: Func,
    /// Instructions with a use or an effect, in order.
    pub need: Vec<Val>,
    /// Loads that only decide flags which are left at the end, like those of code that touches memory.
    pub soft: Vec<Val>,
    /// Which values only decide such flags. Most flags are overwritten before anything reads them.
    pub late: Vec<bool>,
    pub inputs: Vec<(Val, Slot)>,
    /// What registers and flags hold at the end, `NONE` if they are unchanged.
    pub r: [Val; 16],
    pub fl: [Val; 7],
    pub v: [Val; 16],
    /// The same for places that most code never uses, nothing if none of them is changed.
    pub more: Option<Box<[Val; MORE]>>,
    /// The x87 register on top at the end.
    pub top: u8,
    /// How far below its first value the stack pointer goes.
    pub low: i64,
    /// Other values that the stack pointer is taken from, and the point after that.
    pub turns: Vec<(Val, Point)>,
    /// Where a control register changes, and which one: 0 for x87, 1 for the vector unit.
    pub sets: FxMap<Val, u8>,
    /// Whether something depends on a control register.
    pub modes: bool,
    /// Has an instruction for wider registers than the function has so far.
    pub wider: bool,
    pub end: End,
    /// Address of the last instruction.
    pub last: u64,
    pub steps: u32,
    pub hidden: bool,
    /// The memory that native instructions use.
    pub touch: FxMap<Val, Vec<Touch>>,
    /// Instructions with an access to a constant address where no memory is.
    pub misses: Vec<u64>,
    /// Instructions that take the trap flag from the stack, and the ones behind them.
    pub traps: Vec<(u64, u64)>,
    origins: RefCell<Origins>,
}

/// What a number of the lowest bits of a value depends on.
type Origins = FxMap<(Val, u64), Rc<Vec<(From, bool)>>>;

const MOST: usize = 2000;

struct Inputs<'a> {
    w: &'a dyn World,
    touch: FxMap<Val, Vec<Touch>>,
    word: Ty,
    r: [Val; 16],
    f: [Val; 7],
    v: [Val; 16],
    more: [Val; MORE],
    top: u8,
    in_use: (u8, u8),
    full: Ty,
    wider: bool,
    sets: FxMap<Val, u8>,
    first: Vec<(Val, Slot)>,
}

impl Inputs<'_> {
    fn take(&mut self, b: &mut Build, s: Slot, ty: Ty) -> Val {
        let v = b.f.new_inst(Op::Param, ty, &[], b.from);
        self.first.push((v, s));
        v
    }

    fn more(&mut self, b: &mut Build, s: Slot, ty: Ty) -> Val {
        let Some(i) = s.more() else { return b.undef(ty) };
        if self.more[i] == Val::NONE {
            self.more[i] = self.take(b, s, ty)
        }
        self.more[i]
    }

    fn set_more(&mut self, s: Slot, v: Val) {
        if let Some(i) = s.more() {
            self.more[i] = v
        }
    }

    /// Operations before and after this one can have different results.
    fn sets(&mut self, b: &mut Build, n: Native, which: u8) {
        b.f.natives.push(n);
        let v = b.effect(Op::Native(b.f.natives.len() as u32 - 1));
        self.touch.insert(v, vec![]);
        self.sets.insert(v, which);
    }
}

impl Place for Inputs<'_> {
    fn reg(&mut self, b: &mut Build, r: u8) -> Val {
        if self.r[r as usize & 15] == Val::NONE {
            self.r[r as usize & 15] = self.take(b, Slot::Reg(r & 15), self.word)
        }
        self.r[r as usize & 15]
    }

    fn set_reg(&mut self, _: &mut Build, r: u8, v: Val) {
        self.r[r as usize & 15] = v
    }

    fn vec(&mut self, b: &mut Build, r: u8) -> Val {
        if r > 15 {
            return self.more(b, Slot::Vec(r), self.full);
        }
        if self.v[r as usize & 15] == Val::NONE {
            self.v[r as usize & 15] = self.take(b, Slot::Vec(r), self.full)
        }
        self.v[r as usize & 15]
    }

    fn set_vec(&mut self, _: &mut Build, r: u8, v: Val) {
        if r > 15 {
            return self.set_more(Slot::Vec(r), v);
        }
        self.v[r as usize & 15] = v
    }

    fn full(&self) -> Ty {
        self.full
    }

    fn wider(&mut self) {
        self.wider = true
    }

    fn top(&self) -> Option<u8> {
        (self.top < NO_TOP).then_some(self.top)
    }

    fn set_top(&mut self, top: Option<u8>) {
        self.top = top.unwrap_or(NO_TOP)
    }

    fn st(&mut self, b: &mut Build, r: u8) -> Val {
        self.more(b, Slot::St(r), Ty::F80)
    }

    fn set_st(&mut self, _: &mut Build, r: u8, v: Val) {
        self.set_more(Slot::St(r), v)
    }

    fn status(&mut self, b: &mut Build, n: u8) -> Val {
        self.more(b, Slot::Status(n), Ty::I1)
    }

    fn set_status(&mut self, _: &mut Build, n: u8, v: Val) {
        self.set_more(Slot::Status(n), v)
    }

    fn control(&mut self, b: &mut Build) -> Option<Val> {
        Some(self.more(b, Slot::Control, Ty::I16))
    }

    fn set_control(&mut self, b: &mut Build, v: Val) {
        self.sets(b, Native::control(b.from, v), 0);
        self.set_more(Slot::Control, v)
    }

    fn mxcsr(&mut self, b: &mut Build) -> Option<Val> {
        Some(self.more(b, Slot::Mxcsr, Ty::I32))
    }

    fn set_mxcsr(&mut self, b: &mut Build, v: Val) {
        self.sets(b, Native::mxcsr(b.from, v), 1);
        self.set_more(Slot::Mxcsr, v)
    }

    fn mask(&mut self, b: &mut Build, k: u8) -> Option<Val> {
        (self.full == Ty::V512).then(|| self.more(b, Slot::Mask(k), Ty::I64))
    }

    fn set_mask(&mut self, _: &mut Build, k: u8, v: Val) {
        self.set_more(Slot::Mask(k), v)
    }

    fn flag(&mut self, b: &mut Build, bit: u8) -> Val {
        let Some(i) = FLAGS.iter().position(|f| *f == bit) else {
            // interrupts are always on, every other bit is clear in a normal program
            return b.con(Ty::I1, (bit == 9 || bit == 1) as u64);
        };
        if self.f[i] == Val::NONE {
            self.f[i] = self.take(b, Slot::Flag(i as u8), Ty::I1)
        }
        self.f[i]
    }

    fn set_flag(&mut self, _: &mut Build, bit: u8, v: Val) {
        if let Some(i) = FLAGS.iter().position(|f| *f == bit) {
            self.f[i] = v
        }
    }

    fn load(&mut self, b: &mut Build, m: Mem, ty: Ty, at: Val) -> Val {
        b.load(m, ty, at)
    }

    fn store(&mut self, b: &mut Build, m: Mem, at: Val, v: Val) {
        b.store(m, at, v);
    }

    fn native(&mut self, b: &mut Build, n: Native, memory: &[Touch]) -> Val {
        b.f.natives.push(n);
        let v = b.effect(Op::Native(b.f.natives.len() as u32 - 1));
        self.touch.insert(v, memory.to_vec());
        v
    }

    fn is_kernel(&self, at: u64) -> bool {
        self.w.bits() == 64 && at >> 63 == 1
    }

    fn in_use(&self) -> (u8, u8) {
        self.in_use
    }

    fn set_in_use(&mut self, full: u8, empty: u8) {
        self.in_use = (full, empty)
    }

    fn moves(&self, at: u64) -> bool {
        self.w.moves(at)
    }
}

/// What the rest of a function has to know while a stretch is translated.
pub trait Borders {
    /// Whether another stretch starts at this point or goes through it.
    fn known(&self, at: Point) -> bool;
    fn stop(&self, at: u64) -> bool;
    /// Whether the instruction needs known values.
    fn single(&self, at: u64) -> bool;
    /// What the system does at an address that no code has.
    fn gate(&self, _at: u64) -> Option<&Gate> {
        None
    }
    /// Whether code had other contents when it ran, so that the next instruction may be one of another content.
    fn contents(&self) -> bool {
        false
    }
}

pub fn translate(w: &dyn World, step: Step, start: Point, full: Ty, borders: &dyn Borders) -> (Code, Vec<Point>) {
    let (at, content) = (start.0, content_of(start));
    let mut f = Func::new(at, w.bits());
    let word = f.word();
    let mut p = Inputs {
        w,
        touch: FxMap::default(),
        word,
        r: [Val::NONE; 16],
        f: [Val::NONE; 7],
        v: [Val::NONE; 16],
        more: [Val::NONE; MORE],
        top: top_of(start),
        in_use: (0, 0),
        full,
        wider: false,
        sets: FxMap::default(),
        first: vec![],
    };
    let (mut pc, mut last, mut seen, mut up, mut low) = (at, at, vec![], false, 0);
    let (mut turns, mut misses, mut traps) = (vec![], vec![], vec![]);
    let area = w.area(at);
    let here = |pc: u64, top: u8| (pc, top | content << 4);
    let mut b = Build::new(&mut f, ENTRY);
    let end = loop {
        let point = here(pc, p.top);
        if let (true, Some(g)) = (seen.is_empty(), borders.gate(pc)) {
            seen.push(point);
            last = g.at;
            b.from = g.at;
            break g.carry_out(&mut b, &mut p, w, step);
        }
        let ends = |seen: &[Point]| borders.known(point) || borders.stop(pc) || seen.contains(&point);
        if !seen.is_empty() && ends(&seen) || seen.len() >= MOST {
            break End::Goto(pc);
        }
        if !seen.is_empty() && borders.contents() && w.content(Some((last, content)), pc) != Some(content) {
            break End::Goto(pc);
        }
        let mut bytes = [0u8; 96];
        let n = w.code_in(content, pc, &mut bytes);
        if n == 0 {
            break End::Bad(format!("no code at {pc:#x}"));
        }
        let mut d = Decoder::with_ip(w.bits(), &bytes[..n], pc, DecoderOptions::NONE);
        let i = d.decode();
        if i.is_invalid() {
            break End::Bad(format!("no instruction at {pc:#x}"));
        }
        let repeated = i.is_string_instruction() && (i.has_rep_prefix() || i.has_repne_prefix());
        let locks = i.has_lock_prefix() || i.mnemonic() == Mnemonic::Xchg && i.op0_kind() == OpKind::Memory;
        if !seen.is_empty() && super::steady::looks(i.mnemonic()) {
            // code can be started there with everything that is known
            break End::Goto(pc);
        }
        if repeated || locks || borders.single(pc) {
            if !seen.is_empty() {
                break End::Goto(pc);
            }
            seen.push(point);
            break End::Single(i.next_ip() & word.mask());
        }
        seen.push(point);
        last = pc;
        b.from = pc;
        let (sp, was_up, old) = (p.r[4], std::mem::take(&mut up), b.f.insts.len());
        let (size, next) = step(&mut b, &mut p, pc, &bytes[..n]);
        let is_gone = |at: Val, ty: Ty| {
            let Some(a) = b.f.con(at) else { return false };
            let last = a.saturating_add(ty.bytes() as u64 - 1);
            !w.is_there(a) || last >> 12 != a >> 12 && !w.is_there(last)
        };
        let falls = |i: &Inst| match i.op {
            Op::Load(m) if m.space == Space::Flat => is_gone(i.a[0], i.ty),
            Op::Store(m) if m.space == Space::Flat => is_gone(i.a[0], b.f.ty(i.a[1])),
            _ => false,
        };
        if b.f.insts[old..].iter().any(falls) {
            misses.push(pc)
        }
        let after = pc.wrapping_add(size as u64) & word.mask();
        if takes_flags(i.mnemonic()) {
            traps.push((pc, after))
        }
        match next {
            // the rest has to know where the stack is now
            Next::On if p.r[4] != sp && moved(b.f, p.r[4]).is_none() => break End::Goto(after),
            Next::On => {
                let depth = |v: Val| if v == Val::NONE { Some(0) } else { moved(b.f, v).map(|m| m.1) };
                if let Some((v, _)) = Some(p.r[4]).filter(|v| *v != sp).and_then(|v| moved(b.f, v)) {
                    if b.f.op(v) == Op::Param && !p.first.contains(&(v, Slot::Reg(4))) {
                        turns.push((v, here(after, p.top)))
                    }
                }
                up = p.r[4] != sp && depth(p.r[4]) > depth(sp);
                low = low.min(depth(p.r[4]).unwrap_or(0));
                pc = after
            }
            Next::Jump(t) => match target(b.f, t) {
                // another function starts there if this one has just given its stack back
                Some(t) if was_up && area == crate::Area::Program => break End::Goto(t),
                Some(t) if w.area(t) == area && w.import(t).is_none() && w.abi(t).is_none() => pc = t,
                _ => break End::Jump(t),
            },
            Next::If(c, t) => match b.f.con(c) {
                Some(0) => pc = after,
                Some(_) => break End::Goto(t),
                None => break End::If(c, t, after),
            },
            Next::Call(t) => break End::Call(t, after),
            Next::Ret(t) => break End::Ret(t),
            Next::Trap(name) => break End::Trap(name, after),
            Next::Unknown => break End::Bad(format!("the instruction at {pc:#x} is not supported: {i}")),
        }
    };
    let steps = seen.len() as u32;
    let first = std::mem::take(&mut p.first);
    // a register that received the first value of another one is a change
    let clear = |v: &mut Val, s: Slot| {
        if first.contains(&(*v, s)) {
            *v = Val::NONE
        }
    };
    p.r.iter_mut().enumerate().for_each(|(i, v)| clear(v, Slot::Reg(i as u8)));
    p.f.iter_mut().enumerate().for_each(|(i, v)| clear(v, Slot::Flag(i as u8)));
    p.v.iter_mut().enumerate().for_each(|(i, v)| clear(v, Slot::Vec(i as u8)));
    p.more.iter_mut().enumerate().for_each(|(i, v)| clear(v, Slot::of_more(i)));
    let mut c = Code {
        at: start,
        f,
        need: vec![],
        soft: vec![],
        late: vec![],
        inputs: first,
        r: p.r,
        fl: p.f,
        v: p.v,
        more: p.more.iter().any(|v| *v != Val::NONE).then(|| Box::new(p.more)),
        top: p.top,
        low,
        turns,
        sets: p.sets,
        modes: false,
        wider: p.wider,
        end,
        last,
        steps,
        hidden: area == crate::Area::Hidden,
        touch: p.touch,
        misses,
        traps,
        origins: RefCell::default(),
    };
    c.find_needed();
    (c, seen)
}

/// Whether an instruction takes all flags from the stack.
pub fn takes_flags(m: Mnemonic) -> bool {
    matches!(m, Mnemonic::Popf | Mnemonic::Popfd | Mnemonic::Popfq)
}

/// Something that was there before, and the constant distance of a value from it.
fn moved(f: &Func, mut v: Val) -> Option<(Val, i64)> {
    let mut sum = 0i64;
    loop {
        let k = f.args(v).get(1).and_then(|k| f.con(*k)).map(|k| signed(k, f.ty(v)));
        (v, sum) = match (f.op(v), k) {
            (Op::Param | Op::Stack(_) | Op::Con(_), _) => return Some((v, sum)),
            (Op::Add, Some(k)) => (f.args(v)[0], sum.wrapping_add(k)),
            (Op::Sub, Some(k)) => (f.args(v)[0], sum.wrapping_sub(k)),
            _ => return None,
        }
    }
}

pub fn target(f: &Func, v: Val) -> Option<u64> {
    match f.op(v) {
        Op::Con(a) | Op::Image(a) => Some(a),
        _ => None,
    }
}

impl Code {
    /// Whether the stack pointer only goes up and down by constants.
    pub fn keeps_stack(&self) -> bool {
        let v = self.r[4];
        let is_own = |v: Val| self.inputs.iter().any(|x| *x == (v, Slot::Reg(4)));
        self.turns.is_empty() && (v == Val::NONE || moved(&self.f, v).is_some_and(|m| is_own(m.0)))
    }

    fn end_uses(&self, mut mark: impl FnMut(Val)) {
        match &self.end {
            End::Jump(v) | End::If(v, ..) | End::Call(v, _) | End::Ret(v) => mark(*v),
            _ => {}
        }
    }

    fn find_needed(&mut self) {
        let mut used = vec![false; self.f.insts.len()];
        let mut mark = |v: Val| {
            if v != Val::NONE {
                used[v.0 as usize] = true
            }
        };
        self.r.iter().chain(&self.fl).chain(&self.v).for_each(|v| mark(*v));
        self.more.iter().flat_map(|m| m.iter()).for_each(|v| mark(*v));
        self.end_uses(&mut mark);
        let mut hard = used.clone();
        self.fl.iter().filter(|v| **v != Val::NONE).for_each(|v| hard[v.0 as usize] = false);
        self.end_uses(|v| hard[v.0 as usize] = true);
        let all = std::mem::take(&mut self.f.block_mut(ENTRY).insts);
        for v in all.iter().rev() {
            let own = !self.f.may_drop(*v);
            let keep = used[v.0 as usize] || own;
            if own || hard[v.0 as usize] {
                // a value that is only written back is not used by that
                let skip = match (self.f.op(*v), self.f.args(*v)) {
                    (Op::Store(m), [at, x]) => self.f.op(*x) == Op::Load(m) && self.f.args(*x)[0] == *at,
                    _ => false,
                };
                let n = if skip { 1 } else { usize::MAX };
                self.f.args(*v).iter().take(n).for_each(|a| hard[a.0 as usize] = true);
                self.touch.get(v).into_iter().flatten().for_each(|t| hard[t.at.0 as usize] = true)
            } else if keep && matches!(self.f.op(*v), Op::Load(_)) {
                self.soft.push(*v)
            }
            if keep {
                used[v.0 as usize] = true;
                self.f.args(*v).iter().for_each(|a| used[a.0 as usize] = true);
                self.touch.get(v).into_iter().flatten().for_each(|t| used[t.at.0 as usize] = true);
                self.need.push(*v)
            }
        }
        // the address of a load has to be known at once
        for v in &self.need {
            if !hard[v.0 as usize] && self.f.op(*v).is_pure() {
                continue;
            }
            hard[v.0 as usize] = true;
            self.f.args(*v).iter().for_each(|a| hard[a.0 as usize] = true);
            self.touch.get(v).into_iter().flatten().for_each(|t| hard[t.at.0 as usize] = true)
        }
        self.late = hard.into_iter().map(|h| !h).collect();
        self.need.reverse();
        self.modes = self.need.iter().any(|v| wide::uses_mode(self.f.op(*v)));
        self.inputs.retain(|x| used[x.0 .0 as usize])
    }

    /// The places and loads that some bits of a value depend on, for values with more than 64 bits
    /// always all. The flag tells whether they decide the value itself, and not only a comparison
    /// that leads to it.
    pub fn origins(&self, v: Val, bits: u64) -> Rc<Vec<(From, bool)>> {
        if let Some(r) = self.origins.borrow().get(&(v, bits)) {
            return r.clone();
        }
        let mut all: Vec<(From, bool)> = vec![];
        let mut seen: Vec<(Val, bool, u64)> = vec![];
        let mut work = vec![(v, true, bits)];
        while let Some((v, strong, bits)) = work.pop() {
            let i = self.f.inst(v);
            let (strong, bits) = (strong && i.ty != Ty::I1, bits & i.ty.mask());
            if bits == 0 || seen.iter().any(|s| s.0 == v && (s.1 || !strong) && s.2 & bits == bits) {
                continue;
            }
            seen.push((v, strong, bits));
            let top = 64 - bits.leading_zeros();
            let bytes = if i.ty.is_int() { top.div_ceil(8).next_power_of_two() } else { i.ty.bytes() };
            let from = match i.op {
                Op::Param => self.inputs.iter().find(|x| x.0 == v).map(|x| match x.1 {
                    Slot::Reg(r) if bytes < i.ty.bytes() => From::Slot(Slot::Low(r, bytes as u8)),
                    s => From::Slot(s),
                }),
                Op::Load(_) => Some(From::Load(v, bytes as u8)),
                Op::Get(_) => None,
                Op::Select => Some(From::Pick(v, if i.ty.is_int() { bits } else { u64::MAX })),
                op => {
                    let k = self.f.args(v).get(1).and_then(|k| self.f.con(*k));
                    let below = u64::MAX >> bits.leading_zeros();
                    let inner = match (op, k) {
                        (Op::And, Some(k)) => bits & k,
                        (Op::Or, Some(k)) => bits & !k,
                        (Op::Shl, Some(k)) => bits.checked_shr(k as u32).unwrap_or(0),
                        (Op::Shr, Some(k)) => bits.checked_shl(k as u32).unwrap_or(0),
                        (Op::And | Op::Or | Op::Xor | Op::Not | Op::Zext | Op::Trunc, _) => bits,
                        (Op::Add | Op::Sub | Op::Mul | Op::Neg, _) => below,
                        _ => u64::MAX,
                    };
                    work.extend(self.f.args(v).iter().map(|a| (*a, strong, inner)));
                    None
                }
            };
            if let Some(from) = from {
                match all.iter_mut().find(|x| x.0 == from) {
                    Some(x) => x.1 |= strong,
                    None => all.push((from, strong)),
                }
            }
        }
        let all = Rc::new(all);
        self.origins.borrow_mut().insert((v, bits), all.clone());
        all
    }

    /// The value that a place has at the end, `NONE` if it is unchanged.
    pub fn left(&self, s: Slot) -> Val {
        match s {
            Slot::Reg(r) | Slot::Low(r, _) => self.r[r as usize],
            Slot::Flag(r) => self.fl[r as usize],
            Slot::Vec(r) if r < 16 => self.v[r as usize],
            s => s.more().and_then(|i| self.more.as_ref().map(|m| m[i])).unwrap_or(Val::NONE),
        }
    }
}
