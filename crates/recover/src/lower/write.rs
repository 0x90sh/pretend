//! Writes the new function block by block, one operation of the core after the other.

pub mod lanes;

use super::arm64::{has, name, only, sets_modes, slot, slots, spot, ty, Ins, Kind, ANSWERS, ASKS, ENTRY_SP, FIRST};
use super::arm64::{FLAGS, FLAG_SET, KEPT, NUMBERS, PLACES, RESULTS, SLOTS, SP, VECTORS};
use super::body::{Body, Out};
use super::known::{Facts, Known};
use super::{abi_of, tables, Looks, Way, ANY};
use crate::{Area, Open, World};
use pretend_core::code::FxMap;
use pretend_core::cpu::reg::{NEXT, ZERO};
use pretend_core::ir::{Op as Core, Pure, K};
use pretend_core::shade::{of_op, Regset};
use pretend_ssa::{
    Abi, Bb, Build, Call, Edge, Effects, End, Func, Mem, Native, Op, Part, Place, RegSet, Spot, To, Ty, Val, ENTRY,
};
use std::collections::{BTreeMap, BTreeSet};

/// What is known about a function before it is written, by the number of the block.
pub struct Plan<'a> {
    pub body: &'a Body,
    pub facts: &'a [Facts],
    pub live: &'a [Regset],
    pub ways: &'a [Way],
    pub low: i64,
    /// Places on the stack that are left out, because they only keep registers for the caller.
    pub saves: &'a BTreeSet<i64>,
    /// The registers for results that callers read, and those that they may pass on. Without them every one counts.
    pub readers: Option<(Regset, Regset)>,
}

pub struct Made {
    pub f: Func,
    pub open: Vec<Open>,
    /// Instructions after which nothing tells where the stack pointer is.
    pub strange: BTreeSet<u64>,
    /// Calls that lead to another function than the plan says, or to one that it does not know.
    pub calls: BTreeMap<u64, Option<u64>>,
}

/// Arguments on the stack that a function lists.
const MOST_WORDS: usize = 64;
/// Values on the stack that are remembered.
const MOST_STORED: usize = 256;

#[derive(Clone)]
struct State {
    known: Facts,
    /// Only for slots without anything in `known`. [`Val::NONE`] is no certain value.
    vals: [Val; SLOTS],
    /// What the last stores left on the stack, by the distance from the entry.
    words: BTreeMap<i64, Val>,
}

impl State {
    fn new(known: Facts) -> State {
        State { known, vals: [Val::NONE; SLOTS], words: BTreeMap::new() }
    }

    fn is_empty(&self, slot: u8) -> bool {
        self.known.of(slot) == Known::Other && self.vals[slot as usize] == Val::NONE
    }

    fn is_first(&self, slot: u8) -> bool {
        self.known.of(slot) == Known::First(slot)
    }

    /// Whether functions count it as unchanged.
    fn is_kept(&self, slot: u8) -> bool {
        self.known.of(slot).keeps(slot)
    }
}

struct Writer<'a, 'f, 'w> {
    b: Build<'f>,
    w: &'a dyn World,
    p: &'a Plan<'a>,
    looks: &'a mut Looks<'w>,
    /// The slots that blocks take as parameters, for blocks that more than one way leads to.
    joins: Vec<Option<Vec<u8>>>,
    given: Vec<Option<State>>,
    first: BTreeMap<u8, Val>,
    returns: Vec<(Bb, State)>,
    /// Calls whose results are a guess, and those of them that take the place of the function.
    guessed: BTreeSet<u32>,
    tails: Vec<u32>,
    open: Vec<Open>,
    strange: BTreeSet<u64>,
    calls: BTreeMap<u64, Option<u64>>,
    /// The number of the first value in the block that is being written.
    begin: usize,
    /// Addresses that the stack pointer had where nothing constant tells them.
    tops: BTreeSet<Val>,
    /// Those that it has after something of constant size was pushed, with the address before that and the size.
    pushed: BTreeMap<Val, (Val, u64)>,
    /// The lowest constant distance of the stack pointer, also where it was rounded down.
    low: i64,
    notes: BTreeSet<String>,
}

fn int(bytes: u8) -> Ty {
    Ty::int(bytes as u32 * 8).unwrap_or(Ty::I64)
}

pub fn home(block: u32) -> Bb {
    Bb(block + 1)
}

pub fn write(w: &dyn World, at: u64, p: &Plan, looks: &mut Looks) -> Made {
    let mut f = Func::new(at, 64);
    f.modes = p.body.blocks.iter().flat_map(|b| &b.ins).any(|i| sets_modes(i.word));
    let n = p.body.blocks.len();
    p.body.blocks.iter().for_each(|b| _ = f.new_block(b.at));
    let (mut joins, mut given) = (vec![None; n], vec![None; n]);
    for (i, b) in p.body.blocks.iter().enumerate() {
        if b.before.len() + (i == p.body.entry as usize) as usize > 1 {
            let mut s = State::new(p.facts[i].clone());
            let list: Vec<u8> = slots(only(p.live[i], PLACES)).filter(|r| s.known.of(*r) == Known::Other).collect();
            for r in &list {
                s.vals[*r as usize] = f.new_param(home(i as u32), ty(*r))
            }
            (joins[i], given[i]) = (Some(list), Some(s))
        }
    }
    let told = abi_of(w, at);
    let listed = told.as_ref().map_or(0, |a| a.params.len());
    let (rets, keeps, first, guessed, open, strange, calls, low, mut notes) = {
        let mut x = Writer {
            b: Build::new(&mut f, ENTRY),
            w,
            p,
            looks,
            joins,
            given,
            first: BTreeMap::new(),
            returns: vec![],
            guessed: BTreeSet::new(),
            tails: vec![],
            open: vec![],
            strange: BTreeSet::new(),
            calls: BTreeMap::new(),
            begin: 0,
            tops: BTreeSet::new(),
            pushed: BTreeMap::new(),
            low: p.low,
            notes: BTreeSet::new(),
        };
        x.run(told.as_ref());
        let keeps = told.as_ref().map_or_else(|| x.keeps(), |a| a.keeps);
        let rets = x.results(told.as_ref());
        (rets, keeps, x.first, x.guessed, x.open, x.strange, x.calls, x.low, x.notes)
    };
    f.low = low;
    if !p.saves.is_empty() && calculates(&f) {
        notes
            .insert("no address that is calculated is taken to reach the registers that are saved on the stack".into());
    }
    let params = f.block(ENTRY).params.clone();
    let mut own: Vec<(u8, Val)> = first.into_iter().filter(|x| params[listed..].contains(&x.1)).collect();
    let live = sweep(&mut f);
    own.retain(|x| live[x.1 .0 as usize]);
    f.block_mut(ENTRY).params = params[..listed].iter().copied().chain(own.iter().map(|x| x.1)).collect();
    let more = own.iter().filter_map(|(r, _)| Some(Part { at: spot(*r)?, ty: ty(*r) }));
    let is_told = told.is_some();
    let told = told.unwrap_or_default();
    f.abi = Abi { params: told.params.into_iter().chain(more).collect(), rets, keeps, ..told };
    if !is_told {
        stack_params(&mut f)
    }
    cut_results(&mut f, &guessed);
    f.notes = notes.into_iter().collect();
    Made { f, open, strange, calls }
}

/// Lists the words of the caller's stack that are loaded from constant places as parameters.
fn stack_params(f: &mut Func) {
    let mut words = BTreeSet::new();
    for v in f.blocks.iter().flat_map(|b| &b.insts).filter(|v| matches!(f.op(**v), Op::Load(_))) {
        let Op::Stack(n) = f.op(f.args(*v)[0]) else { continue };
        let first = n.div_euclid(8) * 8;
        if first >= ENTRY_SP && n + f.ty(*v).bytes() as i64 <= first + 8 {
            words.insert(first);
        }
    }
    for n in words.into_iter().filter_map(|n| i32::try_from(n).ok()).take(MOST_WORDS) {
        f.new_param(ENTRY, Ty::I64);
        f.abi.params.push(Part { at: Spot::Stack(n), ty: Ty::I64 })
    }
}

/// Whether an address on the stack has a part that is only known when the code runs.
fn calculates(f: &Func) -> bool {
    let all = f.blocks.iter().flat_map(|b| &b.insts);
    all.filter(|v| matches!(f.op(**v), Op::Add | Op::Sub))
        .any(|v| f.args(*v).iter().any(|a| matches!(f.op(*a), Op::Stack(_))))
}

/// Removes what no effect and no result needs, also among the values that blocks take. Says what is needed.
pub fn sweep(f: &mut Func) -> Vec<bool> {
    let mut live = vec![false; f.insts.len()];
    let mut work: Vec<Val> = vec![];
    let mut gives: FxMap<Val, Vec<Val>> = FxMap::default();
    for x in &f.blocks {
        work.extend(x.insts.iter().filter(|v| !f.may_drop(**v)));
        match &x.end {
            End::If(v, ..) | End::Switch(v, ..) => work.push(*v),
            End::Ret(all) => work.extend(all),
            End::Tail(n) => work.extend(&f.calls[*n as usize].args),
            End::Lost(v, all) => {
                work.push(*v);
                work.extend(all.iter().map(|x| x.1))
            }
            End::Open | End::Jump(_) | End::Stop => {}
        }
        for e in x.end.edges() {
            for (p, a) in f.block(e.to).params.iter().zip(&e.args) {
                gives.entry(*p).or_default().push(*a)
            }
        }
    }
    while let Some(v) = work.pop() {
        if !std::mem::replace(&mut live[v.0 as usize], true) {
            work.extend(f.args(v));
            work.extend(gives.get(&v).into_iter().flatten())
        }
    }
    let keep: Vec<Vec<bool>> = f.blocks.iter().map(|b| b.params.iter().map(|v| live[v.0 as usize]).collect()).collect();
    for (i, b) in f.blocks.iter_mut().enumerate() {
        b.insts.retain(|v| live[v.0 as usize]);
        if i != ENTRY.0 as usize {
            b.params.retain(|v| live[v.0 as usize])
        }
        for e in b.end.edges_mut() {
            let mut keep = keep[e.to.0 as usize].iter();
            e.args.retain(|_| keep.next() == Some(&true))
        }
    }
    live
}

/// Leaves out the last results of calls if nothing reads them.
fn cut_results(f: &mut Func, guessed: &BTreeSet<u32>) {
    let mut used = vec![0; f.calls.len()];
    for v in f.blocks.iter().flat_map(|b| &b.insts) {
        if let Op::Get(n) = f.op(*v) {
            if let Op::Call(c) = f.op(f.args(*v)[0]) {
                used[c as usize] = used[c as usize].max(n as usize + 1)
            }
        }
    }
    for c in guessed {
        f.calls[*c as usize].abi.rets.truncate(used[*c as usize])
    }
}

impl Writer<'_, '_, '_> {
    fn run(&mut self, told: Option<&Abi>) {
        for part in told.into_iter().flat_map(|a| &a.params) {
            let v = self.b.f.new_param(ENTRY, part.ty);
            if let Some(r) = slot(part.at) {
                let v = self.widen(v, r);
                self.first.insert(r, v);
            }
        }
        let body = self.p.body;
        let start = self.edge(&State::new(Facts::entry()), body.entry);
        self.b.f.block_mut(ENTRY).end = End::Jump(start);
        for i in &body.order {
            let Some(mut s) = self.given[*i as usize].take() else { continue };
            let b = &body.blocks[*i as usize];
            self.b.go(home(*i));
            self.b.from = b.at;
            self.begin = self.b.f.insts.len();
            for x in &b.ins {
                self.b.from = x.at;
                self.instruction(&mut s, x)
            }
            let end = self.end(s, *i);
            self.b.f.block_mut(home(*i)).end = end
        }
    }

    fn edge(&mut self, s: &State, to: u32) -> Edge {
        let args = match self.joins[to as usize].clone() {
            Some(list) => list.iter().map(|r| self.read(s, *r)).collect(),
            None => {
                self.given[to as usize] = Some(s.clone());
                vec![]
            }
        };
        Edge { to: home(to), args }
    }

    fn end(&mut self, s: State, i: u32) -> End {
        let b = &self.p.body.blocks[i as usize];
        let why = match (&self.p.ways[i as usize], &b.out) {
            (_, Out::Go(to)) => return End::Jump(self.edge(&s, *to)),
            (_, Out::If(r, yes, no)) => {
                let c = self.read(&s, *r);
                let c = self.is_set(c);
                let (yes, no) = (self.edge(&s, *yes), self.edge(&s, *no));
                return match self.b.f.op(c) {
                    Op::Con(k) => End::Jump(if k != 0 { yes } else { no }),
                    Op::Not => End::If(self.b.f.args(c)[0], no, yes),
                    _ => End::If(c, yes, no),
                };
            }
            (_, Out::Switch(all)) => {
                let to = self.read(&s, NEXT);
                let all = all.iter().map(|(at, b)| (*at, self.edge(&s, *b))).collect();
                return End::Switch(to, all, None);
            }
            (Way::Return, _) => {
                self.returns.push((home(i), s));
                return End::Open;
            }
            (Way::Tail(to), _) => return self.tail(&s, Some(*to), Val::NONE),
            (Way::Lost(why), _) => why.clone(),
            _ => return End::Stop,
        };
        let to = if matches!(b.out, Out::Leave(_)) { self.read(&s, NEXT) } else { self.b.image(b.at) };
        if s.known.is_start() && matches!(b.out, Out::Leave(_)) {
            match self.target(to) {
                Some(a) if !self.looks.of(a).strange => return self.tail(&s, Some(a), to),
                None if b.out == Out::Leave(false) && tables::is_pointer(self.w, self.b.f, to) => {
                    return self.tail(&s, None, to);
                }
                _ => {}
            }
        }
        self.open.push(Open { from: self.b.from, why });
        End::Lost(to, self.registers(&s))
    }

    fn tail(&mut self, s: &State, to: Option<u64>, by: Val) -> End {
        let n = self.call(s, to, by, Regset::NONE);
        self.tails.push(n);
        End::Tail(n)
    }

    /// All registers for code that goes on. A vector register that is not listed has its value from the entry.
    fn registers(&mut self, s: &State) -> Vec<(Spot, Val)> {
        let mut all = vec![];
        for r in slots(Regset { r: PLACES.r & !FLAG_SET, ..PLACES }) {
            if s.is_empty(r) || r >= VECTORS && s.is_first(r) {
                continue;
            }
            if let Some(at) = spot(r) {
                all.push((at, self.read(s, r)))
            }
        }
        if FLAGS.iter().any(|(r, _)| !s.is_empty(*r) && !s.is_first(*r)) {
            all.push((Spot::Flags, self.flags(s)))
        }
        all
    }

    /// The registers that every way back leaves as they were, of those that functions have to keep and those for
    /// results. x0 then still has the first argument, and nothing tells whether that is the result. Of v8 to v15
    /// the lower half counts.
    fn keeps(&self) -> RegSet {
        if self.returns.is_empty() || !self.tails.is_empty() || !self.open.is_empty() {
            return RegSet::default();
        }
        let all = slots(KEPT.with(RESULTS));
        all.filter(|r| self.returns.iter().all(|(_, s)| s.is_kept(*r))).filter_map(spot).collect()
    }

    /// Ends the blocks that return, and says what the function returns.
    fn results(&mut self, told: Option<&Abi>) -> Vec<Part> {
        let returns = std::mem::take(&mut self.returns);
        let given = |r: &u8| returns.iter().any(|(_, s)| !s.is_empty(*r) && !s.is_kept(*r));
        let mut all: BTreeSet<u8> = slots(RESULTS).filter(given).collect();
        for n in &self.tails {
            all.extend(self.b.f.calls[*n as usize].abi.rets.iter().filter_map(|p| slot(p.at)))
        }
        if let (Some((read, maybe)), None) = (self.p.readers, told) {
            // without a caller that reads it, only the first one of its kind can be a result
            let [x0, v0] = FIRST;
            let is_read = |r: u8| has(read, r) && all.contains(&r);
            let is_first = |r: u8| r == x0 && !is_read(v0) || r == v0 && !is_read(x0);
            let is_result = |r: u8| is_read(r) || has(maybe, r) && is_first(r);
            let mut list: BTreeSet<u8> = all.iter().copied().filter(|r| is_result(*r)).collect();
            if all.contains(&v0) && !is_read(v0) && !is_read(x0) {
                if list.contains(&x0) {
                    list.remove(&v0);
                }
                let what = if list.contains(&v0) {
                    "v0 counts as the result, but no known caller reads it"
                } else {
                    "v0 has another value at the end, which no known caller reads"
                };
                self.notes.insert(what.into());
            }
            all = list
        }
        for r in slots(KEPT).filter(given) {
            self.notes.insert(format!("leaves another value in {}, which functions have to keep", name(r)));
            all.insert(r);
        }
        let guess = all.into_iter().filter_map(|r| Some(Part { at: spot(r)?, ty: ty(r) }));
        let rets: Vec<Part> = told.map_or_else(|| guess.collect(), |a| a.rets.clone());
        for (bb, s) in &returns {
            self.b.go(*bb);
            let list = rets.iter().map(|p| self.part(s, p)).collect();
            self.b.f.block_mut(*bb).end = End::Ret(list)
        }
        for n in std::mem::take(&mut self.tails) {
            if self.guessed.remove(&n) {
                self.b.f.calls[n as usize].abi.rets = rets.clone()
            }
        }
        rets
    }

    fn first(&mut self, r: u8) -> Val {
        if let Some(v) = self.first.get(&r) {
            return *v;
        }
        if spot(r).is_none() {
            self.notes.insert("uses flags before they have a value".into());
            return self.b.undef(ty(r));
        }
        let v = self.b.f.new_param(ENTRY, ty(r));
        self.first.insert(r, v);
        v
    }

    /// The value of a slot with the type of the slot.
    fn read(&mut self, s: &State, r: u8) -> Val {
        if r == ZERO {
            return self.b.con(Ty::I64, 0);
        }
        let v = match s.known.of(r) {
            Known::Stack(n) => self.b.stack(n as i64),
            Known::First(from) => self.first(from),
            k @ (Known::Low(from) | Known::Half(from)) => {
                let v = self.first(from);
                let v = self.b.pure(Op::Lane(0), Ty::I64, &[v]);
                let above = match k {
                    Known::Low(_) => self.b.wide(Ty::V128, [0; 64]),
                    _ => self.b.undef(Ty::V128),
                };
                self.b.pure(Op::Put(0), Ty::V128, &[above, v])
            }
            Known::Pair(..) | Known::Other => s.vals[r as usize],
        };
        if v == Val::NONE {
            return self.b.undef(ty(r));
        }
        self.widen(v, r)
    }

    /// The lowest part of a general register.
    fn get(&mut self, s: &State, r: u8, ty: Ty) -> Val {
        let v = self.read(s, r);
        self.b.fit(v, ty)
    }

    /// A value as a slot has it, with zeros above.
    fn widen(&mut self, v: Val, r: u8) -> Val {
        let (from, to) = (self.b.f.ty(v), ty(r));
        if from == to {
            v
        } else if from.is_int() && to.is_int() {
            self.b.fit(v, to)
        } else if let (Ty::V128, Some(n)) = (to, self.b.f.con(v)) {
            let mut all = [0; 64];
            all[..8].copy_from_slice(&n.to_le_bytes());
            self.b.wide(to, all)
        } else if to == Ty::V128 && from.bits() <= 64 {
            let none = self.b.wide(to, [0; 64]);
            self.b.pure(Op::Put(0), to, &[none, v])
        } else {
            self.b.undef(to)
        }
    }

    /// What a register has for an argument or a result.
    fn part(&mut self, s: &State, p: &Part) -> Val {
        let Some(r) = slot(p.at) else { return self.b.undef(p.ty) };
        let v = self.read(s, r);
        match self.b.f.ty(v) {
            from if from == p.ty => v,
            from if from.is_int() && p.ty.is_int() => self.b.fit(v, p.ty),
            Ty::V128 if p.ty.bits() <= 64 => self.b.pure(Op::Lane(0), p.ty, &[v]),
            _ => self.b.undef(p.ty),
        }
    }

    /// The single bit that a value consists of, if it cannot be more.
    fn bit(&mut self, v: Val) -> Option<Val> {
        match self.b.f.op(v) {
            _ if self.b.f.ty(v) == Ty::I1 => Some(v),
            Op::Con(n @ (0 | 1)) => Some(self.b.con(Ty::I1, n)),
            Op::Zext => Some(self.b.f.args(v)[0]).filter(|a| self.b.f.ty(*a) == Ty::I1),
            _ => None,
        }
    }

    fn is_set(&mut self, v: Val) -> Val {
        match self.bit(v) {
            Some(c) => c,
            None => self.b.with(Op::Ne, v, 0),
        }
    }

    /// The overflow flag contains the sign, and conditions such as less than take it out again.
    fn differ(&mut self, a: Val, b: Val) -> Val {
        for (x, y) in [(a, b), (b, a)] {
            if self.b.f.op(y) == Op::Xor {
                let (p, q) = (self.b.f.args(y)[0], self.b.f.args(y)[1]);
                if p == x || q == x {
                    return if p == x { q } else { p };
                }
            }
        }
        self.b.bin(Op::Xor, a, b)
    }

    fn flags(&mut self, s: &State) -> Val {
        let mut all = self.b.con(Ty::I32, 0);
        for (r, bit) in FLAGS {
            let v = self.get(s, r, Ty::I32);
            let v = self.b.with(Op::Shl, v, bit);
            all = self.b.bin(Op::Or, all, v)
        }
        all
    }

    /// A constant address with code.
    fn target(&self, v: Val) -> Option<u64> {
        let (Op::Image(a) | Op::Con(a)) = self.b.f.op(v) else { return None };
        (self.w.area(a) != Area::None || self.w.import(a).is_some()).then_some(a)
    }

    fn instruction(&mut self, s: &mut State, i: &Ins) {
        match i.kind {
            Kind::Kept => return self.keep(s, i),
            // its operations only tell the core how to stop
            Kind::Trap => {
                let effects = Effects { stops: true, ..Effects::ALL };
                self.native(s, i, Regset::NONE, Regset::NONE, effects);
                return;
            }
            Kind::Plain | Kind::Call(_) | Kind::System => {}
        }
        if let Some((ty, calc)) = i.calc {
            self.calculate(s, ty, calc);
            i.ops.iter().for_each(|o| s.known.step(o));
            return;
        }
        for (k, o) in i.ops.iter().enumerate() {
            let old = has(of_op(o).writes, SP).then(|| (self.read(s, SP), self.b.f.insts.len()));
            let new = self.value(s, o, k < 64 && i.moves >> k & 1 != 0);
            self.remember(s, o);
            if let Some((r, v)) = new {
                s.vals[r as usize] = self.widen(v, r)
            }
            s.known.step(o);
            // a register of the caller is no place on this stack either
            if let Some((old, count)) = old.filter(|_| s.known.sp().is_none()) {
                match self.moved(s.vals[SP as usize], old, count) {
                    Some(v) => s.vals[SP as usize] = v,
                    None => _ = self.strange.insert(i.at),
                }
            }
        }
        match i.kind {
            Kind::Call(to) => {
                let by = self.read(s, NEXT);
                let found = self.target(by);
                if found != to {
                    self.calls.insert(i.at, found);
                }
                if to.or(found).is_some_and(|a| self.looks.of(a).strange) {
                    self.strange.insert(i.at);
                }
                let n = self.call(s, to, by, i.wants);
                let c = self.b.effect(Op::Call(n));
                s.words.clear();
                s.known.after(i);
                slots(i.changes).for_each(|r| s.vals[r as usize] = Val::NONE);
                for (k, p) in self.b.f.calls[n as usize].abi.rets.clone().into_iter().enumerate() {
                    let v = self.b.get(c, k as u32, p.ty);
                    if let Some(r) = slot(p.at) {
                        s.known.forget(r);
                        s.vals[r as usize] = self.widen(v, r)
                    }
                }
            }
            Kind::System => {
                let is_set = |r: u8| !s.is_empty(r) && !s.is_first(r);
                let named = NUMBERS.into_iter().any(is_set);
                let given = |r: &u8| !s.is_empty(*r) && (*r < 8 || is_set(*r) || !named);
                let takes = slots(ASKS).filter(given).fold(0, |all, r| all | 1 << r);
                let new = self.native(s, i, Regset { r: takes, v: 0 }, ANSWERS, Effects::ALL);
                s.words.clear();
                s.known.after(i);
                new.into_iter().for_each(|(r, v)| s.vals[r as usize] = v)
            }
            Kind::Plain | Kind::Kept | Kind::Trap => {}
        }
    }

    /// Keeps the values that stores leave on the stack, so that a load of the same place needs no memory.
    fn remember(&mut self, s: &mut State, o: &Core) {
        if !matches!(o.k, K::Store | K::StoreIf | K::VStore) {
            return;
        }
        let Some((at, n)) = s.known.place(o) else { return s.words.clear() };
        // none of them has more than 8 bytes
        let near = s.words.range(at - 7..at + n);
        let hit: Vec<i64> = near.filter(|w| *w.0 + self.b.f.ty(*w.1).bytes() as i64 > at).map(|w| *w.0).collect();
        hit.iter().for_each(|k| _ = s.words.remove(k));
        if o.k == K::Store && s.words.len() < MOST_STORED {
            let v = self.get(s, o.d, int(o.sz));
            s.words.insert(at, v);
        }
    }

    /// Whether an access only keeps registers for the caller, so that it is left out.
    fn is_save(&self, s: &State, o: &Core) -> bool {
        let is = |(at, n): (i64, i64)| matches!(n, 8 | 16) && (0..n / 8).all(|k| self.p.saves.contains(&(at + 8 * k)));
        s.known.place(o).is_some_and(is)
    }

    /// The new stack pointer if its distance from the entry is not constant: new memory of any size, an address that
    /// was rounded down, or one that it had before. `count` is the number of values before the instruction.
    fn moved(&mut self, new: Val, old: Val, count: usize) -> Option<Val> {
        if new == Val::NONE {
            return None;
        }
        if new == old || self.tops.contains(&new) {
            return Some(new);
        }
        let f = &*self.b.f;
        let args = f.args(new).to_vec();
        let is_old = |v: Val| v == old || matches!(f.op(v), Op::Stack(_)) && f.op(v) == f.op(old);
        let here = new.0 as usize >= self.begin;
        let top = match (f.op(new), &args[..]) {
            // copies of the address that were made before have to mean the same memory
            (Op::Sub, [a, size]) if is_old(*a) && here && f.con(*size).is_none() => {
                let size = *size;
                let i = &mut self.b.f.insts[new.0 as usize];
                (i.op, i.a) = (Op::Alloc, [size, Val::NONE, Val::NONE]);
                new
            }
            (Op::Add | Op::Sub, [a, k]) if is_old(*a) && new.0 as usize >= count => {
                let k = f.con(*k)? as i64;
                let size = if f.op(new) == Op::Add { k.wrapping_neg() } else { k };
                if size < 0 {
                    let (before, n) = *self.pushed.get(&old)?;
                    return (size.unsigned_abs() == n).then_some(before);
                }
                let n = u64::try_from(size).ok().filter(|n| *n < 1 << 20)?;
                let size = self.b.con(Ty::I64, n);
                let top = self.b.alloc(size);
                self.pushed.insert(top, (old, n));
                top
            }
            // it was a multiple of the unit already
            (Op::Stack(n), _) if matches!(f.op(old), Op::Stack(m) if n <= m) => {
                self.low = self.low.min(n);
                new
            }
            (Op::And, [a, mask]) => {
                let (Op::Stack(n), Some(mask)) = (f.op(*a), f.con(*mask)) else { return None };
                let unit = mask.wrapping_neg();
                let fits = matches!(f.op(old), Op::Stack(m) if n <= m);
                if !fits || !unit.is_power_of_two() || unit > 1 << 12 {
                    return None;
                }
                self.low = self.low.min(n - unit as i64);
                new
            }
            _ => return None,
        };
        self.tops.extend([old, top]);
        Some(top)
    }

    /// An address on the stack where a call takes an argument from.
    fn passed_at(&mut self, s: &State, n: i64) -> Val {
        match s.known.sp() {
            Some(sp) => self.b.stack(sp + n - ENTRY_SP),
            None => {
                let sp = self.read(s, SP);
                self.b.with(Op::Add, sp, (n - ENTRY_SP) as u64)
            }
        }
    }

    /// Adds an instruction as it is. The result is what it leaves in the slots that it changes.
    fn native(&mut self, s: &State, i: &Ins, takes: Regset, gives: Regset, effects: Effects) -> Vec<(u8, Val)> {
        let (mut ins, mut args, mut outs) = (vec![], vec![], vec![]);
        let plain = |x: Regset| slots(Regset { r: x.r & !FLAG_SET, ..x }).filter_map(|r| Some((r, spot(r)?)));
        for (r, at) in plain(takes) {
            ins.push(Place::Fixed(at));
            args.push(self.read(s, r))
        }
        if takes.r & FLAG_SET != 0 {
            ins.push(Place::Fixed(Spot::Flags));
            args.push(self.flags(s))
        }
        outs.extend(plain(gives).map(|(r, at)| (Place::Fixed(at), ty(r))));
        let flags = gives.r & FLAG_SET != 0;
        if flags {
            outs.push((Place::Fixed(Spot::Flags), Ty::I32))
        }
        let last = outs.len() as u32;
        self.b.f.natives.push(Native { code: i.word.to_le_bytes().to_vec(), at: i.at, ins, args, outs, effects });
        let n = self.b.f.natives.len() as u32 - 1;
        let v = self.b.effect(Op::Native(n));
        let mut new: Vec<(u8, Val)> =
            plain(gives).enumerate().map(|(k, (r, _))| (r, self.b.get(v, k as u32, ty(r)))).collect();
        if flags {
            let all = self.b.get(v, last - 1, Ty::I32);
            for (r, bit) in FLAGS {
                let one = self.b.with(Op::Shr, all, bit);
                new.push((r, self.b.trunc(one, Ty::I1)))
            }
        }
        new
    }

    fn keep(&mut self, s: &mut State, i: &Ins) {
        let (reads, writes) = i.touch();
        let (takes, gives) = (only(reads, PLACES), only(writes, PLACES));
        let has = |all: &[K]| i.ops.iter().any(|o| all.contains(&o.k));
        let (loads, stores) = (has(&[K::Load, K::LoadIf, K::VLoad]), has(&[K::Store, K::StoreIf, K::VStore]));
        let all = i.is_special();
        let effects = Effects { reads: loads || all, writes: stores || all, stops: false, state: true };
        let new = self.native(s, i, takes, gives, effects);
        if effects.writes {
            s.words.clear()
        }
        i.ops.iter().for_each(|o| s.known.step(o));
        new.into_iter().for_each(|(r, v)| s.vals[r as usize] = v)
    }

    /// Adds a call with what the registers have now, and returns its number. The code after it reads `wants`.
    fn call(&mut self, s: &State, at: Option<u64>, by: Val, wants: Regset) -> u32 {
        let to = match at.map(|a| (a, self.w.import(a))) {
            Some((_, Some(place))) => To::Import(place),
            Some((a, None)) => To::Code(a),
            None => To::Value,
        };
        let sp = s.known.sp().unwrap_or(self.low);
        let told = at.and_then(|a| abi_of(self.w, a));
        let known = told.is_some();
        let mut abi = told.unwrap_or_default();
        let mut args = if to == To::Value { vec![by] } else { vec![] };
        for p in &abi.params {
            args.push(match p.at {
                Spot::Stack(n) => {
                    let from = self.passed_at(s, n as i64);
                    self.b.load(Mem::FLAT, p.ty, from)
                }
                _ => self.part(s, p),
            })
        }
        let x = at.map_or(ANY, |a| self.looks.of(a));
        let through = x.through(wants);
        for r in slots(x.takes.with(through)) {
            let Some(at) = spot(r).filter(|at| abi.params.iter().all(|p| p.at != *at)) else { continue };
            // what an earlier call left behind is no argument
            if s.is_empty(r) {
                continue;
            }
            if s.is_first(r) && !x.read && (known || r >= VECTORS) && !has(through, r) {
                abi.more = true;
                continue;
            }
            abi.params.push(Part { at, ty: ty(r) });
            args.push(self.read(s, r))
        }
        for n in (0..x.stack as i32).map(|k| ENTRY_SP as i32 + 8 * k) {
            let from = self.passed_at(s, n as i64);
            abi.params.push(Part { at: Spot::Stack(n), ty: Ty::I64 });
            args.push(self.b.load(Mem::FLAT, Ty::I64, from))
        }
        abi.more |= x.open;
        if !known {
            abi.rets = slots(x.gives).filter_map(|r| Some(Part { at: spot(r)?, ty: ty(r) })).collect();
            if !x.read {
                let what = at.map_or("a calculated address".into(), |a| format!("{a:#x}"));
                self.notes.insert(format!("the function at {what} could not be read, what it takes is assumed"));
            }
        }
        // the registers have what the code after the call reads there, whatever the convention says
        abi.rets.extend(slots(wants.without(x.gives)).filter_map(|r| Some(Part { at: spot(r)?, ty: ty(r) })));
        let stops = !x.back;
        self.b.f.calls.push(Call { to, abi, args, sp, effects: Effects { stops, ..Effects::ALL } });
        let n = self.b.f.calls.len() as u32 - 1;
        if !known {
            self.guessed.insert(n);
        }
        n
    }

    fn address(&mut self, s: &State, o: &Core, shift: u8, moves: bool) -> Val {
        let (a, b) = (self.get(s, o.a, Ty::I64), self.get(s, o.b, Ty::I64));
        let b = self.b.with(Op::Shl, b, shift as u64);
        let at = self.b.bin(Op::Add, a, b);
        let k = if moves { self.b.image(o.imm as u64) } else { self.b.con(Ty::I64, o.imm as u64) };
        self.b.bin(Op::Add, at, k)
    }

    fn load(&mut self, ty: Ty, at: Val) -> Val {
        if let Op::Image(a) = self.b.f.op(at) {
            let (mut v, n) = ([0; 8], ty.bytes() as usize);
            if ty.is_int() && self.w.fixed(a, &mut v[..n]) {
                let v = u64::from_le_bytes(v);
                return if n == 8 && self.w.moves(a) { self.b.image(v) } else { self.b.con(ty, v) };
            }
        }
        self.b.load(Mem::FLAT, ty, at)
    }

    /// The slot that an operation sets, and the value that it has then. Everything that
    /// [`super::arm64`] calls plain is here.
    fn value(&mut self, s: &State, o: &Core, moves: bool) -> Option<(u8, Val)> {
        let ty = int(o.sz);
        let v = match o.k {
            K::Movi if moves => self.b.image(o.imm as u64),
            K::Movi => self.b.con(Ty::I64, o.imm as u64),
            K::Mov => self.get(s, o.a, ty),
            K::Sext8 | K::Sext16 | K::Sext32 => {
                let from = match o.k {
                    K::Sext8 => Ty::I8,
                    K::Sext16 => Ty::I16,
                    _ => Ty::I32,
                };
                let v = self.get(s, o.a, from);
                self.b.sext(v, ty)
            }
            K::Lea => {
                let (a, b) = (self.get(s, o.a, ty), self.get(s, o.b, ty));
                let b = self.b.with(Op::Shl, b, o.c as u64);
                let v = self.b.bin(Op::Add, a, b);
                self.b.with(Op::Add, v, o.imm as u64)
            }
            K::Load | K::VLoad if s.known.loaded(o) != Known::Other => return None,
            K::Load => {
                let there = s.known.place(o).and_then(|p| s.words.get(&p.0)).copied();
                match there.filter(|v| self.b.f.ty(*v) == ty) {
                    Some(v) => v,
                    None => {
                        let at = self.address(s, o, o.c, moves);
                        self.load(ty, at)
                    }
                }
            }
            K::Store => {
                if self.is_save(s, o) {
                    return None;
                }
                let (at, v) = (self.address(s, o, o.c, moves), self.get(s, o.d, ty));
                self.b.store(Mem::FLAT, at, v);
                return None;
            }
            K::VLoad => {
                let at = self.address(s, o, 0, moves);
                let v = if o.c == 16 { self.b.load(Mem::FLAT, Ty::V128, at) } else { self.load(int(o.c), at) };
                return Some((VECTORS + o.d, v));
            }
            K::VStore => {
                if self.is_save(s, o) {
                    return None;
                }
                let (at, v) = (self.address(s, o, 0, moves), self.read(s, VECTORS + o.d));
                let v = if o.c == 16 { v } else { self.b.pure(Op::Lane(0), int(o.c), &[v]) };
                self.b.store(Mem::FLAT, at, v);
                return None;
            }
            K::V => return self.vector(s, o),
            K::Neg | K::Not | K::Bswap | K::Pure => {
                let v = self.get(s, o.a, ty);
                let op = match o.k {
                    K::Neg => Op::Neg,
                    K::Not => Op::Not,
                    K::Bswap => Op::Bswap,
                    _ => match o.pure() {
                        Pure::Lzcnt => Op::Clz,
                        Pure::Tzcnt => Op::Ctz,
                        _ => Op::Popcnt,
                    },
                };
                self.b.un(op, v)
            }
            K::Selz => {
                let c = self.get(s, o.c, ty);
                let c = self.is_set(c);
                let (none, some) = (self.get(s, o.a, ty), self.get(s, o.b, ty));
                self.b.select(c, some, none)
            }
            // it only faults where the access after it does
            K::Probe => return None,
            _ => self.two(s, o, ty)?,
        };
        Some((o.d, v))
    }

    /// Operations on two numbers.
    fn two(&mut self, s: &State, o: &Core, ty: Ty) -> Option<Val> {
        let a = self.get(s, o.a, ty);
        let b = if o.im { self.b.con(ty, o.imm as u64) } else { self.get(s, o.b, ty) };
        Some(match o.k {
            K::Add => self.b.bin(Op::Add, a, b),
            K::Sub => self.b.bin(Op::Sub, a, b),
            K::Mul => self.b.bin(Op::Mul, a, b),
            K::MulhU => self.b.bin(Op::HighU, a, b),
            K::MulhS => self.b.bin(Op::HighS, a, b),
            K::And | K::Or | K::Xor => {
                let op = match o.k {
                    K::And => Op::And,
                    K::Or => Op::Or,
                    _ => Op::Xor,
                };
                match (self.bit(a), self.bit(b)) {
                    (Some(a), Some(b)) => self.bits(op, a, b),
                    _ => self.b.bin(op, a, b),
                }
            }
            K::Shl | K::Shr | K::Sar | K::Rol | K::Ror => {
                let n = self.b.with(Op::And, b, if o.sz == 8 { 63 } else { 31 });
                if o.k == K::Shr && self.b.f.con(n) == Some(ty.bits() as u64 - 1) {
                    return Some(self.b.with(Op::Slt, a, 0));
                }
                let op = match o.k {
                    K::Shl => Op::Shl,
                    K::Shr => Op::Shr,
                    K::Sar => Op::Sar,
                    K::Rol => Op::Rol,
                    _ => Op::Ror,
                };
                self.b.bin(op, a, n)
            }
            K::Is => match o.c {
                2 => self.b.bin(Op::Ult, a, b),
                3 => self.b.bin(Op::Ule, b, a),
                4 => self.b.bin(Op::Eq, a, b),
                5 => self.b.bin(Op::Ne, a, b),
                6 => self.b.bin(Op::Ule, a, b),
                7 => self.b.bin(Op::Ult, b, a),
                12 => self.b.bin(Op::Slt, a, b),
                13 => self.b.bin(Op::Sle, b, a),
                14 => self.b.bin(Op::Sle, a, b),
                _ => self.b.bin(Op::Slt, b, a),
            },
            K::Carry | K::Over => {
                let c = self.get(s, o.c, ty);
                let some = self.b.bin(Op::Add, a, b);
                let all = self.b.bin(Op::Add, some, c);
                if o.k == K::Carry {
                    let (x, y) = (self.b.bin(Op::Ult, some, a), self.b.bin(Op::Ult, all, some));
                    self.b.bin(Op::Or, x, y)
                } else {
                    let (x, y) = (self.b.bin(Op::Xor, a, all), self.b.bin(Op::Xor, b, all));
                    let v = self.b.bin(Op::And, x, y);
                    self.b.with(Op::Slt, v, 0)
                }
            }
            K::DivU | K::DivS | K::RemU | K::RemS => {
                let zero = self.b.with(Op::Eq, b, 0);
                let mut bad = zero;
                if matches!(o.k, K::DivS | K::RemS) {
                    // the smallest number by -1 gives the same as by 1
                    let least = self.b.with(Op::Eq, a, 1 << (ty.bits() - 1));
                    let minus = self.b.with(Op::Eq, b, u64::MAX);
                    let over = self.b.bin(Op::And, least, minus);
                    bad = self.b.bin(Op::Or, zero, over)
                }
                let one = self.b.con(ty, 1);
                let by = self.b.select(bad, one, b);
                let (op, none) = match o.k {
                    K::DivU => (Op::DivU, self.b.con(ty, 0)),
                    K::DivS => (Op::DivS, self.b.con(ty, 0)),
                    K::RemU => (Op::RemU, a),
                    _ => (Op::RemS, a),
                };
                let v = self.b.bin(op, a, by);
                self.b.select(zero, none, v)
            }
            _ => {
                debug_assert!(false, "{o:?}");
                return None;
            }
        })
    }
}
