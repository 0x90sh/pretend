//! Functions of 64-bit ARM. What an instruction does comes from the operations that the core runs it with, so
//! nothing has to be defined twice. Jumps are followed to constant targets and through tables with a limited
//! index. Where a jump goes somewhere else, or an instruction has no counterpart, the function ends with
//! [`pretend_ssa::End::Lost`].

mod arm64;
mod body;
mod float;
mod known;
mod settle;
mod tables;
#[cfg(test)]
mod tests;
mod write;

pub use arm64::{convention, name_of};
pub use settle::settle;

use crate::{Area, Options, Recovered, World};
use arm64::{only, Kind, Then, ANSWERS, ARGS, ASKS, CHANGED, ENTRY_SP, FLAG_SET, FREE};
use arm64::{FIRST, KEPT, LEFT, LINK, NUMBERS, PLACES, RESULTS, SP};
use body::{Body, Marks, Out};
use known::{Facts, Known};
use pretend_core::code::FxMap;
use pretend_core::cpu::reg::NEXT;
use pretend_core::shade::Regset;
use pretend_ssa::{Abi, Spot, Ty};
use std::collections::{BTreeMap, BTreeSet};

/// How often the code is read again because something about it became known.
const MOST_TURNS: usize = 64;
/// How often the targets of one jump may change. New targets can make other values possible for its index. In the
/// second half of the turns none is new, so that the jumps that do not settle stay open.
const MOST_TRIES: u32 = 4;
/// Instructions of one called function, and of all of them.
const MOST_LOOK: u64 = 4000;
const MOST_LOOKS: u64 = 100_000;
const DEEPEST: usize = 4;
/// Calls of the function whose results are looked at, and instructions behind each.
const MOST_CALLERS: usize = 32;
const MOST_BEHIND: usize = 64;

/// How the code behind a block goes on, besides the ways in [`Out`].
#[derive(Clone, PartialEq, Eq, Debug)]
enum Way {
    On,
    Return,
    Tail(u64),
    Stop,
    Lost(String),
}

/// The address that a function has in [`World::abi`] and [`World::returns`].
fn named(w: &dyn World, at: u64) -> u64 {
    w.import(at).unwrap_or(at)
}

fn abi_of(w: &dyn World, at: u64) -> Option<Abi> {
    w.abi(named(w, at))
}

fn is_function(w: &dyn World, at: u64) -> bool {
    w.area(at) == Area::Library || w.import(at).is_some() || w.abi(at).is_some()
}

/// Recovers a function of 64-bit ARM. The registers of [`Spot`] have the numbers of the instruction set, 31 is
/// the stack pointer, and [`Spot::Flags`] has the layout of NZCV. At the entry the stack pointer is at
/// [`pretend_ssa::Op::Stack`] 8. Every register for results that has a new value counts as one.
pub fn lower(w: &dyn World, at: u64, o: &Options) -> Result<Recovered, String> {
    lower_for(w, at, o, None)
}

/// The same with the addresses of instructions that call the function. The code behind them tells what it returns.
pub fn lower_for(w: &dyn World, at: u64, o: &Options, callers: Option<&[u64]>) -> Result<Recovered, String> {
    if w.bits() != 64 {
        return Err(format!("code with {} bits is not supported", w.bits()));
    }
    if w.area(at) == Area::None {
        return Err(format!("there is no code at {at:#x}"));
    }
    let mut marks = Marks::default();
    marks.stops.extend(o.stop.iter().map(|a| (*a, "the options end the function there".to_string())));
    for (from, to) in o.targets.iter().filter(|t| !t.1.is_empty()) {
        let to: BTreeSet<u64> = to.iter().copied().collect();
        marks.tables.insert(*from, to.into_iter().collect());
    }
    // what the callers call takes nothing away from what may be read of the functions that this one calls
    let readers = callers.map(|all| Looks::new(w, o).readers(all));
    let mut looks = Looks::new(w, o);
    let mut tries: BTreeMap<u64, u32> = BTreeMap::new();
    let mut varied: BTreeSet<u64> = BTreeSet::new();
    for turn in 0..MOST_TURNS {
        o.brake.check()?;
        let (body, strange) = looks.body(at, &mut marks, u64::MAX)?;
        if !strange.is_empty() {
            let why = "the call moves the stack pointer, or flags go into it or come out of it";
            marks.stops.extend(strange.into_iter().map(|a| (a, why.to_string())));
            continue;
        }
        let facts = known::follow(&body, o)?;
        let mut ways: Vec<Way> = body.blocks.iter().zip(&facts).map(|(b, f)| way(b, f)).collect();
        for x in &mut ways {
            let Way::Tail(to) = *x else { continue };
            if looks.of(to).strange {
                *x = Way::Lost(format!("the function at {to:#x} takes flags or moves the stack pointer"))
            }
        }
        let (low, mut saves) = known::frame(&body, &facts);
        let has_frame = |i: usize| !end_of(&body.blocks[i], &facts[i]).is_start();
        if (0..ways.len()).any(|i| matches!(ways[i], Way::Lost(_)) && has_frame(i)) {
            // the original code goes on and takes them from there
            saves.clear()
        }
        let results = match abi_of(w, at) {
            Some(a) => places(&a.rets),
            None => RESULTS,
        };
        let ends: Vec<Regset> = ways
            .iter()
            .map(|w| match w {
                Way::On | Way::Stop => Regset::NONE,
                Way::Return => results.with(KEPT),
                Way::Tail(to) => looks.of(*to).takes,
                Way::Lost(_) => PLACES,
            })
            .collect();
        let (live, _) = looks.live(&body, &ends, false)?;
        let plan = write::Plan { body: &body, facts: &facts, live: &live, ways: &ways, low, saves: &saves, readers };
        let mut made = write::write(w, at, &plan, &mut looks);
        if !made.strange.is_empty() {
            let why = "the stack pointer cannot be followed there".to_string();
            marks.stops.extend(made.strange.into_iter().map(|a| (a, why.clone())));
            continue;
        }
        let mut is_new = false;
        for (at, to) in made.calls {
            let may_be_new = turn < MOST_TURNS / 2 && !varied.contains(&at) && !marks.calls.contains_key(&at);
            if let Some(to) = to.filter(|_| may_be_new) {
                marks.calls.insert(at, to);
                is_new = true
            } else if marks.calls.remove(&at).is_some() {
                // code that was found later brings another target
                marks.quits.remove(&at);
                varied.insert(at);
                is_new = true
            }
        }
        if is_new {
            continue;
        }
        let jumps = body.blocks.iter().enumerate().filter(|(_, b)| matches!(b.out, Out::Leave(false) | Out::Switch(_)));
        let jumps = jumps.filter_map(|(i, b)| Some((b.ins.last()?.at, write::home(i as u32))));
        let jumps: Vec<_> = jumps.filter(|j| o.targets.iter().all(|t| t.0 != j.0 || t.1.is_empty())).collect();
        let found = tables::find(w, &made.f, &jumps, &o.brake)?;
        for (from, _) in jumps {
            let tries = tries.entry(from).or_default();
            let may_change = *tries < MOST_TRIES && turn < MOST_TURNS / 2;
            let old = marks.tables.get(&from);
            let new = found.get(&from).map(|t| t.targets()).filter(|t| may_change || old == Some(t));
            if new.as_ref() != old {
                *tries += 1;
                is_new = true;
                match new {
                    Some(all) => marks.tables.insert(from, all),
                    None => marks.tables.remove(&from),
                };
            }
        }
        if is_new {
            continue;
        }
        tables::apply(&mut made.f, found.into_values().filter(|t| marks.tables.contains_key(&t.from)));
        let mut code: Vec<u64> = body.blocks.iter().flat_map(|b| b.ins.iter().map(|i| i.at)).collect();
        code.sort_unstable();
        return Ok(Recovered {
            f: made.f,
            open: made.open,
            steps: body.count,
            hidden: 0,
            code,
            keys: vec![],
            checks: vec![],
            ruled: vec![],
            idle: BTreeSet::new(),
        });
    }
    Err(format!("the code of the function at {at:#x} looks different every time it is read"))
}

/// What is certain behind the instructions of a block.
fn end_of(b: &body::Block, f: &Facts) -> Facts {
    let mut s = f.clone();
    b.ins.iter().for_each(|i| s.pass(i));
    s
}

fn way(b: &body::Block, f: &Facts) -> Way {
    let s = end_of(b, f);
    match &b.out {
        Out::Go(_) | Out::If(..) | Out::Switch(_) => Way::On,
        Out::Stop => Way::Stop,
        Out::Open(why) => Way::Lost(why.clone()),
        Out::Tail(to) if s.is_start() => Way::Tail(*to),
        Out::Tail(to) => Way::Lost(format!("goes to the function at {to:#x} without the stack of the caller")),
        Out::Leave(_) if s.of(NEXT) == Known::First(LINK) && s.sp() == Some(ENTRY_SP) => Way::Return,
        Out::Leave(true) if s.of(NEXT) == Known::First(LINK) => Way::Lost("returns with another stack pointer".into()),
        Out::Leave(_) => Way::Lost("the target is only known when the code runs".into()),
    }
}

fn places(parts: &[pretend_ssa::Part]) -> Regset {
    let mut all = Regset::NONE;
    for p in parts {
        match p.at {
            Spot::Reg(_) => all.r |= arm64::slot(p.at).map_or(0, |r| 1 << r),
            _ => all.v |= arm64::slot(p.at).map_or(0, |r| 1 << (r - arm64::VECTORS)),
        }
    }
    all
}

/// What calls of a function read and change.
#[derive(Clone, Copy, Debug)]
struct Look {
    /// The registers whose value from before the call matters.
    takes: Regset,
    /// The registers for results that it changes.
    gives: Regset,
    /// All registers that it may change.
    changes: Regset,
    /// Of those, the ones that a way through it may leave as they were.
    passes: Regset,
    /// Its code says so. If not, these are the registers that the convention names.
    read: bool,
    /// Comes back with another stack pointer, or takes flags, so that no function can contain a call of it. If the
    /// code behind a call reads flags that it leaves, the same is true for that call.
    strange: bool,
    /// Whether a way through it comes back at all.
    back: bool,
    /// The number of words that it takes from the stack, and whether it may take more.
    stack: u8,
    open: bool,
}

const ANY: Look = Look {
    takes: ARGS,
    gives: RESULTS,
    changes: CHANGED,
    passes: LEFT,
    read: false,
    strange: false,
    back: true,
    stack: 0,
    open: true,
};
const NOTHING: Look = Look {
    takes: Regset::NONE,
    gives: Regset::NONE,
    changes: Regset::NONE,
    passes: Regset::NONE,
    read: true,
    strange: false,
    back: true,
    stack: 0,
    open: false,
};

impl Look {
    /// Of what the code after a call wants, the registers that may still have their value from before.
    fn through(&self, wants: Regset) -> Regset {
        wants.without(self.gives).without(self.changes.without(self.passes))
    }

    fn and(self, x: Look) -> Look {
        Look {
            takes: self.takes.with(x.takes),
            gives: self.gives.with(x.gives),
            changes: self.changes.with(x.changes),
            passes: self.passes.with(x.passes),
            read: self.read && x.read,
            strange: self.strange || x.strange,
            back: self.back && x.back,
            stack: self.stack.max(x.stack),
            open: self.open || x.open,
        }
    }
}

/// Looks at called functions.
struct Looks<'a> {
    w: &'a dyn World,
    o: &'a Options,
    all: FxMap<u64, Look>,
    /// Functions that are being looked at, the caller first.
    busy: Vec<u64>,
    left: u64,
}

impl<'a> Looks<'a> {
    fn new(w: &'a dyn World, o: &'a Options) -> Looks<'a> {
        Looks { w, o, all: FxMap::default(), busy: vec![], left: MOST_LOOKS }
    }

    fn of(&mut self, at: u64) -> Look {
        if let Some(x) = self.all.get(&at) {
            return *x;
        }
        if let Some(a) = abi_of(self.w, at) {
            let some = places(&a.params);
            let takes = if a.more { some.with(ARGS) } else { some };
            let kept: Vec<_> = a.keeps.spots().map(|at| pretend_ssa::Part { at, ty: Ty::I64 }).collect();
            let changes = CHANGED.without(places(&kept));
            let back = self.w.returns(named(self.w, at));
            return Look { takes, gives: places(&a.rets), changes, read: !a.more, open: a.more, back, ..ANY };
        }
        if self.busy.last() == Some(&at) {
            // a call of itself adds nothing to what the rest of the function takes and changes
            return NOTHING;
        }
        let returns = self.w.returns(named(self.w, at));
        let is_code = !matches!(self.w.area(at), Area::None | Area::Library);
        if !is_code || self.busy.contains(&at) || self.busy.len() >= DEEPEST || self.left == 0 {
            return Look { back: returns, ..ANY };
        }
        self.busy.push(at);
        let mut x = self.read(at).unwrap_or(ANY);
        x.back &= returns;
        self.busy.pop();
        self.all.insert(at, x);
        x
    }

    /// The code of a function without what follows on calls that do not come back, and the calls that no function
    /// can contain.
    fn body(&mut self, at: u64, marks: &mut Marks, most: u64) -> Result<(Body, Vec<u64>), String> {
        loop {
            let mut body = Body::read(self.w, at, marks, self.o, most)?;
            let (strange, quits) = self.tell(&mut body)?;
            let n = marks.quits.len();
            marks.quits.extend(quits);
            if marks.quits.len() == n {
                return Ok((body, strange));
            }
        }
    }

    fn read(&mut self, at: u64) -> Result<Look, String> {
        let (body, strange) = self.body(at, &mut Marks::default(), MOST_LOOK.min(self.left))?;
        self.left -= body.count.min(self.left);
        if !strange.is_empty() {
            return Ok(ANY);
        }
        let (mut ends, mut leaves, mut sum, mut back) = (vec![], vec![], NOTHING, false);
        for b in &body.blocks {
            back |= match b.out {
                Out::Leave(_) | Out::Open(_) => true,
                Out::Tail(to) => self.of(to).back,
                _ => false,
            };
            let x = match b.out {
                Out::Go(_) | Out::If(..) | Out::Switch(_) | Out::Stop => NOTHING,
                // a result may be what was there before
                Out::Leave(true) => Look { takes: RESULTS, passes: LEFT, ..NOTHING },
                Out::Tail(to) => self.of(to),
                Out::Leave(false) | Out::Open(_) => ANY,
            };
            ends.push(x.takes);
            leaves.push(x.takes.with(x.passes));
            if b.out != Out::Leave(true) {
                sum = sum.and(x)
            }
        }
        let (live, x) = self.live(&body, &ends, false)?;
        let (same, _) = self.live(&body, &leaves, false)?;
        let sum = sum.and(x);
        let (live, same) = (live[body.entry as usize], same[body.entry as usize]);
        let untouched = RESULTS.without(sum.changes.with(sum.takes));
        let facts = known::follow(&body, self.o)?;
        let habits = known::habits(&body, &facts, |to, wants| {
            let x = to.map_or(ANY, |a| self.of(a));
            x.takes.with(x.through(wants))
        });
        let (stack, open) = known::passed(&body, &facts);
        let changes = only(sum.changes, CHANGED.with(FREE)).with(habits.changed);
        Ok(Look {
            takes: only(live, FREE).without(untouched).with(habits.used),
            gives: only(sum.gives, RESULTS),
            changes,
            passes: only(same, changes),
            read: sum.read,
            strange: habits.moved || sum.strange || live.r & FLAG_SET != 0,
            back,
            stack: sum.stack.max(stack),
            open: sum.open || open,
        })
    }

    /// Writes into the calls of a function what they change and what of that is read. The result has those that no
    /// function can contain, and those that do not come back.
    fn tell(&mut self, body: &mut Body) -> Result<(Vec<u64>, Vec<u64>), String> {
        let (mut strange, mut quits) = (vec![], vec![]);
        for i in body.blocks.iter_mut().flat_map(|b| &mut b.ins) {
            let Kind::Call(Some(to)) = i.kind else { continue };
            if self.busy.last() == Some(&to) {
                continue;
            }
            let x = self.of(to);
            i.changes = x.changes.with(Regset { r: 1 << LINK, v: 0 });
            if x.strange {
                strange.push(i.at)
            }
            if !x.back {
                quits.push(i.at)
            }
        }
        let ends = vec![Regset::NONE; body.blocks.len()];
        let (live, _) = self.live(body, &ends, true)?;
        for b in &mut body.blocks {
            let mut now = b.next.iter().fold(Regset::NONE, |x, to| x.with(live[*to as usize]));
            if let Out::If(r, ..) = b.out {
                now.r |= 1 << r
            }
            for i in b.ins.iter_mut().rev() {
                match i.kind {
                    Kind::Call(to) => {
                        let (reads, writes) = self.surely(to, i.changes);
                        if now.r & i.changes.r & FLAG_SET != 0 {
                            strange.push(i.at)
                        }
                        // the registers that functions have to keep matter to the caller as well
                        i.wants = only(now.with(KEPT), only(i.changes, LEFT));
                        now = now.without(writes).with(reads)
                    }
                    Kind::System => now = now.without(ANSWERS),
                    _ => {}
                }
                let (reads, writes) = i.touch();
                now = now.without(writes).with(reads)
            }
        }
        Ok((strange, quits))
    }

    /// The registers for results that the code behind these calls reads, and those that it may only pass on. These are
    /// all of them if nothing tells more.
    fn readers(&mut self, calls: &[u64]) -> (Regset, Regset) {
        let (mut read, mut maybe, mut returns) = (Regset::NONE, Regset::NONE, false);
        let x0 = 1u64 << FIRST[0];
        for call in calls.iter().take(MOST_CALLERS) {
            let mut word = [0; 4];
            let there = self.w.code(*call, &mut word) == 4;
            if !there || !matches!(arm64::decode(*call, u32::from_le_bytes(word)).0.kind, Kind::Call(_)) {
                // a jump, so that the function returns to a caller of that one
                maybe = maybe.with(only(ARGS, RESULTS));
                continue;
            }
            let (mut seen, mut left) = (BTreeMap::<(u64, bool), Regset>::new(), MOST_BEHIND);
            // with whether x0 has a value of the caller that it did not read itself
            let mut work = vec![(call.wrapping_add(4), RESULTS, false)];
            while let Some((mut at, mut open, mut sets)) = work.pop() {
                loop {
                    let old = seen.get(&(at, sets)).copied().unwrap_or(Regset::NONE);
                    // another way here may have brought fewer
                    open = open.without(old);
                    if open.is_empty() {
                        break;
                    }
                    let is_new = ![false, true].iter().any(|x| seen.contains_key(&(at, *x)));
                    let mut word = [0; 4];
                    let is_over = is_new && left == 0;
                    if is_over || self.w.area(at) == Area::None || self.w.code(at, &mut word) < 4 {
                        maybe = maybe.with(open);
                        break;
                    }
                    left -= is_new as usize;
                    seen.insert((at, sets), old.with(open));
                    let (i, then) = arm64::decode(at, u32::from_le_bytes(word));
                    let (reads, writes) = i.touch();
                    read = read.with(only(reads, open));
                    open = open.without(writes);
                    sets = writes.r & x0 != 0 || sets && reads.r & x0 == 0;
                    match i.kind {
                        Kind::Call(to) => {
                            let x = to.map_or(ANY, |a| self.of(a));
                            let given = only(x.takes, open);
                            if x.read {
                                read = read.with(given)
                            } else {
                                maybe = maybe.with(given)
                            }
                            open = open.without(x.changes);
                            sets &= x.takes.with(x.changes).r & x0 == 0
                        }
                        Kind::System => {
                            maybe = maybe.with(only(ASKS, open));
                            open = open.without(ANSWERS);
                            sets = false
                        }
                        _ => {}
                    }
                    match then {
                        Then::On => at = at.wrapping_add(4),
                        Then::Jump(to) => at = to,
                        Then::If(r, a, b) => {
                            read = read.with(only(Regset { r: 1 << r, v: 0 }, open));
                            sets &= r != FIRST[0];
                            work.push((b, open, sets));
                            at = a
                        }
                        // the caller may return it itself, but not in v0 if its own result is in x0
                        Then::Leave(is_return) => {
                            returns = true;
                            maybe = maybe.with(if is_return && sets { Regset { v: 0, ..open } } else { open });
                            break;
                        }
                        Then::Open(_) => {
                            maybe = maybe.with(open);
                            break;
                        }
                        Then::Table | Then::Stop => break,
                    }
                }
            }
        }
        let says_nothing = !returns && read.with(maybe).is_empty();
        (read, if says_nothing { RESULTS } else { maybe })
    }

    /// What a call reads and sets for sure, without what is only assumed about its function.
    fn surely(&mut self, to: Option<u64>, changes: Regset) -> (Regset, Regset) {
        let x = to.map_or(ANY, |a| self.of(a));
        (if x.read { x.takes } else { Regset::NONE }, changes.without(x.passes.without(x.gives)))
    }

    /// Whether the convention of a function has parameters on the stack.
    fn lists_words(&self, at: u64) -> bool {
        abi_of(self.w, at).is_some_and(|a| a.params.iter().any(|p| matches!(p.at, Spot::Stack(_))))
    }

    /// The slots whose value matters at the start of every block, or only those that are read for sure. The other
    /// result is about all instructions together, in any order.
    fn live(&mut self, body: &Body, ends: &[Regset], sure: bool) -> Result<(Vec<Regset>, Look), String> {
        let asks = asks(body);
        let mut sum = NOTHING;
        let mut all = vec![];
        for (b, end) in body.blocks.iter().zip(ends) {
            let (mut reads, mut writes) = (Regset::NONE, Regset::NONE);
            let mut add = |r: Regset, w: Regset| {
                reads = reads.with(r.without(writes));
                writes = writes.with(w)
            };
            for i in &b.ins {
                let (r, w) = i.touch();
                add(r, w);
                sum = sum.and(Look { takes: r, gives: w, changes: w, ..NOTHING });
                match i.kind {
                    Kind::Call(to) if sure => {
                        let (r, w) = self.surely(to, i.changes);
                        add(r, w)
                    }
                    Kind::System if sure => add(Regset::NONE, ANSWERS),
                    Kind::Call(to) => {
                        let x = to.map_or(ANY, |a| self.of(a));
                        // what that one takes from the stack is on that of this function
                        sum = sum.and(Look { stack: 0, open: false, ..x });
                        let sp = (x.stack > 0 || to.is_some_and(|a| self.lists_words(a))) as u64;
                        add(x.takes.with(x.through(i.wants)).with(Regset { r: sp << SP, v: 0 }), i.changes)
                    }
                    Kind::System => {
                        sum = sum.and(Look { takes: asks, gives: ANSWERS, changes: ANSWERS, ..NOTHING });
                        add(asks, ANSWERS)
                    }
                    _ => {}
                }
            }
            if let Out::If(r, ..) = b.out {
                let r = Regset { r: 1 << r, v: 0 };
                sum = sum.and(Look { takes: r, ..NOTHING });
                add(r, Regset::NONE)
            }
            add(*end, Regset::NONE);
            all.push((only(reads, PLACES), writes))
        }
        let mut live = vec![Regset::NONE; all.len()];
        let mut again = true;
        while again {
            self.o.brake.check()?;
            again = false;
            for b in body.order.iter().rev() {
                let b = *b as usize;
                let next = body.blocks[b].next.iter().fold(Regset::NONE, |x, to| x.with(live[*to as usize]));
                let new = all[b].0.with(next.without(all[b].1));
                again |= new != live[b];
                live[b] = new
            }
        }
        Ok((live, sum))
    }
}

/// What system calls of a function take. If it sets only one of the registers for their number, the other one
/// says nothing.
fn asks(body: &Body) -> Regset {
    let all = || body.blocks.iter().flat_map(|b| &b.ins);
    if all().all(|i| i.kind != Kind::System) {
        return Regset::NONE;
    }
    let sets = all().fold(0u64, |sum, i| sum | i.touch().1.r);
    let [a, b] = NUMBERS.map(|r| 1u64 << r);
    let none = match (sets & a != 0, sets & b != 0) {
        (true, false) => b,
        (false, true) => a,
        _ => 0,
    };
    ASKS.without(Regset { r: none, v: 0 })
}
