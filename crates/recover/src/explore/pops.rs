//! Calls in code with 32 bits whose callee removes a number of bytes from the stack that nothing tells.
//! The stack pointer gets a place of its own behind such a call, a room without a size, and the walk
//! shows what depends on it. The next walk has numbers.

use super::code::End;
use super::state::{At, Read};
use super::value::{first_of, room_of, Leaf, Room, Slot};
use super::{Again, Node, Run, State, Tree, Walk};
use crate::{effective, Area};
use iced_x86::{FlowControl, Mnemonic, OpKind, Register};
use pretend_ssa::{Mem, Op, Val};
use std::collections::{BTreeMap, BTreeSet};

/// A call by its address and that of the code behind it, because hidden code has one place for all.
pub type Site = (u64, u64);

/// What is known about the bytes that a call removes.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Pops {
    /// No other number fits.
    Sure(u32),
    /// The function does not depend on it. The number only keeps places apart.
    Free(u32),
    /// The function depends on it.
    Unknown,
}

/// A call whose stack pointer has a room of its own afterwards.
#[derive(Clone, Copy, Debug)]
pub struct Behind {
    pub room: usize,
    /// Where the stack pointer is if nothing is removed.
    from: i64,
    /// A room whose first words the callee may take for more arguments.
    reads: Option<usize>,
}

/// What a walk shows about the rooms behind calls.
pub struct Shown {
    /// Where the stack pointer is at their start if the call removes nothing.
    froms: BTreeMap<usize, BTreeSet<i64>>,
    /// Where it really is, by the ways to a return.
    backs: BTreeMap<usize, BTreeSet<i64>>,
    /// Rooms that some way leaves without a return.
    left: BTreeSet<usize>,
    /// Rooms whose first words are used.
    need: BTreeSet<usize>,
    /// The stack pointers in each piece of code.
    places: BTreeMap<super::Point, BTreeSet<i64>>,
}

/// More bytes than this are no arguments.
const MOST: i64 = 1 << 10;
/// Words above the return address that are looked at.
const WORDS: i64 = 64;
/// Instructions behind a call in which the caller removes arguments.
const NEAR: usize = 24;

/// What the caller does with the stack pointer first after a call.
enum Next {
    /// Removes this number of bytes.
    Up(i64),
    /// Takes this number of bytes without a value for them.
    Down(i64),
    /// Leaves it alone up to another call.
    Same,
    Other,
}

/// What lies above the words that a function wrote for a call.
enum Edge {
    /// Something of the caller of the function.
    Frame,
    /// A register of the caller, saved there or an argument.
    Saved,
    /// A place that nothing wrote to.
    Empty,
    /// The stack pointer that an earlier call left there.
    Room(usize),
    Unsure,
}

impl Walk<'_> {
    /// The room behind a call. Rooms that the code takes itself are not meant.
    fn behind(&self, n: i64) -> Option<usize> {
        room_of(n).filter(|i| self.g.rooms.get(*i).is_some_and(|r| r.call.is_some()))
    }

    fn stack(&self, v: Val) -> Option<i64> {
        match self.g.inst(v).op {
            Op::Stack(n) => Some(n),
            _ => None,
        }
    }

    /// Whether two stack pointers are only different because of what a call removed.
    pub(super) fn is_apart(&self, a: Val, b: Val) -> bool {
        let (Some(a), Some(b)) = (self.stack(a), self.stack(b)) else { return false };
        a != b && room_of(a) != room_of(b) && (self.behind(a).is_some() || self.behind(b).is_some())
    }

    /// The number of bytes that all targets remove that were seen.
    fn seen_pops(&mut self, from: u64) -> Option<u32> {
        let mut all = BTreeSet::new();
        for a in self.w.went(from) {
            let slot = self.w.import(a).unwrap_or(a);
            let n = match self.w.abi(slot) {
                Some(abi) if abi.loose => return None,
                Some(abi) => abi.pops,
                None => {
                    let c = self.callee(a);
                    (!c.loose).then_some(c.pops)?
                }
            };
            all.insert(n);
        }
        all.pop_first().filter(|_| all.is_empty())
    }

    /// Words above the return address of a call that the function wrote, and where they end. A register of
    /// the caller ends them if it seems to be saved.
    fn given(&mut self, at: i64, s: &State, site: Site) -> (i64, Edge) {
        let forwards = self.needs.forwards.contains(&site);
        let own = self.behind(at);
        for i in 0..WORDS {
            let a = at + (i + 1) * self.word;
            if let Some(k) = own.filter(|k| a >= first_of(*k)) {
                return (i, Edge::Room(k));
            }
            if own.is_none() && a >= 0 {
                return (i, Edge::Frame);
            }
            if self.shared.has(At::Stack(a), self.word as u32) {
                return (i, Edge::Unsure);
            }
            if !s.is_written(At::Stack(a)) {
                return (i, Edge::Empty);
            }
            let word = self.g.word;
            let Read::Is(v) = s.read(&mut self.g, &self.shared, At::Stack(a), word) else { return (i, Edge::Unsure) };
            // arguments are below a saved register
            if !forwards && self.is_saved(v) {
                return (i, Edge::Saved);
            }
        }
        (WORDS, Edge::Unsure)
    }

    /// Whether this is what the caller has in a register that it wants back.
    fn is_saved(&self, v: Val) -> bool {
        matches!(self.g.leaf_of(v), Some(Leaf::Start(Slot::Reg(r))) if self.conv.keeps().r >> r & 1 != 0)
    }

    /// The number of words above the return address of a call that the callee removes, or the code behind it.
    /// They are arguments even if they look like saved registers.
    pub(super) fn handed(&self, from: u64) -> i64 {
        if self.word != 4 || self.w.area(from) != Area::Program {
            return 0;
        }
        let mut b = [0; 15];
        let n = self.w.code(from, &mut b);
        let i = effective(32, &b[..n], from);
        if !matches!(i.flow_control(), FlowControl::Call | FlowControl::IndirectCall) {
            return 0;
        }
        let back = i.next_ip();
        let here = if let (Next::Up(n), _) = self.next(back) { n } else { 0 };
        let there = if let Some(Pops::Sure(n)) = self.needs.pops.get(&(from, back)) { *n as i64 } else { 0 };
        here.max(there) / self.word
    }

    /// What the code behind a call does with the stack pointer, and whether the function goes on after
    /// that. Hidden code does not show it.
    fn next(&self, back: u64) -> (Next, bool) {
        let (mut at, mut up, mut down, mut read) = (back, 0, 0, i64::MAX);
        // registers with something that the callee left there
        let (mut done, mut waste) = (false, vec![Register::ECX, Register::EDX]);
        let end = |up, down, read, on| match (up, down) {
            (0, 0) => (Next::Other, on),
            (0, n) => (Next::Down(n), on),
            // what is removed there is no argument if the function reads it
            (n, 0) if n <= read => (Next::Up(n), on),
            _ => (Next::Other, on),
        };
        for _ in 0..NEAR {
            let mut b = [0; 15];
            let n = self.w.code(at, &mut b);
            let i = effective(32, &b[..n], at);
            if i.is_invalid() || self.w.area(at) != Area::Program {
                break;
            }
            at = i.next_ip();
            let first = if i.op0_kind() == OpKind::Register { i.op0_register() } else { Register::None };
            let by =
                matches!(i.op1_kind(), OpKind::Immediate8to32 | OpKind::Immediate32).then(|| i.immediate32() as i32);
            let own = first == Register::ESP;
            match (i.mnemonic(), by) {
                // a register that belongs to nobody only takes the place of an addition
                (Mnemonic::Pop, _) if down == 0 && !done && !self.is_kept(first) => up += self.word,
                (Mnemonic::Add, Some(n)) if own && n > 0 && up == 0 && down == 0 => (up, done) = (n as i64, true),
                (Mnemonic::Sub, Some(n)) if own && n > 0 && up == 0 => down += n as i64,
                (Mnemonic::Push, _) if up == 0 && waste.contains(&first) => down += self.word,
                // no function takes memory at its end
                (Mnemonic::Sub, _) if own && up > 0 => return end(up, down, read, true),
                // this can be the start of the next arguments
                (Mnemonic::Push, _) if down > 0 => return (Next::Other, true),
                (Mnemonic::Push, _) => return end(up, down, read, up > 0),
                // a frame register makes an addition for locals useless
                (Mnemonic::Leave, _) => return end(up, down, read, true),
                (Mnemonic::Mov | Mnemonic::Lea, _) if own => return end(up, down, read, true),
                (Mnemonic::Pop, _) => return end(up, down, read, false),
                _ if own => return end(up, down, read, false),
                _ => {}
            }
            match i.flow_control() {
                FlowControl::Next => {
                    let base = i.memory_base() == Register::ESP || i.memory_index() == Register::ESP;
                    if base && up == 0 && down == 0 {
                        read = read.min(i.memory_displacement32() as i32 as i64)
                    }
                    done |= up > 0;
                    waste.retain(|r| {
                        i.op_count() == 0 || first.full_register32() != *r || i.mnemonic() == Mnemonic::Push
                    })
                }
                FlowControl::Call | FlowControl::IndirectCall if (up, down) == (0, 0) => return (Next::Same, true),
                FlowControl::Call | FlowControl::IndirectCall | FlowControl::ConditionalBranch => {
                    return end(up, down, read, true)
                }
                _ => return end(up, down, read, false),
            }
        }
        (Next::Other, false)
    }

    /// Whether a function has to leave a register as it was.
    fn is_kept(&self, r: Register) -> bool {
        !matches!(r, Register::EAX | Register::ECX | Register::EDX)
    }

    /// Whether the stack pointer is where the start of the function left it, if that ends by taking
    /// memory. Compilers that do so for all arguments write them there and never push any.
    fn is_level(&self, sp: i64) -> bool {
        let (mut at, mut level, mut takes, mut aligned) = (self.nodes[0].at.0, 0, false, false);
        for _ in 0..NEAR {
            let mut b = [0; 15];
            let n = self.w.code(at, &mut b);
            let i = effective(32, &b[..n], at);
            if i.is_invalid() || i.flow_control() != FlowControl::Next || self.w.area(at) != Area::Program {
                break;
            }
            let own = i.op0_kind() == OpKind::Register && i.op0_register() == Register::ESP;
            match (i.mnemonic(), i.op1_kind()) {
                (Mnemonic::Push, _) => (level, takes) = (level - self.word, false),
                (Mnemonic::Sub, OpKind::Immediate8to32 | OpKind::Immediate32) if own => {
                    (level, takes) = (level - i.immediate32() as i32 as i64, true)
                }
                // from there on it has a place of its own too
                (Mnemonic::And, _) if own => (level, takes, aligned) = (0, false, true),
                (Mnemonic::Pop | Mnemonic::Leave, _) => return false,
                _ if own => return false,
                _ => {}
            }
            at = i.next_ip()
        }
        let start = match room_of(sp) {
            Some(i) if self.behind(sp).is_none() && aligned => first_of(i),
            None if !aligned => 0,
            _ => return false,
        };
        takes && sp == start + level
    }

    /// What is known about the bytes that a call removes, before anything behind it is looked at.
    pub(super) fn removes(&mut self, at: i64, from: u64, back: u64, s: &State) -> Option<Pops> {
        if let Some(p) = self.needs.pops.get(&(from, back)) {
            return Some(*p);
        }
        if let Some(n) = self.seen_pops(from) {
            return Some(Pops::Free(n));
        }
        let (words, edge) = self.given(at, s, (from, back));
        let next = self.next(back);
        if words == 0 && matches!(edge, Edge::Saved) && !matches!(next.0, Next::Up(_)) {
            self.bare.insert((from, back));
        }
        let told = match next {
            _ if words == 0 && matches!(edge, Edge::Frame | Edge::Saved | Edge::Empty) => Some(Pops::Sure(0)),
            // at the end of a function the same addition may remove locals
            (Next::Up(n), on) if words > 0 && n == words * self.word => match edge {
                Edge::Frame | Edge::Saved => Some(Pops::Sure(0)),
                Edge::Empty if on => Some(Pops::Sure(0)),
                _ => None,
            },
            // code that never pushes arguments takes the bytes again that a callee removed
            (Next::Down(n), _) if n <= words * self.word => Some(Pops::Free(n as u32)),
            (Next::Same, _) => Some(Pops::Free(0)),
            _ => None,
        };
        if matches!(told, Some(Pops::Free(_))) {
            if self.needs.strict || !self.is_level(at + self.word) {
                return None;
            }
            self.guessed.insert((from, back));
        }
        told
    }

    /// Puts the stack pointer into the room behind a call.
    pub(super) fn enter_room(&mut self, r: &mut Run, at: i64, site: Site, open: bool) -> Result<Behind, Again> {
        let from = at + self.word;
        let known = self.g.rooms.iter().position(|x| x.call == Some(site));
        let room = known.unwrap_or(self.g.rooms.len());
        if known.is_none() {
            let align = self.word as u64;
            self.g.rooms.push(Room {
                under: from,
                sites: vec![],
                align,
                loose: false,
                low: 0,
                of: room,
                base: Val::NONE,
                call: Some(site),
            })
        }
        // nothing that an earlier round left there is a part of this one
        r.s.drop_part(first_of(room) - super::FAR as i64, first_of(room) + super::FAR as i64);
        self.forget_room(r, room);
        let (words, edge) = self.given(at, &r.s, site);
        let rest = if let Edge::Room(k) = edge { Some(k) } else { None };
        let own = matches!(self.next(site.1), (Next::Up(n), true) if n == words * self.word);
        let reads = rest.filter(|k| open && !own && self.passed.get(k).is_some_and(|n| *n > 0));
        let most = words + rest.map_or(0, |k| self.passed.get(&k).copied().unwrap_or(0));
        let all = self.passed.entry(room).or_default();
        *all = most.max(*all);
        r.s.r[4] = self.g.op(Op::Stack(first_of(room)), self.g.word, &[]);
        Ok(Behind { room, from, reads })
    }

    /// The room and the place in it where the return address is, for a way that goes there or, with
    /// `tail`, to another function that will.
    pub(super) fn back_at(&mut self, t: Val, s: &State, from: u64, tail: bool) -> Option<(usize, i64)> {
        let sp = self.stack(s.r[4])?;
        let place = |x: &Self, v: Val| match x.g.leaf_of(v) {
            Some(Leaf::Start(Slot::Stack(a, 4))) => Some(a),
            Some(Leaf::Load(_, _, at, Mem::FLAT)) => x.stack(at),
            _ => None,
        };
        let a = if tail {
            let top = self.top(s)?;
            place(self, top).filter(|a| *a == sp && self.calls(from, t))
        } else {
            place(self, t).filter(|a| *a < sp)
        }?;
        let i = self.behind(a)?;
        (a >= first_of(i)).then_some((i, a - first_of(i)))
    }

    /// The same for a function with a frame, whose saved registers show where the stack pointer was
    /// when they were restored.
    fn kept_at(&self, s: &State, saved: &BTreeSet<(i64, u8)>) -> Vec<(usize, i64)> {
        let mut all = vec![];
        for r in (0..8u8).filter(|r| self.conv.keeps().r >> r & 1 != 0) {
            let a = match self.g.leaf_of(s.r[r as usize]) {
                Some(Leaf::Start(Slot::Stack(a, 4))) => Some(a),
                Some(Leaf::Load(_, _, at, Mem::FLAT)) => self.stack(at),
                _ => None,
            };
            let Some((a, i)) = a.and_then(|a| Some((a, self.behind(a)?))) else { continue };
            let mut own = saved.iter().filter(|x| x.1 == r && room_of(x.0).is_none()).map(|x| x.0);
            if let (Some(real), None) = (own.next(), own.next()) {
                all.push((i, real - (a - first_of(i))))
            }
        }
        all
    }

    /// What a walk shows about the calls without a number.
    pub(super) fn open_calls(&mut self) -> Shown {
        let mut froms: BTreeMap<usize, BTreeSet<i64>> = BTreeMap::new();
        let (mut backs, mut nexts): (BTreeMap<usize, BTreeSet<i64>>, BTreeMap<usize, BTreeSet<usize>>) =
            Default::default();
        let (mut left, mut need) = (BTreeSet::new(), BTreeSet::new());
        let mut places: BTreeMap<super::Point, BTreeSet<i64>> = BTreeMap::new();
        let mut saved = self.shared.saved.clone();
        for s in self.nodes.iter().filter(|n| !n.dead).map(|n| n.state.clone()).collect::<Vec<_>>() {
            for (at, v) in s.written(&mut self.g, &self.shared) {
                if let (At::Stack(a), Some(Leaf::Start(Slot::Reg(r)))) = (at, self.g.leaf_of(v)) {
                    saved.insert((a, r));
                }
            }
        }
        for n in 0..self.nodes.len() {
            if self.nodes[n].dead {
                continue;
            }
            let (at, tree) = (self.nodes[n].at, self.nodes[n].tree.clone());
            let last = self.codes.get(&at).map_or(at.0, |c| c.last);
            let sp = self.stack(self.nodes[n].state.r[4]);
            places.entry(at).or_default().extend(sp);
            let start = sp.and_then(|n| self.behind(n));
            let mut work = vec![(&tree, start)];
            while let Some((t, room)) = work.pop() {
                let to = match t {
                    Tree::If(_, a, b) => {
                        work.extend([(&**a, room), (&**b, room)]);
                        continue;
                    }
                    Tree::Switch(_, all, other) => {
                        work.extend(all.iter().map(|x| (&x.1, room)).chain(other.iter().map(|x| (&**x, room))));
                        continue;
                    }
                    Tree::Call(_, c, rest) => {
                        if let Some(b) = c.behind {
                            froms.entry(b.room).or_default().insert(b.from);
                            need.extend(b.reads);
                            nexts.entry(b.room).or_default().extend(self.behind(b.from));
                            work.push((&**rest, Some(b.room)))
                        } else {
                            work.push((&**rest, room))
                        }
                        continue;
                    }
                    Tree::Lost(t, s, _) => {
                        let back = self.back_at(*t, s, last, false);
                        if let Some((i, k)) = back.or_else(|| self.back_at(*t, s, last, true)) {
                            backs.entry(i).or_default().insert(-k);
                            continue;
                        }
                        self.stack(s.r[4])
                    }
                    Tree::Return(_, s) => {
                        let all = self.kept_at(s, &saved);
                        if all.iter().any(|x| Some(x.0) == room) {
                            all.into_iter().for_each(|(i, end)| {
                                backs.entry(i).or_default().insert(end);
                            });
                            continue;
                        }
                        None
                    }
                    Tree::Go(e) => self.stack(self.edges[*e as usize].state.r[4]),
                    _ => None,
                };
                if to.and_then(|n| self.behind(n)) != room {
                    left.extend(room)
                }
            }
        }
        // a way out of a later room is one out of the earlier ones too
        for (i, under) in nexts.iter().rev() {
            if left.contains(i) {
                left.extend(under)
            }
        }
        Shown { froms, backs, left, need, places }
    }

    /// Finds numbers for calls that have none. Every walk that comes here with such calls ends with
    /// more numbers.
    pub(super) fn settle_calls(&mut self, shown: Shown) {
        let Shown { froms, backs, left, mut need, places } = shown;
        // without a look at the output all of them may be used
        need.extend(self.used.take().unwrap_or_else(|| froms.keys().copied().collect()));
        let only = |all: Option<&BTreeSet<i64>>| all.filter(|l| l.len() == 1).and_then(|l| l.first().copied());
        let real = |all: &BTreeMap<usize, i64>, n: i64| match room_of(n) {
            Some(k) => all.get(&k).map(|e| e + n - first_of(k)),
            None => Some(n),
        };
        // where the stack pointer really is at the start of a room
        let mut sure: BTreeMap<usize, i64> = backs.iter().filter_map(|(i, l)| Some((*i, only(Some(l))?))).collect();
        loop {
            let before = sure.len();
            // a call always starts at the same place
            for from in froms.values() {
                let Some(at) = from.iter().find_map(|n| real(&sure, *n)) else { continue };
                for (n, k) in from.iter().filter_map(|n| Some((n, room_of(*n)?))) {
                    sure.entry(k).or_insert(at - (n - first_of(k)));
                }
            }
            // a callee never adds bytes, so none of them removes any if the sum is right without
            let mut least = sure.clone();
            for _ in &froms {
                for (i, from) in &froms {
                    let n = from.iter().filter_map(|n| real(&least, *n)).max();
                    if let Some(n) = n.filter(|n| !sure.contains_key(i) && least.get(i).is_none_or(|l| l < n)) {
                        least.insert(*i, n);
                    }
                }
            }
            for (i, end) in sure.clone() {
                for n in froms.get(&i).into_iter().flatten().filter(|n| real(&least, **n) == Some(end)) {
                    if let Some(k) = room_of(*n) {
                        sure.entry(k).or_insert(end - (n - first_of(k)));
                    }
                }
            }
            if sure.len() == before {
                break;
            }
        }
        // nothing depends on the others, so they get what other ways to the same code have
        let mut all = sure.clone();
        for (i, from) in &froms {
            if all.contains_key(i) {
                continue;
            }
            let least = from.iter().filter_map(|n| real(&all, *n)).max();
            let mut same = BTreeSet::new();
            for list in places.values() {
                for n in list.iter().filter(|n| room_of(**n) == Some(*i)) {
                    let others = list.iter().filter(|m| room_of(**m) != Some(*i));
                    same.extend(others.filter_map(|m| real(&all, *m)).map(|m| m - (n - first_of(*i))))
                }
            }
            let fits = |e: &i64| least.is_some_and(|n| (0..=MOST).contains(&(e - n)));
            let to = same.first().copied().filter(fits).or(least);
            all.extend(to.map(|e| (*i, e)))
        }
        let mut new: Vec<(Site, Pops, bool)> = vec![];
        for (i, from) in &froms {
            let Some(site) = self.g.rooms[*i].call else { continue };
            let number = |all: &BTreeMap<usize, i64>| {
                let end = all.get(i)?;
                let list: Option<BTreeSet<i64>> = from.iter().map(|n| real(all, *n).map(|n| end - n)).collect();
                only(list.as_ref()).filter(|n| (0..=MOST).contains(n) && n % self.word == 0).map(|n| n as u32)
            };
            let conflict = backs.get(i).is_some_and(|l| l.len() > 1);
            new.push(match (number(&sure), number(&all)) {
                (Some(n), _) if !left.contains(i) && self.guessed.is_empty() => (site, Pops::Sure(n), true),
                (Some(n), _) => (site, Pops::Free(n), true),
                (_, Some(n)) if !need.contains(i) && !conflict => (site, Pops::Free(n), false),
                _ => (site, Pops::Unknown, false),
            })
        }
        // with the certain numbers the next walk may see more
        if new.iter().any(|x| x.2) && new.iter().any(|x| x.1 == Pops::Unknown) {
            new.retain(|x| x.2)
        }
        self.needs.pops.extend(new.into_iter().map(|x| (x.0, x.1)))
    }

    /// Looks at the numbers that only the habits of compilers tell, after a walk that got to its end.
    /// They are right if every way to a return has the right sum. Returns whether to do without them.
    pub(super) fn check_guesses(&mut self) -> bool {
        // where a frame register brings the stack pointer back nothing shows it, and nothing needs it
        if self.guessed.is_empty() || !self.nodes.iter().all(|n| n.dead || self.codes[&n.at].keeps_stack()) {
            return false;
        }
        if !self.needs.pops.is_empty() {
            return false;
        }
        let seen = self.lead_to(|n| ends(&n.tree));
        let guessed = std::mem::take(&mut self.guessed);
        let mut open = false;
        for n in 0..self.nodes.len() {
            if self.nodes[n].dead {
                continue;
            }
            let last = self.codes[&self.nodes[n].at].last;
            let mut work = vec![&mut self.nodes[n].tree];
            while let Some(t) = work.pop() {
                match t {
                    Tree::If(_, a, b) => work.extend([&mut **a, &mut **b]),
                    Tree::Switch(_, all, other) => {
                        work.extend(all.iter_mut().map(|x| &mut x.1).chain(other.iter_mut().map(|x| &mut **x)))
                    }
                    Tree::Call(_, c, rest) => {
                        if guessed.iter().any(|g| g.0 == last) {
                            c.abi.loose = false;
                            open |= !seen.contains(&(n as u32))
                        }
                        work.push(rest)
                    }
                    _ => {}
                }
            }
        }
        open
    }

    /// The nodes that lead to one of these, with them.
    fn lead_to(&self, is: impl Fn(&Node) -> bool) -> BTreeSet<u32> {
        let nodes = self.nodes.iter().enumerate();
        let mut work: Vec<u32> = nodes.filter(|(_, n)| !n.dead && is(n)).map(|(i, _)| i as u32).collect();
        let mut seen: BTreeSet<u32> = work.iter().copied().collect();
        while let Some(n) = work.pop() {
            for e in &self.nodes[n as usize].ways {
                let from = self.edges[*e as usize].from;
                if seen.insert(from) {
                    work.push(from)
                }
            }
        }
        seen
    }

    /// Calls that got a register of the caller as an argument although it seemed to be saved in front of
    /// them. The function returns to its value then.
    pub(super) fn forwarded(&self) -> BTreeSet<Site> {
        if self.bare.is_empty() {
            return BTreeSet::new();
        }
        let is_wrong = |n: &Node| {
            let to = match &n.tree {
                Tree::Lost(t, ..) => Some(*t),
                Tree::Tail(_, c) => c.by,
                _ => None,
            };
            to.is_some_and(|t| self.is_saved(t))
                && self
                    .codes
                    .get(&n.at)
                    .is_some_and(|c| matches!(c.end, End::Ret(_)) && self.w.area(c.last) == Area::Program)
        };
        let wrong = self.lead_to(is_wrong);
        let right = self.lead_to(|n| ends(&n.tree) && !is_wrong(n));
        let calls = wrong.difference(&right).map(|n| &self.nodes[*n as usize]).filter(|n| has_call(&n.tree));
        let all: BTreeSet<u64> = calls.filter_map(|n| self.codes.get(&n.at)).map(|c| c.last).collect();
        self.bare.iter().copied().filter(|s| all.contains(&s.0)).collect()
    }

    pub(super) fn has_open_calls(&self) -> bool {
        self.g.rooms.iter().any(|r| r.call.is_some())
    }
}

/// Whether a way returns, or goes on with another function that does.
fn ends(t: &Tree) -> bool {
    match t {
        Tree::If(_, a, b) => ends(a) || ends(b),
        Tree::Switch(_, all, other) => all.iter().any(|x| ends(&x.1)) || other.as_ref().is_some_and(|t| ends(t)),
        Tree::Call(_, _, rest) => ends(rest),
        Tree::Return(..) | Tree::Tail(..) => true,
        _ => false,
    }
}

fn has_call(t: &Tree) -> bool {
    match t {
        Tree::If(_, a, b) => has_call(a) || has_call(b),
        Tree::Switch(_, all, other) => {
            all.iter().any(|x| has_call(&x.1)) || other.as_ref().is_some_and(|t| has_call(t))
        }
        Tree::Call(..) => true,
        _ => false,
    }
}
