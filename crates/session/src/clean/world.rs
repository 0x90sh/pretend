//! What recovery asks about the surroundings of a function, answered from the facts of a moment and
//! from the runs of that function.

use super::abi;
use super::guess::{calculated, grows, guess, is_go, words, Guess};
use super::path::Guide;
use super::scene::{within, Scene};
use super::seen::Trail;
use super::steady::{Replay, Start, MOST_STARTS};
use super::used::Used;
use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind, Register};
use pretend_core::code::FxMap;
use pretend_core::mem::{GUARD, R, RESERVED, W};
use pretend_form::brake::lock;
use pretend_keep::{In, Keep, Out, State};
use pretend_recover::world::{Raised, Setup};
use pretend_recover::{Answer, Area, Ask, Check, Jump, Ruled, Steady, World};
use pretend_ssa::abi::Conv;
use pretend_ssa::{Abi, Part, RegSet, Space, Spot, Ty};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// How many arguments on the stack are looked for in the code of a function without a known convention.
const MOST_WORDS: i32 = 64;

/// The slot of the import that a stub leads to, which is nothing but a jump through that slot.
pub fn slot_of_stub(s: &Scene, at: u64) -> Option<u64> {
    let mut b = [0; 16];
    let n = s.mem.peek(at, &mut b);
    let mut d = Decoder::with_ip(s.bits, &b[..n], at, DecoderOptions::NONE);
    let mut i = d.can_decode().then(|| d.decode())?;
    if matches!(i.mnemonic(), iced_x86::Mnemonic::Endbr64 | iced_x86::Mnemonic::Endbr32) && d.can_decode() {
        i = d.decode()
    }
    let direct =
        i.is_ip_rel_memory_operand() || i.memory_base() == Register::None && i.memory_index() == Register::None;
    let jump = i.flow_control() == FlowControl::IndirectBranch && i.op0_kind() == OpKind::Memory && direct;
    Some(i.memory_displacement64()).filter(|a| jump && s.is_slot(*a))
}

/// What the user said, or what was recovered before, about the functions around.
#[derive(Clone, Default, Keep)]
pub struct Told {
    pub abis: BTreeMap<u64, Abi>,
    /// Functions that do not come back.
    pub ends: BTreeSet<u64>,
    /// Functions that belong to their caller.
    pub inside: Vec<(u64, u64)>,
}

pub struct View {
    pub s: Arc<Scene>,
    own: u64,
    told: Told,
    /// Units of 8 bytes that only hidden code uses and that it writes.
    private: BTreeSet<u64>,
    went: FxMap<u64, Vec<u64>>,
    /// Bytes removed from the stack by functions, as seen in the runs.
    pops: BTreeMap<u64, u32>,
    /// Functions that went on somewhere else instead of coming back in the runs.
    lost: BTreeSet<u64>,
    /// Those of them whose caller came back all the same.
    left: BTreeSet<u64>,
    abis: Mutex<FxMap<u64, Option<Abi>>>,
    back: Mutex<FxMap<u64, bool>>,
    slots: Mutex<FxMap<u64, Option<u64>>>,
    /// Functions that can only be followed because of what they do with the stack.
    pub odd: Mutex<BTreeSet<u64>>,
    /// Functions whose convention is only what holds for all of them.
    open: Mutex<BTreeSet<u64>>,
    /// Units of writable memory that counted as constant because nothing in the run changed them.
    pub assumed: Mutex<BTreeSet<u64>>,
    /// Set if what only the run shows may count as constant, with the units that must not.
    apart: Option<BTreeSet<u64>>,
    pub trusted: Mutex<Trusted>,
    /// The calls of the runs, to look for values that are always the same.
    replay: Option<Arc<Replay>>,
    /// Instructions that loaded what the runs answered with.
    loads: Mutex<BTreeSet<u64>>,
    /// The rules of the user for jumps.
    pub guide: Arc<Guide>,
    /// The questions that code was started for, and its instructions. A question that comes again, such as
    /// from the program at another address, does not count twice.
    started: Mutex<(BTreeSet<Start>, u64)>,
    /// Something was not known that the run shows.
    pub could: AtomicBool,
    /// What was read of the program while the code was followed, and whether an answer only holds for the recorded
    /// calls.
    pub used: Used,
}

/// What counted as constant although another run or another computer may have something else there.
#[derive(Clone, Default, Debug, Keep)]
pub struct Trusted {
    /// Units of 8 bytes that kept their value since the program itself began.
    pub units: BTreeSet<u64>,
    /// Leaves of `cpuid`.
    pub cpuid: BTreeSet<u32>,
    /// Values that the clock goes into.
    pub checks: Vec<Check>,
    /// What rules of the user said about jumps.
    pub ruled: Vec<Ruled>,
}

/// Whether there is memory at an address that a program can use.
pub fn is_there(s: &Scene, at: u64) -> bool {
    s.mem.prot(at).is_some_and(|p| p & (R | W) != 0 && p & (GUARD | RESERVED) == 0)
}

pub fn units(at: u64, len: usize) -> impl Iterator<Item = u64> + Clone {
    (at >> 3..=at.saturating_add(len.max(1) as u64 - 1) >> 3).map(|u| u << 3)
}

impl Told {
    /// What matters to one function. With all others in it, results would get larger the more of them there are.
    pub(super) fn about(&self, list: &BTreeSet<u64>) -> Told {
        let abis = self.abis.iter().filter(|x| list.contains(x.0)).map(|(at, a)| (*at, a.clone())).collect();
        Told { abis, ends: self.ends.clone(), inside: self.inside.clone() }
    }
}

impl View {
    pub fn new(s: Arc<Scene>, own: u64, told: Told, trails: &[Arc<Trail>], private: &BTreeSet<u64>) -> View {
        let mut wrote: BTreeSet<u64> = private.clone();
        let mut shared: BTreeSet<u64> = BTreeSet::new();
        let mut went: FxMap<u64, Vec<u64>> = FxMap::default();
        let mut pops = BTreeMap::new();
        for t in trails {
            wrote.extend(&t.wrote);
            shared.extend(&t.shared);
            pops.extend(t.pops.iter().map(|(a, n)| (*a, *n)));
            for (from, to) in &t.went {
                let l = went.entry(*from).or_default();
                to.iter().filter(|a| !l.contains(a)).copied().collect::<Vec<_>>().into_iter().for_each(|a| l.push(a))
            }
        }
        wrote.retain(|u| private.contains(u) || !shared.contains(u));
        View {
            s,
            own,
            told,
            private: wrote,
            went,
            pops,
            lost: trails.iter().flat_map(|t| t.lost.iter().copied()).collect(),
            left: trails.iter().filter(|t| t.came_back).flat_map(|t| t.lost.iter().copied()).collect(),
            abis: Default::default(),
            back: Default::default(),
            slots: Default::default(),
            odd: Default::default(),
            open: Default::default(),
            assumed: Default::default(),
            apart: None,
            trusted: Default::default(),
            replay: None,
            loads: Default::default(),
            guide: Default::default(),
            started: Default::default(),
            could: Default::default(),
            used: Default::default(),
        }
    }

    /// Writes what is needed to tell later whether a function would still be the same. What only counts while its code
    /// is followed is left out.
    pub(super) fn put(&self, o: &mut Out, near: &BTreeSet<u64>) {
        let View { own, told, private, went, pops, lost, left, abis, back, assumed, apart, trusted, used, .. } = self;
        (*own, told.about(near)).put(o);
        private.put(o);
        went.iter().collect::<BTreeMap<_, _>>().into_iter().map(|(a, l)| (*a, l.clone())).collect::<Vec<_>>().put(o);
        pops.put(o);
        [lost, left].into_iter().for_each(|l| l.put(o));
        lock(abis).iter().map(|(a, x)| (*a, x.clone())).collect::<BTreeMap<_, _>>().put(o);
        lock(back).iter().map(|(a, x)| (*a, *x)).collect::<BTreeMap<_, _>>().put(o);
        lock(assumed).put(o);
        apart.put(o);
        lock(trusted).put(o);
        used.put(o)
    }

    /// Reads what [`View::put`] wrote.
    pub(super) fn get(i: &mut In, s: Arc<Scene>, guide: Arc<Guide>) -> Result<View, pretend_keep::Bad> {
        let (own, told) = State::get(i)?;
        let mut v = View { guide, ..View::new(s, own, told, &[], &BTreeSet::new()) };
        v.private = State::get(i)?;
        v.went = <Vec<(u64, Vec<u64>)>>::get(i)?.into_iter().collect();
        v.pops = State::get(i)?;
        (v.lost, v.left) = (State::get(i)?, State::get(i)?);
        v.abis = Mutex::new(<BTreeMap<u64, Option<Abi>> as State>::get(i)?.into_iter().collect());
        v.back = Mutex::new(<BTreeMap<u64, bool> as State>::get(i)?.into_iter().collect());
        v.assumed = Mutex::new(State::get(i)?);
        v.apart = State::get(i)?;
        v.trusted = Mutex::new(State::get(i)?);
        v.used = State::get(i)?;
        Ok(v)
    }

    pub fn told(&self) -> &Told {
        &self.told
    }

    /// The functions whose convention or return mattered.
    pub fn asked(&self) -> BTreeSet<u64> {
        lock(&self.abis).keys().chain(lock(&self.back).keys()).copied().collect()
    }

    /// Also takes what only the run shows, except for these units.
    pub fn trusting(self, apart: BTreeSet<u64>) -> View {
        View { apart: Some(apart), ..self }
    }

    /// Also answers what values were in the recorded calls. The constants behind the answers of the last ones are noted
    /// here and not with each answer, because thousands of answers can have the same ones.
    pub fn replaying(self, replay: Option<Arc<Replay>>) -> View {
        if let Some(old) = &self.replay {
            self.used.loaded(&old.loaded_by(&lock(&self.loads)))
        }
        View { replay, ..self }
    }

    pub fn guided(self, guide: Arc<Guide>) -> View {
        View { guide, ..self }
    }

    /// Whether memory never changed since the program itself began.
    pub(super) fn keeps(&self, at: u64, len: usize) -> bool {
        let (s, hidden) = (&self.s, within(&self.s.hidden, at));
        let rights = s.rights(at, len);
        let own = || units(at, len).any(|u| self.private.contains(&u));
        rights & R != 0
            && !s.is_apart(at, len)
            && ((hidden || s.is_inside(at)) && rights & W == 0
                || hidden && !s.changes(at, len) && !own()
                // data of the program that the function itself writes is no constant, as in `fixed`
                || (hidden || !own()) && s.is_steady(at, len))
    }

    fn runs(&self) -> Option<&Replay> {
        self.replay.as_deref().filter(|r| !r.calls.is_empty())
    }

    fn relies_on(&self, all: &[Ask], answers: &[Steady]) {
        let same = all.iter().zip(answers).filter(|x| matches!(x.1, Steady::Same { .. }));
        lock(&self.loads).extend(same.flat_map(|x| &x.0.loads))
    }

    /// Whether the run may count as a proof. If not, it is noted that it would have helped.
    fn trusts(&self) -> Option<&BTreeSet<u64>> {
        if self.apart.is_none() {
            self.could.store(true, Ordering::Relaxed)
        }
        self.apart.as_ref()
    }

    /// Whether memory is constant because of its rights, or because only hidden code uses it.
    fn is_certain(&self, at: u64, len: usize) -> bool {
        let s = &self.s;
        let hidden = within(&s.hidden, at);
        if !hidden && !s.is_inside(at) {
            return false;
        }
        let rights = s.rights(at, len);
        if rights & R == 0 {
            return false;
        }
        if rights & W != 0 && !s.is_slot(at) {
            if s.changes(at, len) || units(at, len).any(|u| self.private.contains(&u)) {
                return false;
            }
            if !hidden && !(s.loose_rights && self.is_table(at, len)) {
                return false;
            }
            lock(&self.assumed).extend(units(at, len))
        }
        true
    }

    /// The slot behind a stub that is nothing but a jump through it.
    fn stub(&self, at: u64) -> Option<u64> {
        if let Some(r) = lock(&self.slots).get(&at) {
            return *r;
        }
        let r = slot_of_stub(&self.s, at);
        lock(&self.slots).insert(at, r);
        r
    }

    /// A row of at least three addresses of code that no part of the run changed.
    fn is_table(&self, at: u64, len: usize) -> bool {
        if len != 4 && len != 8 {
            return false;
        }
        let entry = |a: u64| {
            let mut b = [0; 8];
            if self.s.mem.peek(a, &mut b[..len]) < len {
                return false;
            }
            let v = u64::from_le_bytes(b);
            let to = if len == 4 && self.s.bits == 64 { v.wrapping_add(self.s.module.0) } else { v };
            v != 0 && matches!(self.s.area(to), Area::Program | Area::Hidden)
        };
        let step = len as u64;
        let before = (1..3).take_while(|k| at.checked_sub(k * step).is_some_and(entry)).count();
        let after = (1..3).take_while(|k| entry(at.wrapping_add(k * step))).count();
        entry(at) && before + after >= 2
    }

    fn find_abi(&self, at: u64) -> Option<Abi> {
        if let Some(a) = self.told.abis.get(&at) {
            return Some(a.clone());
        }
        let s = &self.s;
        let area = s.area(at);
        if s.is_slot(at) || area == Area::Library {
            let (library, name) = s.import_name(at)?;
            return abi::library(&library, &name, s.bits, s.windows);
        }
        if at == self.own || area != Area::Program {
            return None;
        }
        if let Some((library, name)) = s.import_name(at) {
            return abi::library(&library, &name, s.bits, s.windows).or_else(|| Some(self.any(at)));
        }
        if !s.is_start(at) {
            return None;
        }
        // for Go the convention of the platform is wrong, also if the code is hidden
        if s.leaves(at).is_some() && !is_go(s, at) {
            return Some(self.any(at));
        }
        let known = s.recognized.get(&at).and_then(|n| abi::library("", n, s.bits, s.windows));
        if known.is_some() {
            return known;
        }
        Some(match guess(s, at) {
            Guess::Sure(h) => {
                let a = h.abi(abi::conv(s.bits, s.windows));
                let all = if s.bits == 64 { RegSet::new(0xffef, 0xffff) } else { RegSet::new(0xef, 0) };
                if a.rets.is_empty() && a.pops == 0 && all.without(a.keeps).is_empty() {
                    // it may have no effect at all, which only a closer look can tell
                    return None;
                }
                a
            }
            Guess::Odd if !self.pops.contains_key(&at) => {
                lock(&self.odd).insert(at);
                return None;
            }
            _ => self.any(at),
        })
    }

    /// What holds for every function that keeps to the convention of the platform.
    fn any(&self, at: u64) -> Abi {
        lock(&self.open).insert(at);
        let c = abi::conv(self.s.bits, self.s.windows);
        let word = if self.s.bits == 64 { Ty::I64 } else { Ty::I32 };
        let mut a = Abi { keeps: c.keeps(), more: true, ..Abi::default() };
        a.rets.push(Part { at: Spot::Reg(0), ty: word });
        let size = word.bytes() as i32;
        if self.s.bits == 64 {
            a.rets.push(Part { at: Spot::Vec(0), ty: Ty::V128 })
        } else {
            a.rets.push(Part { at: Spot::Reg(2), ty: word });
            // methods and functions with the fast convention take these
            a.params.extend([1, 2].map(|n| Part { at: Spot::Reg(n), ty: word }));
            let pops = self.pops.get(&at).copied().or_else(|| removes(&self.s, at));
            (a.pops, a.loose) = (pops.unwrap_or(0), pops.is_none())
        }
        let first = if c == Conv::Win64 { 5 * size } else { size };
        let read = words(&self.s, at).into_iter().take_while(|n| *n < MOST_WORDS * size).last();
        let end = read.map_or(0, |n| n + size).max(a.pops as i32 + size);
        a.params.extend((first..end).step_by(size as usize).map(|n| Part { at: Spot::Stack(n), ty: word }));
        a
    }
}

/// Bytes that the return instructions of a function remove, if all of them agree.
pub fn removes(s: &Scene, at: u64) -> Option<u32> {
    let end = s.end_of(at)?;
    let mut code = vec![0; (end - at).min(1 << 16) as usize];
    let n = s.mem.peek(at, &mut code);
    removed(&code[..n], s.bits)
}

fn removed(code: &[u8], bits: u32) -> Option<u32> {
    let mut found = None;
    for i in &mut Decoder::with_ip(bits, code, 0, DecoderOptions::NONE) {
        // behind a call that never comes back the end of a function is not seen, only the filler there
        if found.is_some() && i.mnemonic() == Mnemonic::Int3 {
            break;
        }
        if i.flow_control() == FlowControl::Return {
            let n = if i.op_count() > 0 { i.immediate16() as u32 } else { 0 };
            if found.is_some_and(|f| f != n) {
                return None;
            }
            found = Some(n)
        }
    }
    found
}

impl World for View {
    fn bits(&self) -> u32 {
        self.s.bits
    }

    fn windows(&self) -> bool {
        self.s.windows
    }

    fn conv(&self) -> Conv {
        abi::conv_at(&self.s, self.own)
    }

    fn calculated(&self, from: u64) -> Option<Abi> {
        calculated(&self.s, self.own, &self.went(from))
    }

    fn is_whole(&self, at: u64) -> bool {
        is_go(&self.s, at)
    }

    fn area(&self, at: u64) -> Area {
        self.s.area(at)
    }

    fn code(&self, at: u64, to: &mut [u8]) -> usize {
        if self.s.area(at) == Area::None {
            return 0;
        }
        self.used.code(at, self.s.mem.peek(at, to))
    }

    fn fixed(&self, at: u64, to: &mut [u8]) -> bool {
        if self.guide.is_constant(at, to.len()) {
            return self.used.fixed(at, to.len(), self.s.mem.peek(at, to));
        }
        if self.s.rights(at, to.len()) & W == 0 && self.s.is_filled(at, to.len()) {
            return false;
        }
        if !self.is_certain(at, to.len()) {
            let mut all = units(at, to.len());
            if all.clone().any(|u| self.private.contains(&u)) || !self.s.is_steady(at, to.len()) {
                return false;
            }
            match self.trusts() {
                Some(apart) if !all.any(|u| apart.contains(&u)) => {
                    lock(&self.trusted).units.extend(units(at, to.len()))
                }
                _ => return false,
            }
        }
        self.used.fixed(at, to.len(), self.s.mem.peek(at, to))
    }

    fn private(&self, at: u64, to: &mut [u8]) -> bool {
        within(&self.s.hidden, at)
            && units(at, to.len()).all(|u| self.private.contains(&u))
            && self.used.private(at, to.len(), self.s.mem.peek(at, to))
    }

    fn import(&self, at: u64) -> Option<u64> {
        if let Some(s) = self.s.slot_for(at) {
            return Some(s);
        }
        if at == self.own || !matches!(self.s.area(at), Area::Program | Area::Hidden) {
            return None;
        }
        self.stub(at)
    }

    fn abi(&self, at: u64) -> Option<Abi> {
        if let Some(a) = lock(&self.abis).get(&at) {
            return a.clone();
        }
        let a = self.find_abi(at);
        lock(&self.abis).insert(at, a.clone());
        a
    }

    fn returns(&self, at: u64) -> bool {
        if let Some(r) = lock(&self.back).get(&at) {
            return *r;
        }
        let s = &self.s;
        let r = if self.told.ends.contains(&at) {
            false
        } else if let Some((_, name)) = s.import_name(at) {
            !abi::never_returns(&name)
        } else if s.area(at) == Area::Program && s.is_start(at) && s.leaves(at).is_none() {
            match guess(s, at) {
                Guess::Sure(h) => h.returns,
                Guess::Odd => true,
                Guess::Unsure => !s.last_called.contains(&at) || self.pops.contains_key(&at) || self.lost.contains(&at),
            }
        } else {
            true
        };
        lock(&self.back).insert(at, r);
        r
    }

    fn catches(&self, at: u64) -> bool {
        self.s.catches.by.contains(&at)
    }

    fn leaves(&self, at: u64) -> RegSet {
        let own = at != self.own && self.s.area(at) == Area::Program && self.s.is_start(at);
        match own.then(|| guess(&self.s, at)) {
            Some(Guess::Sure(h)) => h.leaves,
            _ => RegSet::default(),
        }
    }

    fn is_open(&self, at: u64) -> bool {
        lock(&self.open).contains(&at)
    }

    fn came_back(&self, at: u64) -> Option<bool> {
        if self.pops.contains_key(&at) || grows(&self.s, at) {
            return Some(true);
        }
        self.left.contains(&at).then_some(false)
    }

    fn moves(&self, at: u64) -> bool {
        self.s.has_relocation(at)
    }

    fn is_address(&self, v: u64) -> bool {
        self.s.is_inside(v) || self.s.area(v) != Area::None
    }

    fn base(&self, of: Space) -> Option<u64> {
        let at = match of {
            Space::Flat => return Some(0),
            Space::Fs => self.s.segments[0],
            Space::Gs => self.s.segments[1],
        };
        (at != 0).then_some(at)
    }

    fn arguments_of(&self, number: u32) -> Option<usize> {
        self.s.numbers.as_ref()?.row(number).map(|r| r.args.len())
    }

    fn cpuid(&self, leaf: u32, sub: Option<u32>) -> Option<[u32; 4]> {
        let all = self.s.cpuid.get(&leaf)?;
        let one = match sub {
            Some(n) if n < 3 => all[n as usize],
            _ if all.iter().all(|a| *a == all[0]) => all[0],
            _ => return None,
        };
        self.trusts()?;
        lock(&self.trusted).cpuid.insert(leaf);
        Some(one)
    }

    fn steady(&self, all: &[Ask]) -> Vec<Steady> {
        let Some(r) = self.runs() else { return vec![Steady::Unknown; all.len()] };
        let answers = r.answer(all, &|at, len| self.keeps(at, len));
        self.relies_on(all, &answers);
        answers
    }

    fn steady_from(&self, from: &Setup, all: &[Ask]) -> Vec<Steady> {
        let key = (from.clone(), all.to_vec());
        let (new, spent) = {
            let s = lock(&self.started);
            (!s.0.contains(&key), s.1)
        };
        let Some(r) = self.runs().filter(|_| !new || spent < MOST_STARTS) else {
            return vec![Steady::Unknown; all.len()];
        };
        let (answers, steps) = r.answer_from(from, all, &|at, len| self.keeps(at, len));
        if new {
            let mut s = lock(&self.started);
            s.0.insert(key);
            s.1 += steps
        }
        self.relies_on(all, &answers);
        answers
    }

    fn has_rule(&self, at: u64) -> Option<bool> {
        self.guide.rules.has(at)
    }

    fn goes(&self, jump: &Jump) -> Result<Option<Answer>, String> {
        self.guide.ask(&self.s, jump)
    }

    fn went(&self, from: u64) -> Vec<u64> {
        self.went.get(&from).cloned().unwrap_or_default()
    }

    fn raised(&self, at: u64, step: bool) -> Option<Raised> {
        let all = self.runs()?.falls(&self.s, &|at, len| self.keeps(at, len));
        all.get(&(at, step)).cloned().flatten().inspect(|_| self.used.by_calls())
    }

    fn is_there(&self, at: u64) -> bool {
        is_there(&self.s, at)
    }

    fn is_rewritten(&self, at: Option<u64>) -> bool {
        // a program can have its data in memory that counts as code
        let is_own = |a: u64| a >= self.own && self.s.end_of(self.own).is_some_and(|end| a < end);
        let is = at.is_none_or(is_own) && self.runs().is_some_and(|r| r.layers(&self.s).any());
        if is {
            // recovery asks for the contents only after this
            self.used.by_calls()
        }
        is
    }

    fn content(&self, from: Option<(u64, u8)>, to: u64) -> Option<u8> {
        self.runs().map_or(Some(0), |r| r.layers(&self.s).content(from, to))
    }

    fn code_in(&self, content: u8, at: u64, to: &mut [u8]) -> usize {
        match self.runs() {
            Some(r) if content > 0 && self.s.area(at) != Area::None => {
                r.layers(&self.s).code(content, &self.s.mem, at, to)
            }
            _ => self.code(at, to),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clean::scene::tests::sets_and_clears;

    #[test]
    fn data_that_the_function_writes_is_no_constant() {
        let (_e, mut s, tip) = sets_and_clears(5, 5, 5);
        let scene = s.scene(tip, None).unwrap();
        let at = 0x402080;
        assert!(!within(&scene.hidden, at) && scene.rights(at, 8) & W != 0);
        let view = |own: &[u64]| {
            View::new(scene.clone(), 0x401000, Told::default(), &[], &own.iter().copied().collect::<BTreeSet<u64>>())
        };
        assert!(view(&[]).keeps(at, 8) && !view(&[at]).keeps(at, 8))
    }

    #[test]
    fn data_that_another_branch_has_otherwise_is_no_constant() {
        let (_e, mut s, tip) = sets_and_clears(5, 5, 5);
        let mut scene = (*s.scene(tip, None).unwrap()).clone();
        let at = 0x402080;
        assert!(scene.mem.protect(0x402000, 0x1000, R));
        let apart = scene.without(&BTreeMap::from([(at, vec![0])]));
        let view = |s: Scene| View::new(Arc::new(s), 0x401000, Told::default(), &[], &BTreeSet::new());
        assert!(view(scene).keeps(at, 8));
        let v = view(apart);
        assert!(!v.keeps(at, 8) && v.keeps(at + 8, 8) && !v.fixed(at, &mut [0; 8]))
    }

    #[test]
    fn what_was_read_is_noted() {
        let (_e, mut s, tip) = sets_and_clears(5, 5, 5);
        let mut scene = (*s.scene(tip, None).unwrap()).clone();
        assert!(scene.mem.protect(0x402000, 0x1000, R));
        let v = View::new(Arc::new(scene), 0x401000, Told::default(), &[], &BTreeSet::new());
        assert!(v.fixed(0x402080, &mut [0; 8]) && !v.used.is_by_calls());
        // nothing is there
        assert!(!v.fixed(0x10, &mut [0; 4]));
        assert_eq!(v.used.constants(), [(0x402080, 8)])
    }

    #[test]
    fn system_calls_have_the_arguments_of_their_table() {
        let (_e, mut s, tip) = sets_and_clears(5, 5, 5);
        let mut scene = (*s.scene(tip, None).unwrap()).clone();
        let view = |s: &Scene| View::new(Arc::new(s.clone()), 0x401000, Told::default(), &[], &BTreeSet::new());
        assert_eq!(view(&scene).arguments_of(0x50), None);
        let list = vec![("NtProtectVirtualMemory".into(), 0x50), ("NtUnknown".into(), 0x51)];
        scene.numbers = Some(Arc::new(pretend_os::windows::Numbers::new(list)));
        let v = view(&scene);
        assert_eq!([0x50, 0x51, 0x52].map(|n| v.arguments_of(n)), [Some(5), None, None])
    }

    #[test]
    fn bytes_that_returns_remove() {
        // ret 8, then a call that never comes back, filler, and the next function with ret 4
        let code = [&[0xc2, 8, 0, 0xe8, 0, 0, 0, 0][..], &[0xcc; 8], &[0x90, 0xc2, 4, 0]].concat();
        assert_eq!(removed(&code, 32), Some(8));
        // int3 / ret 8, then ret 4 in the same function
        assert_eq!(removed(&[0xcc, 0xc2, 8, 0], 32), Some(8));
        assert_eq!(removed(&[0xc2, 8, 0, 0xc2, 4, 0], 32), None)
    }
}
