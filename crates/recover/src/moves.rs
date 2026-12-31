//! Tells addresses of the program from numbers. A function is recovered a second time as if the program
//! had been loaded somewhere else, and every constant that moves along with it is an address.

use crate::world::{Answer, Held, Jump, Raised, Said, Setup};
use crate::{recover, Area, Ask, Known, Loc, Options, Recovered, Source, Steady, World};
use pretend_core::arch::Arch;
use pretend_core::code::FxMap;
use pretend_ssa::abi::Conv;
use pretend_ssa::eval::{bytes, from_bytes, word};
use pretend_ssa::{Abi, Bb, End, Func, Op, RegSet, Space, To, Ty, Val};
use std::ops::Range;

/// Distances between both places. Their multiples differ in every byte that matters.
const STEP: u64 = 0x135_0000;
const STACK: usize = 64 << 20;

/// The program as if it had been loaded somewhere else. Nothing is left where it was.
struct Moved<'a> {
    w: &'a dyn World,
    from: &'a Range<u64>,
    by: u64,
}

impl Moved<'_> {
    fn forth(&self, at: u64) -> u64 {
        if self.from.contains(&at) {
            at + self.by
        } else {
            at
        }
    }

    fn back(&self, at: u64) -> Option<u64> {
        let old = at.wrapping_sub(self.by);
        if self.from.contains(&old) {
            Some(old)
        } else {
            (!self.from.contains(&at)).then_some(at)
        }
    }

    fn known(&self, k: Known) -> Known {
        match k {
            Known::Is(v) => Known::Is(self.back(v).unwrap_or(v)),
            _ => k,
        }
    }

    fn place(&self, at: Loc) -> Loc {
        match at {
            Loc::Private(a, n) => Loc::Private(self.back(a).unwrap_or(a), n),
            _ => at,
        }
    }

    /// A question for the program where it was, with all constants or `only` those that move with it.
    fn old(&self, ask: &Ask, only: bool) -> Ask {
        let back = |a: u64| self.back(a).unwrap_or(a);
        let there = |a: u64| self.from.contains(&a.wrapping_sub(self.by));
        Ask {
            at: back(ask.at),
            place: match ask.place {
                Source::Place(at) => Source::Place(self.place(at)),
                Source::Load(a) => Source::Load(back(a)),
            },
            known: ask
                .known
                .iter()
                .filter(|k| !only || matches!(k.1, Known::Is(v) if there(v)) || matches!(k.1, Known::Stack(_)))
                .map(|(r, k)| (*r, self.known(*k)))
                .collect(),
            words: ask
                .words
                .iter()
                .filter(|w| !only || matches!(w.1, Known::Is(v) if there(v)) || matches!(w.1, Known::Stack(_)))
                .map(|(at, k)| (self.place(*at), self.known(*k)))
                .collect(),
            outside: ask.outside.iter().map(|a| back(*a)).collect(),
            loads: ask.loads.iter().map(|a| back(*a)).collect(),
            always: ask.always,
        }
    }

    /// A text with the addresses that they have where the program was.
    fn words_back(&self, text: &str) -> String {
        let mut parts = text.split("0x");
        let mut out = parts.next().unwrap_or("").to_string();
        for p in parts {
            let n = p.find(|c: char| !c.is_ascii_hexdigit()).unwrap_or(p.len());
            match u64::from_str_radix(&p[..n], 16) {
                Ok(a) => out += &format!("{:#x}{}", self.back(a).unwrap_or(a), &p[n..]),
                Err(_) => out += &format!("0x{p}"),
            }
        }
        out
    }

    fn answers(&self, mut all: Vec<Steady>) -> Vec<Steady> {
        for s in &mut all {
            if let Steady::Same { value, .. } = s {
                *value = self.forth(*value)
            }
        }
        all
    }

    /// Moves the addresses in bytes that were read at `at`.
    fn shift(&self, at: u64, to: &mut [u8], is: impl Fn(u64) -> bool, read: impl Fn(u64, &mut [u8]) -> bool) {
        if !self.from.contains(&at) {
            return;
        }
        let w = self.w.bits() as u64 / 8;
        for a in at.saturating_sub(w - 1)..at + to.len() as u64 {
            let mut b = [0; 8];
            if !is(a) || !read(a, &mut b[..w as usize]) {
                continue;
            }
            let new = u64::from_le_bytes(b).wrapping_add(self.by).to_le_bytes();
            for (k, x) in new[..w as usize].iter().enumerate() {
                if let Some(t) = (a + k as u64).checked_sub(at).and_then(|n| to.get_mut(n as usize)) {
                    *t = *x
                }
            }
        }
    }

    /// Whether a word that no relocation covers holds an address of the program. In 32-bit code any
    /// number can look like one.
    fn holds(&self, at: u64, read: impl Fn(u64, &mut [u8]) -> bool) -> bool {
        let w = self.w.bits() as usize / 8;
        let mut b = [0; 8];
        at.is_multiple_of(w as u64) && read(at, &mut b[..w]) && self.from.contains(&u64::from_le_bytes(b))
    }
}

impl World for Moved<'_> {
    fn bits(&self) -> u32 {
        self.w.bits()
    }
    fn arch(&self) -> Arch {
        self.w.arch()
    }
    fn arguments_of(&self, number: u32) -> Option<usize> {
        self.w.arguments_of(number)
    }
    fn windows(&self) -> bool {
        self.w.windows()
    }
    fn conv(&self) -> Conv {
        self.w.conv()
    }
    fn area(&self, at: u64) -> Area {
        self.back(at).map_or(Area::None, |a| self.w.area(a))
    }
    fn code(&self, at: u64, to: &mut [u8]) -> usize {
        self.code_in(0, at, to)
    }
    fn code_in(&self, content: u8, at: u64, to: &mut [u8]) -> usize {
        let Some(at) = self.back(at) else { return 0 };
        let read = |a: u64, b: &mut [u8]| if content == 0 { self.w.code(a, b) } else { self.w.code_in(content, a, b) };
        let n = read(at, to);
        self.shift(at, &mut to[..n], |a| self.w.moves(a), |a, b| read(a, b) == b.len());
        n
    }
    fn is_rewritten(&self, at: Option<u64>) -> bool {
        match at {
            Some(a) => self.back(a).is_some_and(|a| self.w.is_rewritten(Some(a))),
            None => self.w.is_rewritten(None),
        }
    }
    fn content(&self, from: Option<(u64, u8)>, to: u64) -> Option<u8> {
        let back = |a: u64| self.back(a).unwrap_or(a);
        self.w.content(from.map(|(a, n)| (back(a), n)), back(to))
    }
    fn is_there(&self, at: u64) -> bool {
        self.back(at).is_none_or(|a| self.w.is_there(a))
    }
    fn raised(&self, at: u64, step: bool) -> Option<Raised> {
        let mut r = self.w.raised(self.back(at)?, step)?;
        r.next = self.forth(r.next);
        let forth = |held: &mut Held| {
            if let Held::Code(a) = held {
                *a = self.forth(*a)
            }
        };
        r.words.iter_mut().for_each(|w| forth(&mut w.held));
        for h in &mut r.handlers {
            h.at = self.forth(h.at);
            h.regs.iter_mut().map(|x| &mut x.1).chain(&mut h.stack).for_each(forth)
        }
        if let Some(l) = &mut r.lands {
            l.at = self.forth(l.at);
            l.regs.iter_mut().for_each(|x| forth(&mut x.1))
        }
        Some(r)
    }
    fn fixed(&self, at: u64, to: &mut [u8]) -> bool {
        let Some(at) = self.back(at) else { return false };
        let read = |a: u64, b: &mut [u8]| self.w.fixed(a, b);
        let wide = self.w.bits() == 64;
        let ok = read(at, to);
        if ok {
            self.shift(at, to, |a| self.w.moves(a) || wide && self.holds(a, read), read)
        }
        ok
    }
    fn private(&self, at: u64, to: &mut [u8]) -> bool {
        let Some(at) = self.back(at) else { return false };
        let read = |a: u64, b: &mut [u8]| self.w.private(a, b);
        let ok = read(at, to);
        if ok {
            self.shift(at, to, |a| self.w.moves(a) || self.holds(a, read), read)
        }
        ok
    }
    fn import(&self, at: u64) -> Option<u64> {
        self.back(at).and_then(|a| self.w.import(a)).map(|s| self.forth(s))
    }
    fn abi(&self, at: u64) -> Option<Abi> {
        self.back(at).and_then(|a| self.w.abi(a))
    }
    fn calculated(&self, from: u64) -> Option<Abi> {
        self.back(from).and_then(|a| self.w.calculated(a))
    }
    fn is_whole(&self, at: u64) -> bool {
        self.back(at).is_some_and(|a| self.w.is_whole(a))
    }
    fn returns(&self, at: u64) -> bool {
        self.back(at).is_none_or(|a| self.w.returns(a))
    }
    fn catches(&self, at: u64) -> bool {
        self.back(at).is_some_and(|a| self.w.catches(a))
    }
    fn leaves(&self, at: u64) -> RegSet {
        self.back(at).map_or(RegSet::default(), |a| self.w.leaves(a))
    }
    fn is_open(&self, at: u64) -> bool {
        self.back(at).is_some_and(|a| self.w.is_open(a))
    }
    fn came_back(&self, at: u64) -> Option<bool> {
        self.back(at).and_then(|a| self.w.came_back(a))
    }
    fn base(&self, of: Space) -> Option<u64> {
        self.w.base(of)
    }
    fn cpuid(&self, leaf: u32, sub: Option<u32>) -> Option<[u32; 4]> {
        self.w.cpuid(leaf, sub)
    }
    fn moves(&self, at: u64) -> bool {
        self.back(at).is_some_and(|a| self.w.moves(a))
    }
    fn is_address(&self, v: u64) -> bool {
        self.back(v).is_some_and(|a| self.w.is_address(a))
    }
    fn steady(&self, all: &[Ask]) -> Vec<Steady> {
        let mut out = self.w.steady(&all.iter().map(|a| self.old(a, false)).collect::<Vec<_>>());
        // numbers that were calculated with an address are different here
        let left: Vec<usize> = (0..all.len()).filter(|i| out[*i] == Steady::Unknown).collect();
        if !left.is_empty() {
            let more = self.w.steady(&left.iter().map(|i| self.old(&all[*i], true)).collect::<Vec<_>>());
            left.into_iter().zip(more).for_each(|(i, s)| out[i] = s)
        }
        self.answers(out)
    }
    fn steady_from(&self, from: &Setup, all: &[Ask]) -> Vec<Steady> {
        let word = |k: &Option<Known>| k.map(|k| self.known(k));
        let from = Setup {
            at: self.back(from.at).unwrap_or(from.at),
            regs: from.regs.iter().map(|(r, k)| (*r, word(k))).collect(),
            words: from.words.iter().map(|(at, k)| (self.place(*at), word(k))).collect(),
        };
        self.answers(self.w.steady_from(&from, &all.iter().map(|a| self.old(a, false)).collect::<Vec<_>>()))
    }
    fn has_rule(&self, at: u64) -> Option<bool> {
        self.back(at).and_then(|a| self.w.has_rule(a))
    }
    fn goes(&self, jump: &Jump) -> Result<Option<Answer>, String> {
        let back = |a: u64| self.back(a).unwrap_or(a);
        let mut j = jump.clone();
        (j.at, j.why) = (back(j.at), self.words_back(&j.why));
        j.went.iter_mut().for_each(|a| *a = back(*a));
        j.words.iter_mut().for_each(|w| w.0 = self.place(w.0));
        for t in &mut j.values {
            (t.at, t.place) = (back(t.at), t.place.map(|p| self.place(p)));
            t.number = t.number.map(back)
        }
        let forth = |all: &mut Vec<u64>| all.iter_mut().for_each(|a| *a = self.forth(*a));
        let mut a = self.w.goes(&j)?;
        match a.as_mut().map(|a| &mut a.said) {
            Some(Said::To(all)) => forth(all),
            Some(Said::Are(list)) => list.iter_mut().for_each(|x| forth(&mut x.1)),
            Some(Said::Keys(all)) => {
                for k in all {
                    if let Loc::Private(a, _) = k {
                        *a = self.forth(*a)
                    }
                }
            }
            None => {}
        }
        Ok(a)
    }
    fn went(&self, from: u64) -> Vec<u64> {
        let all = self.back(from).map_or(vec![], |a| self.w.went(a));
        all.into_iter().map(|a| self.forth(a)).collect()
    }
}

/// How a constant depends on the start of the program: `times` the start, shifted right.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct Way {
    times: i64,
    shift: u32,
}

impl Way {
    /// The part of the constant that comes from this start.
    fn part(self, start: u64, word: Ty, ty: Ty) -> u64 {
        ((self.times as u64).wrapping_mul(start) & word.mask()) >> self.shift & ty.mask()
    }

    fn of(a: u64, b: u64, by: u64, word: Ty, ty: Ty) -> Option<Way> {
        let d = b.wrapping_sub(a) & ty.mask();
        // the start has no bits below 16, so nothing is carried from what a shift of 16 removes
        let all = [0, 16].into_iter().flat_map(|shift| [1, -1, 2, -2, 3, -3, 4, -4].map(|times| Way { times, shift }));
        all.into_iter().find(|w| w.part(by, word, ty) == d)
    }
}

/// What of a constant depends on the start of the program.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Change {
    Whole(Way),
    /// The constant is larger than an address, and addresses start at these numbers of four bytes.
    Words(u16),
}

impl Change {
    /// Compares constants that are larger than an address. Everything else in them has to be equal.
    fn of(a: &[u8], b: &[u8], by: u64, word: Ty) -> Option<Change> {
        let (n, mut at, mut starts) = (word.bytes() as usize, 0, 0);
        while at < a.len() {
            let read = |x: &[u8]| x.get(at..at + n).map(|x| from_bytes(x)[0]);
            if read(a).is_some_and(|x| read(b) == Some(x.wrapping_add(by) & word.mask())) {
                starts |= 1 << (at / 4);
                at += n
            } else if a.get(at..at + 4)? == b.get(at..at + 4)? {
                at += 4
            } else {
                return None;
            }
        }
        Some(Change::Words(starts))
    }
}

/// Both versions of a function next to each other.
struct Pair<'a> {
    f: &'a Func,
    g: &'a Func,
    w: &'a Moved<'a>,
    values: Vec<Val>,
    blocks: FxMap<Bb, Bb>,
    order: Vec<Bb>,
}

impl Pair<'_> {
    /// The bytes of a constant.
    fn content(f: &Func, v: Val) -> Option<[u8; 64]> {
        match f.op(v) {
            Op::Con(k) | Op::Image(k) | Op::Real(k) => Some(bytes(&word(k))),
            Op::Wide(n) => f.wide.get(n as usize).copied(),
            _ => None,
        }
    }

    /// Whether both values are the same, apart from where the program is. `from` is the code that
    /// uses them.
    fn is_same(&self, a: Val, b: Val, from: u64) -> Result<Option<Change>, String> {
        let (f, g) = (self.f, self.g);
        let (ty, word) = (f.ty(a), f.word());
        if ty != g.ty(b) {
            return Err(format!("a value that the code at {from:#x} uses has another type"));
        }
        if let (Some(x), Some(y)) = (Pair::content(f, a), Pair::content(g, b)) {
            let (x, y) = (&x[..ty.bytes() as usize], &y[..ty.bytes() as usize]);
            if x == y {
                return Ok(None);
            }
            let change = if !ty.is_int() && !ty.is_vector() {
                None
            } else if ty.bytes() > word.bytes() {
                Change::of(x, y, self.w.by, word)
            } else {
                Way::of(from_bytes(x)[0], from_bytes(y)[0], self.w.by, word, ty).map(Change::Whole)
            };
            return change.map(Some).ok_or_else(|| {
                let to = self.w.forth(self.w.from.start);
                let (x, y) = (shown(x), shown(y));
                let what = format!("the constant {x} that the code at {from:#x} uses");
                format!("{what} is {y} if the program is loaded at {to:#x}, and that is no address")
            });
        }
        let same = if Pair::is_constant(f.op(a)) { f.op(a) == g.op(b) } else { self.values[a.0 as usize] == b };
        if same {
            Ok(None)
        } else {
            Err(format!("a value that the code at {from:#x} uses comes from somewhere else"))
        }
    }

    fn is_equal(&self, a: Op, b: Op) -> bool {
        let (f, g) = (self.f, self.g);
        match (a, b) {
            (Op::Call(x), Op::Call(y)) => {
                let (x, y) = (&f.calls[x as usize], &g.calls[y as usize]);
                let to = match x.to {
                    To::Code(a) => To::Code(self.w.forth(a)),
                    To::Import(a) => To::Import(self.w.forth(a)),
                    To::Value => To::Value,
                };
                to == y.to && (&x.abi, x.sp, x.effects) == (&y.abi, y.sp, y.effects)
            }
            (Op::Native(x), Op::Native(y)) => {
                let (x, y) = (&f.natives[x as usize], &g.natives[y as usize]);
                (&x.code, &x.ins, &x.outs, x.effects) == (&y.code, &y.ins, &y.outs, y.effects)
            }
            (Op::Shuffle(x), Op::Shuffle(y)) => f.shuffles[x as usize] == g.shuffles[y as usize],
            _ => a == b,
        }
    }

    fn is_constant(op: Op) -> bool {
        matches!(op, Op::Con(_) | Op::Image(_) | Op::Real(_) | Op::Wide(_) | Op::Stack(_))
    }

    /// Finds the block and value that belong to each one, in an order in which what a value needs
    /// comes before it.
    fn walk(&mut self) -> Result<(), String> {
        let (f, g) = (self.f, self.g);
        if f.abi != g.abi || f.low != g.low {
            return Err("it has other arguments or results".into());
        }
        self.blocks.insert(Bb(0), Bb(0));
        self.order.push(Bb(0));
        let mut n = 0;
        while let Some(b) = self.order.get(n).copied() {
            n += 1;
            let (x, y) = (f.block(b), g.block(self.blocks[&b]));
            if x.params.len() != y.params.len() {
                return Err("a block has other parameters".into());
            }
            x.params.iter().zip(&y.params).for_each(|(p, q)| self.values[p.0 as usize] = *q);
            let rest = |f: &Func, all: &[Val]| all.iter().filter(|v| !Pair::is_constant(f.op(**v))).copied().collect();
            let (us, them): (Vec<Val>, Vec<Val>) = (rest(f, &x.insts), rest(g, &y.insts));
            if us.len() != them.len() {
                return Err(format!("{} operations become {} in the block of {:#x}", us.len(), them.len(), x.from));
            }
            for (v, w) in us.into_iter().zip(them) {
                if f.ty(v) != g.ty(w) || !self.is_equal(f.op(v), g.op(w)) || f.args(v).len() != g.args(w).len() {
                    return Err(format!("an operation of {:#x} is another one", f.inst(v).from));
                }
                self.values[v.0 as usize] = w
            }
            let (us, them) = (x.end.edges(), y.end.edges());
            let keys = |e: &End| match e {
                End::Switch(_, all, other) => (all.iter().map(|x| x.0).collect(), other.is_some()),
                _ => (vec![], false),
            };
            let kind = std::mem::discriminant(&x.end) == std::mem::discriminant(&y.end);
            if !kind || us.len() != them.len() || keys(&x.end) != keys(&y.end) {
                return Err(format!("the block of {:#x} ends in another way", x.from));
            }
            if let (End::Tail(a), End::Tail(b)) = (&x.end, &y.end) {
                if !self.is_equal(Op::Call(*a), Op::Call(*b)) {
                    return Err("it ends with another call".into());
                }
            }
            for (a, b) in us.into_iter().zip(them) {
                match self.blocks.get(&a.to) {
                    Some(to) if *to != b.to => return Err("a way leads somewhere else".into()),
                    Some(_) => {}
                    None => {
                        self.blocks.insert(a.to, b.to);
                        self.order.push(a.to)
                    }
                }
            }
        }
        Ok(())
    }

    /// Every use of a constant that moves: the block, the value that uses it or nothing for the end
    /// of the block, the number of the use, and how it moves.
    fn uses(&self) -> Result<Vec<(Bb, Val, usize, Change)>, String> {
        let mut out = vec![];
        for b in &self.order {
            let (x, y) = (self.f.block(*b), self.g.block(self.blocks[b]));
            for v in x.insts.iter().filter(|v| !Pair::is_constant(self.f.op(**v))) {
                let other = self.values[v.0 as usize];
                for (n, (p, q)) in self.f.args(*v).iter().zip(self.g.args(other)).enumerate() {
                    if let Some(c) = self.is_same(*p, *q, self.f.inst(*v).from)? {
                        out.push((*b, *v, n, c))
                    }
                }
            }
            let (us, them) = (ends(self.f, &x.end), ends(self.g, &y.end));
            if us.len() != them.len() {
                return Err(format!("the block of {:#x} hands on something else", x.from));
            }
            for (n, (p, q)) in us.iter().zip(&them).enumerate() {
                if let Some(c) = self.is_same(*p, *q, x.from)? {
                    out.push((*b, Val::NONE, n, c))
                }
            }
        }
        Ok(out)
    }
}

/// What the end of a block uses, with the arguments of a tail call.
fn ends(f: &Func, e: &End) -> Vec<Val> {
    let mut all = vec![];
    e.each(|v| all.push(v));
    if let End::Tail(c) = e {
        all.extend(&f.calls[*c as usize].args)
    }
    all
}

/// The bytes of a constant, numbers as numbers.
fn shown(b: &[u8]) -> String {
    match b.len() {
        ..=8 => format!("{:#x}", from_bytes(b)[0]),
        _ => b.iter().map(|b| format!("{b:02x}")).collect(),
    }
}

/// Writes a constant as what it is, before the value that is made next in this block.
fn write(f: &mut Func, list: &mut Vec<Val>, old: Val, change: Change, module: &Range<u64>) -> Val {
    let (ty, from) = (f.ty(old), f.inst(old).from);
    let mut all = Pair::content(f, old).unwrap_or([0; 64]);
    let starts = match change {
        Change::Whole(way) => return write_number(f, list, (from_bytes(&all)[0], ty, from), way, module),
        Change::Words(starts) => starts,
    };
    let (word, n) = (f.word(), f.word().bytes() as usize);
    let places = (0..16).filter(|i| starts >> i & 1 == 1).map(|i| 4 * i);
    let found: Vec<(usize, u64)> = places.map(|at| (at, from_bytes(&all[at..at + n])[0])).collect();
    found.iter().for_each(|(at, _)| all[*at..at + n].fill(0));
    let rest = f.constant(ty, &from_bytes(&all));
    let mut v = f.new_inst(rest, ty, &[], from);
    list.push(v);
    for (at, k) in found {
        let mut a = write_number(f, list, (k, word, from), Way { times: 1, shift: 0 }, module);
        let mut add = |op: Op, args: &[Val]| {
            let v = f.new_inst(op, ty, args, from);
            list.push(v);
            v
        };
        if ty.is_vector() {
            v = add(Op::Put(at as u8), &[v, a]);
            continue;
        }
        a = add(Op::Zext, &[a]);
        if at > 0 {
            let n = add(Op::Con(8 * at as u64), &[]);
            a = add(Op::Shl, &[a, n])
        }
        v = add(Op::Or, &[v, a])
    }
    v
}

/// The same for a number that is not larger than an address, with its type and the code it is from.
fn write_number(
    f: &mut Func,
    list: &mut Vec<Val>,
    (k, ty, from): (u64, Ty, u64),
    way: Way,
    module: &Range<u64>,
) -> Val {
    let word = f.word();
    let mut add = |f: &mut Func, op: Op, ty: Ty, args: &[Val]| {
        let v = f.new_inst(op, ty, args, from);
        list.push(v);
        v
    };
    let whole = way.shift == 0 && ty == word;
    if whole && way.times == 1 && module.contains(&k) {
        return add(f, Op::Image(k), word, &[]);
    }
    let start = add(f, Op::Image(module.start), word, &[]);
    if whole && way.times == -1 {
        let k = add(f, Op::Con(k.wrapping_add(module.start) & word.mask()), word, &[]);
        return add(f, Op::Sub, word, &[k, start]);
    }
    let mut v = start;
    if way.times != 1 {
        let n = add(f, Op::Con(way.times as u64 & word.mask()), word, &[]);
        v = add(f, Op::Mul, word, &[v, n])
    }
    if way.shift != 0 {
        let n = add(f, Op::Con(way.shift as u64), word, &[]);
        v = add(f, Op::Shr, word, &[v, n])
    }
    if ty != word {
        v = add(f, Op::Trunc, ty, &[v])
    }
    let rest = k.wrapping_sub(way.part(module.start, word, ty)) & ty.mask();
    if rest != 0 {
        let n = add(f, Op::Con(rest), ty, &[]);
        v = add(f, Op::Add, ty, &[v, n])
    }
    v
}

/// Recovers a function and writes all constants that move with the program as such. The second result
/// says why that is not certain, then the function is only right where the program was in this moment.
pub fn recover_moving(
    w: &dyn World,
    at: u64,
    module: &Range<u64>,
    o: &Options,
) -> Result<(Recovered, Option<String>), String> {
    let free = |by: u64| {
        let (low, high) = (module.start.checked_add(by)?, module.end.checked_add(by)?);
        // comparisons of addresses can depend on their sign
        let fits = w.bits() == 64 || high < 0x8000_0000 || module.start >= 0x8000_0000 && high < 1 << 32;
        let empty = (low..high).step_by(0x1_0000).all(|a| module.contains(&a) || w.area(a) == Area::None);
        (fits && empty && low >= module.end).then_some(by)
    };
    let far = (module.end - module.start).div_ceil(STEP).max(1);
    let Some(by) = (far..far + 32).find_map(|n| free(n * STEP)) else {
        return Ok((recover(w, at, o)?, Some("there is no free place for the program to compare with".into())));
    };
    let m = Moved { w, from: module, by };
    let mut p = o.clone();
    p.keys.iter_mut().chain(&mut p.no_keys).for_each(|k| {
        if let Loc::Private(a, _) = k {
            *a = m.forth(*a)
        }
    });
    p.inside.iter_mut().for_each(|x| *x = (m.forth(x.0), m.forth(x.0) + (x.1 - x.0)));
    p.stop.iter_mut().for_each(|a| *a = m.forth(*a));
    p.targets.iter_mut().for_each(|(a, to)| {
        *a = m.forth(*a);
        to.iter_mut().for_each(|t| *t = m.forth(*t))
    });
    let (r, other) = std::thread::scope(|s| {
        // deeply nested values need more stack than a thread has by default
        let other = std::thread::Builder::new().stack_size(STACK).spawn_scoped(s, || recover(&m, m.forth(at), &p));
        let stopped = || Err("the comparison stopped".into());
        (recover(w, at, o), other.map_or_else(|_| stopped(), |t| t.join().unwrap_or_else(|_| stopped())))
    });
    let mut r = r?;
    let why = other.and_then(|g| settle(&mut r.f, &g.f, &m)).err();
    Ok((r, why))
}

fn settle(f: &mut Func, g: &Func, m: &Moved) -> Result<(), String> {
    let mut p = Pair { f, g, w: m, values: vec![Val::NONE; f.insts.len()], blocks: FxMap::default(), order: vec![] };
    p.walk()?;
    let mut uses = p.uses()?.into_iter().peekable();
    let order = std::mem::take(&mut p.order);
    for b in order {
        let mut made: FxMap<(Op, Ty, Change), Val> = FxMap::default();
        let old = std::mem::take(&mut f.block_mut(b).insts);
        let mut list = Vec::with_capacity(old.len());
        for v in old {
            while let Some((_, _, n, change)) = uses.next_if(|u| u.0 == b && u.1 == v) {
                let c = f.args(v)[n];
                let key = (f.op(c), f.ty(c), change);
                let new = *made.entry(key).or_insert_with(|| write(f, &mut list, c, change, m.from));
                f.args_mut(v)[n] = new
            }
            // numbers that look like an address are numbers unless they moved
            if let Op::Image(k) = f.op(v) {
                f.insts[v.0 as usize].op = Op::Con(k)
            }
            list.push(v)
        }
        let mut new: FxMap<usize, Val> = FxMap::default();
        while let Some((_, _, n, change)) = uses.next_if(|u| u.0 == b && u.1 == Val::NONE) {
            let c = ends(f, &f.block(b).end)[n];
            let key = (f.op(c), f.ty(c), change);
            new.insert(n, *made.entry(key).or_insert_with(|| write(f, &mut list, c, change, m.from)));
        }
        f.block_mut(b).insts = list;
        let mut n = 0;
        let mut set = |v: &mut Val| {
            if let Some(x) = new.get(&n) {
                *v = *x
            }
            n += 1
        };
        f.block_mut(b).end.each_mut(&mut set);
        if let End::Tail(c) = f.block(b).end {
            f.calls[c as usize].args.iter_mut().for_each(set)
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::world::Plain;
    use pretend_ssa::{check::check, random::same, text};

    struct Program(Plain, Vec<u64>);

    impl World for Program {
        fn bits(&self) -> u32 {
            self.0.bits
        }
        fn windows(&self) -> bool {
            true
        }
        fn area(&self, at: u64) -> Area {
            self.0.area(at)
        }
        fn code(&self, at: u64, to: &mut [u8]) -> usize {
            self.0.code(at, to)
        }
        fn fixed(&self, at: u64, to: &mut [u8]) -> bool {
            self.0.fixed(at, to)
        }
        fn private(&self, _: u64, _: &mut [u8]) -> bool {
            false
        }
        fn import(&self, _: u64) -> Option<u64> {
            None
        }
        fn abi(&self, _: u64) -> Option<Abi> {
            None
        }
        fn calculated(&self, from: u64) -> Option<Abi> {
            (from == AT).then(Abi::default)
        }
        fn is_whole(&self, at: u64) -> bool {
            at == AT
        }
        fn leaves(&self, at: u64) -> RegSet {
            RegSet::new((at == AT) as u32, 0)
        }
        fn moves(&self, at: u64) -> bool {
            self.1.contains(&at)
        }
        fn arguments_of(&self, number: u32) -> Option<usize> {
            (number == 0x50).then_some(5)
        }
    }

    const AT: u64 = 0x40_1000;
    const MODULE: Range<u64> = 0x40_0000..0x40_3000;

    /// mov ecx,[esp+4] / mov edx,401100h / sub ecx,edx / mov eax,401100h / shr edx,16 / xor eax,ecx /
    /// add eax,edx / ret, and only the first of the two equal numbers is an address.
    fn program() -> Program {
        let code = b"\x8b\x4c\x24\x04\xba\x00\x11\x40\x00\x2b\xca\xb8\x00\x11\x40\x00\xc1\xea\x10\x33\xc1\x03\xc2\xc3";
        Program(Plain { bits: 32, windows: true, parts: vec![(AT, code.to_vec(), Area::Program, true)] }, vec![AT + 5])
    }

    #[test]
    fn addresses_are_told_from_equal_numbers() {
        let w = program();
        let (r, why) = recover_moving(&w, AT, &MODULE, &Options::default()).unwrap();
        assert_eq!((why, check(&r.f)), (None, vec![]));
        let t = text::print(&r.f);
        assert!(t.contains("image"), "{t}");
        // with every address moved it is what is recovered at the other place
        let by = 0x222_0000;
        let mut moved = r.f.clone();
        for i in &mut moved.insts {
            if let Op::Image(k) = &mut i.op {
                *k += by
            }
        }
        let m = Moved { w: &w, from: &MODULE, by };
        let there = recover(&m, AT + by, &Options::default()).unwrap();
        for input in 0..40 {
            assert!(same(&moved, &there.f, input).unwrap());
            assert!(same(&r.f, &recover(&w, AT, &Options::default()).unwrap().f, input).unwrap());
        }
    }

    #[test]
    fn what_is_known_about_a_function_moves_with_it() {
        let (w, by) = (program(), 0x222_0000);
        let m = Moved { w: &w, from: &MODULE, by };
        let known = |at: u64| (m.calculated(at), m.is_whole(at), m.leaves(at));
        assert_eq!(known(AT + by), (Some(Abi::default()), true, RegSet::new(1, 0)));
        assert_eq!(known(AT), (None, false, RegSet::default()));
        assert_eq!(m.arguments_of(0x50), Some(5))
    }

    #[test]
    fn a_question_takes_its_words_back() {
        let (w, by) = (program(), 0x222_0000);
        let m = Moved { w: &w, from: &MODULE, by };
        let words = vec![(Loc::Private(AT + by, 4), Known::Is(AT + by)), (Loc::Stack(-4, 4), Known::Is(5))];
        let place = Source::Place(Loc::Stack(-8, 4));
        let ask = Ask { at: AT + by, place, known: vec![], words, outside: vec![], loads: vec![], always: false };
        let old = [(Loc::Private(AT, 4), Known::Is(AT)), (Loc::Stack(-4, 4), Known::Is(5))];
        assert_eq!(m.old(&ask, false).words, old);
        assert_eq!(m.old(&ask, true).words, old[..1])
    }

    /// movups xmm0,[401020h] / movups [ecx],xmm0 / ret. In 32 bit the second of the four words there
    /// is an address, in 64 bit the upper half.
    #[test]
    fn addresses_in_a_vector() {
        for (bits, at) in [(32, 0x24), (64, 0x28)] {
            let code: &[u8] = match bits {
                32 => b"\x8b\x4c\x24\x04\x0f\x10\x05\x20\x10\x40\x00\x0f\x11\x01\xc3",
                _ => b"\x0f\x10\x05\x19\x00\x00\x00\x0f\x11\x01\xc3",
            };
            let mut all = code.to_vec();
            all.resize(0x20, 0xcc);
            all.extend([7u32, 0x40_1100, 0x40_1200, 0].map(u32::to_le_bytes).concat());
            let moves = if bits == 32 { vec![AT + 7, AT + at] } else { vec![AT + at] };
            let w = Program(Plain { bits, windows: true, parts: vec![(AT, all, Area::Program, true)] }, moves);
            let (r, why) = recover_moving(&w, AT, &MODULE, &Options::default()).unwrap();
            assert_eq!((why, check(&r.f)), (None, vec![]));
            let t = text::print(&r.f);
            let (is, no) =
                if bits == 32 { ("image 0x401100", "image 0x401200") } else { ("image 0x401200", "image 0x401100") };
            assert!(t.contains(is) && !t.contains(no), "{t}");
            assert!((0..20).all(|n| same(&r.f, &recover(&w, AT, &Options::default()).unwrap().f, n).unwrap()), "{t}");
        }
    }

    #[test]
    fn code_that_depends_on_its_place_is_reported() {
        // mov eax,401100h / cmp eax,500000h / jb +3 / xor eax,eax / ret / ret
        let code = b"\xb8\x00\x11\x40\x00\x3d\x00\x00\x50\x00\x72\x03\x33\xc0\xc3\xc3";
        let parts = vec![(AT, code.to_vec(), Area::Program, true)];
        let w = Program(Plain { bits: 32, windows: true, parts }, vec![AT + 1]);
        let (_, why) = recover_moving(&w, AT, &MODULE, &Options::default()).unwrap();
        assert!(why.is_some())
    }
}
