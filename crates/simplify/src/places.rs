//! Which memory an instruction reads and writes, and who can see the stack frame of the function.

use crate::edit::{address, Addr, Root};
use crate::ranges::{Ranges, Span};
use crate::Settings;
use pretend_core::code::FxMap;
use pretend_ssa::abi::Conv;
use pretend_ssa::fold::{bits, signed};
use pretend_ssa::shape::Shape;
use pretend_ssa::{Bb, Call, Effects, End, Func, Mem, Op, Place as At, RegSet, Space, Spot, Val};
use std::collections::BTreeSet;

/// The stack frame of the function, and memory from [`Op::Alloc`]. An address of one is never in the
/// other, and each is private until one of its addresses leaves the function.
pub const FRAME: u8 = 1;
pub const AREA: u8 = 2;
const OWN: u8 = FRAME | AREA;
/// The value can also be an address of something else, like a pointer that is one of two. A place on the stack
/// that belongs to the caller is [`FRAME`] with this.
const ELSE: u8 = 4;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Place {
    pub space: Space,
    pub addr: Addr,
    pub size: i64,
    /// First and last byte that can be meant, relative to the root.
    pub span: Option<(i64, i64)>,
    /// What of the memory of the function the address comes from.
    pub own: u8,
    /// For an address without a root the value that it is counted from, and the first and last byte from there.
    pub near: Option<(Val, (i64, i64))>,
    /// Only read, in memory that keeps its value. No store is ever there.
    pub still: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum What {
    Load(Place, bool),
    Store(Place, bool, Val),
    /// Lanes of a place that a mask selects, and whether they are written.
    Some(Place, bool),
    Call(u32),
    Native(u32),
    Alloc,
    Release,
}

#[derive(Clone, Copy, Debug)]
pub struct Event {
    pub at: u32,
    pub v: Val,
    pub what: What,
    /// The own memory of which code outside of the function may know addresses.
    pub leaked: u8,
    /// Behind it a record of the function may be in the list of handlers. An exception can be raised anywhere, and the
    /// handler gets the address of the record.
    pub listed: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Hit {
    No,
    /// The same base, and the bytes overlap.
    Exact,
    May,
}

pub struct Places {
    pub s: Shape,
    pub events: Vec<Vec<Event>>,
    /// Places in the frame with a fixed distance, by the number of their eight bytes.
    pub fixed: Vec<FxMap<i64, Vec<u32>>>,
    /// The other events and all hard ones, stores to fixed places, and those of them that reach memory of the caller.
    pub other: Vec<Vec<u32>>,
    pub stores: Vec<Vec<u32>>,
    pub outer: Vec<Vec<u32>>,
    /// The own memory of which others may know addresses at the end of each block.
    pub known: Vec<u8>,
    /// The own memory that each value may be an address of.
    pub derived: Vec<u8>,
    /// Where the memory of the caller begins on the stack.
    pub top: i64,
}

/// Distance from a root beyond which an index says nothing.
const FAR: i64 = 1 << 24;
/// Distances between two places that are below this do not wrap around, also with 32 bits.
const NEAR: i64 = 1 << 30;

fn apart(a: (i64, i64), b: (i64, i64)) -> bool {
    a.1 < b.0 || b.1 < a.0
}

impl Place {
    fn of(f: &Func, space: Space, at: Val, size: u32, derived: u8, index: Option<(Root, Span)>, top: i64) -> Place {
        let mut addr = address(f, at);
        let size = size as i64;
        let more = if addr.var == Val::NONE { Some((0, 0)) } else { index.map(|i| i.1) };
        // a pointer of a loop is counted from what it walks through
        let walks = addr.root == Root::None;
        if let (true, Some((root, _))) = (walks, index) {
            addr.root = root
        }
        let span = more.filter(|_| addr.root != Root::None);
        let span = span.map(|m| (addr.off.saturating_add(m.0), addr.off.saturating_add(m.1 + size - 1)));
        // an index stays in the piece of memory that it starts from, so it does not lead from the frame to the caller,
        // but a pointer can start in one or the other
        let last = |(low, high): (i64, i64)| match addr.var {
            Val::NONE => high,
            _ if derived & ELSE != 0 => high,
            _ if walks => low,
            _ => low.max(addr.off),
        };
        // nor from data of the program into the frame, whatever it was calculated from
        let own = match (addr.root, span) {
            _ if space != Space::Flat => 0,
            (Root::Image | Root::Con, Some(_)) => 0,
            (Root::Stack, Some(s)) if last(s) >= top => derived & OWN | ELSE,
            (Root::Stack | Root::Area(_), Some(_)) => derived & OWN,
            _ => derived,
        };
        Place { space, addr, size, span, own, near: None, still: false }
    }

    /// The same place with what tells it apart from places with another address.
    fn known(self, f: &Func, set: &Settings) -> Place {
        Place { near: near(f, &self), still: self.is_still(f, set), ..self }
    }

    /// Whether all bytes that can be meant are in memory that keeps its value.
    fn is_still(&self, f: &Func, set: &Settings) -> bool {
        let Some((low, high)) = self.span.filter(|_| self.space == Space::Flat && self.is_data()) else {
            return false;
        };
        let (from, more) = (low as u64 & f.word().mask(), high.checked_sub(low).and_then(|n| u64::try_from(n).ok()));
        let within = |at: u64, size: u64| from >= at && more.is_some_and(|n| n < size && from - at < size - n);
        set.fixed.iter().any(|(at, b)| within(*at, b.len() as u64))
    }

    pub fn stack(off: i64, size: i64, top: i64) -> Place {
        let addr = Addr { root: Root::Stack, var: Val::NONE, off };
        let last = off.saturating_add(size - 1);
        let own = if last >= top { FRAME | ELSE } else { FRAME };
        Place { space: Space::Flat, addr, size, span: Some((off, last)), own, near: None, still: false }
    }

    pub fn is_fixed(&self) -> bool {
        self.is_in(FRAME)
            && (self.addr.root, self.addr.var) == (Root::Stack, Val::NONE)
            && self.addr.off.checked_add(self.size).is_some()
    }

    pub fn is_in(&self, own: u8) -> bool {
        self.own & own != 0
    }

    /// Whether it can be in memory that is not of the function.
    pub fn is_outside(&self) -> bool {
        self.own & OWN == 0 || self.own & ELSE != 0
    }

    /// Whether the list of handlers for exceptions starts there, at fs:[0] in code with 32 bits.
    pub fn is_list(&self, f: &Func) -> bool {
        let first = Addr { root: Root::Con, var: Val::NONE, off: 0 };
        f.bits == 32 && self.space == Space::Fs && self.addr == first
    }

    fn is_data(&self) -> bool {
        matches!(self.addr.root, Root::Image | Root::Con)
    }

    /// Whether it can be memory of others on the stack, and that of the function if others know its address.
    pub fn is_foreign(&self) -> bool {
        self.is_outside() && !self.is_data()
    }

    /// The bytes of the stack that can be meant if it cannot be anywhere else.
    pub fn on_stack(&self) -> Option<(i64, i64)> {
        self.span.filter(|_| self.only() == Some(Root::Stack))
    }

    /// Whether these are all bytes of a place with the same base.
    pub fn covers(&self, o: &Place) -> bool {
        let base = |p: &Place| (p.space, p.addr.root, p.addr.var);
        let from = o.addr.off.checked_sub(self.addr.off);
        base(self) == base(o) && from.is_some_and(|n| (0..=self.size - o.size).contains(&n))
    }

    /// Whether code outside of the function cannot reach it.
    pub fn is_hidden(&self, leaked: u8) -> bool {
        !self.is_outside() && self.own & leaked == 0
    }

    /// The one piece of memory that it can only be in. That of the caller on the stack belongs to the frame here.
    fn only(&self) -> Option<Root> {
        let own = if self.span.is_some() { self.own & OWN } else { self.own };
        match (self.addr.root, own) {
            (r @ Root::Stack, FRAME) | (r @ Root::Area(_), AREA) => Some(r),
            _ => None,
        }
    }

    pub fn hits(&self, o: &Place, leaked: u8) -> Hit {
        if self.still != o.still {
            return Hit::No;
        }
        // an address from outside can be one that left the function
        let returns = |a: &Place, b: &Place| a.space == Space::Flat && a.is_foreign() && b.own & OWN & leaked != 0;
        let data = |a: &Place, b: &Place| a.is_data() && !a.is_in(FRAME) && b.only() == Some(Root::Stack);
        let two = self.only().zip(o.only()).is_some_and(|(a, b)| a != b) || data(self, o) || data(o, self);
        let meet = self.own & o.own & OWN != 0 || self.is_outside() && o.is_outside();
        if two || !meet && !returns(self, o) && !returns(o, self) {
            return Hit::No;
        }
        let same = self.addr.root == o.addr.root;
        if self.space == o.space && same && self.addr.var == o.addr.var {
            let (a, b) = (self.addr.off, o.addr.off);
            return if a < b.saturating_add(o.size) && b < a.saturating_add(self.size) { Hit::Exact } else { Hit::No };
        }
        // different fields of one structure, or a field and an array in it
        if self.near.zip(o.near).is_some_and(|(a, b)| self.space == o.space && a.0 == b.0 && apart(a.1, b.1)) {
            return Hit::No;
        }
        match (self.span, o.span) {
            (Some(a), Some(b)) if self.space == o.space && same && apart(a, b) => Hit::No,
            _ => Hit::May,
        }
    }
}

/// The lowest and the highest number that an index can be.
fn reach(f: &Func, v: Val) -> Option<(i64, i64)> {
    let (i, b) = (f.inst(v), bits(f, v));
    let times = if i.op == Op::Mul { f.con(i.a[1]) } else { None };
    let product = times.and_then(|k| bits(f, i.a[0]).may().checked_mul(k));
    let most = product.map_or(b.may(), |n| n.min(b.may()));
    (most < FAR as u64).then_some((b.one as i64, most as i64))
}

/// What the address of a place without a root is counted from. With a small index the place stays in one part
/// of what is there.
fn near(f: &Func, p: &Place) -> Option<(Val, (i64, i64))> {
    if p.addr.root != Root::None {
        return None;
    }
    let (mut base, mut low, mut high) = (p.addr.var, p.addr.off, p.addr.off.checked_add(p.size - 1)?);
    if let (Op::Add, [a, b, _]) = (f.op(base), f.inst(base).a) {
        let index = reach(f, b).map(|r| (a, r)).or_else(|| reach(f, a).map(|r| (b, r)));
        if let Some((from, (least, most))) = index.map(|x| (address(f, x.0), x.1)).filter(|x| x.0.root == Root::None) {
            base = from.var;
            low = low.checked_add(from.off)?.checked_add(least)?;
            high = high.checked_add(from.off)?.checked_add(most)?
        }
    }
    (low > -NEAR && high < NEAR).then_some((base, (low, high)))
}

/// Bytes above the return address that callers on 64-bit Windows leave for a function.
const HOME: i64 = 0x20;

/// Whether the function keeps to the convention of 64-bit Windows. A register that it changes against the
/// convention is one of its results.
fn on_windows(f: &Func) -> bool {
    let all = Conv::Win64.keeps();
    let has = |at: Spot| !all.has(at) || f.abi.keeps.has(at) || f.abi.rets.iter().any(|p| p.at == at);
    f.bits == 64 && (0..16).all(|n| has(Spot::Reg(n)) && has(Spot::Vec(n)))
}

/// Whether these are all vector registers that functions on 64-bit Windows have to keep.
fn has_vectors(keeps: RegSet) -> bool {
    let all = Conv::Win64.keeps();
    (0..16).map(Spot::Vec).all(|at| !all.has(at) || keeps.has(at))
}

/// Whether a called function may use the place above its return address. One that is known better keeps more
/// registers than all of them have to, or fewer.
pub fn has_home(f: &Func, c: &Call) -> bool {
    f.bits == 64 && (has_vectors(c.abi.keeps) || on_windows(f))
}

/// The places above the return address that belong to the function. One that changes vector registers against the
/// convention has callers that know it, so nothing says that they leave a place.
pub fn given(f: &Func) -> Vec<(i64, i64)> {
    let word = f.word().bytes() as i64;
    let home = on_windows(f) && has_vectors(f.abi.keeps);
    let listed = f.abi.params.iter().filter_map(|p| match p.at {
        Spot::Stack(n) => Some((n as i64, n as i64 + (p.ty.bytes() as i64).max(word))),
        _ => None,
    });
    listed.chain(home.then_some((word, word + HOME))).collect()
}

/// The first byte on the stack that belongs to the caller. Arguments follow each other, so what is between them
/// is a place for one as well.
fn top(f: &Func) -> i64 {
    let word = f.word().bytes() as i64;
    let popped = if f.abi.loose { 0 } else { f.abi.pops as i64 };
    given(f).iter().map(|x| x.1).fold(word + popped, i64::max)
}

/// The part above its stack pointer that a called function owns.
fn area(f: &Func, c: &Call) -> (i64, i64) {
    let word = f.word().bytes() as i64;
    let home = if has_home(f, c) { HOME } else { 0 };
    let listed = c.abi.params.iter().filter_map(|p| match p.at {
        Spot::Stack(n) => Some(n as i64 - word + (p.ty.bytes() as i64).max(word)),
        _ => None,
    });
    (c.sp, c.sp.saturating_add(listed.max().unwrap_or(0).max(home)) - 1)
}

impl Event {
    /// Whether the event may write to a place.
    pub fn writes(&self, f: &Func, p: &Place, derived: &[u8], leaked: u8) -> Hit {
        if p.still {
            return Hit::No;
        }
        let leaked = leaked | self.leaked;
        let hidden = p.is_hidden(leaked);
        match self.what {
            What::Load(_, false) => Hit::No,
            // what comes after an access that has to keep its place may see new memory
            What::Load(..) => {
                if hidden {
                    Hit::No
                } else {
                    Hit::May
                }
            }
            What::Store(q, hard, _) => match q.hits(p, leaked) {
                Hit::Exact if !hard => Hit::Exact,
                Hit::No if !hard || hidden => Hit::No,
                _ => Hit::May,
            },
            What::Some(_, false) => Hit::No,
            What::Some(q, true) => match q.hits(p, leaked) {
                Hit::No => Hit::No,
                _ => Hit::May,
            },
            What::Call(c) => {
                let c = &f.calls[c as usize];
                // the callee overwrites what is below as well
                let own = p.is_in(FRAME) && p.span.is_none_or(|s| s.0 <= area(f, c).1);
                if own || c.effects.writes && !hidden {
                    Hit::May
                } else {
                    Hit::No
                }
            }
            What::Native(n) => {
                let e = f.natives[n as usize].effects;
                let given = f.natives[n as usize].args.iter().any(|a| derived[a.0 as usize] & p.own & OWN != 0);
                if e.writes && (!hidden || given) {
                    Hit::May
                } else {
                    Hit::No
                }
            }
            What::Alloc if p.addr.root == Root::Area(self.v) => Hit::Exact,
            What::Alloc | What::Release => Hit::No,
        }
    }

    /// What it does that is more than one access to a place.
    pub fn around(&self, f: &Func) -> Effects {
        match self.what {
            What::Load(_, true) | What::Store(_, true, _) => Effects::ALL,
            What::Call(c) => f.calls[c as usize].effects,
            What::Native(n) => f.natives[n as usize].effects,
            What::Alloc | What::Release => Effects { state: true, ..Effects::NONE },
            _ => Effects::NONE,
        }
    }

    /// Whether the event may read a place, or lets others do so.
    pub fn reads(&self, f: &Func, p: &Place, leaked: u8) -> bool {
        if self.listed && p.is_in(FRAME) {
            return true;
        }
        if let What::Load(q, false) | What::Some(q, false) = self.what {
            return q.hits(p, leaked | self.leaked) != Hit::No;
        }
        let x = self.around(f);
        x.reads || x.stops || x.state || matches!(self.what, What::Call(_)) && p.is_in(FRAME)
    }
}

impl Places {
    pub fn of(f: &Func, set: &Settings) -> Places {
        let s = Shape::of(f);
        let (index, top) = (indexes(f, &s, set), top(f));
        let (derived, holds) = derived(f, &s, &index, top);
        let n = f.blocks.len();
        let mut p = Places {
            events: vec![vec![]; n],
            fixed: vec![FxMap::default(); n],
            other: vec![vec![]; n],
            stores: vec![vec![]; n],
            outer: vec![vec![]; n],
            known: vec![0; n],
            derived,
            top,
            s,
        };
        // blocks that can come after the first address left the function
        let mut after = vec![0; n];
        let mut work: Vec<(Bb, u8)> = vec![];
        for b in &p.s.order {
            let out = f.block(*b).insts.iter().fold(0, |o, v| o | leaks(f, *v, &p.derived, holds, top));
            if out != 0 {
                work.extend(f.edges(*b).iter().map(|e| (e.to, out)))
            }
        }
        while let Some((b, out)) = work.pop() {
            let old = after[b.0 as usize];
            after[b.0 as usize] |= out;
            if old | out != old {
                work.extend(f.edges(b).iter().map(|e| (e.to, out)))
            }
        }
        for b in p.s.order.clone() {
            let k = b.0 as usize;
            let mut leaked = after[k];
            for (i, v) in f.block(b).insts.iter().enumerate() {
                leaked |= leaks(f, *v, &p.derived, holds, top);
                let place = |m: Mem| {
                    let (at, size) = (f.args(*v)[0], f.ty(*v).bytes());
                    let own = p.derived[at.0 as usize];
                    Place::of(f, m.space, at, size, own, index.get(v).copied(), top).known(f, set)
                };
                let written = |m: Mem| Place { still: false, ..place(m) };
                let what = match f.op(*v) {
                    Op::Load(m) => What::Load(place(m), m.hard),
                    Op::Store(m) => What::Store(written(m), m.hard, f.args(*v)[1]),
                    Op::LoadMask(m, _) if m.hard => What::Load(place(m), true),
                    Op::LoadMask(m, _) => What::Some(place(m), false),
                    // the third argument is not what is there afterwards, which a hard store never tells
                    Op::StoreMask(m, _) if m.hard => What::Store(written(m), true, f.args(*v)[2]),
                    Op::StoreMask(m, _) => What::Some(written(m), true),
                    Op::Call(c) => What::Call(c),
                    Op::Native(c) => What::Native(c),
                    Op::Alloc => What::Alloc,
                    Op::Release => What::Release,
                    _ => continue,
                };
                let number = p.events[k].len() as u32;
                match what {
                    // a hard access is one for all places, because others may change memory there
                    What::Load(q, false) | What::Store(q, false, _) | What::Some(q, _) if q.is_fixed() => {
                        for g in q.addr.off >> 3..=(q.addr.off + q.size - 1) >> 3 {
                            p.fixed[k].entry(g).or_default().push(number)
                        }
                        if matches!(what, What::Store(..) | What::Some(_, true)) {
                            p.stores[k].push(number);
                            if q.is_outside() {
                                p.outer[k].push(number)
                            }
                        }
                    }
                    _ => p.other[k].push(number),
                }
                p.events[k].push(Event { at: i as u32, v: *v, what, leaked, listed: false })
            }
            p.known[k] = leaked
        }
        p.note_records(f);
        p
    }

    /// Marks the events behind which a record of the function may be in the list of handlers. What the function puts
    /// back there is another one of its records if it loaded that while one was in the list.
    fn note_records(&mut self, f: &Func) {
        let Places { s, events, derived, .. } = self;
        let is_own = |v: Val| derived[v.0 as usize] & FRAME != 0;
        let is_put = |e: &Event| matches!(e.what, What::Store(q, _, v) if q.is_list(f) && is_own(v));
        if !events.iter().flatten().any(is_put) {
            return;
        }
        let (mut start, mut held) = (vec![false; f.blocks.len()], BTreeSet::new());
        let mut work = s.order.clone();
        while let Some(b) = work.pop() {
            let mut now = start[b.0 as usize];
            for e in &mut events[b.0 as usize] {
                match e.what {
                    What::Store(q, _, v) if q.is_list(f) => {
                        let is_first = matches!(f.op(v), Op::Load(m) if m.space == Space::Fs);
                        now = is_own(v) || if is_first { held.contains(&v) } else { !held.is_empty() }
                    }
                    What::Load(q, _) if now && q.is_list(f) && held.insert(e.v) => work.extend(&s.order),
                    _ => {}
                }
                e.listed = now
            }
            for e in f.edges(b) {
                if now && !std::mem::replace(&mut start[e.to.0 as usize], true) {
                    work.push(e.to)
                }
            }
        }
    }
}

/// How far the part of an address that varies can go, and from which root, for each access to memory.
fn indexes(f: &Func, s: &Shape, set: &Settings) -> FxMap<Val, (Root, Span)> {
    let mut all = FxMap::default();
    let mut ranges = None;
    for b in &s.order {
        for v in &f.block(*b).insts {
            if !matches!(f.op(*v), Op::Load(_) | Op::Store(_) | Op::LoadMask(..) | Op::StoreMask(..)) {
                continue;
            }
            let a = address(f, f.args(*v)[0]);
            let is_pointer = a.root == Root::None && f.op(a.var) == Op::Param;
            if a.var == Val::NONE || a.root == Root::None && !is_pointer {
                continue;
            }
            let r = ranges.get_or_insert_with(|| Ranges::of(f, s, Some(set)));
            let near = |x: &(Root, Span)| x.1 .0 > -FAR && x.1 .1 < FAR;
            let place =
                if is_pointer { r.pointer(f, s, a.var, *b) } else { r.span(f, s, a.var, *b).map(|x| (a.root, x)) };
            all.extend(place.filter(near).map(|x| (*v, x)))
        }
    }
    all
}

/// The own memory of which addresses are kept in own memory.
#[derive(Default)]
struct Kept {
    all: u8,
    /// Kept at a place that is not known.
    loose: u8,
    /// By the distance of each byte in the frame.
    bytes: FxMap<i64, u8>,
}

impl Kept {
    const MOST: i64 = 256;

    fn range(p: &Place) -> Option<std::ops::RangeInclusive<i64>> {
        let (low, high) = p.span.filter(|_| p.only() == Some(Root::Stack))?;
        (high - low < Kept::MOST).then_some(low..=high)
    }

    fn at(&self, p: &Place) -> u8 {
        match Kept::range(p) {
            Some(r) => r.fold(self.loose, |o, n| o | self.bytes.get(&n).copied().unwrap_or(0)),
            None => self.all,
        }
    }

    /// Whether that was new.
    fn add(&mut self, p: &Place, own: u8) -> bool {
        self.all |= own;
        let mut new = false;
        let mut add = |o: &mut u8| {
            new |= *o | own != *o;
            *o |= own
        };
        match Kept::range(p) {
            Some(r) => r.for_each(|n| add(self.bytes.entry(n).or_default())),
            None => add(&mut self.loose),
        }
        new
    }
}

/// Whether the result is an address of the same memory as the operand that is one.
pub fn keeps_place(f: &Func, v: Val) -> bool {
    let a = f.args(v);
    let k = || f.con(a[1]).map(|k| signed(k, f.ty(v)));
    match f.op(v) {
        Op::Add | Op::Zext => true,
        Op::Sub => false,
        Op::And => k().is_some_and(|k| (-0x1_0000..0).contains(&k)),
        Op::Or | Op::Xor => k().is_some_and(|k| (0..0x1000).contains(&k)),
        _ => false,
    }
}

/// The own memory that values are addresses of, and that of which the function keeps addresses there.
fn derived(f: &Func, s: &Shape, index: &FxMap<Val, (Root, Span)>, top: i64) -> (Vec<u8>, u8) {
    let (mut d, kept) = own(f, s, index, top);
    let mut left = s.order.iter().flat_map(|b| &f.block(*b).insts).any(|v| leaks(f, *v, &d, kept.all, top) != 0);
    let is_outside = |x: u8| x & OWN == 0 || x & ELSE != 0;
    // places of kept addresses where something else can be as well
    let mut other = Kept::default();
    loop {
        let mut changed = false;
        for b in &s.order {
            for v in &f.block(*b).insts {
                let k = v.0 as usize;
                let a = f.args(*v);
                let place = |m: Mem| {
                    Place::of(f, m.space, a[0], f.ty(*v).bytes(), d[a[0].0 as usize], index.get(v).copied(), top)
                };
                if let Op::Store(m) | Op::StoreMask(m, _) = f.op(*v) {
                    let (place, given) = (place(m), d[a[a.len() - 1].0 as usize]);
                    let new = kept.all != 0 && place.own & OWN != 0 && is_outside(given);
                    changed |= new && other.add(&place, ELSE);
                    if given & OWN != 0 && place.is_outside() && !left {
                        left = true;
                        changed = true
                    }
                    continue;
                }
                if d[k] & OWN == 0 || d[k] & ELSE != 0 {
                    continue;
                }
                let any = || a.iter().any(|a| d[a.0 as usize] & ELSE != 0);
                let is = match f.op(*v) {
                    Op::Alloc => false,
                    Op::Stack(_) => is_outer(f, *v, 1, top),
                    Op::Add => any() || is_outer(f, *v, 1, top),
                    Op::Load(m) => {
                        let place = place(m);
                        // what the caller left, or what others wrote
                        let given = place.span.is_none_or(|s| s.1 >= 0);
                        left || given || other.at(&place) != 0
                    }
                    Op::Select => a[1..].iter().any(|a| is_outside(d[a.0 as usize])),
                    Op::Sub => any() || d[a[1].0 as usize] & OWN != 0,
                    _ => any() || !keeps_place(f, *v),
                };
                if is {
                    d[k] |= ELSE;
                    changed = true
                }
            }
            for e in f.edges(*b) {
                for (p, a) in f.block(e.to).params.iter().zip(&e.args) {
                    let k = p.0 as usize;
                    if d[k] & OWN != 0 && d[k] & ELSE == 0 && is_outside(d[a.0 as usize]) && f.op(*a) != Op::Undef {
                        d[k] |= ELSE;
                        changed = true
                    }
                }
            }
        }
        if !changed {
            return (d, kept.all);
        }
    }
}

/// The own memory that each value can be an address of, whatever else it can be.
fn own(f: &Func, s: &Shape, index: &FxMap<Val, (Root, Span)>, top: i64) -> (Vec<u8>, Kept) {
    let mut d = vec![0; f.insts.len()];
    let mut kept = Kept::default();
    loop {
        let mut changed = false;
        for b in &s.order {
            for v in &f.block(*b).insts {
                let any = || f.args(*v).iter().fold(0, |o, a| o | d[a.0 as usize]);
                let place = |m: Mem| {
                    let at = f.args(*v)[0];
                    Place::of(f, m.space, at, f.ty(*v).bytes(), d[at.0 as usize], index.get(v).copied(), top)
                };
                let new = match f.op(*v) {
                    Op::Stack(_) => FRAME,
                    Op::Alloc => AREA,
                    Op::Load(m) | Op::LoadMask(m, _) if any() != 0 => kept.at(&place(m)),
                    Op::Get(_) => match f.op(f.args(*v)[0]) {
                        Op::Native(n) => f.natives[n as usize].args.iter().fold(0, |o, a| o | d[a.0 as usize]),
                        _ => 0,
                    },
                    Op::Store(m) | Op::StoreMask(m, _) => {
                        let a = f.args(*v);
                        let own = d[a[a.len() - 1].0 as usize];
                        changed |= own != 0 && d[a[0].0 as usize] != 0 && kept.add(&place(m), own);
                        0
                    }
                    op if op.is_pure() && !op.is_compare() => any(),
                    _ => 0,
                };
                changed |= d[v.0 as usize] | new != d[v.0 as usize];
                d[v.0 as usize] |= new
            }
            for e in f.edges(*b) {
                for (p, a) in f.block(e.to).params.iter().zip(&e.args) {
                    let new = d[a.0 as usize];
                    changed |= d[p.0 as usize] | new != d[p.0 as usize];
                    d[p.0 as usize] |= new
                }
            }
        }
        if !changed {
            return (d, kept);
        }
    }
}

/// Whether an address, or where its index starts, and the bytes from there on reach memory of the caller on the stack.
fn is_outer(f: &Func, v: Val, size: u32, top: i64) -> bool {
    let a = address(f, v);
    a.root == Root::Stack && a.off.saturating_add(size as i64) > top
}

/// The own memory of which an address leaves the function here.
fn leaks(f: &Func, v: Val, derived: &[u8], holds: u8, top: i64) -> u8 {
    let of = |v: Val| derived[v.0 as usize] & OWN;
    let a = f.args(v);
    let any = || a.iter().fold(0, |o, a| o | of(*a));
    match f.op(v) {
        Op::Store(m) | Op::StoreMask(m, _) => {
            let (to, kept) = (a[0], of(a[a.len() - 1]));
            let outside = of(to) == 0 || derived[to.0 as usize] & ELSE != 0;
            let out = if kept != 0 && (outside || is_outer(f, to, f.ty(v).bytes(), top)) { kept } else { 0 };
            out | if m.space == Space::Flat { 0 } else { of(a[0]) }
        }
        // what is known of one place tells the addresses that are kept there
        Op::Call(c) if any() != 0 || f.calls[c as usize].abi.more => any() | holds,
        Op::Native(n) => {
            let n = &f.natives[n as usize];
            let given = |p: &At| !matches!(p, At::Address(_));
            let passed = n.ins.iter().zip(a).filter(|x| given(x.0)).fold(0, |o, x| o | of(*x.1));
            (if n.effects.state { passed } else { 0 }) | if n.effects.reads && any() != 0 { holds } else { 0 }
        }
        _ => 0,
    }
}

/// The own memory of which the end of a block passes addresses on.
pub fn ends_open(f: &Func, b: Bb, derived: &[u8]) -> u8 {
    match &f.block(b).end {
        End::Lost(..) | End::Open => FRAME | AREA,
        End::Tail(c) => f.calls[*c as usize].args.iter().fold(0, |o, a| o | derived[a.0 as usize] & OWN),
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use crate::{simplify, Settings};
    use pretend_ssa::{random, text};

    fn after(body: &str) -> String {
        let f = text::parse(&format!("func 0x401000 32 f\nabi () -> (rax: i32) keeps e8 0\nb0()\n{body}")).unwrap();
        let mut g = f.clone();
        simplify(&mut g, &Settings::default()).unwrap();
        for input in 0..40 {
            random::same(&f, &g, input).unwrap();
        }
        text::print(&g)
    }

    #[test]
    fn an_argument_is_no_address_of_the_frame() {
        let t = after(
            "  v0: i32 = stack -0x8
  v1: i32 = stack 0x0
  v2: i32 = store v0 v1
  v3: i32 = stack 0x4
  v4: i32 = load v3
  v5: i8 = load v4
  v6: i32 = zext v5
  ret v6
",
        );
        assert!(!t.contains("store"), "{t}")
    }

    /// Others find the address where the caller can read it. A called function on Windows owns the place above its
    /// return address also if it changes a register that it should keep.
    #[test]
    fn a_called_function_changes_what_it_can_reach() {
        let win = "keeps f0e8 ffc0";
        let shared = format!(
            "  v2: i64 = stack -0x20
  v3: i64 = stack 0x40
  v4: i64 = store v3 v2
  v5: i64 = store v2 v0
  v6 = call code 0x140002000 sp -0x48 (rcx: v1) -> () {win} reads writes
  v7: i64 = load v2
  ret v7
"
        );
        let home = "  v2: i64 = stack -0x40
  v3: i64 = store v2 v0
  v4 = call code 0x140002000 sp -0x48 (rcx: v1) -> () keeps f0e8 ff80 reads writes
  v5: i64 = load v2
  ret v5
";
        for body in [&shared[..], home] {
            let abi = format!("abi (rcx: i64, rdx: i64) -> (rax: i64) {win}");
            let f = text::parse(&format!("func 0x140001000 64 f\n{abi}\nb0(v0: i64, v1: i64)\n{body}")).unwrap();
            let mut g = f.clone();
            simplify(&mut g, &Settings::default()).unwrap();
            for input in 0..20 {
                random::same(&f, &g, input).unwrap();
            }
            let t = text::print(&g);
            assert!(t.contains(" = load "), "{t}")
        }
    }

    /// A pointer walks from -0x26 to -0x14 while addresses of the frame are kept in it and next to it.
    #[test]
    fn a_pointer_reads_only_what_it_walks_through() {
        let walk = |kept: &str, last: &str| {
            after(&format!(
                "  v0: i32 = stack -0x26
  v1: i32 = stack -0x14
  v2: i32 = stack {kept}
  v3: i32 = stack 0x0
  v4: i32 = store v2 v3
  v5: i32 = con 0x0
  jump b1(v0, v5)
b1(v6: i32, v7: i32)
  v8: i8 = load v6
  v9: i32 = zext v8
  v10: i32 = add v7 v9
  v11: i32 = con 0x1
  v12: i32 = add v6 v11
  v13: i1 = eq v12 v1
  if v13 b2() b1(v12, v10)
b2()
  {last}
"
            ))
        };
        let sum = "ret v10";
        for (kept, stays) in [("-0x40", false), ("-0x10", false), ("-0x14", false), ("-0x15", true), ("-0x26", true)] {
            assert_eq!(walk(kept, sum).contains("store"), stays, "{kept}: {}", walk(kept, sum))
        }
        // the address is read again and leads to another place
        let t = walk("-0x40", "v14: i32 = load v2\n  v15: i32 = load v14\n  v16: i32 = add v15 v10\n  ret v16");
        assert!(!t.contains("store") && t.contains("stack 0x0"), "{t}")
    }

    #[test]
    fn a_kept_address_is_found_again() {
        let t = after(
            "  v0: i32 = stack -0x10
  v1: i32 = con 0x7
  v2: i32 = store v0 v1
  v3: i32 = stack -0xc
  v4: i32 = store v3 v0
  v5: i32 = stack -0x8
  v6: i32 = store v5 v0
  v7: i32 = stack 0x4
  v8: i32 = load v7
  v9: i32 = con 0x4
  v10: i32 = and v8 v9
  v11: i32 = add v3 v10
  v12: i32 = load v11
  v13: i32 = load v12
  ret v13
",
        );
        assert!(t.contains("con 0x7"), "{t}")
    }

    /// Pointers that lead into the frame, into new memory, or to where the caller says.
    #[test]
    fn a_pointer_that_can_lead_outside_is_not_only_own() {
        // v0 comes from outside, v2 is own, and v3 is the bit that decides
        let start = "b0(v0: i64, v1: i64)
  v2: i64 = stack -0x20
  v3: i64 = con 0x1
  v4: i64 = and v1 v3
  v5: i1 = eq v4 v3
  v6: i64 = load v0
  v7: i64 = store v2 v1
";
        let end = "  v90: i64 = load v0
  v91: i64 = sub v90 v6
  v92: i64 = load v2
  v93: i64 = add v91 v92
  ret v93
";
        let joined = "  if v5 b1(v2) b1(v0)
b1(v8: i64)
  v9: i64 = store v8 v3
";
        let masked = "  v8: i64 = con 0x0
  v9: i64 = con 0xffffffffffffffff
  v10: i64 = sub v8 v4
  v11: i64 = and v2 v10
  v12: i64 = xor v10 v9
  v13: i64 = and v0 v12
  v14: i64 = or v11 v13
  v15: i64 = store v14 v3
";
        let kept = "  v8: i64 = stack -0x30
  v9: i64 = store v8 v2
  v10: i64 = stack -0x28
  v11: i64 = store v10 v0
  v12: i64 = con 0x8
  v13: i64 = and v1 v12
  v14: i64 = add v8 v13
  v15: i64 = load v14
  v16: i64 = store v15 v3
";
        // each byte goes to where it comes from plus the distance of both places
        let copied = "  v8: i64 = sub v0 v2
  v9: i64 = con 0x7
  v10: i64 = and v1 v9
  jump b1(v2, v10)
b1(v11: i64, v12: i64)
  v13: i8 = load v11
  v14: i64 = add v11 v8
  v15: i8 = store v14 v13
  v16: i64 = add v11 v3
  v17: i64 = con 0xffffffffffffffff
  v18: i64 = add v12 v17
  v19: i64 = con 0x0
  v20: i1 = eq v12 v19
  if v20 b2() b1(v16, v18)
b2()
";
        let areas = "  v8: i64 = con 0x10
  v9: i64 = alloc v8
  if v5 b1(v9) b1(v0)
b1(v10: i64)
  v11: i64 = store v10 v3
";
        for (name, body) in
            [("joined", joined), ("masked", masked), ("kept", kept), ("copied", copied), ("areas", areas)]
        {
            let head = "func 0x140001000 64 f\nabi (rcx: i64, rdx: i64) -> (rax: i64) keeps f0e8 ffc0\n";
            let last = if name == "areas" { "  ret v4\n" } else { end };
            let f = text::parse(&format!("{head}{start}{body}{last}")).unwrap();
            let mut g = f.clone();
            simplify(&mut g, &Settings::default()).unwrap();
            for input in 0..60 {
                assert_eq!(random::same(&f, &g, input), Ok(true), "{name} {input}\n{}", text::print(&g))
            }
        }
    }
}
