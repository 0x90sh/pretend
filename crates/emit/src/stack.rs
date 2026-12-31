//! What a function uses of its stack, and where that ends up in the new frame.

use crate::mach::{Addr, Base};
use iced_x86::{Decoder, DecoderOptions};
use pretend_ssa::{Call, End, Func, Level, Op, Place, Spot, Ty, Val};

/// The stack that the original code used below the return address.
#[derive(Clone, Debug, Default)]
pub struct Stack {
    /// A callee finds arguments that the function stored on its own, so that every call needs the
    /// stack pointer that the original code had there.
    pub exact: bool,
    /// Nothing may move, because the original code goes on with this stack or because an address in it
    /// is used as a value, which can be compared with one above the return address.
    pub pinned: bool,
    /// As `exact`, but the calls get a copy of these arguments, because the registers that the new
    /// code saves have to be below the stack that stays, or because other memory is there.
    pub copies: bool,
    /// The function takes memory whose size is only known when it runs.
    pub grows: bool,
    /// Whether a call may leave the stack pointer anywhere.
    pub loose: bool,
    /// What the stack pointer has to be a multiple of at calls, if it is more than the system asks for.
    pub even: i64,
    /// What the function stores on its own stack, without overlaps.
    stored: Vec<(i64, i64)>,
    /// The stack pointer changes for some of the calls.
    pub moves: bool,
    /// The lowest stack pointer of a call.
    lowest: i64,
    /// Areas with a fixed order inside, the highest one first.
    areas: Vec<(i64, i64)>,
    /// Calls whose function gets addresses from both sides of the return address.
    both: Vec<u64>,
}

/// A call in a function without a frame that leaves nothing on the stack for the callee, which is
/// right with every stack pointer below what is in use.
fn is_bare(c: &Call) -> bool {
    c.sp == 0 && !c.abi.params.iter().chain(&c.abi.rets).any(|p| matches!(p.at, Spot::Stack(_)))
}

impl Stack {
    pub fn of(f: &Func, order: &[pretend_ssa::Bb], live: &[bool], windows: bool) -> Stack {
        let word = f.bits as i64 / 8;
        let home = if windows && f.bits == 64 { 32 } else { 0 };
        let slot = |v: Val| match f.op(v) {
            Op::Stack(n) if is_near(n) => Some(n),
            _ => None,
        };
        let mut s = Stack::default();
        let (mut used, mut stored, mut loaded, mut open) = (vec![], vec![], vec![], vec![]);
        let mut calls = vec![];
        // for each call what it gets, and addresses in memory with the place that they are stored at
        let (mut gets, mut puts) = (vec![], vec![]);
        let own = |v: Val| slot(v).is_some_and(|n| n < 0);
        let (mut bent, mut seen) = (false, false);
        // what another function gets, or finds in memory, are the addresses of single objects, but the
        // one that a frame register holds leads to both sides, and an object can end at the return address
        let places = places(f, order, live, &slot, word);
        let is_place = |v: Val| places[v.0 as usize] != 0;
        let (mut given, mut kept) = (0, 0);
        let all = |list: &[Val]| list.iter().fold(0, |n, v| n | places[v.0 as usize]);
        for b in order {
            let x = f.block(*b);
            match &x.end {
                End::If(v, ..) | End::Switch(v, ..) => seen |= is_place(*v),
                End::Ret(list) => given |= all(list),
                _ => {}
            }
            bent |= x.end.edges().iter().flat_map(|e| &e.args).any(|v| own(*v));
            for v in x.insts.iter().filter(|v| live[v.0 as usize]) {
                bent |= is_bent(f, *v, &own) || is_lowered(f, *v, &|v| slot(v).is_some());
                match f.op(*v) {
                    Op::Call(_) => given |= all(f.args(*v)),
                    Op::Store(_) | Op::StoreMask(..) => kept |= all(&f.args(*v)[1..]),
                    _ => seen |= !is_moved(f, *v) && is_value(f, *v, &is_place),
                }
                let i = f.inst(*v);
                let size = i.ty.bytes() as i64;
                match i.op {
                    // code that aligns its stack goes down by what the mask removes
                    Op::And => used.extend(slot(i.a[0]).zip(mask(f, i.a[1], i.ty)).map(|(n, k)| (n - k, 0))),
                    Op::Load(_) => loaded.extend(slot(i.a[0]).map(|n| (n, n + size))),
                    Op::Store(_) => {
                        puts.push((slot(i.a[0]), places[i.a[1].0 as usize]));
                        stored.extend(slot(i.a[0]).map(|n| (n, n + size)));
                        open.extend(slot(i.a[1]))
                    }
                    _ => open.extend(f.args(*v).iter().filter_map(|v| slot(*v))),
                }
                match i.op {
                    Op::Call(n) => {
                        let c = &f.calls[n as usize];
                        gets.push((i.from, all(f.args(*v)), c.abi.more.then_some(c.sp.saturating_add(home))));
                        calls.push(c)
                    }
                    Op::Alloc => s.grows = true,
                    _ => {}
                }
            }
            x.end.each(|v| open.extend(slot(v)));
            match &x.end {
                End::Tail(c) => {
                    let args = &f.calls[*c as usize].args;
                    open.extend(args.iter().filter_map(|v| slot(*v)));
                    given |= all(args);
                    gets.push((x.from, all(args), None))
                }
                End::Lost(_, all) => {
                    s.pinned = true;
                    let sp = all.iter().find(|x| x.0 == Spot::Reg(4)).and_then(|x| slot(x.1));
                    used.extend(sp.map(|n| (n - word, n)))
                }
                _ => {}
            }
        }
        s.exact = calls.iter().any(|c| {
            let from = c.sp.saturating_add(home);
            let is_read = |x: &(i64, i64)| {
                loaded.iter().any(|l: &(i64, i64)| l.0 < x.1 && x.0 < l.1) || open.iter().any(|n| *n <= x.0)
            };
            // without the first of the arguments there is no other one either
            stored.iter().any(|x| x.0 < 0 && (c.abi.more && x.0 >= from || x.0 == from && !is_read(x)))
        });
        s.exact &= calls.iter().all(|c| c.sp < 0 && is_near(c.sp) || is_bare(c));
        let goes_on = s.pinned;
        s.pinned |= seen || (given | kept) & EDGE != 0 || kept == OWN | ABOVE;
        s.pinned |= stored.iter().chain(&loaded).any(|x| x.0 < 0 && x.1 > 0);
        s.loose = f.bits == 32 && calls.iter().any(|c| c.abi.loose);
        s.copies = s.exact && (s.pinned || s.grows);
        s.exact &= !s.copies;
        // the original stack pointer has no constant distance there, because the code aligned it, which
        // compilers do for vectors among the arguments
        let on_stack = |c: &&&Call| c.abi.params.iter().any(|p| matches!(p.at, Spot::Stack(_)));
        if !goes_on && calls.iter().filter(on_stack).any(|c| c.sp == 0) {
            let most = match f.level {
                Level::Avx512 => 64,
                Level::Avx | Level::Avx2 => 32,
                _ => 16,
            };
            if !s.grows || most > 16 {
                s.even = if most > 16 && !windows || f.bits == 32 && windows { most } else { 0 };
                s.grows |= s.even > 0
            }
        }
        // an object goes upward from an address that is known elsewhere
        let lowest = |own: bool| open.iter().copied().filter(|n| (*n < 0) == own).min().unwrap_or(i64::MAX);
        let (low, high) = (lowest(true), lowest(false));
        let (known, puts): (Vec<_>, Vec<_>) = puts
            .into_iter()
            .filter(|x: &(Option<i64>, u8)| x.1 != 0)
            .partition(|x| x.0.is_none_or(|at| at >= if at < 0 { low } else { high }));
        let known = known.iter().fold(0, |n, x| n | x.1);
        for (from, direct, args) in gets.iter().filter(|x| x.1 != 0) {
            let is_arg = |at: i64| args.is_some_and(|a| (a..a + 16 * word).contains(&at));
            let found = puts.iter().filter(|x| x.0.is_some_and(is_arg)).fold(known, |n, x| n | x.1);
            if (direct | found) & (OWN | ABOVE) == OWN | ABOVE {
                s.both.push(*from)
            }
        }
        s.stored = union(&stored);
        used.extend(stored);
        used.extend(loaded);
        if s.exact {
            for c in calls.iter().filter(|c| c.sp < 0) {
                used.push((c.sp, (c.sp + home.max(word)).min(0)));
                for p in c.abi.params.iter().chain(&c.abi.rets) {
                    if let Spot::Stack(n) = p.at {
                        let at = c.sp + n as i64 - word;
                        used.push((at, at + p.ty.bytes() as i64))
                    }
                }
            }
            s.lowest = calls.iter().map(|c| c.sp).min().unwrap_or(0);
            if calls.iter().any(|c| is_bare(c)) {
                let open = open.iter().map(|n| (*n, 0));
                s.lowest = used.iter().copied().chain(open).fold(s.lowest, |n, x| n.min(x.0)) / word * word - home;
                used.push((s.lowest, s.lowest + home.max(word)))
            }
        }
        // nothing is known about the size of an object whose address is calculated with
        used.extend(open.iter().filter(|n| **n < 0).map(|n| (*n, 0)));
        if bent {
            // a function without calls may also use what is below its stack pointer
            let red = if f.bits == 64 && !windows && calls.is_empty() { 128 } else { 0 };
            used.push((f.low - red, 0))
        }
        used.retain(|x| x.0 < 0);
        used.sort_unstable_by_key(|x| (-x.1, x.0));
        let whole = s.exact || s.pinned || open.iter().any(|n| *n < 0);
        for (from, to) in used {
            match s.areas.last_mut() {
                Some(a) if whole || to + 16 > a.0 => a.0 = a.0.min(from),
                _ => s.areas.push((from, to)),
            }
        }
        s.pinned &= goes_on || !s.areas.is_empty();
        let bottom = s.areas.last().map_or(0, |a| a.0).min(s.lowest);
        s.moves = s.exact && calls.iter().filter_map(|c| s.sp(c)).any(|n| n != bottom || (n - word) % 16 != 0);
        s
    }

    /// The stack pointer of the original code at a call, if the new one needs it there too.
    pub fn sp(&self, c: &Call) -> Option<i64> {
        self.exact.then_some(if is_bare(c) { self.lowest } else { c.sp })
    }

    /// What is not certain about the new places of the stack.
    pub fn notes(&self, f: &Frame) -> Vec<String> {
        if f.areas.iter().all(|a| a.1 == 0) {
            return vec![];
        }
        let what =
            "gets addresses of a local and of an argument, the distance between them is another one in the new code";
        self.both.iter().map(|at| format!("the function called at {at:#x} {what}")).collect()
    }

    /// Distances of the words that a callee may take as arguments from the stack pointer of the call,
    /// other than those that the call names.
    pub fn passed(&self, sp: i64, home: i64, word: i64, named: &dyn Fn(i64) -> bool) -> Vec<i64> {
        if !self.copies {
            return vec![];
        }
        let is_stored = |n: i64| {
            let i = self.stored.partition_point(|x| x.1 <= n);
            self.stored.get(i).is_some_and(|x| x.0 < n + word)
        };
        // a run of stores that is longer than this is no list of arguments
        let all = (0..16).map(|k| home + k * word);
        all.take_while(|n| named(*n) || sp + n + word <= 0 && is_stored(sp + n)).filter(|n| !named(*n)).collect()
    }

    pub fn slot(n: i64) -> Addr {
        Addr::of(if n < 0 { Base::Own } else { Base::Above }, n)
    }
}

const OWN: u8 = 1;
const ABOVE: u8 = 2;
/// The return address, or the word below it.
const EDGE: u8 = 4;

/// For every value which addresses of the stack it can be, if it is one of them unchanged.
fn places(f: &Func, order: &[pretend_ssa::Bb], live: &[bool], slot: &dyn Fn(Val) -> Option<i64>, word: i64) -> Vec<u8> {
    let mut places = vec![0; f.insts.len()];
    for v in order.iter().flat_map(|b| &f.block(*b).insts).filter(|v| live[v.0 as usize]) {
        if let Some(n) = slot(*v) {
            places[v.0 as usize] = if n < 0 { OWN } else { ABOVE } | if (-word..=0).contains(&n) { EDGE } else { 0 }
        }
    }
    loop {
        let mut more = false;
        let mut add = |from: Val, to: Val| {
            let new = places[from.0 as usize] & !places[to.0 as usize];
            places[to.0 as usize] |= new;
            more |= new != 0
        };
        for x in order.iter().map(|b| f.block(*b)) {
            for v in x.insts.iter().filter(|v| live[v.0 as usize] && f.op(**v) == Op::Select) {
                f.args(*v)[1..].iter().for_each(|a| add(*a, *v))
            }
            for e in x.end.edges() {
                e.args.iter().zip(&f.block(e.to).params).for_each(|(a, p)| add(*a, *p))
            }
        }
        if !more {
            return places;
        }
    }
}

/// Whether an address stays what it is here, or is only compared with a number.
fn is_moved(f: &Func, v: Val) -> bool {
    match f.op(v) {
        Op::Select => true,
        Op::Eq | Op::Ne => f.args(v).iter().any(|v| matches!(f.op(*v), Op::Con(_))),
        _ => false,
    }
}

/// Whether an address of the own stack goes into something that can move it by an unknown distance.
fn is_bent(f: &Func, v: Val, own: &dyn Fn(Val) -> bool) -> bool {
    // a comparison gives no address
    !matches!(f.op(v), Op::Call(_)) && f.inst(v).ty != Ty::I1 && is_value(f, v, own)
}

/// Whether an address of the stack is used for more than a load or store right there.
fn is_value(f: &Func, v: Val, slot: &dyn Fn(Val) -> bool) -> bool {
    let is = |v: &Val| slot(*v);
    let a = f.args(v);
    match f.op(v) {
        Op::Load(_) | Op::LoadMask(..) => false,
        // it may be loaded again
        Op::Store(_) | Op::StoreMask(..) => a[1..].iter().any(is),
        Op::Native(n) => {
            let n = &f.natives[n as usize];
            let vector = || Decoder::with_ip(f.bits, &n.code, n.at, DecoderOptions::NONE).decode().is_vsib();
            n.ins.iter().zip(a).any(|(p, v)| is(v) && (!matches!(p, Place::Address(_)) || vector()))
        }
        _ => a.iter().any(is),
    }
}

/// The most that `and` with this constant makes an address lower, if it only aligns it.
fn mask(f: &Func, k: Val, ty: Ty) -> Option<i64> {
    let k = !f.con(k)? & ty.mask();
    (k.wrapping_add(1).is_power_of_two() && k < MOST as u64).then_some(k as i64)
}

/// Whether the result can be a lower address than that of the stack that goes into it.
fn is_lowered(f: &Func, v: Val, slot: &dyn Fn(Val) -> bool) -> bool {
    matches!(f.op(v), Op::And | Op::Sub) && f.args(v).first().is_some_and(|v| slot(*v))
}

/// Whether something can be at this distance from the stack pointer. Everything else is a number that
/// was mixed with an address.
pub fn is_near(n: i64) -> bool {
    n.unsigned_abs() < MOST as u64
}

/// The areas sorted and without overlaps.
fn union(all: &[(i64, i64)]) -> Vec<(i64, i64)> {
    let mut all = all.to_vec();
    all.sort_unstable();
    let mut out: Vec<(i64, i64)> = vec![];
    for x in all {
        match out.last_mut() {
            Some(l) if x.0 <= l.1 => l.1 = l.1.max(x.1),
            _ => out.push(x),
        }
    }
    out
}

/// What the function needs besides its own stack.
#[derive(Clone, Debug, Default)]
pub struct Needs {
    pub bits: u32,
    pub windows: bool,
    pub saved: Vec<u8>,
    pub vectors: Vec<u8>,
    pub spills: usize,
    /// Bytes for vectors that are taken apart, and places for numbers with 80 bits.
    pub temp: i64,
    pub tens: u32,
    /// Bytes for the arguments of calls.
    pub out: i64,
    pub calls: bool,
    /// Register that keeps the stack pointer after the prologue.
    pub pointer: Option<u8>,
}

/// The new frame. All places are distances from the stack pointer at the entry.
#[derive(Clone, Debug, Default)]
pub struct Frame {
    pub pushes: Vec<u8>,
    /// Registers that are saved with moves.
    pub moved: Vec<(u8, i64)>,
    pub vectors: Vec<(u8, i64)>,
    pub spills: i64,
    pub temp: i64,
    pub tens: i64,
    pub pointer: Option<u8>,
    /// The stack pointer moves in the middle of the function, so that everything is found through
    /// `pointer`.
    pub grows: bool,
    /// As in [`Stack`].
    pub even: i64,
    /// Bytes for the arguments of calls, which are always at the end of the stack.
    pub out: i64,
    /// Bytes from the entry to the stack pointer after the prologue.
    pub size: i64,
    /// Areas of the original stack and how far down they moved.
    areas: Vec<(i64, i64)>,
}

/// More than this is a mistake and not a stack.
const MOST: i64 = 1 << 24;

impl Frame {
    pub fn of(s: &Stack, n: &Needs) -> Result<Frame, String> {
        let word = n.bits as i64 / 8;
        // new memory begins above the arguments of calls and has to be aligned
        let out = if s.grows { n.out + 15 & !15 } else { n.out };
        let mut f = Frame { pointer: n.pointer, grows: s.grows, even: s.even, out, ..Frame::default() };
        // the stack pointer is a multiple of 16 before the call that leads here
        let even = |at: i64| (at - word).div_euclid(16) * 16 + word;
        let mut at = 0;
        if s.pinned {
            at = s.areas.last().map_or(0, |a| a.0).div_euclid(word) * word;
            for r in &n.saved {
                at -= word;
                f.moved.push((*r, at))
            }
        } else {
            f.pushes = n.saved.clone();
            at -= word * n.saved.len() as i64
        }
        if !n.vectors.is_empty() {
            at = even(at);
            for r in &n.vectors {
                at -= 16;
                f.vectors.push((*r, at))
            }
        }
        at -= n.spills as i64 * word;
        f.spills = at;
        if n.temp > 0 {
            at = even(at) - (n.temp + 15 & !15);
            f.temp = at
        }
        if n.tens > 0 {
            at = even(at) - 16 * n.tens as i64;
            f.tens = at
        }
        for (from, to) in &s.areas {
            let down = if s.pinned { 0 } else { (to - at + 15).div_euclid(16) * 16 };
            f.areas.push((*from, down));
            at = at.min(from - down)
        }
        if s.exact {
            at = at.min(s.lowest - f.areas.last().map_or(0, |a| a.1))
        } else {
            at -= out
        }
        at = at.div_euclid(word) * word;
        if (n.calls || s.grows) && (n.bits == 64 || !n.windows) || !n.vectors.is_empty() {
            at = even(at)
        }
        if at < -MOST {
            return Err(format!("the function uses {:#x} bytes of stack", -at));
        }
        f.size = -at;
        Ok(f)
    }

    /// The new place of something on the original stack.
    pub fn place(&self, n: i64) -> i64 {
        let area = self.areas.iter().find(|a| n >= a.0).or(self.areas.last());
        n - area.map_or(0, |a| a.1)
    }
}
