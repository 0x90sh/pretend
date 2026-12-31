//! Replays a range and keeps a formula for everything that depends on input, and a condition for
//! every place where the program tested it. An operation without a formula yields its value from
//! this run, which is counted, and every formula is checked against the value the engine really has.

use crate::dag::{ones, Dag, F, N};
use crate::labels::{self, args_of, env_of, rearranged, shift, wanted, From, Kept, Source, TEMPORARY, VECTORS};
use crate::origin::{answer, has_system, is_call};
use pretend_core::arch::uses::{self, How, Piece, Spot};
use pretend_core::arch::{Arch, WIDE};
use pretend_core::code::{Block, FxMap};
use pretend_core::cpu::{flags_of, reg, Fk, Seen, ALL, V};
use pretend_core::help::wide_places;
use pretend_core::interp::Observer;
use pretend_core::ir::{arg, Help, Op, Out, Pure, Term, K};
use pretend_core::shade::{Regset, Shades, FLAGS};
use pretend_core::vec::wide::{self, Own};
use pretend_core::vec::VOp;
use pretend_core::{Cpu, Regs};
use pretend_os::event::What;
use pretend_os::machine::{Flow, Place, Watcher};
use pretend_os::Machine;
use std::collections::{BTreeMap, HashMap};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Way,
    /// Otherwise the program breaks: a division by 0, an address past the end.
    Sound,
    /// A limit of the analysis: an address or a count that stays as it was in this run.
    Kept,
}

#[derive(Clone, Copy, Debug)]
pub struct Cond {
    pub n: N,
    pub kind: Kind,
    pub pc: u64,
    pub other: u64,
    pub went: u64,
    pub goes: N,
}

#[derive(Clone, Copy, PartialEq)]
enum Flags {
    Plain,
    Of {
        k: Fk,
        a: N,
        b: N,
        r: N,
    },
    /// One bit each, in the order C P A Z S O.
    Bits([N; 6]),
}

const PLACES: [u8; 6] = [0, 2, 4, 6, 7, 11];
const C: usize = 0;
const P: usize = 1;
const A: usize = 2;
const Z: usize = 3;
const S: usize = 4;
const O: usize = 5;

#[derive(Clone)]
struct State {
    r: [N; reg::COUNT],
    v: [[N; 32]; reg::HALVES],
    flags: Flags,
    aside: BTreeMap<u8, [N; 8]>,
}

impl Default for State {
    fn default() -> Self {
        State { r: [0; reg::COUNT], v: [[0; 32]; reg::HALVES], flags: Flags::Plain, aside: BTreeMap::new() }
    }
}

#[derive(Default, Clone, Copy)]
struct Before {
    a: u64,
    b: u64,
    c: u64,
    d: u64,
    rax: u64,
    rdx: u64,
    flags: [u64; 4],
    v: [V; 3],
}

/// Written by the program, but independent of input.
const OWN: N = N::MAX;
const MOST_ENTRIES: u64 = 4096;
const MOST_MIXED: u64 = 256;

pub struct Follower {
    pub dag: Dag,
    from: Vec<From>,
    pub inputs: Vec<(Source, N)>,
    known: HashMap<Source, u32>,
    pub conds: Vec<Cond>,
    had: FxMap<N, ()>,
    bounds: FxMap<N, u64>,
    now: State,
    others: HashMap<u32, State>,
    tid: u32,
    shades: Box<Shades>,
    kept: Kept,
    live_r: u64,
    live_v: u128,
    old: Before,
    whole: Option<(Op, Box<Regs>)>,
    /// The parts of an operation with 512 bits, each with the values of its sources.
    halves: Option<[(Op, [V; 3]); 2]>,
    asked: Option<(Box<Regs>, bool)>,
    moves: HashMap<(u16, i64, u8), Option<[u8; 32]>>,
    pc: u64,
    windows: bool,
    pub taken: BTreeMap<u64, u64>,
    pub last: Option<Cond>,
    pub full: bool,
    pub path: Option<Box<path::Path>>,
    pub free: Option<Box<free::Free>>,
}

impl Follower {
    pub fn new(from: Vec<From>, m: &mut Machine) -> Follower {
        let mut f = Follower::bare(from);
        (f.tid, f.windows) = (m.tid(), matches!(m.sys.os, pretend_os::Os::Windows(_)));
        f.shades.process(m.pid());
        for x in f.from.clone() {
            let (x, part) = x.parted();
            match x {
                From::Args(which) => {
                    for (i, w) in args_of(m).into_iter().enumerate() {
                        if which.map_or(i > 0, |w| w as usize == i) {
                            // Windows has two bytes per character, and the upper one stays
                            let w = w.only(part, f.windows);
                            let at: Vec<(u64, u64)> = w.at.into_iter().filter(|b| !f.windows || b.0 % 2 == 0).collect();
                            f.wire(&mut m.cpu, Source::Arg(i as u32, 0), &at)
                        }
                    }
                    for (_, n) in f.inputs.iter().filter(|x| f.windows && matches!(x.0, Source::Arg(..))) {
                        f.bounds.insert(*n, f.dag.val(*n).max(0x7e));
                    }
                }
                From::Env(which) => {
                    for (i, (name, w)) in env_of(m).into_iter().enumerate() {
                        if which
                            .as_ref()
                            .is_none_or(|n| if f.windows { n.eq_ignore_ascii_case(&name) } else { *n == name })
                        {
                            f.wire(&mut m.cpu, Source::Env(i as u32, 0), &w.only(part, f.windows).at)
                        }
                    }
                }
                x => f.place(&mut m.cpu, &x),
            }
        }
        f
    }

    fn bare(from: Vec<From>) -> Follower {
        Follower {
            dag: Dag::default(),
            from,
            inputs: vec![],
            known: HashMap::new(),
            conds: vec![],
            had: FxMap::default(),
            bounds: FxMap::default(),
            now: State::default(),
            others: HashMap::new(),
            tid: 0,
            shades: Box::default(),
            kept: Kept::default(),
            live_r: 0,
            live_v: 0,
            old: Before::default(),
            whole: None,
            halves: None,
            asked: None,
            moves: HashMap::new(),
            pc: 0,
            windows: false,
            taken: BTreeMap::new(),
            last: None,
            full: false,
            path: None,
            free: None,
        }
    }

    fn place(&mut self, c: &mut Cpu, x: &From) {
        match *x {
            From::Mem(at, n) => {
                let all: Vec<(u64, u64)> = (0..n).map(|i| (i, at + i)).collect();
                self.wire(c, Source::Mem(at), &all)
            }
            From::Reg(r, from, n) => {
                let v = c.regs.r[r as usize].to_le_bytes();
                let mut d = [0; 8];
                for i in from..from + n {
                    d[i as usize] = self.input(Source::Reg(r, i as u64), v[i as usize])
                }
                let x = self.join(&d, c.regs.r[r as usize]);
                self.set(r, x)
            }
            From::Vec(r, from, n) => {
                let v = *c.regs.half(r as usize).bytes();
                let mut d = self.now.v[r as usize];
                for i in from..from + n {
                    d[i as usize] = self.input(Source::Reg(VECTORS + r, i as u64), v[i as usize])
                }
                self.set_v(r, d)
            }
            _ => {}
        }
    }

    fn wire(&mut self, c: &mut Cpu, s: Source, all: &[(u64, u64)]) {
        for (i, at) in all {
            let mut b = [0];
            if c.peek(*at, &mut b) == 1 {
                let n = self.input(shift(s, *i), b[0]);
                self.shades.set(*at, n)
            }
        }
    }

    fn input(&mut self, s: Source, v: u8) -> N {
        let new = self.inputs.len() as u32;
        let i = *self.known.entry(s).or_insert(new);
        let n = self.dag.input(i, v);
        if i == new {
            self.inputs.push((s, n))
        }
        if self.dag.val(n) == v as u64 {
            n
        } else {
            0
        }
    }

    fn assume(&mut self, n: N, kind: Kind, other: u64) {
        self.held(n, kind, other, 0, 0)
    }

    fn held(&mut self, n: N, kind: Kind, other: u64, went: u64, goes: N) {
        if self.path.is_some() && kind != Kind::Sound {
            self.takes(if goes == 0 { n } else { goes }, kind, false)
        }
        let c = Cond { n, kind, pc: self.pc, other, went, goes };
        if kind == Kind::Way {
            self.last = Some(c)
        }
        if self.dag.number(n).is_some() || self.had.insert(n, ()).is_some() {
            return;
        }
        debug_assert_eq!(self.dag.val(n), 1);
        for x in self.dag.split(n) {
            let no = self.dag.not(x);
            let (a, most) = match (*self.dag.at(x), *self.dag.at(no)) {
                (u, _) if u.f == F::Ult => (u.a, self.dag.may(u.b).saturating_sub(1)),
                (_, u) if u.f == F::Ult => (u.b, self.dag.may(u.a)),
                _ => continue,
            };
            let old = self.bounds.entry(a).or_insert(u64::MAX);
            *old = most.min(*old)
        }
        self.conds.push(c)
    }

    fn decide(&mut self, n: N, other: u64) {
        let went = self.dag.val(n);
        let n = if went == 1 { n } else { self.dag.not(n) };
        self.held(n, Kind::Way, other, went, 0)
    }

    fn keep(&mut self, n: N) -> u64 {
        let v = self.dag.val(n);
        if self.dag.number(n).is_none() {
            let x = self.dag.con(v, self.dag.width(n));
            let x = self.dag.eq(n, x);
            self.held(x, Kind::Kept, 0, v, n)
        }
        v
    }

    fn take(&mut self) {
        *self.taken.entry(self.pc).or_default() += 1
    }

    pub fn no_formula(&mut self) -> N {
        self.take();
        self.dag.con(0, 1)
    }

    #[inline]
    fn has(&self, r: u8) -> bool {
        self.live_r >> r & 1 != 0
    }

    fn has_v(&self, r: u8) -> bool {
        self.live_v >> r & 1 != 0
    }

    fn set(&mut self, r: u8, n: N) {
        let n = if r == reg::ZERO || n == 0 || self.dag.number(n).is_some() { 0 } else { self.dag.zext(n, 64) };
        self.now.r[r as usize] = n;
        self.live_r = self.live_r & !(1 << r) | ((n != 0) as u64) << r
    }

    fn put(&mut self, c: &Cpu, r: u8, n: N) {
        let right = self.dag.val(n) == c.regs.r[r as usize];
        debug_assert!(right || r == reg::ZERO, "register {r}: {:x} is {:x}", self.dag.val(n), c.regs.r[r as usize]);
        if !right {
            self.take()
        }
        self.set(r, if right { n } else { 0 })
    }

    fn clear(&mut self, r: u8) {
        if self.has(r) {
            self.set(r, 0)
        }
    }

    fn set_v(&mut self, r: u8, d: [N; 32]) {
        self.now.v[r as usize] = d;
        self.live_v = self.live_v & !(1 << r) | ((d != [0; 32]) as u128) << r
    }

    fn arg(&mut self, r: u8, v: u64, w: u8) -> N {
        let n = self.now.r[r as usize];
        if n != 0 && self.path.is_some() && self.fixed(n) {
            self.set(r, 0);
            return self.dag.con(v, w);
        }
        match n {
            0 => self.dag.con(v, w),
            n => self.dag.cut(n, 0, w),
        }
    }

    fn bytes(&mut self, n: N) -> [N; 8] {
        let mut d = [0; 8];
        for i in 0..self.dag.width(n) / 8 {
            d[i as usize] = self.byte(n, i)
        }
        d
    }

    fn byte(&mut self, n: N, i: u8) -> N {
        let b = self.dag.byte(n, i);
        if self.dag.number(b).is_some() {
            0
        } else {
            b
        }
    }

    fn join(&mut self, d: &[N], v: u64) -> N {
        let mut r = 0;
        for (i, n) in d.iter().enumerate() {
            let none = *n == 0 || self.path.is_some() && self.fixed(*n);
            let n = if none { self.dag.con(v >> (8 * i), 8) } else { *n };
            r = if r == 0 { n } else { self.dag.cat(n, r) }
        }
        let r = self.dag.cut(r, 0, 8 * d.len() as u8);
        self.dag.word(r)
    }

    fn set_flags(&mut self, f: Flags) {
        let plain = match f {
            Flags::Plain => true,
            Flags::Of { a, b, r, .. } => [a, b, r].iter().all(|n| self.dag.number(*n).is_some()),
            Flags::Bits(b) => b.iter().all(|n| self.dag.number(*n).is_some()),
        };
        self.now.flags = if plain { Flags::Plain } else { f }
    }

    fn result(&mut self, k: Fk, a: N, b: N, r: N) {
        self.set_flags(Flags::Of { k, a, b, r })
    }

    fn flag(&mut self, i: usize) -> N {
        self.flag_of(self.now.flags, i)
    }

    fn even(&mut self, n: N) -> N {
        let mut r = self.dag.con(1, 1);
        for i in 0..8 {
            let b = self.dag.cut(n, i, 1);
            r = self.dag.xor(r, b)
        }
        r
    }

    fn flag_of(&mut self, f: Flags, i: usize) -> N {
        let (k, a, b, r) = match f {
            Flags::Plain => {
                let [k, a, b, r] = self.old.flags;
                return self.dag.con(flags_of(k, a, b, r) >> PLACES[i], 1);
            }
            Flags::Bits(b) => return b[i],
            Flags::Of { k, a, b, r } => (k, a, b, r),
        };
        let g = &mut self.dag;
        let no = g.con(0, 1);
        let w = g.width(r);
        if i == P {
            return self.even(r);
        }
        if i == S {
            return g.top(r);
        }
        if i == Z {
            return match k {
                Fk::Mul => no,
                // the numbers themselves are more use to a reader than their difference
                Fk::Sub if self.path.is_some() => g.eq(a, b),
                _ => g.is_zero(r),
            };
        }
        match (k, i) {
            (Fk::Mul | Fk::Inc | Fk::Dec, C) | (Fk::Mul, O) => a,
            (Fk::Add | Fk::Adc | Fk::Sub | Fk::Sbb, A) => {
                let x = g.xor(a, b);
                let x = g.xor(x, r);
                g.cut(x, 4, 1)
            }
            (Fk::Inc | Fk::Dec, A) => {
                let (x, v) = (g.cut(r, 0, 4), g.con(if k == Fk::Inc { 0 } else { 15 }, 4));
                g.eq(x, v)
            }
            (Fk::Inc | Fk::Dec, O) => {
                let v = g.con(if k == Fk::Inc { 1 << (w - 1) } else { ones(w) >> 1 }, w);
                g.eq(r, v)
            }
            (Fk::Add, C) => g.ult(r, a),
            (Fk::Sub, C) => g.ult(a, b),
            (Fk::Adc | Fk::Sbb, C) => {
                let (mut x, y, z) = (g.top(a), g.top(b), g.top(r));
                let z = if k == Fk::Adc { g.not(z) } else { z };
                if k == Fk::Sbb {
                    x = g.not(x)
                }
                let (both, any) = (g.and(x, y), g.or(x, y));
                let any = g.and(any, z);
                g.or(both, any)
            }
            (Fk::Add | Fk::Adc | Fk::Sub | Fk::Sbb, O) => {
                let (x, y, z) = (g.top(a), g.top(b), g.top(r));
                let u = g.xor(x, z);
                let v = if matches!(k, Fk::Add | Fk::Adc) { g.xor(y, z) } else { g.xor(x, y) };
                g.and(u, v)
            }
            (Fk::Shl, C) => {
                let n = g.con(w as u64, w.max(8));
                let n = g.sub(n, b);
                let x = g.shift(F::Shr, a, n);
                g.cut(x, 0, 1)
            }
            (Fk::Shr | Fk::Sar, C) => {
                let one = g.con(u64::MAX, w);
                let n = g.add(b, one);
                let x = g.shift(if k == Fk::Shr { F::Shr } else { F::Sar }, a, n);
                g.cut(x, 0, 1)
            }
            (Fk::Shl, O) => self.ends(a, true),
            (Fk::Shr, O) => g.top(a),
            _ => no,
        }
    }

    fn ends(&mut self, a: N, high: bool) -> N {
        let g = &mut self.dag;
        let w = g.width(a);
        let (x, y) = (g.top(a), if high { g.cut(a, w - 2, 1) } else { g.cut(a, 0, 1) });
        g.xor(x, y)
    }

    fn all_flags(&mut self) -> [N; 6] {
        std::array::from_fn(|i| self.flag(i))
    }

    fn cond(&mut self, cc: u8) -> N {
        let n = match (self.now.flags, cc >> 1) {
            (Flags::Of { k: Fk::Sub, a, b, .. }, 3) => {
                let x = self.dag.ult(b, a);
                self.dag.not(x)
            }
            (Flags::Of { k: Fk::Sub, a, b, .. }, 6) => self.dag.slt(a, b),
            (Flags::Of { k: Fk::Sub, a, b, .. }, 7) => {
                let x = self.dag.slt(b, a);
                self.dag.not(x)
            }
            (_, 0) => self.flag(O),
            (_, 1) => self.flag(C),
            (_, 2) => self.flag(Z),
            (_, 4) => self.flag(S),
            (_, 5) => self.flag(P),
            (_, 3) => {
                let (c, z) = (self.flag(C), self.flag(Z));
                self.dag.or(c, z)
            }
            (_, k) => {
                let (s, o) = (self.flag(S), self.flag(O));
                let n = self.dag.xor(s, o);
                if k == 6 {
                    n
                } else {
                    let z = self.flag(Z);
                    self.dag.or(z, n)
                }
            }
        };
        if cc & 1 == 1 {
            self.dag.not(n)
        } else {
            n
        }
    }

    fn word(&mut self) -> N {
        let mut r = self.dag.con(0, 64);
        for i in 0..6 {
            let f = self.flag(i);
            let f = self.dag.zext(f, 64);
            let f = self.dag.shl_by(f, PLACES[i] as u64);
            r = self.dag.or(r, f)
        }
        r
    }

    fn int(&mut self, c: &Cpu, o: &Op) {
        let old = self.old;
        let flags = self.now.flags != Flags::Plain;
        let reads_flags =
            matches!(o.k, K::Setcc | K::Cmov | K::Adc | K::Sbb | K::Rcl | K::Rcr | K::GetFl | K::SetFl | K::Pure)
                || o.fl != 0;
        let c_reg = matches!(o.k, K::Selz | K::Pure | K::Carry | K::Over);
        // for `Lea` the flag means something else, there is always a second register
        let im = o.im && o.k != K::Lea;
        let reads_d = matches!(o.k, K::Merge8 | K::Merge8h | K::Merge16 | K::Merge32 | K::Fl);
        let sees = self.has(o.a)
            || !im && self.has(o.b)
            || c_reg && self.has(o.c)
            || flags && reads_flags
            || reads_d && self.has(o.d);
        let no_result = matches!(o.k, K::Fl | K::SetFl | K::Probe);
        if !sees || o.k == K::Movi || o.k == K::Probe {
            if !no_result {
                self.clear(o.d)
            }
            return;
        }
        let w = 8 * o.sz;
        let a = self.arg(o.a, old.a, w);
        let b = if im { self.dag.con(o.imm as u64, w) } else { self.arg(o.b, old.b, w) };
        let g = &mut self.dag;
        let r = match o.k {
            K::Mov => a,
            K::Sext8 | K::Sext16 | K::Sext32 => {
                let n = [8, 16, 32][(o.k as u8 - K::Sext8 as u8) as usize];
                let x = self.arg(o.a, old.a, n);
                self.dag.sext(x, w.max(n))
            }
            K::Merge8 | K::Merge8h | K::Merge16 | K::Merge32 => {
                let (at, n) = match o.k {
                    K::Merge8 => (0, 8),
                    K::Merge8h => (8, 8),
                    K::Merge16 => (0, 16),
                    _ => (0, 32),
                };
                let (d, x) = (self.arg(o.d, old.d, 64), self.arg(o.a, old.a, n));
                self.merge(d, x, at)
            }
            K::High8 => {
                let x = self.arg(o.a, old.a, 16);
                self.dag.cut(x, 8, 8)
            }
            K::Lea => {
                let n = if o.im { w.min(32) } else { w };
                self.sum(o, n)
            }
            K::Add => g.add(a, b),
            K::Sub => g.sub(a, b),
            K::And => g.and(a, b),
            K::Or => g.or(a, b),
            K::Xor => g.xor(a, b),
            K::Mul => g.mul(a, b),
            K::MulhU | K::MulhS => {
                let f = if o.k == K::MulhU { F::HighU } else { F::HighS };
                self.high(f, a, b)
            }
            K::Shl | K::Shr | K::Sar => return self.shift(c, o, a, b),
            K::Rol | K::Ror | K::Rcl | K::Rcr => return self.rotate(c, o, a, b),
            K::Adc | K::Sbb => {
                let f = self.flag(C);
                let g = &mut self.dag;
                let f = g.zext(f, w);
                let (k, r) = if o.k == K::Adc {
                    let r = g.add(a, b);
                    (Fk::Adc, g.add(r, f))
                } else {
                    let r = g.sub(a, b);
                    (Fk::Sbb, g.sub(r, f))
                };
                if o.fl != 0 {
                    self.result(k, a, b, r)
                }
                r
            }
            K::Neg => {
                let z = g.con(0, w);
                let r = g.sub(z, a);
                if o.fl != 0 {
                    self.result(Fk::Sub, z, a, r)
                }
                r
            }
            K::Not => g.not(a),
            K::Bswap if o.sz == 2 => g.con(0, 16),
            K::Bswap => {
                let mut r = g.cut(a, w - 8, 8);
                for i in (0..o.sz - 1).rev() {
                    let x = g.cut(a, 8 * i, 8);
                    r = g.cat(x, r)
                }
                r
            }
            K::Inc | K::Dec => {
                let one = g.con(if o.k == K::Inc { 1 } else { u64::MAX }, w);
                let r = g.add(a, one);
                if o.fl != 0 {
                    let (f, z) = (self.flag(C), self.dag.con(0, w));
                    self.result(if o.k == K::Inc { Fk::Inc } else { Fk::Dec }, f, z, r)
                }
                r
            }
            K::Setcc => self.cond(o.c),
            K::Cmov => {
                let f = self.cond(o.c);
                self.dag.pick(f, a, b)
            }
            K::Selz => {
                let x = self.arg(o.c, old.c, w);
                let f = self.dag.is_zero(x);
                self.dag.pick(f, a, b)
            }
            K::Fl => {
                if o.fl != 0 {
                    // the lifter only writes valid values, 1 to 11
                    let k: Fk = unsafe { std::mem::transmute(o.v as u8) };
                    let r = self.arg(o.d, old.d, w);
                    let a = if matches!(k, Fk::Inc | Fk::Dec | Fk::Mul) { self.dag.cut(a, 0, 1) } else { a };
                    if k == Fk::Bits {
                        self.from_word(r)
                    } else {
                        self.result(k, a, b, r)
                    }
                }
                return;
            }
            K::SetFl => {
                if o.fl != 0 {
                    let mut f = self.all_flags();
                    let a = self.arg(o.a, old.a, 64);
                    for i in (0..6).filter(|i| o.imm >> PLACES[*i] & 1 == 1) {
                        f[i] = self.dag.cut(a, PLACES[i], 1)
                    }
                    self.set_flags(Flags::Bits(f))
                }
                return;
            }
            K::GetFl => self.word(),
            K::Pure => return self.pure(c, o),
            K::Is => {
                let r = match o.c >> 1 {
                    1 => g.ult(a, b),
                    2 => g.eq(a, b),
                    3 => {
                        let x = g.ult(b, a);
                        g.not(x)
                    }
                    6 => g.slt(a, b),
                    _ => {
                        let x = g.slt(b, a);
                        g.not(x)
                    }
                };
                if o.c & 1 == 1 {
                    self.dag.not(r)
                } else {
                    r
                }
            }
            K::Carry | K::Over => {
                let f = self.arg(o.c, old.c, 1);
                let (carry, over) = self.outside(a, b, f);
                if o.k == K::Carry {
                    carry
                } else {
                    over
                }
            }
            K::DivU | K::DivS | K::RemU | K::RemS => {
                let (f, z) = match o.k {
                    K::DivU => (F::DivU, g.con(0, w)),
                    K::DivS => (F::DivS, g.con(0, w)),
                    K::RemU => (F::RemU, a),
                    _ => (F::RemS, a),
                };
                let (x, zero) = (g.wide(f, a, b), g.is_zero(b));
                g.pick(zero, z, x)
            }
            _ => {
                self.take();
                return self.clear(o.d);
            }
        };
        if o.fl != 0 && matches!(o.k, K::Add | K::Sub | K::And | K::Or | K::Xor | K::Mul | K::MulhU | K::MulhS) {
            let k = match o.k {
                K::Add => Fk::Add,
                K::Sub => Fk::Sub,
                _ => Fk::Logic,
            };
            self.result(k, a, b, r)
        }
        let r = self.dag.zext(r, 64);
        self.put(c, o.d, r)
    }

    fn merge(&mut self, d: N, x: N, at: u8) -> N {
        let (w, n) = (self.dag.width(d), self.dag.width(x));
        let mut r = x;
        if at > 0 {
            let l = self.dag.cut(d, 0, at);
            r = self.dag.cat(r, l)
        }
        if at + n < w {
            let h = self.dag.cut(d, at + n, w - at - n);
            r = self.dag.cat(h, r)
        }
        r
    }

    fn high(&mut self, f: F, a: N, b: N) -> N {
        let g = &mut self.dag;
        let w = g.width(a);
        if w == 64 {
            return g.wide(f, a, b);
        }
        let (x, y) =
            if f == F::HighU { (g.zext(a, 2 * w), g.zext(b, 2 * w)) } else { (g.sext(a, 2 * w), g.sext(b, 2 * w)) };
        let r = g.mul(x, y);
        g.cut(r, w, w)
    }

    fn outside(&mut self, a: N, b: N, f: N) -> (N, N) {
        let g = &mut self.dag;
        let w = g.width(a);
        let r = g.add(a, b);
        let x = g.zext(f, w);
        let r = g.add(r, x);
        let (x, y, z) = (g.top(a), g.top(b), g.top(r));
        let (u, v) = (g.xor(x, z), g.xor(y, z));
        let over = g.and(u, v);
        let no = g.not(b);
        let carry = match g.number(f) {
            Some(0) => g.ult(no, a),
            Some(_) => {
                let n = g.ult(a, no);
                g.not(n)
            }
            None => {
                let (both, any, z) = (g.and(x, y), g.or(x, y), g.not(z));
                let any = g.and(any, z);
                g.or(both, any)
            }
        };
        (carry, over)
    }

    fn unless_zero(&mut self, n: N, new: [N; 6]) {
        let (z, old) = (self.dag.is_zero(n), self.all_flags());
        let f = std::array::from_fn(|i| self.dag.pick(z, old[i], new[i]));
        self.set_flags(Flags::Bits(f))
    }

    fn count(&mut self, b: N, w: u8) -> N {
        let m = self.dag.con(if w == 64 { 63 } else { 31 }, self.dag.width(b));
        self.dag.and(b, m)
    }

    fn shift(&mut self, c: &Cpu, o: &Op, a: N, b: N) {
        let w = 8 * o.sz;
        let n = self.count(b, w);
        let (f, k) = match o.k {
            K::Shl => (F::Shl, Fk::Shl),
            K::Shr => (F::Shr, Fk::Shr),
            _ => (F::Sar, Fk::Sar),
        };
        let r = self.dag.shift(f, a, n);
        let r = self.dag.zext(r, w);
        if o.fl != 0 {
            match self.dag.number(n) {
                Some(0) => {}
                Some(_) => {
                    let r = self.dag.cut(r, 0, w);
                    self.result(k, a, n, r)
                }
                None => {
                    let f = Flags::Of { k, a, b: n, r };
                    let new = std::array::from_fn(|i| self.flag_of(f, i));
                    self.unless_zero(n, new)
                }
            }
        }
        let r = self.dag.zext(r, 64);
        self.put(c, o.d, r)
    }

    fn rotate(&mut self, c: &Cpu, o: &Op, a: N, b: N) {
        let w = 8 * o.sz;
        let mut n = self.count(b, w);
        let through = matches!(o.k, K::Rcl | K::Rcr);
        if through {
            let v = self.keep(n) % (w as u64 + 1);
            n = self.dag.con(v, w)
        }
        if self.dag.number(n) == Some(0) {
            let a = self.dag.zext(a, 64);
            return self.put(c, o.d, a);
        }
        let left = matches!(o.k, K::Rol | K::Rcl);
        let (r, carry, over);
        if through {
            let f = self.flag(C);
            // the carry extends the value by one bit at the top, and all of it is rotated
            let v = self.dag.val(n) as u8;
            let s = if left { v } else { w + 1 - v };
            let g = &mut self.dag;
            carry = g.cut(a, w - s, 1);
            let mut x = f;
            if s < w {
                let h = g.cut(a, 0, w - s);
                x = g.cat(h, x)
            }
            if s > 1 {
                let l = g.cut(a, w - s + 1, s - 1);
                x = g.cat(x, l)
            }
            r = x;
            over = if left {
                self.ends(a, true)
            } else {
                let t = self.dag.top(a);
                self.dag.xor(t, f)
            }
        } else {
            let g = &mut self.dag;
            r = match g.number(n) {
                Some(v) => {
                    let v = v as u8 % w;
                    g.rol_by(a, if left || v == 0 { v } else { w - v })
                }
                None => {
                    let (m, all) = (g.con(w as u64 - 1, w), g.con(w as u64, w));
                    let n = g.and(n, m);
                    let back = g.sub(all, n);
                    let (x, y) = if left { (F::Shl, F::Shr) } else { (F::Shr, F::Shl) };
                    let (x, y) = (g.shift(x, a, n), g.shift(y, a, back));
                    g.or(x, y)
                }
            };
            carry = if left { g.cut(r, 0, 1) } else { g.top(r) };
            over = self.ends(a, left)
        }
        if o.fl != 0 {
            let mut f = self.all_flags();
            f[C] = carry;
            if !o.keeps_of() {
                f[O] = over
            }
            self.unless_zero(n, f)
        }
        let r = self.dag.zext(r, 64);
        self.put(c, o.d, r)
    }

    fn zeros(&mut self, s: N, from_top: bool) -> N {
        let w = self.dag.width(s);
        let mut r = self.dag.con(w as u64, 8);
        for i in (0..w).rev() {
            let bit = self.dag.cut(s, if from_top { w - 1 - i } else { i }, 1);
            let v = self.dag.con(i as u64, 8);
            r = self.dag.pick(bit, v, r)
        }
        r
    }

    fn pure(&mut self, c: &Cpu, o: &Op) {
        let (old, w, p) = (self.old, 8 * o.sz, o.pure());
        let a = self.arg(o.a, old.a, w);
        let wide = if o.im { self.dag.con(o.imm as u64, 64) } else { self.arg(o.b, old.b, 64) };
        let b = self.dag.cut(wide, 0, w);
        let no = self.dag.con(0, 1);
        let usual = |s: &mut Self, r: N, carry: N, even: bool| {
            let p = if even { s.even(r) } else { no };
            [carry, p, no, s.dag.is_zero(r), s.dag.top(r), no]
        };
        let (r, f) = match p {
            Pure::Bsf | Pure::Bsr => {
                let (n, z) = (self.zeros(a, p == Pure::Bsr), self.dag.is_zero(a));
                let g = &mut self.dag;
                let n = if p == Pure::Bsr {
                    let t = g.con(w as u64 - 1, 8);
                    g.sub(t, n)
                } else {
                    n
                };
                let x = g.zext(n, 64);
                let (r, v0) = (g.pick(z, wide, x), g.con(0, 8));
                let v = g.pick(z, v0, n);
                (r, [no, self.even(v), no, z, no, no])
            }
            Pure::Tzcnt | Pure::Lzcnt => {
                let n = self.zeros(a, p == Pure::Lzcnt);
                let (none, zero) = (self.dag.is_zero(a), self.dag.is_zero(n));
                (n, [none, no, no, zero, no, no])
            }
            Pure::Popcnt => {
                let g = &mut self.dag;
                let mut r = g.con(0, 8);
                for i in 0..w {
                    let x = g.cut(a, i, 1);
                    let x = g.zext(x, 8);
                    r = g.add(r, x)
                }
                (r, [no, no, no, g.is_zero(a), no, no])
            }
            Pure::Pdep | Pure::Pext => {
                let m = self.keep(b);
                let g = &mut self.dag;
                let (mut lo, mut next, mut r) = (0, 0, 0);
                while lo < w {
                    let rest = m >> lo;
                    let one = rest & 1 == 1;
                    let n = (if one { rest.trailing_ones() } else { rest.trailing_zeros() } as u8).min(w - lo);
                    let x = match (one, p == Pure::Pext) {
                        (true, true) => g.cut(a, lo, n),
                        (true, false) => g.cut(a, next, n),
                        (false, true) => 0,
                        (false, false) => g.con(0, n),
                    };
                    if one {
                        next += n
                    }
                    r = if r == 0 || x == 0 { r.max(x) } else { g.cat(x, r) };
                    lo += n
                }
                let r = if r == 0 { g.con(0, w) } else { r };
                (r, self.all_flags())
            }
            Pure::Andn => {
                let x = self.dag.not(a);
                let r = self.dag.and(x, b);
                (r, usual(self, r, no, false))
            }
            Pure::Blsi | Pure::Blsmsk | Pure::Blsr => {
                let g = &mut self.dag;
                let one = g.con(u64::MAX, w);
                let (z, less, zero) = (g.con(0, w), g.add(a, one), g.is_zero(a));
                let (r, carry) = match p {
                    Pure::Blsi => {
                        let n = g.sub(z, a);
                        (g.and(a, n), g.not(zero))
                    }
                    Pure::Blsmsk => (g.xor(a, less), zero),
                    _ => (g.and(a, less), zero),
                };
                (r, usual(self, r, carry, false))
            }
            Pure::Bextr => {
                let x = self.dag.cut(wide, 0, 16);
                let v = self.keep(x);
                let (from, n) = ((v & 0xff) as u8, (v >> 8) as u8);
                let g = &mut self.dag;
                let r = if from >= w || n == 0 { g.con(0, w) } else { g.cut(a, from, n.min(w - from)) };
                (r, [no, no, no, g.is_zero(r), no, no])
            }
            Pure::Bzhi => {
                let x = self.dag.cut(wide, 0, 8);
                let n = self.keep(x) as u8;
                let g = &mut self.dag;
                let r = if n >= w {
                    a
                } else if n == 0 {
                    g.con(0, w)
                } else {
                    let x = g.cut(a, 0, n);
                    g.zext(x, w)
                };
                let carry = g.con((n >= w) as u64, 1);
                (r, usual(self, r, carry, false))
            }
            Pure::Crc32 => {
                let r = self.arg(o.a, old.a, 32);
                (self.checksum(r, b, 0x82f6_3b78), self.all_flags())
            }
            Pure::Shld | Pure::Shrd => {
                let x = self.arg(o.c, old.c, w);
                let x = self.count(x, w);
                let n = self.keep(x) as u8;
                if n == 0 {
                    let a = self.dag.zext(a, 64);
                    return self.put(c, o.d, a);
                }
                let left = p == Pure::Shld;
                let g = &mut self.dag;
                let (r, carry) = if w == 16 {
                    let x = g.cat(b, a);
                    let x = g.cat(a, x);
                    if left {
                        (g.cut(x, 32 - n, 16), g.cut(x, 48 - n, 1))
                    } else {
                        (g.cut(x, n, 16), g.cut(x, n - 1, 1))
                    }
                } else if left {
                    let (h, l) = (g.cut(a, 0, w - n), g.cut(b, w - n, n));
                    (g.cat(h, l), g.cut(a, w - n, 1))
                } else {
                    let (h, l) = (g.cut(b, 0, n), g.cut(a, n, w - n));
                    (g.cat(h, l), g.cut(a, n - 1, 1))
                };
                let over = if left {
                    self.ends(a, true)
                } else {
                    let (x, y) = (self.dag.top(a), self.dag.cut(b, 0, 1));
                    self.dag.xor(x, y)
                };
                let mut f = usual(self, r, carry, true);
                f[O] = over;
                (r, f)
            }
            Pure::Adcx | Pure::Adox => {
                let i = if p == Pure::Adcx { C } else { O };
                let mut f = self.all_flags();
                let r = self.dag.add(a, b);
                let x = self.dag.zext(f[i], w);
                let r = self.dag.add(r, x);
                f[i] = self.outside(a, b, f[i]).0;
                (r, f)
            }
            _ => {
                self.take();
                if o.fl != 0 {
                    self.now.flags = Flags::Plain
                }
                return self.clear(o.d);
            }
        };
        if o.fl != 0 {
            self.set_flags(Flags::Bits(f))
        }
        let r = self.dag.zext(r, 64);
        self.put(c, o.d, r)
    }

    fn from_word(&mut self, n: N) {
        let f = std::array::from_fn(|i| self.dag.cut(n, PLACES[i], 1));
        self.set_flags(Flags::Bits(f))
    }

    fn sum(&mut self, o: &Op, w: u8) -> N {
        let (a, b) = (self.arg(o.a, self.old.a, w), self.arg(o.b, self.old.b, w));
        let g = &mut self.dag;
        let b = g.shl_by(b, o.c as u64);
        let (r, i) = (g.add(a, b), g.con(o.imm as u64, w));
        g.add(r, i)
    }

    fn address(&mut self, o: &Op) -> Option<N> {
        let one = matches!(o.k, K::LoadIf | K::StoreIf);
        if !self.has(o.a) && (one || !self.has(o.b)) {
            return None;
        }
        let n = match o.k {
            K::LoadIf | K::StoreIf => self.sum(&Op { b: reg::ZERO, c: 0, ..*o }, 64),
            K::VLoad | K::VStore => self.sum(&Op { c: 0, ..*o }, 64),
            _ if o.im => self.sum(o, 32),
            _ => self.sum(o, 64),
        };
        self.dag.number(n).is_none().then_some(n)
    }

    fn look(&mut self, c: &mut Cpu, way: N, n: usize) -> Option<N> {
        self.look_at(c, way, n, 6)
    }

    fn look_at(&mut self, c: &mut Cpu, way: N, n: usize, deep: u32) -> Option<N> {
        // a 32-bit program truncates the sum of base and index
        let way = if self.dag.may(way) >> 32 == 0 { self.dag.cut(way, 0, 32) } else { way };
        let way = self.chosen(way, 4);
        if self.dag.number(way).is_some() {
            return self.load(c, way, n as u8);
        }
        let x = *self.dag.at(way);
        if x.f == F::Pick {
            let deep = deep.checked_sub(1)?;
            let (a, b) = (self.look_at(c, x.b, n, deep), self.look_at(c, x.c, n, deep));
            let none = |s: &Self, k: N| s.dag.number(k).is_some();
            return match (a, b) {
                (Some(a), Some(b)) => Some(self.dag.pick(x.a, a, b)),
                (Some(a), None) if none(self, x.c) && self.dag.val(x.a) == 1 => {
                    self.assume(x.a, Kind::Sound, 0);
                    Some(a)
                }
                (None, Some(b)) if none(self, x.b) && self.dag.val(x.a) == 0 => {
                    let no = self.dag.not(x.a);
                    self.assume(no, Kind::Sound, 0);
                    Some(b)
                }
                _ => None,
            };
        }
        let w = self.dag.width(way);
        let (base, i) = self.dag.base(way);
        let low = self.dag.may(i).trailing_zeros() as u8;
        let most = self.dag.most(i, &self.bounds, 16) >> low;
        if most >= MOST_ENTRIES || most == 0 {
            return None;
        }
        let bits = 64 - most.leading_zeros() as u8;
        let index = self.dag.cut(i, low, bits);
        let (mut e, mut formulas, mut end) = (vec![], false, u64::MAX);
        for k in 0..=most {
            let at = base.wrapping_add(k << low) & ones(w);
            let mut b = [0; 8];
            if c.peek(at, &mut b[..n]) < n {
                end = end.min(k);
                continue;
            }
            if end != u64::MAX {
                return None;
            }
            let ids = self.shades.read(at, n);
            formulas |= ids.is_some();
            e.push((u64::from_le_bytes(b), ids))
        }
        if e.is_empty() || formulas && most >= MOST_MIXED {
            return None;
        }
        if end != u64::MAX {
            let v = self.dag.con(end, bits);
            let x = self.dag.ult(index, v);
            if self.dag.val(x) == 0 {
                return None;
            }
            self.assume(x, Kind::Sound, 0)
        }
        let wide = 8 * n as u8;
        if !formulas && e.iter().enumerate().all(|(k, x)| x.0 == k as u64) {
            return Some(self.dag.zext(index, wide));
        }
        // the system converts characters with tables that leave plain text as it is
        let text = |k: usize| e.get(k).is_some_and(|x| x.0 == k as u64 && x.1.is_none());
        if self.path.is_some() && self.dag.val(index) < 0x7f && (0..0x7f).all(text) {
            return Some(self.dag.zext(index, wide));
        }
        e.resize(1 << bits, (0, None));
        if !formulas {
            let r = self.dag.table(index, e.iter().map(|x| x.0).collect(), wide);
            let x = self.dag.at(r);
            if let Some(p) = self.path.as_mut().filter(|_| x.f == F::Table) {
                p.tables.insert(x.b, base);
            }
            return Some(r);
        }
        let e: Vec<N> = e.iter().map(|(v, ids)| self.join(&ids.unwrap_or_default()[..n], *v)).collect();
        Some(self.dag.choose(index, &e))
    }

    fn chosen(&mut self, n: N, deep: u32) -> N {
        let x = *self.dag.at(n);
        match x.f {
            _ if deep == 0 => n,
            F::Pick if self.had.contains_key(&x.a) => self.chosen(x.b, deep - 1),
            F::Pick => {
                let no = self.dag.not(x.a);
                if self.had.contains_key(&no) {
                    self.chosen(x.c, deep - 1)
                } else {
                    n
                }
            }
            F::Add => {
                let (a, b) = (self.chosen(x.a, deep - 1), self.chosen(x.b, deep - 1));
                if (a, b) == (x.a, x.b) {
                    n
                } else {
                    self.dag.add(a, b)
                }
            }
            _ => n,
        }
    }

    fn memory(&mut self, c: &mut Cpu, o: &Op, seen: &[Seen]) {
        if matches!(o.k, K::LoadIf | K::StoreIf) && self.has(o.c) {
            let x = self.arg(o.c, self.old.c, 64);
            let x = self.dag.is_zero(x);
            self.decide(x, 0)
        }
        let Some(s) = seen.first() else { return };
        let (n, way) = (s.len as usize, self.address(o));
        match o.k {
            K::Load | K::LoadIf => {
                let own = if self.free.is_some() { self.reads_free(c, s.at, n) } else { None };
                let v = c.regs.r[o.d as usize];
                if let Some(x) = way {
                    if let Some(r) = self.look(c, x, n) {
                        let r = self.dag.zext(r, 64);
                        return self.put(c, o.d, r);
                    }
                    self.keep(x);
                }
                match own.or_else(|| self.shades.read(s.at, n)) {
                    Some(d) => {
                        self.fields(&d[..n]);
                        let r = self.join(&d[..n], v);
                        let r = self.dag.zext(r, 64);
                        self.put(c, o.d, r)
                    }
                    None => self.clear(o.d),
                }
            }
            K::VLoad => {
                let v = *c.regs.v[o.d as usize].bytes();
                let mut d = None;
                if let Some(x) = way {
                    if let Some(r) = if n <= 8 { self.look(c, x, n) } else { None } {
                        let mut l = [0; 32];
                        l[..8].copy_from_slice(&self.bytes(r));
                        d = Some(l)
                    } else {
                        self.keep(x);
                    }
                }
                let mut d = d.unwrap_or_else(|| self.shades.read(s.at, n).unwrap_or_default());
                if o.fl & 1 == 0 && n < 32 {
                    d[16..].copy_from_slice(&self.now.v[o.d as usize][16..])
                }
                self.put_v(&v, o.d, d)
            }
            _ => {
                if let Some(x) = way {
                    self.keep(x);
                }
                let mut d = [0; 32];
                if o.k == K::VStore {
                    d = self.now.v[o.d as usize]
                } else if self.has(o.d) {
                    d[..8].copy_from_slice(&self.bytes(self.now.r[o.d as usize]))
                }
                if self.free.is_some() && o.k != K::VStore {
                    let v = self.old.d;
                    self.shades.clear(s.at, n);
                    self.shades.write(s.at, &d[..n]);
                    return self.writes_free(c, s.at, n, v, &d[..n]);
                }
                if d[..n] == [0; 32][..n] {
                    self.shades.clear(s.at, n)
                } else {
                    self.shades.write(s.at, &d[..n])
                }
            }
        }
    }

    fn put_v(&mut self, v: &[u8; 32], r: u8, mut d: [N; 32]) {
        for (n, v) in d.iter_mut().zip(v) {
            let right = *n == 0 || self.dag.val(*n) == *v as u64;
            debug_assert!(right, "vector {r}: {:x} is {v:x}", self.dag.val(*n));
            if !right {
                *n = 0;
                self.take()
            }
        }
        self.set_v(r, d)
    }

    fn lane(&mut self, x: &[[N; 32]; 3], k: usize, i: usize, w: usize) -> N {
        let at = i * w;
        let v = self.old.v[k].bytes()[at..at + w].iter().rev().fold(0, |v, b| v << 8 | *b as u64);
        self.join(&x[k][at..at + w], v)
    }

    fn each(&mut self, x: &[[N; 32]; 3], sz: usize, w: usize, mut f: impl FnMut(&mut Dag, N, N, N) -> N) -> [N; 32] {
        let mut d = [0; 32];
        for i in 0..sz / w {
            let (a, b, c) = (self.lane(x, 0, i, w), self.lane(x, 1, i, w), self.lane(x, 2, i, w));
            let r = f(&mut self.dag, a, b, c);
            d[i * w..i * w + w].copy_from_slice(&self.bytes(r)[..w])
        }
        d
    }

    fn pack(&mut self, x: &[[N; 32]; 3], sz: usize, w: usize, signed: bool) -> [N; 32] {
        let (mut d, half) = ([0; 32], w / 2);
        for i in 0..sz / half {
            let (block, k) = (i / (16 / half), i % (16 / half));
            let n = self.lane(x, k / (16 / w), block * (16 / w) + k % (16 / w), w);
            let (bits, h) = (8 * w as u8, 8 * half as u8);
            let g = &mut self.dag;
            let (most, least) = if signed { (ones(h - 1), 1u64 << (h - 1)) } else { (ones(h), 0) };
            let (up, down) = (g.con(most, bits), if signed { g.con(least | !ones(h), bits) } else { g.con(0, bits) });
            let (over, under) = (g.slt(up, n), g.slt(n, down));
            let (r, most, least) = (g.cut(n, 0, h), g.con(most, h), g.con(least, h));
            let r = g.pick(over, most, r);
            let r = g.pick(under, least, r);
            d[i * half..][..half].copy_from_slice(&self.bytes(r)[..half])
        }
        d
    }

    fn vector(&mut self, c: &Cpu, o: &Op) {
        use VOp as Q;
        let (i, q) = (o.vop().info(), o.vop());
        let live = |s: &Self, r: u8| (r as usize) < reg::HALVES && s.has_v(r);
        let sees = !i.mm_a && !i.no_a && live(self, o.a)
            || if i.gpr_b { self.has(o.b) } else { live(self, o.b) }
            || live(self, o.c)
            || i.lens && (self.has(0) || self.has(2));
        let sz = o.sz as usize;
        let mut d = [0; 32];
        if !sees {
            if i.to_gpr {
                self.clear(o.d)
            }
            if i.flags {
                self.now.flags = Flags::Plain
            }
            if q.writes_vector() && live(self, o.d) {
                if sz == 16 && o.fl & 1 == 0 && q != Q::Putq {
                    d[16..].copy_from_slice(&self.now.v[o.d as usize][16..])
                }
                self.set_v(o.d, d)
            }
            return;
        }
        let of =
            |s: &Self, r: u8, yes: bool| if yes && (r as usize) < reg::HALVES { s.now.v[r as usize] } else { [0; 32] };
        let x = [of(self, o.a, !i.no_a && !i.mm_a), of(self, o.b, !i.gpr_b), of(self, o.c, true)];
        let w = i.lane as usize;
        match q {
            Q::Mov => d[..sz].copy_from_slice(&x[0][..sz]),
            Q::And => d = self.each(&x, sz, 1, |g, a, b, _| g.and(a, b)),
            Q::Or => d = self.each(&x, sz, 1, |g, a, b, _| g.or(a, b)),
            Q::Xor => d = self.each(&x, sz, 1, |g, a, b, _| g.xor(a, b)),
            Q::Andn => {
                d = self.each(&x, sz, 1, |g, a, b, _| {
                    let a = g.not(a);
                    g.and(a, b)
                })
            }
            Q::Addb | Q::Addw | Q::Addd | Q::Addq => d = self.each(&x, sz, w, |g, a, b, _| g.add(a, b)),
            Q::Subb | Q::Subw | Q::Subd | Q::Subq => d = self.each(&x, sz, w, |g, a, b, _| g.sub(a, b)),
            Q::Mullw | Q::Mulld => d = self.each(&x, sz, w, |g, a, b, _| g.mul(a, b)),
            Q::Muludq | Q::Muldq => {
                d = self.each(&x, sz, 8, |g, a, b, _| {
                    let (a, b) = (g.cut(a, 0, 32), g.cut(b, 0, 32));
                    let (a, b) =
                        if q == Q::Muludq { (g.zext(a, 64), g.zext(b, 64)) } else { (g.sext(a, 64), g.sext(b, 64)) };
                    g.mul(a, b)
                })
            }
            Q::Mulhw | Q::Mulhuw => {
                d = self.each(&x, sz, 2, |g, a, b, _| {
                    let (a, b) =
                        if q == Q::Mulhuw { (g.zext(a, 32), g.zext(b, 32)) } else { (g.sext(a, 32), g.sext(b, 32)) };
                    let r = g.mul(a, b);
                    g.cut(r, 16, 16)
                })
            }
            Q::Maddwd => {
                d = self.each(&x, sz, 4, |g, a, b, _| {
                    let mut half = |lo| {
                        let (a, b) = (g.cut(a, lo, 16), g.cut(b, lo, 16));
                        let (a, b) = (g.sext(a, 32), g.sext(b, 32));
                        g.mul(a, b)
                    };
                    let (l, h) = (half(0), half(16));
                    g.add(l, h)
                })
            }
            Q::Avgb | Q::Avgw => {
                d = self.each(&x, sz, w, |g, a, b, _| {
                    let n = 8 * w as u8;
                    let (a, b, one) = (g.zext(a, n + 1), g.zext(b, n + 1), g.con(1, n + 1));
                    let r = g.add(a, b);
                    let r = g.add(r, one);
                    g.cut(r, 1, n)
                })
            }
            Q::Sadbw => {
                d = self.each(&x, sz, 8, |g, a, b, _| {
                    let mut r = g.con(0, 16);
                    for i in 0..8 {
                        let (a, b) = (g.cut(a, 8 * i, 8), g.cut(b, 8 * i, 8));
                        let (less, x, y) = (g.ult(a, b), g.sub(b, a), g.sub(a, b));
                        let x = g.pick(less, x, y);
                        let x = g.zext(x, 16);
                        r = g.add(r, x)
                    }
                    g.zext(r, 64)
                })
            }
            Q::Minu8 | Q::Minu16 | Q::Minu32 | Q::Maxu8 | Q::Maxu16 | Q::Maxu32 => {
                d = self.each(&x, sz, w, |g, a, b, _| {
                    let less = g.ult(a, b);
                    if matches!(q, Q::Minu8 | Q::Minu16 | Q::Minu32) {
                        g.pick(less, a, b)
                    } else {
                        g.pick(less, b, a)
                    }
                })
            }
            Q::Mini8 | Q::Mini16 | Q::Mini32 | Q::Maxi8 | Q::Maxi16 | Q::Maxi32 => {
                d = self.each(&x, sz, w, |g, a, b, _| {
                    let less = g.slt(a, b);
                    if matches!(q, Q::Mini8 | Q::Mini16 | Q::Mini32) {
                        g.pick(less, a, b)
                    } else {
                        g.pick(less, b, a)
                    }
                })
            }
            Q::Absb | Q::Absw | Q::Absd => {
                d = self.each(&x, sz, w, |g, a, _, _| {
                    let (minus, z) = (g.top(a), g.con(0, 8 * w as u8));
                    let n = g.sub(z, a);
                    g.pick(minus, n, a)
                })
            }
            Q::Eqb | Q::Eqw | Q::Eqd | Q::Eqq => {
                d = self.each(&x, sz, w, |g, a, b, _| {
                    let r = g.eq(a, b);
                    g.sext(r, 8 * w as u8)
                })
            }
            Q::Gtb | Q::Gtw | Q::Gtd | Q::Gtq => {
                d = self.each(&x, sz, w, |g, a, b, _| {
                    let r = g.slt(b, a);
                    g.sext(r, 8 * w as u8)
                })
            }
            Q::Sllwi | Q::Slldi | Q::Sllqi => d = self.each(&x, sz, w, |g, a, _, _| g.shl_by(a, o.imm as u32 as u64)),
            Q::Srlwi | Q::Srldi | Q::Srlqi => d = self.each(&x, sz, w, |g, a, _, _| g.shr_by(a, o.imm as u32 as u64)),
            Q::Srawi | Q::Sradi => d = self.each(&x, sz, w, |g, a, _, _| g.sar_by(a, o.imm as u32 as u64)),
            Q::Sllw | Q::Slld | Q::Sllq | Q::Srlw | Q::Srld | Q::Srlq | Q::Sraw | Q::Srad => {
                let n = self.lane(&x, 1, 0, 8);
                let n = self.keep(n);
                let w = match q {
                    Q::Sllw | Q::Srlw | Q::Sraw => 2,
                    Q::Sllq | Q::Srlq => 8,
                    _ => 4,
                };
                d = self.each(&x, sz, w, |g, a, _, _| match q {
                    Q::Sllw | Q::Slld | Q::Sllq => g.shl_by(a, n),
                    Q::Sraw | Q::Srad => g.sar_by(a, n),
                    _ => g.shr_by(a, n),
                })
            }
            Q::Sllvd | Q::Sllvq => d = self.each(&x, sz, w, |g, a, b, _| g.shift(F::Shl, a, b)),
            Q::Srlvd | Q::Srlvq => d = self.each(&x, sz, w, |g, a, b, _| g.shift(F::Shr, a, b)),
            Q::Sravd => d = self.each(&x, sz, w, |g, a, b, _| g.shift(F::Sar, a, b)),
            Q::Blendvb | Q::Blendvps | Q::Blendvpd => {
                d = self.each(&x, sz, w, |g, a, b, c| {
                    let t = g.top(c);
                    g.pick(t, b, a)
                })
            }
            Q::Packuswb => d = self.pack(&x, sz, 2, false),
            Q::Packsswb => d = self.pack(&x, sz, 2, true),
            Q::Packusdw => d = self.pack(&x, sz, 4, false),
            Q::Packssdw => d = self.pack(&x, sz, 4, true),
            Q::Haddw | Q::Haddd => {
                let w = if q == Q::Haddw { 2 } else { 4 };
                let n = 16 / w;
                for i in 0..sz / w {
                    let (block, k) = (i / n, i % n);
                    let first = block * n + 2 * (k % (n / 2));
                    let (a, b) = (self.lane(&x, 2 * k / n, first, w), self.lane(&x, 2 * k / n, first + 1, w));
                    let r = self.dag.add(a, b);
                    d[i * w..][..w].copy_from_slice(&self.bytes(r)[..w])
                }
            }
            Q::Movsxbw | Q::Movsxbd | Q::Movsxbq | Q::Movsxwd | Q::Movsxwq | Q::Movsxdq => {
                let (from, to) = match q {
                    Q::Movsxbw => (1, 2),
                    Q::Movsxbd => (1, 4),
                    Q::Movsxbq => (1, 8),
                    Q::Movsxwd => (2, 4),
                    Q::Movsxwq => (2, 8),
                    _ => (4, 8),
                };
                for i in 0..sz / to {
                    let a = self.lane(&x, 0, i, from);
                    let r = self.dag.sext(a, 8 * to as u8);
                    d[i * to..][..to].copy_from_slice(&self.bytes(r)[..to])
                }
            }
            Q::Shufb => {
                for k in 0..sz {
                    let n = self.lane(&x, 1, k, 1);
                    let e: Vec<N> = (0..16).map(|i| self.lane(&x, 0, k & 16 | i, 1)).collect();
                    let g = &mut self.dag;
                    let (no, i, z) = (g.top(n), g.cut(n, 0, 4), g.con(0, 8));
                    let r = g.choose(i, &e);
                    let r = g.pick(no, z, r);
                    d[k] = self.byte(r, 0)
                }
            }
            Q::Revb => (0..sz).for_each(|k| d[k] = x[0][k & 16 | 15 - k & 15]),
            Q::Movmskb | Q::Movmskps | Q::Movmskpd => {
                let w = match q {
                    Q::Movmskb => 1,
                    Q::Movmskps => 4,
                    _ => 8,
                };
                let mut r = 0;
                for i in 0..sz / w {
                    let b = self.lane(&x, 0, (i + 1) * w - 1, 1);
                    let b = self.dag.top(b);
                    r = if r == 0 { b } else { self.dag.cat(b, r) }
                }
                let r = self.dag.zext(r, 64);
                return self.put(c, o.d, r);
            }
            Q::Test | Q::Testps | Q::Testpd => {
                let m = match q {
                    Q::Test => u64::MAX,
                    Q::Testps => 0x8000_0000_8000_0000,
                    _ => 1 << 63,
                };
                let (no, yes) = (self.dag.con(0, 1), self.dag.con(1, 1));
                let (mut z, mut n) = (yes, yes);
                for i in 0..sz / 8 {
                    let (a, b) = (self.lane(&x, 0, i, 8), self.lane(&x, 1, i, 8));
                    let g = &mut self.dag;
                    let m = g.con(m, 64);
                    let (b, not) = (g.and(b, m), g.not(a));
                    let (a, b) = (g.and(a, b), g.and(not, b));
                    let (a, b) = (g.is_zero(a), g.is_zero(b));
                    (z, n) = (g.and(z, a), g.and(n, b))
                }
                return self.set_flags(Flags::Bits([n, no, no, z, no, no]));
            }
            Q::Pextrb | Q::Pextrw | Q::Pextrd | Q::Pextrq | Q::Getq => {
                let w = match q {
                    Q::Pextrb => 1,
                    Q::Pextrw => 2,
                    Q::Pextrd => 4,
                    _ => 8,
                };
                let at = if q == Q::Getq { (o.imm as usize & 3) * 8 } else { o.imm as usize * w & 15 };
                let r = self.lane(&x, 0, at / w, w);
                let r = self.dag.zext(r, 64);
                return self.put(c, o.d, r);
            }
            Q::Pinsrb | Q::Pinsrw | Q::Pinsrd | Q::Pinsrq | Q::Fromd | Q::Fromq | Q::Putq => {
                let w = match q {
                    Q::Pinsrb => 1,
                    Q::Pinsrw => 2,
                    Q::Pinsrd | Q::Fromd => 4,
                    _ => 8,
                };
                let at = match q {
                    Q::Fromd | Q::Fromq => 0,
                    Q::Putq => (o.imm as usize & 3) * 8,
                    _ => o.imm as usize * w & 15,
                };
                d = x[0];
                if q == Q::Putq {
                    d[at ^ 8..][..8].fill(0)
                }
                let n = self.arg(o.b, self.old.b, 8 * w as u8);
                d[at..at + w].copy_from_slice(&self.bytes(n)[..w]);
                if q == Q::Putq {
                    return self.put_v(c.regs.half(o.d as usize).bytes(), o.d, d);
                }
            }
            Q::Pcmpistri | Q::Pcmpistrm | Q::Pcmpestri | Q::Pcmpestrm => {
                let r = self.found_in_text(&x, o, i.lens);
                let last = o.imm & 0x40 != 0;
                let n = r.len();
                if matches!(q, Q::Pcmpistri | Q::Pcmpestri) {
                    let g = &mut self.dag;
                    let mut at = g.con(n as u64, 64);
                    for k in 0..n {
                        let k = if last { k } else { n - 1 - k };
                        let v = g.con(k as u64, 64);
                        at = g.pick(r[k], v, at)
                    }
                    return self.put(c, o.d, at);
                }
                for k in 0..16 {
                    let g = &mut self.dag;
                    d[k] = if last {
                        g.sext(r[k * n / 16], 8)
                    } else if k < n / 8 {
                        r[8 * k + 1..8 * k + 8].iter().fold(r[8 * k], |l, h| g.cat(*h, l))
                    } else {
                        0
                    }
                }
            }
            _ => match *self.moves.entry((o.v, o.imm, o.sz)).or_insert_with(|| rearranged(o)) {
                Some(m) => {
                    for k in 0..sz {
                        d[k] = match m[k] as usize {
                            0 => 0,
                            n @ 1..=32 => x[0][n - 1],
                            n => x[1][n - 33],
                        }
                    }
                }
                None => {
                    self.take();
                    if i.flags {
                        self.now.flags = Flags::Plain
                    }
                    if i.to_gpr {
                        return self.clear(o.d);
                    }
                    if i.flags || i.mm_d {
                        return;
                    }
                }
            },
        }
        if sz == 16 {
            let keep = o.fl & 1 == 0;
            d[16..].copy_from_slice(&if keep { self.now.v[o.d as usize] } else { [0; 32] }[16..])
        }
        self.put_v(c.regs.half(o.d as usize).bytes(), o.d, d)
    }

    fn found_in_text(&mut self, x: &[[N; 32]; 3], o: &Op, lens: bool) -> Vec<N> {
        let how = o.imm as u32;
        let w = 1 + (how & 1) as usize;
        let n = 16 / w;
        let mut texts = vec![];
        for (k, r, old) in [(0, 0, self.old.rax), (1, 2, self.old.rdx)] {
            let e: Vec<N> = (0..n).map(|i| self.lane(x, k, i, w)).collect();
            let part: Vec<N> = if lens {
                let l = self.arg(r, old, if o.imm & 0x100 != 0 { 64 } else { 32 });
                let g = &mut self.dag;
                let (minus, z) = (g.top(l), g.con(0, g.width(l)));
                let other = g.sub(z, l);
                let l = g.pick(minus, other, l);
                (0..n as u64)
                    .map(|i| {
                        let i = g.con(i, g.width(l));
                        g.ult(i, l)
                    })
                    .collect()
            } else {
                let g = &mut self.dag;
                let mut on = g.con(1, 1);
                e.iter()
                    .map(|x| {
                        let end = g.is_zero(*x);
                        let more = g.not(end);
                        on = g.and(on, more);
                        on
                    })
                    .collect()
            };
            texts.push((e, part))
        }
        let ((a, pa), (b, pb)) = (&texts[0], &texts[1]);
        let g = &mut self.dag;
        let no = g.con(0, 1);
        let mut r = vec![];
        for j in 0..n {
            let mut found = match how >> 2 & 3 {
                0 => {
                    let mut any = no;
                    for i in 0..n {
                        let e = g.eq(a[i], b[j]);
                        let e = g.and(e, pa[i]);
                        any = g.or(any, e)
                    }
                    g.and(any, pb[j])
                }
                1 => {
                    let mut any = no;
                    for i in (0..n).step_by(2) {
                        let (low, high) = if how & 2 != 0 {
                            (g.slt(b[j], a[i]), g.slt(a[i + 1], b[j]))
                        } else {
                            (g.ult(b[j], a[i]), g.ult(a[i + 1], b[j]))
                        };
                        let out = g.or(low, high);
                        let e = g.not(out);
                        let e = g.and(e, pa[i + 1]);
                        any = g.or(any, e)
                    }
                    g.and(any, pb[j])
                }
                2 => {
                    let (e, both, some) = (g.eq(a[j], b[j]), g.and(pa[j], pb[j]), g.or(pa[j], pb[j]));
                    let (e, none) = (g.and(e, both), g.not(some));
                    g.or(e, none)
                }
                _ => {
                    let mut all = g.con(1, 1);
                    for i in 0..n - j {
                        let (e, end) = (g.eq(a[i], b[j + i]), g.not(pa[i]));
                        let e = g.and(e, pb[j + i]);
                        let e = g.or(e, end);
                        all = g.and(all, e)
                    }
                    all
                }
            };
            match how >> 4 & 3 {
                1 => found = g.not(found),
                3 => found = g.xor(found, pb[j]),
                _ => {}
            }
            r.push(found)
        }
        let any = r.iter().fold(no, |all, x| g.or(all, *x));
        let (z, s) = (g.not(pb[n - 1]), g.not(pa[n - 1]));
        self.set_flags(Flags::Bits([any, no, no, z, s, r[0]]));
        r
    }

    fn div(&mut self, c: &Cpu, o: &Op) {
        let (w, signed, old) = (8 * o.sz, o.c == 1, self.old);
        let d = self.arg(o.a, old.a, w);
        let rax = self.arg(0, old.rax, 64);
        let rdx = self.arg(2, old.rdx, 64);
        let g = &mut self.dag;
        let (lo, hi) = (g.cut(rax, 0, w), if w == 8 { g.cut(rax, 8, 8) } else { g.cut(rdx, 0, w) });
        let zero = g.is_zero(d);
        let some = g.not(zero);
        self.assume(some, Kind::Sound, 0);
        let g = &mut self.dag;
        let top = g.top(lo);
        let plain = hi == if signed { g.sext(top, w) } else { g.con(0, w) };
        let (f, h) = if signed { (F::DivS, F::RemS) } else { (F::DivU, F::RemU) };
        let (q, r, fits) = if plain {
            let fits = if signed {
                let (least, minus) = (g.con(1 << (w - 1), w), g.con(u64::MAX, w));
                let (a, b) = (g.eq(lo, least), g.eq(d, minus));
                let n = g.and(a, b);
                g.not(n)
            } else {
                g.con(1, 1)
            };
            (g.wide(f, lo, d), g.wide(h, lo, d), fits)
        } else if w < 64 {
            let n = g.cat(hi, lo);
            let e = if signed { g.sext(d, 2 * w) } else { g.zext(d, 2 * w) };
            let (q, r) = (g.wide(f, n, e), g.wide(h, n, e));
            let x = g.cut(q, 0, w);
            let fits = if signed {
                let y = g.sext(x, 2 * w);
                g.eq(y, q)
            } else {
                g.ult(hi, d)
            };
            (x, g.cut(r, 0, w), fits)
        } else {
            self.take();
            self.clear(0);
            return self.clear(2);
        };
        self.assume(fits, Kind::Sound, 0);
        let g = &mut self.dag;
        match w {
            8 => {
                let x = g.cat(r, q);
                let x = self.merge(rax, x, 0);
                self.put(c, 0, x)
            }
            16 => {
                let (q, r) = (self.merge(rax, q, 0), self.merge(rdx, r, 0));
                self.put(c, 0, q);
                self.put(c, 2, r)
            }
            _ => {
                let (q, r) = (g.zext(q, 64), g.zext(r, 64));
                self.put(c, 0, q);
                self.put(c, 2, r)
            }
        }
    }

    fn string(&mut self, c: &mut Cpu, o: &Op, seen: &[Seen]) {
        use pretend_core::lift::str::{CMPS, LODS, SCAS, STOS};
        let rep = o.imm >> 8 & 0xff;
        let used = [(6, o.c != STOS && o.c != SCAS), (7, o.c != LODS), (1, rep != 0)];
        for (r, _) in used.iter().filter(|x| x.1) {
            let n = self.now.r[*r as usize];
            if n != 0 {
                self.keep(n);
                self.clear(*r)
            }
        }
        let w = 8 * o.sz;
        let left = c.regs.r[1] & ones(o.imm as u8);
        let ax = if self.has(0) { self.bytes(self.now.r[0]) } else { [0; 8] };
        let mut from: Option<&Seen> = None;
        let count = seen.len();
        for (i, s) in seen.iter().enumerate() {
            let n = s.len as usize;
            if s.write {
                let d = match from.take() {
                    Some(f) => self.shades.read(f.at, n).unwrap_or_default(),
                    None => {
                        let mut d = [0; 32];
                        d[..8].copy_from_slice(&ax);
                        d
                    }
                };
                self.shades.write(s.at, &d[..n]);
                continue;
            }
            if o.c == CMPS && from.is_none() || !matches!(o.c, CMPS | SCAS) {
                from = Some(s);
                continue;
            }
            let (b, a) = (from.take().unwrap_or(s), s);
            let (x, y) = (self.shades.read(a.at, n), self.shades.read(b.at, n));
            let last = i + 1 == count;
            if x.is_none() && y.is_none() && (o.c == CMPS || !self.has(0)) {
                if last && !c.again {
                    self.now.flags = Flags::Plain
                }
                continue;
            }
            let b = self.join(&y.unwrap_or_default()[..n], b.old.0[0]);
            let a = if o.c == SCAS {
                self.arg(0, c.regs.r[0], w)
            } else {
                self.join(&x.unwrap_or_default()[..n], a.old.0[0])
            };
            if rep != 0 && (!last || left != 0) {
                let same = self.dag.eq(a, b);
                self.decide(same, 0)
            }
            if last && !c.again {
                let r = self.dag.sub(a, b);
                self.result(Fk::Sub, a, b, r)
            }
        }
        if let (LODS, Some(s)) = (o.c, from) {
            let d = self.shades.read(s.at, s.len as usize).unwrap_or_default();
            let v = c.regs.r[0];
            let x = self.join(&d[..s.len as usize], v);
            let old = self.arg(0, self.old.rax, 64);
            let x = if w >= 32 { self.dag.zext(x, 64) } else { self.merge(old, x, 0) };
            self.put(c, 0, x)
        }
    }

    fn help(&mut self, c: &mut Cpu, o: &Op, seen: &[Seen]) {
        match o.help() {
            Help::Str => return self.string(c, o, seen),
            Help::Div if self.has(0) || self.has(2) || self.has(o.a) => return self.div(c, o),
            Help::GetFx => {
                let (f, v) = (self.word(), self.dag.con(c.regs.r[o.d as usize] & !ALL, 64));
                let r = self.dag.or(f, v);
                self.put(c, o.d, r)
            }
            Help::Popf => {
                let a = self.arg(o.a, self.old.a, 8 * o.sz.min(4));
                let m = self.dag.con(!ALL, self.dag.width(a));
                let rest = self.dag.and(a, m);
                self.keep(rest);
                self.from_word(a)
            }
            Help::Pusha | Help::Popa if self.has(4) => {
                self.keep(self.now.r[4]);
                self.clear(4);
                return self.help(c, o, seen);
            }
            Help::Pusha => {
                let (at, n) = (c.regs.sp(), o.sz as u64);
                for r in 0..8 {
                    let d = if self.has(r) { self.bytes(self.now.r[r as usize]) } else { [0; 8] };
                    self.shades.write(at + (7 - r as u64) * n, &d[..n as usize])
                }
            }
            Help::Popa => {
                let n = o.sz as usize;
                let at = c.regs.sp().wrapping_sub(8 * n as u64) as u32 as u64;
                for r in (0..8u8).filter(|r| *r != 4) {
                    let d = self.shades.read(at + (7 - r as u64) * n as u64, n);
                    let v = c.regs.r[r as usize];
                    if n == 2 && self.has(r) {
                        let (old, x) = (self.now.r[r as usize], self.join(&d.unwrap_or_default()[..2], v));
                        let x = self.merge(old, x, 0);
                        self.put(c, r, x)
                    } else if let Some(d) = d {
                        let mut all = [0; 8];
                        all[..n].copy_from_slice(&d[..n]);
                        let x = self.join(&all, v);
                        self.put(c, r, x)
                    } else {
                        self.clear(r)
                    }
                }
            }
            h @ (Help::Fxsave | Help::Xsave | Help::Fxrstor | Help::Xrstor) => {
                if self.has(o.a) {
                    self.keep(self.now.r[o.a as usize]);
                }
                let (at, wide, save) =
                    (self.old.a, matches!(h, Help::Xsave | Help::Xrstor), matches!(h, Help::Fxsave | Help::Xsave));
                let mut parts = 3;
                if wide {
                    let n = self.arg(0, self.old.rax, 32);
                    parts = self.keep(n);
                }
                let mut there = [0];
                c.peek(at + 512, &mut there);
                let count = if c.regs.bits == 64 { 16 } else { 8 };
                if save && parts & 1 != 0 {
                    [(0, 24), (32, 128)].iter().for_each(|(i, n)| self.shades.clear(at + i, *n))
                } else if !save && parts & 1 != 0 && self.shades.any(at, 160) {
                    self.take()
                }
                if save && parts & 6 != 0 {
                    self.shades.clear(at + 24, 8)
                }
                if save && wide {
                    self.shades.clear(at + 512, 16)
                }
                for (bit, i, off) in [(2, 0, 160), (4, 16, 576)] {
                    if parts & bit == 0 || save && o.imm == 1 && wide && there[0] as u64 & bit == 0 {
                        continue;
                    }
                    for r in 0..count {
                        let mut d = self.now.v[r];
                        if save {
                            self.shades.write(at + off + 16 * r as u64, &d[i..i + 16]);
                            continue;
                        }
                        let ids = self
                            .shades
                            .read(at + off + 16 * r as u64, 16)
                            .filter(|_| !wide || there[0] as u64 & bit != 0);
                        d[i..i + 16].copy_from_slice(&ids.unwrap_or_default()[..16]);
                        self.put_v(c.regs.v[r].bytes(), r as u8, d)
                    }
                }
                for (p, at, there) in if wide { wide_places(c, at) } else { vec![] } {
                    if save {
                        for i in 0..p.n {
                            let n = self.spot(p.spot, i);
                            self.shades.set(at + i as u64, n)
                        }
                        continue;
                    }
                    let d = self.shades.read(at, p.n as usize).filter(|_| there).unwrap_or_default();
                    match p.spot {
                        Spot::V(r) => self.put_v(c.regs.half(r as usize).bytes(), r, d),
                        Spot::R(r) => {
                            let n = self.join(&d[..8], c.regs.r[r as usize]);
                            self.put(c, r, n)
                        }
                        _ => {}
                    }
                }
            }
            Help::Vzero => {
                (0..16).for_each(|r| self.set_v(r + reg::VECS as u8, [0; 32]));
                for r in (0..16).filter(|r| self.live_v >> r & 1 != 0).collect::<Vec<u8>>() {
                    let mut d = self.now.v[r as usize];
                    d[if o.imm == 1 { 0 } else { 16 }..].fill(0);
                    self.set_v(r, d)
                }
            }
            Help::Cpuid => {
                let (_, old) = self.whole.take().unwrap();
                for r in [0, 1] {
                    let n = self.arg(r, old.r[r as usize], 32);
                    self.keep(n);
                }
                (0..4).for_each(|r| self.clear(r))
            }
            h => self.whole(c, o, h, seen),
        }
    }

    fn whole(&mut self, c: &Cpu, o: &Op, h: Help, seen: &[Seen]) {
        let (_, old) = self.whole.take().unwrap();
        if h == Help::Raise {
            for r in [o.a, o.b, o.d].into_iter().filter(|r| self.has(*r)).collect::<Vec<_>>() {
                self.keep(self.now.r[r as usize]);
            }
            return;
        }
        let one = |r: u8| 1u64 << r;
        let mut read = Regset { r: one(o.a) | one(o.b), v: 0 };
        match h {
            Help::Enter | Help::Iret | Help::FarJump => read.r |= one(4) | one(5),
            Help::Cmpxchg2 => read.r |= 0b1111,
            Help::Xgetbv => {
                let n = self.arg(1, old.r[1], 32);
                self.keep(n);
            }
            Help::VMem => read = Regset { r: one(o.a), v: one(o.b) | one(o.c) | one(o.d) },
            _ => {}
        }
        if read.meets(Regset { r: self.live_r, v: Regset::vectors(self.live_v) })
            || seen.iter().any(|s| !s.write && self.shades.any(s.at, s.len as usize))
        {
            self.take()
        }
        let flags = if h == Help::Cmpxchg2 && self.now.flags != Flags::Plain { Some(self.all_flags()) } else { None };
        let rax = self.now.r[0];
        self.changed(c, &old, seen);
        match h {
            Help::VMem if seen.iter().all(|s| !s.write) => self.set_v(o.d, [0; 32]),
            Help::Rdtsc | Help::Xgetbv => [0, 2].iter().for_each(|r| self.clear(*r)),
            Help::Rdtscp => (0..3).for_each(|r| self.clear(r)),
            Help::Rdrand | Help::Rdseed => {
                self.clear(o.d);
                self.now.flags = Flags::Plain
            }
            Help::Iret => self.now.flags = Flags::Plain,
            Help::Rdpid | Help::GetSeg => self.clear(o.d),
            Help::SysTable if o.imm > 15 || matches!(o.imm, 2..8) => {
                self.clear(o.d);
                if o.imm > 15 {
                    self.clear(reg::T2)
                }
            }
            Help::Cmpxchg2 => {
                if let Some(mut f) = flags {
                    f[Z] = self.dag.con(c.regs.arith() >> PLACES[Z], 1);
                    self.set_flags(Flags::Bits(f))
                }
                if c.regs.arith() >> PLACES[Z] & 1 == 0 {
                    self.clear(0);
                    self.clear(2)
                }
            }
            Help::X87 => {
                let (way, how) = (o.imm >> 8 & 7, o.imm & 0xff);
                if matches!(way, 3 | 7) && (0xe8..0xf8).contains(&how) {
                    self.now.flags = Flags::Plain
                }
                if o.d == 0 && rax != 0 {
                    let v = self.dag.con(c.regs.r[0], 16);
                    let n = self.merge(rax, v, 0);
                    self.put(c, 0, n)
                }
            }
            Help::VMem => {}
            _ => self.clear(o.d),
        }
    }

    fn changed(&mut self, c: &Cpu, old: &Regs, seen: &[Seen]) {
        for s in seen.iter().filter(|s| s.write) {
            self.shades.clear(s.at, s.len as usize)
        }
        (0..reg::COUNT).filter(|r| old.r[*r] != c.regs.r[*r]).for_each(|r| self.clear(r as u8));
        c.regs.halves_changed(old).into_iter().for_each(|r| self.set_v(r, [0; 32]));
        self.now.aside.retain(|i, _| old.sys[*i as usize] == c.regs.sys[*i as usize]);
        if (old.fl_k, old.fl_a, old.fl_b, old.fl_r) != (c.regs.fl_k, c.regs.fl_a, c.regs.fl_b, c.regs.fl_r) {
            self.now.flags = Flags::Plain
        }
    }

    fn spot(&mut self, s: Spot, i: u8) -> N {
        match s {
            Spot::R(r) if self.has(r) => self.byte(self.now.r[r as usize], i),
            Spot::V(r) => self.now.v[r as usize][i as usize],
            Spot::Mem(at) => self.shades.get(at + i as u64),
            Spot::Sys(r) => self.now.aside.get(&r).map_or(0, |d| d[i as usize]),
            _ => 0,
        }
    }

    fn any(&mut self, p: &Piece) -> bool {
        (0..p.n).any(|i| self.spot(p.spot, p.from + i) != 0)
    }

    fn anything(&mut self, c: &Cpu, old: &Regs, o: &Op, seen: &[Seen]) {
        if c.regs.arch == Arch::Arm && self.has(o.c) {
            let x = self.arg(o.c, old.r[o.c as usize], 64);
            let x = self.dag.is_zero(x);
            self.decide(x, 0)
        }
        if uses::skipped(o, old) {
            return;
        }
        let Some(u) = uses::uses(o) else {
            if self.live_r != 0
                || self.live_v != 0
                || seen.iter().any(|s| !s.write && self.shades.any(s.at, s.len as usize))
            {
                self.take()
            }
            [o.d, o.a, o.b, o.c]
                .into_iter()
                .filter(|r| self.has(*r))
                .collect::<Vec<_>>()
                .into_iter()
                .for_each(|r| self.clear(r));
            return self.changed(c, old, seen);
        };
        let mut keep = u.at.clone();
        if uses::state(o).1 == Some(uses::OTHER) {
            // a system register can change how execution goes on, for example the byte order
            keep.extend([o.a, o.b, o.c])
        }
        for r in keep {
            if self.has(r) {
                self.keep(self.now.r[r as usize]);
            }
        }
        let list = if u.moves { uses::moves(o, old, seen) } else { None };
        let list =
            list.filter(|l| l.iter().all(|m| matches!(m.how, How::Same | How::Turned) && !m.also)).unwrap_or_default();
        let mut lost = u.reads.iter().any(|p| self.any(p));
        let mut to: Vec<((Spot, u8), N)> = vec![];
        for m in &list {
            let key = |p: Piece, i: u8| {
                if let Spot::Mem(at) = p.spot {
                    (Spot::Mem(at + i as u64), 0)
                } else {
                    (p.spot, p.from + i)
                }
            };
            for i in 0..m.to.n {
                let from = key(m.from, if m.how == How::Turned { m.to.n - 1 - i } else { i });
                let known = to[..to.len() - i as usize]
                    .iter()
                    .rev()
                    .find(|x| x.0 == from && read_later(seen, from.0))
                    .map(|x| x.1);
                let n = known.unwrap_or_else(|| self.spot(from.0, from.1));
                to.push((key(m.to, i), n))
            }
        }
        if list.is_empty() {
            lost |= u.moved.iter().any(|p| self.any(p));
            lost |= seen.iter().any(|s| !s.write && self.shades.any(s.at, s.len as usize))
        }
        let mut stays = vec![];
        for p in &u.writes {
            let (was, now) = match p.spot {
                Spot::R(r) => (old.r[r as usize].to_le_bytes().to_vec(), c.regs.r[r as usize].to_le_bytes().to_vec()),
                Spot::V(r) => (old.half(r as usize).bytes().to_vec(), c.regs.half(r as usize).bytes().to_vec()),
                _ => continue,
            };
            let on =
                |i: usize| u.writes.iter().any(|q| q.spot == p.spot && (q.from..q.from + q.n).contains(&(i as u8)));
            let listed = !u.sure && !list.is_empty();
            for i in (0..was.len()).filter(|i| was[*i] == now[*i] && (listed || !on(*i))) {
                stays.push(((p.spot, i as u8), self.spot(p.spot, i as u8)))
            }
            lost |= !u.sure
                && !listed
                && (p.from..p.from + p.n).any(|i| was[i as usize] == now[i as usize] && self.spot(p.spot, i) != 0)
        }
        if lost {
            self.take()
        }
        self.changed(c, old, seen);
        for p in &u.writes {
            match p.spot {
                Spot::R(r) => self.clear(r),
                Spot::V(r) => self.set_v(r, [0; 32]),
                Spot::Sys(r) => _ = self.now.aside.remove(&r),
                _ => {}
            }
        }
        let mut regs: BTreeMap<u8, [N; 8]> = BTreeMap::new();
        for ((s, i), n) in stays.into_iter().chain(to) {
            match s {
                Spot::Mem(at) => self.shades.set(at, n),
                Spot::V(r) => {
                    let mut d = self.now.v[r as usize];
                    if d[i as usize] != n {
                        d[i as usize] = n;
                        self.set_v(r, d)
                    }
                }
                Spot::R(r) => regs.entry(r).or_default()[i as usize] = n,
                Spot::Sys(r) => self.now.aside.entry(r).or_default()[i as usize] = n,
                _ => {}
            }
        }
        self.now.aside.retain(|_, d| *d != [0; 8]);
        for (r, d) in regs {
            let v = c.regs.r[r as usize];
            let n = self.join(&d, v);
            self.put(c, r, n)
        }
    }

    fn checksum(&mut self, mut r: N, bytes: N, poly: u64) -> N {
        let g = &mut self.dag;
        let poly = g.con(poly, 32);
        for i in 0..g.width(bytes) / 8 {
            let x = g.cut(bytes, 8 * i, 8);
            let x = g.zext(x, 32);
            r = g.xor(r, x);
            for _ in 0..8 {
                let bit = g.cut(r, 0, 1);
                let (bit, x) = (g.sext(bit, 32), g.shr_by(r, 1));
                let bit = g.and(bit, poly);
                r = g.xor(x, bit)
            }
        }
        r
    }

    /// The 512-bit unit. Integer operations without a mask count as two with 256 bits.
    fn wide(&mut self, c: &Cpu, o: &Op) {
        if let Some(two) = self.halves.take() {
            for (o, v) in &two {
                self.old.v = *v;
                self.vector(c, o)
            }
            return;
        }
        let (Some(f), how, up) = (wide::form(o), o.args(), reg::VECS as u8) else { return };
        let none = [0; 32];
        let [low, high] = match f.what {
            wide::What::Own(Own::Clear) => return self.set_v(o.d + up, none),
            wide::What::Own(Own::Join) => [o.a, o.b].map(|r| self.now.v[r as usize]),
            wide::What::Own(Own::Upper) => [self.now.v[(o.b + up) as usize], none],
            _ => {
                let mut sees = how[0] == arg::VV && (self.has_v(o.d) || self.has_v(o.d + up));
                for (r, how) in [o.a, o.b, o.c].into_iter().zip(&how[1..]) {
                    sees |= *how == arg::R && self.has(r) || *how == arg::V && (self.has_v(r) || self.has_v(r + up))
                }
                if sees {
                    self.take()
                }
                if how[0] == arg::R {
                    return self.clear(o.d);
                }
                [none; 2]
            }
        };
        self.set_v(o.d, low);
        self.set_v(o.d + up, high)
    }

    fn family(&mut self, c: &Cpu, o: &Op) {
        let (how, old, w) = (o.args(), self.old, 8 * o.sz);
        let mut sees = how[0] == arg::VV && self.has_v(o.d);
        for (r, how) in [o.a, o.b, o.c].into_iter().zip(&how[1..]) {
            sees |= *how == arg::R && self.has(r) || *how == arg::V && self.has_v(r)
        }
        let n = match (c.regs.arch, pretend_core::arch::fun(o.v).0) {
            _ if !sees => 0,
            (_, "raise_if") => {
                let a = self.arg(o.a, old.a, 64);
                let n = self.dag.is_zero(a);
                return self.assume(n, Kind::Sound, 0);
            }
            (_, "aligned") => {
                let (a, m) = (self.arg(o.a, old.a, 64), self.dag.con(o.imm as u64, 64));
                let a = self.dag.and(a, m);
                let n = self.dag.is_zero(a);
                return self.assume(n, Kind::Sound, 0);
            }
            (Arch::Arm | Arch::Arm64, "rbit") => {
                let a = self.arg(o.a, old.a, if c.regs.arch == Arch::Arm { 32 } else { w });
                let g = &mut self.dag;
                let mut r = g.cut(a, 0, 1);
                for i in 1..g.width(a) {
                    let x = g.cut(a, i, 1);
                    r = g.cat(r, x)
                }
                r
            }
            (arch @ (Arch::Arm | Arch::Arm64 | Arch::Mips), "crc" | "crc32") => {
                let (n, poly) = match arch {
                    Arch::Arm => (o.imm as u8 & 7, if o.imm >> 4 & 1 == 1 { 0x82f6_3b78 } else { 0xedb8_8320 }),
                    Arch::Arm64 => (1 << (o.imm & 3), if o.imm >> 2 & 1 == 1 { 0x82f6_3b78 } else { 0xedb8_8320 }),
                    _ => (o.sz, o.imm as u32 as u64),
                };
                let (sum, data) =
                    if arch == Arch::Mips { ((o.b, old.b), (o.a, old.a)) } else { ((o.a, old.a), (o.b, old.b)) };
                let (sum, data) = (self.arg(sum.0, sum.1, 32), self.arg(data.0, data.1, 8 * n));
                self.checksum(sum, data, poly)
            }
            (Arch::Riscv, "orc_b") => {
                let a = self.arg(o.a, old.a, 64);
                let mut r = 0;
                for i in 0..8 {
                    let x = self.dag.cut(a, 8 * i, 8);
                    let x = self.dag.is_zero(x);
                    let x = self.dag.not(x);
                    let x = self.dag.sext(x, 8);
                    r = if r == 0 { x } else { self.dag.cat(x, r) }
                }
                r
            }
            _ => {
                self.take();
                0
            }
        };
        match how[0] {
            arg::NO => {}
            arg::R if n != 0 => {
                let n = self.dag.zext(n, 64);
                self.put(c, o.d, n)
            }
            arg::R => self.clear(o.d),
            _ => self.set_v(o.d, [0; 32]),
        }
    }

    fn jump(&mut self, c: &mut Cpu, b: &Block) {
        match b.term {
            Term::Cond(cc, yes, no) if self.now.flags != Flags::Plain => {
                let n = self.cond(cc);
                let taken = c.regs.cond(cc);
                debug_assert_eq!(self.dag.val(n) == 1, taken, "condition {cc}");
                if (self.dag.val(n) == 1) == taken {
                    self.decide(n, if taken { no } else { yes })
                } else {
                    self.take()
                }
            }
            Term::IfReg(r, yes, no) if self.has(r) => {
                let n = self.dag.is_zero(self.now.r[r as usize]);
                self.decide(n, if self.dag.val(n) == 1 { yes } else { no })
            }
            Term::Reg(r) if self.has(r) => {
                let n = self.now.r[r as usize];
                let to = self.dag.val(n);
                let x = self.dag.con(to, 64);
                let x = self.dag.eq(n, x);
                self.held(x, Kind::Way, 0, to, n)
            }
            Term::Out(Out::SyscallIf(r), _) if c.regs.r[r as usize] == 0 || self.has(r) => {
                let n = self.arg(r, c.regs.r[r as usize], 64);
                let n = self.dag.is_zero(n);
                self.decide(n, 0);
                if c.regs.r[r as usize] != 0 {
                    self.asked = Some((Box::new(c.regs.clone()), is_call(&b.term)))
                }
            }
            Term::Out(..) => {
                if is_call(&b.term) && c.regs.arch == Arch::X86 {
                    self.clear(1);
                    self.clear(11)
                }
                self.asked = Some((Box::new(c.regs.clone()), is_call(&b.term)))
            }
            _ => {}
        }
    }

    fn returned(&mut self, m: &Machine) {
        let Some((old, call)) = self.asked.take() else { return };
        if call && has_system(m) {
            let raw = m.sys.log.since(m.sys.log.len().saturating_sub(1)).find_map(|e| match &e.what {
                What::Call { raw, .. } => Some(*raw),
                _ => None,
            });
            for r in (0..reg::COUNT as u8).filter(|r| self.has(*r)).collect::<Vec<_>>() {
                if raw.is_some_and(|w| w.contains(&old.r[r as usize])) {
                    if self.path.is_some() {
                        self.takes(self.now.r[r as usize], Kind::Way, true)
                    } else {
                        self.keep(self.now.r[r as usize]);
                    }
                }
            }
            self.clear(answer(&old))
        }
        if m.tid() == self.tid {
            self.changed(&m.cpu, &old, &[])
        }
    }

    fn answered(&mut self, m: &mut Machine, seen: &[Seen], flows: &[Flow]) {
        self.returned(m);
        if m.tid() != self.tid {
            let new = self.others.remove(&m.tid()).unwrap_or_default();
            let old = std::mem::replace(&mut self.now, new);
            self.others.insert(self.tid, old);
            self.tid = m.tid();
            let bits = |l: &mut dyn Iterator<Item = bool>| l.enumerate().fold(0, |s, (i, x)| s | (x as u128) << i);
            self.live_r = bits(&mut self.now.r.iter().map(|n| *n != 0)) as u64;
            self.live_v = bits(&mut self.now.v.iter().map(|d| *d != [0; 32]))
        }
        if self.path.is_some() {
            flows.iter().filter(|f| !f.into).for_each(|f| self.leaves(f))
        }
        for f in flows.iter().filter(|f| !f.into && matches!(f.place, Place::File(..) | Place::Stream(..))) {
            let part = wanted(&self.from, m, f.place, f.len).unwrap_or_default();
            for i in 0..f.len {
                let own = if i >= part.0 && i < part.1 { OWN } else { 0 };
                let n = self.shades.get(f.at + i);
                self.kept.set(labels::along(f.place, i), if n == 0 { own } else { n })
            }
        }
        for s in seen.iter().filter(|s| s.write) {
            self.shades.clear(s.at, s.len as usize)
        }
        self.shades.process(m.pid());
        for f in flows.iter().filter(|f| f.into) {
            let part = wanted(&self.from, m, f.place, f.len);
            let want = part.is_some();
            let (from, to) = part.unwrap_or_default();
            let mut b = vec![0; if want { f.len as usize } else { 0 }];
            if m.cpu.peek(f.at, &mut b) < b.len() {
                // a device register cannot be read a second time
                if let Place::Input(from) = f.place {
                    let d = m.sys.world.input.data.iter().skip(from as usize);
                    b.iter_mut().zip(d).for_each(|(b, d)| *b = *d)
                }
            }
            for i in 0..f.len {
                let p = labels::along(f.place, i);
                let n = match self.kept.get(p) {
                    OWN => 0,
                    0 if i >= from && i < to => self.input(Source::Place(p), b[i as usize]),
                    n => n,
                };
                self.shades.set(f.at + i, n)
            }
        }
    }

    fn swap(&mut self, c: &mut Cpu) {
        if let Some(s) = &mut c.shades {
            std::mem::swap(s, &mut self.shades)
        }
    }

    pub fn start(&mut self, c: &mut Cpu) {
        c.shades = Some(std::mem::take(&mut self.shades))
    }

    pub fn stop(&mut self, c: &mut Cpu) {
        if let Some(s) = c.shades.take() {
            self.shades = s
        }
    }

    pub fn reg(&mut self, c: &Cpu, r: u8) -> N {
        self.arg(r, c.regs.r[r as usize], 64)
    }

    pub fn vec(&mut self, c: &Cpu, r: u8, at: u8, n: u8) -> N {
        let v = c.regs.half(r as usize).bytes()[at as usize..]
            .iter()
            .take(n as usize)
            .rev()
            .fold(0, |v, b| v << 8 | *b as u64);
        let d = self.now.v[r as usize];
        self.join(&d[at as usize..][..n as usize], v)
    }

    pub fn eflags(&mut self, c: &Cpu, one: Option<u64>) -> N {
        self.old.flags = [c.regs.fl_k, c.regs.fl_a, c.regs.fl_b, c.regs.fl_r];
        match one.and_then(|f| PLACES.iter().position(|p| 1 << p == f)) {
            Some(i) => self.flag(i),
            None => {
                let (f, v) = (self.word(), self.dag.con(c.regs.eflags() & !ALL, 64));
                self.dag.or(f, v)
            }
        }
    }

    pub fn load(&mut self, c: &mut Cpu, at: N, n: u8) -> Option<N> {
        if self.dag.number(at).is_none() {
            if let Some(r) = self.look(c, at, n as usize) {
                return Some(r);
            }
        }
        let a = self.keep(at);
        let mut b = [0; 8];
        if c.peek(a, &mut b[..n as usize]) < n as usize {
            return None;
        }
        let d = self.shades.read(a, n as usize).unwrap_or_default();
        Some(self.join(&d[..n as usize], u64::from_le_bytes(b)))
    }
}

fn read_later(seen: &[Seen], s: Spot) -> bool {
    let Spot::Mem(at) = s else { return true };
    let on = |s: &Seen| at.wrapping_sub(s.at) < s.len as u64;
    seen.iter().rposition(|s| !s.write && on(s)) > seen.iter().position(|s| s.write && on(s))
}

impl Observer for Follower {
    const SPARSE: bool = true;
    fn live(&self) -> Regset {
        Regset {
            r: match self.free {
                Some(_) => u64::MAX,
                None if self.now.flags != Flags::Plain || !self.now.aside.is_empty() => self.live_r | FLAGS,
                None => self.live_r,
            },
            v: Regset::vectors(self.live_v),
        }
    }

    fn passed(&mut self, new: Regset) {
        let mut r = new.r & self.live_r;
        while r != 0 {
            self.clear(r.trailing_zeros() as u8);
            r &= r - 1
        }
        let mut v = (new.v as u128 | (new.v as u128) << reg::VECS) & self.live_v;
        while v != 0 {
            self.set_v(v.trailing_zeros() as u8, [0; 32]);
            v &= v - 1
        }
        if new.r & FLAGS != 0 {
            self.now.flags = Flags::Plain
        }
    }

    fn insn(&mut self, c: &mut Cpu, _: &Block, n: usize) -> bool {
        self.pc = c.regs.at();
        self.moves_on(c.icount + n as u64, c.regs.sp());
        let mut old = self.live_v & TEMPORARY;
        while old != 0 {
            self.set_v(old.trailing_zeros() as u8, [0; 32]);
            old &= old - 1
        }
        self.full = self.dag.full();
        self.full
    }

    fn before(&mut self, c: &mut Cpu, o: &Op) {
        if o.k == K::Big || o.k == K::Help && !matches!(o.help(), Help::Str) {
            let old = Box::new(c.regs.clone());
            let o = if o.k == K::Big { uses::really(c, &old, o) } else { *o };
            self.whole = Some((o, old))
        }
        let r = &c.regs.r;
        let at = |i: u8| r[i as usize % reg::COUNT];
        self.old = Before {
            a: at(o.a),
            b: at(o.b),
            c: at(o.c),
            d: at(o.d),
            rax: r[0],
            rdx: r[2],
            flags: [c.regs.fl_k, c.regs.fl_a, c.regs.fl_b, c.regs.fl_r],
            v: self.old.v,
        };
        if o.k == K::V {
            self.old.v = [o.a, o.b, o.c].map(|i| c.regs.v[i as usize % reg::VECS])
        } else if o.k == K::Fn && o.v == WIDE {
            self.halves = wide::split(o).map(|two| two.map(|o| (o, [o.a, o.b, o.c].map(|i| c.regs.half(i as usize)))))
        }
    }

    fn after(&mut self, c: &mut Cpu, o: &Op, seen: &[Seen]) {
        match o.k {
            K::Load | K::VLoad | K::Store | K::VStore | K::LoadIf | K::StoreIf => {
                self.swap(c);
                self.memory(c, o, seen);
                self.swap(c)
            }
            K::Help => {
                self.swap(c);
                self.help(c, o, seen);
                self.swap(c)
            }
            K::Big => {
                self.swap(c);
                let (o, old) = self.whole.take().unwrap();
                self.anything(c, &old, &o, seen);
                self.swap(c)
            }
            K::V => self.vector(c, o),
            K::Fn if o.v == WIDE => self.wide(c, o),
            K::Fn => self.family(c, o),
            _ => self.int(c, o),
        }
    }

    fn end(&mut self, c: &mut Cpu, b: &Block) {
        self.jump(c, b);
        if let Some(p) = &mut self.path {
            p.from_where(c)
        }
    }
}

impl Watcher for Follower {
    fn system(&mut self, m: &mut Machine, seen: &[Seen], flows: &[Flow]) {
        self.swap(&mut m.cpu);
        self.answered(m, seen, flows);
        self.swap(&mut m.cpu);
        if let Some(w) = self.path.as_mut().and_then(|p| p.who.as_mut()) {
            w.loaded(m)
        }
    }
}

pub mod free;
pub mod path;
#[cfg(test)]
mod tests;
