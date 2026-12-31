//! Parts of random functions that keep their values and their next step where a reader does not see them: in a
//! structure behind a pointer, in small numbers that follow from each other, and in registers with other names.

use super::{Maker, Wish, DATA, LOW};
use crate::abi::{Abi, Part, RegSet, Spot, RDX};
use crate::{Bb, Edge, End, Level, Mem, Op, Ty, Val};

/// Fields that everything uses, each as large as an address. The one behind them holds the number of a part.
const FIELDS: u64 = 6;
/// A place of the frame that hardly anything else is written to.
const STATE: i64 = -0x10;
/// In memory of the caller, behind all arguments.
const OUTER: i64 = 0x40;

/// Where vectors and masks come from and go to.
pub fn registers(w: &Wish) -> Vec<Part> {
    let part = |at: Spot, ty: Ty| Part { at, ty };
    let first = part(Spot::Vec(1), Ty::V128);
    match w.wide {
        Some(Level::Avx512) if w.bits == 64 => {
            let high = [(Spot::Vec(17), Ty::V512), (Spot::Vec(30), Ty::V256), (Spot::Mask(1), Ty::I64)];
            [first].into_iter().chain(high.map(|(at, ty)| part(at, ty))).collect()
        }
        Some(l) if l >= Level::Avx => vec![first, part(Spot::Vec(6), Ty::V256)],
        _ => vec![first, part(Spot::Vec(6), Ty::V128)],
    }
}

impl Maker<'_> {
    /// Pointers from the caller, one that is loaded once, and memory of the program, the caller or the function.
    pub(super) fn structures(&mut self) {
        for _ in 0..1 + self.r.below(2) {
            // an address in new memory must not look like one that a call may get
            let first = self.bases.first().copied().filter(|v| self.b.f.op(*v) != Op::Alloc);
            if let Some(v) = first.filter(|_| self.r.chance(30)) {
                let at = self.b.with(Op::Add, v, 8);
                self.bases.push(at);
                continue;
            }
            let given = self.reg();
            let at = match self.r.below(8) {
                0 => {
                    let at = self.b.with(Op::Add, given, 0x40);
                    self.b.load(Mem::FLAT, self.word, at)
                }
                1 => self.b.image((DATA + 0x20) & self.word.mask()),
                2 => self.b.stack(OUTER),
                3 if self.w.stack => self.b.stack(LOW),
                4 if self.w.alloc => {
                    let size = self.b.word(0x60);
                    let at = self.b.alloc(size);
                    for i in 0..=FIELDS {
                        let (at, v) = (self.b.with(Op::Add, at, i * self.word.bytes() as u64), self.reg());
                        self.b.store(Mem::FLAT, at, v);
                    }
                    at
                }
                _ => given,
            };
            self.bases.push(at)
        }
    }

    /// A load or a store of a part of a register.
    fn touch(&mut self, at: Val, ty: Ty) {
        if self.r.chance(50) {
            let v = self.b.load(Mem::FLAT, ty, at);
            self.write(v)
        } else {
            let v = self.part(ty);
            self.b.store(Mem::FLAT, at, v);
        }
    }

    /// An access to a structure, or one to other memory that can be the same.
    pub(super) fn field(&mut self) {
        let (ty, word) = (self.width(), self.word.bytes() as u64);
        let (base, size) = (self.r.pick(&self.bases), ty.bytes() as u64);
        let part = if self.r.chance(15) { self.r.below(word / size) * size } else { 0 };
        let at = self.b.with(Op::Add, base, word * self.r.below(FIELDS) + part);
        match self.r.below(12) {
            0..=6 => self.touch(at, ty),
            7 | 8 => {
                let (old, x) = (self.b.load(Mem::FLAT, ty, at), self.operand(ty));
                let op = self.r.pick(&[Op::Add, Op::Sub, Op::Xor, Op::And]);
                let v = self.b.bin(op, old, x);
                self.b.store(Mem::FLAT, at, v);
                if self.r.chance(50) {
                    self.write(v)
                }
            }
            9 => {
                let i = self.reg();
                let i = self.b.with(Op::And, i, 3);
                let i = self.b.with(Op::Mul, i, word);
                let at = self.b.bin(Op::Add, base, i);
                self.touch(at, self.word)
            }
            10 => {
                let p = self.b.load(Mem::FLAT, self.word, at);
                let at = self.b.with(Op::Add, p, word * self.r.below(3));
                self.touch(at, ty)
            }
            _ => {
                let p = self.reg();
                let at = self.b.with(Op::Add, p, word * self.r.below(3));
                self.touch(at, ty)
            }
        }
    }

    /// Different numbers below 256, some of them next to each other.
    fn numbers(&mut self, n: usize) -> Vec<u64> {
        let (first, step): (u64, u64) = self.r.pick(&[(0, 1), (0, 1), (1, 1), (0x41, 1), (3, 37), (200, 91)]);
        let mut all: Vec<u64> = (0..n as u64).map(|i| (first + i * step) % 256).collect();
        if self.r.chance(60) {
            for i in (1..n).rev() {
                let k = self.r.below(i as u64 + 1) as usize;
                all.swap(i, k)
            }
        }
        all
    }

    /// The number of the next part, as it is or calculated from the last one.
    fn after(&mut self, state: Val, now: u64, next: u64) -> Val {
        let ty = self.b.f.ty(state);
        let more = next.wrapping_sub(now);
        match self.r.below(6) {
            0 => self.b.with(Op::Add, state, more),
            1 => self.b.with(Op::Xor, state, now ^ next),
            2 => {
                // a sum as what differs and twice what both have
                let (x, y) = (self.b.with(Op::Xor, state, more), self.b.with(Op::And, state, more));
                let y = self.b.with(Op::Shl, y, 1);
                self.b.bin(Op::Add, x, y)
            }
            3 => {
                let x = self.b.with(Op::Mul, state, 5);
                self.b.with(Op::Add, x, next.wrapping_sub(now.wrapping_mul(5)))
            }
            _ => self.b.con(ty, next),
        }
    }

    /// One of two next parts, as a choice or from the bit of the condition.
    fn either(&mut self, state: Val, now: u64, next: [u64; 2]) -> Val {
        let (c, ty) = (self.condition(), self.b.f.ty(state));
        if self.r.chance(60) {
            let (x, y) = (self.after(state, now, next[0]), self.after(state, now, next[1]));
            return self.b.select(c, x, y);
        }
        let c = self.b.zext(c, ty);
        let c = self.b.with(Op::Mul, c, next[0].wrapping_sub(next[1]));
        self.b.with(Op::Add, c, next[1])
    }

    /// Back to the start of the dispatcher, with the next number as a variable or in memory.
    fn turn(&mut self, head: Bb, rounds: Val, home: Option<Val>, next: Val) {
        let mut e = self.edge(head);
        e.args.push(rounds);
        match home {
            Some(at) => {
                self.b.store(Mem::FLAT, at, next);
            }
            None => e.args.push(next),
        }
        self.end(End::Jump(e))
    }

    /// Parts that a dispatcher runs in an order given by small numbers, up to three times all of them.
    pub(super) fn dispatcher(&mut self, depth: usize) {
        let n = 2 + self.r.below(5) as usize;
        let numbers = self.numbers(n + 1);
        let ty = self.r.pick(&[Ty::I8, Ty::I32, Ty::I32, self.word]);
        let home = match self.r.below(3) {
            0 if self.w.stack => Some(self.b.stack(STATE)),
            1 if !self.bases.is_empty() => {
                let base = self.r.pick(&self.bases);
                Some(self.b.with(Op::Add, base, FIELDS * self.word.bytes() as u64))
            }
            _ => None,
        };
        let head = self.join();
        let rounds = self.b.f.new_param(head, self.word);
        let (first, times) = (self.b.con(ty, numbers[0]), self.b.con(self.word, self.r.below(3)));
        self.turn(head, times, home, first);
        self.enter(head);
        self.regs.pop();
        let state = match home {
            Some(at) => self.b.load(Mem::FLAT, ty, at),
            None => self.b.f.new_param(head, ty),
        };
        let old = self.regs.clone();
        let on = self.join();
        let parts: Vec<Bb> = (0..n).map(|_| self.inner()).collect();
        self.decide(state, &numbers, &parts, on, home.is_none());
        self.deep += 1;
        for (i, part) in parts.into_iter().enumerate() {
            self.b.go(part);
            self.regs = old.clone();
            self.block(depth.saturating_sub(2));
            let state = match home {
                Some(at) if self.r.chance(30) => self.b.load(Mem::FLAT, ty, at),
                _ => state,
            };
            let mut left = rounds;
            let next = if i + 1 == n && self.r.chance(50) {
                let is_last = self.b.with(Op::Eq, rounds, 0);
                left = self.b.with(Op::Sub, rounds, 1);
                let to = numbers[self.r.below(n as u64) as usize];
                let (out, back) = (self.after(state, numbers[i], numbers[n]), self.after(state, numbers[i], to));
                self.b.select(is_last, out, back)
            } else if i + 1 < n && self.r.chance(50) {
                let far = i + 2 + self.r.below((n - i - 1) as u64) as usize;
                self.either(state, numbers[i], [numbers[i + 1], numbers[far]])
            } else {
                self.after(state, numbers[i], numbers[i + 1])
            };
            self.turn(head, left, home, next)
        }
        self.deep -= 1;
        self.enter(on)
    }

    /// Finds the part for a number, the last one leaves. Without a test for each number only if every value is one.
    fn decide(&mut self, state: Val, numbers: &[u64], parts: &[Bb], on: Bb, is_sure: bool) {
        let all: Vec<(u64, Bb)> = numbers.iter().copied().zip(parts.iter().copied()).collect();
        match self.r.below(3 + is_sure as u64) {
            0 => {
                let other = self.edge(on);
                let list = all.into_iter().map(|(k, b)| (k, Edge::new(b))).collect();
                self.end(End::Switch(state, list, Some(other)))
            }
            1 => self.one_by_one(state, all, on),
            2 => {
                // by the lowest bit first
                let bit = self.b.trunc(state, Ty::I1);
                let (odd, even) = (self.inner(), self.inner());
                self.end(End::If(bit, Edge::new(odd), Edge::new(even)));
                for (b, k) in [(odd, 1), (even, 0)] {
                    self.b.go(b);
                    self.one_by_one(state, all.iter().copied().filter(|x| x.0 & 1 == k).collect(), on)
                }
            }
            _ => {
                let mut all: Vec<(u64, Option<Bb>)> = all.into_iter().map(|(k, b)| (k, Some(b))).collect();
                all.push((numbers[parts.len()], None));
                all.sort_unstable_by_key(|x| x.0);
                self.halves(state, &all, on)
            }
        }
    }

    fn one_by_one(&mut self, state: Val, all: Vec<(u64, Bb)>, on: Bb) {
        for (k, b) in all {
            let (c, miss) = (self.b.with(Op::Eq, state, k), self.inner());
            self.end(End::If(c, Edge::new(b), Edge::new(miss)));
            self.b.go(miss)
        }
        let out = self.edge(on);
        self.end(End::Jump(out))
    }

    fn halves(&mut self, state: Val, all: &[(u64, Option<Bb>)], on: Bb) {
        if let [x] = all {
            let e = x.1.map_or_else(|| self.edge(on), Edge::new);
            return self.end(End::Jump(e));
        }
        let (low, high) = all.split_at(all.len() / 2);
        let c = self.b.with(Op::Ult, state, high[0].0);
        let (x, y) = (self.inner(), self.inner());
        self.end(End::If(c, Edge::new(x), Edge::new(y)));
        self.b.go(x);
        self.halves(state, low, on);
        self.b.go(y);
        self.halves(state, high, on)
    }

    /// The value with a part of a register in it.
    fn mixed(&mut self, v: Val) -> Val {
        let (ty, x) = (self.b.f.ty(v), self.part(Ty::I32));
        if ty.is_int() {
            let x = self.b.fit(x, ty);
            return self.b.bin(Op::Add, v, x);
        }
        let x = self.b.pure(Op::Splat, ty, &[x]);
        self.b.pure(Op::Xor, ty, &[v, x])
    }

    /// Goes on with a value of any type, in a register or on the stack.
    pub(super) fn keep(&mut self, v: Val) {
        let ty = self.b.f.ty(v);
        if ty.is_int() {
            let v = self.b.fit(v, self.word);
            return self.set(v);
        }
        if self.w.stack && self.r.chance(50) {
            let at = self.slot(ty.bytes() as i64);
            self.b.store(Mem::FLAT, at, v);
            return;
        }
        let at = self.r.below(ty.bytes() as u64 / 4) as u8 * 4;
        let v = self.b.pure(Op::Lane(at), Ty::I32, &[v]);
        self.write(v)
    }

    pub(super) fn other(&mut self) {
        let (_, v) = self.r.pick(&self.others);
        let v = self.mixed(v);
        self.keep(v)
    }

    /// More arguments and results for a call, and registers of AVX-512 that it leaves alone.
    pub(super) fn more(&mut self, abi: &mut Abi, args: &mut Vec<Val>) {
        for (p, v) in self.others.clone() {
            if self.r.chance(50) {
                abi.params.push(p);
                args.push(if self.r.chance(50) { v } else { self.mixed(v) })
            }
            if self.r.chance(50) {
                abi.rets.push(p)
            }
        }
        if self.r.chance(50) {
            abi.rets.push(Part { at: Spot::Reg(RDX), ty: self.word })
        }
        if self.r.chance(50) {
            abi.keeps = abi.keeps.either(RegSet::RARE)
        }
        abi.keeps = abi.keeps.without(abi.rets.iter().map(|p| p.at).collect())
    }

    /// The results after the first two: a register, and vectors and masks that changed or came back.
    pub(super) fn results(&mut self) -> Vec<Val> {
        if !self.w.many {
            return vec![];
        }
        let mut all = vec![self.reg()];
        for (p, v) in self.others.clone() {
            all.push(match self.r.below(4) {
                0 => v,
                1 if self.w.stack && p.ty.is_vector() => {
                    let at = self.slot(p.ty.bytes() as i64);
                    self.b.load(Mem::FLAT, p.ty, at)
                }
                _ => self.mixed(v),
            })
        }
        all
    }
}
