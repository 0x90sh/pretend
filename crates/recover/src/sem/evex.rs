//! What EVEX adds to vector instructions: write masks, one value for all lanes from memory, rounding
//! in the instruction itself, and operations on mask registers.

use super::flags::{A, C, O, P, S, Z};
use super::parts::{lane, part, zeros};
use super::table::{on_masks, ternary, whole, Logic, OnMasks, Step, What};
use super::{int, Cx, Next};
use iced_x86::{EncodingKind, MemorySize, Mnemonic, OpKind, Register, RoundingControl};
use pretend_ssa::wide::{lanes_of, mask_of};
use pretend_ssa::{Cmp, Op, Round, Turn, Ty, Val};

/// The lanes of the memory operand that a mask leaves out. Nothing for instructions that read all.
fn lanes_in_memory(w: What) -> Option<Ty> {
    use What::*;
    Some(whole(match w {
        Each(l, _) | Map(l, _) | Logic(_, l) | Shift(l, _) | Scalar(l, _) | Round(l) | RoundOne(l) => l,
        Equal(l) | Greater(l) | Compare(l) | CompareOne(l) | CompareBy(l, _) | TestBits(l, _) => l,
        Fma(l, ..) | FmaOne(l, ..) | FmaMix(l, ..) | Ternary(l) | BlendMask(l) => l,
        Funnel { lane, .. } => lane,
        MulEven(_) => Ty::I64,
        Extend(from, ..) | Convert(from, ..) | ConvertOne(from, _) => from,
        _ => return None,
    }))
}

impl Cx<'_, '_, '_> {
    fn is_evex(&self) -> bool {
        self.i.code().encoding() == EncodingKind::EVEX
    }

    /// Whether everything that the instruction uses is followed. Asks for it otherwise.
    pub fn is_followed(&mut self) -> bool {
        let i = self.i;
        let mut regs = (0..i.op_count()).filter(|n| i.op_kind(*n) == OpKind::Register).map(|n| i.op_register(n));
        if i.code().encoding() == EncodingKind::MVEX {
            return false;
        }
        if (self.is_evex() || regs.any(|r| r.is_k())) && self.p.full() != Ty::V512 {
            self.p.wider();
            return false;
        }
        true
    }

    /// The size of the vectors that the instruction is about.
    pub fn length(&self) -> Ty {
        match self.i.code().op_code().l() {
            0 => Ty::V128,
            1 => Ty::V256,
            _ => Ty::V512,
        }
    }

    fn mask(&mut self, r: Register) -> Val {
        self.whole_mask(r.number() as u8)
    }

    /// A whole mask register.
    pub fn whole_mask(&mut self, k: u8) -> Val {
        match self.p.mask(self.b, k) {
            Some(v) => v,
            None => self.b.undef(Ty::I64),
        }
    }

    /// The write mask, if the instruction has one that leaves something out.
    pub fn write_mask(&mut self) -> Option<Val> {
        let r = self.i.op_mask();
        if r == Register::None {
            return None;
        }
        let v = self.mask(r);
        (self.b.f.con(v) != Some(u64::MAX)).then_some(v)
    }

    /// The lowest bits of a mask register for a vector with lanes of this type.
    fn cut(&mut self, m: Val, ty: Ty, l: Ty, count: u32) -> Val {
        let to = mask_of(ty, l);
        let m = part(self.b, m, 0, to);
        if count >= to.bits() {
            return m;
        }
        self.b.with(Op::And, m, (1 << count) - 1)
    }

    /// What stays where the mask has no bit.
    fn unwritten(&mut self, ty: Ty) -> Val {
        if self.i.zeroing_masking() {
            zeros(self.b, ty)
        } else {
            self.slice(self.i.op0_register(), 0, ty)
        }
    }

    /// The result with the write mask. Everything above `count` lanes is written in any case.
    pub fn masked(&mut self, l: Ty, v: Val, count: u32) -> Val {
        let Some(m) = self.write_mask() else { return v };
        let (ty, l) = (self.b.f.ty(v), whole(l));
        let all = lanes_of(ty, l);
        let m = part(self.b, m, 0, mask_of(ty, l));
        let above = if count < 64 { all & !((1 << count) - 1) } else { 0 };
        let m = if above != 0 { self.b.with(Op::Or, m, above) } else { m };
        let old = self.unwritten(ty);
        match self.b.f.con(m).map(|m| m & all) {
            Some(0) => old,
            Some(m) if m == all => v,
            _ => self.blend(l, m, v, old),
        }
    }

    /// The same for one number.
    pub fn masked_one(&mut self, v: Val) -> Val {
        let Some(m) = self.write_mask() else { return v };
        let ty = self.b.f.ty(v);
        let old = self.unwritten(Ty::V128);
        let old = lane(self.b, old, 0, ty);
        let c = part(self.b, m, 0, Ty::I1);
        self.b.select(c, v, old)
    }

    /// Part of the memory operand, with zeros for the lanes that a mask register does not select.
    fn load_lanes(&mut self, ty: Ty, l: Ty, m: Val) -> Val {
        let (space, at) = self.ea();
        let big = if ty.bytes() < 16 { Ty::V128 } else { ty };
        let count = ty.bytes() / l.bytes();
        let m = self.cut(m, big, l, count);
        if big != ty && self.b.f.con(m) == Some((1 << count) - 1) {
            return self.p.load(self.b, space, ty, at);
        }
        let zero = zeros(self.b, big);
        let v = self.load_some(space, l, at, m, zero);
        lane(self.b, v, 0, ty)
    }

    /// Stores the lowest lanes of a vector, as far as the write mask allows.
    pub fn store_lanes(&mut self, l: Ty, v: Val, count: u32) {
        let (l, ty) = (whole(l), self.b.f.ty(v));
        let (space, at) = self.ea();
        let bytes = count * l.bytes();
        match self.write_mask() {
            Some(m) => {
                let m = self.cut(m, ty, l, count);
                self.store_some(space, l, at, m, v)
            }
            None => {
                let v = if bytes < 16 { lane(self.b, v, 0, int(bytes as usize)) } else { v };
                self.p.store(self.b, space, at, v)
            }
        }
    }

    /// Whether any lane of a group is written, for every one of `groups` lanes that follow each other.
    fn any_of(&mut self, m: Val, count: u32, groups: u32) -> Val {
        let mut m = self.cut(m, Ty::V512, Ty::I8, count);
        let mut n = count / 2;
        while n >= groups {
            let high = self.b.with(Op::Shr, m, n as u64);
            m = self.b.bin(Op::Or, m, high);
            n /= 2
        }
        m
    }

    /// The type of one value in memory that goes to all lanes.
    fn single(&self) -> Ty {
        match self.i.memory_size().element_type() {
            MemorySize::Float32 => Ty::F32,
            MemorySize::Float64 => Ty::F64,
            _ => int(self.i.memory_size().size()),
        }
    }

    /// The memory operand, of which `count` lanes are used.
    pub fn from_lanes(&mut self, ty: Ty, bytes: u32) -> Val {
        let by = self.by.zip(self.write_mask());
        if !self.i.is_broadcast() {
            return match by {
                Some((l, m)) => self.load_lanes(ty, l, m),
                None => {
                    let (space, at) = self.ea();
                    self.p.load(self.b, space, ty, at)
                }
            };
        }
        let one = self.single();
        let v = match by {
            Some((l, m)) => {
                let any = self.any_of(m, bytes / l.bytes(), 1);
                self.load_lanes(one, l, any)
            }
            None => {
                let (space, at) = self.ea();
                self.p.load(self.b, space, one, at)
            }
        };
        self.b.pure(Op::Splat, ty, &[v])
    }

    /// A part of memory for all lanes of a vector.
    pub fn splat_from(&mut self, of: Ty, l: Ty, ty: Ty) -> Val {
        let l = whole(l);
        match self.write_mask() {
            Some(m) => {
                let m = self.any_of(m, ty.bytes() / l.bytes(), of.bytes() / l.bytes());
                self.load_lanes(of, l, m)
            }
            None => self.low(1, of),
        }
    }

    pub fn embedded(&self) -> Option<Round> {
        Some(match self.i.rounding_control() {
            RoundingControl::None => return None,
            RoundingControl::RoundToNearest => Round::Near,
            RoundingControl::RoundDown => Round::Down,
            RoundingControl::RoundUp => Round::Up,
            RoundingControl::RoundTowardZero => Round::Zero,
        })
    }

    /// An operation on lanes, with the rounding and the mask that the instruction names.
    pub fn with_modes(&mut self, w: What) -> bool {
        if !self.is_evex() {
            return self.lanes(w);
        }
        self.by = lanes_in_memory(w);
        if matches!(w, What::Shift(..)) && self.i.op_kind(self.i.op_count() - 1) != OpKind::Immediate8 {
            self.by = None
        }
        let to_int = matches!(w, What::ToInt(..) | What::Convert(_, _, Turn::ToS(_) | Turn::ToU(_)));
        let Some(how) = self.embedded().filter(|_| !to_int) else { return self.lanes(w) };
        let Some(old) = self.p.mxcsr(self.b) else { return false };
        if super::round_of(self.b.f, old, 13) == Some(how) {
            return self.lanes(w);
        }
        let field = match how {
            Round::Down => 1,
            Round::Up => 2,
            Round::Zero => 3,
            _ => 0,
        };
        let v = self.b.with(Op::And, old, !0x6000 & Ty::I32.mask());
        let v = self.b.with(Op::Or, v, field << 13);
        self.set_mode(v);
        let done = self.lanes(w);
        self.set_mode(old);
        done
    }

    /// Writes a mask register, or the lanes of a vector for the older forms of a comparison.
    pub fn out_compared(&mut self, l: Ty, m: Val, ty: Ty) {
        if !self.i.op0_register().is_k() {
            let v = self.spread(ty, l, m);
            return self.out(l, v);
        }
        self.out_mask(m)
    }

    pub fn out_mask(&mut self, m: Val) {
        let mut v = self.b.zext(m, Ty::I64);
        if let Some(k) = self.write_mask() {
            v = self.b.bin(Op::And, v, k)
        }
        self.p.set_mask(self.b, self.i.op0_register().number() as u8, v)
    }

    /// A move of one number, with a mask.
    pub fn move_one(&mut self, ty: Ty) -> bool {
        let i = self.i;
        let l = whole(ty);
        self.by = Some(l);
        if self.from_memory(0) {
            let v = self.slice(i.op1_register(), 0, Ty::V128);
            self.store_lanes(l, v, 1);
            return true;
        }
        let n = i.op_count() - 1;
        let v = self.low(n, ty);
        if self.from_memory(n) {
            let v = self.masked_one(v);
            let v = self.only(v);
            self.set_xmm(i.op0_register(), v, true)
        } else {
            self.scalar(v)
        }
        true
    }

    /// Any function of three operands by its truth table.
    pub fn by_table(&mut self, table: u8, of: [Val; 3]) -> Val {
        let ty = self.b.f.ty(of[0]);
        match ternary(table) {
            Step::Zero => zeros(self.b, ty),
            Step::Ones => self.in_lanes(ty, Ty::I64, u64::MAX),
            Step::Operand(n) => of[n as usize],
            Step::Not(t) => {
                let v = self.by_table(t, of);
                self.b.un(Op::Not, v)
            }
            Step::Join(l, x, y) => {
                let (x, y) = (self.by_table(x, of), self.by_table(y, of));
                self.logic(l, x, y)
            }
        }
    }

    /// The lanes that the mask selects, next to each other.
    pub fn compress(&mut self, l: Ty) {
        let l = whole(l);
        let ty = self.size_of(1);
        let v = self.low(1, ty);
        let count = ty.bytes() / l.bytes();
        let Some(m) = self.write_mask() else {
            return if self.from_memory(0) { self.store_lanes(l, v, count) } else { self.out(l, v) };
        };
        let m = self.cut(m, ty, l, count);
        if self.from_memory(0) {
            let zero = zeros(self.b, ty);
            let v = self.b.pure(Op::Compress(l), ty, &[m, v, zero]);
            let some = self.first_of(m);
            let (space, at) = self.ea();
            let some = part(self.b, some, 0, mask_of(ty, l));
            self.store_some(space, l, at, some, v)
        } else {
            let old = self.unwritten(ty);
            let v = self.b.pure(Op::Compress(l), ty, &[m, v, old]);
            self.set_xmm(self.i.op0_register(), v, true)
        }
    }

    pub fn expand(&mut self, l: Ty) {
        let l = whole(l);
        let ty = self.size_of(0);
        let Some(m) = self.write_mask() else {
            let v = self.low(1, ty);
            return self.out(l, v);
        };
        let m = self.cut(m, ty, l, ty.bytes() / l.bytes());
        let v = if self.from_memory(1) {
            let some = self.first_of(m);
            self.load_lanes(ty, l, some)
        } else {
            self.low(1, ty)
        };
        let old = self.unwritten(ty);
        let v = self.b.pure(Op::Expand(l), ty, &[m, v, old]);
        self.set_xmm(self.i.op0_register(), v, true)
    }

    /// As many of the lowest bits as a mask has.
    fn first_of(&mut self, m: Val) -> Val {
        let m = self.b.zext(m, Ty::I64);
        let n = self.b.un(Op::Popcnt, m);
        let one = self.b.con(Ty::I64, 1);
        let end = self.b.bin(Op::Shl, one, n);
        self.b.with(Op::Sub, end, 1)
    }

    /// Comparisons of integers by an immediate.
    pub fn compare_by(&mut self, l: Ty, signed: bool, how: u8, (x, y): (Val, Val)) -> Val {
        let (less, same) = if signed { (Cmp::Slt, Cmp::Sle) } else { (Cmp::Ult, Cmp::Ule) };
        match how & 7 {
            0 => self.each_cmp(l, Cmp::Eq, x, y),
            1 => self.each_cmp(l, less, x, y),
            2 => self.each_cmp(l, same, x, y),
            4 => self.each_cmp(l, Cmp::Ne, x, y),
            5 => self.each_cmp(l, same, y, x),
            6 => self.each_cmp(l, less, y, x),
            how => {
                let ty = self.b.f.ty(x);
                self.b.con(mask_of(ty, l), if how == 7 { lanes_of(ty, l) } else { 0 })
            }
        }
    }

    pub fn low_mask(&mut self, n: u32, ty: Ty) -> Val {
        let v = self.mask(self.i.op_register(n));
        part(self.b, v, 0, ty)
    }

    /// Instructions on mask registers. Nothing if it is none of them.
    pub fn masks(&mut self, m: Mnemonic) -> Option<Next> {
        let (what, ty) = on_masks(m)?;
        let i = self.i;
        let bits = ty.bits() as u64;
        let v = match what {
            OnMasks::Move => {
                let v = if i.op1_kind() == OpKind::Register && i.op1_register().is_k() {
                    self.low_mask(1, ty)
                } else {
                    let v = self.get(1, ty);
                    self.b.fit(v, ty)
                };
                if i.op0_kind() == OpKind::Memory {
                    let (space, at) = self.ea();
                    self.p.store(self.b, space, at, v);
                    return Some(Next::On);
                }
                if i.op0_register().is_gpr() {
                    let v = self.b.fit(v, super::native::ty_of(i.op0_register()));
                    self.write(i.op0_register(), v);
                    return Some(Next::On);
                }
                v
            }
            OnMasks::Not => {
                let v = self.low_mask(1, ty);
                self.b.un(Op::Not, v)
            }
            OnMasks::Shift(left) => {
                let v = self.low_mask(1, ty);
                match i.immediate8() as u64 {
                    n if n >= bits => self.b.con(ty, 0),
                    n => self.b.with(if left { Op::Shl } else { Op::Shr }, v, n),
                }
            }
            OnMasks::Join => {
                let half = int(ty.bytes() as usize / 2);
                let (high, low) = (self.low_mask(1, half), self.low_mask(2, half));
                let (high, low) = (self.b.zext(high, ty), self.b.zext(low, ty));
                let high = self.b.with(Op::Shl, high, bits / 2);
                self.b.bin(Op::Or, high, low)
            }
            OnMasks::OrTest | OnMasks::Test => {
                let (x, y) = (self.low_mask(0, ty), self.low_mask(1, ty));
                if what == OnMasks::Test {
                    self.flag(Z, |s| {
                        let v = s.b.bin(Op::And, x, y);
                        s.is_zero(v)
                    });
                    self.flag(C, |s| {
                        let v = s.logic(Logic::Andn, x, y);
                        s.is_zero(v)
                    })
                } else {
                    let v = self.b.bin(Op::Or, x, y);
                    self.flag(Z, |s| s.is_zero(v));
                    self.flag(C, |s| s.b.with(Op::Eq, v, ty.mask()))
                }
                [S, O, A, P].into_iter().for_each(|f| self.flag_is(f, false));
                return Some(Next::On);
            }
            OnMasks::Add | OnMasks::Logic(..) => {
                let (x, y) = (self.low_mask(1, ty), self.low_mask(2, ty));
                match what {
                    OnMasks::Logic(l, inverted) => {
                        let v = self.logic(l, x, y);
                        if inverted {
                            self.b.un(Op::Not, v)
                        } else {
                            v
                        }
                    }
                    _ => self.b.bin(Op::Add, x, y),
                }
            }
        };
        self.out_mask(v);
        Some(Next::On)
    }
}
