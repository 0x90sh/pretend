//! String instructions. A known number of steps becomes single loads and stores.

use super::flags::{C, D};
use super::parts::{offset, part};
use super::{int, Cx, Next, Touch};
use iced_x86::{Mnemonic as M, OpKind, Register};
use pretend_ssa::{Effects, Mem, Op, Place, Spot, Ty, Val};

/// Loads or stores that take the place of one instruction.
const MOST: u64 = 32;
/// Steps of a comparison whose operands are all known.
const MOST_KNOWN: u64 = 1 << 12;

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Move,
    Compare,
    Store,
    Load,
    Scan,
}

impl Kind {
    fn compares(self) -> bool {
        matches!(self, Kind::Compare | Kind::Scan)
    }
}

impl Cx<'_, '_, '_> {
    pub fn string(&mut self, m: M) -> Next {
        use Kind::*;
        let (kind, ty) = match m {
            M::Movsb => (Move, Ty::I8),
            M::Movsw => (Move, Ty::I16),
            M::Movsd => (Move, Ty::I32),
            M::Movsq => (Move, Ty::I64),
            M::Cmpsb => (Compare, Ty::I8),
            M::Cmpsw => (Compare, Ty::I16),
            M::Cmpsd => (Compare, Ty::I32),
            M::Cmpsq => (Compare, Ty::I64),
            M::Stosb => (Store, Ty::I8),
            M::Stosw => (Store, Ty::I16),
            M::Stosd => (Store, Ty::I32),
            M::Stosq => (Store, Ty::I64),
            M::Lodsb => (Load, Ty::I8),
            M::Lodsw => (Load, Ty::I16),
            M::Lodsd => (Load, Ty::I32),
            M::Lodsq => (Load, Ty::I64),
            M::Scasb => (Scan, Ty::I8),
            M::Scasw => (Scan, Ty::I16),
            M::Scasd => (Scan, Ty::I32),
            M::Scasq => (Scan, Ty::I64),
            _ => return self.native(),
        };
        let i = self.i;
        let short = (0..i.op_count())
            .find_map(|n| match i.op_kind(n) {
                OpKind::MemorySegSI | OpKind::MemoryESDI => Some(2),
                OpKind::MemorySegESI | OpKind::MemoryESEDI => Some(4),
                OpKind::MemorySegRSI | OpKind::MemoryESRDI => Some(8),
                _ => None,
            })
            .unwrap_or(8);
        let wide = int(short);
        let reg = |n: u8| Self::named(n, wide);
        if !(i.has_rep_prefix() || i.has_repne_prefix()) {
            let (si, di) = (self.pointer(kind, 6, reg(6)), self.pointer(kind, 7, reg(7)));
            self.once(kind, ty, si, di);
            self.advance(kind, ty, wide, 1);
            return Next::On;
        }
        let n = self.read(reg(1));
        let back = self.p.flag(self.b, D);
        match (self.b.f.con(n), self.b.f.con(back)) {
            (Some(0), _) => Next::On,
            (Some(n), Some(d)) if self.all(kind, ty, wide, n, d == 1) => Next::On,
            _ => self.repeated(kind, ty, wide, n, back),
        }
    }

    /// The address in RSI or RDI if the instruction uses it.
    fn pointer(&mut self, kind: Kind, n: u8, r: Register) -> Option<Val> {
        let used = match n {
            6 => !matches!(kind, Kind::Store | Kind::Scan),
            _ => kind != Kind::Load,
        };
        used.then(|| {
            let v = self.read(r);
            self.b.zext(v, self.word)
        })
    }

    fn source(&self) -> Mem {
        self.space_of(self.i.segment_prefix())
    }

    /// One step. Returns the values that were compared.
    fn once(&mut self, kind: Kind, ty: Ty, si: Option<Val>, di: Option<Val>) -> Option<(Val, Val)> {
        let source = self.source();
        let acc = Self::named(0, ty);
        let from = match si {
            Some(at) => self.p.load(self.b, source, ty, at),
            None => self.read(acc),
        };
        match (kind, di) {
            (Kind::Load, _) | (_, None) => {
                self.write(acc, from);
                None
            }
            (Kind::Move | Kind::Store, Some(at)) => {
                self.p.store(self.b, Mem::FLAT, at, from);
                None
            }
            (_, Some(at)) => {
                let y = self.p.load(self.b, Mem::FLAT, ty, at);
                self.compared(from, y);
                Some((from, y))
            }
        }
    }

    fn compared(&mut self, x: Val, y: Val) {
        let r = super::parts::sub(self.b, x, y);
        self.by_sub(x, y, r)
    }

    /// Moves the pointers by a known number of steps.
    fn advance(&mut self, kind: Kind, ty: Ty, wide: Ty, steps: u64) {
        let back = self.p.flag(self.b, D);
        let by = steps.wrapping_mul(ty.bytes() as u64);
        for n in [6, 7] {
            let r = Self::named(n, wide);
            if self.pointer(kind, n, r).is_none() {
                continue;
            }
            let v = self.read(r);
            let (up, down) = (offset(self.b, v, by), offset(self.b, v, by.wrapping_neg()));
            let v = self.b.select(back, down, up);
            self.write(r, v)
        }
    }

    /// Carries out a known number of steps. Returns false if that would be too long.
    fn all(&mut self, kind: Kind, ty: Ty, wide: Ty, n: u64, back: bool) -> bool {
        let size = ty.bytes() as u64;
        let (rsi, rdi, rcx) = (Self::named(6, wide), Self::named(7, wide), Self::named(1, wide));
        let (si, di) = (self.pointer(kind, 6, rsi), self.pointer(kind, 7, rdi));
        let step = |k: u64| if back { (k * size).wrapping_neg() } else { k * size };
        if kind.compares() {
            return self.all_known(kind, ty, wide, n, [si, di], step);
        }
        if kind == Kind::Load {
            // only the last one stays
            let at = si.map(|v| offset(self.b, v, step(n - 1)));
            self.once(kind, ty, at, None);
        } else {
            let Some(total) = n.checked_mul(size).filter(|t| *t <= MOST * 32) else { return false };
            let (Some(di), whole) = (di, self.word.bytes() as u64) else { return false };
            let large =
                !back && size < whole && wide == self.word && (kind == Kind::Store || self.apart(si, di, total));
            let unit = if large { whole } else { size };
            if total / unit + total % unit > MOST {
                return false;
            }
            let value = (kind == Kind::Store).then(|| self.read(Self::named(0, ty)));
            let source = self.source();
            let mut k = 0;
            while k < total {
                let mut u = unit;
                while k + u > total {
                    u /= 2
                }
                let (by, ty) = (if back { k.wrapping_neg() } else { k }, int(u as usize));
                let v = match (value, si) {
                    (Some(v), _) => self.filled(v, ty),
                    (_, Some(at)) => {
                        let at = offset(self.b, at, by);
                        self.p.load(self.b, source, ty, at)
                    }
                    _ => return false,
                };
                let at = offset(self.b, di, by);
                self.p.store(self.b, Mem::FLAT, at, v);
                k += u
            }
        }
        self.advance(kind, ty, wide, n);
        let zero = self.b.con(wide, 0);
        self.write(rcx, zero);
        true
    }

    /// A value repeated until it fills a type.
    fn filled(&mut self, v: Val, ty: Ty) -> Val {
        let from = self.b.f.ty(v);
        if ty.bits() <= from.bits() {
            return part(self.b, v, 0, ty);
        }
        let v = self.b.zext(v, ty);
        self.b.with(Op::Mul, v, ty.mask() / from.mask())
    }

    /// Whether two blocks of memory certainly have nothing in common.
    fn apart(&self, x: Option<Val>, y: Val, len: u64) -> bool {
        let Some(x) = x else { return false };
        let f = &self.b.f;
        let at = |v: Val| match f.op(v) {
            Op::Stack(n) => Some((0, n as u64)),
            Op::Image(n) | Op::Con(n) => Some((1, n)),
            _ => None,
        };
        match (at(x), at(y)) {
            (Some((p, x)), Some((q, y))) => {
                p != q || x.wrapping_sub(y) >= len && y.wrapping_sub(x) >= len && self.source() == Mem::FLAT
            }
            _ => false,
        }
    }

    fn all_known(
        &mut self,
        kind: Kind,
        ty: Ty,
        wide: Ty,
        n: u64,
        at: [Option<Val>; 2],
        step: impl Fn(u64) -> u64,
    ) -> bool {
        let source = self.source();
        let known = |v: Val, f: &pretend_ssa::Func| matches!(f.op(v), Op::Image(_) | Op::Con(_) | Op::Stack(_));
        if at.iter().flatten().any(|v| !known(*v, self.b.f)) {
            return false;
        }
        let acc = self.read(Self::named(0, ty));
        for k in 0..n.min(MOST_KNOWN) {
            let mut get = |v: Option<Val>, m: Mem| match v {
                Some(v) => {
                    let v = offset(self.b, v, step(k));
                    self.p.load(self.b, m, ty, v)
                }
                None => acc,
            };
            let (x, y) = (get(at[0], source), get(at[1], Mem::FLAT));
            let (Some(p), Some(q)) = (self.b.f.con(x), self.b.f.con(y)) else { return false };
            if k + 1 == n || (p == q) != self.i.has_rep_prefix() {
                self.compared(x, y);
                self.advance(kind, ty, wide, k + 1);
                let left = self.b.con(wide, n - k - 1);
                self.write(Self::named(1, wide), left);
                return true;
            }
        }
        false
    }

    /// Keeps the instruction.
    fn repeated(&mut self, kind: Kind, ty: Ty, wide: Ty, n: Val, back: Val) -> Next {
        let down = match self.b.f.con(back) {
            Some(d) => d == 1,
            None => {
                let note = format!("the direction flag at {:#x} is assumed to be clear", self.at);
                if !self.b.f.notes.contains(&note) {
                    self.b.f.notes.push(note)
                }
                false
            }
        };
        let regs: &[u8] = match kind {
            Kind::Move | Kind::Compare => &[1, 6, 7],
            Kind::Load => &[1, 6],
            _ => &[1, 7],
        };
        let mut ins = vec![];
        for r in regs {
            ins.push((Place::Fixed(Spot::Reg(*r)), self.p.reg(self.b, *r)))
        }
        if kind != Kind::Move && kind != Kind::Compare {
            // a load without a step leaves the register alone
            let r = if kind == Kind::Load { self.word } else { ty };
            let v = self.p.reg(self.b, 0);
            ins.push((Place::Fixed(Spot::Reg(0)), part(self.b, v, 0, r)))
        }
        let mut outs: Vec<(Place, Ty)> = regs.iter().map(|r| (Place::Fixed(Spot::Reg(*r)), self.word)).collect();
        if kind == Kind::Load {
            outs.push((Place::Fixed(Spot::Reg(0)), self.word))
        }
        if kind.compares() {
            outs.push((Place::Fixed(Spot::Flags), Ty::I32))
        }
        let writes = matches!(kind, Kind::Move | Kind::Store);
        let effects = Effects { reads: kind != Kind::Store, writes, stops: false, state: down };
        let len = self.b.f.con(n).and_then(|n| n.checked_mul(ty.bytes() as u64)).and_then(|n| u32::try_from(n).ok());
        let mut touch = vec![];
        let (si, di) = (self.pointer(kind, 6, Self::named(6, wide)), self.pointer(kind, 7, Self::named(7, wide)));
        for (at, mem, write) in [(si, self.source(), false), (di, Mem::FLAT, writes)] {
            if let Some(at) = at {
                let len = if down { 0 } else { len.unwrap_or(0) };
                touch.push(Touch { mem, at, len, write })
            }
        }
        let before: Vec<Val> = regs.iter().map(|r| self.p.reg(self.b, *r)).collect();
        if down {
            self.bare(0xfd)
        }
        let code = self.raw().to_vec();
        let v = self.place(code, ins, &outs, effects, &touch);
        if down {
            self.bare(0xfc)
        }
        let same = wide == self.word;
        for (k, r) in regs.iter().enumerate() {
            let v = match (*r, writes && same) {
                (1, true) => self.b.con(wide, 0),
                (_, true) => {
                    let by = self.b.with(Op::Mul, n, ty.bytes() as u64);
                    self.b.bin(if down { Op::Sub } else { Op::Add }, before[k], by)
                }
                _ => self.b.get(v, k as u32, self.word),
            };
            self.p.set_reg(self.b, *r, v)
        }
        if kind == Kind::Load {
            let v = self.b.get(v, regs.len() as u32, self.word);
            self.p.set_reg(self.b, 0, v)
        }
        if kind.compares() {
            let flags = self.b.get(v, regs.len() as u32, Ty::I32);
            if pretend_ssa::fold::bits(self.b.f, n).one == 0 {
                self.kept = Some(self.is_zero(n))
            }
            self.unpack(flags, &[C, 2, 4, 6, 7, 11])
        }
        Next::On
    }

    /// An instruction of one byte that only changes state.
    fn bare(&mut self, code: u8) {
        self.place(vec![code], vec![], &[], Effects { state: true, ..Effects::NONE }, &[]);
    }
}
