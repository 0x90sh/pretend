//! Carries out a single instruction on the values of a state. This is for instructions whose
//! meaning depends on them: repeated ones, and those that lock memory or are kept as they are.

use super::code::takes_flags;
use super::state::{At, Read};
use super::value::{carried, content_of, Leaf, Slot, FLAGS, NO_TOP};
use super::{Access, Again, Effect, Run, Walk};
use crate::sem::{Next, Place as Around, Touch};
use crate::Area;
use iced_x86::{Decoder, Instruction, Mnemonic, OpKind, Register};
use pretend_core::code::FxMap;
use pretend_ssa::{wide, Build, Func, Mem, Native, Op, Place, Space, Spot, Ty, Val, ENTRY};

/// Bytes that a repeated instruction may copy one by one.
const MOST_COPIED: u64 = 1 << 16;
/// An instruction that may set the trap flag, as the name of a [`Next::Trap`].
pub const UNSURE: &str = "a trap flag that is not known";

struct Live<'x, 'r, 'a> {
    x: &'x mut Walk<'a>,
    r: &'r mut Run,
    /// The values of the state for those of the instruction, and back.
    out: Vec<Val>,
    known: FxMap<Val, Val>,
    again: Option<Again>,
    count: u32,
    /// The size of its memory.
    size: u32,
    /// Hidden code that only moves values with XCHG.
    plain: bool,
    /// There is no memory at an address that it uses.
    fell: bool,
}

/// What an instruction read and wrote when it was carried out alone.
#[derive(Clone, Default)]
pub struct Single {
    pub reads: Vec<Slot>,
    pub wrote: Vec<Slot>,
    /// The register that only receives what was in memory, and whether memory only receives what was
    /// in the register.
    pub swaps: Option<(u8, bool)>,
}

/// The register of an instruction that swaps it with memory, unless it is also part of the address.
fn swaps(bits: u32, code: &[u8], at: u64) -> Option<(u8, bool)> {
    let i = Decoder::with_ip(bits, code, at, 0).decode();
    let r = i.op1_register();
    let whole = r.is_gpr32() || r.is_gpr64();
    if !matches!(i.mnemonic(), Mnemonic::Xchg | Mnemonic::Xadd) || i.op0_kind() != OpKind::Memory || !whole {
        return None;
    }
    let free = [i.memory_base(), i.memory_index()].iter().all(|x| x.full_register() != r.full_register());
    free.then(|| (r.number() as u8, i.mnemonic() == Mnemonic::Xchg))
}

impl Live<'_, '_, '_> {
    fn fail(&mut self, e: Again) {
        // nodes that were replaced must not be followed again
        if !matches!(self.again, Some(Again::Split | Again::Anew)) {
            self.again = Some(e)
        }
    }

    fn more(&mut self, b: &mut Build, s: Slot) -> Val {
        self.reads(s);
        let v = s.more().map_or(Val::NONE, |i| self.r.s.more[i]);
        self.bring(b, v)
    }

    fn set_more(&mut self, b: &mut Build, s: Slot, v: Val) {
        self.wrote(s);
        let v = self.take(b, v);
        self.r.s.put(&self.x.g, s, v)
    }

    /// Finishes what belongs before a change of a control register.
    fn set_control_to(&mut self, b: &mut Build, s: Slot, v: Val) {
        if let Some(last) = b.f.insts.len().checked_sub(1) {
            self.take(b, Val(last as u32));
        }
        self.set_more(b, s, v)
    }

    /// Brings a value into the function of the instruction.
    fn bring(&mut self, b: &mut Build, v: Val) -> Val {
        if let Some(t) = self.known.get(&v) {
            return *t;
        }
        let i = *self.x.g.inst(v);
        let t = match i.op {
            Op::Con(k) => b.con(i.ty, k),
            Op::Stack(n) => b.stack(n),
            Op::Wide(n) => {
                let all = self.x.g.b.f.wide[n as usize];
                b.wide(i.ty, all)
            }
            Op::Real(k) => b.pure(Op::Real(k), i.ty, &[]),
            _ => b.f.new_inst(Op::Param, i.ty, &[], 0),
        };
        self.set(t, v);
        self.known.insert(v, t);
        t
    }

    fn set(&mut self, t: Val, v: Val) {
        if self.out.len() <= t.0 as usize {
            self.out.resize(t.0 as usize + 1, Val::NONE)
        }
        self.out[t.0 as usize] = v
    }

    fn take(&mut self, b: &Build, t: Val) -> Val {
        for n in 0..=t.0 {
            if self.out.get(n as usize).is_some_and(|v| *v != Val::NONE) {
                continue;
            }
            let i = *b.f.inst(Val(n));
            let a = i.a.map(|a| if a == Val::NONE { a } else { self.out[a.0 as usize] });
            let v = match i.op {
                Op::Get(k) => self.x.g.leaf(Leaf::Out(self.r.n, i.a[0].0 << 8 | k), i.ty),
                Op::Wide(k) => self.x.g.constant(i.ty, b.f.wide[k as usize]),
                Op::Undef => self.x.g.b.undef(i.ty),
                op if op.is_pure() => {
                    let op = carried(op, b.f, self.x.g.b.f);
                    if wide::uses_mode(op) {
                        self.x.moded(self.r, n, op, i.ty, a).unwrap_or_else(|e| {
                            self.fail(e);
                            self.x.g.b.undef(i.ty)
                        })
                    } else {
                        self.x.g.op(op, i.ty, &a[..op.count()])
                    }
                }
                _ => self.x.g.b.undef(i.ty),
            };
            self.set(Val(n), v)
        }
        self.out[t.0 as usize]
    }

    fn reads(&mut self, s: Slot) {
        if let Some(l) = &mut self.r.single {
            if !l.reads.contains(&s) {
                l.reads.push(s)
            }
        }
    }

    fn wrote(&mut self, s: Slot) {
        if let Some(l) = &mut self.r.single {
            if !l.wrote.contains(&s) {
                l.wrote.push(s)
            }
        }
    }

    fn next(&mut self) -> u32 {
        self.count += 1;
        self.count
    }
}

impl Around for Live<'_, '_, '_> {
    fn reg(&mut self, b: &mut Build, r: u8) -> Val {
        self.reads(Slot::Reg(r));
        let v = self.r.s.r[r as usize & 15];
        self.bring(b, v)
    }

    fn set_reg(&mut self, b: &mut Build, r: u8, v: Val) {
        self.wrote(Slot::Reg(r));
        self.r.s.r[r as usize & 15] = self.take(b, v)
    }

    fn vec(&mut self, b: &mut Build, r: u8) -> Val {
        if r > 15 {
            return self.more(b, Slot::Vec(r));
        }
        self.reads(Slot::Vec(r));
        let v = self.r.s.v[r as usize & 15];
        self.bring(b, v)
    }

    fn set_vec(&mut self, b: &mut Build, r: u8, v: Val) {
        if r > 15 {
            return self.set_more(b, Slot::Vec(r), v);
        }
        self.wrote(Slot::Vec(r));
        self.r.s.v[r as usize & 15] = self.take(b, v)
    }

    fn full(&self) -> Ty {
        self.x.g.full
    }

    fn wider(&mut self) {
        self.x.needs.wide = true;
        self.fail(Again::Anew)
    }

    fn top(&self) -> Option<u8> {
        self.r.s.top()
    }

    fn set_top(&mut self, top: Option<u8>) {
        self.r.s.top = top.unwrap_or(NO_TOP)
    }

    fn st(&mut self, b: &mut Build, r: u8) -> Val {
        let v = self.more(b, Slot::St(r));
        if let Err(e) = self.x.taken(self.r.n, self.out[v.0 as usize]) {
            self.fail(e)
        }
        v
    }

    fn set_st(&mut self, b: &mut Build, r: u8, v: Val) {
        self.set_more(b, Slot::St(r), v)
    }

    fn status(&mut self, b: &mut Build, n: u8) -> Val {
        self.more(b, Slot::Status(n))
    }

    fn set_status(&mut self, b: &mut Build, n: u8, v: Val) {
        self.set_more(b, Slot::Status(n), v)
    }

    fn control(&mut self, b: &mut Build) -> Option<Val> {
        Some(self.more(b, Slot::Control))
    }

    fn set_control(&mut self, b: &mut Build, v: Val) {
        self.set_control_to(b, Slot::Control, v)
    }

    fn mxcsr(&mut self, b: &mut Build) -> Option<Val> {
        Some(self.more(b, Slot::Mxcsr))
    }

    fn set_mxcsr(&mut self, b: &mut Build, v: Val) {
        self.set_control_to(b, Slot::Mxcsr, v)
    }

    fn mask(&mut self, b: &mut Build, k: u8) -> Option<Val> {
        (self.x.g.full == Ty::V512).then(|| self.more(b, Slot::Mask(k)))
    }

    fn set_mask(&mut self, b: &mut Build, k: u8, v: Val) {
        self.set_more(b, Slot::Mask(k), v)
    }

    fn load_mask(&mut self, b: &mut Build, m: Mem, lane: Ty, at: Val, mask: Val, old: Val) -> Val {
        let (ty, a) = (b.f.ty(old), [at, mask, old].map(|v| self.take(b, v)));
        let by = 1 << 20 | self.next();
        let v = self.x.load_mask(self.r, by, m, lane, ty, a).unwrap_or_else(|e| {
            self.fail(e);
            self.x.g.b.undef(ty)
        });
        self.bring(b, v)
    }

    fn store_mask(&mut self, b: &mut Build, m: Mem, lane: Ty, at: Val, mask: Val, v: Val) {
        let (a, by) = ([at, mask, v].map(|v| self.take(b, v)), 1 << 20 | self.next());
        if let Err(e) = self.x.store_mask(self.r, by, m, lane, a) {
            self.fail(e)
        }
    }

    fn flag(&mut self, b: &mut Build, bit: u8) -> Val {
        let Some(i) = FLAGS.iter().position(|f| *f == bit) else {
            return b.con(Ty::I1, (bit == 9 || bit == 1) as u64);
        };
        if bit != 10 {
            self.reads(Slot::Flag(i as u8))
        }
        let v = self.x.g.settled_flag(self.r.s.f[i]);
        self.bring(b, v)
    }

    fn set_flag(&mut self, b: &mut Build, bit: u8, v: Val) {
        if let Some(i) = FLAGS.iter().position(|f| *f == bit) {
            self.wrote(Slot::Flag(i as u8));
            self.r.s.f[i] = self.take(b, v)
        }
    }

    fn load(&mut self, b: &mut Build, m: Mem, ty: Ty, at: Val) -> Val {
        let (at, by) = (self.take(b, at), self.next());
        self.fell |= self.x.misses(m, at, ty.bytes(), b.from);
        let v = match self.x.load(self.r, by, m, ty, at) {
            Ok(v) => v,
            Err(e) => {
                self.fail(e);
                self.x.g.b.undef(ty)
            }
        };
        self.bring(b, v)
    }

    fn store(&mut self, b: &mut Build, m: Mem, at: Val, v: Val) {
        let (at, v, by) = (self.take(b, at), self.take(b, v), self.next());
        self.fell |= self.x.misses(m, at, self.x.g.ty(v).bytes(), b.from);
        if let Err(e) = self.x.store(self.r, by, m, at, v) {
            self.fail(e)
        }
    }

    fn native(&mut self, b: &mut Build, n: Native, memory: &[Touch]) -> Val {
        let args = n.args.iter().map(|a| self.take(b, *a)).collect();
        let memory: Vec<Touch> = memory.iter().map(|t| Touch { at: self.take(b, t.at), ..*t }).collect();
        let v = b.effect(Op::Native(0));
        if let Err(e) = self.x.native(self.r, &n, args, &memory, v.0) {
            self.fail(e)
        }
        v
    }

    fn alone(&self, b: &Build, at: Val) -> bool {
        match b.f.op(at) {
            Op::Stack(n) => self.plain || !self.x.shared.has(At::Stack(n), self.size),
            Op::Con(a) | Op::Image(a) => self.x.w.private(a, &mut [0]),
            _ => false,
        }
    }

    fn is_kernel(&self, at: u64) -> bool {
        self.x.w.bits() == 64 && at >> 63 == 1
    }

    fn moves(&self, at: u64) -> bool {
        self.x.w.moves(at)
    }
}

impl Walk<'_> {
    /// Carries out the instruction at the start of a stretch on the state of a run.
    pub(super) fn carry_out_one(&mut self, r: &mut Run, at: u64) -> Result<Next, Again> {
        let mut bytes = [0u8; 96];
        let n = self.w.code_in(content_of(self.nodes[r.n as usize].at), at, &mut bytes);
        // an exception leaves everything as it was before the instruction, or before one of its steps
        let before = self.gates.any().then(|| (r.s.clone(), r.effects.len(), r.access.len()));
        r.single = Some(Single { swaps: swaps(self.w.bits(), &bytes[..n], at), ..Single::default() });
        let i = Decoder::with_ip(self.w.bits(), &bytes[..n], at, 0).decode();
        let flags = if takes_flags(i.mnemonic()) { self.top(&r.s) } else { None };
        let size = i.memory_size().size().max(1) as u32;
        let plain = self.w.area(at) == Area::Hidden && !i.has_lock_prefix();
        self.g.b.from = at;
        let whole = self.copy_whole(r, at, &bytes[..n])?;
        let mut f = Func::new(at, self.w.bits());
        let mut b = Build::new(&mut f, ENTRY);
        let step = self.step;
        let (out, known, again) = Default::default();
        let mut l = Live { x: self, r, out, known, again, count: 0, size, plain, fell: whole == Some(false) };
        let next = if whole.is_some() { Next::On } else { step(&mut b, &mut l, at, &bytes[..n]).1 };
        let mut give = |v: Val| l.take(&b, v);
        let next = match next {
            Next::Jump(v) => Next::Jump(give(v)),
            Next::If(v, t) => Next::If(give(v), t),
            Next::Call(v) => Next::Call(give(v)),
            Next::Ret(v) => Next::Ret(give(v)),
            other => other,
        };
        let (again, fell) = (l.again, l.fell);
        self.level = self.level.max(f.level);
        self.notes.append(&mut f.notes);
        match (again, before) {
            (Some(again), _) => Err(again),
            (None, Some((s, effects, access))) if fell => {
                r.s = s;
                r.effects.truncate(effects);
                r.access.truncate(access);
                let repeated = i.is_string_instruction() && (i.has_rep_prefix() || i.has_repne_prefix());
                let is_known = !repeated || self.finish_steps(r, &i)?;
                Ok(if is_known { Next::Trap("no memory") } else { Next::Unknown })
            }
            // the exception was found just now
            (None, None) if fell => Err(Again::Repeat),
            _ if next == Next::On && takes_flags(i.mnemonic()) && self.gate(i.next_ip(), true).is_some() => {
                let known = flags.map(|v| self.g.bits(v)).unwrap_or_default();
                Ok(match (known.one >> 8 & 1, known.zero >> 8 & 1) {
                    (1, _) => Next::Trap("trap flag"),
                    (_, 1) => Next::On,
                    _ => Next::Trap(UNSURE),
                })
            }
            _ => Ok(next),
        }
    }

    /// Carries out the steps of a repeated instruction before the first one without memory. The processor leaves what
    /// they did, only the flags are those before the instruction. Returns false if nothing tells which step that is.
    fn finish_steps(&mut self, r: &mut Run, i: &Instruction) -> Result<bool, Again> {
        let by_segment = matches!(i.segment_prefix(), Register::FS | Register::GS);
        let pointer = |n: u32| match i.op_kind(n) {
            OpKind::MemorySegRSI if !by_segment => Some((6, u64::MAX)),
            OpKind::MemorySegESI if !by_segment => Some((6, u32::MAX as u64)),
            OpKind::MemoryESRDI => Some((7, u64::MAX)),
            OpKind::MemoryESEDI => Some((7, u32::MAX as u64)),
            _ => None,
        };
        let pointers: Vec<(usize, u64)> = (0..i.op_count()).filter_map(pointer).collect();
        let back = self.g.settled_flag(r.s.f[5]);
        let known = (pointers.first(), self.g.number(r.s.r[1]), self.g.number(back));
        let (Some(&(_, mask)), Some(count), Some(back)) = known else { return Ok(false) };
        let (count, size) = (count & mask, i.memory_size().size());
        let step = if back == 1 { (size as u64).wrapping_neg() } else { size as u64 };
        let from: Vec<u64> = pointers.iter().filter_map(|p| self.g.number(r.s.r[p.0])).collect();
        let place = |a: u64, k: u64| a.wrapping_add(k.wrapping_mul(step)) & mask;
        let done =
            (0..count.min(MOST_COPIED)).find(|k| !from.iter().all(|a| self.has_memory(place(*a, *k), size as u32)));
        let Some(done) = done else { return Ok(false) };
        if done > 0 {
            let flags = r.s.f;
            r.s.r[1] = self.g.con(self.g.word, done);
            self.carry_out_one(r, i.ip())?;
            r.s.f = flags;
            r.s.r[1] = self.g.con(self.g.word, count - done)
        }
        Ok(true)
    }

    /// A repeated instruction that fills or copies a large part of the own memory. Returns whether there was memory
    /// for all of it, or nothing for any other instruction.
    fn copy_whole(&mut self, r: &mut Run, at: u64, code: &[u8]) -> Result<Option<bool>, Again> {
        use iced_x86::Mnemonic::*;
        let i = Decoder::with_ip(self.w.bits(), code, at, 0).decode();
        let (size, copy) = match i.mnemonic() {
            _ if !i.has_rep_prefix() => return Ok(None),
            Movsb => (1, true),
            Movsw => (2, true),
            Movsd => (4, true),
            Movsq => (8, true),
            Stosb => (1, false),
            Stosw => (2, false),
            Stosd => (4, false),
            Stosq => (8, false),
            _ => return Ok(None),
        };
        let (count, from, to) = (self.g.number(r.s.r[1]), r.s.r[6], r.s.r[7]);
        let Some(count) = count.filter(|n| *n > 32 && *n <= MOST_COPIED / size) else { return Ok(None) };
        let down = self.g.settled_flag(r.s.f[5]);
        if self.g.number(down) != Some(0) {
            return Ok(None);
        }
        let Some(own) = self.own(to, 1) else { return Ok(None) };
        let ty = Ty::of_bytes(size as u32).unwrap_or(Ty::I8);
        let mut fill = self.g.lane(r.s.r[0], 0, ty);
        for k in 0..count {
            if copy {
                let from = self.g.offset(from, k * size);
                if self.misses(Mem::FLAT, from, size as u32, at) {
                    return Ok(Some(false));
                }
                fill = self.load(r, 2 * k as u32, Mem::FLAT, ty, from)?
            }
            let at = self.g.offset(to, k * size);
            self.store(r, 2 * k as u32 + 1, Mem::FLAT, at, fill)?
        }
        let all = count * size;
        r.copied = Some((own, self.own(from, 1).filter(|_| copy), all as u32));
        r.access.clear();
        r.s.r[1] = self.g.con(self.g.word, 0);
        r.s.r[7] = self.g.offset(to, all);
        if copy {
            r.s.r[6] = self.g.offset(from, all)
        }
        if let Some(s) = &mut r.single {
            let from = if copy { Slot::Reg(6) } else { Slot::Reg(0) };
            s.reads = vec![Slot::Reg(1), from, Slot::Reg(7)];
            s.wrote = if copy { s.reads.clone() } else { vec![Slot::Reg(1), Slot::Reg(7)] }
        }
        Ok(Some(true))
    }

    pub(super) fn native(
        &mut self,
        r: &mut Run,
        n: &Native,
        args: Vec<Val>,
        memory: &[Touch],
        by: u32,
    ) -> Result<(), Again> {
        let new = self.write_controls(&mut r.s)?;
        r.effects.extend(new);
        if memory.iter().any(|t| t.write) {
            // memory may keep what a register brings, unless that only says where it is
            for (p, v) in n.ins.iter().zip(&args) {
                let is_place = match p {
                    Place::Address(_) => true,
                    Place::Fixed(_) => memory.iter().any(|t| t.at == *v),
                    Place::Operand(_) => false,
                };
                if !is_place {
                    self.escape(r, *v)?
                }
            }
        }
        let back = self.g.settled_flag(r.s.f[5]);
        let down = self.g.number(back) == Some(1);
        for t in memory {
            if t.mem.space != Space::Flat {
                continue;
            }
            match (self.own(t.at, t.len.clamp(1, 64)), t.len) {
                (Some(At::Private(a)), len) if Ty::of_bytes(len).is_none() => {
                    self.loose.extend(a..a.saturating_add(len.clamp(1, 1 << 12) as u64));
                    return self.all_again();
                }
                (Some(At::Stack(a)), len) if len > 0 => self.share(r, a, a.saturating_add(len as i64))?,
                (Some(own @ At::Private(_)), len) => {
                    // only the copy in memory can be used by an instruction that stays
                    let ty = Ty::of_bytes(len).unwrap_or(self.g.word);
                    if let Read::Is(v) = r.s.read(&mut self.g, &self.shared, own, ty) {
                        r.effects.push((n.at, Effect::Store(Mem::FLAT, t.at, v)))
                    }
                    r.access.push(Access { by, at: own, size: ty.bytes() as u8, store: t.write })
                }
                _ => {
                    self.escape(r, t.at)?;
                    // a repeated instruction only starts there
                    if down {
                        self.share_down(r, t.at)?
                    }
                }
            }
            let (lo, hi) = match (self.own(t.at, t.len.clamp(1, 64)), t.len) {
                (Some(At::Stack(a)), len) if len > 0 => (a, a + len as i64),
                _ => (i64::MIN, i64::MAX),
            };
            self.found(r, lo, hi)?;
            if t.write {
                self.forget(r, lo, hi)
            }
        }
        if memory.is_empty() && (n.effects.reads || n.effects.writes) {
            for v in &args {
                self.escape(r, *v)?
            }
            self.found(r, i64::MIN, i64::MAX)?;
            self.forget(r, i64::MIN, i64::MAX)
        }
        self.note_clock(&n.code);
        let outs = n.outs.iter().enumerate();
        let outs: Vec<Val> = outs.map(|(k, o)| self.g.leaf(Leaf::Out(r.n, by << 8 | k as u32), o.1)).collect();
        let mut kept = Native { args, ..n.clone() };
        // it must not cross a change of a control register that may count for it
        kept.effects.state |= self.needs.modes != [false; 2]
            && kept.args.iter().map(|a| self.g.ty(*a)).chain(n.outs.iter().map(|o| o.1)).any(|ty| !ty.is_int());
        for ((at, _), v) in n.outs.iter().zip(&outs) {
            match at {
                Place::Fixed(Spot::Control) => r.s.put(&self.g, Slot::Real(0), *v),
                Place::Fixed(Spot::Mxcsr) => r.s.put(&self.g, Slot::Real(1), *v),
                _ => {}
            }
        }
        r.effects.push((n.at, Effect::Native(Box::new(kept), outs)));
        for t in memory.iter().filter(|t| t.write && t.mem == Mem::FLAT) {
            if let Some(own @ At::Private(_)) = self.own(t.at, t.len.clamp(1, 64)) {
                let ty = Ty::of_bytes(t.len).unwrap_or(self.g.word);
                let v = self.g.leaf(Leaf::Load(r.n, by, t.at, Mem::FLAT), ty);
                r.effects.push((n.at, Effect::Load(Mem::FLAT, t.at, v)));
                r.s.write(&self.g, own, v)
            }
        }
        Ok(())
    }
}
