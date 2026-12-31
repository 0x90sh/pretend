//! Labels for bytes of memory, the basis of data flow tracking. Blocks that touch no label run at
//! full speed; pages with labels are never in the address cache, so every access to them takes the
//! slow path.

use crate::arch::uses;
use crate::code::{FxMap, Step};
use crate::cpu::{reg, Cpu};
use crate::ir::*;
use crate::lift::str::{CMPS, SCAS};
use crate::mem::SHARED_KEY;

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Regset {
    pub r: u64,
    pub v: u64,
}

pub const FLAGS: u64 = 1 << 62;
pub const X87: u64 = 1 << 63;

impl Regset {
    pub const NONE: Regset = Regset { r: 0, v: 0 };
    pub const ALL: Regset = Regset { r: u64::MAX, v: u64::MAX };
    #[inline(always)]
    pub fn is_empty(self) -> bool {
        self.r == 0 && self.v == 0
    }

    #[inline(always)]
    pub fn meets(self, o: Regset) -> bool {
        self.r & o.r != 0 || self.v & o.v != 0
    }

    pub fn with(self, o: Regset) -> Regset {
        Regset { r: self.r | o.r, v: self.v | o.v }
    }

    /// Without the temporaries, which never outlive an instruction.
    pub fn lasting(self) -> Regset {
        Regset { r: self.r & !(0xffff << reg::T0), v: self.v & !(0xff << reg::V0) }
    }

    /// The vector registers for a set of halves, see [`reg::HALVES`].
    pub fn vectors(halves: u128) -> u64 {
        (halves | halves >> reg::VECS) as u64 & ((1 << reg::VECS) - 1)
    }

    pub fn without(self, o: Regset) -> Regset {
        Regset { r: self.r & !o.r, v: self.v & !o.v }
    }
}

#[derive(Clone, Copy, Default, Debug)]
pub struct Touch {
    /// Registers whose old value may matter; errs on the side of too many.
    pub reads: Regset,
    /// Registers that are always completely overwritten; errs on the side of too few.
    pub writes: Regset,
    pub look: bool,
}

fn bit(r: u8) -> u64 {
    1u64.checked_shl(r as u32).unwrap_or(0)
}

pub fn of_op(o: &Op) -> Touch {
    let mut t = Touch::default();
    let ab = bit(o.a) | bit(o.b & 63);
    match o.k {
        K::Movi => t.writes.r = bit(o.d),
        K::Load => (t.reads.r, t.writes.r) = (ab, bit(o.d)),
        K::Store => t.reads.r = ab | bit(o.d),
        K::Probe => t.reads.r = bit(o.a) | if o.im { bit(o.c) } else { 0 },
        K::LoadIf => (t.reads.r, t.writes.r) = (bit(o.a) | bit(o.c) | bit(o.d), bit(o.d)),
        K::StoreIf => t.reads.r = bit(o.a) | bit(o.c) | bit(o.d),
        K::Lea => (t.reads.r, t.writes.r) = (ab, bit(o.d)),
        K::Fl => (t.reads.r, t.writes.r) = (ab | bit(o.d) | FLAGS, 0),
        K::SetFl => t.reads.r = bit(o.a) | FLAGS,
        K::VLoad => {
            t.reads.r = ab;
            if o.fl & 1 == 0 && o.c != 32 {
                t.reads.v = bit(o.d)
            }
            t.writes.v = bit(o.d)
        }
        K::VStore => (t.reads.r, t.reads.v) = (ab, bit(o.d)),
        K::V => {
            let i = o.vop().info();
            let v = |r: u8| if (r as usize) < reg::VECS { bit(r) } else { 0 };
            if !i.no_a && !i.mm_a {
                t.reads.v |= v(o.a)
            }
            if i.mm_a || i.mm_d {
                t.reads.r |= X87
            }
            if i.gpr_b {
                t.reads.r |= bit(o.b)
            } else {
                t.reads.v |= v(o.b)
            }
            t.reads.v |= v(o.c);
            if i.lens {
                t.reads.r |= bit(reg::RAX) | bit(reg::RDX)
            }
            if i.flags {
                t.writes.r |= FLAGS
            }
            if i.to_gpr {
                t.writes.r |= bit(o.d)
            } else if o.vop().writes_vector() {
                if o.sz != 32 && o.fl & 1 == 0 {
                    t.reads.v |= v(o.d)
                }
                t.writes.v |= v(o.d)
            }
        }
        K::Help => match o.help() {
            Help::Str => {
                t.reads.r = bit(0) | bit(1) | bit(6) | bit(7) | bit((o.imm >> 16) as u8) | bit((o.imm >> 24) as u8);
                if matches!(o.c, CMPS | SCAS) {
                    t.reads.r |= FLAGS
                }
            }
            Help::Div => t.reads.r = bit(0) | bit(2) | bit(o.a),
            Help::X87 => t.reads.r = X87 | FLAGS | bit(0) | ab,
            Help::Cpuid => (t.reads.r, t.writes.r) = (bit(0) | bit(1), 0b1111),
            Help::Vzero => t.reads.v = u64::MAX,
            Help::Ldmxcsr | Help::Aligned | Help::SetFx => t.reads.r = bit(o.a),
            Help::Rdtsc | Help::Rdtscp | Help::Rdrand | Help::Rdseed => t.look = true,
            _ => t.reads = Regset::ALL,
        },
        K::Fn => {
            for (r, what) in [o.d, o.a, o.b, o.c].into_iter().zip(o.args()).skip(1) {
                match what {
                    arg::R => t.reads.r |= bit(r),
                    arg::V => t.reads.v |= bit(r),
                    _ => {}
                }
            }
            match o.args()[0] {
                arg::R => t.writes.r = bit(o.d),
                arg::NO => {}
                how => {
                    t.writes.v = bit(o.d);
                    if how == arg::VV {
                        t.reads.v |= bit(o.d)
                    }
                }
            }
            t.look = uses::new(o).is_some();
            if uses::state(o) != (None, None) {
                t.reads.r |= X87
            }
        }
        K::Big => match uses::uses(o) {
            Some(u) => return u.touch(o),
            None => t.reads = Regset::ALL,
        },
        K::Is | K::Carry | K::Over => {
            t.reads.r = bit(o.a) | if o.im { 0 } else { bit(o.b) } | if o.k == K::Is { 0 } else { bit(o.c) };
            t.writes.r = bit(o.d)
        }
        _ => {
            t.reads.r = bit(o.a) | if o.im { 0 } else { bit(o.b) };
            if matches!(o.k, K::Selz | K::Pure) {
                t.reads.r |= bit(o.c)
            }
            if matches!(o.k, K::Merge8 | K::Merge8h | K::Merge16 | K::Merge32) {
                t.reads.r |= bit(o.d)
            }
            let keeps = match o.k {
                K::Setcc | K::Cmov | K::Adc | K::Sbb | K::Rcl | K::Rcr | K::GetFl => true,
                K::Pure => true,
                K::Inc | K::Dec | K::Rol | K::Ror | K::Shl | K::Shr | K::Sar => o.fl != 0,
                _ => false,
            };
            if keeps {
                t.reads.r |= FLAGS
            }
            t.writes.r = bit(o.d);
            if o.fl != 0 && matches!(o.k, K::Add | K::Sub | K::And | K::Or | K::Xor | K::Neg | K::Adc | K::Sbb) {
                t.writes.r |= FLAGS
            }
        }
    }
    t
}

pub fn touch(ops: &[Step], term: Option<&Term>) -> Touch {
    let mut t = Touch::default();
    let mut add = |x: Touch| {
        t.reads = t.reads.with(x.reads.without(t.writes));
        t.writes = t.writes.with(x.writes);
        t.look |= x.look
    };
    ops.iter().for_each(|s| add(of_op(&s.op)));
    let reads = |reads| Touch { reads, ..Default::default() };
    let r = |r| reads(Regset { r, v: 0 });
    match term {
        Some(Term::Cond(..)) => add(r(FLAGS)),
        Some(Term::IfReg(i, ..)) | Some(Term::Reg(i)) => add(r(bit(*i))),
        Some(Term::Out(..)) => add(reads(Regset::ALL)),
        _ => {}
    }
    t
}

pub struct Shade {
    bits: [u64; 64],
    ids: [u32; 4096],
    n: u32,
}

#[derive(Default)]
pub struct Shades {
    pages: FxMap<u64, Box<Shade>>,
    shared: FxMap<u64, u64>,
    pids: Vec<u32>,
    now: u64,
    pub armed: bool,
    pub hit: bool,
    fresh: Vec<u64>,
}

impl Shades {
    fn key(&self, vpn: u64) -> u64 {
        let k = if vpn >> 51 != 0 { vpn } else { vpn | self.now << 52 };
        if self.shared.is_empty() {
            k
        } else {
            self.shared.get(&k).copied().unwrap_or(k)
        }
    }

    pub fn process(&mut self, pid: u32) {
        let i = self.pids.iter().position(|p| *p == pid).unwrap_or_else(|| {
            self.pids.push(pid);
            self.pids.len() - 1
        });
        // processes beyond this limit share labels, which can only report too much
        self.now = i as u64 % 2048
    }

    pub(crate) fn is_shared(&mut self, vpn: u64, key: u64) {
        self.shared.insert(if vpn >> 51 != 0 { vpn } else { vpn | self.now << 52 }, key);
    }

    pub(crate) fn moved(&mut self) {
        self.shared.clear()
    }

    pub fn page(&self, vpn: u64) -> bool {
        !self.pages.is_empty() && self.pages.contains_key(&self.key(vpn))
    }

    #[inline]
    pub fn get(&self, at: u64) -> u32 {
        if self.pages.is_empty() {
            return 0;
        }
        self.pages.get(&self.key(at >> 12)).map_or(0, |p| p.ids[at as usize & 4095])
    }

    #[inline]
    pub fn any(&self, at: u64, n: usize) -> bool {
        !self.pages.is_empty()
            && crate::mem::split_pages(at, n).any(|(a, n)| {
                self.pages.get(&self.key(a >> 12)).is_some_and(|p| {
                    let (from, to) = (a as usize & 4095, (a as usize & 4095) + n);
                    let (x, y) = (from / 64, (to - 1) / 64);
                    let (first, last) = (u64::MAX << (from % 64), u64::MAX >> (63 - (to - 1) % 64));
                    if x == y {
                        p.bits[x] & first & last != 0
                    } else {
                        p.bits[x] & first != 0 || p.bits[y] & last != 0 || p.bits[x + 1..y].iter().any(|b| *b != 0)
                    }
                })
            })
    }

    /// The labels of at most 32 bytes. A larger access has several entries in [`Cpu::seen`].
    #[inline]
    pub fn read(&self, at: u64, n: usize) -> Option<[u32; 32]> {
        if n == 0 || self.pages.is_empty() {
            return None;
        }
        let i = at as usize & 4095;
        let mut d = [0; 32];
        if i + n <= 4096 {
            let p = self.pages.get(&self.key(at >> 12))?;
            let (x, s) = (i / 64, i % 64);
            let bits = p.bits[x] >> s | if s + n > 64 { p.bits[x + 1] << (64 - s) } else { 0 };
            if bits & (u64::MAX >> (64 - n)) == 0 {
                return None;
            }
            d[..n].copy_from_slice(&p.ids[i..i + n]);
            return Some(d);
        }
        let mut any = 0;
        for (k, d) in d[..n].iter_mut().enumerate() {
            *d = self.get(at.wrapping_add(k as u64));
            any |= *d
        }
        (any != 0).then_some(d)
    }

    #[inline]
    pub fn write(&mut self, at: u64, ids: &[u32]) {
        let (i, n) = (at as usize & 4095, ids.len());
        if i + n <= 4096 {
            let key = self.key(at >> 12);
            if let Some(p) = self.pages.get_mut(&key) {
                for (k, id) in ids.iter().enumerate() {
                    let k = i + k;
                    p.n = p.n + (*id != 0) as u32 - (p.ids[k] != 0) as u32;
                    p.ids[k] = *id;
                    p.bits[k / 64] = p.bits[k / 64] & !(1 << (k % 64)) | ((*id != 0) as u64) << (k % 64)
                }
                if p.n == 0 {
                    self.pages.remove(&key);
                    self.fresh.push(at >> 12)
                }
                return;
            }
        }
        for (k, id) in ids.iter().enumerate() {
            self.set(at.wrapping_add(k as u64), *id)
        }
    }

    pub fn set(&mut self, at: u64, id: u32) {
        let key = self.key(at >> 12);
        let i = at as usize & 4095;
        if id == 0 {
            if let Some(p) = self.pages.get_mut(&key).filter(|p| p.ids[i] != 0) {
                p.ids[i] = 0;
                p.bits[i / 64] &= !(1 << (i % 64));
                p.n -= 1;
                if p.n == 0 {
                    self.pages.remove(&key);
                    self.fresh.push(at >> 12)
                }
            }
            return;
        }
        let p = self.pages.entry(key).or_insert_with(|| {
            self.fresh.push(if key & SHARED_KEY != 0 { u64::MAX } else { at >> 12 });
            let b = Box::new(Shade { bits: [0; 64], ids: [0; 4096], n: 0 });
            b
        });
        p.n += (p.ids[i] == 0) as u32;
        p.ids[i] = id;
        p.bits[i / 64] |= 1 << (i % 64);
    }

    pub fn clear(&mut self, at: u64, n: usize) {
        if self.any(at, n) {
            (0..n as u64).for_each(|i| self.set(at.wrapping_add(i), 0))
        }
    }

    pub fn forget(&mut self) {
        self.pages.clear();
        self.shared.clear();
        self.fresh.push(u64::MAX)
    }

    pub fn each(&mut self) -> impl Iterator<Item = &mut [u32; 4096]> {
        self.pages.values_mut().map(|p| &mut p.ids)
    }

    pub fn size(&self) -> usize {
        self.pages.len() * size_of::<Shade>()
    }
}

impl Cpu {
    #[cold]
    pub(crate) fn shaded(&mut self, vpn: u64) -> bool {
        let key = self.key_of(vpn);
        let Some(s) = &mut self.shades else { return false };
        if key & SHARED_KEY != 0 {
            s.is_shared(vpn, key)
        }
        s.page(vpn)
    }

    #[inline]
    pub(crate) fn arm(&mut self) {
        if let Some(s) = &mut self.shades {
            (s.armed, s.hit) = (true, false);
            if !s.fresh.is_empty() {
                let fresh = std::mem::take(&mut s.fresh);
                if fresh.contains(&u64::MAX) {
                    self.empty()
                } else {
                    fresh.iter().for_each(|v| self.tlb[*v as usize & (crate::cpu::TLB - 1)] = crate::cpu::NO)
                }
            }
        }
    }

    #[inline]
    pub(crate) fn disarm(&mut self) -> bool {
        self.shades.as_mut().is_some_and(|s| {
            s.armed = false;
            std::mem::take(&mut s.hit)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::{kinds, Arch};
    use crate::mem::{Mem, R, W};
    use crate::vec::VOp;

    #[test]
    fn what_an_operation_touches() {
        let mut o = Op::new(K::Help, 1, reg::ZERO, reg::ZERO, reg::ZERO);
        (o.v, o.imm) = (Help::Str as u16, (reg::G16 as i64) << 24 | (reg::ZERO as i64) << 16);
        assert_eq!(of_op(&o).reads.r, 0b1100_0011 | 1 << reg::ZERO | 1 << reg::G16);
        assert_eq!(of_op(&Op { a: 200, d: 255, k: K::V, ..o }).reads.r, 0);
        assert_eq!(touch(&[], Some(&Term::Out(Out::Syscall, 0))).reads, Regset::ALL);
    }

    #[test]
    fn the_mask_of_a_text_comparison_is_a_result() {
        let of = |v: VOp, fl| {
            let t = of_op(&Op { v: v as u16, fl, c: 1, ..Op::new(K::V, 16, 0, 1, 2) });
            assert_eq!(t.writes.r, FLAGS);
            (t.reads.v, t.writes.v)
        };
        for v in [VOp::Pcmpistrm, VOp::Pcmpestrm] {
            // the SSE form keeps the upper half of the register
            assert_eq!([of(v, 1), of(v, 0)], [(0b110, 1), (0b111, 1)], "{v:?}")
        }
        assert_eq!([of(VOp::Test, 1), of(VOp::Comisd, 0)], [(0b110, 0); 2]);
    }

    #[test]
    fn labels_of_an_access_of_any_size() {
        let mut m = Mem::new();
        m.map_zero(0x1000, 0x2000, R | W);
        let mut c = Cpu::new(m);
        let mut s = Shades::default();
        let at = 0x1fe0;
        (0..64u32).for_each(|i| s.set(at + i as u64, 1 + i));
        c.seen = Some(vec![]);
        c.read(at, &mut [0; 64]).unwrap();
        let labels = |x: &crate::cpu::Seen| s.read(x.at, x.len as usize).unwrap()[..x.len as usize].to_vec();
        let all: Vec<u32> = c.seen.take().unwrap().iter().flat_map(labels).collect();
        assert_eq!(all, (1..=64).collect::<Vec<u32>>());
        assert_eq!((s.read(at, 0), s.read(at - 1, 1)), (None, None))
    }

    #[test]
    fn functions_name_their_registers() {
        let mut c = Cpu::new(Mem::new());
        kinds::find("s390x").unwrap().start_below(&mut c.regs);
        let t = crate::lift::tell(&c.regs, 0, 0x1000, &[0xd2, 19, 0x10, 0, 0x20, 0]).unwrap();
        let t = of_op(t.ops.iter().find(|o| o.k == K::Big).unwrap());
        assert_eq!((c.regs.arch, t.reads.r, t.writes.r), (Arch::S390x, 0b110, 0));
    }
}
