//! Masked moves and gathers behind [`crate::ir::Help::VMem`], with [`Work`] in `imm`. a is the
//! address register, b the mask, c the indices and d the vector that is loaded or stored.

use super::*;

#[derive(Clone, Copy, Debug)]
pub struct Work {
    pub kind: Kind,
    pub elem: u8,
    pub index: u8,
    pub scale: u8,
    pub cut: bool,
    pub seg: u8,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Kind {
    Load,
    Store,
    Gather,
}

impl Work {
    pub fn pack(self) -> i64 {
        self.kind as i64
            | (self.elem as i64) << 8
            | (self.index as i64) << 16
            | (self.scale as i64) << 24
            | (self.cut as i64) << 31
            | (self.seg as i64) << 32
    }

    pub fn unpack(v: i64) -> Work {
        let b = |s: u32| (v >> s) as u8;
        let kind = [Kind::Load, Kind::Store, Kind::Gather][b(0) as usize % 3];
        Work { kind, elem: b(8), index: b(16), scale: b(24) & 3, cut: v >> 31 & 1 == 1, seg: b(32) }
    }
}

fn pick(v: &V, i: usize, n: usize) -> u64 {
    v.0[i * n / 8] >> (i * n % 8 * 8) & mask(n as u8)
}

fn set(v: &mut V, i: usize, n: usize, x: u64) {
    let (w, s, m) = (&mut v.0[i * n / 8], i * n % 8 * 8, mask(n as u8));
    *w = *w & !(m << s) | (x & m) << s
}

/// How many answers of [`crate::outside`] are used and how many accesses have been told.
pub(super) fn answered(c: &Cpu) -> (usize, u32) {
    (c.outside.used, c.outside.had)
}

/// Elements that are finished when another one faults are not repeated, so the rest must not get
/// their answers.
pub(super) fn drop_answers(c: &mut Cpu, (used, had): (usize, u32)) {
    let o = &mut c.outside;
    o.answers.drain(..used);
    o.told -= had;
    (o.used, o.had) = (0, 0)
}

pub fn memory(c: &mut Cpu, o: &Op) -> Result<(), Fault> {
    let w = Work::unpack(o.imm);
    let n = w.elem as usize;
    let count = o.sz as usize / n.max(w.index as usize);
    let at = c.regs.r[o.a as usize];
    let m = c.regs.v[o.b as usize];
    let on = |i: usize| pick(&m, i, n) >> (n * 8 - 1) != 0;
    match w.kind {
        Kind::Load => {
            let mut r = V::default();
            for i in (0..count).filter(|i| on(*i)) {
                let x = c.read_n(at.wrapping_add((i * n) as u64), n)?;
                set(&mut r, i, n, x)
            }
            put(c, o, r)
        }
        Kind::Store => {
            let v = c.regs.v[o.d as usize];
            if n == 1 {
                // MASKMOVDQU checks all bytes regardless of the mask, the upper half first
                for i in (0..count).step_by(8).rev() {
                    c.probe_write(at.wrapping_add(i as u64), 8)?
                }
            }
            for i in (0..count).filter(|i| on(*i)) {
                if let Err(f) = c.probe_write(at.wrapping_add((i * n) as u64), n) {
                    return Err(reported(f, at, n, (0..count).filter(|i| on(*i))));
                }
            }
            for i in (0..count).filter(|i| on(*i)) {
                c.write_n(at.wrapping_add((i * n) as u64), pick(&v, i, n), n)?
            }
        }
        Kind::Gather => {
            let idx = c.regs.v[o.c as usize];
            let base = c.regs.r[w.seg as usize];
            let old = c.regs.v[o.d as usize];
            let mut done = answered(c);
            for i in 0..count {
                if on(i) {
                    let x = sext(pick(&idx, i, w.index as usize), w.index) << w.scale;
                    let mut a = at.wrapping_add(x as u64);
                    if w.cut {
                        a &= 0xffff_ffff
                    }
                    let x = match c.read_n(base.wrapping_add(a), n) {
                        Ok(x) => x,
                        // the whole instruction runs again, with an answer or with an observer
                        Err(f @ (Fault::Outside(_) | Fault::Align)) => {
                            (c.regs.v[o.d as usize], c.regs.v[o.b as usize]) = (old, m);
                            return Err(f);
                        }
                        Err(f) => {
                            for j in 0..32 / n {
                                let m = &mut c.regs.v[o.b as usize];
                                let x = if pick(m, j, n) >> (n * 8 - 1) != 0 { u64::MAX } else { 0 };
                                set(m, j, n, x)
                            }
                            let some = (0..i).any(on);
                            if o.sz == 16 {
                                c.regs.v[o.b as usize].0[2..].fill(0);
                                if some {
                                    c.regs.v[o.d as usize].0[2..].fill(0)
                                }
                            }
                            c.regs.high.set(o.b as usize, V::default());
                            if some {
                                c.regs.high.set(o.d as usize, V::default())
                            }
                            drop_answers(c, done);
                            return Err(f);
                        }
                    };
                    set(&mut c.regs.v[o.d as usize], i, n, x);
                    done = answered(c)
                }
                set(&mut c.regs.v[o.b as usize], i, n, 0);
            }
            for i in count * n / 8..4 {
                c.regs.v[o.d as usize].0[i] = 0
            }
            c.regs.v[o.b as usize] = V::default()
        }
    }
    Ok(())
}

/// The address a processor reports for a faulting masked store: the last byte of the last element if
/// elements before the bad page would have succeeded.
fn reported(f: Fault, at: u64, n: usize, mut on: impl Iterator<Item = usize>) -> Fault {
    let start = |i: usize| at.wrapping_add((i * n) as u64);
    let first = on.next().map_or(at, start);
    let end = on.last().map_or(first, start).wrapping_add(n as u64 - 1);
    match f {
        Fault::Page { at: a, access, why } if first >> 12 != a >> 12 && end >> 12 == a >> 12 => {
            Fault::Page { at: end, access, why }
        }
        _ => f,
    }
}
