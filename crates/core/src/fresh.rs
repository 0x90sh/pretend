//! Journal of code that the program made at run time: every block it executed whose bytes do not come from a mapped
//! file, with the moment of its first execution. A block is noted when it is looked up, so running it costs nothing.

use crate::code::{Fx, FxMap, NARROW};
use crate::jit::Region;
use crate::mem::{split_pages, HIGH, PAGE};
use crate::Cpu;
use pretend_keep::Keep;
use std::collections::HashSet;
use std::hash::Hasher;
use std::sync::Arc;

const MOST_PIECES: usize = 400_000;
const MOST_BYTES: usize = 32 << 20;
const MOST_PAGES: usize = 16_384;
const MOST_AREAS: usize = 32;

#[derive(Clone, Debug, PartialEq, Keep)]
pub struct Piece {
    pub when: u64,
    pub at: u64,
    pub sp: u64,
    /// Address space, 0 for the system half that all of them share.
    pub space: u32,
    pub narrow: bool,
    pub len: u32,
    from: u32,
}

#[derive(Clone, Default, Keep)]
pub struct Fresh {
    pub list: Vec<Piece>,
    bytes: Vec<u8>,
    known: HashSet<u64>,
    pub full: bool,
    /// A place to look out for, also in code from a file, and when code there was first looked up. It did not run before.
    pub place: Option<(u64, Option<u64>)>,
    /// The mappings with new code: address space, start, and the moment of their first new code.
    areas: Vec<(u32, u64, u64)>,
}

struct Shade {
    bytes: [u8; PAGE as usize],
    set: [u64; PAGE as usize / 64],
}

pub struct Journal {
    pub all: Arc<Fresh>,
    pub space: u32,
    /// The new code of each page that ran last. Compiled code has to be in it before it may run.
    shades: FxMap<(u32, u64), Box<Shade>>,
    /// Whether a run also ends right before the first new code of a mapping, so that a snapshot can be taken there. It
    /// goes on once `new_area` is cleared.
    pub stops: bool,
}

fn sum(space: u32, at: u64, code: &[u8]) -> u64 {
    let mut h = Fx::default();
    h.write_u64(at);
    h.write_u32(space);
    for c in code.chunks(8) {
        let mut w = [0; 8];
        w[..c.len()].copy_from_slice(c);
        h.write_u64(u64::from_le_bytes(w))
    }
    h.write_usize(code.len());
    h.finish()
}

impl Fresh {
    pub fn code(&self, p: &Piece) -> &[u8] {
        &self.bytes[p.from as usize..][..p.len as usize]
    }

    pub fn until(&self, when: u64) -> Fresh {
        let mut f = Fresh::default();
        for p in self.list.iter().take_while(|p| p.when < when) {
            f.push(p.clone(), self.code(p));
        }
        f.full = self.full && f.list.len() == self.list.len();
        f.place = self.place.map(|(at, seen)| (at, seen.filter(|n| *n < when)));
        f.areas = self.areas.iter().filter(|a| a.2 < when).copied().collect();
        f
    }

    fn push(&mut self, p: Piece, code: &[u8]) {
        if self.list.len() >= MOST_PIECES || self.bytes.len() + code.len() > MOST_BYTES {
            self.full = true
        } else if self.known.insert(sum(p.space, p.at, code)) {
            let from = self.bytes.len() as u32;
            self.bytes.extend(code);
            self.list.push(Piece { from, ..p })
        }
    }
}

impl Journal {
    fn space(&self, at: u64) -> u32 {
        if at >= HIGH {
            0
        } else {
            self.space
        }
    }

    fn missing<'a>(&'a self, at: u64, code: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
        let space = self.space(at);
        split_pages(at, code.len()).flat_map(move |(a, n)| {
            let shade = self.shades.get(&(space, a / PAGE));
            let (first, off) = (a.wrapping_sub(at) as usize, (a % PAGE) as usize);
            (0..n).filter_map(move |i| {
                let k = off + i;
                let ran = shade.is_some_and(|s| s.set[k / 64] >> (k % 64) & 1 != 0 && s.bytes[k] == code[first + i]);
                (!ran).then_some(first + i)
            })
        })
    }

    fn note(&mut self, p: Piece, code: &[u8]) {
        for (a, n) in split_pages(p.at, code.len()) {
            let key = (p.space, a / PAGE);
            if self.shades.len() >= MOST_PAGES && !self.shades.contains_key(&key) {
                self.shades.clear()
            }
            let new = || Box::new(Shade { bytes: [0; PAGE as usize], set: [0; PAGE as usize / 64] });
            let s = self.shades.entry(key).or_insert_with(new);
            let off = (a % PAGE) as usize;
            s.bytes[off..off + n].copy_from_slice(&code[a.wrapping_sub(p.at) as usize..][..n]);
            (off..off + n).for_each(|i| s.set[i / 64] |= 1 << (i % 64))
        }
        if !self.all.full && !self.all.known.contains(&sum(p.space, p.at, code)) {
            Arc::make_mut(&mut self.all).push(p, code)
        }
    }
}

impl Cpu {
    /// Everything decoded so far is looked up again, unless this is still the journal of the last run.
    pub fn note_fresh(&mut self, all: Arc<Fresh>, space: u32) {
        if let Some(j) = self.fresh.as_mut().filter(|j| Arc::ptr_eq(&j.all, &all)) {
            j.space = space;
            return;
        }
        self.fresh = Some(Box::new(Journal { all, space, shades: Default::default(), stops: false }));
        self.shelf_is_old();
        self.flush()
    }

    pub fn stop_at_new_areas(&mut self, on: bool) {
        self.new_area = false;
        if let Some(j) = &mut self.fresh {
            j.stops = on
        }
    }

    pub fn noted_fresh(&self) -> Arc<Fresh> {
        self.fresh.as_ref().map(|j| j.all.clone()).unwrap_or_default()
    }

    pub(crate) fn ran_fresh(&mut self, at: u64, code: &[u8], kind: u64) {
        if let Some(j) = self.fresh.as_mut() {
            if let Some((place, None)) = j.all.place.filter(|p| p.0.wrapping_sub(at) < code.len() as u64) {
                Arc::make_mut(&mut j.all).place = Some((place, Some(self.icount)));
                self.new_area |= j.stops
            }
        }
        if !self.look_up(at).is_some_and(|real| self.mem.is_made(real, code)) {
            return;
        }
        let (when, sp) = (self.icount, self.regs.sp());
        let area = self.look_up(at).and_then(|real| self.mem.region(real)).map_or(at, |r| r.start);
        let Some(j) = self.fresh.as_mut().filter(|j| j.missing(at, code).next().is_some()) else { return };
        let (space, narrow) = (j.space(at), kind & NARROW != 0);
        if j.all.areas.len() < MOST_AREAS && !j.all.areas.iter().any(|a| (a.0, a.1) == (space, area)) {
            Arc::make_mut(&mut j.all).areas.push((space, area, when));
            self.new_area |= j.stops
        }
        j.note(Piece { when, at, sp, space, narrow, len: code.len() as u32, from: 0 }, code)
    }

    /// Whether a compiled region has no new code that did not run yet. Otherwise the journal would miss its first run.
    pub(crate) fn has_run(&self, r: &Region) -> bool {
        let Some(j) = self.fresh.as_ref().filter(|j| !j.all.full) else { return true };
        r.src.iter().all(|(at, code)| {
            j.missing(*at, code)
                .all(|i| self.look_up(at + i as u64).is_none_or(|real| !self.mem.is_made(real, &code[i..i + 1])))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::Exit;
    use crate::mem::{Back, Mem, R, W, X};

    const AT: u64 = 0x40_0000;
    const NEW: u64 = 0x50_0000;

    fn program() -> Vec<u8> {
        let mut b = vec![];
        for _ in 0..2 {
            b.extend([0xbe, 0x00, 0x08, 0x40, 0x00]); // mov esi, 0x400800
            b.extend([0xbf, 0x00, 0x00, 0x50, 0x00]); // mov edi, 0x500000
            b.extend([0xb9, 0x28, 0x00, 0x00, 0x00, 0xf3, 0xa4]); // mov ecx, 40; rep movsb
            b.extend([0xb8, 0x00, 0x00, 0x50, 0x00, 0xff, 0xd0]); // mov eax, 0x500000; call rax
            b.extend([0xc6, 0x04, 0x25, 0x01, 0x08, 0x40, 0x00, 0x10]); // mov byte [0x400801], 0x10
        }
        b.push(0xf4);
        b.resize(0x800, 0xcc);
        b.extend([0xb9, 0x20, 0x4e, 0x00, 0x00, 0xff, 0xc2, 0xff, 0xc9, 0x75, 0xfa, 0xc3]); // mov ecx, 20000; loop; ret
        b.resize(0x1000, 0x90);
        b
    }

    fn cpu(jit: bool) -> Box<Cpu> {
        let mut mem = Mem::new();
        mem.map(AT, 0x1000, R | W | X, Back::File(program().into()), 0, 0, AT);
        mem.map(NEW, 0x1000, R | W | X, Back::Zero, 0, 0, NEW);
        mem.map(0x60_0000, 0x1000, R | W, Back::Zero, 0, 0, 0x60_0000);
        let mut c = Cpu::new(mem);
        (c.regs.bits, c.regs.pc, c.regs.r[4]) = (64, AT, 0x60_0800);
        if jit {
            (c.code.jit, c.code.hot, c.code.sync) = (crate::jit::Jit::new().ok(), 50, true)
        }
        c
    }

    fn seen(c: &mut Cpu, f: Arc<Fresh>) -> Vec<(u64, u64, u32)> {
        c.note_fresh(f, 1);
        assert!(matches!(c.run(1 << 20), Exit::Fault(_) | Exit::Unknown));
        c.fresh.take().unwrap().all.list.iter().map(|p| (p.when, p.at, p.len)).collect()
    }

    #[test]
    fn new_code_is_noted_once_and_at_its_first_run() {
        let mut c = cpu(false);
        let first = seen(&mut c, Default::default());
        let heads: Vec<_> = first.iter().filter(|p| p.1 == NEW).collect();
        assert_eq!(heads.len(), 2, "the loop in both versions: {first:x?}");
        assert_eq!(heads[0].0, 6);
        assert!(first.iter().all(|p| p.1 >= NEW), "code from the file is not new: {first:x?}");
        assert!(first.windows(2).all(|p| p[0].0 <= p[1].0));
        for _ in 0..2 {
            // the second time, compiled code from the first run is there
            assert_eq!(seen(&mut cpu(true), Default::default()), first);
        }
    }

    #[test]
    fn a_run_stops_before_the_first_code_of_an_area() {
        for jit in [false, true] {
            let mut c = cpu(jit);
            c.note_fresh(Default::default(), 1);
            c.stop_at_new_areas(true);
            assert_eq!((c.run(1 << 20), c.icount, c.regs.pc), (Exit::Break, 6, NEW));
            c.new_area = false;
            // the second version of the loop is in the same area
            assert!(matches!(c.run(1 << 20), Exit::Fault(_) | Exit::Unknown));
            assert_eq!(c.fresh.take().unwrap().all.list.iter().filter(|p| p.at == NEW).count(), 2);
        }
    }

    #[test]
    fn a_journal_can_be_cut() {
        let mut c = cpu(false);
        c.note_fresh(Default::default(), 1);
        c.run(1 << 20);
        let f = c.fresh.take().unwrap().all;
        let half = f.until(f.list[1].when);
        assert_eq!((half.list.len(), half.code(&half.list[0])), (1, f.code(&f.list[0])));
        assert_eq!((f.areas.len(), half.areas.len(), f.until(f.list[0].when).areas.len()), (1, 1, 0));
        let mut c = cpu(false);
        let (n, place) = (f.list.len(), AT + 5);
        c.note_fresh(Arc::new(Fresh { place: Some((place, None)), ..Default::default() }), 1);
        c.run(1 << 20);
        let looked = c.fresh.take().unwrap().all;
        assert_eq!(looked.place, Some((place, Some(0))), "in the first block, which comes from the file");
        assert_eq!(looked.until(0).place, Some((place, None)));
        let mut c = cpu(false);
        assert_eq!(seen(&mut c, f).len(), n, "what is known is not noted again");
    }
}
