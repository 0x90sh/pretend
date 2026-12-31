//! Code that had other bytes when it ran than it has at the moment of a scene, for example because the function
//! decrypts it and encrypts it again. Every content that ran gets a number, and which one is meant follows from
//! the instruction that control came from.

use super::super::scene::Scene;
use super::super::seen::{thread_of, word_at};
use super::Replay;
use pretend_core::code::Block;
use pretend_core::interp::Observer;
use pretend_core::ir::Flow;
use pretend_core::mem::{split_pages, Mem, PAGE};
use pretend_core::Cpu;
use pretend_form::brake::lock;
use pretend_os::machine::{Stop, Watcher};
use pretend_recover::Area;
use std::collections::{BTreeMap, HashSet};

/// Contents beside that of the scene. The number after the last one is for all others.
const MOST: u8 = 14;
/// Instructions of one call.
const MOST_STEPS: u64 = 15_000_000;
/// Calls that did not come back yet, and ways from one block to the next.
const MOST_CALLS: usize = 4096;
const MOST_WAYS: usize = 1 << 19;

/// An instruction with the content that it belongs to.
type Before = (u64, u8);

#[derive(Default)]
pub struct Layers {
    /// The pages of each content, as they were when code of it first ran there.
    pages: Vec<BTreeMap<u64, Vec<u8>>>,
    /// The content of an instruction by the one before it, and by itself. Nothing if there was more than one.
    went: BTreeMap<(u64, u8, u64), Option<u8>>,
    only: BTreeMap<u64, Option<u8>>,
    /// Not everything was noted.
    full: bool,
}

impl Layers {
    /// Whether code ran that has other bytes at the moment of the scene.
    pub fn any(&self) -> bool {
        !self.pages.is_empty()
    }

    /// The content of the code at an address after an instruction. Nothing if the runs do not tell.
    pub fn content(&self, from: Option<Before>, to: u64) -> Option<u8> {
        if !self.any() {
            return Some(0);
        }
        if self.full {
            return None;
        }
        let way = from.and_then(|(at, k)| self.went.get(&(at, k, to)));
        let found = match way.or_else(|| self.only.get(&to)) {
            Some(k) => *k,
            // code that never ran belongs to what leads there
            None => {
                let k = from.map_or(0, |f| f.1);
                let own = k.checked_sub(1).and_then(|i| self.pages.get(i as usize));
                Some(if own.is_some_and(|p| p.contains_key(&(to & !(PAGE - 1)))) { k } else { 0 })
            }
        };
        found.filter(|k| *k <= MOST)
    }

    /// Copies code of a content. What no code of it was on is as in `mem`.
    pub fn code(&self, content: u8, mem: &Mem, at: u64, to: &mut [u8]) -> usize {
        let own = content.checked_sub(1).and_then(|i| self.pages.get(i as usize));
        for (a, n) in split_pages(at, to.len()) {
            let from = a.wrapping_sub(at) as usize;
            let part = &mut to[from..from + n];
            let got = match own.and_then(|p| p.get(&(a & !(PAGE - 1)))) {
                Some(b) => {
                    let some = b.get((a % PAGE) as usize..).unwrap_or(&[]);
                    let got = some.len().min(n);
                    part[..got].copy_from_slice(&some[..got]);
                    got
                }
                None => mem.peek(a, part),
            };
            if got < n {
                return from + got;
            }
        }
        to.len()
    }

    /// The number of the content that the code at `at` with the bytes `now` belongs to. `near` is that of the code
    /// before it.
    fn content_of(&mut self, s: &Scene, c: &Cpu, at: u64, now: &[u8], near: u8) -> u8 {
        let mut then = [0; 64];
        let is_same = |(i, part): (usize, &[u8])| {
            let then = &mut then[..part.len()];
            s.mem.peek(at.wrapping_add(64 * i as u64), then) == part.len() && *then == *part
        };
        if now.chunks(64).enumerate().all(is_same) {
            return 0;
        }
        let known = self.pages.len() as u8;
        let order: Vec<u8> = [near].into_iter().chain(1..=known).filter(|k| (1..=known).contains(k)).collect();
        for k in order {
            if self.fits(c, k, at, now, k == near) {
                return k;
            }
        }
        if known >= MOST {
            return MOST + 1;
        }
        self.pages.push(BTreeMap::new());
        self.fits(c, known + 1, at, now, true);
        known + 1
    }

    /// Whether a content has these bytes. With `more` it gets the pages that it does not have yet.
    fn fits(&mut self, c: &Cpu, k: u8, at: u64, now: &[u8], more: bool) -> bool {
        let own = &mut self.pages[k as usize - 1];
        let place = |(a, n): (u64, usize)| (a & !(PAGE - 1), (a % PAGE) as usize, a.wrapping_sub(at) as usize, n);
        let parts: Vec<_> = split_pages(at, now.len()).map(place).collect();
        for &(page, first, from, n) in &parts {
            match own.get(&page) {
                Some(b) if b.get(first..first + n) == Some(&now[from..from + n]) => {}
                None if more => {}
                _ => return false,
            }
        }
        for (page, first, from, n) in parts {
            own.entry(page).or_insert_with(|| {
                let mut b = vec![0; PAGE as usize];
                let got = c.peek(page, &mut b);
                b.truncate(got);
                // the code may have changed itself since then
                if let Some(to) = b.get_mut(first..first + n) {
                    to.copy_from_slice(&now[from..from + n])
                }
                b
            });
        }
        true
    }

    /// Notes instructions that ran one after the other with the same content.
    fn note(&mut self, all: &[u64], k: u8, mut from: Option<Before>) {
        let one = |x: &mut Option<u8>| {
            if *x != Some(k) {
                *x = None
            }
        };
        if let Some(first) = all.first() {
            self.only.entry(*first).and_modify(one).or_insert(Some(k));
        }
        for at in all {
            if let Some((last, own)) = from {
                self.went.entry((last, own, *at)).and_modify(one).or_insert(Some(k));
            }
            from = Some((*at, k))
        }
    }
}

/// A block that was entered.
struct Entered {
    /// Instructions before it.
    count: u64,
    from: Option<Before>,
    /// Where the function comes back to that it calls.
    back: Option<u64>,
}

struct Follow<'a> {
    s: &'a Scene,
    layers: &'a mut Layers,
    thread: u64,
    /// Return address and stack pointer of the call.
    back: u64,
    sp: u64,
    /// The block that runs, its instructions, and its bytes before it changed them.
    now: Option<Entered>,
    all: Vec<u64>,
    bytes: Vec<u8>,
    last: Option<Before>,
    /// Where calls come back, and the instruction that made them.
    calls: Vec<(u64, Before)>,
    seen: HashSet<(u64, usize, u8, Option<Before>)>,
}

impl Follow<'_> {
    /// Notes the first instructions of a block that ran. A store to its own code ends it early, and what is behind
    /// that has other bytes when it runs.
    fn finish(&mut self, c: &Cpu, ran: u64) {
        let Some(b) = self.now.take() else { return };
        let ran = self.all.len().min(ran as usize);
        self.last = b.from;
        let (Some(first), Some(last)) = (self.all.first().copied(), self.all[..ran].last().copied()) else { return };
        let len = self.all.get(ran).map_or(self.bytes.len(), |next| next.wrapping_sub(first) as usize);
        let bytes = &self.bytes[..len.min(self.bytes.len())];
        let k = self.layers.content_of(self.s, c, first, bytes, b.from.map_or(0, |f| f.1));
        self.last = Some((last, k));
        if let Some(back) = b.back.filter(|_| ran == self.all.len()) {
            if self.calls.len() >= MOST_CALLS {
                self.calls.clear()
            }
            self.calls.push((back, (last, k)))
        }
        if self.seen.len() >= MOST_WAYS || self.layers.went.len() >= MOST_WAYS {
            self.layers.full = true
        } else if self.seen.insert((first, ran, k, b.from)) {
            self.layers.note(&self.all[..ran], k, b.from)
        }
    }
}

impl Observer for Follow<'_> {
    const OPS: bool = false;
    const BLOCKS: bool = true;

    fn insn(&mut self, c: &mut Cpu, b: &Block, _: usize) -> bool {
        if let Some(count) = self.now.as_ref().map(|n| n.count) {
            self.finish(c, c.icount.saturating_sub(count))
        }
        if thread_of(c) != self.thread || c.regs.bits != self.s.bits {
            return false;
        }
        if self.layers.full || b.pc == self.back && c.regs.sp() > self.sp {
            return true;
        }
        if !matches!(self.s.area(b.pc), Area::Program | Area::Hidden) {
            self.last = None;
            return false;
        }
        let from = match self.calls.last() {
            Some(x) if x.0 == b.pc => self.calls.pop().map(|x| x.1),
            _ => self.last,
        };
        self.all.clear();
        self.all.extend((0..b.marks.len()).map(|n| b.insn_pc(n)));
        self.bytes.resize(b.len as usize, 0);
        let n = c.peek(b.pc, &mut self.bytes);
        self.bytes.truncate(n);
        let back = (b.flow == Flow::Call).then(|| b.pc.wrapping_add(b.len as u64));
        self.now = Some(Entered { count: c.icount, from, back });
        false
    }

    fn end(&mut self, c: &mut Cpu, _: &Block) {
        self.finish(c, u64::MAX)
    }
}

impl Watcher for Follow<'_> {}

/// The contents that code had in the recorded calls.
pub fn find(r: &Replay, s: &Scene) -> Layers {
    let mut layers = Layers::default();
    for call in 0..r.calls.len() {
        let mut m = r.machine(call);
        m.cpu.code.set_breaks(HashSet::new());
        let sp = m.cpu.regs.sp();
        let (thread, back) = (thread_of(&m.cpu), word_at(&mut m.cpu, sp));
        let (now, all, bytes, last, calls, seen) = Default::default();
        let mut f = Follow { s, layers: &mut layers, thread, back, sp, now, all, bytes, last, calls, seen };
        let limit = m.cpu.icount.saturating_add(MOST_STEPS);
        loop {
            m.pass = true;
            match m.run_watched(limit, &mut f) {
                Stop::Break | Stop::Event | Stop::Watch { .. } | Stop::Ticks(_) if !r.brake.on() => {}
                _ => break,
            }
        }
        lock(&r.idle).push(m);
        if layers.full || r.brake.on() {
            break;
        }
    }
    layers
}

#[cfg(test)]
mod tests {
    use super::super::falls::tests::{tiny, EXIT};
    use super::super::Crew;
    use super::*;

    const AT: u64 = 0x40_1040;

    #[test]
    fn a_function_that_decrypts_a_part_of_itself() {
        // mov edi, 7; call 401040h
        let start: &[u8] = &[0xbf, 7, 0, 0, 0, 0xe8, 0x36, 0, 0, 0];
        // xor dword [401060h], 9603418bh; jmp 401060h
        let first: &[u8] = &[0x81, 0x34, 0x25, 0x60, 0x10, 0x40, 0, 0x8b, 0x41, 3, 0x96, 0xeb, 0x13];
        // lea eax, [rdi+5]; nop, which are 6 four times in the file, then the same xor; ret
        let second: &[u8] = &[6, 6, 6, 6, 0x81, 0x34, 0x25, 0x60, 0x10, 0x40, 0, 0x8b, 0x41, 3, 0x96, 0xc3];
        let (_e, mut s, scene) = tiny(&[(0, start), (10, EXIT), (0x40, first), (0x60, second)]);
        let tip = s.line.branch(0).tip();
        s.arrivals(tip, &[AT], 4).unwrap();
        let calls = s.clean.seen.all[&AT].clone();
        let r = Replay::new(calls, s.m.images.clone(), Default::default(), (2, Crew::new(4)), false);
        let l = r.layers(&scene);
        assert!(l.any());
        // the jump is the same at any time, and what it leads to is not
        assert_eq!((l.content(Some((AT, 0)), AT + 11), l.content(Some((AT + 11, 0)), AT + 0x20)), (Some(0), Some(1)));
        let mut code = [0; 5];
        assert_eq!((l.code(1, &scene.mem, AT + 0x20, &mut code), code), (5, [0x8d, 0x47, 5, 0x90, 0x81]));
        assert_eq!((l.code(0, &scene.mem, AT + 0x20, &mut code), code), (5, [6, 6, 6, 6, 0x81]));
        let l = s.lifted(&scene, AT).unwrap();
        assert!(l.open.is_empty(), "{:?}", l.open);
        assert!(l.f.notes.iter().any(|n| n.contains("followed as it was when it ran")), "{:?}", l.f.notes);
        let text = s.compare(&l, l.code.as_ref().ok(), 0).unwrap().text();
        assert!(text.starts_with("same as the original in 1 call of the run"), "{text}")
    }

    #[test]
    fn code_that_the_instruction_before_it_decrypts() {
        // mov edi, 7; call 401040h
        let start: &[u8] = &[0xbf, 7, 0, 0, 0, 0xe8, 0x36, 0, 0, 0];
        // xor dword [40104bh], 95d71dh; lea eax, [rdi+5]; nop, which are four times nop in the file; the same xor; ret
        let change: &[u8] = &[0x81, 0x34, 0x25, 0x4b, 0x10, 0x40, 0, 0x1d, 0xd7, 0x95, 0];
        let code = [change, &[0x90; 4], change, &[0xc3]].concat();
        let (_e, mut s, scene) = tiny(&[(0, start), (10, EXIT), (0x40, &code)]);
        let tip = s.line.branch(0).tip();
        s.arrivals(tip, &[AT], 4).unwrap();
        let calls = s.clean.seen.all[&AT].clone();
        let r = Replay::new(calls, s.m.images.clone(), Default::default(), (2, Crew::new(4)), false);
        let l = r.layers(&scene);
        assert_eq!((l.content(None, AT), l.content(Some((AT, 0)), AT + 11)), (Some(0), Some(1)));
        let mut code = [0; 4];
        assert_eq!((l.code(1, &scene.mem, AT + 11, &mut code), code), (4, [0x8d, 0x47, 5, 0x90]));
        // behind the second one all is as it was
        assert_eq!(l.content(Some((AT + 15, 1)), AT + 26), Some(0))
    }

    #[test]
    fn what_the_runs_do_not_tell_is_not_guessed() {
        let page = |b: u8| BTreeMap::from([(0x1000, vec![b; 0x1000])]);
        let went = BTreeMap::from([((0x1000, 0, 0x1010), Some(1)), ((0x1001, 0, 0x1010), None)]);
        let only = BTreeMap::from([(0x1010, Some(2)), (0x1020, None)]);
        let mut l = Layers { pages: vec![page(1), page(2)], went, only, full: false };
        assert_eq!(l.content(Some((0x1000, 0)), 0x1010), Some(1));
        assert_eq!(l.content(Some((0x1001, 0)), 0x1010), None);
        assert_eq!((l.content(Some((0x1002, 0)), 0x1010), l.content(None, 0x1020)), (Some(2), None));
        // code that never ran is part of what leads there, as far as that content has it
        assert_eq!((l.content(Some((0x1010, 2)), 0x1030), l.content(Some((0x1010, 2)), 0x2000)), (Some(2), Some(0)));
        l.full = true;
        assert_eq!(l.content(Some((0x1000, 0)), 0x1010), None)
    }
}
