//! Follows calls of a function once more to find the places that tell copies of the same code apart,
//! such as the position in byte code. What is made of it is in `choose.rs`.

use super::choose::{heads, places, shot, sight, words, Cell, Got, Reads, Search, Try, Walked, Word};
use super::choose::{ABOVE, DEEPEST, MOST_BLOCKS, MOST_READS, MOST_SHOTS};
use super::scene::{within, Scene};
use super::seen::{thread_of, word_at, Arrival};
use crate::brake::Brake;
use pretend_core::code::Block;
use pretend_core::cpu::Seen;
use pretend_core::interp::Observer;
use pretend_core::ir::{Flow, Op, Term};
use pretend_core::Cpu;
use pretend_os::machine::{Stop, Watcher};
use pretend_recover::{Area, Loc};
use std::collections::hash_map::Entry;

const MOST_STEPS: u64 = 5_000_000;
/// Calls that did not come back yet.
const MOST_BACKS: usize = 64;
/// Places that an answer names.
const SHOWN: usize = 8;

/// What a walk notes besides the way.
#[derive(Clone, Copy)]
enum Note<'a> {
    /// Registers and the frame at the heads.
    Frames,
    /// Which words the code reads.
    Reads,
    /// Registers, vectors and these words at the heads and wherever a calculated jump leads.
    Words(&'a [Option<Word>]),
}

struct Walk<'a> {
    /// What is known where the call was made, which can be another branch.
    s: &'a Scene,
    /// The hidden memory where the function is recovered.
    hidden: &'a [(u64, u64)],
    thread: u64,
    back: u64,
    sp: u64,
    heads: &'a [u64],
    note: Note<'a>,
    /// The block that runs belongs to the thread and to no library.
    mine: bool,
    round: u32,
    /// Where the last calculated jump goes.
    next: Option<u64>,
    /// Where calls come back to. A return to another address is a jump.
    backs: Vec<u64>,
    out: Walked,
}

impl Observer for Walk<'_> {
    fn insn(&mut self, c: &mut Cpu, b: &Block, n: usize) -> bool {
        if n > 0 {
            return false;
        }
        self.mine = thread_of(c) == self.thread && self.s.area(b.pc) != Area::Library;
        if !self.mine {
            return false;
        }
        let (is_head, is_landing) = (self.heads.contains(&b.pc), self.next.take() == Some(b.pc));
        self.round += (is_head || is_landing) as u32;
        let at = self.out.blocks.len() as u32;
        if is_head && self.out.shots.len() < MOST_SHOTS {
            match self.note {
                Note::Frames => self.out.shots.push((at, shot(c, self.sp))),
                Note::Words(l) => self.out.shots.push((at, sight(c, self.sp, l))),
                Note::Reads => {}
            }
        }
        if let (true, Note::Words(l)) = (is_landing && self.out.jumps.len() < MOST_SHOTS, self.note) {
            self.out.jumps.push((at, sight(c, self.sp, l)))
        }
        self.out.blocks.push((b.pc, b.last_pc()));
        self.out.steps += b.marks.len() as u64;
        b.pc == self.back && c.regs.sp() > self.sp || self.out.blocks.len() >= MOST_BLOCKS
    }

    fn after(&mut self, _: &mut Cpu, _: &Op, seen: &[Seen]) {
        if !self.mine || !matches!(self.note, Note::Reads) {
            return;
        }
        for x in seen.iter().filter(|x| !x.write) {
            let len = x.len as usize;
            if len > 8 && len.is_multiple_of(8) {
                // a vector is looked at in halves, like the registers
                let parts = x.old.0.iter().take(len / 8).enumerate();
                parts.for_each(|(i, v)| self.read(x.at.wrapping_add(8 * i as u64), 8, *v))
            } else if len <= 8 && len.is_power_of_two() {
                self.read(x.at, x.len, x.old.0[0])
            }
        }
    }

    fn end(&mut self, c: &mut Cpu, b: &Block) {
        if !self.mine {
            return;
        }
        self.next = if let Term::Reg(r) = b.term { Some(c.regs.r[r as usize]) } else { None };
        match b.flow {
            Flow::Call => {
                if self.backs.len() >= MOST_BACKS {
                    self.backs.remove(0);
                }
                self.backs.push(b.insn_pc(b.marks.len()))
            }
            Flow::Ret => {
                if let Some(i) = self.backs.iter().rposition(|a| Some(*a) == self.next) {
                    self.backs.truncate(i);
                    self.next = None
                }
            }
            Flow::Jump | Flow::On => {}
        }
    }
}

impl Watcher for Walk<'_> {}

impl Walk<'_> {
    fn read(&mut self, at: u64, size: u8, value: u64) {
        let far = at.wrapping_sub(self.sp) as i64;
        let cell = if (-DEEPEST..ABOVE as i64).contains(&far) {
            Cell::Stack(far)
        } else if within(self.hidden, at) {
            Cell::Hidden(at)
        } else {
            Cell::Outside(at)
        };
        let (round, is_full) = (self.round, self.out.reads.len() >= MOST_READS);
        match self.out.reads.entry((cell, size)) {
            Entry::Occupied(mut e) => {
                let r = e.get_mut();
                r.varies |= r.first != value;
                r.rounds += (r.last != round) as u32;
                r.last = round
            }
            Entry::Vacant(e) if !is_full => {
                e.insert(Reads { rounds: 1, last: round, first: value, varies: false });
            }
            Entry::Vacant(_) => {}
        }
    }
}

/// The blocks of one call in their order, and what was there at the start of some of them.
fn walk(s: &Scene, a: &Arrival, heads: &[u64], note: Note, brake: &Brake) -> Walked {
    let mut m = crate::acts::machine(&a.snap, false, brake);
    let sp = m.cpu.regs.sp();
    let back = word_at(&mut m.cpu, sp);
    let mut w = Walk {
        s: a.scene.as_deref().unwrap_or(s),
        hidden: &s.hidden,
        thread: thread_of(&m.cpu),
        back,
        sp,
        heads,
        note,
        mine: false,
        round: 0,
        next: None,
        backs: vec![back],
        out: Walked::default(),
    };
    let limit = m.cpu.icount.saturating_add(MOST_STEPS);
    loop {
        m.pass = true;
        if !matches!(m.run_watched(limit, &mut w), Stop::Break | Stop::Event | Stop::Watch { .. } | Stop::Ticks(_)) {
            return w.out;
        }
    }
}

/// Keys that close a function or make it clearly smaller. If there are none, the text says what was tried, as
/// the end of the reason why a jump is open.
pub fn search(
    s: &Scene,
    calls: &[Arrival],
    (first, open): (&Got<()>, &[u64]),
    fixed: &dyn Fn(u64) -> bool,
    (threads, most, brake): (usize, u64, &Brake),
    run: Try<()>,
) -> Result<Vec<Loc>, String> {
    let follow =
        |heads: &[u64], note: Note| calls.iter().map(|a| walk(s, a, heads, note, brake)).collect::<Vec<Walked>>();
    // what was there takes much more room than the way, so only the places that matter are looked at
    let heads = heads(&follow(&[], Note::Frames), open);
    let frames = follow(&heads, Note::Frames);
    let usual = Search { calls: &frames, open, bits: s.bits, fixed, most, threads, brake };
    let (best, mut tried) = usual.run(first, run);
    if let Some((keys, ())) = best {
        return Ok(keys);
    }
    if brake.on() {
        return Err(failed(&places(&tried), None));
    }
    drop(frames);
    let reads = follow(&heads, Note::Reads);
    let words = words(&reads);
    let look = |(a, r): (&Arrival, &Walked)| {
        let own: Vec<Option<Word>> = words.iter().map(|w| r.reads.contains_key(w).then_some(*w)).collect();
        walk(s, a, &heads, Note::Words(&own), brake)
    };
    let looks: Vec<Walked> = calls.iter().zip(&reads).map(look).collect();
    drop(reads);
    let second = Search { calls: &looks, open, bits: s.bits, fixed, most: most / 2, threads, brake };
    let (best, more) = second.run_words(&words, &tried, first, run);
    if let Some((keys, ())) = best {
        return Ok(keys);
    }
    tried.extend(more);
    // what an open jump depends on, unless the time was over before all of the calls were seen
    let place = (first.open && !brake.on()).then(|| second.outside(&words)).flatten();
    Err(failed(&places(&tried), place))
}

fn failed(tried: &[Loc], outside: Option<String>) -> String {
    let mut text = String::new();
    if !tried.is_empty() {
        let names: Vec<String> = tried.iter().take(SHOWN).map(|k| k.to_string()).collect();
        text = format!(". --key {} did not help", names.join(" or "));
        if tried.len() > SHOWN {
            text += &format!(", nor did {} other places", tried.len() - SHOWN)
        }
    }
    if let Some(place) = outside {
        text += &format!(
            ". In its calls {place} decided what came next. Recovery does not follow that memory, so no --key fits"
        )
    }
    text
}

#[cfg(test)]
mod tests {
    use super::super::choose::ALL_STEPS;
    use super::*;
    use crate::engine::{Engine, Roots};
    use crate::session::Session;
    use serde_json::json;
    use std::sync::Arc;

    /// Byte code for three rounds: add, xor, add, back to the start, end.
    const BYTES: u64 = 0x401280;

    /// Code whose operations jump to each other without a common block, and their addresses. `put` sets the
    /// position to the first byte, `next` loads the byte into ecx and moves on.
    fn threaded(at: u64, table: u32, start: &[u8], put: &[u8], next: &[u8], end: &[u8]) -> (Vec<u8>, Vec<u8>) {
        // jmp [rcx*8 + table]
        let next = [next, &[0xff, 0x24, 0xcd], &table.to_le_bytes()].concat();
        // xor edx, edx; mov esi, 3
        let mut code = [start, put, &[0x31, 0xd2, 0xbe, 3, 0, 0, 0], &next[..]].concat();
        // dec esi; jz over what sets the position
        let back = [&[0xff, 0xce, 0x74, put.len() as u8][..], put].concat();
        let mut table = vec![];
        // add edx, 1; xor edx, 5
        for op in [&[0x83, 0xc2, 1][..], &[0x83, 0xf2, 5][..], &back[..]] {
            table.extend((at + code.len() as u64).to_le_bytes());
            code.extend([op, &next[..]].concat())
        }
        table.extend((at + code.len() as u64).to_le_bytes());
        // mov eax, edx; ret
        code.extend([end, &[0x89, 0xd0, 0xc3]].concat());
        (code, table)
    }

    fn program() -> (Engine, Session) {
        let mut code = vec![0xcc; 0x1100];
        let mut put = |at: usize, b: &[u8]| code[at..at + b.len()].copy_from_slice(b);
        // call 401040h; lea rdi, [402000h]; call 401100h; xor edi, edi; mov eax, 60; syscall
        put(0, &[0xe8, 0x3b, 0, 0, 0, 0x48, 0x8d, 0x3d, 0xf4, 0x0f, 0, 0, 0xe8, 0xef, 0, 0, 0]);
        put(0x11, &[0x31, 0xff, 0xb8, 60, 0, 0, 0, 0x0f, 0x05]);
        // sub rsp, 1808h with the position at [rsp+8]: mov rax, [rsp+8]; movzx ecx, byte [rax]; inc qword [rsp+8]
        let (deep, to) = threaded(
            0x401040,
            0x401200,
            &[0x48, 0x81, 0xec, 0x08, 0x18, 0, 0],
            &[0x48, 0xc7, 0x44, 0x24, 8, 0x80, 0x12, 0x40, 0],
            &[0x48, 0x8b, 0x44, 0x24, 8, 0x0f, 0xb6, 0x08, 0x48, 0xff, 0x44, 0x24, 8],
            &[0x48, 0x81, 0xc4, 0x08, 0x18, 0, 0],
        );
        put(0x40, &deep);
        put(0x200, &to);
        // the same with the position at [rdi+10h]
        let (field, to) = threaded(
            0x401100,
            0x401220,
            &[],
            &[0x48, 0xc7, 0x47, 0x10, 0x80, 0x12, 0x40, 0],
            &[0x48, 0x8b, 0x47, 0x10, 0x0f, 0xb6, 0x08, 0x48, 0xff, 0x47, 0x10],
            &[],
        );
        put(0x100, &field);
        put(0x220, &to);
        put(0x280, &[0, 1, 0, 2, 3]);
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"raw": true, "bits": 64, "file": {"name": "tiny"}});
        let mut s = crate::open::open(&e, "s1", &a, code).unwrap().0;
        s.cmd_run(&json!({})).unwrap();
        (e, s)
    }

    /// Searches keys for a function with jumps that stay open unless there is exactly this key.
    fn searched(s: &mut Session, scene: &Scene, at: u64, open: &[u64], key: Loc) -> Result<Vec<Loc>, String> {
        s.arrivals(scene.at, &[at], 1).unwrap();
        let calls = s.clean.seen.all[&at].clone();
        let first = Got { open: true, size: 100, steps: 10, again: true, what: () };
        let run = |keys: &[Loc], _: u64| Some(Got { open: keys != [key], size: 10, steps: 10, again: false, what: () });
        let fixed = |a: u64| (BYTES..BYTES + 8).contains(&a);
        search(scene, &calls, (&first, open), &fixed, (2, ALL_STEPS, &Brake::default()), &run)
    }

    #[test]
    fn a_position_in_memory_is_found_by_the_reads() {
        let (_e, mut s) = program();
        let tip = s.line.branch(0).tip();
        let mut scene = (*s.scene(tip, None).unwrap()).clone();
        scene.hidden = vec![];
        // below the part of the frame that is always looked at
        let deep = Loc::Stack(-0x1800, 8);
        assert_eq!(searched(&mut s, &scene, 0x401040, &[0x401064, 0x40107b], deep), Ok(vec![deep]));
        // a field that a register points to
        let (at, open) = (0x401100, [0x40111a, 0x40112f]);
        let field = Loc::Private(0x402010, 8);
        let why = searched(&mut s, &scene, at, &open, field).unwrap_err();
        assert!(why.starts_with(". --key ") && why.contains("In its calls 8 bytes at rdi+0x10 decided"), "{why}");
        // the same in memory that hidden code has for itself
        scene.hidden = vec![(0x402010, 0x402018)];
        assert_eq!(searched(&mut s, &scene, at, &open, field), Ok(vec![field]))
    }

    #[test]
    fn a_call_in_another_branch_has_libraries_of_its_own() {
        let (_e, mut s) = program();
        let tip = s.line.branch(0).tip();
        let scene = s.scene(tip, None).unwrap();
        s.arrivals(scene.at, &[0x401100], 1).unwrap();
        let mut call = s.clean.seen.all[&0x401100][0].clone();
        let blocks = |a: &Arrival| walk(&scene, a, &[], Note::Frames, &Brake::default()).blocks.len();
        assert!(blocks(&call) > 10);
        let mut there = (*scene).clone();
        there.code = vec![(0x401000, 0x403000, Area::Library)];
        call.scene = Some(Arc::new(there));
        assert_eq!(blocks(&call), 0)
    }
}
