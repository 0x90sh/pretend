//! Where pointers and calls lead that a packer put in place of imports. Its code runs in a copy of the machine until it
//! reaches a library function as the call itself would, so it may decode itself or look the function up first.

use super::{word, Exports, Shape};
use crate::expr::{peek_n, return_address};
use crate::names;
use crate::session::{Res, Session};
use iced_x86::{Decoder, FlowControl, Instruction};
use pretend_core::arch::Arch;
use pretend_core::code::Block;
use pretend_core::interp::Observer;
use pretend_core::mem::{RESERVED, X};
use pretend_core::Cpu;
use pretend_os::machine::{Machine, Stop, Watcher};
use std::collections::{BTreeMap, HashMap};

/// Most ways take a few instructions, but a search through the names of a library takes millions.
const LIMITS: [u64; 2] = [20_000, 5_000_000];
const BUDGET: u64 = 150_000_000;
const MOST_WAYS: usize = 4_000;
/// Bytes of a direct call. The call of an import is one byte longer, so some code comes back behind the next byte.
const CALL: u64 = 5;
const BEHIND: u64 = 1;
const NOP: u8 = 0x90;
/// Registers that a parameter can be in or that a function has to keep, for 64 and for 32 bits.
const WIDE: &[usize] = &[1, 2, 3, 5, 6, 7, 8, 9, 12, 13, 14, 15];
const NARROW: &[usize] = &[3, 5, 6, 7];

/// A direct call at the end of a block.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Call {
    pub at: u64,
    pub to: u64,
    /// The instruction in front of it, if that has one byte.
    pub before: Option<u8>,
}

impl Call {
    fn pushed(&self) -> Option<u8> {
        self.before.filter(|b| matches!(b, 0x50..=0x57)).map(|b| b & 7)
    }

    /// Where the call of an import was that this one replaced. The byte that is left over is a register that the packer
    /// saves in front of the call, or a gap. `taken` says whether the saved register is gone from the stack, and `next`
    /// is the byte behind the call. There is no place if a byte of another instruction would be lost.
    pub fn import(&self, back: u64, taken: bool, next: Option<u8>) -> Option<u64> {
        let gap = next == Some(NOP);
        match (back.wrapping_sub(self.at), self.pushed().is_some(), taken) {
            // the call of an import would leave more on the stack
            (6, _, true) | (5, false, true) => None,
            (6, ..) => Some(self.at),
            (5, true, true) => Some(self.at - 1),
            (5, ..) if gap => Some(self.at),
            (5, ..) if self.before == Some(NOP) => Some(self.at - 1),
            _ => None,
        }
    }
}

/// The direct call at the end of a block.
fn call_of(code: &[u8], at: u64, narrow: bool) -> Option<Call> {
    let (mut last, mut call) = (None::<Instruction>, None::<Instruction>);
    for i in Decoder::with_ip(if narrow { 32 } else { 64 }, code, at, 0) {
        (last, call) = (call, Some(i))
    }
    let i = call.filter(|i| i.flow_control() == FlowControl::Call && i.len() as u64 == CALL)?;
    let before = last.filter(|l| l.len() == 1).and_then(|_| code.get((i.ip() - at) as usize - 1).copied());
    Some(Call { at: i.ip(), to: i.near_branch_target(), before })
}

/// The direct calls of some blocks, by their address.
pub fn calls<'a>(s: &Shape, blocks: impl Iterator<Item = (u64, &'a [u8])>) -> BTreeMap<u64, Call> {
    let mut all: BTreeMap<u64, Call> = BTreeMap::new();
    for (at, code) in blocks {
        let Some(mut c) = call_of(code, at, s.narrow) else { continue };
        if c.at == at {
            // a long block is divided, also between the saved register and the call
            c.before = saved(s, at)
        }
        let old = all.entry(c.at).or_insert(c);
        if old.before.is_none() {
            *old = c
        }
    }
    all
}

/// The byte right in front of an address, if it may be the push of a register.
fn saved(s: &Shape, at: u64) -> Option<u8> {
    s.byte(at.wrapping_sub(1)).filter(|b| matches!(b, 0x50..=0x57))
}

/// The place for the call of an import as in [`Call::import`], also where a jump leads to the other code.
pub fn import_place(s: &Shape, calls: &BTreeMap<u64, Call>, site: u64, back: u64, taken: bool) -> Option<u64> {
    let c = calls.get(&site).copied().unwrap_or_else(|| Call { at: site, to: 0, before: saved(s, site) });
    c.import(back, taken, s.byte(site.wrapping_add(CALL)))
}

/// Slots with the function that the code behind them leads to, and calls as in `Shape`.
#[derive(Default)]
pub struct Reached {
    pub slots: Vec<(u64, u64)>,
    pub calls: Vec<(u64, u64)>,
    /// Calls that lead to a function, but have no place for the call of an import.
    pub left: Vec<(u64, u64)>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Start {
    at: u64,
    back: u64,
    /// A register that was pushed in front of the call.
    pushed: Option<u8>,
}

#[derive(Clone, Copy)]
struct End {
    function: u64,
    back: u64,
    /// The pushed register is gone from the stack.
    taken: bool,
}

const WORDS: usize = 10;

/// What the caller has in registers and on the stack when it calls other code.
pub struct Passed {
    /// The stack pointer behind the call.
    sp: u64,
    regs: [u64; 16],
    stack: [Option<u64>; WORDS],
}

impl Passed {
    /// With the current registers, and `sp` as it is behind the call.
    pub fn new(c: &mut Cpu, sp: u64) -> Passed {
        let w = c.regs.word();
        let regs = std::array::from_fn(|i| c.regs.r[i]);
        Passed { sp, regs, stack: std::array::from_fn(|i| peek_n(c, sp.wrapping_add((i * w) as u64), w)) }
    }

    /// Whether the word on top of the stack in front of the call is gone now that a function begins. Nothing if it does
    /// not get what the caller passed: code that changes that is a function of its own, which ends with a jump to the
    /// library.
    pub fn taken(&self, c: &mut Cpu) -> Option<bool> {
        let w = c.regs.word();
        let taken = match c.regs.sp().wrapping_sub(self.sp) {
            0 => false,
            n if n == w as u64 => true,
            _ => return None,
        };
        let (kept, home, mask) = if w == 8 { (WIDE, 4, u64::MAX) } else { (NARROW, 0, u32::MAX as u64) };
        // a function with 64 bits may use the space for four registers above its return address
        let first = 1 + taken as usize + home;
        let same = kept.iter().all(|r| (c.regs.r[*r] ^ self.regs[*r]) & mask == 0)
            && (first..first + 4).all(|i| peek_n(c, self.sp.wrapping_add((i * w) as u64), w) == self.stack[i]);
        same.then_some(taken)
    }
}

struct Way<'a> {
    all: &'a Exports,
    from: Start,
    passed: Passed,
    found: Option<End>,
    over: bool,
}

impl Observer for Way<'_> {
    const OPS: bool = false;
    const BLOCKS: bool = true;
    fn insn(&mut self, c: &mut Cpu, _: &Block, _: usize) -> bool {
        let (pc, sp, back) = (c.regs.at(), c.regs.sp(), self.from.back);
        let behind = |at: u64| at.wrapping_sub(back) <= BEHIND;
        let near = sp.wrapping_sub(self.passed.sp) <= c.regs.word() as u64;
        if near && self.all.contains_key(&pc) {
            let taken = self.passed.taken(c).filter(|taken| !taken || self.from.pushed.is_some());
            let to = return_address(c).filter(|at| behind(*at));
            self.found = taken.zip(to).map(|(taken, back)| End { function: pc, back, taken })
        }
        self.over = behind(pc) && sp > self.passed.sp;
        self.found.is_some() || self.over
    }
}

impl Watcher for Way<'_> {
    const SEES: bool = false;
}

/// Calls the code at the start. Returns the library function that takes over, and where it returns to.
fn follow(m: &mut Machine, all: &Exports, from: Start, limit: u64) -> Option<End> {
    let w = m.cpu.regs.word();
    let mut stack = from.back.to_le_bytes()[..w].to_vec();
    if let Some(r) = from.pushed {
        stack.extend(&m.cpu.regs.r[r as usize].to_le_bytes()[..w])
    }
    let sp = (m.cpu.regs.sp().wrapping_sub(0x200) & !63).wrapping_sub(stack.len() as u64);
    if m.cpu.poke(sp, &stack) < stack.len() {
        return None;
    }
    let reg = m.cpu.regs.sp_reg();
    (m.cpu.regs.r[reg], m.cpu.regs.pc) = (sp, from.at);
    let passed = Passed::new(&mut m.cpu, sp);
    let end = m.cpu.icount.saturating_add(limit);
    let mut f = Way { all, from, passed, found: None, over: false };
    while f.found.is_none() && !f.over && m.cpu.icount < end {
        let before = m.cpu.icount;
        if !matches!(m.run_watched(end, &mut f), Stop::Break | Stop::Event) || m.cpu.icount == before {
            break;
        }
    }
    f.found
}

fn within(list: &[(u64, u64)], at: u64) -> bool {
    let i = list.partition_point(|r| r.0 <= at);
    i > 0 && at < list[i - 1].1
}

impl Session {
    /// Executable memory that belongs neither to the image nor to a library.
    fn other_code(&self, s: &Shape) -> Vec<(u64, u64)> {
        let end = s.base + s.bytes.len() as u64;
        let mods = names::loaded(&self.m);
        let library = |at: u64| mods.iter().any(|x| x.base != s.base && at >= x.base && at - x.base < x.size);
        let other = self.m.cpu.mem.regions().filter(|r| {
            r.prot & X != 0 && r.prot & RESERVED == 0 && (r.end <= s.base || r.start >= end) && !library(r.start)
        });
        names::flat(other.map(|r| (r.start, r.end)).chain(s.packer.iter().copied()).collect())
    }

    /// Resolves the pointers and calls of an image that lead to other code, with the state of the current moment. Calls
    /// that the image already has are left out.
    pub fn reached(&mut self, s: &Shape, calls: &BTreeMap<u64, Call>, all: &Exports) -> Res<Reached> {
        let (r, w) = (&self.m.cpu.regs, if s.narrow { 4 } else { 8 });
        let runs = r.arch == Arch::X86 && r.word() == w && self.m.thread().wait.is_none();
        if !runs || all.is_empty() || self.m.sys.ended.is_some() {
            return Ok(Reached::default());
        }
        let other = self.other_code(s);
        let mut slots: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        for (i, b) in s.bytes.chunks_exact(w).enumerate() {
            let (at, to) = (s.base + (i * w) as u64, word(b, 0, w).unwrap_or(0));
            if within(&other, to) && !within(&other, at) && !all.contains_key(&to) && !within(&s.ran, at) {
                slots.entry(to).or_default().push(at)
            }
        }
        let done = |at: u64| s.calls.iter().any(|c| c.0 == at || c.0 + 1 == at);
        let open = calls.values().filter(|c| within(&other, c.to) && !within(&other, c.at) && !done(c.at));
        let calls: Vec<(Call, Start)> =
            open.map(|c| (*c, Start { at: c.to, back: c.at + CALL, pushed: c.pushed() })).collect();
        // code that looks at its return address expects one in the program
        let home = s.ran.first().map(|r| r.0).or(s.entry).unwrap_or(s.base) + CALL;
        let pointer = |to: u64| Start { at: to, back: home, pushed: None };
        let ways = slots.keys().map(|to| pointer(*to)).chain(calls.iter().map(|c| c.1));
        let mut todo: Vec<Start> = ways.take(MOST_WAYS).collect();
        if todo.is_empty() {
            return Ok(Reached::default());
        }
        let mut known: HashMap<Start, End> = HashMap::new();
        let first = self.m.snap();
        let mut m = crate::acts::machine(&first, false, &self.brake);
        let mut left = BUDGET;
        for limit in LIMITS {
            let mut open = vec![];
            for way in todo {
                self.brake.check()?;
                if left == 0 {
                    break;
                }
                m.restore(&first);
                let to = follow(&mut m, all, way, limit.min(left));
                let steps = m.cpu.icount - first.icount;
                left = left.saturating_sub(steps.max(1));
                match to {
                    Some(to) => _ = known.insert(way, to),
                    None if steps >= limit => open.push(way),
                    None => {}
                }
            }
            todo = open
        }
        let mut out = Reached::default();
        for (to, at) in slots {
            if let Some(e) = known.get(&pointer(to)).filter(|e| e.back == home) {
                out.slots.extend(at.into_iter().map(|at| (at, e.function)))
            }
        }
        for (c, start) in calls {
            let Some(e) = known.get(&start) else { continue };
            match c.import(e.back, e.taken, s.byte(c.at + CALL)) {
                Some(from) => out.calls.push((from, e.function)),
                None => out.left.push((c.at, e.function)),
            }
        }
        out.slots.sort_unstable();
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Engine, Roots};
    use serde_json::json;

    const BASE: u64 = 0x40_1000;
    const FIRST: u64 = BASE + 0x800;
    const SECOND: u64 = BASE + 0x810;
    const IMAGE: u64 = 0x70_0000;
    const PUSH_RBX: Option<u8> = Some(0x53);

    /// A process with code that leads to two functions in different ways.
    fn session() -> (Engine, Session, Exports) {
        let mut code = vec![0xcc; 0x900];
        let mut put = |at: usize, b: &[u8]| code[at..at + b.len()].copy_from_slice(b);
        // xor edi, edi; mov eax, 60; syscall
        put(0, &[0x31, 0xff, 0xb8, 60, 0, 0, 0, 0x0f, 0x05]);
        // jmp first
        put(0x40, &[0xe9, 0xbb, 0x07, 0, 0]);
        // push second; ret
        put(0x50, &[0x68, 0x10, 0x18, 0x40, 0, 0xc3]);
        // inc qword [rsp]; jmp first
        put(0x60, &[0x48, 0xff, 0x04, 0x24, 0xe9, 0x97, 0x07, 0, 0]);
        // mov eax, 100000; dec eax; jnz; jmp second
        put(0x70, &[0xb8, 0xa0, 0x86, 1, 0, 0xff, 0xc8, 0x75, 0xfc, 0xe9, 0x92, 0x07, 0, 0]);
        // ret
        put(0x80, &[0xc3]);
        // call first; ret
        put(0x90, &[0xe8, 0x6b, 0x07, 0, 0, 0xc3]);
        // inc ecx; jmp first
        put(0xa0, &[0xff, 0xc1, 0xe9, 0x59, 0x07, 0, 0]);
        // pop rax; mov [rsp], rax; jmp first
        put(0xb0, &[0x58, 0x48, 0x89, 0x04, 0x24, 0xe9, 0x46, 0x07, 0, 0]);
        put(0x800, &[0xc3]);
        put(0x810, &[0xc3]);
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"raw": true, "bits": 64, "file": {"name": "tiny"}});
        let s = crate::open::open(&e, "s1", &a, code).unwrap().0;
        let all = [(FIRST, "first"), (SECOND, "second")].map(|(at, n)| (at, vec![("lib.dll".into(), n.to_string())]));
        (e, s, all.into_iter().collect())
    }

    #[test]
    fn code_of_a_packer_leads_to_functions() {
        let (_e, mut s, all) = session();
        let mut x = Shape { base: IMAGE, bytes: vec![0; 0x100], ..Default::default() };
        x.packer = vec![(BASE + 0x40, BASE + 0x100)];
        for (i, to) in [0x40u64, 0x50, 0x60, 0x70, 0x80, 0x90, 0x40, 0xa0].iter().enumerate() {
            super::super::put(&mut x.bytes, 16 * i, &(BASE + to).to_le_bytes())
        }
        // a gap behind the call at c0h
        x.bytes[0xc5] = NOP;
        // the last two are done already, or no call of the packer
        x.calls = vec![(IMAGE + 0xf0, FIRST)];
        let calls = [
            (0xc0, 0x40, None),
            (0xc8, 0x60, None),
            (0xd0, 0xb0, PUSH_RBX),
            (0xd8, 0x40, PUSH_RBX),
            (0xe0, 0x90, None),
            (0xf0, 0x40, None),
            (0xf8, 0x800, None),
        ];
        let calls = calls.map(|(at, to, before)| (IMAGE + at, Call { at: IMAGE + at, to: BASE + to, before }));
        let before = (s.m.cpu.icount, s.m.cpu.regs.pc);
        let r = s.reached(&x, &calls.into_iter().collect(), &all).unwrap();
        let of = |list: Vec<(u64, u64)>| list.into_iter().map(|x| (x.0 - IMAGE, x.1)).collect::<Vec<_>>();
        // the others return elsewhere, or change a parameter first
        assert_eq!(of(r.slots), [(0, FIRST), (0x10, SECOND), (0x30, SECOND), (0x60, FIRST)]);
        assert_eq!(of(r.calls), [(0xc0, FIRST), (0xc8, FIRST), (0xcf, FIRST)]);
        assert_eq!(of(r.left), [(0xd8, FIRST)], "the push in front of it is a parameter");
        assert_eq!((s.m.cpu.icount, s.m.cpu.regs.pc), before, "the program itself did not run");
    }

    #[test]
    fn only_direct_calls_can_be_calls_of_imports() {
        let at = 0x1000;
        let call = Some(Call { at: 0x1001, to: 0x2000, before: Some(NOP) });
        assert_eq!(call_of(&[NOP, 0xe8, 0xfa, 0x0f, 0, 0], at, false), call);
        assert_eq!(call_of(&[NOP, 0xe8, 0xfa, 0x0f, 0, 0], at, true), call);
        let call = Some(Call { at: 0x1002, to: 0x2001, before: None });
        assert_eq!(call_of(&[0x31, 0xc0, 0xe8, 0xfa, 0x0f, 0, 0], at, false), call);
        assert_eq!(call_of(&[0xe9, 0xfb, 0x0f, 0, 0], at, false), None);
        assert_eq!(call_of(&[0xff, 0xd0], at, false), None);
        assert_eq!(call_of(&[], at, false), None);
    }

    #[test]
    fn a_saved_register_can_be_in_the_block_before() {
        let code = [0x53, 0xe8, 0xfa, 0x0f, 0, 0];
        let s = Shape { base: 0x1000, bytes: code.to_vec(), ..Default::default() };
        let all = calls(&s, [(0x1000, &code[..]), (0x1001, &code[1..])].into_iter());
        let call = Call { at: 0x1001, to: 0x2000, before: PUSH_RBX };
        assert_eq!(all.into_iter().collect::<Vec<_>>(), [(0x1001, call)]);
        assert_eq!(calls(&s, [(0x1001, &code[1..])].into_iter())[&0x1001], call);
    }

    #[test]
    fn a_call_of_an_import_takes_no_byte_of_another_instruction() {
        let place = |back: u64, before: Option<u8>, taken: bool, next: u8| {
            let from = Call { at: 0x100, to: 0, before }.import(0x100 + back, taken, Some(next));
            from.map(|from| from as i64 - 0x100)
        };
        assert_eq!(place(6, None, false, 0x0f), Some(0));
        assert_eq!(place(6, PUSH_RBX, true, 0x0f), None);
        assert_eq!(place(5, None, false, NOP), Some(0));
        assert_eq!(place(5, Some(NOP), false, 0), Some(-1));
        assert_eq!(place(5, None, false, 0), None);
        // something from before the instruction in front of the call is gone
        assert_eq!(place(5, None, true, NOP), None);
        // whether the push belongs to the call is only known from the stack
        assert_eq!(place(5, PUSH_RBX, true, NOP), Some(-1));
        assert_eq!(place(5, PUSH_RBX, false, NOP), Some(0));
        assert_eq!(place(5, PUSH_RBX, false, 0), None);
    }

    #[test]
    fn a_pushed_parameter_stays() {
        let code = [0x53, 0xe8, 0xfa, 0x0f, 0, 0, 0x5b];
        let s = Shape { base: 0x1000, bytes: code.to_vec(), ..Default::default() };
        let all = calls(&s, [(0x1000, &code[..6])].into_iter());
        // without the call, the other code is reached by a jump
        for calls in [&all, &BTreeMap::new()] {
            let places = [true, false].map(|taken| import_place(&s, calls, 0x1001, 0x1006, taken));
            assert_eq!(places, [Some(0x1000), None])
        }
    }
}
