//! Finds out whether a function catches exceptions itself or has destructors for them, which its new
//! code does not do.

use super::each;
use super::scene::{within, Handled, Scene};
use super::world::is_there;
use crate::stack::{cpp, Does};
use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};
use pretend_core::mem::{R, W};
use pretend_recover::{raises_under_own, Area};
use pretend_ssa::{Func, Mem, Op, Space, Val};
use std::collections::BTreeSet;

pub const CATCHES: &str = "the original catches exceptions itself, the new code does not";
pub const CLEANS: &str = "destructors of the original do not run in the new code when an exception goes through it";
pub const FOREIGN: &str = "the protector registers a handler of its own here, which the new code leaves out";
pub const QUIET: &str =
    "the original has a handler for exceptions, which the new code leaves out: nothing under it raises one";

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Caught {
    Never,
    /// It has a handler, but no code that can raise an exception under it.
    Quiet,
    /// Only hidden code that it runs in has a handler, which is not its own.
    Foreign,
    /// It only has destructors.
    Cleans,
    Maybe,
}

/// `raw` is what the recovery made of the function at `at`, and `code` has the addresses of the
/// instructions that were followed for it.
pub fn caught(s: &Scene, at: u64, raw: &Func, code: &[u64]) -> Caught {
    // code with 32 bits installs its handlers by itself, and where they end is not known
    let own = if s.bits == 32 { installed(s, raw, code) } else { Caught::Never };
    let all = own == Caught::Maybe;
    // code of such a function in another place is under the handler for all that is known
    let body = at..s.end_of(at).unwrap_or(at);
    let under = |h: &Handled, a: u64| within(&h.code, a) || h.by.contains(&at) && !body.contains(&a);
    let raised = |h: &Handled, all: bool| code.iter().any(|a| (all || under(h, *a)) && raises(s, *a));
    if raised(&s.catches, false) || all && raises_itself(s, raw, code) {
        Caught::Maybe
    } else if raised(&s.cleans, own == Caught::Cleans) {
        Caught::Cleans
    } else if all || s.catches.by.contains(&at) || code.iter().any(|a| within(&s.catches.code, *a)) {
        Caught::Quiet
    } else if own == Caught::Foreign || code.iter().any(|a| within(&s.foreign, *a)) {
        Caught::Foreign
    } else {
        Caught::Never
    }
}

/// Whether something can raise an exception under a handler that a function with 32 bits installs itself. What was
/// followed of that handler and is not in the function any more only used the registers that the system gave it.
fn raises_itself(s: &Scene, raw: &Func, code: &[u64]) -> bool {
    let mut from = BTreeSet::new();
    each(raw, |v| {
        // the step of `lodsb` is still there if nothing uses what it loads
        if !matches!(raw.op(v), Op::Add | Op::Con(_) | Op::Select) {
            from.insert(raw.inst(v).from);
        }
    });
    let own = entered(s, raw, code);
    let is_done = |a: u64| from.contains(&a) || within(&own, a);
    raises_under_own(raw, |at, size, writes| allows(s, at, size, writes))
        || code.iter().any(|a| !is_done(*a) && raises(s, *a))
}

/// Whether the program may read all bytes at a fixed address of its own, or also write them.
fn allows(s: &Scene, at: u64, size: u32, writes: bool) -> bool {
    let need = if writes { R | W } else { R };
    let last = at.saturating_add(size.max(1) as u64 - 1);
    let is_own = s.is_inside(at) || s.area(at) != Area::None;
    is_own && [at, last].into_iter().all(|a| is_there(s, a) && s.rights(a, 1) & need == need)
}

/// The code of the handlers that a function installs, of those that were followed. Only the system enters them:
/// nothing else leads there.
fn entered(s: &Scene, raw: &Func, code: &[u64]) -> Vec<(u64, u64)> {
    let mut all = pushed(s, code);
    for (_, record) in stores(raw) {
        all.extend(handlers(raw, record).into_iter().filter_map(|x| fixed(raw, x)))
    }
    all.sort_unstable();
    all.dedup();
    all.retain(|a| code.binary_search(a).is_ok());
    let mut own: Vec<(u64, u64)> = all.into_iter().filter_map(|a| Some((a, s.end_of(a)?))).collect();
    own.retain(|h| !(h.0..h.1).contains(&raw.at));
    for a in code {
        let i = decoded(s, *a);
        let on = !matches!(i.flow_control(), FlowControl::UnconditionalBranch | FlowControl::Return);
        let to = [i.near_branch_target(), if on { i.next_ip() } else { 0 }];
        own.retain(|h| (h.0..h.1).contains(a) || !to.iter().any(|t| (h.0..h.1).contains(t)))
    }
    own
}

/// The handlers in the records that the original pushes. Only the system reads those, so the new function may not have
/// the stores any more.
fn pushed(s: &Scene, code: &[u64]) -> Vec<u64> {
    let (mut all, mut words, mut next) = (vec![], vec![], 0);
    for a in code {
        let i = decoded(s, *a);
        if std::mem::replace(&mut next, i.next_ip()) != *a {
            words.clear()
        }
        let is_reg = i.op0_kind() == OpKind::Register && i.op0_register().full_register() != Register::RSP;
        let is_list = i.op0_kind() == OpKind::Memory && i.segment_prefix() == Register::FS;
        let is_first = i.memory_base() == Register::None && i.memory_index() == Register::None;
        match i.mnemonic() {
            Mnemonic::Push if i.stack_pointer_increment() == -4 => {
                words.push((i.op0_kind() == OpKind::Immediate32).then(|| i.immediate32() as u64))
            }
            Mnemonic::Mov if is_list && is_first && i.memory_displacement64() == 0 => {
                // the record begins with the one before
                let handler = words.len().checked_sub(2).and_then(|n| words[n]);
                all.extend(handler.filter(|_| i.op1_register() == Register::ESP))
            }
            Mnemonic::Mov | Mnemonic::Lea | Mnemonic::Xor if is_reg => {}
            _ => words.clear(),
        }
    }
    all
}

/// Stores of a value where the first handler of a thread is.
fn stores(f: &Func) -> Vec<(Val, Val)> {
    let mut all = vec![];
    each(f, |v| {
        if let (Op::Store(Mem { space: Space::Fs, .. }), [a, x]) = (f.op(v), f.args(v)) {
            all.extend((f.op(*a) == Op::Con(0)).then_some((v, *x)))
        }
    });
    all
}

fn fixed(f: &Func, v: Val) -> Option<u64> {
    match f.op(v) {
        Op::Con(a) | Op::Image(a) => Some(a),
        _ => None,
    }
}

/// What a function leaves as the handler in a record on its stack.
fn handlers(f: &Func, record: Val) -> Vec<Val> {
    let mut all = vec![];
    let Op::Stack(at) = f.op(record) else { return all };
    each(f, |v| {
        if let (Op::Store(Mem { space: Space::Flat, .. }), [a, x]) = (f.op(v), f.args(v)) {
            all.extend((f.op(*a) == Op::Stack(at + 4)).then_some(*x))
        }
    });
    all
}

/// What the handlers do that code with 32 bits installs. Each is behind the place of the one before,
/// in a record on the stack.
fn installed(s: &Scene, f: &Func, code: &[u64]) -> Caught {
    let does = |a: u64| match compiled(a, |a, to| s.mem.peek(a, to)) {
        Some(Does::Nothing) => Caught::Never,
        Some(Does::Cleans) => Caught::Cleans,
        None if within(&s.hidden, a) => Caught::Foreign,
        _ => Caught::Maybe,
    };
    let gone = replaced(s, f, code).into_iter().map(does).max().unwrap_or(Caught::Never);
    let of = |x: Val| match f.op(x) {
        Op::Stack(_) => {
            let all = handlers(f, x).into_iter().map(|x| fixed(f, x).map_or(Caught::Maybe, does));
            all.max().unwrap_or(Caught::Maybe).max(gone)
        }
        // the one before is put back
        Op::Load(Mem { space: Space::Fs, .. }) => Caught::Never,
        Op::Load(_) if matches!(f.op(f.args(x)[0]), Op::Stack(_)) => Caught::Never,
        _ => Caught::Maybe,
    };
    stores(f).into_iter().map(|x| of(x.1)).max().unwrap_or(Caught::Never)
}

/// Handlers that may have been in a record before another one took their place there: those that are pushed, and code
/// whose address the original has and the new function does not.
fn replaced(s: &Scene, f: &Func, code: &[u64]) -> Vec<u64> {
    let (mut all, mut has) = (pushed(s, code), BTreeSet::new());
    each(f, |v| has.extend(fixed(f, v)));
    for a in code {
        let i = decoded(s, *a);
        let n = i.op_count().saturating_sub(1);
        if matches!(i.mnemonic(), Mnemonic::Mov | Mnemonic::Push) && i.op_kind(n) == OpKind::Immediate32 {
            let to = i.immediate32() as u64;
            let is_new = !has.contains(&to) && code.binary_search(&to).is_err();
            all.extend((is_new && s.area(to) != Area::None).then_some(to))
        }
    }
    all
}

/// A handler that a compiler wrote for a function in C++ only names the table of the function, checks
/// the stack and goes on in the runtime.
fn compiled(at: u64, peek: impl Fn(u64, &mut [u8]) -> usize) -> Option<Does> {
    let mut code = [0; 96];
    let n = peek(at, &mut code);
    let mut table = None;
    for i in &mut Decoder::with_ip(32, &code[..n], at, DecoderOptions::NONE) {
        match i.flow_control() {
            FlowControl::Next | FlowControl::Call => {}
            FlowControl::UnconditionalBranch => {
                let mut info = [0; 16];
                let n = peek(table?, &mut info);
                return cpp(&info[..n]);
            }
            _ => return None,
        }
        let named = i.mnemonic() == Mnemonic::Mov && i.op0_register() == Register::EAX;
        table = (named && i.op1_kind() == OpKind::Immediate32).then(|| i.immediate32() as u64)
    }
    None
}

/// Leaves out the handlers that a function installs. They expect its variables where the original had
/// them.
pub fn without_handlers(f: &mut Func) {
    let all: Vec<Val> = stores(f).into_iter().map(|x| x.0).collect();
    f.blocks.iter_mut().for_each(|b| b.insts.retain(|v| !all.contains(v)))
}

fn decoded(s: &Scene, at: u64) -> Instruction {
    let mut code = [0; 15];
    let n = s.mem.peek(at, &mut code);
    Decoder::with_ip(s.bits, &code[..n], at, DecoderOptions::NONE).decode()
}

/// Whether an instruction can raise an exception, or call code that does.
fn raises(s: &Scene, at: u64) -> bool {
    let i = decoded(s, at);
    use FlowControl::*;
    if !matches!(i.flow_control(), Next | UnconditionalBranch | ConditionalBranch | IndirectBranch | Return) {
        return true;
    }
    match i.mnemonic() {
        Mnemonic::Lea | Mnemonic::Nop => return false,
        Mnemonic::Div | Mnemonic::Idiv | Mnemonic::Bound => return true,
        Mnemonic::Rdtsc | Mnemonic::Rdtscp | Mnemonic::Rdpmc | Mnemonic::Xgetbv => return true,
        _ if i.is_privileged() || i.fpu_stack_increment_info().writes_top() => return true,
        _ => {}
    }
    (0..i.op_count()).any(|n| match i.op_kind(n) {
        OpKind::Register => !i.op_register(n).is_gpr(),
        OpKind::Memory => !is_safe(s, &i, n),
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => false,
        OpKind::Immediate8 | OpKind::Immediate16 | OpKind::Immediate32 | OpKind::Immediate64 => false,
        OpKind::Immediate8to16 | OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate32to64 => false,
        _ => true,
    })
}

/// The stack, the data of the thread, and what is only read in the program itself.
fn is_safe(s: &Scene, i: &Instruction, operand: u32) -> bool {
    let (base, index) = (i.memory_base(), i.memory_index());
    let fixed = matches!(base, Register::None | Register::RIP | Register::EIP) && index == Register::None;
    let reads = operand > 0 || matches!(i.mnemonic(), Mnemonic::Cmp | Mnemonic::Test);
    index == Register::None && matches!(base, Register::RSP | Register::ESP)
        || fixed && matches!(i.segment_prefix(), Register::FS | Register::GS)
        || fixed && reads && s.is_inside(i.memory_displacement64())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Engine, Roots};
    use serde_json::json;

    #[test]
    fn a_handler_that_was_followed_does_not_count() {
        const HANDLER: u64 = 0x40_1040;
        let mut code = vec![0xcc; 0x90];
        let mut put = |at: usize, all: &[&[u8]]| {
            let b = all.concat();
            code[at..at + b.len()].copy_from_slice(&b)
        };
        // push 401040h; push fs:[0]; mov fs:[0], esp, and pop fs:[0]; pop ecx
        let first: &[u8] = &[0x68, 0x40, 0x10, 0x40, 0, 0x64, 0xff, 0x35, 0, 0, 0, 0, 0x64, 0x89, 0x25, 0, 0, 0, 0];
        let last: &[u8] = &[0x64, 0x8f, 0x05, 0, 0, 0, 0, 0x59];
        // xor ebx, ebx; mov eax, 1; int 80h
        put(0, &[&[0x31, 0xdb, 0xb8, 1, 0, 0, 0, 0xcd, 0x80]]);
        // xor eax, eax between them; ret
        put(0x10, &[first, &[0x31, 0xc0], last, &[0xc3]]);
        // mov eax, [esp+12]; add dword [eax+184], 2; xor eax, eax; ret
        put(0x40, &[&[0x8b, 0x44, 0x24, 12, 0x83, 0x80, 0xb8, 0, 0, 0, 2, 0x31, 0xc0, 0xc3]]);
        // push esi; mov esi, ecx; lodsb and mov eax, esi between them; pop esi; ret
        put(0x60, &[&[0x56, 0x89, 0xce], first, &[0xac, 0x89, 0xf0], last, &[0x5e, 0xc3]]);
        // jmp 401040h
        put(0x88, &[&[0xeb, 0xb6]]);
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"raw": true, "bits": 32, "file": {"name": "tiny"}});
        let mut s = crate::open::open(&e, "s1", &a, code).unwrap().0;
        s.cmd_run(&json!({})).unwrap();
        let tip = s.line.branch(0).tip();
        let scene = s.scene(tip, None).unwrap();
        let l = s.lifted(&scene, 0x401010).unwrap();
        // as if an exception had led there
        let followed = [l.found.code(), &[0, 4, 11, 13].map(|n| HANDLER + n)].concat();
        let mut o = (*scene).clone();
        o.known.insert(HANDLER, HANDLER + 14);
        assert_eq!(caught(&o, l.at, l.found.raw(), &followed), Caught::Quiet);
        // code that something else leads to does not only run as the handler
        let jumps = [&followed[..], &[0x40_1088]].concat();
        assert_eq!(caught(&o, l.at, l.found.raw(), &jumps), Caught::Maybe);
        // nothing tells where it ends
        o.known.remove(&HANDLER);
        o.bodies.bodies.remove(&HANDLER);
        assert_eq!(caught(&o, l.at, l.found.raw(), &followed), Caught::Maybe);
        // the byte that nothing uses is still read under the handler
        assert!(!l.catches && s.lifted(&scene, 0x401060).unwrap().catches)
    }

    #[test]
    fn a_handler_that_another_one_replaces_counts() {
        let mut code = vec![0xcc; 0x100];
        let mut put = |at: usize, all: &[&[u8]]| {
            let b = all.concat();
            code[at..at + b.len()].copy_from_slice(&b)
        };
        // xor ebx, ebx; mov eax, 1; int 80h
        put(0, &[&[0x31, 0xdb, 0xb8, 1, 0, 0, 0, 0xcd, 0x80]]);
        // push 4010a0h or push 0 and later mov dword [esp+4], 4010a0h; push fs:[0]; mov fs:[0], esp
        let (old, list): (&[u8], &[u8]) = (&[0x64, 0xff, 0x35, 0, 0, 0, 0], &[0x64, 0x89, 0x25, 0, 0, 0, 0]);
        let (pushed, moved): (&[u8], &[u8]) =
            (&[0x68, 0xa0, 0x10, 0x40, 0], &[0xc7, 0x44, 0x24, 4, 0xa0, 0x10, 0x40, 0]);
        // mov [ecx], eax; mov dword [esp+4], 4010b0h; call 4010d0h; pop fs:[0]; pop ecx; ret
        let store: &[u8] = &[0x89, 0x01, 0xc7, 0x44, 0x24, 4, 0xb0, 0x10, 0x40, 0];
        let last: &[u8] = &[0x64, 0x8f, 0x05, 0, 0, 0, 0, 0x59, 0xc3];
        put(0x10, &[pushed, old, list, store, &[0xe8, 0x9e, 0, 0, 0], last]);
        put(0x50, &[&[0x6a, 0], old, moved, list, store, &[0xe8, 0x59, 0, 0, 0], last]);
        // one that nothing is known about, and one of a compiler that only has destructors, with its table
        put(0xa0, &[&[0x31, 0xc0, 0xc3]]);
        put(0xb0, &[&[0xb8, 0xc0, 0x10, 0x40, 0, 0xe9, 0x17, 0, 0, 0]]);
        put(0xc0, &[&[0x22, 5, 0x93, 0x19, 2, 0, 0, 0, 0xc0, 0x10, 0x40, 0, 0, 0, 0, 0]]);
        // mov eax, [edx]; mov [ecx+4], eax; ret
        put(0xd0, &[&[0x8b, 0x02, 0x89, 0x41, 4, 0xc3]]);
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"raw": true, "bits": 32, "file": {"name": "tiny"}});
        let mut s = crate::open::open(&e, "s1", &a, code).unwrap().0;
        s.cmd_run(&json!({})).unwrap();
        let tip = s.line.branch(0).tip();
        let scene = s.scene(tip, None).unwrap();
        let all = [0x401010, 0x401050].map(|at| {
            let l = s.lifted(&scene, at).unwrap();
            (caught(&scene, at, l.found.raw(), l.found.code()), l.catches)
        });
        assert_eq!(all, [(Caught::Maybe, true); 2])
    }

    #[test]
    fn handlers_that_compilers_write_with_32_bits() {
        // mov edx, [esp + 8] / lea eax, [edx + 12] / call 0x5000 / mov eax, 0x3000 / jmp 0x6000
        let code =
            [0x8b, 0x54, 0x24, 8, 0x8d, 0x42, 12, 0xe8, 0xf4, 0x3f, 0, 0, 0xb8, 0, 0x30, 0, 0, 0xe9, 0, 0x50, 0, 0];
        let of = |code: &[u8], tries: u8| {
            let table = [0x22, 5, 0x93, 0x19, 2, 0, 0, 0, 0, 0x31, 0, 0, tries, 0, 0, 0];
            compiled(0x1000, |at, to| {
                let from = if at == 0x3000 { &table[..] } else { code };
                let n = from.len().min(to.len());
                to[..n].copy_from_slice(&from[..n]);
                n
            })
        };
        assert_eq!((of(&code, 0), of(&code, 1)), (Some(Does::Cleans), Some(Does::Catches)));
        // the table has to be the last thing that is named, and code with a condition is something else
        let more = [&code[..17], &[0x89, 0xc8], &code[17..]].concat();
        let asks = [&[0x74, 0][..], &code].concat();
        assert_eq!((of(&more, 0), of(&asks, 0), of(&code[..17], 0)), (None, None, None))
    }
}
