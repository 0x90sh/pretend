//! How many parameters a function of x86 code has, from the registers and stack slots that it reads
//! before it writes them.

use crate::gates::Body;
use iced_x86::{FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register};
use std::collections::{BTreeSet, HashSet};

const MOST_STATES: usize = 5_000;
const MOST_SLOTS: i64 = 16;

const WINDOWS: &[Register] = &[Register::RCX, Register::RDX, Register::R8, Register::R9];
const UNIX: &[Register] = &[Register::RDI, Register::RSI, Register::RDX, Register::RCX, Register::R8, Register::R9];
/// The order of [`crate::golang::REGS`].
const GO: &[Register] = &[
    Register::RAX,
    Register::RBX,
    Register::RCX,
    Register::RDI,
    Register::RSI,
    Register::R8,
    Register::R9,
    Register::R10,
    Register::R11,
];
/// Instructions behind a call that bring the arguments back before the function starts again.
const MOST_BACK: usize = 32;

#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Parameters {
    pub count: usize,
    /// Whether it may pass on more of them without a look at them itself.
    pub at_least: bool,
}

/// One way through the function.
#[derive(Clone, Copy)]
struct Way {
    at: u64,
    /// Registers that still hold what the caller put there, as bits. Vector registers follow in the
    /// upper half.
    fresh: u32,
    /// The stack pointer and the frame pointer, relative to the first instruction.
    sp: Option<i64>,
    bp: Option<i64>,
}

/// The parameters of a function that may be one of Go, which has the code in this range and a convention of
/// its own.
pub fn of_function(body: &Body, bits: u32, windows: bool, go: (u64, u64)) -> Parameters {
    if bits == 64 && (go.0..go.1).contains(&body.from) {
        count(body, 64, false, GO, 15)
    } else {
        parameters(body, bits, windows)
    }
}

pub fn parameters(body: &Body, bits: u32, windows: bool) -> Parameters {
    match (bits, windows) {
        (32, _) => count(body, bits, windows, &[], 0),
        (_, true) => count(body, bits, windows, WINDOWS, 4),
        _ => count(body, bits, windows, UNIX, 8),
    }
}

/// Whether a function of Go starts again behind a call, which is what it does with a larger stack.
fn starts_again(body: &Body, call: &Instruction) -> bool {
    let mut at = call.next_ip();
    for _ in 0..MOST_BACK {
        match body.at(at) {
            Some(i) if i.flow_control() == FlowControl::Next => at = i.next_ip(),
            Some(i) if i.flow_control() == FlowControl::UnconditionalBranch => {
                return i.near_branch_target() == body.from
            }
            _ => break,
        }
    }
    false
}

fn count(body: &Body, bits: u32, windows: bool, regs: &[Register], vectors: u32) -> Parameters {
    let is_go = regs == GO;
    let word = bits as i64 / 8;
    let shadow = if windows && bits == 64 { 32 } else { 0 };
    let mut info = InstructionInfoFactory::new();
    let (mut read, mut slots, mut passed) = (0u32, BTreeSet::new(), 0u32);
    // Go puts arguments from registers behind those on the stack, and all of them before it starts again
    let (mut own, mut whole) = (BTreeSet::new(), false);
    let mut lost = false;
    let all = (1 << regs.len()) - 1 | ((1u32 << vectors) - 1) << 16;
    let mut todo = vec![Way { at: body.from, fresh: all, sp: Some(0), bp: None }];
    let mut seen: HashSet<(u64, u32)> = HashSet::new();
    let bit = |r: Register| {
        let vector = r.is_vector_register().then(|| 16 + r.number() as u32).filter(|n| *n < 16 + vectors);
        regs.iter().position(|x| *x == r.full_register()).map(|n| n as u32).or(vector).map_or(0, |n| 1 << n)
    };
    while let Some(mut w) = todo.pop() {
        while seen.len() < MOST_STATES && seen.insert((w.at, w.fresh)) {
            let Some(i) = body.at(w.at) else {
                passed |= w.fresh;
                break;
            };
            let used = info.info(i);
            let gets = |a: OpAccess| {
                matches!(a, OpAccess::Read | OpAccess::CondRead | OpAccess::ReadWrite | OpAccess::ReadCondWrite)
            };
            let puts = |a: OpAccess| {
                matches!(a, OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite)
            };
            let leaves = i.flow_control() != FlowControl::Next && i.flow_control() != FlowControl::ConditionalBranch;
            for r in used.used_registers().iter().filter(|r| gets(r.access())) {
                read |= bit(r.register()) & w.fresh
            }
            for m in used.used_memory().iter().filter(|m| m.index() == Register::None && !leaves) {
                let unsure = bits == 32 && m.base().full_register() == Register::RSP && w.sp.is_none();
                lost |= unsure && gets(m.access());
                let base = match m.base().full_register() {
                    Register::RSP => w.sp,
                    Register::RBP => w.bp,
                    _ => None,
                };
                let at =
                    base.map(|b| b + if bits == 32 { m.displacement() as i32 as i64 } else { m.displacement() as i64 });
                let slot = at.map(|a| a - word - shadow).filter(|a| *a >= 0 && a % word == 0).map(|a| a / word);
                if let Some(n) = slot.filter(|n| *n < MOST_SLOTS) {
                    if gets(m.access()) && !own.contains(&n) {
                        slots.insert(n);
                    }
                    if is_go && puts(m.access()) {
                        own.insert(n);
                    }
                }
            }
            for r in used.used_registers().iter().filter(|r| puts(r.access())) {
                w.fresh &= !bit(r.register())
            }
            pointers(i, &mut w, word);
            match i.flow_control() {
                FlowControl::Next => {}
                FlowControl::ConditionalBranch => todo.push(Way { at: i.near_branch_target(), ..w }),
                FlowControl::Call if is_go && starts_again(body, i) => {
                    whole = true;
                    break;
                }
                FlowControl::Call | FlowControl::IndirectCall => {
                    passed |= w.fresh;
                    w.fresh = 0
                }
                FlowControl::UnconditionalBranch => {
                    w.at = i.near_branch_target();
                    continue;
                }
                FlowControl::Return | FlowControl::Interrupt | FlowControl::Exception => break,
                _ => {
                    passed |= w.fresh;
                    break;
                }
            }
            w.at = i.next_ip()
        }
    }
    let ints = |set: u32| 32 - (set & 0xffff).leading_zeros() as usize;
    let floats = |set: u32| 32 - (set >> 16).leading_zeros() as usize;
    // Windows counts both kinds together, other systems count them separately
    let count = |set: u32| if windows { ints(set).max(floats(set)) } else { ints(set) + floats(set) };
    let more = !whole && count(read | passed & 0xffff) > count(read);
    let slots = slots.last().map_or(0, |n| *n as usize + 1);
    match slots {
        0 => Parameters { count: count(read), at_least: more || lost },
        n => Parameters { count: n + if windows { regs.len() } else { regs.len().max(count(read)) }, at_least: lost },
    }
}

fn pointers(i: &Instruction, w: &mut Way, word: i64) {
    let (to, from) = (i.op0_register().full_register(), i.op1_register().full_register());
    let to_register = i.op_count() > 0 && i.op0_kind() == OpKind::Register;
    match i.mnemonic() {
        Mnemonic::Push if i.stack_pointer_increment() == -word as i32 => w.sp = w.sp.map(|s| s - word),
        Mnemonic::Pop => {
            w.sp = w.sp.map(|s| s + word);
            if to_register && to == Register::RBP {
                w.bp = None
            }
        }
        Mnemonic::Sub | Mnemonic::Add if to_register && to == Register::RSP => {
            let constant = i.op1_kind() != OpKind::Register && i.op1_kind() != OpKind::Memory;
            w.sp = w.sp.filter(|_| constant).map(|s| {
                let n = i.immediate(1) as i32 as i64;
                if i.mnemonic() == Mnemonic::Sub {
                    s - n
                } else {
                    s + n
                }
            })
        }
        Mnemonic::Mov if to_register && to == Register::RBP => {
            w.bp = if i.op1_kind() == OpKind::Register && from == Register::RSP { w.sp } else { None }
        }
        Mnemonic::Lea if to_register && to == Register::RBP => {
            let of_sp = i.memory_base().full_register() == Register::RSP && i.memory_index() == Register::None;
            w.bp = w.sp.filter(|_| of_sp).map(|s| s + i.memory_displacement64() as i64)
        }
        Mnemonic::Leave => {
            w.sp = w.bp.map(|b| b + word);
            w.bp = None
        }
        // functions with an unknown calling convention may have cleaned up the stack
        _ if matches!(i.flow_control(), FlowControl::Call | FlowControl::IndirectCall) => {
            if word == 4 {
                w.sp = None
            }
        }
        _ if to_register && to == Register::RSP && i.mnemonic() != Mnemonic::Cmp && i.mnemonic() != Mnemonic::Test => {
            w.sp = None
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(code: &[u8], bits: u32, windows: bool) -> (usize, bool) {
        let read = |at: u64, b: &mut [u8]| {
            let from = &code[(at as usize - 0x1000).min(code.len())..];
            let n = from.len().min(b.len());
            b[..n].copy_from_slice(&from[..n]);
            n
        };
        let body = Body::read(0x1000, 0x1000 + code.len() as u64, bits, windows, read);
        let p = parameters(&body, bits, windows);
        (p.count, p.at_least)
    }

    #[test]
    fn registers_that_are_read_first() {
        // xor eax,eax; test rcx,rcx; je end; movzx eax,byte [rcx+rdx]; xor r8d,r8d; add eax,r8d; end: ret
        let code = [
            0x31, 0xc0, 0x48, 0x85, 0xc9, 0x74, 0x0a, 0x0f, 0xb6, 0x04, 0x11, 0x45, 0x31, 0xc0, 0x44, 0x01, 0xc0, 0xc3,
        ];
        assert_eq!(of(&code, 64, true), (2, false));
        // rcx is the fourth one on Linux
        assert_eq!(of(&code, 64, false), (4, false));
        // sub rsp,28h; mov eax,[rcx]; call 0x1000; add rsp,28h; ret
        let code = [0x48, 0x83, 0xec, 0x28, 0x8b, 0x01, 0xe8, 0xf5, 0xff, 0xff, 0xff, 0x48, 0x83, 0xc4, 0x28, 0xc3];
        assert_eq!(of(&code, 64, true), (1, true));
        // addsd xmm0,xmm1; ret
        assert_eq!(of(&[0xf2, 0x0f, 0x58, 0xc1, 0xc3], 64, true), (2, false));
    }

    #[test]
    fn functions_of_go_take_other_registers() {
        // cmp rsp,[r14+10h]; jbe more; sub rsp,18h; mov [rsp+28h],rbx; lea rax,[rax+rbx]; mov rcx,[rsp+28h]
        // call 0x1000; add rsp,18h; ret; more: mov [rsp+8],rax; mov [rsp+10h],rbx; call 0x2000
        // mov rax,[rsp+8]; mov rbx,[rsp+10h]; jmp 0x1000
        let code = [
            0x49, 0x3b, 0x66, 0x10, 0x76, 0x1c, 0x48, 0x83, 0xec, 0x18, 0x48, 0x89, 0x5c, 0x24, 0x28, 0x48, 0x8d, 0x04,
            0x18, 0x48, 0x8b, 0x4c, 0x24, 0x28, 0xe8, 0xe3, 0xff, 0xff, 0xff, 0x48, 0x83, 0xc4, 0x18, 0xc3, 0x48, 0x89,
            0x44, 0x24, 8, 0x48, 0x89, 0x5c, 0x24, 0x10, 0xe8, 0xcf, 0x0f, 0, 0, 0x48, 0x8b, 0x44, 0x24, 8, 0x48, 0x8b,
            0x5c, 0x24, 0x10, 0xeb, 0xc3,
        ];
        let read = |at: u64, b: &mut [u8]| {
            let from = &code[(at as usize - 0x1000).min(code.len())..];
            let n = from.len().min(b.len());
            b[..n].copy_from_slice(&from[..n]);
            n
        };
        let body = Body::read(0x1000, 0x1000 + code.len() as u64, 64, true, read);
        // rcx, rdi and the others hold nothing for the call, or they would be put away as well
        assert_eq!(of_function(&body, 64, true, (0x1000, 0x1100)), Parameters { count: 2, at_least: false });
        assert_eq!(of_function(&body, 64, true, (0, 0)), Parameters { count: 0, at_least: true });
        // mov rax, [rsp+8]; mov [rsp+8], rcx; mov rcx, [rsp+8]; ret: one on the stack, behind nine in registers
        let code = [0x48, 0x8b, 0x44, 0x24, 8, 0x48, 0x89, 0x4c, 0x24, 8, 0x48, 0x8b, 0x4c, 0x24, 8, 0xc3];
        let body = Body::read(0x1000, 0x1010, 64, true, |at, b| {
            let from = &code[at as usize - 0x1000..];
            let n = from.len().min(b.len());
            b[..n].copy_from_slice(&from[..n]);
            n
        });
        assert_eq!(of_function(&body, 64, true, (0x1000, 0x1100)), Parameters { count: 10, at_least: false });
        assert!(GO.iter().zip(crate::golang::REGS).all(|(r, n)| r.number() == n))
    }

    #[test]
    fn slots_on_the_stack() {
        // push ebp; mov ebp,esp; mov eax,[ebp+8]; add eax,[ebp+10h]; pop ebp; ret
        let code = [0x55, 0x89, 0xe5, 0x8b, 0x45, 0x08, 0x03, 0x45, 0x10, 0x5d, 0xc3];
        assert_eq!(of(&code, 32, true), (3, false));
        // push esi; mov esi,[esp+8]; pop esi; ret
        assert_eq!(of(&[0x56, 0x8b, 0x74, 0x24, 0x08, 0x5e, 0xc3], 32, true), (1, false));
        // sub rsp,18h; mov rax,[rsp+18h+28h]; add rsp,18h; ret
        let code = [0x48, 0x83, 0xec, 0x18, 0x48, 0x8b, 0x44, 0x24, 0x40, 0x48, 0x83, 0xc4, 0x18, 0xc3];
        assert_eq!(of(&code, 64, true), (5, false));
        assert_eq!(of(&[0xc3], 64, true), (0, false));
    }
}
