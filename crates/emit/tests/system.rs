//! The flags of the system, which only the stack brings to a register and back, and what a system call takes from
//! the stack.

use iced_x86::{Code, Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use pretend_emit::{emit, Options};
use pretend_ssa::check::check;
use pretend_ssa::text::parse;

const LOCKS: &str = "func 0x1000 64 f
abi () -> () keeps f0e8 ffc0
b0()
  v0 = native 9c pushfq at 0x1000 () -> (flags: i32) state
  v1: i32 = get 0 v0
  v2 = native fa cli at 0x1001 () -> () reads writes state
  v3 = native 9d popfq at 0x1002 (flags: v1) -> () reads writes state
  ret
";

/// NtProtectVirtualMemory with 7 as its fifth argument, and nothing else that counts.
const CALLS: &str = "func 0x1000 64 f
abi () -> (rax: i64) keeps f0e8 ffc0
b0()
  v0: i64 = con 0x50
  v1: i64 = con 0x7
  v2 = native 0f05 syscall at 0x1000 (rax: v0, stack+40: v1) -> (rax: i64) reads writes state
  v3: i64 = get 0 v2
  ret v3
";

fn made(text: &str) -> Vec<Instruction> {
    let f = parse(text).unwrap();
    assert_eq!(check(&f), Vec::<String>::new());
    let e = emit(&f, &Options { windows: true, ..Options::default() }).unwrap();
    Decoder::with_ip(f.bits, &e.bytes[..e.data as usize], 0x1000, DecoderOptions::NONE).into_iter().collect()
}

#[test]
fn interrupts_are_given_back() {
    use Code::*;
    let wide = [Pushfq, Pop_r64, Cli, Push_r64, Popfq];
    let narrow = [Pushfd, Pop_r32, Cli, Push_r32, Popfd];
    for (bits, codes) in [(64, wide), (32, narrow)] {
        let all = made(&LOCKS.replace(" 64 f", &format!(" {bits} f")));
        let own: Vec<&Instruction> = all.iter().filter(|i| codes.contains(&i.code())).collect();
        assert_eq!(own.iter().map(|i| i.code()).collect::<Vec<_>>(), codes, "{all:?}");
        assert_eq!(own[1].op0_register(), own[3].op0_register(), "{all:?}")
    }
}

#[test]
fn a_system_call_finds_its_arguments_on_the_stack() {
    let all = made(CALLS);
    let at = all.iter().position(|i| i.code() == Code::Syscall).unwrap();
    let is_put = |i: &Instruction| {
        let own = i.op0_kind() == OpKind::Memory && i.memory_base() == Register::RSP;
        i.mnemonic() == Mnemonic::Mov && own && i.memory_displacement64() == 0x28 && i.immediate(1) == 7
    };
    let room = |i: &Instruction| i.mnemonic() == Mnemonic::Sub && i.op0_register() == Register::RSP;
    let size = all[..at].iter().find(|i| room(i)).map_or(0, |i| i.immediate(1));
    assert!(all[..at].iter().any(is_put) && size >= 0x30, "{all:?}")
}
