//! The flag for interrupts in code of the kernel, and the same code in a program.

use pretend_recover::world::Plain;
use pretend_recover::{recover, Area, Options, World};
use pretend_ssa::check::check;
use pretend_ssa::text::print;
use pretend_ssa::{Abi, Func, Native, Op, Place, Spot};

const KERNEL: u64 = 0xffff_f800_0010_0000;
const PROGRAM: u64 = 0x1_4000_1000;
/// xor eax, eax; pushfq; pop rcx; cli; push rcx; popfq; xor eax, eax; ret
const LOCKS: &[u8] = &[0x31, 0xc0, 0x9c, 0x59, 0xfa, 0x51, 0x9d, 0x31, 0xc0, 0xc3];
/// The same without cli, as an interpreter saves the flags.
const SAVES: &[u8] = &[0x31, 0xc0, 0x9c, 0x59, 0x51, 0x9d, 0x31, 0xc0, 0xc3];

fn recovered(at: u64, code: &[u8]) -> Func {
    let w = Plain { bits: 64, windows: true, parts: vec![(at, code.to_vec(), Area::Program, true)] };
    let f = recover(&w, at, &Options::default()).unwrap().f;
    assert_eq!(check(&f), Vec::<String>::new(), "{}", print(&f));
    f
}

/// The instructions that stay as they are, in their order.
fn kept(f: &Func) -> Vec<&Native> {
    let all = f.blocks.iter().flat_map(|b| &b.insts).filter_map(|v| match f.op(*v) {
        Op::Native(n) if !f.may_drop(*v) => Some(&f.natives[n as usize]),
        _ => None,
    });
    all.collect()
}

#[test]
fn interrupts_are_given_back() {
    let f = recovered(KERNEL, LOCKS);
    let codes: Vec<u8> = f.natives.iter().map(|n| n.code[0]).collect();
    assert_eq!(codes, [0x9c, 0xfa, 0x9d], "{}", print(&f));
    // what was read, without anything that was calculated from it
    assert_eq!(f.op(f.natives[2].args[0]), Op::Get(0), "{}", print(&f))
}

#[test]
fn flags_that_nothing_changed_are_not_given_back() {
    for at in [KERNEL, PROGRAM] {
        let f = recovered(at, SAVES);
        assert!(kept(&f).is_empty(), "{}", print(&f))
    }
}

/// A program that calls the system itself. The call 50h takes five arguments.
struct Calls(Plain);

impl World for Calls {
    fn bits(&self) -> u32 {
        self.0.bits()
    }
    fn windows(&self) -> bool {
        true
    }
    fn area(&self, at: u64) -> Area {
        self.0.area(at)
    }
    fn code(&self, at: u64, to: &mut [u8]) -> usize {
        self.0.code(at, to)
    }
    fn fixed(&self, at: u64, to: &mut [u8]) -> bool {
        self.0.fixed(at, to)
    }
    fn private(&self, _: u64, _: &mut [u8]) -> bool {
        false
    }
    fn import(&self, _: u64) -> Option<u64> {
        None
    }
    fn abi(&self, _: u64) -> Option<Abi> {
        None
    }
    fn arguments_of(&self, number: u32) -> Option<usize> {
        (number == 0x50).then_some(5)
    }
}

#[test]
fn a_system_call_takes_its_arguments_from_the_stack() {
    // sub rsp, 38h; mov dword [rsp+28h], 4; mov r10, rcx; mov eax, 50h; syscall; add rsp, 38h; ret
    let framed = [
        0x48, 0x83, 0xec, 0x38, 0xc7, 0x44, 0x24, 0x28, 4, 0, 0, 0, 0x49, 0x89, 0xca, 0xb8, 0x50, 0, 0, 0, 0x0f, 0x05,
        0x48, 0x83, 0xc4, 0x38, 0xc3,
    ];
    // mov r10, rcx; mov eax, 50h; syscall; ret
    let stub = [0x49, 0x89, 0xca, 0xb8, 0x50, 0, 0, 0, 0x0f, 0x05, 0xc3];
    for (code, own) in [(&framed[..], true), (&stub[..], false)] {
        let parts = vec![(PROGRAM, code.to_vec(), Area::Program, true)];
        let w = Calls(Plain { bits: 64, windows: true, parts });
        let f = recover(&w, PROGRAM, &Options::default()).unwrap().f;
        let text = print(&f);
        assert_eq!(check(&f), Vec::<String>::new(), "{text}");
        let n = &f.natives[0];
        let k = n.ins.iter().position(|p| *p == Place::Fixed(Spot::Stack(0x28)));
        let fifth = k.map(|k| n.args[k]).unwrap_or_else(|| panic!("{text}"));
        assert_eq!(f.con(fifth), own.then_some(4), "{text}");
        assert_eq!(f.abi.params.iter().any(|p| p.at == Spot::Stack(0x28)), !own, "{text}")
    }
}
