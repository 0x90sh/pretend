//! Functions written by hand whose stores, releases and divisions the output needs, or does not need.

use super::{write, At, Effect, Values, Walk, Words};
use crate::world::Plain;
use crate::{recover, Area, Options, Recovered, World};
use pretend_core::code::FxMap;
use pretend_ssa::check::check;
use pretend_ssa::eval::{self, from_bytes, word, Left, Outside, W};
use pretend_ssa::text::print;
use pretend_ssa::{Abi, Build, Call, Func, Mem, Native, Place, Spot, Ty, ENTRY};

const AT: u64 = 0x40_0000;
/// `mov eax, [0x700000]; ret`, and 16 bytes behind its start `mov eax, [rdi]; ret`.
const CALLED_AT: u64 = 0x50_0000;
const CALLED: &str = "8b042500007000c390909090909090908b07c3";
const IMPORT_AT: u64 = 0x60_0000;
const DATA_AT: u64 = 0x70_0000;
const STACK: u64 = 0x7000_0000;
const RBX: u64 = 0x1357_9bdf;

struct Small(Plain);

impl World for Small {
    fn bits(&self) -> u32 {
        self.0.bits()
    }
    fn windows(&self) -> bool {
        self.0.windows()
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
    fn private(&self, at: u64, to: &mut [u8]) -> bool {
        self.0.private(at, to)
    }
    fn import(&self, at: u64) -> Option<u64> {
        (at == IMPORT_AT).then_some(at)
    }
    fn abi(&self, _: u64) -> Option<Abi> {
        None
    }
}

fn world(hex: &str, area: Area) -> Small {
    let bytes = |s: &str| (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect();
    let parts = vec![(AT, bytes(hex), area, true), (CALLED_AT, bytes(CALLED), Area::Program, true)];
    Small(Plain { bits: 64, windows: false, parts })
}

/// The memory around a function. Bytes that nothing wrote show up in a result.
struct Around {
    mem: FxMap<u64, u8>,
    /// What a system call had in rdi.
    told: u64,
    /// Where new memory was taken.
    fresh: Vec<u64>,
    /// The result of a called function.
    does: fn(&Around, &Call, &[W]) -> u64,
}

impl Around {
    fn new(does: fn(&Around, &Call, &[W]) -> u64) -> Around {
        Around { mem: FxMap::default(), told: 0, fresh: vec![], does }
    }

    fn word(&self, at: u64) -> u64 {
        u64::from_le_bytes(std::array::from_fn(|i| self.mem.get(&(at + i as u64)).copied().unwrap_or(0xcc)))
    }
}

impl Outside for Around {
    fn stack(&self) -> u64 {
        STACK
    }

    fn load(&mut self, _: Mem, at: u64, to: &mut [u8]) -> Result<(), String> {
        to.iter_mut().enumerate().for_each(|(i, b)| *b = self.word(at + i as u64) as u8);
        Ok(())
    }

    fn store(&mut self, _: Mem, at: u64, from: &[u8]) -> Result<(), String> {
        self.mem.extend(from.iter().enumerate().map(|(i, b)| (at + i as u64, *b)));
        Ok(())
    }

    fn fresh(&mut self, at: u64, _: u64) -> Result<(), String> {
        self.fresh.push(at);
        Ok(())
    }

    fn call(&mut self, _: &Func, c: &Call, args: &[W]) -> Result<Vec<W>, String> {
        let r = (self.does)(self, c, args);
        Ok(c.abi.rets.iter().map(|p| word(if p.at == Spot::Reg(0) { r } else { 0 })).collect())
    }

    fn native(&mut self, _: &Func, n: &Native, args: &[W]) -> Result<Vec<W>, String> {
        let i = n.ins.iter().position(|p| *p == Place::Fixed(Spot::Reg(7)));
        self.told = args[i.ok_or("not a system call")?][0];
        Ok(vec![word(0); n.outs.len()])
    }
}

fn none(_: &Around, _: &Call, _: &[W]) -> u64 {
    panic!("nothing is called")
}

/// Reads through the pointer in rdi.
fn reads(x: &Around, c: &Call, args: &[W]) -> u64 {
    let i = c.abi.params.iter().position(|p| p.at == Spot::Reg(7)).unwrap();
    x.word(args[i][0]) & 0xffff_ffff
}

fn recovered(hex: &str, area: Area) -> Recovered {
    recovered_in(&world(hex, area))
}

fn recovered_in(w: &Small) -> Recovered {
    let r = recover(w, AT, &Options::default()).unwrap();
    assert!(check(&r.f).is_empty() && r.open.is_empty(), "{:?} {:?}\n{}", check(&r.f), r.open, print(&r.f));
    r
}

/// What the function leaves in rax if it starts with these registers.
fn result(r: &Recovered, regs: &[(u8, u64)], out: &mut Around) -> u64 {
    let given = |at: Spot| regs.iter().find(|x| at == Spot::Reg(x.0)).map(|x| word(x.1));
    let args: Vec<W> = r.f.abi.params.iter().map(|p| given(p.at).unwrap_or(from_bytes(&[0xa5; 8]))).collect();
    let at = r.f.abi.rets.iter().position(|p| p.at == Spot::Reg(0));
    match (eval::run(&r.f, &args, out, 100_000), at) {
        (Ok(Left::Ret(all)), Some(i)) => all[i][0],
        (other, _) => panic!("{regs:x?}: {other:?}\n{}", print(&r.f)),
    }
}

fn params(r: &Recovered) -> Vec<Spot> {
    r.f.abi.params.iter().map(|p| p.at).collect()
}

#[test]
fn words_of_a_store_that_is_not_as_long_as_words() {
    let w = Words { size: 8, all: vec![-6, -5, -4, -2] };
    assert_eq!((w.touched(-40, -30), w.covered(-40, -30)), (1..3, 1..2));
    assert_eq!((w.touched(-44, -28), w.covered(-44, -28)), (0..3, 1..2));
    assert_eq!((w.touched(i64::MIN, i64::MAX), w.touched(-24, -16)), (0..4, 3..3));
    assert!(w.covered(-31, -25).is_empty())
}

/// An array is read upward and then downward from its middle, so the last load reaches below its constant part.
#[test]
fn a_load_below_its_constant_part() {
    // and edi, 63 / mov eax, [rsp + 8 * rdi + 0x1f8] / lea ecx, [rax + 7] / mov [rsp + 0x1f8], rcx / neg rdi
    // add eax, [rsp + 8 * rdi + 0x200]
    let code = "4881ec080400004889b424f80100004889bc240002000083e73f8b84fcf80100008d480748898c24f8010000\
                48f7df0384fc000200004881c408040000c3";
    let r = recovered(code, Area::Program);
    assert_eq!(result(&r, &[(7, 0), (6, 0x55)], &mut Around::new(none)), 0x55);
    assert_eq!(result(&r, &[(7, 1), (6, 0x55)], &mut Around::new(none)), 1 + 8)
}

/// A number with 80 bits ends inside of a word whose other bytes are read after a call.
#[test]
fn bytes_behind_a_long_number_stay() {
    // mov [rsp + 12], esi / fld1 / fstp tword [rsp] / call 0x500000 / mov eax, [rsp + 12]
    let r = recovered("4883ec288974240cd9e8db3c2431ffb800005000ffd08b44240c4883c428c3", Area::Program);
    assert_eq!(result(&r, &[(6, 0x1234_5678)], &mut Around::new(|_, _, _| 0)), 0x1234_5678)
}

/// A system call receives an address, and a function that is called later reads there without an argument.
#[test]
fn an_address_that_an_instruction_passes_on() {
    // mov rdi, rsp / syscall / mov [rsp], esi / xor edi, edi / call 0x500000
    let r = recovered("4883ec184889e7b8e80300000f0589342431ffb800005000ffd04883c418c3", Area::Program);
    let mut out = Around::new(|x, _, _| x.word(x.told) & 0xffff_ffff);
    assert_eq!(result(&r, &[(6, 0x1234_5678)], &mut out), 0x1234_5678)
}

/// An index makes the memory shared that also holds the argument for a function that is not known.
#[test]
fn an_argument_in_shared_memory() {
    // and edi, 63 / mov eax, [rsp + 8 * rdi] / mov edi, eax / mov [rsp], rsi / call an import
    let r = recovered("4881ec0802000083e73f8b04fc89c748893424b800006000ffd04881c408020000c3", Area::Program);
    let mut out = Around::new(|x, c, _| x.word(STACK.wrapping_add(c.sp as u64)));
    assert_eq!(result(&r, &[(7, 0), (6, 0x1234_5678)], &mut out), 0x1234_5678)
}

/// Registers that no convention names are stored where a called function or an index reads them.
#[test]
fn stored_registers_that_others_read() {
    // push rbx / mov rdi, rsp / call 0x500010 / add rsp, 8
    let r = recovered("534889e7b810005000ffd04883c408c3", Area::Program);
    assert_eq!(result(&r, &[(3, RBX)], &mut Around::new(reads)), RBX);
    // mov [rsp + 8], r10 / lea rdi, [rsp + 8] / call 0x500010
    let r = recovered("4883ec184c89542408488d7c2408b810005000ffd04883c418c3", Area::Program);
    assert_eq!(result(&r, &[(10, RBX)], &mut Around::new(reads)), RBX);
    // 32 times push rbx / and edi, 31 / mov rax, [rsp + 8 * rdi] / add rsp, 0xf8 / pop rbx
    let r = recovered(&("53".repeat(32) + "83e71f488b04fc4881c4f80000005bc3"), Area::Program);
    for i in [0, 7, 31] {
        assert_eq!(result(&r, &[(3, RBX), (7, i)], &mut Around::new(none)), RBX)
    }
    // push rbx / mov rdi, rsp / test esi, esi / je other / call 0x500010 / add rsp, 8 / ret
    // other: mov [rsp], rsi / mov rax, [rsp] / add rsp, 8 / ret
    let ways = "534889e785f6740cb810005000ffd04883c408c348893424488b04244883c408c3";
    let r = recovered(ways, Area::Program);
    assert_eq!(result(&r, &[(3, RBX), (6, 1)], &mut Around::new(reads)), RBX);
    // push rbx / mov rdi, rsp / call 0x500010 / again: jmp again
    let r = recovered("534889e7b810005000ffd0ebfe", Area::Program);
    assert_eq!(params(&r), [Spot::Reg(3)], "{}", print(&r.f))
}

/// A word is reserved with `push`, a function saves a register and never comes back, a register is restored
/// above an array without a known limit, and hidden code takes a register back that it saved when it was
/// entered.
#[test]
fn stored_registers_that_mean_nothing() {
    // push rax / mov rdi, rsp / call 0x500010 / add rsp, 8
    for area in [Area::Program, Area::Hidden] {
        let r = recovered("504889e7b810005000ffd04883c408c3", area);
        assert!(params(&r).is_empty() && !print(&r.f).contains("store"), "{}", print(&r.f))
    }
    // push rax / call an import / pop rcx
    let r = recovered("50b800006000ffd059c3", Area::Program);
    assert!(!print(&r.f).contains(" = store "), "{}", print(&r.f));
    // push rbx / sub rsp, 0x10 / mov dword [rsp], 7 / mov rdi, rsp / call 0x500010 / again: jmp again
    let r = recovered("534883ec10c70424070000004889e7b810005000ffd0ebfe", Area::Program);
    assert!(params(&r).is_empty(), "{}", print(&r.f));
    // push rbx / sub rsp, 0x200 / mov dword [rsp], 5 / mov eax, [rsp + 4 * rdi] / add rsp, 0x200 / pop rbx
    let r = recovered("534881ec00020000c70424050000008b04bc4881c4000200005bc3", Area::Program);
    assert_eq!(params(&r), [Spot::Reg(7)], "{}", print(&r.f));
    assert_eq!(result(&r, &[(7, 0)], &mut Around::new(none)), 5);
    // push rbx / mov rdx, [rsp] / sub rsp, 0x10 / mov dword [rsp], 7 / mov rdi, rsp / call 0x500010
    let r = recovered("53488b14244883ec10c70424070000004889e7b810005000ffd04883c418c3", Area::Hidden);
    assert!(params(&r).is_empty(), "{}", print(&r.f));
    assert_eq!(result(&r, &[], &mut Around::new(reads)), 7)
}

/// The first record of the thread, and what the function has in eax and ebp.
const FIRST: u32 = 0x7fff_0000;
const HANDLER: u32 = 0x2468_ace0;
const FRAME: u32 = 0x7000_0040;
/// What is in memory that nothing wrote.
const UNSET: u32 = 0xcccc_cccc;

/// Looks into the record at fs:[0] and at the word behind it before each access to the data, as a handler does.
struct Thread {
    out: Around,
    found: Vec<[u32; 3]>,
}

impl Thread {
    fn look(&mut self, at: u64) {
        let record = self.out.word(0) as u32;
        if at == DATA_AT && record != FIRST {
            self.found.push([0, 4, 8].map(|n| self.out.word(record as u64 + n) as u32))
        }
    }
}

impl Outside for Thread {
    fn stack(&self) -> u64 {
        STACK
    }

    fn load(&mut self, m: Mem, at: u64, to: &mut [u8]) -> Result<(), String> {
        self.look(at);
        self.out.load(m, at, to)
    }

    fn store(&mut self, m: Mem, at: u64, from: &[u8]) -> Result<(), String> {
        self.look(at);
        self.out.store(m, at, from)
    }

    fn call(&mut self, f: &Func, c: &Call, args: &[W]) -> Result<Vec<W>, String> {
        self.out.call(f, c, args)
    }

    fn native(&mut self, f: &Func, n: &Native, args: &[W]) -> Result<Vec<W>, String> {
        self.out.native(f, n, args)
    }
}

/// The text of a function with 32 bits, and what handlers find when it uses the data that ecx points to.
fn handled(hex: &str) -> (String, Vec<[u32; 3]>) {
    let mut w = world(hex, Area::Program);
    (w.0.bits, w.0.windows) = (32, true);
    let r = recovered_in(&w);
    let mut t = Thread { out: Around::new(none), found: vec![] };
    t.out.store(Mem::FLAT, 0, &FIRST.to_le_bytes()).unwrap();
    let given = |at: Spot| match at {
        Spot::Reg(0) => HANDLER as u64,
        Spot::Reg(1) => DATA_AT,
        Spot::Reg(5) => FRAME as u64,
        _ => panic!("nothing is given in {at}"),
    };
    let args: Vec<W> = r.f.abi.params.iter().map(|p| word(given(p.at))).collect();
    eval::run(&r.f, &args, &mut t, 1000).unwrap();
    (print(&r.f), t.found)
}

/// Only the system reads the record of a handler, and the handler what is behind it.
#[test]
fn a_record_is_there_while_it_is_in_the_list() {
    // push 0x11223344 / push 0x63 / mov dword [esp], 0x12345678 / push fs:[0] / mov fs:[0], esp
    // mov dword [ecx], 1 / mov dword [esp + 4], 0xaabbccdd / mov dword [esp + 8], 5 / mov dword [ecx], 2
    // pop fs:[0] / mov dword [esp], 7 / add esp, 8 / xor eax, eax / ret
    let code = "68443322116a63c704247856341264ff350000000064892500000000\
                c70101000000c7442404ddccbbaac744240805000000c70102000000\
                648f0500000000c704240700000083c40831c0c3";
    let (text, found) = handled(code);
    assert_eq!(found, [[FIRST, 0x1234_5678, 0x1122_3344], [FIRST, 0xaabb_ccdd, 5]], "{text}");
    // the handler before the one that is installed and the store behind the end are not needed
    assert_eq!((text.matches(" = store ").count(), text.matches(" = store.fs ").count()), (7, 2), "{text}")
}

/// The handler is in eax, a function that never returns has the first ebp behind its record, and the record that was
/// there before the last one is another one of the function, which changes its handler then.
#[test]
fn registers_and_other_records_in_the_list() {
    // push eax / push fs:[0] / mov fs:[0], esp / mov dword [ecx], 1 / pop fs:[0] / pop ecx / xor eax, eax / ret
    let register = "5064ff350000000064892500000000c70101000000648f05000000005931c0c3";
    // push ebp / push 0x12345678 / push fs:[0] / mov fs:[0], esp / mov dword [ecx], 1 / again: jmp again
    let endless = "55687856341264ff350000000064892500000000c70101000000ebfe";
    // push 0x11 / push fs:[0] / mov fs:[0], esp / push 0x22 / push fs:[0] / mov fs:[0], esp / pop fs:[0]
    // mov dword [esp + 8], 0x33 / mov dword [ecx], 1 / add esp, 4 / pop fs:[0] / pop ecx / xor eax, eax / ret
    let two = "681100000064ff350000000064892500000000682200000064ff350000000064892500000000648f0500000000\
               c744240833000000c7010100000083c404648f05000000005931c0c3";
    let all =
        [(register, [FIRST, HANDLER, UNSET]), (endless, [FIRST, 0x1234_5678, FRAME]), (two, [FIRST, 0x33, UNSET])];
    for (code, record) in all {
        let (text, found) = handled(code);
        assert_eq!(found, [record], "{text}")
    }
}

/// Every round of a loop takes memory. In the first function one of its ways does nothing but give it back,
/// in the second one the outer one of two pieces is given back, which nothing uses, and in the last one the
/// code aligns the memory itself.
#[test]
fn memory_that_a_loop_takes_is_given_back() {
    // again: mov r8, rsp / sub rsp, rdx / mov [rsp + rcx], al / movzx edx, byte [rsp + rcx]
    // lea eax, [rax + rdx + 1] / test eax, 2 / je one / mov rsp, r8 / jmp next / one: mov rsp, r8
    // xor eax, 0x5a / next: dec edi / jne again
    let ways = "554889e589f083e707ffc74989e089c183e13f8d514f83e2f04829d488040c0fb6140c8d441001a90200000074054c89c4eb06\
                4c89c483f05affcf75ce4889ec5dc3";
    // the same with a second sub rsp, rdx and without the condition
    let inner = "554889e589f083e707ffc74989e089c183e13f8d514f83e2f04829d44829d488040c0fb6140c8d4410014c89c4ffcf75da\
                 4889ec5dc3";
    // and with mov r9, rsp / sub r9, rdx / and r9, -64 / mov rsp, r9
    let aligned = "554889e589f083e707ffc74989e089c183e13f8d514f83e2f04989e14929d14983e1c04c89cc88040c0fb6140c8d4410\
                   014c89c4ffcf75d34889ec5dc3";
    // two pieces of memory are at least 0x1000 bytes apart
    for (code, turns, most) in [(ways, true, 0x1000), (inner, false, 0x2000), (aligned, false, 0x1000)] {
        let r = recovered(code, Area::Program);
        for b in 0..20 {
            let mut out = Around::new(none);
            let got = result(&r, &[(7, 7), (6, b)], &mut out);
            let is = (0..8).fold(b as u32, |x, _| {
                let x = x + (x & 0xff) + 1;
                if turns && x & 2 == 0 {
                    x ^ 0x5a
                } else {
                    x
                }
            });
            assert_eq!(got, is as u64, "{b}\n{}", print(&r.f));
            let (low, high) = (out.fresh.iter().min().unwrap(), out.fresh.iter().max().unwrap());
            assert!(high - low < most, "{:x?}\n{}", out.fresh, print(&r.f))
        }
    }
}

/// A quotient that does not fit is only calculated behind the condition that excludes it.
#[test]
fn a_division_by_minus_one_stays_behind_its_condition() {
    // mov r9d, -1 / again: cmp edi, 0x80000000 / je skip / mov eax, edi / cdq / idiv r9d / add r8d, eax
    // skip: dec esi / jne again
    let code = "41b9ffffffff4531c083e603ffc681ff00000080740989f89941f7f94101c0ffce75eb4489c0c3";
    let r = recovered(code, Area::Program);
    for (a, b) in [(5u32, 2), (0x8000_0000, 3), (0xffff_fff0, 0)] {
        let is = if a == 0x8000_0000 { 0 } else { a.wrapping_neg().wrapping_mul(b + 1) };
        assert_eq!(result(&r, &[(7, a as u64), (6, b as u64)], &mut Around::new(none)), is as u64, "{a:#x} {b}")
    }
}

/// Only memory knows what one way brings to a place. The other way still brings its own value.
#[test]
fn a_value_that_one_way_does_not_bring() {
    // test esi, esi / je other / mov eax, [0x700000] / mov [rsp - 16], eax / jmp both
    // other: mov [rsp - 16], edi / both: mov eax, [rsp - 16] / ret
    let w = world("85f6740d8b042500007000894424f0eb04897c24f08b4424f0c3", Area::Program);
    let (o, mut f) = (Options::default(), Func::new(AT, 64));
    let g = Values::new(&w, Build::new(&mut f, ENTRY), Ty::V256);
    let mut x = Walk::new(&w, &o, crate::sem::step, g);
    x.run(AT).unwrap();
    let loads = |n: u32| x.nodes[n as usize].effects.iter().any(|e| matches!(e.1, Effect::Load(..)));
    let ways = x.nodes.iter().filter(|n| !n.dead && n.ways.len() == 2).flat_map(|n| &n.ways);
    let other: Vec<u32> = ways.copied().filter(|e| !loads(x.edges[*e as usize].from)).collect();
    assert_eq!(other.len(), 1);
    x.edges[other[0] as usize].state.forget(At::Stack(-16), 4);
    x.shared.add(-16, -8);
    let (r, _) = write(&mut x, AT).unwrap();
    assert!(r.open.iter().any(|o| o.why.contains("is not known on the way there")), "{:?}", r.open);
    let mut out = Around::new(none);
    out.store(Mem::FLAT, DATA_AT, &0x1234u32.to_le_bytes()).unwrap();
    assert_eq!(result(&r, &[(6, 1)], &mut out), 0x1234, "{}", print(&r.f))
}
