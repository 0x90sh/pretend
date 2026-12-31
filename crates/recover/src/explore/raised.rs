//! Functions that raise exceptions on purpose, against the same functions without them, and code that has other bytes
//! when it runs.

use crate::world::{Handler, Held, Landing, Plain, Raised, Word};
use crate::{recover, Area, Options, Recovered, World};
use pretend_ssa::check::check;
use pretend_ssa::random::same;
use pretend_ssa::text::print;
use pretend_ssa::Abi;

const AT: u64 = 0x10_0000;
/// Where the same function without exceptions is.
const PLAIN: u64 = AT + 0x80;
const HANDLER: u64 = AT + 0x40;
/// A page without memory between others.
const GONE: u64 = 0x30_0000;

/// Code, what the runs showed about its exceptions, and the other content of a part of it.
struct Shown {
    w: Plain,
    raised: Vec<(u64, bool, Raised)>,
    other: Option<(u64, Vec<u8>)>,
    /// The part had more than one other content.
    many: bool,
}

impl World for Shown {
    fn bits(&self) -> u32 {
        self.w.bits
    }
    fn windows(&self) -> bool {
        self.w.windows
    }
    fn area(&self, at: u64) -> Area {
        self.w.area(at)
    }
    fn code(&self, at: u64, to: &mut [u8]) -> usize {
        self.w.code(at, to)
    }
    fn fixed(&self, at: u64, to: &mut [u8]) -> bool {
        self.w.fixed(at, to)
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
    fn raised(&self, at: u64, step: bool) -> Option<Raised> {
        self.raised.iter().find(|r| (r.0, r.1) == (at, step)).map(|r| r.2.clone())
    }
    fn is_there(&self, at: u64) -> bool {
        at >= 0x1_0000 && at >> 12 != GONE >> 12
    }
    fn is_rewritten(&self, _: Option<u64>) -> bool {
        self.other.is_some()
    }
    fn content(&self, _: Option<(u64, u8)>, to: u64) -> Option<u8> {
        let is_part = self.other.as_ref().is_some_and(|o| to >= o.0 && to - o.0 < o.1.len() as u64);
        (!is_part || !self.many).then_some(is_part as u8)
    }
    fn code_in(&self, content: u8, at: u64, to: &mut [u8]) -> usize {
        let Some((from, bytes)) = self.other.as_ref().filter(|_| content == 1) else { return self.code(at, to) };
        let some = &bytes[(at - from) as usize..];
        let n = some.len().min(to.len());
        to[..n].copy_from_slice(&some[..n]);
        n
    }
}

/// Parts of the code by their distance from the start, as hexadecimal digits.
fn world(bits: u32, parts: &[(u64, &str)]) -> Shown {
    let mut code = vec![0xcc; 0x100];
    for (at, hex) in parts {
        for i in 0..hex.len() / 2 {
            code[*at as usize + i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()
        }
    }
    let w = Plain { bits, windows: bits == 32, parts: vec![(AT, code, Area::Program, true)] };
    Shown { w, raised: vec![], other: None, many: false }
}

/// A context with all registers by their numbers, then the address of the code and the flags. The words behind them
/// are not known.
fn context(bits: u32, next: u64) -> Raised {
    let (n, size) = if bits == 64 { (16, 8u8) } else { (8, 4) };
    let from = -(size as i64) * (n + 4);
    let word = |i: i64, held: Held| Word { at: from + size as i64 * i, size, held, back: true };
    let mut words: Vec<Word> = (0..n).map(|i| word(i, Held::Reg(i as u8))).collect();
    words.extend([word(n, Held::Code(next)), word(n + 1, Held::Flags(0x202))]);
    Raised { next, words, whole: vec![(from, 0)], ..Raised::default() }
}

/// The same with a handler that gets the address of the context in rdx.
fn signal(next: u64) -> Raised {
    let regs = vec![(7, Held::Is(5)), (2, Held::Near(-0xa0))];
    let handler = Handler { at: HANDLER, sp: -0xc8, regs, stack: vec![], pops: 0, answers: None };
    Raised { handlers: vec![handler], ..context(64, next) }
}

fn recovered(w: &Shown) -> Recovered {
    let r = recover(w, AT, &Options::default()).unwrap();
    assert_eq!(check(&r.f), Vec::<String>::new(), "{}", print(&r.f));
    r
}

fn is_plain(w: &Shown) -> Recovered {
    let (r, plain) = (recovered(w), recover(w, PLAIN, &Options::default()).unwrap());
    let text = print(&r.f);
    assert!(r.open.is_empty() && r.f.natives.is_empty(), "{:?}\n{text}", r.open);
    for seed in 0..40 {
        assert_eq!(same(&plain.f, &r.f, seed), Ok(true), "{text}")
    }
    r
}

/// add qword [rdx+80h], N / xor dword [rdx], 55h / ret
fn moves(n: u8) -> String {
    format!("48838280000000{n:02x}833255c3")
}

#[test]
fn a_handler_changes_a_register_and_where_the_code_goes_on() {
    // mov eax, edi / ud2 / add eax, esi / ret, and with xor eax, 55h
    let mut w = world(64, &[(0, "89f80f0b01f0c3"), (0x40, &moves(2)), (0x80, "89f883f05501f0c3")]);
    w.raised = vec![(AT + 2, false, signal(AT + 2))];
    let r = is_plain(&w);
    assert!(r.code.contains(&HANDLER) && !r.code.contains(&(AT + 2)), "{:x?}", r.code);
    assert!(r.f.notes.iter().any(|n| n.contains("goes to the handler at 0x100040")), "{:?}", r.f.notes);
    // without the runs it ends there
    w.raised.clear();
    let r = recovered(&w);
    assert!(r.open.is_empty() && !r.f.natives.is_empty(), "{}", print(&r.f))
}

#[test]
fn one_handler_serves_two_exceptions() {
    // mov eax, edi / ud2 / add eax, esi / ud2 / ret, and twice with xor eax, 55h
    let plain = "89f883f05501f083f055c3";
    let mut w = world(64, &[(0, "89f80f0b01f00f0bc3"), (0x40, &moves(2)), (0x80, plain)]);
    w.raised = vec![(AT + 2, false, signal(AT + 2)), (AT + 6, false, signal(AT + 6))];
    is_plain(&w);
}

#[test]
fn an_access_without_memory_is_an_exception() {
    // xor eax, eax / mov ecx, [rax] / xor ecx, ecx / ud2 / 10h: lea eax, [rdi+3] / ret
    let own = "31c08b0831c90f0b";
    let mut w = world(64, &[(0, own), (0x10, "8d4703c3"), (0x40, &moves(0xe)), (0x80, "8d470383f000c3")]);
    w.raised = vec![(AT + 2, false, signal(AT + 2))];
    is_plain(&w);
}

#[test]
fn a_repeated_instruction_keeps_the_steps_before_its_exception() {
    // mov edi, 2ffff8h / mov ecx, 2 / mov eax, esi / rep stosq / mov eax, [2ffff8h] / add eax, ecx / add eax, edi
    // / ret, and mov eax, esi / mov [2ffff8h], rax / mov eax, [2ffff8h] / add eax, 300001h / ret
    let words = (
        "bff8ff2f00b90200000089f0f348ab8b0425f8ff2f0001c801f8c3",
        "89f048890425f8ff2f008b0425f8ff2f000501003000c3",
        (0xc, 3),
    );
    // the same with 2ffffch, mov ecx, 8 and rep stosb, and movzx eax, sil / imul eax, eax, 1010101h
    // / mov [2ffffch], eax / mov eax, [2ffffch] / add eax, 300004h / ret
    let bytes = (
        "bffcff2f00b90800000089f0f3aa8b0425fcff2f0001c801f8c3",
        "400fb6c669c001010101890425fcff2f008b0425fcff2f000504003000c3",
        (0xc, 2),
    );
    // sub rsp, 108h / mov esi, 2fff80h / mov rdi, rsp / mov ecx, 100h / rep movsb / lea eax, [rcx+rsi]
    // / add rsp, 108h / ret, and mov eax, 300080h / ret
    let many = ("4881ec08010000be80ff2f004889e7b900010000f3a48d04314881c408010000c3", "b880003000c3", (0x14, 2));
    for (own, plain, (at, size)) in [words, bytes, many] {
        let mut w = world(64, &[(0, own), (0x40, &moves(size)), (0x80, plain)]);
        w.raised = vec![(AT + at, false, signal(AT + at))];
        is_plain(&w);
    }
}

#[test]
fn a_jump_to_where_no_code_is_raises_one_too() {
    // xor eax, eax / jmp rax / 10h: lea eax, [rdi+3] / ret, and mov qword [rdx+80h], 100010h / ret
    let handler = "48c7828000000010001000c3";
    let mut w = world(64, &[(0, "31c0ffe0"), (0x10, "8d4703c3"), (0x40, handler), (0x80, "8d4703c3")]);
    w.raised = vec![(AT + 2, false, signal(0))];
    is_plain(&w);
    // the runs showed that for another address
    w.raised = vec![(AT + 2, false, signal(8))];
    let open = recovered(&w).open;
    assert!(open.iter().any(|o| o.why.contains("there is no code")), "{open:?}")
}

#[test]
fn a_handler_only_gets_the_registers_that_the_system_gives_it() {
    // the handler begins with add [rdx], rbx
    let handler = format!("48011a{}", moves(2));
    let mut w = world(64, &[(0, "89f80f0b01f0c3"), (0x40, &handler), (0x80, "89f801d883f05501f0c3")]);
    w.raised = vec![(AT + 2, false, signal(AT + 2))];
    assert!(!recovered(&w).open.is_empty());
    // some systems leave it what it was at the exception
    w.raised[0].2.handlers[0].regs.push((3, Held::Reg(3)));
    is_plain(&w);
}

#[test]
fn the_trap_flag_raises_an_exception_after_one_instruction() {
    // pushfq / or dword [rsp], 100h / popfq / lea eax, [rdi+1] / ud2 / add eax, esi / ret
    let own = "9c810c24000100009d8d47010f0b01f0c3";
    let mut w = world(64, &[(0, own), (0x40, &moves(2)), (0x80, "8d470183f05501f0c3")]);
    w.raised = vec![(AT + 9, true, signal(AT + 0xc))];
    assert!(is_plain(&w).code.contains(&(AT + 9)));
    // it is not known whether that sets the flag: push rsi in place of pushfq, and nothing in place of the constant
    let mut w = world(64, &[(0, "569d8d47010f0b01f0c3"), (0x40, &moves(2))]);
    w.raised = vec![(AT + 2, true, signal(AT + 5))];
    let open = recovered(&w).open;
    assert!(open.iter().any(|o| o.from == AT + 1 && o.why.contains("trap flag")), "{open:?}")
}

#[test]
fn flags_that_are_pushed_have_the_trap_flag() {
    // pushfq / or dword [rsp], 100h / popfq / pushfq / pop rax / and eax, 100h / ret, and mov eax, 100h / ret
    let own = "9c810c24000100009d9c582500010000c3";
    let mut w = world(64, &[(0, own), (0x40, "c3"), (0x80, "b800010000c3")]);
    w.raised = vec![(AT + 9, true, signal(AT + 0xa))];
    is_plain(&w);
}

#[test]
fn a_second_handler_is_asked_if_the_first_one_wants_that() {
    // mov eax, [esp+4] / push eax / int3 / two bytes that never run / pop ecx / add eax, ecx / ret
    let own = "8b44240450cc0fff5901c8c3";
    // inc dword [200000h] / xor eax, eax / ret 4
    let first = "ff050000200031c0c20400";
    // mov eax, [esp+4] / mov eax, [eax] / add dword [eax+20h], 3 / or eax, -1 / ret 4
    let second = "8b4424048b0083402003".to_owned() + "83c8ffc20400";
    // inc dword [200000h] / mov eax, [esp+4] / add eax, eax / ret
    let plain = "ff05000020008b44240401c0c3";
    let mut w = world(32, &[(0, own), (0x40, first), (0x60, &second), (0x80, plain)]);
    let handler = |at: u64| {
        let (stack, answers) = (vec![Held::Near(-0x34)], Some((u32::MAX, 0)));
        Handler { at, sp: -0x40, regs: vec![], stack, pops: 4, answers }
    };
    let mut r = context(32, AT + 5);
    r.words.push(Word { at: -0x34, size: 4, held: Held::Near(-0x30), back: false });
    r.handlers = vec![handler(HANDLER), handler(HANDLER + 0x20)];
    w.raised = vec![(AT + 5, false, r.clone())];
    is_plain(&w);
    // nothing shows what happens if the second one does not take it either
    r.handlers.pop();
    w.raised = vec![(AT + 5, false, r)];
    let open = recovered(&w).open;
    assert!(open.iter().any(|o| o.why.contains("do not show what takes the exception")), "{open:?}")
}

#[test]
fn what_a_handler_does_to_other_parts_of_the_context_is_not_guessed() {
    // mov dword [rdx+90h], 1 / ret, and mov eax, [rdx+90h] / mov [rdx], rax / add qword [rdx+80h], 2 / ret
    let all = [("c7829000000001000000c3", "not followed"), ("8b829000000048890248838280000000", "")];
    for (code, why) in all {
        let code = if why.is_empty() { format!("{code}02c3") } else { code.into() };
        let mut w = world(64, &[(0, "89f80f0b01f0c3"), (0x40, &code)]);
        w.raised = vec![(AT + 2, false, signal(AT + 2))];
        let open = recovered(&w).open;
        assert!(!open.is_empty() && open.iter().any(|o| o.why.contains(why)), "{open:?}")
    }
}

#[test]
fn a_function_goes_on_in_its_own_frame() {
    // push rbx / mov ebx, edi / int3 / 20h: mov eax, ebx / pop rbx / ret
    let mut w = world(64, &[(0, "5389fbcc"), (0x20, "89d85bc3"), (0x80, "89f8c3")]);
    let kept = [3, 5, 12, 13, 14, 15].map(|n| (n, Held::Reg(n)));
    let regs = kept.into_iter().chain([(0, Held::Is(0x8000_0003))]).collect();
    let lands = Some(Landing { at: AT + 0x20, sp: 0, regs });
    w.raised = vec![(AT + 3, false, Raised { next: AT + 3, lands, ..Raised::default() })];
    is_plain(&w);
}

#[test]
fn code_is_taken_as_it_was_when_it_ran() {
    // jmp 10h, where nothing is that can run, and there lea eax, [rdi+5] / ret
    let mut w = world(64, &[(0, "eb0e"), (0x10, "06060606"), (0x80, "8d4705c3")]);
    w.other = Some((AT + 0x10, vec![0x8d, 0x47, 5, 0xc3]));
    let r = is_plain(&w);
    assert!(r.f.notes.iter().any(|n| n.contains("the code at 0x100010 is followed as it was when it ran")));
    w.many = true;
    let open = recovered(&w).open;
    assert!(open.iter().any(|o| o.why.contains("several contents")), "{open:?}")
}
