//! Small protected functions against what they calculate. Nothing of the machinery may be left.

use super::callee;
use crate::world::Plain;
use crate::{recover, Area, Loc, Options, Recovered, World, LIMITED};
use pretend_core::code::FxMap;
use pretend_ssa::abi::Conv;
use pretend_ssa::check::check;
use pretend_ssa::eval::{self, from_bytes, word, Left, Outside, W};
use pretend_ssa::shape::Shape;
use pretend_ssa::text::print;
use pretend_ssa::{real, Abi, Call, Control, End, Func, Level, Mem, Native, Op, Part, Spot, To, Turn, Ty, Val, ENTRY};

const SMALL_AT: u64 = 0x10_0000;
const INTERPRETER_AT: u64 = 0x20_0000;
const NUMBERS_AT: u64 = 0x30_0000;
const MEMORY_AT: u64 = 0x40_0000;
const IMPORT_AT: u64 = 0x60_0000;
const CALLS_AT: u64 = 0x50_0000;
const CATCHES_AT: u64 = 0x58_0000;
const ENDLESS_AT: u64 = 0x60_0000;
const DOWN: u64 = 0x50;
const TAKES: u64 = 0xb0;
const STOP: u64 = 0x1a;
const GIVEN: u64 = 0x20;
const VALUE: u64 = 0x40;
const TABLE: u64 = 0x60;
const TWICE: u64 = 0x40;
const LEFT: u64 = 0x80;
const LOOP: u64 = 0x90;
const ALIGN: u64 = 0x130;
const FULL: u64 = 0x160;
const ENDS: u64 = 0x130;
const ONCE: u64 = 0xd;
const LOCAL: u64 = 0x1d;
const TWO: u64 = 0x33;
const TWO_CALL: u64 = 0x3c;
const FRAME: u64 = 0x48;
const WASTE: u64 = 0x71;
const JUMPS: u64 = 0xa3;
const REMOVES: u64 = 0xac;
const LEAVES_AT: u64 = 0x5c_0000;
const KEYED_AT: u64 = 0x5e_0000;
const STACK: u64 = 0x7000_0000;

struct Around<'a> {
    w: &'a Plain,
    mem: FxMap<u64, u8>,
    /// What the functions that are called do with their first two arguments, or with the first one and
    /// what was in rax.
    does: &'a dyn Fn(u64, u64, u64) -> u64,
}

impl Outside for Around<'_> {
    fn stack(&self) -> u64 {
        STACK
    }

    fn load(&mut self, _: Mem, at: u64, to: &mut [u8]) -> Result<(), String> {
        for (i, b) in to.iter_mut().enumerate() {
            let at = at + i as u64;
            let part = self.w.parts.iter().find(|p| at >= p.0 && at - p.0 < p.1.len() as u64);
            *b = self.mem.get(&at).copied().or(part.map(|p| p.1[(at - p.0) as usize])).unwrap_or(0xcc)
        }
        Ok(())
    }

    fn store(&mut self, _: Mem, at: u64, from: &[u8]) -> Result<(), String> {
        from.iter().enumerate().for_each(|(i, b)| {
            self.mem.insert(at + i as u64, *b);
        });
        Ok(())
    }

    fn call(&mut self, _: &Func, c: &Call, args: &[W]) -> Result<Vec<W>, String> {
        let (to, args) = match c.to {
            To::Code(a) | To::Import(a) => (a, args),
            _ => (args[0][0], &args[1..]),
        };
        let of = |r: u8| {
            let i = c.abi.params.iter().position(|p| p.at == Spot::Reg(r));
            i.map_or(0, |i| args[i][0])
        };
        let r = (self.does)(to, of(7), of(if to & !8 == LEAVES_AT { 0 } else { 6 }));
        let value = |p: &Part| match p.at {
            Spot::Reg(0) => word(r),
            Spot::St(0) => real::turn(Turn::FromS, Ty::I32, Ty::F80, &word(r), Control::default()),
            _ => [0; 8],
        };
        Ok(c.abi.rets.iter().map(value).collect())
    }

    fn native(&mut self, _: &Func, _: &Native, _: &[W]) -> Result<Vec<W>, String> {
        Err("a native instruction was left".into())
    }
}

fn world(at: u64, hex: &str, area: Area) -> Known {
    let b = (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect();
    Known(Plain { bits: 64, windows: false, parts: vec![(at, b, area, true)] }, vec![], None, vec![])
}

/// The same with prototypes, and with what runs showed: whether calls came back and where jumps went.
struct Known(Plain, Vec<(u64, Abi)>, Option<bool>, Vec<u64>);

impl World for Known {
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
    fn abi(&self, at: u64) -> Option<Abi> {
        self.1.iter().find(|x| x.0 == at).map(|x| x.1.clone())
    }
    fn is_open(&self, at: u64) -> bool {
        self.abi(at).is_some_and(|a| a.more && a.loose)
    }
    fn returns(&self, at: u64) -> bool {
        at != CALLS_AT + ENDS
    }
    fn catches(&self, at: u64) -> bool {
        at == CATCHES_AT
    }
    fn came_back(&self, _: u64) -> Option<bool> {
        self.2
    }
    fn went(&self, _: u64) -> Vec<u64> {
        self.3.clone()
    }
}

/// The number of instructions in blocks that can be reached.
fn size(f: &Func) -> usize {
    Shape::of(f).order.iter().map(|b| f.block(*b).insts.len()).sum()
}

fn result(w: &Plain, f: &Func, a: u64, b: u64, does: &dyn Fn(u64, u64, u64) -> u64) -> u32 {
    let mut out = Around { w, mem: FxMap::default(), does };
    let args: Vec<W> = f
        .abi
        .params
        .iter()
        .map(|p| match p.at {
            Spot::Reg(7) => word(a | 0xdead << 32),
            Spot::Reg(6) => word(b | 0xbeef << 32),
            _ => from_bytes(&[0xa5; 8]),
        })
        .collect();
    match eval::run(f, &args, &mut out, 1_000_000) {
        Ok(Left::Ret(r) | Left::Tail(r)) if !r.is_empty() => r[0][0] as u32,
        other => panic!("{a:#x} {b:#x}: {other:?}\n{}", print(f)),
    }
}

/// Recovers the function and compares it with `is`. At most `most` instructions may be left.
fn same(
    w: &Known,
    at: u64,
    most: usize,
    does: &dyn Fn(u64, u64, u64) -> u64,
    is: &dyn Fn(u32, u32) -> u32,
) -> Recovered {
    let r = recover(w, at, &Options::default()).unwrap();
    let text = print(&r.f);
    assert!(check(&r.f).is_empty(), "{:?}\n{text}", check(&r.f));
    assert!(r.open.is_empty(), "{:?}\n{text}", r.open);
    for i in 0..40u32 {
        let x = i.wrapping_mul(0x9e37_79b9).rotate_left(i) >> (i % 5 * 7);
        for (a, b) in [(i, x), (x & 0xff, i)] {
            let (got, want) = (result(&w.0, &r.f, a as u64, b as u64, does), is(a, b));
            assert_eq!(got, want, "{a:#x} {b:#x}\n{text}")
        }
    }
    assert!(size(&r.f) <= most, "{} instructions are left\n{text}", size(&r.f));
    r
}

fn none(to: u64, _: u64, _: u64) -> u64 {
    panic!("calls {to:#x}")
}

#[test]
fn loop_with_a_condition() {
    let w = world(SMALL_AT, SMALL, Area::Program);
    same(&w, SMALL_AT, 14, &none, &|a, _| {
        (0..a).filter(|n| n & 1 == 1).fold(0, |s, n| s.wrapping_add(n.wrapping_mul(n)))
    });
}

#[test]
fn switch_by_table() {
    let w = world(SMALL_AT, SMALL, Area::Program);
    let r = same(&w, SMALL_AT + 0x20, 18, &none, &|a, b| match a {
        0 | 5 => b.wrapping_add(7),
        1 | 4 => b.wrapping_mul(13),
        2 => b ^ 0x1234,
        3 => !b,
        _ => 0x77,
    });
    assert!(r.f.blocks.iter().any(|b| matches!(b.end, End::Switch(..))), "{}", print(&r.f))
}

fn collatz(a: u32) -> u32 {
    let (mut a, mut n) = (a, 1);
    while a > 1 {
        n += 1;
        a = if a & 1 == 1 { a.wrapping_mul(3).wrapping_add(1) } else { a >> 1 }
    }
    n
}

#[test]
fn flattened_function() {
    let w = world(SMALL_AT, SMALL, Area::Program);
    let r = same(&w, SMALL_AT + 0x60, 20, &none, &|a, _| collatz(a));
    assert!(!print(&r.f).contains("store"), "{}", print(&r.f))
}

#[test]
fn a_limit_says_how_far_it_came() {
    let w = world(SMALL_AT, SMALL, Area::Program);
    let steps = recover(&w, SMALL_AT + 0x60, &Options::default()).unwrap().steps;
    let half = |o| recover(&w, SMALL_AT + 0x60, &o).err().unwrap();
    let e = half(Options { most_steps: steps / 2, ..Options::default() });
    assert!(e.starts_with("not finished after ") && e.contains(" states are open") && e.ends_with(LIMITED), "{e}");
    let e = half(Options { most_blocks: 16, ..Options::default() });
    assert!(e.starts_with("more than 16 different states of the code after ") && e.contains(", told apart by "), "{e}");
    let o = Options::default();
    o.brake.pull("the time limit of 5 s");
    let e = half(o);
    assert!(e.starts_with("stopped by the time limit of 5 s after ") && e.contains(" states are open"), "{e}");
}

#[test]
fn calls_and_a_tail_call() {
    let mut w = world(SMALL_AT, SMALL, Area::Program);
    let does = |to: u64, a: u64, b: u64| match to - SMALL_AT {
        0x150 => (a as u32).wrapping_mul(5).wrapping_add(3) as u64,
        0x160 => ((a as u32).wrapping_add(b as u32) ^ 0x55) as u64,
        _ => panic!("calls {to:#x}"),
    };
    let is = |a: u32, _| {
        let x = a.wrapping_mul(5).wrapping_add(3).wrapping_add(a);
        x.wrapping_mul(5).wrapping_add(3).wrapping_add(a) ^ 0x55
    };
    same(&w, SMALL_AT + 0x120, 36, &does, &is);
    w.1 = vec![
        (SMALL_AT + 0x150, Conv::SysV64.abi(&[Ty::I32], Some(Ty::I32))),
        (SMALL_AT + 0x160, Conv::SysV64.abi(&[Ty::I32, Ty::I32], Some(Ty::I32))),
    ];
    let r = same(&w, SMALL_AT + 0x120, 10, &does, &is);
    assert!(
        r.f.calls.len() == 3 && r.f.abi.rets.len() == 1 && matches!(r.f.blocks[0].end, End::Tail(_)),
        "{}",
        print(&r.f)
    )
}

#[test]
fn numbers_on_the_x87_stack() {
    let w = world(NUMBERS_AT, NUMBERS, Area::Program);
    let r = same(&w, NUMBERS_AT, 9, &none, &|a, b| {
        let q = a as i32 as f64 / (b | 1) as i32 as f64;
        q as i32 as u32
    });
    assert!(!r.f.modes && print(&r.f).contains("tos.zero"), "{}", print(&r.f));
    let does = |to: u64, a: u64, _: u64| if to == NUMBERS_AT + 0xa0 { a & 0xffff } else { panic!("{to:#x}") };
    same(&w, NUMBERS_AT + 0x80, 6, &does, &|a, _| 2 * (a & 0xffff));
    // the division stays between the changes of the control word
    let r = recover(&w, NUMBERS_AT + 0x40, &Options::default()).unwrap();
    let text = print(&r.f);
    let lines: Vec<&str> = text.lines().filter(|l| l.contains("d92c24") || l.contains("fdiv")).collect();
    assert!(r.f.modes && lines.len() == 3 && lines[1].contains("fdiv"), "{text}")
}

#[test]
fn masks_and_wide_registers() {
    let w = world(NUMBERS_AT, NUMBERS, Area::Program);
    let r = same(&w, NUMBERS_AT + 0xc0, 40, &none, &|a, b| {
        (if b & 1 != 0 { a.wrapping_mul(2) } else { 0 }).wrapping_add(if b & 2 != 0 { a } else { 0 })
    });
    assert_eq!(r.f.level, Level::Avx512);
}

#[test]
fn stack_with_a_size_of_run_time() {
    let w = world(MEMORY_AT, MEMORY, Area::Program);
    let count = |r: &Recovered, op: &str| print(&r.f).matches(op).count();
    // two places take it, and one loop uses what either of them took
    let r = same(&w, MEMORY_AT, 70, &none, &|a, c| {
        let n = if c & 1 != 0 { (a & 31) + 3 } else { (c & 63) + 5 };
        (0..n).rev().fold(7, |s, i| s.wrapping_mul(31).wrapping_add(a.wrapping_mul(i).wrapping_add(c) & 0xff))
    });
    assert_eq!(count(&r, "alloc"), 2, "{}", print(&r.f));
    let r = same(&w, MEMORY_AT + LOOP, 70, &none, &|a, c| {
        (0..a & 7).fold(c, |s, k| {
            (0..(s & 63) + 1).fold(s, |t, i| t.wrapping_mul(33) ^ s.wrapping_add(i.wrapping_mul(k)) & 0xff)
        })
    });
    assert_eq!((count(&r, "alloc"), count(&r, "release")), (1, 1), "{}", print(&r.f));
    // memory that the function aligns itself, and uses up to the last byte
    same(&w, MEMORY_AT + ALIGN, 40, &none, &|a, c| a.wrapping_add((a & 3).wrapping_mul(c)));
    same(&w, MEMORY_AT + FULL, 60, &none, &|a, c| {
        a.wrapping_add((a & 31).wrapping_mul(c)) ^ a.wrapping_add(c.wrapping_mul(39))
    });
}

/// Code with 32 bits that calls functions with an unknown convention.
#[test]
fn own_parameters_are_passed_on() {
    let mut w = world(CALLS_AT, CALLS, Area::Program);
    w.0.bits = 32;
    let r = recover(&w, CALLS_AT, &Options::default()).unwrap();
    let text = print(&r.f);
    assert!(check(&r.f).is_empty() && r.open.is_empty() && r.f.calls.len() == 2, "{text}");
    // the code of both was read, so nothing else is an argument
    assert!(r.f.calls.iter().all(|c| !c.abi.more && c.args.len() == 2), "{text}");
    let passed = |c: usize, n: i32| {
        let c = &r.f.calls[c];
        c.abi.params.iter().position(|p| p.at == Spot::Stack(n)).map(|i| c.args[i])
    };
    let own = |n: i32| {
        let i = r.f.abi.params.iter().position(|p| p.at == Spot::Stack(n))?;
        Some(r.f.block(ENTRY).params[i])
    };
    // the first function gets both parameters, the second one its result and the last parameter
    assert!(own(4).is_some() && own(8).is_some(), "{text}");
    assert_eq!([passed(0, 4), passed(0, 8)], [own(4), own(8)], "{text}");
    assert!(passed(1, 4).is_some_and(|v| r.f.op(v) == Op::Get(0)), "{text}");
    assert_eq!(passed(1, 8), own(8), "{text}");
    // a saved register is none
    assert_eq!(r.f.abi.params.len(), 2, "{text}")
}

/// The result of a call goes to the next one, in another register or in the one where it is.
#[test]
fn results_are_passed_on() {
    let mut w = world(CALLS_AT, RESULTS, Area::Program);
    for (bits, start, spot) in [(32, 0, Spot::Reg(1)), (32, 0x10, Spot::Reg(0)), (64, 0x20, Spot::Vec(0))] {
        (w.0.bits, w.0.windows) = (bits, true);
        let r = recover(&w, CALLS_AT + start, &Options::default()).unwrap();
        let text = print(&r.f);
        assert!(check(&r.f).is_empty() && r.open.is_empty() && r.f.calls.len() == 2, "{text}");
        let c = &r.f.calls[1];
        let i = c.abi.params.iter().position(|p| p.at == spot);
        let mut v = i.map(|i| c.args[i]).unwrap_or_else(|| panic!("{spot} is missing: {text}"));
        while let Op::Lane(0) | Op::Put(0) = r.f.op(v) {
            v = *r.f.args(v).last().unwrap()
        }
        assert!(matches!(r.f.op(v), Op::Get(_)), "{text}")
    }
}

/// What the called function reads stays an argument, even if an earlier call left a part of it.
#[test]
fn values_left_by_calls_are_passed_if_they_are_read() {
    let mut w = world(CALLS_AT, RESULTS, Area::Program);
    w.0.bits = 32;
    // only the lowest byte of the register is written before the shift, and a value goes around a loop
    for (start, helper, spots) in [(0x80, 0x98, [0, 1]), (0xa0, 0xc0, [0, 2])] {
        let r = recover(&w, CALLS_AT + start, &Options::default()).unwrap();
        let text = print(&r.f);
        assert!(check(&r.f).is_empty() && r.open.is_empty(), "{text}");
        let c = r.f.calls.iter().find(|c| c.to == To::Code(CALLS_AT + helper)).unwrap();
        for s in spots {
            assert!(c.abi.params.iter().any(|p| p.at == Spot::Reg(s)), "{text}")
        }
    }
}

/// In hidden code a target that is not known can also mean that the position in the byte code got lost.
#[test]
fn hidden_code_that_goes_to_an_unknown_place() {
    // sub rsp, 40 / call [rcx] / add rsp, 40 / ret
    for (area, count) in [(Area::Program, 0), (Area::Hidden, 1)] {
        let w = world(CALLS_AT, "4883ec28ff114883c428c3", area);
        let r = recover(&w, CALLS_AT, &Options::default()).unwrap();
        let found = r.f.notes.iter().filter(|n| n.contains("where 0x500004 goes on is not known")).count();
        assert_eq!((found, r.open.len()), (count, 0), "{:?}", r.f.notes)
    }
}

/// How many bytes a callee removes is only taken for certain if nothing else fits.
#[test]
fn callees_that_may_remove_their_arguments() {
    let look = |at: u64, went: &[u64]| {
        let mut w = world(CALLS_AT, CLEANS, Area::Program);
        w.0.bits = 32;
        w.3 = went.to_vec();
        let r = recover(&w, CALLS_AT + at, &Options::default()).unwrap();
        assert_eq!(check(&r.f), Vec::<String>::new());
        let pops: Vec<_> = r.f.calls.iter().map(|c| (c.abi.pops, c.abi.loose)).collect();
        (pops, r.open.iter().map(|o| o.from - CALLS_AT).collect::<Vec<_>>(), r.f.abi.loose)
    };
    let sure = |n: &[u32]| (n.iter().map(|n| (*n, false)).collect::<Vec<_>>(), vec![], false);
    // push [esp + 4] / call / ret
    assert_eq!(look(0, &[]), sure(&[4]));
    // the same with add esp, 4 behind the call
    assert_eq!(look(ONCE, &[]), sure(&[0]));
    // sub esp, 8 / push the address / push [esp + 16] / call / add esp, 8 / ret
    assert_eq!(look(LOCAL, &[]), sure(&[8]));
    // push [esp + 4] / call / push eax / call / ret, where the second one may take two arguments
    assert_eq!(look(TWO, &[]), (vec![], vec![TWO_CALL], false));
    // a run saw ret 4 for both
    assert_eq!(look(TWO, &[CALLS_AT + REMOVES]).0, [(4, true); 2]);
    // with a frame it does not matter
    assert_eq!(look(FRAME, &[]), (vec![(0, true); 2], vec![], false));
    // sub esp, 8 / store both arguments / call / push edx / push edx / store one / call / add esp, 8
    assert_eq!(look(WASTE, &[]), sure(&[8, 0]));
    // a jump through a pointer instead of a return
    assert_eq!(look(JUMPS, &[]), (vec![(0, true)], vec![], true))
}

/// Compilers know what a function of the same file leaves alone, also if it calls itself.
#[test]
fn what_a_function_keeps_that_calls_itself() {
    let kept = |code: &str| {
        let w = world(CALLS_AT, code, Area::Program);
        let callee::Found::Function(c) = callee::scan(&w, Conv::Win64, CALLS_AT) else {
            panic!("{code} is no function")
        };
        (c.keeps.r | 1 << callee::SP, c.keeps.v)
    };
    // sub rsp, 40 / test edx, edx / je / dec edx / call itself / add rsp, 40 / ret
    assert_eq!(kept("4883ec2885d27407ffcae8f1ffffff4883c428c3"), (0xfffb, u32::MAX));
    // the same, but it calls sub rsp, 40 / xor ecx, ecx / call the first one / add rsp, 40 / ret
    let two = "4883ec2885d27407ffcae8110000004883c428c3cccccccccccccccccccccccc4883ec2833c9e8d5ffffff4883c428c3";
    assert_eq!(kept(two), (0xfff9, u32::MAX))
}

/// Both ways to the end leave one number, but only if the inner call does so too.
#[test]
fn a_number_from_a_function_that_calls_itself() {
    // mov eax, [esp + 4] / test eax, eax / je / dec eax / push eax / call itself / ret 4 / fld1 / ret 4
    let mut w = world(CALLS_AT, "8b44240485c0740a4850e8f1ffffffc20400d9e8c20400", Area::Program);
    w.0.bits = 32;
    let callee::Found::Function(c) = callee::scan(&w, Conv::Cdecl, CALLS_AT) else { panic!() };
    assert_eq!((c.float, c.apart, c.pops, c.keeps.r & 0xef), (true, true, 4, 0xee));
    assert_eq!(c.stack.map(|s| s.used[..s.count as usize].to_vec()), Some(vec![4]))
}

/// Ten words for a function of which only the first argument is known.
#[test]
fn arguments_behind_the_last_known_one() {
    let more = Abi {
        params: vec![Part { at: Spot::Stack(4), ty: Ty::I32 }],
        rets: vec![Part { at: Spot::Reg(0), ty: Ty::I32 }],
        keeps: Conv::Cdecl.keeps(),
        more: true,
        ..Abi::default()
    };
    let pushes: String = (1..11).rev().map(|n| format!("6a{n:02x}")).collect();
    // int 80h / nops, then push ebp / mov ebp, esp / (and esp, -32) / ten pushes / call it / leave / ret
    for (align, back) in [("83e4e0", "d1"), ("", "d4")] {
        let code = format!("cd80{}5589e5{align}{pushes}e8{back}ffffffc9c3", "90".repeat(14));
        let mut w = world(CALLS_AT, &code, Area::Program);
        w.0.bits = 32;
        w.1.push((CALLS_AT, more.clone()));
        let r = recover(&w, CALLS_AT + 0x10, &Options::default()).unwrap();
        let (text, c) = (print(&r.f), &r.f.calls[0]);
        let mut places: Vec<Spot> = c.abi.params.iter().map(|p| p.at).filter(|p| matches!(p, Spot::Stack(_))).collect();
        places.sort_unstable();
        let stores = text.matches(" = store ").count();
        if align.is_empty() {
            assert_eq!((places, stores), (vec![Spot::Stack(4)], 9), "{text}")
        } else {
            assert_eq!(places, (1..11).map(|n| Spot::Stack(4 * n)).collect::<Vec<_>>(), "{text}")
        }
    }
}

/// A jump through a place on the stack whose address went through other forms on the way.
#[test]
fn an_address_of_the_stack_in_another_form() {
    let of = [
        // xor rax, -1 / add rax, 27h / xor rax, -1
        ("4889e04883f0ff4883c0274883f0ff", 0xd0),
        // mov rax, rsp / mov rcx, [a constant -1] / xor rax, rcx / add rax, 27h / xor rax, rcx
        ("4889e0488b0d1a0000004831c84883c0274831c8", 0xd0),
        // mov rax, rsp / mov rcx, [a constant -1] / inc rcx / sub rcx, rax / add rcx, 28h / xor eax, eax / sub rax, rcx
        ("4889e0488b0d2000000048ffc14829c14883c1284831c04829c8", 0xd0),
        // lea rax, [rsp-60h] / not rax / sub rax, 27h / not rax
        ("488d4424a048f7d04883e82748f7d0", 0xb0),
        // mov rax, rsp / neg rax / add rax, 28h / neg rax
        ("4889e048f7d84883c02848f7d8", 0xd0),
        // mov rax, rsp / not rax / add rax, 28h / neg rax
        ("4889e048f7d04883c02848f7d8", 0xd0),
        // mov rax, rsp / neg rax / add rax, 28h / not rax
        ("4889e048f7d84883c02848f7d0", 0xc0),
    ];
    for (form, at) in of {
        // lea rdx, [behind] / the form / and rax, -16 / mov [rax-8], rdx / jmp [rsp+at] / behind: lea eax, [rdi+1] / ret / -1
        let code = format!(
            "488d15{:02x}000000{form}4883e0f0488950f8ff6424{at:02x}8d4701c3ffffffffffffffff",
            form.len() / 2 + 12
        );
        let r = recover(&world(SMALL_AT, &code, Area::Program), SMALL_AT, &Options::default()).unwrap();
        let text = print(&r.f);
        assert!(
            r.open.is_empty() && text.contains("\n  ret ") && !text.contains("= store "),
            "{form}: {:?}\n{text}",
            r.open
        )
    }
}

/// The code of the called function cannot be read to its end, so only its callers show the result.
#[test]
fn a_number_from_a_function_that_cannot_be_read() {
    let number = Part { at: Spot::St(0), ty: Ty::F80 };
    let known = |more: bool| Abi { keeps: Conv::Cdecl.keeps(), more, ..Abi::default() };
    // int 80h / nops, then call it / ret, then call one of both / fstp qword [0x10000] / ret
    let code = |to: &str| format!("cd80{}e8ebffffffc3{}e8{to}ffffffdd1d00000100c3", "90".repeat(14), "90".repeat(10));
    let (inner, between, outer) = (CALLS_AT, CALLS_AT + 0x10, CALLS_AT + 0x20);
    for told in [None, Some(known(true)), Some(known(false))] {
        for (to, at) in [("db", inner), ("eb", between)] {
            let mut w = world(CALLS_AT, &code(to), Area::Program);
            w.0.bits = 32;
            w.1.extend(told.iter().flat_map(|a| [(inner, a.clone()), (between, a.clone())]));
            let r = recover(&w, outer, &Options::default()).unwrap();
            let text = print(&r.f);
            let c = r.f.calls.iter().find(|c| c.to == To::Code(at)).unwrap();
            assert!(c.abi.rets.contains(&number) && r.open.is_empty() && !text.contains("undef"), "{text}")
        }
        // the one in between only passes it on
        let mut w = world(CALLS_AT, &code("db"), Area::Program);
        w.0.bits = 32;
        w.1.extend(told.iter().map(|a| (inner, a.clone())));
        w.1.push((between, Abi { rets: vec![number], ..known(false) }));
        let r = recover(&w, between, &Options::default()).unwrap();
        let text = print(&r.f);
        assert!(r.f.calls[0].abi.rets.contains(&number) && r.f.abi.rets == [number], "{text}");
        assert!(r.open.is_empty() && !text.contains("undef"), "{text}")
    }
    // fld1 / fld1 / call it / fstp qword [0x10000] / ret: this may be one of the own numbers
    let mut w = world(CALLS_AT, &format!("cd80{}d9e8d9e8e8e7ffffffdd1d00000100ddd8c3", "90".repeat(14)), Area::Program);
    w.0.bits = 32;
    let r = recover(&w, between, &Options::default()).unwrap();
    assert!(r.open.len() == 1 && r.open[0].why.contains("x87"), "{:?} {}", r.open, print(&r.f))
}

/// After a call that destroys the register, code sets only a part of it for the next one.
#[test]
fn small_arguments_and_results() {
    let (rdx, xmm1) = (Spot::Reg(2), Spot::Vec(1));
    let cases = [
        // setne dl, xor dl, dl, mov dl, [rbx], mov dx, [rbx], mov dh, 1
        ("0f95c2", rdx, Some(Ty::I8)),
        ("30d2", rdx, Some(Ty::I8)),
        ("8a13", rdx, Some(Ty::I8)),
        ("668b13", rdx, Some(Ty::I16)),
        ("b601", rdx, Some(Ty::I16)),
        // cvtsi2sd xmm1, eax, cvtsd2ss xmm1, xmm0
        ("f20f2ac8", xmm1, Some(Ty::F64)),
        ("f20f5ac8", xmm1, Some(Ty::F32)),
        // xor edx, edx, then nothing at all
        ("31d2", rdx, Some(Ty::I64)),
        ("90", rdx, None),
        ("90", xmm1, None),
        // test eax, eax / je over it / mov dl, 1, and the same with xor edx, edx on the other way
        ("85c07402b201", rdx, Some(Ty::I8)),
        ("85c07404b201eb0231d2", rdx, Some(Ty::I8)),
    ];
    for (set, at, ty) in cases {
        let n = set.len() as i32 / 2;
        // int 80h / nops, then call it / set / call it / ret
        let code = format!("cd80{}e8ebffffff{set}e8{:08x}c3", "90".repeat(14), (-26 - n).swap_bytes());
        let w = world(CALLS_AT, &code, Area::Program);
        let r = recover(&w, CALLS_AT + 0x10, &Options::default()).unwrap();
        let text = print(&r.f);
        let calls: Vec<_> = r.f.calls.iter().map(|c| c.abi.params.iter().find(|p| p.at == at).map(|p| p.ty)).collect();
        assert!(calls.len() == 2 && calls.contains(&ty) && r.open.is_empty(), "{set}: {calls:?} {text}")
    }
    // call a function without a result / setne al / ret
    let mut w = world(CALLS_AT, &format!("cd80{}e8ebffffff0f95c0c3", "90".repeat(14)), Area::Program);
    w.1.push((CALLS_AT, Abi { keeps: Conv::SysV64.keeps(), ..Abi::default() }));
    let r = recover(&w, CALLS_AT + 0x10, &Options::default()).unwrap();
    assert_eq!(r.f.abi.rets, [Part { at: Spot::Reg(0), ty: Ty::I8 }], "{}", print(&r.f))
}

/// Conventions for 32 bit name no registers for arguments, but this one holds the object.
#[test]
fn an_object_in_a_register_is_passed_on_the_stack() {
    // int 80h / nops, then mov esi, ecx / push esi / call it / ... / ret, and push ecx / call it / ...
    for code in ["5689ce56e8e7ffffff83c4045ec3", "51e8eaffffff83c404c3"] {
        let mut w = world(CALLS_AT, &format!("cd80{}{code}", "90".repeat(14)), Area::Program);
        w.0.bits = 32;
        let r = recover(&w, CALLS_AT + 0x10, &Options::default()).unwrap();
        let text = print(&r.f);
        assert!(text.contains(" = store ") && r.f.abi.params.iter().any(|p| p.at == Spot::Reg(1)), "{text}")
    }
}

/// A method calls another one of the same object, whose register it has not touched.
#[test]
fn an_object_stays_in_its_register() {
    // test ecx, ecx / je to the end / mov eax, [ecx] / push 1 / call [eax + 8] / ret, and with rdi
    for (bits, object, code) in [(32, 1, "85c974078b016a01ff5008c3"), (64, 7, "4885ff7406488b07ff5010c3")] {
        let mut w = world(CALLS_AT, code, Area::Program);
        w.0.bits = bits;
        let r = recover(&w, CALLS_AT, &Options::default()).unwrap();
        let text = print(&r.f);
        let place = |a: &Abi| a.params.iter().position(|p| p.at == Spot::Reg(object));
        let c = &r.f.calls[0];
        let given = place(&c.abi).map(|i| c.args[i + 1]);
        assert!(given.is_some() && given == place(&r.f.abi).map(|i| r.f.block(ENTRY).params[i]), "{text}")
    }
}

/// Only bytes that reach a result, memory, a jump or a call are arguments.
#[test]
fn what_a_function_uses() {
    let digit = "8a4c24048d41d03c0977070fbec183e830c38d41bf3c0577070fbec183e837c383c8ffc3";
    let look = |conv: Conv, code: &str| {
        let mut w = world(CALLS_AT, code, Area::Program);
        w.0.bits = if conv == Conv::Win64 { 64 } else { 32 };
        let callee::Found::Function(c) = callee::scan(&w, conv, CALLS_AT) else { panic!("{code} is no function") };
        let stack = c.stack.map(|s| (s.used[..s.count as usize].to_vec(), c.pops));
        (c.reads.r, c.low[1], stack)
    };
    // the register around the written byte does not matter
    assert_eq!(look(Conv::Cdecl, digit), (0, 0, Some((vec![1], 0))));
    // shl eax, cl
    assert_eq!(look(Conv::Cdecl, "d3e0c3"), (3, 1, Some((vec![], 0))));
    // the first one of two arguments is not used, but both are removed
    assert_eq!(look(Conv::Cdecl, "8b442408c20800"), (0, 0, Some((vec![0, 4], 8))));
    // only a place for a value: mov [esp + 4], 5
    assert_eq!(look(Conv::Cdecl, "c744240405000000c3"), (0, 0, Some((vec![0], 0))));
    // the address of the argument is kept
    assert_eq!(look(Conv::Cdecl, "8d442404a300006000c3").2, None);
    // push ebx / mov ebx, [esp + 8] / sub esp, 8 / mov [esp], ebx / mov eax, esp / push eax / call [0x600000]
    // / add esp, 12 / pop ebx / ret: a register that the function keeps carries the argument
    let object = "538b5c240883ec08891c248bc450ff150000600083c40c5bc3";
    assert_eq!(look(Conv::Cdecl, object), (0, 0, Some((vec![4], 0))));
    // the same with a frame register, so that the stack is known after the call
    let object = "558bec538b5d0883ec08895df08d45f050ff15000060008b5dfcc9c3";
    assert_eq!(look(Conv::Cdecl, object), (0, 0, Some((vec![4], 0))));
    // push rbx / sub rsp, 32 / mov ebx, ecx / xor ecx, ecx / call [rip] / lea eax, [rbx + 1] / add rsp, 32 / pop rbx / ret
    let r = look(Conv::Win64, "534883ec2089cb33c9ff15000000008d43014883c4205bc3");
    assert_eq!((r.0 & 2, r.1), (2, 4));
}

/// A register is kept, or certainly set, or it is not known what is in it.
#[test]
fn what_a_function_leaves_in_registers() {
    // mov r8d, 1 / test edi, edi / je +3 / xor r9d, r9d / push r11 / pop r11 / vzeroupper / ret
    let w = world(CALLS_AT, "41b80100000085ff74034531c94153415bc5f877c3", Area::Program);
    let callee::Found::Function(c) = callee::scan(&w, Conv::SysV64, CALLS_AT) else { panic!() };
    let of = |at: Spot| (c.keeps.has(at), c.sets.has(at, 8));
    assert_eq!(
        [10, 8, 9, 11].map(|n| of(Spot::Reg(n))),
        [(true, false), (false, true), (false, false), (false, false)]
    );
    assert_eq!(of(Spot::Vec(1)), (false, false))
}

/// Compilers fill gaps in front of loops with instructions that change nothing.
#[test]
fn a_register_that_is_put_back_into_itself_does_not_change() {
    let look = |conv: Conv, code: &str| {
        let mut w = world(CALLS_AT, code, Area::Program);
        w.0.bits = if conv == Conv::Cdecl { 32 } else { 64 };
        let callee::Found::Function(c) = callee::scan(&w, conv, CALLS_AT) else { panic!("{code} is no function") };
        ([3, 6, 7].map(|n| c.keeps.has(Spot::Reg(n))), [3, 6, 7].map(|n| c.reads.has(Spot::Reg(n))))
    };
    // lea esi, [esi] in three lengths / lea edi, [edi] / lea esp, [esp] / mov edi, edi / xchg bl, bl / ret
    let fills = "8d76008d7426008db6000000008dbf000000008da424000000008bff86dbc3";
    assert_eq!(look(Conv::Cdecl, fills), ([true; 3], [false; 3]));
    // or ebx, ebx / and esi, esi / ret only look at them
    assert_eq!(look(Conv::Cdecl, "09db21f6c3").0, [true; 3]);
    // xor esi, esi / ret
    assert_eq!(look(Conv::Cdecl, "31f6c3").0, [true, false, true]);
    // lea rbx, [rbx] / mov rbx, rbx / or rbx, rbx / ret
    assert_eq!(look(Conv::SysV64, "488d1b4889db4809dbc3").0[0], true);
    // half a register clears the other half: mov ebx, ebx or lea ebx, [rbx] or or ebx, ebx or xchg ebx, ebx / ret
    for code in ["89dbc3", "8d1bc3", "09dbc3", "87dbc3"] {
        assert_eq!(look(Conv::SysV64, code).0[0], false, "{code}")
    }
    // push rbx / mov ebx, ebx / pop rbx / ret
    assert_eq!(look(Conv::SysV64, "5389db5bc3").0[0], true);
    // mov edi, edi / mov rax, rdi / ret
    let w = world(CALLS_AT, "8bff4889f8c3", Area::Program);
    let r = recover(&w, CALLS_AT, &Options::default()).unwrap();
    let mut out = Around { w: &w.0, mem: FxMap::default(), does: &none };
    let given: Vec<W> = r.f.abi.params.iter().map(|_| word(0xdead_beef_8000_0001)).collect();
    let Ok(Left::Ret(got)) = eval::run(&r.f, &given, &mut out, 1000) else { panic!("{}", print(&r.f)) };
    assert_eq!(got[0][0], 0x8000_0001, "{}", print(&r.f));
}

/// The prototype says nothing about r8, which the function leaves alone, and claims that rbx is kept,
/// which it sets to 0.
#[test]
fn code_shows_what_a_declared_function_keeps() {
    let g = "8d043fc3cccccccccccccccccccccccc";
    let does = |_, a, _| 2 * a;
    let mut w = world(CALLS_AT, "", Area::Program);
    w.1.push((CALLS_AT, Conv::SysV64.abi(&[Ty::I32], Some(Ty::I32))));
    // mov r8d, esi / sub rsp, 8 / call g / add rsp, 8 / add eax, r8d / ret
    let kept = format!("{g}4189f04883ec08e8e4ffffff4883c4084401c0c3");
    // push rbx / mov ebx, esi / call g / add eax, ebx / pop rbx / ret
    let same_register = "5389f3e8e8ffffff01d85bc3";
    let changed = format!("31db8d043fc3cccccccccccccccccccc{same_register}");
    let saved = format!("5331db8d043f5bc3cccccccccccccccc{same_register}");
    for (code, more, noted) in [(kept, 1, false), (changed, 0, true), (saved, 1, false)] {
        w.0.parts = world(CALLS_AT, &code, Area::Program).0.parts;
        let r = same(&w, CALLS_AT + 0x10, 12, &does, &|a, b| a.wrapping_mul(2).wrapping_add(more * b));
        let text = print(&r.f);
        assert_eq!(r.f.notes.iter().any(|n| n.contains("changes rbx, which its convention keeps")), noted, "{text}");
        assert!(!text.contains("is not known after the call"), "{text}")
    }
    // code that cannot be read leaves the convention as it is
    w.0.parts = world(CALLS_AT, &format!("cd80cccccccccccccccccccccccccccc{same_register}"), Area::Program).0.parts;
    same(&w, CALLS_AT + 0x10, 12, &does, &|a, b| a.wrapping_mul(2).wrapping_add(b));
}

/// A function that checks something leaves the result of its caller where it is, unless the check fails.
#[test]
fn results_travel_across_a_call() {
    // test edi, edi / js +1 / ret / xor eax, eax / ret, then a jump to it
    let g = "85ff7801c331c0c3ebf6cccccccccccc";
    let does = |_, a: u64, old| if (a as i32) < 0 { 0 } else { old };
    let is = |a: u32, b: u32| if (a as i32) < 0 { 0 } else { a.wrapping_add(b.wrapping_mul(2)) };
    // lea eax, [rdi + rsi * 2] / sub rsp, 8 / call g or the jump / add rsp, 8 / ret, or a jump to g
    let calls = ["e8e4ffffff", "e8ecffffff"].map(|c| format!("8d04774883ec08{c}4883c408c3"));
    for code in calls.iter().map(|c| &c[..]).chain(["8d0477e9e8ffffff"]) {
        for told in [false, true] {
            let mut w = world(LEAVES_AT, &format!("{g}{code}"), Area::Program);
            if told {
                let abi = Conv::SysV64.abi(&[Ty::I32], Some(Ty::I32));
                w.1.extend([(LEAVES_AT, abi.clone()), (LEAVES_AT + 8, abi)])
            }
            same(&w, LEAVES_AT + 0x10, 12, &does, &is);
        }
    }
    // mov ecx, edi / and ecx, 7 / xor eax, eax / add eax, esi / dec ecx / jns -6 / call g / ret
    let round = "89f983e10731c001f0ffc979fae8deffffffc3";
    let w = world(LEAVES_AT, &format!("{g}{round}"), Area::Program);
    let is = |a: u32, b: u32| if (a as i32) < 0 { 0 } else { b.wrapping_mul((a & 7) + 1) };
    same(&w, LEAVES_AT + 0x10, 18, &does, &is);
    // push rdi / fild [rsp] / call g / fistp [rsp] / pop rax / ret: g leaves the number where it is, also with
    // fld1 / fstp st0 / ret on one way
    for g in [g, "85ff7801c3d9e8ddd8c3cccccccccccc"] {
        let w = world(LEAVES_AT, &format!("{g}57db0424e8e7ffffffdb1c2458c3"), Area::Program);
        let r = same(&w, LEAVES_AT + 0x10, 12, &does, &|a, _| a);
        assert!(r.f.notes.is_empty(), "{:?}", r.f.notes)
    }
    // cmp ecx, edx / jne +1 / ret / int 29h: only the good way comes back
    let mut w = world(CALLS_AT, "39d17501c3cd29", Area::Program);
    for windows in [false, true] {
        w.0.windows = windows;
        let c = callee::scan(&w, Conv::Win64, CALLS_AT);
        assert_eq!(matches!(c, callee::Found::Function(c) if c.keeps.has(Spot::Reg(0))), windows)
    }
}

/// A way that no row of a constant table leads to does not exist, whatever chooses the row.
#[test]
fn conditions_that_hold_for_every_row_of_a_table() {
    // eax = esi / edx = 0 / ecx = 3, with the division in the same or in another stretch of code
    let start = ["89f031d2b903000000", "89f031d2b903000000eb01cc"];
    // edx = eax % ecx / eax = [300000h+edx*12] / to the end if it is 0 / eax = edi+1 / ret / eax = 0 / ret
    let end = "f7f18d04528b04850000300085c074048d4701c331c0c3";
    // eax = esi & 3 / the same from there on
    let masked = "89f083e0038d04408b04850000300085c074048d4701c331c0c3";
    for code in [format!("{}{end}", start[0]), format!("{}{end}", start[1]), masked.into()] {
        for (last, ifs) in [(5, 0), (0, 1)] {
            let mut w = world(0x1000, &code, Area::Hidden);
            // the division only reaches the first three rows, and the fourth is empty
            let table = if code == masked { [5, 6, 7, last] } else { [5, 6, last, 0] };
            let rows = table.iter().flat_map(|n| [*n, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).collect();
            w.0.parts.push((0x30_0000, rows, Area::None, true));
            let is_last = |b: u32| if code == masked { b & 3 == 3 } else { b % 3 == 2 };
            let r = same(&w, 0x1000, 30, &none, &|a, b| if last == 0 && is_last(b) { 0 } else { a.wrapping_add(1) });
            let left = r.f.blocks.iter().filter(|b| matches!(b.end, End::If(..))).count();
            assert_eq!(left, ifs, "{code} {last}\n{}", print(&r.f))
        }
    }
}

/// An interpreter that needs room moves its own memory on the stack, and what was in it stays known.
#[test]
fn hidden_code_that_moves_words_on_the_stack() {
    // [rsp-40h] = rdi / [rsp-38h] = 7 / rcx = 10h
    let start = "48897c24c048c74424c807000000488d4424c0488d5424a0b910000000";
    // r8 = [rax] / [rdx] = r8 / add rax, 8 / add rdx, 8 / sub rcx, 8 / jne to the start
    let whole = "4c8b004c89024883c0084883c2084883e90875ec";
    // the same with a jmp over a byte after the store
    let split = "4c8b004c8902eb01cc4883c0084883c2084883e90875e9";
    for round in [whole, split] {
        // rax = [rsp-60h] / add rax, [rsp-58h] / ret
        let w = world(0x1000, &format!("{start}{round}488b4424a048034424a8c3"), Area::Hidden);
        let r = same(&w, 0x1000, 20, &none, &|a, _| a.wrapping_add(7));
        assert_eq!(r.f.blocks.iter().filter(|b| matches!(b.end, End::If(..))).count(), 0, "{}", print(&r.f))
    }
    // rdx = rsp-60h / rcx = 0 to 7: [rdx+rcx*8] = rcx / eax = [rdx+(rsi&7)*8] + edi / ret
    let fill = "31c9488d5424a048890ccaffc183f90875f583e607488b04f201f8c3";
    let r = same(&world(0x1000, fill, Area::Hidden), 0x1000, 25, &none, &|a, b| a.wrapping_add(b & 7));
    assert_eq!(r.f.blocks.iter().filter(|b| matches!(b.end, End::If(..))).count(), 1, "{}", print(&r.f))
}

/// Hidden code mixes the stack pointer with any number, which is no other part of the stack.
#[test]
fn stack_pointer_with_a_number_that_is_no_distance() {
    for number in ["000000000060ba0f", "0000000000200000"] {
        // mov rax, rsp / mov rcx, number / sub rax, rcx / xor rax, rdi / xor rax, rsp / ret
        let w = world(0x1000, &format!("4889e048b9{number}4829c84831f84831e0c3"), Area::Program);
        same(&w, 0x1000, 20, &none, &|a, _| a);
    }
}

/// The function that is called stands in front, and its last call does not come back.
#[test]
fn called_function_without_a_way_back() {
    // sub rsp, 8 / call ENDS / nop, then test edi, edi / js / lea eax, [rdi + rsi] / ret / sub rsp, 8 / call
    let code = "4883ec08e8270100000f1f800000000085ff78048d0437c34883ec08e8dfffffff";
    let does = |_, _, _| 0;
    // sub rsp, rax / ret of another function, or add rsp, 8 / ret
    for (behind, came_back) in [("4829c4c3", None), ("4883c408c3", Some(true))] {
        let mut w = world(CALLS_AT, &format!("{code}{behind}"), Area::Program);
        w.0.parts.extend(world(CALLS_AT + ENDS, "06", Area::Program).0.parts);
        w.2 = came_back;
        let r = same(&w, CALLS_AT + 0x10, 20, &does, &|a, b| a.wrapping_add(b));
        let text = print(&r.f);
        assert_eq!(text.matches("= call code").count(), 1, "{text}");
        assert_eq!(text.contains("stops"), came_back.is_none(), "{text}");
        assert_eq!(r.f.notes.iter().any(|n| n.contains("has no way back")), came_back.is_none(), "{text}");
        // no more of the vector registers than a function gets that was not read
        assert!(!text.contains("v256"), "{text}")
    }
}

/// A function calls one that does not come back, catches the exception and returns behind its handler.
#[test]
fn way_back_behind_a_handler() {
    // sub rsp, 8 / call ENDS / add rsp, 8 / ret, then the same caller as before
    let code = "4883ec08e8270100004883c408c3cccc4883ec08e8e7ffffff4883c408c3";
    for (at, back) in [(CALLS_AT, false), (CATCHES_AT, true)] {
        let mut w = world(at, code, Area::Program);
        // the call goes to the same function in both places
        let to = (CALLS_AT + ENDS).wrapping_sub(at + 9) as u32;
        w.0.parts[0].1[5..9].copy_from_slice(&to.to_le_bytes());
        w.0.parts.extend(world(CALLS_AT + ENDS, "06", Area::Program).0.parts);
        let r = recover(&w, at + 0x10, &Options::default()).unwrap();
        let text = print(&r.f);
        assert_eq!((text.contains("stops"), text.contains(" ret ")), (!back, back), "{text}");
        let note = if back { "could not be read" } else { "has no way back" };
        assert!(r.f.notes.iter().any(|n| n.contains(note)), "{text}")
    }
    // mov fs:[0], eax / call ENDS, which code with 32 bits does instead of a table
    let mut w = world(CALLS_AT, "64a300000000e825010000c3cccccccce8ebffffffc3", Area::Program);
    w.0.parts.extend(world(CALLS_AT + ENDS, "06", Area::Program).0.parts);
    w.0.bits = 32;
    let text = print(&recover(&w, CALLS_AT + 0x10, &Options::default()).unwrap().f);
    assert!(!text.contains("stops") && text.contains("could not be read"), "{text}")
}

/// A function that was read gets what it uses and nothing else.
#[test]
fn arguments_of_a_known_function_are_exact() {
    let code = "8b44240450e81600000083c404c3cccccccccccccccccccccccccccccccccccc\
                8a4c24048d41d03c0977070fbec183e830c38d41bf3c0577070fbec183e837c383c8ffc3";
    let mut w = world(CALLS_AT, &code.replace(' ', ""), Area::Program);
    w.0.bits = 32;
    let r = recover(&w, CALLS_AT, &Options::default()).unwrap();
    let text = print(&r.f);
    let c = &r.f.calls[0];
    assert!(check(&r.f).is_empty() && !c.abi.more && !text.contains("store"), "{text}");
    assert_eq!(c.abi.params, [Part { at: Spot::Stack(4), ty: Ty::I8 }], "{text}");
    assert_eq!(r.f.abi.params.iter().map(|p| p.at).collect::<Vec<_>>(), [Spot::Stack(4)], "{text}")
}

/// xor r12d, r12d / ret. The callers use r12, which conventions keep.
#[test]
fn a_changed_register_is_one_result() {
    let mut w = world(INTERPRETER_AT, "4531e4c3", Area::Program);
    let part = Part { at: Spot::Reg(12), ty: Ty::I64 };
    for known in [None, Some(Abi { rets: vec![part], keeps: Conv::Win64.keeps(), ..Abi::default() })] {
        w.1.extend(known.map(|a| (INTERPRETER_AT, a)));
        let f = recover(&w, INTERPRETER_AT, &Options::default()).unwrap().f;
        assert_eq!((f.abi.rets.as_slice(), f.abi.keeps.has(part.at)), (&[part][..], false), "{}", print(&f))
    }
}

/// sub rsp, 0x48 / test rcx, rcx / je end / mov [rsp + 0x40], r12 / movaps [rsp + 0x30], xmm6
/// xor r12d, r12d / xorps xmm6, xmm6 / lea rcx, [rsp + 0x20] / call rax / mov r12, [rsp + 0x40]
/// movaps xmm6, [rsp + 0x30] / end: add rsp, 0x48 / ret
#[test]
fn registers_that_only_one_way_saves() {
    let code = "4883ec484885c974214c896424400f297424304531e40f57f6488d4c2420ffd04c8b6424400f287424304883c448c3";
    let at_end = |code: &str| {
        let mut w = world(INTERPRETER_AT, code, Area::Program);
        w.0.windows = true;
        let f = recover(&w, INTERPRETER_AT, &Options::default()).unwrap().f;
        assert_eq!(check(&f), Vec::<String>::new());
        [Spot::Reg(12), Spot::Vec(6), Spot::Reg(3)].map(|s| f.abi.keeps.has(s))
    };
    assert_eq!(at_end(code), [true, true, true]);
    // mov [rsp + 0x40], rdx / nop, so r12 comes back with another value
    assert_eq!(at_end(&code.replace("4531e40f57f6", "488954244090")), [false, true, true]);
    // mov [rsp + 0x10], rbx / sub rsp, 0x28 / mov rbx, rcx / call rbx / lea rcx, [rsp + 0x30]
    // call rbx / mov rbx, [rsp + 0x38] / add rsp, 0x28 / ret
    assert_eq!(at_end("48895c24104883ec284889cbffd3488d4c2430ffd3488b5c24384883c428c3"), [true, true, true])
}

/// test rcx, rcx / je end / vpxor ymm1, ymm1, ymm1 / vzeroupper / end: ret
#[test]
fn upper_halves_that_one_way_clears() {
    let mut w = world(INTERPRETER_AT, "4885c97407c5f5efc9c5f877c3", Area::Program);
    w.0.windows = true;
    let f = recover(&w, INTERPRETER_AT, &Options::default()).unwrap().f;
    assert!(check(&f).is_empty() && f.abi.keeps == Conv::Win64.keeps() && f.notes.is_empty(), "{}", print(&f));
    // the same with vpxord zmm17, zmm17, zmm17
    let w = world(INTERPRETER_AT, "4885c9740962a17540efc9c5f877c3", Area::Program);
    assert!(recover(&w, INTERPRETER_AT, &Options::default()).is_ok())
}

/// What a caller uses of the registers after a call, with the notes about it.
#[test]
fn further_results_of_a_call() {
    // push [esp + 8] / push [esp + 8] / call / add esp, 8 / sub eax, ecx / ret
    let small = "ff742408ff742408e8f3ff1f0083c40829c8c3";
    // mov ecx, [esp + 4] / push ecx / call / add esp, 4 / sub eax, ecx / ret
    let old = "8b4c240451e8f6ff1f0083c40429c8c3";
    // call / movaps xmm0, xmm1 / ret, and call / vextractf128 xmm0, ymm0, 1 / ret
    let (second, upper) = ("e8fbff1f000f28c1c3", "e8fbff1f00c4e37d19c001c3");
    let (ecx, both) = (Spot::Reg(1), [Spot::Stack(4), Spot::Stack(8)]);
    let all: [(u32, &str, &str, Option<(Spot, Ty)>, &[Spot], usize); 9] = [
        // mov eax, [esp + 4] / mov ecx, [esp + 8] / ret, where the last argument is only for ecx
        (32, small, "8b4424048b4c2408c3", Some((ecx, Ty::I32)), &both, 0),
        // mov eax, [esp + 4] / test eax, eax / je +2 / xor ecx, ecx / ret
        (32, small, "8b44240485c0740231c9c3", Some((ecx, Ty::I32)), &[Spot::Stack(4), ecx], 0),
        // the same with mov cl, 1, which leaves the rest
        (32, small, "8b442404b101c3", Some((ecx, Ty::I32)), &both[..1], 1),
        // push ecx / mov ecx, [esp + 8] / mov eax, ecx / pop ecx / ret
        (32, old, "518b4c240889c859c3", None, &both[..1], 0),
        // code that cannot be read
        (32, small, "cd80", Some((ecx, Ty::I32)), &[], 3),
        // movaps xmm1, xmm0 / ret, and only ret
        (64, second, "0f28c8c3", Some((Spot::Vec(1), Ty::V128)), &[Spot::Vec(0)], 0),
        (64, second, "c3", None, &[], 0),
        // vaddps ymm0, ymm0, ymm1 / ret, and xorps xmm0, xmm0, which leaves the upper half
        (64, upper, "c5fc58c1c3", Some((Spot::Vec(0), Ty::V256)), &[Spot::Vec(0), Spot::Vec(1)], 0),
        (64, upper, "0f57c0c3", Some((Spot::Vec(0), Ty::V256)), &[], 1),
    ];
    for (bits, code, called, more, args, notes) in all {
        let mut w = world(INTERPRETER_AT, code, Area::Program);
        w.0.parts.extend(world(MEMORY_AT, called, Area::Program).0.parts);
        w.0.bits = bits;
        let r = recover(&w, INTERPRETER_AT, &Options::default()).unwrap();
        let text = format!("{called}\n{}", print(&r.f));
        assert!(check(&r.f).is_empty(), "{:?}\n{text}", check(&r.f));
        assert!(!text.contains("undef"), "{text}");
        // a function without any effect is not called at all
        let Some(a) = r.f.calls.first().map(|c| &c.abi) else {
            assert!(called == "c3" && r.f.notes.is_empty(), "{text}");
            continue;
        };
        match more {
            Some((at, ty)) => assert!(a.rets.contains(&Part { at, ty }), "{text}"),
            None => assert!(a.rets.iter().all(|p| p.at != ecx && p.at != Spot::Vec(1)), "{text}"),
        }
        if !args.is_empty() || notes == 0 {
            assert_eq!(a.params.iter().map(|p| p.at).collect::<Vec<_>>(), args, "{text}")
        }
        assert_eq!(r.f.notes.len(), notes, "{text}")
    }
}

/// Of a function that cannot be read to its end, the rest still shows what it takes.
#[test]
fn registers_that_a_part_of_a_function_takes() {
    let all = [
        // mov rax, rcx / sub rsp, 40 / call / add rsp, 40 / ret, and jmp rax
        (Conv::Win64, "4889c84883ec28e8f4ff1f004883c428c3", "ffe0", Spot::Reg(0)),
        // mov r10, rdi / call / ret, and test r10, r10 / jne +1 / ret / int 80h
        (Conv::SysV64, "4989fae8f8ff1f00c3", "4d85d27501c3cd80", Spot::Reg(10)),
        // movsd xmm0, [esp + 4] / call / ret, and movsd [0x10000], xmm0 / int 80h
        (Conv::Cdecl, "f20f10442404e8f5ff1f00c3", "f20f110500000100cd80", Spot::Vec(0)),
    ];
    for (conv, code, called, at) in all {
        let mut w = world(INTERPRETER_AT, code, Area::Program);
        w.0.parts.extend(world(MEMORY_AT, called, Area::Program).0.parts);
        (w.0.bits, w.0.windows) = (if conv == Conv::Cdecl { 32 } else { 64 }, conv != Conv::SysV64);
        // the same if all that is said about it is that it keeps to the convention
        for abi in [None, Some(Abi { keeps: conv.keeps(), more: true, ..Abi::default() })] {
            w.1 = abi.map(|a| (MEMORY_AT, a)).into_iter().collect();
            let r = recover(&w, INTERPRETER_AT, &Options::default()).unwrap();
            let text = format!("{called}\n{}", print(&r.f));
            assert!(r.open.is_empty() && check(&r.f).is_empty(), "{:?}\n{text}", check(&r.f));
            assert!(r.f.calls[0].abi.params.iter().any(|p| p.at == at), "{text}");
            assert!(r.f.abi.params.iter().all(|p| p.at != at), "{text}")
        }
    }
}

/// The size stays what the function computes, whatever is said about the one that takes the memory.
#[test]
fn memory_on_the_stack_that_another_function_takes() {
    // push ebp / mov ebp, esp / mov eax, [ebp + 8] / and eax, 60 / call / mov eax, ebp / sub eax, esp / leave / ret
    let code = "558bec8b450883e03ce8f2ff1f008bc52bc4c9c3";
    // push ecx / lea ecx, [esp + 8] / sub ecx, eax / mov eax, esp / mov esp, ecx / mov ecx, [eax]
    // mov eax, [eax + 4] / push eax / ret
    let called = "518d4c24082bc88bc48be18b088b400450c3";
    for abi in [None, Some(Abi { keeps: Conv::Cdecl.keeps(), more: true, loose: true, ..Abi::default() })] {
        let mut w = world(INTERPRETER_AT, code, Area::Program);
        w.0.parts.extend(world(MEMORY_AT, called, Area::Program).0.parts);
        (w.0.bits, w.0.windows) = (32, true);
        w.1 = abi.map(|a| (MEMORY_AT, a)).into_iter().collect();
        let r = recover(&w, INTERPRETER_AT, &Options::default()).unwrap();
        let text = print(&r.f);
        assert!(r.open.is_empty() && check(&r.f).is_empty(), "{:?}\n{text}", r.open);
        assert!(r.f.calls.is_empty() && r.f.abi.params.len() == 1, "{text}");
        for a in [0, 13, 60, 0xffff_ffff] {
            let mut out = Around { w: &w.0, mem: FxMap::default(), does: &none };
            let Ok(Left::Ret(got)) = eval::run(&r.f, &[word(a)], &mut out, 1000) else { panic!("{text}") };
            assert_eq!(got[0][0] as u32 as u64, a & 60, "{text}")
        }
    }
}

/// What is behind the call belongs to something else then.
#[test]
fn functions_that_never_come_back() {
    // endbr64 / ud2, hlt, int 29h, a call of hlt, and int 80h
    let far = format!("e80b000000{}f4", "cc".repeat(11));
    let all = [("f30f1efa0f0b", true), ("f4", true), ("cd29", true), (&far, true), ("cd80", false)];
    for (called, never) in all {
        let mut w = world(INTERPRETER_AT, "4883ec28e8f7ff1f004883c4280fff", Area::Program);
        w.0.parts.extend(world(MEMORY_AT, called, Area::Program).0.parts);
        w.0.windows = true;
        let r = recover(&w, INTERPRETER_AT, &Options::default()).unwrap();
        assert_eq!((r.open.is_empty(), r.f.calls.len()), (never, 1), "{called}\n{}", print(&r.f))
    }
}

/// Behind the only argument is a register that hidden code saved, or an address of its own.
#[test]
fn registers_that_hidden_code_saves_are_no_arguments() {
    for code in ["50ff742408e8f6ff1f0083c408c3", "6800002000ff742408e8f2ff1f0083c408c3"] {
        let mut w = world(INTERPRETER_AT, code, Area::Hidden);
        w.0.parts.extend(world(MEMORY_AT, "cd80", Area::Program).0.parts);
        w.0.bits = 32;
        let r = recover(&w, INTERPRETER_AT, &Options::default()).unwrap();
        let text = print(&r.f);
        assert!(r.f.calls[0].abi.more && text.matches(" = store ").count() == 1, "{text}");
        assert_eq!(r.f.abi.params.iter().map(|p| p.at).collect::<Vec<_>>(), [Spot::Stack(4)], "{text}")
    }
}

/// With 32 bits a function that is not known may have arguments in ecx and edx.
#[test]
fn registers_for_a_function_that_is_not_known() {
    use Area::{Hidden, Program};
    let (stack, both) = ([Spot::Stack(4), Spot::Stack(8)], [Spot::Reg(1), Spot::Reg(2)]);
    let all: [(Area, &str, &[Spot], &[Spot], usize); 9] = [
        // mov ecx, [esp + 4] / mov edx, 7 / call [esp + 8] / ret
        (Program, "8b4c2404ba07000000ff542408c3", &stack, &both, 1),
        // mov ecx, [esp + 4] / call [esp + 8] / ret, and edx is as the caller left it
        (Program, "8b4c2404ff542408c3", &stack, &both[..1], 2),
        // the same after mov [0x10000], edx, so the function has an argument there
        (Program, "8915000001008b4c2404ff542408c3", &[both[1], stack[0], stack[1]], &both, 1),
        // jmp [esp + 4]
        (Program, "ff642404", &[both[0], both[1], stack[0]], &both, 1),
        // call [esp + 4] / call [esp + 4] / ret
        (Program, "ff542404ff542404c3", &stack[..1], &[], 1),
        // mov ecx, [esp + 4] / call a function that ends with a jump to an import / ret
        (Program, "8b4c2404e8f7ff1f00c3", &stack[..1], &both[..1], 2),
        // lea ecx, [esp + 4] / call an import / ret, which may be the address of an object
        (Hidden, "8d4c2404e8f7ff3f00c3", &[], &both[..1], 2),
        // the same with a function that cannot be read, where it may be the state of an interpreter
        (Hidden, "8d4c2404e8f7ff2400c3", &[], &[], 3),
        // mov ecx, 0x200000 / call the import / ret, and that is hidden code itself
        (Hidden, "b900002000e8f6ff3f00c3", &[], &[], 2),
    ];
    for (area, code, own, passed, notes) in all {
        let mut w = world(INTERPRETER_AT, code, area);
        // inc dword ptr [0x10000] / jmp [0x500000], the address of the import, ud2
        for (at, code) in [(MEMORY_AT, "ff0500000100ff2500005000"), (0x50_0000, "00006000"), (0x45_0000, "cd80")] {
            w.0.parts.extend(world(at, code, Program).0.parts)
        }
        w.0.bits = 32;
        let r = recover(&w, INTERPRETER_AT, &Options::default()).unwrap();
        let spots = |a: &Abi| a.params.iter().map(|p| p.at).collect::<Vec<_>>();
        let text = format!("{code}\n{}", print(&r.f));
        let mut found = spots(&r.f.abi);
        found.sort_unstable();
        assert_eq!(found, own, "{text}");
        for c in &r.f.calls {
            assert_eq!(spots(&c.abi), passed, "{text}")
        }
        assert_eq!(r.f.notes.len(), notes, "{text}")
    }
}

/// With 32 bits such a function may change ecx and edx, also if they hold its arguments.
#[test]
fn registers_after_a_function_that_is_not_known() {
    // mov ecx, [esp + 4] / mov edx, ecx / call [esp + 8] / lea eax, [ecx + edx] / ret
    let mut w = world(INTERPRETER_AT, "8b4c240489caff5424088d0411c3", Area::Program);
    w.0.bits = 32;
    let r = recover(&w, INTERPRETER_AT, &Options::default()).unwrap();
    let (text, rets) = (print(&r.f), &r.f.calls[0].abi.rets);
    assert!([1, 2].iter().all(|n| rets.iter().any(|p| p.at == Spot::Reg(*n))), "{text}");
    let sum = r.f.blocks.iter().flat_map(|b| &b.insts).find(|v| r.f.op(**v) == Op::Add).unwrap();
    assert!(r.f.args(*sum).iter().all(|v| matches!(r.f.op(*v), Op::Get(_))), "{text}")
}

/// The pointer to the byte code is in memory, and operands are the index of a register there.
#[test]
fn interpreter_with_its_state_in_memory() {
    let mut w = world(INTERPRETER_AT, POINTER, Area::Hidden);
    // lea eax, [rdi + 4 * rsi + 3] / mov [rip + 0x100000], eax / ret
    w.0.parts.extend(world(MEMORY_AT, "8d44b703890500001000c3", Area::Program).0.parts);
    let ask = |a: u32, b: u32| a.wrapping_add(b.wrapping_mul(4)).wrapping_add(3);
    let r = same(&w, INTERPRETER_AT, 40, &|_, a, b| ask(a as u32, b as u32) as u64, &|a, b| {
        let plus = |s: u32, x: u32| s.wrapping_add(x.wrapping_mul(3)).wrapping_add(1);
        let first = ask(plus(0, a), b);
        plus(plus(ask(plus(first, first), b), b), first)
    });
    assert!(!print(&r.f).contains(" = load "), "{}", print(&r.f))
}

/// A tail call has its arguments where those of the function were.
#[test]
fn a_tail_call_gets_changed_parameters() {
    let mut w = world(CALLS_AT, RESULTS, Area::Program);
    w.0.bits = 32;
    let r = recover(&w, CALLS_AT + 0x60, &Options::default()).unwrap();
    let text = print(&r.f);
    let all = &r.f.block(ENTRY).insts;
    let is = |v: &&Val| matches!(r.f.op(**v), Op::Store(_)) && r.f.op(r.f.args(**v)[0]) == Op::Stack(4);
    let v = all.iter().find(is).map(|v| r.f.op(r.f.args(*v)[1]));
    assert!(matches!(r.f.block(ENTRY).end, End::Tail(_)) && v == Some(Op::Xor), "{text}")
}

#[test]
fn rounded_address_on_the_stack() {
    let r = same(&world(0x40_0000, ROUNDED, Area::Program), 0x40_0000, 40, &none, &|a, c| {
        a.wrapping_add((a & 31).wrapping_mul(c)) ^ a.wrapping_add(c.wrapping_mul(39))
    });
    // `sub rsp, 0x68` and what a leaf function may use below that
    assert_eq!(r.f.low, -0x68 - 128, "{}", print(&r.f));
}

#[test]
fn interpreter_with_a_rolling_key() {
    let w = world(INTERPRETER_AT, INTERPRETER, Area::Hidden);
    let r = same(&w, INTERPRETER_AT, 28, &none, &|a, b| {
        let (mut x, mut n, mut sum) = (a, b & 15, 0x1234u32);
        while n != 0 {
            sum = (sum ^ x).rotate_left(5).wrapping_add(n.wrapping_mul(0x9e37));
            x = if sum & 1 != 0 { x.wrapping_add(sum) } else { x ^ 0x55aa };
            n -= 1
        }
        sum ^ x
    });
    assert!(!r.keys.is_empty() && r.hidden == r.steps);
    assert!(!print(&r.f).contains("store"), "{}", print(&r.f))
}

/// The jump at the end of a round comes from one bit that is calculated from the counter without any
/// comparison. That is no reason to write the rounds one after the other.
#[test]
fn counter_behind_a_calculated_condition() {
    let r = same(&world(INTERPRETER_AT, COUNTER, Area::Hidden), INTERPRETER_AT, 24, &none, &|a, b| {
        (0..16).fold(a, |x, i| (x ^ (5 * i)).rotate_left(3).wrapping_add(b))
    });
    assert_eq!(r.f.blocks.len(), 3, "{}", print(&r.f))
}

/// Two copies of the same code get two positions in the byte code each before it is known that the
/// position decides anything. Both have to be told apart then.
#[test]
fn positions_that_met_in_more_than_one_copy() {
    let r = same(&world(INTERPRETER_AT, POSITIONS, Area::Hidden), INTERPRETER_AT, 40, &none, &|a, b| match b {
        b if b & 16 != 0 && b & 4 != 0 => a.wrapping_add(5 + 11),
        b if b & 16 != 0 && b & 8 != 0 => a.wrapping_add(5 + 15),
        b if b & 16 != 0 => a.wrapping_add(5) ^ 7,
        b if b & 1 != 0 => a.wrapping_add(13),
        b if b & 2 != 0 => a.wrapping_add(9),
        _ => a.wrapping_add(3),
    });
    assert!(!print(&r.f).contains(" = load "), "{}", print(&r.f))
}

/// Hidden code that calls a piece of the program, and more hidden code after it.
fn hidden_and_program(hidden: &str, program: &str) -> Known {
    let mut w = world(INTERPRETER_AT, hidden, Area::Hidden);
    w.0.parts.extend(world(MEMORY_AT, program, Area::Program).0.parts);
    w
}

#[test]
fn hidden_code_goes_on_in_the_program() {
    let start = "ba050000006811f01f00e8f1ff1f000f0b4883c4108d0417c3";
    let jump = "488b442408480500100000ffe0";
    // the second piece only calls hidden code that does the rest
    let more = format!("{start}4883c408{jump}");
    for (hidden, program) in [(start, format!("f7da{jump}")), (more.as_str(), "f7dae81200e0ff".into())] {
        let mut w = hidden_and_program(hidden, &program);
        same(&w, INTERPRETER_AT, 4, &none, &|a, _| a.wrapping_sub(5));
        // a convention that was only assumed does not change that
        w.1.push((MEMORY_AT, Abi::default()));
        same(&w, INTERPRETER_AT, 4, &none, &|a, _| a.wrapping_sub(5));
    }
}

/// The piece of the program puts another address in the place of its return address.
#[test]
fn hidden_code_takes_the_return_address() {
    let hidden = "ba05000000e8f6ff1f000f0b8d0417c34883c408c3";
    let mut w = hidden_and_program(hidden, "48c704240c002000e80300e0ff");
    w.1.push((MEMORY_AT, Abi::default()));
    same(&w, INTERPRETER_AT, 4, &none, &|a, _| a.wrapping_add(5));
}

/// The return address is read in parts of different sizes and shifted before it is used.
#[test]
fn return_address_that_was_cut_into_pieces() {
    // rcx = [rsp] << 16 | 0x7c of the first 48 bits, rax = its lower half back in place, then the rest
    let low = "480fb70c2448c1e11048 83c97c 8b442402 48c1e020 4809c1 48c1e910 89c8";
    let high = "0fb74c2404 48c1e120 4809c8 0fb74c2406 48c1e130 4809c8";
    let code = format!("{low}{high} 4889c1 8d0437 488d642408 ffe1").replace(' ', "");
    same(&world(INTERPRETER_AT, &code, Area::Hidden), INTERPRETER_AT, 3, &none, &|a, b| a.wrapping_add(b));
}

/// Parts of a number are put together at the right places and at wrong ones, with gaps and twice.
#[test]
fn pieces_of_a_number() {
    let mut r = 0x9e37_79b9u64;
    let mut next = |n: u64| {
        r = r.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
        (r >> 33) % n
    };
    let mut back = 0;
    for _ in 0..400 {
        // xor eax, eax, then or, add or xor eax, (edi << up >> down) & mask for each part
        let (mut code, mut parts, mut at) = ("31c0".to_string(), vec![], 0);
        while at < 32 {
            let n = (next(3) + 1) as u32 * 8;
            let n = n.min(32 - at);
            let shift = if next(12) == 0 { next(4) as u32 * 8 } else { at };
            let mask = (u32::MAX >> (32 - n)) << if next(12) == 0 { next(4) as u32 * 8 } else { at };
            let (op, name) = [("09c8", 0), ("01c8", 1), ("31c8", 2)][next(3) as usize];
            code += &format!("89f9c1e9{shift:02x}c1e1{shift:02x}81e1{:08x}{op}", mask.swap_bytes());
            parts.push((shift, mask, name));
            at += n
        }
        let is = |a: u32, _| {
            parts.iter().fold(0u32, |s, (shift, mask, op)| {
                let v = a >> shift << shift & mask;
                [s | v, s.wrapping_add(v), s ^ v][*op]
            })
        };
        let r = same(&world(0x40_0000, &(code + "c3"), Area::Program), 0x40_0000, 40, &none, &is);
        back += (size(&r.f) == 2) as usize
    }
    assert!(back > 150, "{back} of 400 are the number itself")
}

/// The function that is called consists of hidden code too, but finds its way without the caller.
/// Only a run in which it did not come back shows something else.
#[test]
fn hidden_function_stays_a_call() {
    let mut w = hidden_and_program("e8fbff1f00ffc0c36816f01f0058480500100000ffe031c0c3", "e90300e0ff");
    let does = |to, a, _| if to == MEMORY_AT { a + 7 } else { none(to, 0, 0) };
    for seen in [None, Some(true)] {
        w.2 = seen;
        same(&w, INTERPRETER_AT, 16, &does, &|a, _| a + 8);
    }
    w.2 = Some(false);
    same(&w, INTERPRETER_AT, 2, &none, &|_, _| 1);
}

/// Hidden code jumps into the program with a code address on the stack: to a piece that removes the
/// address, and to a function that returns there.
#[test]
fn hidden_code_jumps_into_the_program() {
    // add edi, 5; call on; ret; on: jmp
    let hidden = "83c705e801000000c3e9f2ff1f00";
    let does = |to, a, _| if to == MEMORY_AT { a + 7 } else { none(to, 0, 0) };
    for (program, most, more) in [("488d64240889f8c3", 4, 5), ("8d4701c3", 16, 12)] {
        let w = hidden_and_program(hidden, program);
        same(&w, INTERPRETER_AT, most, &does, &|a, _| a.wrapping_add(more));
    }
}

/// An unknown target in hidden code may be its next piece, whatever is on the stack.
#[test]
fn only_a_run_shows_that_hidden_code_calls_a_function() {
    // push back; jmp rsi; back: add eax, 3; ret, and only jmp rsi
    for (code, more) in [("6807002000ffe683c003c3", 3), ("ffe6", 0)] {
        let mut w = hidden_and_program(code, "c3");
        for went in [vec![], vec![MEMORY_AT, INTERPRETER_AT]] {
            w.3 = went;
            assert_eq!(recover(&w, INTERPRETER_AT, &Options::default()).unwrap().open.len(), 1);
        }
        w.3 = vec![MEMORY_AT];
        same(&w, INTERPRETER_AT, 7, &|to, _, _| to, &|_, b| b.wrapping_add(more));
        (w.2, w.1) = (Some(false), vec![(MEMORY_AT, Abi::default())]);
        assert_eq!(recover(&w, INTERPRETER_AT, &Options::default()).unwrap().open.len(), 1);
    }
}

/// The state is mixed with an unknown value before the comparison, so nothing after the start of the
/// loop asks for it alone.
#[test]
fn state_that_does_not_decide_alone() {
    // test sil, 2; jz to the next instruction, which ends a piece of code
    let step = "40f6c6027400";
    let code = format!(
        "83e707ffc7b801000000{}89c231f2{step}f6c201740db8020000008d7603ffcf75b5c3b805000000ffcf75abc3",
        step.repeat(8)
    );
    let r = same(&world(0x40_0000, &code, Area::Program), 0x40_0000, 100, &none, &|a, mut b| {
        let mut state = 1;
        for _ in 0..(a & 7) + 1 {
            (state, b) = if (state ^ b) & 1 == 0 { (5, b) } else { (2, b.wrapping_add(3)) }
        }
        state
    });
    assert!(r.steps < 400, "{} steps", r.steps)
}

/// Only the lowest byte of a register is written, over and over, and the rest of it gets longer.
#[test]
fn lowest_byte_of_a_register_that_is_not_known() {
    // mov dl, 0x52; xor edx, 0xb452
    let code = format!("{}b25281f225b400000fb6c2c3", "b25281f252b40000".repeat(12));
    same(&world(0x40_0000, &code, Area::Program), 0x40_0000, 2, &none, &|_, _| 0x77);
}

/// A bit is 0 in the first round and unknown from the second one on.
#[test]
fn bit_that_is_only_known_at_first() {
    // add eax, edx & 1; mov dl, sil, for (edi & 7) + 1 rounds
    let code = "83e707ffc731c031d289d183e10101c84088f2ffcf75f2c3";
    same(&world(0x40_0000, code, Area::Program), 0x40_0000, 40, &none, &|a, b| (a & 7) * (b & 1));
}

/// Behind the call there is junk that leads into the called code again, with another stack pointer.
#[test]
fn called_code_that_never_returns_behind_the_call() {
    let code = "415149b977be26d9a5fc98459c664181f98ae3e814000000534180f9f94c89cb0f85daffdfff72020f0b909078ea9dc3";
    let mut w = world(MEMORY_AT, code, Area::Program);
    w.0.parts.extend(world(INTERPRETER_AT, "5b4883c4089d41598d047f31f0c3", Area::Hidden).0.parts);
    same(&w, MEMORY_AT, 10, &none, &|a, b| a.wrapping_mul(3) ^ b);
}

#[test]
fn counters_that_feed_each_other() {
    let w = world(ENDLESS_AT, ENDLESS, Area::Program);
    // the condition with both of them is never true
    same(&w, ENDLESS_AT, 70, &none, &|a, c| {
        let step = |s: u32, i: u32| match s.wrapping_mul(31) {
            s if s & 4 != 0 => s ^ i,
            s => s,
        };
        (0..=a & 0x3ff).fold(c, step).wrapping_add(a & 0x3ff)
    });
}

/// The pointer comes back to the same place, but this only follows from two equal conditions.
#[test]
fn stack_pointer_of_an_interpreter() {
    let w = world(ENDLESS_AT, ENDLESS, Area::Program);
    same(&w, ENDLESS_AT + DOWN, 60, &none, &|a, c| {
        (1..=a & 15).rev().fold(c, |s, n| s.wrapping_mul(34).wrapping_add((s.wrapping_add(n) & 1) * n))
    });
}

#[test]
fn counter_whose_register_a_jump_borrows() {
    let w = world(SMALL_AT, BORROWED, Area::Program);
    let is = |a: u32, _| (0..(a & 15).max(1)).fold(0u32, |s, n| s.wrapping_mul(3).wrapping_add(n));
    same(&w, SMALL_AT, 25, &none, &is);
}

/// Two ways check an index of their own before they meet at the jump.
#[test]
fn index_that_is_checked_before_ways_meet() {
    let w = world(SMALL_AT, WAYS, Area::Program);
    let is = |a: u32, c: u32| {
        let (i, n) = if c & 1 == 1 { (a.wrapping_sub(1) as u8, 10u32) } else { ((a << 1) as u8, 20) };
        match i {
            0 => n + 1,
            1 => n * 4,
            2 => n.wrapping_neg(),
            3 => n * 3,
            _ => 77,
        }
    };
    same(&w, SMALL_AT, 50, &none, &is);
}

#[test]
fn index_that_is_read_twice() {
    let w = world(SMALL_AT, WAYS, Area::Program);
    let r = recover(&w, SMALL_AT + TWICE, &Options::default()).unwrap();
    assert!(r.open.is_empty(), "{:?}\n{}", r.open, print(&r.f));
    assert!(r.f.notes.iter().any(|n| n.contains("is read twice")), "{:?}", r.f.notes)
}

#[test]
fn a_target_that_is_not_known_has_a_reason() {
    // push rbx; lea rax, [rsp-40h]; jmp rax
    let w = world(SMALL_AT, "53488d4424c0ffe0", Area::Program);
    let r = recover(&w, SMALL_AT, &Options::default()).unwrap();
    let why: Vec<&str> = r.open.iter().map(|x| &x.why[..]).collect();
    assert_eq!(why, ["the target depends on the stack pointer at the start - 0x48"])
}

#[test]
fn stack_taken_in_a_loop() {
    let w = world(ENDLESS_AT, ENDLESS, Area::Program);
    let r = recover(&w, ENDLESS_AT + TAKES, &Options::default()).unwrap();
    assert!(r.open.iter().any(|x| x.why.contains("a loop still takes")), "{:?}\n{}", r.open, print(&r.f));
}

#[test]
fn saved_registers_at_an_open_end() {
    let w = world(SMALL_AT, SAVED, Area::Program);
    let o = Options { stop: vec![SMALL_AT + STOP], ..Options::default() };
    let r = recover(&w, SMALL_AT, &o).unwrap();
    let mut out = Around { w: &w.0, mem: FxMap::default(), does: &none };
    let args: Vec<W> = r.f.abi.params.iter().map(|_| from_bytes(&[0xa5; 8])).collect();
    let left = eval::run(&r.f, &args, &mut out, 1000);
    assert!(matches!(left, Ok(Left::Lost(a, _)) if a == SMALL_AT + STOP), "{left:?}");
    // the original code takes `rbx` back from there
    assert!((STACK - 8..STACK).all(|a| out.mem.get(&a) == Some(&0xa5)), "{}", print(&r.f));
}

#[test]
fn return_addresses_of_inner_calls() {
    let w = world(SMALL_AT, INNER, Area::Program);
    let r = same(&w, SMALL_AT, 20, &|_, _, c| c + 3, &|a, c| c.wrapping_add(3).wrapping_add(a));
    assert!(r.f.notes.iter().any(|n| n.contains("during the calls at 0x100013")), "{:?}", r.f.notes);
    // the function receives a pointer to the slot, it may be hidden code, or it is no call
    for at in [GIVEN, VALUE, TABLE] {
        let r = recover(&w, SMALL_AT + at, &Options::default()).unwrap();
        assert!(!r.open.is_empty(), "{}", print(&r.f))
    }
}

#[test]
fn index_far_from_the_stack() {
    let w = world(0x40_0000, "8b843cc840519ec3", Area::Program);
    assert!(recover(&w, 0x40_0000, &Options::default()).unwrap().open.is_empty())
}

const CALLS: &str = "56ff74240cff74240ce812000000ff74241450e80800000083c4105ec39090908b44240403442408c3";

/// Calls through 0x700000 and 0x700004 with 32 bits.
const CLEANS: &str = "\
    ff742404a100007000ffd0c3ccff742404a100007000ffd083c404c3cc83ec0889e050ff742410a100007000ffd083c408c3\
    ccff742404a100007000ffd050a104007000ffd0c3cc5589e556578b7d086a0757a100007000ffd089c650a104007000ffd0\
    83c40401f08d65f85f5e5dc3cc5383ec088b5c2410891c24c744240409000000ff1500007000528d0403bb03000000528904\
    24ff150400700083c4085bc3cca100007000ffe0cc908b44240440c20400";

const RESULTS: &str = "\
    e83b0000008bc8e83c000000c3cccccce82b000000e832000000c3cccccccccc4883ec28e827000000e82a0000004883c428\
    c3cccccccccccccccccccccccccc8d4101c3cccccccc8d0449c38d0480c3f20f58c0c3ccccccf20f59c0c3cccccc8b442408\
    83f0058b54240489442404ffe2cccccccccccccccccccccccccccccce80b000000b108e80c000000c3cccccc8d410133c9c3\
    ccccd3e0c3cccccccccc33d28b442404e81500000083f86472f6c3cccccccccccccccccccccccccccccc03c28bd040c3\
";

const POINTER: &str = "\
    4883ec4848897c24104889742418488d05b7000000488944243848c744244000000000488b4424380fb60848ffc0488944243883\
    f903777f488d157d00000048630c8a4801d1ffe1488b4424380fb60848ffc04889442438488b44cc10488d4440014801442440eb\
    ba488b4424380fb60848ffc04889442438488b442440488944cc10eb9e8b7c2440488b4424380fb60848ffc048894424388b74cc\
    10e85eff1f0089c04889442440e975ffffff8b4424404883c448c30f0b0f1f008cffffffadfffffff2ffffffc9ffffff00000301\
    0100000003010001000002\
";

const SMALL: &str = "\
    31c085ff741431c989ca0fafd1f6c201740201d0ffc139f975eec3909090909083ff05772789f9488d154a01000048630c8a4801\
    d1ffe18d4607c36bc60dc389f03534120000c389f0f7d0c3b877000000c3909090909090909090909090909055534883ec18c744\
    24081033ab51897c240c31db8b442408350df0ad1b3d1dc3064a741b83f811742583f822743883f833744c83f844746083f85574\
    6c0f0bbb01000000c74424081cf0ad1bebc6837c240c01b82ff0ad1bba58f0ad1b0f46c289442408ebaeffc38b44240c83e001f7\
    d883e0773549f0ad1b89442408eb958b44240c8d4440018944240cc74424081cf0ad1be97cffffffd16c240cc74424081cf0ad1b\
    e96bffffff89d84883c4185b5dc390909090909090909090909090905389fb488d050f00000050488d055e0000004883e840ffe0\
    e88d3c18e80f00000089c789de5bff3524000000c39090908d44bf03c390909090909090909090908d043783f055c39090909090\
    909090906001100000000000bffeffffc3feffffc7feffffcffeffffc3feffffbffeffff\
";

const NUMBERS: &str = "\
    83ce01897c24f8897424f4db4424f8db4424f4def9d97c24fe0fb74424fe80cc0c66894424fcd96c24fcdb5c24f8d96c24fe8b44\
    24f8c3ccccccccccccccccccdb01db4104d97c24fe0fb74424fe80cc0466894424fcd96c24fcdef9d96c24fedd19c3cccccccccc\
    cccccccccccccccccccccccccccccccccccccccccccccccc4883ec18e817000000d8c0db5c24088b4424084883c418c3cccccccc\
    cccccccc897c24f8db4424f8c3cccccccccccccccccccccccccccccccccccccccccccccc62f27d487cc7c5f892ce62f17548efc9\
    62f17e487f4c24ff62f17e497f4424ff62e17dc9fec862e17d087ec8034424c4c3\
";

const MEMORY: &str = "\
    554889e540f6c601751c89f283e23e8d42054889e183c21483e2f04829d14889ccc60101eb1789fa83e21f8d42034889e183c212\
    83e2f04829d14889cc89c231c06666666666662e0f1f8400000000004088340148ffc04000fe4839c275f1b8070000006666662e\
    0f1f84000000000089c6c1e60529c60fb64411ff01f048ffca75ed4889ec5dc30f1f84000000000089f083e7070f848e00000055\
    4889e589f931d2666666662e0f1f8400000000004889e64189c14183e13f418d79014989e04183c1104183e1f04d29c84c89c441\
    89c14531d266662e0f1f84000000000047880c1049ffc24100d14c39d775f14531c966666666662e0f1f8400000000004189c241\
    c1e2054101c2430fb604084431d049ffc14c39cf75e64889f448ffc24839ca758b4889ec5dc3660f1f440000554889e54883e4c0\
    4883ec4031c089f9890c8448ffc001f14883f80475f283e7038b04bc4889ec5dc30f1f8000000000554889e54883e4e04881ecc0\
    00000031c089f9666666662e0f1f840000000000890c8448ffc001f14883f82875f283e71f8b04bc3384249c0000004889ec5dc3\
";

const ROUNDED: &str = "\
    4883ec68488d4c24bf4883e1c031c089fa6666666666662e0f1f84000000000089148148ffc001f24883f82875f283e71f8b04b9\
    33819c0000004883c468c3\
";

const INNER: &str = "\
    5389fb488d056b000000504883ec10488d3c24e85f00000001d84883c410c3905389fb488d054b000000504883ec10488d7c\
    2410e83e00000001d84883c410c35389fb488d052b000000504883ec10488d3c24ffd201d84883c410c30f1f400053488d05\
    0d0000005089f9488d150e000000ff24ca5bc389378d4603c30f1f0080001000000000008000100000000000\
";

/// Hidden code leaves addresses of its own stack in a table there, takes one of them out with an
/// index, or takes one out after something else may have been written there, and writes to it.
#[test]
fn address_that_hidden_code_leaves_in_memory() {
    let w = world(SMALL_AT, HELD, Area::Hidden);
    let is = |a: u32, _| if matches!(a & 3, 0 | 3) { 76 } else { 57 };
    same(&w, SMALL_AT, 30, &none, &is);
    let is = |a: u32, _| if a & 3 == 0 { 57 } else { 76 };
    same(&w, SMALL_AT + LEFT, 30, &none, &is);
}

/// A loop gives the address of a variable away, and the block at its head does not use the variable.
/// What it holds after the call is only in memory then.
#[test]
fn variable_that_is_given_away_in_a_loop() {
    for area in [Area::Program, Area::Hidden] {
        let w = world(SMALL_AT, AFTER, area);
        let r = same(&w, SMALL_AT, 40, &|_, _, _| 0, &|a, b| a.wrapping_add(5 * (b & 7)));
        assert!(r.f.notes.is_empty(), "{:?}", r.f.notes)
    }
}

/// A counter that starts at a constant is known in the first rounds only. The copies of these rounds are
/// the same as those of all later ones.
#[test]
fn inner_loop_that_starts_with_the_outer_counter() {
    let is = |a: u32, mut x: u32| {
        for i in 0..a.min(15) {
            for j in i + 1..a.min(15) {
                x = (x ^ if (x as i32) < j as i32 { i * 9 } else { 0 }).wrapping_add(j)
            }
        }
        x
    };
    same(&world(SMALL_AT, TRIANGLE, Area::Program), SMALL_AT, 80, &none, &is);
}

/// One way stores an address as a whole and the other one in two halves. It is the same address.
#[test]
fn the_same_value_in_different_parts() {
    for area in [Area::Program, Area::Hidden] {
        let w = world(SMALL_AT, HALVES, area);
        same(&w, SMALL_AT, 8, &none, &|a, b| a.wrapping_add(b.wrapping_mul(2)));
    }
}

/// Two places get the same value on both ways, but only one way knows it as a constant.
#[test]
fn a_value_that_one_way_knows_from_its_condition() {
    for area in [Area::Program, Area::Hidden] {
        let w = world(SMALL_AT, ONLY_HERE, area);
        same(&w, SMALL_AT, 24, &none, &|a, b| a.wrapping_add(b).wrapping_mul(2));
    }
}

/// Two addresses of the own stack are stored as one vector, and a loop decides which
/// one is taken out again.
#[test]
fn addresses_that_share_a_vector() {
    for area in [Area::Program, Area::Hidden] {
        let w = world(SMALL_AT, PAIR, area);
        same(&w, SMALL_AT, 40, &none, &|a, _| if a.count_ones() & 1 == 0 { 76 } else { 57 });
    }
}

const WAYS: &str = "\
    488d1569000000f7c601000000740e8d47ff3c03771fb90a000000eb0c8d043f3c037711b9140000000fb6c0486304824801d0ff\
    e0b84d000000c30f1f44000089f9833f0377ee8b07488d1520000000486304824801d0ffe08d4101c38d048d00000000c389c8f7\
    d8c38d0449c36690e9ffffffedfffffff5fffffffaffffff\
";

const BORROWED: &str = "83e70f31c031c98d044001c851488d0d4a000000488d49c048870c24c3ccffc139f972e3c3";

const SAVED: &str = "534883ec2089f883e00789348485f675098b04844883c4205bc3b8010000004883c4205bc3";

const ENDLESS: &str = "\
    4189f84181e0ff03000089f031c941b9010000006bc01fa904000000740231c889ca410fafd1f6c20175104439c173154489\
    ca448d490289d1ebd905674523014101c1ebe601c8c30f1f8400000000004881ec080100004c8d84240001000089f983e10f\
    89f085c974318d140883e2014983e80441890085d274074983e8044189086bc0214103004983c004f7da74074103004983c0\
    04ffc9ebcb4881c408010000c366662e0f1f8400000000006690554889e531c9ba1000000031c04829d4890c240304244883\
    c210ffc139f972edc9c3\
";

const INTERPRETER: &str = "\
    897c24e0897424e440b7714531c048b8400320000000000048bac80220000000000031f64489c14589c0458a0c004130f94180f9\
    0e0f8784020000448d4101400fb6ff8d3cbf4400cf4080c73b450fb6c942ff24ca448d4eff428a4c8cb883c6fed344b4b84489ce\
    ebba83c1024589c0440fb6cf41323c00478d0c894100f94180c13bffce448b44b4b84080e703400fb6ff448944bce8e9c2010000\
    8d4eff448b4c8cb883c6fe44294cb4b889cee971ffffff8d4eff448b4c8cb883c6fe44314cb4b889cee95affffff8d4eff83c6fe\
    448b4cb4b8440faf4c8cb844894cb4b889cee93dffffff8d4eff8b4c8cb84189f142894c8cb8ffc6e927ffffff448d59024589c0\
    440fb6d74189f945320c00438d3c924400cf400fb6ff448d573b4532140383c1038d3cbf4400d74080c762ffce837cb4b8004189\
    c80f85e5feffff410fb6c9450fb6c241c1e0084109c86bf9354080c771e9cafeffff448d49024589c0440fb6d741323c00478d04\
    924100f8450fb6c0458d503b400fb6ff448d590345321401478d04804500d04180c062450fb6c0450fb6ca41c1e1084109f98d79\
    04458a14034530c2478d04804500d0450fb6c0458d583b450fb6d241c1e2104509ca83c10544321c07438d3c804400df4080c762\
    450fb6c341c1e0184509d04189f1ffc64689448cb84189c8e933feffff4589c0440fb6cf41323c0083c102478d0c894100f94180\
    c13b4080e701400fb6ff8b7cbce0eb3c8d4eff448b4c8cb883c6fe44214cb4b889cee9f5fdffff4589c0440fb6cf41323c0083c1\
    02478d0c894100f94180c13b4080e703400fb6ff8b7cbce84189f0ffc642897c84b84189c84489cfe9bbfdffff8d4eff448b4c8c\
    b883c6fe44014cb4b889cee9a4fdffff4589c0440fb6cf41323c0083c102400fb6ff478d04894101f84180c03b44320401450fb6\
    c041c1e0084109f86bff354080c771e96cfdffffffce8b44b4b8c30f0bcccccccccccccc55002000000000002f02200000000000\
    ca002000000000005a01200000000000b300200000000000b802200000000000fd00200000000000f101200000000000e7002000\
    0000000069022000000000009c0020000000000024002000000000006a0020000000000080022000000000001802200000000000\
    7677820d7bafa16752d56421384ab08932eddc8be8c24bf26848afe6694590cb109313962d0f7fa265343f778bedd37857eee3ab\
    666556e2a26b52d56a3b3fc208226351cc364dc12023e780d76326fab139ac972a29003635c018a47486d66f663952f13959f4ef\
    f81bbbde9511\
";

const PAIR: &str = "\
    4883ec48c744240805000000c744241006000000488d442408488d4c241066480f6ec066480f6ec9660f6cc10f1144242031d285\
    ff740a83f2018d47ff21c7ebf2488b4cd420c701070000006b4424080a034424104883c448c3\
";

const COUNTER: &str = "\
    89f831c931c8c1c00301f083c10589ca83ea504189d041f7d84109d041c1e81f4c8d0d040000004151c3cc4c8d0d0600000043ff\
    24c1c390360020000000000004002000000000009090909090909090\
";

const POSITIONS: &str = "\
    89f8f7c610000000751e488d1577000000f7c601000000754048ffc2f7c602000000753583c003c383c005488d1558000000f7c6\
    04000000751f48ffc2f7c608000000751483f007c383c009c383c00bc383c00dc383c00fc30fb60a4c8d050500000041ff24c890\
    4900200000000000550020000000000051002000000000004d0020000000000002000301\
";

const AFTER: &str = "\
    4883ec3848895c2408897c243089f383e30785db74178344243005488d7c243089deb800006000ffd0ffcbebe58b442430488b5c\
    24084883c438c3\
";

const TRIANGLE: &str = "\
    89f083ff0fb90f0000000f42cf85ff0f849d0000008d51fe31f631ffeb0f66904401c8ffc839cf0f84850000004189fb418d7b01\
    39cf73ed478d04db4589d94129c941f6c10175284439d84589c2440f4fd64131c24101fa458d4b024489d04439da7531ebbf662e\
    0f1f8400000000004189f94189c24439da751aeba80f1f004431d84589ca4183c1024101c241ffc24439c9748b31c04589c34539\
    ca7c034531db4531d34501cb4539cb7fd34489c0ebcec3\
";

const HALVES: &str = "\
    4883ec18488d051f000000f7c70100000074074889442408eb0c8944240848c1e8208944240cff6424088d04774883c418c3\
";

const ONLY_HERE: &str = "\
    4883ec1889f883f805750f48c70424050000004889442408eb138904248944240848c1e820894424048944240c488b0424480344\
    24088d04704883c418c3\
";

const HELD: &str = "\
    4883ec4883e703c744240805000000c744241006000000488d442420488d4c2408488d54241048894c2420488954242848895424\
    3048894c2438488b0cf8c701070000006b4424080a034424104883c448c366662e0f1f84000000000066662e0f1f840000000000\
    66662e0f1f84000000000066662e0f1f84000000000066904883ec4883e703c744240805000000c744241006000000488d442420\
    488d4c2408488d54241048894c2420488914f8488b4c2420c701070000006b4424080a034424104883c448c3\
";

/// Two functions behind each other, and only the first one leaves a number.
#[test]
fn a_number_belongs_to_the_first_call_that_may_have_left_it() {
    let number = Part { at: Spot::St(0), ty: Ty::F80 };
    let odd = format!("cd80{}", "90".repeat(14));
    let plain = format!("31c0c3{}", "90".repeat(13));
    let (first, second, own) = (CALLS_AT, CALLS_AT + 0x10, CALLS_AT + 0x20);
    // call the first / fst qword [0x10000] / call the second / ret, and the same without the store
    let (store, none) = ("e8dbffffffdd1500000100e8e0ffffffc3", "e8dbffffffe8e6ffffffc3");
    for (two, code, clear) in [(&plain, store, true), (&plain, none, true), (&odd, store, false)] {
        let mut w = world(CALLS_AT, &format!("{odd}{two}{code}"), Area::Program);
        w.0.bits = 32;
        w.1.push((own, Abi { rets: vec![number], keeps: Conv::Cdecl.keeps(), ..Abi::default() }));
        let r = recover(&w, own, &Options::default()).unwrap();
        let text = print(&r.f);
        let gives = |to| r.f.calls.iter().any(|c| c.to == To::Code(to) && c.abi.rets.contains(&number));
        assert!(gives(first) && !gives(second) && r.f.abi.rets == [number], "{text}");
        // a second one that cannot be read may also have taken the number
        assert_eq!((r.open.is_empty(), text.contains("undef")), (clear, !clear), "{text}")
    }
}

const TABLES_AT: u64 = 0x7fff_fed5;
const MEANS_AT: u64 = 0x7e_0000;
const WAYS_AT: u64 = 0x7f_0000;

/// Machine code that calculates with a table instead of the operation itself. Every step takes some
/// bits of both arguments from the lowest on, looks them up in a row, puts bits of the result together
/// and goes on in the row that the entry names. A meaning has several rows with random numbers.
struct Tabled {
    /// Bits in one step.
    n: u32,
    states: u64,
    /// The next state and the bits of the result, from the state and the bits of the arguments.
    next: fn(u64, u64, u64, u32) -> (u64, u64),
    /// Leaves with this value for the last state instead of the result.
    end: Option<fn(u64) -> u8>,
}

impl Tabled {
    fn world(&self, tail: &[u8]) -> Known {
        // the larger the steps, the fewer rows keep the test short
        let rows = 64 >> self.n.max(1);
        let (n, one) = (self.n, (1u8 << self.n) - 1);
        let meaning = |row: u64| (row * 13 + 7) % rows % self.states;
        let mut seed = 7u64;
        let mut dice = |most: usize| {
            seed = seed.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
            (seed >> 33) as usize % most
        };
        let mut table = vec![];
        for i in 0..rows << (2 * n) {
            let (state, out) = (self.next)(meaning(i >> (2 * n)), i >> n & one as u64, i & one as u64, n);
            let same: Vec<u64> = (0..rows).filter(|r| meaning(*r) == state).collect();
            table.extend(((same[dice(same.len())] << n | out) as u16).to_le_bytes())
        }
        let first = (0..rows).find(|r| meaning(*r) == 0).unwrap() as u8;
        // xor eax, eax / mov ecx, first
        let mut code = vec![0x31, 0xc0, 0xb9, first, 0, 0, 0];
        for at in (0..32).step_by(n as usize) {
            let (n, at, two) = (n as u8, at as u8, 2 * n as u8);
            // mov edx, edi / shr edx, at / and edx, one / shl edx, n
            code.extend([0x89, 0xfa, 0xc1, 0xea, at, 0x83, 0xe2, one, 0xc1, 0xe2, n]);
            // mov r8d, esi / shr r8d, at / and r8d, one / or edx, r8d
            code.extend([0x41, 0x89, 0xf0, 0x41, 0xc1, 0xe8, at, 0x41, 0x83, 0xe0, one, 0x44, 0x09, 0xc2]);
            // shl ecx, 2 * n / or ecx, edx / movzx ecx, word [rcx * 2 + table]
            code.extend([0xc1, 0xe1, two, 0x09, 0xd1, 0x0f, 0xb7, 0x0c, 0x4d]);
            code.extend((TABLES_AT as u32).to_le_bytes());
            // mov edx, ecx / and edx, one / shl edx, at / or eax, edx / shr ecx, n
            code.extend([0x89, 0xca, 0x83, 0xe2, one, 0xc1, 0xe2, at, 0x09, 0xd0, 0xc1, 0xe9, n])
        }
        let mut parts = vec![(TABLES_AT, table, Area::Program, true)];
        if let Some(end) = self.end {
            // movzx eax, byte [rcx + means]
            code.extend([0x0f, 0xb6, 0x81]);
            code.extend((MEANS_AT as u32).to_le_bytes());
            parts.push((MEANS_AT, (0..rows).map(|r| end(meaning(r))).collect(), Area::Program, true))
        }
        code.extend(tail);
        parts.push((SMALL_AT, code, Area::Program, true));
        // lea eax, [rdi + 1] / ret and lea eax, [rsi + 2] / ret
        let ways = [0x8d, 0x47, 1, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0x8d, 0x46, 2, 0xc3];
        parts.push((WAYS_AT, ways.to_vec(), Area::Program, true));
        parts.push((WAYS_AT + 0x100, [WAYS_AT, WAYS_AT + 8].map(u64::to_le_bytes).concat(), Area::Program, true));
        Known(Plain { bits: 64, windows: false, parts }, vec![], None, vec![])
    }
}

const RET: &[u8] = &[0xc3];

#[test]
fn operations_that_a_table_hides() {
    type Next = fn(u64, u64, u64, u32) -> (u64, u64);
    let all: [(u64, Next, fn(u32, u32) -> u32, usize); 5] = [
        (2, |c, a, b, n| ((a + b + c) >> n, (a + b + c) & ((1 << n) - 1)), |a, b| a.wrapping_add(b), 4),
        (2, |c, a, b, n| ((a < b + c) as u64, a.wrapping_sub(b + c) & ((1 << n) - 1)), |a, b| a.wrapping_sub(b), 4),
        (3, |c, a, b, _| ((c + a) % 3, a & b), |a, b| a & b, 4),
        (1, |_, a, b, _| (0, a ^ b), |a, b| a ^ b, 4),
        (4, |c, a, b, n| ((c + b) % 4, !(a | b) & ((1 << n) - 1)), |a, b| !(a | b), 5),
    ];
    for n in [1, 2, 4] {
        for (states, next, is, most) in all {
            let w = Tabled { n, states, next, end: None }.world(RET);
            let r = same(&w, SMALL_AT, most, &none, &is);
            assert!(!print(&r.f).contains("load"), "{n} {}", print(&r.f))
        }
    }
}

const LESS: fn(u64, u64, u64, u32) -> (u64, u64) = |c, a, b, _| (if a == b { c } else { (a < b) as u64 }, 0);
const DIFFER: fn(u64, u64, u64, u32) -> (u64, u64) = |c, a, b, _| (c | (a != b) as u64, 0);

#[test]
fn conditions_that_a_table_hides() {
    for n in [1, 2, 4] {
        let w = Tabled { n, states: 2, next: LESS, end: Some(|s| s as u8 * 3 + 4) }.world(RET);
        same(&w, SMALL_AT, 6, &none, &|a, b| if a < b { 7 } else { 4 });
        // jmp [rax * 8 + ways]
        let mut jump = vec![0xff, 0x24, 0xc5];
        jump.extend((WAYS_AT as u32 + 0x100).to_le_bytes());
        let w = Tabled { n, states: 2, next: DIFFER, end: Some(|s| s as u8) }.world(&jump);
        same(&w, SMALL_AT, 11, &none, &|a, b| if a == b { a.wrapping_add(1) } else { b.wrapping_add(2) });
    }
}

#[test]
fn a_table_whose_address_is_turned_around() {
    // mov eax, edi / and eax, 15 / neg eax / sub eax, 5 / neg rax
    let mut code = vec![0x89, 0xf8, 0x83, 0xe0, 15, 0xf7, 0xd8, 0x83, 0xe8, 5, 0x48, 0xf7, 0xd8];
    // mov rcx, table + 2^32 - 5 / movzx eax, byte [rax + rcx] / ret
    code.extend([0x48, 0xb9]);
    code.extend((TABLES_AT + (1 << 32) - 5).to_le_bytes());
    code.extend([0x0f, 0xb6, 4, 8, 0xc3]);
    let table = (0..16u8).map(|i| i ^ 9).collect();
    let parts = vec![(SMALL_AT, code, Area::Program, true), (TABLES_AT, table, Area::Program, true)];
    let w = Known(Plain { bits: 64, windows: false, parts }, vec![], None, vec![]);
    let r = same(&w, SMALL_AT, 6, &none, &|a, _| a & 15 ^ 9);
    assert!(!print(&r.f).contains("load"), "{}", print(&r.f))
}

#[test]
fn a_division_whose_upper_half_is_found_out_later() {
    let zero = 0x7e_0000u32.to_le_bytes();
    for (short, signed, minus) in [(false, false, 0), (true, false, 0), (false, true, 0), (false, true, u32::MAX)] {
        // mov eax, edi / shr eax, 1, and not eax for a negative number / mov ecx, 1000
        let mut code = vec![0x89, 0xf8, 0xd1, 0xe8];
        if minus != 0 {
            code.extend([0xf7, 0xd0])
        }
        code.extend([0xb9, 0xe8, 3, 0, 0]);
        // mov edx, [zero] / div ecx or idiv ecx / lea eax, [rdx + rax * 8] / ret
        code.extend([0x8b, 0x14, 0x25]);
        code.extend(zero);
        if short {
            code.push(0x66)
        }
        code.extend([0xf7, if signed { 0xf9 } else { 0xf1 }, 0x8d, 4, 0xc2, 0xc3]);
        let memory = minus.to_le_bytes().to_vec();
        let parts = vec![(SMALL_AT, code, Area::Program, true), (0x7e_0000, memory, Area::Program, true)];
        let w = Known(Plain { bits: 64, windows: false, parts }, vec![], None, vec![]);
        let is = |a: u32, _| {
            let x = if minus != 0 { !(a >> 1) as i32 } else { (a >> 1) as i32 };
            let (above, x) = if short { (x & !0xffff, x & 0xffff) } else { (0, x) };
            (x % 1000 + (above + x / 1000) * 8) as u32
        };
        let r = same(&w, SMALL_AT, 20, &none, &is);
        assert!(!print(&r.f).contains("native"), "{}", print(&r.f))
    }
}

/// xor esi, esi / div esi / ret, and mov eax, 80000000h / cdq / mov esi, -1 / idiv esi / ret
#[test]
fn a_division_that_certainly_faults_brings_its_own_operands() {
    for (code, given) in [("31f6f7f6c3", vec![0]), ("b80000008099befffffffff7fec3", vec![1, 0, 1])] {
        let r = recover(&world(SMALL_AT, code, Area::Program), SMALL_AT, &Options::default()).unwrap();
        faults(&r, &given)
    }
}

fn faults(r: &Recovered, given: &[u64]) {
    let text = print(&r.f);
    let n = r.f.natives.last().unwrap_or_else(|| panic!("{text}"));
    assert!(n.code == [0xf7, 0xf1] && n.effects.stops, "{text}");
    let args: Vec<Option<u64>> = n.args.iter().map(|a| r.f.con(*a)).collect();
    assert_eq!(args, given.iter().copied().map(Some).collect::<Vec<_>>(), "{text}")
}

/// mov eax, edi / (xor edx, edx) / mov ecx, [zero] / div ecx / ret
#[test]
fn a_division_by_zero_is_found_out_later() {
    for start in [&[0x89, 0xf8][..], &[0x89, 0xf8, 0x31, 0xd2]] {
        let mut code = start.to_vec();
        code.extend([0x8b, 0x0c, 0x25, 0, 0, 0x7e, 0, 0xf7, 0xf1, 0xc3]);
        let parts = vec![(SMALL_AT, code, Area::Program, true), (0x7e_0000, vec![0; 4], Area::Program, true)];
        let w = Known(Plain { bits: 64, windows: false, parts }, vec![], None, vec![]);
        faults(&recover(&w, SMALL_AT, &Options::default()).unwrap(), &[0])
    }
}

/// The stack gets lower in a loop, and many registers start as an address on it and become a number.
#[test]
fn only_what_relied_on_a_wrong_place_is_followed_again() {
    let steps = |n: usize| {
        // push rbp / mov rbp, rsp / mov ecx, edi / and ecx, 7 / add ecx, 1
        let mut code = vec![0x55, 0x48, 0x89, 0xe5, 0x89, 0xf9, 0x83, 0xe1, 7, 0x83, 0xc1, 1];
        // mov rdx, rsp, a loop with sub rdx, 16, and mov rsp, rdx
        code.extend([0x48, 0x89, 0xe2, 0x48, 0x83, 0xea, 16, 0xff, 0xc9, 0x75, 0xf8, 0x48, 0x89, 0xd4]);
        for _ in 0..n {
            // lea rax, [rbp - 8] / mov ecx, esi / and ecx, 3, and a loop with mov eax, 5
            code.extend([0x48, 0x8d, 0x45, 0xf8, 0x89, 0xf1, 0x83, 0xe1, 3]);
            code.extend([0xb8, 5, 0, 0, 0, 0xff, 0xc9, 0x7f, 0xf7]);
        }
        // mov rsp, rbp / pop rbp / mov eax, edi / ret
        code.extend([0x48, 0x89, 0xec, 0x5d, 0x89, 0xf8, 0xc3]);
        let parts = vec![(SMALL_AT, code, Area::Program, true)];
        let w = Known(Plain { bits: 64, windows: false, parts }, vec![], None, vec![]);
        recover(&w, SMALL_AT, &Options::default()).unwrap().steps
    };
    let (few, many) = (steps(8), steps(64));
    assert!(many < few * 12, "{few} instructions became {many}")
}

/// A comparison with something from a table, whose flag goes into another lookup behind a branch that
/// keeps it. Only entries where the flag fits to the other bits have the number of their row.
#[test]
fn a_flag_of_a_table_that_is_read_later() {
    let lookup = |code: &mut Vec<u8>, at: u64| {
        // movzx eax, byte [rax + at]
        code.extend([0x0f, 0xb6, 0x80]);
        code.extend((at as u32).to_le_bytes())
    };
    // mov eax, edi / and eax, 15
    let mut code = vec![0x89, 0xf8, 0x83, 0xe0, 15];
    lookup(&mut code, TABLES_AT);
    // cmp eax, 3 / mov ecx, esi / jrcxz over a mov ecx, 7 / setb al / movzx eax, al / shl eax, 4
    code.extend([
        0x83, 0xf8, 3, 0x89, 0xf1, 0xe3, 5, 0xb9, 7, 0, 0, 0, 0x0f, 0x92, 0xc0, 0x0f, 0xb6, 0xc0, 0xc1, 0xe0, 4,
    ]);
    // mov edx, edi / and edx, 15 / or eax, edx, and behind the lookup lea eax, [rax + rcx * 2] / ret
    code.extend([0x89, 0xfa, 0x83, 0xe2, 15, 0x09, 0xd0]);
    lookup(&mut code, TABLES_AT + 16);
    code.extend([0x8d, 4, 0x48, 0xc3]);
    let mut table = vec![9, 14, 5, 6, 10, 2, 3, 12, 15, 0, 4, 13, 7, 11, 1, 8];
    let first = table.clone();
    let fits = |i: u8| (i >> 4 == 1) == (first[i as usize & 15] < 3);
    table.extend((0..32).map(|i| if fits(i) { i & 15 } else { 0x70 - i }));
    let parts = vec![(SMALL_AT, code, Area::Program, true), (TABLES_AT, table, Area::Program, true)];
    let w = Known(Plain { bits: 64, windows: false, parts }, vec![], None, vec![]);
    let r = same(&w, SMALL_AT, 14, &none, &|a, b| (a & 15) + if b == 0 { 0 } else { 14 });
    assert!(!print(&r.f).contains("load"), "{}", print(&r.f))
}

/// Adds a constant to edi, from the nibble `first` on through tables. The carry comes in ecx and what
/// is below in r8d, where the result goes too.
fn add_through_tables(code: &mut Vec<u8>, table: &mut Vec<u8>, first: u8, k: u32) {
    for i in first..8 {
        // mov eax, edi / shr eax, 4 * i / and eax, 15 / shl ecx, 4 / or eax, ecx
        code.extend([0x89, 0xf8, 0xc1, 0xe8, 4 * i, 0x83, 0xe0, 15, 0xc1, 0xe1, 4, 0x09, 0xc8]);
        // movzx eax, byte [rax + table] / mov ecx, eax / shr ecx, 4
        code.extend([0x0f, 0xb6, 0x80]);
        code.extend((TABLES_AT as u32 + table.len() as u32).to_le_bytes());
        code.extend([0x89, 0xc1, 0xc1, 0xe9, 4]);
        // and eax, 15 / shl eax, 4 * i / or r8d, eax
        code.extend([0x83, 0xe0, 15, 0xc1, 0xe0, 4 * i, 0x41, 0x09, 0xc0]);
        table.extend((0..32).map(|x: u8| (x >> 4) + (x & 15) + (k >> (4 * i) & 15) as u8))
    }
    // mov eax, r8d / ret
    code.extend([0x44, 0x89, 0xc0, 0xc3])
}

/// Every bit goes through many operations before it is where it was at first.
#[test]
fn a_table_far_away_from_the_value() {
    let k = 0x5ac3_917eu32;
    let mut code = vec![];
    let turns = [(1, 0x5555_5555u32), (2, 0x3333_3333), (4, 0x0f0f_0f0f), (8, 0x00ff_00ff)];
    for (by, mask) in turns.iter().chain(turns.iter()) {
        // mov ecx, edi / shr ecx, by / and ecx, mask / and edi, mask / shl edi, by / or edi, ecx
        code.extend([0x89, 0xf9, 0xc1, 0xe9, *by, 0x81, 0xe1]);
        code.extend(mask.to_le_bytes());
        code.extend([0x81, 0xe7]);
        code.extend(mask.to_le_bytes());
        code.extend([0xc1, 0xe7, *by, 0x09, 0xcf])
    }
    // xor ecx, ecx / xor r8d, r8d
    code.extend([0x31, 0xc9, 0x45, 0x31, 0xc0]);
    let mut table = vec![];
    add_through_tables(&mut code, &mut table, 0, k);
    let parts = vec![(SMALL_AT, code, Area::Program, true), (TABLES_AT, table, Area::Program, true)];
    let w = Known(Plain { bits: 64, windows: false, parts }, vec![], None, vec![]);
    let r = same(&w, SMALL_AT, 6, &none, &|a, _| a.wrapping_add(k));
    assert!(!print(&r.f).contains("load"), "{}", print(&r.f))
}

/// The lowest byte of a sum is added as usual, and only the carry of that goes on through tables.
#[test]
fn a_sum_that_only_partly_goes_through_tables() {
    let k = 0x5ac3_917eu32;
    // movzx eax, dil / add eax, 0x7e / mov ecx, eax / shr ecx, 8 / movzx r8d, al
    let mut code =
        vec![0x40, 0x0f, 0xb6, 0xc7, 0x05, k as u8, 0, 0, 0, 0x89, 0xc1, 0xc1, 0xe9, 8, 0x44, 0x0f, 0xb6, 0xc0];
    let mut table = vec![];
    add_through_tables(&mut code, &mut table, 2, k);
    let parts = vec![(SMALL_AT, code, Area::Program, true), (TABLES_AT, table, Area::Program, true)];
    let w = Known(Plain { bits: 64, windows: false, parts }, vec![], None, vec![]);
    let r = same(&w, SMALL_AT, 6, &none, &|a, _| a.wrapping_add(k));
    assert!(!print(&r.f).contains("load"), "{}", print(&r.f))
}

#[test]
fn a_table_without_a_rule_stays() {
    // movzx eax, dil / movzx eax, byte [rax + table] / ret
    let code = [0x40, 0x0f, 0xb6, 0xc7, 0x0f, 0xb6, 0x80, 0xd5, 0xfe, 0xff, 0x7f, 0xc3];
    let table: Vec<u8> = (0..=255u8).map(|i| i.wrapping_mul(i).wrapping_mul(29) ^ i.rotate_left(3)).collect();
    let parts = vec![(SMALL_AT, code.to_vec(), Area::Program, true), (TABLES_AT, table.clone(), Area::Program, true)];
    let w = Known(Plain { bits: 64, windows: false, parts }, vec![], None, vec![]);
    let r = same(&w, SMALL_AT, 6, &none, &|a, _| table[a as usize & 0xff] as u32);
    assert!(print(&r.f).contains("load"))
}

/// The position in the byte code is in a vector register whose upper half nothing sets.
#[test]
fn a_given_key_may_be_a_part_of_a_vector() {
    // mov eax, the byte code / movd xmm0, eax / 09h: movd eax, xmm0 / movzx ecx, byte [rax] / inc eax /
    // movd xmm0, eax / jmp [rcx * 8 + the table] / inc edi / jmp 09h / add edi, edi / jmp 09h / mov eax, edi / ret
    let code = "b840005e00660f6ec0660f7ec00fb608ffc0660f6ec0ff24cd50005e00ffc7ebe801ffebe489f8c3";
    let (steps, table) = ("00010002", "1d005e000000000021005e000000000025005e0000000000");
    let fill = |s: &str, n: usize| s.to_owned() + &"cc".repeat(n - s.len() / 2);
    let w = world(KEYED_AT, &(fill(code, 0x40) + &fill(steps, 0x10) + table), Area::Program);
    let o = Options { keys: vec![Loc::Spot(Spot::Vec(0))], ..Options::default() };
    let r = recover(&w, KEYED_AT, &o).unwrap();
    let text = print(&r.f);
    assert!(r.open.is_empty() && check(&r.f).is_empty(), "{:?}\n{text}", r.open);
    assert_eq!(result(&w.0, &r.f, 5, 0, &none), 13, "{text}")
}

/// Recovers code in several parts, and nothing between them may be taken for code.
fn parts_of(parts: &[(usize, &str)], is: &dyn Fn(u32, u32) -> u32) {
    let mut code = String::new();
    for (at, hex) in parts {
        code += &"cc".repeat(at - code.len() / 2);
        code += hex
    }
    for area in [Area::Program, Area::Hidden] {
        let r = same(&world(SMALL_AT, &code, area), SMALL_AT, 30, &none, is);
        let inside = |a: &u64| parts.iter().any(|p| (p.0..p.0 + p.1.len() / 2).contains(&((a - SMALL_AT) as usize)));
        assert!(r.code.iter().all(inside), "{area:?} {:x?}", r.code)
    }
}

/// More than one condition selects between the same targets, whose addresses differ in several bits.
#[test]
fn targets_that_several_conditions_select() {
    // cmp edi, 0 / lea rax, [5ch] / lea rcx, [23h] / cmove rcx, rax / cmp esi, 0 / cmove rcx, rax / jmp rcx
    // 23h: lea eax, [rdi+rsi] / ret / 5ch: mov eax, 7 / ret
    let first = "83ff00488d0552000000488d0d12000000480f44c883fe00480f44c8ffe1";
    let sum = |a: u32, b: u32| if a == 0 || b == 0 { 7 } else { a.wrapping_add(b) };
    parts_of(&[(0, first), (0x23, "8d0437c3"), (0x5c, "b807000000c3")], &sum);

    // and esi, 15 / xor eax, eax / 5: lea eax, [rax+rdi+1] / sub esi, 1 / lea r8, [5] / lea r9, [50h] / cmovbe r8, r9
    // test al, 10h / cmovne r8, r9 / jmp r8 / 50h: ret
    let first = "83e60f31c08d44380183ee014c8d05f2ffffff4c8d0d360000004d0f46c1a8104d0f45c141ffe0";
    let rounds = |a: u32, b: u32| {
        let (mut r, mut left) = (0u32, b & 15);
        loop {
            r = r.wrapping_add(a).wrapping_add(1);
            if left <= 1 || r & 16 != 0 {
                return r;
            }
            left -= 1
        }
    };
    parts_of(&[(0, first), (0x50, "c3")], &rounds);

    // cmp edi, 1 / lea rax, [42h] / lea rcx, [48h] / lea rdx, [6dh] / cmova rcx, rax / cmp esi, 9 / cmovb rcx, rdx
    // cmp esi, edi / cmove rcx, rax / jmp rcx / 42h: mov eax, 7 / ret / 48h: mov eax, esi / ret
    // 6dh: lea eax, [rsi+rsi] / ret
    let first = "83ff01488d0538000000488d0d37000000488d1555000000480f47c883fe09480f42ca39fe480f44c8ffe1";
    let three = |a: u32, b: u32| match b {
        _ if a == b => 7,
        0..9 => b * 2,
        _ if a > 1 => 7,
        _ => b,
    };
    parts_of(&[(0, first), (0x42, "b807000000c389f0c3"), (0x6d, "8d0436c3")], &three);
}

/// A target in a local is only certain as long as nobody else has the address of that local.
#[test]
fn targets_that_wait_on_the_stack() {
    let goes_on = |code: &str, target: u64| {
        let r = recover(&world(SMALL_AT, code, Area::Program), SMALL_AT, &Options::default()).unwrap();
        r.code.contains(&(SMALL_AT + target))
    };
    // sub rsp, 18h / lea rax, [35h] / mov [rsp+8], rax / lea rdi, [rsp+8] / call 25h / mov rax, [rsp+8] / add rsp, 18h
    // jmp rax / 25h: mov [rdi], rsi / ret / 35h: mov eax, 7 / ret
    let given =
        "4883ec18488d052a0000004889442408488d7c2408e80b000000488b4424084883c418ffe0488937c3cccccccccccccccccccccccc\
                 b807000000c3";
    assert!(!goes_on(given, 0x35));
    // the same with mov [rdi], rsi instead of the call, for an address from the caller
    let kept = "4883ec18488d05280000004889442408488937488b4424084883c418ffe0cccccccccccccccccccccccccccccccccccccccccc\
                b807000000c3";
    assert!(goes_on(kept, 0x33))
}
