//! Calls and the function itself: arguments that are only leftovers in a register, targets that are
//! known by now, registers that are saved and restored, and parameters without a use.

use crate::places::has_home;
use crate::Settings;
use pretend_ssa::abi::{Conv, Part, RAX, RDI, RSI};
use pretend_ssa::shape::{uses, Shape};
use pretend_ssa::{End, Func, Op, Spot, To, Val, ENTRY};

pub fn run(f: &mut Func, _: &Settings) -> usize {
    let s = Shape::of(f);
    let mut calls: Vec<u32> = vec![];
    for b in &s.order {
        let x = f.block(*b);
        calls.extend(x.insts.iter().filter_map(|v| match f.op(*v) {
            Op::Call(c) => Some(c),
            _ => None,
        }));
        if let End::Tail(c) = x.end {
            calls.push(c)
        }
    }
    let known: usize = calls.into_iter().map(|c| target(f, c) + leftovers(f, c)).sum();
    known + kept(f, &s) + parameters(f, &s)
}

fn target(f: &mut Func, c: u32) -> usize {
    let call = &f.calls[c as usize];
    let Some(Op::Image(at)) = call.args.first().filter(|_| call.to == To::Value).map(|v| f.op(*v)) else { return 0 };
    let call = &mut f.calls[c as usize];
    call.to = To::Code(at);
    call.args.remove(0);
    1
}

/// Registers that hold nothing at a call are no arguments. One before others that do stays, because
/// the position says which argument it is.
fn leftovers(f: &mut Func, c: u32) -> usize {
    let call = &f.calls[c as usize];
    let skip = (call.to == To::Value) as usize;
    // these two hold the first arguments everywhere else, and are kept on Windows
    let other = |p: &Part| matches!(p.at, Spot::Reg(RSI | RDI));
    let home = has_home(f, call);
    let windows = home && !call.abi.params.iter().any(other);
    let regs = match (f.bits, windows) {
        (64, true) => Conv::Win64.regs(),
        (64, false) => Conv::SysV64.regs(),
        _ => Conv::Fastcall.regs(),
    };
    // integers and vectors share the positions on Windows and are counted on their own elsewhere
    let position = |s: Spot| match s {
        Spot::Reg(r) => regs.iter().position(|x| *x == r).map(|k| (0, k)),
        Spot::Vec(v) => Some((!windows as u8, v as usize)),
        _ => None,
    };
    let empty = |i: usize| f.op(call.args[skip + i]) == Op::Undef;
    let list = &call.abi.params;
    let on_stack = list.iter().any(|p| matches!(p.at, Spot::Stack(_)));
    // everywhere but on Windows, functions that are not known are given rax, because one with a variable number of
    // arguments has the number of vector registers there. With its first value it was not set for the call. Other
    // registers are only listed if the called function was seen to use them
    let first = |i: usize| {
        let own = f.block(ENTRY).params.iter().position(|p| *p == call.args[skip + i]);
        let guessed = call.abi.more && f.bits == 64 && !home && list[i].at == Spot::Reg(RAX);
        guessed && own.is_some_and(|k| f.abi.params[k].at == list[i].at)
    };
    let gone = |i: usize| {
        let Some((kind, k)) = position(list[i].at) else {
            return matches!(list[i].at, Spot::Reg(_)) && (empty(i) || first(i));
        };
        let filled = |test: &dyn Fn(usize) -> bool| {
            (0..list.len()).any(|j| !empty(j) && position(list[j].at).is_some_and(|x| x.0 == kind && test(x.1)))
        };
        empty(i) && (filled(&|n| n == k) || !on_stack && !filled(&|n| n > k))
    };
    let gone: Vec<bool> = (0..list.len()).map(gone).collect();
    let n = gone.iter().filter(|g| **g).count();
    if n > 0 {
        let call = &mut f.calls[c as usize];
        let (params, args) = (std::mem::take(&mut call.abi.params), std::mem::take(&mut call.args));
        call.abi.params = params.into_iter().zip(&gone).filter(|x| !x.1).map(|x| x.0).collect();
        call.args = args.into_iter().enumerate().filter(|(i, _)| *i < skip || !gone[i - skip]).map(|x| x.1).collect()
    }
    n
}

/// A register that always comes back with its first value is kept and no result. A result that never
/// has a value is none either.
fn kept(f: &mut Func, s: &Shape) -> usize {
    let mut ends: Vec<&Vec<Val>> = vec![];
    for b in &s.order {
        match &f.block(*b).end {
            End::Ret(all) => ends.push(all),
            End::Tail(_) => return 0,
            _ => {}
        }
    }
    if ends.is_empty() {
        return 0;
    }
    let first = |at: Spot| f.abi.params.iter().position(|p| p.at == at).map(|i| f.block(ENTRY).params[i]);
    let mut keeps = f.abi.keeps;
    let mut gone = vec![];
    for (i, p) in f.abi.rets.iter().enumerate() {
        let old = first(p.at).filter(|v| f.ty(*v) == p.ty);
        if old.is_some() && ends.iter().all(|e| Some(e[i]) == old) {
            match p.at {
                Spot::Reg(0..=15) => keeps.add(p.at),
                // a convention keeps only the lower half
                Spot::Vec(0..=15) if p.ty.bytes() <= 16 => keeps.add(p.at),
                _ => continue,
            }
            gone.push(i)
        } else if ends.iter().all(|e| f.op(e[i]) == Op::Undef) {
            gone.push(i)
        }
    }
    if gone.is_empty() {
        return 0;
    }
    f.abi.keeps = keeps;
    for i in gone.iter().rev() {
        f.abi.rets.remove(*i);
        for b in &s.order {
            if let End::Ret(all) = &mut f.block_mut(*b).end {
                all.remove(*i);
            }
        }
    }
    gone.len()
}

fn parameters(f: &mut Func, s: &Shape) -> usize {
    let count = uses(f, s);
    let keep: Vec<bool> = f.block(ENTRY).params.iter().map(|p| count[p.0 as usize] > 0).collect();
    let n = keep.iter().filter(|k| !**k).count();
    if n > 0 {
        let (abi, own) = (std::mem::take(&mut f.abi.params), std::mem::take(&mut f.block_mut(ENTRY).params));
        own.iter().zip(&keep).filter(|x| !x.1).for_each(|x| {
            f.names.remove(x.0);
        });
        f.abi.params = abi.into_iter().zip(&keep).filter(|x| *x.1).map(|x| x.0).collect();
        f.block_mut(ENTRY).params = own.into_iter().zip(&keep).filter(|x| *x.1).map(|x| x.0).collect()
    }
    n
}

#[cfg(test)]
mod tests {
    use crate::{simplify, Settings};
    use pretend_ssa::{random, text};

    /// Functions that know each other pass values in any register, also if more arguments may follow. Only rax is
    /// left out where the list has it for every function that is not known.
    #[test]
    fn registers_that_are_passed_on() {
        for (first, other, saved, keeps) in
            [("rcx", "r10", "rsi", "f0e8 ffc0"), ("rdi", "rax", "rbx", "f028 0"), ("rcx", "rax", "rbx", "f0e8 ffff")]
        {
            for more in [false, true] {
                let f = text::parse(&format!(
                    "func 0x140001000 64 f
abi ({first}: i64, {other}: i64, {saved}: i64) -> (rax: i64) keeps f028 0
b0(v0: i64, v1: i64, v2: i64)
  v3 = call code 0x140002000 sp -0x28 ({first}: v0, {other}: v1, {saved}: v2) -> (rax: i64) keeps {keeps}{} reads writes
  v4: i64 = get 0 v3
  ret v4
",
                    if more { " more" } else { "" }
                ))
                .unwrap();
                let mut g = f.clone();
                simplify(&mut g, &Settings::default()).unwrap();
                let t = text::print(&g);
                let guessed = more && other == "rax" && keeps == "f028 0";
                assert!(t.contains(&format!("{saved}: v")), "{t}");
                assert_eq!(t.contains(&format!("{other}: v")), !guessed, "{t}");
                for input in (0..10).filter(|_| !guessed) {
                    assert_eq!(random::same(&f, &g, input), Ok(true), "{t}")
                }
            }
        }
    }
}
