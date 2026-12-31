//! Memory that a function shares with others: its pointers lead to the stack of the caller or to the same bytes,
//! and a called function changes what is behind them.

use super::{entry, mix, spot, Random, DATA, FRAME};
use crate::abi::{RDI, RSI};
use crate::eval::{self, W};
use crate::shape::Shape;
use crate::{Func, Op, Spot, Val};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

/// Memory that neither the function nor the program has an address of.
const HEAP: u64 = 0x2a00_1000;

/// Which words are pointers, and which places others change.
const LINKS: u64 = 0x4c49_4e4b;
const CHANGES: u64 = 0x4348_4e47;

#[derive(Clone)]
pub struct Shared {
    /// The stack from the frame of the function to the last of its arguments.
    pub own: Range<u64>,
    /// Where pointers lead to, also those in memory.
    areas: Vec<u64>,
    /// For each value whether it was calculated from an address of the frame. Empty if no pointer leads near it.
    derived: Vec<bool>,
    /// How often others wrote to memory so far.
    pub written: u64,
}

impl Shared {
    /// The surroundings for a comparison of two functions that use memory, and the values that they start with.
    pub fn of(a: &Func, b: &Func, start: &BTreeMap<u64, W>, seed: u64) -> Option<(Shared, BTreeMap<u64, W>)> {
        if ![a, b].into_iter().any(uses_memory) {
            return None;
        }
        let (stack, word) = entry(a.bits);
        // an argument without a use may be missing in the first function
        let own = stack - FRAME + 1..stack + reserved(a).max(listed(b));
        let mut areas = vec![HEAP, DATA & a.word().mask()];
        if seed % 2 == 1 {
            areas.push(own.end)
        }
        let mut r = Random::new(mix(seed, LINKS));
        let near = if r.chance(60) { vec![r.pick(&areas)] } else { areas.clone() };
        let (mut given, mut seen) = (start.clone(), BTreeSet::new());
        for p in a.abi.params.iter().chain(&b.abi.params) {
            if p.ty == a.word() && seen.insert(spot(p.at)) && r.chance(75) {
                let at = r.pick(&near) + r.pick(&[0, 0, 1, word, 8, 0x10, 0x18, 0x40]);
                given.insert(spot(p.at), eval::word(at));
            }
        }
        let derived = if seed % 2 == 1 { derived(a) } else { vec![] };
        Some((Shared { own, areas, derived, written: 0 }, given))
    }

    /// Only the first function decides whether an address is right.
    pub fn for_second(self) -> Shared {
        Shared { derived: vec![], ..self }
    }

    /// Whether an address in the memory of the function was calculated from something else.
    pub fn is_strange(&self, v: Val, at: u64) -> bool {
        self.own.contains(&at) && self.derived.get(v.0 as usize) == Some(&false)
    }

    /// When others changed these eight bytes the last time: with every call, with every second one, or never.
    fn last(&self, at: u64) -> u64 {
        match mix(CHANGES, at >> 3) % 4 {
            0 => self.written,
            1 => self.written & !1,
            _ => 0,
        }
    }

    /// Whether the last time that others wrote to memory changed the place.
    pub fn is_new(&self, at: u64) -> bool {
        self.last(at) == self.written
    }

    /// What others left at an address, a third of the words are pointers.
    pub fn content(&self, seed: u64, word: u64, at: u64) -> u8 {
        let last = self.last(at);
        let seed = if last == 0 { seed } else { mix(seed, last) };
        let r = mix(seed ^ LINKS, at / word);
        if !r.is_multiple_of(3) {
            return mix(seed, at) as u8;
        }
        let to = self.areas[(r >> 8) as usize % self.areas.len()] + (r >> 32) % 6 * word;
        (to >> (8 * (at % word))) as u8
    }
}

fn uses_memory(f: &Func) -> bool {
    let is_access = |op: Op| matches!(op, Op::Load(_) | Op::Store(_) | Op::LoadMask(..) | Op::StoreMask(..));
    !f.calls.is_empty() || !f.natives.is_empty() || f.insts.iter().any(|i| is_access(i.op))
}

/// The bytes above the stack pointer at the entry that belong to the function: the return address, its arguments,
/// and the place that callers on 64-bit Windows leave. Where the convention is not clear it is there.
fn reserved(f: &Func) -> u64 {
    let word = f.word().bytes() as u64;
    let is_kept = |n: u8| f.abi.keeps.has(Spot::Reg(n)) || f.abi.rets.iter().any(|p| p.at == Spot::Reg(n));
    let home = if f.bits == 64 && is_kept(RSI) && is_kept(RDI) { 0x20 } else { 0 };
    listed(f).max(word + home.max(f.abi.pops as u64))
}

/// Where the last argument in memory ends.
fn listed(f: &Func) -> u64 {
    let word = f.word().bytes() as u64;
    let ends = f.abi.params.iter().filter_map(|p| match p.at {
        Spot::Stack(n) => Some(n.max(0) as u64 + (p.ty.bytes() as u64).max(word)),
        _ => None,
    });
    ends.fold(word, u64::max)
}

/// The values that were calculated from an address of the frame or of new memory.
fn derived(f: &Func) -> Vec<bool> {
    let mut own = vec![false; f.insts.len()];
    let order = Shape::of(f).order;
    let mut changed = true;
    while std::mem::take(&mut changed) {
        for b in order.iter().map(|b| f.block(*b)) {
            for v in &b.insts {
                let is_own = match f.op(*v) {
                    Op::Stack(_) | Op::Alloc => true,
                    op => op.is_pure() && f.args(*v).iter().any(|a| own[a.0 as usize]),
                };
                changed |= is_own && !std::mem::replace(&mut own[v.0 as usize], is_own)
            }
            for e in b.end.edges() {
                for (p, a) in f.block(e.to).params.iter().zip(&e.args) {
                    let is_own = own[a.0 as usize];
                    changed |= is_own && !std::mem::replace(&mut own[p.0 as usize], is_own)
                }
            }
        }
    }
    own
}

#[cfg(test)]
mod tests {
    use crate::random::{func, same, Wish};
    use crate::{check::check, text, Func};

    fn parsed(abi: &str, body: &str) -> Func {
        let f = text::parse(&format!("func 0x140001000 64 f\nabi {abi}\n{body}")).unwrap();
        assert_eq!(check(&f), Vec::<String>::new(), "{body}");
        f
    }

    fn of(body: &str) -> Func {
        let abi = "(rcx: i64, rdx: i64, r8: i64) -> (rax: i64) keeps f0e8 ffc0";
        parsed(abi, &format!("b0(v0: i64, v1: i64, v2: i64)\n{body}"))
    }

    /// Whether a value from before is still in memory is only known if nothing can lead there.
    #[test]
    fn values_that_others_can_change() {
        let store = "  v4: i64 = store v0 v1\n";
        let call = "  v4 = call code 0x140002000 sp -0x38 () -> () keeps f0e8 ffc0 reads writes\n";
        // behind the eight bytes of the program that every call changes
        let far = "  v8: i64 = con 0x100\n  v3: i64 = add v0 v8\n";
        for (name, before, at, change) in [
            ("the stack of the caller", "  v3: i64 = stack 0x40\n", "v3", store),
            ("two arguments", "", "v2", store),
            ("a call", far, "v3", call),
            ("a pointer in memory", "  v3: i64 = load v1\n", "v0", "  v4: i64 = store v3 v1\n"),
        ] {
            let first = format!("{before}  v5: i64 = load {at}\n{change}");
            let right = of(&format!("{first}  v6: i64 = load {at}\n  v7: i64 = sub v6 v5\n  ret v7\n"));
            let wrong = of(&format!("{first}  v7: i64 = con 0x0\n  ret v7\n"));
            assert_eq!(same(&right, &right, 1), Ok(true), "{name}");
            let is_shared = |e: String| e.starts_with("in shared memory");
            assert!((0..2000).any(|i| same(&right, &wrong, i).is_err_and(is_shared)), "{name}")
        }
    }

    /// Below the pointer that the function got is its own frame, if that leads to the stack of the caller.
    #[test]
    fn no_pass_has_to_expect_a_pointer_into_the_frame() {
        let start = "  v3: i64 = stack -0x10
  v4: i64 = store v3 v1
  v5: i64 = con 0x50
  v6: i64 = sub v0 v5
  v7: i64 = store v6 v2
";
        let slow = of(&format!("{start}  v8: i64 = load v3\n  ret v8\n"));
        let quick = of(&format!("{start}  ret v1\n"));
        assert!((0..400).all(|i| same(&slow, &quick, i).is_ok()))
    }

    /// Without the registers of Windows nothing between the return address and the caller belongs to a function.
    #[test]
    fn a_store_that_only_the_caller_reads() {
        for (keeps, is_seen) in [("f028 0", true), ("f0e8 ffc0", false)] {
            let of = |body: &str| parsed(&format!("(rcx: i64) -> () keeps {keeps}"), &format!("b0(v0: i64)\n{body}"));
            let (old, new) = (of("  v1: i64 = stack 0x10\n  v2: i64 = store v1 v0\n  ret\n"), of("  ret\n"));
            assert_eq!((0..8).any(|i| same(&old, &new, i).is_err()), is_seen, "{keeps}")
        }
    }

    /// Both do the same, and one of them says that it gets a fifth argument.
    #[test]
    fn an_argument_that_only_one_of_both_lists() {
        let of = |more: &str, param: &str| {
            let abi = format!("(rcx: i64{more}) -> (rax: i64) keeps f0e8 ffc0");
            parsed(&abi, &format!("b0(v0: i64{param})\n  v1: i64 = load v0\n  ret v1\n"))
        };
        let (without, with) = (of("", ""), of(", stack+48: i64", ", v2: i64"));
        for i in 0..20 {
            assert_eq!((same(&without, &with, i), same(&with, &without, i)), (Ok(true), Ok(true)), "{i}")
        }
    }

    /// The new function says that it keeps the register and does not return it. That is not enough for its upper half.
    #[test]
    fn the_upper_half_of_a_kept_vector() {
        for (ty, is_same) in [("v128", true), ("v256", false)] {
            let head = |rets: &str| format!("(rcx: i64, xmm6: {ty}) -> ({rets}) keeps f0e8 ffc0");
            let start = format!("b0(v0: i64, v1: {ty})\n");
            let old = parsed(&head(&format!("rax: i64, xmm6: {ty}")), &format!("{start}  ret v0 v1\n"));
            let new = parsed(&head("rax: i64"), &format!("{start}  ret v0\n"));
            assert!((0..8).all(|i| same(&old, &new, i).is_ok() == is_same), "{ty}")
        }
    }

    #[test]
    fn random_functions_of_every_kind() {
        let (mut compared, mut all) = (0, 0);
        for seed in 0..120 {
            let wish = Wish {
                fields: seed % 2 == 0,
                states: seed % 3 == 0,
                many: seed % 5 < 2,
                alloc: seed % 7 == 0,
                ..match seed % 4 {
                    0 => Wish::all(32, 30),
                    1 => Wish::wide(64, 30, crate::Level::Avx512),
                    _ => Wish::all(64, 30),
                }
            };
            let f = func(seed, &wish);
            let s = text::print(&f);
            assert_eq!(check(&f), Vec::<String>::new(), "seed {seed}\n{s}");
            let g = text::parse(&s).unwrap();
            assert_eq!(text::print(&g), s);
            for input in 4 * seed..4 * seed + 4 {
                all += 1;
                compared += same(&f, &g, input).unwrap_or_else(|e| panic!("seed {seed}: {e}\n{s}")) as usize
            }
        }
        assert!(compared * 2 > all, "{compared} of {all}")
    }
}
