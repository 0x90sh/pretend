//! Constants of a recovered function that another branch has otherwise. The function has to be right for the values
//! of every branch, otherwise it stays open and names two of them.

use super::lift::{constants, each, recovered, Lift, Order};
use super::path::Guide;
use super::results::Callers;
use super::scene::within;
use super::seen::{Arrival, Rest};
use super::used::{all_otherwise, is_told, Place};
use super::world::units;
use crate::names::flat;
use crate::say::some;
use crate::session::{Res, Session};
use pretend_core::mem::split_pages;
use pretend_core::Mem;
use pretend_recover::Open;
use pretend_ssa::{text, Func, Op};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Sets of values that a function is followed with to see whether they matter, before it is tried without them.
const MOST_SETS: usize = 2;
/// Ranges of memory that only count as constant because of the run, and that do so again for other values.
const MOST_RANGES: usize = 64;
/// Places that the next step names.
const MOST_PLACES: usize = 8;
/// Bytes behind an address that count as a table.
const TABLE: u64 = 0x1000;

/// Bytes by their address.
type Values = BTreeMap<u64, Vec<u8>>;

/// What a branch has in place of constants of a function at one of its moments.
pub(super) struct Other {
    branch: u32,
    values: Values,
}

/// The function as it is written, without what is only there for a reader. Values and blocks have the numbers that
/// they come with in the text, because their own ones also count what simplification removed.
fn code_of(f: &Func) -> String {
    let text = text::print(&Func { name: String::new(), names: BTreeMap::new(), notes: vec![], ..f.clone() });
    let is_end = |c: char| !c.is_ascii_alphanumeric();
    let (mut numbers, mut out) = (BTreeMap::new(), String::with_capacity(text.len()));
    for part in text.split_inclusive(is_end) {
        let (word, rest) = part.split_at(part.find(is_end).unwrap_or(part.len()));
        let number = word.strip_prefix(['v', 'b']).filter(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()));
        if number.is_some() {
            let next = numbers.len();
            let n = *numbers.entry(word).or_insert(next);
            out += &format!("{}{n}", &word[..1])
        } else {
            out += word
        }
        out += rest
    }
    out
}

/// The same question for a program that has these values. What the function took for constant because of the run is
/// constant again.
fn with(o: &Order, l: &Lift, values: &Values) -> Order {
    let ranges = values.iter().map(|(at, b)| (*at, at.saturating_add(b.len() as u64)));
    let mut constant: Vec<(u64, u64)> = o.want.constant.iter().copied().chain(ranges).collect();
    let is_trusted = |p: &Place| units(p.0, p.1 as usize).any(|u| l.trusted.units.contains(&u));
    let trusted = l.found.view.used.constants().into_iter().filter(is_trusted);
    let trusted = flat(trusted.map(|(at, len)| (at, at.saturating_add(len as u64))).collect());
    if trusted.len() <= MOST_RANGES {
        constant.extend(trusted)
    }
    let mut new = o.clone();
    new.paths = Guide::new(o.paths.rules.clone(), constant);
    new.scene = Arc::new(o.scene.with_values(values));
    (new.fixed, new.before) = (constants(&new.scene), None);
    new
}

/// The same question, in which nothing is known about these places.
fn without(o: &Order, places: &Values) -> Order {
    let hit: Vec<u64> = places.iter().flat_map(|(at, b)| units(*at, b.len())).collect();
    let mut new = o.clone();
    new.replay = Arc::new(o.replay.without(&hit));
    new.scene = Arc::new(o.scene.without(places));
    (new.fixed, new.before) = (constants(&new.scene), None);
    new
}

/// Every place with the longest content that was found there.
fn joined(all: &[Other]) -> Values {
    let mut out = Values::new();
    for (at, b) in all.iter().flat_map(|x| &x.values) {
        let old = out.entry(*at).or_default();
        if old.len() < b.len() {
            *old = b.clone()
        }
    }
    out
}

fn number(b: &[u8]) -> String {
    let mut all = [0; 8];
    let n = b.len().min(8);
    all[..n].copy_from_slice(&b[..n]);
    format!("{:#x}", u64::from_le_bytes(all))
}

/// Says what one of the constants is here and in another branch.
fn told(mem: &Mem, own: u32, all: &[Other], places: usize) -> Option<String> {
    let x = all.first()?;
    let (at, there) = x.values.first_key_value()?;
    let mut here = vec![0; there.len()];
    mem.peek(*at, &mut here);
    // of a long one the part that differs
    let from = here.iter().zip(there).position(|(a, b)| a != b)? & !7;
    let more = places.saturating_sub(1) as u64;
    let more = if more > 0 { format!(", with {} that differ", some(more, "other constant")) } else { String::new() };
    let [own, other] = [own, x.branch].map(Session::branch_name);
    let (here, there, at) = (number(&here[from..]), number(&there[from..]), at + from as u64);
    Some(format!("{at:#x} is {here} in {own} and {there} in {other}{more}"))
}

/// Says why the constants of other branches were not looked at.
pub(super) fn not_compared(why: &str) -> String {
    format!("its constants were not compared with those of other branches: {why}")
}

/// The function as open, with what one of the constants is here and in another branch.
fn opened(o: &Order, l: &Lift, all: &[Other], why: &str) -> Lift {
    let (own, places) = (o.scene.at.branch, joined(all));
    let what = told(&o.scene.mem, own, all, places.len()).unwrap_or_default();
    let list: Vec<String> = places.iter().map(|(at, b)| format!("{at:#x}:{}", b.len())).collect();
    let list = if list.len() > MOST_PLACES { "ADDR:SIZE".into() } else { list.join(",") };
    let why = format!("{what}, and {why}. --constant {list} takes what {} has", Session::branch_name(own));
    let mut new = l.clone();
    new.open.push(Open { from: l.at, why });
    new
}

/// The function that is right for all these values: as it is if none of them changes it, or one that reads them.
fn reconciled(o: &Order, l: &Lift, all: &[Other]) -> Res<Lift> {
    let callers = Callers::of(&o.scene, o.at, &o.trails, &o.readers);
    let keys = l.found.searched(o).unwrap_or_else(|| o.want.keys.clone());
    let again = |o: &Order| -> Res<Option<Lift>> {
        let new = recovered(o, &callers, &keys);
        o.brake.check()?;
        Ok(new.ok().filter(|l| l.open.is_empty()))
    };
    let sets: BTreeSet<&Values> = all.iter().map(|x| &x.values).collect();
    // what the recorded calls showed was seen with the values of this branch
    let by_calls = !l.trusted.checks.is_empty() || l.found.view.used.is_by_calls();
    let is_same = || -> Res<bool> {
        for values in &sets {
            if !again(&with(o, l, values))?.is_some_and(|new| code_of(&new.f) == code_of(&l.f)) {
                return Ok(false);
            }
        }
        Ok(true)
    };
    let few = sets.len() <= MOST_SETS;
    if !by_calls && few && is_same()? {
        return Ok(l.clone());
    }
    let places = joined(all);
    if let Some(mut new) = again(&without(o, &places))? {
        if code_of(&new.f) == code_of(&l.f) {
            return Ok(l.clone());
        }
        let what = told(&o.scene.mem, o.scene.at.branch, all, places.len()).unwrap_or_default();
        (new.scene, new.others) = (o.scene.clone(), l.others.clone());
        new.differs = Some(format!("{what}, so the new code reads it"));
        return Ok(new);
    }
    // more sets take longer, and are only needed if the function cannot read the places
    if !by_calls && !few && is_same()? {
        return Ok(l.clone());
    }
    Ok(opened(o, l, all, "it is another function with each of them"))
}

/// Read-only data behind the addresses in a function, as far as a table may go there. Simplification calculates with
/// its content, which recovery does not notice.
fn tables(l: &Lift) -> Vec<Place> {
    let mut named = BTreeSet::new();
    for f in [&l.raw, &l.f] {
        super::each(f, |v| {
            if let Op::Con(a) | Op::Image(a) = f.op(v) {
                named.insert(a);
            }
        })
    }
    let all = l.scene.constants.get_or_init(|| constants(&l.scene));
    let end_of = |r: &(u64, Vec<u8>)| r.0.saturating_add(r.1.len() as u64);
    let mut ranges = vec![];
    for a in named {
        let end = a.saturating_add(TABLE);
        let near = all[all.partition_point(|r| end_of(r) <= a)..].iter().take_while(|r| r.0 < end);
        ranges.extend(near.map(|r| (a.max(r.0), end.min(end_of(r)))))
    }
    let pages = flat(ranges).into_iter().flat_map(|(from, to)| split_pages(from, (to - from) as usize));
    pages.map(|(at, n)| (at, n as u32)).collect()
}

/// The words of tables that are something else in the second memory.
fn words_otherwise(a: &Mem, b: &Mem, tables: &[Place]) -> Vec<(u64, Vec<u8>)> {
    let mut words: Vec<Place> = vec![];
    for (at, new) in all_otherwise(a, b, tables) {
        let end = at.saturating_add(new.len() as u64);
        words.extend((at..end).step_by(8).map(|x| (x, (end - x).min(8) as u32)))
    }
    all_otherwise(a, b, &words)
}

impl Session {
    /// The constants of a function that other branches have otherwise: data of the program at the calls of the function
    /// and at the end of the branch, and what hidden code has for itself only where it ran for this function.
    pub(super) fn values_elsewhere(&mut self, l: &Lift, all: &[Rest]) -> Res<Vec<Other>> {
        let (s, mut out) = (l.scene.clone(), vec![]);
        if all.is_empty() {
            return Ok(out);
        }
        let (tables, mut places) = (tables(l), l.found.view.used.constants());
        places.retain(|p| !is_told(&l.want, *p) && !s.is_slot(p.0));
        if tables.is_empty() && places.is_empty() {
            return Ok(out);
        }
        let (hidden, own): (Vec<Place>, Vec<Place>) = places.into_iter().partition(|p| within(&s.hidden, p.0));
        for r in all {
            self.brake.check()?;
            let calls: Vec<Arrival> =
                self.clean.seen.others.get(r).and_then(|x| x.all.get(&l.at)).cloned().unwrap_or_default();
            let end = self.last_of(&s, r.0)?;
            let filled = end.as_ref().filter(|_| !calls.is_empty());
            let filled = filled.map_or(vec![], |e| all_otherwise(&s.mem, &e.snap.mem, &hidden));
            let last = end.as_ref().filter(|e| e.begun).map(|e| &e.snap.mem);
            // a branch can change such a value between two calls, and the function has to be right for both
            for mem in calls.iter().map(|a| &a.snap.mem).chain(last) {
                let new = [all_otherwise(&s.mem, mem, &own), words_otherwise(&s.mem, mem, &tables), filled.clone()];
                let mut values = Values::new();
                for (at, b) in new.into_iter().flatten().filter(|x| !is_told(&l.want, (x.0, x.1.len() as u32))) {
                    let old = values.entry(at).or_default();
                    if old.len() < b.len() {
                        *old = b
                    }
                }
                if !values.is_empty() && !out.iter().any(|x: &Other| x.values == values) {
                    out.push(Other { branch: r.0, values })
                }
            }
        }
        Ok(out)
    }

    /// Makes complete functions right for the constants of all these branches, or opens them again.
    pub(super) fn for_all_branches(
        &mut self,
        orders: &[Order],
        done: &mut [Option<Res<Lift>>],
        all: &[Rest],
        threads: usize,
    ) {
        let mut list = vec![];
        for (i, o) in orders.iter().enumerate().filter(|_| !all.is_empty()) {
            let Some(Ok(l)) = &mut done[i] else { continue };
            let others = if l.open.is_empty() { self.values_elsewhere(l, all) } else { Ok(vec![]) };
            match others {
                Ok(others) => {
                    l.others = all.to_vec();
                    if !others.is_empty() {
                        list.push((i, o, l.clone(), others))
                    }
                }
                Err(e) => l.differs = Some(not_compared(&e)),
            }
        }
        if list.is_empty() {
            return;
        }
        let time = (!self.clean.by_clock).then_some(self.limits.time);
        let run = |x: &(usize, &Order, Lift, Vec<Other>)| {
            let _busy = x.1.replay.crew.join(if x.1.scene.movable { 2 } else { 1 });
            let new = reconciled(x.1, &x.2, &x.3);
            x.1.replay.rest();
            new
        };
        let new = each(&self.brake, time, &list, threads, |x| &x.1.brake, run);
        for (x, new) in list.iter().zip(new) {
            let l = match new {
                Some(Ok(l)) => l,
                // nothing tells whether it is right for the others, so both values are named here too
                new => {
                    let e = new.and_then(|r| r.err()).unwrap_or_else(|| "there was no time left for it".into());
                    let mut l = opened(x.1, &x.2, &x.3, &format!("what that changes was not found out: {e}"));
                    l.short = Some(self.too_short());
                    l
                }
            };
            done[x.0] = Some(Ok(l))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clean::seen::tests::{calls_if_set, run_with, CALLED, DOUBLE, TRIPLE};
    use crate::clean::used::otherwise;
    use crate::engine::Engine;
    use crate::timeline::Moment;
    use pretend_ssa::{Ty, ENTRY};
    use serde_json::json;
    use std::sync::OnceLock;

    /// lea eax, [rdi+rdi]
    const TWICE: &[u8] = &[0x8d, 0x04, 0x3f];
    /// lea rdx, [402040h]; add rdx, 8
    const PLACE: &[u8] = &[0x48, 0x8d, 0x15, 0xb9, 0x0f, 0, 0, 0x48, 0x83, 0xc2, 8];

    /// Calls a function that loads the number 5 at 402050h and jumps to the address at 402048h. That leads to `then`
    /// with the code behind it that takes a register from the stack again, so the jump cannot be a call at the end.
    /// No operand names these places, so they are only constant because of the run.
    fn jumps(then: &[u8]) -> (Engine, Session, Moment) {
        jumps_before(&[], then)
    }

    /// The same with other code behind that call.
    fn jumps_before(more: &[u8], then: &[u8]) -> (Engine, Session, Moment) {
        let to = &0x40_10a0u64.to_le_bytes()[..];
        // mov ecx, [rdx+8]; mov rdx, [rdx]; push rbx; jmp rdx
        let jump = &[0x8b, 0x4a, 8, 0x48, 0x8b, 0x12, 0x53, 0xff, 0xe2][..];
        // pop rbx; ret
        let end = &[0x5b, 0xc3][..];
        // lea eax, [rcx+rdi*2]
        let (then, other) = ([then, end].concat(), [&[0x8d, 0x04, 0x79][..], end].concat());
        let code: [(usize, &[u8]); 7] =
            [(0x12, more), (0x80, PLACE), (0x8b, jump), (0xa0, &then), (0xb0, &other), (0x1048, to), (0x1050, &[5])];
        let (e, mut s, first) = calls_if_set(1, &code);
        let alone = lifted(&mut s, first);
        assert!(alone.open.is_empty() && alone.differs.is_none(), "{:?}", alone.open);
        assert_eq!(alone.found.view.used.constants(), [(0x40_2048, 8), (0x40_2050, 4)]);
        s.clean.lifts.clear();
        (e, s, first)
    }

    fn lifted(s: &mut Session, at: Moment) -> Arc<Lift> {
        let scene = s.scene(at, None).unwrap();
        let l = s.lifted(&scene, CALLED).unwrap();
        assert!(Arc::ptr_eq(&l, &s.lifted(&scene, CALLED).unwrap()));
        l
    }

    #[test]
    fn numbers_of_values_make_no_other_code() {
        let made = |unused: usize, k: u64| {
            let mut f = Func::new(CALLED, 64);
            (0..unused).for_each(|_| _ = f.new_inst(Op::Undef, Ty::I64, &[], CALLED));
            let (x, y) = (f.new_inst(Op::Con(k), Ty::I64, &[], CALLED), f.new_inst(Op::Con(5), Ty::I64, &[], CALLED));
            let sum = f.new_inst(Op::Add, Ty::I64, &[x, y], CALLED);
            f.block_mut(ENTRY).insts = vec![x, y, sum];
            code_of(&f)
        };
        assert_eq!(made(0, 9), made(12, 9));
        assert_ne!(made(0, 9), made(0, 8))
    }

    #[test]
    fn a_number_that_differs_is_read() {
        // lea eax, [rdi+rcx]
        let (_e, mut s, first) = jumps(&[0x8d, 0x04, 0x0f]);
        let alone = lifted(&mut s, first);
        assert!(alone.open.is_empty() && alone.differs.is_none() && !code_of(&alone.f).contains("load"));
        let second = run_with(&mut s, &[(0x40_2050, &[7][..])]);
        let l = lifted(&mut s, first);
        let text = "0x402050 is 0x5 in main and 0x7 in t1, so the new code reads it";
        assert_eq!((l.open.len(), l.differs.as_deref()), (0, Some(text)));
        assert!(code_of(&l.f).contains("load"));
        let c = s.settled(l, 0).unwrap().1;
        assert_eq!((c.recorded, c.bad), (2, None));
        let l = lifted(&mut s, second);
        assert!(l.open.is_empty() && s.settled(l, 0).unwrap().1.bad.is_none())
    }

    #[test]
    fn a_number_that_changes_within_the_other_branch_is_read() {
        // cmp byte [402008h], 0; je over the next five; mov edx, 402040h; add edx, 8
        let first: &[u8] = &[0x80, 0x3c, 0x25, 8, 0x20, 0x40, 0, 0, 0x74, 22, 0xba, 0x40, 0x20, 0x40, 0, 0x83, 0xc2, 8];
        // mov byte [rdx+8], 9; mov edi, 1; call 401080h; xor edi, edi; mov eax, 60; syscall
        let last: &[u8] =
            &[0xc6, 0x42, 8, 9, 0xbf, 1, 0, 0, 0, 0xe8, 0x4e, 0, 0, 0, 0x31, 0xff, 0xb8, 60, 0, 0, 0, 0x0f, 0x05];
        // xor eax, eax; cmp ecx, 9; sete al
        let is_nine: &[u8] = &[0x31, 0xc0, 0x83, 0xf9, 9, 0x0f, 0x94, 0xc0];
        let (_e, mut s, main) = jumps_before(&[first, last].concat(), is_nine);
        run_with(&mut s, &[(0x40_2008, &[1][..]), (0x40_2050, &[7][..])]);
        let l = lifted(&mut s, main);
        let text = "0x402050 is 0x5 in main and 0x7 in t1, so the new code reads it";
        assert_eq!((l.open.len(), l.differs.as_deref()), (0, Some(text)));
        let c = s.settled(l, 0).unwrap().1;
        assert_eq!((c.recorded, c.bad), (3, None))
    }

    #[test]
    fn a_number_that_does_not_matter_changes_nothing() {
        let (_e, mut s, first) = jumps(TWICE);
        let alone = lifted(&mut s, first);
        run_with(&mut s, &[(0x40_2050, &[7][..])]);
        let l = lifted(&mut s, first);
        assert!(l.open.is_empty() && l.differs.is_none() && code_of(&l.f) == code_of(&alone.f));
        assert_eq!(s.settled(l, 0).unwrap().1.recorded, 2);
        // with more sets of values than are tried one by one
        for n in [8, 9] {
            run_with(&mut s, &[(0x40_2050, &[n][..])]);
        }
        let l = lifted(&mut s, first);
        assert!(l.open.is_empty() && l.differs.is_none() && code_of(&l.f) == code_of(&alone.f));
        assert_eq!(s.settled(l, 0).unwrap().1.recorded, 4)
    }

    #[test]
    fn a_target_that_differs_leaves_the_function_open() {
        let (_e, mut s, first) = jumps(TWICE);
        let second = run_with(&mut s, &[(0x40_2048, &[0xb0][..])]);
        let l = lifted(&mut s, first);
        let (one, two) =
            ("0x402048 is 0x4010a0 in main and 0x4010b0 in t1", "0x402048 is 0x4010b0 in t1 and 0x4010a0 in main");
        assert_eq!(l.open.len(), 1, "{:?}", l.open);
        assert!(l.open[0].why.contains(one) && l.open[0].why.contains("--constant 0x402048:8 takes what main has"));
        // in the run of the other branch the place changed by hand, so it is no constant there to begin with
        let there = lifted(&mut s, second);
        let why = "the target depends on memory at 0x402048, it went to 0x4010b0, 0x4010a0 so far";
        assert!(there.open.len() == 1 && there.open[0].why.contains(why), "{:?}", there.open);
        let main = Other { branch: 0, values: Values::from([(0x40_2048, 0x40_10a0u64.to_le_bytes().to_vec())]) };
        assert_eq!(told(&there.scene.mem, second.branch, &[main], 1).as_deref(), Some(two));
        // the user decides for what a branch has there, and calls with the other one no longer count
        s.cur = first;
        s.cmd_lift(&json!({"functions": ["0x401080"], "constant": ["0x402048:8"]})).unwrap();
        let [here, there] = [first, second].map(|at| {
            let l = lifted(&mut s, at);
            assert!(l.open.is_empty(), "{:?}", l.open);
            let c = s.settled(l.clone(), 0).unwrap().1;
            assert_eq!((c.recorded, c.bad), (1, None));
            code_of(&l.f)
        });
        assert_ne!(here, there)
    }

    #[test]
    fn a_target_that_is_read_when_it_is_called_does_not_matter() {
        // mov rdx, [rdx]; jmp rdx, which is a call at the end that the new code makes as well
        let jump = &[0x48, 0x8b, 0x12, 0xff, 0xe2][..];
        let to = &0x40_10a0u64.to_le_bytes()[..];
        let code = [(0x80, PLACE), (0x8b, jump), (0xa0, DOUBLE), (0xb0, TRIPLE), (0x1048, to)];
        let (_e, mut s, first) = calls_if_set(1, &code);
        run_with(&mut s, &[(0x40_2048, &[0xb0][..])]);
        let l = lifted(&mut s, first);
        assert!(l.open.is_empty() && l.differs.is_none() && code_of(&l.f).contains("load"));
        assert!(l.found.view.used.constants().is_empty());
        let c = s.settled(l, 0).unwrap().1;
        assert_eq!((c.recorded, c.bad), (2, None))
    }

    #[test]
    fn a_long_constant_is_told_by_the_part_that_differs() {
        let mem = |last: u8| {
            let mut m = Mem::new();
            m.map_zero(0x1000, 0x1000, 3);
            let mut c = pretend_core::Cpu::new(m);
            assert_eq!(c.poke(0x100f, &[last]), 1);
            c.mem.clone()
        };
        let (here, there) = (mem(1), mem(2));
        let values = Values::from([(0x1000, otherwise(&here, &there, (0x1000, 16)).unwrap())]);
        let what = told(&here, 0, &[Other { branch: 4, values }], 3).unwrap();
        let numbers = "0x1008 is 0x100000000000000 in main and 0x200000000000000 in t4";
        assert_eq!(what, format!("{numbers}, with 2 other constants that differ"));
        let word = (0x1008, vec![0, 0, 0, 0, 0, 0, 0, 2]);
        assert_eq!(words_otherwise(&here, &there, &[(0x1000, 0x1000)]), [word])
    }

    #[test]
    fn tables_behind_the_addresses_in_a_function_are_compared() {
        let (_e, mut s, first) = calls_if_set(1, &[(0x80, DOUBLE)]);
        let mut l = (*lifted(&mut s, first)).clone();
        let mut f = Func::new(CALLED, 64);
        let v = f.new_inst(Op::Con(0x40_2044), Ty::I64, &[], CALLED);
        f.block_mut(ENTRY).insts = vec![v];
        l.raw = Arc::new(f);
        assert!(tables(&l).is_empty());
        let mut scene = (*l.scene).clone();
        scene.constants = OnceLock::from(vec![(0x40_1000, vec![0; 16]), (0x40_2040, vec![0; 32])]);
        l.scene = Arc::new(scene);
        assert_eq!(tables(&l), [(0x40_2044, 28)])
    }
}
