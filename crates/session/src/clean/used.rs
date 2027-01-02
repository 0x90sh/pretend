//! What recovery read of the program for one function. It tells whether the function is still right at another
//! moment or in another branch.

use super::lift::{constants, Lift, Order, Want};
use super::results::Callers;
use super::scene::{within, Scene};
use super::world::{units, View};
use crate::brake::lock;
use iced_x86::{Decoder, DecoderOptions};
use pretend_core::code::FxMap;
use pretend_core::mem::{split, PAGE};
use pretend_core::Mem;
use pretend_keep::{In, Keep, Out, State, Sum};
use pretend_recover::{Area, World};
use pretend_ssa::{Func, Op, Spot, To};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// Bytes of an instruction at most.
const LONGEST: usize = 15;
/// Bytes that the user may call constant and that are still compared with those of another branch.
const MOST_TOLD: u64 = 16 << 20;

/// Where something was read, and how many bytes.
pub type Place = (u64, u32);
/// Recovery of byte code asks for a constant every few instructions, so this has no order.
type Places = Mutex<FxMap<Place, ()>>;

/// Ranges of memory, their ends by their starts, which neither overlap nor touch. A loop over a block makes one.
#[derive(Clone, Default, PartialEq, Debug, Keep)]
pub struct Ranges(BTreeMap<u64, u64>);

impl Ranges {
    pub fn add(&mut self, mut from: u64, mut to: u64) {
        if from >= to {
            return;
        }
        while let Some((a, b)) = self.0.range(..=to).next_back().map(|r| (*r.0, *r.1)).filter(|r| r.1 >= from) {
            if a <= from && to <= b {
                return;
            }
            self.0.remove(&a);
            (from, to) = (from.min(a), to.max(b))
        }
        self.0.insert(from, to);
    }

    pub fn extend(&mut self, more: &Ranges) {
        more.0.iter().for_each(|(from, to)| self.add(*from, *to))
    }

    /// Whether a byte from `from` to before `to` is in one of them.
    pub fn has_any(&self, from: u64, to: u64) -> bool {
        self.0.range(..to).next_back().is_some_and(|r| *r.1 > from)
    }

    /// Their parts in units of 8 bytes, so that one number that differs does not stand for a whole block.
    fn places(&self) -> impl Iterator<Item = Place> + '_ {
        let parts = self.0.iter().flat_map(|(from, to)| split(*from, (to - from) as usize, 8));
        parts.map(|(at, n)| (at, n as u32))
    }
}

/// What a function was made from, noted while its code is followed.
#[derive(Default)]
pub struct Used {
    fixed: Places,
    private: Places,
    code: Places,
    /// What the runs loaded for their answers. It is constant because of [`View::keeps`], and not of [`World::fixed`].
    loaded: Mutex<Ranges>,
    by_calls: AtomicBool,
}

/// Many addresses in order take little room as the distances between them.
fn put(all: &Places, o: &mut Out) {
    let mut list: Vec<Place> = lock(all).keys().copied().collect();
    list.sort_unstable();
    o.count(list.len());
    let mut last = 0;
    for (at, len) in list {
        (at - last, len).put(o);
        last = at
    }
}

fn get(i: &mut In) -> Result<Places, pretend_keep::Bad> {
    let (n, mut last, mut all) = (i.count()?, 0u64, FxMap::default());
    for _ in 0..n {
        let (more, len) = <(u64, u32)>::get(i)?;
        last = last.checked_add(more).ok_or(pretend_keep::Bad)?;
        all.insert((last, len), ());
    }
    Ok(Mutex::new(all))
}

impl State for Used {
    fn put(&self, o: &mut Out) {
        let Used { fixed, private, code, loaded, by_calls } = self;
        [fixed, private, code].into_iter().for_each(|l| put(l, o));
        lock(loaded).put(o);
        by_calls.load(Ordering::Relaxed).put(o)
    }

    fn get(i: &mut In) -> Result<Used, pretend_keep::Bad> {
        let (fixed, private, code) = (get(i)?, get(i)?, get(i)?);
        Ok(Used { fixed, private, code, loaded: Mutex::new(State::get(i)?), by_calls: bool::get(i)?.into() })
    }
}

fn note(all: &Places, at: u64, len: usize, there: usize) -> bool {
    if there == len && len > 0 {
        lock(all).insert((at, len as u32), ());
    }
    there == len
}

impl Used {
    /// Notes memory that counts as constant, if all of it is there. Returns whether it is.
    pub fn fixed(&self, at: u64, len: usize, there: usize) -> bool {
        note(&self.fixed, at, len, there)
    }

    /// The same for the first value of memory that only the function sees.
    pub fn private(&self, at: u64, len: usize, there: usize) -> bool {
        note(&self.private, at, len, there)
    }

    /// Notes constants that only went into answers of the runs.
    pub fn loaded(&self, all: &Ranges) {
        lock(&self.loaded).extend(all)
    }

    /// Notes the instruction at an address of which so many bytes were read. Returns that number.
    pub fn code(&self, at: u64, there: usize) -> usize {
        let len = there.min(LONGEST);
        note(&self.code, at, len, len);
        there
    }

    /// Notes that something was only answered by what the recorded calls did, such as where the program went on after
    /// an exception. Other calls may do something else.
    pub fn by_calls(&self) {
        self.by_calls.store(true, Ordering::Relaxed)
    }

    pub fn is_by_calls(&self) -> bool {
        self.by_calls.load(Ordering::Relaxed)
    }

    /// What counted as constant, in order.
    pub fn constants(&self) -> Vec<Place> {
        let mut all: Vec<Place> = lock(&self.fixed).keys().copied().collect();
        all.extend(lock(&self.loaded).places());
        all.sort_unstable();
        all.dedup();
        all
    }

    /// A sum of everything that was read, as it is in this scene, and of what made it constant there. Nothing if a part
    /// of it is missing.
    pub fn sum(&self, scene: &Scene) -> Option<Sum> {
        let (mut s, mut b) = (Sum::default(), vec![]);
        let mut add = |(at, len): Place| {
            b.resize(len as usize, 0);
            let there = scene.mem.peek(at, &mut b) == b.len();
            s.add(&b);
            there
        };
        for l in [&self.code, &self.private, &self.fixed] {
            let mut all: Vec<Place> = lock(l).keys().copied().collect();
            all.sort_unstable();
            if !all.into_iter().all(&mut add) {
                return None;
            }
        }
        if !lock(&self.loaded).places().all(&mut add) {
            return None;
        }
        let mut o = Out::default();
        self.constants().into_iter().for_each(|(at, len)| scene.kind(at, len as usize).put(&mut o));
        s.add(&o.done());
        Some(s)
    }

    /// Whether everything has the same bytes in both memories.
    fn is_same(&self, a: &Mem, b: &Mem) -> bool {
        [&self.code, &self.private, &self.fixed].into_iter().all(|l| lock(l).keys().all(|p| is_same(a, b, *p)))
            && lock(&self.loaded).places().all(|p| is_same(a, b, p))
    }
}

/// The bytes of a place in both memories, or nothing if a part of it is missing in one of them.
fn both(a: &Mem, b: &Mem, (at, len): Place) -> Option<[Vec<u8>; 2]> {
    let mut all = [vec![0; len as usize], vec![0; len as usize]];
    let there = [a, b].iter().zip(&mut all).all(|(m, to)| m.peek(at, to) == len as usize);
    there.then_some(all)
}

fn is_same(a: &Mem, b: &Mem, p: Place) -> bool {
    both(a, b, p).is_some_and(|[x, y]| x == y)
}

/// What the second memory has at a place if it is something else than in the first one.
pub fn otherwise(a: &Mem, b: &Mem, p: Place) -> Option<Vec<u8>> {
    both(a, b, p).filter(|[x, y]| x != y).map(|[_, y]| y)
}

/// Whether a page is there as a whole and the same in both memories.
fn is_same_page(a: &Mem, b: &Mem, page: u64) -> bool {
    let (mut x, mut y) = ([0; PAGE as usize], [0; PAGE as usize]);
    a.peek(page, &mut x) == x.len() && b.peek(page, &mut y) == y.len() && x == y
}

/// [`otherwise`] for many places, which are sorted, with their addresses.
pub fn all_otherwise(a: &Mem, b: &Mem, places: &[Place]) -> Vec<(u64, Vec<u8>)> {
    // byte code has very many of them in few pages
    let mut last = None::<(u64, bool)>;
    let mut out = vec![];
    for p in places {
        let page = p.0 & !(PAGE - 1);
        if p.0 - page + p.1 as u64 <= PAGE {
            let same = match last {
                Some((at, same)) if at == page => same,
                _ => is_same_page(a, b, page),
            };
            last = Some((page, same));
            if same {
                continue;
            }
        }
        out.extend(otherwise(a, b, *p).map(|new| (p.0, new)))
    }
    out
}

/// Whether both memories have the same wherever the user said that something is constant. A range that is too long to
/// look at counts as something else.
pub(super) fn is_same_told(w: &Want, a: &Mem, b: &Mem) -> bool {
    w.constant.iter().all(|(from, to)| {
        let part = |page: u64| {
            let at = page.max(*from);
            let n = (page.saturating_add(PAGE).min(*to) - at) as usize;
            let (mut x, mut y) = (vec![0; n], vec![0; n]);
            a.peek(at, &mut x) == b.peek(at, &mut y) && x == y
        };
        let is_short = to.saturating_sub(*from) <= MOST_TOLD;
        is_short && (from & !(PAGE - 1)..*to).step_by(PAGE as usize).all(part)
    })
}

/// Whether the user said that a place is constant.
pub(super) fn is_told(w: &Want, (at, len): Place) -> bool {
    w.constant.iter().any(|c| at >= c.0 && at.saturating_add(len as u64) <= c.1)
}

/// Whether this memory has everything that the user called constant as it is where the function was recovered.
pub(super) fn has_told(l: &Lift, mem: &Mem) -> bool {
    l.want.constant.is_empty()
        || l.found.view.used.constants().into_iter().all(|p| !is_told(&l.want, p) || is_same(&l.scene.mem, mem, p))
}

/// The first instruction of a recovered function that is another one in this memory.
pub(super) fn other_code(l: &Lift, mem: &Mem) -> Option<u64> {
    let s = &l.scene;
    l.found.left_out().into_iter().find(|at| {
        let mut code = [0; LONGEST];
        let n = s.mem.peek(*at, &mut code);
        let len = Decoder::with_ip(s.bits, &code[..n], *at, DecoderOptions::NONE).decode().len();
        !is_same(&s.mem, mem, (*at, len as u32))
    })
}

/// Whether what came back from a call is known otherwise now. A call that did not come back is certain, one that did
/// only confirms what is assumed anyway.
fn contradicts(then: Option<bool>, now: Option<bool>) -> bool {
    then != now && [then, now].contains(&Some(false))
}

/// Whether a function that was recovered before would still be the same. Its code, everything that it was made from and
/// every answer about the functions around it have to be the same, and nothing that became known may speak against it.
/// It is only asked if no call came that could show more ([`Order::news`]), so what the calls did is the same as well.
pub(super) fn stays(l: &Lift, o: &Order) -> bool {
    let (view, new) = (&l.found.view, &o.scene);
    let (old, raw) = (&view.s, l.found.raw());
    // what stayed open may have needed something that counts as constant now
    let may_close = !l.open.is_empty() && (l.partial || l.scene.at != new.at);
    if may_close || l.given != o.stamp.1 || l.want != o.want || view.guide.rules.id() != o.paths.rules.id() {
        return false;
    }
    if !old.is_like(new) || !view.used.is_same(&old.mem, &new.mem) {
        return false;
    }
    let now = View::new(new.clone(), o.at, o.told.clone(), &o.trails, &BTreeSet::new())
        .trusting(l.found.apart.clone())
        .guided(o.paths.clone());
    if !lock(&view.used.fixed).keys().all(|(at, len)| now.fixed(*at, &mut vec![0; *len as usize])) {
        return false;
    }
    if !lock(&view.used.loaded).places().all(|(at, len)| now.keeps(at, len as usize)) {
        return false;
    }
    // what was certain then and only the run shows now has to be named in the answer
    if !lock(&now.trusted).units.is_subset(&l.trusted.units) {
        return false;
    }
    let is_shared = |at: u64| !within(&new.hidden, at) || o.trails.iter().any(|t| t.shared.contains(&at));
    if lock(&view.used.private).keys().flat_map(|(at, len)| units(*at, *len as usize)).any(is_shared) {
        return false;
    }
    has_same_neighbors(view, &now, o, raw)
        && leads_to_the_same(old, new, raw)
        && l.found.code().iter().all(|at| new.area(*at) == old.area(*at) && shows_nothing_new(view, &now, o, *at))
        && gives_enough(l, o)
        && (Arc::ptr_eq(old, new) || constants_of(old) == constants_of(new))
}

fn constants_of(s: &Scene) -> &[(u64, Vec<u8>)] {
    s.constants.get_or_init(|| constants(s))
}

/// Whether the functions that it was asked about have the same conventions, and come back as they did.
fn has_same_neighbors(then: &View, now: &View, o: &Order, raw: &Func) -> bool {
    let told = |v: &View, a: u64| (v.told().abis.get(&a).cloned(), v.told().ends.contains(&a));
    let known = |v: &View, a: u64| (v.abi(a), v.returns(a), v.leaves(a), v.catches(a));
    let called = raw.calls.iter().filter_map(|c| if let To::Code(a) = c.to { Some(a) } else { None });
    let mut all = then.asked();
    all.extend(called);
    all.remove(&o.at);
    all.into_iter().all(|a| {
        told(then, a) == told(now, a)
            && known(then, a) == known(now, a)
            && !contradicts(then.came_back(a), now.came_back(a))
    })
}

/// Whether every address in the function is the same code, or the same import.
fn leads_to_the_same(old: &Scene, new: &Scene, f: &Func) -> bool {
    let mut all = BTreeSet::new();
    super::each(f, |v| {
        if let Op::Con(a) | Op::Image(a) = f.op(v) {
            all.insert(a);
        }
    });
    let to = |t: To| if let To::Code(a) | To::Import(a) = t { Some(a) } else { None };
    all.extend(f.calls.iter().filter_map(|c| to(c.to)));
    let about = |s: &Scene, a: u64| (s.area(a), s.slot_for(a), s.import_name(a));
    all.into_iter().filter(|a| old.area(*a) != Area::None).all(|a| about(old, a) == about(new, a))
}

/// Whether a call or jump did not lead into hidden code in any run that was not known before.
fn shows_nothing_new(then: &View, now: &View, o: &Order, from: u64) -> bool {
    let (old, new) = (then.went(from), now.went(from));
    let is_plain = |to: u64| match now.s.area(to) {
        Area::Program | Area::Library => true,
        // a call made by hand comes back to a place without code
        Area::None => o.trails.iter().any(|t| t.back == Some((from, to))),
        Area::Hidden => false,
    };
    // a new target can also change what is known about a calculated call
    old == new
        || new.iter().filter(|a| !old.contains(a)).all(|a| is_plain(*a))
            && then.calculated(from) == now.calculated(from)
}

/// Whether it gives back all that its callers read, also those that were seen since then.
fn gives_enough(l: &Lift, o: &Order) -> bool {
    if o.told.abis.contains_key(&o.at) {
        return true;
    }
    let callers = Callers::of(&o.scene, o.at, &o.trails, &o.readers);
    let gives = |f: &Func, s: &Spot| f.abi.rets.iter().any(|p| p.at == *s);
    let raw = l.found.raw();
    callers.missing(raw).is_empty() && callers.read.keys().all(|s| gives(&l.f, s) || !gives(raw, s))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clean::seen::tests::{calls_if_set, run_with, CALLED};
    use crate::engine::Engine;
    use crate::session::Session;
    use crate::timeline::Moment;
    use pretend_core::mem::{R, W};
    use serde_json::json;

    fn memory(b: &[u8]) -> Mem {
        let mut m = Mem::new();
        m.map_zero(0x1000, 0x1000, R | W);
        let mut c = pretend_core::Cpu::new(m);
        assert_eq!(c.poke(0x1000, b), b.len());
        c.mem.clone()
    }

    #[test]
    fn only_what_was_read_has_to_be_the_same() {
        let (a, b) = (memory(&[1, 2, 3, 4]), memory(&[1, 9, 3, 4]));
        let u = Used::default();
        assert!(u.fixed(0x1002, 2, 2) && u.private(0x1000, 1, 1) && u.code(0x1003, 96) == 96);
        assert!(u.is_same(&a, &b));
        // a part that is missing is no constant
        assert!(!u.fixed(0x1001, 4, 3) && u.is_same(&a, &b));
        assert!(u.fixed(0x1000, 4, 4) && !u.is_same(&a, &b));
        assert_eq!(u.constants(), [(0x1000, 4), (0x1002, 2)]);
        assert_eq!(otherwise(&a, &b, (0x1000, 2)), Some(vec![1, 9]));
        assert_eq!(otherwise(&a, &b, (0x1002, 2)), None);
        // memory that is not there says nothing about a value, but it is not the same either
        assert_eq!(otherwise(&a, &Mem::new(), (0x1000, 2)), None);
        assert!(!is_same(&a, &Mem::new(), (0x1000, 2)))
    }

    #[test]
    fn ranges_that_touch_become_one() {
        let of = |all: &[(u64, u64)]| {
            let mut r = Ranges::default();
            all.iter().for_each(|(from, to)| r.add(*from, *to));
            r
        };
        let mut r = of(&[(0x1008, 0x1010), (0x1000, 0x1002), (0x1010, 0x1014), (0x100a, 0x100c), (0x1020, 0x1020)]);
        assert_eq!(r.places().collect::<Vec<Place>>(), [(0x1000, 2), (0x1008, 8), (0x1010, 4)]);
        assert!(r.has_any(0x1001, 0x1008) && !r.has_any(0x1002, 0x1008) && !r.has_any(0x1014, u64::MAX));
        r.extend(&of(&[(0x1001, 0x1009), (0x2000, 0x2001)]));
        assert_eq!(r, of(&[(0x1000, 0x1014), (0x2000, 0x2001)]))
    }

    #[test]
    fn what_the_runs_loaded_counts_as_read() {
        let (a, b) = (memory(&[1, 2, 3, 4]), memory(&[1, 9, 3, 4]));
        let (u, mut r) = (Used::default(), Ranges::default());
        r.add(0x1002, 0x1004);
        u.loaded(&r);
        assert!(u.is_same(&a, &b) && u.fixed(0x1002, 2, 2));
        r.add(0x1000, 0x1002);
        u.loaded(&r);
        assert!(!u.is_same(&a, &b));
        assert_eq!(u.constants(), [(0x1000, 4), (0x1002, 2)])
    }

    #[test]
    fn many_places_are_compared_page_by_page() {
        let (a, b) = (memory(&[1, 2, 3, 4]), memory(&[1, 9, 3, 4]));
        let places = [(0xffe, 4), (0x1000, 1), (0x1000, 2), (0x1001, 1), (0x1002, 2), (0x1ffe, 4), (0x5000, 1)];
        assert_eq!(all_otherwise(&a, &b, &places), [(0x1000, vec![1, 9]), (0x1001, vec![9])]);
        assert!(all_otherwise(&a, &a, &places).is_empty())
    }

    #[test]
    fn what_the_user_called_constant_is_compared() {
        let (a, b) = (memory(&[1, 2, 3, 4]), memory(&[1, 9, 3, 4]));
        let is = |constant: Vec<(u64, u64)>| is_same_told(&Want { constant, ..Want::default() }, &a, &b);
        assert!(is(vec![]) && is(vec![(0x1000, 0x1001), (0x1002, 0x4000)]));
        assert!(!is(vec![(0x1000, 0x1001), (0x1001, 0x1003)]) && !is(vec![(0x800, 0x1800)]));
        assert!(!is(vec![(0x1002, u64::MAX)]))
    }

    #[test]
    fn a_new_target_only_matters_if_it_is_no_known_code() {
        // jmp rdi, which is a call at the end, and two functions that only return
        let ret = &[0xc3][..];
        let (_e, mut s, _) = calls_if_set(0, &[(0x80, &[0xff, 0xe7][..]), (0xa0, ret), (0xb0, ret)]);
        let mut to = |b: [u8; 3]| {
            let tip = run_with(&mut s, &[(0x40_2000, &b[..])]);
            let scene = s.scene(tip, None).unwrap();
            s.lifted(&scene, CALLED).unwrap()
        };
        let l = to([0xa0, 0x10, 0x40]);
        assert!(l.open.is_empty(), "{:?}", l.open);
        assert!(to([0xb0, 0x10, 0x40]).shares_code(&l));
        // nothing is at 500000h, and the call did not come back from there
        assert!(!to([0, 0, 0x50]).shares_code(&l))
    }

    fn lifted(s: &mut Session, at: Moment) -> Arc<Lift> {
        let scene = s.scene(at, None).unwrap();
        s.lifted(&scene, CALLED).unwrap()
    }

    /// Calls a function that goes where one of the numbers at 402048h and 402050h says. The clock chooses which one,
    /// and they are the same, so that only the runs tell the target. Then the same program runs in another branch
    /// that has the first number otherwise and never calls the function.
    fn chosen_by_the_clock() -> (Engine, Session, [Moment; 2], Arc<Lift>) {
        // rdtsc; and eax, 1; lea rdx, [402040h]; add rdx, 8
        let first: &[u8] = &[0x0f, 0x31, 0x83, 0xe0, 1, 0x48, 0x8d, 0x15, 0xb4, 0x0f, 0, 0, 0x48, 0x83, 0xc2, 8];
        // mov rdx, [rdx+rax*8]; push rbx; jmp rdx, which is no call at the end because of the push
        let jump: &[u8] = &[0x48, 0x8b, 0x14, 0xc2, 0x53, 0xff, 0xe2];
        // lea eax, [rdi+rdi]; pop rbx; ret, and lea eax, [rdi+rdi*2]; pop rbx; ret
        let ends: [&[u8]; 2] = [&[0x8d, 0x04, 0x3f, 0x5b, 0xc3], &[0x8d, 0x04, 0x7f, 0x5b, 0xc3]];
        let to = [0x40_10a0u64.to_le_bytes(); 2].concat();
        let code = [(0x80, first), (0x90, jump), (0xa0, ends[0]), (0xb0, ends[1]), (0x1048, &to[..])];
        let (e, mut s, here) = calls_if_set(1, &code);
        let alone = lifted(&mut s, here);
        assert!(alone.open.is_empty() && !alone.trusted.checks.is_empty(), "{:?}", alone.open);
        assert_eq!(alone.found.view.used.constants(), [(0x40_2048, 8), (0x40_2050, 8)]);
        let there = run_with(&mut s, &[(0x40_2000, &[0][..]), (0x40_2048, &[0xb0][..])]);
        (e, s, [here, there], alone)
    }

    #[test]
    fn a_constant_behind_an_answer_of_the_runs_is_compared_with_other_branches() {
        let (_e, mut s, [here, _], _) = chosen_by_the_clock();
        let l = lifted(&mut s, here);
        assert_eq!(l.open.len(), 1, "{:?}", l.open);
        let why = &l.open[0].why;
        assert!(why.contains("0x402048 is 0x4010a0 in main and 0x4010b0 in t1"), "{why}");
        assert!(why.contains("--constant 0x402048:8 takes what main has"), "{why}");
        s.cur = here;
        s.cmd_lift(&json!({"functions": ["0x401080"], "constant": ["0x402048:8"]})).unwrap();
        let l = lifted(&mut s, here);
        assert!(l.open.is_empty(), "{:?}", l.open)
    }

    #[test]
    fn a_function_does_not_stay_if_a_constant_behind_an_answer_is_another_one() {
        let (_e, mut s, [_, there], alone) = chosen_by_the_clock();
        let l = lifted(&mut s, there);
        assert!(!l.shares_code(&alone) && !l.open.is_empty())
    }

    #[test]
    fn only_a_call_that_did_not_come_back_contradicts() {
        let (yes, no) = (Some(true), Some(false));
        assert!(contradicts(yes, no) && contradicts(None, no) && contradicts(no, None));
        assert!(!contradicts(yes, None) && !contradicts(None, yes) && !contradicts(no, no))
    }
}
