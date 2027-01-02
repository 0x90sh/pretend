//! Compares recovered functions with the original: with the calls that the run recorded, then with
//! random arguments. A difference is traced back to the stage that made it.

mod loose;

use super::lift::{extended, Lift};
use super::scene::Scene;
use super::seek::{Input, Limit, Seeker, Sought};
use super::seen::{Arrival, Trail};
use super::stage::{apart, cut, is_fixed, put_vector, How, Outcome, Places, Stage, Start, Wide, BIG, CRASHES, LONG};
use super::uses::Use;
use crate::brake::{lock, Brake};
use crate::say::some;
use crate::session::{Res, Session};
use iced_x86::{Decoder, DecoderOptions};
use pretend_core::cpu::reg;
use pretend_core::mem::{Back, PAGE, R, W, X};
use pretend_emit::Emitted;
use pretend_image::types::{Proto, Type};
use pretend_keep::Keep;
use pretend_os::machine::Image;
use pretend_os::{Machine, Snap};
use pretend_ssa::abi::Conv;
use pretend_ssa::eval::{self, Left, Outside};
use pretend_ssa::{Abi, Bb, Call, End, Func, Mem, Native, Op, Part, Place, RegSet, Spot, To, Ty, Val, ENTRY};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

/// Recorded calls that are compared.
pub const RECORDED: usize = 16;
/// Calls of the run that are compared even if they are long, and instructions that all may have together.
const FEWEST: usize = 4;
const MOST_WORK: u64 = 100_000_000;
/// Random calls that show the ways of a function without a call, how many are tried for them, and
/// their instructions in all.
const SHOWING: usize = 3;
const TRIED_SHOWING: usize = 12;
const MOST_SHOWING: u64 = 60_000_000;
/// Calls that a search adds for open jumps.
const MOST_LED: usize = 8;
/// Blocks that are only a choice in the simplified function and that the search looks for.
const MOST_SIDES: usize = 32;
pub const RANDOM: u64 = 50;
pub(super) const AREAS: usize = 4;
pub(super) const AREA: u64 = 2 * PAGE;
/// The least and most instructions that a random call may need.
const SHORTEST: u64 = 2_000_000;
const LONGEST: u64 = 40_000_000;
/// Pages of the stack that a random call finds ready.
const STACK: u64 = 16;
/// Random calls that cannot be compared before the search for one that can is given up.
const MOST_USELESS: u64 = 40;
/// Differences among which the one with the smallest arguments is chosen.
const ENOUGH_WRONG: usize = 8;
/// Made-up calls without an end before the comparison is given up.
const ENOUGH_LONG: usize = 8;
/// Random calls without an end, which take the most time, before no more are tried.
const MOST_LONG: u64 = 12;

#[derive(Clone, Debug, PartialEq, Keep)]
pub struct Bad {
    /// What made the difference: `recovery`, `simplification` or `new code`.
    pub stage: &'static str,
    pub with: String,
    pub what: String,
}

#[derive(Clone, Debug, Default, PartialEq, Keep)]
pub struct Checked {
    /// Calls of the run that were compared, and how many there were. With `more` only the first ones
    /// are counted.
    pub recorded: u64,
    pub runs: u64,
    pub more: bool,
    /// Calls that were only compared up to a call that never came back, for example because of an exception.
    pub thrown: u64,
    /// Random calls that were compared, how many were tried, and how many were wanted.
    pub random: u64,
    pub tried: u64,
    pub asked: u64,
    /// Calls that a search found and that were compared, and the blocks that only they entered.
    pub sought: u64,
    pub led: usize,
    /// The search ended at its limit, so another call may enter more.
    pub stopped: bool,
    pub bad: Option<Bad>,
    /// Why calls could not be compared, and how many of them.
    pub gaps: Vec<(String, u64)>,
    /// The new code was the same without words that come from below the stack pointer, where nothing had
    /// set them.
    pub unset: bool,
    /// The new machine code took part, not only the values.
    pub code: bool,
    pub missed: Option<Missed>,
    /// Places in the function that call others, and those where an argument may be missing, because the
    /// called function ran too long to tell.
    pub calls: (u64, u64),
    /// Registers that the original left alone in every call that came back, none if there was no such call.
    pub spared: RegSet,
}

/// What no compared call entered.
#[derive(Clone, Debug, Default, PartialEq, Keep)]
pub struct Missed {
    /// Blocks, and how many the function has.
    pub blocks: (usize, usize),
    /// Where the ways into them begin, by the addresses of the original. Those that pass the most on to
    /// calls and memory come first.
    pub at: Vec<u64>,
}

impl Missed {
    fn of(f: &Func, reached: &BTreeSet<Bb>) -> Missed {
        let (mut all, mut left) = (BTreeSet::from([ENTRY]), vec![ENTRY]);
        let mut at = BTreeMap::new();
        while let Some(b) = left.pop() {
            for e in f.edges(b) {
                if reached.contains(&b) && !reached.contains(&e.to) {
                    let x = f.block(e.to);
                    let first = x.insts.iter().map(|v| f.inst(*v).from).find(|a| *a != 0);
                    let passes =
                        x.insts.iter().filter(|v| f.effects(**v).writes).map(|v| f.args(*v).len()).sum::<usize>();
                    let most: &mut usize = at.entry(first.unwrap_or(x.from)).or_default();
                    *most = passes.max(*most)
                }
                if all.insert(e.to) {
                    left.push(e.to)
                }
            }
        }
        let mut at: Vec<(u64, usize)> = at.into_iter().collect();
        at.sort_by_key(|a| std::cmp::Reverse(a.1));
        Missed { blocks: (all.difference(reached).count(), all.len()), at: at.into_iter().map(|a| a.0).collect() }
    }

    fn text(&self) -> String {
        let (n, all) = self.blocks;
        if n == 0 {
            return String::new();
        }
        let at = self.at.iter().take(2).map(|a| format!("{a:#x}")).collect::<Vec<_>>().join(", ");
        let more = if self.at.len() > 2 { ", ..." } else { "" };
        format!(", {n} of {} not reached: {at}{more}", some(all as u64, "block"))
    }
}

impl Checked {
    pub fn passed(&self) -> u64 {
        if self.bad.is_some() {
            0
        } else {
            self.recorded + self.random + self.sought
        }
    }

    pub fn text(&self) -> String {
        if let Some(b) = &self.bad {
            return format!("DIFFERS with {}: {} (since the {})", b.with, b.what, b.stage);
        }
        let gaps = self.gaps_in_order();
        if self.passed() == 0 {
            return match self.nothing() {
                Some(w) => format!("not checked: {w}"),
                None => "not checked: no call of the run entered it, --check 50 tries random arguments".into(),
            };
        }
        let part = |good: u64, all: u64, what: &str| match good {
            0 => None,
            n if n == all => Some(some(n, what)),
            n => Some(format!("{n} of {}", some(all, what))),
        };
        let l = [
            match self.more && self.recorded > 0 {
                true => Some(format!("{} of more than {} of the run", self.recorded, some(self.runs, "call"))),
                false => part(self.recorded, self.runs, "call").map(|t| t + " of the run"),
            },
            part(self.random, self.tried, "random call"),
            part(self.sought, self.sought, "call").map(|t| t + " that a search found"),
        ];
        let led = match self.led {
            n if n > 0 && self.recorded + self.random > 0 => {
                format!(", which reached {}", some(n as u64, "more block"))
            }
            _ => String::new(),
        };
        let is_cut = self.stopped && self.missed.as_ref().is_some_and(|m| m.blocks.0 > 0);
        let left = gaps.iter().take(2).filter(|g| g.1 > 0).map(|(w, n)| match w == CRASHES {
            true => format!(", {n} {} in the original", if *n == 1 { "crashes" } else { "crash" }),
            false => format!(", {n} not usable: {w}"),
        });
        let cut = match self.calls {
            (_, 0) => String::new(),
            (all, n) => format!(", {n} of {} in it not followed to the end", some(all, "call")),
        };
        format!(
            "same as the original in {}{led}{}{}{}{}{}{cut}{}",
            l.into_iter().flatten().collect::<Vec<_>>().join(" and "),
            if self.thrown > 0 {
                format!(", {} up to a call that never came back", self.thrown)
            } else {
                String::new()
            },
            left.collect::<String>(),
            if self.unset { ", without words that nothing set before" } else { "" },
            self.missed.as_ref().map_or(", the ways that they take are not known".into(), Missed::text),
            if is_cut { ", the search for calls ended at its limit" } else { "" },
            if self.code { "" } else { ", without its machine code" }
        )
    }

    fn gaps_in_order(&self) -> Vec<&(String, u64)> {
        let mut gaps: Vec<&(String, u64)> = self.gaps.iter().collect();
        gaps.sort_by_key(|g| std::cmp::Reverse(g.1));
        gaps
    }

    /// The most frequent reason why calls could not be compared.
    pub fn nothing(&self) -> Option<String> {
        self.gaps_in_order().first().map(|(w, n)| match w == CRASHES {
            true => format!("{w} in {}", some(*n, "call")),
            false => w.clone(),
        })
    }

    /// Only random calls were compared, because no call of the run entered it.
    pub fn is_only_random(&self) -> bool {
        self.runs == 0 && self.passed() > 0
    }

    /// Nothing could be compared, for this reason.
    fn none(why: String) -> Checked {
        Checked { gaps: vec![(why, 0)], ..Checked::default() }
    }

    fn gap(&mut self, why: String) {
        match self.gaps.iter().position(|g| g.0 == why) {
            Some(i) => self.gaps[i].1 += 1,
            None => self.gaps.push((why, 1)),
        }
    }
}

pub struct Dice(pub u64);

impl Dice {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ z >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ z >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ z >> 31
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }

    fn number(&mut self) -> u64 {
        match self.below(8) {
            0..=2 => self.below(20),
            3 => self.below(300),
            4 => [0, 1, 0x7f, 0x80, 0xff, 0x7fff_ffff, 0x8000_0000, u32::MAX as u64, u64::MAX][self.below(9) as usize],
            5 => self.below(20).wrapping_neg(),
            _ => self.next() >> self.below(60),
        }
    }
}

/// The parameters from which addresses are calculated.
pub fn pointers(f: &Func) -> Vec<bool> {
    let mut from: HashMap<Val, Vec<Val>> = HashMap::new();
    for b in f.ids() {
        for e in f.edges(b) {
            for (p, a) in f.block(e.to).params.iter().zip(&e.args) {
                from.entry(*p).or_default().push(*a)
            }
        }
    }
    let first = &f.block(pretend_ssa::ENTRY).params;
    let mut out = vec![false; first.len()];
    let mut work: Vec<Val> = vec![];
    super::each(f, |v| {
        if matches!(f.op(v), Op::Load(_) | Op::Store(_)) {
            work.push(f.args(v)[0])
        }
    });
    let mut seen = BTreeSet::new();
    while let Some(v) = work.pop() {
        if !seen.insert(v) {
            continue;
        }
        if let Some(i) = first.iter().position(|p| *p == v) {
            out[i] = true
        }
        work.extend(from.get(&v).into_iter().flatten());
        match f.op(v) {
            Op::Add => work.extend(f.args(v)),
            Op::Sub | Op::Zext | Op::Sext => work.push(f.args(v)[0]),
            _ => {}
        }
    }
    out
}

#[derive(Clone, PartialEq)]
enum Given {
    Number(u64),
    /// An address in one of the areas.
    Area(usize, u64),
    Real(f64),
}

/// The name of a recorded call: its number among those of the run, or of the branch that it is in.
fn named(all: &[Arrival], i: usize) -> String {
    let a = &all[i];
    let is_beside = |b: &&Arrival| match a.scene {
        None => b.scene.is_none(),
        Some(_) => b.scene.is_some() && b.at.branch == a.at.branch,
    };
    let n = all[..=i].iter().filter(is_beside).count();
    match a.scene {
        None => format!("call {n} of the run"),
        Some(_) => format!("call {n} in {}", Session::branch_name(a.at.branch)),
    }
}

/// Free memory for the arguments of a call, behind a page to return to.
pub(super) fn room(m: &Machine, bits: u32) -> Option<u64> {
    let (from, top) = if bits == 32 { (0x1000_0000, 0x7000_0000) } else { (0x5000_0000_0000, 0x5fff_0000_0000) };
    m.cpu.mem.find_free(from, top, PAGE + AREAS as u64 * (AREA + PAGE), 0x1_0000)
}

pub(super) fn areas(room: u64) -> [u64; AREAS] {
    std::array::from_fn(|i| room + PAGE + i as u64 * (AREA + PAGE))
}

/// Calls that a search can begin with, each with another kind of content in memory, and their areas.
pub(super) fn first_calls(s: &Scene, f: &Func, base: &Snap, brake: &Brake, most: usize) -> Vec<(Start, [u64; AREAS])> {
    let (pointers, mut dice) = (pointers(f), Dice(f.at.rotate_left(32)));
    let one = |style: u64| {
        let c = Case { style, ..Case::new(f, &pointers, &mut dice) };
        let start = c.start(s, f, base, brake)?;
        let mut back = [0; 8];
        start.snap.mem.peek(start.snap.regs.sp(), &mut back[..s.word()]);
        Some((start, areas(u64::from_le_bytes(back))))
    };
    // without arguments all of them would be the same
    let most = if f.abi.params.is_empty() { most.min(1) } else { most };
    [0, 3, 1, 4].into_iter().take(most).filter_map(one).collect()
}

/// Arguments and content of memory for one call.
#[derive(Clone)]
struct Case {
    args: Vec<Given>,
    style: u64,
    seed: u64,
}

impl Case {
    fn new(f: &Func, pointers: &[bool], d: &mut Dice) -> Case {
        let mut n = 0;
        let args = f.abi.params.iter().enumerate().map(|(i, p)| {
            if !p.ty.is_int() {
                return Given::Real(
                    [0.0, 1.0, -2.5, d.below(1000) as f64, d.below(1000) as f64 / 7.0][d.below(5) as usize],
                );
            }
            if pointers.get(i) == Some(&true) && d.below(12) > 0 {
                n += 1;
                return Given::Area((n - 1) % AREAS, 64 * d.below(3));
            }
            Given::Number(d.number() & p.ty.mask())
        });
        Case { args: args.collect(), style: d.below(5), seed: d.next() }
    }

    fn fill(&self, areas: &[u64], bits: u32) -> Vec<Vec<u8>> {
        let mut d = Dice(self.seed);
        let word = bits as usize / 8;
        let one = |d: &mut Dice| -> Vec<u8> {
            let n = AREA as usize;
            match self.style {
                0 => vec![0; n],
                1 => {
                    // texts of different lengths
                    let mut b = vec![0; n];
                    let mut at = 0;
                    while at < n {
                        let len = d.below(24) as usize;
                        for x in b.iter_mut().skip(at).take(len) {
                            *x = b"abcdefgh XYZ0123456789-,."[d.below(25) as usize]
                        }
                        at += (len + 1).next_multiple_of(if at < 256 { 64 } else { 8 })
                    }
                    b
                }
                2 => (0..n).map(|_| d.next() as u8).collect(),
                3 => (0..n / 4).flat_map(|_| (d.below(100) as u32).to_le_bytes()).collect(),
                _ => (0..n / word)
                    .flat_map(|_| {
                        let v =
                            if d.below(3) == 0 { d.below(50) } else { areas[d.below(4) as usize] + 64 * d.below(16) };
                        v.to_le_bytes()[..word].to_vec()
                    })
                    .collect(),
            }
        };
        areas.iter().map(|_| one(&mut d)).collect()
    }

    fn text(&self, f: &Func) -> String {
        let l = f.abi.params.iter().zip(&self.args).map(|(p, a)| match a {
            Given::Number(n) => format!("{} = {n:#x}", p.at),
            Given::Area(i, 0) => format!("{} = buffer {}", p.at, i + 1),
            Given::Area(i, n) => format!("{} = buffer {} + {n:#x}", p.at, i + 1),
            Given::Real(r) => format!("{} = {r}", p.at),
        });
        let l: Vec<String> = l.collect();
        let has = self.args.iter().any(|a| matches!(a, Given::Area(..)));
        let what = ["zeros", "texts", "random bytes", "small numbers", "pointers"][self.style as usize % 5];
        match (l.is_empty(), has) {
            (true, _) => "no arguments".into(),
            (_, true) => format!("{} ({what} in the buffers)", l.join(", ")),
            _ => l.join(", "),
        }
    }

    /// The machine as it is at the entry of the function with these arguments.
    fn start(&self, s: &Scene, f: &Func, base: &Snap, brake: &Brake) -> Option<Start> {
        let mut m = crate::acts::machine(base, false, brake);
        // the last moment of a 32-bit program is in the 64-bit part of Windows
        if s.bits == 32 && m.cpu.regs.bits == 64 {
            (m.cpu.regs.bits, m.cpu.regs.seg[1]) = (32, 0x23)
        }
        let place = room(&m, s.bits)?;
        // a return address that no code of the program has
        m.cpu.mem.map_zero(place, PAGE, R | W | X);
        m.cpu.poke(place, &[0xcc; 16]);
        let areas = areas(place);
        for (a, b) in areas.iter().zip(self.fill(&areas, s.bits)) {
            m.cpu.mem.map_zero(*a, AREA, R | W);
            m.cpu.poke(*a, &b);
        }
        let word = s.word();
        let sp = (m.cpu.regs.sp() & !(PAGE - 1)).checked_sub(PAGE)? + 0x800 - word as u64;
        let page = sp & !(PAGE - 1);
        // the new pages belong to the stack, otherwise they look like something else that is below it
        let stack = m.cpu.mem.region(m.cpu.regs.sp()).or_else(|| m.cpu.mem.region(sp));
        let (tag, base) = stack.map_or((0, page), |r| (r.tag, r.base));
        for p in (0..=STACK).map(|n| page.wrapping_add(PAGE).wrapping_sub(n * PAGE)) {
            if m.cpu.mem.prot(p).is_none_or(|b| b & (R | W) != R | W) {
                m.cpu.mem.map(p, PAGE, R | W, Back::Zero, 0, tag, base)
            }
        }
        m.cpu.flush();
        m.cpu.regs.r[4] = sp;
        m.cpu.poke(sp, &place.to_le_bytes()[..word]);
        for (p, a) in f.abi.params.iter().zip(&self.args) {
            let v = match a {
                Given::Number(n) => *n,
                Given::Area(i, n) => areas[*i] + n,
                Given::Real(r) => r.to_bits(),
            };
            match p.at {
                Spot::Reg(n) => m.cpu.regs.r[n as usize & 15] = v,
                Spot::Vec(n @ 16..) => put_vector(&mut m.cpu.regs, n, &[v, 0, 0, 0, 0, 0, 0, 0], 64),
                Spot::Vec(n) => m.cpu.regs.v[n as usize].0 = [v, 0, 0, 0],
                Spot::Mask(n) => m.cpu.regs.r[reg::K0 as usize + (n & 7) as usize] = v,
                Spot::Stack(n) => {
                    m.cpu.poke(
                        sp.wrapping_add(n as i64 as u64),
                        &v.to_le_bytes()[..(p.ty.bytes() as usize).clamp(1, 8)],
                    );
                }
                _ => {}
            }
        }
        m.cpu.regs.pc = f.at;
        m.cpu.regs.set_eflags(0x202);
        Some(Start { snap: Arc::new(m.snap()), what: self.text(f), random: true })
    }

    /// The same call with one thing less in it.
    fn smaller(&self) -> Vec<Case> {
        let mut out = vec![];
        if self.style != 0 && self.args.iter().any(|a| matches!(a, Given::Area(..))) {
            out.push(Case { style: 0, ..self.clone() });
            out.push(Case { style: 3, ..self.clone() })
        }
        for (i, a) in self.args.iter().enumerate() {
            let Given::Number(n) = a else { continue };
            for v in [0, 1, n & 0xf, n & 0xff, n & 0xffff, n >> 1] {
                if v < *n {
                    let mut c = self.clone();
                    c.args[i] = Given::Number(v);
                    out.push(c)
                }
            }
        }
        out
    }
}

/// The function with other content in everything that has no defined value.
fn poisoned(f: &Func) -> Func {
    let mut g = f.clone();
    for i in &mut g.insts {
        if matches!(i.op, Op::Undef) && i.ty.is_int() {
            i.op = Op::Con(0x5bad_f00d_5bad_f00d & i.ty.mask())
        }
    }
    g
}

/// Blocks behind decisions of a recovered function that are none in the simplified one, for example because a
/// choice between two values took their place. Its own blocks do not tell whether a call went there.
fn sides(raw: &Func, f: &Func) -> Vec<u64> {
    let (mut all, mut left) = (BTreeSet::from([ENTRY]), vec![ENTRY]);
    while let Some(b) = left.pop() {
        left.extend(f.edges(b).iter().map(|e| e.to).filter(|b| all.insert(*b)))
    }
    let there: BTreeSet<u64> = all.iter().map(|b| f.block(*b).from).collect();
    let mut ways = vec![0; raw.blocks.len()];
    raw.blocks.iter().flat_map(|b| b.end.edges()).for_each(|e| ways[e.to.0 as usize] += 1);
    let mut out = BTreeSet::new();
    for b in raw.blocks.iter().filter(|b| matches!(b.end, End::If(..) | End::Switch(..))) {
        let to = b.end.edges().into_iter().filter(|e| ways[e.to.0 as usize] == 1).map(|e| raw.block(e.to).from);
        out.extend(to.filter(|at| *at != 0 && !there.contains(at)))
    }
    out.into_iter().take(MOST_SIDES).collect()
}

/// Whether a flag from before the function decides something in it. No convention passes flags, so the
/// code begins in the middle of a function. An interpreter saves all flags to its own stack first, which
/// decides nothing as long as no load reads them there.
fn is_piece(f: &Func) -> bool {
    if !f.notes.iter().any(|n| n == "uses a flag before it has a value") {
        return false;
    }
    let (mut from, mut saved) = (HashSet::new(), vec![]);
    super::each(f, |v| {
        if f.op(v) == Op::Undef && f.ty(v) == Ty::I1 {
            from.insert(v);
        }
    });
    let (mut before, mut used) = (0, false);
    while before != from.len() {
        before = from.len();
        super::each(f, |v| match (f.op(v), f.args(v)) {
            (_, all) if !all.iter().any(|a| from.contains(a)) => {}
            (Op::Store(Mem::FLAT), [at, x]) => match f.op(*at) {
                Op::Stack(n) if n < 0 => saved.push((n, n + f.ty(*x).bytes() as i64)),
                _ => used = true,
            },
            _ if f.is_pure(v) => {
                from.insert(v);
            }
            _ => used = true,
        })
    }
    f.blocks.iter().for_each(|b| b.end.each(|v| used |= from.contains(&v)));
    super::each(f, |v| {
        if let (Op::Load(_) | Op::LoadMask(..), Op::Stack(n)) =
            (f.op(v), f.args(v).first().map_or(Op::Undef, |a| f.op(*a)))
        {
            used |= saved.iter().any(|s| n < s.1 && s.0 < n + f.ty(v).bytes() as i64)
        }
    });
    used
}

pub fn has_undefined(f: &Func) -> bool {
    let mut any = false;
    super::each(f, |v| any |= matches!(f.op(v), Op::Undef));
    any
}

/// A place that the comparison does not carry over between the original and the function.
fn uncompared(f: &Func) -> Option<String> {
    let fits = |at: Spot, ty: Ty| match at {
        Spot::Reg(_) | Spot::Stack(_) | Spot::Flags | Spot::Mask(_) => true,
        Spot::Vec(n) => n < 32,
        Spot::St(_) => ty == Ty::F80,
        _ => false,
    };
    let part = |p: &Part| (!fits(p.at, p.ty)).then(|| format!("{:?}", p.at).to_lowercase());
    let of = |a: &Abi| a.params.iter().chain(&a.rets).find_map(part);
    let mut found = of(&f.abi);
    super::each(f, |v| {
        if found.is_some() {
            return;
        }
        found = match f.op(v) {
            Op::Call(n) => of(&f.calls[n as usize].abi),
            Op::Native(n) => {
                let n = &f.natives[n as usize];
                let i = Decoder::with_ip(f.bits, &n.code, n.at, DecoderOptions::NONE).decode();
                let one = |at: Place, ty: Ty| match at {
                    // the instruction moves the top of the stack that these are counted from
                    Place::Fixed(s @ Spot::St(_)) => Some(s.to_string()),
                    Place::Fixed(s) => part(&Part { at: s, ty }),
                    Place::Operand(k) => {
                        let r = i.op_register(k as u32);
                        let fits = r.is_gpr() || r.is_xmm() || r.is_ymm() || r.is_zmm() || r.is_k();
                        (!fits).then(|| format!("{r:?}").to_lowercase())
                    }
                    Place::Address(_) => None,
                };
                let ins = n.ins.iter().zip(&n.args).map(|(p, a)| (*p, f.ty(*a)));
                ins.chain(n.outs.iter().copied()).find_map(|(p, ty)| one(p, ty))
            }
            _ => None,
        }
    });
    found.map(|p| format!("it uses {p}, which the comparison does not cover"))
}

pub struct Job<'a> {
    pub s: &'a Scene,
    pub raw: &'a Func,
    pub f: &'a Func,
    pub code: Option<&'a Emitted>,
    pub compiled: bool,
    pub brake: &'a Brake,
    /// The addresses of the instructions that the recovery followed, and of functions whose calls it left out.
    pub followed: &'a [u64],
    /// Instructions of the longest call so far. Hidden code can need very many of them.
    pub longest: Cell<u64>,
    /// Instructions of all calls of the run.
    pub work: Cell<u64>,
    /// Calls that were the same up to one that never came back.
    pub thrown: Cell<u64>,
    /// Whether a comparison left out words that nothing had set.
    pub unset: Cell<bool>,
    /// Blocks that the calls entered which were the same, unless one could not be followed.
    pub reached: RefCell<Option<BTreeSet<Bb>>>,
    pub places: RefCell<Places>,
    pub cut: RefCell<BTreeSet<u64>>,
    /// Registers that the original left alone in every call that came back so far.
    pub spared: Cell<Option<RegSet>>,
    pub said: Option<&'a Said>,
    /// The type of the result as it was given, if all 32 bits are compared.
    pub short: Option<Ty>,
}

/// A type from the user, as far as the result goes.
pub struct Said {
    pub name: String,
    pub proto: Proto,
    pub signed: bool,
    /// How many bytes of the result a caller of the run uses, if the type has less, and where.
    pub used: Cell<Option<(u32, u64)>>,
}

impl Said {
    fn better(&self, bytes: u32) -> String {
        let bytes = if bytes > 4 { 8 } else { 4 };
        let p = Proto { ret: Type::Int { bytes, signed: true }, ..self.proto.clone() };
        format!("--type \"{}\" gives it back", pretend_image::decl::function(&self.name, &p))
    }

    /// Why the type does not go with a caller that uses this part of a register.
    fn against(&self, f: &Func, short: Option<Ty>, at: Spot, u: &Use) -> Option<String> {
        if at != Spot::Reg(0) {
            return None;
        }
        let given = f.abi.rets.iter().find(|p| p.at == at).map(|p| short.unwrap_or(p.ty).bytes());
        let (n, better) = (u.size(), self.better(u.size()));
        let what = match given {
            Some(k) => {
                self.used.set(Some((n, u.from)));
                format!("uses {n} bytes of {at} at {:#x}, and the type gives back {k}", u.from)
            }
            None if f.abi.rets.is_empty() => {
                format!("uses {} at {:#x}, and the type says that nothing is given back", u.name(at), u.from)
            }
            None => return None,
        };
        Some(format!("the caller {what}. {better}"))
    }

    /// Why a result of the original is more than what the type gives back, if a caller uses all of it.
    fn loses(&self, ty: Ty, whole: u64) -> Option<String> {
        let (n, from) = self.used.get()?;
        let shift = 64 - ty.bits();
        let part = if self.signed { ((whole << shift) as i64 >> shift) as u64 } else { whole & ty.mask() };
        let (part, whole, k) = (part as u32, whole as u32, ty.bytes());
        let what =
            format!("uses {n} bytes of rax at {from:#x}, and the type gives back {k}: {part:#x}, not {whole:#x}");
        (part != whole).then(|| format!("the caller {what}. {}", self.better(n)))
    }
}

enum One {
    Same,
    Useless(String),
    Bad(&'static str, String),
}

impl Job<'_> {
    /// Compares values with the original. Bits of the results that the recovered function itself calls
    /// undefined cannot differ.
    fn by_values(&self, t: &mut Stage, f: &Func, was: &Outcome) -> Option<String> {
        let mut now = t.values(f, was);
        let mut d = t.differs(f, was, &now, false)?;
        if was.how == How::Back && now.how == How::Back && now.other.is_none() && has_undefined(f) {
            let reached = std::mem::take(&mut t.reached);
            let again = t.values(&poisoned(f), was);
            if again.how == How::Back {
                let free = loose::free(f, &reached, Some((&now.rets[..], &again.rets[..])));
                loose::adopt(&mut now.rets, &was.rets, &free);
                d = t.differs(f, was, &now, false)?
            }
        }
        self.excused(t, f, was, now, d, false)
    }

    /// What is left of a difference without bytes that the original itself only copied from the stack, where
    /// nothing had set them, and those that depend on where the stack is. The original decides, so a value that
    /// the new code forgets still differs.
    fn excused(&self, t: &mut Stage, f: &Func, was: &Outcome, now: Outcome, d: String, code: bool) -> Option<String> {
        let mut now = now;
        if now.other.is_some() || now.how != was.how {
            return Some(d);
        }
        let (mut left, mut parts) = t.placed(f, was);
        if let Some((more, l)) = t.leftovers(f, was) {
            left.extend(more);
            parts.iter_mut().zip(l).for_each(|(a, b)| *a |= b)
        }
        for ((w, n), part) in was.rets.iter().zip(&mut now.rets).zip(parts) {
            let (x, y) = (eval::bytes(w), eval::bytes(n));
            if apart(&x, &y) & !part == 0 && x[16..] == y[16..] {
                *n = *w
            }
        }
        t.unset = left;
        let d = t.differs(f, was, &now, code);
        t.unset.clear();
        self.unset.set(self.unset.get() || d.is_none());
        d
    }

    fn one(&self, start: &Start) -> One {
        self.one_in(self.s, start)
    }

    /// Compares a call with what is known where it was made.
    fn one_in(&self, s: &Scene, start: &Start) -> One {
        match self.try_in(s, start) {
            // code that was stopped in the middle looks like code without an end
            One::Bad(..) if self.brake.on() => One::Useless("the time was up".into()),
            one => one,
        }
    }

    fn try_in(&self, s: &Scene, start: &Start) -> One {
        let room = self.code.map_or(0, |e| e.bytes.len() as u64);
        let Some(mut t) = Stage::new(s, self.f.at, start, self.f, room, self.compiled, self.brake) else {
            return One::Useless("there is no room for a second copy".into());
        };
        t.followed = self.followed;
        t.random = start.random;
        t.exact = is_fixed(self.raw);
        t.named = (!s.hidden.is_empty()).then(|| s.named_data());
        if start.random {
            t.limit = self.longest.get().saturating_mul(8).clamp(SHORTEST, LONGEST)
        }
        t.places = self.places.take();
        let mut was = t.original(self.f);
        self.places.replace(std::mem::take(&mut t.places));
        if !start.random {
            self.longest.set(self.longest.get().max(was.steps));
            self.work.set(self.work.get() + was.steps)
        }
        if let Err(e) = Stage::is_usable(&was) {
            return One::Useless(e);
        }
        if was.how == How::Stopped {
            t.values(self.f, &was);
            if t.alone || self.code.is_some_and(|e| t.emitted(self.f, e, &was).is_ok() && t.alone) {
                was = t.up_to_last(self.f, was)
            }
        }
        if was.how == How::Back {
            let (new, old) = (t.spared(&was), self.spared.get());
            self.spared.set(Some(old.map_or(new, |o| o.both(new))))
        }
        // registers that the original leaves alone and that its caller uses later
        let mut stay = vec![];
        if !start.random && was.how == How::Back {
            let a = &self.f.abi;
            let given = |s: Spot, u: &Use| {
                let known = |p: &Part| p.at == s && (p.ty.bytes() as u32 >= u.size() || matches!(s, Spot::St(_)));
                a.keeps.has(s) || a.rets.iter().any(known)
            };
            for (s, u) in t.read_later().into_iter().filter(|(s, u)| !given(*s, u)) {
                if !t.is_untouched(&was, s, &u) {
                    if let Some(text) = self.said.and_then(|x| x.against(self.f, self.short, s, &u)) {
                        return One::Bad("type", text);
                    }
                    let text = format!("the caller uses {} at {:#x}, which is no result here", u.name(s), u.from);
                    return One::Bad("recovery", text);
                }
                stay.push((s, u))
            }
        }
        if let (Some(said), Some(ty), How::Back) = (self.said, self.short, &was.how) {
            if let Some(text) = said.loses(ty, was.regs.r[0]) {
                return One::Bad("type", text);
            }
        }
        if Stage::is_big(&was) {
            return One::Useless(BIG.into());
        }
        if let Some(e) = t.habits(self.f, &was) {
            return One::Bad("recovery", format!("the original {e}"));
        }
        let last = match self.code {
            Some(e) => {
                let now = match t.emitted(self.f, e, &was) {
                    Ok(n) => n,
                    Err(e) => return One::Bad("new code", e),
                };
                let changed = |x: &&(Spot, Use)| now.how == How::Back && !t.same_part(&was.regs, &now.regs, x.0, &x.1);
                if let Some((s, u)) = stay.iter().find(changed) {
                    let text = format!("changes {}, which the caller still uses at {:#x}", u.name(*s), u.from);
                    return One::Bad("new code", text);
                }
                t.differs(self.f, &was, &now, true)
            }
            None => self.by_values(&mut t, self.f, &was),
        };
        let Some(last) = last else {
            // a value that the new code forgets may be there from before by chance
            return match self.code.and_then(|e| self.by_chance(&mut t, e, &was)) {
                Some(d) => One::Bad("new code", d),
                None => self.same(&mut t, &was),
            };
        };
        let bad = |t: &Stage, stage: &'static str, what: String| match t.unnamed.as_ref().or(t.missing.as_ref()) {
            Some(m) => One::Bad(stage, format!("{what}, {m}")),
            None => One::Bad(stage, what),
        };
        if let Some(d) = self.by_values(&mut t, self.raw, &was) {
            return bad(&t, "recovery", d);
        }
        if self.code.is_none() {
            return bad(&t, "simplification", last);
        }
        match self.by_values(&mut t, self.f, &was) {
            Some(d) => bad(&t, "simplification", d),
            None => match self.undefined(&mut t, &was, last, false) {
                Some(d) => bad(&t, "new code", d),
                None => self.same(&mut t, &was),
            },
        }
    }

    /// Everything is the same, unless a called function only gets an argument by chance.
    fn same(&self, t: &mut Stage, was: &Outcome) -> One {
        let unnamed = |t: &mut Stage, f: &Func| {
            let how = t.values(f, was).how;
            let reached = std::mem::take(&mut t.reached);
            if t.unnamed.is_none() && t.lucky {
                // what was on the stack before may be the right value too
                t.other_stack = true;
                t.values(f, was);
                t.other_stack = false
            }
            (t.unnamed.take(), how, reached)
        };
        let (what, how, mut reached) = unnamed(t, self.f);
        if let Some(w) = what {
            return One::Bad(if unnamed(t, self.raw).0.is_some() { "recovery" } else { "simplification" }, w);
        }
        self.cut.borrow_mut().append(&mut t.cut);
        self.thrown.set(self.thrown.get() + (was.how == How::Left) as u64);
        // machine code does not tell its blocks
        let followed = self.code.is_none() || how == was.how;
        let mut all = self.reached.borrow_mut();
        match &mut *all {
            Some(l) if followed => l.append(&mut reached),
            _ => *all = None,
        }
        One::Same
    }

    /// How the new code differs with other bytes on the stack below it.
    fn by_chance(&self, t: &mut Stage, e: &Emitted, was: &Outcome) -> Option<String> {
        t.other_stack = true;
        let now = t.emitted(self.f, e, was);
        t.other_stack = false;
        let d = now.map_or_else(Some, |now| t.differs(self.f, was, &now, true))?;
        self.undefined(t, was, d, true)
    }

    /// How the new code still differs without the bits of the results that have no defined value in the function.
    fn undefined(&self, t: &mut Stage, was: &Outcome, last: String, other_stack: bool) -> Option<String> {
        let Some(e) = self.code else { return Some(last) };
        let mut free = vec![];
        if has_undefined(self.f) {
            let a = t.values(self.f, was);
            let reached = std::mem::take(&mut t.reached);
            let b = t.values(&poisoned(self.f), was);
            let is_back = a.how == How::Back && b.how == How::Back;
            free = loose::free(self.f, &reached, is_back.then_some((&a.rets[..], &b.rets[..])))
        }
        t.other_stack = other_stack;
        let now = t.emitted(self.f, e, was);
        t.other_stack = false;
        let Ok(mut now) = now else { return Some(last) };
        loose::adopt(&mut now.rets, &was.rets, &free);
        let last = t.differs(self.f, was, &now, true)?;
        self.excused(t, self.f, was, now, last, true)
    }

    pub fn run(&self, recorded: &[Arrival], base: Option<&Snap>, random: u64, seeker: Option<&mut Seeker>) -> Checked {
        if is_piece(self.f) {
            let (with, what) =
                ("a flag that the caller set".into(), "it is used here, so this is a piece of another function".into());
            return Checked { asked: random, bad: Some(Bad { stage: "recovery", with, what }), ..Checked::default() };
        }
        let mut out = self.calls(recorded, base, random);
        let searches = seeker.is_some();
        if let Some(s) = seeker.filter(|_| out.bad.is_none() && !self.brake.on()) {
            self.further(&mut out, s)
        }
        // a search that was cut off, or that had no time to begin, may have had more to try
        out.stopped |= searches && self.brake.on();
        self.summed_up(out)
    }

    /// Adds what all calls together showed.
    fn summed_up(&self, out: Checked) -> Checked {
        let (missed, spared) = (self.missed(), self.spared.get().unwrap_or_default());
        let calls = (self.places.borrow().len() as u64, self.cut.borrow().len() as u64);
        Checked { missed, calls, thrown: self.thrown.get(), spared, ..out }
    }

    fn missed(&self) -> Option<Missed> {
        self.reached.borrow().as_ref().map(|l| Missed::of(self.f, l))
    }

    /// Goes on with calls that a search finds for blocks that no call entered so far, then for both sides of
    /// choices. As long as no call could be compared at all, any that comes back will do.
    fn further(&self, out: &mut Checked, s: &mut Seeker) {
        fn found(s: &mut Seeker, goals: &[u64]) -> Vec<(Input, Start)> {
            s.look(goals).into_iter().map(|f| (f.input, f.start)).collect()
        }
        let goals = |out: &Checked| match self.missed() {
            _ if out.passed() == 0 => vec![self.f.at],
            missed => missed.map_or(vec![], |m| m.at),
        };
        let mut sides = sides(self.raw, self.f);
        let mut key = [goals(out), sides.clone()].concat();
        if key.is_empty() {
            return;
        }
        // the search begins with other calls if other arguments are addresses, or once more calls were recorded
        key.extend(pointers(&s.l.f).into_iter().map(u64::from).chain([s.origin()]));
        let before = self.missed().map_or(0, |m| m.blocks.0);
        let old = lock(&s.l.found.sought).get(&key).cloned();
        let mut next: Vec<(Input, Start)> = match &old {
            Some(o) => o.calls.iter().filter_map(|i| Some((i.clone(), s.again(i)?))).collect(),
            None => vec![],
        };
        let mut calls = vec![];
        loop {
            for (input, start) in next {
                let one = self.one(&start);
                out.unset = self.unset.get();
                match one {
                    One::Same => {
                        out.sought += 1;
                        calls.push(input)
                    }
                    One::Useless(_) => {}
                    One::Bad(stage, what) => {
                        out.bad = Some(Bad { stage, with: start.what, what });
                        return;
                    }
                }
            }
            if old.is_some() || self.brake.on() {
                break;
            }
            next = found(s, &goals(out));
            if next.is_empty() {
                sides.retain(|at| !s.entered(*at));
                next = found(s, &sides)
            }
            if next.is_empty() {
                break;
            }
        }
        if self.brake.on() {
            out.gap("the time was up".into())
        }
        if let Some(m) = self.missed() {
            out.led = before.saturating_sub(m.blocks.0)
        }
        out.stopped = old.as_ref().map_or(s.stopped, |o| o.stopped);
        if old.is_none() && !self.brake.on() {
            lock(&s.l.found.sought).insert(key, Sought { calls, stopped: s.stopped });
        }
    }

    fn calls(&self, recorded: &[Arrival], base: Option<&Snap>, random: u64) -> Checked {
        let mut out = Checked {
            code: self.code.is_some(),
            runs: recorded.len().min(RECORDED) as u64,
            more: recorded.len() > RECORDED,
            asked: random,
            ..Checked::default()
        };
        for (i, a) in recorded.iter().take(RECORDED).enumerate() {
            if i >= FEWEST && self.work.get() > MOST_WORK {
                break;
            }
            if self.brake.on() {
                out.gap("the time was up".into());
                return out;
            }
            let regs = &a.snap.regs;
            let args = self.f.abi.params.iter().filter_map(|p| match p.at {
                Spot::Reg(n) => Some(format!("{} = {:#x}", p.at, regs.r[n as usize & 15] & p.ty.mask())),
                _ => None,
            });
            let args = args.collect::<Vec<_>>().join(", ");
            let args = if args.is_empty() { args } else { format!(", {args}") };
            let what = format!("{}{args}", named(recorded, i));
            let start = Start { snap: a.snap.clone(), what, random: false };
            let one = self.one_in(a.scene.as_deref().unwrap_or(self.s), &start);
            out.unset = self.unset.get();
            match one {
                One::Same => out.recorded += 1,
                One::Useless(e) => out.gap(e),
                One::Bad(stage, what) => {
                    out.bad = Some(Bad { stage, with: start.what, what });
                    return out;
                }
            }
        }
        let Some(base) = base.filter(|_| random > 0) else { return out };
        let mut dice = Dice(self.f.at);
        let pointers = pointers(self.f);
        let mut long = 0;
        while out.tried < random
            && (out.random > 0 || out.tried < MOST_USELESS)
            && (long < MOST_LONG || out.passed() == 0)
        {
            if self.brake.on() {
                out.gap("the time was up".into());
                break;
            }
            let c = Case::new(self.f, &pointers, &mut dice);
            let r = c.start(self.s, self.f, base, self.brake).map(|s| self.one(&s));
            out.unset = self.unset.get();
            match r {
                None => {
                    out.gap("there is no room for arguments".into());
                    break;
                }
                Some(One::Same) => (out.random, out.tried) = (out.random + 1, out.tried + 1),
                Some(One::Useless(e)) => {
                    out.tried += 1;
                    long += (e == LONG || e == BIG) as u64;
                    out.gap(e)
                }
                Some(One::Bad(stage, what)) => {
                    let (c, stage, what) = self.smallest(base, c, stage, what);
                    out.bad = Some(Bad { stage, with: c.text(self.f), what });
                    break;
                }
            }
            if self.f.abi.params.is_empty() && out.tried >= 3 {
                break;
            }
        }
        out
    }

    fn smallest(
        &self,
        base: &Snap,
        mut c: Case,
        mut stage: &'static str,
        mut what: String,
    ) -> (Case, &'static str, String) {
        let mut left = 24;
        'more: loop {
            for n in c.smaller() {
                if left == 0 || self.brake.on() {
                    break 'more;
                }
                left -= 1;
                if let Some(One::Bad(s, w)) = n.start(self.s, self.f, base, self.brake).map(|s| self.one(&s)) {
                    (c, stage, what) = (n, s, w);
                    continue 'more;
                }
            }
            break;
        }
        (c, stage, what)
    }
}

impl Session {
    /// A few random calls of a function that no call of the run entered. The first list has those that
    /// came back, with what each of them did, the second one the others.
    #[allow(clippy::type_complexity)]
    pub(super) fn made_up(&mut self, l: &Lift) -> Res<(Vec<(Arrival, Trail)>, Vec<Arrival>)> {
        let scene = l.scene.clone();
        let base = self.alive(&scene)?;
        let pointers = pointers(&l.f);
        // others than those of the comparison, which would only see again what is known already
        let mut dice = Dice(!l.at);
        let (mut out, mut ended, mut left) = (vec![], vec![], MOST_SHOWING);
        for _ in 0..TRIED_SHOWING {
            if out.len() == SHOWING || left == 0 || self.brake.on() {
                break;
            }
            let c = Case::new(&l.f, &pointers, &mut dice);
            let Some(s) = c.start(&scene, &l.f, &base, &self.brake) else { break };
            let t = self.trail_alone(&scene, &s.snap, left)?;
            left = left.saturating_sub(t.steps);
            let a = Arrival { at: scene.at, snap: s.snap, scene: None };
            if t.came_back {
                out.push((a, t))
            } else if ended.len() < SHOWING {
                ended.push(a)
            }
        }
        Ok((out, ended))
    }

    /// Calls that a search finds because an open jump of the function goes somewhere else in them than in all
    /// calls that it was recovered with, and what each of them did.
    pub(super) fn led_on(&mut self, l: &Lift) -> Res<Vec<(Arrival, Trail)>> {
        let jumps: Vec<u64> = l.open.iter().map(|o| o.from).collect();
        let (mut out, brake) = (vec![], self.brake.clone());
        for f in self.seek(l, &jumps, Limit::OPEN, &brake).into_iter().take(MOST_LED) {
            let t = self.trail_alone(&l.scene, &f.start.snap, SHORTEST)?;
            // a crash says nothing about the functions that did not come back
            let t = if t.came_back { t } else { Trail { went: t.went, ..Trail::default() } };
            out.push((Arrival { at: l.scene.at, snap: f.start.snap, scene: None }, t))
        }
        Ok(out)
    }

    /// The program while it still runs, as a base for random calls.
    pub(super) fn alive(&mut self, scene: &Scene) -> Res<Arc<Snap>> {
        let back = self.here_now();
        let s = self.aside(|s| s.living(scene.at));
        self.goto(back)?;
        s
    }

    /// Compares a lifted function with the original and remembers the result.
    pub(super) fn compare(&mut self, l: &Lift, code: Option<&Emitted>, random: u64) -> Res<Checked> {
        let trial = match self.trial(l, code, random)? {
            Ok(t) => t,
            Err(c) => return Ok(c),
        };
        let brake = self.brake.clone();
        let _time = brake.within(self.limits.time);
        Ok(trial.run(&brake))
    }

    /// Everything that the comparison of a function needs, or the answer if there is nothing to compare.
    pub(super) fn trial<'a>(
        &mut self,
        l: &'a Lift,
        code: Option<&'a Emitted>,
        random: u64,
    ) -> Res<Result<Trial<'a>, Checked>> {
        if !l.open.is_empty() {
            return Ok(Err(Checked::none("parts of it are not known".into())));
        }
        if let Some(e) = uncompared(&l.f).or_else(|| uncompared(&l.raw)) {
            return Ok(Err(Checked::none(e)));
        }
        let recorded = self.recorded(l)?;
        let base = match recorded.iter().find(|a| a.scene.is_none()) {
            Some(a) => a.snap.clone(),
            None => self.alive(&l.scene)?,
        };
        let (images, compiled) = (self.m.images.clone(), self.m.cpu.code.jit.is_some());
        Ok(Ok(Trial { l, code, random, recorded, base, images, compiled, said: self.promised(l.at) }))
    }
}

/// The comparison of one function. It can run in a thread of its own.
pub(super) struct Trial<'a> {
    l: &'a Lift,
    code: Option<&'a Emitted>,
    random: u64,
    recorded: Vec<Arrival>,
    base: Arc<Snap>,
    images: Arc<Vec<Image>>,
    compiled: bool,
    said: Option<Said>,
}

impl Trial<'_> {
    pub(super) fn run(&self, brake: &Brake) -> Checked {
        let Trial { l, code, random, recorded, base, images, compiled, said } = self;
        let (random, followed) = (*random, l.found.left_out());
        let run = |raw: &Func, f: &Func, short: Option<Ty>| {
            let j = Job {
                s: &l.scene,
                raw,
                f,
                code: *code,
                compiled: *compiled,
                brake,
                followed: &followed,
                longest: Cell::new(l.steps),
                work: Cell::new(0),
                unset: Cell::new(false),
                reached: RefCell::new(Some(BTreeSet::new())),
                thrown: Cell::new(0),
                places: RefCell::default(),
                cut: RefCell::default(),
                spared: Cell::default(),
                said: said.as_ref(),
                short,
            };
            let seeker = || Seeker::new(l, recorded, base.clone(), Limit::CHECK, images, brake);
            let mut seeker = (random > 0).then(seeker);
            j.run(recorded, Some(base), random, seeker.as_mut())
        };
        let first = run(&l.raw, &l.f, None);
        let Some(s) = said.as_ref().filter(|s| s.used.get().is_some_and(|u| u.0 <= 4)) else { return first };
        let whole = extended(&l.raw, s.signed).zip(extended(&l.f, s.signed));
        let short = l.f.abi.rets.iter().find(|p| p.at == Spot::Reg(0)).map(|p| p.ty);
        whole.map_or(first, |(raw, f)| run(&raw, &f, short))
    }
}

/// A made-up program around a function: memory with random content, calls with random results.
struct Dream<'a> {
    f: &'a Func,
    /// Memory of the program that never changes, in order.
    fixed: &'a [(u64, Vec<u8>)],
    seed: u64,
    memory: BTreeMap<u64, u8>,
    log: Vec<(u64, Vec<(u64, Wide)>)>,
    /// The blocks that were entered, if they are wanted.
    reached: Option<BTreeSet<Bb>>,
}

const DREAM_STACK: u64 = 0x7000_1000;

/// A number for a place, so that values are compared where they travel. Their order changes when
/// one that nobody reads is left out.
fn mark(at: Spot) -> u64 {
    match at {
        Spot::Reg(n) => n as u64,
        Spot::Vec(n) => 0x100 + n as u64,
        Spot::St(n) => 0x200 + n as u64,
        Spot::Mask(n) => 0x300 + n as u64,
        Spot::Control => 0x400,
        Spot::Mxcsr => 0x401,
        Spot::Flags => 0x402,
        Spot::Status => 0x403,
        Spot::Stack(n) => 1 << 32 | n as u32 as u64,
    }
}

impl Dream<'_> {
    fn hash(&self, a: u64, b: u64) -> u64 {
        Dice(self.seed ^ a.rotate_left(17) ^ b.wrapping_mul(0x9e37_79b9)).next()
    }

    fn constant(&self, a: u64) -> Option<u8> {
        let (at, all) = &self.fixed[self.fixed.partition_point(|x| x.0 <= a).checked_sub(1)?];
        all.get((a - at) as usize).copied()
    }

    fn results(&self, what: u64, places: impl Iterator<Item = (u64, Ty)>) -> Vec<Wide> {
        let n = self.log.len() as u64;
        let small = self.hash(what, n) & 1 == 0;
        let one = |(at, t): (u64, Ty)| {
            let v = self.hash(what ^ n << 32, at);
            cut(&[if small { v & 7 } else { v }, v >> 7, 0, 0, 0, 0, 0, 0], t)
        };
        places.map(one).collect()
    }

    /// The defined arguments with their places.
    fn known(&self, list: &[Val], args: &[Wide], places: impl Iterator<Item = u64>) -> Vec<(u64, Wide)> {
        let all = places.zip(list.iter().zip(args));
        all.filter(|(_, (v, _))| !matches!(self.f.op(**v), Op::Undef))
            .map(|(at, (v, w))| (at, cut(w, self.f.ty(*v))))
            .collect()
    }
}

impl Outside for Dream<'_> {
    fn stack(&self) -> u64 {
        DREAM_STACK
    }

    fn reached(&mut self, b: Bb) {
        if let Some(l) = &mut self.reached {
            l.insert(b);
        }
    }

    fn load(&mut self, m: Mem, at: u64, to: &mut [u8]) -> Result<(), String> {
        let base = (m.space as u64) << 48;
        for (i, b) in to.iter_mut().enumerate() {
            let a = (at ^ base).wrapping_add(i as u64);
            *b = self.memory.get(&a).copied().or_else(|| self.constant(a)).unwrap_or_else(|| {
                let h = self.hash(a >> 3, 1);
                // small numbers and zeros are more useful than noise
                if h & 3 == 0 || a & 7 == 0 {
                    self.hash(a, 2) as u8
                } else {
                    0
                }
            })
        }
        Ok(())
    }

    fn store(&mut self, m: Mem, at: u64, from: &[u8]) -> Result<(), String> {
        let base = (m.space as u64) << 48;
        let bytes = from.iter().enumerate().map(|(i, b)| ((at ^ base).wrapping_add(i as u64), *b));
        self.memory.extend(bytes);
        if self.memory.len() > 1 << 20 {
            return Err("too much memory".into());
        }
        Ok(())
    }

    fn call(&mut self, _: &Func, c: &Call, args: &[Wide]) -> Result<Vec<Wide>, String> {
        let to = match c.to {
            To::Code(a) | To::Import(a) => a,
            To::Value => 1,
        };
        let target = (c.to == To::Value).then_some(u64::MAX);
        let known = self.known(&c.args, args, target.into_iter().chain(c.abi.params.iter().map(|p| mark(p.at))));
        self.log.push((to, known));
        Ok(self.results(to, c.abi.rets.iter().map(|p| (mark(p.at), p.ty))))
    }

    fn native(&mut self, _: &Func, n: &Native, args: &[Wide]) -> Result<Vec<Wide>, String> {
        let known = self.known(&n.args, args, 0..);
        let same = known.iter().fold(n.at, |h, (_, w)| self.hash(h ^ w[0], w[1]));
        if n.effects.state {
            self.log.push((n.at, known))
        }
        Ok(self.results(same, n.outs.iter().enumerate().map(|(i, o)| (i as u64, o.1))))
    }
}

/// Runs two versions of a function in made-up surroundings and describes the difference with the
/// smallest arguments. A function that passes is not proven to be the same.
pub fn same_meaning(a: &Func, b: &Func, fixed: &[(u64, Vec<u8>)], rounds: u64) -> Result<(), String> {
    let place = |list: &[Part], p: &Part| list.iter().position(|q| q == p);
    let params: Option<Vec<usize>> = b.abi.params.iter().map(|p| place(&a.abi.params, p)).collect();
    let Some(params) = params else { return Err("the function takes more arguments".into()) };
    // where each result is in the other version, and the argument that it has to equal if it is gone
    let mut rets = vec![];
    for r in &a.abi.rets {
        rets.push(match place(&b.abi.rets, r) {
            Some(i) => Ok(i),
            None if b.abi.keeps.has(r.at) => Err(place(&a.abi.params, r)),
            None => return Err(format!("the result in {} is gone", r.at)),
        })
    }
    if b.abi.rets.iter().any(|r| place(&a.abi.rets, r).is_none()) {
        return Err("the function has more results".into());
    }
    let pointers = pointers(a);
    // the home of the arguments in registers belongs to the function. It may keep more than the platform asks for
    let vectors = RegSet::new(0, Conv::Win64.keeps().v);
    let own = if a.bits == 64 && a.abi.keeps.both(vectors) == vectors { 0x28 } else { 0 };
    let mut dice = Dice(a.at ^ 0x51);
    let mut wrong: Vec<(u64, String)> = vec![];
    let mut long = 0;
    for _ in 0..rounds {
        if wrong.len() == ENOUGH_WRONG || long == ENOUGH_LONG {
            break;
        }
        let args = a.abi.params.iter().enumerate().map(|(i, p)| {
            let v = if pointers.get(i) == Some(&true) { 0x10_0000 + 0x1000 * i as u64 } else { dice.number() };
            cut(&[v, if p.ty.is_int() { 0 } else { dice.next() }, 0, 0, 0, 0, 0, 0], p.ty)
        });
        let args: Vec<Wide> = args.collect();
        let seed = dice.next();
        let fewer: Vec<Wide> = params.iter().map(|i| args[*i]).collect();
        let run = |f: &Func, args: &[Wide]| {
            let mut d = Dream { f, fixed, seed, memory: BTreeMap::new(), log: vec![], reached: None };
            let r = eval::run(f, args, &mut d, 200_000);
            let mut memory = std::mem::take(&mut d.memory);
            memory.retain(|a, _| !(DREAM_STACK - 0x10_0000..DREAM_STACK + own).contains(a));
            (r, memory, std::mem::take(&mut d.log))
        };
        let (x, y) = (run(a, &args), run(b, &fewer));
        let (Ok(l), Ok(m)) = (&x.0, &y.0) else {
            if let (Ok(_), Err(e)) = (&x.0, &y.0) {
                wrong.push((u64::MAX, e.clone()))
            }
            continue;
        };
        if matches!(l, Left::Long) || matches!(m, Left::Long) {
            long += 1;
            continue;
        }
        let list: Vec<String> = args
            .iter()
            .zip(&a.abi.params)
            .enumerate()
            .map(|(i, (w, p))| match pointers.get(i) {
                Some(true) => format!("{} = a buffer", p.at),
                _ => format!("{} = {}", p.at, super::stage::shown(w, p.ty)),
            })
            .collect();
        let with = if list.is_empty() { String::new() } else { format!(" with {}", list.join(", ")) };
        let size = args.iter().fold(0, |n: u64, w| n.saturating_add(w[0]));
        let differs = match (l, m) {
            (Left::Ret(p), Left::Ret(q)) => {
                let now = |r: &Result<usize, Option<usize>>| match r {
                    Ok(i) => Some(&q[*i]),
                    Err(i) => i.map(|i| &args[i]),
                };
                let none: Vec<Wide> = vec![[0; 8]; p.len()];
                let turned = |i: usize| match now(&rets[i]) {
                    Some(w) => std::array::from_fn(|n| w[n] ^ p[i][n]),
                    None => cut(&[u64::MAX; 8], a.abi.rets[i].ty),
                };
                let mut other: Vec<Wide> = (0..p.len()).map(turned).collect();
                if other != none {
                    loose::adopt(&mut other, &none, &undefined_results(a, fixed, &args, seed))
                }
                other.iter().position(|w| *w != [0; 8]).map(|i| {
                    let show = |w: &Wide| super::stage::shown(w, a.abi.rets[i].ty);
                    let is = now(&rets[i]).map_or("missing".into(), show);
                    format!("{} is {is} instead of {}", a.abi.rets[i].at, show(&p[i]))
                })
            }
            (x, y) => (x != y).then(|| "ends in another way".to_string()),
        };
        if let Some(d) = differs {
            wrong.push((size, d + &with));
            continue;
        }
        if x.2.len() != y.2.len()
            || x.2
                .iter()
                .zip(&y.2)
                .any(|(p, q)| p.0 != q.0 || p.1.iter().any(|(at, x)| q.1.iter().any(|(to, y)| at == to && x != y)))
        {
            wrong.push((size, format!("the calls are not the same{with}")))
        } else if x.1 != y.1 {
            wrong.push((size, format!("the memory afterwards is not the same{with}")))
        }
    }
    wrong.into_iter().min_by_key(|w| w.0).map_or(Ok(()), |w| Err(w.1))
}

/// The bits of the results that depend on values that the function does not define.
fn undefined_results(f: &Func, fixed: &[(u64, Vec<u8>)], args: &[Wide], seed: u64) -> Vec<Wide> {
    if !has_undefined(f) {
        return vec![];
    }
    let run = |g: &Func| {
        let (memory, reached) = (BTreeMap::new(), Some(BTreeSet::new()));
        let mut d = Dream { f, fixed, seed, memory, log: vec![], reached };
        let rets = match eval::run(g, args, &mut d, 200_000) {
            Ok(Left::Ret(l)) => Some(l),
            _ => None,
        };
        (rets, d.reached.unwrap_or_default())
    };
    let ((a, reached), (b, _)) = (run(f), run(&poisoned(f)));
    loose::free(f, &reached, a.as_deref().zip(b.as_deref()))
}

/// Where numbers on x87 come from that are used without being known.
pub fn unknown_numbers(f: &Func) -> BTreeSet<u64> {
    let mut out = BTreeSet::new();
    super::each(f, |v| {
        if f.op(v) == Op::Undef && f.ty(v) == Ty::F80 {
            out.insert(f.inst(v).from);
        }
    });
    out
}

/// Whether the function has an end that nothing is known about.
pub fn is_open(f: &Func) -> bool {
    f.blocks.iter().any(|b| matches!(b.end, End::Lost(..) | End::Open))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::clean::scene::Handled;
    use crate::clean::stage::led;
    use crate::clean::uses::Uses;
    use crate::engine::{Engine, Roots};
    use pretend_ssa::Build;
    use serde_json::json;

    /// A program that ends at once and has functions that it never calls, at the end of its run.
    pub fn ended() -> (Engine, Session, Arc<Scene>) {
        let mut code = vec![0xcc; 0x110];
        let mut put = |at: usize, b: &[u8]| code[at..at + b.len()].copy_from_slice(b);
        // xor edi, edi; mov eax, 60; syscall
        put(0, &[0x31, 0xff, 0xb8, 60, 0, 0, 0, 0x0f, 0x05]);
        // lea eax, [rdi+rdi*2]; add eax, esi; ret
        put(0x10, &[0x8d, 0x04, 0x7f, 0x01, 0xf0, 0xc3]);
        // the same with sub
        put(0x20, &[0x8d, 0x04, 0x7f, 0x29, 0xf0, 0xc3]);
        // mov eax, [0]; ret
        put(0x30, &[0x8b, 0x04, 0x25, 0, 0, 0, 0, 0xc3]);
        // three times xor eax, eax; xor ecx, ecx; ret and a call of the last one
        put(0x40, &[0x31, 0xc0, 0x31, 0xc9, 0xc3].repeat(3));
        put(0x60, &[0xe8, 0xe5, 0xff, 0xff, 0xff]);
        // mov [rip-6eh], edi; ret
        put(0x70, &[0x89, 0x3d, 0x92, 0xff, 0xff, 0xff, 0xc3]);
        // xor eax, eax; mov ecx, 12000h; add eax, edi and loop; ret
        put(0x80, &[0x31, 0xc0, 0xb9, 0, 0x20, 1, 0, 0x01, 0xf8, 0xe2, 0xfc, 0xc3]);
        // vpcmpeqd ymm0, ymm0, ymm0; vgatherdps ymm1, [rdi+ymm2*4], ymm0; ret, and without the first one
        put(0x90, &[0xc5, 0xfd, 0x76, 0xc0, 0xc4, 0xe2, 0x7d, 0x92, 0x0c, 0x97, 0xc3]);
        put(0xa0, &[0xc4, 0xe2, 0x7d, 0x92, 0x0c, 0x97, 0xc3]);
        // push rbx; mov rbx, rsi; call rsi, then a division that keeps rdx, and call rbx; pop rbx; ret
        put(0xb0, &[0x53, 0x48, 0x89, 0xf3, 0xff, 0xd6, 0x49, 0x89, 0xd0, 0x31, 0xd2, 0x89, 0xc1, 0x83, 0xc9, 1]);
        put(0xc0, &[0xf7, 0xf1, 0x89, 0xc7, 0x4c, 0x89, 0xc2, 0xff, 0xd3, 0x5b, 0xc3]);
        // lea eax, [rdi+rdx]; mov edx, 7; ret
        put(0xd0, &[0x8d, 0x04, 0x17, 0xba, 7, 0, 0, 0, 0xc3]);
        // mov eax, [401010h]; ret
        put(0xd9, &[0x8b, 0x05, 0x31, 0xff, 0xff, 0xff, 0xc3]);
        // push rbx; mov rbx, rsi; call 401010h; mov edi, eax; mov esi, 1; call rbx; pop rbx; ret
        put(0xe0, &[0x53, 0x48, 0x89, 0xf3, 0xe8, 0x27, 0xff, 0xff, 0xff, 0x89, 0xc7, 0xbe, 1, 0, 0, 0]);
        put(0xf0, &[0xff, 0xd3, 0x5b, 0xc3]);
        // jmp 401020h, and jmp rax
        put(0x100, &[0xe9, 0x1b, 0xff, 0xff, 0xff, 0xff, 0xe0]);
        // push rbx; jmp rdi
        put(0x108, &[0x53, 0xff, 0xe7]);
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"raw": true, "bits": 64, "file": {"name": "tiny"}});
        let mut s = crate::open::open(&e, "s1", &a, code).unwrap().0;
        s.cmd_run(&json!({})).unwrap();
        let tip = s.line.branch(0).tip();
        s.goto(tip).unwrap();
        assert!(s.m.sys.ended.is_some());
        s.cur = tip;
        let scene = s.scene(tip, None).unwrap();
        (e, s, scene)
    }

    #[test]
    fn a_declared_function_is_not_followed_again() {
        let ask = |first: bool| {
            let (_, mut s, scene) = ended();
            let before = first.then(|| s.lifted(&scene, 0x401010).unwrap());
            let ty = "bool (unsigned a, unsigned char b, int unused)";
            s.cmd_name(&json!({"target": "0x401010", "name": "sum", "type": ty})).unwrap();
            let l = s.lifted(&scene, 0x401010).unwrap();
            s.cmd_name(&json!({"target": "0x401020", "name": "other", "type": "int (int)"})).unwrap();
            (before, l, s.lifted(&scene, 0x401010).unwrap())
        };
        let (before, again, last) = ask(true);
        let new = ask(false).1;
        assert!(before.unwrap().shares_code(&again) && again.shares_code(&last));
        assert_eq!((&again.f.abi.params, &again.f.abi.rets), (&new.f.abi.params, &new.f.abi.rets));
        assert!(pretend_ssa::check::check(&again.raw).is_empty());
        assert_eq!(same_meaning(&again.raw, &new.raw, &[], 64), Ok(()));
        assert_eq!(same_meaning(&again.f, &new.f, &[], 64), Ok(()));
    }

    #[test]
    fn names_of_the_text_find_their_values_again() {
        let (_, mut s, scene) = ended();
        let show = |s: &mut Session, how: &str| {
            let r = s.cmd_lift(&json!({"functions": ["0x401070"], "show": how})).unwrap();
            r.data["code"].as_str().unwrap().to_string()
        };
        let first = show(&mut s, "c");
        assert!(first.contains("g_401008 = ") && first.contains("sub_401070("), "{first}");
        assert_eq!((s.addr("sub_401010"), s.addr("g_401010+2")), (Ok(0x401010), Ok(0x401012)));
        assert!(s.addr("g_1").is_err() && s.addr("sub_add").is_err());

        let first = show_sum(&mut s, "c");
        let shown = s.clean.shown[&0x401010].1.clone().unwrap();
        assert!(shown.len() > 1, "{first}");
        // one after the other without a look at the new text, in which the numbers are others
        let mut want = first.clone();
        for (i, (name, _)) in shown.iter().enumerate() {
            s.cmd_name(&json!({"target": format!("0x401010.{name}"), "name": format!("own_{i}")})).unwrap();
            want = replaced(&want, name, &format!("own_{i}"))
        }
        assert_eq!(show_sum(&mut s, "c"), want);
        let e = s.cmd_name(&json!({"target": "0x401010.v77", "name": "x"})).err().unwrap();
        assert!(e.contains("has no v77, its names are own_0"), "{e}");

        // after a look at the values, the numbers are those of the values
        let l = s.lifted(&scene, 0x401010).unwrap();
        let sum = l.f.blocks.iter().flat_map(|b| &b.insts).find(|v| matches!(l.f.op(**v), Op::Add)).unwrap().0;
        show_sum(&mut s, "ir");
        s.cmd_name(&json!({"target": format!("0x401010.v{sum}"), "name": "total", "type": "int"})).unwrap();
        let l = s.lifted(&scene, 0x401010).unwrap();
        assert!(l.f.names.iter().any(|n| n.1 == "total" && l.f.op(*n.0) == Op::Add), "{:?}", l.f.names);
        let kept = super::super::given::Given::read(&s.clean.given.write(), 64, false);
        let mut f = (*l.raw).clone();
        kept.label(&mut f);
        s.cmd_name(&json!({"target": "0x401010.total", "forget": true})).unwrap();
        assert!(!s.lifted(&scene, 0x401010).unwrap().f.names.values().any(|n| n == "total"));
    }

    fn show_sum(s: &mut Session, how: &str) -> String {
        let r = s.cmd_lift(&json!({"functions": ["0x401010"], "show": how})).unwrap();
        r.data["code"].as_str().unwrap().to_string()
    }

    /// Exchanges a whole word.
    fn replaced(text: &str, from: &str, to: &str) -> String {
        let inside = |c: char| c.is_alphanumeric() || c == '_';
        let mut out = String::new();
        let mut word = String::new();
        for c in text.chars().chain(['\n']) {
            if inside(c) {
                word.push(c);
                continue;
            }
            out += if word == from { to } else { &word };
            word.clear();
            out.push(c)
        }
        out.pop();
        out
    }

    #[test]
    fn a_gather_of_all_elements_reads_no_old_content() {
        use crate::clean::guess::{guess, Guess};
        let (_, _, scene) = ended();
        let of = |at: u64| match guess(&scene, at) {
            Guess::Sure(h) => h.params.into_iter().collect::<Vec<_>>(),
            g => panic!("{g:?}"),
        };
        assert_eq!(of(0x401090), [Spot::Reg(7), Spot::Vec(2)]);
        assert_eq!(of(0x4010a0), [Spot::Reg(7), Spot::Vec(0), Spot::Vec(1), Spot::Vec(2)]);
    }

    #[test]
    fn arguments_that_are_passed_by_their_address_count() {
        use crate::clean::guess::{guess, Guess};
        let mut code = vec![0xcc; 0x90];
        let mut put = |at: usize, b: &[u8]| code[at..at + b.len()].copy_from_slice(b);
        // xor edi, edi; mov eax, 60; syscall
        put(0, &[0x31, 0xff, 0xb8, 60, 0, 0, 0, 0x0f, 0x05]);
        // mov rsi, rdi; sub rsp, 0x28; mov rdi, rsp; call 0x401030; add rsp, 0x28; ret
        put(0x10, &[0x48, 0x89, 0xfe, 0x48, 0x83, 0xec, 0x28, 0x48, 0x89, 0xe7, 0xe8, 0x11, 0, 0, 0]);
        put(0x1f, &[0x48, 0x83, 0xc4, 0x28, 0xc3]);
        // sub rsp, 0x18; mov [rsp + 8], rsi; push rbx; pop rbx; lea rdi, [rsp + 8]; call 0x401060; add rsp, 0x18; ret
        put(0x30, &[0x48, 0x83, 0xec, 0x18, 0x48, 0x89, 0x74, 0x24, 8, 0x53, 0x5b, 0x48, 0x8d, 0x7c, 0x24, 8]);
        put(0x40, &[0xe8, 0x1b, 0, 0, 0, 0x48, 0x83, 0xc4, 0x18, 0xc3]);
        // mov rax, [rdi]; or rdx, -1; and ecx, 0; ret
        put(0x60, &[0x48, 0x8b, 0x07, 0x48, 0x83, 0xca, 0xff, 0x83, 0xe1, 0, 0xc3]);
        // sub rsp, 0x18; mov [rsp + 8], rsi; mov rax, [rsp + 16]; add rsp, 0x18; ret
        put(0x70, &[0x48, 0x83, 0xec, 0x18, 0x48, 0x89, 0x74, 0x24, 8, 0x48, 0x8b, 0x44, 0x24, 16]);
        put(0x7e, &[0x48, 0x83, 0xc4, 0x18, 0xc3]);
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"raw": true, "bits": 64, "file": {"name": "tiny"}});
        let mut s = crate::open::open(&e, "s1", &a, code).unwrap().0;
        s.cmd_run(&json!({})).unwrap();
        let tip = s.line.branch(0).tip();
        let scene = s.scene(tip, None).unwrap();
        let of = |at: u64| match guess(&scene, at) {
            Guess::Sure(h) => h.params.into_iter().collect::<Vec<_>>(),
            g => panic!("{g:?}"),
        };
        assert_eq!(of(0x401060), [Spot::Reg(7)]);
        assert_eq!(of(0x401030), [Spot::Reg(6)]);
        assert_eq!(of(0x401010), [Spot::Reg(7)]);
        // the last one tells no address
        assert_eq!(of(0x401070), [])
    }

    #[test]
    fn a_result_goes_on_through_a_call_that_may_leave_it() {
        use crate::clean::guess::{guess, Guess};
        // both call 0x401040 with 9 and with 5, then the program ends
        let first: &[u8] = &[
            0xbf, 9, 0, 0, 0, 0xe8, 0x36, 0, 0, 0, 0xbf, 5, 0, 0, 0, 0xe8, 0x2c, 0, 0, 0, 0x31, 0xff, 0xb8, 0x3c, 0, 0,
            0, 0xf, 5,
        ];
        let other: &[u8] =
            &[0x6a, 9, 0xe8, 0x39, 0, 0, 0, 0x6a, 5, 0xe8, 0x32, 0, 0, 0, 0x31, 0xdb, 0xb8, 1, 0, 0, 0, 0xcd, 0x80];
        // eax = argument + 7, ecx = argument, then call 0x401060
        let (wide, narrow): (&[u8], &[u8]) = (
            &[0x48, 0x83, 0xec, 8, 0x8d, 0x47, 7, 0x89, 0xf9, 0xe8, 0x12, 0, 0, 0, 0x48, 0x83, 0xc4, 8, 0xc3],
            &[0x8b, 0x4c, 0x24, 4, 0x8d, 0x41, 7, 0xe8, 0x14, 0, 0, 0, 0xc3],
        );
        for (bits, start, f) in [(64, first, wide), (32, other, narrow)] {
            let mut code = vec![0xcc; 0x70];
            code[..start.len()].copy_from_slice(start);
            code[0x40..0x40 + f.len()].copy_from_slice(f);
            // cmp ecx, 5; je over the next; ret; xor eax, eax; ret
            code[0x60..0x69].copy_from_slice(&[0x83, 0xf9, 5, 0x74, 1, 0xc3, 0x31, 0xc0, 0xc3]);
            let e = Engine::new(Roots { linux: None, windows: None });
            let a = json!({"raw": true, "bits": bits, "file": {"name": "tiny"}});
            let mut s = crate::open::open(&e, "s1", &a, code).unwrap().0;
            s.cmd_run(&json!({})).unwrap();
            let tip = s.line.branch(0).tip();
            let scene = s.scene(tip, None).unwrap();
            let leaves = |at| matches!(guess(&scene, at), Guess::Sure(h) if h.leaves.has(Spot::Reg(0)));
            assert_eq!((leaves(0x401040), leaves(0x401060)), (false, true), "{bits}");
            let l = s.lifted(&scene, 0x401040).unwrap();
            for new in [None, l.code.as_ref().ok()] {
                let c = s.compare(&l, new, 0).unwrap();
                assert_eq!((c.recorded, c.bad.clone()), (2, None), "{bits}: {}", c.text())
            }
        }
    }

    #[test]
    fn a_function_with_a_handler_may_come_back() {
        use crate::clean::guess::{guess, Guess};
        let (_, _, scene) = ended();
        let at = 0x401050;
        let of = |catches: &[(u64, Vec<(u64, u64)>)]| {
            let mut s = (*scene).clone();
            (s.catches, s.guesses) = (Handled::new(catches.to_vec()), Default::default());
            guess(&s, at)
        };
        assert!(matches!(of(&[]), Guess::Sure(h) if !h.returns));
        assert_eq!(of(&[(at, vec![])]), Guess::Unsure);
    }

    #[test]
    fn a_function_that_catches_is_left_out() {
        use crate::clean::caught::{CATCHES, CLEANS, QUIET};
        let (_, mut s, scene) = ended();
        // one reads memory at 0, the other one only calculates
        let (reads, quiet) = (0x401030, 0x401040);
        let mut with = |handled: &[(u64, u64)], cleans: &[(u64, u64)], at: u64| {
            let mut o = (*scene).clone();
            let of = |l: &[(u64, u64)]| Handled::new(l.iter().map(|g| (g.0 & !15, vec![*g])).collect());
            o.known.extend([(reads, reads + 8), (quiet, quiet + 5)]);
            (o.catches, o.cleans, o.guesses) = (of(handled), of(cleans), Default::default());
            let o = Arc::new(o);
            let l = s.lifted(&o, at).unwrap();
            s.checked(&l, 5).unwrap();
            let left = s.choose(&o, Some(vec![at]), &json!({})).unwrap().left;
            let forced = s.choose(&o, Some(vec![at]), &json!({"force": ["handlers", "unchecked"]})).unwrap();
            assert!(forced.left.is_empty(), "{:?}", forced.left);
            (l.state(), left, l.f.notes.iter().any(|n| n == QUIET))
        };
        let (state, left, _) = with(&[(reads, reads + 8)], &[], reads);
        assert_eq!((&state[..], left[0].0), (CATCHES, reads));
        assert!(left.len() == 1 && left[0].1.starts_with(CATCHES), "{left:?}");
        for (part, at) in [((quiet, quiet + 5), quiet), ((reads + 7, reads + 8), reads)] {
            let (state, left, noted) = with(&[part], &[], at);
            assert!(state != CATCHES && !left.iter().any(|l| l.1.starts_with(CATCHES)) && noted, "{state} {left:?}")
        }
        assert!(!with(&[], &[], quiet).2);
        for (at, said) in [(reads, true), (quiet, false)] {
            let (state, left, noted) = with(&[], &[(at, at + 8)], at);
            assert!(state.ends_with(CLEANS) == said && !left.iter().any(|l| l.1.contains("exception")) && !noted)
        }
    }

    #[test]
    fn a_handler_that_the_code_installs_counts() {
        use crate::clean::caught::QUIET;
        let mut code = vec![0xcc; 0x60];
        let mut put = |at: usize, b: &[u8]| code[at..at + b.len()].copy_from_slice(b);
        // xor ebx, ebx; mov eax, 1; int 0x80
        put(0, &[0x31, 0xdb, 0xb8, 1, 0, 0, 0, 0xcd, 0x80]);
        // push 0; push fs:[0]; mov fs:[0], esp; mov eax, [ecx] or xor eax, eax; pop fs:[0]; pop ecx; ret
        for (at, middle) in [(0x10, [0x8b, 0x01]), (0x30, [0x31, 0xc0])] {
            put(at, &[0x6a, 0, 0x64, 0xff, 0x35, 0, 0, 0, 0, 0x64, 0x89, 0x25, 0, 0, 0, 0]);
            put(at + 16, &middle);
            put(at + 18, &[0x64, 0x8f, 0x05, 0, 0, 0, 0, 0x59, 0xc3])
        }
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"raw": true, "bits": 32, "file": {"name": "tiny"}});
        let mut s = crate::open::open(&e, "s1", &a, code).unwrap().0;
        s.cmd_run(&json!({})).unwrap();
        let tip = s.line.branch(0).tip();
        let scene = s.scene(tip, None).unwrap();
        let mut of = |at: u64| {
            let l = s.lifted(&scene, at).unwrap();
            (l.catches, l.f.notes.iter().any(|n| n == QUIET), pretend_ssa::text::print(&l.f).contains("store.fs"))
        };
        assert_eq!(of(0x401010), (true, false, true));
        assert_eq!(of(0x401030), (false, true, false))
    }

    #[test]
    fn code_that_only_goes_on_is_no_function() {
        let (_, _, scene) = ended();
        let base = 0x401000;
        let mut scene = (*scene).clone();
        scene.module = (base, base + PAGE);
        let list: Vec<u64> = [0x40, 0x45, 0x4a, 0x50].iter().map(|a| base + a).collect();
        assert_eq!(scene.parts(&list), BTreeMap::from([(base + 0x45, base + 0x40)]));
    }

    #[test]
    fn a_program_that_ends_in_another_way_is_not_written() {
        let (e, mut s, _) = ended();
        // mov edi, 1; mov eax, 60; syscall
        let mut other = vec![0xbf, 1, 0, 0, 0, 0xb8, 60, 0, 0, 0, 0x0f, 0x05];
        let mut check = |b: &[u8], force: bool| {
            s.clean.made = Some((json!({}), json!({"b64": crate::look::b64(b)})));
            let mut r = crate::say::Reply::new("tiny: 1 function replaced");
            (s.beside(&e, &mut r, force, false), s.clean.made.is_some(), r.data["same"].clone())
        };
        let (w, there, _) = check(&other, false);
        let w = w.unwrap_err();
        assert!(w.starts_with("NOT WRITTEN, the new program ends with") && !there, "{w}");
        assert_eq!(check(&other, true), (Ok(()), true, json!(false)));
        other[1] = 0;
        assert_eq!(check(&other, false), (Ok(()), true, json!(true)));
    }

    #[test]
    fn a_program_that_is_only_right_in_this_run_is_told_apart() {
        let (e, mut s, _) = ended();
        let now = s.here_now();
        s.goto(crate::timeline::Moment { at: 0, ..now }).unwrap();
        let sp = s.m.cpu.regs.r[4];
        s.goto(now).unwrap();
        // mov rcx, sp; xor edi, edi; cmp rsp, rcx; setne dil; mov eax, 60; syscall
        let mut new = vec![0x48, 0xb9];
        new.extend(sp.to_le_bytes());
        new.extend([0x31, 0xff, 0x48, 0x39, 0xcc, 0x40, 0x0f, 0x95, 0xc7, 0xb8, 60, 0, 0, 0, 0x0f, 0x05]);
        let mut check = |address: bool| {
            s.clean.made = Some((json!({}), json!({"b64": crate::look::b64(&new)})));
            let mut r = crate::say::Reply::new("tiny: 1 function replaced");
            (s.beside(&e, &mut r, false, address), s.clean.made.is_some(), r.data["same"].clone())
        };
        let (w, there, _) = check(false);
        let w = w.unwrap_err();
        assert!(w.contains("only right where") && w.contains("--force address") && !there, "{w}");
        assert_eq!(check(true), (Ok(()), true, json!(false)));
    }

    #[test]
    fn a_wrong_function_is_found_after_the_end_of_the_run() {
        let (_, mut s, scene) = ended();
        let good = s.lifted(&scene, 0x401010).unwrap();
        let c = s.compare(&good, good.code.as_ref().ok(), 5).unwrap();
        assert_eq!((c.random, c.tried, c.bad.clone()), (5, 5, None), "{}", c.text());
        assert_eq!(c.text(), "same as the original in 5 random calls");
        let other = s.lifted(&scene, 0x401020).unwrap();
        let c = s.compare(&good, other.code.as_ref().ok(), 5).unwrap();
        assert!(c.bad.is_some() && c.passed() == 0, "{}", c.text());
    }

    #[test]
    fn only_compared_functions_are_chosen() {
        let (_, mut s, scene) = ended();
        let list = [0x401010, 0x401020, 0x401030];
        // the second one is said to differ, the third one crashes with every argument
        let wrong = s.lifted(&scene, list[1]).unwrap();
        let bad = Bad { stage: "recovery", with: "nothing".into(), what: "is another one".into() };
        *lock(&wrong.checked) = Some(Checked { asked: RANDOM, bad: Some(bad), ..Checked::default() });
        let mut choose = |force: &[&str]| {
            let c = s.choose(&scene, Some(list.to_vec()), &json!({"force": force})).unwrap();
            (c.good.iter().map(|l| l.at).collect::<Vec<_>>(), c.left)
        };
        let (good, left) = choose(&[]);
        assert_eq!(good, [list[0]]);
        assert!(left[0].1.starts_with("DIFFERS") && left[1].1.starts_with("no call could be compared: "), "{left:?}");
        assert_eq!(choose(&["unchecked"]).0, [list[0], list[2]]);
        assert_eq!(choose(&["known-wrong"]).0, [list[0], list[1]]);
        assert_eq!(choose(&["unchecked", "known-wrong"]).0, list);
    }

    #[test]
    fn a_calculated_call_to_an_unknown_function_counts() {
        let mut code = vec![0xcc; 0x60];
        let mut put = |at: usize, b: &[u8]| code[at..at + b.len()].copy_from_slice(b);
        // mov edi, 0x401050; call 0x401020; xor edi, edi; mov eax, 60; syscall
        put(0, &[0xbf, 0x50, 0x10, 0x40, 0, 0xe8, 0x16, 0, 0, 0, 0x31, 0xff, 0xb8, 60, 0, 0, 0, 0x0f, 0x05]);
        // sub rsp, 8; call rdi; test eax, eax; je over the next; inc eax; add rsp, 8; ret
        put(0x20, &[0x48, 0x83, 0xec, 8, 0xff, 0xd7, 0x85, 0xc0, 0x74, 2, 0xff, 0xc0, 0x48, 0x83, 0xc4, 8, 0xc3]);
        // mov eax, 5; ret
        put(0x50, &[0xb8, 5, 0, 0, 0, 0xc3]);
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"raw": true, "bits": 64, "file": {"name": "tiny"}});
        let mut s = crate::open::open(&e, "s1", &a, code).unwrap().0;
        s.cmd_run(&json!({})).unwrap();
        let tip = s.line.branch(0).tip();
        let scene = s.scene(tip, None).unwrap();
        assert!(!scene.is_start(0x401050));
        let l = s.lifted(&scene, 0x401020).unwrap();
        let c = s.compare(&l, None, 0).unwrap();
        assert_eq!((c.recorded, c.bad.clone()), (1, None), "{}", c.text());
        let c = s.compare(&l, l.code.as_ref().ok(), 0).unwrap();
        assert_eq!((c.recorded, c.bad.clone()), (1, None), "{}", c.text())
    }

    #[test]
    fn a_register_that_a_call_does_not_name_is_not_passed_on() {
        let (_, mut s, scene) = ended();
        let mut l = (*s.lifted(&scene, 0x4010e0).unwrap()).clone();
        s.cmd_call(&json!({"function": "0x4010e0", "args": ["5", "0x401020"]})).unwrap();
        assert_eq!(s.compare(&l, None, 0).unwrap().recorded, 1);
        for f in [&mut l.raw, &mut l.f] {
            let mut g = (**f).clone();
            let c = g.calls.iter_mut().find(|c| c.to == To::Code(0x401010)).unwrap();
            assert_eq!(c.abi.params.pop().map(|p| p.at), Some(Spot::Reg(6)));
            c.args.pop();
            *f = Arc::new(g)
        }
        let c = s.compare(&l, None, 0).unwrap();
        assert!(c.bad.is_some(), "{}", c.text())
    }

    #[test]
    fn new_code_passes_only_what_its_calls_name() {
        let (_, mut s, scene) = ended();
        let l = s.lifted(&scene, 0x4010e0).unwrap();
        s.cmd_call(&json!({"function": "0x4010e0", "args": ["5", "0x401020"]})).unwrap();
        assert_eq!(s.compare(&l, None, 0).unwrap().recorded, 1);
        let snap = s.clean.seen.all[&0x4010e0][0].snap.clone();
        let start = Start { snap, what: String::new(), random: false };
        let code = l.code.as_ref().unwrap();
        let run = |f: &Func| {
            let mut t = Stage::new(&scene, 0x4010e0, &start, f, code.bytes.len() as u64, false, &s.brake).unwrap();
            let was = t.original(f);
            let now = t.emitted(f, code, &was).unwrap();
            t.differs(f, &was, &now, true)
        };
        assert_eq!(run(&l.f), None);
        let mut f = (*l.f).clone();
        let c = f.calls.iter_mut().find(|c| c.to == To::Code(0x401010)).unwrap();
        assert_eq!(c.abi.params.pop().map(|p| p.at), Some(Spot::Reg(6)));
        assert!(run(&f).is_some())
    }

    #[test]
    fn any_number_of_removed_bytes_is_right_if_nothing_tells_it() {
        let mut code = vec![0xcc; 0x60];
        let mut put = |at: usize, b: &[u8]| code[at..at + b.len()].copy_from_slice(b);
        // push 401050h; call 401030h; xor ebx, ebx; mov eax, 1; int 80h
        put(0, &[0x68, 0x50, 0x10, 0x40, 0, 0xe8, 0x26, 0, 0, 0, 0x31, 0xdb, 0xb8, 1, 0, 0, 0, 0xcd, 0x80]);
        // push ebp; mov ebp, esp; push 5; call [ebp+8]; inc eax; mov esp, ebp; pop ebp; ret
        put(0x30, &[0x55, 0x89, 0xe5, 0x6a, 5, 0xff, 0x55, 8, 0x40, 0x89, 0xec, 0x5d, 0xc3]);
        // mov eax, [esp+4]; ret 4
        put(0x50, &[0x8b, 0x44, 0x24, 4, 0xc2, 4, 0]);
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"raw": true, "bits": 32, "file": {"name": "tiny"}});
        let mut s = crate::open::open(&e, "s1", &a, code).unwrap().0;
        s.cmd_run(&json!({})).unwrap();
        let tip = s.line.branch(0).tip();
        let scene = s.scene(tip, None).unwrap();
        let l = s.lifted(&scene, 0x401030).unwrap();
        let c = s.compare(&l, l.code.as_ref().ok(), 0).unwrap();
        assert!(c.text().starts_with("same as the original in 1 call of the run"), "{}", c.text());
        assert!(!c.text().contains("machine code"), "{}", c.text())
    }

    /// Runs a small program to its end. Its parts are given with their places from 401000h on.
    pub fn tiny(parts: &[(usize, &[u8])]) -> (Engine, Session, Arc<Scene>) {
        let mut code = vec![0xcc; parts.iter().map(|p| p.0 + p.1.len()).max().unwrap_or(0).max(0xc0)];
        parts.iter().for_each(|(at, b)| code[*at..*at + b.len()].copy_from_slice(b));
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"raw": true, "bits": 64, "file": {"name": "tiny"}});
        let mut s = crate::open::open(&e, "s1", &a, code).unwrap().0;
        s.cmd_run(&json!({})).unwrap();
        let tip = s.line.branch(0).tip();
        let scene = s.scene(tip, None).unwrap();
        (e, s, scene)
    }

    /// The answer for 401040h, and the one after a change of the recovered function, either with the machine
    /// code of before or without any.
    fn answers(parts: &[(usize, &[u8])], code: bool, change: impl Fn(&mut Func)) -> [String; 2] {
        let (_, mut s, scene) = tiny(parts);
        let l = s.lifted(&scene, 0x401040).unwrap();
        let first = s.compare(&l, l.code.as_ref().ok(), 0).unwrap().text();
        let mut other = (*l).clone();
        for f in [&mut other.raw, &mut other.f] {
            let mut g = (**f).clone();
            change(&mut g);
            *f = Arc::new(g)
        }
        [first, s.compare(&other, l.code.as_ref().ok().filter(|_| code), 0).unwrap().text()]
    }

    /// xor edi, edi; mov eax, 60; syscall
    pub const EXIT: &[u8] = &[0x31, 0xff, 0xb8, 60, 0, 0, 0, 0x0f, 0x05];
    /// mov edi, 1; call 401040h
    pub const CALLS: &[u8] = &[0xbf, 1, 0, 0, 0, 0xe8, 0x36, 0, 0, 0];
    /// mov esi, 1; call 401060h; ret
    const PASSES: &[u8] = &[0xbe, 1, 0, 0, 0, 0xe8, 0x16, 0, 0, 0, 0xc3];

    #[test]
    fn an_argument_that_is_only_right_by_chance_is_found() {
        // test sil, sil; je over the next; mov [401070h], edi; ret
        let used: &[u8] = &[0x40, 0x84, 0xf6, 0x74, 7, 0x89, 0x3c, 0x25, 0x70, 0x10, 0x40, 0, 0xc3];
        let parts = [(0, CALLS), (10, EXIT), (0x40, PASSES), (0x60, used)];
        let gone = |f: &mut Func| {
            let k = f.calls[0].abi.params.iter().position(|p| p.at == Spot::Reg(6)).unwrap();
            f.calls[0].abi.params.remove(k);
            f.calls[0].args.remove(k);
        };
        let [same, other] = answers(&parts, true, gone);
        assert!(same.starts_with("same as the original in 1 call of the run"), "{same}");
        let text = "call 1 to 0x401060 does not get the lowest byte of rsi, which is used at 0x401060";
        assert!(other.starts_with("DIFFERS") && other.contains(text), "{other}");
        // only the part that is used has to be right
        let with = |n: u64| {
            move |f: &mut Func| {
                let k = f.calls[0].abi.params.iter().position(|p| p.at == Spot::Reg(6)).unwrap();
                let v = f.calls[0].args[k];
                f.insts[v.0 as usize].op = Op::Con(n)
            }
        };
        assert!(answers(&parts, false, with(0x101))[1].starts_with("same"));
        assert!(answers(&parts, false, with(0))[1].starts_with("DIFFERS"))
    }

    #[test]
    fn an_argument_in_a_register_that_the_platform_keeps_counts() {
        // push rbx; mov ebx, 1; call 401060h; pop rbx; ret, and mov [401070h], ebx; ret
        let passes: &[u8] = &[0x53, 0xbb, 1, 0, 0, 0, 0xe8, 0x15, 0, 0, 0, 0x5b, 0xc3];
        let used: &[u8] = &[0x89, 0x1c, 0x25, 0x70, 0x10, 0x40, 0, 0xc3];
        let gone = |f: &mut Func| {
            let k = f.calls[0].abi.params.iter().position(|p| p.at == Spot::Reg(3)).unwrap();
            f.calls[0].abi.params.remove(k);
            f.calls[0].args.remove(k);
        };
        let [same, other] = answers(&[(0, CALLS), (10, EXIT), (0x40, passes), (0x60, used)], true, gone);
        assert!(same.starts_with("same as the original in 1 call of the run"), "{same}");
        assert!(other.contains("does not get rbx, which is used at 0x401060"), "{other}")
    }

    #[test]
    fn a_register_that_is_only_saved_is_no_argument() {
        // push rsi; mov esi, edi; mov [401070h], esi; pop rsi; ret
        let saved: &[u8] = &[0x56, 0x89, 0xfe, 0x89, 0x34, 0x25, 0x70, 0x10, 0x40, 0, 0x5e, 0xc3];
        let parts = [(0, CALLS), (10, EXIT), (0x40, PASSES), (0x60, saved)];
        let [same, _] = answers(&parts, true, |_| {});
        assert!(same.starts_with("same as the original in 1 call of the run"), "{same}")
    }

    #[test]
    fn what_a_function_uses_is_followed_byte_by_byte() {
        // each program starts at 401040h with rsi = 1 and is followed to its end
        let uses = |code: &[u8]| {
            let (_, mut s, scene) = tiny(&[(0, &[0xbe, 1, 0, 0, 0, 0xe8, 0x36, 0, 0, 0]), (10, EXIT), (0x40, code)]);
            s.arrivals(scene.at, &[0x401040], 1).unwrap();
            let snap = s.clean.seen.all[&0x401040][0].snap.clone();
            s.m.restore(&snap);
            let spots = [Spot::Reg(5), Spot::Reg(6), Spot::Vec(2)];
            let mut u = Uses::call(&s.m.cpu, spots.into_iter(), 8..24, 100);
            while s.m.cpu.regs.pc != 0x40100a && u.step(&s.m.cpu, s.m.cpu.regs.pc) {
                let next = s.m.cpu.icount + 1;
                s.m.run(next);
            }
            u.back(&s.m.cpu, 0x40100a);
            u.found.iter().map(|(s, u)| u.name(*s)).collect::<Vec<_>>().join(" ")
        };
        // push rbp; mov rbp, rsp; push rsi; leave; ret
        assert_eq!(uses(&[0x55, 0x48, 0x89, 0xe5, 0x56, 0xc9, 0xc3]), "");
        // push rbp; mov rbp, rsp; mov eax, [rbp]; leave; ret
        assert_eq!(uses(&[0x55, 0x48, 0x89, 0xe5, 0x8b, 0x45, 0, 0xc9, 0xc3]), "rbp");
        // push rsi; and qword [rsp], 0; pop rcx; ret
        assert_eq!(uses(&[0x56, 0x48, 0x83, 0x24, 0x24, 0, 0x59, 0xc3]), "");
        // push rsi; and qword [rsp], 1; pop rcx; ret
        assert_eq!(uses(&[0x56, 0x48, 0x83, 0x24, 0x24, 1, 0x59, 0xc3]), "rsi");
        // push rsi; pop rcx; push rax; pop rcx; ret, and the word that nothing set is read: lea rsp, [rsp-8]; pop rax
        assert_eq!(uses(&[0x56, 0x59, 0x31, 0xc9, 0x48, 0x8d, 0x64, 0x24, 0xf8, 0x58, 0xc3]), "");
        // mov [rsp+8], rsi; ret, and the same through another register
        assert_eq!(uses(&[0x48, 0x89, 0x74, 0x24, 8, 0xc3]), "");
        assert_eq!(uses(&[0xb9, 0x70, 0x10, 0x40, 0, 0x48, 0x89, 0x31, 0xc3]), "rsi");
        // what the system gets is not known to be used: mov eax, 39; syscall; ret
        assert_eq!(uses(&[0xb8, 39, 0, 0, 0, 0x0f, 0x05, 0xc3]), "");
        // push rsi; mov qword [rsp], 5; pop rax; ret: the word is only a place, and without the store it is read
        assert_eq!(uses(&[0x56, 0x48, 0xc7, 0x04, 0x24, 5, 0, 0, 0, 0x58, 0xc3]), "");
        assert_eq!(uses(&[0x56, 0x58, 0xc3]), "rsi");
        // cvtss2sd xmm0, xmm2; ret, then with cvtsd2ss xmm2, xmm0 before it, and with addpd xmm0, xmm2 after that
        assert_eq!(uses(&[0xf3, 0x0f, 0x5a, 0xc2, 0xc3]), "xmm2");
        assert_eq!(uses(&[0xf2, 0x0f, 0x5a, 0xd0, 0xf3, 0x0f, 0x5a, 0xc2, 0xc3]), "");
        assert_eq!(uses(&[0xf2, 0x0f, 0x5a, 0xd0, 0x66, 0x0f, 0x58, 0xc2, 0xc3]), "xmm2");
        // pcmpeqd xmm2, xmm2; ret and pcmpeqd xmm0, xmm2; ret
        assert_eq!(uses(&[0x66, 0x0f, 0x76, 0xd2, 0xc3]), "");
        assert_eq!(uses(&[0x66, 0x0f, 0x76, 0xc2, 0xc3]), "xmm2");
        // push rsi; add rsp, 8; ret
        assert_eq!(uses(&[0x56, 0x48, 0x83, 0xc4, 8, 0xc3]), "");
        // lea rsi, [rsi+0]; ret and lea rsi, [rsi+1]; ret
        assert_eq!(uses(&[0x48, 0x8d, 0x76, 0, 0xc3]), "");
        assert_eq!(uses(&[0x48, 0x8d, 0x76, 1, 0xc3]), "rsi");
        // push rax; xchg rsi, [rsp], then once more or not, then lea rax, [rsi+1] or not; pop rcx; ret
        let (first, again, uses_it) =
            (&[0x50, 0x48, 0x87, 0x34, 0x24], &[0x48, 0x87, 0x34, 0x24], &[0x48, 0x8d, 0x46, 1]);
        let end: &[u8] = &[0x59, 0xc3];
        assert_eq!(uses(&[first, &again[..], end].concat()), "");
        assert_eq!(uses(&[first, &uses_it[..], end].concat()), "");
        assert_eq!(uses(&[first, &again[..], uses_it, end].concat()), "rsi");
        // xchg [401070h], rsi; ret
        assert_eq!(uses(&[0x48, 0x87, 0x34, 0x25, 0x70, 0x10, 0x40, 0, 0xc3]), "rsi");
        // test [rsp+16], cl; ret
        assert_eq!(uses(&[0x84, 0x4c, 0x24, 0x10, 0xc3]), "the lowest byte of stack+16")
    }

    #[test]
    fn an_address_of_the_run_that_only_lies_on_the_stack_is_left_out() {
        let answer = |index: u8| {
            // mov edi, INDEX; call 401040h
            let first = [0xbf, index, 0, 0, 0, 0xe8, 0x36, 0, 0, 0];
            let at = tiny(&[(0, &first), (10, EXIT), (0x40, &[0xc3])]).1.m.cpu.regs.sp();
            // mov rax, AT; push rax; push 7; mov eax, [rsp+rdi*8]; add rsp, 16; ret
            let start = [&[0x48, 0xb8], &at.to_le_bytes()[..], &[0x50, 0x6a, 7]].concat();
            let code = [&start[..], &[0x8b, 0x04, 0xfc, 0x48, 0x83, 0xc4, 0x10, 0xc3]].concat();
            // mov [401070h], eax
            let used: &[u8] = &[0x89, 4, 0x25, 0x70, 0x10, 0x40, 0];
            let (_, mut s, scene) = tiny(&[(0, &first), (10, used), (17, EXIT), (0x40, &code)]);
            assert!(scene.is_of_this_run(at));
            let l = s.lifted(&scene, 0x401040).unwrap();
            let note = format!("leaves out addresses of this run that only lie on its stack: {at:#x}");
            assert!(l.f.notes.contains(&note), "{:?}", l.f.notes);
            s.compare(&l, l.code.as_ref().ok(), 0).unwrap().text()
        };
        let text = answer(0);
        assert!(text.starts_with("same as the original in 1 call of the run"), "{text}");
        // a function that reads it after all is not the same any more
        let text = answer(1);
        assert!(text.starts_with("DIFFERS"), "{text}")
    }

    #[test]
    fn a_result_that_only_the_caller_shows_is_found() {
        // mov [401070h], eax
        let used: &[u8] = &[0x89, 4, 0x25, 0x70, 0x10, 0x40, 0];
        let gone = |f: &mut Func| {
            f.abi.rets.clear();
            for b in &mut f.blocks {
                if let End::Ret(l) = &mut b.end {
                    l.clear()
                }
            }
        };
        // mov eax, 7; ret
        let [same, other] =
            answers(&[(0, CALLS), (10, used), (17, EXIT), (0x40, &[0xb8, 7, 0, 0, 0, 0xc3])], true, gone);
        assert!(same.starts_with("same as the original in 1 call of the run"), "{same}");
        assert!(other.contains("the caller uses rax at 0x40100a, which is no result here"), "{other}");
        // the same caller, but the function leaves eax alone: mov [401078h], edi; ret
        let alone: &[u8] = &[0x89, 0x3c, 0x25, 0x78, 0x10, 0x40, 0, 0xc3];
        let [_, other] = answers(&[(0, CALLS), (10, used), (17, EXIT), (0x40, alone)], true, gone);
        assert!(other.starts_with("same as the original in 1 call of the run"), "{other}")
    }

    #[test]
    fn calls_to_functions_that_do_nothing_are_left_out_on_both_sides() {
        // push rdi; call 401060h; pop rdi; mov rax, [4010a0h]; call rax; ret
        let open: &[u8] =
            &[0x57, 0xe8, 0x1a, 0, 0, 0, 0x5f, 0x48, 0x8b, 4, 0x25, 0xa0, 0x10, 0x40, 0, 0xff, 0xd0, 0xc3];
        let to: &[u8] = &0x401080u64.to_le_bytes();
        // ret, and lea eax, [rdi+3]; ret
        let (none, some): (&[u8], &[u8]) = (&[0xc3], &[0x8d, 0x47, 3, 0xc3]);
        let with = |code| [(0, CALLS), (10, EXIT), (0x40, open), (0x60, code), (0x80, some), (0xa0, to)];
        let (_, mut s, scene) = tiny(&with(none));
        let l = s.lifted(&scene, 0x401040).unwrap();
        assert_eq!((l.f.calls.len(), l.found.left_out().contains(&0x401060)), (1, true));
        let c = s.compare(&l, l.code.as_ref().ok(), 0).unwrap().text();
        assert!(c.starts_with("same as the original in 1 call of the run"), "{c}");
        // the call is missing although the function does something: mov [4010b0h], edi; ret
        let gone = |f: &mut Func| {
            let first = f.calls.iter().position(|c| c.to == To::Code(0x401060)).unwrap() as u32;
            let insts = &f.insts;
            f.blocks.iter_mut().for_each(|b| b.insts.retain(|v| insts[v.0 as usize].op != Op::Call(first)))
        };
        let sets: &[u8] = &[0x89, 0x3c, 0x25, 0xb0, 0x10, 0x40, 0, 0xc3];
        let [same, other] = answers(&with(sets), false, gone);
        assert!(same.starts_with("same as the original in 1 call of the run"), "{same}");
        assert!(other.contains("call 1 goes to 0x401080 instead of 0x401060"), "{other}")
    }

    #[test]
    fn a_type_with_a_small_result_goes_with_callers_that_use_more_of_it() {
        // what the comparison says about a function with this type if its caller stores eax or rax
        let with = |ty: &str, wide: bool, code: &[u8]| {
            let used: &[u8] =
                if wide { &[0x48, 0x89, 4, 0x25, 0x70, 0x10, 0x40, 0] } else { &[0x89, 4, 0x25, 0x70, 0x10, 0x40, 0] };
            let (_, mut s, scene) = tiny(&[(0, CALLS), (10, used), (20, EXIT), (0x40, code)]);
            s.cmd_name(&json!({"target": "0x401040", "name": "f", "type": ty})).unwrap();
            let l = s.lifted(&scene, 0x401040).unwrap();
            let c = s.compare(&l, l.code.as_ref().ok(), 20).unwrap();
            (c.text(), l.f.abi.rets.first().map(|p| p.ty.bytes()))
        };
        // movzx eax, dil; ret and movsx eax, dil; ret
        let (zeros, signs): (&[u8], &[u8]) = (&[0x40, 0x0f, 0xb6, 0xc7, 0xc3], &[0x40, 0x0f, 0xbe, 0xc7, 0xc3]);
        for (ty, code) in [("bool f(int a)", zeros), ("unsigned char f(int a)", zeros), ("signed char f(int a)", signs)]
        {
            let (text, bytes) = with(ty, false, code);
            assert!(text.starts_with("same as the original in 1 call of the run and 20 random calls"), "{ty}: {text}");
            assert_eq!(bytes, Some(1))
        }
        // the random calls show that a sign is lost, and or eax, -1; ret does it in the run
        for code in [signs, &[0x83, 0xc8, 0xff, 0xc3]] {
            let text = with("bool f(int a)", false, code).0;
            assert!(text.contains("uses 4 bytes of rax at 0x40100a, and the type gives back 1: 0x"), "{text}");
            assert!(text.contains("--type \"int f(int a)\" gives it back (since the type)"), "{text}")
        }
        let text = with("bool f(int a)", true, zeros).0;
        assert!(
            text.contains("uses 8 bytes of rax at 0x40100a, and the type gives back 1. --type \"long long f(int a)\""),
            "{text}"
        );
        let text = with("void f(int a)", false, zeros).0;
        assert!(
            text.contains(
                "uses rax at 0x40100a, and the type says that nothing is given back. --type \"int f(int a)\""
            ),
            "{text}"
        );
    }

    #[test]
    fn a_program_that_an_exception_ends_is_compared_up_to_it() {
        // mov eax, 13; mov edi, 11; mov esi, 4010a0h; xor edx, edx; mov r10d, 8; syscall; call 401040h
        let start: &[u8] = &[
            0xb8, 13, 0, 0, 0, 0xbf, 11, 0, 0, 0, 0xbe, 0xa0, 0x10, 0x40, 0, 0x31, 0xd2, 0x41, 0xba, 8, 0, 0, 0, 0x0f,
            0x05, 0xe8, 0x22, 0, 0, 0,
        ];
        // mov [401070h], esi; mov eax, [0]; ret
        let raises: &[u8] = &[0x89, 0x34, 0x25, 0x70, 0x10, 0x40, 0, 0x8b, 4, 0x25, 0, 0, 0, 0, 0xc3];
        // the handler: mov edi, 3; mov eax, 60; syscall
        let handler: &[u8] = &[0xbf, 3, 0, 0, 0, 0xb8, 60, 0, 0, 0, 0x0f, 0x05];
        // its address, SA_RESTORER and the way back
        let action: &[u8] =
            &[0x80, 0x10, 0x40, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0x80, 0x10, 0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let parts = [(0, start), (0x40, PASSES), (0x60, raises), (0x80, handler), (0xa0, action), (0xbc, &[0; 4][..])];
        let gone = |f: &mut Func| {
            f.calls[0].abi.params.clear();
            f.calls[0].args.clear()
        };
        let [same, other] = answers(&parts, false, gone);
        let text = "same as the original in 1 call of the run, 1 up to a call that never came back";
        assert!(same.starts_with(text), "{same}");
        assert!(other.starts_with("DIFFERS"), "{other}");
        // mov eax, [0]; ret: without a call, the function itself crashes and nothing is the same
        let own: &[u8] = &[0x8b, 4, 0x25, 0, 0, 0, 0, 0xc3];
        let parts = [(0, start), (0x40, own), (0x80, handler), (0xa0, action), (0xbc, &[0; 4][..])];
        let [text, _] = answers(&parts, false, |_| {});
        assert_eq!(text, "not checked: the original crashes in 1 call")
    }

    #[test]
    fn how_a_program_ends_in_a_call_is_compared() {
        // mov edi, esi; mov eax, 60; syscall
        let ends: &[u8] = &[0x89, 0xf7, 0xb8, 60, 0, 0, 0, 0x0f, 0x05];
        let gone = |f: &mut Func| {
            f.calls[0].abi.params.clear();
            f.calls[0].args.clear()
        };
        let [same, other] = answers(&[(0, CALLS), (10, EXIT), (0x40, PASSES), (0x60, ends)], false, gone);
        assert!(same.starts_with("same as the original in 1 call of the run"), "{same}");
        assert!(other.contains("ends the program with code"), "{other}")
    }

    #[test]
    fn what_goes_on_to_an_unknown_function_is_not_read() {
        use crate::clean::guess::{guess, Guess};
        let (_, _, scene) = ended();
        // it calls rsi, which nothing is known about
        let Guess::Sure(h) = guess(&scene, 0x4010b0) else { panic!() };
        assert!(h.reads.has(Spot::Reg(6)) && !h.unread().has(Spot::Reg(6)));
        assert!(h.params.contains(&Spot::Vec(0)) && h.unread().has(Spot::Vec(0)))
    }

    #[test]
    fn a_function_may_be_called_at_one_place_and_followed_at_another() {
        // mov edi, 1; call 401040h; mov edi, 9; call 401040h; mov edi, 2; call 401060h
        let start: &[u8] = &[
            0xbf, 1, 0, 0, 0, 0xe8, 0x36, 0, 0, 0, 0xbf, 9, 0, 0, 0, 0xe8, 0x2c, 0, 0, 0, 0xbf, 2, 0, 0, 0, 0xe8, 0x42,
            0, 0, 0,
        ];
        // cmp edi, 5; jb 401052h; sub rsp, 8; call 401060h; jmp 401054h; 401052h: jmp 401060h; add rsp, 8; ret
        let both: &[u8] = &[
            0x83, 0xff, 5, 0x72, 0x0d, 0x48, 0x83, 0xec, 8, 0xe8, 0x12, 0, 0, 0, 0x66, 0x90, 0xeb, 2, 0xeb, 0x0c, 0x48,
            0x83, 0xc4, 8, 0xc3,
        ];
        // xor [401070h], edi; ret, and only ret
        let parts = [(0, start), (30, EXIT), (0x40, both), (0x60, &[0x31, 0x3c, 0x25, 0x70, 0x10, 0x40, 0, 0xc3])];
        let (_, mut s, scene) = tiny(&parts);
        let l = s.lifted(&scene, 0x401040).unwrap();
        assert!(l.found.code().binary_search(&0x401060).is_ok());
        assert_eq!(l.f.calls.iter().filter(|c| c.to == To::Code(0x401060)).count(), 1);
        let [same, other] = answers(&parts, false, |f| {
            f.calls.iter_mut().filter(|c| c.to == To::Code(0x401060)).for_each(|c| c.to = To::Code(0x401067))
        });
        assert!(same.starts_with("same as the original in 2 calls of the run"), "{same}");
        assert!(other.starts_with("DIFFERS"), "{other}")
    }

    #[test]
    fn it_is_said_how_many_calls_were_compared() {
        let mut code = vec![0xcc; 0x60];
        let mut put = |at: usize, b: &[u8]| code[at..at + b.len()].copy_from_slice(b);
        // mov ebx, 20; call 401040h; dec ebx; jne to the call, and the same 6 times with 401050h
        put(0, &[0xbb, 20, 0, 0, 0, 0xe8, 0x36, 0, 0, 0, 0xff, 0xcb, 0x75, 0xf7]);
        put(0xe, &[0xbb, 6, 0, 0, 0, 0xe8, 0x38, 0, 0, 0, 0xff, 0xcb, 0x75, 0xf7]);
        // xor edi, edi; mov eax, 60; syscall
        put(0x1c, &[0x31, 0xff, 0xb8, 60, 0, 0, 0, 0x0f, 0x05]);
        // mov eax, 5; ret
        [0x40, 0x50].iter().for_each(|at| put(*at, &[0xb8, 5, 0, 0, 0, 0xc3]));
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"raw": true, "bits": 64, "file": {"name": "tiny"}});
        let mut s = crate::open::open(&e, "s1", &a, code).unwrap().0;
        s.cmd_run(&json!({})).unwrap();
        let tip = s.line.branch(0).tip();
        let scene = s.scene(tip, None).unwrap();
        for (at, text) in [(0x401040, "16 of more than 16 calls of the run"), (0x401050, "6 calls of the run")] {
            let l = s.lifted(&scene, at).unwrap();
            let c = s.compare(&l, None, 0).unwrap();
            assert_eq!(c.text(), format!("same as the original in {text}, without its machine code"))
        }
    }

    #[test]
    fn calls_are_compared_up_to_one_that_never_comes_back() {
        let mut code = vec![0xcc; 0x70];
        let mut put = |at: usize, b: &[u8]| code[at..at + b.len()].copy_from_slice(b);
        // mov rbx, rsp; mov edi, 1; call 401040h; mov edi, 0; call 401040h
        put(0, &[0x48, 0x89, 0xe3, 0xbf, 1, 0, 0, 0, 0xe8, 0x33, 0, 0, 0, 0xbf, 0, 0, 0, 0, 0xe8, 0x29, 0, 0, 0]);
        // nop; xor edi, edi; mov eax, 60; syscall
        put(0x17, &[0x90, 0x31, 0xff, 0xb8, 60, 0, 0, 0, 0x0f, 0x05]);
        // sub rsp, 8; call 401060h; add rsp, 8; ret
        put(0x40, &[0x48, 0x83, 0xec, 8, 0xe8, 0x17, 0, 0, 0, 0x48, 0x83, 0xc4, 8, 0xc3]);
        // test edi, edi; jne to the end; mov rsp, rbx; jmp 401018h; ret
        put(0x60, &[0x85, 0xff, 0x75, 5, 0x48, 0x89, 0xdc, 0xeb, 0xaf, 0xc3]);
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"raw": true, "bits": 64, "file": {"name": "tiny"}});
        let mut s = crate::open::open(&e, "s1", &a, code).unwrap().0;
        s.cmd_run(&json!({})).unwrap();
        s.cmd_name(&json!({"target": "0x401060", "name": "leaves", "type": "void leaves(int)"})).unwrap();
        let tip = s.line.branch(0).tip();
        let scene = s.scene(tip, None).unwrap();
        let l = s.lifted(&scene, 0x401040).unwrap();
        let c = s.compare(&l, l.code.as_ref().ok(), 0).unwrap();
        let same = "same as the original in 2 calls of the run, 1 up to a call that never came back";
        assert!(c.text().starts_with(same), "{}", c.text());
        // the called function gets something else in the call that leaves it
        let mut other = (*l).clone();
        for f in [&mut other.raw, &mut other.f] {
            let mut g = (**f).clone();
            g.calls[0].args.clear();
            g.calls[0].abi.params.clear();
            *f = Arc::new(g)
        }
        let c = s.compare(&other, None, 0).unwrap();
        assert!(c.bad.is_some(), "{}", c.text())
    }

    #[test]
    fn words_that_nothing_set_are_left_out() {
        let mut code = vec![0xcc; 0xd0];
        let mut put = |at: usize, b: &[u8]| code[at..at + b.len()].copy_from_slice(b);
        // mov rax, rsp; not rax; mov [4010a8h], rax; ret, and a function that calls it
        put(0xb0, &[0x48, 0x89, 0xe0, 0x48, 0xf7, 0xd0, 0x48, 0x89, 0x05, 0xeb, 0xff, 0xff, 0xff, 0xc3]);
        put(0xc0, &[0x48, 0x83, 0xec, 8, 0xe8, 0xe7, 0xff, 0xff, 0xff, 0x48, 0x83, 0xc4, 8, 0xc3]);
        // mov qword [rsp-20h], 7; inc dword [4010a8h]; ret
        put(0x20, &[0x48, 0xc7, 0x44, 0x24, 0xe0, 7, 0, 0, 0, 0xff, 0x05, 0x79, 0, 0, 0, 0xc3]);
        // sub rsp, 8; call it and the next one; add rsp, 8; ret
        put(0x80, &[0x48, 0x83, 0xec, 8, 0xe8, 0x97, 0xff, 0xff, 0xff, 0xe8, 0xa2, 0xff, 0xff, 0xff]);
        put(0x8e, &[0x48, 0x83, 0xc4, 8, 0xc3]);
        // mov ecx, 1000h; mov [rsp+rcx*8-8000h], rcx and loop; xor edi, edi; mov eax, 60; syscall
        put(0, &[0xb9, 0, 0x10, 0, 0, 0x48, 0x89, 0x8c, 0xcc, 0, 0x80, 0xff, 0xff, 0xe2, 0xf6]);
        put(0xf, &[0x31, 0xff, 0xb8, 60, 0, 0, 0, 0x0f, 0x05]);
        // mov rax, [rsp-20h]; mov [4010a0h] or [4010a8h], rax; ret
        for (at, to) in [(0x30, 0x64), (0x40, 0x5c)] {
            put(at, &[0x48, 0x8b, 0x44, 0x24, 0xe0, 0x48, 0x89, 0x05, to, 0, 0, 0, 0xc3])
        }
        // sub rsp, 8; call the first or the second one; add rsp, 8; ret
        for (at, to) in [(0x50, 0xd7), (0x60, 0xd7)] {
            put(at, &[0x48, 0x83, 0xec, 8, 0xe8, to, 0xff, 0xff, 0xff, 0x48, 0x83, 0xc4, 8, 0xc3])
        }
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"raw": true, "bits": 64, "file": {"name": "tiny"}});
        let mut s = crate::open::open(&e, "s1", &a, code).unwrap().0;
        s.cmd_run(&json!({})).unwrap();
        let tip = s.line.branch(0).tip();
        let scene = s.scene(tip, None).unwrap();
        let all = [0x401050, 0x401060, 0x401080, 0x4010c0];
        let [own, elsewhere, both, place] = all.map(|at| s.lifted(&scene, at).unwrap());
        // the called function finds other words if this one takes more of the stack
        let deeper = |l: &Lift| {
            let mut e = l.code.clone().unwrap();
            let takes = |b: &[u8]| b[..2] == [0x48, 0x83] && matches!(b[2], 0xec | 0xc4);
            let places: Vec<usize> = e.bytes.windows(4).enumerate().filter(|b| takes(b.1)).map(|b| b.0 + 3).collect();
            places.iter().for_each(|i| e.bytes[*i] += 0x20);
            assert_eq!(places.len(), 2);
            e
        };
        let mut with = |l: &Lift, code: Option<&Emitted>| s.compare(l, code, 5).unwrap();
        let (same, bad) = (with(&own, own.code.as_ref().ok()), with(&own, elsewhere.code.as_ref().ok()));
        let (unset, address) = (with(&own, Some(&deeper(&own))), with(&place, Some(&deeper(&place))));
        // sub rsp, 20h between the two calls
        let mut moved = both.code.clone().unwrap();
        let calls: Vec<usize> = (0..moved.bytes.len()).filter(|i| moved.bytes[*i] == 0xe8).collect();
        assert_eq!(calls.len(), 2);
        moved.bytes[calls[1] + 8] += 0x20;
        moved.bytes.splice(calls[1]..calls[1], [0x48, 0x83, 0xec, 0x20]);
        moved.data += 4;
        moved.fixes.iter_mut().filter(|f| f.at as usize > calls[1]).for_each(|f| f.at += 4);
        let after = s.compare(&both, Some(&moved), 5).unwrap();
        assert!(same.passed() > 0 && same.unset, "{}", same.text());
        assert!(
            unset.passed() > 0 && unset.text().contains("without words that nothing set before"),
            "{}",
            unset.text()
        );
        assert!(after.passed() > 0 && after.unset, "{}", after.text());
        assert!(address.passed() > 0 && address.unset, "{}", address.text());
        assert!(bad.bad.is_some(), "{}", bad.text())
    }

    #[test]
    fn functions_that_were_followed_and_jumps_are_no_calls_of_their_own() {
        let (_, mut s, _) = ended();
        for (at, name) in [("0x401010", "first"), ("0x401020", "second"), ("0x401100", "jump")] {
            s.cmd_name(&json!({"target": at, "name": name})).unwrap();
        }
        s.clean.scenes.clear();
        for to in ["0x401020", "0x401100"] {
            s.cmd_call(&json!({"function": "0x4010e0", "args": ["5", to]})).unwrap();
        }
        for inside in [json!(null), json!(["0x401010"])] {
            let r = s.cmd_lift(&json!({"functions": ["0x4010e0"], "inside": inside})).unwrap();
            let text = r.head.clone() + &r.lines.join(" ");
            assert!(text.contains("same as the original in 2 calls of the run"), "{inside} {text}")
        }
        let scene = s.scene(s.cur, None).unwrap();
        assert_eq!(led(&scene, 0x401105, |r| (r == 0).then_some(0x401100)), 0x401020);
        assert_eq!(led(&scene, 0x401105, |_| None), 0x401105)
    }

    #[test]
    fn an_argument_that_nothing_gives_is_named() {
        let (_, mut s, _) = ended();
        s.cmd_name(&json!({"target": "0x4010d0", "name": "called"})).unwrap();
        s.clean.scenes.clear();
        let scene = s.scene(s.cur, None).unwrap();
        // it is recovered before anything shows where the calls lead
        let l = s.lifted(&scene, 0x4010b0).unwrap();
        s.cmd_call(&json!({"function": "0x4010b0", "args": ["5", "0x4010d0"]})).unwrap();
        let c = s.compare(&l, l.code.as_ref().ok(), 0).unwrap();
        let what = c.bad.clone().map_or(String::new(), |b| b.what);
        let said = "call 2 to 0x4010d0 does not get rdx, which is used at 0x4010d0";
        assert!(what.ends_with(said), "{}", c.text())
    }

    fn job<'a>(s: &'a Scene, l: &'a Lift, code: Option<&'a Emitted>, brake: &'a Brake) -> Job<'a> {
        Job {
            s,
            raw: &l.raw,
            f: &l.f,
            code,
            compiled: false,
            brake,
            followed: l.found.code(),
            longest: Cell::new(0),
            work: Cell::new(0),
            unset: Cell::new(false),
            reached: RefCell::new(Some(BTreeSet::new())),
            thrown: Cell::new(0),
            places: RefCell::default(),
            cut: RefCell::default(),
            spared: Cell::default(),
            said: None,
            short: None,
        }
    }

    #[test]
    fn what_did_not_run_is_not_checked() {
        let (_, mut s, scene) = ended();
        let l = s.lifted(&scene, 0x401010).unwrap();
        let base = s.m.snap();
        let c = job(&scene, &l, l.code.as_ref().ok(), &s.brake).run(&[], Some(&base), 5, None);
        assert_eq!((c.passed(), &c.text()[..]), (0, "not checked: the program has already ended"));
        let e = s.cmd_clean(&json!({"functions": ["0x401030"], "save": "tiny"})).err().unwrap();
        assert!(e.contains("no call could be compared: the original crashes") && e.contains("pretend call s1"), "{e}");
        let l = s.lifted(&scene, 0x401030).unwrap();
        let c = s.checked(&l, 5).unwrap();
        assert!(c.passed() == 0 && c.text().starts_with("not checked: the original crashes in "), "{}", c.text());
        let r = s.cmd_clean(&json!({"functions": ["0x401030"], "force": "unchecked", "save": "tiny"})).unwrap();
        let files = r.data["raw"]["beside"].as_array().unwrap();
        let text = files.iter().map(|f| String::from_utf8_lossy(&crate::acts::blob(f).unwrap()).into_owned());
        let all = r.lines.join(" ") + &text.collect::<String>();
        assert!(all.contains("not checked: the original crashes") && !all.contains("same as"), "{all}");
        assert!(r.head.contains("NOT CHECKED"), "{}", r.head);
    }

    #[test]
    fn a_call_that_the_time_limit_cut_is_no_difference() {
        let (_, mut s, scene) = tiny(&[(0, CALLS), (10, EXIT), (0x40, &[0xc3])]);
        let l = s.lifted(&scene, 0x401040).unwrap();
        let mut code = l.code.clone().unwrap();
        // jmp to itself
        code.bytes.splice(..0, [0xeb, 0xfe]);
        code.data += 2;
        let _guard = crate::brake::watch(&s.brake);
        s.limits.time = std::time::Duration::from_millis(50);
        let c = s.compare(&l, Some(&code), 0).unwrap();
        assert_eq!(c.text(), "not checked: the time was up")
    }

    #[test]
    fn a_difference_from_before_the_time_was_up_stays() {
        let (_, mut s, scene) = ended();
        let [l, other] = [0x401010, 0x401020].map(|at| s.lifted(&scene, at).unwrap());
        let base = s.alive(&scene).unwrap();
        let j = job(&scene, &l, other.code.as_ref().ok(), &s.brake);
        let found = j.calls(&[], Some(&base), 5);
        assert!(found.bad.is_some(), "{}", found.text());
        s.brake.pull("a test");
        assert_eq!(j.summed_up(found.clone()).bad, found.bad);
        assert_eq!(j.run(&[], Some(&base), 5, None).text(), "not checked: the time was up")
    }

    #[test]
    fn found_calls_belong_to_the_calls_that_the_search_began_with() {
        // mov edi, 4010a0h; call 401040h
        let start = [&[0xbf, 0xa0, 0x10, 0x40, 0, 0xe8, 0x36, 0, 0, 0][..], EXIT].concat();
        // cmp dword [rdi], 12345678h; jne over the next one; mov dword [4010b8h], 5; ret
        let code: &[u8] =
            &[0x81, 0x3f, 0x78, 0x56, 0x34, 0x12, 0x75, 11, 0xc7, 4, 0x25, 0xb8, 0x10, 0x40, 0, 5, 0, 0, 0, 0xc3];
        let (_, mut s, scene) = tiny(&[(0, &start), (0x40, code), (0xa0, &[0; 0x20])]);
        let l = s.lifted(&scene, 0x401040).unwrap();
        for n in 1..3 {
            let c = s.compare(&l, l.code.as_ref().ok(), 5).unwrap();
            assert!(c.bad.is_none() && c.recorded == n && c.sought > 0, "{}", c.text());
            assert_eq!(c.missed.map(|m| m.blocks.0), Some(0));
            assert_eq!(lock(&l.found.sought).len() as u64, n);
            s.cmd_call(&json!({"function": "0x401040", "args": ["0x4010a0"]})).unwrap();
        }
    }

    #[test]
    fn the_address_of_another_local_is_a_difference() {
        // sub rsp, 18h; lea rdi, [rsp+8]; call 401060h; add rsp, 18h; ret, and mov [4010a0h], rdi; ret
        let passes: &[u8] =
            &[0x48, 0x83, 0xec, 0x18, 0x48, 0x8d, 0x7c, 0x24, 8, 0xe8, 0x12, 0, 0, 0, 0x48, 0x83, 0xc4, 0x18, 0xc3];
        let stores: &[u8] = &[0x48, 0x89, 0x3c, 0x25, 0xa0, 0x10, 0x40, 0, 0xc3];
        let further = |f: &mut Func| {
            let k = f.calls[0].abi.params.iter().position(|p| p.at == Spot::Reg(7)).unwrap();
            let v = f.calls[0].args[k];
            if let Op::Stack(n) = &mut f.insts[v.0 as usize].op {
                *n -= 8
            }
        };
        let parts = [(0, CALLS), (10, EXIT), (0x40, passes), (0x60, stores), (0xa0, &[0; 8][..])];
        let [same, other] = answers(&parts, false, further);
        assert!(same.starts_with("same as the original in 1 call of the run"), "{same}");
        assert!(other.contains("call 1 to 0x401060 gets rdi = "), "{other}")
    }

    #[test]
    fn data_that_ordinary_code_names_counts_in_hidden_memory() {
        // mov [4010a0h], edi; ret
        let old: &[u8] = &[0x89, 0x3c, 0x25, 0xa0, 0x10, 0x40, 0, 0xc3];
        let (_, mut s, scene) = tiny(&[(0, CALLS), (10, EXIT), (0x40, old), (0xa0, &[0; 8])]);
        let mut l = (*s.lifted(&scene, 0x401040).unwrap()).clone();
        let mut scene = (*scene).clone();
        scene.hidden = vec![(0x4010a0, 0x4010b0)];
        l.scene = Arc::new(scene);
        let same = s.compare(&l, None, 0).unwrap().text();
        assert!(same.starts_with("same as the original in 1 call of the run"), "{same}");
        for f in [&mut l.raw, &mut l.f] {
            let mut g = (**f).clone();
            let insts = &g.insts;
            g.blocks.iter_mut().for_each(|b| b.insts.retain(|v| !matches!(insts[v.0 as usize].op, Op::Store(_))));
            *f = Arc::new(g)
        }
        let lost = s.compare(&l, None, 0).unwrap().text();
        assert!(lost.contains("leaves 0x0 at 0x4010a0 instead of 0x1"), "{lost}")
    }

    #[test]
    fn calls_are_counted_for_each_branch() {
        let (_, mut s, scene) = tiny(&[(0, CALLS), (10, EXIT), (0x40, &[0xc3])]);
        s.arrivals(scene.at, &[0x401040], 1).unwrap();
        let own = s.clean.seen.all[&0x401040][0].clone();
        let in_branch = |n: u32| Arrival {
            at: crate::timeline::Moment { branch: n, ..own.at },
            scene: Some(scene.clone()),
            ..own.clone()
        };
        let all = [own.clone(), in_branch(2), own.clone(), in_branch(0), in_branch(2)];
        let names: Vec<String> = (0..all.len()).map(|i| named(&all, i)).collect();
        assert_eq!(names, ["call 1 of the run", "call 1 in t2", "call 2 of the run", "call 1 in main", "call 2 in t2"])
    }

    #[test]
    fn random_calls_that_go_the_same_way_prove_nothing() {
        let mut code = vec![0xcc; 0x50];
        let mut put = |at: usize, b: &[u8]| code[at..at + b.len()].copy_from_slice(b);
        // mov dword [0x401040], 0x401030; mov eax, 60; xor edi, edi; syscall
        put(0, &[0xc7, 0x04, 0x25, 0x40, 0x10, 0x40, 0, 0x30, 0x10, 0x40, 0, 0xb8, 60, 0, 0, 0, 0x31, 0xff, 0x0f, 5]);
        // push rbx; mov eax, [0x401040]; jmp rax, then pop rbx; ret
        put(0x20, &[0x53, 0x8b, 0x04, 0x25, 0x40, 0x10, 0x40, 0, 0xff, 0xe0]);
        put(0x30, &[0x5b, 0xc3]);
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"raw": true, "bits": 64, "file": {"name": "tiny"}});
        let mut s = crate::open::open(&e, "s1", &a, code).unwrap().0;
        s.cmd_run(&json!({})).unwrap();
        let r = s.cmd_lift(&json!({"functions": ["0x401020"]})).unwrap();
        let all = r.lines.join(" ");
        assert!(r.head.contains("OPEN at 0x401028") && r.head.contains("it went to 0x401030 so far"), "{}", r.head);
        assert!(
            all.contains("no call of the run entered it, 3 random calls made for this did not show enough"),
            "{all}"
        );
        assert!(r.next[0].contains("random ones did not show enough"), "{:?}", r.next);
    }

    #[test]
    fn an_open_function_without_a_call_asks_for_one() {
        let (_, mut s, _) = ended();
        for list in [&["0x401108"][..], &["0x401010", "0x401108"]] {
            let r = s.cmd_lift(&json!({"functions": list})).unwrap();
            let call = |n: &&String| n.starts_with("pretend call s1 0x401108 ARGUMENTS   no call entered it yet");
            assert_eq!(r.next.iter().filter(call).count(), 1, "{:?} {:?}", r.lines, r.next);
        }
        let r = s.cmd_lift(&json!({"functions": ["0x401010"]})).unwrap();
        assert!(!r.next.iter().any(|n| n.contains("no call entered it yet")), "{:?}", r.next);
    }

    #[test]
    fn new_code_spares_what_the_original_spares() {
        // push rcx; push rdx; mov ecx, edi; shr ecx, 3; mov edx, edi; shl edx, 5; xor ecx, edx
        let first: &[u8] = &[0x51, 0x52, 0x89, 0xf9, 0xc1, 0xe9, 3, 0x89, 0xfa, 0xc1, 0xe2, 5, 0x31, 0xd1];
        // lea eax, [rdi+rdi*2]; imul eax, ecx; pop rdx; pop rcx; ret
        let last: &[u8] = &[0x8d, 0x04, 0x7f, 0x0f, 0xaf, 0xc1, 0x5a, 0x59, 0xc3];
        let (_, mut s, scene) = tiny(&[(0, CALLS), (10, EXIT), (0x40, &[first, last].concat())]);
        let l = s.lifted(&scene, 0x401040).unwrap();
        let changes = |l: &Lift| l.code.as_ref().unwrap().changes;
        assert_ne!(changes(&l), RegSet::new(1, 0));
        let (l, c) = s.settled(l, 5).unwrap();
        assert_eq!((changes(&l), c.recorded, c.random, c.bad), (RegSet::new(1, 0), 1, 5, None))
    }

    #[test]
    fn a_piece_that_uses_a_flag_from_before_is_no_function() {
        // jb over the next two; lea eax, [rdi+1]; ret; xor eax, eax; ret
        let (_, mut s, scene) =
            tiny(&[(0, CALLS), (10, EXIT), (0x40, &[0x72, 4, 0x8d, 0x47, 1, 0xc3, 0x31, 0xc0, 0xc3])]);
        let l = s.lifted(&scene, 0x401040).unwrap();
        let c = s.checked(&l, 5).unwrap();
        assert!(c.passed() == 0 && c.text().contains("this is a piece of another function"), "{}", c.text())
    }

    /// r8 = 402000h+8*(the clock & 7ffh) / r9 = 401000h+[r8] / ecx = [r8+2] / r11 = [r8+4] / eax = 9dc5h
    /// for each of ecx bytes at r9: eax = (eax^byte)*1000193h / r11 = r11-eax
    const SUM: &[u8] = &[
        0x0f, 0x31, 1, 0xd0, 0x25, 0xff, 7, 0, 0, 0x4c, 0x8d, 4, 0xc5, 0, 0x20, 0x40, 0, 0x41, 0xb9, 0, 0x10, 0x40, 0,
        0x45, 0x0f, 0xb7, 0x10, 0x4d, 1, 0xd1, 0x41, 0x0f, 0xb7, 0x48, 2, 0x45, 0x8b, 0x58, 4, 0x85, 0xc9, 0x74, 0x1c,
        0xb8, 0xc5, 0x9d, 0, 0, 0x45, 0x0f, 0xb6, 0x11, 0x44, 0x31, 0xd0, 0x69, 0xc0, 0x93, 1, 0, 1, 0x49, 0xff, 0xc1,
        0xff, 0xc9, 0x75, 0xec, 0x41, 0x29, 0xc3,
    ];

    /// A program that makes its memory constant and ends, and a function at 401020h that does something,
    /// calculates the sum of a part of [`SUM`], for which r11 always is 1, and does something else.
    fn sums(before: &[u8], after: &[u8]) -> (Engine, Session, Arc<Scene>) {
        // mov edi, 401000h; mov esi, 5000h; mov edx, 5; mov eax, 10; syscall
        let keep: &[u8] =
            &[0xbf, 0, 0x10, 0x40, 0, 0xbe, 0, 0x50, 0, 0, 0xba, 5, 0, 0, 0, 0xb8, 10, 0, 0, 0, 0x0f, 0x05];
        let sum = |all: &[u8]| all.iter().fold(0x9dc5u32, |h, b| (h ^ *b as u32).wrapping_mul(0x100_0193));
        let at = 0x20 + before.len();
        let row = |from: usize, n: usize| {
            [&[(at + from) as u8, 0, n as u8, 0][..], &(sum(&SUM[from..from + n]) + 1).to_le_bytes()].concat()
        };
        let table: Vec<u8> = (0..0x800).flat_map(|n| row(n % 7, n % 60 + 2)).collect();
        let end = at + SUM.len();
        tiny(&[(0, keep), (keep.len(), EXIT), (0x20, before), (at, SUM), (end, after), (0x1000, &table)])
    }

    #[test]
    fn a_random_call_that_crashes_shows_what_the_clock_does_not_change() {
        // lea rax, [the next but one]; lea rax, [rax+r11-1]; jmp rax; mov [0], eax; pop rcx; ret
        let after: &[u8] = &[
            0x48, 0x8d, 5, 7, 0, 0, 0, 0x4a, 0x8d, 0x44, 0x18, 0xff, 0xff, 0xe0, 0x89, 4, 0x25, 0, 0, 0, 0, 0x59, 0xc3,
        ];
        // push rcx
        let (_, mut s, scene) = sums(&[0x51], after);
        let l = s.lifted(&scene, 0x401020).unwrap();
        assert!(l.open.is_empty() && l.trusted.checks.len() == 1, "{:?} {:?}", l.open, l.trusted.checks);
        assert!(l.trusted.checks[0].times > 0, "{:?}", l.trusted.checks)
    }

    #[test]
    fn a_sum_that_no_call_comes_to_is_made_by_itself() {
        // dec r11d; add [rsp], r11; test edi, edi; js over the next two; xor r11d, r11d; ret; xor r11d, r11d; ret
        let after: &[u8] = &[
            0x41, 0xff, 0xcb, 0x4c, 1, 0x1c, 0x24, 0x85, 0xff, 0x78, 4, 0x45, 0x31, 0xdb, 0xc3, 0x45, 0x31, 0xdb, 0xc3,
        ];
        // mov [0], eax
        let crash: &[u8] = &[0x89, 4, 0x25, 0, 0, 0, 0];
        let (_, mut s, scene) = sums(crash, after);
        let l = s.lifted(&scene, 0x401020).unwrap();
        assert!(l.open.is_empty() && l.f.blocks.iter().all(|b| !matches!(b.end, End::Tail(_))), "{:?}", l.open);
        let checks = &l.trusted.checks;
        assert!(
            !checks.is_empty() && checks.iter().all(|c| c.value == 0 && c.times == 0 && c.clocks > 16),
            "{checks:?}"
        )
    }

    #[test]
    fn a_function_that_only_saves_the_flags_from_before_is_whole() {
        // setb [rsp-10h]
        let start = [0x0f, 0x92, 0x44, 0x24, 0xf0];
        // and edi, 7; mov byte [rsp+rdi-18h], 5; movzx eax, byte [rsp+rdi-18h]; ret
        let end = [0x83, 0xe7, 7, 0xc6, 0x44, 0x3c, 0xe8, 5, 0x0f, 0xb6, 0x44, 0x3c, 0xe8, 0xc3];
        // cmp byte [rsp-10h], 0; je over the next two; lea eax, [rdi+1]; ret; xor eax, eax; ret
        let reads = [0x80, 0x7c, 0x24, 0xf0, 0, 0x74, 4, 0x8d, 0x47, 1, 0xc3, 0x31, 0xc0, 0xc3];
        let (a, b) = ([&start[..], &end].concat(), [&start[..], &reads].concat());
        let (_, mut s, scene) = tiny(&[(0, CALLS), (10, EXIT), (0x40, &a), (0x60, &b)]);
        let l = s.lifted(&scene, 0x401040).unwrap();
        let c = s.checked(&l, 5).unwrap();
        assert!(c.bad.is_none() && c.passed() > 0, "{}", c.text());
        let l = s.lifted(&scene, 0x401060).unwrap();
        let c = s.checked(&l, 5).unwrap();
        assert!(c.passed() == 0 && c.text().contains("this is a piece of another function"), "{}", c.text())
    }

    #[test]
    fn a_function_that_changes_what_the_program_does_stays() {
        // mov edi, 4; call 401040h, which leaves its argument below the stack; mov ebx, [rsp-18h]
        let start: &[u8] = &[0xbf, 4, 0, 0, 0, 0xe8, 0x36, 0, 0, 0, 0x8b, 0x5c, 0x24, 0xe8];
        // call 401060h; mov edi, ebx; mov eax, 60; syscall
        let end: &[u8] = &[0xe8, 0x4d, 0, 0, 0, 0x89, 0xdf, 0xb8, 60, 0, 0, 0, 0x0f, 0x05];
        // mov [rsp-10h], rdi; mov rax, [rsp-10h]; inc eax; ret
        let leaves: &[u8] = &[0x48, 0x89, 0x7c, 0x24, 0xf0, 0x48, 0x8b, 0x44, 0x24, 0xf0, 0xff, 0xc0, 0xc3];
        // lea eax, [rdi+rdi*2]; ret
        let parts = [(0, start), (14, end), (0x40, leaves), (0x60, &[0x8d, 0x04, 0x7f, 0xc3])];
        let (e, mut s, _) = tiny(&parts);
        let ask = |list: &[&str]| json!({"functions": list, "save": "tiny"});
        let refused = s.clean_beside(&e, &ask(&["0x401040"])).err().unwrap();
        assert!(refused.contains("NOT WRITTEN, the new program"), "{refused}");
        let r = s.clean_beside(&e, &ask(&["0x401040", "0x401060"])).unwrap();
        let left = r.lines.iter().find(|l| l.starts_with("LEFT 0x401040")).unwrap();
        assert!(r.head.contains("1 function replaced, 1 stays as it is"), "{}", r.head);
        assert!(left.contains("with its new code the new program"), "{left}")
    }

    #[test]
    fn random_calls_start_in_the_mode_of_the_function() {
        let mut code = vec![0xcc; 0x50];
        // mov eax, 1; xor ebx, ebx; int 80h, and mov eax, [esp+4]; inc eax; ret
        code[..9].copy_from_slice(&[0xb8, 1, 0, 0, 0, 0x31, 0xdb, 0xcd, 0x80]);
        code[0x40..0x46].copy_from_slice(&[0x8b, 0x44, 0x24, 4, 0x40, 0xc3]);
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"raw": true, "bits": 32, "file": {"name": "tiny"}});
        let mut s = crate::open::open(&e, "s1", &a, code).unwrap().0;
        let at = s.m.cpu.regs.pc + 0x40;
        let tip = s.line.branch(0).tip();
        let scene = s.scene(tip, None).unwrap();
        let f = s.lifted(&scene, at).unwrap().f.clone();
        s.m.cpu.regs.bits = 64;
        let base = s.m.snap();
        let c = Case::new(&f, &[], &mut Dice(1));
        let start = c.start(&scene, &f, &base, &s.brake).unwrap();
        s.m.restore(&start.snap);
        assert_eq!((s.m.cpu.regs.bits, s.m.cpu.regs.seg[1], scene.bits), (32, 0x23, 32))
    }

    #[test]
    fn made_up_arguments_are_in_every_kind_of_register() {
        let (_, mut s, scene) = ended();
        let part = |at, ty| Part { at, ty };
        let params = vec![part(Spot::Vec(1), Ty::F64), part(Spot::Vec(17), Ty::F64), part(Spot::Mask(3), Ty::I64)];
        let f = Func { abi: Abi { params, ..Abi::default() }, ..Func::new(0x401010, 64) };
        let args = vec![Given::Real(2.0), Given::Real(3.0), Given::Number(5)];
        let start = Case { args, style: 0, seed: 1 }.start(&scene, &f, &s.m.snap(), &s.brake).unwrap();
        let vector = |n: u8| crate::clean::stage::vector(&start.snap.regs, n);
        assert_eq!([vector(1)[0], vector(17)[0]], [2f64.to_bits(), 3f64.to_bits()]);
        assert_eq!((&vector(17)[1..], start.snap.regs.r[reg::K0 as usize + 3]), (&[0; 7][..], 5))
    }

    #[test]
    fn a_crash_that_a_handler_of_the_program_ends_is_no_end_of_its_own() {
        // rt_sigaction(SIGSEGV, 4010a0h, 0, 8)
        let handles: &[u8] = &[
            0xb8, 13, 0, 0, 0, 0xbf, 11, 0, 0, 0, 0xbe, 0xa0, 0x10, 0x40, 0, 0x31, 0xd2, 0x41, 0xba, 8, 0, 0, 0, 0x0f,
            0x05,
        ];
        // mov edi, 0; call 401040h
        let start = [handles, &[0xbf, 0, 0, 0, 0, 0xe8, 0x1d, 0, 0, 0], EXIT].concat();
        // mov rax, rdi; shl rax, 44; mov eax, [rax+4010a0h]; ret
        let reads: &[u8] = &[0x48, 0x89, 0xf8, 0x48, 0xc1, 0xe0, 44, 0x8b, 0x80, 0xa0, 0x10, 0x40, 0, 0xc3];
        // call 401070h, which goes back at once; mov edi, 3; mov eax, 60; syscall
        let handler: &[u8] = &[0xe8, 0x1b, 0, 0, 0, 0xbf, 3, 0, 0, 0, 0xb8, 60, 0, 0, 0, 0x0f, 0x05];
        let act = [0x401050u64, 0x0400_0000, 0x401050, 0].map(u64::to_le_bytes).concat();
        let (_, mut s, scene) = tiny(&[(0, &start), (0x40, reads), (0x50, handler), (0x70, &[0xc3]), (0xa0, &act)]);
        let l = s.lifted(&scene, 0x401040).unwrap();
        let c = s.compare(&l, l.code.as_ref().ok(), 20).unwrap().text();
        assert!(c.starts_with("same as the original in 1 call of the run") && c.contains(" crash"), "{c}")
    }

    #[test]
    fn words_that_a_call_does_not_name_go_with_another_stack() {
        // push rbx; mov rbx, rdi; sub rsp, 10h
        let first: &[u8] = &[0x53, 0x48, 0x89, 0xfb, 0x48, 0x83, 0xec, 0x10];
        // mov qword [rsp], 7; call rbx, which gives it back
        let seven: &[u8] = &[0x48, 0xc7, 0x04, 0x24, 7, 0, 0, 0, 0xff, 0xd3];
        // mov [rsp], rax; call rbx; add rsp, 10h; pop rbx; ret
        let last: &[u8] = &[0x48, 0x89, 0x04, 0x24, 0xff, 0xd3, 0x48, 0x83, 0xc4, 0x10, 0x5b, 0xc3];
        let twice = [first, seven, last].concat();
        // without the 7
        let once = [first, &seven[8..], last].concat();
        // mov edi, 4010a0h; call 401040h, and mov rax, [rsp+8]; ret
        let (start, gives): (&[u8], &[u8]) =
            (&[0xbf, 0xa0, 0x10, 0x40, 0, 0xe8, 0x36, 0, 0, 0], &[0x48, 0x8b, 0x44, 0x24, 8, 0xc3]);
        let parts: [(usize, &[u8]); 5] = [(0, start), (10, EXIT), (0x40, &twice), (0x70, &once), (0xa0, gives)];
        let (_, mut s, scene) = tiny(&parts);
        let [l, other] = [0x401040, 0x401070].map(|at| s.lifted(&scene, at).unwrap());
        let mut wrong = (*l).clone();
        [&mut wrong.raw, &mut wrong.f].into_iter().for_each(|f| *f = Arc::new(Func { at: l.at, ..(*other.f).clone() }));
        let [same, bad] = [&*l, &wrong].map(|l| s.compare(l, None, 0).unwrap().text());
        assert!(l.f.calls.iter().all(|c| c.abi.more && !c.abi.params.iter().any(|p| matches!(p.at, Spot::Stack(_)))));
        assert!(same.starts_with("same as the original in 1 call of the run"), "{same}");
        assert!(bad.contains("call 1 to 0x4010a0 does not get stack+8"), "{bad}")
    }

    #[test]
    fn a_field_that_the_new_code_forgets_is_no_leftover() {
        // mov qword [rsp+at], n
        let word = |at: i8, n: i32| [&[0x48, 0xc7, 0x44, 0x24, at as u8][..], &n.to_le_bytes()].concat();
        // the stack below already holds what the function sets, so its original leaves the same without it
        let start = [&word(-0x20, -1)[..], &word(-0x18, 9), &[0xbf, 5, 0, 0, 0, 0xe8, 0x24, 0, 0, 0], EXIT].concat();
        // sub rsp, 18h; mov [rsp], edi, and four bytes behind it that nothing sets
        let first: &[u8] = &[0x48, 0x83, 0xec, 0x18, 0x89, 0x3c, 0x24];
        // movups xmm0, [rsp]; movups [4010a0h], xmm0; add rsp, 18h; ret
        let last: &[u8] =
            &[0x0f, 0x10, 0x04, 0x24, 0x0f, 0x11, 0x04, 0x25, 0xa0, 0x10, 0x40, 0, 0x48, 0x83, 0xc4, 0x18, 0xc3];
        // only the first of two functions sets the eight bytes after them
        let (whole, forgets) = ([first, &word(8, 9), last].concat(), [first, last].concat());
        let (_, mut s, scene) = tiny(&[(0, &start), (0x40, &whole), (0x70, &forgets), (0xa0, &[0; 16])]);
        let [l, other] = [0x401040, 0x401070].map(|at| s.lifted(&scene, at).unwrap());
        let c = s.compare(&l, l.code.as_ref().ok(), 0).unwrap();
        assert!(c.passed() == 1 && c.text().contains("without words that nothing set before"), "{}", c.text());
        // only the new code forgets them, then the recovered function as well
        let mut wrong = (*l).clone();
        for _ in 0..2 {
            let c = s.compare(&wrong, other.code.as_ref().ok(), 0).unwrap();
            assert!(c.text().starts_with("DIFFERS") && c.text().contains("instead of 0x9"), "{}", c.text());
            [&mut wrong.raw, &mut wrong.f]
                .into_iter()
                .for_each(|f| *f = Arc::new(Func { at: l.at, ..(*other.f).clone() }));
        }
    }

    #[test]
    fn a_number_of_an_unknown_function_is_open() {
        let mut code = vec![0xcc; 0x50];
        let mut put = |at: usize, b: &[u8]| code[at..at + b.len()].copy_from_slice(b);
        // mov eax, 0x401040; call 0x401020; mov eax, 1; xor ebx, ebx; int 80h
        put(0, &[0xb8, 0x40, 0x10, 0x40, 0, 0xe8, 0x16, 0, 0, 0, 0xb8, 1, 0, 0, 0, 0x31, 0xdb, 0xcd, 0x80]);
        // fld1; fld1; call 0x401030; faddp; ret, then jmp eax, then ret
        put(0x20, &[0xd9, 0xe8, 0xd9, 0xe8, 0xe8, 7, 0, 0, 0, 0xde, 0xc1, 0xc3]);
        put(0x30, &[0xff, 0xe0]);
        put(0x40, &[0xc3]);
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"raw": true, "bits": 32, "file": {"name": "tiny"}});
        let mut s = crate::open::open(&e, "s1", &a, code).unwrap().0;
        s.cmd_run(&json!({})).unwrap();
        let tip = s.line.branch(0).tip();
        let scene = s.scene(tip, None).unwrap();
        let state = s.lifted(&scene, 0x401020).unwrap().state();
        assert!(state.starts_with("OPEN at 0x401024") && state.contains("x87"), "{state}")
    }

    #[test]
    fn ways_that_no_call_took_are_named() {
        let mut code = vec![0xcc; 0x50];
        let mut put = |at: usize, b: &[u8]| code[at..at + b.len()].copy_from_slice(b);
        // mov edi, 1; call 0x401020; xor edi, edi; mov eax, 60; syscall
        put(0, &[0xbf, 1, 0, 0, 0, 0xe8, 0x16, 0, 0, 0, 0x31, 0xff, 0xb8, 60, 0, 0, 0, 0x0f, 0x05]);
        // test edi, edi; je over the next two; mov eax, 5; ret; sub rsp, 8; call 0x401040; add rsp, 8; ret
        put(0x20, &[0x85, 0xff, 0x74, 6, 0xb8, 5, 0, 0, 0, 0xc3, 0x48, 0x83, 0xec, 8, 0xe8, 0x0d, 0, 0, 0]);
        put(0x33, &[0x48, 0x83, 0xc4, 8, 0xc3]);
        // mov [rdi], edi; ret
        put(0x40, &[0x89, 0x3f, 0xc3]);
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"raw": true, "bits": 64, "file": {"name": "tiny"}});
        let mut s = crate::open::open(&e, "s1", &a, code).unwrap().0;
        s.cmd_run(&json!({})).unwrap();
        let tip = s.line.branch(0).tip();
        let scene = s.scene(tip, None).unwrap();
        let l = s.lifted(&scene, 0x401020).unwrap();
        for code in [None, l.code.as_ref().ok()] {
            let c = s.compare(&l, code, 0).unwrap();
            let m = c.missed.clone().unwrap();
            assert!(m.blocks.0 > 0 && m.blocks.0 < m.blocks.1 && m.at.len() == 1, "{}", c.text());
            assert!((0x40102a..=0x401037).contains(&m.at[0]), "{}", c.text())
        }
    }

    #[test]
    fn calls_that_were_not_compared_are_counted() {
        let gaps = vec![("it is too long".to_string(), 1), (CRASHES.to_string(), 6)];
        let c = Checked { recorded: 1, runs: 1, random: 43, tried: 50, code: true, gaps, ..Checked::default() };
        let c = Checked { missed: Some(Missed::default()), ..c };
        let left = "6 crash in the original, 1 not usable: it is too long";
        assert_eq!(c.text(), format!("same as the original in 1 call of the run and 43 of 50 random calls, {left}"));
        let c = Checked { missed: Some(Missed { blocks: (2, 9), at: vec![0x1010] }), gaps: vec![], ..c };
        assert!(c.text().ends_with("43 of 50 random calls, 2 of 9 blocks not reached: 0x1010"), "{}", c.text());
        let found = Checked { sought: 3, led: 7, stopped: true, ..c.clone() };
        let start = "43 of 50 random calls and 3 calls that a search found, which reached 7 more blocks, ";
        let end = "2 of 9 blocks not reached: 0x1010, the search for calls ended at its limit";
        assert!(found.text().ends_with(&format!("{start}{end}")), "{}", found.text());
        let (missed, gaps) = (Some(Missed::default()), vec![(CRASHES.into(), 50)]);
        let only = Checked { recorded: 0, random: 0, missed, gaps, ..found };
        assert_eq!(only.text(), "same as the original in 3 calls that a search found, 50 crash in the original");
        assert_eq!((only.passed(), Checked { runs: 0, ..only }.is_only_random()), (3, true));
        let c = Checked { missed: Some(Missed::default()), calls: (12, 3), ..c };
        assert!(
            c.text().ends_with("43 of 50 random calls, 3 of 12 calls in it not followed to the end"),
            "{}",
            c.text()
        )
    }

    #[test]
    fn a_changed_function_is_noticed() {
        let mut f = Func::new(0x1000, 64);
        f.abi = pretend_ssa::abi::Conv::Win64.abi(&[Ty::I64, Ty::I64], Some(Ty::I64));
        let (x, y) = (f.new_param(pretend_ssa::ENTRY, Ty::I64), f.new_param(pretend_ssa::ENTRY, Ty::I64));
        let mut g = f.clone();
        let mut b = pretend_ssa::Build::new(&mut f, pretend_ssa::ENTRY);
        let v = b.bin(Op::Add, x, y);
        f.block_mut(pretend_ssa::ENTRY).end = End::Ret(vec![v]);
        let mut b = pretend_ssa::Build::new(&mut g, pretend_ssa::ENTRY);
        let v = b.bin(Op::Or, x, y);
        g.block_mut(pretend_ssa::ENTRY).end = End::Ret(vec![v]);
        assert!(same_meaning(&f, &f.clone(), &[], 32).is_ok());
        let e = same_meaning(&f, &g, &[], 32).unwrap_err();
        assert!(e.starts_with("rax is 0x") && e.contains(" instead of 0x") && e.contains(" with rcx = 0x"), "{e}");
    }

    #[test]
    fn a_function_may_do_what_it_wants_with_the_home_of_its_arguments() {
        // puts a number on the stack above the return address
        let make = |keeps: RegSet, at: i64, n: u64| {
            let mut f = Func { abi: Abi { keeps, ..Abi::default() }, ..Func::new(0x1000, 64) };
            let mut b = Build::new(&mut f, ENTRY);
            let (to, v) = (b.stack(at), b.con(Ty::I64, n));
            b.store(Mem::FLAT, to, v);
            f.block_mut(ENTRY).end = End::Ret(vec![]);
            f
        };
        let usual = Conv::Win64.keeps();
        let more = [RegSet::default(), RegSet::of(Spot::Vec(1)), RegSet::RARE].map(|x| usual.either(x));
        for (keeps, at, same) in
            more.map(|k| (k, 8, true)).into_iter().chain([(usual, 0x28, false), (Conv::SysV64.keeps(), 8, false)])
        {
            let r = same_meaning(&make(keeps, at, 1), &make(keeps, at, 2), &[], 4);
            assert_eq!(r.is_ok(), same, "{keeps:?} {at:#x} {r:?}")
        }
    }

    /// A function that only defines the lowest byte of its result.
    fn half_defined(at: u64, conv: Conv, params: &[Ty], low: impl Fn(&mut Build, &[Val]) -> Val) -> Func {
        let mut f = Func { abi: conv.abi(params, Some(Ty::I64)), ..Func::new(at, 64) };
        let list: Vec<Val> = params.iter().map(|ty| f.new_param(ENTRY, *ty)).collect();
        let mut b = Build::new(&mut f, ENTRY);
        let any = b.undef(Ty::I64);
        let (high, low) = (b.with(Op::And, any, !0xff), low(&mut b, &list));
        let low = b.with(Op::And, low, 0xff);
        let v = b.bin(Op::Or, high, low);
        f.block_mut(ENTRY).end = End::Ret(vec![v]);
        f
    }

    #[test]
    fn defined_bits_of_a_result_are_compared_beside_undefined_ones() {
        // mov rax, 1122334455667705h; ret
        let old = [0x48, 0xb8, 5, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0xc3];
        let (_e, mut s, scene) = tiny(&[(0, CALLS), (10, EXIT), (0x40, &old)]);
        let l = s.lifted(&scene, 0x401040).unwrap();
        let mut answer = |low: u64, code: Option<u8>| {
            let mut other = (*l).clone();
            let f = Arc::new(half_defined(l.at, Conv::SysV64, &[], |b, _| b.con(Ty::I64, low)));
            (other.raw, other.f) = (f.clone(), f);
            // mov al, N; ret
            let code = code.map(|n| Emitted { bytes: vec![0xb0, n, 0xc3], ..Emitted::default() });
            s.compare(&other, code.as_ref(), 0).unwrap().text()
        };
        for code in [None, Some(5)] {
            let text = answer(5, code);
            assert!(text.starts_with("same as the original in 1 call of the run"), "{text}")
        }
        let text = answer(6, None);
        assert!(text.contains("rax is 0x1122334455667706 instead of 0x1122334455667705 (since the recovery"), "{text}");
        let text = answer(5, Some(6));
        assert!(text.starts_with("DIFFERS") && text.contains("(since the new code)"), "{text}")
    }

    #[test]
    fn versions_have_to_agree_in_the_defined_bits() {
        let first = half_defined(0x1000, Conv::Win64, &[Ty::I64], |_, x| x[0]);
        let next = half_defined(0x1000, Conv::Win64, &[Ty::I64], |b, x| b.with(Op::Add, x[0], 1));
        // the same lowest byte with other bits above it
        let mut other = first.clone();
        let x = other.block(ENTRY).params[0];
        let mut b = Build::new(&mut other, ENTRY);
        let low = b.with(Op::And, x, 0xff);
        let v = b.with(Op::Or, low, 0x1200);
        other.block_mut(ENTRY).end = End::Ret(vec![v]);
        assert_eq!(same_meaning(&first, &other, &[], 32), Ok(()));
        let e = same_meaning(&first, &next, &[], 32).unwrap_err();
        assert!(e.starts_with("rax is 0x"), "{e}")
    }

    #[test]
    fn versions_may_leave_out_what_nobody_reads() {
        let part = |at, ty| Part { at, ty };
        let (reg, vec) = (|n| part(Spot::Reg(n), Ty::I64), |n| part(Spot::Vec(n), Ty::V128));
        // calls a function and returns its result in xmm0, with and without the unread rax and rdx
        let make = |params: Vec<Part>, rets: Vec<Part>, given: usize| {
            let mut f = Func::new(0x1000, 64);
            f.abi = pretend_ssa::Abi { params, rets: vec![vec(0)], ..Default::default() };
            let list: Vec<Val> = f.abi.params.clone().iter().map(|p| f.new_param(pretend_ssa::ENTRY, p.ty)).collect();
            let abi =
                pretend_ssa::Abi { params: f.abi.params[..given].to_vec(), rets: rets.clone(), ..Default::default() };
            let effects = Default::default();
            f.calls.push(Call { to: To::Code(0x2000), abi, args: list[..given].to_vec(), sp: -0x28, effects });
            let mut b = pretend_ssa::Build::new(&mut f, pretend_ssa::ENTRY);
            let c = b.effect(Op::Call(0));
            let v = b.get(c, rets.iter().position(|r| r.at == Spot::Vec(0)).unwrap() as u32, Ty::V128);
            f.block_mut(pretend_ssa::ENTRY).end = End::Ret(vec![v]);
            f
        };
        let whole = make(vec![reg(1), reg(2)], vec![reg(0), vec(0)], 2);
        let short = make(vec![reg(1)], vec![vec(0)], 1);
        assert_eq!(same_meaning(&whole, &short, &[], 32), Ok(()));
        assert!(same_meaning(&short, &whole, &[], 32).unwrap_err().contains("more arguments"));
    }
}
