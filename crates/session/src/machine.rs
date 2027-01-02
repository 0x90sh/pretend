//! Recognizes interpreters from a run: code that moves through data step by step, while that data
//! decides which code comes next.

use crate::names::Own;
use crate::say::some;
use crate::session::{Res, Session};
use crate::timeline::{Moment, Until};
use crate::trail::{Read, Trail, Turn};
use pretend_core::ir::Flow;
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// One instruction of an interpreted program.
#[derive(Clone, Copy, Debug)]
pub struct Step {
    pub at: u64,
    /// Address of its first byte.
    pub code: u64,
    /// The code that carries it out.
    pub to: u64,
}

#[derive(Clone, Debug)]
pub struct Found {
    /// The instruction that reads the data most often, and the one that jumps.
    pub fetch: u64,
    pub jump: u64,
    pub jumps: usize,
    pub code: (u64, u64),
    /// Where the addresses of the handlers are kept, if that is data.
    pub table: Option<(u64, u64)>,
    pub handlers: usize,
    pub steps: Vec<Step>,
}

impl Found {
    pub fn step(&self, at: u64) -> Option<&Step> {
        let i = self.steps.partition_point(|s| s.at <= at);
        i.checked_sub(1).map(|i| &self.steps[i])
    }

    /// Whether it was at work at this moment.
    pub fn runs(&self, at: u64) -> bool {
        const LONGEST: u64 = 2_000;
        self.step(at).is_some_and(|s| at - s.at < LONGEST)
    }
}

const FEWEST_STEPS: usize = 16;
const FEWEST_PLACES: usize = 8;
const FEWEST_WAYS: usize = 4;
const FEWEST_TARGETS: usize = 8;
/// How far apart two instructions of an interpreted program are at most, if nothing jumps.
const NEAR: u64 = 32;
const APART: u64 = 256;
const MOST_TABLE: u64 = 0x1_0000;
/// Every operation of a stretch of this length is looked at.
pub const DENSE: u64 = 6_000_000;
const SAMPLE: u64 = 300_000;
/// Runs up to this length are examined even if nothing hints at an interpreter: some compare their way to the code
/// that carries out an instruction, and have no jump to many places.
pub const SHORT: u64 = 1_500_000;
/// Longer runs are not examined unless asked for.
const MOST_HINTED: u64 = 100_000_000;

/// The reads that led to a jump, with their distance from it.
fn sources(t: &Trail, label: u32) -> Vec<(Read, u32)> {
    let (mut v, mut l) = (vec![], label);
    for deep in 0..5 {
        v.extend(t.reads(l).map(|r| (r, deep)));
        l = t.via(l);
        if l <= 1 {
            break;
        }
    }
    v
}

/// Jumps to addresses from data are the strongest evidence. An interpreter that compares its data
/// with one number after another has none.
pub fn recognize(t: &Trail) -> Vec<Found> {
    let found = search(t, true);
    if found.is_empty() {
        search(t, false)
    } else {
        found
    }
}

fn search(t: &Trail, free: bool) -> Vec<Found> {
    let turns: Vec<(&Turn, Vec<(Read, u32)>)> =
        t.turns.iter().filter(|x| x.free || !free).map(|x| (x, sources(t, x.label))).collect();
    let mut sites: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    for (r, _) in turns.iter().flat_map(|x| &x.1) {
        sites.entry(r.pc).or_default().insert(r.at);
    }
    // the data that one instruction reads forms ranges, and ranges of several instructions that
    // overlap belong together
    let mut ranges: Vec<(u64, u64)> = vec![];
    for all in sites.values() {
        let mut own: Vec<(u64, u64)> = vec![];
        for a in all {
            match own.last_mut() {
                Some(r) if a - r.1 <= APART => r.1 = *a,
                _ => own.push((*a, *a)),
            }
        }
        ranges.extend(own)
    }
    ranges.sort_unstable();
    let ranges = ranges.into_iter().fold(vec![], |mut l: Vec<(u64, u64)>, r| {
        match l.last_mut() {
            Some(x) if r.0 <= x.1 => x.1 = x.1.max(r.1),
            _ => l.push(r),
        }
        l
    });
    // a protected program has many ranges and many jumps, and few of the jumps concern one range
    let mut of: Vec<Vec<usize>> = vec![vec![]; ranges.len()];
    for (i, (_, from)) in turns.iter().enumerate() {
        for (r, _) in from {
            let list = &mut of[ranges.partition_point(|x| x.1 < r.at)];
            if list.last() != Some(&i) {
                list.push(i)
            }
        }
    }
    let one = |(range, list): ((u64, u64), Vec<usize>)| {
        let turns: Vec<_> = list.into_iter().map(|i| &turns[i]).collect();
        reads(t, &turns, range, free)
    };
    let mut all: Vec<Found> = ranges.into_iter().zip(of).filter_map(one).collect();
    all.sort_by_key(|f| std::cmp::Reverse(f.steps.len()));
    all.truncate(8);
    all
}

/// Tries one range of data as the program of an interpreter, with the jumps that depend on it.
fn reads(t: &Trail, turns: &[&(&Turn, Vec<(Read, u32)>)], range: (u64, u64), free: bool) -> Option<Found> {
    let mut steps: Vec<Step> = vec![];
    let mut seen: HashSet<u64> = HashSet::new();
    let mut fetches: BTreeMap<u64, usize> = BTreeMap::new();
    let mut jumps: BTreeMap<u64, usize> = BTreeMap::new();
    let mut last: Option<u64> = None;
    let mut sizes: BTreeSet<u64> = BTreeSet::new();
    let mut targets: BTreeSet<u64> = BTreeSet::new();
    let inside = |from: &[(Read, u32)]| from.iter().find(|r| r.0.at >= range.0 && r.0.at <= range.1).map(|r| r.0);
    // operands lead to comparisons as well, but one instruction reads what the interpreter compares
    let mut main = None;
    if !free {
        let mut count: BTreeMap<u64, usize> = BTreeMap::new();
        turns.iter().filter_map(|x| inside(&x.1)).for_each(|r| *count.entry(r.pc).or_default() += 1);
        main = count.into_iter().max_by_key(|c| c.1).map(|c| c.0)
    }
    for (x, from) in turns.iter().copied() {
        let Some(r) = inside(from).filter(|r| main.is_none_or(|m| m == r.pc)) else { continue };
        *jumps.entry(x.pc).or_default() += 1;
        targets.extend(from.iter().filter(|r| r.1 == 0 && (r.0.at < range.0 || r.0.at > range.1)).map(|r| r.0.at));
        if last == Some(r.at) && seen.insert(x.pc) {
            // several questions about the same byte are one step
            steps.last_mut()?.to = x.to;
            continue;
        }
        seen.clear();
        seen.insert(x.pc);
        last = Some(r.at);
        *fetches.entry(r.pc).or_default() += 1;
        sizes.insert(r.len as u64);
        steps.push(Step { at: x.at, code: r.at, to: x.to })
    }
    let places: BTreeSet<u64> = steps.iter().map(|s| s.code).collect();
    let ways: BTreeSet<u64> = steps.iter().map(|s| s.to).collect();
    if steps.len() < FEWEST_STEPS || places.len() < FEWEST_PLACES || ways.len() < FEWEST_WAYS {
        return None;
    }
    // it goes on step by step in one direction for a while, which a table of targets does not
    let moves: Vec<i64> = steps.windows(2).map(|p| p[1].code.wrapping_sub(p[0].code) as i64).collect();
    let small = |d: &i64| *d != 0 && d.unsigned_abs() <= NEAR;
    let pairs = moves.windows(2).filter(|p| small(&p[0]) && small(&p[1]));
    let (same, other): (Vec<_>, Vec<_>) = pairs.partition(|p| (p[0] > 0) == (p[1] > 0));
    if moves.iter().filter(|d| small(d)).count() * 5 < steps.len() * 2 || other.len() * 3 > same.len() {
        return None;
    }
    // The runtime goes through tables of addresses, such as constructors or open files. Nothing decides what comes next
    // there: it never goes back to an entry, and almost every one leads to other code, or most to the same.
    let in_turn = |n: &u64| *n >= 4 && moves.iter().all(|d| *d >= 0 && *d as u64 % n == 0);
    if sizes.len() == 1 && sizes.iter().all(in_turn) {
        let same = ways.iter().map(|w| steps.iter().filter(|s| s.to == *w).count()).max().unwrap_or(0);
        if ways.len() * 8 >= steps.len() * 7 || same * 4 >= steps.len() * 3 {
            return None;
        }
    }
    // a comparison with every byte is a search, not an interpreter
    if !free && (ways.len() < 6 || steps.len() / ways.len() < 2) {
        return None;
    }
    let most = |l: &BTreeMap<u64, usize>| l.iter().max_by_key(|x| (x.1, std::cmp::Reverse(x.0))).map_or(0, |x| *x.0);
    let mut code = (*places.first()?, *places.last()?);
    let constant = |a: u64| t.constants.get(&(a >> 12)).is_some_and(|p| p[a as usize >> 6 & 63] >> (a & 63) & 1 == 1);
    // operands follow the last instruction
    for _ in 0..16 {
        if !constant(code.1 + 1) {
            break;
        }
        code.1 += 1
    }
    let table = targets.first().zip(targets.last()).map(|(a, b)| (*a, b + 8)).filter(|t| t.1 - t.0 <= MOST_TABLE);
    let (fetch, jump) = (most(&fetches), most(&jumps));
    Some(Found { fetch, jump, jumps: jumps.len(), code, table, handlers: ways.len(), steps })
}

impl Session {
    fn trail(&mut self, from: Moment, to: Moment, asks: Vec<u64>) -> Res<(Trail, Moment)> {
        self.goto(from)?;
        let own = self.names.own(&mut self.m);
        let mut t = Trail::new(own, asks);
        let end = self.follow_own(from, to, &mut t)?;
        if end.at < to.at {
            self.cut_off(end, to)
        }
        Ok((t, end))
    }

    /// Leaves out functions that read a text step by step, such as the format of `printf`.
    pub fn without_texts(&mut self, mut found: Vec<Found>) -> Vec<Found> {
        found.retain(|f| {
            let mut b = vec![0; (f.code.1 - f.code.0 + 1).min(4096) as usize];
            let n = self.m.cpu.peek(f.code.0, &mut b);
            let b: Vec<u8> = b[..n].iter().copied().filter(|c| *c != 0).collect();
            b.iter().filter(|c| matches!(c, 9 | 10 | 13 | 32..=126)).count() * 10 < b.len() * 9
        });
        found
    }

    /// Where the constants came from that instructions at these moments used.
    pub fn constants_from(&mut self, from: Moment, to: Moment, asks: Vec<u64>) -> Res<Trail> {
        Ok(self.trail(from, to, asks)?.0)
    }

    /// Places that look like the dispatcher of an interpreter, from the code that the processor has
    /// kept: a jump to many targets, or many jumps inside of the program itself.
    fn crossroads(&mut self, own: &Own) -> Vec<u64> {
        let all = self.m.cpu.code.crossroads();
        let all = all.into_iter().filter(|x| own.has(x.0));
        let (mut one, mut many) = (vec![], vec![]);
        for (pc, flow, ways) in all {
            let inside = ways.iter().filter(|w| own.has(**w)).count();
            if inside >= FEWEST_TARGETS {
                one.push((inside, pc))
            }
            if flow == Flow::Jump && inside > 0 {
                many.push((inside, pc))
            }
        }
        if one.is_empty() && many.len() >= FEWEST_TARGETS {
            one = many
        }
        one.sort_unstable_by_key(|x| (std::cmp::Reverse(x.0), x.1));
        one.into_iter().map(|x| x.1).collect()
    }

    /// Whether the code that ran looks like that of an interpreter. This costs nothing.
    pub fn may_interpret(&mut self) -> bool {
        let own = self.names.own(&mut self.m);
        !self.crossroads(&own).is_empty()
    }

    /// Where an interpreter fetches its instructions, if one is at work soon after a moment. Every run
    /// pays for this, so that only a short stretch is examined.
    pub fn glimpse(&mut self, from: Moment, to: Moment) -> Option<u64> {
        const SOON: u64 = 5_000_000;
        const STRETCH: u64 = 100_000;
        self.goto(to).ok()?;
        let own = self.names.own(&mut self.m);
        for place in self.crossroads(&own).into_iter().take(2) {
            let count = Some(to.at.min(from.at + SOON));
            let until = Until { addrs: HashSet::from([place]), count, ..Default::default() };
            let Ok(Some(m)) = self.search(from, &until) else { continue };
            let end = Moment { at: (m.at + STRETCH).min(to.at), ..to };
            let Ok((t, _)) = self.aside(|s| s.trail(m, end, vec![])) else { continue };
            if let Some(at) = self.without_texts(recognize(&t)).first().map(|f| f.fetch) {
                // printf also goes from character to character
                self.recognize().ok()?;
                return self.names.own(&mut self.m).has(at).then_some(at);
            }
        }
        None
    }

    /// One line about an interpreter, if the program contains one. `short` stretches are examined
    /// even if nothing hints at one.
    pub fn machine_line(&mut self, from: Moment, to: Moment, short: u64) -> Option<String> {
        let length = to.at.checked_sub(from.at)?;
        self.goto(to).ok()?;
        if length > short && !(self.may_interpret() && length <= MOST_HINTED) {
            return None;
        }
        let (found, _) = self.aside(|s| s.machines(from, to)).ok()?;
        let m = found.first()?;
        let more = if found.len() > 1 { format!(", and {} more", found.len() - 1) } else { String::new() };
        Some(format!(
            "interpreter: {} runs byte code at {:#x}, {}{more}. pretend trace {} machine lists them",
            self.show_addr(m.fetch),
            m.code.0,
            some(m.steps.len() as u64, "instruction"),
            self.id
        ))
    }

    /// The interpreters that ran in this stretch, and the parts of it that were looked at.
    pub fn machines(&mut self, from: Moment, to: Moment) -> Res<(Vec<Found>, Vec<(u64, u64)>)> {
        if to.at - from.at <= DENSE {
            let (t, end) = self.trail(from, to, vec![])?;
            return Ok((self.without_texts(recognize(&t)), vec![(from.at, end.at)]));
        }
        self.goto(to)?;
        let own = self.names.own(&mut self.m);
        let mut starts: Vec<u64> = vec![];
        for place in self.crossroads(&own).into_iter().take(2) {
            let until = Until { addrs: HashSet::from([place]), ..Default::default() };
            if let Some(m) = self.search(from, &until)? {
                starts.push(m.at.saturating_sub(20_000).max(from.at))
            }
        }
        let whole = !starts.is_empty();
        let far = (to.at - from.at) / 8;
        starts.extend((0..8).map(|i| from.at + i * far));
        let mut seen = vec![];
        for (i, at) in starts.into_iter().enumerate() {
            let long = if whole && i < 2 { DENSE } else { SAMPLE };
            let part = Moment { at, ..to };
            let (t, end) = self.trail(part, Moment { at: (at + long).min(to.at), ..to }, vec![])?;
            seen.push((at, end.at));
            let mut found = self.without_texts(recognize(&t));
            if let (Some(f), true) = (found.first(), long == SAMPLE) {
                // the sample began in the middle of it, or stopped there
                let begin = f.steps[0].at.saturating_sub(DENSE / 2).max(from.at);
                let (t, end) =
                    self.trail(Moment { at: begin, ..to }, Moment { at: (begin + DENSE).min(to.at), ..to }, vec![])?;
                seen.push((begin, end.at));
                found = self.without_texts(recognize(&t))
            }
            if !found.is_empty() {
                return Ok((found, seen));
            }
        }
        Ok((vec![], seen))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_interpreter_among_many_other_tables() {
        // 40 instructions with 8 handlers, and between them jumps that each read a table of their own
        const OTHER: u64 = 200_000;
        let (mut list, mut at) = (vec![], 0);
        let mut turn = |data: u64, pc: u64, to: u64| {
            at += 10;
            list.push((at, pc, to, data))
        };
        for i in 0..OTHER {
            if i % (OTHER / 40) == 0 {
                let k = i / (OTHER / 40);
                turn(0x40_0000 + 2 * k, 0x1000, 0x2000 + 0x10 * (k * 5 % 8))
            }
            turn(0x100_0000 + 0x1000 * i, 0x5000 + 8 * (i % 500), 0x9000)
        }
        let begin = std::time::Instant::now();
        let found = recognize(&Trail::of_jumps(&list, 1));
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].code, found[0].steps.len(), found[0].handlers), ((0x40_0000, 0x40_004e), 40, 8));
        // looking at every jump for every table takes minutes
        assert!(begin.elapsed().as_secs() < 20)
    }

    #[test]
    fn a_table_of_functions_that_are_called_in_turn_is_no_program() {
        let trail = |len: u64, way: &dyn Fn(u64) -> u64, place: &dyn Fn(u64) -> u64| {
            let all = (0..80).map(|i| (10 * i, 0x1000, 0x2000 + 0x10 * way(i), 0x40_0000 + len * place(i)));
            recognize(&Trail::of_jumps(&all.collect::<Vec<_>>(), len as u8)).len()
        };
        // empty entries are left out, and a few functions can be the same
        assert_eq!(trail(8, &|i| i, &|i| i), 0);
        assert_eq!(trail(4, &|i| i.max(5), &|i| i + i / 20), 0);
        // most entries of a table of open files are not used, and one that is raises several questions
        assert_eq!(trail(4, &|i| if i % 10 == 0 { i } else { 1 }, &|i| i.max(6)), 0);
        // addresses of handlers as a program use some of them again, or go back
        assert_eq!(trail(8, &|i| i * 5 % 13, &|i| i), 1);
        assert_eq!(trail(8, &|i| i % 20, &|i| i % 20), 1);
        // and bytes are no addresses
        assert_eq!(trail(1, &|i| i, &|i| i), 1)
    }
}
