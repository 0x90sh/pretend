//! The list of recognized functions of a session: when it is made, which code belongs to the
//! runtime of the compiler, and how it is shown.

use crate::bodies::{self, Code};
use crate::lab::Lab;
use crate::names::{self, Module, Names};
use crate::recognize::{self, Finder, Found, Sure};
use crate::say::{count, some, Reply};
use crate::services::Services;
use crate::session::{Res, Session};
use crate::timeline::Moment;
use iced_x86::{Decoder, FlowControl};
use pretend_core::mem::{PAGE, X};
use pretend_os::event::What;
use pretend_os::pe::Pe;
use pretend_os::{Machine, Os};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

/// Instructions spent on test calls in one session, about two seconds.
const MOST: u64 = 250_000_000;
const MOST_SERVICES: u64 = 150_000_000;
/// Instructions for functions in the virtual machine of a protector.
const MOST_PROTECTED: u64 = 600_000_000;
const MOST_OTHERS: u64 = 80_000_000;
const MOST_LOOSE: u64 = 16 << 20;
const LONGEST: u64 = 1 << 20;

#[derive(Default, Clone)]
pub struct List {
    pub by_at: BTreeMap<u64, Found>,
    by_name: HashMap<String, u64>,
    /// Code of the runtime inside of the program, sorted.
    pub runtime: Vec<(u64, u64)>,
    /// Functions of the program itself without a name, with their size.
    pub own: Vec<(u64, u64)>,
    pub untested: u64,
    /// Functions that a protector moved into its virtual machine, and where that is.
    pub protected: Vec<u64>,
    pub guarded: Vec<(u64, u64)>,
}

fn within(v: &[(u64, u64)], a: u64) -> bool {
    let i = v.partition_point(|r| r.0 <= a);
    i > 0 && a < v[i - 1].1
}

impl List {
    pub fn is_empty(&self) -> bool {
        self.by_at.is_empty() && self.runtime.is_empty() && self.protected.is_empty()
    }

    fn add(&mut self, l: List) {
        self.by_at.extend(l.by_at);
        self.runtime.extend(l.runtime);
        self.own.extend(l.own);
        self.protected.extend(l.protected);
        self.guarded.extend(l.guarded);
        self.guarded.sort();
        self.untested += l.untested
    }

    fn number(&mut self) {
        recognize::numbered(&mut self.by_at, |n| n == "main" || n == "entry");
        self.by_name = self.by_at.values().filter(|f| f.is_name()).map(|f| (f.name.clone(), f.at)).collect()
    }

    pub fn closed(&self) -> HashSet<u64> {
        self.by_at.values().filter(|f| f.is_name()).map(|f| f.at).collect()
    }

    pub fn checks(&self) -> HashSet<u64> {
        let is = |f: &&Found| matches!(&f.bare[..], "__security_check_cookie" | "__chkstk");
        self.by_at.values().filter(is).map(|f| f.at).collect()
    }

    /// The function around an address, unless other code is there at this moment.
    pub fn around(&self, m: &Machine, at: u64) -> Option<&Found> {
        let f = self.by_at.range(..=at).next_back()?.1;
        if !f.is_name() {
            return None;
        }
        let mut b = [0; 16];
        let n = f.head.len().min(16);
        (at < f.end && m.cpu.peek(f.at, &mut b[..n]) == n && b[..n] == f.head[..n]).then_some(f)
    }

    pub fn find(&self, name: &str, within: impl Fn(u64) -> bool) -> Option<u64> {
        self.by_name.get(name).copied().filter(|a| within(*a)).or_else(|| {
            let same = |f: &&Found| {
                f.is_name() && f.bare.trim_start_matches('_') == name.trim_start_matches('_') && within(f.at)
            };
            self.by_at.values().find(same).map(|f| f.at)
        })
    }
}

impl Found {
    pub fn why(&self) -> String {
        let calls = some(self.calls as u64, "test call");
        let plus = if self.what.is_empty() { String::new() } else { format!(". {}", capital(&self.what)) };
        match self.sure {
            Sure::Behaves if self.library => {
                format!("behaves like {} in {calls}{plus}", self.bare.trim_start_matches('_'))
            }
            Sure::Behaves => format!("{}, right in {calls}", self.what),
            _ => self.what.clone(),
        }
    }
}

fn capital(s: &str) -> String {
    let mut c = s.chars();
    c.next().map_or(String::new(), |f| f.to_uppercase().chain(c).collect())
}

/// How far the program has unpacked itself, and whether its main function is known.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Ripe {
    base: u64,
    pages: usize,
    files: usize,
    main: bool,
    begun: bool,
}

impl Session {
    /// Recognizes functions once enough of the program ran, and again when new code appeared.
    pub fn recognize(&mut self) -> Res<()> {
        let tip = self.line.branch(self.cur.branch).tip();
        if self.named_at.is_some_and(|m| tip.at <= m.at || tip == m)
            || !matches!(self.m.sys.os, Os::Windows(_) | Os::Linux(_))
        {
            return Ok(());
        }
        let back = self.here_now();
        self.named_at = Some(tip);
        let done = self.aside(|s| s.recognize_at(tip));
        self.brake.check()?;
        self.goto(back)?;
        done
    }

    fn recognize_at(&mut self, tip: Moment) -> Res<()> {
        let first = self.main_at(tip.branch).ok().flatten();
        self.brake.check()?;
        self.goto_in(self.program(), tip)?;
        let mods = self.modules();
        let Some(x) = mods.first() else { return Ok(()) };
        let log = &self.m.sys.log;
        let pages = log.iter().filter_map(|e| if let What::OwnCode { page } = e.what { Some(page) } else { None });
        let pages: BTreeSet<u64> = pages.map(|p| p & !(PAGE - 1)).collect();
        let ripe =
            Ripe { base: x.base, pages: pages.len(), files: mods.len(), main: first.is_some(), begun: tip.at > 0 };
        if self.ripe == Some(ripe) || self.names.is_managed() {
            return Ok(());
        }
        self.ripe = Some(ripe);
        let mut loose = vec![];
        let mut room = MOST_LOOSE;
        for g in self.m.cpu.mem.regions().filter(|g| g.prot & X != 0) {
            let inside = mods.iter().any(|x| g.start < x.base.saturating_add(x.size) && x.base < g.end);
            let n = g.end - g.start;
            if !inside && n <= room && pages.range(g.start..g.end).next().is_some() {
                room -= n;
                loose.push((g.start, g.end))
            }
        }
        let mut all = self.scan(x, &loose, first, MOST)?;
        for (x, _) in mods.iter().zip(names::came_along(&mods)).skip(1).take(8).filter(|x| x.1) {
            self.goto_in(self.program(), tip)?;
            all.add(self.scan(x, &[], None, MOST_OTHERS)?)
        }
        all.number();
        self.names.found = Arc::new(all);
        // the calls in them have no names yet
        self.surveys.clear();
        Ok(())
    }

    /// Where code of a module begins that is its own for sure: the main function, or else what others
    /// call, which are its exports and the routines of a driver, or else the entry point of the file.
    pub fn own_starts(&mut self, x: &Module, main: Option<u64>) -> Vec<u64> {
        let kernel = x.base >> 63 != 0;
        if let Some(m) = main.filter(|_| !kernel) {
            return vec![m];
        }
        let packer: Vec<(u64, u64)> =
            self.m.images.iter().filter(|i| i.file == x.file).flat_map(|i| i.packer.iter().copied()).collect();
        let named = self.names.functions(&mut self.m, x).into_iter().filter(|f| f.1 != "entry" && f.1 != "main");
        let mut v: Vec<u64> = named.map(|f| f.0).collect();
        v.extend(names::driver_routines(&self.m, x.base));
        let code = |m: &Machine, a: u64| m.cpu.mem.prot(a).is_some_and(|p| p & X != 0);
        v.retain(|a| x.has(*a) && code(&self.m, *a) && !within(&packer, *a));
        if v.is_empty() || kernel {
            let entry = self.names.start_of(&mut self.m, x).filter(|a| !within(&packer, *a));
            v.extend(entry);
            // the entry point of a driver only sets up a cookie and goes on in another section
            v.extend(entry.and_then(|a| self.goes_on(x, a)))
        }
        v
    }

    /// Where a function of ordinary code goes with the jump that is its last instruction.
    fn goes_on(&mut self, x: &Module, at: u64) -> Option<u64> {
        let bits = self.names.bits(&mut self.m);
        let known = self.names.walker(&mut self.m).functions(x.base);
        let end = known.into_iter().find(|f| f.0 == at)?.1;
        let code = self.code_of(at, end)?;
        let i = Decoder::with_ip(bits, &code, at, 0).into_iter().last()?;
        let to = Some(i.near_branch_target()).filter(|_| i.flow_control() == FlowControl::UnconditionalBranch)?;
        (x.has(to) && self.is_whole(at, end, bits)).then_some(to)
    }

    /// Whether a section that functions of other sections go to hides them. Programs and drivers have
    /// several sections with ordinary code that call each other.
    fn is_protector(&mut self, g: (u64, u64), code: &Code, known: &BTreeMap<u64, u64>, bits: u32) -> bool {
        let there = |a: u64| a >= g.0 && a < g.1;
        let leads = |b: &bodies::Body| b.signs & bodies::HIDDEN != 0 && b.calls.iter().any(|c| there(*c));
        let list: Vec<u64> = code.bodies.iter().filter(|b| !there(*b.0) && leads(b.1)).map(|b| *b.0).collect();
        if list.iter().all(|a| known.get(a).is_some_and(|end| self.is_whole(*a, *end, bits))) {
            return false;
        }
        !code.is_ordinary(g, bits) || list.iter().any(|a| code.left(*a, known.get(a).copied(), bits).is_some())
    }

    /// Whether the body of a function, whose end is known, is ordinary code up to its last byte.
    pub(crate) fn is_whole(&mut self, at: u64, end: u64, bits: u32) -> bool {
        // the next function begins at a round address
        self.code_of(at, end).is_some_and(|b| end - at <= b.len() as u64 + 15 && bodies::is_whole(&b, at, bits))
    }

    /// The code of a function without the filler behind it, from the file if its memory is gone.
    pub(crate) fn code_of(&mut self, at: u64, end: u64) -> Option<Vec<u8>> {
        let mut b = vec![0; end.checked_sub(at).filter(|n| *n <= LONGEST)? as usize];
        if self.m.cpu.peek(at, &mut b) < b.len() {
            let x = self.modules().into_iter().find(|x| x.has(at))?;
            let file = Names::bytes_of(&mut self.m, &x)?;
            let pe = Pe::read(&file).ok()?;
            let there = pe.slice(&file, u32::try_from(at - x.base).ok()?);
            b = there.get(..b.len())?.to_vec()
        }
        let filler = b.iter().rev().take_while(|c| matches!(c, 0xcc | 0x90)).count();
        b.truncate(b.len() - filler);
        Some(b)
    }

    /// Recognizes the functions of one file of the system, which is only done on request.
    pub fn recognize_in(&mut self, name: &str) -> Res<()> {
        let mods = self.modules();
        let Some(x) = mods.iter().find(|x| names::same_module(name, &x.name)) else { return Ok(()) };
        if names::came_along(&mods).iter().zip(&mods).any(|(own, y)| *own && y.base == x.base)
            || !self.asked_names.insert(x.base)
        {
            return Ok(());
        }
        let back = self.here_now();
        let more = self.scan(x, &[], None, MOST)?;
        self.goto(back)?;
        let mut all = List::clone(&self.names.found);
        all.add(more);
        all.number();
        self.names.found = Arc::new(all);
        // the calls in them have no names yet
        self.surveys.clear();
        Ok(())
    }

    /// Tests the functions of a module that have no name, at the current moment.
    fn scan(&mut self, x: &Module, loose: &[(u64, u64)], first: Option<(Moment, u64)>, most: u64) -> Res<List> {
        let main = first.map(|m| m.1);
        let bits = self.names.bits(&mut self.m);
        let regs = match self.front() {
            Some(r) => r,
            None if self.m.cpu.regs.bits == bits => self.m.cpu.regs.clone(),
            None => return Ok(List::default()),
        };
        let known: BTreeMap<u64, u64> = self.names.walker(&mut self.m).functions(x.base).into_iter().collect();
        let entry = self.names.start_of(&mut self.m, x);
        let named = self.names.functions(&mut self.m, x).into_iter().filter(|f| f.1 != "entry" && f.1 != "main");
        let had: BTreeSet<u64> = named.map(|f| f.0).collect();
        // a program with symbols has nothing to recognize
        if known.keys().filter(|a| had.contains(*a)).count() * 2 > known.len().max(20) {
            return Ok(List::default());
        }
        let mut ranges = vec![(x.base, x.base.saturating_add(x.size))];
        ranges.extend(loose);
        let more: Vec<u64> = main.into_iter().chain(entry).chain(had.iter().copied()).collect();
        let code = Code::read(&mut self.m.cpu, bits, &ranges, known.clone(), &more);
        self.brake.check()?;
        let compiled = self.m.cpu.code.jit.is_some();
        let start = self.m.snap();
        let Some(lab) = Lab::new(&start, regs, compiled, &self.brake) else { return Ok(List::default()) };
        let windows = matches!(self.m.sys.os, Os::Windows(_));
        let mut f = Finder::new(lab, &code, windows, bits as u8 / 8);
        let mut list = recognize::order(&code, |a| had.contains(&a) || Some(a) == main || Some(a) == entry);
        let own = self.own_starts(x, main);
        let mut guarded = code.guarded();
        // hidden code also goes back to the program
        guarded.retain(|g| !own.iter().any(|a| within(&[*g], *a)) && self.is_protector(*g, &code, &known, bits));
        list.retain(|a| !within(&guarded, *a));
        let hidden = |a: &u64| {
            let b = code.bodies.get(a).filter(|b| b.signs & bodies::HIDDEN != 0);
            b.is_some_and(|b| b.calls.iter().any(|c| within(&guarded, *c)))
        };
        // code in a virtual machine is much slower and must not use up the time of the others
        let (slow, plain): (Vec<u64>, Vec<u64>) = list.iter().copied().partition(|a| hidden(a));
        let protected = code.bodies.keys().copied().filter(|a| hidden(a) && !within(&guarded, *a)).collect();
        let mut untested = 0;
        let most = [(plain, most), (slow, most.saturating_add(MOST_PROTECTED))];
        for (list, most) in most {
            for a in list {
                match recognize::spent(&f.lab, &self.brake, most) {
                    true => untested += 1,
                    false => f.test(a),
                }
            }
        }
        f.trios();
        f.with_keys();
        if let Some((first, main)) = first {
            self.goto(first)?;
            let start = self.m.snap();
            let regs = self.m.cpu.regs.clone();
            let lab = Lab::new(&start, regs, compiled, &self.brake).filter(|_| self.m.cpu.regs.bits == bits);
            if let Some(lab) = lab {
                let near = recognize::reached(&code, main, 400, |a| f.found.contains_key(&a) || had.contains(&a));
                let mut s = Services::new(lab, &code, windows, bits as usize / 8, self.m.cpu.regs.arch);
                let brake = self.brake.clone();
                s.run(&near, &mut |l| recognize::spent(l, &brake, MOST_SERVICES));
                s.told.iter().for_each(|t| f.add(t))
            }
        }
        f.suspects();
        self.brake.check()?;
        let mut found = std::mem::take(&mut f.found);
        let runtime =
            main.zip(entry).map_or(vec![], |(main, entry)| runtime(&code, ranges[0], &guarded, main, entry, &found));
        let own = list
            .iter()
            .filter(|a| first.is_some() && !within(&runtime, **a) && !found.get(a).is_some_and(|f| f.is_name()));
        let own: BTreeSet<u64> = own.copied().collect();
        // the closest to main first
        let near = main.map_or(vec![], |m| recognize::reached(&code, m, 2000, |a| !own.contains(&a)));
        let rest = own.iter().filter(|a| !near.contains(a));
        let own: Vec<(u64, u64)> = near.iter().chain(rest).map(|a| (*a, code.end_of(*a) - a)).collect();
        found.retain(|a, f| f.is_name() || !within(&runtime, *a));
        Ok(List { by_at: found, runtime, own, untested, protected, guarded, ..List::default() })
    }

    /// The lines about recognized functions in the list of names.
    pub fn found_lines(&mut self, part: &str, r: &mut Reply) {
        let l = self.names.found.clone();
        for f in l.by_at.values().filter(|f| !f.is_name() && f.bare.contains(part)) {
            r.line(format!("{:#x}  {:<20} {}", f.at, f.bare, f.what));
        }
        if part.is_empty() && !l.is_empty() {
            r.put("own", serde_json::json!(l.own)).put("runtime", serde_json::json!(l.runtime));
        }
        if part.is_empty() && !l.own.is_empty() {
            let line: Vec<String> = l.own.iter().take(24).map(|(a, n)| format!("{a:#x} ({n})")).collect();
            r.line(format!(
                "{} without a name, in the program or in libraries linked into it. With sizes, the closest to main first: {}{}",
                some(l.own.len() as u64, "function"),
                line.join("  "),
                if l.own.len() > 24 { "  ..." } else { "" }
            ));
        }
        if part.is_empty() && !l.protected.is_empty() {
            let names: Vec<String> = l.protected.iter().take(24).map(|a| self.show_addr(*a)).collect();
            r.put("protected", serde_json::json!(l.protected));
            r.line(format!(
                "{} with a body in the code of a protector. Their arguments and results are still readable: {}{}",
                some(l.protected.len() as u64, "function"),
                names.join(", "),
                if l.protected.len() > 24 { ", ..." } else { "" }
            ));
        }
        if part.is_empty() && !l.runtime.is_empty() {
            let n: u64 = l.runtime.iter().map(|x| x.1 - x.0).sum();
            r.line(format!("{} bytes of code belong to the runtime of the compiler", count(n)));
        }
        if l.untested > 0 {
            r.gaps.push(format!(
                "{} that are called less often, they were not tested for what they do",
                some(l.untested, "function")
            ))
        }
    }
}

/// Code of the runtime inside of the program. Linkers place it behind the functions of the program,
/// and it is reached from the start-up code or from functions of the C library. Without a clear
/// border, and for functions that the program itself reaches, it counts as code of the program.
fn runtime(
    code: &Code,
    (from, to): (u64, u64),
    guarded: &[(u64, u64)],
    main: u64,
    entry: u64,
    found: &BTreeMap<u64, Found>,
) -> Vec<(u64, u64)> {
    let mut who: BTreeMap<u64, bool> = BTreeMap::new();
    let mut spread = |mut list: Vec<u64>, runtime: bool, stop: &dyn Fn(u64) -> bool| {
        while let Some(a) = list.pop() {
            if who.contains_key(&a) || stop(a) || !code.bodies.contains_key(&a) {
                continue;
            }
            who.insert(a, runtime);
            list.extend(&code.bodies[&a].calls)
        }
    };
    let library = |a: u64| found.get(&a).is_some_and(|f| f.library && f.is_name());
    let ours = |a: u64| a == main || found.get(&a).is_some_and(|f| !f.library && f.is_name());
    spread(found.values().filter(|f| library(f.at)).map(|f| f.at).collect(), true, &ours);
    spread(vec![main], false, &|_| false);
    spread(vec![entry], true, &ours);
    // what the program only reaches with a jump to a function close by belongs to it, wherever it is
    let mut jumped: BTreeSet<u64> = BTreeSet::new();
    let own = who.iter().filter(|w| !w.1).filter_map(|w| code.bodies.get(w.0));
    let mut list: Vec<u64> = own.flat_map(|b| b.jumps.iter().copied()).collect();
    while let Some(a) = list.pop() {
        let Some(b) = code.bodies.get(&a).filter(|_| !who.contains_key(&a)) else { continue };
        if jumped.insert(a) {
            list.extend(b.calls.iter().chain(&b.jumps))
        }
    }

    let all: Vec<u64> = code.bodies.range(from..to).map(|b| *b.0).filter(|a| !within(guarded, *a)).collect();
    let known: Vec<Option<bool>> = all.iter().map(|a| who.get(a).copied()).collect();
    let count = |v: &[Option<bool>], what: bool| v.iter().filter(|w| **w == Some(what)).count();
    let mut score = count(&known, true) as i64 - count(&known, false) as i64;
    let mut border = (score, 0);
    for (i, w) in known.iter().enumerate() {
        score += w.map_or(0, |w| if w { -2 } else { 2 });
        border = border.max((score, i + 1))
    }
    let (before, behind) = known.split_at(border.1);
    let clear = count(behind, true) >= 40
        && count(behind, true) >= count(behind, false) * 3
        && count(before, false) > count(before, true)
        && all.get(border.1).is_some_and(|b| main < *b);
    if !clear {
        return vec![];
    }
    // functions that only pointers lead to belong to their neighbors on both sides
    let (mut last, mut left) = (None, vec![]);
    for w in behind {
        last = w.or(last);
        left.push(last)
    }
    let (mut next, mut v) = (None, vec![]);
    for (i, w) in behind.iter().enumerate().rev() {
        next = w.or(next);
        let a = all[border.1 + i];
        if (left[i], next) == (Some(true), Some(true)) && !jumped.contains(&a) {
            v.push((a, code.end_of(a)))
        }
    }
    names::flat(v)
}

impl Names {
    pub fn recognized(&self, m: &Machine, at: u64) -> Option<&Found> {
        self.found.around(m, at)
    }

    pub(crate) fn runtime_in(&self, m: &Module) -> Vec<(u64, u64)> {
        let end = m.base.saturating_add(m.size);
        let library = self.found.by_at.values().filter(|f| f.library && f.is_name()).map(|f| (f.at, f.end));
        self.found.runtime.iter().copied().chain(library).filter(|r| r.0 >= m.base && r.0 < end).collect()
    }
}

impl Session {
    /// Whether an answer can contain names of functions.
    pub fn wants_names(&self, cmd: &str, a: &serde_json::Value) -> bool {
        if cmd != "look" {
            return true;
        }
        const PLAIN: [&str; 24] = [
            "regs",
            "registers",
            "x",
            "s",
            "stack",
            "maps",
            "modules",
            "threads",
            "files",
            "file",
            "output",
            "stdout",
            "errors",
            "stderr",
            "input",
            "stdin",
            "net",
            "windows",
            "window",
            "picture",
            "screen",
            "branches",
            "il",
            "find",
        ];
        let words: Vec<String> = match &a["what"] {
            serde_json::Value::String(s) => crate::look::split(s),
            serde_json::Value::Array(v) => v.iter().filter_map(|x| x.as_str()).flat_map(crate::look::split).collect(),
            _ => return true,
        };
        !words.iter().all(|w| PLAIN.contains(&w.split(':').next().unwrap_or("")))
    }
}
