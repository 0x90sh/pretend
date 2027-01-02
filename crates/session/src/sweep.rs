//! `trace sweep`: what the functions of a module can do with the memory of one moment. Protected
//! programs decrypt their texts and calculate the targets of their calls with keys that only exist
//! once they run. Each function begins in a copy of the machine with made-up arguments, and no answer
//! says that something of it happens in the run.

mod text;
mod walk;

use crate::acts::machine;
use crate::brake::lock;
use crate::engine::{fail_at, safe};
use crate::expr::{arg_place, ArgIn};
use crate::gates::Body;
use crate::known::Reader;
use crate::library::{asked, is_housekeeping, wanted};
use crate::names::{same_module, Module, Names};
use crate::params::of_function;
use crate::say::{count, some, Reply};
use crate::session::{Res, Session};
use pretend_core::arch::Arch;
use pretend_core::cpu::reg;
use pretend_core::mem::{Back, PAGE, R, W, X};
use pretend_core::Cpu;
use pretend_os::linux::Abi;
use pretend_os::{Machine, Os, Snap};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use walk::{Call, Found, Ground, How, Place, Skip, Walk};

const STACK: u64 = 0x10_0000;
/// What is above the return address belongs to the caller.
const ABOVE: u64 = 0x8000;
const ROOM: u64 = 0x1_0000;
const ARGS: u64 = 10;
const MOST_FUNCTIONS: usize = 200_000;
/// Bytes of texts and calls of all functions together.
const MOST_KEPT: u64 = 256 << 20;
const MOST_TOLD: usize = 20_000;
const MOST_NAMED: usize = 4;

/// The sum of what the functions did not reach.
#[derive(Default)]
struct Sums {
    conditions: u64,
    sides: u64,
    system: u64,
    long: u64,
    failed: u64,
    crashed: u64,
    looped: u64,
    full: u64,
    dropped: u64,
    made: u64,
    nowhere: u64,
    cut: Vec<u64>,
    unknown: BTreeSet<u64>,
}

impl Sums {
    fn of(all: &[Found]) -> Sums {
        let mut s = Sums::default();
        for f in all {
            s.conditions += f.conditions as u64;
            s.sides += f.sides as u64;
            let of = |k: Skip| f.skipped.values().filter(|s| **s == k).count() as u64;
            s.system += of(Skip::System);
            s.long += of(Skip::Long);
            s.failed += of(Skip::Failed);
            s.crashed += f.ends.crashed + f.ends.lost;
            s.looped += f.ends.looped;
            s.full += f.ends.full;
            s.dropped += f.dropped;
            s.made += f.made;
            s.nowhere += f.nowhere.len() as u64;
            s.unknown.extend(&f.unknown);
            if f.cut {
                s.cut.push(f.at)
            }
        }
        s
    }
}

fn size(f: &Found) -> u64 {
    let calls: usize = f.calls.values().map(|c| 150 + c.args.iter().map(|a| 60 + a.2.bytes.len()).sum::<usize>()).sum();
    let texts: usize = f.texts.iter().map(|t| 100 + t.text.bytes.len()).sum();
    (300 + calls + texts) as u64
}

/// Sweeps functions on several cores. Each one begins in the same state, whatever ran before it. The
/// results are in the order of the list, and the last ones are missing if something stopped the work.
fn sweep(g: &Ground, list: &[u64], base: &Snap, s: &Session, kept: &AtomicU64) -> Vec<Found> {
    let next = AtomicUsize::new(0);
    let (done, broken) = (Mutex::new(vec![]), Mutex::new(None));
    std::thread::scope(|t| {
        for _ in 0..crate::survey::workers(list.len()) {
            let (next, done, broken) = (&next, &done, &broken);
            let brake = &s.brake;
            let turn = move || {
                let mut m = machine(base, false, brake);
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let full = kept.load(Ordering::Relaxed) > MOST_KEPT;
                    if i >= list.len() || full || brake.on() || lock(broken).is_some() {
                        return;
                    }
                    (m.cpu.icount, m.cpu.profile) = (base.icount, base.profile.clone());
                    let Ok(f) = Walk::new(g, list[i], base.icount).run(&mut m.cpu) else { return };
                    kept.fetch_add(size(&f), Ordering::Relaxed);
                    lock(done).push((i, f))
                }
            };
            t.spawn(move || {
                if let Err(place) = safe(turn) {
                    *lock(broken) = Some(place)
                }
            });
        }
    });
    if let Some(place) = broken.into_inner().unwrap_or(None) {
        fail_at(place)
    }
    let mut done: Vec<(usize, Found)> = done.into_inner().unwrap_or_default();
    done.sort_by_key(|d| d.0);
    done.into_iter().enumerate().take_while(|(i, d)| *i == d.0).map(|x| x.1 .1).collect()
}

fn poke_word(c: &mut Cpu, at: u64, v: u64) {
    c.poke(at, &v.to_le_bytes());
}

fn word(c: &Cpu, at: u64) -> u64 {
    let mut b = [0; 8];
    c.peek(at, &mut b);
    u64::from_le_bytes(b)
}

impl Session {
    /// The module or the single function that is meant, the program itself without a name.
    fn swept(&mut self, part: &str) -> Res<(Module, Option<u64>)> {
        let mods = self.modules();
        let first = mods.first().cloned().ok_or("no module is loaded at this moment")?;
        if part.is_empty() {
            return Ok((first, None));
        }
        if let Some(x) = mods.iter().find(|x| same_module(part, &x.name)) {
            return Ok((x.clone(), None));
        }
        let at = self.place_of(part)?;
        let x = Names::module_of(&self.m, at).ok_or(format!("{at:#x} is in no module"))?;
        Ok((x, Some(at)))
    }

    /// Whether the processor is in a state in which functions of the module can begin.
    fn can_sweep(&mut self, x: &Module) -> Res<()> {
        let r = &self.m.cpu.regs;
        let os = matches!(self.m.sys.os, Os::Windows(_) | Os::Linux(_));
        if r.arch != Arch::X86 || !os || x.base >> 63 != 0 || self.names.bits_at(&mut self.m, x.base) != 64 {
            return Err("trace sweep works for 64-bit x86 programs of Windows and Linux only, not for 32-bit ones, other processors, drivers and raw code".into());
        }
        if self.m.cpu.regs.bits != 64 {
            return Err("this moment is in 32-bit code. Choose another one with --at".into());
        }
        Ok(())
    }

    /// The functions of a module with their ends, by its unwind data and symbols.
    fn all_starts(&mut self, x: &Module) -> BTreeMap<u64, u64> {
        let is_code = |m: &Machine, a: u64| m.cpu.mem.prot(a).is_some_and(|p| p & X != 0);
        let list = self.names.walker(&mut self.m).functions(x.base);
        let mut v: BTreeMap<u64, u64> = list.into_iter().filter(|f| x.has(f.0) && is_code(&self.m, f.0)).collect();
        let mut named: Vec<u64> = self.names.functions(&mut self.m, x).into_iter().map(|f| f.0).collect();
        named.sort_unstable();
        named.dedup();
        for (i, a) in named.iter().enumerate().filter(|a| x.has(*a.1) && is_code(&self.m, *a.1)) {
            if v.range(..=a).next_back().is_some_and(|f| *a < *f.1) {
                continue;
            }
            let after = v.range(a + 1..).next().map(|f| *f.0);
            let end = named.get(i + 1).copied().into_iter().chain(after).min().unwrap_or(a + 1);
            v.insert(*a, end);
        }
        v
    }

    pub fn trace_sweep(&mut self, part: &str, a: &Value, max: usize) -> Res<Reply> {
        let at = a["at"].as_str().map_or(Ok(self.cur), |s| self.moment(s))?;
        self.goto(at)?;
        if at.at == 0 {
            return Err(format!("nothing ran before {}. pretend run {}", self.name(at), self.id));
        }
        let (x, one) = self.swept(part.trim())?;
        self.can_sweep(&x)?;
        let starts = self.all_starts(&x);
        let own = self.names.own(&mut self.m);
        let program = self.modules().first().is_some_and(|y| y.base == x.base);
        let whole = a["inside"] == true || !program;
        let around = |at: u64| starts.range(..=at).next_back().filter(|f| at < *f.1).map_or(at, |f| *f.0);
        let mut list: Vec<u64> = match one {
            Some(a) => vec![around(a)],
            None => starts.keys().copied().filter(|a| whole || own.has(*a)).collect(),
        };
        let runtime = if one.is_none() { starts.len() - list.len() } else { 0 };
        if list.is_empty() {
            let why = if runtime > 0 { ", only the runtime of its compiler. --inside includes it" } else { "" };
            return Err(format!("no function of {} is known, by unwind data or symbols{why}", x.name));
        }

        let snap = self.m.snap();
        let mut t = machine(&snap, false, &self.brake);
        let reader = Reader::new(&mut self.m, &mut self.names);
        let (c, windows) = (&mut t.cpu, reader.windows);
        let all = STACK + (ARGS + 3) * ROOM;
        let low = c.mem.find_free(0x6000_0000_0000, 0x7000_0000_0000, all, ROOM).ok_or("there is no free memory")?;
        let made = low + STACK + ROOM;
        let args: Vec<u64> = (0..ARGS).map(|i| made + i * ROOM).collect();
        let (result, back) = (made + ARGS * ROOM, low + STACK + PAGE);
        c.map(low, STACK, R | W, Back::Zero, 0, 0, low);
        c.map(made, (ARGS + 1) * ROOM, R | W, Back::Zero, 0, 0, made);
        // the stack is aligned in front of a call
        let sp = low + STACK - ABOVE - 8;
        let thread = c.regs.r[reg::GSB as usize];
        let has_thread = !windows || thread != 0 && word(c, thread.wrapping_add(0x30)) == thread;
        if windows && has_thread {
            // functions with large frames compare them with the limits of the stack
            poke_word(c, thread + 8, low + STACK);
            poke_word(c, thread + 16, low)
        }
        c.regs.r[..16].fill(0);
        c.regs.clear_vectors();
        c.regs.set_eflags(0x202);
        c.regs.r[reg::RSP as usize] = sp;
        poke_word(c, sp, back);
        for (i, v) in args.iter().enumerate() {
            match arg_place(&c.regs, windows, i) {
                ArgIn::Reg(k) => c.regs.r[k as usize] = *v,
                ArgIn::Mem(at) => poke_word(c, at, *v),
            }
        }
        c.mem.cut();
        c.mem.recount(&mut HashSet::new());
        c.mem.leave(walk::MOST_PAGES);
        c.flush_writes();
        let base = t.snap();
        let range = |y: &Module| (y.base, y.base.saturating_add(y.size));
        let mut others: Vec<(u64, u64)> = self.modules().iter().map(range).collect();
        others.retain(|y| y.0 != x.base);
        others.sort_unstable();
        let mut g = Ground {
            reader: &reader,
            module: range(&x),
            others,
            starts,
            regs: &base.regs,
            mem: &base.mem,
            args,
            result,
            back,
            stack: (low, sp),
        };

        let (kept, time) = (AtomicU64::new(0), self.brake.within(self.limits.time));
        let (mut found, mut total) = (vec![], 0);
        // functions without unwind data only show as targets of calls
        loop {
            list.truncate(MOST_FUNCTIONS.saturating_sub(total));
            total += list.len();
            let new = sweep(&g, &list, &base, self, &kept);
            let whole_list = new.len() == list.len();
            let leads: BTreeSet<u64> = new.iter().flat_map(|f| f.leads.iter().copied()).collect();
            found.extend(new);
            list = leads.into_iter().filter(|a| one.is_none() && g.is_new(*a) && (whole || own.has(*a))).collect();
            if !whole_list || list.is_empty() {
                break;
            }
            g.starts.extend(list.iter().map(|a| (*a, a + 1)))
        }
        let stopped = (found.len() < total).then(|| match self.brake.on() {
            true => self.brake.why(),
            false => "the limit for the size of the answer".into(),
        });
        drop((g, time));
        self.brake.check()?;
        found.sort_by_key(|f| f.at);

        let plain = self.plain_texts(&x, &found)?;
        let mut r = self.tell_sweep(&x, &found, &plain, a, max);
        if let Some(why) = stopped {
            r.partly(format!(
                "stopped by {why} after {} of {}",
                count(found.len() as u64),
                some(total as u64, "function")
            ));
            r.next(format!(
                "pretend trace {} {} --time {}   takes more time",
                self.id,
                crate::origin::quoted(a["what"].as_str().unwrap_or("sweep")),
                (self.limits.time.as_secs() * 4).max(4)
            ));
        }
        if runtime > 0 {
            r.gaps.push(format!(
                "{} of the runtime of the compiler, shown with --inside",
                some(runtime as u64, "function")
            ))
        }
        if one.is_none() {
            r.gaps.push("functions without unwind data or a symbol that no other one calls directly".into())
        }
        if total >= MOST_FUNCTIONS {
            r.partly(format!("only the first {}", some(MOST_FUNCTIONS as u64, "function")));
        }
        if !has_thread {
            r.gaps.push("the data of the thread, which is not there at this moment".into())
        }
        Ok(r)
    }

    /// Which of the texts the module has in the same form at this moment, so that `strings` shows them.
    fn plain_texts(&mut self, x: &Module, found: &[Found]) -> Res<HashSet<(Vec<u8>, bool)>> {
        let all: HashSet<(Vec<u8>, bool)> =
            found.iter().flat_map(|f| f.texts.iter().map(|t| (t.text.bytes.clone(), t.text.wide))).collect();
        let mut plain = HashSet::new();
        let list: Vec<(u64, u64)> = self
            .readable()
            .into_iter()
            .map(|(a, b)| (a.max(x.base), b.min(x.base.saturating_add(x.size))))
            .filter(|(a, b)| a < b)
            .collect();
        self.pieces(&list, |_, b, _| {
            for wide in [false, true] {
                text::each(b, wide, |t| {
                    let key = (t, wide);
                    if all.contains(&key) {
                        plain.insert(key);
                    }
                })
            }
        })?;
        Ok(plain)
    }

    /// How many arguments a function reads. What a caller left in other registers is no argument.
    fn arguments_of(&mut self, at: u64, windows: bool) -> usize {
        let (from, to) = self.function_around(at);
        if from != at {
            return usize::MAX;
        }
        let body = Body::read(from, to, 64, windows, |at, b| self.m.cpu.peek(at, b));
        let p = of_function(&body, 64, windows, self.m.sys.go);
        if p.at_least {
            usize::MAX
        } else {
            p.count
        }
    }

    fn call_name(&mut self, key: u64, c: &Call) -> String {
        let Some(nr) = c.system else { return self.func_name(c.to).trim_end_matches("@plt").into() };
        let name = match &self.m.sys.os {
            Os::Windows(w) => w.numbers.name(nr).map(String::from),
            _ => pretend_os::linux::show::row(Abi::here(&self.m), key as u32).map(|r| r.name.to_string()),
        };
        format!("system call {}", name.unwrap_or(format!("{nr:#x}")))
    }

    fn tell_sweep(
        &mut self,
        x: &Module,
        found: &[Found],
        plain: &HashSet<(Vec<u8>, bool)>,
        a: &Value,
        max: usize,
    ) -> Reply {
        let show = asked(a);
        let (mut rows, mut lines) = (vec![], vec![]);
        let (mut with, mut house, mut copies) = (0u64, 0u64, 0u64);
        let windows = matches!(self.m.sys.os, Os::Windows(_));
        let mut reads: HashMap<u64, usize> = HashMap::new();
        for f in found {
            let name = self.func_name(f.at);
            let all = show.is_empty() || wanted(&show, &name);
            // a function that was asked for is shown even if it does nothing
            let named = found.len() == 1 || all && !show.is_empty();
            let (mut told, mut calls, mut texts) = (vec![], vec![], vec![]);
            let mut given: HashSet<&[u8]> = HashSet::new();
            for ((site, key), c) in &f.calls {
                let to = self.call_name(*key, c);
                let known = match c.args.iter().any(|a| a.1.is_empty()) {
                    true => *reads.entry(c.to).or_insert_with(|| self.arguments_of(c.to, windows)),
                    false => usize::MAX,
                };
                let given_args: Vec<_> = c.args.iter().filter(|a| a.0 < known).collect();
                if !(all || wanted(&show, &to) || given_args.iter().any(|a| wanted(&show, &a.2.plain()))) {
                    continue;
                }
                // which functions of the module call each other is no news
                let inside = c.system.is_none() && x.has(c.to);
                if inside && given_args.is_empty() && c.how == How::Direct {
                    continue;
                }
                let how = match c.how {
                    _ if c.system.is_some() => "system",
                    How::Direct => "direct",
                    How::Slot => "slot",
                    How::Calculated => "calculated",
                };
                let args: Vec<Value> = given_args
                    .iter()
                    .map(|a| json!({"index": a.0, "name": a.1, "text": a.2.plain(), "cut": a.2.cut}))
                    .collect();
                let to_at = if c.system.is_some() { Value::Null } else { c.to.into() };
                calls.push(json!({"at": site, "to": to_at, "name": to, "how": how, "args": args, "forced": c.forced}));
                if given_args.is_empty() && show.is_empty() && is_housekeeping(&to) {
                    house += 1;
                    continue;
                }
                given.extend(given_args.iter().map(|a| &a.2.bytes[..]));
                let args: Vec<String> = given_args
                    .iter()
                    .map(|a| match a.1 {
                        "" => format!("arg{}={}", a.0, a.2.show()),
                        n => format!("{n}={}", a.2.show()),
                    })
                    .collect();
                let way = if c.how == How::Calculated { "calculated" } else { "" };
                told.push((*site, format!("{to}({}){}", args.join(", "), notes(way, c.forced))))
            }
            for t in &f.texts {
                if !(all || wanted(&show, &t.text.plain())) {
                    continue;
                }
                let place = match t.place {
                    Place::Stack => "on the stack".into(),
                    Place::Argument(i) => format!("behind arg{i}"),
                    Place::Result => "behind the result".into(),
                };
                let is_plain = plain.contains(&(t.text.bytes.clone(), t.text.wide));
                texts.push(json!({"at": t.at, "text": t.text.plain(), "cut": t.text.cut, "wide": t.text.wide,
                    "place": place, "plain": is_plain, "forced": t.forced}));
                if is_plain && show.is_empty() {
                    copies += 1
                } else if !given.contains(&t.text.bytes[..]) {
                    told.push((t.at, format!("{} {place}{}", t.text.show(), notes("", t.forced))))
                }
            }
            if calls.is_empty() && texts.is_empty() && !named {
                continue;
            }
            if rows.len() < MOST_TOLD {
                rows.push(json!({"at": f.at, "name": name, "conditions": f.conditions, "sides": f.sides,
                    "cut": f.cut, "calls": calls, "texts": texts}))
            }
            if told.is_empty() && !named {
                continue;
            }
            with += 1;
            told.sort();
            let cut = if f.cut { "   cut off" } else { "" };
            let sides = some(2 * f.conditions as u64, "side");
            lines.push(format!("{:#x} {name}   {} of {sides}{cut}", f.at, count(f.sides as u64)));
            lines.extend(told.into_iter().map(|t| format!("  {:#x}  {}", t.0, t.1)))
        }
        let s = Sums::of(found);
        let mut r = Reply::new(format!(
            "{} of {} begun with made-up arguments at {}, {} of them with calls or texts to show. {} of {} of conditions ran",
            some(found.len() as u64, "function"),
            x.name,
            self.full(self.here_now()),
            count(with),
            count(s.sides),
            some(2 * s.conditions, "side")
        ));
        if rows.len() == MOST_TOLD {
            r.partly(format!("the list for programs ends after {}", some(MOST_TOLD as u64, "function")));
        }
        r.lines = lines;
        r.cut(max, &format!("--lines {}, --show 'Reg*|http' for names and texts, sweep:FUNCTION for one", max * 4));
        r.put("functions", rows).put("swept", found.len()).put("conditions", s.conditions).put("sides", s.sides);
        r.sure = "only what the code can do, not that it happens. Arguments are made up, and what stands behind a forced condition may need a state that never exists".into();
        self.tell_gaps(&s, house, copies, &mut r);
        r
    }

    fn tell_gaps(&mut self, s: &Sums, house: u64, copies: u64, r: &mut Reply) {
        if !s.cut.is_empty() {
            let mut names: Vec<String> = s.cut.iter().take(MOST_NAMED).map(|a| self.func_name(*a)).collect();
            if s.cut.len() > MOST_NAMED {
                names.push("...".into())
            }
            r.gaps.push(format!(
                "the rest of {} that did not end, cut off in a loop or after {} instructions: {}",
                some(s.cut.len() as u64, "function"),
                count(walk::MOST_STEPS),
                names.join(", ")
            ));
        }
        r.put("cut", s.cut.clone());
        let left = 2 * s.conditions - s.sides;
        if left > 0 {
            r.gaps.push(format!("{} of conditions, no way came to them or there was no room", some(left, "side")))
        }
        let skipped = s.system + s.long + s.failed;
        if skipped > 0 {
            let parts =
                [(s.system, "need the system"), (s.long, "take too long"), (s.failed, "fail with these values")];
            let parts: Vec<String> =
                parts.iter().filter(|p| p.0 > 0).map(|p| format!("{} {}", count(p.0), p.1)).collect();
            r.gaps.push(format!(
                "the inside of {}, which got a made-up result: {}",
                some(skipped, "call"),
                parts.join(", ")
            ))
        }
        r.put("skipped", json!({"system": s.system, "long": s.long, "failed": s.failed}));
        if s.nowhere > 0 {
            r.gaps.push(format!("the targets of {} through addresses that are not set here", some(s.nowhere, "call")))
        }
        if s.crashed > 0 {
            r.gaps.push(format!("what follows in {} that crashed or left the code", some(s.crashed, "way")))
        }
        if s.looped > 0 {
            r.gaps.push(format!("the rest of {} that stayed in known code or in a loop", some(s.looped, "way")))
        }
        if s.full > 0 {
            r.gaps.push(format!(
                "what follows in {} that needed more than {} MB",
                some(s.full, "way"),
                walk::MOST_PAGES * PAGE >> 20
            ))
        }
        if s.dropped > 0 {
            r.gaps.push(format!("{} that found no room, ways, calls or texts", some(s.dropped, "result")))
        }
        if let Some(at) = s.unknown.iter().next() {
            let (n, t) = (s.unknown.len() as u64, self.insn_text(*at));
            r.gaps.push(format!("what follows {} that Pretend lacks, first {at:#x}  {t}", some(n, "instruction")))
        }
        if s.made > 0 {
            r.gaps.push(format!("the content of {} that do not exist, they read as zeros", some(s.made, "page")))
        }
        if house > 0 {
            r.gaps.push(format!("{} for memory and locks, shown with --show '*'", some(house, "call")))
        }
        if copies > 0 {
            r.gaps
                .push(format!("{} that the module holds in the same form, shown with --show '*'", some(copies, "text")))
        }
    }
}

fn notes(way: &str, forced: u32) -> String {
    let forced = if forced > 0 { format!("behind {}", some(forced as u64, "forced condition")) } else { String::new() };
    let v: Vec<&str> = [way, &forced[..]].into_iter().filter(|t| !t.is_empty()).collect();
    if v.is_empty() {
        String::new()
    } else {
        format!("   {}", v.join(", "))
    }
}
