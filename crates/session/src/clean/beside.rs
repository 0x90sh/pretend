//! Runs a new program, with its new libraries, beside the old one: with the same input, requests and calls, at another
//! address.

mod did;

use crate::acts::blob;
use crate::engine::Engine;
use crate::look::b64;
use crate::names::{self, Module};
use crate::open;
use crate::say::{some, Reply};
use crate::session::{Res, Session};
use crate::timeline::{Edit, Moment};
use did::{Alike, Changes, Did, Stand, Unlike};
use pretend_os::elf::Elf;
use pretend_os::event::Sure;
use pretend_os::pe::Pe;
use pretend_os::windows::filetime;
use pretend_os::windows::reg::Hive;
use pretend_os::windows::show::date;
use pretend_os::Machine;
use pretend_ssa::Spot;
use serde_json::{json, Value};
use std::collections::BTreeMap;

const MOST_KEPT: usize = 1000;
/// Functions that are left out of a new program because it does something else with them.
const MOST_LEFT_OUT: usize = 12;
/// How far away from the usual place the new program is loaded, in units of 64 KB.
const AWAY: u64 = 0x31;
/// How much later the old program starts when it runs once more to show what the clock changes. That is another
/// minute, but hardly ever another day.
const LATER: u64 = 67_000_000_000;

/// A call that was made by hand, with everything it needs to be made again.
pub struct ByHand {
    pub(super) words: Value,
    /// Its address if it can only be named by that.
    pub(super) at: Option<u64>,
    pub(super) to: u64,
    pub(super) told: Value,
}

/// What is different when a program does everything again.
#[derive(Clone, Copy, PartialEq)]
enum Other {
    /// The addresses of the program and of all libraries.
    Places,
    /// Everything that chance decides: all addresses, also of the stack and the heap, numbers and names.
    Machine,
    /// Addresses, random numbers and the clock, but not the names of the user and the computer.
    Chance,
    Nothing,
}

/// A new file, and the address of the library that it replaces if it is not the program itself.
struct New {
    of: Option<u64>,
    file: Vec<u8>,
}

/// The new files of an answer to `clean`.
fn new_files(raw: &Value) -> Option<Vec<New>> {
    let all = |k: &str| raw[k].as_array().into_iter().flatten();
    let mut out = vec![New { of: raw["of"].as_u64(), file: blob(raw)? }];
    for x in all("more") {
        let file = all("beside").find(|b| b["name"] == x["name"])?;
        out.push(New { of: x["of"].as_u64(), file: blob(file)? })
    }
    Some(out)
}

/// A library of the old program that gets replaced.
struct Library {
    module: Module,
    /// It is still loaded at the end of the run.
    stays: bool,
}

/// The old program, with which new ones are compared.
struct Before {
    tip: Moment,
    packed: bool,
    /// It is a library that was opened by itself.
    loaded: bool,
    libraries: Vec<Library>,
    modules: Vec<Module>,
    did: Did,
    /// What it did when it ran again, by what was different.
    runs: [Option<Res<Did>>; 3],
}

impl Before {
    fn on(&self, other: Other) -> Option<&Did> {
        match other {
            Other::Nothing => Some(&self.did),
            _ => self.runs[other as usize].as_ref()?.as_ref().ok(),
        }
    }

    fn library(&self, base: u64) -> Option<&Library> {
        self.libraries.iter().find(|l| l.module.base == base)
    }
}

/// Where the program is loaded, and the libraries that get replaced, by their address in the old run.
fn places(m: &Machine, libraries: &[Library]) -> BTreeMap<Option<u64>, u64> {
    let all = names::modules(m);
    let there = |l: &Library| Some((Some(l.module.base), all.iter().find(|x| x.name == l.module.name)?.base));
    libraries.iter().filter_map(there).chain(all.first().map(|x| (None, x.base))).collect()
}

impl Session {
    /// Keeps a call that was made by hand, with its result.
    pub fn keep_call(&mut self, a: &Value, to: u64, told: Value) {
        let func = a["function"].as_str().unwrap_or("");
        let at = func.starts_with(|c: char| c.is_ascii_digit()).then_some(to);
        let words = json!({"function": func, "args": a["args"], "at": a["at"], "set": a["set"]});
        if self.clean.calls.len() < MOST_KEPT {
            self.clean.calls.push(ByHand { words, at, to, told })
        }
    }

    /// What was done from outside during the run up to a moment: input, clicks, requests to a driver.
    fn done_by_hand(&self, to: Moment) -> Vec<Vec<Edit>> {
        let theirs = |e: &Edit| {
            use Edit::*;
            matches!(e, Input(..) | InputAll(_) | Act(_) | Outside(..) | Call { .. } | Rules(..) | Date(..))
        };
        let by_hand = |e: &Edit| matches!(e, Edit::Say { sure: Sure::Yours, .. } | Edit::File(..)) || theirs(e);
        let (mut v, mut at) = (vec![], Some(to));
        while let Some(m) = at {
            let b = self.line.branch(m.branch);
            let steps = b.steps.iter().rev().filter(|s| s.at <= m.at);
            let own = steps.filter(|s| s.edits.iter().any(theirs) && s.edits.iter().all(by_hand));
            v.extend(own.map(|s| s.edits.clone()));
            at = b.from
        }
        v.reverse();
        v
    }

    /// The old program at the end of its run. The session is somewhere else afterwards. `asked` is what the new files
    /// were made for.
    fn old_run(&mut self, asked: &Value, new: &[New], packed: bool) -> Res<Before> {
        let tip = self.line.branch(self.cur.branch).tip();
        let mut there = vec![];
        if new.iter().any(|n| n.of.is_some()) {
            // the program can unload a library before it ends
            let at = self.clean_moment(asked)?;
            self.goto_in(self.program(), at)?;
            there = self.modules()
        }
        self.goto(Moment { at: 0, ..tip })?;
        let first = did::hive(&self.m);
        let early = if packed { self.until_unpacked(tip, first.as_ref())? } else { Changes::new() };
        self.goto(tip)?;
        let modules = self.modules();
        let mut libraries = vec![];
        for base in new.iter().filter_map(|n| n.of) {
            let module = there.iter().chain(&modules).find(|x| x.base == base).cloned();
            let module = module.ok_or_else(|| format!("there is no library at {base:#x} any more"))?;
            let stays = modules.iter().any(|x| x.base == base && x.name == module.name);
            libraries.push(Library { module, stays })
        }
        let mut did = Did::of(self, first.as_ref(), false);
        (did.early, did.told) = (early, self.clean.calls.iter().map(|c| c.told.clone()).collect());
        did.places = places(&self.m, &libraries);
        let loaded = did.stand == Stand::Loaded;
        Ok(Before { tip, packed, loaded, libraries, modules, did, runs: Default::default() })
    }

    /// What was changed before the unpacked program itself began. That is not expected of a program without a packer.
    fn until_unpacked(&mut self, tip: Moment, first: Option<&Hive>) -> Res<Changes> {
        let Some(start) = self.unpacked_at(tip.branch)? else { return Ok(Changes::new()) };
        self.goto(start.at)?;
        Ok(did::changes(&mut self.m, first))
    }

    /// Where a library is, from the folder of the program on. That folder has another name on another machine.
    fn path_beside(&self, x: &Module) -> String {
        let (all, own) = (x.path.replace('\\', "/"), self.m.sys.world.files.beside.trim_matches('/').to_string());
        let near = all.trim_start_matches('/').strip_prefix(&own).and_then(|p| p.strip_prefix('/'));
        near.unwrap_or(&x.path).into()
    }

    /// The same for the library at an address.
    pub(super) fn library_path(&self, base: u64) -> Option<String> {
        self.modules().iter().find(|x| x.base == base).map(|x| self.path_beside(x))
    }

    /// Does everything again with these files in place of the old ones, on a machine that is different in some way.
    /// Without new files that is the old program.
    fn again(&mut self, e: &Engine, new: &[New], b: &Before, other: Other) -> Res<Did> {
        let mut a = self.opened.clone();
        a["file"] = json!({"name": self.file});
        let next = a["seed"].as_u64().unwrap_or(1).wrapping_add(1);
        match other {
            Other::Places => {
                a["away"] = AWAY.into();
                a["preferred"] = false.into()
            }
            Other::Machine => a["seed"] = next.into(),
            Other::Chance => {
                let w = &self.m.sys.world;
                (a["seed"], a["user"], a["host"]) = (next.into(), w.me.user.as_str().into(), (&*w.host).into());
                a["date"] = date(filetime(w.clock.start + LATER)).into();
                a["uptime"] = format!("{}m", (w.clock.up / 60_000_000_000 + 2).min(365 * 1440)).into()
            }
            Other::Nothing => {}
        }
        let mut program = self.program.to_vec();
        for n in new {
            let Some(base) = n.of else {
                program = n.file.clone();
                continue;
            };
            let l = b.library(base).ok_or_else(|| format!("replaces something at {base:#x} that is no library"))?;
            if !a["files"].is_array() {
                a["files"] = json!([])
            }
            if let Some(files) = a["files"].as_array_mut() {
                files.push(json!({"path": self.path_beside(&l.module), "b64": b64(&n.file)}))
            }
        }
        if Elf::is_elf(&program) {
            // raw code has become a file
            a["raw"] = false.into()
        }
        let (mut t, _) =
            open::open(e, &format!("{}n", self.id), &a, program).map_err(|e| format!("does not start: {e}"))?;
        t.rules = self.rules.clone();
        let first = did::hive(&t.m);
        // a library stops by itself once it is loaded, as the old one did
        let count = (!b.loaded).then(|| format!("+{}", b.tip.at.saturating_mul(2).max(100_000_000)));
        let words = json!({"time": self.limits.time.as_secs_f64(), "count": count});
        let _time = t.brake.within(self.limits.time);
        let fails = |e| format!("fails: {e}");
        // whether time or memory was used up
        let run = |t: &mut Session| t.cmd_run(&words).map(|r| r.data["state"] == "limit").map_err(fails);
        let (mut started, mut limit) = (false, false);
        for edits in self.done_by_hand(b.tip) {
            if !started && !edits.iter().any(|e| matches!(e, Edit::Rules(..) | Edit::Date(..))) {
                limit = run(&mut t)?;
                started = true
            }
            if t.m.sys.ended.is_some() {
                break;
            }
            let at = t.line.branch(t.cur.branch).tip();
            t.edit(at, edits, "the same as before".into()).map_err(fails)?;
            if started {
                limit = run(&mut t)?
            }
        }
        if !started {
            limit = run(&mut t)?
        }
        for n in new {
            let Some(l) = n.of.and_then(|base| b.library(base)).filter(|l| l.stays) else { continue };
            let there = names::modules(&t.m).into_iter().find(|x| x.name == l.module.name);
            let now = there.and_then(|x| names::Names::bytes_of(&mut t.m, &x));
            if now.is_none_or(|b| b[..] != n.file[..]) {
                let why = no_room(&t.m, &n.file).map_or(String::new(), |w| format!(": {w}"));
                return Err(format!("did not load the new {}{why}", l.module.name));
            }
        }
        let end = t.line.branch(t.cur.branch).tip();
        let early = if b.packed && new.is_empty() { t.until_unpacked(end, first.as_ref())? } else { Changes::new() };
        t.goto(end)?;
        let mut did = Did::of(&mut t, first.as_ref(), limit);
        did.places = places(&t.m, &b.libraries);
        did.early = early;
        if let Stand::Unloaded(w) = &mut did.stand {
            let file = new.iter().find(|n| n.of.is_none()).map_or(&self.program[..], |n| &n.file);
            w.extend(no_room(&t.m, file).map(|x| format!(": {x}")));
            did.told = vec![Value::Null; self.clean.calls.len()]
        } else {
            did.told = self.told_again(&mut t, &b.modules)?
        }
        Ok(did)
    }

    /// Makes the calls that were made by hand in another session, with the addresses that things have there.
    fn told_again(&self, t: &mut Session, modules: &[Module]) -> Res<Vec<Value>> {
        let there = t.modules();
        let to = |at: u64| {
            let x = modules.iter().find(|x| x.has(at))?;
            let same = there.iter().find(|y| y.name == x.name).or_else(|| there.iter().find(|y| y.base == x.base))?;
            Some(same.base.wrapping_add(at - x.base))
        };
        let call = |t: &mut Session, a: &Value| {
            t.cmd_call(a).map(|r| answer(&r.data)).map_err(|e| format!("cannot call {}: {e}", a["function"]))
        };
        let mut told = vec![];
        for c in &self.clean.calls {
            let mut a = c.words.clone();
            if let Some(at) = c.at {
                let Some(at) = to(at) else {
                    told.push(Value::Null);
                    continue;
                };
                a["function"] = format!("{at:#x}").into()
            }
            (a["args"], a["set"]) = (moved(&a["args"], &to), moved(&a["set"], &to));
            let before = t.called;
            let mut r = call(t, &a)?;
            if a["args"] != c.words["args"] && self.counts(c, &r) != self.counts(c, &c.told) {
                // a number can look like an address by chance
                let after = std::mem::replace(&mut t.called, before);
                a["args"] = c.words["args"].clone();
                match call(t, &a) {
                    Ok(x) if self.counts(c, &x) == self.counts(c, &c.told) => r = x,
                    _ => t.called = after,
                }
            }
            told.push(r)
        }
        Ok(told)
    }

    /// What counts of the answer to a call made by hand: the result as far as the function sets it, whether it came
    /// back, and the bytes that it changed.
    fn counts<'a>(&self, c: &ByHand, told: &'a Value) -> (Option<u64>, Option<f64>, &'a Value, &'a Value) {
        let ret = self.clean.lifts.get(&c.to).and_then(|l| l.f.abi.rets.first());
        let real = ret.is_some_and(|r| !matches!(r.at, Spot::Reg(_)));
        // the upper bits of a small result mean nothing
        let bits = ret.map_or(64, |r| r.ty.bits().min(64));
        let number = told["ret"].as_u64().filter(|_| !real).map(|r| r & (u64::MAX >> (64 - bits)));
        // it is null for a result that is no number, and missing in calls that an older version kept
        let float = told["float"].as_f64().filter(|_| real && c.told.get("float").is_some());
        (number, float, &told["back"], &told["changed"])
    }

    /// The first call made by hand that gave something else.
    fn other_answer(&self, old: &[Value], new: &[Value]) -> Option<String> {
        let calls = self.clean.calls.iter().zip(old).zip(new).filter(|((_, a), b)| !a.is_null() && !b.is_null());
        calls.into_iter().find_map(|((c, old), new)| {
            let (a, b) = (self.counts(c, old), self.counts(c, new));
            if a == b {
                return None;
            }
            let show = |v: &Value| match self.counts(c, v) {
                (_, _, back, _) if *back != true => "does not return".to_string(),
                (r, x, ..) => {
                    let gives = match (x, r) {
                        (Some(x), _) => x.to_string(),
                        (_, Some(r)) => format!("{r:#x}"),
                        _ => "no new number".into(),
                    };
                    match (a.0, a.1) == (b.0, b.1) {
                        true => format!("changes other bytes and gives {gives}"),
                        false => format!("gives {gives}"),
                    }
                }
            };
            let args: Vec<String> = c.words["args"].as_array().into_iter().flatten().map(|a| a.to_string()).collect();
            let name = c.words["function"].as_str().unwrap_or("");
            Some(format!(
                "{name}({}) {} in the new program and {} in the old one",
                args.join(", "),
                show(new),
                show(old)
            ))
        })
    }

    /// Runs the old program again unless it did that before.
    fn rerun(&mut self, e: &Engine, b: &mut Before, other: Other) {
        if b.runs.get(other as usize).is_some_and(|r| r.is_none()) {
            let did = self.again(e, &[], b, other);
            b.runs[other as usize] = Some(did)
        }
    }

    fn judge(&self, old: &Did, new: &Did, chance: Option<(&Changes, &Changes)>) -> Result<Alike, Unlike> {
        let alike = old.judge(new, chance)?;
        match self.other_answer(&old.told, &new.told) {
            Some(text) => Err(Unlike { text, changes: false }),
            None => Ok(alike),
        }
    }

    /// Compares a new program with the old one on the same machine, and leaves out what the old one changes differently
    /// by chance or by the clock. It runs once more for that, but only if there is a difference.
    fn same(&mut self, e: &Engine, b: &mut Before, on: Other, new: &Did) -> Result<Alike, Unlike> {
        let missing = || Unlike { text: "the old program does not run there".into(), changes: false };
        let first = self.judge(b.on(on).ok_or_else(missing)?, new, None);
        if !matches!(&first, Err(u) if u.changes) {
            return first;
        }
        self.rerun(e, b, Other::Chance);
        match (b.on(on), b.on(Other::Chance)) {
            (Some(old), Some(x)) => self.judge(old, new, Some((&b.did.changes, &x.changes))),
            _ => first,
        }
    }

    /// Whether the new program is also right on another machine. False if the old one does not run there either.
    fn right_elsewhere(&mut self, e: &Engine, files: &[New], b: &mut Before) -> Result<bool, String> {
        let new = self.again(e, files, b, Other::Machine);
        let first = match &new {
            Ok(n) => self.judge(&b.did, n, None).map_err(|u| u.text),
            Err(w) => Err(format!("the new program {w}")),
        };
        let Err(w) = first else { return Ok(true) };
        // another machine may give another output by itself, then the old program shows it as well
        self.rerun(e, b, Other::Machine);
        let new = new.ok().filter(|n| n.stand.has_run());
        match (&new, b.on(Other::Machine).is_some_and(|d| d.stand.has_run())) {
            (Some(n), true) => self.same(e, b, Other::Machine, n).map(|_| true).map_err(|u| u.text),
            (None, false) => Ok(false),
            _ => Err(w),
        }
    }

    /// Writes the new program and compares it with the old one. Functions with which it does something else
    /// stay as they are, although each of them alone was the same in every compared call: they may be used in
    /// a way that no convention tells.
    pub fn clean_beside(&mut self, e: &Engine, a: &Value) -> Res<Reply> {
        if a["last"] == true || a["only_names"] == true {
            return self.cmd_clean(a);
        }
        let mut before = None;
        let (mut good, r) = self.compared(e, a, &mut before);
        let first = match r {
            Ok(r) => return Ok(r),
            Err(e) => e,
        };
        let (mut a, mut left) = (a.clone(), json!({}));
        for _ in 0..MOST_LEFT_OUT {
            let Some(mut why) = self.clean.unlike.take().filter(|_| good.len() > 1) else { break };
            // the new program is right with the first `few` functions and not with the first `many`
            let (mut few, mut many) = (0, good.len());
            a["probe"] = true.into();
            while many - few > 1 {
                let half = (few + many) / 2;
                let mut without = left.clone();
                good[half..].iter().for_each(|at| without[format!("{at:#x}")] = "not chosen".into());
                a["leave"] = without;
                match self.compared(e, &a, &mut before).1 {
                    Ok(_) => few = half,
                    Err(_) => match self.clean.unlike.take() {
                        Some(w) => (many, why) = (half, w),
                        None => {
                            self.clean.made = None;
                            return Err(first);
                        }
                    },
                }
            }
            left[format!("{:#x}", good[many - 1])] = format!("with its new code {why}").into();
            (a["leave"], a["probe"]) = (left.clone(), Value::Null);
            let r;
            (good, r) = self.compared(e, &a, &mut before);
            if r.is_ok() {
                return r;
            }
            // the old code of a function often works only in the packed file, and then no choice is right
            if few == 0 && before.as_ref().is_some_and(|b| b.packed) {
                break;
            }
        }
        if a["leave"].is_object() {
            // what the search only tried is not the last program
            self.clean.made = None
        }
        Err(first)
    }

    /// Makes the new program and runs it beside the old one. The functions in it may be left out again.
    fn compared(&mut self, e: &Engine, a: &Value, before: &mut Option<Before>) -> (Vec<u64>, Res<Reply>) {
        self.clean.unlike = None;
        let mut r = match self.cmd_clean(a) {
            Ok(r) => r,
            e => return (vec![], e),
        };
        let all = r.data["functions"].as_array().into_iter().flatten();
        let good = all.filter_map(|f| f["at"].as_u64()).collect();
        let force = |w| super::make::forced(a, w);
        let same = force("known-wrong").and_then(|w| self.beside_of(e, &mut r, (w, force("address")?), before));
        (good, same.map(|_| r))
    }

    /// Runs the new program with the same input as the old one, at another address, and compares what
    /// both did. One that does something else is only written with `force`, and one that is only right at
    /// the addresses of this run with `address` as well.
    pub fn beside(&mut self, e: &Engine, r: &mut Reply, force: bool, address: bool) -> Res<()> {
        self.beside_of(e, r, (force, address), &mut None)
    }

    /// The same for several new programs in turn, for which the old one runs only once.
    fn beside_of(
        &mut self,
        e: &Engine,
        r: &mut Reply,
        (force, address): (bool, bool),
        before: &mut Option<Before>,
    ) -> Res<()> {
        if self.line.branch(self.cur.branch).tip().at == 0 {
            r.partly("the program has not run, so there is nothing to compare the new one with");
            return Ok(());
        }
        let Some((asked, raw)) = self.clean.made.clone() else { return Ok(()) };
        let new = new_files(&raw).ok_or("the new program is gone")?;
        let differs = |s: &mut Session, r: &mut Reply, text: String, only_here: bool| {
            if force || address && only_here {
                r.lines.insert(0, format!("DIFFERENT: {text}"));
                r.put("same", false);
                return Ok(());
            }
            s.clean.made = None;
            s.clean.unlike = Some(text.clone());
            let all = std::mem::take(&mut r.lines).join("\n  ");
            let word = if only_here { "address" } else { "known-wrong" };
            Err(format!("NOT WRITTEN, {text}. --force {word} writes it all the same\n{}\n  {all}", r.head))
        };
        // with fewer functions of the others, one of a library can be new that was refused before
        let is_missing = |b: &Before| new.iter().filter_map(|n| n.of).any(|base| b.library(base).is_none());
        if before.as_ref().is_none_or(is_missing) {
            let back = self.here_now();
            let old = self.old_run(&asked, &new, r.data["packed"] == true);
            self.goto(back)?;
            *before = Some(old?)
        }
        let Some(b) = before.as_mut() else { return Ok(()) };
        let mut t = match self.again(e, &new, b, Other::Places) {
            Ok(t) => t,
            Err(w) => return differs(self, r, format!("the new program {w}"), false),
        };
        let mut found = self.same(e, b, Other::Nothing, &t);
        if found.is_err() && b.did.places != t.places {
            // a program may show its own addresses, then the old one shows other ones there as well
            self.rerun(e, b, Other::Places);
            match b.on(Other::Places).map(|d| d.stand.has_run()) {
                Some(true) => found = self.same(e, b, Other::Places, &t),
                // the old one has no other place either
                Some(false) => {
                    if let Ok(n) = self.again(e, &new, b, Other::Nothing) {
                        found = self.same(e, b, Other::Nothing, &n);
                        t = n
                    }
                }
                None => {}
            }
        }
        // one that is right here but not elsewhere holds an address of this run
        let (found, only, there) = match found {
            Ok(a) => match self.right_elsewhere(e, &new, b) {
                Ok(there) => (Ok(a), None, there),
                Err(w) => (Err(w), Some("the machine is the one of this run, on another one"), true),
            },
            // the search for a wrong function needs only the first difference
            Err(u) if asked["probe"] == true && !address => (Err(u.text), None, true),
            Err(mut u) => {
                let here = self.again(e, &new, b, Other::Nothing);
                let here = here.ok().map(|n| (n.stand.has_run(), self.same(e, b, Other::Nothing, &n)));
                let right = matches!(here, Some((_, Ok(_))));
                if let Some((false, Err(why))) = here {
                    // what is in its way here matters more than what is there at another place
                    u = why
                }
                (Err(u.text), right.then_some("the libraries lie as they did now, elsewhere"), true)
            }
        };
        let found = match found {
            Ok(a) => a,
            Err(mut text) => {
                if let Some(o) = only {
                    text = format!(
                        "the new program is only right where {o} it {}",
                        text.trim_start_matches("the new program ")
                    )
                }
                if r.data["packed"] == true && r.data["left"].as_array().is_some_and(|l| !l.is_empty()) {
                    text += ". Functions that stay still run hidden code, which may only work in the packed file"
                }
                return differs(self, r, text, only.is_some());
            }
        };
        let moved = |n: &New| t.places.get(&n.of).filter(|now| b.did.places.get(&n.of) != Some(*now));
        let moved: Vec<String> = new.iter().filter_map(moved).map(|at| format!("{at:#x}")).collect();
        let other = if moved.is_empty() { String::new() } else { format!(", at {}", moved.join(" and ")) };
        let made = b.did.told.iter().zip(&t.told);
        let gone = made.clone().filter(|x| x.1.is_null()).count() as u64;
        let back = made.filter(|x| !x.1.is_null() && x.0["back"] == true).count() as u64;
        let told = &b.did.told;
        let mut calls = match back {
            0 if b.loaded && told.is_empty() => ". No function was called there".to_string(),
            0 => String::new(),
            n => format!(", and the same results of {} made by hand", some(n, "call")),
        };
        let lost = told.len() as u64 - back - gone;
        if lost > 0 {
            calls += &format!(
                ". {} made by hand did not return in either program, which compares nothing",
                some(lost, "call")
            )
        }
        if gone > 0 {
            calls += &format!(
                ". {} made by hand could not be repeated, because the function is in no file of the program",
                some(gone, "call")
            )
        }
        if b.loaded && told.is_empty() {
            r.next(format!("pretend open {}", raw["name"].as_str().unwrap_or("")));
        }
        for g in found.gaps {
            r.partly(g);
        }
        for l in new.iter().filter_map(|n| b.library(n.of?)).filter(|l| !l.stays) {
            r.partly(format!(
                "{} is not loaded any more at the end of the run, so it is not certain that the program used the new one",
                l.module.name
            ));
        }
        let how = if b.loaded { "loaded" } else { "run" };
        let beside = if new.len() > 1 { "together beside the old ones" } else { "beside the old one" };
        let more = if there { ", also on another machine" } else { "" };
        let line = format!("{how} {beside}{other}: {}{more}{calls}", found.text);
        r.put("same", true);
        r.put("beside", line.clone());
        r.lines.insert(0, line);
        Ok(())
    }
}

/// Why there was no place for a file, as far as its header and the other files tell.
fn no_room(m: &Machine, file: &[u8]) -> Option<String> {
    let pe = Pe::read(file).ok().filter(|p| !p.can_move())?;
    let end = pe.base.saturating_add(pe.size as u64);
    let other = names::modules(m).into_iter().find(|x| x.base < end && x.base.saturating_add(x.size) > pe.base);
    let other = other.map_or(String::new(), |x| format!(". {} has a part of it", x.name));
    Some(format!("without relocations it only fits to {:#x}..{end:#x}{other}", pe.base))
}

/// The part of the answer to `call` that two programs have to have in common.
fn answer(d: &Value) -> Value {
    json!({"ret": d["ret"], "float": d["float"], "back": d["back"], "changed": d["changed"]})
}

/// Arguments with the addresses that things have in another program. Numbers that lead to none stay.
fn moved(v: &Value, to: &dyn Fn(u64) -> Option<u64>) -> Value {
    match v {
        Value::Number(n) => n.as_u64().and_then(to).map_or(v.clone(), Value::from),
        Value::String(s) => moved_text(s, to).into(),
        Value::Array(l) => l.iter().map(|x| moved(x, to)).collect(),
        _ => v.clone(),
    }
}

/// The same for an expression: numbers such as `0x401000` outside of quotes.
fn moved_text(s: &str, to: &dyn Fn(u64) -> Option<u64>) -> String {
    let (mut out, mut rest) = (String::new(), s);
    let (mut quote, mut word) = (None, false);
    while let Some(c) = rest.chars().next() {
        let digits = rest.strip_prefix("0x").filter(|_| quote.is_none() && !word).map(|d| {
            let end = d.find(|c: char| !c.is_ascii_alphanumeric()).unwrap_or(d.len());
            &d[..end]
        });
        let new = digits.and_then(|d| Some((d.len(), to(u64::from_str_radix(d, 16).ok()?)?)));
        if let Some((n, new)) = new {
            out += &format!("{new:#x}");
            rest = &rest[2 + n..];
            word = true;
            continue;
        }
        let skip: usize =
            if quote.is_some() && c == '\\' { rest.chars().take(2).map(char::len_utf8).sum() } else { c.len_utf8() };
        quote = match quote {
            None => Some(c).filter(|c| matches!(c, '"' | '\'')),
            Some(q) => Some(q).filter(|q| *q != c),
        };
        word = c.is_alphanumeric() || c == '_';
        out += &rest[..skip];
        rest = &rest[skip..]
    }
    out
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::engine::Roots;
    use std::sync::Arc;

    /// open("~/f", O_CREAT | O_WRONLY | O_TRUNC, 0644), and the descriptor in ebx.
    const OPENS: &[u8] = &[
        0x48, 0xb8, b'f', 0, 0, 0, 0, 0, 0, 0, 0x50, 0x48, 0x89, 0xe7, 0xbe, 0x41, 2, 0, 0, 0xba, 0xa4, 1, 0, 0, 0xb8,
        2, 0, 0, 0, 0x0f, 0x05, 0x89, 0xc3,
    ];
    /// sub rsp, 16; clock_gettime(0, rsp); write(ebx, rsp, 16)
    const TIME: &[u8] = &[
        0x48, 0x83, 0xec, 16, 0x31, 0xff, 0x48, 0x89, 0xe6, 0xb8, 228, 0, 0, 0, 0x0f, 0x05, 0x48, 0x89, 0xe6, 0x89,
        0xdf, 0xba, 16, 0, 0, 0, 0xb8, 1, 0, 0, 0, 0x0f, 0x05,
    ];
    const EXIT: &[u8] = &[0x31, 0xff, 0xb8, 60, 0, 0, 0, 0x0f, 0x05];

    /// A system call with this number and zeros as arguments.
    fn asks(number: u8) -> Vec<u8> {
        vec![0x31, 0xff, 0x31, 0xf6, 0x31, 0xd2, 0xb8, number, 0, 0, 0, 0x0f, 0x05]
    }

    /// Writes up to 8 bytes to the descriptor in ebx.
    fn writes(text: &str) -> Vec<u8> {
        let mut word = [0; 8];
        word[..text.len()].copy_from_slice(text.as_bytes());
        // mov rax, word; push rax; mov rsi, rsp; mov edi, ebx; mov edx, length; mov eax, 1; syscall
        let end = [0x50, 0x48, 0x89, 0xe6, 0x89, 0xdf, 0xba, text.len() as u8, 0, 0, 0, 0xb8, 1, 0, 0, 0, 0x0f, 0x05];
        [&[0x48, 0xb8][..], &word, &end].concat()
    }

    /// The same to the output.
    fn prints(text: &str) -> Vec<u8> {
        // mov ebx, 1
        [vec![0xbb, 1, 0, 0, 0], writes(text)].concat()
    }

    /// Where the program of [`with_library`] has a function of its own.
    pub const OWN: u64 = 0x401080;
    /// Where the function of its library is that the first one there calls.
    pub const INNER: u64 = 0x240;
    /// Two times not edi, eight times.
    const NOTHING: [u8; 32] = [
        0xf7, 0xd7, 0xf7, 0xd7, 0xf7, 0xd7, 0xf7, 0xd7, 0xf7, 0xd7, 0xf7, 0xd7, 0xf7, 0xd7, 0xf7, 0xd7, 0xf7, 0xd7,
        0xf7, 0xd7, 0xf7, 0xd7, 0xf7, 0xd7, 0xf7, 0xd7, 0xf7, 0xd7, 0xf7, 0xd7, 0xf7, 0xd7,
    ];

    /// A program that maps `lib.so`, calls its first function with 5 and 3 and `own` with the result and 1, and ends
    /// with what that gives. The library is at rbx.
    fn mapper(own: &[u8]) -> Vec<u8> {
        let parts: [&[u8]; 11] = [
            // lea rdi, [path]; xor esi, esi; mov eax, 2; syscall
            &[0x48, 0x8d, 0x3d, 0x59, 0, 0, 0, 0x31, 0xf6, 0xb8, 2, 0, 0, 0, 0x0f, 0x05],
            // mov r8d, eax; xor edi, edi; mov esi, 1000h; mov edx, 5
            &[0x41, 0x89, 0xc0, 0x31, 0xff, 0xbe, 0, 0x10, 0, 0, 0xba, 5, 0, 0, 0],
            // mov r10d, 2; xor r9d, r9d; mov eax, 9; syscall
            &[0x41, 0xba, 2, 0, 0, 0, 0x45, 0x31, 0xc9, 0xb8, 9, 0, 0, 0, 0x0f, 0x05],
            // mov rbx, rax; add rax, 200h; mov edi, 5; mov esi, 3; call rax
            &[0x48, 0x89, 0xc3, 0x48, 0x05, 0, 2, 0, 0, 0xbf, 5, 0, 0, 0, 0xbe, 3, 0, 0, 0, 0xff, 0xd0],
            // mov edi, eax; mov esi, 1; call own
            &[0x89, 0xc7, 0xbe, 1, 0, 0, 0, 0xe8, 0x30, 0, 0, 0],
            // mov edi, eax; mov eax, 60; syscall
            &[0x89, 0xc7, 0xb8, 60, 0, 0, 0, 0x0f, 0x05],
            &[0xcc; 7],
            b"lib.so\0",
            &[0xcc; 25],
            own,
            &[0xcc; 16],
        ];
        parts.concat()
    }

    /// A library that can be mapped as it is, with `inner` as its second function.
    fn library(inner: &[u8]) -> Vec<u8> {
        // sub rsp, 8; call inner; add rsp, 8; ret
        let mut first = vec![0x48, 0x83, 0xec, 8, 0xe8, 0x37, 0, 0, 0, 0x48, 0x83, 0xc4, 8, 0xc3];
        first.resize(0x40, 0xcc);
        let code = [&first[..], inner, &[0xcc; 16]].concat();
        let len = (0x200 + code.len() as u64).to_le_bytes();
        let mut d = vec![0; 0x200];
        let mut put = |at: usize, b: &[u8]| d[at..at + b.len()].copy_from_slice(b);
        put(0, b"\x7fELF\x02\x01\x01");
        // a library for x86-64 that starts at 200h, with one row for a segment behind this header
        put(16, &[3, 0, 62, 0, 1, 0, 0, 0, 0, 2]);
        put(32, &[64]);
        put(52, &[64, 0, 56, 0, 1, 0, 64, 0]);
        // all of it, to read and to execute
        put(64, &[1, 0, 0, 0, 5, 0, 0, 0]);
        put(96, &len);
        put(104, &len);
        put(112, &[0, 0x10]);
        d.extend(code);
        d
    }

    /// lea eax, [rdi+rdi*2], and add or sub eax, esi; ret
    fn triple(then: u8) -> Vec<u8> {
        [&NOTHING[..], &[0x8d, 0x04, 0x7f, then, 0xf0, 0xc3]].concat()
    }

    /// A program with its library at the end of the run, which is code 37 = 3 * (3 * 5 - 3) + 1. The library did the
    /// part in parentheses.
    fn mapped(own: &[u8]) -> (Engine, Session) {
        let e = Engine::new(Roots { linux: None, windows: None });
        let files = json!([{"path": "lib.so", "b64": b64(&library(&triple(0x29)))}]);
        let a = json!({"raw": true, "bits": 64, "file": {"name": "tiny"}, "files": files});
        let mut s = open::open(&e, "s1", &a, mapper(own)).unwrap().0;
        s.cmd_run(&json!({})).unwrap();
        let tip = s.line.branch(0).tip();
        s.goto(tip).unwrap();
        s.cur = tip;
        assert_eq!(s.m.sys.ended.as_ref().map(|e| e.code), Some(37));
        (e, s)
    }

    fn library_of(s: &Session) -> Option<u64> {
        s.modules().iter().find(|x| x.name == "lib.so").map(|x| x.base)
    }

    /// The same with the address of the library.
    pub fn with_library() -> (Engine, Session, u64) {
        let (e, s) = mapped(&triple(0x01));
        let base = library_of(&s).unwrap();
        (e, s, base)
    }

    #[test]
    fn a_program_and_its_library_run_together() {
        let (e, mut s, base) = with_library();
        // 3 * 5, and 3 * 15 - 8
        let inner = library(&[&NOTHING[..], &[0x8d, 0x04, 0x7f, 0xc3]].concat());
        let own = mapper(&[&NOTHING[..], &[0x8d, 0x04, 0x7f, 0x83, 0xe8, 8, 0xc3]].concat());
        let mut check = |raw: Value| {
            s.clean.made = Some((json!({}), raw));
            let mut r = Reply::new("");
            s.beside(&e, &mut r, false, false).map(|_| r.lines[0].clone())
        };
        let lib = json!({"name": "lib.so", "b64": b64(&inner)});
        let both = json!({"name": "tiny", "b64": b64(&own), "beside": [lib], "more": [{"name": "lib.so", "of": base}]});
        let line = check(both).unwrap();
        assert!(line.starts_with("run together beside the old ones") && line.contains("the same end"), "{line}");
        // each of them alone does something else
        let e = check(json!({"name": "tiny", "b64": b64(&own)})).unwrap_err();
        assert!(e.starts_with("NOT WRITTEN, the new program ends with") && e.contains("the old one ends with"), "{e}");
        let e = check(json!({"name": "lib.so", "b64": b64(&inner), "of": base})).unwrap_err();
        assert!(e.starts_with("NOT WRITTEN, the new program ends with"), "{e}");
        let old = json!({"name": "lib.so", "b64": b64(&library(&triple(0x29))), "of": base});
        assert!(check(old).unwrap().starts_with("run beside the old one"))
    }

    #[test]
    fn a_library_can_be_new_only_in_a_later_try() {
        let (e, mut s, base) = with_library();
        let lib = json!({"name": "lib.so", "b64": b64(&library(&triple(0x29)))});
        let mut raw = json!({"name": "tiny", "b64": b64(&mapper(&triple(0x01)))});
        let mut before = None;
        for (of, libraries) in [(None, 0), (Some(base), 1)] {
            if let Some(of) = of {
                raw["beside"] = json!([lib]);
                raw["more"] = json!([{"name": "lib.so", "of": of}])
            }
            s.clean.made = Some((json!({}), raw.clone()));
            s.beside_of(&e, &mut Reply::new(""), (false, false), &mut before).unwrap();
            assert_eq!(before.as_ref().unwrap().libraries.len(), libraries)
        }
    }

    #[test]
    fn a_library_that_is_unloaded_before_the_end_is_replaced_too() {
        // lea r12d, [rdi+rdi*2]; add r12d, esi; mov rdi, rbx; mov esi, 1000h
        let mut own = vec![0x44, 0x8d, 0x24, 0x7f, 0x41, 0x01, 0xf4, 0x48, 0x89, 0xdf, 0xbe, 0, 0x10, 0, 0];
        // mov eax, 11; syscall; mov eax, r12d; ret
        own.extend([0xb8, 11, 0, 0, 0, 0x0f, 0x05, 0x44, 0x89, 0xe0, 0xc3]);
        let (e, mut s) = mapped(&own);
        assert_eq!(library_of(&s), None);
        let tip = s.cur;
        s.goto(Moment { at: 20, ..tip }).unwrap();
        let base = library_of(&s).unwrap();
        s.goto(tip).unwrap();
        let raw = json!({"name": "lib.so", "b64": b64(&library(&triple(0x29))), "of": base});
        s.clean.made = Some((json!({"at": "main@20"}), raw));
        let mut r = Reply::new("");
        s.beside(&e, &mut r, false, false).unwrap();
        let text = r.text();
        assert!(text.contains("incomplete") && text.contains("lib.so is not loaded any more"), "{text}")
    }

    /// Runs the first program and compares the second one with it.
    fn compared(old: &[&[u8]], new: &[&[u8]]) -> Result<Reply, String> {
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"raw": true, "bits": 64, "file": {"name": "tiny"}});
        let mut s = open::open(&e, "s1", &a, old.concat()).unwrap().0;
        s.cmd_run(&json!({})).unwrap();
        s.clean.made = Some((json!({}), json!({"b64": b64(&new.concat())})));
        let mut r = Reply::new("tiny: 1 function replaced");
        s.beside(&e, &mut r, false, false).map(|_| r)
    }

    #[test]
    fn files_have_to_be_the_same() {
        let marble = writes("marble");
        let old = [OPENS, &marble, EXIT];
        let r = compared(&old, &old).unwrap();
        assert!(r.lines[0].contains("the same end, the same changes outside (1 file), 3 system calls"), "{r:?}");
        for (new, says) in [
            (vec![OPENS, &writes("marbles"), EXIT], "writes 7 bytes to ~/f instead of 6 bytes"),
            (vec![OPENS, &writes("garble"), EXIT], "writes other bytes to ~/f, 6 bytes as before"),
            (vec![EXIT], "does not write ~/f"),
        ] {
            let e = compared(&old, &new).unwrap_err();
            assert!(e.starts_with(&format!("NOT WRITTEN, the new program {says}")), "{e}")
        }
        let e = compared(&[EXIT], &old).unwrap_err();
        assert!(e.contains("writes ~/f, which the old one does not"), "{e}")
    }

    #[test]
    fn what_the_clock_decides_in_the_old_program_is_left_out() {
        // the new program gets to the clock earlier
        let slow = [0x90u8; 5000];
        let r = compared(&[&slow, OPENS, TIME, EXIT], &[OPENS, TIME, EXIT]).unwrap();
        assert!(r.lines[0].contains("without what the old program does differently every time (~/f)"), "{r:?}");
        // it may write another time, but not nothing
        let e = compared(&[&slow, OPENS, TIME, EXIT], &[EXIT]).unwrap_err();
        assert!(e.contains("does not write ~/f"), "{e}")
    }

    #[test]
    fn a_call_of_its_own_counts_although_there_are_fewer() {
        let (id, umask, protect) = (asks(39), asks(95), asks(10));
        let old = [&id[..], &id, &id, &id, EXIT];
        let e = compared(&old, &[&id, &umask, EXIT]).unwrap_err();
        assert!(e.contains("makes 1 call of umask, which the old one never makes"), "{e}");
        // it only concerns the memory of the process
        let r = compared(&old, &[&id, &protect, EXIT]).unwrap();
        assert!(r.lines[0].contains("3 system calls instead of 5, only the new one uses mprotect"), "{r:?}");
        let r = compared(&[&id, &umask, EXIT], &[&id, EXIT]).unwrap();
        assert!(r.lines[0].contains("2 system calls instead of 3, the new one no longer uses umask"), "{r:?}")
    }

    #[test]
    fn no_output_is_not_the_start_of_one() {
        // both wait for a signal
        let (pause, marble) = (asks(34), prints("marble"));
        let r = compared(&[&marble, &pause], &[&marble, &pause]).unwrap();
        assert!(r.lines[0].contains("the same 6 bytes of output so far"), "{r:?}");
        let e = compared(&[&marble, &pause], &[&pause]).unwrap_err();
        assert!(e.contains("the new program prints nothing more instead of"), "{e}");
        let e = compared(&[&marble, &pause], &[&marble, EXIT]).unwrap_err();
        assert!(e.contains("the new program ends with") && e.contains("the old one waits"), "{e}")
    }

    #[test]
    fn addresses_in_the_arguments_of_calls_move_with_the_program() {
        let to = |n: u64| (n >> 12 == 0x401).then_some(n + 0x7000);
        let quoted = "\"0x401040 \\\" 0x401040\"";
        let args =
            json!(["0x401010", 0x401020, "x:0x401030:8+0x10", quoted, "0x4010100", 7, "f0x401050", "'0x401040'"]);
        let new = json!(["0x408010", 0x408020, "x:0x408030:8+0x10", quoted, "0x4010100", 7, "f0x401050", "'0x401040'"]);
        assert_eq!(moved(&args, &to), new);
        assert_eq!(moved(&Value::Null, &to), Value::Null)
    }

    #[test]
    fn a_call_that_cannot_be_repeated_does_not_shift_the_others() {
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"raw": true, "bits": 64, "file": {"name": "tiny"}});
        let mut s = open::open(&e, "s1", &a, EXIT.to_vec()).unwrap().0;
        let gives = |n: u64| json!({"ret": n, "back": true, "changed": []});
        s.keep_call(&json!({"function": "0x10", "args": []}), 0x10, gives(1));
        s.keep_call(&json!({"function": "f", "args": [5]}), 0x401000, gives(2));
        assert_eq!(s.other_answer(&[gives(1), gives(2)], &[Value::Null, gives(2)]), None);
        let w = s.other_answer(&[gives(1), gives(2)], &[Value::Null, gives(3)]).unwrap();
        assert_eq!(w, "f(5) gives 0x3 in the new program and gives 0x2 in the old one")
    }

    #[test]
    fn results_in_a_float_register_are_compared_as_numbers() {
        let (_, mut s, scene) = crate::clean::check::tests::ended();
        let mut l = (*s.lifted(&scene, 0x401010).unwrap()).clone();
        let part = pretend_ssa::Part { at: Spot::Vec(0), ty: pretend_ssa::Ty::F64 };
        Arc::make_mut(&mut l.f).abi.rets = vec![part];
        s.clean.lifts.insert(0x401010, Arc::new(l));
        let gives = |x: Value, ret: u64| json!({"ret": ret, "float": x, "back": true, "changed": []});
        s.keep_call(&json!({"function": "f", "args": [1.5]}), 0x401010, gives(Value::Null, 1));
        s.keep_call(&json!({"function": "f", "args": [2.5]}), 0x401010, gives(json!(0.5), 1));
        let old = [gives(Value::Null, 1), gives(json!(0.5), 1)];
        // what is left in rax means nothing
        assert_eq!(s.other_answer(&old, &[gives(Value::Null, 2), gives(json!(0.5), 3)]), None);
        let w = s.other_answer(&old, &[gives(Value::Null, 1), gives(json!(0.25), 1)]).unwrap();
        assert_eq!(w, "f(2.5) gives 0.25 in the new program and gives 0.5 in the old one");
        let w = s.other_answer(&old, &[gives(json!(4.5), 1), gives(json!(0.5), 1)]).unwrap();
        assert_eq!(w, "f(1.5) gives 4.5 in the new program and gives no new number in the old one")
    }
}
