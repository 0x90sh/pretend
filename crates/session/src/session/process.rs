//! Commands about the program of another process, such as one that the first program filled and started. What is known
//! about each program is kept apart, because two processes can have different code at the same address.

use super::{Res, Session};
use crate::names::Names;
use crate::say::{some, Reply};
use crate::timeline::{Moment, Until};
use pretend_core::code::Block;
use pretend_core::cpu::Seen;
use pretend_core::interp::Observer;
use pretend_core::ir::Op;
use pretend_core::Cpu;
use pretend_os::machine::{Flow, Watcher};
use pretend_os::{Machine, Os};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::mem::swap;
use std::sync::Arc;

/// The commands with the option `--process`.
const COMMANDS: [&str; 3] = ["lift", "name", "clean"];
/// How often other processes may reach an address before a search for the first arrival of one gives up.
const MOST_PASSED: usize = 1_000;
const MOST_ARRIVALS: u64 = 10_000;
const MOST_NAMED: usize = 8;

/// What is known about the program of one process.
#[derive(Default)]
pub(super) struct Program {
    names: Names,
    clean: crate::clean::State,
    surveys: Vec<Arc<crate::survey::Survey>>,
    firsts: HashMap<(u32, u64, u64), Moment>,
    reads: HashMap<u64, Option<(usize, bool)>>,
    numbers: Option<crate::list::Numbers>,
    bases: HashMap<u64, Option<u64>>,
    far_main: Option<(u32, Moment)>,
    sought: Option<Moment>,
    named_at: Option<Moment>,
    asked_names: HashSet<u64>,
    ripe: Option<crate::named::Ripe>,
}

impl Program {
    /// Frees something that can be calculated again. Returns whether there was anything left.
    pub(super) fn give(&mut self) -> bool {
        if !self.surveys.is_empty() {
            self.surveys.clear();
            return true;
        }
        self.clean.give()
    }

    pub(super) fn give_packed(&mut self) -> bool {
        self.clean.give_packed()
    }

    pub(super) fn forget_names(&mut self) {
        let given = std::mem::take(&mut self.names.given);
        self.names = Names::default();
        self.names.given = given;
        (self.named_at, self.ripe) = (None, None);
        self.asked_names.clear();
        self.surveys.clear()
    }
}

/// Shows an observer only what one process does.
struct Only<'a, O> {
    pid: u32,
    on: bool,
    to: &'a mut O,
}

impl<O: Observer> Observer for Only<'_, O> {
    const OPS: bool = O::OPS;
    const BLOCKS: bool = O::BLOCKS;

    fn insn(&mut self, c: &mut Cpu, b: &Block, n: usize) -> bool {
        self.on && self.to.insn(c, b, n)
    }

    fn before(&mut self, c: &mut Cpu, o: &Op) {
        if self.on {
            self.to.before(c, o)
        }
    }

    fn after(&mut self, c: &mut Cpu, o: &Op, seen: &[Seen]) {
        if self.on {
            self.to.after(c, o, seen)
        }
    }

    fn end(&mut self, c: &mut Cpu, b: &Block) {
        if self.on {
            self.to.end(c, b)
        }
    }
}

impl<O: Watcher> Watcher for Only<'_, O> {
    const SEES: bool = O::SEES;

    fn system(&mut self, m: &mut Machine, seen: &[Seen], flows: &[Flow]) {
        // this is also called whenever another thread goes on
        self.on = m.pid() == self.pid;
        if self.on {
            self.to.system(m, seen, flows)
        }
    }
}

impl Session {
    /// The process of the program that was opened.
    pub fn first_process(&self) -> u32 {
        match &self.m.sys.os {
            Os::Windows(w) => w.first,
            Os::Linux(l) => l.first,
            _ => 0,
        }
    }

    /// The process that a command is about.
    pub fn program(&self) -> u32 {
        self.process.unwrap_or_else(|| self.first_process())
    }

    /// Does something for one process, with what is known about its program alone.
    pub fn as_process<T>(&mut self, pid: u32, work: impl FnOnce(&mut Session) -> T) -> T {
        let (old, new) = (self.process, Some(pid).filter(|p| *p != self.first_process()));
        if new == old {
            return work(self);
        }
        self.take_up(new);
        self.show_images(self.here_now().branch);
        let r = work(self);
        self.take_up(old);
        self.show_images(self.here_now().branch);
        r
    }

    pub(super) fn take_up(&mut self, process: Option<u32>) {
        if process == self.process {
            return;
        }
        let mut other = self.others.remove(&process).unwrap_or_else(|| {
            let mut names = self.names.clone();
            (names.found, names.given) = Default::default();
            Program { names, ..Program::default() }
        });
        let o = &mut other;
        swap(&mut self.names, &mut o.names);
        swap(&mut self.clean, &mut o.clean);
        swap(&mut self.surveys, &mut o.surveys);
        swap(&mut self.firsts, &mut o.firsts);
        swap(&mut self.reads, &mut o.reads);
        swap(&mut self.numbers, &mut o.numbers);
        swap(&mut self.bases, &mut o.bases);
        swap(&mut self.far_main, &mut o.far_main);
        swap(&mut self.sought, &mut o.sought);
        swap(&mut self.named_at, &mut o.named_at);
        swap(&mut self.asked_names, &mut o.asked_names);
        swap(&mut self.ripe, &mut o.ripe);
        self.others.insert(self.process, other);
        self.process = process
    }

    /// Drops what was recorded about runs, because other code counts as that of a program now.
    pub fn forget_surveys(&mut self) {
        self.surveys.clear();
        self.others.values_mut().for_each(|o| o.surveys.clear())
    }

    /// What a saved session leaves out, because it only has what is known about the first process.
    pub fn not_saved(&mut self) -> Option<String> {
        let (back, mut all) = (self.process, self.others.keys().copied().flatten().collect::<Vec<u32>>());
        all.sort_unstable();
        all.retain(|pid| {
            self.take_up(Some(*pid));
            !self.clean.given.is_empty() || !crate::clean::kept::write(self).is_null()
        });
        self.take_up(back);
        let list: Vec<String> = all.iter().take(MOST_NAMED).map(|p| p.to_string()).collect();
        let more = if all.len() > MOST_NAMED { " and others" } else { "" };
        let of = if all.len() == 1 { "process" } else { "the processes" };
        let what = format!("NOT SAVED: names and recovered functions of {of} {}{more}", list.join(", "));
        (!all.is_empty()).then_some(what)
    }

    /// Does a command for the process that `--process` names, at the last moment at which that one ran if no other is
    /// given. Without that option `clean --last` is about the process whose program was made last.
    pub fn of_process(&mut self, a: &Value, work: impl FnOnce(&mut Session) -> Res<Reply>) -> Res<Reply> {
        let last = a["last"] == true;
        let asked = a["process"].as_u64().or(self.cleaned.filter(|_| last).map(u64::from));
        let Some(asked) = asked else { return work(self) };
        let pid = self.process_named(asked)?;
        if pid == self.first_process() {
            return work(self);
        }
        let back = self.here_now();
        let mut there = back;
        let r: Res<Reply> = self.as_process(pid, |s| {
            let given = a["at"].as_str().map(|m| s.moment(m)).transpose()?;
            // a program that is made already can be asked for before its process begins
            let at = given.unwrap_or(if last { s.line.branch(s.cur.branch).tip() } else { s.cur });
            s.goto_in(pid, at)?;
            if s.m.pid() != pid {
                return Err(format!("process {pid} has not run yet at {}, --at names a later moment", s.name(at)));
            }
            let (old, here) = (s.cur, s.here_now());
            there = here;
            if given.is_none() {
                s.cur = here
            }
            let r = work(s);
            if s.cur == here {
                s.cur = old
            }
            r
        });
        self.goto(back)?;
        match r {
            Ok(mut r) => {
                // a call by hand takes the process that runs at its moment
                r.next.retain(|n| !n.starts_with("pretend call "));
                r.head = self.with_process(&r.head, pid, there);
                for l in r.lines.iter_mut().chain(&mut r.gaps).chain(&mut r.next) {
                    *l = self.with_process(l, pid, there)
                }
                r.put("process", pid);
                if a["process"].is_null() {
                    r.line(format!("made for process {pid}"));
                }
                Ok(r)
            }
            Err(e) => Err(self.with_process(&e, pid, there)),
        }
    }

    fn process_named(&mut self, asked: u64) -> Res<u32> {
        let tip = self.line.branch(self.cur.branch).tip();
        self.goto(tip)?;
        let sys = &self.m.sys;
        let all: BTreeSet<u32> = sys.log.iter().map(|e| e.pid).chain(sys.threads.iter().map(|t| t.pid)).collect();
        all.iter().copied().find(|p| *p as u64 == asked).ok_or_else(|| {
            let list: Vec<String> = all.iter().take(MOST_NAMED).map(|p| p.to_string()).collect();
            let more = if all.len() > MOST_NAMED { " and others" } else { "" };
            format!("no process {asked} ran up to {}. There are {}{more}", self.name(tip), list.join(", "))
        })
    }

    /// The commands in an answer are about the same process. `look` takes the one that runs at its moment.
    fn with_process(&self, text: &str, pid: u32, at: Moment) -> String {
        let (process, moment) = (format!(" --process {pid}"), format!(" --at {}", self.name(at).replace(',', "")));
        let mut text = text.to_string();
        for (command, option) in COMMANDS.map(|c| (c, &process)).into_iter().chain([("look", &moment)]) {
            let old = format!("pretend {command} {}", self.id);
            let (mut out, mut rest) = (String::new(), &text[..]);
            while let Some(i) = rest.find(&old) {
                let (before, behind) = rest.split_at(i + old.len());
                out += before;
                let own = behind.split("pretend ").next().unwrap_or("");
                let has = command == "look" && own.contains(" --at ");
                if !has && !behind.starts_with(|c: char| c.is_ascii_alphanumeric()) {
                    out += option
                }
                rest = behind
            }
            out += rest;
            text = out
        }
        text
    }

    /// The first arrival of a process at an address from a moment on. Others may have code of their own there.
    pub(super) fn arrival_of(&mut self, pid: u32, mut from: Moment, addr: u64) -> Res<Option<Moment>> {
        let tip = self.line.branch(from.branch).tip();
        from.at = from.at.max(self.born(pid, from.branch)?);
        for _ in 0..MOST_PASSED {
            let Some(m) = self.next_arrival(from, addr)? else { return Ok(None) };
            self.goto(m)?;
            if self.m.pid() == pid {
                return Ok(Some(m));
            }
            if m.at >= tip.at {
                return Ok(None);
            }
            from = Moment { at: m.at + 1, ..m }
        }
        Err(format!("other processes reached {addr:#x} {MOST_PASSED} times before process {pid}"))
    }

    /// The `n`th arrival of the process that a command is about, 0 for the last one.
    pub(super) fn arrival_in_order(&mut self, mut from: Moment, addr: u64, n: u64) -> Res<Option<Moment>> {
        let tip = self.line.branch(from.branch).tip();
        let mut last = None;
        for i in 1..=MOST_ARRIVALS {
            let Some(m) = self.arrival_since(from, addr)? else { return Ok(last.filter(|_| n == 0)) };
            if i == n {
                return Ok(Some(m));
            }
            last = Some(m);
            if m.at >= tip.at {
                return Ok(last.filter(|_| n == 0));
            }
            from = Moment { at: m.at + 1, ..m }
        }
        Err(format!("{addr:#x} was reached more than {MOST_ARRIVALS} times"))
    }

    /// The first arrival of a process at an address between two moments.
    pub fn arrival_between(&mut self, pid: u32, from: Moment, to: Moment, addr: u64) -> Res<Option<Moment>> {
        let until = Until { addrs: HashSet::from([addr]), count: Some(to.at), ..Default::default() };
        self.patiently(|s| {
            let _time = s.brake.within(s.limits.time);
            s.goto(from)?;
            let mut found = (s.m.cpu.regs.at() == addr).then_some(from);
            if found.is_none() {
                found = s.search(from, &until)?
            }
            for _ in 0..MOST_PASSED {
                let Some(m) = found else { return Ok(None) };
                if s.m.pid() == pid {
                    return Ok(Some(m));
                }
                found = s.search(m, &until)?
            }
            Err(format!("other processes reached {addr:#x} {MOST_PASSED} times before process {pid}"))
        })
    }

    /// Like `follow`, without what other processes do in between if a command is about one of several.
    pub fn follow_own<O: Watcher>(&mut self, from: Moment, to: Moment, obs: &mut O) -> Res<Moment> {
        let Some(pid) = self.process else { return self.follow(from, to, obs) };
        self.goto(from)?;
        let on = self.m.pid() == pid;
        self.follow(from, to, &mut Only { pid, on, to: obs })
    }

    /// Writes the program of the process that the command is about.
    pub fn clean_here(&mut self, e: &crate::engine::Engine, a: &Value) -> Res<Reply> {
        let r = match self.process {
            Some(_) => self.clean_alone(a)?,
            None => self.clean_beside(e, a)?,
        };
        if a["last"] != true {
            self.cleaned = self.process
        }
        Ok(r)
    }

    /// Writes the program of a process that the first one started. It gets its memory and its input from there, so it
    /// cannot run beside the old one, and nothing shows whether hidden code still works in the new file.
    pub fn clean_alone(&mut self, a: &Value) -> Res<Reply> {
        let mut r = self.cmd_clean(a)?;
        if a["last"] == true || a["only_names"] == true {
            return Ok(r);
        }
        if !crate::clean::make::forced(a, "unchecked")? {
            // `--last` must not give what was refused here
            let made = self.clean.made.take();
            let stay = self.stays_hidden(a, &r.data, made.as_ref().map(|m| &m.1["of"]))?;
            if !stay.is_empty() {
                let list: Vec<String> = stay.iter().take(MOST_NAMED).map(|a| format!("{a:#x}")).collect();
                return Err(format!(
                    "NOT WRITTEN, {} would still run hidden code, which often works only in this process, and the new program cannot run beside the old one to show it: {}{}. --force unchecked writes it all the same",
                    some(stay.len() as u64, "function"),
                    list.join(", "),
                    if stay.len() > MOST_NAMED { " and others" } else { "" }
                ));
            }
            self.clean.made = made
        }
        r.partly("the new program did not run beside the old one, which gets its memory and its input from the process that started it. Its functions were compared one by one");
        Ok(r)
    }

    /// Functions that still lead to hidden code in the new files of an unpacked program. `of` is the library that the
    /// file replaces if there is only one.
    fn stays_hidden(&mut self, a: &Value, new: &Value, of: Option<&Value>) -> Res<Vec<u64>> {
        let places = |v: &Value| -> Vec<u64> {
            v.as_array().into_iter().flatten().filter_map(|f| f["at"].as_u64().or(f.as_u64())).collect()
        };
        let done: Vec<u64> = ["functions", "unused"].iter().flat_map(|k| places(&new[*k])).collect();
        let packed = |f: &Value| (f["packed"] == true).then(|| f["of"].as_u64());
        let files: Vec<Option<u64>> = match new["files"].as_array() {
            Some(all) => all.iter().filter_map(packed).collect(),
            None => packed(&json!({"packed": new["packed"], "of": of})).into_iter().collect(),
        };
        let mut stay = vec![];
        for base in files {
            let library = base.and_then(|b| self.modules().into_iter().find(|x| x.base == b));
            let ask = json!({"at": a["at"], "time": a["time"], "functions": library.map(|x| x.name)});
            let all = self.cmd_lift(&ask)?;
            let hidden = all.data["functions"].as_array().into_iter().flatten();
            let hidden = hidden.filter(|f| f["why"] != "recovered on request").filter_map(|f| f["at"].as_u64());
            stay.extend(hidden.filter(|a| !done.contains(a)))
        }
        Ok(stay)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Engine, Roots};

    #[test]
    fn commands_in_an_answer_name_the_process() {
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"file": {"name": "loop"}, "raw": true});
        let s = crate::open::open(&e, "s1", &a, vec![0x48, 0xff, 0xc0, 0xeb, 0xfb]).unwrap().0;
        let with = |t: &str| s.with_process(t, 7, Moment { branch: 0, at: 1234 });
        assert_eq!(
            with("pretend lift s1 f, pretend lift s12, pretend calls s1 or pretend clean s1"),
            "pretend lift s1 --process 7 f, pretend lift s12, pretend calls s1 or pretend clean s1 --process 7"
        );
        assert_eq!(
            with("pretend look s1 regs, pretend look s1 code:f --at now-1"),
            "pretend look s1 --at main@1234 regs, pretend look s1 code:f --at now-1"
        )
    }

    #[test]
    fn a_program_that_was_not_run_beside_the_old_one_says_so() {
        let (_e, mut s, _) = crate::clean::check::tests::ended();
        let r = s.clean_alone(&json!({"functions": ["0x401030"], "force": "unchecked", "save": "tiny"})).unwrap();
        assert!(r.text().contains("the new program did not run beside the old one"), "{}", r.text());
        assert!(r.data["same"].is_null() && s.clean.made.is_some())
    }

    #[test]
    fn the_program_made_last_can_be_that_of_another_process() {
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"raw": true, "bits": 64, "file": {"name": "tiny"}});
        // mov eax, 57; syscall; xor edi, edi; mov eax, 60; syscall
        let code = vec![0xb8, 57, 0, 0, 0, 0x0f, 0x05, 0x31, 0xff, 0xb8, 60, 0, 0, 0, 0x0f, 0x05];
        let mut s = crate::open::open(&e, "s1", &a, code).unwrap().0;
        s.cmd_run(&json!({})).unwrap();
        let (first, sys) = (s.first_process(), &s.m.sys);
        let threads = sys.threads.iter().map(|t| t.pid);
        let pid = sys.log.iter().map(|e| e.pid).chain(threads).find(|p| *p != first).unwrap();
        let made = |name: &str| Some((json!({}), json!({"name": name})));
        s.clean.made = made("first");
        s.as_process(pid, |s| s.clean.made = made("second"));
        s.cleaned = Some(pid);
        // before the other process begins
        s.cur = Moment { branch: 0, at: 0 };
        let mut last = |a: Value| s.of_process(&a, |s| s.cmd_clean(&a)).unwrap();
        let r = last(json!({"last": true}));
        assert!(r.data["raw"]["name"] == "second" && r.data["process"] == pid, "{r:?}");
        assert!(r.text().contains(&format!("made for process {pid}")), "{}", r.text());
        assert_eq!(last(json!({"last": true, "process": pid})).data["raw"]["name"], "second");
        assert_eq!(last(json!({"last": true, "process": first})).data["raw"]["name"], "first")
    }

    #[test]
    fn a_new_program_of_the_first_process_is_the_last_one_again() {
        let (e, mut s, _) = crate::clean::check::tests::ended();
        s.cleaned = Some(7);
        s.clean_here(&e, &json!({"functions": ["0x401010"], "force": "unchecked"})).unwrap();
        assert_eq!(s.cleaned, None)
    }

    #[test]
    fn what_was_freed_of_another_process_is_still_not_saved() {
        let (_e, mut s, _) = crate::clean::check::tests::ended();
        assert_eq!(s.not_saved(), None);
        s.cmd_lift(&json!({"functions": ["0x401010"]})).unwrap();
        let clean = std::mem::take(&mut s.clean);
        s.others.insert(Some(7), Program { clean, ..Program::default() });
        s.others.insert(Some(8), Program::default());
        s.shrink();
        assert!(s.others[&Some(7)].clean.lifts.is_empty());
        let text = s.not_saved().unwrap();
        assert!(text.ends_with(" of process 7"), "{text}");
        assert!(s.process.is_none() && s.clean.lifts.is_empty() && s.others.len() == 2)
    }

    #[test]
    fn hidden_functions_that_stay_in_an_unpacked_program_are_found() {
        let (_e, mut s, _) = crate::clean::check::tests::ended();
        let mut found = (*s.names.found).clone();
        found.protected.push(0x401010);
        s.names.found = Arc::new(found);
        let stay = |s: &mut Session, new: Value| s.stays_hidden(&json!({}), &new, None).unwrap();
        assert!(stay(&mut s, json!({"packed": true})).contains(&0x401010));
        assert!(!stay(&mut s, json!({"packed": true, "functions": [{"at": 0x401010}]})).contains(&0x401010));
        assert!(!stay(&mut s, json!({"packed": true, "unused": [0x401010]})).contains(&0x401010));
        // the old code of a program that was never packed works in its new file as well
        assert!(stay(&mut s, json!({})).is_empty())
    }
}
