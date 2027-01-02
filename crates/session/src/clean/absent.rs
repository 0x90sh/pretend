//! A file that is not loaded at the moment of a command: what to say, and when it was there.

use crate::names;
use crate::session::{Res, Session};
use crate::timeline::Moment;
use pretend_os::event::What;
use pretend_os::kernel;

fn file_name(p: &str) -> &str {
    p.rsplit(['\\', '/']).next().unwrap_or(p)
}

fn is_file(w: &str) -> bool {
    let w = w.to_lowercase();
    [".dll", ".exe", ".sys", ".so"].iter().any(|x| w.ends_with(x)) || w.contains(".so.")
}

impl Session {
    /// The opened library or driver, if it is not loaded here. Then the first file is the program that loads the
    /// library, or the kernel, and not what the user means.
    pub(super) fn absent(&self) -> Option<String> {
        if self.program() != self.first_process() {
            return None;
        }
        let first = names::modules(&self.m).into_iter().next()?;
        let starter = first.name.eq_ignore_ascii_case(crate::open::HOST);
        let kernel = self.first_process() == kernel::SYSTEM
            && kernel::is_alone(&self.m)
            && names::asked_drivers(&self.m).is_empty()
            && !self.m.images.iter().any(|i| i.base == first.base);
        (starter || kernel).then(|| file_name(&self.file).into())
    }

    fn has_file(&self, name: &str) -> bool {
        let is_own = name.eq_ignore_ascii_case(file_name(&self.file));
        names::modules(&self.m).iter().any(|x| x.name.eq_ignore_ascii_case(name))
            && !(is_own && self.absent().is_some())
    }

    /// The first and the last moment of the time in which a file was loaded: the last one before a moment, or else the
    /// first one after it.
    fn time_of(&mut self, at: Moment, name: &str) -> Res<Option<(Moment, Moment)>> {
        let tip = self.line.branch(at.branch).tip();
        self.goto(tip)?;
        let is_it = |w: &What| matches!(w, What::Module { name: n, .. } if file_name(n).eq_ignore_ascii_case(name));
        let loads: Vec<u64> = self.m.sys.log.iter().filter(|e| is_it(&e.what)).map(|e| e.at).collect();
        let before = loads.iter().copied().filter(|n| *n <= at.at).last();
        let Some(load) = before.or(loads.first().copied()) else { return Ok(None) };
        let end = if before.is_some() { at.at } else { tip.at };
        let pid = self.program();
        let mut is_there = |n: u64| -> Res<bool> {
            self.brake.check()?;
            self.goto_in(pid, Moment { at: n, ..at })?;
            Ok(self.has_file(name))
        };
        // it is announced before it is in the list
        let (mut first, mut step) = (load, 1);
        while !is_there(first)? {
            first = load.saturating_add(step);
            step *= 2;
            if first > end {
                return Ok(None);
            }
        }
        let (mut last, mut gone) = (first, end);
        if is_there(end)? {
            last = end
        }
        while last < end && gone - last > 1 {
            let n = last + (gone - last) / 2;
            if is_there(n)? {
                last = n
            } else {
                gone = n
            }
        }
        Ok(Some((Moment { at: first, ..at }, Moment { at: last, ..at })))
    }

    /// Says that a file is not loaded and which moment has it.
    pub(super) fn absence(&mut self, at: Moment, name: &str) -> Res<String> {
        let time = self.time_of(at, name)?;
        Ok(self.say_absent(at, name, time))
    }

    fn say_absent(&self, at: Moment, name: &str, time: Option<(Moment, Moment)>) -> String {
        let here = format!("{name} is not loaded at {}", self.name(at));
        let Some((a, b)) = time else {
            return format!("{here}, and the run did not load it. pretend run {} goes on", self.id);
        };
        let was = if a.at > at.at { "is later," } else { "was" };
        let (a, b) = (self.name(a), self.name(b));
        format!("{here}. It {was} from {a} to {b}, so add --at {b}")
    }

    /// Why a word that should name functions means nothing at a moment.
    pub(super) fn unknown_word(&mut self, at: Moment, w: &str, e: String) -> String {
        let (file, absent) = (w.split('!').next().unwrap_or(w), self.absent());
        let mods = names::modules(&self.m);
        if !is_file(file) {
            return absent.and_then(|own| self.absence(at, &own).ok()).unwrap_or(e);
        }
        if mods.iter().any(|x| names::same_module(file, &x.name)) {
            return e;
        }
        let is_own = absent.is_some_and(|own| own.eq_ignore_ascii_case(file));
        match self.time_of(at, file) {
            Ok(None) if !is_own => format!("no file of the program is called {file}"),
            Ok(time) => self.say_absent(at, file, time),
            Err(_) => e,
        }
    }
}
