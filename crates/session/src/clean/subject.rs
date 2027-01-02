//! Which file of a program the functions of a command belong to: the program itself, or a library that
//! came with it.

use super::scene::Scene;
use crate::names::{self, Module};
use crate::session::{Res, Session};
use crate::timeline::Moment;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// What a command names.
pub(super) struct Asked {
    pub scene: Arc<Scene>,
    /// Nothing if it is about the whole file.
    pub list: Option<Vec<u64>>,
    /// It names a single function by its name or address.
    pub single: bool,
}

enum Word {
    Hidden,
    Lifted,
    Whole,
    At(u64),
}

/// The files that belong to the program: the program itself, what came with it, and everything else
/// that is no part of the system.
fn own(mods: &[Module]) -> Vec<Module> {
    let of_system = |x: &Module| {
        let p = x.path.to_lowercase().replace('\\', "/");
        !p.contains('/') || ["c:/windows/", "/usr/", "/lib", "/bin/"].iter().any(|s| p.starts_with(s))
    };
    let came = names::came_along(mods);
    mods.iter().zip(came).filter(|(x, came)| *came || !of_system(x)).map(|x| x.0.clone()).collect()
}

impl Session {
    /// The other files of the program with functions that lead to hidden code.
    pub(super) fn hidden_elsewhere(&self, scene: &Scene) -> Vec<String> {
        let leads = |x: &Module| self.names.found.protected.iter().any(|a| x.has(*a));
        let others = own(&names::modules(&self.m)).into_iter().filter(|x| x.base != scene.module.0);
        others.filter(leads).map(|x| x.name).collect()
    }

    /// Reads the functions of a command: names, addresses, `hidden` and `lifted`, also as
    /// `library.dll!hidden`, or the name of a file for all of it. They have to be in one file, which is
    /// the program itself if none is named, or that of the recovered functions with `of_lifted`.
    pub(super) fn subject(&mut self, at: Moment, words: &[String], of_lifted: bool) -> Res<Asked> {
        let pid = self.program();
        self.goto_in(pid, at)?;
        let mods = names::modules(&self.m);
        let own = own(&mods);
        let first = mods.first().map(|x| x.base);
        let mut files: BTreeMap<u64, &str> = BTreeMap::new();
        let mut list = vec![];
        for w in words {
            let (module, rest) = w.split_once('!').map_or((None, &w[..]), |(m, r)| (Some(m), r));
            let of = |m: &str| own.iter().find(|x| names::same_module(m, &x.name)).map(|x| x.base);
            let base = module.and_then(of);
            let (word, base) = match (rest, own.iter().find(|x| x.name.eq_ignore_ascii_case(w))) {
                (_, Some(x)) => (Word::Whole, Some(x.base)),
                ("hidden", _) if base.is_some() || module.is_none() => (Word::Hidden, base),
                ("lifted", _) if base.is_some() || module.is_none() => (Word::Lifted, base),
                _ => {
                    let a = self.addr_here(w).map_err(|e| self.unknown_word(at, w, e))?;
                    (Word::At(a), own.iter().find(|x| x.has(a)).map(|x| x.base).or(first))
                }
            };
            if let Some(b) = base {
                files.entry(b).or_insert(w);
            }
            list.push(word)
        }
        let homes: BTreeSet<u64> = self.clean.lifted().values().map(|file| file.0).collect();
        let lifted = list.iter().any(|w| matches!(w, Word::Lifted)) || of_lifted && words.is_empty();
        if files.is_empty() && lifted {
            files.extend(homes.iter().filter_map(|b| Some((*b, &own.iter().find(|x| x.base == *b)?.name[..]))))
        }
        if files.len() > 1 {
            let name = |b: &u64| own.iter().find(|x| x.base == *b).map_or("", |x| &x.name);
            let all: Vec<&str> = files.keys().map(name).collect();
            return Err(format!(
                "these functions are in {}. Name those of one file at a time, all of them with {}!lifted",
                all.join(" and "),
                all[0]
            ));
        }
        let of = files.keys().next().copied().filter(|b| Some(*b) != first);
        // an address says itself what is meant, but a new file must not be one that the user did not open
        if of.is_none() && (of_lifted || !list.iter().any(|w| matches!(w, Word::At(_)))) {
            if let Some(name) = self.absent() {
                return Err(self.absence(at, &name)?);
            }
        }
        let scene = self.scene(at, of)?;
        self.goto_in(pid, at)?;
        let whole = list.iter().all(|w| matches!(w, Word::Whole));
        let single = matches!(list[..], [Word::At(_)]);
        let mut out = vec![];
        for w in list {
            match w {
                Word::At(a) => out.push(a),
                Word::Lifted => out.extend(self.lifted_in(&scene)),
                Word::Hidden => out.extend(self.hidden_functions(&scene)?.iter().map(|c| c.at)),
                Word::Whole => {}
            }
        }
        let mut seen = BTreeSet::new();
        out.retain(|a| seen.insert(*a));
        Ok(Asked { scene, list: (!whole).then_some(out), single })
    }

    /// The recovered functions of a file.
    pub(super) fn lifted_in(&self, scene: &Scene) -> Vec<u64> {
        self.clean.lifted().into_iter().filter(|x| x.1 == scene.module).map(|x| x.0).collect()
    }
}
