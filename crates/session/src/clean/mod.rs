//! Turns protected functions back into readable and working code: lists them, recovers them, compares
//! them with the original, and writes a program with the new functions in place of the old ones.

pub mod abi;
mod absent;
pub mod beside;
pub mod caught;
pub mod check;
pub mod choose;
pub mod differ;
pub mod given;
pub mod guess;
pub mod kept;
pub mod keys;
pub mod lift;
pub mod list;
pub mod make;
mod numbers;
mod other;
pub mod pass;
pub mod path;
pub mod results;
pub mod scene;
mod seek;
pub mod seen;
pub mod show;
pub mod stage;
pub mod steady;
pub mod subject;
pub mod through;
pub mod tries;
pub mod used;
mod uses;
pub mod world;

use crate::timeline::Moment;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Weak};

/// Calls a function for every value that is part of a block.
fn each(f: &pretend_ssa::Func, mut of: impl FnMut(pretend_ssa::Val)) {
    f.blocks.iter().flat_map(|b| b.params.iter().chain(&b.insts)).for_each(|v| of(*v))
}

/// What `lift` and `clean` may take for one function if no time was given. Before that it ends by its
/// steps, which are the same on every computer.
const PATIENCE: std::time::Duration = std::time::Duration::from_secs(600);

/// What a session keeps about the recovered functions of its program.
#[derive(Default)]
pub struct State {
    pub given: given::Given,
    /// By moment, end of the run, and the file if it is not the program itself, with the list of names that each was
    /// made with. Being kept here, the address of that list cannot become the one of another list.
    scenes: Vec<((Moment, Moment, Option<u64>), Weak<crate::named::List>, Arc<scene::Scene>)>,
    /// Interpreters in the program, by branch and end of the run.
    machines: HashMap<(u32, u64), scene::Machines>,
    seen_key: Option<Moment>,
    seen: seen::Arrivals,
    /// With the scene that each was followed in.
    trails: HashMap<Moment, (Weak<scene::Scene>, Arc<seen::Trail>)>,
    pub lifts: BTreeMap<u64, Arc<lift::Lift>>,
    /// The same as bytes, also of those that were dropped to free memory.
    pub(crate) packed: BTreeMap<u64, lift::packed::Packed>,
    /// The file that the running command writes them to.
    pub(crate) saving: Option<lift::packed::Saving>,
    /// How many of them could not be used.
    unfit: u64,
    /// Functions whose result was dropped to free memory, with their file. They still count as recovered.
    dropped: BTreeMap<u64, (u64, u64)>,
    /// The functions as they were shown last, with the names in the text. Without names the numbers in
    /// the text are those of the values. A new text can have other names, so nothing replaces this.
    shown: BTreeMap<u64, (Arc<pretend_ssa::Func>, Option<Vec<(String, pretend_ssa::Val)>>)>,
    /// The user gave a time, so the clock decides when recovery stops and not the number of steps.
    by_clock: bool,
    /// Functions that a limit stopped, they come last the next time.
    slow: BTreeSet<u64>,
    /// Functions that could not be recovered, with the reason.
    failed: BTreeMap<u64, String>,
    /// The options that were last used for a function.
    wants: BTreeMap<u64, lift::Want>,
    /// The calls made by hand, which a new library gets as well.
    calls: Vec<beside::ByHand>,
    /// The files that `clean` wrote last.
    pub made: Option<(Value, Value)>,
    sources: Option<make::Sources>,
    /// What the new program did otherwise than the old one, if it was refused for that.
    unlike: Option<String>,
}

impl State {
    /// Frees something that can be calculated again, the cheapest first. Returns whether there was anything left.
    pub(crate) fn give(&mut self) -> bool {
        let n = self.scenes.len();
        // one that a recovered function uses frees nothing as long as that function is there
        self.scenes.retain(|s| Arc::strong_count(&s.2) > 1);
        if self.scenes.len() < n {
            return true;
        }
        if !self.seen.all.is_empty() || !self.seen.others.is_empty() {
            self.seen = Default::default();
            return true;
        }
        if !self.trails.is_empty() {
            self.trails.clear();
            return true;
        }
        if self.lifts.is_empty() {
            return false;
        }
        self.dropped.extend(self.lifts.iter().map(|(at, l)| (*at, l.scene.module)));
        self.keep();
        self.lifts.clear();
        self.scenes.clear();
        true
    }

    /// Frees the functions as bytes too, which take long to recover. Returns whether there were any.
    pub(crate) fn give_packed(&mut self) -> bool {
        !std::mem::take(&mut self.packed).is_empty()
    }

    /// The recovered functions with their files, also those whose result was dropped to free memory.
    fn lifted(&self) -> BTreeMap<u64, (u64, u64)> {
        let mut all = self.dropped.clone();
        all.retain(|at, _| !self.failed.contains_key(at));
        all.extend(self.lifts.iter().map(|(at, l)| (*at, l.scene.module)));
        all
    }
}

#[cfg(test)]
mod tests {
    use super::check::tests::ended;
    use super::*;
    use crate::session::Session;
    use serde_json::json;

    fn show(s: &mut Session) -> String {
        let r = s.cmd_lift(&json!({"functions": ["0x401010"]})).unwrap();
        r.data["code"].as_str().unwrap().to_string()
    }

    #[test]
    fn what_was_recovered_is_freed_and_comes_back() {
        let (_e, mut s, scene) = ended();
        let text = show(&mut s);
        let shown = s.clean.shown[&0x401010].1.clone().unwrap();
        let scene = Arc::downgrade(&{ scene });
        let mut left = 10;
        while s.clean.give() {
            left -= 1;
            assert!(left > 0)
        }
        assert!(scene.upgrade().is_none() && s.clean.lifts.is_empty() && s.clean.scenes.is_empty());
        assert_eq!(s.clean.lifted().into_keys().collect::<Vec<u64>>(), [0x401010]);
        // the names in the text still mean the same values
        s.cmd_name(&json!({"target": format!("0x401010.{}", shown[0].0), "name": "own_name"})).unwrap();
        s.cmd_name(&json!({"target": "0x401010.own_name", "forget": true})).unwrap();
        assert_eq!(show(&mut s), text);
        s.shrink();
        assert!(s.clean.lifts.is_empty() && !s.clean.give())
    }

    #[test]
    fn a_session_gives_the_recovered_functions_before_its_snapshots() {
        let (_e, mut s, scene) = ended();
        drop(scene);
        show(&mut s);
        s.surveys.clear();
        assert!(s.give() && !s.small);
        while !s.clean.lifts.is_empty() {
            assert!(s.give() && !s.small)
        }
        assert!(s.give() && s.small && !s.clean.packed.is_empty());
        assert!(s.give() && s.clean.packed.is_empty() && !s.give())
    }
}
