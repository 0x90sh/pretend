//! Recovered functions as bytes. They stay when the functions themselves are dropped to free memory, and go into a
//! saved session. Scenes are not in them, they are made again and have to be the same.

use super::*;
use crate::brake::spare;
use crate::clean::scene::Home;
use crate::clean::State;
use crate::states::Blocks;
use pretend_keep::{pack, Bad, In, Out, State as _};
use std::sync::Weak;
use std::time::Instant;

/// Bytes of one function before they are packed.
const MOST: usize = 512 << 20;

/// What the comparison said and how long it took, if it was cut short. It comes after the function and can go on later.
type Compared = (Option<Checked>, Option<Duration>);

/// How often a command that saves its functions while it works writes them.
const OFTEN_SAVED: Duration = Duration::from_secs(30);
/// Functions that such a command recovers before it looks whether it is time to write.
pub(super) const AT_ONCE: usize = 48;

/// Takes parts of a file while a command is still running.
pub type Sink = Arc<dyn Fn(&[u8]) -> bool + Send + Sync>;

/// The file that a command saves its functions to while it works.
pub struct Saving {
    key: String,
    to: Sink,
    blocks: Option<Blocks>,
    last: Instant,
    often: Duration,
}

impl Saving {
    pub fn new(key: &str, to: Sink) -> Saving {
        Saving { key: key.into(), to, blocks: None, last: Instant::now(), often: OFTEN_SAVED }
    }
}

/// What other functions have to know about one. It is there without unpacking the function.
#[derive(Clone, Keep)]
pub struct Around {
    /// Its convention, if that counts as long as no comparison speaks against it.
    abi: Option<Abi>,
    /// What it reads of the results of each function that it calls.
    pub calls: BTreeMap<u64, results::Reads>,
}

impl Around {
    fn new(l: &Lift) -> Around {
        let called = l.f.calls.iter().filter_map(|c| if let To::Code(a) = c.to { Some(a) } else { None });
        Around {
            abi: l.may_be_sure().then(|| l.f.abi.clone()),
            calls: called.filter_map(|a| Some((a, results::read_in(&l.f, a)?))).collect(),
        }
    }
}

#[derive(Clone)]
pub struct Packed {
    /// The file that it is in.
    pub module: (u64, u64),
    rules: usize,
    given: u64,
    labels: u64,
    bytes: Arc<Vec<u8>>,
    pub around: Arc<Around>,
    compared: Compared,
    of: Weak<Lift>,
}

/// What a saved session says about a function.
#[derive(Clone, Keep)]
pub enum News {
    /// The file, whether the names in it are those of the session, the bytes, what others know, and the comparison.
    Function((u64, u64), bool, Vec<u8>, Around, Compared),
    Compared(Compared),
    Gone,
}

impl News {
    pub fn len(&self) -> usize {
        100 + if let News::Function(_, _, b, ..) = self { b.len() } else { 0 }
    }
}

impl Packed {
    fn new(l: &Arc<Lift>) -> Option<Packed> {
        let mut o = Out::default();
        l.put(&mut o)?;
        let b = Some(o.done()).filter(|b| b.len() < MOST)?;
        Some(Packed {
            module: l.scene.module,
            rules: l.rules,
            given: l.given,
            labels: l.labels,
            bytes: Arc::new(pack::pack(&b)),
            around: Arc::new(Around::new(l)),
            compared: l.compared(),
            of: Arc::downgrade(l),
        })
    }

    fn is_of(&self, l: &Arc<Lift>) -> bool {
        self.of.as_ptr() == Arc::as_ptr(l)
    }

    /// What is different from an earlier state.
    pub fn news(&self, old: Option<&Packed>) -> Option<News> {
        match old {
            Some(o) if Arc::ptr_eq(&o.bytes, &self.bytes) && o.labels == self.labels => {
                (o.compared != self.compared).then(|| News::Compared(self.compared.clone()))
            }
            _ => {
                let (named, b, around) = (self.labels == NAMED, self.bytes.to_vec(), (*self.around).clone());
                Some(News::Function(self.module, named, b, around, self.compared.clone()))
            }
        }
    }

    /// Its convention, if that counts for those that call it.
    pub fn sure(&self) -> Option<&Abi> {
        self.around.abi.as_ref().filter(|_| self.compared.0.as_ref().is_none_or(|c| c.bad.is_none()))
    }

    pub fn is_compared(&self) -> bool {
        self.compared.0.is_some()
    }
}

impl Lift {
    fn compared(&self) -> Compared {
        (lock(&self.checked).clone(), *lock(&self.cut))
    }

    /// Nothing if a part of what it was made from is not in memory any more.
    fn put(&self, o: &mut Out) -> Option<()> {
        // all fields by name, so that a new one cannot be forgotten here
        let Lift { at, scene, raw, f, open, catches, cleans, steps, hidden, keys, assumed, trusted, fixed, .. } = self;
        let Lift { passes, size, refused, unused, short, partial, calls, others, differs, .. } = self;
        let Lift { moved, code, plain, found, want, checked: _, cut: _, rules: _, given: _, labels: _, .. } = self;
        let sum = found.view.used.sum(&found.view.s)?;
        (scene.home(), found.view.s.home(), sum.0, sum.1).put(o);
        found.put(o, raw.calls.iter().chain(&f.calls).map(|c| c.to));
        (*at, raw.clone(), f.clone(), open.clone()).put(o);
        (*catches, *cleans, *steps, *hidden, *partial, *moved).put(o);
        (keys.clone(), assumed.clone(), trusted.clone(), fixed.clone()).put(o);
        (passes.clone(), *size, refused.clone(), unused.clone()).put(o);
        (*short, calls.clone()).put(o);
        (others.clone(), differs.clone(), code.clone(), plain.clone(), want.clone()).put(o);
        Some(())
    }

    fn get(i: &mut In, scene: Arc<Scene>, found: Found, p: &Packed) -> Result<Lift, Bad> {
        let (at, raw, f, open) = pretend_keep::State::get(i)?;
        let (catches, cleans, steps, hidden, partial, moved) = pretend_keep::State::get(i)?;
        let (keys, assumed, trusted, fixed) = pretend_keep::State::get(i)?;
        let (passes, size, refused, unused) = pretend_keep::State::get(i)?;
        let (short, calls) = pretend_keep::State::get(i)?;
        let (others, differs, code, plain, want) = pretend_keep::State::get(i)?;
        let (checked, cut) = p.compared.clone();
        let (checked, cut) = (Arc::new(Mutex::new(checked)), Arc::new(Mutex::new(cut)));
        let (found, rules, given, labels) = (Arc::new(found), p.rules, p.given, p.labels);
        Ok(Lift {
            at,
            scene,
            raw,
            f,
            open,
            catches,
            cleans,
            steps,
            hidden,
            keys,
            assumed,
            trusted,
            fixed,
            passes,
            size,
            refused,
            unused,
            checked,
            cut,
            short,
            partial,
            calls,
            others,
            differs,
            moved,
            code,
            plain,
            found,
            want,
            rules,
            given,
            labels,
        })
    }
}

/// The version of the names in a function that has those of the session it was saved with.
const NAMED: u64 = u64::MAX;

impl State {
    /// Packs the functions that are new since the last time.
    pub(crate) fn keep(&mut self) {
        let all = self.now_packed();
        // what could not be packed must not stay as it was before
        self.packed.retain(|at, _| !self.lifts.contains_key(at));
        self.packed.extend(all)
    }

    fn now_packed(&self) -> Vec<(u64, Packed)> {
        let list: Vec<&Arc<Lift>> = self.lifts.values().collect();
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        let one = |l: &&Arc<Lift>| match self.packed.get(&l.at).filter(|p| p.is_of(l)) {
            Some(p) => Some((l.at, Packed { compared: l.compared(), ..p.clone() })),
            None => Some((l.at, Packed::new(l)?)),
        };
        side_by_side(&list, cores / 2, one).into_iter().flatten().collect()
    }

    /// The functions that are only there as bytes.
    pub(in crate::clean) fn only_packed(&self) -> impl Iterator<Item = (u64, &Packed)> {
        self.packed.iter().filter(|x| !self.lifts.contains_key(x.0)).map(|(at, p)| (*at, p))
    }

    /// Forgets a function, which is recovered again.
    pub(crate) fn forget(&mut self, at: u64) -> Option<Arc<Lift>> {
        self.packed.remove(&at);
        self.lifts.remove(&at)
    }

    /// The functions that a saved session can have. They were made with the rules and the names of now.
    pub(crate) fn to_save(&self, rules: usize) -> BTreeMap<u64, Packed> {
        let old = self.only_packed().map(|(at, p)| (at, p.clone()));
        let all = old.chain(self.now_packed()).filter(|(_, p)| p.rules == rules && p.given == self.given.meaning);
        let named = |p: &Packed| if p.labels == self.given.version { NAMED } else { 0 };
        all.map(|(at, p)| (at, Packed { labels: named(&p), ..p })).collect()
    }

    /// Takes the functions of a saved session.
    pub(crate) fn take(&mut self, all: Vec<(u64, News)>, rules: usize) {
        for (at, x) in all {
            match x {
                News::Function(module, named, bytes, around, compared) => {
                    let labels = if named { self.given.version } else { NAMED };
                    let (given, of) = (self.given.meaning, Weak::new());
                    let (bytes, around) = (Arc::new(bytes), Arc::new(around));
                    self.dropped.insert(at, module);
                    self.packed.insert(at, Packed { module, rules, given, labels, bytes, around, compared, of });
                }
                News::Compared(c) => {
                    if let Some(p) = self.packed.get_mut(&at) {
                        p.compared = c
                    }
                }
                News::Gone => {
                    self.dropped.remove(&at);
                    self.packed.remove(&at);
                }
            }
        }
    }
}

impl Session {
    /// Brings back functions that were packed, with those that they call, because what is known of them decides whether
    /// a caller is still right.
    pub(in crate::clean) fn restore(&mut self, list: &[u64]) -> Res<()> {
        let (mut open, mut seen) = (list.to_vec(), BTreeSet::new());
        while let Some(at) = open.pop() {
            if seen.insert(at) {
                self.unpack(at)?;
                let calls = self.clean.lifts.get(&at).into_iter().flat_map(|l| &l.f.calls);
                open.extend(calls.filter_map(|c| if let To::Code(a) = c.to { Some(a) } else { None }))
            }
        }
        Ok(())
    }

    /// Writes the session as it is now. The functions that are recovered from here on come behind it.
    pub(super) fn begin_saving(&mut self) -> Res<()> {
        let Some(mut x) = self.clean.saving.take() else { return Ok(()) };
        if self.program() != self.first_process() {
            return Err("--save keeps only what is known about the first process".into());
        }
        let (b, blocks) = crate::save::write_first(self, Some(&x.key));
        if blocks.is_none() {
            return Err("recovered functions cannot be signed here, so --save would not keep them".into());
        }
        (x.to)(&b);
        (x.blocks, x.last) = (blocks, Instant::now());
        self.clean.saving = Some(x);
        Ok(())
    }

    /// Writes what was recovered and compared since the last time, if that was long ago.
    pub(super) fn save_more(&mut self, now: bool) {
        let Some(mut x) = self.clean.saving.take() else { return };
        if let Some(blocks) = x.blocks.as_mut().filter(|_| now || x.last.elapsed() >= x.often) {
            self.clean.keep();
            let b = blocks.next(self.clean.to_save(self.rules.version));
            if !b.is_empty() {
                (x.to)(&b);
            }
            x.last = Instant::now()
        }
        self.clean.saving = Some(x)
    }

    fn unpack(&mut self, at: u64) -> Res<()> {
        if self.clean.lifts.contains_key(&at) {
            return Ok(());
        }
        let Some(p) = self.clean.packed.get(&at).cloned() else { return Ok(()) };
        self.brake.check()?;
        if p.rules != self.rules.version || p.given != self.clean.given.meaning {
            self.clean.packed.remove(&at);
            return Ok(());
        }
        match self.read_packed(at, &p)? {
            Some(l) => {
                let l = Arc::new(l);
                self.clean.packed.insert(at, Packed { of: Arc::downgrade(&l), ..p });
                self.clean.lifts.insert(at, l);
            }
            None => {
                self.clean.packed.remove(&at);
                self.clean.unfit += 1
            }
        }
        Ok(())
    }

    /// Nothing if it does not fit to what the session has at that moment.
    fn read_packed(&mut self, at: u64, p: &Packed) -> Res<Option<Lift>> {
        let Ok(b) = pack::unpack(&p.bytes, MOST.min(spare() as usize / 2)) else { return Ok(None) };
        let mut i = In::plain(&b);
        let Ok((home, other, a, b)) = <(Home, Home, u64, u64)>::get(&mut i) else { return Ok(None) };
        let Some(scene) = self.scene_of(&home)? else { return Ok(None) };
        let then = if other == home { Some(scene.clone()) } else { self.scene_of(&other)? };
        let Some(then) = then else { return Ok(None) };
        let paths = self.rules.clone().paths(|n| self.addr(n).ok());
        let guide = |w: &Want| Guide::new(paths, w.constant.clone());
        let l = Found::get(&mut i, then.clone(), guide).and_then(|f| Lift::get(&mut i, scene, f, p));
        let Ok(l) = l else { return Ok(None) };
        let is_same = l.found.view.used.sum(&then).is_some_and(|s| (s.0, s.1) == (a, b));
        let is_valid = check(&l.raw).is_empty() && check(&l.f).is_empty();
        Ok(Some(l).filter(|l| l.at == at && i.is_empty() && is_same && is_valid))
    }
}

#[cfg(test)]
mod tests {
    use super::{Crew, Saving, Sink};
    use crate::brake::lock;
    use crate::clean::check::tests::ended;
    use crate::clean::lift::Lift;
    use crate::engine::{Caller, Engine, Roots};
    use crate::session::Session;
    use crate::timeline::Moment;
    use pretend_recover::Area;
    use serde_json::{json, Value};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    const MARK: &str = "only the first recovery said this";

    /// Marks a result, so that one that was recovered again can be told from it.
    fn mark(s: &mut Session, at: u64) {
        let old = s.clean.lifts[&at].clone();
        let refused = vec![MARK.to_string()];
        s.clean.lifts.insert(at, Arc::new(Lift { refused, ..(*old).clone() }));
    }

    fn lift(s: &mut Session, list: &[u64]) -> String {
        let list: Vec<String> = list.iter().map(|a| format!("{a:#x}")).collect();
        s.cmd_lift(&json!({"functions": list})).unwrap().text()
    }

    fn lifted(list: &[u64]) -> (Engine, Session) {
        let (e, mut s, _) = ended();
        lift(&mut s, list);
        list.iter().for_each(|a| mark(&mut s, *a));
        (e, s)
    }

    /// An engine with this key that opens a saved session.
    fn opened(d: &[u8], key: &str) -> (Engine, Session, String) {
        let e = Engine::new(Roots { linux: None, windows: None });
        e.key.set(key.into()).unwrap();
        let (s, r) = crate::save::read(&e, "s1", &json!({}), d, &Caller::default()).unwrap();
        (e, s, r.text())
    }

    fn cleaned(s: &mut Session) -> Value {
        let a = json!({"force": "unchecked,address", "check": 20});
        s.cmd_clean(&a).unwrap().data["raw"]["b64"].clone()
    }

    #[test]
    fn what_was_freed_is_not_recovered_again() {
        let (_e, mut s) = lifted(&[0x401010, 0x401020]);
        while s.clean.give() && !s.clean.lifts.is_empty() {}
        assert!(s.clean.lifts.is_empty() && s.clean.lifted().len() == 2);
        assert!(lift(&mut s, &[0x401010]).contains(MARK))
    }

    #[test]
    fn a_saved_session_keeps_the_recovered_functions() {
        let (_e, mut s) = lifted(&[0x401010, 0x401020]);
        let d = crate::save::write(&s, Some(&"key".into()));
        let (_f, mut t, said) = opened(&d, "key");
        assert!(said.contains("2 recovered functions"), "{said}");
        assert!(lift(&mut t, &[0x401010]).contains(MARK));
        assert_eq!(cleaned(&mut t), cleaned(&mut s));
        assert!(t.clean.lifts.values().all(|l| l.refused == [MARK]))
    }

    #[test]
    fn other_snapshots_of_the_same_run_do_not_matter() {
        let (_e, mut s, _) = ended();
        s.goto(Moment { branch: 0, at: 1 }).unwrap();
        let snap = Arc::new(s.m.snap());
        s.line.branches.get_mut(&0).unwrap().snaps.insert(1, snap);
        s.clean.scenes.clear();
        lift(&mut s, &[0x401010]);
        assert!(s.clean.lifts[&0x401010].scene.moments().contains(&1));
        mark(&mut s, 0x401010);
        while s.clean.give() {}
        s.line.branches.get_mut(&0).unwrap().snaps.remove(&1);
        assert!(lift(&mut s, &[0x401010]).contains(MARK))
    }

    #[test]
    fn only_functions_that_matter_to_it_are_kept_with_a_function() {
        let (_e, mut s, _) = ended();
        lift(&mut s, &[0x401010, 0x401020, 0x401040, 0x4010d0]);
        // it calls the first one
        lift(&mut s, &[0x4010e0]);
        mark(&mut s, 0x4010e0);
        let told = |s: &Session| s.clean.lifts[&0x4010e0].found.view.told().abis.keys().copied().collect::<Vec<u64>>();
        assert_eq!(told(&s), [0x401010, 0x401020, 0x401040, 0x4010d0]);
        while s.clean.give() {}
        assert!(lift(&mut s, &[0x4010e0]).contains(MARK));
        assert_eq!(told(&s), [0x401010])
    }

    #[test]
    fn functions_count_for_others_without_being_unpacked() {
        let (_e, mut s, scene) = ended();
        lift(&mut s, &[0x401010, 0x401040, 0x4010d0, 0x4010e0]);
        let around = |s: &mut Session| {
            let o = s.order(&scene, 0x401010, &Crew::new(1)).unwrap();
            (o.told.abis, o.readers)
        };
        let before = around(&mut s);
        assert!(before.0.len() == 3 && before.1.len() == 1);
        while s.clean.give() {}
        assert!(around(&mut s) == before);
        let shown = s.cmd_lift(&json!({})).unwrap().text();
        assert_eq!(shown.matches("recovered before, lift shows it").count(), 4, "{shown}");
        lift(&mut s, &[0x401020]);
        assert_eq!(s.clean.lifts.keys().copied().collect::<Vec<u64>>(), [0x401020])
    }

    #[test]
    fn a_scene_with_more_code_is_another_one() {
        let (_e, s, scene) = ended();
        let (home, at) = (scene.home(), scene.at);
        assert!(scene.clone().home() == home);
        let more =
            scene.with_code((at, s.m.cpu.mem.clone()), &[(0x7000_0000, 0x7000_1000, Area::Hidden)], Arc::default());
        assert!(more.home() != home && scene.without(&[(0x401000, vec![0])].into()).home() != home)
    }

    #[test]
    fn a_file_grows_while_functions_are_recovered() {
        let list = [0x401010, 0x401020, 0x401040, 0x401070, 0x4010d0, 0x4010e0];
        let (_e, mut s, _) = ended();
        let parts: Arc<Mutex<Vec<Vec<u8>>>> = Default::default();
        let to = parts.clone();
        let sink: Sink = Arc::new(move |b| {
            lock(&to).push(b.to_vec());
            true
        });
        s.clean.saving = Some(Saving { often: Duration::ZERO, ..Saving::new("key", sink) });
        lift(&mut s, &list);
        assert!(s.clean.saving.is_none());
        let parts = lock(&parts).clone();
        // the session, the functions, and what comparing them said
        assert!(parts.len() > 2, "{}", parts.len());
        let states = |s: &Session| s.clean.lifts.iter().map(|(at, l)| (*at, l.state())).collect::<Vec<_>>();
        let (_f, mut t, said) = opened(&parts.concat(), "key");
        assert!(!said.contains("do it again"), "{said}");
        let text = lift(&mut t, &list);
        assert_eq!((states(&t), text), (states(&s), lift(&mut s, &list)));
        assert!(t.clean.packed.values().all(|p| p.of.upgrade().is_some()));

        // what was written before the end counts, also if the last part is not whole
        let (_f, t, said) = opened(&parts[..2].concat(), "key");
        assert!(t.clean.lifted().len() > 1 && !said.contains("is missing"), "{said}");
        let mut b = parts.concat();
        b.pop();
        let (_f, t, said) = opened(&b, "key");
        assert!(t.clean.lifted().len() > 1 && said.contains("the end of the file is missing"), "{said}");
        let mixed = [&parts[0][..], &parts[2], &parts[1]].concat();
        let (_f, t, said) = opened(&mixed, "key");
        assert!(t.clean.lifted().is_empty() && said.contains("cannot be used"), "{said}")
    }

    #[test]
    fn only_signed_functions_count() {
        let (_e, s) = lifted(&[0x401010]);
        let d = crate::save::write(&s, Some(&"key".into()));
        let mut damaged = d.clone();
        *damaged.last_mut().unwrap() ^= 1;
        let unsigned = crate::save::write(&s, None);
        for (d, key) in [(&d, "another"), (&damaged, "key"), (&unsigned, "key")] {
            let (_f, mut t, said) = opened(d, key);
            assert!(said.contains("recovered, lift and clean do it again"), "{said}");
            assert!(!lift(&mut t, &[0x401010]).contains(MARK))
        }
    }
}
