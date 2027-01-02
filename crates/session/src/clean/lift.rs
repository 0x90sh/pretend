//! Recovers functions: decides what is known about the surroundings, follows the code, repairs wrong
//! assumptions, simplifies, compares, and remembers the result.

pub(crate) mod packed;

use super::abi::{conv, conv_at, formatted, is_passed, takes_format};
use super::caught::{caught, without_handlers, Caught, CATCHES, CLEANS, FOREIGN, QUIET};
use super::check::{has_undefined, is_open, same_meaning, unknown_numbers, Checked, Trial, RANDOM, RECORDED};
use super::differ::not_compared;
use super::make::read_values;
use super::numbers::of_this_run;
use super::path::{ruled_text, Guide};
use super::results::{self, Callers};
use super::scene::{within, Scene};
use super::seen::{is_same_body, Arrival, Rest, Trail};
use super::show;
use super::steady::{Crew, Replay};
use super::subject::Asked;
use super::tries::{find, wants_key, with_key, Found};
use super::used::{is_same_told, stays};
use super::world::{Told, Trusted, View};
use crate::brake::{limit, lock, watch_part, Brake};
use crate::expr;
use crate::say::{count, lines, short, some, text, Reply};
use crate::session::{Res, Session};
use crate::timeline::Moment;
use pretend_core::code::FxMap;
use pretend_core::mem::{R, W, X};
use pretend_emit::Emitted;
use pretend_keep::Keep;
use pretend_recover::{Area, Check, Loc, Open, World};
use pretend_simplify::rules::Rule;
use pretend_simplify::{simplify, Settings};
use pretend_ssa::abi::Conv;
use pretend_ssa::check::check;
use pretend_ssa::shape::{replace, uses, Shape};
use pretend_ssa::{Abi, End, Func, Mem, Op, Part, RegSet, Spot, To, Ty, Val, ENTRY};
use pretend_view::Listing;
use serde_json::{json, Value};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Instructions of the original that may be followed for one function.
const MOST_STEPS: u64 = 40_000_000;
/// How often the work on single functions looks whether the whole command has to stop.
const OFTEN: Duration = Duration::from_millis(20);

const MOST_CONSTANTS: u64 = 8 << 20;
/// Calls of a function that are followed to learn about the memory of hidden code, in the run and in other branches.
const FOLLOWED: usize = 2;
/// Names of branches in one line.
const MOST_NAMES: usize = 4;
/// Threads that run its calls with other clocks, as long as there are free ones.
const REPLAYING: usize = 3;

/// Options of the user for one function.
#[derive(Clone, Debug, Default, PartialEq, Keep)]
pub struct Want {
    pub keys: Vec<Loc>,
    pub no_keys: Vec<Loc>,
    pub unroll: Option<u32>,
    pub inside: Vec<(u64, u64)>,
    pub targets: Vec<(u64, Vec<u64>)>,
    /// Memory that counts as constant, from and to.
    pub constant: Vec<(u64, u64)>,
    pub without: Vec<String>,
    /// Nothing counts as constant only because the run never changed it.
    pub doubt: bool,
}

#[derive(Clone)]
pub struct Lift {
    pub at: u64,
    pub scene: Arc<Scene>,
    /// As it was recovered.
    pub raw: Arc<Func>,
    /// Simplified.
    pub f: Arc<Func>,
    pub open: Vec<Open>,
    /// The original has a handler for exceptions that the new code would need.
    pub catches: bool,
    /// Destructors that only run when an exception goes through it are missing in the new code.
    pub cleans: bool,
    pub steps: u64,
    pub hidden: u64,
    pub keys: Vec<Loc>,
    /// Writable memory that counted as constant because the run never changed it.
    pub assumed: Vec<u64>,
    /// What counted as constant only because of the run.
    pub trusted: Trusted,
    /// Why it may only be right where the program was in this run.
    pub fixed: Option<String>,
    pub passes: Vec<(String, usize)>,
    pub size: (usize, usize),
    /// Changes that were refused or are in doubt, with the reason.
    pub refused: Vec<String>,
    /// Passes of the user that were not used, with the reason.
    pub unused: Vec<(String, String)>,
    pub checked: Arc<Mutex<Option<Checked>>>,
    /// The time limit that ended the comparison.
    cut: Arc<Mutex<Option<Duration>>>,
    /// The time limit that ended the search for its ways or keys, or the comparison with other branches.
    pub(super) short: Option<Duration>,
    /// The time was over while its code was followed, so what is open may only be what nobody answered any more.
    pub(super) partial: bool,
    /// The calls that were known when it was recovered, by the branch in which they ran.
    calls: BTreeSet<Moment>,
    /// The other branches whose calls and constants it was compared with.
    pub(super) others: Vec<Rest>,
    /// Constants that are not the same in every branch.
    pub(super) differs: Option<String>,
    /// It was recovered when less was known, or at another moment.
    moved: bool,
    /// The new machine code, or why there is none.
    pub code: Result<Emitted, String>,
    /// Names of values from before those of the user.
    plain: BTreeMap<Val, String>,
    /// Its code, to use it again.
    pub(super) found: Arc<Found>,
    pub want: Want,
    rules: usize,
    pub(super) given: u64,
    /// The state of the names when they were last put in.
    labels: u64,
}

impl Lift {
    pub fn state(&self) -> String {
        if let Some(o) = self.open.first() {
            let more = if self.open.len() > 1 { format!(" and {} more", self.open.len() - 1) } else { String::new() };
            let first = if self.catches { format!("{CATCHES}. Besides, it is ") } else { String::new() };
            return format!("{first}OPEN at {:#x}{more}: {}", o.from, o.why);
        }
        let compared = || lock(&self.checked).as_ref().map_or("not checked yet".into(), |c| c.text());
        let text = match (self.catches, self.cleans) {
            (true, _) => CATCHES.to_string(),
            (_, true) => format!("{}; {CLEANS}", compared()),
            _ => compared(),
        };
        match self.differs.as_ref().filter(|_| self.is_uncompared()) {
            Some(d) => format!("{text}; {d}"),
            None => text,
        }
    }

    /// Whether something stopped the comparison of its constants with those of other branches.
    pub(super) fn is_uncompared(&self) -> bool {
        self.differs.as_ref().is_some_and(|d| d.starts_with(&not_compared("")))
    }

    /// The data that counted as constant in its code: without what another branch has otherwise if it reads that.
    pub(super) fn constants(&self) -> Cow<'_, [(u64, Vec<u8>)]> {
        let s = &self.found.view.s;
        if Arc::ptr_eq(s, &self.scene) {
            Cow::Borrowed(&s.constants.get_or_init(|| constants(s))[..])
        } else {
            // each such function has a scene of its own, so this is not kept
            Cow::Owned(constants(s))
        }
    }

    pub fn failed(&self) -> bool {
        self.catches || lock(&self.checked).as_ref().is_some_and(|c| c.bad.is_some())
    }

    pub fn passed(&self) -> u64 {
        lock(&self.checked).as_ref().filter(|_| !self.catches).map_or(0, |c| c.passed())
    }

    /// Whether both come from following the code once.
    #[cfg(test)]
    pub fn shares_code(&self, l: &Lift) -> bool {
        Arc::ptr_eq(&self.found, &l.found)
    }

    fn insts(&self) -> usize {
        self.f.blocks.iter().map(|b| b.insts.len()).sum()
    }

    /// Whether calls that were not known then may show more of it: it is open, no call had entered it, or it relies on
    /// what all calls did.
    fn misses(&self, o: &Order) -> bool {
        let by_calls = !self.trusted.checks.is_empty() || self.found.view.used.is_by_calls();
        let may_change = !self.open.is_empty() || self.calls.is_empty() || by_calls;
        may_change && !o.known.is_subset(&self.calls)
    }

    /// Whether its convention counts as long as no comparison speaks against it.
    fn may_be_sure(&self) -> bool {
        // callers in Go leave no room for the arguments in registers, on Windows neither
        let has_home = conv_at(&self.scene, self.at) == Conv::Win64;
        self.open.is_empty() && !self.catches && takes_all(&self.f, has_home)
    }

    /// Whether its convention counts for those that call it.
    fn is_sure(&self) -> bool {
        !self.failed() && self.may_be_sure()
    }
}

/// Whether a caller that was recovered with one convention also passes everything that another one asks for.
/// Without `sized` a part of a register is enough.
fn allows(was: &Abi, now: &Abi, sized: bool) -> bool {
    let fits = |q: &Part, p: &Part| q.at == p.at && (!sized || q.ty.bytes() >= p.ty.bytes());
    let passed = |p: &Part| was.params.iter().any(|q| fits(q, p));
    let pops = was.loose || was.pops == now.pops;
    pops && (was.more || !now.more && now.params.iter().all(passed))
}

/// Everything that recovering one function needs. It can run in a thread of its own.
#[derive(Clone)]
pub(super) struct Order {
    pub at: u64,
    pub scene: Arc<Scene>,
    pub told: Told,
    pub trails: Vec<Arc<Trail>>,
    /// The first calls of the run, or those of other branches if it has none.
    pub calls: Vec<Arrival>,
    /// All calls, by the branch in which they ran.
    known: BTreeSet<Moment>,
    /// A call of the run entered it.
    entered: bool,
    /// Calls that came since it was recovered may show more.
    news: bool,
    /// How many of the calls are random ones, because no call of the run entered it.
    pub made_up: usize,
    pub replay: Arc<Replay>,
    /// Rules of the user for jumps.
    pub paths: Arc<Guide>,
    /// The results of this function that recovered callers use.
    pub readers: Vec<results::Reads>,
    pub want: Want,
    rules: Vec<Rule>,
    pub fixed: Vec<(u64, Vec<u8>)>,
    pub brake: Brake,
    pub most_steps: u64,
    pub stamp: (usize, u64),
    /// The code of the function from before.
    pub before: Option<Arc<Found>>,
    /// Threads that a search for keys may use.
    pub threads: usize,
}

impl Order {
    pub fn settings(&self) -> Settings {
        let (rules, without, fixed) = (self.rules.clone(), self.want.without.clone(), self.fixed.clone());
        Settings { brake: self.brake.clone(), rules, without, fixed }
    }
}

/// Loads the address of a library function from its slot wherever the function itself is used as a
/// value. That address is another one in every run.
fn through_slots(f: &mut Func, s: &Scene) {
    let word = f.word();
    for b in f.ids().collect::<Vec<_>>() {
        let list = std::mem::take(&mut f.block_mut(b).insts);
        let mut new = Vec::with_capacity(list.len());
        for v in list {
            let slot = match f.op(v) {
                Op::Con(a) | Op::Image(a) if f.ty(v) == word && s.leads_out(a) => s.slot_for(a),
                _ => None,
            };
            if let Some(slot) = slot {
                let from = f.inst(v).from;
                let at = f.new_inst(Op::Image(slot), word, &[], from);
                new.push(at);
                let i = &mut f.insts[v.0 as usize];
                (i.op, i.a[0]) = (Op::Load(Mem::FLAT), at)
            }
            new.push(v)
        }
        f.block_mut(b).insts = new
    }
}

/// The function with a small result as 32 bits, as compilers give it back: callers may use them although
/// the type says less.
pub(super) fn extended(f: &Func, signed: bool) -> Option<Func> {
    let short = |p: &Part| p.at == Spot::Reg(0) && p.ty.is_int() && p.ty.bytes() < 4;
    let i = f.abi.rets.iter().position(short)?;
    if f.blocks.iter().any(|b| matches!(b.end, End::Tail(_))) {
        return None;
    }
    let mut g = f.clone();
    for b in g.ids().collect::<Vec<_>>() {
        let End::Ret(l) = &g.block(b).end else { continue };
        let (v, at) = (*l.get(i)?, g.block(b).from);
        let whole = g.new_inst(if signed { Op::Sext } else { Op::Zext }, Ty::I32, &[v], at);
        let b = g.block_mut(b);
        b.insts.push(whole);
        if let End::Ret(l) = &mut b.end {
            l[i] = whole
        }
    }
    g.abi.rets[i].ty = Ty::I32;
    Some(g)
}

/// A declared function has no other arguments than the declared ones. What else it reads of its
/// caller's registers is left over there by chance.
fn only_declared(f: &mut Func, abi: &Abi) {
    let spare: Vec<usize> =
        (0..f.abi.params.len()).filter(|i| !abi.params.iter().any(|p| p.at == f.abi.params[*i].at)).collect();
    if abi.more || spare.is_empty() || f.block(ENTRY).params.len() != f.abi.params.len() {
        return;
    }
    let mut new = FxMap::default();
    for i in spare.into_iter().rev() {
        f.abi.params.remove(i);
        let v = f.block_mut(ENTRY).params.remove(i);
        let (ty, from) = (f.ty(v), f.inst(v).from);
        let u = f.new_inst(Op::Undef, ty, &[], from);
        f.block_mut(ENTRY).insts.insert(0, u);
        new.insert(v, u);
    }
    replace(f, &new)
}

/// Leaves out results that are not defined on every way to an end: a call destroyed the register, and
/// the caller cannot expect anything there.
fn only_defined(f: &mut Func, callers: &Callers) {
    if f.blocks.iter().any(|b| matches!(b.end, End::Tail(_))) {
        return;
    }
    let mut ways: FxMap<Val, Vec<Val>> = FxMap::default();
    for e in f.blocks.iter().flat_map(|b| b.end.edges()) {
        for (p, v) in f.block(e.to).params.iter().zip(&e.args) {
            ways.entry(*p).or_default().push(*v)
        }
    }
    let lost = |v: Val| {
        let (mut work, mut seen) = (vec![(v, None)], BTreeSet::new());
        while let Some((v, lane)) = work.pop() {
            if !seen.insert((v, lane)) {
                continue;
            }
            let i = f.inst(v);
            match (i.op, lane) {
                (Op::Undef, _) => return true,
                (Op::Param, _) => work.extend(ways.get(&v).into_iter().flatten().map(|w| (*w, lane))),
                (Op::Lane(n), None) => work.push((i.a[0], Some((n as u32, i.ty.bytes())))),
                (Op::Put(n), Some((l, size))) => {
                    let (from, end) = (n as u32, n as u32 + f.ty(i.a[1]).bytes());
                    let apart = l + size <= from || end <= l;
                    work.push(if apart { (i.a[0], lane) } else { (i.a[1], None) })
                }
                (Op::Zext | Op::Sext | Op::Trunc, None) => work.push((i.a[0], None)),
                _ => {}
            }
        }
        false
    };
    let read = |i: usize| callers.read.contains_key(&f.abi.rets[i].at);
    let ends = || f.blocks.iter().filter_map(|b| if let End::Ret(l) = &b.end { Some(l) } else { None });
    let gone: Vec<usize> =
        (0..f.abi.rets.len()).filter(|i| !read(*i) && ends().any(|l| l.get(*i).is_some_and(|v| lost(*v)))).collect();
    for i in gone.into_iter().rev() {
        f.abi.rets.remove(i);
        for b in &mut f.blocks {
            if let End::Ret(l) = &mut b.end {
                l.remove(i);
            }
        }
    }
}

/// Leaves out what calls pass on without a reason: a constant format tells how many arguments there
/// are. Returns whether something changed.
fn trim(f: &mut Func, v: &View) -> bool {
    let (s, c) = (&v.s, conv(v.s.bits, v.s.windows));
    let mut changed = false;
    for i in 0..f.calls.len() {
        let call = &f.calls[i];
        let (To::Code(to) | To::Import(to)) = call.to else { continue };
        // functions of Go have no formats that end with a zero
        let Some(known) = v.abi(to).filter(|a| a.more && !super::guess::is_go(s, to)) else { continue };
        let fixed = known.params.iter().filter(|p| p.at != Spot::Reg(0)).count();
        let Some(last) = fixed.checked_sub(1).map(|n| known.params[n].at) else { continue };
        let Some(text) = call.abi.params.iter().position(|p| p.at == last).map(|n| f.op(call.args[n])) else {
            continue;
        };
        let (Op::Con(text) | Op::Image(text)) = text else { continue };
        let name = s.recognized.get(&to).cloned().or_else(|| s.import_name(to).map(|n| n.1));
        let Some(more) = formatted(s, text, name.is_some_and(|n| takes_format(&n))) else { continue };
        let call = &mut f.calls[i];
        let real: Vec<bool> = call.abi.params.iter().map(|p| is_passed(p.at, c, fixed, more)).collect();
        if real.iter().all(|r| *r) || real.len() != call.args.len() {
            continue;
        }
        let mut keep = real.iter();
        call.args.retain(|_| *keep.next().unwrap());
        let mut keep = real.iter();
        call.abi.params.retain(|_| *keep.next().unwrap());
        changed = true
    }
    changed
}

/// Units that counted as constant and hold an address of this run that the new code would keep.
fn addresses_of_run(l: &Lift) -> BTreeSet<u64> {
    let s = &l.scene;
    let (word, read) = (s.word(), read_values(&l.f));
    let mut places = BTreeSet::new();
    super::each(&l.f, |v| {
        if let Op::Con(a) | Op::Image(a) = l.f.op(v) {
            if read.contains(&v) && !s.is_inside(a) && s.slot_for(a).is_none() {
                places.extend(s.mem.region(a).map(|g| (g.start, g.end)))
            }
        }
    });
    let leads = |at: u64| {
        let mut b = [0; 8];
        s.mem.peek(at, &mut b[..word]) == word && places.iter().any(|p| (p.0..p.1).contains(&u64::from_le_bytes(b)))
    };
    l.trusted.units.iter().copied().filter(|u| (0..8).step_by(word).any(|k| leads(u + k))).collect()
}

fn work(o: &Order) -> Res<Lift> {
    let callers = Callers::of(&o.scene, o.at, &o.trails, &o.readers);
    if let Some(b) = o.before.as_ref().filter(|b| !o.news && b.is_current(o)) {
        if let Some(f) = b.function(o, &callers) {
            let l = complete(o, f, b.clone(), &callers)?;
            if b.settled || addresses_of_run(&l).is_subset(&b.apart) {
                return Ok(l);
            }
        }
    }
    // what a search found before is likely to fit again
    if let Some(keys) = o.before.as_ref().and_then(|b| b.searched(o)) {
        if let Some(l) = recovered(o, &callers, &keys).ok().filter(|l| l.open.is_empty()) {
            return Ok(l);
        }
    }
    recovered(o, &callers, &o.want.keys)
}

/// [`work`] with its threads counted. The machines that answered its questions are not needed afterwards.
fn follow(o: &Order) -> Res<Lift> {
    let _busy = o.replay.crew.join(if o.scene.movable { 2 } else { 1 });
    let mut l = work(o);
    o.replay.rest();
    if let (Ok(l), true) = (&mut l, o.brake.on()) {
        l.partial = true
    }
    l
}

/// Tries other keys for a function that stayed open or still runs byte code. What it is without them
/// stays if they do not make it better.
fn improve(o: &Order, l: &mut Lift) {
    match with_key(o, l) {
        Ok(keys) => {
            let callers = Callers::of(&o.scene, o.at, &o.trails, &o.readers);
            // the tries were shorter, so the result has the last word
            let better = |new: &Lift| new.open.is_empty() && (!l.open.is_empty() || new.size.1 < l.size.1);
            if let Some(new) = recovered(o, &callers, &keys).ok().filter(better) {
                *l = new
            }
        }
        Err(tried) => l.open.iter_mut().take(1).for_each(|x| x.why += &tried),
    }
}

pub(super) fn recovered(o: &Order, callers: &Callers, keys: &[Loc]) -> Res<Lift> {
    let (mut apart, mut first) = (BTreeSet::new(), None::<Lift>);
    loop {
        let found = Arc::new(find(o, callers, keys, &apart)?);
        let l = complete(o, found.raw().clone(), found, callers)?;
        let more = addresses_of_run(&l);
        if more.is_subset(&apart) || !l.open.is_empty() {
            // a function that is only right in this run says more than one that is not complete
            return Ok(match first.filter(|_| !l.open.is_empty()) {
                Some(mut l) => {
                    Arc::get_mut(&mut l.found).into_iter().for_each(|f| f.settled = true);
                    l
                }
                None => l,
            });
        }
        o.brake.check()?;
        apart.extend(more);
        first = first.or(Some(l))
    }
}

/// Leaves out addresses of this run that only lie on the stack of a function that nobody else can see.
/// An interpreter had its own stack there, a program would have them from its memory.
fn without_leftovers(f: &mut Func, s: &Scene) -> bool {
    if f.calls.iter().any(|c| !c.abi.params.is_empty() || c.abi.more) {
        return false;
    }
    let read = read_values(f);
    let (mut gone, mut places) = (BTreeSet::new(), BTreeSet::new());
    super::each(f, |v| {
        let (Op::Store(Mem::FLAT), [to, what, ..]) = (f.op(v), f.args(v)) else { return };
        let own = matches!(f.op(*to), Op::Stack(at) if at < 0);
        let (Op::Con(a) | Op::Image(a)) = f.op(*what) else { return };
        if own && s.is_of_this_run(a) && !read.contains(what) {
            gone.insert(v);
            places.insert(a);
        }
    });
    if gone.is_empty() {
        return false;
    }
    f.blocks.iter_mut().for_each(|b| b.insts.retain(|v| !gone.contains(v)));
    let list: Vec<String> = places.iter().take(3).map(|a| format!("{a:#x}")).collect();
    let more = if places.len() > 3 { " and more" } else { "" };
    f.notes.push(format!("leaves out addresses of this run that only lie on its stack: {}{more}", list.join(", ")));
    true
}

/// Applies the convention of a function and simplifies it.
fn complete(o: &Order, mut raw: Func, found: Arc<Found>, callers: &Callers) -> Res<Lift> {
    let (view, declared) = (&found.view, o.told.abis.contains_key(&o.at));
    through_slots(&mut raw, &o.scene);
    if let Some(a) = o.told.abis.get(&o.at) {
        only_declared(&mut raw, a)
    }
    trim(&mut raw, view);
    if !declared {
        only_defined(&mut raw, callers);
        results::settle(&mut raw, callers)
    }
    let wrong = check(&raw);
    if let Some(w) = wrong.first() {
        return Err(format!("recovery made a function that is not valid: {w}"));
    }
    let caught = caught(&o.scene, o.at, &raw, found.code());
    if raw.bits == 32 && !matches!(caught, Caught::Never | Caught::Maybe) {
        without_handlers(&mut raw)
    }
    let mut f = raw.clone();
    let settings = o.settings();
    let mut report = simplify(&mut f, &settings)?;
    if trim(&mut f, view) {
        // some formats are only constant after simplification
        report.size.1 = simplify(&mut f, &settings)?.size.1
    }
    if without_leftovers(&mut f, &o.scene) {
        report.size.1 = simplify(&mut f, &settings)?.size.1
    }
    let mut refused = vec![];
    if let Some(w) = check(&f).first() {
        refused.push(format!("NOT USED: the simplified version, it is not valid: {w}"));
        f = raw.clone()
    }
    if !has_undefined(&f) {
        // registers that calls destroyed, and nothing reads them any more
        f.notes.retain(|n| !n.contains(" is not known after the call "))
    }
    let (still, unknown) = (is_open(&f), unknown_numbers(&f));
    match caught {
        Caught::Quiet => f.notes.push(QUIET.into()),
        Caught::Foreign => f.notes.push(FOREIGN.into()),
        _ => {}
    }
    let [steps, hidden] = found.steps();
    Ok(Lift {
        at: o.at,
        scene: o.scene.clone(),
        open: found.open().iter().filter(|o| still || unknown.contains(&o.from)).cloned().collect(),
        catches: caught == Caught::Maybe,
        cleans: caught == Caught::Cleans,
        steps,
        hidden,
        keys: found.keys(),
        assumed: found.assumed.iter().copied().filter(|u| !within(&o.scene.hidden, *u)).collect(),
        trusted: found.trusted.clone(),
        fixed: found.fixed.clone(),
        passes: report.passes.iter().map(|p| (p.0.to_string(), p.1)).collect(),
        size: report.size,
        refused,
        unused: vec![],
        checked: Default::default(),
        cut: Default::default(),
        short: None,
        partial: false,
        calls: BTreeSet::new(),
        others: vec![],
        differs: None,
        moved: false,
        plain: BTreeMap::new(),
        labels: 0,
        code: Err("there is no machine code yet".into()),
        raw: Arc::new(raw),
        f: Arc::new(f),
        found,
        want: o.want.clone(),
        rules: o.stamp.0,
        given: o.stamp.1,
    })
}

/// How many threads work on functions at the same time. The rest of the computer stays free for the replays.
fn at_once(cores: usize) -> usize {
    (cores / 2).clamp(1, 12)
}

/// Works on a list with several threads, until it is through or the time is over.
pub(super) fn side_by_side<A: Sync, B: Send>(
    list: &[A],
    threads: usize,
    run: impl Fn(&A) -> Option<B> + Sync,
) -> Vec<Option<B>> {
    let done: Vec<Mutex<Option<B>>> = list.iter().map(|_| Mutex::new(None)).collect();
    let next = AtomicUsize::new(0);
    std::thread::scope(|t| {
        for _ in 0..threads.clamp(1, list.len().max(1)) {
            let work = || {
                while let Some((i, x)) =
                    Some(next.fetch_add(1, Ordering::Relaxed)).and_then(|i| Some((i, list.get(i)?)))
                {
                    *lock(&done[i]) = run(x)
                }
            };
            // recovery of deeply nested values needs more stack than a thread has by default
            if std::thread::Builder::new().stack_size(64 << 20).spawn_scoped(t, work).is_err() {
                break;
            }
        }
    });
    done.into_iter().map(|d| d.into_inner().unwrap_or_else(|p| p.into_inner())).collect()
}

/// Works on functions side by side. With a time each of them has that much for itself and fails if it
/// needs more, and one that uses up the memory fails alone. What stops the whole command stops all of them.
pub(super) fn each<A: Sync, B: Send>(
    whole: &Brake,
    time: Option<Duration>,
    list: &[A],
    threads: usize,
    brake: impl Fn(&A) -> &Brake + Sync,
    run: impl Fn(&A) -> Res<B> + Sync,
) -> Vec<Option<Res<B>>> {
    let brake = &brake;
    let one = |x: &A| {
        let own = brake(x);
        let _time = time.map(|t| (watch_part(own), own.within(t)));
        let done = (!own.on()).then(|| guarded(|| run(x)))?;
        // a search that was stopped may answer with less, which would depend on the clock
        Some(own.check().err().filter(|_| time.is_some()).map_or(done, Err))
    };
    let (end, ended) = channel::<()>();
    std::thread::scope(|s| {
        s.spawn(move || {
            while ended.recv_timeout(OFTEN) == Err(RecvTimeoutError::Timeout) {
                if whole.on() {
                    list.iter().for_each(|x| brake(x).pull(&whole.why()))
                }
            }
        });
        let _end = end;
        side_by_side(list, threads, one)
    })
}

/// `rax`, `stack-0x10:8` or `0x405000:4`.
pub(super) fn place(s: &str) -> Res<Loc> {
    let wrong = || format!("{} is no place: rax, stack-0x10:8 or 0x405000:4", short(s));
    if let Ok(x) = s.parse::<Spot>() {
        if !matches!(x, Spot::Stack(_)) {
            return Ok(Loc::Spot(x));
        }
    }
    let (at, n) = s.split_once(':').unwrap_or((s, "8"));
    let n = n.parse::<u8>().ok().filter(|n| matches!(n, 1 | 2 | 4 | 8)).ok_or_else(wrong)?;
    if let Some(k) = at.strip_prefix("stack") {
        let v = expr::number(k.get(1..).unwrap_or("")).ok_or_else(wrong)? as i64;
        return Ok(Loc::Stack(if k.starts_with('-') { v.wrapping_neg() } else { v }, n));
    }
    Ok(Loc::Private(expr::number(at).ok_or_else(wrong)?, n))
}

pub(super) fn words(v: &Value) -> Vec<String> {
    match v {
        Value::String(s) => s.split([' ', ',']).filter(|w| !w.is_empty()).map(String::from).collect(),
        Value::Array(l) => l.iter().flat_map(words).collect(),
        Value::Number(n) => vec![n.to_string()],
        _ => vec![],
    }
}

impl Session {
    /// The moment whose memory counts as that of the program.
    pub(super) fn clean_moment(&mut self, a: &Value) -> Res<crate::timeline::Moment> {
        Ok(match a["at"].as_str() {
            Some(m) => self.moment(m)?,
            None => self.cur,
        })
    }

    fn wanted(&mut self, a: &Value) -> Res<Option<Want>> {
        if ["key", "no_key", "unroll", "inside", "target", "constant", "without", "assume"]
            .iter()
            .all(|k| a[*k].is_null())
        {
            return Ok(None);
        }
        let places = |k: &str| words(&a[k]).iter().map(|w| place(w)).collect::<Res<Vec<_>>>();
        let mut w = Want { keys: places("key")?, no_keys: places("no_key")?, ..Want::default() };
        w.unroll = a["unroll"].as_u64().map(|n| n.clamp(1, 1 << 16) as u32);
        w.without = words(&a["without"]);
        w.doubt = match a["assume"].as_str() {
            None | Some("yes") => false,
            Some("no") => true,
            Some(x) => return Err(format!("--assume takes yes or no, not {}", short(x))),
        };
        let known: Vec<&str> = pretend_simplify::PASSES.iter().map(|p| p.name).collect();
        if let Some(x) = w.without.iter().find(|x| !known.contains(&&x[..])) {
            return Err(format!("there is no pass {}. Passes: {}", short(x), known.join(", ")));
        }
        for f in words(&a["inside"]) {
            let at = self.addr_here(&f)?;
            let to = self.function_around(at).1.max(at + 1);
            w.inside.push((at, to))
        }
        for t in a["target"].as_array().cloned().unwrap_or_else(|| vec![a["target"].clone()]) {
            let Some(t) = t.as_str() else { continue };
            let (from, to) = t.split_once('=').ok_or("--target takes JUMP=ADDR,ADDR")?;
            let from = self.addr_here(from)?;
            let to = to.split(',').map(|x| self.addr_here(x.trim())).collect::<Res<Vec<_>>>()?;
            w.targets.push((from, to))
        }
        for t in words(&a["constant"]) {
            let (at, n) = t.rsplit_once(':').unwrap_or((&t, "8"));
            let n = expr::number(n).filter(|n| *n > 0).ok_or("--constant takes ADDR:SIZE")?;
            let at = self.addr_here(at)?;
            w.constant.push((at, at.saturating_add(n)))
        }
        Ok(Some(w))
    }

    /// Conventions around a function: those given by the user, and those of recovered functions.
    fn conventions(&self, scene: &Scene, own: u64) -> Told {
        let (abis, ends) = self.given_abis(scene.bits, scene.windows);
        let mut t = Told { abis, ends: ends.into_iter().collect(), inside: vec![] };
        for (a, l) in &self.clean.lifts {
            if *a != own && l.is_sure() {
                t.abis.entry(*a).or_insert_with(|| l.f.abi.clone());
            }
        }
        for (a, p) in self.clean.only_packed().filter(|x| x.0 != own) {
            if let Some(abi) = p.sure() {
                t.abis.entry(a).or_insert_with(|| abi.clone());
            }
        }
        t
    }

    /// Whether a function was recovered with something about one that it calls that is known otherwise now. A
    /// call that leaves open what it passes is not wrong, only less clear.
    fn is_outdated(&self, l: &Lift, given: &BTreeMap<u64, Abi>) -> bool {
        let then = &l.found.view.told().abis;
        l.f.calls.iter().any(|c| {
            let To::Code(a) = c.to else { return false };
            if a == l.at || given.contains_key(&a) {
                return false;
            }
            match (then.get(&a), self.clean.lifts.get(&a)) {
                (Some(was), Some(g)) => !g.open.is_empty() || g.failed() || !allows(was, &g.f.abi, true),
                // a limit that stopped the other one says nothing about it
                (Some(_), None) => !self.clean.slow.contains(&a),
                // the code of the other function told how much of a register it reads
                (None, Some(g)) => !c.abi.more && !g.f.abi.more && !allows(&c.abi, &g.f.abi, false) && g.is_sure(),
                (None, None) => false,
            }
        })
    }

    fn is_compiled(&self) -> bool {
        self.m.cpu.code.jit.is_some()
    }

    fn order(&mut self, scene: &Arc<Scene>, at: u64, crew: &Crew) -> Res<Order> {
        self.arrivals(scene.at, &[at], RECORDED + 1)?;
        self.arrivals_elsewhere(scene, &[at])?;
        let brake = if self.clean.by_clock { self.brake.clone() } else { Brake::default() };
        let mut trails = vec![];
        let mut calls = self.clean.seen.all.get(&at).cloned().unwrap_or_default();
        let others = self.calls_elsewhere(at);
        let known = calls.iter().chain(&others).map(|a| self.home(a.at)).collect();
        let want = self.clean.wants.get(&at).cloned().unwrap_or_default();
        // calls with other values than the user decided for show nothing about this function
        let fits = |a: &Arrival| is_same_body(scene, a) && is_same_told(&want, &scene.mem, &a.snap.mem);
        let others: Vec<Arrival> = others.into_iter().filter(fits).take(FOLLOWED).collect();
        let threads = (REPLAYING, crew.clone());
        let all = [&calls[..], &others[..]].concat();
        let replay = Replay::new(all, self.m.images.clone(), brake.clone(), threads, self.is_compiled());
        calls.truncate(FOLLOWED);
        for a in calls.iter().chain(&others) {
            trails.push(self.trail_of(scene, a)?)
        }
        let entered = !calls.is_empty();
        if !entered {
            calls = others
        }
        let rules = self.rules.simplify_rules().map_err(|e| format!("a taught rule does not hold: {e}"))?;
        let paths = self.rules.clone().paths(|n| self.addr(n).ok());
        Ok(Order {
            at,
            told: self.conventions(scene, at),
            readers: self
                .clean
                .lifts
                .values()
                .filter(|l| l.at != at)
                .filter_map(|l| results::read_in(&l.f, at))
                .chain(
                    self.clean.only_packed().filter(|x| x.0 != at).filter_map(|x| x.1.around.calls.get(&at).cloned()),
                )
                .collect(),
            trails,
            replay: Arc::new(replay),
            paths: Guide::new(paths, want.constant.clone()),
            calls,
            known,
            entered,
            news: false,
            made_up: 0,
            want,
            rules,
            fixed: scene.constants.get_or_init(|| constants(scene)).clone(),
            brake,
            most_steps: if self.clean.by_clock { u64::MAX } else { MOST_STEPS },
            stamp: (self.rules.version, self.clean.given.meaning),
            before: self.clean.lifts.get(&at).filter(|l| !l.partial).map(|l| l.found.clone()),
            threads: 1,
            scene: scene.clone(),
        })
    }

    /// A function from before with what is known now. Nothing if another branch has other constants than it has.
    fn taken_over(&mut self, l: &Lift, o: &Order, all: &[Rest]) -> Option<Lift> {
        let is_here = Arc::ptr_eq(&l.scene, &o.scene);
        let mut new = Lift { scene: o.scene.clone(), given: o.stamp.1, ..l.clone() };
        if !is_here || l.others != all {
            let others = if l.open.is_empty() { self.values_elsewhere(&new, all) } else { Ok(vec![]) };
            match others {
                Ok(others) if !others.is_empty() => return None,
                Ok(_) => {
                    if new.is_uncompared() {
                        new.differs = None
                    }
                    new.others = all.to_vec()
                }
                Err(e) => (new.others, new.differs) = (vec![], Some(not_compared(&e))),
            }
        }
        let is_known = o.known.is_subset(&l.calls);
        if !is_known {
            (new.checked, new.cut) = Default::default();
            new.calls.extend(&o.known)
        }
        new.moved |= !is_here || !is_known;
        Some(self.named(new))
    }

    fn is_current(&self, l: &Lift, scene: &Arc<Scene>) -> bool {
        Arc::ptr_eq(&l.scene, scene)
            && l.rules == self.rules.version
            && l.given == self.clean.given.meaning
            && self.clean.wants.get(&l.at).cloned().unwrap_or_default() == l.want
            && !self.has_more_time(l.short)
    }

    /// Whether work that a time limit ended may get further now.
    fn has_more_time(&self, ended: Option<Duration>) -> bool {
        ended.is_some_and(|t| t < self.limits.time)
    }

    /// The time that was not enough for something that ended just now, or none if it was not the clock that ended it.
    pub(super) fn too_short(&self) -> Duration {
        let by_time = !self.brake.on() || self.brake.why() == limit(self.limits.time);
        if by_time {
            self.limits.time
        } else {
            Duration::ZERO
        }
    }

    /// Recovers functions, several at the same time, and stores them. The answer names what failed.
    pub(super) fn lift_all(&mut self, scene: &Arc<Scene>, list: &[u64]) -> Res<BTreeMap<u64, String>> {
        let _time = self.clean.by_clock.then(|| self.brake.within(self.limits.time));
        let mut failed = self.lift_once(scene, list)?;
        // functions that were recovered at the same time did not know about each other
        let given = self.given_abis(scene.bits, scene.windows).0;
        let is_late = |a: &u64| self.clean.lifts.get(a).is_some_and(|l| self.is_outdated(l, &given));
        let late: Vec<u64> = list.iter().copied().filter(is_late).collect();
        if !late.is_empty() && !self.brake.on() {
            late.iter().for_each(|a| drop(failed.remove(a)));
            failed.extend(self.lift_once(scene, &late)?)
        }
        Ok(failed)
    }

    fn lift_once(&mut self, scene: &Arc<Scene>, list: &[u64]) -> Res<BTreeMap<u64, String>> {
        self.restore(list)?;
        let (mut orders, mut failed) = (vec![], BTreeMap::new());
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        let crew = Crew::new(cores);
        let given = self.given_abis(scene.bits, scene.windows).0;
        self.arrivals(scene.at, list, RECORDED + 1)?;
        let others = self.arrivals_elsewhere(scene, list)?;
        for at in list {
            let is_known = |l: &Lift| self.is_current(l, scene) && l.others == others;
            let is_done = |l: &&Arc<Lift>| is_known(l) && !self.is_outdated(l, &given);
            if let Some(l) = self.clean.lifts.get(at).filter(is_done).cloned() {
                if l.labels != self.clean.given.version {
                    let l = self.named((*l).clone());
                    self.clean.lifts.insert(*at, Arc::new(l));
                }
                continue;
            }
            let Some(mut o) = self.by_itself(|s| s.order(scene, *at, &crew))? else {
                failed.insert(*at, self.stopped());
                continue;
            };
            let is_ready = |l: &&Arc<Lift>| l.rules == o.stamp.0 && !self.has_more_time(l.short);
            if let Some(l) = self.clean.lifts.get(at).filter(is_ready).cloned() {
                o.news = l.misses(&o);
                // only names of something else changed, or it is the same at this moment too
                let is_same = !o.news && (l.found.is_same(&o) || stays(&l, &o));
                if let Some(l) = is_same.then(|| self.taken_over(&l, &o, &others)).flatten() {
                    self.clean.lifts.insert(*at, Arc::new(l));
                    continue;
                }
            }
            orders.push(o)
        }
        // a few big ones, or one that took too long before, must not use up the time of all others
        orders.sort_by_key(|o| {
            (self.clean.slow.contains(&o.at), scene.end_of(o.at).map_or(0, |e| e.saturating_sub(o.at)))
        });
        let size = if self.clean.saving.is_some() { packed::AT_ONCE } else { orders.len() };
        while !orders.is_empty() {
            let rest = orders.split_off(size.min(orders.len()));
            failed.extend(self.recover_all(scene, std::mem::replace(&mut orders, rest), &others)?);
            self.save_more(false)
        }
        list.iter().for_each(|a| drop(self.clean.failed.remove(a)));
        self.clean.failed.extend(failed.iter().map(|f| (*f.0, f.1.clone())));
        Ok(failed)
    }

    /// Recovers functions at the same time and returns those that failed.
    fn recover_all(
        &mut self,
        scene: &Arc<Scene>,
        mut orders: Vec<Order>,
        others: &[Rest],
    ) -> Res<BTreeMap<u64, String>> {
        let mut failed = BTreeMap::new();
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        let threads = at_once(cores);
        // a program that can move is followed twice at the same time
        let first = if scene.movable { threads / 2 } else { threads }.clamp(1, 6);
        let at_once = orders.len().min(first) * if scene.movable { 2 } else { 1 };
        for o in &mut orders {
            if let Some(r) = Arc::get_mut(&mut o.replay) {
                r.threads = r.threads.max(threads / at_once.max(1))
            }
        }
        let (whole, time) = (self.brake.clone(), (!self.clean.by_clock).then_some(self.limits.time));
        let mut done = each(&whole, time, &orders, first, |o| &o.brake, follow);
        self.show_ways(&mut orders, &mut done, first)?;
        self.show_targets(&mut orders, &mut done, first)?;
        // keys are searched afterwards, so that functions without a need for them do not wait
        let left: Vec<usize> = (0..orders.len())
            .filter(|i| matches!(&done[*i], Some(Ok(l)) if wants_key(&orders[*i], l) && l.found.searched(&orders[*i]).is_none()))
            .collect();
        let workers = (threads / 4).clamp(1, left.len().max(1));
        left.iter().for_each(|i| orders[*i].threads = (threads / workers).max(1));
        let open: Vec<(&Order, Lift)> =
            left.iter().filter_map(|i| Some((&orders[*i], done[*i].as_ref()?.as_ref().ok()?.clone()))).collect();
        let improved = |x: &(&Order, Lift)| {
            let _busy = x.0.replay.crew.join(x.0.threads);
            let mut l = x.1.clone();
            improve(x.0, &mut l);
            x.0.replay.rest();
            Ok(l)
        };
        let better = each(&whole, time, &open, workers, |x| &x.0.brake, improved);
        let (ended, time) = (self.brake.on(), self.too_short());
        for (i, new) in left.into_iter().zip(better) {
            let is_whole = matches!(&new, Some(Ok(l)) if !ended || l.found.searched(&orders[i]).is_some());
            if let Some(Ok(l)) = new {
                done[i] = Some(Ok(l))
            }
            if let (false, Some(Ok(l))) = (is_whole, &mut done[i]) {
                l.short = Some(time)
            }
        }
        for l in done.iter_mut().flatten().flatten().filter(|l| ended && (l.partial || !l.open.is_empty())) {
            l.short = Some(time)
        }
        self.for_all_branches(&orders, &mut done, others, first);
        let (mut at, mut ready) = (vec![], vec![]);
        for (o, r) in orders.iter().zip(done) {
            let Some(r) = r else {
                failed.insert(o.at, "there was no time left for it".into());
                continue;
            };
            let r = r.map(|l| Lift { calls: o.known.clone(), ..l });
            let r = r.and_then(|l| self.by_itself(|s| s.prepared(l)));
            at.push(o.at);
            ready.push(r.and_then(|l| l.ok_or_else(|| self.stopped())))
        }
        // what is left needs no session, and it takes longer than all before for a big function
        let finished = side_by_side(&ready, threads, |x| Some(x.as_ref().map_err(|e| e.clone()).and_then(finished)));
        for (at, r) in at.into_iter().zip(finished) {
            match r.unwrap_or_else(|| Err("there was no thread left for it".into())) {
                Ok(l) => {
                    self.clean.slow.remove(&at);
                    self.clean.lifts.insert(at, Arc::new(l));
                }
                Err(e) => {
                    if self.brake.on() {
                        self.clean.slow.insert(at);
                    }
                    self.clean.forget(at);
                    failed.insert(at, e);
                }
            }
        }
        Ok(failed)
    }

    /// Nothing shows where a function goes that no call entered, and what it calculates from its own
    /// memory. A few random calls do, so those that need it are recovered once more with them. Calls in other
    /// branches were tried before that.
    fn show_ways(&mut self, orders: &mut [Order], done: &mut [Option<Res<Lift>>], threads: usize) -> Res<()> {
        let mut again = vec![];
        for (i, o) in orders.iter_mut().enumerate() {
            let Some(Ok(l)) = &done[i] else { continue };
            if o.entered || l.open.is_empty() && !wants_key(o, l) || self.brake.on() {
                continue;
            }
            let shown = match self.by_itself(|s| s.made_up(l)) {
                // the other functions are there already
                Err(_) if self.clean.by_clock && self.brake.on() => None,
                shown => shown?,
            };
            let Some((made_up, ended)) = shown else {
                if let Some(Ok(l)) = &mut done[i] {
                    l.short = Some(self.too_short())
                }
                continue;
            };
            let (mut calls, trails): (Vec<_>, Vec<_>) = made_up.into_iter().unzip();
            // arguments do not go into what is asked with other clocks, so a call that crashed later will do
            let mut shown = if calls.is_empty() { ended } else { calls.clone() };
            if shown.is_empty() {
                continue;
            }
            o.made_up = shown.len();
            let others = std::mem::take(&mut o.calls);
            shown.splice(0..0, others.iter().cloned());
            calls.splice(0..0, others);
            o.replay = Arc::new(Replay::new(
                shown,
                self.m.images.clone(),
                o.brake.clone(),
                (o.replay.threads, o.replay.crew.clone()),
                self.is_compiled(),
            ));
            o.trails.extend(trails.into_iter().map(Arc::new));
            o.calls = calls;
            o.before = None;
            again.push(i)
        }
        let list: Vec<&Order> = again.iter().map(|i| &orders[*i]).collect();
        let time = (!self.clean.by_clock).then_some(self.limits.time);
        let new = each(&self.brake, time, &list, threads, |o| &o.brake, |o| follow(o));
        for (i, l) in again.into_iter().zip(new) {
            if let Some(Ok(l)) = l {
                done[i] = Some(Ok(l))
            } else if let Some(Ok(l)) = &mut done[i] {
                l.short = Some(self.too_short())
            }
        }
        Ok(())
    }

    /// Functions whose jumps are still open get calls that a search found because they show other targets.
    fn show_targets(&mut self, orders: &mut [Order], done: &mut [Option<Res<Lift>>], threads: usize) -> Res<()> {
        let mut again = vec![];
        for (i, o) in orders.iter_mut().enumerate() {
            let Some(Ok(l)) = &done[i] else { continue };
            if l.open.is_empty() || l.partial || self.brake.on() {
                continue;
            }
            let shown = match self.by_itself(|s| s.led_on(l)) {
                // the other functions are there already
                Err(_) if self.clean.by_clock && self.brake.on() => None,
                shown => shown?,
            };
            let Some(shown) = shown.filter(|x| !x.is_empty()) else { continue };
            // a call that crashed says nothing about values that are always the same
            let calls: Vec<Arrival> = shown.iter().filter(|x| x.1.came_back).map(|x| x.0.clone()).collect();
            o.trails.extend(shown.into_iter().map(|x| Arc::new(x.1)));
            if !calls.is_empty() {
                let all = [&o.replay.calls[..], &calls[..]].concat();
                let crew = (o.replay.threads, o.replay.crew.clone());
                let images = self.m.images.clone();
                o.replay = Arc::new(Replay::new(all, images, o.brake.clone(), crew, self.is_compiled()))
            }
            if !o.entered {
                o.made_up += calls.len()
            }
            if o.calls.is_empty() {
                o.calls = calls
            }
            o.before = None;
            again.push(i)
        }
        let list: Vec<&Order> = again.iter().map(|i| &orders[*i]).collect();
        let time = (!self.clean.by_clock).then_some(self.limits.time);
        let new = each(&self.brake, time, &list, threads, |o| &o.brake, |o| follow(o));
        for (i, new) in again.into_iter().zip(new) {
            let Some(Ok(l)) = &mut done[i] else { continue };
            match new {
                Some(Ok(new)) if new.open.len() <= l.open.len() => *l = new,
                // more calls can also leave more open
                Some(Ok(_)) => {}
                _ => l.short = Some(self.too_short()),
            }
        }
        Ok(())
    }

    /// Runs the passes of the user and gives names to values. [`finished`] does the rest.
    fn prepared(&mut self, mut l: Lift) -> Res<Ready> {
        let own = l.f.clone();
        self.run_passes(&mut l)?;
        // made-up values say nothing about a pass that knows more
        let own = if self.trusted_passes(&l).is_empty() { l.f.clone() } else { own };
        l.plain = l.f.names.clone();
        let (l, whole) = self.labelled(l);
        Ok(Ready { l, whole, own })
    }

    /// The same function with new code that keeps these registers besides those of its convention, if none of them is
    /// a result.
    pub(super) fn keeping(&mut self, l: &Lift, more: RegSet) -> Option<Arc<Lift>> {
        if l.f.abi.rets.iter().any(|p| more.has(p.at)) {
            return None;
        }
        let mut f = (*l.f).clone();
        f.abi.keeps = f.abi.keeps.both(l.raw.abi.keeps).either(more);
        let (checked, cut) = Default::default();
        let new = self.named(Lift { f: Arc::new(f), checked, cut, ..l.clone() });
        new.code.as_ref().ok()?;
        let new = Arc::new(new);
        self.clean.lifts.insert(l.at, new.clone());
        Some(new)
    }

    /// Gives names to the function and its values, and makes machine code that knows them.
    fn named(&mut self, l: Lift) -> Lift {
        let (l, whole) = self.labelled(l);
        with_code(l, whole.as_ref())
    }

    /// Gives names to the function and its values. The second result is what the machine code has to be made of if
    /// that is not the function itself.
    fn labelled(&mut self, mut l: Lift) -> (Lift, Option<Func>) {
        let mut f = (*l.f).clone();
        if let Ok(old) = &l.code {
            f.notes.retain(|n| !old.notes.contains(n))
        }
        f.names = l.plain.clone();
        self.clean.given.label(&mut f);
        f.name = self.own_name(&l.scene, l.at).unwrap_or_default();
        let whole = self.promised(l.at).and_then(|s| extended(&f, s.signed));
        l.f = Arc::new(f);
        l.labels = self.clean.given.version;
        (l, whole)
    }

    /// Whether a call of the function was recorded, in any branch or made by hand.
    fn is_entered(&self, at: u64) -> bool {
        self.clean.seen.all.get(&at).is_some_and(|c| !c.is_empty()) || !self.calls_elsewhere(at).is_empty()
    }

    /// A recovered function, from before if nothing changed since.
    pub(super) fn lifted(&mut self, scene: &Arc<Scene>, at: u64) -> Res<Arc<Lift>> {
        if let Some(e) = self.lift_all(scene, &[at])?.remove(&at) {
            return Err(e);
        }
        self.clean.lifts.get(&at).cloned().ok_or_else(|| format!("{at:#x} could not be recovered"))
    }

    /// How many random calls a comparison has to make, or the result if that is done.
    fn to_compare(&self, l: &Lift, random: u64) -> Result<u64, Checked> {
        let old = lock(&l.checked).clone();
        let goes_on = self.has_more_time(*lock(&l.cut));
        match old {
            Some(c) if c.bad.is_some() || c.asked >= random && !goes_on => Err(c),
            // what a limit ended is done again with all calls that were asked for
            Some(c) if goes_on => Ok(c.asked.max(random)),
            _ => Ok(random),
        }
    }

    pub(super) fn checked(&mut self, l: &Lift, random: u64) -> Res<Checked> {
        let random = match self.to_compare(l, random) {
            Ok(n) => n,
            Err(done) => return Ok(done),
        };
        let begun = Instant::now();
        let c = self.compare(l, l.code.as_ref().ok(), random)?;
        Ok(self.keep_answer(l, c, begun.elapsed() >= self.limits.time))
    }

    /// Keeps the result of a comparison. With `is_over` it took all of its time.
    fn keep_answer(&self, l: &Lift, mut c: Checked, is_over: bool) -> Checked {
        if !self.clean.by_clock && c.bad.is_none() && is_over {
            // fewer calls than usual may miss a difference, and how many it were depends on the clock
            let gaps = vec![(format!("the comparison was {}", self.stopped()), 0)];
            c = Checked { asked: c.asked, gaps, ..Checked::default() }
        }
        // what something else stopped may go on with the same time
        let stopped = self.brake.on().then_some(Duration::ZERO);
        *lock(&l.cut) = stopped.or(is_over.then_some(self.limits.time));
        *lock(&l.checked) = Some(c.clone());
        c
    }

    /// Compares several functions at the same time, as far as [`Session::settled`] will ask for it. What fails here is
    /// left to it.
    fn compare_all(&mut self, list: &[Arc<Lift>], random: u64) {
        // the recorded calls of a part are in memory together
        const PART: usize = 64;
        let threads = at_once(std::thread::available_parallelism().map_or(1, |n| n.get()));
        let (whole, time) = (self.brake.clone(), self.limits.time);
        for part in list.chunks(PART) {
            let mut trials = vec![];
            for l in part {
                let Ok(n) = self.to_compare(l, random) else { continue };
                if let (false, Ok(Ok(t))) = (whole.on(), self.trial(l, l.code.as_ref().ok(), n)) {
                    trials.push((l, Brake::default(), Mutex::new(t)))
                }
            }
            let run = |(_, own, trial): &(&Arc<Lift>, Brake, Mutex<Trial>)| {
                let _busy = (watch_part(own), own.within(time));
                let begun = Instant::now();
                let c = lock(trial).run(own);
                let is_over = begun.elapsed() >= time;
                own.check().err().filter(|_| !is_over).map_or(Ok((c, is_over)), Err)
            };
            let done = each(&whole, None, &trials, threads, |x| &x.1, run);
            for ((l, ..), c) in trials.iter().zip(done) {
                if let Some(Ok((c, is_over))) = c {
                    self.keep_answer(l, c, is_over);
                }
            }
            self.save_more(false)
        }
    }

    /// Does the long part of [`Session::settled`] for several functions at the same time.
    pub(super) fn settle_all(&mut self, list: &[u64], random: u64) {
        let all = list.iter().filter_map(|a| self.clean.lifts.get(a)).filter(|l| l.open.is_empty());
        let mut all: Vec<Arc<Lift>> = all.cloned().collect();
        if all.len() < 2 {
            return;
        }
        self.compare_all(&all, random);
        let mut again = vec![];
        // what was recovered at another moment is recovered anew first
        for l in all.iter_mut().filter(|l| !l.moved) {
            let c = lock(&l.checked).clone();
            if let Some(new) = c.and_then(|c| self.without_chance(l, &c)) {
                again.push(new.clone());
                *l = new
            }
        }
        self.compare_all(&again, random);
        let mut changed = vec![];
        for l in all {
            let Some(c) = lock(&l.checked).clone().filter(|c| c.bad.is_none()) else { continue };
            if let Some(new) = self.sparing(&l, &c) {
                changed.push((l, new))
            }
        }
        let new: Vec<Arc<Lift>> = changed.iter().map(|x| x.1.clone()).collect();
        self.compare_all(&new, random);
        for (old, new) in changed {
            if lock(&new.checked).as_ref().is_none_or(|c| c.bad.is_some()) {
                self.clean.lifts.insert(old.at, old);
            }
        }
    }

    /// Compares a function as well, and makes new code that also leaves the registers alone which the original
    /// left alone. Callers from the same compiler may know that and keep values there.
    pub(super) fn settled(&mut self, mut l: Arc<Lift>, random: u64) -> Res<(Arc<Lift>, Checked)> {
        let mut c = self.checked(&l, random)?;
        if c.bad.is_some() && l.moved {
            l = self.anew(&l)?;
            c = self.checked(&l, random)?
        }
        if let Some(new) = self.without_chance(&l, &c) {
            l = new;
            c = self.checked(&l, random)?
        }
        let Some(new) = self.sparing(&l, &c) else { return Ok((l, c)) };
        let k = self.checked(&new, random.max(c.asked))?;
        if k.bad.is_some() && c.bad.is_none() {
            self.clean.lifts.insert(l.at, l.clone());
            return Ok((l, c));
        }
        Ok((new, k))
    }

    /// The function with code that may change all registers that its convention lets it change, if it was wrong to keep
    /// more: in the calls so far a register may have had the same value before and after only by chance.
    fn without_chance(&mut self, l: &Lift, c: &Checked) -> Option<Arc<Lift>> {
        let chance = l.f.abi.keeps.without(l.raw.abi.keeps).without(c.spared);
        (c.bad.is_some() && !chance.is_empty()).then(|| self.keeping(l, RegSet::default())).flatten()
    }

    /// The function with code that also leaves the registers alone which the original left alone in all compared calls,
    /// if it changes one of them.
    fn sparing(&mut self, l: &Lift, c: &Checked) -> Option<Arc<Lift>> {
        let e = l.code.as_ref().ok()?;
        // what a called function may change is not known better than its convention
        let all = l.f.calls.iter().fold(c.spared, |all, x| all.both(x.abi.keeps));
        let all = l.f.abi.rets.iter().fold(all, |all, p| all.without(RegSet::of(p.at)));
        // new code cannot always keep the rare ones
        let (changes, less) = (e.changes, all.without(RegSet::RARE));
        let sets = [Some(all), Some(less).filter(|k| *k != all)].into_iter().flatten();
        let mut sets = sets.filter(|k| !k.both(changes).is_empty());
        sets.find_map(|k| self.keeping(l, k))
    }

    /// Recovers a function with all that is known now, because it does something else than the original in calls that
    /// it was not made for. It stays as it was if that leaves something open.
    fn anew(&mut self, l: &Lift) -> Res<Arc<Lift>> {
        self.clean.forget(l.at);
        let done = self.lift_all(&l.scene, &[l.at]);
        let new = self.clean.lifts.get(&l.at).filter(|n| n.open.is_empty()).cloned();
        let new = new.unwrap_or_else(|| {
            self.clean.failed.remove(&l.at);
            Arc::new(Lift { moved: false, ..l.clone() })
        });
        self.clean.lifts.insert(l.at, new.clone());
        done.map(|_| new)
    }

    /// Does a part of the work for one function. It has a time of its own, so that neither the others nor
    /// a busy computer use it up, and gives nothing if it needs more. A time from the user holds for all
    /// functions together.
    fn by_itself<T>(&mut self, work: impl FnOnce(&mut Session) -> Res<T>) -> Res<Option<T>> {
        if self.clean.by_clock {
            return work(self).map(Some);
        }
        let done = self.part(work)?;
        if done.is_none() {
            // not its own time, but the end of the whole command
            self.brake.check()?
        }
        Ok(done)
    }

    fn stopped(&self) -> String {
        format!("stopped by {}", limit(self.limits.time))
    }

    /// Without a time from the user, the clock is only there for what never ends.
    pub(super) fn wait_long(&mut self, a: &Value) {
        self.clean.by_clock = !a["time"].is_null();
        if !self.clean.by_clock {
            self.limits.time = super::PATIENCE
        }
    }

    pub fn cmd_lift(&mut self, a: &Value) -> Res<Reply> {
        self.wait_long(a);
        let at = self.clean_moment(a)?;
        let back = self.here_now();
        lock(&self.rules.said).clear();
        let mut r = if self.is_arm() { self.lift_arm(a, at) } else { self.lift_at(a, at) };
        self.goto(back)?;
        self.clean.keep();
        self.save_more(true);
        self.clean.saving = None;
        if let Ok(r) = &mut r {
            self.about_unfit(r)
        }
        let said = std::mem::take(&mut *lock(&self.rules.said));
        if let (Ok(r), false) = (&mut r, said.is_empty()) {
            r.line(format!("your passes printed {}", text(said.trim_end().as_bytes(), 1000)));
        }
        r
    }

    /// Names results that were kept and could not be used.
    pub(super) fn about_unfit(&mut self, r: &mut Reply) {
        let n = std::mem::take(&mut self.clean.unfit);
        if n > 0 {
            let what = "did not fit to this moment any more, so lift and clean do it again";
            r.line(format!("the kept results of {} {what}", some(n, "function")));
        }
    }

    fn lift_at(&mut self, a: &Value, at: crate::timeline::Moment) -> Res<Reply> {
        let Asked { scene, list, single } = self.subject(at, &words(&a["functions"]), false)?;
        let Some(list) = list.filter(|l| !l.is_empty()) else {
            if a["save"] == true {
                return Err("--save keeps the functions that this command recovers, so name some".into());
            }
            return self.hidden_list(&scene, a);
        };
        if let Some(w) = self.wanted(a)? {
            for a in &list {
                self.clean.wants.insert(*a, w.clone());
            }
        }
        self.begin_saving()?;
        if single {
            return self.lift_one(&scene, list[0], a);
        }
        self.lift_many(&scene, &list, a)
    }

    fn lift_one(&mut self, scene: &Arc<Scene>, at: u64, a: &Value) -> Res<Reply> {
        if scene.area(at) != Area::Program && !within(&scene.interpreters, at) {
            return Err(match scene.area(at) {
                Area::Hidden => format!(
                    "{at:#x} is hidden code itself. pretend lift {} lists the functions that lead there",
                    self.id
                ),
                Area::Library => format!("{} belongs to a library", self.show_addr(at)),
                _ => format!("there is no code at {at:#x}"),
            });
        }
        self.lifted(scene, at)?;
        self.clearer(scene, &[at])?;
        let mut l = self.lifted(scene, at)?;
        let checks = a["check"].as_u64().or((a["check"] == true).then_some(RANDOM));
        // the calls of the run are there already, so they are always compared
        let is_new = lock(&l.checked).is_none() || self.has_more_time(*lock(&l.cut));
        let checks = checks.or((l.open.is_empty() && is_new).then_some(0));
        let checked = match checks {
            Some(n) => {
                let (new, c) = self.settled(l, n)?;
                l = new;
                Some(c)
            }
            None => None,
        };
        let name = self.names.of(&mut self.m, at).unwrap_or(format!("{at:#x}"));
        let mut r = Reply::new(format!("{name}   {at:#x}   {}", l.state()));
        let hidden = if l.hidden > 0 { format!(", {} of them hidden code", count(l.hidden)) } else { String::new() };
        let kind = a["show"].as_str().unwrap_or("c");
        let shown = self.show_lift(&l, kind, a["addresses"] == true)?;
        r.line("");
        let all: Vec<String> = shown.lines().map(String::from).collect();
        let max = if a["lines"].is_null() { 120 } else { lines(a) };
        let left = all.len().saturating_sub(max);
        r.lines.extend(all.into_iter().take(max));
        if left > 0 {
            r.line(format!("... {} more. --lines {} shows all", some(left as u64, "line"), left + max));
        }
        r.line("");
        r.line(format!(
            "{} followed{hidden}. {} in {} remain",
            some(l.steps, "instruction"),
            some(l.insts() as u64, "operation"),
            some(l.f.blocks.len() as u64, "block"),
        ));
        if !l.keys.is_empty() {
            let list: Vec<String> = l.keys.iter().take(4).map(|k| k.to_string()).collect();
            r.line(format!("copies of the same code are told apart by {}", list.join(", ")));
        }
        let compared = self.clean.seen.compared.get(&at).filter(|_| l.passed() > 0);
        let others = compared.map_or(vec![], |c| self.apart_from(l.scene.at, c));
        if !others.is_empty() {
            let list: Vec<String> = others.iter().take(MOST_NAMES).map(|b| Self::branch_name(*b)).collect();
            let more = if others.len() > MOST_NAMES { ", ..." } else { "" };
            r.line(format!("calls in other branches were compared as well: {}{more}", list.join(", ")));
        }
        if l.found.made_up > 0 {
            let shown = some(l.found.made_up as u64, "random call");
            let what = if l.open.is_empty() { "showed where it goes" } else { "did not show enough" };
            r.line(format!("no call of the run entered it, {shown} made for this {what}"));
        }
        for x in &l.refused {
            r.line(x.clone());
        }
        for (name, why) in &l.unused {
            r.line(format!("NOT USED: pass {name}: {why}"));
        }
        self.about(&mut r, &l, kind != "c");
        let id = self.id.clone();
        if let Some(b) = checked.as_ref().and_then(|c| c.bad.as_ref()) {
            r.line(format!("smallest difference found: {} {}", b.with, b.what));
            r.next(format!("pretend lift {id} {at:#x} --show ir"));
        } else if let Some(o) = l.open.first() {
            if !self.is_entered(at) {
                r.next(showing(&id, at, l.found.made_up));
            }
            r.next(format!("pretend look {id} code:{:#x}:20", o.from));
        } else if l.passed() == 0 && checks.is_none() && !l.catches {
            r.next(format!("pretend lift {id} {at:#x} --check {RANDOM}"));
        } else if !l.catches {
            if checked.as_ref().is_some_and(|c| c.is_only_random()) {
                r.next(entering(&id, at));
            }
            if self.clean.given.names.functions.get(&at).is_none_or(|f| f.proto.is_none()) {
                let ty = self.clean.given.type_shown(&shown);
                r.next(format!("pretend name {id} {at:#x} NAME --type \"{ty}\""));
            }
            let save = scene.saving();
            let save = save.rsplit_once(" --save").map_or("", |s| s.1);
            r.next(format!("pretend clean {id} --functions {at:#x} --save{save}"));
        }
        self.put_lift(&mut r, &l);
        r.put("code", shown);
        Ok(r)
    }

    fn trusted_passes<'a>(&self, l: &'a Lift) -> Vec<&'a str> {
        l.passes.iter().map(|p| &*p.0).filter(|p| self.rules.trusts(p)).collect()
    }

    /// What is assumed or missing.
    fn about(&self, r: &mut Reply, l: &Lift, notes: bool) {
        for o in l.open.iter().skip(1).take(4) {
            r.partly(format!("open at {:#x}: {}", o.from, o.why));
        }
        // the pseudo code begins with them
        for n in l.f.notes.iter().take(if notes { 4 } else { 0 }) {
            r.partly(n.clone());
        }
        if !l.assumed.is_empty() {
            let list: Vec<String> = l.assumed.iter().take(3).map(|a| format!("{a:#x}")).collect();
            r.partly(format!("the tables at {} count as constant, the run never changed them", list.join(", ")));
        }
        if let Some(t) = trusted_text(&l.trusted) {
            r.partly(t);
        }
        if let Some(t) = checks_text(&l.trusted.checks, l.found.made_up > 0) {
            r.partly(t);
        }
        if let Some(t) = ruled_text(&l.trusted.ruled) {
            r.partly(t);
        }
        let trusted = self.trusted_passes(l);
        if !trusted.is_empty() {
            let none = lock(&l.checked).as_ref().is_none_or(|c| c.bad.is_none() && c.passed() == 0);
            let how = if none { "no call was compared" } else { "only calls were compared" };
            r.partly(format!("the pass {} counts as right, {how}", trusted.join(", ")));
        }
        if let Some(d) = &l.differs {
            r.partly(d.clone());
        }
        if let Some((m, from)) = self.clean.seen.patched.get(&l.at) {
            for b in self.apart_from(l.scene.at, &[*m]) {
                r.partly(format!("{} has other code at {from:#x}, so its calls do not count", Self::branch_name(b)));
            }
        }
        if l.passed() == 0 {
            self.about_others(r, &l.scene)
        }
        if let (Some(w), true) = (&l.fixed, l.open.is_empty()) {
            r.partly(format!("some of its numbers may be addresses of this run, {w}"));
        }
        if let (Err(e), true) = (&l.code, l.open.is_empty()) {
            r.partly(format!("no machine code: {e}"));
        }
        if let Some(w) = l.code.as_ref().ok().and_then(|e| of_this_run(e, &l.scene)) {
            r.partly(format!("not right in a new file: {w}"));
        }
    }

    /// Names how many branches were too much to look for calls in.
    fn about_others(&self, r: &mut Reply, scene: &Scene) {
        let left = self.rests(scene.at).1 as u64;
        if left > 0 {
            r.partly(format!("calls in {} were not looked for, --at NAME works in one", some(left, "other branch")));
        }
    }

    fn put_lift(&self, r: &mut Reply, l: &Lift) {
        let c = lock(&l.checked).clone().unwrap_or_default();
        r.put("at", l.at).put("state", l.state()).put("steps", l.steps).put("hidden", l.hidden);
        r.put("size", json!([l.size.0, l.size.1])).put("blocks", l.f.blocks.len());
        r.put("compared", json!({"run": c.recorded, "random": c.random, "tried": c.runs + c.tried, "found": c.sought, "reached": c.led, "stopped": c.stopped, "left_out": c.gaps, "not_reached": c.missed.as_ref().map(|m| json!({"blocks": m.blocks.0, "of": m.blocks.1, "at": m.at})), "different": c.bad.as_ref().map(|b| json!({"stage": b.stage, "with": b.with, "what": b.what}))}));
        r.put("open", l.open.iter().map(|o| json!({"at": o.from, "why": o.why})).collect::<Vec<_>>());
        r.put("keys", l.keys.iter().map(|k| k.to_string()).collect::<Vec<_>>());
        let checks = l.trusted.checks.iter();
        let checks: Vec<Value> =
            checks.map(|c| json!({"at": c.at, "value": c.value, "times": c.times, "clocks": c.clocks})).collect();
        let paths = l.trusted.ruled.iter();
        let paths: Vec<Value> =
            paths.map(|p| json!({"at": p.at, "rule": p.rule, "of": p.of, "values": p.values})).collect();
        r.put(
            "assumed",
            json!({"tables": l.assumed, "values": l.trusted.units, "cpuid": l.trusted.cpuid, "checks": checks, "paths": paths}),
        );
        if let Some(d) = &l.differs {
            r.put("differs", d.clone());
        }
        r.put("made_up", l.found.made_up);
        r.put("fixed", l.fixed.clone()).put("catches", l.catches).put("cleans", l.cleans);
        r.put("passes", l.passes.iter().map(|p| json!([p.0, p.1])).collect::<Vec<_>>());
        r.put("of_this_run", l.code.as_ref().ok().and_then(|e| of_this_run(e, &l.scene)));
        r.put("not_used", l.unused.iter().map(|u| json!({"pass": u.0, "why": u.1})).collect::<Vec<_>>());
    }

    fn lift_many(&mut self, scene: &Arc<Scene>, list: &[u64], a: &Value) -> Res<Reply> {
        let failed = self.lift_all(scene, list)?;
        self.clearer(scene, list)?;
        let random = a["check"].as_u64().unwrap_or(if a["check"] == true { RANDOM } else { 0 });
        let mut rows: Vec<(u8, String, Value)> = vec![];
        let (mut same, mut open, mut bad, mut unchecked) = (0, 0, 0, 0);
        self.settle_all(list, random);
        for at in list {
            let name = self.func_name(*at);
            let name = if name.starts_with("0x") { String::new() } else { format!(" {name}") };
            if let Some(e) = failed.get(at) {
                bad += 1;
                rows.push((0, format!("{at:#x}{name}   FAILED: {e}"), json!({"at": at, "failed": e})));
                continue;
            }
            let Some(mut l) = self.clean.lifts.get(at).cloned() else { continue };
            if l.open.is_empty() && !self.brake.on() {
                l = self.settled(l, random)?.0;
                self.save_more(false)
            }
            let rank = match (&l.open[..], l.failed(), l.passed()) {
                ([_, ..], ..) => 1,
                (_, true, _) => 0,
                (_, _, 0) => 2,
                _ => 3,
            };
            *[&mut bad, &mut open, &mut unchecked, &mut same][rank as usize] += 1;
            let mut r = Reply::new("");
            self.put_lift(&mut r, &l);
            rows.push((
                rank,
                format!(
                    "{at:#x}{name}   {} -> {} in {}   {}",
                    count(l.steps),
                    some(l.insts() as u64, "operation"),
                    some(l.f.blocks.len() as u64, "block"),
                    l.state()
                ),
                r.json(),
            ))
        }
        rows.sort_by_key(|r| r.0);
        let mut r = Reply::new(format!(
            "{}: {same} same as the original in all compared calls, {unchecked} not checked, {open} open, {bad} failed",
            some(list.len() as u64, "function")
        ));
        r.put("functions", rows.iter().map(|x| x.2.clone()).collect::<Vec<_>>());
        let first = rows.first().map(|x| (x.0, x.2["at"].as_u64().unwrap_or(0)));
        r.lines.extend(rows.into_iter().map(|x| x.1));
        r.cut(lines(a), "--lines 200 shows more");
        r.lines.extend(self.unused_passes(list));
        if unchecked + open > 0 {
            self.about_others(&mut r, scene)
        }
        let id = self.id.clone();
        let only_random = |a: &&u64| {
            let l = self.clean.lifts.get(*a);
            l.is_some_and(|l| !l.catches && lock(&l.checked).as_ref().is_some_and(|c| c.is_only_random()))
        };
        let missed: Vec<u64> = list.iter().filter(only_random).copied().collect();
        if let Some(at) = missed.first() {
            let names: Vec<String> = missed.iter().take(5).map(|a| format!("{a:#x}")).collect();
            let more = if missed.len() > 5 { ", ..." } else { "" };
            r.line(format!(
                "no call of the run entered {}{more}, only random calls were compared. Hidden code can also run a copy of a function without entering it",
                names.join(", ")
            ));
            r.put("not_entered", missed.clone());
            r.next(entering(&id, *at));
        }
        let is_open = |a: &&u64| self.clean.lifts.get(*a).is_some_and(|l| !l.open.is_empty());
        if let Some(at) = list.iter().filter(is_open).find(|a| !self.is_entered(**a)) {
            r.next(showing(&id, *at, self.clean.lifts.get(at).map_or(0, |l| l.found.made_up)));
        }
        if unchecked > 0 && random == 0 {
            r.next(format!("pretend lift {id} {} --check {RANDOM}", scene.all("lifted")));
        }
        if let Some((0..=1, at)) = first {
            r.next(format!("pretend lift {id} {at:#x}"));
        }
        if same + unchecked > 0 {
            r.next(format!("pretend clean {id}{}", scene.saving()));
        }
        Ok(r)
    }

    /// Recovers functions once more if conventions that became known make their calls clearer. One that gets worse
    /// stays as it was.
    fn clearer(&mut self, scene: &Arc<Scene>, list: &[u64]) -> Res<()> {
        let given = self.given_abis(scene.bits, scene.windows).0;
        let again: Vec<u64> = list.iter().copied().filter(|a| self.is_vague(*a, &given)).collect();
        if again.is_empty() || self.brake.on() {
            return Ok(());
        }
        let old: Vec<Arc<Lift>> = again.iter().filter_map(|a| self.clean.forget(*a)).collect();
        let done = self.lift_all(scene, &again);
        for l in old {
            let new = self.clean.lifts.get(&l.at);
            if new.is_none_or(|n| l.open.is_empty() && !n.open.is_empty()) {
                self.clean.failed.remove(&l.at);
                self.clean.lifts.insert(l.at, l);
            }
        }
        done.map(drop)
    }

    /// Whether a function calls another recovered one without knowing its arguments.
    fn is_vague(&self, at: u64, given: &BTreeMap<u64, Abi>) -> bool {
        let Some(l) = self.clean.lifts.get(&at) else { return false };
        let then = &l.found.view.told().abis;
        l.f.calls.iter().any(|c| {
            let To::Code(a) = c.to else { return false };
            let clear = |g: &Arc<Lift>| !g.f.abi.more && then.get(&a) != Some(&g.f.abi) && g.is_sure();
            c.abi.more && a != at && !given.contains_key(&a) && self.clean.lifts.get(&a).is_some_and(clear)
        })
    }

    /// The text of a function, with what its names mean.
    pub(super) fn listing(&mut self, l: &Lift, addresses: bool) -> Res<Listing> {
        let names = self.names_around(l);
        guarded(|| Ok(show::code(&l.f, &names, addresses, &l.scene)))
    }

    fn show_lift(&mut self, l: &Arc<Lift>, kind: &str, addresses: bool) -> Res<String> {
        let mut failed = String::new();
        if kind == "c" {
            match self.listing(l, addresses) {
                Ok(t) => {
                    self.clean.shown.insert(l.at, (l.f.clone(), Some(super::given::meanings(&t))));
                    return Ok(t.text);
                }
                Err(e) => failed = format!("{e}\n"),
            }
        }
        if ["c", "ir"].contains(&kind) {
            self.clean.shown.insert(l.at, (l.f.clone(), None));
        }
        let names = self.names_around(l);
        match kind {
            "c" | "ir" => Ok(failed + &show::values(&l.f, &names)),
            "raw" => Ok(show::values(&l.raw, &names)),
            "blocks" => Ok(show::blocks(&l.f)),
            "asm" => match &l.code {
                Ok(e) => Ok(show::machine_code(e, l.scene.bits, l.at, &names)),
                Err(e) => Err(format!("there is no new machine code for {:#x}: {e}", l.at)),
            },
            k => Err(format!("--show takes c, ir, raw, asm or blocks, not {}", short(k))),
        }
    }
}

/// What counted as constant only because of the run, for the reader.
fn trusted_text(t: &Trusted) -> Option<String> {
    let mut parts = vec![];
    if !t.units.is_empty() {
        let list: Vec<String> = t.units.iter().take(3).map(|a| format!("{a:#x}")).collect();
        let more = if t.units.len() > 3 { " and more" } else { "" };
        parts.push(format!("{} at {}{more}", some(t.units.len() as u64, "value"), list.join(", ")))
    }
    if !t.cpuid.is_empty() {
        let list: Vec<String> = t.cpuid.iter().map(|a| format!("{a:#x}")).collect();
        parts.push(format!("the answers of cpuid to {}", list.join(", ")))
    }
    let what = parts.join(" and ");
    (!what.is_empty())
        .then(|| format!("{what} count as constant, because the run never changed them. --assume no if they do change"))
}

/// Values that count as constant although the clock goes into them, for the reader.
fn checks_text(all: &[Check], made_up: bool) -> Option<String> {
    all.first()?;
    let list: Vec<String> = all.iter().take(3).map(|c| format!("{:#x} at {:#x}", c.value, c.at)).collect();
    let more = if all.len() > 3 { " and more" } else { "" };
    let what = match (all.iter().all(|c| c.memory), all.len()) {
        (true, 1) => "the function checks its own memory, and this counts as passed".to_string(),
        (true, n) => format!("the function checks its own memory {n} times, and this counts as passed"),
        (_, 1) => "a value counts as constant although the clock goes into it".to_string(),
        (_, n) => format!("{n} values count as constant although the clock goes into them"),
    };
    // 0 if a run did not come there and the code was started by itself
    let times = all.iter().map(|c| c.times).filter(|n| *n > 0).min().unwrap_or(0);
    let clocks = some(all.iter().map(|c| c.clocks).min().unwrap_or(0) as u64, "other clock");
    let seen = match times {
        0 => "tried without a run".to_string(),
        1 => "seen once".to_string(),
        n => format!("seen {n} times"),
    };
    let seen = if made_up && times > 0 { seen + " in random calls" } else { seen };
    let list = list.join(", ");
    Some(format!("{what}: {list}{more}, {seen} and the same with {clocks}. --assume no if it does change"))
}

/// Whether the convention of a function lists all arguments on the stack that its code uses. Those
/// whose address goes somewhere do not show, as whoever gets it may read on behind them, and neither
/// do those that a jump at the end passes on to a function that nothing is known about.
fn takes_all(f: &Func, windows: bool) -> bool {
    if f.blocks.iter().any(|b| matches!(b.end, End::Tail(n) if f.calls[n as usize].abi.more)) {
        return false;
    }
    let word = f.bits as i64 / 8;
    // the place of the return address, and the four that a caller on Windows leaves for registers
    let first = if windows && f.bits == 64 { 5 * word } else { word };
    let place = |v: Val| if let Op::Stack(a) = f.op(v) { Some(a) } else { None };
    let (mut direct, mut stored) = (vec![0u32; f.insts.len()], BTreeSet::new());
    super::each(f, |v| {
        if let (Op::Load(_) | Op::Store(_), Some(to)) = (f.op(v), f.args(v).first()) {
            direct[to.0 as usize] += 1;
            stored.extend(place(*to).filter(|_| matches!(f.op(v), Op::Store(_))))
        }
    });
    let count = uses(f, &Shape::of(f));
    let listed = |a: i64| f.abi.params.iter().any(|p| p.at == Spot::Stack(a as i32));
    // a function with a variable number of arguments puts the registers for them beside the others
    let beside = |a: i64| (a..first).step_by(word as usize).all(|n| stored.contains(&n));
    let mut all = true;
    super::each(f, |v| {
        let Some(a) = place(v).filter(|a| *a >= word) else { return };
        let given = count[v.0 as usize] > direct[v.0 as usize];
        all &= if a < first { !(given && beside(a)) } else { !given && listed(a) }
    });
    all
}

pub(super) fn guarded<T>(f: impl FnOnce() -> Res<T>) -> Res<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or_else(|p| {
        let text = p.downcast_ref::<String>().cloned().or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()));
        let (text, at) = (text.unwrap_or_default(), crate::engine::last_place());
        Err(format!("an internal error at {at}, please report the function: {}", short(&text)))
    })
}

/// A function that only needs its machine code and a last look.
struct Ready {
    l: Lift,
    /// What the machine code is made of if that is not the function itself.
    whole: Option<Func>,
    /// Without the passes of the user that know more than the program shows.
    own: Arc<Func>,
}

fn finished(r: &Ready) -> Res<Lift> {
    guarded(|| {
        let mut l = with_code(r.l.clone(), r.whole.as_ref());
        if l.open.is_empty() {
            // a quick look at both versions, long before the comparison with the original
            if let Err(e) = same_meaning(&l.raw, &r.own, &l.constants(), 24) {
                l.refused.push(format!("DOUBT: the simplification may have changed the meaning: {e}"))
            }
        }
        Ok(l)
    })
}

fn with_code(mut l: Lift, whole: Option<&Func>) -> Lift {
    l.code = emitted(whole.unwrap_or(&l.f), &l.scene);
    if let Some(e) = l.code.as_ref().ok().filter(|e| !e.notes.is_empty()) {
        Arc::make_mut(&mut l.f).notes.extend(e.notes.clone())
    }
    l
}

pub(super) fn emitted(f: &Func, s: &Scene) -> Result<Emitted, String> {
    if is_open(f) {
        return Err("parts of it are open".into());
    }
    if let Some(why) = super::abi::tied(s, f) {
        return Err(why.into());
    }
    guarded(|| pretend_emit::emit(f, &pretend_emit::Options { windows: s.windows, base: s.module.0 }))
}

/// Data of the program that has no right to change. Words that the loader or the program itself filled in
/// are left out: they hold values of this run.
pub(super) fn constants(s: &Scene) -> Vec<(u64, Vec<u8>)> {
    let mut left = MOST_CONSTANTS;
    let mut out = vec![];
    for g in s.mem.regions().filter(|g| g.start >= s.module.0 && g.end <= s.module.1) {
        if g.prot & (R | W | X) == R && g.end - g.start <= left {
            left -= g.end - g.start;
            let mut b = vec![0; (g.end - g.start) as usize];
            let n = s.mem.peek(g.start, &mut b);
            b.truncate(n);
            let (word, mut from) = (s.word(), 0);
            for i in (0..n / word).map(|i| i * word) {
                let mut v = [0; 8];
                v[..word].copy_from_slice(&b[i..i + word]);
                let (v, at) = (u64::from_le_bytes(v), g.start + i as u64);
                if s.is_slot(at) || s.is_filled(at, word) || s.leads_out(v) || s.is_of_this_run(v) {
                    if from < i {
                        out.push((g.start + from as u64, b[from..i].to_vec()))
                    }
                    from = i + word
                }
            }
            if from < n {
                out.push((g.start + from as u64, b.split_off(from)))
            }
        }
    }
    out
}

/// The command that shows where an open function goes, and what it calculates from its own memory.
fn showing(id: &str, at: u64, made_up: usize) -> String {
    let why = if made_up == 0 { "so nothing shows where it goes" } else { "and random ones did not show enough" };
    format!("pretend call {id} {at:#x} ARGUMENTS   no call entered it yet, {why}. Then lift it again")
}

/// The command that gives a function a call to compare with.
pub(super) fn entering(id: &str, at: u64) -> String {
    format!("pretend call {id} {at:#x} ARGUMENTS   is compared as well. Other input may enter it too")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clean::check::tests::ended;
    use crate::clean::check::Bad;
    use crate::clean::seen::tests::{calls_if_set, run_with, CALLED, DOUBLE, TRIPLE};
    use pretend_ssa::{Build, Call, Effects};
    use std::sync::OnceLock;

    #[test]
    fn a_function_without_an_end_costs_only_itself() {
        let whole = Brake::default();
        let list: Vec<(Brake, bool)> = (0..30).map(|i| (Brake::default(), i == 0)).collect();
        let run = |x: &(Brake, bool)| -> Res<()> {
            loop {
                std::thread::sleep(Duration::from_millis(60));
                x.0.check()?;
                if !x.1 {
                    return Ok(());
                }
            }
        };
        let done = each(&whole, Some(Duration::from_secs(1)), &list, 2, |x| &x.0, run);
        assert_eq!(done[0], Some(Err("stopped by the time limit of 1 s".into())));
        assert!(done[1..].iter().all(|d| *d == Some(Ok(()))), "{done:?}");
        whole.pull("your request");
        let done = each(&whole, Some(Duration::from_secs(1000)), &list, 2, |x| &x.0, run);
        assert_eq!(done[0], Some(Err("stopped by your request".into())));
        assert_eq!(done.last(), Some(&None))
    }

    #[test]
    fn a_comparison_that_was_stopped_says_nothing() {
        let (_, mut s, scene) = ended();
        let l = s.lifted(&scene, 0x401010).unwrap();
        let time = std::mem::take(&mut s.limits.time);
        let c = s.checked(&l, 5).unwrap();
        assert_eq!((c.passed(), c.nothing()), (0, Some("the comparison was stopped by the time limit of 0 s".into())));
        s.limits.time = time;
        assert_eq!(s.checked(&l, 5).unwrap().passed(), 5)
    }

    #[test]
    fn a_limit_that_ended_something_only_counts_for_the_same_time() {
        let (_, mut s, scene) = ended();
        let (short, long) = (Duration::from_secs(1), Duration::from_secs(1000));
        s.limits.time = long;
        let l = s.lifted(&scene, 0x401010).unwrap();
        let few = Checked { asked: 5, random: 1, tried: 1, ..Checked::default() };
        (*lock(&l.checked), *lock(&l.cut)) = (Some(few), Some(short));
        s.limits.time = short;
        assert_eq!(s.checked(&l, 5).unwrap().passed(), 1);
        // all calls that were asked for before are compared, also by a command that asks for none
        s.limits.time = long;
        assert_eq!(s.checked(&l, 0).unwrap().passed(), 5);
        assert_eq!(*lock(&l.cut), None);
        s.limits.time = Duration::ZERO;
        s.checked(&l, 9).unwrap();
        assert_eq!(*lock(&l.cut), Some(Duration::ZERO));
        s.limits.time = long;
        assert_eq!(s.checked(&l, 0).unwrap().passed(), 9);

        for partial in [false, true] {
            let l = Arc::new(Lift { short: Some(short), partial, ..(*l).clone() });
            s.clean.lifts.insert(l.at, l.clone());
            s.limits.time = short;
            assert!(Arc::ptr_eq(&s.lifted(&scene, l.at).unwrap(), &l));
            // code that was not followed to the end is followed again
            s.limits.time = long;
            let new = s.lifted(&scene, l.at).unwrap();
            assert_eq!((new.short, new.partial, new.shares_code(&l)), (None, false, !partial))
        }
    }

    #[test]
    fn only_the_clock_makes_a_time_too_short() {
        let (_, mut s, _) = ended();
        s.limits.time = Duration::from_secs(5);
        assert_eq!(s.too_short(), s.limits.time);
        s.brake.pull(&limit(s.limits.time));
        assert_eq!(s.too_short(), s.limits.time);
        s.brake.free();
        s.brake.pull("your request");
        assert_eq!(s.too_short(), Duration::ZERO)
    }

    #[test]
    fn a_recovered_function_keeps_no_replay() {
        let (_, mut s, scene) = ended();
        let o = s.order(&scene, 0x401010, &Crew::new(2)).unwrap();
        let _l = follow(&o).unwrap();
        assert_eq!(Arc::strong_count(&o.replay), 1)
    }

    /// Puts a function in place of a recovered one that only has another convention.
    fn declare(s: &mut Session, l: &Lift, change: impl Fn(&mut Abi)) {
        let mut f = (*l.f).clone();
        change(&mut f.abi);
        s.clean.lifts.insert(l.at, Arc::new(Lift { f: Arc::new(f), checked: Default::default(), ..l.clone() }));
    }

    #[test]
    fn callers_follow_the_functions_that_they_call() {
        let (_, mut s, scene) = ended();
        let (at, called) = (0x4010e0, 0x401010);
        let passes = |l: &Lift| {
            let c = l.f.calls.iter().find(|c| c.to == To::Code(called)).unwrap();
            c.abi.params.iter().any(|p| p.at == Spot::Reg(2))
        };
        let more = |a: &mut Abi| a.params.push(Part { at: Spot::Reg(2), ty: Ty::I64 });
        // the caller is recovered first, and only knows the other function from its code
        let first = s.lifted(&scene, at).unwrap();
        let g = s.lifted(&scene, called).unwrap();
        assert!(!passes(&first) && Arc::ptr_eq(&first, &s.lifted(&scene, at).unwrap()));
        declare(&mut s, &g, more);
        let second = s.lifted(&scene, at).unwrap();
        assert!(passes(&second) && Arc::ptr_eq(&second, &s.lifted(&scene, at).unwrap()));
        // other registers that stay the same are no reason, a comparison that failed is one
        declare(&mut s, &g, |a| {
            more(a);
            a.keeps.add(Spot::Reg(7))
        });
        assert!(Arc::ptr_eq(&second, &s.lifted(&scene, at).unwrap()));
        let bad = Bad { stage: "recovery", with: "nothing".into(), what: "is another one".into() };
        *lock(&s.clean.lifts[&called].checked) = Some(Checked { bad: Some(bad), ..Checked::default() });
        let third = s.lifted(&scene, at).unwrap();
        assert!(!passes(&third) && Arc::ptr_eq(&third, &s.lifted(&scene, at).unwrap()))
    }

    #[test]
    fn callers_follow_what_the_same_command_finds_out() {
        let (_, mut s, scene) = ended();
        let (at, called) = (0x4010e0, 0x401010);
        let passed = |l: &Lift| {
            let c = l.f.calls.iter().find(|c| c.to == To::Code(called)).unwrap();
            c.abi.params.len()
        };
        let g = s.lifted(&scene, called).unwrap();
        declare(&mut s, &g, |a| a.params.truncate(1));
        let first = s.lifted(&scene, at).unwrap();
        assert_eq!(passed(&first), 1);
        // the other function is recovered again, and really takes two
        let old = (*s.clean.lifts[&called]).clone();
        s.clean.lifts.insert(called, Arc::new(Lift { short: Some(Duration::ZERO), ..old }));
        assert!(s.lift_all(&scene, &[at, called]).unwrap().is_empty());
        assert_eq!(passed(&s.clean.lifts[&at]), 2);
        // one that a limit stopped is no reason to follow its callers again
        let last = s.clean.lifts[&at].clone();
        s.clean.lifts.remove(&called);
        s.clean.slow.insert(called);
        assert!(Arc::ptr_eq(&last, &s.lifted(&scene, at).unwrap()));
        s.clean.slow.remove(&called);
        assert!(!Arc::ptr_eq(&last, &s.lifted(&scene, at).unwrap()))
    }

    #[test]
    fn another_branch_keeps_what_was_recovered() {
        let (_e, mut s, first) = calls_if_set(3, &[(0x80, TRIPLE)]);
        let scene = s.scene(first, None).unwrap();
        let l = s.lifted(&scene, CALLED).unwrap();
        assert_eq!(s.settled(l.clone(), 0).unwrap().1.recorded, 1);
        let second = run_with(&mut s, &[(0x40_2000, &[5][..])]);
        let there = s.scene(second, None).unwrap();
        let new = s.lifted(&there, CALLED).unwrap();
        assert!(new.shares_code(&l) && Arc::ptr_eq(&new.scene, &there));
        // the call of the first run is compared with the others
        let c = s.settled(new, 0).unwrap().1;
        assert_eq!((c.recorded, c.bad), (2, None));
        // a call made by hand gives another scene for the same moment
        s.cur = first;
        s.cmd_call(&json!({"function": "0x401080", "args": ["7"]})).unwrap();
        let more = s.scene(first, None).unwrap();
        let new = s.lifted(&more, CALLED).unwrap();
        assert!(!Arc::ptr_eq(&more, &scene) && new.shares_code(&l));
        let c = s.settled(new, 0).unwrap().1;
        assert_eq!((c.recorded, c.bad), (3, None))
    }

    #[test]
    fn a_register_that_only_kept_its_value_by_chance_may_change() {
        // mov ecx, edi; shr ecx, 8; mov edx, edi; shr edx, 16; lea eax, [rdi+rdi*2]; imul eax, ecx; xor eax, edx; ret
        let code: &[u8] = &[
            0x89, 0xf9, 0xc1, 0xe9, 8, 0x89, 0xfa, 0xc1, 0xea, 16, 0x8d, 0x04, 0x7f, 0x0f, 0xaf, 0xc1, 0x31, 0xd0, 0xc3,
        ];
        let (_e, mut s, first) = calls_if_set(3, &[(0x80, code)]);
        let scene = s.scene(first, None).unwrap();
        let l = s.lifted(&scene, CALLED).unwrap();
        // both are 0 in front of the call and behind it
        let (l, c) = s.settled(l, 0).unwrap();
        assert!(c.bad.is_none() && l.f.abi.keeps.has(Spot::Reg(1)) && l.f.abi.keeps.has(Spot::Reg(2)));
        let (l, c) = s.settled(l, 5).unwrap();
        assert_eq!((c.random, c.bad), (5, None));
        assert!(!l.f.abi.keeps.has(Spot::Reg(1)) && !l.f.abi.keeps.has(Spot::Reg(2)))
    }

    #[test]
    fn functions_that_are_compared_together_get_the_same_answers() {
        // the first needs new code because a register only kept its value by chance, as in the test above
        let code: &[u8] = &[
            0x89, 0xf9, 0xc1, 0xe9, 8, 0x89, 0xfa, 0xc1, 0xea, 16, 0x8d, 0x04, 0x7f, 0x0f, 0xaf, 0xc1, 0x31, 0xd0, 0xc3,
        ];
        let list = [CALLED, CALLED + 0x40];
        let answers = |together: bool| {
            let (_e, mut s, first) = calls_if_set(3, &[(0x80, code), (0xc0, TRIPLE)]);
            let scene = s.scene(first, None).unwrap();
            assert!(s.lift_all(&scene, &list).unwrap().is_empty());
            for a in list {
                let l = s.clean.lifts[&a].clone();
                s.settled(l, 0).unwrap();
            }
            if together {
                s.settle_all(&list, 5);
                let is_done = |a| lock(&s.clean.lifts[a].checked).as_ref().is_some_and(|c: &Checked| c.bad.is_none());
                assert!(list.iter().all(is_done))
            }
            list.map(|a| {
                let l = s.clean.lifts[&a].clone();
                let (l, c) = s.settled(l, 5).unwrap();
                (c, l.code.as_ref().unwrap().bytes.clone(), l.f.abi.keeps)
            })
        };
        let alone = answers(false);
        assert!(alone.iter().all(|x| x.0.bad.is_none() && x.0.random == 5));
        assert_eq!(alone, answers(true))
    }

    #[test]
    fn a_search_begins_with_calls_of_the_same_run() {
        // cmp edi, 12345678h; jne over the next one; mov dword [402010h], 5; ret
        let code: &[u8] =
            &[0x81, 0xff, 0x78, 0x56, 0x34, 0x12, 0x75, 11, 0xc7, 4, 0x25, 0x10, 0x20, 0x40, 0, 5, 0, 0, 0, 0xc3];
        // one byte of the argument is enough for this run
        let (_e, mut s, first) = calls_if_set(0, &[(0x80, code), (0x1000, &[0, 0x56, 0x34, 0x12][..])]);
        let reached = |s: &mut Session, at: Moment| {
            let scene = s.scene(at, None).unwrap();
            let l = s.lifted(&scene, CALLED).unwrap();
            let c = s.settled(l.clone(), 5).unwrap().1;
            assert!(c.bad.is_none() && c.missed.as_ref().is_some_and(|m| m.blocks.0 == 0), "{}", c.text());
            l
        };
        let l = reached(&mut s, first);
        let second = run_with(&mut s, &[(0x40_2000, &[7, 0, 0, 0][..])]);
        assert!(reached(&mut s, second).shares_code(&l))
    }

    #[test]
    fn constants_that_were_not_compared_in_time_are_compared_later() {
        let (_e, mut s, first) = calls_if_set(3, &[(0x80, TRIPLE)]);
        run_with(&mut s, &[(0x40_2000, &[5][..])]);
        let scene = s.scene(first, None).unwrap();
        let mut l = (*s.lifted(&scene, CALLED).unwrap()).clone();
        let all = l.others.clone();
        assert!(all.len() == 1 && l.differs.is_none());
        // an address of data that is constant, at a moment with other names
        let mut f = Func::new(CALLED, 64);
        let v = f.new_inst(Op::Con(0x40_2044), Ty::I64, &[], CALLED);
        f.block_mut(ENTRY).insts = vec![v];
        l.raw = Arc::new(f);
        let mut there = (*scene).clone();
        there.constants = OnceLock::from(vec![(0x40_2040, vec![0; 32])]);
        let mut o = s.order(&scene, CALLED, &Crew::new(2)).unwrap();
        o.scene = Arc::new(there);
        s.brake.pull("your request");
        let late = s.taken_over(&l, &o, &all).unwrap();
        let why = "; its constants were not compared with those of other branches: stopped by your request";
        assert!(late.others.is_empty() && late.state().ends_with(why), "{}", late.state());
        let state = Lift { catches: true, ..late.clone() }.state();
        assert!(state.starts_with(CATCHES) && state.ends_with(why), "{state}");
        s.brake.free();
        let new = s.taken_over(&late, &o, &all).unwrap();
        assert_eq!((new.differs, new.others), (None, all))
    }

    #[test]
    fn clean_takes_no_function_of_another_branch_if_the_time_is_over() {
        let (_e, mut s, first) = calls_if_set(3, &[(0x80, TRIPLE)]);
        let scene = s.scene(first, None).unwrap();
        let l = s.lifted(&scene, CALLED).unwrap();
        assert!(s.settled(l.clone(), 5).unwrap().1.bad.is_none());
        let second = run_with(&mut s, &[(CALLED, DOUBLE)]);
        let there = s.scene(second, None).unwrap();
        // its calls are known, so only following the code is left
        s.order(&there, CALLED, &Crew::new(2)).unwrap();
        s.clean.by_clock = true;
        s.brake.pull("your request");
        let c = s.choose(&there, Some(vec![CALLED]), &json!({"check": 5})).unwrap();
        assert!(c.good.is_empty());
        assert_eq!(c.left, [(CALLED, "there was no time left for it".to_string())]);
        s.brake.free();
        let c = s.choose(&there, Some(vec![CALLED]), &json!({"check": 5})).unwrap();
        assert!(c.left.is_empty() && c.good.len() == 1 && !c.good[0].shares_code(&l), "{:?}", c.left)
    }

    #[test]
    fn a_target_that_another_branch_showed_is_named() {
        // push rbx; jmp rdi, and pop rbx; ret
        let (_e, mut s, first) = calls_if_set(0, &[(0x80, &[0x53, 0xff, 0xe7][..]), (0xa0, &[0x5b, 0xc3][..])]);
        run_with(&mut s, &[(0x40_2000, &[0xa0, 0x10, 0x40][..])]);
        let scene = s.scene(first, None).unwrap();
        let l = s.lifted(&scene, CALLED).unwrap();
        assert!(l.open[0].why.contains("it went to 0x4010a0"), "{:?}", l.open)
    }

    #[test]
    fn other_code_in_another_branch_is_recovered_there() {
        let (_e, mut s, first) = calls_if_set(3, &[(0x80, TRIPLE)]);
        let scene = s.scene(first, None).unwrap();
        let l = s.lifted(&scene, CALLED).unwrap();
        let second = run_with(&mut s, &[(CALLED, DOUBLE)]);
        let there = s.scene(second, None).unwrap();
        let new = s.lifted(&there, CALLED).unwrap();
        assert!(!new.shares_code(&l) && same_meaning(&l.f, &new.f, &[], 24).is_err());
        assert_eq!(s.settled(new, 0).unwrap().1.recorded, 1)
    }

    #[test]
    fn a_function_from_another_moment_that_differs_is_recovered_again() {
        let (_e, mut s, first) = calls_if_set(3, &[(0x80, TRIPLE), (0xc0, DOUBLE)]);
        let scene = s.scene(first, None).unwrap();
        let (l, other) = (s.lifted(&scene, CALLED).unwrap(), s.lifted(&scene, 0x40_10c0).unwrap());
        let at_same_place = |f: &Func| Arc::new(Func { at: CALLED, ..f.clone() });
        let (f, raw) = (at_same_place(&other.f), at_same_place(&other.raw));
        let code = emitted(&f, &scene);
        let wrong = Lift { f, raw, code, checked: Default::default(), ..(*l).clone() };
        assert!(s.settled(Arc::new(wrong.clone()), 0).unwrap().1.bad.is_some());
        let (new, c) = s.settled(Arc::new(Lift { moved: true, checked: Default::default(), ..wrong }), 0).unwrap();
        assert_eq!((c.recorded, c.bad), (1, None));
        assert!(!new.moved && same_meaning(&l.f, &new.f, &[], 24).is_ok())
    }

    #[test]
    fn a_call_becomes_clear_when_the_caller_is_shown_again() {
        let (_, mut s, scene) = ended();
        let (at, called) = (0x4010e0, 0x401010);
        let mut l = (*s.lifted(&scene, at).unwrap()).clone();
        let mut f = (*l.f).clone();
        f.calls.iter_mut().filter(|c| c.to == To::Code(called)).for_each(|c| c.abi.more = true);
        l.f = Arc::new(f);
        s.clean.lifts.insert(at, Arc::new(l));
        s.lifted(&scene, called).unwrap();
        s.cmd_lift(&json!({"functions": ["0x4010e0"]})).unwrap();
        let l = s.clean.lifts[&at].clone();
        assert!(l.f.calls.iter().filter(|c| c.to == To::Code(called)).all(|c| !c.abi.more))
    }

    #[test]
    fn places_are_read_and_written() {
        for t in ["rsi", "stack-0x10:8", "stack+0x28:4", "0x405000:2"] {
            assert_eq!(place(t).unwrap().to_string(), t);
        }
        assert!(place("stack-0x8000000000000000").is_ok());
        assert!(place("rax:9").is_err() && place("stack").is_err() && place("0x10:3").is_err());
    }

    #[test]
    fn results_that_a_call_destroyed_are_left_out() {
        let part = |at| Part { at, ty: if matches!(at, Spot::Vec(_)) { Ty::V128 } else { Ty::I64 } };
        let mut f = Func::new(0x1000, 64);
        f.abi = Abi {
            params: vec![part(Spot::Reg(1))],
            rets: vec![part(Spot::Reg(0)), part(Spot::Vec(0))],
            ..Abi::default()
        };
        let x = f.new_param(ENTRY, Ty::I64);
        let mut b = Build::new(&mut f, ENTRY);
        let (u, d) = (b.undef(Ty::V256), b.wide(Ty::V128, [1; 64]));
        let whole = b.add(Op::Put(16), Ty::V256, &[u, d]);
        let (v, w) = (b.add(Op::Lane(0), Ty::V128, &[whole]), b.add(Op::Lane(16), Ty::V128, &[whole]));
        f.block_mut(ENTRY).end = End::Ret(vec![x, w]);
        only_defined(&mut f, &Callers::default());
        assert_eq!(f.abi.rets.len(), 2);
        f.block_mut(ENTRY).end = End::Ret(vec![x, v]);
        only_defined(&mut f, &Callers::default());
        assert!(f.abi.rets == [part(Spot::Reg(0))] && matches!(&f.block(ENTRY).end, End::Ret(l) if *l == [x]));
    }

    #[test]
    fn arguments_whose_address_is_taken_are_missed() {
        let mut f = Func::new(0x1000, 64);
        let v = f.new_inst(Op::Stack(0x20), Ty::I64, &[], 0x1000);
        f.block_mut(ENTRY).insts = vec![v];
        assert!(takes_all(&f, true) && !takes_all(&f, false));
        f.insts[v.0 as usize].op = Op::Stack(0x28);
        assert!(!takes_all(&f, true));
        f.abi.params = vec![Part { at: Spot::Stack(0x28), ty: Ty::I64 }];
        assert!(takes_all(&f, true));
        // the address goes to the caller
        f.block_mut(ENTRY).end = End::Ret(vec![v]);
        assert!(!takes_all(&f, true));
        // that of a register, first alone, then with all behind it
        f.insts[v.0 as usize].op = Op::Stack(0x18);
        assert!(takes_all(&f, true));
        for a in [0x18, 0x20] {
            let mut b = Build::new(&mut f, ENTRY);
            let (at, zero) = (b.stack(a), b.con(Ty::I64, 0));
            b.store(Mem::FLAT, at, zero);
        }
        assert!(!takes_all(&f, true))
    }

    #[test]
    fn arguments_that_a_jump_passes_on_are_missed() {
        let mut f = Func::new(0x1000, 32);
        let (to, abi) = (To::Code(0x2000), Abi::default());
        f.calls.push(Call { to, abi, args: vec![], sp: 4, effects: Effects::default() });
        f.block_mut(ENTRY).end = End::Tail(0);
        assert!(takes_all(&f, true));
        f.calls[0].abi.more = true;
        assert!(!takes_all(&f, true));
    }
}
