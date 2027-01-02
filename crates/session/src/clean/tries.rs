//! Follows the code of a function, repeats that when an assumption turned out to be wrong, and keeps the
//! result for the next time.

use super::choose::{dispatches, worth, Got, ALL_STEPS};
use super::lift::{guarded, Lift, Order, Want};
use super::path::Guide;
use super::results::{self, Callers};
use super::scene::Scene;
use super::seek::Sought;
use super::world::{units, Told, Trusted, View};
use crate::brake::lock;
use crate::session::Res;
use pretend_core::code::FxMap;
use pretend_keep::{In, Keep, Out, State};
use pretend_recover::{recover, recover_moving, Loc, Open, Options, Recovered, World, LIMITED};
use pretend_simplify::simplify;
use pretend_ssa::shape::replace;
use pretend_ssa::{Abi, End, Func, Op, Part, Spot, To, ENTRY};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

const MOST_ROUNDS: usize = 8;

/// What is known or tried for a function.
#[derive(Clone, Keep)]
struct Try {
    keys: Vec<Loc>,
    told: Told,
    inside: Vec<(u64, u64)>,
    most: Option<u64>,
    /// Units that must not count as constant. Nothing if the run does not count as a proof.
    apart: Option<BTreeSet<u64>>,
}

struct Attempt {
    r: Recovered,
    assumed: BTreeSet<u64>,
    view: View,
    with: Try,
    /// Whether its addresses were told from numbers, and why that is not certain.
    moved: Option<Option<String>>,
}

/// Whether other keys may help: it stayed open, or it still runs byte code.
pub(super) fn wants_key(o: &Order, l: &Lift) -> bool {
    let runs_code = || {
        let v = constant(o, l);
        dispatches(&l.f, &|a| v.fixed(a, &mut [0]))
    };
    o.want.keys.is_empty() && (!l.open.is_empty() || runs_code())
}

/// What counts as constant for a function. Asking it leaves no trace in the function.
fn constant(o: &Order, l: &Lift) -> View {
    let t = &l.found.with;
    let v = View::new(o.scene.clone(), o.at, t.told.clone(), &o.trails, &BTreeSet::new());
    match &t.apart {
        Some(apart) => v.trusting(apart.clone()),
        None => v,
    }
}

/// Looks for places that tell copies of the same code apart. If there are none, the text says what was
/// tried.
pub(super) fn with_key(o: &Order, l: &Lift) -> Result<Vec<Loc>, String> {
    let v = constant(o, l);
    let fixed = |a: u64| v.fixed(a, &mut [0]);
    let first = Got { open: !l.open.is_empty(), size: l.size.1, steps: l.steps, again: true, what: () };
    let run = |keys: &[Loc], most: u64| {
        let t = Try { keys: keys.to_vec(), most: Some(most), ..l.found.with.clone() };
        let r = guarded(|| attempt(o, t)).ok()?.r;
        // without an answer it counts as a try that used up everything
        let mut f = Some(r.f).filter(worth)?;
        let size = guarded(|| simplify(&mut f, &o.settings())).ok()?.size.1;
        Some(Got { open: !r.open.is_empty(), size, steps: r.steps, again: dispatches(&f, &fixed), what: () })
    };
    let open: Vec<u64> = l.open.iter().map(|x| x.from).collect();
    // without a limit by steps the time of the user counts
    let most = if o.most_steps == u64::MAX { u64::MAX } else { o.most_steps.saturating_sub(l.steps).min(ALL_STEPS) };
    let how = (o.threads, most, &o.brake);
    super::keys::search(&o.scene, &o.calls, (&first, &open), &fixed, how, &run)
}

fn options(o: &Order, t: &Try) -> Options {
    Options {
        brake: o.brake.clone(),
        keys: t.keys.clone(),
        no_keys: o.want.no_keys.clone(),
        unroll: o.want.unroll.unwrap_or(1),
        inside: t.inside.clone(),
        targets: o.want.targets.clone(),
        most_steps: t.most.unwrap_or(o.most_steps),
        ..Options::default()
    }
}

/// Follows the code, and at the same time as if the program were somewhere else, which tells its
/// addresses from numbers. The second result says why that is not certain.
fn follow(o: &Order, v: &View, t: &Try) -> Res<(Recovered, Option<Option<String>>)> {
    let (s, how) = (&o.scene, options(o, t));
    let r = match (s.movable, t.most) {
        (false, _) => recover(v, o.at, &how).map(|r| (r, Some(None))),
        (_, Some(_)) => recover(v, o.at, &how).map(|r| (r, None)),
        _ => recover_moving(v, o.at, &(s.module.0..s.module.1), &how).map(|(r, why)| (r, Some(why))),
    };
    r.map_err(|e| {
        let Some(e) = e.strip_suffix(LIMITED) else { return e };
        let longer = if e.starts_with("not finished") { ". --time 600 lets it go on for so long" } else { "" };
        let apart =
            if e.contains(" told apart by ") { ". --no-key PLACE keeps copies together that differ there" } else { "" };
        format!("{e}{longer}{apart}")
    })
}

/// Recovers a function, and once more if something turned out to be no constant or no function.
fn attempt(o: &Order, mut t: Try) -> Res<Attempt> {
    let (mut private, mut replay) = (BTreeSet::new(), o.replay.clone());
    let mut round = 0;
    loop {
        round += 1;
        let mut v = View::new(o.scene.clone(), o.at, t.told.clone(), &o.trails, &private)
            .replaying((!o.want.doubt).then(|| replay.clone()))
            .guided(o.paths.clone());
        if let Some(apart) = &t.apart {
            v = v.trusting(apart.clone())
        }
        let (r, moved) = follow(o, &v, &t)?;
        let assumed = std::mem::take(&mut *lock(&v.assumed));
        let odd = std::mem::take(&mut *lock(&v.odd));
        let new: Vec<(u64, u64)> = odd
            .into_iter()
            .filter(|a| !t.inside.iter().any(|x| *a >= x.0 && *a < x.1))
            .map(|a| (a, o.scene.end_of(a).unwrap_or(a + 1)))
            .collect();
        let stuck = new.is_empty() && !r.open.is_empty();
        if stuck && t.apart.is_none() && !o.want.doubt && v.could.load(Ordering::Relaxed) {
            t.apart = Some(BTreeSet::new());
            round = 0;
            continue;
        }
        // memory that the function itself writes was no constant after all
        let all: BTreeSet<u64> = assumed.union(&lock(&v.trusted).units).copied().collect();
        let hit: Vec<u64> = written(&r.f).intersection(&all).copied().filter(|u| !private.contains(u)).collect();
        if round == MOST_ROUNDS || new.is_empty() && hit.is_empty() {
            return Ok(Attempt { r, assumed, view: v, with: t, moved });
        }
        t.inside.extend(new);
        if !hit.is_empty() {
            replay = Arc::new(replay.without(&hit));
            private.extend(hit)
        }
    }
}

/// Addresses that a function writes to directly.
fn written(f: &Func) -> BTreeSet<u64> {
    let mut out = BTreeSet::new();
    super::each(f, |v| {
        if let Op::Store(_) = f.op(v) {
            let [at, what] = [f.args(v)[0], f.args(v)[1]];
            if let Op::Con(a) | Op::Image(a) = f.op(at) {
                out.extend(units(a, f.ty(what).bytes() as usize))
            }
        }
    });
    out
}

/// The code of a function as it was followed, before its own convention and anything else is applied.
pub struct Found {
    r: Recovered,
    pub view: View,
    pub assumed: BTreeSet<u64>,
    pub trusted: Trusted,
    /// Why it may only be right where the program was in this run.
    pub fixed: Option<String>,
    /// Units that did not count as constant.
    pub apart: BTreeSet<u64>,
    /// Without more units in `apart` it is complete, with them it is not.
    pub settled: bool,
    /// Random calls that showed its ways, because no call of the run entered it.
    pub made_up: usize,
    /// What a search found, by its goals and what it began with. A version that only keeps more registers is
    /// compared with the same calls, so nothing is searched twice.
    pub(super) sought: Mutex<BTreeMap<Vec<u64>, Sought>>,
    want: Want,
    /// How it was followed at last.
    with: Try,
    /// What the user said about the function itself.
    own: Option<Abi>,
}

impl Found {
    /// Writes everything but the calls that a search found, which can be searched again. Of the other functions only
    /// those matter that it asked about, and these, which it calls.
    pub(super) fn put(&self, o: &mut Out, calls: impl Iterator<Item = To>) {
        let Found { r, view, assumed, trusted, fixed, apart, settled, made_up, sought: _, want, with, own } = self;
        let mut near = view.asked();
        near.extend(calls.chain(r.f.calls.iter().map(|c| c.to)).filter_map(|t| match t {
            To::Code(a) => Some(a),
            _ => None,
        }));
        want.put(o);
        view.put(o, &near);
        r.put(o);
        assumed.put(o);
        trusted.put(o);
        fixed.put(o);
        apart.put(o);
        settled.put(o);
        made_up.put(o);
        Try { told: with.told.about(&near), ..with.clone() }.put(o);
        own.put(o)
    }

    /// Reads what [`Found::put`] wrote. The guide for jumps has the rules that the function was made with.
    pub(super) fn get(
        i: &mut In,
        s: Arc<Scene>,
        guide: impl FnOnce(&Want) -> Arc<Guide>,
    ) -> Result<Found, pretend_keep::Bad> {
        let want = Want::get(i)?;
        Ok(Found {
            view: View::get(i, s, guide(&want))?,
            r: State::get(i)?,
            assumed: State::get(i)?,
            trusted: State::get(i)?,
            fixed: State::get(i)?,
            apart: State::get(i)?,
            settled: State::get(i)?,
            made_up: State::get(i)?,
            sought: Mutex::default(),
            with: State::get(i)?,
            own: State::get(i)?,
            want,
        })
    }

    pub fn raw(&self) -> &Func {
        &self.r.f
    }

    pub fn open(&self) -> &[Open] {
        &self.r.open
    }

    /// The addresses of all instructions that were followed.
    pub fn code(&self) -> &[u64] {
        &self.r.code
    }

    /// The addresses whose calls are not in the function: its own code, and functions that do nothing.
    pub fn left_out(&self) -> Vec<u64> {
        let l: BTreeSet<u64> = self.r.code.iter().chain(&self.r.idle).copied().collect();
        l.into_iter().collect()
    }

    pub fn steps(&self) -> [u64; 2] {
        [self.r.steps, self.r.hidden]
    }

    /// The places that told copies of the same code apart, those that were given first.
    pub fn keys(&self) -> Vec<Loc> {
        let own = self.r.keys.iter().filter(|k| !self.with.keys.contains(k));
        self.with.keys.iter().chain(own).copied().collect()
    }

    /// Keys that a search found for this function, if it is still asked for in the same way.
    pub(super) fn searched(&self, o: &Order) -> Option<Vec<Loc>> {
        (self.want == o.want && self.with.keys != o.want.keys).then(|| self.with.keys.clone())
    }

    /// Whether everything that was asked about other functions still has the same answer.
    pub(super) fn is_current(&self, o: &Order) -> bool {
        let (then, now) = (self.view.told(), &o.told);
        Arc::ptr_eq(&self.view.s, &o.scene)
            && self.want == o.want
            && self.view.guide.rules.id() == o.paths.rules.id()
            && self
                .view
                .asked()
                .into_iter()
                .filter(|a| *a != o.at)
                .all(|a| then.abis.get(&a) == now.abis.get(&a) && then.ends.contains(&a) == now.ends.contains(&a))
    }

    /// Whether nothing at all changed.
    pub(super) fn is_same(&self, o: &Order) -> bool {
        self.own.as_ref() == o.told.abis.get(&o.at) && self.is_current(o)
    }

    /// The function with the convention that it has now. Nothing if its code has to be followed again.
    pub(super) fn function(&self, o: &Order, callers: &Callers) -> Option<Func> {
        let own = o.told.abis.get(&o.at);
        if own == self.own.as_ref() {
            return (own.is_some() || callers.missing(&self.r.f).is_empty()).then(|| self.r.f.clone());
        }
        redeclare(&self.r.f, own?)
    }
}

/// Follows a function with everything that is known. The units in `apart` do not count as constant.
pub(super) fn find(o: &Order, callers: &Callers, keys: &[Loc], apart: &BTreeSet<u64>) -> Res<Found> {
    let mut inside = o.want.inside.clone();
    inside.extend(&o.told.inside);
    let mut first = Try { keys: keys.to_vec(), told: o.told.clone(), inside, most: None, apart: None };
    if !apart.is_empty() {
        first.apart = Some(apart.clone())
    }
    let mut got = attempt(o, first)?;
    let own = o.told.abis.get(&o.at).cloned();
    let missing = if own.is_some() { vec![] } else { callers.missing(&got.r.f) };
    if !missing.is_empty() {
        let abi = results::with(&got.r.f.abi, &missing, o.scene.bits);
        let mut next = Try { most: None, ..got.with };
        next.told.abis.insert(o.at, abi);
        got = attempt(o, next)?
    }
    let fixed = match got.moved {
        Some(why) => why,
        None if !got.r.open.is_empty() => Some("parts of it are open".into()),
        None => {
            let s = &o.scene;
            match recover_moving(&got.view, o.at, &(s.module.0..s.module.1), &options(o, &got.with)) {
                Ok((r, why)) => {
                    got.r = r;
                    why
                }
                Err(e) => Some(e),
            }
        }
    };
    let mut trusted = std::mem::take(&mut *lock(&got.view.trusted));
    (trusted.checks, trusted.ruled) = (got.r.checks.clone(), got.r.ruled.clone());
    let Attempt { r, assumed, view, with, .. } = got;
    // the runs are not asked again, and their machines would stay as long as the function
    let view = view.replaying(None);
    let apart = apart.clone();
    let (settled, made_up, sought, want) = (false, o.made_up, Mutex::default(), o.want.clone());
    Ok(Found { r, view, assumed, trusted, fixed, apart, settled, made_up, sought, want, with, own })
}

/// A function as if it had been recovered with this convention. Nothing if that needs its code.
fn redeclare(f: &Func, a: &Abi) -> Option<Func> {
    let itself = f.calls.iter().any(|c| c.to == To::Code(f.at));
    let jumps = f.blocks.iter().any(|b| matches!(b.end, End::Tail(_)));
    if a.more || f.abi.more || itself || jumps {
        return None;
    }
    let mut g = f.clone();
    // results that the convention does not know stay, such as a register that is changed against it
    let odd = |p: &&Part| matches!(p.at, Spot::St(_)) || a.keeps.has(p.at);
    let odd: Vec<Part> =
        f.abi.rets.iter().filter(odd).filter(|p| !a.rets.iter().any(|q| q.at == p.at)).copied().collect();
    let rets: Vec<Part> = a.rets.iter().chain(&odd).copied().collect();
    let mut from = vec![];
    for r in &rets {
        let i = f.abi.rets.iter().position(|p| p.at == r.at)?;
        let ty = f.abi.rets[i].ty;
        if ty != r.ty && !(ty.is_int() && r.ty.is_int() && r.ty.bytes() < ty.bytes()) {
            return None;
        }
        from.push((i, r.ty, ty))
    }
    for b in g.ids().collect::<Vec<_>>() {
        let End::Ret(old) = g.block(b).end.clone() else { continue };
        let at = g.block(b).from;
        let mut new = vec![];
        for (i, ty, was) in &from {
            let mut v = *old.get(*i)?;
            if ty != was {
                v = g.new_inst(Op::Trunc, *ty, &[v], at);
                g.block_mut(b).insts.push(v)
            }
            new.push(v)
        }
        g.block_mut(b).end = End::Ret(new)
    }
    let old = g.block(ENTRY).params.clone();
    if old.len() != f.abi.params.len() {
        return None;
    }
    let mut parts = a.params.clone();
    parts.extend(f.abi.params.iter().filter(|p| !a.params.iter().any(|q| q.at == p.at)));
    let (mut params, mut fits, mut new) = (vec![], vec![], FxMap::default());
    for p in &parts {
        let was = f.abi.params.iter().position(|q| q.at == p.at).map(|i| old[i]);
        if let Some(v) = was.filter(|v| f.ty(*v) == p.ty) {
            params.push(v);
            continue;
        }
        let v = g.new_inst(Op::Param, p.ty, &[], f.at);
        params.push(v);
        let Some(was) = was else { continue };
        let ty = f.ty(was);
        if !ty.is_int() || !p.ty.is_int() {
            return None;
        }
        let op = if p.ty.bytes() < ty.bytes() { Op::Zext } else { Op::Trunc };
        let fit = g.new_inst(op, ty, &[v], f.at);
        fits.push(fit);
        new.insert(was, fit);
    }
    replace(&mut g, &new);
    let first = g.block_mut(ENTRY);
    first.params = params;
    first.insts.splice(0..0, fits);
    (g.abi.params, g.abi.rets) = (parts, rets);
    Some(g)
}
