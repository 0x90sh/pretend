//! Writes the program with the recovered functions in place of the hidden ones, together with its
//! names for other tools, and runs it beside the old one.

mod earlier;
mod files;

use super::check::{Checked, RANDOM};
use super::lift::{emitted, entering, words, Lift};
use super::numbers::of_this_run;
use super::scene::Scene;
use super::subject::Asked;
use super::through::Site;
use crate::brake::lock;
use crate::known;
use crate::look::b64;
use crate::rebuild::Functions;
use crate::say::{lines, size, some, Reply};
use crate::session::{Res, Session};
use crate::table;
use crate::timeline::Moment;
use earlier::Earlier;
use files::{is_folder, join, join_raw, new_names, usual_name, Name};
use pretend_emit::{Emitted, Kind, Target, Var, Where};
use pretend_image::types::{Conv, Proto, Type, Types};
use pretend_image::{make, script, At, Data, Fix, FixKind, FixTo, Function, Local, Names, New, Patch};
use pretend_os::pe::Pe;
use pretend_recover::Area;
use pretend_ssa::{abi, Abi, Func, Op, RegSet, Spot, To, Val};
use pretend_view::Listing;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Bytes of the jump from the old place of a function to its new code.
const ROOM_FOR_JUMP: u32 = 5;
const MOST_NOTES: usize = 8;
const MORE_LINES: &str = "--lines 200 shows more";
/// Fewest lines about each file if there are several.
const LEAST_LINES: usize = 5;
const SHARED: u64 = 0x7ffe_0000;

/// Why the code of a function cannot stand in the file of the program. Hidden code that it uses can
/// stay in the file, unless the program changes it before it runs.
fn needs_memory(f: &Func, s: &Scene) -> Option<String> {
    let mut found = None;
    let read = read_values(f);
    let mut look = |a: u64, what: &str| {
        if found.is_some() || s.slot_for(a).is_some() || s.is_slot(a) {
            return;
        }
        if s.area(a) == Area::Hidden {
            if what != "keeps" && !s.is_as_in_file(a, 16) {
                found = Some(format!("it {what} {a:#x} in hidden code, which differs in the file"))
            }
        } else if s.is_of_this_run(a) {
            found = Some(format!("it {what} {a:#x}, which is not part of the file"))
        }
    };
    for c in &f.calls {
        if let To::Code(a) = c.to {
            look(a, "calls")
        }
    }
    super::each(f, |v| {
        let what = if read.contains(&v) { "uses" } else { "keeps" };
        match f.op(v) {
            Op::Image(a) => look(a, what),
            Op::Con(a) if s.is_of_this_run(a) => look(a, what),
            // memory of the run, except for the page that is at the same place in every process
            Op::Load(_) | Op::Store(_) => {
                if let Some(Op::Con(a)) = f.args(v).first().map(|p| f.op(*p)) {
                    if a >> 12 != SHARED >> 12 && !s.is_inside(a) && s.mem.prot(a).is_some() {
                        look(a, "uses")
                    }
                }
            }
            _ => {}
        }
    });
    found
}

/// Why new code cannot take the place of the old one, whatever a comparison says about it.
fn unfit(l: &Lift, s: &Scene, handlers: bool, address: bool) -> Option<String> {
    if !l.open.is_empty() {
        return Some(l.state());
    }
    if l.catches && !handlers {
        return Some(format!("{}. --force handlers replaces it", l.state()));
    }
    let code = match &l.code {
        Ok(e) => e,
        Err(e) => return Some(format!("no machine code: {e}")),
    };
    if let Some(w) = needs_memory(&l.f, s).or_else(|| of_this_run(code, s)) {
        return Some(w);
    }
    let w = l.fixed.as_ref().filter(|_| !s.alone && !address)?;
    Some(format!("it may only be right at the address of this run, {w}. --force address replaces it"))
}

/// The values that are used for more than to be stored somewhere.
pub(super) fn read_values(f: &Func) -> BTreeSet<Val> {
    let mut read = BTreeSet::new();
    super::each(f, |v| {
        let stored = matches!(f.op(v), Op::Store(_));
        read.extend(f.args(v).iter().enumerate().filter(|a| !stored || a.0 != 1).map(|a| *a.1))
    });
    f.blocks.iter().for_each(|b| b.end.each(|v| _ = read.insert(v)));
    read
}

/// The library that a program would import a function from.
fn library_of(s: &Scene, at: u64) -> Option<(String, String)> {
    let all = s.exported(at);
    let have = |l: &str| s.slots.values().any(|x| x.0.eq_ignore_ascii_case(l));
    let rank = |x: &(String, String)| {
        let l = x.0.to_lowercase();
        let documented = known::function(&x.1).is_some_and(|f| l.starts_with(&f.library.to_lowercase()));
        (!have(&x.0), !documented, l.starts_with("api-") || l.starts_with("kernelbase"))
    };
    all.into_iter().min_by_key(rank)
}

fn new_code(l: &Lift, s: &Scene) -> Res<New> {
    let e = l.code.as_ref().map_err(|e| e.clone())?;
    let mask = if s.bits == 64 { u64::MAX } else { u32::MAX as u64 };
    let place = |a: u64| match s.is_inside(a) || s.is_slot(a) || !(s.leads_out(a) || s.slot_for(a).is_some()) {
        // also what is not in the program itself, but keeps its distance to it
        true => a.wrapping_sub(s.shift) & mask,
        false => a,
    };
    let fixes = e.fixes.iter().map(|x| Fix {
        at: x.at,
        kind: match x.kind {
            Kind::Relative { more } => FixKind::Relative { more },
            Kind::Absolute32 => FixKind::Absolute32,
            Kind::Absolute64 => FixKind::Absolute64,
            Kind::Image32 => FixKind::Image32,
        },
        to: match x.to {
            Target::At(a) => FixTo::At(place(a)),
            Target::Here(n) => FixTo::Here(n),
        },
    });
    let room = s.end_of(l.at).map_or(0, |e| e - l.at).min(1 << 20) as u32;
    Ok(New {
        at: s.in_file(l.at),
        room,
        bytes: e.bytes.clone(),
        data: e.data,
        fixes: fixes.collect(),
        unwind: e.unwind.clone(),
        ..New::default()
    })
}

/// Jumps to the imports for the functions that lead there through hidden code, with their slots.
fn stubs(s: &Scene) -> Vec<(u64, New)> {
    let kind = if s.bits == 64 { FixKind::Relative { more: 0 } } else { FixKind::Absolute32 };
    let one = |at: u64| {
        let slot = s.slot_for(at)?;
        let to = if s.is_slot(slot) { s.in_file(slot) } else { slot };
        let new = New {
            at: s.in_file(at),
            room: s.end_of(at).map_or(0, |e| e - at).min(1 << 20) as u32,
            bytes: vec![0xff, 0x25, 0, 0, 0, 0],
            data: 6,
            fixes: vec![Fix { at: 2, kind, to: FixTo::At(to) }],
            ..New::default()
        };
        Some((slot, new))
    };
    s.through.keys().filter_map(|at| one(*at)).collect()
}

/// The same for places in ordinary code. They have to fit where they are.
fn places(s: &Scene, new: &[New]) -> Vec<(u64, New)> {
    let kind = if s.bits == 64 { FixKind::Relative { more: 0 } } else { FixKind::Absolute32 };
    let one = |(at, x): (&u64, &Site)| {
        let slot = s.slot_for(x.to)?;
        let to = if s.is_slot(slot) { s.in_file(slot) } else { slot };
        let (bytes, field) = x.code(s.bits == 64);
        let (at, data) = (s.in_file(*at), bytes.len() as u32);
        // not in what is replaced as a whole
        let free = !new.iter().any(|n| at + data as u64 > n.at && at < n.at + (n.room as u64).max(1));
        let fixes = vec![Fix { at: field, kind, to: FixTo::At(to) }];
        let back = Some(at + data as u64);
        free.then(|| (slot, New { at, room: data, bytes, data, fixes, back, ..New::default() }))
    };
    s.sites.iter().filter_map(one).collect()
}

/// The prototype that the text shows, for functions without a given one.
fn proto_of(f: &Func, shown: Option<&Listing>, types: &Types) -> Proto {
    let ty = |t: pretend_ssa::Ty| if t.is_int() { Type::Unknown(t.bytes()) } else { Type::Float(8) };
    let params = f.abi.params.iter().enumerate().map(|(i, p)| {
        let v = f.block(pretend_ssa::ENTRY).params.get(i);
        let known = shown.into_iter().flat_map(|l| &l.names).find(|x| v.is_some_and(|v| x.values.contains(v)));
        known.map_or((format!("a{}", i + 1), ty(p.ty)), |x| (x.name.clone(), usual(&x.ty, types)))
    });
    let first = f.abi.params.first().map(|p| p.at);
    let conv = match (f.bits, f.abi.pops, first) {
        (64, ..) => Conv::Plain,
        (_, _, Some(Spot::Reg(1))) if f.abi.params.get(1).is_some_and(|p| p.at == Spot::Reg(2)) => Conv::Fastcall,
        (_, _, Some(Spot::Reg(1))) => Conv::Thiscall,
        (_, 0, _) => Conv::Cdecl,
        _ => Conv::Stdcall,
    };
    let ret = match shown {
        Some(l) => usual(&l.ret, types),
        None => f.abi.rets.first().map_or(Type::Void, |p| ty(p.ty)),
    };
    Proto { conv, ret, params: params.collect(), more: f.abi.more, returns: true }
}

/// A type that readers of symbols understand: vectors are only known to compilers.
fn usual(t: &Type, types: &Types) -> Type {
    match t {
        Type::Pointer(x) => Type::Pointer(usual(x, types).into()),
        Type::Const(x) => Type::Const(usual(x, types).into()),
        Type::Array(x, n) => Type::Array(usual(x, types).into(), *n),
        Type::Named(n) if types.find(n).is_none() => match n.get(..6) {
            Some("__m128") => Type::Unknown(16),
            Some("__m256") => Type::Unknown(32),
            Some("__m512") => Type::Unknown(64),
            _ => t.clone(),
        },
        _ => t.clone(),
    }
}

/// The new code with all variables of the text. Nothing if it would be another one with these names.
fn with_names(l: &Lift, shown: &Listing) -> Option<Emitted> {
    let mut f = (*l.f).clone();
    f.names = shown.names.iter().flat_map(|v| v.values.iter().map(|x| (*x, v.name.clone()))).collect();
    emitted(&f, &l.scene).ok().filter(|e| l.code.as_ref().is_ok_and(|old| old.bytes == e.bytes))
}

/// The variables of the text with their places in the new code.
fn variables(abi: &Abi, e: &Emitted, shown: &Listing, types: &Types) -> Vec<Local> {
    let mut out = vec![];
    for v in &shown.names {
        let parts: Vec<&Var> = e.vars.iter().filter(|x| x.name == v.name).collect();
        let param = parts.iter().find_map(|x| x.param);
        // a value that needs two registers is there twice
        let mut seen = BTreeSet::new();
        let (low, high): (Vec<&Var>, Vec<&Var>) = parts.iter().partition(|x| seen.insert(x.val));
        let mut places = joined(&low);
        let first = param.and_then(|p| match abi.params.get(p as usize)?.at {
            Spot::Reg(r) => Some(At::Reg(r)),
            Spot::Vec(r) => Some(At::Vec(r)),
            _ => None,
        });
        if let Some(at) = first.filter(|_| places.first().is_none_or(|p| p.0 > 0)) {
            places.insert(0, (0, 1, at))
        }
        if high.is_empty() {
            out.push(Local { name: v.name.clone(), ty: usual(&v.ty, types), param, places });
            continue;
        }
        let half = |end: &str, places| Local { name: v.name.clone() + end, ty: Type::Unknown(4), param: None, places };
        out.extend([half("_low", places), half("_high", joined(&high))])
    }
    out
}

/// The places of values that take turns in one variable. Where two overlap, the first counts.
fn joined(parts: &[&Var]) -> Vec<(u32, u32, At)> {
    let place = |w: &Where| match w {
        Where::Reg(r) => At::Reg(*r),
        Where::Vec(r) => At::Vec(*r),
        Where::Frame(d) => At::Frame(*d),
    };
    let mut all: Vec<_> = parts.iter().flat_map(|v| v.places.iter().map(|(a, b, w)| (*a, *b, place(w)))).collect();
    all.sort_by_key(|p| (p.0, p.1));
    let mut out: Vec<(u32, u32, At)> = vec![];
    for (a, b, w) in all {
        let last = out.last().map_or(0, |x| x.1);
        match out.last_mut() {
            Some(x) if x.2 == w && x.1 >= a => x.1 = x.1.max(b),
            _ if a.max(last) < b => out.push((a.max(last), b, w)),
            _ => {}
        }
    }
    out
}

#[derive(Default)]
pub(super) struct Choice {
    pub good: Vec<Arc<Lift>>,
    pub left: Vec<(u64, String)>,
    /// Those of `left` that could not be compared.
    silent: Vec<u64>,
    /// How many functions keep the code that they got from an earlier run.
    kept: usize,
}

/// What the last new files were made of. With another name they are made of the same again, because only that program was
/// compared with the old one.
pub(super) struct Sources {
    /// The names that all files of the command have without `--save`.
    own: Vec<String>,
    /// The new files by their place in that list.
    new: Vec<(usize, Source)>,
}

struct Source {
    file: Arc<Vec<u8>>,
    patch: Patch,
    names: Names,
    library: Option<u64>,
}

impl Sources {
    fn named(&self, save: &str) -> Res<Value> {
        let folder = is_folder(save);
        if !folder && self.new.first().is_none_or(|x| x.0 > 0) {
            return Err(format!(
                "{save} would be the new {}, but no function of it was replaced. --save FOLDER/ writes the other files under their own names",
                self.own.first().map_or("program", |n| n)
            ));
        }
        let (names, mut raw) = (new_names(Some(save), &self.own)?, Value::Null);
        for (i, x) in &self.new {
            let made = make(&x.file, &names[*i].symbols, &x.patch, &x.names)?;
            let one = raw_file(&names[*i].file, &made.file, &made.beside, x.library);
            match raw.is_null() {
                true => raw = one,
                false => join_raw(&mut raw, one)?,
            }
        }
        if folder {
            raw["folder"] = true.into()
        }
        Ok(raw)
    }
}

/// A file of the program, with what is known about it and what was chosen in it.
struct Part {
    scene: Arc<Scene>,
    /// Without its folder.
    own: String,
    name: Name,
    c: Choice,
}

const FORCES: [&str; 4] = ["handlers", "address", "unchecked", "known-wrong"];

/// Whether `--force` names this. Every reason against new code has a word of its own, and one word
/// does not allow the others.
pub fn forced(a: &Value, what: &str) -> Res<bool> {
    let given: Vec<&str> = match &a["force"] {
        Value::Null | Value::Bool(false) => return Ok(false),
        Value::Array(l) if l.is_empty() => return Ok(false),
        Value::Array(l) => l.iter().map(|w| w.as_str().unwrap_or("")).collect(),
        w => vec![w.as_str().unwrap_or("")],
    };
    let given: Vec<&str> = given.iter().flat_map(|w| w.split([',', ' '])).filter(|w| !w.is_empty()).collect();
    let other = given.iter().find(|w| !FORCES.contains(w));
    if given.is_empty() || other.is_some() {
        let about = table::find("clean").and_then(|c| c.opt("force")).map_or("", |o| o.about);
        let wrong = other.map_or("--force needs a word".into(), |w| format!("--force does not know {w:?}"));
        return Err(format!("{wrong}: {about}"));
    }
    Ok(given.contains(&what))
}

impl Session {
    /// Everything that is known by name, at the addresses of the file.
    fn names_for_file(&mut self, scene: &Scene, lifts: &[Arc<Lift>]) -> Names {
        let given = self.clean.given.names.clone();
        let mut n = Names { types: given.types.clone(), ..Names::default() };
        if n.types.pointer == 0 {
            n.types = Types::new(scene.bits as u8 / 8, scene.windows)
        }
        for f in self.names.found.clone().by_at.values().filter(|f| f.is_name() && scene.is_inside(f.at)) {
            let size = (f.end.saturating_sub(f.at)).min(u32::MAX as u64) as u32;
            let f = (
                scene.in_file(f.at),
                Function { name: f.name.to_string(), size, origin: "recognized".into(), ..Function::default() },
            );
            n.functions.insert(f.0, f.1);
        }
        let own = |a: &u64| scene.is_inside(*a);
        n.functions.extend(given.functions.into_iter().filter(|f| own(&f.0)).map(|(a, f)| (scene.in_file(a), f)));
        n.data.extend(given.data.into_iter().filter(|d| own(&d.0)).map(|(a, d)| (scene.in_file(a), d)));
        n.notes.extend(given.notes.into_iter().filter(|t| own(&t.0)).map(|(a, t)| (scene.in_file(a), t)));
        for (slot, (_, name)) in &scene.slots {
            let new = || Data { name: format!("__imp_{name}"), ..Data::default() };
            n.data.entry(scene.in_file(*slot)).or_insert_with(new);
        }
        for at in scene.through.keys() {
            let Some((_, name)) = scene.import_name(*at) else { continue };
            let f = n.functions.entry(scene.in_file(*at)).or_default();
            if f.name.is_empty() {
                (f.name, f.size) = (name, 6)
            }
        }
        for l in lifts {
            let known = self.own_name(scene, l.at);
            let shown = self.listing(l, false).ok();
            for (at, name, ty) in shown.iter().flat_map(|s| &s.globals).filter(|g| scene.is_inside(g.0)) {
                let new = usual(ty, &n.types);
                let size = |t: &Type| n.types.size(t).unwrap_or(0);
                let d = n.data.entry(scene.in_file(*at)).or_default();
                if d.name.is_empty() {
                    d.name = name.clone()
                }
                // another function may know more about its size
                if d.ty.as_ref().is_none_or(|t| size(t) == 0 && size(&new) > 0) {
                    d.ty = Some(new)
                }
            }
            let f = n.functions.entry(scene.in_file(l.at)).or_default();
            if f.name.is_empty() {
                f.name = known.unwrap_or_else(|| format!("sub_{:x}", l.scene.in_file(l.at)));
            }
            f.proto.get_or_insert_with(|| proto_of(&l.f, shown.as_ref(), &n.types));
            self.clean.given.fill(l.at, f);
            f.locals.clear();
            let state = format!("recovered, {}", l.state());
            f.note = if f.note.is_empty() { state } else { format!("{}\n{state}", f.note) };
            let Ok(e) = &l.code else { continue };
            (f.size, f.frame, f.pointer) = (e.data, e.frame, e.pointer);
            f.lines = e.lines.iter().map(|(at, from)| (*at, scene.in_file(*from))).collect();
            let all = shown.and_then(|s| Some(variables(&l.f.abi, &with_names(l, &s)?, &s, &n.types)));
            f.locals = all.unwrap_or_default()
        }
        n
    }

    /// The functions of the list, or all that are recovered, or those that look hidden.
    pub(super) fn choose(&mut self, scene: &Arc<Scene>, list: Option<Vec<u64>>, a: &Value) -> Res<Choice> {
        let whole = list.is_none();
        let earlier = Earlier::of(scene);
        let is_earlier = |at: u64| scene.is_inside(at) && earlier.has(scene.in_file(at));
        let mut list = list.unwrap_or_else(|| self.lifted_in(scene));
        if whole && list.is_empty() {
            list = self.hidden_functions(scene)?.iter().map(|c| c.at).filter(|a| !is_earlier(*a)).collect()
        }
        for at in list.iter_mut().filter(|a| is_earlier(**a)) {
            *at = earlier.code(scene.in_file(*at)).wrapping_add(scene.shift)
        }
        let mut seen = BTreeSet::new();
        list.retain(|a| seen.insert(*a));
        let [handlers, address, unchecked, wrong] = FORCES.map(|w| forced(a, w));
        let (handlers, address, unchecked, wrong) = (handlers?, address?, unchecked?, wrong?);
        let random = a["check"].as_u64().unwrap_or(RANDOM);
        let covered = a["covered"] == true;
        let failed = self.lift_all(scene, &list)?;
        let fits = |a: &u64| self.clean.lifts.get(a).is_some_and(|l| unfit(l, scene, handlers, address).is_none());
        let ready: Vec<u64> = list.iter().copied().filter(|a| !failed.contains_key(a) && fits(a)).collect();
        self.settle_all(&ready, random);
        let mut c = Choice::default();
        for at in list {
            if let Some(why) = a["leave"][format!("{at:#x}")].as_str() {
                c.left.push((at, why.into()));
                continue;
            }
            // what is still there then was recovered for another branch or moment
            if let Some(why) = failed.get(&at) {
                c.left.push((at, why.clone()));
                continue;
            }
            let Some(l) = self.clean.lifts.get(&at).cloned() else {
                c.left.push((at, "it could not be recovered".into()));
                continue;
            };
            if let Some(w) = unfit(&l, scene, handlers, address) {
                c.left.push((at, w));
                continue;
            }
            let (l, checked) = self.settled(l, random)?;
            // the comparison can recover it again, with ways that were not known before
            if let Some(w) = unfit(&l, scene, handlers, address) {
                c.left.push((at, w));
                continue;
            }
            if checked.bad.is_some() && !wrong {
                c.left.push((at, l.state()));
                continue;
            }
            if checked.bad.is_none() && checked.passed() == 0 && !unchecked {
                c.left.push((at, not_compared(&checked)));
                c.silent.push(at);
                continue;
            }
            if let Some(w) = not_covered(&checked).filter(|_| covered) {
                c.left.push((at, w));
                continue;
            }
            c.good.push(l)
        }
        if whole {
            let named: BTreeSet<u64> = c.good.iter().map(|l| l.at).chain(c.left.iter().map(|l| l.0)).collect();
            let failed = self.clean.failed.iter().filter(|f| scene.is_inside(*f.0));
            let failed = failed.map(|f| (*f.0, format!("FAILED: {}", f.1)));
            let mut more: BTreeMap<u64, String> = failed.filter(|f| !named.contains(&f.0)).collect();
            for f in self.hidden_functions(scene)?.iter().filter(|f| !named.contains(&f.at) && !is_earlier(f.at)) {
                more.entry(f.at).or_insert_with(|| format!("not recovered yet, {}", f.why));
            }
            c.left.extend(more);
            c.kept = earlier.kept(|at| named.contains(&at.wrapping_add(scene.shift)))
        }
        let asked = expected(&c.good);
        self.agree(&mut c, &asked, a)?;
        Ok(c)
    }

    /// Lets the new code keep the registers that a caller among the other functions relies on, because the old code
    /// happened to keep them.
    fn agree(&mut self, c: &mut Choice, asked: &BTreeMap<u64, RegSet>, a: &Value) -> Res<()> {
        let (unchecked, wrong) = (forced(a, "unchecked")?, forced(a, "known-wrong")?);
        let (random, covered) = (a["check"].as_u64().unwrap_or(RANDOM), a["covered"] == true);
        for l in std::mem::take(&mut c.good) {
            let need = relied_on(&l, asked);
            if need.is_empty() {
                c.good.push(l);
                continue;
            }
            let new = self.keeping(&l, need);
            let checked = match &new {
                Some(n) if !wrong => Some(self.checked(n, random)?),
                _ => None,
            };
            let why = match (new.is_some(), checked) {
                (false, _) | (_, Some(Checked { bad: Some(_), .. })) => {
                    "another function relies on registers that the new code does not keep".into()
                }
                (_, Some(k)) if k.passed() == 0 && !unchecked => not_compared(&k),
                (_, Some(k)) if covered && not_covered(&k).is_some() => not_covered(&k).unwrap_or_default(),
                _ => {
                    c.good.extend(new);
                    continue;
                }
            };
            self.clean.lifts.insert(l.at, l.clone());
            c.left.push((l.at, why))
        }
        Ok(())
    }

    pub fn cmd_clean(&mut self, a: &Value) -> Res<Reply> {
        if a["last"] == true {
            let made = self.clean.made.clone();
            let (mut asked, mut raw) = made.ok_or("clean has not made a program in this session yet")?;
            let same = match a["save"].as_str() {
                None => true,
                Some(s) if raw["folder"] == true => is_folder(s),
                Some(s) => raw["name"] == s,
            };
            if !same {
                // the symbols are found by the name of the file, so a new name needs a new file
                asked["save"] = a["save"].clone();
                let sources = self.clean.sources.as_ref().filter(|_| asked["only_names"] != true);
                let Some(sources) = sources else { return self.cmd_clean(&asked) };
                raw = sources.named(a["save"].as_str().unwrap_or(""))?;
                self.clean.made = Some((asked, raw.clone()))
            }
            let libraries = raw["more"].as_array().into_iter().flatten();
            let all: Vec<&str> = std::iter::once(&raw).chain(libraries).filter_map(|x| x["name"].as_str()).collect();
            let mut r = Reply::new(format!("{}: as made before", all.join(" and ")));
            r.put("raw", raw);
            return Ok(r);
        }
        if self.is_arm() {
            return Err(self.no_arm_code());
        }
        // a wrong word is refused before the long part
        forced(a, FORCES[0])?;
        self.wait_long(a);
        let at = self.clean_moment(a)?;
        let back = self.here_now();
        let mut r = self.clean_files(at, a);
        self.goto(back)?;
        self.clean.keep();
        if let Ok(r) = &mut r {
            self.about_unfit(r)
        }
        r
    }

    /// Makes a new file of the program, and of each library that some of the functions are in.
    fn clean_files(&mut self, at: Moment, a: &Value) -> Res<Reply> {
        let asked = self.by_file(at, &words(&a["functions"]))?;
        let (several, only_names, pid) = (asked.len() > 1, a["only_names"] == true, self.program());
        let own_name = |x: &Asked| x.scene.name.rsplit(['/', '\\']).next().unwrap_or("program").to_string();
        let own: Vec<String> = asked.iter().map(own_name).collect();
        let save = a["save"].as_str();
        let folder = save.map_or(several, is_folder);
        let first = save.filter(|_| !folder).map_or_else(|| usual_name(&own[0]), String::from);
        let names = new_names((!folder).then_some(&first[..]), &own)?;
        let order: Vec<String> = names.iter().map(|n| n.file.clone()).collect();
        let mut sources = Sources { own: own.clone(), new: vec![] };
        if several && only_names && names[0].file.ends_with(".py") {
            let all = own.join(" and ");
            return Err(format!("{} is for the names of one file. Name one of {all}", names[0].file));
        }
        let mut parts = vec![];
        for ((x, own), name) in asked.into_iter().zip(own).zip(names) {
            if x.scene.file.is_empty() {
                return Err("this is raw code without a file around it, there is nothing to write it into".into());
            }
            self.goto_in(pid, at)?;
            let c = if only_names { Choice::default() } else { self.choose(&x.scene, x.list, a)? };
            parts.push(Part { scene: x.scene, own, name, c })
        }
        if several {
            // code of one file can be called from another one
            let asked = expected(parts.iter().flat_map(|p| &p.c.good));
            for p in &mut parts {
                self.goto_in(pid, at)?;
                self.agree(&mut p.c, &asked, a)?
            }
        }
        let is_new = |p: &Part| only_names || !p.c.good.is_empty();
        if !parts.iter().any(is_new) {
            let p = parts.iter().find(|p| !p.c.left.is_empty()).unwrap_or(&parts[0]);
            return Err(format!("there is no recovered function to write{}", self.nothing(&p.c)));
        }
        if !folder && save.is_some() && !is_new(&parts[0]) && a["probe"] != true {
            let p = &parts[0];
            return Err(format!(
                "{} would be the new {}, but no function of it can be replaced{}. --save FOLDER/ writes the other files under their own names",
                p.name.file,
                p.own,
                self.nothing(&p.c)
            ));
        }
        let (new, old): (Vec<Part>, Vec<Part>) = parts.into_iter().partition(is_new);
        let most = match new.len() + old.len() {
            1 => lines(a),
            n => (lines(a) / n).max(LEAST_LINES),
        };
        let (mut all, mut files): (Option<(Reply, Value)>, Vec<Value>) = (None, vec![]);
        for p in new {
            self.goto_in(pid, at)?;
            let name = p.name.file.clone();
            let place = if p.scene.main { None } else { self.library_path(p.scene.module.0) };
            let made = self.clean_file(p, a, most);
            let (mut r, x, source) = made.map_err(|e| if several { format!("{name}: {e}") } else { e })?;
            let i = order.iter().position(|n| *n == name).unwrap_or(0);
            sources.new.extend(source.map(|s| (i, s)));
            if several {
                let moved = r.data["moved"].take();
                let (fixed, packed) = (&r.data["fixed"], &r.data["packed"]);
                files.push(json!({"name": name, "of": x["of"], "fixed": fixed, "packed": packed, "moved": moved}));
                if let Some(place) = place.filter(|p| p.contains(['/', '\\'])) {
                    r.line(format!("the program loads it from {place}, so the new one has to be there"));
                }
            }
            match &mut all {
                None => all = Some((r, x)),
                Some((first, raw)) => {
                    join(first, &name, r);
                    join_raw(raw, x)?
                }
            }
        }
        let (mut r, mut raw) = all.ok_or("no file was made")?;
        for p in old {
            self.goto_in(pid, at)?;
            let mut x = Reply::new(format!("{} stays as it is", p.own));
            x.lines = p.c.left.iter().map(|(at, why)| self.left_line(*at, why)).collect();
            x.cut(most, MORE_LINES);
            x.put("left", p.c.left.iter().map(|l| json!({"at": l.0, "why": l.1})).collect::<Vec<_>>());
            join(&mut r, &p.own, x)
        }
        if several {
            // two files can have the same addresses, so what moved is only told for each of them
            if let Some(d) = r.data.as_object_mut() {
                d.remove("moved");
            }
            r.put("files", files);
        }
        if folder {
            raw["folder"] = true.into()
        }
        if a["save"].is_null() {
            let to = if several { "clean/".to_string() } else { first };
            r.next.insert(0, format!("pretend clean {} --last --save {to}", self.id));
            r.next.truncate(3)
        } else {
            r.put("raw", raw.clone());
        }
        let mut asked = a.clone();
        // the session can be somewhere else when the program is made again
        asked["at"] = self.name(at).into();
        self.clean.made = Some((asked, raw));
        self.clean.sources = Some(sources).filter(|s| !s.new.is_empty());
        Ok(r)
    }

    /// Why nothing was chosen, for the end of an error.
    fn nothing(&self, c: &Choice) -> String {
        let why = c.left.first().map_or(String::new(), |l| format!(". {:#x}: {}", l.0, l.1));
        let what = self.about_silent(&c.silent).unwrap_or_else(|| {
            if c.kept > 0 && c.left.is_empty() {
                return format!(
                    "{} got new code from an earlier clean already. By its name or address, one gets it again",
                    some(c.kept as u64, "function")
                );
            }
            format!("pretend lift {} shows what looks hidden, --only-names writes just the names", self.id)
        });
        format!("{why}. {what}")
    }

    fn left_line(&mut self, at: u64, why: &str) -> String {
        format!("LEFT {at:#x} {}   {why}", self.func_name(at))
    }

    /// The new file for one of them, with at most this many lines about its functions.
    fn clean_file(&mut self, part: Part, a: &Value, most: usize) -> Res<(Reply, Value, Option<Source>)> {
        let Part { scene, name: Name { file: name, symbols }, mut c, .. } = part;
        let (scene, only_names) = (&scene, a["only_names"] == true);
        let why = match c.good.iter().find_map(|l| Some((l.at, l.fixed.as_ref()?))) {
            _ if scene.packed && scene.windows => {
                Some("no table says which words of an unpacked program are addresses".to_string())
            }
            Some((at, w)) if scene.alone => Some(format!("{} may only be right there, {w}", self.func_name(at))),
            _ => None,
        };
        if why.is_some() && !scene.alone && !forced(a, "address")? {
            return Err("this is a packed library or driver, which has to work at every address, and no table says which of its words are addresses. --force address writes it for the address of this run".into());
        }
        let library = (!scene.main).then_some(scene.module.0);
        let own = if why.is_some() { Arc::new(scene.rebased()?) } else { scene.clone() };
        let scene = &own;
        let lifted: Vec<Arc<Lift>> = if only_names {
            let all = self.lifted_in(scene);
            // memory may have been short since they were recovered
            let gone: Vec<u64> = all.iter().copied().filter(|a| !self.clean.lifts.contains_key(a)).collect();
            if !gone.is_empty() {
                self.lift_all(scene, &gone)?;
            }
            all.iter().filter_map(|a| self.clean.lifts.get(a).cloned()).collect()
        } else {
            c.good.clone()
        };
        let mut names = self.names_for_file(scene, &lifted);
        if only_names {
            // sizes, lines and places of variables belong to the new code, which is not in this file
            names.functions.values_mut().for_each(Function::forget_new_code)
        }
        if only_names && name.ends_with(".py") {
            return self.only_script(scene, &name, &names).map(|(r, x)| (r, x, None));
        }
        let mut p = Patch { still: why.is_some(), loose: scene.packed, ..Patch::default() };
        let mut wanted: BTreeMap<u64, (String, String)> = BTreeMap::new();
        for l in &c.good {
            let n = new_code(l, scene)?;
            for x in &n.fixes {
                if let FixTo::At(t) = x.to {
                    if scene.area(t) == Area::Library && !scene.is_slot(t) {
                        let of =
                            library_of(scene, t).ok_or_else(|| format!("no library exports the function at {t:#x}"))?;
                        wanted.insert(t, of);
                    }
                }
            }
            p.new.push(n)
        }
        let mut direct = if only_names { vec![] } else { stubs(scene) };
        let inside = if only_names { vec![] } else { places(scene, &p.new) };
        let kept: BTreeSet<u64> = inside.iter().map(|x| x.1.at).collect();
        direct.extend(inside);
        for (slot, n) in direct {
            if scene.area(slot) == Area::Library {
                let Some(of) = library_of(scene, slot) else { continue };
                wanted.insert(slot, of);
            }
            p.new.push(n)
        }
        let files = if scene.windows { vec![] } else { self.library_files() };
        let mut described: BTreeMap<String, Functions> = BTreeMap::new();
        let full = |(at, (library, name)): (u64, (String, String))| {
            let of = described.entry(library.clone()).or_insert_with(|| {
                files.iter().find(|f| f.name == library).and_then(Functions::of).unwrap_or_default()
            });
            let name = of.version(&name, at).map_or(name.clone(), |v| format!("{name}@{v}"));
            (at, of.library.clone().unwrap_or(library), name)
        };
        p.imports = wanted.into_iter().map(full).collect();
        let (earlier, mut hidden) = (Earlier::of(scene), BTreeSet::new());
        if !only_names {
            let own = scene.guards.iter().filter(|h| !scene.interpreters.contains(h) && scene.is_inside(h.0));
            // the end can be that of the whole file, which `in_file` does not know
            let own = own.map(|h| (scene.in_file(h.0), scene.in_file(h.0) + (h.1 - h.0)));
            p.remove = own.flat_map(|r| earlier.outside(r)).collect();
            let others = self.hidden_functions(scene)?.into_iter().map(|f| f.at).chain(c.left.iter().map(|l| l.0));
            let new = |a: &u64| earlier.has(scene.in_file(*a)) || c.good.iter().any(|l| l.at == *a);
            hidden = others.filter(|a| !new(a)).collect();
            p.stay = hidden.iter().map(|a| scene.in_file(*a)).collect()
        }
        let mut made = make(&scene.file, &symbols, &p, &names)?;
        let old_lives = p.stay.iter().any(|a| !made.unused.contains(a));
        if (made.stays || old_lives) && p.new.iter().any(|n| n.room > ROOM_FOR_JUMP) {
            // hidden code that stays may run pieces of its own behind the start of these functions
            let whole = p.new.iter_mut().filter(|n| !kept.contains(&n.at));
            whole.for_each(|n| (n.old, n.room) = (n.room, n.room.min(ROOM_FOR_JUMP)));
            made = make(&scene.file, &symbols, &p, &names)?
        }
        for (at, why) in &made.refused {
            if let Some(i) = c.good.iter().position(|l| scene.in_file(l.at) == *at) {
                let l = c.good.remove(i);
                if l.hidden > 0 {
                    hidden.insert(l.at);
                }
                c.left.push((l.at, why.clone()))
            }
        }
        // while `beside` looks for the wrong function, most of the others stay for a moment
        if scene.packed && a["probe"] != true && !forced(a, "unchecked")? {
            hidden.retain(|a| !made.unused.contains(&scene.in_file(*a)));
            self.all_entered(scene, &hidden, &c.left)?
        }
        let unchecked = c.good.iter().filter(|l| l.passed() == 0).count();
        let (gone, left): (Vec<_>, Vec<_>) = c.left.iter().partition(|l| made.unused.contains(&scene.in_file(l.0)));
        let mut r = Reply::new(match only_names {
            true => {
                format!("{name}: the program as it is, with {}", some(names.functions.len() as u64, "function name"))
            }
            false => format!(
                "{name}: {} replaced{}{}{}",
                some(c.good.len() as u64, "function"),
                if unchecked > 0 { format!(", {unchecked} of them NOT CHECKED") } else { String::new() },
                match left.len() {
                    0 => String::new(),
                    1 => ", 1 stays as it is".into(),
                    n => format!(", {n} stay as they are"),
                },
                unreached(&c.good),
            ),
        });
        for (at, why) in &left {
            r.line(self.left_line(*at, why));
        }
        if !gone.is_empty() {
            let list: Vec<String> = gone.iter().take(5).map(|l| format!("{:#x}", l.0)).collect();
            let more = if gone.len() > 5 { format!(" and {} more", gone.len() - 5) } else { String::new() };
            r.line(format!("not recovered, but nothing in the new program leads there: {}{more}", list.join(", ")));
        }
        for l in &c.good {
            let own = self.func_name(l.at);
            let own = if own.starts_with("0x") { String::new() } else { format!(" {own}") };
            let to = made
                .moved
                .iter()
                .find(|m| m.0 == scene.in_file(l.at))
                .map_or(String::new(), |m| format!(" now at {:#x}", m.1));
            r.line(format!("{:#x}{own}{to}   {}", l.at, l.state()));
        }
        r.cut(most, MORE_LINES);
        r.lines.extend(self.about_silent(&c.silent));
        let waiting = c.good.iter().filter(|l| l.is_uncompared()).count() as u64;
        if waiting > 0 {
            let what = some(waiting, "function");
            r.line(format!(
                "the constants of {what} were not compared with those of other branches, a longer --time does that"
            ));
        }
        let new = |l: &Lift| l.code.as_ref().map_or(vec![], |e| e.notes.clone());
        let noted: Vec<(u64, String)> = c.good.iter().flat_map(|l| new(l).into_iter().map(|n| (l.at, n))).collect();
        for (at, n) in noted.iter().take(MOST_NOTES) {
            r.line(format!("{}: {n}", self.func_name(*at)));
        }
        if let Some(more) = noted.len().checked_sub(MOST_NOTES).filter(|n| *n > 0) {
            r.line(format!(
                "{} of this kind, pretend lift {} FUNCTION shows them",
                some(more as u64, "more note"),
                self.id
            ));
        }
        r.lines.extend(made.notes.iter().cloned());
        let again = c.good.iter().filter(|l| earlier.has(scene.in_file(l.at))).count() as u64;
        if again > 0 {
            r.line(format!("{} with new code in place of that of an earlier clean", some(again, "function")));
        }
        if c.kept > 0 {
            r.line(format!("{} with the code of an earlier clean, as before", some(c.kept as u64, "function")));
        }
        let is_direct = |at: &u64| p.new.iter().any(|n| n.at == *at) && !made.refused.iter().any(|r| r.0 == *at);
        let through: BTreeSet<u64> = scene.through.keys().map(|at| scene.in_file(*at)).collect();
        let direct = through.iter().filter(|at| is_direct(at)).count() as u64;
        if direct > 0 {
            r.line(format!("{} to imports no longer go through hidden code", some(direct, "stub")));
        }
        let plain = kept.iter().filter(|at| is_direct(at)).count() as u64;
        if plain > 0 {
            let what = some(plain, "place");
            r.line(format!(
                "{what} in ordinary code that used imports through hidden code: they use them directly now"
            ));
        }
        let is_way = |at: &u64| kept.contains(at) || through.contains(at);
        let stay: Vec<&(u64, String)> = made.refused.iter().filter(|r| is_way(&r.0)).collect();
        if !stay.is_empty() {
            let list: Vec<String> = stay.iter().take(3).map(|r| format!("{:#x} ({})", r.0, r.1)).collect();
            let more = stay.len().checked_sub(3).filter(|n| *n > 0).map_or(String::new(), |n| format!(" and {n} more"));
            r.line(format!("imports are still used through hidden code at {}{more}", list.join(", ")));
        }
        let removed = |at: u64| !made.stays && p.remove.iter().any(|r| (r.0..r.1).contains(&scene.in_file(at)));
        for (from, to) in scene.interpreters.iter().filter(|x| !only_names && !removed(x.0)) {
            r.line(format!("the interpreter at {from:#x}..{to:#x} stays in the file"));
        }
        if let Some(w) = &why {
            let base = scene.module.0;
            r.line(format!("It is always loaded at {base:#x} now: {w}"));
            let opened = self.program() == self.first_process();
            if let Some(own) = Pe::read(&self.program).ok().map(|p| p.base).filter(|b| opened && *b != base) {
                r.line(format!("Windows does not start it if something else is there. With the option --preferred the program runs at {own:#x}, the address in its header, and the new one stays there"));
                r.next(format!("pretend run {} --preferred", self.file));
            }
        }
        r.put("fixed", why.is_some());
        if scene.packed {
            r.line("The file is the unpacked program, rebuilt from memory.");
            r.put("packed", true);
        }
        let beside: Vec<String> = made.beside.iter().map(|b| format!("{} ({})", b.0, size(b.1.len() as u64))).collect();
        if !beside.is_empty() {
            r.line(format!("beside it: {}", beside.join(", ")));
        }
        r.put(
            "functions",
            c.good
                .iter()
                .map(|l| {
                    let m = lock(&l.checked).as_ref().and_then(|c| c.missed.clone());
                    let m = m.map(|m| json!({"blocks": m.blocks.0, "of": m.blocks.1, "at": m.at}));
                    json!({"at": l.at, "state": l.state(), "compared": l.passed(), "not_reached": m, "notes": new(l)})
                })
                .collect::<Vec<_>>(),
        );
        r.put("left", left.iter().map(|l| json!({"at": l.0, "why": l.1})).collect::<Vec<_>>());
        r.put("unused", gone.iter().map(|l| l.0).collect::<Vec<_>>());
        r.put("notes", made.notes);
        r.put("moved", made.moved.iter().map(|m| json!([m.0, m.1])).collect::<Vec<_>>());
        let silent = c.silent.first().copied().or(c.good.iter().find(|l| l.passed() == 0).map(|l| l.at));
        if let Some(at) = silent {
            r.next(entering(&self.id, at));
        }
        if let Some(l) = left.first() {
            r.next(format!("pretend lift {} {:#x}", self.id, l.0));
        }
        let raw = raw_file(&name, &made.file, &made.beside, library);
        Ok((r, raw, Some(Source { file: scene.file.clone(), patch: p, names, library })))
    }

    /// Hidden code that stays in an unpacked program often works only in the packed one. Running both
    /// programs shows that only for functions that the run enters, so there have to be no others.
    fn all_entered(&mut self, scene: &Scene, stay: &BTreeSet<u64>, why: &[(u64, String)]) -> Res<()> {
        let list: Vec<u64> = stay.iter().copied().collect();
        self.arrivals(scene.at, &list, 1)?;
        let seen = &self.clean.seen.all;
        let silent: Vec<u64> = list.into_iter().filter(|a| seen.get(a).is_none_or(|l| l.is_empty())).collect();
        let Some(first) = silent.first() else { return Ok(()) };
        let mut all = String::new();
        for at in silent.iter().take(MOST_NOTES) {
            let why = why.iter().find(|l| l.0 == *at).map_or("it was not chosen", |l| &l.1);
            all += &format!("\n  {}", self.left_line(*at, why))
        }
        Err(format!(
            "NOT WRITTEN, {} would still run hidden code, which often works only in the packed file, and no call of the run entered {}. Other input that gets there (pretend run {} --stdin ...) shows whether the new program does the same. pretend lift {} {first:#x} shows what is missing. --force unchecked writes it all the same{all}",
            some(silent.len() as u64, "function"),
            if silent.len() == 1 { "it" } else { "them" },
            self.file,
            self.id
        ))
    }

    /// What helps with functions that are left out because no call could be compared.
    fn about_silent(&self, list: &[u64]) -> Option<String> {
        let at = list.first()?;
        Some(format!(
            "{} left out because no call could be compared. Other input for the run, a call with fitting arguments (pretend call {} {at:#x} ARGUMENTS) or the right type (pretend name) gives something to compare. --force unchecked replaces them all the same",
            some(list.len() as u64, "function"),
            self.id
        ))
    }

    fn only_script(&self, scene: &Scene, name: &str, names: &Names) -> Res<(Reply, Value)> {
        let stem = name.rsplit_once('.').map_or(name, |x| x.0);
        let mut all = script::beside(stem, scene.in_file(scene.module.0), names, &[]);
        let main =
            all.iter().position(|x| x.0.ends_with(".py")).map(|i| all.remove(i).1).ok_or("there is no script")?;
        let mut r = Reply::new(format!(
            "{name}: a script for IDA with {} and {}",
            some(names.functions.len() as u64, "function name"),
            some(names.data.len() as u64, "variable")
        ));
        let beside: Vec<&str> = all.iter().map(|b| &b.0[..]).collect();
        r.line(format!("beside it: {}", beside.join(", ")));
        Ok((r, raw_file(name, &main, &all, None)))
    }

    /// The name of a function in the text and the files that are made of a file.
    pub(super) fn own_name(&mut self, scene: &Scene, at: u64) -> Option<String> {
        let name = self.names.of(&mut self.m, at).filter(|n| !n.contains("+0x"))?;
        let own = name.split_once('!').filter(|_| scene.is_inside(at)).map(|x| x.1.to_string());
        own.or(Some(name))
    }
}

/// A new file with its symbols, and the address of the library that it replaces if it is not the program itself.
fn raw_file(name: &str, file: &[u8], beside: &[(String, Vec<u8>)], library: Option<u64>) -> Value {
    let beside: Vec<Value> = beside.iter().map(|b| json!({"name": b.0, "b64": b64(&b.1)})).collect();
    json!({"name": name, "b64": b64(file), "beside": beside, "of": library})
}

fn not_compared(c: &Checked) -> String {
    let why = c.nothing().unwrap_or_else(|| "no call of the run entered it".into());
    format!("no call could be compared: {why}")
}

/// Why a function is left out if every block has to be reached by a call that was the same.
fn not_covered(c: &Checked) -> Option<String> {
    let more = "More calls or a higher --check may reach it, without --covered it is replaced";
    let Some(m) = &c.missed else {
        return Some(format!("it is not known which of its blocks the compared calls reached. {more}"));
    };
    let (n, all) = m.blocks;
    let at = m.at.first().map_or(String::new(), |a| format!(", the first at {a:#x}"));
    (n > 0).then(|| format!("no compared call reached {n} of {}{at}. {more}", some(all as u64, "block")))
}

/// How much of the new functions no compared call reached. Those that were never compared are named on their own.
fn unreached(all: &[Arc<Lift>]) -> String {
    let (mut blocks, mut whole, mut parts, mut unknown) = (0, 0, 0, 0);
    for l in all.iter().filter(|l| l.passed() > 0) {
        match lock(&l.checked).as_ref().and_then(|c| c.missed.as_ref()) {
            Some(m) if m.blocks.0 > 0 => (blocks, whole, parts) = (blocks + m.blocks.0, whole + m.blocks.1, parts + 1),
            Some(_) => {}
            None => unknown += 1,
        }
    }
    let mut text = String::new();
    if parts > 0 {
        let whole = some(whole as u64, "block");
        text = format!(", {blocks} of {whole} in {parts} of them NOT REACHED by a compared call")
    }
    if unknown > 0 {
        text += &format!(", {unknown} of them compared without knowing which blocks were reached")
    }
    text
}

/// Registers that new functions expect to survive a call to this one, by the function that is called.
fn expected<'a>(all: impl IntoIterator<Item = &'a Arc<Lift>>) -> BTreeMap<u64, RegSet> {
    let mut out = BTreeMap::<u64, RegSet>::new();
    let stack = RegSet::of(Spot::Reg(abi::RSP));
    for c in all.into_iter().flat_map(|o| &o.f.calls) {
        if let To::Code(a) = c.to {
            let k = out.entry(a).or_default();
            *k = k.either(c.abi.keeps.without(stack))
        }
    }
    out
}

/// Those of them that the new code of the function may change.
fn relied_on(l: &Lift, all: &BTreeMap<u64, RegSet>) -> RegSet {
    all.get(&l.at).copied().unwrap_or_default().without(l.f.abi.keeps)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretend_ssa::text::parse;

    #[test]
    fn one_word_of_force_does_not_allow_the_others() {
        let words = |v: Value| {
            let all: Res<Vec<bool>> = FORCES.iter().map(|w| forced(&json!({ "force": v }), w)).collect();
            all
        };
        assert_eq!(words(Value::Null), Ok(vec![false; 4]));
        assert_eq!(words(json!(false)), Ok(vec![false; 4]));
        assert_eq!(words(json!("address")), Ok(vec![false, true, false, false]));
        assert_eq!(words(json!(["handlers,known-wrong"])), Ok(vec![true, false, false, true]));
        for v in [json!(true), json!("all"), json!(["address", "wrong"])] {
            let e = words(v).unwrap_err();
            assert!(FORCES.iter().all(|w| e.contains(&format!("{w}: "))), "{e}")
        }
    }

    #[test]
    fn blocks_that_no_call_reached_are_named_and_can_be_refused() {
        use crate::clean::check::{tests::ended, Missed};
        let (_, mut s, scene) = ended();
        let list = [0x401010, 0x401020, 0x401040];
        let missed = |blocks, at: &[u64]| Some(Missed { blocks, at: at.to_vec() });
        for (at, missed) in list.into_iter().zip([missed((0, 3), &[]), missed((2, 9), &[0x401023]), None]) {
            let l = s.lifted(&scene, at).unwrap();
            *lock(&l.checked) = Some(Checked { asked: RANDOM, random: 5, tried: 5, missed, ..Checked::default() });
        }
        let c = s.choose(&scene, Some(list.to_vec()), &json!({})).unwrap();
        assert!(c.good.iter().map(|l| l.at).eq(list), "{:?}", c.left);
        let text = unreached(&c.good);
        assert!(
            text.starts_with(", 2 of 9 blocks in 1 of them NOT REACHED") && text.contains(", 1 of them "),
            "{text}"
        );
        let c = s.choose(&scene, Some(list.to_vec()), &json!({"covered": true})).unwrap();
        assert!(c.good.iter().map(|l| l.at).eq([list[0]]) && unreached(&c.good).is_empty());
        assert!(
            c.left[0].1.starts_with("no compared call reached 2 of 9 blocks, the first at 0x401023"),
            "{:?}",
            c.left
        );
        assert!(c.left[1].1.starts_with("it is not known which"), "{:?}", c.left)
    }

    #[test]
    fn a_function_that_is_recovered_again_has_to_fit_again() {
        use crate::clean::scene::Handled;
        use crate::clean::seen::tests::{calls_if_set, CALLED, DOUBLE};
        // mov eax, [rdi*4+401ff4h]; ret, which reads the number at 402000h if it gets 3
        let reads = [0x8b, 0x04, 0xbd, 0xf4, 0x1f, 0x40, 0, 0xc3];
        let (_e, mut s, tip) = calls_if_set(3, &[(0x80, &reads[..]), (0xc0, DOUBLE)]);
        let mut scene = (*s.scene(tip, None).unwrap()).clone();
        scene.catches = Handled::new(vec![(CALLED, vec![(CALLED, CALLED + 8)])]);
        scene.guesses = Default::default();
        let scene = Arc::new(scene);
        let (l, other) = (s.lifted(&scene, CALLED).unwrap(), s.lifted(&scene, 0x4010c0).unwrap());
        assert!(l.catches && l.open.is_empty());
        // what another moment takes over does something else, and shows no handler
        let here = |f: &Func| Arc::new(Func { at: CALLED, ..f.clone() });
        let mut wrong = (*l).clone();
        (wrong.f, wrong.raw) = (here(&other.f), here(&other.raw));
        (wrong.catches, wrong.checked) = (false, Default::default());
        s.clean.lifts.insert(CALLED, Arc::new(wrong));
        let later = Arc::new((*scene).clone());
        assert!(!s.lifted(&later, CALLED).unwrap().catches);
        let c = s.choose(&later, Some(vec![CALLED]), &json!({"check": 0})).unwrap();
        assert!(c.good.is_empty(), "it was compared and has a handler");
        assert!(c.left[0].1.ends_with("--force handlers replaces it"), "{:?}", c.left)
    }

    /// A new file with one function.
    fn only_with(scene: &Arc<Scene>, l: Arc<Lift>) -> Part {
        let name = Name { file: "new".into(), symbols: "new".into() };
        Part { scene: scene.clone(), own: "tiny".into(), name, c: Choice { good: vec![l], ..Choice::default() } }
    }

    #[test]
    fn a_function_without_room_still_runs_hidden_code() {
        let (_e, mut s, scene) = crate::clean::check::tests::ended();
        let mut unpacked = (*scene).clone();
        unpacked.packed = true;
        let scene = Arc::new(unpacked);
        // xor ecx, ecx; ret, and the next function follows at once
        let mut l = (*s.lifted(&scene, 0x401047).unwrap()).clone();
        let e = l.code.as_mut().unwrap();
        e.bytes.splice(0..0, [0x90; 16]);
        e.data += 16;
        let mut write = |hidden: u64, force: Value| {
            let mut l = l.clone();
            l.hidden = hidden;
            let part = only_with(&scene, Arc::new(l));
            s.clean_file(part, &json!({ "force": force }), 40).map(|made| made.0.text())
        };
        let text = write(0, Value::Null).unwrap();
        assert!(text.contains("LEFT 0x401047") && text.contains("a jump does not fit there"), "{text}");
        // no call of the run entered it
        let e = write(9, Value::Null).unwrap_err();
        assert!(e.starts_with("NOT WRITTEN, 1 function would still run hidden code") && e.contains("0x401047"), "{e}");
        assert!(write(9, json!("unchecked")).is_ok())
    }

    #[test]
    fn a_stub_that_keeps_its_code_is_not_counted() {
        let (_e, mut s, scene) = crate::clean::check::tests::ended();
        let mut scene = (*scene).clone();
        // no library has a function there
        scene.through.insert(0x401100, 0x402000);
        let scene = Arc::new(scene);
        let l = s.lifted(&scene, 0x401010).unwrap();
        let text = s.clean_file(only_with(&scene, l), &json!({}), 40).unwrap().0.text();
        assert!(text.starts_with("new: 1 function replaced") && !text.contains("no longer go through"), "{text}")
    }

    #[test]
    fn names_have_the_platform_and_the_lines_of_new_code() {
        let (_e, mut s, scene) = crate::clean::check::tests::ended();
        let l = s.lifted(&scene, 0x401010).unwrap();
        let n = s.names_for_file(&scene, &[l]);
        assert_eq!((n.types.pointer, n.types.windows), (8, false));
        let mut f = n.functions[&scene.in_file(0x401010)].clone();
        assert!(!f.lines.is_empty() && f.size > 0);
        f.forget_new_code();
        assert!(f.lines.is_empty() && f.size == 0)
    }

    #[test]
    fn functions_that_were_dropped_still_count_as_recovered() {
        let (_e, mut s, scene) = crate::clean::check::tests::ended();
        s.lifted(&scene, 0x401010).unwrap();
        while s.clean.give() {}
        assert!(s.clean.lifts.is_empty());
        assert_eq!(s.lifted_in(&scene), [0x401010])
    }

    #[test]
    fn a_program_is_only_in_the_answer_if_it_is_saved() {
        let (_e, mut s, _) = crate::clean::check::tests::ended();
        let r = s.cmd_clean(&json!({"functions": ["0x401030"], "force": "unchecked"})).unwrap();
        assert!(r.data["raw"].is_null());
        // the command that is suggested gives the same program and does not make it again
        assert_eq!(r.next[0], "pretend clean s1 --last --save tiny.clean");
        let r = s.cmd_clean(&json!({"last": true, "save": "tiny.clean"})).unwrap();
        assert!(r.head.ends_with("as made before") && r.data["raw"]["b64"].is_string());
        let r = s.cmd_clean(&json!({"last": true, "save": "tiny"})).unwrap();
        assert!(r.data["raw"]["name"] == "tiny" && r.data["raw"]["b64"].is_string());
        // Python asks for the bytes without a name
        let r = s.cmd_clean(&json!({"functions": ["0x401030"], "force": "unchecked", "save": true})).unwrap();
        assert!(r.data["raw"]["name"] == "tiny.clean" && r.data["raw"]["b64"].is_string(), "{:?}", r.next)
    }

    #[test]
    fn another_name_gives_the_program_that_was_made_and_compared() {
        let (_e, mut s, _) = crate::clean::check::tests::ended();
        let whole = json!({"force": "unchecked"});
        s.cmd_lift(&json!({"functions": ["0x401010"]})).unwrap();
        s.cmd_clean(&whole).unwrap();
        let old = s.clean.made.clone().unwrap().1;
        assert_eq!(old["name"], "tiny.clean");
        // neither what is recovered later nor another moment changes it
        s.cmd_lift(&json!({"functions": ["0x401020"]})).unwrap();
        s.cur = Moment { at: 0, ..s.cur };
        for (save, name) in [("new", "new"), ("other/", "tiny"), ("tiny.clean", "tiny.clean")] {
            let r = s.cmd_clean(&json!({"last": true, "save": save})).unwrap();
            assert_eq!(r.data["raw"]["name"], name)
        }
        assert!(s.clean.made.as_ref().unwrap().1 == old);
        s.cur = s.line.branch(0).tip();
        s.cmd_clean(&whole).unwrap();
        assert!(s.clean.made.as_ref().unwrap().1 != old)
    }

    #[test]
    fn variables_are_found_when_the_stack_pointer_changes() {
        for (bits, word, param, keeps) in [(64, "i64", "rcx: i64", "f0e8 ffc0"), (32, "i32", "stack+4: i32", "e8 0")] {
            let text = |grows: bool| {
                let memory = if grows { "v3: WORD = alloc v0" } else { "v3: WORD = add v2 v1" };
                format!(
                    "func 0x401000 {bits} fill\nabi ({param}) -> (rax: {word}) keeps {keeps}\nname v2 buffer\n\
                     b0(v0: WORD) @0x401000\n  v1: WORD = con 0x8\n  v2: WORD = stack -0x100\n  {memory}\n  \
                     v4: WORD = store v3 v0\n  v5: WORD = and v0 v1\n  v6: WORD = add v2 v5\n  \
                     v7: WORD = store v6 v0\n  v8: WORD = load v3\n  ret v8\n"
                )
                .replace("WORD", word)
            };
            let made = |grows| {
                let mut f = parse(&text(grows)).unwrap();
                let shown = pretend_view::listing(&f, &Names::default(), &Default::default(), &|_| None);
                f.names = shown.names.iter().flat_map(|v| v.values.iter().map(|x| (*x, v.name.clone()))).collect();
                let e = pretend_emit::emit(&f, &Default::default()).unwrap();
                (variables(&f.abi, &e, &shown, &Types::new(bits as u8 / 8, true)), e)
            };
            let (still, (locals, moves)) = (made(false).1, made(true));
            assert!(still.pointer.is_none() && moves.pointer.is_some_and(|n| n != 4));
            let buffer = locals.iter().find(|l| l.name == "buffer").unwrap();
            assert!(matches!(buffer.places[..], [(0, _, At::Frame(d))] if d >= 0 && (d as u32) < moves.frame));
            // from the first instruction on
            let first = locals.iter().find(|l| l.param == Some(0)).unwrap();
            assert!(first.name == "a1" && first.places[0].0 == 0, "{first:?}");
            assert!(bits == 32 || first.places[0].2 == At::Reg(1), "{first:?}")
        }
    }

    #[test]
    fn values_of_one_variable_take_turns() {
        let var = |val: u32, places: &[(u32, u32, Where)]| Var {
            val: Val(val),
            name: "n".into(),
            ty: pretend_ssa::Ty::I32,
            param: None,
            places: places.to_vec(),
        };
        let (a, b) = (
            var(1, &[(0, 8, Where::Reg(3)), (20, 30, Where::Reg(3))]),
            var(2, &[(6, 20, Where::Reg(3)), (24, 40, Where::Frame(8))]),
        );
        assert_eq!(joined(&[&a, &b]), [(0, 30, At::Reg(3)), (30, 40, At::Frame(8))]);
        assert_eq!(joined(&[]), []);
    }
}
