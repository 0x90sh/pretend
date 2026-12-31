//! Passes written in Python with `@clean_pass`. The function is handed over as a list of values and
//! blocks, and what comes back are changes. They only count if the function is still valid and does the
//! same as before.

use super::check::{is_open, same_meaning, Checked};
use super::lift::Lift;
use crate::rules::unhex;
use crate::say::some;
use crate::session::{Res, Session};
use pretend_core::code::FxMap;
use pretend_simplify::{copy, edge_mut, repair, simplify, sweep, Copies, Settings};
use pretend_ssa::check::check;
use pretend_ssa::eval::from_bytes;
use pretend_ssa::shape::{homes, replace, Shape};
use pretend_ssa::{text, Bb, Edge, End, Func, Mem, Op, Space, To, Ty, Val};
use serde_json::{json, Value};
use std::borrow::Cow;
use std::sync::Arc;

const MOST_VALUES: usize = 200_000;
const MOST_CHANGES: usize = 200_000;
const ROUNDS: u64 = 64;
/// How often all passes run, with the simplification after each time.
const MOST_ROUNDS: usize = 4;
/// Calls with random arguments in the memory of the program, besides those of the run.
const CALLS: u64 = 10;

fn to(t: &To) -> Value {
    match t {
        To::Code(a) => json!(a),
        To::Import(a) => json!(a),
        To::Value => Value::Null,
    }
}

/// The word for an access as in the text of a function, such as `load.gs`.
fn access(word: &str, m: Mem) -> String {
    let space = match m.space {
        Space::Flat => "",
        Space::Fs => ".fs",
        Space::Gs => ".gs",
    };
    format!("{word}{space}{}", if m.hard { ".hard" } else { "" })
}

fn read_access(name: &str) -> Option<Op> {
    let (word, rest) = name.split_once('.').map_or((name, None), |x| (x.0, Some(x.1)));
    let mut m = Mem::FLAT;
    for part in rest.into_iter().flat_map(|r| r.split('.')) {
        match part {
            "fs" => m.space = Space::Fs,
            "gs" => m.space = Space::Gs,
            "hard" => m.hard = true,
            _ => return None,
        }
    }
    match word {
        "load" => Some(Op::Load(m)),
        "store" => Some(Op::Store(m)),
        _ => None,
    }
}

/// Bytes as Python takes and gives them.
fn hex(b: &[u8]) -> Value {
    format!("h:{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>()).into()
}

fn bytes(v: &Value) -> Option<Vec<u8>> {
    unhex(v.as_str()?.strip_prefix("h:")?)
}

/// The function as data. Unreachable blocks are left out.
fn write(f: &Func, name: &str) -> Value {
    let s = Shape::of(f);
    let one = |v: Val| {
        let i = f.inst(v);
        let args: Vec<u32> = f.args(v).iter().map(|a| a.0).collect();
        let word: Cow<str> = match i.op {
            Op::Param => "param".into(),
            Op::Con(_) => "con".into(),
            Op::Real(_) => "real".into(),
            Op::Wide(_) => "wide".into(),
            Op::Shuffle(_) => "shuffle".into(),
            Op::Stack(_) => "stack".into(),
            Op::Image(_) => "image".into(),
            Op::Lane(_) => "lane".into(),
            Op::Put(_) => "put".into(),
            Op::Load(m) => access("load", m).into(),
            Op::Store(m) => access("store", m).into(),
            Op::Call(_) => "call".into(),
            Op::Native(_) => "native".into(),
            Op::Get(_) => "get".into(),
            op => text::word_of(op).unwrap_or("?".into()),
        };
        let more = match i.op {
            Op::Con(n) | Op::Image(n) | Op::Real(n) => json!(n),
            Op::Wide(n) => hex(&f.wide[n as usize][..i.ty.bytes() as usize]),
            Op::Shuffle(n) => hex(&f.shuffles[n as usize]),
            Op::Stack(n) => json!(n),
            Op::Lane(n) | Op::Put(n) => json!(n),
            Op::Get(n) => json!(n),
            Op::Call(n) => to(&f.calls[n as usize].to),
            _ => Value::Null,
        };
        json!([v.0, word, text::name_of(i.ty), args, more, i.from])
    };
    let blocks = s.order.iter().map(|b| {
        let x = f.block(*b);
        let to = f.edges(*b).into_iter().map(|e| (e.to.0, e.args.iter().map(|v| v.0).collect::<Vec<_>>()));
        let to: Vec<_> = to.collect();
        let numbers: Vec<u64> = match &x.end {
            End::Switch(_, ways, _) => ways.iter().map(|w| w.0).collect(),
            _ => vec![],
        };
        let (kind, with) = match &x.end {
            End::Jump(_) => ("jump", vec![]),
            End::If(c, ..) => ("if", vec![c.0]),
            End::Switch(c, ..) => ("switch", vec![c.0]),
            End::Ret(l) => ("ret", l.iter().map(|v| v.0).collect()),
            End::Tail(n) => ("tail", f.calls[*n as usize].args.iter().map(|v| v.0).collect()),
            End::Stop => ("stop", vec![]),
            End::Lost(v, _) => ("open", vec![v.0]),
            End::Open => ("open", vec![]),
        };
        json!({
            "id": b.0, "at": x.from, "end": kind, "with": with, "to": to, "numbers": numbers,
            "params": x.params.iter().map(|v| one(*v)).collect::<Vec<_>>(),
            "values": x.insts.iter().map(|v| one(*v)).collect::<Vec<_>>(),
        })
    });
    let names: Vec<Value> = f.names.iter().map(|(v, n)| json!([v.0, n])).collect();
    json!({"at": f.at, "name": name, "bits": f.bits, "blocks": blocks.collect::<Vec<_>>(), "names": names})
}

struct Edit<'a> {
    f: Func,
    /// Numbers of new values and blocks as the pass knows them.
    new: FxMap<i64, Val>,
    blocks: FxMap<i64, Bb>,
    /// The block of every value.
    home: Vec<Option<Bb>>,
    copies: Copies,
    all: &'a [Value],
}

impl<'a> Edit<'a> {
    fn of(f: Func, all: &'a [Value]) -> Edit<'a> {
        Edit { home: homes(&f), f, new: FxMap::default(), blocks: FxMap::default(), copies: Copies::default(), all }
    }

    fn block(&self, b: &Value) -> Res<Bb> {
        let n = b.as_i64().ok_or("a change without a block")?;
        let new = self.blocks.get(&n).copied();
        let b = new.or_else(|| u32::try_from(n).ok().filter(|b| (*b as usize) < self.f.blocks.len()).map(Bb));
        b.ok_or_else(|| "there is no such block".into())
    }

    fn vals(&self, v: &Value) -> Res<Vec<Val>> {
        v.as_array().into_iter().flatten().map(|a| self.val(a)).collect()
    }

    /// An edge as a block and the values for its parameters.
    fn edge(&self, to: &Value, args: &Value) -> Res<Edge> {
        Ok(Edge { to: self.block(to)?, args: self.vals(args)? })
    }

    /// Puts an instruction in front of another one. In front of a parameter means at the start of its
    /// block, and a block in place of a value means at its end.
    fn put(&mut self, v: Val, before: &Value) -> Res<()> {
        let (b, i) = if let Some(b) = before.get("end") {
            let b = self.block(b)?;
            (b, self.f.block(b).insts.len())
        } else {
            let before = self.val(before)?;
            let b = self.home[before.0 as usize].ok_or("a new value needs a place")?;
            (b, self.f.block(b).insts.iter().position(|x| *x == before).unwrap_or(0))
        };
        self.f.block_mut(b).insts.insert(i, v);
        self.settle(v, b);
        Ok(())
    }

    fn settle(&mut self, v: Val, b: Bb) {
        self.home.resize(self.f.insts.len(), None);
        self.home[v.0 as usize] = Some(b)
    }

    /// The end of a block in the form that a pass gives it.
    fn end(&mut self, e: &Value) -> Res<End> {
        Ok(match e[0].as_str().unwrap_or("") {
            "jump" => End::Jump(self.edge(&e[1], &e[2])?),
            "if" => End::If(self.val(&e[1])?, self.edge(&e[2], &e[3])?, self.edge(&e[4], &e[5])?),
            "switch" => {
                let v = self.val(&e[1])?;
                let one = |w: &Value| Ok((w[0].as_u64().ok_or("a way needs a number")?, self.edge(&w[1], &w[2])?));
                let ways: Vec<(u64, Edge)> = e[2].as_array().into_iter().flatten().map(one).collect::<Res<_>>()?;
                let mut numbers: Vec<u64> = ways.iter().map(|w| w.0).collect();
                numbers.sort_unstable();
                if numbers.windows(2).any(|w| w[0] == w[1]) || numbers.iter().any(|n| n & !self.f.ty(v).mask() != 0) {
                    return Err("a switch has a number twice, or one that its value never has".into());
                }
                let other = if e[3].is_null() { None } else { Some(self.edge(&e[3][0], &e[3][1])?) };
                End::Switch(v, ways, other)
            }
            "ret" => End::Ret(self.vals(&e[1])?),
            "stop" => End::Stop,
            w => return Err(format!("the end \"{w}\" does not exist")),
        })
    }

    /// A second version of a block. Repairing the values later brings the right version to every use.
    fn copy(&mut self, b: Bb, numbers: &Value) -> Res<Bb> {
        let to = self.f.new_block(self.f.block(b).from);
        let (params, insts) = (self.f.block(b).params.clone(), self.f.block(b).insts.clone());
        let mut now: FxMap<Val, Val> = FxMap::default();
        for p in &params {
            let new = self.f.new_param(to, self.f.ty(*p));
            now.insert(*p, new);
        }
        for v in &insts {
            let new = copy(&mut self.f, *v, &now);
            self.f.block_mut(to).insts.push(new);
            now.insert(*v, new);
        }
        let mut end = self.f.block(b).end.clone();
        end.each_mut(|v| *v = now.get(v).copied().unwrap_or(*v));
        if let End::Tail(c) = &mut end {
            let mut call = self.f.calls[*c as usize].clone();
            call.args.iter_mut().for_each(|a| *a = now.get(a).copied().unwrap_or(*a));
            self.f.calls.push(call);
            *c = self.f.calls.len() as u32 - 1
        }
        self.f.block_mut(to).end = end;
        for n in numbers.as_array().into_iter().flatten() {
            let new = now[&Some(self.val(&n[0])?).filter(|v| now.contains_key(v)).ok_or("a copy of another block")?];
            self.new.insert(n[1].as_i64().unwrap_or(0), new);
        }
        for (old, new) in now {
            self.settle(new, to);
            self.copies.insert((old, to), new);
        }
        Ok(to)
    }

    fn val(&self, v: &Value) -> Res<Val> {
        let n = v.as_i64().ok_or("a change without a value")?;
        if n < 0 {
            return self.new.get(&n).copied().ok_or_else(|| "a new value is used before it exists".into());
        }
        Some(Val(n as u32)).filter(|v| (v.0 as usize) < self.f.insts.len()).ok_or_else(|| format!("there is no v{n}"))
    }

    /// The operation that has this word and constant in what a pass gets.
    fn op(&mut self, word: &Value, ty: Ty, list: &[Val], more: &Value) -> Res<Op> {
        let w = word.as_str().unwrap_or("");
        let number = || more.as_u64().or(more.as_i64().map(|n| n as u64));
        Ok(match w {
            "con" => Op::Con(number().ok_or("a constant needs a number")? & ty.mask()),
            "real" => Op::Real(number().ok_or("a constant needs a number")? & ty.mask()),
            "wide" => {
                let b = bytes(more).filter(|b| b.len() == ty.bytes() as usize);
                let b = b.ok_or_else(|| format!("a constant {} has {} bytes", text::name_of(ty), ty.bytes()))?;
                self.f.constant(ty, &from_bytes(&b))
            }
            "shuffle" => {
                let most = 2 * list.first().map_or(0, |v| self.f.ty(*v).bytes());
                let fits =
                    |p: &Vec<u8>| p.len() == ty.bytes() as usize && p.iter().all(|n| *n == 255 || (*n as u32) < most);
                let p = bytes(more).filter(fits);
                let p = p.ok_or("shuffle needs the number of a byte in its two vectors, or 255, for every byte")?;
                let n = self.f.shuffles.iter().position(|x| *x == p).unwrap_or_else(|| {
                    self.f.shuffles.push(p);
                    self.f.shuffles.len() - 1
                });
                Op::Shuffle(n as u32)
            }
            "stack" => Op::Stack(more.as_i64().ok_or("stack needs a distance")?),
            "image" => Op::Image(number().ok_or("image needs an address")?),
            "lane" | "put" => {
                let n = more.as_u64().and_then(|n| u8::try_from(n).ok()).ok_or("a lane needs a number")?;
                if w == "lane" {
                    Op::Lane(n)
                } else {
                    Op::Put(n)
                }
            }
            "get" => Op::Get(more.as_u64().ok_or("get needs the number of a result")? as u32),
            _ => read_access(w)
                .or_else(|| text::op_of(w))
                .ok_or_else(|| format!("a pass cannot make the operation \"{w}\""))?,
        })
    }

    fn apply(mut self) -> Res<Func> {
        if self.all.len() > MOST_CHANGES {
            return Err("too many changes".into());
        }
        let mut swap: FxMap<Val, Val> = FxMap::default();
        for e in self.all {
            match e[0].as_str().unwrap_or("") {
                // ["new", number, before, operation, type, arguments, constant]
                "new" => {
                    let ty = e[4].as_str().and_then(text::type_of).ok_or("a new value needs a type")?;
                    let list = self.vals(&e[5])?;
                    let op = self.op(&e[3], ty, &list, &e[6])?;
                    if op.count() != list.len() {
                        return Err(format!("{} takes {} values, not {}", e[3], op.count(), list.len()));
                    }
                    let from = self.val(&e[2]).map_or(0, |v| self.f.inst(v).from);
                    let ty = match op {
                        Op::Store(_) => self.f.ty(list[1]),
                        Op::StoreMask(..) => self.f.ty(list[2]),
                        _ => ty,
                    };
                    let v = self.f.new_inst(op, ty, &list, from);
                    self.put(v, &e[2])?;
                    self.new.insert(e[1].as_i64().unwrap_or(0), v);
                }
                // ["again", number, before, value, arguments]
                "again" => {
                    let (old, list) = (self.val(&e[3])?, self.vals(&e[4])?);
                    if self.f.op(old) == Op::Param || self.f.args(old).len() != list.len() {
                        return Err(format!("v{} cannot be done again with {} values", old.0, list.len()));
                    }
                    let v = copy(&mut self.f, old, &FxMap::default());
                    self.f.args_mut(v).copy_from_slice(&list);
                    self.put(v, &e[2])?;
                    self.new.insert(e[1].as_i64().unwrap_or(0), v);
                }
                "remove" => {
                    let v = self.val(&e[1])?;
                    let b = self.home[v.0 as usize].take().ok_or("a value was removed twice")?;
                    if self.f.op(v) == Op::Param {
                        return Err(format!("v{} is a parameter and cannot be removed", v.0));
                    }
                    self.f.block_mut(b).insts.retain(|x| *x != v)
                }
                // ["block", number, address]
                "block" => {
                    let b = self.f.new_block(e[2].as_u64().unwrap_or(0));
                    self.blocks.insert(e[1].as_i64().unwrap_or(0), b);
                }
                // ["param", number, block, type, [[block that leads there, value]]]
                "param" => {
                    let ty = e[3].as_str().and_then(text::type_of).ok_or("a parameter needs a type")?;
                    let b = self.block(&e[2])?;
                    let p = self.f.new_param(b, ty);
                    self.settle(p, b);
                    self.new.insert(e[1].as_i64().unwrap_or(0), p);
                    for x in e[4].as_array().into_iter().flatten() {
                        let (from, v) = (self.block(&x[0])?, self.val(&x[1])?);
                        let edges = self.f.block_mut(from).end.edges_mut();
                        edges.into_iter().filter(|e| e.to == b).for_each(|e| e.args.push(v))
                    }
                }
                // ["end", block, end]
                "end" => {
                    let (b, end) = (self.block(&e[1])?, self.end(&e[2])?);
                    self.f.block_mut(b).end = end
                }
                // ["way", block, number of the edge, block, arguments]
                "way" => {
                    let (b, new) = (self.block(&e[1])?, self.edge(&e[3], &e[4])?);
                    let n = e[2].as_u64().unwrap_or(u64::MAX) as usize;
                    *edge_mut(&mut self.f.block_mut(b).end, n).ok_or("there is no such way")? = new
                }
                // ["split", block, value, number]
                "split" => {
                    let (b, v) = (self.block(&e[1])?, self.val(&e[2])?);
                    let i =
                        self.f.block(b).insts.iter().position(|x| *x == v).ok_or("the value is not in the block")?;
                    let new = self.f.new_block(self.f.inst(v).from);
                    let old = self.f.block_mut(b);
                    let (rest, end) =
                        (old.insts.split_off(i), std::mem::replace(&mut old.end, End::Jump(Edge::new(new))));
                    rest.iter().for_each(|v| self.home[v.0 as usize] = Some(new));
                    let to = self.f.block_mut(new);
                    (to.insts, to.end) = (rest, end);
                    self.blocks.insert(e[3].as_i64().unwrap_or(0), new);
                }
                // ["copy", block, number, [[value, number of its copy]]]
                "copy" => {
                    let b = self.block(&e[1])?;
                    let new = self.copy(b, &e[3])?;
                    self.blocks.insert(e[2].as_i64().unwrap_or(0), new);
                }
                // ["set", value, operation, arguments, constant]
                "set" => {
                    let v = self.val(&e[1])?;
                    let (ty, old) = (self.f.ty(v), self.f.op(v));
                    if !old.has_result() || matches!(old, Op::Param | Op::Get(_)) {
                        return Err(format!("v{} cannot become another operation", v.0));
                    }
                    let list = self.vals(&e[3])?;
                    let op = self.op(&e[2], ty, &list, &e[4])?;
                    if !op.has_result() {
                        return Err(format!("v{} has a result, which {} does not give", v.0, e[2]));
                    }
                    if op.count() != list.len() {
                        return Err(format!("{} takes {} values, not {}", e[2], op.count(), list.len()));
                    }
                    self.f.insts[v.0 as usize].op = op;
                    self.f.args_mut(v).copy_from_slice(&list)
                }
                // ["use", value, other]
                "use" => {
                    let (a, b) = (self.val(&e[1])?, self.val(&e[2])?);
                    if self.f.ty(a) != self.f.ty(b) {
                        return Err(format!("v{} and its replacement do not have the same type", a.0));
                    }
                    swap.clear();
                    swap.insert(a, b);
                    replace(&mut self.f, &swap)
                }
                // ["choose", block, whether the condition holds]
                "choose" => {
                    let b = self.block(&e[1])?;
                    let x = self.f.block_mut(b);
                    match std::mem::take(&mut x.end) {
                        End::If(_, yes, no) => x.end = End::Jump(if e[2] == true { yes } else { no }),
                        _ => return Err(format!("b{} does not end with a condition", b.0)),
                    }
                }
                "name" => {
                    let (v, n) = (self.val(&e[1])?, e[2].as_str().unwrap_or(""));
                    if n.is_empty() || n.len() > 200 || n.contains(char::is_whitespace) {
                        return Err(format!("{:?} cannot be a name", n));
                    }
                    self.f.names.insert(v, n.into());
                }
                w => return Err(format!("the change \"{w}\" does not exist")),
            }
            if self.f.insts.len() > 4 * MOST_VALUES {
                return Err("the function grows too much".into());
            }
        }
        if !self.copies.is_empty() {
            repair(&mut self.f, self.copies)
        }
        sweep(&mut self.f);
        Ok(self.f)
    }
}

/// Whether two versions have the same code. Names do not count.
fn is_same(a: &Func, b: &Func) -> bool {
    a.blocks == b.blocks && a.insts == b.insts && a.calls == b.calls && a.natives == b.natives
}

/// How many operations differ between two versions.
fn changes(a: &Func, b: &Func) -> usize {
    let same = |v: usize| a.insts.get(v).zip(b.insts.get(v)).is_some_and(|(x, y)| x.op == y.op && x.a == y.a);
    (0..a.insts.len().max(b.insts.len())).filter(|v| !same(*v)).count().max(1)
}

impl Session {
    /// Runs the passes of the user, and the simplification again on what they change, until there is
    /// nothing left to do.
    pub(super) fn run_passes(&mut self, l: &mut Lift) -> Res<()> {
        let mut settings = None;
        for round in 1..=MOST_ROUNDS {
            let before = l.f.clone();
            for name in self.rules.passes() {
                self.brake.check()?;
                if l.unused.iter().any(|u| u.0 == name) {
                    continue;
                }
                match self.run_pass(&name, l) {
                    Ok(Some(g)) => {
                        // a name that is given again is no change
                        let n = if is_same(&l.f, &g) { (round == 1) as usize } else { changes(&l.f, &g) };
                        match l.passes.iter_mut().find(|p| p.0 == name) {
                            Some(p) => p.1 += n,
                            None => l.passes.push((name, n)),
                        }
                        l.f = Arc::new(g)
                    }
                    Ok(None) => {}
                    Err(e) if round > 1 => l.unused.push((name, format!("when it ran again: {e}"))),
                    Err(e) => l.unused.push((name, e)),
                }
            }
            if is_same(&before, &l.f) {
                break;
            }
            let set = match &settings {
                Some(s) => s,
                None => {
                    let rules = self.rules.simplify_rules()?;
                    let (without, fixed) = (l.want.without.clone(), l.constants().into_owned());
                    settings.insert(Settings { brake: self.brake.clone(), rules, without, fixed })
                }
            };
            let mut g = (*l.f).clone();
            simplify(&mut g, set)?;
            if check(&g).is_empty() {
                l.f = Arc::new(g)
            }
        }
        l.size.1 = l.f.blocks.iter().map(|b| b.insts.len()).sum();
        Ok(())
    }

    /// Runs a pass on a recovered function. Nothing if it changes nothing.
    pub(super) fn run_pass(&mut self, name: &str, l: &Lift) -> Res<Option<Func>> {
        if l.f.insts.len() > MOST_VALUES {
            return Err("the function is too big for a pass".into());
        }
        let own = self.own_name(&l.scene, l.at).unwrap_or_default();
        let r = self.rules.pass(name, write(&l.f, &own), &|at, n| l.scene.read(at, n))?;
        let all = r.as_array().ok_or("the pass did not answer with changes")?;
        if all.is_empty() {
            return Ok(None);
        }
        let new = Edit::of((*l.f).clone(), all).apply()?;
        if let Some(w) = check(&new).first() {
            return Err(format!("the function is not valid afterwards: {w}"));
        }
        if !self.rules.trusts(name) {
            let same = same_meaning(&l.f, &new, &l.constants(), ROUNDS);
            same.map_err(|e| format!("it changes what the function does: {e}"))?;
        }
        if !is_open(&l.f) {
            // made-up memory leads into few parts of a big function, the calls of the run do not
            if let Some(e) = self.breaks(l, &Arc::new(new.clone()))? {
                return Err(format!("it changes what the function does, {e}"));
            }
        }
        Ok(Some(new))
    }

    /// The first call in which the new version is wrong and the one before was not, or not in this way.
    fn breaks(&mut self, l: &Lift, new: &Arc<Func>) -> Res<Option<String>> {
        let mut compare = |raw: &Arc<Func>, f: &Arc<Func>| {
            let mut both = l.clone();
            (both.raw, both.f) = (raw.clone(), f.clone());
            self.compare(&both, None, CALLS)
        };
        let Some(mut bad) = compare(&l.f, new)?.bad else { return Ok(None) };
        if bad.stage != "simplification" {
            // the version before is wrong as well, and `bad` tells how. The new one may be wrong in the same
            // way, or only later because the pass has repaired something
            let now = compare(new, new)?;
            let passed = |c: &Checked| c.recorded + c.random + c.sought;
            let Some(other) = now.bad.clone().filter(|b| b.what != bad.what) else { return Ok(None) };
            if passed(&now) > passed(&compare(&l.f, &l.f)?) {
                return Ok(None);
            }
            bad = other
        }
        Ok(Some(format!("with {}: {}", bad.with, bad.what)))
    }

    /// What passes were not used for these functions, one line for each pass.
    pub(super) fn unused_passes(&self, list: &[u64]) -> Vec<String> {
        let one = |name: String| {
            let all = list.iter().filter_map(|a| self.clean.lifts.get(a));
            let mut why = all.filter_map(|l| Some((l.at, &l.unused.iter().find(|u| u.0 == name)?.1)));
            let (at, first) = why.next()?;
            let n = why.count() + 1;
            let first = first.lines().next().unwrap_or("");
            Some(format!(
                "NOT USED for {n} of {}: pass {name}: {first}, at {at:#x}",
                some(list.len() as u64, "function")
            ))
        };
        self.rules.passes().into_iter().filter_map(one).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Rules;
    use pretend_ssa::abi::Conv;
    use pretend_ssa::{Build, Native, ENTRY};
    use std::sync::OnceLock;

    fn sample() -> (Func, Val, Val) {
        let mut f = Func::new(0x1000, 64);
        f.abi = Conv::SysV64.abi(&[Ty::I32], Some(Ty::I32));
        let x = f.new_param(ENTRY, Ty::I32);
        // the builder would fold this at once
        let n = f.new_inst(Op::Not, Ty::I32, &[x], 0x1000);
        let n2 = f.new_inst(Op::Not, Ty::I32, &[n], 0x1000);
        f.block_mut(ENTRY).insts = vec![n, n2];
        let n = n2;
        f.block_mut(ENTRY).end = End::Ret(vec![n]);
        (f, x, n)
    }

    fn edit(f: &Func, all: Value) -> Res<Func> {
        Edit::of(f.clone(), all.as_array().unwrap()).apply()
    }

    #[test]
    fn changes_of_a_pass_are_applied_and_checked() {
        let (f, x, n) = sample();
        let g = edit(&f, json!([["use", n.0, x.0]])).unwrap();
        assert!(check(&g).is_empty() && same_meaning(&f, &g, &[], 16).is_ok());
        let g = edit(&f, json!([["new", -1, n.0, "con", "i32", [], 1], ["set", n.0, "add", [x.0, -1], null]])).unwrap();
        assert!(check(&g).is_empty() && same_meaning(&f, &g, &[], 16).is_err());
        assert!(edit(&f, json!([["set", n.0, "store", [x.0, x.0], null]])).is_err());
        assert!(edit(&f, json!([["set", x.0, "con", [], 1]])).is_err());
        assert!(edit(&f, json!([["choose", 0, true]])).is_err());
        assert_eq!(write(&f, "f")["blocks"][0]["end"], "ret");
        let mut a = f.clone();
        a.natives.push(Native::mxcsr(0x1000, x));
        let mut b = a.clone();
        b.natives[0].args[0] = n;
        assert!(is_same(&a, &a) && !is_same(&a, &b));
    }

    #[test]
    fn a_pass_gets_and_gives_whole_operations() {
        let mut f = Func::new(0x1000, 64);
        f.abi = Conv::SysV64.abi(&[Ty::I64], Some(Ty::I64));
        let p = f.new_param(ENTRY, Ty::I64);
        let teb = Mem { space: Space::Gs, hard: true };
        let a = f.new_inst(Op::Load(teb), Ty::I64, &[p], 0);
        let wide = f.constant(Ty::V128, &from_bytes(&(1..=16).collect::<Vec<u8>>()));
        let w = f.new_inst(wide, Ty::V128, &[], 0);
        f.shuffles.push((0..16).rev().collect());
        let s = f.new_inst(Op::Shuffle(0), Ty::V128, &[w, w], 0);
        let l = f.new_inst(Op::Lane(8), Ty::I64, &[s], 0);
        let r = f.new_inst(Op::Real(1.5f64.to_bits()), Ty::F64, &[], 0);
        let b = f.new_inst(Op::Raw, Ty::I64, &[r], 0);
        let x = f.new_inst(Op::Xor, Ty::I64, &[a, l], 0);
        let y = f.new_inst(Op::Xor, Ty::I64, &[x, b], 0);
        let fs = Mem { space: Space::Fs, hard: false };
        let st = f.new_inst(Op::Store(fs), Ty::I64, &[p, y], 0);
        f.block_mut(ENTRY).insts = vec![a, w, s, l, r, b, x, y, st];
        f.block_mut(ENTRY).end = End::Ret(vec![y]);
        assert!(check(&f).is_empty(), "{:?}", check(&f));

        let mut rules = Rules::default();
        let mut made = |code: &str| {
            rules.teach("p.py", &format!("@clean_pass\ndef p(f):\n{code}")).unwrap();
            let all = rules.pass("p", write(&f, "f"), &|_, _| vec![])?;
            edit(&f, all)
        };
        let again = "    for v in f.values():\n        if v.op != 'param':\n            \
                     x = v.new(v.op, *v.args, type=v.type, const=v.const)\n            \
                     assert repr(x).split(' = ')[1].split()[0] == v.op\n            \
                     if v.op != 'store.fs':\n                v.become(x)\n            v.remove()\n";
        let g = made(again).unwrap();
        let ops = |f: &Func| f.block(ENTRY).insts.iter().map(|v| (f.op(*v), f.ty(*v))).collect::<Vec<_>>();
        assert_eq!(ops(&f), ops(&g));
        assert!(check(&g).is_empty() && same_meaning(&f, &g, &[], 16).is_ok());

        // numbers are the bits, and a plain one takes the form that its place needs
        let known = "    w, s, r = f.values('wide')[0], f.values('shuffle')[0], f.values('real')[0]\n    \
                     assert w.const == int.from_bytes(bytes(range(1, 17)), 'little') and r.const == 0x3ff8 << 48\n    \
                     assert s.const == bytes(range(16))[::-1] and f.values('load') == []\n    \
                     assert w.new('con', const=-1, type='i32').const == 0xffffffff\n    \
                     r.become(1.5)\n    w.become(w.const)\n";
        let g = made(known).unwrap();
        assert!(check(&g).is_empty() && same_meaning(&f, &g, &[], 16).is_ok());
        for (code, why) in [
            ("s.set('shuffle', *s.args, const=[32] * 16)", "shuffle needs the number of a byte"),
            ("s.set('wide', const=None)", "a constant v128 has 16 bytes"),
            ("s.set('store.gs', f.params[0], s)", "has a result, which \"store.gs\" does not give"),
            ("s.new('load.es', f.params[0])", "cannot make the operation \"load.es\""),
        ] {
            let e = made(&format!("    s = f.values('shuffle')[0]\n    {code}\n")).expect_err(code);
            assert!(e.contains(why), "{code}: {e}")
        }
    }

    /// for (i = 0, s = a; i < (b & 7); i++) s = s * 3 + i; return s;
    fn rounds() -> Func {
        let mut f = Func::new(0x1000, 64);
        f.abi = Conv::SysV64.abi(&[Ty::I32; 2], Some(Ty::I32));
        let (a, b) = (f.new_param(ENTRY, Ty::I32), f.new_param(ENTRY, Ty::I32));
        let [head, body, end] = [0x1010, 0x1020, 0x1030].map(|at| f.new_block(at));
        let [i, s, r] = [head, head, end].map(|b| f.new_param(b, Ty::I32));
        let to = |to, args: &[Val]| Edge { to, args: args.to_vec() };
        let mut x = Build::new(&mut f, ENTRY);
        let (zero, most) = (x.con(Ty::I32, 0), x.with(Op::And, b, 7));
        x.go(head);
        let more = x.bin(Op::Ult, i, most);
        x.go(body);
        let three = x.con(Ty::I32, 3);
        let (t, next) = (x.add(Op::Mul, Ty::I32, &[s, three]), x.with(Op::Add, i, 1));
        let t = x.bin(Op::Add, t, i);
        f.block_mut(ENTRY).end = End::Jump(to(head, &[zero, a]));
        f.block_mut(head).end = End::If(more, to(body, &[]), to(end, &[s]));
        f.block_mut(body).end = End::Jump(to(head, &[next, t]));
        f.block_mut(end).end = End::Ret(vec![r]);
        f
    }

    const START: &str = "@clean_pass\ndef p(f):\n    entry, head, body, end = sorted(f.blocks, key=lambda b: b.id)\n    r = end.params[0]\n    \
                         mul = f.values('mul')[0]\n";

    /// What a pass makes of the loop, or why that is not used.
    fn made(rules: &mut Rules, code: &str) -> Res<Func> {
        let f = rounds();
        rules.teach("p.py", &format!("{START}{code}"))?;
        let all = rules.pass("p", write(&f, "f"), &|_, _| vec![])?;
        let g = Edit::of(f.clone(), all.as_array().unwrap()).apply()?;
        check(&g).first().map_or(Ok(()), |w| Err(w.clone()))?;
        same_meaning(&f, &g, &[], 32)?;
        assert_ne!(f, g, "{code}");
        Ok(g)
    }

    #[test]
    fn a_pass_changes_blocks() {
        let mut rules = Rules::default();
        let blocks =
            |code: &str, rules: &mut Rules| made(rules, code).unwrap_or_else(|e| panic!("{code}: {e}")).blocks.len();
        for (code, n) in [
            ("    assert body.split(mul).values[0] is mul and body.to[0].to == [head] and len(f.values('add', 'mul')) == 3\n", 5),
            // the first round in front of the loop, where the numbers of the loop come from two places
            ("    w = entry.ways[0]\n    w.go(head.copy(), *w.args)\n    assert w.to.ways[1].args == [w.to.params[1]]\n", 5),
            ("    w = body.ways[0]\n    w.go(head.copy(), *w.args)\n    w.to.ways[0].go(body.copy())\n", 6),
            ("    b = f.block()\n    p = b.param('i32', {})\n    b.ret(p)\n    end.branch(end.new('eq', r, 5), (b, 5), (b, r))\n", 5),
            ("    a, b = f.block(), f.block()\n    p = b.param('i32', {})\n    b.ret(p)\n    a.stop()\n    \
              x = end.new('and', r, 1, type='i32')\n    end.switch(x, {0: (b, r), 1: (b, r)}, other=a)\n", 6),
            ("    p = head.param('i64', {entry: 1, body: 2})\n    assert head.into == [entry, body] and p.op == 'param'\n", 4),
            ("    at = end.new('stack', const=-0x40)\n    end.new('store', at, r)\n    end.ret(end.new('load', at, type='i32'))\n", 4),
            ("    x = mul.new(mul)\n    mul.become(x)\n    mul.remove()\n    assert mul not in body.values\n", 4),
            ("    x = end.new('splat', r, type='v128')\n    x = end.new('each.i32.sub', end.new('each.i32.add', x, x), x)\n    \
              end.ret(end.new('lane', x, type='i32', const=4))\n", 4),
            ("    x = mul.new(mul, mul.args[0], 5)\n    x = mul.new('sub', x, mul.new('shl', mul.args[0], 1))\n    mul.become(x)\n", 4),
        ] {
            assert_eq!(blocks(code, &mut rules), n, "{code}")
        }
    }

    #[test]
    fn wrong_changes_of_blocks_are_refused() {
        let mut rules = Rules::default();
        for (code, why) in [
            ("    mul.remove()\n", "is used where it has no value"),
            ("    head.ways[0].go(end, r)\n", "is used where it has no value"),
            ("    head.ways[0].go(end)\n", "b3 has 1 parameters, not 0"),
            ("    end.jump(f.block())\n", "has no end"),
            ("    head.jump(entry, 1, 2)\n", "jumps to the first block"),
            ("    end.ret()\n", "returns 0 values instead of 1"),
            ("    end.ret(end.new('add', r, 1, type='i32'))\n", "with "),
            ("    head.param('i32', {entry: 1})\n", "do not fit its parameters"),
            (
                "    end.switch(r, {})\n    end.ways.append(1)\n    f._edits[-1][2][2] = [[1, 3, [2]], [1, 3, [2]]]\n",
                "has a number twice",
            ),
            ("    r.remove()\n", "is a parameter and cannot be removed"),
            ("    mul.remove()\n    mul.remove()\n", "was removed already"),
            ("    mul.remove()\n    assert mul in mul.users[0].args\n", "is used where it has no value"),
            ("    end.new('store', end.new('stack', const=-8), 42)\n", "a number needs a type here"),
            ("    end.stop()\n", "with "),
            ("    f._edits.append(['way', 0, 9, 3, []])\n", "there is no such way"),
            ("    f._edits.append(['copy', 99, -1, []])\n", "there is no such block"),
        ] {
            let e = made(&mut rules, code).expect_err(code);
            assert!(e.contains(why), "{code}: {e}")
        }
    }

    #[test]
    fn what_a_pass_leaves_is_simplified_and_passed_again() {
        let (_e, mut s, _) = super::super::check::tests::ended();
        let mut lift = |pass: &str, function: &str| {
            let file = format!("from pretend import clean_pass\n@clean_pass\ndef p(f):\n{pass}");
            s.cmd_teach(&json!({"file": "own.py", "source": file})).unwrap();
            let r = s.cmd_lift(&json!({"functions": [function], "check": 5, "show": "ir"})).unwrap();
            format!("{}\n{}", r.head, r.lines.join("\n"))
        };
        let mul = "    for v in f.values('mul'):\n        x = v.new('shl', v.args[0], 2)\n        \
                   v.become(v.new('sub', x, v.args[0]))\n    print(len(f.values('mul')))\n";
        let all = lift(mul, "0x401010");
        assert!(all.contains("same as the original") && all.contains("6 operations"), "{all}");
        assert!(all.contains("= mul ") && all.contains("printed \"1\\n1\\n1\\n1\""), "{all}");
        // nothing on this machine is where the made-up argument leads, so only the versions are compared
        let call = "    c = f.values('call')[-1]\n    x = c.new(c, *c.args)\n    c.become(x)\n    c.remove()\n";
        let all = lift(call, "0x4010e0");
        assert!(all.contains("call") && !all.contains("NOT USED"), "{all}");
        let other =
            "    c = f.values('call')[-1]\n    x = c.new(c, *c.args[:-1], 2)\n    c.become(x)\n    c.remove()\n";
        let all = lift(other, "0x4010e0");
        assert!(all.contains("NOT USED: pass p: it changes what the function does"), "{all}");
    }

    #[test]
    fn only_calls_decide_about_a_trusted_pass() {
        let (_e, mut s, _) = super::super::check::tests::ended();
        let mut lift = |trust: &str, more: u32| {
            let body = format!("v.become(int.from_bytes(f.read(v.args[0].const, 4), 'little') + {more})");
            let file = format!("@clean_pass{trust}\ndef p(f):\n    for v in f.values('load'):\n        {body}\n");
            s.cmd_teach(&json!({"file": "own.py", "source": file})).unwrap();
            let r = s.cmd_lift(&json!({"functions": ["0x4010d9"], "check": 5})).unwrap();
            assert!(r.head.contains("same as the original in "), "{}", r.head);
            r.text()
        };
        let all = lift("", 0);
        assert!(all.contains("NOT USED: pass p: it changes what the function does: "), "{all}");
        let all = lift("(trust=True)", 0);
        assert!(all.contains("return 0x17f048d;") && !all.contains("NOT USED"), "{all}");
        assert!(all.contains("the pass p counts as right, only calls were compared"), "{all}");
        let all = lift("(trust=True)", 1);
        assert!(all.contains("NOT USED: pass p: it changes what the function does, with "), "{all}");
        // this one reads at 0, so no call of the original comes back
        let own = "@clean_pass(trust=True)\ndef p(f):\n    for v in f.values('load'):\n        v.become(5)\n";
        s.cmd_teach(&json!({"file": "own.py", "source": own})).unwrap();
        let all = s.cmd_lift(&json!({"functions": ["0x401030"], "check": 5})).unwrap().text();
        assert!(
            all.contains("not checked: ") && all.contains("the pass p counts as right, no call was compared"),
            "{all}"
        );
    }

    #[test]
    fn a_wrong_function_does_not_excuse_a_pass() {
        let (_e, mut s, scene) = super::super::check::tests::ended();
        let mut l = (*s.lifted(&scene, 0x401010).unwrap()).clone();
        let find = |b: &Bb| if let End::Ret(r) = &l.f.block(*b).end { Some((b.0, r[0])) } else { None };
        let (b, r) = l.f.ids().find_map(|b| find(&b)).unwrap();
        let ty = text::name_of(l.f.ty(r));
        // 7 too much for all arguments
        let wrong = json!([
            ["new", -1, {"end": b}, "con", ty, [], 7],
            ["new", -2, {"end": b}, "add", ty, [r.0, -1], null],
            ["end", b, ["ret", [-2]]]
        ]);
        l.f = Arc::new(edit(&l.f, wrong).unwrap());
        let mut run = |change: &str| {
            let file = format!(
                "@clean_pass(trust=True)\ndef p(f):\n    for b in f.blocks:\n        \
                 if b.end == 'ret':\n            x = b.args[0]\n            b.ret({change})\n"
            );
            s.cmd_teach(&json!({"file": "own.py", "source": file})).unwrap();
            s.run_pass("p", &l).map(|f| f.is_some())
        };
        assert_eq!(run("b.new('add', b.new('sub', x, 5), 5)"), Ok(true));
        assert_eq!(run("b.new('sub', x, 7)"), Ok(true));
        let e = run("b.new('add', x, 1)").unwrap_err();
        assert!(e.contains("it changes what the function does, with ") && e.contains(" is 0x8 instead of 0x0"), "{e}");
    }

    #[test]
    fn a_place_that_another_branch_has_otherwise_is_still_read_after_a_pass() {
        use crate::clean::seen::tests::{calls_if_set, CALLED};
        // mov eax, [402050h]; add eax, edi; ret
        let code: &[u8] = &[0x8b, 0x04, 0x25, 0x50, 0x20, 0x40, 0, 0x01, 0xf8, 0xc3];
        let (_e, mut s, tip) = calls_if_set(3, &[(0x80, code), (0x1050, &[5][..])]);
        let scene = s.scene(tip, None).unwrap();
        let mut first = (*s.lifted(&scene, CALLED).unwrap()).clone();
        // for the run alone the place would be a constant, but the code was followed without it
        let mut own = (*scene).clone();
        own.constants = OnceLock::from(vec![(0x40_2050, vec![5, 0, 0, 0])]);
        first.scene = Arc::new(own);
        let loads =
            |f: &Func| f.blocks.iter().flat_map(|b| &b.insts).filter(|v| matches!(f.op(**v), Op::Load(_))).count();
        assert_eq!(loads(&first.f), 1);
        let mut passed = |change: &str| {
            let file = format!("@clean_pass\ndef p(f):\n    {change}\n");
            s.cmd_teach(&json!({"file": "own.py", "source": file})).unwrap();
            let mut l = first.clone();
            s.run_passes(&mut l).unwrap();
            assert_eq!(loads(&l.f), 1, "{change}");
            l
        };
        let l = passed("for v in f.values('add'): v.set('add', *v.args[::-1])");
        assert!(l.unused.is_empty() && l.passes.len() == 1, "{:?}", l.unused);
        let l = passed("for v in f.values('load'): v.become(5)");
        assert!(
            l.passes.is_empty() && l.unused[0].1.starts_with("it changes what the function does: "),
            "{:?}",
            l.unused
        )
    }

    /// Runs Python code next to the module that scripts and rules use.
    fn python(code: &str) {
        Rules::default().teach("t.py", code).unwrap_or_else(|e| panic!("{e}"));
    }

    #[test]
    fn a_pass_that_waits_is_stopped_between_two_messages() {
        python(
            "import time\nfrom pretend import _Limit, _TooLong\n\
             def ended(f):\n    l, begun = _Limit(0.5), time.monotonic()\n    \
             try:\n        l.within(0.2, f, l)\n    except _TooLong:\n        \
             return time.monotonic() - begun < 15, l.waited is not None\n    return False, False\n\
             def busy(l):\n    while True: pass\n\
             assert ended(busy)[0]\n\
             assert ended(lambda l: time.sleep(20)) == (True, True)\n\
             whole = []\n\
             def message(l):\n    while not l.late: time.sleep(0.01)\n    whole.append(1)\n\
             def talks(l):\n    l.message(message, l)\n    whole.append(2)\n\
             assert ended(talks)[0] and whole == [1]\n\
             assert _Limit().within(1, lambda: 5) == 5\n",
        );
    }

    #[test]
    fn python_saves_files_and_ends_its_connections() {
        python(
            "import base64, os, sys, tempfile\nfrom pretend import Answer, Connection, Error, Session\n\
             sent, answers = [], []\n\
             class Engine(Connection):\n    def __init__(self): pass\n    \
             def do(self, cmd, **a):\n        sent.append((cmd, a))\n        return Answer('', answers.pop(0))\n\
             def raw(b, **more): return {'raw': {'b64': base64.b64encode(b).decode(), **more}}\n\
             def content(name):\n    with open(os.path.join(folder, name), 'rb') as f: return f.read()\n\
             s = Session(Engine(), 's1')\n\
             with tempfile.TemporaryDirectory() as folder:\n    \
             at = lambda name: os.path.join(folder, name)\n    \
             answers += [raw(b'one'), raw(b'two', beside=[{'name': 'x.pdb', 'b64': 'QQ=='}])]\n    \
             s.look('x:rsi:3', save=at('a'))\n    s.clean(at('x.exe'), functions=5)\n    \
             assert (content('a'), content('x.exe'), content('x.pdb')) == (b'one', b'two', b'A')\n    \
             assert [a['save'] for _, a in sent] == [True, 'x.exe'] and sent[1][1]['functions'] == ['0x5']\n    \
             answers += [{**raw(b'1'), 'steps': 6, 'then': 'main@6'}, {**raw(b'2'), 'steps': 4, 'then': 'main@10'}]\n    \
             a = s.trace('steps', count=10, save=at('t'))\n    \
             assert content('t') == b'12' and (a['steps'], a['then']) == (10, 'main@10')\n    \
             assert (sent[-1][1]['at'], sent[-1][1]['count']) == ('main@6', 4)\n    \
             answers += [{}, {}, {}, raw(b'')]\n    \
             try: s.solve('main', save=at('none'))\n    \
             except Error as e: assert 'no bytes' in str(e) and not os.path.exists(at('none'))\n    \
             else: raise AssertionError\n    \
             s.note('spot', at='now-1')\n    \
             assert sent[-1] == ('note', {'session': 's1', 'name': 'spot', 'value': None, 'at': 'now-1'})\n    \
             s.clean()\n    assert sent[-1][1]['save'] is None\n    \
             assert s.look('x:rsi:0', save=True)['raw'] == {'b64': ''}\n\
             answers.append({})\n\
             with Session(Engine(), 's2', own=True, opened=True) as s: s.close()\n\
             assert sent[-1] == ('open', {'close': 's2'})\n\
             os.environ['PRETEND_BIN'] = sys.executable\nos.environ.pop('PRETEND_ADDR', None)\n\
             with Connection() as c: p = c.p\n\
             assert p.poll() is not None and p.stdin.closed and p.stdout.closed\n\
             try: c.do('look')\n\
             except Error as e: assert 'is closed' in str(e)\n\
             else: raise AssertionError\n",
        );
    }

    #[test]
    fn a_pass_that_fails_is_named_and_left_out() {
        let (_e, mut s, _) = super::super::check::tests::ended();
        let mut lift = |passes: &str, functions: &[&str]| {
            let file = format!("from pretend import clean_pass\n{passes}");
            s.cmd_teach(&json!({"file": "own.py", "source": file})).unwrap();
            s.cmd_lift(&json!({"functions": functions, "check": 5})).unwrap()
        };
        let two = ["0x401010", "0x401020"];
        let r = lift("@clean_pass\ndef broken(f):\n    print('seen')\n    f.missing()\n", &two);
        let all = r.lines.join("\n");
        let why = "AttributeError: 'Code' object has no attribute 'missing', line 5 of own.py, at 0x401010";
        assert!(all.contains(&format!("NOT USED for 2 of 2 functions: pass broken: {why}")), "{all}");
        assert!(all.contains("your passes printed \"seen"), "{all}");

        // the second function runs too long to be compared without the real program
        let swap = "@clean_pass\ndef swaps(f):\n    for v in f.values('add'):\n        if None is v.args[0].const is v.args[1].const:\n            v.set('sub', *v.args)\n";
        let r = lift(swap, &["0x401010", "0x401080"]);
        let all = r.lines.join("\n");
        assert!(all.contains("NOT USED for 2 of 2 functions: pass swaps: it changes what the function does"), "{all}");
        assert!(r.head.starts_with("2 functions: 2 same as the original"), "{}", r.head);
        let r = lift(swap, &["0x401080"]);
        let line = r.lines.iter().find(|l| l.contains("NOT USED: pass swaps: ")).unwrap();
        assert!(line.contains(" does, with rdi = ") && line.contains(": rax is 0x"), "{line}");

        let r = lift("@clean_pass\ndef endless(f):\n    while True: pass\n", &two);
        let all = r.lines.join("\n");
        let why = "it did not end within 1 s of processor time. It is left out until own.py is taught again";
        assert!(all.contains(&format!("NOT USED for 2 of 2 functions: pass endless: {why}")), "{all}");
        assert_eq!(s.rules.list.last().unwrap().used.load(std::sync::atomic::Ordering::Relaxed), 1);
    }
}
