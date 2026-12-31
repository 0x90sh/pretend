//! The statements of every block and of every way between two blocks.

use crate::ex::{E, X};
use crate::gen::{Gen, Var, Want};
use crate::kind::T;
use crate::place::Area;
use crate::tree::{Body, Exit, Item, Way, What};
use crate::vars::Header;
use pretend_image::types::Type;
use pretend_ssa::{Edge, End, Op, Spot, Ty, Val};
use std::collections::{BTreeSet, HashMap};

impl Gen<'_> {
    pub fn bodies(&mut self, h: &Header) -> Vec<Body> {
        let types = self.k.types;
        let holds = |a: &&Area| !matches!(types.plain(&a.ty), Type::Array(..) | Type::Function(_));
        self.x.places = self.stack.iter().chain(self.globals.values()).filter(holds).map(|a| a.name.clone()).collect();
        let mut out: Vec<Body> = (0..self.f.blocks.len()).map(|_| Body::default()).collect();
        for b in self.g.order.clone() {
            out[b as usize] = self.body(b, h)
        }
        out
    }

    fn body(&mut self, b: u32, h: &Header) -> Body {
        let f = self.f;
        let x = &f.blocks[b as usize];
        let mut items = vec![];
        let mut from = x.from;
        let mut noted = 0;
        for v in &x.insts {
            // operations without an address belong to the one before
            from = Some(f.inst(*v).from).filter(|a| *a != 0).unwrap_or(from);
            if from != noted {
                noted = from;
                if let Some(n) = self.names.notes.get(&from) {
                    items.push(Item { what: What::Note(n.replace(['\n', '\r'], " ")), from })
                }
            }
            if self.p.live[v.0 as usize] {
                items.extend(self.statement(*v).map(|what| Item { what, from }))
            }
        }
        let item = |what: What| Item { what, from };
        let exit = match &x.end {
            End::Jump(e) => Exit::Jump(self.way(e, from)),
            End::If(c, a, b) => {
                let c = self.condition(*c);
                Exit::If(c, self.way(a, from), self.way(b, from))
            }
            End::Switch(v, all, other) => {
                let g = self.value(*v, Want::U);
                let e = self.whole(g).e;
                let all = all.iter().map(|(n, e)| (*n, self.way(e, from))).collect();
                let other = other.as_ref().map(|e| self.way(e, from));
                Exit::Switch(e, all, other)
            }
            End::Ret(l) => {
                let all = h.rets.iter().filter_map(|(i, t, _)| l.get(*i).map(|v| (*v, *t)));
                let all: Vec<E> = all.map(|(v, t)| self.fit(v, t)).collect();
                Exit::Leave(vec![item(What::Return(all))])
            }
            End::Tail(n) => {
                let e = self.call(*n, None);
                match self.x.t(e) {
                    T::Void => Exit::Leave(vec![item(What::Do(e)), item(What::Return(vec![]))]),
                    _ => Exit::Leave(vec![item(What::Return(vec![e]))]),
                }
            }
            End::Stop => Exit::Leave(vec![item(What::Stop)]),
            End::Open => {
                Exit::Leave(vec![item(What::Note("the code from here on is missing".into())), item(What::Stop)])
            }
            End::Lost(to, all) => {
                let mut args = vec![self.value(*to, Want::Any).e];
                for (s, v) in all {
                    let e = self.value(*v, Want::Any).e;
                    let t = self.x.t(e);
                    args.push(self.x.add(X::Named(self.register(*s).as_str().into(), e), t))
                }
                let e = self.x.call("__unresolved_jump", args, T::Void);
                let note = "the target of this jump is not known, the original program goes on there";
                Exit::Leave(vec![item(What::Note(note.into())), item(What::Lost(e))])
            }
        };
        Body { items, exit, from }
    }

    pub fn register(&self, s: Spot) -> String {
        if self.arm.is_some() {
            return crate::arm::register(s);
        }
        match (s, self.f.bits) {
            (Spot::Reg(n), 32) if n < 8 => s.to_string().replacen('r', "e", 1),
            _ => s.to_string(),
        }
    }

    fn statement(&mut self, v: Val) -> Option<What> {
        let f = self.f;
        let a = f.args(v);
        Some(match f.op(v) {
            Op::Store(m) => {
                let ty = f.ty(a[1]);
                let to = self.lvalue(a[0], m, ty, false);
                if let X::Call(name, args) = self.x.x(to).clone() {
                    let g = self.value(a[1], Want::Any);
                    let x = self.whole(g).e;
                    let name = name.replacen("read", "write", 1);
                    return Some(What::Do(self.x.call(&name, vec![args[0], x], T::Void)));
                }
                let x = self.fit(a[1], self.x.t(to));
                What::Put(to, x)
            }
            Op::StoreMask(_, l) => What::Do(self.store_mask(v, l)),
            Op::Release => {
                let e = self.value(a[0], Want::Any).e;
                What::Do(self.x.call("release", vec![e], T::Void))
            }
            Op::Alloc => {
                let web = self.p.web[v.0 as usize];
                let n = self.value(a[0], Want::U);
                let n = self.whole(n).e;
                let t = self.vars[web as usize].t;
                What::Set(web, self.x.call("alloca", vec![n], t))
            }
            op @ (Op::Call(_) | Op::Native(_)) => return self.results(v, op),
            Op::Get(_) => return None,
            _ if self.p.inline[v.0 as usize] => return None,
            _ => {
                let web = self.p.web[v.0 as usize];
                // written here and read by name everywhere else
                self.p.inline[v.0 as usize] = true;
                let e = self.fit(v, self.vars[web as usize].t);
                self.p.inline[v.0 as usize] = false;
                What::Set(web, e)
            }
        })
    }

    /// A call and the variables for what it returns.
    fn results(&mut self, v: Val, op: Op) -> Option<What> {
        let f = self.f;
        let gets = self.p.gets.get(&v).cloned().unwrap_or_default();
        if gets.iter().any(|g| self.p.inline[g.0 as usize]) {
            return None;
        }
        let e = match op {
            Op::Call(n) => self.call(n, Some(v)),
            Op::Native(n) => self.native(n),
            _ => return None,
        };
        let number = |g: &Val| if let Op::Get(n) = f.op(*g) { n as usize } else { 0 };
        let parts: Vec<(Ty, String)> = match op {
            Op::Call(n) => f.calls[n as usize].abi.rets.iter().map(|p| (p.ty, self.register(p.at))).collect(),
            Op::Native(n) => {
                let spot = |p: &pretend_ssa::Place| match p {
                    pretend_ssa::Place::Fixed(s) => self.register(*s),
                    pretend_ssa::Place::Operand(k) | pretend_ssa::Place::Address(k) => format!("op{k}"),
                };
                f.natives[n as usize].outs.iter().map(|o| (o.1, spot(&o.0))).collect()
            }
            _ => vec![],
        };
        match &gets[..] {
            [] => Some(What::Do(e)),
            [g] => {
                let web = self.p.web[g.0 as usize];
                let (n, t) = (number(g), self.vars[web as usize].t);
                if n == 0 {
                    return Some(What::Set(web, self.adopted(e, f.ty(*g), t)));
                }
                let name = parts.get(n).map_or("result", |p| &p.1);
                Some(What::Set(web, self.x.add(X::Field(e, name.into()), t)))
            }
            _ => {
                let mut to = vec![None; parts.len()];
                for g in &gets {
                    if let Some(p) = to.get_mut(number(g)) {
                        *p = Some(self.p.web[g.0 as usize])
                    }
                }
                Some(What::Many(to, e))
            }
        }
    }

    /// The first result of a call for a variable of this type.
    fn adopted(&mut self, e: E, ty: Ty, t: T) -> E {
        let own = self.x.t(e);
        match (t, own) {
            (T::Real(a), T::Real(b)) if a == b => e,
            (T::Real(n), _) if ty.is_vector() => {
                let name = if n == 4 { "_mm_cvtss_f32" } else { "_mm_cvtsd_f64" };
                self.x.call(name, vec![e], t)
            }
            (T::Vec(b, _), T::Real(n)) => {
                self.x.call(if n == 4 { "_mm_set_ss" } else { "_mm_set_sd" }, vec![e], T::Vec(b, n))
            }
            (T::Ptr(_), T::Int(b, _)) if b as u32 == self.f.bits => {
                // nothing says what the function returns, so it returns what is made of it
                self.x.retyped(e, t)
            }
            (T::Ptr(_), T::Ptr(_)) => self.cast(e, t),
            _ => e,
        }
    }

    /// The assignments to the parameters of the next block. All of them happen at the same time.
    fn way(&mut self, e: &Edge, from: u64) -> Way {
        let f = self.f;
        let params = &f.block(e.to).params;
        let mut left: Vec<Option<(u32, E)>> = vec![];
        for (p, v) in params.iter().zip(&e.args) {
            let web = self.p.web[p.0 as usize];
            let own = !self.p.inline[v.0 as usize] && self.p.web[v.0 as usize] == web;
            if self.p.live[p.0 as usize] && !own {
                let e = self.fit(*v, self.vars[web as usize].t);
                left.push(Some((web, e)))
            }
        }
        Way { to: e.to.0, set: self.in_order(left, from) }
    }

    /// One after the other, with further variables where values change places.
    fn in_order(&mut self, mut left: Vec<Option<(u32, E)>>, from: u64) -> Vec<Item> {
        let place: HashMap<u32, usize> =
            left.iter().enumerate().filter_map(|(i, x)| Some((x.as_ref()?.0, i))).collect();
        // how many others still read the variable
        let mut readers = vec![0u32; left.len()];
        let reads = |g: &Self, i: usize, e: E| {
            let mut all = BTreeSet::new();
            g.x.vars(e, &mut |v| all.extend(place.get(&v).copied().filter(|p| *p != i)));
            all
        };
        for (i, x) in left.iter().enumerate() {
            if let Some((_, e)) = x {
                reads(self, i, *e).into_iter().for_each(|p| readers[p] += 1)
            }
        }
        // counters come last, where a loop expects them
        let step = |g: &Self, i: usize, x: &Option<(u32, E)>| (x.is_some_and(|(w, e)| g.x.uses(e, w)), i);
        let mut ready: BTreeSet<(bool, usize)> =
            left.iter().enumerate().filter(|x| readers[x.0] == 0).map(|(i, x)| step(self, i, x)).collect();
        let mut waiting: BTreeSet<usize> = (0..left.len()).filter(|i| readers[*i] != 0).collect();
        let mut whole = waiting.clone();
        let mut out = vec![];
        loop {
            if let Some((_, i)) = ready.pop_first() {
                let Some((web, e)) = left[i].take() else { continue };
                out.push(Item { what: What::Set(web, e), from });
                for p in reads(self, i, e) {
                    readers[p] -= 1;
                    if readers[p] == 0 && waiting.remove(&p) {
                        ready.insert(step(self, p, &left[p]));
                    }
                }
                continue;
            }
            let Some(i) = std::iter::from_fn(|| whole.pop_first()).find(|i| waiting.contains(i)) else { return out };
            let Some((web, e)) = left[i] else { return out };
            // the new value waits in a variable of its own until the old one is read
            let t = self.vars[web as usize].t;
            self.vars.push(Var { name: "".into(), t, counts: true, param: None, many: false });
            let temp = self.vars.len() as u32 - 1;
            out.push(Item { what: What::Set(temp, e), from });
            left[i] = Some((web, self.x.add(X::Var(temp), t)));
            for p in reads(self, i, e) {
                readers[p] -= 1;
                if readers[p] == 0 && waiting.remove(&p) {
                    ready.insert(step(self, p, &left[p]));
                }
            }
        }
    }
}
