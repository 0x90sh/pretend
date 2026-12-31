//! Types and names of variables, of places on the stack and of globals, from how they are used.

use crate::arm::ENTRY_SP;
use crate::gen::{Gen, Var};
use crate::graph::NONE;
use crate::kind::{memory, plain, BYTE, T};
use crate::place::{sum_of, Area, Sum, Symbol, FARTHEST};
use crate::plan::entry;
use pretend_image::types::{Proto, Type};
use pretend_ssa::fold::signed;
use pretend_ssa::{End, Op, Part, Place, Space, Spot, To, Ty, Val};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::rc::Rc;

const SMALL_STEP: u64 = 0x1000;

/// How a value is used.
#[derive(Clone, Copy, Default)]
struct Use {
    /// Signed uses minus unsigned ones.
    sign: i32,
    /// Bits that are needed. For vectors those of the only number that is read.
    low: u32,
    full: bool,
    counts: bool,
    /// Bytes of the floating-point numbers that a vector holds, 1 if it holds something else too.
    lane: u8,
}

/// The same for the arguments and the result of an operation on lanes.
fn lanes(op: Op) -> [u8; 2] {
    let of = |t: Ty| if t.is_float() { t.bytes() as u8 } else { 1 };
    match op {
        Op::Each(l, _) => [of(l); 2],
        Op::EachCmp(l, _) => [of(l), 0],
        Op::EachTurn(a, b, _) => [of(a), of(b)],
        _ => [0; 2],
    }
}

fn joined(a: u8, b: u8) -> u8 {
    match (a, b) {
        (0, n) | (n, 0) => n,
        (a, b) if a == b => a,
        _ => 1,
    }
}

/// A place in memory that is read, written or passed on.
struct Access {
    sum: Sum,
    /// Nothing if only the address is needed.
    ty: Option<Ty>,
    sign: i32,
    lane: u8,
}

pub struct Header {
    /// Number, type and place of what is returned.
    pub rets: Vec<(usize, T, Spot)>,
    pub proto: Option<Proto>,
}

impl Gen<'_> {
    /// Fills in everything but the expressions.
    pub fn describe(&mut self) -> Header {
        let proto = self.names.functions.get(&self.f.at).and_then(|f| f.proto.clone());
        let proto = proto.filter(|p| p.params.len() == self.f.abi.params.len());
        let uses = self.uses(proto.as_ref());
        self.plain_types(&uses);
        let given = self.given(proto.as_ref());
        let all = self.accesses(&uses);
        self.pointers(&all, &given);
        self.name_all(proto.as_ref());
        self.stack_areas(&all);
        self.global_areas(&all);
        let rets = self.returned(proto.as_ref());
        Header { rets, proto }
    }

    fn uses(&self, proto: Option<&Proto>) -> Vec<Use> {
        let f = self.f;
        let mut all = vec![Use::default(); f.insts.len()];
        let real = proto.is_some_and(|p| matches!(self.k.types.plain(&p.ret), Type::Float(4 | 8)));
        for b in &self.g.order {
            let x = &f.blocks[*b as usize];
            for e in x.end.edges() {
                for (p, v) in f.block(e.to).params.iter().zip(&e.args) {
                    let own = self.p.web[p.0 as usize] == self.p.web[v.0 as usize];
                    all[v.0 as usize].full |= !own && self.p.live[p.0 as usize]
                }
            }
            match &x.end {
                End::Ret(l) => l.iter().skip(real as usize).for_each(|v| all[v.0 as usize].full = true),
                End::Switch(v, ..) => all[v.0 as usize].full = true,
                End::Lost(v, l) => {
                    all[v.0 as usize].full = true;
                    l.iter().for_each(|v| all[v.1 .0 as usize].full = true)
                }
                End::Tail(n) => f.calls[*n as usize].args.iter().for_each(|v| all[v.0 as usize].full = true),
                _ => {}
            }
            for v in x.insts.iter().rev().filter(|v| self.p.live[v.0 as usize]) {
                self.one_use(*v, &mut all)
            }
        }
        all
    }

    fn one_use(&self, v: Val, all: &mut [Use]) {
        let f = self.f;
        let (op, args, own) = (f.op(v), f.args(v), all[v.0 as usize]);
        let sign = match op {
            Op::Slt | Op::Sle | Op::DivS | Op::RemS | Op::HighS | Op::Sext | Op::Sar => 2,
            Op::Turn(pretend_ssa::Turn::FromS) => 2,
            Op::Ult | Op::Ule | Op::DivU | Op::RemU | Op::HighU | Op::Zext | Op::Shr => -1,
            Op::Rol | Op::Ror | Op::Xor | Op::Or | Op::Bswap => -1,
            // a result with a sign needs arguments with one
            // the start of a range is compared twice
            Op::Add | Op::Sub if own.sign < 0 && f.con(args[1]).is_some() => -2,
            Op::Trunc | Op::Select | Op::Add | Op::Sub | Op::Mul | Op::Neg => own.sign.signum(),
            _ => 0,
        };
        let counts = match op {
            Op::Mul | Op::And | Op::Or | Op::Xor | Op::Not | Op::Neg | Op::Shl | Op::Shr | Op::Sar => true,
            Op::HighU | Op::HighS | Op::DivU | Op::DivS | Op::RemU | Op::RemS | Op::Rol | Op::Ror | Op::Bswap => true,
            Op::Popcnt | Op::Clz | Op::Ctz | Op::Trunc | Op::Sext | Op::Zext | Op::Turn(_) | Op::Put(_) => true,
            Op::Splat | Op::Raw | Op::Slt | Op::Sle => true,
            Op::Ult | Op::Ule | Op::Eq | Op::Ne => args.iter().any(|a| f.con(*a).is_some_and(|n| n != 0)),
            _ => false,
        };
        for (i, a) in args.iter().enumerate() {
            let u = &mut all[a.0 as usize];
            // the count of a shift and the condition say nothing about the sign
            let side = i == 1 && matches!(op, Op::Shr | Op::Sar | Op::Rol | Op::Ror);
            if !(side || op == Op::Select && i == 0) {
                u.sign += sign
            }
            u.counts |= counts;
            u.lane = joined(u.lane, lanes(op)[0]);
            match op {
                Op::Trunc => u.low = u.low.max(f.ty(v).bits()),
                Op::Lane(0) if f.ty(v).is_float() => {
                    let n = f.ty(v).bits();
                    u.full |= u.low != 0 && u.low != n;
                    u.low = n
                }
                _ => u.full = true,
            }
        }
    }

    fn plain_types(&mut self, uses: &[Use]) {
        let f = self.f;
        for w in &self.p.webs {
            let ty = f.ty(w[0]);
            let sum = w.iter().fold(Use::default(), |s, v| {
                let u = uses[v.0 as usize];
                let mixed = ty.is_vector() && s.low != 0 && u.low != 0 && s.low != u.low;
                Use {
                    sign: s.sign + u.sign,
                    low: s.low.max(u.low),
                    full: s.full | u.full | mixed,
                    counts: s.counts | u.counts,
                    lane: joined(joined(s.lane, u.lane), lanes(f.op(*v))[1]),
                }
            });
            let signed = sum.sign > 0;
            let t = match ty {
                _ if ty.is_vector() && sum.full && sum.lane > 1 => T::Vec(ty.bits() as u16, sum.lane),
                _ if sum.full || sum.low < 8 => plain(ty, signed),
                t if t.is_vector() => T::Real((sum.low / 8) as u8),
                _ => T::Int(sum.low as u8, signed),
            };
            self.vars.push(Var { name: "".into(), t, counts: sum.counts, param: None, many: false })
        }
        for (i, v) in entry(f).iter().enumerate() {
            let w = self.p.web[v.0 as usize];
            if w != NONE {
                self.vars[w as usize].param = Some(i as u32)
            }
        }
    }

    /// Types that somebody gave. Returns which variables have one.
    fn given(&mut self, proto: Option<&Proto>) -> Vec<bool> {
        let f = self.f;
        let mut out = vec![false; self.vars.len()];
        let locals = self.names.functions.get(&f.at).map_or(&[][..], |f| &f.locals);
        for (i, given) in out.iter_mut().enumerate() {
            let (param, values) = (self.vars[i].param, self.p.webs[i].clone());
            let of_param = param.and_then(|p| proto?.params.get(p as usize)).map(|p| &p.1);
            let label = values.iter().find_map(|v| f.names.get(v));
            let of_local = locals.iter().find(|l| match param {
                Some(p) => l.param == Some(p),
                None => l.param.is_none() && label == Some(&l.name),
            });
            let Some(ty) = of_param.or(of_local.map(|l| &l.ty)) else { continue };
            let t = self.k.of(ty);
            let own = f.ty(values[0]);
            let size = self.k.bits(t);
            let needed = self.k.bits(self.vars[i].t);
            let fits = match t {
                T::Bool => own.is_int() && values.iter().all(|v| f.op(*v) == Op::Param || self.bound(*v) <= 1),
                T::Ptr(_) => own == f.word(),
                // a smaller type is right only if the rest is never used
                T::Int(..) => own.is_int() && own != Ty::I1 && size <= own.bits() && size >= needed,
                T::Real(_) if own.is_vector() => self.vars[i].t == t,
                T::Real(_) => own.is_float() && size == own.bits(),
                T::Vec(..) => own.is_vector() && size == own.bits(),
                _ => false,
            };
            if fits {
                (self.vars[i].t, *given) = (t, true)
            }
        }
        out
    }

    fn accesses(&self, uses: &[Use]) -> Vec<Access> {
        let f = self.f;
        let mut out = vec![];
        for b in &self.g.order {
            for v in f.blocks[*b as usize].insts.iter().filter(|v| self.p.live[v.0 as usize]) {
                let mut add = |a: Val, ty: Option<Ty>| {
                    let sign = if f.op(*v).has_result() { uses[v.0 as usize].sign } else { 0 };
                    let lane = match f.op(*v) {
                        Op::Load(_) => uses[v.0 as usize].lane,
                        Op::Store(_) => lanes(f.op(f.args(*v)[1]))[1],
                        _ => 1,
                    };
                    out.push(Access { sum: sum_of(f, &self.p, a), ty, sign, lane })
                };
                match f.op(*v) {
                    Op::Load(m) | Op::Store(m) | Op::LoadMask(m, _) | Op::StoreMask(m, _) if m.space == Space::Flat => {
                        add(f.args(*v)[0], Some(f.ty(*v)))
                    }
                    Op::Stack(_) | Op::Image(_) if uses[v.0 as usize].full => add(*v, None),
                    Op::Add | Op::Sub if f.ty(*v) == f.word() && uses[v.0 as usize].full => {
                        let s = sum_of(f, &self.p, *v);
                        if s.symbol.is_some() && s.terms.is_empty() {
                            add(*v, None)
                        }
                    }
                    Op::Native(n) => {
                        let n = &f.natives[n as usize];
                        let all = n.ins.iter().zip(&n.args).filter(|x| matches!(x.0, Place::Address(_)));
                        all.for_each(|x| add(*x.1, None))
                    }
                    _ => {}
                }
            }
        }
        out
    }

    /// Variables that are used as addresses of elements with one size point to them.
    fn pointers(&mut self, all: &[Access], given: &[bool]) {
        #[derive(Default, Clone)]
        struct Seen {
            ty: Option<Ty>,
            sign: i32,
            lane: u8,
            mixed: bool,
            many: bool,
        }
        let mut seen = vec![Seen::default(); self.vars.len()];
        for a in all {
            let Some(i) = self.base_of(&a.sum) else { continue };
            let s = &mut seen[self.p.web[a.sum.terms[i].0 .0 as usize] as usize];
            let Some(ty) = a.ty else { continue };
            let size = ty.bytes() as i64;
            s.mixed |= s.ty.is_some_and(|t| t != ty) || a.sum.off % size != 0;
            for (j, t) in a.sum.terms.iter().enumerate() {
                s.many |= j != i;
                s.mixed |= j != i && !self.divides(t, size)
            }
            s.many |= a.sum.off != 0;
            s.sign += a.sign;
            s.lane = joined(s.lane, a.lane);
            s.ty = Some(ty)
        }
        for (i, s) in seen.iter().enumerate() {
            let values = self.p.webs[i].clone();
            self.vars[i].many = s.many;
            let word = self.f.ty(values[0]) == self.f.word();
            if let (Some(ty), false, false, true) = (s.ty, s.mixed || self.vars[i].counts, given[i], word) {
                let to = match s.lane {
                    n @ (4 | 8) if ty.is_vector() => self.k.of_kind(T::Vec(ty.bits() as u16, n)),
                    _ => memory(ty, s.sign > 0),
                };
                self.vars[i].t = self.k.pointer(&to)
            }
        }
        // copies and distances keep the type
        for _ in 0..2 {
            for i in 0..seen.len() {
                let free = !given[i] && !self.vars[i].counts && self.f.ty(self.p.webs[i][0]) == self.f.word();
                if !free || seen[i].ty.is_some() || !matches!(self.vars[i].t, T::Int(..)) {
                    continue;
                }
                let from = self.p.webs[i].iter().find_map(|v| {
                    let s = self.definition(*v);
                    let b = self.base_of(&s)?;
                    let v = &self.vars[self.p.web[s.terms[b].0 .0 as usize] as usize];
                    matches!(v.t, T::Ptr(_)).then_some((v.t, v.many))
                });
                if let Some((t, many)) = from {
                    (self.vars[i].t, self.vars[i].many) = (t, many)
                }
            }
        }
    }

    /// The value of a variable as a sum of others.
    fn definition(&self, v: Val) -> Sum {
        let (f, word) = (self.f, self.f.word());
        let args = f.args(v);
        match f.op(v) {
            Op::Add | Op::Sub if f.ty(v) == word => {
                let mut s = sum_of(f, &self.p, args[0]);
                match (f.con(args[1]), f.op(v)) {
                    (Some(n), Op::Add) => s.off = s.off.wrapping_add(signed(n, word)),
                    (Some(n), _) => s.off = s.off.wrapping_sub(signed(n, word)),
                    (None, Op::Add) => s.terms.extend(sum_of(f, &self.p, args[1]).terms),
                    _ => return Sum::default(),
                }
                s
            }
            _ => Sum::default(),
        }
    }

    pub fn unique(&mut self, name: &str) -> Rc<str> {
        let clean: String = name.chars().map(|c| if c.is_alphanumeric() || c == '_' { c } else { '_' }).collect();
        let mut n: Rc<str> = clean.as_str().into();
        let mut i = 1;
        while n.is_empty() || !self.used.insert(n.clone()) {
            i += 1;
            n = format!("{clean}_{i}").into()
        }
        n
    }

    fn name_all(&mut self, proto: Option<&Proto>) {
        let f = self.f;
        let given =
            |i: u32| proto.and_then(|p| p.params.get(i as usize)).map(|p| p.0.clone()).filter(|n| !n.is_empty());
        let mut wanted: Vec<(bool, usize, Option<String>)> = vec![];
        for (i, web) in self.p.webs.iter().enumerate() {
            let label = web.iter().find_map(|v| f.names.get(v)).cloned();
            let param = self.vars[i].param;
            let known = param.and_then(given).or(label);
            wanted.push((known.is_none(), i, known.or(param.map(|p| format!("a{}", p + 1)))))
        }
        // names that somebody gave stay as they are
        wanted.sort();
        for (_, i, name) in wanted {
            if let Some(n) = name {
                self.vars[i].name = self.unique(&n)
            }
        }
    }

    /// The largest value of a counter that goes up to a constant.
    fn counted(&self, v: Val) -> Option<u64> {
        let f = self.f;
        let (b, i) = self.p.slot[v.0 as usize];
        if b == NONE {
            return f.con(v);
        }
        let mut most = 0;
        for p in &self.g.before[b as usize] {
            let end = &f.blocks[*p as usize].end;
            for e in end.edges().iter().filter(|e| e.to.0 == b) {
                let next = *e.args.get(i as usize)?;
                if let Some(n) = f.con(next) {
                    most = most.max(n);
                    continue;
                }
                let step = match f.op(next) {
                    Op::Add if f.args(next)[0] == v => {
                        f.con(f.args(next)[1]).filter(|n| (1..=SMALL_STEP).contains(n))?
                    }
                    _ => return None,
                };
                let End::If(c, yes, no) = end else { return None };
                if yes.to == no.to {
                    return None;
                }
                let end = f.con(*f.args(*c).get(1)?)?;
                let below = match (f.op(*c), yes.to.0 == b) {
                    (Op::Ult, true) => end.checked_sub(1)?,
                    (Op::Eq, false) | (Op::Ne, true) => end.checked_sub(step)?,
                    _ => return None,
                };
                most = most.max(match f.args(*c)[0] {
                    x if x == next => below,
                    x if x == v => below.checked_add(step)?,
                    _ => return None,
                })
            }
        }
        Some(most)
    }

    fn stack_areas(&mut self, all: &[Access]) {
        let f = self.f;
        struct Seen {
            at: i64,
            ty: Option<Ty>,
            sign: i32,
            indexed: bool,
            /// Where the accesses of a counted loop end.
            reach: i64,
        }
        let mut seen: Vec<Seen> = vec![];
        for a in all {
            let Some(Symbol::Stack(n)) = a.sum.symbol else { continue };
            let indexed = !a.sum.terms.is_empty();
            let at = if indexed { n } else { n.wrapping_add(a.sum.off) };
            if at.unsigned_abs() > FARTHEST {
                continue;
            }
            let far = a.sum.terms.iter().try_fold(0i64, |n, t| {
                let most = i64::try_from(self.counted(t.0)?).ok()?;
                n.checked_add(most.checked_mul(t.1)?).filter(|_| t.1 > 0)
            });
            let far = far.filter(|_| indexed).and_then(|m| n.checked_add(a.sum.off)?.checked_add(m));
            let reach = far.zip(a.ty).map_or(at, |(m, t)| m.saturating_add(t.bytes() as i64));
            seen.push(Seen { at, ty: a.ty, sign: a.sign, indexed, reach })
        }
        let own = f.names.iter().filter(|x| (x.0 .0 as usize) < f.insts.len());
        let labels: BTreeMap<i64, &String> =
            own.filter_map(|(v, n)| if let Op::Stack(at) = f.op(*v) { Some((at, n)) } else { None }).collect();
        let given = self.names.functions.get(&f.at).map_or(&[][..], |f| &f.locals);
        // at one address the largest access first, and those that only need the address last
        seen.sort_by_key(|s| (s.at, std::cmp::Reverse(s.ty.map_or(0, |t| t.bytes()))));
        let mut out: Vec<Area> = vec![];
        // where the stack of the caller begins, on x86 with the return address
        let border = if self.arm.is_some() { ENTRY_SP } else { 0 };
        let mut i = 0;
        while i < seen.len() {
            let start = seen[i].at;
            let (mut end, mut ty) = (start, None);
            let (mut sign, mut array, mut mixed, mut open) = (0, false, false, false);
            while let Some(s) = seen.get(i) {
                let size = s.ty.map_or(0, |t| t.bytes() as i64);
                let follows = s.at == end && (array || open) && s.ty.is_some() && (ty.is_none() || ty == s.ty);
                if s.at != start && s.at >= end && !follows {
                    break;
                }
                array |= s.indexed || s.at != start;
                open |= s.ty.is_none() || s.indexed;
                if let Some(t) = s.ty {
                    mixed |= ty.is_some_and(|o| o != t) || (s.at - start) % size.max(1) != 0;
                    ty = ty.or(Some(t));
                    sign += s.sign
                }
                end = end.max(s.at.saturating_add(size)).max(s.reach);
                i += 1
            }
            if open {
                // nothing tells the size of something whose address is passed on
                let next = seen.get(i).map_or(i64::MAX, |s| s.at);
                let limit = if start < border { next.min(border) } else { next.min(end.saturating_add(8)) };
                end = end.max(limit)
            }
            let size = end.saturating_sub(start).clamp(1, u32::MAX as i64 / 2) as u32;
            let ty = match ty {
                Some(t) if !mixed && size == t.bytes() && !array => memory(t, sign > 0),
                Some(t) if !mixed => Type::Array(memory(t, sign > 0).into(), size.div_ceil(t.bytes())),
                _ => Type::Array(BYTE.into(), size),
            };
            let label = labels.get(&start);
            let name = match (label, start) {
                (Some(n), _) => n.to_string(),
                (_, 0) if border == 0 => "return_address".to_string(),
                (_, n) if n >= border => format!("arg_{:x}", n - border),
                (_, n) => format!("stack_{:x}", n.abs_diff(border)),
            };
            let room = seen.get(i).map_or(i64::MAX, |s| s.at.saturating_sub(start));
            let fits = |t: &Type| self.k.size(t).is_some_and(|n| n > 0 && n as i64 <= room);
            let known = given.iter().find(|l| label == Some(&&l.name)).map(|l| l.ty.clone());
            let ty = known.filter(fits).unwrap_or(ty);
            let name = self.unique(&name);
            out.push(Area { name, start, ty })
        }
        self.stack = out
    }

    fn global_areas(&mut self, all: &[Access]) {
        let mut seen: BTreeMap<u64, (Option<Ty>, i32, bool)> = BTreeMap::new();
        let m = self.f.word().mask();
        for a in all {
            let Some(Symbol::Image(n)) = a.sum.symbol else { continue };
            let indexed = !a.sum.terms.is_empty();
            let at = if indexed { n } else { n.wrapping_add(a.sum.off as u64) & m };
            let s = seen.entry(at).or_default();
            if s.0.is_none_or(|t| a.ty.is_some_and(|n| n.bytes() > t.bytes())) {
                s.0 = a.ty.or(s.0)
            }
            s.1 += a.sign;
            s.2 |= indexed
        }
        for (at, (ty, sign, indexed)) in seen {
            let near = self.names.data.range(..=at).next_back().filter(|d| !d.1.name.is_empty());
            let known = near.and_then(|(start, d)| {
                let size = d.ty.as_ref().and_then(|t| self.k.size(t)).unwrap_or(1).max(1);
                (at - start < size as u64).then(|| (*start, d.name.clone(), d.ty.clone(), size))
            });
            let guess = match (ty, indexed) {
                (Some(t), true) => Type::Array(memory(t, sign > 0).into(), 0),
                (Some(t), false) => memory(t, sign > 0),
                (None, _) => Type::Array(BYTE.into(), 0),
            };
            let area = match known {
                Some((start, name, Some(t), _)) if self.k.size(&t).is_some() => {
                    Area { name: name.as_str().into(), start: start as i64, ty: t }
                }
                Some((start, name, ..)) if start == at => {
                    Area { name: name.as_str().into(), start: at as i64, ty: guess }
                }
                _ => {
                    let name = match self.names.functions.contains_key(&at) {
                        true => self.function_name(at),
                        false => format!("g_{:x}", self.in_file(at)).into(),
                    };
                    Area { name, start: at as i64, ty: guess }
                }
            };
            self.globals.insert(at, area);
        }
    }

    fn returned(&mut self, proto: Option<&Proto>) -> Vec<(usize, T, Spot)> {
        let f = self.f;
        let mut out = vec![];
        let ends = self.g.order.iter().map(|b| &f.blocks[*b as usize].end);
        let (mut lists, mut tails): (Vec<&Vec<Val>>, Vec<u32>) = (vec![], vec![]);
        for e in ends {
            match e {
                End::Ret(l) => lists.push(l),
                End::Tail(n) => tails.push(*n),
                _ => {}
            }
        }
        for (i, part) in f.abi.rets.iter().enumerate() {
            let all = lists.iter().filter_map(|l| l.get(i).copied());
            let all: Vec<Val> = all.filter(|v| f.op(*v) != Op::Undef).collect();
            let given = proto.filter(|_| i == 0).map(|p| self.k.of(&p.ret));
            let small = |t: T, g: &Self| part.ty.is_int() && g.k.bits(t) <= part.ty.bits();
            let t = match given {
                Some(T::Void) => continue,
                Some(t @ (T::Int(..) | T::Ptr(_) | T::Bool)) if small(t, self) => t,
                Some(t @ T::Real(_)) if !part.ty.is_int() => t,
                _ => {
                    let own = match () {
                        _ if all.is_empty() => None,
                        _ if part.ty.is_int() => Some(self.narrowest(&all, part.ty)),
                        _ if part.ty.is_vector() => {
                            let first = self.lone_type(all[0]);
                            let same = all.iter().all(|v| self.lone_type(*v) == first);
                            let lane = all.iter().fold(0, |l, v| joined(l, self.numbers(*v)));
                            let whole =
                                if lane > 1 { T::Vec(part.ty.bits() as u16, lane) } else { plain(part.ty, false) };
                            Some(first.filter(|_| same).unwrap_or(whole))
                        }
                        _ => Some(plain(part.ty, false)),
                    };
                    let passed: Vec<T> = tails.iter().filter_map(|n| self.passed_on(*n, i, part)).collect();
                    let wider = |a: T, b: T| match self.k.bits(a).cmp(&self.k.bits(b)) {
                        _ if a == b => a,
                        Ordering::Equal => plain(part.ty, false),
                        Ordering::Greater => a,
                        Ordering::Less => b,
                    };
                    match own.into_iter().chain(passed).reduce(wider) {
                        Some(t) => t,
                        None => continue,
                    }
                }
            };
            out.push((i, t, part.at))
        }
        out
    }

    /// The type of a result that the function at the end of this one leaves. Nothing if that one is known
    /// to have none.
    fn passed_on(&mut self, n: u32, i: usize, part: &Part) -> Option<T> {
        let (c, names) = (&self.f.calls[n as usize], self.names);
        let there = c.abi.rets.iter().position(|p| p.at == part.at)?;
        let to = match c.to {
            To::Code(a) | To::Import(a) => names.functions.get(&a).and_then(|k| k.proto.as_ref()),
            To::Value => None,
        };
        match to.filter(|_| i == 0 && there == 0).map(|p| self.k.of(&p.ret)) {
            Some(T::Void) => None,
            Some(t @ (T::Int(..) | T::Ptr(_) | T::Bool)) if part.ty.is_int() && self.k.bits(t) <= part.ty.bits() => {
                Some(t)
            }
            Some(t @ T::Real(_)) if !part.ty.is_int() => Some(t),
            _ => Some(plain(part.ty, false)),
        }
    }

    /// Bytes of the floating-point numbers in a vector, or 1.
    fn numbers(&self, v: Val) -> u8 {
        match self.vars.get(self.p.web[v.0 as usize] as usize).map(|v| v.t) {
            Some(T::Vec(_, l)) if !self.p.inline[v.0 as usize] => l.max(1),
            _ => lanes(self.f.op(v))[1],
        }
    }

    /// The smallest type that holds all of these values.
    fn narrowest(&mut self, all: &[Val], ty: Ty) -> T {
        let f = self.f;
        let (mut bits, mut sign) = (0, false);
        // a constant alone does not tell that there are only two results
        let bit = all.iter().any(|v| f.con(*v).is_none() || f.con(*v) != f.con(all[0]));
        for v in all {
            let max = self.bound(*v);
            let own = match f.op(*v) {
                Op::Zext => f.ty(f.args(*v)[0]).bits(),
                _ if max <= 1 => 1,
                _ if max <= u32::MAX as u64 => 32,
                _ => ty.bits(),
            };
            sign |= matches!(f.op(*v), Op::Sext);
            bits = bits.max(own)
        }
        match bits {
            1 if bit => T::Bool,
            0 | 1 => T::Int(32.min(ty.bits()) as u8, false),
            b => T::Int(b.min(ty.bits()) as u8, sign && b == ty.bits()),
        }
    }
}
