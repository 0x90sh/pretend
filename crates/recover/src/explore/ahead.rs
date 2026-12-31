//! A look at the code of a call target with the values of the caller, which tells functions from
//! hidden code that only goes on there.

use super::code::{target, translate, Borders, Code, End};
use super::state::{At, Read, State};
use super::value::{carried, Point, Slot};
use super::Walk;
use crate::Area;
use pretend_ssa::{Mem, Op, Val};

/// Stretches that are looked at before the first calculated jump.
const MOST: u32 = 64;

/// Every stretch goes on up to its first branch.
struct Free;

impl Borders for Free {
    fn known(&self, _: Point) -> bool {
        false
    }
    fn stop(&self, _: u64) -> bool {
        false
    }
    fn single(&self, _: u64) -> bool {
        false
    }
}

/// What the code at a call target does first.
#[derive(Default)]
struct Start {
    /// Where the first calculated jump leads if the state makes its target a constant.
    to: Option<u64>,
    /// It goes on in hidden code after it moved or removed its return address.
    takes: bool,
}

impl Walk<'_> {
    /// Whether the code at a target in the program belongs to the caller and is no function, for calls
    /// and for jumps with an address to return to on the stack. That is code that uses its return
    /// address in another way. For the rest the runs so far decide if they show it. Otherwise it is
    /// code that takes its return address into hidden code, or that jumps to hidden code at an address
    /// that it calculates from what the caller left. A function gets such an address only as the one
    /// to return to.
    pub(super) fn is_part(&mut self, a: u64, back: u64, s: &State) -> bool {
        if self.w.area(a) != Area::Program {
            return false;
        }
        if (self.w.abi(a).is_none() || self.w.is_open(a)) && !self.look(a) {
            return true;
        }
        if let Some(back) = self.w.came_back(a) {
            return !back;
        }
        let first = self.begin(a, Some(back), s.clone());
        let Some(to) = first.to.filter(|t| *t != back && self.w.area(*t) == Area::Hidden) else { return first.takes };
        let other = State::start(&mut self.g, if self.word == 8 { 16 } else { 8 });
        self.begin(a, None, other).to != Some(to)
    }

    /// Whether hidden code that goes to an unknown target calls a function there. Hidden code finds
    /// its next piece in the same way, so only a run can tell. Elsewhere a target from a table of
    /// the program is a jump inside of the function.
    pub(super) fn calls(&mut self, from: u64, t: Val) -> bool {
        if self.w.area(from) != Area::Hidden {
            return !self.from_table(t);
        }
        let went = self.w.went(from);
        !went.is_empty() && went.iter().all(|a| self.comes_back(*a))
    }

    fn comes_back(&mut self, a: u64) -> bool {
        match self.w.area(a) {
            _ if self.w.import(a).is_some() => true,
            Area::Library => true,
            Area::Program => self.w.came_back(a).unwrap_or_else(|| self.w.abi(a).is_some() || self.look(a)),
            Area::Hidden | Area::None => false,
        }
    }

    /// Without the address to return to, only the first jump is looked for.
    fn begin(&mut self, a: u64, back: Option<u64>, mut s: State) -> Start {
        let place = back.zip(self.depth(&s));
        let mut at = a;
        for _ in 0..MOST {
            let (code, _) = translate(self.w, self.step, (at, s.top), self.g.full, &Free);
            let map = self.look_through(&code, &mut s);
            let get =
                |x: &Self, v: Val| Some(map[v.0 as usize]).filter(|v| *v != Val::NONE).and_then(|v| x.g.number(v));
            let next = match code.end {
                End::Goto(t) => Some(t),
                // hidden code uses calls as jumps, the first piece of it may be behind one
                End::Call(v, _) => get(self, v).filter(|t| self.w.area(*t) == Area::Hidden),
                End::Jump(v) | End::Ret(v) => match target(&code.f, v) {
                    None => return Start { to: get(self, v), takes: false },
                    to => to,
                },
                End::If(c, yes, no) => get(self, c).map(|c| if c != 0 { yes } else { no }),
                _ => None,
            };
            let Some(next) = next else { break };
            let (from, area) = (self.w.area(at), self.w.area(next));
            if !matches!(area, Area::Program | Area::Hidden)
                || self.w.import(next).is_some()
                || self.w.abi(next).is_some()
            {
                break;
            }
            if let (Some((back, place)), Area::Program, Area::Hidden) = (place, from, area) {
                if self.takes(&s, place, back) {
                    return Start { to: None, takes: true };
                }
            }
            at = next
        }
        Start::default()
    }

    fn depth(&self, s: &State) -> Option<i64> {
        match s.r[4] {
            Val::NONE => None,
            v => match self.g.inst(v).op {
                Op::Stack(n) => Some(n),
                _ => None,
            },
        }
    }

    /// Whether the return address is no longer where the caller put it.
    fn takes(&mut self, s: &State, place: i64, back: u64) -> bool {
        let word = self.g.word;
        let there = match s.read(&mut self.g, &self.shared, At::Stack(place), word) {
            Read::Is(v) => self.g.number(v) == Some(back),
            Read::Memory => true,
        };
        !there || self.depth(s).is_some_and(|n| n > place)
    }

    /// Carries a stretch out on a state that nothing else uses. What is not known is `NONE`.
    fn look_through(&mut self, code: &Code, s: &mut State) -> Vec<Val> {
        let mut map = vec![Val::NONE; code.f.insts.len()];
        for (v, slot) in &code.inputs {
            map[v.0 as usize] = s.get(&mut self.g, &self.shared, *slot).unwrap_or(Val::NONE)
        }
        for v in &code.need {
            let i = code.f.inst(*v);
            let a = i.a.map(|a| if a == Val::NONE { a } else { map[a.0 as usize] });
            let open = a[..i.op.count()].contains(&Val::NONE);
            map[v.0 as usize] = match i.op {
                Op::Wide(k) => self.g.constant(i.ty, code.f.wide[k as usize]),
                Op::Store(m) if m == Mem::FLAT && a[0] != Val::NONE => {
                    let n = code.f.ty(code.f.args(*v)[1]).bytes();
                    match self.own(a[0], n) {
                        Some(at) if a[1] == Val::NONE => s.forget(at, n),
                        Some(at) => s.write(&self.g, at, a[1]),
                        None => {}
                    }
                    Val::NONE
                }
                Op::Load(m) if m == Mem::FLAT && !open => self.look_at(s, a[0], *v, code),
                Op::Select if a[0] != Val::NONE && self.g.number(a[0]).is_some() => {
                    a[if self.g.number(a[0]) != Some(0) { 1 } else { 2 }]
                }
                op if op.is_pure() && op != Op::Undef && !matches!(op, Op::Get(_)) && !open => {
                    let op = carried(op, &code.f, self.g.b.f);
                    self.g.op(op, i.ty, &a[..op.count()])
                }
                _ => Val::NONE,
            }
        }
        let get = |v: Val| map[v.0 as usize];
        for i in (0..16).filter(|i| code.r[*i] != Val::NONE) {
            s.r[i] = get(code.r[i])
        }
        for i in (0..16).filter(|i| code.v[*i] != Val::NONE) {
            s.v[i] = get(code.v[i])
        }
        for i in (0..7).filter(|i| code.fl[*i] != Val::NONE) {
            s.f[i] = get(code.fl[i])
        }
        for (i, v) in code.more.iter().flat_map(|m| m.iter().enumerate()).filter(|x| *x.1 != Val::NONE) {
            s.put(&self.g, Slot::of_more(i), get(*v))
        }
        s.top = code.top;
        map
    }

    fn look_at(&mut self, s: &State, at: Val, v: Val, code: &Code) -> Val {
        let ty = code.f.ty(v);
        let read = match (self.own(at, ty.bytes()), self.g.number(at)) {
            (Some(own), _) => match s.read(&mut self.g, &self.shared, own, ty) {
                Read::Is(v) => Some(v),
                Read::Memory => None,
            },
            (None, Some(a)) => self.g.fixed(a, ty),
            _ => None,
        };
        read.unwrap_or(Val::NONE)
    }
}
