//! Where named values and parameters are.

use crate::lower::{Low, INT, VEC};
use crate::stack::{is_near, Frame};
use crate::write::offset;
use crate::{Var, Where};
use pretend_ssa::{Func, Op, Spot, Ty, Val, ENTRY};
use regalloc2::{Inst, Output, ProgPoint, VReg};

/// A value of the function before it was changed for the processor.
pub struct Wanted {
    pub val: Val,
    pub name: String,
    pub ty: Ty,
    pub param: Option<u32>,
    now: Now,
}

enum Now {
    Value(Val),
    /// On the stack for the whole time.
    Slot(i64),
}

/// All values with a name, and the parameters. A value in two halves is listed twice.
pub fn wanted(f: &Func, new: &[[Val; 2]], settled: bool) -> Vec<Wanted> {
    let mut all = vec![];
    let params = &f.block(ENTRY).params;
    let name = |v: Val| f.names.get(&v).cloned().unwrap_or_default();
    let mut add = |v: Val, param: Option<u32>| {
        let halves = new.get(v.0 as usize).copied().unwrap_or([Val::NONE; 2]);
        let split = halves[1] != Val::NONE;
        let ty = if split { Ty::I32 } else { f.ty(v) };
        for h in halves.into_iter().filter(|h| *h != Val::NONE) {
            all.push(Wanted { val: v, name: name(v), ty, param, now: Now::Value(h) })
        }
    };
    for (i, (v, p)) in params.iter().zip(&f.abi.params).enumerate() {
        if !(settled && matches!(p.at, Spot::Stack(_))) {
            add(*v, Some(i as u32))
        }
    }
    f.names.keys().filter(|v| (v.0 as usize) < f.insts.len() && !params.contains(v)).for_each(|v| add(*v, None));
    for (i, (v, p)) in params.iter().zip(&f.abi.params).enumerate() {
        if let (true, Spot::Stack(n)) = (settled, p.at) {
            let now = Now::Slot(n as i64);
            all.push(Wanted { val: *v, name: name(*v), ty: p.ty, param: Some(i as u32), now })
        }
    }
    all
}

/// Asks the allocator for the places of the values.
pub fn label(l: &mut Low) {
    let end = Inst::new(l.m.insts.len());
    let mut all: Vec<(VReg, Inst, Inst, u32)> = vec![];
    for (i, w) in l.wanted.iter().enumerate() {
        if let Now::Value(v) = w.now {
            if let Some(r) = l.known(v) {
                all.push((r, Inst::new(0), end, i as u32))
            }
        }
    }
    all.sort_unstable();
    l.m.labels = all
}

pub fn vars(
    l: &Low,
    out: &Output,
    frame: &Frame,
    marks: &[(u32, u32)],
    places: &[u32],
    end: u32,
    start: u32,
) -> Vec<Var> {
    let mut all: Vec<Var> = vec![];
    let code = *places.last().unwrap_or(&end);
    let mut found: Vec<Vec<(u32, u32, Where)>> = vec![vec![]; l.wanted.len()];
    let at = |p: ProgPoint| offset(p, marks, places);
    for (n, from, to, a) in &out.debug_locations {
        let place = match (a.as_reg(), a.as_stack()) {
            (Some(r), _) if r.class() == INT => Where::Reg(r.hw_enc() as u8),
            (Some(r), _) if r.class() == VEC => Where::Vec(r.hw_enc() as u8),
            (_, Some(s)) => Where::Frame((frame.size + frame.spills + s.index() as i64 * l.word as i64) as i32),
            _ => continue,
        };
        let (from, to) = (at(*from), at(*to));
        if from < to {
            found[*n as usize].push((from, to, place))
        }
    }
    for (w, mut list) in l.wanted.iter().zip(found) {
        let slot = match w.now {
            Now::Slot(n) => Some(n + frame.size),
            Now::Value(v) => match l.f.op(v) {
                Op::Stack(n) if !is_near(n) => None,
                Op::Stack(n) if n < 0 => Some(frame.place(n) + frame.size),
                Op::Stack(n) => Some(n + frame.size),
                _ if l.is_long(v) => l.long_home(v).map(|n| frame.tens + 16 * n as i64 + frame.size),
                _ => None,
            },
        };
        if let Some(n) = slot {
            list = vec![(0, code, Where::Frame(n as i32))]
        }
        list.sort_unstable_by_key(|p| p.0);
        // code may be out of the order of the blocks that the allocator saw
        let mut joined: Vec<(u32, u32, Where)> = vec![];
        for p in list {
            match joined.last_mut() {
                Some(x) if x.2 == p.2 && x.1 >= p.0 => x.1 = x.1.max(p.1),
                _ => joined.push(p),
            }
        }
        if let (Some(p), Some(first)) = (w.param, joined.first_mut()) {
            let old = match l.param_spots.get(p as usize) {
                Some(Spot::Reg(n)) => Some(Where::Reg(*n)),
                Some(Spot::Vec(n)) => Some(Where::Vec(*n)),
                _ => None,
            };
            if first.0 <= places[start as usize] && old == Some(first.2) {
                first.0 = 0
            }
        }
        if !joined.is_empty() {
            all.push(Var { val: w.val, name: w.name.clone(), ty: w.ty, param: w.param, places: joined })
        }
    }
    all
}
