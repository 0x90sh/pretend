//! The code of a function in blocks, as far as constant targets lead.

use super::arm64::{decode, Ins, Kind, Then};
use super::{is_function, named};
use crate::{Area, Options, World, LIMITED};
use std::collections::{BTreeMap, BTreeSet};

const MOST: u64 = 1 << 19;
const NO_CODE: &str = "there is no code";

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Out {
    Go(u32),
    /// As [`Then::If`].
    If(u8, u32, u32),
    /// As [`Then::Leave`].
    Leave(bool),
    /// By the address of each target.
    Switch(Vec<(u64, u32)>),
    /// The block is empty, because another function starts there.
    Tail(u64),
    Stop,
    /// The block is empty, because its code is not followed.
    Open(String),
}

pub struct Block {
    pub at: u64,
    pub ins: Vec<Ins>,
    pub out: Out,
    /// Each block once.
    pub next: Vec<u32>,
    pub before: Vec<u32>,
}

pub struct Body {
    pub blocks: Vec<Block>,
    pub entry: u32,
    /// A block comes after all that lead to it, except for those that jump back.
    pub order: Vec<u32>,
    pub count: u64,
}

/// What is known about single instructions beyond their code.
#[derive(Clone, Default)]
pub struct Marks {
    /// Code that is not followed, with the reason.
    pub stops: BTreeMap<u64, String>,
    /// Calls that do not come back.
    pub quits: BTreeSet<u64>,
    /// All targets of jumps, sorted.
    pub tables: BTreeMap<u64, Vec<u64>>,
    /// The functions that calls by register lead to, where that is constant.
    pub calls: BTreeMap<u64, u64>,
}

/// The instruction at an address, or how the function ends before it.
fn look(w: &dyn World, at: u64, enters: bool, marks: &Marks) -> Result<(Ins, Then), Out> {
    if let Some(why) = marks.stops.get(&at) {
        return Err(Out::Open(why.clone()));
    }
    if enters && is_function(w, at) {
        return Err(Out::Tail(at));
    }
    let mut word = [0; 4];
    if at % 4 != 0 || w.area(at) == Area::None || w.code(at, &mut word) < 4 {
        return Err(Out::Open(NO_CODE.into()));
    }
    let (mut i, then) = decode(at, u32::from_le_bytes(word));
    if let (Kind::Call(None), Some(to)) = (i.kind, marks.calls.get(&at)) {
        i.kind = Kind::Call(Some(*to))
    }
    match (i, then) {
        (_, Then::Open(why)) => Err(Out::Open(why.into())),
        (i, _) if matches!(i.kind, Kind::Call(_)) && marks.quits.contains(&at) => Ok((i, Then::Stop)),
        (i, _) if matches!(i.kind, Kind::Call(Some(a)) if !w.returns(named(w, a))) => Ok((i, Then::Stop)),
        (i, Then::Leave(false)) if marks.tables.contains_key(&at) => Ok((i, Then::Table)),
        x => Ok(x),
    }
}

impl Body {
    pub fn read(w: &dyn World, at: u64, marks: &Marks, o: &Options, most: u64) -> Result<Body, String> {
        let limit = most.min(o.most_steps).min(MOST);
        let mut all: BTreeMap<u64, (Ins, Then)> = BTreeMap::new();
        let mut ends: BTreeMap<u64, Out> = BTreeMap::new();
        let mut starts = BTreeSet::from([at]);
        let mut work = vec![at];
        while let Some(start) = work.pop() {
            let mut pc = start;
            while !all.contains_key(&pc) && !ends.contains_key(&pc) {
                let (ins, then) = match look(w, pc, pc == start && pc != at, marks) {
                    Ok(x) => x,
                    Err(out) => {
                        ends.insert(pc, out);
                        starts.insert(pc);
                        break;
                    }
                };
                all.insert(pc, (ins, then));
                if all.len() as u64 > limit {
                    let more = if limit == o.most_steps { LIMITED } else { "" };
                    return Err(format!("the function at {at:#x} has more than {limit} instructions{more}"));
                }
                if all.len() % 1024 == 0 {
                    o.brake.check()?
                }
                let mut to = |a: u64| {
                    if starts.insert(a) {
                        work.push(a)
                    }
                };
                match then {
                    Then::On => {
                        pc = pc.wrapping_add(4);
                        continue;
                    }
                    Then::Jump(a) => to(a),
                    Then::If(_, a, b) => {
                        to(a);
                        to(b)
                    }
                    Then::Table => marks.tables[&pc].iter().for_each(|a| to(*a)),
                    Then::Leave(_) | Then::Stop | Then::Open(_) => {}
                }
                break;
            }
        }
        if starts.len() > o.most_blocks {
            return Err(format!("the function at {at:#x} has more than {} blocks{LIMITED}", o.most_blocks));
        }
        let count = all.len() as u64;
        let number: BTreeMap<u64, u32> = starts.iter().enumerate().map(|(i, a)| (*a, i as u32)).collect();
        let mut blocks: Vec<Block> = vec![];
        for start in &starts {
            let (mut ins, mut pc) = (vec![], *start);
            let out = loop {
                if let Some(out) = ends.remove(&pc) {
                    break out;
                }
                let Some((i, then)) = all.remove(&pc) else { break Out::Open(NO_CODE.into()) };
                let own = pc;
                ins.push(i);
                pc = pc.wrapping_add(4);
                match then {
                    Then::On if !number.contains_key(&pc) => {}
                    Then::On => break Out::Go(number[&pc]),
                    Then::Jump(a) => break Out::Go(number[&a]),
                    Then::If(r, a, b) => break Out::If(r, number[&a], number[&b]),
                    Then::Leave(ret) => break Out::Leave(ret),
                    Then::Table => break Out::Switch(marks.tables[&own].iter().map(|a| (*a, number[a])).collect()),
                    Then::Stop | Then::Open(_) => break Out::Stop,
                }
            };
            let next = match &out {
                Out::Go(a) => vec![*a],
                Out::If(_, a, b) => vec![*a, *b],
                Out::Switch(all) => all.iter().map(|x| x.1).collect(),
                _ => vec![],
            };
            blocks.push(Block { at: *start, ins, out, next, before: vec![] })
        }
        for i in 0..blocks.len() {
            for to in blocks[i].next.clone() {
                blocks[to as usize].before.push(i as u32)
            }
        }
        let entry = number[&at];
        Ok(Body { order: order(&blocks, entry), blocks, entry, count })
    }
}

fn order(blocks: &[Block], entry: u32) -> Vec<u32> {
    let mut seen = vec![false; blocks.len()];
    let (mut all, mut work) = (vec![], vec![(entry, 0)]);
    seen[entry as usize] = true;
    while let Some((b, i)) = work.last_mut() {
        match blocks[*b as usize].next.get(*i) {
            Some(to) => {
                *i += 1;
                if !std::mem::replace(&mut seen[*to as usize], true) {
                    work.push((*to, 0))
                }
            }
            None => {
                all.push(*b);
                work.pop();
            }
        }
    }
    all.reverse();
    all
}
