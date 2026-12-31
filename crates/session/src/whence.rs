//! Follows single bytes of new code back to where they were stored: through copies and calculations to a file, a
//! resource, a connection or the data of a module.

use crate::back::Before;
use crate::labels::Source;
use crate::names::{self, Module, Names};
use crate::origin::{Target, Writer};
use crate::session::{Res, Session};
use crate::timeline::{Moment, Until};
use pretend_core::arch::Arch;
use pretend_core::cpu::Watch;
use pretend_os::machine::Place;
use pretend_os::pe::{Name, Pe};
use std::collections::HashSet;

const MOST_HOPS: usize = 48;
const MOST_WRITES: usize = 5_000;
const VISIT: u64 = 500_000;

/// Limits a search by the instructions it repeats, so that the answer does not depend on the speed of the host.
pub struct Budget(pub u64);

impl Budget {
    pub fn take(&mut self, n: u64) -> bool {
        self.0 = self.0.saturating_sub(n.saturating_add(VISIT));
        self.0 > 0
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Leaf {
    Memory(u64),
    Place(Place),
}

impl Leaf {
    fn after(&self, n: u64) -> Leaf {
        match *self {
            Leaf::Memory(a) => Leaf::Memory(a.wrapping_add(n)),
            Leaf::Place(p) => Leaf::Place(crate::labels::along(p, n)),
        }
    }
}

#[derive(Clone, Default, Debug)]
pub struct Way {
    pub steps: Vec<(Moment, bool)>,
    pub leaves: Vec<Leaf>,
}

impl Session {
    pub fn far(&self, at: Moment) -> u64 {
        at.at - self.line.nearest(at).icount
    }

    pub fn last_write(&mut self, at: Moment, addr: u64, n: u64, left: &mut Budget) -> Res<Option<Moment>> {
        self.goto(at)?;
        let (pid, key) = (self.m.pid(), self.m.cpu.mem.key(addr >> 12));
        let has = move |p: u32, k: u64| k == key && (p == pid || k >> 51 != 0);
        let watch = vec![Watch { from: addr, to: addr.saturating_add(n), read: false, write: true }];
        for (first, to) in self.stretches(at, Some(&has)) {
            if !left.take(to - first.at) {
                return Ok(None);
            }
            let until = Until { watch: watch.clone(), count: Some(to), ..Default::default() };
            let (mut from, mut last) = (first, None);
            for _ in 0..MOST_WRITES {
                match self.search(from, &until)? {
                    Some(m) => (from, last) = (m, Some(m)),
                    None => break,
                }
            }
            if let Some(m) = last {
                return Ok(Some(self.home(Moment { at: m.at - 1, ..m })));
            }
        }
        Ok(None)
    }

    fn sources_of(&mut self, pc: u64, t: &Target) -> Vec<Target> {
        let byte = match *t {
            Target::Mem(..) => 0,
            Target::Reg(_, shift, _) => shift as u64 / 8,
            Target::Vec(_, first, _) => first as u64,
            _ => return vec![],
        };
        let mut v: Vec<Target> = self
            .loads(pc)
            .into_iter()
            .take(4)
            .map(|(a, n)| match *t {
                Target::Mem(x, _) if x >= a && x - a < n => Target::Mem(x, 1),
                _ => Target::Mem(a + byte.min(n - 1), 1),
            })
            .collect();
        let (shift, first) = (byte as u8 % 8 * 8, byte as u8 % 16);
        if self.m.cpu.regs.arch != Arch::X86 {
            if let Some(i) = self.told(pc) {
                let ops = &i.told.as_ref().unwrap().ops;
                v.extend(crate::expr::registers_read(ops).into_iter().map(|r| Target::Reg(r, shift, 1)));
                v.extend(crate::expr::vectors_read(ops).into_iter().map(|r| Target::Vec(r, first, 1)))
            }
            return v;
        }
        let Some(i) = self.decode(pc) else { return v };
        for k in 0..i.op_count().min(4) {
            if i.op_kind(k) != iced_x86::OpKind::Register || k == 0 && i.op_count() > 2 {
                continue;
            }
            let name = format!("{:?}", i.op_register(k)).to_lowercase();
            if let Some((r, s, w)) = crate::expr::reg_named(&name) {
                v.push(Target::Reg(r, if w == 1 { s } else { shift.min(8 * w - 8) }, 1))
            } else if let Some((r, w)) = crate::expr::vector_named(&name) {
                let byte = byte as u8 % w.max(32) as u8;
                v.push(Target::Vec(r + byte / 32 * pretend_core::cpu::reg::VECS as u8, byte % 32, 1))
            }
        }
        v
    }

    fn way_back(&mut self, at: Moment, addr: u64, most: usize, left: &mut Budget) -> Res<Way> {
        let mut way = Way::default();
        let mut todo = vec![(at, Target::Mem(addr, 1))];
        let mut seen: HashSet<(Moment, String)> = HashSet::new();
        for _ in 0..MOST_HOPS {
            let Some((at, t)) = todo.pop() else { break };
            self.brake.check()?;
            let here = match &t {
                Target::Mem(a, _) => match self.last_write(at, *a, 1, left)? {
                    Some(m) => m,
                    None if left.0 == 0 => break,
                    None => {
                        way.leaves.push(Leaf::Memory(*a));
                        if way.leaves.len() >= most {
                            break;
                        }
                        continue;
                    }
                },
                _ => match self.setter_of(at, &t, left)? {
                    Some(w) if !w.system => self.home(Moment { at: w.at, ..at }),
                    _ => continue,
                },
            };
            if !left.take(self.far(here)) {
                break;
            }
            if !seen.insert((here, format!("{t:?}"))) {
                continue;
            }
            if let (Target::Mem(a, _), Some(w)) = (&t, self.system_write(here, &t)?) {
                match w.place {
                    Some(p) => way.leaves.push(Leaf::Place(p)),
                    None => way.leaves.push(Leaf::Memory(*a)),
                }
                way.steps.push((here, false));
                if way.leaves.len() >= most {
                    break;
                }
                continue;
            }
            match self.before(here, &t)? {
                Before::Same => todo.push((here, t)),
                Before::Target(n, _) => {
                    if matches!(t, Target::Mem(..)) {
                        way.steps.push((here, false))
                    }
                    todo.push((here, first_byte(n)))
                }
                Before::Constant(..) => {}
                Before::Calculated => {
                    way.steps.push((here, true));
                    self.goto(here)?;
                    let pc = self.m.cpu.regs.at();
                    let from = self.sources_of(pc, &t);
                    todo.extend(from.into_iter().rev().map(|n| (here, n)))
                }
            }
        }
        Ok(way)
    }

    /// Where the content of new code was stored. The way of a second byte tells the data from keys and tables.
    pub fn source_of(&mut self, at: Moment, addr: u64, left: &mut Budget) -> Res<(Way, Option<Leaf>)> {
        const FAR: u64 = 16;
        for most in [1, 4] {
            let one = self.way_back(at, addr, most, left)?;
            let two = if one.leaves.is_empty() { Way::default() } else { self.way_back(at, addr + FAR, most, left)? };
            let leaf = one.leaves.iter().find(|l| two.leaves.contains(&l.after(FAR))).copied();
            if leaf.is_some() || most > 1 || left.0 == 0 {
                return Ok((one, leaf));
            }
        }
        unreachable!("the last round returns")
    }

    fn system_write(&mut self, here: Moment, t: &Target) -> Res<Option<Writer>> {
        let Target::Mem(a, _) = *t else { return Ok(None) };
        Ok(self.written_here(here, a)?.filter(|w| w.system))
    }

    pub fn own_function(&mut self, here: Moment) -> Res<Option<u64>> {
        self.goto(here)?;
        // here the packer is part of the program
        self.m.images = Default::default();
        // the answer must not depend on whether functions were recognized before
        let found = std::mem::take(&mut self.names.found);
        let own = self.names.own(&mut self.m);
        self.names.found = found;
        let real = self.front().map(|r| std::mem::replace(&mut self.m.cpu.regs, r));
        let pc = self.m.cpu.regs.at();
        let mut calls = vec![pc];
        if !own.has(pc) {
            let c = self.names.walker(&mut self.m).walk(&mut self.m.cpu, 60, |ret| own.has(ret));
            calls.extend(c.iter().map(|c| c.ret))
        }
        if let Some(r) = real {
            self.m.cpu.regs = r
        }
        let engines: Vec<Module> = names::loaded(&self.m).into_iter().filter(crate::unpack::compiles).collect();
        let engine = |a: u64| engines.iter().any(|x| a >= x.base && a - x.base < x.size);
        let Some(at) = calls.into_iter().find(|a| own.has(*a) || engine(*a)).filter(|a| !engine(*a)) else {
            return Ok(None);
        };
        let known = self.extent(at);
        Ok(Some(if known.2 { known.0 } else { self.around(at).map_or(at, |a| a.0) }))
    }

    pub fn leaf_text(&mut self, l: &Leaf) -> Option<(String, u64)> {
        match *l {
            Leaf::Place(Place::File(id, off)) => {
                let path = self.m.sys.world.files.path_of(id as _);
                let head = self.m.file_whole(id as _).map_or(0, |d| crate::open::header_of(&d));
                Some((path.rsplit('/').next().unwrap_or(&path).to_string(), off.saturating_sub(head)))
            }
            Leaf::Place(p) => {
                let off = match p {
                    Place::Input(a) | Place::Stream(_, a) | Place::Typed(a) => a,
                    _ => return None,
                };
                let text = self.source_text(Source::Place(p), 1);
                Some((text.split(" byte").next().unwrap_or(&text).to_string(), off))
            }
            Leaf::Memory(a) => {
                let x = names::loaded(&self.m).into_iter().find(|x| a >= x.base && a - x.base < x.size)?;
                let d = Names::bytes_of(&mut self.m, &x)?;
                let head = crate::open::header_of(&d);
                let Ok((pe, _)) = Pe::head(&d) else {
                    let e = pretend_os::elf::Elf::parse(d).ok()?;
                    return Some((x.name, e.file_off(a.wrapping_sub(x.bias))?.saturating_sub(head)));
                };
                let rva = u32::try_from(a - x.base).ok()?;
                let off = (pe.offset(rva)? as u64).saturating_sub(head);
                let of = pe.resources(&d).into_iter().find(|r| rva >= r.rva && rva - r.rva < r.size);
                let text = |n: &Name| match n {
                    Name::Id(10) => "RCDATA".to_string(),
                    Name::Id(n) => n.to_string(),
                    Name::Text(t) => t.clone(),
                };
                let of = of.map_or(String::new(), |r| {
                    let name = if let Name::Id(n) = r.name { n.to_string() } else { text(&r.name) };
                    format!("resource {} {name} of ", text(&r.kind))
                });
                Some((format!("{of}{}", x.name), off))
            }
        }
    }
}

fn first_byte(t: Target) -> Target {
    match t {
        Target::Mem(a, _) => Target::Mem(a, 1),
        Target::Reg(r, s, _) => Target::Reg(r, s, 1),
        Target::Vec(r, a, _) => Target::Vec(r, a, 1),
        t => t,
    }
}
