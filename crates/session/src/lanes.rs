//! `try --steps`: many inputs on the same path at the same time, with every value that the
//! instructions produce. What does not change with one of the inputs does not depend on it, for
//! example on a mask that is meant to hide a key.

use crate::acts::{edits, machine, Spot, Val};
use crate::brake::lock;
use crate::look::b64;
use crate::say::{count, some, Reply};
use crate::session::{Res, Session};
use crate::timeline::{Edit, Moment};
use pretend_core::code::{Block, FxMap};
use pretend_core::cpu::Seen;
use pretend_core::interp::Observer;
use pretend_core::ir::Op;
use pretend_core::Cpu;
use pretend_os::machine::Watcher;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// A register number, or memory.
const MEMORY: u8 = 0xff;
const FLAGS: u8 = 0xfe;
const MOST_LANES: usize = 1024;
/// Lanes times steps, which take up to 100 bytes each.
const MOST_VALUES: usize = 10_000_000;
const MOST_TOLD: usize = 1_000_000;

#[derive(Clone, Copy, PartialEq, Debug)]
struct Made {
    step: u32,
    what: u8,
    value: u64,
    at: u64,
}

#[derive(Default)]
struct Lane {
    pcs: Vec<u64>,
    made: Vec<Made>,
    /// The registers at the beginning.
    first: Vec<(u8, u64)>,
}

struct Recorder {
    lane: Lane,
    keep: Vec<u8>,
    old: Vec<u64>,
    flags: u64,
    most: usize,
    until: Option<u64>,
}

impl Recorder {
    fn compare(&mut self, c: &Cpu) {
        let step = self.lane.pcs.len() as u32 - 1;
        for (r, old) in self.keep.iter().zip(&mut self.old) {
            let v = c.regs.r[*r as usize];
            if std::mem::replace(old, v) != v {
                self.lane.made.push(Made { step, what: *r, value: v, at: 0 })
            }
        }
        let f = c.regs.arith();
        if std::mem::replace(&mut self.flags, f) != f {
            self.lane.made.push(Made { step, what: FLAGS, value: f, at: 0 })
        }
    }
}

impl Observer for Recorder {
    fn insn(&mut self, c: &mut Cpu, _: &Block, _: usize) -> bool {
        if !self.lane.pcs.is_empty() {
            self.compare(c)
        }
        let pc = c.regs.at();
        if self.lane.pcs.len() >= self.most || self.until == Some(pc) && !self.lane.pcs.is_empty() {
            return true;
        }
        self.lane.pcs.push(pc);
        false
    }

    fn after(&mut self, c: &mut Cpu, _: &Op, seen: &[Seen]) {
        for s in seen.iter().filter(|s| s.write && s.len <= 8) {
            let mut b = [0; 8];
            c.peek(s.at, &mut b[..s.len as usize]);
            let step = self.lane.pcs.len().max(1) as u32 - 1;
            self.lane.made.push(Made { step, what: MEMORY, value: u64::from_le_bytes(b), at: s.at })
        }
    }
}

impl Watcher for Recorder {}

/// One value of one instruction in all lanes.
struct Column {
    step: u32,
    what: u8,
    at: u64,
    values: Vec<u64>,
    /// One bit for each input that changes it.
    on: u32,
}

/// Which inputs change a value, judged by pairs of lanes that differ in nothing else.
fn depends(values: &[u64], sizes: &[usize]) -> u32 {
    let mut on = 0;
    let mut stride = values.len();
    for (d, n) in sizes.iter().enumerate() {
        stride /= n;
        let differs = |i: usize| (i / stride) % n > 0 && values[i] != values[i - (i / stride) % n * stride];
        if (0..values.len()).any(differs) {
            on |= 1 << d
        }
    }
    on
}

const NONE: u32 = u32::MAX;
/// So many equal instructions in a row count as the same place.
const ALIKE: usize = 4;
const WINDOWS: [usize; 3] = [64, 2048, 40_000];

/// For every step of `a` the step of `b` that corresponds to it. Paths that part because of the
/// input usually meet again.
fn align(a: &[u64], b: &[u64]) -> Vec<u32> {
    let mut to = vec![NONE; a.len()];
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        if a[i] == b[j] {
            to[i] = j as u32;
            (i, j) = (i + 1, j + 1);
            continue;
        }
        let mut best: Option<(usize, usize, usize)> = None;
        for w in WINDOWS {
            let mut there: FxMap<[u64; ALIKE], usize> = FxMap::default();
            let part = |l: &[u64], k: usize| l.get(k..k + ALIKE).map(|p| <[u64; ALIKE]>::try_from(p).unwrap());
            for q in j..(j + w).min(b.len()) {
                if let Some(p) = part(b, q) {
                    there.entry(p).or_insert(q);
                }
            }
            for p in i..(i + w).min(a.len()) {
                if best.is_some_and(|b| p - i >= b.0) {
                    break;
                }
                let Some(q) = part(a, p).and_then(|x| there.get(&x)) else { continue };
                let far = p - i + q - j;
                if best.is_none_or(|b| far < b.0) {
                    best = Some((far, p, *q))
                }
            }
            if best.is_some() {
                break;
            }
        }
        let Some((_, p, q)) = best else { break };
        (i, j) = (p, q)
    }
    to
}

/// The values of the instructions that all lanes have in common, and how many those are. Values that
/// are always the same are left out, except at `places`.
fn columns(lanes: &[Lane], sizes: &[usize], places: &[u64]) -> (usize, Vec<Column>) {
    let first = &lanes[0];
    let to: Vec<Vec<u32>> = lanes.iter().map(|l| align(&first.pcs, &l.pcs)).collect();
    let (mut common, mut out) = (0, vec![]);
    let mut at = vec![0usize; lanes.len()];
    let mut now: Vec<FxMap<u8, u64>> = lanes.iter().map(|l| l.first.iter().copied().collect()).collect();
    let mut row: BTreeMap<(u8, u32), (u64, Vec<Option<u64>>)> = BTreeMap::new();
    for step in 0..first.pcs.len() {
        if to.iter().any(|t| t[step] == NONE) {
            continue;
        }
        common += 1;
        row.clear();
        for (k, l) in lanes.iter().enumerate() {
            let own = to[k][step];
            let mut nth = [(0u8, 0u32); 8];
            let mut kinds = 0;
            while let Some(m) = l.made.get(at[k]).filter(|m| m.step <= own) {
                at[k] += 1;
                now[k].insert(m.what, m.value);
                if m.step < own {
                    continue;
                }
                let i = nth[..kinds].iter().position(|n| n.0 == m.what).unwrap_or_else(|| {
                    kinds = (kinds + 1).min(nth.len());
                    nth[kinds - 1] = (m.what, 0);
                    kinds - 1
                });
                let values = row.entry((m.what, nth[i].1)).or_insert_with(|| (m.at, vec![None; lanes.len()]));
                values.1[k] = Some(m.value);
                nth[i].1 += 1
            }
        }
        for ((what, _), (address, values)) in &row {
            // what did not change in one lane has its old value there
            let old = |k: usize| now[k].get(what).copied().unwrap_or(0);
            let values: Vec<u64> = values.iter().enumerate().map(|(k, v)| v.unwrap_or_else(|| old(k))).collect();
            let on = depends(&values, sizes);
            if on != 0 || places.contains(&first.pcs[step]) {
                out.push(Column { step: step as u32, what: *what, at: *address, values, on })
            }
        }
    }
    (common, out)
}

/// A value that exists only in two parts, each of which changes with an input that the value itself
/// does not depend on.
struct Hidden {
    a: usize,
    b: usize,
    sign: char,
    values: Vec<u64>,
    on: u32,
}

const NEAR: usize = 96;
const MOST_HIDDEN: usize = 5_000;

fn hidden(all: &[Column], sizes: &[usize], given: &[Vec<u64>]) -> Vec<Hidden> {
    let mut seen: FxMap<Vec<u64>, ()> = given.iter().map(|g| (g.clone(), ())).collect();
    let mut recent: Vec<usize> = vec![];
    let mut out: Vec<Hidden> = vec![];
    // lanes next to each other that differ in one input only
    let mut stride = all.first().map_or(1, |c| c.values.len());
    let strides: Vec<usize> = sizes
        .iter()
        .map(|n| {
            stride /= n;
            stride
        })
        .collect();
    for (i, c) in all.iter().enumerate().filter(|c| c.1.on != 0 && c.1.what != FLAGS) {
        if seen.insert(c.values.clone(), ()).is_some() {
            continue;
        }
        for j in recent.iter().rev() {
            let o = &all[*j];
            let both = c.on & o.on;
            let one = |d: usize| both >> d & 1 == 1 && sizes[d] > 1;
            for (sign, f) in
                [('^', (|x, y| x ^ y) as fn(u64, u64) -> u64), ('-', u64::wrapping_sub), ('+', u64::wrapping_add)]
            {
                let same = |d: usize| f(c.values[0], o.values[0]) == f(c.values[strides[d]], o.values[strides[d]]);
                if !(0..sizes.len()).any(|d| one(d) && same(d)) {
                    continue;
                }
                let values: Vec<u64> = c.values.iter().zip(&o.values).map(|(x, y)| f(*x, *y)).collect();
                let on = depends(&values, sizes);
                if on != 0 && both & !on != 0 && seen.insert(values.clone(), ()).is_none() {
                    out.push(Hidden { a: i, b: *j, sign, values, on });
                    if out.len() == MOST_HIDDEN {
                        return out;
                    }
                }
            }
        }
        recent.push(i);
        if recent.len() > 2 * NEAR {
            recent.drain(..NEAR);
        }
    }
    out
}

impl Session {
    pub fn lanes(&mut self, at: Moment, dims: &[(String, Spot, Vec<Val>)], a: &Value) -> Res<Reply> {
        let most = a["steps"].as_u64().unwrap_or(0) as usize;
        if dims.len() > 16 {
            return Err("--steps compares up to 16 inputs at once".into());
        }
        let sizes: Vec<usize> = dims.iter().map(|d| d.2.len()).collect();
        let total = sizes.iter().fold(1usize, |n, s| n.saturating_mul(*s));
        if total > MOST_LANES || total.saturating_mul(most) > MOST_VALUES {
            return Err(format!(
                "{} and {} are too much at once, the limit is {} together",
                some(total as u64, "variant"),
                some(most as u64, "step"),
                count(MOST_VALUES as u64)
            ));
        }
        let mut places: Vec<u64> = vec![];
        for p in a["places"].as_str().map(crate::look::split).unwrap_or_default() {
            places.push(self.place_of(&p)?)
        }
        let until = a["until"].as_str().or(a["until"][0].as_str()).map(|u| self.place_of(u)).transpose()?;
        self.goto(at)?;
        let base = Arc::new(self.m.snap());
        let keep: Vec<u8> = self.plain_regs();
        let sp = self.m.cpu.regs.sp_reg() as u8;
        let keep: Vec<u8> = keep.into_iter().filter(|r| *r != sp).collect();
        let lanes: Mutex<Vec<Option<Lane>>> = Mutex::new((0..total).map(|_| None).collect());
        let failed: Mutex<Option<String>> = Mutex::new(None);
        let next = AtomicUsize::new(0);
        let workers = std::thread::available_parallelism().map_or(4, |n| n.get().saturating_sub(2)).clamp(1, 8);
        let brake = self.brake.clone();
        std::thread::scope(|s| {
            for _ in 0..workers.min(total) {
                s.spawn(|| {
                    let mut m = machine(&base, false, &brake);
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        if i >= total || brake.on() || lock(&failed).is_some() {
                            return;
                        }
                        let mut k = i;
                        let mut vals = vec![];
                        for d in dims.iter().rev() {
                            vals.push(&d.2[k % d.2.len()]);
                            k /= d.2.len()
                        }
                        vals.reverse();
                        m.restore(&base);
                        let list = edits(&mut m, dims.iter().zip(&vals).map(|(d, v)| (&d.1, Some(*v))));
                        let done: Res<()> =
                            list.and_then(|l: Vec<Edit>| l.iter().try_for_each(|e| crate::timeline::change(&mut m, e)));
                        if let Err(e) = done {
                            *lock(&failed) = Some(e);
                            return;
                        }
                        m.cut();
                        let old: Vec<u64> = keep.iter().map(|r| m.cpu.regs.r[*r as usize]).collect();
                        let first = keep.iter().copied().zip(old.iter().copied()).collect();
                        let flags = m.cpu.regs.arith();
                        let mut r = Recorder {
                            lane: Lane { first, ..Lane::default() },
                            keep: keep.clone(),
                            old,
                            flags,
                            most,
                            until,
                        };
                        let to = m.cpu.icount + most as u64 + 1;
                        m.run_watched(to, &mut r);
                        if r.lane.pcs.len() < most {
                            r.compare(&m.cpu)
                        }
                        lock(&lanes)[i] = Some(r.lane)
                    }
                });
            }
        });
        self.brake.check()?;
        if let Some(e) = lock(&failed).take() {
            return Err(e);
        }
        let lanes: Vec<Lane> = lanes.into_inner().unwrap_or_default().into_iter().flatten().collect();
        if lanes.len() < total {
            return Err("the time limit was reached before all variants had run".into());
        }
        let (common, mut all) = columns(&lanes, &sizes, &places);
        // the inputs themselves are no news
        let given: Vec<Vec<u64>> =
            (0..lanes[0].first.len()).map(|r| lanes.iter().map(|l| l.first[r].1).collect()).collect();
        let apart = if sizes.iter().filter(|n| **n > 1).count() > 1 { hidden(&all, &sizes, &given) } else { vec![] };
        if places.is_empty() {
            all.retain(|c| !given.contains(&c.values))
        }
        self.tell_lanes(at, dims, common, &lanes, (all, apart), &places, a)
    }

    fn tell_lanes(
        &mut self,
        at: Moment,
        dims: &[(String, Spot, Vec<Val>)],
        common: usize,
        lanes: &[Lane],
        (all, apart): (Vec<Column>, Vec<Hidden>),
        places: &[u64],
        a: &Value,
    ) -> Res<Reply> {
        let names = |on: u32| {
            let v: Vec<&str> = (0..dims.len()).filter(|d| on >> d & 1 == 1).map(|d| &dims[d].0[..]).collect();
            v.join(" and ")
        };
        let mut r = Reply::new(format!(
            "{} have {} in common from {}",
            some(lanes.len() as u64, "variant"),
            some(common as u64, "instruction"),
            self.full(at)
        ));
        let first = &lanes[0].pcs;
        let part = |l: &Lane| l.pcs.iter().zip(first).position(|(a, b)| a != b);
        if let Some(k) = lanes.iter().filter_map(part).min() {
            let pc = first[k.saturating_sub(1)];
            r.line(format!(
                "their paths part at {:#x}  {} for the first time, {} that not all of them ran are left out",
                pc,
                self.insn_text(pc),
                some((first.len() - common) as u64, "instruction")
            ));
        }
        let mut sorts: BTreeMap<u32, usize> = BTreeMap::new();
        all.iter().filter(|c| c.on != 0).for_each(|c| *sorts.entry(c.on).or_default() += 1);
        for (on, n) in &sorts {
            r.line(format!("{} depend{} on {}", some(*n as u64, "value"), if *n == 1 { "s" } else { "" }, names(*on)));
        }
        // one value for each setting of the inputs that matter
        let sizes: Vec<usize> = dims.iter().map(|d| d.2.len()).collect();
        let sample = |values: &[u64], on: u32| {
            let other = |i: usize| {
                let mut rest = i;
                sizes.iter().enumerate().rev().any(|(d, n)| {
                    let k = rest % n;
                    rest /= n;
                    on >> d & 1 == 0 && k != 0
                })
            };
            let own: Vec<u64> = values.iter().enumerate().filter(|v| !other(v.0)).map(|v| *v.1).collect();
            let few: Vec<String> = own.iter().take(6).map(|v| format!("{v:x}")).collect();
            format!("{}{}", few.join(" "), if own.len() > 6 { " ..." } else { "" })
        };
        // with several inputs, what depends on one of them alone is the interesting part
        let alone = |c: &&Column| match places.is_empty() {
            true => c.on != 0 && (dims.len() == 1 || c.on.count_ones() < dims.len() as u32),
            false => places.contains(&first[c.step as usize]),
        };
        let mut seen: FxMap<Vec<u64>, usize> = FxMap::default();
        let mut shown: Vec<(&Column, u64)> = vec![];
        for c in all.iter().filter(alone).filter(|c| c.what != FLAGS) {
            match seen.get(&c.values).filter(|_| places.is_empty()) {
                Some(i) => shown[*i].1 += 1,
                None => {
                    seen.insert(c.values.clone(), shown.len());
                    shown.push((c, 0))
                }
            }
        }
        if dims.len() > 1 && places.is_empty() {
            r.line(match shown.len() {
                0 => "every value depends on all of them".into(),
                n => format!(
                    "{} that do{} not depend on all of them:",
                    some(n as u64, "different value"),
                    if n == 1 { "es" } else { "" }
                ),
            });
        }
        let max = crate::say::lines(a);
        let mut rows = vec![];
        for (i, (c, again)) in shown.iter().enumerate() {
            let pc = lanes[0].pcs[c.step as usize];
            let what = match c.what {
                MEMORY => format!("[{:#x}]", c.at),
                r => self.reg_name(r as usize),
            };
            if i < max {
                let also = if *again > 0 { format!("   {} times", count(*again + 1)) } else { String::new() };
                let on = if dims.len() > 1 { format!("   {}", names(c.on)) } else { String::new() };
                r.line(format!(
                    "{:>14}  {pc:#x}  {:<32} {what} = {}{on}{also}",
                    count(at.at + c.step as u64),
                    self.insn_text(pc),
                    sample(&c.values, c.on)
                ));
            }
            if rows.len() < MOST_TOLD / lanes.len() {
                rows.push(
                    json!({"at": at.at + c.step as u64, "pc": pc, "what": what, "values": c.values, "on": names(c.on)}),
                )
            }
        }
        if shown.len() > max {
            r.line(format!("... {} left out", some((shown.len() - max) as u64, "value")));
            r.more = Some("--lines with a higher number, or --save FILE for the whole table".into())
        }
        if !apart.is_empty() {
            r.line(format!(
                "only as two parts that belong together, {} that do{} not depend on all of them:",
                some(apart.len() as u64, "value"),
                if apart.len() == 1 { "es" } else { "" }
            ));
        }
        for h in apart.iter().take(max) {
            let side = |s: &Self, i: usize| match all[i].what {
                MEMORY => format!("[{:#x}]", all[i].at),
                r => s.reg_name(r as usize),
            };
            let (x, y) = (&all[h.a], &all[h.b]);
            r.line(format!(
                "{:>14}  {:#x}  {} {} {} of {} = {}   {}",
                count(at.at + x.step as u64),
                first[x.step as usize],
                side(self, h.a),
                h.sign,
                side(self, h.b),
                count(at.at + y.step as u64),
                sample(&h.values, h.on),
                names(h.on)
            ));
        }
        let rest: Vec<Value> = apart
            .iter()
            .take(MOST_TOLD / lanes.len())
            .map(|h| json!({"at": at.at + all[h.a].step as u64, "with": at.at + all[h.b].step as u64, "how": h.sign.to_string(), "values": h.values, "on": names(h.on)}))
            .collect();
        r.put("apart", rest);
        if a["save"] == true {
            let mut t = format!(
                "step,address,what,depends on,{}\n",
                (0..lanes.len()).map(|i| i.to_string()).collect::<Vec<_>>().join(",")
            );
            for c in all.iter().filter(|c| c.on != 0) {
                let what = match c.what {
                    MEMORY => format!("[{:#x}]", c.at),
                    FLAGS => "flags".into(),
                    r => self.reg_name(r as usize),
                };
                let v: Vec<String> = c.values.iter().map(|v| format!("{v:x}")).collect();
                t += &format!(
                    "{},{:#x},{what},{},{}\n",
                    at.at + c.step as u64,
                    lanes[0].pcs[c.step as usize],
                    names(c.on),
                    v.join(",")
                )
            }
            r.put("raw", json!({"b64": b64(t.as_bytes())}));
        }
        r.put("rows", rows).put("steps", common);
        r.sure = "exact for these values. Others may show further dependencies".into();
        r.gaps.push("vector registers".into());
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_value_depends_on() {
        // 3 inputs with 2 masks each
        let on = |f: &dyn Fn(u64, u64) -> u64| {
            let v: Vec<u64> = (0..6).map(|i| f(i / 2, i % 2)).collect();
            depends(&v, &[3, 2])
        };
        assert_eq!(on(&|_, _| 7), 0);
        assert_eq!(on(&|x, _| x * 5), 1);
        assert_eq!(on(&|_, m| m ^ 9), 2);
        assert_eq!(on(&|x, m| x ^ m << 4), 3);
        assert_eq!(on(&|x, m| x * m), 3);
    }

    #[test]
    fn paths_that_meet_again() {
        let (a, b) = ([1, 2, 3, 9, 9, 4, 5, 6, 7, 8], [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(align(&a, &b), [0, 1, 2, NONE, NONE, 3, 4, 5, 6, 7]);
        assert_eq!(align(&b, &a), [0, 1, 2, 5, 6, 7, 8, 9]);
        assert_eq!(align(&[1, 2], &[1, 3]), [0, NONE]);
    }

    #[test]
    fn a_value_in_two_parts() {
        // 4 keys with 3 masks each: the key never appears without a mask
        let of = |f: &dyn Fn(u64, u64) -> u64| (0..12).map(|i| f(i / 3 * 77 + 5, i % 3 * 1001 + 9)).collect::<Vec<_>>();
        let c = |step, values: Vec<u64>| {
            let on = depends(&values, &[4, 3]);
            Column { step, what: 1, at: 0, values, on }
        };
        let all =
            [c(0, of(&|_, m| m)), c(1, of(&|k, m| k ^ m)), c(2, of(&|k, m| k * m)), c(3, of(&|k, m| (k ^ 3) + m))];
        let h = hidden(&all, &[4, 3], &[]);
        let told: Vec<_> = h.iter().map(|h| (h.a, h.sign, h.b, h.on, h.values[3])).collect();
        assert_eq!(told, [(1, '^', 0, 1, 82), (3, '-', 0, 1, 82 ^ 3)]);
    }

    #[test]
    fn lanes_that_part() {
        let lane = |v: u64, last: u64| Lane {
            first: vec![(3, 2)],
            pcs: vec![1, 2, last],
            made: vec![
                Made { step: 0, what: 3, value: v, at: 0 },
                Made { step: 1, what: MEMORY, value: v & 1, at: 64 },
                Made { step: 2, what: 3, value: v + 1, at: 0 },
            ],
        };
        let mut unchanged = lane(2, 3);
        unchanged.made.remove(0);
        let (common, c) = columns(&[unchanged, lane(4, 3), lane(6, 9)], &[3], &[]);
        assert_eq!((common, c.len()), (2, 1));
        assert_eq!((c[0].step, c[0].what, &c[0].values[..]), (0, 3, &[2, 4, 6][..]));
    }
}
