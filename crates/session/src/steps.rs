//! `trace steps --save`: every instruction as a line of JSON for programs, with the registers and flags
//! that it changed and the memory that it used. An answer has a limited size and names the moment
//! where the next one goes on as `then`. Wherever a thread first appears in it, a line gives all its registers.

use crate::expr::vec_text;
use crate::look::b64;
use crate::say::{some, Reply};
use crate::session::{Res, Session};
use crate::timeline::Moment;
use pretend_core::arch::Arch;
use pretend_core::code::{Block, FxMap};
use pretend_core::cpu::{reg, Regs, Seen, V};
use pretend_core::interp::Observer;
use pretend_core::ir::Op;
use pretend_core::Cpu;
use pretend_os::machine::{Flow, Watcher};
use pretend_os::Machine;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fmt::Write;

/// Instructions in one answer.
const MOST: u64 = 100_000;
const LONGEST: usize = 16;
/// Accesses of one instruction, for example one that copies a whole buffer, and of one answer.
const MOST_SEEN: usize = 256;
const MOST_ACCESSES: usize = 1 << 20;

struct Step {
    at: u64,
    pc: u64,
    tid: u32,
    /// The bytes of the instruction, by number.
    code: u32,
    /// The start of its accesses in the list of all.
    from: usize,
    left_out: usize,
}

#[derive(Clone)]
struct State {
    regs: Vec<u64>,
    flags: u64,
    vecs: Vec<V>,
}

/// The registers that a program can see.
#[derive(Default)]
struct Kept {
    regs: Vec<(u8, String)>,
    vecs: Vec<(u8, String)>,
}

impl State {
    /// Everything, as if it had changed.
    fn changes(&self, arch: Arch) -> Vec<Change> {
        let vecs = self.vecs.iter().enumerate().filter(|x| *x.1 != V::default());
        let flags = (arch == Arch::X86).then_some(Change::Flags(self.flags));
        let regs = self.regs.iter().enumerate().map(|(i, v)| Change::Reg(i, *v));
        regs.chain(vecs.map(|(i, v)| Change::Vec(i, *v))).chain(flags).collect()
    }

    fn of(r: &Regs, keep: &Kept) -> State {
        State {
            regs: keep.regs.iter().map(|k| r.r[k.0 as usize]).collect(),
            flags: if r.arch == Arch::X86 { r.arith() } else { 0 },
            vecs: keep.vecs.iter().map(|k| r.half(k.0 as usize)).collect(),
        }
    }
}

enum Change {
    Reg(usize, u64),
    Flags(u64),
    Vec(usize, V),
}

struct Recorder {
    steps: Vec<Step>,
    codes: Vec<(u64, [u8; LONGEST])>,
    known: FxMap<u64, u32>,
    seen: Vec<(u64, u8, bool, V)>,
    /// Number of the step that changed something.
    changes: Vec<(u32, Change)>,
    keep: Kept,
    old: State,
    /// Threads that wait, with their registers and last step.
    others: HashMap<u32, (State, Option<u32>)>,
    last: Option<u32>,
    tid: u32,
    /// All registers of a thread, before the step with this number.
    starts: Vec<(usize, u32, State)>,
}

impl Recorder {
    fn compare(&mut self, r: &Regs) {
        let Some(step) = self.last else { return };
        for (i, k) in self.keep.regs.iter().enumerate() {
            let v = r.r[k.0 as usize];
            if std::mem::replace(&mut self.old.regs[i], v) != v {
                self.changes.push((step, Change::Reg(i, v)))
            }
        }
        if r.arch == Arch::X86 {
            let v = r.arith();
            if std::mem::replace(&mut self.old.flags, v) != v {
                self.changes.push((step, Change::Flags(v)))
            }
        }
        for (i, k) in self.keep.vecs.iter().enumerate() {
            let v = r.half(k.0 as usize);
            if std::mem::replace(&mut self.old.vecs[i], v) != v {
                self.changes.push((step, Change::Vec(i, v)))
            }
        }
    }

    fn saw(&mut self, c: &Cpu, seen: &[Seen]) {
        let Some(step) = self.steps.last_mut() else { return };
        for s in seen {
            if self.seen.len() - step.from >= MOST_SEEN {
                step.left_out += 1;
                continue;
            }
            let mut v = s.old;
            if s.write {
                c.peek(s.at, &mut v.bytes_mut()[..s.len as usize]);
            }
            self.seen.push((s.at, s.len, s.write, v))
        }
    }
}

impl Observer for Recorder {
    fn insn(&mut self, c: &mut Cpu, _: &Block, n: usize) -> bool {
        self.compare(&c.regs);
        if self.seen.len() > MOST_ACCESSES {
            return true;
        }
        let pc = c.regs.at();
        let mut b = [0; LONGEST];
        c.peek(pc, &mut b);
        let code = match self.known.get(&pc).copied().filter(|i| self.codes[*i as usize].1 == b) {
            Some(i) => i,
            None => {
                self.codes.push((pc, b));
                self.known.insert(pc, self.codes.len() as u32 - 1);
                self.codes.len() as u32 - 1
            }
        };
        self.last = Some(self.steps.len() as u32);
        self.steps.push(Step { at: c.icount + n as u64, pc, tid: self.tid, code, from: self.seen.len(), left_out: 0 });
        false
    }

    fn after(&mut self, c: &mut Cpu, _: &Op, seen: &[Seen]) {
        self.saw(c, seen)
    }
}

impl Watcher for Recorder {
    fn system(&mut self, m: &mut Machine, seen: &[Seen], _: &[Flow]) {
        self.saw(&m.cpu, seen);
        if m.tid() == self.tid {
            return;
        }
        let now = State::of(&m.cpu.regs, &self.keep);
        let (old, last) = self.others.remove(&m.tid()).unwrap_or_else(|| {
            self.starts.push((self.steps.len(), m.tid(), now.clone()));
            (now, None)
        });
        let old = std::mem::replace(&mut self.old, old);
        self.others.insert(self.tid, (old, std::mem::replace(&mut self.last, last)));
        self.tid = m.tid()
    }
}

/// A number up to 8 bytes, otherwise the bytes in the order of memory.
fn value(o: &mut String, v: &V, len: usize, swapped: bool) {
    let b = &v.bytes()[..len.min(32)];
    if len > 8 {
        _ = write!(o, "\"{}\"", crate::say::plain(b));
        return;
    }
    let add = |n: u64, x: &u8| n << 8 | *x as u64;
    let n = if swapped { b.iter().fold(0, add) } else { b.iter().rev().fold(0, add) };
    _ = write!(o, "{n}")
}

fn state(o: &mut String, changes: &[&Change], keep: &Kept) {
    let mut part = |name: &str, list: Vec<String>| {
        if !list.is_empty() {
            _ = write!(o, ",\"{name}\":{{{}}}", list.join(","))
        }
    };
    let reg = |c: &&Change| if let Change::Reg(i, v) = c { Some(format!("\"{}\":{v}", keep.regs[*i].1)) } else { None };
    let vec = |c: &&Change| match c {
        Change::Vec(i, v) => Some(format!("\"{}\":\"{}\"", keep.vecs[*i].1, crate::say::plain(v.bytes()))),
        _ => None,
    };
    part("regs", changes.iter().filter_map(reg).collect());
    part("vectors", changes.iter().filter_map(vec).collect());
    if let Some(f) = changes.iter().find_map(|c| if let Change::Flags(f) = c { Some(f) } else { None }) {
        _ = write!(o, ",\"flags\":{f}")
    }
}

impl Session {
    fn text_of(&mut self, pc: u64, code: &[u8; LONGEST]) -> String {
        let mut now = [0; LONGEST];
        self.m.cpu.peek(pc, &mut now);
        if now == *code {
            return self.lasting_text(pc);
        }
        // the program has changed this code since
        let at = pc | self.way_of_code(pc);
        let c = &self.m.cpu;
        pretend_text::read(&c.regs, c.profile.feat, at, code).map_or("not readable".into(), |i| i.text)
    }

    pub fn save_steps(&mut self, a: &Value) -> Res<Reply> {
        let at = match a["at"].as_str() {
            Some(m) => self.moment(m)?,
            None => self.cur,
        };
        let wish = a["count"].as_u64().unwrap_or(MOST);
        let n = wish.min(MOST);
        let tip = self.line.branch(at.branch).tip();
        self.goto(at)?;
        let r = &self.m.cpu.regs;
        let (arch, swapped) = (r.arch, r.big());
        let mut keep = Kept::default();
        keep.regs = self.plain_regs().into_iter().map(|k| (k, self.reg_name(k as usize))).collect();
        match arch {
            Arch::X86 => {
                keep.vecs = (0..16).map(|k| (k, format!("ymm{k}"))).collect();
                if self.m.cpu.profile.has_avx512() {
                    let up = reg::VECS as u8;
                    keep.vecs.extend((0..16).map(|k| (reg::V16 + k, format!("ymm{}", k + 16))));
                    let slot = |k: u8| if k < 16 { k } else { k - 16 + reg::V16 };
                    keep.vecs.extend((0..32).map(|k| (slot(k) + up, format!("zmm{k}_high"))));
                    keep.regs.extend((0..8).map(|k| (reg::K0 + k, format!("k{k}"))))
                }
            }
            _ => {
                keep.regs.extend((reg::FN..=reg::FV).zip(["n", "z", "c", "v"].map(String::from)));
                let all = (0..reg::VECS as u8).map(|k| (k, vec_text(arch, k)));
                keep.vecs = all.filter(|k| !k.1.starts_with("vector ")).collect()
            }
        }
        let first = State::of(&self.m.cpu.regs, &keep);
        let tid = self.m.tid();
        let mut w = Recorder {
            steps: vec![],
            codes: vec![],
            known: Default::default(),
            seen: vec![],
            changes: vec![],
            keep,
            old: first.clone(),
            others: HashMap::new(),
            last: None,
            tid,
            starts: vec![(0, tid, first)],
        };
        let end = self.follow(at, Moment { at: tip.at.min(at.at.saturating_add(n)), ..tip }, &mut w)?;
        w.compare(&self.m.cpu.regs);
        w.changes.sort_by_key(|c| c.0);
        let texts: Vec<String> = w.codes.iter().map(|(pc, b)| self.text_of(*pc, b)).collect();
        let texts: Vec<String> = texts.into_iter().map(|t| Value::from(t).to_string()).collect();

        let mut o = String::with_capacity(w.steps.len() * 160);
        let mut k = 0;
        for (i, s) in w.steps.iter().enumerate() {
            for (_, tid, all) in w.starts.iter().filter(|x| x.0 == i) {
                _ = write!(o, "{{\"start\":{},\"thread\":{tid}", s.at);
                state(&mut o, &all.changes(arch).iter().collect::<Vec<_>>(), &w.keep);
                o += "}\n"
            }
            _ = write!(o, "{{\"at\":{},\"pc\":{},\"thread\":{},\"text\":{}", s.at, s.pc, s.tid, texts[s.code as usize]);
            let mut mine = vec![];
            while w.changes.get(k).is_some_and(|c| c.0 as usize == i) {
                mine.push(&w.changes[k].1);
                k += 1
            }
            state(&mut o, &mine, &w.keep);
            let seen = &w.seen[s.from..w.steps.get(i + 1).map_or(w.seen.len(), |n| n.from)];
            for (name, write) in [("reads", false), ("writes", true)] {
                let mut list = seen.iter().filter(|x| x.2 == write).peekable();
                if list.peek().is_none() {
                    continue;
                }
                _ = write!(o, ",\"{name}\":[");
                for (j, x) in list.enumerate() {
                    _ = write!(o, "{}[{},{},", if j > 0 { "," } else { "" }, x.0, x.1);
                    value(&mut o, &x.3, x.1 as usize, swapped);
                    o.push(']')
                }
                o.push(']')
            }
            if s.left_out > 0 {
                _ = write!(o, ",\"left_out\":{}", s.left_out)
            }
            o += "}\n"
        }
        let done = w.steps.len() as u64;
        let mut r = Reply::new(format!("{} from {}", some(done, "instruction"), self.full(at)));
        let next = Some(end).filter(|m| m.at < tip.at);
        r.put("steps", done).put("then", next.map(|m| self.name(m)));
        r.put("raw", json!({"b64": b64(o.as_bytes()), "kind": "application/x-ndjson", "name": "steps.jsonl"}));
        match next {
            Some(m) => {
                r.next(format!(
                    "pretend trace {} steps --at {} --count {wish} --save FILE goes on",
                    self.id,
                    self.name(m)
                ));
            }
            None => r.gaps.push("what comes after, it has not run yet".into()),
        }
        Ok(r)
    }
}
