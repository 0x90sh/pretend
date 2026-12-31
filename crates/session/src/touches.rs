//! `trace x:ADDRESS:LENGTH`: every access to a range of memory, and what the program did first with
//! the value it read there, however often that was copied in between.

use crate::origin::Target;
use crate::say::{count, some, Reply};
use crate::session::{Res, Session};
use crate::timeline::Moment;
use pretend_core::arch::WIDE_MEM;
use pretend_core::code::Block;
use pretend_core::cpu::{reg, Seen};
use pretend_core::interp::Observer;
use pretend_core::ir::{arg, Op, K};
use pretend_core::shade::{Regset, Shades};
use pretend_core::vec::wide;
use pretend_core::Cpu;
use pretend_os::machine::{Flow, Watcher};
use pretend_os::Machine;
use serde_json::{json, Value};

/// The label of the range itself. A value from access `n` has the label `n + 2`.
const RANGE: u32 = 1;
const MOST_ROWS: usize = 100_000;
const MOST_BYTES: u64 = 1 << 16;

#[derive(Clone, Copy)]
struct Then {
    at: u64,
    pc: u64,
    other: u64,
    result: u64,
    sz: u8,
    alone: bool,
}

#[derive(Clone, Copy)]
struct Touch {
    at: u64,
    pc: u64,
    from: u64,
    len: u64,
    write: bool,
    system: bool,
    value: u64,
    then: Option<Then>,
}

struct Touches {
    from: u64,
    to: u64,
    shades: Box<Shades>,
    regs: [u32; reg::COUNT],
    vecs: [u32; reg::VECS],
    rows: Vec<Touch>,
    old: (u64, u64),
    at: u64,
    pc: u64,
}

impl Touches {
    fn new(from: u64, len: u64, m: &Machine) -> Touches {
        let mut shades = Box::<Shades>::default();
        shades.process(m.pid());
        (0..len).for_each(|i| shades.set(from + i, RANGE));
        Touches {
            from,
            to: from + len,
            shades,
            regs: [0; reg::COUNT],
            vecs: [0; reg::VECS],
            rows: vec![],
            old: (0, 0),
            at: 0,
            pc: 0,
        }
    }

    fn swap(&mut self, c: &mut Cpu) {
        if let Some(s) = &mut c.shades {
            std::mem::swap(s, &mut self.shades)
        }
    }

    fn meets(&self, at: u64, len: u64) -> bool {
        at < self.to && at + len > self.from
    }

    fn touched(&mut self, c: &mut Cpu, s: &Seen, system: bool) -> u32 {
        let (a, b) = (s.at.max(self.from), (s.at + s.len as u64).min(self.to));
        let mut v = [0; 8];
        c.peek(a, &mut v[..(b - a).min(8) as usize]);
        let value = u64::from_le_bytes(v);
        self.rows.push(Touch {
            at: self.at,
            pc: self.pc,
            from: a,
            len: b - a,
            write: s.write,
            system,
            value,
            then: None,
        });
        self.rows.len() as u32 + 1
    }

    fn label(&self, at: u64, len: usize) -> u32 {
        self.shades.read(at, len).map_or(0, |d| d.into_iter().find(|x| *x > RANGE).unwrap_or(0))
    }

    fn store(&mut self, s: &Seen, label: u32) {
        for i in 0..s.len as u64 {
            let at = s.at + i;
            if !self.meets(at, 1) && self.shades.get(at) != label {
                self.shades.set(at, label)
            }
        }
    }

    fn set(&mut self, r: u8, label: u32) {
        if r != reg::ZERO {
            self.regs[r as usize] = label
        }
    }

    fn used(&mut self, label: u32, other: u64, result: u64, sz: u8, alone: bool) {
        let then = Then { at: self.at, pc: self.pc, other, result, sz, alone };
        if let Some(r) = self.rows.get_mut(label.wrapping_sub(2) as usize) {
            r.then.get_or_insert(then);
        }
    }

    fn memory(&mut self, c: &mut Cpu, o: &Op, seen: &[Seen]) {
        let vector = matches!(o.k, K::VLoad | K::VStore | K::Big);
        let mut all = 0;
        for s in seen {
            let mut label = if s.write {
                if vector {
                    self.vecs[o.d as usize]
                } else {
                    self.regs[o.d as usize]
                }
            } else {
                self.label(s.at, s.len as usize)
            };
            if self.meets(s.at, s.len as u64) {
                let own = self.touched(c, s, false);
                label = if s.write { label } else { own }
            }
            if s.write {
                self.store(s, label)
            } else if vector {
                all = label.max(all);
                self.vecs[o.d as usize] = all
            } else {
                self.set(o.d, label)
            }
        }
    }
}

impl Observer for Touches {
    const SPARSE: bool = true;

    fn live(&self) -> Regset {
        let bits = |l: &[u32]| l.iter().enumerate().fold(0, |s, (i, x)| s | ((*x != 0) as u64) << i);
        Regset { r: bits(&self.regs), v: bits(&self.vecs) }
    }

    fn passed(&mut self, new: Regset) {
        let clear =
            |l: &mut [u32], m: u64| l.iter_mut().enumerate().filter(|x| m >> x.0 & 1 == 1).for_each(|x| *x.1 = 0);
        clear(&mut self.regs, new.r);
        clear(&mut self.vecs, new.v)
    }

    fn insn(&mut self, c: &mut Cpu, _: &Block, n: usize) -> bool {
        (self.at, self.pc) = (c.icount + n as u64, c.regs.at());
        self.rows.len() >= MOST_ROWS
    }

    fn before(&mut self, c: &mut Cpu, o: &Op) {
        let at = |r: u8| c.regs.r[r as usize % reg::COUNT];
        self.old = (at(o.a), at(o.b))
    }

    fn after(&mut self, c: &mut Cpu, o: &Op, seen: &[Seen]) {
        match o.k {
            K::Load | K::VLoad | K::LoadIf | K::Store | K::VStore | K::StoreIf => {
                self.swap(c);
                self.memory(c, o, seen);
                self.swap(c)
            }
            K::Big if o.v == WIDE_MEM => {
                self.swap(c);
                self.memory(c, o, seen);
                self.swap(c)
            }
            K::Help | K::Big => {
                self.swap(c);
                for s in seen {
                    if self.meets(s.at, s.len as u64) {
                        self.touched(c, s, false);
                    }
                    if s.write {
                        self.store(s, 0)
                    }
                }
                self.swap(c)
            }
            K::Fn if wide::clears(o) => {}
            K::V | K::Fn => {
                let v = |r: u8| self.vecs.get(r as usize).copied().unwrap_or(0);
                let how = if o.k == K::Fn { o.args() } else { [arg::V; 4] };
                let of = |r: u8, how: u8| if how == arg::R { self.regs[r as usize] } else { v(r) };
                let old = if how[0] == arg::VV { v(o.d) } else { 0 };
                let l = of(o.a, how[1]).max(of(o.b, how[2])).max(of(o.c, how[3])).max(old);
                if how[0] == arg::R {
                    return self.set(o.d, l);
                }
                if (o.d as usize) < reg::VECS {
                    self.vecs[o.d as usize] = l
                }
            }
            K::Probe => {}
            K::Fl | K::SetFl => {
                let l = self.regs[o.a as usize];
                if l != 0 {
                    self.used(l, self.old.1, c.regs.r[o.d as usize], o.sz, o.k == K::SetFl)
                }
            }
            K::Mov | K::Sext8 | K::Sext16 | K::Sext32 | K::High8 => self.set(o.d, self.regs[o.a as usize]),
            K::Merge8 | K::Merge8h | K::Merge16 | K::Merge32 => {
                let l = self.regs[o.a as usize].max(self.regs[o.d as usize]);
                self.set(o.d, l)
            }
            _ => {
                let one = matches!(o.k, K::Not | K::Neg | K::Bswap | K::Inc | K::Dec);
                let b = if o.im && o.k != K::Lea { 0 } else { self.regs[o.b as usize % reg::COUNT] };
                let (a, own) = (self.regs[o.a as usize % reg::COUNT], if one { 0 } else { b });
                if a != 0 || own != 0 {
                    let result = c.regs.r[o.d as usize % reg::COUNT];
                    let second = if o.im && o.k != K::Lea { o.imm as u64 } else { self.old.1 };
                    if a != 0 {
                        self.used(a, second, result, o.sz, one)
                    }
                    if own != 0 && own != a {
                        self.used(own, self.old.0, result, o.sz, false)
                    }
                }
                self.set(o.d, 0)
            }
        }
    }
}

impl Watcher for Touches {
    fn system(&mut self, m: &mut Machine, seen: &[Seen], flows: &[Flow]) {
        self.swap(&mut m.cpu);
        self.at = m.cpu.icount.saturating_sub(1);
        self.pc = m.cpu.regs.at();
        self.regs = [0; reg::COUNT];
        self.vecs = [0; reg::VECS];
        self.shades.process(m.pid());
        for s in seen {
            if self.meets(s.at, s.len as u64) {
                self.touched(&mut m.cpu, s, true);
            }
            if s.write {
                self.store(s, 0)
            }
        }
        let (from, to) = (self.from, self.to);
        for f in flows.iter().filter(|f| f.at < to && f.at + f.len > from) {
            let len = f.len.min(255) as u8;
            self.touched(&mut m.cpu, &Seen { at: f.at.max(from), len, write: f.into, old: Default::default() }, true);
        }
        self.swap(&mut m.cpu)
    }
}

impl Session {
    pub fn trace_touches(&mut self, what: &str, a: &Value, max: usize) -> Res<Reply> {
        let at = match a["at"].as_str() {
            Some(m) => self.moment(m)?,
            None => self.cur,
        };
        self.goto(at)?;
        let Target::Mem(from, len) = self.target(what)? else {
            return Err("give a range of memory: x:ADDRESS:LENGTH".into());
        };
        if len > MOST_BYTES {
            return Err(format!("too long, ask for at most {} at once", some(MOST_BYTES, "byte")));
        }
        let to = match a["until"].as_str() {
            Some(m) => self.moment(m)?,
            None => self.line.branch(at.branch).tip(),
        };
        let first = self.since(a["from"].as_str().unwrap_or("main"), to.branch)?;
        let first = if first.at >= to.at { Moment { branch: to.branch, at: 0 } } else { first };
        self.goto(first)?;
        let mut t = Touches::new(from, len, &self.m);
        self.m.cpu.shades = Some(std::mem::take(&mut t.shades));
        let end = self.follow(first, to, &mut t);
        self.m.cpu.shades = None;
        let end = end?;
        self.goto(end)?;
        let rows = t.rows;
        let mut r = Reply::new(format!(
            "{} to {what} from {} to {}",
            some(rows.len() as u64, "access"),
            self.name(first),
            self.full(end)
        ));
        let hex = |v: u64, n: u64| format!("{:#x}", v & pretend_core::cpu::mask(n.min(8) as u8));
        let place = |r: &Touch| {
            if r.len == 1 {
                format!("+{}", r.from - from)
            } else {
                format!("+{}..+{}", r.from - from, r.from - from + r.len - 1)
            }
        };
        let mut data = vec![];
        let mut groups: Vec<Vec<usize>> = vec![];
        for (i, x) in rows.iter().enumerate() {
            let key = |r: &Touch| (r.pc, r.write, r.then.map(|t| t.pc));
            match groups.iter_mut().find(|g| rows.len() > max && key(&rows[g[0]]) == key(x)) {
                Some(g) => g.push(i),
                None => groups.push(vec![i]),
            }
            data.push(json!({
                "at": x.at, "pc": x.pc, "address": x.from, "length": x.len, "write": x.write, "value": x.value,
                "then": x.then.map(|t| json!({"at": t.at, "pc": t.pc, "with": t.other, "gives": t.result})),
            }))
        }
        for g in &groups {
            let x = rows[g[0]];
            let l = rows[g[g.len() - 1]];
            let insn = if x.system { "the system".into() } else { self.insn_text(x.pc) };
            let mut line = format!(
                "{:>14}  {:#x}  {insn:<28} {} {}{} {}",
                count(x.at),
                x.pc,
                if x.write { "writes" } else { "reads" },
                place(&x),
                if x.write { " =" } else { ":" },
                hex(x.value, x.len)
            );
            if let Some(t) = x.then {
                let own =
                    if t.pc == x.pc { String::new() } else { format!("{:#x}  {}   ", t.pc, self.insn_text(t.pc)) };
                line += &match t.alone {
                    true => format!("   then {own}gives {}", hex(t.result, t.sz as u64)),
                    false => {
                        format!("   then {own}with {} gives {}", hex(t.other, t.sz as u64), hex(t.result, t.sz as u64))
                    }
                }
            }
            if g.len() > 1 {
                line += &format!("   {} times, last {} {}", count(g.len() as u64), place(&l), hex(l.value, l.len))
            }
            r.line(line);
        }
        r.put("rows", data).put("total", rows.len());
        r.cut(max, "--lines with a higher number, --from or --until");
        r.sure = "exact for this run".into();
        if end.at < to.at && rows.len() >= MOST_ROWS {
            r.partly(format!("the list was full at {}. --from starts later", self.name(end)));
        }
        if a["from"].is_null() && first.at > 0 {
            r.gaps.push("accesses before main, --from start includes them".into())
        }
        r.next(format!("pretend origin {} {what} --to uses   what became of the values", self.id));
        Ok(r)
    }
}
