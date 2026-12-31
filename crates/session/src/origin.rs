//! `origin`: who wrote a value, what influenced it and where an input goes. All of it is worked out
//! by replaying recorded stretches under a watcher.

use crate::back::{Before, Once};
use crate::expr::{self, Expr};
use crate::labels::{
    along, sets_flags, Apart, Asked, From, Id, Labels, Row, Source, Tracker, Use, MOST_APART, VECTORS,
};
use crate::names::Names;
use crate::names::Own;
use crate::say::{count, some, text, Reply};
use crate::session::{Res, Session};
use crate::stack::{Call, Walker};
use crate::timeline::{Halt, Limits, Moment, Search, Until};
use crate::why::{Part, Say};
use iced_x86::OpKind;
use pretend_core::arch::uses::{self, Spot};
use pretend_core::arch::{Arch, Slot};
use pretend_core::code::Block;
use pretend_core::cpu::{reg, Seen, V};
use pretend_core::interp::Observer;
use pretend_core::ir::{arg, Help, Op, Out, Term, K};
use pretend_core::lift::On;
use pretend_core::shade::Regset;
use pretend_core::vec::wide;
use pretend_core::{Cpu, Regs};
use pretend_os::event::What;
use pretend_os::machine::{Flow, Place, Watcher};
use pretend_os::Machine;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, PartialEq)]
pub enum Target {
    Mem(u64, u64),
    /// Register, shift, width.
    Reg(u8, u8, u8),
    /// Vector register, first byte, width.
    Vec(u8, u8, u8),
    /// A register the processor itself saved: index in `Regs::sys`, first byte, width.
    Aside(u8, u8, u8),
    Flags,
}

pub struct Follow {
    pub t: Tracker,
    own: Own,
    names: Names,
    walker: Walker,
    knows: (u32, u32),
    pub from: BTreeMap<(Use, u64), (u64, Call)>,
    pub open: HashMap<u32, Vec<u64>>,
    sp: u64,
}

impl Follow {
    pub fn new(m: &mut Machine, names: &mut Names, from: Vec<From>, through: bool) -> Follow {
        let mut l = Labels::new(from, m);
        l.through = through;
        let own = names.own(m);
        let mut names = names.clone();
        let walker = names.walker(m);
        let knows = (m.pid(), m.sys.modules);
        Follow { t: Tracker::new(l), own, names, walker, knows, from: BTreeMap::new(), open: HashMap::new(), sp: 0 }
    }

    pub fn inside(&mut self, m: &Machine) {
        self.t.l.call = self.open.get(&m.tid()).and_then(|o| o.last()).copied().unwrap_or(0)
    }

    /// The text of a .NET string object, which is a type pointer, the length, the characters and a
    /// terminating zero.
    fn caller(&mut self, c: &mut Cpu) {
        let mut new = std::mem::take(&mut self.t.l.new_rows);
        if !self.open.is_empty() {
            return;
        }
        new.retain(|k| !self.own.has(k.1));
        if new.is_empty() || self.own.has(c.regs.at()) {
            return;
        }
        let k = c.regs.sp_reg();
        let sp = std::mem::replace(&mut c.regs.r[k], self.sp);
        let calls = self.walker.walk(c, 200, |a| self.own.has(a));
        c.regs.r[k] = sp;
        if let Some(call) = calls.last().filter(|l| self.own.has(l.ret)) {
            for k in new {
                self.from.insert(k, (c.icount, *call));
            }
        }
    }
}

fn managed_text(c: &mut Cpu, v: u64, b: &[u8]) -> Option<String> {
    let w = c.regs.bits as usize / 8;
    let n = expr::num(b.get(w..w + 4)?) as usize;
    if v % w as u64 != 0
        || !(1..1 << 20).contains(&n)
        || c.mem.region(expr::num(&b[..w])).is_none_or(|g| g.prot & pretend_core::mem::R == 0)
    {
        return None;
    }
    let at = v + w as u64 + 4;
    let mut end = [1u8; 2];
    if c.peek(at + 2 * n as u64, &mut end) < 2 || end != [0, 0] {
        return None;
    }
    let mut d = vec![0; 2 * n.min(60)];
    if c.peek(at, &mut d) < d.len() {
        return None;
    }
    let l: Vec<u16> = d.chunks_exact(2).map(|x| u16::from_le_bytes([x[0], x[1]])).collect();
    let s = String::from_utf16(&l)
        .ok()
        .filter(|s| s.chars().all(|c| !c.is_control() || matches!(c, '\t' | '\r' | '\n')))?;
    Some(if n > 60 { format!("{s:?}...({n})") } else { format!("{s:?}") })
}

pub fn managed_string(c: &mut Cpu, v: u64) -> Option<String> {
    let mut b = [0; 16];
    let n = if v > 0xffff { c.peek(v, &mut b) } else { 0 };
    managed_text(c, v, &b[..n])
}

pub fn managed_texts(c: &mut Cpu, v: u64) -> Option<String> {
    let w = c.regs.bits as usize / 8;
    let mut b = vec![0; 2 * w];
    if v < 0x1_0000 || c.peek(v, &mut b) < b.len() {
        return None;
    }
    let n = expr::num(&b[w..]);
    if !(1..=16).contains(&n) {
        return None;
    }
    let one = |i: u64| {
        let x = expr::peek_n(c, v + (2 + i) * w as u64, w)?;
        let mut b = [0; 64];
        let k = c.peek(x, &mut b);
        if x == 0 {
            Some("null".into())
        } else {
            managed_text(c, x, &b[..k])
        }
    };
    let v: Vec<String> = (0..n).map(one).collect::<Option<_>>()?;
    Some(format!("{{{}}}", v.join(", ")))
}

pub fn managed_bytes(c: &mut Cpu, v: u64) -> Option<String> {
    let w = c.regs.bits as usize / 8;
    let mut b = vec![0; 2 * w];
    if v < 0x1_0000 || c.peek(v, &mut b) < b.len() {
        return None;
    }
    let n = expr::num(&b[w..]);
    let mut d = vec![0; n.min(24) as usize];
    if n > 1 << 30 || c.peek(v + 2 * w as u64, &mut d) < d.len() {
        return None;
    }
    let t = crate::say::hex(&d);
    Some(if n > 24 { format!("<{t} … ({n})>") } else { format!("<{t}>") })
}

pub fn value_text(c: &mut Cpu, v: u64) -> String {
    any_text(c, v).filter(|t| t.1).map_or(format!("{v:#x}"), |t| t.0)
}

/// The text at an address, and whether it hardly can be anything else.
pub fn any_text(c: &mut Cpu, v: u64) -> Option<(String, bool)> {
    let mut b = [0u8; 64];
    let n = if v > 0xffff { c.peek(v, &mut b) } else { 0 };
    let b = &b[..n];
    if let Some(t) = managed_text(c, v, b) {
        return Some((t, true));
    }
    let good = |x: &u8| (32..127).contains(x) || matches!(x, 9 | 10 | 13);
    let k = b.iter().take_while(|x| good(x)).count();
    let w = c.regs.bits as usize / 8;
    let long = b.chunks_exact(2).take_while(|x| good(&x[0]) && x[1] == 0).count();
    // code hardly ever looks like a text of this length, and programs in memory keep both together
    let sure = k >= 6 || long >= 4 && b.get(2 * long..2 * long + 2).is_none_or(|z| z == [0, 0]);
    let odd = !sure && {
        let code = c.mem.region(v).is_some_and(|g| g.prot & pretend_core::mem::X != 0);
        code || b.len() >= w && c.mem.region(expr::num(&b[..w])).is_some()
    };
    if k >= 2 && (k == b.len() || b[k] == 0) || k >= 6 {
        return Some((text(&b[..k], 60), !odd));
    }
    let w = long;
    if w >= 2 && b.get(2 * w..2 * w + 2).is_none_or(|z| z == [0, 0]) {
        let t: Vec<u8> = b.chunks_exact(2).take(w).map(|x| x[0]).collect();
        return Some((format!("L{}", text(&t, 60)), !odd));
    }
    if k == 1 && b.get(1) == Some(&0) && b[0] >= 32 {
        return Some((text(&b[..1], 60), !odd));
    }
    None
}

impl Observer for Follow {
    const SPARSE: bool = true;
    fn live(&self) -> Regset {
        self.t.live()
    }

    fn passed(&mut self, new: Regset) {
        self.t.passed(new)
    }

    fn insn(&mut self, c: &mut Cpu, b: &Block, n: usize) -> bool {
        self.sp = c.regs.sp();
        self.t.insn(c, b, n)
    }

    fn before(&mut self, c: &mut Cpu, o: &Op) {
        self.t.before(c, o)
    }

    fn after(&mut self, c: &mut Cpu, o: &Op, seen: &[Seen]) {
        self.t.after(c, o, seen);
        if !self.t.l.new_rows.is_empty() {
            self.caller(c)
        }
    }

    fn end(&mut self, c: &mut Cpu, b: &Block) {
        self.t.end(c, b);
        if !self.t.l.new_rows.is_empty() {
            self.caller(c)
        }
    }
}

impl Watcher for Follow {
    fn system(&mut self, m: &mut Machine, seen: &[Seen], flows: &[Flow]) {
        self.t.system(m, seen, flows);
        if !self.open.is_empty() {
            self.inside(m)
        }
        if !self.t.l.new_rows.is_empty() {
            self.sp = m.cpu.regs.sp();
            self.caller(&mut m.cpu)
        }
        let now = (m.pid(), m.sys.modules);
        if now != self.knows {
            self.knows = now;
            self.walker = self.names.walker(m);
            self.own.loaded(m)
        }
    }
}

/// Looks at every operation, to check the fast path against (`watch_all`).
struct Slow<'a>(&'a mut Follow);
impl Observer for Slow<'_> {
    fn insn(&mut self, c: &mut Cpu, b: &Block, n: usize) -> bool {
        self.0.insn(c, b, n)
    }

    fn before(&mut self, c: &mut Cpu, o: &Op) {
        self.0.before(c, o)
    }

    fn after(&mut self, c: &mut Cpu, o: &Op, seen: &[Seen]) {
        self.0.after(c, o, seen)
    }

    fn end(&mut self, c: &mut Cpu, b: &Block) {
        self.0.end(c, b)
    }
}

impl Watcher for Slow<'_> {
    fn system(&mut self, m: &mut Machine, seen: &[Seen], flows: &[Flow]) {
        self.0.system(m, seen, flows)
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Writer {
    pub at: u64,
    pub pc: u64,
    pub system: bool,
    pub place: Option<Place>,
}

struct Writes {
    from: u64,
    last: Vec<Option<Writer>>,
    all: Option<Vec<(Writer, u64, u64, u64)>>,
    total: u64,
    at: u64,
}

impl Writes {
    fn wrote(&mut self, c: &mut Cpu, at: u64, len: u64, w: Writer) {
        let end = self.from + self.last.len() as u64;
        if at < end && at + len > self.from {
            let (a, b) = (at.max(self.from), (at + len).min(end));
            self.last[(a - self.from) as usize..(b - self.from) as usize].fill(Some(w));
            self.total += 1;
            if let Some(v) = self.all.as_mut().filter(|v| v.len() < 100_000) {
                let mut x = [0; 8];
                let n = (b - a).min(8) as usize;
                c.peek(a, &mut x[..n]);
                v.push((w, a, b - a, u64::from_le_bytes(x)))
            }
        }
    }
}

impl Observer for Writes {
    fn insn(&mut self, c: &mut Cpu, _: &Block, n: usize) -> bool {
        self.at = c.icount + n as u64;
        false
    }

    fn after(&mut self, c: &mut Cpu, _: &Op, seen: &[Seen]) {
        let w = Writer { at: self.at, pc: c.regs.at(), system: false, place: None };
        for s in seen.iter().filter(|s| s.write) {
            self.wrote(c, s.at, s.len as u64, w)
        }
    }
}

impl Watcher for Writes {
    fn system(&mut self, m: &mut Machine, seen: &[Seen], flows: &[Flow]) {
        let w = Writer { at: m.cpu.icount.saturating_sub(1), pc: m.cpu.regs.at(), system: true, place: None };
        for s in seen.iter().filter(|s| s.write) {
            self.wrote(&mut m.cpu, s.at, s.len as u64, w)
        }
        for f in flows.iter().filter(|f| f.into) {
            let from = self.from;
            for (i, x) in self.last.iter_mut().enumerate() {
                let a = from + i as u64;
                if a >= f.at && a < f.at + f.len {
                    *x = Some(Writer { place: Some(crate::labels::along(f.place, a - f.at)), ..w })
                }
            }
        }
    }
}

const FLAGS: Spot = Spot::State(0);
struct Setter {
    spot: Spot,
    tid: u32,
    on: bool,
    at: u64,
    value: V,
    kept: bool,
    big: Option<(Op, Box<Regs>)>,
    called: bool,
    last: Option<Writer>,
}

impl Setter {
    fn new(spot: Spot, m: &Machine, tid: u32) -> Setter {
        let mut s = Setter {
            spot,
            tid,
            on: m.tid() == tid,
            at: 0,
            value: V::default(),
            kept: false,
            big: None,
            called: false,
            last: None,
        };
        s.value = s.own(m);
        s
    }

    fn of(&self, r: &Regs) -> V {
        match self.spot {
            Spot::V(i) => r.half(i as usize),
            Spot::Sys(i) => V([r.sys[i as usize], 0, 0, 0]),
            Spot::R(i) => V([r.r[i as usize], 0, 0, 0]),
            _ if r.arch == Arch::X86 => V([r.fl_k, r.fl_a, r.fl_b, r.fl_r]),
            _ => {
                let mut v = [0; 4];
                r.r[reg::FN as usize..].iter().enumerate().for_each(|(i, x)| v[i & 3] ^= x.rotate_left(i as u32 & !3));
                V(v)
            }
        }
    }

    fn changed(&mut self, r: &Regs) -> bool {
        if let Spot::R(i) = self.spot {
            return std::mem::replace(&mut self.value.0[0], r.r[i as usize]) != r.r[i as usize];
        }
        let v = self.of(r);
        std::mem::replace(&mut self.value, v) != v
    }

    fn own(&self, m: &Machine) -> V {
        if self.on {
            return self.of(&m.cpu.regs);
        }
        m.sys.threads.iter().find(|t| t.id == self.tid).map_or(self.value, |t| self.of(&t.regs))
    }

    #[inline(always)]
    fn names(&self, o: &Op) -> bool {
        matches!(o.k, K::Big | K::Help)
            || self.spot == FLAGS
            || matches!(self.spot, Spot::R(i) if i == o.d)
            || matches!(self.spot, Spot::V(i) if i % reg::VECS as u8 == o.d)
    }

    fn wrote(&self, o: &Op, seen: &[Seen]) -> bool {
        let spot = self.spot;
        let flags = |i: u8| spot == FLAGS && (reg::FN..reg::COUNT as u8).contains(&i);
        let (r, v) = (!self.kept && (spot == Spot::R(o.d) || flags(o.d)), !self.kept && spot == Spot::V(o.d));
        let is = |l: &[u8]| matches!(spot, Spot::R(i) if l.contains(&i));
        match o.k {
            K::Store | K::VStore | K::StoreIf | K::Probe | K::Fl | K::SetFl => false,
            K::LoadIf => r && !seen.is_empty(),
            K::VLoad => v,
            K::V => {
                let i = o.vop().info();
                i.flags && spot == FLAGS || !i.mm_d && if i.to_gpr { r } else { v && !i.flags }
            }
            K::Fn if o.args()[0] >= arg::V && wide::form(o).is_some() => {
                matches!(spot, Spot::V(i) if i == o.d + reg::VECS as u8 || i == o.d && !wide::clears(o))
            }
            K::Fn => v && o.args()[0] >= arg::V || r && o.args()[0] == arg::R,
            K::Big => self.big.as_ref().is_some_and(|(o, old)| {
                let Some(u) = uses::uses(o).filter(|_| !uses::skipped(o, old)) else { return false };
                let moves = if u.moves { uses::moves(o, old, seen) } else { None };
                let hit = |s: Spot| s == spot || matches!(s, Spot::R(i) if flags(i));
                u.sure && u.writes.iter().any(|p| hit(p.spot)) || moves.iter().flatten().any(|m| hit(m.to.spot))
            }),
            K::Help => match o.help() {
                Help::VMem => v && seen.iter().all(|s| !s.write),
                Help::Div => is(&[reg::RAX]) || is(&[reg::RDX]) && o.sz > 1,
                Help::Rdtsc | Help::Rdtscp => is(&[reg::RAX, reg::RDX]),
                Help::Cpuid => is(&[reg::RAX, reg::RCX, reg::RDX, reg::RBX]),
                Help::Rdrand | Help::Rdseed | Help::Rdpid | Help::GetSeg | Help::GetFx => r,
                Help::Str => o.c == 3 && is(&[reg::RAX]) && !seen.is_empty(),
                _ => false,
            },
            // a shift by a register can be a shift by 0, which leaves the flags alone
            _ => {
                r || spot == FLAGS
                    && sets_flags(o)
                    && (o.im || !matches!(o.k, K::Shl | K::Shr | K::Sar | K::Rol | K::Ror | K::Rcl | K::Rcr))
            }
        }
    }
}

impl Observer for Setter {
    fn insn(&mut self, c: &mut Cpu, _: &Block, n: usize) -> bool {
        self.at = c.icount + n as u64;
        self.called = false;
        false
    }

    fn end(&mut self, _: &mut Cpu, b: &Block) {
        self.called = is_call(&b.term)
    }

    fn before(&mut self, c: &mut Cpu, o: &Op) {
        if !self.names(o) {
            return;
        }
        self.kept = match o.k {
            K::Selz => o.d == if c.regs.r[o.c as usize] == 0 { o.a } else { o.b },
            K::Cmov => o.d == if c.regs.cond(o.c) { o.a } else { o.b },
            K::Fn => o.args()[3] == arg::R && uses::skipped(o, &c.regs),
            _ => false,
        };
        if o.k == K::Big {
            let old = Box::new(c.regs.clone());
            self.big = Some((uses::really(c, &old, o), old))
        }
    }

    fn after(&mut self, c: &mut Cpu, o: &Op, seen: &[Seen]) {
        if self.on && (self.changed(&c.regs) || self.names(o) && self.wrote(o, seen)) {
            self.last = Some(Writer { at: self.at, pc: c.regs.at(), system: false, place: None })
        }
    }
}

impl Watcher for Setter {
    fn system(&mut self, m: &mut Machine, _: &[Seen], _: &[Flow]) {
        let was = std::mem::replace(&mut self.on, m.tid() == self.tid);
        let new = self.own(m);
        let answered = self.called && was && self.on && has_system(m) && self.spot == Spot::R(answer(&m.cpu.regs));
        if answered || new != self.value {
            self.last =
                Some(Writer { at: m.cpu.icount.saturating_sub(1), pc: m.cpu.regs.at(), system: true, place: None })
        }
        self.value = new
    }
}

fn in_a_row(v: &[Option<Writer>]) -> u64 {
    let place = |w: &Option<Writer>| w.and_then(|w| w.place);
    let Some(from) = v.first().and_then(place) else { return 1 };
    v.iter().enumerate().take_while(|(i, w)| place(w) == Some(along(from, *i as u64))).count() as u64
}

/// Pieces of a search backward, the last one first. What wrote a place is mostly close, and running to
/// the start of a piece is far faster than watching every instruction. The pieces overlap a little, so
/// that a call and its result are in the same one.
fn back(from: u64, to: u64) -> Vec<(u64, u64)> {
    let (mut v, mut hi, mut n) = (vec![], to, 4_000);
    while hi > from {
        let lo = if (hi - from) / 5 * 4 > n { hi - n } else { from };
        v.push((lo.saturating_sub(8).max(from), hi));
        (hi, n) = (lo, (n * 100).min(20_000_000))
    }
    v
}

pub fn is_call(t: &Term) -> bool {
    matches!(t, Term::Out(Out::Syscall | Out::SyscallIf(_) | Out::Sysenter | Out::Int(0x80 | 0x2e), _))
}

pub fn answer(r: &Regs) -> u8 {
    r.arch.family().map_or(reg::RAX, |f| f.ret)
}

pub fn has_system(m: &Machine) -> bool {
    matches!(m.sys.os, pretend_os::Os::Linux(_) | pretend_os::Os::Windows(_))
}

pub fn outside() -> Vec<From> {
    vec![
        From::Env(None),
        From::Args(Some(0)),
        From::Args(None),
        From::Input,
        From::Typed,
        From::Net,
        From::File(None),
        From::Random,
        From::Time,
    ]
}

fn within<'a>(w: &'a str, name: &str) -> Option<&'a str> {
    Some(w.strip_prefix(name)?.strip_prefix('[')?.strip_suffix(']')?.trim_matches(['"', '\'']))
}

const MOST_BYTES: u64 = 16 << 20;

const WIDENED: &str = "which of the named bytes had no influence, small gaps between them were filled";

/// Runs up to this length are followed a second time, without addresses.
const TWICE: u64 = 300_000_000;

fn labels_of(l: &mut Labels, t: &Target) -> u32 {
    match t {
        Target::Mem(p, n) => (0..*n).fold(0, |s, i| {
            let x = l.mem(p + i);
            l.sets.union(s, x)
        }),
        Target::Reg(x, s, w) => l.reg(*x, *s, *w),
        Target::Vec(x, a, w) => l.vec(*x, *a, *w),
        Target::Aside(..) | Target::Flags => l.flags(),
    }
}

impl Session {
    pub fn follow<O: Watcher>(&mut self, from: Moment, to: Moment, obs: &mut O) -> Res<Moment> {
        self.goto(from)?;
        self.here = None;
        let t = Instant::now();
        // an observer can be slow, and the time is only looked at in between
        let mut step = 200_000;
        loop {
            let (part, begin) = (step, Instant::now());
            let next = (self.m.cpu.icount + part).min(to.at);
            let next = Moment { at: next, ..to };
            self.line.replay(&mut self.m, next, Some(obs))?;
            if self.m.cpu.icount < next.at {
                return Ok(Moment { at: self.m.cpu.icount, ..to });
            }
            if next.at >= to.at {
                self.m.cut();
                self.here = Some(to);
                return Ok(to);
            }
            if begin.elapsed().as_millis() < 300 {
                step = (2 * part).min(5_000_000)
            }
            if t.elapsed() > self.limits.time || self.brake.on() {
                let seen = Moment { at: self.m.cpu.icount, ..to };
                self.cut_off(seen, to);
                return Ok(seen);
            }
        }
    }

    pub fn target(&mut self, s: &str) -> Res<Target> {
        let t = self.target_of(s)?;
        match t {
            Target::Mem(_, n) if n > MOST_BYTES => {
                Err(format!("too long, the limit is {} MB at once", MOST_BYTES >> 20))
            }
            Target::Mem(a, n) if self.m.cpu.mem.wide && a >= 0xffff_8000_0000_0000 && a.checked_add(n).is_some() => {
                Ok(t)
            }
            Target::Mem(a, n) if a.checked_add(n).is_none_or(|e| e > pretend_core::mem::TOP) => {
                Err(format!("there is no program memory at {a:#x}"))
            }
            t => Ok(t),
        }
    }

    fn target_of(&mut self, s: &str) -> Res<Target> {
        let s = s.trim();
        if let Some(r) = s.strip_prefix("x:").or(s.strip_prefix("s:")) {
            let (a, n) = match r.rsplit_once(':') {
                Some((a, n)) => (a, self.addr(n)?),
                None => (r, 1),
            };
            return Ok(Target::Mem(self.addr(a)?, n.max(1)));
        }
        if let Some(crate::session::Note::Value(a, Some(n))) = self.notes.get(s) {
            return Ok(Target::Mem(*a, *n));
        }
        match self.expr(s)?.sized(self.m.cpu.regs.bits) {
            Expr::Reg(r, sh, w) => Ok(Target::Reg(r, sh, w)),
            Expr::Vec(r, a, w) => Ok(if s.contains('.') {
                Target::Vec(r, a, w)
            } else {
                Target::Vec(r, 0, if s.starts_with('y') { 32 } else { 16 })
            }),
            Expr::Slot(Slot::Flags, _) if matches!(self.m.cpu.regs.arch, Arch::Riscv | Arch::Mips) => {
                Err("this processor has no flags. Ask for the registers that were compared".into())
            }
            Expr::Flag(_) | Expr::Flags | Expr::Slot(Slot::Flags | Slot::Flag(_), _) => Ok(Target::Flags),
            Expr::Slot(Slot::R(r, ..), _) if r >= reg::FN => Ok(Target::Reg(r, 0, 8)),
            Expr::Mem(a, w, _) => {
                Ok(Target::Mem(a.eval(&mut self.m).ok_or("the address has no value here")?, w as u64))
            }
            Expr::Slot(..) => {
                Err(format!("{s:?} is combined from several places. Ask for the register or memory it was set from"))
            }
            Expr::Pc => {
                Err("ask for the value the jump used instead, for example origin \"[rsp-8]\" after a return".into())
            }
            Expr::Num(a) => Ok(Target::Mem(a, 1)),
            Expr::Arg(i) => {
                let windows = matches!(self.m.sys.os, pretend_os::Os::Windows(_));
                Ok(match expr::arg_place(&self.m.cpu.regs, windows, i as usize) {
                    expr::ArgIn::Reg(r) => Target::Reg(r, 0, 8),
                    expr::ArgIn::Mem(at) => Target::Mem(at, self.m.cpu.regs.word() as u64),
                })
            }
            _ => {
                Err(format!("{s:?} is a calculation. Ask for a register, memory such as [rsp+8], or x:address:length"))
            }
        }
    }

    fn source_name(&self, s: Source) -> (String, Option<u64>, u64) {
        let wide = if matches!(self.m.sys.os, pretend_os::Os::Windows(_)) { 2 } else { 1 };
        match s {
            Source::Place(Place::Input(a)) => ("stdin".into(), Some(a), 1),
            Source::Place(Place::File(id, a)) => (self.m.sys.world.files.path_of(id as _), Some(a), 1),
            Source::Place(Place::Stream(id, a)) => (self.stream_text(id), Some(a), 1),
            Source::Place(Place::Out(w, a)) => (format!("output {w}"), Some(a), 1),
            Source::Place(Place::Typed(a)) => ("typed".into(), Some(a), 2),
            Source::Place(Place::Random) => ("random numbers".into(), None, 1),
            Source::Place(Place::Time) => ("the clock".into(), None, 1),
            Source::Arg(i, a) => (format!("argument {i}"), Some(a), wide),
            Source::Env(i, a) => (format!("variable {}", self.env.get(i as usize).map_or("?", |n| n)), Some(a), wide),
            Source::Mem(a) => (format!("memory {a:#x}"), None, 1),
            Source::Reg(r, a) if r >= VECTORS => (expr::vec_text(self.m.cpu.regs.arch, r - VECTORS), Some(a), 1),
            Source::Reg(r, a) => (self.reg_name(r as usize), Some(a), 1),
            Source::Answer(..) => ("the result of a call".into(), None, 1),
            Source::Length => ("how many bytes were read".into(), None, 1),
            Source::Count => ("counted".into(), None, 1),
        }
    }

    pub fn source_text(&mut self, s: Source, n: u64) -> String {
        let (name, a, w) = self.source_name(s);
        match (s, a) {
            (Source::Mem(_), _) => format!("{name} ({})", some(n, "byte")),
            (Source::Reg(r, 0), _) if r < VECTORS && n == self.m.cpu.regs.bits as u64 / 8 => name,
            (_, None) => name,
            (_, Some(a)) => format!("{name} {}", ranges(&[(a, n)], w, 1)),
        }
    }

    pub fn stream_text(&self, id: u32) -> String {
        match self.m.sys.world.net.called.get(&id) {
            Some(n) => n.to_string(),
            None if id >> 31 == 0 => format!("pipe {id}"),
            None => format!("packets of socket {}", id & !(1 << 31)),
        }
    }

    fn sources_text(&mut self, l: &Labels, set: Id, max: usize) -> String {
        let mut v = l.sources(set);
        let length = v.len() > 1 && v.iter().any(|x| x.0 == Source::Length);
        let counted = v.len() > 1 && v.iter().any(|x| x.0 == Source::Count);
        v.retain(|x| !(length && x.0 == Source::Length || counted && x.0 == Source::Count));
        let mut groups: Vec<(String, Vec<(u64, u64)>, u64)> = vec![];
        for (s, n) in &v {
            let (name, a, w) = match s {
                Source::Mem(_) | Source::Reg(..) => (self.source_text(*s, *n), None, 1),
                s => self.source_name(*s),
            };
            match groups.iter_mut().find(|g| g.0 == name) {
                Some(g) => g.1.extend(a.map(|a| (a, *n))),
                None => groups.push((name, a.map(|a| (a, *n)).into_iter().collect(), w)),
            }
        }
        let each = if groups.len() == 1 { max * 4 } else { (max / 2).max(2) };
        let mut t: Vec<String> = vec![];
        for (who, parts, w) in groups.iter().take(max) {
            t.push(if parts.is_empty() { who.clone() } else { format!("{who} {}", ranges(parts, *w, each)) })
        }
        if groups.len() > max {
            t.push(format!("{} more", groups.len() - max))
        }
        format!(
            "{}{}{}",
            if counted { "counted from " } else { "" },
            t.join(", "),
            if length { AND_LENGTH } else { "" }
        )
    }

    pub fn stretches(&self, at: Moment, page: Option<&dyn Fn(u32, u64) -> bool>) -> Vec<(Moment, u64)> {
        let mut v = vec![];
        let mut to = at;
        loop {
            let b = self.line.branch(to.branch);
            let first = b.first();
            let mut hi = to.at;
            for c in b.cuts.iter().rev().filter(|c| c.from < to.at) {
                if c.to < hi {
                    v.push((Moment { branch: b.id, at: c.to }, hi));
                    hi = c.to
                }
                if page.is_none_or(|p| c.keys.iter().any(|k| p(k.0, k.1))) {
                    v.push((Moment { branch: b.id, at: c.from.max(first) }, hi.min(c.to)))
                }
                hi = c.from.min(hi)
            }
            if hi > first {
                v.push((Moment { branch: b.id, at: first }, hi))
            }
            match b.from {
                Some(f) => to = Moment { branch: f.branch, at: f.at.min(to.at) },
                None => return v,
            }
        }
    }

    pub fn writers(&mut self, at: Moment, from: u64, n: u64) -> Res<Vec<Option<Writer>>> {
        if n > 1 << 16 {
            return Err("too long, ask for at most 65,536 bytes at once".into());
        }
        self.goto(at)?;
        let pid = self.m.pid();
        let keys: Vec<u64> = (from >> 12..=(from + n - 1) >> 12).map(|v| self.m.cpu.mem.key(v)).collect();
        let shared = |k: u64| k >> 51 != 0;
        let has = move |p: u32, k: u64| keys.contains(&k) && (p == pid || shared(k));
        let list = self.stretches(at, Some(&has));
        let mut found: Vec<Option<Writer>> = vec![None; n as usize];
        let list = list
            .into_iter()
            .flat_map(|(a, to)| back(a.at, to).into_iter().map(move |p| (Moment { at: p.0, ..a }, p.1)));
        for (a, to) in list {
            let mut w = Writes { from, last: vec![None; n as usize], all: None, total: 0, at: 0 };
            let end = Moment { branch: a.branch, at: to };
            if self.follow(a, end, &mut w)?.at < to {
                return Err(format!(
                    "the search took longer than {} s, use a later moment or fewer bytes",
                    self.limits.time.as_secs()
                ));
            }
            for (f, x) in found.iter_mut().zip(&w.last) {
                if f.is_none() {
                    *f = *x
                }
            }
            if found.iter().all(|f| f.is_some()) {
                break;
            }
        }
        Ok(found)
    }

    /// What the next instruction or system call writes to a byte of memory.
    pub fn written_here(&mut self, at: Moment, addr: u64) -> Res<Option<Writer>> {
        let mut w = Writes { from: addr, last: vec![None], all: None, total: 0, at: 0 };
        self.follow(at, Moment { at: at.at + 1, ..at }, &mut w)?;
        Ok(w.last[0])
    }

    /// The instruction that set a register last. It gives up behind the snapshots that the budget reaches.
    pub fn setter_of(&mut self, at: Moment, t: &Target, left: &mut crate::whence::Budget) -> Res<Option<Writer>> {
        const NEAR: u64 = 20_000;
        let spot = match *t {
            Target::Reg(x, ..) => Spot::R(x),
            Target::Vec(x, ..) => Spot::V(x),
            Target::Aside(x, ..) => Spot::Sys(x),
            _ => return Ok(None),
        };
        self.goto(at)?;
        let tid = self.m.tid();
        let start = Moment { at: at.at.saturating_sub(NEAR), ..at };
        if !left.take(at.at - self.line.nearest(at).icount) {
            return Ok(None);
        }
        self.goto(start)?;
        let mut s = Setter::new(spot, &self.m, tid);
        self.follow(start, at, &mut s)?;
        Ok(s.last)
    }

    fn setter(&mut self, at: Moment, spot: Spot) -> Res<Option<Writer>> {
        self.goto(at)?;
        let tid = self.m.tid();
        let mut to = at.at;
        while to > 0 {
            self.brake.check()?;
            let start = self.line.nearest(Moment { at: to - 1, ..at }).icount;
            for (lo, hi) in back(start, to) {
                self.goto(Moment { at: lo, ..at })?;
                let mut s = Setter::new(spot, &self.m, tid);
                if self.follow(Moment { at: lo, ..at }, Moment { at: hi, ..at }, &mut s)?.at < hi {
                    return Err(format!(
                        "the search took longer than {} s, use a later moment",
                        self.limits.time.as_secs()
                    ));
                }
                if s.last.is_some() {
                    return Ok(s.last);
                }
            }
            to = start
        }
        Ok(None)
    }

    pub fn home(&self, at: Moment) -> Moment {
        let mut at = at;
        while let Some(f) = self.line.branch(at.branch).from.filter(|f| at.at <= f.at) {
            at.branch = f.branch
        }
        at
    }

    fn call_at(&mut self, at: Moment) -> Option<String> {
        let to = Moment { at: (at.at + 1).min(self.line.branch(at.branch).end), ..at };
        self.goto(to).ok()?;
        let e = self
            .m
            .sys
            .log
            .iter()
            .filter(|e| e.at == to.at || e.at == at.at)
            .filter(|e| matches!(e.what, What::Call { .. }))
            .last()
            .cloned();
        e.map(|e| crate::calls::line(&e, &mut |a| format!("{a:#x}")))
    }

    fn writer_at(&mut self, at: Moment) -> String {
        if let Some(c) = self.call_at(at) {
            return c;
        }
        let near = |e: &&pretend_os::event::Event| e.at == at.at || e.at == at.at + 1;
        if self.m.sys.log.iter().filter(near).any(|e| matches!(e.what, What::Fault { .. })) {
            return "the system, for a signal or an exception".into();
        }
        if self.rules.list.is_empty() { "the system" } else { "one of your rules" }.into()
    }

    pub fn before(&mut self, at: Moment, t: &Target) -> Res<Before> {
        let mut o = Once::default();
        self.follow(at, Moment { at: at.at + 1, ..at }, &mut o)?;
        Ok(o.before(t))
    }

    fn jumped(&mut self, at: Moment) -> Res<(Moment, String)> {
        let one = |n: Moment| -> Res<Moment> {
            Ok(Moment { at: n.at.checked_sub(1).ok_or("nothing ran before this moment")?, ..n })
        };
        self.goto(at)?;
        let pc = self.m.cpu.regs.at();
        let mut m = one(at)?;
        let fault = self.m.sys.log.iter().filter(|e| e.at >= m.at).find_map(|e| {
            if let pretend_os::event::What::Fault { name, .. } = &e.what {
                Some(name.to_string())
            } else {
                None
            }
        });
        self.goto(m)?;
        if let Some(name) = fault {
            if self.m.cpu.regs.at() != pc {
                let from = self.show_addr(self.m.cpu.regs.at());
                return Err(format!("the system went there because of a fault, {name} at {from}. pretend origin {} pc --at {} shows how the program got to that place", self.id, self.name(m)));
            }
            m = one(m)?;
            self.goto(m)?
        }
        let pc_now = self.m.cpu.regs.at();
        if self.m.cpu.regs.arch != Arch::X86 {
            return Ok((m, self.jumps_through(pc_now)?));
        }
        let i = self.decode(pc_now).ok_or("the previous instruction is not readable")?;
        use iced_x86::{FlowControl::*, OpKind};
        let w = self.m.cpu.regs.bits as u64 / 8;
        let what = match i.flow_control() {
            Return => format!("x:{:#x}:{w}", self.m.cpu.regs.sp()),
            IndirectBranch | IndirectCall => match i.op_kind(0) {
                OpKind::Register => format!("{:?}", i.op_register(0)).to_lowercase(),
                _ => format!("x:{:#x}:{w}", self.operand_addr(&i, 0).ok_or("its operand is not readable")?),
            },
            _ => {
                return Err(format!(
                    "the previous instruction, {}, always goes there. No value decided it",
                    self.insn_text(self.m.cpu.regs.at())
                ))
            }
        };
        Ok((m, what))
    }

    fn jumps_through(&mut self, pc: u64) -> Res<String> {
        let i = self.told(pc).ok_or("the previous instruction is not readable")?;
        let t = i.told.as_ref().unwrap();
        if i.to.is_some() || matches!(i.on, On::Next | On::System) {
            return Err(format!("the previous instruction, {}, always goes there. No value decided it", i.text));
        }
        if t.ops.iter().any(|o| o.k == K::Load) {
            if let Some(s) = self.loads(pc).last() {
                return Ok(format!("x:{:#x}:{}", s.0, s.1));
            }
        }
        let sp = self.m.cpu.regs.sp_reg();
        let used = crate::expr::registers_read(&t.ops);
        let r = used.into_iter().find(|r| *r as usize != sp).ok_or("the register it used is unknown")?;
        Ok(self.reg_name(r as usize))
    }

    pub fn told(&mut self, pc: u64) -> Option<pretend_text::Insn> {
        let pc = pc | self.way_of_code(pc);
        let c = &mut self.m.cpu;
        let mut b = [0u8; 24];
        let n = c.peek(c.regs.arch.code_at(pc), &mut b);
        pretend_text::read(&c.regs, c.profile.feat, pc, &b[..n])
    }

    /// The memory the next instruction would read, as address and length, found by running it on a
    /// copy of the machine.
    pub fn loads(&mut self, pc: u64) -> Vec<(u64, u64)> {
        if self.m.cpu.regs.at() != pc || self.m.sys.ended.is_some() {
            return vec![];
        }

        struct Look(Vec<(u64, u64)>);
        impl Observer for Look {
            fn after(&mut self, _: &mut Cpu, _: &Op, seen: &[Seen]) {
                self.0.extend(seen.iter().filter(|s| !s.write).map(|s| (s.at, s.len as u64)))
            }
        }
        let snap = self.m.snap();
        let mut m = Machine::from_snap(&snap);
        let mut l = Look(vec![]);
        let to = m.cpu.icount + 1;
        m.cpu.run_observed(to, &mut l);
        l.0
    }

    pub fn reg_name(&self, r: usize) -> String {
        match self.m.cpu.regs.arch {
            Arch::X86 => crate::trace::reg_name(r, self.m.cpu.regs.bits),
            a => expr::reg_text(a, r as u8, 0, self.m.cpu.regs.word() as u8),
        }
    }

    fn jump_text(&mut self, at: Moment) -> Res<String> {
        self.goto(at)?;
        Ok(self.insn_text(self.m.cpu.regs.at()))
    }

    fn place_at(&mut self, at: Moment) -> Res<String> {
        self.goto(at)?;
        Ok(self.show_addr(self.m.cpu.regs.at()))
    }

    pub fn decode(&mut self, pc: u64) -> Option<iced_x86::Instruction> {
        let mut b = [0u8; 15];
        let n = self.m.cpu.peek(pc, &mut b);
        let i = iced_x86::Decoder::with_ip(self.m.cpu.regs.bits, &b[..n], pc, 0).decode();
        (!i.is_invalid()).then_some(i)
    }

    pub fn target_text(&mut self, t: &Target) -> String {
        match t {
            Target::Mem(a, 1) => format!("byte at {}", self.show_addr(*a)),
            Target::Mem(a, n) => format!("{n} bytes at {}", self.show_addr(*a)),
            Target::Reg(r, s, w) => {
                expr::reg_text(self.m.cpu.regs.arch, *r, *s, (*w).min(self.m.cpu.regs.word() as u8))
            }
            Target::Vec(r, ..) => expr::vec_text(self.m.cpu.regs.arch, *r),
            Target::Aside(..) => "a saved register".into(),
            Target::Flags => "the flags".into(),
        }
    }

    fn target_value(&mut self, t: &Target) -> String {
        match t {
            Target::Mem(a, n) => {
                let mut b = vec![0; (*n).min(16) as usize];
                let k = self.m.cpu.peek(*a, &mut b);
                if *n <= 8 && k == *n as usize {
                    format!("{:#x}", self.m.cpu.regs.number(&b))
                } else {
                    crate::say::hex(&b[..k])
                }
            }
            Target::Reg(r, s, w) => format!("{:#x}", self.m.cpu.regs.r[*r as usize] >> s & pretend_core::cpu::mask(*w)),
            Target::Vec(r, a, w) => {
                crate::say::hex(&self.m.cpu.regs.half(*r as usize).bytes()[*a as usize..][..*w as usize])
            }
            Target::Aside(i, a, w) => {
                format!("{:#x}", self.m.cpu.regs.sys[*i as usize] >> (8 * a) & pretend_core::cpu::mask(*w))
            }
            Target::Flags => format!("{:#x}", self.m.cpu.regs.arith()),
        }
    }

    fn steps(&mut self, at: Moment, t: Target, max: usize, r: &mut Reply, ran: &mut Vec<Moment>) -> Res<Vec<Value>> {
        let mut rows = vec![];
        let (mut at, mut t) = (at, t);
        for _ in 0..max.min(10_000) {
            self.brake.check()?;
            let mut run = 1;
            let w = match &t {
                Target::Mem(a, n) => {
                    let v = self.writers(at, *a, *n)?;
                    let first = v[0];
                    let same = |x: &Option<Writer>, y: &Option<Writer>| {
                        x.map(|w| (w.at, w.system)) == y.map(|w| (w.at, w.system))
                    };
                    if v.iter().any(|x| !same(x, &first)) {
                        let k = (0..v.len()).rev().max_by_key(|i| v[*i].map_or(0, |w| w.at)).unwrap();
                        let len = v[k..].iter().take_while(|x| same(x, &v[k])).count() as u64;
                        r.line(format!(
                            "{:>16}  the bytes were written at different times, following {} at {:#x}",
                            "",
                            some(len, "byte"),
                            a + k as u64
                        ));
                        t = Target::Mem(a + k as u64, len);
                        run = in_a_row(&v[k..k + len as usize]);
                        v[k]
                    } else {
                        run = in_a_row(&v);
                        first
                    }
                }
                Target::Reg(x, ..) => self.setter(at, Spot::R(*x))?,
                Target::Vec(x, ..) => self.setter(at, Spot::V(*x))?,
                Target::Aside(x, ..) => self.setter(at, Spot::Sys(*x))?,
                Target::Flags => self.setter(at, FLAGS)?,
            };
            let what = self.target_text(&t);
            let Some(w) = w else {
                let from = match &t {
                    Target::Mem(a, _) => self.loaded_from(*a),
                    _ => "had this value from the start".into(),
                };
                r.line(format!("{:>16}  {what} {from}", "main@0"));
                rows.push(json!({"at": "main@0", "target": what, "kind": "start", "text": from}));
                return Ok(rows);
            };
            let here = self.home(Moment { at: w.at, ..at });
            let name = self.name(here);
            if w.system {
                let c = self.writer_at(here);
                let p = w.place.map(Source::Place).map(|s| self.source_text(s, run));
                let p = p.map_or(String::new(), |p| format!("   from {p}"));
                r.line(format!("{name:>16}  {what} written by {c}{p}"));
                let other = c.contains("WriteVirtualMemory") || c.starts_with("process_vm_writev");
                if other || matches!(w.place, Some(Place::Stream(..))) {
                    r.line(format!("{:>16}  it came from another process or connection. pretend calls {} 'Write|write|send' --at {name} shows the sender, ask again there", "", self.id));
                }
                rows.push(json!({"at": name, "target": what, "kind": "system", "text": c, "from": p}));
                return Ok(rows);
            }
            self.goto(here)?;
            let line = self.insn_text(w.pc);
            let pc = self.show_addr(w.pc);
            let b = self.before(here, &t)?;
            self.goto(here)?;
            let some = |part: &Option<(u64, u64)>| match part {
                None => what.clone(),
                Some((i, 1)) => format!("byte {i} of {what}"),
                Some((i, n)) => format!("bytes {i} to {} of {what}", i + n - 1),
            };
            let (note, kind) = match &b {
                Before::Same => {
                    at = here;
                    continue;
                }
                Before::Target(n, part) => {
                    (format!("{} from {} = {}", some(part), self.target_text(n), self.target_value(n)), "copy")
                }
                Before::Constant(c, part) => (format!("{} = constant {c:#x}", some(part)), "constant"),
                Before::Calculated => (format!("{what} calculated from {}", self.inputs_text(w.pc)), "calculated"),
            };
            r.line(format!("{name:>16}  {pc}  {line}   {note}"));
            rows.push(json!({"at": name, "pc": w.pc, "insn": line, "target": what, "kind": kind, "text": note}));
            if matches!(t, Target::Mem(..)) || kind != "copy" {
                ran.push(here)
            }
            match b {
                Before::Target(n, _) => (at, t) = (here, n),
                _ => return Ok(rows),
            }
        }
        r.more = Some("--steps with a higher number goes further back".into());
        Ok(rows)
    }

    pub fn inputs_text(&mut self, pc: u64) -> String {
        if self.m.cpu.regs.arch != Arch::X86 {
            let Some(i) = self.told(pc) else { return "nothing".into() };
            let ops = &i.told.as_ref().unwrap().ops;
            let mut v: Vec<String> = vec![];
            for r in crate::expr::registers_read(ops) {
                let (name, r) = (self.reg_name(r as usize), &self.m.cpu.regs.r[r as usize]);
                let t = if name == "flags" {
                    format!("flags={:#x}", (self.m.cpu.regs.family().flags)(&self.m.cpu.regs))
                } else {
                    format!("{name}={r:#x}")
                };
                if !v.contains(&t) {
                    v.push(t)
                }
            }
            for r in crate::expr::vectors_read(ops) {
                v.push(format!(
                    "{}={}",
                    expr::vec_text(self.m.cpu.regs.arch, r),
                    crate::say::hex(&self.m.cpu.regs.v[r as usize].bytes()[..16])
                ))
            }
            for (a, n) in self.loads(pc) {
                let mut b = vec![0u8; n.min(16) as usize];
                let got = self.m.cpu.peek(a, &mut b);
                let t = if got < b.len() {
                    "nothing there".into()
                } else if n <= 8 {
                    format!("{:#x}", self.m.cpu.regs.number(&b))
                } else {
                    crate::say::hex(&b)
                };
                v.push(format!("[{a:#x}]={t}"))
            }
            return if v.is_empty() { "nothing".into() } else { v.join(" ") };
        }
        let mut b = [0u8; 15];
        let n = self.m.cpu.peek(pc, &mut b);
        let i = iced_x86::Decoder::with_ip(self.m.cpu.regs.bits, &b[..n], pc, 0).decode();
        let mut f = iced_x86::InstructionInfoFactory::new();
        let info = f.info(&i);
        let mut v: Vec<String> = vec![];
        for u in info.used_registers() {
            use iced_x86::OpAccess::*;
            if !matches!(u.access(), Read | ReadWrite | CondRead | ReadCondWrite) || u.register().is_segment_register()
            {
                continue;
            }
            let name = format!("{:?}", u.register()).to_lowercase();
            if let Some((r, s, w)) = expr::reg_named(&name) {
                v.push(format!("{name}={:#x}", self.m.cpu.regs.r[r as usize] >> s & pretend_core::cpu::mask(w)))
            } else if let Some((k, _)) = expr::vector_named(&name) {
                v.push(format!("{name}={}", crate::say::hex(&self.m.cpu.regs.v[k as usize].bytes()[..16])))
            }
        }
        for k in 0..i.op_count() {
            if i.op_kind(k) == OpKind::Memory
                && !matches!(i.mnemonic(), iced_x86::Mnemonic::Lea | iced_x86::Mnemonic::Nop)
            {
                if let Some(a) = self.operand_addr(&i, k) {
                    let n = i.memory_size().size().clamp(1, 16);
                    let mut b = [0u8; 16];
                    let got = self.m.cpu.peek(a, &mut b[..n]);
                    let t = if got < n {
                        "nothing there".into()
                    } else if n <= 8 {
                        format!("{:#x}", expr::num(&b[..got]))
                    } else {
                        crate::say::hex(&b[..got])
                    };
                    v.push(format!("[{a:#x}]={t}"))
                }
            }
        }
        if i.rflags_read() != 0 {
            v.push(format!("flags={:#x}", self.m.cpu.regs.arith()))
        }
        if v.is_empty() {
            return "nothing".into();
        }
        v.join(" ")
    }

    pub fn operand_addr(&mut self, i: &iced_x86::Instruction, k: u32) -> Option<u64> {
        let regs = &self.m.cpu.regs;
        i.virtual_address(k, 0, |r, _, _| {
            use iced_x86::Register as G;
            Some(match r {
                G::FS => regs.r[pretend_core::cpu::reg::FSB as usize],
                G::GS => regs.r[pretend_core::cpu::reg::GSB as usize],
                r if r.is_segment_register() => 0,
                r => {
                    let (n, s, w) = expr::reg_named(&format!("{r:?}").to_lowercase())?;
                    regs.r[n as usize] >> s & pretend_core::cpu::mask(w)
                }
            })
        })
    }

    fn loaded_from(&mut self, a: u64) -> String {
        match Names::module_of(&self.m, a) {
            Some(m) => format!(
                "was not written since the start, it comes from the file {} at offset {:#x} of the loaded image",
                m.path,
                a - m.base
            ),
            None => match self.m.cpu.mem.region(a) {
                Some(_) => "was not written since the start of the program".into(),
                None => "is not mapped".into(),
            },
        }
    }

    pub fn origin(&mut self, a: &Value) -> Res<Reply> {
        if let Some(a) = crate::look::at_behind(a) {
            return self.origin(&a);
        }
        let what = a["what"].as_str().unwrap_or("").trim().to_string();
        if what.is_empty() {
            return Err("origin needs something to look at: a register, x:address:length, or stdin, net, args, file:NAME with --to compares".into());
        }
        let at = match a["at"].as_str() {
            Some(s) => self.moment(s)?,
            None => self.cur,
        };
        if let Some((whole, a0, b0)) = self.part_of(&what) {
            let mut b = a.clone();
            b["what"] = whole.into();
            b["part"] = json!([a0, b0]);
            return self.origin(&b);
        }
        let sources = match what.as_str() {
            "stdin" | "input" => Some(vec![From::Input]),
            "net" => Some(vec![From::Net]),
            "args" | "argv" => Some(vec![From::Args(None)]),
            "env" => Some(vec![From::Env(None)]),
            "files" => Some(vec![From::File(None)]),
            "typed" | "keys" => Some(vec![From::Typed]),
            "random" => Some(vec![From::Random]),
            "time" => Some(vec![From::Time]),
            "all" => Some(outside()),
            w => match (w.strip_prefix("file:"), w.strip_prefix("env:").or(within(w, "env"))) {
                (Some(f), _) => Some(vec![From::File(Some(f.into()))]),
                (_, Some(n)) => Some(vec![From::Env(Some(n.into()))]),
                _ => match within(w, "args").or(within(w, "argv")) {
                    Some(n) => Some(vec![From::Args(Some(
                        expr::number(n)
                            .ok_or(format!("args[{n}]: which argument? args[1] is the first after the program name"))?
                            as u32,
                    ))]),
                    None => None,
                },
            },
        };
        if let Some(mut s) = sources {
            let mut what = what;
            if let (Some(lo), Some(hi)) = (a["part"][0].as_u64(), a["part"][1].as_u64()) {
                what += &if lo == hi { format!("[{lo}]") } else { format!("[{lo}..{hi}]") };
                s = s.into_iter().map(|f| From::Only(Box::new(f), lo, hi)).collect()
            }
            return self.forward(s, &what, at, a);
        }
        if a["to"].is_string() {
            self.goto(at)?;
            let from = match self.target(&what)? {
                Target::Mem(p, n) => From::Mem(p, n),
                Target::Reg(r, s, w) => From::Reg(r, s / 8, w / 8),
                Target::Vec(r, f, w) => From::Vec(r, f, w),
                _ => return Err("to follow a value forward, give memory or a register: x:address:length, rax".into()),
            };
            let end = match a["until"].as_str() {
                Some(s) => self.moment(s)?,
                None => self.line.branch(at.branch).tip(),
            };
            if let (true, From::Mem(..)) = (end.at <= at.at && a["at"].is_null() && end.at > 0, &from) {
                let begin = self.begins(at.branch)?;
                let mut r = self.forward_from(vec![from], &what, begin, end, a)?;
                r.line(format!("followed from {} on, --at MOMENT begins elsewhere", self.name(begin)));
                return Ok(r);
            }
            if end.at <= at.at {
                return Err(match a["until"].is_string() {
                    true => format!("--until must be after {}", self.name(at)),
                    false if self.m.sys.ended.is_some() => format!(
                        "the program ended at {}, so nothing was done with it after that. An earlier moment: pretend origin {} {} --to {} --at now-1000",
                        self.name(at),
                        self.id,
                        quoted(&what),
                        a["to"].as_str().unwrap_or("compares")
                    ),
                    false => format!(
                        "nothing ran after {} yet. Continue the run first, then ask with --at {}",
                        self.name(at),
                        self.name(at)
                    ),
                });
            }
            return self.forward_from(vec![from], &what, at, end, a);
        }
        if matches!(what.as_str(), "pc" | "rip" | "eip") {
            let (m, w) = self.jumped(at)?;
            let mut b = a.clone();
            (b["what"], b["at"]) = (w.into(), self.name(m).into());
            let mut r = self.origin(&b)?;
            let text = self.jump_text(m)?;
            r.head = format!("{text} at {} went to {}. {}", self.name(m), self.place_at(at)?, r.head);
            return Ok(r);
        }
        self.goto(at)?;
        let t = self.target(&what)?;
        let one = if t == Target::Flags { self.expr(&what)?.eval(&mut self.m) } else { None };
        let value = one.map_or_else(|| self.target_value(&t), |v| format!("{v:#x}"));
        let mut r = Reply::new(format!("{what} = {value} at {}", self.full(at)));
        r.put("value", value.clone()).put("at", self.name(at));
        let how = a["how"].as_str().unwrap_or("");
        if how == "writes" {
            let Target::Mem(p, n) = t else { return Err("--how writes needs memory: x:address:length".into()) };
            return self.all_writes(at, p, n, &what, a);
        }
        if how == "formula" {
            return self.formula_of(&t, &what, &value, at, a);
        }
        let steps = a["steps"].as_u64().unwrap_or(if how == "input" { 0 } else { 12 }) as usize;
        let mut ran = vec![];
        let mut incomplete = false;
        if steps > 0 && self.part(|s| s.writers_of(at, &t, steps, &mut r, &mut ran))?.is_none() {
            incomplete = true;
            r.partly(format!("earlier writers are missing, {}", self.longer()));
        }
        r.sure = "exact for this run".into();
        if how != "writer" {
            let end = match self.brake.on() {
                true => None,
                false => match self.inputs_of(at, &t, ran, a, &mut r) {
                    Err(_) if self.brake.on() => None,
                    end => Some(end?),
                },
            };
            if end.is_none_or(|e| e.at < at.at) {
                r.line("which input went into it is not known, the search from the start did not get this far");
                incomplete = true;
                let seen = end.map_or(String::new(), |e| format!(" after {}", self.name(e)));
                r.partly(format!("what the input did{seen} is missing, {}", self.longer()));
            }
        }
        if incomplete {
            self.cut = None
        }
        let max = crate::say::lines(a);
        r.cut(max, "--lines with a higher number");
        r.next(format!("pretend origin {} {} --at MOMENT asks the same at an earlier moment", self.id, quoted(&what)));
        Ok(r)
    }

    /// The input that a value depends on. The answer is only valid if the moment returned is `at`,
    /// otherwise the time was over there.
    fn inputs_of(&mut self, at: Moment, t: &Target, mut ran: Vec<Moment>, a: &Value, r: &mut Reply) -> Res<Moment> {
        let all = outside();
        let start = Moment { branch: at.branch, at: 0 };
        ran.truncate(3);
        let mut says = vec![];
        for m in ran {
            says.push((m, self.says(m)?))
        }
        let asks: Vec<u64> = says.iter().flat_map(|(m, v)| v.iter().map(|s| s.at).chain([m.at])).collect();
        let (mut f, end) = self.labels(all.clone(), false, start, at, &asks, a)?;
        if end.at < at.at {
            return Ok(end);
        }
        self.goto(at)?;
        let set = labels_of(&mut f.t.l, t);
        let from = self.sources_text(&f.t.l, set, 8);
        let (mut made, mut plain) = (None, None);
        let asked = f.t.l.asked.values().any(|a| a.label != 0);
        if (set != 0 || asked) && a["no_index"] != true && end.at < TWICE {
            let mut o = a.clone();
            o["no_index"] = true.into();
            let (mut g, end) = self.labels(all, false, start, at, &asks, &o)?;
            if end.at == at.at {
                self.goto(at)?;
                let set = labels_of(&mut g.t.l, t);
                let text = self.sources_text(&g.t.l, set, 8);
                let list: Vec<Value> =
                    g.t.l.sources(set).iter().map(|(s, n)| json!({"from": self.source_text(*s, *n)})).collect();
                r.put("made_from", list);
                made = Some((set, text));
                plain = Some((g.t.l, set))
            }
        }
        match made {
            _ if set == 0 => drop(r.line("no input went into it")),
            Some((0, _)) => drop(r.line(format!("looked up at an address that depended on {from}"))),
            Some((_, m)) if m != from => {
                r.line(format!("made from {m}"));
                r.line(format!("looked up at an address that depended on {from}"));
            }
            _ if a["no_index"] == true => drop(r.line(format!("made from {from}"))),
            _ => drop(r.line(format!("influenced by {from}"))),
        }
        let list: Vec<Value> =
            f.t.l.sources(set).iter().map(|(s, n)| json!({"from": self.source_text(*s, *n)})).collect();
        r.put("influenced_by", list);
        self.because(&says, plain, (&mut f.t.l, set), at, r)?;
        self.what_labels_miss(r, &f.t.l);
        Ok(end)
    }

    /// The instructions that wrote a value, and where it was before.
    fn writers_of(&mut self, at: Moment, t: &Target, steps: usize, r: &mut Reply, ran: &mut Vec<Moment>) -> Res<()> {
        if let Target::Mem(p, n) = t {
            let v = self.writers(at, *p, *n)?;
            let mut parts: Vec<(u64, u64, Option<Writer>)> = vec![];
            for (i, w) in v.iter().enumerate() {
                match parts.last_mut() {
                    Some((_, len, x))
                        if x == w || matches!((&*x, w), (Some(a), Some(b)) if a.system && b.system && a.at == b.at) =>
                    {
                        *len += 1
                    }
                    _ => parts.push((i as u64, 1, *w)),
                }
            }
            if parts.len() > 1 {
                r.line(format!("written in {}", some(parts.len() as u64, "part")));
                let mut rows = vec![];
                // neighboring parts written by the same instruction become one line
                let mut runs: Vec<(u64, u64, Moment, Moment, String)> = vec![];
                for (off, len, w) in &parts {
                    let (at, l) = match w {
                        None => (Moment { branch: 0, at: 0 }, "there from the start".to_string()),
                        Some(w) => {
                            let h = self.home(Moment { at: w.at, ..at });
                            let l = if w.system {
                                self.writer_at(h)
                            } else {
                                self.goto(h)?;
                                ran.push(h);
                                format!("{}  {}", self.show_addr(w.pc), self.insn_text(w.pc))
                            };
                            (h, l)
                        }
                    };
                    rows.push(json!({"offset": off, "len": len, "at": self.name(at), "by": l}));
                    match runs.last_mut().filter(|x| x.4 == l && x.0 + x.1 == *off) {
                        Some(x) => {
                            x.1 += len;
                            // a loop may write from the end to the beginning
                            (x.2, x.3) = (earlier(x.2, at), if earlier(x.3, at) == at { x.3 } else { at })
                        }
                        None => runs.push((*off, *len, at, at, l)),
                    }
                }
                for (off, len, first, last, l) in runs {
                    let at = match first == last {
                        true => self.name(first),
                        false => format!("{} to {}", self.name(first), self.name(last)),
                    };
                    r.line(format!("+{off:#x} {:<10} {at:>16}  {l}", some(len, "byte")));
                }
                ran.sort_by_key(|m| std::cmp::Reverse(m.at));
                r.put("parts", rows);
            } else {
                let rows = self.steps(at, t.clone(), steps, r, ran)?;
                r.put("steps", rows);
            }
        } else {
            let rows = self.steps(at, t.clone(), steps, r, ran)?;
            r.put("steps", rows);
        }
        Ok(())
    }

    fn because(
        &mut self,
        says: &[(Moment, Vec<Say>)],
        mut plain: Option<(Labels, Id)>,
        with: (&mut Labels, Id),
        at: Moment,
        r: &mut Reply,
    ) -> Res<()> {
        let bytes = |l: &Labels, s: Id| {
            l.sources(s).iter().any(|x| !matches!(x.0, Source::Length | Source::Count | Source::Place(Place::Random)))
        };
        let mut all: Vec<(&mut Labels, Id)> = plain.iter_mut().map(|(l, s)| (l, *s)).collect();
        all.push(with);
        // prefer a certain jump that depended on more than the value itself; one that only kept a
        // loop going is the last resort
        let mut best: Option<(u8, Moment, Asked, usize)> = None;
        for (m, v) in says {
            let itself = Say { at: m.at, part: Part::Way, doubt: 0 };
            for s in [itself].iter().chain(v) {
                let found = all
                    .iter()
                    .enumerate()
                    .find_map(|(i, (l, _))| l.asked.get(&s.at).filter(|a| bytes(l, a.label)).map(|a| (i, *a)));
                let Some((i, a)) = found else { continue };
                let (l, known) = &mut all[i];
                let rank = match s.part {
                    Part::Way if l.sets.union(*known, a.label) != *known => s.doubt,
                    Part::Way => 3,
                    Part::Skip | Part::Round => 4,
                    _ => continue,
                };
                match &mut best {
                    Some(b) if rank == 0 && b.0 == 1 && b.3 == i && b.2.label == a.label => b.0 = rank,
                    Some(b) if rank >= b.0 => {}
                    _ => best = Some((rank, *m, a, i)),
                }
            }
        }
        let Some((_, m, a, i)) = best else { return Ok(()) };
        let from = self.sources_text(all[i].0, a.label, 4).replace("counted from ", "");
        let when = self.home(Moment { at: a.at, ..at });
        self.goto(when)?;
        let (op, place) = (self.insn_text(a.pc), self.show_addr(a.pc));
        let how = match a.values {
            (to, _, 0) => format!("goes to {}", self.show_addr(to)),
            v => compared_once(v, a.cc, op.starts_with("test")),
        };
        let (ran, when) = (self.name(m), self.name(when));
        r.line(format!("{ran} ran because of {from}: {place}  {op}   {how}   at {when}"));
        r.put("because", json!({"ran": ran, "from": from, "at": when, "pc": a.pc, "insn": op, "how": how}));
        self.goto(at)
    }

    fn all_writes(&mut self, at: Moment, p: u64, n: u64, what: &str, a: &Value) -> Res<Reply> {
        if n > 1 << 20 {
            return Err("too long, ask for the writes to at most 1 MB".into());
        }
        let from = match a["from"].as_str() {
            Some(s) => self.moment(s)?.at,
            None => 0,
        };
        let mut w = Writes { from: p, last: vec![None; n as usize], all: Some(vec![]), total: 0, at: 0 };
        self.goto(at)?;
        let pid = self.m.pid();
        let keys: Vec<u64> = (p >> 12..=(p + n - 1) >> 12).map(|v| self.m.cpu.mem.key(v)).collect();
        let has = move |q: u32, k: u64| keys.contains(&k) && (q == pid || k >> 51 != 0);
        let mut list = self.stretches(at, Some(&has));
        list.reverse();
        let mut end = at;
        for (x, to) in list.into_iter().filter(|x| x.1 > from) {
            let x = Moment { at: x.at.max(from), ..x };
            end = self.follow(x, Moment { at: to, ..x }, &mut w)?;
            if end.at < to {
                break;
            }
            end = at
        }
        let all = w.all.unwrap();
        let mut r = Reply::new(format!("{} to {what} up to {}", some(w.total, "write"), self.full(end)));
        let mut rows = vec![];
        let max = crate::say::lines(a);
        let skip = all.len().saturating_sub(max);
        for (i, (w, a, len, v)) in all.iter().enumerate() {
            if i >= max && i < skip {
                r.lines.push(String::new());
                continue;
            }
            let h = self.home(Moment { at: w.at, ..at });
            let l = if w.system {
                self.writer_at(h)
            } else {
                self.goto(h)?;
                format!("{}  {}", self.show_addr(w.pc), self.insn_text(w.pc))
            };
            r.line(format!("{:>16}  {a:#x} {:<8} = {v:#x}   {l}", self.name(h), some(*len, "byte")));
            rows.push(json!({"at": self.name(h), "addr": a, "len": len, "value": v, "pc": w.pc, "by": l}));
        }
        r.put("total", w.total).put("rows", rows);
        r.cut(max, "--lines, or --from MOMENT");
        r.sure = "exact for this run".into();
        Ok(r)
    }

    fn labels(
        &mut self,
        from: Vec<From>,
        rows: bool,
        mut a: Moment,
        to: Moment,
        asks: &[u64],
        o: &Value,
    ) -> Res<(Follow, Moment)> {
        if from.iter().any(From::at_start) {
            let first = self.line.branch(0).first();
            while a.at < to.at && self.line.done(Moment { branch: to.branch, at: a.at + 1 }) == a.at + 1 - first {
                a = Moment { branch: to.branch, at: a.at + 1 }
            }
        }
        let mut f = self.follower(from, a, o)?;
        f.t.l.want_rows = rows;
        f.t.l.asked = asks.iter().map(|a| (*a, Default::default())).collect();
        f.t.start(&mut self.m.cpu);
        let end = match o["watch_all"] == true {
            true => self.follow(a, to, &mut Slow(&mut f)),
            false => self.follow(a, to, &mut f),
        };
        f.t.stop(&mut self.m.cpu);
        f.t.l.settle();
        Ok((f, end?))
    }

    pub fn follower(&mut self, from: Vec<From>, a: Moment, o: &Value) -> Res<Follow> {
        self.goto(a)?;
        if from.iter().any(|f| matches!(f.clone().parted().0, From::Env(_))) {
            // names are resolved later, when the environment block is long gone
            self.env = crate::labels::env_of(&mut self.m).into_iter().map(|e| e.0).collect()
        }
        let mut f = Follow::new(&mut self.m, &mut self.names, from, o["no_index"] != true);
        f.t.l.want_addresses = o["to"].as_str().is_some_and(|t| t.starts_with("addr"));
        f.t.l.rows_from = o["rows_from"].as_u64().unwrap_or(0);
        Ok(f)
    }

    /// Counts in `late` if the time ended before the call was found.
    fn call_before(&mut self, at: Moment, call: Call, late: &mut u64) -> Res<Option<Moment>> {
        self.goto(at)?;
        let w = self.m.cpu.regs.bits as u64 / 8;
        let near: HashSet<u64> = if self.m.cpu.regs.arch == Arch::X86 {
            (2..=7).map(|n| call.ret - n).collect()
        } else {
            crate::stack::calls_before(&mut self.m.cpu, call.ret).into_iter().collect()
        };
        let reg = self.m.cpu.regs.sp_reg();
        let sp = Expr::Bin(expr::Op::Eq, Box::new(Expr::Reg(reg as u8, 0, w as u8)), Box::new(Expr::Num(call.sp)));
        let (start, asked) = (Instant::now(), self.limits.time);
        let most = if asked > Limits::default().time { asked } else { Duration::from_secs(2) };
        for (a, to) in self.stretches(at, None) {
            if start.elapsed() >= most {
                *late += 1;
                return Ok(None);
            }
            let until = Until { addrs: near.clone(), cond: Some(sp.clone()), count: Some(to), ..Default::default() };
            self.goto(a)?;
            self.here = None;
            let limits = self.limits.clone();
            let mut s = Search::new(&until, &limits, &self.brake, &self.m);
            let mut last = None;
            let mut first = near.contains(&self.m.cpu.regs.at()) && self.m.cpu.regs.sp() == call.sp;
            loop {
                if first {
                    last = Some(Moment { branch: a.branch, at: self.m.cpu.icount })
                }
                first = true;
                match self.line.history(&mut self.m, a.branch, &mut s, &mut ())? {
                    Some(Halt::Reached(_)) => {}
                    Some(Halt::Limit(_)) => {
                        // a later call may be the right one
                        *late += 1;
                        return Ok(None);
                    }
                    _ => break,
                }
            }
            if last.is_some() {
                return Ok(last);
            }
        }
        Ok(None)
    }

    pub fn call_text(&mut self, at: Moment, call: Call, late: &mut u64) -> Res<String> {
        let Some(when) = self.call_before(at, call, late)? else { return Ok("a call".into()) };
        self.goto(Moment { at: when.at + 1, ..when })?;
        let r = &self.m.cpu.regs;
        if r.arch.slot_tag(r.pc) != 0 {
            self.goto(Moment { at: when.at + 2, ..when })?
        }
        let args = [0usize, 1, 2].map(|i| {
            let v = expr::arg(&mut self.m, i).unwrap_or(0);
            value_text(&mut self.m.cpu, v)
        });
        let pc = self.m.cpu.regs.at();
        let name = self.names.of(&mut self.m, pc).unwrap_or(format!("{pc:#x}"));
        let name = name.trim_end_matches("@plt").rsplit('!').next().unwrap().to_string();
        let n = crate::known::args(&name).unwrap_or(3).min(3);
        Ok(format!("{name}({})", args[..n].join(", ")))
    }

    pub fn tell_late(&self, r: &mut Reply, late: u64) {
        if late > 0 {
            r.partly(format!("the function behind {} is missing, {}", some(late, "call"), self.longer()));
        }
    }

    fn what_labels_miss(&mut self, r: &mut Reply, l: &Labels) {
        let n = l.uses.iter().filter(|((u, _), _)| *u == Use::Compare).count();
        if n > 0 {
            r.gaps.push(format!("influence through the path, {} depended on these bytes", some(n as u64, "branch")));
        }
        if l.sets.widened {
            r.gaps.push(WIDENED.into())
        }
        self.guessed(r, l)
    }

    fn guessed(&mut self, r: &mut Reply, l: &Labels) {
        let n = l.guesses.len() as u64;
        if let Some(pc) = l.guesses.keys().next() {
            let more = if n > 1 { format!(" and {}", some(n - 1, "other place")) } else { String::new() };
            r.gaps.push(format!(
                "what {} at {}{more} used besides its operands",
                self.insn_text(*pc),
                self.show_addr(*pc)
            ));
            r.sure = "partial, an instruction may have used more than its operands".into()
        }
    }

    /// The comparisons of one instruction with different bytes, unless it is a loop that goes over
    /// the bytes one after another.
    fn apart(&self, l: &Labels, s: &Show) -> Vec<Apart> {
        let v = &s.row.apart;
        if s.key.0 != Use::Compare || s.call.is_some() || !(2..=MOST_APART).contains(&v.len()) {
            return vec![];
        }
        let first = |a: &Apart| l.sources(a.labels).iter().find_map(|x| offset_in(x.0).map(|at| (at, x.1)));
        let at: Vec<Option<(u64, u64)>> = v.iter().map(first).collect();
        let steps = at.windows(2).map(|w| Some((w[1]?.0.wrapping_sub(w[0]?.0), w[1]?.1 == w[0]?.1)));
        let steps: Vec<_> = steps.collect();
        let even = steps.len() > 1 && steps.iter().all(|x| x.is_some_and(|x| x.1) && *x == steps[0]);
        if even {
            vec![]
        } else {
            v.clone()
        }
    }

    fn forward(&mut self, from: Vec<From>, what: &str, at: Moment, a: &Value) -> Res<Reply> {
        let to = match a["until"].as_str() {
            Some(s) => self.moment(s)?,
            None if a["at"].is_string() => at,
            None => self.line.branch(at.branch).tip(),
        };
        let first = Moment { branch: to.branch, at: 0 };
        if to.at == 0 {
            return Err(format!(
                "nothing ran before {}. --at selects where the search ends, by default the whole branch is searched",
                self.name(to)
            ));
        }
        self.forward_from(from, what, first, to, a)
    }

    /// An error if the program never opened a file of this name, so that a misspelled one does not
    /// look like a file without influence.
    fn knows_file(&mut self, name: &str) -> Res<()> {
        let log = &self.m.sys.log;
        let plain = |t: &str| t.replace("\\\\", "\\").replace('\\', "/").to_lowercase();
        let wanted = plain(name.trim_start_matches("./"));
        let opened = |e: &pretend_os::event::Event| match &e.what {
            What::Call { name, args, .. } => {
                let opens = ["File", "open", "Section"].iter().any(|w| name.contains(w));
                opens && plain(args).contains(&wanted)
            }
            _ => false,
        };
        if log.iter().any(opened) || log.gone().0 > 0 {
            return Ok(());
        }
        let read = crate::calls::files_read(log.iter());
        let last = &read[read.len().saturating_sub(8)..];
        Err(match last {
            [] => format!("the program opened no file {name}, and read no other one either"),
            l => format!("the program opened no file {name}. Files that it read: {}", l.join(", ")),
        })
    }

    /// Whether most decisions come from instructions that compilers do not use for them.
    fn disguised(&mut self, own: &[(Use, u64)]) -> bool {
        const PLAIN: &[&str] = &["cmp", "test", "sub", "dec", "inc", "and", "add", "neg", "bt", "shr", "sar"];
        const PARTS: &[&str] = &["rep", "ucomis", "comis", "ptest", "pcmp", "vp", "lock", "scas", "cmps"];
        if self.m.cpu.regs.arch != Arch::X86 {
            return false;
        }
        let odd = own.iter().filter(|k| k.0 == Use::Compare).take(MOST_PLAIN).filter(|k| {
            let t = self.insn_text(k.1);
            let word = t.split(' ').next().unwrap_or("");
            !PLAIN.contains(&word) && !PARTS.iter().any(|p| word.starts_with(p))
        });
        let n = odd.count();
        n > 1 || n > 0 && own.len() <= 2
    }

    /// Splits `file:NAME[4..7]` or `args[1][2]` into the input and the part that is meant.
    fn part_of(&mut self, what: &str) -> Option<(String, u64, u64)> {
        let (whole, part) = what.strip_suffix(']')?.rsplit_once('[')?;
        let (a, b) = match part.split_once("..") {
            Some((a, b)) => (expr::number(a)?, expr::number(b)?),
            None => (expr::number(part)?, expr::number(part)?),
        };
        let known = matches!(whole, "stdin" | "input" | "net" | "typed" | "keys" | "files")
            || within(whole, "args").or(within(whole, "argv")).or(within(whole, "env")).is_some()
            || whole.starts_with("env:")
            || whole.strip_prefix("file:").is_some_and(|_| {
                let files = &self.m.sys.world.files;
                files.find(&files.meant(what.strip_prefix("file:").unwrap_or(what))).is_none()
            });
        (known && a <= b).then(|| (whole.to_string(), a, b))
    }

    fn no_such_file(&self, name: &str) -> String {
        let mut read: Vec<String> = vec![];
        for e in self.m.sys.log.iter() {
            if let What::File { what, path } = &e.what {
                if what.contains("read") && !read.iter().any(|r| **r == **path) {
                    read.push(path.to_string())
                }
            }
        }
        if read.iter().any(|r| r.contains(name)) || read.is_empty() {
            return "The program did not read it. pretend calls shows what it did read.".into();
        }
        let more = if read.len() > 6 { format!(" and {} more", read.len() - 6) } else { String::new() };
        format!("No file with this name was read. It read {}{more}", read[..read.len().min(6)].join(", "))
    }

    fn forward_from(&mut self, from: Vec<From>, what: &str, first: Moment, to: Moment, a: &Value) -> Res<Reply> {
        let kind = a["to"].as_str().unwrap_or("compares");
        let want = match kind {
            "uses" | "use" => "uses",
            "compares" | "compare" | "branches" => "compares",
            "outputs" | "output" | "leaves" => "outputs",
            "jumps" | "jump" => "jumps",
            "addresses" | "address" => "addresses",
            k => return Err(format!("unknown --to {k:?}. Use uses, compares, outputs, jumps or addresses")),
        };
        let from0 = from[0].clone();
        let main = match (&from0, a["from"].as_str()) {
            (_, Some(s)) => self.since(s, to.branch)?.at,
            (f, None) if f.at_start() && first.at == 0 => self.main_at(to.branch)?.map_or(0, |m| m.0.at),
            _ => 0,
        };
        if want == "uses" {
            return self.uses(from, what, (first, to), main, a);
        }
        let mut o = a.clone();
        o["rows_from"] = main.into();
        // the runtime places objects one behind the other, so after the first text whose length comes
        // from the input every address depends on it
        let plain = self.names.is_managed() && a["no_index"].is_null();
        if plain {
            o["no_index"] = true.into()
        }
        let again = from.clone();
        let (f, end) = self.labels(from, true, first, to, &[], &o)?;
        self.goto(end)?;
        let l = &f.t.l;
        let mut r = Reply::default();
        r.data = json!({});
        if l.places.is_empty() {
            if let From::File(Some(name)) = from0.clone().parted().0 {
                self.knows_file(&name)?
            }
            r.head = format!("nothing came in from {what} up to {}", self.full(end));
            r.line(match (&from0, what) {
                (From::Only(..), _) => {
                    "The program did not read these bytes, or the input ends before them. The question without [..] covers all of it.".to_string()
                }
                (From::File(Some(p)), _) => self.no_such_file(p),
                (From::Args(Some(_)), _) => "There is no such argument, or it is empty.".to_string(),
                (From::Env(Some(n)), _) => {
                    format!("The variable {n} is not set. pretend open --env {n}=VALUE sets it.")
                }
                _ => "The program did not read it. pretend calls shows what it did read.".into(),
            });
            r.sure = "exact for this run".into();
            return Ok(r);
        }

        let mut rows: Vec<Show> = vec![];
        let mut groups: BTreeMap<u64, usize> = BTreeMap::new();
        let fits = |u: &Use| match u {
            Use::Compare => want == "compares",
            Use::Jump => want == "jumps" || want == "compares",
            Use::Address => want == "addresses",
            Use::Leaves(_) => want == "outputs",
        };
        let mut keys: Vec<((Use, u64), Row)> =
            l.uses.iter().filter(|(k, _)| fits(&k.0)).map(|(k, v)| (*k, v.clone())).collect();
        keys.sort_by_key(|k| (k.1.first, k.0));
        let mine = self.names.own(&mut self.m);
        let near = |k: &((Use, u64), Row)| f.from.contains_key(&k.0) || mine.has(k.0 .1);
        let all = keys.len();
        if keys.iter().any(near) {
            keys.retain(near)
        }
        let deep = (all - keys.len()) as u64;
        if want == "compares" && a["how"] != "places" {
            let own: Vec<(Use, u64)> = keys.iter().map(|k| k.0).filter(|k| mine.has(k.1)).collect();
            let jumps = own.iter().filter(|k| k.0 == Use::Jump).count();
            let hidden = own.len() > MOST_PLAIN
                || jumps > 3
                || flattened(keys.iter().filter(|k| mine.has(k.0 .1)))
                || self.disguised(&own);
            if hidden || to.at.saturating_sub(main) <= crate::machine::SHORT || self.may_interpret() {
                if let Some(mut r) = self.decided(again, what, (first, to), main, hidden, a)? {
                    r.next(format!(
                        "pretend origin {} {} --to compares --how places   the {} that took part",
                        self.id,
                        quoted(what),
                        some(own.len() as u64, "instruction")
                    ));
                    return Ok(r);
                }
                self.goto(end)?
            }
        }
        let mut merged: Vec<Vec<Id>> = vec![];
        let own: std::collections::HashSet<u64> = self
            .m
            .sys
            .log
            .iter()
            .filter_map(|e| {
                if let pretend_os::event::What::OwnCode { page } = &e.what {
                    Some(page & !0xfff)
                } else {
                    None
                }
            })
            .collect();
        let mut trips = 0;
        for (k, row) in keys {
            self.brake.check()?;
            let caller = f.from.get(&k).copied();
            if let Some((_, call)) = caller {
                if let Some(i) = groups.get(&call.ret) {
                    let s = &mut rows[*i];
                    s.many += 1;
                    s.row.times += row.times;
                    s.row.last = s.row.last.max(row.last);
                    if row.first < s.row.first {
                        s.row.first = row.first;
                        s.call = caller
                    }
                    merged[*i].push(row.labels);
                    continue;
                }
                groups.insert(call.ret, rows.len());
                let place = format!("before {}", self.show_addr(call.ret));
                merged.push(vec![row.labels]);
                rows.push(Show {
                    place,
                    op: String::new(),
                    how: String::new(),
                    labels: row.labels,
                    row,
                    key: k,
                    many: 1,
                    call: caller,
                });
                continue;
            }
            let place = self.show_addr(k.1);
            let op = if trips < 300 && (own.contains(&(k.1 & !0xfff)) || self.m.cpu.mem.region(k.1).is_none()) {
                trips += 1;
                self.goto(self.home(Moment { at: row.first, ..to }))?;
                let t = self.insn_text(k.1);
                self.goto(end)?;
                t
            } else {
                self.insn_text(k.1)
            };
            let how = match k.0 {
                Use::Compare => compared(&row, op.starts_with("test")),
                Use::Jump => format!("goes to {}", self.show_addr(row.values[1].0)),
                Use::Address => {
                    format!("{} {:#x}", if row.values[1].1 == 1 { "writes to" } else { "reads from" }, row.values[1].0)
                }
                Use::Leaves(p) => {
                    let to = match p {
                        Place::Out(1, _) => "standard output".into(),
                        Place::Out(..) => "error output".into(),
                        Place::File(id, _) => self.m.sys.world.files.path_of(id as _),
                        Place::Stream(id, _) => self.stream_text(id),
                        _ => "outside".into(),
                    };
                    format!("to {to}, {}", some(row.values[1].1, "byte"))
                }
            };
            merged.push(vec![row.labels]);
            rows.push(Show { place, op, how, labels: row.labels, row, key: k, many: 1, call: None });
        }
        let mut l = f.t.l;
        for (s, m) in rows.iter_mut().zip(&merged) {
            s.labels = m.iter().fold(0, |a, b| l.sets.union(a, *b))
        }
        let inside = |s: &Show| s.call.is_some();
        rows.sort_by_key(|s| (inside(s), s.row.first));
        let own = rows.iter().filter(|s| !inside(s)).count();
        let n = rows.len() as u64;
        let word = match want {
            "compares" => "place makes a decision with it",
            "outputs" => "place outputs it",
            "jumps" => "jump takes a target from it",
            _ => "place uses it as an address",
        };
        r.head = match n {
            0 => format!("no {word}, up to {}", self.full(end)),
            1 => format!("1 {word}, up to {}", self.full(end)),
            n => {
                let (a, b) = word.split_once(' ').unwrap();
                let (verb, rest) = b.split_once(' ').unwrap_or((b, ""));
                format!("{} {a}s {} {rest}, up to {}", count(n), verb.strip_suffix('s').unwrap_or(verb), self.full(end))
            }
        };
        let tip = self.line.branch(to.branch).end;
        let weigh = |s: &Show| {
            let v = l.sources(s.labels);
            let (a, b, _) = s.row.values[1];
            let place = s.key.0 == Use::Compare
                && !inside(s)
                && [a, b].iter().any(|x| *x > 0xffff && self.m.cpu.mem.region(*x).is_some());
            let bytes: u64 = v.iter().filter(|x| !matches!(x.0, Source::Length | Source::Count)).map(|x| x.1).sum();
            (!place, !v.iter().any(|x| x.0 == Source::Count), bytes)
        };
        let weight: Vec<(bool, bool, u64)> = rows.iter().map(weigh).collect();
        let own_compare = |s: &Show| s.key.0 == Use::Compare && (own == 0 || !inside(s));
        let most = rows.iter().zip(&weight).filter(|x| own_compare(x.0)).map(|x| x.1 .2).max().unwrap_or(0);
        let last_compare = rows
            .iter()
            .zip(&weight)
            .filter(|x| own_compare(x.0) && x.1 .0 && x.1 .2 * 2 >= most)
            .map(|x| x.0.row.last)
            .max();
        let mut data = vec![];
        let mut titled = false;
        let max = crate::say::lines(a);
        let mut shown: Vec<usize> = (0..rows.len()).collect();
        if rows.len() > max {
            shown.sort_by_key(|i| std::cmp::Reverse(weight[*i]));
            let mut rest = shown.split_off(max / 2);
            rest.sort_by_key(|i| (std::cmp::Reverse((weight[*i].0, weight[*i].1)), *i));
            let good =
                rest.iter().filter(|i| weight[**i].0 && weight[**i].1).count().max(max - max / 2).min(rest.len());
            let last = max / 4;
            shown.extend(&rest[..max - max / 2 - last]);
            shown.extend(&rest[good - last..good]);
            shown.sort()
        }
        let mut late = 0;
        for &i in &shown {
            if let Some((at, call)) = rows[i].call {
                rows[i].op = self.call_text(self.home(Moment { at, ..to }), call, &mut late)?
            }
        }
        self.goto(end)?;
        let mut files: Vec<_> = shown
            .iter()
            .flat_map(|i| l.sources(rows[*i].labels))
            .filter_map(|x| if let Source::Place(Place::File(id, _)) = x.0 { Some(id) } else { None })
            .collect();
        files.sort();
        files.dedup();
        let folder = if let [id] = files[..] {
            self.m.sys.world.files.path_of(id as _).rsplit_once('/').map(|x| format!("{}/", x.0))
        } else {
            None
        };
        let mut sized = 0;
        for (i, s) in rows.iter().enumerate() {
            if shown.binary_search(&i).is_err() {
                continue;
            }
            if inside(s) && own > 0 && !std::mem::replace(&mut titled, true) {
                r.line("in library functions, called from the program:");
            }
            let mut from = self.sources_text(&l, s.labels, 6);
            if let Some(t) = from.strip_suffix(AND_LENGTH) {
                from.truncate(t.len());
                sized += 1
            }
            if let Some(folder) = &folder {
                from = from.replace(folder, "")
            }
            let h = self.home(Moment { at: s.row.last, ..to });
            let mut t = format!("{}  {}   {}", s.place, s.op, s.how);
            if s.row.times > 1 {
                t += &format!("   {} times", count(s.row.times))
            }
            t += &format!("   {from}");
            if s.key.0 == Use::Jump {
                t += "   THE INPUT DECIDES WHERE IT JUMPS"
            }
            if n > 1 && last_compare == Some(s.row.last) && end.at == tip {
                t += "   the last decision"
            }
            r.line(t);
            let mut apart = vec![];
            for (k, x) in self.apart(&l, s).iter().enumerate() {
                let from = self.sources_text(&l, x.labels, 6);
                let from = from.strip_suffix(AND_LENGTH).unwrap_or(&from);
                let from = folder.as_ref().map_or(from.to_string(), |f| from.replace(f, ""));
                let how = compared_once(x.values, s.row.cc, s.op.starts_with("test"));
                let end = if last_compare == Some(x.last) && end.at == tip { "   the last decision" } else { "" };
                let times = if x.times > 1 { format!("   {} times", count(x.times)) } else { String::new() };
                let way = if x.taken { "jumps" } else { "goes on" };
                r.line(format!("    #{:<3} {:>14}  {how}   {way}{times}   {from}{end}", k + 1, count(x.first)));
                apart.push(json!({"first": x.first, "last": x.last, "times": x.times, "left": x.values.0, "right": x.values.1, "taken": x.taken, "from": from}))
            }
            data.push(json!({
                "apart": apart, "place": s.place, "pc": s.key.1, "op": s.op, "how": s.how, "times": s.row.times, "taken": s.row.taken,
                "first": self.name(self.home(Moment { at: s.row.first, ..to })), "last": self.name(h),
                "left": s.row.values[1].0, "right": s.row.values[1].1, "from": from,
            }));
        }
        if shown.len() < rows.len() {
            r.line(format!(
                "... {} left out, less relevant to the input",
                some((rows.len() - shown.len()) as u64, "place")
            ));
            r.more = Some("--lines with a higher number".into())
        }
        if sized > 0 {
            r.line(format!(
                "the number of bytes read also plays a part in {} of them",
                if sized as usize == shown.len() { "all".into() } else { count(sized) }
            ));
        }
        if deep > 0 {
            r.line(format!("{} in system code that the program did not call itself", some(deep, "more place")));
        }
        if plain {
            r.gaps.push("data that these bytes only selected, for example by a table or the place of an object".into())
        }
        if main > 0 && a["from"].is_null() {
            r.line(format!(
                "counted from main on ({}), --from start includes the start-up code",
                self.name(Moment { at: main, ..to })
            ));
        }
        r.put("total", n).put("rows", data);
        if let Some(c) = self.m.sys.ended.as_ref().and_then(|e| e.crash.clone()) {
            let set = if c.at == Some(c.pc) { l.last_jump } else { l.last_address };
            if set != 0 {
                let from = self.sources_text(&l, set, 6);
                r.line(format!(
                    "the crash: {} {:#x} was decided by {from}",
                    if c.at == Some(c.pc) { "the jump to" } else { "the address" },
                    c.at.unwrap_or(c.pc)
                ));
                r.put("crash_from", from);
            }
        }
        r.sure = "exact for this run".into();
        self.tell_late(&mut r, late);
        if l.sets.widened {
            r.gaps.push(WIDENED.into())
        }
        self.guessed(&mut r, &l);
        r.gaps.push("comparisons that did not run, for example later iterations of a loop that ended early".into());
        r.gaps.push("values that differ only by which side of a branch set them".into());
        if let Some((s, _)) = rows
            .iter()
            .zip(&weight)
            .filter(|(s, _)| s.key.0 == Use::Compare && s.many == 1)
            .max_by_key(|(s, w)| (!inside(s), **w))
        {
            r.next(format!("pretend look {} code regs --at \"last {:#x}\"", self.id, s.key.1));
            if matches!(from0, From::Input) {
                r.next(format!(
                    "pretend try {} start --set \"input[0]=0..255\" --until {:#x} --show EXPR",
                    self.id, s.key.1
                ));
            }
        }
        Ok(r)
    }
}

/// One line of `origin --to`.
struct Show {
    place: String,
    op: String,
    how: String,
    labels: Id,
    row: Row,
    key: (Use, u64),
    many: u32,
    call: Option<(u64, Call)>,
}

fn offset_in(s: Source) -> Option<u64> {
    match s {
        Source::Place(Place::File(_, at) | Place::Input(at) | Place::Stream(_, at) | Place::Typed(at)) => Some(at),
        Source::Arg(_, at) | Source::Env(_, at) => Some(at),
        _ => None,
    }
}

fn earlier(a: Moment, b: Moment) -> Moment {
    if b.at < a.at {
        b
    } else {
        a
    }
}

/// Whether one value is compared with several large numbers, one after another. This is how flattened
/// functions find their next block.
fn flattened<'a>(keys: impl Iterator<Item = &'a ((Use, u64), Row)>) -> bool {
    let mut by: BTreeMap<u64, HashSet<u64>> = BTreeMap::new();
    for (k, r) in keys.filter(|k| k.0 .0 == Use::Compare) {
        for (a, b, size) in r.values {
            if size == 4 && a > 0xffff && b > 0xffff && k.1 != 0 {
                by.entry(a).or_default().insert(b);
            }
        }
    }
    by.values().any(|v| v.len() >= 3)
}

/// Programs without protection rarely ask more places about their input.
const MOST_PLAIN: usize = 60;
const AND_LENGTH: &str = " and their number";
/// Formats ranges as `byte 3`, `bytes 1, 4-7 and 3 more` or `characters 0 to 3`, where `w` bytes
/// make one character.
fn ranges(parts: &[(u64, u64)], w: u64, most: usize) -> String {
    let mut v: Vec<(u64, u64)> = parts.iter().map(|(a, n)| (a / w, (a + n.max(&1) - 1) / w)).collect();
    v.sort();
    v = v.into_iter().fold(vec![], |mut l: Vec<(u64, u64)>, (a, b)| {
        match l.last_mut() {
            Some(x) if a <= x.1 + 1 => x.1 = x.1.max(b),
            _ => l.push((a, b)),
        }
        l
    });
    let word = if w == 1 { "byte" } else { "character" };
    if let [(a, b)] = v[..] {
        return if a == b { format!("{word} {}", count(a)) } else { format!("{word}s {} to {}", count(a), count(b)) };
    }
    let list = |v: &[(u64, u64)]| {
        v.iter()
            .map(|(a, b)| if a == b { count(*a) } else { format!("{}-{}", count(*a), count(*b)) })
            .collect::<Vec<_>>()
            .join(", ")
    };
    if let Some(e) = every(&v) {
        let one = matches!(e.parts[..], [(a, b)] if a == b) && e.odd.is_empty();
        let gaps =
            if e.found < e.whole { format!(", {} of {}", count(e.found), count(e.whole)) } else { String::new() };
        let odd = if e.odd.is_empty() { String::new() } else { format!(", {}", list(&e.odd)) };
        return format!(
            "{word}{} {} of each {} ({} to {}{gaps}){odd}",
            if one { "" } else { "s" },
            list(&e.parts),
            count(e.step),
            count(e.from),
            count(e.to)
        );
    }
    let more = if v.len() > most { format!(" and {} more", v.len() - most) } else { String::new() };
    format!("{word}s {}{more}", list(&v[..most.min(v.len())]))
}

/// Ranges that repeat at a fixed step, as the fields of records do.
struct Every {
    step: u64,
    parts: Vec<(u64, u64)>,
    from: u64,
    to: u64,
    found: u64,
    whole: u64,
    odd: Vec<(u64, u64)>,
}

fn every(v: &[(u64, u64)]) -> Option<Every> {
    if v.len() < 7 {
        return None;
    }
    let mut far: BTreeMap<u64, usize> = BTreeMap::new();
    for (i, x) in v.iter().enumerate() {
        for y in v[i + 1..].iter().take(16).filter(|y| y.1 - y.0 == x.1 - x.0) {
            *far.entry(y.0 - x.0).or_default() += 1
        }
    }
    let step = far.into_iter().max_by_key(|x| (x.1, std::cmp::Reverse(x.0)))?.0;
    let mut kinds: BTreeMap<(u64, u64), Vec<u64>> = BTreeMap::new();
    for (a, b) in v {
        kinds.entry((a % step, a % step + b - a)).or_default().push(a / step)
    }
    let (first, last) = (v[0].0 / step, v[v.len() - 1].0 / step);
    let steps = (last - first + 1) as usize;
    let mut odd = vec![];
    kinds.retain(|(a, b), at| {
        let keep = at.len() >= 4 && at.len() * 4 >= steps * 3;
        if !keep {
            odd.extend(at.iter().map(|k| (k * step + a, k * step + b)))
        }
        keep
    });
    if kinds.is_empty() || kinds.len() > 8 || odd.len() > 4 {
        return None;
    }
    odd.sort();
    let (a, b) = (kinds.values().map(|k| k[0]).min()?, kinds.values().map(|k| k[k.len() - 1]).max()?);
    let whole = (b - a + 1) * kinds.len() as u64;
    let from = kinds.iter().map(|(p, k)| k[0] * step + p.0).min()?;
    let to = kinds.iter().map(|(p, k)| k[k.len() - 1] * step + p.1).max()?;
    Some(Every {
        step,
        from,
        to,
        found: kinds.values().map(|k| k.len() as u64).sum(),
        whole,
        parts: kinds.into_keys().collect(),
        odd,
    })
}

pub fn compared(r: &Row, test: bool) -> String {
    let one = |v| compared_once(v, r.cc, test);
    if let Some(t) = spelled(r).filter(|_| !test) {
        return t;
    }
    if r.values[0] == r.values[1] {
        one(r.values[1])
    } else {
        format!("first {}, last {}", one(r.values[0]), one(r.values[1]))
    }
}

fn spelled(r: &Row) -> Option<String> {
    let size = r.values[1].2 as usize;
    let side = |f: fn(&(u64, u64)) -> u64| {
        let wide = size == 2 && r.pairs.iter().all(|p| f(p) >> 8 == 0);
        let mut b: Vec<u8> =
            r.pairs.iter().flat_map(|p| f(p).to_le_bytes()[..if wide { 1 } else { size }].to_vec()).collect();
        while b.last() == Some(&0) {
            b.pop();
        }
        let same = b.iter().all(|x| *x == b[0]);
        (b.len() > 2 && !same && b.iter().all(|x| (32..127).contains(x))).then(|| crate::say::text(&b, 80))
    };
    let enough = match size {
        1 | 2 => 3,
        4 => 2,
        8 => 1,
        _ => return None,
    };
    let (a, b) = (side(|p| p.0), side(|p| p.1));
    if r.pairs.len() < enough
        || a.is_none() && b.is_none()
        || size == 8 && r.pairs.len() == 1 && (a.is_none() || b.is_none())
    {
        return None;
    }
    let last = r.values[1];
    let sign = if last.0 == last.1 { "=" } else { "≠" };
    let end = if r.pairs.len() < r.times as usize { " and so on" } else { "" };
    Some(format!("{} {sign} {}{end}", a.unwrap_or("something".into()), b.unwrap_or("something".into())))
}

fn compared_once((a, b, sz): (u64, u64, u8), cc: u8, test: bool) -> String {
    let show = |v: u64, sz: u8| match v {
        _ if sz == 0 => String::new(),
        0..=9 => format!("{v}"),
        32..=126 if sz == 1 => format!("{v:#x} {:?}", v as u8 as char),
        _ if sz >= 4 && (-4096..0).contains(&(pretend_core::cpu::sext(v, sz) as i64)) => {
            format!("{}", pretend_core::cpu::sext(v, sz) as i64)
        }
        _ => format!("{v:#x}"),
    };
    if sz == 0 {
        return String::new();
    }
    let signed = cc != 255 && (cc >> 1 == 4 || cc >> 1 >= 6);
    let (x, y) = (pretend_core::cpu::sext(a, sz) as i64, pretend_core::cpu::sext(b, sz) as i64);
    let number = |x: i64, v: u64| if (-100_000..0).contains(&x) { x.to_string() } else { show(v, sz) };
    if test && signed && a == b {
        return format!("{} {} 0", number(x, a), ["<", "=", ">"][(x.cmp(&0) as i8 + 1) as usize]);
    }
    if test {
        return if a == b {
            format!("{} {} 0", show(a, sz), if a == 0 { "=" } else { "≠" })
        } else {
            format!("{} & {} = {}", show(a, sz), show(b, sz), show(a & b, sz))
        };
    }
    let less = |yes| if yes { "<" } else { ">" };
    let sign = if a == b {
        "="
    } else if signed {
        return format!("{} {} {}", number(x, a), less(x < y), number(y, b));
    } else if cc >> 1 == 1 || cc >> 1 == 3 {
        less(a < b)
    } else {
        "≠"
    };
    format!("{} {sign} {}", show(a, sz), show(b, sz))
}

pub fn quoted(s: &str) -> String {
    if s.chars().all(|c| c.is_ascii_alphanumeric() || "_-:.,@/+=".contains(c)) {
        s.into()
    } else {
        format!("\"{}\"", s.replace('"', "\\\""))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn searches_backward_begin_close() {
        assert!(back(7, 7).is_empty());
        assert_eq!(back(7, 4_000), [(7, 4_000)]);
        for (from, to) in [(0, 5_100), (1_000_000, 90_000_000), (3, 1 << 32)] {
            let v = back(from, to);
            assert!((v[0].1, v[0].0 > to - 4_100, v[v.len() - 1].0) == (to, true, from));
            assert!(v.windows(2).all(|w| w[1].1 > w[0].0 && w[1].1 - w[0].0 <= 8 && w[1].0 < w[0].0), "{v:?}")
        }
    }

    #[test]
    fn bytes_of_records() {
        let many = |n: u64, step: u64, parts: &[(u64, u64)]| {
            (1..=n)
                .flat_map(|k| parts.iter().map(move |p| (k * step + p.0, p.1)).collect::<Vec<_>>())
                .collect::<Vec<_>>()
        };
        assert_eq!(ranges(&[(3, 1), (4, 2), (9, 1)], 1, 9), "bytes 3-5, 9");
        assert_eq!(ranges(&many(74, 80, &[(5, 10), (39, 6)]), 1, 9), "bytes 5-14, 39-44 of each 80 (85 to 5,964)");
        let mut v = many(20, 80, &[(4, 1)]);
        v.remove(7);
        v.push((1701, 4));
        assert_eq!(ranges(&v, 1, 9), "bytes 4 of each 80 (84 to 1,604, 19 of 20), 1,701-1,704");
        assert_eq!(ranges(&many(12, 2, &[(0, 1)]), 1, 9), "byte 0 of each 2 (2 to 24)");
        let v: Vec<(u64, u64)> = [3, 8, 9, 17, 31, 40, 58, 77, 99, 131].map(|a| (a, 1)).to_vec();
        assert_eq!(ranges(&v, 1, 4), "bytes 3, 8-9, 17, 31 and 5 more");
    }
}
