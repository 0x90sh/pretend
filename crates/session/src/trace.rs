//! `trace`: a call as a folded tree, values each time a place is reached, single steps, the
//! functions that ran, and where two branches diverge.

use crate::expr::{self, Expr};
use crate::fold::{different, folded};
use crate::formula::number;
use crate::known::{Call, Reader};
use crate::look::split;
use crate::names::{Names, Own};
use crate::origin::{managed_bytes, managed_texts, value_text};
use crate::runtime::{start_up, Made};
use crate::say::{count, short, some, Reply};
use crate::session::{Res, Session};
use crate::texts::with_length;
use crate::timeline::{Halt, Moment, Search, State, Until};
use pretend_core::arch::{Arch, Slot};
use pretend_core::code::Block;
use pretend_core::cpu::Seen;
use pretend_core::interp::Observer;
use pretend_core::ir::{Flow as Way, Op, Term};
use pretend_core::Cpu;
use pretend_os::event::What;
use pretend_os::machine::{Flow, Watcher};
use pretend_os::Machine;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

fn shown(kind: &str, v: &(u64, String, Option<String>), float: Option<u64>) -> String {
    let n = v.0;
    match (kind, &v.2, float) {
        ("bool", ..) => (n as u8 != 0).to_string(),
        ("char", ..) => char::from_u32(n as u16 as u32).map_or(format!("{:#x}", n as u16), |c| format!("{c:?}")),
        ("int8", ..) => (n as i8).to_string(),
        ("int16", ..) => (n as i16).to_string(),
        ("int32", ..) => (n as i32).to_string(),
        ("int64", ..) => (n as i64).to_string(),
        ("uint8", ..) => (n as u8).to_string(),
        ("uint16", ..) => (n as u16).to_string(),
        ("uint32", ..) => format!("{:#x}", n as u32),
        ("float32", _, Some(f)) => f32::from_bits(f as u32).to_string(),
        ("float64", _, Some(f)) => f64::from_bits(f).to_string(),
        ("uint8[]" | "int8[]", Some(b), _) => b.clone(),
        (k, ..) if n == 0 && !k.starts_with("uint64") && !k.starts_with("native") && !k.starts_with("struct ") => {
            "null".into()
        }
        _ => v.1.clone(),
    }
}

const MAX_NODES: usize = 100_000;

#[derive(Default)]
struct Node {
    at: u64,
    callee: u64,
    /// The address that was called first. A PLT entry has a name when the function has none.
    via: u64,
    from: u64,
    args: Vec<String>,
    ret: Option<(u64, String)>,
    end: u64,
    kids: Vec<usize>,
    hidden: u64,
    line: Option<String>,
    runtime: bool,
    raw: Option<Box<Raw>>,
    back: bool,
    known: Option<Box<Call>>,
}

/// How a tree is shown: the number of arguments of unknown functions, and the calls left out because
/// the C runtime made them.
struct Look {
    argn: usize,
    runtime: HashSet<usize>,
}

pub struct Raw {
    regs: Vec<(u64, String, Option<String>)>,
    stack: Vec<(u64, String, Option<String>)>,
    floats: [u64; 4],
    ret: (u64, u64),
}

const MOST_ARGS: u64 = 6;
const HOUSEKEEPING: &str = " NtAllocateVirtualMemory NtFreeVirtualMemory NtProtectVirtualMemory NtQueryVirtualMemory NtWaitForSingleObject NtSetEvent NtResetEvent NtClearEvent NtCreateEvent NtClose NtQueryInformationProcess NtSetInformationProcess NtQueryInformationThread NtSetInformationThread NtQueryLicenseValue NtQueryPerformanceCounter NtQuerySystemInformation NtOpenThreadToken NtOpenProcessToken NtOpenThreadTokenEx NtOpenProcessTokenEx NtQueryInformationToken NtWaitForAlertByThreadId NtAlertThreadByThreadId NtReleaseSemaphore NtYieldExecution NtFlushInstructionCache NtReleaseMutant NtFlushProcessWriteBuffers NtGetContextThread NtSetTimerResolution NtTraceControl NtTraceEvent NtDelayExecution NtDuplicateObject NtCreateSemaphore NtCreateMutant NtCreateKeyedEvent NtQuerySystemInformationEx NtOpenSemaphore NtQueryObject NtQuerySection NtQueryKey NtCreateSection NtOpenSection NtMapViewOfSection NtUnmapViewOfSection NtSetInformationKey NtQuerySecurityAttributesToken NtApphelpCacheControl NtCreateWaitCompletionPacket NtAssociateWaitCompletionPacket NtCancelWaitCompletionPacket NtAlertThreadByThreadIdEx NtAlertMultipleThreadByThreadId NtResumeThread NtWaitForMultipleObjects NtSetIoCompletion NtSetIoCompletionEx NtRemoveIoCompletion NtRemoveIoCompletionEx NtCreateIoCompletion NtCreateTimer2 NtSetTimer2 NtCancelTimer2 NtCreateWorkerFactory NtSetInformationWorkerFactory NtReleaseWorkerFactoryWorker NtWorkerFactoryWorkerReady NtWaitForWorkViaWorkerFactory NtQueryInstallUILanguage NtQueryDefaultLocale NtIsUILanguageComitted ";

const RUNTIME: [&str; 7] =
    ["clr.dll", "coreclr.dll", "mscorwks.dll", "clrjit.dll", "mscorjit.dll", "mscoreei.dll", "mscoree.dll"];

const MAX_OPEN: usize = 100_000;
/// Levels of a tree. Rendering recurses once per level.
const MAX_DEPTH: usize = 200;

#[derive(Clone, Copy)]
struct Frame {
    sp: u64,
    ret: u64,
    node: Option<usize>,
    up: Option<usize>,
    level: usize,
    backs: u8,
    stub: bool,
    fresh: bool,
}

fn discount(back: bool, backs: u8) -> usize {
    (back && backs < 5) as usize
}

/// The open calls of a thread. A program can switch between several stacks, as goroutines and fibers
/// do, so each has its own list.
struct Open {
    all: Vec<Vec<Frame>>,
    cur: usize,
    before: Vec<usize>,
}

impl Default for Open {
    fn default() -> Open {
        Open { all: vec![vec![]], cur: 0, before: vec![0] }
    }
}

impl Open {
    fn list(&mut self) -> &mut Vec<Frame> {
        &mut self.all[self.cur]
    }

    fn last(&self) -> Option<&Frame> {
        let mut k = self.cur;
        for _ in 0..self.all.len() {
            match self.all[k].last() {
                Some(f) => return Some(f),
                None => k = self.before[k],
            }
        }
        None
    }

    fn turn(&mut self, to: usize) {
        if to != self.cur {
            self.before[to] = self.cur;
            self.cur = to
        }
    }

    fn called(&mut self, c: &Cpu, sp: u64) {
        let Some(top) = self.all[self.cur].last().map(|f| f.sp) else { return };
        if sp <= top && top - sp < 1 << 16 {
            return;
        }
        // nothing marks where one stack ends and another begins: an address far away or above every
        // open call is on another one
        let place = |a: u64| c.mem.region(a).map(|g| g.start);
        let same = |f: &Frame| f.sp >= sp && f.sp - sp < 8 << 20 && place(f.sp) == place(sp);
        let near = |l: &Vec<Frame>| l.iter().rev().find(|f| same(f)).map(|f| f.sp - sp);
        if near(&self.all[self.cur]).is_some() {
            let l = self.list();
            while l.last().is_some_and(|f| f.sp < sp) {
                l.pop();
            }
            return;
        }
        let best = (0..self.all.len()).filter_map(|i| Some((near(&self.all[i])?, i))).min();
        let free = || (1..self.all.len()).find(|i| self.all[*i].is_empty() && *i != self.cur);
        let to = best.map(|b| b.1).or_else(free).unwrap_or(self.all.len());
        if to == self.all.len() {
            if to > 1000 {
                return;
            }
            self.all.push(vec![]);
            self.before.push(self.cur)
        }
        self.turn(to)
    }

    fn arrived(&mut self, pc: u64, sp: u64) -> Option<usize> {
        let find = |l: &Vec<Frame>| l.iter().rev().take(200).position(|f| f.ret == pc && f.sp == sp).map(|i| i + 1);
        if let Some(n) = find(&self.all[self.cur]) {
            return Some(n);
        }
        let (i, n) = (0..self.all.len()).find_map(|i| Some((i, find(&self.all[i])?)))?;
        self.turn(i);
        Some(n)
    }

    fn back(&mut self, sp: u64, word: u64) -> bool {
        let ends = |f: &Frame| f.sp + word == sp;
        let l = &self.all[self.cur];
        if l.last().is_some_and(ends) || l.iter().rev().take(200).any(ends) {
            return true;
        }
        if let Some(i) = (0..self.all.len()).find(|i| self.all[*i].iter().rev().take(200).any(ends)) {
            self.turn(i);
            return true;
        }
        self.all[self.cur].last().is_some_and(|f| sp > f.sp && sp - f.sp < 1 << 20)
    }
}

struct Tree {
    own: Own,
    knows: u32,
    bits: u32,
    inside: bool,
    depth: usize,
    nodes: Vec<Node>,
    frames: BTreeMap<u32, Open>,
    go: (u64, u64),
    tid: u32,
    pid: u32,
    other: bool,
    windows: bool,
    pending: Option<(u64, u64)>,
    links: bool,
    left: bool,
    at: u64,
    logged: u64,
    one: bool,
    home: u32,
    done: bool,
    total: u64,
    managed: bool,
    quiet: bool,
    /// Calls that follow the return of the first function belong to the answer too.
    part: bool,
    plain: Vec<(u64, u64, bool)>,
    /// Recognized functions, shown without what they call.
    closed: HashSet<u64>,
    /// Checks inserted by the compiler, which are left out.
    checks: HashSet<u64>,
    reader: Reader,
    names: Names,
}

impl Raw {
    pub fn read(c: &mut Cpu) -> Box<Raw> {
        let w = c.regs.bits as u64 / 8;
        let sp = c.regs.sp();
        let regs = if w == 8 { vec![1, 2, 8, 9] } else { vec![1, 2] };
        let regs: Vec<u64> = regs.iter().map(|r: &usize| c.regs.r[*r]).collect();
        let stack: Vec<u64> = (0..MOST_ARGS)
            .map(|i| expr::peek_n(c, sp + if w == 8 { 0x28 } else { 4 } + w * i, w as usize).unwrap_or(0))
            .collect();
        let mut show = |v: Vec<u64>| {
            v.into_iter()
                .map(|v| (v, managed_texts(c, v).unwrap_or_else(|| value_text(c, v)), managed_bytes(c, v)))
                .collect()
        };
        let (regs, stack) = (show(regs), show(stack));
        let floats = std::array::from_fn(|i| expr::num(&c.regs.v[i].bytes()[..8]));
        Box::new(Raw { regs, stack, floats, ret: (0, 0) })
    }
}

impl Raw {
    pub fn gave(&mut self, c: &mut Cpu, ret: u64) {
        self.ret = (ret, expr::num(&c.regs.v[0].bytes()[..8]));
        if let Some(b) = managed_bytes(c, ret) {
            self.regs.push((ret, String::new(), Some(b)))
        }
    }
}

impl Tree {
    fn raw(&self, c: &mut Cpu) -> Option<Box<Raw>> {
        self.managed.then(|| Raw::read(c))
    }

    fn args(&self, c: &mut Cpu, n: u64) -> Vec<String> {
        (0..n)
            .map(|i| {
                let v = expr::arg_in(c, self.windows, self.go, i as usize).unwrap_or(0);
                value_text(c, v)
            })
            .collect()
    }

    fn loaded(&mut self, m: &mut Machine) {
        self.knows = m.sys.modules;
        self.own.loaded(m);
        self.reader.loaded(m, &mut self.names);
        if self.managed {
            let runtime = |x: &crate::names::Module| RUNTIME.iter().any(|n| x.name.eq_ignore_ascii_case(n));
            let system = |x: &crate::names::Module| {
                ["\\system32\\", "\\syswow64\\", "\\winsxs\\"].iter().any(|p| x.path.to_lowercase().contains(p))
            };
            self.plain = crate::names::modules(m)
                .iter()
                .filter(|x| runtime(x) || system(x))
                .map(|x| (x.base, x.base + x.size, runtime(x)))
                .collect()
        }
    }

    fn by_runtime(&self, c: &mut Cpu, thread: u32) -> bool {
        let Some(open) = self.frames.get(&thread) else { return false };
        for f in open.all[open.cur].iter().rev() {
            let Some(back) = expr::peek_n(c, f.sp, self.bits as usize / 8) else { return false };
            match self.plain.iter().find(|p| p.0 <= back && back < p.1) {
                Some((.., true)) => return true,
                None if c.mem.region(back).is_some_and(|g| g.prot & pretend_core::mem::X != 0) => return false,
                _ => {}
            }
        }
        false
    }

    fn came_back(&mut self, c: &mut Cpu) {
        let (pc, sp) = (c.regs.at(), c.regs.sp());
        let Some(open) = self.frames.get_mut(&self.tid) else { return };
        let Some(n) = open.arrived(pc, sp) else { return };
        let first = open.cur == 0;
        let ret = c.regs.result();
        for i in 1..=n {
            let Some(node) = open.list().pop().and_then(|f| f.node) else { continue };
            let node = &mut self.nodes[node];
            node.end = self.at;
            if i == n {
                node.ret = Some((ret, value_text(c, ret)));
                if let Some(k) = &mut node.known {
                    self.reader.leave(c, k)
                }
            }
        }
        let empty = open.list().is_empty();
        self.done = self.one && self.tid == self.home && first && empty;
        if empty && !first {
            open.cur = open.before[open.cur]
        }
    }

    fn reached(&mut self, c: &mut Cpu) {
        let (sp, pc, at) = (c.regs.sp(), c.regs.at(), self.at);
        let Some(f) = self.frames.get(&self.tid).and_then(|f| f.last()).copied() else { return };
        let back = f.up.is_some();
        let less = discount(back, f.backs);
        if f.node.is_some()
            || f.sp != sp
            || f.level.saturating_sub(less) > self.depth
            || self.nodes.len() >= MAX_NODES
            || !self.own.has(pc)
        {
            return;
        }
        let (args, raw) = (self.args(c, 4), self.raw(c));
        self.nodes.push(Node { at, callee: pc, via: pc, from: pc, args, raw, back, ..Node::default() });
        let n = self.nodes.len() - 1;
        if let Some(u) = f.up {
            self.nodes[u].kids.push(n);
            self.nodes[u].hidden = self.nodes[u].hidden.saturating_sub(1)
        }
        if let Some(f) = self.frames.get_mut(&self.tid).and_then(|f| f.list().last_mut()) {
            (f.node, f.up, f.level, f.backs) =
                (Some(n), Some(n), f.level + !back as usize - less, f.backs + (less > 0) as u8)
        }
    }

    fn enter(&mut self, c: &mut Cpu, from: u64) {
        self.total += 1;
        let (sp, pc, at) = (c.regs.sp(), c.regs.at(), self.at);
        let open = self.frames.entry(self.tid).or_default();
        open.called(c, sp);
        // its return address was overwritten, as after `call next; next: pop eax`
        let l = open.list();
        while !self.links && l.last().is_some_and(|f| f.sp == sp) && l.len() > 1 {
            l.pop();
        }
        let full = l.len() >= MAX_OPEN;
        let first = l.is_empty();
        let outer = if self.part { (Some(0), 1) } else { (None, 0) };
        let (up, level) = open.last().map_or(outer, |f| (f.up, f.level));
        let mine = self.inside || self.own.has(from);
        let back = up.is_some() && (!mine || first) && self.own.has(pc);
        let backs = open.last().map_or(0, |f| f.backs);
        let see = (mine || back)
            && level.saturating_sub(discount(back, backs)) <= self.depth
            && self.nodes.len() < MAX_NODES
            && !full
            && !self.checks.contains(&pc)
            && (self.inside || !(self.own.in_protector(pc, at) && self.own.in_protector(from, at)));
        let node = see.then(|| {
            let args = self.args(c, 4);
            let raw = self.raw(c);
            let known = self.reader.enter(c).map(Box::new);
            self.nodes.push(Node { at, callee: pc, via: pc, from, args, raw, back, known, ..Node::default() });
            self.nodes.len() - 1
        });
        if !full {
            let more = node.is_some() && !back;
            let less = if node.is_some() { discount(back, backs) } else { 0 };
            let ret = if self.links { c.regs.arch.code_at(expr::return_address(c).unwrap_or(0)) } else { 0 };
            let closed = node.is_some() && !self.inside && self.closed.contains(&pc);
            let f = Frame {
                sp,
                ret,
                node,
                up: node.or(up),
                level: if closed { MAX_DEPTH + 10 } else { level + more as usize - less },
                backs: backs + (less > 0) as u8,
                stub: false,
                fresh: true,
            };
            self.frames.entry(self.tid).or_default().list().push(f)
        }
        if let Some(u) = up {
            match node {
                Some(n) => self.nodes[u].kids.push(n),
                None => self.nodes[u].hidden += !self.checks.contains(&pc) as u64,
            }
        }
    }
}

impl Observer for Tree {
    const OPS: bool = false;
    const BLOCKS: bool = true;
    fn insn(&mut self, c: &mut Cpu, _b: &Block, n: usize) -> bool {
        self.at = c.icount + n as u64;
        if self.other {
            return false;
        }
        if n == 0 && std::mem::take(&mut self.left) {
            self.came_back(c)
        }
        if self.done {
            return true;
        }
        if n == 0 && c.regs.bits == self.bits {
            if let Some((from, _)) = self.pending.take() {
                self.enter(c, from)
            }
            if self.managed {
                self.reached(c)
            }
        }
        false
    }

    fn end(&mut self, c: &mut Cpu, b: &Block) {
        self.at = c.icount + b.n() - 1;
        if c.regs.bits != self.bits || self.other {
            return;
        }
        let sp = c.regs.sp();
        self.left = self.links && b.flow != Way::Call && (b.flow == Way::Ret || matches!(b.term, Term::Reg(_)));
        if self.links && b.flow == Way::Ret {
            return;
        }
        let Some(open) = self.frames.get_mut(&self.tid) else { return };
        if b.flow == Way::Ret && !open.back(sp, c.regs.bits as u64 / 8) {
            return;
        }
        let first = open.cur == 0;
        let frames = open.list();
        match b.flow {
            Way::Call => {
                if let Some(f) = frames.last_mut() {
                    f.fresh = false
                }
                self.pending = Some((c.regs.at(), sp))
            }
            Way::Ret => {
                let ret = c.regs.result();
                let word = c.regs.bits as u64 / 8;
                while let Some(f) = frames.last().filter(|f| f.sp < sp).copied() {
                    frames.pop();
                    // inner calls were left without a return, as exceptions do
                    let back = f.sp + word <= sp && frames.last().is_none_or(|f| f.sp >= sp);
                    if let Some(n) = f.node {
                        let n = &mut self.nodes[n];
                        n.end = self.at + 1;
                        if back {
                            n.ret = Some((ret, value_text(c, ret)));
                            if let Some(k) = &mut n.known {
                                self.reader.leave(c, k)
                            }
                            if let Some(r) = &mut n.raw {
                                r.gave(c, ret)
                            }
                        }
                    }
                }
                let empty = frames.is_empty();
                self.done = self.one && self.tid == self.home && first && empty;
                if empty && !first {
                    open.cur = open.before[open.cur]
                }
            }
            Way::Jump | Way::On => {
                if let Some(f) = frames.last_mut() {
                    if f.fresh {
                        // `endbr64; jmp [table]` or `push n; jmp resolver`. A conditional return
                        // that is not taken continues right behind the block
                        let leaves = match b.term {
                            Term::Reg(r) => c.regs.r[r as usize] != b.insn_pc(b.marks.len()),
                            Term::Jump(_) => true,
                            _ => false,
                        };
                        f.stub = b.marks.len() <= 4 && leaves && f.sp >= sp && f.sp - sp <= 16;
                        f.fresh = false
                    }
                    if (f.stub || self.managed) && f.sp == sp {
                        if let (Term::Reg(r), Some(n)) = (b.term, f.node) {
                            self.nodes[n].callee = c.regs.r[r as usize];
                            let pc = std::mem::replace(&mut c.regs.pc, c.regs.r[r as usize]);
                            self.nodes[n].known = self.reader.enter(c).map(Box::new);
                            c.regs.pc = pc
                        }
                    }
                }
            }
        }
    }
}

impl Watcher for Tree {
    const SEES: bool = false;
    fn system(&mut self, m: &mut Machine, _: &[Seen], _: &[Flow]) {
        self.other = m.pid() != self.pid;
        if self.other {
            return;
        }
        if self.knows != m.sys.modules {
            self.loaded(m)
        }
        self.reader.system(m);
        self.tid = m.tid();
        self.frames.entry(self.tid).or_default();
        for e in m.sys.log.since(self.logged).cloned().collect::<Vec<_>>() {
            if matches!(e.what, What::Output { .. } | What::File { .. }) || self.nodes.len() >= MAX_NODES {
                continue;
            }
            let l = crate::calls::line(&e, &mut |a| format!("{a:#x}"));
            let asked = match &e.what {
                What::Call { .. } => true,
                What::Module { name, .. } => name.to_lowercase().starts_with("c:\\windows\\"),
                _ => false,
            };
            let runtime = asked && self.managed && self.by_runtime(&mut m.cpu, e.thread);
            let last = self.frames.get(&e.thread).and_then(|f| f.last().map(|f| (f.up, f.node.is_none())));
            // below a call that is not part of the tree
            let deeper = last.is_some_and(|l| l.1) && !self.managed;
            let up = last.and_then(|l| l.0);
            if let Some(u) = up {
                let library = u > 0 && !self.managed && !self.own.has(self.nodes[u].callee);
                if (library || deeper) && !self.inside && matches!(e.what, What::Call { .. } | What::Module { .. }) {
                    self.quiet = true;
                    continue;
                }
                self.nodes.push(Node { at: e.at, end: e.at, line: Some(l), runtime, ..Node::default() });
                let n = self.nodes.len() - 1;
                self.nodes[u].kids.push(n)
            }
        }
        self.logged = m.sys.log.len();
        if self.pending.is_some() {
            self.pending = None
        }
    }
}

struct Functions {
    /// Calls between the pieces of a protector.
    pieces: u64,
    from: Option<u64>,
    at: u64,
    map: HashMap<u64, (u64, u64, u64)>,
    own: Own,
    knows: u32,
    pid: u32,
    other: bool,
    /// The last jump, if it may be the call of a function.
    jump: Option<u64>,
    pending: Vec<Entered>,
    /// Functions that were entered without a call instruction.
    jumped: HashSet<u64>,
}

/// A jump or return to a place that finds a return address on the stack. It was a call if that address
/// is reached with the stack above it.
struct Entered {
    callee: u64,
    from: u64,
    at: u64,
    back: u64,
    sp: u64,
}

const MOST_PENDING: usize = 64;
/// As many arguments as a function reads.
const AUTO: usize = usize::MAX;

impl Observer for Functions {
    const OPS: bool = false;
    const BLOCKS: bool = true;
    fn insn(&mut self, c: &mut Cpu, _b: &Block, n: usize) -> bool {
        if self.other {
            return false;
        }
        self.at = c.icount + n as u64;
        if n == 0 {
            if let Some(f) = self.from.take() {
                if self.own.in_protector(c.regs.at(), self.at) && self.own.in_protector(f, self.at) {
                    self.pieces += 1
                } else {
                    let e = self.map.entry(c.regs.at()).or_insert((0, self.at, f));
                    e.0 += 1
                }
            }
            if let Some(f) = self.jump.take() {
                self.entered(c, f)
            }
            if !self.pending.is_empty() {
                let (pc, sp) = (c.regs.at(), c.regs.sp());
                if let Some(i) = self.pending.iter().rposition(|p| p.back == pc && sp > p.sp && sp - p.sp <= 0x100) {
                    let p = self.pending.swap_remove(i);
                    self.pending.truncate(i);
                    let e = self.map.entry(p.callee).or_insert((0, p.at, p.from));
                    (e.0, e.1) = (e.0 + 1, e.1.min(p.at));
                    self.jumped.insert(p.callee);
                }
            }
        }
        false
    }

    fn end(&mut self, c: &mut Cpu, b: &Block) {
        if b.flow == Way::Call && !self.other {
            let pc = c.regs.at();
            if self.own.has(pc) {
                self.from = Some(pc)
            }
        } else if !self.other && c.regs.arch == Arch::X86 && (b.flow == Way::Ret || matches!(b.term, Term::Reg(_))) {
            self.jump = Some(b.pc)
        }
    }
}

impl Functions {
    fn entered(&mut self, c: &mut Cpu, from: u64) {
        let (pc, sp, w) = (c.regs.at(), c.regs.sp(), c.regs.word());
        let Some(back) = expr::peek_n(c, sp, w).filter(|a| self.own.has(pc) && self.own.has(*a) && *a != pc) else {
            return;
        };
        let runs = c.mem.region(back).is_some_and(|g| g.prot & pretend_core::mem::X != 0);
        // an ordinary return leads behind a call, and an ordinary tail call has such a return address
        let piece = self.own.in_protector(pc, self.at) && self.own.in_protector(from, self.at);
        if piece || !runs || crate::stack::behind_call(c, back) || crate::stack::behind_call(c, pc) {
            return;
        }
        if self.pending.len() == MOST_PENDING {
            self.pending.remove(0);
        }
        self.pending.push(Entered { callee: pc, from, at: self.at, back, sp })
    }
}

impl Watcher for Functions {
    const SEES: bool = false;
    fn system(&mut self, m: &mut Machine, _: &[Seen], _: &[Flow]) {
        self.other = m.pid() != self.pid;
        if self.knows != m.sys.modules && !self.other {
            self.knows = m.sys.modules;
            self.own.loaded(m)
        }
    }
}

/// Finds the call of `main`. Without symbols it is recognized by its arguments: a count and a list
/// of that many strings.
struct Main {
    own: Own,
    base: u64,
    windows: bool,
    bits: u32,
    called: bool,
    found: Option<u64>,
}

impl Main {
    fn list(&self, c: &mut Cpu, n: u64, at: u64) -> bool {
        let w = self.bits as usize / 8;
        if n == 0 || n > 4096 || at < 0x1000 || at % w as u64 != 0 {
            return false;
        }
        let mut b = [0; 1];
        (0..n).all(|i| {
            expr::peek_n(c, at.wrapping_add(i * w as u64), w).is_some_and(|p| p >= 0x1000 && c.peek(p, &mut b) == 1)
        }) && expr::peek_n(c, at.wrapping_add(n * w as u64), w) == Some(0)
    }

    fn check(&mut self, c: &mut Cpu) -> Option<u64> {
        let pc = c.regs.at();
        let mut a = [0; 4];
        for (i, a) in a.iter_mut().enumerate() {
            *a = expr::arg_in(c, self.windows, (0, 0), i)?
        }
        // `__libc_start_main` takes main as its first argument
        let code = |c: &Cpu, a: u64| c.mem.region(a).is_some_and(|g| g.prot & pretend_core::mem::X != 0);
        if !self.windows {
            return (self.own.has(a[0]) && code(c, a[0]) && self.list(c, a[1] as u32 as u64, a[2])).then_some(a[0]);
        }
        if !self.own.has(pc) || !code(c, pc) {
            return None;
        }
        if self.list(c, a[0] as u32 as u64, a[1]) {
            return Some(pc);
        }
        let mut b = [0; 1];
        (a[0] == self.base && a[1] == 0 && a[2] >= 0x1000 && a[3] as u32 <= 0xffff && c.peek(a[2], &mut b) == 1)
            .then_some(pc)
    }
}

impl Observer for Main {
    const OPS: bool = false;
    const BLOCKS: bool = true;
    fn insn(&mut self, c: &mut Cpu, _b: &Block, n: usize) -> bool {
        if n == 0 && std::mem::take(&mut self.called) && self.found.is_none() {
            self.found = self.check(c)
        }
        self.found.is_some()
    }

    fn end(&mut self, c: &mut Cpu, b: &Block) {
        self.called = b.flow == Way::Call && c.regs.bits == self.bits
    }
}

/// Finds the `main` of a Rust program, which is not the one the C library calls. The runtime gets a
/// pointer to it, a vtable and the argument count.
struct Author {
    own: Own,
    windows: bool,
    bits: u32,
    count: u64,
    /// Pages of memory that were free at the start.
    free: u64,
    called: bool,
    found: Option<u64>,
}

impl Author {
    /// The snapshot at the end holds what the program filled, and a second copy of that is not worth a
    /// name. The runtime takes little memory before it calls its main function.
    const MOST_PAGES: u64 = 64 << 8;

    fn check(&self, c: &mut Cpu) -> Option<u64> {
        let w = self.bits as usize / 8;
        let mut a = [0; 3];
        for (i, a) in a.iter_mut().enumerate() {
            *a = expr::arg_in(c, self.windows, (0, 0), i)?
        }
        // the vtable: drop function, size and alignment, both those of a pointer
        let table = |c: &mut Cpu, k: u64| expr::peek_n(c, a[1].wrapping_add(k * w as u64), w);
        if a[2] as u32 as u64 != self.count
            || a[0] < 0x1000
            || table(c, 1) != Some(w as u64)
            || table(c, 2) != Some(w as u64)
        {
            return None;
        }
        let f = expr::peek_n(c, a[0], w)?;
        (self.own.has(f) && c.mem.region(f).is_some_and(|g| g.prot & pretend_core::mem::X != 0)).then_some(f)
    }
}

impl Observer for Author {
    const OPS: bool = false;
    const BLOCKS: bool = true;
    fn insn(&mut self, c: &mut Cpu, _b: &Block, n: usize) -> bool {
        if n == 0 && std::mem::take(&mut self.called) && self.found.is_none() {
            self.found = self.check(c)
        }
        self.found.is_some() || self.free.saturating_sub(c.mem.free()) > Self::MOST_PAGES
    }

    fn end(&mut self, c: &mut Cpu, b: &Block) {
        self.called = b.flow == Way::Call && c.regs.bits == self.bits
    }
}

impl Watcher for Author {
    const SEES: bool = false;
}

impl Watcher for Main {
    const SEES: bool = false;
    fn system(&mut self, m: &mut Machine, _: &[Seen], _: &[Flow]) {
        self.own.loaded(m)
    }
}

struct Steps {
    list: Vec<(u64, u64, u32)>,
    /// Accesses to memory: number of the step, address, length, value, and whether it was written.
    memory: Vec<(usize, u64, u8, u64, bool)>,
    /// Before each step.
    flags: Vec<u64>,
    keep: Vec<u8>,
    regs: Vec<u64>,
    max: usize,
    tid: u32,
}

impl Observer for Steps {
    fn after(&mut self, c: &mut Cpu, _: &Op, seen: &[Seen]) {
        for s in seen.iter().filter(|s| s.len <= 8) {
            let mut b = [0; 8];
            c.peek(s.at, &mut b[..s.len as usize]);
            self.memory.push((self.list.len().saturating_sub(1), s.at, s.len, u64::from_le_bytes(b), s.write))
        }
    }

    fn insn(&mut self, c: &mut Cpu, _b: &Block, n: usize) -> bool {
        if self.list.len() > self.max {
            return true;
        }
        self.regs.extend(self.keep.iter().map(|r| c.regs.r[*r as usize]));
        self.list.push((c.icount + n as u64, c.regs.at(), self.tid));
        self.flags.push(c.regs.arith());
        false
    }
}

impl Watcher for Steps {
    const SEES: bool = false;
    fn system(&mut self, m: &mut Machine, _: &[Seen], _: &[Flow]) {
        self.tid = m.tid()
    }
}

struct Path {
    n: u64,
    hash: u64,
    sums: Vec<u64>,
    keep: Option<u64>,
    list: Vec<(u64, u64)>,
}

const STRETCH: u64 = 1 << 16;
impl Observer for Path {
    const OPS: bool = false;
    fn insn(&mut self, c: &mut Cpu, _b: &Block, n: usize) -> bool {
        self.hash = (self.hash.rotate_left(5) ^ c.regs.at()).wrapping_mul(0x517c_c1b7_2722_0a95);
        if let Some(k) = self.keep {
            if self.n >= k + STRETCH {
                return true;
            }
            if self.n >= k {
                self.list.push((c.icount + n as u64, c.regs.at()))
            }
        }
        self.n += 1;
        if self.n % STRETCH == 0 {
            self.sums.push(self.hash)
        }
        false
    }
}

impl Watcher for Path {
    const SEES: bool = false;
}

impl Session {
    pub fn first_own(&mut self, branch: u32) -> Res<Option<Moment>> {
        let tip = self.line.branch(branch).tip();
        self.goto_in(self.program(), tip)?;
        if let Some(s) = self.unpacked_at(branch)? {
            return Ok(Some(s.at));
        }
        let Some(entry) = self.names.entry(&mut self.m) else { return Ok(None) };
        self.arrival(branch, entry, 1)
    }

    /// Whether a call ended with the step before this moment. A kernel function that Pretend plays is one
    /// step, so the moment in `calls` is already behind it.
    fn just_returned(&mut self) -> bool {
        let (at, tid, pc) = (self.m.cpu.icount, self.m.tid(), self.m.cpu.regs.at());
        let log = &self.m.sys.log;
        let ended = log
            .since(log.len().saturating_sub(32))
            .any(|e| e.at == at && e.thread == tid && e.pc == pc && matches!(e.what, What::Call { .. }));
        ended && crate::stack::behind_call(&mut self.m.cpu, pc)
    }

    /// When the call that is shown at `m` has returned to its caller.
    pub fn after_call(&mut self, m: Moment) -> Res<Moment> {
        let tip = self.line.branch(m.branch).tip();
        self.goto(m)?;
        if self.just_returned() {
            return Ok(m);
        }
        let mut from = m;
        if self.insn_text(self.m.cpu.regs.at()).starts_with("call") && m.at < tip.at {
            from.at += 1;
            self.goto(from)?
        }
        let (tid, sp) = (self.m.tid(), self.m.cpu.regs.sp());
        let arch = self.m.cpu.regs.arch;
        let back = expr::return_address(&mut self.m.cpu)
            .map(|b| arch.code_at(b))
            .filter(|b| crate::stack::behind_call(&mut self.m.cpu, *b))
            .ok_or_else(|| format!("no function begins at {}, so there is nothing to wait for", self.name(m)))?;
        while let Some(x) = self.search_from(from, back)? {
            self.goto(x)?;
            if self.m.tid() == tid && self.m.cpu.regs.sp() >= sp {
                return Ok(x);
            }
            from.at = x.at + 1;
            if from.at >= tip.at {
                break;
            }
        }
        Err(format!("the call at {} did not return up to {}", self.name(m), self.name(tip)))
    }

    pub fn main_at(&mut self, branch: u32) -> Res<Option<(Moment, u64)>> {
        let tip = self.line.branch(branch).tip();
        let pid = self.program();
        self.goto_in(pid, tip)?;
        let bits = self.names.bits(&mut self.m);
        let windows = matches!(self.m.sys.os, pretend_os::Os::Windows(_));
        let named = self.names.main(&mut self.m);
        // before an unpacked program starts, its main function is not there yet
        let since = self.unpacked_at(branch)?.map_or(0, |s| s.at.at);
        let since = Moment { branch, at: since };
        self.goto_in(pid, tip)?;
        let mut a = match named {
            Some((a, true)) => return Ok(self.arrival_since(since, a)?.map(|m| (m, a))),
            Some((a, false)) => a,
            None => {
                let Some(from) = self.first_own(branch)? else { return Ok(None) };
                self.goto_in(pid, tip)?;
                let own = self.names.own(&mut self.m);
                let base = self.modules().first().map_or(0, |m| m.base);
                let mut f = Main { own, base, windows, bits, called: false, found: None };
                let to = Moment { at: tip.at.min(from.at.saturating_add(20_000_000)), ..tip };
                self.follow_own(from, to, &mut f)?;
                let Some(a) = f.found else { return Ok(None) };
                self.behind_jumps(a)
            }
        };
        let Some(first) = self.arrival_since(since, a)? else { return Ok(None) };
        self.goto(first)?;
        let count = expr::arg_in(&mut self.m.cpu, windows, (0, 0), 0).unwrap_or(0) as u32 as u64;
        let own = self.names.own(&mut self.m);
        let free = self.m.cpu.mem.free();
        let mut f = Author { own, windows, bits, count, free, called: false, found: None };
        self.follow_own(first, Moment { at: tip.at.min(first.at.saturating_add(100_000)), ..tip }, &mut f)?;
        self.goto_in(pid, tip)?;
        let deeper = f.found.is_some();
        a = f.found.unwrap_or(a);
        if deeper || named.is_none() {
            let end = self.extent(a).1.max(a + 1);
            self.names.set_main(&self.m, (a, end));
        }
        Ok(self.arrival_since(since, a)?.map(|m| (m, a)))
    }

    pub fn seek_main(&mut self, a: &Value) -> Res<()> {
        fn asks(v: &Value) -> bool {
            match v {
                Value::String(s) => {
                    let word = |c: char| c.is_alphanumeric() || c == '_';
                    s.match_indices("main")
                        .any(|(i, _)| !s[..i].ends_with(word) && !s[i + 4..].starts_with(|c| word(c) || c == '@'))
                }
                Value::Array(l) => l.iter().any(asks),
                _ => false,
            }
        }
        let tip = self.line.branch(self.cur.branch).tip();
        if tip.at == 0 || self.sought == Some(tip) || !a.as_object().is_some_and(|o| o.values().any(asks)) {
            return Ok(());
        }
        let back = self.here_now();
        if self.names.find(&mut self.m, "main").is_none() {
            self.sought = Some(tip);
            self.main_at(tip.branch)?;
            self.goto(back)?
        }
        Ok(())
    }

    pub fn begins(&mut self, branch: u32) -> Res<Moment> {
        if let Some((_, m)) = self.far_main.filter(|f| f.0 == branch) {
            return Ok(m);
        }
        let start = Moment { branch, at: 0 };
        let own = self.first_own(branch).map(|m| m.unwrap_or(start));
        let main = match &own {
            Ok(_) => self.aside(|s| s.main_at(branch)),
            Err(e) => Err(e.clone()),
        };
        match main {
            Ok(m) => Ok(m.map(|m| m.0).unwrap_or(own?)),
            Err(_) => {
                self.brake.check()?;
                let m = own.unwrap_or(start);
                self.far_main = Some((branch, m));
                Ok(m)
            }
        }
    }

    pub fn since(&mut self, s: &str, branch: u32) -> Res<Moment> {
        if s == "main" {
            self.begins(branch)
        } else {
            self.moment(s)
        }
    }

    /// Where a look at a part of the run ends: at `--until`, otherwise at the end of the branch.
    pub fn end_of(&mut self, a: &Value) -> Res<Moment> {
        let to = match a["until"].as_str() {
            Some(s) => self.moment(s)?,
            None => self.line.branch(self.cur.branch).tip(),
        };
        if to.at == 0 {
            return Err(format!("nothing ran before {}. pretend run {}", self.name(to), self.id));
        }
        Ok(to)
    }

    /// Where a look at the run up to `to` begins: at `--from`, otherwise at main.
    pub fn from_or_main(&mut self, a: &Value, to: Moment) -> Res<Moment> {
        if a["from"].is_null() {
            let m = self.begins(to.branch)?;
            return Ok(if m.at < to.at { m } else { Moment { branch: to.branch, at: 0 } });
        }
        self.from_or_start(a, to)
    }

    pub fn from_or_start(&mut self, a: &Value, to: Moment) -> Res<Moment> {
        let Some(s) = a["from"].as_str() else { return Ok(Moment { branch: to.branch, at: 0 }) };
        let given = self.since(s, to.branch)?;
        let from = Moment { branch: to.branch, at: given.at };
        if self.home(from) != self.home(given) {
            return Err(format!(
                "--from {} is not on the way to {}. --until selects the branch",
                self.name(given),
                self.name(to)
            ));
        }
        if from.at >= to.at {
            return Err(format!("--from {} is not before the end at {}", self.name(given), self.name(to)));
        }
        Ok(from)
    }

    pub fn trace(&mut self, a: &Value) -> Res<Reply> {
        if let Some(a) = crate::look::at_behind(a) {
            return self.trace(&a);
        }
        let what = a["what"].as_str().map(|w| w.trim()).filter(|w| !w.is_empty()).unwrap_or("all").to_string();
        let max = crate::say::lines(a);
        // these look at the run up to a moment, which also selects the branch
        let ranged = matches!(
            &*what,
            "functions"
                | "library"
                | "expects"
                | "report"
                | "map"
                | "machine"
                | "asks"
                | "races"
                | "locks"
                | "exceptions"
        );
        if ranged && a["at"].is_string() {
            if a["until"].is_string() {
                return Err(format!("--at and --until both name the end of trace {what}. --from names its beginning"));
            }
            let mut a = a.clone();
            a["until"] = a["at"].take();
            return self.trace(&a);
        }
        match what.as_str() {
            w if w.len() > 4096 => return Err(format!("{:?} is too long for a name", short(w))),
            "steps" => {
                only(a, "steps", &["count", "save"])?;
                return if a["save"] == true { self.save_steps(a) } else { self.trace_steps(a, max) };
            }
            "functions" => {
                only(a, "functions", &["from", "until", "inside"])?;
                return self.trace_functions(a, max);
            }
            "diff" => {
                only(a, "diff", &["with", "from"])?;
                return self.trace_diff(a);
            }
            "library" | "expects" | "asks" | "exceptions" | "report" | "map" => {
                only(
                    a,
                    &what,
                    match &*what {
                        "library" => &["show", "from", "until", "clock"],
                        "expects" | "map" => &["show", "from", "until"],
                        "asks" => &["show", "inside", "from", "until"],
                        _ => &["from", "until"],
                    },
                )?;
                return match &*what {
                    "library" => self.trace_library(a, max),
                    "expects" => self.trace_expects(a, max),
                    "asks" => self.trace_asks(a, max),
                    "exceptions" => self.trace_exceptions(a, max),
                    "map" => self.trace_map(a, max),
                    _ => self.trace_report(a, max),
                };
            }
            "machine" => {
                only(a, "machine", &["from", "until"])?;
                return self.trace_machine(a, max);
            }
            "races" => {
                only(a, "races", &["inside", "from", "until"])?;
                return self.trace_races(a, max);
            }
            "locks" => {
                only(a, "locks", &["from", "until"])?;
                return self.trace_locks(a, max);
            }
            _ => {}
        }
        if let Some(f) = what.strip_prefix("formula:") {
            only(a, "formula", &["args"])?;
            return self.trace_formula(f, a);
        }
        if let Some(p) = what.strip_prefix("sweep").filter(|p| p.is_empty() || p.starts_with(':')) {
            only(a, "sweep", &["show", "inside"])?;
            return self.trace_sweep(p.trim_start_matches(':'), a, max);
        }
        if what.starts_with("x:") {
            only(a, "of memory", &["from", "until"])?;
            return self.trace_touches(&what, a, max);
        }
        if a["show"].is_null() && a["when"].is_null() {
            let whole = matches!(&*what, "all" | "program");
            only(
                a,
                "of a call",
                if whole { &["depth", "args", "inside", "from", "until"] } else { &["depth", "args", "inside"] },
            )?;
            let mut a = a.clone();
            if a["from"].is_string() {
                a["at"] = a["from"].clone()
            }
            match a["at"].as_str() {
                Some("first") => a["at"] = Value::Null,
                Some("last") => a["at"] = format!("last {what}").into(),
                _ => {}
            }
            return self.trace_call(&what, &a, max);
        }
        only(a, "with --show or --when", &["show", "when", "from", "until"])?;
        if matches!(&*what, "all" | "program") {
            return Err(format!("--show and --when need a place: pretend trace {} ADDRESS --show args", self.id));
        }
        self.trace_values(&what, a, max)
    }

    fn trace_call(&mut self, what: &str, a: &Value, max: usize) -> Res<Reply> {
        let to = self.line.branch(self.cur.branch).tip();
        let whole = matches!(what, "all" | "program");
        let start = if whole {
            match a["at"].as_str() {
                Some(m) => self.since(m, to.branch)?,
                None => self.begins(to.branch)?,
            }
        } else {
            let from = match a["at"].as_str() {
                Some(m) => Some(self.moment(m)?),
                None => None,
            };
            let from =
                from.map(|f| if f.at > 0 && f == self.line.branch(f.branch).tip() { Moment { at: 0, ..f } } else { f });
            match from {
                Some(f) => {
                    self.goto(f)?;
                    let addr = self.place_of(what)?;
                    if self.m.cpu.regs.at() == addr {
                        f
                    } else {
                        self.search_from(f, addr)?
                            .ok_or(format!("{what} is not called after {} in what was run so far", self.name(f)))?
                    }
                }
                None => {
                    let w = what.to_string();
                    let (func, which) = w.split_once('#').map_or((w.as_str(), "1"), |(f, n)| (f, n));
                    self.moment(&format!("{func}#{which}"))
                        .map_err(|e| format!("{e}. pretend trace {} functions lists what ran", self.id))?
                }
            }
        };
        self.goto(start)?;
        let pid = self.m.pid();
        let depth = a["depth"].as_u64().unwrap_or(2).min(MAX_DEPTH as u64) as usize;
        let mut t = self.tree_for(start.at, depth);
        t.part = whole && a["until"].is_string();
        (t.inside, t.one) = (a["inside"] == true, (!whole || start.at > 0) && !t.part);
        let whole = !t.one;
        let (pc, sp) = (self.m.cpu.regs.at(), self.m.cpu.regs.sp());
        let args = t.args(&mut self.m.cpu, 4);
        let raw = t.raw(&mut self.m.cpu);
        let known = self.names.recognized(&self.m, pc).is_some() && !whole;
        let known = known.then(|| t.reader.enter(&mut self.m.cpu)).flatten().map(Box::new);
        t.nodes.push(Node { at: start.at, callee: pc, via: pc, from: pc, args, raw, known, ..Node::default() });
        let ret =
            if t.links { self.m.cpu.regs.arch.code_at(expr::return_address(&mut self.m.cpu).unwrap_or(0)) } else { 0 };
        let f = Frame { sp, ret, node: Some(0), up: Some(0), level: 1, backs: 0, stub: false, fresh: true };
        t.frames.insert(t.tid, Open { all: vec![vec![f]], ..Open::default() });
        let mut to = Moment { branch: start.branch, at: self.line.branch(start.branch).end };
        if let Some(m) = a["until"].as_str() {
            to = self.moment(m)?;
            if to.at <= start.at {
                return Err(format!("--until {} is before the start at {}", self.name(to), self.name(start)));
            }
        }
        self.goto(start)?;
        let end = self.follow(start, to, &mut t)?;
        self.goto_in(pid, end)?;
        let len = end.at - start.at;
        let through = self.reached_through(start.branch)?;
        for n in t.nodes.iter_mut().filter(|n| n.line.is_none()) {
            n.callee = through.get(&n.from).copied().unwrap_or(n.callee)
        }
        let name = self.func_name(t.nodes[0].callee);
        let argn = a["args"].as_u64().map_or(AUTO, |n| n.min(4) as usize);
        let told = self.managed_node(&t.nodes[0]);
        let known = t.nodes[0].known.as_ref().filter(|_| t.nodes[0].ret.is_some());
        let mut r = Reply::new(match known {
            Some(k) => format!("{}   {} from {}", k.text(), some(len, "instruction"), self.full(start)),
            None => format!(
                "{name}({}){}   {} from {}",
                told.as_ref().map_or_else(|| t.nodes[0].args[..argn.min(3)].join(", "), |x| x.0.join(", ")),
                match (&t.nodes[0].ret, &told) {
                    (Some(_), Some(x)) => x.1.clone(),
                    (Some(v), None) => format!(" = {}", v.1),
                    _ if t.part => format!(", up to {}", self.name(end)),
                    _ if whole => String::new(),
                    _ => " did not return".into(),
                },
                some(len, "instruction"),
                self.full(start)
            ),
        });
        let mut out = vec![];
        let look = Look { argn, runtime: self.of_runtime(&t) };
        self.tree(&t.nodes, 0, 0, depth, &look, &mut out);
        r.lines = out;
        if start.at > 0 && a["at"].is_null() && matches!(what, "all" | "program") {
            r.line(format!(
                "{} before that loaded and prepared the program, --at start shows them",
                some(start.at, "instruction")
            ));
        }
        if t.nodes[0].ret.is_none()
            && !whole
            && a["until"].is_null()
            && matches!(self.line.branch(start.branch).state, State::Ready)
        {
            r.line("The run has only come this far, it is still inside the call.");
            r.next(format!("pretend run {} end", self.id));
        }
        r.put("calls", t.total)
            .put("at", self.name(start))
            .put("end", self.name(end))
            .put("ret", t.nodes[0].ret.as_ref().map(|r| r.0));
        r.put("tree", self.tree_json(&t.nodes, 0, 0));
        r.cut(max, &format!("--lines {}, --depth {}, or trace one of the calls", max * 4, depth + 1));
        r.sure = "exact for this run".into();
        if t.nodes.len() >= MAX_NODES {
            r.partly(format!("the list ends after {}. --from starts later", some(MAX_NODES as u64, "call")));
        }
        if t.frames.values().any(|f| f.all.len() > 1) {
            r.gaps.push(
                "which goroutine or fiber made a call. Calls of a different one appear below the call that was open"
                    .into(),
            )
        }
        if !t.inside && (t.quiet || t.total > t.nodes.len() as u64) {
            r.gaps.push("calls inside libraries, --inside shows them".into())
        }
        if t.managed && self.names.is_managed() {
            r.gaps.push("internal work of the .NET runtime, pretend calls shows it".into());
            if r.lines.iter().any(|l| l.contains(".ni.dll+")) {
                r.next(self.framework_names());
            }
        }
        Ok(r)
    }

    pub fn framework_names(&self) -> String {
        format!("pretend run {} --at start --set 'env:COMPLUS_ZapDisable=\"1\"'   then framework methods have names too, at the cost of speed", self.id)
    }

    pub fn func_name(&mut self, at: u64) -> String {
        self.names.of(&mut self.m, at).unwrap_or(format!("{at:#x}"))
    }

    pub fn called_name(&mut self, at: u64, via: u64) -> String {
        let n = self.func_name(at);
        let nameless = n.starts_with("0x") || n.contains("+0x") || at != via && self.names.is_chosen(&mut self.m, at);
        match self.names.of(&mut self.m, via) {
            Some(v) if nameless && at != via && v.contains("@plt") => {
                let m = n.split("+0x").next().unwrap().split('!').next().unwrap();
                format!(
                    "{}{}",
                    if m.starts_with("0x") { String::new() } else { format!("{m}!") },
                    v.trim_end_matches("@plt").rsplit('!').next().unwrap()
                )
            }
            _ => n,
        }
    }

    fn node_name(&mut self, n: &Node) -> String {
        match (&n.line, &n.known) {
            (Some(l), _) => l.split('(').next().unwrap_or("").to_string(),
            (_, Some(k)) => k.name(),
            _ => self.called_name(n.callee, n.via),
        }
    }

    fn node_args(&mut self, n: &Node, argn: usize) -> Vec<String> {
        match (&n.line, &n.known) {
            (Some(l), _) => crate::decides::pieces(&crate::report::split(l).0).into_iter().map(String::from).collect(),
            (_, Some(k)) => k.args.clone(),
            _ => n.args[..argn.min(n.args.len())].to_vec(),
        }
    }

    fn node_line(&mut self, n: &Node, argn: usize) -> String {
        if let Some(l) = &n.line {
            return format!("[{l}]");
        }
        if let Some(k) = &n.known {
            let hidden = if n.hidden > 0 { format!("   ({} inside)", some(n.hidden, "call")) } else { String::new() };
            return format!("{}{hidden}", k.text());
        }
        let name = self.called_name(n.callee, n.via);
        if let Some((args, ret)) = self.managed_node(n) {
            let ret = if n.ret.is_some() { ret } else { "   did not return".into() };
            let hidden = if n.hidden > 0 { format!("   ({} inside)", some(n.hidden, "call")) } else { String::new() };
            return format!("{name}({}){ret}{hidden}", args.join(", "));
        }
        let known = crate::known::args(&name).or_else(|| crate::known::printed(&name, &n.args));
        // a function of the program shows as many as it reads
        let (argn, more) = match known {
            None if argn == AUTO => self.parameters_of(n.callee).unwrap_or((3, false)),
            k => (k.unwrap_or(argn), false),
        };
        let argn = argn.min(n.args.len());
        // 32-bit .NET passes the first two arguments in registers
        let fast =
            n.raw.as_ref().filter(|r| r.regs.len() < 4 && !name.starts_with("kernel") && !name.starts_with("ntdll"));
        let fast =
            fast.map(|r| r.regs.iter().take(2).chain(&r.stack).take(argn).map(|x| x.1.clone()).collect::<Vec<_>>());
        let args = fast.as_deref().unwrap_or(&n.args[..argn]);
        let ret = match &n.ret {
            Some(v) => format!(" = {}", v.1),
            None => "   did not return".into(),
        };
        let hidden = if n.hidden > 0 { format!("   ({} inside)", some(n.hidden, "call")) } else { String::new() };
        let mut args = args.join(", ");
        if more {
            args += if args.is_empty() { "..." } else { ", ..." }
        }
        format!("{name}({args}){ret}{hidden}")
    }

    /// How many parameters a function of the program reads, and whether there may be more.
    fn parameters_of(&mut self, at: u64) -> Option<(usize, bool)> {
        if let Some(p) = self.reads.get(&at) {
            return *p;
        }
        let mut p = None;
        if self.m.cpu.regs.arch == Arch::X86 && self.names.own(&mut self.m).has(at) {
            let (from, to) = self.function_around(at);
            if from == at {
                let bits = self.names.bits_at(&mut self.m, at);
                let windows = matches!(self.m.sys.os, pretend_os::Os::Windows(_));
                let body = crate::gates::Body::read(from, to, bits, windows, |at, b| self.m.cpu.peek(at, b));
                let x = crate::params::of_function(&body, bits, windows, self.m.sys.go);
                p = Some((x.count, x.at_least))
            }
        }
        if self.reads.len() > 100_000 {
            self.reads.clear()
        }
        self.reads.insert(at, p);
        p
    }

    fn managed_node(&mut self, n: &Node) -> Option<(Vec<String>, String)> {
        self.managed_call(n.callee, n.raw.as_ref()?, n.ret.as_ref().map_or("", |r| &r.1))
    }

    /// The arguments of the .NET method that begins here, with their names and the fields of objects.
    fn managed_here(&mut self, at: u64, raw: &Raw) -> Option<String> {
        let mut args = self.managed_call(at, raw, "")?.0;
        let (kinds, names) = (self.names.kinds(&mut self.m, at)?.0, self.names.parameters(&mut self.m, at));
        let shown = kinds.iter().zip(&names).filter(|x| x.0 != "hidden");
        for (t, (kind, name)) in args.iter_mut().zip(shown) {
            if let Some(v) = expr::number(t).filter(|_| t.starts_with("0x")) {
                *t = match kind.strip_prefix("struct ") {
                    Some(k) => crate::instances::value_text(&mut self.m, v, k),
                    None => self.names.instance(&mut self.m, v, 1).unwrap_or(std::mem::take(t)),
                }
            }
            if !name.is_empty() {
                *t = format!("{name}={t}")
            }
        }
        Some(args.join(", "))
    }

    pub fn managed_call(&mut self, at: u64, raw: &Raw, text: &str) -> Option<(Vec<String>, String)> {
        let (kinds, back) = self.names.kinds(&mut self.m, at)?;
        if back.starts_with("struct ") {
            return None;
        }
        let wide = self.m.cpu.regs.bits == 64;
        let big =
            |k: &str| !wide && matches!(k, "int64" | "uint64" | "float32" | "float64") || k.starts_with("struct ");
        if !wide && kinds.iter().any(|k| big(k)) {
            return None;
        }
        let (r, total) = (if wide { 4 } else { 2 }, kinds.len());
        let args = kinds.iter().enumerate().filter(|(_, k)| *k != "hidden").map(|(i, k)| {
            let v = match i {
                i if i < r => raw.regs.get(i),
                i if wide => raw.stack.get(i - r),
                i => raw.stack.get(total - 1 - i),
            };
            v.map_or("?".into(), |v| shown(k, v, raw.floats.get(i).copied()))
        });
        let v = args.collect();
        let last = raw.regs.get(r).cloned().unwrap_or_default();
        let ret = match &back[..] {
            "void" => String::new(),
            k => format!(" = {}", shown(k, &(raw.ret.0, text.into(), last.2), wide.then_some(raw.ret.1))),
        };
        Some((v, ret))
    }

    fn housekeeping(&mut self, nodes: &[Node], k: usize) -> bool {
        let n = &nodes[k];
        match &n.line {
            Some(l) => {
                let system = l.split('(').next().unwrap_or("");
                let word = l
                    .split("access=0x")
                    .nth(1)
                    .and_then(|t| u64::from_str_radix(t.split(',').next()?, 16).ok())
                    .unwrap_or(0);
                let library = matches!(
                    system,
                    "NtQueryAttributesFile" | "NtQueryFullAttributesFile" | "NtOpenFile" | "NtCreateFile"
                ) && l.contains(".dll\"")
                    && word & 0x4001_0006 == 0;
                n.runtime || library || HOUSEKEEPING.contains(&format!(" {system} "))
            }
            None => {
                n.ret.is_some()
                    && ["clr.dll+", "coreclr.dll+"].iter().any(|p| self.func_name(n.callee).starts_with(p))
                    && n.kids.clone().iter().all(|k| self.housekeeping(nodes, *k))
            }
        }
    }

    /// The calls that belong to the start-up code of the C runtime, each with all calls below it.
    fn of_runtime(&mut self, t: &Tree) -> HashSet<usize> {
        if t.inside || !t.windows {
            return HashSet::new();
        }
        let of = |n: &&Node| n.line.is_none() && (n.known.is_some() || !t.own.has(n.callee));
        let calls: Vec<usize> = (0..t.nodes.len()).filter(|k| of(&&t.nodes[*k])).collect();
        let told: Vec<(String, Vec<String>)> =
            calls.iter().map(|k| (self.node_name(&t.nodes[*k]), self.node_args(&t.nodes[*k], 3))).collect();
        let made = calls.iter().zip(&told);
        let made: Vec<Made> = made
            .map(|(k, (name, args))| {
                let n = &t.nodes[*k];
                Made { name, args, site: n.from, thread: 0, linked: n.known.is_some() && !t.own.is_other(n.callee) }
            })
            .collect();
        let mut out: HashSet<usize> = start_up(&made).into_iter().map(|i| calls[i]).collect();
        // a function of the program belongs to it if all it calls does. Calls come after their caller
        for (k, n) in t.nodes.iter().enumerate().rev() {
            let own = n.line.is_none() && n.known.is_none() && t.own.has(n.callee);
            let all = own && !n.kids.is_empty() && n.hidden == 0 && n.kids.iter().all(|k| out.contains(k));
            if all {
                out.insert(k);
            }
        }
        out
    }

    fn tree(&mut self, nodes: &[Node], i: usize, level: usize, depth: usize, look: &Look, out: &mut Vec<String>) {
        if level > depth || out.len() > 20_000 {
            return;
        }
        let mut kids = std::borrow::Cow::Borrowed(&nodes[i].kids);
        if nodes[i].raw.is_some()
            && self
                .names
                .of(&mut self.m, nodes[i].callee)
                .is_none_or(|n| !["kernel", "ntdll", "advapi", "user32"].iter().any(|p| n.starts_with(p)))
        {
            let mut left = vec![];
            for k in kids.iter() {
                if !self.housekeeping(nodes, *k) {
                    left.push(*k)
                }
            }
            kids = std::borrow::Cow::Owned(left)
        }
        let key = |k: usize| {
            let n = &nodes[k];
            (n.callee, n.from, n.line.as_ref().map(|l| l.split('(').next().unwrap_or("").to_string()))
        };
        let pad = "  ".repeat(level);
        let all = kids.len();
        if kids.iter().any(|k| look.runtime.contains(k)) {
            kids = std::borrow::Cow::Owned(kids.iter().copied().filter(|k| !look.runtime.contains(k)).collect());
            let gone = some((all - kids.len()) as u64, "call");
            out.push(format!("{:>14}  {pad}... {gone} of the start-up code of the C runtime, --inside shows them", ""))
        }
        let keys: Vec<_> = kids.iter().map(|k| key(*k)).collect();
        for (at, p, n) in folded(&keys) {
            let line = |s: &mut Session, k: usize, out: &mut Vec<String>| {
                let t = s.node_line(&nodes[k], look.argn);
                out.push(format!("{:>14}  {pad}{t}", count(nodes[k].at)));
                let back = nodes[k].back && nodes[k].raw.is_none();
                s.tree(nodes, k, level + 1, depth + 2 * back as usize, look, out)
            };
            for j in 0..p {
                line(self, kids[at + j], out)
            }
            if n > 1 {
                out.push(format!("{:>14}  {pad}... {} times in total, the last:", "", count(n as u64)));
                for j in 0..p {
                    line(self, kids[at + (n - 1) * p + j], out)
                }
                for j in 0..p {
                    let calls: Vec<Vec<String>> =
                        (0..n).map(|i| self.node_args(&nodes[kids[at + i * p + j]], look.argn)).collect();
                    let news = different(calls.iter().map(|c| &c[..]));
                    if !news.is_empty() {
                        let name = self.node_name(&nodes[kids[at + j]]);
                        out.push(format!("{:>14}  {pad}... the other calls of {name}: {news}", ""))
                    }
                }
            }
        }
    }

    fn tree_json(&mut self, nodes: &[Node], i: usize, level: usize) -> Value {
        let n = &nodes[i];
        let kids: Vec<Value> = if level > 6 {
            vec![]
        } else {
            n.kids.iter().take(500).map(|k| self.tree_json(nodes, *k, level + 1)).collect()
        };
        match &n.line {
            Some(l) => json!({"at": n.at, "system": l}),
            None => {
                json!({"at": n.at, "name": self.called_name(n.callee, n.via), "callee": n.callee, "from": n.from, "args": n.known.as_ref().map_or(&n.args, |k| &k.args), "gives": n.known.as_ref().map(|k| &k.gives), "ret": n.ret.as_ref().map(|r| r.0), "end": n.end, "calls": kids})
            }
        }
    }

    fn tree_for(&mut self, at: u64, depth: usize) -> Tree {
        let mut t = Tree {
            own: self.names.own(&mut self.m),
            knows: self.m.sys.modules,
            bits: self.names.bits(&mut self.m),
            inside: false,
            depth,
            nodes: vec![],
            frames: BTreeMap::new(),
            go: self.m.sys.go,
            tid: self.m.tid(),
            home: self.m.tid(),
            pid: self.m.pid(),
            other: false,
            windows: matches!(self.m.sys.os, pretend_os::Os::Windows(_)),
            pending: None,
            links: self.m.cpu.regs.link().is_some(),
            left: false,
            at,
            logged: self.m.sys.log.len(),
            one: true,
            done: false,
            total: 0,
            managed: self.names.is_managed(),
            quiet: false,
            part: false,
            plain: vec![],
            closed: self.names.found.closed(),
            checks: self.names.found.checks(),
            reader: Reader::new(&mut self.m, &mut self.names),
            names: self.names.clone(),
        };
        t.loaded(&mut self.m);
        t
    }

    pub fn args_here(&mut self) -> String {
        let mut t = self.tree_for(self.m.cpu.regs.at(), 0);
        let (l, inside) = self.args_line(&mut t);
        if inside {
            format!("{l}   not at its beginning, so these may be different values")
        } else {
            l
        }
    }

    fn args_line(&mut self, t: &mut Tree) -> (String, bool) {
        let at = self.m.cpu.regs.at();
        let name = self.func_name(at);
        if self.names.recognized(&self.m, at).is_some_and(|f| f.at == at) {
            if let Some(k) = t.reader.enter(&mut self.m.cpu) {
                return (k.text(), false);
            }
        }
        let args = t.args(&mut self.m.cpu, 4);
        t.managed = self.names.is_managed();
        let raw = t.raw(&mut self.m.cpu);
        if let Some(l) = raw.as_ref().and_then(|raw| self.managed_here(at, raw)) {
            return (format!("{name}({l})"), name.contains("+0x"));
        }
        let n = Node { callee: at, via: at, from: at, args, raw, ..Node::default() };
        let begins =
            crate::expr::return_address(&mut self.m.cpu).is_some_and(|b| crate::stack::behind_call(&mut self.m.cpu, b));
        (self.node_line(&n, 4).replace("   did not return", ""), name.contains("+0x") && !begins)
    }

    pub fn search_from(&mut self, from: Moment, addr: u64) -> Res<Option<Moment>> {
        let until = Until { addrs: HashSet::from([addr]), ..Default::default() };
        self.goto(from)?;
        self.here = None;
        let mut s = Search::new(&until, &self.limits, &self.brake, &self.m);
        let h = self.line.history(&mut self.m, from.branch, &mut s, &mut ())?;
        if let Some(Halt::Limit(w)) = &h {
            return Err(format!("the search was stopped by {w}"));
        }
        Ok(matches!(h, Some(Halt::Reached(_))).then(|| {
            let m = Moment { branch: from.branch, at: self.m.cpu.icount };
            self.here = Some(m);
            m
        }))
    }

    fn trace_values(&mut self, what: &str, a: &Value, max: usize) -> Res<Reply> {
        let (at, one) = match a["at"].as_str() {
            Some(m @ ("first" | "last")) => (None, Some(m)),
            Some(m) => (Some(self.moment(m)?), None),
            None => (None, None),
        };
        let (from, to) = match a["from"].as_str() {
            Some(f) => (self.since(f, at.map_or(self.cur.branch, |m| m.branch))?, at),
            None => (at.unwrap_or(Moment { branch: self.cur.branch, at: 0 }), None),
        };
        let to = match a["until"].as_str() {
            Some(u) => Some(self.moment(u)?),
            None => to,
        };
        let tip = self.line.branch(from.branch).tip();
        let from = if from == tip { Moment { at: 0, ..from } } else { from };
        self.goto(tip)?;
        let addr = self.place_of(what)?;
        let show: Vec<String> = match &a["show"] {
            Value::String(s) => split(s),
            Value::Array(v) => v.iter().filter_map(|x| x.as_str()).flat_map(split).collect(),
            _ => vec![],
        };
        let (mut show, then) = parts_of(show);
        let then_list: Vec<Show> = then.iter().map(|s| self.shown(s)).collect::<Res<_>>()?;
        if then_list.iter().any(|x| matches!(x, Show::Args | Show::Regs | Show::Callers)) {
            return Err(
                "args, regs and callers belong before the ->, which stands for the return of the function".into()
            );
        }
        let list: Vec<Show> = show.iter().map(|s| self.shown(s).unwrap_or_else(Show::Bad)).collect();
        let wrong: Vec<&String> =
            list.iter().filter_map(|x| if let Show::Bad(e) = x { Some(e) } else { None }).collect();
        if let (Some(e), true) = (wrong.first(), wrong.len() == list.len() && then.is_empty()) {
            return Err(e.to_string());
        }
        let mut args = list.iter().any(|x| matches!(x, Show::Args)).then(|| self.tree_for(addr, 0));
        let mut middle = false;
        let regs = self.plain_regs();
        let cond = a["when"].as_str().map(|w| self.expr(w)).transpose()?;
        let until = Until { addrs: HashSet::from([addr]), cond, count: to.map(|t| t.at), ..Default::default() };
        self.goto(from)?;
        self.here = None;
        let limits = self.limits.clone();
        let (mut rows, mut tail): (Vec<(u64, Vec<Cell>)>, VecDeque<_>) = Default::default();
        let mut all = vec![];
        let mut n = 0u64;
        let keep = max.max(2000);
        let mut s = Search::new(&until, &limits, &self.brake, &self.m);
        let mut stopped = None;
        let mut hit = self.m.cpu.regs.at() == addr && until.cond.as_ref().is_none_or(|c| c.is_true(&mut self.m));
        let start = std::time::Instant::now();
        loop {
            if !hit {
                match self.line.history(&mut self.m, from.branch, &mut s, &mut ())? {
                    Some(Halt::Reached(_)) => {}
                    Some(Halt::Limit(w)) => {
                        stopped = Some(w);
                        break;
                    }
                    _ => break,
                }
            }
            hit = false;
            n += 1;
            let mut v = vec![];
            let mut raw = vec![];
            for item in &list {
                let (e, len) = match item {
                    Show::Value(e) | Show::Text(e) => (e, None),
                    Show::Bytes(e, n, _) => (e, Some(n)),
                    Show::Bad(_) | Show::Ret => {
                        raw.push(Value::Null);
                        v.push(Cell::Text("?".into()));
                        continue;
                    }
                    Show::Callers => {
                        let c: Vec<String> = self.callers(4);
                        let t = c.iter().map(|l| l.split("   ").next().unwrap_or(l)).collect::<Vec<_>>().join(" < ");
                        raw.push(json!(c));
                        v.push(Cell::Text(t));
                        continue;
                    }
                    Show::Args => {
                        let (t, inside) = args.as_mut().map(|t| self.args_line(t)).unwrap_or_default();
                        middle |= inside;
                        raw.push(json!(t));
                        v.push(Cell::Text(t));
                        continue;
                    }
                    Show::Regs => {
                        let now: Vec<(String, u64)> =
                            regs.iter().map(|r| (self.reg_name(*r as usize), self.m.cpu.regs.r[*r as usize])).collect();
                        raw.push(
                            now.iter().map(|x| (x.0.clone(), json!(x.1))).collect::<serde_json::Map<_, _>>().into(),
                        );
                        v.push(Cell::Regs(
                            now.into_iter().map(|(n, x)| format!("{n}={}", self.value_shown(x, 8))).collect(),
                        ));
                        continue;
                    }
                };
                let x = e.eval(&mut self.m);
                let n = len.and_then(|n| n.eval(&mut self.m));
                let (cell, value) = self.cell(item, x, n);
                raw.push(value);
                v.push(cell)
            }
            let at = self.m.cpu.icount;
            if all.len() < 100_000 {
                all.push(json!({"at": at, "values": raw}))
            }
            if rows.len() < keep / 2 {
                rows.push((at, v))
            } else {
                if tail.len() >= keep / 2 {
                    tail.pop_front();
                }
                tail.push_back((at, v))
            }
            if one == Some("first") {
                break;
            }
            if start.elapsed() > limits.time || n >= 2_000_000 {
                stopped = Some(format!("a limit after {}", some(n, "time")));
                break;
            }
        }
        rows.extend(tail);
        let place = self.show_addr(addr);
        let mut since = if from.at > 0 { format!(" after {}", self.name(from)) } else { String::new() };
        if let Some(t) = to {
            since += &format!(" up to {}", self.name(t))
        }
        let which = match one {
            Some(w) if n > 0 => {
                rows = rows.pop().into_iter().collect();
                all = all.pop().into_iter().collect();
                format!(", the {w} time")
            }
            _ => format!(" {}", some(n, "time")),
        };
        let mut returned = vec![];
        if !then.is_empty() {
            let all = rows.len();
            for (i, (at, cells)) in rows.iter_mut().enumerate() {
                let late = start.elapsed() > limits.time || self.brake.on();
                if late && stopped.is_none() {
                    stopped = Some(crate::brake::limit(limits.time))
                }
                cells.push(Cell::Text("->".into()));
                if late || i >= MOST_RETURNS / 2 && i + MOST_RETURNS / 2 < all {
                    cells.push(Cell::Text("not looked up".into()));
                    continue;
                }
                let end = self.after_return(Moment { at: *at, ..from }, &then_list)?;
                returned.push(json!({"at": *at, "values": end.iter().map(|x| x.1.clone()).collect::<Vec<_>>()}));
                cells.extend(end.into_iter().map(|x| x.0))
            }
            show.push("->".into());
            show.extend(then)
        }
        let mut r = Reply::new(format!("{place} reached{which} in {}{since}", Session::branch_name(from.branch)));
        let n = if one.is_some() { rows.len() as u64 } else { n };
        for e in wrong {
            r.line(format!("not shown: {e}"));
        }
        if n == 0 {
            // several libraries can define a function of this name
            for other in self.names.all_named(&mut self.m, what).into_iter().filter(|o| *o != addr) {
                if self.arrival(from.branch, other, 1)?.is_some_and(|m| to.is_none_or(|t| m.at <= t.at)) {
                    return self.trace_values(&format!("{other:#x}"), a, max);
                }
            }
        }
        if n == 0 && a["at"].is_null() && a["until"].is_null() && until.cond.is_none() {
            // the latest ones and main
            let mut branches: Vec<u32> = self.line.branches.keys().rev().copied().take(3).collect();
            branches.push(0);
            branches.retain(|b| *b != from.branch);
            let mut places = self.names.all_named(&mut self.m, what);
            places.retain(|x| *x != addr);
            places.insert(0, addr);
            let known =
                branches.into_iter().find_map(|b| Some((b, places.iter().find_map(|x| self.arrival(b, *x, 1).ok()?)?)));
            if let Some((b, m)) = known {
                let b = Session::branch_name(b);
                r.line(format!("{b} did reach it, first at {}", self.name(m)));
                r.next(format!("pretend trace {} {} --at {b}", self.id, crate::origin::quoted(what)));
            }
        }
        if !show.is_empty() {
            r.line(format!("{:>14}  {}", "", arrows(&show.join("  |  "))));
        }
        let half = keep / 2;
        let gap = n as usize > rows.len();
        let mut folded: Vec<(usize, usize)> = vec![];
        for i in 0..rows.len() {
            match folded.last_mut() {
                Some(l) if rows[l.0].1 == rows[i].1 && !(gap && i == half) => l.1 += 1,
                _ => folded.push((i, 1)),
            }
        }
        let behind = if r.lines.len() + folded.len() + gap as usize > max {
            folded.len() - (max / 4).min(folded.len())
        } else {
            0
        };
        for (g, (i, k)) in folded.iter().enumerate() {
            let left_out = gap && *i == half;
            if left_out {
                r.line(format!("... {} not listed", some(n - rows.len() as u64, "row")));
            }
            let before = if g > 0 && g != behind && !left_out { Some(&rows[folded[g - 1].0].1) } else { None };
            let line: Vec<String> = rows[*i].1.iter().enumerate().map(|(c, x)| x.text(before.map(|b| &b[c]))).collect();
            let again = if *k > 1 { format!("   {} times the same", count(*k as u64)) } else { String::new() };
            r.line(format!("{:>14}  {}{again}", count(rows[*i].0), arrows(&line.join("  |  "))));
        }
        r.put("total", n).put("rows", all).put("addr", addr);
        if !returned.is_empty() {
            r.put("returned", returned);
        }
        r.cut(max, "--lines with a higher number, or --when CONDITION");
        r.sure = "exact for this run".into();
        if middle {
            r.gaps
                .push("whether these are still the arguments, the place is not at the beginning of the function".into())
        }
        if let Some(w) = stopped {
            r.partly(format!("stopped by {w}, the rest is missing"));
        }
        Ok(r)
    }

    /// What an item shows now, for a value or an address that is known already.
    fn cell(&mut self, item: &Show, x: Option<u64>, n: Option<u64>) -> (Cell, Value) {
        let bytes = x.zip(n).map(|(x, n)| {
            let mut b = vec![0; n.min(MOST_BYTES) as usize];
            let k = self.m.cpu.peek(x, &mut b);
            b.truncate(k);
            (b, n)
        });
        let raw = match item {
            Show::Bytes(..) => json!(bytes.as_ref().map(|b| crate::say::plain(&b.0))),
            _ => json!(x),
        };
        let text = match (x, item, bytes) {
            (None, ..) => "?".into(),
            (Some(x), Show::Text(_), _) => value_text(&mut self.m.cpu, x),
            (_, Show::Bytes(..), Some((b, n))) if b.is_empty() && n > 0 => "nothing is mapped there".into(),
            (_, Show::Bytes(.., as_text), Some((b, n))) => {
                let mut t = if *as_text { crate::say::text(&b, MOST_BYTES as usize) } else { bytes_line(&b) };
                if (b.len() as u64) < n {
                    t += &format!(
                        " ... {}",
                        if n > MOST_BYTES { some(n, "byte") } else { "nothing is mapped after it".into() }
                    )
                }
                t
            }
            (_, Show::Bytes(..), None) => "?".into(),
            (Some(x), Show::Value(e), _) => self.value_shown(x, e.width()),
            (Some(x), ..) => self.value_shown(x, 8),
        };
        (Cell::Text(text), raw)
    }

    /// What the items after `->` show when the call that begins at `m` has returned. Addresses are
    /// those from the beginning, because the registers are gone by then.
    fn after_return(&mut self, m: Moment, items: &[Show]) -> Res<Vec<(Cell, Value)>> {
        self.goto(m)?;
        let mut places = vec![];
        for x in items {
            places.push(match x {
                Show::Bytes(e, n, _) => (e.eval(&mut self.m), n.eval(&mut self.m)),
                Show::Text(e) => (e.eval(&mut self.m), None),
                _ => (None, None),
            })
        }
        let Ok(back) = self.after_call(m) else {
            return Ok(items.iter().map(|_| (Cell::Text("did not return".into()), Value::Null)).collect());
        };
        self.goto(back)?;
        let mut out = vec![];
        for (x, (at, n)) in items.iter().zip(places) {
            let at = match x {
                Show::Ret => Some(self.m.cpu.regs.result()),
                Show::Value(e) => e.eval(&mut self.m),
                _ => at,
            };
            out.push(self.cell(x, at, n))
        }
        Ok(out)
    }

    fn shown(&mut self, s: &str) -> Res<Show> {
        let (kind, rest) = s.split_once(':').unwrap_or((s, ""));
        let cut = with_length(rest);
        Ok(match (kind, cut) {
            ("args", _) if rest.is_empty() => Show::Args,
            ("callers", _) if rest.is_empty() => Show::Callers,
            ("ret" | "result", _) if rest.is_empty() => Show::Ret,
            ("regs" | "registers", _) if rest.is_empty() => Show::Regs,
            ("s" | "text", None) => Show::Text(self.expr(rest)?),
            ("s" | "text" | "x" | "bytes", _) => {
                let (a, n) = cut.unwrap_or((rest, "64"));
                Show::Bytes(self.expr(a)?, self.expr(n)?, matches!(kind, "s" | "text"))
            }
            _ => Show::Value(self.expr(s)?.sized(self.m.cpu.regs.bits)),
        })
    }

    fn value_shown(&mut self, x: u64, width: u8) -> String {
        match x {
            32..=126 if width == 1 => format!("{x:#x} {:?}", x as u8 as char),
            0..=9 => x.to_string(),
            _ => {
                let t = value_text(&mut self.m.cpu, x);
                if t.contains('"') {
                    format!("{x:#x} {t}")
                } else {
                    t
                }
            }
        }
    }

    pub fn plain_regs(&self) -> Vec<u8> {
        let regs = &self.m.cpu.regs;
        if regs.arch == pretend_core::arch::Arch::X86 {
            return (0..if regs.bits == 64 { 16 } else { 8 }).collect();
        }
        let mut seen = HashSet::new();
        regs.family()
            .regs
            .iter()
            .filter_map(|x| if let Slot::R(r, _, 32 | 64) = x.1 { Some(r) } else { None })
            .filter(|r| seen.insert(*r))
            .collect()
    }

    fn trace_steps(&mut self, a: &Value, max: usize) -> Res<Reply> {
        let at = match a["at"].as_str() {
            Some(m) => self.moment(m)?,
            None => self.cur,
        };
        let n = a["count"].as_u64().unwrap_or(max.saturating_sub(2) as u64).min(100_000) as usize;
        let tip = self.line.branch(at.branch).tip();
        self.goto(at)?;
        let sp = self.m.cpu.regs.sp_reg();
        let keep: Vec<u8> = self.plain_regs().into_iter().filter(|r| *r as usize != sp).collect();
        let many_regs = keep.len();
        let mut s =
            Steps { list: vec![], memory: vec![], flags: vec![], keep, regs: vec![], max: n, tid: self.m.tid() };
        let to = Moment { at: tip.at.min(at.at.saturating_add(n as u64 + 1)), ..tip };
        self.follow(at, to, &mut s)?;
        let end = self.m.cpu.regs.clone();
        let mut r = Reply::new(format!("{} from {}", some(s.list.len().min(n) as u64, "instruction"), self.full(at)));
        let mut rows = vec![];
        let x86 = self.m.cpu.regs.arch == pretend_core::arch::Arch::X86;
        let many = s.list.iter().any(|x| x.2 != s.list[0].2);
        for (i, (at, pc, tid)) in s.list.iter().take(n).enumerate() {
            let same = s.list.get(i + 1).is_none_or(|x| x.2 == *tid);
            let mut ch = vec![];
            if same {
                for (k, r) in s.keep.iter().enumerate() {
                    let after = s.regs.get((i + 1) * many_regs + k).copied().unwrap_or(end.r[*r as usize]);
                    if s.regs[i * many_regs + k] != after {
                        let name = self.reg_name(*r as usize);
                        let t = value_text(&mut self.m.cpu, after);
                        ch.push(if t.contains('"') { format!("{name}={after:#x} {t}") } else { format!("{name}={t}") })
                    }
                }
            }
            let from = s.memory.partition_point(|w| w.0 < i);
            for (_, at, len, v, write) in s.memory[from..].iter().take_while(|w| w.0 == i).take(4) {
                ch.push(format!("[{at:#x}]{}{}", if *write { "=" } else { ":" }, number(*v, 8 * len)))
            }
            let flags = s.flags.get(i + 1).copied().unwrap_or(end.arith());
            if x86 && same && flags != s.flags[i] {
                ch.push(format!("flags={}", flag_letters(flags)))
            }
            let t = self.lasting_text(*pc);
            let th = if many { format!("[{tid}] ") } else { String::new() };
            r.line(format!("{:>14}  {th}{}  {t:<36} {}", count(*at), self.show_addr(*pc), ch.join(" ")).trim_end());
            let memory: Vec<Value> = s.memory[from..]
                .iter()
                .take_while(|w| w.0 == i)
                .map(|(_, at, len, v, write)| json!({"address": at, "length": len, "value": v, "write": write}))
                .collect();
            rows.push(
                json!({"at": at, "pc": pc, "text": t, "changed": ch, "thread": tid, "memory": memory, "flags": flags}),
            )
        }
        r.put("rows", rows);
        if to.at == tip.at && s.list.len() < n {
            r.gaps.push("what comes after, it has not run yet".into())
        }
        if s.list.len() >= n && a["count"].as_u64().is_some_and(|c| c > n as u64) {
            r.gaps.push(format!(
                "more than {} instructions, --at {} goes on",
                count(n as u64),
                self.name(Moment { at: at.at + n as u64, ..at })
            ))
        }
        r.cut(max.max(n + 2), "--count");
        Ok(r)
    }

    fn trace_functions(&mut self, a: &Value, max: usize) -> Res<Reply> {
        let to = self.end_of(a)?;
        let from = self.from_or_main(a, to)?;
        self.goto(from)?;
        let pid = self.m.pid();
        let own = if a["inside"] == true { Own::default() } else { self.names.own(&mut self.m) };
        let mut f = Functions {
            pieces: 0,
            from: None,
            at: 0,
            map: HashMap::new(),
            own,
            knows: self.m.sys.modules,
            pid,
            other: false,
            jump: None,
            pending: vec![],
            jumped: HashSet::new(),
        };
        let end = self.follow(from, to, &mut f)?;
        let through = self.reached_through(end.branch)?;
        self.goto_in(pid, end)?;
        let pieces = f.pieces;
        let mut all: BTreeMap<u64, (u64, u64, u64)> = BTreeMap::new();
        for (pc, (n, first, from)) in f.map {
            let e = all.entry(through.get(&from).copied().unwrap_or(pc)).or_insert((0, first, from));
            (e.0, e.1, e.2) = if first < e.1 { (e.0 + n, first, from) } else { (e.0 + n, e.1, e.2) }
        }
        let mut v: Vec<(u64, (u64, u64, u64))> = all.into_iter().collect();
        v.sort_by_key(|x| x.1 .1);
        let calls: u64 = v.iter().map(|x| x.1 .0).sum();
        let mut r = Reply::new(format!(
            "{} called {} up to {}",
            some(v.len() as u64, "function"),
            some(calls, "time"),
            self.full(end)
        ));
        if from.at > 0 {
            let place = self.name(from);
            r.line(format!(
                "from {place} on, where the program's own code begins. --from start includes the start-up code"
            ));
        }
        let mut rows = vec![];
        for (pc, (n, first, from)) in v.iter().take(MAX_NODES) {
            let name = self.func_name(*pc);
            let name = if name.starts_with("0x") { "" } else { &name[..] };
            let how = if f.jumped.contains(pc) { "   entered by a jump, as from virtualized code" } else { "" };
            let times = format!("{} x", count(*n));
            r.line(
                format!("{:>14}  {times:>10}  {pc:#x} {}", count(*first), format!("{name}{how}").trim_end()).trim_end(),
            );
            rows.push(json!({"pc": pc, "name": name, "times": n, "first": first, "from": from}))
        }
        r.put("rows", rows);
        r.cut(max, "--lines, in order of their first call");
        r.sure = "exact for this run".into();
        if v.len() > MAX_NODES {
            r.partly(format!("the list ends after {}", some(MAX_NODES as u64, "function")));
        }
        if a["inside"] != true {
            r.gaps.push("calls between libraries, shown with --inside".into());
            if pieces > 0 {
                r.gaps.push(format!("{} inside of protected code, shown with --inside", some(pieces, "call")))
            }
        }
        Ok(r)
    }

    fn trace_diff(&mut self, a: &Value) -> Res<Reply> {
        let with = a["with"].as_str().ok_or("diff needs --with BRANCH, for example pretend trace s1 diff --with t3")?;
        let one = match a["at"].as_str() {
            Some(m) => self.moment(m)?,
            None => self.line.branch(self.cur.branch).tip(),
        };
        let two = self.moment(with)?;
        let ways = |s: &Session, m: Moment| {
            let mut v = vec![(m.branch, m.at)];
            let mut b = m.branch;
            while let Some(f) = s.line.branch(b).from {
                v.push((f.branch, f.at));
                b = f.branch
            }
            v
        };
        let (x, y) = (ways(self, one), ways(self, two));
        let mut start = 0;
        for (b, n) in &x {
            if let Some((_, k)) = y.iter().find(|q| q.0 == *b) {
                start = *n.min(k);
                break;
            }
        }
        let mut own = [0; 2];
        for (x, m) in own.iter_mut().zip([one, two]) {
            *x = self.since(a["from"].as_str().unwrap_or("main"), m.branch)?.at
        }
        let own = Some(own).filter(|x| x[0] > start && x[1] > start && x[0] < one.at && x[1] < two.at);
        let since = if own.is_some() { ", from main on" } else { "" };
        let run = |s: &mut Session, to: Moment, keep: Option<u64>| -> Res<Path> {
            let mut p = Path { n: 0, hash: 0, sums: vec![], keep, list: vec![] };
            let start = own.map_or(start, |x| x[(to == two) as usize]);
            let end = s.follow(Moment { at: start.min(to.at), ..to }, to, &mut p)?;
            if end.at < to.at && keep.is_none() {
                return Err(format!(
                    "the paths are too long to compare in {} s. Earlier moments for --at and --with shorten them",
                    s.limits.time.as_secs()
                ));
            }
            Ok(p)
        };
        let (p, q) = (run(self, one, None)?, run(self, two, None)?);
        let k = p.sums.iter().zip(&q.sums).take_while(|(a, b)| a == b).count() as u64;
        let (u, v) = (run(self, one, Some(k * STRETCH))?, run(self, two, Some(k * STRETCH))?);
        let same = u.list.iter().zip(&v.list).take_while(|(a, b)| a.1 == b.1).count();
        let (na, nb) = (self.name(one), self.name(two));
        if same == u.list.len() && same == v.list.len() {
            let mut r = Reply::new(format!("{na} and {nb} took the same path, {}{since}", some(p.n, "instruction")));
            r.put("same", true);
            return Ok(r);
        }
        if same == 0 || same >= u.list.len() || same >= v.list.len() {
            let short = if u.list.len() < v.list.len() { &na } else { &nb };
            let mut r = Reply::new(format!(
                "the same path until {short} stops after {}{since}",
                some(k * STRETCH + same as u64, "instruction")
            ));
            r.put("same", false);
            return Ok(r);
        }
        let mut r = Reply::new(format!(
            "the paths diverge after {}{since}",
            some(k * STRETCH + same as u64, "common instruction")
        ));
        let pc = u.list[same - 1].1;
        r.line(format!("last common   {}  {}", self.show_addr(pc), self.insn_text(pc)));
        let mut data = json!({"pc": pc, "same": false});
        for (name, m, l) in [("a", one, &u.list), ("b", two, &v.list)] {
            let at = Moment { at: l[same - 1].0, ..m };
            self.goto(at)?;
            let input = self.inputs_text(pc);
            let before = if same > 1 {
                let q = l[same - 2].1;
                self.goto(Moment { at: l[same - 2].0, ..m })?;
                format!("   before: {}  {}", self.insn_text(q), self.inputs_text(q))
            } else {
                String::new()
            };
            let to = self.show_addr(l[same].1);
            r.line(format!("{}   {input}   goes to {to}{before}", self.name(at)));
            data[name] = json!({"at": self.name(at), "to": l[same].1})
        }
        r.data = data;
        r.sure = "exact".into();
        r.next(format!(
            "pretend origin {} flags --at {}",
            self.id,
            self.name(Moment { at: u.list[same - 1].0, ..one })
        ));
        Ok(r)
    }
}

/// Calls for which `--show` looks up what they returned.
const MOST_RETURNS: usize = 400;

fn arrows(line: &str) -> String {
    line.replace("  |  ->  |  ", "  ->  ").replacen("->  |  ", "->  ", line.starts_with("->") as usize)
}

/// Splits the items of `--show` at `->`. What follows it is shown for the return of the function, as
/// is `ret` wherever it stands.
fn parts_of(show: Vec<String>) -> (Vec<String>, Vec<String>) {
    let (mut now, mut then) = (vec![], vec![]);
    let mut over = false;
    for s in show {
        let (a, b) = match s.split_once("->").filter(|x| x.0.is_empty() || x.0.ends_with(' ')) {
            Some((a, b)) if !over => (a.trim().to_string(), Some(b.trim().to_string())),
            _ => (s.trim().to_string(), None),
        };
        for (x, late) in [(Some(a), over), (b.clone(), true)] {
            let Some(x) = x.filter(|x| !x.is_empty()) else { continue };
            if late || matches!(&x[..], "ret" | "result") { &mut then } else { &mut now }.push(x)
        }
        over |= b.is_some()
    }
    (now, then)
}

enum Show {
    /// An item that was not understood, and why.
    Bad(String),
    Callers,
    Ret,
    Value(Expr),
    Text(Expr),
    Bytes(Expr, Expr, bool),
    Args,
    Regs,
}

const MOST_BYTES: u64 = 1024;

#[derive(PartialEq)]
enum Cell {
    Text(String),
    Regs(Vec<String>),
}

impl Cell {
    fn text(&self, before: Option<&Cell>) -> String {
        match (self, before) {
            (Cell::Text(t), _) => t.clone(),
            (Cell::Regs(v), Some(Cell::Regs(b))) => {
                v.iter().zip(b).filter(|(x, y)| x != y).map(|x| &x.0[..]).collect::<Vec<_>>().join(" ")
            }
            (Cell::Regs(v), _) => v.join(" "),
        }
    }
}

fn bytes_line(b: &[u8]) -> String {
    let t = if b.len() <= 16 {
        crate::say::hex(b)
    } else {
        b.chunks(8).map(crate::say::plain).collect::<Vec<_>>().join(" ")
    };
    let letters = b.iter().filter(|c| (32..127).contains(*c)).count();
    if letters * 2 >= b.len() && letters > 0 {
        format!("{t}  {}", crate::look::printable(b))
    } else {
        t
    }
}

fn only(a: &Value, kind: &str, takes: &[&str]) -> Res<()> {
    let odd = |k: &str, v: &Value| {
        !v.is_null() && *v != false && !["session", "what", "at", "lines", "time"].contains(&k) && !takes.contains(&k)
    };
    match a.as_object().into_iter().flatten().find(|(k, v)| odd(k, v)) {
        Some((k, _)) => Err(format!(
            "--{k} has no effect in trace {kind}. Options: {}",
            ["at", "lines", "time"].iter().chain(takes).map(|o| format!("--{o}")).collect::<Vec<_>>().join(", ")
        )),
        None => Ok(()),
    }
}

/// The flags that are set, as letters: carry, parity, adjust, zero, sign, overflow.
fn flag_letters(v: u64) -> String {
    let all = [(0, 'c'), (2, 'p'), (4, 'a'), (6, 'z'), (7, 's'), (11, 'o')];
    let t: String = all.iter().filter(|f| v >> f.0 & 1 == 1).map(|f| f.1).collect();
    if t.is_empty() {
        "none".into()
    } else {
        t
    }
}

pub fn reg_name(k: usize, bits: u32) -> String {
    const N: [&str; 16] =
        ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di", "8", "9", "10", "11", "12", "13", "14", "15"];
    format!("{}{}", if bits == 64 || k > 7 { "r" } else { "e" }, N[k])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_function_of_go_shows_the_arguments_that_it_reads() {
        let (_e, mut s) = crate::acts::tests::of_go();
        assert_eq!(s.parameters_of(0x40100b), Some((2, false)))
    }

    #[test]
    fn items_before_and_after_the_return() {
        let parts = |l: &[&str]| parts_of(l.iter().map(|s| s.to_string()).collect());
        let words = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            parts(&["rcx", "x:rdx:16 -> x:r8:16", "eax"]),
            (words(&["rcx", "x:rdx:16"]), words(&["x:r8:16", "eax"]))
        );
        assert_eq!(parts(&["-> ret"]), (vec![], words(&["ret"])));
        assert_eq!(parts(&["ret", "al"]), (words(&["al"]), words(&["ret"])));
        assert_eq!(arrows("a  |  b  |  ->  |  c"), "a  |  b  ->  c");
        assert_eq!(arrows("->  |  c"), "->  c");
    }
}
