//! Callbacks for events of a running machine.

use crate::{Machine, StopAt};
use pretend_core::arch::Arch;
use pretend_core::code::Block;
use pretend_core::cpu::{Cpu, Seen};
use pretend_core::interp::{address, Observer};
use pretend_core::ir::{Flow, Op, K};
use std::cell::Cell;
use std::collections::HashSet;
use std::rc::Rc;
use std::sync::atomic::Ordering::Relaxed;

/// Kinds of events, one bit each. Each constant lists the fields of [`Event`] it sets and, where it
/// matters, what returning true means.
pub mod on {
    /// Before every instruction: `at`, `len`.
    pub const CODE: u32 = 1 << 0;
    /// Before every basic block: `at`, `len`.
    pub const BLOCK: u32 = 1 << 1;
    /// Before a read of mapped memory: `at`, `len`. The hook may change the memory that is about to
    /// be read. A read that is partly unmapped raises `NO_READ` instead.
    pub const READ: u32 = 1 << 2;
    /// Before a write: `at`, `len`, `value` (the first 8 bytes), `data` (all bytes).
    pub const WRITE: u32 = 1 << 3;
    /// After a read: `at`, `len`, `value`, `data`.
    pub const LOADED: u32 = 1 << 4;
    /// Access to unmapped memory: `at`, `len`, and `value` for a write. `more` is 1 for a write that
    /// would have read first, as in `add [rdi], 1`. Return true to run the instruction again.
    pub const NO_READ: u32 = 1 << 5;
    pub const NO_WRITE: u32 = 1 << 6;
    pub const NO_RUN: u32 = 1 << 7;
    /// The same for mapped memory without the required right.
    pub const NOT_READ: u32 = 1 << 8;
    pub const NOT_WRITE: u32 = 1 << 9;
    pub const NOT_RUN: u32 = 1 << 10;
    /// An interrupt instruction or an exception: `at` is the number, `value` the error code. Return
    /// true to continue at the program counter, which is after an interrupt instruction but still at
    /// a faulting one.
    ///
    /// For [`crate::number::ALIGN`], `value` is the address, `len` the size (0 for a jump) and
    /// `more` 0 for a read, 1 for a write, 2 for a jump.
    pub const INTERRUPT: u32 = 1 << 11;
    /// A system call, with the program counter after it. `at` is 1 for `sysenter`. Return true to
    /// continue.
    pub const SYSCALL: u32 = 1 << 12;
    /// Read of an x86 port: `at`, `len`. Put the result into `value` and return true.
    pub const PORT_IN: u32 = 1 << 13;
    /// Write to an x86 port: `at`, `len`, `value`. Return true if handled.
    pub const PORT_OUT: u32 = 1 << 14;
    /// An invalid instruction. `value` is 1 if the engine does not implement it. Return true to
    /// continue after changing the code or the program counter.
    pub const INVALID: u32 = 1 << 15;
    /// Before an instruction selected with [`crate::Machine::hook_insn`]: `at`, `len`, `value` (the
    /// first 8 bytes), `data` (all bytes). Return true to skip it.
    pub const INSN: u32 = 1 << 16;
    /// A block runs directly after another for the first time: `at` and `len` of the new block,
    /// `more` and `value` are the address and length of the previous one.
    pub const EDGE: u32 = 1 << 17;
    /// A comparison or subtraction: `value` and `more` are the operands, `len` their size.
    pub const COMPARE: u32 = 1 << 18;
    /// Address translation, needs [`crate::Machine::own_pages`]: `at` is the address, `len` 0 for
    /// read, 1 for write, 2 for execute. Set `value` to the physical address and `more` to the
    /// rights.
    pub const PAGE: u32 = 1 << 19;
    pub const ALL: u32 = (1 << super::KINDS) - 1;
}

pub const KINDS: usize = 20;
pub const NARROW: u64 = 1 << 24;

/// An event, with the meaning of the fields given by its kind in [`on`]. It is only valid during the
/// hook.
#[derive(Debug)]
#[repr(C)]
pub struct Event {
    pub kind: u32,
    pub len: u32,
    /// Address of the current instruction.
    pub pc: u64,
    pub at: u64,
    pub value: u64,
    pub more: u64,
    pub(crate) data: *const u8,
    pub(crate) size: usize,
}

impl Event {
    /// All bytes of an access in memory order. Empty for kinds without data.
    pub fn bytes(&self) -> &[u8] {
        if self.data.is_null() {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(self.data, self.size) }
        }
    }

    pub(crate) fn with(self, b: &[u8]) -> Event {
        Event { data: b.as_ptr(), size: b.len(), ..self }
    }
}

type Call = Box<dyn Fn(&mut Machine, &mut Event) -> bool>;
pub struct Hook {
    id: u32,
    pub from: u64,
    pub to: u64,
    pub stop: Option<StopAt>,
    pub gone: Cell<bool>,
    call: Call,
}

impl Hook {
    #[inline]
    fn takes(&self, at: u64) -> bool {
        (self.from <= at && at <= self.to || self.from > self.to) && !self.gone.get()
    }

    #[inline]
    fn meets(&self, at: u64, len: u32) -> bool {
        (at <= self.to && at.saturating_add(len.max(1) as u64 - 1) >= self.from || self.from > self.to)
            && !self.gone.get()
    }
}

#[derive(Default)]
pub struct Plan {
    pub ops: bool,
    pub each: bool,
    pub places: HashSet<u64>,
    pub looks: u64,
    pub since: u64,
    pub busy: bool,
}

/// Progress within the current instruction. An instruction that waits for an answer is started
/// again, and no event may be reported twice.
#[derive(Default)]
pub struct Turn {
    pub arrived: u64,
    told: u64,
    compared: u64,
    done: [u32; 2],
    seen: [u32; 2],
}

impl Turn {
    pub fn tell(&mut self, now: u64) {
        (self.told, self.done) = (now, [0; 2])
    }

    pub fn is_told(&self, now: u64) -> bool {
        self.told == now
    }
}

impl Machine {
    /// Calls `f` for events of these kinds ([`on`], combined with `|`) in an address range, both
    /// ends inclusive: memory addresses for accesses, instruction addresses for all other kinds.
    /// `from > to` means no limit. Returns a number for [`Machine::unhook`].
    ///
    /// A hook may do anything with the machine, including running it, up to 100 runs deep. If it
    /// writes the program counter, execution continues there.
    ///
    /// # Panics
    /// If `kinds` is empty or contains unknown kinds or [`on::INSN`], which belongs to
    /// [`Machine::hook_insn`].
    pub fn hook(
        &mut self,
        kinds: u32,
        from: u64,
        to: u64,
        f: impl Fn(&mut Machine, &mut Event) -> bool + 'static,
    ) -> u32 {
        assert!(kinds != 0 && kinds & !(on::ALL & !on::INSN) == 0, "{kinds:#x} are no kinds of events for hook()");
        self.add(kinds, from, to, None, Box::new(f))
    }

    /// Calls `f` before instructions of one kind in an address range.
    pub fn hook_insn(
        &mut self,
        what: StopAt,
        from: u64,
        to: u64,
        f: impl Fn(&mut Machine, &mut Event) -> bool + 'static,
    ) -> u32 {
        self.add(on::INSN, from, to, Some(what), Box::new(f))
    }

    /// The kind of an x86 instruction by its mnemonic.
    pub fn insn_named(name: &str) -> Option<StopAt> {
        iced_x86::Mnemonic::values()
            .find(|m| format!("{m:?}").eq_ignore_ascii_case(name))
            .map(|m| StopAt::Name(m as u32))
    }

    fn add(&mut self, kinds: u32, from: u64, to: u64, stop: Option<StopAt>, call: Call) -> u32 {
        let id = self.s.next;
        self.s.next += 1;
        self.s.plan.busy = false;
        let h = Rc::new(Hook { id, from, to, stop, gone: Cell::new(false), call });
        (0..KINDS).filter(|k| kinds >> k & 1 != 0).for_each(|k| self.s.hooks[k].push(h.clone()));
        self.s.changed = true;
        id
    }

    pub fn unhook(&mut self, id: u32) -> bool {
        let mut found = false;
        self.s.hooks.iter().flatten().filter(|h| h.id == id && !h.gone.get()).for_each(|h| {
            h.gone.set(true);
            found = true
        });
        self.s.changed |= found;
        if self.s.depth == 0 {
            self.sort_out()
        }
        found
    }

    #[inline]
    pub(crate) fn call_all(&mut self, kind: u32, by: u64, e: &mut Event) {
        let k = kind.trailing_zeros() as usize;
        let mut i = 0;
        while let Some(h) = self.s.hooks[k].get(i) {
            i += 1;
            if h.takes(by) {
                let h = h.clone();
                self.call(|m| (h.call)(m, e));
                if self.s.shared.stop.load(Relaxed) {
                    break;
                }
            }
        }
    }

    fn call_range(&mut self, kind: u32, e: &mut Event) {
        let k = kind.trailing_zeros() as usize;
        let mut i = 0;
        while let Some(h) = self.s.hooks[k].get(i) {
            i += 1;
            if h.meets(e.at, e.len) {
                let h = h.clone();
                self.call(|m| (h.call)(m, e));
                if self.s.shared.stop.load(Relaxed) {
                    break;
                }
            }
        }
    }

    pub(crate) fn call_first(
        &mut self,
        kind: u32,
        by: u64,
        mut e: Event,
        want: impl Fn(&Hook) -> bool,
    ) -> Option<Event> {
        let k = kind.trailing_zeros() as usize;
        let mut i = 0;
        while let Some(h) = self.s.hooks[k].get(i) {
            i += 1;
            if h.takes(by) && want(h) {
                let h = h.clone();
                if self.call(|m| (h.call)(m, &mut e)) {
                    return Some(e);
                }
            }
        }
        None
    }

    fn some(&self, kind: u32) -> bool {
        !self.s.hooks[kind.trailing_zeros() as usize].is_empty()
    }

    pub(crate) fn used(&mut self, at: u64, len: u32, write: bool, value: u64) -> bool {
        let kind = if write { on::WRITE } else { on::READ };
        if !write && !self.cpu().can_read(at, 1) {
            return false;
        }
        let part = std::mem::take(&mut self.cpu().outside.part) as u32;
        if self.some(kind) {
            let bytes = std::mem::take(&mut self.cpu().outside.bytes);
            for i in (0..len).step_by(if part == 0 { len.max(1) } else { part } as usize) {
                let at = at.wrapping_add(i as u64);
                if !write && i > 0 && !self.cpu().can_read(at, 1) {
                    break;
                }
                let mut e = self.event(kind);
                (e.at, e.len) = (at, if part == 0 { len } else { part.min(len - i) });
                if write && bytes.len() == len as usize {
                    let b = &bytes[i as usize..][..e.len as usize];
                    e.value = self.first(b, e.len);
                    e = e.with(b)
                } else if write {
                    e.value = self.value(value, len)
                }
                self.call_range(kind, &mut e)
            }
            self.cpu().outside.bytes = bytes
        }
        true
    }

    #[inline]
    fn leave(&self, epoch: u64) -> bool {
        let c = self.look();
        self.leaves() || c.code_hit || c.epoch != epoch
    }

    fn on_insn(&mut self, b: &Block, n: usize) -> bool {
        self.s.turn.seen = [0; 2];
        let (epoch, c) = (b.epoch.get(), self.look());
        let middle = c.outside.told > 0 || c.outside.close || !c.outside.answers.is_empty();
        let (now, arch) = (c.icount + n as u64 + 1, c.regs.arch);
        if !middle && self.leave(epoch) {
            return true;
        }
        if self.s.turn.told == now {
            return false;
        }
        self.s.turn.tell(now);
        if !self.s.plan.each {
            return false;
        }
        let at = arch.code_at(b.insn_pc(n));
        let len = (b.marks[n].len - if n + 1 == b.marks.len() { b.extra } else { 0 }) as u32;
        if n == 0 {
            if !std::mem::take(&mut self.s.within) {
                let whole =
                    if b.flow == Flow::On { self.block(b.pc).map_or(b.len, |x| x.0) } else { b.len - b.extra as u32 };
                let new = (at, whole);
                let (from, long) = self.s.last_block;
                if self.some(on::EDGE) && long != 0 && self.s.edges.insert((from, at)) {
                    let mut e = Event { at, len: whole, more: from, value: long as u64, ..self.event(on::EDGE) };
                    self.call_all(on::EDGE, at, &mut e)
                }
                self.s.last_block = new;
                if self.some(on::BLOCK) {
                    let mut e = Event { at, len: whole, ..self.event(on::BLOCK) };
                    self.call_all(on::BLOCK, at, &mut e)
                }
            }
            if self.s.jump.is_some() || self.s.shared.stop.load(Relaxed) {
                return true;
            }
        }
        self.s.within = true;
        if self.some(on::CODE) {
            let mut e = Event { kind: on::CODE, len, pc: at, at, value: 0, more: 0, data: std::ptr::null(), size: 0 };
            self.call_all(on::CODE, at, &mut e);
            self.s.skipped = self.s.jump.is_some()
        }
        if n == 0 && b.brk && self.s.jump.is_none() && self.stops_at(at) && !self.s.shared.stop.load(Relaxed) {
            self.named_insn(at)
        }
        self.leave(epoch)
    }

    fn on_before(&mut self, o: &Op) {
        let c = self.cpu();
        let (write, len) = match o.k {
            K::Load => (false, o.sz as u32),
            K::Store => (true, o.sz as u32),
            K::VLoad => (false, o.c as u32),
            K::VStore => (true, o.c as u32),
            K::LoadIf if c.regs.r[o.c as usize] != 0 => (false, o.sz as u32),
            K::StoreIf if c.regs.r[o.c as usize] != 0 => (true, o.sz as u32),
            K::Sub if o.fl != 0 && c.regs.arch == Arch::X86 => return self.compared(o),
            K::Is | K::Carry if c.regs.arch != Arch::X86 => return self.compared(o),
            _ => return,
        };
        let kind = if write { on::WRITE } else { on::READ };
        if !self.some(kind) {
            return;
        }
        let c = self.cpu();
        let (first, part) = (address(c, o), o.part(len));
        let bytes = if write { stored(c, o) } else { [0; 32] };
        for i in (0..len).step_by(part as usize) {
            let at = first.wrapping_add(i as u64);
            if !write && !self.look().can_read(at, 1) {
                return;
            }
            if self.again(0) {
                continue;
            }
            let mut e = self.event(kind);
            (e.at, e.len) = (at, part);
            if write {
                let b = &bytes[i as usize..][..part as usize];
                e.value = self.first(b, part);
                e = e.with(b)
            }
            self.call_range(kind, &mut e)
        }
    }

    pub(crate) fn first(&self, b: &[u8], len: u32) -> u64 {
        let n = len.min(8) as usize;
        let mut v = [0; 8];
        v[..n].copy_from_slice(&b[..n]);
        self.value(u64::from_le_bytes(v), len)
    }

    fn again(&mut self, i: usize) -> bool {
        self.s.turn.seen[i] += 1;
        if self.s.turn.seen[i] <= self.s.turn.done[i] {
            return true;
        }
        self.s.turn.done[i] += 1;
        false
    }

    fn compared(&mut self, o: &Op) {
        if !self.some(on::COMPARE) || self.s.turn.compared == self.s.turn.told {
            return;
        }
        self.s.turn.compared = self.s.turn.told;
        let m = if o.sz >= 8 { u64::MAX } else { (1 << (8 * o.sz)) - 1 };
        let r = &self.look().regs.r;
        let (a, b) = (r[o.a as usize] & m, if o.im { o.imm as u64 } else { r[o.b as usize] } & m);
        let mut e = self.event(on::COMPARE);
        (e.at, e.len, e.value, e.more) = (e.pc, o.sz as u32, a, b);
        self.call_all(on::COMPARE, e.pc, &mut e)
    }

    fn on_after(&mut self, o: &Op, seen: &[Seen]) {
        let (c, loaded) = (self.look(), self.some(on::LOADED));
        let again = c.again;
        if c.fault.is_some() || !loaded && !again {
            return;
        }
        for s in seen.iter().filter(|s| !s.write && loaded) {
            let len = s.len as u32;
            let part = if matches!(o.k, K::Load | K::LoadIf | K::VLoad) { o.part(len) } else { len };
            for i in (0..len).step_by(part as usize) {
                if self.again(1) {
                    continue;
                }
                let b = &s.old.bytes()[i as usize..][..part as usize];
                let mut e = self.event(on::LOADED).with(b);
                (e.at, e.len, e.value) = (s.at.wrapping_add(i as u64), part, self.first(b, part));
                self.call_range(on::LOADED, &mut e)
            }
        }
        if again {
            self.s.turn.done = [0; 2]
        }
    }
}

fn stored(c: &Cpu, o: &Op) -> [u8; 32] {
    let mut b = [0; 32];
    if o.is_int() {
        b[..8].copy_from_slice(&c.regs.r[o.d as usize].to_le_bytes())
    } else {
        b.copy_from_slice(&c.regs.v[o.d as usize].bytes()[..32])
    }
    b
}

/// Forwards the events of the engine to the hooks. The engine borrows the processor while it runs,
/// so everything else has to access it through the reference that is passed along.
pub struct Watcher<'a, const OPS: bool>(pub &'a mut Machine);
impl<const OPS: bool> Watcher<'_, OPS> {
    #[inline]
    fn with<T>(&mut self, c: &mut Cpu, f: impl FnOnce(&mut Machine) -> T) -> T {
        let old = std::mem::replace(&mut self.0.s.cpu, c);
        let r = f(self.0);
        self.0.s.cpu = old;
        r
    }
}

impl<const OPS: bool> Observer for Watcher<'_, OPS> {
    const OPS: bool = OPS;
    fn insn(&mut self, c: &mut Cpu, b: &Block, n: usize) -> bool {
        self.with(c, |m| m.on_insn(b, n))
    }

    fn before(&mut self, c: &mut Cpu, o: &Op) {
        if matches!(o.k, K::Load | K::Store | K::VLoad | K::VStore | K::LoadIf | K::StoreIf | K::Sub | K::Is | K::Carry)
        {
            self.with(c, |m| m.on_before(o))
        }
    }

    fn after(&mut self, c: &mut Cpu, o: &Op, seen: &[Seen]) {
        if !seen.is_empty() {
            self.with(c, |m| m.on_after(o, seen))
        }
    }

    fn end(&mut self, _: &mut Cpu, b: &Block) {
        self.0.s.within = b.flow == Flow::On
    }
}

pub struct Last {
    pub write: bool,
    pub last: Option<(u64, u32, u64)>,
    pub part: u32,
    pub both: bool,
    pub bytes: Vec<u8>,
}

impl Observer for Last {
    fn before(&mut self, c: &mut Cpu, o: &Op) {
        let len = match o.k {
            K::Load | K::LoadIf if !self.write => o.sz,
            K::Load if o.v & 1 == 1 => o.sz,
            K::VLoad if !self.write => o.c,
            K::Store | K::StoreIf if self.write => o.sz,
            K::VStore if self.write => o.c,
            _ => return,
        } as u32;
        self.both = self.write && o.k == K::Load;
        self.bytes.clear();
        if o.k != K::Load && self.write {
            self.bytes.extend_from_slice(&stored(c, o)[..len as usize])
        }
        let v =
            if o.k == K::Load || !self.write { 0 } else { u64::from_le_bytes(stored(c, o)[..8].try_into().unwrap()) };
        let v = if len < 8 { v & ((1 << (8 * len)) - 1) } else { v };
        self.part = o.part(len);
        self.last = Some((address(c, o), len, v))
    }
}
