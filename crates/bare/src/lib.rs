//! A processor and memory without an operating system, for shellcode, firmware, single functions,
//! fuzzing and custom environments. It uses the same core as whole programs, with hooks for every
//! event.
//!
//! ```
//! use pretend_bare::{on, End, Machine, R, W, X};
//! let mut m = Machine::new("x64").unwrap();
//! m.map(0x1000, 0x1000, R | X).unwrap();
//! m.write(0x1000, &[0x48, 0xff, 0xc0, 0xeb, 0xfb]).unwrap(); // a: inc rax; jmp a
//! m.hook(on::CODE, 0x1003, 0x1003, |m, _| {
//!     if m.reg("rax").unwrap() == 5 {
//!         m.stop()
//!     }
//!     true
//! });
//! assert_eq!(m.run(0x1000, &[], 0), End::Asked);
//! assert_eq!(m.reg("rax").unwrap(), 5);
//! ```
//!
//! Hooks on every instruction, block or access run in the interpreter. Hooks on single addresses,
//! instruction kinds, a few memory ranges, faults, system calls, ports and devices keep compiled
//! code running.

pub mod ffi;
mod hooks;
mod state;

pub use hooks::{on, Event};
pub use pretend_core::code::StopAt;
pub use pretend_core::cpu::Access;
pub use pretend_core::mem::{Why, R, W, X};
pub use state::{Context, Snapshot};

use hooks::{Hook, Plan, Turn, Watcher};
use pretend_core::arch::handler::{self, What};
use pretend_core::arch::{arm, kinds, mode, models, Arch, Slot};
use pretend_core::cpu::{Cpu, Exit, Fault, V};
use pretend_core::cuts::Cut;
use pretend_core::interp::Observer;
use pretend_core::ir::Flow;
use pretend_core::mem::{Back, Mem, Why as Y, PAGE};
use pretend_core::outside::Wish;
use pretend_core::pause::Paused;
use pretend_core::x86sys;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::CString;
use std::ops::{Deref, DerefMut};
use std::ptr::NonNull;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Instructions a run executes before the time limit starts a clock.
const SOON: u64 = 2000;

/// Exceptions of processors other than x86 that have no common number.
pub mod number {
    /// A privileged instruction.
    pub const PROTECTION: u32 = u32::MAX;
    pub const DIVIDE: u32 = u32::MAX - 1;
    pub const OVERFLOW: u32 = u32::MAX - 2;
    pub const ALIGN: u32 = u32::MAX - 3;
    pub const FLOAT: u32 = u32::MAX - 4;
    /// An access denied by the page tables, with code 0 for read, 1 for write, 2 for execute.
    /// [`Event::len`] holds the reason code of the processor.
    pub const PAGE: u32 = u32::MAX - 5;
}

/// Why a run ended.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum End {
    /// The next instruction is at one of the addresses to stop at.
    Address,
    /// The instruction limit was reached.
    Count,
    Time,
    /// [`Machine::stop`] was called.
    Asked,
    /// The processor waits for an interrupt.
    Halt,
    /// Memory that is unmapped or does not allow the access. The address and length are those of the
    /// whole access.
    Memory {
        at: u64,
        len: u32,
        access: Access,
        why: Why,
    },
    /// An unhandled interrupt or exception, with its error code.
    Interrupt {
        number: u32,
        code: u32,
    },
    /// An unhandled system call.
    Syscall,
    /// An unhandled port access.
    Port {
        port: u16,
        len: u8,
        write: bool,
    },
    /// Not an instruction of this processor.
    Invalid,
    /// An instruction the engine does not implement.
    Unknown,
    /// A misaligned access. A read-modify-write counts as a write, and the length of a jump is 0.
    Align {
        at: u64,
        len: u32,
        access: Access,
    },
    /// An exception while a double fault was being reported.
    Shutdown,
}

impl std::fmt::Display for End {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let does = |a: &Access| ["reads", "writes", "runs"][*a as usize];
        match self {
            End::Address => f.write_str("reached a stop address"),
            End::Count => f.write_str("reached the instruction count"),
            End::Time => f.write_str("timed out"),
            End::Asked => f.write_str("stopped on request"),
            End::Halt => f.write_str("the processor is halted"),
            End::Memory { at, len, access, why } => {
                let why = match why {
                    Y::Unmapped => "it is not mapped",
                    Y::Denied | Y::Guard => "access is denied",
                    Y::NonCanonical => "the address is not canonical",
                    Y::Missing => "the page tables do not map it",
                    Y::Refused => "the page tables deny access",
                    Y::Limit => "the memory limit is reached",
                    _ => "the access failed",
                };
                write!(f, "the program {} {len} bytes at {at:#x}, but {why}", does(access))
            }
            End::Interrupt { number, code } => match *number {
                number::PROTECTION => f.write_str("unhandled protection fault"),
                number::DIVIDE => f.write_str("unhandled division error"),
                number::OVERFLOW => f.write_str("unhandled overflow"),
                number::ALIGN => f.write_str("unhandled alignment fault"),
                number::FLOAT => f.write_str("unhandled floating point exception"),
                n => write!(f, "unhandled interrupt {n:#x} with code {code:#x}"),
            },
            End::Syscall => f.write_str("unhandled system call"),
            End::Port { port, len, write } => write!(
                f,
                "the program {} {len} bytes at port {port:#x}, which is not handled",
                if *write { "writes" } else { "reads" }
            ),
            End::Invalid => f.write_str("invalid instruction"),
            End::Unknown => f.write_str("unsupported instruction"),
            End::Align { at, len: 0, .. } => write!(f, "the program jumps to the misaligned address {at:#x}"),
            End::Align { at, len, access } => {
                write!(f, "the program {} {len} bytes at the misaligned address {at:#x}", does(access))
            }
            End::Shutdown => f.write_str("triple fault"),
        }
    }
}

/// Why a request failed.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Bad(pub String);
impl std::fmt::Display for Bad {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Bad {}
fn bad<T>(s: impl Into<String>) -> Result<T, Bad> {
    Err(Bad(s.into()))
}

/// Ends a run from another thread.
#[derive(Default)]
pub struct Shared {
    stop: AtomicBool,
    time: AtomicBool,
}

#[derive(Clone)]
pub struct Stopper(Arc<Shared>, Arc<AtomicBool>);
impl Stopper {
    pub fn stop(&self) {
        self.0.stop.store(true, Relaxed);
        self.1.store(true, Relaxed)
    }
}

type OnRead = Box<dyn Fn(&mut Machine, u64, u32) -> u64>;
type OnWrite = Box<dyn Fn(&mut Machine, u64, u32, u64)>;
struct Device {
    read: Option<OnRead>,
    write: Option<OnWrite>,
}

/// A machine. Hooks receive it too and may do anything with it.
///
/// It only holds a pointer to its state. While a callback runs, the engine keeps no reference into
/// that state, so the callback may come back through its argument or through a C pointer.
pub struct Machine {
    s: Place,
}

struct Place(NonNull<Whole>);
pub(crate) struct Whole {
    state: State,
    stop: Stopper,
}

impl Deref for Place {
    type Target = State;
    #[inline]
    fn deref(&self) -> &State {
        unsafe { &(*self.0.as_ptr()).state }
    }
}

impl DerefMut for Place {
    #[inline]
    fn deref_mut(&mut self) -> &mut State {
        unsafe { &mut (*self.0.as_ptr()).state }
    }
}

struct State {
    cpu: *mut Cpu,
    hooks: [Vec<Rc<Hook>>; hooks::KINDS],
    next: u32,
    changed: bool,
    devices: Vec<(u64, Rc<Device>)>,
    shared: Arc<Shared>,
    exits: Vec<u64>,
    tuned: Vec<u64>,
    deliver: bool,
    depth: u32,
    jump: Option<u64>,
    turn: Turn,
    plan: Plan,
    within: bool,
    pending: Vec<u32>,
    edges: HashSet<(u64, u64)>,
    last_block: (u64, u32),
    /// A hook redirected execution, so its instruction did not run. It still counts, so that an
    /// instruction limit ends every loop.
    skipped: bool,
    over: bool,
    missed: bool,
    rows: (u64, HashMap<u64, (u32, u32)>),
    lens: (u64, HashMap<u64, u32>),
    near: u64,
    helped: Option<(u64, Fault, u64)>,
    name: &'static str,
    ip: Slot,
    names: Vec<CString>,
    text: CString,
    given_back: bool,
    too_deep: bool,
}

const DEEP: u32 = 100;

const NUMBERED: u32 = 1 << 30;
/// ARM system registers by encoding: `s3_3_c13_c0_2`, or `p15_0_c13_c0_3` for the 32-bit ones.
fn numbered(arch: Arch, name: &str) -> Option<u16> {
    let name = name.to_ascii_lowercase();
    let v: Vec<u32> =
        name.get(1..)?.split('_').map(|x| x.trim_start_matches('c').parse().ok()).collect::<Option<_>>()?;
    let [first, op1, n, m, op2] = v[..] else { return None };
    match (arch, name.as_bytes()[0]) {
        (Arch::Arm64, b's') => pretend_core::arch::arm64::numbered(first, op1, n, m, op2),
        (Arch::Arm, b'p') => pretend_core::arch::arm::numbered(first, op1, n, m, op2),
        _ => None,
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        if self.s.depth > 0 {
            swapped()
        }
        let (hooks, devices) = (std::mem::take(&mut self.s.hooks), std::mem::take(&mut self.s.devices));
        drop((hooks, devices));
        unsafe {
            let all = Box::from_raw(self.s.0.as_ptr());
            drop(Box::from_raw(all.state.cpu))
        }
    }
}

fn too_deep() -> String {
    format!("hooks ran the machine recursively {DEEP} times")
}

#[cold]
fn swapped() -> ! {
    eprintln!("pretend: a hook replaced the running machine");
    std::process::abort()
}

/// A run in progress. Dropping it restores the outer run, even if a hook panicked.
struct Level {
    at: NonNull<Whole>,
    cpu: *mut Cpu,
    runs: u32,
    depth: u32,
    turn: Turn,
    exits: Vec<u64>,
    stopped: bool,
    outer: Option<Box<Outer>>,
    done: bool,
}

struct Outer {
    run: Paused,
    jump: Option<u64>,
    pending: Vec<u32>,
    within: bool,
    last_block: (u64, u32),
}

impl Level {
    fn new(m: &mut Machine, mut exits: Vec<u64>) -> Level {
        exits.sort_unstable();
        exits.dedup();
        let (at, s) = (m.s.0, &mut *m.s);
        if s.depth >= DEEP {
            panic!("{}", too_deep())
        }
        let c = unsafe { &mut *s.cpu };
        let outer = (s.depth > 0).then(|| {
            Box::new(Outer {
                run: c.set_aside(),
                jump: s.jump,
                pending: std::mem::take(&mut s.pending),
                within: s.within,
                last_block: std::mem::take(&mut s.last_block),
            })
        });
        s.changed |= exits != s.tuned;
        let l = Level {
            at,
            cpu: s.cpu,
            runs: c.runs(),
            depth: s.depth,
            turn: std::mem::take(&mut s.turn),
            exits: std::mem::replace(&mut s.exits, exits),
            stopped: s.shared.stop.swap(false, Relaxed),
            outer,
            done: false,
        };
        (s.jump, s.helped, s.within) = (None, None, false);
        s.depth += 1;
        l
    }

    fn done(mut self) {
        self.done = true
    }
}

impl Drop for Level {
    fn drop(&mut self) {
        let s = unsafe { &mut (*self.at.as_ptr()).state };
        s.shared.time.store(false, Relaxed);
        s.depth = self.depth;
        (s.turn, s.exits) = (std::mem::take(&mut self.turn), std::mem::take(&mut self.exits));
        s.cpu = self.cpu;
        let c = unsafe { &mut *s.cpu };
        if !self.done {
            c.broken_off(self.runs);
            (s.jump, s.within) = (None, false)
        }
        if let Some(o) = self.outer.take() {
            c.take_up(o.run);
            (s.jump, s.pending, s.within, s.last_block) = (o.jump, o.pending, o.within, o.last_block);
            s.changed |= s.exits != s.tuned;
            s.shared.stop.store(self.stopped || s.given_back || s.too_deep, Relaxed)
        }
    }
}

impl Machine {
    /// Creates a processor by name: `x64`, `x86`, `x16` or one of [`Machine::names`]. It starts with
    /// kernel privileges, no page tables and no memory.
    pub fn new(name: &str) -> Result<Machine, Bad> {
        let Some(k) = kinds::find(name) else {
            return bad(Self::none_with(name));
        };
        let mut m = Mem::new();
        m.wide = true;
        let mut cpu = Cpu::new(m);
        k.begin(&mut cpu);
        cpu.code.jit = pretend_core::jit::Jit::new().ok();
        let shared: Arc<Shared> = Default::default();
        let stop = Stopper(shared.clone(), cpu.ask.clone());
        let ip = cpu
            .regs
            .arch
            .names()
            .filter(|_| cpu.regs.arch == Arch::X86)
            .and_then(|f| f.slot("rip"))
            .unwrap_or(Slot::Pc);
        let state = State {
            cpu: Box::into_raw(cpu),
            hooks: Default::default(),
            next: 1,
            changed: true,
            devices: vec![],
            shared,
            exits: vec![],
            tuned: vec![],
            deliver: false,
            depth: 0,
            jump: None,
            turn: Turn::default(),
            plan: Plan::default(),
            within: false,
            pending: vec![],
            edges: HashSet::new(),
            last_block: (0, 0),
            rows: (0, HashMap::new()),
            lens: (0, HashMap::new()),
            skipped: false,
            over: false,
            missed: false,
            near: 0,
            helped: None,
            name: k.name,
            ip,
            names: vec![],
            text: CString::default(),
            given_back: false,
            too_deep: false,
        };
        Ok(Machine { s: Place(NonNull::from(Box::leak(Box::new(Whole { state, stop })))) })
    }

    fn none_with(name: &str) -> String {
        format!("no processor \"{name}\", available: {}", kinds::all().collect::<Vec<_>>().join(" "))
    }

    fn x86(&self) -> bool {
        self.look().regs.arch == Arch::X86
    }

    fn need_x86(&self, what: &str) -> Result<(), Bad> {
        if self.x86() {
            Ok(())
        } else {
            bad(format!("{what} only exist on x86, this machine is {}", self.name()))
        }
    }

    /// The names of all processors.
    pub fn names() -> impl Iterator<Item = &'static str> {
        kinds::all()
    }

    pub fn name(&self) -> &'static str {
        self.s.name
    }

    /// The underlying engine, for everything this interface does not cover.
    #[inline]
    pub fn cpu(&mut self) -> &mut Cpu {
        unsafe { &mut *self.s.cpu }
    }

    #[inline]
    fn look(&self) -> &Cpu {
        unsafe { &*self.s.cpu }
    }

    fn rows_of(&self, at: u64, len: u64) -> Result<Vec<(u64, u64, bool)>, Bad> {
        if len == 0 {
            return bad(format!("the range at {at:#x} is empty"));
        }
        let Some(last) = at.checked_add(len - 1) else {
            return bad(format!("{len:#x} bytes at {at:#x} exceed the address space"));
        };
        let page = |a: u64| a & !(PAGE - 1);
        let mut pieces = self.look().mem.cut_pages(at, last);
        pieces.extend((at % PAGE != 0).then_some(page(at)));
        pieces.extend((last % PAGE != PAGE - 1).then_some(page(last)));
        pieces.sort();
        pieces.dedup();
        let (mut v, mut from) = (vec![], at);
        for p in pieces {
            if from < p {
                v.push((from, p - from, false))
            }
            let (a, end) = (p.max(at), (p + (PAGE - 1)).min(last));
            v.push((a, end - a + 1, true));
            from = end.wrapping_add(1);
            if end == last {
                return Ok(v);
            }
        }
        v.push((from, last - from + 1, false));
        Ok(v)
    }

    fn room(&self, at: u64, len: u64) -> Result<Vec<(u64, u64, bool)>, Bad> {
        let (rows, m) = (self.rows_of(at, len)?, &self.look().mem);
        let free = |&(a, n, _): &(u64, u64, bool)| match m.cuts_of(a) {
            Some(l) => l.iter().all(|c| c.to as u64 <= a % PAGE || c.from as u64 >= a % PAGE + n),
            None => m.is_free(a & !(PAGE - 1), n.max(PAGE)),
        };
        if !rows.iter().all(free) {
            return bad(format!("{at:#x} to {:#x} is already mapped in part", at.wrapping_add(len - 1)));
        }
        Ok(rows)
    }

    /// Maps zeroed memory with the rights [`R`], [`W`] and [`X`]. Pages are allocated on first use.
    /// Any size is allowed, but whole pages of 4096 bytes are faster.
    pub fn map(&mut self, at: u64, len: u64, prot: u8) -> Result<(), Bad> {
        for (a, n, piece) in self.room(at, len)? {
            if piece {
                self.cpu().cut(a, n, |_| Some(Cut { from: 0, to: 0, prot: prot & 7, device: 0 }));
            } else {
                self.cpu().map(a, n, prot & 7, Back::Zero, 0, 0, a)
            }
        }
        self.moved();
        Ok(())
    }

    /// Maps whole pages of caller memory, shared in both directions and not part of snapshots.
    ///
    /// # Safety
    /// The memory has to stay valid until it is unmapped or the machine is dropped, and nothing else
    /// may write to it during a run. Call [`Machine::forget_code`] after changing code there.
    pub unsafe fn map_host(&mut self, at: u64, len: u64, prot: u8, p: *mut u8) -> Result<(), Bad> {
        self.room(at, len)?;
        if (at | len) % PAGE != 0 {
            return bad(format!(
                "{len:#x} bytes at {at:#x}: caller-owned memory has to consist of whole 4096-byte pages"
            ));
        }
        self.cpu().map(at, len, prot & 7, Back::Host(p as usize), 0, 0, at);
        self.moved();
        Ok(())
    }

    /// Maps device registers. `read` gets the offset and length and returns the value, `write` also
    /// gets the value. Without a function, reads give zero and writes are ignored.
    pub fn map_device(
        &mut self,
        at: u64,
        len: u64,
        read: Option<impl Fn(&mut Machine, u64, u32) -> u64 + 'static>,
        write: Option<impl Fn(&mut Machine, u64, u32, u64) + 'static>,
    ) -> Result<(), Bad> {
        let rows = self.room(at, len)?;
        let d = Device { read: read.map(|f| Box::new(f) as _), write: write.map(|f| Box::new(f) as _) };
        self.s.devices.push((at, Rc::new(d)));
        let device = self.s.devices.len() as u32;
        for (a, n, piece) in rows {
            if piece {
                self.cpu().cut(a, n, |_| Some(Cut { from: 0, to: 0, prot: R | W, device }));
            } else {
                self.cpu().map(a, n, R | W, Back::Device(device), 0, 0, a)
            }
        }
        self.moved();
        Ok(())
    }

    pub fn unmap(&mut self, at: u64, len: u64) -> Result<(), Bad> {
        self.change(at, len, None)
    }

    pub fn protect(&mut self, at: u64, len: u64, prot: u8) -> Result<(), Bad> {
        self.change(at, len, Some(prot & 7))
    }

    fn change(&mut self, at: u64, len: u64, prot: Option<u8>) -> Result<(), Bad> {
        let rows = self.rows_of(at, len)?;
        rows.iter().try_for_each(|r| self.whole(r.0, r.1))?;
        for (a, n, piece) in rows {
            let ok = match prot {
                _ if piece => self.cpu().cut(a, n, |c| Some(Cut { prot: prot?, ..c? })),
                Some(p) => self.cpu().protect(a, n, p),
                None => {
                    self.cpu().unmap(a, n);
                    true
                }
            };
            if !ok {
                return bad(format!("{n:#x} bytes at {a:#x} cover only a part of a caller-owned page"));
            }
        }
        self.moved();
        Ok(())
    }

    fn whole(&self, at: u64, len: u64) -> Result<(), Bad> {
        let (last, m) = (at + (len - 1), &self.look().mem);
        let mut from = at;
        loop {
            let end = match (m.cuts_of(from), m.region(from)) {
                (Some(_), _) => m.cut_at(from).map(|c| (from & !(PAGE - 1)) + (c.to - 1) as u64),
                (None, r) => r.map(|r| m.cut_pages(from, r.end - 1).first().map_or(r.end, |p| *p) - 1),
            };
            match end {
                None => return bad(format!("nothing is mapped at {from:#x}")),
                Some(e) if e >= last => return Ok(()),
                Some(e) => from = e + 1,
            }
        }
    }

    /// All mappings as first address, last address and rights. Neighbors with the same rights are
    /// merged.
    pub fn regions(&self) -> Vec<(u64, u64, u8)> {
        self.pieces().into_iter().map(|p| (p.0, p.1, p.2)).collect()
    }

    pub(crate) fn pieces(&self) -> Vec<(u64, u64, u8, u32)> {
        let m = &self.look().mem;
        let mut v: Vec<(u64, u64, u8, u32)> = vec![];
        let mut add = |from: u64, last: u64, prot: u8, device: u32| match v.last_mut() {
            Some(l) if device == 0 && l.1.wrapping_add(1) == from && (l.2, l.3) == (prot, 0) => l.1 = last,
            _ => v.push((from, last, prot, device)),
        };
        for r in m.regions() {
            let device = match r.back {
                Back::Device(n) => n,
                Back::Host(_) => u32::MAX,
                _ => 0,
            };
            let mut from = r.start;
            for p in m.cut_pages(r.start, r.end - 1) {
                if from < p {
                    add(from, p - 1, r.prot, device)
                }
                m.cuts_of(p)
                    .unwrap()
                    .iter()
                    .for_each(|c| add(p + c.from as u64, p + (c.to - 1) as u64, c.prot, c.device));
                from = p.wrapping_add(PAGE)
            }
            if from != r.end {
                add(from, r.end - 1, r.prot, device)
            }
        }
        v
    }

    fn moved(&mut self) {
        self.s.near = 0;
        self.s.helped = None
    }

    /// Reads physical memory, ignoring access rights and page tables.
    pub fn read(&self, at: u64, buf: &mut [u8]) -> Result<(), Bad> {
        match self.look().peek_real(at, buf) {
            n if n == buf.len() => Ok(()),
            n => bad(format!("{:#x} is not readable", at.wrapping_add(n as u64))),
        }
    }

    pub fn write(&mut self, at: u64, buf: &[u8]) -> Result<(), Bad> {
        let c = self.cpu();
        let n = if c.paged() { c.poke_real(at, buf) } else { c.poke(at, buf) };
        if n < buf.len() {
            return bad(format!("{:#x} is not writable", at.wrapping_add(n as u64)));
        }
        Ok(())
    }

    /// Reads through the page tables of the program.
    pub fn read_virtual(&mut self, at: u64, buf: &mut [u8]) -> Result<(), Bad> {
        match self.look().peek(at, buf) {
            n if n == buf.len() => Ok(()),
            n => bad(format!("{:#x} is not readable", at.wrapping_add(n as u64))),
        }
    }

    pub fn write_virtual(&mut self, at: u64, buf: &[u8]) -> Result<(), Bad> {
        match self.cpu().poke(at, buf) {
            n if n == buf.len() => Ok(()),
            n => bad(format!("{:#x} is not writable", at.wrapping_add(n as u64))),
        }
    }

    /// Translates an address through the page tables of the program.
    pub fn translate(&self, at: u64) -> Option<u64> {
        self.look().look_up(at)
    }

    /// Lets [`on::PAGE`] hooks translate addresses instead of the page tables. Their answers are
    /// cached until [`Machine::forget_pages`].
    pub fn own_pages(&mut self, yes: bool) {
        self.cpu().outside.table = yes.then(Default::default);
        self.cpu().flush();
        self.moved()
    }

    /// Drops the cached translations of an address range.
    pub fn forget_pages(&mut self, from: u64, to: u64) {
        if let Some(t) = &mut self.cpu().outside.table {
            t.retain(|vpn, _| *vpn < from >> 12 || *vpn > to >> 12)
        }
        self.cpu().flush();
        self.moved()
    }

    /// Drops all decoded code. Only needed after the caller changed code in its own memory.
    pub fn forget_code(&mut self) {
        let c = self.cpu();
        c.code.clear();
        c.flush()
    }

    /// Selects a processor model such as `"haswell"` or `"486"`, which changes `cpuid` and makes
    /// instructions the model lacks invalid. See [`Machine::models`].
    pub fn set_model(&mut self, name: &str) -> Result<(), Bad> {
        if !self.cpu().become_model(name) {
            return bad(format!("no model \"{name}\", available: {}", Self::models(self.name()).join(" ")));
        }
        self.forget_code();
        Ok(())
    }

    /// The current processor model.
    pub fn model(&self) -> &'static str {
        self.look().model_name()
    }

    /// All models of a processor.
    pub fn models(processor: &str) -> Vec<&'static str> {
        kinds::find(processor).map_or(vec![], |k| models::names(k.arch, k.bits))
    }

    /// Limits the memory the machine may allocate.
    pub fn limit_memory(&mut self, bytes: u64) {
        self.cpu().mem.max_pages = bytes / PAGE
    }

    /// The number of a register, for faster access. A name has the same number in all machines of a
    /// processor.
    pub fn reg_number(&self, name: &str) -> Option<u32> {
        let f = self.look().regs.arch.names()?;
        let all = f.regs.iter().chain(f.more);
        let named = all.enumerate().find(|(_, (n, _))| n.eq_ignore_ascii_case(name)).map(|(i, _)| i as u32);
        named.or_else(|| numbered(self.look().regs.arch, name).map(|i| NUMBERED | i as u32))
    }

    pub(crate) fn slot(&self, n: u32) -> Option<(&'static str, Slot)> {
        let arch = self.look().regs.arch;
        if n & NUMBERED != 0 {
            let some = matches!(arch, Arch::Arm64 | Arch::Arm) && n & !NUMBERED <= u16::MAX as u32;
            return some.then_some(("system register", Slot::Special(n as u16)));
        }
        let f = arch.names()?;
        f.regs.iter().chain(f.more).nth(n as usize).copied()
    }

    /// The names of all registers, in the order of their numbers.
    pub fn reg_names(&self) -> Vec<&'static str> {
        self.look().regs.arch.names().map_or(vec![], |f| f.regs.iter().chain(f.more).map(|r| r.0).collect())
    }

    fn named(&self, name: &str) -> Result<u32, Bad> {
        match self.reg_number(name) {
            Some(n) => Ok(n),
            None => bad(format!("{} has no register \"{name}\"", self.s.name)),
        }
    }

    /// The value of a register, or the lower 64 bits of a wide one.
    pub fn reg(&self, name: &str) -> Result<u64, Bad> {
        Ok(self.reg_wide(self.named(name)?).0[0].0[0])
    }

    pub fn set_reg(&mut self, name: &str, v: u64) -> Result<(), Bad> {
        let n = self.named(name)?;
        self.set_reg_wide(n, &[V([v, 0, 0, 0]), V::default()])
    }

    /// All bytes of a register by number, and its size. The second part belongs to registers with
    /// 64 bytes.
    pub fn reg_wide(&self, n: u32) -> ([V; 2], usize) {
        let Some((_, s)) = self.slot(n) else { return Default::default() };
        let r = &self.look().regs;
        if let Some(pc) = self.s.jump.filter(|_| self.is_pc(s)) {
            return ([V([r.arch.code_at(pc), 0, 0, 0]), V::default()], r.slot_size(s));
        }
        r.read_wide(s)
    }

    fn is_pc(&self, s: Slot) -> bool {
        s == Slot::Pc || s == self.s.ip
    }

    pub fn set_reg_wide(&mut self, n: u32, v: &[V; 2]) -> Result<(), Bad> {
        let Some((name, s)) = self.slot(n) else { return bad(format!("no register {n}")) };
        let (inside, pc) = (self.s.depth > 0, self.is_pc(s));
        let c = self.cpu();
        if pc {
            if !inside {
                c.regs.write_wide(s, v);
                return Ok(());
            }
            let old = c.regs.clone();
            c.regs.write_wide(s, v);
            let (pc, mode) = (c.regs.pc, c.regs.mode);
            c.regs = old;
            c.regs.mode = mode;
            self.s.jump = Some(pc);
            return Ok(());
        }
        if c.regs.arch == Arch::X86 {
            if let Some(i) = ["es", "cs", "ss", "ds", "fs", "gs"].iter().position(|x| *x == name) {
                return x86sys::select(c, i, v[0].0[0] as u16)
                    .or_else(|f| bad(format!("{name} cannot be {:#x}: {f:?}", v[0].0[0] as u16)));
            }
            c.regs.write_wide(s, v);
            if name.starts_with("cr") || name == "efer" {
                x86sys::reload(c);
                self.s.near = 0
            }
            return Ok(());
        }
        let before = c.paged();
        c.regs.write_wide(s, v);
        if matches!(s, Slot::Sys(..) | Slot::Special(_)) && (before || c.paged()) {
            c.flush();
            self.s.near = 0
        }
        Ok(())
    }

    /// Address of the next instruction, or of the current one inside a hook.
    pub fn pc(&self) -> u64 {
        let r = &self.look().regs;
        r.arch.code_at(self.s.jump.unwrap_or(r.pc))
    }

    /// Instructions executed so far, which is also the clock of the machine.
    pub fn count(&self) -> u64 {
        self.look().icount
    }

    /// A model specific register of x86.
    pub fn msr(&self, n: u32) -> Result<u64, Bad> {
        self.need_x86("model specific registers")?;
        Ok(x86sys::msr(self.look(), n))
    }

    pub fn set_msr(&mut self, n: u32, v: u64) -> Result<(), Bad> {
        self.need_x86("model specific registers")?;
        x86sys::set_msr(self.cpu(), n, v);
        Ok(())
    }

    /// Disassembles the instruction at an address and returns its length.
    pub fn text(&mut self, at: u64) -> Option<(String, u32)> {
        let c = self.look();
        let mut b = [0u8; 24];
        let n = c.peek(c.regs.arch.code_at(at), &mut b);
        pretend_text::read(&c.regs, c.profile.feat, at, &b[..n]).map(|i| (i.text, i.len as u32))
    }

    /// Ends the current run before the next instruction. Meant for hooks.
    pub fn stop(&mut self) {
        self.s.shared.stop.store(true, Relaxed)
    }

    /// A handle that ends a run from another thread.
    pub fn stopper(&self) -> Stopper {
        Stopper(self.s.shared.clone(), self.look().ask.clone())
    }

    /// Sends unhandled interrupts and exceptions to the handlers of the program itself, on every
    /// processor except TriCore.
    pub fn deliver(&mut self, yes: bool) -> Result<(), Bad> {
        let r = &mut self.cpu().regs;
        match r.arch {
            Arch::Arm => arm::returns(r, yes),
            Arch::Tricore if yes => return bad("own handlers are not supported on TriCore"),
            _ => {}
        }
        self.s.deliver = yes;
        Ok(())
    }

    /// Runs from an address until one of `until` is reached, `count` instructions have run (0: no
    /// limit) or an unhandled event occurs. If the start is also in `until`, it only counts from the
    /// second time on.
    pub fn run(&mut self, from: u64, until: &[u64], count: u64) -> End {
        self.run_for(Some(from), until, count, None)
    }

    /// Continues where the last run ended.
    pub fn go_on(&mut self, until: &[u64], count: u64) -> End {
        self.run_for(None, until, count, None)
    }

    pub fn run_for(&mut self, from: Option<u64>, until: &[u64], count: u64, time: Option<Duration>) -> End {
        let arch = self.look().regs.arch;
        let level = Level::new(self, until.iter().map(|a| arch.code_at(*a)).collect());
        let c = self.cpu();
        if let Some(a) = from {
            match arch.names() {
                Some(f) if arch != Arch::X86 => (f.enter)(&mut c.regs, a),
                _ => x86sys::set_ip(&mut c.regs, a),
            }
        }
        let started = time.map(|t| (t, Instant::now()));
        c.ask.store(false, Relaxed);
        c.outside.answers.clear();
        (c.outside.told, c.outside.close) = (0, false);
        let limit = if count == 0 { u64::MAX } else { c.icount.saturating_add(count) };
        // a clock needs a thread, which costs more than most short runs
        let soon = if started.is_some() { limit.min(c.icount.saturating_add(SOON)) } else { limit };
        let mut end = self.go(soon, true);
        if let (End::Count, Some((t, from)), true) = (end, started, self.look().icount < limit) {
            let clock = Clock::start(t.saturating_sub(from.elapsed()), self.s.shared.clone(), self.look().ask.clone());
            end = self.go(limit, false);
            drop(clock)
        }
        level.done();
        if self.s.depth == 0 {
            self.land()
        }
        end
    }

    /// Runs one instruction.
    pub fn step(&mut self) -> End {
        self.run_for(None, &[], 1, None)
    }

    fn land(&mut self) {
        if let Some(pc) = self.s.jump.take() {
            let skipped = std::mem::take(&mut self.s.skipped);
            let c = self.cpu();
            c.regs.pc = pc;
            c.regs.mode &= !mode::DELAY;
            c.icount += skipped as u64;
            self.fresh();
            self.s.within = std::mem::take(&mut self.s.over)
        }
    }

    fn here(&self) -> u64 {
        let r = &self.look().regs;
        r.arch.code_at(r.pc)
    }

    fn ends_at(&self, at: u64) -> bool {
        self.s.exits.binary_search(&at).is_ok()
    }

    fn go(&mut self, limit: u64, mut first: bool) -> End {
        loop {
            let o = &self.look().outside;
            let middle = o.told > 0 || o.close || !o.answers.is_empty();
            if !middle {
                self.land();
                if self.s.shared.stop.load(Relaxed) {
                    return End::Asked;
                }
                if self.look().icount >= limit {
                    return if self.ends_at(self.here()) { End::Address } else { End::Count };
                }
                if self.s.changed {
                    self.tune()
                }
                if !self.s.pending.is_empty() && (first || !self.ends_at(self.here())) && self.takes(self.s.pending[0])
                {
                    let n = self.s.pending.remove(0);
                    if let Some(end) = self.sends(n) {
                        return end;
                    }
                    first = false;
                    continue;
                }
                if let Some(end) = self.arrive(first) {
                    return end;
                }
                first = false;
                if self.leaves() {
                    continue;
                }
            }
            let before = self.look().icount;
            let most = if middle || !self.s.pending.is_empty() { before + 1 } else { limit };
            let (ops, each) = (self.s.plan.ops, self.s.plan.each);
            let c = self.cpu();
            c.pass = true;
            c.outside.telling = ops || middle && c.outside.close;
            let e = if ops || c.outside.close {
                self.watched::<true>(most)
            } else if each {
                self.watched::<false>(most)
            } else {
                c.run(most)
            };
            let c = self.cpu();
            if c.icount != before {
                c.outside.answers.clear();
                (c.outside.told, c.outside.close) = (0, false)
            }
            if let Some(end) = self.happened(e) {
                return end;
            }
        }
    }

    fn watched<const OPS: bool>(&mut self, most: u64) -> Exit {
        let c = self.s.cpu;
        unsafe { (*c).run_observed(most, &mut Watcher::<OPS>(self)) }
    }

    fn arrive(&mut self, first: bool) -> Option<End> {
        let now = self.look().icount + 1;
        if self.s.turn.arrived == now {
            return None;
        }
        self.s.turn.arrived = now;
        let at = self.here();
        if !first && self.ends_at(at) {
            return Some(End::Address);
        }
        if !self.s.plan.each {
            if self.s.plan.places.contains(&at) && !self.s.turn.is_told(now) {
                self.s.turn.tell(now);
                let len = self.insn_len(at);
                self.call_all(on::CODE, at, &mut Event { len, at, ..self.event(on::CODE) });
                self.s.skipped = self.s.jump.is_some()
            }
            if self.s.jump.is_none() && self.stops_at(at) {
                self.named_insn(at)
            }
        }
        None
    }

    pub(crate) fn stops_at(&mut self, at: u64) -> bool {
        let c = self.cpu();
        !c.code.stops.is_empty() && c.stops_at(at)
    }

    /// Size in bytes and instructions of the basic block starting at an address. It ends at the
    /// latest with the page or at an address where the run ends.
    pub fn block(&mut self, at: u64) -> Option<(u32, u32)> {
        let epoch = self.look().epoch;
        if self.s.rows.0 != epoch || self.s.rows.1.len() > 50_000 {
            self.s.rows = (epoch, HashMap::new())
        }
        if let Some(r) = self.s.rows.1.get(&at) {
            return Some(*r);
        }
        let (mut len, mut count) = (0, 0);
        while let Ok(b) = self.cpu().make_block(at.wrapping_add(len as u64), usize::MAX) {
            (len, count) = (len + b.len - b.extra as u32, count + b.marks.len() as u32);
            let next = self.look().regs.arch.code_at(at.wrapping_add(len as u64));
            if b.flow != Flow::On || b.len == 0 || (at & 4095) + len as u64 >= 4096 || self.ends_at(next) {
                break;
            }
        }
        if count == 0 {
            return None;
        }
        self.s.rows.1.insert(at, (len, count));
        Some((len, count))
    }

    fn insn_len(&mut self, at: u64) -> u32 {
        let epoch = self.look().epoch;
        if self.s.lens.0 != epoch || self.s.lens.1.len() > 50_000 {
            self.s.lens = (epoch, HashMap::new())
        }
        if let Some(n) = self.s.lens.1.get(&at) {
            return *n;
        }
        let c = self.cpu();
        let n = c
            .make_block(c.regs.pc, 1)
            .map_or(0, |b| b.marks.first().map_or(0, |m| (m.len - b.extra) as u32))
            .max((at == u64::MAX) as u32);
        self.s.lens.1.insert(at, n);
        n
    }

    pub(crate) fn named_insn(&mut self, at: u64) {
        let len = self.insn_len(at);
        let mut b = [0u8; 16];
        let c = self.look();
        let n = c.peek(at, &mut b).min(len as usize);
        let pc = c.regs.pc;
        let ins = (c.regs.arch == Arch::X86).then(|| {
            iced_x86::Decoder::with_ip(c.regs.bits, &b[..n], at, pretend_core::model::decoder(c.profile.feat)).decode()
        });
        let word = u64::from_le_bytes(b[..8].try_into().unwrap());
        let e = Event { len, at, value: word, ..self.event(on::INSN) }.with(&b[..n]);
        let mine = |s: &StopAt| ins.as_ref().map_or_else(|| s.word(&b, n), |i| s.x86(i));
        if self.call_first(on::INSN, at, e, |h| h.stop.as_ref().is_some_and(mine)).is_some() && self.s.jump.is_none() {
            self.cpu().icount += 1;
            self.s.jump = Some(pc.wrapping_add(len as u64));
            self.s.over = true
        }
    }

    fn tune(&mut self) {
        let s = &mut *self.s;
        s.changed = false;
        s.tuned.clone_from(&s.exits);
        s.rows.1.clear();
        s.lens.1.clear();
        self.sort_out();
        let hooks = &self.s.hooks;
        let of = |k: u32| &hooks[k.trailing_zeros() as usize];
        let code = of(on::CODE);
        let single = code.len() <= 64 && code.iter().all(|h| h.from == h.to);
        let mut ranges = vec![];
        let mut wide = !of(on::COMPARE).is_empty() || self.s.plan.busy;
        for h in [on::READ, on::WRITE, on::LOADED].into_iter().flat_map(of) {
            wide |= h.to.wrapping_sub(h.from) >= hooks::NARROW || h.from > h.to;
            ranges.push((h.from, h.to))
        }
        wide |= ranges.len() > 16;
        let ops = wide;
        let each = ops || !of(on::BLOCK).is_empty() || !of(on::EDGE).is_empty() || !single;
        let places: HashSet<u64> = if each { HashSet::new() } else { code.iter().map(|h| h.from).collect() };
        let mut stops: Vec<StopAt> = of(on::INSN).iter().filter_map(|h| h.stop).collect();
        stops.sort_by_key(|s| format!("{s:?}"));
        stops.dedup();
        let breaks = self.s.exits.iter().chain(&places).copied().collect();
        if ops {
            ranges.clear()
        }
        (self.s.plan.ops, self.s.plan.each, self.s.plan.places) = (ops, each, places);
        let c = self.cpu();
        c.keep_all(each);
        c.code.set_breaks(breaks);
        c.code.set_stops(stops);
        c.look_at(ranges);
    }

    pub(crate) fn sort_out(&mut self) {
        let mut gone: Vec<Rc<Hook>> = vec![];
        for v in self.s.hooks.iter_mut().filter(|v| v.iter().any(|h| h.gone.get())) {
            gone.extend(v.extract_if(.., |h| h.gone.get()))
        }
    }

    fn event(&self, kind: u32) -> Event {
        Event { kind, len: 0, pc: self.pc(), at: 0, value: 0, more: 0, data: std::ptr::null(), size: 0 }
    }

    fn happened(&mut self, e: Exit) -> Option<End> {
        let x86 = self.look().regs.arch == Arch::X86;
        match e {
            Exit::Limit | Exit::Break | Exit::Watch { .. } | Exit::Door => None,
            Exit::Asked => {
                self.look().ask.store(false, Relaxed);
                if self.s.shared.time.swap(false, Relaxed) {
                    self.land();
                    return Some(End::Time);
                }
                None
            }
            Exit::Halt => Some(End::Halt),
            Exit::Syscall | Exit::Sysenter => {
                let (enter, from) = (e == Exit::Sysenter, self.look().sys_old);
                let ev =
                    Event { pc: from[0], at: enter as u64, value: from[1], more: from[2], ..self.event(on::SYSCALL) };
                if self.call_first(on::SYSCALL, from[0], ev, |_| true).is_some() {
                    return None;
                }
                let (deliver, c) = (self.s.deliver, self.cpu());
                if x86 && !(deliver || !enter && c.regs.sys[x86sys::at::LSTAR] != 0 && c.regs.bits == 64) {
                    return Some(End::Syscall);
                }
                if !x86 {
                    return self.handled(What::Call, from[0]).unwrap_or(Some(End::Syscall));
                }
                let done = if enter { x86sys::enter_sysenter(c) } else { x86sys::enter_syscall(c) };
                let Err(f) = done else {
                    self.fresh();
                    return None;
                };
                c.regs.pc = from[0];
                if !enter {
                    (c.regs.r[1], c.regs.r[11]) = (from[1], from[2])
                }
                self.enter(|c| x86sys::raise(c, f))
            }
            Exit::Int(n) => {
                let from = self.look().sys_old[0];
                let ev = Event { at: n as u64, pc: from, ..self.event(on::INTERRUPT) };
                if self.call_first(on::INTERRUPT, from, ev, |_| true).is_some() {
                    return None;
                }
                if !(self.s.deliver && x86) {
                    let end = Some(End::Interrupt { number: n as u32, code: 0 });
                    return self.handled(What::Break, from).unwrap_or(end);
                }
                let next = self.look().regs.pc;
                self.enter(|c| {
                    c.regs.pc = next;
                    x86sys::interrupt(c, n, from)
                })
            }
            Exit::Step => {
                let ev = Event { at: 1, ..self.event(on::INTERRUPT) };
                if self.call_first(on::INTERRUPT, ev.pc, ev, |_| true).is_some() {
                    return None;
                }
                if !self.s.deliver {
                    return Some(End::Interrupt { number: 1, code: 0 });
                }
                self.enter(x86sys::step)
            }
            Exit::Unknown => {
                let at = self.pc();
                let ev = Event { value: 1, at, ..self.event(on::INVALID) };
                self.helps(Fault::Invalid, |m| m.call_first(on::INVALID, at, ev, |_| true).is_some(), End::Unknown)
            }
            Exit::Fault(Fault::Outside(w)) => self.wish(w),
            Exit::Fault(f) => self.fault(f),
        }
    }

    fn enter(&mut self, f: impl Fn(&mut Cpu) -> Result<(), Fault>) -> Option<End> {
        self.fresh();
        let r = loop {
            let (ops, c) = (self.s.plan.ops, self.cpu());
            c.outside.telling = ops || c.outside.close;
            c.restart();
            match f(c) {
                Err(Fault::Outside(w)) => {
                    if let Some(end) = self.wish(w) {
                        self.fresh();
                        return Some(end);
                    }
                }
                r => break r,
            }
        };
        self.fresh();
        match r {
            Ok(()) => None,
            Err(Fault::Trap(x86sys::SHUTDOWN)) => Some(End::Shutdown),
            Err(Fault::Page { at, access, why }) => Some(End::Memory { at, len: 1, access, why }),
            Err(_) if self.look().regs.arch != Arch::X86 => Some(End::Invalid),
            Err(f) => {
                let (number, code) = x86sys::vector(self.look(), f)
                    .map_or((x86sys::SHUTDOWN, 0), |v| (v.0 as u32, v.1.unwrap_or(0) as u32));
                Some(End::Interrupt { number, code })
            }
        }
    }

    fn fresh(&mut self) {
        let c = self.cpu();
        c.outside.answers.clear();
        (c.outside.told, c.outside.close, c.outside.telling) = (0, false, false);
        c.restart();
        self.s.within = false;
        self.s.turn = Turn::default()
    }

    #[inline]
    pub(crate) fn leaves(&self) -> bool {
        let s = &*self.s;
        s.jump.is_some() || s.changed || !s.pending.is_empty() || s.shared.stop.load(Relaxed)
    }

    /// Asks a hook about a fault and runs the instruction again. The same fault in the same state
    /// means that the hook did not resolve it.
    fn helps(&mut self, f: Fault, ask: impl FnOnce(&mut Machine) -> bool, end: End) -> Option<End> {
        let state = |m: &Machine| {
            use std::hash::Hasher;
            let (c, mut h) = (m.look(), std::collections::hash_map::DefaultHasher::new());
            c.regs.r.iter().chain([&c.regs.pc, &c.epoch]).for_each(|v| h.write_u64(*v));
            h.finish()
        };
        let now = Some((self.look().icount, f, state(self)));
        if self.s.helped == now {
            return Some(end);
        }
        if !ask(self) {
            return Some(end);
        }
        self.s.helped = now;
        if std::mem::take(&mut self.s.missed) {
            let o = &mut self.cpu().outside;
            o.told = o.told.saturating_sub(1)
        }
        self.s.skipped = self.s.jump.is_some();
        self.s.shared.stop.load(Relaxed).then_some(End::Asked)
    }

    fn takes(&mut self, number: u32) -> bool {
        match self.look().regs.arch {
            Arch::X86 => self.look().regs.fx & 0x200 != 0,
            _ => handler::listens(&self.look().regs, number) && handler::ready(self.cpu(), What::Line(number)),
        }
    }

    fn sends(&mut self, number: u32) -> Option<End> {
        self.enter(|c| match c.regs.arch {
            Arch::X86 => x86sys::deliver(c, number as u8, None, false),
            _ => handler::enter(c, What::Line(number), c.regs.pc),
        })
    }

    fn handled(&mut self, what: What, from: u64) -> Option<Option<End>> {
        (self.s.deliver && handler::ready(self.cpu(), what)).then(|| self.enter(|c| handler::enter(c, what, from)))
    }

    fn fault(&mut self, f: Fault) -> Option<End> {
        let x86 = self.look().regs.arch == Arch::X86;
        let from = self.pc();
        if let Fault::Page { at, access, why } = f {
            if access == Access::Run && arm::is_back(&self.look().regs, at) {
                return self.enter(arm::back_m);
            }
            let tables = matches!(why, Y::Missing | Y::Refused);
            if self.s.deliver && x86 && (tables || why == Y::NonCanonical) {
                return self.enter(|c| x86sys::raise(c, f));
            }
            if tables && !x86 {
                pretend_core::arch::tables::noted(self.cpu(), at, access);
                if let Some(end) = self.handled(What::Fault(f), from) {
                    return end;
                }
            }
            if tables
                && self.look().outside.table.is_none()
                && !self.s.hooks[on::INTERRUPT.trailing_zeros() as usize].is_empty()
            {
                if x86 {
                    self.cpu().regs.sys[x86sys::at::CR2] = at
                }
                let (number, code) = if x86 {
                    (14, x86sys::vector(self.look(), f).and_then(|v| v.1).unwrap_or(0) as u64)
                } else {
                    (number::PAGE, access as u64)
                };
                let len = if x86 { 1 } else { handler::reason(self.look(), at, access, 0) as u32 };
                let ev = Event { at: number as u64, value: code, more: at, len, ..self.event(on::INTERRUPT) };
                match self.helps(f, |m| m.call_first(on::INTERRUPT, ev.pc, ev, |_| true).is_some(), End::Halt) {
                    Some(End::Halt) => {}
                    end => return end,
                }
            }
            let base =
                if matches!(why, Y::Unmapped | Y::Missing | Y::NonCanonical) { on::NO_READ } else { on::NOT_READ };
            let kind = base << access as u32;
            let (at, len, value, more, bytes) =
                if access == Access::Run { (at, 1, 0, 0, vec![]) } else { self.closer(at, access) };
            let end = End::Memory { at, len, access, why };
            let mut ev = Event { at, len, value, more, ..self.event(kind) };
            if bytes.len() == len as usize {
                ev = ev.with(&bytes)
            }
            return self.helps(f, |m| m.call_first(kind, at, ev, |_| true).is_some(), end);
        }
        let some = |m: &Machine, kind: u32| !m.s.hooks[kind.trailing_zeros() as usize].is_empty();
        if f == Fault::Invalid && some(self, on::INVALID) {
            let at = self.pc();
            let ev = Event { at, ..self.event(on::INVALID) };
            return self.helps(f, |m| m.call_first(on::INVALID, at, ev, |_| true).is_some(), End::Invalid);
        }
        let (number, code) = match f {
            _ if x86 => {
                x86sys::vector(self.look(), f).map_or((x86sys::SHUTDOWN, 0), |v| (v.0 as u32, v.1.unwrap_or(0) as u32))
            }
            Fault::Trap(n) => (n, 0),
            Fault::Invalid => return self.handled(What::Fault(f), from).unwrap_or(Some(End::Invalid)),
            Fault::Protection => (number::PROTECTION, 0),
            Fault::Divide => (number::DIVIDE, 0),
            Fault::Overflow => (number::OVERFLOW, 0),
            Fault::Align => (number::ALIGN, 0),
            _ => (number::FLOAT, 0),
        };
        let mut ev = Event { at: number as u64, value: code as u64, ..self.event(on::INTERRUPT) };
        let mut end = End::Interrupt { number, code };
        if f == Fault::Align && !x86 {
            let o = self.cpu().odd_access();
            (ev.value, ev.len, ev.more) = (o.at, o.len, o.access as u64);
            end = End::Align { at: o.at, len: o.len, access: o.access }
        }
        if f != Fault::Invalid || self.s.deliver {
            if some(self, on::INTERRUPT) || !self.s.deliver {
                return self.helps(f, |m| m.call_first(on::INTERRUPT, ev.pc, ev, |_| true).is_some(), end);
            }
            if x86 {
                return self.enter(|c| x86sys::raise(c, f));
            }
            if let Some(end) = self.handled(What::Fault(f), from) {
                return end;
            }
        }
        Some(if f == Fault::Invalid { End::Invalid } else { end })
    }

    fn closer(&mut self, at: u64, access: Access) -> (u64, u32, u64, u64, Vec<u8>) {
        let c = self.cpu();
        let old = (c.outside.told, c.outside.close, c.outside.telling, c.icount);
        let mut w = hooks::Last { write: access == Access::Write, last: None, part: 0, both: false, bytes: vec![] };
        (c.outside.told, c.outside.telling, c.outside.close) = (0, true, true);
        loop {
            c.pass = true;
            match c.run_observed(old.3 + 1, &mut w) {
                Exit::Fault(Fault::Outside(Wish::Tell { at, len, write, value })) => {
                    if write == w.write {
                        let part = std::mem::take(&mut c.outside.part) as u32;
                        (w.last, w.part) = (Some((at, len, value)), if part == 0 { len } else { part });
                        w.bytes = c.outside.bytes.clone()
                    }
                    c.outside.told += 1
                }
                _ => break,
            }
        }
        (c.outside.told, c.outside.close, c.outside.telling) = (old.0, old.1, old.2);
        match w.last {
            Some((from, len, v)) if at.wrapping_sub(from) < len as u64 && c.icount == old.3 => {
                if w.part == len {
                    return (from, len, self.value(v, len), w.both as u64, w.bytes);
                }
                let i = at.wrapping_sub(from) as usize / w.part as usize * w.part as usize;
                let bytes = w.bytes.get(i..i + w.part as usize).unwrap_or(&[]).to_vec();
                let value = if bytes.is_empty() { 0 } else { self.first(&bytes, w.part) };
                (from.wrapping_add(i as u64), w.part, value, w.both as u64, bytes)
            }
            _ => (at, 1, 0, 0, vec![]),
        }
    }

    pub(crate) fn value(&self, v: u64, len: u32) -> u64 {
        if self.look().regs.big() {
            v.swap_bytes() >> (64 - 8 * len.clamp(1, 8))
        } else {
            v
        }
    }

    fn wish(&mut self, w: Wish) -> Option<End> {
        match w {
            Wish::Msr { .. } | Wish::Space { .. } => Some(End::Halt),
            Wish::Read { at, len } | Wish::Write { at, len, .. } => {
                let value = if let Wish::Write { value, .. } = w { Some(value) } else { None };
                let (access, need) = if value.is_some() { (Access::Write, W) } else { (Access::Read, R) };
                let real = self.look().asked_at(at);
                let (mut parts, mut done) = (vec![], 0);
                while done < len {
                    let (a, m) = (real.wrapping_add(done as u64), &self.look().mem);
                    let (n, device) = match (m.cuts_of(a), m.cut_at(a)) {
                        (None, _) => (len - done, m.device(a).unwrap_or(0)),
                        (_, Some(p)) if p.prot & need != 0 => {
                            ((p.to as u64 - a % PAGE).min((len - done) as u64) as u8, p.device)
                        }
                        (_, p) => {
                            let why = if p.is_some() { Y::Denied } else { Y::Unmapped };
                            return self.fault(Fault::Page { at: at.wrapping_add(done as u64), access, why });
                        }
                    };
                    parts.push((a, done, n, device));
                    done += n
                }
                let mut v = 0u64;
                for (a, done, n, device) in parts {
                    let (n, all) = (n as u32, if n < 8 { (1u64 << (8 * n)) - 1 } else { !0 });
                    let part = value.map(|v| v >> (8 * done) & all);
                    let got = match (self.s.devices.get((device as usize).wrapping_sub(1)).cloned(), part) {
                        (Some((from, d)), Some(x)) => {
                            let x = self.value(x, n);
                            if let Some(f) = &d.write {
                                self.call(|m| f(m, a - from, n, x))
                            }
                            0
                        }
                        (Some((from, d)), None) => d.read.as_ref().map_or(0, |f| {
                            let x = self.call(|m| f(m, a - from, n)) & all;
                            self.value(x, n)
                        }),
                        (None, Some(x)) => {
                            let at = at.wrapping_add(done as u64);
                            self.cpu().poke(at, &x.to_le_bytes()[..n as usize]);
                            0
                        }
                        (None, None) => {
                            let mut b = [0; 8];
                            self.look().mem.peek(a, &mut b[..n as usize]);
                            u64::from_le_bytes(b)
                        }
                    };
                    v |= got << (8 * done)
                }
                self.cpu().outside.answers.push(v);
                None
            }
            Wish::In { port, len } | Wish::Out { port, len, .. } => {
                let write = matches!(w, Wish::Out { .. });
                let value = if let Wish::Out { value, .. } = w { value as u64 } else { 0 };
                let kind = if write { on::PORT_OUT } else { on::PORT_IN };
                let ev = Event { at: port as u64, len: len as u32, value, ..self.event(kind) };
                match self.call_first(kind, ev.pc, ev, |_| true) {
                    Some(v) => {
                        self.cpu().outside.answers.push(v.value);
                        None
                    }
                    None => Some(End::Port { port, len, write }),
                }
            }
            Wish::Page { at, access } => {
                let ev = Event { at, value: at, more: 7, len: access as u32, ..self.event(on::PAGE) };
                match self.call_first(on::PAGE, at, ev, |_| true) {
                    Some(v) => {
                        if let Some(t) = &mut self.cpu().outside.table {
                            t.insert(at >> 12, (v.value >> 12, v.more as u8 & 7));
                        }
                        None
                    }
                    None => Some(End::Memory { at, len: 1, access, why: Y::Missing }),
                }
            }
            Wish::Look => {
                let c = self.cpu();
                c.outside.close = true;
                let (now, s) = (c.icount, &mut *self.s);
                s.plan.looks += 1;
                if s.plan.looks == 512 {
                    if now - s.plan.since < 512 * 64 {
                        (s.plan.busy, s.changed) = (true, true)
                    }
                    (s.plan.looks, s.plan.since) = (0, now)
                }
                None
            }
            Wish::Tell { at, len, write, value } => {
                self.cpu().outside.told += 1;
                self.s.missed = !self.used(at, len, write, value);
                None
            }
        }
    }

    #[inline]
    pub(crate) fn call<T>(&mut self, f: impl FnOnce(&mut Machine) -> T) -> T {
        let at = self.s.0;
        let r = f(self);
        if self.s.0 != at {
            swapped()
        }
        r
    }

    /// Raises an external interrupt and returns whether the processor accepts it now. The program
    /// needs a handler for it. Called from a hook, it is delivered before the next instruction.
    ///
    /// `number` is the x86 vector, the Cortex-M exception, the RISC-V cause, the MIPS line, 0 IRQ, 1
    /// FIQ on other ARM, 0 external, 1 decrementer, 2 critical on PowerPC, the level on 68k and
    /// SPARC, or the external interruption code on s390x.
    pub fn interrupt(&mut self, number: u32) -> Result<bool, Bad> {
        match self.look().regs.arch {
            Arch::X86 if number > 255 => return bad(format!("interrupt {number} is out of range, the maximum is 255")),
            Arch::X86 => {}
            Arch::Tricore => return bad("external interrupts are not supported on TriCore"),
            _ if !self.s.deliver => return bad("enable delivery to the own handlers of the program first (deliver)"),
            _ => {}
        }
        if !self.takes(number) {
            return Ok(false);
        }
        if self.s.depth > 0 {
            self.s.pending.push(number);
            return Ok(true);
        }
        let level = Level::new(self, vec![]);
        self.tune();
        let end = self.sends(number);
        level.done();
        self.land();
        match end {
            None => Ok(true),
            Some(end) => bad(format!("interrupt {number} cannot be delivered: {end:?}")),
        }
    }
}

/// Ends a run after a timeout. One thread serves all machines of the process, since starting one per
/// run would cost more than most runs.
struct Clock((Instant, u64));

#[derive(Default)]
struct Times {
    next: u64,
    wakes: Option<Instant>,
    waiting: BTreeMap<(Instant, u64), (Arc<Shared>, Arc<AtomicBool>)>,
}

fn times() -> &'static (Mutex<Times>, Condvar) {
    static TIMES: OnceLock<(Mutex<Times>, Condvar)> = OnceLock::new();
    static THREAD: OnceLock<()> = OnceLock::new();
    let t = TIMES.get_or_init(Default::default);
    THREAD.get_or_init(|| {
        std::thread::spawn(move || {
            let mut l = lock(&t.0);
            loop {
                let now = Instant::now();
                while let Some(e) = l.waiting.first_entry().filter(|e| e.key().0 <= now) {
                    let (s, ask) = e.remove();
                    s.time.store(true, Relaxed);
                    ask.store(true, Relaxed)
                }
                l.wakes = l.waiting.keys().next().map(|k| k.0);
                l = match l.wakes {
                    Some(at) => t.1.wait_timeout(l, at - now).unwrap_or_else(|e| e.into_inner()).0,
                    None => t.1.wait(l).unwrap_or_else(|e| e.into_inner()),
                }
            }
        });
    });
    t
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Clock {
    fn start(t: Duration, s: Arc<Shared>, ask: Arc<AtomicBool>) -> Clock {
        let (m, bell) = times();
        let mut l = lock(m);
        l.next += 1;
        let now = Instant::now();
        let key = (now.checked_add(t).unwrap_or(now + Duration::from_secs(1 << 30)), l.next);
        l.waiting.insert(key, (s, ask));
        if l.wakes.is_none_or(|w| w > key.0) {
            l.wakes = Some(key.0);
            bell.notify_one()
        }
        Clock(key)
    }
}

impl Drop for Clock {
    fn drop(&mut self) {
        lock(&times().0).waiting.remove(&self.0);
    }
}

const _: () = assert!(<Watcher<'_, true> as Observer>::OPS && !<Watcher<'_, false> as Observer>::OPS);
