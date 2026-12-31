//! Runs one call of a function in copies of the machine: the original code, a function in static
//! single assignment form, and new machine code. The functions that it calls really run in all of
//! them, so everything that can be compared comes from the same surroundings.

use super::abi::kept;
use super::check::has_undefined;
use super::guess::{guess, Guess};
use super::results::After;
use super::scene::{within, Scene};
use super::seen::{thread_of, word_at};
use super::uses::{replaces, Use, Uses};
use super::world::slot_of_stub;
use crate::brake::Brake;
use iced_x86::{
    Decoder, DecoderOptions, Encoder, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register,
    UsedRegister,
};
use pretend_core::code::Block;
use pretend_core::cpu::{mask, reg, Seen, DF, V};
use pretend_core::interp::Observer;
use pretend_core::ir::{Flow, Term};
use pretend_core::mem::{Back, Key, Mem, Region, GUARD, PAGE, R, RESERVED, SHARED_KEY, W, X};
use pretend_core::{Cpu, Regs};
use pretend_emit::{Emitted, Kind, Target};
use pretend_os::event::{Log, What};
use pretend_os::machine::{Stop, Watcher};
use pretend_os::{Machine, Os, Snap};
use pretend_recover::Area;
use pretend_ssa::eval::{self, bytes, from_bytes, word, Left, Outside};
use pretend_ssa::{Bb, Call, End, Func, Native, Op, Place, RegSet, Space, Spot, To, Ty};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

pub use pretend_ssa::eval::W as Wide;

const STACK: u64 = 0x2_0000;
/// Instructions of other threads count too.
const MOST_LATER: u64 = 20_000;
/// Jumps in a row from one function to the next.
const MOST_JUMPS: usize = 4;
/// Calls whose arguments are remembered. What follows is only counted.
const MOST_EVENTS: usize = 20_000;
/// Words above the return address that are remembered for a call.
const MOST_WORDS: usize = 24;
/// Calls from one place that are followed to see what they use: in one run, in all calls of the run and with
/// random ones too, and instructions of each.
const MOST_FOLLOWED: usize = 2;
const MOST_IN_ALL: usize = 8;
const MOST_WITH_RANDOM: usize = 16;
const MOST_STEPS: usize = 4000;
/// Words after the home area that new code passes on with a call that does not name them.
const MOST_PASSED: usize = 16;
/// How far down the stack of a called function is with [`Stage::other_stack`]. Its words have room there.
const ANOTHER: u64 = 0x100;
/// How far down the stack is for another run of the original. The two lowest bytes of an address change.
const FURTHER_DOWN: u64 = 0x1110;
/// Pairs of addresses in calls that are remembered for one run of values.
const MOST_FRAMES: usize = 4096;
/// Units of hidden memory that one run is followed or compared in.
const MOST_HIDDEN: usize = 1 << 20;
/// Bits of `mxcsr` that only tell what happened. Everything else is a mode that callers rely on.
const HAPPENED: u32 = 0x3f;
/// The flags for interrupts and for the check of alignment, which a driver can change for its caller.
const KERNEL_FLAGS: u64 = 0x200 | 0x4_0000;
/// The flags that `pushf` and `popf` of the kernel save beside the results of operations.
const SYSTEM_FLAGS: u64 = 0x24_7200;
/// Calls with which the system goes on after an exception. New code has the handler in itself and does not make them.
const GOES_ON: [&str; 4] = ["NtContinue", "NtContinueEx", "rt_sigreturn", "sigreturn"];
/// Instructions of a call that can be followed for leftovers on the stack.
const MOST_TOLD: u64 = 4_000_000;
/// Instructions after a fault in a random call. What the system does then can take very long, such as the
/// report about the error.
const AFTER_A_FAULT: u64 = 50_000;
/// Instructions after the end of a function that show which results its caller uses.
const MOST_AFTERWARDS: usize = 2000;
/// The reason why calls that crash in the original are not compared.
pub const CRASHES: &str = "the original crashes";
const LEFT: &str = "an exception or a long jump goes past it";
pub const LONG: &str = "the original did not come back in time";
/// Instructions of a call that the run made.
const LIMIT: u64 = 400_000_000;
const MOST_OPERATIONS: u64 = 40_000_000;
/// A version that needs much more than the original does not come to an end.
const FEW_OPERATIONS: u64 = 1_000_000;
const MOST_DIFFERENT: u64 = 0x4000;
/// Pages that a call can use. One with a wild length would otherwise fill all memory before that shows.
pub const MOST_USED: u64 = MOST_DIFFERENT + 0x400;
pub const BIG: &str = "the call changes too much memory";
/// Time and counters of the system are written here by the system itself.
const SYSTEM_DATA: std::ops::Range<u64> = 0x7ffe_0000..0x7fff_0000;
/// The same memory as drivers see it.
const KERNEL_DATA: std::ops::Range<u64> = 0xffff_f780_0000_0000..0xffff_f780_0001_0000;

/// A place to begin with: the machine at the entry of a function.
#[derive(Clone)]
pub struct Start {
    pub snap: Arc<Snap>,
    pub what: String,
    pub random: bool,
}

/// A call to another function.
#[derive(Clone)]
pub struct Event {
    pub to: u64,
    regs: Box<Regs>,
    stack: Vec<u64>,
    icount: u64,
    clock: u64,
    /// Bytes of arguments that it removed, once it came back.
    removed: Option<u64>,
    /// What the called function uses of the registers and the stack at its start, and whether nothing more
    /// can follow.
    uses: BTreeMap<Spot, Use>,
    maybe: BTreeSet<Spot>,
    /// What it may still use where it was no longer followed.
    open: BTreeSet<Spot>,
    seen: bool,
    /// Where it comes back.
    back: u64,
}

#[derive(Clone, PartialEq, Debug)]
pub enum How {
    Back,
    /// The program ended, or the function came to a point where nothing goes on.
    Stopped,
    Long,
    Failed(String),
    /// The last call never came back, the program went on in a function further up.
    Left,
    /// The recovered code ends at a jump that is not known.
    Open(u64),
}

pub struct Outcome {
    pub how: How,
    pub events: Vec<Event>,
    pub count: usize,
    pub rets: Vec<Wide>,
    pub regs: Regs,
    pub mem: Mem,
    dirty: BTreeSet<u64>,
    /// Pages of shared memory that were changed and are not mapped any more.
    unmapped: BTreeSet<Key>,
    printed: Vec<u8>,
    log: Log,
    /// The stack pointer at the start of each call, for a run of values.
    depths: Vec<u64>,
    /// The bytes below the stack pointer were others.
    other_stack: bool,
    pub steps: u64,
    /// The code with which the program ended.
    end: Option<i64>,
    /// The first call that was not the same, for recovered code.
    pub other: Option<String>,
    /// The exceptions during the call that never came back.
    raised: Vec<String>,
    /// The function raised an exception itself, outside of a call.
    fell: bool,
    /// The calls that the system made on its own for such an exception, by their numbers in the log. New code has the
    /// handler in itself, so nothing looks for one.
    aside: Vec<u64>,
}

/// An argument that is an address in the frame in both runs, but not the same one.
struct Framed {
    call: usize,
    to: u64,
    at: Spot,
    ty: Ty,
    was: Wide,
    now: Wide,
    /// The call names it, so its place in the frame is known.
    named: bool,
}

impl Framed {
    fn text(&self) -> String {
        let (now, was) = (shown(&self.now, self.ty), shown(&self.was, self.ty));
        format!("call {} to {:#x} gets {} = {now} instead of {was}", self.call + 1, self.to, self.at)
    }
}

pub struct Stage<'a> {
    s: &'a Scene,
    m: Machine,
    base: Snap,
    pub at: u64,
    sp: u64,
    low: u64,
    /// The lowest address that can belong to the frame of the function or of one that it calls. Memory of
    /// something else is below it.
    floor: u64,
    back: u64,
    /// The process and the thread of the function.
    who: (u32, u32),
    /// The original with its stack further down, as it is and with other values in registers that no call names,
    /// once they were needed. There is no value if such a run went another way.
    moved: [Option<Option<Arc<Outcome>>>; 2],
    framed: Vec<Framed>,
    depths: Vec<u64>,
    /// Bytes of hidden memory that the last run of values wrote by itself, one bit for each, by units of 8.
    wrote: BTreeMap<u64, u8>,
    /// What the caller reads of registers behind the results that conventions know: the size, and the first
    /// instruction that does.
    later: BTreeMap<Spot, (usize, u64)>,
    /// A page to return to and one for single instructions.
    aid: u64,
    /// The new code. Behind it is a page with addresses of functions.
    room: (u64, u64),
    thunks: BTreeMap<u64, u64>,
    /// The stack of the 64-bit code that carries out system calls for a 32-bit Windows program. It
    /// keeps flags and registers that mean nothing to the program.
    inner: (u64, u64),
    pub limit: u64,
    /// The code that the recovery followed, sorted. A function in it is no call of the new code.
    pub followed: &'a [u64],
    /// Why the last run of values may differ from the original without a fault of the new code.
    pub missing: Option<String>,
    /// The first argument that a called function uses and that recovered code did not give it.
    pub unnamed: Option<String>,
    pub places: Places,
    /// Places of calls where an argument may be missing, because the called function ran too long to tell.
    pub cut: BTreeSet<u64>,
    /// An argument on the stack was right, but the call did not name it.
    pub lucky: bool,
    /// The last call raised an exception where the original ended the program, because the function further
    /// up that takes it is missing or is not found through the new code.
    pub alone: bool,
    /// The arguments are random, so most calls crash.
    pub random: bool,
    /// New code, or a run of values with each function that it calls, finds other bytes below the stack pointer
    /// than the original did.
    pub other_stack: bool,
    /// Bytes in memory that are not compared.
    pub unset: BTreeSet<u64>,
    /// Blocks that the last run of values entered.
    pub reached: BTreeSet<Bb>,
    /// Units of data that ordinary code of the program names. They count in hidden memory as well.
    pub named: Option<&'a BTreeSet<u64>>,
    /// The recovery found every part of the stack at a constant place, see [`is_fixed`].
    pub exact: bool,
}

/// Whether a function takes no memory from the stack whose place is only known when it runs.
pub fn is_fixed(f: &Func) -> bool {
    let mut fixed = true;
    super::each(f, |v| fixed &= f.op(v) != Op::Alloc);
    fixed
}

pub fn cut(w: &Wide, ty: Ty) -> Wide {
    let n = ty.bytes() as usize;
    let mut r = from_bytes(&bytes(w)[..n]);
    if ty == Ty::I1 {
        r[0] &= 1
    }
    r
}

fn segment(r: &Regs, s: Space) -> u64 {
    match s {
        Space::Flat => 0,
        Space::Fs => r.r[reg::FSB as usize],
        Space::Gs => r.r[reg::GSB as usize],
    }
}

/// The stack for 64-bit code in the thread of a 32-bit Windows program.
fn inner_stack(m: &Machine) -> (u64, u64) {
    let read = |at: u64| {
        let mut b = [0; 8];
        (m.cpu.mem.peek(at, &mut b) == 8).then(|| u64::from_le_bytes(b)).unwrap_or(0)
    };
    let block = segment(&m.cpu.regs, Space::Gs);
    if block == 0 || read(block + 0x30) != block {
        return (0, 0);
    }
    // the saved registers of the 32-bit code follow the stack
    let top = read(block + 8);
    let first = top.next_multiple_of(PAGE);
    let is_other = |p: &u64| m.cpu.mem.prot(*p).is_none_or(|b| b & W == 0);
    let end = (0..16).map(|n| first + n * PAGE).find(is_other).unwrap_or(first);
    (read(block + 0x1478), end)
}

/// All library functions that a function reaches without a slot in its program.
fn without_slot(s: &Scene, f: &Func) -> BTreeSet<u64> {
    let mut out: BTreeSet<u64> = BTreeSet::new();
    let mut add = |a: u64| {
        if s.area(a) == Area::Library && !s.is_slot(a) {
            out.insert(a);
        }
    };
    f.calls.iter().for_each(|c| match c.to {
        To::Import(a) | To::Code(a) => add(a),
        To::Value => {}
    });
    f.insts.iter().for_each(|i| match i.op {
        Op::Image(a) => add(a),
        Op::Con(a) if s.leads_out(a) => add(a),
        _ => {}
    });
    out
}

/// Places of calls and how many calls of each were followed.
pub type Places = BTreeMap<u64, usize>;

/// Follows values step by step.
struct Steps<'a> {
    s: &'a Scene,
    thread: u64,
    uses: Uses,
    /// The return address and stack pointer of the call that is followed, and the stack pointer of its caller
    /// at the entry. Above it, the call was left.
    call: Option<(u64, u64, u64)>,
    /// For a number that may be on the x87 stack after a call.
    number: Option<After>,
    upper: Option<Upper>,
}

/// Finds out whether the caller reads what no convention gives back: the parts of vector registers behind the
/// first 16 bytes, whole ones from number 16 on, and mask registers.
struct Upper {
    open: BTreeSet<Spot>,
    found: BTreeMap<Spot, (usize, u64)>,
    left: usize,
    info: InstructionInfoFactory,
}

impl Upper {
    /// Only what is there after the call can be missed.
    fn new(r: &Regs, bits: u32) -> Upper {
        let is_used = |n: &u8| vector(r, *n)[if *n < 16 { 2 } else { 0 }..].iter().any(|w| *w != 0);
        let vectors = (0..if bits == 64 { 32 } else { 8 }).filter(is_used).map(Spot::Vec);
        let masks = (0..8).filter(|n: &u8| r.r[reg::K0 as usize + *n as usize] != 0).map(Spot::Mask);
        let open = vectors.chain(masks).collect();
        Upper { open, found: BTreeMap::new(), left: MOST_AFTERWARDS, info: InstructionInfoFactory::new() }
    }

    /// Takes the next instruction before it runs. Returns whether the one after it matters as well.
    fn step(&mut self, c: &Cpu, at: u64) -> bool {
        if self.open.is_empty() || self.left == 0 {
            return false;
        }
        self.left -= 1;
        let mut b = [0; 15];
        let n = c.peek(at, &mut b);
        let i = Decoder::with_ip(c.regs.bits, &b[..n], at, DecoderOptions::NONE).decode();
        use Mnemonic::*;
        match i.mnemonic() {
            Vzeroupper | Vzeroall => {
                self.open.retain(|s| !matches!(s, Spot::Vec(0..16)));
                return !self.open.is_empty();
            }
            // saving everything uses nothing
            Xsave | Xsave64 | Xsavec | Xsavec64 | Xsaveopt | Xsaveopt64 | Xsaves | Xsaves64 => return true,
            _ => {}
        }
        let (all, old) = (!ignores_upper(&i), if i.is_vsib() { i.op0_register() } else { Register::None });
        let new = Some(i.op0_register().full_register()).filter(|_| replaces(c, &i));
        let used = self.info.info(&i).used_registers();
        let is_new = |u: &UsedRegister| new == Some(u.register().full_register());
        let reads = |u: &&UsedRegister| {
            all && u.register() != old && !is_new(u) && !matches!(u.access(), OpAccess::Write | OpAccess::CondWrite)
        };
        let of = |r: Register| match r {
            _ if r.is_vector_register() && (!r.is_xmm() || r.number() > 15) => Some(Spot::Vec(r.number() as u8)),
            _ if r.is_k() => Some(Spot::Mask(r.number() as u8)),
            _ => None,
        };
        for u in used.iter().filter(reads) {
            if let Some(s) = of(u.register()).filter(|s| self.open.remove(s)) {
                self.found.insert(s, (u.register().size(), at));
            }
        }
        for u in used.iter().filter(|u| u.access() == OpAccess::Write || is_new(u)) {
            if let Some(s) = of(u.register()) {
                self.open.remove(&s);
            }
        }
        !self.open.is_empty()
    }
}

/// Whether an instruction names a whole register but does not need its upper part. Compilers get constants from
/// an operation of a register with itself, put a new upper part above a result, and save registers.
fn ignores_upper(i: &Instruction) -> bool {
    use Mnemonic::*;
    match i.mnemonic() {
        Vpcmpeqb | Vpcmpeqw | Vpcmpeqd | Vpcmpeqq | Kxorb | Kxorw | Kxord | Kxorq | Kxnorb | Kxnorw | Kxnord
        | Kxnorq => i.op_kind(2) == OpKind::Register && i.op1_register() == i.op2_register() && !i.has_op_mask(),
        Vpternlogd | Vpternlogq => matches!(i.immediate8(), 0 | 0xff) && !i.has_op_mask(),
        Vinsertf128 | Vinserti128 => i.immediate8() & 1 != 0,
        Vmovaps | Vmovapd | Vmovups | Vmovupd | Vmovdqa | Vmovdqu | Vmovdqa64 | Vmovdqu64 | Kmovw | Kmovq => {
            i.op0_kind() == OpKind::Memory && i.memory_base().full_register() == Register::RSP
        }
        _ => false,
    }
}

impl Observer for Steps<'_> {
    const OPS: bool = false;

    fn insn(&mut self, c: &mut Cpu, b: &Block, n: usize) -> bool {
        if thread_of(c) != self.thread {
            self.uses.others(c, b.insn_pc(n));
            return false;
        }
        let pc = b.insn_pc(n);
        if let Some((back, at, top)) = self.call {
            let sp = c.regs.sp();
            if pc == back && sp > at {
                self.uses.back(c, pc);
                return true;
            }
            if sp > top && self.s.area(pc) == Area::Program {
                return true;
            }
        }
        let number = self.number.as_mut().is_some_and(|a| a.step(self.s, c, pc));
        let upper = self.upper.as_mut().is_some_and(|u| u.step(c, pc));
        !(self.uses.step(c, pc) || number || upper)
    }
}

impl Watcher for Steps<'_> {
    fn system(&mut self, _: &mut Machine, seen: &[Seen], _: &[pretend_os::machine::Flow]) {
        seen.iter().filter(|s| s.write).for_each(|s| self.uses.over(s.at, s.len as u64))
    }
}

impl<'a> Stage<'a> {
    /// `room` is the size of the new code that will run here.
    pub fn new(
        s: &'a Scene,
        at: u64,
        start: &Start,
        f: &Func,
        room: u64,
        compiled: bool,
        brake: &Brake,
    ) -> Option<Self> {
        let mut m = crate::acts::machine(&start.snap, compiled, brake);
        // new code takes fewer steps, so the clock only goes on when it is read
        m.cpu.profile.tsc_mul = 0;
        let small = s.bits == 32;
        let kernel = s.module.0 >> 63 != 0;
        let near = s.module.1.next_multiple_of(0x1_0000);
        let far = near.saturating_add(0x6000_0000);
        let (from, top) = match (small, kernel) {
            (true, _) => (0x2000_0000, 0x7000_0000),
            (_, true) => (near, far),
            _ => (0x6000_0000_0000, 0x7000_0000_0000),
        };
        let aid = m.cpu.mem.find_free(from, top, 2 * PAGE, 0x1_0000)?;
        m.cpu.mem.map_zero(aid, 2 * PAGE, R | W | X);
        let size = room.next_multiple_of(PAGE).max(PAGE);
        // the last page is for pointers to functions, which the new code has to reach
        let all = size + PAGE;
        let code = m.cpu.mem.find_free(near, if kernel { far } else { far.min(1 << 47) }, all, 0x1_0000)?;
        m.cpu.mem.map_zero(code, all, R | W | X);
        let sp = m.cpu.regs.sp();
        let low = (sp & !(PAGE - 1)).checked_sub(STACK)?;
        let own = m.cpu.mem.region(sp).map(|r| r.base);
        let others = m.cpu.mem.regions().filter(|r| r.start < sp && Some(r.base) != own);
        let floor = others.map(|r| r.end).max().unwrap_or(0).max(low.saturating_sub(16 * STACK));
        for p in (low..sp).step_by(PAGE as usize) {
            // small stacks such as those of drivers have memory of something else close to them
            if m.cpu.mem.prot(p).is_none_or(|b| p >= floor && b & (R | W) != R | W) {
                m.cpu.mem.map_zero(p, PAGE, R | W)
            }
        }
        if matches!(m.sys.os, Os::Windows(_)) && !kernel {
            // code with large frames compares with the limit of the stack before it touches it
            let (base, n) = if small { (Space::Fs, 4) } else { (Space::Gs, 8) };
            let at = segment(&m.cpu.regs, base).wrapping_add(2 * n);
            if word_at(&mut m.cpu, at) > low {
                m.cpu.poke(at, &low.to_le_bytes()[..n as usize]);
            }
        }
        let inner = if small && matches!(m.sys.os, Os::Windows(_)) { inner_stack(&m) } else { (0, 0) };
        let mut thunks = BTreeMap::new();
        for (i, a) in without_slot(s, f).into_iter().take(PAGE as usize / 8).enumerate() {
            let place = code + size + 8 * i as u64;
            m.cpu.poke(place, &a.to_le_bytes());
            thunks.insert(a, place);
        }
        m.cpu.flush();
        let back = word_at(&mut m.cpu, sp);
        m.cpu.mem.cut();
        m.cpu.flush_writes();
        m.cpu.mem.leave(MOST_USED);
        let (base, room, who) = (m.snap(), (code, size), (m.pid(), m.tid()));
        let (limit, followed, unset) = (LIMIT, &[][..], BTreeSet::new());
        Some(Stage {
            base,
            s,
            m,
            at,
            sp,
            low,
            floor,
            back,
            who,
            moved: [None, None],
            framed: vec![],
            depths: vec![],
            wrote: BTreeMap::new(),
            later: BTreeMap::new(),
            aid,
            room,
            thunks,
            inner,
            limit,
            followed,
            missing: None,
            unnamed: None,
            places: Places::new(),
            cut: BTreeSet::new(),
            lucky: false,
            alone: false,
            random: false,
            reached: BTreeSet::new(),
            other_stack: false,
            unset,
            named: None,
            exact: false,
        })
    }

    fn reset(&mut self) {
        self.m.restore(&self.base);
        self.m.cpu.mem.cut();
        self.m.cpu.flush();
    }

    fn slot(&self, at: u64) -> u64 {
        self.thunks.get(&at).copied().unwrap_or(at)
    }

    fn is_frame(&self, v: u64) -> bool {
        v >= self.floor && v < self.sp
    }

    /// Whether a number in the range of the frame can only be an address there. Below 4 GB it may as well be
    /// a size or a counter.
    fn is_plain(&self) -> bool {
        self.floor > u32::MAX as u64
    }

    /// Whether a value of the original is an address on the stack, given what it is with the stack further
    /// down. Code that aligns its stack moves by a little more or less.
    fn follows(&self, was: u64, moved: u64) -> bool {
        let down = was.wrapping_sub(moved) & mask(self.s.word() as u8);
        down.abs_diff(FURTHER_DOWN) < PAGE
    }

    /// Whether a run of values has everything on the stack where the original has it: nothing on it has an
    /// unknown place, no handler got the address of a context, which the system puts somewhere else, and all calls
    /// begin with the same stack pointer.
    fn is_laid_out(&self, f: &Func, was: &Outcome, depths: &[u64]) -> bool {
        self.exact
            && !was.fell
            && is_fixed(f)
            && !depths.is_empty()
            && was.events.iter().zip(depths).all(|(e, sp)| e.regs.sp() == *sp)
    }

    /// Whether two values are the same, or both an address in the frame of the function.
    fn alike(&self, a: &Wide, b: &Wide, ty: Ty) -> bool {
        let (a, b) = (cut(a, ty), cut(b, ty));
        a == b || ty == self.address() && self.is_frame(a[0]) && self.is_frame(b[0])
    }

    /// Whether two addresses in the frame still have to be looked at after the run.
    fn keeps_frames(&self) -> bool {
        (self.exact || !self.is_plain()) && self.framed.len() < MOST_FRAMES
    }

    fn address(&self) -> Ty {
        if self.s.bits == 64 {
            Ty::I64
        } else {
            Ty::I32
        }
    }

    fn finish(&mut self, how: How, events: Vec<Event>, count: usize, steps: u64) -> Outcome {
        let c = &self.m.cpu;
        let (dirty, unmapped) = pages(&c.mem, &self.base.mem);
        let mut printed = vec![];
        for o in &self.m.sys.world.out {
            let mut b = vec![0; o.len().min(1 << 20) as usize];
            o.read(0, &mut b);
            printed.extend(b)
        }
        Outcome {
            how,
            events,
            count,
            rets: vec![],
            regs: c.regs.clone(),
            mem: c.mem.clone(),
            dirty,
            unmapped,
            printed,
            log: self.m.sys.log.clone(),
            depths: vec![],
            other_stack: self.other_stack,
            steps,
            end: self.m.sys.ended.as_ref().map(|e| e.code),
            other: None,
            raised: vec![],
            fell: false,
            aside: vec![],
        }
    }

    /// Runs machine code until it comes back, or until it enters the call with the number `last`. Its calls
    /// begin at the times of `like`, and called functions get other values in registers that no call names if
    /// it `forgets` them. With `most`, so many calls of each place are followed in all.
    fn native_run(
        &mut self,
        pc: u64,
        f: &Func,
        like: Option<&Outcome>,
        forgets: bool,
        last: usize,
        most: usize,
    ) -> Outcome {
        let mut targets = HashSet::new();
        let mut open = false;
        for c in &f.calls {
            match c.to {
                To::Code(a) => drop(targets.insert(a)),
                To::Import(a) => drop(self.s.behind(a).map(|a| targets.insert(a))),
                To::Value => open = true,
            }
        }
        let word = self.s.word() as u64;
        let mut e = Ear {
            s: self.s,
            thread: thread_of(&self.m.cpu),
            named: if forgets { self.named(f) } else { BTreeMap::new() },
            changed: None,
            follow: (most > 0)
                .then(|| self.places.iter().map(|(a, p)| (*a, most.saturating_sub(*p).min(MOST_FOLLOWED))).collect()),
            asks: false,
            sites: if pc == self.at { self.sites(f) } else { BTreeMap::new() },
            targets,
            open,
            followed: self.followed,
            room: self.room,
            back: self.back,
            sp: self.sp,
            word,
            out: None,
            came: 0,
            logged: 0,
            fell: false,
            handling: false,
            handlers: vec![],
            aside: vec![],
            library: false,
            called: false,
            first: true,
            done: false,
            left: false,
            events: vec![],
            count: 0,
            last,
            clocks: like.map_or(vec![], |o| o.events.iter().map(|e| (e.icount, e.clock)).collect()),
        };
        self.m.cpu.regs.pc = pc;
        let (from, logged) = (self.m.cpu.icount, self.m.sys.log.len());
        e.logged = logged;
        let mut how = How::Long;
        let end = from.saturating_add(self.limit);
        while self.m.cpu.icount < end {
            self.m.pass = true;
            let part = if self.random { self.m.cpu.icount.saturating_add(AFTER_A_FAULT) } else { end };
            match self.m.run_watched(part.min(end), &mut e) {
                Stop::Asked if e.done => {
                    how = How::Back;
                    break;
                }
                Stop::Asked if std::mem::take(&mut e.asks) => {
                    let u = self.follow(e.thread, e.out);
                    *self.places.entry(e.out.map_or(0, |o| o.0)).or_insert(0) += 1;
                    if let Some(l) = e.events.last_mut() {
                        l.open = if u.done { BTreeSet::new() } else { u.open() };
                        (l.uses, l.maybe, l.seen) = (u.found, u.maybe, u.done)
                    }
                }
                Stop::Asked if e.left => {
                    let known = e.out.is_some() && e.count == e.events.len();
                    how = if known { How::Left } else { How::Failed(LEFT.into()) };
                    break;
                }
                Stop::Limit if self.m.cpu.icount < end => {
                    let long = self.m.cpu.icount.saturating_sub(AFTER_A_FAULT);
                    if self.m.sys.log.since(logged).any(|e| matches!(e.what, What::Fault { .. }) && e.at <= long) {
                        how = How::Failed(CRASHES.into());
                        break;
                    }
                }
                Stop::Asked | Stop::Limit => break,
                Stop::Break | Stop::Event | Stop::Watch { .. } | Stop::Ticks(_) => {}
                Stop::Ended => {
                    let crash = self.m.sys.ended.as_ref().and_then(|e| e.crash.as_ref()).is_some();
                    let last = e.events.last().filter(|_| e.out.is_some() && e.count == e.events.len());
                    let from = last.map_or(e.came, |l| l.icount);
                    // a function further up may end the program because of an exception
                    let raised = !self.raised(logged, from).is_empty();
                    if let Some(l) = like.filter(|_| pc != self.at) {
                        self.ends_alone(l, e.count)
                    }
                    how = match last {
                        // a handler of the program may have run after it, with calls of its own
                        _ if e.fell => How::Failed(CRASHES.into()),
                        Some(_) if raised && !crash => How::Left,
                        _ if raised || crash => How::Failed(CRASHES.into()),
                        _ => How::Stopped,
                    };
                    break;
                }
                Stop::Unknown(_) => {
                    how = How::Failed("an instruction is not supported".into());
                    break;
                }
                Stop::Stuck(w) => {
                    how = How::Failed(w);
                    break;
                }
                Stop::Full { .. } => {
                    how = How::Failed(BIG.into());
                    break;
                }
            }
        }
        let steps = self.m.cpu.icount.saturating_sub(from);
        // what the system does after an exception can take very long
        if how == How::Long && !self.raised(logged, 0).is_empty() {
            how = How::Failed(CRASHES.into())
        }
        let raised = match e.events.last() {
            Some(l) if how == How::Left => self.raised(logged, l.icount),
            _ => vec![],
        };
        Outcome { raised, fell: e.fell, aside: e.aside, ..self.finish(how, e.events, e.count, steps) }
    }

    /// Where the calls of a function to those that the recovery followed at another place come back.
    fn sites(&self, f: &Func) -> BTreeMap<u64, BTreeSet<u64>> {
        let mut out: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
        let mut add = |c: u32, back: u64| match f.calls[c as usize].to {
            To::Code(a) if self.followed.binary_search(&a).is_ok() => drop(out.entry(a).or_default().insert(back)),
            _ => {}
        };
        super::each(f, |v| {
            if let Op::Call(c) = f.op(v) {
                let (at, mut b) = (f.inst(v).from, [0; 15]);
                let n = self.s.mem.peek(at, &mut b);
                add(c, Decoder::with_ip(self.s.bits, &b[..n], at, DecoderOptions::NONE).decode().next_ip())
            }
        });
        for b in &f.blocks {
            if let End::Tail(c) = b.end {
                add(c, self.back)
            }
        }
        out
    }

    /// The registers that the calls of a function name, by their targets. Calculated ones are at 0.
    fn named(&self, f: &Func) -> BTreeMap<u64, RegSet> {
        let mut out = BTreeMap::new();
        for c in &f.calls {
            let to = match c.to {
                To::Code(a) => a,
                To::Import(a) => self.s.behind(a).unwrap_or(a),
                To::Value => 0,
            };
            let set: &mut RegSet = out.entry(to).or_default();
            for p in &c.abi.params {
                set.add(p.at)
            }
        }
        out
    }

    /// The names of the exceptions after so many events of the machine, from an instruction on.
    fn raised(&self, logged: u64, from: u64) -> Vec<String> {
        let name = |e: &pretend_os::event::Event| match &e.what {
            What::Fault { name, .. } if e.at >= from => Some(name.to_string()),
            _ => None,
        };
        self.m.sys.log.since(logged).filter_map(name).collect()
    }

    /// Notes whether the last call raised an exception that nothing took where the original ended the program.
    /// A fault of the processor is another end.
    fn ends_alone(&mut self, like: &Outcome, count: usize) {
        let crash = self.m.sys.ended.as_ref().and_then(|e| e.crash.as_ref());
        let thrown = crash.is_some_and(|c| c.at.is_none() && self.s.area(c.pc) == Area::Library);
        self.alone = thrown && like.how == How::Stopped && count == like.count
    }

    /// The original again, up to its last call: what the function did until then is what its caller finds.
    pub fn up_to_last(&mut self, f: &Func, mut was: Outcome) -> Outcome {
        self.reset();
        self.moved = [None, None];
        let mut o = self.native_run(self.at, f, None, false, was.count, 0);
        o.raised = was.raised;
        if let (Some(new), Some(old)) = (o.events.last_mut(), was.events.pop()) {
            (new.uses, new.maybe, new.open, new.seen) = (old.uses, old.maybe, old.open, old.seen)
        }
        o
    }

    /// The code of the program as it is.
    pub fn original(&mut self, f: &Func) -> Outcome {
        self.reset();
        self.moved = [None, None];
        let mut o = self.native_run(self.at, f, None, false, usize::MAX, if self.random { 0 } else { MOST_IN_ALL });
        let new = |e: &Event| self.places.get(&e.back).is_none_or(|n| *n < MOST_WITH_RANDOM);
        // most random calls are of no use, so only the others are followed
        if self.random && Stage::is_usable(&o).is_ok() && o.events.iter().any(new) {
            self.reset();
            o = self.native_run(self.at, f, None, false, usize::MAX, MOST_WITH_RANDOM)
        }
        if o.how == How::Left {
            o = self.up_to_last(f, o)
        }
        o.rets = f.abi.rets.iter().map(|p| self.read(&o.regs, p.at, p.ty)).collect();
        o
    }

    /// The registers that the caller of the original reads once it is back, right after [`Stage::original`].
    pub fn read_later(&mut self) -> BTreeMap<Spot, Use> {
        // the outcome shares its memory with the machine that runs on
        self.m.cpu.mem.cut();
        self.m.cpu.flush();
        let number = self.base.regs.x87.used == 0 && self.m.cpu.regs.x87.used != 0;
        let keeps = kept(self.s);
        let sp = self.m.cpu.regs.sp();
        let stack = self.m.cpu.mem.region(sp).map_or((sp, sp), |g| (g.start, g.end));
        let uses = Uses::new(&self.m.cpu, self.spots().filter(|s| !keeps.has(*s)), stack, MOST_AFTERWARDS);
        let number = number.then(|| After::new(self.s, true));
        let from = self.m.cpu.regs.pc;
        let (thread, upper) = (thread_of(&self.m.cpu), Some(Upper::new(&self.m.cpu.regs, self.s.bits)));
        let l = self.steps(Steps { s: self.s, thread, uses, call: None, number, upper }, MOST_LATER);
        self.later = l.upper.map_or_else(BTreeMap::new, |u| u.found);
        let mut out = l.uses.found;
        if l.number.is_some_and(|a| a.read.contains(&Spot::St(0))) {
            out.insert(Spot::St(0), Use { bytes: 0x3ff, from });
        }
        out
    }

    fn spots(&self) -> impl Iterator<Item = Spot> {
        let all = (0..if self.s.bits == 64 { 16 } else { 8 }).flat_map(|n| [Spot::Reg(n), Spot::Vec(n)]);
        all.filter(|s| *s != Spot::Reg(4))
    }

    /// Follows a call from its first instruction on.
    fn follow(&mut self, thread: u64, call: Option<(u64, u64)>) -> Uses {
        let word = self.s.word() as u64;
        // on 64-bit Windows the four words above the return address belong to the called function
        let first = if self.s.bits == 64 && self.s.windows { 5 * word } else { word };
        let mut uses = Uses::call(&self.m.cpu, self.spots(), first..MOST_WORDS as u64 * word, MOST_STEPS);
        if self.s.bits == 64 && !self.s.windows {
            uses.zone = 128
        }
        let call = call.map(|(back, sp)| (back, sp, self.sp));
        let mut u = self.steps(Steps { s: self.s, thread, uses, call, number: None, upper: None }, MOST_LATER).uses;
        // a library takes no arguments in registers that the platform keeps, but it follows the frames of its
        // callers through them
        let keeps = kept(self.s);
        u.found.retain(|s, u| !keeps.has(*s) || self.s.area(u.from) != Area::Library);
        u
    }

    /// What the original only copied from the stack below it although nothing had set it: bytes in memory, and
    /// a part of each result. Compilers copy such bytes with the unused part of a short string.
    pub fn leftovers(&mut self, f: &Func, was: &Outcome) -> Option<(BTreeSet<u64>, Vec<u16>)> {
        if was.steps > MOST_TOLD {
            return None;
        }
        self.reset();
        self.m.cpu.regs.pc = self.at;
        let mut uses = Uses::leftovers(&self.m.cpu, was.steps as usize + 1);
        if self.s.bits == 64 && !self.s.windows {
            uses.zone = 128
        }
        let l = Steps { s: self.s, thread: thread_of(&self.m.cpu), uses, call: None, number: None, upper: None };
        let u = self.steps(l, was.steps).uses;
        // only the whole way says which bytes were set later
        if u.lost || self.m.cpu.regs.pc != was.regs.pc || self.m.cpu.regs.r != was.regs.r {
            return None;
        }
        Some((u.left_in(&self.m.cpu), f.abi.rets.iter().map(|p| u.left_of(&self.m.cpu, p.at)).collect()))
    }

    /// The original once more with its stack further down, and with its calls at the same times. There is none
    /// if this run ended in another way, for example because the function uses more of its caller's stack.
    fn moved(&mut self, f: &Func, was: &Outcome, forgets: bool) -> Option<Arc<Outcome>> {
        let k = forgets as usize;
        if self.moved[k].is_none() {
            self.moved[k] = Some(self.run_moved(f, was, forgets).map(Arc::new))
        }
        self.moved[k].clone().flatten()
    }

    fn run_moved(&mut self, f: &Func, was: &Outcome, forgets: bool) -> Option<Outcome> {
        self.reset();
        let (sp, to) = (self.sp, self.sp.wrapping_sub(FURTHER_DOWN));
        let mut own = vec![0; PAGE as usize];
        let n = self.m.cpu.peek(sp, &mut own);
        if to <= self.low.max(self.floor) || self.m.cpu.poke(to, &own[..n]) != n {
            return None;
        }
        self.m.cpu.flush();
        self.m.cpu.regs.r[reg::RSP as usize] = to;
        self.sp = to;
        let last = if was.how == How::Left { was.count } else { usize::MAX };
        let o = self.native_run(self.at, f, Some(was), forgets, last, 0);
        self.sp = sp;
        (o.how == was.how).then_some(o)
    }

    /// What depends on where the stack is, such as an address on it that is stored in another form: the bytes
    /// that change if the original runs again with its stack further down. An address in the frame that is
    /// stored as it is does not belong to them, because it can be compared.
    pub fn placed(&mut self, f: &Func, was: &Outcome) -> (BTreeSet<u64>, Vec<u16>) {
        let Some(o) = self.moved(f, was, false) else { return (BTreeSet::new(), vec![0; f.abi.rets.len()]) };
        let word = self.s.word();
        let own = self.sp.wrapping_sub(FURTHER_DOWN)..self.sp + (MOST_WORDS * word) as u64;
        let is_address = |was: u64, moved: u64| self.is_frame(was) && self.follows(was, moved);
        let (mut x, mut y, mut out) = ([0; PAGE as usize], [0; PAGE as usize], BTreeSet::new());
        for p in o.dirty.union(&was.dirty) {
            if o.mem.peek(*p, &mut x) != PAGE as usize || was.mem.peek(*p, &mut y) != PAGE as usize || x == y {
                continue;
            }
            for i in (0..PAGE as usize).step_by(word) {
                let (a, b) = (&x[i..i + word], &y[i..i + word]);
                if a != b && !is_address(from_bytes(b)[0], from_bytes(a)[0]) {
                    out.extend((0..word).filter(|k| a[*k] != b[*k]).map(|k| p + (i + k) as u64))
                }
            }
        }
        // the arguments on the stack are at another place there
        out.retain(|a| !own.contains(a));
        let parts = f.abi.rets.iter().map(|p| {
            let (now, then) = (self.read(&o.regs, p.at, p.ty), self.read(&was.regs, p.at, p.ty));
            if p.ty == self.address() && is_address(then[0], now[0]) {
                0
            } else {
                apart(&bytes(&now), &bytes(&then))
            }
        });
        let parts = parts.collect();
        (out, parts)
    }

    fn steps<'b>(&mut self, mut l: Steps<'b>, most: u64) -> Steps<'b> {
        let end = self.m.cpu.icount.saturating_add(most);
        while self.m.cpu.icount < end {
            self.m.pass = true;
            if !matches!(
                self.m.run_watched(end, &mut l),
                Stop::Break | Stop::Event | Stop::Watch { .. } | Stop::Ticks(_)
            ) {
                break;
            }
        }
        l
    }

    /// Whether the original left the used part of a register as its caller had it.
    pub fn is_untouched(&self, was: &Outcome, at: Spot, u: &Use) -> bool {
        self.same_part(&self.base.regs, &was.regs, at, u)
    }

    /// The registers that have the same value after the call as before.
    pub fn spared(&self, was: &Outcome) -> RegSet {
        let same = |at: &Spot| {
            let ty = if RegSet::RARE.has(*at) { Ty::V512 } else { Ty::V128 };
            self.read(&self.base.regs, *at, ty) == self.read(&was.regs, *at, ty)
        };
        let rare = if self.s.bits == 64 { RegSet::RARE } else { RegSet::default() };
        self.spots().chain(rare.spots()).filter(same).collect()
    }

    pub fn same_part(&self, a: &Regs, b: &Regs, at: Spot, u: &Use) -> bool {
        let of = |r: &Regs| bytes(&self.read(r, at, Ty::V128));
        matches!(at, Spot::Reg(_) | Spot::Vec(_)) && u.bytes & apart(&of(a), &of(b)) == 0
    }

    fn read(&self, r: &Regs, at: Spot, ty: Ty) -> Wide {
        let w = match at {
            Spot::Reg(n) => word(r.r[n as usize & 15]),
            Spot::Vec(n) => vector(r, n),
            Spot::Mask(n) => word(r.r[reg::K0 as usize + (n & 7) as usize]),
            Spot::St(n) => {
                let x = &r.x87.st[(r.x87.top + n) as usize & 7];
                [x.m, x.se as u64, 0, 0, 0, 0, 0, 0]
            }
            Spot::Flags => word(r.arith()),
            _ => word(0),
        };
        cut(&w, ty)
    }

    /// New machine code, put into free memory.
    pub fn emitted(&mut self, f: &Func, e: &Emitted, like: &Outcome) -> Result<Outcome, String> {
        self.reset();
        let code = self.room.0;
        if e.bytes.len() as u64 > self.room.1 {
            return Err("the new code is too big".into());
        }
        let mut b = e.bytes.clone();
        for x in &e.fixes {
            let to = match x.to {
                Target::At(a) => self.slot(a),
                Target::Here(n) => code + n as u64,
            };
            let at = x.at as usize;
            let far = || format!("{to:#x} is too far away from the new code");
            let field = match x.kind {
                Kind::Relative { more } => {
                    let d = to.wrapping_sub(code + x.at as u64 + 4 + more as u64) as i64;
                    if self.s.bits == 32 { d as i32 } else { i32::try_from(d).map_err(|_| far())? }
                        .to_le_bytes()
                        .to_vec()
                }
                Kind::Absolute32 => u32::try_from(to).map_err(|_| far())?.to_le_bytes().to_vec(),
                Kind::Absolute64 => to.to_le_bytes().to_vec(),
                Kind::Image32 => {
                    let d = to.wrapping_sub(self.s.module.0);
                    u32::try_from(d).map_err(|_| far())?.to_le_bytes().to_vec()
                }
            };
            let room = b.get_mut(at..at + field.len()).ok_or("a field of the new code is outside of it")?;
            room.copy_from_slice(&field)
        }
        self.m.cpu.poke(code, &b);
        self.stir(self.sp);
        self.m.cpu.mem.cut();
        self.m.cpu.flush();
        let last = if like.how == How::Left { like.count } else { usize::MAX };
        let mut o = self.native_run(code, f, Some(like), true, last, 0);
        o.rets = f.abi.rets.iter().map(|p| self.read(&o.regs, p.at, p.ty)).collect();
        Ok(o)
    }

    /// Overwrites what is left below the stack pointer, if this run wants that.
    fn stir(&mut self, sp: u64) {
        let from = self.low.max(self.floor);
        let size = sp.saturating_sub(from);
        if !self.other_stack || size > STACK + PAGE {
            return;
        }
        self.m.cpu.poke(from, &vec![0x5a; size as usize]);
        self.m.cpu.flush()
    }

    /// A function in static single assignment form. The calls are compared while it runs.
    pub fn values(&mut self, f: &Func, like: &Outcome) -> Outcome {
        self.reset();
        (self.missing, self.unnamed, self.lucky, self.alone) = (None, None, false, false);
        self.stir(self.sp);
        self.reached.clear();
        self.framed.clear();
        self.depths.clear();
        self.wrote.clear();
        let mut args = vec![];
        for p in &f.abi.params {
            args.push(match p.at {
                Spot::Stack(n) => {
                    let mut b = [0; 64];
                    self.m.cpu.peek(self.sp.wrapping_add(n as i64 as u64), &mut b[..p.ty.bytes() as usize]);
                    from_bytes(&b)
                }
                at => self.read(&self.base.regs, at, p.ty),
            })
        }
        self.m.cpu.code.set_breaks(HashSet::from([self.aid]));
        let mut a = Act { t: self, like, n: 0, other: None, stopped: false, left: false };
        let most = like.steps.saturating_mul(16).clamp(FEW_OPERATIONS, MOST_OPERATIONS);
        let r = eval::run(f, &args, &mut a, most);
        let (n, mut other, stopped, left) = (a.n, a.other, a.stopped, a.left);
        let mut rets = vec![];
        let how = match r {
            _ if stopped => How::Stopped,
            _ if left => How::Left,
            Ok(Left::Ret(l)) => {
                rets = l.iter().zip(&f.abi.rets).map(|(w, p)| cut(w, p.ty)).collect();
                How::Back
            }
            Ok(Left::Tail(l)) => {
                let c = f.blocks.iter().find_map(|b| match b.end {
                    pretend_ssa::End::Tail(n) => f.calls.get(n as usize),
                    _ => None,
                });
                let of = |s: Spot| {
                    let i = c?.abi.rets.iter().position(|p| p.at == s)?;
                    l.get(i).copied()
                };
                let after = self.m.cpu.regs.clone();
                rets = f
                    .abi
                    .rets
                    .iter()
                    .map(|p| cut(&of(p.at).unwrap_or_else(|| self.read(&after, p.at, p.ty)), p.ty))
                    .collect();
                How::Back
            }
            Ok(Left::Stop) => How::Stopped,
            Ok(Left::Lost(a, _)) => How::Open(a),
            Ok(Left::Long) => How::Long,
            Err(e) => How::Failed(e),
        };
        let mut o = self.finish(how, vec![], n, 0);
        if left {
            self.m.cpu.mem.cut();
            self.m.cpu.flush();
            other = self.throws(like)
        }
        if matches!(o.how, How::Back | How::Stopped | How::Left) {
            other = other.or_else(|| self.misplaced(f, like))
        }
        (o.rets, o.other, o.depths) = (rets, other, std::mem::take(&mut self.depths));
        o
    }

    /// The first argument of the last run of values that is in the frame like the one of the original, but is
    /// no address there or another one.
    fn misplaced(&mut self, f: &Func, like: &Outcome) -> Option<String> {
        let all = std::mem::take(&mut self.framed);
        let named = all.iter().find(|x| x.named).filter(|_| self.is_laid_out(f, like, &self.depths));
        if let Some(x) = named {
            return Some(x.text());
        }
        if all.is_empty() || self.is_plain() {
            return None;
        }
        let o = self.moved(f, like, false).filter(|o| o.count == like.count)?;
        let is_number = |x: &&Framed| {
            let moved = o.events.get(x.call).and_then(|e| self.argument(e, x.at, x.ty));
            moved.is_some_and(|m| !self.follows(x.was[0], m[0]))
        };
        all.iter().find(is_number).map(Framed::text)
    }

    /// What a call got at a place, if that was remembered.
    fn argument(&self, e: &Event, at: Spot, ty: Ty) -> Option<Wide> {
        let Spot::Stack(n) = at else { return Some(self.read(&e.regs, at, ty)) };
        let word = self.s.word();
        let words = e.stack.iter().skip(n as usize / word).take(4);
        let b: Vec<u8> = words.flat_map(|w| w.to_le_bytes()[..word].to_vec()).collect();
        (n >= 0 && b.len() >= ty.bytes() as usize).then(|| from_bytes(&b))
    }

    /// Whether the last call raises something else than in the original, for example because it does not
    /// get an argument that nothing names.
    fn throws(&mut self, like: &Outcome) -> Option<String> {
        let (logged, to) = (self.m.sys.log.len(), self.m.cpu.regs.pc);
        // without an exception nothing tells that it is as far
        let enough = like.raised.is_empty();
        let end = self.m.cpu.icount.saturating_add(if enough { MOST_LATER } else { self.limit });
        while enough || self.raised(logged, 0).len() < like.raised.len() {
            self.m.pass = true;
            match self.m.run(end) {
                Stop::Break if self.m.cpu.regs.at() == self.aid => {
                    return Some(format!("the call to {to:#x} comes back, in the original it does not"))
                }
                Stop::Break | Stop::Event | Stop::Watch { .. } | Stop::Ticks(_) => {}
                _ => break,
            }
        }
        let (was, now) = (&like.raised, self.raised(logged, 0));
        let i = (0..was.len()).find(|i| now.get(*i) != Some(&was[*i]))?;
        let now = now.get(i).map_or("nothing", |n| n);
        Some(format!("the call to {to:#x} raises {now} instead of {}", was[i]))
    }

    /// The first difference between a run and the original one, in words.
    pub fn differs(&mut self, f: &Func, was: &Outcome, now: &Outcome, native: bool) -> Option<String> {
        if let Some(o) = &now.other {
            return Some(o.clone());
        }
        if was.how != now.how {
            return Some(match (&was.how, &now.how) {
                (_, How::Failed(w)) if w == CRASHES => "crashes".into(),
                (_, How::Failed(w)) => w.clone(),
                (_, How::Open(a)) => format!("goes to {a:#x}, which is not followed"),
                (_, How::Long) => "does not come to an end".into(),
                (How::Stopped | How::Left, _) => "comes back, the original does not".into(),
                (_, How::Stopped) => "does not come back".into(),
                _ => "ends in another way".into(),
            });
        }
        if native && f.abi.loose && was.how == How::Back && was.regs.sp() != now.regs.sp() {
            return Some("removes another number of bytes of arguments".into());
        }
        if native {
            for (k, (a, b)) in was.events.iter().zip(&now.events).enumerate() {
                if a.to != b.to {
                    return Some(format!("call {} goes to {:#x} instead of {:#x}", k + 1, b.to, a.to));
                }
            }
        }
        if was.count != now.count {
            let left = was.events.get(now.count).map_or(String::new(), |e| format!(", not {:#x}", e.to));
            return Some(format!("calls {} functions instead of {}{left}", now.count, was.count));
        }
        if was.how == How::Left {
            return match was.printed == now.printed {
                true => self.memory(f, was, now, native).or_else(|| self.asks(f, was, now)),
                false => Some("prints something else".into()),
            };
        }
        if was.how != How::Back {
            let code = |o: &Outcome| o.end.map_or("nothing".into(), |n| format!("code {n}"));
            if was.end != now.end {
                return Some(format!("ends the program with {} instead of {}", code(now), code(was)));
            }
            if was.printed != now.printed {
                return Some("prints something else".into());
            }
            return self.asks(f, was, now);
        }
        let laid_out = !native && self.is_laid_out(f, was, &now.depths);
        for ((p, a), b) in f.abi.rets.iter().zip(&was.rets).zip(&now.rets) {
            if cut(a, p.ty) == cut(b, p.ty) {
                continue;
            }
            let is_framed = !laid_out && self.alike(a, b, p.ty);
            let moved = if is_framed && !self.is_plain() { self.moved(f, was, false) } else { None };
            let is_address = moved.is_none_or(|o| self.follows(a[0], self.read(&o.regs, p.at, p.ty)[0]));
            if !is_framed || !is_address {
                return Some(format!("{} is {} instead of {}", p.at, shown(b, p.ty), shown(a, p.ty)));
            }
        }
        if native {
            let (a, b) = (was.regs.x87.used.count_ones(), now.regs.x87.used.count_ones());
            if a != b {
                return Some(format!("leaves {b} numbers on the x87 stack instead of {a}"));
            }
            if let Some(e) = self.habits(f, now).or_else(|| self.modes(f, &was.regs, &now.regs)) {
                return Some(e);
            }
        }
        if was.printed != now.printed {
            return Some("prints something else".into());
        }
        self.memory(f, was, now, native).or_else(|| self.asks(f, was, now))
    }

    /// What the caller finds beside the results: modes of the processor, the numbers on the x87 stack, and
    /// what it reads although no convention gives it back.
    fn modes(&self, f: &Func, was: &Regs, now: &Regs) -> Option<String> {
        let is_driver = self.s.module.0 >> 63 != 0;
        let flags = if is_driver { DF | KERNEL_FLAGS } else { DF };
        let all = [
            ("the modes in mxcsr", (was.mxcsr & !HAPPENED) as u64, (now.mxcsr & !HAPPENED) as u64),
            ("the control word of x87", was.x87.cw as u64, now.x87.cw as u64),
            ("the flags for directions and interrupts", was.fx & flags, now.fx & flags),
        ];
        if let Some((what, a, b)) = all.into_iter().find(|x| x.1 != x.2) {
            return Some(format!("leaves {what} as {b:#x} instead of {a:#x}"));
        }
        let is_result = |at: Spot, size: usize| f.abi.rets.iter().any(|p| p.at == at && p.ty.bytes() as usize >= size);
        for n in (0..8).filter(|n| !is_result(Spot::St(*n), 10)) {
            let of = |r: &Regs| {
                let i = (r.x87.top + n) as usize & 7;
                (r.x87.used >> i & 1 != 0).then_some((r.x87.st[i].m, r.x87.st[i].se))
            };
            // registers of MMX are in the same place, and nothing keeps those
            if of(was) != of(now) && of(was).is_some_and(|x| x.1 != 0xffff) {
                return Some(format!("leaves another number in {}", Spot::St(n)));
            }
        }
        for (at, (size, from)) in self.later.iter().filter(|x| !is_result(*x.0, x.1 .0)) {
            let of = |r: &Regs| {
                let b = bytes(&self.read(r, *at, Ty::V512));
                let from = if matches!(at, Spot::Vec(0..=15)) { 16 } else { 0 };
                b[from..*size].to_vec()
            };
            if of(was) != of(now) {
                let part = if matches!(at, Spot::Vec(0..=15)) { "the upper part of " } else { "" };
                return Some(format!("changes {part}{at}, which the caller still uses at {from:#x}"));
            }
        }
        None
    }

    /// The first call to the system that is not the same. Registers and words that the system does not look at
    /// can hold anything, so an argument only counts if the original has it with other leftovers as well.
    fn asks(&mut self, f: &Func, was: &Outcome, now: &Outcome) -> Option<String> {
        let (from, gone, who) = (self.base.sys.log.len(), self.base.sys.log.gone().0, self.who);
        // a very long list has gaps, and which locks are free depends on when other threads run
        let is_whole = |o: &&Outcome| o.log.gone().0 == gone && o.log.since(from).all(|e| (e.pid, e.thread) == who);
        if ![was, now].iter().all(is_whole) {
            return None;
        }
        let only_names = now.other_stack || has_undefined(f);
        let (mut a, mut b) = (asked(was, from, who), asked(now, from, who));
        let mut again: Option<Option<Vec<(String, String)>>> = None;
        for k in 0..MOST_EVENTS {
            let (x, y) = (a.next(), b.next());
            if x == y {
                x?;
                continue;
            }
            let is_named = x.zip(y).is_some_and(|(x, y)| x.0 == y.0);
            let is_alike = is_named && (only_names || x.zip(y).is_some_and(|(x, y)| self.is_same_text(x.1, y.1)));
            if is_alike && (only_names || self.is_plain()) {
                continue;
            }
            if again.is_none() {
                let o = self.moved(f, was, true).or_else(|| self.moved(f, was, false));
                let list = |o: Arc<Outcome>| -> Vec<(String, String)> {
                    asked(&o, from, who).take(MOST_EVENTS).map(|x| (x.0.into(), x.1.into())).collect()
                };
                again = Some(o.map(list))
            }
            let counts = match &again {
                Some(Some(l)) => {
                    let z = l.get(k).map(|z| (&*z.0, &*z.1));
                    match (x, z) {
                        // what does not follow the stack is no address on it
                        _ if is_alike => x == z,
                        (None, None) => true,
                        (Some(x), Some(z)) if x.0 == z.0 => self.is_same_text(x.1, z.1) || !is_named,
                        _ => return None,
                    }
                }
                _ => !is_named,
            };
            if !counts {
                continue;
            }
            let show = |x: (&str, &str)| format!("{}({})", x.0, x.1.chars().take(80).collect::<String>());
            return Some(match (x, y) {
                (Some(x), Some(y)) => format!("asks the system for {} instead of {}", show(y), show(x)),
                (Some(x), None) => format!("does not ask the system for {}", show(x)),
                (_, y) => format!("asks the system for {}, the original does not", y.map_or(String::new(), show)),
            });
        }
        None
    }

    /// Whether two descriptions of arguments are the same, apart from addresses in the frame and from the upper
    /// halves of numbers, where an argument with 32 bits can have anything.
    fn is_same_text(&self, a: &str, b: &str) -> bool {
        fn words(s: &str) -> impl Iterator<Item = &str> {
            s.split_inclusive(|c: char| !c.is_ascii_alphanumeric())
        }
        let number = |w: &str| {
            let w = w.trim_end_matches(|c: char| !c.is_ascii_alphanumeric());
            match w.strip_prefix("0x") {
                Some(w) => u64::from_str_radix(w, 16).ok().map(|n| (n, self.is_frame(n))),
                None => w.parse::<u64>().ok().map(|n| (n, false)),
            }
        };
        let is_same = |x: &str, y: &str| {
            x == y || number(x).zip(number(y)).is_some_and(|(x, y)| x.0 as u32 == y.0 as u32 || x.1 && y.1)
        };
        let mut other = words(b);
        words(a).all(|x| other.next().is_some_and(|y| is_same(x, y))) && other.next().is_none()
    }

    /// Whether a run kept to the convention that the function claims.
    pub fn habits(&self, f: &Func, o: &Outcome) -> Option<String> {
        if o.how != How::Back {
            return None;
        }
        let word = self.s.word() as u64;
        let limit = mask(word as u8);
        let removed = (o.regs.sp().wrapping_sub(self.sp) & limit).wrapping_sub(word);
        if removed != f.abi.pops as u64 && !f.abi.loose {
            return Some(format!("removes {removed} bytes of arguments, not {}", f.abi.pops));
        }
        let keeps = f.abi.keeps;
        for n in 0..16u8 {
            let i = n as usize;
            if n != 4 && keeps.has(Spot::Reg(n)) && (o.regs.r[i] ^ self.base.regs.r[i]) & limit != 0 {
                return Some(format!("changes {}, which it has to keep", Spot::Reg(n)));
            }
            if keeps.has(Spot::Vec(n)) && o.regs.v[i].0[..2] != self.base.regs.v[i].0[..2] {
                return Some(format!("changes {}, which it has to keep", Spot::Vec(n)));
            }
        }
        let is_changed = |at: &Spot| self.read(&o.regs, *at, Ty::V512) != self.read(&self.base.regs, *at, Ty::V512);
        let rare = keeps.both(RegSet::RARE).spots().find(is_changed)?;
        Some(format!("changes {rare}, which it has to keep"))
    }

    fn memory(&mut self, f: &Func, was: &Outcome, now: &Outcome, native: bool) -> Option<String> {
        let (s, word) = (self.s, self.s.word());
        let mut own = self.sp + word as u64;
        if s.bits == 64 && s.windows {
            own += 32
        }
        for p in &f.abi.params {
            if let Spot::Stack(n) = p.at {
                own = own.max(self.sp.wrapping_add(n as i64 as u64) + p.ty.bytes().max(word as u32) as u64)
            }
        }
        // the new code has no handler of its own in the list of the thread
        let handlers = was.how == How::Left && s.bits == 32 && s.windows;
        let handlers = handlers.then(|| self.base.regs.r[reg::FSB as usize]);
        let skip = |a: u64| {
            a >= self.floor && a < own
                || Some(a) == handlers
                || a >= self.aid && a < self.aid + 2 * PAGE
                || a >= self.room.0 && a < self.room.0 + self.room.1 + PAGE
                || SYSTEM_DATA.contains(&a)
                || a >= self.inner.0 && a < self.inner.1
        };
        // hidden code has memory of its own there, which the new code does not need
        let is_private = |a: u64| within(&s.hidden, a) && self.named.is_none_or(|l| !l.contains(&(a & !7)));
        let laid_out = !native && self.is_laid_out(f, was, &now.depths);
        let leaves = |(at, x, y): (u64, u64, u64)| format!("leaves {y:#x} at {at:#x} instead of {x:#x}");
        let (mut framed, mut private) = (vec![], vec![]);
        let (mut a, mut b) = ([0; PAGE as usize], [0; PAGE as usize]);
        for p in was.dirty.union(&now.dirty) {
            let (n, k) = (was.mem.peek(*p, &mut a), now.mem.peek(*p, &mut b));
            if n != k && !skip(*p) {
                return Some(format!("the memory at {p:#x} is mapped in one of the two runs only"));
            }
            let n = n.min(k);
            if a[..n] == b[..n] {
                continue;
            }
            for i in (0..n).step_by(word) {
                let at = p + i as u64;
                let same = |k: usize| a[i + k] == b[i + k] || self.unset.contains(&(at + k as u64));
                if (0..word).all(same) || skip(at) {
                    continue;
                }
                let one = (at, from_bytes(&a[i..i + word])[0], from_bytes(&b[i..i + word])[0]);
                let is_framed = self.is_frame(one.1) && self.is_frame(one.2);
                if is_private(at) {
                    if !is_framed && private.len() < MOST_HIDDEN {
                        private.push(one)
                    }
                } else if !is_framed || laid_out {
                    return Some(leaves(one));
                } else if !self.is_plain() && framed.len() < MOST_HIDDEN {
                    framed.push(one)
                }
            }
        }
        let moved = if framed.is_empty() { None } else { self.moved(f, was, false) };
        if let Some(o) = moved {
            // what belongs to the arguments moved with the stack
            let held = |at: u64| {
                let mut b = [0; 8];
                (o.mem.peek(at, &mut b[..word]) == word).then(|| u64::from_le_bytes(b))
            };
            let is_address = |x: &(u64, u64, u64)| {
                let places = [x.0, x.0.wrapping_sub(FURTHER_DOWN)];
                places.into_iter().filter_map(held).any(|m| self.follows(x.1, m))
            };
            if let Some(x) = framed.iter().find(|x| !is_address(x)) {
                return Some(leaves(*x));
            }
        }
        // what the function writes there by itself is no work of the hidden code
        let names = |i: &pretend_ssa::Inst| matches!(i.op, Op::Con(a) | Op::Image(a) if within(&s.hidden, a));
        if !private.is_empty() && f.insts.iter().any(names) && !has_undefined(f) {
            if native {
                self.values(f, was);
            }
            let is_own = |x: &&(u64, u64, u64)| {
                (0..word as u64).any(|k| {
                    let (at, differs) = (x.0 + k, (x.1 ^ x.2) >> (8 * k) & 0xff != 0);
                    let wrote = self.wrote.get(&(at & !7)).is_some_and(|m| m >> (at & 7) & 1 != 0);
                    differs && wrote && !self.unset.contains(&at)
                })
            };
            if let Some(x) = private.iter().find(is_own) {
                return Some(leaves(*x));
            }
        }
        self.shared(f, was, now).or_else(|| self.rights(&was.mem, &now.mem))
    }

    /// The first difference in shared memory that is not mapped any more. A file or another program may
    /// still have it.
    fn shared(&mut self, f: &Func, was: &Outcome, now: &Outcome) -> Option<String> {
        let word = self.s.word();
        for k in was.unmapped.union(&now.unmapped) {
            let (id, from) = object_of(*k);
            let read = |m: &Mem| {
                let mut b = vec![0; PAGE as usize];
                m.object_read(id, from, &mut b);
                b
            };
            let (a, b) = (read(&was.mem), read(&now.mem));
            let Some(i) = (0..PAGE as usize).step_by(word).find(|i| a[*i..*i + word] != b[*i..*i + word]) else {
                continue;
            };
            // what depends on the place of the stack tells nothing
            if self.moved(f, was, false).is_some_and(|o| read(&o.mem) != a) {
                continue;
            }
            let (x, y) = (from_bytes(&a[i..i + word])[0], from_bytes(&b[i..i + word])[0]);
            let at = from + i as u64;
            return Some(format!("leaves {y:#x} instead of {x:#x} at +{at:#x} in shared memory that it unmapped"));
        }
        None
    }

    /// The first address with other rights, outside of the stack, which grows on its own.
    fn rights(&self, was: &Mem, now: &Mem) -> Option<String> {
        if was.same_map(now) {
            return None;
        }
        let stack = self.base.mem.region(self.sp).map(|r| r.base);
        let list = |m: &Mem| {
            let mut all: Vec<(u64, u64, u8)> = vec![];
            let is_stack = |r: &Region| Some(r.base) == stack || r.start >= self.floor && r.start < self.sp;
            for r in m.regions().filter(|r| !is_stack(r)) {
                match all.last_mut() {
                    Some(l) if l.1 == r.start && l.2 == r.prot => l.1 = r.end,
                    _ => all.push((r.start, r.end, r.prot)),
                }
            }
            all
        };
        let (a, b) = (list(was), list(now));
        let i = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
        let at = match (a.get(i), b.get(i)) {
            (Some(x), Some(y)) if x.0 == y.0 && x.2 == y.2 => x.1.min(y.1),
            (Some(x), Some(y)) => x.0.min(y.0),
            (x, y) => x.or(y)?.0,
        };
        let text = |m: &Mem| match m.region(at).map(|r| r.prot) {
            None => "not mapped".to_string(),
            Some(p) if p & RESERVED != 0 => "only reserved".into(),
            Some(p) => {
                let all = [(R, 'r'), (W, 'w'), (X, 'x')].map(|(bit, c)| if p & bit != 0 { c } else { '-' });
                all.iter().collect::<String>() + if p & GUARD != 0 { " with a guard" } else { "" }
            }
        };
        Some(format!("leaves the memory at {at:#x} {} instead of {}", text(now), text(was)))
    }

    /// Whether original code did something that the comparison cannot repeat.
    pub fn is_usable(o: &Outcome) -> Result<(), String> {
        match &o.how {
            // nothing ran, so nothing can be compared
            How::Stopped if o.steps == 0 => Err("the program has already ended".into()),
            How::Back | How::Stopped | How::Left => Ok(()),
            How::Long => Err(LONG.into()),
            How::Failed(w) if w == CRASHES || w == BIG => Err(w.clone()),
            How::Failed(w) => Err(format!("in the original {w}")),
            How::Open(_) => Err("the original did not come back".into()),
        }
    }

    pub fn is_big(o: &Outcome) -> bool {
        (o.dirty.len() + o.unmapped.len()) as u64 > MOST_DIFFERENT
    }
}

/// Number and offset of the shared memory that a page belongs to.
fn object_of(k: Key) -> (u32, u64) {
    let k = k & !SHARED_KEY;
    ((k >> 36) as u32, (k & ((1 << 36) - 1)) * PAGE)
}

/// The addresses of all pages that were changed, and the shared ones that have none any more. What only the
/// system can write is left out, unless the call protected it or mapped it itself.
fn pages(m: &Mem, before: &Mem) -> (BTreeSet<u64>, BTreeSet<Key>) {
    let (shared, own): (BTreeSet<Key>, BTreeSet<Key>) = m.dirty().iter().partition(|k| **k & SHARED_KEY != 0);
    let mut out: BTreeSet<u64> = own.into_iter().map(|k| k << 12).collect();
    let mut views: BTreeMap<Key, Vec<(u64, u8)>> = shared.iter().map(|k| (*k, vec![])).collect();
    let all = m.regions().filter(|r| !shared.is_empty() && matches!(r.back, Back::Shared(_) | Back::Veil(_)));
    for r in all {
        let first = m.key(r.start / PAGE);
        for (k, l) in views.range_mut(first..first.saturating_add((r.end - r.start) / PAGE)) {
            l.push((r.start + (k - first) * PAGE, r.prot))
        }
    }
    let may_write = |v: &(u64, u8)| v.1 & W != 0 || before.prot(v.0).is_none_or(|p| p & W != 0);
    for l in views.values().filter(|l| l.iter().any(may_write)) {
        if !l.iter().any(|v| SYSTEM_DATA.contains(&v.0) || KERNEL_DATA.contains(&v.0)) {
            out.insert(l[0].0);
        }
    }
    (out, views.into_iter().filter(|v| v.1.is_empty()).map(|v| v.0).collect())
}

/// What a thread asked the system for since so many events, without what only an exception of the function leads to.
fn asked(o: &Outcome, from: u64, who: (u32, u32)) -> impl Iterator<Item = (&str, &str)> {
    o.log.since(from).zip(from..).filter_map(move |(e, n)| match &e.what {
        What::Call { name, args, .. } => {
            let is_own = (e.pid, e.thread) == who && o.aside.binary_search(&n).is_err();
            (is_own && !GOES_ON.contains(&&**name)).then_some((&**name, &**args))
        }
        _ => None,
    })
}

pub fn shown(w: &Wide, ty: Ty) -> String {
    let w = cut(w, ty);
    if ty.is_int() {
        format!("{:#x}", w[0])
    } else {
        format!("{:#x}:{:#x}", w[1], w[0])
    }
}

/// Where a call ends up that goes to a function which is only a jump. The recovered code may call what
/// is behind it, or the other way around. `held` gives the registers of the call.
pub fn led(s: &Scene, mut at: u64, held: impl Fn(u8) -> Option<u64>) -> u64 {
    for _ in 0..MOST_JUMPS {
        let mut b = [0; 16];
        let n = s.mem.peek(at, &mut b);
        let i = Decoder::with_ip(s.bits, &b[..n], at, DecoderOptions::NONE).decode();
        let to = match i.op0_kind() {
            _ if i.mnemonic() != Mnemonic::Jmp => None,
            OpKind::NearBranch32 | OpKind::NearBranch64 => Some(i.near_branch_target()),
            OpKind::Register => held(number(i.op0_register())),
            _ => None,
        };
        let to = to.or_else(|| slot_of_stub(s, at).and_then(|a| s.behind(a)));
        let Some(to) = to.filter(|a| s.area(*a) != Area::None) else { break };
        at = to
    }
    at
}

/// Finds the calls that leave a function while machine code runs.
struct Ear<'a> {
    s: &'a Scene,
    thread: u64,
    /// Registers that the calls of the new code name, by their targets.
    named: BTreeMap<u64, RegSet>,
    /// The registers before and after those that the last call does not name were changed.
    changed: Option<Box<(Regs, Regs)>>,
    /// Calls that may still be followed, by the place where they come back, and whether this one waits for it.
    follow: Option<HashMap<u64, usize>>,
    asks: bool,
    /// Where calls to functions come back that the recovery followed at another place.
    sites: BTreeMap<u64, BTreeSet<u64>>,
    targets: HashSet<u64>,
    /// Some calls go to calculated addresses.
    open: bool,
    followed: &'a [u64],
    /// Where the new code is, and its size.
    room: (u64, u64),
    back: u64,
    sp: u64,
    word: u64,
    /// The return address and stack pointer of the function that was called.
    out: Option<(u64, u64)>,
    /// When the last one came back.
    came: u64,
    /// The events of the machine that were seen so far.
    logged: u64,
    /// The function itself raised an exception, outside of a call.
    fell: bool,
    /// The system looks for a handler of that exception, or goes on after one.
    handling: bool,
    /// Where the handlers of the program that run now come back to in the system, with their stack pointers.
    handlers: Vec<(u64, u64)>,
    aside: Vec<u64>,
    library: bool,
    /// The last block ended with a call to a calculated address.
    called: bool,
    first: bool,
    done: bool,
    /// The program went on in a function further up, without coming back.
    left: bool,
    events: Vec<Event>,
    count: usize,
    /// The number of the call at which the run ends.
    last: usize,
    /// Instructions and clock of the machine at the start of each call.
    clocks: Vec<(u64, u64)>,
}

impl Ear<'_> {
    /// Notes whether the next block belongs to what the system does for an exception, or to a handler of the program.
    fn turns(&mut self, c: &mut Cpu, pc: u64) {
        let sp = c.regs.sp();
        if !self.library && std::mem::take(&mut self.handling) {
            let back = word_at(c, sp);
            self.handlers.retain(|h| h.1 > sp);
            if self.s.area(back) == Area::Library {
                self.handlers.push((back, sp))
            }
        } else if self.library {
            if let Some(k) = self.handlers.iter().rposition(|h| pc == h.0 && sp > h.1) {
                self.handlers.truncate(k);
                self.handling = true
            }
        }
    }
}

impl Observer for Ear<'_> {
    const OPS: bool = false;
    const BLOCKS: bool = true;

    fn insn(&mut self, c: &mut Cpu, b: &Block, _: usize) -> bool {
        if thread_of(c) != self.thread {
            return false;
        }
        let sp = c.regs.sp();
        if sp > self.sp && b.pc != self.back && self.s.area(b.pc) == Area::Program {
            self.left = true;
            return true;
        }
        if let Some((back, at)) = self.out {
            if b.pc != back || sp <= at {
                return false;
            }
            self.out = None;
            self.came = c.icount;
            (self.library, self.called) = (false, false);
            if let Some(x) = self.changed.take() {
                restore(&mut c.regs, &x.0, &x.1)
            }
            if let Some(e) = self.events.last_mut().filter(|_| self.count <= MOST_EVENTS) {
                e.removed = Some(sp - at - self.word)
            }
        }
        if b.pc == self.back && sp > self.sp {
            self.done = true;
            return true;
        }
        let was = std::mem::replace(&mut self.library, self.s.area(b.pc) == Area::Library);
        self.turns(c, b.pc);
        let start = std::mem::take(&mut self.first);
        let seen = self.s.area(b.pc) == Area::Program;
        let own = seen || b.pc.wrapping_sub(self.room.0) < self.room.1;
        let calls = own && b.flow == Flow::Call && matches!(b.term, Term::Reg(_));
        let called = std::mem::replace(&mut self.called, calls);
        let entered = self.targets.contains(&b.pc) || self.library && !was;
        // not every function that is only called through a table is known as a start
        let other = self.open && seen && self.followed.binary_search(&b.pc).is_err();
        let entered = entered || other && (called || self.s.is_start(b.pc));
        if start || !entered {
            return false;
        }
        let back = word_at(c, sp);
        let new = back.wrapping_sub(self.room.0) < self.room.1;
        if self.s.area(back) == Area::None && !new && back != self.back && !self.targets.contains(&b.pc) {
            return false;
        }
        if self.sites.get(&b.pc).is_some_and(|l| !l.contains(&back)) {
            return false;
        }
        self.out = Some((back, sp));
        if let Some((n, clock)) = self.clocks.get(self.count) {
            // clocks run by instructions, and both runs have to see the same time
            (c.icount, c.profile.tsc0) = (*n, *clock)
        }
        self.count += 1;
        if self.events.len() < MOST_EVENTS {
            let stack = (0..MOST_WORDS as u64).map(|i| word_at(c, sp + i * self.word)).collect();
            let to = led(self.s, b.pc, |r| Some(c.regs.r[r as usize & 15]));
            let regs = Box::new(c.regs.clone());
            self.events.push(Event {
                to,
                regs,
                stack,
                icount: c.icount,
                clock: c.profile.tsc0,
                removed: None,
                uses: BTreeMap::new(),
                maybe: BTreeSet::new(),
                open: BTreeSet::new(),
                seen: false,
                back,
            })
        }
        if let Some(named) = self.named.get(&b.pc).or_else(|| self.named.get(&0)) {
            let before = c.regs.clone();
            forget(&mut c.regs, self.s, *named);
            self.changed = Some(Box::new((before, c.regs.clone())))
        }
        self.left = self.count == self.last;
        if let Some(l) = self.follow.as_mut().filter(|_| !self.left && self.events.len() == self.count) {
            let n = l.entry(back).or_insert(MOST_FOLLOWED);
            self.asks = *n > 0;
            *n -= self.asks as usize
        }
        self.left || self.asks
    }
}

impl Watcher for Ear<'_> {
    fn system(&mut self, m: &mut Machine, _: &[Seen], _: &[pretend_os::machine::Flow]) {
        let from = std::mem::replace(&mut self.logged, m.sys.log.len());
        for (e, n) in m.sys.log.since(from).zip(from..) {
            match e.what {
                What::Fault { .. } if self.out.is_none() => (self.fell, self.handling) = (true, true),
                What::Call { .. } if self.handling => self.aside.push(n),
                _ => {}
            }
        }
    }
}

/// Registers that a call does not name would often be right by chance, such as the object of the caller.
/// They get values that are no addresses, a different one for each of them.
fn forget(r: &mut Regs, s: &Scene, named: RegSet) {
    let keeps = kept(s);
    for n in 0..if s.bits == 64 { 16 } else { 8 } {
        // a function that only sets the lowest byte to 0 or 1 has to change the register
        let strange = match s.bits {
            64 => 0x5a5a_5a00_5a5a_5aa5 + n as u64 * 0x100_0000_0100,
            _ => 0xfffe_00a5 + n as u64 * 0x1000,
        };
        let free = |at: Spot| at != Spot::Reg(4) && !keeps.has(at) && !named.has(at);
        if free(Spot::Reg(n)) {
            r.r[n as usize] = strange
        }
        if free(Spot::Vec(n)) {
            put_vector(r, n, &[strange; 8], 16)
        }
    }
}

/// Undoes `forget` after the call where the called function left a register alone.
fn restore(r: &mut Regs, before: &Regs, after: &Regs) {
    for n in 0..16 {
        if r.r[n as usize] == after.r[n as usize] {
            r.r[n as usize] = before.r[n as usize]
        }
        if vector(r, n)[..2] == vector(after, n)[..2] {
            put_vector(r, n, &vector(before, n), 16)
        }
    }
}

/// Connects the evaluation of a function with a machine.
struct Act<'a, 'b> {
    t: &'a mut Stage<'b>,
    like: &'a Outcome,
    n: usize,
    other: Option<String>,
    stopped: bool,
    /// It is at the call that never comes back in the original.
    left: bool,
}

impl Act<'_, '_> {
    fn compare(&mut self, f: &Func, c: &Call, to: u64, args: &[Wide]) -> Result<(), String> {
        let k = self.n;
        let given = |r: u8| c.abi.params.iter().zip(args).find(|x| x.0.at == Spot::Reg(r)).map(|x| x.1[0]);
        let to = led(self.t.s, to, given);
        let bad = |x: &mut Self, w: String| {
            x.other = Some(w.clone());
            Err(w)
        };
        let Some(e) = self.like.events.get(k) else {
            if k >= self.like.count {
                return bad(self, format!("call {} to {to:#x} is not in the original", k + 1));
            }
            return Ok(());
        };
        if e.to != to {
            let was = e.to;
            return bad(self, format!("call {} goes to {to:#x} instead of {was:#x}", k + 1));
        }
        let skip = (c.to == To::Value) as usize;
        for (i, (p, w)) in c.abi.params.iter().zip(args).enumerate() {
            let v = c.args.get(i + skip);
            if v.is_some_and(|v| matches!(f.op(*v), Op::Undef)) || p.at == Spot::Flags {
                continue;
            }
            let Some(was) = self.t.argument(e, p.at, p.ty) else { continue };
            let is_framed = self.t.alike(&was, w, p.ty);
            if is_framed && !self.t.keeps_frames() {
                continue;
            }
            if cut(&was, p.ty) != cut(w, p.ty) {
                let part = apart(&bytes(&was), &bytes(w));
                let register = matches!(p.at, Spot::Reg(_) | Spot::Vec(0..=15)) && p.ty.bytes() <= 16;
                if register
                    && e.seen
                    && !e.maybe.contains(&p.at)
                    && e.uses.get(&p.at).is_none_or(|u| u.bytes & part == 0)
                {
                    continue;
                }
                let assumed = matches!(p.at, Spot::Reg(_) | Spot::Vec(0..=15))
                    && match guess(self.t.s, to) {
                        Guess::Sure(h) => !h.reads.has(p.at),
                        _ => self.t.s.bits == 32,
                    };
                let one = Framed { call: k, to, at: p.at, ty: p.ty, was, now: *w, named: true };
                if is_framed {
                    if !assumed {
                        self.t.framed.push(one)
                    }
                    continue;
                }
                let text = one.text();
                if assumed {
                    // the function runs with this value, so it shows whether anything reads it
                    self.t.missing.get_or_insert(text);
                    continue;
                }
                return bad(self, text);
            }
        }
        Ok(())
    }

    fn address(&self, m: pretend_ssa::Mem, at: u64) -> u64 {
        at.wrapping_add(segment(&self.t.m.cpu.regs, m.space))
            & if self.t.s.bits == 64 { u64::MAX } else { u32::MAX as u64 }
    }

    /// Looks for an argument that the called function uses in the original and that this call does not give it.
    fn look(&mut self, f: &Func, c: &Call, to: u64) {
        let Some(e) = self.like.events.get(self.n) else { return };
        let skip = (c.to == To::Value) as usize;
        let word = self.t.s.word();
        // the function may have stored it there itself, which stays at its place with another stack too
        let sp = self.t.sp.wrapping_add(c.sp as u64).wrapping_sub(word as u64);
        let named = |s: &Spot, u: &Use| {
            c.abi.params.iter().enumerate().any(|(i, p)| {
                let defined = c.args.get(i + skip).is_some_and(|v| f.op(*v) != Op::Undef);
                p.at == *s && p.ty.bytes() as u32 >= u.size() && defined
            })
        };
        let (mut lucky, mut framed) = (false, vec![]);
        let mut given = |s: &Spot, u: &Use| match *s {
            _ if named(s, u) => true,
            Spot::Stack(n) => {
                lucky = true;
                let mut b = [0; 64];
                self.t.m.cpu.peek(sp.wrapping_add(n as i64 as u64), &mut b[..word]);
                let (Some(was), ty) = (e.stack.get(n as usize / word), if word == 8 { Ty::I64 } else { Ty::I32 })
                else {
                    return true;
                };
                let (was, now) = (pretend_ssa::eval::word(*was), from_bytes(&b));
                if u.bytes & apart(&bytes(&was), &b) == 0 {
                    return true;
                }
                framed.push(Framed { call: self.n, to, at: *s, ty, was, now, named: false });
                self.t.alike(&was, &now, ty)
            }
            _ => false,
        };
        let bad = e.uses.iter().find(|(s, u)| !given(s, u)).map(|(s, u)| {
            format!("call {} to {to:#x} does not get {}, which is used at {:#x}", self.n + 1, u.name(*s), u.from)
        });
        // its code tells which registers it can never read
        let guess = if e.open.is_empty() { Guess::Unsure } else { guess(self.t.s, to) };
        let can = |s: &Spot| match &guess {
            Guess::Sure(h) => h.more || h.reads.has(*s) || h.params.contains(s) && matches!(s, Spot::Stack(_)),
            _ => true,
        };
        let any = Use { bytes: 1, from: 0 };
        if e.open.iter().any(|s| can(s) && !named(s, &any)) {
            self.t.cut.insert(e.back);
        }
        self.t.lucky |= lucky;
        if bad.is_none() && self.t.keeps_frames() {
            self.t.framed.append(&mut framed)
        }
        if self.t.unnamed.is_none() {
            self.t.unnamed = bad
        }
    }
}

impl Outside for Act<'_, '_> {
    fn stack(&self) -> u64 {
        self.t.sp
    }

    fn image(&self, at: u64) -> u64 {
        self.t.slot(at)
    }

    fn reached(&mut self, b: Bb) {
        self.t.reached.insert(b);
    }

    fn load(&mut self, m: pretend_ssa::Mem, at: u64, to: &mut [u8]) -> Result<(), String> {
        let a = self.address(m, at);
        self.t.m.cpu.read(a, to).map_err(|_| format!("reads from {a:#x}, where nothing is"))
    }

    fn store(&mut self, m: pretend_ssa::Mem, at: u64, from: &[u8]) -> Result<(), String> {
        let a = self.address(m, at);
        if within(&self.t.s.hidden, a) && self.t.wrote.len() < MOST_HIDDEN {
            for b in (0..from.len() as u64).map(|k| a.wrapping_add(k)) {
                *self.t.wrote.entry(b & !7).or_insert(0) |= 1 << (b & 7)
            }
        }
        self.t.m.cpu.write(a, from).map_err(|_| format!("writes to {a:#x}, where it must not"))
    }

    fn call(&mut self, f: &Func, c: &Call, args: &[Wide]) -> Result<Vec<Wide>, String> {
        let word = self.t.s.word();
        let (to, args) = match c.to {
            To::Code(a) => (a, args),
            To::Import(a) => (word_of_slot(self.t, a), args),
            To::Value => (args.first().map_or(0, |w| w[0]), args.get(1..).unwrap_or(&[])),
        };
        self.compare(f, c, to, args)?;
        let from = self.t.base.regs.clone();
        let sp = self.t.sp.wrapping_add(c.sp as u64).wrapping_sub(word as u64);
        // what is left there can also depend on its address, such as a cookie
        let (own, sp) = (sp, if self.t.other_stack { sp.wrapping_sub(ANOTHER) } else { sp });
        if self.t.depths.len() < MOST_EVENTS {
            self.t.depths.push(sp)
        }
        self.t.stir(sp);
        let m = &mut self.t.m;
        if self.t.other_stack && c.abi.more {
            // new code passes the words that such a call does not name as well
            let home = if self.t.s.bits == 64 && self.t.s.windows { 4 } else { 0 };
            let mut b = [0; MOST_WORDS * 8];
            let n = m.cpu.peek(own.wrapping_add(word as u64), &mut b[..(home + MOST_PASSED) * word]);
            m.cpu.poke(sp.wrapping_add(word as u64), &b[..n]);
        }
        let system = m.cpu.regs.fx & SYSTEM_FLAGS;
        m.cpu.regs = (*from).clone();
        m.cpu.regs.fx = m.cpu.regs.fx & !SYSTEM_FLAGS | system;
        m.cpu.regs.r[4] = sp;
        forget(&mut m.cpu.regs, self.t.s, RegSet::default());
        for (p, w) in c.abi.params.iter().zip(args) {
            let r = &mut m.cpu.regs;
            match p.at {
                Spot::Reg(n) => r.r[n as usize & 15] = cut(w, p.ty)[0],
                Spot::Vec(n) => put_vector(r, n, w, p.ty.bytes() as usize),
                Spot::Mask(n) => r.r[reg::K0 as usize + (n & 7) as usize] = cut(w, p.ty)[0],
                Spot::Stack(n) => {
                    let a = sp.wrapping_add(n as i64 as u64);
                    m.cpu.write(a, &bytes(w)[..p.ty.bytes() as usize]).map_err(|_| "the stack is full")?
                }
                _ => {}
            }
        }
        self.look(f, c, to);
        let (gate, m) = (self.t.aid, &mut self.t.m);
        m.cpu.write(sp, &gate.to_le_bytes()[..word]).map_err(|_| "the stack is full")?;
        m.cpu.regs.pc = to;
        if let Some(e) = self.like.events.get(self.n) {
            (m.cpu.icount, m.cpu.profile.tsc0) = (e.icount, e.clock)
        }
        self.n += 1;
        if self.like.how == How::Left && self.n == self.like.count {
            self.left = true;
            return Err(format!("the call to {to:#x} does not come back"));
        }
        let (thread, end) = (thread_of(&m.cpu), m.cpu.icount.saturating_add(self.t.limit));
        loop {
            m.pass = true;
            match m.run(end) {
                Stop::Break if m.cpu.regs.at() == gate && thread_of(&m.cpu) == thread && m.cpu.regs.sp() > sp => break,
                Stop::Break | Stop::Event | Stop::Watch { .. } | Stop::Ticks(_) => {}
                Stop::Ended => {
                    self.stopped = self.t.m.sys.ended.as_ref().is_some_and(|e| e.crash.is_none());
                    self.t.ends_alone(self.like, self.n);
                    return Err(format!("the program ends in the call to {to:#x}"));
                }
                _ => return Err(format!("the call to {to:#x} does not come back")),
            }
        }
        let after = m.cpu.regs.clone();
        let removed = after.sp().wrapping_sub(sp).wrapping_sub(word as u64);
        let right = match self.like.events.get(self.n - 1).and_then(|e| e.removed) {
            Some(n) if c.abi.loose => n,
            _ => c.abi.pops as u64,
        };
        if removed != right {
            return Err(format!("the function at {to:#x} removes {removed} bytes of arguments, not {right}"));
        }
        Ok(c.abi.rets.iter().map(|p| self.t.read(&after, p.at, p.ty)).collect())
    }

    fn native(&mut self, f: &Func, n: &Native, args: &[Wide]) -> Result<Vec<Wide>, String> {
        let place = self.t.aid + PAGE;
        let base = self.t.base.regs.clone();
        let m = &mut self.t.m;
        let mut i = Decoder::with_ip(f.bits, &n.code, n.at, DecoderOptions::NONE).decode();
        let x87 = m.cpu.regs.x87;
        // what instructions and calls before did to the flags of the system stays
        let system = m.cpu.regs.fx & SYSTEM_FLAGS;
        m.cpu.regs = (*base).clone();
        m.cpu.regs.x87 = x87;
        m.cpu.regs.fx = m.cpu.regs.fx & !SYSTEM_FLAGS | system;
        // the stack is only the way that these two take
        match n.code[..] {
            [0x9c] => return Ok(vec![word(m.cpu.regs.eflags())]),
            [0x9d] => {
                let v = args.first().map_or(0, |w| w[0]);
                m.cpu.regs.fx = m.cpu.regs.fx & !SYSTEM_FLAGS | v & SYSTEM_FLAGS;
                return Ok(vec![]);
            }
            _ => {}
        }
        for (at, w) in n.ins.iter().zip(args) {
            give(&mut m.cpu.regs, &i, *at, w)
        }
        let words = n.ins.iter().zip(args).filter_map(|(p, w)| match p {
            Place::Fixed(Spot::Stack(at)) => Some((*at, w[0])),
            _ => None,
        });
        let words: Vec<(i32, u64)> = words.collect();
        if !words.is_empty() {
            // below everything that the function keeps on its stack, as for a call
            let used = f.insts.iter().filter_map(|i| match i.op {
                Op::Stack(n) if n > -(1 << 20) => Some(n),
                _ => None,
            });
            let low = used.chain([f.low, 0]).min().unwrap_or(0);
            let sp = (self.t.sp.wrapping_add(low as u64) & !15).wrapping_sub(0x100);
            for (at, w) in words {
                m.cpu.write(sp.wrapping_add(at as i64 as u64), &w.to_le_bytes()).map_err(|_| "the stack is full")?
            }
            m.cpu.regs.r[4] = sp
        }
        let mut code = n.code.clone();
        if let Some(k) = n.ins.iter().position(|p| matches!(p, Place::Address(_))) {
            let named = |r: u8| {
                (0..i.op_count()).any(|k| {
                    i.op_kind(k) == OpKind::Register && i.op_register(k).is_gpr() && number(i.op_register(k)) == r
                }) || n.ins.iter().chain(n.outs.iter().map(|o| &o.0)).any(|p| *p == Place::Fixed(Spot::Reg(r)))
            };
            let free = [3, 1, 6, 7, 2, 0, 5].into_iter().find(|r| !named(*r)).ok_or("no register is free")?;
            let all = if f.bits == 64 { Register::RAX } else { Register::EAX };
            i.set_memory_base(all + free as u32);
            if !i.is_vsib() {
                i.set_memory_index(Register::None)
            }
            i.set_memory_displacement64(0);
            i.set_memory_displ_size(0);
            m.cpu.regs.r[free as usize] = args[k][0];
            let mut e = Encoder::new(f.bits);
            e.encode(&i, place).map_err(|e| e.to_string())?;
            code = e.take_buffer()
        }
        m.cpu.poke(place, &code);
        m.cpu.regs.pc = place;
        m.pass = true;
        let end = m.cpu.icount + 1;
        let r = m.run(end);
        if matches!(r, Stop::Ended) {
            self.stopped = m.sys.ended.as_ref().is_some_and(|e| e.crash.is_none());
            return Err(format!("the program ends at {:#x}", n.at));
        }
        if !matches!(r, Stop::Limit) || m.cpu.regs.pc != place + code.len() as u64 {
            return Err(format!("the instruction at {:#x} fails", n.at));
        }
        Ok(n.outs.iter().map(|(at, ty)| take(&m.cpu.regs, &i, *at, *ty)).collect())
    }
}

fn word_of_slot(t: &mut Stage, slot: u64) -> u64 {
    if t.s.is_slot(slot) {
        word_at(&mut t.m.cpu, slot)
    } else {
        slot
    }
}

fn number(r: Register) -> u8 {
    r.full_register().number() as u8
}

fn high(r: Register) -> u32 {
    8 * matches!(r, Register::AH | Register::BH | Register::CH | Register::DH) as u32
}

/// Where the machine keeps a vector register.
fn slot_of(n: u8) -> usize {
    let n = n as usize & 31;
    if n < 16 {
        n
    } else {
        reg::V16 as usize + n - 16
    }
}

pub(super) fn vector(r: &Regs, n: u8) -> Wide {
    let [a, b] = r.zmm(slot_of(n));
    std::array::from_fn(|i| if i < 4 { a.0[i] } else { b.0[i - 4] })
}

/// The first 16 bytes that are not the same, one bit for each.
pub(super) fn apart(a: &[u8], b: &[u8]) -> u16 {
    a.iter().zip(b).take(16).enumerate().fold(0, |n, (i, (a, b))| n | ((a != b) as u16) << i)
}

/// Changes the first bytes of a vector register.
pub(super) fn put_vector(r: &mut Regs, n: u8, w: &Wide, len: usize) {
    let mut all = bytes(&vector(r, n));
    all[..len].copy_from_slice(&bytes(w)[..len]);
    let w = from_bytes(&all);
    r.set_zmm(slot_of(n), [V(std::array::from_fn(|i| w[i])), V(std::array::from_fn(|i| w[i + 4]))])
}

fn give(r: &mut Regs, i: &Instruction, at: Place, w: &Wide) {
    let reg = match at {
        Place::Operand(n) => i.op_register(n as u32),
        Place::Fixed(Spot::Reg(n)) => return r.r[n as usize & 15] = w[0],
        Place::Fixed(Spot::Vec(n)) => Register::ZMM0 + n as u32,
        Place::Fixed(Spot::Mask(n)) => Register::K0 + n as u32,
        Place::Fixed(Spot::Flags) => return r.set_arith(w[0]),
        _ => return,
    };
    if reg.is_gpr() {
        let m = mask(reg.size() as u8) << high(reg);
        let all = &mut r.r[number(reg) as usize];
        *all = *all & !m | w[0] << high(reg) & m
    } else if reg.is_k() {
        r.r[reg::K0 as usize + reg.number()] = w[0]
    } else {
        put_vector(r, reg.number() as u8, w, reg.size())
    }
}

fn take(r: &Regs, i: &Instruction, at: Place, ty: Ty) -> Wide {
    let w = match at {
        Place::Operand(n) => {
            let reg = i.op_register(n as u32);
            if reg.is_gpr() {
                word(r.r[number(reg) as usize] >> high(reg))
            } else if reg.is_k() {
                word(r.r[reg::K0 as usize + reg.number()])
            } else {
                vector(r, reg.number() as u8)
            }
        }
        Place::Fixed(Spot::Reg(n)) => word(r.r[n as usize & 15]),
        Place::Fixed(Spot::Vec(n)) => vector(r, n),
        Place::Fixed(Spot::Mask(n)) => word(r.r[reg::K0 as usize + (n & 7) as usize]),
        Place::Fixed(Spot::Flags) => word(r.arith()),
        _ => word(0),
    };
    cut(&w, ty)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clean::abi::conv;
    use crate::engine::{Engine, Roots};
    use crate::session::Session;
    use pretend_core::mem::shared_key;
    use pretend_ssa::{Abi, Build, Effects, Part, Val, ENTRY};
    use serde_json::json;

    /// Where the function begins that is compared.
    const AT: u64 = 0x401040;
    /// mov edi, 1; call 401040h
    const CALLS: &[u8] = &[0xbf, 1, 0, 0, 0, 0xe8, 0x36, 0, 0, 0];
    /// xor edi, edi; mov eax, 60; syscall
    const EXIT: &[u8] = &[0x31, 0xff, 0xb8, 60, 0, 0, 0, 0x0f, 0x05];
    const RET: &[u8] = &[0xc3];

    /// Runs a small program to its end. Its parts are given with their places from 401000h on.
    fn tiny(bits: u32, parts: &[(usize, &[u8])]) -> (Engine, Session, Arc<Scene>) {
        let mut code = vec![0xcc; 0xc0];
        parts.iter().for_each(|(at, b)| code[*at..*at + b.len()].copy_from_slice(b));
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"raw": true, "bits": bits, "file": {"name": "tiny"}});
        let mut s = crate::open::open(&e, "s1", &a, code).unwrap().0;
        s.cmd_run(&json!({})).unwrap();
        let tip = s.line.branch(0).tip();
        let scene = s.scene(tip, None).unwrap();
        (e, s, scene)
    }

    fn first_call(s: &mut Session, scene: &Scene) -> Start {
        s.arrivals(scene.at, &[AT], 1).unwrap();
        Start { snap: s.clean.seen.all[&AT][0].snap.clone(), what: String::new(), random: false }
    }

    /// Runs the original in its first call and goes on with what it did.
    fn staged<T>(
        bits: u32,
        parts: &[(usize, &[u8])],
        ret: Option<Ty>,
        look: impl FnOnce(&mut Stage, &Func, &Outcome) -> T,
    ) -> T {
        let (_e, mut s, scene) = tiny(bits, parts);
        let start = first_call(&mut s, &scene);
        let f = Func { abi: conv(bits, false).abi(&[], ret), ..Func::new(AT, bits) };
        let mut t = Stage::new(&scene, AT, &start, &f, PAGE, false, &s.brake).unwrap();
        let was = t.original(&f);
        assert_eq!(was.how, How::Back);
        t.read_later();
        look(&mut t, &f, &was)
    }

    /// Calls 401060h with these arguments.
    fn call(b: &mut Build, abi: Abi, args: Vec<Val>) {
        b.f.calls.push(Call { to: To::Code(0x401060), abi, args, sp: 0, effects: Effects::ALL });
        b.effect(Op::Call(b.f.calls.len() as u32 - 1));
    }

    fn against(t: &mut Stage, f: &Func, was: &Outcome, new: &[u8]) -> String {
        let now = t.emitted(f, &Emitted { bytes: new.to_vec(), ..Emitted::default() }, was).unwrap();
        t.differs(f, was, &now, true).unwrap_or_default()
    }

    /// How new machine code differs from the original in a program.
    fn differs(parts: &[(usize, &[u8])], new: &[u8]) -> String {
        staged(64, parts, None, |t, f, was| against(t, f, was, new))
    }

    fn differs_from(old: &[u8], new: &[u8]) -> String {
        differs(&[(0, CALLS), (10, EXIT), (0x40, old)], new)
    }

    /// Maps a page with rights to read and write, calls 401040h with 1 and ends.
    fn maps(at: u64, flags: u8) -> Vec<u8> {
        // mov eax, 9; mov rdi, AT; mov esi, 1000h; mov edx, 3
        let first = [&[0xb8, 9, 0, 0, 0, 0x48, 0xbf][..], &at.to_le_bytes(), &[0xbe, 0, 0x10, 0, 0, 0xba, 3, 0, 0, 0]];
        // mov r10d, FLAGS; mov r8d, -1; xor r9d, r9d; syscall; mov edi, 1; call 401040h
        let last = [0x41, 0xba, flags, 0, 0, 0, 0x41, 0xb8, 0xff, 0xff, 0xff, 0xff, 0x45, 0x31, 0xc9, 0x0f, 0x05];
        [&first.concat()[..], &last, &[0xbf, 1, 0, 0, 0, 0xe8, 0x0c, 0, 0, 0], EXIT].concat()
    }

    /// mov [500000h], edi
    const STORES: &[u8] = &[0x89, 0x3c, 0x25, 0, 0, 0x50, 0];

    #[test]
    fn modes_that_the_caller_relies_on_are_compared() {
        assert_eq!(differs_from(RET, RET), "");
        // std; ret
        let text = differs_from(RET, &[0xfd, 0xc3]);
        assert!(text.contains("flags for directions and interrupts as 0x400 instead of 0x0"), "{text}");
        // sub rsp, 8; mov dword [rsp], N; ldmxcsr or fldcw [rsp]; add rsp, 8; ret
        let sets = |n: u16, load: &[u8]| {
            let [a, b] = n.to_le_bytes();
            let first = [0x48, 0x83, 0xec, 8, 0xc7, 0x04, 0x24, a, b, 0, 0];
            differs_from(RET, &[&first[..], load, &[0x48, 0x83, 0xc4, 8, 0xc3]].concat())
        };
        let (vector, x87): (&[u8], &[u8]) = (&[0x0f, 0xae, 0x14, 0x24], &[0xd9, 0x2c, 0x24]);
        let text = sets(0x9f80, vector);
        assert!(text.contains("the modes in mxcsr as 0x9f80 instead of 0x1f80"), "{text}");
        // that something was rounded is no mode
        assert_eq!(sets(0x1fa0, vector), "");
        let text = sets(0x27f, x87);
        assert!(text.contains("the control word of x87 as 0x27f instead of 0x37f"), "{text}")
    }

    #[test]
    fn a_call_that_fills_memory_ends_early() {
        // xor edi, edi; mov esi, 10000000h; mov edx, 3; mov r10d, 22h; or r8, -1; xor r9d, r9d; mov eax, 9; syscall
        let maps: &[u8] = &[
            0x31, 0xff, 0xbe, 0, 0, 0, 0x10, 0xba, 3, 0, 0, 0, 0x41, 0xba, 0x22, 0, 0, 0, 0x49, 0x83, 0xc8, 0xff, 0x45,
            0x31, 0xc9, 0xb8, 9, 0, 0, 0, 0x0f, 0x05,
        ];
        // mov rdi, rax; mov ecx, 10000000h; mov al, 1; rep stosb; ret
        let fills: &[u8] = &[0x48, 0x89, 0xc7, 0xb9, 0, 0, 0, 0x10, 0xb0, 1, 0xf3, 0xaa, 0xc3];
        let (_e, mut s, scene) = tiny(64, &[(0, CALLS), (10, EXIT), (0x40, &[maps, fills].concat())]);
        let start = first_call(&mut s, &scene);
        let f = Func { abi: conv(64, false).abi(&[], None), ..Func::new(AT, 64) };
        let mut t = Stage::new(&scene, AT, &start, &f, PAGE, false, &s.brake).unwrap();
        let was = t.original(&f);
        assert_eq!(Stage::is_usable(&was), Err(BIG.to_string()));
        assert!(was.dirty.len() as u64 <= MOST_USED)
    }

    #[test]
    fn numbers_further_down_on_the_x87_stack_are_compared() {
        // fld1; fldz; ret, and fldz; fldz; ret
        let (one, zero) = (&[0xd9, 0xe8, 0xd9, 0xee, 0xc3], &[0xd9, 0xee, 0xd9, 0xee, 0xc3]);
        assert_eq!(differs_from(one, one), "");
        assert_eq!(differs_from(one, zero), "leaves another number in st1")
    }

    #[test]
    fn upper_parts_of_vectors_count_if_the_caller_uses_them() {
        // vpcmpeqd ymm1, ymm1, ymm1; call 401040h
        let start: &[u8] = &[0xc5, 0xf5, 0x76, 0xc9, 0xe8, 0x37, 0, 0, 0];
        // vmovups [4010a0h], ymm1
        let reads: &[u8] = &[0xc5, 0xfc, 0x11, 0x0c, 0x25, 0xa0, 0x10, 0x40, 0];
        // vzeroupper; ret
        let new = [0xc5, 0xf8, 0x77, 0xc3];
        let text = differs(&[(0, start), (9, reads), (18, EXIT), (0x40, RET)], &new);
        assert_eq!(text, "changes the upper part of xmm1, which the caller still uses at 0x401009");
        // vzeroupper in the caller
        let clears: &[u8] = &[0xc5, 0xf8, 0x77];
        assert_eq!(differs(&[(0, start), (9, clears), (12, reads), (21, EXIT), (0x40, RET)], &new), "");
        assert_eq!(differs(&[(0, start), (9, EXIT), (0x40, RET)], &new), "");
        // vpcmpeqd ymm1, ymm1, ymm1, and vinsertf128 ymm1, ymm1, xmm2, 1, and vmovups [rsp-40h], ymm1
        let ignore: [&[u8]; 3] =
            [&start[..4], &[0xc4, 0xe3, 0x75, 0x18, 0xca, 1], &[0xc5, 0xfc, 0x11, 0x4c, 0x24, 0xc0]];
        for code in [[ignore[0], reads], [ignore[1], reads], [ignore[2], clears]] {
            let code = [&code.concat()[..], EXIT].concat();
            assert_eq!(differs(&[(0, start), (9, &code), (0x40, RET)], &new), "")
        }
    }

    #[test]
    fn registers_from_16_on_are_compared_as_a_whole() {
        staged(64, &[(0, CALLS), (10, EXIT), (0x40, RET)], None, |t, f, was| {
            let mut regs = was.regs.clone();
            // the first 16 bytes of xmm1 are known to conventions
            [1, 17].into_iter().for_each(|n| put_vector(&mut regs, n, &word(5), 16));
            let mut u = Upper::new(&regs, 64);
            assert_eq!(u.open, BTreeSet::from([Spot::Vec(17)]));
            // vmovdqu64 [4010a0h], xmm17
            let at = t.aid;
            t.m.cpu.poke(at, &[0x62, 0xe1, 0xfe, 0x08, 0x7f, 0x0c, 0x25, 0xa0, 0x10, 0x40, 0]);
            assert!(!u.step(&t.m.cpu, at));
            assert_eq!(u.found, BTreeMap::from([(Spot::Vec(17), (16, at))]));
            t.later = u.found;
            let text = format!("changes xmm17, which the caller still uses at {at:#x}");
            assert_eq!((t.modes(f, &regs, &regs), t.modes(f, &regs, &was.regs)), (None, Some(text)));
            // vmovdqu32 zmm17{k1}, [rsi] needs the old value only if a lane is missing in k1
            t.m.cpu.poke(at, &[0x62, 0xe1, 0x7e, 0x49, 0x6f, 0x0e]);
            for (mask, found) in [(0xffff, 0), (0x7fff, 1)] {
                t.m.cpu.regs.r[reg::K0 as usize + 1] = mask;
                let mut u = Upper::new(&regs, 64);
                assert!(!u.step(&t.m.cpu, at));
                assert_eq!(u.found.len(), found)
            }
        })
    }

    #[test]
    fn registers_of_avx_512_are_kept_if_the_function_says_so() {
        staged(64, &[(0, CALLS), (10, EXIT), (0x40, RET)], None, |t, f, was| {
            assert!(RegSet::RARE.without(t.spared(was)).is_empty());
            let mut now = t.emitted(f, &Emitted { bytes: RET.to_vec(), ..Emitted::default() }, was).unwrap();
            put_vector(&mut now.regs, 17, &[0, 0, 0, 0, 0, 0, 0, 1], 64);
            now.regs.r[reg::K0 as usize + 3] = 1;
            let changed = [Spot::Vec(17), Spot::Mask(3)];
            let all: RegSet = changed.into_iter().collect();
            assert_eq!(RegSet::RARE.without(t.spared(&now)), all);
            assert_eq!(t.habits(f, &now), None);
            for at in changed {
                let mut f = f.clone();
                f.abi.keeps.add(at);
                assert_eq!(t.habits(&f, &now), Some(format!("changes {at}, which it has to keep")));
                assert_eq!(t.habits(&f, was), None)
            }
        })
    }

    #[test]
    fn a_wrong_argument_in_a_vector_register_is_no_unused_one() {
        // call 401060h; ret
        let calls: &[u8] = &[0xe8, 0x1b, 0, 0, 0, 0xc3];
        // movss [4010a0h], xmm4; ret
        let reads: &[u8] = &[0xf3, 0x0f, 0x11, 0x24, 0x25, 0xa0, 0x10, 0x40, 0, 0xc3];
        let of = |at: Spot, callee: &[u8]| {
            staged(64, &[(0, CALLS), (10, EXIT), (0x40, calls), (0x60, callee)], None, |t, f, _| {
                let mut f = f.clone();
                let mut b = Build::new(&mut f, ENTRY);
                let v = b.con(Ty::I64, 5);
                call(&mut b, Abi { params: vec![Part { at, ty: Ty::I64 }], ..conv(64, false).abi(&[], None) }, vec![v]);
                f.block_mut(ENTRY).end = End::Ret(vec![]);
                let was = t.original(&f);
                t.values(&f, &was).other
            })
        };
        let text = |at: &str| Some(format!("call 1 to 0x401060 gets {at} = 0x5 instead of 0x0"));
        assert_eq!(of(Spot::Vec(4), reads), text("xmm4"));
        assert_eq!(of(Spot::Vec(4), RET), None);
        // nothing follows what a function does with this one
        assert_eq!(of(Spot::Vec(17), RET), text("xmm17"))
    }

    #[test]
    fn instructions_get_words_on_the_stack_and_the_flags_of_the_system() {
        // call 401060h; ret
        let calls: &[u8] = &[0xe8, 0x1b, 0, 0, 0, 0xc3];
        staged(64, &[(0, CALLS), (10, EXIT), (0x40, calls), (0x60, RET)], None, |t, f, _| {
            let mut f = f.clone();
            let (flags, eax) = (Place::Fixed(Spot::Flags), Place::Operand(0));
            let mut b = Build::new(&mut f, ENTRY);
            let native = |b: &mut Build, code: &[u8], ins: Vec<Place>, args: Vec<Val>, outs: Vec<(Place, Ty)>| {
                let effects = Effects::ALL;
                b.f.natives.push(Native { code: code.to_vec(), at: AT, ins, args, outs, effects });
                b.effect(Op::Native(b.f.natives.len() as u32 - 1))
            };
            let (id, seven) = (b.con(Ty::I32, 0x20_0200), b.con(Ty::I64, 7));
            // popf
            native(&mut b, &[0x9d], vec![flags], vec![id], vec![]);
            // mov eax, [rsp+28h]
            let stack = vec![Place::Fixed(Spot::Stack(0x28))];
            let read = native(&mut b, &[0x8b, 0x44, 0x24, 0x28], stack, vec![seven], vec![(eax, Ty::I32)]);
            call(&mut b, conv(64, false).abi(&[], None), vec![]);
            // pushf
            let now = native(&mut b, &[0x9c], vec![], vec![], vec![(flags, Ty::I32)]);
            let rets = vec![b.get(read, 0, Ty::I32), b.get(now, 0, Ty::I32)];
            f.block_mut(ENTRY).end = End::Ret(rets);
            f.abi.rets = [0, 2].map(|n| Part { at: Spot::Reg(n), ty: Ty::I32 }).to_vec();
            let was = t.original(&f);
            let o = t.values(&f, &was);
            assert_eq!((o.how, o.other, o.rets[0][0]), (How::Back, None, 7));
            assert_eq!(o.rets[1][0] & SYSTEM_FLAGS, 0x20_0200)
        })
    }

    #[test]
    fn calls_to_the_system_are_compared() {
        // mov eax, 37; syscall; ret
        let alarm: &[u8] = &[0xb8, 37, 0, 0, 0, 0x0f, 0x05, 0xc3];
        // mov edi, 2, and mov rdi, 500000001h
        let (two, wide) = (&[0xbf, 2, 0, 0, 0][..], &[0x48, 0xbf, 1, 0, 0, 0, 5, 0, 0, 0][..]);
        assert_eq!(differs_from(alarm, alarm), "");
        let text = differs_from(alarm, &[two, alarm].concat());
        assert_eq!(text, "asks the system for alarm(seconds=2) instead of alarm(seconds=1)");
        // the system only looks at 32 bits
        assert_eq!(differs_from(alarm, &[wide, alarm].concat()), "");
        assert_eq!(differs_from(alarm, RET), "does not ask the system for alarm(seconds=1)");
        assert_eq!(differs_from(RET, alarm), "asks the system for alarm(seconds=1), the original does not")
    }

    #[test]
    fn descriptions_of_arguments_are_the_same_with_other_places_in_the_frame() {
        staged(64, &[(0, CALLS), (10, EXIT), (0x40, RET)], None, |t, _, _| {
            let [a, b] = [0x40, 0x80].map(|n| format!("fd=3, at={:#x}, size=8", t.sp - n));
            assert!(t.is_same_text(&a, &b) && !t.is_same_text(&a, &b.replace("size=8", "size=9")));
            assert!(!t.is_same_text(&a, &format!("{a}, more=1")) && !t.is_same_text(&a, "fd=3, at=0x500000, size=8"))
        })
    }

    #[test]
    fn shared_memory_is_compared() {
        // MAP_SHARED | MAP_FIXED | MAP_ANONYMOUS
        let start = maps(0x500000, 0x31);
        let parts = |old| [(0, &start[..]), (0x40, old)];
        let old = [STORES, RET].concat();
        assert_eq!(differs(&parts(&old), &old), "");
        assert_eq!(differs(&parts(&old), RET), "leaves 0x0 at 0x500000 instead of 0x1");
        // mov eax, 11; mov edi, 500000h; mov esi, 1000h; syscall; ret
        let unmaps: &[u8] = &[0xb8, 11, 0, 0, 0, 0xbf, 0, 0, 0x50, 0, 0xbe, 0, 0x10, 0, 0, 0x0f, 0x05, 0xc3];
        let old = [STORES, unmaps].concat();
        assert_eq!(differs(&parts(&old), &old), "");
        let text = differs(&parts(&old), unmaps);
        assert_eq!(text, "leaves 0x0 instead of 0x1 at +0x0 in shared memory that it unmapped");
        // mov eax, 10; mov edi, 500000h; mov esi, 1000h; mov edx, 1; syscall; ret
        let protects: &[u8] =
            &[0xb8, 10, 0, 0, 0, 0xbf, 0, 0, 0x50, 0, 0xbe, 0, 0x10, 0, 0, 0xba, 1, 0, 0, 0, 0x0f, 0x05, 0xc3];
        let old = [STORES, protects].concat();
        assert_eq!(differs(&parts(&old), protects), "leaves 0x0 at 0x500000 instead of 0x1");
        assert_eq!(object_of(shared_key(5, 7)), (5, 7 * PAGE))
    }

    #[test]
    fn rights_of_memory_are_compared() {
        // MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS
        let start = maps(0x500000, 0x32);
        // mov eax, 10; mov edi, 500000h; mov esi, 1000h; mov edx, RIGHTS; syscall; ret
        let with = |rights: u8| {
            let first = [0xb8, 10, 0, 0, 0, 0xbf, 0, 0, 0x50, 0, 0xbe, 0, 0x10, 0, 0, 0xba, rights];
            [&first[..], &[0, 0, 0, 0x0f, 0x05, 0xc3]].concat()
        };
        let of = |new: u8| differs(&[(0, &start), (0x40, &with(1))], &with(new));
        assert_eq!(of(1), "");
        assert!(of(3).starts_with("leaves the memory at 0x500000 rw"), "{}", of(3))
    }

    #[test]
    fn memory_close_to_the_stack_is_compared() {
        let (_e, s, _) = tiny(64, &[(0, CALLS), (10, EXIT), (0x40, RET)]);
        let at = s.m.cpu.mem.region(s.m.cpu.regs.sp()).unwrap().start - PAGE;
        // mov rax, AT; mov [rax], edi; ret
        let old = [&[0x48, 0xb8][..], &at.to_le_bytes(), &[0x89, 0x38, 0xc3]].concat();
        let start = maps(at, 0x32);
        assert_eq!(differs(&[(0, &start), (0x40, &old)], RET), format!("leaves 0x0 at {at:#x} instead of 0x1"))
    }

    #[test]
    fn a_number_in_the_range_of_the_frame_is_no_address() {
        // call 401040h; xor ebx, ebx; mov eax, 1; int 80h
        let start: &[u8] = &[0xe8, 0x3b, 0, 0, 0, 0x31, 0xdb, 0xb8, 1, 0, 0, 0, 0xcd, 0x80];
        let sp = tiny(32, &[(0, start), (0x40, RET)]).1.m.cpu.regs.sp() as u32;
        let of = |old: &[u8], new: &[u8]| {
            staged(32, &[(0, start), (0x40, old)], Some(Ty::I32), |t, f, was| against(t, f, was, new))
        };
        // mov eax, N; ret, and lea eax, [esp-N]; ret
        let number = |n: u32| [&[0xb8][..], &(sp - n).to_le_bytes(), RET].concat();
        let place = |n: i32| [&[0x8d, 0x84, 0x24][..], &(-n).to_le_bytes(), RET].concat();
        assert_eq!(of(&number(0x100), &number(0x100)), "");
        assert!(of(&number(0x100), &number(0x110)).contains(" instead of "));
        assert_eq!(of(&place(0x100), &place(0x200)), "")
    }

    #[test]
    fn only_addresses_in_another_form_depend_on_the_place_of_the_stack() {
        // lea rax, [rsp-100h]; not rax; mov [4010a0h], rax; ret
        let first: &[u8] = &[0x48, 0x8d, 0x84, 0x24, 0, 0xff, 0xff, 0xff];
        let last: &[u8] = &[0x48, 0x89, 4, 0x25, 0xa0, 0x10, 0x40, 0, 0xc3];
        // mov qword [4010a0h], 1234h; ret
        let new = [0x48, 0xc7, 4, 0x25, 0xa0, 0x10, 0x40, 0, 0x34, 0x12, 0, 0, 0xc3];
        let of = |old: &[u8]| {
            staged(64, &[(0, CALLS), (10, EXIT), (0x40, old)], None, |t, f, was| {
                t.unset = t.placed(f, was).0;
                (t.unset.contains(&0x4010a0), against(t, f, was, &new))
            })
        };
        let (plain, text) = of(&[first, last].concat());
        assert!(!plain && text.starts_with("leaves 0x1234 at 0x4010a0"), "{text}");
        assert!(of(&[first, &[0x48, 0xf7, 0xd0], last].concat()).0)
    }

    #[test]
    fn an_address_has_its_place_if_the_frame_is_the_one_of_the_original() {
        // sub rsp, 18h; lea rdi, [rsp+8]; call 401060h; add rsp, 18h; ret, and mov [4010a0h], rdi; ret
        let passes: &[u8] =
            &[0x48, 0x83, 0xec, 0x18, 0x48, 0x8d, 0x7c, 0x24, 8, 0xe8, 0x12, 0, 0, 0, 0x48, 0x83, 0xc4, 0x18, 0xc3];
        let stores: &[u8] = &[0x48, 0x89, 0x3c, 0x25, 0xa0, 0x10, 0x40, 0, 0xc3];
        let (_e, mut s, scene) = tiny(64, &[(0, CALLS), (10, EXIT), (0x40, passes), (0x60, stores)]);
        let l = s.lifted(&scene, AT).unwrap();
        let start = first_call(&mut s, &scene);
        let mut wrong = (*l.f).clone();
        let c = wrong.calls.iter().find(|c| c.to == To::Code(0x401060)).unwrap();
        let v = c.args[c.abi.params.iter().position(|p| p.at == Spot::Reg(7)).unwrap()];
        let Op::Stack(n) = wrong.op(v) else { panic!("{:?}", wrong.op(v)) };
        wrong.insts[v.0 as usize].op = Op::Stack(n - 8);
        let mut t = Stage::new(&scene, AT, &start, &l.f, PAGE, false, &s.brake).unwrap();
        t.exact = is_fixed(&l.raw);
        let was = t.original(&l.f);
        let mut of = |f: &Func| {
            let now = t.values(f, &was);
            t.differs(f, &was, &now, false).unwrap_or_default()
        };
        assert_eq!(of(&l.f), "");
        let text = of(&wrong);
        assert!(text.starts_with("call 1 to 0x401060 gets rdi = "), "{text}");
        // the context of an exception is somewhere else, and its address may be the one that is passed
        let was = Outcome { fell: true, ..was };
        let now = t.values(&wrong, &was);
        assert_eq!(t.differs(&wrong, &was, &now, false), None)
    }

    #[test]
    fn what_the_system_asks_for_an_exception_does_not_count() {
        // mov eax, 13; mov edi, 4; mov esi, 4010a0h; xor edx, edx; mov r10d, 8; syscall; mov edi, 1; call 401040h
        let start = [
            &[0xb8, 13, 0, 0, 0, 0xbf, 4, 0, 0, 0, 0xbe, 0xa0, 0x10, 0x40, 0, 0x31, 0xd2][..],
            &[0x41, 0xba, 8, 0, 0, 0, 0x0f, 0x05, 0xbf, 1, 0, 0, 0, 0xe8, 0x1d, 0, 0, 0],
            EXIT,
        ];
        // getpid, before and after call 401060h; ret
        let asks: &[u8] = &[0xb8, 39, 0, 0, 0, 0x0f, 0x05];
        let system = [asks, &[0xe8, 0xd4, 0xff, 0xff, 0xff], asks, RET].concat();
        // mov eax, 15; syscall
        let back: &[u8] = &[0xb8, 15, 0, 0, 0, 0x0f, 0x05];
        // SA_RESTORER and SA_SIGINFO
        let action = [0x40_1080u64, 0x0400_0004, 0x40_1098, 0].map(u64::to_le_bytes).concat();
        // add qword [rdx+168], 2, which goes on behind ud2
        let next: &[u8] = &[0x48, 0x83, 0x82, 0xa8, 0, 0, 0, 2];
        // mov edi, 1; mov eax, 37; syscall
        let alarm: &[u8] = &[0xbf, 1, 0, 0, 0, 0xb8, 37, 0, 0, 0, 0x0f, 0x05];
        let of = |handler: &[&[u8]], new: &[&[u8]]| {
            let (start, handler) = (start.concat(), handler.concat());
            let ud2: &[u8] = &[0x0f, 0x0b, 0xc3];
            let parts: [(usize, &[u8]); 6] =
                [(0, &start), (0x40, ud2), (0x60, &handler), (0x80, &system), (0x98, back), (0xa0, &action)];
            let (_e, mut s, scene) = tiny(64, &parts);
            let first = first_call(&mut s, &scene);
            // the code that calls the handler counts as a library, and the way back as unknown
            let mut scene = (*scene).clone();
            scene.code = vec![(0x40_1000, 0x40_1080, Area::Program), (0x40_1080, 0x40_1098, Area::Library)];
            let f = Func { abi: conv(64, false).abi(&[], None), ..Func::new(AT, 64) };
            let mut t = Stage::new(&scene, AT, &first, &f, PAGE, false, &s.brake).unwrap();
            let was = t.original(&f);
            assert_eq!((&was.how, was.fell, was.aside.len()), (&How::Back, true, 2));
            against(&mut t, &f, &was, &new.concat())
        };
        assert_eq!(of(&[next, RET], &[RET]), "");
        // what the handler itself asks for does
        assert_eq!(of(&[next, alarm, RET], &[alarm, RET]), "");
        assert_eq!(of(&[next, alarm, RET], &[RET]), "does not ask the system for alarm(seconds=1)")
    }

    #[test]
    fn pages_that_a_made_up_call_adds_belong_to_the_stack() {
        // mov byte [rsp-18000h], 1; ret
        let old: &[u8] = &[0xc6, 0x84, 0x24, 0, 0x80, 0xfe, 0xff, 1, 0xc3];
        let (_e, mut s, scene) = tiny(64, &[(0, EXIT), (0x40, old)]);
        let mut m = crate::acts::machine(&s.alive(&scene).unwrap(), false, &s.brake);
        // a stack of which only the last pages are there, as on Windows
        let size = 0x10_0000;
        let low = m.cpu.mem.find_free(0x6000_0000, 0x7000_0000, size, PAGE).unwrap();
        m.cpu.mem.map(low, size, RESERVED, Back::Zero, 0, 0, low);
        assert!(m.cpu.mem.protect(low + size - 2 * PAGE, 2 * PAGE, R | W));
        m.cpu.flush();
        m.cpu.regs.r[4] = low + size - 0x100;
        let f = Func { abi: conv(64, false).abi(&[], None), ..Func::new(AT, 64) };
        let (start, _) = crate::clean::check::first_calls(&scene, &f, &m.snap(), &s.brake, 1).remove(0);
        let mut t = Stage::new(&scene, AT, &start, &f, PAGE, false, &s.brake).unwrap();
        assert!(t.is_frame(t.sp - 0x9000) && t.is_frame(t.low));
        let was = t.original(&f);
        assert_eq!(was.how, How::Back);
        // mov byte [rsp-9000h], 2; ret, which has its frame somewhere else
        assert_eq!(against(&mut t, &f, &was, &[0xc6, 0x84, 0x24, 0, 0x70, 0xff, 0xff, 2, 0xc3]), "")
    }

    #[test]
    fn data_of_the_program_in_hidden_memory_is_compared() {
        // mov [4010a0h], edi; ret
        let old: &[u8] = &[0x89, 0x3c, 0x25, 0xa0, 0x10, 0x40, 0, 0xc3];
        let (_e, mut s, scene) = tiny(64, &[(0, CALLS), (10, EXIT), (0x40, old), (0xa0, &[0; 8])]);
        let l = s.lifted(&scene, AT).unwrap();
        let start = first_call(&mut s, &scene);
        let mut scene = (*scene).clone();
        scene.hidden = vec![(0x4010a0, 0x4010b0)];
        let of = |f: &Func, named: Option<&BTreeSet<u64>>, new: &[u8]| {
            let mut t = Stage::new(&scene, AT, &start, f, PAGE, false, &s.brake).unwrap();
            t.named = named;
            let was = t.original(f);
            against(&mut t, f, &was, new)
        };
        let (empty, named) = (Func::new(AT, 64), BTreeSet::from([0x4010a0]));
        let text = "leaves 0x0 at 0x4010a0 instead of 0x1";
        assert_eq!(of(&empty, None, RET), "");
        assert_eq!(of(&empty, Some(&named), RET), text);
        // the function itself writes there
        assert_eq!(of(&l.f, None, RET), text);
        // mov byte [4010a4h], 5, which is next to what it writes
        let more = [&old[..7], &[0xc6, 0x04, 0x25, 0xa4, 0x10, 0x40, 0, 5], RET].concat();
        assert_eq!(of(&l.f, None, &more), "")
    }

    #[test]
    fn a_function_may_end_the_program_by_itself() {
        // mov edi, 3; mov eax, 60; syscall
        let ends: &[u8] = &[0xbf, 3, 0, 0, 0, 0xb8, 60, 0, 0, 0, 0x0f, 0x05];
        let (_e, mut s, scene) = tiny(64, &[(0, CALLS), (10, EXIT), (0x40, ends)]);
        let l = s.lifted(&scene, AT).unwrap();
        let start = first_call(&mut s, &scene);
        let mut t = Stage::new(&scene, AT, &start, &l.f, PAGE, false, &s.brake).unwrap();
        let was = t.original(&l.f);
        let now = t.values(&l.f, &was);
        assert_eq!((&was.how, &now.how), (&How::Stopped, &How::Stopped));
        assert_eq!(t.differs(&l.f, &was, &now, false), None)
    }
}
