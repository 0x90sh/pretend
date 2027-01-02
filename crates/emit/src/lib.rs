//! Machine code for functions in static single assignment form, for x86 with 32 and 64 bits. The
//! result reads like the output of a compiler: a normal frame, normal calls, no traces of the code
//! it came from.

mod codes;
mod lanes;
mod legal;
mod lower;
mod mach;
mod native;
mod order;
mod scalar;
mod shuffle;
mod stack;
mod table;
mod vars;
mod vector;
mod wide;
mod write;
mod x87;

use lower::{pmask, preg, pvec, register, Low, INT, MASK};
use pretend_keep::Keep;
use pretend_ssa::abi::{Abi, Part, RegSet};
use pretend_ssa::shape::Shape;
use pretend_ssa::{Block, End, Func, Level, Spot, Ty, Val, ENTRY};
use regalloc2::{Allocation, Edit, MachineEnv, OperandConstraint, Output, PReg, PRegSet};
use stack::{Frame, Needs, Stack};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Keep)]
pub enum Kind {
    /// 32 bits relative to the end of the field, plus `more` for bytes behind it.
    Relative {
        more: u8,
    },
    Absolute32,
    Absolute64,
    /// 32 bits relative to the start of the image, for tables of jumps.
    Image32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Keep)]
pub enum Target {
    /// An address in the original program.
    At(u64),
    /// A place in the emitted code or its data.
    Here(u32),
}

/// A field that depends on where the code ends up.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Keep)]
pub struct Fix {
    pub at: u32,
    pub kind: Kind,
    pub to: Target,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Keep)]
pub enum Where {
    Reg(u8),
    Vec(u8),
    /// Distance from the stack pointer after the prologue.
    Frame(i32),
}

/// A named value, or a parameter, and where it is.
#[derive(Clone, PartialEq, Eq, Debug, Keep)]
pub struct Var {
    pub val: Val,
    pub name: String,
    pub ty: Ty,
    pub param: Option<u32>,
    /// From, to, place.
    pub places: Vec<(u32, u32, Where)>,
}

#[derive(Clone, PartialEq, Eq, Debug, Default, Keep)]
pub struct Emitted {
    /// Instructions, then constants and jump tables from `data` on.
    pub bytes: Vec<u8>,
    pub data: u32,
    pub fixes: Vec<Fix>,
    /// UNWIND_INFO for 64-bit Windows. For Linux the steps that lead to the caller at every instruction,
    /// 10 bytes each: place in the code (32 bits), kind and register (8 bits each), distance (32 bits). The
    /// caller's stack pointer after the return is that far above the register (kind 0), the register is
    /// saved so far below it (1), or has the value of the caller again (2). Empty without a description.
    pub unwind: Vec<u8>,
    /// Place in the code and address of the original instruction, sorted.
    pub lines: Vec<(u32, u64)>,
    pub vars: Vec<Var>,
    /// Bytes that the prologue takes from the stack, pushed registers included.
    pub frame: u32,
    /// Register that has the stack pointer after the prologue until the function ends. Places with
    /// [`Where::Frame`] are found through it, as the stack pointer itself changes.
    pub pointer: Option<u8>,
    /// Registers that have another value afterwards, those that called functions may change included.
    pub changes: RegSet,
    /// What can make the new code behave in another way.
    pub notes: Vec<String>,
    /// Steps of the register allocator, which takes most of the time.
    pub steps: usize,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Options {
    pub windows: bool,
    /// Start of the image, for jump tables with [`Kind::Image32`] on 64-bit Windows and for addresses
    /// that are too far away for one instruction. With 0 the entries are relative to their table and
    /// such addresses to the function, which has to stay at its place then.
    pub base: u64,
}

pub fn emit(f: &Func, o: &Options) -> Result<Emitted, String> {
    if f.bits != 32 && f.bits != 64 {
        return Err(format!("code with {} bits is not possible", f.bits));
    }
    if let Some(s) = std::iter::once(&f.abi).chain(f.calls.iter().map(|c| &c.abi)).find_map(twice) {
        return Err(format!("a convention has two values in {s}"));
    }
    let s = Shape::of(f);
    if !s.before[ENTRY.0 as usize].is_empty() {
        return Err("a block jumps to the first one, where the parameters get their values".into());
    }
    let level = wide::level(f, &s.order);
    let legal::Legal { f: mut g, new, settled } = match wide::wide(f, &s, level)? {
        None => legal::legal(f, level)?,
        Some((g, first)) => {
            let l = legal::legal(&g, level)?;
            let none = [Val::NONE; 2];
            let new = first.iter().map(|v| l.new.get(v.0 as usize).copied().unwrap_or(none)).collect();
            legal::Legal { new, ..l }
        }
    };
    order::split(&mut g);
    let stack = {
        let order = Shape::of(&g).order;
        Stack::of(&g, &order, &legal::live(&g, &order), o.windows)
    };
    let goes_on = |b: &Block| matches!(b.end, End::Lost(..));
    if (stack.grows || stack.loose) && Shape::of(&g).order.iter().any(|b| goes_on(g.block(*b))) {
        let what = if stack.grows { "the stack has memory whose size is" } else { "where a call leaves the stack is" };
        return Err(format!("the original code continues, but {what} not known before"));
    }
    let mut l = Low::new(&g, *o, &stack);
    l.wanted = vars::wanted(f, &new, settled);
    l.param_spots = f.abi.params.iter().map(|p| p.at).collect();
    // what the end of the function writes to the stack may lie on top of a parameter
    let above = |s: &Spot| matches!(s, Spot::Stack(n) if *n >= 0);
    let lost = |b: &Block| matches!(&b.end, End::Lost(_, all) if all.iter().any(|x| above(&x.0)));
    l.settled = settled && !f.abi.rets.iter().any(|p| above(&p.at)) && !f.blocks.iter().any(lost);
    l.run()?;
    l.finish();
    let tens = l.color_tens();
    vars::label(&mut l);
    // without a fixed register the unwinder finds the frame only while the stack pointer stays
    let unwinds = o.windows && f.bits == 64 && stack.moves && !stack.pinned;
    let pointer = match unwinds || stack.grows {
        true => Some(pointer(&l).ok_or("no register is left for the frame of a function whose stack pointer changes")?),
        false => None,
    };
    let env = registers(&l, pointer);
    let mut out = regalloc2::run(&l.m, &env, &Default::default()).map_err(|e| format!("no registers: {e}"))?;
    low_first(&l, &mut out, pointer);
    renumber(&l, &mut out);
    let changed = write::changed(&l, &out);
    let is_changed = |s: &Spot| register(*s).is_some_and(|r| changed.contains(r));
    let changes = RegSet::X86.spots().filter(is_changed).collect::<RegSet>().either(l.others);
    let kept = f.abi.keeps.without(f.abi.rets.iter().map(|p| p.at).collect());
    // the start of the function saves only what a convention can keep
    if let Some(s) = changes.both(kept).both(RegSet::RARE).spots().next() {
        return Err(format!("the function changes {s}, which it has to keep"));
    }
    // the order in which compilers push them
    let saved = [3u8, 5, 6, 7, 12, 13, 14, 15].into_iter().chain([0, 1, 2, 8, 9, 10, 11]);
    let is_lost = |r| l.keeps.contains(r) && changed.contains(r);
    let needs = Needs {
        bits: f.bits,
        windows: o.windows,
        saved: saved.filter(|n| is_lost(preg(*n)) || Some(*n) == pointer && l.keeps.contains(preg(*n))).collect(),
        vectors: (0..16).filter(|n| is_lost(pvec(*n))).collect(),
        spills: out.num_spillslots,
        temp: l.temp,
        tens,
        out: l.out,
        calls: l.calls_any,
        pointer,
    };
    let frame = Frame::of(&stack, &needs)?;
    let mut notes = stack.notes(&frame);
    if l.lost.iter().any(|p| p.to == lower::Goal::Stack) {
        let what = "goes on in the original code with a return, which a processor with a shadow stack refuses";
        notes.push(format!("the function {what}"))
    }
    let n = &out.stats;
    let steps = n.process_bundle_count + n.process_bundle_reg_probes_fixed + n.process_bundle_reg_probes_any;
    let e = write::Writer::new(&l, &out, &frame).run()?;
    // the frame can take registers that the allocator did not use
    let changes = changes.without(kept).either(e.changes);
    Ok(Emitted { changes, notes, steps, ..e })
}

/// A place that a convention lists more than once among its parameters or its results. Parts on the
/// stack may lie on top of each other.
fn twice(a: &Abi) -> Option<Spot> {
    let of = |all: &[Part]| {
        let is_known = |i: usize| all[..i].iter().any(|p| p.at == all[i].at);
        (1..all.len()).find(|i| !matches!(all[*i].at, Spot::Stack(_)) && is_known(*i)).map(|i| all[i].at)
    };
    of(&a.params).or_else(|| of(&a.rets))
}

/// Moves values from r12 to r15 into saved registers that are used nowhere and make shorter
/// instructions. The allocator has only two classes of preference.
fn low_first(l: &Low, out: &mut Output, pointer: Option<u8>) {
    if l.narrow() {
        return;
    }
    let (mut seen, bound) = bound(l);
    pointer.into_iter().for_each(|n| seen.add(preg(n)));
    let moves = out.edits.iter().flat_map(|(_, Edit::Move { from, to })| [from, to]);
    out.allocs.iter().chain(moves).filter_map(|a| a.as_reg()).for_each(|r| seen.add(r));
    let is_free = |r: &PReg| l.keeps.contains(*r) && !bound.contains(*r);
    let low = [3, 6, 7, 5].map(preg).into_iter().filter(|r| is_free(r) && !seen.contains(*r));
    let high = [12, 13, 14, 15].map(preg).into_iter().filter(|r| is_free(r) && seen.contains(*r));
    let pairs: Vec<(PReg, PReg)> = high.zip(low).collect();
    rename(out, &pairs)
}

/// Gives vectors and masks the lowest numbers. Only registers that the same instructions destroy
/// change places, and no mask becomes one that callers want back.
fn renumber(l: &Low, out: &mut Output) {
    let (_, bound) = bound(l);
    let mut seen = PRegSet::empty();
    let moves = out.edits.iter().flat_map(|(_, Edit::Move { from, to })| [from, to]);
    out.allocs.iter().chain(moves).filter_map(|a| a.as_reg()).for_each(|r| seen.add(r));
    let count = if l.high { 32 } else { 16 >> l.narrow() as u8 };
    let vectors = |kept: bool| (0..count).map(pvec).filter(|r| l.keeps.contains(*r) == kept).collect::<Vec<PReg>>();
    let masks = (1..8).map(pmask).filter(|r| !l.keeps.contains(*r)).collect();
    let mut groups = vec![vectors(false), vectors(true), masks];
    groups.iter_mut().for_each(|g| g.retain(|r| !bound.contains(*r)));
    for m in l.m.insts.iter().filter(|m| m.kills != PRegSet::empty()) {
        if groups.iter().any(|g| g.iter().any(|r| m.kills.contains(*r) != m.kills.contains(g[0]))) {
            let parts = |g: Vec<PReg>| {
                let (killed, others): (Vec<PReg>, _) = g.into_iter().partition(|r| m.kills.contains(*r));
                [killed, others]
            };
            groups = groups.into_iter().flat_map(parts).collect()
        }
    }
    let mut pairs = vec![];
    for list in groups {
        let used: Vec<PReg> = list.iter().copied().filter(|r| seen.contains(*r)).collect();
        pairs.extend(used.into_iter().zip(list).filter(|p| p.0 != p.1))
    }
    rename(out, &pairs)
}

fn rename(out: &mut Output, pairs: &[(PReg, PReg)]) {
    if pairs.is_empty() {
        return;
    }
    let change = |a: &mut Allocation| {
        if let Some(p) = pairs.iter().find(|p| a.as_reg() == Some(p.0)) {
            *a = Allocation::reg(p.1)
        }
    };
    out.allocs.iter_mut().for_each(change);
    out.debug_locations.iter_mut().for_each(|d| change(&mut d.3));
    for (_, Edit::Move { from, to }) in &mut out.edits {
        change(from);
        change(to)
    }
}

/// Registers that calls and others destroy, and those that instructions ask for.
fn bound(l: &Low) -> (PRegSet, PRegSet) {
    let (mut kills, mut bound) = (PRegSet::empty(), PRegSet::empty());
    l.m.insts.iter().for_each(|m| kills.union_from(m.kills));
    for o in &l.m.ops {
        if let OperandConstraint::FixedReg(r) = o.constraint() {
            bound.add(r)
        }
    }
    (kills, bound)
}

fn pointer(l: &Low) -> Option<u8> {
    let (kills, bound) = bound(l);
    let mut all = [5, 3, 6, 7, 14, 15, 12, 13].into_iter().filter(|n| *n < 8 || !l.narrow());
    all.find(|n| !kills.contains(preg(*n)) && !bound.contains(preg(*n)))
}

fn registers(l: &Low, pointer: Option<u8>) -> MachineEnv {
    let mut env = MachineEnv {
        preferred_regs_by_class: [PRegSet::empty(); 3],
        non_preferred_regs_by_class: [PRegSet::empty(); 3],
        scratch_by_class: [None; 3],
        fixed_stack_slots: vec![],
    };
    let mask = |n: u8| (n < 8 && l.f.level == Level::Avx512).then(|| pmask(n));
    for n in 0..if l.narrow() { 8 } else { 16 } {
        for r in [Some(preg(n)), Some(pvec(n)), mask(n)].into_iter().flatten() {
            let class = r.class() as usize;
            // instructions without a mask name the first of these registers
            if r == pmask(0) {
                continue;
            }
            if r == preg(4) || r.class() == INT && Some(n) == pointer {
                continue;
            }
            // the start of the function does not save these
            if r.class() == MASK && l.keeps.contains(r) {
                continue;
            }
            let list = if l.keeps.contains(r) {
                &mut env.non_preferred_regs_by_class
            } else {
                &mut env.preferred_regs_by_class
            };
            list[class].add(r)
        }
    }
    if l.high {
        let list = &mut env.preferred_regs_by_class[lower::VEC as usize];
        (16..32).map(pvec).filter(|r| !l.keeps.contains(*r)).for_each(|r| list.add(r))
    }
    env
}
