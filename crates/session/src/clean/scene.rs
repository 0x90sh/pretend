//! What is known about a program at one moment: whose code is where, which memory keeps its value,
//! where the imports are and where functions begin. Everything comes from the run and the tables of
//! the files, nothing from the names of sections or products.

use super::through::Site;
use super::world::units;
use crate::bodies::{Body, Code, Left, HIDDEN};
use crate::names::{self, flat};
use crate::rebuild::Exports;
use crate::session::{Res, Session};
use crate::stack::{Does, Handler};
use crate::timeline::Moment;
use iced_x86::{Decoder, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register};
use pretend_core::code::FxMap;
use pretend_core::cpu::reg;
use pretend_core::mem::{split_pages, Mem, PAGE, R, W, X};
use pretend_core::model;
use pretend_keep::{Keep, Out, State, Sum};
use pretend_os::elf::Elf;
use pretend_os::pe::{Pe, S_WRITE};
use pretend_os::windows::Numbers;
use pretend_os::{Os, Snap};
use pretend_recover::Area;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::{Arc, OnceLock};

/// Snapshots that are compared to find memory that changes, and the moments that a run with fewer of them is
/// compared at.
const MOST_COMPARED: usize = 12;
/// Pages of the program's own data that are compared in all snapshots together.
const MOST_PAGES: u64 = 1 << 20;
/// A run of so many instructions has enough snapshots, unless they were dropped to free memory.
const LONG: u64 = 12_000_000;
const MOST_CHANGING: u64 = 256 << 20;
/// Scenes that are kept: of several files of the program, and of the branches that are used in turn.
const MOST_SCENES: usize = 4;
const MOST_RELOCATIONS: usize = 4_000_000;
const LONGEST_BODY: u64 = 1 << 20;
/// How far the old bytes of a function go if nothing says where it ends.
const MOST_OLD: u64 = 0x4000;

/// Code that carries out byte code.
#[derive(Clone, Default)]
pub struct Machines {
    /// Functions of the program.
    pub inside: Vec<(u64, u64)>,
    /// Whole regions that hold nothing of the program.
    pub apart: Vec<(u64, u64)>,
}

#[derive(Clone)]
pub struct Scene {
    pub at: Moment,
    pub bits: u32,
    pub windows: bool,
    pub mem: Mem,
    /// The program itself, or another file of it, from its first to behind its last byte.
    pub module: (u64, u64),
    /// It is the file that the session was opened with.
    pub main: bool,
    /// Distance from the addresses in the file to those in memory.
    pub shift: u64,
    pub name: String,
    /// The program as a file, rebuilt if it was packed.
    pub file: Arc<Vec<u8>>,
    pub packed: bool,
    /// The loader may put it somewhere else in every run.
    pub movable: bool,
    /// It can also be written for a fixed address, as nothing else decides where it is loaded.
    pub alone: bool,
    /// Hidden code outside of the functions of the program.
    pub guards: Vec<(u64, u64)>,
    /// The same with the old bytes of functions without code of their own.
    pub hidden: Vec<(u64, u64)>,
    /// Functions whose code is somewhere else.
    gone: BTreeSet<u64>,
    /// The part of the hidden code that is an interpreter in the middle of the program.
    pub interpreters: Vec<(u64, u64)>,
    /// Executable memory, sorted, with the owner of its code.
    pub(super) code: Vec<(u64, u64, Area)>,
    /// Library and name of the function, by the address of the slot.
    pub slots: BTreeMap<u64, (String, String)>,
    by_target: FxMap<u64, u64>,
    /// Stubs of the linker in front of library functions.
    stubs: BTreeMap<u64, String>,
    exports: Arc<Exports>,
    /// Functions that lead to a library function through hidden code.
    pub through: BTreeMap<u64, u64>,
    /// Places in ordinary code that use an import through hidden code.
    pub sites: BTreeMap<u64, Site>,
    moves: Vec<u64>,
    changed: HashSet<u64>,
    /// Data of the program itself that had another value at some moment since it began.
    varied: Bytes,
    /// Constants that another branch has otherwise, for a function that has to be right there too.
    apart: Bytes,
    /// When the program itself began in this run.
    pub(super) began: Began,
    /// Where the run ends that it was compared with.
    end: Moment,
    /// Data that may be written according to the file. If its pages are read only now, the program
    /// filled them in while it started.
    filled: Vec<(u64, u64)>,
    /// Moments since the program itself began that are compared.
    compared: Vec<Arc<Snap>>,
    /// Data that code of the program names, in units of 8 bytes.
    named: OnceLock<BTreeSet<u64>>,
    pub(super) constants: OnceLock<Vec<(u64, Vec<u8>)>>,
    /// Where the segments fs and gs begin.
    pub segments: [u64; 2],
    /// What the processor says about itself, by leaf, for the first subleaves.
    pub cpuid: BTreeMap<u32, [[u32; 4]; 4]>,
    /// The system calls of Windows with their arguments, by number.
    pub numbers: Option<Arc<Numbers>>,
    /// All of the program is writable, so page rights say nothing about its data.
    pub loose_rights: bool,
    pub bodies: Code,
    starts: BTreeSet<u64>,
    /// Those with a name or an entry in a table.
    told: BTreeSet<u64>,
    /// The bounds of functions from tables.
    pub known: BTreeMap<u64, u64>,
    /// Functions with a handler of their own that may go on in them after an exception.
    pub catches: Handled,
    /// Functions with destructors that run when an exception goes through them.
    pub cleans: Handled,
    /// Hidden code for which hidden code registers a handler, sorted.
    pub foreign: Vec<(u64, u64)>,
    /// Functions that are called by the last instruction of another one. Where they would come back to,
    /// the next function begins.
    pub last_called: BTreeSet<u64>,
    /// Functions of the C runtime inside of the program that behave like the known ones.
    pub recognized: BTreeMap<u64, String>,
    pub guesses: super::guess::Guesses,
    /// The functions that look hidden, once they were asked for.
    pub listed: OnceLock<Vec<super::list::Candidate>>,
    facts: OnceLock<(u64, u64)>,
}

/// How a scene is found again in the same session.
#[derive(Clone, PartialEq, Keep)]
pub(super) struct Home {
    at: Moment,
    of: Option<u64>,
    /// The sum of all that is known there.
    facts: (u64, u64),
    apart: Vec<(u64, [u64; 64])>,
}

/// Bytes of memory, as one bit for each in a page.
type Bytes = FxMap<u64, [u64; 64]>;

fn sorted(b: &Bytes) -> Vec<(u64, [u64; 64])> {
    let mut all: Vec<(u64, [u64; 64])> = b.iter().map(|(at, x)| (*at, *x)).collect();
    all.sort_unstable();
    all
}

/// The beginning of the program itself: the number of instructions, and its main function if that tells it in other
/// branches too.
#[derive(Clone, Copy, Default, Keep)]
pub struct Began {
    pub at: u64,
    pub main: Option<u64>,
}

/// What the run tells about memory that may be written.
struct Compared {
    /// Pages that differ between the snapshots.
    changed: HashSet<u64>,
    varied: Bytes,
    snaps: Vec<Arc<Snap>>,
    began: Began,
}

/// Functions that do something themselves when an exception comes.
#[derive(Clone, Default, PartialEq, Keep)]
pub struct Handled {
    pub by: BTreeSet<u64>,
    /// The code that this is for, sorted.
    pub code: Vec<(u64, u64)>,
}

impl Handled {
    /// Those that catch, those with destructors only, and those of hidden code itself: such a handler
    /// says nothing about the function that is hidden there, unless a routine of the program reads its
    /// data in a known form.
    fn divide(list: Vec<Handler>, hidden: &[(u64, u64)]) -> [Handled; 3] {
        let mut all = [vec![], vec![], vec![]];
        for h in list {
            let foreign = within(hidden, h.at) && (!h.known || h.by.is_some_and(|a| within(hidden, a)));
            let which = match h.does {
                _ if foreign => 2,
                Does::Catches => 0,
                Does::Cleans => 1,
                Does::Nothing => continue,
            };
            all[which].push((h.at, h.code))
        }
        all.map(Handled::new)
    }

    pub fn new(list: Vec<(u64, Vec<(u64, u64)>)>) -> Handled {
        let mut code: Vec<(u64, u64)> = list.iter().flat_map(|x| x.1.iter().copied()).collect();
        code.sort_unstable();
        code.dedup_by(|b, a| {
            let joined = b.0 <= a.1;
            if joined {
                a.1 = a.1.max(b.1)
            }
            joined
        });
        Handled { by: list.iter().map(|x| x.0).collect(), code }
    }
}

pub fn within(list: &[(u64, u64)], at: u64) -> bool {
    let i = list.partition_point(|r| r.0 <= at);
    i > 0 && at < list[i - 1].1
}

/// Adds the bytes in which two memories differ.
fn differences(a: &Mem, b: &Mem, ranges: &[(u64, u64)], out: &mut Bytes) {
    let (mut x, mut y) = ([0u8; PAGE as usize], [0u8; PAGE as usize]);
    for (from, to) in ranges {
        for (p, n) in split_pages(*from, (to - from) as usize) {
            // memory that is missing at one of the moments shows nothing
            if a.peek(p, &mut x[..n]) < n || b.peek(p, &mut y[..n]) < n || x[..n] == y[..n] {
                continue;
            }
            let (bits, first) = (out.entry(p >> 12).or_insert([0; 64]), (p & (PAGE - 1)) as usize);
            for (i, _) in x[..n].iter().zip(&y[..n]).enumerate().filter(|(_, (v, w))| v != w) {
                bits[(first + i) / 64] |= 1 << ((first + i) % 64)
            }
        }
    }
}

fn add(all: &mut Bytes, at: u64) {
    let k = (at & (PAGE - 1)) as usize;
    all.entry(at >> 12).or_insert([0; 64])[k / 64] |= 1 << (k % 64)
}

fn has_any(all: &Bytes, at: u64, len: usize) -> bool {
    let has = |b: &[u64; 64], k: usize| b[k / 64] >> (k % 64) & 1 != 0;
    let mut places = at..=at.saturating_add(len.max(1) as u64 - 1);
    !all.is_empty() && places.any(|a| all.get(&(a >> 12)).is_some_and(|b| has(b, (a & (PAGE - 1)) as usize)))
}

fn gpr(r: Register) -> Option<usize> {
    r.is_gpr().then(|| r.full_register().number())
}

fn writes(a: OpAccess) -> bool {
    matches!(a, OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite)
}

/// Adds the units of data that code names: with an operand, with the address as a number, and by writing through a
/// register that such an address was put into.
fn names_of(bits: u32, code: &[u8], at: u64, is_data: impl Fn(u64) -> bool, out: &mut BTreeSet<u64>) {
    let mask = if bits == 64 { u64::MAX } else { u32::MAX as u64 };
    let mut info = InstructionInfoFactory::new();
    let mut held: [Option<u64>; 16] = [None; 16];
    for i in &mut Decoder::with_ip(bits, code, at, 0) {
        if (0..i.op_count()).any(|k| i.op_kind(k) == OpKind::Memory) {
            out.extend(units(i.memory_displacement64(), i.memory_size().size().max(1)))
        }
        let wide = |k: &u32| {
            matches!(i.op_kind(*k), OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64)
                && i.mnemonic() != Mnemonic::Cmp
        };
        let number = (0..i.op_count()).find(wide).map(|k| i.immediate(k)).filter(|a| is_data(*a));
        out.extend(number.map(|a| a & !7));
        let used = info.info(&i);
        for m in used.used_memory().iter().filter(|m| writes(m.access())) {
            if let Some(a) = gpr(m.base()).and_then(|r| held[r]) {
                let a = m.displacement().wrapping_add(a) & mask;
                out.extend(units(a, m.memory_size().size().max(1)))
            }
        }
        for r in used.used_registers().iter().filter(|r| writes(r.access())) {
            if let Some(r) = gpr(r.register()) {
                held[r] = None
            }
        }
        if matches!(i.flow_control(), FlowControl::Call | FlowControl::IndirectCall) {
            [0, 1, 2, 8, 9, 10, 11].into_iter().for_each(|r: usize| held[r] = None)
        }
        let address = match i.mnemonic() {
            Mnemonic::Mov => number,
            Mnemonic::Lea if is_direct(&i) => Some(i.memory_displacement64()).filter(|a| is_data(*a)),
            _ => None,
        };
        if let (Some(_), OpKind::Register, Some(r)) = (address, i.op0_kind(), gpr(i.op0_register())) {
            held[r] = address
        }
    }
}

/// Whether the address of a memory operand is in the instruction itself.
fn is_direct(i: &Instruction) -> bool {
    i.is_ip_rel_memory_operand() || i.memory_base() == Register::None && i.memory_index() == Register::None
}

/// Divides a range at the borders of the parts, which are sorted and do not overlap.
fn divide(from: u64, to: u64, parts: &[(u64, u64)], inside: Area, outside: Area, out: &mut Vec<(u64, u64, Area)>) {
    let mut at = from;
    for p in parts.iter().filter(|p| p.0 < to && p.1 > from) {
        if p.0 > at {
            out.push((at, p.0, outside))
        }
        out.push((p.0.max(at), p.1.min(to), inside));
        at = p.1.min(to)
    }
    if at < to {
        out.push((at, to, outside))
    }
}

/// Cuts these parts out of ranges.
fn except(list: Vec<(u64, u64)>, parts: &[(u64, u64)]) -> Vec<(u64, u64)> {
    parts.iter().fold(list, |all, p| {
        let sides = all.into_iter().flat_map(|r| [(r.0, r.1.min(p.0)), (r.0.max(p.1), r.1)]);
        sides.filter(|r| r.0 < r.1).collect()
    })
}

fn read_word(mem: &Mem, at: u64, word: usize) -> Option<u64> {
    let mut b = [0; 8];
    (mem.peek(at, &mut b[..word]) == word).then(|| u64::from_le_bytes(b))
}

/// The places of words that the loader moves with a Windows program.
fn relocations(d: &[u8], pe: &Pe, base: u64) -> Vec<u64> {
    let dir = pe.dirs[5];
    let t = pe.slice(d, dir.rva);
    let t = &t[..t.len().min(dir.size as usize)];
    let mut out = vec![];
    let mut at = 0;
    while dir.rva != 0 && at + 8 <= t.len() && out.len() < MOST_RELOCATIONS {
        let word = |i: usize| u32::from_le_bytes(t[i..i + 4].try_into().unwrap());
        let (page, size) = (word(at), word(at + 4) as usize);
        if size < 8 {
            break;
        }
        for e in t[at + 8..(at + size).min(t.len())].chunks_exact(2) {
            let e = u16::from_le_bytes([e[0], e[1]]);
            if matches!(e >> 12, 3 | 10) {
                out.push(base + page as u64 + (e & 0xfff) as u64)
            }
        }
        at += size
    }
    out.sort_unstable();
    out
}

fn elf_relocations(mem: &Mem, e: &Elf, bias: u64) -> Vec<u64> {
    let all = e.dynamic();
    let of = |tag: u64| all.iter().find(|x| x.0 == tag).map(|x| x.1);
    let word = if e.bits == 64 { 8 } else { 4 };
    let (at, size, each) = match (of(7).zip(of(8)), of(17).zip(of(18))) {
        (Some((at, size)), _) => (at, size, 3 * word as u64),
        (_, Some((at, size))) => (at, size, 2 * word as u64),
        _ => return vec![],
    };
    let count = (size / each).min(MOST_RELOCATIONS as u64);
    let one = |i: u64| {
        let from = at.wrapping_add(bias).wrapping_add(i * each);
        let kind = read_word(mem, from + word as u64, word)?;
        let relative = kind & if word == 8 { u32::MAX as u64 } else { 0xff } == 8;
        relative.then_some(read_word(mem, from, word)?.wrapping_add(bias))
    };
    let mut out: Vec<u64> = (0..count).filter_map(one).collect();
    out.sort_unstable();
    out
}

impl Scene {
    pub fn word(&self) -> usize {
        self.bits as usize / 8
    }

    /// Memory of this moment, shorter if it ends before.
    pub fn read(&self, at: u64, n: usize) -> Vec<u8> {
        let mut b = vec![0; n];
        let n = self.mem.peek(at, &mut b);
        b.truncate(n);
        b
    }

    pub fn area(&self, at: u64) -> Area {
        let i = self.code.partition_point(|r| r.0 <= at);
        self.code[..i].last().filter(|r| at < r.1).map_or(Area::None, |r| r.2)
    }

    pub fn is_inside(&self, at: u64) -> bool {
        at >= self.module.0 && at < self.module.1
    }

    /// What names all functions of this kind in a command: `hidden`, or `library.dll!hidden`.
    pub fn all(&self, kind: &str) -> String {
        if self.main {
            kind.to_string()
        } else {
            format!("{}!{kind}", self.name)
        }
    }

    /// The end of the command that writes the new file.
    pub fn saving(&self) -> String {
        let end = self.name.rsplit_once('.').map_or(if self.windows { "exe" } else { "" }, |x| x.1);
        let functions = if self.main { String::new() } else { format!(" --functions {}", self.name) };
        format!("{functions} --save out{}{end}", if end.is_empty() { "" } else { "." })
    }

    /// The address in the file for one in memory.
    pub fn in_file(&self, at: u64) -> u64 {
        if self.is_inside(at) {
            at.wrapping_sub(self.shift)
        } else {
            at
        }
    }

    /// The program with a file that prefers the address it had in this run.
    pub fn rebased(&self) -> Result<Scene, String> {
        let file = pretend_image::rebased(&self.file, self.module.0)?;
        Ok(Scene { shift: 0, file: Arc::new(file), facts: Default::default(), ..self.clone() })
    }

    /// Whether it is the same program at the same place, seen from a thread with the same segments. Memory and code are
    /// not compared.
    pub(super) fn is_like(&self, o: &Scene) -> bool {
        let place = |s: &Scene| (s.bits, s.windows, s.module, s.main, s.shift, s.segments);
        let kind = |s: &Scene| (s.packed, s.movable, s.alone, s.loose_rights);
        (place(self), kind(self)) == (place(o), kind(o))
            && (Arc::ptr_eq(&self.file, &o.file) || self.file == o.file)
            && self.slots == o.slots
            && self.cpuid == o.cpuid
            && [&self.catches, &self.cleans] == [&o.catches, &o.cleans]
            && self.foreign == o.foreign
    }

    /// The scene of a call in another branch, where more code is there than in this one.
    pub(super) fn with_code(
        &self,
        (at, mem): (Moment, Mem),
        more: &[(u64, u64, Area)],
        exports: Arc<Exports>,
    ) -> Scene {
        let mut code = [&self.code[..], more].concat();
        code.sort_unstable_by_key(|r| r.0);
        let own: Vec<(u64, u64)> = more.iter().filter(|r| r.2 == Area::Hidden).map(|r| (r.0, r.1)).collect();
        let [guards, hidden] = [&self.guards, &self.hidden].map(|l| flat([&l[..], &own[..]].concat()));
        Scene { at, mem, code, guards, hidden, exports, facts: Default::default(), ..self.clone() }
    }

    /// The same with other bytes at some places.
    pub(super) fn with_values(&self, all: &BTreeMap<u64, Vec<u8>>) -> Scene {
        let mut c = pretend_core::Cpu::new(self.mem.clone());
        all.iter().for_each(|(at, b)| _ = c.poke(*at, b));
        Scene { mem: c.mem.clone(), constants: Default::default(), ..self.clone() }
    }

    /// The same without these places as constants.
    pub(super) fn without(&self, all: &BTreeMap<u64, Vec<u8>>) -> Scene {
        let mut apart = self.apart.clone();
        let bytes = all.iter().flat_map(|(at, b)| (0..b.len() as u64).map(|i| at.wrapping_add(i)));
        bytes.for_each(|a| add(&mut apart, a));
        Scene { apart, constants: Default::default(), ..self.clone() }
    }

    #[cfg(test)]
    pub(super) fn moments(&self) -> Vec<u64> {
        self.compared.iter().map(|s| s.icount).collect()
    }

    pub(super) fn home(&self) -> Home {
        let of = (!self.main).then_some(self.module.0);
        Home { at: self.at, of, facts: *self.facts.get_or_init(|| self.sum_of_facts()), apart: sorted(&self.apart) }
    }

    /// Memory and what was seen of it in the run are not in it, because a function knows itself what it read there. A
    /// run that is done again can have other snapshots.
    fn sum_of_facts(&self) -> (u64, u64) {
        let mut o = Out::default();
        (self.bits, self.windows, self.module, self.main, self.shift, self.segments).put(&mut o);
        (self.packed, self.movable, self.alone, self.loose_rights, self.began).put(&mut o);
        for l in [&self.guards, &self.hidden, &self.interpreters, &self.filled, &self.foreign] {
            l.put(&mut o)
        }
        for l in [&self.gone, &self.starts, &self.told, &self.last_called] {
            l.put(&mut o)
        }
        (self.code.clone(), self.moves.clone(), self.cpuid.clone()).put(&mut o);
        (self.slots.clone(), self.stubs.clone(), self.recognized.clone()).put(&mut o);
        (self.through.clone(), self.sites.clone(), self.known.clone()).put(&mut o);
        (self.catches.clone(), self.cleans.clone(), self.end).put(&mut o);
        let mut s = Sum::default();
        s.add(&self.file);
        s.add(&o.done());
        (s.0, s.1)
    }

    /// Whether a number is the address of a function of a library.
    pub fn leads_out(&self, at: u64) -> bool {
        at > 0xffff && self.area(at) == Area::Library && (self.slot_for(at).is_some() || self.exports.contains_key(&at))
    }

    /// Whether a number is an address of this run that the file knows nothing about. In 32-bit code
    /// any number can look like one.
    pub fn is_of_this_run(&self, at: u64) -> bool {
        let there = at > u32::MAX as u64 && self.mem.prot(at).is_some();
        !self.is_inside(at) && self.slot_for(at).is_none() && (there || self.leads_out(at))
    }

    pub fn is_start(&self, at: u64) -> bool {
        self.starts.contains(&at)
    }

    /// Where the code of a function ends, as far as it is known.
    pub fn end_of(&self, at: u64) -> Option<u64> {
        self.known.get(&at).copied().or_else(|| self.bodies.bodies.get(&at).map(|b| b.end)).filter(|e| *e > at)
    }

    /// The functions of the program outside of hidden code, with their ends.
    pub fn functions(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        let fits = |a: &&u64| matches!(self.area(**a), Area::Program) || within(&self.interpreters, **a);
        self.starts.iter().filter(fits).filter_map(|a| Some((*a, self.end_of(*a)?)))
    }

    /// Of functions whose code is hidden, those that only continue the one before: they begin in the
    /// middle of its code, and nothing outside of hidden code leads there. With that function.
    pub fn parts(&self, list: &[u64]) -> BTreeMap<u64, u64> {
        let mut out: BTreeMap<u64, u64> = BTreeMap::new();
        for w in list.windows(2) {
            let (a, b) = (w[0], w[1]);
            let mut code = vec![0; (b - a).min(LONGEST_BODY) as usize];
            let whole = self.mem.peek(a, &mut code) as u64 == b - a;
            let filled = code.windows(2).any(|w| w == [0xcc, 0xcc] || w == [0x90, 0x90]);
            if whole && !filled && b % 16 != 0 && !self.told.contains(&b) {
                out.insert(b, *out.get(&a).unwrap_or(&a));
            }
        }
        if !out.is_empty() {
            let used = self.led_to(&out);
            out.retain(|at, _| !used.contains(at))
        }
        out
    }

    /// Which of these parts a pointer or a near jump may lead to, at any byte of the program outside
    /// of hidden code and of the functions themselves.
    fn led_to(&self, parts: &BTreeMap<u64, u64>) -> BTreeSet<u64> {
        let own: Vec<(u64, u64)> = parts.iter().map(|(at, of)| (*of, self.end_of(*at).unwrap_or(*at))).collect();
        let (mut out, mut page, word) = (BTreeSet::new(), vec![0; PAGE as usize + 16], self.word());
        for at in (self.module.0..self.module.1).step_by(PAGE as usize) {
            if within(&self.hidden, at) && within(&self.hidden, at + PAGE - 1) {
                continue;
            }
            page.fill(0);
            let n = self.mem.peek(at, &mut page[..PAGE as usize + 8]);
            for (i, b) in page.windows(8).enumerate().take(n.min(PAGE as usize)) {
                let here = at + i as u64;
                let mut to = [0; 8];
                to[..word].copy_from_slice(&b[..word]);
                let near = i32::from_le_bytes([b[0], b[1], b[2], b[3]]) as i64;
                for t in [u64::from_le_bytes(to), (here + 4).wrapping_add_signed(near)] {
                    let outside = || !within(&self.hidden, here) && !own.iter().any(|o| here >= o.0 && here < o.1);
                    if parts.contains_key(&t) && outside() {
                        out.insert(t);
                    }
                }
            }
        }
        out
    }

    /// Whether a function only leads to code elsewhere, and where that is.
    pub fn leaves(&self, at: u64) -> Option<u64> {
        let b = self.bodies.bodies.get(&at)?;
        if b.signs & HIDDEN == 0 && !self.gone.contains(&at) {
            return None;
        }
        b.calls.iter().copied().find(|t| within(&self.hidden, *t))
    }

    /// What was seen of a function that only leads to code elsewhere.
    pub fn how_it_leaves(&self, at: u64, to: u64) -> String {
        if self.bodies.left(at, self.known.get(&at).copied(), self.bits) == Some(Left::Jump) {
            let there = self.section(to).map_or("another section".into(), |n| format!("section {n}"));
            return format!("is only a jump into {there}, to {to:#x}");
        }
        format!("its code is not there, it goes on at {to:#x} in hidden code")
    }

    /// The name of a section of the file.
    fn section(&self, at: u64) -> Option<String> {
        let there = at.wrapping_sub(self.shift);
        let name = if let Ok(pe) = Pe::read(&self.file) {
            let rva = u32::try_from(there.wrapping_sub(pe.base)).ok()?;
            pe.sections.iter().find(|s| rva >= s.rva && rva - s.rva < s.span()).map(|s| s.name.clone())
        } else {
            let e = Elf::parse(self.file.clone()).ok()?;
            e.sections
                .iter()
                .find(|s| s.addr != 0 && there >= s.addr && there - s.addr < s.size)
                .map(|s| s.name.clone())
        };
        name.filter(|n| !n.is_empty())
    }

    /// Whether the file has the same bytes there as memory, so that new code can use them.
    pub fn is_as_in_file(&self, at: u64, len: usize) -> bool {
        let mut now = vec![0; len];
        let n = self.mem.peek(at, &mut now);
        let there = at.wrapping_sub(self.shift);
        let old = if let Ok(pe) = Pe::read(&self.file) {
            u32::try_from(there.wrapping_sub(pe.base)).ok().map(|rva| pe.slice(&self.file, rva).to_vec())
        } else if let Ok(e) = Elf::parse(self.file.clone()) {
            let s = e.segments.iter().find(|s| s.kind == 1 && there >= s.addr && there - s.addr < s.file);
            s.and_then(|s| self.file.get((s.off + there - s.addr) as usize..)).map(|b| b.to_vec())
        } else {
            None
        };
        let word = self.word() as u64;
        let moves = |a: u64| (a.saturating_sub(word - 1)..=a).any(|a| self.has_relocation(a));
        n == len
            && old.is_some_and(|old| {
                old.len() >= len && (0..len).all(|i| now[i] == old[i] || moves(at.wrapping_add(i as u64)))
            })
    }

    pub fn has_relocation(&self, at: u64) -> bool {
        self.moves.binary_search(&at).is_ok()
    }

    /// Whether the bytes differ between the moments that were compared.
    pub fn changes(&self, at: u64, len: usize) -> bool {
        let last = at.saturating_add(len.max(1) as u64 - 1);
        (at >> 12..=last >> 12).any(|p| self.changed.contains(&p)) || self.varies(at, len)
    }

    /// Whether one of these bytes had another value at some moment.
    fn varies(&self, at: u64, len: usize) -> bool {
        has_any(&self.varied, at, len) || self.is_apart(at, len)
    }

    /// Whether another branch has one of these bytes otherwise, so that they are no constants, whatever rights they
    /// have.
    pub(super) fn is_apart(&self, at: u64, len: usize) -> bool {
        has_any(&self.apart, at, len)
    }

    /// What decides whether these bytes count as constant.
    pub(super) fn kind(&self, at: u64, len: usize) -> (u8, bool, bool) {
        (self.rights(at, len), self.changes(at, len), self.is_steady(at, len))
    }

    /// Whether these bytes were the same at all moments that were compared, and no code of the program
    /// outside of hidden code names them.
    pub fn is_steady(&self, at: u64, len: usize) -> bool {
        let (mut a, mut b) = ([0; 64], [0; 64]);
        let Some(a) = a.get_mut(..len) else { return false };
        let b = &mut b[..len];
        self.rights(at, len) & R != 0
            && self.mem.peek(at, a) == len
            && !self.compared.is_empty()
            && self.compared.iter().all(|s| s.mem.peek(at, b) == len && a == b)
            && !self.varies(at, len)
            && !units(at, len).any(|u| self.named_data().contains(&u))
    }

    /// Units of data that code of the program outside of hidden code names.
    pub(super) fn named_data(&self) -> &BTreeSet<u64> {
        self.named.get_or_init(|| {
            let is_code = |a: u64| self.is_start(a) || !self.loose_rights && self.rights(a, 1) & X != 0;
            let is_data = |a: u64| self.is_inside(a) && !is_code(a);
            let mut out = BTreeSet::new();
            for (at, end) in self.functions().filter(|f| !within(&self.hidden, f.0) && self.leaves(f.0).is_none()) {
                let mut code = vec![0; (end - at).min(LONGEST_BODY) as usize];
                let n = self.mem.peek(at, &mut code);
                names_of(self.bits, &code[..n], at, is_data, &mut out)
            }
            out
        })
    }

    pub fn is_exported(&self, at: u64) -> bool {
        self.exports.get(&at).is_some_and(|n| !n.is_empty())
    }

    /// The rights that all bytes of a range have.
    pub fn rights(&self, at: u64, len: usize) -> u8 {
        let last = at.saturating_add(len.max(1) as u64 - 1);
        let first = self.mem.prot(at).unwrap_or(0);
        if at >> 12 == last >> 12 {
            first
        } else {
            first & self.mem.prot(last).unwrap_or(0)
        }
    }

    /// Whether the program filled in this data itself, although nothing may change it now: an address of
    /// a library outside of the import table, or a page that it protected afterwards. The next start can
    /// give another value. In a Linux program the loader does the same with addresses that are constant.
    pub fn is_filled(&self, at: u64, len: usize) -> bool {
        if self.is_apart(at, len) {
            return true;
        }
        if !self.windows || within(&self.hidden, at) {
            return false;
        }
        let word = self.word() as u64;
        let last = at.saturating_add(len.max(1) as u64 - 1);
        let mut words = (at / word..=last / word).map(|u| u * word);
        words.any(|a| {
            let v = || read_word(&self.mem, a, word as usize).unwrap_or(0);
            !self.is_slot(a) && (within(&self.filled, a) || self.leads_out(v()) || self.is_of_this_run(v()))
        })
    }

    pub fn is_slot(&self, at: u64) -> bool {
        self.slots.contains_key(&at)
    }

    /// The slot with the address of a library function. A function that the program reaches without
    /// a slot stands for itself.
    pub fn slot_for(&self, target: u64) -> Option<u64> {
        let target = self.through.get(&target).copied().unwrap_or(target);
        if let Some(s) = self.by_target.get(&target) {
            return Some(*s);
        }
        (self.area(target) == Area::Library && self.is_exported(target)).then_some(target)
    }

    /// Library and name of a function: by its slot, by its address, or by its stub.
    pub fn import_name(&self, at: u64) -> Option<(String, String)> {
        let at = self.through.get(&at).copied().unwrap_or(at);
        if let Some(s) = self.slots.get(&at) {
            return Some(s.clone());
        }
        if let Some(s) = self.stubs.get(&at) {
            return Some((String::new(), s.clone()));
        }
        let (library, name) = self.exports.get(&at)?.first()?;
        Some((library.to_string(), name.clone()))
    }

    /// All names under which a library function can be imported.
    pub fn exported(&self, at: u64) -> Vec<(String, String)> {
        self.exports.get(&at).into_iter().flatten().map(|(l, n)| (l.to_string(), n.clone())).collect()
    }

    /// The function behind a slot, or behind an address that stands for a slot.
    pub fn behind(&self, slot: u64) -> Option<u64> {
        if self.is_slot(slot) {
            read_word(&self.mem, slot, self.word())
        } else {
            Some(slot)
        }
    }

    pub fn holds(&self, at: u64) -> bool {
        self.mem.prot(at).is_some_and(|p| p & R != 0)
    }
}

impl Session {
    /// The scene that is the same as an earlier one, if the session still has it.
    pub(super) fn scene_of(&mut self, h: &Home) -> Res<Option<Arc<Scene>>> {
        if !self.line.branches.get(&h.at.branch).is_some_and(|b| (b.first()..=b.end).contains(&h.at.at)) {
            return Ok(None);
        }
        let s = self.scene(h.at, h.of)?;
        if s.home() == *h {
            return Ok(Some(s));
        }
        let apart = h.apart.iter().copied().collect();
        let s = Scene { apart, constants: Default::default(), ..(*s).clone() };
        Ok((s.home() == *h).then(|| Arc::new(s)))
    }

    /// Everything about the program at a moment, or about another file of it, by its address. It is kept
    /// until the names or the run change.
    pub(super) fn scene(&mut self, at: Moment, of: Option<u64>) -> Res<Arc<Scene>> {
        let key = (at, self.end_of_run(at), of);
        let names = Arc::downgrade(&self.names.found);
        if let Some(s) = self.clean.scenes.iter().find(|s| s.0 == key && s.1.ptr_eq(&names)) {
            return Ok(s.2.clone());
        }
        let back = self.here_now();
        let machines = self.aside(|s| s.interpreters(at))?;
        let made = self.aside(|s| s.make_scene(at, of, &machines));
        self.goto(back)?;
        let made = Arc::new(made?);
        if self.clean.scenes.len() >= MOST_SCENES {
            self.clean.scenes.remove(0);
        }
        self.clean.scenes.push((key, names, made.clone()));
        Ok(made)
    }

    /// Functions that carry out byte code, found by what the run did.
    fn interpreters(&mut self, at: Moment) -> Res<Machines> {
        const HINTED: u64 = 100_000_000;
        let tip = self.line.branch(at.branch).tip();
        let key = (at.branch, tip.at);
        if let Some(m) = self.clean.machines.get(&key) {
            return Ok(m.clone());
        }
        let mut out = Machines::default();
        if tip.at > 0 {
            let from = self.main_at(at.branch)?.map_or(Moment { at: 0, ..at }, |m| m.0);
            self.goto(tip)?;
            let length = tip.at.saturating_sub(from.at);
            if length <= crate::machine::SHORT || self.may_interpret() && length <= HINTED {
                let (found, _) = self.machines(from, tip)?;
                self.goto_in(self.program(), tip)?;
                let own = self.names.own(&mut self.m);
                let main = self.names.main(&mut self.m).map(|m| m.0);
                for f in found.iter().filter(|f| own.has(f.jump)) {
                    let home = |a: u64| self.m.cpu.mem.region(a).map(|g| (g.start, g.end));
                    let Some(place) = home(f.jump).filter(|_| !within(&out.apart, f.jump)) else { continue };
                    let known = self.names.found.by_at.range(place.0..place.1).next().is_some();
                    if !known && main.is_some_and(|m| home(m) != Some(place)) {
                        out.apart = flat([&out.apart[..], &[place]].concat());
                        continue;
                    }
                    // it also goes to other code, for its calls and at its end
                    let mut places: BTreeSet<u64> = f.steps.iter().map(|s| s.to).collect();
                    places.retain(|p| home(*p) == Some(place));
                    places.extend([f.jump, f.fetch]);
                    for p in places {
                        if own.has(p) && !within(&out.inside, p) {
                            let (a, b) = self.function_around(p);
                            if a < b {
                                out.inside = flat([&out.inside[..], &[(a, b)]].concat())
                            }
                        }
                    }
                }
            }
        }
        self.brake.check()?;
        self.clean.machines.insert(key, out.clone());
        Ok(out)
    }

    fn make_scene(&mut self, at: Moment, of: Option<u64>, machines: &Machines) -> Res<Scene> {
        let pid = self.program();
        self.goto_in(pid, at)?;
        if self.m.cpu.regs.arch != pretend_core::arch::Arch::X86 {
            return Err("functions can only be recovered from x86 code, 32-bit and 64-bit".into());
        }
        let bits = self.names.bits(&mut self.m);
        if bits == 16 {
            return Err("functions can only be recovered from x86 code, 32-bit and 64-bit".into());
        }
        let windows = matches!(self.m.sys.os, Os::Windows(_));
        let mods = names::modules(&self.m);
        let first = mods.iter().find(|x| of.is_none_or(|b| x.base == b)).cloned();
        let all: Vec<(u64, u64, u8)> = self.m.cpu.mem.regions().map(|g| (g.start, g.end, g.prot)).collect();
        let module = match &first {
            Some(x) => (x.base, x.base.saturating_add(x.size)),
            None => all.iter().fold((u64::MAX, 0), |m, g| (m.0.min(g.0), m.1.max(g.1))),
        };
        let image = first.as_ref().and_then(|x| self.m.images.iter().find(|i| i.file == x.file).cloned());
        let guarded = self.names.found.guarded.clone();
        let mut hidden: Vec<(u64, u64)> = vec![];
        hidden.extend(image.iter().flat_map(|i| i.packer.iter().copied()));
        let others = mods.iter().filter(|x| first.as_ref().is_some_and(|f| f.base != x.base));
        let others: Vec<(u64, u64)> = flat(others.map(|x| (x.base, x.base.saturating_add(x.size))).collect());
        let inside = |a: u64| a >= module.0 && a < module.1;
        let fresh = self.line.branch(at.branch).fresh.clone();
        // another process can have code of its own at the same address
        let space = self.m.thread().space;
        for g in all.iter().filter(|g| g.2 & X != 0 && !inside(g.0) && !within(&others, g.0)) {
            // memory that the program filled with code of its own
            if fresh.list.iter().any(|p| (p.space == 0 || p.space == space) && p.at >= g.0 && p.at < g.1) {
                hidden.push((g.0, g.1))
            }
        }
        hidden.extend(machines.inside.iter().chain(&machines.apart));
        let mut hidden = flat(hidden);
        let owners = |hidden: &[(u64, u64)]| {
            let mut code = vec![];
            for g in all.iter().filter(|g| g.2 & X != 0) {
                let owner = if first.is_none() || inside(g.0) { Area::Program } else { Area::Library };
                divide(g.0, g.1, hidden, Area::Hidden, owner, &mut code)
            }
            code.sort_by_key(|r| r.0);
            code
        };
        let mut code = owners(&hidden);

        let file = match &first {
            Some(x) => names::Names::bytes_of(&mut self.m, x).unwrap_or_default(),
            None => Arc::default(),
        };
        let mem = self.m.cpu.mem.clone();
        let segments = [reg::FSB, reg::GSB].map(|r| self.m.cpu.regs.r[r as usize]);
        let about = |leaf: u32| (leaf, [0, 1, 2, u32::MAX].map(|sub| model::cpuid(&self.m.cpu, leaf, sub)));
        let cpuid = (0..0x20).chain(0x4000_0000..0x4000_0002).chain(0x8000_0000..0x8000_0009).map(about).collect();
        let numbers = match &self.m.sys.os {
            Os::Windows(w) => Some(w.numbers.clone()),
            _ => None,
        };
        let word = bits as usize / 8;
        let (mut shift, mut moves, mut slots) = (first.as_ref().map_or(0, |x| x.bias), vec![], BTreeMap::new());
        let (mut movable, mut alone, mut filled) = (false, false, vec![]);
        if let Ok(pe) = Pe::read(&file) {
            shift = module.0.wrapping_sub(pe.base);
            alone = !pe.is_dll() && matches!(pe.subsystem, 2 | 3);
            // what a packer moved by itself is in no table, so the rebuilt file stays where it is
            movable = image.is_none() && pe.can_move() && (pe.dll_flags & 0x40 != 0 || !alone);
            moves = relocations(&file, &pe, module.0);
            if image.is_none() {
                let own = pe.sections.iter().filter(|s| s.flags & S_WRITE != 0);
                filled = own.map(|s| (module.0 + s.rva as u64, module.0 + s.rva as u64 + s.span() as u64)).collect();
                filled.sort_unstable()
            }
            for i in pe.imports(&file) {
                for (name, rva) in i.names {
                    slots.insert(module.0 + rva as u64, (i.dll.clone(), name));
                }
            }
        } else if let Ok(e) = Elf::parse(file.clone()) {
            moves = elf_relocations(&mem, &e, shift);
            movable = e.kind == 3
        }
        let exports = self.exports();
        let is_library = |a: u64| {
            let i = code.partition_point(|r: &(u64, u64, Area)| r.0 <= a);
            code[..i].last().is_some_and(|r| a < r.1 && r.2 == Area::Library)
        };
        let mut by_target: FxMap<u64, u64> = FxMap::default();
        for slot in slots.keys() {
            if let Some(to) = read_word(&mem, *slot, word).filter(|t| is_library(*t)) {
                by_target.entry(to).or_insert(*slot);
            }
        }
        let bare = |n: String| n.split('@').next().unwrap_or("").to_string();
        let stubs = match &first {
            Some(x) if !windows => {
                self.names.imports_of(&mut self.m, x).into_iter().map(|(n, a)| (a, bare(n))).collect()
            }
            _ => BTreeMap::new(),
        };

        let mut known: BTreeMap<u64, u64> = BTreeMap::new();
        let mut starts: BTreeSet<u64> = BTreeSet::new();
        let mut handlers = vec![];
        if let Some(x) = &first {
            let tables = self.names.walker(&mut self.m);
            known = tables.functions(x.base).into_iter().filter(|f| f.0 < f.1).collect();
            handlers = tables.handlers(x.base);
            let named = self.names.functions(&mut self.m, x);
            starts.extend(named.iter().filter(|f| !f.1.contains('@')).map(|f| f.0));
            starts.extend(self.names.start_of(&mut self.m, x));
            starts.extend(self.names.main(&mut self.m).map(|m| m.0));
            starts.extend(names::driver_routines(&self.m, x.base));
        }
        let found = self.names.found.clone();
        let same = found.by_at.iter().filter(|f| f.1.sure == crate::recognize::Sure::Behaves);
        let recognized = same.map(|f| (*f.0, f.1.bare.clone())).collect();
        starts.extend(found.by_at.keys().chain(known.keys()).copied());
        starts.extend(self.clean.given.names.functions.keys().copied());
        let sure = starts.clone();
        starts.extend(found.own.iter().map(|f| f.0));
        // a routine for exceptions may be named by these tables only
        starts.extend(handlers.iter().filter_map(|h| h.by));
        let mut told = starts.clone();
        starts.extend(&found.protected);
        let ranges = match &first {
            Some(_) => vec![module],
            None => all.iter().filter(|g| g.2 & X != 0).map(|g| (g.0, g.1)).collect(),
        };
        if first.is_none() {
            starts.insert(self.m.cpu.regs.at());
        }
        let more: Vec<u64> = starts.iter().copied().collect();
        let bodies = Code::read(&mut self.m.cpu, bits, &ranges, known.clone(), &more);
        self.brake.check()?;
        let mut named = vec![];
        if let Some(x) = &first {
            let main = self.names.main(&mut self.m).map(|m| m.0).filter(|a| x.has(*a));
            named = self.own_starts(x, main);
            let old = hidden.len();
            hidden.extend(guarded);
            hidden.extend(self.left_for(&bodies, &all, &starts, &named, bits).into_iter().filter(|r| inside(r.0)));
            if hidden.len() > old {
                hidden = flat(hidden)
            }
        }
        let mut guards = hidden;
        let (gone, old) = loop {
            let (gone, old) = self.old_bytes(&bodies, &known, &sure, &guards, bits);
            let more = gone.iter().filter_map(|a| self.leads_on(*a, &old, bits)).filter(|t| !within(&guards, *t));
            let home = |t: u64| all.iter().find(|g| t >= g.0 && t < g.1 && g.2 & X != 0 && inside(t));
            let more = more.filter_map(home).map(|g| (g.0, g.1)).filter(|g| !named.iter().any(|a| within(&[*g], *a)));
            let more: Vec<(u64, u64)> = more.collect();
            if more.is_empty() {
                break (gone, old);
            }
            guards = flat([guards, more].concat())
        };
        // new code of an earlier clean belongs to the program, although jumps lead there from its functions
        let made = pretend_image::earlier(&file).into_iter().map(|e| (e.new.wrapping_add(shift), e.size as u64));
        let made: Vec<(u64, u64)> = made.map(|(at, n)| (at, at.saturating_add(n))).collect();
        let hidden = flat([&guards[..], &old].concat());
        let [guards, hidden] = [guards, hidden].map(|l| except(l, &made));
        code = owners(&hidden);
        let real = bodies.bodies.iter().filter(|b| !within(&hidden, *b.0) && !gone.contains(b.0));
        starts.extend(real.flat_map(|b| b.1.calls.iter().copied()));
        let stands = |a: &u64| sure.contains(a) || !within(&hidden, *a);
        starts.retain(stands);
        told.retain(stands);
        starts.extend(machines.inside.iter().chain(&made).map(|m| m.0));
        let in_code = |a: &u64| {
            let i = code.partition_point(|r: &(u64, u64, Area)| r.0 <= *a);
            code[..i].last().is_some_and(|r| *a < r.1 && r.2 != Area::Library)
        };
        starts.retain(in_code);

        let writable: Vec<(u64, u64)> =
            all.iter().filter(|g| g.2 & W != 0 && (inside(g.0) || within(&hidden, g.0))).map(|g| (g.0, g.1)).collect();
        let plain = |g: &&(u64, u64, u8)| inside(g.0) && g.0 > module.0 && g.2 & W == 0;
        let loose_rights = first.is_some() && !all.iter().any(|g| plain(&g) && !within(&machines.inside, g.0));
        let mut parts = vec![];
        writable.iter().for_each(|g| divide(g.0, g.1, &hidden, Area::Hidden, Area::Program, &mut parts));
        let [mut own, secret] = [Area::Program, Area::Hidden]
            .map(|a| parts.iter().filter(|p| p.2 == a).map(|p| (p.0, p.1)).collect::<Vec<(u64, u64)>>());
        // what a thread has for itself, such as its last error, is read like data of the program
        let around = |s: &u64| ((s & !(PAGE - 1)).saturating_sub(PAGE), s.saturating_add(2 * PAGE) & !(PAGE - 1));
        own.extend(segments.iter().filter(|s| **s != 0).map(around));
        let Compared { changed, varied, snaps, began } = self.changing(at, &mem, &writable, [&own, &secret])?;
        let last_called = known.iter().filter_map(|(from, to)| {
            let mut b = [0; 20];
            let from = to.saturating_sub(b.len() as u64).max(*from);
            let n = mem.peek(from, &mut b[..(to - from) as usize]);
            last_call(&b[..n], from, bits).filter(|a| known.contains_key(a))
        });
        let last_called = last_called.collect();
        let [catches, cleans, foreign] = Handled::divide(handlers, &hidden);
        let mut scene = Scene {
            at,
            bits,
            windows,
            mem,
            module,
            main: of.is_none(),
            shift,
            name: first.as_ref().map_or_else(|| self.file.clone(), |x| x.name.clone()),
            file,
            packed: image.is_some(),
            movable,
            alone,
            guards,
            hidden,
            gone,
            interpreters: machines.inside.clone(),
            code,
            slots,
            by_target,
            stubs,
            exports,
            through: BTreeMap::new(),
            sites: BTreeMap::new(),
            moves,
            changed,
            varied,
            apart: Bytes::default(),
            began,
            end: self.end_of_run(at),
            filled,
            compared: snaps,
            named: Default::default(),
            constants: Default::default(),
            segments,
            cpuid,
            numbers,
            loose_rights,
            bodies,
            starts,
            told,
            known,
            catches,
            cleans,
            foreign: foreign.code,
            last_called,
            recognized,
            guesses: Default::default(),
            listed: Default::default(),
            facts: Default::default(),
        };
        if first.is_some() && !scene.hidden.is_empty() {
            let base = self.living(at)?;
            scene.through = scene.find_through(&base, &self.brake);
            scene.sites = scene.find_sites(&base, &self.brake)
        }
        self.brake.check()?;
        Ok(scene)
    }

    /// The program at this moment, or at an earlier one if it has ended there: code can only be tried
    /// while the program runs.
    pub(super) fn living(&mut self, at: Moment) -> Res<Arc<Snap>> {
        let pid = self.program();
        self.goto_in(pid, at)?;
        if self.m.sys.ended.is_some() {
            let start = match self.main_at(at.branch)? {
                Some(m) => Some(m.0),
                None => self.unpacked_at(at.branch)?.map(|s| s.at),
            };
            let last = Moment { at: at.at.saturating_sub(1), ..at };
            for m in start.into_iter().chain([last]) {
                self.goto_in(pid, m)?;
                if self.m.sys.ended.is_none() {
                    break;
                }
            }
        }
        Ok(Arc::new(self.m.snap()))
    }

    /// Functions whose code is somewhere else, and the bytes behind their first one. Those are no
    /// functions, even if one of the others leads there: only pieces of hidden code can be among them.
    fn old_bytes(
        &mut self,
        bodies: &Code,
        known: &BTreeMap<u64, u64>,
        told: &BTreeSet<u64>,
        hidden: &[(u64, u64)],
        bits: u32,
    ) -> (BTreeSet<u64>, Vec<(u64, u64)>) {
        if hidden.is_empty() {
            return Default::default();
        }
        let (mut gone, mut others) = (BTreeSet::new(), vec![]);
        let mut called = told.clone();
        let leads = |b: &Body| b.signs & HIDDEN != 0 && b.calls.iter().any(|t| within(hidden, *t));
        // a lone jump to one more jump may go to what is left of another function
        let passes = |b: &Body| b.thunk && b.calls.last().is_some_and(|t| bodies.bodies.get(t).is_some_and(leads));
        for (at, b) in bodies.bodies.iter().filter(|b| !within(hidden, *b.0)) {
            let end = known.get(at).copied();
            if leads(b) && !end.is_some_and(|e| self.is_whole(*at, e, bits)) {
                gone.insert(*at);
            } else if passes(b) || !b.calls.is_empty() && self.hides(*at, end.unwrap_or(b.end), bits).is_some() {
                others.push(*at)
            } else {
                called.extend(&b.calls)
            }
        }
        let behind = |at: &u64| {
            let next = called.range(at + 1..).next().copied().unwrap_or(u64::MAX);
            let end = known.get(at).copied().unwrap_or(at.saturating_add(MOST_OLD));
            let wall = hidden.iter().map(|h| h.0).find(|h| h > at).unwrap_or(u64::MAX);
            (at + 1, end.min(next).min(wall).max(at + 1))
        };
        let mut old: Vec<(u64, u64)> = flat(gone.iter().map(behind).collect());
        loop {
            let leads = |at: &u64| bodies.bodies[at].calls.iter().any(|t| within(&old, *t) || within(hidden, *t));
            let more: Vec<u64> = others.iter().copied().filter(leads).collect();
            if more.is_empty() {
                return (gone, old);
            }
            others.retain(|a| !more.contains(a));
            old = flat(old.into_iter().chain(more.iter().map(behind)).collect());
            gone.extend(more)
        }
    }

    /// Where a function without code of its own goes after all jumps through old bytes.
    fn leads_on(&self, mut at: u64, old: &[(u64, u64)], bits: u32) -> Option<u64> {
        for _ in 0..32 {
            let mut b = [0; 128];
            let n = self.m.cpu.mem.peek(at, &mut b);
            let mut code = Decoder::with_ip(bits, &b[..n], at, 0).into_iter().take(24);
            let i = code.find(|i| i.is_invalid() || i.flow_control() != FlowControl::Next)?;
            if !matches!(i.flow_control(), FlowControl::Call | FlowControl::UnconditionalBranch) {
                return None;
            }
            at = i.near_branch_target();
            if !within(old, at) {
                return Some(at);
            }
        }
        None
    }

    /// Memory that functions without code of their own go to. All of it belongs to what hides them,
    /// unless functions of the program are there too.
    fn left_for(
        &mut self,
        bodies: &Code,
        all: &[(u64, u64, u8)],
        starts: &BTreeSet<u64>,
        own: &[u64],
        bits: u32,
    ) -> Vec<(u64, u64)> {
        let home = |a: u64| all.iter().find(|g| a >= g.0 && a < g.1 && g.2 & X != 0).map(|g| (g.0, g.1));
        let own: BTreeSet<(u64, u64)> = own.iter().copied().filter_map(home).collect();
        let places: BTreeSet<(u64, u64)> = starts.iter().copied().filter_map(home).collect();
        let mut out = BTreeSet::new();
        for (at, b) in &bodies.bodies {
            let Some(from) = home(*at).filter(|h| own.contains(h) || places.contains(h)) else { continue };
            if !b.calls.iter().any(|c| home(*c).is_some_and(|h| h != from && !own.contains(&h))) {
                continue;
            }
            // what follows a jump belongs to the function as well, up to the next one
            let next = bodies.bodies.range(at + 1..from.1).next().map_or(from.1, |n| *n.0);
            let there = self.hides(*at, b.end.max(next), bits).and_then(|h| home(h.to?));
            out.extend(there.filter(|t| *t != from && !own.contains(t)))
        }
        out.into_iter().collect()
    }

    /// Compares this memory with that of other moments since the program itself began: the pages of `ranges`,
    /// and the bytes of `own`. `secret` is what belongs to hidden code.
    fn changing(
        &mut self,
        at: Moment,
        mem: &Mem,
        ranges: &[(u64, u64)],
        [own, secret]: [&[(u64, u64)]; 2],
    ) -> Res<Compared> {
        let pid = self.m.pid();
        let found = self.main_at(at.branch).ok().flatten();
        let main = found.map(|m| m.0.at);
        let start = self.unpacked_at(at.branch)?.map(|s| s.at.at);
        let since = start.or(main).unwrap_or(0);
        let tip = self.end_of_run(at);
        let mut snaps: Vec<Arc<Snap>> = vec![];
        let mut up = Some((tip.branch, u64::MAX));
        while let Some((id, end)) = up {
            let b = self.line.branch(id);
            // it may have begun in this branch only
            snaps.extend(b.snaps.range(since..end.max(since)).map(|s| s.1.clone()));
            up = b.from.map(|f| (f.branch, f.at + 1))
        }
        let is_same = |s: &Snap| s.sys.threads.get(s.sys.cur).is_some_and(|t| t.pid == pid);
        // the kernel is the same in every process
        let shared = |l: &[(u64, u64)], same: bool| -> Vec<(u64, u64)> {
            l.iter().copied().filter(|r| same || r.0 >> 63 != 0).collect()
        };
        // until its main function begins, a program fills in data that never changes again
        let begin = main.unwrap_or(since).max(since).min(tip.at);
        let (mut varied, mut hidden) = (Bytes::default(), Bytes::default());
        let pages: u64 = own.iter().map(|r| (r.1 - r.0) / PAGE + 1).sum();
        let step = (pages.saturating_mul(snaps.len() as u64) / MOST_PAGES).max(1) as usize;
        for s in snaps.iter().filter(|s| s.icount >= begin).step_by(step) {
            differences(mem, &s.mem, &shared(own, is_same(s)), &mut varied)
        }
        self.brake.check()?;
        snaps.retain(|s| is_same(s));
        // a short run has hardly any snapshots
        let enough = snaps.iter().filter(|s| s.icount >= begin).count() >= MOST_COMPARED;
        let few = if enough { 0 } else { MOST_COMPARED as u64 };
        let length = tip.at - begin;
        let mut moments: Vec<u64> = (0..=few).map(|k| begin + length.saturating_mul(k) / few.max(1)).collect();
        moments.dedup();
        for n in moments {
            self.goto(Moment { at: n, ..tip })?;
            let same = self.m.pid() == pid;
            differences(mem, &self.m.cpu.mem, &shared(own, same), &mut varied);
            if n > begin && length >= LONG {
                differences(mem, &self.m.cpu.mem, &shared(secret, same), &mut hidden)
            }
        }
        let step = snaps.len().div_ceil(MOST_COMPARED).max(1);
        let last = snaps.last().cloned();
        let list: Vec<_> = snaps.into_iter().step_by(step).chain(last).collect();
        let (mut out, mut left) = (hidden.keys().copied().collect::<HashSet<u64>>(), MOST_CHANGING);
        for (p, new) in hidden {
            let bits = varied.entry(p).or_insert([0; 64]);
            bits.iter_mut().zip(new).for_each(|(b, n)| *b |= n)
        }
        let (mut a, mut b) = ([0; PAGE as usize], [0; PAGE as usize]);
        for p in ranges.iter().flat_map(|r| (r.0..r.1).step_by(PAGE as usize)) {
            left = left.saturating_sub(PAGE);
            if left == 0 {
                // what was not compared counts as changing
                out.insert(p >> 12);
                continue;
            }
            let n = mem.peek(p, &mut a);
            let differs = |s: &Arc<pretend_os::Snap>, b: &mut [u8]| s.mem.peek(p, b) != n || a[..n] != b[..n];
            if list.iter().any(|s| differs(s, &mut b)) {
                out.insert(p >> 12);
            }
        }
        self.brake.check()?;
        // before the program was unpacked, something else can be where its main function is
        let began = Began { at: begin, main: found.filter(|_| start.is_none()).map(|m| m.1) };
        Ok(Compared { changed: out, varied, snaps: list, began })
    }
}

/// Where the call goes that is the last instruction of this code.
fn last_call(b: &[u8], from: u64, bits: u32) -> Option<u64> {
    let len = b.len() - b.iter().rev().take_while(|c| matches!(c, 0xcc | 0x90)).count();
    let at = len.checked_sub(5)?;
    let to = i32::from_le_bytes(b[at + 1..len].try_into().ok()?) as i64 as u64;
    let to = from.wrapping_add(len as u64).wrapping_add(to);
    (b[at] == 0xe8).then_some(if bits == 64 { to } else { to & 0xffff_ffff })
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::clean::check::tests::ended;
    use crate::clean::seen::tests::{calls_if_set, run_with, CALLED, TRIPLE};
    use crate::engine::{Engine, Roots};
    use serde_json::json;

    /// A program that has ended. For `during` instructions the number at 402048h was not 0, and no operand says so.
    pub fn sets_and_clears(before: u32, during: u32, after: u32) -> (Engine, Session, Moment) {
        // mov ecx, n; loop $
        let wait = |n: u32| [&[0xb9u8][..], &n.to_le_bytes(), &[0xe2, 0xfe]].concat();
        let parts = [
            // lea rdi, [402040h]; add rdi, 8
            vec![0x48, 0x8d, 0x3d, 0x39, 0x10, 0, 0, 0x48, 0x83, 0xc7, 8],
            wait(before),
            // mov dword [rdi], 7
            vec![0xc7, 0x07, 7, 0, 0, 0],
            wait(during),
            // and dword [rdi], 0
            vec![0x83, 0x27, 0],
            wait(after),
            // xor edi, edi; mov eax, 60; syscall
            vec![0x31, 0xff, 0xb8, 60, 0, 0, 0, 0x0f, 0x05],
        ];
        let mut code = parts.concat();
        code.resize(0x1100, 0);
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"raw": true, "bits": 64, "file": {"name": "tiny"}});
        let mut s = crate::open::open(&e, "s1", &a, code).unwrap().0;
        s.cmd_run(&json!({})).unwrap();
        let tip = s.line.branch(0).tip();
        (e, s, tip)
    }

    #[test]
    fn data_that_changed_in_a_short_run_is_not_steady() {
        let (_e, mut s, tip) = sets_and_clears(5, 1000, 5);
        let scene = s.scene(tip, None).unwrap();
        assert!(!scene.is_steady(0x402048, 4) && !scene.is_steady(0x402044, 8));
        assert!(scene.changes(0x402048, 4) && !scene.changes(0x402080, 8));
        // the number behind it never changed
        assert!(scene.is_steady(0x40204c, 4) && scene.is_steady(0x402080, 8))
    }

    #[test]
    fn a_scene_with_other_values_and_without_constants() {
        let (_e, mut s, tip) = sets_and_clears(5, 5, 5);
        let scene = s.scene(tip, None).unwrap();
        let places = BTreeMap::from([(0x402080, vec![1, 2])]);
        let other = scene.with_values(&places);
        assert_eq!((other.read(0x402080, 4), scene.read(0x402080, 4)), (vec![1, 2, 0, 0], vec![0; 4]));
        let apart = scene.without(&places);
        assert!(scene.is_steady(0x402080, 8) && !apart.is_steady(0x402081, 1) && apart.is_steady(0x402082, 1));
        assert!(apart.changes(0x402080, 8) && apart.is_filled(0x402080, 8) && !scene.is_filled(0x402080, 8));
        assert!(apart.is_apart(0x40207a, 8) && !apart.is_apart(0x402082, 8) && !scene.is_apart(0x402080, 8));
        assert!(scene.is_like(&other) && scene.is_like(&apart));
        let more =
            scene.with_code((tip, scene.mem.clone()), &[(0x7000_0000, 0x7000_1000, Area::Hidden)], Arc::default());
        assert!(more.area(0x7000_0800) == Area::Hidden && within(&more.hidden, 0x7000_0800));
        assert!(scene.area(0x7000_0800) == Area::None && more.area(0x401000) == scene.area(0x401000))
    }

    #[test]
    fn data_is_compared_in_all_snapshots() {
        let (_e, mut s, tip) = sets_and_clears(350, 60, 3000);
        for at in (100..=3000).step_by(100) {
            s.goto(Moment { branch: 0, at }).unwrap();
            let snap = Arc::new(s.m.snap());
            s.line.branches.get_mut(&0).unwrap().snaps.insert(at, snap);
        }
        let scene = s.scene(tip, None).unwrap();
        let shows = |x: &Arc<Snap>| read_word(&x.mem, 0x402048, 4) == Some(7);
        assert!(s.line.branch(0).snaps.values().any(shows) && !scene.compared.iter().any(shows));
        assert!(!scene.is_steady(0x402048, 4) && scene.is_steady(0x402080, 8))
    }

    #[test]
    fn a_branch_from_before_the_main_function_has_a_scene() {
        let (_e, mut s, _) = calls_if_set(3, &[(0x80, TRIPLE)]);
        s.names.set_main(&s.m, (CALLED, CALLED + TRIPLE.len() as u64));
        let tip = run_with(&mut s, &[(0x40_2000, &[5][..])]);
        let scene = s.scene(tip, None).unwrap();
        let from = s.line.branch(tip.branch).from.unwrap();
        assert!(scene.began.main == Some(CALLED) && scene.began.at > from.at + 1);
        assert!(scene.compared.iter().all(|x| x.icount >= scene.began.at));
        assert!(s.lifted(&scene, CALLED).unwrap().open.is_empty())
    }

    #[test]
    fn a_scene_belongs_to_one_list_of_names() {
        let (_e, mut s, scene) = ended();
        assert!(Arc::ptr_eq(&s.scene(scene.at, None).unwrap(), &scene));
        let old = Arc::as_ptr(&s.names.found);
        for _ in 0..100 {
            s.names.found = Arc::default();
            assert_ne!(Arc::as_ptr(&s.names.found), old, "another list has the address of the first one")
        }
        assert!(!Arc::ptr_eq(&s.scene(scene.at, None).unwrap(), &scene))
    }

    #[test]
    fn code_names_data_with_numbers_and_registers() {
        let of = |bits: u32, code: &[u8]| {
            let mut out = BTreeSet::new();
            names_of(bits, code, 0x1000, |a| (0x5000..0x6000).contains(&a), &mut out);
            // the distances in operands are smaller, or negative
            out.range(0x1000..0x6000).copied().collect::<Vec<u64>>()
        };
        let code = [
            // mov rax, 5010h; mov [rax+20h], ecx; mov edx, [rax+40h]; add rax, 8; mov [rax], ecx
            &[0x48, 0xb8, 0x10, 0x50, 0, 0, 0, 0, 0, 0, 0x89, 0x48, 0x20, 0x8b, 0x50, 0x40][..],
            &[0x48, 0x83, 0xc0, 8, 0x89, 0x08],
            // cmp rcx, 5080h; mov edi, 9000h
            &[0x48, 0x81, 0xf9, 0x80, 0x50, 0, 0, 0xbf, 0, 0x90, 0, 0],
            // lea rbx, [5100h]; call $+5; mov byte [rbx+rcx+8], 1
            &[0x48, 0x8d, 0x1d, 0xd7, 0x40, 0, 0, 0xe8, 0, 0, 0, 0, 0xc6, 0x44, 0x0b, 8, 1],
        ];
        assert_eq!(of(64, &code.concat()), [0x5010, 0x5030, 0x5100, 0x5108]);
        // mov ecx, 5200h; mov [ecx-8], eax
        assert_eq!(of(32, &[0xb9, 0, 0x52, 0, 0, 0x89, 0x41, 0xf8]), [0x51f8, 0x5200])
    }

    #[test]
    fn a_call_at_the_very_end_is_found() {
        let code = [0x55, 0xe8, 0xfa, 0xff, 0xff, 0xff, 0xcc, 0xcc];
        assert_eq!(last_call(&code, 0x1000, 64), Some(0x1000));
        assert_eq!(last_call(&code[..6], 0x1000, 32), Some(0x1000));
        assert_eq!(last_call(&[0xe8, 0, 0, 0, 0, 0xc3], 0x1000, 64), None);
        assert_eq!(last_call(&[0xe8, 0, 0], 0x1000, 64), None);
        assert_eq!(last_call(&[0xcc; 20], 0x1000, 64), None);
    }

    #[test]
    fn handlers_of_hidden_code_say_nothing_about_the_function() {
        let of = |at: u64, by: u64, known: bool| Handler {
            at,
            code: vec![(at, at + 0x100)],
            does: if known { Does::Catches } else { Does::Nothing },
            known,
            by: Some(by),
        };
        let hidden = [(0x5000, 0x9000)];
        let list = vec![of(0x1000, 0x1f00, false), of(0x5000, 0x8000, false), of(0x5200, 0x8000, true)];
        let more = [of(0x5400, 0x1f00, false), of(0x5600, 0x1f00, true)];
        let [catches, cleans, foreign] = Handled::divide([&list[..], &more].concat(), &hidden);
        assert_eq!((catches.by.into_iter().collect::<Vec<_>>(), cleans.by.len()), (vec![0x5600], 0));
        assert_eq!(foreign.code, [(0x5000, 0x5100), (0x5200, 0x5300), (0x5400, 0x5500)])
    }

    #[test]
    fn ranges_are_divided_at_the_borders_of_hidden_parts() {
        let mut out = vec![];
        divide(10, 50, &[(0, 5), (15, 20), (40, 60)], Area::Hidden, Area::Program, &mut out);
        let p = Area::Program;
        assert_eq!(out, [(10, 15, p), (15, 20, Area::Hidden), (20, 40, p), (40, 50, Area::Hidden)]);
        out.clear();
        divide(10, 50, &[], Area::Hidden, p, &mut out);
        assert_eq!(out, [(10, 50, p)]);
        assert_eq!(except(vec![(0, 5), (10, 50)], &[(12, 20), (40, 60), (7, 9)]), [(0, 5), (10, 12), (20, 40)]);
        assert!(within(&[(1, 3), (5, 9)], 5) && !within(&[(1, 3), (5, 9)], 3));
    }
}
