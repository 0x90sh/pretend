//! Code that exists only in memory: unpacked programs, libraries mapped by hand, decrypted functions and raw code. The
//! journal of a run says what ran and when, and the moments it names say the rest.

use crate::names::{self, Module};
use crate::rebuild::{self, Built, Exports, Library, Shape};
use crate::say::{count, short, size, some, Reply};
use crate::session::{Res, Session};
use crate::through::Detour;
use crate::timeline::Moment;
use crate::whence::Budget;
use pretend_core::arch::Arch;
use pretend_core::code::Block;
use pretend_core::fresh::{Fresh, Piece};
use pretend_core::interp::Observer;
use pretend_core::mem::{Back, RESERVED};
use pretend_core::Cpu;
use pretend_os::elf::Elf;
use pretend_os::event::{Event, What};
use pretend_os::machine::{Image, Watcher, IMAGES};
use pretend_os::pe::{self, Pe};
use pretend_os::Os;
use serde_json::{json, Value};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

/// Areas that are looked at in the order of their first run, and as many again of those behind them that matter most.
const MOST_AREAS: usize = 24;
/// What the first instructions of a program put on the stack: saved registers, and the frame of the C runtime.
const PROLOGUE: u64 = 0x200;
const DECODED: &str = "decoded";
const SMALL: u64 = 64;
/// Other processes in which the start of a program is looked for.
const MOST_CHILDREN: usize = 8;
/// The functions of Windows that call the start of a thread.
const STARTERS: [&str; 2] = ["BaseThreadInitThunk", "RtlUserThreadStart"];
const MOST_IMAGE: u64 = 256 << 20;
/// Instructions that the search for a source may repeat.
const REACH: u64 = 150_000_000;
/// Engines that compile code while a program runs. What they write says nothing about the program.
const COMPILERS: [&str; 9] = [
    "clrjit.dll",
    "mscorjit.dll",
    "coreclr.dll",
    "clr.dll",
    "mscorwks.dll",
    "jscript9.dll",
    "jvm.dll",
    "libcoreclr.so",
    "libjvm.so",
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Image,
    Raw,
    Changed,
}

#[derive(Clone, Debug)]
pub struct Area {
    pub pid: u32,
    pub base: u64,
    pub end: u64,
    pub inside: Option<(Module, String)>,
    /// It is inside of the program that the process was made from, not of a library.
    pub own: bool,
}

struct Ground<'a> {
    area: Arc<Area>,
    pieces: Vec<&'a Piece>,
}

/// Where the program of a process got control.
struct Opening {
    pid: u32,
    /// Nothing if another process unmapped it.
    file: Option<Module>,
    entry: u64,
    first: Moment,
    sp: u64,
    space: u32,
    /// It was a callback for thread storage, and the entry point was not reached.
    early: bool,
    child: Option<Child>,
}

/// How a process that is not the first one got its program.
#[derive(Clone, Copy, PartialEq)]
enum Child {
    /// It began with a file of its own.
    Started,
    /// Its first instruction was already new, so another process wrote the program.
    Filled,
    /// It is a copy of its parent. What was there at this moment is no step of a packer.
    Forked(Moment),
}

impl Opening {
    fn sees(&self, p: &Piece) -> bool {
        p.space == self.space || p.space == 0
    }

    fn fits(&self, p: &Piece) -> bool {
        self.sees(p) && p.sp == self.sp && p.when >= self.first.at
    }
}

struct Begin {
    at: Moment,
    pc: u64,
    sure: bool,
    pid: u32,
    base: u64,
    steps: u64,
    early: bool,
    entry: u64,
    child: Option<Child>,
}

impl Begin {
    fn is_in(&self, pid: u32, base: u64) -> bool {
        self.base == base && share(self.pid, pid, base)
    }
}

/// Whether an address means the same memory in two processes. All of them share the kernel.
pub fn share(a: u32, b: u32, at: u64) -> bool {
    a == b || at >> 63 != 0
}

/// The calls that did not come back yet, from the last moment on at which the stack was as at the start.
struct Calls {
    top: u64,
    last: (u64, u64),
    open: Option<Vec<u64>>,
}

impl Calls {
    fn see(&mut self, c: &mut Cpu) {
        const STACK: u64 = 1 << 20;
        const LONGEST: u64 = 15;
        let (pc, sp, w) = (c.regs.at(), c.regs.sp(), c.regs.word() as u64);
        if sp >= self.top && sp - self.top <= PROLOGUE {
            self.open = Some(vec![])
        } else if sp > self.top || self.top - sp > STACK {
            // another thread
            return;
        } else if let Some(open) = &mut self.open {
            open.retain(|at| *at >= sp);
            let (from, before) = self.last;
            let behind = |at: u64| at > from && at - from <= LONGEST;
            if before.wrapping_sub(sp) == w && crate::expr::return_address(c).is_some_and(behind) {
                open.push(sp)
            }
        }
        self.last = (pc, sp)
    }
}

impl Observer for Calls {
    const OPS: bool = false;
    fn insn(&mut self, c: &mut Cpu, _: &Block, _: usize) -> bool {
        self.see(c);
        false
    }
}

impl Watcher for Calls {
    const SEES: bool = false;
}

impl Ground<'_> {
    fn has(&self, p: &Piece) -> bool {
        p.at >= self.area.base && p.at < self.area.end && p.space == self.pieces[0].space
    }

    fn ran(&self) -> Vec<(u64, u64)> {
        names::flat(self.pieces.iter().map(|p| (p.at, p.at + p.len as u64)).collect())
    }
}

#[derive(Clone, Default)]
pub struct Origin {
    by: Vec<(&'static str, u64)>,
    from: Option<(String, u64)>,
    /// The system or a library wrote it on its own.
    foreign: bool,
    state: Followed,
}

#[derive(Clone, Copy, Default, PartialEq)]
enum Followed {
    /// Only the last write is known.
    #[default]
    Once,
    Partly,
    Whole,
}

/// What is known about an area from the moment of its first run. It is the same in every branch that contains it.
#[derive(Clone)]
pub struct Told {
    pub title: String,
    pub head: Option<Vec<u8>>,
    pub built: Option<Arc<Built>>,
    pub file: u64,
    pub bias: u64,
    pub size: u64,
    pub entry: u64,
}

#[derive(Clone)]
pub struct Part {
    pub name: String,
    pub section: String,
    pub kind: Kind,
    pub main: bool,
    pub pid: u32,
    pub base: u64,
    pub size: u64,
    pub first: Moment,
    pub start: u64,
    pub ran: Vec<(u64, u64)>,
    pub told: Arc<Told>,
    /// The new code whose origin counts for the whole part.
    piece: (Moment, u64),
    len: u64,
    wanted: bool,
}

#[derive(Clone, Debug)]
pub struct Start {
    pub pid: u32,
    pub at: Moment,
    pub pc: u64,
    /// The stack is the same as at the entry point of the file.
    pub sure: bool,
    /// It is outside of the sections of the packer, so it is no further step of it.
    pub done: bool,
    pub layers: u64,
    /// What `dump:` calls it: its file or image, or the number of a process that is not the first one.
    pub name: String,
    pub libraries: Vec<(String, u64)>,
    /// Ranges of the same file that only served to unpack it.
    pub packer: Arc<Vec<(u64, u64)>>,
}

impl Start {
    pub fn is_in(&self, i: &Image) -> bool {
        share(self.pid, i.pid, i.base) && self.pc.wrapping_sub(i.base) < i.size
    }
}

#[derive(Clone, Default)]
pub struct Found {
    pub parts: Vec<Part>,
    /// The start of the program that was opened.
    pub start: Option<Start>,
    /// The starts of programs in other processes, one for each.
    pub children: Vec<Start>,
    /// Other processes with new code in which a limit ended the search for a start.
    pub unknown: u64,
    pub more: u64,
    pub full: bool,
    pub images: Arc<Vec<Image>>,
}

#[derive(Default)]
pub struct Known {
    found: HashMap<u32, (usize, Arc<Found>)>,
    areas: HashMap<(Moment, u64), Arc<Area>>,
    told: HashMap<(Moment, u64, bool), Arc<Told>>,
    origins: HashMap<(Moment, u64), Origin>,
    exports: Option<(u64, Arc<Exports>)>,
    files: u64,
    stacks: HashMap<Moment, (u64, u32)>,
    there: HashSet<(Moment, Moment)>,
    jumps: HashMap<(Moment, u64), bool>,
    /// First arrivals of other processes at their entry point, by the moment of their first new code.
    entered: HashMap<Moment, Option<Moment>>,
    /// Before when a process did nothing, by branch and process.
    born: HashMap<(u32, u32), u64>,
    begins: HashMap<(Moment, u64), bool>,
    /// By branch and process.
    pub detours: HashMap<(u32, u32), (usize, Vec<(u64, Detour)>)>,
}

impl Found {
    pub fn best(&self) -> Option<&str> {
        let image = || self.parts.iter().find(|p| p.kind == Kind::Image);
        let other = || self.parts.iter().find(|p| p.kind == Kind::Raw || p.main);
        self.starts().next().map(|s| &s.name[..]).or_else(|| image().or_else(other).map(|p| &p.name[..]))
    }

    /// The start of the program that was opened comes first.
    pub fn starts(&self) -> impl Iterator<Item = &Start> {
        self.start.iter().chain(&self.children)
    }
}

impl Told {
    fn bytes(&self) -> Arc<Vec<u8>> {
        self.built.as_ref().map_or_else(Default::default, |b| Arc::new(b.bytes.clone()))
    }
}

impl Part {
    pub fn end(&self) -> u64 {
        self.base + self.size
    }

    pub fn ran_bytes(&self) -> u64 {
        self.ran.iter().map(|r| r.1 - r.0).sum()
    }

    /// Whether a program starts in it.
    pub fn holds(&self, s: &Start) -> bool {
        share(self.pid, s.pid, self.base) && (self.base..self.end()).contains(&s.pc)
    }
}

pub fn compiles(x: &Module) -> bool {
    COMPILERS.iter().any(|c| x.name.eq_ignore_ascii_case(c))
}

pub fn sections(d: &Arc<Vec<u8>>, x: &Module) -> Vec<(String, u64, u64, bool)> {
    if let Ok((p, _)) = Pe::head(d) {
        let row = |s: &pe::Section| {
            let from = x.base + s.rva as u64;
            let size = if s.vsize > 0 { s.vsize } else { s.span() } as u64;
            (s.name.clone(), from, from + size.next_multiple_of(4096), s.flags & pe::S_EXEC != 0)
        };
        return p.sections.iter().map(row).collect();
    }
    let Ok(e) = Elf::parse(d.clone()) else { return vec![] };
    let named = e.sections.iter().filter(|s| s.flags & 2 != 0 && s.size > 0);
    let v: Vec<_> = named
        .map(|s| {
            let from = s.addr.wrapping_add(x.bias);
            (s.name.clone(), from, from.saturating_add(s.size), s.flags & 4 != 0)
        })
        .collect();
    if v.iter().any(|s| s.3) {
        return v;
    }
    let row = |(i, s): (usize, &pretend_os::elf::Segment)| {
        let from = s.addr.wrapping_add(x.bias);
        (format!("segment {i}"), from, from.saturating_add(s.mem), s.flags & 1 != 0)
    };
    e.loads().enumerate().map(row).collect()
}

/// The first function that Windows calls in an image, before the entry point.
fn first_callback(d: &[u8], base: u64) -> Option<u64> {
    let p = Pe::read(d).ok()?;
    let at = *p.tls(d)?.callbacks.first()?;
    Some(at.wrapping_sub(p.base).wrapping_add(base))
}

/// The most important of some pieces of code, one for each part of memory: first those with a mark, then those that
/// belong to the most code.
fn choose<'a>(list: &[&'a Piece], marked: impl Fn(&Piece) -> bool, most: usize) -> Vec<&'a Piece> {
    let mut parts: BTreeMap<(u32, u64), (bool, u64, usize)> = BTreeMap::new();
    for (i, p) in list.iter().enumerate() {
        let x = parts.entry(part_of(p)).or_insert((false, 0, i));
        x.0 |= marked(p);
        x.1 += p.len as u64
    }
    let mut v: Vec<_> = parts.into_values().collect();
    v.sort_by_key(|x| (!x.0, Reverse(x.1), x.2));
    v.into_iter().take(most).map(|x| list[x.2]).collect()
}

/// Windows gives out addresses in units of this size.
fn part_of(p: &Piece) -> (u32, u64) {
    (p.space, p.at >> 16)
}

impl Session {
    pub fn made_code(&mut self, branch: u32) -> Res<Arc<Found>> {
        let fresh = self.line.branch(branch).fresh.clone();
        if let Some((n, f)) = self.unpacked.found.get(&branch) {
            if *n == fresh.list.len() {
                return Ok(f.clone());
            }
        }
        let (back, first) = (self.here_now(), self.first_process());
        let found = match fresh.list.is_empty() {
            true => Ok(Found::default()),
            false => self.as_process(first, |s| s.aside(|s| s.find_made(branch, &fresh))),
        };
        self.show_images(back.branch);
        self.goto(back)?;
        let found = Arc::new(found?);
        if !found.images.is_empty() {
            // what counts as code of the program is different now
            self.forget_surveys()
        }
        self.unpacked.found.insert(branch, (fresh.list.len(), found.clone()));
        self.show_images(back.branch);
        Ok(found)
    }

    /// A branch that has not made its images yet uses the names from the branch it comes from. Only the process that a
    /// command is about gets a new program, for all others the run looks as it did.
    pub fn show_images(&mut self, branch: u32) {
        let (own, first) = (self.program(), self.first_process());
        let mut v: Vec<Image> = vec![];
        let mut at = Some(branch);
        while let Some(b) = at {
            if let Some((_, f)) = self.unpacked.found.get(&b) {
                if own == first && v.is_empty() && !f.images.is_empty() && Arc::ptr_eq(&f.images, &self.m.images) {
                    return;
                }
                let same = |x: &Image, i: &Image| share(x.pid, i.pid, i.base) && (x.base == i.base || x.name == i.name);
                let new = f.images.iter().filter(|i| !v.iter().any(|x| same(x, i)));
                let mut new: Vec<Image> = new.cloned().collect();
                for i in new.iter_mut().filter(|_| own != first) {
                    let start = f.children.iter().find(|s| s.pid == own && i.pid == own && s.is_in(i));
                    i.leads = start.map(|s| s.at.at);
                    i.packer = start.map_or(Arc::default(), |s| s.packer.clone())
                }
                v.extend(new)
            }
            at = self.line.branch(b).from.map(|f| f.branch)
        }
        self.m.images = match self.unpacked.found.get(&branch) {
            Some((_, f)) if own == first && f.images.len() == v.len() => f.images.clone(),
            _ => Arc::new(v),
        }
    }

    fn find_made(&mut self, branch: u32, fresh: &Arc<Fresh>) -> Res<Found> {
        self.m.images = Default::default();
        let first = self.line.branch(0).snaps.values().next().unwrap().clone();
        let old = |p: &Piece| {
            let mut b = vec![0; p.len as usize];
            first.mem.peek(p.at, &mut b) == b.len() && b == fresh.code(p)
        };
        let list: Vec<&Piece> = fresh.list.iter().filter(|p| !old(p)).collect();
        let (mut grounds, rest) = self.grounds_of(branch, &list)?;
        let (openings, unknown) = match grounds.is_empty() {
            true => (vec![], 0),
            false => {
                let first = self.opening(branch)?;
                self.child_openings(branch, &list, first)?
            }
        };
        let more = self.more_grounds(branch, &rest, &openings, &mut grounds)?;
        let mut begins: Vec<Begin> = vec![];
        for o in &openings {
            begins.extend(self.start_of(branch, &grounds, o)?)
        }
        self.goto_in(self.program(), self.line.branch(branch).tip())?;
        let main = names::loaded(&self.m).first().map(|x| x.base);
        // the searches may repeat a part of the run, and the original program comes first
        let reach = REACH + self.line.branch(branch).end / 10;
        let (mut left, mut apart) = (Budget(reach), Budget(reach));
        let of = |g: &Ground, child: bool| {
            begins.iter().any(|b| b.child.is_some() == child && b.is_in(g.area.pid, g.area.base))
        };
        grounds.sort_by_key(|g| (!of(g, false), g.pieces[0].when));
        let mut parts = vec![];
        for g in &grounds {
            let left = if of(g, true) { &mut apart } else { &mut left };
            parts.extend(self.describe(branch, g, &begins, main, left)?)
        }
        parts.sort_by_key(|p| p.first.at);
        for (i, p) in parts.iter_mut().filter(|p| p.kind != Kind::Changed).enumerate() {
            p.name = format!("mem{}", i + 1)
        }
        let begin = begins.iter().find(|b| b.child.is_none());
        let made = |p: &Part| Image {
            name: p.name.as_str().into(),
            pid: p.pid,
            base: p.base,
            size: p.size,
            bias: p.told.bias,
            file: p.told.file,
            bytes: p.told.bytes(),
            leads: begin.filter(|b| b.is_in(p.pid, p.base) && p.kind == Kind::Image).map(|b| b.at.at),
            packer: Default::default(),
        };
        let mut images: Vec<Image> = parts.iter().filter(|p| p.kind != Kind::Changed).map(made).collect();
        let (mut start, mut children) = (None, vec![]);
        for b in &begins {
            match b.child {
                None => start = Some(self.settle(b, &grounds, &parts, &mut images, &mut left)?),
                Some(_) => children.push(self.settle(b, &grounds, &parts, &mut images, &mut apart)?),
            }
        }
        children.sort_by_key(|s| s.at.at);
        Ok(Found { parts, start, children, unknown, more, full: fresh.full, images: Arc::new(images) })
    }

    /// The areas that ran first, and the code outside of them.
    fn grounds_of<'a>(&mut self, branch: u32, list: &[&'a Piece]) -> Res<(Vec<Ground<'a>>, Vec<&'a Piece>)> {
        let at = |p: &Piece| Moment { branch, at: p.when };
        let mut v: Vec<Ground> = vec![];
        let mut rest = vec![];
        for p in list.iter().copied() {
            if let Some(g) = v.iter_mut().rev().find(|g| g.has(p)) {
                g.pieces.push(p)
            } else if v.len() < MOST_AREAS {
                v.push(Ground { area: self.area_of(at(p), p)?, pieces: vec![p] })
            } else {
                rest.push(p)
            }
        }
        self.goto_in(self.program(), self.line.branch(branch).tip())?;
        if names::loaded(&self.m).iter().any(compiles) {
            rest.clear();
            for g in std::mem::take(&mut v) {
                let image = |h: Vec<u8>| Pe::head(&h).map_or(true, |p| !p.0.is_dotnet());
                if g.area.inside.is_some() || self.head_at(at(g.pieces[0]), &g.area)?.is_some_and(image) {
                    v.push(g)
                }
            }
        }
        Ok((v, rest))
    }

    /// Adds the areas behind the first ones that may be the original program or have the most code. Returns how many
    /// are left.
    fn more_grounds<'a>(
        &mut self,
        branch: u32,
        rest: &[&'a Piece],
        openings: &[Opening],
        v: &mut Vec<Ground<'a>>,
    ) -> Res<u64> {
        let first = v.len();
        for p in choose(rest, |p| openings.iter().any(|o| o.fits(p)), MOST_AREAS) {
            if !v[first..].iter().any(|g| g.has(p)) {
                v.push(Ground { area: self.area_of(Moment { branch, at: p.when }, p)?, pieces: vec![p] })
            }
        }
        let new = &mut v[first..];
        let mut left = BTreeSet::new();
        for p in rest.iter().copied() {
            match new.iter_mut().find(|g| g.has(p)) {
                Some(g) if std::ptr::eq(g.pieces[0], p) => {}
                Some(g) => g.pieces.push(p),
                None => _ = left.insert(part_of(p)),
            }
        }
        new.iter_mut().for_each(|g| g.pieces.sort_by_key(|p| p.when));
        Ok(left.len() as u64)
    }

    fn describe(
        &mut self,
        branch: u32,
        g: &Ground,
        begins: &[Begin],
        main: Option<u64>,
        left: &mut Budget,
    ) -> Res<Option<Part>> {
        let a = &g.area;
        let starts = begins.iter().find(|b| b.is_in(a.pid, a.base));
        let packed = begins.iter().any(|b| b.child.is_none());
        let whole = starts.is_some() && a.inside.is_none();
        let p = g.pieces.iter().find(|p| !whole || starts.is_some_and(|b| b.at.at == p.when)).unwrap_or(&g.pieces[0]);
        let ran = g.ran();
        // how the steps of a packer were made matters less than the program behind them
        let small = ran.iter().map(|r| r.1 - r.0).sum::<u64>() < SMALL;
        let elsewhere = a.pid != self.program();
        // what another process wrote there has nothing to do with the packer
        let foreign = !share(a.pid, self.program(), a.base);
        let wanted = starts.is_some() || foreign || if a.inside.is_some() { !packed } else { !small || elsewhere };
        let left = if wanted { left } else { &mut Budget(0) };
        let at = Moment { branch, at: p.when };
        let own = |x: &Module| if foreign { a.own } else { Some(x.base) == main };
        let other = a.inside.as_ref().is_some_and(|x| !own(&x.0));
        if wanted && starts.is_none() {
            let o = self.writer_of(at, p.at, p.len as u64, left)?;
            if o.foreign || other && o.by.is_empty() {
                return Ok(None);
            }
        }
        let told = self.examine(at, p, a, &ran, whole.then_some(&[]), left)?;
        let kind = match (&a.inside, &told.built) {
            (Some(_), _) => Kind::Changed,
            (_, Some(_)) => Kind::Image,
            _ => Kind::Raw,
        };
        let (name, section) = a.inside.as_ref().map(|(x, s)| (x.name.clone(), s.clone())).unwrap_or_default();
        Ok(Some(Part {
            name,
            section,
            kind,
            main: a.inside.is_some() && !other && !foreign,
            pid: a.pid,
            base: a.base,
            size: told.size,
            first: self.home(Moment { branch, at: g.pieces[0].when }),
            start: g.pieces[0].at,
            ran,
            told,
            piece: (self.home(at), p.at),
            len: p.len as u64,
            wanted,
        }))
    }

    fn settle(
        &mut self,
        b: &Begin,
        grounds: &[Ground],
        parts: &[Part],
        images: &mut Vec<Image>,
        left: &mut Budget,
    ) -> Res<Start> {
        let g = grounds.iter().find(|g| b.is_in(g.area.pid, g.area.base)).ok_or("the start is in no known memory")?;
        let part = parts.iter().find(|p| b.is_in(p.pid, p.base));
        let mut told = part.map(|p| p.told.clone());
        let mut name = part.map_or(String::new(), |p| p.name.clone());
        let mut done = part.is_some_and(|p| p.kind == Kind::Image);
        let mut around = Arc::default();
        if let Some((x, _)) = &g.area.inside {
            let whole = Area { pid: b.pid, base: x.base, end: x.base + x.size, inside: None, own: false };
            let ran = names::flat(
                grounds
                    .iter()
                    .filter(|g| share(g.area.pid, b.pid, x.base))
                    .filter(|g| whole.base <= g.area.base && g.area.end <= whole.end)
                    .flat_map(|g| g.ran())
                    .collect(),
            );
            let p = g.pieces.iter().find(|p| p.when == b.at.at).unwrap_or(&g.pieces[0]);
            around = Arc::new(self.packer_of(x, grounds, b)?);
            let new = self.examine(b.at, p, &whole, &ran, Some(&around[..]), left)?;
            images.push(Image {
                name: x.name.as_str().into(),
                pid: whole.pid,
                base: x.base,
                size: x.size,
                bias: new.bias,
                file: new.file,
                bytes: new.bytes(),
                leads: Some(b.at.at).filter(|_| b.child.is_none()),
                packer: if b.child.is_none() { around.clone() } else { Arc::default() },
            });
            (told, name) = (Some(new), x.name.clone());
            done = g.area.end <= b.entry || b.child == Some(Child::Filled) && b.steps == 1
        }
        self.goto(b.at)?;
        self.keep_moment(b.at);
        let at = self.home(b.at);
        // what the first process did for itself is no layer of the program in another one
        let near = parts.iter().filter(|p| match b.child {
            None => true,
            Some(Child::Filled) => false,
            Some(_) => p.pid == b.pid,
        });
        let before = near.filter(|p| p.first.at < at.at && !(p.base..p.end()).contains(&b.pc)).count();
        let pid = if b.child.is_some() { b.pid } else { self.first_process() };
        if b.child.is_some() {
            name = pid.to_string()
        }
        Ok(Start {
            pid,
            at,
            pc: b.pc,
            sure: b.sure,
            done: done && !b.early,
            layers: b.steps.max(1 + before as u64),
            name,
            libraries: told.and_then(|t| Some(t.built.as_ref()?.libraries())).unwrap_or_default(),
            packer: around,
        })
    }

    fn area_of(&mut self, at: Moment, p: &Piece) -> Res<Arc<Area>> {
        let key = (self.home(at), p.at);
        if let Some(a) = self.unpacked.areas.get(&key) {
            return Ok(a.clone());
        }
        self.goto(at)?;
        let pid = self.m.pid();
        let mods = names::loaded(&self.m);
        let program = self.program_in(&mods);
        let area = if let Some(x) = mods.iter().find(|x| p.at >= x.base && p.at - x.base < x.size) {
            let own = self.m.file_whole(x.file).map_or(vec![], |d| sections(&d, x));
            let s = own.into_iter().find(|s| p.at >= s.1 && p.at < s.2);
            let (name, base, end) = s.map_or((String::new(), x.base, x.base + x.size), |s| (s.0, s.1, s.2));
            Area { pid, base, end, inside: Some((x.clone(), name)), own: program == Some(x.base) }
        } else {
            let (base, end) = self.allocation(p.at, &mods);
            Area { pid, base, end, inside: None, own: false }
        };
        let area = Arc::new(area);
        self.unpacked.areas.insert(key, area.clone());
        Ok(area)
    }

    /// The base of the program among the modules of its process. There is none if another process unmapped it to put
    /// something else in its place.
    fn program_in(&self, mods: &[Module]) -> Option<u64> {
        let first = mods.first()?.base;
        let Os::Windows(w) = &self.m.sys.os else { return Some(first) };
        let p = w.procs.get(&self.m.pid()).filter(|p| p.exit.is_none() && p.base != 0);
        let gone = p.is_some_and(|p| mods.iter().all(|x| x.base != p.base));
        (!gone).then_some(first)
    }

    fn allocation(&mut self, at: u64, mods: &[Module]) -> (u64, u64) {
        let mem = &self.m.cpu.mem;
        let Some(r) = mem.region(at) else { return (at & !0xfff, (at & !0xfff) + 0x1000) };
        let owned = |a: u64| mods.iter().any(|x| a >= x.base && a - x.base < x.size);
        let (mut from, mut to, base) = (r.start, r.end, r.base);
        if !matches!(self.m.sys.os, Os::Linux(_)) {
            let mine = |a: u64| mem.region(a).filter(|x| x.base == base && x.prot & RESERVED == 0);
            while let Some(x) = from.checked_sub(1).and_then(mine) {
                from = x.start
            }
            while let Some(x) = mine(to) {
                to = x.end
            }
            return (from, to);
        }
        // the segments of an ELF file are separate mappings, and its header is in the lowest one
        let mut low = from;
        for _ in 0..16 {
            let mut b = [0; 64];
            if mem.peek(low, &mut b) == 64 && Elf::is_elf(&b) {
                let mut d = vec![0; 4096];
                let n = mem.peek(low, &mut d);
                d.truncate(n);
                let span = Elf::parse(Arc::new(d)).ok().and_then(|e| Some((e.kind, e.span()?)));
                if let Some((kind, (a, b))) = span {
                    let first = if kind == 3 { low } else { a & !0xfff };
                    let end = first.saturating_add((b - (a & !0xfff)).next_multiple_of(4096));
                    if first == low && at >= first && at < end && end - first <= MOST_IMAGE {
                        return (first, end);
                    }
                }
            }
            let below = low.checked_sub(1).and_then(|a| {
                let x = mem.regions().take_while(|x| x.start <= a).last()?;
                (low - x.end <= 4 << 20 && !owned(x.start)).then_some(x.start)
            });
            match below {
                Some(b) => low = b,
                None => break,
            }
        }
        let plain = |a: u64| {
            let x = mem.region(a).filter(|x| matches!(x.back, Back::Zero | Back::Shared(_)) && !owned(x.start))?;
            (x.tag == r.tag).then_some((x.start, x.end))
        };
        while let Some(x) = from.checked_sub(1).and_then(plain) {
            from = x.0
        }
        while let Some(x) = plain(to) {
            to = x.1
        }
        (from, to)
    }

    pub fn head_here(&self, a: &Area) -> Option<Vec<u8>> {
        let mut b = vec![0; (a.end - a.base).min(0x1000) as usize];
        if self.m.cpu.peek(a.base, &mut b) < b.len() {
            return None;
        }
        let good = match Pe::head(&b) {
            Ok((p, _)) => p.span() as u64 <= (a.end - a.base).next_multiple_of(0x1_0000),
            Err(_) => Elf::is_elf(&b) && Elf::parse(Arc::new(b.clone())).is_ok(),
        };
        good.then_some(b)
    }

    fn head_at(&mut self, at: Moment, a: &Area) -> Res<Option<Vec<u8>>> {
        self.goto(at)?;
        Ok(self.head_here(a))
    }

    /// Headers that were wiped before the code ran are still there at an earlier moment.
    fn wiped_head(&mut self, at: Moment, a: &Area, left: &mut Budget) -> Res<Option<Vec<u8>>> {
        let mut seen = vec![];
        for off in [0u64, 0x3c, 0x80, 0xf8, 0x108, 0x200].into_iter().filter(|o| a.base + o < a.end) {
            let Some(m) = self.last_write(at, a.base + off, 4, left)?.filter(|m| !seen.contains(m)) else { continue };
            if let Some(h) = self.head_at(m, a)? {
                return Ok(Some(h));
            }
            seen.push(m)
        }
        Ok(None)
    }

    fn head_elsewhere(&mut self, a: &Area) -> Option<Vec<u8>> {
        let mods = names::modules(&self.m);
        let own = |x: u64| mods.iter().any(|m| x >= m.base && x - m.base < m.size) || x >= a.base && x < a.end;
        let mem = &self.m.cpu.mem;
        let list: Vec<(u64, u64)> = mem
            .regions()
            .filter(|r| r.prot & RESERVED == 0 && matches!(r.back, Back::Zero | Back::Shared(_)) && !own(r.start))
            .map(|r| (r.start, r.end))
            .collect();
        let mut b = vec![0u8; 0x1000];
        for (from, to) in list {
            let mut at = from;
            while let Some((p, _)) = mem.next_used(at, to, 0x1000) {
                let n = mem.peek(p, &mut b);
                for i in (0..n.saturating_sub(1)).step_by(8).filter(|i| b[*i..].starts_with(b"MZ")) {
                    let mut h = vec![0; 0x1000];
                    let k = mem.peek(p + i as u64, &mut h);
                    h.truncate(k);
                    if Pe::head(&h).is_ok_and(|x| x.0.span() as u64 == (a.end - a.base).next_multiple_of(4096)) {
                        return Some(h);
                    }
                }
                at = (p & !0xfff) + 0x1000;
                if at >= to {
                    break;
                }
            }
        }
        None
    }

    pub fn shape(&mut self, a: &Area) -> Shape {
        let len = (a.end - a.base).min(MOST_IMAGE).next_multiple_of(4096);
        let mut bytes = vec![0; len as usize];
        for (i, c) in bytes.chunks_mut(4096).enumerate() {
            self.m.cpu.peek(a.base + 4096 * i as u64, c);
        }
        let parts = self.m.cpu.mem.regions().filter(|r| r.start < a.end && r.end > a.base && r.prot & 7 != 0);
        let parts = parts.map(|r| (r.start.max(a.base), r.end.min(a.base + len), r.prot & 7)).filter(|r| r.0 < r.1);
        Shape { base: a.base, bytes, parts: parts.collect(), ..Default::default() }
    }

    pub fn exports(&mut self) -> Arc<Exports> {
        let mut mods = names::loaded(&self.m);
        let program = self.program_in(&mods);
        mods.retain(|x| Some(x.base) != program);
        let sum = mods
            .iter()
            .fold(mods.len() as u64, |s, x| (s.rotate_left(9) ^ x.base ^ x.file).wrapping_mul(0x517c_c1b7_2722_0a95));
        if let Some((_, e)) = self.unpacked.exports.as_ref().filter(|e| e.0 == sum) {
            return e.clone();
        }
        let mut all = Exports::new();
        for x in &mods {
            let lib: Arc<str> = x.name.as_str().into();
            for (at, name) in self.names.functions(&mut self.m, x) {
                let l = all.entry(at).or_default();
                if name != "entry" && l.len() < 16 {
                    l.push((lib.clone(), name))
                }
            }
        }
        let all = Arc::new(all);
        self.unpacked.exports = Some((sum, all.clone()));
        all
    }

    fn examine(
        &mut self,
        at: Moment,
        p: &Piece,
        a: &Area,
        ran: &[(u64, u64)],
        packer: Option<&[(u64, u64)]>,
        left: &mut Budget,
    ) -> Res<Arc<Told>> {
        let whole = packer.is_some();
        let key = (self.home(at), a.base, whole);
        if let Some(t) = self.unpacked.told.get(&key) {
            return Ok(t.clone());
        }
        let mut told = Told {
            title: String::new(),
            head: None,
            built: None,
            file: 0,
            bias: a.base,
            size: a.end - a.base,
            entry: p.at,
        };
        if a.inside.is_none() {
            self.goto(at)?;
            let mut head = self.head_here(a);
            let mut shape = self.shape(a);
            (shape.narrow, shape.ran, shape.entry) = (p.narrow, ran.to_vec(), Some(p.at));
            shape.packer = packer.unwrap_or_default().to_vec();
            if head.is_none() && shape.bytes.len() > 0x1000 && left.0 > 0 {
                head = self.wiped_head(at, a, left)?;
                if head.is_none() {
                    self.goto(at)?;
                    head = self.head_elsewhere(a)
                }
                shape.head = head.clone()
            }
            self.goto(at)?;
            let all = self.exports();
            let windows = matches!(self.m.sys.os, Os::Windows(_));
            // a few bytes that ran say nothing about the rest
            let empty = left.0 > 0 && shape.bytes.iter().take(0x200).all(|b| *b == 0) && p.at - a.base >= 0x1000;
            if windows && (head.as_ref().is_some_and(|h| h.starts_with(b"MZ")) || head.is_none() && empty) {
                let old = head.as_ref().and_then(|h| Pe::head(h).ok());
                if let Some((e, _)) = old.as_ref().filter(|x| x.0.entry != 0 && !whole) {
                    shape.entry = Some(a.base + e.entry as u64)
                }
                let mut b = rebuild::pe(&shape, &all);
                if let Some(d) = self.file_under(a) {
                    rebuild::keep_symbols(&mut b.bytes, &d)
                }
                told.title = self.title(&b.bytes, p.narrow, head.is_some());
                told.built = Some(Arc::new(b))
            } else if matches!(self.m.sys.os, Os::Linux(_)) && (head.is_some() || whole) {
                let first = names::loaded(&self.m).into_iter().next();
                let like = first.and_then(|x| self.m.file_whole(x.file)).unwrap_or_default();
                shape.names = self.file_names(a.base);
                shape.libraries = self.library_files();
                if let Some(b) = rebuild::elf(&shape, &like, &all) {
                    told.title = format!("{} program", if p.narrow { "32-bit ELF" } else { "ELF" });
                    told.built = Some(Arc::new(b));
                    told.bias = 0
                }
            }
            (told.entry, told.head) = (shape.entry.unwrap_or(p.at), head)
        }
        self.unpacked.files += 1;
        told.file = IMAGES + self.unpacked.files;
        let told = Arc::new(told);
        self.unpacked.told.insert(key, told.clone());
        Ok(told)
    }

    pub fn file_at(&mut self, base: u64) -> Option<Arc<Vec<u8>>> {
        let x = names::loaded(&self.m).into_iter().find(|x| x.base == base)?;
        self.m.file_whole(x.file)
    }

    /// The file that an image was loaded from, unless another process wrote another program over it.
    fn file_under(&mut self, a: &Area) -> Option<Arc<Vec<u8>>> {
        let x = names::loaded(&self.m).into_iter().find(|x| x.base == a.base)?;
        if !share(a.pid, self.first_process(), a.base) && self.other_entry(a, &x).is_some() {
            return None;
        }
        self.m.file_whole(x.file)
    }

    pub fn library_files(&mut self) -> Vec<Library> {
        let mods = names::loaded(&self.m);
        let file = |x: Module| Some(Library { file: self.m.file_whole(x.file)?, name: x.name, bias: x.bias });
        mods.into_iter().skip(1).filter_map(file).collect()
    }

    pub fn file_names(&mut self, base: u64) -> Vec<(u64, String)> {
        let x = names::loaded(&self.m).into_iter().find(|x| x.base == base);
        x.map_or(vec![], |x| self.names.functions(&mut self.m, &x))
    }

    fn title(&mut self, d: &[u8], narrow: bool, sure: bool) -> String {
        let bits = if narrow { "x86" } else { "x64" };
        let Ok(p) = Pe::read(d) else { return format!("{bits} image") };
        let names: Vec<String> =
            p.exports(d).into_iter().map(|e| e.name.unwrap_or(format!("#{}", e.ordinal))).collect();
        let name = pe::u32_at(p.slice(d, p.dirs[0].rva), 12).filter(|_| p.dirs[0].rva != 0).and_then(|r| p.text(d, r));
        let name = name.filter(|n| !n.is_empty()).map_or(String::new(), |n| format!(" {:?}", short(&n)));
        let kind = match (p.is_dll(), sure) {
            (_, false) => "image without headers",
            (true, _) => "DLL",
            _ if p.subsystem == 1 => "driver",
            _ => "program",
        };
        let what = match &names[..] {
            [] => String::new(),
            [n] => format!(", export {}", short(n)),
            [a, b] => format!(", exports {} and {}", short(a), short(b)),
            [a, ..] => format!(", {} exports such as {}", names.len(), short(a)),
        };
        format!("{bits} {kind}{name}{what}")
    }

    /// Who wrote new code. That is quick, unlike the way back to where the code was stored.
    fn writer_of(&mut self, at: Moment, addr: u64, len: u64, left: &mut Budget) -> Res<Origin> {
        let key = (self.home(at), addr);
        if let Some(o) = self.unpacked.origins.get(&key) {
            return Ok(o.clone());
        }
        let mut o = Origin::default();
        let mut last = self.last_write(at, addr, 1, left)?;
        if last.is_none() && len > 1 {
            last = self.last_write(at, addr, len, left)?
        }
        if let Some(m) = last {
            match self.own_function(m)? {
                Some(f) => o.by.push(("written", f)),
                None => o = self.origin_of(at, addr, len, left)?,
            }
        }
        self.unpacked.origins.insert(key, o.clone());
        Ok(o)
    }

    /// Follows the new code back to where it was stored. This repeats parts of the run, so it is only done for the
    /// commands that show it.
    pub fn show_origins(&mut self, f: &Found, r: &mut Reply) -> Res<()> {
        let back = self.here_now();
        if self.part(|s| s.follow_origins(f))?.is_none() {
            self.show_images(back.branch);
            self.goto(back)?;
            r.partly(format!("where the new code was stored is not known, {}", self.longer()));
        }
        Ok(())
    }

    fn follow_origins(&mut self, f: &Found) -> Res<()> {
        let back = self.here_now();
        let open = |s: &Session, p: &&Part| {
            p.wanted && s.unpacked.origins.get(&p.piece).is_none_or(|o| o.state == Followed::Once)
        };
        let mut list: Vec<&Part> = f.parts.iter().filter(|p| open(self, p)).collect();
        if list.is_empty() {
            return Ok(());
        }
        let starts = |p: &Part| f.start.as_ref().is_some_and(|s| (p.base..p.end()).contains(&s.pc));
        list.sort_by_key(|p| (!starts(p), p.first.at));
        let mut left = Budget(REACH + self.line.branch(back.branch).end / 10);
        let r = self.aside(|s| {
            for p in list {
                let (at, addr) = p.piece;
                let mut o = s.origin_of(at, addr, p.len, &mut left)?;
                let head = p.told.head.as_ref().and_then(|h| Pe::head(h).ok());
                if let (Some((name, off)), Some((e, len))) = (&mut o.from, head) {
                    if let Some(raw) = e.offset((addr - p.base) as u32).filter(|r| *r as u64 <= *off) {
                        *off -= raw as u64;
                        *name = format!("{name}\n{len}")
                    }
                }
                s.unpacked.origins.insert(p.piece, o);
            }
            Ok(())
        });
        self.show_images(back.branch);
        self.goto(back)?;
        r
    }

    /// The first byte of new code that was written. An old instruction may be in front of it, such as a NOP behind
    /// the loop that decodes the rest.
    fn written_byte(&mut self, at: Moment, addr: u64, len: u64, left: &mut Budget) -> Res<u64> {
        let bytes = |s: &mut Session, at: Moment| -> Res<Vec<u8>> {
            let mut b = vec![0; len as usize];
            s.goto(at)?;
            let n = s.m.cpu.peek(addr, &mut b);
            b.truncate(n);
            Ok(b)
        };
        let differ = |a: Vec<u8>, b: Vec<u8>| a.iter().zip(&b).position(|(a, b)| a != b);
        let old = bytes(self, Moment { branch: 0, at: 0 })?;
        if let Some(k) = differ(old, bytes(self, at)?) {
            return Ok(addr + k as u64);
        }
        let Some(m) = self.last_write(at, addr, len, left)? else { return Ok(addr) };
        let old = bytes(self, m)?;
        let new = bytes(self, Moment { at: m.at + 1, ..m })?;
        Ok(addr + differ(old, new).unwrap_or(0) as u64)
    }

    fn origin_of(&mut self, at: Moment, addr: u64, len: u64, left: &mut Budget) -> Res<Origin> {
        if left.0 == 0 {
            return Ok(Origin { state: Followed::Partly, ..Default::default() });
        }
        let (mut way, mut leaf) = self.source_of(at, addr, left)?;
        if way.steps.is_empty() && len > 1 {
            let new = self.written_byte(at, addr, len, left)?;
            if new != addr {
                (way, leaf) = self.source_of(at, new, left)?
            }
        }
        let steps = way.steps;
        let mut o = Origin::default();
        let none = steps.is_empty();
        let mut done: Vec<u64> = vec![];
        for (m, new) in steps.into_iter().take(6) {
            let Some(f) = self.own_function(m)? else { continue };
            let what = if new { DECODED } else { "copied" };
            if done.contains(&f) {
                if let Some(x) = o.by.iter_mut().find(|x| x.1 == f && new) {
                    x.0 = what
                }
                continue;
            }
            done.push(f);
            o.by.push((what, f))
        }
        o.foreign = o.by.is_empty() && !none;
        self.goto(at)?;
        o.from = leaf.and_then(|l| self.leaf_text(&l));
        o.state = if left.0 == 0 && o.from.is_none() { Followed::Partly } else { Followed::Whole };
        Ok(o)
    }

    fn opening(&mut self, branch: u32) -> Res<Option<Opening>> {
        if matches!(self.m.sys.os, Os::Raw(_) | Os::Bare) {
            return Ok(None);
        }
        self.goto_in(self.program(), self.line.branch(branch).tip())?;
        let Some(file) = names::loaded(&self.m).into_iter().next() else { return Ok(None) };
        let Some(entry) = self.names.start_of(&mut self.m, &file) else { return Ok(None) };
        let (mut first, mut early) = (self.own_arrival(branch, entry)?, false);
        if first.is_none() {
            // a packer in a callback for thread storage goes on to the program without coming back
            let callback = self.m.file_whole(file.file).and_then(|d| first_callback(&d, file.base));
            if let Some(at) = callback {
                (first, early) = (self.own_arrival(branch, at)?, true)
            }
        }
        let Some(first) = first else { return Ok(None) };
        let first = self.home(first);
        let (sp, space) = match self.unpacked.stacks.get(&first) {
            Some(x) => *x,
            None => {
                self.goto(first)?;
                (self.m.cpu.regs.sp(), self.m.thread().space)
            }
        };
        self.unpacked.stacks.insert(first, (sp, space));
        Ok(Some(Opening { pid: self.program(), file: Some(file), entry, first, sp, space, early, child: None }))
    }

    /// The first arrival of the program itself. It can start its own file again before its entry point, and then the
    /// new process gets there first.
    fn own_arrival(&mut self, branch: u32, addr: u64) -> Res<Option<Moment>> {
        let Some(m) = self.arrival(branch, addr, 1)? else { return Ok(None) };
        if self.unpacked.stacks.contains_key(&self.home(m)) {
            return Ok(Some(m));
        }
        self.goto(m)?;
        let pid = self.program();
        if share(self.m.pid(), pid, addr) {
            return Ok(Some(m));
        }
        self.arrival_between(pid, m, self.line.branch(branch).tip(), addr)
    }

    /// Adds where the other processes with new code got control, and counts those in which the search was not finished.
    fn child_openings(&mut self, branch: u32, list: &[&Piece], first: Option<Opening>) -> Res<(Vec<Opening>, u64)> {
        let mut seen: BTreeSet<u32> = first.iter().map(|o| o.space).chain([0]).collect();
        let heads: Vec<&Piece> = list.iter().copied().filter(|p| seen.insert(p.space)).collect();
        let mut unknown = heads.len().saturating_sub(MOST_CHILDREN) as u64;
        let mut out: Vec<Opening> = first.into_iter().collect();
        for p in heads.into_iter().take(MOST_CHILDREN) {
            match self.child_opening(branch, p, list, &out) {
                Ok(o) => out.extend(o),
                Err(_) => {
                    // the first program is known all the same
                    self.brake.check()?;
                    unknown += 1
                }
            }
        }
        Ok((out, unknown))
    }

    /// Where a process with this first piece of new code got control.
    fn child_opening(&mut self, branch: u32, p: &Piece, list: &[&Piece], known: &[Opening]) -> Res<Option<Opening>> {
        const MOST_TRIED: usize = 16;
        let at = Moment { branch, at: p.when };
        self.goto(at)?;
        let (pid, space) = (self.m.pid(), p.space);
        if pid == self.first_process() || self.m.thread().space != space {
            return Ok(None);
        }
        let mods = names::loaded(&self.m);
        let base = self.program_in(&mods);
        let file = mods.into_iter().find(|x| Some(x.base) == base);
        let made = self.made_by(pid);
        if matches!(&self.m.sys.os, Os::Linux(l) if l.procs.get(&pid).is_some_and(|p| !p.execed)) {
            let from = made.and_then(|(when, by)| Some((when, known.iter().find(|o| o.pid == by)?)));
            return Ok(from.filter(|(when, o)| o.first.at <= *when).map(|(when, o)| {
                let first = Moment { branch, at: when };
                Opening {
                    pid,
                    file,
                    entry: o.entry,
                    first,
                    sp: o.sp,
                    space,
                    early: o.early,
                    child: Some(Child::Forked(first)),
                }
            }));
        }
        if let Some(entry) = file.as_ref().and_then(|x| self.names.start_of(&mut self.m, x)) {
            let from = Moment { branch, at: made.map_or(0, |m| m.0) };
            let key = self.home(at);
            let first = match self.unpacked.entered.get(&key) {
                Some(m) => m.map(|m| Moment { branch, ..m }),
                None => {
                    let m = self.arrival_between(pid, from, at, entry)?;
                    self.unpacked.entered.insert(key, m);
                    m
                }
            };
            if let Some(first) = first {
                self.goto(first)?;
                let child = if first == at { Child::Filled } else { Child::Started };
                let sp = self.m.cpu.regs.sp();
                return Ok(Some(Opening { pid, file, entry, first, sp, space, early: false, child: Some(child) }));
            }
        }
        if !matches!(self.m.sys.os, Os::Windows(_)) {
            return Ok(None);
        }
        // the loader and callbacks run deeper on the stack than the start of the thread
        let (mut top, mut tried) = (0, 0);
        for p in list.iter().copied().filter(|p| p.space == space) {
            if p.sp <= top || tried == MOST_TRIED {
                continue;
            }
            (top, tried) = (p.sp, tried + 1);
            if self.begins_program(branch, p)? {
                let (first, child) = (Moment { branch, at: p.when }, Some(Child::Filled));
                return Ok(Some(Opening { pid, file, entry: p.at, first, sp: p.sp, space, early: false, child }));
            }
        }
        Ok(None)
    }

    /// A moment before which a process did nothing.
    pub(crate) fn born(&mut self, pid: u32, branch: u32) -> Res<u64> {
        if let Some(n) = self.unpacked.born.get(&(branch, pid)) {
            return Ok(*n);
        }
        self.goto(self.line.branch(branch).tip())?;
        let n = self.made_by(pid).map_or(0, |m| m.0);
        self.unpacked.born.insert((branch, pid), n);
        Ok(n)
    }

    /// Right before a process was made, and the process that made it.
    fn made_by(&self, pid: u32) -> Option<(u64, u32)> {
        let texts = [
            format!("{pid} started by "),
            format!("started process {pid}:"),
            format!("the system started process {pid}:"),
        ];
        let is =
            |e: &&Event| matches!(&e.what, What::Process { text } if texts.iter().any(|t| text.starts_with(&t[..])));
        let e = self.m.sys.log.iter().filter(is).last()?;
        Some((e.at.saturating_sub(1), e.pid))
    }

    /// Whether the system calls this code as the start of the first thread, and it belongs to the program there.
    fn begins_program(&mut self, branch: u32, p: &Piece) -> Res<bool> {
        let at = Moment { branch, at: p.when };
        let key = (self.home(at), p.at);
        if let Some(b) = self.unpacked.begins.get(&key) {
            return Ok(*b);
        }
        self.goto(at)?;
        let by = crate::expr::return_address(&mut self.m.cpu).and_then(|a| self.names.of(&mut self.m, a));
        let mut good = by.is_some_and(|n| STARTERS.iter().any(|s| n.contains(s))) && self.is_first_thread();
        if good {
            let a = self.area_of(at, p)?;
            good = match &a.inside {
                Some(_) => a.own,
                None => self.head_here(&a).is_some() || self.image_base() == Some(a.base),
            }
        }
        self.unpacked.begins.insert(key, good);
        Ok(good)
    }

    /// Whether no other thread of the process is older. Later ones can run code that was put beside its program.
    fn is_first_thread(&self) -> bool {
        let Os::Windows(w) = &self.m.sys.os else { return false };
        let pid = self.m.pid();
        w.tasks.values().filter(|t| t.pid == pid).map(|t| t.tid).min() == Some(self.m.tid())
    }

    /// The address that a process of Windows takes for that of its program.
    fn image_base(&mut self) -> Option<u64> {
        let Os::Windows(w) = &self.m.sys.os else { return None };
        let p = w.procs.get(&self.m.pid())?;
        let (at, n) = if p.bits == 32 { (p.peb32 + 8, 4) } else { (p.peb + 0x10, 8) };
        crate::expr::peek_n(&mut self.m.cpu, at, n)
    }

    fn start_of(&mut self, branch: u32, grounds: &[Ground], o: &Opening) -> Res<Option<Begin>> {
        let (entry, first) = (o.entry, o.first);
        let begin = |p: &Piece, sure: bool, steps: u64| {
            let g = grounds.iter().find(|g| g.has(p))?;
            let at = Moment { branch, at: p.when };
            let (pid, base) = (g.area.pid, g.area.base);
            Some(Begin { at, pc: p.at, sure, pid, base, steps, early: o.early, entry, child: o.child })
        };
        let mut all: Vec<&Piece> =
            grounds.iter().flat_map(|g| g.pieces.iter().copied()).filter(|p| o.fits(p)).collect();
        all.sort_by_key(|p| p.when);
        if let Some(Child::Forked(at)) = o.child {
            all = self.new_since(at, branch, all)?
        }
        let found = self.last_step(branch, &all)?;
        if o.child.is_some() {
            // the weaker signs would need to know what each process did
            return Ok(found.and_then(|(p, steps)| begin(p, true, steps)));
        }
        let mut later = self.behind_prologue(branch, grounds, o, found.map(|f| f.0))?;
        if !later.is_empty() {
            if let Some(f) = found {
                later.insert(0, f.0)
            }
            if let Some((p, steps)) =
                self.last_step(branch, &later)?.filter(|l| found.is_none_or(|f| l.0.when > f.0.when))
            {
                return Ok(begin(p, false, steps + found.map_or(0, |f| f.1 - 1)));
            }
        }
        if let Some((p, steps)) = found {
            return Ok(begin(p, true, steps));
        }
        // the entry point may stay inside of the packer, whose sections follow those of the program
        let Some(x) = &o.file else { return Ok(None) };
        let Some(d) = self.m.file_whole(x.file) else { return Ok(None) };
        let all = sections(&d, x);
        let Some(home) = all.iter().find(|s| entry >= s.1 && entry < s.2) else { return Ok(None) };
        let runs_first = all.iter().find(|s| s.3).is_some_and(|s| s.1 == home.1);
        let changed =
            |from: u64| grounds.iter().find(|g| o.sees(g.pieces[0]) && g.area.inside.is_some() && g.area.base == from);
        let g = all.iter().take_while(|s| s.1 < home.1).find_map(|s| changed(s.1)).filter(|_| !runs_first);
        Ok(g.and_then(|g| begin(g.pieces.iter().find(|p| p.when >= first.at).unwrap_or(&g.pieces[0]), false, 1)))
    }

    /// Protectors run the first instructions of a program inside of their own code and then jump behind them, so there
    /// are already a few values on the stack. A function that a packer calls differs from that by its return address.
    fn behind_prologue<'a>(
        &mut self,
        branch: u32,
        grounds: &[Ground<'a>],
        o: &Opening,
        found: Option<&Piece>,
    ) -> Res<Vec<&'a Piece>> {
        const MOST: usize = 8;
        if self.m.cpu.regs.arch != Arch::X86 {
            return Ok(vec![]);
        }
        let has = |g: &Ground, at: u64| at >= g.area.base && at < g.area.end;
        if let Some(g) = found.and_then(|p| grounds.iter().find(|g| g.has(p))) {
            let at = Moment { branch, at: found.map_or(0, |p| p.when) };
            let whole =
                if g.area.inside.is_some() { g.area.end <= o.entry } else { self.head_at(at, &g.area)?.is_some() };
            if whole {
                return Ok(vec![]);
            }
        }
        let since = found.map_or(o.first.at, |p| p.when);
        let near = |p: &Piece| {
            let word = if p.narrow { 4 } else { 8 };
            p.when > since && o.sees(p) && p.sp < o.sp && o.sp - p.sp <= PROLOGUE && (o.sp - p.sp) % word == 0
        };
        let mut list: Vec<&Ground> = grounds.iter().filter(|g| near(g.pieces[0]) && !has(g, o.entry)).collect();
        list.sort_by_key(|g| g.pieces[0].when);
        let mut out = vec![];
        for g in list.into_iter().take(MOST) {
            let p = g.pieces[0];
            let program = match &g.area.inside {
                Some((x, _)) => o.file.as_ref().is_some_and(|f| f.base == x.base),
                None => self.head_at(Moment { branch, at: p.when }, &g.area)?.is_some(),
            };
            if program && self.was_jumped_to(branch, p, o)? {
                out.push(p)
            }
        }
        Ok(out)
    }

    fn was_jumped_to(&mut self, branch: u32, p: &Piece, o: &Opening) -> Res<bool> {
        const REACH: u64 = 1_000_000;
        let key = (self.home(Moment { branch, at: p.when }), p.at);
        if let Some(j) = self.unpacked.jumps.get(&key) {
            return Ok(*j);
        }
        let from = Moment { branch, at: p.when.saturating_sub(REACH).max(o.first.at) };
        let to = Moment { branch, at: p.when };
        let mut calls = Calls { top: o.sp, last: (0, 0), open: None };
        if self.follow(from, to, &mut calls)? != to {
            return Ok(false);
        }
        self.goto(to)?;
        calls.see(&mut self.m.cpu);
        let jumped = calls.open.is_some_and(|l| l.is_empty());
        self.unpacked.jumps.insert(key, jumped);
        Ok(jumped)
    }

    /// The code that was not there yet at a moment.
    fn new_since<'a>(&mut self, at: Moment, branch: u32, mut all: Vec<&'a Piece>) -> Res<Vec<&'a Piece>> {
        let fresh = self.line.branch(branch).fresh.clone();
        self.goto(at)?;
        all.retain(|p| {
            let mut b = vec![0; p.len as usize];
            self.m.cpu.peek(p.at, &mut b);
            b != fresh.code(p)
        });
        Ok(all)
    }

    /// A step of a packer runs code that was not there yet when the step before began.
    fn last_step<'a>(&mut self, branch: u32, all: &[&'a Piece]) -> Res<Option<(&'a Piece, u64)>> {
        const MOST_STEPS: usize = 10_000;
        let fresh = self.line.branch(branch).fresh.clone();
        let mut found: Option<(&Piece, u64)> = None;
        let mut here = None;
        for p in all.iter().copied().take(MOST_STEPS) {
            if let Some((s, _)) = found {
                let key = (self.home(Moment { branch, at: s.when }), self.home(Moment { branch, at: p.when }));
                if self.unpacked.there.contains(&key) {
                    continue;
                }
                if here != Some(s.when) {
                    self.goto(key.0)?;
                    here = Some(s.when)
                }
                let mut b = vec![0; p.len as usize];
                self.m.cpu.peek(p.at, &mut b);
                if b == fresh.code(p) {
                    self.unpacked.there.insert(key);
                    continue;
                }
            }
            found = Some((p, found.map_or(1, |f| f.1 + 1)))
        }
        Ok(found)
    }

    fn packer_of(&mut self, x: &Module, grounds: &[Ground], b: &Begin) -> Res<Vec<(u64, u64)>> {
        let (mut d, mut entry) = (self.m.file_whole(x.file), self.names.start_of(&mut self.m, x).unwrap_or(0));
        if b.child == Some(Child::Filled) {
            if b.steps == 1 {
                return Ok(vec![]);
            }
            // the file says nothing about a program that was written over it
            let whole = Area { pid: b.pid, base: x.base, end: x.base + x.size, inside: None, own: false };
            (d, entry) = (self.head_at(b.at, &whole)?.map(Arc::new), b.entry)
        }
        let Some(d) = d else { return Ok(vec![]) };
        let early = |p: &&&Piece| p.when < b.at.at;
        let own = grounds.iter().filter(|g| share(g.area.pid, b.pid, x.base));
        let early: Vec<u64> = own.flat_map(|g| &g.pieces).filter(early).map(|p| p.at).collect();
        let is = |s: &(String, u64, u64, bool)| {
            let has = |a: u64| a >= s.1 && a < s.2;
            !has(b.pc) && (has(entry) || early.iter().any(|a| has(*a)))
        };
        Ok(sections(&d, x).into_iter().filter(is).map(|s| (s.1, s.2)).collect())
    }

    /// Keeps a snapshot of the current state, so that later commands from this moment start at once.
    fn keep_moment(&mut self, at: Moment) {
        let at = self.home(at);
        let s = Arc::new(self.m.snap_small());
        if let Some(b) = self.line.branches.get_mut(&at.branch).filter(|b| at.at > b.first() && at.at < b.end) {
            b.snaps.entry(at.at).or_insert(s);
        }
    }

    /// Where the program of the process that a command is about starts.
    pub fn unpacked_at(&mut self, branch: u32) -> Res<Option<Start>> {
        self.unpacked_in(branch, self.program())
    }

    pub fn unpacked_in(&mut self, branch: u32, pid: u32) -> Res<Option<Start>> {
        let f = self.made_code(branch)?;
        Ok(if pid == self.first_process() {
            f.start.clone()
        } else {
            f.children.iter().find(|s| s.pid == pid).cloned()
        })
    }

    /// The same, or for the first process the first start in another one if there is none.
    pub fn unpacked_first(&mut self, branch: u32) -> Res<Option<Start>> {
        let own = self.unpacked_at(branch)?;
        if own.is_some() || self.program() != self.first_process() {
            return Ok(own);
        }
        Ok(self.made_code(branch)?.children.first().cloned())
    }

    pub fn not_unpacked(&mut self, branch: u32) -> String {
        let end = self.name(self.line.branch(branch).tip());
        let f = self.made_code(branch).unwrap_or_default();
        match f.parts.first() {
            Some(p) => format!(
                "the program itself was not unpacked up to {end}. New code of {} first ran at {}",
                p.name,
                self.name(p.first)
            ),
            None => format!("nothing was unpacked up to {end}, all code that ran is the same in its file"),
        }
    }

    pub fn image_entry(&mut self, name: &str) -> Option<u64> {
        let mut b = self.here_now().branch;
        loop {
            if let Some((_, f)) = self.unpacked.found.get(&b) {
                let own = f.starts().find(|s| s.pid == self.program()).or(f.starts().next());
                if let Some(s) = own.filter(|_| name == "unpacked") {
                    return Some(s.pc);
                }
                if let Some(p) = f.parts.iter().find(|p| p.name == name && p.kind != Kind::Changed) {
                    return Some(p.start);
                }
            }
            b = self.line.branch(b).from?.branch
        }
    }

    fn place(&mut self, at: u64) -> String {
        self.names.of(&mut self.m, at).unwrap_or(format!("{at:#x}"))
    }

    pub fn by_text(&mut self, p: &Part) -> String {
        let Some(o) = self.unpacked.origins.get(&p.piece).cloned() else { return String::new() };
        // the function that stored the code, and the one closest to the source that changed it
        let by = &o.by;
        let last = by.iter().skip(1).rfind(|b| b.0 == DECODED);
        let by: Vec<(&str, u64)> = by.first().into_iter().chain(last).copied().collect();
        let l: Vec<String> = by.iter().map(|(what, f)| format!("{what} by {}", self.place(*f))).collect();
        let from = match &o.from {
            Some((name, off)) => match name.split_once('\n') {
                Some((n, len)) => {
                    format!(" from {n} at offset {off:#x} ({} bytes)", count(len.parse().unwrap_or(0)))
                }
                None => format!(" from {name} at offset {off:#x}"),
            },
            None if o.state == Followed::Partly => {
                format!("{}not followed back any further, that takes too long", if l.is_empty() { "" } else { ", " })
            }
            None => String::new(),
        };
        l.join(", ") + &from
    }

    fn place_in(&mut self, s: &Start) -> String {
        let back = self.here_now();
        let name = self.as_process(s.pid, |x| x.goto(s.at).map(|_| x.place(s.pc)));
        let name = name.unwrap_or(format!("{:#x}", s.pc));
        if self.goto(back).is_err() {
            return String::new();
        }
        name
    }

    fn main_behind(&mut self, s: &Start) -> String {
        let back = self.here_now();
        let found = self.as_process(s.pid, |x| x.main_at(back.branch));
        let found = found.ok().flatten().filter(|(m, _)| m.at >= s.at.at);
        if self.goto(back).is_err() {
            return String::new();
        }
        found.map_or(String::new(), |(m, at)| format!(", main at {at:#x} = {}", self.name(m)))
    }

    pub fn made_lines(&mut self, f: &Found, since: u64) -> Vec<String> {
        let (mut v, first) = (vec![], self.first_process());
        for (i, s) in f.starts().enumerate().filter(|x| x.1.at.at >= since) {
            let there = s.pid != first;
            let steps = if s.layers > 1 { format!(" in {} steps", s.layers) } else { String::new() };
            let main = self.main_behind(s);
            // a step of a packer has no main function
            let sure = match (s.sure, s.done || !main.is_empty()) {
                (false, _) => " (likely, a protector kept its first instructions)",
                (_, false) => " (the last step so far, the original program may start later)",
                _ => "",
            };
            let place = if there { self.place_in(s) } else { self.place(s.pc) };
            let home = if there { format!(" in process {}", s.pid) } else { String::new() };
            let moment = if i > 0 { format!("unpacked in {}", s.pid) } else { "unpacked".into() };
            v.push(format!(
                "unpacked  the original program{steps}{home}. It starts at {:#x} {place}{sure}, moment \"{moment}\" = {}{main}",
                s.pc,
                self.name(s.at)
            ));
            let mut more = vec![];
            if let Some(p) = f.parts.iter().find(|p| p.kind == Kind::Changed && p.holds(s)) {
                let by = self.by_text(p);
                if !by.is_empty() {
                    more.push(format!("its code was {by}"))
                }
            }
            if !s.libraries.is_empty() {
                let l: Vec<String> = s.libraries.iter().take(12).map(|l| format!("{} ({})", l.0, l.1)).collect();
                let rest = s.libraries.len().saturating_sub(12);
                let rest = if rest > 0 { format!(" and {rest} more") } else { String::new() };
                more.push(format!("it imports from {}{rest}", l.join(", ")))
            }
            if there && self.m.cpu.regs.arch == Arch::X86 {
                more.push(format!("dump:{0} is its file, and lift, name and clean take it with --process {0}", s.pid))
            }
            v.extend(more.into_iter().map(|l| format!("          {l}")))
        }
        let told = |p: &Part| match p.main {
            true => f.start.is_some(),
            false => p.kind == Kind::Changed && f.children.iter().any(|s| p.holds(s)),
        };
        let shown = f.parts.iter().filter(|p| p.first.at >= since && !told(p));
        let (shown, small): (Vec<&Part>, Vec<&Part>) =
            shown.partition(|p| p.kind != Kind::Raw || p.ran_bytes() >= SMALL || p.pid != first);
        for p in shown.iter().copied().take(4) {
            let by = self.by_text(p);
            let by = if by.is_empty() { by } else { format!(", {by}") };
            let home = if p.pid == first { String::new() } else { format!(" in process {}", p.pid) };
            let first = self.name(p.first);
            v.push(match p.kind {
                Kind::Changed => format!(
                    "unpacked  {} {}{home}: {} ran that the file does not contain{by}, first at {first}",
                    p.name,
                    p.section,
                    size(p.ran_bytes())
                ),
                _ => {
                    let what = if p.told.title.is_empty() { "code without a file format" } else { &p.told.title };
                    format!(
                        "unpacked  {} at {:#x}{home}: {what}, {}{by}, first ran at {first}",
                        p.name,
                        p.base,
                        size(p.size)
                    )
                }
            });
        }
        let rest = (shown.len().saturating_sub(4) + small.len()) as u64 + if since == 0 { f.more } else { 0 };
        if rest > 0 {
            v.push(format!("unpacked  {} with new code, pretend look {} modules", some(rest, "other area"), self.id))
        }
        if since == 0 && f.unknown > 0 {
            let n = some(f.unknown, "other process");
            v.push(format!("unpacked  {n} with new code, the search for the start of a program there was not finished"))
        }
        v
    }

    pub fn made_json(&mut self, f: &Found) -> Value {
        let l: Vec<Value> = f
            .parts
            .iter()
            .map(|p| {
                let o = self.unpacked.origins.get(&p.piece).cloned().unwrap_or_default();
                json!({"name": p.name, "process": p.pid, "section": p.section, "kind": format!("{:?}", p.kind).to_lowercase(), "what": p.told.title,
                    "base": p.base, "size": p.size, "first": self.name(p.first), "start": p.start, "entry": p.told.entry, "ran": p.ran_bytes(),
                    "by": o.by.iter().map(|b| b.1).collect::<Vec<_>>(),
                    "from": o.from.as_ref().map(|f| json!({"name": f.0.split('\n').next(), "offset": f.1}))})
            })
            .collect();
        l.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Caller, Engine, Roots};

    const ENTRY: u64 = 0x40_1000;
    const PROGRAM: u64 = 0x40_2000;
    /// Decodes 32 bytes at 402000h: mov esi, 402000h; mov ecx, 32; xor byte [rsi+rcx-1], 55h; loop
    const DECODE: [u8; 17] = [0xbe, 0x00, 0x20, 0x40, 0, 0xb9, 0x20, 0, 0, 0, 0x80, 0x74, 0x0e, 0xff, 0x55, 0xe2, 0xf9];
    /// xor edi, edi; mov eax, 60; syscall
    const LEAVE: [u8; 9] = [0x31, 0xff, 0xb8, 60, 0, 0, 0, 0x0f, 0x05];
    /// mov eax, 57; syscall; test eax, eax; jz +9
    const FORK: [u8; 11] = [0xb8, 57, 0, 0, 0, 0x0f, 0x05, 0x85, 0xc0, 0x74, 9];
    /// push rbp; mov rbp, rsp; sub rsp, 32
    const START: [u8; 8] = [0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x20];

    /// The end of a run of a program with its packer in front. The packer decodes `program`.
    fn ran(packer: &[u8], program: &[u8]) -> (Engine, Session) {
        ran_as("tiny", packer, program)
    }

    fn ran_as(name: &str, packer: &[u8], program: &[u8]) -> (Engine, Session) {
        let e = Engine::new(Roots { linux: None, windows: None });
        let file = with_packer(packer, program);
        let mut s = crate::open::open(&e, "s1", &json!({"file": {"name": name}}), file).unwrap().0;
        s.cmd_run(&json!({})).unwrap();
        assert!(s.m.sys.ended.is_some());
        (e, s)
    }

    fn with_packer(packer: &[u8], program: &[u8]) -> Vec<u8> {
        let mut hidden = program.to_vec();
        hidden.resize(0x20, 0xcc);
        hidden.iter_mut().for_each(|b| *b ^= 0x55);
        let mut file = b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0".to_vec();
        let mut put = |v: u64, n: usize| file.extend(&v.to_le_bytes()[..n]);
        [(2, 2), (62, 2), (1, 4), (ENTRY, 8), (64, 8), (0, 8), (0, 4)].iter().for_each(|x| put(x.0, x.1));
        [64, 56, 2, 0, 0, 0].iter().for_each(|v| put(*v, 2));
        for (off, at, len) in [(0x1000, ENTRY, packer.len()), (0x2000, PROGRAM, hidden.len())] {
            [(1, 4), (7, 4), (off, 8), (at, 8), (at, 8)].iter().for_each(|x| put(x.0, x.1));
            [len as u64, len as u64, 0x1000].iter().for_each(|v| put(*v, 8))
        }
        file.resize(0x1000, 0);
        file.extend(packer);
        file.resize(0x2000, 0);
        file.extend(hidden);
        file
    }

    #[test]
    fn a_program_starts_behind_the_instructions_that_a_protector_kept() {
        // the packer runs the first three instructions itself, then mov eax, 402008h; jmp rax
        let packer = [&DECODE[..], &START, &[0xb8, 0x08, 0x20, 0x40, 0, 0xff, 0xe0]].concat();
        let (_e, mut s) = ran(&packer, &[&START[..], &LEAVE].concat());
        let start = s.unpacked_at(0).unwrap().unwrap();
        assert_eq!((start.pc, start.sure), (PROGRAM + 8, false));
        let d = s.dump_made("tiny", None).unwrap().unwrap();
        assert_eq!(Elf::parse(Arc::new(d.bytes)).unwrap().entry, PROGRAM + 8);
    }

    #[test]
    fn a_function_that_a_packer_calls_is_not_the_program() {
        // sub rsp, 32; mov eax, 402008h; call rax
        let call = [0x48, 0x83, 0xec, 0x20, 0xb8, 0x08, 0x20, 0x40, 0, 0xff, 0xd0];
        let (_e, mut s) = ran(&[&DECODE[..], &call, &LEAVE].concat(), &[&START[..], &[0xc3]].concat());
        assert!(s.unpacked_at(0).unwrap().is_none());
        assert_eq!(s.made_code(0).unwrap().parts.len(), 1);
    }

    /// Code of a program whose first process ends, and whose child decodes the rest and goes there.
    fn forks() -> Vec<u8> {
        let jump = [0xb8, 0x00, 0x20, 0x40, 0, 0xff, 0xe0];
        [&FORK[..], &LEAVE, &DECODE, &jump].concat()
    }

    fn forked(program: &[u8]) -> (Engine, Session) {
        ran(&forks(), program)
    }

    /// Calls the function behind it and ends with its result.
    const CALLS: [u8; 22] = [
        0xbf, 5, 0, 0, 0, 0xe8, 6, 0, 0, 0, // mov edi, 5; call 402010h
        0x89, 0xc7, 0xb0, 60, 0x0f, 0x05, // mov edi, eax; mov al, 60; syscall
        0x8d, 0x04, 0x7f, 0xff, 0xc0, 0xc3, // lea eax, [rdi+rdi*2]; inc eax; ret
    ];

    #[test]
    fn a_program_in_another_process_has_a_start_of_its_own() {
        let (_e, mut s) = forked(&LEAVE);
        assert!(s.unpacked_at(0).unwrap().is_none());
        let f = s.made_code(0).unwrap();
        assert_eq!(f.children.len(), 1);
        let start = &f.children[0];
        assert_ne!(start.pid, s.first_process());
        assert_eq!((start.pc, start.sure), (PROGRAM, true));
        let named = format!("unpacked in {}", start.pid);
        assert_eq!((s.moment("unpacked").unwrap(), s.moment(&named).unwrap()), (start.at, start.at));
        assert!(s.moment("unpacked in 1").is_err());
        let d = s.dump_made(&start.pid.to_string(), None).unwrap().unwrap();
        assert_eq!(Elf::parse(Arc::new(d.bytes)).unwrap().entry, PROGRAM);
        let text = s.made_lines(&f, 0).join("\n");
        assert!(text.contains(&format!("the original program in process {}.", start.pid)), "{text}")
    }

    #[test]
    fn a_run_stops_at_the_program_of_another_process() {
        let e = Engine::new(Roots { linux: None, windows: None });
        let file = with_packer(&forks(), &LEAVE);
        let mut s = crate::open::open(&e, "s1", &json!({"file": {"name": "tiny"}}), file).unwrap().0;
        let r = s.cmd_run(&json!({"until": "unpacked"})).unwrap();
        let start = s.made_code(0).unwrap().children[0].clone();
        assert!(r.head.starts_with("unpacked   "), "{}", r.text());
        assert!(r.next.iter().any(|n| n.contains(&format!("dump:{} ", start.pid))), "{}", r.text());
        assert_eq!(s.cur, start.at)
    }

    #[test]
    fn what_another_process_read_is_no_constant_of_this_one() {
        // only the first process has mov al, [402000h] in its way
        let fork = [&FORK[..10], &[7]].concat();
        let (_e, mut s) = ran(&[&fork[..], &[0x8a, 0x04, 0x25, 0x00, 0x20, 0x40, 0], &LEAVE].concat(), &LEAVE);
        let first = s.first_process();
        let child = s.m.sys.log.iter().map(|e| e.pid).find(|p| *p != first).unwrap();
        let is_read = |s: &mut Session| {
            let (from, to) = (Moment { branch: 0, at: 0 }, s.line.branch(0).tip());
            s.constants_from(from, to, vec![]).unwrap().constants.contains_key(&(PROGRAM >> 12))
        };
        assert!(is_read(&mut s));
        assert!(!s.as_process(child, is_read))
    }

    #[test]
    fn every_process_keeps_the_start_of_its_own_program() {
        // both processes decode the program for themselves
        let jump = [0xb8, 0x00, 0x20, 0x40, 0, 0xff, 0xe0];
        let (_e, mut s) = ran(&[&FORK[..7], &DECODE, &jump].concat(), &LEAVE);
        let f = s.made_code(0).unwrap();
        let (own, child) = (f.start.clone().unwrap(), f.children[0].clone());
        assert_eq!((own.pid, own.pc, child.pc, f.children.len()), (s.first_process(), PROGRAM, PROGRAM, 1));
        assert_eq!(s.unpacked_at(0).unwrap().unwrap().at, own.at);
        assert_eq!(s.as_process(child.pid, |s| s.unpacked_at(0)).unwrap().unwrap().at, child.at);
        // every moment that an answer names can be used
        let text = s.made_lines(&f, 0).join("\n");
        for (start, name) in [(&own, "unpacked".to_string()), (&child, format!("unpacked in {}", child.pid))] {
            assert!(text.contains(&format!("moment \"{name}\" = {}", s.name(start.at))), "{text}");
            assert_eq!(s.moment(&name).unwrap(), start.at);
            s.goto(start.at).unwrap();
            assert_eq!(s.m.pid(), start.pid)
        }
        assert_eq!(s.moment(&format!("unpacked in process {}", child.pid)).unwrap(), child.at)
    }

    #[test]
    fn processes_that_were_not_looked_at_are_counted() {
        // mov ebx, 9; and as often a process that decodes the program and goes there
        let start: [u8; 5] = [0xbb, 9, 0, 0, 0];
        let next = [0xff, 0xcb, 0x75, 0xf1]; // dec ebx; jnz to the fork
        let jump = [0xb8, 0x00, 0x20, 0x40, 0, 0xff, 0xe0];
        let fork = [&FORK[..10], &[13]].concat();
        let (_e, mut s) = ran(&[&start[..], &fork, &next, &LEAVE, &DECODE, &jump].concat(), &LEAVE);
        let f = s.made_code(0).unwrap();
        assert_eq!((f.children.len(), f.unknown), (MOST_CHILDREN, 1));
        let text = s.made_lines(&f, 0).join("\n");
        assert!(text.contains("1 other process with new code, the search"), "{text}")
    }

    #[test]
    fn a_file_whose_name_is_a_number_is_no_process() {
        let jump = [0xb8, 0x00, 0x20, 0x40, 0, 0xff, 0xe0];
        let (_e, mut s) = ran_as("1234", &[&DECODE[..], &jump].concat(), &LEAVE);
        let d = s.dump_made("1234", None).unwrap().unwrap();
        assert_eq!(Elf::parse(Arc::new(d.bytes)).unwrap().entry, PROGRAM)
    }

    #[test]
    fn code_that_a_process_got_from_its_parent_is_no_start() {
        let jump = [0xb8, 0x00, 0x20, 0x40, 0, 0xff, 0xe0];
        // both processes end behind the system call
        let (_e, mut s) = ran(&[&DECODE[..], &jump].concat(), &[&FORK[..7], &LEAVE].concat());
        let f = s.made_code(0).unwrap();
        assert_eq!(f.start.as_ref().map(|s| s.pc), Some(PROGRAM));
        let spaces: BTreeSet<u32> = s.line.branch(0).fresh.list.iter().map(|p| p.space).collect();
        assert_eq!((spaces.len(), f.children.len()), (2, 0))
    }

    #[test]
    fn a_search_for_one_process_passes_the_others() {
        let (_e, mut s) = forked(&LEAVE);
        let pid = s.made_code(0).unwrap().children[0].pid;
        // both come back from the system call, and only the first one began at the entry point
        let behind = ENTRY + 7;
        let at = s.as_process(pid, |s| s.arrival(0, behind, 1)).unwrap().unwrap();
        s.goto(at).unwrap();
        assert_eq!((s.m.pid(), s.m.cpu.regs.at()), (pid, behind));
        assert!(s.as_process(pid, |s| s.arrival(0, ENTRY, 1)).unwrap().is_none());
        assert_eq!(s.arrival(0, ENTRY, 1).unwrap().map(|m| m.at), Some(0));
        assert!(s.arrival(0, behind, 1).unwrap().is_some_and(|m| m.at < at.at))
    }

    #[test]
    fn functions_of_another_process_are_recovered_on_their_own() {
        let (_e, mut s) = forked(&CALLS);
        let pid = s.made_code(0).unwrap().children[0].pid;
        let a = json!({"process": pid, "functions": ["0x402010"]});
        let cur = s.cur;
        let r = s.of_process(&a, |s| s.cmd_lift(&a)).unwrap();
        assert_eq!(r.data["compared"]["run"], 1, "{}", r.text());
        assert!(!r.next.is_empty() && r.next.iter().all(|n| n.contains(&format!(" --process {pid} "))), "{}", r.text());
        assert_eq!(s.cur, cur);
        // the first process has other bytes there
        assert!(s.clean.lifts.is_empty());
        assert_eq!(s.as_process(pid, |s| s.clean.lifts.len()), 1);
        let none = s.of_process(&json!({"process": 1}), |s| s.cmd_lift(&a));
        assert!(none.unwrap_err().starts_with("no process 1 ran up to main@"))
    }

    #[test]
    fn the_option_for_a_process_reaches_the_commands() {
        let e = Engine::new(Roots { linux: None, windows: None });
        let say = |cmd: &str, a: Value| e.handle(cmd, &a, &Caller::default());
        let file = crate::look::b64(&with_packer(&forks(), &CALLS));
        say("open", json!({"file": {"name": "tiny", "b64": file}})).unwrap();
        let r = say("run", json!({"session": "s1"})).unwrap();
        let pid = r.data["unpacked"][0]["process"].as_u64().unwrap();
        for (cmd, about) in
            [("lift", json!({"functions": ["0x402010"]})), ("name", json!({"target": "0x402010", "name": "triple"}))]
        {
            let mut a = about;
            (a["session"], a["process"]) = ("s1".into(), pid.into());
            let r = say(cmd, a).unwrap();
            assert_eq!(r.data["process"], pid, "{}", r.text())
        }
        // the first process has no such name
        let list = |a: Value| say("name", a).unwrap().text();
        assert!(!list(json!({"session": "s1"})).contains("triple"));
        assert!(list(json!({"session": "s1", "process": pid})).contains("triple"));
        let saved = say("note", json!({"session": "s1", "save": true})).unwrap().text();
        assert!(saved.contains(&format!("NOT SAVED: names and recovered functions of process {pid}")), "{saved}")
    }

    #[test]
    fn a_program_is_found_behind_many_other_areas() {
        let areas: [&[u8]; 9] = [
            &[0xbb, 30, 0, 0, 0],                           // mov ebx, 30
            &[0x89, 0xdf, 0xc1, 0xe7, 0x14],                // mov edi, ebx; shl edi, 20
            &[0x81, 0xc7, 0, 0, 0, 0x10],                   // add edi, 10000000h
            &[0xbe, 0, 0x10, 0, 0, 0xba, 7, 0, 0, 0],       // mov esi, 1000h; mov edx, 7
            &[0x41, 0xba, 0x32, 0, 0, 0],                   // mov r10d, 32h
            &[0x49, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff],    // mov r8, -1
            &[0x45, 0x31, 0xc9, 0xb8, 9, 0, 0, 0, 0x0f, 5], // xor r9d, r9d; mov eax, 9; syscall
            &[0xc6, 0, 0xc3, 0xff, 0xd0],                   // mov byte [rax], 0c3h; call rax
            &[0xff, 0xcb, 0x75, 0xcb],                      // dec ebx; jnz
        ];
        let jump = [0xb8, 0x00, 0x20, 0x40, 0, 0xff, 0xe0];
        let packer = [&areas.concat()[..], &DECODE, &jump].concat();
        let (_e, mut s) = ran(&packer, &LEAVE);
        let f = s.made_code(0).unwrap();
        let start = f.start.as_ref().unwrap();
        assert_eq!((start.pc, start.sure), (PROGRAM, true));
        assert_eq!((f.parts.len(), f.more), (31, 0));
    }

    /// Where the packer of [`calls_through_stubs`] puts a function that only returns.
    const FAR: u64 = 0x1000_0000;

    /// A program with three calls that go through the packer to the function at 10000000h. It pushes a register in front
    /// of the first two, and only the second one takes it off the stack. The third one changes a parameter.
    fn calls_through_stubs() -> (Engine, Session) {
        let packer: [&[u8]; 10] = [
            &[0xbf, 0, 0, 0, 0x10, 0xbe, 0, 0x10, 0, 0], // mov edi, 10000000h; mov esi, 1000h
            &[0xba, 7, 0, 0, 0, 0x41, 0xba, 0x32, 0, 0, 0], // mov edx, 7; mov r10d, 32h
            &[0x49, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff], // mov r8, -1
            &[0x45, 0x31, 0xc9, 0xb8, 9, 0, 0, 0, 0x0f, 5], // xor r9d, r9d; mov eax, 9; syscall
            &[0xc6, 0, 0xc3],                            // mov byte [rax], 0c3h
            &DECODE,
            &[0xb8, 0x00, 0x20, 0x40, 0, 0xff, 0xe0, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc],
            &[0xb8, 0, 0, 0, 0x10, 0xff, 0xe0, 0xcc], // 401048h: mov eax, 10000000h; jmp rax
            &[0x58, 0x48, 0x89, 0x04, 0x24, 0xb8, 0, 0, 0, 0x10, 0xff, 0xe0], // pop rax; mov [rsp], rax; the same
            &[0xff, 0xc1, 0xb8, 0, 0, 0, 0x10, 0xff, 0xe0], // 40105ch: inc ecx; the same
        ];
        // push rbx; call 401048h; pop rbx; push rbx; call 401050h; call 40105ch
        let first = [0x53, 0xe8, 0x42, 0xf0, 0xff, 0xff, 0x5b, 0x53, 0xe8, 0x43, 0xf0, 0xff, 0xff];
        let last = [0xe8, 0x4a, 0xf0, 0xff, 0xff];
        ran(&packer.concat(), &[&first[..], &last, &LEAVE].concat())
    }

    #[test]
    fn the_stack_tells_whether_a_pushed_register_belongs_to_a_call() {
        let (_e, mut s) = calls_through_stubs();
        let all = s.detours(0).unwrap();
        let all = all.iter().map(|(site, d)| (site - PROGRAM, d.back.map(|b| b - PROGRAM), d.to, d.taken));
        let far = Some(FAR);
        let want = [(1, Some(6), far, Some(false)), (8, Some(13), far, Some(true)), (13, Some(18), far, None)];
        assert_eq!(all.collect::<Vec<_>>(), want)
    }

    #[test]
    fn calls_that_a_file_for_linux_keeps_are_named() {
        let (_e, mut s) = calls_through_stubs();
        let start = s.unpacked_at(0).unwrap().unwrap().at;
        let mut notes = |all: Exports| {
            s.goto(start).unwrap();
            s.exports();
            s.unpacked.exports.as_mut().unwrap().1 = Arc::new(all);
            s.dump_made("tiny", None).unwrap().unwrap().notes.join("\n")
        };
        let text = notes([(FAR, vec![("libc.so.6".into(), "puts".to_string())])].into_iter().collect());
        assert!(text.contains("3 calls still lead to a library through other code"), "{text}");
        assert!(text.contains(": 0x402001 puts, 0x402007 puts, 0x40200d puts"), "{text}");
        assert!(!text.contains("the file cannot contain"), "{text}");
        // memory that the packer filled belongs to no library
        let text = notes(Exports::new());
        assert!(text.contains("3 places in the code that ran go on in the code of a protector"), "{text}")
    }

    #[test]
    fn callbacks_come_before_the_entry_point() {
        const IMAGE: u64 = 0x1_4000_0000;
        let mut code = vec![0u8; 0x200];
        code[0x118..0x120].copy_from_slice(&(IMAGE + 0x1180).to_le_bytes());
        code[0x180..0x188].copy_from_slice(&(IMAGE + 0x1010).to_le_bytes());
        let mut d = pretend_os::windows::small::wrap(&code, 64, IMAGE + 0x1000, 0);
        assert_eq!(first_callback(&d, IMAGE), None);
        d[0x110..0x118].copy_from_slice(&[0, 0x11, 0, 0, 40, 0, 0, 0]);
        assert_eq!(first_callback(&d, 0x7ff6_0000_0000), Some(0x7ff6_0000_1010));
    }
}
