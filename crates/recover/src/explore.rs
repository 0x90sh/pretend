//! Follows a function on all of its paths. A node is a stretch of code together with the values of
//! the places that decide where hidden code goes next. States that only differ in other places meet
//! in one node, where these places become unknown.

mod ahead;
#[cfg(test)]
mod aliases;
mod callee;
mod code;
mod crowd;
mod gates;
mod keys;
mod live;
mod lows;
mod pops;
mod reads;
mod residual;
mod rows;
mod ruled;
mod state;
mod steady;
mod tables;
mod value;

#[cfg(test)]
mod raised;
#[cfg(test)]
mod tests;

use crate::sem::{Next, Touch};
use crate::{Area, Loc, Options, Recovered, World, LIMITED};
use callee::Callee;
use code::{translate, Borders, Code, End, Step};
use iced_x86::Mnemonic;
use live::{Single, UNSURE};
use lows::Reach;
use pretend_core::arch::Arch;
use pretend_core::code::FxMap;
use pretend_ssa::abi::Conv;
use pretend_ssa::{
    wide, Abi, Alu, Build, Effects, Float, Func, Level, Mem, Native, Op, Part, Place, RegSet, Round, Space, Spot, To,
    Turn, Ty, Val, ENTRY,
};
use state::{At, Read, Shared, State};
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::rc::Rc;
use value::{
    carried, content_of, end_of, first_of, is_near, learn, room_of, Choice, Extent, Extents, Facts, Leaf, Point, Room,
    Slot, Values, What, FAR, FLAGS, LOWEST, MORE, MOST_CASES, MOST_ROOMS,
};

pub fn recover(w: &dyn World, at: u64, o: &Options) -> Result<Recovered, String> {
    if w.arch() == Arch::Arm64 {
        return crate::lower::lower(w, at, o);
    }
    recover_with(w, at, o, &mut Called::default(), 0).map(|r| r.0)
}

/// Places on the stack inside each other that the same code takes, like a helper that is called more
/// than once.
const MOST_SAME: usize = 4;
/// Functions that are recovered only to find out what they do to registers.
const DEEPEST: u32 = 3;

type Callees = FxMap<u64, Option<Callee>>;

/// What is known about called functions, and which of them were recovered to find that out.
#[derive(Default)]
struct Called {
    all: Callees,
    exact: BTreeSet<(u64, RegSet)>,
    /// Registers that callers use although they are not for results.
    wanted: FxMap<u64, RegSet>,
    /// The last function that was recovered comes back with another stack pointer.
    moves: bool,
}

/// Whether a value was read at the same address and nothing was written since.
fn was_read(r: &Run, at: Val, v: Val) -> bool {
    let is_passed = |e: &Effect| match e {
        Effect::Load(_, _, x) => *x != v,
        Effect::Native(n, _) => crate::sem::is_about_flags(n),
        _ => false,
    };
    let last = r.effects.iter().rev().find(|e| !is_passed(&e.1));
    matches!(last, Some((_, Effect::Load(Mem::FLAT, a, _))) if *a == at)
}

fn recover_with(
    w: &dyn World,
    at: u64,
    o: &Options,
    called: &mut Called,
    deep: u32,
) -> Result<(Recovered, Option<Callee>), String> {
    if !matches!(w.bits(), 32 | 64) {
        return Err(format!("code with {} bits is not supported", w.bits()));
    }
    if w.area(at) == Area::None {
        return Err(format!("there is no code at {at:#x}"));
    }
    let (mut steps, mut hidden, mut needs) = (0, 0, Needs::default());
    loop {
        let mut f = Func::new(at, w.bits());
        let full = if needs.wide { Ty::V512 } else { Ty::V256 };
        let mut g = Values::new(w, Build::new(&mut f, ENTRY), full);
        g.tables.stop_by(&o.brake);
        let mut x = Walk::new(w, o, crate::sem::step, g);
        x.callees = std::mem::take(&mut called.all);
        (x.steps, x.hidden, x.needs) = (steps, hidden, needs.clone());
        x.keys.extend(needs.keys.iter().flat_map(|l| slot_of(l, x.word)));
        (x.short, x.inner) = (deep >= DEEPEST, deep > 0);
        let mut done = x.run(at);
        if let Err(e) = &mut done {
            if o.brake.on() && *e == o.brake.told() {
                let left = x.left();
                *e += &format!(" after {} instructions{left}", x.steps)
            }
        }
        if x.needs != needs {
            called.all = std::mem::take(&mut x.callees);
            (steps, hidden, needs) = (x.steps, x.hidden, x.needs);
            continue;
        }
        // the walk needs places that an index without a limit may reach
        if x.sunk.as_ref().is_some_and(|had| match &done {
            Ok(()) => !x.open_ends().is_subset(had),
            Err(_) => !o.brake.on(),
        }) {
            called.all = std::mem::take(&mut x.callees);
            (steps, hidden) = if done.is_ok() { (x.steps, x.hidden) } else { (0, 0) };
            needs = Needs { trusts: true, ..x.needs };
            continue;
        }
        if done.is_ok() {
            let forwards = x.forwarded();
            x.needs.forwards.extend(forwards)
        }
        if x.needs != needs {
            called.all = std::mem::take(&mut x.callees);
            (steps, hidden, needs) = (x.steps, x.hidden, x.needs);
            continue;
        }
        // what a walk found before it ended early is still right
        if x.has_open_calls() && !matches!(&done, Err(e) if e.contains(LIMITED) && deep > 0) {
            let shown = x.open_calls();
            if done.is_ok() {
                // this shows what the output would use
                let _ = residual::write(&mut x, at);
            }
            x.settle_calls(shown)
        }
        // a sum that does not fit shows up as a return to somewhere else
        if done.is_ok() {
            x.needs.strict |= x.check_guesses()
        }
        if x.needs != needs {
            called.all = std::mem::take(&mut x.callees);
            (steps, hidden, needs) = (x.steps, x.hidden, x.needs);
            continue;
        }
        done?;
        x.note_trusted();
        called.moves = callee::moves(&x);
        let (r, returned) = residual::write(&mut x, at)?;
        o.brake.check()?;
        if x.needs != needs {
            called.all = std::mem::take(&mut x.callees);
            (steps, hidden, needs) = (x.steps, x.hidden, x.needs);
            continue;
        }
        let summary = callee::summary(&mut x, &r.f, &returned);
        called.all = std::mem::take(&mut x.callees);
        (steps, hidden) = (r.steps, r.hidden);
        // registers that are used after a call although the convention does not keep them
        let mut again = false;
        for (a, (wanted, unsure)) in x.missing {
            // a function that leads back here must not be looked at again
            if deep >= DEEPEST || a == at || !called.exact.insert((a, wanted)) {
                continue;
            }
            let before = called.all.get(&a).copied().flatten().unwrap_or(callee::any(x.conv));
            let exact = if unsure { recover_with(w, a, o, called, deep + 1).ok().and_then(|r| r.1) } else { None };
            let told = w.abi(a).is_some();
            let mut new = exact.map(|c| match told {
                true => {
                    let leaves = callee::without(callee::either(c.leaves, before.leaves), c.keeps);
                    Callee { keeps: c.keeps, sets: c.sets.with(before.sets), leaves, ..before }
                }
                false => {
                    let Callee { stack, back, maybe, apart, .. } = before;
                    Callee { stack, back, maybe, apart, ..c }
                }
            });
            // arguments may only matter for these registers
            let all = called.wanted.entry(a).or_default();
            *all = callee::either(*all, wanted);
            let kept = new.is_some_and(|c| wanted.without(c.keeps).is_empty());
            if let (false, callee::Found::Function(c)) = (kept, callee::scan_for(w, x.conv, a, *all)) {
                let (reads, maybe, low, wide, stack) = (c.reads, c.maybe, c.low, c.wide, c.stack);
                new = Some(Callee { reads, maybe, low, wide, stack, ..new.unwrap_or(before) })
            }
            if let Some(c) = new {
                let what = |c: &Callee| {
                    let args = (c.reads, c.maybe, c.low, c.wide, c.stack);
                    (c.keeps, c.sets, c.leaves, (c.pops, c.loose), c.float, args)
                };
                again |= what(&c) != what(&before);
                called.all.insert(a, Some(c));
            }
        }
        if !again {
            return Ok((r, summary));
        }
    }
}

/// What a function turned out to need. Finding something new means to start again.
#[derive(Clone, PartialEq, Default)]
struct Needs {
    /// Registers of 512 bits, and masks.
    wide: bool,
    /// Whether the control register of x87 or that of the vector unit is written, so that
    /// operations that depend on it have an order.
    modes: [bool; 2],
    /// Loads that seemed to be there only to touch memory, but whose flags are used.
    whole: BTreeSet<u64>,
    /// Places in loops that count without a constant end.
    loops: BTreeSet<(Point, Slot)>,
    /// Slots with a return address that other code may change.
    pointed: BTreeSet<i64>,
    /// Calls with 32 bits that do not tell how many bytes they remove from the stack.
    pops: BTreeMap<pops::Site, pops::Pops>,
    /// The habits of compilers do not tell it either.
    strict: bool,
    /// Calls in front of which a register was not saved but given to the callee.
    forwards: BTreeSet<pops::Site>,
    /// What is below an address on the stack is expected to stay if something without a limit is subtracted, and what
    /// is above the frame if the address only leads there on some ways.
    trusts: bool,
    /// Keys that a rule of the user asked for.
    keys: BTreeSet<Loc>,
    /// Code is taken as it was when it ran, because the function itself changes it.
    contents: bool,
}

#[derive(Clone, Debug)]
struct Call {
    to: To,
    /// The target of a call through a value.
    by: Option<Val>,
    abi: Abi,
    known: bool,
    args: Vec<Val>,
    /// What was in registers that the function may leave as they were, and those of them that became
    /// arguments because the result is used.
    old: Vec<(Spot, Option<Val>)>,
    passed: RegSet,
    sp: i64,
    /// The x87 register with the result, if there is one.
    float: Option<u8>,
    /// The room of the stack pointer afterwards, if it has one.
    behind: Option<pops::Behind>,
}

/// Something that has to stay, in the order of the code.
#[derive(Clone, Debug)]
enum Effect {
    /// Address and result.
    Load(Mem, Val, Val),
    Store(Mem, Val, Val),
    Native(Box<Native>, Vec<Val>),
    /// Another operation that has to keep its place, with its arguments and its result.
    Other(Op, [Val; 3], Val),
}

/// How a node ends.
#[derive(Clone, Default)]
enum Tree {
    #[default]
    Open,
    Go(u32),
    If(Val, Box<Tree>, Box<Tree>),
    Switch(Val, Vec<(Vec<u64>, Tree)>, Option<Box<Tree>>),
    /// Effects before a call, the call, and what follows it.
    Call(Vec<(u64, Effect)>, Box<Call>, Box<Tree>),
    Return(Vec<(u64, Effect)>, Box<State>),
    Tail(Vec<(u64, Effect)>, Box<Call>),
    Stop,
    Lost(Val, Box<State>, String),
}

/// Whether a target is not known, at least not yet.
fn is_open(t: &Tree) -> bool {
    match t {
        Tree::Open | Tree::Lost(..) => true,
        Tree::If(_, a, b) => is_open(a) || is_open(b),
        Tree::Switch(_, all, other) => all.iter().any(|x| is_open(&x.1)) || other.as_deref().is_some_and(is_open),
        Tree::Call(_, _, t) => is_open(t),
        _ => false,
    }
}

/// One access to memory that only the function sees.
#[derive(Clone, Copy, Debug)]
struct Access {
    /// Number of the instruction in the stretch.
    by: u32,
    at: At,
    size: u8,
    store: bool,
}

struct Node {
    at: Point,
    /// The code as it was when it was carried out.
    code: Option<Rc<Code>>,
    state: State,
    ways: Vec<u32>,
    outs: Vec<u32>,
    /// Those of them that a target led to that is not known at the moment. What is behind them is only
    /// given up if that stays so, because a place that is unknown for a while may open all targets.
    held_ways: Vec<u32>,
    effects: Vec<(u64, Effect)>,
    /// Parts of the stack that others can reach because of it, if that is not in effect yet, and whether
    /// they receive the address.
    shares: Vec<(Reach, bool)>,
    /// Slots of shared memory with an address of the stack, whose content was not certain any more
    /// after it, and parts whose content is not certain when something unknown or a word of the
    /// function itself is read from them.
    held: Vec<(i64, Reach)>,
    asked: Vec<(i64, i64)>,
    indexed: Vec<lows::Indexed>,
    /// Whether anything in it depends on what is shared, except for the places that it uses itself.
    wild: bool,
    /// What the rooms are at its end.
    areas: Extents,
    access: Vec<Access>,
    /// Destination, source and size of a repeated string instruction.
    copied: Option<(At, Option<At>, u32)>,
    /// Selections whose condition is constant here, by their instruction.
    picked: Vec<(u32, bool)>,
    single: Option<Single>,
    tree: Tree,
    strong: Vec<Slot>,
    weak: Vec<Slot>,
    dead: bool,
    done: bool,
    /// Has to be followed again even if nothing changed before it.
    again: bool,
    /// How often the ways to the node were joined.
    turns: u32,
    /// It is a part of a round that moves words on the stack, but not of the first one.
    moves: bool,
}

const MOST_TURNS: u32 = 256;
/// Values that are looked through for the reason why a target is not known.
const MOST_EXPLAINED: usize = 300;
/// Copies of the same code after which a loop that counts may have no known end.
const MANY_ROUNDS: usize = 10_000;
/// How often all states may be made anew on average, because a place turned out to tell them apart.
const AGAIN: usize = 4;

struct Edge {
    from: u32,
    to: u32,
    state: State,
}

/// Why a stretch could not be carried out to its end.
#[derive(Debug)]
enum Again {
    /// It has to be carried out once more with what is known now.
    Repeat,
    /// What follows depends on which call left a number on x87, and that is decided once all states agree.
    Wait,
    /// Ways were joined that must not be, other nodes take over.
    Split,
    /// The function needs something that it was not followed with from the start.
    Anew,
}

enum How {
    Jump,
    Call(u64),
}

struct Walk<'a> {
    w: &'a dyn World,
    o: &'a Options,
    step: Step,
    g: Values<'a>,
    gates: gates::Gates,
    word: i64,
    conv: Conv,
    codes: FxMap<Point, Rc<Code>>,
    /// Start of the stretch that an instruction belongs to.
    cover: FxMap<Point, Point>,
    starts: BTreeSet<Point>,
    /// Instructions that are carried out on known values.
    singles: BTreeSet<u64>,
    nodes: Vec<Node>,
    /// Nodes that are not dead.
    live: usize,
    /// The values that decide where a node goes on, as far as they were found from the ways to it.
    spreads: BTreeMap<u32, Vec<(Val, Facts, Vec<u64>)>>,
    /// How often there were more of them later.
    grown: BTreeMap<Point, u8>,
    edges: Vec<Edge>,
    at: FxMap<Point, Vec<u32>>,
    shared: Shared,
    /// Hidden code stored an address of the stack in shared memory, which only counts once something
    /// unknown can find it there.
    stored: bool,
    /// Places that tell copies of the code at an address apart, found by what stayed unresolved.
    forced: FxMap<Point, Vec<Slot>>,
    /// Places with the state of a loop, by address.
    states: FxMap<Point, Vec<Slot>>,
    cyclic: BTreeSet<Point>,
    /// Places that bring different stack addresses to an address, and whether they move on and on.
    frames: FxMap<(Point, Slot), bool>,
    renewed: FxMap<Point, u8>,
    /// The clock or something else from outside was read.
    clocked: bool,
    /// Values that count as constant because of the runs, and those that must not.
    pins: Vec<steady::Pin>,
    heard: Vec<ruled::Heard>,
    refused: BTreeSet<Val>,
    origins: steady::Origins,
    /// Conditions that were tried with every row of a table.
    rows: FxMap<Val, Option<bool>>,
    /// How often copies of an address were put together because nothing told them apart any more.
    united: FxMap<Point, u8>,
    /// Places that were looked at for the present state, and whether they count.
    counted: Vec<(Point, u32, Slot, bool)>,
    /// The way that is followed is a round of a loop that moves words on the stack.
    moves: bool,
    /// Places in loops that decide how much stack is taken, whose rounds are told apart.
    sizes: BTreeSet<(Point, Slot)>,
    /// The walk has to start again.
    anew: bool,
    /// Addresses of the stack that other code received, and whether a call that stays may lead into
    /// hidden code.
    given: BTreeSet<i64>,
    strange: bool,
    /// Slots with a return address that other code is expected to leave as it is.
    constant: BTreeMap<i64, u64>,
    crowds: FxMap<Point, crowd::Crowd>,
    /// Comparisons that a place at an address decides, and with how many copies they were counted.
    decisions: FxMap<(Point, Slot), (usize, usize)>,
    todo: Vec<u32>,
    dirty: BTreeSet<u32>,
    /// Nodes that lost a way and have only ways back left, as far as the order tells.
    stray: Vec<u32>,
    order: Vec<u32>,
    steps: u64,
    hidden: u64,
    map: Vec<Val>,
    keys: Vec<Slot>,
    no_keys: Vec<Slot>,
    notes: Vec<String>,
    /// Private memory that is used like any other.
    loose: BTreeSet<u64>,
    level: Level,
    needs: Needs,
    /// Whether some code uses places that most code never uses.
    more: bool,
    /// The x87 register on top at each call, by node and number, and what was called.
    tops: FxMap<(u32, u8), (u8, u64)>,
    /// Functions without a known prototype whose result was taken from x87.
    floats: BTreeSet<u64>,
    /// Nodes that take such a number: the first call that may have left it, and all functions that may have.
    waits: BTreeMap<u32, (u32, BTreeSet<u64>)>,
    /// This function gives back a number on x87, as far as its prototype says.
    gives: bool,
    callees: Callees,
    /// Registers that functions take which could only be read in part.
    partly: FxMap<u64, RegSet>,
    /// Targets of calls that are no functions.
    jumps: BTreeSet<u64>,
    looked: BTreeSet<u64>,
    /// Called functions that do nothing, so that their calls were left out.
    idle: BTreeSet<u64>,
    /// Registers that are used after the call of a function although they are not for results, and
    /// whether it is open for some of them what the function does there.
    missing: BTreeMap<u64, (RegSet, bool)>,
    /// What the function itself certainly sets, only for one that is recovered for its caller.
    sets: callee::Sets,
    leaves: RegSet,
    inner: bool,
    /// Other functions are not recovered to find out what they do.
    short: bool,
    /// Loads that share nothing, and where they are.
    touches: FxMap<Val, u64>,
    /// Addresses of loads that got another name for the output.
    loads: FxMap<Val, Val>,
    /// The most words that may be arguments of the call in front of a room.
    passed: FxMap<usize, i64>,
    /// Rooms behind calls whose old content the output uses, once that is known.
    used: Option<BTreeSet<usize>>,
    /// Calls that get a number because compilers write their code that way.
    guessed: BTreeSet<pops::Site>,
    /// Calls whose return address is right below a register of the caller, which seems to be saved there.
    bare: BTreeSet<pops::Site>,
    /// How far down and up the addresses lead that a node counts from a place, where that is more than it seemed.
    /// The index is another value as soon as it is only in memory.
    lows: FxMap<(u32, i64), (i64, i64)>,
    /// How often such places were found.
    sinks: u32,
    /// Words that decide where the code goes, when such places were found.
    decisive: BTreeSet<(i64, i64)>,
    /// The ends that were not known before places were shared that only a missing limit or one of the ways reaches.
    sunk: Option<BTreeSet<Point>>,
    /// Code with an address that is expected to stay in the memory where it starts.
    trusted: BTreeSet<u64>,
}

struct Seen<'x, 'a>(&'x Walk<'a>);

impl Borders for Seen<'_, '_> {
    fn known(&self, at: Point) -> bool {
        self.0.starts.contains(&at) || self.0.cover.contains_key(&at)
    }
    fn stop(&self, at: u64) -> bool {
        self.0.o.stop.contains(&at)
    }
    fn single(&self, at: u64) -> bool {
        self.0.singles.contains(&at)
    }
    fn gate(&self, at: u64) -> Option<&gates::Gate> {
        self.0.gates.at(at)
    }
    fn contents(&self) -> bool {
        self.0.needs.contents
    }
}

/// Everything that a node leaves behind while it is carried out.
struct Run {
    n: u32,
    s: State,
    effects: Vec<(u64, Effect)>,
    shares: Vec<(Reach, bool)>,
    held: Vec<(i64, Reach)>,
    asked: Vec<(i64, i64)>,
    indexed: Vec<lows::Indexed>,
    wild: bool,
    access: Vec<Access>,
    copied: Option<(At, Option<At>, u32)>,
    /// Selections whose condition is constant here, by their instruction.
    picked: Vec<(u32, bool)>,
    single: Option<Single>,
    old: Vec<u32>,
    outs: Vec<u32>,
    from: u64,
    calls: u8,
    /// How often it took stack of a size that is not constant.
    made: u8,
    /// Its last condition is constant.
    sure: bool,
}

fn slot_of(l: &Loc, word: i64) -> Vec<Slot> {
    match *l {
        Loc::Spot(Spot::Reg(r)) => vec![Slot::Reg(r & 15)],
        Loc::Spot(Spot::Vec(r)) => vec![Slot::Vec(r & 31)],
        Loc::Spot(Spot::Stack(n)) => vec![Slot::Stack(n as i64, word as u8)],
        Loc::Spot(Spot::Flags) => (0..7).map(Slot::Flag).collect(),
        Loc::Spot(Spot::St(r)) => vec![Slot::St(r & 7)],
        Loc::Spot(Spot::Mask(k)) => vec![Slot::Mask(k & 7)],
        Loc::Spot(Spot::Control) => vec![Slot::Control],
        Loc::Spot(Spot::Mxcsr) => vec![Slot::Mxcsr],
        Loc::Spot(Spot::Status) => (0..4).map(Slot::Status).collect(),
        Loc::Stack(n, s) => vec![Slot::Stack(n, s)],
        Loc::Private(a, s) => vec![Slot::Private(a, s)],
    }
}

fn overlap(a: Slot, b: Slot) -> bool {
    match (a, b) {
        (Slot::Stack(a, n), Slot::Stack(b, m)) => a < b + m as i64 && b < a + n as i64,
        (Slot::Private(a, n), Slot::Private(b, m)) => a < b + m as u64 && b < a + n as u64,
        (Slot::Reg(a) | Slot::Low(a, _), Slot::Reg(b) | Slot::Low(b, _)) => a == b,
        _ => a == b,
    }
}

/// How an operation rounds that would do it as a control register says.
fn rounded(op: Op, how: Round) -> Op {
    let turn = |t: Turn| match t {
        Turn::ToS(Round::Now) => Turn::ToS(how),
        Turn::ToU(Round::Now) => Turn::ToU(how),
        t => t,
    };
    match op {
        Op::Float(Float::Round(Round::Now)) => Op::Float(Float::Round(how)),
        Op::Each(l, Alu::Float(Float::Round(Round::Now))) => Op::Each(l, Alu::Float(Float::Round(how))),
        Op::Turn(t) => Op::Turn(turn(t)),
        Op::EachTurn(a, b, t) => Op::EachTurn(a, b, turn(t)),
        op => op,
    }
}

const HOME: i64 = 32;
/// The control registers of x87 and of the vector unit.
const CONTROL: [Slot; 2] = [Slot::Control, Slot::Mxcsr];
/// Ends a walk after which another one starts with more.
const NEW: &str = "has to start again";
/// Values that are told apart although they lead to the same hidden code.
const SPLIT: usize = 16;

impl<'a> Walk<'a> {
    fn new(w: &'a dyn World, o: &'a Options, step: Step, g: Values<'a>) -> Walk<'a> {
        let word = g.word.bytes() as i64;
        let conv = w.conv();
        let mut shared = Shared::default();
        shared.kept.push((0, word));
        Walk {
            w,
            o,
            step,
            g,
            gates: gates::Gates::new(w.bits()),
            word,
            conv,
            codes: FxMap::default(),
            cover: FxMap::default(),
            starts: BTreeSet::new(),
            singles: BTreeSet::new(),
            nodes: vec![],
            live: 0,
            spreads: BTreeMap::new(),
            grown: BTreeMap::new(),
            edges: vec![],
            at: FxMap::default(),
            shared,
            stored: false,
            forced: FxMap::default(),
            states: FxMap::default(),
            cyclic: BTreeSet::new(),
            frames: FxMap::default(),
            renewed: FxMap::default(),
            clocked: false,
            pins: vec![],
            heard: vec![],
            refused: BTreeSet::new(),
            origins: Default::default(),
            rows: FxMap::default(),
            united: FxMap::default(),
            counted: vec![],
            moves: false,
            sizes: BTreeSet::new(),
            anew: false,
            given: BTreeSet::new(),
            strange: false,
            constant: BTreeMap::new(),
            crowds: FxMap::default(),
            decisions: FxMap::default(),
            todo: vec![],
            dirty: BTreeSet::new(),
            stray: vec![],
            order: vec![],
            steps: 0,
            hidden: 0,
            map: vec![],
            keys: o.keys.iter().flat_map(|l| slot_of(l, word)).collect(),
            no_keys: o.no_keys.iter().flat_map(|l| slot_of(l, word)).collect(),
            notes: vec![],
            loose: BTreeSet::new(),
            level: Level::default(),
            needs: Needs::default(),
            more: false,
            tops: FxMap::default(),
            floats: BTreeSet::new(),
            waits: BTreeMap::new(),
            gives: false,
            callees: FxMap::default(),
            partly: FxMap::default(),
            jumps: BTreeSet::new(),
            looked: BTreeSet::new(),
            idle: BTreeSet::new(),
            missing: BTreeMap::new(),
            sets: callee::Sets::default(),
            leaves: RegSet::default(),
            inner: false,
            short: false,
            touches: FxMap::default(),
            loads: FxMap::default(),
            passed: FxMap::default(),
            used: None,
            guessed: BTreeSet::new(),
            bare: BTreeSet::new(),
            lows: FxMap::default(),
            sinks: 0,
            decisive: BTreeSet::new(),
            sunk: None,
            trusted: BTreeSet::new(),
        }
    }

    fn run(&mut self, at: u64) -> Result<(), String> {
        self.gives = self.w.abi(at).is_some_and(|a| has_number(&a));
        self.more |= self.gives;
        let state = State::start(&mut self.g, if self.word == 8 { 16 } else { 8 });
        let content = if self.needs.contents { self.w.content(None, at) } else { Some(0) };
        if content.is_none() {
            self.notes.push(format!("the code at {at:#x} had several contents in the runs, that of now is followed"))
        }
        let at = (at, state.top | content.unwrap_or(0) << 4);
        self.start(at);
        self.new_node(at, state);
        loop {
            self.follow_new()?;
            if self.dirty.is_empty() {
                self.sort();
                // the values that count as constant are looked at last, when no way can change any more
                let more = self.verify()
                    || self.find_number()
                    || self.find_states()
                    || self.renew()
                    || self.share_late()
                    || self.sink()
                    || self.unite()
                    || self.let_go();
                if !more && !self.is_unsteady() {
                    return Ok(());
                }
            }
            self.sort();
            let place = |x: &Self, n: u32| x.order.get(n as usize).copied().unwrap_or(u32::MAX);
            let mut heap = BinaryHeap::new();
            let mut left = 2 * self.nodes.len() + 64;
            loop {
                let list: Vec<u32> = self.dirty.iter().copied().filter(|n| place(self, *n) != u32::MAX).collect();
                for n in list {
                    self.dirty.remove(&n);
                    heap.push((std::cmp::Reverse(place(self, n)), n))
                }
                let Some((_, n)) = heap.pop() else { break };
                // a loop that lost its last way in would go on forever, only the order finds it
                left -= 1;
                if left == 0 {
                    self.dirty.insert(n);
                    self.dirty.extend(heap.into_iter().map(|x| x.1));
                    break;
                }
                self.o.brake.check()?;
                self.refresh(n)?;
                if self.follow_new()? {
                    self.dirty.extend(heap.into_iter().map(|x| x.1));
                    break;
                }
            }
        }
    }

    /// Returns whether the order of the nodes changed.
    fn follow_new(&mut self) -> Result<bool, String> {
        let mut any = false;
        loop {
            // code that nothing leads to any more would open targets and choose keys like any other
            if self.has_stray() {
                self.sort();
                any = true
            }
            let Some(n) = self.todo.pop() else { return Ok(any) };
            if !self.nodes[n as usize].dead && !self.nodes[n as usize].done {
                self.follow(n)?
            }
        }
    }

    fn has_stray(&mut self) -> bool {
        let all = std::mem::take(&mut self.stray);
        all.into_iter().any(|n| !self.nodes[n as usize].dead && !self.has_way_in(n))
    }

    /// Whether one of the ways to a node comes from a node before it, also through new nodes, which
    /// have no place in the order yet.
    fn has_way_in(&self, n: u32) -> bool {
        let place = |n: u32| self.order.get(n as usize).copied().unwrap_or(u32::MAX);
        let (mut seen, mut work): (FxMap<u32, ()>, _) = (FxMap::default(), vec![n]);
        while let Some(m) = work.pop() {
            for e in &self.nodes[m as usize].ways {
                let from = self.edges[*e as usize].from;
                if from == 0 || place(from) < place(n) {
                    return true;
                }
                if place(from) == u32::MAX && seen.insert(from, ()).is_none() {
                    work.push(from)
                }
            }
        }
        false
    }

    /// Nodes in an order in which those before a join come first. Nodes that nothing reaches are
    /// removed.
    fn sort(&mut self) {
        let mut seen = vec![false; self.nodes.len()];
        let mut list = vec![];
        let mut work = vec![(0u32, 0usize)];
        seen[0] = true;
        while let Some((n, i)) = work.last_mut() {
            match self.nodes[*n as usize].outs.get(*i) {
                Some(e) => {
                    *i += 1;
                    let t = self.edges[*e as usize].to;
                    if !std::mem::replace(&mut seen[t as usize], true) {
                        work.push((t, 0))
                    }
                }
                None => {
                    list.push(*n);
                    work.pop();
                }
            }
        }
        self.order = vec![u32::MAX; self.nodes.len()];
        for (i, n) in list.iter().rev().enumerate() {
            self.order[*n as usize] = i as u32
        }
        for (n, seen) in seen.iter().enumerate() {
            if !seen {
                self.kill(n as u32)
            }
        }
        self.dirty.retain(|n| seen[*n as usize])
    }

    /// Whether some node does not agree with a way that leads to it.
    fn verify(&mut self) -> bool {
        for n in self.nodes.iter().filter(|n| !n.dead) {
            for e in &n.outs {
                let e = &self.edges[*e as usize];
                if !self.nodes[e.to as usize].state.covers(&mut self.g, e.to, &e.state, &self.shared) {
                    self.dirty.insert(e.to);
                }
            }
        }
        self.spread_again();
        !self.dirty.is_empty()
    }

    fn refresh(&mut self, n: u32) -> Result<(), String> {
        self.g.node = n;
        let node = &self.nodes[n as usize];
        if node.dead {
            return Ok(());
        }
        if n != 0 && !node.ways.is_empty() {
            let place = |n: u32| self.order.get(n as usize).copied().unwrap_or(u32::MAX);
            let own = place(n);
            // a way back that agreed so far is followed again after this node
            let mut ways: Vec<&State> = vec![];
            for e in &node.ways {
                let e = &self.edges[*e as usize];
                if place(e.from) < own || !node.state.covers(&mut self.g, n, &e.state, &self.shared) {
                    ways.push(&e.state)
                }
            }
            let mut state = if ways.is_empty() {
                node.state.clone()
            } else {
                state::join(&mut self.g, n, Some(&node.state), &ways, &self.shared)
            };
            for n in self.g.misled() {
                if !self.nodes[n as usize].dead {
                    self.nodes[n as usize].again = true;
                    self.dirty.insert(n);
                }
            }
            let node = &self.nodes[n as usize];
            if state.same(&node.state) && node.done && !node.again {
                return Ok(());
            }
            // what is certain gets less from here on, so that two ways cannot take turns forever
            if node.turns > MOST_TURNS {
                state.facts = value::common(&state.facts, &node.state.facts);
                state.loads = None
            }
            self.nodes[n as usize].turns += 1;
            self.nodes[n as usize].state = state;
            self.origins.forget();
            let at = self.nodes[n as usize].at;
            self.crowds.entry(at).or_default().add(n)
        }
        self.follow(n)
    }

    fn new_node(&mut self, at: Point, state: State) -> u32 {
        let n = self.nodes.len() as u32;
        self.live += 1;
        let mut strong = self.keys.clone();
        strong.extend(self.forced.get(&at).into_iter().flatten());
        self.nodes.push(Node {
            at,
            code: None,
            state,
            ways: vec![],
            outs: vec![],
            held_ways: vec![],
            effects: vec![],
            shares: vec![],
            held: vec![],
            asked: vec![],
            indexed: vec![],
            wild: false,
            access: vec![],
            copied: None,
            picked: vec![],
            single: None,
            tree: Tree::Open,
            strong,
            weak: self.states.get(&at).cloned().unwrap_or_default(),
            dead: false,
            done: false,
            again: false,
            turns: 0,
            moves: false,
            areas: None,
        });
        self.at.entry(at).or_default().push(n);
        self.crowds.entry(at).or_default().add(n);
        self.todo.push(n);
        n
    }

    fn kill(&mut self, n: u32) {
        self.origins.forget();
        let mut work = vec![n];
        while let Some(n) = work.pop() {
            let node = &mut self.nodes[n as usize];
            if std::mem::replace(&mut node.dead, true) {
                continue;
            }
            self.live -= 1;
            node.tree = Tree::Open;
            node.effects = vec![];
            let (at, outs) = (node.at, std::mem::take(&mut node.outs));
            if let Some(l) = self.at.get_mut(&at) {
                l.retain(|m| *m != n)
            }
            for e in outs {
                if self.unlink(e) {
                    work.push(self.edges[e as usize].to)
                }
            }
        }
    }

    /// Gives up what is behind targets that stayed unknown. Returns whether there was any.
    fn let_go(&mut self) -> bool {
        let mut any = false;
        for n in 0..self.nodes.len() {
            let node = &mut self.nodes[n];
            let ways = std::mem::take(&mut node.held_ways);
            if node.dead || ways.is_empty() {
                continue;
            }
            any = true;
            node.outs.retain(|e| !ways.contains(e));
            for e in ways {
                if self.unlink(e) {
                    let to = self.edges[e as usize].to;
                    self.kill(to)
                }
            }
        }
        any
    }

    /// Removes a way from its target. Returns whether the target has none left.
    fn unlink(&mut self, e: u32) -> bool {
        self.origins.forget();
        let to = self.edges[e as usize].to;
        let ways = &mut self.nodes[to as usize].ways;
        ways.retain(|w| *w != e);
        if ways.is_empty() {
            return to != 0;
        }
        if to != 0 && !self.has_way_in(to) {
            self.stray.push(to)
        }
        false
    }

    fn code(&self, at: Point) -> Rc<Code> {
        self.codes[&at].clone()
    }

    /// Makes sure that a stretch starts at this address.
    fn start(&mut self, at: Point) {
        if self.codes.contains_key(&at) {
            return;
        }
        match self.cover.get(&at).copied() {
            Some(from) => self.divide(from, at),
            None => {
                self.starts.insert(at);
                self.translate(at)
            }
        }
    }

    /// Lets a new stretch start in the middle of another one.
    fn divide(&mut self, from: Point, at: Point) {
        self.starts.insert(at);
        self.cover.retain(|_, s| *s != from);
        self.codes.remove(&from);
        for n in self.at.get(&from).cloned().unwrap_or_default() {
            self.nodes[n as usize].again = true;
            if self.nodes[n as usize].done {
                self.dirty.insert(n);
            }
        }
        self.translate(from);
        if at != from {
            self.translate(at)
        }
    }

    fn translate(&mut self, at: Point) {
        let (c, all) = loop {
            let (c, all) = translate(self.w, self.step, at, self.g.full, &Seen(self));
            let mut any = false;
            let (misses, traps) =
                (c.misses.iter().map(|a| (*a, *a, false)), c.traps.iter().map(|(a, b)| (*a, *b, true)));
            for (alone, from, step) in misses.chain(traps) {
                if self.gate(from, step).is_some() && self.singles.insert(alone) {
                    self.set_single(alone);
                    any = true
                }
            }
            if !any {
                break (c, all);
            }
        };
        for a in all {
            self.cover.insert(a, at);
        }
        self.needs.wide |= c.wider;
        let more = c.more.is_some() || c.inputs.iter().any(|x| x.1.more().is_some());
        if more {
            self.follow_more()
        }
        self.codes.insert(at, Rc::new(c));
    }

    /// From here on, calls change the places that most code never uses.
    fn follow_more(&mut self) {
        if !std::mem::replace(&mut self.more, true) {
            for n in self.tops.keys().map(|k| k.0).collect::<BTreeSet<u32>>() {
                self.nodes[n as usize].again = true;
                self.dirty.insert(n);
            }
        }
    }

    /// How much is there when a limit ends the work, and what multiplies it.
    fn left(&mut self) -> String {
        let most = self.at.iter().max_by_key(|x| (x.1.len(), std::cmp::Reverse(*x.0)));
        let mut copies = String::new();
        if let Some((at, list)) = most.filter(|x| x.1.len() > 1).map(|x| (*x.0, x.1.clone())) {
            let keys: Vec<String> =
                residual::apart(self, &list, true).into_iter().map(|s| residual::place_of(s).to_string()).collect();
            let keys = if keys.is_empty() { String::new() } else { format!(", told apart by {}", keys.join(", ")) };
            copies = format!(" and {} of them are copies of {:#x}{keys}", list.len(), at.0)
        }
        format!(", {} states are open{copies}{LIMITED}", self.live)
    }

    /// Whether a single loop leads to most of the states, because it counts and its end is not known.
    /// Its places are no longer told apart then.
    fn is_one_loop(&mut self) -> bool {
        let most = self.at.iter().max_by_key(|x| (x.1.len(), std::cmp::Reverse(*x.0)));
        let Some((at, list)) = most.map(|x| (*x.0, x.1.clone())) else { return false };
        if 4 * list.len() < self.live || list.len() < MANY_ROUNDS {
            return false;
        }
        let mut any = false;
        for slot in self.nodes[list[list.len() / 2] as usize].strong.clone() {
            let mut all: Vec<Val> = vec![];
            for n in &list {
                all.extend(self.nodes[*n as usize].state.get(&mut self.g, &self.shared, slot))
            }
            all.retain(|v| self.g.number(*v).is_some());
            all.sort_unstable();
            all.dedup();
            // the byte code that an interpreter runs in a loop has a limited number of places
            any |= 10 * all.len() > 9 * list.len() && self.needs.loops.insert((at, slot))
        }
        any
    }

    fn follow(&mut self, n: u32) -> Result<(), String> {
        if self.anew {
            return Err(NEW.into());
        }
        self.g.node = n;
        let at = self.nodes[n as usize].at;
        let code = self.code(at);
        self.steps += code.steps as u64;
        if code.hidden {
            self.hidden += code.steps as u64
        }
        if self.steps & 0xff < code.steps as u64 {
            self.o.brake.check()?;
        }
        if self.steps > self.o.most_steps {
            return Err(format!("not finished after {} instructions", self.steps) + &self.left());
        }
        let most = self.o.most_blocks;
        if self.live > most || self.nodes.len() > most.saturating_mul(AGAIN) || self.g.size() > 60_000_000 {
            if self.is_one_loop() {
                return Err(NEW.into());
            }
            let states = format!("more than {most} different states of the code after {} instructions", self.steps);
            return Err(states + &self.left());
        }
        self.spreads.remove(&n);
        if self.nodes[n as usize].done {
            self.origins.forget()
        }
        let mut old = std::mem::take(&mut self.nodes[n as usize].outs);
        self.waits.remove(&n);
        self.nodes[n as usize].again = false;
        self.nodes[n as usize].code = Some(code.clone());
        for _ in 0..200 {
            self.o.brake.check()?;
            let mut r = Run {
                n,
                s: self.nodes[n as usize].state.clone(),
                effects: vec![],
                shares: vec![],
                held: vec![],
                asked: vec![],
                indexed: vec![],
                wild: false,
                access: vec![],
                copied: None,
                picked: vec![],
                single: None,
                old: old.clone(),
                outs: vec![],
                from: code.last,
                calls: 0,
                made: 0,
                sure: false,
            };
            self.g.here = r.s.areas.clone();
            self.pins.retain(|p| !p.is_of(n));
            self.heard.retain(|h| h.by != n);
            let tree = self.carry_out(&code, &mut r);
            self.g.here = None;
            old.extend(r.outs.iter().filter(|e| !r.old.contains(e)));
            let tree = match tree {
                Ok(t) => t,
                Err(Again::Repeat) => continue,
                Err(Again::Wait) => Tree::Open,
                Err(Again::Split) => {
                    self.nodes[n as usize].again = true;
                    Tree::Open
                }
                Err(Again::Anew) => return Err(NEW.into()),
            };
            let dead = self.nodes[n as usize].dead;
            let node = &mut self.nodes[n as usize];
            node.done = true;
            if !dead {
                node.tree = tree;
                node.effects = r.effects;
                node.shares = r.shares;
                (node.held, node.asked, node.wild) = (r.held, r.asked, r.wild);
                node.indexed = r.indexed;
                node.areas = r.s.areas;
                node.access.append(&mut r.access);
                node.outs = r.outs.clone();
                node.held_ways.clear();
                if is_open(&node.tree) {
                    old.retain(|e| !r.outs.contains(e));
                    node.outs.extend(&old);
                    node.held_ways = std::mem::take(&mut old)
                }
            }
            for e in old {
                if (dead || !r.outs.contains(&e)) && self.unlink(e) {
                    let to = self.edges[e as usize].to;
                    self.kill(to)
                }
            }
            if self.nodes[n as usize].dead {
                return Ok(());
            }
            if self.nodes[n as usize].again {
                self.dirty.insert(n);
            }
            self.decide(n, &code);
            for e in self.nodes[n as usize].outs.clone() {
                self.carry_keys(e)
            }
            return Ok(());
        }
        Err(format!("the stack of the code at {:#x} is used in a way that is not understood", at.0))
    }

    fn carry_out(&mut self, code: &Code, r: &mut Run) -> Result<Tree, Again> {
        if let Some(why) = self.pass_gate(code.at.0, r) {
            return Ok(self.give_up(r, why));
        }
        let mut map = std::mem::take(&mut self.map);
        map.clear();
        map.resize(code.f.insts.len(), Val::NONE);
        let done = self.each_step(code, r, &mut map);
        let get = |v: Val| if v == Val::NONE { v } else { map[v.0 as usize] };
        let end = match &code.end {
            End::Jump(v) | End::If(v, ..) | End::Call(v, _) | End::Ret(v) => get(*v),
            _ => Val::NONE,
        };
        if done.is_ok() {
            for i in 0..16 {
                if code.r[i] != Val::NONE {
                    r.s.r[i] = get(code.r[i])
                }
                if code.v[i] != Val::NONE {
                    r.s.v[i] = get(code.v[i])
                }
            }
            for i in 0..7 {
                if code.fl[i] != Val::NONE {
                    r.s.f[i] = get(code.fl[i])
                }
            }
            for (i, v) in code.more.iter().flat_map(|m| m.iter().enumerate()).filter(|x| *x.1 != Val::NONE) {
                r.s.put(&self.g, Slot::of_more(i), get(*v))
            }
            r.s.top = code.top
        }
        self.map = map;
        done?;
        self.leave_unknown(code.at.0, &mut r.s);
        self.restored_stack(r)?;
        self.place_stack(r)?;
        if let Some(why) = self.astray(r) {
            return Ok(self.give_up(r, why));
        }
        let first = self.nodes[r.n as usize].state.r[4];
        if let (Some(i), Op::Stack(n)) = (self.g.room(first), self.g.inst(first).op) {
            let low = (n + code.low - first_of(i)).min(0);
            self.g.rooms[i].low = self.g.rooms[i].low.min(low)
        }
        let empty = |x: &Self, s: &State| x.g.inst(s.r[4]).op == Op::Stack(0);
        if empty(self, &r.s) && !empty(self, &self.nodes[r.n as usize].state) {
            self.restored(&r.s)?
        }
        self.settle(r);
        self.g.b.from = code.last;
        let s = r.s.clone();
        match &code.end {
            End::Goto(a) => Ok(self.land(r, *a, s)),
            End::Jump(_) | End::Ret(_) => match self.resumed(code.at.0) {
                Some(g) => self.resume(r, g, end, s),
                None => self.go(r, end, s, &How::Jump, 0),
            },
            End::Call(_, back) => self.go(r, end, s, &How::Call(*back), 0),
            End::If(_, yes, no) => self.either(r, end, *yes, *no, s, 0),
            End::Single(next) => {
                let how = self.carry_out_one(r, code.at.0)?;
                self.place_stack(r)?;
                if let Some(why) = self.astray(r) {
                    return Ok(self.give_up(r, why));
                }
                self.settle(r);
                let s = r.s.clone();
                match how {
                    Next::On => Ok(self.land(r, *next, s)),
                    Next::Jump(t) | Next::Ret(t) => self.go(r, t, s, &How::Jump, 0),
                    Next::Call(t) => self.go(r, t, s, &How::Call(*next), 0),
                    Next::If(c, t) => self.either(r, c, t, *next, s, 0),
                    Next::Trap(name) => self.trap(r, code, name, *next),
                    Next::Unknown => {
                        let at = self.g.con(self.g.word, code.at.0);
                        Ok(Tree::Lost(at, Box::new(s), format!("the instruction at {:#x} is not supported", code.at.0)))
                    }
                }
            }
            End::Trap(name, next) => self.trap(r, code, name, *next),
            End::Bad(why) => {
                if self.gates.at(code.at.0).is_none() {
                    self.rewrites(None)?
                }
                let at = self.g.con(self.g.word, code.last);
                Ok(Tree::Lost(at, Box::new(s), why.clone()))
            }
        }
    }

    /// Keeps what was accessed, because the way to the next node depends on where values come from.
    fn settle(&mut self, r: &mut Run) {
        let node = &mut self.nodes[r.n as usize];
        node.access = std::mem::take(&mut r.access);
        node.copied = r.copied;
        node.picked = std::mem::take(&mut r.picked);
        node.single = r.single.clone()
    }

    /// Finds out where the stack pointer is after it was calculated with something that is not
    /// constant. New memory on the stack gets a place of its own there.
    fn place_stack(&mut self, r: &mut Run) -> Result<(), Again> {
        let v = r.s.r[4];
        let i = *self.g.inst(v);
        let low = |v: Val| self.g.number(v).is_some_and(|k| k < LOWEST);
        // where the stack would end, code sets the pointer to an address that faults
        if i.op == Op::Select && low(i.a[1]) != low(i.a[2]) {
            let truth = low(i.a[2]);
            r.s = self.suppose(v, &r.s, i.a[0], truth, v, i.a[if truth { 1 } else { 2 }]).1
        }
        let v = r.s.r[4];
        if !matches!(self.g.inst(v).op, Op::Stack(_)) {
            let real = self.g.real(v);
            if matches!(self.g.inst(real).op, Op::Stack(_)) {
                r.s.r[4] = real
            } else if self.blame_size(real) {
                return Err(Again::Split);
            } else if self.new_room(r).is_some() {
                self.g.here = r.s.areas.clone();
                return Ok(());
            }
        }
        // back to a part of the stack that was there before
        let now = self.g.room(r.s.r[4]);
        let (mut left, mut up) = (None, self.g.room(self.nodes[r.n as usize].state.r[4]));
        while let Some(i) = up.filter(|_| up != now) {
            r.s.drop_part(first_of(i) - FAR as i64, first_of(i) + FAR as i64);
            (left, up) = (Some(i), room_of(self.g.rooms[i].under))
        }
        if let (Some(i), true) = (left, up == now && matches!(self.g.inst(r.s.r[4]).op, Op::Stack(_))) {
            if let Some(at) = r.s.get(&mut self.g, &self.shared, Slot::Room(i as u16, true)) {
                r.effects.push((self.g.b.from, Effect::Other(Op::Release, [at, Val::NONE, Val::NONE], Val::NONE)))
            }
        }
        Ok(())
    }

    /// Ends before a stretch whose result cannot be used, with the state at its start.
    fn give_up(&mut self, r: &mut Run, why: String) -> Tree {
        let node = &self.nodes[r.n as usize];
        r.s = node.state.clone();
        r.effects.clear();
        Tree::Lost(self.g.con(self.g.word, node.at.0), Box::new(r.s.clone()), why)
    }

    /// Tells when the stack pointer is so far away that it cannot be on the stack, or when memory is
    /// written that a loop is still taking. Nothing in the output would reserve that.
    fn astray(&self, r: &Run) -> Option<String> {
        let sp = r.s.r[4];
        let Op::Stack(n) = self.g.inst(sp).op else {
            let writes = |e: &Effect| match e {
                Effect::Store(m, at, _) | Effect::Other(Op::StoreMask(m, _), [at, ..], _) => {
                    *m == Mem::FLAT && !matches!(self.g.inst(*at).op, Op::Stack(_)) && self.g.base(*at).is_some()
                }
                Effect::Native(n, _) => n.effects.writes,
                _ => false,
            };
            if self.g.base(sp).is_some() && r.effects.iter().any(|e| writes(&e.1)) {
                return Some("memory on the stack is written while a loop still takes more of it".into());
            }
            // rounds of a loop that all have a place of their own were joined
            let Some(Leaf::Join(n, slot)) = self.g.leaf_of(sp) else { return None };
            let mut ways = self.nodes[n as usize].ways.iter().map(|e| &self.edges[*e as usize].state.r[4]);
            let ran = self.frames.get(&(self.nodes[n as usize].at, slot)) == Some(&true);
            return (ran && slot == Slot::Reg(4) && ways.any(|v| self.g.room(*v).is_some()))
                .then(|| "memory on the stack is taken in a loop and not given back".into());
        };
        let known = match room_of(n) {
            Some(i) => i < self.g.rooms.len(),
            None => is_near(n),
        };
        (!known).then(|| "the stack pointer leaves the stack".into())
    }

    fn new_room(&mut self, r: &mut Run) -> Option<()> {
        let word = self.g.word;
        let under = self.g.below(r.s.r[4], 6)?.0;
        // memory that is taken again and again without giving it back has no constant place
        let here = self.nodes[r.n as usize].at;
        let (mut up, mut times) = (room_of(under), 0);
        while let Some(i) = up {
            times += self.g.rooms.get(i)?.sites.contains(&here) as usize;
            up = room_of(self.g.rooms[i].under)
        }
        if times >= MOST_SAME {
            return None;
        }
        let known = self.g.rooms.iter().position(|x| x.under == under && x.call.is_none());
        let i = known.unwrap_or(self.g.rooms.len());
        if i >= MOST_ROOMS {
            return None;
        }
        if known.is_some() {
            self.forget_room(r, i)
        }
        let value = r.s.r[4];
        let (n, size, align) = self.g.below(value, 6)?;
        // a stack pointer that moves up gives something back
        if n != under || !is_near(n) || self.g.inst(size).op == Op::Neg {
            return None;
        }
        r.made += 1;
        let leaf = self.g.leaf(Leaf::Out(r.n, (u32::MAX >> 9) << 8 | r.made as u32), word);
        let (mut base, own) = (leaf, if self.word == 8 { 16 } else { 4 });
        if align > own {
            base = self.g.offset(base, align - own);
            base = self.g.with(Op::And, base, align.wrapping_neg())
        }
        if known.is_none() {
            self.g.rooms.push(Room {
                under,
                sites: vec![],
                align: own,
                loose: false,
                low: 0,
                of: i,
                base: Val::NONE,
                call: None,
            })
        }
        let room = &mut self.g.rooms[i];
        room.align = room.align.max(align);
        room.loose |= align > 1;
        if !room.sites.contains(&here) {
            room.sites.push(here)
        }
        self.g.made.insert(leaf, (i, base));
        // an aligned pointer reaches everything that was taken before it
        let (mut size, mut over) = (size, if align > 1 { room_of(under) } else { None });
        while let Some(j) = over {
            let x = &self.g.rooms[j];
            let (up, on) = (x.under, x.loose);
            let value = r.s.areas.iter().flat_map(|l| l.iter()).find(|a| a.room as usize == j)?.value;
            let more = match self.g.below(value, 6) {
                Some(b) if b.0 == up => b.1,
                _ => {
                    let top = self.g.op(Op::Stack(up), word, &[]);
                    self.g.bin(Op::Sub, top, value)
                }
            };
            size = self.g.bin(Op::Add, size, more);
            over = room_of(up).filter(|_| on)
        }
        r.effects.push((self.g.b.from, Effect::Other(Op::Alloc, [size, Val::NONE, Val::NONE], leaf)));
        let sp = self.g.op(Op::Stack(first_of(i)), word, &[]);
        let mut new = FxMap::default();
        new.insert(value, sp);
        r.s.swap(&mut self.g, &mut new);
        let mut list = r.s.areas.take().map_or(vec![], |l| l.to_vec());
        list.retain(|a| a.room as usize != i);
        list.push(Extent { room: i as u16, value, base });
        list.sort_by_key(|a| a.room);
        r.s.areas = Some(Rc::new(list));
        Some(())
    }

    /// Addresses in memory that a room was before are not addresses in what it is now.
    fn forget_room(&mut self, r: &mut Run, room: usize) {
        let mut new = FxMap::default();
        for (n, v) in self.g.addresses(room) {
            let by = (u32::MAX >> 9) << 8 | (0x80 + r.made as u32);
            let old = self.g.leaf(Leaf::Out(r.n, by), self.g.word);
            let to = self.g.offset(old, n as u64);
            new.insert(v, to);
        }
        r.s.swap(&mut self.g, &mut new)
    }

    fn each_step(&mut self, code: &Code, r: &mut Run, map: &mut [Val]) -> Result<(), Again> {
        if self.needs.wide && self.g.full != Ty::V512 {
            return Err(Again::Anew);
        }
        for (v, slot) in &code.inputs {
            map[v.0 as usize] = match slot {
                Slot::Reg(i) => r.s.r[*i as usize],
                Slot::Flag(i) if code.late[v.0 as usize] => r.s.f[*i as usize],
                Slot::Flag(i) => self.g.settled_flag(r.s.f[*i as usize]),
                Slot::Vec(i) if *i < 16 => r.s.v[*i as usize],
                s => {
                    let v = s.more().map_or(Val::NONE, |i| r.s.more[i]);
                    if let Slot::St(_) = s {
                        self.taken(r.n, v)?
                    }
                    v
                }
            }
        }
        for (v, at) in &code.turns {
            // the rest has to know where the stack is then
            let v = map[v.0 as usize];
            let known = v == Val::NONE || matches!(self.g.inst(v).op, Op::Stack(_) | Op::Con(_));
            if !known && !self.starts.contains(at) {
                self.divide(code.at, *at);
                return Err(Again::Repeat);
            }
        }
        let mut answers: Vec<(u32, Vec<Val>)> = vec![];
        for v in &code.need {
            let i = code.f.inst(*v);
            self.g.b.from = i.from;
            let a = i.a.map(|a| if a == Val::NONE { a } else { map[a.0 as usize] });
            let access = match i.op {
                Op::Load(m) => Some((m, i.ty)),
                Op::Store(m) => Some((m, self.g.ty(a[1]))),
                _ => None,
            };
            if access.is_some_and(|(m, ty)| self.misses(m, a[0], ty.bytes(), i.from)) && self.singles.insert(i.from) {
                self.set_single(i.from)
            }
            let new = match i.op {
                Op::Load(m) if code.soft.contains(v) && !self.needs.whole.contains(&i.from) => {
                    self.touched(r, v.0, m, i.ty, a[0])?
                }
                Op::Load(m) => self.load(r, v.0, m, i.ty, a[0])?,
                Op::Store(m) => {
                    self.store(r, v.0, m, a[0], a[1])?;
                    continue;
                }
                Op::Native(k) => {
                    let n = &code.f.natives[k as usize];
                    let args: Vec<Val> = n.args.iter().map(|a| map[a.0 as usize]).collect();
                    if let Some(which) = code.sets.get(v) {
                        r.s.put(&self.g, CONTROL[*which as usize], args[0]);
                        continue;
                    }
                    if let Some(all) = self.about_processor(n, &args).or_else(|| self.divided(n, &args)) {
                        answers.push((v.0, all));
                        continue;
                    }
                    let known = |v: &Val| matches!(self.g.inst(*v).op, Op::Con(_) | Op::Real(_) | Op::Wide(_));
                    let by_zero =
                        n.ins.iter().zip(&args).any(|(p, a)| *p == Place::Operand(0) && self.g.number(*a) == Some(0))
                            && matches!(steady::name(&n.code, self.w.bits()), Mnemonic::Div | Mnemonic::Idiv);
                    if n.effects == Effects::NONE && (by_zero || args.iter().all(known)) && self.singles.insert(i.from)
                    {
                        self.set_single(i.from)
                    }
                    let memory: Vec<Touch> =
                        code.touch[v].iter().map(|t| Touch { at: map[t.at.0 as usize], ..*t }).collect();
                    self.native(r, n, args, &memory, v.0)?;
                    continue;
                }
                Op::Get(k) => match answers.iter().find(|x| x.0 == i.a[0].0) {
                    Some(x) => x.1[k as usize],
                    None => self.g.leaf(Leaf::Out(r.n, i.a[0].0 << 8 | k), i.ty),
                },
                Op::Wide(k) => self.g.constant(i.ty, code.f.wide[k as usize]),
                Op::Undef => self.g.b.undef(i.ty),
                Op::Select if self.g.number(a[0]).is_some() => {
                    let yes = self.g.number(a[0]) != Some(0);
                    r.picked.push((v.0, yes));
                    if yes {
                        a[1]
                    } else {
                        a[2]
                    }
                }
                Op::LoadMask(m, lane) => self.load_mask(r, v.0, m, lane, i.ty, a)?,
                Op::StoreMask(m, lane) => {
                    self.store_mask(r, v.0, m, lane, a)?;
                    continue;
                }
                op => {
                    if self.certainly_faults(op, i.ty, a[0], a[1]) && self.singles.insert(i.from) {
                        self.set_single(i.from)
                    }
                    let op = carried(op, &code.f, self.g.b.f);
                    if code.modes && wide::uses_mode(op) {
                        self.moded(r, v.0, op, i.ty, a)?
                    } else if code.late[v.0 as usize] {
                        self.g.op_later(op, i.ty, &a[..op.count()])
                    } else {
                        self.g.op(op, i.ty, &a[..op.count()])
                    }
                }
            };
            map[v.0 as usize] = new
        }
        Ok(())
    }

    /// Whether a division of these values faults. Carried out on its own it becomes a trap.
    fn certainly_faults(&self, op: Op, ty: Ty, x: Val, y: Val) -> bool {
        if !matches!(op, Op::DivU | Op::DivS | Op::RemU | Op::RemS) {
            return false;
        }
        match (self.g.number(x), self.g.number(y)) {
            (_, Some(0)) => true,
            (Some(x), Some(y)) => pretend_ssa::fold::number(op, ty, ty, x, y, 0).is_none(),
            _ => false,
        }
    }

    /// Lets the instruction at an address be carried out on known values from now on.
    fn set_single(&mut self, at: u64) {
        let mut all: Vec<(Point, Point)> =
            self.cover.iter().filter(|c| c.0 .0 == at).map(|(own, from)| (*from, *own)).collect();
        all.sort_unstable();
        all.into_iter().for_each(|(from, own)| self.divide(from, own))
    }

    /// An operation whose result depends on a control register. While that has its first value, it
    /// does not matter when the operation is done.
    fn moded(&mut self, r: &mut Run, by: u32, op: Op, ty: Ty, a: [Val; 3]) -> Result<Val, Again> {
        let n = op.count();
        let long = ty == Ty::F80 || a[..n].iter().any(|v| self.g.ty(*v) == Ty::F80);
        let which = !long as usize;
        let now = r.s.control(which).0;
        let op = match crate::sem::round_of(self.g.b.f, now, if long { 10 } else { 13 }) {
            Some(how) => rounded(op, how),
            None => op,
        };
        let free = match op {
            // x87 compares and takes numbers in without rounding
            Op::Fcmp(_) => long,
            Op::Turn(Turn::Real | Turn::FromS | Turn::FromU) => ty == Ty::F80,
            _ => false,
        };
        let first = self.g.leaf_of(now) == Some(Leaf::Start(CONTROL[which]));
        if free || !wide::uses_mode(op) || first && !self.needs.modes[which] {
            return Ok(self.g.op(op, ty, &a[..n]));
        }
        let new = self.write_control(&mut r.s, which)?;
        r.effects.extend(new);
        let v = self.g.leaf(Leaf::Out(r.n, by << 8), ty);
        r.effects.push((self.g.b.from, Effect::Other(op, a, v)));
        Ok(v)
    }

    /// Gives a control register the value that it has to have by now.
    fn write_control(&mut self, s: &mut State, which: usize) -> Result<Option<(u64, Effect)>, Again> {
        if !std::mem::replace(&mut self.needs.modes[which], true) {
            return Err(Again::Anew);
        }
        let (now, real) = s.control(which);
        if now == real {
            return Ok(None);
        }
        let from = self.g.b.from;
        let n = if which == 0 { Native::control(from, now) } else { Native::mxcsr(from, now) };
        s.put(&self.g, Slot::Real(which as u8), now);
        Ok(Some((from, Effect::Native(Box::new(n), vec![]))))
    }

    /// The same for both of them, before something that this function does not look into.
    fn write_controls(&mut self, s: &mut State) -> Result<Vec<(u64, Effect)>, Again> {
        let mut all = vec![];
        for which in 0..2 {
            let (now, real) = s.control(which);
            if now != real {
                all.extend(self.write_control(s, which)?)
            }
        }
        Ok(all)
    }

    /// A call that is not known to leave a number on the stack of x87 did so if one is taken there and
    /// this function has none of its own.
    fn taken(&mut self, n: u32, v: Val) -> Result<(), Again> {
        let (mut work, mut seen) = (vec![v], vec![]);
        let (mut first, mut all) = (vec![], BTreeSet::new());
        while let Some(v) = work.pop() {
            if seen.contains(&v) || seen.len() > 100 {
                continue;
            }
            seen.push(v);
            match self.g.leaf_of(v) {
                Some(Leaf::After(m, k, Slot::St(0))) => {
                    let Some((0, what)) = self.tops.get(&(m, k)).copied() else { continue };
                    // a call that was not carried out again since then still shows the old state
                    if !self.floats.contains(&what) || self.nodes[m as usize].again {
                        first.push(m);
                        all.insert(what);
                    }
                }
                Some(Leaf::Join(m, slot)) => {
                    for e in self.nodes[m as usize].ways.clone() {
                        work.extend(self.edges[e as usize].state.get(&mut self.g, &self.shared, slot))
                    }
                }
                _ => {}
            }
        }
        let place = |m: &u32| self.order.get(*m as usize).copied().unwrap_or(u32::MAX);
        let Some(first) = first.into_iter().min_by_key(place) else { return Ok(()) };
        self.waits.insert(n, (first, all));
        Err(Again::Wait)
    }

    /// Decides which call left a number that is taken, the first one before all others: its answer
    /// moves the numbers behind it.
    fn find_number(&mut self) -> bool {
        let place = |m: u32| self.order.get(m as usize).copied().unwrap_or(u32::MAX);
        let nodes = &self.nodes;
        self.waits.retain(|n, _| !nodes[*n as usize].dead);
        let Some(n) = self.waits.iter().min_by_key(|w| (place(w.1 .0), *w.0)).map(|w| *w.0) else { return false };
        let all = self.waits.remove(&n).map(|w| w.1).unwrap_or_default();
        let known = self.floats.len();
        self.floats.extend(all);
        if self.floats.len() > known {
            self.repeat_all()
        } else {
            self.nodes[n as usize].again = true;
            self.dirty.insert(n);
        }
        true
    }

    /// Whether all bytes of a vector in memory may be read, whatever the mask says.
    fn may_read(&mut self, at: Val, n: u32) -> bool {
        self.own(at, n).is_some() || self.g.base(at).is_some()
    }

    fn load_mask(&mut self, r: &mut Run, by: u32, m: Mem, lane: Ty, ty: Ty, a: [Val; 3]) -> Result<Val, Again> {
        let [at, mask, old] = a;
        if m == Mem::FLAT && self.may_read(at, ty.bytes()) {
            let all = self.load(r, by, m, ty, at)?;
            return Ok(self.g.op(Op::Blend(lane), ty, &[mask, all, old]));
        }
        let v = self.g.leaf(Leaf::Out(r.n, by << 8), ty);
        r.effects.push((self.g.b.from, Effect::Other(Op::LoadMask(m, lane), a, v)));
        Ok(v)
    }

    fn store_mask(&mut self, r: &mut Run, by: u32, m: Mem, lane: Ty, a: [Val; 3]) -> Result<(), Again> {
        let [at, mask, v] = a;
        let ty = self.g.ty(v);
        if m == Mem::FLAT && self.may_read(at, ty.bytes()) {
            let old = self.load(r, by, m, ty, at)?;
            let new = self.g.op(Op::Blend(lane), ty, &[mask, v, old]);
            return self.store(r, by, m, at, new);
        }
        self.escape(r, v)?;
        self.changes(r, at, ty.bytes())?;
        r.effects.push((self.g.b.from, Effect::Other(Op::StoreMask(m, lane), a, Val::NONE)));
        Ok(())
    }

    /// Lets others see a part of the stack.
    fn share(&mut self, r: &Run, lo: i64, hi: i64) -> Result<(), Again> {
        if !self.share_words(r, lo, hi) {
            return Ok(());
        }
        self.all_again()
    }

    /// The same without following anything again. Returns whether some of it is new.
    fn share_words(&mut self, r: &Run, lo: i64, hi: i64) -> bool {
        let (w, word) = (self.word, self.g.word);
        let (lo, hi) = self.words(lo, hi);
        // the room for the first four arguments belongs to the function too
        let own = if self.conv == Conv::Win64 { w + HOME } else { 0 };
        if lo < own && room_of(lo).is_none() {
            for at in r.s.words(lo, hi.min(own), w) {
                let Read::Is(v) = r.s.read(&mut self.g, &Shared::default(), At::Stack(at), word) else { continue };
                let whole = match self.g.inst(v).op {
                    Op::Lane(0) => r.s.read(&mut self.g, &Shared::default(), At::Stack(at), Ty::V128),
                    _ => Read::Memory,
                };
                self.save(at, if let Read::Is(whole) = whole { whole } else { v })
            }
        }
        self.shared.add(lo, hi)
    }

    /// Shares what nodes in hidden code still want to share. Returns whether anything is new.
    fn share_late(&mut self) -> bool {
        let nodes = self.nodes.iter().filter(|n| !n.dead);
        let mut all: BTreeSet<_> = nodes.flat_map(|n| n.shares.iter().copied()).collect();
        if self.stored {
            all.extend(self.found_late().into_iter().map(|x| (x, true)))
        }
        let mut new = vec![];
        for (x, gives) in all {
            if gives {
                self.give(x.first)
            }
            for (lo, hi) in self.pieces(x) {
                let (lo, hi) = self.words(lo, hi);
                if self.shared.add(lo, hi) {
                    new.push((lo, hi))
                }
            }
        }
        // what is in it stays known until something unknown happens
        for (i, n) in self.nodes.iter_mut().enumerate().filter(|n| !n.1.dead) {
            let uses = |a: &Access| {
                let At::Stack(at) = a.at else { return false };
                new.iter().any(|x| at < x.1 && at + a.size as i64 > x.0)
            };
            let ends = !matches!(n.tree, Tree::Go(_) | Tree::If(..) | Tree::Switch(..) | Tree::Stop);
            if !new.is_empty() && (n.wild || ends || n.access.iter().any(uses)) {
                n.again = true;
                self.dirty.insert(i as u32);
            }
        }
        !new.is_empty()
    }

    /// Addresses of the stack that were left in shared memory where something unknown reads.
    fn found_late(&self) -> BTreeSet<Reach> {
        let nodes = || self.nodes.iter().filter(|n| !n.dead);
        let asked: BTreeSet<(i64, i64)> = nodes().flat_map(|n| n.asked.iter().copied()).collect();
        let mut held: BTreeSet<(i64, Reach)> = nodes().flat_map(|n| n.held.iter().copied()).collect();
        for e in nodes().flat_map(|n| &n.outs).map(|e| &self.edges[*e as usize]) {
            let to = &self.nodes[e.to as usize].state;
            let left = e.state.addresses(&self.g, &self.shared, i64::MIN, i64::MAX);
            held.extend(left.into_iter().filter(|x| !to.is_written(At::Stack(x.0))))
        }
        let is_asked = |at: i64| asked.iter().any(|x| at < x.1 && at + self.word > x.0);
        held.into_iter().filter(|x| is_asked(x.0)).map(|x| x.1).collect()
    }

    /// Something unknown, or a word whose content is not certain, is read from a part of the stack.
    fn found(&mut self, r: &mut Run, lo: i64, hi: i64) -> Result<(), Again> {
        r.wild = true;
        if !self.stored {
            return Ok(());
        }
        let s = r.s.clone();
        r.asked.extend(s.unknown(&self.shared, lo, hi));
        for (_, x) in s.addresses(&self.g, &self.shared, lo, hi) {
            self.share_reach(r, x, true)?
        }
        Ok(())
    }

    /// Forgets what shared memory between two places contains, except for addresses of the stack that
    /// may still be there.
    fn forget(&mut self, r: &mut Run, lo: i64, hi: i64) {
        r.wild = true;
        if self.stored {
            r.held.extend(r.s.addresses(&self.g, &self.shared, lo, hi))
        }
        r.s.forget_shared(&self.shared, lo, hi)
    }

    /// The words that a range touches.
    fn words(&self, lo: i64, hi: i64) -> (i64, i64) {
        let w = self.word;
        (lo.div_euclid(w) * w, hi.saturating_add(w - 1).div_euclid(w).saturating_mul(w))
    }

    fn all_again(&mut self) -> Result<(), Again> {
        self.repeat_all();
        Err(Again::Repeat)
    }

    fn repeat_all(&mut self) {
        for (i, n) in self.nodes.iter_mut().enumerate() {
            if !n.dead && n.done {
                n.again = true;
                self.dirty.insert(i as u32);
            }
        }
    }

    /// Remembers a slot that a register of the caller is written to.
    fn save(&mut self, at: i64, v: Val) {
        if let Some(Leaf::Start(Slot::Reg(i))) = self.g.leaf_of(v) {
            if self.conv.keeps().has(Spot::Reg(i)) {
                self.shared.saved.insert((at, i));
            }
        }
        let i = *self.g.inst(v);
        if i.ty == Ty::V128 {
            let whole = if i.op == Op::Lane(0) { i.a[0] } else { v };
            if let Some(Leaf::Start(Slot::Vec(n))) = self.g.leaf_of(whole) {
                if self.conv.keeps().has(Spot::Vec(n)) {
                    self.shared.vectors.insert((at, n));
                }
            }
        }
        if let Op::Stack(n) = self.g.inst(v).op {
            if (0..FAR as i64).contains(&n) {
                self.shared.tops.insert((at, n));
            }
        }
        if let Some(k) = self.g.number(v).filter(|k| self.w.area(*k) != Area::None) {
            self.shared.codes.insert((at, k));
        }
    }

    /// The same for a slot that a return address comes from. Functions only change it if they
    /// receive a pointer to the slot itself, but hidden code may do so in any case.
    fn returned(&mut self, t: Val) -> Result<(), Again> {
        let Some(Leaf::Load(_, _, at, Mem::FLAT)) = self.g.leaf_of(t) else { return Ok(()) };
        let Op::Stack(a) = self.g.inst(at).op else { return Ok(()) };
        let mut all = self.shared.codes.range((a, 0)..=(a, u64::MAX));
        let (Some(&(_, k)), None) = (all.next(), all.next()) else { return Ok(()) };
        let pointed = self.given.contains(&a) || self.needs.pointed.contains(&a);
        if pointed || self.strange || !self.shared.has(At::Stack(a), self.word as u32) {
            return Ok(());
        }
        self.constant.insert(a, k);
        let v = self.g.con(self.g.word, k);
        self.own_slots(&[(a, v)])
    }

    /// The same for a slot that the stack pointer comes back from.
    fn restored_stack(&mut self, r: &Run) -> Result<(), Again> {
        let v = r.s.r[4];
        let i = *self.g.inst(v);
        let from = match i.op {
            Op::Add | Op::Sub if self.g.number(i.a[1]).is_some() => i.a[0],
            _ => v,
        };
        let Some(Leaf::Load(_, _, at, Mem::FLAT)) = self.g.leaf_of(from) else { return Ok(()) };
        let Op::Stack(a) = self.g.inst(at).op else { return Ok(()) };
        let mut all = self.shared.tops.iter().filter(|t| t.0 == a);
        let (Some(&(_, n)), None) = (all.next(), all.next()) else { return Ok(()) };
        if !self.shared.has(At::Stack(a), self.word as u32) {
            return Ok(());
        }
        let v = self.g.op(Op::Stack(n), self.g.word, &[]);
        self.own_slots(&[(a, v)])
    }

    /// A slot that a register is restored from at the end belongs to the function alone, whatever
    /// index an array next to it is used with.
    fn restored(&mut self, s: &State) -> Result<(), Again> {
        let (mut found, keeps) = (vec![], self.conv.keeps());
        for i in 0..16u8 {
            if keeps.has(Spot::Reg(i)) {
                self.saved_at(s.r[i as usize], Slot::Reg(i), &mut found)
            }
            if keeps.has(Spot::Vec(i)) {
                self.saved_at(s.v[i as usize], Slot::Vec(i), &mut found)
            }
        }
        self.own_slots(&found)
    }

    /// Adds the slots that a register comes back from, with its first value. Compilers save one that
    /// only some ways need on these ways alone, so every way brings it back or never changed it.
    fn saved_at(&mut self, v: Val, slot: Slot, found: &mut Vec<(i64, Val)>) {
        let (i, vector) = match slot {
            Slot::Vec(i) => (i, true),
            Slot::Reg(i) => (i, false),
            _ => return,
        };
        let ty = if vector { Ty::V128 } else { self.g.word };
        let first = self.g.slot_type(slot);
        let first = self.g.leaf(Leaf::Start(slot), first);
        let part = |x: &mut Self, v: Val| if vector { x.g.lane(v, 0, ty) } else { v };
        let first = part(self, first);
        let (mut work, mut seen, mut slots) = (vec![v], vec![], vec![]);
        while let Some(v) = work.pop() {
            let v = part(self, v);
            if v == first || seen.contains(&v) {
                continue;
            }
            seen.push(v);
            let inst = *self.g.inst(v);
            let whole = if vector && inst.op == Op::Lane(0) { inst.a[0] } else { v };
            match self.g.leaf_of(whole) {
                Some(Leaf::Load(_, _, at, Mem::FLAT)) if whole == v => {
                    let Op::Stack(a) = self.g.inst(at).op else { return };
                    let saved = if vector { &self.shared.vectors } else { &self.shared.saved };
                    if !saved.contains(&(a, i)) || !self.shared.has(At::Stack(a), ty.bytes()) {
                        return;
                    }
                    slots.push((a, first))
                }
                Some(Leaf::Join(n, from)) if seen.len() < 50 => {
                    for e in self.nodes[n as usize].ways.clone() {
                        let Some(v) = self.edges[e as usize].state.get(&mut self.g, &self.shared, from) else { return };
                        work.push(v)
                    }
                }
                _ => return,
            }
        }
        found.extend(slots)
    }

    /// Takes slots out of the memory that others can reach, with what the function stored there.
    fn own_slots(&mut self, found: &[(i64, Val)]) -> Result<(), Again> {
        if found.is_empty() {
            return Ok(());
        }
        // loops would keep the slot as something that others change, so all states start with the
        // register in it, and following them again corrects the ones where that is wrong
        for &(a, v) in found {
            self.shared.keep(a, a + self.g.ty(v).bytes() as i64);
            let mut pages = FxMap::default();
            for n in self.nodes.iter_mut().skip(1).filter(|n| !n.dead) {
                n.state.assume(&self.g, At::Stack(a), v, &mut pages)
            }
            for e in &mut self.edges {
                e.state.assume(&self.g, At::Stack(a), v, &mut pages)
            }
        }
        self.all_again()
    }

    fn escape(&mut self, r: &mut Run, v: Val) -> Result<(), Again> {
        let whole = self.g.ty(v) == self.g.word && !matches!(self.g.inst(v).op, Op::Stack(_));
        for (_, b) in self.g.bases_in(v) {
            let x = if whole { self.reach_at(r, v, b) } else { Reach { first: b, top: b, lo: b, hi: end_of(b) } };
            self.share_reach(r, x, true)?
        }
        Ok(())
    }

    /// Remembers an address of the stack that is used in a way that is not known.
    fn give(&mut self, at: i64) {
        self.given.insert(at);
        if self.constant.contains_key(&at) {
            self.anew |= self.needs.pointed.insert(at)
        }
    }

    /// Remembers whether a call that stays may lead into hidden code.
    fn note_target(&mut self, to: To, from: u64) {
        let is_hidden = |x: &Self, a: u64| x.w.import(a).is_none() && matches!(x.w.area(a), Area::Hidden | Area::None);
        self.strange |= match to {
            To::Code(a) => is_hidden(self, a),
            To::Import(_) => false,
            To::Value => {
                let went = self.w.went(from);
                went.is_empty() || went.iter().any(|a| is_hidden(self, *a))
            }
        };
        if self.strange && !self.constant.is_empty() {
            let old = self.needs.pointed.len();
            self.needs.pointed.extend(self.constant.keys());
            self.anew |= self.needs.pointed.len() > old
        }
    }

    /// The results of `cpuid`, if they count as constant.
    fn about_processor(&mut self, n: &Native, args: &[Val]) -> Option<Vec<Val>> {
        const CPUID: [u8; 2] = [0x0f, 0xa2];
        if n.code != CPUID {
            return None;
        }
        let arg = |r: u8| n.ins.iter().position(|p| *p == Place::Fixed(Spot::Reg(r))).map(|i| args[i]);
        let leaf = self.g.number(arg(0)?)? as u32;
        let all = self.w.cpuid(leaf, arg(1).and_then(|v| self.g.number(v)).map(|n| n as u32))?;
        let value = |p: &Place| [0, 3, 1, 2].iter().position(|r| *p == Place::Fixed(Spot::Reg(*r))).map(|i| all[i]);
        n.outs.iter().map(|(p, ty)| value(p).map(|v| self.g.con(*ty, v as u64))).collect()
    }

    /// The results of a division whose upper half turned out to only extend the lower one.
    fn divided(&mut self, n: &Native, args: &[Val]) -> Option<Vec<Val>> {
        let bits = self.w.bits();
        let signed = match steady::name(&n.code, bits) {
            Mnemonic::Div => false,
            Mnemonic::Idiv => true,
            _ => return None,
        };
        let arg = |p: Place| n.ins.iter().position(|x| *x == p).map(|i| args[i]);
        let half = |r: u8| Place::Fixed(Spot::Reg(r));
        let (old, by) = ([arg(half(0))?, arg(half(2))?], arg(Place::Operand(0))?);
        let ty = self.g.ty(by);
        if ty == Ty::I8 || old.iter().any(|v| self.g.ty(*v) < ty) || self.g.number(by) == Some(0) {
            return None;
        }
        let [low, high] = old.map(|v| self.g.piece(v, 0, ty));
        // a sign only shows in the bits that are known here
        let (sign, known) = (ty.bits() - 1, self.g.bits(low));
        let is_plain = match self.g.number(high) {
            Some(0) => known.zero >> sign & 1 == 1,
            Some(h) => signed && h == ty.mask() && known.one >> sign & 1 == 1,
            None => false,
        };
        if !is_plain && !crate::sem::extends(self.g.b.f, high, low, signed, &|a, b| a == b) {
            return None;
        }
        let ops = if signed { [Op::DivS, Op::RemS] } else { [Op::DivU, Op::RemU] };
        if self.certainly_faults(ops[0], ty, low, by) {
            return None;
        }
        let mut out = vec![];
        for (p, all) in &n.outs {
            let k = [half(0), half(2)].iter().position(|x| x == p)?;
            let mut v = self.g.op(ops[k], ty, &[low, by]);
            if *all != ty {
                v = self.g.op(Op::Zext, *all, &[v]);
                if ty == Ty::I16 {
                    let above = self.g.con(*all, !ty.mask());
                    let rest = self.g.op(Op::And, *all, &[old[k], above]);
                    v = self.g.op(Op::Or, *all, &[rest, v])
                }
            }
            out.push(v)
        }
        Some(out)
    }

    fn load(&mut self, r: &mut Run, by: u32, m: Mem, ty: Ty, at: Val) -> Result<Val, Again> {
        if m.space == Space::Flat {
            self.expose(r, at, ty)?;
            if let Some(v) = self.load_known(r, by, m, ty, at, 0) {
                return Ok(v);
            }
            if let Some(b) = self.g.base(at) {
                if self.blame_address(at) {
                    return Err(Again::Split);
                }
                let x = self.reach(r, at, b, ty.bytes());
                if self.own(at, ty.bytes()).is_some() {
                    self.share(r, x.lo, x.hi)?
                } else {
                    self.share_reach(r, x, false)?
                }
                if ty.bytes() as i64 >= self.word {
                    self.found(r, x.lo, x.hi)?
                }
            } else if ty.bytes() as i64 >= self.word {
                if let Some((lo, hi)) = self.unknown_reach(at) {
                    self.found(r, lo, hi)?
                }
            }
        }
        if let (false, false, Some(a)) = (m.space == Space::Flat, m.hard, self.g.number(at)) {
            let known = self.w.base(m.space).and_then(|b| self.g.fixed(b.wrapping_add(a), ty));
            if let Some(v) = known {
                return Ok(v);
            }
        }
        let v = self.g.leaf(Leaf::Load(r.n, by, at, m), ty);
        if m == Mem::FLAT {
            self.g.note_load(v, at, ty)
        }
        r.effects.push((self.g.b.from, Effect::Load(m, at, v)));
        if let (Op::Stack(a), true) = (self.g.inst(at).op, m == Mem::FLAT) {
            r.s.write(&self.g, At::Stack(a), v)
        }
        if m.hard {
            r.s.loads = None
        } else if m == Mem::FLAT && ty.is_int() && self.g.base(at).is_none() {
            if let Some(first) = r.s.note_load(at, v).filter(|x| self.g.ty(*x) == ty) {
                if self.g.allowed(first, &r.s.facts, MOST_CASES).is_some() {
                    r.s.facts = learn(&r.s.facts, What::Like(v, first))
                }
            }
        }
        Ok(v)
    }

    /// Loads a value that nothing but flags depends on. The rest of the stack stays private, unless
    /// the output has the load in the end.
    fn touched(&mut self, r: &mut Run, by: u32, m: Mem, ty: Ty, at: Val) -> Result<Val, Again> {
        if m != Mem::FLAT || self.own(at, ty.bytes()).is_some() || self.g.base(at).is_none() {
            return self.load(r, by, m, ty, at);
        }
        if let Some(v) = self.load_known(r, by, m, ty, at, 0) {
            return Ok(v);
        }
        let v = self.g.leaf(Leaf::Load(r.n, by, at, m), ty);
        self.touches.insert(v, self.g.b.from);
        r.effects.push((self.g.b.from, Effect::Load(m, at, v)));
        Ok(v)
    }

    /// Numbers of x87 always go through real memory, because their parts cannot be calculated.
    fn expose(&mut self, r: &Run, at: Val, ty: Ty) -> Result<(), Again> {
        if ty != Ty::F80 {
            return Ok(());
        }
        match self.own(at, 10) {
            Some(At::Stack(a)) => self.share(r, a, a + 10),
            Some(At::Private(a)) => {
                self.loose.extend(a..a.saturating_add(10));
                self.all_again()
            }
            None => Ok(()),
        }
    }

    /// Where an address leads if it is constant.
    fn own(&self, at: Val, n: u32) -> Option<At> {
        match self.g.inst(at).op {
            Op::Stack(a) if is_near(a) => Some(At::Stack(a)),
            Op::Con(a) if self.loose.range(a..a.saturating_add(n as u64)).next().is_some() => None,
            Op::Con(a) => self.w.private(a, &mut [0; 64][..n as usize]).then_some(At::Private(a)),
            _ => None,
        }
    }

    fn load_known(&mut self, r: &mut Run, by: u32, m: Mem, ty: Ty, at: Val, deep: u32) -> Option<Val> {
        let n = ty.bytes();
        if let Some(own) = self.own(at, n) {
            r.access.push(Access { by, at: own, size: n as u8, store: false });
            return match r.s.read(&mut self.g, &self.shared, own, ty) {
                Read::Is(v) => Some(v),
                Read::Memory => None,
            };
        }
        if let Some(a) = self.g.number(at) {
            return if m.hard { None } else { self.g.fixed(a, ty) };
        }
        if self.g.is_from_table(at) {
            return if m.hard { None } else { self.g.from_table(at, ty) };
        }
        if deep < 4 && (self.g.is_known(at) || self.g.has_cases(at)) {
            if let Some(v) = self.load_either(r, by, m, ty, at, deep) {
                return Some(v);
            }
        }
        if m.hard || deep > 0 {
            None
        } else {
            self.g.from_table(at, ty)
        }
    }

    fn load_either(&mut self, r: &mut Run, by: u32, m: Mem, ty: Ty, at: Val, deep: u32) -> Option<Val> {
        let (c, a, b) = self.two(at, &r.s)?;
        let x = self.load_known(r, by, m, ty, a, deep + 1)?;
        let y = self.load_known(r, by, m, ty, b, deep + 1)?;
        Some(self.g.op(Op::Select, ty, &[c, x, y]))
    }

    /// Divides a value with few possibilities: a condition and the values on both of its sides.
    fn two(&mut self, v: Val, s: &State) -> Option<(Val, Val, Val)> {
        let Choice::Bit(c, e, yes, no) = self.g.choice(v, &s.facts)? else { return None };
        let mut side = |truth: bool, to: Val| {
            let mut new = FxMap::default();
            self.g.assume(c, truth, &mut new);
            new.insert(e, to);
            let least = *new.keys().min().unwrap_or(&e);
            self.g.swap(v, &mut new, least)
        };
        let (a, b) = (side(true, yes), side(false, no));
        (a != v && b != v).then_some((c, a, b))
    }

    /// The part of the stack that an access to some bytes can reach whose address has an unknown part.
    fn reach(&mut self, r: &mut Run, at: Val, base: i64, bytes: u32) -> Reach {
        let i = *self.g.inst(at);
        let to = |lo: i64, hi: i64| Reach { first: base, top: base, lo, hi: hi.saturating_add(bytes as i64) };
        if let Op::Stack(a) = i.op {
            return to(a, a);
        }
        if i.op == Op::Add {
            if let Op::Stack(first) = self.g.inst(i.a[1]).op {
                if let Some((lo, hi)) = self.g.limits(i.a[0], &r.s.facts, 8).filter(|l| l.1 < 1 << 24) {
                    return to(first.saturating_add(lo as i64), first.saturating_add(hi as i64));
                }
            }
        }
        let x = self.reach_at(r, at, base);
        Reach { hi: x.hi - 1 + bytes as i64, ..x }
    }

    fn store(&mut self, r: &mut Run, by: u32, m: Mem, at: Val, v: Val) -> Result<(), Again> {
        let n = self.g.ty(v).bytes();
        if m == Mem::FLAT && self.g.leaf_of(v).is_some() && self.g.base(at).is_some() && was_read(r, at, v) {
            return Ok(());
        }
        if m.space == Space::Flat {
            self.expose(r, at, self.g.ty(v))?;
            if let Some(own) = self.own(at, n) {
                r.access.push(Access { by, at: own, size: n as u8, store: true });
                r.s.write(&self.g, own, v);
                if !self.shared.has(own, n) {
                    return Ok(());
                }
                r.s.loads = None;
                let hidden = self.w.area(r.from) == Area::Hidden;
                if let At::Stack(a) = own {
                    self.save(a, v);
                    if !hidden {
                        self.share(r, a, a + n as i64)?
                    }
                }
                if !hidden {
                    self.escape(r, v)?
                } else if !self.stored && !self.g.bases_in(v).is_empty() {
                    self.stored = true;
                    return self.all_again();
                }
                r.effects.push((self.g.b.from, Effect::Store(m, at, v)));
                return Ok(());
            }
            if self.g.number(at).is_none() && (self.g.is_known(at) || self.g.has_cases(at)) {
                if let Some((c, a, b)) = self.two(at, &r.s) {
                    let ty = self.g.ty(v);
                    if self.own(a, n).is_some() && self.own(b, n).is_some() {
                        for (side, first) in [(a, true), (b, false)] {
                            let old = self.load(r, by, m, ty, side)?;
                            let new = self.g.op(Op::Select, ty, &if first { [c, v, old] } else { [c, old, v] });
                            self.store(r, by, m, side, new)?
                        }
                        return Ok(());
                    }
                }
            }
        }
        if let Some(a) = self.code_near(at) {
            self.rewrites(Some(a))?
        }
        self.escape(r, v)?;
        self.changes(r, at, n)?;
        r.effects.push((self.g.b.from, Effect::Store(m, at, v)));
        Ok(())
    }

    /// Where an address starts to count, if that is in code.
    fn code_near(&self, at: Val) -> Option<u64> {
        let i = self.g.inst(at);
        let first = match i.op {
            Op::Con(a) => a,
            Op::Add => self.g.number(i.a[1])?,
            _ => return None,
        };
        matches!(self.w.area(first), Area::Program | Area::Hidden).then_some(first)
    }

    /// Starts again with the contents that code had when it ran, if they were others than now.
    fn rewrites(&mut self, at: Option<u64>) -> Result<(), Again> {
        if self.needs.contents || !self.w.is_rewritten(at) {
            return Ok(());
        }
        self.needs.contents = true;
        Err(Again::Anew)
    }

    /// Something is written to an address that is not constant.
    fn changes(&mut self, r: &mut Run, at: Val, n: u32) -> Result<(), Again> {
        r.s.loads = None;
        match self.g.base(at) {
            Some(b) => {
                if self.blame_address(at) {
                    return Err(Again::Split);
                }
                let x = self.reach(r, at, b, n);
                self.share_reach(r, x, true)?;
                self.forget(r, x.lo, x.hi)
            }
            None => {
                if let Some((lo, hi)) = self.unknown_reach(at) {
                    self.forget(r, lo, hi)
                }
            }
        }
        Ok(())
    }

    /// The part of the stack that an address may lead to which nothing shows to be there. One in the program
    /// does not lead there, and one that was there before the function only leads to what is above its frame.
    fn unknown_reach(&self, mut v: Val) -> Option<(i64, i64)> {
        for _ in 0..8 {
            let i = self.g.inst(v);
            v = match i.op {
                Op::Con(_) => return None,
                Op::Param if matches!(self.g.leaf_of(v), Some(Leaf::Start(_))) => return Some((self.word, i64::MAX)),
                Op::Add | Op::Sub if self.g.number(i.a[1]).is_some() => i.a[0],
                Op::Add if self.g.number(i.a[0]).is_some() => i.a[1],
                _ => break,
            }
        }
        Some((i64::MIN, i64::MAX))
    }

    /// Adds what a system call of 64-bit Windows takes from the stack. It is above the return address and the room
    /// for four registers.
    fn add_stack_arguments(
        &mut self,
        r: &mut Run,
        at: u64,
        places: &mut Vec<Place>,
        args: &mut Vec<Val>,
    ) -> Result<(), Again> {
        let count = self.g.number(r.s.r[0]).and_then(|n| self.w.arguments_of(n as u32));
        let sp = match self.g.inst(r.s.r[4]).op {
            Op::Stack(n) => Some(n),
            _ => None,
        };
        let (Some(count), Some(sp)) = (count, sp) else {
            // without a frame they are where the caller put them
            if sp != Some(0) && count.is_none_or(|n| n > 4) {
                let note = format!("the system call at {at:#x} may take more arguments from the stack than are shown");
                if !self.notes.contains(&note) {
                    self.notes.push(note)
                }
            }
            return Ok(());
        };
        for k in 4..count.min(20) as i64 {
            let far = 8 * (k + 1);
            let word = self.g.word;
            let place = self.g.op(Op::Stack(sp + far), word, &[]);
            // a number with 32 bits leaves the rest of its word as it was
            let is_set = |n: i64| r.s.is_written(At::Stack(sp + far + n));
            let ty = if is_set(0) && !is_set(4) { Ty::I32 } else { Ty::I64 };
            let v = self.load(r, (u32::MAX >> 8) - 1 - k as u32, Mem::FLAT, ty, place)?;
            places.push(Place::Fixed(Spot::Stack(far as i32)));
            args.push(if ty == Ty::I64 { v } else { self.g.op(Op::Zext, Ty::I64, &[v]) })
        }
        Ok(())
    }

    fn trap(&mut self, r: &mut Run, code: &Code, name: &str, next: u64) -> Result<Tree, Again> {
        let enters = matches!(name, "syscall" | "sysenter" | "int 0x80" | "int 0x2e");
        if !enters {
            let s = r.s.clone();
            let steps = name == "trap flag";
            let taken = match name {
                UNSURE => None,
                _ if steps => self.raise_behind(r, next, s.clone()),
                _ => self.raise(r, code.last, s.clone()),
            };
            if let Some(tree) = taken {
                return Ok(tree);
            }
            if steps || name == UNSURE {
                let why = match steps {
                    true => "this sets the trap flag, and the runs do not show what takes the exception that follows",
                    false => "whether this sets the trap flag is not known, and it did in the runs",
                };
                return Ok(Tree::Lost(self.g.con(self.g.word, code.last), Box::new(s), why.into()));
            }
        }
        let mut bytes = [0; 15];
        let len = (next.wrapping_sub(code.last) as usize).min(15);
        self.w.code_in(content_of(code.at), code.last, &mut bytes[..len]);
        let fixed = |n: u8| Place::Fixed(Spot::Reg(n));
        let ins: Vec<u8> = if !enters {
            vec![1]
        } else if self.word == 4 {
            vec![0, 3, 1, 2, 6, 7, 5]
        } else if self.w.windows() {
            vec![0, 10, 2, 8, 9]
        } else {
            vec![0, 7, 6, 2, 10, 8, 9]
        };
        let args: Vec<Val> = ins.iter().map(|n| r.s.r[*n as usize]).collect();
        // the operands of a division are values here, so it is one that faults the same way: by 0, or 1:0 by 1
        let (own, ins, args) = match name {
            "division by zero" => (vec![0xf7, 0xf1], vec![1], vec![self.g.con(self.g.word, 0)]),
            "division overflow" => {
                let (zero, one) = (self.g.con(self.g.word, 0), self.g.con(self.g.word, 1));
                (vec![0xf7, 0xf1], vec![1, 0, 2], vec![one, zero, one])
            }
            _ => (bytes[..len].to_vec(), ins, args),
        };
        let outs = match (enters, self.word) {
            (false, _) => vec![],
            (_, 8) => vec![0, 1, 11],
            _ => vec![0],
        };
        let mut places: Vec<Place> = ins.iter().map(|n| fixed(*n)).collect();
        let mut args = args;
        if matches!(name, "syscall" | "int 0x2e") && self.word == 8 && self.w.windows() {
            self.add_stack_arguments(r, code.last, &mut places, &mut args)?
        }
        let n = Native {
            code: own,
            at: code.last,
            ins: places,
            args: vec![],
            outs: outs.iter().map(|n| (fixed(*n), self.g.word)).collect(),
            effects: Effects { reads: true, writes: true, stops: !enters, state: true },
        };
        self.native(r, &n, args, &[], u32::MAX >> 8)?;
        if !enters {
            return Ok(Tree::Stop);
        }
        for (k, o) in outs.iter().enumerate() {
            r.s.r[*o as usize] = self.g.leaf(Leaf::Out(r.n, (u32::MAX >> 8) << 8 | k as u32), self.g.word)
        }
        let s = r.s.clone();
        Ok(self.land(r, next, s))
    }

    /// Whether something goes on at an address: code, or the system after a handler.
    fn is_code(&self, at: u64) -> bool {
        self.gates.at(at).is_some() || self.w.area(at) != Area::None
    }

    /// Goes on at a constant address without looking at what is there.
    fn land(&mut self, r: &mut Run, at: u64, s: State) -> Tree {
        if self.gates.at(at).is_some() {
            return Tree::Go(self.arrive(r, at, 0, s));
        }
        let is_stop = self.o.stop.contains(&at);
        if is_stop || self.w.area(at) == Area::None {
            if let Some(tree) = (!is_stop).then(|| self.raise_at(r, at, s.clone())).flatten() {
                return tree;
            }
            let to = self.g.con(self.g.word, at);
            let why = if is_stop { "a stop was set there" } else { "there is no code" };
            return Tree::Lost(to, Box::new(s), format!("goes to {at:#x}, {why}"));
        }
        let from = (r.from, content_of(self.nodes[r.n as usize].at));
        let content = if self.needs.contents { self.w.content(Some(from), at) } else { Some(0) };
        let Some(content) = content else {
            let why =
                format!("the code at {at:#x} had several contents in the runs, and nothing tells which one is meant");
            return Tree::Lost(self.g.con(self.g.word, at), Box::new(s), why);
        };
        Tree::Go(self.arrive(r, at, content, s))
    }

    fn either(&mut self, r: &mut Run, c: Val, yes: u64, no: u64, s: State, deep: u32) -> Result<Tree, Again> {
        if let Some(k) = self.g.number(c) {
            r.sure = deep == 0;
            return Ok(self.land(r, if k != 0 { yes } else { no }, s));
        }
        if let Some(k) = self.in_all_rows(r, c) {
            return Ok(self.land(r, if k { yes } else { no }, s));
        }
        if let steady::Found::Is(leaf, k) = self.steady(r, c, true) {
            let (c, s) = self.pinned(c, &s, leaf, k);
            return self.either(r, c, yes, no, s, deep);
        }
        if deep == 0 && self.w.has_rule(r.from) == Some(true) {
            let ways = [yes, no].map(|a| self.g.con(self.g.word, a));
            let t = self.g.op(Op::Select, self.g.word, &[c, ways[0], ways[1]]);
            match self.by_rule(r, t, &s, &How::Jump, deep, "")? {
                Ok(tree) => return Ok(tree),
                Err(why) if !why.is_empty() => {
                    let note = format!("both ways are followed at {:#x}{why}", r.from);
                    if !self.notes.contains(&note) {
                        self.notes.push(note)
                    }
                }
                Err(_) => {}
            }
        }
        let (mut by, mut e, mut one, mut zero) = (c, c, self.g.con(Ty::I1, 1), self.g.con(Ty::I1, 0));
        if deep < 4 {
            if let Some(Choice::Bit(a, b, x, y)) = self.g.choice(c, &s.facts) {
                (by, e, one, zero) = (a, b, x, y)
            }
        }
        let mut side = |truth: bool, to: Val| {
            let (c, s) = self.suppose(c, &s, by, truth, e, to);
            self.either(r, c, yes, no, s, deep + 1)
        };
        let (a, b) = (side(true, one)?, side(false, zero)?);
        Ok(Tree::If(by, Box::new(a), Box::new(b)))
    }

    /// A value and a state on the way where a condition has this truth.
    fn suppose(&mut self, v: Val, s: &State, c: Val, truth: bool, e: Val, to: Val) -> (Val, State) {
        let mut new = FxMap::default();
        self.g.assume(c, truth, &mut new);
        new.insert(e, to);
        let least = *new.keys().min().unwrap_or(&e);
        let v = self.g.swap(v, &mut new, least);
        let mut s = s.clone();
        s.swap(&mut self.g, &mut new);
        s.facts = learn(&s.facts, What::Is(c, truth));
        (v, s)
    }

    fn top(&mut self, s: &State) -> Option<Val> {
        let Op::Stack(n) = self.g.inst(s.r[4]).op else { return None };
        let word = self.g.word;
        match s.read(&mut self.g, &self.shared, At::Stack(n), word) {
            Read::Is(v) => Some(v),
            Read::Memory => None,
        }
    }

    fn is_back(&self, v: Val) -> bool {
        self.g.leaf_of(v) == Some(Leaf::Start(Slot::Stack(0, self.word as u8)))
    }

    /// Goes to a target that was calculated, or that belongs to a call.
    fn go(&mut self, r: &mut Run, t: Val, s: State, how: &How, deep: u32) -> Result<Tree, Again> {
        if self.is_back(t) {
            self.restored(&s)?;
            let mut s = s;
            if self.gives && s.top() == Some(0) {
                self.taken(r.n, s.more[Slot::St(0).more().unwrap_or(0)])?
            }
            let extra = self.write_controls(&mut s)?;
            return Ok(match self.g.inst(s.r[4]).op {
                Op::Stack(n) if n >= self.word && n < 1 << 16 => Tree::Return(extra, Box::new(s)),
                _ => Tree::Lost(t, Box::new(s), "returns with a stack pointer that is not known".into()),
            });
        }
        if let Some(a) = self.g.number(t) {
            return self.enter(r, a, s, how);
        }
        // no other way to divide the states tells what is above the bytes that a call removed
        if self.back_at(t, &s, r.from, false).is_some() {
            let why = "returns with a stack pointer that depends on how many bytes a call removes";
            return Ok(Tree::Lost(t, Box::new(s), why.into()));
        }
        self.returned(t)?;
        if let Some(list) = self.o.targets.iter().find(|x| x.0 == r.from).map(|x| x.1.clone()) {
            // distances between them stay the same wherever the program is
            let first = list.first().copied().unwrap_or(0);
            let far = |a: u64| a.wrapping_sub(first) & self.g.word.mask();
            let ways: Vec<_> = list.iter().map(|a| (vec![far(*a)], *a)).collect();
            let ways = ways.into_iter().map(|(k, a)| (k, self.land(r, a, s.clone()))).collect();
            let other = Tree::Lost(t, Box::new(s), "goes to a target that was not listed".into());
            let first = self.g.con(self.g.word, first);
            let x = self.g.bin(Op::Sub, t, first);
            return Ok(Tree::Switch(x, ways, Some(Box::new(other))));
        }
        let lost = |why: String, s: State| Ok(Tree::Lost(t, Box::new(s), why));
        if deep > 8 {
            return lost("the target depends on too many conditions".into(), s);
        }
        if self.blame(t, true) {
            self.nodes[r.n as usize].again = true;
            self.dirty.insert(r.n);
            return Ok(Tree::Open);
        }
        match self.g.choice(t, &s.facts) {
            Some(Choice::Bit(c, e, one, zero)) => {
                let (t1, s1) = self.suppose(t, &s, c, true, e, one);
                let (t0, s0) = self.suppose(t, &s, c, false, e, zero);
                if t1 != t && t0 != t {
                    let a = self.go(r, t1, s1, how, deep + 1)?;
                    let b = self.go(r, t0, s0, how, deep + 1)?;
                    return Ok(Tree::If(c, Box::new(a), Box::new(b)));
                }
            }
            Some(Choice::Many(x, list)) => {
                if let Some(t) = self.many(r, t, x, &list, &s, how, deep)? {
                    if self.g.reads_twice(x, &s.facts) {
                        let note = format!(
                            "the value that decides the jump at {:#x} is read twice and is expected to stay the same",
                            r.from
                        );
                        if !self.notes.contains(&note) {
                            self.notes.push(note)
                        }
                    }
                    return Ok(t);
                }
            }
            None => {}
        }
        if self.blame(t, false) {
            self.nodes[r.n as usize].again = true;
            self.dirty.insert(r.n);
            return Ok(Tree::Open);
        }
        let steady = self.steady(r, t, false);
        if let steady::Found::Is(leaf, k) = steady {
            let (t, s) = self.pinned(t, &s, leaf, k);
            return self.go(r, t, s, how, deep + 1);
        }
        let rule = self.w.has_rule(r.from);
        if rule == Some(true) {
            if let Ok(tree) = self.by_rule(r, t, &s, how, deep, "")? {
                return Ok(tree);
            }
        }
        if let Some((x, list)) = self.spread(r, t, &s) {
            if let Some(tree) = self.many(r, t, x, &list, &s, how, deep)? {
                self.spreads.entry(r.n).or_default().push((x, s.facts.clone(), list));
                return Ok(tree);
            }
        }
        let (top, calls) = (self.top(&s), self.calls(r.from, t));
        if let How::Call(back) = how {
            return self.call(r, To::Value, Some(t), Some(*back), s);
        }
        if let Some(back) = top.and_then(|v| self.g.number(v)).filter(|a| calls && self.is_code(*a)) {
            return self.call(r, To::Value, Some(t), Some(back), s);
        }
        if calls && self.back_at(t, &s, r.from, true).is_some() {
            let why = "jumps to a function with a stack pointer that depends on how many bytes a call removes";
            return Ok(Tree::Lost(t, Box::new(s), why.into()));
        }
        let at_start = self.g.inst(s.r[4]).op == Op::Stack(0) && top.is_some_and(|v| self.is_back(v));
        if at_start && calls {
            return self.call(r, To::Value, Some(t), None, s);
        }
        let mut why = self.explain(t);
        if matches!(steady, steady::Found::Differs) {
            why += ". That changes with the clock"
        }
        let went = self.w.went(r.from);
        if !went.is_empty() {
            let list: Vec<String> = went.iter().take(8).map(|a| format!("{a:#x}")).collect();
            why += &format!(", it went to {} so far", list.join(", "))
        }
        if rule.is_some() {
            match self.by_rule(r, t, &s, how, deep, &why)? {
                Ok(tree) => return Ok(tree),
                Err(more) => why += &more,
            }
        }
        lost(why, s)
    }

    fn from_table(&self, t: Val) -> bool {
        let Some(Leaf::Load(_, _, at, _)) = self.g.leaf_of(t) else { return false };
        let i = self.g.inst(at);
        matches!(i.op, Op::Add | Op::Sub)
            && (1..3).any(|n| {
                i.a.get(n)
                    .is_some_and(|v| *v != Val::NONE && self.g.number(*v).is_some_and(|k| self.w.area(k) != Area::None))
            })
    }

    fn explain(&self, t: Val) -> String {
        let (mut work, mut seen, mut what) = (vec![t], vec![], vec![]);
        while let Some(v) = work.pop() {
            if seen.contains(&v) || seen.len() > MOST_EXPLAINED {
                continue;
            }
            seen.push(v);
            let i = self.g.inst(v);
            if let Some(l) = self.g.leaf_of(v) {
                what.push(match l {
                    Leaf::Start(s) => format!("{} at the start", name(s)),
                    Leaf::Join(n, s) => {
                        format!(
                            "{} at {:#x}, which differs between the ways there",
                            name(s),
                            self.nodes[n as usize].at.0
                        )
                    }
                    Leaf::Load(_, _, at, _) => match self.g.number(at) {
                        Some(a) => format!("memory at {a:#x}"),
                        None => "memory at an address that is not known".into(),
                    },
                    Leaf::Out(..) => "the result of an instruction that is kept".into(),
                    Leaf::After(n, _, s) => format!(
                        "{} after the call at {:#x}",
                        name(s),
                        self.codes.get(&self.nodes[n as usize].at).map_or(0, |c| c.last)
                    ),
                });
                continue;
            }
            work.extend(i.a[..i.op.count()].iter().rev())
        }
        what.dedup();
        what.truncate(3);
        if !what.is_empty() {
            return format!("the target depends on {}", what.join(" and "));
        }
        if seen.len() > MOST_EXPLAINED {
            return "the target depends on a calculation that is too long to follow".into();
        }
        match seen.iter().find_map(|v| if let Op::Stack(n) = self.g.inst(*v).op { Some(n) } else { None }) {
            Some(n) => {
                let sign = if n < 0 { '-' } else { '+' };
                format!("the target depends on the stack pointer at the start {sign} {:#x}", n.unsigned_abs())
            }
            None => "the target depends on a value that is not defined there".into(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn many(
        &mut self,
        r: &mut Run,
        t: Val,
        x: Val,
        list: &[u64],
        s: &State,
        how: &How,
        deep: u32,
    ) -> Result<Option<Tree>, Again> {
        let ty = self.g.ty(x);
        let mut all: Vec<(Val, Vec<u64>)> = vec![];
        for k in list {
            let to = self.g.con(ty, *k);
            let mut new = FxMap::default();
            new.insert(x, to);
            let v = self.g.swap(t, &mut new, x);
            let ok = match self.g.number(v) {
                Some(a) => self.is_code(a) || self.w.import(a).is_some(),
                None => self.is_back(v),
            };
            if !ok {
                return Ok(None);
            }
            // the same target may stand for different hidden code
            let hidden = list.len() <= SPLIT && self.g.number(v).is_some_and(|a| self.w.area(a) == Area::Hidden);
            match all.iter_mut().find(|a| a.0 == v && !hidden) {
                Some(a) => a.1.push(*k),
                None => all.push((v, vec![*k])),
            }
        }
        if all.len() == 1 && all[0].1.len() > 1 {
            return Ok(Some(self.go(r, all[0].0, s.clone(), how, deep + 1)?));
        }
        let mut ways = vec![];
        for (v, list) in all {
            let mut s = s.clone();
            if let [k] = list[..] {
                let to = self.g.con(ty, k);
                let mut new = FxMap::default();
                new.insert(x, to);
                s.swap(&mut self.g, &mut new)
            }
            s.facts = learn(&s.facts, What::In(x, list.clone().into()));
            ways.push((list, self.go(r, v, s, how, deep + 1)?))
        }
        Ok(Some(Tree::Switch(x, ways, None)))
    }

    /// Goes to a constant address, which may belong to another function.
    fn enter(&mut self, r: &mut Run, a: u64, s: State, how: &How) -> Result<Tree, Again> {
        let slot = self.w.import(a);
        let area = self.w.area(a);
        let to = slot.map_or(To::Code(a), To::Import);
        let is_code = |x: &Self, v: Option<Val>| v.and_then(|v| x.g.number(v)).filter(|b| x.is_code(*b));
        if let How::Call(back) = how {
            let inside = self.o.inside.iter().any(|x| a >= x.0 && a < x.1);
            if slot.is_none() && (area == Area::Hidden || inside || a == *back || self.is_part(a, *back, &s)) {
                return Ok(self.land(r, a, s));
            }
            if slot.is_none() && area == Area::None {
                return Ok(self.land(r, a, s));
            }
            return self.call(r, to, None, Some(*back), s);
        }
        let hidden = self.codes[&self.nodes[r.n as usize].at].hidden;
        let function = slot.is_some() || area == Area::Library || self.w.abi(a).is_some();
        if function || hidden && area == Area::Program {
            let top = self.top(&s);
            if let Some(back) = is_code(self, top) {
                if slot.is_none() && self.is_part(a, back, &s) {
                    return Ok(self.land(r, a, s));
                }
                return self.call(r, to, None, Some(back), s);
            }
            let start = self.g.inst(s.r[4]).op == Op::Stack(0) && top.is_some_and(|v| self.is_back(v));
            if function && start && a != self.nodes[0].at.0 {
                return self.call(r, to, None, None, s);
            }
        }
        if slot.is_some() || area == Area::Library {
            let to = self.g.con(self.g.word, a);
            return Ok(Tree::Lost(
                to,
                Box::new(s),
                format!("goes to the library function at {a:#x} and it is not known where that returns"),
            ));
        }
        Ok(self.land(r, a, s))
    }

    fn fits_type(&mut self, v: Val, ty: Ty) -> Val {
        if self.g.ty(v).bits() > ty.bits() || !ty.is_int() || !self.g.ty(v).is_int() {
            self.g.lane(v, 0, ty)
        } else {
            self.g.op(Op::Zext, ty, &[v])
        }
    }

    /// A call that stays. The return address is on the stack.
    fn call(&mut self, r: &mut Run, to: To, by: Option<Val>, back: Option<u64>, mut s: State) -> Result<Tree, Again> {
        let Op::Stack(at) = self.g.inst(s.r[4]).op else {
            if self.blame(s.r[4], false) {
                return Err(Again::Split);
            }
            let to = by.unwrap_or(s.r[4]);
            return Ok(Tree::Lost(to, Box::new(s), "calls a function with a stack pointer that is not known".into()));
        };
        let target = match to {
            To::Code(a) | To::Import(a) => Some(a),
            To::Value => None,
        };
        let abi = match target {
            Some(a) => self.w.abi(a),
            None => self.w.calculated(r.from),
        };
        let known = abi.is_some();
        let callee = match to {
            To::Code(a) => self.callee(a),
            _ => callee::any(self.conv),
        };
        let mut abi = match abi {
            Some(abi) if matches!(to, To::Code(a) if !self.w.is_whole(a)) => Abi { keeps: callee.keeps, ..abi },
            Some(abi) => abi,
            None => Abi { keeps: callee.keeps, pops: callee.pops, loose: callee.loose, more: true, ..Abi::default() },
        };
        // new code of the called function cannot save the registers of AVX-512, so the call does not list them
        let kept = abi.keeps;
        abi.keeps = kept.without(RegSet::RARE);
        if let (false, true, Some(back)) = (known, callee.idle, back) {
            self.idle.extend(target);
            s.r[4] = self.g.op(Op::Stack(at + self.word), self.g.word, &[]);
            let none = self.g.b.undef(Ty::I1);
            (0..7).filter(|i| FLAGS[*i] != 10).for_each(|i| s.f[i] = none);
            return Ok(self.land(r, back, s));
        }
        let told = known && has_number(&abi);
        // a function that ends with another one gives back what that one leaves
        let passed = self.gives && back.is_none() && s.top() == Some(0);
        // what the code around shows counts against a prototype that says nothing of it
        let shown = passed || self.floats.contains(&target.unwrap_or(r.from));
        let float = told || shown || (!known || abi.more) && callee.float;
        if known && float && !told {
            abi.rets.push(Part { at: Spot::St(0), ty: Ty::F80 })
        }
        let first = self.write_controls(&mut s)?;
        let outer = std::mem::replace(&mut r.effects, first);
        let import = matches!(to, To::Import(_));
        let seen = match to {
            To::Code(a) if !known && matches!(self.callees.get(&a), Some(Some(_))) => Ok(callee),
            // a convention that leaves something open says nothing against what the code shows
            To::Code(_) if known && abi.more => {
                let usual = callee::either(callee::any(self.conv).reads, self.conv.keeps());
                Err(callee::without(callee.reads, usual))
            }
            To::Code(a) if !known => Err(self.partly.get(&a).copied().unwrap_or_default()),
            _ => Err(RegSet::default()),
        };
        let listed = known && !target.is_some_and(|a| self.w.is_open(a));
        let takes = match to {
            To::Code(a) => callee.reads.either(self.partly.get(&a).copied().unwrap_or_default()),
            _ => RegSet::default(),
        };
        let made = self.arguments(r, &mut abi, listed, seen, import, at, &s);
        let made = made.and_then(|mut args| {
            self.rare_arguments(r, &mut abi, &mut args, takes, &callee.wide, &s)?;
            Ok(args)
        });
        let extra = std::mem::replace(&mut r.effects, outer);
        let args = made?;
        let float = float.then_some(s.top.wrapping_sub(1) & 7);
        // where the stack is then has nothing to do with the entry
        let sp = if room_of(at).is_some() { 0 } else { at + self.word };
        let leaves =
            if let To::Code(a) = to { callee::either(callee.leaves, self.w.leaves(a)) } else { RegSet::default() };
        let mut old = vec![];
        for i in (0..16u8).filter(|i| *i != 4 && (self.word == 8 || *i < 8)) {
            if leaves.r >> i & 1 != 0 && !abi.keeps.has(Spot::Reg(i)) {
                old.push((Spot::Reg(i), Some(s.r[i as usize])))
            }
        }
        for i in (0..16u8).filter(|i| leaves.v >> i & 1 != 0 && !abi.keeps.has(Spot::Vec(*i))) {
            old.push((Spot::Vec(i), Some(self.g.lane(s.v[i as usize], 0, Ty::V128))))
        }
        let rare = if self.g.full == Ty::V512 { leaves.both(RegSet::RARE).without(kept) } else { RegSet::default() };
        for (at, slot) in rare.spots().filter_map(|at| Some((at, callee::rare(at)?))) {
            old.push((at, s.get(&mut self.g, &self.shared, slot)))
        }
        // nothing says later that a result is an address on the stack
        old.iter_mut().for_each(|x| x.1 = x.1.filter(|v| self.g.base(*v).is_none()));
        let call = Call { to, by, abi, known, args, old, passed: RegSet::default(), sp, float, behind: None };
        if back.is_none() {
            self.restored(&s)?
        }
        let Some(back) = back else { return Ok(Tree::Tail(extra, Box::new(call))) };
        self.note_target(to, r.from);
        let back_of = |a| self.w.returns(a) && (callee.back || self.w.came_back(a) == Some(true));
        if target.is_some_and(|a| !back_of(a)) {
            return Ok(Tree::Call(extra, Box::new(call), Box::new(Tree::Stop)));
        }
        let k = r.calls;
        r.calls += 1;
        let mut call = call;
        let told =
            if call.abi.loose { self.removes(at, r.from, back, &s) } else { Some(pops::Pops::Sure(call.abi.pops)) };
        call.abi.loose = matches!(told, Some(pops::Pops::Free(_)));
        match told {
            Some(pops::Pops::Sure(n) | pops::Pops::Free(n)) => {
                call.abi.pops = n;
                s.r[4] = self.g.op(Op::Stack(at + self.word + n as i64), self.g.word, &[])
            }
            Some(pops::Pops::Unknown) => {
                let t = by.unwrap_or(s.r[4]);
                let why =
                    "nothing tells how many bytes this call removes from the stack, and the code behind it needs that";
                return Ok(Tree::Lost(t, Box::new(s), why.into()));
            }
            None => {
                let open = !known && seen.is_err() || call.abi.more;
                std::mem::swap(&mut r.s, &mut s);
                let new = self.enter_room(r, at, (r.from, back), open);
                std::mem::swap(&mut r.s, &mut s);
                call.behind = Some(new?)
            }
        }
        for i in 0..16u8 {
            let bits = if self.word == 8 { 16 } else { 8 };
            if i != 4 && i < bits && !call.abi.keeps.has(Spot::Reg(i)) {
                s.r[i as usize] = self.g.leaf(Leaf::After(r.n, k, Slot::Reg(i)), self.g.word)
            }
            if !call.abi.keeps.has(Spot::Vec(i)) {
                s.v[i as usize] = self.g.leaf(Leaf::After(r.n, k, Slot::Vec(i)), self.g.full)
            }
        }
        self.tops.insert((r.n, k), (s.top, target.unwrap_or(r.from)));
        if self.more || float.is_some() {
            // the numbers that this function put on the stack of x87 stay below those of the other one
            // and a function that does not touch them cannot be the one that left a number there
            let own = match s.top() {
                _ if callee.apart && float.is_none() => 0,
                Some(t) if callee.apart && t > 0 => t,
                _ => 8,
            };
            for slot in (0..MORE).map(Slot::of_more) {
                match slot {
                    Slot::Control | Slot::Mxcsr | Slot::Real(_) => continue,
                    Slot::St(i) if i >= own => continue,
                    Slot::Vec(n) if kept.has(Spot::Vec(n)) => continue,
                    Slot::Mask(n) if kept.has(Spot::Mask(n)) => continue,
                    _ => {}
                }
                let ty = self.g.slot_type(slot);
                let v = self.g.leaf(Leaf::After(r.n, k, slot), ty);
                s.put(&self.g, slot, v)
            }
        }
        if let Some(top) = float.filter(|_| s.top().is_some()) {
            s.top = top
        }
        for i in 0..7u8 {
            s.f[i as usize] = if FLAGS[i as usize] == 10 {
                self.g.con(Ty::I1, 0)
            } else {
                self.g.leaf(Leaf::After(r.n, k, Slot::Flag(i)), Ty::I1)
            }
        }
        r.s = s;
        self.found(r, i64::MIN, i64::MAX)?;
        s = r.s.clone();
        s.forget_shared(&self.shared, i64::MIN, i64::MAX);
        if self.conv == Conv::Win64 {
            for i in 0..4 {
                let slot = At::Stack(at + self.word + 8 * i);
                if !self.shared.has(slot, 8) {
                    let v = self.g.leaf(Leaf::After(r.n, k, slot.slot(8)), Ty::I64);
                    s.write(&self.g, slot, v)
                }
            }
        }
        let on = self.land(r, back, s);
        Ok(Tree::Call(extra, Box::new(call), Box::new(on)))
    }

    /// Adds the arguments in registers of AVX-512. No convention names them, only the code of the called
    /// function does.
    fn rare_arguments(
        &mut self,
        r: &mut Run,
        abi: &mut Abi,
        args: &mut Vec<Val>,
        takes: RegSet,
        wide: &[u8; 32],
        s: &State,
    ) -> Result<(), Again> {
        let takes = takes.both(RegSet::RARE).without(abi.params.iter().map(|p| p.at).collect());
        if takes.is_empty() {
            return Ok(());
        }
        if self.g.full != Ty::V512 {
            let list: Vec<String> = takes.spots().map(|at| at.to_string()).collect();
            let what = "which nothing sets here";
            self.notes.push(format!("the function called at {:#x} takes {}, {what}", r.from, list.join(", ")));
            return Ok(());
        }
        self.follow_more();
        for (at, slot) in takes.spots().filter_map(|at| Some((at, callee::rare(at)?))) {
            let Some(v) = s.get(&mut self.g, &self.shared, slot) else { continue };
            let v = match at {
                Spot::Vec(n) if (1..=16).contains(&wide[n as usize]) => self.g.lane(v, 0, Ty::V128),
                Spot::Vec(n) if (17..=32).contains(&wide[n as usize]) => self.g.lane(v, 0, Ty::V256),
                _ => v,
            };
            self.escape(r, v)?;
            let stack = abi.params.iter().position(|p| matches!(p.at, Spot::Stack(_)));
            let i = stack.filter(|_| matches!(at, Spot::Vec(_))).unwrap_or(args.len());
            abi.params.insert(i, Part { at, ty: self.g.ty(v) });
            args.insert(i, v)
        }
        Ok(())
    }

    fn callee(&mut self, a: u64) -> Callee {
        self.look(a);
        let c = self.callees[&a].unwrap_or(callee::any(self.conv));
        if !c.quiet {
            return c;
        }
        // small and gives every register back, so it may do nothing at all
        let idle = self.exact(a).0.is_some_and(|c| c.idle);
        let c = Callee { quiet: false, idle, ..c };
        self.callees.insert(a, Some(c));
        c
    }

    /// Recovers a small function to find out what it does.
    fn exact(&self, a: u64) -> (Option<Callee>, Called) {
        let o = Options { most_steps: 1 << 12, brake: self.o.brake.clone(), ..Options::default() };
        let mut called = Called::default();
        let done = recover_with(self.w, a, &o, &mut called, DEEPEST);
        (done.ok().and_then(|r| r.1), called)
    }

    /// Whether a function starts there, and not code that uses its return address in another way.
    fn look(&mut self, a: u64) -> bool {
        let unknown = self.callees.get(&a).is_none_or(|c| c.is_none());
        if unknown && self.looked.insert(a) {
            let c = match callee::scan(self.w, self.conv, a) {
                callee::Found::Function(c) => {
                    if c.asks || c.strange && !self.short && self.exact(a).1.moves {
                        self.jumps.insert(a);
                    }
                    Some(c)
                }
                callee::Found::Unknown(takes) => {
                    self.partly.insert(a, takes);
                    None
                }
                callee::Found::Jump => {
                    self.jumps.insert(a);
                    None
                }
            };
            self.callees.insert(a, c);
        }
        !self.jumps.contains(&a)
    }

    fn arguments(
        &mut self,
        r: &mut Run,
        abi: &mut Abi,
        known: bool,
        seen: Result<Callee, RegSet>,
        import: bool,
        at: i64,
        s: &State,
    ) -> Result<Vec<Val>, Again> {
        let mut args = vec![];
        let by = u32::MAX - 64;
        let params = abi.params.clone();
        for (i, p) in params.iter().enumerate() {
            let v = match p.at {
                Spot::Reg(n) => self.fits_type(s.r[n as usize & 15], p.ty),
                Spot::Vec(n) => {
                    let v = s.get(&mut self.g, &self.shared, Slot::Vec(n & 31)).unwrap_or(s.v[0]);
                    self.fits_type(v, p.ty)
                }
                Spot::Stack(n) => {
                    let a = self.g.op(Op::Stack(at + n as i64), self.g.word, &[]);
                    self.load(r, by + (i as u32 & 63), Mem::FLAT, p.ty, a)?
                }
                Spot::Flags => self.g.con(p.ty, 0),
                _ => self.g.b.undef(p.ty),
            };
            self.escape(r, v)?;
            args.push(v)
        }
        if known && !abi.more {
            return Ok(args);
        }
        let any = callee::any(self.conv);
        let usual = any.reads;
        let (reads, maybe) = match seen {
            Ok(c) => (c.reads, c.maybe),
            Err(takes) => (callee::either(usual, takes), callee::without(any.maybe, takes)),
        };
        let maybe = if known { RegSet::default() } else { maybe };
        let hidden = self.w.area(r.from) == Area::Hidden;
        let (mut left, mut own) = (vec![], vec![]);
        // registers come before the stack
        let late = params.iter().position(|p| !known && matches!(p.at, Spot::Stack(_))).unwrap_or(params.len());
        let (stack, words) = (abi.params.split_off(late), args.split_off(late));
        let mut add = |x: &mut Self, spot: Spot, from: Val, v: Val| -> Result<(), Again> {
            if !params.iter().any(|p| p.at == spot) && (reads.has(spot) || maybe.has(spot)) {
                // without the code of the function, what an earlier call left where it is may only
                // be its result
                let same = |s: Slot| match s {
                    Slot::Reg(n) => spot == Spot::Reg(n) && n != 0,
                    Slot::Vec(n) => spot == Spot::Vec(n) && n != 0,
                    _ => false,
                };
                let unsure = seen.is_err() || maybe.has(spot);
                if unsure && matches!(x.g.leaf_of(from), Some(Leaf::After(_, _, s)) if same(s)) {
                    if usual.has(spot) {
                        left.push(spot.to_string())
                    }
                    return Ok(());
                }
                // hidden code has addresses of its own code and state in registers, and a function that
                // gets one may change all of that
                let place = x.g.number(from).is_some_and(|a| x.w.area(a) == Area::Hidden);
                if (maybe.has(spot) || !usual.has(spot) && seen.is_err())
                    && hidden
                    && (place || !import && x.g.base(from).is_some())
                {
                    own.push(spot.to_string());
                    return Ok(());
                }
                let v = match (seen, spot) {
                    (Ok(c), Spot::Reg(n)) if !maybe.has(spot) => x.fits_type(v, int(c.low[n as usize], x.g.word)),
                    (Ok(c), Spot::Vec(n)) => {
                        let ty = match c.wide[n as usize] {
                            0..=4 => Ty::F32,
                            5..=8 => Ty::F64,
                            9..=16 => Ty::V128,
                            17..=32 => Ty::V256,
                            _ => x.g.full,
                        };
                        x.g.lane(from, 0, ty)
                    }
                    _ => v,
                };
                x.escape(r, v)?;
                abi.params.push(Part { at: spot, ty: x.g.ty(v) });
                args.push(v)
            }
            Ok(())
        };
        for n in self.conv.regs() {
            add(self, Spot::Reg(*n), s.r[*n as usize], s.r[*n as usize])?
        }
        // functions written by hand take values in other registers too
        for n in (0..16u8).filter(|n| *n != 4 && (reads.r | maybe.r) & !usual.r & 1 << n != 0) {
            add(self, Spot::Reg(n), s.r[n as usize], s.r[n as usize])?
        }
        // for a register that the function has to keep, reading may only mean that it is saved
        let other = reads.v & !self.conv.keeps().v;
        for n in (0..16u8).filter(|n| (other | usual.v) & 1 << n != 0) {
            let v = self.g.lane(s.v[n as usize], 0, Ty::V128);
            add(self, Spot::Vec(n), s.v[n as usize], v)?
        }
        if self.conv == Conv::SysV64 {
            // the number of vector registers for functions with a variable number of arguments
            add(self, Spot::Reg(0), s.r[0], s.r[0])?
        }
        abi.params.extend(stack);
        args.extend(words);
        if !left.is_empty() {
            self.notes.push(format!(
                "the function called at {:#x} is not known, so {} from an earlier call may be missing there",
                r.from,
                left.join(", ")
            ))
        }
        if !own.is_empty() {
            self.notes.push(format!(
                "the function called at {:#x} is not known, so the address in {} may be missing there",
                r.from,
                own.join(", ")
            ))
        }
        // the place that the convention has for registers is used like any other memory of the callee
        let home = if self.conv == Conv::Win64 { HOME / self.word } else { 0 } as usize;
        if let Some(w) = seen.ok().and_then(|c| c.stack).filter(|w| w.used[..home].iter().all(|n| *n == 0)) {
            abi.more = false;
            for i in home..w.count as usize {
                let (n, last) = (w.used[i], i + 1 == w.count as usize);
                let place = at + (i as i64 + 1) * self.word;
                let ty = if n == 0 { self.g.word } else { int(n, self.g.word) };
                let v = if n > 0 || last && s.is_written(At::Stack(place)) {
                    let a = self.g.op(Op::Stack(place), self.g.word, &[]);
                    self.load(r, by + 32 + (i as u32 & 31), Mem::FLAT, ty, a)?
                } else if last && at != 0 {
                    // only written to, or removed
                    self.g.con(ty, 0)
                } else {
                    continue;
                };
                self.escape(r, v)?;
                abi.params.push(Part { at: Spot::Stack((place - at) as i32), ty });
                args.push(v)
            }
            return Ok(args);
        }
        // what was written right above the return address may be an argument
        let first = at + self.word + if self.conv == Conv::Win64 { HOME } else { 0 };
        // a prototype that ends with `...` says itself that more follow
        let open = |p: &Part| self.word == 8 || matches!(p.at, Spot::Stack(_));
        let most = if known && abi.pops == 0 && params.iter().any(open) { 64 } else { 8 };
        let handed = self.handed(r.from);
        for i in 0..most {
            let slot = At::Stack(first + i * self.word);
            // at a tail call these are the places of the own parameters, which stay where they are
            if at == 0 && !s.is_written(slot) {
                continue;
            }
            if at != 0 && first + i * self.word >= 0 || self.shared.has(slot, self.word as u32) || !s.is_written(slot) {
                break;
            }
            let word = self.g.word;
            let Read::Is(v) = s.read(&mut self.g, &self.shared, slot, word) else { break };
            // a register that belongs to the caller was saved here, arguments are below it, and hidden
            // code saves the other ones too
            let is_saved = |r: u8| self.conv.keeps().r & 1 << r != 0 || hidden && !self.conv.regs().contains(&r);
            let saved = matches!(self.g.leaf_of(v), Some(Leaf::Start(Slot::Reg(r))) if is_saved(r));
            if saved && i >= handed {
                break;
            }
            // and an address of its own code is only of use to itself
            if hidden && self.g.number(v).is_some_and(|a| self.w.area(a) == Area::Hidden) {
                break;
            }
            let At::Stack(a) = slot else { break };
            let covers =
                |p: &Part| matches!(p.at, Spot::Stack(n) if (0..p.ty.bytes() as i64).contains(&(a - at - n as i64)));
            if params.iter().any(covers) {
                continue;
            }
            let to = self.g.op(Op::Stack(a), self.g.word, &[]);
            self.escape(r, v)?;
            if saved || room_of(a).is_some() {
                abi.params.push(Part { at: Spot::Stack((a - at) as i32), ty: self.g.ty(v) });
                args.push(v);
                continue;
            }
            r.effects.push((self.g.b.from, Effect::Store(Mem::FLAT, to, v)))
        }
        Ok(args)
    }
}

fn has_number(a: &Abi) -> bool {
    a.rets.iter().any(|p| p.at == Spot::St(0))
}

/// The smallest type for some of the lowest bytes of a word.
fn int(bytes: u8, word: Ty) -> Ty {
    let ty = match bytes {
        0 | 1 => Ty::I8,
        2 => Ty::I16,
        3 | 4 => Ty::I32,
        _ => Ty::I64,
    };
    if ty.bits() < word.bits() {
        ty
    } else {
        word
    }
}

fn name(s: Slot) -> String {
    match s {
        Slot::Reg(r) | Slot::Low(r, _) => Spot::Reg(r).to_string(),
        Slot::Flag(_) => "a flag".into(),
        Slot::Vec(r) => Spot::Vec(r).to_string(),
        Slot::St(r) => format!("the x87 register {r}"),
        Slot::Status(_) => "a condition of x87".into(),
        Slot::Control | Slot::Real(0) => Spot::Control.to_string(),
        Slot::Mxcsr | Slot::Real(_) => Spot::Mxcsr.to_string(),
        Slot::Mask(k) => Spot::Mask(k).to_string(),
        Slot::Stack(n, _) => format!("the stack at {}{:#x}", if n < 0 { "-" } else { "+" }, n.unsigned_abs()),
        Slot::Private(a, _) => format!("memory at {a:#x}"),
        Slot::Room(..) => "new memory on the stack".into(),
    }
}
