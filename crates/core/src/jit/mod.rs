//! Compiles hot code with Cranelift, in regions of connected blocks so that loops stay inside
//! compiled code. An operation that has to stop leaves the region with the exact state and the
//! interpreter finishes it, so a run is the same with and without the compiler.

mod build;
#[cfg(test)]
mod check;
mod flags;
mod host;

use crate::code::{Block, FxMap, H};
use crate::cpu::Cpu;
use crate::interp::Way;
use crate::ir::{Op, Term};
use crate::shade::{touch, Regset};
use build::{Plan, AT_END, GO_ON};
use cranelift_codegen::control::ControlPlane;
use cranelift_codegen::isa::OwnedTargetIsa;
use cranelift_codegen::settings::{self, Configurable};
use cranelift_codegen::Context;
use cranelift_frontend::FunctionBuilderContext;
use host::{Code, LIVE};
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{mpsc, Arc, Mutex, MutexGuard, OnceLock, RwLock};

const BLOCKS: usize = 32;
const OPS: usize = 1000;
const FEW: usize = 8;
const COPY: usize = 16;
/// Larger regions are first compiled without optimizations.
const SMALL: u64 = 250;
/// How often the instructions of a large region run on average before it is compiled again with optimizations. This is
/// an estimate: compiling at all pays off after 9,000 to 24,000 runs, and optimizing saves far less time per run.
const WORTH: u64 = 200_000;
/// Instructions after which compiled code returns to check for a stop request.
const SLICE: u64 = 20_000_000;
const VERSIONS: usize = 16;
const KEPT: usize = 128 << 20;
const MOST: usize = 512 << 20;
const QUEUE: usize = 256;
fn workers() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get() / 8).clamp(1, 3)
}

pub const CHAIN: usize = 16384;

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Chain {
    pub pc: u64,
    pub epoch: u64,
    pub code: *const u8,
    /// Which block to enter, and above that the kind and the zone of the code. In the epoch, which
    /// grows without end, they would sooner or later make an old entry look like a new one.
    pub entry: u64,
}

/// `build` emits the same calculation as machine code.
pub fn chain_slot(pc: u64) -> usize {
    (pc ^ pc >> 13) as usize & (CHAIN - 1)
}

#[repr(C)]
pub struct Lane {
    pub chain: *mut Chain,
    pub stop: u64,
    pub call: *const Call,
    /// A panic in an operation is kept here until the region returns, because compiled code cannot
    /// be unwound.
    broke: Option<Box<dyn std::any::Any + Send>>,
    pub runs: u64,
    pub insns: u64,
    pub fills: u64,
    pub searches: u64,
}

impl Default for Lane {
    fn default() -> Self {
        Lane {
            chain: std::ptr::null_mut(),
            stop: 0,
            call: std::ptr::null(),
            broke: None,
            runs: 0,
            insns: 0,
            fills: 0,
            searches: 0,
        }
    }
}

#[repr(C)]
pub struct Call {
    f: H,
    op: Op,
    block: *const Block,
    at: usize,
}

unsafe extern "C" fn run_op(c: *mut Cpu, k: *const Call) -> u64 {
    let (c, k) = (&mut *c, &*k);
    if let Some(a) = &mut c.asks {
        a.place = (*k.block).pc
    }
    let stop = catch_unwind(AssertUnwindSafe(|| (k.f)(c, &k.op))).unwrap_or_else(|p| {
        c.code.lane.broke = Some(p);
        true
    });
    if stop {
        c.code.lane.call = k
    }
    stop as u64
}

/// Creates the upper halves of the 512-bit registers and returns their address.
unsafe extern "C" fn high_halves(c: *mut Cpu) -> u64 {
    (*c).regs.high.all_mut().as_mut_ptr() as u64
}

extern "C" fn cond_c(k: u64, a: u64, b: u64, r: u64, cc: u64) -> u64 {
    crate::cpu::cond(k, a, b, r, cc as u8) as u64
}

extern "C" fn arith_c(k: u64, a: u64, b: u64, r: u64) -> u64 {
    crate::cpu::flags_of(k, a, b, r)
}

unsafe fn nothing(_: &mut Cpu, _: &Op) -> bool {
    false
}

pub struct Region {
    pub src: Vec<(u64, Vec<u8>)>,
    /// The breakpoints in `src`. The code returns in front of them.
    breaks: Vec<u64>,
    code: Code,
    pub(crate) entries: Vec<u64>,
    pub(crate) kind: u64,
    avx: bool,
    feat: u64,
    part: bool,
    /// Compiled without optimizations.
    quick: bool,
    worth: u64,
    /// All registers that the region may read or write.
    pub(crate) touch: Regset,
    // the code holds the addresses of both
    blocks: Box<[Block]>,
    _calls: Vec<Call>,
}
// the pointers lead to the region itself, which never changes after its creation
unsafe impl Send for Region {}
unsafe impl Sync for Region {}

#[derive(Clone)]
pub struct Place {
    pub region: Arc<Region>,
    entry: usize,
}

pub type Ticket = OnceLock<Option<Arc<Region>>>;

impl Region {
    pub(crate) fn weight(&self) -> usize {
        self.code.len + self.blocks.iter().map(|k| k.weight()).sum::<usize>()
    }

    fn place(self: &Arc<Region>, k: &Block) -> Option<Place> {
        let entry = self.entries.iter().position(|e| *e == k.pc)?;
        Some(Place { region: self.clone(), entry })
    }

    fn is_same(&self, r: &Region) -> bool {
        (self.avx, self.feat, self.part) == (r.avx, r.feat, r.part) && self.breaks == r.breaks && self.src == r.src
    }

    fn fits(&self, c: &Cpu) -> bool {
        (self.avx, self.feat) == (c.profile.avx, flavour(c))
            && self.kind == c.regs.kind()
            && self.breaks == c.code.breaks_in(&self.src)
            && c.zones.alike(&self.blocks, c.regs.bits)
            && self.src.iter().all(|(pc, s)| c.holds(*pc, s))
            && c.has_run(self)
            && c.is_recorded(&self.blocks)
    }
}

fn flavour(c: &Cpu) -> u64 {
    c.profile.feat ^ c.code.borders() ^ (c.profile.has_avx512() as u64).rotate_right(2)
}

fn everything(blocks: &[Block]) -> Regset {
    let all = blocks.iter().map(|k| touch(&k.steps, Some(&k.term)));
    let all = all.map(|t| if t.look { Regset::ALL } else { t.reads.with(t.writes) });
    all.fold(Regset::NONE, Regset::with).lasting()
}

fn sources(blocks: &[Block]) -> Vec<(u64, Vec<u8>)> {
    let mut list: Vec<(u64, &[u8])> = blocks.iter().map(|k| (k.at, &k.bytes[..])).collect();
    list.sort_unstable_by_key(|(pc, s)| (*pc, s.len()));
    let mut out: Vec<(u64, Vec<u8>)> = vec![];
    for (pc, s) in list {
        match out.last_mut() {
            Some((from, have)) if pc - *from <= have.len() as u64 => {
                let old = have.len() - (pc - *from) as usize;
                have.extend_from_slice(s.get(old..).unwrap_or(&[]))
            }
            _ => out.push((pc, s.to_vec())),
        }
    }
    out
}

#[derive(Clone, Copy, Debug)]
pub struct Stats {
    pub regions: u64,
    pub insns: u64,
    pub bytes: u64,
    pub nanos: u64,
    pub failed: u64,
}

static STATS: [AtomicU64; 5] = [const { AtomicU64::new(0) }; 5];
pub fn stats() -> Stats {
    let [regions, insns, bytes, nanos, failed] = [0, 1, 2, 3, 4].map(|i| STATS[i].load(Relaxed));
    Stats { regions, insns, bytes, nanos, failed }
}

struct Work {
    ctx: Context,
    fctx: FunctionBuilderContext,
}

#[derive(Default)]
struct Store {
    map: FxMap<u64, Vec<Arc<Region>>>,
    bytes: usize,
}

impl Store {
    fn add(&mut self, r: &Arc<Region>) {
        if self.bytes > KEPT {
            *self = Store::default()
        }
        self.bytes += r.code.len;
        let mut old = vec![];
        for pc in &r.entries {
            let v = self.map.entry(crate::code::key(*pc, r.kind)).or_default();
            old.extend(v.iter().filter(|x| x.quick && !r.quick && x.is_same(r)).cloned());
            v.push(r.clone());
            if v.len() > VERSIONS {
                old.push(v[0].clone())
            }
        }
        old.iter().for_each(|x| self.remove(x))
    }

    fn remove(&mut self, r: &Arc<Region>) {
        let mut there = false;
        for pc in &r.entries {
            let k = crate::code::key(*pc, r.kind);
            let Some(v) = self.map.get_mut(&k) else { continue };
            let n = v.len();
            v.retain(|x| !Arc::ptr_eq(x, r));
            there |= v.len() < n;
            if v.is_empty() {
                self.map.remove(&k);
            }
        }
        if there {
            self.bytes -= r.code.len
        }
    }
}

struct Draft {
    blocks: Vec<Block>,
    src: Vec<(u64, Vec<u8>)>,
    breaks: Vec<u64>,
    avx: bool,
    feat: u64,
    part: bool,
    /// With optimizations, whatever its size.
    best: bool,
}

impl Draft {
    fn new(c: &Cpu, blocks: Vec<Block>, part: bool) -> Draft {
        let src = sources(&blocks);
        let breaks = c.code.breaks_in(&src);
        Draft { blocks, src, breaks, avx: c.profile.avx, feat: flavour(c), part, best: false }
    }

    fn best(r: &Region) -> Draft {
        let blocks = r.blocks.iter().map(|k| k.copy()).collect();
        let (src, breaks) = (r.src.clone(), r.breaks.clone());
        Draft { blocks, src, breaks, avx: r.avx, feat: r.feat, part: r.part, best: true }
    }

    fn is(&self, r: &Region) -> bool {
        (r.avx, r.feat, r.part) == (self.avx, self.feat, self.part)
            && !(r.quick && self.best)
            && r.breaks == self.breaks
            && r.src == self.src
    }
}

struct Job {
    draft: Draft,
    ticket: Arc<Ticket>,
}
// the blocks are copies without the pointers of their machine
unsafe impl Send for Job {}

type Enter = unsafe extern "C" fn(*mut Cpu, *const u8, u64) -> i64;

struct Shared {
    isa: OwnedTargetIsa,
    quick: OwnedTargetIsa,
    enter: Enter,
    _enter: Code,
    store: RwLock<Store>,
    work: Mutex<Work>,
    jobs: Mutex<Option<mpsc::Sender<Job>>>,
    waiting: AtomicUsize,
}

unsafe impl Send for Shared {}
unsafe impl Sync for Shared {}

static SHARED: OnceLock<Result<Shared, String>> = OnceLock::new();

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Work {
    fn new() -> Work {
        Work { ctx: Context::new(), fctx: FunctionBuilderContext::new() }
    }

    fn finish(&mut self, isa: &OwnedTargetIsa) -> Result<Code, String> {
        let c = self.ctx.compile(&**isa, &mut ControlPlane::default()).map_err(|e| format!("{:?}", e.inner))?;
        if !c.buffer.relocs().is_empty() {
            return Err("the code wants a library function".into());
        }
        STATS[2].fetch_add(c.code_buffer().len() as u64, Relaxed);
        Code::new(c.code_buffer())
    }
}

impl Shared {
    fn new() -> Result<Shared, String> {
        let mut f = settings::builder();
        for (k, v) in [
            ("enable_verifier", if cfg!(debug_assertions) { "true" } else { "false" }),
            ("is_pic", "false"),
            ("unwind_info", "false"),
            ("preserve_frame_pointers", "true"),
            // frames can be larger than the guard page below the stack
            ("enable_probestack", "true"),
            ("probestack_strategy", "inline"),
        ] {
            f.set(k, v).map_err(|e| format!("{k}: {e}"))?;
        }
        let mut isa = |level: &str| {
            f.set("opt_level", level).map_err(|e| e.to_string())?;
            let isa = cranelift_native::builder()?.finish(settings::Flags::new(f.clone()));
            isa.map_err(|e| e.to_string())
        };
        let (quick, isa) = (isa("none")?, isa("speed")?);
        let mut w = Work::new();
        build::build_enter(&mut w.ctx.func, &mut w.fctx, &*isa);
        let code = w.finish(&isa)?;
        w.ctx.clear();
        Ok(Shared {
            isa,
            quick,
            enter: unsafe { std::mem::transmute::<*const u8, Enter>(code.at) },
            _enter: code,
            store: Default::default(),
            work: Mutex::new(w),
            jobs: Mutex::new(None),
            waiting: AtomicUsize::new(0),
        })
    }

    fn make(&self, w: &mut Work, d: Draft) -> Option<Arc<Region>> {
        let Draft { blocks, src, breaks, avx, feat, part, best } = d;
        let size = blocks.iter().map(|k| k.n()).sum::<u64>();
        let quick = size > SMALL && !best;
        let t = std::time::Instant::now();
        // the compiler uses floating point, which must not run with the guest's MXCSR
        let fpu = crate::fpu::enter(0x1f80);
        let r = catch_unwind(AssertUnwindSafe(|| {
            let blocks = blocks.into_boxed_slice();
            let isa = if quick { &self.quick } else { &self.isa };
            let plan = Plan::new(&blocks);
            let mut calls = Vec::with_capacity(blocks.iter().map(|k| k.steps.len() + 1).sum());
            build::build(&mut w.ctx.func, &mut w.fctx, &**isa, &blocks, &plan, &mut calls);
            let code = w.finish(isa)?;
            Ok::<_, String>(Region {
                src,
                breaks,
                code,
                entries: blocks.iter().zip(&plan.checked).filter(|(_, c)| **c).map(|(k, _)| k.pc).collect(),
                kind: blocks[0].kind(),
                avx,
                feat,
                part,
                quick,
                worth: size * WORTH,
                touch: everything(&blocks),
                _calls: calls,
                blocks,
            })
        }));
        w.ctx.clear();
        drop(fpu);
        let r = match r {
            Ok(Ok(r)) => r,
            e => {
                STATS[4].fetch_add(1, Relaxed);
                if cfg!(debug_assertions) {
                    panic!("the compiler failed: {:?}", e.map(|r| r.err()).ok())
                }
                *w = Work::new();
                return None;
            }
        };
        STATS[0].fetch_add(1, Relaxed);
        STATS[1].fetch_add(size, Relaxed);
        STATS[3].fetch_add(t.elapsed().as_nanos() as u64, Relaxed);
        let r = Arc::new(r);
        self.store.write().unwrap_or_else(|e| e.into_inner()).add(&r);
        Some(r)
    }

    /// The same region from another machine, or a new one.
    fn obtain(&self, w: &mut Work, d: Draft) -> Option<Arc<Region>> {
        let have = self.find(&d.blocks[0], |r| d.is(r));
        have.map(|p| p.region).or_else(|| self.make(w, d))
    }

    fn find(&self, k: &Block, good: impl Fn(&Region) -> bool) -> Option<Place> {
        let list = self.store.read().unwrap_or_else(|e| e.into_inner()).map.get(&k.key)?.clone();
        list.iter().rev().filter(|r| good(r)).find_map(|r| r.place(k))
    }

    fn submit(&'static self, j: Job) {
        self.waiting.fetch_add(1, Relaxed);
        let mut jobs = lock(&self.jobs);
        let tx = jobs.get_or_insert_with(|| {
            let (tx, rx) = mpsc::channel::<Job>();
            let rx = Arc::new(Mutex::new(rx));
            for _ in 0..workers() {
                let rx = rx.clone();
                std::thread::Builder::new()
                    .name("pretend compiler".into())
                    .spawn(move || {
                        host::step_back();
                        let mut w = Work::new();
                        loop {
                            let Ok(Job { draft, ticket }) = lock(&rx).recv() else { break };
                            self.waiting.fetch_sub(1, Relaxed);
                            if Arc::strong_count(&ticket) > 1 {
                                let _ = ticket.set(self.obtain(&mut w, draft));
                            }
                        }
                    })
                    .expect("no thread for the compiler");
            }
            tx
        });
        let _ = tx.send(j);
    }
}

#[derive(Clone, Copy)]
pub struct Jit(&'static Shared);

impl Jit {
    pub fn new() -> Result<Jit, String> {
        SHARED.get_or_init(Shared::new).as_ref().map(Jit).map_err(|e| e.clone())
    }
}

/// Runs the region of `k`, which must have one, while nothing of the machine is borrowed. Returns
/// `None` if it did nothing.
pub(crate) unsafe fn run_region(c: &mut Cpu, k: &Block) -> Option<Way> {
    let place = k.place()?;
    let r = &*place.region;
    let now = (c.epoch, c.code.turn);
    if k.checked.get() != now {
        if !r.fits(c) {
            // new breakpoints do not mean that the next region is lost soon
            let lost = r.breaks == c.code.breaks_in(&r.src);
            if let Some(p) = k.region.take() {
                c.code.bury(p.region)
            }
            k.lost.set(k.lost.get().saturating_add(lost as u8));
            k.need.set(0);
            return None;
        }
        c.region_is_live(&place.region);
        k.checked.set(now);
        host::look_again();
    }
    let (code, entry) = (r.code.at, place.entry as u64);
    // whether a breakpoint stops the run is decided outside of compiled code
    let known = !r.part && !k.brk && c.zones.key != crate::zones::ALONE;
    c.code.chain(k.pc, r.kind, known.then_some(Chain { pc: k.pc, epoch: c.epoch, code, entry: entry | c.zones.key }));
    let before = c.icount;
    c.code.lane.stop = c.limit.min(before.saturating_add(SLICE));
    let enter = c.code.jit.as_ref()?.0.enter;
    let why = enter(c, code, entry);
    if let Some(a) = &mut c.asks {
        a.place = 0
    }
    c.code.lane.runs += 1;
    c.code.lane.insns += c.icount - before;
    if let Some(p) = c.code.lane.broke.take() {
        resume_unwind(p)
    }
    if r.quick {
        k.spent.set(k.spent.get().saturating_add(c.icount - before));
        if k.spent.get() >= r.worth {
            improve(c, k, place.region.clone())
        }
    }
    if why == GO_ON {
        return (c.icount != before).then_some(Way::Far);
    }
    let call = &*c.code.lane.call;
    let b = &*call.block;
    let way = if why == AT_END {
        c.icount += b.n();
        c.end(b)
    } else {
        c.interrupted(b, call.at)
    };
    c.leaves_trail(b, why == AT_END || matches!(way, Way::Link(_) | Way::Reg));
    Some(match way {
        Way::Out(e) => Way::Out(e),
        _ => Way::Far,
    })
}

/// Replaces a region without optimizations. It runs on until the new one is there.
#[cold]
#[inline(never)]
unsafe fn improve(c: &mut Cpu, k: &Block, old: Arc<Region>) {
    let Some(Jit(shared)) = c.code.jit else { return };
    let ticket = match k.wait.take() {
        Some(t) => t,
        None => {
            let now = c.code.sync || c.code.hot == 0;
            if LIVE.load(Relaxed) > MOST || !now && shared.waiting.load(Relaxed) > 0 {
                return;
            }
            let (draft, ticket) = (Draft::best(&old), Arc::new(Ticket::new()));
            if now {
                let _ = ticket.set(shared.obtain(&mut lock(&shared.work), draft));
            } else {
                shared.submit(Job { draft, ticket: ticket.clone() })
            }
            ticket
        }
    };
    let Some(answer) = ticket.get() else { return k.wait.set(Some(ticket)) };
    k.spent.set(0);
    if let Some(p) = answer.as_ref().and_then(|r| r.place(k)).filter(|p| !p.region.quick) {
        c.code.unchain(k.pc, k.kind());
        c.code.bury(old);
        k.region.set(Some(p));
        k.checked.set((0, 0))
    }
}

#[cold]
#[inline(never)]
pub(crate) unsafe fn warm(c: &mut Cpu, k: &Block) {
    let Some(Jit(shared)) = c.code.jit else { return };
    let hot = c.code.hot;
    let now = c.code.sync || hot == 0;
    let (heat, lost) = (k.heat.get(), k.lost.get());
    let more = if lost == 0 { hot } else { hot.max(1).saturating_mul(1 << lost.min(16)) };
    if let Some(t) = k.wait.take() {
        let Some(answer) = t.get() else {
            k.wait.set(Some(t));
            k.need.set(heat.saturating_add(50));
            return;
        };
        k.region.set(answer.as_ref().and_then(|r| r.place(k)));
        k.checked.set((0, 0));
        k.left.set(0);
        k.need.set(if answer.is_some() { heat.saturating_add(more.saturating_mul(32)) } else { u32::MAX });
        return;
    }
    if let Some(p) = shared.find(k, |r| !r.part && r.fits(c)) {
        k.region.set(Some(p));
        k.checked.set((0, 0));
        return;
    }
    if k.need.get() == 0 && (hot > 0 || lost > 0) {
        k.need.set(if lost == 0 { hot.max(heat) } else { heat.saturating_add(more) });
        return;
    }
    let full = LIVE.load(Relaxed) > MOST;
    if full || !now && shared.waiting.load(Relaxed) > QUEUE {
        k.need.set(heat.saturating_add(hot.max(1000)));
        return;
    }
    let list = collect(c, k as *const Block as *mut Block);
    let draft = Draft::new(c, list.iter().map(|b| (**b).copy()).collect(), false);
    let ticket = Arc::new(Ticket::new());
    for b in list {
        let b = &*b;
        let old = b.wait.take();
        if b.place().is_none() && old.is_none() {
            b.wait.set(Some(ticket.clone()));
            b.need.set(b.heat.get())
        } else {
            b.wait.set(old)
        }
    }
    if now {
        let _ = ticket.set(shared.make(&mut lock(&shared.work), draft));
        warm(c, k)
    } else {
        shared.submit(Job { draft, ticket })
    }
}

pub(crate) unsafe fn left_at(c: &mut Cpu, k: &Block) {
    k.left.set(k.left.get().saturating_add(1));
    if leaves_often(c, k) && k.need.get() != u32::MAX {
        k.need.set(k.need.get().min(k.heat.get()))
    }
}

pub(crate) unsafe fn alone(c: &mut Cpu, k: &Block) {
    let Some(Jit(shared)) = c.code.jit else { return };
    if c.code.hot > 0 {
        return;
    }
    let same = |r: &Region| r.part && r.blocks[0].n() == k.n() && r.fits(c);
    let new = || shared.make(&mut lock(&shared.work), Draft::new(c, vec![k.copy()], true))?.place(k);
    k.region.set(shared.find(k, same).or_else(new))
}

fn leaves_often(c: &Cpu, k: &Block) -> bool {
    k.left.get() > c.code.hot / 16
}

unsafe fn collect(c: &mut Cpu, first: *mut Block) -> Vec<*mut Block> {
    let targets = |b: *mut Block| -> Vec<u64> {
        match (*b).term {
            Term::Jump(t) => vec![t],
            Term::Cond(_, a, b) | Term::IfReg(_, a, b) => vec![a, b],
            Term::Reg(_) => (*b).ways.borrow().clone(),
            Term::Out(..) => vec![],
        }
    };
    let most = if leaves_often(c, &*first) { FEW } else { BLOCKS };
    let size = |b: *mut Block| (&*b).steps.len();
    let zone = c.zone_of(&*first);
    let (mut found, mut edge) = (vec![first], vec![first]);
    let mut ops = size(first);
    let mut front: Vec<*mut Block> = vec![];
    while let Some(b) = edge.pop() {
        for pc in targets(b) {
            // a block that did not run yet has to pass the journal first
            if let Some(n) = if c.fresh.is_some() { c.live(pc) } else { c.known(pc) } {
                if !(*n).brk && c.zone_of(&*n) == zone && !found.contains(&n) && !front.contains(&n) {
                    front.push(n)
                }
            }
        }
        front.sort_by_key(|b| (**b).heat.get());
        while let Some(n) = front.pop() {
            let rare = ((*n).heat.get() as u64) < (*first).heat.get() as u64 / 100;
            let there = (*n).place().is_some_and(|p| p.region.blocks.len() > COPY);
            if !rare && !there && found.len() < most && ops + size(n) <= OPS {
                ops += size(n);
                found.push(n);
                edge.push(n);
                break;
            }
        }
    }
    let mut order = vec![];
    let mut next = Some(first);
    while let Some(b) = next {
        order.push(b);
        found.retain(|f| *f != b);
        let to = targets(b);
        next = found
            .iter()
            .filter(|f| to.contains(&(***f).pc))
            .max_by_key(|f| (***f).heat.get())
            .or(found.first())
            .copied();
    }
    order
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::Exit;
    use crate::mem::{Mem, R, W, X};
    use crate::zones::ALONE;

    fn machine(at: u64, code: &[u8]) -> Box<Cpu> {
        let mut mem = Mem::new();
        mem.map_zero(at, 0x1000, R | W | X);
        let mut c = Cpu::new(mem);
        c.poke(at, code);
        c
    }

    fn compile(c: &mut Cpu) {
        c.code.jit = Some(Jit::new().unwrap());
        (c.code.sync, c.code.hot) = (true, 0)
    }

    fn run(c: &mut Cpu, at: u64, times: u64) -> u64 {
        (c.regs.pc, c.regs.r[0], c.regs.r[1]) = (at, 0, times);
        assert_eq!(c.run(c.icount + 1000), Exit::Syscall);
        c.regs.r[0]
    }

    /// What newer regions do once the store is full.
    fn unstore(r: &Arc<Region>) {
        Jit::new().unwrap().0.store.write().unwrap_or_else(|e| e.into_inner()).remove(r)
    }

    #[test]
    fn a_region_is_kept_while_it_may_run() {
        for (at, debug) in [(0x7b_0000, true), (0x7c_0000, false)] {
            // again: inc rax ; dec ecx ; jz end ; add rax, 2 ; jmp again ; end: syscall
            let code = [0x48, 0xff, 0xc0, 0xff, 0xc9, 0x74, 6, 0x48, 0x83, 0xc0, 2, 0xeb, 0xf3, 0x0f, 0x05];
            let mut c = machine(at, &code);
            assert_eq!(run(&mut c, at, 3), 7);
            compile(&mut c);
            assert_eq!(run(&mut c, at, 3), 7);
            let k = unsafe { &*c.code.blocks[&crate::code::key(at, c.regs.kind())][0] };
            c.code.blocks.values().flatten().for_each(|b| unsafe { (**b).wait.set(None) });
            let region = k.place().unwrap().region.clone();
            assert_eq!(region.entries, [at]);
            let kept = Arc::downgrade(&region);
            unstore(&region);
            drop(region);

            // a write to the code, then a breakpoint in a block that only runs inside of the region
            let page = c.mem.key(at >> 12);
            assert!(c.code_written(page, 0, 1));
            if debug {
                c.code.set_points(vec![at + 7])
            } else {
                c.code.set_breaks([at + 7].into())
            }
            assert!(unsafe { run_region(&mut c, k) }.is_none());
            assert!(k.place().is_none());
            assert!(kept.upgrade().is_some(), "freed too early");
            c.code.sweep();
            assert!(kept.upgrade().is_none(), "never freed")
        }
    }

    #[test]
    fn code_that_was_compiled_before_is_recorded_as_a_whole() {
        const AT: u64 = 0x73_0000;
        // again: inc rax ; dec ecx ; jz end ; add rax, 2 ; jmp again ; end: syscall
        let code = [0x48, 0xff, 0xc0, 0xff, 0xc9, 0x74, 6, 0x48, 0x83, 0xc0, 2, 0xeb, 0xf3, 0x0f, 0x05];
        let mut c = machine(AT, &code);
        run(&mut c, AT, 3);
        compile(&mut c);
        run(&mut c, AT, 3);
        let mut ran = |times: u64| {
            c.note_code();
            assert_eq!(run(&mut c, AT, times), 3 * times - 2);
            let mut all = c.ran.take().unwrap();
            all.sort_unstable();
            all.dedup();
            all
        };
        assert_eq!(ran(3), [(AT, 7), (AT + 7, 6), (AT + 13, 2)]);
        // what is compiled with it but does not run is left out
        assert_eq!(ran(1), [(AT, 7), (AT + 13, 2)])
    }

    #[test]
    fn a_round_with_a_breakpoint_is_one_run_of_compiled_code() {
        const AT: u64 = 0x76_0000;
        // again: inc rax ; dec ecx ; jz end ; here: add rax, 2 ; jmp again ; end: syscall
        let code = [0x48, 0xff, 0xc0, 0xff, 0xc9, 0x74, 6, 0x48, 0x83, 0xc0, 2, 0xeb, 0xf3, 0x0f, 0x05];
        let mut c = machine(AT, &code);
        compile(&mut c);
        c.code.set_breaks([AT + 7].into());
        (c.regs.pc, c.regs.r[1]) = (AT, 40);
        for n in 1..40 {
            assert_eq!((c.run(1000), c.regs.pc, c.regs.r[0]), (Exit::Break, AT + 7, 3 * n - 2));
            assert_eq!((c.code.lane.runs, c.code.lane.insns), (n, c.icount), "round {n}")
        }
        assert_eq!((c.run(1000), c.regs.r[0]), (Exit::Syscall, 40 + 2 * 39))
    }

    #[test]
    fn compiled_code_stops_at_the_same_breakpoints() {
        // again: inc rax ; dec ecx ; jz end ; add rax, 2 ; jmp rdx ; add rax, 5 ; jmp again ; end: syscall
        let code = [
            0x48, 0xff, 0xc0, 0xff, 0xc9, 0x74, 0x0c, 0x48, 0x83, 0xc0, 2, 0xff, 0xe2, 0x48, 0x83, 0xc0, 5, 0xeb, 0xed,
            0x0f, 0x05,
        ];
        // the start of each block, both sides of the jump to a register, the middle of an instruction
        let sets: [&[u64]; 8] = [&[], &[0], &[7], &[13], &[0, 13], &[8], &[3], &[]];
        let stops = |at: u64, hot: Option<u32>| {
            let mut c = machine(at, &code);
            if let Some(n) = hot {
                compile(&mut c);
                c.code.hot = n
            }
            (c.regs.pc, c.regs.r[1], c.regs.r[2]) = (at, 400, at + 13);
            let mut all = vec![];
            for n in 0.. {
                if n % 5 == 0 {
                    c.code.set_breaks(sets[n / 5 % 8].iter().map(|a| at + a).collect())
                }
                let e = c.run(c.icount + 47);
                all.push((e, c.regs.pc - at, c.icount, c.regs.r[0]));
                if e == Exit::Syscall {
                    break;
                }
            }
            assert!(hot.is_none() || c.code.lane.insns * 3 > c.icount, "{} of {}", c.code.lane.insns, c.icount);
            all
        };
        let want = stops(0x77_0000, None);
        assert!(want.iter().filter(|s| s.0 == Exit::Break).count() > 60);
        // at places of their own, because machines share compiled code
        for (at, hot) in [(0x75_0000, 0), (0x74_0000, 2)] {
            assert_eq!(stops(at, Some(hot)), want, "{hot}")
        }
    }

    #[test]
    fn a_large_region_is_optimized_once_it_runs_often() {
        const AT: u64 = 0x78_0000;
        // again: 400 times inc rax ; dec ecx ; jnz again ; syscall
        let mut code = [0x48, 0xff, 0xc0].repeat(400);
        code.extend([0xff, 0xc9, 0x0f, 0x85]);
        code.extend((-1208i32).to_le_bytes());
        code.extend([0x0f, 0x05]);
        let mut c = machine(AT, &code);
        compile(&mut c);
        c.code.hot = 2;
        let run = |c: &mut Cpu, times: u64| {
            (c.regs.pc, c.regs.r[0], c.regs.r[1]) = (AT, 0, times);
            assert_eq!(c.run(u64::MAX), Exit::Syscall);
            assert_eq!(c.regs.r[0], 400 * times)
        };
        run(&mut c, 10);
        let k = unsafe { &*c.code.blocks[&crate::code::key(AT, c.regs.kind())][0] };
        let old = k.place().unwrap().region.clone();
        assert!(old.quick && old.worth > 400 * WORTH);
        run(&mut c, 10);
        assert!(Arc::ptr_eq(&k.place().unwrap().region, &old), "too early");

        k.spent.set(old.worth);
        run(&mut c, 10);
        let new = k.place().unwrap().region.clone();
        assert!(!new.quick && new.is_same(&old));
        let runs = c.code.lane.runs;
        run(&mut c, 10);
        assert!(c.code.lane.runs > runs && Arc::ptr_eq(&k.place().unwrap().region, &new));
        // another machine only finds the better one
        let list = new.entries.iter().filter_map(|pc| {
            let s = Jit::new().unwrap().0.store.read().unwrap_or_else(|e| e.into_inner());
            s.map.get(&crate::code::key(*pc, new.kind)).cloned()
        });
        assert!(!list.flatten().any(|r| Arc::ptr_eq(&r, &old)))
    }

    #[test]
    fn the_store_counts_what_it_holds() {
        const AT: u64 = 0x79_0000;
        // again: add eax, n ; dec ecx ; jnz again ; syscall
        for n in 0..3 * VERSIONS as u64 {
            let mut c = machine(AT, &[0x83, 0xc0, n as u8, 0xff, 0xc9, 0x75, 0xf9, 0x0f, 0x05]);
            compile(&mut c);
            assert_eq!(run(&mut c, AT, 9), 9 * n)
        }
        let s = Jit::new().unwrap().0.store.read().unwrap_or_else(|e| e.into_inner());
        assert_eq!(s.map[&crate::code::key(AT, 0)].len(), VERSIONS);
        let all: std::collections::HashMap<_, _> =
            s.map.values().flatten().map(|r| (Arc::as_ptr(r) as usize, r.code.len)).collect();
        assert_eq!(s.bytes, all.values().sum::<usize>())
    }

    #[test]
    fn a_chain_ends_with_its_epoch() {
        const AT: u64 = 0x7d_0000;
        const NEXT: u64 = AT + 0x100;
        let mut c = machine(AT, &[0x48, 0xff, 0xc0, 0xe9, 0xf8, 0, 0, 0]);
        c.poke(NEXT, &[0x48, 0x83, 0xc0, 10, 0x0f, 0x05]);
        compile(&mut c);
        assert_eq!(run(&mut c, AT, 0), 11);
        let runs = c.code.lane.runs;
        assert_eq!(run(&mut c, AT, 0), 11);
        assert_eq!(c.code.lane.runs, runs + 1, "the first region did not continue in the second one");
        let old = c.epoch;
        c.flush();
        c.poke(NEXT + 3, &[20]);
        (c.epoch, c.zones.key) = (old | ALONE, ALONE);
        assert_eq!(run(&mut c, AT, 0), 21)
    }

    #[test]
    fn upper_halves_are_only_created_when_they_are_used() {
        const AT: u64 = 0x7e_0000;
        // vpaddd xmm1{k1}, xmm2, xmm3 ; syscall
        let mut c = machine(AT, &[0x62, 0xf1, 0x6d, 0x09, 0xfe, 0xcb, 0x0f, 0x05]);
        (c.profile.avx, c.profile.avx512) = (true, true);
        compile(&mut c);
        run(&mut c, AT, 0);
        assert!(c.code.lane.runs > 0);
        assert!(c.regs.high.all().is_none())
    }
}
