//! The Windows kernel for drivers. The real `ntoskrnl.exe` runs mostly unmodified; functions that
//! touch system state stop at a door ([`pretend_core::code::Doors`]) and are answered by a rule in
//! this module, and reading a variable or field that was never set stops the run with its name
//! ([`space`]).

use crate::event::{Sure, What};
use crate::machine::{Crash, Machine, Reply, Unknown, Wait};
use crate::windows::*;
use pretend_core::code::Doors;
use pretend_core::cpu::{reg::*, Regs};
use pretend_core::mem::Why;
use pretend_core::outside::Wish;
use pretend_core::x86sys::at as sys;
use pretend_keep::Keep;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, OnceLock};

pub mod boot;
pub mod cm;
pub mod etw;
pub mod ex;
pub mod fs;
pub mod handles;
pub mod io;
pub mod ke;
pub mod load;
pub mod misc;
pub mod mm;
pub mod news;
pub mod ob;
pub mod outside;
pub mod pci;
pub mod pdb;
pub mod played;
pub mod pnp;
pub mod ps;
pub mod run;
pub mod se;
pub mod show;
pub mod silo;
pub mod space;
pub mod state;
pub mod tm;
pub mod trap;
pub mod wfp;

use space::*;

pub const SYSTEM: u32 = 4;
pub const PASSIVE: u64 = 0;
pub const APC: u64 = 1;
pub const DISPATCH: u64 = 2;

pub type Ans = Result<u64, Out>;
/// A kernel function. It gets its arguments or, in a later step, what the previous step kept,
/// followed by the result of the driver's routine.
pub type Act = fn(&mut Windows, &mut Machine, &[u64]) -> Ans;

/// Only a function that `kernel_step!` has put into the list of steps can be loaded again.
#[derive(Clone, Copy)]
pub struct Work(pub Act);
impl pretend_keep::State for Work {
    fn put(&self, o: &mut pretend_keep::Out) {
        crate::step::put(o, |k| matches!(k, crate::step::Known::Kernel(f) if std::ptr::fn_addr_eq(**f, self.0)))
    }

    fn get(i: &mut pretend_keep::In) -> Result<Self, pretend_keep::Bad> {
        match crate::step::get(i)? {
            crate::step::Known::Kernel(f) => Ok(Work(*f)),
            crate::step::Known::Window(_) => Err(pretend_keep::Bad),
        }
    }
}

pub const ARGS: usize = 16;

/// Rules by function name, with `fltmgr!Name` for libraries other than the kernel.
pub type Rows = &'static [(&'static str, Act)];
fn rows() -> &'static BTreeMap<&'static str, Act> {
    static R: OnceLock<BTreeMap<&'static str, Act>> = OnceLock::new();
    R.get_or_init(|| {
        let all: &[Rows] = &[
            ke::ROWS,
            ex::ROWS,
            mm::ROWS,
            ps::ROWS,
            ob::ROWS,
            io::ROWS,
            se::ROWS,
            cm::ROWS,
            misc::ROWS,
            etw::ROWS,
            trap::ROWS,
            load::ROWS,
            pnp::ROWS,
            silo::ROWS,
            fs::ROWS,
            played::ROWS,
            wfp::ROWS,
            pci::ROWS,
            tm::ROWS,
            handles::ROWS,
        ];
        let mut out = BTreeMap::new();
        for (n, f) in all.iter().flat_map(|r| r.iter()) {
            assert!(out.insert(*n, *f).is_none(), "{n} has two rules")
        }
        for n in [
            "IoGetAttachedDeviceReferenceWithTag",
            "IoGetLowerDeviceObjectWithTag",
            "IoGetDeviceAttachmentBaseRefWithTag",
            "PsReferencePrimaryTokenWithTag",
        ] {
            let f = out[n.trim_end_matches("WithTag")];
            out.insert(n, f);
        }
        out
    })
}

#[derive(Clone, Debug, Keep)]
pub struct Asked {
    pub name: crate::event::Text,
    pub raw: [u64; 6],
    pub args: Box<str>,
    pub from: u64,
    pub irql: u8,
    pub sure: Sure,
}

/// A call from the kernel into a driver. `then` continues when it returns.
#[derive(Clone, Keep)]
pub struct Frame {
    regs: Arc<Regs>,
    back: u64,
    sp: u64,
    then: Work,
    data: Arc<[u64]>,
    asked: Option<Arc<Asked>>,
    pub what: Arc<str>,
    func: u64,
    args: [u64; 4],
    between: bool,
}

#[derive(Clone, Keep)]
pub struct Later {
    ready: Work,
    then: Work,
    data: Arc<[u64]>,
    asked: Option<Arc<Asked>>,
}

#[derive(Clone, Default, Keep)]
pub struct Side {
    pub ethread: u64,
    pub stack: (u64, u64),
    pub frames: Vec<Frame>,
    pub later: Option<Arc<Later>>,
    pub apcs: VecDeque<u64>,
    /// An alertable wait has ended for a user APC whose kernel routine still has to run.
    pub woken: bool,
    pub idle: bool,
    pub attached: Vec<(u32, u64)>,
}

#[derive(Clone, Default, Keep)]
pub struct Core {
    pub pcr: u64,
    pub prcb: u64,
    pub regs: Option<Arc<Regs>>,
    pub on: u32,
    pub dpcs: VecDeque<u64>,
    pub stack: u64,
    pub in_dpc: bool,
    pub idle: u32,
}

#[derive(Clone, Keep)]
pub struct Job {
    pub act: Work,
    pub text: Arc<str>,
    pub data: Arc<[u64]>,
}

/// A return address that drivers see: behind a call in the real kernel, with the stack frame of its
/// function.
#[derive(Clone, Debug, Default, Keep)]
pub struct Site {
    pub back: u64,
    pub room: u64,
    pub saves: Arc<[(u8, u16)]>,
    pub frame: Option<(u8, u16)>,
    pub cookie: Option<u32>,
}

#[derive(Clone, Default, Keep)]
pub struct Kernel {
    pub layout: Arc<Layout>,
    pub nt: pdb::Known,
    pub images: Arc<Vec<Image>>,
    pub doors: Arc<Doors>,
    pub rules: Arc<BTreeMap<u64, Box<str>>>,
    pub sites: Arc<BTreeMap<Box<str>, Site>>,
    backs: Arc<BTreeSet<u64>>,
    pub veils: Arc<BTreeMap<u64, Veil>>,
    pub pool: Arc<Pool>,
    pub cores: Vec<Core>,
    pub sides: BTreeMap<u32, Side>,
    pub procs: Arc<BTreeMap<u32, u64>>,
    pub things: Arc<BTreeMap<u64, ob::Thing>>,
    pub shown: Arc<BTreeMap<u32, u64>>,
    pub types: Arc<ob::Types>,
    pub frames: Arc<BTreeMap<(u32, u64), u64>>,
    pub owners: Arc<BTreeMap<u64, (u32, u64)>>,
    /// Physical pages of page tables, by process (0 for the system half) and address in the
    /// self-map.
    pub tables: Arc<BTreeMap<(u32, u64), u64>>,
    pub table_owners: Arc<BTreeMap<u64, (u32, u64)>>,
    pub jobs: VecDeque<Job>,
    pub worker: u32,
    pub drivers: Arc<Vec<load::Driver>>,
    pub io: io::State,
    pub ob: BTreeMap<u64, u32>,
    pub ke: ke::State,
    pub ps: ps::State,
    pub ex: ex::State,
    pub misc: misc::State,
    pub pnp: pnp::State,
    pub fs: fs::State,
    pub played: played::State,
    pub wfp: wfp::State,
    pub busy: (u64, u32),
    pub silo: silo::State,
    pub etw: etw::State,
    pub pci: pci::State,
    pub client: outside::Client,
    pub light: BTreeSet<u32>,
    pub hooks: Arc<Vec<cm::Hook>>,
    pub told: Arc<BTreeSet<Arc<str>>>,
    pub broke: Option<Arc<trap::Breakdown>>,
    pub last: Option<(u32, u64, Arc<str>)>,
}

pub fn hex(v: u64) -> String {
    format!("{v:#x}")
}

pub fn is_alone(m: &Machine) -> bool {
    let crate::machine::Os::Windows(w) = &m.sys.os else { return false };
    w.ke.as_ref().is_some_and(|k| w.first == SYSTEM || m.pid() == SYSTEM || k.light.contains(&m.pid()))
}

impl Windows {
    pub fn k(&mut self) -> &mut Kernel {
        Arc::make_mut(self.ke.as_mut().expect("a kernel"))
    }

    pub fn ke(&self) -> &Kernel {
        self.ke.as_ref().expect("a kernel")
    }

    pub fn side(&mut self, m: &Machine) -> &mut Side {
        let tid = m.tid();
        self.k().sides.entry(tid).or_default()
    }

    pub fn irql(m: &Machine) -> u64 {
        m.cpu.regs.sys[sys::CR8]
    }

    pub fn at_door(&mut self, m: &mut Machine) -> Reply {
        let (pc, sp) = (m.cpu.regs.pc, m.cpu.regs.r[RSP as usize]);
        let tid = m.tid();
        if self.ke().backs.contains(&pc) {
            let top = self.ke().sides.get(&tid).and_then(|s| s.frames.last());
            if top.is_some_and(|f| f.back == pc && f.sp == sp) {
                return self.comes_back(m);
            }
            m.cpu.through = pc;
            return Reply::Done;
        }
        let Some(name) = self.ke().rules.get(&pc).cloned() else {
            if let Some(i) = self.ke().images.iter().position(|i| !i.connected && pc >= i.base && pc < i.base + i.size)
            {
                return self.starts_now(m, i);
            }
            m.cpu.through = pc;
            return Reply::Done;
        };
        let mut a = [0; ARGS];
        a[..4].copy_from_slice(&[
            m.cpu.regs.r[RCX as usize],
            m.cpu.regs.r[RDX as usize],
            m.cpu.regs.r[8],
            m.cpu.regs.r[9],
        ]);
        for (i, x) in a.iter_mut().enumerate().skip(4) {
            *x = peek_n(m, sp + 8 + i as u64 * 8, 8)
        }
        let old = m.cpu.regs.clone();
        let back = peek_n(m, sp, 8);
        m.cpu.icount += 1;
        m.cpu.regs.pc = back;
        m.cpu.regs.r[RSP as usize] = sp.wrapping_add(8);
        let plain = name.rsplit('!').next().unwrap();
        let asked = Asked {
            name: plain.to_string().into(),
            raw: a[..6].try_into().unwrap(),
            args: show::args(self, m, plain, &a).into(),
            from: back,
            irql: Self::irql(m) as u8,
            sure: Sure::Exact,
        };
        let out = match m.sys.answer.take() {
            Some(x) => {
                x.writes.iter().for_each(|(at, b)| _ = m.cpu.poke(*at, b));
                let asked = Asked { sure: if x.guessed { Sure::Guessed } else { Sure::Yours }, ..asked };
                return self.conclude(m, Err(Out::Raw(x.ret)), Some(Arc::new(asked)));
            }
            None => match rows().get(&*name) {
                Some(f) => f(self, m, &a),
                None => self.system_call(m, plain, &a),
            },
        };
        let go_on = |m: &mut Machine| {
            m.cpu.regs = old;
            m.cpu.icount -= 1
        };
        match out {
            Err(Out::Real) => {
                go_on(m);
                m.cpu.through = pc;
                Reply::Done
            }
            Err(Out::Unknown(note)) => {
                if m.sys.guess {
                    m.note(format!("{plain}: {note}"), Sure::Guessed);
                    let asked = Asked { sure: Sure::Guessed, ..asked };
                    return self.conclude(m, Err(Out::St(st::NOT_IMPLEMENTED)), Some(Arc::new(asked)));
                }
                go_on(m);
                Reply::Unknown(Box::new(self.unknown_call(m, plain, &a, note)))
            }
            out => self.conclude(m, out, Some(Arc::new(asked))),
        }
    }

    fn unknown_call(&self, m: &mut Machine, name: &str, a: &[u64], note: String) -> Unknown {
        Unknown { kind: "kernel function", name: name.into(), nr: 0, args: show::list(self, m, name, a), note }
    }

    pub fn asked_at_door(&self, m: &mut Machine) -> Option<Unknown> {
        let (pc, sp) = (m.cpu.regs.pc, m.cpu.regs.r[RSP as usize]);
        let name = self.ke().rules.get(&pc)?;
        let mut a = [m.cpu.regs.r[RCX as usize], m.cpu.regs.r[RDX as usize], m.cpu.regs.r[8], m.cpu.regs.r[9]].to_vec();
        a.extend((4..ARGS as u64).map(|i| peek_n(m, sp + 8 + i * 8, 8)));
        Some(self.unknown_call(m, name.rsplit('!').next().unwrap(), &a, "answered by a rule".into()))
    }

    pub fn system_call(&mut self, m: &mut Machine, name: &str, a: &[u64]) -> Ans {
        let nt = format!("Nt{}", &name[2..]);
        let Some((nr, _)) = self.numbers.by(&nt) else {
            return unknown(format!("this Windows version has no system call {nt}"));
        };
        let mut all: A = [0; MAX_ARGS];
        all[..ARGS].copy_from_slice(&a[..ARGS]);
        match self.kernel_before(m, nr, &nt, &all) {
            Some(r) => r.map(|s| s as u64),
            None => self.call_by_number(m, nr, &all),
        }
    }

    pub fn call_by_number(&mut self, m: &mut Machine, nr: u32, all: &A) -> Ans {
        let numbers = self.numbers.clone();
        let Some(f) = numbers.row(nr).and_then(|r| r.call) else {
            return unknown("this system call is not implemented");
        };
        self.again = None;
        self.current = (nr, *all);
        match f(self, m, all) {
            Ok(s) => Ok(s as u64),
            Err(Out::Fault(_)) => Ok(st::ACCESS_VIOLATION as u64),
            Err(Out::Wait(mut x)) => {
                x.what = std::iter::once(nr as u64).chain(all.iter().copied()).collect();
                Err(Out::Wait(x))
            }
            Err(e) => Err(e),
        }
    }

    pub fn conclude(&mut self, m: &mut Machine, out: Ans, asked: Option<Arc<Asked>>) -> Reply {
        let mut out = out;
        while matches!(out, Ok(_) | Err(Out::St(_))) && m.sys.ended.is_none() && self.ends_early(m) {
            if let Err(Out::St(s)) = out {
                m.note(
                    format!("a system operation for drivers ended with {}", crate::windows::show::status(s as u64)),
                    Sure::Exact,
                )
            }
            out = self.job_done(m)
        }
        let v = match out {
            Ok(v) | Err(Out::Raw(v)) => v,
            Err(Out::St(s)) => s as u64,
            Err(Out::Open) => {
                if let Some(f) = self.side(m).frames.last_mut() {
                    f.asked = asked
                }
                return Reply::Done;
            }
            Err(Out::Wait(x)) => {
                if let Some(l) = &mut self.side(m).later {
                    Arc::make_mut(l).asked = asked
                }
                return Reply::Wait(x);
            }
            Err(Out::Set | Out::Real) => {
                if let Some(a) = asked {
                    self.log_call(m, &a, 0)
                }
                return Reply::Done;
            }
            Err(Out::Fault(f)) => {
                self.kernel_fault(m, f);
                return Reply::Done;
            }
            Err(Out::Unknown(note)) => {
                let name = asked.as_ref().map_or("a deferred system operation".into(), |a| a.name.to_string());
                return Reply::Unknown(Box::new(Unknown { kind: "kernel function", name, nr: 0, args: vec![], note }));
            }
        };
        if m.sys.ended.is_some() {
            return Reply::Done;
        }
        m.cpu.regs.r[RAX as usize] = v;
        if let Some(a) = asked {
            self.log_call(m, &a, v)
        }
        self.after_kernel_call(m);
        Reply::Done
    }

    fn log_call(&mut self, m: &mut Machine, a: &Asked, ret: u64) {
        if self.ke().misc.starting {
            return;
        }
        let text = show::result(self, m, &a.name, ret, a.irql);
        let e =
            What::Call { name: a.name.clone(), raw: a.raw, args: a.args.clone(), ret, text: text.into(), sure: a.sure };
        let pc = std::mem::replace(&mut m.cpu.regs.pc, a.from);
        m.event(e);
        m.cpu.regs.pc = pc
    }

    pub fn say_once(&mut self, m: &mut Machine, what: String, sure: Sure) {
        if self.ke().misc.starting {
            return;
        }
        if !self.ke().told.contains(&*what) {
            Arc::make_mut(&mut self.k().told).insert(what.as_str().into());
            m.note(what, sure)
        }
    }

    pub fn kernel_wish(&mut self, m: &mut Machine, w: Wish) -> Option<Unknown> {
        if m.sys.answer.is_none() && !m.own.is_empty() {
            if let Some(u) = own_question(m, &w).filter(|_| !std::mem::take(&mut m.skip_own)) {
                m.sys.gave.clear();
                m.sys.held = (false, 0);
                return Some(u);
            }
        }
        let answer = m.sys.answer.take();
        let given = answer.as_ref().map(|a| (a.ret, if a.guessed { Sure::Guessed } else { Sure::Yours }));
        let guess = m.sys.guess && given.is_none();
        match w {
            Wish::Read { at, len } => {
                if (PTES..PTES + (1 << 39)).contains(&at) {
                    let v = self.pte(m, at & !7);
                    m.sys.gave.push(v >> ((at & 7) * 8));
                    return None;
                }
                let entries = self.page_entries(at, len);
                if let Some((from, v)) = self.veil_of(at) {
                    let (a, b) = ((at - from) as u32, (at - from) as u32 + len as u32);
                    if let Some(gap) = self.first_gap(v, a, b.min(v.len)) {
                        let name = self.field_name(from + gap as u64);
                        let now = peek_n(m, at, len as usize);
                        match given.or(guess.then_some((now, Sure::Guessed))) {
                            Some((x, sure)) => {
                                self.put(m, at, &x.to_le_bytes()[..len as usize]);
                                self.read_event(m, &name, at, len, x, sure)
                            }
                            None => match self.quiet(m, from, gap, now, len) {
                                true => {}
                                false => return Some(self.unknown_field(m, name, at, len, now)),
                            },
                        }
                    }
                }
                let v = peek_n(m, at, len as usize);
                let v = if entries.is_empty() { v } else { self.over_entries(m, &entries, at, len, v) };
                m.sys.gave.push(v);
            }
            Wish::Write { at, len, value } => {
                if (PTES..PTES + (1 << 39)).contains(&at) {
                    if let Err(note) = self.set_pte(m, at, len, value) {
                        let args = vec![show::num("address", at), show::num("value", value)];
                        if given.is_none() && !guess {
                            return Some(Unknown {
                                kind: "kernel memory",
                                name: format!("the page table entry at {at:#x}"),
                                nr: at,
                                args,
                                note,
                            });
                        }
                    }
                } else {
                    for (entry, n) in self.page_entries(at, len) {
                        self.owns_entry(m, entry, n)
                    }
                    self.put(m, at, &value.to_le_bytes()[..len as usize])
                }
                m.sys.gave.push(0);
            }
            Wish::Msr { nr, write } => {
                let known = pretend_core::x86sys::msr_known(&m.cpu, nr);
                let v = match (write, given) {
                    (None, None) if known => pretend_core::x86sys::msr(&m.cpu, nr),
                    (None, None) => match misc::msr(m, nr) {
                        Some(Ok(v)) => v,
                        Some(Err(())) => {
                            self.refuse(m);
                            return None;
                        }
                        None if guess => 0,
                        None => {
                            return Some(Unknown {
                                kind: "register",
                                name: format!("msr {nr:#x}"),
                                nr: nr as u64,
                                args: vec![show::num("register", nr as u64)],
                                note: "a model-specific register without a known value".into(),
                            })
                        }
                    },
                    (_, Some((v, _))) => v,
                    (Some(_), None)
                        if !known && (misc::is_read_only(m, nr) || matches!(misc::msr(m, nr), Some(Err(())))) =>
                    {
                        self.refuse(m);
                        return None;
                    }
                    (Some(v), None) => {
                        if !known {
                            m.note(format!("the driver writes {v:#x} to model-specific register {nr:#x}"), Sure::Exact);
                        }
                        pretend_core::x86sys::set_msr(&mut m.cpu, nr, v);
                        0
                    }
                };
                let text = write.map_or(format!("{v:#x}"), |_| String::new());
                let name = if write.is_some() { "wrmsr" } else { "rdmsr" };
                let args = write.map_or(format!("register={nr:#x}"), |v| format!("register={nr:#x}, value={v:#x}"));
                self.instruction_event(
                    m,
                    name,
                    args,
                    [nr as u64, write.unwrap_or(0)],
                    v,
                    text,
                    given.map_or(Sure::Exact, |g| g.1),
                );
                m.sys.gave.push(v)
            }
            Wish::Space { table } => {
                if let Err(note) = self.set_space(m, table) {
                    if given.is_none() && !guess {
                        return Some(Unknown {
                            kind: "register",
                            name: "cr3".into(),
                            nr: table,
                            args: vec![show::num("value", table)],
                            note,
                        });
                    }
                }
                m.sys.gave.push(0)
            }
            Wish::In { port, len } => {
                let v = match given {
                    Some((v, _)) => v,
                    None => match misc::port_read(self, m, port, len) {
                        Some(v) => v,
                        None if guess => 0,
                        None => {
                            return Some(Unknown {
                                kind: "device",
                                name: format!("in {port:#x}"),
                                nr: port as u64,
                                args: vec![show::num("port", port as u64), show::num("size", len as u64)],
                                note: "no device is emulated behind this port".into(),
                            })
                        }
                    },
                };
                self.instruction_event(
                    m,
                    "in",
                    format!("port={port:#x}, size={len}"),
                    [port as u64, len as u64],
                    v,
                    format!("{v:#x}"),
                    given.map_or(Sure::Exact, |g| g.1),
                );
                m.sys.gave.push(v)
            }
            Wish::Out { port, len, value } => {
                if given.is_none() && !misc::port_write(self, m, port, len, value) && !guess {
                    let args = vec![
                        show::num("port", port as u64),
                        show::num("size", len as u64),
                        show::num("value", value as u64),
                    ];
                    return Some(Unknown {
                        kind: "device",
                        name: format!("out {port:#x}"),
                        nr: port as u64,
                        args,
                        note: "no device is emulated behind this port".into(),
                    });
                }
                self.instruction_event(
                    m,
                    "out",
                    format!("port={port:#x}, size={len}, value={value:#x}"),
                    [port as u64, value as u64],
                    0,
                    String::new(),
                    given.map_or(Sure::Exact, |g| g.1),
                );
                m.sys.gave.push(0)
            }
            Wish::Page { .. } | Wish::Tell { .. } | Wish::Look => m.sys.gave.push(0),
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn instruction_event(
        &mut self,
        m: &mut Machine,
        name: &'static str,
        args: String,
        raw: [u64; 2],
        ret: u64,
        text: String,
        sure: Sure,
    ) {
        m.event(What::Call {
            name: name.into(),
            raw: [raw[0], raw[1], 0, 0, 0, 0],
            args: args.into(),
            ret,
            text: text.into(),
            sure,
        })
    }

    fn read_event(&mut self, m: &mut Machine, name: &str, at: u64, len: u8, v: u64, sure: Sure) {
        self.instruction_event(
            m,
            "read of kernel memory",
            format!("{name} at {at:#x}, {len} bytes"),
            [at, len as u64],
            v,
            format!("{v:#x}"),
            sure,
        )
    }

    fn page_entries(&self, at: u64, len: u8) -> Vec<(u64, u32)> {
        let from = self.ke().layout.pfn;
        let Some((a, z)) =
            at.checked_sub(from).filter(|a| *a < 1 << 32).map(|a| (a as u32, (a + len.max(1) as u64 - 1) as u32))
        else {
            return vec![];
        };
        let size = |w: &Self| w.ke().nt.facts.as_ref()?.size("_MMPFN");
        let Some(size) = size(self) else { return vec![] };
        (a / size..=z / size).map(|n| (from + n as u64 * size as u64, n)).collect()
    }

    fn first_gap(&self, v: &space::Veil, mut from: u32, to: u32) -> Option<u32> {
        while let Some(gap) = v.set.gap(from, to) {
            let told = self
                .in_list(&v.of, gap)
                .filter(|e| self.is_told(e.0))
                .and_then(|e| mm::TOLD.iter().find(|t| (t.0..t.1).contains(&e.1)).map(|t| t.1 - e.1));
            from = match told {
                Some(n) if gap + n < to => gap + n,
                Some(_) => return None,
                None => return Some(gap),
            }
        }
        None
    }

    fn in_list(&self, of: &str, gap: u32) -> Option<(u32, u32)> {
        let size = self.ke().nt.facts.as_ref()?.size(of).filter(|_| of == "_MMPFN")?;
        Some((gap / size, gap % size))
    }

    pub fn field_name(&self, at: u64) -> String {
        match self.veil_of(at) {
            Some((from, v)) if !v.of.is_empty() => {
                let gap = (at - from) as u32;
                if let Some((n, gap)) = self.in_list(&v.of, gap) {
                    return format!(
                        "{}[{n:#x}].{}",
                        v.of,
                        self.ke().nt.facts.as_ref().map_or(String::new(), |f| f.place(&v.of, gap))
                    );
                }
                let field = self.ke().nt.facts.as_ref().map_or(String::new(), |f| f.place(&v.of, gap));
                let whose = if v.whose.is_empty() { String::new() } else { format!(" {}", v.whose) };
                format!("{}.{field}{whose}", v.of)
            }
            _ => {
                let i = self.image_at(at);
                let f = self
                    .ke()
                    .nt
                    .facts
                    .as_ref()
                    .zip(i)
                    .filter(|x| x.1.base == self.ke().layout.nt)
                    .and_then(|(f, i)| f.near((at - i.base) as u32).map(|n| (f, n)));
                if let Some((f, (name, behind))) = f {
                    if let Some((_, of)) = boot::SHAPES.iter().find(|s| s.0 == name) {
                        return format!("nt!{name}.{}", f.place(of, behind));
                    }
                }
                self.place_name(at)
            }
        }
    }

    fn unknown_field(&self, m: &Machine, name: String, at: u64, len: u8, now: u64) -> Unknown {
        let who = self.place_name(m.cpu.regs.pc);
        Unknown {
            kind: "kernel memory",
            name,
            nr: at,
            args: vec![show::num("address", at), show::num("size", len as u64)],
            note: format!("{who} reads it, but it has no value yet. The file contains {now:#x}. --answer sets the value permanently"),
        }
    }

    /// Answers some reads of data that was never set, with a note. A value other than 0 in the
    /// kernel's file is also its value after boot.
    fn quiet(&mut self, m: &mut Machine, from: u64, gap: u32, now: u64, len: u8) -> bool {
        let at = from + gap as u64;
        let of = self.veil_of(at).map(|v| v.1.of.clone()).unwrap_or_default();
        if &*of == "_EPROCESS" && self.asks_for_handles(m, from, gap) {
            return true;
        }
        let f = self.ke().nt.facts.clone();
        let (name, zero) = if of.is_empty() {
            let Some((n, behind)) = f
                .as_ref()
                .zip(self.image_at(at))
                .and_then(|(f, i)| f.near((at - i.base) as u32))
                .map(|(n, d)| (n.to_string(), d))
            else {
                return false;
            };
            let field = boot::SHAPES
                .iter()
                .find(|s| s.0 == n)
                .zip(f.as_ref())
                .and_then(|(s, f)| boot::quiet_field(s.1, &f.place(s.1, behind)));
            // an unnamed small field in a table that the file fills: the rest of the same eight
            // bytes is set. Whole pointers do not count, because the kernel fills them during boot
            if behind > 0x40 && len < 8 && now == 0 && peek_n(m, at & !7, 8) != 0 {
                self.say_once(
                    m,
                    format!("a kernel table after {n} is read with its contents from the file"),
                    Sure::Partial,
                );
                self.known_at(at, len as u32);
                return true;
            }
            let zero = boot::quiet_name(&n) || field == Some(true);
            (n, zero)
        } else {
            let list = self.in_list(&of, gap);
            let field = f.as_ref().map_or(String::new(), |f| f.place(&of, list.map_or(gap, |l| l.1)));
            let name = if let Some((n, _)) = list {
                format!("{of}[{n:#x}].{field}")
            } else if &*of == "SE_EXPORTS" {
                format!("SeExports.{}", boot::se_export(gap))
            } else {
                format!("{of}.{field}")
            };
            let zero = match field.strip_prefix("Prcb.").filter(|_| &*of == "_KPCR") {
                Some(f) => boot::quiet_field("_KPRCB", f),
                None => boot::quiet_field(&of, &field),
            };
            if zero == Some(false) {
                self.say_once(m, format!("{name} is read but was never set, so it is 0"), Sure::Partial)
            }
            (name, zero.is_some())
        };
        if zero || self.ke().misc.starting {
            self.known_at(at, len as u32);
            return true;
        }
        if now != 0 && of.is_empty() {
            self.say_once(m, format!("{name} was never set and keeps its value from the file"), Sure::Partial);
            self.known_at(at, len as u32);
            return true;
        }
        false
    }

    pub fn doors(&self) -> Option<&Arc<Doors>> {
        self.ke.as_ref().map(|k| &k.doors)
    }

    pub fn build_doors(&mut self, m: &mut Machine) {
        let k = self.k();
        k.backs = Arc::new(k.sites.values().map(|s| s.back).collect());
        let later =
            k.images.iter().filter(|i| !i.connected && i.node.is_some()).map(|i| (i.base, i.base + i.size)).collect();
        k.doors = Arc::new(Doors::new(k.rules.keys().chain(k.backs.iter()).copied().collect()).over(later));
        let d = k.doors.clone();
        m.cpu.code.set_doors(&d);
        m.cpu.epoch += 1
    }

    pub fn add_rules(&mut self, i: usize) {
        let x = self.ke().images[i].clone();
        let nt = i == 0;
        let short = x.name.split('.').next().unwrap_or("").to_lowercase();
        let find = |n: &str| x.exports.by.get(n).copied().or_else(|| x.known.facts.as_ref()?.rva(n));
        let mut new: Vec<(u64, Box<str>)> = vec![];
        for n in rows().keys() {
            let plain = match n.split_once('!') {
                Some((lib, p)) if lib == short => p,
                None if nt => n,
                _ => continue,
            };
            if let Some(rva) = find(plain) {
                new.push((x.base + rva as u64, (*n).into()))
            }
        }
        if nt {
            for (n, rva) in x.exports.by.iter().filter(|x| x.0.starts_with("Zw") || x.0.starts_with("Nt")) {
                let known = self.numbers.by(&format!("Nt{}", &n[2..])).is_some();
                if known && !rows().contains_key(&**n) && n.as_bytes().get(2).is_some_and(|c| c.is_ascii_uppercase()) {
                    new.push((x.base + *rva as u64, n.clone()))
                }
            }
        }
        let rules = Arc::make_mut(&mut self.k().rules);
        for (at, n) in new {
            rules.entry(at).or_insert(n);
        }
    }
}

pub fn names() -> impl Iterator<Item = &'static str> {
    rows().keys().copied()
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_function_has_one_rule() {
        assert!(super::names().count() > 600)
    }
}

fn own_question(m: &Machine, w: &Wish) -> Option<Unknown> {
    let n = |name, v: u64| show::num(name, v);
    let (kind, name, nr, args) = match *w {
        Wish::Msr { nr, write } => {
            let name = if write.is_some() { "wrmsr" } else { "rdmsr" };
            m.own.contains(name).then_some((
                "instruction",
                name.to_string(),
                nr as u64,
                vec![n("register", nr as u64)],
            ))?
        }
        Wish::In { port, len } => m.own.contains(&format!("port {port:#x}")).then(|| {
            ("device", format!("in {port:#x}"), port as u64, vec![n("port", port as u64), n("size", len as u64)])
        })?,
        Wish::Out { port, len, value } => {
            let args = vec![n("port", port as u64), n("size", len as u64), n("value", value as u64)];
            m.own.contains(&format!("port {port:#x}")).then_some((
                "device",
                format!("out {port:#x}"),
                port as u64,
                args,
            ))?
        }
        _ => return None,
    };
    Some(Unknown { kind, name, nr, args, note: "answered by a rule".into() })
}
