//! Linux: real programs and libraries on top of emulated system calls. `calls` lists every call with
//! its handler, the other modules are grouped by topic.

mod abi;
mod calls;
mod exec;
mod facts;
mod files;
mod frame;
mod frames;
mod futex;
mod io;
mod ipc;
pub mod limits;
pub mod load;
mod lock;
mod memory;
mod message;
mod netlink;
mod order;
mod path;
mod poll;
mod process;
mod procfs;
mod ptrace;
mod pty;
mod queue;
pub mod root;
mod seccomp;
pub mod show;
mod signal;
mod socket;
mod time;
mod traps;
mod vdso;

pub use abi::Abi;
pub use calls::Call;
pub use signal::Info;

use crate::event::{Sure, What};
use crate::machine::{fault_text, Answer, End, Machine, Reply, Unknown, Wait};
use crate::vfs::{Id, No, ROOT};
use crate::world::Table;
use order::Words;
use pretend_core::arch::Arch;
use pretend_core::cpu::{Access, Fault, RF};
use pretend_core::mem::Why;
use pretend_core::points::STEP;
use pretend_core::x86sys::at::DR;
use pretend_core::Exit;
use pretend_keep::Keep;
use std::collections::BTreeMap;
use std::sync::Arc;

pub mod err {
    pub const EPERM: i32 = 1;
    pub const ENOENT: i32 = 2;
    pub const ESRCH: i32 = 3;
    pub const EINTR: i32 = 4;
    pub const EIO: i32 = 5;
    pub const ENXIO: i32 = 6;
    pub const E2BIG: i32 = 7;
    pub const ENOEXEC: i32 = 8;
    pub const EBADF: i32 = 9;
    pub const ECHILD: i32 = 10;
    pub const EAGAIN: i32 = 11;
    pub const ENOMEM: i32 = 12;
    pub const EACCES: i32 = 13;
    pub const EFAULT: i32 = 14;
    pub const EBUSY: i32 = 16;
    pub const EEXIST: i32 = 17;
    pub const EXDEV: i32 = 18;
    pub const ENODEV: i32 = 19;
    pub const ENOTDIR: i32 = 20;
    pub const EISDIR: i32 = 21;
    pub const EINVAL: i32 = 22;
    pub const ENFILE: i32 = 23;
    pub const EMFILE: i32 = 24;
    pub const ENOTTY: i32 = 25;
    pub const ETXTBSY: i32 = 26;
    pub const EFBIG: i32 = 27;
    pub const ENOSPC: i32 = 28;
    pub const ESPIPE: i32 = 29;
    pub const EROFS: i32 = 30;
    pub const EPIPE: i32 = 32;
    pub const EDOM: i32 = 33;
    pub const ERANGE: i32 = 34;
    pub const EDEADLK: i32 = 35;
    pub const ENAMETOOLONG: i32 = 36;
    pub const ENOSYS: i32 = 38;
    pub const ENOTEMPTY: i32 = 39;
    pub const ELOOP: i32 = 40;
    pub const ENOLCK: i32 = 37;
    pub const ENOMSG: i32 = 42;
    pub const EIDRM: i32 = 43;
    pub const ENODATA: i32 = 61;
    pub const ELIBBAD: i32 = 80;
    pub const EOVERFLOW: i32 = 75;
    pub const ENOTSOCK: i32 = 88;
    pub const EDESTADDRREQ: i32 = 89;
    pub const EMSGSIZE: i32 = 90;
    pub const EPROTOTYPE: i32 = 91;
    pub const ENOPROTOOPT: i32 = 92;
    pub const EPROTONOSUPPORT: i32 = 93;
    pub const ESOCKTNOSUPPORT: i32 = 94;
    pub const EOPNOTSUPP: i32 = 95;
    pub const EAFNOSUPPORT: i32 = 97;
    pub const EADDRINUSE: i32 = 98;
    pub const EADDRNOTAVAIL: i32 = 99;
    pub const ENETUNREACH: i32 = 101;
    pub const ECONNABORTED: i32 = 103;
    pub const ECONNRESET: i32 = 104;
    pub const ENOBUFS: i32 = 105;
    pub const EISCONN: i32 = 106;
    pub const ENOTCONN: i32 = 107;
    pub const ETOOMANYREFS: i32 = 109;
    pub const ETIMEDOUT: i32 = 110;
    pub const ECONNREFUSED: i32 = 111;
    pub const EALREADY: i32 = 114;
    pub const EINPROGRESS: i32 = 115;
    pub const ENOKEY: i32 = 126;
}

impl From<No> for Out {
    fn from(n: No) -> Out {
        use err::*;
        Out::Err(match n {
            No::Entry => ENOENT,
            No::NotDir => ENOTDIR,
            No::IsDir => EISDIR,
            No::Exists => EEXIST,
            No::Loop => ELOOP,
            No::NotEmpty => ENOTEMPTY,
            No::Access => EPERM,
            No::Full => ENOSPC,
            No::Invalid => EINVAL,
            No::TooLong => ENAMETOOLONG,
        })
    }
}

impl From<Fault> for Out {
    fn from(_: Fault) -> Out {
        Out::Err(err::EFAULT)
    }
}

pub enum Out {
    Ret(u64),
    Err(i32),
    /// Not finished. The call is made again when [`Linux::ready`] says so or the time is up.
    Wait(Wait),
    Again,
    Set,
    Unknown(String),
}

pub type R = Result<Out, Out>;

pub(crate) fn ok() -> R {
    Ok(Out::Ret(0))
}

pub(crate) fn ret(v: u64) -> R {
    Ok(Out::Ret(v))
}

pub(crate) fn no(e: i32) -> R {
    Err(Out::Err(e))
}

pub(crate) fn unknown(why: impl Into<String>) -> R {
    Err(Out::Unknown(why.into()))
}

/// What a thread waits for, in `Wait::what[8..]` after number, mode and arguments of the call.
pub mod on {
    pub const TIME: u64 = 0;
    /// Followed by: woken, two words for the address, mask, order of arrival.
    pub const FUTEX: u64 = 1;
    /// Followed by: deadline (or MAX), work done so far, pairs of open file and wanted events.
    pub const POLL: u64 = 2;
    /// Followed by: deadline (or MAX), the epoll object.
    pub const EPOLL: u64 = 3;
    pub const CHILD: u64 = 4;
    pub const SIGNAL: u64 = 5;
    pub const STOP: u64 = 6;
    pub const VFORK: u64 = 7;
    pub const CHANGE: u64 = 8;
    pub const NOTHING: u64 = 9;
    /// Several futexes. Followed by: woken (index + 1), order of arrival, two words for each.
    pub const FUTEXES: u64 = 10;
    /// Followed by: the named pipe, and 1 for a missing reader or 2 for a missing writer.
    pub const PARTNER: u64 = 11;
    /// A call held back by a tracer, made when the thread continues. Followed by: 1 if it was
    /// already made.
    pub const CALL: u64 = 12;
}

#[derive(Clone, Copy, Default, Debug, Keep)]
pub struct Act {
    pub handler: u64,
    pub flags: u64,
    pub restorer: u64,
    pub mask: u64,
    pub bits: u32,
}

#[derive(Clone, Copy, Keep)]
pub struct Fd {
    pub open: u32,
    pub cloexec: bool,
}

#[derive(Clone, Keep)]
pub enum Src {
    Node(Id),
    Stdin,
    Out(u8),
    PipeR(u32),
    PipeW(u32),
    PipeRW(u32),
    Sock(u32),
    Event { count: u64, one_by_one: bool },
    Timer(time::TimerFd),
    Epoll(Arc<poll::Items>),
    Signals(u64),
    Notify(Arc<files::Notify>),
    Process(u32),
    Tty { pty: u32, node: Id, master: bool },
    Memory(u32),
}

#[derive(Clone, Keep)]
pub struct Open {
    pub src: Src,
    pub flags: u32,
    pub pos: u64,
    pub refs: u32,
    pub path: Arc<str>,
    pub text: Option<Arc<Vec<u8>>>,
    pub acts: u64,
}

#[derive(Clone, Keep)]
pub struct Proc {
    pub pid: u32,
    pub ppid: u32,
    pub pgid: u32,
    pub sid: u32,
    pub bits: u32,
    pub descriptors: bool,
    pub exe: Arc<str>,
    pub exe_id: Id,
    pub args: Arc<Vec<Vec<u8>>>,
    pub arg_at: [u64; 4],
    pub auxv: Arc<Vec<u8>>,
    pub fds: Arc<BTreeMap<u32, Fd>>,
    pub cwd: Id,
    pub umask: u32,
    /// Real, effective, saved, file system.
    pub uid: [u32; 4],
    pub gid: [u32; 4],
    pub groups: Arc<Vec<u32>>,
    /// Effective, permitted, inheritable, bounding, ambient.
    pub caps: [u64; 5],
    pub brk_start: u64,
    pub brk: u64,
    pub top: u64,
    pub stack: u64,
    pub acts: Arc<[Act; signal::MOST as usize + 1]>,
    pub pending: Arc<Vec<Info>>,
    pub modules: Arc<Vec<Module>>,
    pub limits: Arc<[(u64, u64); 16]>,
    pub gone: Option<u32>,
    pub end_signal: u32,
    pub borrowed: bool,
    pub left_tty: bool,
    pub old_group: u32,
    pub stopped: Option<(u32, bool)>,
    pub resumed: bool,
    pub started: u64,
    pub used: u64,
    pub used_children: u64,
    pub alarms: [time::Alarm; 3],
    pub timers: Arc<BTreeMap<u32, time::Timer>>,
    pub dumpable: u32,
    pub no_new_privs: bool,
    pub subreaper: bool,
    pub keep_caps: bool,
    pub personality: u32,
    pub oom_adj: i32,
    pub tracer_ok: u32,
    pub shm: Arc<BTreeMap<u64, u32>>,
    pub at_fork: Arc<Vec<(u64, u64, bool)>>,
    pub barriers: u32,

    pub execed: bool,
    pub leader_code: Option<i32>,
}

#[derive(Clone, Debug, Keep)]
pub struct Module {
    pub path: Arc<str>,
    pub base: u64,
    pub size: u64,
    pub bias: u64,
    pub node: Id,
}

#[derive(Clone, Default, Keep)]
pub struct Task {
    pub pid: u32,
    pub mask: u64,
    pub old_mask: Option<u64>,
    pub pending: Arc<Vec<Info>>,
    pub alt: (u64, u32, u64),
    pub clear_tid: u64,
    pub robust: u64,
    pub name: Arc<str>,
    pub trap: [u64; 3],
    pub why: Arc<str>,
    pub used: u64,
    pub started: u64,
    pub stopped: bool,
    pub held: Option<Wait>,
    pub tls: [Option<memory::Desc>; 3],
    pub rseq: Option<(u64, u32)>,
    pub affinity: u64,
    pub nice: i32,
    pub policy: (u32, u32),
    pub parent_signal: u32,
    pub slack: u64,
    pub filters: Arc<Vec<seccomp::Filter>>,
    pub strict: bool,
}

#[derive(Clone, Keep)]
pub struct Linux {
    pub home: &'static Abi,
    pub procs: BTreeMap<u32, Proc>,
    pub tasks: BTreeMap<u32, Task>,
    pub traces: BTreeMap<u32, ptrace::Trace>,
    pub opens: Table<Open>,
    pub socks: Table<socket::Sock>,
    pub ptys: Arc<BTreeMap<u32, pty::Pty>>,
    pub next_pid: u32,
    pub changes: u64,
    pub order: u64,
    pub turn: (u32, u64),
    pub last_modules: Arc<Vec<Module>>,
    pub first: u32,
    pub first_end: Option<Arc<End>>,
    pub locks: Arc<Vec<lock::Lock>>,
    pub ipc: Arc<ipc::Ipc>,
    pub queues: Arc<BTreeMap<Id, queue::Queue>>,
    pub pfs: procfs::Pfs,
    pub attrs: Arc<BTreeMap<(Id, Vec<u8>), Vec<u8>>>,
    pub seals: Arc<BTreeMap<Id, u32>>,
    pub watched: bool,
    /// The file of the last event about a write, so that a file written in pieces has one.
    pub noted_write: Option<Id>,
}

impl Linux {
    pub fn keeps(&self) -> u64 {
        let packets: usize = self.socks.iter().map(|(_, k)| k.bytes + socket::PACKET * k.packets.len()).sum();
        let letters: usize = self.ipc.msg.values().flat_map(|q| &q.list).map(|x| x.1.len() + socket::PACKET).sum();
        (packets + letters + self.queues.values().map(|q| q.keeps()).sum::<usize>()) as u64
    }

    fn keep(&self, m: &mut Machine, n: usize) -> Result<(), Out> {
        if m.keep(n as u64, || self.keeps()) {
            Ok(())
        } else {
            Err(Out::Err(err::ENOBUFS))
        }
    }

    pub fn own(&self, old: &Linux) -> u64 {
        let mut n = 4000 * self.procs.len() + 1000 * self.tasks.len() + 60 * self.locks.len();
        if !Arc::ptr_eq(&self.attrs, &old.attrs) {
            n += self.attrs.iter().map(|(k, v)| 100 + k.1.len() + v.len()).sum::<usize>()
        }
        for (pid, p) in &self.procs {
            if !old.procs.get(pid).is_some_and(|o| Arc::ptr_eq(&o.fds, &p.fds)) {
                n += 30 * p.fds.len()
            }
        }
        n as u64 + 200 * self.opens.own(&old.opens) + 500 * self.socks.own(&old.socks)
    }
}

impl Default for Linux {
    fn default() -> Self {
        Linux {
            home: &abi::ALL[0],
            procs: BTreeMap::new(),
            tasks: BTreeMap::new(),
            traces: BTreeMap::new(),
            opens: Table::default(),
            socks: Table::default(),
            ptys: Default::default(),
            next_pid: load::FIRST + 1,
            changes: 0,
            order: 0,
            turn: (load::FIRST, 0),
            first: load::FIRST,
            first_end: None,
            locks: Default::default(),
            ipc: Default::default(),
            queues: Default::default(),
            pfs: Default::default(),
            attrs: Default::default(),
            seals: Default::default(),
            watched: false,
            noted_write: None,
            last_modules: Default::default(),
        }
    }
}

struct Trap {
    sig: u32,
    code: i32,
    addr: u64,
    trap: [u64; 3],
}

const KERNEL: i32 = 0x80;

impl Linux {
    pub fn proc(&mut self, m: &Machine) -> &mut Proc {
        self.procs.get_mut(&m.pid()).expect("a running process")
    }

    pub fn task(&mut self, m: &Machine) -> &mut Task {
        self.tasks.entry(m.tid()).or_default()
    }

    fn regs(m: &mut Machine, bits: u32) -> (u32, [u64; 6]) {
        let abi = Abi::of(&m.cpu.regs, bits);
        let (nr, a) = abi.call(m);
        (nr, show::row(abi, nr).map_or_else(|| std::array::from_fn(|i| a[i]), |r| abi.plain(r, a)))
    }

    fn call_bits(m: &Machine, e: &Exit) -> Option<u32> {
        let x86 = m.cpu.regs.arch == Arch::X86;
        match e {
            Exit::Syscall => Some(if x86 { 64 } else { m.cpu.regs.bits }),
            Exit::Int(0x80) if x86 => Some(32),
            _ => None,
        }
    }

    pub fn happened(&mut self, m: &mut Machine, e: Exit) -> Reply {
        let r = match (Self::call_bits(m, &e), e) {
            (Some(bits), _) => self.syscall(m, bits),
            (_, Exit::Sysenter) if m.cpu.regs.bits == 32 => Reply::Unknown(Box::new(Unknown {
                kind: "system call",
                name: "sysenter".into(),
                nr: m.cpu.regs.r[0],
                args: vec![],
                note: "it returns to a system page that is not provided".into(),
            })),
            (_, e) => self.trapped(m, e),
        };
        match r {
            Reply::Done if !m.thread().dead && m.sys.ended.is_none() => {
                self.signals(m).map_or(Reply::Done, Reply::Wait)
            }
            r => r,
        }
    }

    fn trapped(&mut self, m: &mut Machine, e: Exit) -> Reply {
        let pc = m.cpu.regs.pc;
        let trap = |sig, code, addr, no| Trap { sig, code, addr, trap: [no, 0, 0] };
        let (t, text) = match e {
            // only x86 stops behind the breakpoint instruction
            Exit::Int(3) if m.cpu.regs.arch != Arch::X86 => {
                m.cpu.regs.pc = m.cpu.sys_old[0];
                (trap(5, 1, m.cpu.regs.at(), 0), "breakpoint".to_string())
            }
            Exit::Int(3) => (trap(5, KERNEL, 0, 3), "breakpoint".to_string()),
            Exit::Int(1) => (trap(5, 1, pc, 1), "debug trap".into()),
            Exit::Step | Exit::Fault(Fault::Trap(1)) if m.cpu.regs.arch == Arch::X86 => {
                let bits = m.cpu.trapped;
                m.cpu.regs.sys[DR + 6] = bits;
                if e != Exit::Step {
                    m.cpu.regs.fx |= RF
                }
                if bits & STEP != 0 {
                    (trap(5, 2, pc, 1), "single step".into())
                } else {
                    (trap(5, 4, pc, 1), "breakpoint of a debug register".into())
                }
            }
            Exit::Step => (trap(5, 2, pc, 1), "single step".into()),
            Exit::Int(4) => (trap(11, KERNEL, 0, 4), "overflow trap".into()),
            Exit::Sysenter | Exit::Int(_) => {
                m.cpu.regs.pc = m.cpu.sys_old[0];
                let n = if let Exit::Int(n) = e { n as u64 * 8 + 2 } else { 0 };
                (Trap { sig: 11, code: KERNEL, addr: 0, trap: [13, n, 0] }, "general protection fault".into())
            }
            Exit::Fault(f) => {
                if let Fault::Page { at, access, .. } = f {
                    if access != Access::Run && self.grow_stack(m, at) {
                        return Reply::Done;
                    }
                    if access == Access::Run && at >> 12 == 0xf_ffff_ffff_f600 && m.cpu.regs.arch == Arch::X86 {
                        return self.old_page(m, at);
                    }
                }
                if traps::helped(m, f) {
                    return Reply::Done;
                }
                (Self::trap_of(m, f), fault_text(&f))
            }
            e => {
                m.note(format!("unexpected stop {e:?}"), Sure::Guessed);
                return Reply::Done;
            }
        };
        self.fault(m, t, &text);
        Reply::Done
    }

    fn trap_of(m: &mut Machine, f: Fault) -> Trap {
        if m.cpu.regs.arch != Arch::X86 {
            return traps::trap_of(m, f);
        }
        let pc = m.cpu.regs.pc;
        let trap = |sig, code, addr, no| Trap { sig, code, addr, trap: [no, 0, 0] };
        match f {
            Fault::Page { at, access, why } => {
                let how = match access {
                    Access::Read => 4,
                    Access::Write => 6,
                    Access::Run => 0x14,
                };
                let page = |sig, code, more| Trap { sig, code, addr: at, trap: [14, how | more, at] };
                match why {
                    Why::NonCanonical if at < 0xffff_8000_0000_0000 => {
                        if access != Access::Run && pretend_core::lost::uses_stack(&m.cpu, at) {
                            trap(7, KERNEL, 0, 12)
                        } else {
                            trap(11, KERNEL, 0, 13)
                        }
                    }
                    Why::NonCanonical => page(11, 1, 1),
                    Why::PastEnd => page(7, 2, 0),
                    Why::Denied | Why::Guard => {
                        let fresh = |r: &pretend_core::mem::Region| {
                            matches!(r.back, pretend_core::mem::Back::Zero) && !m.cpu.mem.touched(at)
                        };
                        let there = m.cpu.mem.region(at).is_some_and(|r| {
                            r.prot & pretend_core::mem::R != 0 && (access == Access::Run || !fresh(r))
                        });
                        page(11, 2, there as u64)
                    }
                    _ => page(11, 1, 0),
                }
            }
            Fault::Protection => trap(11, KERNEL, 0, 13),
            Fault::Overflow => trap(11, KERNEL, 0, 4),
            Fault::Bound => trap(11, KERNEL, 0, 5),
            Fault::Divide => trap(8, 1, pc, 0),
            Fault::Invalid => trap(4, 2, pc, 6),
            Fault::Align => trap(7, 1, 0, 17),
            Fault::Trap(_) | Fault::Outside(_) => trap(5, 1, pc, 3),
            Fault::X87 | Fault::Simd => {
                let simd = f == Fault::Simd;
                let r = &m.cpu.regs;
                let hit =
                    if simd { r.mxcsr as u16 & !(r.mxcsr >> 7) as u16 } else { r.x87.status() & !r.x87.cw } & 0x3f;
                let code = match hit {
                    h if h & 1 != 0 => 7,
                    h if h & 4 != 0 => 3,
                    h if h & 8 != 0 => 4,
                    h if h & 0x12 != 0 => 5,
                    h if h & 0x20 != 0 => 6,
                    _ => 0,
                };
                trap(8, code, pc, if simd { 19 } else { 16 })
            }
        }
    }

    fn fault(&mut self, m: &mut Machine, t: Trap, text: &str) {
        self.task(m).trap = t.trap;
        self.force(m, Info { sig: t.sig, code: t.code, value: t.addr, ..Default::default() }, text);
    }

    pub fn asked(&self, m: &mut Machine, e: &Exit) -> Option<Unknown> {
        let bits = Self::call_bits(m, e)?;
        let abi = Abi::of(&m.cpu.regs, bits);
        let (nr, a) = Self::regs(m, bits);
        Some(Unknown {
            kind: "system call",
            name: show::row(abi, nr)?.name.into(),
            nr: nr as u64,
            args: show::args(m, abi, nr, &a),
            note: "answered by a rule".into(),
        })
    }

    fn syscall(&mut self, m: &mut Machine, bits: u32) -> Reply {
        let (nr, a) = Self::regs(m, bits);
        if let Some(ans) = m.sys.answer.take() {
            return self.answered(m, nr, bits, a, &ans);
        }
        if let Some(w) = self.trace_enter(m, nr, bits, &a) {
            return Reply::Wait(w);
        }
        self.do_call(m, nr, bits, a, None)
    }

    fn do_call(&mut self, m: &mut Machine, nr: u32, bits: u32, a: [u64; 6], old: Option<Wait>) -> Reply {
        let abi = Abi::of(&m.cpu.regs, bits);
        let row = show::row(abi, nr);
        let mut c = Call { name: row.map_or("", |r| r.name), nr, bits, a, old, cut: false };
        // format the arguments before the call, which may overwrite them
        let mut args = show::args(m, abi, nr, &a);
        let filtered = if c.old.is_none() { self.filtered(m, &c) } else { None };
        let mut out = match (filtered, row) {
            (Some(o), _) => o,
            (None, Some(r)) => match r.f {
                Some(f) => f(self, m, &c).unwrap_or_else(|e| e),
                None => Out::Unknown("this system call is not supported".into()),
            },
            (None, None) => Out::Err(err::ENOSYS),
        };
        if let Out::Wait(mut w) = out {
            let mut what = vec![nr as u64, bits as u64];
            what.extend(a);
            what.extend(w.what.iter());
            w.what = what.into();
            if self.trace_held(m.tid()) {
                self.task(m).held = Some(w);
                return self.left(m);
            }
            match self.interrupt(m, &mut c, w) {
                Ok(w) => return Reply::Wait(w),
                Err(o) => out = o,
            }
        }
        if !c.cut && !m.thread().dead && !matches!(out, Out::Set | Out::Unknown(_)) {
            let t = self.task(m);
            if let Some(old) = t.old_mask.take() {
                t.mask = old
            }
        }
        let name = || row.map_or(format!("number {nr}").into(), |r| r.name.into());
        let mut sure = Sure::Exact;
        let ret = match out {
            Out::Ret(v) => v,
            Out::Err(e) => -(e as i64) as u64,
            Out::Set | Out::Wait(_) | Out::Again => {
                let text = if matches!(out, Out::Again) { "interrupted, starts again" } else { "" };
                m.event(What::Call {
                    name: name(),
                    raw: a,
                    args: show::line(&args).into(),
                    ret: 0,
                    text: text.into(),
                    sure,
                });
                if !text.is_empty() {
                    abi.again(&mut m.cpu.regs, nr);
                    return Reply::Done;
                }
                return self.left(m);
            }
            Out::Unknown(note) => {
                if !m.sys.guess {
                    return Reply::Unknown(Box::new(Unknown {
                        kind: "system call",
                        name: name().into(),
                        nr: nr as u64,
                        args,
                        note,
                    }));
                }
                sure = Sure::Guessed;
                -(err::ENOSYS as i64) as u64
            }
        };
        abi.answer(&mut m.cpu.regs, ret);
        show::after(m, abi, nr, &a, ret, &mut args);
        m.event(What::Call {
            name: name(),
            raw: a,
            args: show::line(&args).into(),
            ret,
            text: show::ret(ret).into(),
            sure,
        });
        self.left(m)
    }

    fn left(&mut self, m: &mut Machine) -> Reply {
        if self.traces.is_empty() || m.thread().dead || m.sys.ended.is_some() {
            return Reply::Done;
        }
        if self.trace_held(m.tid()) {
            return Reply::Wait(Self::stop_wait("its tracer"));
        }
        self.trace_leave(m).map_or(Reply::Done, Reply::Wait)
    }

    fn answered(&mut self, m: &mut Machine, nr: u32, bits: u32, a: [u64; 6], ans: &Answer) -> Reply {
        let abi = Abi::of(&m.cpu.regs, bits);
        let mut args = show::args(m, abi, nr, &a);
        for (at, b) in &ans.writes {
            m.cpu.poke(*at, b);
        }
        show::after(m, abi, nr, &a, ans.ret, &mut args);
        abi.answer(&mut m.cpu.regs, ans.ret);
        m.event(What::Call {
            name: show::row(abi, nr).map_or(format!("number {nr}").into(), |r| r.name.into()),
            raw: a,
            args: show::line(&args).into(),
            ret: ans.ret,
            text: show::ret(ans.ret).into(),
            sure: if ans.guessed { Sure::Guessed } else { Sure::Yours },
        });
        Reply::Done
    }

    fn grow_stack(&mut self, m: &mut Machine, at: u64) -> bool {
        let Some(r) = m.cpu.mem.region_from(at).cloned() else { return false };
        let limit = self.proc(m).limits[3].0;
        let mut end = r.end;
        while let Some(n) = m.cpu.mem.region(end).filter(|n| n.tag == load::TAG_STACK && n.base == r.base) {
            end = n.end
        }
        if r.tag != load::TAG_STACK || r.start <= at || end - at > limit {
            return false;
        }
        let from = at & !4095;
        if !m.cpu.mem.is_free(from.saturating_sub(4096), r.start - from) {
            return false;
        }
        m.cpu.map(from, r.start - from, r.prot, pretend_core::mem::Back::Zero, 0, load::TAG_STACK, r.base);
        m.cpu.mem.retag(from, r.start - from, load::TAG_STACK, r.base);
        true
    }

    /// Calls into the vsyscall page, which the kernel emulates: `gettimeofday`, `time` and `getcpu`.
    fn old_page(&mut self, m: &mut Machine, at: u64) -> Reply {
        let nr = [96, 201, 309].get((at as usize & 4095) / 0x400).filter(|_| at & 0x3ff == 0);
        let sp = m.cpu.regs.r[4];
        let back = m.cpu.get_u64(sp);
        let (Some(nr), Ok(back)) = (nr, back) else {
            self.fault(m, Trap { sig: 11, code: 1, addr: at, trap: [14, 0x15, at] }, "nothing is mapped there");
            return Reply::Done;
        };
        m.cpu.regs.pc = back;
        m.cpu.regs.r[4] = sp + 8;
        let (_, a) = Self::regs(m, 64);
        self.do_call(m, *nr, 64, a, None)
    }

    pub fn ready(&mut self, m: &mut Machine, i: usize) -> bool {
        self.can_go(m, i) || self.wants_signal(m, m.sys.threads[i].id)
    }

    pub fn resume(&mut self, m: &mut Machine, _late: bool) -> Reply {
        let Some(w) = m.thread().wait.clone() else { return Reply::Done };
        let a = &w.what;
        if a.len() < 9 || a[8] == on::STOP {
            return Reply::Done;
        }
        let bits = a[1] as u32;
        if a[8] == on::CALL {
            if a[9] == 1 {
                return self.left(m);
            }
            let (_, args) = Self::regs(m, bits);
            return match self.trace_changed(m) {
                Some(nr) => self.do_call(m, nr, bits, args, None),
                None => self.left(m),
            };
        }
        self.do_call(m, a[0] as u32, bits, a[2..8].try_into().unwrap(), Some(w))
    }

    pub fn before_run(&mut self, m: &mut Machine) {
        let (tid, now) = (m.tid(), m.busy());
        if self.turn.0 != tid {
            let used = now - self.turn.1;
            if let Some(t) = self.tasks.get_mut(&self.turn.0) {
                t.used += used
            }
            self.turn = (tid, now);
            m.cpu.profile.tsc_aux = self.cpu_of(m, tid)
        }
        self.leave_sequence(m);
        if let Some(w) = self.signals(m) {
            let c = m.sys.cur;
            m.sys.threads[c].wait = Some(w)
        }
    }

    pub fn nobody(&self, m: &mut Machine) -> bool {
        let Some(e) = self.first_end.clone() else { return false };
        let n = self.procs.values().filter(|p| p.gone.is_none()).count();
        m.event(What::End { text: format!("{}, {n} more processes wait forever", e.text).into() });
        m.sys.ended = Some(e);
        true
    }

    pub fn open_new(&mut self, m: &mut Machine, src: Src, flags: u32, path: &str) -> u32 {
        if let Src::Node(id) = src {
            if let Some(n) = m.sys.world.files.get_mut(id) {
                n.opens += 1
            }
        }
        self.opens.add(Open { src, flags, pos: 0, refs: 0, path: path.into(), text: None, acts: 0 })
    }

    pub fn fd_new(&mut self, m: &Machine, open: u32, cloexec: bool, from: u32) -> Result<u32, Out> {
        let p = self.proc(m);
        let limit = p.limits[7].0.min(1 << 20) as u32;
        let mut fd = from;
        for k in p.fds.range(from..).map(|(k, _)| *k) {
            if k != fd {
                break;
            }
            fd += 1
        }
        if fd >= limit {
            return Err(Out::Err(err::EMFILE));
        }
        Arc::make_mut(&mut p.fds).insert(fd, Fd { open, cloexec });
        self.opens.get_mut(open).unwrap().refs += 1;
        Ok(fd)
    }

    pub fn fd_for(&mut self, m: &mut Machine, src: Src, flags: u32, cloexec: bool, path: &str) -> Result<u32, Out> {
        let o = self.open_new(m, src, flags, path);
        let r = self.fd_new(m, o, cloexec, 0);
        if r.is_err() {
            self.opens.get_mut(o).unwrap().refs = 1;
            self.release(m, o)
        }
        r
    }

    pub fn fd(&mut self, m: &Machine, fd: u64) -> Result<Fd, Out> {
        self.proc(m).fds.get(&(fd as u32)).copied().ok_or(Out::Err(err::EBADF))
    }

    pub fn open_of(&mut self, m: &Machine, fd: u64) -> Result<(u32, Open), Out> {
        let f = self.fd(m, fd)?;
        Ok((f.open, self.opens.get(f.open).cloned().ok_or(Out::Err(err::EBADF))?))
    }

    pub fn close_fd(&mut self, m: &mut Machine, fd: u32) -> bool {
        let p = self.proc(m);
        if !p.fds.contains_key(&fd) {
            return false;
        }
        let f = Arc::make_mut(&mut p.fds).remove(&fd).unwrap();
        if let Some(Src::Node(id)) = self.opens.get(f.open).map(|o| &o.src) {
            let (id, pid) = (*id, m.pid());
            self.drop_locks(m, id, lock::Owner::Process(pid));
            self.queue_closed(id, pid)
        }
        self.release(m, f.open);
        true
    }

    pub fn release(&mut self, m: &mut Machine, open: u32) {
        let Some(o) = self.opens.get_mut(open) else { return };
        o.refs -= 1;
        if o.refs > 0 {
            return;
        }
        let o = self.opens.remove(open).unwrap();
        match o.src {
            Src::Node(id) => {
                self.drop_locks(m, id, lock::Owner::Open(open));
                self.tell(m, id, if o.flags & 3 != 0 { files::IN_CLOSE_WRITE } else { files::IN_CLOSE_NOWRITE });
                if let Some(n) = m.sys.world.files.get_mut(id) {
                    n.opens -= 1
                }
                self.forget(m, id)
            }
            Src::PipeR(p) => half_closed(m, p, true, false),
            Src::PipeW(p) => half_closed(m, p, false, true),
            Src::PipeRW(p) => half_closed(m, p, true, true),
            Src::Sock(s) => self.close_socket(m, s),
            Src::Tty { pty, node, master } => self.close_tty(m, pty, node, master),
            _ => {}
        }
    }

    pub(crate) fn forget(&mut self, m: &mut Machine, id: Id) {
        m.sys.world.files.forget(id);
        if m.sys.world.files.get(id).is_none() {
            if self.attrs.range((id, vec![])..(id + 1, vec![])).next().is_some() {
                Arc::make_mut(&mut self.attrs).retain(|k, _| k.0 != id)
            }
            if self.seals.contains_key(&id) {
                Arc::make_mut(&mut self.seals).remove(&id);
            }
            if self.queues.contains_key(&id) {
                Arc::make_mut(&mut self.queues).remove(&id);
            }
        }
    }

    pub fn path(m: &mut Machine, at: u64) -> Result<Vec<u8>, Out> {
        let p = m.cpu.read_cstr(at, 4096)?;
        if p.len() >= 4096 {
            return Err(Out::Err(err::ENAMETOOLONG));
        }
        Ok(p)
    }
}

pub(crate) fn half_closed(m: &mut Machine, pipe: u32, read: bool, write: bool) {
    if let Some(p) = m.sys.world.pipes.get_mut(pipe) {
        p.readers -= read as u32;
        p.writers -= write as u32;
        if p.readers + p.writers == 0 {
            m.sys.world.pipes.remove(pipe);
        }
        m.yield_now()
    }
}

const INF: u64 = u64::MAX;

pub fn new_proc(pid: u32, bits: u32) -> Proc {
    let mut limits = [(INF, INF); 16];
    for (i, soft, hard) in [
        (3, 8 << 20, INF),
        (4, 0, INF),
        (6, 63_704, 63_704),
        (7, 1024, 1 << 20),
        (8, 2_038_052_864, 2_038_052_864),
        (11, 63_704, 63_704),
        (12, 819_200, 819_200),
        (13, 0, 0),
        (14, 0, 0),
    ] {
        limits[i] = (soft, hard)
    }
    Proc {
        pid,
        ppid: procfs::SHELL,
        pgid: pid,
        sid: procfs::SHELL,
        bits,
        descriptors: false,
        exe: "".into(),
        exe_id: 0,
        args: Default::default(),
        arg_at: [0; 4],
        auxv: Default::default(),
        fds: Default::default(),
        cwd: ROOT,
        umask: 0o22,
        uid: [1000; 4],
        gid: [1000; 4],
        groups: Arc::new(vec![27, 1000]),
        caps: [0, 0, 0, process::ALL_CAPS, 0],
        brk_start: 0,
        brk: 0,
        top: 0,
        stack: 0,
        acts: Arc::new([Act::default(); signal::MOST as usize + 1]),
        pending: Default::default(),
        modules: Default::default(),
        limits: Arc::new(limits),
        gone: None,
        end_signal: 17,
        borrowed: false,
        left_tty: false,
        old_group: 0,
        stopped: None,
        resumed: false,
        started: 0,
        used: 0,
        used_children: 0,
        alarms: Default::default(),
        timers: Default::default(),
        dumpable: 1,
        no_new_privs: false,
        subreaper: false,
        keep_caps: false,
        personality: 0,
        oom_adj: 0,
        tracer_ok: 0,
        shm: Default::default(),
        at_fork: Default::default(),
        barriers: 0,
        execed: true,
        leader_code: None,
    }
}
