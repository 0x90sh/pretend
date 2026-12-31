//! Threads and asynchronous procedure calls (APCs).

use super::except::{compacted, context, CONTROL};
use super::sizes::{self, answer, Of};
use super::*;
use crate::world::TSC_PER_NS;
use pretend_core::cpu::{reg::*, Regs};
use pretend_core::mem::{self, PAGE};
use sync::{Kind, Waiting};

pub const CALLS: &[(&str, Call)] = &[
    ("CreateThreadEx", create_thread_ex),
    ("CreateThread", create_thread),
    ("OpenThread", open_thread),
    ("GetNextThread", next_thread),
    ("TerminateThread", terminate),
    ("SuspendThread", suspend),
    ("ResumeThread", |w, m, a| resume(w, m, a, false)),
    ("AlertResumeThread", |w, m, a| resume(w, m, a, true)),
    ("AlertThread", alert),
    ("TestAlert", test_alert),
    ("QueueApcThread", |w, m, a| queue(w, m, [a[0], 0], [a[1], a[2], a[3], a[4]], 0)),
    ("QueueApcThreadEx", |w, m, a| {
        // the place of the reserve object also takes the number 1 for a special call
        let (reserve, flags) = if a[1] == 1 { (0, SPECIAL) } else { (a[1], 0) };
        queue(w, m, [a[0], reserve], [a[2], a[3], a[4], a[5]], flags)
    }),
    ("QueueApcThreadEx2", |w, m, a| queue(w, m, [a[0], a[1]], [a[3], a[4], a[5], a[6]], a[2] as u32)),
    ("QueryInformationThread", query),
    ("SetInformationThread", set),
    ("GetCurrentProcessorNumber", |w, m, _| Err(Out::Raw(w.tasks[&m.tid()].cpu as u64))),
    ("GetCurrentProcessorNumberEx", |w, m, a| {
        m.cpu.write_u32(a[0], w.tasks[&m.tid()].cpu << 16).map(|_| 0).map_err(Out::from)
    }),
    ("RegisterThreadTerminatePort", |w, m, a| w.handle(m, a[0]).map(|_| 0)),
    ("ImpersonateThread", |w, m, a| {
        w.thread(m, a[0], 0x200).and_then(|_| unknown("impersonating another thread is not supported"))
    }),
];

#[derive(Default, Clone, Debug)]
pub struct Spec {
    pub start: u64,
    pub arg: u64,
    pub reserve: u64,
    pub commit: u64,
    pub suspended: bool,
    pub hidden: bool,
    /// `SameTebFlags`.
    pub flags: u16,
    pub given: Option<Given>,
}

/// What the caller of `NtCreateThread` provides.
#[derive(Clone, Debug)]
pub struct Given {
    /// The lowest address of the stack, the start of the part in use, and its end.
    stack: (u64, u64, u64),
    context: Vec<u8>,
}

impl Spec {
    pub fn first(image: &mm::Sect) -> Spec {
        let i = image.image.as_ref().unwrap();
        Spec { reserve: i.pe.stack.0, commit: i.pe.stack.1, flags: 0x400, ..Default::default() }
    }
}

pub const TEB: u64 = 0x2000;
/// Marks a thread in `Task::kept` whose stack belongs to its creator and stays when it ends.
const STAYS: u32 = 0x1000;
/// `QUEUE_USER_APC_SPECIAL_USER_APC` and `QUEUE_USER_APC_CALLBACK_DATA_CONTEXT`.
const SPECIAL: u32 = 1;
const WITH_CONTEXT: u32 = 0x1_0000;
const MOST_APCS: usize = 16_384;
pub const MOST_SUSPENDED: u32 = 127;
/// The frame of `RtlUserThreadStart` begins this far below the top of the stack.
const START: u64 = 0x598;
/// Space for the 32-bit registers at the top of the 64-bit stack.
const AREA: u64 = 0x340;

impl Windows {
    pub fn thread(&self, m: &Machine, h: u64, access: u32) -> Result<u32, Out> {
        let o = self.need(m, h, "Thread", access)?;
        kind_of!(self, o, Ob::Thread(t) => *t)
    }

    pub fn new_thread(&mut self, m: &mut Machine, pid: u32, s: &Spec) -> Result<u32, Out> {
        if self.tasks.values().filter(|t| t.pid == pid && !t.ended).count() > 2000 {
            return Err(Out::St(st::NO_MEMORY));
        }
        let tid = self.new_id();
        let (teb, regs, start) = self.inside(m, pid, |w, m| w.thread_blocks(m, pid, tid, s))?;
        self.process_begins(m, pid);
        let obj = self.new_obj(Ob::Thread(tid));
        self.hold(obj);
        let (affinity, cores, step) = (self.affinity(m, pid), m.cpu.profile.cores, m.cpu.profile.threads());
        let nth = self.tasks.values().filter(|t| t.pid == pid).count() as u32 * step;
        let ideal = (nth + nth / cores % step) % cores;
        let stands = s.suspended || self.procs.get(&pid).is_some_and(|p| p.frozen > 0);
        let wait = stands.then(|| {
            Arc::new(Waiting {
                kind: Kind::Suspended,
                alertable: false,
                until: None,
                order: 0,
                done: None,
                late: false,
            })
        });
        let t = Task {
            tid,
            pid,
            obj,
            teb,
            start,
            suspended: s.suspended as u32,
            apcs: VecDeque::new(),
            alerted: false,
            alerted_by_id: false,
            wait,
            hidden: s.hidden,
            affinity,
            ideal,
            cpu: place(affinity, ideal),
            kept: s.given.iter().map(|_| (STAYS, vec![])).collect(),
            priority: 0,
            awake: 0,
            token: None,
            exit: 0,
            started: m.unix(),
            used: 0,
            ended: false,
            name: "".into(),
            hard_errors: 0,
            fresh: true,
            announced: false,
            asked: None,
            gui: false,
            desktop: 0,
            frames: vec![],
            told: vec![],
        };
        self.tasks.insert(tid, t);
        m.add_thread(tid, pid, regs);
        let t = m.sys.threads.last_mut().unwrap();
        t.space = pid;
        if stands {
            t.wait = Some(paused())
        }
        self.tell_drivers(m, crate::kernel::news::Fact::Thread { pid, tid, begins: true });
        Ok(tid)
    }

    fn thread_blocks(&mut self, m: &mut Machine, pid: u32, tid: u32, s: &Spec) -> Result<(u64, Regs, u64), Out> {
        let mut stacks = vec![];
        let r = self.fill_blocks(m, pid, tid, s, &mut stacks);
        if r.is_err() {
            for (low, _, top) in stacks {
                m.cpu.unmap(low, top - low)
            }
        }
        r
    }

    fn fill_blocks(
        &mut self,
        m: &mut Machine,
        pid: u32,
        tid: u32,
        s: &Spec,
        stacks: &mut Vec<(u64, u64, u64)>,
    ) -> Result<(u64, Regs, u64), Out> {
        let p = self.procs[&pid].clone();
        let wow = p.bits == 32;
        let pe = p.image.as_ref().and_then(|s| s.image.as_ref()).map(|i| i.pe.clone());
        let head = pe.map_or((0x10_0000, 0x1000), |p| p.stack);
        let first = if s.start == 0 { p.base + self.entry(pid) as u64 } else { s.start };
        let arg = match s.start {
            0 if wow => p.peb32,
            0 => p.peb,
            _ => s.arg,
        };
        let own = (if s.reserve == 0 { head.0 } else { s.reserve }, s.commit);
        let stack32 = if wow { Some(self.stack(m, pid, own)?) } else { None };
        stacks.extend(stack32);
        let (low, limit, top) = match &s.given {
            Some(g) => g.stack,
            None => {
                let new = self.stack(m, pid, if wow { (0x4_0000, 0x8000) } else { own })?;
                stacks.push(new);
                new
            }
        };
        let len = if wow { 2 * TEB } else { TEB };
        let teb = self.teb_place(m, pid, len).ok_or(Out::St(st::NO_MEMORY))?;
        let top = if wow { top - AREA - compacted(m).1 as u64 } else { top };

        let mut b = Bytes::new().to(0x1880);
        for (at, v) in [
            (0x8, top),
            (0x10, limit),
            (0x20, 0x1e00),
            (0x30, teb),
            (0x40, pid as u64),
            (0x48, tid as u64),
            (0x60, p.peb),
            // TxFsContext: no transaction
            (0x2e8, 0xfffe),
            (0x7d8, pid as u64),
            (0x7e0, tid as u64),
            (0x1258, 0x20a << 16),
            (0x1260, teb + 0x1268),
            (0x1478, low),
            (0x1860, (1 << m.cpu.profile.cores) - 1),
        ] {
            b.put64(at, v)
        }
        b.put32(0x108, 0x409);
        b.put32(0x17ec, (s.flags as u32) << 16);
        if wow {
            b.put64(0, teb + TEB);
            // WOW64_TLS_CPURESERVED, where wow64.dll finds the 32-bit registers
            b.put64(0x1488, top);
            b.put32(0x180c, TEB as u32)
        }
        let mut blocks = vec![(teb, b.0)];
        if let Some((low, limit, end)) = stack32 {
            blocks.push((top, self.area32(m, first as u32, arg as u32, end as u32)));
            let mut b = Bytes::new().to(0x1000);
            let t = (teb + TEB) as u32;
            for (at, v) in [
                (0, u32::MAX),
                (4, end as u32),
                (8, limit as u32),
                (0x1d0, 0xfffe),
                (0xe0c, low as u32),
                (0x10, 0x1e00),
                (0x18, t),
                (0x20, pid),
                (0x24, tid),
                (0x30, p.peb32 as u32),
                (0xc4, 0x409),
                (0x6b4, pid),
                (0x6b8, tid),
                (0xbf8, 0x20a << 16),
                (0xbfc, t + 0xc00),
                (0xf70, teb as u32),
                (0xfdc, -(TEB as i32) as u32),
            ] {
                b.put32(at, v)
            }
            b.0[0xfca..0xfcc].copy_from_slice(&s.flags.to_le_bytes());
            blocks.push((teb + TEB, b.0))
        }
        if let Err(f) = blocks.iter().try_for_each(|(at, b)| m.cpu.write(*at, b)) {
            mm::decommit(m, teb, teb + len);
            return Err(f.into());
        }

        let mut start = Regs { pc: self.sys.at.start, ..Default::default() };
        start.seg = [0x2b, 0x33, 0x2b, 0x2b, 0x53, 0x2b];
        start.x87.cw = 0x27f;
        start.set_eflags(0x200);
        start.r[RSP as usize] = top.wrapping_sub(START);
        start.r[RCX as usize] = first;
        start.r[RDX as usize] = arg;
        start.r[GSB as usize] = teb;
        if wow {
            start.r[FSB as usize] = teb + TEB
        }
        let Some(g) = &s.given else { return Ok((teb, start, first)) };
        except::set_context(&mut start, &g.context);
        // as if the first function had been called
        start.r[RSP as usize] = (start.r[RSP as usize] & !15).wrapping_sub(0x28);
        // the address of the start routine is what `RtlUserThreadStart` gets, whether it runs or not
        let first = u64::from_le_bytes(g.context[0x80..0x88].try_into().unwrap());
        Ok((teb, start, first))
    }

    fn stack(&self, m: &mut Machine, pid: u32, (reserve, commit): (u64, u64)) -> Result<(u64, u64, u64), Out> {
        let p = &self.procs[&pid];
        let mut reserve = reserve.max(0x1_0000);
        let commit = commit.max(0x1000).checked_next_multiple_of(PAGE).ok_or(Out::St(st::NO_MEMORY))?;
        if commit >= reserve {
            reserve = commit.checked_next_multiple_of(0x10_0000).ok_or(Out::St(st::INVALID_PARAMETER))?
        }
        let reserve = reserve
            .checked_next_multiple_of(mm::GRAIN)
            .filter(|r| *r <= p.top)
            .ok_or(Out::St(st::INVALID_PARAMETER_4))?;
        let aware = p.image.as_ref().and_then(|i| i.image.as_ref()).is_some_and(|i| i.pe.flags & 0x20 != 0);
        let top = match p.bits {
            32 if aware => 1 << 32,
            32 => 1 << 31,
            _ => p.top,
        };
        mm::fits_below(reserve, top)?;
        let mem = &m.cpu.mem;
        let low = mem
            .find_free(p.stacks.min(top), top, reserve, mm::GRAIN)
            .or_else(|| mem.find_free(mm::GRAIN, top, reserve, mm::GRAIN));
        let low = low.ok_or(Out::St(st::NO_MEMORY))?;
        mm::reserve(m, low, reserve);
        let top = low + reserve;
        let limit = top - commit.min(reserve - 0x5000);
        mm::commit(m, limit - 0x3000, limit, mm::READWRITE | mm::GUARD);
        mm::commit(m, limit, top, mm::READWRITE);
        Ok((low, limit, top))
    }

    fn area32(&self, m: &Machine, start: u32, arg: u32, top: u32) -> Vec<u8> {
        let (named, size) = compacted(m);
        let mut b = Bytes::new().to(AREA as usize + size);
        let back = -0x2cci32 as u32;
        for (at, v) in [
            (0, 0x14c << 16),
            (4, 0x1_007f),
            (0x20, 0x27f),
            (0x28, 0xffff),
            (0x90, 0x2b),
            (0x94, 0x53),
            (0x98, 0x2b),
            (0x9c, 0x2b),
            (0xa8, arg),
            (0xb4, start),
            (0xbc, self.sys.at32.list[4] as u32),
            (0xc0, 0x23),
            (0xc4, 0x202),
            (0xc8, top - 0x418),
            (0xcc, 0x2b),
            (0xd0, 0x27f),
            (0xe8, 0x1f80),
            (0xec, 0xffff),
            (0x2d0, back),
            (0x2d4, 0x2fc + size as u32),
            (0x2d8, back),
            (0x2dc, 0xcc),
            (0x2e0, 0x30),
            (0x2e4, size as u32),
            (0x308, named as u32 & pretend_core::help::supported(&m.cpu.profile)),
            (0x30c, 0x8000_0000),
        ] {
            b.put32(at, v)
        }
        b.0
    }

    /// A new thread first runs the loader, which gets the registers of the real start on the stack.
    /// Until then, other threads see and change those registers.
    pub fn first_run(&mut self, m: &mut Machine) {
        let Some(t) = self.tasks.get_mut(&m.tid()).filter(|t| t.fresh) else { return };
        t.fresh = false;
        let start = m.cpu.regs.clone();
        let ctx = start.r[RSP as usize].wrapping_sub(0x508) & !15;
        let mut c = Bytes(context(&start, CONTROL | 0x1b));
        let me = -(except::CONTEXT as i32) as u32;
        c = c.u32(me).u32(0x4f0).u32(me).u32(0x4d0).u32(0x21).u32(0);
        if self.put_on_stack(m, ctx, &c.0).is_err() {
            return self.die_of(m, &except::Record::new(st::ACCESS_VIOLATION, start.pc, &[1, ctx]));
        }
        let r = &mut m.cpu.regs;
        for (i, v) in r.r.iter_mut().enumerate() {
            if i != GSB as usize && i != FSB as usize {
                *v = 0
            }
        }
        r.r[RCX as usize] = ctx;
        r.r[RDX as usize] = self.sys.at.base;
        // the loader is 64-bit code, whatever the first registers are for
        let init = self.sys.at.init;
        self.enter_native(m, init, ctx.wrapping_sub(0x28))
    }

    fn entry(&self, pid: u32) -> u32 {
        let i = self.procs[&pid].image.as_ref().and_then(|s| s.image.as_ref());
        i.map_or(0, |i| i.pe.entry)
    }

    fn teb_place(&mut self, m: &mut Machine, pid: u32, len: u64) -> Option<u64> {
        let first = self.procs[&pid].tebs;
        let r = m.cpu.mem.region(first)?;
        let end = r.base + 0x20_0000;
        let mut at = first;
        while at + len <= end {
            if m.cpu.mem.region(at).is_some_and(|r| r.prot & mem::RESERVED != 0 && r.end >= at + len) {
                mm::commit(m, at, at + len, mm::READWRITE);
                return Some(at);
            }
            at += len
        }
        let p = &self.procs[&pid];
        let new = m.cpu.mem.find_free(p.stacks.min(p.top), p.top, 0x20_0000, 0x20_0000)?;
        mm::reserve(m, new, 0x20_0000);
        mm::commit(m, new, new + len, mm::READWRITE);
        self.procs.get_mut(&pid)?.tebs = new;
        Some(new)
    }

    pub fn end_thread(&mut self, m: &mut Machine, tid: u32, code: u32) {
        self.count_turn(m);
        self.give_up(m, tid);
        self.thread_leaves_txns(m, tid);
        let ports: Vec<u32> = self
            .io
            .iter()
            .map(|io| io.req.file)
            .filter(|f| matches!(self.ob(*f), Some(Ob::File(f)) if f.port.is_some()))
            .collect();
        self.cancel_io(m, |io| io.tid == tid && (io.req.event != 0 || !ports.contains(&io.req.file)));
        let Some(t) = self.tasks.get_mut(&tid).filter(|t| !t.ended) else { return };
        t.ended = true;
        t.exit = code;
        t.wait = None;
        t.apcs.clear();
        let (pid, obj, teb, token, stays) = (t.pid, t.obj, t.teb, t.token.take(), t.kept.contains_key(&STAYS));
        m.end_threads(|t| t.id == tid);
        m.yield_now();
        m.event(What::ThreadEnd { id: tid, code: code as i32 as i64 });
        let wow = self.procs.get(&pid).is_some_and(|p| p.bits == 32);
        self.inside(m, pid, |_, m| {
            if teb == 0 {
                return;
            }
            let mut stacks = vec![m.cpu.read_u64(teb + 0x1478).and_then(|l| Ok((l, m.cpu.read_u64(teb + 8)?)))];
            if wow {
                let t = teb + TEB;
                stacks.push(m.cpu.read_u32(t + 0xe0c).and_then(|l| Ok((l as u64, m.cpu.read_u32(t + 4)? as u64))))
            }
            for (low, top) in stacks.into_iter().flatten().filter(|_| !stays) {
                if top > low && m.cpu.mem.region(low).is_some_and(|r| r.base == low) {
                    m.cpu.unmap(low, (top - low).min(1 << 40).next_multiple_of(PAGE))
                }
            }
            mm::decommit(m, teb, teb + if wow { 2 * TEB } else { TEB });
        });
        if let Some((t, _)) = token {
            self.unref(m, t)
        }
        self.abandon(m, tid);
        self.no_more_windows(m, tid);
        self.signal(m, obj);
        self.tell_drivers(m, crate::kernel::news::Fact::Thread { pid, tid, begins: false });
        self.unref(m, obj);
        let alive = self.tasks.values().any(|t| t.pid == pid && !t.ended);
        if alive {
            self.debug_end(m, pid, tid, code, false)
        } else {
            self.end_process(m, pid, code)
        }
    }

    pub fn pause(&mut self, m: &mut Machine, tid: u32) -> Result<u32, Out> {
        let t = self.tasks.get_mut(&tid).filter(|t| !t.ended).ok_or(Out::St(st::THREAD_IS_TERMINATING))?;
        if t.suspended >= MOST_SUSPENDED {
            return Err(Out::St(st::SUSPEND_COUNT_EXCEEDED));
        }
        t.suspended += 1;
        let before = t.suspended - 1;
        self.stop(m, tid);
        Ok(before)
    }

    pub fn hold_back(&mut self, m: &mut Machine, tid: u32) -> bool {
        if self.pause(m, tid).is_err() {
            return false;
        }
        if let Some(t) = self.tasks.get_mut(&tid).filter(|t| t.wait.is_none()) {
            t.wait = Some(Arc::new(Waiting {
                kind: Kind::Suspended,
                alertable: false,
                until: None,
                order: 0,
                done: None,
                late: false,
            }));
            if let Some(x) = m.sys.threads.iter_mut().find(|x| x.id == tid) {
                x.wait = Some(paused())
            }
        }
        true
    }

    pub fn stop(&mut self, m: &mut Machine, tid: u32) {
        let Some(t) = self.tasks.get_mut(&tid) else { return };
        if t.wait.is_none() && tid != m.tid() {
            t.wait = Some(Arc::new(Waiting {
                kind: Kind::Suspended,
                alertable: false,
                until: None,
                order: 0,
                done: None,
                late: false,
            }));
            if let Some(x) = m.sys.threads.iter_mut().find(|x| x.id == tid) {
                x.wait = Some(paused())
            }
        }
    }

    pub fn unpause(&mut self, m: &mut Machine, tid: u32) -> Result<u32, Out> {
        let t = self.tasks.get_mut(&tid).filter(|t| !t.ended).ok_or(Out::St(st::THREAD_IS_TERMINATING))?;
        let before = t.suspended;
        t.suspended = before.saturating_sub(1);
        if before == 1 {
            m.yield_now()
        }
        Ok(before)
    }

    pub fn queue_apc(&mut self, m: &mut Machine, tid: u32, a: Apc) {
        self.queue_call(m, tid, a, false)
    }

    /// Queues a call. If it asks for them, it gets the registers that it interrupts.
    fn queue_call(&mut self, m: &mut Machine, tid: u32, a: Apc, asks: bool) {
        let Some(t) = self.tasks.get_mut(&tid).filter(|t| !t.ended) else { return };
        if t.apcs.len() >= MOST_APCS {
            return self.partial(m, "more than 16,384 calls are queued for one thread, further ones are lost");
        }
        t.apcs.push_back((a, asks));
        if !self.wake_alertable(m, tid, st::USER_APC) && a.special {
            m.yield_now()
        }
    }

    pub fn special_apcs(&mut self, m: &mut Machine) {
        let Some(t) = self.tasks.get_mut(&m.tid()).filter(|t| !t.ended && !Windows::in_kernel(m)) else { return };
        if t.apcs.iter().any(|a| a.0.special) {
            t.apcs.make_contiguous().sort_by_key(|a| !a.0.special);
            self.deliver_apc(m)
        }
    }

    pub fn deliver_apc(&mut self, m: &mut Machine) {
        let t = self.task(m);
        let Some((a, asks)) = t.apcs.pop_front() else { return };
        let more = !a.special || t.apcs.front().is_some_and(|a| a.0.special);
        let r = &m.cpu.regs;
        // special calls also interrupt 32-bit code, on its own stack
        let old = r.r[RSP as usize] & if r.bits == 32 { u32::MAX as u64 } else { u64::MAX };
        let at = old.wrapping_sub(0x558) & !15;
        let mut b = Bytes(context(r, 0x10_001b));
        // APC_CALLBACK_DATA holds the second argument and the registers, and takes the place of the argument
        let data = at.wrapping_add(0x510);
        for (i, v) in [a.args[0], if asks { data } else { a.args[1] }, a.args[2], a.routine].iter().enumerate() {
            b.put64(i * 8, *v)
        }
        b.put32(0x20, !a.special as u32 | (asks as u32) << 2);
        // KCONTINUE_ARGUMENT: after a normal call the waiting ones follow, after the last special one
        // the thread goes on
        b = b.to(0x4f0).u32(1).u32(if more { 3 } else { 2 }).to(0x510);
        if asks {
            b = b.u64(a.args[1]).u64(at)
        }
        b = b.to(0x530);
        b = b.u64(r.pc).u64(r.seg[1] as u64).u64(r.eflags()).u64(old).u64(r.seg[2] as u64);
        if self.put_on_stack(m, at, &b.0).is_err() {
            let pc = m.cpu.regs.pc;
            self.die_of(m, &except::Record::new(st::STACK_OVERFLOW, pc, &[1, at]));
            return;
        }
        let to = self.sys.at.apc;
        self.enter_native(m, to, at)
    }

    pub fn after_call(&mut self, m: &mut Machine, status: u32) {
        if status == st::USER_APC {
            self.deliver_apc(m)
        }
    }

    pub fn stack32(&self, m: &mut Machine) -> Option<(u64, u64, u64)> {
        let t = self.tasks.get(&m.tid())?;
        if self.procs.get(&t.pid)?.bits != 32 {
            return None;
        }
        let teb = t.teb + TEB;
        let mut get = |at| m.cpu.read_u32(teb + at).ok().map(u64::from);
        Some((get(4)?, get(8)?, get(0xe0c)?))
    }

    pub fn set_limit32(&mut self, m: &mut Machine, to: u32) {
        let teb = self.task(m).teb + TEB;
        m.cpu.poke(teb + 8, &to.to_le_bytes());
    }
}

fn place(affinity: u64, ideal: u32) -> u32 {
    if affinity >> ideal & 1 != 0 {
        ideal
    } else {
        affinity.trailing_zeros()
    }
}

impl Windows {
    pub fn affinity(&self, m: &Machine, pid: u32) -> u64 {
        let all = (1 << m.cpu.profile.cores) - 1;
        self.procs
            .get(&pid)
            .and_then(|p| p.kept.get(&21))
            .map_or(all, |b| u64::from_le_bytes(b[..8].try_into().unwrap()))
    }

    pub fn set_processors(&mut self, m: &mut Machine, pid: u32, mask: u64) {
        self.procs.get_mut(&pid).unwrap().kept.insert(21, mask.to_le_bytes().to_vec());
        for t in self.tasks.values().filter(|t| t.pid == pid).map(|t| t.tid).collect::<Vec<_>>() {
            self.set_affinity(m, t, mask)
        }
    }

    pub fn set_affinity(&mut self, m: &mut Machine, tid: u32, mask: u64) {
        let t = self.tasks.get_mut(&tid).unwrap();
        t.affinity = mask;
        if mask >> t.cpu & 1 == 0 {
            t.cpu = place(mask, t.ideal)
        }
        self.on_processor(m, m.tid())
    }

    pub fn on_processor(&self, m: &mut Machine, tid: u32) {
        if let Some(k) = self.ke.as_ref().filter(|_| Self::in_kernel(m)) {
            let gs = m.cpu.regs.r[GSB as usize];
            if let Some(n) = k.cores.iter().position(|c| c.pcr == gs) {
                m.cpu.profile.tsc_aux = n as u32;
                return;
            }
        }
        m.cpu.profile.tsc_aux = self.tasks.get(&tid).map_or(0, |t| t.cpu)
    }

    /// The base priority by the class of the process: idle, normal, high, realtime, below normal,
    /// above normal.
    pub fn base(&self, pid: u32) -> u32 {
        *[8, 4, 8, 13, 24, 6, 10].get(self.procs.get(&pid).map_or(2, |p| p.priority as usize)).unwrap_or(&8)
    }

    fn dynamic(&self, t: &Task) -> u32 {
        match t.priority {
            v if self.media.has(t.tid) => (self.base(t.pid) as i32 + v) as u32,
            15.. => 15,
            ..=-15 => 1,
            v => (self.base(t.pid) as i32 + v).clamp(1, 15) as u32,
        }
    }
}

fn paused() -> Wait {
    Wait { until: None, on: "another thread to resume it".into(), what: Arc::new([]) }
}

/// Entries of a `PS_ATTRIBUTE_LIST`: attribute, size, value, address for the returned length.
pub fn attributes(m: &mut Machine, at: u64) -> Result<Vec<[u64; 4]>, Out> {
    if at == 0 {
        return Ok(vec![]);
    }
    let total = m.cpu.read_u64(at)?;
    if !(8..=8 + 64 * 32).contains(&total) || total % 32 != 8 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let b = m.cpu.read_vec(at + 8, total as usize - 8)?;
    let one = |c: &[u8]| std::array::from_fn(|i| u64::from_le_bytes(c[i * 8..i * 8 + 8].try_into().unwrap()));
    Ok(b.chunks_exact(32).map(one).collect())
}

fn create_thread_ex(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [out, access, at, process, start, arg, flags, _, commit, reserve, list, ..] = *a;
    m.cpu.probe_write(out, 8)?;
    let at = attr(m, at)?;
    let sd = w.brought_sd(m, &at, "Thread")?;
    let list = attributes(m, list)?;
    // everything that can fail comes before the thread exists: a call that hits a guard page is repeated
    probe_attributes(m, &list)?;
    let processors = processors(m, &list)?;
    let pid = w.process(m, process, 2)?;
    let flags = flags as u32;
    // SkipThreadAttach, LoaderWorker, SkipLoaderInit
    let teb = (flags >> 1 & 1) << 3 | (flags >> 4 & 1) << 13 | (flags >> 5 & 1) << 14;
    let (suspended, hidden) = (flags & 1 != 0, flags & 4 != 0);
    let s = Spec { start, arg, reserve, commit, suspended, hidden, flags: teb as u16, given: None };
    w.may_commit(m, pid, commit)?;
    let tid = w.new_thread(m, pid, &s)?;
    let obj = w.tasks[&tid].obj;
    w.objs.get_mut(obj).unwrap().sd = sd;
    w.choose_processors(m, processors, tid);
    let h = w.new_handle(m, obj, access as u32, at.flags);
    m.cpu.write_u64(out, h)?;
    give_attributes(w, m, &list, pid, tid)?;
    if pid != m.pid() {
        m.event(What::Process { text: format!("started a thread in process {pid} at {start:#x}").into() })
    }
    Ok(st::SUCCESS)
}

/// What an attribute list asks for the processors of a new thread.
enum Processors {
    Among(u64),
    Ideal(u32),
}

fn processors(m: &mut Machine, list: &[[u64; 4]]) -> Result<Vec<Processors>, Out> {
    let mut found = vec![];
    for [kind, _, at, _] in list {
        match *kind as u16 {
            12 => found.push(Processors::Among(m.cpu.read_u64(*at)?)),
            14 => found.push(Processors::Ideal(m.cpu.read_u8(at.wrapping_add(2))? as u32)),
            _ => {}
        }
    }
    Ok(found)
}

impl Windows {
    fn choose_processors(&mut self, m: &mut Machine, list: Vec<Processors>, tid: u32) {
        for p in list {
            match p {
                Processors::Among(mask) => {
                    let mask = mask & self.affinity(m, self.tasks[&tid].pid);
                    if mask != 0 {
                        self.set_affinity(m, tid, mask)
                    }
                }
                Processors::Ideal(n) if n < m.cpu.profile.cores => {
                    let t = self.tasks.get_mut(&tid).unwrap();
                    (t.ideal, t.cpu) = (n, place(t.affinity, n))
                }
                Processors::Ideal(_) => {}
            }
        }
    }
}

/// Checks the places that [`give_attributes`] writes to.
pub fn probe_attributes(m: &mut Machine, list: &[[u64; 4]]) -> Result<(), Out> {
    for [kind, size, at, back] in list {
        let len = match *kind as u16 {
            3 => 16,
            4 => 8,
            _ => continue,
        };
        m.cpu.probe_write(*at, len.min(*size as usize))?;
        if *back != 0 {
            m.cpu.probe_write(*back, 8)?
        }
    }
    Ok(())
}

pub fn give_attributes(w: &Windows, m: &mut Machine, list: &[[u64; 4]], pid: u32, tid: u32) -> Result<(), Out> {
    for [kind, size, at, back] in list {
        let b = match *kind as u16 {
            3 => Bytes::new().u64(pid as u64).u64(tid as u64).0,
            4 => w.tasks[&tid].teb.to_le_bytes().to_vec(),
            _ => continue,
        };
        let n = b.len().min(*size as usize);
        m.cpu.write(*at, &b[..n])?;
        if *back != 0 {
            m.cpu.write_u64(*back, n as u64)?
        }
    }
    Ok(())
}

fn create_thread(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [out, access, at, process, client, context, stack, suspended, ..] = *a;
    if context == 0 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    m.cpu.probe_write(out, 8)?;
    if client & 3 != 0 || context & 15 != 0 || stack & 3 != 0 {
        return Err(Out::St(st::DATATYPE_MISALIGNMENT));
    }
    if client != 0 {
        m.cpu.probe_write(client, 16)?
    }
    let mut context = m.cpu.read_vec(context, except::CONTEXT)?;
    // the kernel takes no extended state here
    let flags = u32::from_le_bytes(context[0x30..0x34].try_into().unwrap()) & 0x10_001f;
    context[0x30..0x34].copy_from_slice(&flags.to_le_bytes());
    // INITIAL_TEB: a stack in the format of Windows NT 3, then end, limit and allocation
    let stack = m.cpu.read_vec(stack, 40)?;
    let [old, older, top, limit, low]: [u64; 5] =
        std::array::from_fn(|i| u64::from_le_bytes(stack[i * 8..i * 8 + 8].try_into().unwrap()));
    let at = attr(m, at)?;
    let sd = w.brought_sd(m, &at, "Thread")?;
    m.cpu.write_u64(out, 0)?;
    if old != 0 || older != 0 {
        return Err(Out::St(st::NOT_SUPPORTED));
    }
    if low == 0 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let pid = w.process(m, process, 2)?;
    if w.procs[&pid].bits == 32 || w.proc(m).bits == 32 {
        return unknown("a thread of a 32-bit program on a stack provided by the caller is not supported");
    }
    let given = Some(Given { stack: (low, limit, top), context });
    let tid = w.new_thread(m, pid, &Spec { suspended: suspended as u8 == 1, given, ..Default::default() })?;
    let (obj, start) = (w.tasks[&tid].obj, w.tasks[&tid].start);
    w.objs.get_mut(obj).unwrap().sd = sd;
    let h = w.new_handle(m, obj, access as u32, at.flags);
    m.cpu.write_u64(out, h)?;
    if client != 0 {
        m.cpu.write(client, &Bytes::new().u64(pid as u64).u64(tid as u64).0)?
    }
    if pid != m.pid() {
        m.event(What::Process { text: format!("started a thread in process {pid} at {start:#x}").into() })
    }
    Ok(st::SUCCESS)
}

fn open_thread(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    m.cpu.probe_write(a[0], 8)?;
    let at = attr(m, a[2])?;
    let (pid, tid) = (m.cpu.read_u64(a[3])?, m.cpu.read_u64(a[3] + 8)?);
    let t = w.tasks.get(&(tid as u32 & !3)).filter(|t| !t.ended && tid != 0 && (pid == 0 || t.pid as u64 == pid));
    let obj = t.map(|t| t.obj).ok_or(Out::St(st::INVALID_CID))?;
    let mut access = a[1] as u32;
    if !w.acting(m).may(token::DEBUG) || access == 0 {
        access = w.grant(m, obj, access)?
    }
    let h = w.new_handle(m, obj, access, at.flags);
    m.cpu.write_u64(a[0], h)?;
    Ok(st::SUCCESS)
}

fn next_thread(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let pid = w.process(m, a[0], 0x400)?;
    m.cpu.probe_write(a[5], 8)?;
    let after = if a[1] == 0 { 0 } else { w.thread(m, a[1], 0)? };
    let next = w.tasks.values().find(|t| t.pid == pid && !t.ended && t.tid > after).map(|t| t.obj);
    let obj = next.ok_or(Out::St(st::NO_MORE_ENTRIES))?;
    let access = w.grant(m, obj, a[2] as u32)?;
    let h = w.new_handle(m, obj, access, a[3] as u32);
    m.cpu.write_u64(a[5], h)?;
    Ok(st::SUCCESS)
}

fn terminate(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let me = m.tid();
    let tid = if a[0] == 0 { me } else { w.thread(m, a[0], 1)? };
    if a[0] == 0 && w.tasks.values().filter(|t| t.pid == m.pid() && !t.ended).count() == 1 {
        return Err(Out::St(st::CANT_TERMINATE_SELF));
    }
    w.end_thread(m, tid, a[1] as u32);
    if tid == me {
        return Err(Out::Set);
    }
    Ok(st::SUCCESS)
}

fn suspend(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let tid = w.thread(m, a[0], 2)?;
    if a[1] != 0 {
        m.cpu.probe_write(a[1], 4)?;
    }
    let n = w.pause(m, tid)?;
    if a[1] != 0 {
        m.cpu.write_u32(a[1], n)?;
    }
    if tid != m.tid() {
        return Ok(st::SUCCESS);
    }
    let out = w.sleep(m, Kind::Delay, false, None, "another thread to resume it".into());
    let x = w.task(m).wait.as_mut().unwrap();
    Arc::make_mut(x).done = Some(st::SUCCESS);
    Err(out)
}

fn resume(w: &mut Windows, m: &mut Machine, a: &A, alert: bool) -> R {
    let tid = w.thread(m, a[0], 2)?;
    if a[1] != 0 {
        m.cpu.probe_write(a[1], 4)?;
    }
    if alert {
        w.alert_thread(m, tid)
    }
    let n = if w.tasks[&tid].ended { 0 } else { w.unpause(m, tid)? };
    if a[1] != 0 {
        m.cpu.write_u32(a[1], n)?;
    }
    Ok(st::SUCCESS)
}

impl Windows {
    fn alert_thread(&mut self, m: &mut Machine, tid: u32) {
        if !self.wake_alertable(m, tid, st::ALERTED) {
            if let Some(t) = self.tasks.get_mut(&tid) {
                t.alerted = true
            }
        }
    }
}

fn alert(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let tid = w.thread(m, a[0], 4)?;
    w.alert_thread(m, tid);
    Ok(st::SUCCESS)
}

fn test_alert(w: &mut Windows, m: &mut Machine, _: &A) -> R {
    let t = w.task(m);
    if std::mem::take(&mut t.alerted) {
        return Ok(st::ALERTED);
    }
    if t.apcs.is_empty() {
        return Ok(st::SUCCESS);
    }
    m.cpu.regs.r[0] = 0;
    w.deliver_apc(m);
    Err(Out::Set)
}

/// The form in which a call for 32-bit code gets to `KiUserApcDispatcher`, which gives it to
/// `wow64.dll` then.
fn wrapped(routine: u64) -> u64 {
    routine.wrapping_neg() << 2
}

fn unwrapped(routine: u64) -> u64 {
    ((routine as i64 >> 2) as u64).wrapping_neg()
}

impl Windows {
    /// `PsWrapApcWow64Thread`, with the address of the variable that holds the routine.
    pub fn wrap_apc(&self, m: &mut Machine, at: u64) {
        let mut b = [0; 8];
        if self.procs.get(&m.thread().space).is_some_and(|p| p.bits == 32) && m.cpu.peek(at, &mut b) == 8 {
            m.cpu.poke(at, &wrapped(u64::from_le_bytes(b)).to_le_bytes());
        }
    }
}

fn queue(w: &mut Windows, m: &mut Machine, [h, reserve]: [u64; 2], x: [u64; 4], flags: u32) -> R {
    if flags & !(SPECIAL | WITH_CONTEXT) != 0 || flags & SPECIAL != 0 && reserve != 0 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let tid = w.thread(m, h, 0x10)?;
    let (pid, ended) = (w.tasks[&tid].pid, w.tasks[&tid].ended);
    // 32-bit code does not run in a 64-bit program
    let wide = w.procs.get(&pid).is_some_and(|p| p.bits == 64);
    if wide && w.proc(m).bits == 32 && unwrapped(x[0]) <= u32::MAX as u64 {
        return Err(Out::St(st::INVALID_HANDLE));
    }
    if reserve != 0 {
        w.need(m, reserve, "UserApcReserve", 2)?;
    }
    if ended {
        return Err(Out::St(st::UNSUCCESSFUL));
    }
    if pid != m.pid() {
        let narrow = Some(unwrapped(x[0])).filter(|a| !wide && *a <= u32::MAX as u64);
        let code = narrow.unwrap_or(x[0]);
        m.event(What::Process { text: format!("queued a call of {code:#x} for thread {tid} in process {pid}").into() })
    }
    let a = Apc { routine: x[0], args: [x[1], x[2], x[3]], special: flags & SPECIAL != 0 };
    w.queue_call(m, tid, a, flags & WITH_CONTEXT != 0);
    Ok(st::SUCCESS)
}

fn query(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, class, buf, size, needed, ..] = *a;
    query_start(m, class as u32 == 17, buf, needed)?;
    if info::gap(info::THREAD_GAPS, class as u32) {
        return Err(Out::St(st::INVALID_INFO_CLASS));
    }
    let tid = match sizes::before(m, Of::Thread, h, [class as u32, size as u32], needed)? {
        Some(right) => w.thread(m, h, right)?,
        None => m.tid(),
    };
    let t = w.tasks[&tid].clone();
    let now = m.unix();
    let b = match class as u32 {
        c if t.kept.contains_key(&c) => t.kept[&c].clone(),
        54 | 55 if t.kept.contains_key(&[22, 24][(class as u32 - 54) as usize]) => {
            t.kept[&[22, 24][(class as u32 - 54) as usize]].clone()
        }
        0 => {
            let code = if t.ended { t.exit } else { st::PENDING };
            let b = Bytes::new().u32(code).u32(0).u64(t.teb).u64(t.pid as u64).u64(tid as u64);
            b.u64(t.affinity).u32(w.dynamic(&t)).u32(t.priority as u32).0
        }
        1 => {
            let run = w.thread_time(m, tid) / 100;
            let end = if t.ended { filetime(now) } else { 0 };
            Bytes::new()
                .u64(filetime(t.started))
                .u64(end)
                .u64(run / 9 / 156_250 * 156_250)
                .u64(run / 156_250 * 156_250)
                .0
        }
        9 => t.start.to_le_bytes().to_vec(),
        12 => {
            let n = w.tasks.values().filter(|x| x.pid == t.pid && !x.ended).count();
            ((n == 1) as u32).to_le_bytes().to_vec()
        }
        // ThreadPriorityBoost, nonzero means disabled
        14 => vec![0; 4],
        16 => vec![0; 4],
        17 => vec![t.hidden as u8],
        11 | 39 => vec![0; 8],
        18 | 42 | 43 | 45 => vec![0; 4],
        23 => Bytes::new().u64(m.cpu.profile.cycles(w.thread_time(m, tid) * TSC_PER_NS)).u64(0).0,
        20 => vec![0; 4],
        22 | 54 => 2u32.to_le_bytes().to_vec(),
        24 | 36 | 55 => 5u32.to_le_bytes().to_vec(),
        25 => w.dynamic(&t).to_le_bytes().to_vec(),
        32 => vec![0],
        34 => vec![1],
        // ThreadSystemThreadInformation
        40 => {
            let run = w.thread_time(m, tid) / 100;
            let b = Bytes::new()
                .u64(run / 9 / 156_250 * 156_250)
                .u64(run / 156_250 * 156_250)
                .u64(filetime(t.started))
                .u32(0)
                .u32(0);
            b.u64(t.start)
                .u64(t.pid as u64)
                .u64(tid as u64)
                .u32(w.dynamic(&t))
                .u32(w.base(t.pid))
                .u32(7)
                .u32(2)
                .u32(0)
                .u32(0)
                .0
        }
        // ThreadTebInformation: destination, offset and length within the TEB
        26 => {
            let [to, what] = [m.cpu.read_u64(buf)?, m.cpu.read_u64(buf + 8)?];
            let (off, len) = (what as u32 as u64, what >> 32);
            if len == 0 || off + len > TEB {
                return Err(Out::St(st::INVALID_PARAMETER));
            }
            let b = w.inside(m, t.pid, |_, m| m.cpu.read_vec(t.teb + off, len as usize))?;
            m.cpu.write(to, &b)?;
            return Ok(st::SUCCESS);
        }
        29 => {
            if size as u32 as usize != wow::CONTEXT32 {
                return Err(Out::St(st::INFO_LENGTH_MISMATCH));
            }
            if w.procs.get(&t.pid).is_none_or(|p| p.bits != 32) {
                return Err(Out::St(st::INVALID_PARAMETER));
            }
            return w.context32(m, tid, buf);
        }
        30 | 41 => Bytes::new().u64(t.affinity).u64(0).0,
        33 => (t.ideal << 16).to_le_bytes().to_vec(),
        49 if size as u32 >= 4 && m.cpu.read_u32(buf)? != 1 => return Err(Out::St(st::INVALID_PARAMETER)),
        49 if size as u32 != 12 => {
            if needed != 0 {
                m.cpu.write_u32(needed, 12)?
            }
            return Err(Out::St(st::INFO_LENGTH_MISMATCH));
        }
        49 => Bytes::new().u32(1).u32(0).u32(0).0,
        // ThreadWorkOnBehalfTicket, opaque to programs
        44 if tid != m.tid() => return Err(Out::St(st::INVALID_PARAMETER)),
        44 => Bytes::new().u32(tid ^ 0x5bd1_e995).u32(t.started as u32).u32(1).u32(0).0,
        57 => 0x6e_0000u64.to_le_bytes().to_vec(),
        35 => t.suspended.to_le_bytes().to_vec(),
        37 => rpc::uuid("7c1de3a0-35bb-11f0-9a4e-60452ee1b7d3").to_vec(),
        59 => Bytes::new().u32(1).u32(1).0,
        6 => return Err(Out::St(st::NOT_IMPLEMENTED)),
        21 if !matches!(size as u32, 16 | 24) => return Err(Out::St(st::INFO_LENGTH_MISMATCH)),
        21 if tid == m.tid() => return Err(Out::St(st::INVALID_PARAMETER)),
        58 if m.cpu.read_vec(buf.wrapping_add(4), 12)? == [0; 12] => return Err(Out::St(st::INVALID_PARAMETER)),
        38 => {
            let s = to_wide(&t.name);
            Bytes::new()
                .u16(s.len() as u16)
                .u16(s.len() as u16)
                .u32(0)
                .u64(if s.is_empty() { 0 } else { buf.wrapping_add(16) })
                .raw(&s)
                .0
        }
        c => return unknown(format!("unsupported thread information class {c}")),
    };
    if class as u32 == 38 && (size as u32 as usize) < b.len() {
        if needed != 0 {
            m.cpu.write_u32(needed, b.len() as u32)?;
        }
        return Err(Out::St(st::BUFFER_TOO_SMALL));
    }
    answer(m, Of::Thread, class as u32, [buf, size, needed], &b)
}

fn set(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, class, buf, size, ..] = *a;
    let (class, size) = (class as u32, size as u32);
    let right = sizes::before_set(sizes::Of::Thread, h, class, size)?;
    let tid = w.thread(m, h, right)?;
    let need = |n: u32| if size == n { Ok(()) } else { Err(Out::St(st::INFO_LENGTH_MISMATCH)) };
    match class {
        29 => {
            need(wow::CONTEXT32 as u32)?;
            w.thread(m, h, 0x10)?;
            let pid = w.tasks[&tid].pid;
            if w.procs.get(&pid).is_none_or(|p| p.bits != 32) {
                return Err(Out::St(st::INVALID_PARAMETER));
            }
            if pid != m.pid() {
                m.event(What::Process {
                    text: format!("set the 32 bit registers of thread {tid} in process {pid}").into(),
                })
            }
            return w.set_context32(m, tid, buf);
        }
        2 | 25 => {
            need(4)?;
            let v = m.cpu.read_u32(buf)?;
            if !(1..=31).contains(&v) {
                return Err(Out::St(st::INVALID_PARAMETER));
            }
            if v > 15 {
                return Err(Out::St(st::PRIVILEGE_NOT_HELD));
            }
            if class == 25 {
                let base = w.base(w.tasks[&tid].pid);
                w.tasks.get_mut(&tid).unwrap().priority = v as i32 - base as i32
            }
        }
        3 => {
            need(4)?;
            let v = m.cpu.read_u32(buf)? as i32;
            if !matches!(v, -2..=2 | -16 | 16) && !(w.base(w.tasks[&tid].pid) == 24 && (-7..=6).contains(&v)) {
                return Err(Out::St(st::INVALID_PARAMETER));
            }
            w.tasks.get_mut(&tid).unwrap().priority = v
        }
        4 | 30 => {
            need(if class == 4 { 8 } else { 16 })?;
            let b = m.cpu.read_vec(buf, size as usize)?;
            let v = u64::from_le_bytes(b[..8].try_into().unwrap());
            if v == 0 || v & !w.affinity(m, w.tasks[&tid].pid) != 0 || b[8..].iter().any(|b| *b != 0) {
                return Err(Out::St(st::INVALID_PARAMETER));
            }
            w.set_affinity(m, tid, v)
        }
        5 => {
            need(8)?;
            let v = m.cpu.read_u64(buf)?;
            let new = match v {
                0 => None,
                h => {
                    let o = w.need(m, h, "Token", 4)?;
                    let t = kind_of!(w, o, Ob::Token(t) => t.clone())?;
                    if t.primary {
                        return Err(Out::St(st::BAD_TOKEN_TYPE));
                    }
                    w.hold(o);
                    Some((o, 0x000f_01ff))
                }
            };
            let old = std::mem::replace(&mut w.tasks.get_mut(&tid).unwrap().token, new);
            if let Some((o, _)) = old {
                w.unref(m, o)
            }
        }
        // ThreadZeroTlsCell
        10 => {
            need(4)?;
            let slot = m.cpu.read_u32(buf)? as u64;
            let pid = w.tasks[&tid].pid;
            let (block, slots, more, len) =
                if w.procs[&pid].bits == 32 { (0x2000, 0xe10, 0xf94, 4) } else { (0, 0x1480, 0x1780, 8) };
            for t in w.tasks.values().filter(|t| t.pid == pid && !t.ended).map(|t| t.teb + block).collect::<Vec<_>>() {
                let zero = &[0; 8][..len as usize];
                if slot < 64 {
                    m.cpu.poke(t + slots + slot * len, zero);
                } else if slot < 64 + 1024 {
                    let more = m.cpu.read_n(t + more, len as usize).unwrap_or(0);
                    if more != 0 {
                        m.cpu.poke(more + (slot - 64) * len, zero);
                    }
                }
            }
        }
        13 | 33 => {
            need(4)?;
            let v = m.cpu.read_u32(buf)?;
            let (n, asks) = if class == 13 { (v, v == 64) } else { (v >> 16 & 0xff, false) };
            let most = if class == 13 { 64 } else { m.cpu.profile.cores };
            if !asks && (n >= most || class == 33 && v as u16 != 0) {
                return Err(Out::St(st::INVALID_PARAMETER));
            }
            if class == 33 {
                m.cpu.probe_write(buf, 4)?
            }
            let t = w.tasks.get_mut(&tid).unwrap();
            let old = t.ideal;
            if !asks && n < m.cpu.profile.cores {
                t.ideal = n;
                t.cpu = place(t.affinity, n);
                w.on_processor(m, m.tid())
            }
            if class == 13 {
                return Ok(old);
            }
            m.cpu.write_u32(buf, old << 16)?
        }
        14 => {
            need(4)?;
            let off = m.cpu.read_u32(buf)? != 0;
            w.tasks.get_mut(&tid).unwrap().kept.insert(class, vec![off as u8, 0, 0, 0]);
        }
        22 | 24 => {
            need(4)?;
            let v = m.cpu.read_u32(buf)?;
            match (class, v) {
                (22, 0..=2) | (24, 1..=5) => {}
                (22, 3) => return Err(Out::St(st::PRIVILEGE_NOT_HELD)),
                _ => return Err(Out::St(st::INVALID_PARAMETER)),
            }
            w.tasks.get_mut(&tid).unwrap().kept.insert(class, v.to_le_bytes().to_vec());
        }
        7 => need(4)?,
        17 => {
            if size != 0 {
                return Err(Out::St(st::INFO_LENGTH_MISMATCH));
            }
            w.tasks.get_mut(&tid).unwrap().hidden = true
        }
        39 | 46 | 49 | 53 | 56 | 57 => {
            if size == 0 && class != 39 {
                return Err(Out::St(st::INFO_LENGTH_MISMATCH));
            }
            if size > 8 && class == 39 {
                return Err(Out::St(st::CPU_SET_INVALID));
            }
            let b = m.cpu.read_vec(buf, size.min(256) as usize)?;
            w.tasks.get_mut(&tid).unwrap().kept.insert(class, b);
        }
        42 if size == 4 && w.guard(m.pid(), guard::CODE) & 3 == 3 && m.cpu.read_u32(buf)? == 1 => {
            w.tasks.get_mut(&tid).unwrap().kept.insert(class, vec![1, 0, 0, 0]);
        }
        44 => need(8)?,
        42 => return Err(Out::St(st::INVALID_PARAMETER)),
        38 => {
            need(16)?;
            w.tasks.get_mut(&tid).unwrap().name = text(m, buf)?.into()
        }
        c => return unknown(format!("setting thread information class {c} is not supported")),
    }
    Ok(st::SUCCESS)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::machine::Os;
    use crate::world::World;
    use pretend_core::mem::{Mem, R, W};

    /// Two pages that the program can write, followed by one that it can only read.
    pub(crate) const ROOM: u64 = 0x10_0000;
    pub(crate) const FIXED: u64 = ROOM + 0x2000;
    pub(crate) const NOWHERE: u64 = 0x4000;
    const LIST: u64 = ROOM + 0x1000;
    const TEBS: u64 = 0x5000_0000;

    /// A process without an image, with one thread that is running.
    pub(crate) fn running() -> (Windows, Machine) {
        let mut mem = Mem::new();
        mem.map_zero(ROOM, 0x2000, R | W);
        mem.map_zero(FIXED, 0x1000, R);
        let mut m = Machine::new(mem, Os::Bare, World::new(true));
        let mut w = Windows::default();
        let pid = w.new_id();
        (m.sys.threads[0].pid, m.sys.threads[0].space) = (pid, pid);
        let token = w.new_obj(Ob::Token(Arc::new(token::Token::user(&m.sys.world.me, 0x3_e7a1))));
        let obj = w.new_obj(Ob::Process(pid));
        w.hold(token);
        w.hold(obj);
        w.procs.insert(pid, Proc { tebs: TEBS, ..Proc::empty(pid, 0, obj, token, 0) });
        mm::reserve(&mut m, TEBS, 0x20_0000);
        w.new_thread(&mut m, pid, &Spec { start: ROOM, ..Default::default() }).ok().unwrap();
        m.sys.threads.remove(0);
        m.cpu.regs = (*m.sys.threads[0].regs).clone();
        (w, m)
    }

    pub(crate) fn args(first: &[u64]) -> A {
        let mut a = [0; MAX_ARGS];
        a[..first.len()].copy_from_slice(first);
        a
    }

    pub(crate) fn put_list(m: &mut Machine, at: u64, list: &[[u64; 4]]) {
        let b = list.iter().flatten().fold(Bytes::new().u64(8 + 32 * list.len() as u64), |b, v| b.u64(*v));
        m.cpu.write(at, &b.0).unwrap()
    }

    /// Everything that a call can leave behind: objects, processes, threads, handles, threads and
    /// memories of the machine, and regions of the current memory.
    pub(crate) fn counts(w: &Windows, m: &Machine) -> [usize; 7] {
        let handles = w.procs.values().map(|p| p.handles.len()).sum();
        let regions = m.cpu.mem.regions().count();
        [w.objs.len(), w.procs.len(), w.tasks.len(), handles, m.sys.threads.len(), m.sys.parked.len(), regions]
    }

    fn create(w: &mut Windows, m: &mut Machine, out: u64, list: &[[u64; 4]]) -> R {
        put_list(m, LIST, list);
        create_thread_ex(w, m, &args(&[out, 0x1f_ffff, 0, u64::MAX, ROOM, 0, 0, 0, 0, 0, LIST]))
    }

    #[test]
    fn a_thread_starts_only_if_all_results_can_be_returned() {
        let (mut w, mut m) = running();
        let before = counts(&w, &m);
        for (what, out, list) in [
            ("handle", FIXED, vec![]),
            ("client ID", ROOM, vec![[3, 16, NOWHERE, 0]]),
            ("address of the TEB", ROOM, vec![[4, 8, FIXED, 0]]),
            ("length", ROOM, vec![[4, 8, ROOM + 8, NOWHERE]]),
            ("processors", ROOM, vec![[12, 16, NOWHERE, 0]]),
            ("ideal processor", ROOM, vec![[14, 4, NOWHERE, 0]]),
        ] {
            assert!(matches!(create(&mut w, &mut m, out, &list), Err(Out::Fault(_))), "{what}");
            assert_eq!(counts(&w, &m), before, "{what}")
        }

        let (mask, ideal) = (ROOM + 0x100, ROOM + 0x110);
        m.cpu.write_u64(mask, 2).unwrap();
        m.cpu.write(ideal, &[0, 0, 1, 0]).unwrap();
        let list = [[3, 16, ROOM + 8, ROOM + 0x18], [4, 8, ROOM + 0x20, 0], [12, 16, mask, 0], [14, 4, ideal, 0]];
        assert!(matches!(create(&mut w, &mut m, ROOM, &list), Ok(st::SUCCESS)));
        let t = w.tasks.last_key_value().unwrap().1.clone();
        let got: [u64; 5] = std::array::from_fn(|i| m.cpu.read_u64(ROOM + i as u64 * 8).unwrap());
        assert_eq!(got[1..], [t.pid as u64, t.tid as u64, 16, t.teb]);
        assert_eq!(w.thread(&m, got[0], 0).ok(), Some(t.tid));
        assert_eq!((t.affinity, t.ideal, t.cpu), (2, 1, 1))
    }

    #[test]
    fn a_thread_that_does_not_fit_gives_its_memory_back() {
        let (mut w, mut m) = running();
        let pid = m.pid();
        let most = std::mem::replace(&mut m.cpu.mem.max_pages, 0);
        let s = Spec { start: ROOM, reserve: 0x10_0000, commit: 0x1000, ..Default::default() };
        assert!(matches!(w.new_thread(&mut m, pid, &s), Err(Out::Fault(_))));
        m.cpu.mem.max_pages = most;
        let tid = w.new_thread(&mut m, pid, &s).ok().unwrap();
        assert_eq!(w.tasks[&tid].teb, TEBS + TEB);

        // a 32-bit program needs two stacks, and only the first one fits into the hole
        w.procs.get_mut(&pid).unwrap().bits = 32;
        const HOLE: u64 = 0x6000_0000;
        let hole = |m: &Machine, len| m.cpu.mem.find_free(mm::GRAIN, 1 << 31, len, mm::GRAIN);
        for len in (16..=30).rev().map(|n| 1 << n) {
            while let Some(at) = hole(&m, len) {
                mm::reserve(&mut m, at, len)
            }
        }
        m.cpu.unmap(HOLE, s.reserve);
        assert!(matches!(w.new_thread(&mut m, pid, &s), Err(Out::St(st::NO_MEMORY))));
        assert_eq!(hole(&m, s.reserve), Some(HOLE))
    }

    #[test]
    fn the_ideal_processor_changes_only_if_the_old_one_can_be_returned() {
        let (mut w, mut m) = running();
        let tid = m.tid();
        w.tasks.get_mut(&tid).unwrap().ideal = 1;
        let mut call = |w: &mut Windows, at| set(w, &mut m, &args(&[u64::MAX - 1, 33, at, 4]));
        assert!(matches!(call(&mut w, FIXED), Err(Out::Fault(_))));
        assert_eq!(w.tasks[&tid].ideal, 1);
        assert!(matches!(call(&mut w, ROOM), Ok(st::SUCCESS)));
        assert_eq!((w.tasks[&tid].ideal, m.cpu.read_u32(ROOM).unwrap()), (0, 1 << 16))
    }

    #[test]
    fn a_thread_runs_on_the_stack_of_its_creator() {
        const STACK: u64 = 0x7000_0000;
        const CLIENT: u64 = ROOM + 0x10;
        const FIRST: u64 = ROOM + 0x100;
        const GIVEN: u64 = ROOM + 0x800;
        let (mut w, mut m) = running();
        let (limit, top) = (STACK + 0xf_0000, STACK + 0x10_0000);
        mm::reserve(&mut m, STACK, 0x10_0000);
        mm::commit(&mut m, limit, top, mm::READWRITE);
        let mut r = m.cpu.regs.clone();
        (r.pc, r.r[RSP as usize], r.r[RCX as usize], r.r[RBX as usize]) = (0x1234, top - 0x101, 0x5678, 0x9abc);
        m.cpu.write(FIRST, &context(&r, CONTROL | 0x1b)).unwrap();
        let teb = |old: u64, low: u64| Bytes::new().u64(old).u64(0).u64(top).u64(limit).u64(low).0;
        let a = args(&[ROOM, 0x1f_ffff, 0, u64::MAX, CLIENT, FIRST, GIVEN, 1]);
        let before = counts(&w, &m);
        for (old, low, status) in [(1, STACK, st::NOT_SUPPORTED), (0, 0, st::INVALID_PARAMETER)] {
            m.cpu.write(GIVEN, &teb(old, low)).unwrap();
            assert!(matches!(create_thread(&mut w, &mut m, &a), Err(Out::St(s)) if s == status));
            assert_eq!(counts(&w, &m), before)
        }

        m.cpu.write(GIVEN, &teb(0, STACK)).unwrap();
        assert!(matches!(create_thread(&mut w, &mut m, &a), Ok(st::SUCCESS)));
        let [h, pid, tid] = [ROOM, CLIENT, CLIENT + 8].map(|at| m.cpu.read_u64(at).unwrap());
        assert_eq!((w.thread(&m, h, 0).ok(), pid as u32), (Some(tid as u32), m.pid()));
        let t = w.tasks[&(tid as u32)].clone();
        assert_eq!((t.start, t.suspended), (0x5678, 1));
        assert_eq!([8, 0x10, 0x1478].map(|at| m.cpu.read_u64(t.teb + at).unwrap()), [top, limit, STACK]);
        let r = &m.sys.threads.last().unwrap().regs;
        assert_eq!((r.pc, r.r[RSP as usize], r.r[RBX as usize]), (0x1234, top - 0x110 - 0x28, 0x9abc));
        assert_eq!(r.r[GSB as usize], t.teb);
        w.end_thread(&mut m, t.tid, 0);
        assert_eq!(m.cpu.mem.region(STACK).map(|r| r.base), Some(STACK))
    }

    #[test]
    fn a_special_call_interrupts_32_bit_code_and_lets_no_other_follow() {
        const TOP: u64 = ROOM + 0x1f00;
        let (mut w, mut m) = running();
        let tid = m.tid();
        for (routine, special) in [(1, false), (2, true), (3, true)] {
            w.queue_apc(&mut m, tid, Apc { routine, args: [0; 3], special })
        }
        // the second special call follows the first one, the normal one waits
        for (routine, flags, left) in [(2, 3, 2), (3, 2, 1), (1, 3, 0)] {
            m.cpu.regs.bits = 32;
            m.cpu.regs.r[RSP as usize] = 7 << 32 | TOP;
            w.special_apcs(&mut m);
            if routine == 1 {
                assert_eq!((w.tasks[&tid].apcs.len(), m.cpu.regs.bits), (1, 32));
                w.deliver_apc(&mut m)
            }
            assert_eq!(w.tasks[&tid].apcs.len(), left);
            let at = m.cpu.regs.r[RSP as usize];
            assert!(m.cpu.regs.bits == 64 && at < TOP);
            assert_eq!(m.cpu.read_u64(at + 0x18).unwrap(), routine);
            assert_eq!(m.cpu.read_u32(at + 0x4f4).unwrap(), flags);
            assert_eq!(m.cpu.read_u64(at + 0x530 + 24).unwrap(), TOP)
        }
    }

    #[test]
    fn a_call_gets_the_registers_that_it_interrupts() {
        const TOP: u64 = ROOM + 0x1f00;
        let (mut w, mut m) = running();
        (m.cpu.regs.pc, m.cpu.regs.r[RSP as usize]) = (0x1234, TOP);
        let r = queue(&mut w, &mut m, [u64::MAX - 1, 0], [ROOM, 1, 2, 3], SPECIAL | WITH_CONTEXT);
        assert!(matches!(r, Ok(st::SUCCESS)));
        // the code of a driver is not interrupted
        let user = std::mem::replace(&mut m.cpu.regs.mode, pretend_core::arch::mode::KERNEL);
        w.special_apcs(&mut m);
        assert_eq!(m.cpu.regs.pc, 0x1234);
        m.cpu.regs.mode = user;
        w.special_apcs(&mut m);
        let at = m.cpu.regs.r[RSP as usize];
        let mut get = |place: u64| m.cpu.read_u64(at + place).unwrap();
        assert_eq!([0, 8, 0x10, 0x18, 0x20].map(&mut get), [1, at + 0x510, 3, ROOM, 4]);
        assert_eq!([0x510, 0x518, 0x98, 0xf8].map(get), [2, at, TOP, 0x1234])
    }

    #[test]
    fn calls_for_32_bit_code_are_wrapped() {
        const CODE: u64 = 0x40_1000;
        let (mut w, mut m) = running();
        assert_eq!((wrapped(CODE), unwrapped(wrapped(CODE))), (0xffff_ffff_feff_c000, CODE));
        let pid = m.pid();
        for (bits, after) in [(64, CODE), (32, wrapped(CODE))] {
            w.procs.get_mut(&pid).unwrap().bits = bits;
            m.cpu.write_u64(ROOM, CODE).unwrap();
            w.wrap_apc(&mut m, ROOM);
            assert_eq!(m.cpu.read_u64(ROOM).unwrap(), after)
        }
    }

    #[test]
    fn a_call_is_refused_where_windows_refuses_it() {
        let (mut w, mut m) = running();
        let pid = m.pid();
        let tid = w.new_thread(&mut m, pid, &Spec { start: ROOM, ..Default::default() }).ok().unwrap();
        let other = w.new_id();
        let (obj, token) = (w.new_obj(Ob::Process(other)), w.procs[&pid].token);
        w.procs.insert(other, Proc::empty(other, pid, obj, token, 0));
        w.tasks.get_mut(&tid).unwrap().pid = other;
        w.procs.get_mut(&pid).unwrap().bits = 32;
        let thread = w.tasks[&tid].obj;
        let h = w.new_handle(&m, thread, 0x1f_ffff, 0);
        for (reserve, routine, flags, status) in [
            (0, ROOM << 20, 2, st::INVALID_PARAMETER),
            (h, ROOM << 20, SPECIAL, st::INVALID_PARAMETER),
            (2, ROOM << 20, 0, st::INVALID_HANDLE),
            (0, wrapped(ROOM), 0, st::INVALID_HANDLE),
        ] {
            let r = queue(&mut w, &mut m, [h, reserve], [routine, 0, 0, 0], flags);
            assert!(matches!(r, Err(Out::St(s)) if s == status), "{reserve:x} {routine:x} {flags}");
            assert!(w.tasks[&tid].apcs.is_empty())
        }
        assert!(matches!(queue(&mut w, &mut m, [h, 0], [ROOM << 20, 0, 0, 0], SPECIAL), Ok(st::SUCCESS)));
        assert!(w.tasks[&tid].apcs[0].0.special)
    }
}
