//! Calls into drivers and back, waits, processors, DPCs and APCs. The registers of a thread are
//! saved in a [`Frame`], and all state is plain data so that the machine can be copied at any
//! moment.

use super::*;
use pretend_core::x86sys;

const TF: u64 = 0x100;
/// Offset of `KAPC.NormalRoutine`.
const NORMAL: u64 = 0x30;
pub const IF: u64 = 0x200;

/// Whether `KAPC.ApcMode` says that the normal routine runs in the program.
pub fn is_user_apc(m: &Machine, apc: u64) -> bool {
    peek_n(m, apc.wrapping_add(0x51), 1) != 0
}

/// Special APCs, which have no normal routine, and the kernel routines of user APCs also run inside a critical region.
fn ignores_region(m: &Machine, apc: u64) -> bool {
    peek_n(m, apc.wrapping_add(NORMAL), 8) == 0 || is_user_apc(m, apc)
}

fn has_job(w: &mut Windows, m: &mut Machine, _: &[u64]) -> Ans {
    let me = w.ke().worker;
    Ok((!w.ke().jobs.is_empty() || w.is_to_tell(m, me)) as u64)
}

pub fn next_job(w: &mut Windows, m: &mut Machine, _: &[u64]) -> Ans {
    let me = m.tid();
    if w.is_to_tell(m, me) {
        return w.tell_news(m);
    }
    w.k().busy = (m.now(), 0);
    let Some(j) = w.k().jobs.pop_front() else {
        return Err(w.sleep_until_ready(
            m,
            None,
            kernel_step!(has_job),
            kernel_step!(next_job),
            &[],
            "queued system work".into(),
        ));
    };
    let mut data = j.data.to_vec();
    if !j.text.is_empty() {
        data.insert(0, w.keep_text(&j.text))
    }
    j.act.0(w, m, &data)
}

impl Frame {
    pub fn below(&self, sp: u64, low: u64) -> bool {
        self.sp < sp && self.sp >= low
    }
}

/// Size of a `KTRAP_FRAME`.
pub const TRAP: u64 = 0x190;
pub fn trap_frame(m: &mut Machine, at: u64, r: &Regs) {
    let mut b = vec![0u8; TRAP as usize];
    let mut put = |o: usize, v: u64| b[o..o + 8].copy_from_slice(&v.to_le_bytes());
    for (o, i) in [
        (0x30, RAX),
        (0x38, RCX),
        (0x40, RDX),
        (0x48, 8),
        (0x50, 9),
        (0x58, 10),
        (0x60, 11),
        (0x140, RBX),
        (0x148, RDI),
        (0x150, RSI),
        (0x158, RBP),
        (0x180, RSP),
    ] {
        put(o, r.r[i as usize])
    }
    put(0x168, r.pc);
    put(0x170, r.seg[1] as u64);
    put(0x178, r.eflags());
    put(0x188, r.seg[2] as u64);
    b[0x28] = (r.mode & pretend_core::arch::mode::KERNEL == 0) as u8;
    b[0x29] = r.sys[sys::CR8] as u8;
    b[0x2c..0x30].copy_from_slice(&r.mxcsr.to_le_bytes());
    for i in 0..6 {
        b[0x70 + i * 16..0x80 + i * 16].copy_from_slice(&r.v[i].bytes()[..16])
    }
    m.cpu.poke(at, &b);
}

impl Windows {
    pub fn after_kernel_call(&mut self, m: &mut Machine) {
        if !self.ke().misc.news.is_empty() {
            m.yield_now()
        }
    }

    pub fn add_job(&mut self, m: &mut Machine, act: Act, text: &str, data: &[u64]) {
        if self.ke().jobs.len() >= 100_000 {
            return self.say_once(
                m,
                "100,000 operations are already queued for the system, further ones are dropped".into(),
                Sure::Partial,
            );
        }
        self.k().jobs.push_back(Job { act: Work(act), text: text.into(), data: data.into() });
        m.yield_now()
    }

    pub fn job_done(&mut self, m: &mut Machine) -> Ans {
        let here = (m.tid(), self.side(m).frames.len() as u32);
        if let Some(i) = self.ke().misc.inside.iter().rposition(|i| (i.0, i.1) == here) {
            let (_, _, then, data) = self.k().misc.inside.remove(i);
            return (then.0)(self, m, &data);
        }
        if m.tid() != self.ke().worker {
            return self.as_before(m);
        }
        // start the next job from the scheduler, so that short jobs do not pile up on the stack
        m.yield_now();
        Err(self.sleep_until_ready(
            m,
            None,
            kernel_step!(has_job),
            kernel_step!(next_job),
            &[],
            "queued system work".into(),
        ))
    }

    pub fn ends_early(&mut self, m: &mut Machine) -> bool {
        let Some(s) = self.ke().sides.get(&m.tid()) else { return false };
        let here = (m.tid(), s.frames.len() as u32);
        here == (self.ke().worker, 0) || self.ke().misc.inside.iter().any(|i| (i.0, i.1) == here)
    }

    pub fn keep_text(&mut self, t: &str) -> u64 {
        let l = &mut self.k().misc.texts;
        let l = Arc::make_mut(l);
        if let Some(i) = l.iter().position(|x| &**x == t) {
            return i as u64;
        }
        l.push(t.into());
        l.len() as u64 - 1
    }

    pub fn kept_text(&self, n: u64) -> Arc<str> {
        self.ke().misc.texts.get(n as usize).cloned().unwrap_or_else(|| "".into())
    }

    pub fn kernel_regs(&self, core: usize) -> Regs {
        let c = &self.ke().cores[core];
        let mut r = Regs { bits: 64, ..Default::default() };
        r.sys = c.regs.as_ref().map_or(Default::default(), |r| r.sys.clone());
        r.sys[sys::CR8] = PASSIVE;
        r.seg = [0x2b, 0x10, 0x18, 0x2b, 0x53, 0x2b];
        r.mode = pretend_core::arch::mode::KERNEL;
        r.r[GSB as usize] = c.pcr;
        r.mxcsr = 0x1f80;
        r.x87.cw = 0x27f;
        x86sys::refresh_regs(&mut r);
        r.set_eflags(IF);
        r
    }

    pub fn in_kernel(m: &Machine) -> bool {
        m.cpu.regs.mode & pretend_core::arch::mode::KERNEL != 0
    }

    fn site(&self, name: &str) -> Site {
        let k = self.ke();
        k.sites.get(name).or_else(|| k.sites.values().next()).cloned().unwrap_or(Site {
            back: k.layout.nt + 0x20_0000,
            room: 0x88,
            ..Default::default()
        })
    }

    fn idle_below(&mut self, m: &mut Machine, top: u64) -> (u64, u64) {
        self.below(m, &["KiIdleLoop", "KiRetireDpcList"], top, 0)
    }

    /// Stores the security cookie in a function's frame, because its handler checks it during
    /// unwinding.
    fn keep_cookie(&self, m: &mut Machine, s: &Site, base: u64) {
        if let Some(c) = s.cookie {
            let up = s.frame.map_or(0, |f| f.1 as u64);
            let v = self.symbol("__security_cookie").map_or(0, |a| peek_n(m, a, 8)) ^ base.wrapping_add(up);
            m.cpu.poke(base.wrapping_add(c as u64), &v.to_le_bytes());
        }
    }

    fn below(&mut self, m: &mut Machine, names: &[&str], mut top: u64, mut from: u64) -> (u64, u64) {
        for name in names.iter().copied() {
            let Some(s) = self.ke().sites.get(name).cloned() else { continue };
            let base = top.wrapping_sub(8 + s.room.max(0x28)) & !15;
            m.cpu.poke(base.wrapping_add(s.room.max(0x28)), &from.to_le_bytes());
            for (i, at) in s.saves.iter() {
                let v = m.cpu.regs.r[*i as usize & 15];
                m.cpu.poke(base.wrapping_add(*at as u64), &v.to_le_bytes());
            }
            if let Some((i, up)) = s.frame {
                m.cpu.regs.r[i as usize & 15] = base.wrapping_add(up as u64)
            }
            self.keep_cookie(m, &s, base);
            (top, from) = (base, s.back)
        }
        (top, from)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn call(
        &mut self,
        m: &mut Machine,
        site: &str,
        what: &str,
        func: u64,
        args: &[u64],
        then: Act,
        data: &[u64],
    ) -> Out {
        self.go_in(m, site, what, func, args, then, data, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn cut_in(
        &mut self,
        m: &mut Machine,
        site: &str,
        what: &str,
        func: u64,
        args: &[u64],
        then: Act,
        data: &[u64],
        irql: u64,
        stack: Option<u64>,
    ) -> Out {
        self.go_in(m, site, what, func, args, then, data, Some((irql, stack)))
    }

    #[allow(clippy::too_many_arguments)]
    fn go_in(
        &mut self,
        m: &mut Machine,
        site: &str,
        what: &str,
        func: u64,
        args: &[u64],
        then: Act,
        data: &[u64],
        between: Option<(u64, Option<u64>)>,
    ) -> Out {
        const DEEPEST: usize = 400;
        if self.side(m).frames.len() >= DEEPEST {
            return Out::Unknown(format!(
                "{what} would run inside {DEEPEST} nested calls, which would overflow a real stack"
            ));
        }
        let s = self.site(site);
        let old = Arc::new(m.cpu.regs.clone());
        let inside = Self::in_kernel(m);
        let mut top = m.cpu.regs.r[RSP as usize];
        let mut from = m.cpu.regs.pc;
        if !inside {
            let Some(stack) = self.stack_of(m) else { return Out::St(st::NO_MEMORY) };
            self.show_thread(m, m.tid());
            let core = self.core_of(m.tid());
            m.cpu.regs = self.kernel_regs(core);
            top = Self::initial_stack(m, stack.1) - TRAP;
            trap_frame(m, top, &old);
            m.cpu.regs.r[RBP as usize] = top + 0x80;
            let e = self.side(m).ethread;
            if e != 0 {
                self.set(m, e, "_ETHREAD", "Tcb.TrapFrame", top)
            }
            from = self.ke().sites.get("KiSystemServiceCopyEnd").map_or(0, |s| s.back)
        }
        let tid = m.tid();
        if inside
            && between.is_none()
            && self.side(m).frames.is_empty()
            && (self.ke().worker == tid || self.ke().ex.workers.contains(&tid))
        {
            let names: &[&str] = match site {
                "IopLoadDriver" => &["ExpWorkerThread", super::boot::LOADS],
                "IopLoadUnloadDriver" | "IopProcessWorkItem" => &["ExpWorkerThread"],
                _ => &[],
            };
            (top, from) = self.below(m, names, top, from)
        }
        if let Some((irql, stack)) = between {
            m.cpu.regs.sys[sys::CR8] = irql;
            top = match stack {
                Some(s) if site == "KiExecuteAllDpcs" => {
                    let (t, back) = self.idle_below(m, s - 0x50);
                    from = back;
                    t
                }
                Some(s) => s - 0x40,
                None if inside => {
                    let t = (top.wrapping_sub(0x100) & !15).wrapping_sub(TRAP);
                    trap_frame(m, t, &old);
                    m.cpu.regs.r[RBP as usize] = t.wrapping_add(0x80);
                    if let Some(s) = self.ke().sites.get("KiApcInterrupt") {
                        from = s.back
                    }
                    t
                }
                None => top,
            }
        }
        let need = args.len().max(4) as u64 * 8 + 8;
        let room = if s.room >= need { s.room } else { need.next_multiple_of(16) + 8 };
        // the stack pointer is that of the driver, which can hold anything
        let base = top.wrapping_sub(8 + room) & !15;
        m.cpu.poke(base.wrapping_add(room), &from.to_le_bytes());
        let mut b = vec![0; args.len().max(4) * 8];
        for (i, a) in args.iter().enumerate().skip(4) {
            b[i * 8..i * 8 + 8].copy_from_slice(&a.to_le_bytes())
        }
        m.cpu.poke(base, &b);
        m.cpu.poke(base.wrapping_sub(8), &s.back.to_le_bytes());
        let r = &mut m.cpu.regs;
        let kept: Vec<(u64, u64)> =
            s.saves.iter().map(|(i, at)| (base.wrapping_add(*at as u64), r.r[*i as usize & 15])).collect();
        let up = s.frame.map_or(0, |f| f.1 as u64);
        if let Some((i, _)) = s.frame {
            r.r[i as usize & 15] = base.wrapping_add(up)
        }
        for i in [RAX, 10, 11] {
            r.r[i as usize] = 0
        }
        let mut four = [0; 4];
        four.iter_mut().zip(args).for_each(|(f, a)| *f = *a);
        (r.r[RCX as usize], r.r[RDX as usize], r.r[8], r.r[9]) = (four[0], four[1], four[2], four[3]);
        r.r[RSP as usize] = base.wrapping_sub(8);
        kept.iter().for_each(|(at, v)| _ = m.cpu.poke(*at, &v.to_le_bytes()));
        self.keep_cookie(m, &s, base);
        let r = &mut m.cpu.regs;
        r.pc = func;
        r.fx &= !(TF | 0x400);
        let f = Frame {
            regs: old,
            back: s.back,
            sp: base,
            then: Work(then),
            data: data.into(),
            asked: None,
            what: what.into(),
            func,
            args: four,
            between: between.is_some(),
        };
        self.side(m).frames.push(f);
        Out::Open
    }

    pub fn stack_of(&mut self, m: &mut Machine) -> Option<(u64, u64)> {
        let s = self.side(m).stack;
        if s.1 != 0 {
            return Some(s);
        }
        let new = self.new_stack(m, STACK)?;
        self.side(m).stack = new;
        let t = self.side(m).ethread;
        if t != 0 {
            self.thread_stack(m, t, new)
        }
        Some(new)
    }

    pub fn comes_back(&mut self, m: &mut Machine) -> Reply {
        let f = self.side(m).frames.pop().unwrap();
        let v = m.cpu.regs.r[RAX as usize];
        m.cpu.icount += 1;
        let here = m.cpu.regs.clone();
        let mut old = (*f.regs).clone();
        let back_in = old.mode & pretend_core::arch::mode::KERNEL != 0;
        if back_in {
            let irql = old.sys[sys::CR8];
            old.sys = here.sys.clone();
            if f.between {
                old.sys[sys::CR8] = irql
            } else if here.sys[sys::CR8] != irql {
                self.say_once(
                    m,
                    format!("{} returned at IRQL {} but was called at {irql}", f.what, here.sys[sys::CR8]),
                    Sure::Exact,
                )
            }
        } else {
            let core = self.core_of(m.tid());
            self.k().cores[core].regs = Some(Arc::new(here.clone()))
        }
        let args: Vec<String> = f.args.iter().map(|a| hex(*a)).collect();
        let raw = [f.args[0], f.args[1], f.args[2], f.args[3], 0, 0];
        let text = show::routine_result(&f.what, v, f.args[0], Self::irql(m));
        m.cpu.regs.pc = f.func;
        if !self.ke().misc.starting {
            m.event(What::Call {
                name: f.what.to_string().into(),
                raw,
                args: args.join(", ").into(),
                ret: v,
                text: text.into(),
                sure: Sure::Exact,
            });
        }
        m.cpu.regs = old;
        if !back_in {
            m.cpu.remapped()
        }
        let mut data = f.data.to_vec();
        data.push(v);
        let after = m.cpu.regs.clone();
        let n = self.side(m).frames.len();
        let raised = here.sys[sys::CR8];
        let out = match m.sys.answer.take() {
            _ if !back_in && raised > 0 && !f.between => {
                self.break_down(m, 0x4a, [after.pc, raised, 0, 0], "a driver returns to the program at a raised IRQL")
            }
            Some(x) => Err(Out::Raw(x.ret)),
            None => (f.then.0)(self, m, &data),
        };
        if let Err(Out::Unknown(note)) = &out {
            if !m.sys.guess {
                let name = f.asked.as_ref().map_or(f.what.to_string(), |a| a.name.to_string());
                let u = Unknown { kind: "kernel function", name, nr: 0, args: vec![], note: note.clone() };
                self.side(m).frames.truncate(n);
                self.side(m).frames.push(f);
                m.cpu.regs = here;
                m.cpu.icount -= 1;
                return Reply::Unknown(Box::new(u));
            }
        }
        self.conclude(m, out, f.asked)
    }

    pub fn as_before(&mut self, _: &mut Machine) -> Ans {
        Err(Out::Set)
    }

    /// Blocks the running thread until `ready` returns nonzero, then continues with `then`, which
    /// gets `data` and whether the wait timed out.
    pub fn sleep_until_ready(
        &mut self,
        m: &mut Machine,
        until: Option<u64>,
        ready: Act,
        then: Act,
        data: &[u64],
        on: String,
    ) -> Out {
        let l = Later { ready: Work(ready), then: Work(then), data: data.into(), asked: None };
        self.side(m).later = Some(Arc::new(l));
        Out::Wait(Wait { until, on: on.into(), what: Arc::new([]) })
    }

    pub fn kernel_ready(&mut self, m: &mut Machine, i: usize) -> Option<bool> {
        let tid = m.sys.threads[i].id;
        let s = self.ke().sides.get(&tid)?;
        let l = s.later.clone()?;
        if self.tasks.get(&tid).is_some_and(|t| t.suspended > 0) {
            return Some(false);
        }
        if !s.apcs.is_empty() && self.takes_apcs(m, tid) {
            return Some(true);
        }
        Some(matches!((l.ready.0)(self, m, &l.data), Ok(v) if v != 0))
    }

    pub fn kernel_resume(&mut self, m: &mut Machine, late: bool) -> Option<Reply> {
        let tid = m.tid();
        let l = self.ke().sides.get(&tid)?.later.clone()?;
        if !late && !matches!((l.ready.0)(self, m, &l.data), Ok(v) if v != 0) {
            if let Some(w) = m.thread().wait.clone() {
                if self.run_apc(m, Some((l.clone(), w.until, w.on.clone()))) {
                    return Some(Reply::Done);
                }
                return Some(Reply::Wait(w));
            }
        }
        self.side(m).later = None;
        let mut data = l.data.to_vec();
        data.push(late as u64);
        let out = (l.then.0)(self, m, &data);
        if let Err(Out::Unknown(note)) = out {
            self.side(m).later = Some(l.clone());
            let name = l.asked.as_ref().map_or("a system wait".into(), |a| a.name.to_string());
            return Some(Reply::Unknown(Box::new(Unknown {
                kind: "kernel function",
                name,
                nr: 0,
                args: vec![],
                note,
            })));
        }
        Some(self.conclude(m, out, l.asked.clone()))
    }

    pub fn core_of(&self, tid: u32) -> usize {
        let n = self.ke().cores.len().max(1);
        self.tasks.get(&tid).map_or(0, |t| t.cpu as usize % n)
    }

    pub fn has_turn(&self, m: &Machine, i: usize) -> bool {
        let Some(k) = &self.ke else { return true };
        if self.is_held_back(m, i) {
            return false;
        }
        let id = m.sys.threads[i].id;
        let core = self.core_of(id);
        let on = k.cores[core].on;
        if on == id || on == 0 {
            return true;
        }
        let Some((j, t)) = m.sys.threads.iter().enumerate().find(|(_, t)| t.id == on && !t.dead) else { return true };
        let irql = if j == m.sys.cur { m.cpu.regs.sys[sys::CR8] } else { t.regs.sys[sys::CR8] };
        irql < DISPATCH
    }

    pub fn kernel_turn(&mut self, m: &mut Machine) {
        self.takes_core(m);
        self.comes_between(m)
    }

    /// Tells the kernel which thread runs now, in the places where its code looks for it.
    pub fn takes_core(&mut self, m: &mut Machine) {
        let tid = m.tid();
        let core = self.core_of(tid);
        let on = self.ke().cores[core].on;
        if on != tid {
            let last = m
                .sys
                .threads
                .iter()
                .find(|t| t.id == on && !t.dead)
                .map(|t| t.regs.clone())
                .filter(|r| r.mode & pretend_core::arch::mode::KERNEL != 0);
            let from = last.or_else(|| self.ke().cores[core].regs.clone());
            if let Some(from) = from {
                if Self::in_kernel(m) {
                    let r = &mut m.cpu.regs;
                    let mut s = from.sys.clone();
                    s[sys::CR8] = r.sys[sys::CR8];
                    s[sys::CR3] = r.sys[sys::CR3];
                    for i in 0..8 {
                        s[sys::DR + i] = r.sys[sys::DR + i]
                    }
                    r.sys = s;
                    r.r[GSB as usize] = self.ke().cores[core].pcr
                }
                self.k().cores[core].regs = Some(from)
            }
            let c = &mut self.k().cores[core];
            c.on = tid;
            self.names_thread(m, core)
        }
    }

    pub fn names_thread(&mut self, m: &mut Machine, core: usize) {
        let (prcb, tid) = (self.ke().cores[core].prcb, self.ke().cores[core].on);
        let t = self.ke().sides.get(&tid).map_or(0, |s| s.ethread);
        if t != 0 {
            self.set(m, prcb, "_KPRCB", "CurrentThread", t);
            self.stack_base(m, core, t)
        }
    }

    pub fn stack_base(&mut self, m: &mut Machine, core: usize, ethread: u64) {
        let Some(at) = self.kget(m, ethread, "_ETHREAD", "Tcb.InitialStack").filter(|a| *a != 0) else { return };
        let (pcr, prcb) = (self.ke().cores[core].pcr, self.ke().cores[core].prcb);
        self.set(m, prcb, "_KPRCB", "RspBase", at);
        // `KTSS64.Rsp0`
        let tss = self.kget(m, pcr, "_KPCR", "TssBase").unwrap_or(0);
        m.cpu.poke(tss.wrapping_add(4), &at.to_le_bytes());
    }

    fn comes_between(&mut self, m: &mut Machine) {
        let core = self.core_of(m.tid());
        let open = !Self::in_kernel(m) || m.cpu.regs.fx & IF != 0;
        if !open || m.sys.ended.is_some() {
            return;
        }
        if !m.sys.gave.is_empty() || m.sys.held != (false, 0) {
            return m.yield_now();
        }
        if Self::irql(m) < DISPATCH && !self.ke().cores[core].dpcs.is_empty() {
            return self.next_dpc(m, core);
        }
        if m.thread().wait.is_some() {
            return;
        }
        let me = m.tid();
        if self.takes_apcs(m, me) {
            self.run_apc(m, None);
        } else if Self::irql(m) == PASSIVE && self.has_own_news(me) {
            if let Err(Out::Unknown(t)) = self.tell_news(m) {
                m.note(t, Sure::Partial)
            }
        }
    }

    pub fn listens(&self, m: &Machine) -> bool {
        let Some(k) = &self.ke else { return false };
        let core = self.core_of(m.tid());
        !k.cores[core].dpcs.is_empty() || k.sides.get(&m.tid()).is_some_and(|s| !s.apcs.is_empty())
    }

    pub fn next_dpc(&mut self, m: &mut Machine, core: usize) {
        let Some(at) = self.k().cores[core].dpcs.pop_front() else { return };
        let [func, ctx, a1, a2] = [0x18, 0x20, 0x28, 0x30].map(|o| peek_n(m, at.wrapping_add(o), 8));
        m.cpu.poke(at.wrapping_add(0x38), &[0; 8]);
        let c = &mut self.k().cores[core];
        c.in_dpc = true;
        let (stack, prcb) = (c.stack, c.prcb);
        self.set(m, prcb, "_KPRCB", "DpcRoutineActive", 1);
        let what = format!("DPC {}", self.place_name(func));
        // the callback of an `EX_TIMER` gets the timer and its context, not the DPC
        let timer = at.wrapping_sub(0x100);
        let args = if self.ke().ex.timers.contains_key(&timer) { [timer, a1, 0, 0] } else { [at, ctx, a1, a2] };
        if let Out::Unknown(t) = self.cut_in(
            m,
            "KiExecuteAllDpcs",
            &what,
            func,
            &args,
            kernel_step!(dpc_done),
            &[core as u64],
            DISPATCH,
            Some(stack),
        ) {
            m.note(t, Sure::Partial)
        }
    }

    fn takes_apcs(&self, m: &Machine, tid: u32) -> bool {
        let Some(s) = self.ke().sides.get(&tid) else { return false };
        if s.apcs.is_empty() || s.ethread == 0 {
            return false;
        }
        let running = tid == m.tid();
        if running && Self::irql(m) >= APC {
            return false;
        }
        let off = |f| self.kget(m, s.ethread, "_KTHREAD", f).unwrap_or(0) as u16;
        let (kernel, special) = (off("KernelApcDisable"), off("SpecialApcDisable"));
        if special != 0 {
            return false;
        }
        s.apcs.iter().any(|a| kernel == 0 || ignores_region(m, *a))
    }

    fn run_apc(&mut self, m: &mut Machine, wait: Option<(Arc<Later>, Option<u64>, Box<str>)>) -> bool {
        let tid = m.tid();
        if !self.takes_apcs(m, tid) {
            return false;
        }
        let ethread = self.side(m).ethread;
        let kernel = self.kget(m, ethread, "_KTHREAD", "KernelApcDisable").unwrap_or(0) as u16;
        let all = self.side(m).apcs.clone();
        let Some(i) = all.iter().position(|a| kernel == 0 || ignores_region(m, *a)) else { return false };
        let at = self.side(m).apcs.remove(i).unwrap();
        let user = is_user_apc(m, at) as u64;
        let [first, normal, ctx, a1, a2] = [0x20, NORMAL, 0x38, 0x40, 0x48].map(|o| peek_n(m, at.wrapping_add(o), 8));
        m.cpu.poke(at.wrapping_add(0x52), &[0]);
        let held = match wait {
            Some((l, until, on)) => {
                self.side(m).later = None;
                let c = m.sys.cur;
                m.sys.threads[c].wait = None;
                let n = self.keep_wait(l, until, on);
                n + 1
            }
            None => 0,
        };
        let Some(room) = self.pool(m, 0x30, tag(b"Apc "), false, true) else { return false };
        for (i, v) in [normal, ctx, a1, a2].iter().enumerate() {
            m.cpu.poke(room + i as u64 * 8, &v.to_le_bytes());
        }
        let what = format!("APC {}", self.place_name(first));
        let args = [at, room, room + 8, room + 16, room + 24];
        !matches!(
            self.cut_in(
                m,
                "KiDeliverApc",
                &what,
                first,
                &args,
                kernel_step!(apc_normal),
                &[room, held, user],
                APC,
                None
            ),
            Out::Unknown(_)
        )
    }

    fn keep_wait(&mut self, l: Arc<Later>, until: Option<u64>, on: Box<str>) -> u64 {
        let k = &mut self.k().ke;
        k.next_wait += 1;
        let n = k.next_wait;
        k.waits.insert(n, (l, until, on));
        n
    }

    pub fn back_to_wait(&mut self, m: &mut Machine, n: u64) -> Ans {
        let Some((l, until, on)) = self.k().ke.waits.remove(&n) else { return Err(Out::Set) };
        self.side(m).later = Some(l);
        let c = m.sys.cur;
        m.sys.threads[c].wait = Some(Wait { until, on, what: Arc::new([]) });
        m.yield_now();
        Err(Out::Set)
    }
}

fn dpc_done(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let core = a[0] as usize;
    let c = &mut w.k().cores[core];
    c.in_dpc = false;
    let prcb = c.prcb;
    w.set(m, prcb, "_KPRCB", "DpcRoutineActive", 0);
    m.yield_now();
    w.as_before(m)
}

fn apc_normal(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let (room, held, user) = (a[0], a[1], a[2] != 0);
    let v: Vec<u64> = (0..4).map(|i| peek_n(m, room + i * 8, 8)).collect();
    w.free_pool(m, room);
    if user {
        user_call(w, m, v[0], [v[1], v[2], v[3]]);
        return apc_done(w, m, &[held, 0]);
    }
    if v[0] == 0 {
        return apc_done(w, m, &[held, 0]);
    }
    let what = format!("APC {}", w.place_name(v[0]));
    Err(w.cut_in(m, "KiDeliverApc", &what, v[0], &[v[1], v[2], v[3]], kernel_step!(apc_done), &[held], PASSIVE, None))
}

/// Queues the call of a user APC as its kernel routine has left it, and makes it if a wait has ended for it.
fn user_call(w: &mut Windows, m: &mut Machine, routine: u64, args: [u64; 3]) {
    let tid = m.tid();
    if routine != 0 {
        w.queue_apc(m, tid, Apc { routine, args, special: false })
    }
    let s = w.side(m);
    if s.woken && (routine != 0 || !s.apcs.iter().any(|x| is_user_apc(m, *x))) {
        s.woken = false;
        if !Windows::in_kernel(m) {
            w.deliver_apc(m)
        }
    }
}

fn apc_done(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    if a[0] != 0 {
        return w.back_to_wait(m, a[0] - 1);
    }
    m.yield_now();
    w.as_before(m)
}

pub fn idle_ready(w: &mut Windows, _: &mut Machine, a: &[u64]) -> Ans {
    Ok(!w.ke().cores[a[0] as usize].dpcs.is_empty() as u64)
}

pub fn idle_runs(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let core = a[0] as usize;
    if !w.ke().cores[core].dpcs.is_empty() {
        w.next_dpc_idle(m, core);
        return Err(Out::Open);
    }
    Err(w.sleep_until_ready(
        m,
        None,
        kernel_step!(idle_ready),
        kernel_step!(idle_runs),
        &[core as u64],
        "queued processor work".into(),
    ))
}

impl Windows {
    fn next_dpc_idle(&mut self, m: &mut Machine, core: usize) {
        self.next_dpc(m, core);
        if let Some(f) = self.side(m).frames.last_mut() {
            f.then = Work(kernel_step!(idle_after));
            f.asked = None
        }
    }
}

fn idle_after(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let _ = dpc_done(w, m, a);
    idle_runs(w, m, &[a[0]])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A driver can ask for a call of a routine while its stack pointer is close to 0.
    #[test]
    fn a_call_with_any_stack_pointer() {
        for sp in [0, 8, 0x10, 0x98, 0x1000, !0] {
            for between in [None, Some((APC, None))] {
                let (mut w, mut m) = crate::kernel::mm::tests::machine();
                m.cpu.regs.mode |= pretend_core::arch::mode::KERNEL;
                m.cpu.regs.r[RSP as usize] = sp;
                let args = [1, 2, 3, 4, 5, 6];
                let out = w.go_in(&mut m, "", "a routine", 0x1000, &args, kernel_step!(dpc_done), &[0], between);
                assert!(matches!(out, Out::Open));
                let r = &m.cpu.regs;
                assert_eq!((r.pc, r.r[RCX as usize], r.r[9], r.r[RSP as usize] % 16), (0x1000, 1, 4, 8), "{sp:#x}")
            }
        }
    }

    /// Drivers wrap the routine for 32-bit programs there, or take the call back.
    #[test]
    fn a_user_apc_is_called_as_its_kernel_routine_leaves_it() {
        use crate::windows::{sync::Kind, thread::tests};
        const THREAD: u64 = 0xffff_8000_1234_5680;
        const TOP: u64 = tests::ROOM + 0x1f00;
        const CALL: [u64; 4] = [0x40_1000, 5, 6, 7];
        let all = |m: &Machine, at: u64, places: [u64; 4]| places.map(|i| peek_n(m, at + i, 8));
        for (left, alertable) in
            [([0xffff_ffff_feff_c000u64, 8, 9, 10], true), ([0x40_2000, 5, 6, 7], false), ([0, 5, 6, 7], true)]
        {
            let (mut w, mut m) = tests::running();
            let tid = m.tid();
            (m.cpu.mem.wide, m.cpu.mem.guarded) = (true, true);
            m.cpu.regs.r[RSP as usize] = TOP;
            let layout = Arc::new(Layout::new(1));
            w.ke = Some(Arc::new(Kernel { layout, cores: vec![Core::default()], ..Default::default() }));
            Arc::make_mut(&mut w.k().things).insert(THREAD, ob::Thing::Thread(tid));
            w.side(&m).ethread = THREAD;

            let apc = w.pool(&mut m, 0x58, tag(b"Apc "), false, true).unwrap();
            for (at, v) in [(8, THREAD), (0x20, 0x1000), (NORMAL, CALL[0]), (0x38, CALL[1])] {
                m.cpu.poke(apc + at, &v.to_le_bytes());
            }
            m.cpu.poke(apc + 0x51, &[1]);
            w.sleep(&mut m, Kind::Delay, alertable, None, String::new());
            let mut args = [0; ARGS];
            args[..3].copy_from_slice(&[apc, CALL[2], CALL[3]]);
            let insert = ke::ROWS.iter().find(|r| r.0 == "KeInsertQueueApc").unwrap().1;
            assert_eq!(insert(&mut w, &mut m, &args).ok(), Some(1));
            let wait = w.task(&m).wait.take().unwrap();
            assert_eq!(wait.done, alertable.then_some(st::USER_APC));

            assert!(w.run_apc(&mut m, None));
            let room = m.cpu.regs.r[RDX as usize];
            assert_eq!(all(&m, room, [0, 8, 16, 24]), CALL);
            for (i, v) in left.iter().enumerate() {
                m.cpu.poke(room + i as u64 * 8, &v.to_le_bytes());
            }
            assert!(matches!(w.comes_back(&mut m), Reply::Done));
            let sp = m.cpu.regs.r[RSP as usize];
            let waiting: Vec<Apc> = w.tasks[&tid].apcs.iter().map(|a| a.0).collect();
            if alertable && left[0] != 0 {
                // the dispatcher of the program finds the call on the stack
                assert_eq!((all(&m, sp, [0x18, 0, 8, 0x10]), waiting.len()), (left, 0));
                continue;
            }
            assert_eq!(sp, TOP);
            let call = Apc { routine: left[0], args: [left[1], left[2], left[3]], special: false };
            assert_eq!(waiting, if alertable { vec![] } else { vec![call] })
        }
    }
}
