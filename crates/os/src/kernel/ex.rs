//! Executive services for drivers: pool memory, resources, work items, EX_TIMERs, callback objects
//! and WNF.

use super::ob::Thing;
use super::*;

#[derive(Clone, Default, Keep)]
pub struct Timer {
    pub due: Option<u64>,
    pub period: u64,
    callback: u64,
    context: u64,
    set: bool,
    auto: bool,
}

#[derive(Clone, Default, Keep)]
pub struct State {
    pub timers: BTreeMap<u64, Timer>,
    pub workers: Vec<u32>,
    /// Queued work: routine, parameter, an address to free or 0, kind.
    pub work: VecDeque<[u64; 4]>,
    pub hooks: Vec<[u64; 4]>,
    pub next: u64,
    /// WNF subscriptions: handle, state name, routine, context.
    pub news: Vec<[u64; 4]>,
}

const NX: u64 = 0x200;
fn is_paged(kind: u64) -> bool {
    kind & 1 != 0 && kind & NX == 0
}

fn alloc(w: &mut Windows, m: &mut Machine, size: u64, t: u32, paged: bool, zero: bool) -> u64 {
    w.pool(m, size, t, paged, zero).unwrap_or(0)
}

fn alloc_code(w: &mut Windows, m: &mut Machine, size: u64, t: u32) -> u64 {
    w.code_pool(m, size, t).unwrap_or(0)
}

fn old_alloc(w: &mut Windows, m: &mut Machine, kind: u64, size: u64, t: u32) -> Ans {
    if is_paged(kind) && Windows::irql(m) >= DISPATCH {
        return w.break_down(
            m,
            0xc2,
            [8, Windows::irql(m), kind & 1, size],
            "it requests paged memory at DISPATCH_LEVEL",
        );
    }
    // the original type of nonpaged pool is executable
    let runs = !is_paged(kind) && kind & NX == 0;
    match if runs { alloc_code(w, m, size, t) } else { alloc(w, m, size, t, is_paged(kind), kind & 0x400 != 0) } {
        0 if kind & 0x10 != 0 => w.raise_status(m, st::INSUFFICIENT_RESOURCES),
        at => Ok(at),
    }
}

fn free(w: &mut Windows, m: &mut Machine, at: u64, t: Option<u32>) -> Ans {
    if at == 0 {
        return w.break_down(m, 0xc2, [0x46, 0, 0, 0], "it frees address 0");
    }
    match w.piece_of(at) {
        Some((from, p)) if from == at => {
            // ndis.sys frees with a different tag at every start, without consequences
            if let Some(t) = t.filter(|t| *t != 0 && t & 0x7fff_ffff != p.tag & 0x7fff_ffff) {
                w.say_once(m, format!("a driver frees pool memory with tag {:?} that was allocated with tag {:?}, which only Driver Verifier reports", tag_text(t), tag_text(p.tag)), Sure::Exact)
            }
            if p.paged && Windows::irql(m) >= DISPATCH {
                return w.break_down(m, 0xc2, [9, Windows::irql(m), 1, at], "it frees paged memory at DISPATCH_LEVEL");
            }
            w.free_pool(m, at);
            Ok(0)
        }
        _ => {
            let why = if m.cpu.mem.region(at).is_some() {
                "it frees memory that is not a pool allocation or was already freed"
            } else {
                "it frees an unmapped address or one that was already freed"
            };
            w.break_down(m, 0xc2, [7, 0, 0, at], why)
        }
    }
}

fn start_worker(w: &mut Windows, m: &mut Machine) -> Result<(), Out> {
    let n = w.ke().ex.workers.len();
    let idle = w
        .ke()
        .ex
        .workers
        .iter()
        .filter(|t| {
            m.sys.threads.iter().any(|x| x.id == **t && x.wait.is_some())
                && w.ke().sides.get(t).is_some_and(|s| s.frames.is_empty())
        })
        .count();
    if idle > w.ke().ex.work.len().saturating_sub(1) || n >= 32 {
        m.yield_now();
        return Ok(());
    }
    let tid = w.system_thread(m, "ExpWorkerThread", n as u32)?;
    w.k().ex.workers.push(tid);
    let l = Later {
        ready: Work(kernel_step!(has_work)),
        then: Work(kernel_step!(next_work)),
        data: [].into(),
        asked: None,
    };
    w.k().sides.get_mut(&tid).unwrap().later = Some(Arc::new(l));
    m.sys.threads.iter_mut().find(|t| t.id == tid).unwrap().wait =
        Some(Wait { until: None, on: "queued system work".into(), what: Arc::new([]) });
    m.yield_now();
    Ok(())
}

fn has_work(w: &mut Windows, _: &mut Machine, _: &[u64]) -> Ans {
    Ok(!w.ke().ex.work.is_empty() as u64)
}

fn next_work(w: &mut Windows, m: &mut Machine, _: &[u64]) -> Ans {
    let Some([func, arg, item, kind]) = w.k().ex.work.pop_front() else {
        return Err(w.sleep_until_ready(
            m,
            None,
            kernel_step!(has_work),
            kernel_step!(next_work),
            &[],
            "queued system work".into(),
        ));
    };
    match kind {
        1 | 2 => {
            let (dev, ctx) = (peek_n(m, item + 0x28, 8), arg);
            let what = format!("work item {}", w.place_name(func));
            let args = if kind == 1 { vec![dev, ctx] } else { vec![dev, ctx, item] };
            Err(w.call(m, "IopProcessWorkItem", &what, func, &args, kernel_step!(work_done), &[item, dev]))
        }
        _ => {
            let what = format!("work item {}", w.place_name(func));
            Err(w.call(m, "ExpWorkerThread", &what, func, &[arg], kernel_step!(work_done), &[0, 0]))
        }
    }
}

fn work_done(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    if a[1] != 0 && w.kobj(a[1]).is_some() {
        w.deref(m, a[1]);
    }
    next_work(w, m, a)
}

impl Windows {
    pub fn add_work(&mut self, m: &mut Machine, w: [u64; 4]) -> Result<(), Out> {
        if self.ke().ex.work.len() >= 100_000 {
            return Err(Out::St(st::INSUFFICIENT_RESOURCES));
        }
        self.k().ex.work.push_back(w);
        start_worker(self, m)
    }

    pub fn fire_ex_timers(&mut self, m: &mut Machine) {
        let now = m.now();
        let over: Vec<u64> =
            self.ke().ex.timers.iter().filter(|(_, t)| t.due.is_some_and(|d| d <= now)).map(|(a, _)| *a).collect();
        for at in over {
            let t = self.k().ex.timers.get_mut(&at).unwrap();
            t.set = true;
            t.due = if t.period > 0 { t.due.map(|d| d.saturating_add(t.period).max(now + 1)) } else { None };
            let (cb, ctx) = (t.callback, t.context);
            m.cpu.poke(at + 4, &1u32.to_le_bytes());
            if cb != 0 {
                let d = at + 0x100;
                m.cpu.poke(d, &Bytes::new().u32(0x13).u32(0).u64(0).u64(0).u64(cb).u64(at).u64(ctx).u64(0).u64(0).0);
                self.queue_dpc(m, d, ctx, 0);
                m.cpu.poke(d + 0x20, &at.to_le_bytes());
            }
        }
    }
}

/// ERESOURCE: count at 0x18 (-1 for exclusive, otherwise readers), flags at 0x1a, owner at 0x30.
mod res {
    pub const COUNT: u64 = 0x18;
    pub const FLAG: u64 = 0x1a;
    pub const OWNER: u64 = 0x30;
    pub const TIMES: u64 = 0x38;
}

fn res_free(m: &Machine, at: u64, me: u64, alone: bool) -> bool {
    let (n, flag, owner) = (peek_n(m, at + res::COUNT, 2), peek_n(m, at + res::FLAG, 2), peek_n(m, at + res::OWNER, 8));
    match () {
        _ if n == 0 => true,
        _ if flag & 0x80 != 0 => owner == me,
        _ => !alone,
    }
}

fn res_ready(_: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    Ok(res_free(m, a[0], a[1], a[2] != 0) as u64)
}

fn res_go(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let (at, me, alone) = (a[0], a[1], a[2] != 0);
    if !res_free(m, at, me, alone) {
        if a[3] == 0 {
            return Ok(0);
        }
        return Err(w.sleep_until_ready(
            m,
            None,
            kernel_step!(res_ready),
            kernel_step!(res_go),
            &a[..4],
            format!("the resource {}", w.place_name(at)),
        ));
    }
    let (n, flag, owner) = (peek_n(m, at + res::COUNT, 2), peek_n(m, at + res::FLAG, 2), peek_n(m, at + res::OWNER, 8));
    let times = peek_n(m, at + res::TIMES, 4);
    if alone || flag & 0x80 != 0 && owner == me && n != 0 {
        m.cpu.poke(at + res::FLAG, &((flag | 0x80) as u16).to_le_bytes());
        m.cpu.poke(at + res::OWNER, &me.to_le_bytes());
        m.cpu.poke(at + res::TIMES, &((times + 8) as u32).to_le_bytes());
        m.cpu.poke(at + res::COUNT, &1u16.to_le_bytes());
    } else {
        m.cpu.poke(at + res::COUNT, &((n + 1) as u16).to_le_bytes());
        m.cpu.poke(at + res::OWNER, &me.to_le_bytes());
        m.cpu.poke(at + res::TIMES, &((times + 8) as u32).to_le_bytes());
    }
    Ok(1)
}

fn res_leave(w: &mut Windows, m: &mut Machine, at: u64) -> Ans {
    let (n, flag, times) = (peek_n(m, at + res::COUNT, 2), peek_n(m, at + res::FLAG, 2), peek_n(m, at + res::TIMES, 4));
    if n == 0 {
        let e = w.side(m).ethread;
        return w.break_down(m, 0xe3, [at, e, 0, 0], "it releases a resource that is not held");
    }
    m.cpu.poke(at + res::TIMES, &(times.saturating_sub(8) as u32).to_le_bytes());
    if flag & 0x80 != 0 {
        if times <= 15 {
            m.cpu.poke(at + res::COUNT, &0u16.to_le_bytes());
            m.cpu.poke(at + res::FLAG, &((flag & !0x80) as u16).to_le_bytes());
            m.cpu.poke(at + res::OWNER, &[0; 8]);
        }
    } else {
        m.cpu.poke(at + res::COUNT, &((n - 1) as u16).to_le_bytes());
        if n == 1 {
            m.cpu.poke(at + res::OWNER, &[0; 8]);
        }
    }
    m.yield_now();
    Ok(0)
}

fn res_take(w: &mut Windows, m: &mut Machine, a: &[u64], alone: bool) -> Ans {
    if Windows::irql(m) >= DISPATCH {
        return w.break_down(
            m,
            0xa,
            [a[0], Windows::irql(m), 0, m.cpu.regs.pc],
            "it acquires a resource at DISPATCH_LEVEL",
        );
    }
    let me = w.side(m).ethread;
    res_go(w, m, &[a[0], me, alone as u64, a[1] as u8 as u64])
}

const CALLBACKS: &[&str] = &[
    "setsystemtime",
    "setsystemstate",
    "powerstate",
    "processoradd",
    "enlightenmentstate",
    "licensingdata",
    "seimageverificationdriverinfo",
    "afdtdxcallback",
    "tcpconnectioncallbacktemp",
    "tcptimerstarvationcallbacktemp",
    "wdprocessnotificationcallback",
    "wdebnotificationcallback",
    "wdnrinotificationcallback",
];

/// A system call that is only partly emulated: queries without an answer here run the kernel's own
/// code. `n` is the number of arguments.
fn or_real(w: &mut Windows, m: &mut Machine, name: &str, n: usize, a: &[u64]) -> Ans {
    match w.system_call(m, name, a) {
        Err(Out::Unknown(t)) => {
            let nt = format!("Nt{}", &name[2..]);
            let Some(f) = w.symbol(&nt) else { return unknown(t) };
            let e = w.side(m).ethread;
            let mode = w.kget(m, e, "_ETHREAD", "Tcb.PreviousMode").unwrap_or(0);
            if name.starts_with("Zw") {
                w.set(m, e, "_ETHREAD", "Tcb.PreviousMode", 0)
            }
            m.cpu.through = f;
            Err(w.call(
                m,
                "KiSystemServiceCopyEnd",
                &format!("kernel implementation of {nt}"),
                f,
                &a[..n],
                kernel_step!(mode_back),
                &[e, mode],
            ))
        }
        r => r,
    }
}

fn mode_back(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    w.set(m, a[0], "_ETHREAD", "Tcb.PreviousMode", a[1]);
    Ok(a[2])
}

/// EFI_GLOBAL_VARIABLE, in memory order.
const GLOBAL_VARIABLE: [u8; 16] =
    [0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c];
fn firmware_variable(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let name = super::cm::short_text(m, a[0]);
    let mut maker = [0; 16];
    m.cpu.peek(a[1], &mut maker);
    let (v, how): (Vec<u8>, u32) = match (&name[..], maker == GLOBAL_VARIABLE) {
        ("SecureBoot", true) => (vec![1], 6),
        ("SetupMode" | "AuditMode" | "DeployedMode" | "VendorKeys", true) => (vec![0], 6),
        ("BootCurrent", true) => (vec![0, 0], 6),
        ("BootOrder", true) => (vec![0, 0], 7),
        ("OsIndicationsSupported", true) => (1u64.to_le_bytes().to_vec(), 6),
        ("PK" | "KEK" | "PKDefault" | "KEKDefault" | "dbDefault" | "dbxDefault", true)
        | ("db" | "dbx" | "dbt" | "dbr", false) => {
            return unknown(format!("the Secure Boot keys in firmware variable {name} are not supported"));
        }
        ("Boot0000", true) => (crate::windows::disk::boot_entry(m.sys.world.me.disk), 7),
        ("Timeout", true) => (vec![1, 0], 7),
        ("PlatformLang", true) => (b"en-US\0".to_vec(), 7),
        _ => {
            m.note(format!("firmware variable {name} does not exist"), Sure::Partial);
            return Ok(0xc000_0100);
        }
    };
    let _ = w;
    let room = peek_n(m, a[3], 4) as usize;
    m.cpu.poke(a[3], &(v.len() as u32).to_le_bytes());
    if room < v.len() || a[2] == 0 {
        return Ok(st::BUFFER_TOO_SMALL as u64);
    }
    m.cpu.poke(a[2], &v);
    if a[4] != 0 {
        m.cpu.poke(a[4], &how.to_le_bytes());
    }
    Ok(0)
}

fn new_timer(w: &mut Windows, m: &mut Machine, callback: u64, context: u64, attributes: u64) -> Ans {
    let at = w.pool(m, 0x180, tag(b"ExTm"), false, true).ok_or(Out::Raw(0))?;
    let auto = attributes & 4 == 0;
    m.cpu.poke(at, &Bytes::new().u8(if auto { 1 } else { 0 }).u8(0).u8(6).u8(0).u32(0).u64(at + 8).u64(at + 8).0);
    w.k().ex.timers.insert(at, Timer { callback, context, auto, ..Default::default() });
    Ok(at)
}

pub const ROWS: Rows = &[
    ("ExAllocatePool2", |w, m, a| {
        let (flags, size, t) = (a[0], a[1], a[2] as u32);
        let paged = flags & 0x100 != 0;
        if flags as u32 & 0x1c0 == 0 || size == 0 {
            return if flags & 0x20 != 0 { w.raise_status(m, st::INVALID_PARAMETER) } else { Ok(0) };
        }
        if paged && Windows::irql(m) >= DISPATCH {
            return w.break_down(m, 0xc2, [8, Windows::irql(m), 1, size], "it requests paged memory at DISPATCH_LEVEL");
        }
        match if flags & 0x80 != 0 { alloc_code(w, m, size, t) } else { alloc(w, m, size, t, paged, flags & 2 == 0) } {
            0 if flags & 0x20 != 0 => w.raise_status(m, st::INSUFFICIENT_RESOURCES),
            at => Ok(at),
        }
    }),
    ("ExAllocatePool3", |w, m, a| {
        Ok(if a[0] & 0x80 != 0 {
            alloc_code(w, m, a[1], a[2] as u32)
        } else {
            alloc(w, m, a[1], a[2] as u32, a[0] & 0x100 != 0, a[0] & 2 == 0)
        })
    }),
    ("ExAllocatePool", |w, m, a| old_alloc(w, m, a[0], a[1], tag(b"None"))),
    ("ExAllocatePoolWithTag", |w, m, a| old_alloc(w, m, a[0], a[1], a[2] as u32)),
    ("ExAllocatePoolWithTagPriority", |w, m, a| old_alloc(w, m, a[0], a[1], a[2] as u32)),
    ("ExAllocatePoolWithQuota", |w, m, a| old_alloc(w, m, a[0] | 0x10, a[1], tag(b"None"))),
    ("ExAllocatePoolWithQuotaTag", |w, m, a| {
        old_alloc(w, m, if a[0] & 8 != 0 { a[0] & !8 } else { a[0] | 0x10 }, a[1], a[2] as u32)
    }),
    ("ExFreePool", |w, m, a| free(w, m, a[0], None)),
    ("ExFreePool2", |w, m, a| free(w, m, a[0], Some(a[1] as u32))),
    ("ExFreePoolWithTag", |w, m, a| free(w, m, a[0], Some(a[1] as u32))),
    ("ExQueryPoolBlockSize", |w, m, a| {
        m.cpu.poke(a[1], &[0]);
        Ok(w.piece_of(a[0]).map_or(0, |p| p.1.size.next_multiple_of(16)))
    }),
    ("ExInitializeResourceLite", |w, m, a| {
        m.cpu.poke(a[0], &[0; 0x68]);
        m.cpu.poke(a[0], &[a[0].to_le_bytes(), a[0].to_le_bytes()].concat());
        let _ = w;
        Ok(0)
    }),
    ("ExReinitializeResourceLite", |_, m, a| {
        m.cpu.poke(a[0] + 0x10, &[0; 0x50]);
        Ok(0)
    }),
    ("ExDeleteResourceLite", |_, _, _| Ok(0)),
    ("ExAcquireResourceExclusiveLite", |w, m, a| res_take(w, m, a, true)),
    ("ExAcquireResourceSharedLite", |w, m, a| res_take(w, m, a, false)),
    ("ExAcquireSharedStarveExclusive", |w, m, a| res_take(w, m, a, false)),
    ("ExAcquireSharedWaitForExclusive", |w, m, a| res_take(w, m, a, false)),
    ("ExEnterCriticalRegionAndAcquireResourceExclusive", |w, m, a| {
        let t = m.tid();
        w.apc_region(m, t, -1);
        res_take(w, m, &[a[0], 1], true)?;
        w.current_win32(m)
    }),
    ("ExEnterCriticalRegionAndAcquireResourceShared", |w, m, a| {
        let t = m.tid();
        w.apc_region(m, t, -1);
        res_take(w, m, &[a[0], 1], false)?;
        w.current_win32(m)
    }),
    ("ExReleaseResourceLite", |w, m, a| res_leave(w, m, a[0])),
    ("ExReleaseResourceForThreadLite", |w, m, a| res_leave(w, m, a[0])),
    ("ExReleaseResourceAndLeaveCriticalRegion", |w, m, a| {
        res_leave(w, m, a[0])?;
        let t = m.tid();
        w.apc_region(m, t, 1);
        Ok(0)
    }),
    ("ExConvertExclusiveToSharedLite", |_, m, a| {
        let flag = peek_n(m, a[0] + res::FLAG, 2) & !0x80;
        m.cpu.poke(a[0] + res::FLAG, &(flag as u16).to_le_bytes());
        m.yield_now();
        Ok(0)
    }),
    ("ExIsResourceAcquiredExclusiveLite", |w, m, a| {
        let me = w.side(m).ethread;
        Ok((peek_n(m, a[0] + res::COUNT, 2) != 0
            && peek_n(m, a[0] + res::FLAG, 2) & 0x80 != 0
            && peek_n(m, a[0] + res::OWNER, 8) == me) as u64)
    }),
    ("ExIsResourceAcquiredSharedLite", |w, m, a| {
        let me = w.side(m).ethread;
        let n = peek_n(m, a[0] + res::COUNT, 2);
        Ok(if n != 0 && peek_n(m, a[0] + res::OWNER, 8) == me { 1 } else { 0 })
    }),
    ("ExGetExclusiveWaiterCount", |_, _, _| Ok(0)),
    ("ExGetSharedWaiterCount", |_, _, _| Ok(0)),
    ("ExSetResourceOwnerPointer", |_, _, _| Ok(0)),
    ("ExSetResourceOwnerPointerEx", |_, _, _| Ok(0)),
    ("ExDisableResourceBoostLite", |_, _, _| Ok(0)),
    ("ExQueueWorkItem", |w, m, a| {
        let [func, arg] = [0x10, 0x18].map(|o| peek_n(m, a[0] + o, 8));
        m.cpu.poke(a[0], &[0; 8]);
        w.add_work(m, [func, arg, 0, 0]).map(|_| 0)
    }),
    ("ExTryQueueWorkItem", |w, m, a| {
        let [func, arg] = [0x10, 0x18].map(|o| peek_n(m, a[0] + o, 8));
        m.cpu.poke(a[0], &[0; 8]);
        w.add_work(m, [func, arg, 0, 0]).map(|_| 1)
    }),
    ("ExpGetSystemFirmwareTableInformation", |_, m, a| {
        let b = crate::windows::firmware::tables(m, a[0], a[2] as u32 as u64, a[3])?.0;
        if (a[2] as u32 as usize) < b.len() {
            return Err(Out::St(st::BUFFER_TOO_SMALL));
        }
        m.cpu.poke(a[0], &b);
        Ok(0)
    }),
    ("ZwPowerInformation", |w, m, a| or_real(w, m, "ZwPowerInformation", 5, a)),
    ("NtPowerInformation", |w, m, a| or_real(w, m, "NtPowerInformation", 5, a)),
    ("ZwQuerySystemInformation", |w, m, a| or_real(w, m, "ZwQuerySystemInformation", 4, a)),
    ("NtQuerySystemInformation", |w, m, a| or_real(w, m, "NtQuerySystemInformation", 4, a)),
    ("ZwQuerySystemInformationEx", |w, m, a| or_real(w, m, "ZwQuerySystemInformationEx", 6, a)),
    ("NtQuerySystemInformationEx", |w, m, a| or_real(w, m, "NtQuerySystemInformationEx", 6, a)),
    ("ExAllocateTimer", |w, m, a| new_timer(w, m, a[0], a[1], a[2])),
    ("ExAllocateTimerInternal2", |w, m, a| new_timer(w, m, a[0], a[1], a[3])),
    ("ExSetTimer", |w, m, a| {
        let when = due(m, a[1] as i64);
        let Some(t) = w.k().ex.timers.get_mut(&a[0]) else {
            return unknown("a timer that was not created by ExAllocateTimer");
        };
        let was = t.due.is_some();
        // no timer is faster than the finest clock resolution, half a millisecond
        let period = if a[2] == 0 { 0 } else { a[2].saturating_mul(100).clamp(500_000, u64::MAX / 4) };
        (t.due, t.period, t.set) = (when, period, false);
        m.cpu.poke(a[0] + 4, &[0; 4]);
        m.yield_now();
        Ok(was as u64)
    }),
    ("ExCancelTimer", |w, _, a| {
        let Some(t) = w.k().ex.timers.get_mut(&a[0]) else {
            return unknown("a timer that was not created by ExAllocateTimer");
        };
        Ok(t.due.take().is_some() as u64)
    }),
    ("ExDeleteTimer", |w, _, a| {
        let Some(t) = w.k().ex.timers.remove(&a[0]) else {
            return unknown("a timer that was not created by ExAllocateTimer");
        };
        Ok(t.due.is_some() as u64)
    }),
    ("ExCreateCallback", |w, m, a| {
        let at = attr(m, a[1])?;
        let name = at.name.clone().unwrap_or_default();
        if name.len() > 1024 {
            return Err(Out::St(st::OBJECT_NAME_INVALID));
        }
        let there = w
            .ke()
            .things
            .iter()
            .find(|(_, t)| matches!(t, Thing::Callback(n) if !name.is_empty() && n.eq_ignore_ascii_case(&name)))
            .map(|t| *t.0);
        let o = match there {
            Some(o) => {
                w.add_ref(m, o, 1);
                o
            }
            None if a[2] as u8 == 0
                && !name.to_lowercase().strip_prefix(r"\callback\").is_some_and(|n| CALLBACKS.contains(&n)) =>
            {
                return Err(Out::St(st::OBJECT_NAME_NOT_FOUND))
            }
            None => {
                let short = name.rsplit('\\').next().unwrap_or("").to_string();
                let o = w
                    .new_object(
                        m,
                        "Callback",
                        0x38,
                        (!short.is_empty()).then_some((0, short.as_str())),
                        Thing::Callback(name.into()),
                    )
                    .ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
                m.cpu.poke(
                    o,
                    &Bytes::new().u32(tag(b"Call")).u32(0).u64(0).u64(o + 0x10).u64(o + 0x10).u8(a[3] as u8).0,
                );
                o
            }
        };
        m.cpu.poke(a[0], &o.to_le_bytes());
        Ok(0)
    }),
    ("ExRegisterCallback", |w, m, a| {
        let at = w.pool(m, 0x30, tag(b"CbRg"), false, true).ok_or(Out::Raw(0))?;
        w.k().ex.hooks.push([a[0], at, a[1], a[2]]);
        Ok(at)
    }),
    ("ExUnregisterCallback", |w, m, a| {
        w.k().ex.hooks.retain(|h| h[1] != a[0]);
        w.free_pool(m, a[0]);
        Ok(0)
    }),
    ("ExNotifyCallback", |w, m, a| tell_hooks(w, m, &[a[0], a[1], a[2], 0])),
    ("ExGenRandom", |_, m, _| Ok(m.cpu.random() as u32 as u64)),
    ("ExUuidCreate", |_, m, a| {
        let mut b = [m.cpu.random().to_le_bytes(), m.cpu.random().to_le_bytes()].concat();
        b[7] = b[7] & 15 | 0x40;
        b[8] = b[8] & 0x3f | 0x80;
        m.cpu.poke(a[0], &b);
        m.flow(a[0], 16, true, crate::machine::Place::Random);
        Ok(0)
    }),
    ("ExGetPreviousMode", |w, m, _| {
        let e = w.side(m).ethread;
        Ok(w.kget(m, e, "_ETHREAD", "Tcb.PreviousMode").unwrap_or(0))
    }),
    ("ExIsProcessorFeaturePresent", |w, m, a| {
        if a[0] as u32 >= 64 {
            return Ok(0);
        }
        let mut b = [0];
        m.cpu.mem.object_read(w.shared_page, 0x274 + (a[0] as u32 as u64), &mut b);
        Ok(b[0] as u64)
    }),
    ("ExSystemTimeToLocalTime", |_, m, a| copy_time(m, a)),
    ("ExLocalTimeToSystemTime", |_, m, a| copy_time(m, a)),
    ("ExGetFirmwareType", |_, _, _| Ok(2)),
    ("HalGetEnvironmentVariableEx", firmware_variable),
    ("ExIsManufacturingModeEnabled", |_, _, _| Ok(0)),
    ("ExIsSoftBoot", |_, _, _| Ok(0)),
    ("ExQueryTimerResolution", |_, m, a| {
        for (at, v) in [(a[0], 156_250u32), (a[1], 5_000), (a[2], 156_250)] {
            m.cpu.poke(at, &v.to_le_bytes());
        }
        Ok(0)
    }),
    ("ExSetTimerResolution", |_, _, _| Ok(156_250)),
    ("ExRaiseAccessViolation", |w, m, _| w.raise_status(m, st::ACCESS_VIOLATION)),
    ("ExRaiseDatatypeMisalignment", |w, m, _| w.raise_status(m, st::DATATYPE_MISALIGNMENT)),
    ("ExRaiseStatus", |w, m, a| w.raise_status(m, a[0] as u32)),
    ("ExRaiseHardError", |_, m, a| {
        m.note(format!("a driver shows error {:#x} to the user", a[0] as u32), Sure::Exact);
        if a[5] != 0 {
            m.cpu.poke(a[5], &1u32.to_le_bytes());
        }
        Ok(0)
    }),
    ("ExSubscribeWnfStateChange", |w, m, a| {
        let at = w.pool(m, 0x80, tag(b"Wnf "), true, true).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
        w.k().ex.news.push([at, peek_n(m, a[1], 8), a[4], a[5]]);
        m.cpu.poke(a[0], &at.to_le_bytes());
        Ok(0)
    }),
    ("ExUnsubscribeWnfStateChange", |w, m, a| {
        w.k().ex.news.retain(|n| n[0] != a[0]);
        w.free_pool(m, a[0]);
        Ok(0)
    }),
    ("ExQueryWnfStateData", |w, m, a| {
        let name = w.ke().ex.news.iter().find(|n| n[0] == a[0]).map_or(0, |n| n[1]);
        let (count, data) = w.wnf.get(&name).cloned().unwrap_or((0, Arc::new([])));
        let room = peek_n(m, a[3], 4) as usize;
        m.cpu.poke(a[1], &count.to_le_bytes());
        m.cpu.poke(a[3], &(data.len() as u32).to_le_bytes());
        if room < data.len() {
            return Err(Out::St(st::BUFFER_TOO_SMALL));
        }
        m.cpu.poke(a[2], &data);
        Ok(0)
    }),
    ("ExCompositionSurfaceUnsubscribe", |_, _, _| Ok(0)),
    ("ExQueryFastCacheDevLicense", |_, _, _| Ok(0)),
];

fn copy_time(m: &mut Machine, a: &[u64]) -> Ans {
    let t = peek_n(m, a[0], 8);
    m.cpu.poke(a[1], &t.to_le_bytes());
    Ok(0)
}

pub fn tell_hooks(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let (o, n) = (a[0], a[3] as usize);
    let Some([_, _, func, ctx]) = w.ke().ex.hooks.iter().filter(|h| h[0] == o).nth(n).copied() else { return Ok(0) };
    let what = format!("callback {}", w.place_name(func));
    Err(w.call(
        m,
        "ExNotifyCallback",
        &what,
        func,
        &[ctx, a[1], a[2]],
        kernel_step!(tell_hooks),
        &[o, a[1], a[2], n as u64 + 1],
    ))
}

impl Windows {
    fn current_win32(&mut self, m: &mut Machine) -> Ans {
        let e = self.side(m).ethread;
        Ok(self.kget(m, e, "_ETHREAD", "Tcb.Win32Thread").unwrap_or(0))
    }
}
