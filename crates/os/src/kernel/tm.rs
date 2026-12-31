//! Kernel transactions: the `Tm*` functions and the callbacks of resource managers, on the same
//! objects as `windows/txn`. A callback runs in the thread whose call caused the notification,
//! before that call returns.

use super::*;
use crate::windows::txn::{note, Goal, Word, EN, HEAVY, RM, TM};

/// Contents of a notification chain: final status, awaited transaction, system call or [`NO_CALL`],
/// its caller, and its arguments.
const HEAD: usize = 4 + MAX_ARGS;
const NO_CALL: u64 = u64::MAX;
const DRIVER: u64 = 0;
const PROGRAM: u64 = 1;
const WORKER: u64 = 2;

pub fn notes_wait(w: &mut Windows, m: &mut Machine) {
    if !std::mem::replace(&mut w.managers().job, true) {
        w.add_job(m, kernel_step!(tell_left), "", &[])
    }
}

fn tell_left(w: &mut Windows, m: &mut Machine, _: &[u64]) -> Ans {
    w.managers().job = false;
    if !w.txn.has_calls(m.tid(), true) {
        return run::next_job(w, m, &[]);
    }
    let mut d = vec![0, 0, NO_CALL, WORKER];
    d.resize(HEAD, 0);
    next(w, m, &d)
}

fn is_telling(f: &Frame) -> bool {
    std::ptr::fn_addr_eq(f.then.0, kernel_step!(came_back))
}

pub fn has_to_tell(w: &mut Windows, m: &Machine, until: u32) -> bool {
    let tid = m.tid();
    if w.ke.is_none() || !(w.txn.has_calls(0, false) || w.txn.has_calls(tid, false)) {
        return false;
    }
    w.managers().claim(tid);
    until != 0 || !w.ke().sides.get(&tid).is_some_and(|s| s.frames.iter().any(is_telling))
}

pub fn tell(w: &mut Windows, m: &mut Machine, status: u32, until: u32, call: Option<(u32, A)>) -> Ans {
    let who = if Windows::in_kernel(m) { DRIVER } else { PROGRAM };
    let mut d = vec![status as u64, until as u64, call.map_or(NO_CALL, |c| c.0 as u64), who];
    d.extend(call.map_or([0; MAX_ARGS], |c| c.1));
    next(w, m, &d)
}

fn next(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let tid = m.tid();
    while let Some((rm, n)) = w.managers().next_call(tid, a[3] == WORKER) {
        let Some((func, key)) = w.txn.routine_of(rm) else {
            w.unref(m, n.en);
            continue;
        };
        let Some(room) = w.pool(m, 0x30, tag(b"TmNo"), true, true) else {
            w.unref(m, n.en);
            m.note("the pool is empty, so a driver does not receive a transaction notification", Sure::Partial);
            continue;
        };
        let en = if n.en != 0 { lend(w, m, n.en) } else { 0 };
        m.cpu.poke(room, &n.clock.to_le_bytes());
        let more = n.open.map_or(vec![], |ids| ids.concat());
        m.cpu.poke(room + 16, &more);
        let extra = if more.is_empty() { 0 } else { room + 16 };
        w.hold(rm);
        let what = format!("transaction callback {}", w.place_name(func));
        let of = [room, rm as u64, n.en as u64, n.what as u64, n.clock as u64];
        let d = [&a[..HEAD], &of].concat();
        let out = w.call(
            m,
            "EtwpEnableCallback",
            &what,
            func,
            &[en, key, n.key, n.what as u64, room, more.len() as u64, extra],
            kernel_step!(came_back),
            &d,
        );
        if !matches!(out, Out::Open) {
            take_back(w, m, &of)
        }
        return Err(out);
    }
    over(w, m, a)
}

fn lend(w: &mut Windows, m: &mut Machine, id: u32) -> u64 {
    let Some(at) = w.show_object(m, id) else { return 0 };
    w.add_ref(m, at, 1);
    if w.objs.get(id).is_some_and(|o| o.handles == 0) && w.k().misc.let_go.insert(id) {
        w.deref(m, at);
    }
    at
}

fn take_back(w: &mut Windows, m: &mut Machine, of: &[u64]) {
    let [room, rm, en, ..] = *of else { return };
    w.free_pool(m, room);
    let at = w.ke().shown.get(&(en as u32)).copied();
    if let Some(at) = at.filter(|_| en != 0) {
        w.deref(m, at);
    }
    w.unref(m, en as u32);
    w.unref(m, rm as u32)
}

pub fn frames_left(w: &mut Windows, m: &mut Machine, tid: u32, left: Vec<Frame>) {
    let mut any = false;
    for f in left.iter().filter(|f| is_telling(f)) {
        take_back(w, m, &f.data[HEAD..]);
        any = true
    }
    if any && !w.ke().sides.get(&tid).is_some_and(|s| s.frames.iter().any(is_telling)) {
        w.tells_no_more(m, tid)
    }
}

pub fn thread_ends(w: &mut Windows, m: &mut Machine, tid: u32) {
    let left = w.k().sides.get_mut(&tid).map_or(vec![], |s| {
        let (left, rest) = std::mem::take(&mut s.frames).into_iter().partition(is_telling);
        s.frames = rest;
        left
    });
    frames_left(w, m, tid, left);
    w.tells_no_more(m, tid)
}

fn came_back(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let [room, rm, en, what, clock, said] = a[HEAD..] else {
        return unknown("a transaction notification without its data");
    };
    let now = peek_n(m, room, 8) as i64;
    if now > clock as i64 {
        w.managers().clock_of_rm(rm as u32, now)
    }
    let t = w.txn.of_enlistment(en as u32);
    if said as u32 >> 31 != 0 {
        let status = crate::windows::show::status(said as u32 as u64);
        let early = what as u32 & (note::FIRST | note::PREPARE | note::ALONE | note::ASKED) != 0;
        match early && t != 0 && w.txn.runs(t) {
            true => {
                m.note(
                    format!(
                        "a driver answers a transaction notification with {status}, so the transaction is rolled back"
                    ),
                    Sure::Partial,
                );
                w.undo(m, t, 0, "a driver could not participate");
            }
            false => m.note(
                format!("a driver answers a transaction notification with {status}, which no longer has any effect"),
                Sure::Partial,
            ),
        }
    }
    take_back(w, m, &a[HEAD..]);
    w.managers().claim(m.tid());
    next(w, m, &a[..HEAD])
}

fn over(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let (status, until, nr, who) = (a[0] as u32, a[1] as u32, a[2], a[3]);
    if who == WORKER {
        return w.job_done(m);
    }
    let mut args: A = [0; MAX_ARGS];
    args.copy_from_slice(&a[4..HEAD]);
    if until != 0 && !w.txn.settled(until) {
        if nr != NO_CALL {
            return Err(w.waits_for(m, until, nr as u32, &args));
        }
        w.begins_wait(m, until);
        let done: Act = kernel_step!(|w, m, a| {
            let s = w.txn.came_to(a[0] as u32, a[1] as u32) as u64;
            w.stops_wait(m);
            Ok(s)
        });
        return Err(w.sleep_until_ready(
            m,
            None,
            kernel_step!(|w, _, a| Ok(w.txn.settled(a[0] as u32) as u64)),
            done,
            &[until as u64, status as u64],
            "the end of a transaction".into(),
        ));
    }
    let s = if until != 0 { w.txn.came_to(until, status) } else { status };
    if who == PROGRAM && nr != NO_CALL {
        w.close_call(m, nr as u32, args, Ok(s));
        return Err(Out::Set);
    }
    Ok(s as u64)
}

fn ends(w: &mut Windows, m: &mut Machine, status: u32, until: u32) -> Ans {
    if has_to_tell(w, m, until) || until != 0 {
        tell(w, m, status, until, None)
    } else {
        Ok(status as u64)
    }
}

fn object(w: &Windows, at: u64, kind: &str) -> Result<u32, Out> {
    match w.number_of(at).filter(|i| w.ob(*i).is_some_and(|o| o.type_name() == kind)) {
        Some(i) => Ok(i),
        None => unknown(format!("{at:#x} is not an object of type {kind}")),
    }
}

fn says(w: &mut Windows, m: &mut Machine, a: &[u64], what: Word) -> Ans {
    let en = object(w, a[0], EN)?;
    let clock = w.clock_given(m, a[1])?;
    let s = w.enlisted_says(m, en, clock, what)?;
    ends(w, m, s, 0)
}

fn leads(w: &mut Windows, m: &mut Machine, a: &[u64], to: Goal) -> Ans {
    let en = object(w, a[0], EN)?;
    let clock = w.clock_given(m, a[1])?;
    let s = w.lead(m, en, clock, to)?;
    ends(w, m, s, 0)
}

fn finish(w: &mut Windows, m: &mut Machine, a: &[u64], commit: bool) -> Ans {
    let (t, wait) = (object(w, a[0], HEAVY)?, a[1] as u8 != 0);
    let s = w.finish_txn(m, t, commit, wait)?;
    ends(w, m, s, if commit && wait { t } else { 0 })
}

pub const ROWS: Rows = &[
    ("TmCommitTransaction", |w, m, a| finish(w, m, a, true)),
    ("TmRollbackTransaction", |w, m, a| finish(w, m, a, false)),
    ("TmCreateEnlistment", |w, m, a| {
        let (rm, t) = (object(w, a[4], RM)?, object(w, a[5], HEAVY)?);
        w.enlist(m, [a[0], a[2], a[3]], rm, t, a[6] as u32, a[7] as u32, a[8]).map(|s| s as u64)
    }),
    ("TmPrePrepareEnlistment", |w, m, a| leads(w, m, a, Goal::First)),
    ("TmPrepareEnlistment", |w, m, a| leads(w, m, a, Goal::Prepare)),
    ("TmCommitEnlistment", |w, m, a| leads(w, m, a, Goal::Commit)),
    ("TmRollbackEnlistment", |w, m, a| says(w, m, a, Word::Undo)),
    ("TmPrePrepareComplete", |w, m, a| says(w, m, a, Word::First)),
    ("TmPrepareComplete", |w, m, a| says(w, m, a, Word::Prepared)),
    ("TmReadOnlyEnlistment", |w, m, a| says(w, m, a, Word::ReadOnly)),
    ("TmCommitComplete", |w, m, a| says(w, m, a, Word::Committed)),
    ("TmRollbackComplete", |w, m, a| says(w, m, a, Word::Undone)),
    ("TmSinglePhaseReject", |w, m, a| says(w, m, a, Word::NotAlone)),
    ("TmRecoverEnlistment", |w, m, a| {
        let en = object(w, a[0], EN)?;
        w.recover_enlistment(m, en, a[1])?;
        ends(w, m, 0, 0)
    }),
    ("TmRequestOutcomeEnlistment", |_, _, _| {
        unknown("requesting the outcome of a transaction before it is decided is not supported")
    }),
    ("TmReferenceEnlistmentKey", |w, m, a| {
        let en = object(w, a[0], EN)?;
        if a[1] == 0 {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        let key = w.managers().use_key(en, true).ok_or(Out::St(st::UNSUCCESSFUL))?.0;
        m.cpu.write_u64(a[1], key)?;
        Ok(0)
    }),
    ("TmDereferenceEnlistmentKey", |w, m, a| {
        let en = object(w, a[0], EN)?;
        let left = w.managers().use_key(en, false).ok_or(Out::St(st::UNSUCCESSFUL))?.1;
        if a[1] != 0 {
            m.cpu.write(a[1], &[(left == 0) as u8])?
        }
        Ok(0)
    }),
    ("TmEnableCallbacks", |w, m, a| {
        let rm = object(w, a[0], RM)?;
        if a[1] == 0 {
            return Err(Out::St(st::UNSUCCESSFUL));
        }
        if w.txn.routine_of(rm).is_some() {
            return unknown("a second notification routine for a resource manager is not supported");
        }
        w.set_routine(m, rm, a[1], a[2]);
        ends(w, m, 0, 0)
    }),
    ("TmRecoverResourceManager", |w, m, a| {
        let rm = object(w, a[0], RM)?;
        let s = w.recover_rm(m, rm)?;
        ends(w, m, s, 0)
    }),
    ("TmRecoverTransactionManager", |w, _, a| {
        let tm = object(w, a[0], TM)?;
        w.recover_tm(tm).map(|s| s as u64)
    }),
    ("TmPropagationComplete", |w, _, a| object(w, a[0], RM).and(Err(Out::St(st::OBJECT_NAME_NOT_FOUND)))),
    ("TmPropagationFailed", |w, _, a| object(w, a[0], RM).and(Err(Out::St(st::OBJECT_NAME_NOT_FOUND)))),
    ("TmGetTransactionId", |w, m, a| {
        let t = object(w, a[0], HEAVY)?;
        m.cpu.write(a[1], &w.txn.id_of(t))?;
        Ok(0)
    }),
    ("TmIsTransactionActive", |w, _, a| object(w, a[0], HEAVY).map(|t| w.txn.is_active(t) as u64)),
    ("TmCurrentTransaction", |w, m, _| match w.current_txn(m)? {
        0 => Ok(0),
        _ => unknown("the current transaction of a thread is not available to drivers"),
    }),
    ("TmSetCurrentTransaction", |_, _, _| unknown("setting the current transaction of a thread is not supported")),
    ("TmIsKTMCommitCoordinator", |_, _, _| {
        unknown("the coordinator of a transaction is undocumented and not supported")
    }),
    ("TmInitializeTransactionManager", |_, _, _| unknown("a transaction manager in driver memory is not supported")),
    ("TmRenameTransactionManager", |_, _, _| unknown("changing the identity of a transaction log is not supported")),
    ("TmFreezeTransactions", |_, _, _| unknown("freezing all transactions is not supported")),
    ("TmThawTransactions", |_, _, _| unknown("thawing all transactions is not supported")),
    ("TmCancelPropagationRequest", |_, _, _| unknown("propagating transactions to other computers is not supported")),
    ("TmEndPropagationRequest", |_, _, _| unknown("propagating transactions to other computers is not supported")),
];
