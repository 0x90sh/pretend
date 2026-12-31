//! Transaction managers, resource managers and enlistments, through which programs and drivers take
//! part in a transaction. The format of the log files is undocumented, so new ones stay empty, their
//! state is kept here, and a log written by Windows stops the run.

use super::steps::*;
use super::*;

pub const CALLS: &[(&str, Call)] = &[
    ("CreateTransactionManager", |w, m, a| manager(w, m, |w, m| create_manager(w, m, a))),
    ("OpenTransactionManager", |w, m, a| manager(w, m, |w, m| open_manager(w, m, a))),
    ("QueryInformationTransactionManager", |w, m, a| manager(w, m, |w, m| query_manager(w, m, a))),
    ("SetInformationTransactionManager", |w, m, a| manager(w, m, |w, m| set_manager(w, m, a))),
    ("RecoverTransactionManager", |w, m, a| manager(w, m, |w, m| recover_manager(w, m, a))),
    ("RollforwardTransactionManager", |w, m, a| manager(w, m, |w, m| recover_manager(w, m, a))),
    ("RenameTransactionManager", |w, m, a| manager(w, m, |w, m| rename(w, m, a))),
    ("EnumerateTransactionObject", enumerate),
    ("CreateResourceManager", create_rm),
    ("OpenResourceManager", open_rm),
    ("QueryInformationResourceManager", query_rm),
    ("SetInformationResourceManager", set_rm),
    ("RecoverResourceManager", |w, m, a| {
        let rm = w.need(m, a[0], RM, 4)?;
        w.recover_rm(m, rm).and_then(|s| w.goes_on(m, s, 0))
    }),
    ("GetNotificationResourceManager", get_note),
    ("PropagationComplete", |w, m, a| w.need(m, a[0], RM, 0x40).and(Err(Out::St(st::OBJECT_NAME_NOT_FOUND)))),
    ("PropagationFailed", |w, m, a| w.need(m, a[0], RM, 0x40).and(Err(Out::St(st::OBJECT_NAME_NOT_FOUND)))),
    ("CreateEnlistment", |w, m, a| {
        let rm = w.need(m, a[2], RM, 8)?;
        let t = w.need(m, a[3], HEAVY, ENLIST)?;
        w.enlist(m, [a[0], a[1], a[4]], rm, t, a[5] as u32, a[6] as u32, a[7])
    }),
    ("OpenEnlistment", open_enlistment),
    ("QueryInformationEnlistment", query_enlistment),
    ("SetInformationEnlistment", set_enlistment),
    ("RecoverEnlistment", |w, m, a| {
        let en = w.need(m, a[0], EN, 4)?;
        w.recover_enlistment(m, en, a[1])?;
        w.goes_on(m, st::SUCCESS, 0)
    }),
    ("PrePrepareEnlistment", |w, m, a| from_above(w, m, a, Goal::First)),
    ("PrepareEnlistment", |w, m, a| from_above(w, m, a, Goal::Prepare)),
    ("CommitEnlistment", |w, m, a| from_above(w, m, a, Goal::Commit)),
    ("RollbackEnlistment", |w, m, a| said(w, m, a, Word::Undo)),
    ("PrePrepareComplete", |w, m, a| said(w, m, a, Word::First)),
    ("PrepareComplete", |w, m, a| said(w, m, a, Word::Prepared)),
    ("CommitComplete", |w, m, a| said(w, m, a, Word::Committed)),
    ("ReadOnlyEnlistment", |w, m, a| said(w, m, a, Word::ReadOnly)),
    ("RollbackComplete", |w, m, a| said(w, m, a, Word::Undone)),
    ("SinglePhaseReject", |w, m, a| said(w, m, a, Word::NotAlone)),
];

pub const TM: &str = "TmTm";
pub const RM: &str = "TmRm";
pub const EN: &str = "TmEn";

const MOST_MANAGERS: usize = 4096;
const MOST_ENLISTMENTS: usize = 16_384;
const MOST_NOTES: usize = 65_536;
const MOST_WANTS: usize = 1024;
const MOST_INFO: usize = 0x8000;
const LOG_FILE: u64 = 0x1_0000;
const LOG_PART: u64 = 0x8_0000;
const LOG_FORM: [u8; 2] = [0x15, 0];
const SYSTEM: u32 = u32::MAX;

type Guid = [u8; 16];

#[derive(Clone, Default, Keep)]
pub struct Tm {
    pub id: Guid,
    pub clock: i64,
    pub own: Guid,
    pub log: Option<Arc<str>>,
    pub ready: bool,
    pub over: bool,
}

#[derive(Clone, Default, Keep)]
pub struct Log {
    tm: Guid,
    own: Guid,
    id: Guid,
    path: Arc<str>,
    node: crate::vfs::Id,
    pub open: Vec<Open>,
    clock: i64,
    doubt: bool,
}

/// An enlistment in a log: its transaction is committed, but it has not confirmed that yet.
#[derive(Clone, Default, Keep)]
pub struct Open {
    rm: Guid,
    pub en: Guid,
    txn: Guid,
    mask: u32,
    info: Arc<[u8]>,
}

#[derive(Clone, Default, Keep)]
pub struct Rm {
    pub id: Guid,
    pub tm: u32,
    text: Arc<str>,
    pub lasting: bool,
    pub notes: VecDeque<Note>,
    port: Option<(u32, u64)>,
    wants: VecDeque<Want>,
    pub call: Option<(u64, u64)>,
    pub over: bool,
}

/// A notification. `en` is 0 when it does not concern an enlistment.
#[derive(Clone, Copy, Default, Debug, Keep)]
pub struct Note {
    pub en: u32,
    pub key: u64,
    pub what: u32,
    pub clock: i64,
    pub open: Option<[Guid; 2]>,
}

#[derive(Clone, Copy, Default, Keep)]
struct Want {
    pid: u32,
    at: u64,
    size: u32,
    context: u64,
}

#[derive(Clone, Default, Keep)]
pub struct En {
    pub id: Guid,
    pub rm: u32,
    pub txn: u32,
    of: [Guid; 2],
    pub key: u64,
    pub mask: u32,
    /// A superior enlistment, which leads the transaction instead of following it.
    pub above: bool,
    pub at: At,
    pub good: bool,
    pub bad: bool,
    info: Arc<[u8]>,
    pub uses: u32,
}

#[derive(Clone, Default, Keep)]
pub struct Managers {
    pub tms: BTreeMap<u32, Tm>,
    pub rms: BTreeMap<u32, Rm>,
    pub ens: BTreeMap<u32, En>,
    pub logs: BTreeMap<Box<str>, Log>,
    calls: VecDeque<(u32, u32, Note)>,
    pub job: bool,
    waits: BTreeMap<u32, u32>,
    pub risky: bool,
    pub sent: u64,
    made: u32,
}

impl Managers {
    pub fn weight(&self) -> u64 {
        let notes: usize = self.rms.values().map(|r| r.notes.len() + r.wants.len()).sum();
        let info: usize = self.ens.values().map(|e| e.info.len()).sum();
        let open: usize = self.logs.values().flat_map(|l| &l.open).map(|o| 100 + o.info.len()).sum();
        (300 * (self.tms.len() + self.rms.len() + self.ens.len() + self.logs.len())
            + 40 * (notes + self.calls.len())
            + info
            + open) as u64
    }

    fn is_full(&self) -> bool {
        self.rms.values().map(|r| r.notes.len()).sum::<usize>() + self.calls.len() >= MOST_NOTES
    }

    pub fn use_key(&mut self, en: u32, more: bool) -> Option<(u64, u32)> {
        let e = self.ens.get_mut(&en).filter(|e| e.uses > 0)?;
        e.uses = if more { e.uses.saturating_add(1) } else { e.uses - 1 };
        Some((e.key, e.uses))
    }

    pub fn next_call(&mut self, tid: u32, system: bool) -> Option<(u32, Note)> {
        let i = self.calls.iter().position(|c| c.0 == tid || system && matches!(c.0, 0 | SYSTEM))?;
        self.calls.remove(i).map(|c| (c.1, c.2))
    }

    pub fn claim(&mut self, tid: u32) {
        self.calls.iter_mut().filter(|c| c.0 == 0).for_each(|c| c.0 = tid)
    }

    pub fn hand_over(&mut self) {
        self.claim(SYSTEM)
    }

    fn has_open(&self, rm: u32) -> bool {
        self.of_rm(rm).any(|e| matches!(e.at, At::Prepared | At::Commit))
    }

    pub fn clock_of_rm(&mut self, rm: u32, to: i64) {
        let tm = self.rms.get(&rm).map_or(0, |r| r.tm);
        if let Some(t) = self.tms.get_mut(&tm) {
            t.clock = t.clock.max(to)
        }
    }

    fn of_rm(&self, rm: u32) -> impl Iterator<Item = &En> {
        self.ens.values().filter(move |e| e.rm == rm && e.txn != 0)
    }
}

impl Book {
    pub fn has_calls(&self, tid: u32, system: bool) -> bool {
        self.managers.calls.iter().any(|c| c.0 == tid || system && matches!(c.0, 0 | SYSTEM))
    }

    pub fn routines(&self) -> impl Iterator<Item = u64> + '_ {
        self.managers.rms.values().filter_map(|r| Some(r.call?.0))
    }

    pub fn routine_of(&self, rm: u32) -> Option<(u64, u64)> {
        self.managers.rms.get(&rm)?.call
    }

    pub fn of_enlistment(&self, en: u32) -> u32 {
        self.managers.ens.get(&en).map_or(0, |e| e.txn)
    }

    pub fn id_of(&self, t: u32) -> Guid {
        self.all.get(&t).map_or([0; 16], |x| x.id)
    }
}

impl Windows {
    pub fn set_routine(&mut self, m: &mut Machine, rm: u32, func: u64, key: u64) {
        let Some(r) = self.managers().rms.get_mut(&rm) else { return };
        r.call = Some((func, key));
        for n in std::mem::take(&mut r.notes) {
            self.hold(n.en);
            self.managers().calls.push_back((0, rm, n));
            crate::kernel::tm::notes_wait(self, m)
        }
    }

    pub fn current_txn(&self, m: &mut Machine) -> Result<u32, Out> {
        let teb = self.tasks.get(&m.tid()).map_or(0, |t| t.teb);
        let h = if teb == 0 { 0 } else { m.cpu.read_u64(teb + IN_TEB).unwrap_or(0) };
        if h == 0 || h == u64::MAX {
            Ok(0)
        } else {
            self.need(m, h, HEAVY, 0)
        }
    }

    pub fn managers(&mut self) -> &mut Managers {
        Arc::make_mut(&mut self.txn.managers)
    }

    fn fresh_id(&mut self, m: &Machine) -> Guid {
        let k = self.managers();
        k.made += 1;
        let n = k.made;
        new_id(self, m, n)
    }

    /// `TRANSACTION_ENLISTMENT_PAIR`: its id and that of its resource manager.
    pub fn pair(&self, en: u32) -> Vec<u8> {
        let e = self.txn.managers.ens.get(&en).cloned().unwrap_or_default();
        [e.id, e.of[1]].concat()
    }

    pub fn is_left(&self, m: &Machine, id: u32) -> bool {
        self.objs.get(id).is_none_or(|o| o.handles == 0) && !self.has_pointer(m, id)
    }

    fn has_pointer(&self, m: &Machine, id: u32) -> bool {
        let Some(k) = self.ke.as_ref() else { return false };
        let handles = !k.misc.let_go.contains(&id) as i64;
        k.shown.get(&id).is_some_and(|at| self.refs(m, *at) > handles)
    }

    pub fn managed_closed(&mut self, m: &mut Machine, id: u32, kind: &str) {
        if self.has_pointer(m, id) {
            return;
        }
        match kind {
            TM => {
                if self.txn.managers.tms.get(&id).is_none_or(|t| t.over) {
                    return;
                }
                self.log_keeps(id);
                let roots: Vec<u32> =
                    self.txn.all.iter().filter(|(_, x)| x.root == id && !x.ens.is_empty()).map(|x| *x.0).collect();
                for t in roots {
                    self.is_cut(m, t)
                }
                let k = &self.txn.managers;
                let ens: Vec<u32> = k
                    .ens
                    .iter()
                    .filter(|(_, e)| k.rms.get(&e.rm).is_some_and(|r| r.tm == id))
                    .filter(|(_, e)| self.txn.all.get(&e.txn).is_some_and(|x| x.root != id))
                    .map(|e| *e.0)
                    .collect();
                for e in ens {
                    let (at, t) = self.txn.managers.ens.get(&e).map_or((At::Over, 0), |e| (e.at, e.txn));
                    if let Some(x) = self.txn.all.get_mut(&t).filter(|_| matches!(at, At::Prepared | At::Commit)) {
                        Arc::make_mut(x).short = true
                    }
                    self.is_gone(m, e, "the manager of an enlisted participant is closed")
                }
                if let Some(t) = self.managers().tms.get_mut(&id) {
                    t.over = true
                }
                let k = &self.txn.managers;
                let rest: Vec<u32> =
                    k.ens.iter().filter(|(_, e)| k.rms.get(&e.rm).is_some_and(|r| r.tm == id)).map(|e| *e.0).collect();
                for e in rest {
                    self.forgets(m, e)
                }
            }
            RM => {
                let Some(r) = self.managers().rms.get_mut(&id) else { return };
                (r.over, r.call) = (true, None);
                r.wants.clear();
                let port = r.port.take();
                let ens: Vec<u32> = self.txn.managers.ens.iter().filter(|e| e.1.rm == id).map(|e| *e.0).collect();
                for e in ens {
                    self.is_gone(m, e, "a resource manager in it is closed")
                }
                if let Some(r) = self.managers().rms.get_mut(&id) {
                    r.notes.clear()
                }
                if let Some((p, _)) = port {
                    self.unref(m, p)
                }
            }
            EN => self.is_gone(m, id, "an enlistment in it is closed"),
            _ => {}
        }
    }

    fn log_keeps(&mut self, tm: u32) {
        let k = &self.txn.managers;
        let Some((log, clock)) = k.tms.get(&tm).and_then(|t| Some((t.log.as_ref()?.to_lowercase(), t.clock))) else {
            return;
        };
        let mine = |e: &&En| k.rms.get(&e.rm).is_some_and(|r| r.tm == tm && r.lasting) && e.txn != 0;
        let doubt = k.ens.values().filter(mine).any(|e| {
            e.at == At::Prepared
                && self.txn.runs(e.txn)
                && self.txn.all.get(&e.txn).is_some_and(|x| x.root != tm || x.phase == Phase::Prepared)
        });
        let open: Vec<Open> = k
            .ens
            .values()
            .filter(mine)
            .filter(|e| e.at == At::Commit)
            .map(|e| Open { rm: e.of[1], en: e.id, txn: e.of[0], mask: e.mask, info: e.info.clone() })
            .collect();
        if let Some(l) = self.managers().logs.get_mut(&*log) {
            l.doubt |= doubt;
            if !open.is_empty() {
                (l.open, l.clock) = (open, clock)
            }
        }
    }

    pub fn recover_tm(&mut self, tm: u32) -> R {
        let k = self.managers();
        let t = k.tms.get_mut(&tm).ok_or(Out::St(st::TRANSACTIONMANAGER_NOT_FOUND))?;
        let Some(log) = t.log.as_ref().map(|l| l.to_lowercase()) else { return Err(Out::St(st::TM_VOLATILE)) };
        t.ready = true;
        let Some(l) = k.logs.get_mut(&*log).filter(|l| !l.open.is_empty()) else { return Ok(st::SUCCESS) };
        t.clock = t.clock.max(l.clock);
        for o in std::mem::take(&mut l.open) {
            let there = self.txn.managers.rms.iter().find(|r| r.1.tm == tm && r.1.id == o.rm).map(|r| *r.0);
            let rm = there.unwrap_or_else(|| {
                let rm = self.new_obj(Ob::Plain(RM));
                self.hold(tm);
                self.managers().rms.insert(rm, Rm { id: o.rm, tm, lasting: true, over: true, ..Default::default() });
                rm
            });
            let (t, en) = (self.new_obj(Ob::Plain(HEAVY)), self.new_obj(Ob::Plain(EN)));
            self.txn.count += 1;
            let number = self.txn.count;
            self.txn.all.insert(
                t,
                Arc::new(Txn {
                    number,
                    id: o.txn,
                    outcome: COMMITTED,
                    phase: Phase::Commit,
                    ens: vec![en],
                    root: tm,
                    ..Default::default()
                }),
            );
            self.managers().ens.insert(
                en,
                En {
                    id: o.en,
                    rm,
                    txn: t,
                    of: [o.txn, o.rm],
                    mask: o.mask,
                    at: At::Commit,
                    info: o.info,
                    uses: 1,
                    ..Default::default()
                },
            );
            for i in [rm, t, en] {
                self.hold(i)
            }
        }
        Ok(st::SUCCESS)
    }

    pub fn managed_gone(&mut self, m: &mut Machine, id: u32, kind: &str) {
        match kind {
            TM => {
                self.managers().tms.remove(&id);
            }
            RM => {
                let Some(r) = self.managers().rms.remove(&id) else { return };
                if let Some((p, _)) = r.port {
                    self.unref(m, p)
                }
                self.unref(m, r.tm)
            }
            EN => {
                let Some(e) = self.managers().ens.remove(&id) else { return };
                self.unref(m, e.rm)
            }
            _ => {}
        }
    }

    pub fn has_notes(&self, rm: u32) -> bool {
        self.txn.managers.rms.get(&rm).is_none_or(|r| !r.notes.is_empty())
    }

    pub fn notify_rm(&mut self, m: &mut Machine, rm: u32, mut n: Note) {
        let k = self.managers();
        let Some(r) = k.rms.get_mut(&rm) else { return };
        let Some(t) = k.tms.get(&r.tm).filter(|t| !t.over) else { return };
        n.clock = t.clock;
        k.sent += 1;
        if r.call.is_some() {
            k.calls.push_back((0, rm, n));
            self.hold(n.en);
            return crate::kernel::tm::notes_wait(self, m);
        }
        if r.over {
            return;
        }
        r.notes.push_back(n);
        self.serve_wants(m, rm);
        self.signal(m, rm);
        m.yield_now()
    }

    fn serve_wants(&mut self, m: &mut Machine, rm: u32) {
        while let Some(r) = self.managers().rms.get_mut(&rm) {
            let Some((port, key)) = r.port.filter(|_| !r.notes.is_empty() && !r.wants.is_empty()) else { return };
            let (n, x) = (r.notes.pop_front().unwrap(), r.wants.pop_front().unwrap());
            if self.procs.get(&x.pid).is_none_or(|p| p.exit.is_some()) {
                self.managers().rms.get_mut(&rm).unwrap().notes.push_front(n);
                continue;
            }
            let b = shape(&n);
            let status = if b.len() > x.size as usize {
                self.managers().rms.get_mut(&rm).unwrap().notes.push_front(n);
                st::BUFFER_TOO_SMALL
            } else if self.inside(m, x.pid, |_, m| m.cpu.write(x.at, &b).is_ok()) {
                st::SUCCESS
            } else {
                st::ACCESS_VIOLATION
            };
            self.complete(m, port, iocp::Done { key, context: x.context, status, info: b.len() as u64, packet: 0 })
        }
    }

    pub fn recover_rm(&mut self, m: &mut Machine, rm: u32) -> R {
        let k = &self.txn.managers;
        let r = k.rms.get(&rm).ok_or(Out::St(st::RESOURCEMANAGER_NOT_FOUND))?;
        let t = k.tms.get(&r.tm).ok_or(Out::St(st::TRANSACTIONMANAGER_NOT_FOUND))?;
        if !t.ready || t.over {
            return Err(Out::St(st::TRANSACTIONMANAGER_NOT_ONLINE));
        }
        if r.lasting && t.log.as_ref().and_then(|l| k.logs.get(&*l.to_lowercase())).is_some_and(|l| l.doubt) {
            return unknown("recovering transactions that were undecided when the manager with their log was closed is not supported");
        }
        if k.is_full() {
            return Err(Out::St(st::INSUFFICIENT_RESOURCES));
        }
        let all_ready =
            |e: &En| e.at == At::Prepared && self.txn.all.get(&e.txn).is_some_and(|x| x.phase == Phase::Prepared);
        let open = k.ens.iter().filter(|e| e.1.rm == rm && e.1.txn != 0 && (e.1.at == At::Commit || all_ready(e.1)));
        let open: Vec<(u32, u32, [Guid; 2])> =
            open.map(|(n, e)| (*n, if e.above { RECOVER_QUERY } else { RECOVER }, [e.id, e.of[0]])).collect();
        for (en, what, ids) in open {
            self.notify_rm(m, rm, Note { en, what, open: Some(ids), ..Default::default() })
        }
        self.notify_rm(m, rm, Note { what: LAST_RECOVER, ..Default::default() });
        Ok(st::PENDING)
    }

    pub fn recover_enlistment(&mut self, m: &mut Machine, en: u32, key: u64) -> R {
        let e = self.managers().ens.get_mut(&en).ok_or(Out::St(st::ENLISTMENT_NOT_FOUND))?;
        e.key = key;
        let (at, rm, good) = (e.at, e.rm, e.good);
        match at {
            At::Commit if self.txn.managers.is_full() => Err(Out::St(st::INSUFFICIENT_RESOURCES)),
            At::Commit => {
                self.notify_rm(m, rm, Note { en, key, what: note::COMMIT, ..Default::default() });
                Ok(st::SUCCESS)
            }
            At::Over if good => Ok(st::SUCCESS),
            _ => Err(Out::St(st::TRANSACTION_REQUEST_NOT_VALID)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn enlist(&mut self, m: &mut Machine, to: [u64; 3], rm: u32, t: u32, options: u32, mask: u32, key: u64) -> R {
        m.cpu.probe_write(to[0], 8)?;
        let above = options & 1 != 0;
        if options & !1 != 0 || !mask_fits(mask, above) {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        let k = &self.txn.managers;
        let there = |r: &&Rm| !r.over && k.tms.get(&r.tm).is_some_and(|t| !t.over);
        let r = k.rms.get(&rm).filter(there).ok_or(Out::St(st::TRANSACTIONMANAGER_NOT_ONLINE))?;
        let x = self
            .txn
            .all
            .get(&t)
            .filter(|x| x.outcome == super::OPEN && x.phase == Phase::Runs)
            .ok_or(Out::St(st::TRANSACTION_NOT_ACTIVE))?;
        if above && x.above != 0 {
            return Err(Out::St(st::TRANSACTION_SUPERIOR_EXISTS));
        }
        let root = match x.root {
            0 if x.sides.is_some() => FILES,
            0 => r.tm,
            t => t,
        };
        if above && root != r.tm {
            return Err(Out::St(st::TRANSACTION_NOT_ROOT));
        }
        if above && !r.lasting && k.tms.get(&r.tm).is_some_and(|t| t.log.is_some()) {
            return Err(Out::St(st::TM_VOLATILE));
        }
        if k.ens.len() >= MOST_ENLISTMENTS || k.is_full() {
            return Err(Out::St(st::INSUFFICIENT_RESOURCES));
        }
        let of = [x.id, r.id];
        let mut all: A = [0; MAX_ARGS];
        all[..3].copy_from_slice(&to);
        let s = self.create(m, &all, |_| Ob::Plain(EN))?;
        if s != st::SUCCESS {
            return Ok(s);
        }
        let h = m.cpu.read_u64(to[0])?;
        let en = self.handle(m, h)?.obj;
        let id = self.fresh_id(m);
        self.managers().ens.insert(en, En { id, rm, txn: t, of, key, mask, above, uses: 1, ..Default::default() });
        // a transaction and its active enlistments keep each other alive
        for i in [rm, t, en] {
            self.hold(i)
        }
        let x = self.txn.all.get_mut(&t).map(Arc::make_mut).unwrap();
        x.root = root;
        match () {
            _ if above => {
                x.above = en;
                x.ens.insert(0, en)
            }
            _ if mask & note::ALONE != 0 => {
                let first = (x.above != 0) as usize;
                x.ens.insert(first, en)
            }
            _ => x.ens.push(en),
        }
        Ok(st::SUCCESS)
    }

    pub fn goes_on(&mut self, m: &mut Machine, status: u32, until: u32) -> R {
        if crate::kernel::tm::has_to_tell(self, m, until) {
            let (nr, a) = self.current;
            return crate::kernel::tm::tell(self, m, status, until, Some((nr, a))).map(|v| v as u32);
        }
        if until != 0 && !self.txn.settled(until) {
            let (nr, a) = self.current;
            return Err(self.waits_for(m, until, nr, &a));
        }
        Ok(if until != 0 { self.txn.came_to(until, status) } else { status })
    }

    pub fn begins_wait(&mut self, m: &mut Machine, t: u32) {
        self.hold(t);
        if let Some(old) = self.managers().waits.insert(m.tid(), t) {
            self.unref(m, old)
        }
    }

    pub fn waited_for(&mut self, m: &Machine) -> Option<u32> {
        self.again.as_ref()?;
        self.managers().waits.remove(&m.tid())
    }

    pub fn stops_wait(&mut self, m: &mut Machine) {
        if let Some(t) = self.managers().waits.remove(&m.tid()) {
            self.unref(m, t)
        }
    }

    pub fn thread_leaves_txns(&mut self, m: &mut Machine, tid: u32) {
        if let Some(t) = self.txn.managers.waits.get(&tid).copied() {
            self.managers().waits.remove(&tid);
            self.unref(m, t)
        }
        if self.ke.is_some() {
            crate::kernel::tm::thread_ends(self, m, tid)
        }
    }

    pub fn tells_no_more(&mut self, m: &mut Machine, tid: u32) {
        if self.txn.has_calls(tid, false) {
            self.managers().calls.iter_mut().filter(|c| c.0 == tid).for_each(|c| c.0 = SYSTEM);
            crate::kernel::tm::notes_wait(self, m)
        }
    }

    pub fn waits_for(&mut self, m: &mut Machine, t: u32, nr: u32, a: &A) -> Out {
        self.begins_wait(m, t);
        match self.sleep(m, sync::Kind::Again(sync::Cond::Settled(t)), false, None, "the end of a transaction".into()) {
            Out::Wait(mut x) => {
                x.what = std::iter::once(nr as u64).chain(a.iter().copied()).collect();
                Out::Wait(x)
            }
            o => o,
        }
    }
}

/// `TRANSACTION_NOTIFICATION`.
fn shape(n: &Note) -> Vec<u8> {
    let more = n.open.map_or(vec![], |ids| ids.concat());
    Bytes::new().u64(n.key).u32(n.what).u32(0).u64(n.clock as u64).u64(more.len() as u64).raw(&more).0
}

/// Whether an enlistment may ask for these notifications. Rollback is mandatory, and prepare
/// requires commit.
fn mask_fits(mask: u32, above: bool) -> bool {
    let low = mask & 0xf;
    if above {
        return low == note::UNDO && mask & (0xc000_0000 | note::ALONE) == 0;
    }
    let steps = low & note::UNDO != 0
        && low & (note::FIRST | note::COMMIT) != 0
        && (low & note::PREPARE == 0 || low & note::COMMIT != 0);
    steps && mask & 0xc600_00f0 == 0 && (mask & note::ALONE == 0 || low & 0xe == 0xe)
}

fn manager(w: &mut Windows, m: &mut Machine, call: impl FnOnce(&mut Windows, &mut Machine) -> R) -> R {
    let closed = w.proc(m).kept.get(&CLOSED).is_some_and(|b| b[0] as u32 & KTM != 0);
    if closed {
        Err(Out::St(st::ACCESS_DENIED))
    } else {
        call(w, m)
    }
}

fn log_name(m: &mut Machine, at: u64) -> Result<Option<String>, Out> {
    Ok(if at == 0 { None } else { Some(text(m, at)?).filter(|t| !t.is_empty()) })
}

fn log_file(m: &Machine, name: &str) -> Result<String, Out> {
    let no = Out::St(st::OBJECT_PATH_NOT_FOUND);
    let Some(p) = name.strip_prefix(r"\??\").filter(|p| p.as_bytes().get(1) == Some(&b':')) else { return Err(no) };
    let up = p
        .rsplit_once('\\')
        .map(|p| if p.0.len() == 2 { format!("{}\\", p.0) } else { p.0.to_string() })
        .ok_or(Out::St(st::OBJECT_PATH_NOT_FOUND))?;
    let files = &m.sys.world.files;
    files.find(&load::vfs_path(&up)).and_then(|d| files.get(d)).filter(|d| d.is_dir()).ok_or(no)?;
    Ok(load::vfs_path(&format!("{p}.blf")))
}

fn create_manager(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    m.cpu.probe_write(a[0], 8)?;
    let options = a[4] as u32;
    let volatile = options & 1 != 0;
    let name = log_name(m, a[3])?;
    if options & !0x3f != 0 || volatile != name.is_none() || volatile && options & 6 != 0 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    if attr(m, a[2])?.name.is_some_and(|n| !n.is_empty()) {
        return Err(Out::St(st::OBJECT_NAME_INVALID));
    }
    if w.txn.managers.tms.len() >= MOST_MANAGERS || w.txn.managers.logs.len() >= MOST_MANAGERS {
        return Err(Out::St(st::INSUFFICIENT_RESOURCES));
    }
    let tm = match name {
        None => Tm { id: w.fresh_id(m), own: w.fresh_id(m), clock: 1, ready: true, ..Default::default() },
        Some(n) => {
            let first = log_file(m, &n)?;
            let there = m.sys.world.files.find(&first);
            match (w.txn.managers.logs.get(&*n.to_lowercase()).filter(|l| Some(l.node) == there), there) {
                (Some(l), _) if w.txn.managers.tms.values().any(|t| t.id == l.tm && !t.over) => {
                    return Err(Out::St(st::OBJECT_NAME_COLLISION))
                }
                (Some(l), _) => Tm { id: l.tm, own: l.own, clock: 1, log: Some(l.path.clone()), ..Default::default() },
                (None, Some(f)) => {
                    let mut b = [0; 2];
                    let n = m.sys.world.files.get(f).and_then(|n| n.data()).map_or(0, |d| d.read(0, &mut b));
                    return if n == 2 && b == LOG_FORM {
                        unknown("transaction logs written by Windows itself are not supported")
                    } else {
                        Err(Out::St(st::LOG_METADATA_CORRUPT))
                    };
                }
                (None, None) => {
                    let node = make_log(w, m, &n)?;
                    let l = Log {
                        tm: w.fresh_id(m),
                        own: w.fresh_id(m),
                        id: w.fresh_id(m),
                        path: n.as_str().into(),
                        node,
                        ..Default::default()
                    };
                    let t = Tm { id: l.tm, own: l.own, clock: 1, log: Some(l.path.clone()), ..Default::default() };
                    w.managers().logs.insert(n.to_lowercase().into(), l);
                    t
                }
            }
        }
    };
    let r = w.create(m, a, |_| Ob::Plain(TM))?;
    let h = m.cpu.read_u64(a[0])?;
    let id = w.handle(m, h)?.obj;
    w.managers().tms.insert(id, tm);
    Ok(r)
}

fn make_log(w: &mut Windows, m: &mut Machine, name: &str) -> Result<crate::vfs::Id, Out> {
    m.may_write(LOG_FILE + 2 * LOG_PART)?;
    let part = |n: u32| format!("{name}Container{n:020}");
    let is_free = |n: &u32| m.sys.world.files.find(&load::vfs_path(&part(*n)[4..])).is_none();
    let free: Vec<String> = (1..10_000).filter(is_free).take(2).map(part).collect();
    let mut made: Vec<crate::vfs::Id> = vec![];
    for (i, file) in std::iter::once(format!("{name}.blf")).chain(free).enumerate() {
        let at = Attr { name: Some(file), flags: OBJ_CASE_INSENSITIVE, ..Default::default() };
        // FILE_NON_DIRECTORY_FILE
        let want = file::Want {
            access: 0x12_0116,
            share: 0,
            how: file::CREATE,
            options: 0x40,
            attributes: 0x20,
            ..Default::default()
        };
        let f = match w.open_path(m, &at, &want) {
            Ok((f, _)) => f,
            Err(o) => {
                for n in made {
                    let p = m.sys.world.files.path_of(n);
                    let (up, last) = p.rsplit_once('/').unwrap_or(("", &p));
                    if let Some(d) = m.sys.world.files.find(if up.is_empty() { "/" } else { up }) {
                        let _ = m.sys.world.files.unlink(d, last.as_bytes(), false);
                    }
                }
                return Err(o);
            }
        };
        if let Body::Disk(n) = f.body {
            made.push(n);
            if let Some(crate::vfs::Kind::File(d)) = m.sys.world.files.get_mut(n).map(|n| &mut n.kind) {
                d.resize(if i == 0 { LOG_FILE } else { LOG_PART })
            }
        }
        w.drop_node(m, &f)
    }
    w.partial(m, "the files of a transaction log have their size, but no contents");
    made.first().copied().ok_or(Out::St(st::ACCESS_DENIED))
}

fn open_manager(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    m.cpu.probe_write(a[0], 8)?;
    let at = attr(m, a[2])?;
    let name = log_name(m, a[3])?;
    let missing = Out::St(st::TRANSACTIONMANAGER_NOT_FOUND);
    if a[5] as u32 & !0x3f != 0 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let tm = if a[4] != 0 {
        let id = m.cpu.read_vec(a[4], 16)?;
        w.txn.managers.tms.iter().find(|t| t.1.id[..] == id && !t.1.over).map(|t| *t.0).ok_or(missing)?
    } else if let Some(n) = name {
        log_file(m, &n)?;
        let low = n.to_lowercase();
        let same = |t: &Tm| !t.over && t.log.as_ref().is_some_and(|l| l.to_lowercase() == low);
        w.txn.managers.tms.iter().find(|t| same(t.1)).map(|t| *t.0).ok_or(missing)?
    } else {
        return Err(match &at.name {
            None if a[2] == 0 => Out::St(st::INVALID_PARAMETER),
            None => Out::St(st::OBJECT_PATH_SYNTAX_BAD),
            Some(_) => match w.named(m, &at) {
                Err(e) => e,
                Ok(_) => missing,
            },
        });
    };
    hand_out(w, m, tm, a[0], a[1], at.flags)
}

fn hand_out(w: &mut Windows, m: &mut Machine, id: u32, to: u64, access: u64, flags: u32) -> R {
    let access = w.grant(m, id, access as u32)?;
    let h = w.new_handle(m, id, access, flags);
    m.cpu.write_u64(to, h)?;
    Ok(st::SUCCESS)
}

fn tm_of(w: &Windows, m: &Machine, h: u64, access: u32) -> Result<(u32, Tm), Out> {
    let id = w.need(m, h, TM, access)?;
    Ok((id, w.txn.managers.tms.get(&id).cloned().ok_or(Out::St(st::TRANSACTIONMANAGER_NOT_FOUND))?))
}

/// The class and the length of a query are checked before the handle. `sizes` holds the exact length
/// for each class, 0 for any.
fn asked_right(a: &A, sizes: &[(u32, u32)]) -> Result<(), Out> {
    match sizes.iter().find(|s| s.0 == a[1] as u32) {
        None => Err(Out::St(st::INVALID_INFO_CLASS)),
        Some((_, n)) if *n != 0 && *n != a[3] as u32 => Err(Out::St(st::INFO_LENGTH_MISMATCH)),
        _ => Ok(()),
    }
}

fn exact(m: &mut Machine, a: &A, b: &[u8]) -> R {
    m.cpu.write(a[2], b)?;
    needed(m, a[4], b.len())?;
    Ok(st::SUCCESS)
}

fn needed(m: &mut Machine, at: u64, n: usize) -> Result<(), Out> {
    if at != 0 {
        m.cpu.write_u32(at, n as u32)?
    }
    Ok(())
}

fn query_manager(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    asked_right(a, &[(0, 24), (1, 16), (2, 0), (4, 8), (5, 16)])?;
    let (_, t) = tm_of(w, m, a[0], 1)?;
    match a[1] as u32 {
        0 => exact(m, a, &Bytes::new().raw(&t.id).u64(t.clock as u64).0),
        1 => match t.log.as_ref().and_then(|l| w.txn.managers.logs.get(&*l.to_lowercase())) {
            Some(l) => exact(m, a, &l.id),
            None => {
                needed(m, a[4], 0)?;
                Err(Out::St(st::INVALID_PARAMETER))
            }
        },
        2 => {
            let path = to_wide(t.log.as_deref().unwrap_or(""));
            let size = a[3] as u32 as usize;
            needed(m, a[4], path.len() + 8)?;
            if size < 8 + path.len() && !(path.is_empty() && size >= 4) {
                return if path.is_empty() {
                    Err(Out::St(st::BUFFER_TOO_SMALL))
                } else {
                    unknown(format!("querying the path of a transaction log with only {size} bytes is not supported"))
                };
            }
            let b = Bytes::new().u32(path.len() as u32).raw(&path).u16(0).0;
            m.cpu.write(a[2], &b[..b.len().min(size)])?;
            Ok(st::SUCCESS)
        }
        4 => exact(m, a, &[0; 8]),
        5 => exact(m, a, &[0; 16]),
        _ => Err(Out::St(st::INVALID_INFO_CLASS)),
    }
}

fn set_manager(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    asked_right(a, &[(3, 0)])?;
    if a[3] as u32 != 0 {
        return Err(Out::St(st::INFO_LENGTH_MISMATCH));
    }
    let (_, t) = tm_of(w, m, a[0], 2)?;
    if t.log.is_none() {
        Err(Out::St(st::TM_VOLATILE))
    } else {
        unknown("changing how a transaction log is taken over is not supported")
    }
}

fn recover_manager(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let (id, _) = tm_of(w, m, a[0], 4)?;
    w.recover_tm(id)
}

fn rename(_: &mut Windows, m: &mut Machine, a: &A) -> R {
    let name = text(m, a[0])?;
    m.cpu.read_vec(a[1], 16)?;
    let first = log_file(m, &name)?;
    if m.sys.world.files.find(&first).is_none() {
        return Err(Out::St(st::TRANSACTIONMANAGER_NOT_FOUND));
    }
    unknown("changing the identity of a transaction log is not supported")
}

/// `KTMOBJECT_CURSOR`: the last id seen, the number of ids that follow, and the ids.
fn enumerate(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [root, kind, buf, size, back, ..] = *a;
    let (kind, size) = (kind as u32, size as u32 as usize);
    if size < 36 || kind > 3 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    m.cpu.probe_write(back, 4)?;
    let k = w.txn.managers.clone();
    let mut ids: Vec<Guid> = match kind {
        0 if root == 0 => {
            w.txn.all.iter().filter(|(t, x)| x.phase != Phase::Over && w.kind_is(**t, HEAVY)).map(|t| t.1.id).collect()
        }
        0 => {
            let tm = w.need(m, root, TM, 1)?;
            let mine = |e: &&En| e.txn != 0 && k.rms.get(&e.rm).is_some_and(|r| r.tm == tm);
            k.ens.values().filter(mine).map(|e| e.of[0]).collect()
        }
        1 => {
            if root != 0 {
                w.need(m, root, TM, 1)?;
            }
            w.partial(m, "the transaction managers that Windows has for its volumes and its registry are not listed");
            k.tms.values().filter(|t| !t.over).map(|t| t.id).collect()
        }
        2 => {
            let tm = w.need(m, root, TM, 1)?;
            k.rms
                .values()
                .filter(|r| r.tm == tm && !r.over)
                .map(|r| r.id)
                .chain(k.tms.get(&tm).map(|t| t.own))
                .collect()
        }
        _ => {
            let rm = w.need(m, root, RM, 1)?;
            k.of_rm(rm).map(|e| e.id).collect()
        }
    };
    let last: Guid = m.cpu.read_vec(buf, 16)?.try_into().unwrap();
    ids.retain(|i| *i > last);
    ids.sort();
    ids.dedup();
    let room = (size - 20) / 16;
    ids.truncate(room);
    let Some(end) = ids.last() else {
        needed(m, back, 0)?;
        return Err(Out::St(st::NO_MORE_ENTRIES));
    };
    let b = ids.iter().fold(Bytes::new().raw(end).u32(ids.len() as u32), |b, i| b.raw(i)).0;
    m.cpu.write(buf, &b)?;
    needed(m, back, b.len())?;
    Ok(if ids.len() == room { st::SUCCESS } else { st::NO_MORE_ENTRIES })
}

fn create_rm(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    m.cpu.probe_write(a[0], 8)?;
    let (tm, t) = tm_of(w, m, a[2], 0x10)?;
    let id: Guid = m.cpu.read_vec(a[3], 16)?.try_into().unwrap();
    let about = if a[6] == 0 { String::new() } else { text(m, a[6])? };
    let options = a[5] as u32;
    if options & !3 != 0 || about.encode_utf16().count() > MOST_TEXT {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let lasting = options & 1 == 0;
    if lasting && t.log.is_none() {
        return Err(Out::St(st::TM_VOLATILE));
    }
    let k = &w.txn.managers;
    if t.own == id || k.rms.iter().any(|(n, r)| r.tm == tm && r.id == id && (!r.over || k.has_open(*n))) {
        return Err(Out::St(st::OBJECT_NAME_COLLISION));
    }
    if k.rms.len() >= MOST_MANAGERS {
        return Err(Out::St(st::INSUFFICIENT_RESOURCES));
    }
    let mut all: A = [0; MAX_ARGS];
    all[..3].copy_from_slice(&[a[0], a[1], a[4]]);
    let s = w.create(m, &all, |_| Ob::Plain(RM))?;
    if s != st::SUCCESS {
        return Ok(s);
    }
    let h = m.cpu.read_u64(a[0])?;
    let rm = w.handle(m, h)?.obj;
    w.hold(tm);
    w.managers().rms.insert(rm, Rm { id, tm, text: about.as_str().into(), lasting, ..Default::default() });
    Ok(s)
}

fn open_rm(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    m.cpu.probe_write(a[0], 8)?;
    let (tm, t) = tm_of(w, m, a[2], 1)?;
    if a[3] == 0 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let id = m.cpu.read_vec(a[3], 16)?;
    let flags = attr(m, a[4])?.flags;
    if !t.ready {
        return Err(Out::St(st::TRANSACTIONMANAGER_NOT_ONLINE));
    }
    let k = &w.txn.managers;
    let there = k.rms.iter().find(|(n, r)| r.tm == tm && r.id[..] == id && (!r.over || k.has_open(**n))).map(|r| *r.0);
    let rm = match there {
        Some(r) => r,
        None if t.own[..] == id => {
            let rm = w.new_obj(Ob::Plain(RM));
            w.hold(tm);
            w.managers().rms.insert(rm, Rm { id: t.own, tm, lasting: t.log.is_some(), ..Default::default() });
            rm
        }
        None => return Err(Out::St(st::RESOURCEMANAGER_NOT_FOUND)),
    };
    let r = hand_out(w, m, rm, a[0], a[1], flags)?;
    w.managers().rms.get_mut(&rm).unwrap().over = false;
    Ok(r)
}

fn query_rm(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    asked_right(a, &[(0, 0)])?;
    let rm = w.need(m, a[0], RM, 1)?;
    let size = a[3] as u32 as usize;
    needed(m, a[4], 0)?;
    if size < 24 {
        return Err(Out::St(st::BUFFER_TOO_SMALL));
    }
    let r = w.txn.managers.rms.get(&rm).ok_or(Out::St(st::RESOURCEMANAGER_NOT_FOUND))?;
    let t = to_wide(&r.text);
    let b = Bytes::new().raw(&r.id).u32(t.len() as u32).raw(&t).0;
    m.cpu.write(a[2], &b[..b.len().min(size)])?;
    needed(m, a[4], b.len().max(24))?;
    Ok(if size < b.len() { st::BUFFER_OVERFLOW } else { st::SUCCESS })
}

fn set_rm(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    match a[1] as u32 {
        1 if a[3] as u32 != 16 => return Err(Out::St(st::INFO_LENGTH_MISMATCH)),
        1 => {}
        _ => return Err(Out::St(st::INVALID_INFO_CLASS)),
    }
    let rm = w.need(m, a[0], RM, 2)?;
    let (h, key) = (m.cpu.read_u64(a[2])?, m.cpu.read_u64(a[2].wrapping_add(8))?);
    let port = w.need(m, h, "IoCompletion", 2)?;
    let r = w.managers().rms.get_mut(&rm).ok_or(Out::St(st::RESOURCEMANAGER_NOT_FOUND))?;
    if r.port.is_some() {
        return Err(Out::St(st::INVALID_DEVICE_STATE));
    }
    r.port = Some((port, key));
    w.hold(port);
    Ok(st::SUCCESS)
}

fn get_note(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, at, size, timeout, back, later, context, ..] = *a;
    let rm = w.need(m, h, RM, 0x10)?;
    let size = size as u32 as usize;
    let r = w.txn.managers.rms.get(&rm).ok_or(Out::St(st::RESOURCEMANAGER_NOT_FOUND))?;
    let (first, port, waiting) = (r.notes.front().copied(), r.port.is_some(), r.wants.len());
    if r.call.is_some() {
        return unknown("fetching notifications of a resource manager that has a callback routine is not supported");
    }
    if size > 0 {
        m.cpu.probe_write(at, size.min(shape(&Note::default()).len()))?
    }
    if later as u32 != 0 && !port {
        return Err(Out::St(st::INVALID_DEVICE_STATE));
    }
    if later as u32 != 0 && first.is_none() {
        if size < 32 {
            return Err(Out::St(st::BUFFER_TOO_SMALL));
        }
        if waiting >= MOST_WANTS {
            return Err(Out::St(st::INSUFFICIENT_RESOURCES));
        }
        let pid = m.pid();
        w.managers().rms.get_mut(&rm).unwrap().wants.push_back(Want { pid, at, size: size as u32, context });
        return Ok(st::PENDING);
    }
    let Some(n) = first else {
        let time = if timeout == 0 { None } else { Some(m.cpu.read_u64(timeout)? as i64) };
        let limit = time.and_then(|t| due(m, t));
        return Err(w.sleep_until(
            m,
            sync::Cond::Note(rm),
            false,
            limit,
            format!("a notification of {}", w.object(rm)),
        ));
    };
    let b = shape(&n);
    needed(m, back, b.len())?;
    if size < b.len() {
        return Err(Out::St(st::BUFFER_TOO_SMALL));
    }
    m.cpu.write(at, &b)?;
    w.managers().rms.get_mut(&rm).unwrap().notes.pop_front();
    Ok(st::SUCCESS)
}

fn open_enlistment(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    m.cpu.probe_write(a[0], 8)?;
    let rm = w.need(m, a[2], RM, 1)?;
    if a[3] == 0 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let id = m.cpu.read_vec(a[3], 16)?;
    let flags = attr(m, a[4])?.flags;
    let en = w.txn.managers.ens.iter().find(|e| e.1.rm == rm && e.1.txn != 0 && e.1.id[..] == id).map(|e| *e.0);
    hand_out(w, m, en.ok_or(Out::St(st::ENLISTMENT_NOT_FOUND))?, a[0], a[1], flags)
}

fn query_enlistment(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    asked_right(a, &[(0, 48), (1, 0), (2, 48)])?;
    let en = w.need(m, a[0], EN, 1)?;
    let e = w.txn.managers.ens.get(&en).ok_or(Out::St(st::ENLISTMENT_NOT_FOUND))?;
    match a[1] as u32 {
        0 => exact(m, a, &Bytes::new().raw(&e.id).raw(&e.of[0]).raw(&e.of[1]).0),
        1 => {
            let info = e.info.clone();
            needed(m, a[4], info.len())?;
            if (a[3] as u32 as usize) < info.len() {
                return Err(Out::St(st::BUFFER_TOO_SMALL));
            }
            m.cpu.write(a[2], &info)?;
            Ok(st::SUCCESS)
        }
        2 => exact(m, a, &[0; 48]),
        _ => Err(Out::St(st::INVALID_INFO_CLASS)),
    }
}

fn set_enlistment(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let size = a[3] as u32 as usize;
    match a[1] as u32 {
        1 if size == 0 => return Err(Out::St(st::INVALID_PARAMETER)),
        1 if size > MOST_INFO => return Err(Out::St(st::PARAMETER_QUOTA_EXCEEDED)),
        1 => {}
        _ => return Err(Out::St(st::INVALID_INFO_CLASS)),
    }
    let en = w.need(m, a[0], EN, 2)?;
    let b = m.cpu.read_vec(a[2], size)?;
    m.may_write(size as u64)?;
    w.managers().ens.get_mut(&en).ok_or(Out::St(st::ENLISTMENT_NOT_FOUND))?.info = b.into();
    Ok(st::SUCCESS)
}

fn from_above(w: &mut Windows, m: &mut Machine, a: &A, to: Goal) -> R {
    let en = w.need(m, a[0], EN, 0x10)?;
    let clock = w.clock_given(m, a[1])?;
    let s = w.lead(m, en, clock, to)?;
    w.goes_on(m, s, 0)
}

fn said(w: &mut Windows, m: &mut Machine, a: &A, what: Word) -> R {
    let en = w.need(m, a[0], EN, 8)?;
    let clock = w.clock_given(m, a[1])?;
    let s = w.enlisted_says(m, en, clock, what)?;
    w.goes_on(m, s, 0)
}
