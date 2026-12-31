//! Two-phase commit: every enlistment is asked to prepare, and once all are prepared the transaction
//! is committed. Until then each of them can roll it back.

use super::managers::*;
use super::*;

/// `TRANSACTION_NOTIFY_*` values.
pub mod note {
    pub const FIRST: u32 = 1;
    pub const PREPARE: u32 = 2;
    pub const COMMIT: u32 = 4;
    pub const UNDO: u32 = 8;
    /// Sent to the superior enlistment once all others have completed a phase.
    pub const ALL_FIRST: u32 = 0x10;
    pub const ALL_PREPARED: u32 = 0x20;
    pub const ALL_COMMITTED: u32 = 0x40;
    /// Single-phase commit: the only enlistment decides by itself.
    pub const ALONE: u32 = 0x200;
    pub const ASKED: u32 = 0x400_0000;
}

pub const RECOVER: u32 = 0x100;
pub const RECOVER_QUERY: u32 = 0x800;
pub const LAST_RECOVER: u32 = 0x2000;

#[derive(Clone, Copy, PartialEq, Eq, Default, Debug, Keep)]
pub enum Phase {
    #[default]
    Runs,
    Asked,
    First,
    FirstDone,
    Prepare,
    Prepared,
    Alone,
    Commit,
    Undo,
    Over,
}

/// The progress of an enlistment. Each state names the request that it has not answered yet.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug, Keep)]
pub enum At {
    #[default]
    Idle,
    First,
    Prepare,
    Prepared,
    Alone,
    Commit,
    Undo,
    Over,
}

#[derive(Clone, Copy, PartialEq, Eq, Default, Debug, Keep)]
pub enum Goal {
    First,
    Prepare,
    #[default]
    Commit,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Word {
    First,
    Prepared,
    Committed,
    Undone,
    ReadOnly,
    NotAlone,
    Undo,
}

impl Book {
    pub fn settled(&self, t: u32) -> bool {
        self.all.get(&t).is_none_or(|x| x.cut || x.outcome != OPEN && x.phase != Phase::Commit)
    }

    pub fn came_to(&self, t: u32, status: u32) -> u32 {
        match self.all.get(&t).map(|x| x.outcome) {
            Some(ABORTED) => st::TRANSACTION_ALREADY_ABORTED,
            Some(LOST) => st::RM_DISCONNECTED,
            Some(COMMITTED) => st::SUCCESS,
            Some(_) if self.settled(t) => st::SUCCESS,
            _ => status,
        }
    }

    pub fn is_active(&self, t: u32) -> bool {
        self.all.get(&t).is_some_and(|x| x.outcome == OPEN && matches!(x.phase, Phase::Runs | Phase::Asked))
    }

    pub fn is_usable(&self, t: u32) -> bool {
        self.all.get(&t).is_some_and(|x| {
            x.outcome == OPEN && matches!(x.phase, Phase::Runs | Phase::Asked | Phase::First | Phase::FirstDone)
        })
    }
}

impl Windows {
    fn phase(&self, t: u32) -> Phase {
        self.txn.all.get(&t).map_or(Phase::Over, |x| x.phase)
    }

    fn set_phase(&mut self, t: u32, p: Phase) {
        if let Some(x) = self.txn.all.get_mut(&t) {
            Arc::make_mut(x).phase = p
        }
    }

    fn en(&self, id: u32) -> En {
        self.txn.managers.ens.get(&id).cloned().unwrap_or_default()
    }

    fn ens_of(&self, t: u32) -> Vec<u32> {
        self.txn.all.get(&t).map_or(vec![], |x| x.ens.clone())
    }

    pub fn clock_given(&self, m: &mut Machine, at: u64) -> Result<i64, Out> {
        Ok(if at == 0 { 0 } else { m.cpu.read_u64(at)? as i64 })
    }

    fn clock_of(&mut self, en: u32, to: i64) {
        let rm = self.en(en).rm;
        self.managers().clock_of_rm(rm, to)
    }

    fn tms_of(&self, t: u32) -> BTreeSet<u32> {
        let k = &self.txn.managers;
        self.ens_of(t).iter().filter_map(|e| Some(k.rms.get(&k.ens.get(e)?.rm)?.tm)).collect()
    }

    fn clocks_meet(&mut self, t: u32) {
        let tms = self.tms_of(t);
        let root = self.txn.all.get(&t).map_or(0, |x| x.root);
        let k = self.managers();
        let now = k.tms.get(&root).map_or(0, |t| t.clock);
        for t in tms {
            if let Some(t) = k.tms.get_mut(&t) {
                t.clock = t.clock.max(now)
            }
        }
    }

    fn clocks_tick(&mut self, t: u32) {
        for t in self.tms_of(t) {
            if let Some(t) = self.managers().tms.get_mut(&t) {
                t.clock = t.clock.saturating_add(1)
            }
        }
    }

    fn tell_one(&mut self, m: &mut Machine, en: u32, what: u32) {
        let e = self.en(en);
        self.notify_rm(m, e.rm, Note { en, key: e.key, what, ..Default::default() })
    }

    fn is_done(&mut self, m: &mut Machine, en: u32) {
        let Some(e) = self.managers().ens.get_mut(&en) else { return };
        (e.good, e.at) = (matches!(e.at, At::Commit | At::Alone), At::Over);
        let t = std::mem::take(&mut e.txn);
        let bad = self.txn.all.get(&t).is_some_and(|x| x.outcome == ABORTED);
        if let Some(e) = self.managers().ens.get_mut(&en) {
            e.bad = bad
        }
        if t == 0 {
            return;
        }
        if let Some(x) = self.txn.all.get_mut(&t).map(Arc::make_mut) {
            x.ens.retain(|e| *e != en);
            if x.above == en {
                x.above = 0
            }
        }
        self.unref(m, en);
        self.unref(m, t)
    }

    fn stepping(&mut self, m: &mut Machine, t: u32, f: impl FnOnce(&mut Self, &mut Machine)) -> u32 {
        self.hold(t);
        let before = self.txn.managers.sent;
        self.managers().risky = false;
        f(self, m);
        self.advance(m, t);
        let s = match self.txn.managers.sent == before {
            _ if self.txn.managers.risky => st::HEURISTIC_DAMAGE_POSSIBLE,
            true => st::SUCCESS,
            false => st::PENDING,
        };
        self.unref(m, t);
        s
    }

    fn ask_all(&mut self, m: &mut Machine, t: u32, what: u32, at: At, phase: Phase) {
        self.set_phase(t, phase);
        for en in self.ens_of(t) {
            let e = self.en(en);
            if e.above || e.mask & what == 0 || self.is_deaf(&e) {
                continue;
            }
            self.set_at(en, at);
            self.tell_one(m, en, what)
        }
    }

    fn is_deaf(&self, e: &En) -> bool {
        let k = &self.txn.managers;
        k.rms.get(&e.rm).and_then(|r| k.tms.get(&r.tm)).is_none_or(|t| t.over)
    }

    fn set_at(&mut self, en: u32, at: At) {
        if let Some(e) = self.managers().ens.get_mut(&en) {
            e.at = at
        }
    }

    fn begin_commit(&mut self, m: &mut Machine, t: u32, goal: Goal) {
        self.clocks_meet(t);
        let Some(x) = self.txn.all.get_mut(&t).map(Arc::make_mut) else { return };
        x.goal = goal;
        // files and keys changed in the transaction count as another participant
        let alone = match x.ens[..] {
            [e] if x.above == 0 && x.sides.is_none() => Some(e),
            _ => None,
        };
        match alone.filter(|e| self.en(*e).mask & note::ALONE != 0) {
            Some(_) => self.ask_all(m, t, note::ALONE, At::Alone, Phase::Alone),
            None => self.ask_all(m, t, note::FIRST, At::First, Phase::First),
        }
    }

    fn advance(&mut self, m: &mut Machine, t: u32) {
        loop {
            let Some(x) = self.txn.all.get(&t) else { return };
            let (phase, goal, above) = (x.phase, x.goal, x.above);
            let at = match phase {
                Phase::First => At::First,
                Phase::Prepare => At::Prepare,
                Phase::Alone => At::Alone,
                Phase::Commit => At::Commit,
                Phase::Undo => At::Undo,
                _ => return,
            };
            if x.ens.iter().any(|e| self.txn.managers.ens.get(e).is_some_and(|e| e.at == at)) {
                return;
            }
            if phase == Phase::Commit && x.short {
                return;
            }
            match phase {
                Phase::First if goal == Goal::First => {
                    self.set_phase(t, Phase::FirstDone);
                    self.tell_one(m, above, note::ALL_FIRST)
                }
                Phase::First => self.ask_all(m, t, note::PREPARE, At::Prepare, Phase::Prepare),
                Phase::Prepare if goal == Goal::Prepare => {
                    self.set_phase(t, Phase::Prepared);
                    self.set_at(above, At::Prepared);
                    self.tell_one(m, above, note::ALL_PREPARED)
                }
                Phase::Prepare | Phase::Alone => self.decide(m, t),
                _ => {
                    let committed = phase == Phase::Commit;
                    self.set_phase(t, Phase::Over);
                    if committed && above != 0 && !self.is_deaf(&self.en(above)) {
                        self.set_at(above, At::Commit);
                        self.tell_one(m, above, note::ALL_COMMITTED)
                    }
                    for e in self.ens_of(t) {
                        self.is_done(m, e)
                    }
                    if committed {
                        self.signal(m, t)
                    }
                    return;
                }
            }
        }
    }

    fn decide(&mut self, m: &mut Machine, t: u32) {
        self.clocks_tick(t);
        let root = self.txn.all.get(&t).map_or(0, |x| x.root);
        let gone = |w: &Self, en: u32| {
            let k = &w.txn.managers;
            let Some((e, r)) = k.ens.get(&en).and_then(|e| Some((e, k.rms.get(&e.rm)?))) else { return false };
            e.at == At::Prepared
                && !e.above
                && r.tm != root
                && k.tms.get(&r.tm).is_some_and(|t| !t.over)
                && (r.over || w.is_left(m, en))
        };
        if self.txn.all.get(&t).is_some_and(|x| x.torn) || self.ens_of(t).iter().any(|e| gone(self, *e)) {
            self.managers().risky = true
        }
        self.set_phase(t, Phase::Commit);
        self.settle_txn(m, t, true, "");
        for en in self.ens_of(t) {
            let e = self.en(en);
            if !e.above && e.mask & note::COMMIT == 0 {
                self.is_done(m, en)
            }
        }
        self.ask_all(m, t, note::COMMIT, At::Commit, Phase::Commit)
    }

    pub fn commit_txn(&mut self, m: &mut Machine, t: u32) -> R {
        let Some(x) = self.txn.all.get(&t) else { return Err(Out::St(st::TRANSACTION_NOT_FOUND)) };
        let (above, phase) = (x.above, x.phase);
        if phase != Phase::Runs {
            return Err(Out::St(st::TRANSACTION_REQUEST_NOT_VALID));
        }
        if above != 0 {
            if self.en(above).mask & note::ASKED == 0 {
                return Err(Out::St(st::TRANSACTION_SUPERIOR_EXISTS));
            }
            self.set_phase(t, Phase::Asked);
            self.tell_one(m, above, note::ASKED);
            return Ok(st::PENDING);
        }
        Ok(self.stepping(m, t, |w, m| w.begin_commit(m, t, Goal::Commit)))
    }

    /// Whether it can still be rolled back. It cannot once the decision is up to a single-phase or
    /// superior enlistment.
    pub fn undecided(&self, t: u32) -> bool {
        self.txn.runs(t) && !matches!(self.phase(t), Phase::Alone | Phase::Prepared | Phase::Commit)
    }

    pub fn is_gone(&mut self, m: &mut Machine, en: u32, why: &str) {
        let e = self.en(en);
        if e.txn == 0 {
            return;
        }
        match e.at {
            At::Alone => self.is_lost(m, e.txn),
            At::Idle | At::First | At::Prepare if self.undecided(e.txn) => self.end_txn(m, e.txn, false, why),
            At::Undo if self.is_left(m, en) => self.answers_no_more(m, en),
            _ => self.forgets(m, en),
        }
    }

    pub fn forgets(&mut self, m: &mut Machine, en: u32) {
        let e = self.en(en);
        if e.txn != 0 && matches!(e.at, At::Prepared | At::Commit) && self.is_deaf(&e) && self.is_left(m, en) {
            self.set_at(en, At::Prepared);
            self.is_done(m, en)
        }
    }

    fn is_lost(&mut self, m: &mut Machine, t: u32) {
        self.hold(t);
        self.set_phase(t, Phase::Over);
        if let Some(x) = self.txn.all.get_mut(&t).map(Arc::make_mut) {
            x.outcome = LOST;
            let number = x.number;
            tell(m, number, "has no known outcome: the participant that was to decide alone is gone".into())
        }
        for e in self.ens_of(t) {
            self.set_at(e, At::Idle);
            self.is_done(m, e)
        }
        self.timers.remove(&t);
        self.signal(m, t);
        self.unref(m, t)
    }

    pub fn is_cut(&mut self, m: &mut Machine, t: u32) {
        if self.undecided(t) {
            return self.end_txn(m, t, false, "its manager is closed");
        }
        if let Some(x) = self.txn.all.get_mut(&t).filter(|x| x.phase != Phase::Over).map(Arc::make_mut) {
            x.cut = true;
            self.signal(m, t)
        }
    }

    pub fn end_txn(&mut self, m: &mut Machine, t: u32, commit: bool, why: &str) {
        match commit {
            true => self.settle_txn(m, t, true, why),
            false => _ = self.undo(m, t, 0, why),
        }
        self.managers().hand_over()
    }

    pub fn undo(&mut self, m: &mut Machine, t: u32, by: u32, why: &str) -> u32 {
        self.stepping(m, t, |w, m| {
            w.clocks_meet(t);
            w.set_phase(t, Phase::Undo);
            w.settle_txn(m, t, false, why);
            for en in w.ens_of(t) {
                let e = w.en(en);
                if e.above {
                    if by != en {
                        w.tell_one(m, en, note::UNDO)
                    }
                    w.is_done(m, en);
                    continue;
                }
                w.set_at(en, At::Undo);
                w.tell_one(m, en, note::UNDO);
                if w.is_left(m, en) && w.txn.routine_of(e.rm).is_none() {
                    w.is_done(m, en)
                }
            }
        })
    }

    pub fn answers_no_more(&mut self, m: &mut Machine, en: u32) {
        let t = self.en(en).txn;
        self.stepping(m, t, |w, m| w.is_done(m, en));
    }

    pub fn undo_txn(&mut self, m: &mut Machine, t: u32) -> R {
        if !self.undecided(t) {
            return Err(Out::St(st::TRANSACTION_REQUEST_NOT_VALID));
        }
        Ok(self.undo(m, t, 0, ""))
    }

    pub fn lead(&mut self, m: &mut Machine, en: u32, clock: i64, to: Goal) -> R {
        let e = self.en(en);
        if !e.above {
            return Err(Out::St(st::ENLISTMENT_NOT_SUPERIOR));
        }
        let end = match to {
            Goal::First => note::ALL_FIRST,
            Goal::Prepare => note::ALL_PREPARED,
            Goal::Commit => note::ALL_COMMITTED,
        };
        if e.mask & end == 0 {
            return Err(Out::St(st::TRANSACTION_RESPONSE_NOT_ENLISTED));
        }
        let t = e.txn;
        if e.bad {
            return Err(Out::St(st::TRANSACTION_ALREADY_ABORTED));
        }
        let next = match (self.phase(t), to) {
            (Phase::Runs, _) | (Phase::Asked, Goal::Commit) => Phase::First,
            (Phase::FirstDone, Goal::Prepare | Goal::Commit) => Phase::Prepare,
            (Phase::Prepared, Goal::Commit) => Phase::Commit,
            _ => return Err(Out::St(st::TRANSACTION_REQUEST_NOT_VALID)),
        };
        self.clock_of(en, clock);
        self.set_at(en, At::Idle);
        Ok(self.stepping(m, t, |w, m| {
            if let Some(x) = w.txn.all.get_mut(&t) {
                Arc::make_mut(x).goal = to
            }
            match next {
                Phase::First => w.begin_commit(m, t, to),
                Phase::Prepare => w.ask_all(m, t, note::PREPARE, At::Prepare, Phase::Prepare),
                _ => w.decide(m, t),
            }
        }))
    }

    pub fn enlisted_says(&mut self, m: &mut Machine, en: u32, clock: i64, what: Word) -> R {
        let e = self.en(en);
        let t = e.txn;
        if what == Word::Undo {
            let can = self.txn.runs(t) && (e.above || matches!(e.at, At::Idle | At::First | At::Prepare | At::Alone));
            if !can {
                if let Some(x) = self.txn.all.get_mut(&t).filter(|_| e.at == At::Prepared) {
                    Arc::make_mut(x).torn = true
                }
                return Err(Out::St(st::TRANSACTION_REQUEST_NOT_VALID));
            }
            self.clock_of(en, clock);
            return Ok(self.undo(m, t, en, "a participant requested it"));
        }
        let asked = match what {
            Word::First => At::First,
            Word::Prepared => At::Prepare,
            Word::Committed if e.at == At::Alone => At::Alone,
            Word::Committed => At::Commit,
            Word::Undone => At::Undo,
            Word::NotAlone => At::Alone,
            _ if matches!(e.at, At::First | At::Prepare) => e.at,
            _ => At::Idle,
        };
        if t == 0 || e.above || e.at != asked || what == Word::ReadOnly && !self.undecided(t) {
            return Err(Out::St(st::TRANSACTION_NOT_REQUESTED));
        }
        self.clock_of(en, clock);
        let s = self.stepping(m, t, |w, m| {
            let to = |w: &mut Self, at: At| w.set_at(en, at);
            match what {
                Word::First => to(w, At::Idle),
                Word::Prepared => to(w, At::Prepared),
                Word::NotAlone => {
                    to(w, At::Idle);
                    w.ask_all(m, t, note::FIRST, At::First, Phase::First)
                }
                Word::Committed if e.at == At::Alone => {
                    w.set_phase(t, Phase::Commit);
                    w.settle_txn(m, t, true, "");
                    w.is_done(m, en)
                }
                _ if w.ens_of(t).len() == 1 && what == Word::ReadOnly && w.phase(t) != Phase::Runs => {
                    w.clocks_tick(t);
                    w.is_done(m, en)
                }
                _ => w.is_done(m, en),
            }
        });
        Ok(if what == Word::NotAlone { st::SUCCESS } else { s })
    }
}
