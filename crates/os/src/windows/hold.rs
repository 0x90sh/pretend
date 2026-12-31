//! Thread and process state change objects, which suspend their target. Closing one resumes it.

use super::*;
use pretend_keep::Keep;

pub const CALLS: &[(&str, Call)] = &[
    ("CreateThreadStateChange", |w, m, a| {
        let id = w.thread(m, a[3], 0x20)?;
        make(w, m, a, Hold { whole: false, id, count: 0 })
    }),
    ("CreateProcessStateChange", |w, m, a| {
        let p = w.need(m, a[3], "Process", 0x200)?;
        let id = kind_of!(w, p, Ob::Process(p) => *p)?;
        make(w, m, a, Hold { whole: true, id, count: 0 })
    }),
    ("ChangeThreadState", |w, m, a| change(w, m, a, false)),
    ("ChangeProcessState", |w, m, a| change(w, m, a, true)),
];

#[derive(Clone, Keep)]
pub struct Hold {
    pub whole: bool,
    pub id: u32,
    pub count: u32,
}

fn make(w: &mut Windows, m: &mut Machine, a: &A, h: Hold) -> R {
    if a[4] as u32 != 0 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    w.create(m, a, |_| Ob::Hold(h))
}

fn change(w: &mut Windows, m: &mut Machine, a: &A, whole: bool) -> R {
    let [h, target, kind, _, len, reserved, ..] = *a;
    let kind = kind as u32;
    if kind > 1 {
        return Err(Out::St(st::INVALID_INFO_CLASS));
    }
    if len != 0 || reserved as u32 != 0 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let o = w.need(m, h, if whole { "ProcessStateChange" } else { "ThreadStateChange" }, 1)?;
    let hold = kind_of!(w, o, Ob::Hold(h) => h.clone())?;
    let id = if whole { w.process(m, target, 0x800)? } else { w.thread(m, target, 2)? };
    if id != hold.id || kind == 1 && hold.count == 0 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let count = if kind == 0 {
        if whole && id == m.pid() {
            return unknown("a process that suspends itself is not supported");
        }
        w.held(m, &hold)?;
        hold.count + 1
    } else {
        w.let_go(m, &hold);
        hold.count - 1
    };
    kind_mut!(w, o, Ob::Hold(h) => h)?.count = count;
    Ok(st::SUCCESS)
}

impl Windows {
    fn held(&mut self, m: &mut Machine, h: &Hold) -> Result<(), Out> {
        if !h.whole {
            return self.pause(m, h.id).map(|_| ());
        }
        let p = self.procs.get_mut(&h.id).filter(|p| p.exit.is_none()).ok_or(Out::St(st::PROCESS_IS_TERMINATING))?;
        p.frozen += 1;
        let list: Vec<u32> = self.tasks.values().filter(|t| t.pid == h.id && !t.ended).map(|t| t.tid).collect();
        list.into_iter().for_each(|t| self.stop(m, t));
        Ok(())
    }

    fn let_go(&mut self, m: &mut Machine, h: &Hold) {
        if !h.whole {
            let _ = self.unpause(m, h.id);
        } else if let Some(p) = self.procs.get_mut(&h.id) {
            p.frozen = p.frozen.saturating_sub(1);
            m.yield_now()
        }
    }

    pub fn hold_closed(&mut self, m: &mut Machine, obj: u32) {
        let Ok(h) = kind_of!(self, obj, Ob::Hold(h) => h.clone()) else { return };
        (0..h.count).for_each(|_| self.let_go(m, &h))
    }
}
