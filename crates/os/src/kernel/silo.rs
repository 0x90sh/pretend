//! Silos, the containers of Windows. Only the host silo exists, whose address is 0, but drivers use
//! its context slots like those of any other.

use super::ob::Thing;
use super::*;

#[derive(Clone, Default, Keep)]
pub struct State {
    slots: BTreeSet<u32>,
    contexts: BTreeMap<u32, (u64, bool)>,
    ends: BTreeMap<u64, u64>,
    monitors: BTreeMap<u64, (bool, u64, u64, bool)>,
}

fn host(silo: u64) -> Result<(), Out> {
    if silo == 0 {
        Ok(())
    } else {
        Err(Out::Unknown(format!("a container at {silo:#x}, but this configuration has none")))
    }
}

impl Windows {
    fn new_slot(&mut self) -> Result<u32, Out> {
        let s = &mut self.k().silo.slots;
        let n = (4..256).find(|n| !s.contains(n)).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
        s.insert(n);
        Ok(n)
    }

    fn need_context(&self, at: u64) -> Result<(), Out> {
        if self.ke().silo.ends.contains_key(&at) || self.kobj(at).is_some() {
            Ok(())
        } else {
            Err(Out::Unknown(format!("{at:#x} is not a silo context created by a driver")))
        }
    }

    fn leave_context(&mut self, m: &mut Machine, at: u64) -> Ans {
        self.need_context(at)?;
        if !self.ke().silo.ends.contains_key(&at) {
            self.deref(m, at);
            return Ok(0);
        }
        if self.add_ref(m, at, -1) > 0 {
            return Ok(0);
        }
        let done: Act = kernel_step!(|w, m, a| {
            Arc::make_mut(&mut w.k().things).remove(&a[0]);
            w.free_pool(m, a[0] - ob::HEAD);
            Ok(0)
        });
        match self.k().silo.ends.remove(&at) {
            Some(f) if f != 0 => {
                let what = format!("silo context cleanup {}", self.place_name(f));
                Err(self.call(m, "PspDeleteSiloContext", &what, f, &[at], done, &[at]))
            }
            _ => done(self, m, &[at]),
        }
    }
}

fn create(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    host(a[0])?;
    let paged = a[2] & 1 != 0;
    let size = a[1] as u32 as u64;
    if size > 1 << 24 {
        return Err(Out::St(st::INSUFFICIENT_RESOURCES));
    }
    let at = w
        .new_object(
            m,
            if paged { "PsSiloContextPaged" } else { "PsSiloContextNonPaged" },
            size.max(16),
            None,
            Thing::Other("a context for a silo".into()),
        )
        .ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
    w.k().silo.ends.insert(at, a[3]);
    m.cpu.poke(a[4], &at.to_le_bytes());
    Ok(0)
}

fn insert(w: &mut Windows, m: &mut Machine, a: &[u64], stays: bool) -> Ans {
    host(a[0])?;
    let slot = a[1] as u32;
    if !w.ke().silo.slots.contains(&slot) {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    if w.ke().silo.contexts.contains_key(&slot) {
        return Err(Out::St(st::NOT_SUPPORTED));
    }
    w.need_context(a[2])?;
    w.add_ref(m, a[2], 1);
    w.k().silo.contexts.insert(slot, (a[2], stays));
    Ok(0)
}

fn get(w: &mut Windows, m: &mut Machine, a: &[u64], count: bool) -> Ans {
    host(a[0])?;
    let Some((at, _)) = w.ke().silo.contexts.get(&(a[1] as u32)).copied() else {
        m.cpu.poke(a[2], &[0; 8]);
        return Err(Out::St(st::NOT_FOUND));
    };
    if count {
        w.add_ref(m, at, 1);
    }
    m.cpu.poke(a[2], &at.to_le_bytes());
    Ok(0)
}

fn remove(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    host(a[0])?;
    let slot = a[1] as u32;
    match w.ke().silo.contexts.get(&slot).copied() {
        Some((_, true)) => Err(Out::St(st::NOT_SUPPORTED)),
        None => Err(Out::St(st::NOT_FOUND)),
        Some((at, _)) => {
            w.k().silo.contexts.remove(&slot);
            if a[2] == 0 {
                return w.leave_context(m, at);
            }
            m.cpu.poke(a[2], &at.to_le_bytes());
            Ok(0)
        }
    }
}

fn register(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let q = |o: u64| peek_n(m, a[0] + o, 8);
    let (version, all) = (peek_n(m, a[0], 1), peek_n(m, a[0] + 1, 1) != 0);
    let (begins, ends) = (q(0x10), q(0x18));
    if version != 1 || begins == 0 && ends == 0 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let slot = w.new_slot()?;
    let at = w.pool(m, 0x40, tag(b"PsSm"), false, true).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
    m.cpu.poke(at + 0x10, &Bytes::new().u8(all as u8).u8(0).u16(0).u32(slot).u64(begins).u64(ends).0);
    w.k().silo.monitors.insert(at, (all, begins, ends, false));
    m.cpu.poke(a[1], &at.to_le_bytes());
    Ok(0)
}

fn start(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let Some(x) = w.k().silo.monitors.get_mut(&a[0]) else {
        return unknown("starting a container monitor that was never registered");
    };
    x.3 = true;
    let (all, begins, _, _) = *x;
    if !all || begins == 0 {
        return Ok(0);
    }
    let what = format!("silo callback {}", w.place_name(begins));
    Err(w.call(m, "PsStartSiloMonitor", &what, begins, &[0], kernel_step!(ke::same), &[]))
}

fn end(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let Some((all, _, ends, started)) = w.k().silo.monitors.remove(&a[0]) else {
        return unknown("unregistering a container monitor that was never registered");
    };
    let slot = peek_n(m, a[0] + 0x14, 4);
    w.free_pool(m, a[0]);
    let clear: Act = kernel_step!(|w, m, a| {
        let slot = a[0] as u32;
        w.k().silo.slots.remove(&slot);
        match w.k().silo.contexts.remove(&slot) {
            Some((at, _)) => w.leave_context(m, at),
            None => Ok(0),
        }
    });
    if all && started && ends != 0 {
        let what = format!("silo end callback {}", w.place_name(ends));
        return Err(w.call(m, "PsUnregisterSiloMonitor", &what, ends, &[0], clear, &[slot]));
    }
    clear(w, m, &[slot])
}

pub const ROWS: Rows = &[
    ("PsIsHostSilo", |_, _, a| Ok((a[0] == 0) as u64)),
    ("PsGetHostSilo", |_, _, _| Ok(0)),
    ("PsGetCurrentSilo", |_, _, _| Ok(0)),
    ("PsGetCurrentServerSilo", |_, _, _| Ok(0)),
    ("PsGetEffectiveServerSilo", |_, _, _| Ok(0)),
    ("PsGetProcessServerSilo", |_, _, _| Ok(0)),
    ("PsGetThreadServerSilo", |_, _, _| Ok(0)),
    ("PsGetParentSilo", |_, _, _| Ok(0)),
    ("PsIsCurrentThreadInServerSilo", |_, _, _| Ok(0)),
    ("PsGetSiloContainerId", |_, _, _| Ok(0)),
    ("PsAttachSiloToCurrentThread", |_, _, _| Ok(0)),
    ("PsDetachSiloFromCurrentThread", |_, _, _| Ok(0)),
    ("PsGetServerSiloServiceSessionId", |_, _, _| Ok(0)),
    ("PsGetServerSiloActiveConsoleId", |_, _, _| Ok(1)),
    ("PsRegisterSiloMonitor", register),
    ("PsStartSiloMonitor", start),
    ("PsUnregisterSiloMonitor", end),
    ("PsCreateSiloContext", create),
    ("PsInsertSiloContext", |w, m, a| insert(w, m, a, false)),
    ("PsInsertPermanentSiloContext", |w, m, a| insert(w, m, a, true)),
    ("PsMakeSiloContextPermanent", |w, _, a| {
        host(a[0])?;
        match w.k().silo.contexts.get_mut(&(a[1] as u32)) {
            Some(c) => {
                c.1 = true;
                Ok(0)
            }
            None => Err(Out::St(st::INVALID_PARAMETER)),
        }
    }),
    ("PsGetSiloContext", |w, m, a| get(w, m, a, true)),
    ("PsGetPermanentSiloContext", |w, m, a| match w.ke().silo.contexts.get(&(a[1] as u32)) {
        Some((_, false)) => Err(Out::St(st::NOT_SUPPORTED)),
        _ => get(w, m, a, false),
    }),
    ("PsRemoveSiloContext", remove),
    ("PsReplaceSiloContext", |w, m, a| {
        host(a[0])?;
        w.need_context(a[2])?;
        let old = w.k().silo.contexts.remove(&(a[1] as u32));
        insert(w, m, a, false)?;
        let old = old.map_or(0, |o| o.0);
        if a[3] != 0 {
            m.cpu.poke(a[3], &old.to_le_bytes());
        } else if old != 0 {
            return w.leave_context(m, old);
        }
        Ok(0)
    }),
    ("PsReferenceSiloContext", |w, m, a| {
        w.need_context(a[0])?;
        w.add_ref(m, a[0], 1);
        Ok(0)
    }),
    ("PsDereferenceSiloContext", |w, m, a| w.leave_context(m, a[0])),
    ("PsAllocSiloContextSlot", |w, m, a| {
        let n = w.new_slot()?;
        m.cpu.poke(a[1], &n.to_le_bytes());
        Ok(0)
    }),
    ("PsFreeSiloContextSlot", |w, _, a| {
        w.k().silo.slots.remove(&(a[0] as u32));
        Ok(0)
    }),
];
