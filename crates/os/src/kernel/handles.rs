//! Handle tables of processes in kernel memory. A table is written in the layout of Windows when a
//! driver asks for it, so that `ExEnumHandleTable` and drivers can walk it, and changed entries take
//! effect for the process.

use super::ob::Thing;
use super::*;
use crate::windows::obj::Handle;

const TABLE: &str = "_HANDLE_TABLE";
const ON_PAGE: u32 = 256;
const PAGES: u32 = 512;

#[derive(Clone, Default, Keep)]
pub struct Table {
    pub at: u64,
    top: u64,
    pages: Vec<(u64, Arc<Vec<u8>>)>,
}

impl Windows {
    pub fn asks_for_handles(&mut self, m: &mut Machine, process: u64, field: u32) -> bool {
        let hit = !self.ke().misc.starting && self.off("_EPROCESS", "ObjectTable").is_some_and(|f| f.at == field);
        let Some(Thing::Process(pid)) = self.kobj(process).filter(|_| hit).cloned() else { return false };
        self.show_handles(m, pid) != 0
    }

    fn show_handles(&mut self, m: &mut Machine, pid: u32) -> u64 {
        let Some(e) = self.ke().procs.get(&pid).copied() else { return 0 };
        self.read_handles(m, pid);
        let Some(p) = self.procs.get(&pid).filter(|p| p.exit.is_none()) else {
            if self.around.get(pid).is_none() {
                return 0;
            }
            self.say_once(
                m,
                format!(
                    "the handle table of {} ({pid}) is empty, this process exists only in the process lists",
                    self.process_name(pid)
                ),
                Sure::Partial,
            );
            return self.fill_table(m, pid, e, &[]).unwrap_or(0);
        };
        let all: Vec<(u32, Handle)> = p.handles.iter().map(|(n, h)| (*n, *h)).collect();
        self.fill_table(m, pid, e, &all).unwrap_or(0)
    }

    fn fill_table(&mut self, m: &mut Machine, pid: u32, process: u64, all: &[(u32, Handle)]) -> Option<u64> {
        let size = self.ke().nt.facts.as_ref()?.size(TABLE)? as u64;
        let mut t = self.k().misc.tables.remove(&pid).unwrap_or_default();
        // tables of exited processes stay for a while, because a driver may still be walking one
        if t.at == 0 && self.ke().misc.tables.len() > 400 {
            let gone: Vec<u32> =
                self.ke().misc.tables.keys().filter(|p| !self.ke().procs.contains_key(p)).copied().collect();
            for t in gone.iter().filter_map(|p| self.k().misc.tables.remove(p)).collect::<Vec<_>>() {
                for at in t.pages.iter().map(|p| p.0).chain([t.top, t.at]) {
                    self.free_pool(m, at);
                }
            }
        }
        let most = all.last().map_or(1, |h| h.0 / 4 / ON_PAGE + 1);
        let done = self.make_room(m, &mut t, size, most.min(PAGES));
        if done {
            let k = (t.pages.len() as u32 * ON_PAGE * 4, if t.pages.len() == 1 { t.pages[0].0 } else { t.top | 1 });
            for (f, v) in [
                ("NextHandleNeedingPool", k.0 as u64),
                ("TableCode", k.1),
                ("QuotaProcess", process),
                ("UniqueProcessId", pid as u64),
            ] {
                self.set(m, t.at, TABLE, f, v)
            }
            let list: Vec<u8> = t.pages.iter().flat_map(|p| p.0.to_le_bytes()).collect();
            self.put(m, t.top, &list);
            let mut pages = vec![[0u8; 4096]; t.pages.len()];
            for (n, h) in all {
                let (page, i) = ((n / 4 / ON_PAGE) as usize, (n / 4 % ON_PAGE) as usize * 16);
                let Some(b) = pages.get_mut(page) else { break };
                let Some(o) = self.show_object(m, h.obj) else { continue };
                b[i..i + 8].copy_from_slice(&entry(o, h).to_le_bytes());
                b[i + 8..i + 12].copy_from_slice(&(h.access & RIGHTS).to_le_bytes());
            }
            for (p, b) in t.pages.iter_mut().zip(pages) {
                if p.1.len() != b.len() {
                    self.put(m, p.0, &b)
                } else {
                    for i in (0..b.len()).step_by(16).filter(|i| b[*i..*i + 16] != p.1[*i..*i + 16]) {
                        self.put(m, p.0 + i as u64, &b[i..i + 16])
                    }
                }
                p.1 = Arc::new(b.to_vec())
            }
            if most > PAGES {
                self.say_once(
                    m,
                    format!(
                        "process {pid} has handles above {:#x}, which drivers do not see in its table",
                        PAGES * ON_PAGE * 4
                    ),
                    Sure::Partial,
                )
            }
            if let Some(f) = self.off("_EPROCESS", "ObjectTable") {
                m.cpu.poke(process + f.at as u64, &t.at.to_le_bytes());
            }
        }
        let at = t.at;
        self.k().misc.tables.insert(pid, t);
        done.then_some(at)
    }

    fn make_room(&mut self, m: &mut Machine, t: &mut Table, size: u64, pages: u32) -> bool {
        let key = tag(b"Obtb");
        for (at, n) in [(&mut t.at, size), (&mut t.top, 4096)] {
            if *at == 0 {
                let Some(x) = self.pool(m, n, key, true, true) else { return false };
                *at = x
            }
        }
        while (t.pages.len() as u32) < pages {
            let Some(x) = self.pool(m, 4096, key, true, true) else { return false };
            t.pages.push((x, Default::default()))
        }
        true
    }

    pub fn read_handles(&mut self, m: &mut Machine, pid: u32) {
        let Some(t) = self.ke.as_ref().and_then(|k| k.misc.tables.get(&pid)) else { return };
        let mut new = vec![];
        for (i, (at, was)) in t.pages.iter().enumerate() {
            let mut now = vec![0u8; 4096];
            if m.cpu.peek(*at, &mut now) == 4096 && was.len() == 4096 && now != **was {
                new.push((i, was.clone(), now))
            }
        }
        for (page, was, now) in new {
            for i in (0..4096).step_by(16).filter(|i| now[*i..*i + 16] != was[*i..*i + 16]) {
                let word = |b: &[u8], at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
                let n = page as u32 * ON_PAGE * 4 + i as u32 / 4;
                let (old, new) = (word(&was, i + 8) as u32 & RIGHTS, word(&now, i + 8) as u32 & RIGHTS);
                // the handle may belong to another object by now, and an entry that is only locked
                // has not changed
                let Some(h) = self.procs.get(&pid).and_then(|p| p.handles.get(&n)).copied().filter(|_| old != new)
                else {
                    continue;
                };
                let Some(o) = self.show_object(m, h.obj).filter(|o| entry(*o, &h) >> 20 == word(&now, i) >> 20) else {
                    continue;
                };
                let (less, more) = (old & !new, new & !old);
                let how = if more == 0 {
                    format!("removes access rights {less:#x} from")
                } else {
                    format!("changes the access rights from {old:#x} to {new:#x} of")
                };
                let (what, who) = (self.thing_text(o).unwrap_or_default(), self.process_name(pid));
                m.note(
                    format!("a driver {how} handle {n:#x} of {who} ({pid}) to {what}, directly in the handle table"),
                    Sure::Exact,
                );
                if let Some(h) = self.procs.get_mut(&pid).and_then(|p| Arc::make_mut(&mut p.handles).get_mut(&n)) {
                    h.access = h.access & !less | more
                }
            }
            if let Some(p) = self.k().misc.tables.get_mut(&pid).and_then(|t| t.pages.get_mut(page)) {
                p.1 = Arc::new(now)
            }
        }
    }
}

const RIGHTS: u32 = 0x1ff_ffff;
/// First word of an entry: unlocked bit, attributes and the header of the object.
fn entry(object: u64, h: &Handle) -> u64 {
    1 | (h.inherit as u64 * 2 | h.protect as u64) << 17 | (object - ob::HEAD) >> 4 << 20
}

pub fn give_back(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    if let Some(Thing::Process(pid)) = w.kobj(a[0]).cloned() {
        w.read_handles(m, pid)
    }
    Ok(0)
}

pub const ROWS: &[(&str, Act)] = &[
    ("ObReferenceProcessHandleTable", |w, m, a| {
        let pid = w.pid_at(a[0])?;
        Ok(w.show_handles(m, pid))
    }),
    ("ObDereferenceProcessHandleTable", give_back),
    ("ExEnumHandleTable", |w, m, a| {
        let pid = w.ke().misc.tables.iter().find(|t| t.1.at == a[0]).map(|t| *t.0);
        if let Some(pid) = pid {
            w.show_handles(m, pid);
        }
        Err(Out::Real)
    }),
];
