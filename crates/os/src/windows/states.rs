//! The Windows Notification Facility (WNF): programs and the system publish a few bytes under a
//! 64-bit name, others read them or subscribe to changes.

use super::misc::put32;
use super::secure::{Map, Sd};
use super::*;
use pretend_keep::Keep;

/// State names are XORed with this constant.
pub const KEY: u64 = 0x41c6_4e6d_a3bc_0074;
const RIGHTS: Map = [0x12_0001, 0x12_0002, 0x1f_0000, 0x1f_0003];
const MOST: u32 = 4096;
const MOST_RIGHTS: usize = 1 << 20;

#[derive(Clone, Keep)]
pub struct Name {
    pid: u32,
    most: u32,
    kind: Option<Vec<u8>>,
    sd: Option<Vec<u8>>,
}

#[derive(Clone, Keep)]
pub struct Wish {
    pub pid: u32,
    id: u64,
    name: u64,
    data: bool,
    due: bool,
}

impl Windows {
    pub fn state_name(&mut self, life: u64, scope: u64) -> u64 {
        self.luid += 1;
        (1 | life << 4 | scope << 6 | (self.luid & 0x1f_ffff) << 11) ^ KEY
    }

    pub fn own_state(&mut self, name: u64) {
        self.wnf_names.entry(name).or_insert(Name { pid: 0, most: MOST, kind: None, sd: None });
    }

    pub fn no_more_states(&mut self, pid: u32) {
        self.wnf_waits.retain(|x| x.pid != pid);
        let gone: Vec<u64> = self.wnf_names.iter().filter(|n| n.1.pid == pid).map(|n| *n.0).collect();
        for n in gone {
            self.wnf_names.remove(&n);
            self.wnf.remove(&n);
        }
    }

    fn has_state(&self, name: u64) -> bool {
        let plain = name ^ KEY;
        let part = &plain.to_le_bytes()[4..];
        let from_windows = plain >> 4 & 3 == 0 && part[0] != 0 && part.iter().all(|c| *c == 0 || c.is_ascii_graphic());
        from_windows || self.wnf_names.contains_key(&name) || self.wnf.contains_key(&name)
    }

    fn state_at(&self, m: &mut Machine, at: u64) -> Result<u64, Out> {
        let name = m.cpu.read_u64(at)?;
        if (name ^ KEY) & 0xf != 1 {
            Err(Out::St(st::INVALID_PARAMETER))
        } else {
            Ok(name)
        }
    }

    fn state_for(&self, m: &mut Machine, at: u64, kind: Option<u64>, right: u32) -> Result<u64, Out> {
        let name = self.state_at(m, at)?;
        if !self.has_state(name) {
            return Err(Out::St(st::OBJECT_NAME_NOT_FOUND));
        }
        let Some(n) = self.wnf_names.get(&name) else { return Ok(name) };
        if let Some(sd) = n.sd.as_ref().and_then(|b| Sd::read(b)).filter(|_| right != 0) {
            self.judge(m, &sd, right, &RIGHTS, 0)?;
        }
        if let (Some(have), Some(given)) = (&n.kind, kind) {
            if given == 0 || m.cpu.read_vec(given, 16)? != *have {
                return Err(Out::St(st::INVALID_PARAMETER));
            }
        }
        Ok(name)
    }

    pub fn publish(&mut self, m: &mut Machine, name: u64, data: Vec<u8>) {
        let old = self.wnf.get(&name).map_or(0, |s| s.0);
        self.wnf.insert(name, (old + 1, data.into()));
        let mut who = BTreeSet::new();
        for x in self.wnf_waits.iter_mut().filter(|x| x.name == name && x.data) {
            x.due = true;
            who.insert(x.pid);
        }
        who.into_iter().for_each(|p| self.tell(m, p))
    }

    fn tell(&mut self, m: &mut Machine, pid: u32) {
        if let Some(id) = self.procs.get(&pid).and_then(|p| p.news) {
            self.set_event(m, id)
        }
    }
}

pub const CALLS: &[(&str, Call)] = &[
    ("SetWnfProcessNotificationEvent", |w, m, a| {
        let id = w.handle(m, a[0])?.obj;
        w.proc(m).news = Some(id);
        Ok(st::SUCCESS)
    }),
    ("SubscribeWnfStateChange", |w, m, a| {
        let name = w.state_for(m, a[0], None, 1)?;
        if a[3] != 0 {
            m.cpu.probe_write(a[3], 8)?;
        }
        let pid = m.pid();
        let due = w.wnf.get(&name).is_some_and(|s| s.0 > a[1] as u32) && a[2] & 1 != 0;
        let have = w.wnf_waits.iter().position(|x| x.pid == pid && x.name == name);
        let i = match have {
            Some(i) => i,
            None if w.wnf_waits.len() >= 4096 => return Err(Out::St(st::INSUFFICIENT_RESOURCES)),
            None => {
                w.luid += 1;
                w.wnf_waits.push(Wish { pid, id: w.luid, name, data: true, due: false });
                w.wnf_waits.len() - 1
            }
        };
        let x = &mut w.wnf_waits[i];
        (x.data, x.due) = (a[2] & 1 != 0, due);
        if a[3] != 0 {
            m.cpu.write_u64(a[3], x.id)?;
        }
        if due {
            w.tell(m, pid)
        }
        Ok(st::SUCCESS)
    }),
    ("UnsubscribeWnfStateChange", |w, m, a| {
        let (name, pid) = (w.state_at(m, a[0])?, m.pid());
        let n = w.wnf_waits.len();
        w.wnf_waits.retain(|x| x.pid != pid || x.name != name);
        Ok(if w.wnf_waits.len() < n { st::SUCCESS } else { st::OBJECT_NAME_NOT_FOUND })
    }),
    ("QueryWnfStateData", |w, m, a| {
        let name = w.state_for(m, a[0], Some(a[1]), 1)?;
        m.cpu.probe_write(a[3], 4)?;
        let (stamp, data) = w.wnf.get(&name).cloned().unwrap_or_default();
        let room = m.cpu.read_u32(a[5])? as usize;
        m.cpu.write_u32(a[5], data.len() as u32)?;
        m.cpu.write_u32(a[3], stamp)?;
        if room < data.len() {
            return Err(Out::St(st::BUFFER_TOO_SMALL));
        }
        m.cpu.write(a[4], &data)?;
        Ok(st::SUCCESS)
    }),
    ("QueryWnfStateNameInformation", |w, m, a| {
        let what = a[1] as u32;
        if what > 2 {
            return Err(Out::St(st::INVALID_INFO_CLASS));
        }
        if a[4] as u32 != 4 {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        let name = if what == 0 { w.state_at(m, a[0])? } else { w.state_for(m, a[0], None, 0)? };
        let mut waits = w.wnf_waits.iter().filter(|x| x.name == name);
        let v = match what {
            0 => w.has_state(name),
            1 => waits.next().is_some(),
            _ => !waits.any(|x| x.due),
        };
        put32(m, a[3], v as u32)
    }),
    ("UpdateWnfStateData", |w, m, a| {
        let name = w.state_for(m, a[0], Some(a[3]), 2)?;
        if a[2] as u32 > w.wnf_names.get(&name).map_or(MOST, |n| n.most) {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        let data = m.cpu.read_vec(a[1], a[2] as u32 as usize)?;
        let old = w.wnf.get(&name).map_or(0, |s| s.0);
        if a[6] as u32 != 0 && a[5] as u32 != old {
            return Err(Out::St(st::UNSUCCESSFUL));
        }
        if w.wnf.len() >= 4096 && !w.wnf.contains_key(&name) {
            return Err(Out::St(st::INSUFFICIENT_RESOURCES));
        }
        w.publish(m, name, data);
        Ok(st::SUCCESS)
    }),
    ("GetCompleteWnfStateSubscription", |w, m, a| {
        let pid = m.pid();
        let Some(i) = w.wnf_waits.iter().position(|x| x.pid == pid && x.due) else {
            return Err(Out::St(st::NO_MORE_ENTRIES));
        };
        let (id, name) = (w.wnf_waits[i].id, w.wnf_waits[i].name);
        let (stamp, data) = w.wnf.get(&name).cloned().unwrap_or_default();
        if (a[5] as u32 as usize) < 48 + data.len() {
            return Err(Out::St(st::BUFFER_TOO_SMALL));
        }
        m.cpu.write(
            a[4],
            &Bytes::new().u64(id).u64(name).u32(stamp).u32(data.len() as u32).u32(1).raw(&[0; 16]).u32(48).raw(&data).0,
        )?;
        w.wnf_waits[i].due = false;
        Ok(st::SUCCESS)
    }),
    ("CreateWnfStateName", |w, m, a| {
        let (life, scope, most) = (a[1] as u32, a[2] as u32, a[5] as u32);
        // lifetime 3 ends with the process and is the only one that needs no privilege
        if !matches!(life, 1..=3) || !matches!(scope, 0..=2 | 4) || most > MOST || life == 3 && a[3] as u8 != 0 {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        let kind = if a[4] != 0 { Some(m.cpu.read_vec(a[4], 16)?) } else { None };
        let sd = Sd::load(m, a[6])?.bytes(7);
        if life != 3 {
            return Err(Out::St(st::PRIVILEGE_NOT_HELD));
        }
        m.cpu.probe_write(a[0], 8)?;
        let rights: usize = w.wnf_names.values().filter_map(|n| n.sd.as_ref()).map(|b| b.len()).sum();
        if w.wnf_names.len() >= 4096 || rights + sd.len() > MOST_RIGHTS {
            return Err(Out::St(st::INSUFFICIENT_RESOURCES));
        }
        let name = w.state_name(3, scope as u64);
        w.wnf_names.insert(name, Name { pid: m.pid(), most, kind, sd: Some(sd) });
        m.cpu.write_u64(a[0], name)?;
        Ok(st::SUCCESS)
    }),
    ("DeleteWnfStateName", |w, m, a| {
        let name = w.state_at(m, a[0])?;
        // well-known names of Windows cannot be deleted
        if (name ^ KEY) >> 4 & 3 == 0 {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        let name = w.state_for(m, a[0], None, 2)?;
        w.wnf_names.remove(&name);
        w.wnf.remove(&name);
        Ok(st::SUCCESS)
    }),
    ("DeleteWnfStateData", |w, m, a| {
        let name = w.state_for(m, a[0], None, 2)?;
        w.wnf.remove(&name);
        Ok(st::SUCCESS)
    }),
];
