//! UI restrictions of job objects (`JOB_OBJECT_UILIMIT_*`).

use super::*;

pub const WINDOWS: u32 = 1;
pub const READ: u32 = 2;
pub const WRITE: u32 = 4;
pub const SETTINGS: u32 = 8;
pub const SCREEN: u32 = 0x10;
pub const NAMES: u32 = 0x20;
pub const DESKTOPS: u32 = 0x40;
pub const LEAVING: u32 = 0x80;

/// Offset of the TEB flags in which `RESTRICTED` makes user32 check every handle with the kernel.
const FLAGS: u64 = 0x81c;
const RESTRICTED: u32 = 0x2000_0000;

impl Windows {
    fn limits_of(&self, pid: u32, bits: u32) -> Option<u32> {
        let job = self.procs.get(&pid)?.job;
        if job == 0 {
            return None;
        }
        self.jobs(job).into_iter().find(|j| self.job(*j).is_some_and(|j| j.ui & bits != 0))
    }

    pub fn forbids(&self, m: &Machine, bit: u32) -> bool {
        self.limits_of(m.pid(), bit).is_some()
    }

    pub fn may_with_job(&mut self, m: &mut Machine, bit: u32) -> Result<(), Out> {
        if self.forbids(m, bit) {
            Err(self.no(m, station::DENIED))
        } else {
            Ok(())
        }
    }

    pub fn not_ours(&self, m: &Machine, w: &win::Window) -> bool {
        let Some(job) = self.limits_of(m.pid(), WINDOWS) else { return false };
        let Some(j) = self.job(job) else { return false };
        let desktop = w.parent == 0;
        !desktop && !j.pids.contains(&w.pid) && !j.granted.contains(&w.hwnd)
    }

    pub fn mark_limits(&mut self, m: &mut Machine, pid: u32) {
        let on = self.limits_of(pid, WINDOWS).is_some();
        let blocks: Vec<u64> = self.tasks.values().filter(|t| t.pid == pid && t.gui).map(|t| t.teb).collect();
        self.inside(m, pid, |_, m| {
            for teb in blocks {
                let was = m.cpu.read_u32(teb + FLAGS).unwrap_or(0);
                let new = if on { was | RESTRICTED } else { was & !RESTRICTED };
                if new != was {
                    m.cpu.poke(teb + FLAGS, &new.to_le_bytes());
                }
            }
        })
    }

    pub fn mark_of_names(&self, m: &Machine) -> String {
        self.limits_of(m.pid(), NAMES).map_or(String::new(), |j| format!("\0{j}"))
    }
}

pub fn grant(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let h = w.hwnd(m, a[0])?;
    let job = w.need(m, a[1], "Job", 0)?;
    if w.job(job).is_some_and(|j| j.pids.contains(&m.pid())) {
        return Err(w.no(m, station::DENIED));
    }
    let list = &mut w.job_mut(job)?.granted;
    list.retain(|x| *x != h);
    if a[2] as u32 != 0 {
        list.push(h)
    }
    Err(Out::Raw(1))
}

pub fn leave(w: &mut Windows, m: &mut Machine, flags: u32) -> u32 {
    const SHUTDOWN: u32 = 19;
    const NOT_HELD: u32 = 1314;
    let what = match flags {
        f if f & 0x42 != 0 => "restart Windows",
        f if f & 9 != 0 => "shut Windows down",
        _ => "log off",
    };
    let may = what == "log off" || w.acting(m).may(SHUTDOWN);
    m.event(What::Process {
        text: format!("tries to {what}{}", if may { "" } else { ", but the privilege is not enabled" }).into(),
    });
    if !may {
        return NOT_HELD;
    }
    w.partial(m, "the end of the session is only logged, programs are neither notified nor ended");
    0
}
