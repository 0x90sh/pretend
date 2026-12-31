//! Job objects. Jobs can be nested, and the limits of an outer job also cover the processes of the
//! inner ones.

use super::*;
use pretend_keep::Keep;

pub const CALLS: &[(&str, Call)] = &[
    ("CreateJobObject", |w, m, a| w.create(m, a, |_| Ob::Job(Default::default()))),
    ("OpenJobObject", |w, m, a| w.open(m, a, "Job")),
    ("AssignProcessToJobObject", assign),
    ("IsProcessInJob", in_job),
    ("TerminateJobObject", terminate),
    ("QueryInformationJobObject", query),
    ("SetInformationJobObject", set),
];

#[derive(Clone, Default, Keep)]
pub struct Job {
    /// The enclosing job, 0 for none. Fixed when the job gets its first process.
    pub outer: u32,
    pub pids: Vec<u32>,
    pub total: u32,
    pub used: u64,
    pub since: u64,
    pub over: bool,
    pub stopped: u32,
    pub most: (u64, u64),
    pub limits: Limits,
    pub ui: u32,
    pub granted: Vec<u32>,
    pub port: Option<(u32, u64)>,
    pub kept: BTreeMap<u32, Vec<u8>>,
}

#[derive(Clone, Keep)]
pub struct Limits {
    pub flags: u32,
    pub times: [u64; 2],
    pub bytes: [u64; 2],
    pub active: u32,
    pub affinity: u64,
    pub priority: u32,
    pub scheduling: u32,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits { flags: 0, times: [0; 2], bytes: [0; 2], active: 0, affinity: 0, priority: 0, scheduling: 5 }
    }
}

const PROCESS_TIME: u32 = 2;
const JOB_TIME: u32 = 4;
const ACTIVE: u32 = 8;
const AFFINITY: u32 = 0x10;
const PRIORITY: u32 = 0x20;
const KEEP_TIME: u32 = 0x40;
const SCHEDULING: u32 = 0x80;
const PROCESS_MEMORY: u32 = 0x100;
const JOB_MEMORY: u32 = 0x200;
const BREAKAWAY: u32 = 0x800;
const SILENT_BREAKAWAY: u32 = 0x1000;
const KILL_ON_CLOSE: u32 = 0x2000;

const JOB_TIME_OVER: u32 = 1;
const PROCESS_TIME_OVER: u32 = 2;
const TOO_MANY: u32 = 3;
const NONE_LEFT: u32 = 4;
const NEW: u32 = 6;
const ENDED: u32 = 7;
const PROCESS_TOO_BIG: u32 = 9;
const JOB_TOO_BIG: u32 = 10;

impl Windows {
    pub fn job(&self, id: u32) -> Option<&Job> {
        match self.ob(id) {
            Some(Ob::Job(j)) => Some(j),
            _ => None,
        }
    }

    pub fn job_mut(&mut self, id: u32) -> Result<&mut Job, Out> {
        kind_mut!(self, id, Ob::Job(j) => Arc::make_mut(j))
    }

    pub fn jobs(&self, id: u32) -> Vec<u32> {
        std::iter::successors(Some(id), |j| self.job(*j).map(|j| j.outer)).take_while(|j| *j != 0).collect()
    }

    fn tell_port(&mut self, m: &mut Machine, job: u32, what: u32, pid: u32) {
        if let Some((port, key)) = self.job(job).and_then(|j| j.port) {
            self.complete(m, port, iocp::Done { key, context: pid as u64, status: what, info: what as u64, packet: 0 })
        }
    }

    pub fn leave_job(&mut self, m: &mut Machine, job: u32, pid: u32) {
        self.leave(m, job, pid, true)
    }

    fn leave(&mut self, m: &mut Machine, job: u32, pid: u32, tell: bool) {
        let used = self.process_time(m, pid);
        for id in self.jobs(job) {
            let Ok(j) = self.job_mut(id) else { continue };
            j.pids.retain(|p| *p != pid);
            j.used += used;
            let empty = j.pids.is_empty();
            if tell {
                self.tell_port(m, id, ENDED, pid)
            }
            if empty {
                self.tell_port(m, id, NONE_LEFT, 0)
            }
            self.unref(m, id)
        }
    }

    fn end_job(&mut self, m: &mut Machine, id: u32, code: u32) {
        for pid in self.job(id).map_or(vec![], |j| j.pids.clone()) {
            let job = self.procs.get_mut(&pid).map_or(0, |p| std::mem::take(&mut p.job));
            self.leave(m, job, pid, false);
            self.end_process(m, pid, code)
        }
    }

    pub fn join_job(&mut self, m: &mut Machine, job: u32, old: u32, pid: u32) -> Result<u32, Out> {
        let inside = self.jobs(old);
        if inside.contains(&job) {
            return Ok(old);
        }
        let nests = old != 0 && !self.jobs(job).contains(&old);
        // only a job that never had a process can still be nested
        if nests && self.job(job).is_none_or(|j| j.total != 0) {
            return Err(Out::St(st::ACCESS_DENIED));
        }
        let new: Vec<u32> = self.jobs(job).into_iter().filter(|j| !inside.contains(j)).collect();
        if new.iter().any(|j| self.job(*j).is_some_and(|j| j.over)) {
            return Err(Out::St(st::QUOTA_EXCEEDED));
        }
        let full = |j: &Job| j.limits.flags & ACTIVE != 0 && j.pids.len() as u32 >= j.limits.active;
        if let Some(id) = new.iter().copied().find(|j| self.job(*j).is_some_and(full)) {
            self.tell_port(m, id, TOO_MANY, 0);
            return Err(Out::St(st::QUOTA_EXCEEDED));
        }
        if nests {
            self.job_mut(job)?.outer = old;
            self.hold(old)
        }
        for id in new {
            let j = self.job_mut(id)?;
            j.pids.push(pid);
            j.total += 1;
            self.hold(id);
            self.tell_port(m, id, NEW, pid)
        }
        Ok(job)
    }

    pub fn job_of_child(&self, parent: u32, away: bool) -> Result<u32, Out> {
        let mut job = parent;
        while let Some(j) = self.job(job) {
            if j.limits.flags & SILENT_BREAKAWAY == 0 && !(away && j.limits.flags & BREAKAWAY != 0) {
                if away && job == parent {
                    return Err(Out::St(st::ACCESS_DENIED));
                }
                break;
            }
            job = j.outer
        }
        Ok(job)
    }

    fn job_time(&self, m: &Machine, j: &Job) -> u64 {
        j.used + j.pids.iter().map(|p| self.process_time(m, *p)).sum::<u64>()
    }

    fn committed(&mut self, m: &mut Machine, pid: u32) -> u64 {
        self.inside(m, pid, |_, m| {
            m.cpu.mem.regions().filter(|r| r.tag & 3 == mm::PRIV && !mm::reserved(r)).map(|r| r.end - r.start).sum()
        })
    }

    /// Memory used by one process and by the whole job if `more` is granted. The peaks are updated
    /// even when the request is then refused, as on Windows.
    fn count_memory(&mut self, m: &mut Machine, id: u32, pid: u32, more: u64) -> (u64, u64) {
        let (mut one, mut all, mut most) = (0, 0, 0);
        for p in self.job(id).map_or(vec![], |j| j.pids.clone()) {
            let n = self.committed(m, p) + if p == pid { more } else { 0 };
            all += n;
            most = most.max(n);
            if p == pid {
                one = n
            }
        }
        let Ok(j) = self.job_mut(id) else { return (0, 0) };
        j.most = (j.most.0.max(most), j.most.1.max(all));
        (one, all)
    }

    pub fn may_commit(&mut self, m: &mut Machine, pid: u32, more: u64) -> Result<(), Out> {
        let Some(p) = self.procs.get(&pid).filter(|p| p.job != 0 && more != 0) else { return Ok(()) };
        for id in self.jobs(p.job) {
            let (one, all) = self.count_memory(m, id, pid, more);
            let Some(l) = self.job(id).map(|j| &j.limits) else { continue };
            let what = match () {
                _ if l.flags & PROCESS_MEMORY != 0 && one > l.bytes[0] => PROCESS_TOO_BIG,
                _ if l.flags & JOB_MEMORY != 0 && all > l.bytes[1] => JOB_TOO_BIG,
                _ => continue,
            };
            if !std::mem::replace(&mut self.procs.get_mut(&pid).unwrap().too_big, true) {
                self.tell_port(m, id, what, pid)
            }
            return Err(Out::St(st::COMMITMENT_LIMIT));
        }
        Ok(())
    }

    /// Ends processes and jobs that used up their time. Windows checks every seven seconds, this
    /// runs at each timer interrupt.
    pub fn check_times(&mut self, m: &mut Machine) {
        for id in std::mem::take(&mut self.timed) {
            let Some(j) = self.job(id).cloned() else { continue };
            let flags = j.limits.flags;
            if flags & (PROCESS_TIME | JOB_TIME) == 0 {
                continue;
            }
            self.timed.insert(id);
            for pid in j.pids.iter().copied().filter(|_| flags & PROCESS_TIME != 0) {
                if self.process_time(m, pid) / 100 > j.limits.times[0] {
                    self.tell_port(m, id, PROCESS_TIME_OVER, pid);
                    self.stop_in_job(m, pid)
                }
            }
            if flags & JOB_TIME == 0 || (self.job_time(m, &j) - j.since) / 100 <= j.limits.times[1] {
                continue;
            }
            let goes_on = j.port.is_some() && j.kept.get(&6).is_some_and(|b| b[0] == 1);
            if let Ok(j) = self.job_mut(id) {
                (j.limits.flags, j.limits.times[1], j.over) = (flags & !JOB_TIME, 0, !goes_on)
            }
            self.tell_port(m, id, JOB_TIME_OVER, 0);
            if goes_on {
                continue;
            }
            for pid in self.job(id).map_or(vec![], |j| j.pids.clone()) {
                self.stop_in_job(m, pid)
            }
            self.signal(m, id)
        }
    }

    fn stop_in_job(&mut self, m: &mut Machine, pid: u32) {
        let job = self.procs.get_mut(&pid).map_or(0, |p| std::mem::take(&mut p.job));
        for id in self.jobs(job) {
            if let Ok(j) = self.job_mut(id) {
                j.stopped += 1
            }
        }
        self.leave(m, job, pid, false);
        self.end_process(m, pid, st::QUOTA_EXCEEDED)
    }

    pub fn job_closed(&mut self, m: &mut Machine, id: u32) {
        if self.job(id).is_some_and(|j| j.limits.flags & KILL_ON_CLOSE != 0) {
            self.end_job(m, id, 0)
        }
    }

    pub fn obey_job(&mut self, m: &mut Machine, pid: u32) {
        self.mark_limits(m, pid);
        for id in self.jobs(self.procs[&pid].job).into_iter().rev() {
            let Some(l) = self.job(id).map(|j| j.limits.clone()) else { continue };
            if l.flags & PRIORITY != 0 {
                self.procs.get_mut(&pid).unwrap().priority = l.priority
            }
            if l.flags & AFFINITY != 0 {
                self.set_processors(m, pid, l.affinity)
            }
        }
    }

    pub fn job_decides(&self, pid: u32, priority: bool) -> bool {
        let bit = if priority { PRIORITY } else { AFFINITY };
        self.jobs(self.procs[&pid].job).iter().any(|j| self.job(*j).is_some_and(|j| j.limits.flags & bit != 0))
    }
}

fn assign(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let j = w.need(m, a[0], "Job", 1)?;
    let pid = w.process(m, a[1], 0x101)?;
    let p = &w.procs[&pid];
    if p.exit.is_some() {
        return Err(Out::St(st::ACCESS_DENIED));
    }
    let (old, peb) = (p.job, p.peb);
    let job = w.join_job(m, j, old, pid)?;
    w.procs.get_mut(&pid).unwrap().job = job;
    w.obey_job(m, pid);
    w.inside(m, pid, |_, m| {
        let v = m.cpu.read_u32(peb + 0x50).unwrap_or(0) | 1;
        m.cpu.poke(peb + 0x50, &v.to_le_bytes());
    });
    Ok(st::SUCCESS)
}

fn in_job(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let o = w.need(m, a[0], "Process", 0x1000)?;
    let pid = kind_of!(w, o, Ob::Process(p) => *p)?;
    let job = w.procs.get(&pid).map_or(0, |p| p.job);
    let yes = if a[1] == 0 { job != 0 } else { w.need(m, a[1], "Job", 4).map(|j| w.jobs(job).contains(&j))? };
    Ok(if yes { st::PROCESS_IN_JOB } else { st::PROCESS_NOT_IN_JOB })
}

fn terminate(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let j = w.need(m, a[0], "Job", 8)?;
    let list = kind_of!(w, j, Ob::Job(j) => j.pids.clone())?;
    w.end_job(m, j, a[1] as u32);
    if list.contains(&m.pid()) {
        return Err(Out::Set);
    }
    Ok(st::SUCCESS)
}

fn size_of(class: u32) -> Option<u32> {
    [48, 64, 16, 4, 40, 4, 16, 96, 144, 4, 2, 48, 80]
        .get(class.checked_sub(1)? as usize)
        .copied()
        .or((class == 15).then_some(8))
}

fn right_size(class: u32, size: u32) -> bool {
    size_of(class) == Some(size) || matches!((class, size), (9, 152) | (12, 56) | (13, 88))
}

fn query(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, class, buf, size, needed, ..] = *a;
    let (class, size) = (class as u32, size as u32);
    if matches!(class, 0 | 52..) {
        return Err(Out::St(st::INVALID_INFO_CLASS));
    }
    let fits = match class {
        3 | 5 => size_of(class) <= Some(size),
        11 => size >= 2,
        _ => right_size(class, size) || size_of(class).is_none(),
    };
    if !fits {
        return Err(Out::St(st::INFO_LENGTH_MISMATCH));
    }
    if class == 14 && size & 15 != 0 {
        return Err(Out::St(st::INFO_LENGTH_MISMATCH));
    }
    let id = if h == 0 { w.proc(m).job } else { w.need(m, h, "Job", 4)? };
    if id == 0 {
        return Err(Out::St(st::ACCESS_DENIED));
    }
    if matches!(class, 1 | 8 | 9) {
        w.count_memory(m, id, 0, 0);
    }
    let j = kind_of!(w, id, Ob::Job(j) => j.clone())?;
    let run = w.job_time(m, &j);
    let kept = |n: usize| Bytes(j.kept.get(&class).cloned().unwrap_or_default()).to(n);
    let limits = || {
        let l = &j.limits;
        let b = Bytes::new().u64(l.times[0]).u64(l.times[1]).u32(l.flags).u32(0).u64(0).u64(0);
        b.u32(l.active).u32(0).u64(l.affinity).u32(l.priority).u32(l.scheduling)
    };
    let account = || {
        let ticks = |v: u64| v / 156_250 * 156_250;
        let now = run - j.since;
        let b = Bytes::new().u64(ticks(run / 100)).u64(ticks(run / 900)).u64(ticks(now / 100)).u64(ticks(now / 900));
        b.u32((j.most.1 / 4096) as u32).u32(j.total).u32(j.pids.len() as u32).u32(j.stopped)
    };
    let b = match class {
        1 => account(),
        2 => limits(),
        3 => {
            let room = (size as usize - 8) / 8;
            let b = Bytes::new().u32(j.pids.len() as u32).u32(j.pids.len().min(room) as u32);
            let b = j.pids.iter().take(room).fold(b, |b, p| b.u64(*p as u64));
            m.cpu.write(buf, &b.0)?;
            if needed != 0 {
                m.cpu.write_u32(needed, 8 + j.pids.len() as u32 * 8)?
            }
            return Ok(if j.pids.len() > room { st::BUFFER_OVERFLOW } else { st::SUCCESS });
        }
        4 => Bytes::new().u32(j.ui),
        5 => Bytes::new().to(40),
        6 | 12 | 15 => kept(size as usize),
        7 => return Err(Out::St(st::INVALID_INFO_CLASS)),
        8 => account().to(0x60),
        9 => limits()
            .to(0x70)
            .u64(j.limits.bytes[0])
            .u64(j.limits.bytes[1])
            .u64(j.most.0)
            .u64(j.most.1)
            .to(size as usize),
        10 | 13 => Bytes::new().to(size as usize),
        11 => kept(j.kept.get(&11).map_or(0, |v| v.len())),
        14 => Bytes::new().u64((1 << m.cpu.profile.cores) - 1).u64(0),
        28 if size == 16 => Bytes::new().to(16),
        38 if size == 32 => {
            if needed != 0 {
                m.cpu.write_u32(needed, 32)?
            }
            return Err(Out::St(st::JOB_NO_CONTAINER));
        }
        c => {
            return plain::job(m, class, [buf, size as u64, needed])
                .unwrap_or_else(|| unknown(format!("unsupported job information class {c}")))
        }
    };
    give(m, buf, size as u64, needed, &b.0)
}

fn set(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, class, buf, size, ..] = *a;
    let (class, size) = (class as u32, size as u32);
    let id = w.need(m, h, "Job", 2)?;
    kind_of!(w, id, Ob::Job(_) => ())?;
    let wrong = Err(Out::St(st::INVALID_PARAMETER));
    if matches!(class, 0 | 13 | 52..) {
        return Err(Out::St(st::INVALID_INFO_CLASS));
    }
    if size_of(class).is_some() && !right_size(class, size) && !(class == 11 && size != 0 && size.is_multiple_of(2)) {
        return Err(Out::St(st::INFO_LENGTH_MISMATCH));
    }
    let b = m.cpu.read_vec(buf, size.min(0x200) as usize)?;
    let u32_at = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
    let u64_at = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
    match class {
        2 | 9 => return set_limits(w, m, id, &b),
        4 => {
            let ui = u32_at(0);
            if ui & !0x3ff != 0 {
                return wrong;
            }
            let j = w.job_mut(id)?;
            j.ui = ui;
            for pid in j.pids.clone() {
                w.mark_limits(m, pid)
            }
        }
        5 => return Err(Out::St(st::NOT_SUPPORTED)),
        6 if u32_at(0) > 1 => return wrong,
        6 => drop(w.job_mut(id)?.kept.insert(6, b)),
        7 => {
            let (key, port) = (u64_at(0), u64_at(8));
            let old = w.job(id).and_then(|j| j.port);
            let new = match port {
                0 => None,
                _ if old.is_some() => return wrong,
                h => Some((w.need(m, h, "IoCompletion", 2)?, key)),
            };
            w.job_mut(id)?.port = new;
            match (new, old) {
                (Some((p, _)), _) => w.hold(p),
                (None, Some((p, _))) => w.unref(m, p),
                _ => {}
            }
        }
        11 if b != [0, 0] => return wrong,
        11 => drop(w.job_mut(id)?.kept.insert(11, b)),
        12 => {
            if u32_at(40) & !0x7_0204 != 0 {
                return wrong;
            }
            w.job_mut(id)?.kept.insert(12, b);
            w.partial(m, "a job does not notify its port when a notification limit is exceeded")
        }
        15 => {
            let (flags, rate) = (u32_at(0), u32_at(4));
            let ok = match flags & 0x16 {
                2 => (1..=9).contains(&rate),
                0x10 => (1..=10_000).contains(&(rate >> 16)) && (rate & 0xffff) <= rate >> 16,
                0 | 4 => (1..=10_000).contains(&rate),
                _ => false,
            };
            if !ok || flags & !0x3f != 0 {
                return wrong;
            }
            let on = flags & 1 != 0;
            w.job_mut(id)?.kept.insert(15, if on { b } else { vec![] });
            if on {
                w.partial(m, "a job does not slow down its programs")
            }
        }
        1 | 3 | 8 | 10 => return Err(Out::St(st::INVALID_INFO_CLASS)),
        c => return unknown(format!("setting job information class {c} is not supported")),
    }
    Ok(st::SUCCESS)
}

fn set_limits(w: &mut Windows, m: &mut Machine, id: u32, b: &[u8]) -> R {
    let u32_at = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
    let u64_at = |i: usize| b.get(i..i + 8).map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap()));
    let flags = u32_at(16);
    let wrong = Err(Out::St(st::INVALID_PARAMETER));
    let on = |bit: u32| flags & bit != 0;
    if flags & !(if b.len() > 0x40 { 0x3fff } else { 0xff }) != 0 || on(JOB_TIME) && on(KEEP_TIME) {
        return wrong;
    }
    let (priority, scheduling, mask) = (u32_at(56), u32_at(60), u64_at(48));
    // a fixed working set, realtime priority and the upper scheduling classes need a privilege
    if on(1) || on(PRIORITY) && matches!(priority, 3 | 4) || on(SCHEDULING) && scheduling > 5 {
        return Err(Out::St(st::PRIVILEGE_NOT_HELD));
    }
    let bytes =
        [(PROCESS_MEMORY, 0x70), (JOB_MEMORY, 0x78)].map(|(bit, at)| if on(bit) { u64_at(at) & !0xfff } else { 0 });
    if on(PROCESS_MEMORY) && bytes[0] == 0 || on(JOB_MEMORY) && bytes[1] == 0 {
        return wrong;
    }
    let no_time = on(PROCESS_TIME) && u64_at(0) == 0 || on(JOB_TIME) && u64_at(8) == 0;
    if no_time || on(PRIORITY) && priority > 6 || on(AFFINITY) && (mask == 0 || mask >> m.cpu.profile.cores != 0) {
        return wrong;
    }
    let run = w.job(id).map_or(0, |j| w.job_time(m, j));
    let j = w.job_mut(id)?;
    let old = std::mem::take(&mut j.limits);
    let kept = if on(KEEP_TIME) { old.flags & JOB_TIME } else { 0 };
    if on(JOB_TIME) {
        (j.since, j.over) = (run, false)
    }
    j.limits = Limits {
        flags: flags & !KEEP_TIME | kept,
        times: [
            if on(PROCESS_TIME) { u64_at(0) } else { 0 },
            if on(JOB_TIME) {
                u64_at(8)
            } else if kept != 0 {
                old.times[1]
            } else {
                0
            },
        ],
        bytes,
        active: if on(ACTIVE) { u32_at(40) } else { 0 },
        affinity: if on(AFFINITY) { mask } else { 0 },
        priority: if on(PRIORITY) { priority } else { old.priority },
        scheduling: if on(SCHEDULING) { scheduling } else { old.scheduling },
    };
    for pid in j.pids.clone() {
        w.obey_job(m, pid)
    }
    if flags & (PROCESS_TIME | JOB_TIME) != 0 {
        w.timed.insert(id);
    }
    Ok(st::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows::thread::tests::running;

    #[test]
    fn a_job_that_refuses_a_process_is_not_nested() {
        let (mut w, mut m) = running();
        let full = Job { limits: Limits { flags: ACTIVE, ..Default::default() }, ..Default::default() };
        let [old, full, free] = [Job::default(), full, Job::default()].map(|j| w.new_obj(Ob::Job(Arc::new(j))));
        assert!(matches!(w.join_job(&mut m, full, old, 5), Err(Out::St(st::QUOTA_EXCEEDED))));
        assert_eq!(w.jobs(full), [full]);
        assert_eq!(w.join_job(&mut m, free, old, 5).ok(), Some(free));
        assert_eq!(w.jobs(free), [free, old])
    }
}
