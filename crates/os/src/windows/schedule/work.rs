//! Running tasks: when they start, the programs they launch and how those end.

use super::times::{from_system_time, span, system_time, Plan};
use super::*;
use launch::{env_of, Launch};

/// `SCHED_E_TASK_DISABLED`, `SCHED_E_START_ON_DEMAND` and `SCHED_E_ALREADY_RUNNING`.
const DISABLED: u32 = 0x8004_1326;
const NOT_BY_HAND: u32 = 0x8004_1328;
const RUNS: u32 = 0x8004_131f;
/// `SCHED_S_TASK_TERMINATED`.
const TERMINATED: u32 = 0x4_1306;
const SECOND: u64 = 1_000_000_000;
const MOST_TIMES: usize = 1440;

impl Windows {
    pub fn minutes_ahead(&self) -> i64 {
        wmi::facts::minutes_ahead(self)
    }

    fn wall(&self, m: &Machine) -> i64 {
        (m.unix() / SECOND) as i64 + self.minutes_ahead() * 60
    }

    pub fn next_task(&self) -> Option<u64> {
        self.schedule.next
    }

    pub(super) fn next_start(&mut self, m: &mut Machine, path: &str, made: bool) {
        let ahead = self.minutes_ahead();
        let after = self.wall(m);
        let on = self.schedule.tasks.get(&key(path)).is_some_and(|t| t.enabled);
        let task = if on { self.task_xml(m, path) } else { None };
        let mut due = None::<u64>;
        for t in task.iter().flat_map(|t| t.kid("Triggers")).flat_map(|t| &t.kids) {
            let wait = |n: &str| t.say(n).and_then(span).unwrap_or(0).max(0) as u64;
            let at = if t.name == "RegistrationTrigger" {
                (made && t.say("Enabled") != Some("false"))
                    .then(|| m.now().saturating_add(wait("Delay").saturating_mul(SECOND)))
            } else {
                Plan::of(t, ahead).and_then(|p| p.next(after)).map(|s| {
                    let real = ((s - ahead * 60).max(0) as u64).saturating_mul(SECOND);
                    let chance = if wait("RandomDelay") > 0 {
                        m.cpu.random() % (wait("RandomDelay").min(1 << 32) * SECOND)
                    } else {
                        0
                    };
                    (m.now() + real.saturating_sub(m.unix())).saturating_add(chance)
                })
            };
            due = due.into_iter().chain(at).min()
        }
        let book = Arc::make_mut(&mut self.schedule);
        if let Some(t) = book.tasks.get_mut(&key(path)) {
            t.due = due
        }
        book.plan()
    }

    pub fn look_at_tasks(&mut self, m: &mut Machine) {
        let now = m.now();
        if self.schedule.next.is_none_or(|t| t > now) {
            return;
        }
        for r in self.schedule.runs.iter().filter(|r| r.until <= now).cloned().collect::<Vec<_>>() {
            m.event(What::Process { text: format!("the task {} exceeded its time limit and is ended", r.task).into() });
            self.stop_runs(m, |x| x.id == r.id)
        }
        let due: Vec<String> =
            self.schedule.tasks.values().filter(|t| t.due.is_some_and(|d| d <= now)).map(|t| t.path.clone()).collect();
        for path in due {
            m.event(What::Process { text: format!("the task {path} is due").into() });
            let _ = self.start_task(m, &path, vec![]);
            self.next_start(m, &path, false)
        }
    }

    fn start_task(&mut self, m: &mut Machine, path: &str, args: Vec<String>) -> Result<[u8; 16], u32> {
        let k = key(path);
        let known = self.schedule.tasks.get(&k).cloned().ok_or(super::no::NOT_FOUND)?;
        let task = self.task_xml(m, path).ok_or(super::no::NOT_FOUND)?;
        if !known.enabled {
            return Err(DISABLED);
        }
        if self.schedule.runs.iter().any(|r| r.task == known.path) {
            match task.kid("Settings").and_then(|s| s.say("MultipleInstancesPolicy")).unwrap_or("IgnoreNew") {
                "Parallel" => {}
                "StopExisting" => self.stop_runs(m, |r| r.task == known.path),
                p => {
                    if p == "Queue" {
                        self.partial(m, "a second start of a task that waits for the first one is skipped")
                    }
                    return Err(RUNS);
                }
            }
        }
        let limit = task.kid("Settings").and_then(|s| s.say("ExecutionTimeLimit")).and_then(span).unwrap_or(xml::LIMIT);
        let until = if limit == 0 { u64::MAX } else { m.now().saturating_add((limit as u64).saturating_mul(SECOND)) };
        let run = Run { id: self.chance(m), task: known.path, pid: 0, action: 0, name: String::new(), args, until };
        let id = run.id;
        if let Some(t) = Arc::make_mut(&mut self.schedule).tasks.get_mut(&k) {
            t.last = Some((m.unix(), so::RUNNING))
        }
        self.act_on(m, &task, run, 0);
        Ok(if self.schedule.runs.iter().any(|r| r.id == id) { id } else { [0; 16] })
    }

    fn act_on(&mut self, m: &mut Machine, task: &Tag, mut run: Run, mut code: u32) {
        let actions = task.kid("Actions").map_or(&[][..], |a| &a.kids);
        while let Some(a) = actions.get(run.action) {
            run.action += 1;
            if a.name != "Exec" {
                self.partial(
                    m,
                    format!(
                        "task {} uses class {}, but tasks can only start programs here",
                        run.task,
                        a.say("ClassId").unwrap_or("(unknown)")
                    ),
                );
                continue;
            }
            let token = self.token_of_task(m, task);
            let env = env_of(m, &token);
            let fill = |n: &str| {
                let mut t = filled(a.say(n).unwrap_or(""), &env);
                for i in 0..32 {
                    t = t.replace(&format!("$(Arg{i})"), run.args.get(i).map_or("", |a| a))
                }
                t
            };
            let (program, args, folder) = (fill("Command"), fill("Arguments"), fill("WorkingDirectory"));
            let program =
                if program.contains(' ') && !program.contains('"') { format!("\"{program}\"") } else { program };
            let l = Launch {
                command: format!("{program} {args}").trim_end().into(),
                folder: if folder.is_empty() { r"C:\WINDOWS\system32".into() } else { folder.trim_matches('"').into() },
                parent: services::info(self, "Schedule").map_or(self.around.number(1008), |i| i.now.pid),
                show: (token.session != 0) as u32,
                token: Some(token),
                ..Default::default()
            };
            let command = l.command.clone();
            match self.launch(m, l) {
                Ok(Ok((pid, _))) => {
                    (run.pid, run.name) = (pid, command);
                    let book = Arc::make_mut(&mut self.schedule);
                    book.runs.push(run);
                    book.plan();
                    return;
                }
                Ok(Err(e)) => {
                    m.event(What::Process {
                        text: format!("the task {} cannot start {command}, error {e}", run.task).into(),
                    });
                    code = 0x8007_0000 | e
                }
                Err(_) => {
                    self.partial(m, format!("program {command} of task {} cannot run here", run.task));
                    code = 0x8007_0000 | launch::BAD
                }
            }
        }
        let book = Arc::make_mut(&mut self.schedule);
        if let Some(t) = book.tasks.get_mut(&key(&run.task)) {
            t.last = t.last.map(|l| (l.0, code))
        }
    }

    pub fn task_ends(&mut self, m: &mut Machine, pid: u32, code: u32) {
        let Some(i) = self.schedule.runs.iter().position(|r| r.pid == pid) else { return };
        let run = Arc::make_mut(&mut self.schedule).runs.remove(i);
        match self.task_xml(m, &run.task) {
            Some(task) => self.act_on(m, &task, run, code),
            None => m.event(What::Process {
                text: format!("the program of the deleted task {} has ended", run.task).into(),
            }),
        }
        Arc::make_mut(&mut self.schedule).plan()
    }

    fn stop_runs(&mut self, m: &mut Machine, which: impl Fn(&Run) -> bool) {
        let book = Arc::make_mut(&mut self.schedule);
        let (gone, stay) = std::mem::take(&mut book.runs).into_iter().partition(|r| which(r));
        book.runs = stay;
        for r in &gone {
            if let Some(t) = book.tasks.get_mut(&key(&r.task)) {
                t.last = t.last.map(|l| (l.0, TERMINATED))
            }
        }
        book.plan();
        let gone: Vec<Run> = gone;
        for r in gone {
            self.end_process(m, r.pid, 1)
        }
    }

    fn token_of_task(&self, m: &Machine, task: &Tag) -> Token {
        let me = &m.sys.world.me;
        let p = task.kid("Principals").and_then(|p| p.kids.first());
        let user = p.and_then(|p| p.say("UserId")).and_then(|u| self.sid_named(m, u));
        if let Some(Sid(5, n)) = &user {
            if let [rid @ 18..=20] = n[..] {
                return Token::of_system(rid, "");
            }
        }
        let high = p
            .is_some_and(|p| p.say("RunLevel") == Some("HighestAvailable") || p.say("GroupId") == Some("S-1-5-32-544"));
        let t = Token::user(me, 0x3_e7a1);
        let mut t = if high { t.raised() } else { t };
        if p.is_some_and(|p| matches!(p.say("LogonType"), Some("S4U" | "Password"))) {
            t.session = 0
        }
        t
    }

    pub(super) fn told(&self, m: &Machine, task: &Tag, who: &Sid) -> String {
        let actions: Vec<String> = task
            .kid("Actions")
            .iter()
            .flat_map(|a| &a.kids)
            .map(|a| match &*a.name {
                "Exec" => format!("starts {} {}", a.say("Command").unwrap_or(""), a.say("Arguments").unwrap_or(""))
                    .trim_end()
                    .to_string(),
                _ => format!("loads the class {}", a.say("ClassId").unwrap_or("")),
            })
            .collect();
        let list = task.kid("Triggers").map_or(&[][..], |t| &t.kids);
        let times: Vec<String> = list.iter().map(when).collect();
        let times = if times.is_empty() { "on demand".into() } else { times.join(", ") };
        let name = lsa::by_sid(self, &m.sys.world, who).map_or_else(|| who.text(), |a| a.name);
        let high = task
            .kid("Principals")
            .and_then(|p| p.kids.first())
            .is_some_and(|p| p.say("RunLevel") == Some("HighestAvailable"));
        let hidden = task.kid("Settings").is_some_and(|s| s.say("Hidden") == Some("true"));
        let (high, hidden) = (if high { " with highest privileges" } else { "" }, if hidden { ", hidden" } else { "" });
        format!("{}, as {name}{high}, {times}{hidden}", actions.join(" and "))
    }

    pub(super) fn work_call(&mut self, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
        let o = Ndr::new();
        let known = |w: &Windows, m: &Machine, p: &str, want: u32| {
            tidy(p).ok_or(super::no::NAME).and_then(|p| w.known_task(m, &p, want))
        };
        match op {
            8 => {
                let path = if a.ptr()? { Some(a.text()?) } else { None };
                if let Some(e) = path.as_ref().and_then(|p| known(self, m, p, READ).err()) {
                    return Ok(o.u32(0).ptr(false).u32(e));
                }
                let mine =
                    |r: &&Run| path.as_ref().is_none_or(|p| key(p) == key(&r.task)) && self.may_task(m, &r.task, READ);
                let all: Vec<[u8; 16]> = self.schedule.runs.iter().filter(mine).map(|r| r.id).collect();
                if all.is_empty() {
                    return Ok(o.u32(0).ptr(false).u32(0));
                }
                let n = all.len() as u32;
                Ok(o.u32(n).ptr(true).u32(n).raw(&all.concat()).u32(0))
            }
            9 => {
                let id = a.raw(16)?;
                let Some(r) = self.schedule.runs.iter().find(|r| r.id[..] == id) else {
                    return Ok(o
                        .ptr(false)
                        .u32(0)
                        .ptr(false)
                        .ptr(false)
                        .u32(0)
                        .ptr(false)
                        .u32s(&[0, super::no::NOT_RUNNING]));
                };
                let o = o.ptr(true).text(&r.task).u32(4).ptr(true).text(&r.name);
                Ok(o.ptr(false).u32(0).ptr(false).u32s(&[r.pid, 0]))
            }
            10 => {
                let id = a.raw(16)?;
                let Some(r) = self.schedule.runs.iter().find(|r| r.id[..] == id).cloned() else {
                    return Ok(o.u32(super::no::NOT_RUNNING));
                };
                if let Err(e) = self.known_task(m, &r.task, RUN) {
                    return Ok(o.u32(e));
                }
                self.stop_runs(m, |x| x.id == r.id);
                Ok(o.u32(0))
            }
            11 => {
                let path = if a.ptr()? { a.text()? } else { String::new() };
                Ok(o.u32(match known(self, m, &path, RUN) {
                    Ok(t) => {
                        self.stop_runs(m, |r| r.task == t.path);
                        0
                    }
                    Err(e) => e,
                }))
            }
            12 => {
                let path = a.text()?;
                let n = a.u32()?;
                let mut args = vec![];
                if a.ptr()? {
                    if a.u32()? != n || n > 32 {
                        return Err(No::Garbled);
                    }
                    let there = (0..n).map(|_| a.ptr()).collect::<Result<Vec<_>, _>>()?;
                    for t in there {
                        args.push(if t { a.text()? } else { String::new() })
                    }
                }
                let started = known(self, m, &path, RUN).and_then(|t| {
                    let by_hand = self
                        .task_xml(m, &t.path)
                        .and_then(|x| x.kid("Settings")?.say("AllowStartOnDemand").map(|v| v != "false"));
                    if by_hand == Some(false) {
                        return Err(NOT_BY_HAND);
                    }
                    let id = self.start_task(m, &t.path, args)?;
                    m.event(What::Process { text: format!("started the task {}", t.path).into() });
                    Ok(id)
                });
                Ok(match started {
                    Ok(id) => o.raw(&id).u32(0),
                    Err(e) => o.raw(&[0; 16]).u32(e),
                })
            }
            13 => {
                let path = a.text()?;
                Ok(o.u32(tidy(&path).map_or(super::no::NAME, |p| self.delete_task(m, &p))))
            }
            15 => {
                let path = a.text()?;
                let mut time = || -> Result<Option<i64>, No> {
                    if !a.ptr()? {
                        return Ok(None);
                    }
                    let b = a.raw(16)?;
                    Ok(Some(from_system_time(&std::array::from_fn(|i| u16::from_le_bytes([b[i * 2], b[i * 2 + 1]])))))
                };
                let (start, end) = (time()?, time()?);
                a.u32()?;
                let most = (a.u32()? as usize).min(MOST_TIMES);
                let times = known(self, m, &path, READ).map(|t| {
                    let task = self.task_xml(m, &t.path);
                    self.starts(task.as_ref(), start.unwrap_or(self.wall(m)), end.unwrap_or(i64::MAX), most)
                });
                Ok(match times {
                    Ok(Some((all, more))) if !all.is_empty() => {
                        let n = all.len() as u32;
                        let o = o.u32(n).ptr(true).u32(n);
                        all.iter().fold(o, |o, t| system_time(*t).iter().fold(o, |o, v| o.u16(*v))).u32(more as u32)
                    }
                    t => o.u32(0).ptr(false).u32(match t {
                        Ok(Some(_)) => so::NO_MORE_RUNS,
                        Ok(None) => so::NOT_SCHEDULED,
                        Err(e) => e,
                    }),
                })
            }
            16 => {
                let path = a.text()?;
                let last = known(self, m, &path, READ).map(|t| t.last);
                let (time, code, e) = match last {
                    Ok(Some((t, code))) => (system_time((t / SECOND) as i64 + self.minutes_ahead() * 60), code, 0),
                    Ok(None) => ([0; 8], so::HAS_NOT_RUN, so::HAS_NOT_RUN),
                    Err(e) => ([0; 8], 0, e),
                };
                Ok(time.iter().fold(o, |o, v| o.u16(*v)).u32s(&[code, e]))
            }
            17 => {
                let (path, flags) = (a.text()?, a.u32()?);
                Ok(match known(self, m, &path, READ) {
                    Ok(t) => {
                        let runs = self.schedule.runs.iter().any(|r| r.task == t.path);
                        let state = if !t.enabled {
                            1
                        } else if runs {
                            4
                        } else {
                            3
                        };
                        o.u32s(&[t.enabled as u32, if flags & 0x1000_0000 != 0 { state } else { 0 }, 0])
                    }
                    Err(e) => o.u32s(&[0, 0, e]),
                })
            }
            18 => {
                let path = a.text()?;
                Ok(o.u32(0).u32(known(self, m, &path, READ).err().unwrap_or(0)))
            }
            _ => {
                let (path, on) = (a.text()?, a.u32()? != 0);
                let done = known(self, m, &path, WRITE).and_then(|t| {
                    let mut task = self.task_xml(m, &t.path).ok_or(super::no::NOT_FOUND)?;
                    task.part("Settings").set("Enabled", if on { "true" } else { "false" });
                    let node = self.task_node(m, &t.path).ok_or(super::no::NOT_FOUND)?;
                    let new = self.task_file(&task);
                    if let Some(n) = m.sys.world.files.get_mut(node) {
                        n.kind = new.kind
                    }
                    m.sys.world.files.note(place(&t.path), "wrote");
                    m.event(What::Process {
                        text: format!("turned the task {} {}", t.path, if on { "on" } else { "off" }).into(),
                    });
                    if let Some(k) = Arc::make_mut(&mut self.schedule).tasks.get_mut(&key(&t.path)) {
                        k.enabled = on
                    }
                    if t.own {
                        self.next_start(m, &t.path, false)
                    }
                    Ok(())
                });
                Ok(o.u32(done.err().unwrap_or(0)))
            }
        }
    }

    fn starts(&self, task: Option<&Tag>, from: i64, to: i64, most: usize) -> Option<(Vec<i64>, bool)> {
        let ahead = self.minutes_ahead();
        let plans: Vec<Plan> = task?.kid("Triggers")?.kids.iter().filter_map(|t| Plan::of(t, ahead)).collect();
        if plans.is_empty() {
            return None;
        }
        let (mut all, mut at) = (vec![], from);
        loop {
            let Some(t) = plans.iter().filter_map(|p| p.next(at)).min().filter(|t| *t <= to) else {
                return Some((all, false));
            };
            if all.len() == most {
                return Some((all, true));
            }
            all.push(t);
            at = t
        }
    }
}

fn filled(t: &str, env: &[(String, String)]) -> String {
    let mut out = String::new();
    let mut rest = t;
    while let Some((before, after)) = rest.split_once('%') {
        out += before;
        let value =
            after.split_once('%').and_then(|(n, r)| Some((&env.iter().find(|e| e.0.eq_ignore_ascii_case(n))?.1, r)));
        match value {
            Some((v, r)) => {
                out += v;
                rest = r
            }
            None => {
                out.push('%');
                rest = after
            }
        }
    }
    out + rest
}

fn when(t: &Tag) -> String {
    let of = |n: &str| t.say(n).unwrap_or("");
    let start = of("StartBoundary");
    let mut s = match &*t.name {
        "BootTrigger" => "at system start".into(),
        "RegistrationTrigger" => "immediately".into(),
        "LogonTrigger" if of("UserId").is_empty() => "when a user logs on".into(),
        "LogonTrigger" => format!("when {} logs on", of("UserId")),
        "IdleTrigger" => "when the system is idle".into(),
        "TimeTrigger" => format!("at {start}"),
        "EventTrigger" => format!("on the event {}", of("Subscription")),
        "SessionStateChangeTrigger" => format!("on {}", of("StateChange")),
        "CalendarTrigger" => {
            let by = t.kids.iter().find(|k| k.name.starts_with("ScheduleBy"));
            let how = match by.map_or("", |k| &k.name[10..]) {
                "Day" => format!("every {} days", by.unwrap().say("DaysInterval").unwrap_or("1"))
                    .replace("every 1 days", "every day"),
                "Week" => "every week".into(),
                _ => "every month".into(),
            };
            format!("{how} at {}", start.split_once('T').map_or(start, |s| s.1))
        }
        n => format!("on {n}"),
    };
    if let Some(r) = t.kid("Repetition") {
        s += &format!(", repeated every {}", r.say("Interval").unwrap_or(""))
    }
    if t.say("Enabled") == Some("false") {
        s += " (off)"
    }
    s
}
