//! Actions on drivers that come from outside: loading, device requests, processes, registry changes,
//! time. Requests are issued by `app.exe`, a small built-in process that makes the system calls it
//! is given.

use super::load::Phase;
use super::news::Fact;
use super::*;
use crate::windows::info::EXPLORER;
use crate::windows::launch::{program_of, Launch};
use crate::windows::obj::Ob;
use pretend_core::mem::{Back, Mem, R, W, X};

pub const IDLE: &str = "no driver has anything to do";

#[derive(Clone, Debug, PartialEq, Keep)]
pub enum Do {
    Load(String),
    Unload(String),
    Control(String, u32, Vec<u8>, u32),
    Read(String, u32),
    Write(String, Vec<u8>),
    Close(String),
    Start(String),
    End(String),
    Plug(String),
    Image(String),
    Handle(String, u32),
    Registry(String, String, u32, Option<Vec<u8>>),
    Pass(u64),
    Listen(String),
}

pub const ALONE: &[&str] =
    &["process", "end", "image", "handle", "load", "unload", "plug", "release", "time", "ioctl", "read", "etw"];
pub const WITH: &[&str] = &["write", "registry"];
const USUAL: u32 = 0x1000;

impl Do {
    pub fn of(word: &str, what: &str, number: Option<u64>, data: Option<&[u8]>) -> Result<Do, String> {
        let name = what.trim().to_string();
        if name.is_empty() {
            return Err(format!("{word}: must be followed by a name"));
        }
        let num =
            |t: &str| t.strip_prefix("0x").map_or_else(|| t.parse::<u64>().ok(), |h| u64::from_str_radix(h, 16).ok());
        let small = |n: u64| u32::try_from(n).map_err(|_| format!("{n:#x} is too large for {word}:"));
        let bytes = || {
            data.map(<[u8]>::to_vec).or(number.map(|n| {
                if n >> 32 == 0 {
                    (n as u32).to_le_bytes().to_vec()
                } else {
                    n.to_le_bytes().to_vec()
                }
            }))
        };
        Ok(match word {
            "load" => Do::Load(name),
            "unload" => Do::Unload(name),
            "plug" => Do::Plug(name),
            "process" => Do::Start(name),
            "end" => Do::End(name),
            "image" => Do::Image(name),
            "release" => Do::Close(name),
            "etw" if number.is_some() || data.is_some() => {
                return Err("etw: takes no value. etw:* means all drivers, etw:NAME one provider or driver".into())
            }
            "etw" => Do::Listen(name),
            "handle" => Do::Handle(name, small(number.unwrap_or(0x1f_ffff))?),
            "read" => Do::Read(name, small(number.unwrap_or(USUAL as u64))?),
            "write" => Do::Write(name, bytes().ok_or("write: requires data, as in write:DEVICE=hex:0102")?),
            "time" => {
                let digits = name.trim_end_matches(char::is_alphabetic);
                let n: f64 = digits
                    .trim()
                    .parse()
                    .map_err(|_| format!("time:{name} is not a valid time, use time:5s or time:200ms"))?;
                let unit = match name[digits.len()..].trim() {
                    "ns" => 1.0,
                    "us" => 1e3,
                    "ms" => 1e6,
                    "s" | "" => 1e9,
                    "m" | "min" => 60e9,
                    "h" => 3600e9,
                    u => return Err(format!("{u} is not a unit of time, use ns, us, ms, s, min or h")),
                };
                Do::Pass((n * unit).clamp(0.0, 3.2e16) as u64)
            }
            "ioctl" => {
                let (rest, last) = name
                    .rsplit_once(':')
                    .ok_or("the format is ioctl:DEVICE:CODE=bytes, for example ioctl:\\\\.\\Name:0x222004=hex:0100")?;
                let last = num(last).ok_or(format!("{last} is not a request code"))?;
                let (device, code, room) = match rest.rsplit_once(':').and_then(|(d, c)| Some((d, num(c)?))) {
                    Some((d, c)) => (d, c, small(last)?),
                    None => (rest, last, USUAL),
                };
                let b = bytes().unwrap_or_default();
                Do::Control(device.into(), small(code)?, b, room)
            }
            "registry" => {
                let (key, value) =
                    name.rsplit_once('\\').ok_or("the format is registry:HKLM\\Software\\Key\\Value=...")?;
                let (kind, b) = match (number, data) {
                    (Some(n), _) if n >> 32 == 0 => (4, Some((n as u32).to_le_bytes().to_vec())),
                    (Some(n), _) => (11, Some(n.to_le_bytes().to_vec())),
                    (_, Some(b)) => match std::str::from_utf8(b).ok().filter(|t| !t.chars().any(char::is_control)) {
                        Some(t) => (1, Some([to_wide(t), vec![0, 0]].concat())),
                        None => (3, Some(b.to_vec())),
                    },
                    _ => (0, None),
                };
                Do::Registry(key.into(), value.into(), kind, b)
            }
            _ => return Err(format!("{word}: is not a known action")),
        })
    }
}

#[derive(Clone, Default, Keep)]
pub struct Client {
    pub pid: u32,
    pub tid: u32,
    open: BTreeMap<String, u64>,
    pub wants: VecDeque<Do>,
    now: Option<Do>,
    step: u32,
    pub reply: Arc<[u8]>,
}

/// Number of the pseudo system call by which the client reports that its last call has finished. No
/// Windows version uses it.
pub const NEXT: u32 = 0x1fff;
const CODE: u64 = 0x7ff6_1c40_1000;
const DATA: u64 = 0x1f0_0000_0000;
const ROOM: u64 = 0x100_0000;
const STACK: u64 = DATA + 0x8000;
const HANDLE: u64 = DATA;
const ATTR: u64 = DATA + 0x20;
const NAME: u64 = DATA + 0x60;
const IOSB: u64 = DATA + 0x80;
const NUMBERS: u64 = DATA + 0xa0;
const RESULT: u64 = DATA + 0x100;
const LETTERS: u64 = DATA + 0x1_0000;
const IN: u64 = DATA + 0x2_0000;
const OUT: u64 = DATA + 0x80_0000;
const MOST: u32 = 0x70_0000;
const MADE: u32 = 100;

impl Do {
    fn size(&self) -> usize {
        match self {
            Do::Control(_, _, b, room) => b.len().max(*room as usize),
            Do::Read(_, n) => *n as usize,
            Do::Write(_, b) | Do::Registry(_, _, _, Some(b)) => b.len(),
            _ => 0,
        }
    }
}

fn may_begin(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let all: Vec<(u32, u32)> =
        a.iter().filter_map(|t| w.tasks.get(&(*t as u32)).filter(|t| !t.ended).map(|t| (t.pid, t.tid))).collect();
    let pids: std::collections::BTreeSet<u32> = all.iter().map(|t| t.0).collect();
    let was = std::mem::replace(&mut w.k().misc.by_hand, true);
    for pid in pids {
        let Some(p) = w.procs.get(&pid) else { continue };
        let (parent, own) = (p.parent, p.path.clone());
        let mut images: Vec<_> = p
            .views
            .iter()
            .filter(|v| v.1.sect.image.is_some())
            .filter_map(|(at, v)| Some((*at, v.path.clone()?, v.size)))
            .collect();
        images.sort_by_key(|i| (!i.1.eq_ignore_ascii_case(&own), std::cmp::Reverse(i.0)));
        for (base, path, size) in images {
            w.tell_drivers(m, Fact::Image { pid, path, base, size })
        }
        w.tell_drivers(m, Fact::Process { pid, parent, begins: true });
        for (_, tid) in all.iter().filter(|t| t.0 == pid) {
            w.tell_drivers(m, Fact::Thread { pid, tid: *tid, begins: true })
        }
    }
    w.k().misc.by_hand = was;
    for t in a {
        let _ = w.unpause(m, *t as u32);
    }
    w.job_done(m)
}

impl Machine {
    pub fn driver_service(&mut self, name: &str, path: &str) {
        if let crate::machine::Os::Windows(w) = &mut self.sys.os {
            let image = match path.to_lowercase().strip_prefix(r"c:\windows\") {
                Some(_) => path[11..].to_string(),
                None => format!(r"\??\{path}"),
            };
            Arc::make_mut(w).driver_service(name, &image)
        }
    }

    pub fn kernel_do(&mut self, x: &Do) -> Result<(), String> {
        if !matches!(self.sys.os, crate::machine::Os::Windows(_)) {
            return Err("drivers require Windows".into());
        }
        if x.size() > MOST as usize {
            return Err(format!("a request can have at most {} MB", MOST >> 20));
        }
        self.with_os(|os, m| {
            let crate::machine::Os::Windows(w) = os else { return Ok(()) };
            let w = Arc::make_mut(w);
            if let (Do::Registry(key, name, kind, data), None) = (x, &w.ke) {
                // a program without drivers needs no kernel for this
                return w.set_from_outside(m, key, name, *kind, data.as_deref());
            }
            if let (Do::Pass(_), None) = (x, &w.ke) {
                return Err("time: is for drivers. The clock of a program is set while it is opened: pretend run FILE --date \"2026-03-13 12:00\"".into());
            }
            boot::boot(w, m)?;
            match x {
                Do::Load(n) => {
                    let mut name = n.as_str();
                    if n.contains('\\') {
                        name = n.rsplit('\\').next().unwrap_or(n);
                        name = name.rsplit_once('.').map_or(name, |x| x.0);
                        if m.sys.world.files.find(&crate::windows::load::vfs_path(n)).is_none() {
                            return Err(format!("there is no file {n} in the emulated machine"));
                        }
                        w.driver_service(name, &format!(r"\??\{n}"))
                    }
                    w.load_driver(m, name);
                    if m.cpu.icount == 0 {
                        let all: Vec<u32> =
                            w.tasks.values().filter(|t| t.pid != SYSTEM && !t.ended).map(|t| t.tid).collect();
                        let held: Vec<u64> = all.into_iter().filter(|t| w.hold_back(m, *t)).map(|t| t as u64).collect();
                        if !held.is_empty() {
                            w.add_job(m, kernel_step!(may_begin), "", &held)
                        }
                    }
                }
                Do::Unload(n) => {
                    if !w.ke().drivers.iter().any(|d| d.name.eq_ignore_ascii_case(n) && matches!(d.phase, Phase::Runs))
                    {
                        return Err(format!("driver {n} is not loaded. Loaded drivers: {}", w.driver_names()));
                    }
                    w.unload_driver(m, n)
                }
                Do::Plug(n) => {
                    if !w.ke().drivers.iter().any(|d| d.name.eq_ignore_ascii_case(n) && matches!(d.phase, Phase::Runs))
                    {
                        return Err(format!("driver {n} is not loaded. Loaded drivers: {}", w.driver_names()));
                    }
                    w.plug(m, n)
                }
                Do::Start(n) | Do::End(n) => {
                    w.k().misc.by_hand = true;
                    let r = if matches!(x, Do::Start(_)) { w.start_program(m, n) } else { w.end_program(m, n) };
                    w.k().misc.by_hand = false;
                    return r;
                }
                Do::Listen(n) => w.listen(m, n),
                x => {
                    w.client(m);
                    w.k().client.wants.push_back(x.clone());
                    m.yield_now()
                }
            }
            Ok(())
        })
    }
}

pub fn idle(m: &mut Machine) -> Option<String> {
    let crate::machine::Os::Windows(w) = &m.sys.os else { return None };
    let k = w.ke.as_ref()?;
    let own = k.drivers.iter().filter(|d| !d.library);
    let quiet = |p: &Proc| p.pid == SYSTEM || p.exit.is_some() || p.is_bare() || k.light.contains(&p.pid);
    if own.clone().count() == 0 || !w.procs.values().all(quiet) {
        return None;
    }
    let all: Vec<String> = own
        .map(|d| {
            let how = match d.phase {
                Phase::Starts => "is still starting".to_string(),
                Phase::Runs => "is loaded".into(),
                Phase::Failed(s) => format!("did not start ({})", crate::windows::show::status(s as u64)),
                Phase::Gone => "is unloaded".into(),
            };
            format!("{} {how}", d.name)
        })
        .collect();
    let mut t = format!("{IDLE}: {}", all.join(", "));
    let busy = |x: &&crate::machine::Thread| {
        !x.dead
            && x.pid == SYSTEM
            && x.id != k.worker
            && x.wait.as_ref().is_some_and(|w| !state::is_idle(&w.on))
            && k.sides.get(&x.id).is_some_and(|s| !s.idle && s.later.is_some())
    };
    let waits: Vec<String> = m
        .sys
        .threads
        .iter()
        .filter(busy)
        .take(6)
        .map(|x| format!("thread {} waits for {}", x.id, x.wait.as_ref().map_or("", |w| &w.on)))
        .collect();
    if !waits.is_empty() {
        t += &format!(". {}", waits.join(", "))
    }
    Some(t)
}

pub fn only_timers(m: &mut Machine) -> Option<String> {
    const PATIENCE: u64 = 10_000_000_000;
    let now = m.now();
    let crate::machine::Os::Windows(w) = &m.sys.os else { return None };
    let k = w.ke.as_ref()?;
    let (since, told) = k.busy;
    let patience = if k.drivers.iter().any(|d| matches!(d.phase, Phase::Starts)) { 12 * PATIENCE } else { PATIENCE };
    if k.client.now.is_some() || !k.jobs.is_empty() || now.saturating_sub(since) < patience << told.min(20) {
        return None;
    }
    let text = idle(m)?;
    if let crate::machine::Os::Windows(w) = &mut m.sys.os {
        Arc::make_mut(w).k().busy = (now, told + 1)
    }
    Some(format!(
        "{text}. Only timers and sleeping threads have been running for {} s",
        now.saturating_sub(since) / 1_000_000_000
    ))
}

fn more_wants(w: &mut Windows, _: &mut Machine, _: &[u64]) -> Ans {
    Ok(!w.ke().client.wants.is_empty() as u64)
}

fn next_want(w: &mut Windows, m: &mut Machine, _: &[u64]) -> Ans {
    w.k().busy = (m.now(), 0);
    let c = &mut w.k().client;
    let Some(x) = c.wants.pop_front() else {
        return Err(w.sleep_until_ready(
            m,
            None,
            kernel_step!(more_wants),
            kernel_step!(next_want),
            &[],
            "the next external request".into(),
        ));
    };
    (c.now, c.step) = (Some(x), 0);
    w.client_step(m)
}

fn never(_: &mut Windows, _: &mut Machine, _: &[u64]) -> Ans {
    Ok(0)
}

impl Windows {
    pub fn driver_names(&self) -> String {
        let v: Vec<_> =
            self.ke().drivers.iter().filter(|d| matches!(d.phase, Phase::Runs)).map(|d| d.name.to_string()).collect();
        if v.is_empty() {
            "none".into()
        } else {
            v.join(", ")
        }
    }

    fn light_process(
        &mut self,
        m: &mut Machine,
        name: &str,
        mut mem: Mem,
        on: &str,
        ready: Act,
        then: Act,
    ) -> (u32, u32) {
        let (pid, parent) = (self.new_id(), self.around.number(EXPLORER));
        mem.max_pages = m.cpu.mem.max_pages;
        m.add_memory(pid, mem);
        let token = self.add_token(token::Token::user(&m.sys.world.me, 0x3_e7a1).raised());
        let obj = self.new_obj(Ob::Process(pid));
        self.hold(obj);
        self.hold(token);
        let path =
            if name.contains('\\') { name.to_string() } else { format!(r"{}\Desktop\{name}", m.sys.world.me.home()) };
        let nt = format!("{}{}", crate::windows::root::VOLUME, path.split_once(':').map_or(&path[..], |p| p.1));
        let p = Proc {
            name: path.rsplit('\\').next().unwrap_or("").into(),
            path: nt.as_str().into(),
            command: format!("\"{path}\"").into(),
            ..Proc::empty(pid, parent, obj, token, m.unix())
        };
        self.procs.insert(pid, p);
        self.k().light.insert(pid);
        self.tell_drivers(m, Fact::Process { pid, parent, begins: true });
        let tid = self.new_id();
        let obj = self.new_obj(Ob::Thread(tid));
        self.hold(obj);
        self.tasks.insert(tid, Task { start: CODE, started: m.unix(), ..Task::empty(tid, pid, obj) });
        let mut r = Regs { pc: CODE, seg: [0x2b, 0x33, 0x2b, 0x2b, 0x53, 0x2b], ..Default::default() };
        r.set_eflags(0x200);
        r.r[RSP as usize] = STACK;
        m.add_thread(tid, pid, r);
        let t = m.sys.threads.last_mut().unwrap();
        t.space = pid;
        t.wait = Some(Wait { until: None, on: on.into(), what: Arc::new([]) });
        let l = Later { ready: Work(ready), then: Work(then), data: [].into(), asked: None };
        self.k().sides.insert(tid, Side { later: Some(Arc::new(l)), ..Default::default() });
        self.tell_drivers(m, Fact::Thread { pid, tid, begins: true });
        (pid, tid)
    }

    fn client(&mut self, m: &mut Machine) {
        let pid = self.ke().client.pid;
        if pid != 0 && self.procs.get(&pid).is_some_and(|p| p.exit.is_none()) {
            return;
        }
        let mut mem = Mem::new();
        mem.map(CODE & !4095, 0x1000, R | X, Back::Zero, 0, 0, CODE & !4095);
        mem.map(DATA, ROOM, R | W, Back::Zero, 0, 0, DATA);
        let was = std::mem::replace(&mut self.k().misc.by_hand, true);
        let (pid, tid) = self.light_process(
            m,
            "app.exe",
            mem,
            "the next external request",
            kernel_step!(more_wants),
            kernel_step!(next_want),
        );
        self.k().misc.by_hand = was;
        let mut code = vec![0x0f, 0x05, 0x48, 0xa3];
        code.extend(RESULT.to_le_bytes());
        code.push(0xb8);
        code.extend(NEXT.to_le_bytes());
        code.extend([0x0f, 0x05, 0xeb]);
        code.push((-(code.len() as i32 + 1)) as u8);
        let page = self.shared_page;
        self.inside(m, pid, |_, m| {
            m.cpu.poke(CODE, &code);
            crate::windows::mm::system_page(m, crate::windows::load::SHARED, page)
        });
        self.k().client = Client { pid, tid, ..Default::default() };
    }

    fn client_call(&mut self, m: &mut Machine, name: &str, args: &[u64]) -> Ans {
        let Some((nr, _)) = self.numbers.by(name) else {
            return unknown(format!("this Windows version has no {name}"));
        };
        for (i, a) in args.iter().enumerate().skip(4) {
            m.cpu.poke(STACK + 8 + i as u64 * 8, &a.to_le_bytes());
        }
        let r = &mut m.cpu.regs;
        let a = |i: usize| args.get(i).copied().unwrap_or(0);
        (r.r[10], r.r[RDX as usize], r.r[8], r.r[9]) = (a(0), a(1), a(2), a(3));
        r.r[RAX as usize] = nr as u64;
        r.r[RSP as usize] = STACK;
        r.pc = CODE;
        Err(Out::Set)
    }

    fn set_from_outside(
        &mut self,
        m: &mut Machine,
        key: &str,
        name: &str,
        kind: u32,
        data: Option<&[u8]>,
    ) -> Result<(), String> {
        let path = registry_path(key, &m.sys.world.me);
        if !path.to_lowercase().starts_with(r"\registry\") {
            return Err(format!("{key} is not a registry key. Keys begin with HKLM\\, HKCU\\ or HKU\\"));
        }
        match data {
            Some(b) => {
                let k = self.reg.make(&path);
                self.write_value(m, k, name, kind, b.to_vec())
            }
            None => {
                let there = self.reg.find(&path).is_some_and(|k| self.drop_value(m, k, name));
                if !there {
                    return Err(format!("there is no registry value {key}\\{name}"));
                }
            }
        }
        if name.eq_ignore_ascii_case("SystemStartOptions") {
            self.read_boot_options()
        }
        Ok(())
    }

    fn client_name(&mut self, m: &mut Machine, name: &str) {
        let t = to_wide(name);
        let t = &t[..t.len().min(0x8000)];
        m.cpu.poke(LETTERS, t);
        m.cpu.poke(NAME, &Bytes::new().u16(t.len() as u16).u16(t.len() as u16).u32(0).u64(LETTERS).0);
        m.cpu.poke(ATTR, &Bytes::new().u32(0x30).u32(0).u64(0).u64(NAME).u32(0x40).u32(0).u64(0).u64(0).0);
    }

    fn open_device_as(&mut self, m: &mut Machine, name: &str) -> Ans {
        let full = match name.strip_prefix(r"\\.\").or(name.strip_prefix(r"\\?\")) {
            Some(n) => format!(r"\??\{n}"),
            None if name.starts_with('\\') => name.to_string(),
            None => format!(r"\??\{name}"),
        };
        self.client_name(m, &full);
        self.client_call(m, "NtCreateFile", &[HANDLE, 0xc010_0080, ATTR, IOSB, 0, 0, 3, 1, 0x20, 0, 0])
    }

    fn client_step(&mut self, m: &mut Machine) -> Ans {
        let c = &mut self.k().client;
        let Some(x) = c.now.clone() else { return next_want(self, m, &[]) };
        let step = c.step;
        c.step += 1;
        let status = peek_n(m, RESULT, 4) as u32;
        let failed = status >> 30 == 3;
        match &x {
            Do::Control(name, ..) | Do::Read(name, _) | Do::Write(name, _) => {
                let h = match (step, c.open.get(name).copied()) {
                    (0, None) => return self.open_device_as(m, name),
                    (MADE.., _) => {
                        let info = peek_n(m, IOSB + 8, 8);
                        let mut b =
                            vec![
                                0;
                                if failed || matches!(x, Do::Write(..)) { 0 } else { info.min(MOST as u64) as usize }
                            ];
                        m.cpu.peek(OUT, &mut b);
                        let text = if failed { String::new() } else { format!("{info} bytes{}", hex_text(&b)) };
                        self.k().client.reply = b.into();
                        return self.client_done(m, &x, status, text);
                    }
                    (_, Some(h)) => h,
                    (_, None) if failed => {
                        return self.client_done(m, &x, status, "the device could not be opened".into())
                    }
                    (_, None) => {
                        let h = peek_n(m, HANDLE, 8);
                        c.open.insert(name.clone(), h);
                        h
                    }
                };
                self.k().client.step = MADE;
                m.cpu.poke(IOSB, &[0; 16]);
                match &x {
                    Do::Control(_, code, data, room) => {
                        m.cpu.poke(IN, data);
                        let input = if data.is_empty() { 0 } else { IN };
                        let out = if *room == 0 { 0 } else { OUT };
                        self.client_call(
                            m,
                            "NtDeviceIoControlFile",
                            &[h, 0, 0, 0, IOSB, *code as u64, input, data.len() as u64, out, *room as u64],
                        )
                    }
                    Do::Read(_, n) => self.client_call(m, "NtReadFile", &[h, 0, 0, 0, IOSB, OUT, *n as u64, 0, 0]),
                    Do::Write(_, b) => {
                        m.cpu.poke(IN, b);
                        self.client_call(m, "NtWriteFile", &[h, 0, 0, 0, IOSB, IN, b.len() as u64, 0, 0])
                    }
                    _ => Err(Out::Set),
                }
            }
            Do::Close(name) => match (step, c.open.remove(name)) {
                (0, Some(h)) => self.client_call(m, "NtClose", &[h]),
                (0, None) => self.client_done(m, &x, st::INVALID_HANDLE, "it is not open".into()),
                _ => self.client_done(m, &x, status, String::new()),
            },
            Do::Handle(who, access) => {
                if step > 0 {
                    let pid = self.ke().client.pid;
                    let h = peek_n(m, HANDLE, 8) as u32;
                    let got = self.procs.get(&pid).and_then(|p| p.handles.get(&h)).map(|h| h.access);
                    return self.client_done(
                        m,
                        &x,
                        status,
                        got.filter(|_| !failed)
                            .map_or(String::new(), |a| format!("handle {h:#x} with the rights {a:#x}")),
                    );
                }
                let Some(pid) = self.pid_named(who) else {
                    return self.client_done(m, &x, st::INVALID_CID, "there is no such process".into());
                };
                m.cpu.poke(ATTR, &Bytes::new().u32(0x30).to(0x30).0);
                m.cpu.poke(NUMBERS, &Bytes::new().u64(pid as u64).u64(0).0);
                m.cpu.poke(HANDLE, &[0; 8]);
                self.client_call(m, "NtOpenProcess", &[HANDLE, *access as u64, ATTR, NUMBERS])
            }
            Do::Image(path) => match step {
                0 => {
                    let full = if path.contains(':') { path.clone() } else { format!(r"C:\Windows\System32\{path}") };
                    self.client_name(m, &format!(r"\??\{full}"));
                    self.client_call(m, "NtOpenFile", &[HANDLE, 0x10_0021, ATTR, IOSB, 5, 0x60])
                }
                1 if !failed => {
                    let h = peek_n(m, HANDLE, 8);
                    self.client_call(m, "NtCreateSection", &[HANDLE, 0xf001f, 0, 0, 0x10, 0x100_0000, h])
                }
                2 if !failed => {
                    let h = peek_n(m, HANDLE, 8);
                    m.cpu.poke(NUMBERS, &[0; 24]);
                    self.client_call(
                        m,
                        "NtMapViewOfSection",
                        &[h, u64::MAX, NUMBERS, 0, 0, 0, NUMBERS + 16, 1, 0, 0x80],
                    )
                }
                _ => {
                    let at = peek_n(m, NUMBERS, 8);
                    self.client_done(m, &x, status, if failed { String::new() } else { format!("at {at:#x}") })
                }
            },
            Do::Registry(key, name, kind, data) => {
                let full = registry_path(key, &m.sys.world.me);
                // the ends of the keys above it that can be missing
                let ends: Vec<usize> = full.match_indices('\\').map(|x| x.0).skip(3).chain([full.len()]).collect();
                let missing = matches!(status, 0xc000_0034 | 0xc000_003a);
                let next = match step as usize {
                    0 => Some(full.len()),
                    1 if missing && data.is_some() => Some(ends[0]),
                    n if n > 1 && step < MADE => ends.get(n - 1).copied(),
                    _ => None,
                };
                if let Some(end) = next {
                    self.client_name(m, &full[..end]);
                    return self.client_call(m, "NtCreateKey", &[HANDLE, 0xf003f, ATTR, 0, 0, 0, NUMBERS]);
                }
                if step < MADE && !failed {
                    self.k().client.step = MADE;
                    let h = peek_n(m, HANDLE, 8);
                    self.client_name(m, name);
                    return match data {
                        Some(b) => {
                            m.cpu.poke(IN, b);
                            self.client_call(m, "NtSetValueKey", &[h, NAME, 0, *kind as u64, IN, b.len() as u64])
                        }
                        None => self.client_call(m, "NtDeleteValueKey", &[h, NAME]),
                    };
                }
                let new = peek_n(m, NUMBERS, 4) == 1;
                let text = match (failed, data) {
                    (true, Some(_)) => "THE VALUE WAS NOT SET",
                    (true, None) => "there was no such value",
                    _ if new => "in a new key",
                    _ => "",
                };
                if !failed && name.eq_ignore_ascii_case("SystemStartOptions") {
                    self.read_boot_options()
                }
                self.client_done(m, &x, status, text.into())
            }
            Do::Pass(ns) if step == 0 => {
                let until = m.now().saturating_add(*ns);
                Err(self.sleep_until_ready(
                    m,
                    Some(until),
                    kernel_step!(never),
                    kernel_step!(|w, m, _| w.client_step(m)),
                    &[],
                    "the requested time to pass".into(),
                ))
            }
            _ => self.client_done(m, &x, 0, String::new()),
        }
    }

    fn client_done(&mut self, m: &mut Machine, x: &Do, status: u32, text: String) -> Ans {
        let (name, args) = want_text(x);
        let s = crate::windows::show::status(status as u64);
        let text = match (matches!(x, Do::Pass(_)), text.is_empty()) {
            (true, _) => String::new(),
            (_, true) => s.to_string(),
            _ => format!("{s}, {text}"),
        };
        m.event(What::Call {
            name: name.into(),
            raw: [0; 6],
            args: args.into(),
            ret: status as u64,
            text: text.into(),
            sure: Sure::Exact,
        });
        self.k().client.now = None;
        next_want(self, m, &[])
    }

    pub fn client_calls(&mut self, m: &mut Machine, nr: u32) -> Option<Reply> {
        if self.ke.as_ref()?.client.tid != m.tid() || nr != NEXT {
            return None;
        }
        let out = self.client_step(m);
        Some(self.conclude(m, out, None))
    }

    pub fn pid_named(&self, who: &str) -> Option<u32> {
        if let Ok(n) = who.parse::<u32>() {
            return self.ke().procs.contains_key(&n).then_some(n);
        }
        let real =
            self.procs.values().filter(|p| p.exit.is_none() && p.name.eq_ignore_ascii_case(who)).map(|p| p.pid).max();
        real.or_else(|| {
            self.ke()
                .procs
                .keys()
                .copied()
                .find(|p| self.around.get(*p).is_some_and(|o| o.name.eq_ignore_ascii_case(who)))
        })
    }

    fn start_program(&mut self, m: &mut Machine, line: &str) -> Result<(), String> {
        let folder = format!(r"{}\Desktop", m.sys.world.me.home());
        let beside = format!("\"{folder}\\{line}\"");
        let command = [line, &beside].into_iter().find(|l| program_of(m, l).is_some()).map(str::to_string);
        let Some(command) = command else {
            let name = line.split_whitespace().next().unwrap_or("");
            if name.is_empty() {
                return Err("a process needs a name".into());
            }
            let (pid, _) = self.light_process(m, name, Mem::new(), "nothing", kernel_step!(never), kernel_step!(never));
            m.event(What::Process { text: format!("process {pid} starts: {line}").into() });
            m.note(
                format!(
                    "there is no file {name} in the emulated machine, so the process exists without running anything"
                ),
                Sure::Partial,
            );
            return Ok(());
        };
        let parent = self.around.number(EXPLORER);
        match self.launch(m, Launch { command, folder, parent, show: 1, ..Default::default() }) {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) => Err(format!("{line} does not start: Windows error {e}")),
            Err(_) => Err(format!("{line} could not be started")),
        }
    }

    fn end_program(&mut self, m: &mut Machine, who: &str) -> Result<(), String> {
        let pid = self.pid_named(who).ok_or(format!("there is currently no process {who}"))?;
        if pid == SYSTEM {
            return Err("the System process cannot be ended".into());
        }
        if !self.procs.contains_key(&pid) {
            return Err(format!(
                "{who} ({pid}) is a simulated system process and cannot be ended. Start your own with process:NAME"
            ));
        }
        self.end_process(m, pid, 0);
        Ok(())
    }
}

fn registry_path(p: &str, me: &crate::owner::Owner) -> String {
    let (root, rest) = p.split_once('\\').unwrap_or((p, ""));
    match root.to_uppercase().as_str() {
        "HKLM" | "HKEY_LOCAL_MACHINE" => format!(r"\Registry\Machine\{rest}"),
        "HKCU" | "HKEY_CURRENT_USER" => {
            format!(r"\Registry\User\{}\{rest}", crate::windows::token::user_sid(me).text())
        }
        "HKU" | "HKEY_USERS" => format!(r"\Registry\User\{rest}"),
        _ => p.into(),
    }
}

fn hex_text(b: &[u8]) -> String {
    if b.is_empty() {
        return String::new();
    }
    let h: Vec<String> = b.iter().take(48).map(|b| format!("{b:02x}")).collect();
    let printable = b.iter().take_while(|c| (0x20..0x7f).contains(*c)).count();
    let t =
        if printable >= 4 { format!(" {:?}", String::from_utf8_lossy(&b[..printable.min(60)])) } else { String::new() };
    format!(": {}{}{t}", h.join(" "), if b.len() > 48 { " ..." } else { "" })
}

pub fn is_told(name: &str) -> bool {
    ["request", "read", "write", "close", "open process", "load library", "set value", "delete value", "time passes"]
        .contains(&name)
}

fn want_text(x: &Do) -> (&'static str, String) {
    match x {
        Do::Control(n, code, b, room) => {
            ("request", format!("{n}, {code:#x}, {} bytes in{}, room for {room}", b.len(), hex_text(b)))
        }
        Do::Read(n, len) => ("read", format!("{n}, {len} bytes")),
        Do::Write(n, b) => ("write", format!("{n}, {} bytes{}", b.len(), hex_text(b))),
        Do::Close(n) => ("close", n.clone()),
        Do::Handle(n, a) => ("open process", format!("{n}, rights {a:#x}")),
        Do::Image(p) => ("load library", p.clone()),
        Do::Registry(k, n, _, b) => (
            if b.is_some() { "set value" } else { "delete value" },
            format!(r"{k}\{n}{}", b.as_ref().map_or(String::new(), |b| hex_text(b))),
        ),
        Do::Pass(ns) => ("time passes", format!("{} ms", ns / 1_000_000)),
        Do::Load(n) => ("load", n.clone()),
        Do::Unload(n) => ("unload", n.clone()),
        Do::Plug(n) => ("plug", n.clone()),
        Do::Start(n) => ("start", n.clone()),
        Do::End(n) => ("end", n.clone()),
        Do::Listen(n) => ("listen", n.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_trace_session_has_a_name_and_no_value() {
        assert_eq!(Do::of("etw", " Acme.* ", None, None), Ok(Do::Listen("Acme.*".into())));
        for (name, number, data) in [("", None, None), ("*", Some(5), None), ("*", None, Some(&b"5"[..]))] {
            assert!(Do::of("etw", name, number, data).is_err(), "{name:?} {number:?} {data:?}")
        }
    }

    #[test]
    fn boot_options_of_the_user_count_at_any_time() {
        const KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control";
        let (mut w, mut m) = crate::kernel::mm::tests::machine();
        w.reg = crate::windows::reg::Hive::empty();
        w.read_boot_options();
        for (value, on) in [(Some(wide0(" TESTSIGNING")), true), (None, false)] {
            w.set_from_outside(&mut m, KEY, "SystemStartOptions", 1, value.as_deref()).unwrap();
            assert_eq!(w.test_mode(), on)
        }
    }
}
