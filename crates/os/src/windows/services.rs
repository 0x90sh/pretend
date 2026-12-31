//! The services of the machine, as defined by the registry. Those that come with Windows
//! (`services.txt`) are only simulated; the program of any other service runs in the guest and talks
//! to [`HOST`].

use super::reg::{Hive, DWORD, EXPAND, MULTI, SZ};
use super::rpc::{Held, In, Ndr, No, Service};
use super::secure::{Map, Sd};
use super::token::Token;
use super::*;
use crate::kernel::load::Wanted;
use pretend_keep::Keep;

pub const HOST: Service =
    Service { id: "a2c45f7c-7d32-46ad-96f5-adafb486be74", name: "service control requests", port: "ntsvcs", call };

const LINES: &str = include_str!("services.txt");
const RIGHTS: &str = include_str!("service_rights.txt");
pub const ROOT: &str = r"\Registry\Machine\SYSTEM\ControlSet001\Services";
pub const MANAGER: Map = [0x2_0014, 0x2_0022, 0x2_0009, 0xf_003f];
pub const ONE: Map = [0x2_008d, 0x2_0002, 0x2_0170, 0xf_01ff];
const MANAGER_LIST: &str =
    "O:SYG:SYD:(A;;CC;;;AU)(A;;CCLCRPRC;;;IU)(A;;CCLCRPRC;;;SU)(A;;CCLCRPWPRC;;;SY)(A;;0xf003f;;;BA)(A;;CC;;;AC)";
const USUAL_LIST: &str =
    "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

pub mod win32 {
    pub const NOT_FOUND: u32 = 2;
    pub const PATH_NOT_FOUND: u32 = 3;
    pub const ACCESS_DENIED: u32 = 5;
    pub const INVALID_HANDLE: u32 = 6;
    pub const INVALID_DATA: u32 = 13;
    pub const INVALID_PARAMETER: u32 = 87;
    pub const INSUFFICIENT_BUFFER: u32 = 122;
    pub const INVALID_NAME: u32 = 123;
    pub const INVALID_LEVEL: u32 = 124;
    pub const MORE_DATA: u32 = 234;
    pub const NOT_SIGNED: u32 = 577;
    pub const DEPENDENTS_RUN: u32 = 1051;
    pub const INVALID_CONTROL: u32 = 1052;
    pub const TIMEOUT: u32 = 1053;
    pub const ALREADY_RUNS: u32 = 1056;
    pub const NO_ACCOUNT: u32 = 1057;
    pub const DISABLED: u32 = 1058;
    pub const NO_SERVICE: u32 = 1060;
    pub const CANNOT_ACCEPT: u32 = 1061;
    pub const NOT_ACTIVE: u32 = 1062;
    pub const NO_CONTROLLER: u32 = 1063;
    pub const NO_DATABASE: u32 = 1065;
    pub const PROCESS_ABORTED: u32 = 1067;
    pub const NEED_FAILED: u32 = 1068;
    pub const DELETED: u32 = 1072;
    pub const EXISTS: u32 = 1073;
    pub const NEVER_STARTED: u32 = 1077;
    pub const TITLE_EXISTS: u32 = 1078;
    pub const NO_MATCH: u32 = 1168;
}
use win32::*;

pub const STOPPED: u32 = 1;
pub const STARTS: u32 = 2;
pub const STOPS: u32 = 3;
pub const RUNS: u32 = 4;
pub const PAUSED: u32 = 7;

#[derive(Clone, Copy, PartialEq, Debug, Keep)]
pub struct Live {
    pub state: u32,
    pub takes: u32,
    pub exit: u32,
    pub own_exit: u32,
    pub step: u32,
    pub wait: u32,
    pub pid: u32,
}

const REST: Live = Live { state: STOPPED, takes: 0, exit: 0, own_exit: 0, step: 0, wait: 0, pid: 0 };

#[derive(Clone, Keep)]
struct Order {
    id: u64,
    service: String,
    control: u32,
    args: Vec<String>,
    news: Option<(u32, Vec<u8>)>,
    by: Option<[u8; 20]>,
}

#[derive(Clone, Default, Keep)]
struct Host {
    command: String,
    services: Vec<String>,
    waits: Option<[u8; 20]>,
    orders: VecDeque<Order>,
    told: Option<Order>,
}

#[derive(Clone, Default, Keep)]
pub struct State {
    live: BTreeMap<String, Live>,
    hosts: BTreeMap<u32, Host>,
    count: u64,
}

impl State {
    pub fn hosts(&self) -> impl Iterator<Item = &u32> {
        self.hosts.keys()
    }
}

pub struct Info {
    pub name: String,
    pub title: String,
    pub kind: u32,
    pub alone: bool,
    pub start: u32,
    pub error: u32,
    pub path: String,
    pub group: String,
    pub account: String,
    pub needs: Vec<String>,
    pub tag: u32,
    pub now: Live,
    /// It comes with Windows and is only simulated.
    pub listed: bool,
}

impl Info {
    pub fn runs(&self) -> bool {
        self.now.state != STOPPED
    }

    pub fn driver(&self) -> bool {
        self.kind & 0xf != 0
    }

    pub fn status(&self) -> Vec<u8> {
        let l = &self.now;
        let pid = if self.driver() { 0 } else { l.pid };
        Bytes::new()
            .u32(self.kind | if self.alone { 0x10 } else { 0 })
            .u32(l.state)
            .u32(l.takes)
            .u32(l.exit)
            .u32(l.own_exit)
            .u32(l.step)
            .u32(l.wait)
            .u32(pid)
            .u32(0)
            .0
    }
}

pub fn spelled(p: &str) -> String {
    let mut p = p.to_string();
    let folders = [
        ("%systemroot%", r"C:\WINDOWS"),
        ("%windir%", r"C:\WINDOWS"),
        ("%systemdrive%", "C:"),
        ("%programdata%", r"C:\ProgramData"),
        ("%programfiles%", r"C:\Program Files"),
    ];
    for (name, to) in folders {
        if let Some(at) = p.to_ascii_lowercase().find(name) {
            p.replace_range(at..at + name.len(), to)
        }
    }
    p
}

fn line(name: &str) -> Option<Vec<&'static str>> {
    LINES
        .lines()
        .find(|l| {
            l.get(..name.len() + 1).is_some_and(|x| x[..name.len()].eq_ignore_ascii_case(name) && x.ends_with('|'))
        })
        .map(|l| l.split('|').collect())
}

pub fn title(name: &str) -> &str {
    line(name).map_or(name, |l| if l[1].is_empty() { l[0] } else { l[1] })
}

pub fn fill(h: &mut Hive) {
    let sys = r"%SystemRoot%\system32\";
    let base = h.make(ROOT);
    for l in LINES.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = l.split('|').collect();
        let get = |i: usize| f.get(i).copied().unwrap_or("");
        let k = h.add(base, f[0], root::INSTALLED);
        let long = |t: &str, at: &str| t.strip_prefix('*').map_or(t.to_string(), |t| format!("{at}{t}"));
        let title = |t: &str| if t == "=" { f[1].to_string() } else { long(t, &format!("@{sys}")) };
        for (name, v) in [("Type", get(2)), ("Start", get(3).trim_end_matches('+')), ("ErrorControl", get(4))] {
            h.set(k, name, DWORD, v.parse::<u32>().unwrap().to_le_bytes().to_vec())
        }
        let program = match get(7).strip_prefix('^') {
            Some(rest) => format!(r"%SystemRoot%\System32\svchost.exe{rest}"),
            None => long(get(7), &format!("{sys}svchost.exe")),
        };
        for (name, kind, v) in [
            ("ObjectName", SZ, get(5).to_string()),
            ("Group", SZ, get(6).into()),
            ("ImagePath", EXPAND, program),
            ("DisplayName", SZ, title(get(10))),
            ("Description", SZ, title(get(11))),
        ] {
            if !v.is_empty() {
                h.set(k, name, kind, wide0(&v))
            }
        }
        if get(12).ends_with('+') {
            h.set(k, "SvcHostSplitDisable", DWORD, 1u32.to_le_bytes().to_vec())
        }
        if !get(8).is_empty() {
            let p = h.add(k, "Parameters", root::INSTALLED);
            h.set(p, "ServiceDll", EXPAND, wide0(&long(get(8), sys)))
        }
        if !get(9).is_empty() {
            h.set(k, "DependOnService", MULTI, wide0(&get(9).replace(' ', "\0")).into_iter().chain([0, 0]).collect())
        }
        filters::keys(h, k, f[0])
    }
}

pub fn shared_pid(around: &info::Around, name: &str, path: &str) -> u32 {
    let file = path.split(".exe").next().unwrap_or("").rsplit('\\').next().unwrap_or("").to_lowercase() + ".exe";
    let named: Vec<u32> =
        around.list().iter().filter(|o| o.system && o.name.eq_ignore_ascii_case(&file)).map(|o| o.pid).collect();
    let first = named.first().copied().unwrap_or(around.number(1008));
    let group = path.split(" -k ").nth(1).unwrap_or("").split(' ').next().unwrap_or("").to_lowercase();
    match group.as_str() {
        _ if named.len() < 3 => first,
        "dcomlaunch" => first,
        "rpcss" => named[1],
        _ => {
            named[2 + name.bytes().fold(0usize, |h, c| (h * 31 + c.to_ascii_lowercase() as usize) % 9973)
                % (named.len() - 2)]
        }
    }
}

fn words_of(by: Option<[u8; 20]>) -> [u64; 3] {
    let mut b = [0; 24];
    if let Some(x) = by {
        b[..20].copy_from_slice(&x);
        b[20] = 1
    }
    std::array::from_fn(|i| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap()))
}

fn driver_error(s: u32) -> u32 {
    match s {
        st::SUCCESS => 0,
        st::OBJECT_NAME_NOT_FOUND | st::OBJECT_PATH_NOT_FOUND => NOT_FOUND,
        st::INVALID_IMAGE_HASH => NOT_SIGNED,
        st::ACCESS_DENIED => ACCESS_DENIED,
        st::INVALID_PARAMETER => INVALID_PARAMETER,
        st::INVALID_IMAGE_FORMAT => 193,
        st::INSUFFICIENT_RESOURCES => 1450,
        st::NOT_IMPLEMENTED | st::INVALID_DEVICE_REQUEST => 1,
        st::NOT_SUPPORTED => 50,
        st::OBJECT_NAME_COLLISION => 183,
        st::UNSUCCESSFUL => 31,
        // ERROR_MR_MID_NOT_FOUND
        _ => 317,
    }
}

fn driver_told(w: &mut Windows, m: &mut Machine, a: &[u64]) -> crate::kernel::Ans {
    let name = w.kept_text(a[0]).to_string();
    let stop = a.len() > 4;
    let runs = w.driver_runs(&name);
    let leaves = stop && w.driver_leaves(&name);
    let error = match (stop, runs) {
        (false, true) | (true, false) => 0,
        (true, true) if leaves => 0,
        (true, true) => INVALID_CONTROL,
        (false, false) => driver_error(w.driver_failed(&name)),
    };
    w.set_live(
        m,
        &name,
        if leaves {
            Live { state: STOPS, ..REST }
        } else if runs {
            Live { state: RUNS, takes: 1, ..REST }
        } else {
            Live { exit: error, ..REST }
        },
    );
    let b: Vec<u8> = a[1..4].iter().flat_map(|x| x.to_le_bytes()).collect();
    if b[20] == 1 {
        let by: [u8; 20] = b[..20].try_into().unwrap();
        let words = if stop { w.control_words(&name, error) } else { Ndr::new().u32(error).b };
        let now = m.now();
        w.rpc.later(by, now, words)
    }
    w.job_done(m)
}

pub fn info(w: &Windows, name: &str) -> Option<Info> {
    if name.is_empty() || name.contains('\\') {
        return None;
    }
    let k = w.reg.find(&format!("{ROOT}\\{name}"))?;
    let number = |n: &str| w.reg.value(k, n).and_then(|v| Some(u32::from_le_bytes(v.data.get(..4)?.try_into().ok()?)));
    let words = |n: &str| w.reg.value(k, n).map(|v| from_wide(&v.data).trim_end_matches('\0').to_string());
    let kind = number("Type")?;
    let name = w.reg.path(k).rsplit('\\').next().unwrap().to_string();
    let start = number("Start").unwrap_or(3);
    let path = words("ImagePath").map_or(String::new(), |p| spelled(&p));
    let known = line(&name).filter(|l| l[2].parse() == Ok(kind));
    let title = words("DisplayName").filter(|t| !t.is_empty());
    let title = match (title, &known) {
        (Some(t), _) if !t.starts_with('@') => t,
        (_, Some(l)) if !l[1].is_empty() => l[1].into(),
        (t, _) => t.unwrap_or(name.clone()),
    };
    let soon = known.as_ref().is_some_and(|l| l[3].ends_with('+'));
    let now = match (w.services.live.get(&name.to_lowercase()), &known) {
        (Some(l), _) => *l,
        (None, Some(l)) if start <= 2 || soon => {
            let takes = l.get(12).and_then(|t| u32::from_str_radix(t.trim_end_matches('+'), 16).ok()).unwrap_or(1);
            Live {
                state: RUNS,
                takes,
                pid: if kind & 0xf != 0 { 0 } else { shared_pid(&w.around, &name, &path) },
                ..REST
            }
        }
        _ => Live { exit: NEVER_STARTED, ..REST },
    };
    let now = match kind & 3 != 0 && known.is_none() && now.state != STARTS {
        true if now.state == STOPS => {
            if w.driver_runs(&name) {
                now
            } else {
                REST
            }
        }
        true if w.driver_runs(&name) => Live { state: RUNS, takes: 1, ..REST },
        true if now.state == RUNS => REST,
        _ => now,
    };
    let alone = now.state != STOPPED
        && kind == 0x20
        && known.is_some()
        && path.to_lowercase().contains("svchost")
        && number("SvcHostSplitDisable") != Some(1);
    Some(Info {
        title,
        kind,
        alone,
        start,
        error: number("ErrorControl").unwrap_or(1),
        path,
        group: words("Group").unwrap_or_default(),
        account: words("ObjectName").unwrap_or_default(),
        needs: words("DependOnService")
            .map_or(vec![], |t| t.split('\0').filter(|x| !x.is_empty()).map(|x| x.into()).collect()),
        tag: number("Tag").unwrap_or(0),
        name,
        now,
        listed: known.is_some(),
    })
}

pub fn all(w: &Windows) -> Vec<Info> {
    let Some(k) = w.reg.find(ROOT) else { return vec![] };
    let names: Vec<String> =
        w.reg.keys.get(k).unwrap().subs.values().map(|k| w.reg.keys.get(*k).unwrap().name.to_string()).collect();
    names.iter().filter_map(|n| info(w, n)).collect()
}

pub fn manager_sd(m: &Machine) -> Sd {
    secure::of_text(&m.sys.world.me, MANAGER_LIST)
}

pub fn sd(w: &Windows, m: &Machine, name: &str) -> Sd {
    let set =
        w.reg.find(&format!("{ROOT}\\{name}\\Security")).and_then(|k| Sd::read(&w.reg.value(k, "Security")?.data));
    set.unwrap_or_else(|| {
        let has = |l: &&str| l.split_once('|').is_some_and(|x| x.1.split(' ').any(|n| n.eq_ignore_ascii_case(name)));
        let list = RIGHTS
            .lines()
            .filter(|l| !l.starts_with('#'))
            .find(has)
            .map_or(USUAL_LIST, |l| l.split_once('|').unwrap().0);
        secure::of_text(&m.sys.world.me, &format!("O:SYG:SY{list}"))
    })
}

pub fn number_of(name: &str) -> u64 {
    let n =
        name.to_lowercase().bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100_0000_01b3));
    0x1c5_7a40_0000 + (n & 0xf_fff0)
}

impl Windows {
    fn live(&mut self, name: &str) -> &mut Live {
        let now = info(self, name).map_or(REST, |i| i.now);
        Arc::make_mut(&mut self.services).live.entry(name.to_lowercase()).or_insert(now)
    }

    pub fn service_news(name: &str, level: u32) -> u64 {
        let n = 0x10_0000
            + name.bytes().fold(0u64, |h, c| (h * 31 + c.to_ascii_lowercase() as u64) % 0x3_ffff) * 4
            + level as u64;
        (1 | 3 << 4 | n << 11) ^ states::KEY
    }

    fn set_live(&mut self, m: &mut Machine, name: &str, new: Live) {
        let old = std::mem::replace(self.live(name), new);
        if old.state != new.state {
            let word = match new.state {
                STOPPED => "stopped",
                RUNS => "runs",
                PAUSED => "paused",
                _ => return,
            };
            m.event(What::Process { text: format!("service {name} {word}").into() });
            let key = Windows::service_news(name, 3);
            if self.wnf.contains_key(&key) {
                self.publish(m, key, (1u32 << (new.state - 1)).to_le_bytes().to_vec())
            }
        }
    }

    pub fn make_service(&mut self, _: &mut Machine, name: &str, command: &str) {
        let k = self.reg.make(&format!("{ROOT}\\{name}"));
        for (n, v) in [("Type", 0x10u32), ("Start", 3), ("ErrorControl", 1)] {
            if self.reg.value(k, n).is_none() {
                self.reg.set(k, n, DWORD, v.to_le_bytes().to_vec())
            }
        }
        for (n, kind, v) in [("ImagePath", EXPAND, command), ("ObjectName", SZ, "LocalSystem")] {
            if self.reg.value(k, n).is_none() {
                self.reg.set(k, n, kind, wide0(v))
            }
        }
    }

    /// Starts a service. `Ok(false)` means that the answer follows once its program has taken the
    /// order.
    pub fn start_service(
        &mut self,
        m: &mut Machine,
        name: &str,
        args: Vec<String>,
        by: Option<[u8; 20]>,
        depth: u32,
    ) -> Result<Result<bool, u32>, Out> {
        let Some(i) = info(self, name) else { return Ok(Err(NO_SERVICE)) };
        let k = self.reg.find(&format!("{ROOT}\\{name}"));
        match () {
            _ if k.and_then(|k| self.reg.value(k, "DeleteFlag")).is_some() => return Ok(Err(DELETED)),
            _ if i.runs() => return Ok(Err(ALREADY_RUNS)),
            _ if i.start == 4 => return Ok(Err(DISABLED)),
            _ => {}
        }
        for need in &i.needs {
            let runs = match need.strip_prefix('+') {
                Some(g) => all(self).iter().any(|i| i.runs() && i.group.eq_ignore_ascii_case(g)),
                None => info(self, need).is_some_and(|i| i.runs()),
            };
            if !runs
                && (need.starts_with('+')
                    || depth > 8
                    || self.start_service(m, need, vec![], None, depth + 1)?.is_err())
            {
                return Ok(Err(NEED_FAILED));
            }
        }
        if i.listed {
            self.partial(
                m,
                "Windows services only change their state when started or stopped, their programs do not run",
            );
            let takes =
                line(name).and_then(|l| u32::from_str_radix(l.get(12)?.trim_end_matches('+'), 16).ok()).unwrap_or(1);
            let pid = if i.driver() { 0 } else { shared_pid(&self.around, &i.name, &i.path) };
            self.set_live(m, &i.name, Live { state: RUNS, takes, pid, ..REST });
            return Ok(Ok(true));
        }
        if i.driver() {
            m.event(What::Process { text: format!("tries to load the driver {} ({})", i.name, i.path).into() });
            let told = words_of(by);
            return Ok(match self.driver_wanted(m, &i.name, true, Some((kernel_step!(driver_told), &told))) {
                Wanted::Waits => {
                    self.set_live(m, &i.name, Live { state: STARTS, ..REST });
                    Ok(false)
                }
                Wanted::Refused(st::IMAGE_ALREADY_LOADED) => Err(ALREADY_RUNS),
                Wanted::Refused(s) => {
                    let e = driver_error(s);
                    self.live(name).exit = e;
                    Err(e)
                }
            });
        }
        let state = Arc::make_mut(&mut self.services);
        state.count += 1;
        let order = Order {
            id: state.count,
            service: i.name.clone(),
            control: if i.kind & 0x10 != 0 { 0x51 } else { 0x50 },
            args,
            news: None,
            by,
        };
        let there = state
            .hosts
            .iter()
            .find(|(_, h)| i.kind & 0x20 != 0 && h.command.eq_ignore_ascii_case(&i.path))
            .map(|h| *h.0);
        let pid = match there {
            Some(p) => p,
            None => {
                let Some(token) = Token::of_service(m, &i.account, &i.name) else { return Ok(Err(1069)) };
                let start = launch::Launch {
                    command: i.path.clone(),
                    folder: r"C:\WINDOWS\system32".into(),
                    parent: self.around.number(1008),
                    token: Some(token),
                    ..Default::default()
                };
                match self.launch(m, start)? {
                    Ok((pid, _)) => pid,
                    Err(e) => {
                        self.live(name).exit = e;
                        return Ok(Err(e));
                    }
                }
            }
        };
        let h = Arc::make_mut(&mut self.services)
            .hosts
            .entry(pid)
            .or_insert_with(|| Host { command: i.path.clone(), ..Default::default() });
        h.services.push(i.name.clone());
        h.orders.push_back(order);
        self.set_live(m, &i.name, Live { state: STARTS, wait: 2000, pid, ..REST });
        self.next_order(m, pid);
        if let Some(by) = by {
            let late = m.now() + 30_000_000_000;
            self.rpc.later(by, late, Ndr::new().u32(TIMEOUT).b)
        }
        Ok(Ok(false))
    }

    pub fn control_service(&mut self, m: &mut Machine, name: &str, control: u32, by: [u8; 20]) -> Option<u32> {
        let i = info(self, name)?;
        let bit = match control {
            1 => 1,
            2 | 3 => 2,
            6 => 8,
            7..=10 => 0x10,
            4 | 128..=255 => 0,
            _ => return Some(INVALID_PARAMETER),
        };
        match i.now.state {
            STOPPED => return Some(NOT_ACTIVE),
            _ if control == 4 && i.listed => return Some(0),
            STARTS | STOPS if control != 4 => return Some(CANNOT_ACCEPT),
            _ if bit != 0 && i.now.takes & bit == 0 => return Some(INVALID_CONTROL),
            _ => {}
        }
        if control == 1 && all(self).iter().any(|x| x.runs() && x.needs.iter().any(|n| n.eq_ignore_ascii_case(name))) {
            return Some(DEPENDENTS_RUN);
        }
        if i.listed {
            let state = match control {
                1 => STOPPED,
                2 => PAUSED,
                3 => RUNS,
                _ => return Some(0),
            };
            self.partial(
                m,
                "Windows services only change their state when started or stopped, their programs do not run",
            );
            let new = if state == STOPPED { REST } else { Live { state, ..i.now } };
            self.set_live(m, &i.name, new);
            return Some(0);
        }
        if i.driver() {
            if control != 1 {
                return Some(if control == 4 { 0 } else { INVALID_CONTROL });
            }
            let told = words_of(Some(by));
            return match self.driver_wanted(
                m,
                &i.name,
                false,
                Some((kernel_step!(driver_told), &[&told[..], &[1]].concat())),
            ) {
                Wanted::Waits => {
                    self.set_live(m, &i.name, Live { state: STOPS, ..REST });
                    None
                }
                Wanted::Refused(s) => Some(driver_error(s)),
            };
        }
        let s = Arc::make_mut(&mut self.services);
        s.count += 1;
        let order = Order { id: s.count, service: i.name.clone(), control, args: vec![], news: None, by: Some(by) };
        s.hosts.get_mut(&i.now.pid)?.orders.push_back(order);
        self.next_order(m, i.now.pid);
        let late = m.now() + 30_000_000_000;
        let words = self.control_words(name, TIMEOUT);
        self.rpc.later(by, late, words);
        None
    }

    pub fn news_for(
        &mut self,
        m: &mut Machine,
        number: u64,
        control: u32,
        news: (u32, Vec<u8>),
        by: [u8; 20],
    ) -> Option<u32> {
        let Some(i) = all(self).into_iter().find(|i| i.runs() && number_of(&i.name) == number) else {
            return Some(INVALID_HANDLE);
        };
        match i.now.state {
            STARTS | STOPS => return Some(CANNOT_ACCEPT),
            // SERVICE_CONTROL_POWEREVENT and SERVICE_ACCEPT_POWEREVENT
            _ if control == 13 && i.now.takes & 0x40 == 0 => return Some(INVALID_CONTROL),
            _ if i.listed => return Some(0),
            _ if i.driver() => return Some(INVALID_CONTROL),
            _ => {}
        }
        let s = Arc::make_mut(&mut self.services);
        s.count += 1;
        let order =
            Order { id: s.count, service: i.name.clone(), control, args: vec![], news: Some(news), by: Some(by) };
        s.hosts.get_mut(&i.now.pid)?.orders.push_back(order);
        self.next_order(m, i.now.pid);
        let late = m.now() + 30_000_000_000;
        self.rpc.later(by, late, Ndr::new().u32(0).u32(TIMEOUT).b);
        None
    }

    fn control_words(&self, name: &str, error: u32) -> Vec<u8> {
        let status = info(self, name).map_or(vec![0; 28], |i| i.status());
        Ndr::new().raw(&status[..28]).u32(error).b
    }

    fn next_order(&mut self, m: &mut Machine, pid: u32) {
        let s = Arc::make_mut(&mut self.services);
        let Some(h) = s.hosts.get_mut(&pid) else { return };
        let Some(line) = h.waits else { return };
        let words = match h.orders.pop_front() {
            Some(o) => {
                h.waits = None;
                let b = order_words(&o);
                h.told = Some(o);
                b
            }
            None if h.services.is_empty() => {
                h.waits = None;
                Ndr::new().ptr(false).align(8).raw(&[0; 40]).ptr(false).u32(PROCESS_ABORTED).b
            }
            None => return,
        };
        let now = m.now();
        self.rpc.later(line, now, words)
    }

    fn order_done(&mut self, m: &mut Machine, pid: u32, id: u64, error: u32) {
        let s = Arc::make_mut(&mut self.services);
        let Some(o) = s.hosts.get_mut(&pid).and_then(|h| h.told.take()) else { return };
        if o.id != id {
            return;
        }
        let words = match o.control {
            0x50 | 0x51 => {
                if error != 0 {
                    self.service_over(m, pid, &o.service, error)
                }
                Ndr::new().u32(error).b
            }
            _ if o.news.is_some() => Ndr::new().u32(error).u32(0).b,
            _ => self.control_words(&o.service, error),
        };
        if let Some(by) = o.by {
            let now = m.now();
            self.rpc.later(by, now, words)
        }
    }

    fn service_over(&mut self, m: &mut Machine, pid: u32, name: &str, exit: u32) {
        if let Some(h) = Arc::make_mut(&mut self.services).hosts.get_mut(&pid) {
            h.services.retain(|s| !s.eq_ignore_ascii_case(name))
        }
        self.set_live(m, name, Live { exit, ..REST });
        self.next_order(m, pid);
        self.maybe_gone(m, name)
    }

    /// A deleted service disappears once it is stopped and its last handle is closed.
    pub fn maybe_gone(&mut self, m: &mut Machine, name: &str) {
        let Some(k) = self.reg.find(&format!("{ROOT}\\{name}")) else { return };
        let marked = self.reg.value(k, "DeleteFlag").is_some();
        let held = self.rpc.any(|h| matches!(h, Held::Service(n, _) if n.eq_ignore_ascii_case(name)));
        if marked && !held && !info(self, name).is_some_and(|i| i.runs()) {
            self.drop_key(m, k);
            Arc::make_mut(&mut self.services).live.remove(&name.to_lowercase());
            self.tell_of_service(m, scm::GONE, name)
        }
    }

    pub fn services_end(&mut self, m: &mut Machine, pid: u32) {
        if !self.services.hosts.contains_key(&pid) {
            return;
        }
        let h = Arc::make_mut(&mut self.services).hosts.remove(&pid).unwrap();
        self.rpc.forget(|h| matches!(h, Held::Orders(p) | Held::Status(_, p) if *p == pid));
        for name in h.services {
            self.set_live(m, &name, Live { exit: PROCESS_ABORTED, ..REST });
            self.maybe_gone(m, &name)
        }
        let now = m.now();
        for o in h.told.into_iter().chain(h.orders) {
            let Some(by) = o.by else { continue };
            let words = if o.control >= 0x50 && o.control < 0x80 {
                Ndr::new().u32(TIMEOUT).b
            } else {
                self.control_words(&o.service, TIMEOUT)
            };
            self.rpc.later(by, now, words)
        }
    }

    pub fn told_status(&mut self, m: &mut Machine, pid: u32, name: &str, s: [u32; 7]) -> u32 {
        let [kind, state, takes, exit, own_exit, step, wait] = s;
        if !(1..=7).contains(&state) || kind & !0x1f0 != 0 || kind & 0x30 == 0 {
            return INVALID_DATA;
        }
        if state == STOPPED {
            self.service_over(m, pid, name, exit);
            self.live(name).own_exit = own_exit
        } else {
            self.set_live(m, name, Live { state, takes, exit, own_exit, step, wait, pid })
        }
        0
    }
}

fn order_words(o: &Order) -> Vec<u8> {
    let start = matches!(o.control, 0x50 | 0x51);
    let n = Ndr::new().ptr(true).text(&o.service).align(8);
    let n = n.u32(o.control).u64(o.id).u32s(&[0, o.id as u32 + 0x20, 30_000, 0]);
    if let Some((kind, data)) = &o.news {
        let n = n.u32(2).u32(2).ptr(true).u32(*kind).u32(data.len() as u32).ptr(!data.is_empty());
        let n = if data.is_empty() { n } else { n.u32(data.len() as u32).raw(data) };
        return n.u32(0).b;
    }
    if !start || o.args.is_empty() {
        return n.u32(0).u32(0).ptr(false).u32(0).b;
    }
    let mut n = n.u32(1).u32(1).ptr(true).u32(o.args.len() as u32).u32(o.args.len() as u32);
    for _ in &o.args {
        n = n.ptr(true)
    }
    o.args.iter().fold(n, |n, a| n.text(a)).u32(0).b
}

fn call(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let o = Ndr::new();
    let pid = m.pid();
    match op {
        0 => {
            if !w.services.hosts.contains_key(&pid) {
                return Ok(o.raw(&[0; 20]).u32(NO_CONTROLLER));
            }
            Ok(o.raw(&w.rpc.add(Held::Orders(pid))).u32(0))
        }
        1 => {
            let h = a.handle()?;
            if !matches!(w.rpc.get(&h), Some(Held::Orders(p)) if *p == pid) {
                return Err(No::Unknown("with an invalid handle".into()));
            }
            a.skip_to(8)?;
            let error = a.u32()?;
            let id = a.u64()?;
            w.order_done(m, pid, id, error);
            if let Some(x) = Arc::make_mut(&mut w.services).hosts.get_mut(&pid) {
                x.waits = Some(h)
            }
            w.next_order(m, pid);
            Err(No::Later(h))
        }
        2 => {
            w.rpc.remove(&a.handle()?);
            Ok(o.raw(&[0; 20]).u32(0))
        }
        _ => Err(No::Unknown("".into())),
    }
}
