//! Methods of WMI objects: starting and ending programs, registry access, service control, file
//! operations. A method that is not implemented stops the run with a note.

use super::cim::Method;
use super::object::{Object, Value};
use super::wql::{self, Place};
use super::*;
use crate::vfs::{Id, Kind as Body, Node};
use crate::windows::launch::{env_of, Launch};
use crate::windows::reg::{BINARY, DWORD, EXPAND, MULTI, QWORD, SZ};
use crate::windows::scm::{self, Wish, SAME};
use crate::windows::services::{self, win32};
use crate::windows::token::{self, Token};

pub enum Done {
    Now(Option<Object>),
    Later([u8; 20]),
}

struct Call<'a> {
    w: &'a mut Windows,
    m: &'a mut Machine,
    class: Arc<Class>,
    object: Option<Object>,
    given: Option<Object>,
    out: Option<Object>,
}

const NOT_BUILT_IN: u32 = 0x8004_1055;
const NO_PRIVILEGE: u32 = 0x8004_1062;

pub fn run(
    w: &mut Windows,
    m: &mut Machine,
    here: &str,
    path: &str,
    method: &str,
    given: Option<Object>,
    waits: Option<Wait>,
) -> Result<Done, Why> {
    let (space, p) = Place::read(path).ok_or(Why::Code(no::PATH))?;
    let here = match space {
        Some(s) => cim::space(&s).ok_or(Why::Code(no::NAMESPACE))?,
        None => here,
    };
    let class = wql::class(here, &p.class, no::NOT_FOUND)?;
    let x = class.method(method).ok_or(Why::Code(no::METHOD))?.clone();
    let words = given.as_ref().map_or(String::new(), said);
    m.event(What::Process { text: format!("calls the WMI method {path}: {}({words})", x.name).into() });
    let object = if !p.keys.is_empty() || p.only {
        match wql::at(w, m, here, path)? {
            Found::Object(o, _) => Some((*o).clone()),
            Found::Class(_) => None,
        }
    } else if x.of_class {
        None
    } else {
        return Err(Why::Code(no::PARAMETERS));
    };
    if !x.built() {
        return Err(Why::Code(NOT_BUILT_IN));
    }
    let out = x.side(true).map(|c| Object::new(&Arc::new(c)));
    let mut c = Call { w, m, class, object, given, out };
    let code = match (&*c.class.name.clone(), &*x.name) {
        ("Win32_Process", n) => c.process(n)?,
        ("StdRegProv", n) => c.registry(n)?,
        ("Win32_Service" | "Win32_SystemDriver", n) => match c.service(n, waits)? {
            Ok(code) => Some(code),
            Err(later) => return Ok(Done::Later(later)),
        },
        ("CIM_DataFile" | "Win32_Directory", n) => c.file(n)?,
        ("Win32_OperatingSystem", "Win32Shutdown" | "Win32ShutdownTracker" | "Reboot" | "Shutdown") => {
            c.m.event(What::Process { text: "tried to shut the system down, not allowed".into() });
            return Err(Why::Code(NO_PRIVILEGE));
        }
        ("Win32_OperatingSystem", "SetDateTime") if !c.boss() => return Err(Why::Code(NO_PRIVILEGE)),
        ("Win32_ComputerSystem", _) if !c.boss() => Some(5),
        ("Win32_Share", "Create" | "Delete" | "SetShareInfo") if !c.boss() => Some(2),
        ("Win32_ShadowCopy", "Create") if !c.boss() => Some(1),
        ("Win32_NetworkAdapterConfiguration", n) if !n.starts_with("Renew") && !c.boss() => Some(91),
        _ => None,
    };
    let Some(code) = code else {
        return Err(Why::No(No::Unknown(format!("WMI method {}.{} is not supported", c.class.name, x.name))));
    };
    if x.result.is_some() {
        c.give("ReturnValue", code)
    }
    Ok(Done::Now(c.out))
}

#[derive(Clone, Debug, Keep)]
pub struct Wait {
    pub space: Arc<str>,
    pub wants: [bool; 2],
}

pub fn late(m: &Machine, wait: &Wait, error: u32) -> Vec<u8> {
    let class =
        Method { name: "".into(), of_class: false, list: vec![], result: Some(cim::Kind::new(19)), from: 0 }.side(true);
    let o = Object::new(&Arc::new(class.expect("a result")));
    let o = o.with(vec![("ReturnValue", service_code(error).into())]);
    now(m, &wait.space, wait.wants, Some(&Found::Object(Arc::new(o), true)), 0).b
}

fn said(o: &Object) -> String {
    let one = |v: &Value| -> String {
        match v {
            Value::Null => String::new(),
            Value::Bool(b) => b.to_string(),
            Value::Int(n) => n.to_string(),
            Value::Real(b) => f64::from_bits(*b).to_string(),
            Value::Text(t) => format!("\"{t}\""),
            Value::Object(o) => format!("{{{}}}", said(o)),
            Value::List(l) => format!("{} values", l.len()),
        }
    };
    let list = o.class.properties.iter().zip(&o.values).filter(|(_, v)| **v != Value::Null);
    let mut s = list.map(|(p, v)| format!("{}={}", p.name, one(v))).collect::<Vec<_>>().join(", ");
    if s.len() > 2000 {
        let end = (0..=2000).rev().find(|i| s.is_char_boundary(*i)).unwrap_or(0);
        s.truncate(end);
        s += "..."
    }
    s
}

/// The return codes of the service methods for Win32 errors.
fn service_code(e: u32) -> u32 {
    match e {
        0 => 0,
        win32::ACCESS_DENIED => 2,
        win32::DEPENDENTS_RUN => 3,
        win32::INVALID_CONTROL => 4,
        win32::CANNOT_ACCEPT => 5,
        win32::NOT_ACTIVE => 6,
        win32::TIMEOUT => 7,
        win32::NOT_FOUND | win32::PATH_NOT_FOUND => 9,
        win32::ALREADY_RUNS => 10,
        win32::NEED_FAILED => 13,
        win32::DISABLED => 14,
        1069 => 15,
        win32::DELETED => 16,
        win32::TITLE_EXISTS => 19,
        win32::INVALID_NAME => 20,
        win32::INVALID_PARAMETER => 21,
        win32::NO_ACCOUNT => 22,
        win32::EXISTS => 23,
        _ => 8,
    }
}

impl Call<'_> {
    fn boss(&self) -> bool {
        self.w.acting(self.m).has(&token::sid(5, &[32, 544]), false)
    }

    fn value(&self, name: &str) -> &Value {
        self.given.as_ref().map_or(&Value::Null, |g| g.get(name))
    }

    fn text(&self, name: &str) -> Option<String> {
        self.value(name).text().map(|t| t.to_string())
    }

    fn int(&self, name: &str) -> Option<i64> {
        self.value(name).int()
    }

    fn texts(&self, name: &str) -> Option<Vec<String>> {
        match self.value(name) {
            Value::List(l) => Some(l.iter().filter_map(|v| v.text().map(|t| t.to_string())).collect()),
            _ => None,
        }
    }

    fn own(&self, name: &str) -> String {
        self.object.as_ref().and_then(|o| o.get(name).text()).unwrap_or("").to_string()
    }

    fn give(&mut self, name: &str, v: impl Into<Value>) {
        if let Some(o) = &mut self.out {
            o.set(name, v)
        }
    }

    fn process(&mut self, what: &str) -> Result<Option<u32>, Why> {
        const DENIED: u32 = 2;
        if what == "Create" {
            return self.create().map(Some);
        }
        let pid = self.own("Handle").parse().unwrap_or(0);
        let here = self.w.procs.get(&pid).filter(|p| p.exit.is_none()).map(|p| (p.obj, p.token));
        let system = self.w.around.get(pid).is_none_or(|x| x.system);
        if here.is_none() && system && !self.boss() {
            return Ok(Some(DENIED));
        }
        Ok(Some(match what {
            "GetOwner" | "GetOwnerSid" => {
                let who = match here.and_then(|(_, t)| self.w.ob(t)) {
                    Some(Ob::Token(t)) => t.user.clone(),
                    _ if system => token::sid(5, &[18]),
                    _ => token::user_sid(&self.m.sys.world.me),
                };
                if what == "GetOwnerSid" {
                    self.give("Sid", who.text())
                } else {
                    let Some(a) = lsa::by_sid(self.w, &self.m.sys.world, &who) else { return Ok(Some(8)) };
                    self.give("User", a.name);
                    self.give("Domain", a.domain)
                }
                0
            }
            "GetAvailableVirtualSize" => {
                let used = self.object.as_ref().and_then(|o| o.get("VirtualSize").int()).unwrap_or(0);
                self.give("AvailableVirtualSize", 0x7fff_fffe_0000 - used);
                0
            }
            "Terminate" | "SetPriority" => {
                let Some((object, _)) = here else {
                    return Err(Why::No(No::Unknown(format!(
                        "{what} is not supported for process {pid}, which exists only in the process lists"
                    ))));
                };
                let right = if what == "Terminate" { 1 } else { 0x200 };
                if !self.allowed(|w, m| w.grant(m, object, right))? {
                    return Ok(Some(DENIED));
                }
                if what == "SetPriority" {
                    let Some(n) = self.int("Priority").and_then(|n| priority(n as u32)) else { return Ok(Some(21)) };
                    self.w.procs.get_mut(&pid).unwrap().priority = n;
                    return Ok(Some(0));
                }
                self.m.event(What::Process { text: format!("ends process {pid}").into() });
                let code = self.int("Reason").unwrap_or(0) as u32;
                self.w.end_process(self.m, pid, code);
                if pid == self.m.pid() {
                    return Err(Why::No(No::Out(Out::Set)));
                }
                0
            }
            _ => return Ok(None),
        }))
    }

    fn allowed<T>(&mut self, ask: impl FnOnce(&mut Windows, &mut Machine) -> Result<T, Out>) -> Result<bool, Why> {
        match ask(self.w, self.m) {
            Ok(_) => Ok(true),
            Err(Out::St(_)) => Ok(false),
            Err(o) => Err(o.into()),
        }
    }

    fn create(&mut self) -> Result<u32, Why> {
        const OK: u32 = 0;
        const DENIED: u32 = 2;
        const FAILED: u32 = 8;
        const NO_PATH: u32 = 9;
        const PARAMETER: u32 = 21;
        let Some(command) = self.text("CommandLine").filter(|t| !t.trim().is_empty()) else { return Ok(PARAMETER) };
        let start = match self.value("ProcessStartupInformation") {
            Value::Object(o) => Some(o.clone()),
            _ => None,
        };
        let of = |name: &str| start.as_ref().map_or(&Value::Null, |s| s.get(name));
        let number = |name: &str| of(name).int().map(|n| n as u32);
        const FLAGS: u32 = 1 | 2 | 4 | 8 | 0x10 | 0x200 | 0x400 | 0x100_0000 | 0x400_0000;
        let flags = number("CreateFlags").unwrap_or(0);
        let class = number("PriorityClass").map(priority);
        if flags & !FLAGS != 0 || class == Some(None) {
            return Ok(PARAMETER);
        }
        let folder = self.text("CurrentDirectory").filter(|t| !t.is_empty()).unwrap_or(r"C:\WINDOWS\system32".into());
        let files = &self.m.sys.world.files;
        if !files.find(&load::vfs_path(&folder)).and_then(|n| files.get(n)).is_some_and(|n| n.is_dir()) {
            return Ok(FAILED);
        }
        let env = match of("EnvironmentVariables") {
            Value::List(l) => Some(l.iter().filter_map(|v| v.text()).flat_map(wide0).chain([0, 0]).collect()),
            _ => None,
        };
        let unused =
            ["Title", "X", "Y", "XSize", "YSize", "XCountChars", "YCountChars", "FillAttribute", "WinstationDesktop"];
        if unused.iter().any(|n| *of(n) != Value::Null) {
            self.w.partial(
                self.m,
                "the title, position and size that WMI specifies for the window of a new program are ignored",
            )
        }
        let mut token: Token = (*self.w.acting(self.m)).clone();
        token.primary = true;
        let l = Launch {
            command,
            folder,
            parent: self.w.around.number(info::WMI),
            token: Some(token),
            show: number("ShowWindow").unwrap_or(1),
            suspended: flags & 4 != 0,
            env,
            priority: class.flatten(),
            ..Default::default()
        };
        Ok(match self.w.launch(self.m, l)? {
            Ok((pid, _)) => {
                self.give("ProcessId", pid);
                OK
            }
            Err(win32::ACCESS_DENIED) => DENIED,
            Err(win32::NOT_FOUND | win32::PATH_NOT_FOUND) => NO_PATH,
            Err(_) => FAILED,
        })
    }

    fn registry(&mut self, what: &str) -> Result<Option<u32>, Why> {
        const NONE: u32 = win32::NOT_FOUND;
        const DENIED: u32 = win32::ACCESS_DENIED;
        const HANDLE: u32 = win32::INVALID_HANDLE;
        let below = self.text("sSubKeyName").ok_or(Why::Code(no::PARAMETER))?;
        let user = token::user_sid(&self.m.sys.world.me).text();
        let root = match self.int("hDefKey").unwrap_or(0x8000_0002) as u32 {
            0x8000_0000 => r"\Registry\Machine\SOFTWARE\Classes".into(),
            0x8000_0001 => format!(r"\Registry\User\{user}"),
            0x8000_0002 => r"\Registry\Machine".into(),
            0x8000_0003 => r"\Registry\User".into(),
            0x8000_0005 => r"\Registry\Machine\SYSTEM\CurrentControlSet\Hardware Profiles\Current".to_string(),
            _ => return Ok(Some(HANDLE)),
        };
        let path = self.w.key_view(self.m, format!(r"{root}\{below}"), 0);
        self.w.fill_late(self.m, &path);
        if matches!(what, "CreateKey" | "DeleteKey") && below.is_empty() {
            return Ok(Some(no::PARAMETER));
        }
        if what == "CreateKey" {
            return self.make_key(&path).map(Some);
        }
        let Some(key) = self.w.reg.find(&path) else {
            if what == "CheckAccess" {
                self.give("bGranted", false)
            }
            return Ok(Some(NONE));
        };
        let right = match what {
            "DeleteKey" => 0x1_0000,
            "EnumKey" => 8,
            "DeleteValue" => 2,
            "CheckAccess" => self.int("uRequired").unwrap_or(3) as u32,
            "GetSecurityDescriptor" => 0x2_0000,
            n if n.starts_with("Set") => 2,
            _ => 1,
        };
        let may = self.allowed(|w, m| w.key_access(m, key, right, 0))?;
        if what == "CheckAccess" {
            self.give("bGranted", may)
        }
        if !may {
            return Ok(Some(DENIED));
        }
        let name = self.text("sValueName").unwrap_or_default();
        let texts = |t: Vec<String>| -> Vec<u8> { t.iter().flat_map(|t| wide0(t)).chain([0, 0]).collect() };
        let line = |c: &Self, or: &str| wide0(&c.text("sValue").unwrap_or(or.into()));
        let (kind, data) = match what {
            "CheckAccess" => return Ok(Some(0)),
            "DeleteKey" => {
                if self.w.reg.keys.get(key).is_some_and(|k| !k.subs.is_empty()) {
                    return Ok(Some(DENIED));
                }
                self.w.drop_key(self.m, key);
                return Ok(Some(0));
            }
            "DeleteValue" => return Ok(Some(if self.w.drop_value(self.m, key, &name) { 0 } else { NONE })),
            "EnumKey" => {
                let k = self.w.reg.keys.get(key).unwrap();
                let names: Vec<_> =
                    k.subs.values().filter_map(|n| Some(self.w.reg.keys.get(*n)?.name.to_string())).collect();
                if !names.is_empty() {
                    self.give("sNames", names)
                }
                return Ok(Some(0));
            }
            "EnumValues" => {
                let list = self.w.reg.keys.get(key).unwrap().values.clone();
                if !list.is_empty() {
                    self.give("sNames", list.iter().map(|v| v.name.to_string()).collect::<Vec<_>>());
                    self.give("Types", list.iter().map(|v| v.kind).collect::<Vec<_>>())
                }
                return Ok(Some(0));
            }
            "SetStringValue" => (SZ, line(self, "hello")),
            "SetExpandedStringValue" => (EXPAND, line(self, "%path%")),
            "SetMultiStringValue" => {
                (MULTI, texts(self.texts("sValue").unwrap_or(vec!["hello".into(), "there".into()])))
            }
            "SetDWORDValue" => (DWORD, (self.int("uValue").unwrap_or(3) as u32).to_le_bytes().to_vec()),
            "SetQWORDValue" => (QWORD, self.int("uValue").unwrap_or(3).to_le_bytes().to_vec()),
            "SetBinaryValue" => {
                let list = match self.value("uValue") {
                    Value::List(l) => l.iter().filter_map(|v| v.int()).map(|n| n as u8).collect(),
                    _ => vec![1, 2],
                };
                (BINARY, list)
            }
            _ => return self.read_value(key, what, &name),
        };
        self.m.may_write((data.len() + name.len()) as u64 + 100).map_err(|n| Why::No(No::Out(n.into())))?;
        self.w.write_value(self.m, key, &name, kind, data);
        Ok(Some(0))
    }

    fn make_key(&mut self, path: &str) -> Result<u32, Why> {
        let ends = path.match_indices('\\').map(|x| x.0).skip(2).chain([path.len()]);
        for part in ends.map(|e| &path[..e]) {
            if self.w.reg.find(part).is_none() && !self.allowed(|w, m| w.make_key(m, part, 0, None, ""))? {
                return Ok(win32::ACCESS_DENIED);
            }
        }
        Ok(0)
    }

    fn read_value(&mut self, key: u32, what: &str, name: &str) -> Result<Option<u32>, Why> {
        const MISSING: u32 = 1;
        let kinds: &[u32] = match what {
            "GetStringValue" | "GetExpandedStringValue" => &[SZ, EXPAND],
            "GetMultiStringValue" => &[MULTI],
            "GetDWORDValue" => &[DWORD],
            "GetQWORDValue" => &[QWORD],
            "GetBinaryValue" => &[BINARY],
            _ => return Ok(None),
        };
        let Some(v) = self.w.reg.value(key, name).cloned() else { return Ok(Some(MISSING)) };
        if !kinds.contains(&v.kind) {
            return Ok(Some(no::KIND));
        }
        let number = |n: usize| (0..n).map(|i| (*v.data.get(i).unwrap_or(&0) as u64) << (i * 8)).sum::<u64>();
        match v.kind {
            DWORD => self.give("uValue", number(4)),
            QWORD => self.give("uValue", number(8)),
            BINARY => self.give("uValue", v.data.to_vec()),
            MULTI => {
                let t = from_wide(&v.data);
                let t = t.strip_suffix('\0').unwrap_or(&t);
                self.give("sValue", t.split_terminator('\0').map(|t| t.to_string()).collect::<Vec<_>>())
            }
            _ => {
                let mut t = from_wide(&v.data).split('\0').next().unwrap_or("").to_string();
                if v.kind == EXPAND {
                    for (n, x) in env_of(self.m, &Token::of_system(18, "")) {
                        t = replaced(&t, &n, &x)
                    }
                }
                self.give("sValue", t)
            }
        }
        Ok(Some(0))
    }

    fn service(&mut self, what: &str, waits: Option<Wait>) -> Result<Result<u32, [u8; 20]>, Why> {
        let name = self.own("Name");
        let may = |c: &mut Self, right: u32| {
            let sd = services::sd(c.w, c.m, &name);
            c.allowed(|w, m| w.judge(m, &sd, right, &services::ONE, 0))
        };
        let (control, right) = match what {
            "Create" => {
                let sd = services::manager_sd(self.m);
                let may = self.allowed(|w, m| w.judge(m, &sd, 2, &services::MANAGER, 0))?;
                let name = self.text("Name").unwrap_or_default();
                let Some(x) = self.wish(true) else { return Ok(Ok(21)) };
                return Ok(Ok(service_code(scm::create(self.w, self.m, &name, x, may))));
            }
            "Change" | "ChangeStartMode" => {
                let may = may(self, 2)?;
                let Some(x) = self.wish(false) else { return Ok(Ok(21)) };
                let Some(i) = services::info(self.w, &name) else { return Ok(Ok(8)) };
                return Ok(Ok(service_code(scm::alter(self.w, self.m, &i, &x, may))));
            }
            "Delete" => {
                let may = may(self, 0x1_0000)?;
                let e = scm::remove(self.w, self.m, &name, may);
                self.w.maybe_gone(self.m, &name);
                return Ok(Ok(service_code(e)));
            }
            "StartService" => (0, 0x10),
            "StopService" => (1, 0x20),
            "PauseService" => (2, 0x40),
            "ResumeService" => (3, 0x40),
            "InterrogateService" => (4, 0x80),
            "UserControlService" => match self.int("ControlCode") {
                Some(n @ 128..=255) => (n as u32, 0x100),
                _ => return Ok(Ok(21)),
            },
            n => return Err(Why::No(No::Unknown(format!("WMI service method {n} is not supported")))),
        };
        if !may(self, right)? {
            let word = if control == 0 { "start" } else { "control" };
            self.m.event(What::Process { text: format!("tried to {word} the service {name}, access denied").into() });
            return Ok(Ok(2));
        }
        let by = waits.map(|w| self.w.rpc.add(rpc::Held::Method(w)));
        let e = match control {
            0 => match self.w.start_service(self.m, &name, vec![], by, 0)? {
                Ok(true) => Some(0),
                Ok(false) => None,
                Err(e) => Some(e),
            },
            _ => self.w.control_service(self.m, &name, control, by.unwrap_or_default()),
        };
        match (e, by) {
            (None, Some(by)) => Ok(Err(by)),
            (e, by) => {
                by.map(|by| self.w.rpc.remove(&by));
                Ok(Ok(service_code(e.unwrap_or(0))))
            }
        }
    }

    fn wish(&self, new: bool) -> Option<Wish> {
        let start = match self.text("StartMode") {
            Some(t) => ["boot", "system", "automatic", "manual", "disabled"]
                .iter()
                .position(|n| *n == t.to_lowercase())? as u32,
            None if new => return None,
            None => SAME,
        };
        let kind = self.int("ServiceType").map_or(if new { 0x10 } else { SAME }, |n| n as u32);
        let desktop = self.int("DesktopInteract") == Some(1) && kind != SAME;
        let needs = match (self.texts("ServiceDependencies"), self.texts("LoadOrderGroupDependencies")) {
            (None, None) => None,
            (s, g) => Some(
                s.into_iter()
                    .flatten()
                    .chain(g.into_iter().flatten().map(|g| format!("+{g}")))
                    .filter(|n| n.len() > 1)
                    .collect(),
            ),
        };
        Some(Wish {
            kind: if desktop { kind | 0x100 } else { kind },
            start,
            error: self.int("ErrorControl").map_or(if new { 1 } else { SAME }, |n| n as u32),
            path: self.text("PathName"),
            group: self.text("LoadOrderGroup"),
            wants_tag: false,
            needs,
            account: self.text("StartName"),
            title: self.text("DisplayName"),
        })
    }

    fn file(&mut self, what: &str) -> Result<Option<u32>, Why> {
        const DENIED: u32 = 2;
        const FAILED: u32 = 8;
        const INVALID: u32 = 9;
        const THERE: u32 = 10;
        const FULL: u32 = 14;
        const USED: u32 = 15;
        let path = self.own("Name");
        let Some(id) = self.m.sys.world.files.find(&load::vfs_path(&path)) else { return Ok(Some(INVALID)) };
        let node = self.m.sys.world.files.get(id).unwrap().clone();
        let held = |c: &Self| {
            c.w.objs.iter().any(|(_, o)| {
                o.handles > 0 && matches!(&o.kind, Ob::File(f) if f.node() == Some(id) && f.share & 4 == 0)
            })
        };
        let to = self.text("FileName").unwrap_or_default();
        Ok(Some(match what {
            "Delete" | "DeleteEx" => {
                if !self.allowed(|w, m| w.file_access(m, id, 0x1_0000, false))? || node.mode & 1 != 0 {
                    return Ok(Some(DENIED));
                }
                if held(self) {
                    return Ok(Some(USED));
                }
                if node.is_dir() && !self.m.sys.world.files.list(id).is_empty() {
                    return Ok(Some(FULL));
                }
                if self.w.remove_file(self.m, &file::File::new(&path, &path, file::Body::Disk(id))) {
                    0
                } else {
                    FAILED
                }
            }
            "Rename" | "Copy" | "CopyEx" => {
                let Some((dir, name)) = self.target(&to) else { return Ok(Some(INVALID)) };
                if self.m.sys.world.files.child(dir, name.as_bytes()).is_some() {
                    return Ok(Some(THERE));
                }
                let (right, add) = (if what == "Rename" { 0x1_0000 } else { 1 }, if node.is_dir() { 4 } else { 2 });
                if !self.allowed(|w, m| w.file_access(m, id, right, false))?
                    || !self.allowed(|w, m| w.file_access(m, dir, add, false))?
                {
                    return Ok(Some(DENIED));
                }
                if what == "Rename" {
                    if held(self) {
                        return Ok(Some(USED));
                    }
                    let files = &mut self.m.sys.world.files;
                    let before = files.path_of(id);
                    if files.rename(node.parent, &node.name, dir, name.as_bytes()).is_err() {
                        return Ok(Some(FAILED));
                    }
                    let after = files.path_of(id);
                    files.moved(before, after);
                    self.m.event(What::File { what: "moved to".into(), path: format!("{to} (was {path})").into() })
                } else {
                    let Body::File(data) = &node.kind else {
                        return Err(Why::No(No::Unknown("copying a folder through WMI is not supported".into())));
                    };
                    let copy = Node { times: node.times, ..Node::new(Body::File(data.clone()), node.mode) };
                    if self.m.may_write(node.len()).is_err()
                        || self.m.sys.world.files.add(dir, name.as_bytes(), copy).is_err()
                    {
                        return Ok(Some(FAILED));
                    }
                    self.m.sys.world.files.note(load::vfs_path(&to), "created");
                    self.m.event(What::File { what: "copied to".into(), path: format!("{to} (from {path})").into() })
                }
                0
            }
            _ => return Ok(None),
        }))
    }

    fn target(&self, path: &str) -> Option<(Id, String)> {
        let (folder, name) = path
            .rsplit_once('\\')
            .filter(|p| !p.1.is_empty() && !p.1.contains(['/', ':', '*', '?', '"', '<', '>', '|']))?;
        let files = &self.m.sys.world.files;
        let dir = files.find(&load::vfs_path(folder)).filter(|d| files.get(*d).is_some_and(|n| n.is_dir()))?;
        Some((dir, name.into()))
    }
}

fn priority(class: u32) -> Option<u32> {
    [0x40, 0x20, 0x80, 0x100, 0x4000, 0x8000].iter().position(|c| *c == class).map(|i| i as u32 + 1)
}

fn replaced(t: &str, name: &str, with: &str) -> String {
    let what = format!("%{name}%");
    let (mut out, mut at) = (String::new(), 0);
    while let Some(rest) = t.get(at..) {
        let Some(c) = rest.chars().next() else { break };
        if rest.get(..what.len()).is_some_and(|h| h.eq_ignore_ascii_case(&what)) {
            out += with;
            at += what.len()
        } else {
            out.push(c);
            at += c.len_utf8()
        }
    }
    out
}
