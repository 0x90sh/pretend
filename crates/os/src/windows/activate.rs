//! Activation of COM classes in other processes. The service starts the server, waits until it
//! registers the class, asks it for the first object and hands that to the client; after that both
//! talk directly.

use super::backcall::ForClient;
use super::launch::Launch;
use super::rpc::{Held, In, Ndr, No, Service};
use super::secure::Sd;
use super::token::Token;
use super::*;

pub const SERVERS: Service =
    Service { id: "00000136-0000-0000-c000-000000000046", name: "COM activation", port: "epmapper", call: servers };

pub const HOSTS: Service =
    Service { id: "c6f3ee72-ce7e-11d1-b71e-00c04fc3111a", name: "COM surrogate launch", port: "epmapper", call: hosts };

const STARTER: u32 = 1156;
const ACTIVATOR: &str = "00000132-0000-0000-c000-000000000046";
const LOOK: u64 = 30_000_000_000;
const PATIENCE: u64 = 120_000_000_000;
/// Above this integrity level the classes of the user are ignored, because any program could have
/// written them.
const MEDIUM: u32 = 0x2fff;

const NOT_REGISTERED: u32 = 0x8004_0154;
const SERVER_FAILED: u32 = 0x8008_0005;
const DENIED: u32 = 0x8007_0005;
const NO_LOGON: u32 = 0x8000_401a;
const NEVER_RAISED: u32 = 0x8008_0017;
const RAISED: u32 = 8 | 0x80;
const HIGH: u32 = 12288;
/// `STARTF_FORCEOFFFEEDBACK`.
const NO_HOURGLASS: u32 = 0x80;
type Id = [u8; 16];

#[derive(Clone, Debug, Keep)]
pub struct Offered {
    pub class: Id,
    pub all: bool,
    pub pid: u32,
    pub exporter: u64,
    pub place: Id,
    pub once: bool,
}

#[derive(Clone, Keep)]
pub struct Wish {
    class: Id,
    op: u32,
    head: Vec<u8>,
    what: Arc<[u8]>,
    who: Arc<Token>,
    asker: Arc<Token>,
    client: u32,
    since: u64,
    server: u32,
    asked: Option<u64>,
    by: [u8; 20],
}

enum Way {
    Run { line: String, program: Option<String> },
    Host { app: String, narrow: bool },
    Service(String, Vec<String>),
}

struct Found {
    way: Way,
    runs_as: Option<String>,
    rights: Option<Sd>,
    name: String,
}

fn failed(e: u32) -> Ndr {
    dcom::reply().ptr(false).u32(e)
}

pub fn class_text(class: &Id) -> String {
    format!("{{{}}}", rpc::uuid_text(class).to_uppercase())
}

fn servers(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let head = a.raw(0x80)?;
    if op == 4 && a.ptr()? {
        return Err(No::Unknown("creating an object as part of an object of this program is not supported".into()));
    }
    if !matches!(op, 3 | 4) || !a.ptr()? {
        return Err(No::Unknown("".into()));
    }
    let n = a.u32()?;
    if a.u32()? != n {
        return Err(No::Garbled);
    }
    let what = a.raw(n as usize)?;
    let (class, interfaces) = wanted(&what).ok_or(No::Garbled)?;
    if op == 4 {
        if let Some(o) = dcom::start(w, m, &class, &interfaces)? {
            return Ok(o);
        }
    }
    w.fill_late(m, r"\Registry\Machine\SOFTWARE\Classes");
    let asker = w.acting(m);
    let mut who = asker.clone();
    if raised(&what) && who.integrity < HIGH {
        let new = Token::user(&m.sys.world.me, who.logon ^ 0x3c).raised();
        let Some(name) = may_be_raised(w, &class, &new) else { return Ok(failed(NEVER_RAISED)) };
        let id = class_text(&class);
        m.event(What::Process {
            text: format!("requests the COM class {id}{name} with administrator rights, which are granted").into(),
        });
        who = Arc::new(new)
    }
    let by = w.rpc.add(Held::Object { pid: m.pid() });
    let mut wish = Wish {
        class,
        op,
        head,
        what: what.into(),
        who,
        asker,
        client: m.pid(),
        since: m.now(),
        server: 0,
        asked: None,
        by,
    };
    if let Some(n) = w.offered_to(&wish) {
        w.ask_server(m, wish, n);
        return Err(No::Later(by));
    }
    let same = |x: &&Wish| x.class == class && x.asked.is_none() && fits(&x.who, &wish.who) && x.server != 0;
    let twin =
        w.com.wishes.iter().find(same).map(|x| x.server).filter(|p| w.procs.get(p).is_some_and(|p| p.exit.is_none()));
    let started = match twin {
        Some(pid) => Ok(pid),
        None => start(w, m, &wish)?,
    };
    match started {
        Ok(pid) => {
            wish.server = pid;
            w.com().wishes.push(wish);
            let late = m.now() + PATIENCE;
            w.rpc.later(by, late, failed(SERVER_FAILED).b);
            Err(No::Later(by))
        }
        Err(e) => {
            w.rpc.remove(&by);
            Ok(failed(e))
        }
    }
}

fn hosts(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let pid = com::owner(w, a)?;
    match op {
        0 => {
            a.u32s(2)?;
            let (class, place) = (com::id16(a)?, com::id16(a)?);
            let Some(exporter) = w.com.any_exporter(pid) else { return Err(No::Garbled) };
            w.com().hosts.insert(pid, Offered { class, all: true, pid, exporter, place, once: false });
            Ok(Ndr::new().u32s(&[0; 9]))
        }
        2 => {
            if let Some(o) = w.com().hosts.remove(&pid) {
                m.event(What::Process {
                    text: format!("registers the COM classes of the application {}", class_text(&o.class)).into(),
                });
                w.offers_class(m, o);
            }
            Ok(Ndr::new().u32s(&[0; 9]))
        }
        3 => {
            let mine = |o: &Offered| o.all && o.pid == pid;
            if let Some(n) = w.com.offered.iter().find(|(_, o)| mine(o)).map(|(n, _)| *n) {
                let o = w.com().offered.remove(&n).unwrap();
                w.com().hosts.insert(pid, o);
            }
            Ok(Ndr::new().u32s(&[0; 9]))
        }
        _ => Err(No::Unknown("".into())),
    }
}

/// Splits an activation properties object into its parts ([MS-DCOM] 2.2.22).
pub fn parts(b: &[u8]) -> Option<Vec<(Id, &[u8])>> {
    let at = |i: usize| Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().unwrap()) as usize);
    let id = |i: usize| -> Option<Id> { Some(b.get(i..i + 16)?.try_into().unwrap()) };
    let start = 0x38;
    if b.get(..4)? != b"MEOW" || at(4)? != 4 {
        return None;
    }
    let (head, count) = (at(start + 0x14)?, at(start + 0x20)?);
    let ids = start + 0x10 + 0x34;
    if count > 16 || at(ids - 4)? != count {
        return None;
    }
    let sizes = ids + count * 16 + 4;
    let mut part = start.checked_add(head)?;
    let mut all = vec![];
    for i in 0..count {
        let end = part.checked_add(at(sizes + i * 4)?)?;
        all.push((id(ids + i * 16)?, b.get(part..end)?));
        part = end
    }
    Some(all)
}

fn of_ole(n: &str) -> Id {
    rpc::uuid(&format!("{n}-0000-0000-c000-000000000046"))
}

fn wanted(b: &[u8]) -> Option<(Id, Vec<Id>)> {
    let all = parts(b).filter(|_| b[0x18..0x28] == of_ole("00000338"))?;
    let part = all.iter().find(|p| p.0 == of_ole("000001ab"))?.1;
    let id = |i: usize| -> Option<Id> { Some(part.get(i..i + 16)?.try_into().unwrap()) };
    let n = u32::from_le_bytes(part.get(0x40..0x44)?.try_into().unwrap());
    Some((id(0x10)?, (0..n.min(256) as usize).map(|i| id(0x44 + i * 16)).collect::<Option<_>>()?))
}

fn raised(b: &[u8]) -> bool {
    let all = parts(b).unwrap_or_default();
    let flags = all.iter().find(|p| p.0 == of_ole("000001b9")).and_then(|p| p.1.get(0x3c..0x40));
    flags.is_some_and(|b| u32::from_le_bytes(b.try_into().unwrap()) & RAISED != 0)
}

fn may_be_raised(w: &Windows, class: &Id, who: &Token) -> Option<String> {
    homes(who, false).iter().find_map(|(home, width)| {
        let key = format!(r"{home}{width}\CLSID\{}", class_text(class));
        let on = w.reg.value(w.reg.find(&format!(r"{key}\Elevation"))?, "Enabled")?.data.first() == Some(&1);
        on.then(|| title(w, &key))
    })
}

fn title(w: &Windows, key: &str) -> String {
    w.reg.text(key, "").filter(|n| !n.is_empty()).map_or(String::new(), |n| format!(" ({n})"))
}

fn surroundings(b: &[u8]) -> Option<(String, Vec<u8>)> {
    let part = parts(b)?.into_iter().find(|p| p.0 == of_ole("000001aa"))?.1;
    let mut a = In::new(part.get(0x10..)?);
    a.u32s(3).ok()?;
    let desktop = a.ptr().ok()?;
    a.u32s(2).ok()?;
    let variables = a.ptr().ok()?;
    let n = a.u32().ok()? as usize;
    let desktop = if desktop { a.text().ok()? } else { String::new() };
    if !variables || a.u32().ok()? as usize != n {
        return Some((desktop, vec![]));
    }
    let env = a.raw(n.checked_mul(2)?).ok()?;
    Some((desktop, env)).filter(|x| x.1.ends_with(&[0; 4]))
}

/// Whether two clients may share a server. A program must never get the server of one with more
/// rights.
fn fits(a: &Token, b: &Token) -> bool {
    a.user == b.user && a.integrity == b.integrity && a.session == b.session
}

fn homes(who: &Token, narrow: bool) -> Vec<(String, &'static str)> {
    let user = (who.integrity <= MEDIUM).then(|| format!(r"\Registry\User\{}_Classes", who.user.text()));
    let homes: Vec<String> = user.into_iter().chain([r"\Registry\Machine\SOFTWARE\Classes".into()]).collect();
    let widths = if narrow { [r"\Wow6432Node", ""] } else { ["", r"\Wow6432Node"] };
    widths.iter().flat_map(|w| homes.iter().map(move |h| (h.clone(), *w))).collect()
}

fn way(w: &Windows, class: &Id, who: &Token, narrow: bool) -> Option<Found> {
    let id = class_text(class);
    homes(who, narrow).iter().find_map(|(home, width)| {
        let key = format!(r"{home}{width}\CLSID\{id}");
        let name = title(w, &key);
        let app = w.reg.text(&key, "AppID");
        let app_key = app.as_ref().and_then(|app| {
            homes(who, narrow).iter().find_map(|(h, width)| w.reg.find(&format!(r"{h}{width}\AppID\{app}")))
        });
        let text =
            |name: &str| w.reg.value(app_key?, name).map(|v| from_wide(&v.data).trim_end_matches('\0').to_string());
        let server = |name: &str| {
            let v = w.reg.value(w.reg.find(&format!(r"{key}\LocalServer32"))?, name)?;
            let t = from_wide(&v.data).trim_end_matches('\0').to_string();
            Some(if v.kind == reg::EXPAND { services::spelled(&t) } else { t }).filter(|t| !t.is_empty())
        };
        let way = if let Some(s) = text("LocalService").filter(|s| !s.is_empty()) {
            Way::Service(s, text("ServiceParameters").filter(|p| !p.is_empty()).into_iter().collect())
        } else if let Some(line) = server("") {
            Way::Run { line, program: server("ServerExecutable") }
        } else {
            let host = text("DllSurrogate")?;
            w.reg.find(&format!(r"{key}\InprocServer32"))?;
            match host.is_empty() {
                true => Way::Host { app: app.clone()?, narrow: !width.is_empty() },
                false => Way::Run { line: format!("{host} {id}"), program: None },
            }
        };
        let rights = app_key.and_then(|k| Sd::read(&w.reg.value(k, "LaunchPermission")?.data));
        Some(Found { way, runs_as: text("RunAs").filter(|r| !r.is_empty()), rights, name })
    })
}

fn start(w: &mut Windows, m: &mut Machine, wish: &Wish) -> Result<Result<u32, u32>, Out> {
    let id = class_text(&wish.class);
    let narrow = w.procs.get(&wish.client).is_some_and(|p| p.bits == 32);
    let Some(found) = way(w, &wish.class, &wish.who, narrow) else { return Ok(Err(NOT_REGISTERED)) };
    let name = &found.name;
    if found.rights.is_some_and(|sd| sd.judge(&wish.asker, 1 | 2 | 8, &[0, 0, 0, 0x1f], 0).is_err()) {
        m.event(What::Process { text: format!("is not allowed to start the server of COM class {id}{name}").into() });
        return Ok(Err(DENIED));
    }
    let (_, env) = surroundings(&wish.what).unwrap_or_default();
    let (line, program) = match found.way {
        Way::Service(s, args) => return serve(w, m, &id, name, &s, args),
        Way::Run { line, .. } if launch::program_of(m, &line).is_none() => {
            m.note(format!("the server of COM class {id}{name} is missing: {line}"), Sure::Exact);
            return Ok(Err(NOT_REGISTERED));
        }
        Way::Run { line, program } => (format!("{line} -Embedding"), program),
        Way::Host { app, narrow } => {
            (format!(r"C:\WINDOWS\{}\DllHost.exe /Processid:{app}", if narrow { "SysWOW64" } else { "system32" }), None)
        }
    };
    let token = match &found.runs_as {
        None => Token { primary: true, level: 0, ..(*wish.who).clone() },
        Some(r) if r.eq_ignore_ascii_case("Interactive User") => Token::user(&m.sys.world.me, 0x3_e7a1),
        Some(r) => match Token::of_service(m, r, "") {
            Some(t) => t,
            None => {
                m.note(
                    format!("the server of COM class {id}{name} must run as {r}, whose password is unknown"),
                    Sure::Partial,
                );
                return Ok(Err(NO_LOGON));
            }
        },
    };
    let same = token.user == wish.who.user;
    let folder = program.as_deref().and_then(|p| p.rsplit_once('\\')).map(|p| load::vfs_path(p.0));
    let no_folder = folder.is_some_and(|f| m.sys.world.files.find(&f).is_none());
    m.event(What::Process { text: format!("starts the server of COM class {id}{name}: {line}").into() });
    let l = Launch {
        command: line,
        program,
        folder: r"C:\WINDOWS\system32".into(),
        parent: w.around.number(STARTER),
        token: Some(token),
        show: 1,
        startup: NO_HOURGLASS,
        env: Some(env).filter(|e| same && !e.is_empty()),
        ..Default::default()
    };
    Ok(match w.launch(m, l)? {
        Ok((pid, _)) => Ok(pid),
        Err(services::win32::NOT_FOUND) if no_folder => Err(0x8007_0000 | services::win32::PATH_NOT_FOUND),
        Err(e) => Err(0x8007_0000 | e),
    })
}

fn serve(
    w: &mut Windows,
    m: &mut Machine,
    id: &str,
    name: &str,
    service: &str,
    args: Vec<String>,
) -> Result<Result<u32, u32>, Out> {
    let Some(i) = services::info(w, service) else { return Ok(Err(0x8007_0000 | services::win32::NO_SERVICE)) };
    if i.listed {
        w.partial(m, format!("the server of COM class {id}{name} is not started (service {service})"));
        return Ok(Err(SERVER_FAILED));
    }
    if i.runs() {
        return Ok(Ok(i.now.pid));
    }
    m.event(What::Process { text: format!("starts the server of COM class {id}{name}: service {service}").into() });
    Ok(match w.start_service(m, service, args, None, 0)? {
        Ok(_) => Ok(services::info(w, service).map_or(0, |i| i.now.pid)),
        Err(e) => Err(0x8007_0000 | e),
    })
}

impl Windows {
    fn offered_to(&self, x: &Wish) -> Option<u32> {
        let narrow = self.procs.get(&x.client).is_some_and(|p| p.bits == 32);
        let found = way(self, &x.class, &x.who, narrow);
        let app =
            found.as_ref().and_then(|f| if let Way::Host { app, .. } = &f.way { Some(app.as_str()) } else { None });
        let same = |o: &Offered| {
            if o.all {
                app.is_some_and(|a| a.eq_ignore_ascii_case(&class_text(&o.class)))
            } else {
                o.class == x.class
            }
        };
        let all = self.com.offered.iter().filter(|(_, o)| same(o));
        let own = found.as_ref().is_some_and(|f| f.runs_as.is_some() || matches!(f.way, Way::Service(..)));
        let token = |pid: u32| match self.ob(self.procs.get(&pid)?.token) {
            Some(Ob::Token(t)) => Some(t.clone()),
            _ => None,
        };
        all.filter(|(_, o)| own || token(o.pid).is_some_and(|t| fits(&t, &x.who))).map(|(n, _)| *n).next()
    }

    pub fn offers_class(&mut self, m: &mut Machine, o: Offered) -> u32 {
        let n = self.com().number() as u32 & 0x7fff_ffff;
        let (once, pid) = (o.once, o.pid);
        self.com().offered.insert(n, o);
        let waits: Vec<Wish> = self.com.wishes.iter().filter(|x| self.rpc.get(&x.by).is_some()).cloned().collect();
        self.com().wishes = waits;
        while let Some(i) = self.com.wishes.iter().position(|x| x.asked.is_none() && self.offered_to(x).is_some()) {
            let wish = self.com().wishes.remove(i);
            let n = self.offered_to(&wish).unwrap();
            self.ask_server(m, wish, n)
        }
        if once {
            self.one_each(m, pid)
        }
        n
    }

    fn one_each(&mut self, m: &mut Machine, pid: u32) {
        while let Some(i) = self.com.wishes.iter().position(|x| x.server == pid && x.asked.is_none()) {
            let mut wish = self.com().wishes.remove(i);
            let now = m.now();
            match start(self, m, &wish) {
                Ok(Ok(new)) if new != pid => {
                    wish.server = new;
                    self.com().wishes.push(wish)
                }
                Ok(Err(e)) => self.rpc.later(wish.by, now, failed(e).b),
                _ => self.rpc.later(wish.by, now, failed(SERVER_FAILED).b),
            }
        }
    }

    fn ask_server(&mut self, m: &mut Machine, mut wish: Wish, n: u32) {
        let Some(o) = self.com.offered.get(&n).cloned() else { return };
        if o.once {
            self.com().offered.remove(&n);
        }
        self.rpc.not_later(&wish.by);
        let mut args = wish.head.clone();
        args[4] = 9;
        let what = if wish.op == 4 { Ndr::new().raw(&args).ptr(false) } else { Ndr::new().raw(&args) };
        let len = wish.what.len() as u32;
        let what = what.ptr(true).u32(len).u32(len).raw(&wish.what);
        wish.asked = Some(o.exporter);
        let (by, op, who) = (wish.by, wish.op, wish.asker.clone());
        self.com().wishes.push(wish);
        self.ask_object(m, o.exporter, ForClient { place: o.place, interface: ACTIVATOR, op, args: what.b, by, who })
    }

    pub fn server_said(&mut self, m: &mut Machine, by: &[u8; 20], words: Option<Vec<u8>>) {
        let Some(i) = self.com.wishes.iter().position(|x| x.by == *by) else { return };
        let wish = self.com().wishes.remove(i);
        let answer = words.and_then(|b| self.handed_over(m, &wish, &b));
        let (words, object) = answer.unwrap_or_else(|| (failed(SERVER_FAILED).b, vec![]));
        self.com().gets(wish.client, &object);
        let now = m.now();
        self.rpc.later(wish.by, now, words);
        self.settle(m)
    }

    fn handed_over(&self, m: &Machine, wish: &Wish, b: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
        let mut a = In::new(b);
        a.raw(0x20).ok()?;
        if !a.ptr().ok()? {
            return Some((failed(a.u32().ok()?).b, vec![]));
        }
        let n = a.u32().ok()? as usize;
        a.u32().ok()?;
        let object = a.raw(n).ok()?;
        a.skip_to(4).ok()?;
        let error = a.u32().ok()?;
        let all = parts(&object)?;
        let result = all.iter().find(|p| p.0 == of_ole("00000339"))?.1;
        let at = result.windows(8).position(|b| b == b"MEOW\x01\0\0\0");
        let first = at.map_or(vec![], |i| result[i..].iter().take(0x40).copied().collect());
        let of = first.get(0x20..0x28).map(|b| u64::from_le_bytes(b.try_into().unwrap()));
        let of = of.filter(|x| self.com.knows(*x)).or(wish.asked)?;
        Some((dcom::result(result.to_vec(), self.com.described(of, com::this_computer(m))?, error).b, first))
    }

    pub fn server_ends(&mut self, m: &mut Machine, pid: u32) {
        if self.com.offered.values().any(|o| o.pid == pid) {
            self.com().offered.retain(|_, o| o.pid != pid)
        }
        if self.com.wishes.iter().any(|x| x.client == pid) {
            self.com().wishes.retain(|x| x.client != pid)
        }
        let left: Vec<(u64, [u8; 20])> =
            self.com.wishes.iter().filter(|x| x.server == pid && x.asked.is_none()).map(|x| (x.since, x.by)).collect();
        for (since, by) in left {
            let rounds = (m.now() - since) / LOOK + 1;
            self.rpc.later(by, since + (rounds * LOOK).min(PATIENCE), failed(SERVER_FAILED).b)
        }
    }
}
