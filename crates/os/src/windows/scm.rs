//! The service control manager as programs see it over RPC. What the services do is in [`services`].

use super::reg::{DWORD, EXPAND, MULTI, SZ};
use super::rpc::{Held, In, Ndr, No, Service};
use super::services::{all, info, win32::*, Info, ROOT};
use super::*;

pub const SERVICE: Service =
    Service { id: "367abb81-9844-35f1-ad32-98f038001003", name: "service manager", port: "ntsvcs", call };

const MAKE: u32 = 2;
const LIST: u32 = 4;
const LOCK: u32 = 8;
const ASK_LOCK: u32 = 0x10;
const READ_CONFIG: u32 = 1;
const CHANGE: u32 = 2;
const STATE: u32 = 4;
const DEPENDENTS: u32 = 8;
const START: u32 = 0x10;
const READ_SD: u32 = 0x2_0000;
const DELETE: u32 = 0x1_0000;

pub const SAME: u32 = u32::MAX;

pub struct Wish {
    pub kind: u32,
    pub start: u32,
    pub error: u32,
    pub path: Option<String>,
    pub group: Option<String>,
    pub wants_tag: bool,
    pub needs: Option<Vec<String>>,
    pub account: Option<String>,
    pub title: Option<String>,
}

fn wish(
    a: &mut In,
    text: &dyn Fn(&mut In) -> Result<String, No>,
    path: Option<String>,
    [kind, start, error]: [u32; 3],
) -> Result<Wish, No> {
    let group = if a.ptr()? { Some(text(a)?) } else { None };
    let wants_tag = a.ptr()?;
    if wants_tag {
        a.u32()?;
    }
    let needs = if a.ptr()? {
        let n = a.u32()? as usize;
        Some(from_wide(&a.raw(n)?).split('\0').filter(|t| !t.is_empty()).map(|t| t.to_string()).collect())
    } else {
        None
    };
    a.u32()?;
    let account = if a.ptr()? { Some(text(a)?) } else { None };
    if a.ptr()? {
        let n = a.u32()? as usize;
        a.raw(n)?;
    }
    a.u32()?;
    Ok(Wish { kind, start, error, path, group, wants_tag, needs, account, title: None })
}

fn check(w: &Windows, m: &Machine, name: &str, x: &Wish, old: u32) -> u32 {
    let kind = if x.kind == SAME { old } else { x.kind };
    let driver = matches!(kind, 1 | 2 | 8);
    let program = matches!(kind & !0x100, 0x10 | 0x20 | 0x50 | 0x60 | 0xd0 | 0xe0);
    match () {
        _ if !driver && !program => INVALID_PARAMETER,
        _ if x.start != SAME && (x.start > 4 || x.start < 2 && !driver) => INVALID_PARAMETER,
        _ if x.error != SAME && x.error > 3 => INVALID_PARAMETER,
        _ if x.wants_tag && x.group.as_ref().is_none_or(|g| g.is_empty()) => INVALID_PARAMETER,
        _ if program && x.account.as_ref().is_some_and(|a| token::Token::of_service(m, a, name).is_none()) => {
            NO_ACCOUNT
        }
        _ if x.title.as_ref().is_some_and(|t| {
            all(w).iter().any(|i| {
                !i.name.eq_ignore_ascii_case(name)
                    && (i.title.eq_ignore_ascii_case(t) || i.name.eq_ignore_ascii_case(t))
            })
        }) =>
        {
            TITLE_EXISTS
        }
        _ => 0,
    }
}

fn write_down(w: &mut Windows, m: &mut Machine, k: u32, x: &Wish) {
    for (n, v) in [("Type", x.kind), ("Start", x.start), ("ErrorControl", x.error)] {
        if v != SAME {
            w.write_value(m, k, n, DWORD, v.to_le_bytes().to_vec())
        }
    }
    let texts = [
        ("ImagePath", EXPAND, &x.path),
        ("DisplayName", SZ, &x.title),
        ("Group", SZ, &x.group),
        ("ObjectName", SZ, &x.account),
    ];
    for (n, kind, v) in texts {
        if let Some(v) = v.as_ref().filter(|v| !v.is_empty()) {
            w.write_value(m, k, n, kind, wide0(v))
        }
    }
    if let Some(all) = &x.needs {
        let (groups, services): (Vec<&String>, Vec<&String>) = all.iter().partition(|n| n.starts_with('+'));
        for (n, list) in [("DependOnService", services), ("DependOnGroup", groups)] {
            if !list.is_empty() {
                let b = list.iter().flat_map(|t| wide0(t.trim_start_matches('+'))).chain([0, 0]).collect();
                w.write_value(m, k, n, MULTI, b)
            }
        }
    }
}

fn call(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let o = Ndr::new();
    let nothing = |e: u32| Ndr::new().raw(&[0; 20]).u32(e);
    // opnums 23 to 38 are mostly the ANSI forms of the earlier calls
    let ansi = matches!(op, 23..=34 | 36 | 38 | 41 | 44 | 50);
    let text = |a: &mut In| if ansi { a.ansi() } else { a.text() };
    let write = |o: Ndr, s: &str| if ansi { o.ansi(s) } else { o.text(s) };
    let letters = |s: &str| if ansi { [s.as_bytes(), &[0]].concat() } else { to_wide(&format!("{s}\0")) };
    match op {
        0 => {
            let h = a.handle()?;
            let old = w.rpc.remove(&h);
            if let Some(Held::Service(n, _)) = &old {
                w.maybe_gone(m, n)
            }
            return Ok(nothing(if old.is_some() { 0 } else { INVALID_HANDLE }));
        }
        15 | 27 | 64 => {
            if op != 64 && a.ptr()? {
                text(a)?;
            }
            let base = if a.ptr()? { text(a)? } else { "ServicesActive".into() };
            let access = a.u32()?;
            // SC_MANAGER_CONNECT is always implied
            let want = access | 1;
            let e = match w.judge(m, &services::manager_sd(m), want, &services::MANAGER, 0) {
                _ if base.eq_ignore_ascii_case("ServicesFailed") => NO_DATABASE,
                _ if !base.eq_ignore_ascii_case("ServicesActive") => INVALID_NAME,
                Ok(got) => return Ok(o.raw(&w.rpc.add(Held::Services(got))).u32(0)),
                Err(_) => ACCESS_DENIED,
            };
            if e == ACCESS_DENIED && secure::widen(&services::MANAGER, access) & MAKE != 0 {
                m.event(What::Process { text: "tried to create services, access denied".into() })
            }
            return Ok(nothing(e));
        }
        _ => {}
    }
    let h = a.handle()?;
    let held = w.rpc.get(&h).cloned();
    let (service, manager, access) = match &held {
        Some(Held::Service(n, access)) => (info(w, n), false, *access),
        Some(Held::Services(access)) => (None, true, *access),
        Some(Held::Status(n, pid)) if op == 7 => {
            let mut s = [0; 7];
            for x in &mut s {
                *x = a.u32()?
            }
            return Ok(o.u32(w.told_status(m, *pid, &n.clone(), s)));
        }
        Some(Held::NewServices(x @ Listener { got: Some(got), .. })) if op == 48 => return Ok(heard(x, got)),
        Some(Held::NewServices(x)) if op == 49 => {
            let o = nothing(x.got.is_some() as u32).u32(0);
            w.rpc.remove(&h);
            return Ok(o);
        }
        _ => (None, false, 0),
    };
    let may = |right: u32| access & right == right;
    match (op, service) {
        (16 | 28, _) if manager => {
            let name = text(a)?;
            let want = a.u32()?;
            if name.is_empty() || name.len() > 256 || name.contains(['/', '\\']) {
                return Ok(nothing(INVALID_NAME));
            }
            let Some(i) = info(w, &name) else { return Ok(nothing(NO_SERVICE)) };
            let got = w.judge(m, &services::sd(w, m, &i.name), want, &services::ONE, 0);
            m.event(What::Process {
                text: format!("opens the service {name}{}", if got.is_ok() { "" } else { ", access denied" }).into(),
            });
            Ok(match got {
                Ok(got) => o.raw(&w.rpc.add(Held::Service(i.name.as_str().into(), got))).u32(0),
                Err(_) => nothing(ACCESS_DENIED),
            })
        }
        (54, _) if manager => {
            let name = a.text()?;
            let pid = m.pid();
            if !w.services.hosts().any(|p| *p == pid) {
                return Ok(nothing(NO_CONTROLLER));
            }
            Ok(o.raw(&w.rpc.add(Held::Status(name.as_str().into(), pid))).u32(0))
        }
        // I_ScValidatePnPService: returns the number that addresses a running service in device and
        // power notifications
        (53, _) if manager => {
            let name = a.text()?;
            let i = info(w, &name);
            let e = match &i {
                None => NO_SERVICE,
                Some(i) if !i.runs() => NOT_ACTIVE,
                _ => 0,
            };
            Ok(o.u64(if e == 0 { services::number_of(&name) } else { 0 }).u32(e))
        }
        // I_ScSendPnPMessage: a device or power notification for the service with that number
        (52, _) if manager => {
            let number = a.u64()?;
            let (control, kind, len) = (a.u32()?, a.u32()?, a.u32()?);
            let data = if a.ptr()? {
                let n = a.u32()?;
                a.raw(n.min(0x1000) as usize)?.to_vec()
            } else {
                vec![]
            };
            if data.len() != len as usize {
                return Ok(o.u32(0).u32(INVALID_PARAMETER));
            }
            match w.news_for(m, number, control, (kind, data), h) {
                Some(e) => Ok(o.u32(0).u32(e)),
                None => Err(No::Later(h)),
            }
        }
        (12 | 24 | 44 | 45 | 60, _) if manager => make(w, m, a, may(MAKE), &text),
        (3, _) if manager => Ok(if may(LOCK) {
            o.raw(&w.rpc.add(Held::Status("".into(), m.pid()))).u32(0)
        } else {
            nothing(ACCESS_DENIED)
        }),
        (18 | 30, _) if manager => {
            let len = a.u32()?;
            let e = match () {
                _ if !may(ASK_LOCK) => ACCESS_DENIED,
                _ if len < 20 => INSUFFICIENT_BUFFER,
                _ => 0,
            };
            let o = o.u32(0).ptr(e == 0).u32(0);
            Ok(if e == 0 { write(o, "") } else { o }.u32(20).u32(e))
        }
        (20 | 32, _) | (21 | 33, _) if manager => {
            let name = text(a)?;
            let len = a.u32()?;
            let found = if matches!(op, 20 | 32) {
                info(w, &name).map(|i| i.title)
            } else {
                all(w).into_iter().find(|i| i.title.eq_ignore_ascii_case(&name)).map(|i| i.name)
            };
            Ok(match found {
                None => write(o, "").u32(len).u32(NO_SERVICE),
                Some(t) if t.len() as u32 >= len => write(o, "").u32(t.len() as u32).u32(INSUFFICIENT_BUFFER),
                Some(t) => write(o, &t).u32(t.len() as u32).u32(0),
            })
        }
        (14 | 26 | 35, _) if manager => {
            let (kind, state, len) = (a.u32()?, a.u32()?, a.u32()? as usize);
            let from = if a.ptr()? { a.u32()? } else { 0 };
            let group = if op == 35 && a.ptr()? { Some(text(a)?) } else { None };
            Ok(match these(w, group) {
                _ if !may(LIST) => no_list(len, ACCESS_DENIED),
                Some(all) => list(all, kind, state, len, from, false, &letters),
                None => no_list(len, NO_SERVICE),
            })
        }
        (41 | 42, _) if manager => {
            if a.u32()? != 0 {
                return Ok(o.u32(0).u32(0).u32(0).ptr(false).u32(INVALID_LEVEL));
            }
            let (kind, state, len) = (a.u32()?, a.u32()?, a.u32()? as usize);
            let from = if a.ptr()? { a.u32()? } else { 0 };
            // no name means all services, an empty name those without a group
            let group = if a.ptr()? { Some(text(a)?) } else { None };
            Ok(match these(w, group) {
                _ if !may(LIST) => no_list(len, ACCESS_DENIED),
                Some(all) => list(all, kind, state, len, from, true, &letters),
                None => no_list(len, NO_SERVICE),
            })
        }
        (1 | 50 | 51, Some(i)) => {
            let control = a.u32()?;
            let need = match control {
                1 => 0x20,
                2 | 3 | 6..=10 => 0x40,
                4 => 0x80,
                128..=255 => 0x100,
                _ => 0,
            };
            let long = op != 1;
            let answer = move |status: &[u8], e: u32| {
                if long {
                    Ndr::new().u32(1).ptr(true).raw(&status[..36]).u32(e)
                } else {
                    Ndr::new().raw(&status[..28]).u32(e)
                }
            };
            if !may(need) {
                m.event(What::Process {
                    text: format!("tried to send the service {} control {control}, access denied", i.name).into(),
                });
                return Ok(answer(&[0; 36], ACCESS_DENIED));
            }
            match w.control_service(m, &i.name, control, h) {
                Some(e) => Ok(answer(&info(w, &i.name).map_or(vec![0; 36], |i| i.status()), e)),
                None if long => {
                    Err(No::Unknown("a control with a reason is not supported for a service that runs here".into()))
                }
                None => Err(No::Later(h)),
            }
        }
        (2, Some(i)) => {
            let e = remove(w, m, &i.name, may(DELETE));
            Ok(o.u32(e))
        }
        (19 | 31, Some(i)) => {
            if !may(START) {
                m.event(What::Process { text: format!("tried to start the service {}, access denied", i.name).into() });
                return Ok(o.u32(ACCESS_DENIED));
            }
            let n = a.u32()? as usize;
            let mut args = vec![];
            if a.ptr()? {
                if a.u32()? as usize != n || n > 0x400 {
                    return Err(No::Garbled);
                }
                let there = (0..n).map(|_| a.ptr()).collect::<Result<Vec<_>, _>>()?;
                for t in there {
                    args.push(if t { text(a)? } else { String::new() })
                }
            }
            m.event(What::Process { text: format!("starts the service {}", i.name).into() });
            match w.start_service(m, &i.name, args, Some(h), 0)? {
                Ok(true) => Ok(o.u32(0)),
                Ok(false) => Err(No::Later(h)),
                Err(e) => Ok(o.u32(e)),
            }
        }
        (11 | 23, Some(i)) => change(w, m, a, &i, may(CHANGE), &text),
        (36 | 37, Some(i)) => {
            if !may(CHANGE) {
                m.event(What::Process {
                    text: format!("tried to change the service {}, access denied", i.name).into(),
                });
                return Ok(o.u32(ACCESS_DENIED));
            }
            Ok(o.u32(change_more(w, m, a, &i, &text)?))
        }
        (4, Some(i)) => {
            let (what, len) = (a.u32()?, a.u32()?);
            let need = if what & 7 != 0 { READ_SD } else { 0 } | if what & 8 != 0 { 0x100_0000 } else { 0 };
            let b = services::sd(w, m, &i.name).bytes(what & 0x1f);
            let e = match () {
                _ if what & 0x1f == 0 => INVALID_PARAMETER,
                _ if !may(need) => ACCESS_DENIED,
                _ if b.len() as u32 > len => INSUFFICIENT_BUFFER,
                _ => 0,
            };
            let need = if matches!(e, 0 | INSUFFICIENT_BUFFER) { b.len() as u32 } else { 0 };
            let b = if e == 0 { b } else { vec![] };
            Ok(o.sized(&Bytes(b).to(len.min(0x4_0000) as usize).0).u32(need).u32(e))
        }
        (5, Some(i)) => {
            let what = a.u32()?;
            let n = a.u32()? as usize;
            let new = secure::Sd::read(&a.raw(n)?);
            let need = if what & 3 != 0 { 0x8_0000 } else { 0 }
                | if what & 4 != 0 { 0x4_0000 } else { 0 }
                | if what & 8 != 0 { 0x100_0000 } else { 0 };
            let Some(new) = new.filter(|_| what & 0x1f != 0) else { return Ok(o.u32(INVALID_PARAMETER)) };
            if !may(need) {
                return Ok(o.u32(ACCESS_DENIED));
            }
            let sd =
                match secure::changed(&services::sd(w, m, &i.name), &new, what & 0x1f, &w.acting(m), &services::ONE) {
                    Ok(sd) => sd,
                    Err(Out::St(st::INVALID_OWNER)) => return Ok(o.u32(1307)),
                    Err(_) => return Ok(o.u32(INVALID_PARAMETER)),
                };
            let k = w.reg.make(&format!("{ROOT}\\{}\\Security", i.name));
            w.write_value(m, k, "Security", 3, sd.bytes(0x1f));
            Ok(o.u32(0))
        }
        (6, Some(i)) => {
            Ok(if may(STATE) { o.raw(&i.status()[..28]).u32(0) } else { o.raw(&[0; 28]).u32(ACCESS_DENIED) })
        }
        (40, Some(i)) => {
            let (level, len) = (a.u32()?, a.u32()?);
            let b = i.status();
            Ok(match level {
                _ if !may(STATE) => o.sized(&vec![0; len.min(8192) as usize]).u32(0).u32(ACCESS_DENIED),
                0 if len >= 36 => o.u32(len.min(8192)).raw(&Bytes(b).to(len.min(8192) as usize).0).u32(36).u32(0),
                0 => o.sized(&vec![0; len as usize]).u32(36).u32(INSUFFICIENT_BUFFER),
                _ => o.sized(&vec![0; len.min(8192) as usize]).u32(0).u32(INVALID_LEVEL),
            })
        }
        (17 | 29, Some(i)) => {
            let len = a.u32()? as usize;
            let needs = i.needs.iter().map(|n| format!("{n}/")).collect::<String>();
            let texts = [&i.path, &i.group, &needs, &i.account, &i.title];
            let need = 64 + texts.iter().map(|t| letters(t).len() + 2).sum::<usize>();
            let e = match () {
                _ if !may(READ_CONFIG) => ACCESS_DENIED,
                _ if len < need => INSUFFICIENT_BUFFER,
                _ => 0,
            };
            let mut o = o.u32s(&[i.kind, i.start, i.error]);
            for (n, _) in texts.iter().enumerate() {
                if n == 2 {
                    o = o.u32(i.tag)
                }
                o = o.ptr(e == 0)
            }
            if e == 0 {
                for t in texts {
                    o = write(o, t)
                }
            }
            Ok(o.u32(if e == ACCESS_DENIED { 0 } else { need as u32 }).u32(e))
        }
        (38 | 39, Some(i)) => {
            let (level, len) = (a.u32()?, a.u32()? as usize);
            let b = more_of(w, m, &i, level, &letters);
            let e = match &b {
                _ if !may(READ_CONFIG) => ACCESS_DENIED,
                None => INVALID_LEVEL,
                Some(b) if b.len() > len => INSUFFICIENT_BUFFER,
                _ => 0,
            };
            let need = b.as_ref().filter(|_| matches!(e, 0 | INSUFFICIENT_BUFFER)).map_or(0, |b| b.len());
            let b = b.filter(|_| e == 0).unwrap_or_default();
            Ok(o.sized(&Bytes(b).to(len.min(8192)).0).u32(need as u32).u32(e))
        }
        (56, Some(i)) => match a.u32()? {
            _ if !may(READ_CONFIG) => Ok(o.u32s(&[8, 8, 0]).u32(INVALID_LEVEL)),
            8 => {
                if i.listed {
                    w.partial(m, "the events that start or stop Windows services are not reported")
                }
                Ok(o.u32s(&[8, 8]).ptr(true).u32s(&[0, 0, 0]).u32(0))
            }
            n => Err(No::Unknown(format!("unsupported setting {n}"))),
        },
        (55, Some(i)) => {
            let level = a.u32()?;
            if !matches!(level, 2..=4) {
                return Err(No::Unknown("".into()));
            }
            let marked =
                w.reg.find(&format!("{ROOT}\\{}", i.name)).is_some_and(|k| w.reg.value(k, "DeleteFlag").is_some());
            if marked || !may(STATE) {
                return Ok(o.u32(level).ptr(true).u64(0).u32(if marked { DELETED } else { ACCESS_DENIED }));
            }
            let name = Windows::service_news(&i.name, level);
            w.own_state(name);
            if level == 3 && !w.wnf.contains_key(&name) {
                w.wnf.insert(name, (1, (1u32 << (i.now.state - 1)).to_le_bytes().to_vec().into()));
            }
            Ok(o.u32(level).ptr(true).u64(name).u32(0))
        }
        (13 | 25, Some(i)) => {
            let (state, len) = (a.u32()?, a.u32()? as usize);
            if !may(DEPENDENTS) {
                return Ok(o.sized(&vec![0; len.min(0x4_0000)]).u32(0).u32(0).u32(ACCESS_DENIED));
            }
            let on = all(w).into_iter().filter(|x| x.needs.iter().any(|n| n.eq_ignore_ascii_case(&i.name))).collect();
            Ok(list_of(on, 0x13b, state, len, 0, false, &letters).0)
        }
        (8, _) => {
            w.rpc.remove(&h);
            Ok(nothing(0))
        }
        (55, None) => Ok(o.u32(a.u32()?).ptr(true).u64(0).u32(INVALID_HANDLE)),
        (47, _) => listen(w, m, a, manager, may(LIST)),
        (_, None) if !manager => Ok(if matches!(op, 16 | 28) {
            nothing(INVALID_HANDLE)
        } else {
            return Err(No::Unknown("with an invalid handle".into()));
        }),
        _ => Err(No::Unknown("".into())),
    }
}

pub fn create(w: &mut Windows, m: &mut Machine, name: &str, mut x: Wish, may: bool) -> u32 {
    let path = x.path.clone().unwrap_or_default();
    (x.title, x.account) = (x.title.or(Some(name.into())), x.account.or(Some("LocalSystem".into())));
    let old = info(w, name);
    let e = match &old {
        _ if !may => ACCESS_DENIED,
        _ if name.is_empty() || name.len() > 256 || name.contains(['/', '\\']) => INVALID_NAME,
        _ if path.is_empty() => INVALID_PARAMETER,
        Some(i)
            if w.reg.find(&format!("{ROOT}\\{}", i.name)).is_some_and(|k| w.reg.value(k, "DeleteFlag").is_some()) =>
        {
            DELETED
        }
        Some(_) => EXISTS,
        None => check(w, m, name, &x, x.kind),
    };
    if e != 0 {
        let why = if e == ACCESS_DENIED { "access denied".to_string() } else { format!("error {e}") };
        m.event(What::Process { text: format!("tried to create the service {name} ({path}), {why}").into() });
        return e;
    }
    if matches!(x.kind, 1 | 2 | 8) {
        x.account = None
    }
    let start = ["at boot", "at system start", "automatically", "on demand", "never"][x.start as usize];
    m.event(What::Process { text: format!("created the service {name}: {path}, starts {start}").into() });
    let k = w.reg.make(&format!("{ROOT}\\{name}"));
    write_down(w, m, k, &x);
    if x.wants_tag {
        w.write_value(m, k, "Tag", DWORD, 1u32.to_le_bytes().to_vec())
    }
    w.tell_of_service(m, MADE, &format!("/{name}"));
    0
}

pub fn alter(w: &mut Windows, m: &mut Machine, i: &Info, x: &Wish, may: bool) -> u32 {
    if !may {
        m.event(What::Process { text: format!("tried to change the service {}, access denied", i.name).into() });
        return ACCESS_DENIED;
    }
    let e = check(w, m, &i.name, x, i.kind);
    if e == 0 {
        let k = w.reg.make(&format!("{ROOT}\\{}", i.name));
        let what = x.path.as_ref().map_or(String::new(), |p| format!(": {p}"));
        m.event(What::Process { text: format!("changed the service {}{what}", i.name).into() });
        write_down(w, m, k, x)
    }
    e
}

pub fn remove(w: &mut Windows, m: &mut Machine, name: &str, may: bool) -> u32 {
    if !may {
        m.event(What::Process { text: format!("tried to delete the service {name}, access denied").into() });
        return ACCESS_DENIED;
    }
    let Some(k) = w.reg.find(&format!("{ROOT}\\{name}")) else { return NO_SERVICE };
    if w.reg.value(k, "DeleteFlag").is_some() {
        return DELETED;
    }
    m.event(What::Process { text: format!("deleted the service {name}").into() });
    w.write_value(m, k, "DeleteFlag", DWORD, 1u32.to_le_bytes().to_vec());
    let news = Windows::service_news(name, 3);
    if w.wnf.contains_key(&news) {
        w.publish(m, news, 0x200u32.to_le_bytes().to_vec())
    }
    0
}

/// `SERVICE_NOTIFY_CREATED` and `SERVICE_NOTIFY_DELETED`.
const MADE: u32 = 0x80;
pub const GONE: u32 = 0x100;

#[derive(Clone, Debug, Keep)]
pub struct Listener {
    pub pid: u32,
    tid: u32,
    level: u32,
    mask: u32,
    places: [u8; 32],
    got: Option<(u32, String)>,
}

fn listen(w: &mut Windows, m: &mut Machine, a: &mut In, manager: bool, may: bool) -> Result<Ndr, No> {
    let level = a.u32()?;
    if a.u32()? != level || !matches!(level, 1 | 2) || !a.ptr()? {
        return Err(No::Garbled);
    }
    let (tid, mask) = (a.u64()? as u32, a.u32()?);
    let places = a.raw(32)?.try_into().unwrap();
    let e = match () {
        _ if !manager || mask & 0x7f != 0 => INVALID_HANDLE,
        _ if mask & (MADE | GONE) == 0 => INVALID_PARAMETER,
        _ if !may => ACCESS_DENIED,
        _ if w.tasks.get(&tid).is_none_or(|t| t.pid != m.pid()) => INVALID_PARAMETER,
        _ => 0,
    };
    let x = Listener { pid: m.pid(), tid, level, mask, places, got: None };
    let h = if e == 0 { w.rpc.add(Held::NewServices(x)) } else { [0; 20] };
    Ok(Ndr::new().raw(&[0; 16]).u32(0).raw(&h).u32(e))
}

fn heard(x: &Listener, (what, name): &(u32, String)) -> Ndr {
    let o = Ndr::new().ptr(true).u32(1).u32(1).u32(x.level).u32(x.level).ptr(true);
    let o = o.u64(x.tid as u64).u32(x.mask).raw(&x.places).raw(&[0; 36]).u32(0).u32(0);
    if x.level == 2 { o.u32(*what).ptr(true).text(name) } else { o }.u32(0)
}

impl Windows {
    pub fn tell_of_service(&mut self, m: &mut Machine, what: u32, name: &str) {
        for id in self.rpc.which(|h| matches!(h, Held::NewServices(x) if x.mask & what != 0)) {
            let Some(Held::NewServices(mut x)) = self.rpc.get(&id).cloned() else { continue };
            if x.got.is_some() {
                self.partial(
                    m,
                    "a program that watches for new services is only notified of the first one until it asks again",
                );
                continue;
            }
            x.got = Some((what, name.into()));
            let place = |at: usize| u64::from_le_bytes(x.places[at..at + 8].try_into().unwrap());
            let narrow = self.procs.get(&x.pid).is_some_and(|p| p.bits == 32);
            let routine = if narrow { ((place(0) as u32 as u64) << 2).wrapping_neg() } else { place(0) };
            self.queue_apc(m, x.tid, Apc { routine, args: [place(16), 0, 0], special: false });
            self.rpc.put(&id, Held::NewServices(x))
        }
    }
}

fn make(
    w: &mut Windows,
    m: &mut Machine,
    a: &mut In,
    may: bool,
    text: &dyn Fn(&mut In) -> Result<String, No>,
) -> Result<Ndr, No> {
    let name = text(a)?;
    let title = if a.ptr()? { Some(text(a)?) } else { None };
    let (access, numbers) = (a.u32()?, [a.u32()?, a.u32()?, a.u32()?]);
    let path = text(a)?;
    let mut x = wish(a, text, Some(path), numbers)?;
    x.title = title;
    let tag = x.wants_tag;
    let e = create(w, m, &name, x, may);
    let got = secure::widen(&services::ONE, access & !secure::MOST)
        | if access & secure::MOST != 0 { services::ONE[3] } else { 0 };
    let h = if e == 0 { w.rpc.add(Held::Service(name.as_str().into(), got)) } else { [0; 20] };
    let o = if tag { Ndr::new().ptr(true).u32(1) } else { Ndr::new().ptr(false) };
    Ok(o.raw(&h).u32(e))
}

fn change(
    w: &mut Windows,
    m: &mut Machine,
    a: &mut In,
    i: &Info,
    may: bool,
    text: &dyn Fn(&mut In) -> Result<String, No>,
) -> Result<Ndr, No> {
    let numbers = [a.u32()?, a.u32()?, a.u32()?];
    let path = if a.ptr()? { Some(text(a)?) } else { None };
    let mut x = wish(a, text, path, numbers)?;
    x.title = if a.ptr()? { Some(text(a)?) } else { None };
    let e = alter(w, m, i, &x, may);
    Ok(if x.wants_tag { Ndr::new().ptr(true).u32(i.tag) } else { Ndr::new().ptr(false) }.u32(e))
}

fn list_bytes(t: &str) -> Vec<u8> {
    t.split('\0').filter(|t| !t.is_empty()).flat_map(wide0).chain([0, 0]).collect()
}

fn change_more(
    w: &mut Windows,
    m: &mut Machine,
    a: &mut In,
    i: &Info,
    text: &dyn Fn(&mut In) -> Result<String, No>,
) -> Result<u32, No> {
    let level = a.u32()?;
    if a.u32()? != level {
        return Err(No::Garbled);
    }
    if !a.ptr()? {
        return Ok(if level <= 12 { 0 } else { INVALID_LEVEL });
    }
    let k = w.reg.make(&format!("{ROOT}\\{}", i.name));
    let number = |n| [(n, DWORD)];
    let (name, kind, data) = match level {
        1 => match a.ptr()? {
            false => return Ok(0),
            true => ("Description", SZ, wide0(&text(a)?)),
        },
        2 => {
            let (reset, reboot, command, count, list) = (a.u32()?, a.ptr()?, a.ptr()?, a.u32()?, a.ptr()?);
            for (there, name) in [(reboot, "RebootMessage"), (command, "FailureCommand")] {
                if there {
                    let t = text(a)?;
                    w.write_value(m, k, name, SZ, wide0(&t))
                }
            }
            if !list {
                return Ok(0);
            }
            let n = a.u32()?;
            if n != count || n > 1024 {
                return Err(No::Garbled);
            }
            let mut b = Bytes::new().u32(reset).u32(reboot as u32).u32(command as u32).u32(n).u32(20);
            for _ in 0..n * 2 {
                b = b.u32(a.u32()?)
            }
            ("FailureActions", 3, b.0)
        }
        3 | 4 | 5 | 7 | 12 => {
            let v = a.u32()?;
            let [(name, kind)] = number(match level {
                3 => "DelayedAutostart",
                4 => "FailureActionsOnNonCrashFailures",
                5 => "ServiceSidType",
                7 => "PreshutdownTimeout",
                _ => "LaunchProtected",
            });
            if level == 3 && v != 0 && i.start != 2 {
                return Ok(INVALID_PARAMETER);
            }
            if level == 5 && !matches!(v, 0 | 1 | 3) {
                return Ok(INVALID_PARAMETER);
            }
            (name, kind, v.to_le_bytes().to_vec())
        }
        6 => {
            let _ = a.u32()?;
            if !a.ptr()? {
                return Ok(0);
            }
            let n = a.u32()? as usize;
            ("RequiredPrivileges", MULTI, list_bytes(&from_wide(&a.raw(n)?)))
        }
        8 => {
            w.partial(m, "the events that start or stop a service are not stored");
            return Ok(0);
        }
        9 => return Ok(0),
        _ => return Ok(INVALID_LEVEL),
    };
    w.write_value(m, k, name, kind, data);
    m.event(What::Process { text: format!("changed {name} of the service {}", i.name).into() });
    Ok(0)
}

fn more_of(
    w: &mut Windows,
    m: &mut Machine,
    i: &Info,
    level: u32,
    letters: &dyn Fn(&str) -> Vec<u8>,
) -> Option<Vec<u8>> {
    let k = w.reg.find(&format!("{ROOT}\\{}", i.name))?;
    let bytes = |n: &str| w.reg.value(k, n).map(|v| v.data.to_vec());
    let number = |n: &str| bytes(n).and_then(|b| Some(u32::from_le_bytes(b.get(..4)?.try_into().ok()?)));
    let words = |n: &str| bytes(n).map(|b| from_wide(&b).trim_end_matches('\0').to_string());
    let one = |v: u32| Some(v.to_le_bytes().to_vec());
    match level {
        1 => {
            let t = words("Description").unwrap_or_default();
            let t = if t.starts_with('@') { m.said(&t).unwrap_or(t) } else { t };
            Some(if t.is_empty() { vec![0; 4] } else { Bytes::new().u32(4).raw(&letters(&t)).0 })
        }
        2 => {
            let b = bytes("FailureActions").filter(|b| b.len() >= 20).unwrap_or(vec![0; 20]);
            let n = u32::from_le_bytes(b[12..16].try_into().unwrap()).min((b.len() as u32 - 20) / 8);
            let list = &b[20..20 + n as usize * 8];
            let mut out = Bytes::new().raw(&b[..4]).u32(0).u32(0).u32(n).u32(if n == 0 { 0 } else { 20 }).raw(list);
            for (at, name) in [(4, "RebootMessage"), (8, "FailureCommand")] {
                if let Some(t) = words(name).filter(|t| !t.is_empty()) {
                    let place = out.0.len() as u32;
                    out.put32(at, place);
                    out = out.raw(&letters(&t))
                }
            }
            Some(out.0)
        }
        3 => one(number("DelayedAutostart").unwrap_or(0)),
        4 => one(number("FailureActionsOnNonCrashFailures").unwrap_or(0)),
        5 => one(number("ServiceSidType").unwrap_or(0)),
        6 => {
            let list = words("RequiredPrivileges").unwrap_or_default();
            let names: Vec<u8> = list.split('\0').filter(|t| !t.is_empty()).flat_map(letters).collect();
            Some(if names.is_empty() { vec![0; 4] } else { Bytes::new().u32(4).raw(&names).raw(&letters("")).0 })
        }
        7 => one(number("PreshutdownTimeout").unwrap_or(10_000)),
        8 => Some(vec![0; 12]),
        9 => Some(vec![0; 4]),
        12 => one(number("LaunchProtected").unwrap_or(0)),
        _ => None,
    }
}

fn these(w: &Windows, group: Option<String>) -> Option<Vec<Info>> {
    let all = all(w);
    let Some(g) = group else { return Some(all) };
    let order = w
        .reg
        .find(r"\Registry\Machine\SYSTEM\CurrentControlSet\Control\ServiceGroupOrder")
        .and_then(|k| w.reg.value(k, "List"));
    let listed = order.is_some_and(|v| from_wide(&v.data).split('\0').any(|x| x.eq_ignore_ascii_case(&g)));
    let mine: Vec<Info> = all.into_iter().filter(|i| i.group.eq_ignore_ascii_case(&g)).collect();
    (g.is_empty() || listed || !mine.is_empty()).then_some(mine)
}

fn no_list(len: usize, e: u32) -> Ndr {
    Ndr::new().sized(&vec![0; len.min(0x4_0000)]).u32(0).u32(0).ptr(true).u32(0).u32(e)
}

fn list(
    all: Vec<Info>,
    kind: u32,
    state: u32,
    len: usize,
    from: u32,
    long: bool,
    letters: &dyn Fn(&str) -> Vec<u8>,
) -> Ndr {
    if kind == 0 || kind & !0x3ff != 0 || !matches!(state, 1..=3) {
        return no_list(len, INVALID_PARAMETER);
    }
    list_of(all, kind, state, len, from, long, letters).1
}

/// `ENUM_SERVICE_STATUS` entries, or the form with the process: fixed-size parts first, their
/// strings behind all of them. `from` is the index at which the caller resumes.
fn list_of(
    all: Vec<Info>,
    kind: u32,
    state: u32,
    len: usize,
    from: u32,
    long: bool,
    letters: &dyn Fn(&str) -> Vec<u8>,
) -> (Ndr, Ndr) {
    let len = len.min(0x4_0000);
    let one = if long { 44 } else { 36 };
    let fits = |i: &Info| i.kind & kind != 0 && state & if i.runs() { 1 } else { 2 } != 0;
    let (mut b, mut end, mut n, mut missing) = (vec![0; len], len, 0, 0);
    for i in all.into_iter().filter(fits).skip(from as usize) {
        let (name, title) = (letters(&i.name), letters(&i.title));
        let texts = name.len() + title.len();
        if missing != 0 || (n + 1) * one + texts > end {
            missing += one + texts;
            continue;
        }
        end -= texts;
        b[end..end + title.len()].copy_from_slice(&title);
        b[end + title.len()..end + texts].copy_from_slice(&name);
        let head = Bytes::new().u32((end + title.len()) as u32).u32(end as u32).raw(&i.status()[..one - 8]).0;
        b[n * one..(n + 1) * one].copy_from_slice(&head);
        n += 1
    }
    let e = if missing != 0 { MORE_DATA } else { 0 };
    let o = || Ndr::new().sized(&b).u32(missing as u32).u32(n as u32);
    (o().u32(e), o().ptr(true).u32(if missing != 0 { from + n as u32 } else { 0 }).u32(e))
}
