//! Window stations and desktops, and the atoms for messages, clipboard formats and window classes.

use super::obj::Walk;
use super::*;
use pretend_keep::Keep;

pub const CALLS: &[(&str, Call)] = &[
    ("UserGetProcessWindowStation", |w, m, _| Err(Out::Raw(w.seat(m).0))),
    ("UserSetProcessWindowStation", |w, m, a| {
        if !w.is_a(m, a[0], "WindowStation") {
            return fail(w, m, INVALID_HANDLE);
        }
        w.proc(m).seat.0 = a[0];
        Err(Out::Raw(1))
    }),
    ("UserOpenWindowStation", |w, m, a| {
        let at = attr(m, a[0])?;
        let id = match w.named(m, &at) {
            Ok(Walk::Is(id)) if matches!(w.ob(id), Some(Ob::Station(_))) => id,
            _ => return fail(w, m, NOT_FOUND),
        };
        Err(Out::Raw(w.new_handle(m, id, a[1] as u32, at.flags)))
    }),
    ("UserCreateWindowStation", create_station),
    ("UserCloseWindowStation", |w, m, a| {
        if w.seat(m).0 == a[0] {
            return fail(w, m, BUSY);
        }
        close(w, m, a[0], "WindowStation")
    }),
    ("UserGetThreadDesktop", thread_desktop),
    ("UserSetThreadDesktop", |w, m, a| {
        if !w.is_a(m, a[0], "Desktop") {
            return fail(w, m, INVALID_HANDLE);
        }
        let tid = m.tid();
        if w.win.windows.values().any(|x| x.tid == tid) || w.win.hooks.iter().any(|h| h.tid == tid) {
            return fail(w, m, BUSY);
        }
        w.task(m).desktop = a[0];
        Err(Out::Raw(1))
    }),
    ("UserOpenDesktop", open_desktop),
    ("UserOpenInputDesktop", |w, m, a| {
        let id = w.gui.input;
        Err(Out::Raw(w.new_handle(m, id, a[2] as u32, if a[1] != 0 { OBJ_INHERIT } else { 0 })))
    }),
    ("UserCreateDesktopEx", create_desktop),
    ("UserSwitchDesktop", |w, m, a| {
        w.may_with_job(m, forbid::DESKTOPS)?;
        if !w.is_a(m, a[0], "Desktop") {
            return fail(w, m, INVALID_HANDLE);
        }
        let id = w.handle(m, a[0])?.obj;
        let name = w.objs.get(id).unwrap().name.clone();
        m.event(What::Process { text: format!("shows the desktop {name}").into() });
        w.gui.input = id;
        Err(Out::Raw(1))
    }),
    ("UserCloseDesktop", |w, m, a| {
        let pid = m.pid();
        if w.seat(m).1 == a[0] || w.tasks.values().any(|t| t.pid == pid && t.desktop == a[0]) {
            return fail(w, m, BUSY);
        }
        close(w, m, a[0], "Desktop")
    }),
    ("UserGetObjectInformation", object_information),
    ("UserBuildNameList", name_list),
    ("UserRegisterWindowMessage", |w, m, a| {
        let name = text(m, a[0])?;
        if name.is_empty() {
            return Err(Out::Raw(0));
        }
        Err(Out::Raw(w.gui.names.add(&name) as u64))
    }),
    ("UserGetClipboardFormatName", |w, m, a| {
        let Some(name) = w.gui.names.get(a[0] as u16) else { return fail(w, m, no_name(a[0])) };
        let room = (a[2] as u32 as usize).saturating_sub(1).saturating_mul(2);
        let b = to_wide(&name);
        let b = &b[..b.len().min(room)];
        if a[2] as u32 != 0 {
            m.cpu.write(a[1], &[b, &[0, 0]].concat())?;
        }
        Err(Out::Raw(b.len() as u64 / 2))
    }),
];

pub const NOT_FOUND: u32 = 2;
pub const GENERAL: u32 = 31;
pub const DENIED: u32 = 5;
pub const INVALID_HANDLE: u32 = 6;
pub const INVALID_PARAMETER: u32 = 87;
pub const NO_ROOM: u32 = 122;
pub const TOO_SMALL: u32 = 122;
pub const INVALID_NAME: u32 = 123;
pub const INVALID_FLAGS: u32 = 1004;
const BAD_PATH: u32 = 161;
pub const BUSY: u32 = 170;
pub const NOACCESS: u32 = 998;

pub fn no_name(n: u64) -> u32 {
    if (n as u16) < 0xc000 {
        INVALID_PARAMETER
    } else {
        INVALID_HANDLE
    }
}

#[derive(Clone, Keep)]
pub struct Names(BTreeMap<u16, Arc<str>>);
const FIRST_NAME: u16 = 0xc0a1;
/// Atoms the system registers at startup, from 0xc001 on. The order matters, because user32 knows
/// some by number.
const SYSTEM_NAMES: &str = "USER32|ObjectLink|OwnerLink|Native|Binary|FileName|FileNameW|NetworkName|DataObject|Embedded Object|Embed Source|\
Custom Link Source|Link Source|Object Descriptor|Link Source Descriptor|OleDraw|PBrush|MSDraw|Ole Private Data|Screen Picture|\
OleClipboardPersistOnFlush|MoreOlePrivateData|AdditionalFGBoostProp|Button|Edit|Static|ListBox|ScrollBar|ComboBox|MDIClient|ComboLBox|\
DDEMLEvent|DDEMLMom|DMGClass|DDEMLAnsiClient|DDEMLUnicodeClient|DDEMLAnsiServer|DDEMLUnicodeServer|IME|Ghost|SHELLHOOK|SysFrostedWindow|\
SysCP|SysDT|SysQOS|SysDDEI|SysWNDO|SysIMEL|SysLayer|SysDispAffinity|SysSwapChain|SysDCompHwndTargets|SysVisRgnTracker|SysDCompHwndBitmap|\
SysCompositionInputQueue|SysWndMargin|ACTIVATESHELLWINDOW|OTHERWINDOWCREATED|OTHERWINDOWDESTROYED|Message|SysShadow|OleMainThreadWndClass";
impl Default for Names {
    fn default() -> Names {
        Names(SYSTEM_NAMES.split('|').enumerate().map(|(i, n)| (0xc001 + i as u16, n.into())).collect())
    }
}

impl Names {
    pub fn add(&mut self, name: &str) -> u16 {
        self.find(name).unwrap_or_else(|| {
            let next = self.0.last_key_value().map_or(FIRST_NAME, |(k, _)| k.saturating_add(1).max(FIRST_NAME));
            self.0.insert(next, name.into());
            next
        })
    }

    pub fn find(&self, name: &str) -> Option<u16> {
        if let Some(n) = name.strip_prefix('#').and_then(|n| n.parse().ok()).filter(|n| (1..0xc000).contains(n)) {
            return Some(n);
        }
        self.0.iter().find(|(_, n)| n.eq_ignore_ascii_case(name)).map(|x| *x.0)
    }

    pub fn get(&self, n: u16) -> Option<Arc<str>> {
        self.0.get(&n).cloned()
    }
}

#[derive(Clone, Default, Keep)]
pub struct State {
    pub names: Names,
    station: u32,
    pub input: u32,
}

pub fn fail(w: &mut Windows, m: &mut Machine, error: u32) -> R {
    let teb = w.task(m).teb;
    m.cpu.poke(teb + 0x68, &error.to_le_bytes());
    let quiet =
        |w: &Windows| w.numbers.by.get(&w.current.0).and_then(|n| n.1).is_some_and(|r| gdi::QUIET.contains(&r.name));
    if w.proc(m).bits == 32 && !quiet(w) {
        m.cpu.poke(teb + 0x2034, &error.to_le_bytes());
    }
    Err(Out::Raw(0))
}

fn close(w: &mut Windows, m: &mut Machine, h: u64, kind: &str) -> R {
    if !w.is_a(m, h, kind) || w.close_in(m, m.pid(), h as u32).is_err() {
        return fail(w, m, INVALID_HANDLE);
    }
    Err(Out::Raw(1))
}

fn thread_desktop(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let tid = a[0] as u32;
    if tid == m.tid() {
        return Err(Out::Raw(w.seat(m).1));
    }
    let Some((pid, own)) = w.tasks.get(&tid).filter(|t| t.gui && !t.ended).map(|t| (t.pid, t.desktop)) else {
        return Err(Out::Raw(0));
    };
    let ours = w.seat(m).1;
    Err(Out::Raw(if pid == m.pid() && own != 0 { own } else { ours }))
}

fn named_desktop(w: &Windows, m: &Machine, at: &Attr) -> Result<(u32, String, Option<u32>), Out> {
    let id = w.handle(m, at.root as u64)?.obj;
    let all = kind_of!(w, id, Ob::Station(all) => all.clone())?;
    let name = at.name.clone().unwrap_or_default();
    let found = all.iter().find(|x| w.objs.get(**x).is_some_and(|o| o.name.eq_ignore_ascii_case(&name))).copied();
    Ok((id, name, found))
}

fn open_desktop(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let at = attr(m, a[0])?;
    match named_desktop(w, m, &at) {
        Ok((.., Some(id))) => Err(Out::Raw(w.new_handle(m, id, a[2] as u32, at.flags))),
        Ok((_, n, _)) if n.eq_ignore_ascii_case("Winlogon") => fail(w, m, DENIED),
        Ok(_) => fail(w, m, NOT_FOUND),
        Err(_) => fail(w, m, INVALID_HANDLE),
    }
}

fn create_desktop(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    w.may_with_job(m, forbid::DESKTOPS)?;
    let at = attr(m, a[0])?;
    let Ok((station, name, there)) = named_desktop(w, m, &at) else { return fail(w, m, INVALID_HANDLE) };
    if name.is_empty() {
        return fail(w, m, INVALID_NAME);
    }
    if name.contains('\\') {
        return fail(w, m, BAD_PATH);
    }
    let id = match there {
        Some(id) => id,
        None => {
            m.event(What::Process { text: format!("created the desktop {name}").into() });
            w.new_desktop(station, &name)
        }
    };
    Err(Out::Raw(w.new_handle(m, id, a[4] as u32, at.flags)))
}

fn create_station(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let at = attr(m, a[0])?;
    let t = w.own_token(m);
    let name = match at.name.as_deref().unwrap_or("").rsplit('\\').next().unwrap_or("") {
        "" => format!("Service-0x{:x}-{:x}$", t.logon >> 32, t.logon as u32),
        _ if !t.has(&token::sid(5, &[32, 544]), false) => return fail(w, m, DENIED),
        n => n.to_string(),
    };
    let folder = station_folder(t.session);
    let id = match w.walk(0, &format!(r"{folder}\{name}"), true) {
        Ok(Walk::Is(id)) if matches!(w.ob(id), Some(Ob::Station(_))) => id,
        _ => {
            m.event(What::Process { text: format!("created the window station {name}").into() });
            w.put_obj(&format!(r"{folder}\{name}"), Ob::Station(Default::default()))
        }
    };
    Err(Out::Raw(w.new_handle(m, id, a[1] as u32, at.flags)))
}

fn station_folder(session: u32) -> String {
    match session {
        0 => r"\Windows\WindowStations".into(),
        n => format!(r"\Sessions\{n}\Windows\WindowStations"),
    }
}

/// 1 `UOI_FLAGS`, 2 `UOI_NAME`, 3 `UOI_TYPE`, 4 `UOI_USER_SID`, 5 `UOI_HEAPSIZE`, 6 `UOI_IO`.
fn object_information(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, class, buf, size, needed, ..] = *a;
    let Ok(h) = w.handle(m, h) else { return Err(Out::Raw(0)) };
    let desktop = match w.ob(h.obj) {
        Some(Ob::Station(_)) => false,
        Some(Ob::Desktop) => true,
        _ => return fail(w, m, 1),
    };
    let wide = |t: &str| [to_wide(t), vec![0; 2]].concat();
    let b = match class as u32 {
        1 => Bytes::new().u32(h.inherit as u32).u32(0).u32((h.obj == w.gui.station) as u32).0,
        2 => wide(&w.objs.get(h.obj).unwrap().name),
        3 => wide(w.ob(h.obj).unwrap().type_name()),
        4 => token::logon_sid().bytes(),
        5 if desktop => Bytes::new().u32(20 * 1024).0,
        6 if desktop => Bytes::new().u32((w.gui.input == h.obj) as u32).0,
        5 | 6 => return fail(w, m, 1),
        _ => return fail(w, m, INVALID_PARAMETER),
    };
    if needed != 0 {
        m.cpu.write_u32(needed, b.len() as u32)?
    }
    if (size as u32 as usize) < b.len() {
        return fail(w, m, TOO_SMALL);
    }
    m.cpu.write(buf, &b)?;
    Err(Out::Raw(1))
}

fn name_list(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [station, size, buf, needed, ..] = *a;
    let names: Vec<Arc<str>> = if station == 0 {
        vec!["WinSta0".into()]
    } else {
        let id = w.handle(m, station)?.obj;
        let all = kind_of!(w, id, Ob::Station(all) => all.clone())?;
        all.iter().rev().filter_map(|x| w.objs.get(*x)).map(|o| o.name.clone()).collect()
    };
    let mut texts: Vec<u8> = names.iter().flat_map(|n| [to_wide(n), vec![0; 2]].concat()).collect();
    texts.extend([0, 0]);
    let b = Bytes::new().u32(texts.len() as u32 + 8).u32(names.len() as u32).raw(&texts).0;
    m.cpu.write_u32(needed, b.len() as u32)?;
    if (size as u32 as usize) < b.len() {
        return Ok(st::BUFFER_TOO_SMALL);
    }
    m.cpu.write(buf, &b)?;
    Ok(st::SUCCESS)
}

impl Windows {
    pub fn new_station(&mut self) {
        self.gui.station = self.put_obj(&format!(r"{}\WinSta0", station_folder(1)), Ob::Station(Default::default()));
        self.gui.input = self.new_desktop(self.gui.station, "Default");
        self.objs.get_mut(self.gui.input).unwrap().permanent = true
    }

    fn new_desktop(&mut self, station: u32, name: &str) -> u32 {
        let id = self.new_obj(Ob::Desktop);
        let o = self.objs.get_mut(id).unwrap();
        (o.name, o.parent) = (name.into(), station);
        if let Some(Obj { kind: Ob::Station(all), .. }) = self.objs.get_mut(station) {
            Arc::make_mut(all).push(id)
        }
        id
    }

    pub fn desktop_gone(&mut self, station: u32, id: u32) {
        if let Some(Obj { kind: Ob::Station(all), .. }) = self.objs.get_mut(station) {
            Arc::make_mut(all).retain(|x| *x != id)
        }
    }

    pub fn station(&self, m: &Machine) -> u32 {
        let h = self.procs[&m.pid()].seat.0;
        self.handle(m, h).map_or(self.gui.station, |h| h.obj)
    }

    fn first_seat(&mut self, m: &Machine) -> (u32, u32) {
        let (session, logon) = {
            let t = self.own_token(m);
            (t.session, t.logon)
        };
        let parent = self.procs.get(&self.procs[&m.pid()].parent).filter(|p| p.exit.is_none());
        let theirs = parent.and_then(|p| {
            let find = |h: u64| p.handles.get(&(h as u32)).map(|h| h.obj);
            Some((find(p.seat.0)?, find(p.seat.1)?))
        });
        match theirs {
            Some(s) => s,
            _ if session != 0 => (self.gui.station, self.gui.input),
            _ => {
                let path = format!(r"{}\Service-0x{:x}-{:x}$", station_folder(0), logon >> 32, logon as u32);
                let station = match self.walk(0, &path, true) {
                    Ok(Walk::Is(id)) => id,
                    _ => self.put_obj(&path, Ob::Station(Default::default())),
                };
                let old = match self.ob(station) {
                    Some(Ob::Station(all)) => {
                        all.iter().find(|d| self.objs.get(**d).is_some_and(|o| &*o.name == "Default")).copied()
                    }
                    _ => None,
                };
                (station, old.unwrap_or_else(|| self.new_desktop(station, "Default")))
            }
        }
    }

    fn is_a(&self, m: &Machine, h: u64, kind: &str) -> bool {
        self.handle(m, h).is_ok_and(|h| self.ob(h.obj).is_some_and(|o| o.type_name() == kind))
    }

    pub fn is_interactive(&mut self, m: &Machine) -> bool {
        let (station, _) = self.seat(m);
        let id = self.handle(m, station).map_or(0, |h| h.obj);
        self.objs.get(id).is_none_or(|o| o.name.eq_ignore_ascii_case("WinSta0"))
    }

    pub fn interactive(&mut self, m: &mut Machine) -> Result<(), Out> {
        if self.is_interactive(m) {
            Ok(())
        } else {
            Err(self.no(m, 1459))
        }
    }

    pub fn named_seat(&mut self, m: &mut Machine) {
        let p = self.proc(m);
        let (seated, parent, peb) = (p.seat.0 != 0, p.parent, p.peb);
        if seated {
            return;
        }
        let wish = |m: &mut Machine, peb: u64| -> Option<String> {
            let of = m.cpu.read_u64(peb + 0x20).ok()?;
            text(m, of + 0xc0).ok()
        };
        let Some(own) = wish(m, peb).filter(|t| !t.is_empty()) else { return };
        let Some(above) = self.procs.get(&parent).map(|p| p.peb) else { return };
        if self.inside(m, parent, |_, m| wish(m, above)).is_none_or(|t| t.eq_ignore_ascii_case(&own)) {
            return;
        }
        let (station, desktop) = own.split_once('\\').unwrap_or(("", &own));
        let session = self.own_token(m).session;
        let station = match self.walk(0, &format!("{}\\{station}", station_folder(session)), true) {
            Ok(Walk::Is(id)) if !station.is_empty() => id,
            _ if station.is_empty() => self.first_seat(m).0,
            _ => return,
        };
        let Some(Ob::Station(all)) = self.ob(station) else { return };
        let Some(desk) =
            all.iter().copied().find(|d| self.objs.get(*d).is_some_and(|o| o.name.eq_ignore_ascii_case(desktop)))
        else {
            return;
        };
        let station = self.new_handle(m, station, 0xf_037f, 0);
        let desktop = self.new_handle(m, desk, 0xf_01ff, 0);
        self.proc(m).seat = (station, desktop)
    }

    pub fn seat(&mut self, m: &Machine) -> (u64, u64) {
        if self.proc(m).seat.0 == 0 {
            let (station, desktop) = self.first_seat(m);
            let station = self.new_handle(m, station, 0xf_037f, 0);
            let desktop = self.new_handle(m, desktop, 0xf_01ff, 0);
            self.proc(m).seat = (station, desktop)
        }
        let (station, desktop) = self.proc(m).seat;
        let own = self.task(m).desktop;
        (station, if own != 0 { own } else { desktop })
    }
}
