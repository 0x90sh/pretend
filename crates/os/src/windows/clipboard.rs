//! The clipboard, one for each window station.

use super::callback::{act, num, Act, Mail, Step};
use super::msg::{ends_with, How};
use super::*;
use pretend_keep::Keep;

#[derive(Clone, Default, Keep)]
pub struct Clipboard {
    open: Option<(u32, u32)>,
    owner: u32,
    data: Vec<Format>,
    changes: u32,
    changed: bool,
    asked: u32,
    viewer: u32,
    listeners: Vec<u32>,
}

#[derive(Clone, Default, Keep)]
struct Format {
    kind: u32,
    handle: u32,
    from: u32,
}

const MOST_MEMORY: usize = 1 << 28;

const TEXTS: [u32; 3] = [1, 7, 13];
const LOCALE: u32 = 16;
const BITMAP: u32 = 2;
/// Formats that can be converted into each other, in the order in which the system adds them.
const FAMILIES: [&[u32]; 3] = [&[1, 7, 13], &[2, 8, 17], &[3, 14]];
/// `CF_GDIOBJFIRST` to `CF_GDIOBJLAST`, which are GDI objects and not memory.
const DRAWN: std::ops::RangeInclusive<u32> = 0x300..=0x3ff;

impl Clipboard {
    fn find(&self, f: u32) -> Option<&Format> {
        self.data.iter().find(|d| d.kind == f)
    }

    fn complete(&mut self) {
        for family in FAMILIES {
            let Some(from) = self.data.iter().find(|d| d.from == 0 && family.contains(&d.kind)).map(|d| d.kind) else {
                continue;
            };
            let mut more = family.to_vec();
            if family == TEXTS {
                more.insert(0, LOCALE)
            }
            for kind in more {
                if self.find(kind).is_none() {
                    self.changes += 1;
                    self.data.push(Format { kind, handle: 0, from })
                }
            }
        }
    }

    fn forget(&mut self, h: u32) {
        self.listeners.retain(|l| *l != h);
        for x in [&mut self.owner, &mut self.viewer] {
            if *x == h {
                *x = 0
            }
        }
        self.open = self.open.filter(|o| o.0 != h || h == 0)
    }
}

impl Windows {
    fn clipboard(&mut self, m: &Machine) -> &mut Clipboard {
        let seat = self.seat(m).0;
        let station = self.handle(m, seat).map_or(0, |h| h.obj);
        self.win().clipboards.entry(station).or_default()
    }

    fn clipboard_opened(&mut self, m: &mut Machine) -> Result<(), Out> {
        match self.clipboard(m).open {
            Some((_, t)) if t == m.tid() => Ok(()),
            _ => Err(self.no(m, 1418)),
        }
    }

    fn clipboard_steps(&mut self, m: &mut Machine) -> Vec<Step> {
        let c = self.clipboard(m);
        c.complete();
        c.changed = false;
        let (viewer, owner, listeners, n) = (c.viewer, c.owner, c.listeners.clone(), c.data.len());
        let mut s = vec![];
        if let Some(x) = self.win.windows.get(&viewer) {
            if x.tid == m.tid() {
                s.push(num(viewer, 0x308, owner as u64, 0))
            } else {
                let mail = Mail { to: viewer, msg: 0x308, wparam: owner as u64, data: callback::Data::Num(0) };
                self.send_away(m, x.tid, mail, How::No);
            }
        }
        for l in listeners {
            if let Some(tid) = self.win.windows.get(&l).map(|x| x.tid) {
                self.post_to(m, tid, l, 0x31d, n as u64, 0);
            }
        }
        s
    }

    pub fn clipboard_loses(&mut self, m: &mut Machine, h: u32) -> Vec<Step> {
        if self.clipboard(m).owner != h {
            return vec![];
        }
        let after: Act = window_step!(|w, m, _| {
            let c = w.clipboard(m);
            let n = c.data.len();
            c.data.retain(|d| d.handle != 0 || d.from != 0);
            c.owner = 0;
            let there: Vec<u32> = c.data.iter().filter(|d| d.from == 0).map(|d| d.kind).collect();
            c.data.retain(|d| d.from == 0 || there.contains(&d.from));
            if c.data.len() != n {
                let s = w.clipboard_steps(m);
                w.next(m, s)
            }
            Ok(())
        });
        vec![num(h, 0x306, 0, 0), act(after, &[])]
    }

    pub fn clipboard_forgets(&mut self, h: u32) {
        self.win().clipboards.values_mut().for_each(|c| c.forget(h))
    }

    pub fn clipboard_left(&mut self, tid: u32) {
        if self.win.clipboards.values().any(|c| c.open.is_some_and(|o| o.1 == tid)) {
            self.win().clipboards.values_mut().for_each(|c| c.open = c.open.filter(|o| o.1 != tid))
        }
    }

    fn shared_memory(&mut self, m: &mut Machine, b: Vec<u8>) -> Option<u32> {
        let desk = self.desk_of(m).id;
        let h = self.new_user_handle(m, win::MEMORY, 0, 0, desk)?;
        self.win().memory.insert(h, b.into());
        Some(h)
    }

    fn language(&mut self, m: &mut Machine) -> Vec<u8> {
        (self.layout(m).id as u32 & 0xffff).to_le_bytes().to_vec()
    }

    fn drop_memory(&mut self, m: &mut Machine, h: u32) {
        if self.win.memory.contains_key(&h) {
            self.win().memory.remove(&h);
            self.drop_user_handle(m, h)
        }
    }

    fn format_name(&self, f: u32) -> String {
        match f {
            1 | 7 | 13 => "text".into(),
            f => self.gui.names.get(f as u16).map_or(format!("format {f}"), |n| n.to_string()),
        }
    }
}

fn open(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let h = if a[0] == 0 { 0 } else { w.hwnd(m, a[0])? };
    let tid = m.tid();
    let c = w.clipboard(m);
    if c.open.is_some_and(|o| o.1 != tid || o.0 != h) {
        return station::fail(w, m, station::DENIED);
    }
    let new = c.open.is_none();
    c.open = Some((h, tid));
    if a[1] != 0 {
        m.cpu.write_u32(a[1], new as u32)?
    }
    Err(Out::Raw(1))
}

fn empty(w: &mut Windows, m: &mut Machine, _: &A) -> R {
    w.clipboard_opened(m)?;
    let owner = w.clipboard(m).owner;
    let clear: Act = window_step!(|w, m, _| {
        let c = w.clipboard(m);
        c.changes += 1;
        c.changed = true;
        c.owner = c.open.map_or(0, |o| o.0);
        for d in std::mem::take(&mut c.data) {
            w.drop_memory(m, d.handle)
        }
        Ok(())
    });
    w.run_steps(m, vec![num(owner, 0x307, 0, 0), act(clear, &[]), ends_with(1)])
}

fn set(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    w.may_with_job(m, forbid::WRITE)?;
    let (kind, handle) = (a[0] as u32, a[1] as u32);
    let tid = m.tid();
    let owner = w.clipboard(m).owner;
    let asked = w.clipboard(m).asked == kind && kind != 0 && w.win.windows.get(&owner).is_some_and(|x| x.tid == tid);
    if !asked {
        w.clipboard_opened(m)?
    }
    if kind == 0 {
        return station::fail(w, m, 1418);
    }
    let len = w.win.memory.get(&handle).map(|b| b.len());
    let name = w.format_name(kind);
    let new = Format { kind, handle, from: 0 };
    let news = a[2] == 0 || m.cpu.read_u32(a[2] + 4)? != 0;
    let c = w.clipboard(m);
    if !asked && news {
        c.changes += 1;
        c.changed = true
    }
    let old = match c.data.iter_mut().find(|d| d.kind == kind) {
        Some(d) => std::mem::replace(d, new).handle,
        None => {
            c.data.push(new);
            0
        }
    };
    if old != handle {
        w.drop_memory(m, old)
    }
    if news {
        let how = len.map_or(String::new(), |n| format!("{n} bytes of "));
        m.event(What::Process { text: format!("puts {how}{name} on the clipboard").into() })
    }
    Err(Out::Raw(1))
}

fn get(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    w.clipboard_opened(m)?;
    w.may_with_job(m, forbid::READ)?;
    let wanted = a[0] as u32;
    let c = w.clipboard(m);
    let Some(d) = c.find(wanted).cloned() else { return station::fail(w, m, 1168) };
    let source = if d.from != 0 { d.from } else { d.kind };
    let Some(there) = c.find(source).cloned() else { return station::fail(w, m, 1168) };
    let owner = c.owner;
    if wanted == LOCALE && d.from != 0 {
        let lcid = w.language(m);
        let Some(h) = w.shared_memory(m, lcid) else { return station::fail(w, m, 8) };
        if let Some(d) = w.clipboard(m).data.iter_mut().find(|d| d.kind == LOCALE) {
            (d.handle, d.from) = (h, 0)
        }
        m.cpu.write(a[1], &Bytes::new().u32(LOCALE).u32(1).u64(0).0)?;
        return Err(Out::Raw(h as u64));
    }
    if there.handle != 0 {
        return given(w, m, wanted, source, a[1]);
    }
    if !w.win.windows.contains_key(&owner) {
        return Err(Out::Raw(0));
    }
    w.clipboard(m).asked = source;
    let made: Act = window_step!(|w, m, a| {
        w.clipboard(m).asked = 0;
        match given(w, m, a[0] as u32, a[1] as u32, a[2]) {
            Err(Out::Raw(v)) => {
                w.set_value(m, v);
                Ok(())
            }
            Err(e) => Err(e),
            Ok(_) => Ok(()),
        }
    });
    w.run_steps(m, vec![num(owner, 0x305, source as u64, 0), act(made, &[wanted as u64, source as u64, a[1]])])
}

fn given(w: &mut Windows, m: &mut Machine, wanted: u32, source: u32, out: u64) -> R {
    let Some(h) = w.clipboard(m).find(source).map(|d| d.handle) else { return Err(Out::Raw(0)) };
    if w.forbids(m, forbid::WINDOWS) {
        return station::fail(w, m, station::INVALID_HANDLE);
    }
    let pictures = [2, 3, 8, 14, 17];
    if wanted != source && pictures.contains(&wanted) && source != 17 {
        w.partial(m, "an image on the clipboard is only available in the format in which a program stored it");
        return Err(Out::Raw(0));
    }
    let memory = !matches!(source, BITMAP | 9 | 14) && !DRAWN.contains(&source);
    let c = w.clipboard(m);
    let mut locale = c.find(LOCALE).map_or(0, |d| d.handle);
    if TEXTS.contains(&source) && wanted != source && locale == 0 {
        let lcid = w.language(m);
        locale = w.shared_memory(m, lcid).unwrap_or(0);
        if let Some(d) = w.clipboard(m).data.iter_mut().find(|d| d.kind == LOCALE) {
            (d.handle, d.from) = (locale, 0)
        }
    }
    let extra = if TEXTS.contains(&source) { locale } else { 0 };
    m.cpu.write(out, &Bytes::new().u32(source).u32(memory as u32).u64(extra as u64).0)?;
    let name = w.format_name(source);
    m.event(What::Process { text: format!("reads {name} from the clipboard").into() });
    Err(Out::Raw(h as u64))
}

pub const CALLS: &[(&str, Call)] = &[
    ("UserOpenClipboard", open),
    ("UserCloseClipboard", |w, m, _| {
        w.clipboard_opened(m)?;
        let c = w.clipboard(m);
        c.open = None;
        let mut s = if c.changed { w.clipboard_steps(m) } else { vec![] };
        s.push(ends_with(1));
        w.run_steps(m, s)
    }),
    ("UserEmptyClipboard", empty),
    ("UserSetClipboardData", set),
    ("UserGetClipboardData", get),
    ("UserConvertMemHandle", |w, m, a| {
        let n = a[1] as u32 as usize;
        if n > MOST_MEMORY || w.keep(m, n).is_err() {
            return station::fail(w, m, 8);
        }
        let b = m.cpu.read_vec(a[0], n)?;
        match w.shared_memory(m, b) {
            Some(h) => Err(Out::Raw(h as u64)),
            None => station::fail(w, m, 8),
        }
    }),
    ("UserCreateLocalMemHandle", |w, m, a| {
        let Some(b) = w.win.memory.get(&(a[0] as u32)).cloned() else { return Ok(st::INVALID_HANDLE) };
        if a[3] != 0 {
            m.cpu.write_u32(a[3], b.len() as u32)?
        }
        if a[1] == 0 || (a[2] as u32 as usize) < b.len() {
            return Ok(st::BUFFER_TOO_SMALL);
        }
        m.cpu.write(a[1], &b)?;
        Ok(st::SUCCESS)
    }),
    ("UserIsClipboardFormatAvailable", |w, m, a| Err(Out::Raw(w.clipboard(m).find(a[0] as u32).is_some() as u64))),
    ("UserCountClipboardFormats", |w, m, _| Err(Out::Raw(w.clipboard(m).data.len() as u64))),
    ("UserEnumClipboardFormats", |w, m, a| {
        w.clipboard_opened(m)?;
        let all = &w.clipboard(m).data;
        let next = match a[0] as u32 {
            0 => 0,
            f => all.iter().position(|d| d.kind == f).map_or(all.len(), |i| i + 1),
        };
        match all.get(next) {
            Some(d) => Err(Out::Raw(d.kind as u64)),
            None => station::fail(w, m, 0),
        }
    }),
    ("UserGetPriorityClipboardFormat", |w, m, a| {
        let c = w.clipboard(m).clone();
        if c.data.is_empty() {
            return Err(Out::Raw(0));
        }
        for i in 0..(a[1] as u32).min(1000) as u64 {
            let f = m.cpu.read_u32(a[0] + i * 4)?;
            if c.find(f).is_some() {
                return Err(Out::Raw(f as u64));
            }
        }
        Err(Out::Raw(u32::MAX as u64))
    }),
    ("UserGetUpdatedClipboardFormats", |w, m, a| {
        if a[2] == 0 {
            return station::fail(w, m, 998);
        }
        let all: Vec<u32> = w.clipboard(m).data.iter().map(|d| d.kind).collect();
        m.cpu.write_u32(a[2], all.len() as u32)?;
        if all.len() as u64 > a[1] as u32 as u64 {
            return station::fail(w, m, station::TOO_SMALL);
        }
        for (i, f) in all.iter().enumerate() {
            m.cpu.write_u32(a[0] + i as u64 * 4, *f)?
        }
        Err(Out::Raw(1))
    }),
    ("UserGetClipboardSequenceNumber", |w, m, _| Err(Out::Raw(w.clipboard(m).changes as u64))),
    ("UserGetClipboardOwner", |w, m, _| Err(Out::Raw(w.clipboard(m).owner as u64))),
    ("UserGetOpenClipboardWindow", |w, m, _| Err(Out::Raw(w.clipboard(m).open.map_or(0, |o| o.0) as u64))),
    ("UserGetClipboardViewer", |w, m, _| Err(Out::Raw(w.clipboard(m).viewer as u64))),
    ("UserSetClipboardViewer", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let c = w.clipboard(m);
        let old = std::mem::replace(&mut c.viewer, h);
        let owner = c.owner;
        w.run_steps(m, vec![num(h, 0x308, owner as u64, 0), ends_with(old as u64)])
    }),
    ("UserChangeClipboardChain", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let next = if a[1] == 0 { 0 } else { w.hwnd(m, a[1])? };
        let c = w.clipboard(m);
        if c.viewer == h {
            c.viewer = next;
            return Err(Out::Raw(1));
        }
        let first = c.viewer;
        w.run_steps(m, vec![num(first, 0x30d, h as u64, next as u64)])
    }),
    ("UserAddClipboardFormatListener", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let c = w.clipboard(m);
        if c.listeners.contains(&h) {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        c.listeners.push(h);
        Err(Out::Raw(1))
    }),
    ("UserRemoveClipboardFormatListener", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let c = w.clipboard(m);
        if !c.listeners.contains(&h) {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        c.listeners.retain(|l| *l != h);
        Err(Out::Raw(1))
    }),
];
