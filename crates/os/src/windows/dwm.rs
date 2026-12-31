//! The desktop window manager: window attributes, thumbnails and the screen clock. `dwmapi.dll`
//! reaches it through user32 or its port.

use super::dcomp::{PICTURE, TICKS};
use super::place::border;
use super::raster::area;
use super::win::{size, style::*, Rect, Window};
use super::*;
use pretend_keep::Keep;

pub const CALLS: &[(&str, Call)] = &[
    ("UserGetWindowCompositionAttribute", |w, m, a| {
        let (kind, to, room) = asked(m, a[1])?;
        let h = window(w, m, a[0], kind, room)?;
        if !GIVEN.contains(&kind) {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        own_frame(w, m, h)?;
        let x = &w.win.windows[&h];
        let told = |k: u32| x.told.get(&k).copied().unwrap_or(0);
        let rect = |r: Rect| r.iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<u8>>();
        let one = |v: u32| v.to_le_bytes().to_vec();
        let b = match kind {
            DRAWN => one((has_frame(x) && by_policy(x) && told(EXILED) == 0) as u32),
            BUTTONS => rect(buttons(x)),
            BOUNDS => rect(seen(x)),
            FRAME_PARTS => {
                m.cpu.write(to + 4, &[0; 16])?;
                return Err(Out::Raw(1));
            }
            CLOAKED => one(w.cloaked(x) as u32),
            21 => one(1),
            k => one(told(k)),
        };
        m.cpu.write(to, &b)?;
        Err(Out::Raw(1))
    }),
    ("UserSetWindowCompositionAttribute", |w, m, a| {
        let (kind, at, room) = asked(m, a[1])?;
        let h = window(w, m, a[0], kind, room)?;
        if kind == 23 {
            return station::fail(w, m, station::DENIED);
        }
        own_frame(w, m, h)?;
        let v = if room >= 4 { m.cpu.read_u32(at)? } else { 0 };
        if kind == COLOR {
            let (part, told) = (m.cpu.read_u32(at + 4)? & 0xff, &mut w.win().windows.get_mut(&h).unwrap().told);
            if v == 0 {
                told.remove(&(COLORS + part))
            } else {
                told.insert(COLORS + part, v)
            };
            return Err(Out::Raw(1));
        }
        if matches!(kind, DRAWN | BUTTONS | BOUNDS | FRAME_PARTS | 14 | CLOAKED | 21 | 34) || kind == CORNERS && v > 4 {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        if matches!(kind, ACCENT | MATERIAL) && v > 1 {
            w.partial(m, "content behind a window does not show through it")
        }
        let v = if matches!(kind, 20 | 24..=26 | 29 | CLOAK) { (v != 0) as u32 } else { v };
        let was = w.win().windows.get_mut(&h).unwrap().told.insert(kind, v).unwrap_or(0);
        if kind == CLOAK && was != v {
            let with = |w: &Windows, x: &Window| x.hwnd == h || w.win.owners(x.hwnd).any(|o| o == h);
            let all: Vec<u32> = w.win.windows.values().filter(|x| with(w, x)).map(|x| x.hwnd).collect();
            for h in all {
                w.show_window_data(m, h);
                w.tell_event(m, if v != 0 { event::CLOAKED } else { event::UNCLOAKED }, h, event::WINDOW, 0)
            }
        }
        Err(Out::Raw(1))
    }),
    ("UserGetWindowDisplayAffinity", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let x = &w.win.windows[&h];
        if x.style & CHILD != 0 {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        m.cpu.write_u32(a[1], x.unseen())?;
        Err(Out::Raw(1))
    }),
    ("UserSetWindowDisplayAffinity", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let x = w.win().windows.get_mut(&h).unwrap();
        if x.style & CHILD != 0 {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        if x.pid != m.pid() {
            return station::fail(w, m, station::DENIED);
        }
        x.told.insert(UNSEEN, a[1] as u32);
        Err(Out::Raw(1))
    }),
];

const DRAWN: u32 = 1;
const FRAME_POLICY: u32 = 2;
const BUTTONS: u32 = 5;
const BOUNDS: u32 = 8;
const EXILED: u32 = 11;
const FRAME_PARTS: u32 = 12;
const CLOAK: u32 = 17;
const CLOAKED: u32 = 18;
const ACCENT: u32 = 19;
pub const DARK: u32 = 26;
pub const CORNERS: u32 = 27;
const COLOR: u32 = 28;
const MATERIAL: u32 = 30;
const UNSEEN: u32 = 0x100;
pub const COLORS: u32 = 0x200;
const GIVEN: [u32; 15] =
    [DRAWN, BUTTONS, BOUNDS, FRAME_PARTS, CLOAKED, 20, 21, 23, 24, 25, DARK, CORNERS, 29, MATERIAL, 34];

fn asked(m: &mut Machine, at: u64) -> Result<(u32, u64, u64), Out> {
    Ok((m.cpu.read_u32(at)?, m.cpu.read_u64(at + 8)?, m.cpu.read_u64(at + 16)?))
}

fn window(w: &mut Windows, m: &mut Machine, h: u64, kind: u32, room: u64) -> Result<u32, Out> {
    const TOO_SMALL: u32 = 122;
    let least = match kind {
        0 | 38.. => return Err(w.no(m, station::INVALID_PARAMETER)),
        BUTTONS | BOUNDS | ACCENT | 31 => 16,
        FRAME_PARTS => 20,
        22 | 28 | 37 => 8,
        32 => 0,
        _ => 4,
    };
    let Ok(h) = w.hwnd(m, h) else { return Err(w.no(m, station::INVALID_HANDLE)) };
    if room < least {
        return Err(w.no(m, TOO_SMALL));
    }
    Ok(h)
}

fn own_frame(w: &mut Windows, m: &mut Machine, h: u32) -> Result<(), Out> {
    if w.win.windows[&h].style & CHILD != 0 || w.win.windows[&h].parent == 0 {
        return Err(w.no(m, station::INVALID_HANDLE));
    }
    Ok(())
}

fn has_frame(x: &Window) -> bool {
    x.style & CAPTION == CAPTION || x.style & THICKFRAME != 0
}

pub fn draws(x: &Window) -> bool {
    has_frame(x) && x.form.is_none() && by_policy(x)
}

fn by_policy(x: &Window) -> bool {
    matches!(x.told.get(&FRAME_POLICY), None | Some(0 | 2))
}

fn clear(x: &Window) -> i32 {
    border(x.style, x.ex) + if x.ex & EX_CLIENTEDGE != 0 { 1 } else { -1 }
}

pub fn seen(x: &Window) -> Rect {
    if draws(x) {
        area::moved(&trim::bounds(x), x.rect[0], x.rect[1])
    } else {
        x.rect
    }
}

fn buttons(x: &Window) -> Rect {
    if !draws(x) {
        return [0; 4];
    }
    let (b, right) = (clear(x), trim::end(x));
    let wide = match x.style {
        s if s & CAPTION != CAPTION || s & SYSMENU == 0 => 0,
        s if s & (MINIMIZEBOX | MAXIMIZEBOX) != 0 && x.ex & EX_TOOLWINDOW == 0 => 146,
        _ if x.ex & EX_CONTEXTHELP != 0 => 98,
        _ => 49,
    };
    [right - wide, 0, right, 23 + b]
}

#[derive(Clone, Debug, Keep)]
pub struct Thumb {
    pid: u32,
    id: u32,
    to: u32,
    from: u32,
}

impl Window {
    /// `SetWindowDisplayAffinity`: 1 shows the window as black in captures, 0x11 leaves it out.
    pub fn unseen(&self) -> u32 {
        self.told.get(&UNSEEN).copied().unwrap_or(0)
    }
}

impl win::State {
    pub fn owners(&self, h: u32) -> impl Iterator<Item = u32> + '_ {
        let up = |h: &u32| self.windows.get(h).map(|x| x.owner).filter(|o| *o != 0);
        std::iter::successors(up(&h), move |h| up(h)).take(50)
    }
}

impl Windows {
    pub fn cloaked(&self, x: &Window) -> bool {
        self.cloak_bits(x) != 0
    }

    pub fn cloak_bits(&self, x: &Window) -> u32 {
        let own = |x: &Window| x.told.get(&CLOAK).is_some_and(|v| *v != 0);
        let above = self.win.owners(x.hwnd).filter_map(|o| self.win.windows.get(&o)).any(own);
        (own(x) as u32) << 14 | (above as u32) << 15
    }

    pub fn dwm_wait(&mut self, m: &mut Machine, command: u64) -> Result<(), Out> {
        if m.cpu.read_u32(command)? != FLUSH {
            return Ok(());
        }
        let left = PICTURE - misc::counter(m) % PICTURE;
        let until = m.now() + left * (1_000_000_000 / TICKS);
        match self.sleep_until(m, sync::Cond::Never, false, Some(until), "the next screen refresh".into()) {
            Out::St(st::TIMEOUT) => Ok(()),
            o => Err(o),
        }
    }

    pub fn dwm(&mut self, m: &mut Machine, b: &[u8]) -> Result<Vec<u8>, Out> {
        const INVALID: u32 = 0x8007_0057;
        let d = |i: usize| b.get(8 + i..12 + i).map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()));
        let (command, id, pid) = (d(0), d(4), m.pid());
        let s = self.win();
        let there = |s: &win::State, h: u32| s.windows.contains_key(&h);
        let mut thumbs = std::mem::take(&mut s.thumbs);
        thumbs.retain(|t| there(s, t.from) && there(s, t.to));
        let mine = thumbs.iter().position(|t| t.pid == pid && t.id == id);
        let mut data = b.get(8..).unwrap_or_default().to_vec();
        let (result, keep) = match (command, mine) {
            (FLUSH | 0x4000_001a | 0x4000_0022 | 0x4000_003e, _) => (0, 0),
            (0x4000_004a, _) => (0, 0),
            (0x4000_0049, _) => {
                self.partial(m, NO_TRANSITION);
                data = Bytes(data).to(0x30).0;
                data[0x18..0x28].fill(0);
                (0, 0x30)
            }
            (0x4000_0018, _) => (0, 0x34),
            // DwmRegisterThumbnail, DwmUpdateThumbnailProperties, DwmUnregisterThumbnail
            (0x4000_001f, _) => {
                self.partial(m, "window thumbnails are not drawn");
                thumbs.push(Thumb { pid, id, to: d(0xc), from: d(0x14) });
                (0, 0)
            }
            (0x4000_0020, Some(_)) => (0, 0),
            (0x4000_0021, Some(i)) => {
                thumbs.remove(i);
                (0, 0)
            }
            (0x4000_0023, Some(i)) => {
                let x = &self.win.windows[&thumbs[i].from];
                let [cx, cy] = if x.style & VISIBLE != 0 {
                    size(&seen(x))
                } else {
                    [200, 200 * setting::WORK[3] / setting::WORK[2]]
                };
                data = Bytes(data).to(0x14).0;
                data[0xc..0x10].copy_from_slice(&cx.to_le_bytes());
                data[0x10..0x14].copy_from_slice(&cy.to_le_bytes());
                (0, 0x14)
            }
            (0x4000_0020..=0x4000_0023, None) => (INVALID, if command == 0x4000_0023 { 0x14 } else { 0 }),
            _ => return unknown(format!("unsupported desktop manager command {command:x}")),
        };
        self.win().thumbs = thumbs;
        data.resize(keep, 0);
        Ok(Bytes::new().u32(command).u32(result).raw(&data).0)
    }
}

const FLUSH: u32 = 0x8000_000a;
pub const NO_TRANSITION: &str = "the transition between two windows is not drawn";
