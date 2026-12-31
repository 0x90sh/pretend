//! Themed menus, which `uxtheme.dll` draws inside the program through undocumented messages: 0x91
//! background, 0x92 item, 0x93 query, 0x94 item size, 0x95 border. A window that does not answer
//! gets the classic look.

use super::callback::{act, send, Act, Data, Step};
use super::menu::{Item, HIGHLIGHT};
use super::menu_place::ROW;
use super::update::dcx;
use super::win::{moved, rect_bytes, size, style::*, Rect};
use super::*;

const GROUND: u32 = 0x91;
const ENTRY: u32 = 0x92;
const WANTED: u32 = 0x93;
const LARGE: u32 = 0x94;
const EDGE: u32 = 0x95;
mod flag {
    pub const OPEN: u64 = 0x801;
    pub const BAR: u64 = 0xa00;
    pub const ONE: u64 = 0x800;
    pub const BEHIND: u64 = 0x10;
}

const WHOLE: u32 = 1;
const CHOICE: u32 = 2;

/// `UAHMENU`.
fn head(menu: u64, dc: u64, flags: u64) -> Bytes {
    Bytes::new().u64(menu).u64(dc).u64(flags)
}

fn id_of(x: &Item) -> u32 {
    if x.sub != 0 {
        x.sub
    } else {
        x.id
    }
}

fn number(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4).map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()))
}

#[derive(Clone, Copy)]
struct On {
    to: u64,
    menu: u64,
    dc: u64,
    flags: u64,
}

impl On {
    fn words(self) -> [u64; 4] {
        [self.to, self.menu, self.dc, self.flags]
    }

    fn from(a: [u64; 8]) -> On {
        On { to: a[0], menu: a[1], dc: a[2], flags: a[3] }
    }

    fn tell(self, msg: u32) -> Step {
        send(self.to as u32, msg, 0, Data::Block(head(self.menu, self.dc, self.flags).0.into()))
    }
}

fn over(dc: u64) -> Step {
    let f: Act = window_step!(|w, m, a| {
        w.release_dc(m, a[0]);
        Ok(())
    });
    act(f, &[dc])
}

fn wanted(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let (on, yes) = (On::from(a), w.value(m) as u32 != 0);
    let Some(x) = w.win().menus.get_mut(&(on.menu as u32)) else { return Ok(()) };
    x.themed = yes;
    if on.flags & 1 != 0 {
        let parts = |k: usize| x.items.iter().filter_map(move |x| x.parts.map(|p| p[k * 2])).max().unwrap_or(0);
        x.widths = [parts(0), parts(1), parts(2), parts(3), 0]
    }
    let all = x.items.iter().enumerate().filter(|(_, x)| yes && x.parts.is_none());
    let s = all.map(|(i, _)| act(window_step!(asks_size), &[on.to, on.menu, on.dc, on.flags, i as u64])).collect();
    w.next(m, s);
    Ok(())
}

fn asks_size(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let (on, i) = (On::from(a), a[4]);
    let Some((x, item)) = w.win.menus.get(&(on.menu as u32)).and_then(|x| Some((x, x.items.get(i as usize)?))) else {
        return Ok(());
    };
    let b = Bytes::new().u32(1).u32(0).u32(id_of(item)).u32(0).u32(16).u32(0).u64(item.data);
    let b = b.raw(&head(on.menu, on.dc, on.flags | flag::ONE).0).u32(i as u32).raw(&[0; 32]);
    let b = x.widths.iter().fold(b, |b, v| b.u32(*v));
    w.next(
        m,
        vec![
            send(on.to as u32, LARGE, 0, Data::Block(b.0.into())),
            act(window_step!(measured), &[on.menu, i, on.flags & 1]),
        ],
    );
    Ok(())
}

fn measured(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let back = w.frame(m).back.clone();
    let Some(x) = w.win().menus.get_mut(&(a[0] as u32)).filter(|_| back.len() >= 0x70) else { return Ok(()) };
    let parts: [u32; 8] = std::array::from_fn(|i| number(&back, 0x3c + i * 4));
    if a[2] != 0 {
        (0..4).for_each(|k| x.widths[k] = x.widths[k].max(parts[k * 2]))
    }
    if let Some(x) = x.items.get_mut(a[1] as usize) {
        x.parts = Some(parts);
        x.themed_size = Some([12, 16].map(|at| number(&back, at).min(0x7fff) as i32))
    }
    Ok(())
}

fn draws_bar(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let on = On::from(a);
    let (h, menu) = (on.to as u32, on.menu as u32);
    let Some(corner) = w.win.windows.get(&h).filter(|x| x.menu == menu).map(|x| x.rect) else { return Ok(()) };
    if !w.is_themed(menu) {
        w.draw_bar(m, h);
        return Ok(());
    }
    let n = w.win.menus.get(&menu).map_or(0, |x| x.items.len() as u32);
    let one = |i| w.entry_step(on, i, moved(&w.menu_rect(h, menu, i)?, -corner[0], -corner[1]), WHOLE);
    let s = std::iter::once(on.tell(GROUND)).chain((0..n).filter_map(one)).collect();
    w.next(m, s);
    Ok(())
}

impl Windows {
    fn menu_font(&mut self, m: &mut Machine, dc: u64, font: u64) -> u64 {
        match self.swap(m, dc, gdi::attr::FONT, font) {
            Err(Out::Raw(old)) => old,
            _ => 0,
        }
    }

    fn is_themed(&self, menu: u32) -> bool {
        self.win.menus.get(&menu).is_some_and(|x| x.themed)
    }

    fn entry_step(&self, on: On, i: u32, r: Rect, how: u32) -> Option<Step> {
        let menu = self.win.menus.get(&(on.menu as u32))?;
        let x = menu.items.get(i as usize)?;
        let bit = |yes: bool, v: u32| if yes { v } else { 0 };
        let state = 0x100 | bit(x.state & HIGHLIGHT != 0, 1) | bit(!x.usable(), 6) | bit(x.checked(), 8);
        let state = state | bit(x.is_default(), 0x20) | bit(on.flags & flag::BEHIND != 0, 0x80);
        let b = Bytes::new()
            .u32(1)
            .u32(0)
            .u32(id_of(x))
            .u32(how)
            .u32(state)
            .u32(0)
            .u64(on.menu)
            .u64(on.dc)
            .raw(&rect_bytes(&r))
            .u64(x.data);
        let b = b.raw(&head(on.menu, on.dc, on.flags).0).u32(i);
        let b = x.parts.unwrap_or_default().iter().chain(&menu.widths).fold(b, |b, v| b.u32(*v));
        Some(send(on.to as u32, ENTRY, 0, Data::Block(b.0.into())))
    }

    fn seen_entry(&self, h: u32, menu: u32, i: u32) -> Option<Rect> {
        let r = self.menu_rect(h, menu, i)?;
        self.window_of_menu(menu).is_none_or(|(x, _)| r[1] >= x.client[1] && r[3] <= x.client[3]).then_some(r)
    }

    fn bar_look(&mut self, m: &mut Machine, h: u32, dc: u64, lit: bool) -> Vec<Step> {
        if !self.themed(m) {
            self.draw_bar(m, h);
            return vec![];
        }
        let on = On {
            to: h as u64,
            menu: self.win.windows[&h].menu as u64,
            dc,
            flags: flag::BAR | if lit { 0 } else { flag::BEHIND },
        };
        let old = self.menu_font(m, dc, gdi::MENU_FONT as u64);
        let back: Act = window_step!(|w, m, a| {
            w.menu_font(m, a[0], a[1]);
            Ok(())
        });
        vec![
            on.tell(WANTED),
            act(window_step!(wanted), &on.words()),
            act(window_step!(draws_bar), &on.words()),
            act(back, &[dc, old]),
        ]
    }

    pub fn choice_look(&mut self, m: &mut Machine, menu: u32, entries: &[u32]) -> Vec<Step> {
        if !self.is_themed(menu) {
            self.draw_menu(m, menu, false);
            return vec![];
        }
        let open = self.window_of_menu(menu).map(|x| (x.0.hwnd, x.0.client, 0, flag::OPEN));
        let mut all = self.win.windows.values().filter(|x| x.menu == menu && x.style & (CHILD | VISIBLE) == VISIBLE);
        let Some((h, corner, how, flags)) =
            open.or_else(|| all.next().map(|x| (x.hwnd, x.rect, dcx::WINDOW, flag::ONE)))
        else {
            return vec![];
        };
        let dc = self.new_window_dc(m, h, how, None);
        self.menu_font(m, dc, gdi::MENU_FONT as u64);
        let on = On { to: h as u64, menu: menu as u64, dc, flags };
        let one =
            |i: &u32| self.entry_step(on, *i, moved(&self.seen_entry(h, menu, *i)?, -corner[0], -corner[1]), CHOICE);
        let mut s: Vec<Step> = entries.iter().filter_map(one).collect();
        s.push(over(dc));
        s
    }

    pub fn popup_asks(&mut self, m: &mut Machine, owner: u32, window: u32, menu: u32) -> Vec<Step> {
        if !self.themed(m) {
            return vec![];
        }
        let dc = self.new_window_dc(m, window, 0, None);
        self.menu_font(m, dc, gdi::MENU_FONT as u64);
        let on = On { to: owner as u64, menu: menu as u64, dc, flags: 1 };
        vec![on.tell(WANTED), act(window_step!(wanted), &on.words()), over(dc)]
    }

    pub fn popup_look(&mut self, m: &mut Machine, window: u32, menu: u32) -> Option<Vec<Step>> {
        if !self.is_themed(menu) {
            return None;
        }
        let edge = self.new_window_dc(m, window, dcx::WINDOW, None);
        let dc = self.new_window_dc(m, window, 0, None);
        self.menu_font(m, dc, gdi::MENU_FONT as u64);
        let on = On { to: window as u64, menu: menu as u64, dc, flags: flag::OPEN };
        let corner = self.win.windows.get(&window)?.client;
        let n = self.win.menus.get(&menu)?.items.len() as u32;
        let one = |i| self.entry_step(on, i, moved(&self.seen_entry(0, menu, i)?, -corner[0], -corner[1]), WHOLE);
        let first = [On { dc: edge, ..on }.tell(EDGE), over(edge), on.tell(WANTED), on.tell(GROUND)];
        let more = (0..n).any(|i| self.seen_entry(0, menu, i).is_none());
        let arrows: Act = window_step!(|w, m, a| {
            w.draw_arrows(m, a[0] as u32);
            Ok(())
        });
        let last = [over(dc)].into_iter().chain(more.then(|| act(arrows, &[window as u64])));
        Some(first.into_iter().chain((0..n).filter_map(one)).chain(last).collect())
    }

    pub fn menu_message(&mut self, m: &mut Machine, h: u32, msg: u32, wparam: u64) -> Vec<Step> {
        if let Some(s) = self.menu_order(m, h, msg, wparam) {
            return s;
        }
        let all = self.win.queues.values().filter_map(|q| q.open_menu.as_ref());
        let menu = all.flat_map(|o| &o.levels).find(|l| l.window == h).map(|l| l.menu);
        let answer = match (menu, msg) {
            // MN_GETHMENU, WM_NCHITTEST, WM_NCCREATE
            (Some(menu), 0x1e1) => menu as u64,
            (Some(_), 0x84) | (_, 0x81) => 1,
            _ => 0,
        };
        let mut s = vec![];
        if let (Some(menu), 0xf) = (menu, msg) {
            self.no_update(m, h);
            s = self.popup_look(m, h, menu).unwrap_or_else(|| {
                self.draw_menu(m, menu, true);
                vec![]
            })
        }
        s.push(msg::ends_with(answer));
        s
    }
}

pub const CALLS: &[(&str, Call)] = &[
    ("UserPaintMenuBar", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let x = &w.win.windows[&h];
        if x.style & CHILD != 0 || !w.win.menus.contains_key(&x.menu) {
            return Err(Out::Raw(0));
        }
        let high = w.bar_height(x, size(&x.rect)[0]) - 1;
        let mut s = w.bar_look(m, h, a[1], a[5] as u32 != 0);
        s.push(msg::ends_with(high as u64));
        w.run_steps(m, s)
    }),
    ("UserCalcMenuBar", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let r = win::read_rect(m, a[4])?.map(|v| v as i64);
        let x = &w.win.windows[&h];
        let Some(menu) = w.win.menus.get(&x.menu).filter(|_| x.style & CHILD == 0) else { return Err(Out::Raw(0)) };
        let width = r[2] - r[0] - a[1] as i32 as i64 - a[2] as i32 as i64;
        let rows = w.bar_entries(menu, i32::try_from(width).ok().filter(|w| *w > 0).unwrap_or(i32::MAX));
        Err(Out::Raw(rows.last().map_or(ROW, |r| r[3]) as u64))
    }),
];
