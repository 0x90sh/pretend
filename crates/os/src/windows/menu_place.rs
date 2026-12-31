//! Layout of menus: items side by side in a menu bar, and stacked in an open menu.

use super::menu::{Item, Menu, OWN_DRAWN, SEPARATOR};
use super::place::{border, unpair, CAPTION_HEIGHT};
use super::win::{both, moved, rect_bytes, size, style::*, Rect, Window};
use super::*;

pub const ROW: i32 = 19;
const ROW_END: i32 = 7;
pub const EDGE: i32 = 3;
const LINE: i32 = 9;
pub const ARROW: i32 = 17;
const GAP: i32 = 4;
/// `MFT_MENUBARBREAK` and `MFT_MENUBREAK`: a new row in a bar, a new column in an open menu.
const BREAK: u32 = 0x60;
const TO_THE_RIGHT: u32 = 0x4000;
/// `HBMMENU_CALLBACK`: the program draws the picture.
pub const CALLBACK: u64 = u64::MAX;
pub const NO_CHECK: u32 = 0x8000_0000;

pub fn of_windows(picture: u64) -> bool {
    (1..12).contains(&picture)
}

impl Windows {
    pub fn measure_entry(&mut self, m: &mut Machine, i: &mut Item) {
        let t = i.text.as_deref().unwrap_or("").replace("&&", "\u{1}").replace('&', "").replace('\u{1}', "&");
        let (name, keys) = t.split_once('\t').unwrap_or((&t, ""));
        let shape = self.look_font(m, i.is_default());
        i.words = [name, keys].map(|t| shape.wide(t))
    }

    pub fn bar_entries(&self, menu: &Menu, width: i32) -> Vec<Rect> {
        let mut all: Vec<Rect> = vec![];
        let (mut x, mut y) = (0i32, 0);
        let mut pulled = None;
        let pull = |all: &mut [Rect], pulled: Option<usize>, x: i32| {
            let by = width.saturating_sub(x).max(0);
            all.iter_mut().skip(pulled.unwrap_or(usize::MAX)).for_each(|r| *r = moved(r, by, 0))
        };
        for i in &menu.items {
            let [a, b] = i.words;
            let picture = match i.picture {
                0 | CALLBACK => 0,
                1 => 23,
                p if of_windows(p) => 21,
                p => self.bitmap_size(p)[0] + 2,
            };
            let own = i.measured.filter(|_| i.kind & OWN_DRAWN != 0).map(|s| s[0]);
            let wide = own.unwrap_or(a.saturating_add(b)).saturating_add(14 + picture);
            let wide = i.themed_size.filter(|_| menu.themed && own.is_none()).map_or(wide, |s| s[0]);
            if x > 0 && (i.kind & BREAK != 0 || x.saturating_add(wide) > width - ROW_END) {
                pull(&mut all, pulled, x);
                (x, y, pulled) = (0, y + ROW, None)
            }
            if i.kind & TO_THE_RIGHT != 0 {
                pulled = pulled.or(Some(all.len()))
            }
            all.push([x, y, x.saturating_add(wide), y + ROW]);
            x = x.saturating_add(wide)
        }
        pull(&mut all, pulled, x);
        all
    }

    pub fn bar_height(&self, x: &Window, width: i32) -> i32 {
        let Some(menu) = self.win.menus.get(&x.menu).filter(|_| x.style & CHILD == 0) else { return 0 };
        let inner = width.saturating_sub(2 * border(x.style, x.ex));
        self.bar_entries(menu, inner).last().map_or(ROW, |r| r[3]) + 1
    }

    pub fn bar_of(&self, x: &Window) -> Rect {
        let b = border(x.style, x.ex);
        let top = x.rect[1].saturating_add(b + if x.style & CAPTION == CAPTION { CAPTION_HEIGHT } else { 0 });
        let high = (self.bar_height(x, size(&x.rect)[0]) - 1).max(0);
        [x.rect[0].saturating_add(b), top, x.rect[2].saturating_sub(b), top.saturating_add(high)]
    }

    pub fn popup_entries(&self, menu: &Menu) -> (Vec<Rect>, [i32; 2]) {
        let plain = |i: &Item| i.kind & (OWN_DRAWN | BREAK) == 0 && i.picture != CALLBACK;
        let new = menu.style & NO_CHECK == 0 && menu.items.iter().all(plain);
        let base = match new {
            true => 92,
            false if menu.style & NO_CHECK != 0 => 28,
            false => 43,
        };
        let own = |i: &Item| i.measured.unwrap_or([0; 2]);
        let column = |items: &[Item]| {
            let widest = |f: &dyn Fn(&Item) -> i32| items.iter().map(f).max().unwrap_or(0);
            let words = widest(&|i| i.words[0]).saturating_add(widest(&|i| i.words[1]));
            let picture = widest(&|i| match i.picture {
                0 => 0,
                CALLBACK => own(i)[0].saturating_add(2),
                p if of_windows(p) => 24,
                p => (self.bitmap_size(p)[0] - if new { 30 } else { 0 }).max(0),
            });
            let drawn = widest(&|i| if i.kind & OWN_DRAWN != 0 { own(i)[0].saturating_add(36) } else { 0 });
            words.saturating_add(base).saturating_add(picture).max(drawn)
        };
        let high = |i: &Item| match i {
            i if i.kind & OWN_DRAWN != 0 => own(i)[1],
            i if i.kind & SEPARATOR != 0 => LINE,
            i if i.picture == CALLBACK => own(i)[1].saturating_add(2).max(ROW),
            i => {
                let picture =
                    if i.picture == 0 || of_windows(i.picture) { 0 } else { self.bitmap_size(i.picture)[1] + 6 };
                picture.max(if new { 22 } else { ROW })
            }
        };
        let mut all: Vec<Rect> = vec![];
        let (mut left, mut bottom) = (0i32, 0);
        while all.len() < menu.items.len() {
            let rest = &menu.items[all.len()..];
            let n = rest.iter().skip(1).position(|i| i.kind & BREAK != 0).map_or(rest.len(), |n| n + 1);
            left += if all.is_empty() { 0 } else { GAP };
            let right = left.saturating_add(column(&rest[..n]));
            let mut y = 0i32;
            for i in &rest[..n] {
                let below = y.saturating_add(high(i));
                all.push([left, y, right, below]);
                y = below
            }
            (left, bottom) = (right, bottom.max(y))
        }
        (all, [left, bottom])
    }

    pub fn popup_height(&self, menu: &Menu, all: i32) -> i32 {
        let most = if menu.height != 0 { menu.height.min(user::HEIGHT as u32) as i32 } else { user::HEIGHT } - 2 * EDGE;
        if all <= most {
            return all;
        }
        let room = (most - 2 * ARROW).max(0);
        let last = self.popup_entries(menu).0.iter().map(|r| r[3]).filter(|y| *y <= room).max().unwrap_or(0);
        2 * ARROW + last
    }

    pub fn scrolled_to(&self, l: &menu_loop::Level, i: u32) -> i32 {
        let (Some(x), Some(w)) = (self.win.menus.get(&l.menu), self.win.windows.get(&l.window)) else { return 0 };
        let (all, inner) = self.popup_entries(x);
        let room = size(&w.client)[1] - 2 * ARROW;
        match all.get(i as usize) {
            Some(r) if inner[1] > room + 2 * ARROW => l.scroll.max(r[3] - room).min(r[1]),
            _ => 0,
        }
    }

    pub fn window_of_menu(&self, menu: u32) -> Option<(&Window, i32)> {
        let open = self.win.queues.values().filter_map(|q| q.open_menu.as_ref());
        let level = open.flat_map(|o| &o.levels).find(|l| l.menu == menu && l.window != 0)?;
        Some((self.win.windows.get(&level.window)?, level.scroll))
    }

    pub fn menu_rect(&self, h: u32, menu: u32, i: u32) -> Option<Rect> {
        let x = self.win.menus.get(&menu)?;
        if let Some(w) = self.win.windows.get(&h).filter(|w| w.menu == menu && w.style & CHILD == 0) {
            let bar = self.bar_of(w);
            return self.bar_entries(x, bar[2] - bar[0]).get(i as usize).map(|r| moved(r, bar[0], bar[1]));
        }
        x.items.get(i as usize)?;
        match self.window_of_menu(menu) {
            Some((w, scroll)) => {
                let (all, inner) = self.popup_entries(x);
                let down = if inner[1] > size(&w.client)[1] { ARROW - scroll } else { 0 };
                all.get(i as usize).map(|r| moved(r, w.client[0], w.client[1] + down))
            }
            None => self.win.windows.get(&h).map(|w| [w.client[0], w.client[1], w.client[0], w.client[1]]),
        }
    }

    pub fn menu_entry_at(&self, h: u32, menu: u32, at: [i32; 2]) -> Option<u32> {
        let n = self.win.menus.get(&menu)?.items.len() as u32;
        if let Some((w, _)) =
            self.window_of_menu(menu).filter(|_| self.win.windows.get(&h).is_none_or(|w| w.menu != menu))
        {
            let end = if (0..n)
                .filter_map(|i| self.menu_rect(0, menu, i))
                .any(|r| r[3] > w.client[3] || r[1] < w.client[1])
            {
                ARROW
            } else {
                0
            };
            if !(w.client[1] + end..w.client[3] - end).contains(&at[1]) {
                return None;
            }
        }
        let hit = |r: Rect| (r[0]..r[2]).contains(&at[0]) && (r[1]..r[3]).contains(&at[1]);
        (0..n).find(|i| self.menu_rect(h, menu, *i).is_some_and(hit))
    }

    /// Position of a menu opened at a point: on the screen and not over `not`. The taskbar stays
    /// free unless the point is on it.
    pub fn popup_place(&self, at: [i32; 2], size: [i32; 2], flags: u32, not: Option<Rect>) -> [i32; 2] {
        const WORK: u32 = 0x1_0000;
        let work = user::HEIGHT - user::TASKBAR;
        let room = [user::WIDTH, if flags & WORK != 0 || at[1] < work { work } else { user::HEIGHT }];
        let place = |i: usize, middle: u32, far: u32| {
            let v = match flags {
                f if f & middle != 0 => at[i].saturating_sub(size[i] / 2),
                f if f & far != 0 => at[i].saturating_sub(size[i]),
                _ => at[i],
            };
            v.min(room[i].saturating_sub(size[i])).max(0)
        };
        let mut p = [place(0, 4, 8), place(1, 0x10, 0x20)];
        let me = [p[0], p[1], p[0].saturating_add(size[0]), p[1].saturating_add(size[1])];
        if let Some(n) = not.filter(|n| both(n, &me).is_some()) {
            let (i, far) = if flags & 0x40 != 0 { (1, 0x20) } else { (0, 8) };
            let sides = [n[i].saturating_sub(size[i]), n[i + 2]];
            let fits = |k: &usize| sides[*k] >= 0 && sides[*k].saturating_add(size[i]) <= room[i];
            if let Some(k) = if flags & far != 0 { [0, 1] } else { [1, 0] }.into_iter().find(fits) {
                p[i] = sides[k]
            }
        }
        p
    }

    pub fn beside(&self, size: [i32; 2], parent: &Rect, entry: &Rect) -> [i32; 2] {
        let right = parent[2].saturating_sub(2 * EDGE);
        let left = parent[0].saturating_add(2 * EDGE).saturating_sub(size[0]);
        let x = if right.saturating_add(size[0]) <= user::WIDTH || left < 0 { right } else { left };
        self.popup_place([x, entry[1].saturating_sub(EDGE)], size, 0, None)
    }
}

pub const CALLS: &[(&str, Call)] = &[
    ("UserGetMenuBarInfo", menu_bar),
    ("UserGetMenuItemRect", |w, m, a| {
        let menu = w.menu(m, a[1])?;
        let h = if a[0] == 0 { 0 } else { w.hwnd(m, a[0])? };
        let r = w.menu_rect(h, menu, a[2] as u32);
        m.cpu.write(a[3], &rect_bytes(&r.unwrap_or([0; 4])))?;
        Err(Out::Raw(r.is_some() as u64))
    }),
    ("UserMenuItemFromPoint", |w, m, a| {
        let menu = w.menu(m, a[1])?;
        let h = if a[0] == 0 { 0 } else { w.hwnd(m, a[0])? };
        Err(Out::Raw(w.menu_entry_at(h, menu, unpair(a[2])).map_or(u64::MAX, |i| i as u64)))
    }),
    ("UserCalculatePopupWindowPosition", |w, m, a| {
        let (at, size) = (unpair(m.cpu.read_u64(a[0])?), unpair(m.cpu.read_u64(a[1])?));
        let not = if a[3] != 0 { Some(win::read_rect(m, a[3])?) } else { None };
        let [x, y] = w.popup_place(at, size, a[2] as u32, not);
        m.cpu.write(a[4], &rect_bytes(&[x, y, x.saturating_add(size[0]), y.saturating_add(size[1])]))?;
        Err(Out::Raw(1))
    }),
];

fn menu_bar(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let h = w.hwnd(m, a[0])?;
    if m.cpu.read_u32(a[3])? != 0x30 {
        return station::fail(w, m, station::INVALID_PARAMETER);
    }
    let x = &w.win.windows[&h];
    let open = w.win.queues.get(&x.tid).and_then(|q| q.open_menu.as_ref());
    let level = |f: &dyn Fn(&menu_loop::Level) -> bool| open.and_then(|o| o.levels.iter().find(|l| f(l)));
    let (menu, whole) = match a[1] as i32 {
        -3 if x.style & CHILD == 0 => (x.menu, w.bar_of(x)),
        -1 => (x.system_menu, [0; 4]),
        -4 => (level(&|l| l.window == h).map_or(0, |l| l.menu), x.client),
        _ => (0, [0; 4]),
    };
    let Some(items) = w.win.menus.get(&menu).map(|x| &x.items) else { return Err(Out::Raw(0)) };
    let i = a[2] as u32;
    if i > items.len() as u32 {
        return Err(Out::Raw(0));
    }
    let r = if i == 0 { whole } else { w.menu_rect(h, menu, i - 1).unwrap_or([0; 4]) };
    let below = if i == 0 { None } else { w.window_of_menu(items[i as usize - 1].sub) }.map_or(0, |x| x.0.hwnd);
    let marks = level(&|l| l.menu == menu).map_or(0, |l| 1 | ((i == 0 || l.chosen == Some(i - 1)) as u64) << 1);
    m.cpu.write(
        a[3],
        &Bytes::new().u32(0x30).raw(&rect_bytes(&r)).pad(8).u64(menu as u64).u64(below as u64).u64(marks).0,
    )?;
    Err(Out::Raw(1))
}
