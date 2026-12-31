//! Drawing done by the system itself: window frames, title bars, scroll bars, open menus and window
//! backgrounds.

use super::canvas::{Brush, Goal, Of};
use super::font::Shape;
use super::menu::{Item, HIGHLIGHT, OWN_DRAWN, SEPARATOR};
use super::menu_place::{ARROW, CALLBACK, NO_CHECK};
use super::place::{border, CAPTION_HEIGHT, SCROLL_BAR};
use super::raster::letter::{cover, Outline, Point};
use super::raster::{area, rop, swapped, Change, Rect};
use super::update::{by_style, dcx, join};
use super::win::{size, style::*, Window};
use super::*;

pub const NO_CLOSE: u32 = 0x200;
const TEXT: [u32; 2] = [0x99_9999, 0];
const LINE: [u32; 2] = [0xaa_aaaa, 0x70_7070];
const FAINT: u32 = 0xbf_bfbf;
pub const WHITE: u32 = 0xff_ffff;
const THUMB: u32 = 0xcd_cdcd;
const TRIANGLE: u32 = 0x60_6060;
const CHOSEN: u32 = 0xcc_e8ff;
const BUTTON: i32 = 22;
const INDENT: i32 = 32;

pub fn color(i: usize) -> u32 {
    swapped(user::COLORS[i])
}

fn words(i: &Item) -> (String, String) {
    let t = i.text.as_deref().unwrap_or("").replace("&&", "\u{1}").replace('&', "").replace('\u{1}', "&");
    t.split_once('\t').map_or((t.clone(), String::new()), |(a, b)| (a.into(), b.into()))
}

pub struct Art {
    pub g: Goal,
}

impl Art {
    pub fn fill(&mut self, m: &mut Machine, r: Rect, color: u32) -> Result<(), Out> {
        self.g.fill(m, &[r], rop::PATTERN, &Brush::Solid(color))
    }

    pub fn edge(&mut self, m: &mut Machine, r: &mut Rect, upper: u32, lower: u32) -> Result<(), Out> {
        let [a, b, c, d] = *r;
        self.fill(m, [a, b, c, b + 1], upper)?;
        self.fill(m, [a, b, a + 1, d], upper)?;
        self.fill(m, [a, d - 1, c, d], lower)?;
        self.fill(m, [c - 1, b, c, d], lower)?;
        *r = [a + 1, b + 1, c - 1, d - 1];
        Ok(())
    }

    fn shape(&mut self, m: &mut Machine, at: [i32; 2], polygon: &[[f32; 2]], color: u32) -> Result<(), Out> {
        let o: Outline = vec![polygon.iter().map(|p| Point { x: p[0], y: p[1], on: true }).collect()];
        let to = [at[0] + self.g.org[0], at[1] + self.g.org[1]];
        typeset::ink(m, &mut self.g, to, &cover(&o), color, None, false)
    }

    pub fn text(&mut self, m: &mut Machine, f: &Shape, r: Rect, t: &str, color: u32) -> Result<(), Out> {
        let room = r[2] - r[0];
        let mut t: String = t.chars().take(1000).collect();
        if f.wide(&t) > room {
            while !t.is_empty() && f.wide(&t) + f.wide("...") > room {
                t.pop();
            }
            t += "..."
        }
        self.letters(m, f, [r[0], r[1] + (r[3] - r[1] - f.high()) / 2], &t, color, Some(r))
    }

    pub fn letters(
        &mut self,
        m: &mut Machine,
        f: &Shape,
        at: [i32; 2],
        t: &str,
        color: u32,
        cut: Option<Rect>,
    ) -> Result<(), Out> {
        let t: Vec<u16> = t.encode_utf16().collect();
        let signs = f.signs(&t);
        let base = at[1] + f.ascent + self.g.org[1];
        let cut = cut.map(|r| area::moved(&r, self.g.org[0], self.g.org[1]));
        let mut x = at[0] + self.g.org[0];
        for (s, step) in signs.iter().zip(f.steps(&t, &signs)) {
            typeset::ink(m, &mut self.g, [x, base], &f.mask(*s), color, cut, f.sharp)?;
            x += step
        }
        Ok(())
    }

    fn triangle(&mut self, m: &mut Machine, at: [i32; 2], upright: bool, other: bool, color: u32) -> Result<(), Out> {
        for i in 0..4 {
            let half = if other { 3 - i } else { i };
            let line = if upright {
                [at[0] - half, at[1] + i, at[0] + half + 1, at[1] + i + 1]
            } else {
                [at[0] + i, at[1] - half, at[0] + i + 1, at[1] + half + 1]
            };
            self.fill(m, line, color)?
        }
        Ok(())
    }

    fn arrows(&mut self, m: &mut Machine, x: &Window) -> Result<(), Out> {
        let ([w, h], edge) = (size(&x.rect), x.client[1] - x.rect[1]);
        self.triangle(m, [w / 2, edge + ARROW / 2 - 2], true, false, TRIANGLE)?;
        self.triangle(m, [w / 2, h - edge - ARROW / 2 - 2], true, true, TRIANGLE)
    }

    fn scroll(&mut self, m: &mut Machine, r: Rect, numbers: [i32; 4], upright: bool) -> Result<(), Out> {
        self.fill(m, r, color(15))?;
        let long = if upright { r[3] - r[1] } else { r[2] - r[0] };
        let button = SCROLL_BAR.min(long / 2);
        let ([a, b], useful) = thumb(numbers, long);
        let useful = useful && b <= long - button;
        if useful {
            let at = if upright { [r[0], r[1] + a, r[2], r[1] + b] } else { [r[0] + a, r[1], r[0] + b, r[3]] };
            self.fill(m, at, THUMB)?
        }
        for (from, other) in [(0, false), (long - button, true)] {
            let from = from + button / 2 - 2;
            let at = if upright { [r[0] + SCROLL_BAR / 2, r[1] + from] } else { [r[0] + from, r[1] + SCROLL_BAR / 2] };
            self.triangle(m, at, upright, other, if useful { TRIANGLE } else { FAINT })?
        }
        Ok(())
    }
}

fn buttons(x: &Window, closes: bool) -> Vec<(u32, Rect, bool)> {
    let (b, [w, _]) = (border(x.style, x.ex), size(&x.rect));
    if x.style & SYSMENU == 0 {
        return vec![];
    }
    let place = |i: i32| [w - b - BUTTON * (i + 1), b, w - b - BUTTON * i, b + CAPTION_HEIGHT - 1];
    let mut all = vec![(0xf060, place(0), closes)];
    if x.style & (MINIMIZEBOX | MAXIMIZEBOX) != 0 && x.ex & EX_TOOLWINDOW == 0 {
        all.push((0xf030, place(1), x.style & MAXIMIZEBOX != 0));
        all.push((0xf020, place(2), x.style & MINIMIZEBOX != 0))
    }
    all
}

pub fn thumb([low, high, page, at]: [i32; 4], long: i32) -> ([i32; 2], bool) {
    let free = (long - 2 * SCROLL_BAR).max(0) as i64;
    let range = (high as i64 - low as i64 + 1).max(1);
    let thumb = if page > 0 { (free * page as i64 / range).clamp(8, free.max(8)) } else { SCROLL_BAR as i64 };
    let first =
        SCROLL_BAR as i64 + (free - thumb).max(0) * (at as i64 - low as i64) / (range - page.max(1) as i64).max(1);
    ([first as i32, (first + thumb) as i32], high as i64 - low as i64 >= page.max(1) as i64)
}

impl Windows {
    fn around(&mut self, m: &mut Machine, x: &Window) -> Result<Option<Art>, Out> {
        let top = self.win.top_of(x.hwnd);
        let Some(t) = self.win.windows.get(&top).map(|t| t.rect) else { return Ok(None) };
        let seen = join(&self.sight(x.hwnd, dcx::WINDOW | by_style(x.style) & dcx::CLIPSIBLINGS), &[x.client], 4);
        if seen.is_empty() {
            return Ok(None);
        }
        let seen = seen.iter().map(|r| area::moved(r, -t[0], -t[1])).collect();
        let view = self.take_screen(m, top)?;
        Ok(Some(Art { g: Goal::new(view, Of::Window(top), [x.rect[0] - t[0], x.rect[1] - t[1]], seen) }))
    }

    pub fn draw_frame(&mut self, m: &mut Machine, h: u32) {
        self.draw_frame_in(m, h, None)
    }

    pub fn draw_frame_in(&mut self, m: &mut Machine, h: u32, part: Option<Vec<Rect>>) {
        let Some(x) = self
            .win
            .windows
            .get(&h)
            .filter(|x| x.parent != 0 && x.rect != x.client && x.style & MINIMIZE == 0)
            .cloned()
        else {
            return;
        };
        let Ok(Some(mut art)) = self.around(m, &x) else { return };
        if let Some(p) = part {
            let by = [0, 1].map(|i| art.g.org[i] - x.rect[i]);
            art.g.limit(&p.iter().map(|r| area::moved(r, by[0], by[1])).collect::<Vec<_>>())
        }
        let _ = self.frame_on(m, &mut art, &x);
        self.put_back(art.g)
    }

    pub fn title_changed(&mut self, m: &mut Machine, h: u32) {
        let Some(x) = self.win.windows.get(&h) else { return };
        if !self.has_trim(m, x) {
            self.draw_frame(m, h)
        } else if x.menu != 0 {
            self.draw_bar(m, h)
        }
    }

    pub fn draw_bar(&mut self, m: &mut Machine, h: u32) {
        let Some(x) = self
            .win
            .windows
            .get(&h)
            .filter(|x| x.parent != 0 && x.menu != 0 && x.style & (MINIMIZE | CHILD) == 0)
            .cloned()
        else {
            return;
        };
        let Ok(Some(mut art)) = self.around(m, &x) else { return };
        let bar = area::moved(&self.bar_of(&x), -x.rect[0], -x.rect[1]);
        let _ = self.bar_on(m, &mut art, &x, bar);
        self.put_back(art.g)
    }

    fn frame_on(&mut self, m: &mut Machine, art: &mut Art, x: &Window) -> Result<(), Out> {
        let [w, h] = size(&x.rect);
        let mut r = [0, 0, w, h];
        let titled = x.style & CAPTION == CAPTION;
        let border = border(x.style, x.ex);
        let trimmed = self.has_trim(m, x);
        if trimmed {
            r = [border, border, w - border, h - border]
        } else if titled || x.style & THICKFRAME != 0 {
            art.fill(m, r, WHITE)?;
            let line = LINE[x.lit as usize];
            art.edge(m, &mut r, line, line)?;
            r = [border, border, w - border, h - border]
        } else if border == 3 {
            art.edge(m, &mut r, color(22), color(21))?;
            art.edge(m, &mut r, color(20), color(16))?;
            art.edge(m, &mut r, color(15), color(15))?
        } else if border == 1 {
            art.edge(m, &mut r, color(6), color(6))?
        }
        if titled {
            if !trimmed {
                self.title_on(m, art, x, [r[0], r[1], r[2], r[1] + CAPTION_HEIGHT])?
            }
            r[1] += CAPTION_HEIGHT
        }
        if x.menu != 0 && x.style & CHILD == 0 {
            let bar = area::moved(&self.bar_of(x), -x.rect[0], -x.rect[1]);
            self.bar_on(m, art, x, bar)?;
            r[1] = bar[3] + 1
        }
        if x.ex & EX_CLIENTEDGE != 0 {
            art.edge(m, &mut r, color(16), color(20))?;
            art.edge(m, &mut r, color(21), color(22))?
        }
        if x.ex & EX_STATICEDGE != 0 {
            art.edge(m, &mut r, color(16), color(20))?
        }
        let c = area::moved(&x.client, -x.rect[0], -x.rect[1]);
        let bars = [x.style & HSCROLL != 0 && c[3] < r[3], x.style & VSCROLL != 0 && c[2] < r[2]];
        if bars[1] {
            art.scroll(m, [c[2], c[1], c[2] + SCROLL_BAR, c[3]], x.scroll[1], true)?
        }
        if bars[0] {
            art.scroll(m, [c[0], c[3], c[2], c[3] + SCROLL_BAR], x.scroll[0], false)?
        }
        if bars == [true; 2] {
            art.fill(m, [c[2], c[3], r[2], r[3]], color(15))?
        }
        Ok(())
    }

    fn title_on(&mut self, m: &mut Machine, art: &mut Art, x: &Window, r: Rect) -> Result<(), Out> {
        let closes = self.win.class_of(x.hwnd).is_none_or(|c| c.style & NO_CLOSE == 0);
        let text = TEXT[x.lit as usize];
        let all = buttons(x, closes);
        let mut left = r[0] + 2;
        let picture = if x.style & SYSMENU != 0 && x.ex & (EX_DLGMODALFRAME | EX_TOOLWINDOW) == 0 {
            self.small_icon(x)
        } else {
            0
        };
        if picture != 0 {
            let at = [left, r[1] + (r[3] - r[1] - 16) / 2];
            self.icon_on(m, &mut art.g, picture, at, [16, 16])?;
            left += 21
        }
        let right = all.iter().map(|b| b.1[0]).min().unwrap_or(r[2]) - 4;
        if let Some(t) = x.text.as_ref().filter(|_| left < right) {
            let f = self.look_font(m, false);
            art.text(m, &f, [left, r[1], right, r[3]], t, text)?
        }
        for (cmd, b, usable) in all {
            let at = [(b[0] + b[2]) / 2 - 5, (b[1] + b[3]) / 2 - 4];
            let c = if usable { text } else { FAINT };
            let mut r = [at[0], at[1], at[0] + 10, at[1] + 10];
            match cmd {
                0xf060 => {
                    let one: [[f32; 2]; 4] = [[0., 0.7], [0.7, 0.], [10., 9.3], [9.3, 10.]];
                    art.shape(m, at, &one, c)?;
                    art.shape(m, at, &one.map(|p| [10. - p[0], p[1]]), c)?
                }
                0xf030 if x.style & MAXIMIZE != 0 => {
                    art.fill(m, [r[0] + 2, r[1], r[2], r[1] + 1], c)?;
                    art.fill(m, [r[2] - 1, r[1], r[2], r[3] - 2], c)?;
                    r = [r[0], r[1] + 2, r[2] - 2, r[3]];
                    art.edge(m, &mut r, c, c)?
                }
                0xf030 => art.edge(m, &mut r, c, c)?,
                _ => art.fill(m, [r[0], r[1] + 5, r[2], r[1] + 6], c)?,
            }
        }
        Ok(())
    }

    fn bar_on(&mut self, m: &mut Machine, art: &mut Art, x: &Window, bar: Rect) -> Result<(), Out> {
        art.fill(m, [bar[0], bar[1], bar[2], bar[3] + 1], WHITE)?;
        let items = self.win.menus.get(&x.menu).map_or(vec![], |x| x.items.clone());
        for (i, item) in items.iter().enumerate() {
            let Some(r) = self.menu_rect(x.hwnd, x.menu, i as u32) else { continue };
            let r = area::moved(&r, -x.rect[0], -x.rect[1]);
            if item.state & HIGHLIGHT != 0 {
                art.fill(m, r, CHOSEN)?
            }
            let left = self.picture_on(m, art, item, [r[0] + 4, r[1] + 1, r[2], r[3] - 1])?;
            let f = self.look_font(m, item.is_default());
            art.text(
                m,
                &f,
                [r[0] + 7 + left, r[1], r[2], r[3]],
                &words(item).0,
                if item.usable() { 0 } else { color(17) },
            )?
        }
        Ok(())
    }

    fn picture_on(&mut self, m: &mut Machine, art: &mut Art, i: &Item, r: Rect) -> Result<i32, Out> {
        let Some(b) = self.draw.bitmap(i.picture as u32).filter(|_| i.picture != CALLBACK) else { return Ok(0) };
        let ([cx, cy], kind, view) = (b.size, b.kind.clone(), b.view());
        let at = [r[0], r[1] + (r[3] - r[1] - cy) / 2];
        let to = [at[0], at[1], at[0].saturating_add(cx).min(r[2]), at[1].saturating_add(cy)];
        let to = area::moved(&to, art.g.org[0], art.g.org[1]);
        let mut change = Change::new(&kind, &art.g.view.kind, [0, 0xff_ffff], 0);
        art.g.each(m, &to, true, &mut |m, x, y, row| {
            let mut new = vec![0; row.len()];
            view.row(m, x - to[0], y - to[1], &mut new)?;
            // bitmaps with an alpha channel are already premultiplied
            let alpha = kind.bits == 32 && new.iter().any(|v| v >> 24 != 0);
            if !alpha {
                change.row(&mut new)
            }
            for (old, v) in row.iter_mut().zip(new) {
                let part = |at: u32| ((v >> at & 0xff) + (*old >> at & 0xff) * (255 - (v >> 24)) / 255).min(255) << at;
                *old = if alpha { part(0) | part(8) | part(16) } else { v }
            }
            Ok(())
        })?;
        Ok(cx)
    }

    pub fn draw_menu(&mut self, m: &mut Machine, menu: u32, fresh: bool) {
        let Some(x) = self.window_of_menu(menu).map(|x| x.0.clone()) else {
            let bar = self
                .win
                .windows
                .values()
                .find(|x| x.menu == menu && x.style & (CHILD | VISIBLE) == VISIBLE)
                .map(|x| x.hwnd);
            return bar.into_iter().for_each(|h| self.draw_bar(m, h));
        };
        let Ok(view) = self.take_screen(m, x.hwnd) else { return };
        let all = view.all();
        let mut art = Art { g: Goal::new(view, Of::Window(x.hwnd), [0, 0], vec![all]) };
        let _ = self.popup_on(m, &mut art, &x, menu, fresh);
        self.put_back(art.g)
    }

    fn popup_on(&mut self, m: &mut Machine, art: &mut Art, x: &Window, menu: u32, fresh: bool) -> Result<(), Out> {
        let Some(own) = self.win.menus.get(&menu).cloned() else { return Ok(()) };
        let (plain, high) = (own.style & NO_CHECK != 0, self.popup_entries(&own).1[1]);
        let [w, h] = size(&x.rect);
        let mut r = [0, 0, w, h];
        art.edge(m, &mut r, color(16), color(16))?;
        if fresh {
            art.fill(m, r, color(4))?
        }
        let edge = [x.client[0] - x.rect[0], x.client[1] - x.rect[1]];
        let ends = if high > h - 2 * edge[1] { ARROW } else { 0 };
        for (i, item) in own.items.iter().enumerate() {
            let Some(r) = self.menu_rect(0, menu, i as u32).filter(|_| item.kind & OWN_DRAWN == 0) else { continue };
            let r = area::moved(&r, -x.rect[0], -x.rect[1]);
            if r[1] < edge[1] + ends || r[3] > h - edge[1] - ends {
                continue;
            }
            art.fill(m, r, if item.state & HIGHLIGHT != 0 { CHOSEN } else { color(4) })?;
            let middle = (r[1] + r[3]) / 2;
            if item.kind & SEPARATOR != 0 {
                art.fill(m, [r[0] + 4, middle, r[2] - 4, middle + 1], color(16))?;
                continue;
            }
            let c = if item.usable() { 0 } else { color(17) };
            let left = r[0] + if plain { 10 } else { INDENT };
            if !item.checked() {
                self.picture_on(m, art, item, [r[0] + 8, r[1], left - 2, r[3]])?;
            } else if item.kind & 0x200 != 0 {
                art.fill(m, [r[0] + 12, middle - 2, r[0] + 17, middle + 3], c)?
            } else if !plain {
                art.shape(
                    m,
                    [r[0] + 10, middle - 5],
                    &[[0., 5.2], [1.1, 4.1], [3.6, 6.6], [9., 1.2], [10.1, 2.3], [3.6, 8.8]],
                    c,
                )?
            }
            let f = self.look_font(m, item.is_default());
            let (name, keys) = words(item);
            art.text(m, &f, [left, r[1], r[2] - 8, r[3]], &name, c)?;
            if !keys.is_empty() {
                art.text(m, &f, [r[2] - 18 - f.wide(&keys), r[1], r[2] - 8, r[3]], &keys, c)?
            }
            if item.sub != 0 {
                art.shape(m, [r[2] - 14, middle - 4], &[[0., 0.], [4.5, 4.5], [0., 9.]], c)?
            }
        }
        if ends != 0 {
            art.arrows(m, x)?
        }
        Ok(())
    }

    pub fn draw_arrows(&mut self, m: &mut Machine, window: u32) {
        let Some(x) = self.win.windows.get(&window).cloned() else { return };
        let Ok(view) = self.take_screen(m, window) else { return };
        let all = view.all();
        let mut art = Art { g: Goal::new(view, Of::Window(window), [0, 0], vec![all]) };
        let _ = art.arrows(m, &x);
        self.put_back(art.g)
    }

    pub fn draw_title(
        &mut self,
        m: &mut Machine,
        h: u32,
        dc: u64,
        r: Rect,
        text: Option<String>,
        icon: u32,
        how: u32,
    ) -> R {
        let Some(x) = self.win.windows.get(&h).cloned() else { return Err(Out::Raw(0)) };
        let text = text.or_else(|| x.text.as_deref().map(String::from)).unwrap_or_default();
        let picture = if icon != 0 { icon } else { self.small_icon(&x) };
        let f = self.look_font(m, false);
        self.drawing(m, dc, |w, m, p| {
            let [a, b] = [p.map.point([r[0], r[1]]), p.map.point([r[2], r[3]])];
            let org = p.g.org;
            let empty = Goal::new(
                canvas::View { points: canvas::Points::Nothing, kind: p.g.view.kind.clone(), size: [0; 2] },
                Of::Nothing,
                org,
                vec![],
            );
            let mut art = Art { g: std::mem::replace(&mut p.g, empty) };
            let r = [a[0], a[1], b[0], b[1]];
            let lit = how & 1 != 0;
            let mut left = r[0] + 2;
            let done = (|| {
                art.fill(m, r, art.g.view.kind.point(color(if lit { 2 } else { 3 })))?;
                if how & 4 != 0 {
                    w.icon_on(m, &mut art.g, picture, [left, r[1] + (r[3] - r[1] - 16) / 2], [16, 16])?;
                    left += 21
                }
                if how & 8 != 0 {
                    art.text(m, &f, [left, r[1], r[2], r[3]], &text, color(if lit { 9 } else { 19 }))?
                }
                Ok(1)
            })();
            p.g = art.g;
            done
        })
    }

    pub fn draw_back(&mut self, m: &mut Machine, h: u32, dc: u64) -> bool {
        let Some(brush) = self.win.class_of(h).map(|c| c.brush).filter(|b| *b != 0) else { return false };
        // a system color is stored as its index plus one
        let brush = if brush <= user::COLORS.len() as u64 { gdi::color_brush(brush as u32 - 1) } else { brush };
        let _ = self.brushed(m, dc, brush as u32, None);
        true
    }

    pub fn brushed(&mut self, m: &mut Machine, dc: u64, brush: u32, r: Option<Rect>) -> R {
        self.drawing(m, dc, |w, m, p| {
            let b = w.brush_in(p, &w.brush_of(&p.a, brush));
            let all = r.unwrap_or(p.g.bounds());
            p.g.fill(m, &[all], rop::PATTERN, &b)?;
            Ok(1)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn where_the_position_is() {
        assert_eq!(thumb([0, 99, 10, 0], 134), ([17, 27], true));
        assert_eq!(thumb([0, 99, 10, 90], 134), ([107, 117], true));
        assert!(!thumb([0, 9, 10, 0], 134).1);
        thumb([i32::MIN, i32::MAX, 0, 0], 20);
    }
}
