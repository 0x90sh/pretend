//! Screenshots of the guest: all visible windows, a single window or a console.

use super::canvas::{Brush, Goal, Of, Points, View};
use super::cells::{self, Screen};
use super::raster::{area, png, rop, swapped, Kind, Rect, Surface};
use super::update::join;
use super::win::{size, style::*};
use super::*;
use crate::machine::Os;

const CELL: [i32; 2] = [8, 16];
const MOST: [i16; 2] = [400, 200];

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum What {
    Windows,
    Window(u32),
    Console(u32),
}

pub struct Shot {
    pub at: [i32; 2],
    pub size: [i32; 2],
    pub png: Vec<u8>,
}

pub fn corner(m: &Machine, what: What) -> Option<[i32; 2]> {
    let Os::Windows(w) = &m.sys.os else { return None };
    w.part_seen(m, what).map(|r| [r[0], r[1]])
}

pub fn under(m: &Machine, h: u32, at: [i32; 2]) -> Option<(u32, [i32; 2])> {
    let from = corner(m, What::Window(h))?;
    let Os::Windows(w) = &m.sys.os else { return None };
    let at = [0, 1].map(|i| from[i].saturating_add(at[i]));
    if w.win.top_of(w.window_at(w.desk_of_front(), at)) == w.win.top_of(h) {
        return Some((0, at));
    }
    let h = w.window_at(h, at);
    let c = w.win.windows.get(&h)?.client;
    Some((h, [0, 1].map(|i| at[i].wrapping_sub(c[i]))))
}

pub fn take(m: &mut Machine, what: What) -> Option<Shot> {
    let (at, s) = m.with_os(|os, m| {
        let Os::Windows(w) = os else { return None };
        match what {
            What::Console(n) => Some(([0, 0], Arc::make_mut(w).console_picture(m, n)?)),
            _ => {
                let r = w.part_seen(m, what)?;
                let only = if let What::Window(h) = what { Some(w.win.top_of(h)) } else { None };
                let mut s = Arc::make_mut(w).composed(m, r, only, false);
                w.caret_on(&mut s, r, only);
                Some(([r[0], r[1]], s))
            }
        }
    })?;
    let [cx, cy] = s.size;
    let mut points = vec![0; cx as usize * cy as usize];
    points.chunks_exact_mut(cx as usize).enumerate().for_each(|(y, row)| s.read(0, y as i32, row));
    Some(Shot { at, size: s.size, png: png::png(cx as usize, &points) })
}

impl Windows {
    pub fn part_seen(&self, m: &Machine, what: What) -> Option<Rect> {
        let seen = |x: &win::Window| if self.has_trim(m, x) { dwm::seen(x) } else { x.rect };
        let r = match what {
            What::Windows => {
                let on = |x: &&win::Window| area::both(&seen(x), &[0, 0, user::WIDTH, user::HEIGHT]);
                self.tops().iter().filter(|x| x.console.is_none()).filter_map(on).reduce(|a, b| win::around(&a, &b))?
            }
            What::Window(h) => {
                let (x, top) = (self.win.windows.get(&h)?, self.win.windows.get(&self.win.top_of(h))?);
                if top.style & (VISIBLE | MINIMIZE) != VISIBLE {
                    return None;
                }
                area::both(&x.rect, &seen(top))?
            }
            What::Console(_) => return None,
        };
        let [cx, cy] = size(&r).map(|v| v.min(1 << 14));
        (cx > 0 && cy > 0).then_some([r[0], r[1], r[0] + cx, r[1] + cy])
    }

    fn caret_on(&self, s: &mut Surface, r: Rect, only: Option<u32>) {
        let (front, tid) =
            (self.win.top_of(self.win.front), self.win.windows.get(&self.win.front).map_or(0, |x| x.tid));
        let Some((h, [x, y, cx, cy], hidden)) = self.see_hands(tid).and_then(|h| h.caret) else { return };
        if hidden > 0 || self.win.top_of(h) != front || only.is_some_and(|t| t != front) {
            return;
        }
        let Some(c) = self.win.windows.get(&h).map(|x| x.client) else { return };
        let at = [c[0].wrapping_add(x), c[1].wrapping_add(y)];
        let place = [at[0], at[1], at[0].wrapping_add(cx.max(1)), at[1].wrapping_add(cy)];
        let mut seen = join(&self.sight(h, 0), &[place], 1);
        for x in self.tops().iter().filter(|_| only.is_none()).take_while(|x| x.hwnd != front) {
            seen = join(&seen, &self.shaped(x.hwnd), 4)
        }
        for p in seen.iter().filter_map(|p| area::both(p, &r)) {
            let mut row = vec![0; (p[2] - p[0]) as usize];
            for y in p[1]..p[3] {
                s.read(p[0] - r[0], y - r[1], &mut row);
                row.iter_mut().for_each(|v| *v ^= 0xff_ffff);
                s.write(p[0] - r[0], y - r[1], &row)
            }
        }
    }

    fn console_picture(&mut self, m: &mut Machine, n: u32) -> Option<Surface> {
        let c = self.cons.get(&n)?;
        let s = c.screens.get(&c.seen).or(c.screens.get(&0))?.clone();
        let mut font = setting::log_font(false);
        font[..4].copy_from_slice(&(CELL[1] as u32).to_le_bytes());
        // FIXED_PITCH | FF_MODERN
        font[27] = 0x31;
        font[28..].fill(0);
        "Consolas"
            .encode_utf16()
            .enumerate()
            .for_each(|(i, c)| font[28 + 2 * i..][..2].copy_from_slice(&c.to_le_bytes()));
        let font = self.font_for(m, &font, &[16., 0., 0., 16.], false, false);
        let part = s.part_shown();
        let cells = [part.x.1 - part.x.0 + 1, part.y.1 - part.y.0 + 1];
        let cells = [0, 1].map(|i| cells[i].clamp(1, MOST[i]));
        let whole = [0, 1].map(|i| cells[i] as i32 * CELL[i]);
        let view = View { points: Points::Own(Arc::new(Surface::new(whole, 32, 4))), kind: Kind::new(32), size: whole };
        let mut g = Goal::new(view, Of::Nothing, [0, 0], vec![[0, 0, whole[0], whole[1]]]);
        for y in 0..cells[1] {
            for x in 0..cells[0] {
                cell(m, &mut g, &font, &s, [x + part.x.0, y + part.y.0], [x as i32 * CELL[0], y as i32 * CELL[1]])
                    .ok()?
            }
        }
        match g.view.points {
            Points::Own(s) => Arc::try_unwrap(s).ok(),
            _ => None,
        }
    }
}

fn cell(
    m: &mut Machine,
    g: &mut Goal,
    font: &font::Shape,
    s: &Screen,
    [x, y]: [i16; 2],
    at: [i32; 2],
) -> Result<(), Out> {
    let (letter, how) = s.cell(x, y);
    let mut colors = [how & 15, how >> 4 & 15].map(|c| swapped(cells::COLORS[c as usize]));
    if how & 0x4000 != 0 {
        colors.swap(0, 1)
    }
    let place = [at[0], at[1], at[0] + CELL[0], at[1] + CELL[1]];
    g.fill(m, &[place], rop::PATTERN, &Brush::Solid(colors[1]))?;
    if letter > 32 && !(0xd800..0xe000).contains(&letter) {
        let to = [at[0], at[1] + (CELL[1] - font.high()) / 2 + font.ascent];
        typeset::ink(m, g, to, &font.mask(font.sign(letter as u32)), colors[0], Some(place), font.sharp)?
    }
    if how & 0x8000 != 0 {
        g.fill(m, &[[place[0], place[3] - 1, place[2], place[3]]], rop::PATTERN, &Brush::Solid(colors[0]))?
    }
    let (high, shown) = s.cursor;
    if shown != 0 && s.at == (x, y) {
        let high = (CELL[1] * high.clamp(1, 100) as i32 / 100).max(1);
        g.fill(
            m,
            &[[place[0], place[3] - high, place[2], place[3]]],
            rop::PATTERN,
            &Brush::Solid(swapped(cells::COLORS[7])),
        )?
    }
    Ok(())
}
