//! The window frame of the desktop window manager: a light title bar, a thin border and rounded
//! corners. It is not part of the window surface and is only drawn when the screen is composed.

use super::canvas::{Goal, Of, Points, View};
use super::place::{border, CAPTION_HEIGHT};
use super::raster::letter::Mask;
use super::raster::{area, swapped, Kind, Rect, Surface};
use super::win::{size, style::*, Window};
use super::*;

const ROUND: i32 = 8;
const LINE: [f32; 2] = [0.25, 0.4];
const STRONG: [f32; 2] = [0.4, 1.0];
const NO_USE: f32 = 0.2;
const LINE_PART: u32 = 0;
const TITLE_PART: u32 = 1;
const TEXT_PART: u32 = 2;
const NO_COLOR: u32 = 1;
const SMALL: [u32; 2] = [0xda_dada, 0xc7_5050];

pub mod part {
    pub const TITLE: i16 = 2;
    pub const SMALLER: i16 = 8;
    pub const LARGER: i16 = 9;
    pub const AWAY: i16 = 20;
    pub const HELP: i16 = 21;
}

const CROSS: &[&str] = &[
    "92......29",
    "292....292",
    ".292..292.",
    "..292292..",
    "...2992...",
    "...2992...",
    "..292292..",
    ".292..292.",
    "292....292",
    "92......29",
];

const SQUARE: &[&str] = &[
    "6########6",
    "#........#",
    "#........#",
    "#........#",
    "#........#",
    "#........#",
    "#........#",
    "#........#",
    "#........#",
    "6########6",
];

const BACK: &[&str] = &[
    "..6####96.",
    ".......286",
    "6######6.#",
    "#......#.#",
    "#......#.#",
    "#......#.#",
    "#......#.#",
    "#......#.6",
    "#......#..",
    "6######6..",
];

const DASH: &[&str] = &["..........", "", "", "", "", "##########"];
const ASK: &[&str] = &["19##7", "25.3#4", "....85", "...4#2", "..4#4", "..94", "..#2", "..21", "..52", "..#6"];
const SMALL_CROSS: &[&str] = &["##.##", ".###.", "..#..", ".###.", "##.##"];

#[derive(Clone, Copy)]
struct Look {
    text: u32,
    sign: u32,
    strong: f32,
}

pub struct Trim {
    bounds: Rect,
    inside: Rect,
    title: Surface,
    ground: u32,
    line: (u32, f32),
    round: i32,
}

fn mixed(over: u32, below: u32, part: f32) -> u32 {
    [0, 8, 16].iter().fold(0, |n, at| {
        let (a, b) = ((over >> at & 0xff) as f32, (below >> at & 0xff) as f32);
        n | ((a * part + b * (1. - part) + 0.5) as u32).min(255) << at
    })
}

impl Trim {
    pub fn over(&self, x: i32, y: i32, row: &mut [u32], below: &[u32]) {
        let (b, i) = (self.bounds, self.inside);
        if y < b[1] || y >= b[3] {
            return row.copy_from_slice(below);
        }
        let flat = y >= b[1] + ROUND && y < b[3] - ROUND && y >= i[1] && y < i[3];
        let mut title = vec![];
        if y < i[1] {
            title.resize(row.len(), 0);
            self.title.read(x, y, &mut title)
        }
        for (k, v) in row.iter_mut().enumerate() {
            let x = x + k as i32;
            if x < b[0] || x >= b[2] {
                *v = below[k];
                continue;
            }
            let own = x >= i[0] && x < i[2];
            if flat && own && x > b[0] && x < b[2] - 1 {
                continue;
            }
            if y < i[1] {
                *v = title[k]
            } else if !own || y >= i[3] {
                *v = self.ground
            }
            let (whole, full) = self.cover([x, y]);
            if full < 1. {
                let line = mixed(self.line.0, below[k], self.line.1);
                *v = mixed(*v, mixed(line, below[k], ((whole - full) / (1. - full)).clamp(0., 1.)), full)
            }
        }
    }

    fn cover(&self, at: [i32; 2]) -> (f32, f32) {
        let b = self.bounds;
        let side = |k: usize| (at[k] - b[k]).min(b[k + 2] - 1 - at[k]);
        let (x, y, r) = (side(0), side(1), self.round);
        let line = (self.line.1 > 0.) as i32;
        if x < r && y < r {
            let far = ((r - x) as f32 - 0.5).hypot((r - y) as f32 - 0.5);
            let part = |r: i32| (r as f32 - far + 0.5).clamp(0., 1.);
            return (part(r), part(r - line));
        }
        (1., if x.min(y) < line { 0. } else { 1. })
    }
}

fn margins(x: &Window) -> [i32; 4] {
    let b = border(x.style, x.ex) + if x.ex & EX_CLIENTEDGE != 0 { 2 } else { 0 };
    let top = b + if x.style & CAPTION == CAPTION { CAPTION_HEIGHT } else { 0 };
    let own = [x.client[0] - x.rect[0], x.client[1] - x.rect[1], x.rect[2] - x.client[2], x.rect[3] - x.client[3]];
    let none = x.style & MINIMIZE != 0 || x.client[0] >= x.client[2] || x.client[1] >= x.client[3];
    [b, top, b, b]
        .into_iter()
        .zip(own)
        .map(|(b, own)| if none { b } else { own.clamp(0, b) })
        .collect::<Vec<_>>()
        .try_into()
        .unwrap()
}

pub fn bounds(x: &Window) -> Rect {
    let [w, h] = size(&x.rect);
    let b = margins(x).map(|v| (v - 1).max(0));
    match x.style {
        s if s & MINIMIZE != 0 => [b[0], 0, w - b[2], h],
        s if s & MAXIMIZE != 0 => [b[0] + 1, b[0] + 1, w - b[2] - 1, h - b[3] - 1],
        _ => [b[0], 0, w - b[2], h - b[3]],
    }
}

pub fn end(x: &Window) -> i32 {
    let right = margins(x)[2];
    size(&x.rect)[0] - if right == 0 { 7 } else { right - 1 } - if x.style & MAXIMIZE != 0 { 2 } else { 0 }
}

pub fn buttons(x: &Window, closes: bool) -> Vec<(i16, Rect, bool)> {
    if x.style & CAPTION != CAPTION || x.style & SYSMENU == 0 {
        return vec![];
    }
    let (top, large, e) = (margins(x)[1], x.style & MAXIMIZE != 0, end(x));
    let place = |from: i32, to: i32| {
        if large {
            [e - from, 8, e - to + (to == 0) as i32, top - 1]
        } else {
            [e - from, 1, e - to, top]
        }
    };
    let last = (part::AWAY, place(47, 0), closes);
    match x.style & (MINIMIZEBOX | MAXIMIZEBOX) {
        _ if x.ex & EX_TOOLWINDOW != 0 => vec![(part::AWAY, [e - 22, 7, e - 1, 28], closes)],
        0 if x.ex & EX_CONTEXTHELP != 0 => vec![(part::HELP, place(94, 47), true), last],
        0 => vec![(part::AWAY, place(34, 0), closes)],
        s => vec![
            (part::SMALLER, place(140, 93), s & MINIMIZEBOX != 0),
            (part::LARGER, place(93, 47), s & MAXIMIZEBOX != 0),
            last,
        ],
    }
}

impl Windows {
    pub fn themed(&self, m: &Machine) -> bool {
        m.sys.world.files.themes.as_ref().is_some_and(|t| t.there())
    }

    pub fn has_trim(&self, m: &Machine, x: &Window) -> bool {
        x.parent != 0
            && x.style & CHILD == 0
            && dwm::draws(x)
            && self.themed(m)
            && !self.draw.glass.contains_key(&x.hwnd)
    }

    pub fn button_at(&self, m: &Machine, h: u32, at: [i32; 2]) -> Option<i16> {
        let x = self.win.windows.get(&h).filter(|x| self.has_trim(m, x))?;
        let at = [at[0] - x.rect[0], at[1] - x.rect[1]];
        let on = |r: &Rect| (r[0]..r[2]).contains(&at[0]) && (r[1]..r[3]).contains(&at[1]);
        buttons(x, true).into_iter().find(|b| on(&b.1)).map(|b| b.0)
    }

    pub fn trims(&mut self, m: &mut Machine, r: &Rect, only: Option<u32>) -> BTreeMap<u32, Trim> {
        let near =
            |x: &&Window| only.is_none_or(|h| h == x.hwnd) && area::both(&x.rect, r).is_some() && self.has_trim(m, x);
        let all: Vec<Window> = self.tops().into_iter().filter(near).cloned().collect();
        all.into_iter().map(|x| (x.hwnd, self.trim(m, &x))).collect()
    }

    fn trim(&mut self, m: &mut Machine, x: &Window) -> Trim {
        let ([w, h], at) = (size(&x.rect), margins(x));
        let told = |k: u32| x.told.get(&k).copied();
        let own = |part: u32| told(dwm::COLORS + part).filter(|c| c >> 24 == 255).map(|c| swapped(c & 0xff_ffff));
        let ground = own(TITLE_PART).unwrap_or(if told(dwm::DARK).unwrap_or(0) != 0 { 0x20_2020 } else { 0xf3_f3f3 });
        let bright =
            [(16, 299), (8, 587), (0, 114)].iter().map(|(at, n)| (ground >> at & 0xff) * n).sum::<u32>() / 1000;
        let sign = if bright < 128 { frames::WHITE } else { 0 };
        let strong = STRONG[x.lit as usize];
        let look = Look { text: own(TEXT_PART).unwrap_or(mixed(sign, ground, strong)), sign, strong };
        let large = x.style & MAXIMIZE != 0;
        let line = match (told(dwm::COLORS + LINE_PART), own(LINE_PART)) {
            (Some(NO_COLOR), _) => (0, 0.),
            _ if large => (0, 0.),
            (_, Some(c)) => (c, 1.),
            _ => (0, LINE[x.lit as usize]),
        };
        // DWMWCP_DONOTROUND, DWMWCP_ROUNDSMALL
        let round = match told(dwm::CORNERS) {
            _ if large => 0,
            Some(1) => 0,
            Some(3) => ROUND / 2,
            _ => ROUND,
        };
        let wide = [w.clamp(1, 1 << 14), at[1].max(1)];
        let view = View { points: Points::Own(Arc::new(Surface::new(wide, 32, 4))), kind: Kind::new(32), size: wide };
        let mut art = frames::Art { g: Goal::new(view, Of::Nothing, [0, 0], vec![[0, 0, wide[0], wide[1]]]) };
        let _ = art.fill(m, [0, 0, wide[0], wide[1]], ground);
        if x.style & CAPTION == CAPTION {
            let _ = self.title_of(m, &mut art, x, at, look);
        }
        let title = match art.g.view.points {
            Points::Own(s) => Arc::unwrap_or_clone(s),
            _ => Surface::new([1, 1], 32, 4),
        };
        Trim { bounds: bounds(x), inside: [at[0], at[1], w - at[2], h - at[3]], title, ground, line, round }
    }

    fn title_of(
        &mut self,
        m: &mut Machine,
        art: &mut frames::Art,
        x: &Window,
        [left, top, ..]: [i32; 4],
        c: Look,
    ) -> Result<(), Out> {
        let large = x.style & MAXIMIZE != 0;
        let middle = |high: i32| (if large { left } else { 0 } + top - high).div_euclid(2);
        let mut at = if large { left + 2 } else { 2 * left };
        let class = self.win.class_of(x.hwnd);
        let own = x.icons != [0; 2] || class.is_some_and(|c| c.icon != 0 || c.small_icon != 0);
        let shows = x.style & SYSMENU != 0 && x.ex & EX_TOOLWINDOW == 0 && (own || x.ex & EX_DLGMODALFRAME == 0);
        let closes = class.is_none_or(|c| c.style & frames::NO_CLOSE == 0);
        let picture = if shows { self.small_icon(x) } else { 0 };
        if picture != 0 {
            self.icon_on(m, &mut art.g, picture, [at, middle(16)], [16, 16])?;
            at += 21
        }
        let all = buttons(x, closes);
        let right = all.iter().map(|b| b.1[0]).min().unwrap_or(size(&x.rect)[0] - left) - 2;
        if let Some(t) = x.text.as_ref().filter(|_| at < right) {
            let f = self.look_font(m, false);
            art.text(m, &f, [at, middle(f.high()), right, middle(f.high()) + f.high()], t, c.text)?
        }
        let y = (top - 1 + if large { 7 } else { 0 }).div_euclid(2) - 5;
        for (what, r, usable) in all {
            let strong = if usable { c.strong } else { NO_USE };
            let end = r[2] - (large && what == part::AWAY) as i32;
            let last = if r[2] - r[0] > 40 { 29 } else { 21 };
            let (from, rows) = match what {
                _ if x.ex & EX_TOOLWINDOW != 0 => {
                    art.fill(m, [r[0] + 1, r[1] + 1, r[2] - 1, r[3] - 1], SMALL[x.lit as usize])?;
                    art.sign(m, [r[0] + 8, r[1] + 8], SMALL_CROSS, frames::WHITE, c.strong)?;
                    continue;
                }
                part::AWAY => (last, CROSS),
                part::LARGER => (28, if large { BACK } else { SQUARE }),
                part::SMALLER => (27, DASH),
                _ => (25, ASK),
            };
            art.sign(m, [end - from, y], rows, c.sign, strong)?
        }
        Ok(())
    }
}

impl frames::Art {
    fn sign(&mut self, m: &mut Machine, at: [i32; 2], rows: &[&str], color: u32, strong: f32) -> Result<(), Out> {
        let part = |b: &u8| match b {
            b'#' => 1.,
            b'0'..=b'9' => (b - b'0') as f32 / 10.,
            _ => 0.,
        };
        let wide = rows.iter().map(|r| r.len()).max().unwrap_or(0);
        let cover = rows
            .iter()
            .flat_map(|r| (0..wide).map(|i| (r.as_bytes().get(i).map_or(0., part) * strong * 255.) as u8))
            .collect();
        let mask = Mask { left: 0, top: 0, size: [wide as i32, rows.len() as i32], cover };
        typeset::ink(m, &mut self.g, at, &mask, color, None, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_corner_is_round_and_the_line_goes_around() {
        let title = Surface::new([100, 31], 32, 4);
        let t = Trim { bounds: [7, 0, 93, 93], inside: [8, 31, 92, 92], title, ground: 0xff, line: (0, 1.), round: 8 };
        assert_eq!(t.cover([7, 0]), (0., 0.));
        assert_eq!(t.cover([50, 0]), (1., 0.));
        assert_eq!(t.cover([50, 1]), (1., 1.));
        let (mut row, below) = (vec![5; 100], vec![9; 100]);
        t.over(0, 50, &mut row, &below);
        assert_eq!((row[6], row[7], row[8], row[91], row[92], row[93]), (9, 0, 5, 5, 0, 9));
    }
}
