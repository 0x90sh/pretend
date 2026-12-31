//! Direct3D frames presented to a window. The device renders in software, so the frames are in
//! program memory.

use super::blits::{self, Fetch, Mix};
use super::canvas::{Brush, Goal, Of, Points, View};
use super::raster::{area, Change, Kind, RGB};
use super::win::{self, Rect};
use super::*;
use pretend_keep::Keep;

#[derive(Clone, Copy, Debug, Default, Keep)]
pub struct Picture {
    pub at: u64,
    pub len: u64,
    pub size: [u32; 2],
    pub format: u32,
    pub step: u32,
}

impl Picture {
    fn view(&self) -> Option<View> {
        let kind = match self.format {
            28 | 29 => Kind { bits: 32, masks: [0xff, 0xff00, 0xff_0000], colors: None },
            87 | 88 | 91 | 93 => Kind { bits: 32, masks: RGB, colors: None },
            24 => Kind { bits: 32, masks: [0x3ff, 0xf_fc00, 0x3ff0_0000], colors: None },
            85 => Kind { bits: 16, masks: [0xf800, 0x7e0, 0x1f], colors: None },
            _ => return None,
        };
        let [x, y] = self.size;
        let fits =
            x.max(y) <= 1 << 14 && x * kind.bits as u32 / 8 <= self.step && self.step as u64 * y as u64 <= self.len;
        fits.then(|| View { points: Points::Memory(self.at, self.step as i64), kind, size: [x as i32, y as i32] })
    }
}

#[derive(Clone, Debug, Keep)]
pub struct Show {
    pub window: u32,
    pub picture: Picture,
    pub from: Option<Rect>,
    pub to: Option<Rect>,
}

impl Windows {
    pub fn present(&mut self, m: &mut Machine, s: &Show) {
        let Some(view) = s.picture.view() else {
            return self
                .partial(m, "a Direct3D image has an unsupported pixel format and does not appear in the window");
        };
        if let Ok(true) = self.shown(m, s, view) {
            self.window_over(s.window, None)
        }
    }

    fn shown(&mut self, m: &mut Machine, s: &Show, view: View) -> Result<bool, Out> {
        let Some(x) = self.win.windows.get(&s.window) else { return Ok(false) };
        let (inside, style, top) = (x.client, x.style, self.win.top_of(s.window));
        let Some(t) = self.win.windows.get(&top).map(|t| t.rect) else { return Ok(false) };
        let seen: Vec<Rect> =
            self.sight(s.window, update::by_style(style)).iter().map(|r| area::moved(r, -t[0], -t[1])).collect();
        if seen.is_empty() {
            return Ok(false);
        }
        let [cx, cy] = win::size(&inside);
        let (to, from) = (s.to.unwrap_or([0, 0, cx, cy]), s.from.unwrap_or(view.all()));
        let wide = |r: Rect, x: i32, y: i32| {
            [r[0].saturating_add(x), r[1].saturating_add(y), r[2].saturating_sub(r[0]), r[3].saturating_sub(r[1])]
        };
        let to = wide(to, inside[0] - t[0], inside[1] - t[1]);
        let mut g = Goal::new(self.take_screen(m, top)?, Of::Window(top), [0, 0], seen);
        let change = Change::new(&view.kind, &g.view.kind, [0, 0xff_ffff], 0);
        let r = match Fetch::new(view, to, wide(from, 0, 0), 3, change, &areas::whole(&g.seen)) {
            Some(f) => blits::draw(m, &mut g, f, &Mix::Rop(0xcc), &Brush::None),
            None => Ok(()),
        };
        self.put_back(g);
        r.map(|_| true)
    }
}
