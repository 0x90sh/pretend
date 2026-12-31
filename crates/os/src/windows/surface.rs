//! Window surfaces, one per top-level window with everything inside it, and their composition on the
//! screen.

use super::canvas::{Goal, Of, Points, View};
use super::raster::{area, swapped, Change, Kind, Rect, Surface};
use super::*;
use pretend_keep::Keep;

const SCREEN: [i32; 2] = [user::WIDTH, user::HEIGHT];

#[derive(Clone, Copy, Debug, Keep)]
pub struct Glass {
    pub key: Option<u32>,
    pub alpha: u8,
    pub each: bool,
}

impl Glass {
    fn over(self, v: u32, o: u32) -> u32 {
        let own = if self.each { v >> 24 } else { 255 };
        if self.key.is_some_and(|k| v & 0xff_ffff == swapped(k)) {
            return o;
        }
        let through = 255 - own * self.alpha as u32 / 255;
        [0, 8, 16].iter().fold(0, |n, at| {
            n | (((v >> at & 0xff) * self.alpha as u32 + (o >> at & 0xff) * through) / 255).min(255) << at
        })
    }
}

impl Windows {
    pub fn screen_size(&self, top: u32) -> [i32; 2] {
        self.win
            .windows
            .get(&top)
            .filter(|_| top != 0)
            .map_or(SCREEN, |x| win::size(&x.rect).map(|v| v.clamp(1, 1 << 14)))
    }

    pub fn take_screen(&mut self, m: &mut Machine, top: u32) -> Result<View, Out> {
        let size = self.screen_size(top);
        let weight = |s: [i32; 2]| s[0] as u64 * s[1] as u64 * 4;
        let old = self.draw().screens.get_mut(&top).map(std::mem::take);
        let s = match old {
            Some(s) if s.size == size => s,
            old => {
                let had = old.as_ref().map_or(0, |s| weight(s.size));
                if self.keep(m, weight(size).saturating_sub(had) as usize).is_err() {
                    self.forget_screen(top);
                    return Err(Out::Raw(0));
                }
                self.draw().held = self.draw.held - had + weight(size);
                Arc::new(old.map_or_else(|| Surface::new(size, 32, 4), |s| s.resized(size)))
            }
        };
        Ok(View { points: Points::Own(s), kind: Kind::new(32), size })
    }

    pub fn forget_screen(&mut self, top: u32) {
        if self.draw.screens.contains_key(&top) {
            let d = self.draw();
            let size = d.screens.remove(&top).map_or([0, 0], |s| s.size);
            d.held = d.held.saturating_sub(size[0] as u64 * size[1] as u64 * 4);
            d.glass.remove(&top);
        }
    }

    pub fn glass_from(&mut self, m: &mut Machine, h: u32, dc: u64, at: [i32; 2], glass: Glass) -> Result<(), Out> {
        let d = self.need_dc(m, dc)?;
        let [cx, cy] = self.screen_size(h);
        let (from, org) =
            self.points_from(m, &d, &[at[0], at[1], at[0].saturating_add(cx), at[1].saturating_add(cy)])?;
        let mut to = self.take_screen(m, h)?;
        let mut change = Change::new(&from.kind, &to.kind, [0, 0xff_ffff], 0);
        if let Points::Own(s) = &mut to.points {
            let s = Arc::make_mut(s);
            let mut row = vec![0; cx as usize];
            for y in 0..cy {
                from.row(m, at[0].saturating_add(org[0]), at[1].saturating_add(org[1] + y), &mut row)?;
                if from.kind.bits != 32 {
                    change.row(&mut row)
                }
                s.write(0, y, &row)
            }
        }
        self.put_back(Goal::new(to, Of::Window(h), [0, 0], vec![]));
        self.draw().glass.insert(h, glass);
        Ok(())
    }

    pub fn move_points(&mut self, m: &mut Machine, h: u32, old: &Surface, to: &[Rect], by: [i32; 2]) {
        let top = self.win.top_of(h);
        let Some(t) = self.win.windows.get(&top).map(|t| t.rect).filter(|_| !to.is_empty()) else { return };
        let Ok(mut view) = self.take_screen(m, top) else { return };
        let all = view.all();
        if let Points::Own(s) = &mut view.points {
            let s = Arc::make_mut(s);
            for r in
                to.iter().filter_map(|r| area::both(&area::moved(r, t[0].wrapping_neg(), t[1].wrapping_neg()), &all))
            {
                let mut row = vec![0; (r[2] - r[0]) as usize];
                for y in r[1]..r[3] {
                    old.read(r[0].wrapping_sub(by[0]), y.wrapping_sub(by[1]), &mut row);
                    s.write(r[0], y, &row)
                }
            }
        }
        self.put_back(Goal::new(view, Of::Window(top), [0, 0], vec![]))
    }

    /// Composes a part of the screen, or only one window. With `program` the result is what a guest
    /// program may capture, without windows that exclude themselves.
    pub fn composed(&mut self, m: &mut Machine, r: Rect, only: Option<u32>, program: bool) -> Surface {
        let trims = self.trims(m, &r, only);
        let mut out = Surface::new([r[2] - r[0], r[3] - r[1]], 32, 4);
        let mut row = vec![swapped(user::COLORS[1]); (r[2] - r[0]) as usize];
        let mut put = |s: Option<&Surface>, at: [i32; 2], l: &[Rect], mix: &dyn Fn(i32, i32, &mut [u32], &[u32])| {
            for p in l.iter().filter_map(|p| area::both(p, &r)) {
                let (x, n) = (p[0] - r[0], (p[2] - p[0]) as usize);
                for y in p[1]..p[3] {
                    match s {
                        Some(s) => s.read(p[0] - at[0], y - at[1], &mut row[..n]),
                        None => row[..n].fill(swapped(user::COLORS[1])),
                    }
                    let mut old = vec![0; n];
                    out.read(x, y - r[1], &mut old);
                    mix(p[0], y, &mut row[..n], &old);
                    out.write(x, y - r[1], &row[..n])
                }
            }
        };
        put(self.draw.screens.get(&0).map(|s| &**s), [0, 0], &[r], &|_, _, _, _| {});
        for x in self
            .tops()
            .into_iter()
            .rev()
            .filter(|x| only.is_none_or(|h| h == x.hwnd) && (program || x.console.is_none()))
        {
            let told = x.layer.map(|(c, a, how)| Glass {
                key: (how & 1 != 0).then_some(c),
                alpha: if how & 2 != 0 { a } else { 255 },
                each: false,
            });
            let glass =
                told.or_else(|| self.draw.glass.get(&x.hwnd).copied()).filter(|_| x.ex & win::style::EX_LAYERED != 0);
            let unseen = if program { x.unseen() } else { 0 };
            if unseen & 0x10 != 0 {
                continue;
            }
            let (trim, at) = (trims.get(&x.hwnd), [x.rect[0], x.rect[1]]);
            let mix = |px: i32, y: i32, row: &mut [u32], below: &[u32]| {
                if unseen != 0 {
                    return row.fill(0);
                }
                match glass {
                    Some(g) => row.iter_mut().zip(below).for_each(|(v, o)| *v = g.over(*v, *o)),
                    None => row.iter_mut().for_each(|v| *v &= 0xff_ffff),
                }
                if let Some(t) = trim {
                    t.over(px - at[0], y - at[1], row, below)
                }
            };
            put(self.draw.screens.get(&x.hwnd).map(|s| &**s), at, &self.shaped(x.hwnd), &mix)
        }
        out
    }

    pub fn tops(&self) -> Vec<&win::Window> {
        let roots = self.win.desks.values().filter_map(|d| self.win.windows.get(&d.root));
        let small = |x: &&win::Window| {
            x.style & win::style::VISIBLE != 0 && x.style & win::style::MINIMIZE == 0 && !self.cloaked(x)
        };
        roots.flat_map(|r| r.children.iter()).filter_map(|h| self.win.windows.get(h)).filter(small).collect()
    }
}
