//! Visible and update regions as lists of rectangles on the screen, the paint messages, device
//! contexts of windows, and scrolling.

use super::areas::complexity;
use super::callback::{act, num, Act, Step};
use super::msg::ends_with;
use super::raster::area::{combine, tidy};
use super::win::style::*;
use super::win::{around, moved, read_rect, rect_bytes, Rect};
use super::*;

pub mod dcx {
    pub const WINDOW: u32 = 1;
    pub const CACHE: u32 = 2;
    pub const CLIPCHILDREN: u32 = 8;
    pub const CLIPSIBLINGS: u32 = 0x10;
    pub const PARENTCLIP: u32 = 0x20;
    pub const EXCLUDE: u32 = 0x40;
    pub const INTERSECT: u32 = 0x80;
    pub const EXCLUDEUPDATE: u32 = 0x100;
    pub const INTERSECTUPDATE: u32 = 0x200;
    pub const LOCKED: u32 = 0x400;
    pub const BY_STYLE: u32 = 0x1_0000;
    pub const KEEPS: u32 = 0x4_0000;
    pub const VALIDATE: u32 = 0x20_0000;
    pub const KNOWN: u32 = 0x25_07ff;
}

pub mod rdw {
    pub const INVALIDATE: u32 = 1;
    pub const INTERNAL: u32 = 2;
    pub const ERASE: u32 = 4;
    pub const VALIDATE: u32 = 8;
    pub const NOINTERNAL: u32 = 0x10;
    pub const NOERASE: u32 = 0x20;
    pub const NOCHILDREN: u32 = 0x40;
    pub const ALLCHILDREN: u32 = 0x80;
    pub const UPDATENOW: u32 = 0x100;
    pub const ERASENOW: u32 = 0x200;
    pub const FRAME: u32 = 0x400;
    pub const NOFRAME: u32 = 0x800;
    pub const KNOWN: u32 = 0xfff;
}

const ALL: u32 = rdw::ERASE | rdw::FRAME | rdw::ALLCHILDREN;

const OWNDC: u32 = 0x20;
const CLASSDC: u32 = 0x40;
const PARENTDC: u32 = 0x80;
/// A region with more rectangles than this collapses into its bounding box.
const MOST_PIECES: usize = 1000;

/// Combines two regions as `CombineRgn` does: 1 `RGN_AND`, 2 `RGN_OR`, 4 `RGN_DIFF`.
pub fn join(a: &[Rect], b: &[Rect], how: u32) -> Vec<Rect> {
    if a.is_empty() || b.is_empty() {
        return match how {
            1 => vec![],
            2 if a.is_empty() => b.to_vec(),
            _ => a.to_vec(),
        };
    }
    match combine(a, b, how).map(tidy).filter(|l| l.len() <= MOST_PIECES) {
        Some(l) => l,
        None if how == 2 => a.iter().chain(b).copied().reduce(|a, b| around(&a, &b)).into_iter().collect(),
        None => a.to_vec(),
    }
}

fn box_of(l: &[Rect]) -> Rect {
    l.iter().copied().reduce(|a, b| around(&a, &b)).unwrap_or([0; 4])
}

fn all_moved(l: &[Rect], dx: i32, dy: i32) -> Vec<Rect> {
    l.iter().map(|r| moved(r, dx, dy)).collect()
}

pub fn by_style(style: u32) -> u32 {
    (if style & CLIPCHILDREN != 0 { dcx::CLIPCHILDREN } else { 0 })
        | if style & CLIPSIBLINGS != 0 { dcx::CLIPSIBLINGS } else { 0 }
}

impl Windows {
    pub fn shaped(&self, h: u32) -> Vec<Rect> {
        let Some(x) = self.win.windows.get(&h) else { return vec![] };
        match &x.form {
            Some(f) => join(&all_moved(f, x.rect[0], x.rect[1]), &[x.rect], 1),
            None if x.rect[0] < x.rect[2] && x.rect[1] < x.rect[3] => vec![x.rect],
            None => vec![],
        }
    }

    pub fn covers(&self, h: u32) -> Vec<Rect> {
        match self.win.windows.get(&h) {
            Some(x) if x.style & VISIBLE != 0 && x.ex & EX_TRANSPARENT == 0 => self.shaped(h),
            _ => vec![],
        }
    }

    pub fn sight(&self, h: u32, how: u32) -> Vec<Rect> {
        let Some(x) = self.win.windows.get(&h).filter(|_| self.win.visible(h)) else { return vec![] };
        if how & dcx::LOCKED == 0 && self.win.locked != 0 && self.win.under(h, self.win.locked) {
            return vec![];
        }
        if how & dcx::PARENTCLIP != 0 && self.win.windows.get(&x.parent).is_some_and(|p| p.parent != 0) {
            return self
                .sight(x.parent, how & dcx::LOCKED | by_style(self.win.windows[&x.parent].style) & dcx::CLIPSIBLINGS);
        }
        let mut area = self.shaped(h);
        if how & dcx::WINDOW == 0 {
            area = join(&area, &[x.client], 1)
        }
        let (mut at, mut beside) = (x, how & dcx::CLIPSIBLINGS != 0);
        for _ in 0..200 {
            let Some(p) = self.win.windows.get(&at.parent) else { break };
            area = join(&area, &[p.client], 1);
            if p.parent == 0 || area.is_empty() {
                break;
            }
            if p.form.is_some() {
                area = join(&area, &self.shaped(at.parent), 1)
            }
            if beside {
                area = p.children.iter().take_while(|c| **c != at.hwnd).fold(area, |a, c| join(&a, &self.covers(*c), 4))
            }
            beside = p.style & CLIPSIBLINGS != 0;
            at = p
        }
        if how & dcx::CLIPCHILDREN != 0 {
            area = x.children.iter().fold(area, |a, c| join(&a, &self.covers(*c), 4))
        }
        area
    }

    pub fn invalidate(&mut self, m: &mut Machine, h: u32, part: Option<Vec<Rect>>, how: u32) {
        let Some(x) = self.win.windows.get(&h).filter(|_| self.win.visible(h)) else { return };
        let (tid, client, small) = (x.tid, x.client, x.style & MINIMIZE != 0);
        let below = if how & rdw::ALLCHILDREN != 0 || how & rdw::NOCHILDREN == 0 && x.style & CLIPCHILDREN == 0 {
            x.children.clone()
        } else {
            vec![]
        };
        let mut area = self.sight(h, dcx::LOCKED | if how & rdw::FRAME != 0 { dcx::WINDOW } else { 0 });
        if let Some(p) = &part {
            area = join(&area, p, 1)
        }
        if tid != 0 && !area.is_empty() {
            self.mark(m, h, |x| {
                x.update = join(&x.update, &area, 2);
                x.erase |= how & rdw::ERASE != 0;
                x.frame |= how & rdw::FRAME != 0;
                x.internal |= small && part.is_none()
            });
            if small || !join(&area, &[client], 1).is_empty() {
                self.bump(m, tid, msg::PAINT)
            }
        }
        for c in below {
            self.invalidate(m, c, part.clone(), how | rdw::FRAME | rdw::ERASE)
        }
    }

    fn reached(&self, h: u32, how: u32) -> Vec<u32> {
        let mut l = vec![h];
        let mut i = 0;
        while let Some(x) = l.get(i).and_then(|h| self.win.windows.get(h)) {
            if how & rdw::ALLCHILDREN != 0 || how & rdw::NOCHILDREN == 0 && x.style & CLIPCHILDREN == 0 {
                l.extend(&x.children)
            }
            i += 1
        }
        l
    }

    fn validate(&mut self, m: &mut Machine, h: u32, part: Option<&[Rect]>, how: u32) {
        self.mark(m, h, |x| {
            x.update = part.map_or(vec![], |p| join(&x.update, p, 4));
            if x.update.is_empty() || how & rdw::NOERASE != 0 {
                x.erase = false
            }
            if how & rdw::NOFRAME != 0 {
                x.frame = false
            }
        });
        let Some(x) = self.win.windows.get(&h) else { return };
        let deep = how & rdw::ALLCHILDREN != 0 || how & rdw::NOCHILDREN == 0 && x.style & CLIPCHILDREN == 0;
        let (tid, below) = (x.tid, if deep { x.children.clone() } else { vec![] });
        self.queue_of(tid).has_drawn(h);
        for c in below {
            self.validate(m, c, part, how)
        }
        self.show_queue(m, tid)
    }

    pub fn no_update(&mut self, m: &mut Machine, h: u32) {
        self.mark(m, h, win::Window::drawn);
        if let Some(tid) = self.win.windows.get(&h).map(|x| x.tid) {
            self.queue_of(tid).has_drawn(h);
            self.show_queue(m, tid)
        }
    }

    fn to_draw(&self, h: u32) -> Vec<Rect> {
        self.win.windows.get(&h).map_or(vec![], |x| join(&x.update, &[x.client], 1))
    }

    pub fn wants_paint(&self, h: u32) -> bool {
        self.win
            .windows
            .get(&h)
            .is_some_and(|x| x.internal || x.update.iter().any(|r| win::both(r, &x.client).is_some()))
    }

    pub fn update_steps(&self, h: u32, children: bool) -> Vec<Step> {
        let all = std::iter::once(h).chain(if children { self.win.below(h) } else { vec![] });
        let now: Act = window_step!(|w, m, a| {
            let h = a[0] as u32;
            if w.wants_paint(h) && w.win.visible(h) {
                w.leave_out(m, h);
                w.next(m, paint_steps(h))
            }
            Ok(())
        });
        all.map(|h| act(now, &[h as u64])).collect()
    }

    /// Removes a window that paints first from the update regions of its parents, so that they do
    /// not paint over it. The first parent with `WS_CLIPCHILDREN` ends the search.
    fn leave_out(&mut self, m: &mut Machine, h: u32) {
        let place = self.sight(h, dcx::LOCKED | dcx::WINDOW);
        let mut at = self.win.windows.get(&h).map_or(0, |x| x.parent);
        while let Some(p) = self.win.windows.get(&at).filter(|p| p.parent != 0 && p.style & CLIPCHILDREN == 0) {
            let (next, tid) = (p.parent, p.tid);
            if !p.update.is_empty() {
                self.mark(m, at, |x| x.update = join(&x.update, &place, 4));
                self.show_queue(m, tid)
            }
            at = next
        }
    }

    pub fn open_dc(&mut self, m: &mut Machine, h: u32, mut how: u32, part: Option<Vec<Rect>>) -> u64 {
        let Some(x) = self.win.windows.get(&h) else { return self.new_window_dc(m, 0, how, part) };
        let (style, id, own) = (x.style, x.class, x.dc);
        let (class, shared) = self.win.classes.get(&id).map_or((0, 0), |c| (c.style, c.dc));
        let mine = class & (OWNDC | CLASSDC) != 0 && how & (dcx::CACHE | dcx::WINDOW) == 0;
        if how & dcx::BY_STYLE != 0 || mine {
            how = how & !(dcx::CLIPCHILDREN | dcx::CLIPSIBLINGS | dcx::PARENTCLIP) | by_style(style) | dcx::CACHE;
            if class & PARENTDC != 0
                && style & CHILD != 0
                && style & (CLIPCHILDREN | CLIPSIBLINGS) == 0
                && how & dcx::WINDOW == 0
            {
                how |= dcx::PARENTCLIP
            }
        }
        let gives = how & (dcx::CACHE | dcx::PARENTCLIP) != 0;
        if how & dcx::INTERSECT != 0 && part.is_some() {
            how &= !dcx::PARENTCLIP
        }
        let part = part.filter(|_| how & dcx::PARENTCLIP == 0 || how & dcx::EXCLUDE != 0);
        if !mine {
            return if gives { self.new_window_dc(m, h, how, part) } else { 0 };
        }
        let old = if class & OWNDC != 0 { own } else { shared };
        let dc = if old != 0 { old } else { self.new_window_dc(m, h, how, None) };
        if let Some(d) = self.dc_mut(dc) {
            (d.hwnd, d.how, d.part, d.own) = (h, how, part, true)
        }
        if class & OWNDC != 0 {
            self.change(m, h, |x| x.dc = dc)
        } else if let Some(c) = self.win().classes.get_mut(&id) {
            c.dc = dc
        }
        dc
    }
}

/// `WM_PAINT`. A window that does not call `BeginPaint` still gets its frame and background, and the
/// message comes again.
pub fn paint_steps(h: u32) -> Vec<Step> {
    let ask: Act = window_step!(|w, m, a| {
        w.mark(m, a[0] as u32, |x| (x.asked, x.internal) = (true, false));
        Ok(())
    });
    let settle: Act = window_step!(|w, m, a| {
        if w.win.windows.get(&(a[0] as u32)).is_some_and(|x| x.asked) {
            w.mark(m, a[0] as u32, |x| x.asked = false);
            w.next(m, vec![act(window_step!(frame_now), &a), act(window_step!(erase_now), &a)])
        }
        Ok(())
    });
    let frame: Act = window_step!(|w, m, a| {
        if w.win.windows.get(&(a[0] as u32)).is_some_and(|x| x.update.is_empty()) {
            frame_now(w, m, a)
        } else {
            Ok(())
        }
    });
    vec![act(frame, &[h as u64]), act(ask, &[h as u64]), num(h, 0xf, 0, 0), act(settle, &[h as u64])]
}

/// `WM_NCPAINT` if the frame has to be painted, with the update region or 1 for all of it.
fn frame_now(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let h = a[0] as u32;
    let Some(x) = w.win.windows.get(&h).filter(|x| x.frame).cloned() else { return Ok(()) };
    let all = x.update.is_empty() || join(&w.sight(h, dcx::WINDOW | dcx::LOCKED), &x.update, 4).is_empty();
    let area = if all { Err(Out::Raw(1)) } else { w.new_region(m, x.update.clone()) };
    w.mark(m, h, |x| {
        x.frame = false;
        x.update = join(&x.update, &[x.client], 1)
    });
    let Err(Out::Raw(area)) = area else { return Ok(()) };
    let gone: Act = window_step!(|w, m, a| {
        if a[1] != 1 {
            w.drop_region(m, a[1])
        }
        Ok(())
    });
    w.next(m, vec![num(h, 0x85, area, 0), act(gone, &[h as u64, area])]);
    Ok(())
}

fn erase_now(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let h = a[0] as u32;
    if !w.win.windows.get(&h).is_some_and(|x| x.erase) {
        return Ok(());
    }
    let part = w.to_draw(h);
    let dc = w.open_dc(m, h, dcx::BY_STYLE | dcx::CACHE, Some(part));
    let done: Act = window_step!(|w, m, a| {
        w.release_dc(m, a[1]);
        Ok(())
    });
    let s = erase_steps(w, m, h, dc);
    w.next(m, s.into_iter().chain([act(done, &[h as u64, dc])]).collect());
    Ok(())
}

fn erase_steps(w: &mut Windows, m: &mut Machine, h: u32, dc: u64) -> Vec<Step> {
    w.mark(m, h, |x| (x.erase, x.bare) = (false, false));
    let done: Act = window_step!(|w, m, a| {
        let no = w.value(m) == 0;
        w.mark(m, a[0] as u32, |x| x.bare = no);
        Ok(())
    });
    vec![num(h, 0x14, dc, 0), act(done, &[h as u64])]
}

pub fn sync(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let h = a[0] as u32;
    let Some(x) = w.win.windows.get(&h).filter(|x| x.tid == m.tid() && w.win.visible(h)) else { return Ok(()) };
    let mut s = vec![act(window_step!(frame_now), &[h as u64]), act(window_step!(erase_now), &[h as u64])];
    if x.style & CLIPCHILDREN != 0 && a[1] == 0 {
        s.extend(x.children.iter().map(|c| act(window_step!(sync), &[*c as u64])))
    }
    w.next(m, s);
    Ok(())
}

pub fn begin_paint(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let h = w.hwnd(m, a[0])?;
    let mut s = begin_steps(h, a[1]);
    s.push(act(
        window_step!(|w, m, a| {
            let x = &w.win.windows.get(&(a[0] as u32));
            let below = x.filter(|x| x.style & CLIPCHILDREN == 0).map_or(vec![], |x| x.children.clone());
            let only_frame = |c: &u32| {
                w.win.windows.get(c).is_some_and(|x| x.frame && x.update.is_empty() && x.style & VISIBLE != 0)
            };
            let s: Vec<Step> =
                below.into_iter().filter(only_frame).map(|c| act(window_step!(frame_now), &[c as u64])).collect();
            let dc = w.value(m);
            w.next(m, s.into_iter().chain([ends_with(dc)]).collect());
            Ok(())
        }),
        &[h as u64],
    ));
    w.run_steps(m, s)
}

pub fn begin_steps(h: u32, at: u64) -> Vec<Step> {
    let begin: Act = window_step!(|w, m, a| {
        let h = a[0] as u32;
        let Some(x) = w.win.windows.get(&h) else { return Err(Out::Raw(0)) };
        let (c, erase) = (x.client, x.erase);
        let mut part = w.to_draw(h);
        if !part.is_empty() && x.style & CLIPCHILDREN != 0 {
            part = join(&part, &w.sight(h, dcx::CLIPCHILDREN), 1);
            if erase {
                w.mark(m, h, |x| x.bare = false)
            }
        }
        let r = moved(&box_of(&part), c[0].wrapping_neg(), c[1].wrapping_neg());
        let r = if part.is_empty() { [0; 4] } else { r };
        let ask = erase && !part.is_empty();
        let dc = w.open_dc(m, h, dcx::BY_STYLE, Some(part));
        w.no_update(m, h);
        if let Some(c) = w.hands(m).caret.as_mut().filter(|c| c.0 == h && a[1] != 0) {
            c.2 += 1
        }
        let s = if ask { erase_steps(w, m, h, dc) } else { vec![] };
        let ready: Act = window_step!(|w, m, a| {
            let (dc, no) = (a[2], w.win.windows.get(&(a[0] as u32)).is_some_and(|x| x.bare));
            if a[1] == 0 {
                w.end_paint(m, dc);
                return Ok(());
            }
            let b = Bytes::new().u64(dc).u32(no as u32).u64(a[3]).u64(a[4]).to(0x48);
            m.cpu.write(a[1], &b.0)?;
            w.set_value(m, dc);
            Ok(())
        });
        let args = [a[0], a[1], dc, place::pair(r[0], r[1]), place::pair(r[2], r[3])];
        w.next(m, s.into_iter().chain([act(ready, &args)]).collect());
        Ok(())
    });
    let start: Act = window_step!(|w, m, a| {
        w.mark(m, a[0] as u32, |x| x.asked = false);
        frame_now(w, m, a)
    });
    vec![act(start, &[h as u64]), act(begin, &[h as u64, at])]
}

impl Windows {
    fn end_paint(&mut self, m: &mut Machine, dc: u64) {
        if let Some(d) = self.dc_mut(dc).filter(|d| d.own) {
            d.part = None
        }
        self.release_dc(m, dc);
    }

    fn part_of(&mut self, m: &mut Machine, h: u32, rect: u64, area: u64) -> Result<Option<Vec<Rect>>, Out> {
        let c = self.win.windows.get(&h).map_or([0; 4], |x| x.client);
        if area != 0 {
            let Some(l) = self.region(m, area) else { return Err(self.no(m, station::INVALID_HANDLE)) };
            return Ok(Some(all_moved(&l, c[0], c[1])));
        }
        if rect == 0 {
            return Ok(None);
        }
        let r = moved(&read_rect(m, rect)?, c[0], c[1]);
        Ok(Some(if r[0] < r[2] && r[1] < r[3] { vec![r] } else { vec![] }))
    }

    fn any_window(&mut self, m: &mut Machine, h: u64) -> Result<u32, Out> {
        if h == 0 {
            Ok(self.desk_of(m).root)
        } else {
            self.hwnd(m, h)
        }
    }
}

pub const CALLS: &[(&str, Call)] = &[
    ("UserBeginPaint", begin_paint),
    ("UserEndPaint", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let dc = m.cpu.read_u64(a[1])?;
        w.end_paint(m, dc);
        if let Some(c) = w.hands(m).caret.as_mut().filter(|c| c.0 == h) {
            c.2 -= 1
        }
        Err(Out::Raw(1))
    }),
    ("UserInvalidateRect", |w, m, a| {
        let all = if a[0] == 0 { ALL } else { 0 };
        let Ok(h) = w.any_window(m, a[0]) else { return Err(Out::Raw(1)) };
        let part = w.part_of(m, h, a[1], 0)?;
        w.invalidate(m, h, part, all | if a[2] as u32 != 0 { rdw::ERASE } else { 0 });
        Err(Out::Raw(1))
    }),
    ("UserInvalidateRgn", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let part = w.part_of(m, h, 0, a[1])?;
        w.invalidate(m, h, part, if a[2] as u32 != 0 { rdw::ERASE } else { 0 });
        Err(Out::Raw(1))
    }),
    ("UserValidateRect", |w, m, a| {
        if a[0] == 0 {
            let h = w.desk_of(m).root;
            w.invalidate(m, h, None, ALL);
            return Err(Out::Raw(1));
        }
        let h = w.hwnd(m, a[0])?;
        let part = w.part_of(m, h, a[1], 0)?;
        w.validate(m, h, part.as_deref(), 0);
        Err(Out::Raw(1))
    }),
    ("UserValidateRgn", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let part = w.part_of(m, h, 0, a[1])?;
        w.validate(m, h, part.as_deref(), 0);
        Err(Out::Raw(1))
    }),
    ("UserUpdateWindow", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let mut s = w.update_steps(h, true);
        s.push(ends_with(1));
        w.run_steps(m, s)
    }),
    ("UserRedrawWindow", redraw),
    ("UserUpdateWindows", |w, m, a| {
        let mut b = *a;
        (b[1], b[2], b[3]) = (0, a[1], rdw::UPDATENOW as u64);
        redraw(w, m, &b)
    }),
    ("UserGetUpdateRect", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let some = w.wants_paint(h);
        let part = w.to_draw(h);
        let c = w.win.windows[&h].client;
        if a[1] != 0 {
            let r =
                if part.is_empty() { [0; 4] } else { moved(&box_of(&part), c[0].wrapping_neg(), c[1].wrapping_neg()) };
            m.cpu.write(a[1], &rect_bytes(&r))?
        }
        w.maybe_erase(m, h, a[2] as u32 != 0 && some, some as u64)
    }),
    ("UserGetUpdateRgn", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        if w.region(m, a[1]).is_none() {
            return station::fail(w, m, station::INVALID_HANDLE);
        }
        let c = w.win.windows[&h].client;
        let part = all_moved(&w.to_draw(h), c[0].wrapping_neg(), c[1].wrapping_neg());
        let kind = complexity(&part);
        w.set_region(m, a[1], part);
        w.maybe_erase(m, h, a[2] as u32 != 0 && kind > 1, kind)
    }),
    ("UserExcludeUpdateRgn", |w, m, a| {
        let h = w.hwnd(m, a[1])?;
        let part = w.to_draw(h);
        w.cut_from_dc(m, a[0], &part)
    }),
    ("UserLockWindowUpdate", |w, m, a| {
        if a[0] == 0 {
            let old = std::mem::take(&mut w.win().locked);
            w.invalidate(m, old, None, ALL);
            return Err(Out::Raw((old != 0) as u64));
        }
        let h = w.hwnd(m, a[0])?;
        if w.win.locked != 0 {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        w.win().locked = h;
        Err(Out::Raw(1))
    }),
    ("UserGetDC", |w, m, a| {
        let h = if a[0] == 0 { 0 } else { w.hwnd(m, a[0])? };
        Err(Out::Raw(w.open_dc(m, h, dcx::BY_STYLE, None)))
    }),
    ("UserGetWindowDC", |w, m, a| {
        let h = if a[0] == 0 { 0 } else { w.hwnd(m, a[0])? };
        Err(Out::Raw(w.open_dc(m, h, dcx::BY_STYLE | dcx::WINDOW | dcx::CACHE, None)))
    }),
    ("UserGetDCEx", |w, m, a| {
        let h = if a[0] == 0 { 0 } else { w.hwnd(m, a[0])? };
        let how = a[2] as u32;
        if how & !dcx::KNOWN != 0 {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        let area = if a[1] > 1 { w.region(m, a[1]) } else { None };
        let update = w.to_draw(h);
        let all = |w: &Windows| w.sight(h, how & dcx::WINDOW);
        let part = match area {
            Some(l) if how & dcx::INTERSECT != 0 => Some(l),
            Some(l) if how & dcx::EXCLUDE != 0 => Some(join(&[[-0x8000, -0x8000, 0x7fff, 0x7fff]], &l, 4)),
            _ if how & dcx::INTERSECTUPDATE != 0 => Some(update),
            _ if how & dcx::EXCLUDEUPDATE != 0 => Some(join(&all(w), &update, 4)),
            _ => None,
        };
        if how & dcx::VALIDATE != 0 && how & dcx::INTERSECTUPDATE != 0 {
            w.no_update(m, h)
        }
        let dc = w.open_dc(m, h, how, part);
        if a[1] > 1 && how & (dcx::INTERSECT | dcx::EXCLUDE) != 0 && how & dcx::KEEPS == 0 {
            if let Some(d) = w.dc_mut(dc) {
                d.given = a[1]
            }
        }
        Err(Out::Raw(dc))
    }),
    ("UserReleaseDC", |w, m, a| {
        if w.dc(a[0]).is_none_or(|d| d.memory) {
            return station::fail(w, m, 1425);
        }
        Err(Out::Raw(w.release_dc(m, a[0]) as u64))
    }),
    ("UserWindowFromDC", |w, m, a| {
        let root = w.desk_of(m).root;
        Err(Out::Raw(match w.dc(a[0]) {
            Some(d) if d.memory => 0,
            Some(d) if d.hwnd == 0 => root as u64,
            Some(d) => d.hwnd as u64,
            None => 0,
        }))
    }),
    ("UserScrollWindowEx", scroll_window),
    ("UserScrollDC", scroll_dc),
];

fn redraw(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let h = w.any_window(m, a[0])?;
    let how = a[3] as u32;
    if how & !rdw::KNOWN != 0 {
        return station::fail(w, m, station::INVALID_FLAGS);
    }
    if how & rdw::INVALIDATE != 0 {
        let part = w.part_of(m, h, a[1], a[2])?;
        w.invalidate(m, h, part, how)
    } else if how & rdw::VALIDATE != 0 {
        let part = w.part_of(m, h, a[1], a[2])?;
        w.validate(m, h, part.as_deref(), how)
    }
    if how & (rdw::INTERNAL | rdw::NOINTERNAL) != 0 {
        let on = how & rdw::INTERNAL != 0;
        for h in w.reached(h, how) {
            w.mark(m, h, |x| x.internal = on);
            let tid = w.win.windows[&h].tid;
            if on {
                w.bump(m, tid, msg::PAINT)
            } else {
                w.show_queue(m, tid)
            }
        }
    }
    let children = how & rdw::NOCHILDREN == 0;
    let mut s = vec![];
    if how & rdw::UPDATENOW != 0 {
        s = w.update_steps(h, children)
    } else if how & rdw::ERASENOW != 0 {
        s.push(act(window_step!(sync), &[h as u64, !children as u64]))
    }
    s.push(ends_with(1));
    w.run_steps(m, s)
}

impl Windows {
    fn maybe_erase(&mut self, m: &mut Machine, h: u32, erase: bool, value: u64) -> R {
        if !erase {
            return Err(Out::Raw(value));
        }
        self.run_steps(m, vec![act(window_step!(sync), &[h as u64, 1]), ends_with(value)])
    }
}

fn uncovered(seen: &[Rect], from: Rect, within: Rect, dirty: &[Rect], dx: i32, dy: i32) -> Vec<Rect> {
    let room = join(seen, &[within], 1);
    let old = join(&room, &[from], 1);
    let reach = [win::both(&from, &within).unwrap_or([0; 4])];
    let new = join(&room, &all_moved(&reach, dx, dy), 1);
    let fresh = join(&all_moved(&join(&old, dirty, 4), dx, dy), &room, 1);
    join(&join(&join(&old, &new, 2), &fresh, 4), &join(&old, dirty, 1), 2)
}

fn arrived(seen: &[Rect], from: Rect, within: Rect, dx: i32, dy: i32) -> Vec<Rect> {
    let room = join(seen, &[within], 1);
    join(&all_moved(&join(&room, &[from], 1), dx, dy), &room, 1)
}

fn scroll_window(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    // SW_SCROLLCHILDREN, SW_INVALIDATE, SW_ERASE
    let [children, invalidate, erase] = [1, 2, 4].map(|b| a[7] as u32 & b != 0);
    let h = w.hwnd(m, a[0])?;
    let (dx, dy) = (a[1] as i32, a[2] as i32);
    let c = w.win.windows[&h].client;
    let mut rect = |at: u64| if at == 0 { Ok(c) } else { read_rect(m, at).map(|r| moved(&r, c[0], c[1])) };
    let (from, within) = (rect(a[3])?, rect(a[4])?);
    let style = by_style(w.win.windows[&h].style) & if children { !dcx::CLIPCHILDREN } else { !0 };
    let seen = w.sight(h, style);
    let part = uncovered(&seen, from, within, &w.to_draw(h), dx, dy);
    let part = if (dx, dy) == (0, 0) { vec![] } else { part };
    let (cx, cy) = (c[0].wrapping_neg(), c[1].wrapping_neg());
    if let Some(old) = w.draw.screens.get(&w.win.top_of(h)).cloned() {
        w.move_points(m, h, &old, &arrived(&seen, from, within, dx, dy), [dx, dy])
    }
    w.scroll_texts(h, vec![moved(&from, cx, cy), moved(&within, cx, cy)], dx, dy);
    if let Some(p) = w.hands(m).caret.as_mut().filter(|p| p.0 == h && p.1[0] < from[2] && p.1[1] < from[3]) {
        (p.1[0], p.1[1]) = (p.1[0].wrapping_add(dx), p.1[1].wrapping_add(dy))
    }
    let mut s = vec![];
    if children {
        for k in w.win.windows[&h].children.clone() {
            if a[3] != 0 && win::both(&w.win.windows[&k].rect, &from).is_none() {
                continue;
            }
            w.shift_below(m, k, dx, dy);
            w.change(m, k, |x| {
                (x.rect, x.client) = (moved(&x.rect, dx, dy), moved(&x.client, dx, dy));
                x.update.iter_mut().for_each(|r| *r = moved(r, dx, dy))
            });
            let k = &w.win.windows[&k].clone();
            s.extend(place::sizes(w, k).pop())
        }
    }
    let rest = all_moved(&part, cx, cy);
    if a[5] != 0 {
        w.set_region(m, a[5], rest.clone());
    }
    if a[6] != 0 {
        m.cpu.write(a[6], &rect_bytes(&box_of(&rest)))?
    }
    if invalidate && !part.is_empty() {
        w.invalidate(m, h, Some(part), if erase { rdw::ERASE } else { 0 })
    }
    s.push(ends_with(complexity(&rest)));
    w.run_steps(m, s)
}

fn scroll_dc(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let Some(d) = w.dc(a[0]).cloned() else { return station::fail(w, m, station::INVALID_HANDLE) };
    let (dx, dy) = (a[1] as i32, a[2] as i32);
    let seen = w.dc_seen(&d);
    let all = box_of(&seen);
    let mut rect = |at: u64| if at == 0 { Ok(all) } else { read_rect(m, at) };
    let (from, within) = (rect(a[3])?, rect(a[4])?);
    let part = uncovered(&seen, from, within, &[], dx, dy);
    if let Some(r) = win::both(&moved(&from, dx, dy), &within) {
        let [cx, cy] = win::size(&r);
        let _ = blits::copied(w, m, a[0], [r[0], r[1], cx, cy], a[0], [r[0].wrapping_sub(dx), r[1].wrapping_sub(dy)]);
    }
    w.scroll_texts(d.hwnd, vec![from, within], dx, dy);
    if a[5] != 0 {
        w.set_region(m, a[5], part.clone());
    }
    if a[6] != 0 {
        m.cpu.write(a[6], &rect_bytes(&box_of(&part)))?
    }
    Err(Out::Raw(1))
}
