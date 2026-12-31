//! Window placement: `SetWindowPos` and the messages around it, z-order, showing, hiding, minimizing
//! and maximizing. The order of the messages matches real Windows.

use super::areas::complexity;
use super::callback::{act, num, send, Act, Data, Hooked, Step};
use super::focus::{PLAIN, RAISED};
use super::hook::wh;
use super::msg::ends_with;
use super::update::{self, by_style, dcx, join, rdw};
use super::win::style::*;
use super::win::{moved, read_rect, rect_bytes, rect_of, size, Rect, Window};
use super::*;
use pretend_keep::Keep;

pub mod swp {
    pub const NOSIZE: u32 = 1;
    pub const NOMOVE: u32 = 2;
    pub const NOZORDER: u32 = 4;
    pub const NOREDRAW: u32 = 8;
    pub const NOACTIVATE: u32 = 0x10;
    pub const FRAMECHANGED: u32 = 0x20;
    pub const SHOW: u32 = 0x40;
    pub const HIDE: u32 = 0x80;
    pub const NOCOPYBITS: u32 = 0x100;
    pub const NOOWNERZORDER: u32 = 0x200;
    pub const NOSENDCHANGING: u32 = 0x400;
    /// `SWP_NOCLIENTSIZE` and related flags, which only appear in what a window receives.
    pub const NOCLIENTSIZE: u32 = 0x800;
    pub const NOCLIENTMOVE: u32 = 0x1000;
    pub const STATE: u32 = 0x8000;
    pub const KNOWN: u32 = 0x67ff;
}
use swp::*;

pub const CAPTION_HEIGHT: i32 = 23;
pub const MENU_HEIGHT: i32 = 20;
pub const SCROLL_BAR: i32 = 17;
const SMALL_BUTTON: i32 = 22;
const LEAST: [i32; 2] = [136, 39];
const AWAY: i32 = -32000;
const SMALL: [i32; 2] = [160, 28];
const TOPMOST: u32 = u32::MAX;
const NOTOPMOST: u32 = 0xffff_fffe;
const BOTTOM: u32 = 1;

pub fn pair(a: i32, b: i32) -> u64 {
    a as u32 as u64 | (b as u32 as u64) << 32
}

pub fn unpair(v: u64) -> [i32; 2] {
    [v as u32 as i32, (v >> 32) as u32 as i32]
}

pub fn words(a: i32, b: i32) -> u64 {
    (a as u16 as u32 | (b as u16 as u32) << 16) as u64
}

fn back_by(r: &Rect, o: [i32; 2]) -> Rect {
    moved(r, o[0].wrapping_neg(), o[1].wrapping_neg())
}

#[derive(Clone, Copy, Debug, Keep)]
pub struct Pos {
    pub hwnd: u32,
    pub after: u32,
    pub at: [i32; 2],
    pub size: [i32; 2],
    pub flags: u32,
}

impl Pos {
    pub fn only(hwnd: u32, flags: u32) -> Pos {
        Pos { hwnd, after: 0, at: [0; 2], size: [0; 2], flags: flags | NOSIZE | NOMOVE }
    }

    fn bytes(&self) -> Vec<u8> {
        let after = self.after as i32 as i64 as u64;
        let b = Bytes::new().u64(self.hwnd as u64).u64(after).u32(self.at[0] as u32).u32(self.at[1] as u32);
        b.u32(self.size[0] as u32).u32(self.size[1] as u32).u32(self.flags).u32(0).0
    }

    pub fn read(b: &[u8]) -> Option<Pos> {
        let d = |i: usize| b.get(i..i + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
        let n = |i: usize| d(i).map(|x| x as i32);
        Some(Pos { hwnd: d(0)?, after: d(8)?, at: [n(16)?, n(20)?], size: [n(24)?, n(28)?], flags: d(32)? })
    }
}

#[derive(Clone, Debug, Keep)]
pub struct Move {
    pub pos: Pos,
    client: Option<Rect>,
    fresh: bool,
    top: Option<bool>,
    form: Option<(Option<Vec<Rect>>, u64)>,
}

impl From<Pos> for Move {
    fn from(pos: Pos) -> Move {
        Move { pos, client: None, fresh: false, top: None, form: None }
    }
}

type Before = (Vec<Rect>, Window);

pub fn border(style: u32, ex: u32) -> i32 {
    let raised = if ex & EX_WINDOWEDGE != 0 { 2 } else { (ex & EX_STATICEDGE != 0) as i32 };
    let line = (style & CAPTION != 0 || ex & EX_DLGMODALFRAME != 0) as i32;
    let grip = if style & THICKFRAME != 0 || style & CAPTION == CAPTION { 5 } else { 0 };
    raised + line + grip
}

pub fn frame(style: u32, ex: u32, menu: bool) -> Rect {
    let mut r = [border(style, ex) + if ex & EX_CLIENTEDGE != 0 { 2 } else { 0 }; 4];
    if style & CAPTION == CAPTION {
        r[1] += CAPTION_HEIGHT
    }
    if menu {
        r[1] += MENU_HEIGHT
    }
    r
}

pub fn limited(style: u32) -> bool {
    style & THICKFRAME != 0 || style & (POPUP | CHILD) == 0
}

pub fn limits(w: &Windows, x: &Window) -> Vec<u8> {
    let (sx, sy) = (user::WIDTH, user::HEIGHT);
    let b = border(x.style, x.ex);
    let parent = w.win.windows.get(&x.parent).filter(|_| x.style & CHILD != 0);
    let [mx, my] = parent.map_or([sx, sy], |p| size(&p.client));
    let least = if x.style & CAPTION == CAPTION && x.ex & EX_TOOLWINDOW == 0 { LEAST } else { [2 * b; 2] };
    let most = [SMALL[0], SMALL[1], mx + 2 * b, my + 2 * b, -b, -b, least[0], least[1], sx + 20, sy + 20];
    most.iter().flat_map(|v: &i32| v.to_le_bytes()).collect()
}

fn number(b: &[u8], i: usize) -> i32 {
    b.get(i * 4..i * 4 + 4).map_or(0, |b| i32::from_le_bytes(b.try_into().unwrap()))
}

pub fn title_fits(x: &Window, s: [i32; 2]) -> [i32; 2] {
    if x.style & CAPTION != CAPTION || x.ex & EX_TOOLWINDOW == 0 {
        return s;
    }
    let button = if x.style & SYSMENU != 0 { SMALL_BUTTON } else { 0 };
    [s[0].max(2 * border(x.style, x.ex) + 4 + button), s[1].max(LEAST[1])]
}

pub fn within(b: &[u8], s: [i32; 2]) -> [i32; 2] {
    if b.len() < 40 {
        return s;
    }
    [s[0].min(number(b, 8)).max(number(b, 6)), s[1].min(number(b, 9)).max(number(b, 7))]
}

impl Windows {
    pub fn inside_of(&self, h: u32, r: &Rect) -> Rect {
        let Some(w) = self.win.windows.get(&h) else { return *r };
        if w.style & MINIMIZE != 0 {
            return [r[0], r[1], r[0], r[1]];
        }
        let mut f = frame(w.style, w.ex, false);
        f[1] += self.bar_height(w, size(r)[0]);
        let mut c = [
            r[0].saturating_add(f[0]),
            r[1].saturating_add(f[1]),
            r[2].saturating_sub(f[2]),
            r[3].saturating_sub(f[3]),
        ];
        let room = [c[2].saturating_sub(c[0]), c[3].saturating_sub(c[1])];
        if w.style & VSCROLL != 0 && room[0] >= SCROLL_BAR && room[1] > 0 {
            if w.ex & EX_LEFTSCROLLBAR != 0 {
                c[0] += SCROLL_BAR
            } else {
                c[2] -= SCROLL_BAR
            }
        }
        if w.style & HSCROLL != 0 && room[1] > SCROLL_BAR && room[0] > 0 {
            c[3] -= SCROLL_BAR
        }
        [c[0], c[1], c[2].max(c[0]), c[3].max(c[1])]
    }

    pub fn origin(&self, h: u32) -> [i32; 2] {
        let parent = self.win.windows.get(&h).and_then(|w| self.win.windows.get(&w.parent));
        parent.map_or([0, 0], |p| [p.client[0], p.client[1]])
    }

    pub fn place_steps(&self, p: Pos) -> Vec<Step> {
        place_all(vec![p.into()])
    }

    fn owned_together(&self, h: u32) -> Vec<u32> {
        let owner = |h: &u32| self.win.windows.get(h).map(|x| x.owner).filter(|o| *o != 0);
        let last = |h: u32| std::iter::successors(Some(h), owner).take(200).last().unwrap_or(h);
        let top = last(h);
        let parent = self.win.windows.get(&top).map_or(0, |x| x.parent);
        let all = self.win.windows.get(&parent).map_or(&[][..], |p| &p.children);
        all.iter().copied().filter(|x| last(*x) == top).collect()
    }

    pub fn owned_by(&self, h: u32) -> Vec<u32> {
        let owner = |h: &u32| self.win.windows.get(h).map(|x| x.owner).filter(|o| *o != 0);
        let belongs = |x: &u32| std::iter::successors(owner(x), owner).take(200).any(|o| o == h);
        self.owned_together(h).into_iter().filter(belongs).collect()
    }

    fn with_group(&self, x: &Move) -> Vec<Move> {
        let p = x.pos;
        let Some(w) = self.win.windows.get(&p.hwnd) else { return vec![] };
        let alone = p.flags & (NOZORDER | NOOWNERZORDER) != 0 || w.style & CHILD != 0;
        let now = if alone { vec![] } else { self.owned_together(p.hwnd) };
        if now.len() < 2 || self.lies_there(p.hwnd, p.after) {
            return vec![x.clone()];
        }
        let mine: Vec<u32> = self.owned_by(p.hwnd).into_iter().chain([p.hwnd]).collect();
        let mut rest: Vec<u32> = now.iter().copied().filter(|h| !mine.contains(h)).collect();
        let place = rest.iter().position(|h| *h == p.after);
        let lowest = rest.iter().position(|h| self.win.windows[h].owner == 0);
        let all = if place.is_some() && w.owner == p.after {
            now.clone()
        } else {
            let above = match place {
                Some(i) => i + 1,
                None if p.after == BOTTOM => lowest.unwrap_or(rest.len()),
                None => 0,
            };
            let below = rest.split_off(above);
            [rest, mine, below].concat()
        };
        let mut after = if place.is_some() { self.above(now[0]).unwrap_or(0) } else { p.after };
        let one = |h: u32| {
            let mut y = if h == p.hwnd { x.clone() } else { Pos::only(h, NOACTIVATE).into() };
            (y.top, y.pos.after) = (special(p.after), after);
            after = h;
            y
        };
        all.into_iter().map(one).collect()
    }

    fn above(&self, h: u32) -> Option<u32> {
        let list = &self.win.windows.get(&self.win.windows.get(&h)?.parent)?.children;
        list[..list.iter().position(|c| *c == h)?].last().copied()
    }

    fn lies_there(&self, h: u32, after: u32) -> bool {
        let topmost = |h: u32| self.win.windows.get(&h).is_some_and(|w| w.ex & EX_TOPMOST != 0);
        let above = self.above(h);
        match after {
            0 => above.is_none_or(|a| topmost(a) && !topmost(h)),
            BOTTOM => false,
            TOPMOST | NOTOPMOST => false,
            a => above == Some(a),
        }
    }

    fn on_the_way(&mut self, m: &Machine, i: u64) -> Option<&mut Move> {
        self.frame(m).places.last_mut()?.get_mut(i as usize)
    }

    pub fn show_steps(&mut self, h: u32, cmd: u32) -> Vec<Step> {
        let Some(w) = self.win.windows.get(&h) else { return vec![] };
        let was = w.style & VISIBLE != 0;
        let child = w.style & CHILD != 0;
        let active = self.see_hands(w.tid).is_some_and(|q| q.active == h);
        let changes = vec![act(window_step!(resize_state), &[h as u64, cmd as u64, 1])];
        let flags = match cmd {
            0 if !was => return vec![],
            0 if active => HIDE,
            0 => HIDE | NOZORDER | NOACTIVATE,
            2 | 3 | 6 | 7 => return changes,
            1 | 9 | 10 if w.style & (MINIMIZE | MAXIMIZE) != 0 => return changes,
            4 if w.style & MINIMIZE != 0 => return changes,
            11.. => return vec![],
            8 if child => SHOW | NOZORDER | NOACTIVATE,
            _ if was => return vec![],
            4 => SHOW | NOZORDER | NOACTIVATE,
            8 => SHOW | NOACTIVATE,
            _ => SHOW | if child { NOZORDER | NOACTIVATE } else { 0 },
        };
        let mut steps = vec![num(h, 0x18, (cmd != 0) as u64, 0)];
        if child && !self.win.visible(w.parent) {
            let mark: Act = window_step!(|w, m, a| {
                w.change(m, a[0] as u32, |x| x.style = x.style & !VISIBLE | if a[1] != 0 { VISIBLE } else { 0 });
                w.tell_event(m, if a[1] != 0 { event::SHOWN } else { event::HIDDEN }, a[0] as u32, event::WINDOW, 0);
                Ok(())
            });
            steps.push(act(mark, &[h as u64, (cmd != 0) as u64]));
            return steps;
        }
        steps.extend(self.place_steps(Pos::only(h, flags)));
        steps.push(act(if cmd == 0 { window_step!(leave) } else { window_step!(first_size) }, &[h as u64]));
        steps
    }
}

fn special(after: u32) -> Option<bool> {
    match after {
        TOPMOST => Some(true),
        NOTOPMOST | BOTTOM => Some(false),
        _ => None,
    }
}

pub fn place_all(all: Vec<Move>) -> Vec<Step> {
    vec![Step::Place(all.into())]
}

pub fn frame_changed(w: &Windows, h: u32) -> Vec<Step> {
    let mut s = w.place_steps(Pos::only(h, NOZORDER | NOACTIVATE | FRAMECHANGED));
    s.push(ends_with(1));
    s
}

pub fn start(w: &mut Windows, m: &mut Machine, all: &[Move]) -> Result<(), Out> {
    let list: Vec<Move> = all.iter().flat_map(|x| w.with_group(x)).collect();
    let n = list.len() as u64;
    let each = |f: Act| (0..n).map(move |i| act(f, &[i]));
    let mut s: Vec<Step> = each(window_step!(ask)).chain(each(window_step!(measure))).collect();
    s.push(act(window_step!(commit), &[]));
    w.frame(m).places.push(list);
    w.next(m, s);
    Ok(())
}

fn ask(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let Some(p) = w.on_the_way(m, a[0]).map(|x| x.pos) else { return Ok(()) };
    if p.flags & NOSENDCHANGING != 0 {
        return Ok(());
    }
    let heard: Act = window_step!(|w, m, a| {
        let back = w.frame(m).back.clone();
        if let (Some(x), Some(p)) = (w.on_the_way(m, a[0]), Pos::read(&back)) {
            x.pos = Pos { hwnd: x.pos.hwnd, ..p }
        }
        Ok(())
    });
    w.next(m, vec![send(p.hwnd, 0x46, 0, Data::Block(p.bytes().into())), act(heard, &a)]);
    Ok(())
}

fn measure(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let Some(mut p) = w.on_the_way(m, a[0]).map(|x| x.pos) else { return Ok(()) };
    let Some(x) = w.win.windows.get(&p.hwnd) else { return Ok(()) };
    let o = w.origin(p.hwnd);
    let (old, client) = (back_by(&x.rect, o), back_by(&x.client, o));
    if p.flags & NOMOVE != 0 {
        p.at = [old[0], old[1]]
    }
    if p.flags & NOSIZE != 0 {
        p.size = size(&old)
    }
    p.size = p.size.map(|s| s.clamp(0, 0x7fff));
    if p.flags & STATE == 0 {
        if p.at == [old[0], old[1]] {
            p.flags |= NOMOVE
        }
        if p.size == size(&old) {
            p.flags |= NOSIZE
        }
    }
    p.flags &= if x.style & VISIBLE != 0 { !SHOW } else { !HIDE };
    if let Some(x) = w.on_the_way(m, a[0]) {
        x.pos = p
    }
    if p.flags & NOSIZE != 0 && p.flags & FRAMECHANGED == 0 {
        return Ok(());
    }
    let new = [p.at[0], p.at[1], p.at[0].wrapping_add(p.size[0]), p.at[1].wrapping_add(p.size[1])];
    let mut b = [rect_bytes(&new), rect_bytes(&old), rect_bytes(&client), vec![0; 8]].concat();
    b.extend(p.bytes());
    let heard: Act = window_step!(|w, m, a| {
        let (back, v) = (w.frame(m).back.clone(), w.value(m) as u32);
        let Some(h) = w.on_the_way(m, a[0]).map(|x| x.pos.hwnd) else { return Ok(()) };
        let o = w.origin(h);
        let client = (back.len() >= 16).then(|| moved(&rect_of(&back), o[0], o[1]));
        if let Some(x) = w.on_the_way(m, a[0]) {
            // WVR_HREDRAW, WVR_VREDRAW
            (x.client, x.fresh) = (client, v & 0x300 != 0)
        }
        Ok(())
    });
    w.next(m, vec![send(p.hwnd, callback::NCCALCSIZE, 1, Data::Block(b.into())), act(heard, &a)]);
    Ok(())
}

fn commit(w: &mut Windows, m: &mut Machine, _: [u64; 8]) -> Result<(), Out> {
    let mut list = w.frame(m).places.last().cloned().unwrap_or_default();
    list.retain(|x| w.win.windows.contains_key(&x.pos.hwnd));
    let sight = |w: &Windows, h: u32| w.sight(h, dcx::WINDOW | by_style(w.win.windows[&h].style) & !dcx::CLIPCHILDREN);
    let before: Vec<Before> = list.iter().map(|x| (sight(w, x.pos.hwnd), w.win.windows[&x.pos.hwnd].clone())).collect();
    let pictures = w.draw.screens.clone();
    let messages = w.desk_of(m).messages;
    let mut steps = vec![];
    for x in &mut list {
        let seen = w.win.visible(x.pos.hwnd);
        w.commit_one(m, x);
        let mail = w.win.windows[&x.pos.hwnd].parent == messages;
        if !mail && !seen && !w.win.visible(x.pos.hwnd) {
            x.pos.flags |= NOREDRAW
        }
        let p = x.pos;
        let mine = &w.win.windows[&p.hwnd];
        let child = mine.style & CHILD != 0;
        if p.flags & NOACTIVATE != 0 || !child && p.flags & HIDE != 0 {
            continue;
        }
        if !child {
            steps.extend(w.activate_steps(m, p.hwnd, PLAIN | if p.flags & NOZORDER == 0 && !mail { RAISED } else { 0 }))
        } else {
            steps.push(num(p.hwnd, 0x22, 0, 0))
        }
    }
    let mut draw = vec![];
    for (x, b) in list.iter().zip(&before).filter(|x| x.0.pos.flags & NOREDRAW == 0) {
        let now = sight(w, x.pos.hwnd);
        draw.extend(w.reveal(m, x, b, now, &pictures))
    }
    draw.dedup();
    steps.extend(draw.into_iter().map(|h| act(window_step!(update::sync), &[h as u64])));
    steps.extend((0..list.len() as u64).map(|i| act(window_step!(tell), &[i])));
    let over: Act = window_step!(|w, m, _| {
        w.frame(m).places.pop();
        Ok(())
    });
    steps.push(act(over, &[]));
    if let Some(l) = w.frame(m).places.last_mut() {
        *l = list
    }
    w.next(m, steps);
    Ok(())
}

fn tell(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let Some(p) = w.on_the_way(m, a[0]).map(|x| x.pos) else { return Ok(()) };
    let nothing = NOSIZE | NOMOVE | NOZORDER;
    if p.flags & nothing != nothing || p.flags & (FRAMECHANGED | SHOW | HIDE) != 0 {
        w.next(m, vec![send(p.hwnd, 0x47, 0, Data::Block(p.bytes().into()))])
    }
    Ok(())
}

impl Windows {
    fn commit_one(&mut self, m: &mut Machine, x: &mut Move) {
        let p = &mut x.pos;
        let h = p.hwnd;
        let old = self.win.windows[&h].clone();
        let o = self.origin(h);
        let at = [p.at[0].wrapping_add(o[0]), p.at[1].wrapping_add(o[1])];
        let rect = [at[0], at[1], at[0].wrapping_add(p.size[0]), at[1].wrapping_add(p.size[1])];
        let client = match x.client {
            Some(c) => c,
            None if p.flags & NOSIZE != 0 => {
                moved(&old.client, rect[0].wrapping_sub(old.rect[0]), rect[1].wrapping_sub(old.rect[1]))
            }
            None => self.inside_of(h, &rect),
        };
        let topmost = special(p.after).or(x.top).filter(|_| p.flags & NOZORDER == 0);
        let form = x.form.take();
        if form.is_some() && old.form_at != 0 {
            self.drop_region(m, old.form_at)
        }
        self.change(m, h, |x| {
            (x.rect, x.client) = (rect, client);
            if p.flags & SHOW != 0 {
                x.style |= VISIBLE
            }
            if p.flags & HIDE != 0 {
                x.style &= !VISIBLE;
                x.drawn()
            }
            if let Some(on) = topmost {
                x.ex = x.ex & !EX_TOPMOST | if on { EX_TOPMOST } else { 0 }
            }
            if let Some(f) = form {
                (x.form, x.form_at) = f
            }
        });
        if p.flags & NOZORDER == 0 {
            let order = |w: &Windows| w.win.windows.get(&old.parent).map_or(vec![], |p| p.children.clone());
            let was = order(self);
            if p.after != h {
                self.link(m, h, old.parent, if matches!(p.after, TOPMOST | NOTOPMOST) { 0 } else { p.after })
            }
            if was == order(self) && old.ex == self.win.windows[&h].ex {
                p.flags |= NOZORDER
            }
        }
        let (dx, dy) = (client[0].wrapping_sub(old.client[0]), client[1].wrapping_sub(old.client[1]));
        if (dx, dy) != (0, 0) {
            self.shift_below(m, h, dx, dy);
            if let Some(x) = self.win().windows.get_mut(&h) {
                x.update.iter_mut().for_each(|r| *r = moved(r, dx, dy))
            }
        } else if p.flags & STATE == 0 {
            p.flags |= NOCLIENTMOVE
        }
        if size(&client) == size(&old.client) {
            if p.flags & STATE == 0 {
                p.flags |= NOCLIENTSIZE
            }
        } else if let Some(x) = self.win().windows.get_mut(&h).filter(|x| !x.update.is_empty()) {
            x.update = join(&x.update, &[rect], 1)
        }
        if p.flags & SHOW != 0 && old.style & CHILD == 0 {
            self.told_window(m, h)
        }
        let events = [
            (p.flags & SHOW != 0, event::SHOWN, h, event::WINDOW),
            (p.flags & HIDE != 0, event::HIDDEN, h, event::WINDOW),
            (p.flags & NOZORDER == 0, event::ORDER, old.parent, event::CLIENT),
            (rect != old.rect, event::PLACE, h, event::WINDOW),
        ];
        for (_, event, h, object) in events.iter().filter(|e| e.0) {
            self.tell_event(m, *event, *h, *object, 0)
        }
    }

    pub fn shift_below(&mut self, m: &mut Machine, h: u32, dx: i32, dy: i32) {
        for c in self.win.below(h) {
            self.change(m, c, |c| {
                (c.rect, c.client) = (moved(&c.rect, dx, dy), moved(&c.client, dx, dy));
                c.update.iter_mut().for_each(|r| *r = moved(r, dx, dy))
            })
        }
    }

    fn reveal(
        &mut self,
        m: &mut Machine,
        x: &Move,
        (old, was): &Before,
        now: Vec<Rect>,
        pictures: &BTreeMap<u32, Arc<raster::Surface>>,
    ) -> Vec<u32> {
        const ALL: u32 = rdw::ERASE | rdw::FRAME | rdw::ALLCHILDREN;
        let p = &x.pos;
        let Some(w) = self.win.windows.get(&p.hwnd).cloned() else { return vec![] };
        let shown = p.flags & SHOW != 0;
        let kept = if shown || x.fresh || p.flags & NOCOPYBITS != 0 {
            vec![]
        } else {
            let same = p.flags & NOSIZE != 0 && p.flags & FRAMECHANGED == 0;
            let (dx, dy) = (w.client[0].wrapping_sub(was.client[0]), w.client[1].wrapping_sub(was.client[1]));
            let part = if same { old.clone() } else { join(old, &[was.client], 1) };
            let part: Vec<Rect> = part.iter().map(|r| moved(r, dx, dy)).collect();
            let part = join(&part, &now, 1);
            let part = if same { part } else { join(&part, &[w.client], 1) };
            let top = self.win.top_of(p.hwnd);
            let along = if top == p.hwnd {
                [w.rect[0].wrapping_sub(was.rect[0]), w.rect[1].wrapping_sub(was.rect[1])]
            } else {
                [0, 0]
            };
            let by = [dx.wrapping_sub(along[0]), dy.wrapping_sub(along[1])];
            if let Some(from) = pictures.get(&top).filter(|_| by != [0, 0]) {
                self.move_points(m, p.hwnd, from, &part, by)
            }
            part
        };
        if w.style & (MINIMIZE | CHILD) == MINIMIZE && w.style & VISIBLE != 0 {
            self.change(m, w.hwnd, |x| x.frame = true);
            return vec![w.hwnd];
        }
        let (grown, lost) = (join(&now, &kept, 4), join(old, &now, 4));
        let part = |r: &Vec<Rect>| if shown { None } else { Some(r.clone()) };
        let parent = match self.win.windows.get(&w.parent) {
            Some(p) if p.parent != 0 => p.clone(),
            _ => {
                if !grown.is_empty() {
                    self.invalidate(m, w.hwnd, part(&grown), ALL);
                    return vec![w.hwnd];
                }
                return vec![];
            }
        };
        if grown.is_empty() && lost.is_empty() {
            return vec![];
        }
        if parent.style & CLIPCHILDREN == 0 || w.style & CLIPSIBLINGS == 0 {
            self.invalidate(m, w.parent, Some(join(&lost, &grown, 2)), rdw::ERASE | rdw::ALLCHILDREN);
            if shown {
                self.invalidate(m, w.hwnd, None, ALL)
            }
            return vec![w.parent];
        }
        if !grown.is_empty() {
            self.invalidate(m, w.hwnd, part(&grown), ALL)
        }
        let mut rest = lost;
        for c in parent.children {
            let covered = self.covers(c);
            if !join(&rest, &covered, 1).is_empty() {
                self.invalidate(m, c, Some(rest.clone()), ALL);
                if self.win.windows[&c].style & CLIPSIBLINGS != 0 {
                    rest = join(&rest, &covered, 4)
                }
            }
        }
        if !rest.is_empty() {
            self.invalidate(m, w.parent, Some(rest), rdw::ERASE | rdw::NOCHILDREN)
        }
        vec![w.parent]
    }
}

fn first_size(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let Some(x) = w.win().windows.get_mut(&(a[0] as u32)) else { return Ok(()) };
    if std::mem::take(&mut x.size_later) {
        let x = x.clone();
        let steps = sizes(w, &x);
        w.next(m, steps)
    }
    Ok(())
}

pub fn sizes(w: &Windows, x: &Window) -> Vec<Step> {
    let [cx, cy] = size(&x.client);
    let c = back_by(&x.client, w.origin(x.hwnd));
    let how = if x.style & MINIMIZE != 0 {
        1
    } else if x.style & MAXIMIZE != 0 {
        2
    } else {
        0
    };
    vec![num(x.hwnd, 5, how, words(cx, cy)), num(x.hwnd, 3, 0, words(c[0], c[1]))]
}

pub fn leave(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let h = a[0] as u32;
    let mut steps = vec![];
    let (active, focus) = (w.hands(m).active, w.hands(m).focus);
    let messages = w.desk_of(m).messages;
    if let Some(x) = w.win.windows.get(&h).filter(|x| active == h && x.parent == messages) {
        if x.dying {
            let q = w.hands(m);
            (q.active, q.focus) = (0, 0);
            w.show_hands(m)
        } else if focus == h {
            steps = w.focus_steps(m, 0)
        }
    } else if active == h {
        let next = w.next_active(h);
        steps = w.activate_steps(m, next, PLAIN)
    } else if focus == h {
        let to = w.win.windows.get(&h).filter(|x| x.style & CHILD != 0).map_or(0, |x| x.parent);
        steps = w.focus_steps(m, to)
    }
    w.next(m, steps);
    Ok(())
}

pub fn resize_state(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let (h, cmd) = (a[0] as u32, a[1] as u32);
    let Some(x) = w.win.windows.get(&h).cloned() else { return Ok(()) };
    let small = x.style & MINIMIZE != 0;
    let same = if matches!(cmd, 2 | 6 | 7) { small } else { cmd == 3 && !small && x.style & MAXIMIZE != 0 };
    let same = same && x.style & VISIBLE != 0;
    let agreed: Act = window_step!(|w, m, a| if w.value(m) == 0 { change_state(w, m, a) } else { Ok(()) });
    // HCBT_MINMAX
    let hook = w.hook_step(m, wh::CBT, 1, Hooked::Plain { wparam: h as u64, lparam: cmd as u64 });
    w.set_value(m, 0);
    let then = (!same).then(|| act(agreed, &a));
    w.next(m, hook.into_iter().chain(then).collect());
    Ok(())
}

fn change_state(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let (h, cmd) = (a[0] as u32, a[1] as u32);
    let Some(x) = w.win.windows.get(&h).cloned() else { return Ok(()) };
    let small = x.style & MINIMIZE != 0;
    let to_small = matches!(cmd, 2 | 6 | 7);
    let mut steps = vec![];
    if to_small || small {
        w.tell_event(m, if to_small { event::SMALL_START } else { event::SMALL_END }, h, event::WINDOW, 0)
    }
    if to_small {
        let focus = w.hands(m).focus;
        if focus != 0 && w.win.under(focus, h) {
            steps = w.focus_steps(m, 0)
        }
        steps.extend(w.owned_steps(m, h, false));
        steps.push(act(window_step!(resized), &a));
        w.next(m, steps);
        return Ok(());
    }
    if cmd == 3 || small && x.large_again {
        steps.push(send(h, 0x24, 0, Data::Block(limits(w, &x).into())));
        steps.push(act(window_step!(large_place), &a))
    }
    if small {
        // WM_QUERYOPEN: the window may refuse to be restored
        let opens: Act = window_step!(|w, m, _| if w.value(m) as u32 == 0 { Err(Out::Raw(1)) } else { Ok(()) });
        steps.extend([num(h, 0x13, 0, 0), act(opens, &[])])
    }
    steps.push(act(window_step!(resized), &a));
    w.next(m, steps);
    Ok(())
}

fn large_place(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let (h, b) = (a[0] as u32, w.frame(m).back.clone());
    let Some(x) = w.win.windows.get(&h) else { return Ok(()) };
    let (at, mut s) = ([number(&b, 4), number(&b, 5)], [number(&b, 2), number(&b, 3)]);
    let frame = 2 * border(x.style, x.ex);
    if x.style & CHILD == 0 && s == [user::WIDTH + frame, user::HEIGHT + frame] {
        s[1] -= user::TASKBAR
    }
    w.change(m, h, |x| x.large = [at[0], at[1], at[0].wrapping_add(s[0]), at[1].wrapping_add(s[1])]);
    Ok(())
}

fn resized(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let (h, cmd) = (a[0] as u32, a[1] as u32);
    let Some(x) = w.win.windows.get(&h).cloned() else { return Ok(()) };
    let (child, was_small) = (x.style & CHILD != 0, x.style & MINIMIZE != 0);
    let normal = x.normal.unwrap_or(back_by(&x.rect, w.origin(h)));
    let to_small = matches!(cmd, 2 | 6 | 7);
    let (new, rect) = if to_small {
        let at = if child { small_place(w, &x) } else { [AWAY; 2] };
        (MINIMIZE, [at[0], at[1], at[0] + SMALL[0], at[1] + SMALL[1]])
    } else if cmd == 3 || was_small && x.large_again {
        (MAXIMIZE, x.large)
    } else {
        (0, normal)
    };
    w.change(m, h, |x| {
        if new == MINIMIZE {
            x.large_again = x.style & MAXIMIZE != 0
        }
        x.style = x.style & !(MAXIMIZE | MINIMIZE) | new;
        x.normal = (new != 0).then_some(normal);
        x.size_later &= a[2] == 0
    });
    let mut flags = STATE | FRAMECHANGED | if a[2] != 0 && (to_small || x.style & VISIBLE == 0) { SHOW } else { 0 };
    if to_small || was_small {
        flags |= NOCOPYBITS
    }
    flags |= match cmd {
        6 | 7 if child => NOACTIVATE | NOZORDER,
        4 | 6 | 7 => NOACTIVATE,
        _ if a[2] == 0 => NOACTIVATE,
        _ => 0,
    };
    let after = if matches!(cmd, 6 | 7) && !child { BOTTOM } else { 0 };
    let mut steps = w.place_steps(Pos { hwnd: h, after, at: [rect[0], rect[1]], size: size(&rect), flags });
    if matches!(cmd, 6 | 7) {
        steps.push(act(window_step!(leave), &[h as u64]))
    }
    if was_small && !to_small {
        steps.extend(w.owned_steps(m, h, true));
        if cmd != 4 {
            let wake: Act = window_step!(|w, m, a| {
                let h = a[0] as u32;
                if w.win.windows.get(&h).is_some_and(|x| x.style & CHILD != 0) {
                    let s = w.reach_steps(m, h);
                    w.next(m, s);
                    return Ok(());
                }
                if w.hands(m).active == h {
                    let mut s = if w.hands(m).focus == 0 { w.focus_steps(m, h) } else { vec![] };
                    s.push(num(h, 6, 1, 0));
                    w.next(m, s)
                }
                Ok(())
            });
            steps.push(act(wake, &a))
        }
    }
    w.next(m, steps);
    Ok(())
}

fn small_place(w: &Windows, x: &Window) -> [i32; 2] {
    let Some(p) = w.win.windows.get(&x.parent) else { return [0; 2] };
    let [cx, cy] = size(&p.client);
    let small = |c: &&u32| **c != x.hwnd && w.win.windows.get(c).is_some_and(|x| x.style & MINIMIZE != 0);
    let n = p.children.iter().filter(small).count() as i32;
    let row = (cx / SMALL[0]).max(1);
    [n % row * SMALL[0], cy - SMALL[1] * (n / row + 1)]
}

impl Windows {
    pub fn owned_steps(&mut self, m: &mut Machine, h: u32, show: bool) -> Vec<Step> {
        let fits = |x: &Window| (x.style & VISIBLE != 0) != show && (!show || x.hidden_with_owner);
        let all: Vec<u32> =
            self.owned_by(h).into_iter().filter(|o| self.win.windows.get(o).is_some_and(fits)).collect();
        for o in &all {
            self.change(m, *o, |x| x.hidden_with_owner = !show)
        }
        // SW_PARENTOPENING, SW_PARENTCLOSING
        all.into_iter().map(|o| num(o, 0x18, show as u64, if show { 3 } else { 1 })).collect()
    }
}

fn set_pos(w: &mut Windows, m: &mut Machine, h: u64, after: u64, p: [u64; 4], flags: u32) -> R {
    let h = w.hwnd(m, h)?;
    let after = known_place(w, m, h, after, flags)?;
    let [x, y, cx, cy] = p.map(|v| v as u32 as i32);
    let mut s = w.place_steps(Pos { hwnd: h, after, at: [x, y], size: [cx, cy], flags });
    s.push(ends_with(1));
    w.run_steps(m, s)
}

fn known_place(w: &mut Windows, m: &mut Machine, h: u32, after: u64, flags: u32) -> Result<u32, Out> {
    if flags & !KNOWN != 0 {
        return Err(w.no(m, station::INVALID_FLAGS));
    }
    match after as u32 {
        _ if flags & NOZORDER != 0 => Ok(0),
        a @ (0 | BOTTOM | TOPMOST | NOTOPMOST) => Ok(a),
        _ => {
            let a = w.hwnd(m, after)?;
            if w.win.windows[&a].parent != w.win.windows[&h].parent {
                return Err(w.no(m, station::INVALID_PARAMETER));
            }
            Ok(a)
        }
    }
}

const PLACEMENT: u32 = 44;
const LARGE_AGAIN: u32 = 2;

pub const CALLS: &[(&str, Call)] = &[
    ("UserShowWindow", show_window),
    ("UserShowWindowAsync", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let tid = w.win.windows[&h].tid;
        if w.win.windows[&h].proc != 0 {
            let mail = callback::Mail { to: h, msg: 0, wparam: 0, data: callback::Data::Num(0) };
            w.send_away(m, tid, mail, msg::How::Show(a[1] as u32));
        }
        Err(Out::Raw(1))
    }),
    ("UserSetWindowPos", |w, m, a| set_pos(w, m, a[0], a[1], [a[2], a[3], a[4], a[5]], a[6] as u32)),
    ("UserMoveWindow", |w, m, a| {
        let flags = NOZORDER | NOACTIVATE | if a[5] as u32 == 0 { NOREDRAW } else { 0 };
        set_pos(w, m, a[0], 0, [a[1], a[2], a[3], a[4]], flags)
    }),
    ("UserBeginDeferWindowPos", |w, m, a| {
        if (a[0] as u32 as i32) < 0 {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        let desk = w.desk_of(m).id;
        let Some(h) = w.new_user_handle(m, win::POSITIONS, 0, m.pid(), desk) else { return station::fail(w, m, 8) };
        w.win().positions.insert(h, vec![]);
        Err(Out::Raw(h as u64))
    }),
    ("UserDeferWindowPosAndBand", defer),
    ("UserEndDeferWindowPosEx", |w, m, a| {
        let Some(all) = w.win().positions.remove(&(a[0] as u32)) else { return station::fail(w, m, 1405) };
        w.drop_user_handle(m, a[0] as u32);
        let mut s = place_all(all.into_iter().map(|p| p.into()).collect());
        s.push(ends_with(1));
        w.run_steps(m, s)
    }),
    ("UserGetWindowPlacement", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let x = &w.win.windows[&h];
        let show = if x.style & MINIMIZE != 0 {
            2
        } else if x.style & MAXIMIZE != 0 {
            3
        } else {
            1
        };
        let r = x.normal.unwrap_or(back_by(&x.rect, w.origin(h)));
        let flags = if x.large_again || x.style & (MINIMIZE | MAXIMIZE) == MAXIMIZE { LARGE_AGAIN } else { 0 };
        let b = Bytes::new().u32(PLACEMENT).u32(flags).u32(show).u64(u64::MAX).u64(u64::MAX).raw(&rect_bytes(&r));
        m.cpu.write(a[1], &b.0)?;
        Err(Out::Raw(1))
    }),
    ("UserSetWindowPlacement", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        if m.cpu.read_u32(a[1])? != PLACEMENT {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        let (flags, show) = (m.cpu.read_u32(a[1] + 4)?, m.cpu.read_u32(a[1] + 8)?);
        let r = read_rect(m, a[1] + 28)?;
        set_placement(w, m, h, flags, show, r)
    }),
    ("UserSetInternalWindowPos", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let r = if a[2] != 0 { read_rect(m, a[2])? } else { w.win.windows[&h].rect };
        set_placement(w, m, h, 0, a[1] as u32, r)
    }),
    ("UserSetWindowRgn", |w, m, a| set_form(w, m, a[0], a[1], a[2])),
    ("UserSetWindowRgnEx", |w, m, a| set_form(w, m, a[0], a[1], 1)),
    ("UserGetWindowRgnEx", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let Some(f) = w.win.windows[&h].form.clone().filter(|_| a[1] != 0) else { return Err(Out::Raw(0)) };
        if w.region(m, a[1]).is_none() {
            return Err(Out::Raw(0));
        }
        let kind = complexity(&f);
        w.set_region(m, a[1], f);
        Err(Out::Raw(kind))
    }),
];

fn defer(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let list = a[0] as u32;
    let Some(first) = w.win.positions.get(&list).map(|l| l.first().map(|p| p.hwnd)) else {
        return station::fail(w, m, 1405);
    };
    let h = w.hwnd(m, a[1])?;
    let flags = a[7] as u32;
    let after = known_place(w, m, h, a[2], flags)?;
    let parent = |h: u32| w.win.windows.get(&h).map_or(0, |x| x.parent);
    if first.is_some_and(|f| parent(f) != parent(h)) {
        return station::fail(w, m, station::INVALID_PARAMETER);
    }
    let p = Pos { hwnd: h, after, at: [a[3] as i32, a[4] as i32], size: [a[5] as i32, a[6] as i32], flags };
    let all = w.win().positions.entry(list).or_default();
    match all.iter_mut().find(|x| x.hwnd == h) {
        Some(x) => {
            if flags & NOZORDER == 0 {
                x.after = p.after
            }
            if flags & NOMOVE == 0 {
                x.at = p.at
            }
            if flags & NOSIZE == 0 {
                x.size = p.size
            }
            let less = NOSIZE | NOMOVE | NOZORDER | NOREDRAW | NOACTIVATE | NOCOPYBITS | NOOWNERZORDER;
            x.flags = x.flags & flags & less | (x.flags | flags) & !less
        }
        None => all.push(p),
    }
    Err(Out::Raw(a[0]))
}

fn set_placement(w: &mut Windows, m: &mut Machine, h: u32, flags: u32, show: u32, r: Rect) -> R {
    let mut s = vec![];
    if w.win.windows[&h].style & (MINIMIZE | MAXIMIZE) != 0 {
        w.change(m, h, |x| x.normal = Some(r))
    } else {
        s = w.place_steps(Pos { hwnd: h, after: 0, at: [r[0], r[1]], size: size(&r), flags: NOZORDER | NOACTIVATE })
    }
    let show_it: Act = window_step!(|w, m, a| {
        let mut s = w.show_steps(a[0] as u32, a[1] as u32);
        let large: Act = window_step!(|w, m, a| {
            w.change(m, a[0] as u32, |x| {
                if x.style & MINIMIZE != 0 {
                    x.large_again = a[2] != 0
                }
            });
            Ok(())
        });
        s.push(act(large, &a));
        w.next(m, s);
        Ok(())
    });
    s.push(act(show_it, &[h as u64, show as u64, (flags & LARGE_AGAIN) as u64]));
    s.push(ends_with(1));
    w.run_steps(m, s)
}

fn set_form(w: &mut Windows, m: &mut Machine, h: u64, area: u64, draw: u64) -> R {
    let h = w.hwnd(m, h)?;
    let form = match w.region(m, area) {
        None if area != 0 => return Err(Out::Raw(0)),
        f => f,
    };
    let flags = NOZORDER | NOACTIVATE | FRAMECHANGED | if draw as u32 == 0 { NOREDRAW } else { 0 };
    let own = form.clone().map_or(0, |f| w.system_region(m, f));
    let x = Move { form: Some((form, own)), ..Pos::only(h, flags).into() };
    let mut s = place_all(vec![x]);
    s.push(ends_with(1));
    w.run_steps(m, s)
}

fn show_window(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let h = w.hwnd(m, a[0])?;
    let was = w.win.windows[&h].style & VISIBLE != 0;
    if was && a[1] as u32 == 0 && w.win.windows[&h].console.is_some() {
        m.event(What::Process { text: "hides its console window".into() })
    }
    let mut s = w.show_steps(h, a[1] as u32);
    s.push(ends_with(if was { 0x18 } else { 0 }));
    w.run_steps(m, s)
}
