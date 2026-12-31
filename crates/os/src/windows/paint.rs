//! Tracks the text that programs draw and where it stands, so that the contents of a window can be
//! read back. Drawing over a text removes it, and copying a bitmap takes its texts along.

use super::gdi::{attr, get32, Dc};
use super::typeset::Line;
use super::win::{both, moved, Rect};
use super::*;
use pretend_keep::Keep;

#[derive(Clone, Debug, PartialEq, Keep)]
pub struct Drawn {
    pub rect: Rect,
    pub text: Arc<str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Keep)]
pub enum Place {
    Window(u32),
    Bitmap(u32),
}

#[derive(Clone, Default, Keep)]
pub struct Texts {
    by: BTreeMap<Place, Vec<Drawn>>,
    bytes: usize,
}

const MOST_TEXTS: usize = 1000;
const MOST_CHARS: usize = 1000;
const MOST_BYTES: usize = 16 << 20;

fn weight(d: &Drawn) -> usize {
    d.text.len() + 48
}

fn middle(r: &Rect) -> [i32; 2] {
    [r[0].midpoint(r[2]), r[1].midpoint(r[3])]
}

fn has(r: &Rect, p: [i32; 2]) -> bool {
    (r[0]..r[2]).contains(&p[0]) && (r[1]..r[3]).contains(&p[1])
}

impl Texts {
    fn keep(&mut self, at: Place, f: impl Fn(&Drawn) -> bool) {
        if let Some(l) = self.by.get_mut(&at) {
            let mut less = 0;
            l.retain(|d| {
                let stays = f(d);
                less += if stays { 0 } else { weight(d) };
                stays
            });
            self.bytes -= less;
            if l.is_empty() {
                self.by.remove(&at);
            }
        }
    }

    fn put(&mut self, at: Place, new: Drawn) {
        self.keep(at, |d| !has(&new.rect, middle(&d.rect)) && !has(&d.rect, middle(&new.rect)));
        if self.bytes + weight(&new) > MOST_BYTES {
            return;
        }
        let l = self.by.entry(at).or_default();
        self.bytes += weight(&new);
        l.push(new);
        if l.len() > MOST_TEXTS {
            self.bytes -= weight(&l.remove(0))
        }
    }

    pub fn forget(&mut self, at: Place) {
        self.keep(at, |_| false)
    }

    pub fn in_windows(&self) -> impl Iterator<Item = (&Place, &Vec<Drawn>)> {
        self.by.iter().filter(|x| matches!(x.0, Place::Window(_)))
    }

    pub fn has(&self, at: Place) -> bool {
        self.by.contains_key(&at)
    }

    pub fn scroll(&mut self, at: Place, r: &Rect, dx: i32, dy: i32) {
        let Some(l) = self.by.get(&at) else { return };
        let mine: Vec<Drawn> = l.iter().filter(|d| has(r, middle(&d.rect))).cloned().collect();
        self.keep(at, |d| !has(r, middle(&d.rect)));
        for d in mine {
            let rect = moved(&d.rect, dx, dy);
            if has(r, middle(&rect)) {
                self.put(at, Drawn { rect, text: d.text })
            }
        }
    }

    pub fn lines(&self, at: Place) -> Vec<Drawn> {
        let mut l = self.by.get(&at).cloned().unwrap_or_default();
        l.sort_by_key(|d| (d.rect[1], d.rect[0]));
        let (mut row, mut top) = (0, i32::MIN);
        let mut l: Vec<(u32, Drawn)> = l
            .into_iter()
            .map(|d| {
                if d.rect[1] > top.saturating_add(4) {
                    (row, top) = (row + 1, d.rect[1])
                }
                (row, d)
            })
            .collect();
        l.sort_by_key(|(row, d)| (*row, d.rect[0]));
        let mut out: Vec<Drawn> = vec![];
        for (_, d) in l {
            let high = d.rect[3] - d.rect[1];
            let near = |o: &&mut Drawn| {
                let gap = d.rect[0] - o.rect[2];
                (o.rect[1] - d.rect[1]).abs() <= 2
                    && (o.rect[3] - d.rect[3]).abs() <= 2
                    && (-2..=high / 3).contains(&gap)
            };
            match out.iter_mut().rev().take(50).find(near) {
                Some(o) => {
                    let space = d.rect[0] - o.rect[2] > high / 6 && !o.text.ends_with(' ') && !d.text.starts_with(' ');
                    o.text = format!("{}{}{}", o.text, if space { " " } else { "" }, d.text).into();
                    o.rect[2] = d.rect[2]
                }
                None => out.push(d),
            }
        }
        for d in &mut out {
            d.text = d.text.trim().into()
        }
        out.retain(|d| !d.text.is_empty());
        out
    }
}

struct Scale {
    from: [i32; 2],
    to: [i32; 2],
    by: [[i32; 2]; 2],
}

impl Scale {
    fn point(&self, p: [i32; 2]) -> [i32; 2] {
        [0, 1].map(|i| self.long(i, p[i].wrapping_sub(self.from[i])).wrapping_add(self.to[i]))
    }

    fn long(&self, i: usize, v: i32) -> i32 {
        let [have, want] = self.by[i];
        if have == want || have == 0 {
            v
        } else {
            (v as i64 * want as i64 / have as i64) as i32
        }
    }

    fn rect(&self, r: [i32; 4]) -> Rect {
        let (a, b) = (self.point([r[0], r[1]]), self.point([r[2], r[3]]));
        [a[0].min(b[0]), a[1].min(b[1]), a[0].max(b[0]), a[1].max(b[1])]
    }
}

const SEE_THROUGH: [&str; 2] = ["GdiAlphaBlend", "GdiTransparentBlt"];

impl Windows {
    fn surface(&self, d: &Dc) -> Option<Place> {
        match (d.memory, d.hwnd) {
            (true, _) => Some(Place::Bitmap(d.bitmap)),
            (_, 0) => None,
            (_, h) => Some(Place::Window(h)),
        }
    }

    fn scale(&self, m: &mut Machine, d: &Dc, view: Option<[i32; 2]>) -> Scale {
        let b = m.cpu.read_vec(d.attr + attr::WINDOW, 32).unwrap_or(vec![0; 32]);
        let two = |i: usize| [get32(&b, i) as i32, get32(&b, i + 4) as i32];
        let (size, other) = (two(8), two((attr::VIEW - attr::WINDOW) as usize + 8));
        let mut to = view.unwrap_or(two((attr::VIEW - attr::WINDOW) as usize));
        to = [to[0].wrapping_add(d.shift[0]), to[1].wrapping_add(d.shift[1])];
        let plain = m.cpu.read_u32(d.attr + attr::MAP).unwrap_or(1) == 1;
        Scale { from: two(0), to, by: if plain { [[1, 1]; 2] } else { [[size[0], other[0]], [size[1], other[1]]] } }
    }

    fn seen_at(&self, d: &Dc, p: [i32; 2]) -> bool {
        d.clip.as_ref().is_none_or(|c| c.iter().any(|r| has(r, [p[0] - d.shift[0], p[1] - d.shift[1]])))
    }

    pub fn draw_over(&mut self, m: &mut Machine, dc: u64, r: [i32; 4], view: Option<[i32; 2]>) {
        let Some(d) = self.dc(dc) else { return };
        let Some(at) = self.surface(d).filter(|p| self.draw.texts.has(*p)) else { return };
        let d = d.clone();
        let r = self.scale(m, &d, view).rect(r);
        let hit = |w: &Windows, t: &Drawn| has(&r, middle(&t.rect)) && w.seen_at(&d, middle(&t.rect));
        if self.draw.texts.by[&at].iter().any(|t| hit(self, t)) {
            let mut all = std::mem::take(&mut self.draw().texts);
            all.keep(at, |t| !hit(self, t));
            self.draw().texts = all
        }
    }

    pub fn window_over(&mut self, h: u32, part: Option<Rect>) {
        if self.draw.texts.has(Place::Window(h)) {
            let t = &mut self.draw().texts;
            match part {
                Some(r) => t.keep(Place::Window(h), |d| !has(&r, middle(&d.rect))),
                None => t.forget(Place::Window(h)),
            }
        }
    }

    pub fn scroll_texts(&mut self, h: u32, part: Vec<Rect>, dx: i32, dy: i32) {
        let Some(c) = self.win.windows.get(&h).map(|x| x.client).filter(|_| self.draw.texts.has(Place::Window(h)))
        else {
            return;
        };
        let all = [0, 0, c[2] - c[0], c[3] - c[1]];
        if let Some(r) = part.iter().try_fold(all, |a, b| both(&a, b)) {
            self.draw().texts.scroll(Place::Window(h), &r, dx, dy)
        }
    }

    pub fn note_text(&mut self, d: &Dc, r: Rect, text: &[u8]) {
        let Some(place) = self.surface(d) else { return };
        let r = moved(&r, d.shift[0], d.shift[1]);
        let all = match place {
            Place::Bitmap(_) => self.dc_area(d),
            Place::Window(h) => self
                .win
                .windows
                .get(&h)
                .map_or([0; 4], |w| [d.shift[0], d.shift[1], w.client[2] - w.client[0], w.client[3] - w.client[1]]),
        };
        let t = from_wide(&text[..text.len().min(MOST_CHARS * 2)]);
        if !t.trim().is_empty() && both(&r, &all).is_some_and(|s| self.seen_at(d, middle(&s))) {
            self.draw().texts.put(place, Drawn { rect: r, text: t.into() })
        }
    }

    fn copy_texts(&mut self, m: &mut Machine, (to, a): (u64, [i32; 4]), (from, b): (u64, [i32; 4]), over: bool) {
        if over {
            self.draw_over(m, to, [a[0], a[1], a[0].wrapping_add(a[2]), a[1].wrapping_add(a[3])], None)
        }
        let (Some(t), Some(f)) = (self.dc(to).cloned(), self.dc(from).cloned()) else { return };
        let (Some(at), Some(source)) = (self.surface(&t), self.surface(&f)) else { return };
        if !self.draw.texts.has(source) {
            return;
        }
        let r = self.scale(m, &f, None).rect([b[0], b[1], b[0].wrapping_add(b[2]), b[1].wrapping_add(b[3])]);
        let goal = self.scale(m, &t, None).rect([a[0], a[1], a[0].wrapping_add(a[2]), a[1].wrapping_add(a[3])]);
        let size = |r: &Rect, i: usize| (r[i + 2] as i64 - r[i] as i64).max(1);
        let other =
            |v: i32, i: usize| ((v as i64 - r[i] as i64) * size(&goal, i) / size(&r, i) + goal[i] as i64) as i32;
        let new: Vec<Drawn> = self.draw.texts.by[&source]
            .iter()
            .filter(|d| has(&r, middle(&d.rect)))
            .map(|d| Drawn {
                rect: [other(d.rect[0], 0), other(d.rect[1], 1), other(d.rect[2], 0), other(d.rect[3], 1)],
                text: d.text.clone(),
            })
            .filter(|d| self.seen_at(&t, middle(&d.rect)))
            .collect();
        for d in new {
            self.draw().texts.put(at, d)
        }
    }

    fn hollow(&self, m: &mut Machine, dc: u64) -> bool {
        let Some(d) = self.dc(dc) else { return true };
        m.cpu.read_u32(d.attr + attr::BRUSH).is_ok_and(|b| b & 0xffff == gdi::HOLLOW & 0xffff)
    }

    pub fn draws(&mut self, m: &mut Machine, name: &str, a: &A) -> Result<(), Out> {
        let n = |i: usize| a[i] as u32 as i32;
        let box_at = |i: usize| [n(i), n(i + 1), n(i).wrapping_add(n(i + 2)), n(i + 1).wrapping_add(n(i + 3))];
        // DSTINVERT, PATINVERT, DSTNA and the no-op modify pixels without covering them
        let changes = |rop: u64| !matches!(rop as u32 >> 16 & 0xff, 0x55 | 0x5a | 0xaa | 0x66 | 0x88 | 0xee);
        match name {
            "GdiPatBlt" if changes(a[5]) => self.draw_over(m, a[0], box_at(1), None),
            "GdiPolyPatBlt" if changes(a[1]) => {
                for i in 0..(a[3] as u32 as u64).min(1000) {
                    let b = m.cpu.read_vec(a[2] + i * 24, 16)?;
                    let v = [0, 4, 8, 12].map(|i| get32(&b, i) as i32);
                    self.draw_over(m, a[0], [v[0], v[1], v[0].wrapping_add(v[2]), v[1].wrapping_add(v[3])], None)
                }
            }
            "GdiRectangle" | "GdiRoundRect" | "GdiEllipse" if !self.hollow(m, a[0]) => {
                self.draw_over(m, a[0], [n(1), n(2), n(3), n(4)], None)
            }
            "GdiFillRgn" => {
                for r in self.region(m, a[1]).unwrap_or_default().into_iter().take(1000) {
                    self.draw_over(m, a[0], r, None)
                }
            }
            "GdiGradientFill" => {
                let count = (a[2] as u32 as usize).min(100);
                let b = m.cpu.read_vec(a[1], count * 16)?;
                let at = |i: usize| [get32(&b, i * 16) as i32, get32(&b, i * 16 + 4) as i32];
                let all = (0..count).map(at).map(|p| [p[0], p[1], p[0], p[1]]);
                if let Some(r) = all.reduce(|a, b| win::around(&a, &b)) {
                    self.draw_over(m, a[0], r, None)
                }
            }
            "GdiBitBlt" | "GdiMaskBlt" => {
                let rop = if name == "GdiBitBlt" { a[8] } else { a[11] };
                let (cx, cy) = (n(3), n(4));
                if a[5] == 0 {
                    if changes(rop) {
                        self.draw_over(m, a[0], box_at(1), None)
                    }
                } else {
                    self.copy_texts(m, (a[0], [n(1), n(2), cx, cy]), (a[5], [n(6), n(7), cx, cy]), changes(rop))
                }
            }
            "GdiStretchBlt" | "GdiAlphaBlend" | "GdiTransparentBlt" => {
                let through = SEE_THROUGH.contains(&name);
                self.copy_texts(
                    m,
                    (a[0], [n(1), n(2), n(3), n(4)]),
                    (a[5], [n(6), n(7), n(8), n(9)]),
                    !through && changes(a[10]),
                )
            }
            "GdiSetDIBitsToDeviceInternal" | "GdiStretchDIBitsInternal" => self.draw_over(m, a[0], box_at(1), None),
            "GdiExtTextOutW" => {
                let count = a[6] as u32 as usize;
                if count > 1 << 16 {
                    return Ok(());
                }
                let rect = if a[4] != 0 { Some(win::read_rect(m, a[4])?) } else { None };
                self.one_text(m, a[0], [n(1), n(2)], a[3] as u32, rect, [a[5], a[7]], count)?
            }
            // POLYTEXT: x, y, count, text, flags, rectangle, widths
            "GdiPolyTextOutW" => {
                for i in 0..(a[2] as u32 as u64).min(1000) {
                    let b = m.cpu.read_vec(a[1] + i * 56, 56)?;
                    let v = |i: usize| get32(&b, i) as i32;
                    let p = |i: usize| get32(&b, i) as u64 | (get32(&b, i + 4) as u64) << 32;
                    let count = (v(8) as u32 as usize).min(1 << 16);
                    self.one_text(
                        m,
                        a[0],
                        [v(0), v(4)],
                        v(24) as u32,
                        Some([v(28), v(32), v(36), v(40)]),
                        [p(16), p(48)],
                        count,
                    )?
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn one_text(
        &mut self,
        m: &mut Machine,
        dc: u64,
        at: [i32; 2],
        flags: u32,
        rect: Option<[i32; 4]>,
        [text, steps]: [u64; 2],
        count: usize,
    ) -> Result<(), Out> {
        let t = if text == 0 { vec![] } else { m.cpu.read_vec(text, count * 2)? };
        // ETO_PDY: each width is paired with a height
        let each = if flags & 0x2000 != 0 { 8 } else { 4 };
        let two = |c: &[u8]| [get32(c, 0) as i32, if each == 8 { get32(c, 4) as i32 } else { 0 }];
        let steps = if steps == 0 {
            vec![]
        } else {
            m.cpu.read_vec(steps, count * each)?.chunks_exact(each).map(two).collect()
        };
        self.draw_text(m, dc, Line { at, flags, rect, text: &t, steps, ..Default::default() })
    }

    pub fn waited_text(&mut self, m: &mut Machine, dc: u64, b: &[u8]) {
        let n = |i: usize| get32(b, i) as i32;
        let (flags, count, widths) = (get32(b, 0x20), get32(b, 0x38) as usize, get32(b, 0x3c) as usize);
        let rect = (flags >> 31 == 0).then(|| [n(0x24), n(0x28), n(0x2c), n(0x30)]);
        let end = 0x54 + count.min(0x1000) * 2;
        let Some(text) = b.get(0x54..end) else { return };
        let steps = b.get(0x54 + widths.min(0x4000)..).filter(|_| widths != 0);
        let steps =
            steps.map_or(vec![], |b| b.chunks_exact(4).take(text.len() / 2).map(|c| [get32(c, 0) as i32, 0]).collect());
        let colors = Some(([get32(b, 4), get32(b, 8)], n(12) == 1));
        let (font, align, view) = (Some(get32(b, 0x40)), Some(get32(b, 0x48)), Some([n(0x4c), n(0x50)]));
        let l = Line { at: [n(0x18), n(0x1c)], flags, rect, text, steps, colors, font, align, view };
        let _ = self.draw_text(m, dc, l);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(x: i32, y: i32, text: &str) -> Drawn {
        Drawn { rect: [x, y, x + text.len() as i32 * 6, y + 13], text: text.into() }
    }

    #[test]
    fn what_can_be_read() {
        let w = Place::Window(1);
        let mut t = Texts::default();
        t.put(w, at(10, 10, "File"));
        t.put(w, at(60, 10, "Edit"));
        t.put(w, at(10, 40, "Hel"));
        t.put(w, at(28, 40, "lo"));
        let said = |t: &Texts| t.lines(w).iter().map(|d| d.text.to_string()).collect::<Vec<_>>();
        assert_eq!(said(&t), ["File", "Edit", "Hello"]);
        t.put(w, at(11, 11, "Open"));
        assert_eq!(said(&t), ["Open", "Edit", "Hello"]);
        t.scroll(w, &[0, 30, 200, 100], 0, 20);
        assert_eq!(t.lines(w).iter().find(|d| &*d.text == "Hello").unwrap().rect, [10, 60, 40, 73]);
        t.scroll(w, &[0, 30, 200, 100], 0, 90);
        assert_eq!(said(&t), ["Open", "Edit"]);
        t.forget(w);
        assert_eq!((t.bytes, t.by.len()), (0, 0));
    }

    #[test]
    fn there_is_an_end() {
        let mut t = Texts::default();
        let long = "x".repeat(MOST_CHARS);
        for i in 0..60_000 {
            t.put(Place::Bitmap(i / 2000), at(0, i as i32 * 20, &long))
        }
        assert!(t.bytes <= MOST_BYTES && t.by.values().all(|l| l.len() <= MOST_TEXTS));
        assert_eq!(t.bytes, t.by.values().flatten().map(weight).sum::<usize>());
    }
}
