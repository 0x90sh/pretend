//! Text drawing: glyph placement, background, anti-aliased edges, underline and strikeout.

use super::canvas::{Brush, Goal, Page};
use super::font::{Kind, Shape, Sign};
use super::gdi::attr;
use super::raster::letter::{i16_at, u16_at, Mask, Outline};
use super::raster::{area, curve, rop, Rect};
use super::*;

/// A line of `ExtTextOut`, with the flags `ETO_OPAQUE` (2), `ETO_CLIPPED` (4) and `ETO_GLYPH_INDEX`
/// (0x10). Missing values come from the device context.
#[derive(Default)]
pub struct Line<'a> {
    pub at: [i32; 2],
    pub flags: u32,
    pub rect: Option<[i32; 4]>,
    pub text: &'a [u8],
    pub steps: Vec<[i32; 2]>,
    pub colors: Option<([u32; 2], bool)>,
    pub font: Option<u32>,
    pub align: Option<u32>,
    pub view: Option<[i32; 2]>,
}

struct Laid {
    shape: Shape,
    signs: Vec<Sign>,
    start: [f32; 2],
    places: Vec<[i32; 2]>,
    wide: i32,
}

impl Laid {
    fn ways(&self) -> [[f32; 2]; 2] {
        self.shape.way.turn.map_or([[1., 0.], [0., 1.]], |t| [[t[0], t[1]], [-t[2], -t[3]]])
    }

    fn part(&self, r: [f32; 4]) -> Vec<[i32; 2]> {
        let [e, d] = self.ways();
        let at = |x: f32, y: f32| {
            [0, 1].map(|k| ((self.start[k] + e[k] * x + d[k] * y) * 16.).round().clamp(-1e8, 1e8) as i32)
        };
        vec![at(r[0], r[1]), at(r[2], r[1]), at(r[2], r[3]), at(r[0], r[3])]
    }

    fn around(&self) -> Rect {
        let l = self.part([0., -self.shape.ascent as f32, self.wide as f32, self.shape.descent as f32]);
        let edge = |k: usize| {
            (l.iter().map(|p| p[k]).min().unwrap_or(0) >> 4, (l.iter().map(|p| p[k]).max().unwrap_or(0) + 15) >> 4)
        };
        let ((l, r), (t, b)) = (edge(0), edge(1));
        [l, t, r.max(l + 1), b.max(t + 1)]
    }
}

pub fn ink(
    m: &mut Machine,
    g: &mut Goal,
    at: [i32; 2],
    mask: &Mask,
    color: u32,
    cut: Option<Rect>,
    sharp: bool,
) -> Result<(), Out> {
    let (x, y) = (at[0].saturating_add(mask.left), at[1].saturating_add(mask.top));
    let r = [x, y, x.saturating_add(mask.size[0]), y.saturating_add(mask.size[1])];
    let Some(r) = cut.map_or(Some(r), |c| area::both(&r, &c)).filter(|r| r[0] < r[2] && r[1] < r[3]) else {
        return Ok(());
    };
    let (kind, wide) = (g.view.kind.clone(), mask.size[0] as usize);
    let full = kind.point(color);
    let sharp = sharp || kind.bits < 16;
    g.each(m, &r, true, &mut |_, px, py, row| {
        let from = (py - y) as usize * wide + (px - x) as usize;
        for (v, c) in row.iter_mut().zip(&mask.cover[from..]) {
            *v = match *c {
                0 => continue,
                c if sharp && c < 128 => continue,
                255 => full,
                _ if sharp => full,
                c => {
                    let old = kind.color(*v);
                    let part = |at: u32| {
                        let (a, b) = ((old >> at & 0xff) as i32, (color >> at & 0xff) as i32);
                        ((a + ((b - a) * c as i32 + if b > a { 127 } else { -127 }) / 255) as u32) << at
                    };
                    kind.point(part(0) | part(8) | part(16))
                }
            }
        }
        Ok(())
    })
}

fn traced(o: &Outline, at: [f32; 2], out: &mut Vec<curve::Step>) {
    let fine = |p: [f32; 2]| [0, 1].map(|k| ((p[k] + at[k]) * 16.).round() as i32);
    for c in o.iter().filter(|c| c.len() > 1) {
        let n = c.len();
        let mid = |i: usize, k: usize| [(c[i].x + c[k].x) / 2., (c[i].y + c[k].y) / 2.];
        let first = c.iter().position(|p| p.on);
        let start = first.map_or_else(|| mid(n - 1, 0), |i| [c[i].x, c[i].y]);
        out.push((curve::MOVE, fine(start)));
        let from = first.map_or(0, |i| i + 1);
        let count = if first.is_some() { n - 1 } else { n };
        let mut last = start;
        for k in 0..count {
            let i = (from + k) % n;
            let p = [c[i].x, c[i].y];
            if c[i].on {
                if k == 0 || c[(i + n - 1) % n].on {
                    out.push((curve::LINE, fine(p)))
                }
                last = p;
                continue;
            }
            let next = (i + 1) % n;
            let end = if k + 1 == count {
                start
            } else if c[next].on {
                [c[next].x, c[next].y]
            } else {
                mid(i, next)
            };
            let third = |q: [f32; 2]| [0, 1].map(|j| q[j] + (p[j] - q[j]) * 2. / 3.);
            out.extend([third(last), third(end), end].map(|p| (curve::BEZIER, fine(p))));
            last = end
        }
        if let Some(l) = out.last_mut() {
            l.0 |= curve::CLOSE
        }
    }
}

impl Windows {
    pub fn draw_text(&mut self, m: &mut Machine, dc: u64, l: Line) -> Result<(), Out> {
        if let Some(r) = l.rect.filter(|_| l.flags & 2 != 0) {
            self.draw_over(m, dc, r, l.view)
        }
        let mut path = vec![];
        let mut p = self.page(m, dc)?;
        if let Some(v) = l.view {
            p.move_origin(v)
        }
        let laid = self.line_on(m, dc, &mut p, &l, &mut path);
        self.drawn(dc, p.g);
        if !path.is_empty() {
            self.add_steps(dc, path).or_else(blits::fine)?;
        }
        let Some(laid) = laid? else { return Ok(()) };
        let mut r = laid.around();
        if let Some(cut) = l.rect.filter(|_| l.flags & 4 != 0) {
            match area::both(&r, &p.map.rect(cut)) {
                Some(c) => r = c,
                None => return Ok(()),
            }
        }
        if p.d.making == 1 || same_letters(&laid.shape.font.family, "Marlett") {
            return Ok(());
        }
        let chars: Vec<u8> = if l.flags & 0x10 != 0 {
            let of = |s: &Sign| match s {
                Sign::Own(g) => laid.shape.font.char_of(*g).unwrap_or(0xfffd) as u16,
                _ => 0xfffd,
            };
            laid.signs.iter().flat_map(|s| of(s).to_le_bytes()).collect()
        } else {
            l.text.to_vec()
        };
        self.note_text(&p.d, r, &chars);
        Ok(())
    }

    fn line_on(
        &mut self,
        m: &mut Machine,
        dc: u64,
        p: &mut Page,
        l: &Line,
        path: &mut Vec<curve::Step>,
    ) -> Result<Option<Laid>, Out> {
        let (mut ink_color, mut back, mut through) = (p.a.n(attr::TEXT), p.a.n(attr::BACK), p.a.through());
        if let Some((c, t)) = l.colors {
            ([ink_color, back], through) = (c, t)
        }
        let [ink_color, back] = [ink_color, back].map(|c| self.color(&p.d, c));
        let behind = Brush::Solid(p.g.view.kind.point(back));
        let cut = l.rect.map(|r| p.map.rect(r));
        if let Some(r) = cut.filter(|_| l.flags & 2 != 0) {
            p.g.fill(m, &[r], rop::PATTERN, &behind)?
        }
        let cut = cut.filter(|_| l.flags & 4 != 0);
        if l.text.is_empty() {
            return Ok(None);
        }
        let laid = self.lay(m, dc, p, l)?;
        let s = &laid.shape;
        let org = p.g.org;
        let (up, down, wide) = (-s.ascent as f32, s.descent as f32, laid.wide as f32);
        let whole = laid.start.map(|v| v.round() as i32);
        let bounds = p.g.bounds();
        let bounds = cut.map_or(Some(bounds), |c| area::both(&bounds, &c)).unwrap_or([0; 4]);
        let fill = |m: &mut Machine, p: &mut Page, r: [f32; 4], brush: &Brush| {
            let l = area::inside(&[laid.part(r)], false, &bounds).unwrap_or_default();
            p.g.fill(m, &l, rop::PATTERN, brush)
        };
        if !through && p.d.making != 1 {
            let more = if s.sharp || p.g.view.kind.bits < 16 { 0. } else { 1. };
            fill(m, p, [-more, up, wide + more, down], &behind)?
        }
        if let Some(r) = strokes::around(laid.part([0., up, wide, down]).into_iter())
            .and_then(|r| area::both(&r, &bounds))
            .filter(|_| p.d.making != 1)
        {
            p.g.touch(&r)
        }
        let [e, d] = laid.ways();
        let seen = area::moved(&bounds, org[0], org[1]);
        for (sign, [x, y]) in laid.signs.iter().zip(&laid.places) {
            let at = [0, 1].map(|k| laid.start[k] + e[k] * *x as f32 + d[k] * *y as f32);
            if p.d.making == 1 {
                traced(&s.outline(*sign), at, path);
                continue;
            }
            let place = if s.way.turn.is_none() {
                [whole[0].saturating_add(*x), whole[1].saturating_add(*y)]
            } else {
                at.map(|v| v.round() as i32)
            };
            let far = (s.high().max(s.width(*sign)) + 8).saturating_mul(2);
            if place[0] > bounds[2] + far
                || place[0] < bounds[0] - far
                || place[1] > bounds[3] + far
                || place[1] < bounds[1] - far
            {
                continue;
            }
            ink(m, &mut p.g, [place[0] + org[0], place[1] + org[1]], &s.mask(*sign), ink_color, Some(seen), s.sharp)?
        }
        if p.d.making != 1 {
            let pen = Brush::Solid(p.g.view.kind.point(ink_color));
            for (on, [from, high]) in s.lines.iter().zip(marks(s)) {
                if *on {
                    fill(m, p, [0., from as f32, wide, (from + high) as f32], &pen)?
                }
            }
        }
        Ok(Some(laid))
    }

    fn lay(&mut self, m: &mut Machine, dc: u64, p: &Page, l: &Line) -> Result<Laid, Out> {
        let shape = self.shape_in(m, &p.d, &p.a, l.font.unwrap_or(p.a.n(attr::FONT)));
        let text: Vec<u16> = l.text.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        let signs = letters::signs(&shape, &text, l.flags & 0x10 != 0);
        let mut places = Vec::with_capacity(signs.len());
        let mut at = [0i32; 2];
        if l.steps.is_empty() {
            for w in shape.steps(&text, &signs) {
                places.push(at);
                at[0] = at[0].saturating_add(w)
            }
        } else {
            let mut sum = [0i32; 2];
            for i in 0..signs.len() {
                places.push(at);
                let s = l.steps.get(i).copied().unwrap_or([0, 0]);
                sum = [sum[0].wrapping_add(s[0]), sum[1].wrapping_sub(s[1])];
                at = [shape.there(sum[0], 0), shape.there(sum[1], 1)]
            }
        }
        let wide = at[0];
        let align = l.align.unwrap_or(p.a.n(attr::ALIGN));
        let from = if align & 1 != 0 { p.a.two(attr::POSITION) } else { l.at };
        let along = match align & 6 {
            2 => -wide,
            6 => -(wide / 2),
            _ => 0,
        };
        let down = match align & 24 {
            8 => -shape.descent,
            24 => 0,
            _ => shape.ascent,
        };
        let start = p.map.point(from).map(|v| v as f32);
        let mut laid = Laid { shape, signs, start, places, wide };
        let [e, d] = laid.ways();
        laid.start = [0, 1].map(|k| start[k] + e[k] * along as f32 + d[k] * down as f32);
        if align & 1 != 0 && align & 6 != 6 {
            let by = laid.shape.back(if align & 2 != 0 { -wide } else { wide }, 0);
            let to = [from[0].wrapping_add(by), from[1]];
            self.moved_to(m, dc, to, p.map.fine(to), p.a.n(attr::FLAGS) & !attr::OLD_FINE)?
        }
        Ok(laid)
    }
}

fn same_letters(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

pub fn marks(s: &Shape) -> [[i32; 2]; 2] {
    let f = match &s.font.kind {
        Kind::Outline(f) => f,
        Kind::Points(p) => {
            let (n, t) = (s.times[1], ((p.high + 9) / 18).max(1));
            let below = t.min(p.high - p.ascent - 1).max(0);
            return [[below * n, t * n], [-(p.ascent - p.internal + 2) / 3 * n, t * n]];
        }
    };
    let (post, os2) = (f.table(b"post"), f.table(b"OS/2"));
    let near = |v: i32| s.scaled(v, 1).round() as i32;
    [
        [near(-i16_at(post, 8)), near(i16_at(post, 10)).max(1)],
        [near(-i16_at(os2, 28)), near(u16_at(os2, 26) as i32).max(1)],
    ]
}
