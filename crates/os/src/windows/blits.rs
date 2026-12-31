//! Copying pixels between surfaces: plain, stretched, blended, masked or rotated, and the fills that
//! use the same calls.

use super::canvas::{Brush, Goal, Page, Points, View};
use super::gdi::{attr, Look};
use super::pictures::{two, Info};
use super::raster::stretch::{self, Way};
use super::raster::{area, rop, Change, Kind, Rect};
use super::*;

enum How {
    Moved(i32, i32),
    Sized(Way, Way),
    Tiled(Way, Way),
    Turned([f64; 6]),
}

pub struct Fetch {
    view: View,
    how: How,
    /// Mode of `SetStretchBltMode`: 1 and 2 keep the darker or the lighter pixel, 3 takes one, 4
    /// averages.
    mode: u32,
    change: Change,
    pub area: Vec<Rect>,
    left: i32,
    last: Option<(i32, i32)>,
    line: Vec<u32>,
    sums: BTreeMap<i32, Vec<[f32; 3]>>,
}

fn axis(to: i32, m: i32, from: i32, n: i32) -> Option<Way> {
    if m == 0 || n == 0 {
        return None;
    }
    let one = (m != n) as i32;
    let low = |at: i32, n: i32| if n < 0 { at.saturating_add(n).saturating_add(one) } else { at };
    Some(Way {
        from: low(from, n),
        n: n.saturating_abs(),
        to: low(to, m),
        m: m.saturating_abs(),
        turned: (m < 0) != (n < 0),
        plain: false,
        first: false,
        again: false,
    })
}

impl Fetch {
    pub fn new(view: View, to: [i32; 4], from: [i32; 4], mode: u32, change: Change, within: &Rect) -> Option<Fetch> {
        let (mut x, mut y) = (axis(to[0], to[2], from[0], from[2])?, axis(to[1], to[3], from[1], from[3])?);
        let plain = [x, y].iter().all(|w| !w.turned && w.n.abs_diff(w.m) < 2);
        (x.plain, y.plain) = (plain, plain);
        let mut r = area::both(&[x.to, y.to, x.to.saturating_add(x.m), y.to.saturating_add(y.m)], within)?;
        let how = if to[2] == from[2] && to[3] == from[3] {
            let (dx, dy) = (x.from.wrapping_sub(x.to), y.from.wrapping_sub(y.to));
            r = area::both(&r, &area::moved(&view.all(), dx.wrapping_neg(), dy.wrapping_neg()))?;
            How::Moved(dx, dy)
        } else {
            let there = |way: &Way, a: i32, b: i32, n: i32| {
                let ok = |i: &i32| (0..n).contains(&way.at(*i));
                Some((a..b).find(ok)?..(a..b).rev().find(ok)? + 1)
            };
            let (h, v) = (there(&x, r[0], r[2], view.size[0])?, there(&y, r[1], r[3], view.size[1])?);
            r = [h.start, v.start, h.end, v.end];
            How::Sized(x, y)
        };
        Some(Fetch {
            view,
            how,
            mode,
            change,
            area: vec![r],
            left: r[0],
            last: None,
            line: vec![],
            sums: BTreeMap::new(),
        })
    }

    pub fn part(mut self) -> Fetch {
        if let How::Sized(h, v) = &mut self.how {
            (h.plain, v.plain, v.first) = (false, false, true)
        }
        self
    }

    pub fn tiled(
        view: View,
        to: [i32; 4],
        from: [i32; 4],
        tiled: [bool; 2],
        change: Change,
        within: &Rect,
    ) -> Option<Fetch> {
        let r = area::both(&[to[0], to[1], to[0].saturating_add(to[2]), to[1].saturating_add(to[3])], within)?;
        let way =
            |k: usize| Some(Way { again: tiled[k], first: k == 1, ..axis(to[k], to[k + 2], from[k], from[k + 2])? });
        let how = How::Tiled(way(0)?, way(1)?);
        Some(Fetch {
            view,
            how,
            mode: 3,
            change,
            area: vec![r],
            left: r[0],
            last: None,
            line: vec![],
            sums: BTreeMap::new(),
        })
    }

    pub fn turned(view: View, corners: [[i32; 2]; 3], from: [i32; 4], change: Change, within: &Rect) -> Option<Fetch> {
        let c = corners.map(|p| p.map(|v| v as f64 / 16.));
        let (u, v) = ([c[1][0] - c[0][0], c[1][1] - c[0][1]], [c[2][0] - c[0][0], c[2][1] - c[0][1]]);
        let size = u[0] * v[1] - u[1] * v[0];
        if size == 0. {
            return None;
        }
        let (n, k) = (from[2] as f64 / size, from[3] as f64 / size);
        let m = [v[1] * n, -v[0] * n, -u[1] * k, u[0] * k];
        let org = [c[0][0] * m[0] + c[0][1] * m[1], c[0][0] * m[2] + c[0][1] * m[3]];
        let how = How::Turned([m[0], m[1], from[0] as f64 - org[0], m[2], m[3], from[1] as f64 - org[1]]);
        let last = [corners[1][0] + corners[2][0] - corners[0][0], corners[1][1] + corners[2][1] - corners[0][1]];
        let area = area::inside(&[vec![corners[0], corners[1], last, corners[2]]], false, within)?;
        Some(Fetch { view, how, mode: 3, change, area, left: 0, last: None, line: vec![], sums: BTreeMap::new() })
    }

    pub fn row(&mut self, m: &mut Machine, x: i32, y: i32, out: &mut [u32]) -> Result<(), Out> {
        match self.how {
            How::Moved(dx, dy) => {
                self.view.row(m, x + dx, y + dy, out)?;
                self.change.row(out)
            }
            How::Turned(t) => {
                for (i, v) in out.iter_mut().enumerate() {
                    let (px, py) = ((x + i as i32) as f64 + 0.5, y as f64 + 0.5);
                    let at = [t[0] * px + t[1] * py + t[2], t[3] * px + t[4] * py + t[5]].map(|v| v.floor() as i32);
                    self.view.row(m, at[0], at[1], std::slice::from_mut(v))?
                }
                self.change.row(out)
            }
            How::Tiled(h, v) => {
                let from = v.at(y);
                if self.last != Some((from, from)) {
                    self.line.resize(h.n as usize, 0);
                    self.view.row(m, h.from, from, &mut self.line)?;
                    self.change.row(&mut self.line);
                    self.last = Some((from, from))
                }
                out.iter_mut().enumerate().for_each(|(i, o)| *o = self.line[(h.at(x + i as i32) - h.from) as usize])
            }
            How::Sized(h, v) => {
                if self.last.is_none_or(|l| l.0 != y) {
                    self.make(m, &h, &v, y)?
                }
                let at = (x - self.left) as usize;
                out.copy_from_slice(&self.line[at..at + out.len()])
            }
        }
        Ok(())
    }

    fn make(&mut self, m: &mut Machine, h: &Way, v: &Way, y: i32) -> Result<(), Out> {
        let (l, r) = (self.left, self.area[0][2]);
        let from = v.at(y);
        if self.mode != 4 && !v.smaller() && self.last.is_some_and(|o| o.1 == from) {
            self.last = Some((y, from));
            return Ok(());
        }
        self.last = Some((y, from));
        let ends = [h.at(l), h.at(r - 1)];
        let (a, b) = (ends[0].min(ends[1]), ends[0].max(ends[1]) + 1);
        if self.mode == 4 && (h.smaller() || v.smaller()) {
            return self.mixed(m, h, v, y);
        }
        let folds = matches!(self.mode, 1 | 2) && (h.smaller() || v.smaller());
        let groups = |i: i32| if folds { h.group(i) } else { [h.at(i); 2] };
        let (a, b) = if folds {
            (h.group(l)[0].min(h.group(r - 1)[0]).min(a), h.group(l)[1].max(h.group(r - 1)[1]).max(b - 1) + 1)
        } else {
            (a, b)
        };
        let rows = if folds { v.group(y) } else { [from; 2] };
        let mut line = vec![0; (b - a) as usize];
        self.view.row(m, a, rows[0], &mut line)?;
        let fold = |x: u32, y: u32| if self.mode == 1 { x & y } else { x | y };
        let mut more = vec![0; if rows[1] > rows[0] { line.len() } else { 0 }];
        for y in rows[0] + 1..=rows[1] {
            self.view.row(m, a, y, &mut more)?;
            line.iter_mut().zip(&more).for_each(|(x, y)| *x = fold(*x, *y))
        }
        self.line.clear();
        self.line.extend((l..r).map(|i| {
            let [f, t] = groups(i).map(|v| (v - a) as usize);
            line[f..=t].iter().copied().reduce(fold).unwrap_or(0)
        }));
        self.change.row(&mut self.line);
        Ok(())
    }

    fn mixed(&mut self, m: &mut Machine, h: &Way, v: &Way, y: i32) -> Result<(), Out> {
        let rows = [y - 1, y, y + 1].map(|i| i.clamp(v.to, v.to + v.m - 1));
        self.sums.retain(|k, _| rows.contains(k));
        for r in rows {
            if !self.sums.contains_key(&r) {
                let s = self.sum(m, h, v, r)?;
                self.sums.insert(r, s);
            }
        }
        let [up, now, down] = rows.map(|r| &self.sums[&r]);
        let byte = |v: f32| v.clamp(0., 255.) as u32;
        let to = Kind::new(32);
        let color = |i: usize| {
            let c: [u32; 3] = std::array::from_fn(|k| {
                byte(if v.smaller() { stretch::sharp(up[i][k], now[i][k], down[i][k]) } else { now[i][k] })
            });
            to.point(c[0] << 16 | c[1] << 8 | c[2])
        };
        self.line = (0..now.len()).map(color).collect();
        let kind = self.view.kind.clone();
        self.line.iter_mut().for_each(|c| *c = kind.point(*c));
        self.change.row(&mut self.line);
        Ok(())
    }

    fn sum(&mut self, m: &mut Machine, h: &Way, v: &Way, y: i32) -> Result<Vec<[f32; 3]>, Out> {
        let (l, r) = (self.left, self.area[0][2]);
        let last = h.to + h.m - 1;
        let part =
            |i: i32| if h.smaller() { h.shares(i.clamp(h.to, last)) } else { vec![(h.at(i.clamp(h.to, last)), 1.)] };
        let all: Vec<_> = (l - 1..=r).map(part).collect();
        let (a, b) = all.iter().flatten().fold((i32::MAX, i32::MIN), |(a, b), s| (a.min(s.0), b.max(s.0 + 1)));
        let mut sum = vec![[0f32; 3]; all.len()];
        let mut row = vec![0; (b - a) as usize];
        for (from, much) in if v.smaller() { v.shares(y) } else { vec![(v.at(y), 1.)] } {
            self.view.row(m, a, from, &mut row)?;
            for (s, parts) in sum.iter_mut().zip(&all) {
                for (x, part) in parts {
                    let c = self.view.kind.color(row[(x - a) as usize]);
                    [16, 8, 0].iter().zip(s.iter_mut()).for_each(|(at, s)| *s += (c >> at & 0xff) as f32 * part * much)
                }
            }
        }
        if !h.smaller() {
            return Ok(sum[1..sum.len() - 1].to_vec());
        }
        Ok(sum.windows(3).map(|w| std::array::from_fn(|k| stretch::sharp(w[0][k], w[1][k], w[2][k]))).collect())
    }
}

#[derive(Clone)]
pub enum Mix {
    Rop(u8),
    Blend(u32, bool),
    Without(u32),
}

fn part(v: u32, a: u32) -> u32 {
    let t = v * a + 128;
    (t + (t >> 8)) >> 8
}

fn over(s: u32, d: u32, much: u32, each: bool) -> u32 {
    let s = [24, 16, 8, 0].map(|at| part(s >> at & 0xff, much));
    let a = if each { s[0] } else { much };
    let at = |k: usize, at: u32| (s[k] + part(d >> at & 0xff, 255 - a)).min(255) << at;
    at(0, 24) | at(1, 16) | at(2, 8) | at(3, 0)
}

pub fn draw(m: &mut Machine, g: &mut Goal, mut f: Fetch, mix: &Mix, brush: &Brush) -> Result<(), Out> {
    let (from, kind) = (f.view.kind.clone(), g.view.kind.clone());
    for r in f.area.clone() {
        match mix {
            Mix::Rop(code) => g.mix(m, &r, *code, brush, Some(&mut |m, x, y, row| f.row(m, x, y, row)))?,
            Mix::Without(c) => {
                let hole = from.point(*c) & from.no_alpha();
                let mut change = std::mem::replace(&mut f.change, Change::Same);
                let mut line = vec![];
                g.each(m, &r, true, &mut |m, x, y, row| {
                    line.resize(row.len(), 0);
                    f.row(m, x, y, &mut line)?;
                    let holes: Vec<bool> = line.iter().map(|v| v & from.no_alpha() == hole).collect();
                    change.row(&mut line);
                    (0..row.len()).filter(|i| !holes[*i]).for_each(|i| row[i] = line[i]);
                    Ok(())
                })?;
                f.change = change
            }
            Mix::Blend(much, each) => {
                f.change = Change::Same;
                let whole = |k: &Kind, v: u32| {
                    if k.bits == 32 && k.masks == raster::RGB {
                        v
                    } else {
                        k.color(v) | 0xff00_0000
                    }
                };
                let plain = kind.bits == 32 && kind.masks == raster::RGB;
                let mut line = vec![];
                g.each(m, &r, true, &mut |m, x, y, row| {
                    line.resize(row.len(), 0);
                    f.row(m, x, y, &mut line)?;
                    for (d, s) in row.iter_mut().zip(&line) {
                        let c = over(whole(&from, *s), whole(&kind, *d), *much, *each);
                        *d = if plain { c } else { kind.point(c & 0xff_ffff) }
                    }
                    Ok(())
                })?
            }
        }
    }
    Ok(())
}

fn n(a: &A, i: usize) -> i32 {
    a[i] as u32 as i32
}

fn four(a: &A, i: usize) -> [i32; 4] {
    [n(a, i), n(a, i + 1), n(a, i + 2), n(a, i + 3)]
}

pub fn sized(map: &scale::Map, r: [i32; 4], org: [i32; 2]) -> [i32; 4] {
    let (a, b) = (map.point([r[0], r[1]]), map.point([r[0].saturating_add(r[2]), r[1].saturating_add(r[3])]));
    [a[0].saturating_add(org[0]), a[1].saturating_add(org[1]), b[0] - a[0], b[1] - a[1]]
}

pub fn touch(p: &mut Page, corners: &[[i32; 2]]) {
    if let Some(r) = strokes::around(corners.iter().copied()) {
        p.g.touch(&r)
    }
}

fn around(r: [i32; 4]) -> Rect {
    let end = [r[0].saturating_add(r[2]), r[1].saturating_add(r[3])];
    [
        r[0].min(end[0]).saturating_sub(1),
        r[1].min(end[1]).saturating_sub(1),
        r[0].max(end[0]).saturating_add(1),
        r[1].max(end[1]).saturating_add(1),
    ]
}

#[allow(clippy::too_many_arguments)]
fn copy(
    w: &mut Windows,
    m: &mut Machine,
    dc: u64,
    to: [i32; 4],
    from_dc: u64,
    from: [i32; 4],
    mix: Mix,
    back: u32,
) -> R {
    let s = w.need_dc(m, from_dc)?;
    w.need_dc(m, dc)?;
    let look = Look::read(m, &s)?;
    let map = scale::Map::new(&look, &s.world);
    if !map.upright() {
        return Err(Out::Raw(0));
    }
    let (_, org, _) = w.place_of(&s);
    let at = sized(&map, from, org);
    let (mut view, org) = w.points_from(m, &s, &around(at))?;
    let mut at = if s.memory || s.hwnd != 0 { at } else { [at[0] + org[0], at[1] + org[1], at[2], at[3]] };
    if matches!(view.points, Points::Memory(..))
        && (dc == from_dc || w.dc(dc).is_some_and(|d| d.memory && d.bitmap == s.bitmap))
    {
        let (v, by) = view.copied(m, &around(at))?;
        view = v;
        at = [at[0] - by[0], at[1] - by[1], at[2], at[3]]
    }
    let back = if back == u32::MAX { look.n(attr::BACK) } else { back };
    let back = w.color(&s, back);
    w.drawing(m, dc, |w, m, p| {
        copy_in(w, m, p, to, view, at, mix, back)?;
        Ok(1)
    })
}

#[allow(clippy::too_many_arguments)]
fn copy_in(
    w: &mut Windows,
    m: &mut Machine,
    p: &mut Page,
    to: [i32; 4],
    view: View,
    from: [i32; 4],
    mix: Mix,
    back: u32,
) -> Result<(), Out> {
    let within = areas::whole(&p.g.seen);
    touch(p, &p.map.corners([to[0], to[1], to[0].saturating_add(to[2]), to[1].saturating_add(to[3])]));
    let change = Change::new(&view.kind, &p.g.view.kind, two(w, &p.d, &p.a), back);
    let brush = if matches!(mix, Mix::Rop(c) if rop::needs_pattern(c)) { w.brush(p) } else { Brush::None };
    let f = if p.map.upright() {
        Fetch::new(view, sized(&p.map, to, p.g.org), from, p.a.n(attr::STRETCH), change, &within)
    } else {
        let c = [[to[0], to[1]], [to[0].saturating_add(to[2]), to[1]], [to[0], to[1].saturating_add(to[3])]];
        let org = p.g.org.map(|v| v << 4);
        Fetch::turned(view, c.map(|c| p.map.fine(c)).map(|c| [c[0] + org[0], c[1] + org[1]]), from, change, &within)
    };
    match f {
        Some(f) => draw(m, &mut p.g, f, &mix, &brush),
        None => Ok(()),
    }
}

pub fn two_colors(w: &Windows, p: &Page) -> [u32; 2] {
    two(w, &p.d, &p.a)
}

pub fn copied(w: &mut Windows, m: &mut Machine, dc: u64, to: [i32; 4], from_dc: u64, at: [i32; 2]) -> R {
    copy(w, m, dc, to, from_dc, [at[0], at[1], to[2], to[3]], Mix::Rop(0xcc), 0xff_ffff)
}

#[allow(clippy::too_many_arguments)]
fn copy_points(
    w: &mut Windows,
    m: &mut Machine,
    dc: u64,
    to: [i32; 4],
    view: View,
    from: [i32; 4],
    code: u8,
) -> Result<u64, Out> {
    match w.drawing(m, dc, |w, m, p| copy_in(w, m, p, to, view, from, Mix::Rop(code), 0xff_ffff).map(|_| 1)) {
        Err(Out::Raw(v)) => Ok(v),
        Err(o) => Err(o),
        Ok(v) => Ok(v as u64),
    }
}

impl Windows {
    pub fn filled_box(&mut self, m: &mut Machine, dc: u64, r: Rect, color: u32, view: Option<[i32; 2]>) -> R {
        self.drawing(m, dc, |w, m, p| {
            if let Some(v) = view {
                p.move_origin(v)
            }
            let brush = Brush::Solid(p.g.view.kind.point(w.color(&p.d, color)));
            for r in boxed(p, [r[0], r[1], r[2].saturating_sub(r[0]), r[3].saturating_sub(r[1])]) {
                p.g.fill(m, &[r], rop::PATTERN, &brush)?
            }
            Ok(1)
        })
    }

    fn pat(&mut self, m: &mut Machine, dc: u64, r: [i32; 4], code: u8, brush: Option<u32>) -> R {
        if rop::needs_source(code) {
            return Err(Out::Raw(0));
        }
        self.drawing(m, dc, |w, m, p| {
            let brush = match brush {
                Some(h) => w.brush_in(p, &w.brush_of(&p.a, h)),
                None => w.brush(p),
            };
            for r in boxed(p, r) {
                p.g.fill(m, &[r], code, &brush)?
            }
            Ok(1)
        })
    }
}

fn boxed(p: &Page, r: [i32; 4]) -> Vec<Rect> {
    if p.map.upright() {
        let r = sized(&p.map, r, [0, 0]);
        return areas::ordered([r[0], r[1], r[0].saturating_add(r[2]), r[1].saturating_add(r[3])])
            .into_iter()
            .collect();
    }
    let c = p.map.corners([r[0], r[1], r[0].saturating_add(r[2]), r[1].saturating_add(r[3])]);
    area::inside(&[c], false, &p.g.bounds()).unwrap_or_default()
}

pub const CALLS: &[(&str, Call)] = &[
    ("GdiPatBlt", |w, m, a| {
        w.need_dc(m, a[0])?;
        w.draws(m, "GdiPatBlt", a)?;
        w.pat(m, a[0], four(a, 1), (a[5] >> 16) as u8, None)
    }),
    ("GdiPolyPatBlt", |w, m, a| {
        w.need_dc(m, a[0])?;
        w.draws(m, "GdiPolyPatBlt", a)?;
        for i in 0..a[3].min(10_000) {
            let b = m.cpu.read_vec(a[2] + i * 24, 24)?;
            let r = [0, 4, 8, 12].map(|k| gdi::get32(&b, k) as i32);
            w.pat(m, a[0], r, (a[1] >> 16) as u8, Some(gdi::get32(&b, 16)).filter(|h| *h != 0)).or_else(fine)?;
        }
        Err(Out::Raw(1))
    }),
    ("GdiBitBlt", |w, m, a| {
        w.need_dc(m, a[0])?;
        w.draws(m, "GdiBitBlt", a)?;
        let (code, to) = ((a[8] >> 16) as u8, four(a, 1));
        if !rop::needs_source(code) {
            return w.pat(m, a[0], to, code, None);
        }
        if a[5] == 0 {
            return Err(Out::Raw(0));
        }
        copy(w, m, a[0], to, a[5], [n(a, 6), n(a, 7), to[2], to[3]], Mix::Rop(code), a[9] as u32)
    }),
    ("GdiStretchBlt", |w, m, a| {
        w.need_dc(m, a[0])?;
        w.draws(m, "GdiStretchBlt", a)?;
        let code = (a[10] >> 16) as u8;
        if !rop::needs_source(code) {
            return w.pat(m, a[0], four(a, 1), code, None);
        }
        copy(w, m, a[0], four(a, 1), a[5], four(a, 6), Mix::Rop(code), a[11] as u32)
    }),
    ("GdiAlphaBlend", |w, m, a| {
        w.need_dc(m, a[0])?;
        w.draws(m, "GdiAlphaBlend", a)?;
        let (to, from, f) = (four(a, 1), four(a, 6), (a[10] as u32).to_le_bytes());
        let s = w.need_dc(m, a[5])?;
        let deep = w.kind_of_dc(&s).bits == 32;
        let whole = w.dc_area(&s);
        let out = |k: usize| from[k] < 0 || from[k + 2] < 0 || from[k].saturating_add(from[k + 2]) > whole[2 + k];
        if f[1] & 1 != 0 {
            w.partial(m, "the first flag of AlphaBlend, which ignores the alpha of the pixels, has no effect")
        }
        if f[0] != 0 || f[3] > 1 || f[3] == 1 && !deep || to[2] < 0 || to[3] < 0 || s.memory && (out(0) || out(1)) {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        copy(w, m, a[0], to, a[5], from, Mix::Blend(f[2] as u32, f[3] == 1), a[11] as u32)
    }),
    ("GdiTransparentBlt", |w, m, a| {
        w.need_dc(m, a[0])?;
        w.draws(m, "GdiTransparentBlt", a)?;
        let s = w.need_dc(m, a[5])?;
        let (to, from) = (four(a, 1), four(a, 6));
        if [to[2], to[3], from[2], from[3]].iter().any(|v| *v < 0) {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        let hole = w.color(&s, a[10] as u32);
        copy(w, m, a[0], to, a[5], from, Mix::Without(hole), u32::MAX)
    }),
    ("GdiMaskBlt", masked),
    ("GdiPlgBlt", |w, m, a| {
        w.need_dc(m, a[0])?;
        let s = w.need_dc(m, a[2])?;
        let b = m.cpu.read_vec(a[1], 24)?;
        let c = [0, 8, 16].map(|i| [gdi::get32(&b, i) as i32, gdi::get32(&b, i + 4) as i32]);
        let map = w.map(m, a[2])?;
        let (_, org, _) = w.place_of(&s);
        let at = sized(&map, four(a, 3), org);
        let (view, org) = w.points_from(m, &s, &around(at))?;
        let at = if s.memory || s.hwnd != 0 { at } else { [at[0] + org[0], at[1] + org[1], at[2], at[3]] };
        let (view, by) = view.copied(m, &around(at))?;
        let at = [at[0] - by[0], at[1] - by[1], at[2], at[3]];
        let mask = match mask(w, a[7], [n(a, 8), n(a, 9)], [at[2], at[3]]) {
            Some(v) => v.map(|v| v.copied(m, &v.all())).transpose()?.map(|v| v.0),
            None => return station::fail(w, m, station::INVALID_PARAMETER),
        };
        let look = Look::read(m, &s)?;
        let back = w.color(&s, look.n(attr::BACK));
        w.drawing(m, a[0], |w, m, p| {
            let within = areas::whole(&p.g.seen);
            touch(
                p,
                &[c[0], c[1], c[2], [c[1][0] + c[2][0] - c[0][0], c[1][1] + c[2][1] - c[0][1]]].map(|c| p.map.fine(c)),
            );
            let corners = c.map(|c| p.map.fine(c)).map(|c| [c[0] + (p.g.org[0] << 4), c[1] + (p.g.org[1] << 4)]);
            let change = Change::new(&view.kind, &p.g.view.kind, two(w, &p.d, &p.a), back);
            let Some(mut f) = Fetch::turned(view, corners, at, change, &within) else { return Ok(0) };
            let Some(v) = mask else { return draw(m, &mut p.g, f, &Mix::Rop(rop::COPY), &Brush::None).map(|_| 1) };
            let Some(mut k) = Fetch::turned(v, corners, [n(a, 8), n(a, 9), at[2], at[3]], Change::Same, &within) else {
                return Ok(0);
            };
            for r in f.area.clone() {
                let (mut line, mut on) = (vec![], vec![]);
                p.g.each(m, &r, true, &mut |m, x, y, row| {
                    line.resize(row.len(), 0);
                    on.resize(row.len(), 0);
                    f.row(m, x, y, &mut line)?;
                    k.row(m, x, y, &mut on)?;
                    (0..row.len()).filter(|i| on[*i] != 0).for_each(|i| row[i] = line[i]);
                    Ok(())
                })?
            }
            Ok(1)
        })
    }),
    ("GdiGradientFill", gradient),
    ("GdiSetDIBitsToDeviceInternal", |w, m, a| {
        let d = w.need_dc(m, a[0])?;
        w.draws(m, "GdiSetDIBitsToDeviceInternal", a)?;
        let Some(i) = Info::read(m, a[10], a[11] as u32, &w.colors_of(d.palette))? else { return Err(Out::Raw(0)) };
        let (cx, cy, start) = (n(a, 3), n(a, 4), n(a, 7).max(0));
        if a[9] == 0 || cx <= 0 || cy <= 0 {
            return Err(Out::Raw(0));
        }
        let rows = n(a, 8).max(0).min(i.size[1].saturating_sub(start));
        if rows <= 0 {
            return Err(Out::Raw(0));
        }
        let view = i.view(m, a[9], rows, a[12] as u32)?;
        // positions count from the lower left corner, unless the first row is the top one
        let top = if i.down { n(a, 6) } else { i.size[1].saturating_sub(n(a, 6)).saturating_sub(cy) };
        let first = if i.down { start } else { i.size[1] - start - rows };
        let (map, mut to) = (w.map(m, a[0])?, [n(a, 1), n(a, 2)]);
        to = map.point(to);
        w.drawing(m, a[0], |w, m, p| {
            p.map = scale::Map::of(&scale::NONE);
            copy_in(
                w,
                m,
                p,
                [to[0], to[1], cx, cy],
                view,
                [n(a, 5), top.saturating_sub(first), cx, cy],
                Mix::Rop(rop::COPY),
                0xff_ffff,
            )
            .map(|_| 1)
        })
        .or_else(fine)?;
        Err(Out::Raw(rows as u64))
    }),
    ("GdiStretchDIBitsInternal", |w, m, a| {
        let d = w.need_dc(m, a[0])?;
        w.draws(m, "GdiStretchDIBitsInternal", a)?;
        let (to, mut from, code) = (four(a, 1), four(a, 5), (a[12] >> 16) as u8);
        if !rop::needs_source(code) {
            return w.pat(m, a[0], to, code, None);
        }
        if a[9] == 0 || a[10] == 0 {
            return Err(Out::Raw(0));
        }
        let Some(i) = Info::read(m, a[10], a[11] as u32, &w.colors_of(d.palette))? else { return Err(Out::Raw(0)) };
        let view = i.view(m, a[9], i.size[1], a[14] as u32)?;
        if !i.down {
            from[1] = i.size[1].saturating_sub(from[1]).saturating_sub(from[3])
        }
        copy_points(w, m, a[0], to, view, from, code)?;
        Err(Out::Raw((if i.down { -i.size[1] } else { i.size[1] }) as u32 as u64))
    }),
];

pub fn fine(o: Out) -> R {
    match o {
        Out::Raw(_) => Ok(0),
        o => Err(o),
    }
}

fn mask(w: &Windows, h: u64, at: [i32; 2], size: [i32; 2]) -> Option<Option<View>> {
    if h == 0 {
        return Some(None);
    }
    let b = w.draw.bitmap(h as u32).filter(|b| b.kind.bits == 1)?;
    let fits = (0..2).all(|k| at[k] >= 0 && at[k].saturating_add(size[k].saturating_abs()) <= b.size[k]);
    fits.then(|| Some(b.view()))
}

/// Draws with two raster operations, the lower one where the mask is 1.
fn masked(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    w.need_dc(m, a[0])?;
    w.draws(m, "GdiMaskBlt", a)?;
    let (to, at) = (four(a, 1), [n(a, 9), n(a, 10)]);
    let (on, off) = ((a[11] >> 16) as u8, (a[11] >> 24) as u8);
    let Some(mask) = mask(w, a[8], at, [to[2], to[3]]) else { return Err(Out::Raw(0)) };
    let from = [n(a, 6), n(a, 7), to[2], to[3]];
    let Some(mask) = mask else {
        return if rop::needs_source(on) {
            copy(w, m, a[0], to, a[5], from, Mix::Rop(on), a[12] as u32)
        } else {
            w.pat(m, a[0], to, on, None)
        };
    };
    let mask = mask.copied(m, &mask.all())?.0;
    let source = if rop::needs_source(on) || rop::needs_source(off) {
        let s = w.need_dc(m, a[5])?;
        let (map, look) = (w.map(m, a[5])?, Look::read(m, &s)?);
        let (_, org, _) = w.place_of(&s);
        let at = sized(&map, from, org);
        let (v, org) = w.points_from(m, &s, &around(at))?;
        let at = if s.memory || s.hwnd != 0 { at } else { [at[0] + org[0], at[1] + org[1], at[2], at[3]] };
        let (v, by) = v.copied(m, &around(at))?;
        Some((v, [at[0] - by[0], at[1] - by[1], at[2], at[3]], w.color(&s, look.n(attr::BACK))))
    } else {
        None
    };
    w.drawing(m, a[0], |w, m, p| {
        let within = areas::whole(&p.g.seen);
        let there = sized(&p.map, to, p.g.org);
        let brush = w.brush(p);
        touch(p, &p.map.corners([to[0], to[1], to[0].saturating_add(to[2]), to[1].saturating_add(to[3])]));
        let Some(mut k) = Fetch::new(mask, there, [at[0], at[1], to[2], to[3]], 3, Change::Same, &within) else {
            return Ok(1);
        };
        let mut area = k.area.clone();
        let mut s = None;
        if let Some((v, at, back)) = source {
            let change = Change::new(&v.kind, &p.g.view.kind, two(w, &p.d, &p.a), back);
            s = Fetch::new(v, there, at, p.a.n(attr::STRETCH), change, &within);
            let Some(s) = &s else { return Ok(1) };
            area = area::combine(&area, &s.area, 1).unwrap_or_default()
        }
        let all = p.g.view.kind.all();
        let (mut line, mut bits, mut pat) = (vec![], vec![], vec![]);
        for r in area {
            p.g.each(m, &r, true, &mut |m, x, y, row| {
                for v in [&mut line, &mut bits, &mut pat] {
                    v.clear();
                    v.resize(row.len(), 0)
                }
                if let Some(s) = &mut s {
                    s.row(m, x, y, &mut line)?
                }
                k.row(m, x, y, &mut bits)?;
                brush.row(x, y, &mut pat, None);
                for i in 0..row.len() {
                    row[i] = rop::one(if bits[i] != 0 { on } else { off }, pat[i], line[i], row[i]) & all
                }
                Ok(())
            })?
        }
        Ok(1)
    })
}

fn gradient(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    w.need_dc(m, a[0])?;
    w.draws(m, "GdiGradientFill", a)?;
    let (points, meshes, mode) = (a[2] as u32 as usize, a[4] as u32 as usize, a[5] as u32);
    if points > 1 << 20 || meshes > 1 << 20 || mode > 2 {
        return station::fail(w, m, station::INVALID_PARAMETER);
    }
    let each = if mode == 2 { 3 } else { 2 };
    let v: Vec<([i32; 2], [u16; 3])> = m
        .cpu
        .read_vec(a[1], points * 16)?
        .chunks_exact(16)
        .map(|b| ([0, 4].map(|i| gdi::get32(b, i) as i32), [8, 10, 12].map(|i| u16::from_le_bytes([b[i], b[i + 1]]))))
        .collect();
    let k: Vec<usize> =
        m.cpu.read_vec(a[3], meshes * each * 4)?.chunks_exact(4).map(|c| gdi::get32(c, 0) as usize).collect();
    if k.iter().any(|i| *i >= points) {
        return Err(Out::Raw(0));
    }
    w.drawing(m, a[0], |_, m, p| {
        let kind = p.g.view.kind.clone();
        let color = |c: [i64; 3]| kind.point(c.iter().fold(0, |a, v| a << 8 | (v >> 8).clamp(0, 255) as u32));
        for t in k.chunks_exact(each) {
            let c: Vec<[i64; 3]> = t.iter().map(|i| v[*i].1.map(|v| v as i64)).collect();
            let at: Vec<[i32; 2]> = t
                .iter()
                .map(|i| p.map.point(v[*i].0))
                .map(|q| [q[0].saturating_add(p.g.org[0]), q[1].saturating_add(p.g.org[1])])
                .collect();
            touch(p, &t.iter().map(|i| p.map.fine(v[*i].0)).collect::<Vec<_>>());
            if mode < 2 {
                let Some(r) = areas::ordered([at[0][0], at[0][1], at[1][0], at[1][1]]) else { continue };
                let along = mode as usize;
                let (a, b) = if at[0][along] <= at[1][along] { (c[0], c[1]) } else { (c[1], c[0]) };
                let long = (r[along + 2] as i64 - r[along] as i64).max(1);
                let at = |i: i64| color(std::array::from_fn(|q| a[q] + (b[q] - a[q]) * i / long));
                p.g.each(m, &r, false, &mut |_, x, y, row| {
                    if mode == 1 {
                        row.fill(at(y as i64 - r[1] as i64));
                    } else {
                        row.iter_mut().enumerate().for_each(|(i, v)| *v = at(x as i64 + i as i64 - r[0] as i64))
                    }
                    Ok(())
                })?;
                continue;
            }
            let q: Vec<[i64; 2]> = at.iter().map(|v| v.map(|v| v as i64)).collect();
            let side =
                |a: [i64; 2], b: [i64; 2], x: i64, y: i64| (b[0] - a[0]) * (y - a[1]) - (b[1] - a[1]) * (x - a[0]);
            let all = side(q[0], q[1], q[2][0], q[2][1]);
            if all == 0 {
                continue;
            }
            let corners = at.iter().map(|v| v.map(|v| v.saturating_mul(16))).collect();
            for r in area::inside(&[corners], false, &areas::whole(&p.g.seen)).unwrap_or_default() {
                p.g.each(m, &r, false, &mut |_, x, y, row| {
                    for (i, v) in row.iter_mut().enumerate() {
                        let (x, y) = (x as i64 + i as i64, y as i64);
                        let part = [side(q[1], q[2], x, y), side(q[2], q[0], x, y), side(q[0], q[1], x, y)];
                        *v = color(std::array::from_fn(|k| (0..3).map(|j| c[j][k] * part[j]).sum::<i64>() / all))
                    }
                    Ok(())
                })?
            }
        }
        Ok(1)
    })
}
