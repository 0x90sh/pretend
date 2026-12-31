//! TrueType font files: character map, metrics, outlines, and antialiased rendering.

use super::hint;
use std::sync::Arc;

pub struct Face {
    pub data: Arc<[u8]>,
    tables: Vec<([u8; 4], usize, usize)>,
    pub em: i32,
    pub glyphs: u32,
    long: bool,
    wide: u32,
    map: usize,
    long_map: usize,
    pub signs: bool,
    pub family: String,
    pub style: String,
    pub weight: i32,
    pub italic: bool,
    pub(super) hints: Option<hint::Program>,
}

#[derive(Clone, Copy, Debug, PartialEq, Default)]
pub struct Point {
    pub x: f32,
    pub y: f32,
    pub on: bool,
}

pub type Outline = Vec<Vec<Point>>;

pub fn u16_at(b: &[u8], i: usize) -> u32 {
    b.get(i..i + 2).map_or(0, |b| u16::from_be_bytes([b[0], b[1]]) as u32)
}

pub fn i16_at(b: &[u8], i: usize) -> i32 {
    u16_at(b, i) as u16 as i16 as i32
}

fn u32_at(b: &[u8], i: usize) -> u32 {
    u16_at(b, i) << 16 | u16_at(b, i + 2)
}

impl Face {
    pub fn count(b: &[u8]) -> usize {
        if b.starts_with(b"ttcf") {
            u32_at(b, 8).min(64) as usize
        } else {
            1
        }
    }

    pub fn read(data: Arc<[u8]>, index: usize) -> Option<Face> {
        let b = &data[..];
        let start = if b.starts_with(b"ttcf") { u32_at(b, 12 + index * 4) as usize } else { 0 };
        if ![0x1_0000, 0x4f54_544f, 0x7472_7565].contains(&u32_at(b, start)) {
            return None;
        }
        let mut tables = vec![];
        for i in 0..u16_at(b, start + 4) as usize {
            let at = start + 12 + i * 16;
            let (from, len) = (u32_at(b, at + 8) as usize, u32_at(b, at + 12) as usize);
            tables.push((b.get(at..at + 4)?.try_into().ok()?, from.min(b.len()), len.min(b.len().saturating_sub(from))))
        }
        let place =
            |n: &[u8; 4]| tables.iter().find(|t: &&([u8; 4], usize, usize)| &t.0 == n).map_or((0, 0), |t| (t.1, t.2));
        let table = |n: &[u8; 4]| &b[place(n).0..place(n).0 + place(n).1];
        let (head, os2, map) = (table(b"head"), table(b"OS/2"), table(b"cmap"));
        let glyphs = u16_at(table(b"maxp"), 4);
        let (weight, italic) = if os2.len() > 64 {
            (u16_at(os2, 4) as i32, u16_at(os2, 62) & 1 != 0)
        } else {
            (400, u16_at(head, 44) & 2 != 0)
        };
        let (mut short, mut signs, mut long_map) = (0, false, 0);
        let at = place(b"cmap").0;
        for i in 0..u16_at(map, 2) as usize {
            let (who, how, from) = (u16_at(map, 4 + i * 8), u16_at(map, 6 + i * 8), u32_at(map, 8 + i * 8) as usize);
            match (who, how, u16_at(map, from)) {
                (3, 1, 4) | (0, _, 4) if short == 0 || who == 3 => (short, signs) = (at + from, false),
                (3, 0, 4) if short == 0 => (short, signs) = (at + from, true),
                (_, _, 12) => long_map = at + from,
                _ => {}
            }
        }
        let (em, long, wide) = (u16_at(head, 18) as i32, i16_at(head, 50) != 0, u16_at(table(b"hhea"), 34).min(glyphs));
        if em < 16 || glyphs == 0 || wide == 0 {
            return None;
        }
        let mut f = Face {
            data: data.clone(),
            tables,
            em,
            glyphs,
            long,
            wide,
            map: short,
            long_map,
            signs,
            family: String::new(),
            style: String::new(),
            weight,
            italic,
            hints: None,
        };
        (f.family, f.style) = (f.name(1), f.name(2));
        f.hints = hint::Program::new(&f);
        Some(f)
    }

    pub fn table(&self, name: &[u8; 4]) -> &[u8] {
        self.tables.iter().find(|t| &t.0 == name).map_or(&[], |t| self.data.get(t.1..t.1 + t.2).unwrap_or(&[]))
    }

    pub fn name(&self, id: u32) -> String {
        let t = self.table(b"name");
        let texts = u16_at(t, 4) as usize;
        for i in 0..u16_at(t, 2) as usize {
            let r = 6 + i * 12;
            if [0, 4, 6].map(|k| u16_at(t, r + k)) == [3, 0x409, id] {
                let from = texts + u16_at(t, r + 10) as usize;
                let b = t.get(from..from + u16_at(t, r + 8) as usize).unwrap_or(&[]);
                return char::decode_utf16(b.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])))
                    .map(|c| c.unwrap_or('?'))
                    .collect();
            }
        }
        String::new()
    }

    pub fn glyph(&self, c: u32) -> u32 {
        if self.signs && c < 0x100 {
            let g = self.short(0xf000 + c);
            return if g != 0 { g } else { self.short(c) };
        }
        if c < 0x1_0000 {
            return self.short(c);
        }
        let t = self.data.get(self.long_map..).unwrap_or(&[]);
        let (mut lo, mut hi) = (0, u32_at(t, 12) as usize);
        while self.long_map != 0 && lo < hi {
            let k = lo.midpoint(hi);
            let [a, b, g] = [16, 20, 24].map(|i| u32_at(t, i + k * 12));
            match c {
                c if c < a => hi = k,
                c if c > b => lo = k + 1,
                c => return g.saturating_add(c - a),
            }
        }
        0
    }

    fn short(&self, c: u32) -> u32 {
        if self.map == 0 {
            return 0;
        }
        let t = &self.data[self.map..];
        let n = u16_at(t, 6) as usize;
        let (mut lo, mut hi) = (0, n / 2);
        while lo < hi {
            let k = lo.midpoint(hi);
            if u16_at(t, 14 + k * 2) < c {
                lo = k + 1
            } else {
                hi = k
            }
        }
        let start = u16_at(t, 16 + n + lo * 2);
        if lo >= n / 2 || c < start {
            return 0;
        }
        let (add, at) = (u16_at(t, 16 + n * 2 + lo * 2), 16 + n * 3 + lo * 2);
        let from = u16_at(t, at) as usize;
        if from == 0 {
            return (c + add) & 0xffff;
        }
        match u16_at(t, at + from + (c - start) as usize * 2) {
            0 => 0,
            g => (g + add) & 0xffff,
        }
    }

    pub fn ranges(&self) -> Vec<[u32; 2]> {
        let t = self.data.get(self.map..).filter(|_| self.map != 0).unwrap_or(&[]);
        let n = u16_at(t, 6) as usize;
        let mut out: Vec<[u32; 2]> = vec![];
        for c in (0..n / 2).flat_map(|k| u16_at(t, 16 + n + k * 2)..=u16_at(t, 14 + k * 2)) {
            if c == 0xffff || self.short(c) == 0 {
                continue;
            }
            match out.last_mut() {
                Some(l) if l[1] + 1 == c => l[1] = c,
                Some(l) if l[1] >= c => {}
                _ => out.push([c, c]),
            }
        }
        out
    }

    pub fn advance(&self, g: u32) -> (i32, i32) {
        let t = self.table(b"hmtx");
        let k = g.min(self.wide - 1) as usize;
        let side = if g < self.wide { k * 4 + 2 } else { self.wide as usize * 4 + (g - self.wide) as usize * 2 };
        (u16_at(t, k * 4) as i32, i16_at(t, side))
    }

    /// The width in pixels if the font states it for this size without running instructions, either
    /// in a table or because hinting does not change widths there.
    pub fn told_width(&self, g: u32, size: i32) -> Option<i32> {
        let plain = u16_at(self.table(b"head"), 16) & 0x10 == 0;
        let t = self.table(b"hdmx");
        let (n, len) = (u16_at(t, 2) as usize, u32_at(t, 4) as usize);
        let at = (0..n).map(|i| 8 + i * len).find(|r| t.get(*r) == Some(&(size.clamp(0, 255) as u8)) && size < 256);
        if let Some(w) = at.filter(|_| !plain && g < self.glyphs).and_then(|at| t.get(at + 2 + g as usize)) {
            return Some(*w as i32);
        }
        let from = self.table(b"LTSH").get(4 + g as usize).copied().unwrap_or(0);
        let (v, em) = (self.advance(g).0 as i64 * size as i64, self.em as i64);
        (plain || from != 0 && size >= from as i32).then_some(((v * 2 + em) / (2 * em)) as i32)
    }

    pub fn pairs(&self) -> Vec<(u32, u32, i32)> {
        let t = self.table(b"kern");
        if u16_at(t, 0) != 0 || u16_at(t, 8) >> 8 != 0 {
            return vec![];
        }
        (0..u16_at(t, 10) as usize)
            .map(|i| 18 + i * 6)
            .map(|r| (u16_at(t, r), u16_at(t, r + 2), i16_at(t, r + 4)))
            .collect()
    }

    pub(super) fn shape(&self, g: u32) -> &[u8] {
        let loca = self.table(b"loca");
        let at = |i: usize| if self.long { u32_at(loca, i * 4) as usize } else { u16_at(loca, i * 2) as usize * 2 };
        if g >= self.glyphs {
            return &[];
        }
        self.table(b"glyf").get(at(g as usize)..at(g as usize + 1)).unwrap_or(&[])
    }

    pub fn outline(&self, g: u32) -> Outline {
        let mut out = vec![];
        self.parts(g, [1., 0., 0., 1., 0., 0.], 0, &mut out);
        out
    }

    fn parts(&self, g: u32, m: [f32; 6], deep: u32, out: &mut Outline) {
        let b = self.shape(g);
        if b.len() < 10 || deep > 5 || out.len() > 5000 {
            return;
        }
        let move_on =
            |p: Point| Point { x: p.x * m[0] + p.y * m[2] + m[4], y: p.x * m[1] + p.y * m[3] + m[5], on: p.on };
        if i16_at(b, 0) >= 0 {
            if let Some(s) = simple(b) {
                let mut from = 0;
                for e in s.ends {
                    out.push(s.points[from..e + 1].iter().map(|p| move_on(*p)).collect());
                    from = e + 1
                }
            }
            return;
        }
        for p in components(b) {
            let [a, b, c, d] = p.matrix;
            let (mut x, mut y) = (p.x as f32, p.y as f32);
            if p.scaled_offset {
                (x, y) = (x * a.hypot(b), y * c.hypot(d))
            }
            let to = if p.by_points {
                let have: Vec<Point> = out.iter().flatten().copied().collect();
                let mut new = vec![];
                self.parts(
                    p.glyph,
                    [a * m[0] + b * m[2], a * m[1] + b * m[3], c * m[0] + d * m[2], c * m[1] + d * m[3], 0., 0.],
                    deep + 1,
                    &mut new,
                );
                let (i, k) = (p.x as u16 as usize, p.y as u16 as usize);
                match (have.get(i), new.iter().flatten().nth(k)) {
                    (Some(i), Some(k)) => [i.x - k.x, i.y - k.y],
                    _ => [0., 0.],
                }
            } else {
                [x * m[0] + y * m[2] + m[4], x * m[1] + y * m[3] + m[5]]
            };
            self.parts(
                p.glyph,
                [a * m[0] + b * m[2], a * m[1] + b * m[3], c * m[0] + d * m[2], c * m[1] + d * m[3], to[0], to[1]],
                deep + 1,
                out,
            )
        }
    }
}

pub(super) struct Simple<'a> {
    pub points: Vec<Point>,
    pub ends: Vec<usize>,
    pub code: &'a [u8],
}

pub(super) fn simple(b: &[u8]) -> Option<Simple<'_>> {
    let n = i16_at(b, 0) as usize;
    let ends: Vec<usize> = (0..n).map(|i| u16_at(b, 10 + i * 2) as usize).collect();
    if ends.windows(2).any(|w| w[1] <= w[0]) {
        return None;
    }
    let count = ends.last().map_or(0, |e| e + 1);
    let code = 12 + n * 2;
    let len = u16_at(b, code - 2) as usize;
    let mut at = code + len;
    let mut flags = Vec::with_capacity(count);
    while flags.len() < count {
        let f = *b.get(at)?;
        at += 1;
        let times = if f & 8 != 0 { *b.get(at)? as usize + 1 } else { 1 };
        at += (f & 8 != 0) as usize;
        flags.extend(std::iter::repeat_n(f, times.min(count - flags.len())))
    }
    let mut line = |short: u8, same: u8| -> Option<Vec<i32>> {
        let mut v = 0;
        flags
            .iter()
            .map(|f| {
                match (f & short != 0, f & same != 0) {
                    (true, plus) => {
                        let d = *b.get(at)? as i32;
                        v += if plus { d } else { -d };
                        at += 1
                    }
                    (_, true) => {}
                    _ => {
                        v += i16_at(b, at);
                        at += 2
                    }
                }
                Some(v)
            })
            .collect()
    };
    let (x, y) = (line(2, 16)?, line(4, 32)?);
    let points = flags
        .iter()
        .zip(x.iter().zip(&y))
        .map(|(f, (x, y))| Point { x: *x as f32, y: *y as f32, on: f & 1 != 0 })
        .collect();
    Some(Simple { points, ends, code: b.get(code..code + len)? })
}

pub(super) struct Component {
    pub glyph: u32,
    pub x: i32,
    pub y: i32,
    pub by_points: bool,
    pub round: bool,
    pub scaled_offset: bool,
    pub my_metrics: bool,
    pub matrix: [f32; 4],
}

pub(super) fn components(b: &[u8]) -> Vec<Component> {
    let mut out = vec![];
    let mut at = 10;
    while at + 4 <= b.len() && out.len() < 64 {
        let (f, glyph) = (u16_at(b, at), u16_at(b, at + 2));
        at += 4;
        let byte = |i: usize| b.get(i).map_or(0, |v| *v as i8 as i32);
        let (x, y) = if f & 1 != 0 { (i16_at(b, at), i16_at(b, at + 2)) } else { (byte(at), byte(at + 1)) };
        // point numbers are unsigned
        let (x, y) = if f & 3 == 0 { (x & 0xff, y & 0xff) } else { (x, y) };
        at += if f & 1 != 0 { 4 } else { 2 };
        let part = |i: usize| i16_at(b, at + i * 2) as f32 / 16384.;
        let (matrix, n) = match f {
            f if f & 8 != 0 => ([part(0), 0., 0., part(0)], 1),
            f if f & 0x40 != 0 => ([part(0), 0., 0., part(1)], 2),
            f if f & 0x80 != 0 => ([part(0), part(1), part(2), part(3)], 4),
            _ => ([1., 0., 0., 1.], 0),
        };
        at += n * 2;
        out.push(Component {
            glyph,
            x,
            y,
            by_points: f & 2 == 0,
            round: f & 4 != 0,
            scaled_offset: f & 0x800 != 0,
            my_metrics: f & 0x200 != 0,
            matrix,
        });
        if f & 0x20 == 0 {
            break;
        }
    }
    out
}

#[derive(Clone, Debug, Default)]
pub struct Mask {
    pub left: i32,
    pub top: i32,
    pub size: [i32; 2],
    pub cover: Vec<u8>,
}

pub const LARGEST: i32 = 4096;

pub fn lines(o: &Outline, f: &mut dyn FnMut([f32; 2], [f32; 2])) {
    for c in o.iter().filter(|c| c.len() > 1) {
        let n = c.len();
        let mid = |a: &Point, b: &Point| [(a.x + b.x) / 2., (a.y + b.y) / 2.];
        let first = c.iter().position(|p| p.on);
        let start = match first {
            Some(i) => [c[i].x, c[i].y],
            None => mid(&c[n - 1], &c[0]),
        };
        let mut at = start;
        let from = first.map_or(0, |i| i + 1);
        for k in 0..n {
            let p = &c[(from + k) % n];
            if p.on {
                f(at, [p.x, p.y]);
                at = [p.x, p.y];
                continue;
            }
            let next = &c[(from + k + 1) % n];
            let end = if k + 1 == n && first.is_none() {
                start
            } else if next.on {
                [next.x, next.y]
            } else {
                mid(p, next)
            };
            let bend = (at[0] - 2. * p.x + end[0]).abs().max((at[1] - 2. * p.y + end[1]).abs());
            let steps = ((bend * 8.).sqrt().ceil() as i32).clamp(1, 64);
            let a = at;
            for i in 1..=steps {
                let t = i as f32 / steps as f32;
                let q = [0, 1].map(|j| (1. - t) * (1. - t) * a[j] + 2. * t * (1. - t) * [p.x, p.y][j] + t * t * end[j]);
                f(at, q);
                at = q
            }
        }
        if at != start {
            f(at, start)
        }
    }
}

pub fn cover(o: &Outline) -> Mask {
    let all = || o.iter().filter(|c| c.len() > 1).flatten();
    let edge = |f: fn(f32, f32) -> f32, start: f32, v: fn(&Point) -> f32| all().map(v).fold(start, f);
    let (l, r) = (edge(f32::min, f32::MAX, |p| p.x).floor(), edge(f32::max, f32::MIN, |p| p.x).ceil());
    let (t, b) = (edge(f32::min, f32::MAX, |p| p.y).floor(), edge(f32::max, f32::MIN, |p| p.y).ceil());
    if !(l < r && t < b) || r - l > LARGEST as f32 || b - t > LARGEST as f32 || l.abs() > 1e6 || t.abs() > 1e6 {
        return Mask::default();
    }
    let (cx, cy) = ((r - l) as usize, (b - t) as usize);
    // each line changes the coverage of everything to its right
    let mut sum = vec![0f32; (cx + 2) * cy];
    lines(o, &mut |p, q| {
        let (dir, p, q) = if p[1] < q[1] { (1., p, q) } else { (-1., q, p) };
        if p[1] == q[1] {
            return;
        }
        let slope = (q[0] - p[0]) / (q[1] - p[1]);
        let (y0, y1) = ((p[1] - t).max(0.), (q[1] - t).min(cy as f32));
        for y in y0 as usize..(y1.ceil() as usize).min(cy) {
            let (a, b) = (y0.max(y as f32), y1.min(y as f32 + 1.));
            let x = |v: f32| (p[0] - l + (v + t - p[1]) * slope).clamp(0., cx as f32);
            let (xa, xb) = (x(a), x(b));
            let (d, lo, hi) = ((b - a) * dir, xa.min(xb), xa.max(xb));
            let row = &mut sum[y * (cx + 2)..(y + 1) * (cx + 2)];
            let first = lo as usize;
            if hi <= first as f32 + 1. {
                let part = first as f32 + 1. - (lo + hi) / 2.;
                row[first] += d * part;
                row[first + 1] += d * (1. - part);
                continue;
            }
            let k = d / (hi - lo);
            let mut before = 0.;
            let mut seen = 0.;
            for c in first..=(hi.ceil() as usize).min(cx + 1) {
                let end = (c as f32 + 1.).min(hi);
                let start = (c as f32).max(lo);
                let w = (end - start).max(0.);
                let here = seen + k * w * (c as f32 + 1. - (start + end) / 2.);
                seen += k * w;
                row[c] += here - before;
                before = here
            }
        }
    });
    let mut out =
        Mask { left: l as i32, top: t as i32, size: [cx as i32, cy as i32], cover: Vec::with_capacity(cx * cy) };
    for row in sum.chunks_exact(cx + 2) {
        let mut v = 0.;
        out.cover.extend(row[..cx].iter().map(|d| {
            v += d;
            (v.abs() * 255. + 0.5).min(255.) as u8
        }))
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(p: &[[f32; 3]]) -> Outline {
        vec![p.iter().map(|p| Point { x: p[0], y: p[1], on: p[2] != 0. }).collect()]
    }

    #[test]
    fn covered_parts() {
        let m = cover(&of(&[[1.5, 1., 1.], [4., 1., 1.], [4., 2.5, 1.], [1.5, 2.5, 1.]]));
        assert_eq!((m.left, m.top, m.size), (1, 1, [3, 2]));
        assert_eq!(m.cover, [128, 255, 255, 64, 128, 128]);
        let m = cover(&of(&[[0., 0., 1.], [4., 0., 1.], [0., 2., 1.]]));
        assert_eq!(m.cover, [255, 255, 191, 64, 191, 64, 0, 0]);
    }

    #[test]
    fn a_circle() {
        let k = [
            [10., 0., 1.],
            [20., 0., 0.],
            [20., 10., 1.],
            [20., 20., 0.],
            [10., 20., 1.],
            [0., 20., 0.],
            [0., 10., 1.],
            [0., 0., 0.],
        ];
        let m = cover(&of(&k));
        let all: u32 = m.cover.iter().map(|v| *v as u32).sum();
        assert!((all as f32 / 255. - 400. * 5. / 6.).abs() < 2., "{all}");
    }
}
