//! Pens and brushes, and the lines, areas and paths drawn with them.

use super::areas::{filled, ordered};
use super::canvas::{self, Page};
use super::gdi::{attr, color_brush, get32, make, Dc, Look, Thing};
use super::pictures;
use super::raster::curve::{self, End, Join, Step};
use super::raster::line::{self, Dashes, Drawn};
use super::raster::{area, Change, Kind, Rect, Surface};
use super::*;
use pretend_keep::Keep;

#[derive(Clone, Debug, Keep)]
pub struct Tile {
    pub kind: Kind,
    pub points: Arc<Surface>,
    pub by_number: Option<Arc<[u16]>>,
}

#[derive(Clone, Debug, Default, Keep)]
pub struct Brush {
    /// `BS_SOLID` 0, `BS_NULL` 1, `BS_HATCHED` 2, `BS_PATTERN` 3.
    pub style: u32,
    pub color: u32,
    pub hatch: u64,
    pub tile: Option<Arc<Tile>>,
}

#[derive(Clone, Debug, Default, Keep)]
pub struct Pen {
    pub style: u32,
    pub width: u32,
    pub brush: Brush,
    pub lens: Vec<u32>,
    pub wide: bool,
}

const GEOMETRIC: u32 = 0x1_0000;

pub const STOCK_COLORS: [u32; 6] = [0xff_ffff, 0xc0_c0c0, 0x80_8080, 0x40_4040, 0, 0];

/// The stock pens: 6 white, 7 black, 8 null, 19 the DC pen in the color `own`.
pub fn stock_pen(i: u32, own: u32) -> Pen {
    let (style, color) = match i {
        6 => (0, 0xff_ffff),
        8 => (5, 0),
        19 => (0, own),
        _ => (0, 0),
    };
    Pen { style, width: (i == 8) as u32, brush: Brush { color, ..Default::default() }, ..Default::default() }
}

impl Pen {
    pub fn told(&self) -> Vec<u8> {
        if !self.wide {
            return Bytes::new().u32(self.style).u32(self.width).u32(0).u32(self.brush.color).0;
        }
        let b = Bytes::new().u32(self.style).u32(self.width).u32(self.brush.style).u32(self.brush.color);
        let b = self.lens.iter().fold(b.u64(self.brush.hatch).u32(self.lens.len() as u32), |b, l| b.u32(*l));
        if self.lens.len() % 2 == 1 {
            b.0
        } else {
            b.u32(0).0
        }
    }
}

enum Stroke {
    None,
    Thin(canvas::Brush, Option<Vec<u32>>, canvas::Brush),
    Wide(canvas::Brush, curve::Pen),
}

fn hatched(way: u64, x: i32, y: i32) -> bool {
    match way {
        0 => y == 3,
        1 => x == 4,
        2 => x == y,
        3 => x == 7 - y,
        4 => x == 4 || y == 3,
        _ => x == y || x == 7 - y,
    }
}

impl Windows {
    pub fn brush_of(&self, a: &Look, h: u32) -> Brush {
        if let Some(Thing::Brush(b)) = self.thing(h as u64).map(|e| &e.thing) {
            return Brush::clone(b);
        }
        let solid = |color| Brush { color, ..Default::default() };
        match h {
            0x90_0022 => solid(a.n(attr::OWN_BRUSH)),
            0x90_0010..=0x90_0014 => solid(STOCK_COLORS[(h & 0xf) as usize]),
            gdi::GREY_BRUSH => {
                let mut points = Surface::new([8, 8], 1, 2);
                (0..8).for_each(|y| points.write(0, y, &[0, 1, 2, 3, 4, 5, 6, 7].map(|x| (x + y) as u32 % 2)));
                Brush {
                    style: 3,
                    tile: Some(Tile { kind: Kind::new(1), points: points.into(), by_number: None }.into()),
                    ..Default::default()
                }
            }
            _ => match (0..user::COLORS.len() as u32).find(|i| color_brush(*i) == h as u64) {
                Some(i) => solid(user::COLORS[i as usize]),
                None => Brush { style: 1, ..Default::default() },
            },
        }
    }

    fn pen_of(&self, a: &Look, h: u32) -> Pen {
        match self.thing(h as u64).map(|e| &e.thing) {
            Some(Thing::Pen(p)) => Pen::clone(p),
            _ if h >> 16 == 0xb0 => stock_pen((h & 0xffff).wrapping_sub(0x10), a.n(attr::OWN_PEN)),
            _ => stock_pen(7, 0),
        }
    }

    pub fn brush_in(&self, p: &Page, b: &Brush) -> canvas::Brush {
        let (kind, org) = (&p.g.view.kind, p.a.two(attr::ORIGIN));
        let org = [org[0].wrapping_add(p.g.org[0]), org[1].wrapping_add(p.g.org[1])];
        let point = |c: u32| kind.point(self.color(&p.d, c));
        let [text, back] = [p.a.n(attr::TEXT), p.a.n(attr::BACK)];
        match (b.style, &b.tile) {
            (0, _) => canvas::Brush::Solid(point(b.color)),
            (2, _) => {
                let on: Vec<bool> = (0..64).map(|i| hatched(b.hatch, i % 8, i / 8)).collect();
                let [c, back] = [point(b.color), point(back)];
                let holes = p.a.through().then(|| on.iter().map(|on| !on).collect());
                canvas::Brush::Tile {
                    size: [8, 8],
                    points: on.iter().map(|on| if *on { c } else { back }).collect(),
                    holes,
                    org,
                }
            }
            (3.., Some(t)) => {
                let from = match &t.by_number {
                    Some(n) => pictures::numbered(&self.colors_of(p.d.palette), n, t.kind.bits),
                    None => t.kind.clone(),
                };
                let mut change = Change::new(&from, kind, [text, back].map(|c| self.color(&p.d, c)), 0xff_ffff);
                let [cx, cy] = t.points.size;
                let mut points = vec![0; cx as usize * cy as usize];
                for (y, row) in points.chunks_exact_mut(cx as usize).enumerate() {
                    t.points.read(0, y as i32, row);
                    change.row(row)
                }
                canvas::Brush::Tile { size: [cx, cy], points: points.into(), holes: None, org }
            }
            _ => canvas::Brush::None,
        }
    }

    pub fn brush(&self, p: &Page) -> canvas::Brush {
        self.brush_in(p, &self.brush_of(&p.a, p.a.n(attr::BRUSH)))
    }

    fn stroke(&self, p: &Page) -> Stroke {
        let pen = self.pen_of(&p.a, p.a.n(attr::PEN));
        let (style, wide) = (pen.style & 0xf, p.map.long(pen.width as f32));
        if style == 5 || pen.brush.style == 1 {
            return Stroke::None;
        }
        let brush = self.brush_in(p, &pen.brush);
        let thin = if pen.wide { pen.style & GEOMETRIC == 0 } else { wide < 1.5 };
        if thin {
            let lens = match style {
                1 => vec![18, 6],
                2 => vec![3, 3],
                3 => vec![9, 6, 3, 6],
                4 => vec![9, 3, 3, 3, 3, 3],
                7 => pen.lens.iter().map(|l| l * 3).collect(),
                8 => vec![1, 1],
                _ => return Stroke::Thin(brush, None, canvas::Brush::None),
            };
            let gaps = if pen.wide || p.a.through() {
                canvas::Brush::None
            } else {
                canvas::Brush::Solid(p.g.view.kind.point(self.color(&p.d, p.a.n(attr::BACK))))
            };
            return Stroke::Thin(brush, Some(lens), gaps);
        }
        let k = pen.width.max(1) as f64;
        let m = p.map.m.map(|v| v as f64 * k);
        let shape = if wide < 1. { [16., 0., 0., 16.] } else { [m[0], m[2], m[1], m[3]] };
        let end = [End::Round, End::Square, End::Flat][(pen.style >> 8 & 0xf).min(2) as usize];
        let join = if p.square && !pen.wide { 2 } else { (pen.style >> 12 & 0xf).min(2) };
        let join = [Join::Round, Join::Bevel, Join::Miter][join as usize];
        let dashes = match style {
            _ if !pen.wide => vec![],
            1 => vec![3., 1.],
            2 => vec![1., 1.],
            3 => vec![3., 1., 1., 1.],
            4 => vec![3., 1., 1., 1., 1., 1.],
            7 => pen.lens.iter().map(|l| *l as f64 / k).collect(),
            _ => vec![],
        };
        Stroke::Wide(brush, curve::Pen { shape, end, join, miter: p.d.miter as f64, dashes })
    }

    fn inset(&self, p: &Page) -> i32 {
        let pen = self.pen_of(&p.a, p.a.n(attr::PEN));
        let wide = p.map.long(pen.width as f32).round() as i32;
        if pen.style & 0xf == 6 && wide > 1 {
            wide * 8
        } else {
            0
        }
    }

    fn strokes(&self, m: &mut Machine, p: &mut Page, path: &[Step], dash: &mut u64) -> Result<(), Out> {
        let code = p.code();
        let within = p.g.bounds();
        match self.stroke(p) {
            Stroke::None => Ok(()),
            Stroke::Thin(brush, lens, gaps) => {
                touch(p, path, 0);
                let mut dashes = lens.map(|lens| Dashes { lens, at: *dash });
                let mut out = Drawn::default();
                for (f, closed) in curve::figures(path) {
                    for w in f.windows(2) {
                        line::line(w[0], w[1], &mut dashes, &within, &mut out)
                    }
                    if closed {
                        line::line(f[f.len() - 1], f[0], &mut dashes, &within, &mut out)
                    }
                    if out.on.len() + out.off.len() > area::MOST {
                        break;
                    }
                }
                *dash = dashes.map_or(0, |d| d.at);
                p.g.fill(m, &out.off, code, &gaps)?;
                p.g.fill(m, &out.on, code, &brush)
            }
            Stroke::Wide(brush, pen) => {
                let wide = pen.shape.iter().fold(0f64, |a, v| a.max(v.abs())) / 16.;
                let times = match (&pen.join, &pen.end) {
                    (Join::Miter, _) => pen.miter,
                    (_, End::Square) => 1.5,
                    _ => 1.,
                };
                touch(p, path, (times * (wide / 2. + 1.)).ceil().min(1e6) as i32);
                let all = area::inside(&pen.over(&curve::figures(path)), true, &within).unwrap_or_default();
                p.g.fill(m, &all, code, &brush)
            }
        }
    }

    fn fills(&self, m: &mut Machine, p: &mut Page, path: &[Step]) -> Result<(), Out> {
        let r = filled(path, p.a.n(attr::FILL_MODE) == 2, &p.g.bounds());
        let (code, brush) = (p.code(), self.brush(p));
        p.g.fill(m, &r, code, &brush)
    }

    fn figure(
        &mut self,
        m: &mut Machine,
        dc: u64,
        fill: bool,
        square: bool,
        make: impl FnOnce(&Page) -> Vec<Step>,
    ) -> R {
        if self.need_dc(m, dc)?.making == 1 {
            let d = self.need_dc(m, dc)?;
            let a = Look::read(m, &d)?;
            let new = make(&Page::numbers(d, a));
            return self.add_steps(dc, new);
        }
        self.drawing(m, dc, |w, m, p| {
            p.square = square;
            p.inset = w.inset(p);
            p.bare = matches!(w.stroke(p), Stroke::None);
            let path = make(p);
            if fill {
                w.fills(m, p, &path)?
            }
            w.strokes(m, p, &path, &mut 0)?;
            Ok(1)
        })
    }

    pub fn add_steps(&mut self, dc: u64, new: Vec<Step>) -> R {
        let Some(d) = self.dc_mut(dc) else { return Err(Out::Raw(0)) };
        if d.path.len() + new.len() > MOST_STEPS {
            return Err(Out::Raw(0));
        }
        Arc::make_mut(&mut d.path).extend(new);
        Err(Out::Raw(1))
    }

    fn onward(&mut self, m: &mut Machine, dc: u64, steps: Vec<Step>, last: [i32; 2]) -> R {
        let d = self.need_dc(m, dc)?;
        let (from, fresh, flags) = current(m, &d)?;
        if d.making == 1 {
            let open = d.path.last().is_some_and(|l| l.0 & curve::CLOSE == 0 && l.1 == from);
            let mut new = if open && !fresh { vec![] } else { vec![(curve::MOVE, from)] };
            new.extend(&steps);
            self.add_steps(dc, new).or_else(blits::fine)?;
        } else if !steps.is_empty() {
            let mut dash = if fresh { 0 } else { d.dash };
            let mut path = vec![(curve::MOVE, from)];
            path.extend(&steps);
            self.drawing(m, dc, |w, m, p| w.strokes(m, p, &path, &mut dash).map(|_| 1)).or_else(blits::fine)?;
            self.dc_mut(dc).unwrap().dash = dash
        }
        let end = steps.last().map_or(from, |s| s.1);
        self.moved_to(m, dc, last, end, flags & !(attr::OLD_FINE | attr::NEW_DASHES))?;
        Err(Out::Raw(1))
    }

    pub fn moved_to(&mut self, m: &mut Machine, dc: u64, at: [i32; 2], fine: [i32; 2], flags: u32) -> Result<(), Out> {
        let two = |v: [i32; 2]| Bytes::new().u32(v[0] as u32).u32(v[1] as u32).0;
        let (d, map) = (self.need_dc(m, dc)?, self.map(m, dc)?);
        m.cpu.write(d.attr + attr::POSITION, &two(at))?;
        m.cpu.write(d.attr + attr::FINE, &two(fine))?;
        m.cpu.write_u32(d.attr + attr::FLAGS, flags)?;
        self.dc_mut(dc).unwrap().placed = Some(map);
        Ok(())
    }
}

const MOST_STEPS: usize = 1 << 20;

fn touch(p: &mut Page, path: &[Step], more: i32) {
    if let Some(r) = around(path.iter().map(|s| s.1)) {
        p.g.touch(&[r[0] - more, r[1] - more, r[2] + more + 1, r[3] + more + 1])
    }
}

pub fn around(l: impl Iterator<Item = [i32; 2]>) -> Option<Rect> {
    let one = l.map(|p| p.map(|v| v.saturating_add(8) >> 4)).map(|[x, y]| [x, y, x, y]);
    one.reduce(|a, b| [a[0].min(b[0]), a[1].min(b[1]), a[2].max(b[2]), a[3].max(b[3])])
}

fn current(m: &mut Machine, d: &Dc) -> Result<([i32; 2], bool, u32), Out> {
    let a = Look::read(m, d)?;
    let flags = a.n(attr::FLAGS);
    let map = scale::Map::new(&a, &d.world);
    let old = flags & attr::OLD_FINE != 0 || d.placed != Some(map);
    Ok((if old { map.fine(a.two(attr::POSITION)) } else { a.two(attr::FINE) }, flags & attr::NEW_DASHES != 0, flags))
}

fn corners(m: &mut Machine, map: &scale::Map, at: u64, n: usize) -> Result<Vec<[i32; 2]>, Out> {
    Ok(m.cpu.read_vec(at, n * 8)?.chunks_exact(8).map(|c| map.fine([get32(c, 0) as i32, get32(c, 4) as i32])).collect())
}

fn figure_of(p: &Page, v: [i32; 4], make: impl Fn(&Rect) -> Vec<Step>) -> Vec<Step> {
    let exact = p.a.n(attr::MODE) == 2;
    if !p.map.upright() {
        let b =
            [v[0].min(v[2]), v[1].min(v[3]), v[0].max(v[2]), v[1].max(v[3])].map(|v| v.clamp(-1 << 23, 1 << 23) * 16);
        let turn = scale::Map { m: p.map.m.map(|v| v / 16.), d: p.map.d };
        return make(&b).into_iter().map(|(k, at)| (k, turn.fine(at))).collect();
    }
    let place = |at: [i32; 2]| if exact { p.map.fine(at) } else { p.map.point(at).map(|v| v << 4) };
    let (a, b) = (place([v[0], v[1]]), place([v[2], v[3]]));
    let less = if exact { 0 } else { 16 };
    let mut b = [a[0].min(b[0]), a[1].min(b[1]), a[0].max(b[0]) - less, a[1].max(b[1]) - less];
    if b[0] > b[2] || b[1] > b[3] || !exact && (b[0] == b[2] + 16 || b[1] == b[3] + 16) {
        return vec![];
    }
    if p.bare && !exact {
        b = [b[0] - 4, b[1] - 4, b[2] - 12, b[3] - 12]
    } else if p.inset > 0 && b[2] + less - b[0] > 2 * p.inset && b[3] + less - b[1] > 2 * p.inset {
        b = [b[0] + p.inset, b[1] + p.inset, b[2] + less - p.inset, b[3] + less - p.inset]
    }
    make(&b)
}

fn n(a: &A, i: usize) -> i32 {
    a[i] as u32 as i32
}

fn four(a: &A, i: usize) -> [i32; 4] {
    [n(a, i), n(a, i + 1), n(a, i + 2), n(a, i + 3)]
}

fn rectangle(b: &Rect) -> Vec<Step> {
    vec![
        (curve::MOVE, [b[2], b[1]]),
        (curve::LINE, [b[0], b[1]]),
        (curve::LINE, [b[0], b[3]]),
        (curve::LINE | curve::CLOSE, [b[2], b[3]]),
    ]
}

fn ready_path(w: &mut Windows, m: &mut Machine, dc: u64) -> Result<Dc, Out> {
    let d = w.need_dc(m, dc)?;
    if d.making != 2 {
        return Err(w.no(m, NO_PATH));
    }
    Ok(d)
}

/// `ERROR_CAN_NOT_COMPLETE`.
const NO_PATH: u32 = 1003;

const TWENTY: [u32; 20] = [
    0, 0xff_ffff, 0xff, 0xff00, 0xffff, 0xff_0000, 0xff_00ff, 0xff_ff00, 0x80_8080, 0xc0_c0c0, 0x80, 0x8000, 0x8080,
    0x80_0000, 0x80_0080, 0x80_8000, 0xc0_dcc0, 0xf0_c8a4, 0xf0_fbff, 0xa4_a0a0,
];

pub const CALLS: &[(&str, Call)] = &[
    ("GdiEnumObjects", |w, m, a| {
        w.need_dc(m, a[0])?;
        let all: Vec<[u32; 4]> = match a[1] as u32 {
            1 => (0..5).flat_map(|style| TWENTY.map(|c| [style, 0, 0, c])).collect(),
            2 => TWENTY
                .iter()
                .map(|c| [0, *c, 0, 0])
                .chain((0..6).flat_map(|hatch| TWENTY.map(|c| [2, c, hatch, 0])))
                .collect(),
            _ => return Err(Out::Raw(0)),
        };
        if a[3] != 0 {
            let b: Vec<u8> = all.iter().flatten().flat_map(|v| v.to_le_bytes()).collect();
            m.cpu.write(a[3], &b[..b.len().min(a[2] as u32 as usize)])?
        }
        Err(Out::Raw(all.len() as u64))
    }),
    ("GdiCreateSolidBrush", |w, m, a| make(w, m, gdi::BRUSH, brush(0, a[0], 0, None))),
    ("GdiCreateHatchBrushInternal", |w, m, a| {
        if a[0] as u32 > 5 {
            return Err(Out::Raw(0));
        }
        make(w, m, gdi::BRUSH, brush(2, a[1], a[0] as u32 as u64, None))
    }),
    ("GdiCreatePatternBrushInternal", |w, m, a| {
        let Some(b) = w.draw.bitmap(a[0] as u32).cloned() else { return Err(Out::Raw(0)) };
        let (v, _) = b.view().copied(m, &[0, 0, b.size[0], b.size[1]])?;
        let canvas::Points::Own(points) = v.points else { return Err(Out::Raw(0)) };
        make(w, m, gdi::BRUSH, brush(3, 0, a[0], Some(Tile { kind: v.kind, points, by_number: None }.into())))
    }),
    ("GdiCreateDIBBrush", |w, m, a| {
        let Some(t) = pictures::packed(m, a[0], a[1] as u32, a[2] as u32 as usize)? else {
            return station::fail(w, m, station::INVALID_PARAMETER);
        };
        make(w, m, gdi::BRUSH, brush(3, 0, a[5], Some(t.into())))
    }),
    ("GdiSetBrushAttributes", |_, _, a| Err(Out::Raw(a[0]))),
    ("GdiClearBrushAttributes", |_, _, a| Err(Out::Raw(a[0]))),
    ("GdiCreatePen", |w, m, a| {
        let style = if a[0] as u32 > 6 { 0 } else { a[0] as u32 };
        let (width, color) = if style == 5 { (1, 0) } else { (n(a, 1).unsigned_abs(), a[2] as u32) };
        make(
            w,
            m,
            gdi::PEN,
            Thing::Pen(Pen { style, width, brush: Brush { color, ..Default::default() }, ..Default::default() }.into()),
        )
    }),
    ("GdiExtCreatePen", |w, m, a| {
        let (style, width, count) = (a[0] as u32, a[1] as u32, a[6] as u32 as usize);
        let (own, geometric) = (style & 0xf == 7, style & GEOMETRIC != 0);
        if style & 0xf > 8
            || own != (count != 0)
            || count > 16
            || !geometric && width != 1
            || geometric && style & 0xf == 8
        {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        let lens: Vec<u32> = m.cpu.read_vec(a[7], count * 4)?.chunks_exact(4).map(|c| get32(c, 0)).collect();
        if own && (lens.iter().all(|l| *l == 0) || lens.iter().any(|l| *l > i32::MAX as u32)) {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        let tile = match a[2] as u32 {
            3 => match w.draw.bitmap(a[5] as u32).cloned() {
                Some(b) => match b.view().copied(m, &[0, 0, b.size[0], b.size[1]])?.0 {
                    canvas::View { points: canvas::Points::Own(points), kind, .. } => {
                        Some(Arc::new(Tile { kind, points, by_number: None }))
                    }
                    _ => None,
                },
                None => return station::fail(w, m, station::INVALID_PARAMETER),
            },
            5 | 6 => pictures::packed(m, a[4], a[3] as u32, a[8] as u32 as usize)?.map(Arc::new),
            _ => None,
        };
        let brush =
            Brush { style: if a[2] as u32 >= 3 { 3 } else { a[2] as u32 }, color: a[3] as u32, hatch: a[5], tile };
        make(w, m, gdi::WIDE_PEN, Thing::Pen(Pen { style, width, brush, lens, wide: true }.into()))
    }),
    ("GdiLineTo", |w, m, a| {
        let to = [n(a, 1), n(a, 2)];
        let at = w.map(m, a[0])?.fine(to);
        w.onward(m, a[0], vec![(curve::LINE, at)], to)
    }),
    ("GdiMoveTo", |w, m, a| {
        let d = w.need_dc(m, a[0])?;
        let to = [n(a, 1), n(a, 2)];
        if a[3] != 0 {
            let old = m.cpu.read_u64(d.attr + attr::POSITION)?;
            m.cpu.write_u64(a[3], old)?
        }
        let (at, flags) = (w.map(m, a[0])?.fine(to), m.cpu.read_u32(d.attr + attr::FLAGS)?);
        w.moved_to(m, a[0], to, at, flags & !attr::OLD_FINE | attr::NEW_DASHES)?;
        Err(Out::Raw(1))
    }),
    ("GdiPolyPolyDraw", poly_poly),
    ("GdiPolyDraw", |w, m, a| {
        let count = a[3] as u32 as usize;
        if count > MOST_STEPS {
            return Err(Out::Raw(0));
        }
        let map = w.map(m, a[0])?;
        let (at, kinds) = (corners(m, &map, a[1], count)?, m.cpu.read_vec(a[2], count)?);
        if count == 0 {
            return Err(Out::Raw(1));
        }
        let b = m.cpu.read_vec(a[1] + (count as u64 - 1) * 8, 8)?;
        w.onward(m, a[0], kinds.into_iter().zip(at).collect(), [get32(&b, 0) as i32, get32(&b, 4) as i32])
    }),
    ("GdiRectangle", |w, m, a| {
        w.draws(m, "GdiRectangle", a)?;
        w.figure(m, a[0], true, true, |p| figure_of(p, four(a, 1), rectangle))
    }),
    ("GdiRoundRect", |w, m, a| {
        w.draws(m, "GdiRoundRect", a)?;
        w.figure(m, a[0], true, false, |p| {
            let sharp = a[5] as u32 == 0 || a[6] as u32 == 0;
            figure_of(p, four(a, 1), |b| {
                if sharp {
                    rectangle(b)
                } else {
                    curve::round(b, areas::corner(four(a, 1), [a[5], a[6]]))
                }
            })
        })
    }),
    ("GdiEllipse", |w, m, a| {
        w.draws(m, "GdiEllipse", a)?;
        w.figure(m, a[0], true, false, |p| figure_of(p, four(a, 1), curve::ellipse))
    }),
    ("GdiArcInternal", arc),
    ("GdiAngleArc", |w, m, a| {
        let (r, start, sweep) = (a[3] as u32 as f32, f32::from_bits(a[4] as u32), f32::from_bits(a[5] as u32));
        if !start.is_finite() || !sweep.is_finite() {
            return Err(Out::Raw(0));
        }
        let map = w.map(m, a[0])?;
        let [x, y] = [n(a, 1) as f32, n(a, 2) as f32];
        let turn = scale::Map { m: map.m.map(|v| v / 16.), d: map.d };
        let b = [x - r, y - r, x + r, y + r].map(|v| (v * 16.).clamp(-1e8, 1e8) as i32);
        let (from, to) = (start as f64 / 90., (start as f64 + sweep as f64) / 90.);
        let steps: Vec<Step> = curve::arc(&b, from, to)
            .into_iter()
            .map(|(k, p)| (if k == curve::MOVE { curve::LINE } else { k }, turn.fine(p)))
            .collect();
        let end = to * std::f64::consts::FRAC_PI_2;
        let last = [x as f64 + r as f64 * end.cos(), y as f64 - r as f64 * end.sin()].map(|v| v.round() as i32);
        w.onward(m, a[0], steps, last)
    }),
    ("GdiFillRgn", |w, m, a| {
        w.draws(m, "GdiFillRgn", a)?;
        let Some(r) = w.region(m, a[1]) else { return Err(Out::Raw(0)) };
        w.drawing(m, a[0], |w, m, p| {
            let (r, b) = (placed(p, r), w.brush_of(&p.a, a[2] as u32));
            let (code, b) = (p.code(), w.brush_in(p, &b));
            p.g.fill(m, &r, code, &b).map(|_| 1)
        })
    }),
    ("GdiInvertRgn", |w, m, a| {
        let Some(r) = w.region(m, a[1]) else { return Err(Out::Raw(0)) };
        w.drawing(m, a[0], |_, m, p| {
            let r = placed(p, r);
            p.g.fill(m, &r, 0x55, &canvas::Brush::None).map(|_| 1)
        })
    }),
    ("GdiFrameRgn", |w, m, a| {
        let Some(r) = w.region(m, a[1]) else { return Err(Out::Raw(0)) };
        w.drawing(m, a[0], |w, m, p| {
            let (cx, cy) = (n(a, 3).saturating_abs(), n(a, 4).saturating_abs());
            let r = placed(p, r);
            let frame = edge(&r, cx, cy);
            let b = w.brush_of(&p.a, a[2] as u32);
            let (code, b) = (p.code(), w.brush_in(p, &b));
            p.g.fill(m, &frame, code, &b).map(|_| 1)
        })
    }),
    ("GdiExtFloodFill", flood),
    ("GdiBeginPath", |w, m, a| {
        w.need_dc(m, a[0])?;
        let d = w.dc_mut(a[0]).unwrap();
        (d.path, d.making) = (Default::default(), 1);
        Err(Out::Raw(1))
    }),
    ("GdiEndPath", |w, m, a| {
        if w.need_dc(m, a[0])?.making != 1 {
            return Err(w.no(m, NO_PATH));
        }
        w.dc_mut(a[0]).unwrap().making = 2;
        Err(Out::Raw(1))
    }),
    ("GdiAbortPath", |w, m, a| {
        w.need_dc(m, a[0])?;
        let d = w.dc_mut(a[0]).unwrap();
        (d.path, d.making) = (Default::default(), 0);
        Err(Out::Raw(1))
    }),
    ("GdiCloseFigure", |w, m, a| {
        if w.need_dc(m, a[0])?.making != 1 {
            return Err(w.no(m, NO_PATH));
        }
        if let Some(l) = Arc::make_mut(&mut w.dc_mut(a[0]).unwrap().path).last_mut() {
            l.0 |= curve::CLOSE
        }
        Err(Out::Raw(1))
    }),
    ("GdiStrokePath", |w, m, a| with_path(w, m, a[0], false, true)),
    ("GdiFillPath", |w, m, a| with_path(w, m, a[0], true, false)),
    ("GdiStrokeAndFillPath", |w, m, a| with_path(w, m, a[0], true, true)),
    ("GdiFlattenPath", |w, m, a| {
        let d = ready_path(w, m, a[0])?;
        w.dc_mut(a[0]).unwrap().path = curve::flat(&d.path).into();
        Err(Out::Raw(1))
    }),
    ("GdiWidenPath", |w, m, a| {
        let d = ready_path(w, m, a[0])?;
        let look = Look::read(m, &d)?;
        let p = Page::numbers(d, look);
        let Stroke::Wide(_, pen) = w.stroke(&p) else { return Err(w.no(m, NO_PATH)) };
        let figure = |p: Vec<[i32; 2]>| {
            let last = p.len() - 1;
            p.into_iter()
                .enumerate()
                .map(move |(i, at)| (if i == 0 { curve::MOVE } else { curve::LINE | (i == last) as u8 }, at))
        };
        let new: Vec<Step> = pen.over(&curve::figures(&p.d.path)).into_iter().flat_map(figure).collect();
        w.dc_mut(a[0]).unwrap().path = new.into();
        Err(Out::Raw(1))
    }),
    ("GdiSelectClipPath", |w, m, a| {
        let d = ready_path(w, m, a[0])?;
        let mode = Look::read(m, &d)?.n(attr::FILL_MODE);
        let r = filled(&d.path, mode == 2, &areas::ALL);
        let how = a[1] as u32;
        let new =
            if how == 5 { Some(r) } else { area::combine(&d.clip.clone().unwrap_or_else(|| w.dc_uncut(&d)), &r, how) };
        if new.is_none() {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        w.dc_mut(a[0]).unwrap().making = 0;
        w.set_clip(a[0], new).or_else(blits::fine)?;
        Err(Out::Raw(1))
    }),
    ("GdiPathToRegion", |w, m, a| {
        let d = ready_path(w, m, a[0])?;
        let mode = Look::read(m, &d)?.n(attr::FILL_MODE);
        w.dc_mut(a[0]).unwrap().making = 0;
        if d.path.is_empty() {
            return Err(Out::Raw(0));
        }
        w.new_region(m, filled(&d.path, mode == 2, &areas::ALL))
    }),
    ("GdiGetPath", |w, m, a| {
        let d = ready_path(w, m, a[0]).map_err(|o| if let Out::Raw(_) = o { Out::Raw(u32::MAX as u64) } else { o })?;
        let room = n(a, 3);
        if room == 0 {
            return Err(Out::Raw(d.path.len() as u64));
        }
        if (room as i64) < d.path.len() as i64 {
            w.no(m, station::INVALID_PARAMETER);
            return Err(Out::Raw(u32::MAX as u64));
        }
        let map = w.map(m, a[0])?;
        let b =
            d.path.iter().map(|s| map.back_fine(s.1)).fold(Bytes::new(), |b, p| b.u32(p[0] as u32).u32(p[1] as u32));
        m.cpu.write(a[1], &b.0)?;
        m.cpu.write(a[2], &d.path.iter().map(|s| s.0).collect::<Vec<u8>>())?;
        Err(Out::Raw(d.path.len() as u64))
    }),
];

fn brush(style: u32, color: u64, hatch: u64, tile: Option<Arc<Tile>>) -> Thing {
    Thing::Brush(Brush { style, color: color as u32, hatch, tile }.into())
}

fn placed(p: &Page, r: Vec<Rect>) -> Vec<Rect> {
    if p.map == scale::Map::of(&scale::NONE) {
        return r;
    }
    if p.map.upright() {
        return r.iter().filter_map(|r| ordered(p.map.rect(*r))).collect();
    }
    let within = p.g.bounds();
    area::tidy(r.iter().flat_map(|r| area::inside(&[p.map.corners(*r)], false, &within).unwrap_or_default()).collect())
}

fn edge(r: &[Rect], cx: i32, cy: i32) -> Vec<Rect> {
    let mut inner = r.to_vec();
    for (dx, dy) in [(cx, 0), (0, cy)] {
        let [a, b] = [1, -1].map(|k| inner.iter().map(|r| area::moved(r, dx * k, dy * k)).collect::<Vec<Rect>>());
        inner = area::combine(&area::combine(&inner, &a, 1).unwrap_or_default(), &b, 1).unwrap_or_default()
    }
    area::combine(r, &inner, 4).unwrap_or_default()
}

fn with_path(w: &mut Windows, m: &mut Machine, dc: u64, fill: bool, stroke: bool) -> R {
    let mut d = ready_path(w, m, dc)?;
    if fill && stroke {
        let path = Arc::make_mut(&mut d.path);
        for i in 1..=path.len() {
            if path.get(i).is_none_or(|s| s.0 == curve::MOVE) {
                path[i - 1].0 |= curve::CLOSE
            }
        }
    }
    w.dc_mut(dc).unwrap().making = 0;
    w.drawing(m, dc, |w, m, p| {
        if fill {
            w.fills(m, p, &d.path)?
        }
        if stroke {
            w.strokes(m, p, &d.path, &mut 0)?
        }
        Ok(1)
    })
}

/// Kind 1 is polygons, 2 polylines, 3 Bezier curves, 4 lines and 5 Bezier curves from the current
/// position, 6 a region.
fn poly_poly(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let (polygons, kind) = (a[3] as u32 as usize, a[4] as u32);
    if polygons == 0 || polygons > MOST_STEPS {
        return station::fail(w, m, station::INVALID_PARAMETER);
    }
    let counts: Vec<usize> =
        m.cpu.read_vec(a[2], polygons * 4)?.chunks_exact(4).map(|c| get32(c, 0) as usize).collect();
    let all: usize = counts.iter().sum();
    let few = match kind {
        1 | 2 | 6 => counts.iter().any(|c| *c < 2),
        3 => counts.iter().any(|c| c % 3 != 1 || *c < 4),
        5 => counts.iter().any(|c| c % 3 != 0 || *c == 0),
        _ => all == 0,
    };
    if few || all > MOST_STEPS {
        return station::fail(w, m, station::INVALID_PARAMETER);
    }
    if kind == 6 && ![1, 2].contains(&(a[0] as u32)) {
        return Err(Out::Raw(0));
    }
    let map = if kind == 6 { scale::Map::of(&scale::NONE) } else { w.map(m, a[0])? };
    let mut at = corners(m, &map, a[1], all)?;
    if kind == 6 {
        let mut parts = vec![];
        for c in counts {
            let rest = at.split_off(c);
            parts.push(std::mem::replace(&mut at, rest).into_iter().map(|p| p.map(|v| v >> 4)).collect())
        }
        return areas::of_polygons(w, m, &parts, a[0] as u32 == 2);
    }
    if kind > 3 {
        let b = m.cpu.read_vec(a[1] + (all as u64 - 1) * 8, 8)?;
        let step = if kind == 4 { curve::LINE } else { curve::BEZIER };
        return w.onward(
            m,
            a[0],
            at.into_iter().map(|p| (step, p)).collect(),
            [get32(&b, 0) as i32, get32(&b, 4) as i32],
        );
    }
    let mut path = vec![];
    let mut rest = &at[..];
    for c in counts {
        let (now, more) = rest.split_at(c);
        rest = more;
        path.push((curve::MOVE, now[0]));
        path.extend(now[1..].iter().map(|p| (if kind == 3 { curve::BEZIER } else { curve::LINE }, *p)));
        if kind == 1 {
            path.last_mut().unwrap().0 |= curve::CLOSE
        }
    }
    w.figure(m, a[0], kind == 1, false, |_| path)
}

/// Kind 0 is an arc, 1 an arc from the current position, 2 a chord, 3 a pie.
fn arc(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let (kind, dc) = (a[0] as u32, a[1]);
    let v = four(a, 2);
    let [cx, cy] = [(v[0] as f64 + v[2] as f64) / 2., (v[1] as f64 + v[3] as f64) / 2.];
    let (rx, ry) = ((v[2] as f64 - v[0] as f64).abs() / 2., (v[3] as f64 - v[1] as f64).abs() / 2.);
    if rx == 0. || ry == 0. {
        w.need_dc(m, dc)?;
        return Err(Out::Raw(1));
    }
    let angle = |i: usize| {
        let (x, y) = ((n(a, i) as f64 - cx) / rx, (cy - n(a, i + 1) as f64) / ry);
        y.atan2(x) / std::f64::consts::FRAC_PI_2
    };
    let (from, mut to) = (angle(6), angle(8));
    let d = w.need_dc(m, dc)?;
    if d.clockwise && to >= from {
        to -= 4.
    } else if !d.clockwise && to <= from {
        to += 4.
    }
    let steps = |p: &Page| {
        figure_of(p, v, |b| {
            let mut s = curve::arc(b, from, to);
            match kind {
                2 => s.last_mut().unwrap().0 |= curve::CLOSE,
                3 => s.push((curve::LINE | curve::CLOSE, [b[0].midpoint(b[2]), b[1].midpoint(b[3])])),
                _ => {}
            }
            s
        })
    };
    if kind != 1 {
        return w.figure(m, dc, kind >= 2, false, steps);
    }
    let look = Look::read(m, &d)?;
    let p = Page::numbers(d, look);
    let mut s = steps(&p);
    if let Some(f) = s.first_mut() {
        f.0 = curve::LINE
    }
    let last = s.last().map_or([0; 2], |l| p.map.back_fine(l.1));
    w.onward(m, dc, s, last)
}

fn flood(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    w.drawing(m, a[0], |w, m, p| {
        let at = p.map.point([n(a, 1), n(a, 2)]);
        let at = [at[0].saturating_add(p.g.org[0]), at[1].saturating_add(p.g.org[1])];
        let kind = p.g.view.kind.clone();
        let (color, same) = (kind.point(w.color(&p.d, a[3] as u32)) & kind.no_alpha(), a[4] as u32 == 1);
        let whole = areas::whole(&p.g.seen);
        let (cx, cy) = ((whole[2] - whole[0]) as usize, (whole[3] - whole[1]) as usize);
        let mut open = vec![0u8; cx * cy];
        for r in &p.g.seen {
            let mut row = vec![0; (r[2] - r[0]) as usize];
            for y in r[1]..r[3] {
                p.g.view.row(m, r[0], y, &mut row)?;
                let to = (y - whole[1]) as usize * cx + (r[0] - whole[0]) as usize;
                for (o, v) in open[to..].iter_mut().zip(&row) {
                    *o = ((v & kind.no_alpha() == color) == same) as u8
                }
            }
        }
        if !area::has(&p.g.seen, at) || open[(at[1] - whole[1]) as usize * cx + (at[0] - whole[0]) as usize] == 0 {
            return Ok(0);
        }
        let mut next = vec![((at[0] - whole[0]) as usize, (at[1] - whole[1]) as usize)];
        let mut runs = vec![];
        while let Some((x, y)) = next.pop() {
            let row = &mut open[y * cx..(y + 1) * cx];
            if row[x] != 1 {
                continue;
            }
            let from = row[..x].iter().rposition(|o| *o != 1).map_or(0, |i| i + 1);
            let to = row[x..].iter().position(|o| *o != 1).map_or(cx, |i| x + i);
            row[from..to].fill(2);
            runs.push([from as i32, y as i32, to as i32, y as i32 + 1]);
            for y in [y.wrapping_sub(1), y + 1].into_iter().filter(|y| *y < cy) {
                let row = &open[y * cx..(y + 1) * cx];
                next.extend((from..to).filter(|x| row[*x] == 1 && (*x == from || row[*x - 1] != 1)).map(|x| (x, y)))
            }
        }
        let (code, brush) = (p.code(), w.brush(p));
        for r in runs {
            p.g.mix(m, &area::moved(&r, whole[0], whole[1]), code, &brush, None)?
        }
        Ok(1)
    })
}
