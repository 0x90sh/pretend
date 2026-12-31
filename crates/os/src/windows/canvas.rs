//! Sources and targets of drawing calls: the pixels of a window, of a bitmap owned by the system, or
//! of a DIB section in program memory.

use super::gdi::{attr, Dc, Look};
use super::raster::{area, rop, Change, Kind, Rect, Surface};
use super::scale::Map;
use super::*;

const PIECE: usize = 4096;

#[derive(Clone)]
pub enum Points {
    Own(Arc<Surface>),
    Memory(u64, i64),
    Nothing,
}

#[derive(Clone)]
pub struct View {
    pub points: Points,
    pub kind: Kind,
    pub size: [i32; 2],
}

impl View {
    pub fn own(s: Surface, kind: Kind) -> View {
        View { size: s.size, points: Points::Own(Arc::new(s)), kind }
    }

    pub fn all(&self) -> Rect {
        [0, 0, self.size[0], self.size[1]]
    }

    fn place(&self, at: u64, step: i64, x: i32, y: i32, n: usize) -> (u64, usize, usize) {
        let bits = self.kind.bits as usize;
        let first = x as usize * bits / 8;
        let last = ((x as usize + n) * bits).div_ceil(8);
        let from = at.wrapping_add((step * y as i64) as u64).wrapping_add(first as u64);
        (from, last - first, if bits < 8 { x as usize % (8 / bits) } else { 0 })
    }

    pub fn row(&self, m: &mut Machine, x: i32, y: i32, out: &mut [u32]) -> Result<(), Out> {
        let Points::Memory(at, step) = self.points else {
            match &self.points {
                Points::Own(s) => s.read(x, y, out),
                _ => out.fill(0),
            }
            return Ok(());
        };
        let (l, r) = (x.max(0) as i64, (x as i64 + out.len() as i64).min(self.size[0] as i64));
        if y < 0 || y >= self.size[1] || l >= r {
            out.fill(0);
            return Ok(());
        }
        let (a, b) = ((l - x as i64) as usize, (r - x as i64) as usize);
        out[..a].fill(0);
        out[b..].fill(0);
        for (i, part) in out[a..b].chunks_mut(PIECE).enumerate() {
            let (from, len, skip) = self.place(at, step, l as i32 + (i * PIECE) as i32, y, part.len());
            let mut buf = [0; PIECE * 4];
            m.cpu.read(from, &mut buf[..len])?;
            raster::unpack(&buf[..len], self.kind.bits, skip, part)
        }
        Ok(())
    }

    pub fn copied(&self, m: &mut Machine, part: &Rect) -> Result<(View, [i32; 2]), Out> {
        let p = match (&self.points, area::both(part, &self.all())) {
            (Points::Memory(..), Some(p)) => p,
            _ => return Ok((self.clone(), [0, 0])),
        };
        let mut s = Surface::new([p[2] - p[0], p[3] - p[1]], self.kind.bits, 4);
        let mut row = vec![0; (p[2] - p[0]) as usize];
        for y in p[1]..p[3] {
            self.row(m, p[0], y, &mut row)?;
            s.write(0, y - p[1], &row)
        }
        Ok((View { size: s.size, points: Points::Own(Arc::new(s)), kind: self.kind.clone() }, [p[0], p[1]]))
    }
}

#[derive(Clone)]
pub enum Brush {
    None,
    Solid(u32),
    Tile { size: [i32; 2], points: Arc<[u32]>, holes: Option<Arc<[bool]>>, org: [i32; 2] },
}

impl Brush {
    pub fn row(&self, x: i32, y: i32, out: &mut [u32], mut skip: Option<&mut [bool]>) {
        match self {
            Brush::None => {}
            Brush::Solid(c) => out.fill(*c),
            Brush::Tile { size, points, holes, org } => {
                let line = y.wrapping_sub(org[1]).rem_euclid(size[1]) as usize * size[0] as usize;
                let mut i = x.wrapping_sub(org[0]).rem_euclid(size[0]) as usize;
                for (k, v) in out.iter_mut().enumerate() {
                    *v = points[line + i];
                    if let (Some(s), Some(h)) = (&mut skip, holes) {
                        s[k] = h[line + i]
                    }
                    i = if i + 1 == size[0] as usize { 0 } else { i + 1 }
                }
            }
        }
    }
}

pub type Source<'a> = &'a mut dyn FnMut(&mut Machine, i32, i32, &mut [u32]) -> Result<(), Out>;

/// Target of a drawing call. The pixels are taken out of the state for the duration and returned
/// with [`Windows::put_back`].
pub struct Goal {
    pub view: View,
    pub(super) of: Of,
    pub org: [i32; 2],
    pub seen: Vec<Rect>,
    pub touched: Option<Rect>,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Of {
    Window(u32),
    Bitmap(u32),
    Nothing,
}

impl Goal {
    pub fn new(view: View, of: Of, org: [i32; 2], seen: Vec<Rect>) -> Goal {
        Goal { view, of, org, seen, touched: None }
    }

    pub fn limit(&mut self, l: &[Rect]) {
        self.seen = update::join(&self.seen, l, 1)
    }

    pub fn touch(&mut self, r: &Rect) {
        if let Some(r) = area::both(r, &self.bounds()) {
            self.touched = Some(self.touched.map_or(r, |t| win::around(&t, &r)))
        }
    }

    fn put(&mut self, m: &mut Machine, x: i32, y: i32, points: &[u32]) -> Result<(), Out> {
        let (at, step) = match &mut self.view.points {
            Points::Own(s) => {
                Arc::make_mut(s).write(x, y, points);
                return Ok(());
            }
            Points::Memory(at, step) => (*at, *step),
            Points::Nothing => return Ok(()),
        };
        let bits = self.view.kind.bits;
        let (to, len, skip) = self.view.place(at, step, x, y, points.len());
        let mut buf = [0; PIECE * 4];
        if bits < 8 {
            m.cpu.read(to, &mut buf[..len])?
        }
        raster::pack(&mut buf[..len], bits, skip, points);
        Ok(m.cpu.write(to, &buf[..len])?)
    }

    pub fn each(
        &mut self,
        m: &mut Machine,
        r: &Rect,
        need: bool,
        f: &mut dyn FnMut(&mut Machine, i32, i32, &mut [u32]) -> Result<(), Out>,
    ) -> Result<(), Out> {
        if matches!(self.view.points, Points::Nothing) {
            return Ok(());
        }
        let mut row = [0; PIECE];
        let all = self.view.all();
        for i in 0..self.seen.len() {
            let Some(p) = area::both(&self.seen[i], r).and_then(|p| area::both(&p, &all)) else { continue };
            for y in p[1]..p[3] {
                for x in (p[0]..p[2]).step_by(PIECE) {
                    let row = &mut row[..(p[2] - x).min(PIECE as i32) as usize];
                    if need {
                        self.view.row(m, x, y, row)?
                    }
                    f(m, x, y, row)?;
                    self.put(m, x, y, row)?
                }
            }
        }
        Ok(())
    }

    pub fn mix(
        &mut self,
        m: &mut Machine,
        r: &Rect,
        code: u8,
        brush: &Brush,
        mut source: Option<Source>,
    ) -> Result<(), Out> {
        if code == rop::NOTHING {
            return Ok(());
        }
        let brushed = rop::needs_pattern(code);
        if brushed && matches!(brush, Brush::None) {
            return Ok(());
        }
        let holes = brushed && matches!(brush, Brush::Tile { holes: Some(_), .. });
        let all = self.view.kind.all();
        let (mut p, mut s, mut skip) = ([0; PIECE], [0; PIECE], [false; PIECE]);
        if let (true, Brush::Solid(c)) = (brushed, brush) {
            p.fill(*c)
        }
        let need = holes || rop::needs_goal(code);
        self.each(m, r, need, &mut |m, x, y, row| {
            let n = row.len();
            if let (true, Brush::Tile { .. }) = (brushed, brush) {
                brush.row(x, y, &mut p[..n], holes.then_some(&mut skip[..n]))
            }
            if let Some(f) = &mut source {
                f(m, x, y, &mut s[..n])?
            }
            if !holes {
                rop::row(code, &p[..n], &s[..n], row, all);
                return Ok(());
            }
            for i in (0..n).filter(|i| !skip[*i]) {
                row[i] = rop::one(code, p[i], s[i], row[i]) & all
            }
            Ok(())
        })
    }

    pub fn fill(&mut self, m: &mut Machine, l: &[Rect], code: u8, brush: &Brush) -> Result<(), Out> {
        let shown = !(rop::needs_pattern(code) && matches!(brush, Brush::None));
        for r in l.iter().filter(|_| shown) {
            self.touch(r);
            self.mix(m, &area::moved(r, self.org[0], self.org[1]), code, brush, None)?
        }
        Ok(())
    }

    pub fn bounds(&self) -> Rect {
        let r = self.seen.iter().copied().reduce(|a, b| win::around(&a, &b)).unwrap_or([0; 4]);
        area::moved(&r, -self.org[0], -self.org[1])
    }

    #[allow(clippy::too_many_arguments)]
    pub fn copy(
        &mut self,
        m: &mut Machine,
        r: &Rect,
        from: [i32; 2],
        view: &View,
        change: &mut Change,
        code: u8,
        brush: &Brush,
    ) -> Result<(), Out> {
        let (dx, dy) = (from[0].wrapping_sub(r[0]), from[1].wrapping_sub(r[1]));
        let Some(part) = area::both(r, &area::moved(&view.all(), -dx, -dy)) else { return Ok(()) };
        self.mix(
            m,
            &part,
            code,
            brush,
            Some(&mut |m, x, y, row| {
                view.row(m, x + dx, y + dy, row)?;
                change.row(row);
                Ok(())
            }),
        )
    }
}

pub struct Page {
    pub g: Goal,
    pub d: Dc,
    pub a: Look,
    pub map: Map,
    pub inset: i32,
    pub bare: bool,
    pub square: bool,
}

impl Page {
    pub fn numbers(d: Dc, a: Look) -> Page {
        let view = View { points: Points::Own(Default::default()), kind: Kind::new(32), size: [0, 0] };
        let map = Map::new(&a, &d.world);
        Page { g: Goal::new(view, Of::Nothing, [0, 0], vec![]), d, a, map, inset: 0, bare: false, square: false }
    }

    pub fn move_origin(&mut self, to: [i32; 2]) {
        self.a.put(attr::VIEW, to);
        self.map = Map::new(&self.a, &self.d.world)
    }

    pub fn code(&self) -> u8 {
        rop::of_pen(self.a.n(attr::ROP) & 0xff)
    }
}

const FAR: i32 = 0x8000;

impl Windows {
    pub fn place_of(&self, d: &Dc) -> (Of, [i32; 2], Vec<Rect>) {
        if d.kept {
            return (Of::Nothing, [0, 0], vec![[-FAR, -FAR, FAR, FAR]]);
        }
        if d.memory {
            let size = self.draw.bitmap(d.bitmap).map_or([1, 1], |b| b.size);
            return (Of::Bitmap(d.bitmap), [0, 0], vec![[0, 0, size[0], size[1]]]);
        }
        let screen = || (Of::Window(0), [0, 0], vec![[0, 0, user::WIDTH, user::HEIGHT]]);
        let Some(x) = self.win.windows.get(&d.hwnd).filter(|x| x.parent != 0) else { return screen() };
        let top = self.win.top_of(d.hwnd);
        let Some(t) = self.win.windows.get(&top) else { return screen() };
        let org = [0, 1].map(|k| x.client[k].wrapping_add(d.shift[k]).wrapping_sub(t.rect[k]));
        let mut seen = self.sight(d.hwnd, d.how);
        if let Some(p) = &d.part {
            seen = update::join(&seen, p, 1)
        }
        let at = t.rect.map(|v| v.wrapping_neg());
        (Of::Window(top), org, seen.iter().map(|r| area::moved(r, at[0], at[1])).collect())
    }

    pub fn kind_of_dc(&self, d: &Dc) -> Kind {
        match self.draw.bitmap(d.bitmap) {
            Some(b) if d.memory => b.kind.clone(),
            _ if d.memory => Kind::new(1),
            _ => Kind::new(32),
        }
    }

    pub fn page(&mut self, m: &mut Machine, h: u64) -> Result<Page, Out> {
        let d = self.need_dc(m, h)?;
        let a = Look::read(m, &d)?;
        let map = Map::new(&a, &d.world);
        let (of, org, _) = self.place_of(&d);
        let seen = self.dc_seen(&d).iter().map(|r| area::moved(r, org[0], org[1])).collect();
        let nothing = || View { points: Points::Own(Default::default()), kind: Kind::new(1), size: [0, 0] };
        let view = match of {
            Of::Window(top) => self.take_screen(m, top)?,
            Of::Bitmap(h) => self.draw().bitmap_mut(h).map_or_else(nothing, |b| b.taken()),
            Of::Nothing => View { points: Points::Nothing, kind: Kind::new(32), size: [0, 0] },
        };
        Ok(Page { g: Goal::new(view, of, org, seen), d, a, map, inset: 0, bare: false, square: false })
    }

    pub fn put_back(&mut self, g: Goal) {
        let Points::Own(s) = g.view.points else { return };
        match g.of {
            Of::Window(top) => {
                self.draw().screens.insert(top, s);
            }
            Of::Bitmap(h) => {
                if let Some(b) = self.draw().bitmap_mut(h) {
                    b.points = s
                }
            }
            Of::Nothing => {}
        }
    }

    pub fn drawing(
        &mut self,
        m: &mut Machine,
        h: u64,
        f: impl FnOnce(&mut Windows, &mut Machine, &mut Page) -> Result<u64, Out>,
    ) -> R {
        let mut p = self.page(m, h)?;
        let r = f(self, m, &mut p);
        self.drawn(h, p.g);
        Err(Out::Raw(r?))
    }

    pub fn drawn(&mut self, h: u64, g: Goal) {
        if let (Some(t), Some(d)) = (g.touched, self.dc_mut(h).filter(|d| d.bounding)) {
            d.bounds = Some(d.bounds.map_or(t, |b| win::around(&b, &t)))
        }
        self.put_back(g)
    }

    pub fn points_from(&mut self, m: &mut Machine, d: &Dc, part: &Rect) -> Result<(View, [i32; 2]), Out> {
        let (of, org, _) = self.place_of(d);
        Ok(match of {
            Of::Window(0) => {
                let r = area::both(part, &[0, 0, user::WIDTH, user::HEIGHT]).unwrap_or([0, 0, 1, 1]);
                (View::own(self.composed(m, r, None, true), Kind::new(32)), [-r[0], -r[1]])
            }
            Of::Window(top) => {
                let v = self.take_screen(m, top)?;
                if let Points::Own(s) = &v.points {
                    let s = s.clone();
                    self.draw().screens.insert(top, s);
                }
                (v, org)
            }
            Of::Bitmap(h) => match self.draw.bitmap(h) {
                Some(b) => (b.view(), org),
                None => (View { points: Points::Nothing, kind: Kind::new(1), size: [0, 0] }, org),
            },
            Of::Nothing => (View { points: Points::Nothing, kind: Kind::new(32), size: [0, 0] }, org),
        })
    }
}
