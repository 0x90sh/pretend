//! Font files, font matching and text metrics. The set of installed fonts is in [`shelf`].

use super::raster::hint::Sized;
use super::raster::letter::{cover, i16_at, u16_at, Face, Mask, Outline, Point};
use super::raster::points::Strike;
use super::raster::sharp::hard;
use super::{callback, to_wide, Bytes};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, OnceLock};

pub const LEN: usize = 0x164;
const MOST_POINTS: f32 = 10_000.;

pub fn stock(i: u32) -> Vec<u8> {
    if matches!(i, 0x80 | 0x81) {
        return super::setting::log_font(i == 0x81);
    }
    let (h, weight, name) = match i {
        10 => (12, 400, "Terminal"),
        11 => (12, 400, "Courier"),
        12 => (12, 400, "MS Sans Serif"),
        16 => (15, 400, "Fixedsys"),
        17 => (-11, 400, "MS Shell Dlg"),
        _ => (16, 700, "System"),
    };
    let quality = if i == 17 { 0 } else { 0x02_0201 };
    let family: u32 = if i == 17 { 0 } else { 0x22 };
    let b = Bytes::new().u32(h as u32).to(16).u32(weight).u32(0).u32(quality | family << 24).raw(&to_wide(name));
    b.to(LEN).0
}

pub enum Kind {
    Outline(Box<Face>),
    Points(Strike),
}

pub struct Font {
    pub kind: Kind,
    pub family: String,
    pub path: String,
    sizes: Mutex<BTreeMap<[i32; 2], Arc<Size>>>,
    chars: OnceLock<HashMap<u32, u32>>,
}

struct Size {
    hints: Option<Sized>,
    widths: Mutex<HashMap<u32, i32>>,
    masks: Mutex<HashMap<u32, Arc<Mask>>>,
}

const MOST_SIZES: usize = 64;
const MOST_LETTERS: usize = 4096;

const OEM: &str = "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u{a0}";
/// Scripts a font can support: charset, code page bit, and the name used in font lists.
#[rustfmt::skip]
pub const SCRIPTS: &[(u8, u32, &str)] = &[
    (0, 0, "Western"), (177, 5, "Hebrew"), (178, 6, "Arabic"), (161, 3, "Greek"), (162, 4, "Turkish"), (186, 7, "Baltic"),
    (238, 1, "Central European"), (204, 2, "Cyrillic"), (222, 16, "Thai"), (163, 8, "Vietnamese"), (128, 17, "Japanese"),
    (134, 18, "CHINESE_GB2312"), (129, 19, "Hangul"), (136, 20, "CHINESE_BIG5"), (130, 21, "Hangul(Johab)"),
];

impl Font {
    pub fn new(kind: Kind, path: &str) -> Font {
        let family = match &kind {
            Kind::Outline(f) => f.family.clone(),
            Kind::Points(s) => s.name.clone(),
        };
        Font { kind, family, path: path.into(), sizes: Default::default(), chars: Default::default() }
    }

    pub fn read(b: &[u8], path: &str) -> Vec<Font> {
        if b.starts_with(b"MZ") || b.starts_with(&[0, 2]) || b.starts_with(&[0, 3]) {
            return Strike::read(b).into_iter().map(|s| Font::new(Kind::Points(s), path)).collect();
        }
        let b: Arc<[u8]> = b.into();
        (0..Face::count(&b))
            .filter_map(|i| Face::read(b.clone(), i))
            .map(|f| Font::new(Kind::Outline(Box::new(f)), path))
            .collect()
    }

    pub fn face(&self) -> Option<&Face> {
        match &self.kind {
            Kind::Outline(f) => Some(f),
            _ => None,
        }
    }

    pub fn strike(&self) -> Option<&Strike> {
        match &self.kind {
            Kind::Points(s) => Some(s),
            _ => None,
        }
    }

    pub fn weight(&self) -> i32 {
        match &self.kind {
            Kind::Outline(f) => f.weight,
            Kind::Points(s) => s.weight,
        }
    }

    pub fn italic(&self) -> bool {
        match &self.kind {
            Kind::Outline(f) => f.italic,
            Kind::Points(s) => s.italic,
        }
    }

    pub fn pages(&self) -> [u32; 2] {
        let t = self.face().map_or(&[][..], |f| f.table(b"OS/2"));
        [78, 82].map(|i| if t.len() >= 86 { u16_at(t, i) << 16 | u16_at(t, i + 2) } else { 1 })
    }

    pub fn has(&self, charset: u8) -> bool {
        match &self.kind {
            Kind::Points(s) => charset == s.charset || charset == 1,
            Kind::Outline(f) => match charset {
                1 => true,
                2 => f.signs,
                0xff => !f.signs && self.pages()[1] != 0,
                c => SCRIPTS.iter().find(|s| s.0 == c).is_none_or(|s| !f.signs && self.pages()[0] >> s.1 & 1 != 0),
            },
        }
    }

    pub fn char_of(&self, glyph: u32) -> Option<u32> {
        let Kind::Outline(f) = &self.kind else { return Some(glyph) };
        let all = self.chars.get_or_init(|| {
            let mut all = HashMap::new();
            for c in f.ranges().into_iter().flat_map(|r| r[0]..=r[1]) {
                all.entry(f.glyph(c)).or_insert(c);
            }
            all
        });
        all.get(&glyph).copied()
    }

    fn size(&self, size: [i32; 2]) -> Arc<Size> {
        let mut all = self.sizes.lock().unwrap();
        if let Some(s) = all.get(&size) {
            return s.clone();
        }
        if all.len() >= MOST_SIZES {
            all.clear()
        }
        let hints =
            self.face().filter(|_| size[0] == size[1] && size[0] < 64 * 400).and_then(|f| Sized::new(f, size[0]));
        let s = Arc::new(Size { hints, widths: Default::default(), masks: Default::default() });
        all.insert(size, s.clone());
        s
    }

    /// An outline in pixels with `y` pointing up. `size` is in 1/64 pixels.
    pub fn outline(&self, g: u32, size: [i32; 2], hinted: bool) -> Outline {
        let Some(f) = self.face() else { return vec![] };
        if hinted {
            if let Some((o, _)) = self.size(size).hints.as_ref().and_then(|h| h.glyph(f, g)) {
                return o;
            }
        }
        let k = size.map(|v| v as f32 / 64. / f.em as f32);
        turned(&f.outline(g), [k[0], 0., 0., k[1]])
    }

    pub fn advance(&self, g: u32, size: [i32; 2], hinted: bool) -> i32 {
        let f = match &self.kind {
            Kind::Outline(f) => f,
            Kind::Points(s) => return s.width(self.byte(g)),
        };
        let plain = || ((f.advance(g).0 as i64 * size[0] as i64 * 2 + f.em as i64 * 64) / (f.em as i64 * 128)) as i32;
        if !hinted || size[0] != size[1] || size[0] % 64 != 0 {
            return plain();
        }
        if let Some(w) = f.told_width(g, size[0] / 64) {
            return w;
        }
        let s = self.size(size);
        if let Some(w) = s.widths.lock().unwrap().get(&g) {
            return *w;
        }
        let w = s.hints.as_ref().and_then(|h| h.glyph(f, g)).map_or_else(plain, |x| x.1);
        let mut all = s.widths.lock().unwrap();
        if all.len() < 0x1_0000 {
            all.insert(g, w);
        }
        w
    }

    pub fn byte(&self, c: u32) -> u8 {
        let Kind::Points(s) = &self.kind else { return 0 };
        let c = char::from_u32(c).unwrap_or('\0');
        if s.charset == 0xff {
            return match OEM.chars().position(|x| x == c) {
                Some(i) => 0x80 + i as u8,
                None if c < '\u{80}' => c as u8,
                None => s.default,
            };
        }
        match ansi(c) {
            b'?' if c != '?' => s.default,
            b => b,
        }
    }
}

fn ansi(c: char) -> u8 {
    callback::to_ansi(c.encode_utf8(&mut [0; 4]))[0]
}

#[derive(Clone)]
pub struct Ask {
    pub name: String,
    pub high: f32,
    pub wide: f32,
    pub weight: i32,
    pub italic: bool,
    pub lines: [bool; 2],
    pub charset: u8,
    pub pitch: u8,
    pub sharp: bool,
    pub listed: bool,
    /// Tenths of a degree, counterclockwise.
    pub turn: i32,
}

impl Ask {
    pub fn new(f: &[u8]) -> Ask {
        let d = |i: usize| f.get(i..i + 4).map_or(0, |b| i32::from_le_bytes(b.try_into().unwrap()));
        let b = |i: usize| f.get(i).copied().unwrap_or(0);
        let name = super::from_wide(f.get(28..92).unwrap_or(&[]));
        Ask {
            name: name.split('\0').next().unwrap_or("").into(),
            high: d(0) as f32,
            wide: d(4).unsigned_abs() as f32,
            weight: if d(16) == 0 { 400 } else { d(16).clamp(1, 1000) },
            italic: b(20) != 0,
            lines: [b(21) != 0, b(22) != 0],
            charset: b(23),
            pitch: b(27),
            sharp: b(26) == 3,
            listed: false,
            turn: d(8) % 3600,
        }
    }
}

#[derive(Clone, Copy)]
pub struct Way {
    pub by: [f32; 2],
    pub whole: bool,
    pub turn: Option<[f32; 4]>,
    level: bool,
}

impl Way {
    pub const PLAIN: Way = Way { by: [1., 1.], whole: false, turn: None, level: true };
    pub fn new(m: &[f32; 4], whole: bool, turn: i32) -> Way {
        let [a, b, c, d] = m.map(|v| v / 16.);
        let (sin, cos) = (turn as f32 / 1800. * std::f32::consts::PI).sin_cos();
        if !whole {
            let by = [a.abs(), d.abs()].map(|v| if v == 0. { 1. } else { v });
            return Way { by, whole, turn: (turn != 0).then_some([cos, -sin, -sin, -cos]), level: turn == 0 };
        }
        let to = |x: f32, y: f32| [x * a + y * c, x * b + y * d];
        let (e, u) = (to(cos, -sin), to(-sin, -cos));
        let by = [e[0].hypot(e[1]), u[0].hypot(u[1])].map(|v| v.max(1e-6));
        let turned = e[1] != 0. || u[0] != 0. || e[0] < 0. || u[1] > 0.;
        let level = b == 0. && c == 0. && a > 0. && d > 0.;
        Way { by, whole, turn: turned.then_some([e[0] / by[0], e[1] / by[0], u[0] / by[1], u[1] / by[1]]), level }
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Sign {
    Own(u32),
    Other(u32),
    Missing,
    Nothing,
}

pub struct Shape {
    pub font: Arc<Font>,
    pub other: Option<Arc<Font>>,
    pub name: String,
    /// Horizontal and vertical pixels per em, in 1/64.
    pub size: [i32; 2],
    pub times: [i32; 2],
    pub way: Way,
    pub ascent: i32,
    pub descent: i32,
    internal: i32,
    external: i32,
    average: i32,
    largest: i32,
    pub weight: i32,
    pub bold: bool,
    pub lean: bool,
    pub italic: bool,
    pub lines: [bool; 2],
    pub charset: u8,
    pub sharp: bool,
    pub extra: i32,
    pub spaces: [i32; 2],
}

fn near(v: f32) -> i32 {
    v.round() as i32
}

fn smooth(f: &Face) -> bool {
    let t = f.table(b"gasp");
    let n = u16_at(t, 2) as usize;
    n == 0 || (0..n).any(|i| u16_at(t, 6 + i * 4) & 0xa != 0)
}

fn told_rows(f: &Face, high: i32) -> Option<[i32; 3]> {
    let t = f.table(b"VDMX");
    let n = u16_at(t, 4) as usize;
    let fits = |i: usize| {
        t.get(6 + i * 4..10 + i * 4).is_some_and(|r| r[0] == 1 && (r[1] == 0 || r[1] == 1 && r[2] <= 1 && r[3] >= 1))
    };
    let i = (0..n).find(|i| fits(*i))?;
    let at = u16_at(t, 6 + n * 4 + i * 2) as usize;
    let rows = (0..u16_at(t, at) as usize)
        .map(|k| [0, 2, 4].map(|d| i16_at(t, at + 4 + k * 6 + d)))
        .map(|[p, a, d]| [p, a, -d]);
    let rows: Vec<[i32; 3]> = rows.collect();
    let none = [-rows.first()?[0], 0, 0];
    if high < 0 {
        return Some(rows.into_iter().find(|r| r[0] == -high).unwrap_or(none));
    }
    let lines = |r: &[i32; 3]| r[1] + r[2];
    if let Some(r) = rows.iter().find(|r| lines(r) == high) {
        return Some(*r);
    }
    let below = rows.iter().rev().find(|r| lines(r) < high);
    Some(below.filter(|_| rows.iter().any(|r| lines(r) > high)).copied().unwrap_or(none))
}

impl Shape {
    pub fn new(font: Arc<Font>, other: Option<Arc<Font>>, name: String, a: &Ask, way: Way) -> Shape {
        let have = font.weight();
        let bold = a.weight > 550 && have <= 550;
        let mut s = Shape {
            name,
            size: [64; 2],
            times: [1, 1],
            way,
            ascent: 0,
            descent: 0,
            internal: 0,
            external: 0,
            average: 0,
            largest: 0,
            weight: if bold { 700 } else { have },
            bold,
            lean: a.italic && !font.italic(),
            italic: a.italic || font.italic(),
            lines: a.lines,
            charset: a.charset,
            sharp: a.sharp,
            extra: 0,
            spaces: [0, 0],
            other,
            font: font.clone(),
        };
        let high = (a.high * way.by[1]).clamp(-MOST_POINTS, MOST_POINTS);
        let wide = (a.wide * way.by[0]).min(MOST_POINTS);
        match &font.kind {
            Kind::Points(p) => {
                s.charset = p.charset;
                s.sharp = true;
                if !way.whole {
                    s.way.turn = None
                }
                s.times = times(p, high, wide);
                let [x, y] = s.times;
                (s.ascent, s.descent, s.internal, s.external) =
                    (p.ascent * y, (p.high - p.ascent) * y, p.internal * y, p.external * y);
                (s.average, s.largest) = (p.average * x, p.largest * x)
            }
            Kind::Outline(f) => {
                s.sharp |= !smooth(f);
                if a.charset == 1 || !font.has(a.charset) {
                    s.charset =
                        if f.signs { 2 } else { SCRIPTS.iter().map(|x| x.0).find(|c| font.has(*c)).unwrap_or(0) }
                }
                s.measure(f, high, wide, a.listed)
            }
        }
        (s.average, s.largest) = (s.average + bold as i32, s.largest + bold as i32);
        s
    }

    fn measure(&mut self, f: &Face, mut high: f32, wide: f32, listed: bool) {
        let (os2, hhea, head) = (f.table(b"OS/2"), f.table(b"hhea"), f.table(b"head"));
        let em = f.em as f32;
        let line = [i16_at(hhea, 4), -i16_at(hhea, 6)];
        let mut rows = [u16_at(os2, 74) as i32, u16_at(os2, 76) as i32];
        if rows == [0, 0] {
            rows = line
        }
        let [wa, wd] = rows.map(|v| v as f32);
        let all = (wa + wd).max(1.);
        if listed {
            high = near(all * 32. / em) as f32
        }
        let fine = listed || u16_at(head, 16) & 0x10 == 0;
        let ideal = if high > 0. {
            high * em / all
        } else if high == 0. {
            16.
        } else {
            -high
        };
        let part = |v: f32, p: f32| near(v * p / em);
        let p = if fine && high > 0. { ideal } else { ideal.round() }.max(2.);
        let told =
            if listed || !self.way.level { None } else { told_rows(f, if high > 0. { near(high) } else { -near(p) }) };
        let (p, ascent, descent) = match told {
            Some([p, a, d]) if p > 0 => (p as f32, a, d),
            Some([first, ..]) if high > 0. => {
                let h = near(high) as f32;
                (p.min(-first as f32 - 1.).max(2.), near(h * wa / all), near(h * wd / all))
            }
            _ => (p, part(wa, p), part(wd, p)),
        };
        (self.ascent, self.descent) = (ascent, descent);
        let room = |v: f32| (v * p / em + 0.306).floor() as i32 + 1;
        match self.way.turn {
            Some(_) if self.way.level => {}
            Some(_) if self.way.whole => {
                (self.ascent, self.descent) = ((wa * p / em).ceil() as i32, (wd * p / em).ceil() as i32)
            }
            Some([a, ..]) if a.abs() < 1e-4 => (self.ascent, self.descent) = (room(wa), room(wd)),
            Some([_, b, ..]) if b.abs() > 1e-4 => {
                (self.ascent, self.descent) = (room(i16_at(head, 42) as f32), room(-i16_at(head, 38) as f32))
            }
            _ => {}
        }
        let average = i16_at(os2, 2) as f32;
        let across = match wide {
            w if w > 0. && average > 0. => (w * em / average * p / ideal.max(1.)).min(MOST_POINTS),
            _ if self.way.whole => (p * self.way.by[0] / self.way.by[1]).min(MOST_POINTS),
            _ => p,
        };
        self.size = [across, p].map(|v| near(v * 64.).max(1));
        self.internal = near((self.ascent + self.descent) as f32 - p);
        let gap = i16_at(hhea, 8) - (rows[0] + rows[1] - line[0] - line[1]);
        self.external = part(gap.max(0) as f32, p);
        self.average = part(average, across);
        self.largest = part((i16_at(head, 40) - i16_at(head, 36)) as f32, across)
    }

    pub fn high(&self) -> i32 {
        self.ascent + self.descent
    }

    pub fn back(&self, v: i32, way: usize) -> i32 {
        near(v as f32 / self.way.by[way])
    }

    pub fn there(&self, v: i32, way: usize) -> i32 {
        near(v as f32 * self.way.by[way])
    }

    pub fn scaled(&self, v: i32, way: usize) -> f32 {
        self.font.face().map_or(0., |f| v as f32 * self.size[way] as f32 / 64. / f.em as f32)
    }

    fn hinted(&self) -> bool {
        self.way.turn.is_none()
    }

    pub fn signs(&self, t: &[u16]) -> Vec<Sign> {
        let mut out = Vec::with_capacity(t.len());
        while let Some(c) = t.get(out.len()) {
            match t.get(out.len() + 1) {
                Some(l) if c & 0xfc00 == 0xd800 && l & 0xfc00 == 0xdc00 => {
                    out.push(self.sign(0x1_0000 + ((*c as u32 & 0x3ff) << 10 | *l as u32 & 0x3ff)));
                    out.push(Sign::Nothing)
                }
                _ => out.push(self.sign(*c as u32)),
            }
        }
        out
    }

    pub fn sign(&self, c: u32) -> Sign {
        let Some(f) = self.font.face() else { return Sign::Own(c) };
        let mut g = f.glyph(c);
        if g == 0 && f.signs {
            g = f.glyph(char::from_u32(c).map_or(0, ansi) as u32)
        }
        match self.other.as_ref().filter(|_| g == 0 && c >= 0x80) {
            Some(o) => match o.face().map_or(0, |f| f.glyph(c)) {
                0 if matches!(c, 0x2e80..=0x9fff | 0xac00..=0xd7a3 | 0xf900..=0xfaff | 0xff00..=0xff60 | 0x2_0000..=0x3_ffff) => {
                    Sign::Missing
                }
                0 => Sign::Own(0),
                g => Sign::Other(g),
            },
            None => Sign::Own(g),
        }
    }

    pub fn width(&self, s: Sign) -> i32 {
        let w = match s {
            Sign::Own(g) => self.font.advance(g, self.size, self.hinted()) * self.times[0],
            Sign::Other(g) => self.other.as_ref().map_or(0, |f| f.advance(g, self.size, self.hinted())),
            Sign::Missing => (self.size[0] + 32) >> 6,
            Sign::Nothing => 0,
        };
        w + (self.bold && w > 0) as i32
    }

    pub fn steps(&self, t: &[u16], signs: &[Sign]) -> Vec<i32> {
        let [more, count] = self.spaces;
        let room = |k: i64| {
            if count > 0 {
                (2 * more as i64 * k + count as i64).div_euclid(2 * count as i64) as i32
            } else {
                0
            }
        };
        let mut nth = 0;
        let one = |(s, c): (&Sign, &u16)| {
            let mut w = self.width(*s) + if *s == Sign::Nothing { 0 } else { self.extra };
            if *c == 0x20 {
                nth += 1;
                w += room(nth) - room(nth - 1)
            }
            w
        };
        signs.iter().zip(t).map(one).collect()
    }

    pub fn wide(&self, t: &str) -> i32 {
        let t: Vec<u16> = t.encode_utf16().collect();
        self.steps(&t, &self.signs(&t)).iter().fold(0, |a, b| i32::saturating_add(a, *b))
    }

    fn drawn(&self, s: Sign) -> Option<(&Arc<Font>, u32)> {
        match s {
            Sign::Own(g) => Some((&self.font, g)),
            Sign::Other(g) => Some((self.other.as_ref()?, g)),
            Sign::Missing => Some((&self.font, 0)),
            Sign::Nothing => None,
        }
    }

    pub fn mask(&self, s: Sign) -> Arc<Mask> {
        let Some((font, g)) = self.drawn(s) else { return Default::default() };
        if let Kind::Points(p) = &font.kind {
            return Arc::new(self.strike_mask(p, g));
        }
        let points =
            || if self.sharp { hard(&turned(&self.outline(s), [1., 0., 0., -1.])) } else { cover(&self.outline(s)) };
        if self.way.turn.is_some() {
            return Arc::new(points());
        }
        let size = font.size(self.size);
        let key = g | (self.bold as u32) << 31 | (self.lean as u32) << 30 | (self.sharp as u32) << 29;
        if let Some(m) = size.masks.lock().unwrap().get(&key) {
            return m.clone();
        }
        let m = Arc::new(smeared(points(), self.bold));
        let mut all = size.masks.lock().unwrap();
        if all.len() >= MOST_LETTERS {
            all.clear()
        }
        all.insert(key, m.clone());
        m
    }

    fn strike_mask(&self, p: &Strike, c: u32) -> Mask {
        let mut m = if p.drawn() { p.mask(self.font.byte(c), self.times) } else { self.stand_in(p, c) };
        m.top -= self.ascent;
        if self.lean {
            let ([w, h], bottom) = (m.size, m.top + m.size[1] - 1);
            let by = |y: i32| (self.descent - 1 - (m.top + y)).max(0) / 2;
            let more = by(0).max(0);
            let mut new = vec![0; ((w + more) * h) as usize];
            for y in 0..h.min(bottom - m.top + 1) {
                let (from, to) = ((y * w) as usize, (y * (w + more) + by(y)) as usize);
                new[to..to + w as usize].copy_from_slice(&m.cover[from..from + w as usize])
            }
            (m.size[0], m.cover) = (w + more, new)
        }
        smeared(m, self.bold)
    }

    fn stand_in(&self, p: &Strike, c: u32) -> Mask {
        let size = [(p.ascent - p.internal / 2).max(6) * self.times[1] * 64; 2];
        let Some((f, g)) = self.other.as_ref().and_then(|o| Some((o, o.face()?.glyph(c)))) else {
            return Mask::default();
        };
        let (have, want) = (f.advance(g, size, true), p.width(self.font.byte(c)) * self.times[0]);
        let k = if have > want { want as f32 / have as f32 } else { 1. };
        let mut m = cover(&turned(&f.outline(g, size, true), [k, 0., 0., -1.]));
        (m.left, m.top) = (m.left + (want - have).max(0) / 2, m.top + self.ascent);
        m.cover.iter_mut().for_each(|v| *v = if *v > 100 { 255 } else { 0 });
        m
    }

    pub fn outline(&self, s: Sign) -> Outline {
        let Some((font, g)) = self.drawn(s) else { return vec![] };
        let o = font.outline(g, self.size, self.hinted());
        let lean = if self.lean { 0.21 } else { 0. };
        match self.way.turn {
            None => turned(&o, [1., 0., lean, -1.]),
            Some([a, b, c, d]) => turned(&o, [a, b, c + lean * a, d + lean * b]),
        }
    }

    pub fn overhang(&self) -> i32 {
        let more = if self.lean { (self.high() - 1) / 2 } else { 0 } + self.bold as i32;
        if self.font.strike().is_some() {
            more
        } else {
            0
        }
    }

    pub fn metrics(&self) -> Vec<u8> {
        let (x, y) = (|v| self.back(v, 0) as u32, |v| self.back(v, 1) as u32);
        let b = Bytes::new().u32(y(self.high())).u32(y(self.ascent)).u32(y(self.high()).wrapping_sub(y(self.ascent)));
        let b = b.u32(y(self.internal)).u32(y(self.external)).u32(x(self.average)).u32(x(self.largest));
        let b = b.u32(self.weight as u32).u32(x(self.overhang())).u32(96).u32(96);
        let (wide, ansi) = self.chars();
        let b = wide.iter().fold(b, |b, c| b.u16(*c));
        let b = [self.italic, self.lines[0], self.lines[1]].iter().fold(b, |b, v| b.u8(if *v { 0xff } else { 0 }));
        let b = b.u8(self.pitch()).u8(self.charset).to(60).u32(0);
        ansi.iter().fold(b, |b, c| b.u8(*c)).0
    }

    fn chars(&self) -> ([u16; 4], [u8; 4]) {
        let f = match &self.font.kind {
            Kind::Points(s) => {
                let codes = [s.first, s.last, s.default, s.space];
                let wide = |c: u8| callback::ansi_text(&[c]).encode_utf16().next().unwrap_or(0);
                let mut all = codes.map(wide);
                all[1] = (s.first..=s.last).map(wide).max().unwrap_or(0);
                return (all, codes);
            }
            Kind::Outline(f) => f,
        };
        let (first, last) = (u16_at(f.table(b"OS/2"), 64), u16_at(f.table(b"OS/2"), 66));
        let low = (first as u8).saturating_sub(2);
        if f.signs {
            return ([0, last as u16, 0x1f, 0x20], [low, last as u8, 0x1f, 0x20]);
        }
        let (default, space) = if first == 0 { (1, 2) } else { (first - 1, first) };
        ([first, last, default, space].map(|v| v as u16), [low, last.min(0xff) as u8, default as u8, space as u8])
    }

    fn pitch(&self) -> u8 {
        let f = match &self.font.kind {
            Kind::Points(s) => return s.pitch,
            Kind::Outline(f) => f,
        };
        let looks = f.table(b"OS/2").get(32..42).unwrap_or(&[0; 10]);
        match (looks[3], looks[1]) {
            (9, _) if looks[0] == 2 => 0x36,
            (_, 11..) => 0x27,
            (_, 2..) => 0x17,
            _ => 0x07,
        }
    }
}

/// Penalty of a bitmap font for a request, with the weights Microsoft documents for its font mapper.
pub fn cost(p: &Strike, high: f32, wide: f32) -> i32 {
    price(p, near(high), times(p, high, wide)[1])
}

fn price(p: &Strike, high: i32, n: i32) -> i32 {
    let (have, want) = match high {
        0 => (p.high * n, 16),
        h if h > 0 => (p.high * n, h),
        h => ((p.high - p.internal) * n, -h),
    };
    (have - want).abs() * 150 + if have > want { 600 } else { 0 } + if n > 1 { 50 + 20 * n } else { 0 }
}

fn times(p: &Strike, high: f32, wide: f32) -> [i32; 2] {
    let y = (1..=5).min_by_key(|n| price(p, near(high), *n)).unwrap_or(1);
    let x = if wide > 0. { near(wide / p.average.max(1) as f32).clamp(1, 5) } else { y };
    [x, y]
}

pub fn turned(o: &Outline, [a, b, c, d]: [f32; 4]) -> Outline {
    o.iter()
        .map(|l| l.iter().map(|p| Point { x: p.x * a + p.y * c, y: p.x * b + p.y * d, on: p.on }).collect())
        .collect()
}

fn smeared(m: Mask, bold: bool) -> Mask {
    if !bold || m.cover.is_empty() {
        return m;
    }
    let w = m.size[0] as usize;
    let mut cover = Vec::with_capacity(m.cover.len() + m.size[1] as usize);
    for r in m.cover.chunks_exact(w) {
        cover.extend((0..=w).map(|x| r.get(x).copied().unwrap_or(0).max(if x > 0 { r[x - 1] } else { 0 })))
    }
    Mask { size: [m.size[0] + 1, m.size[1]], cover, ..m }
}
