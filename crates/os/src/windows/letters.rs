//! Font and text queries of GDI. The fonts are in [`shelf`], their metrics in [`font`], and text
//! drawing in [`typeset`].

use super::font::{self, Font, Kind, Shape, Sign};
use super::gdi::{self, attr, make, Dc, Look, Thing, FONT};
use super::raster::letter::{cover, i16_at, u16_at, Face, Outline, Point};
use super::raster::points::Strike;
use super::raster::sharp::{black_box, hard};
use super::scale::{Map, NONE};
use super::*;

const FAILED: u64 = u32::MAX as u64;

impl Windows {
    pub fn shape(&mut self, m: &mut Machine, dc: u64) -> Result<Shape, Out> {
        let d = self.need_dc(m, dc)?;
        let a = Look::read(m, &d)?;
        Ok(self.shape_in(m, &d, &a, a.n(attr::FONT)))
    }

    pub fn screen_font(&mut self, m: &mut Machine, h: u32) -> Shape {
        let f = self.log_font(h).unwrap_or_else(|| font::stock(13).into());
        self.font_for(m, &f, &[16., 0., 0., 16.], false, false)
    }

    pub fn look_font(&mut self, m: &mut Machine, bold: bool) -> Shape {
        self.font_for(m, &setting::log_font(bold), &[16., 0., 0., 16.], false, false)
    }

    pub fn shape_in(&mut self, m: &mut Machine, d: &Dc, a: &Look, h: u32) -> Shape {
        let f = self.log_font(h).unwrap_or_else(|| font::stock(13).into());
        let few = self.kind_of_dc(d).bits < 16;
        let (mut form, mut whole) = (Map::new(a, &d.world).m, a.n(attr::MODE) == 2);
        if !whole && (d.world != NONE || d.scale != [0.; 2]) {
            let [x, .., y] = Map::new(a, &NONE).m;
            let dense = |k: usize| d.scale[k] * [user::WIDTH, user::HEIGHT][k] as f32 / gdi::MILLIMETRES[k] as f32;
            let wide = if d.scale.contains(&0.) { y.abs() } else { x.abs() * dense(1) / dense(0) };
            let to = d.world;
            (form, whole) = ([wide * to[0], wide * to[1], y.abs() * to[2], y.abs() * to[3]], true)
        }
        let mut s = self.font_for(m, &f, &form, whole, few);
        s.extra = s.there(a.n(attr::EXTRA) as i32, 0);
        s.spaces = [s.there(a.n(attr::JUSTIFY) as i32, 0), a.n(attr::JUSTIFY + 4) as i32];
        s
    }
}

fn zero(_: &mut Windows, _: &mut Machine, _: &A) -> R {
    Err(Out::Raw(0))
}

fn characters(n: u64) -> Result<usize, Out> {
    let n = n as u32 as usize;
    if n > 1 << 20 {
        return Err(Out::Raw(0));
    }
    Ok(n)
}

fn text(m: &mut Machine, at: u64, n: usize) -> Result<Vec<u16>, Out> {
    Ok(m.cpu.read_vec(at, n * 2)?.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect())
}

pub fn signs(s: &Shape, t: &[u16], glyphs: bool) -> Vec<Sign> {
    if glyphs {
        t.iter().map(|g| Sign::Own(*g as u32)).collect()
    } else {
        s.signs(t)
    }
}

fn ends(s: &Shape, t: &[u16], glyphs: bool) -> Vec<i32> {
    let mut at = 0;
    let steps = s.steps(t, &signs(s, t, glyphs));
    steps.iter().map(|w| (at += w, at).1).collect()
}

fn size_of(s: &Shape, wide: i32) -> Vec<u8> {
    Bytes::new().u32(s.back(wide, 0) as u32).u32(s.back(s.high(), 1) as u32).0
}

pub const CALLS: &[(&str, Call)] = &[
    ("GdiHfontCreate", |w, m, a| {
        let n = (a[1] as u32 as usize).min(font::LEN);
        let mut b = m.cpu.read_vec(a[0], n)?;
        b.resize(font::LEN, 0);
        make(w, m, FONT, Thing::Font(b.into()))
    }),
    ("GdiGetTextMetricsW", |w, m, a| {
        let b = w.shape(m, a[0])?.metrics();
        m.cpu.write(a[1], &b[..b.len().min(a[2] as u32 as usize)])?;
        Err(Out::Raw(1))
    }),
    ("GdiGetTextExtent", |w, m, a| {
        let s = w.shape(m, a[0])?;
        let n = characters(a[2])?;
        let t = text(m, a[1], n)?;
        let mut wide = ends(&s, &t, a[4] & 2 != 0).last().copied().unwrap_or(0);
        if a[4] & 1 != 0 {
            wide += s.overhang()
        }
        m.cpu.write(a[3], &if n == 0 { vec![0; 8] } else { size_of(&s, wide) })?;
        Err(Out::Raw(1))
    }),
    ("GdiGetTextExtentExW", |w, m, a| {
        let s = w.shape(m, a[0])?;
        let n = characters(a[2])?;
        let t = text(m, a[1], n)?;
        let ends = ends(&s, &t, a[7] & 3 != 0);
        let told: Vec<i32> = ends.iter().map(|e| s.back(*e, 0)).collect();
        let fit =
            if a[3] as u32 == u32::MAX { told.len() } else { told.iter().take_while(|e| **e <= a[3] as i32).count() };
        if a[4] != 0 {
            m.cpu.write_u32(a[4], fit as u32)?
        }
        if a[5] != 0 {
            let n = if a[4] != 0 { fit } else { told.len() };
            let b: Vec<u8> = told[..n].iter().flat_map(|e| e.to_le_bytes()).collect();
            m.cpu.write(a[5], &b)?
        }
        m.cpu.write(a[6], &size_of(&s, ends.last().copied().unwrap_or(0)))?;
        Err(Out::Raw(1))
    }),
    ("GdiGetCharWidthW", |w, m, a| {
        let s = w.shape(m, a[0])?;
        let put = |v: i32| if a[4] & 2 != 0 { s.back(v, 0) as u32 } else { (v as f32 / s.way.by[0] / 16.).to_bits() };
        let b = some_signs(m, &s, a, a[4] & 8 != 0)?.iter().fold(Bytes::new(), |b, c| b.u32(put(s.width(*c))));
        m.cpu.write(a[5], &b.0)?;
        Err(Out::Raw(1))
    }),
    ("GdiGetCharABCWidthsW", |w, m, a| {
        let s = w.shape(m, a[0])?;
        let whole = a[4] & 1 != 0;
        let put = |v: i32| if whole { s.back(v, 0) as u32 } else { (v as f32 / s.way.by[0]).to_bits() };
        let mut b = Bytes::new();
        for c in some_signs(m, &s, a, a[4] & 2 != 0)? {
            let all = s.width(c);
            let points = || {
                touched(&font::turned(&s.outline(c), DOWN), s.sharp).map_or([0, 1], |b| [b[0], b[2] + s.bold as i32])
            };
            let [l, r] = if s.font.strike().is_some() { [0, all] } else { points() };
            b = b.u32(put(l)).u32(put(r - l)).u32(put(all - r))
        }
        m.cpu.write(a[5], &b.0)?;
        Err(Out::Raw(1))
    }),
    ("GdiGetCharWidthInfo", |w, m, a| {
        let s = w.shape(m, a[0])?;
        let v = s.font.face().map_or([0; 3], |f| {
            let t = f.table(b"hhea");
            let least = f
                .table(b"hmtx")
                .chunks_exact(4)
                .take(u16_at(t, 34) as usize)
                .map(|c| u16_at(c, 0) as i32)
                .filter(|v| *v > 0)
                .min();
            [i16_at(t, 12), i16_at(t, 14), least.unwrap_or(0)].map(|v| s.back(s.scaled(v, 0).round() as i32, 0))
        });
        m.cpu.write(a[1], &v.iter().fold(Bytes::new(), |b, v| b.u32(*v as u32)).0)?;
        Err(Out::Raw(1))
    }),
    ("GdiGetWidthTable", |_, _, _| Err(Out::Raw(FAILED))),
    ("GdiGetTextFaceW", |w, m, a| {
        let mut b = to_wide(&w.shape(m, a[0])?.name);
        b.extend([0, 0]);
        if a[2] == 0 {
            return Err(Out::Raw(b.len() as u64 / 2));
        }
        let n = b.len().min(a[1] as u32 as usize * 2);
        m.cpu.write(a[2], &b[..n])?;
        if n >= 2 && n < b.len() {
            m.cpu.write(a[2] + n as u64 - 2, &[0, 0])?
        }
        Err(Out::Raw(n as u64 / 2))
    }),
    ("GdiGetGlyphIndicesW", |w, m, a| {
        let s = w.shape(m, a[0])?;
        let n = characters(a[2])?;
        if a[3] != 0 {
            let lacks = if a[4] & 1 != 0 { 0xffff } else { 0 };
            let of = |c: u32| match &s.font.kind {
                Kind::Points(p) if s.font.byte(c) == p.default && c != p.default as u32 => lacks.max(p.default as u32),
                Kind::Points(_) => c,
                Kind::Outline(_) => match s.sign(c) {
                    Sign::Own(g) if g != 0 => g,
                    _ => lacks,
                },
            };
            let b: Vec<u8> = text(m, a[1], n)?.iter().flat_map(|c| (of(*c as u32) as u16).to_le_bytes()).collect();
            m.cpu.write(a[3], &b)?
        }
        Err(Out::Raw(n as u64))
    }),
    ("GdiGetTextCharsetInfo", |w, m, a| {
        let s = w.shape(m, a[0])?;
        if a[1] != 0 {
            m.cpu.write(a[1], &shelf::signature(&s.font))?
        }
        Err(Out::Raw(s.charset as u64))
    }),
    ("GdiGetCharSet", |_, _, _| Err(Out::Raw(1252))),
    ("GdiGetRealizationInfo", |w, m, a| {
        let s = w.shape(m, a[0])?;
        let len = m.cpu.read_u32(a[1])? as usize;
        if ![0x10, 0x18, 0x32c].contains(&len) {
            return Err(Out::Raw(0));
        }
        let id = w.fonts(m).iter().position(|f| Arc::ptr_eq(f, &s.font)).unwrap_or(0) as u32;
        let kind = if s.font.face().is_some() { 0x103 } else { 0x101 };
        let made = s.bold as u32 | (s.lean as u32) << 1;
        let what =
            [id as i32, s.size[0], s.size[1], s.times[0], s.times[1], s.ascent, s.descent, made as i32, s.sharp as i32];
        let turn = s.way.turn.unwrap_or_default().map(|v| (v * 65536.) as i32);
        let number = what
            .iter()
            .chain(&turn)
            .fold(0x811c_9dc5u32, |n, v| (n ^ *v as u32).wrapping_mul(0x0100_0193).rotate_left(5));
        let b =
            Bytes::new().u32(len as u32).u32(kind).u32(number.max(1)).u32(FILE | id).u32(1).u32(made << 16).to(0x32c);
        m.cpu.write(a[1], &b.0[..len])?;
        Err(Out::Raw(1))
    }),
    ("GdiGetFontFileInfo", |w, m, a| {
        let Some(f) = file(w, m, a[0]) else { return station::fail(w, m, station::INVALID_PARAMETER) };
        let len = f.face().map_or(0, |f| f.data.len());
        let b = Bytes::new().u64(0).u64(len as u64).raw(&to_wide(&f.path)).u16(0).0;
        if a[4] != 0 {
            m.cpu.write_u64(a[4], b.len() as u64)?
        }
        if (a[3] as usize) < b.len() {
            return station::fail(w, m, station::NO_ROOM);
        }
        m.cpu.write(a[2], &b)?;
        Err(Out::Raw(1))
    }),
    ("GdiGetFontFileData", |w, m, a| {
        let Some(f) = file(w, m, a[0]) else { return station::fail(w, m, station::INVALID_PARAMETER) };
        let (from, len) = (m.cpu.read_u64(a[2])?, a[4]);
        let part = f.face().and_then(|f| f.data.get(from as usize..from.checked_add(len)? as usize));
        let Some(b) = part else { return station::fail(w, m, station::INVALID_PARAMETER) };
        m.cpu.write(a[3], b)?;
        Err(Out::Raw(1))
    }),
    ("GdiGetOutlineTextMetricsInternalW", outline_metrics),
    ("GdiGetFontData", |w, m, a| {
        let s = w.shape(m, a[0])?;
        let Some(f) = s.font.face() else { return Err(Out::Raw(FAILED)) };
        let name = (a[1] as u32).to_le_bytes();
        let b = match &name {
            [0, 0, 0, 0] => &f.data[..],
            b"ttcf" if f.data.starts_with(b"ttcf") => &f.data[..],
            _ => f.table(&name),
        };
        let Some(b) = b.get(a[2] as u32 as usize..).filter(|b| !b.is_empty()) else { return Err(Out::Raw(FAILED)) };
        if a[3] == 0 || a[4] as u32 == 0 {
            return Err(Out::Raw(b.len() as u64));
        }
        let n = b.len().min(a[4] as u32 as usize);
        m.cpu.write(a[3], &b[..n])?;
        Err(Out::Raw(n as u64))
    }),
    ("GdiGetGlyphOutline", glyph_outline),
    ("GdiGetKerningPairs", |w, m, a| {
        let s = w.shape(m, a[0])?;
        let mut b = Bytes::new();
        let mut n = 0;
        for (x, y, v) in s.font.face().map_or(vec![], |f| f.pairs()) {
            if let (Some(x), Some(y)) = (s.font.char_of(x), s.font.char_of(y)) {
                b = b.u16(x as u16).u16(y as u16).u32(s.back(s.scaled(v, 0).round() as i32, 0) as u32);
                n += 1
            }
        }
        if a[2] != 0 {
            n = n.min(a[1] as u32 as u64);
            m.cpu.write(a[2], &b.0[..n as usize * 8])?
        }
        Err(Out::Raw(n))
    }),
    ("GdiGetFontUnicodeRanges", |w, m, a| {
        let s = w.shape(m, a[0])?;
        let r = match &s.font.kind {
            Kind::Outline(f) => f.ranges(),
            Kind::Points(p) => {
                let all = (p.first..=p.last)
                    .filter_map(|c| callback::ansi_text(&[c]).chars().next())
                    .map(|c| c as u32)
                    .collect::<BTreeSet<_>>();
                all.into_iter().fold(vec![], |mut l: Vec<[u32; 2]>, c| {
                    match l.last_mut() {
                        Some(x) if x[1] + 1 == c => x[1] = c,
                        _ => l.push([c, c]),
                    }
                    l
                })
            }
        };
        let len = 16 + r.len() * 4;
        if a[1] != 0 {
            let all: u32 = r.iter().map(|r| r[1] - r[0] + 1).sum();
            let b = Bytes::new().u32(len as u32).u32(0).u32(all).u32(r.len() as u32);
            m.cpu.write(a[1], &r.iter().fold(b, |b, r| b.u16(r[0] as u16).u16((r[1] - r[0] + 1) as u16)).0)?
        }
        Err(Out::Raw(len as u64))
    }),
    ("GdiQueryFontAssocInfo", zero),
    ("GdiAnyLinkedFonts", zero),
    ("GdiFontIsLinked", zero),
    ("GdiSetFontEnumeration", zero),
    ("GdiGetRasterizerCaps", |_, m, a| {
        let b = Bytes::new().u16(6).u16(3).u16(0x409).0;
        m.cpu.write(a[0], &b[..b.len().min(a[1] as u32 as usize)])?;
        Err(Out::Raw(1))
    }),
    ("GdiGetCharacterPlacementW", |w, m, a| {
        let s = w.shape(m, a[0])?;
        let t = text(m, a[1], characters(a[2])?)?;
        let signs = s.signs(&t);
        let ends = ends(&s, &t, false);
        let told: Vec<i32> = ends.iter().map(|e| s.back(*e, 0)).collect();
        let fit = if a[5] & 0x10_0000 != 0 { told.iter().take_while(|e| **e <= a[3] as i32).count() } else { t.len() };
        if a[4] != 0 {
            let r = m.cpu.read_vec(a[4], 64)?;
            let at = |i: usize| gdi::get32(&r, i) as u64 | (gdi::get32(&r, i + 4) as u64) << 32;
            let n = fit.min(gdi::get32(&r, 56) as usize);
            let before = |i: usize| if i == 0 { 0 } else { told[i - 1] };
            let glyph = |i: usize| match signs[i] {
                Sign::Own(g) => g as u16,
                _ => 0,
            };
            let each = |f: &dyn Fn(usize) -> Vec<u8>| (0..n).flat_map(f).collect::<Vec<u8>>();
            let lists = [
                each(&|i| t[i].to_le_bytes().to_vec()),
                each(&|i| (i as u32).to_le_bytes().to_vec()),
                each(&|i| (told[i] - before(i)).to_le_bytes().to_vec()),
                each(&|i| before(i).to_le_bytes().to_vec()),
                vec![1; n],
                each(&|i| glyph(i).to_le_bytes().to_vec()),
            ];
            for (i, b) in lists.iter().enumerate().filter(|(i, _)| at(8 + i * 8) != 0) {
                m.cpu.write(at(8 + i * 8), b)?
            }
            m.cpu.write(a[4] + 56, &Bytes::new().u32(n as u32).u32(fit as u32).0)?
        }
        let wide = if fit == 0 { 0 } else { told[fit - 1] };
        Err(Out::Raw((s.back(s.high(), 1) as u32 as u64 & 0xffff) << 16 | wide as u32 as u64 & 0xffff))
    }),
    ("GdiExtTextOutW", |w, m, a| {
        w.need_dc(m, a[0])?;
        w.draws(m, "GdiExtTextOutW", a)?;
        Err(Out::Raw(1))
    }),
    ("GdiPolyTextOutW", |w, m, a| {
        w.need_dc(m, a[0])?;
        w.draws(m, "GdiPolyTextOutW", a)?;
        Err(Out::Raw(1))
    }),
];

const FILE: u32 = 0x6100_0000;
fn file(w: &mut Windows, m: &mut Machine, id: u64) -> Option<Arc<Font>> {
    w.fonts(m).get((id as u32 ^ FILE) as usize).filter(|f| f.face().is_some()).cloned()
}

fn some_signs(m: &mut Machine, s: &Shape, a: &A, glyphs: bool) -> Result<Vec<Sign>, Out> {
    let n = characters(a[2])?;
    let t = if a[3] != 0 {
        text(m, a[3], n)?
    } else {
        (0..n as u32).map(|i| (a[1] as u32).wrapping_add(i) as u16).collect()
    };
    let one = |c: &u16| if glyphs { Sign::Own(*c as u32) } else { s.sign(*c as u32) };
    Ok(t.iter().map(one).collect())
}

const DOWN: [f32; 4] = [1., 0., 0., -1.];
fn touched(o: &Outline, sharp: bool) -> Option<[i32; 4]> {
    if sharp {
        return black_box(o);
    }
    let all = || o.iter().filter(|c| c.len() > 1).flatten();
    all().next()?;
    let low = |f: fn(&Point) -> f32| (all().map(f).fold(f32::MAX, f32::min) + 3. / 64.).floor() as i32;
    let high = |f: fn(&Point) -> f32| (all().map(f).fold(f32::MIN, f32::max) - 3. / 64.).ceil() as i32;
    let [l, b] = [low(|p| p.x), low(|p| p.y)];
    Some([l, b, high(|p| p.x).max(l.saturating_add(1)), high(|p| p.y).max(b.saturating_add(1))])
}

fn outline_metrics(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    const HEAD: usize = 0xe8;
    let s = w.shape(m, a[0])?;
    let names = match s.font.face() {
        Some(f) => [f.name(1), f.name(4), f.name(2), f.name(3)],
        None => [s.name.clone(), s.name.clone(), String::new(), String::new()],
    };
    let total = HEAD + names.iter().map(|n| to_wide(n).len() + 2).sum::<usize>();
    let metrics = s.metrics();
    if a[3] != 0 {
        let ansi = HEAD + names.iter().map(|n| callback::to_ansi(n).len() + 1).sum::<usize>();
        m.cpu.write(a[3], &Bytes::new().u32(ansi as u32).raw(&metrics[64..68]).0)?
    }
    if a[2] == 0 {
        return Err(Out::Raw(total as u64));
    }
    let mut b = match &s.font.kind {
        Kind::Outline(f) => outline_numbers(&s, f, &metrics, total),
        Kind::Points(p) => point_numbers(&s, p, &metrics, total),
    };
    let mut at = HEAD;
    for n in &names {
        b = b.u64(at as u64);
        at += to_wide(n).len() + 2
    }
    let b = names.iter().fold(b, |b, n| b.raw(&to_wide(n)).u16(0)).0;
    let n = b.len().min(a[1] as u32 as usize);
    m.cpu.write(a[2], &b[..n])?;
    Err(Out::Raw(n as u64))
}

fn point_numbers(s: &Shape, p: &Strike, metrics: &[u8], total: usize) -> Bytes {
    let (x, y) = (|v: i32| s.back(v, 0) as u32, |v: i32| s.back(v, 1) as u32);
    let (n, em) = (s.times[1], p.high - p.internal);
    // PANOSE family, serif style, weight and proportion
    let weight = if p.weight > 550 { 8 } else { 5 };
    let look = match p.pitch {
        v if v & 1 == 0 => [4, 0, weight, 9],
        v if v & 0xf0 == 0x10 => [4, 0, weight, 0],
        _ => [2, 11, weight, 0],
    };
    let b = Bytes::new().u32(total as u32).raw(&metrics[..60]).u8(0).raw(&look).to(76);
    let (up, down) = (y(s.ascent), y(-s.descent));
    let b = b.u32((s.weight > 550) as u32 * 0x20 | s.italic as u32).u32(0).u32(1).u32(0).u32(0).u32(em as u32);
    let b = b.u32(up).u32(down).u32(0).u32(y(em / 2 * n)).u32(y(em / 4 * n));
    let b = b.u32(0).u32(up).u32(x(p.largest * s.times[0])).u32(down).u32(up).u32(down).to(184);
    let [[below, thick], [through, _]] = typeset::marks(s);
    b.u32(y(thick)).u32(y(-through)).u32(y(thick)).u32(y(-below))
}

fn outline_numbers(s: &Shape, f: &Face, metrics: &[u8], total: usize) -> Bytes {
    let (os2, post, hhea, head) = (f.table(b"OS/2"), f.table(b"post"), f.table(b"hhea"), f.table(b"head"));
    let x = |v: i32| s.back(s.scaled(v, 0).round() as i32, 0) as u32;
    let y = |v: i32| s.back(s.scaled(v, 1).round() as i32, 1) as u32;
    let of = |t: &[u8], i: usize| i16_at(t, i);
    let made = s.bold as u32 * 0x20 | s.lean as u32;
    let kind = u16_at(os2, 62) & if made != 0 { !0x40 } else { !0 } | made;
    let part = |n: i32| s.back((s.size[1] + 32 * n) / (64 * n), 1) as u32;
    let b = Bytes::new().u32(total as u32).raw(&metrics[..60]).u8(0).raw(os2.get(32..42).unwrap_or(&[0; 10])).to(76);
    let b = b.u32(kind).u32(u16_at(os2, 8)).u32(of(hhea, 18) as u32).u32(of(hhea, 20) as u32);
    let b = b
        .u32((i16_at(post, 4) * 10) as u32)
        .u32(f.em as u32)
        .u32(y(of(os2, 68)))
        .u32(y(of(os2, 70)))
        .u32(y(of(os2, 72)));
    let b = b.u32(part(2)).u32(part(4));
    let b = b.u32(x(of(head, 36))).u32(y(of(head, 42))).u32(x(of(head, 40))).u32(y(of(head, 38)));
    let b = b.u32(y(of(hhea, 4))).u32(y(of(hhea, 6))).u32(y(of(hhea, 8))).u32(u16_at(head, 46));
    let b = b.u32(x(of(os2, 10))).u32(y(of(os2, 12))).u32(x(of(os2, 14))).u32(y(of(os2, 16)));
    let b = b.u32(x(of(os2, 18))).u32(y(of(os2, 20))).u32(x(of(os2, 22))).u32(y(of(os2, 24)));
    b.u32(y(of(os2, 26))).u32(y(of(os2, 28))).u32(y(of(post, 10))).u32(y(of(post, 8)))
}

fn fixed(v: f32) -> u32 {
    (v as f64 * 65536.).round() as i64 as u32
}

/// Implements `GetGlyphOutline`. Formats: 0 metrics, 1 bitmap, 2 native outline, 3 cubic curves, 4
/// to 6 gray levels, plus 0x80 for a glyph index and 0x100 for unhinted.
fn glyph_outline(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let mut s = w.shape(m, a[0])?;
    let (format, room) = (a[2] as u32, a[4] as u32 as usize);
    if s.font.face().is_none() || format & 0x7f > 6 {
        return Err(Out::Raw(FAILED));
    }
    let b = m.cpu.read_vec(a[6], 16)?;
    let [m11, m12, m21, m22] = [0, 4, 8, 12].map(|i| gdi::get32(&b, i) as i32 as f32 / 65536.);
    let c = if format & 0x80 != 0 { Sign::Own(a[1] as u32) } else { s.sign(a[1] as u32) };
    if format & 0x100 != 0 {
        s.way.turn = Some(s.way.turn.unwrap_or([1., 0., 0., -1.]))
    }
    let o = font::turned(&s.outline(c), [m11, m12, -m21, -m22]);
    let ink = touched(&o, !matches!(format & 0x7f, 4..=6));
    let [l, bottom, r, top] = ink.unwrap_or([0, -1, 1, 0]);
    let (wide, high) = ((r - l) as usize, (top - bottom) as usize);
    let step = s.width(c) as f32;
    let e = s.way.turn.map_or([1., 0.], |t| [t[0], -t[1]]);
    let cell = [step * (e[0] * m11 + e[1] * m21), step * (e[0] * m12 + e[1] * m22)].map(|v| v.round() as i32 as u16);
    let g = Bytes::new().u32(wide as u32).u32(high as u32).u32(l as u32).u32(top as u32).u16(cell[0]).u16(cell[1]);
    m.cpu.write(a[3], &g.0)?;
    let out = match format & 0x7f {
        0 => return Err(Out::Raw((16 + wide.div_ceil(8) as u64 * high as u64).next_multiple_of(4))),
        _ if ink.is_none() => return Err(Out::Raw(0)),
        2 | 3 => polygons(&o, format & 0x7f == 3),
        f => {
            let row = if f == 1 { wide.div_ceil(32) * 4 } else { wide.next_multiple_of(4) };
            if wide.saturating_mul(high) > 1 << 26 {
                return Err(Out::Raw(FAILED));
            }
            let mask = if f == 1 { hard(&o) } else { cover(&font::turned(&o, DOWN)) };
            let mut out = vec![0; row * high];
            for (i, v) in mask.cover.iter().enumerate() {
                let (x, y) = (i as i32 % mask.size[0] + mask.left - l, i as i32 / mask.size[0] + mask.top + top);
                if !(0..wide as i32).contains(&x) || !(0..high as i32).contains(&y) {
                    continue;
                }
                let (at, x) = (y as usize * row, x as usize);
                match f {
                    1 => out[at + x / 8] |= ((*v != 0) as u8) << (7 - x % 8),
                    f => out[at + x] = ((*v as u32 * [4, 16, 64][f as usize - 4] + 127) / 255) as u8,
                }
            }
            out
        }
    };
    if a[5] == 0 || room == 0 {
        return Err(Out::Raw(out.len() as u64));
    }
    if room < out.len() {
        return Err(Out::Raw(FAILED));
    }
    m.cpu.write(a[5], &out)?;
    Err(Out::Raw(out.len() as u64))
}

fn polygons(o: &Outline, cubic: bool) -> Vec<u8> {
    let mut out = vec![];
    for c in o.iter().filter(|c| c.len() > 1) {
        let n = c.len();
        let mid = |i: usize, k: usize| [(c[i].x + c[k].x) / 2., (c[i].y + c[k].y) / 2.];
        let first = c.iter().position(|p| p.on);
        let start = first.map_or_else(|| mid(n - 1, 0), |i| [c[i].x, c[i].y]);
        let put = |b: Bytes, p: [f32; 2]| b.u32(fixed(p[0])).u32(fixed(p[1]));
        // runs of one type: 1 lines, 2 quadratic, 3 cubic curves; a curve that ends on an outline
        // point forms its own run
        let mut parts: Vec<(u16, Vec<[f32; 2]>)> = vec![];
        let mut done = true;
        let mut add = |kind: u16, p: &[[f32; 2]], ends: bool| {
            match parts.last_mut() {
                Some(l) if l.0 == kind && (kind == 1 || !done) => l.1.extend(p),
                _ => parts.push((kind, p.to_vec())),
            }
            done = ends
        };
        let from = first.map_or(0, |i| i + 1);
        let count = if first.is_some() { n - 1 } else { n };
        let mut at = start;
        for k in 0..count {
            let i = (from + k) % n;
            let p = [c[i].x, c[i].y];
            if c[i].on {
                if k == 0 || c[(i + n - 1) % n].on {
                    add(1, &[p], true)
                }
                at = p;
                continue;
            }
            // a quadratic curve ends at the next on-curve point, or halfway between two control
            // points
            let next = (i + 1) % n;
            let last = k + 1 == count;
            let ends = last || c[next].on;
            let end = if last {
                start
            } else if ends {
                [c[next].x, c[next].y]
            } else {
                mid(i, next)
            };
            if cubic {
                let third = |q: [f32; 2]| [0, 1].map(|j| q[j] + (p[j] - q[j]) * 2. / 3.);
                add(3, &[third(at), third(end), end], ends)
            } else if ends {
                add(2, &[p, end], true)
            } else {
                add(2, &[p], false)
            }
            at = end
        }
        let mut b = put(Bytes::new().u32(0).u32(24), start);
        for (kind, p) in &parts {
            b = p.iter().fold(b.u16(*kind).u16(p.len() as u16), |b, p| put(b, *p))
        }
        let len = b.0.len() as u32;
        b.put32(0, len);
        out.extend(b.0)
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outlines_for_programs() {
        let o = |p: &[[f32; 3]]| vec![p.iter().map(|p| Point { x: p[0], y: p[1], on: p[2] != 0. }).collect()];
        let b = polygons(&o(&[[0., 0., 1.], [2., 0., 1.], [2., 2., 0.]]), false);
        assert_eq!((b.len(), b[0], b[4]), (16 + 12 + 20, 48, 24));
        assert_eq!((b[16], b[18], b[28], b[30]), (1, 1, 2, 2));
        let b = polygons(&o(&[[0., 0., 0.], [2., 0., 0.], [2., 2., 0.]]), true);
        assert_eq!((b.len(), b[16], b[18]), (16 + 4 + 72, 3, 9));
        assert_eq!(fixed(-0.5), 0xffff_8000);
        assert_eq!(touched(&o(&[[0.5, -1.5, 1.], [2., 3.25, 1.]]), false), Some([0, -2, 2, 4]));
        assert_eq!(touched(&o(&[[0.5, -1.5, 1.], [2., 3.25, 1.]]), true), Some([0, -2, 2, 3]));
    }
}
