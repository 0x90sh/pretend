//! The fonts of the machine: installed ones and those that programs add, matching a request to one
//! of them, and enumeration.

use super::font::{self, Ask, Font, Kind, Shape, Way, SCRIPTS};
use super::raster::letter::{i16_at, u16_at};
use super::raster::points::Strike;
use super::*;
use crate::vfs::Data;
use pretend_keep::Keep;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

#[derive(Clone, Default, Keep)]
pub struct Fonts {
    added: BTreeMap<u32, Added>,
    next: u32,
    changes: u32,
    shelf: Shelf,
}

#[derive(Clone, Keep)]
struct Added {
    pid: Option<u32>,
    path: Arc<str>,
    data: Arc<[u8]>,
    listed: bool,
}

/// All fonts read so far, with the owning process of private ones. Not part of a saved state; they
/// are read again.
#[derive(Clone, Default)]
struct Shelf(Option<Arc<Vec<Place>>>);
struct Place {
    pid: Option<u32>,
    listed: bool,
    font: Arc<Font>,
}

impl pretend_keep::State for Shelf {
    fn put(&self, _: &mut pretend_keep::Out) {}
    fn get(_: &mut pretend_keep::In) -> Result<Self, pretend_keep::Bad> {
        Ok(Shelf(None))
    }
}

const FOLDER: &str = "C:\\Windows\\Fonts";
const LARGEST: usize = 64 << 20;

const OTHER: &[(&str, &str)] = &[
    ("MS Shell Dlg", "Microsoft Sans Serif"),
    ("MS Shell Dlg 2", "Tahoma"),
    ("Helv", "MS Sans Serif"),
    ("Helvetica", "Arial"),
    ("Times", "Times New Roman"),
    ("Tms Rmn", "MS Serif"),
];

const INSTEAD: &[(&str, &str)] =
    &[("MS Sans Serif", "Microsoft Sans Serif"), ("MS Serif", "Times New Roman"), ("Small Fonts", "Arial")];
const HELPED: &[&str] = &["Segoe UI", "Tahoma", "Microsoft Sans Serif"];

fn same(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Metrics of the bitmap fonts every Windows has: name, size, height, ascent, internal and external
/// leading, average and maximum width, weight, pitch, then the widths of U+0020 to U+007E and U+00A0
/// to U+00FF.
fn described() -> &'static [Arc<Font>] {
    static ALL: OnceLock<Vec<Arc<Font>>> = OnceLock::new();
    ALL.get_or_init(|| {
        let one = |l: &str| {
            let mut p = l.split('|');
            let name = p.next()?;
            let mut numbers =
                || -> Vec<i32> { p.next().unwrap_or("").split(' ').filter_map(|x| x.parse().ok()).collect() };
            let (n, mut widths, latin) = (numbers(), numbers(), numbers());
            widths.resize(0x80, *n.get(5)?);
            widths.extend(latin);
            Some(Arc::new(Font::new(Kind::Points(Strike::described(name, n.get(1..9)?, widths)), "")))
        };
        include_str!("fonts.txt").lines().filter_map(one).collect()
    })
}

pub fn system_font() -> Shape {
    Shape::new(described()[0].clone(), None, "System".into(), &Ask::new(&font::stock(13)), Way::PLAIN)
}

fn known(path: &PathBuf, name: &str) -> Vec<Arc<Font>> {
    static KNOWN: Mutex<BTreeMap<PathBuf, Vec<Arc<Font>>>> = Mutex::new(BTreeMap::new());
    let mut all = KNOWN.lock().unwrap();
    if let Some(f) = all.get(path) {
        return f.clone();
    }
    let b = std::fs::read(path).unwrap_or_default();
    let f: Vec<_> = Font::read(&b, name).into_iter().map(Arc::new).collect();
    all.insert(path.clone(), f.clone());
    f
}

pub fn choose(list: &[Arc<Font>], a: &Ask, way: Way) -> Shape {
    let of = |n: &str| -> Vec<Arc<Font>> { list.iter().filter(|f| same(&f.family, n)).cloned().collect() };
    let asked = a.name.trim_start_matches('@');
    let mut real = OTHER.iter().find(|o| same(o.0, asked)).map(|o| o.1);
    let mut found = of(real.unwrap_or(asked));
    if found.is_empty() {
        if let Some(i) = INSTEAD.iter().find(|i| same(i.0, real.unwrap_or(asked))) {
            (real, found) = (Some(i.1), of(i.1))
        }
    }
    if found.is_empty() && !asked.is_empty() {
        let whole = list.iter().find(|f| f.face().is_some_and(|x| same(&x.name(4), asked)));
        found = whole.map_or(vec![], |f| of(&f.family))
    }
    let signs = found.first().is_some_and(|f| f.has(2));
    let fits = |f: &Arc<Font>| f.has(a.charset) && (way.turn.is_none() || !way.whole || f.face().is_some());
    found.retain(fits);
    let mut name = if real.is_some() && !found.is_empty() { Some(a.name.clone()) } else { None };
    if found.is_empty() {
        let usual: &[&str] = match a.charset {
            2 => &["Wingdings", "Symbol", "Marlett"],
            0 if signs && !a.sharp => &["MS Sans Serif", "Arial"],
            _ => match (a.pitch & 3, a.pitch & 0xf0) {
                (1, _) | (_, 0x30) => &["Courier New", "Arial"],
                (_, 0x10) => &["Times New Roman", "Arial"],
                _ => &["Arial"],
            },
        };
        found = usual
            .iter()
            .map(|n| of(n).into_iter().filter(fits).collect::<Vec<_>>())
            .find(|f| !f.is_empty())
            .unwrap_or_default();
        name = None
    }
    if found.is_empty() {
        let any = ["Arial", "System"].iter().map(|n| of(n)).find(|f| !f.is_empty());
        found = any.unwrap_or_else(|| list.to_vec())
    }
    let far = |f: &&Arc<Font>| match &f.kind {
        Kind::Points(p) => font::cost(p, a.high * way.by[1], a.wide * way.by[0]),
        Kind::Outline(_) => {
            let less = a.weight - f.weight();
            let slant = if f.italic() && !a.italic { 10_000 } else { 1000 * (f.italic() != a.italic) as i32 };
            (if less < 0 { -less * 5 / 2 } else { less }) + slant
        }
    };
    let f = found.iter().min_by_key(far).unwrap_or(&described()[0]).clone();
    let other = match &f.kind {
        Kind::Outline(_) if HELPED.iter().any(|h| f.family.starts_with(h)) => of("Segoe UI Symbol").pop(),
        Kind::Points(p) if !p.drawn() => {
            let mut l = of(if p.pitch & 1 == 0 { "Courier New" } else { "Arial" });
            l.retain(|f| !f.italic());
            l.into_iter().min_by_key(|f| (f.weight() - p.weight).abs())
        }
        _ => None,
    };
    let name = name.unwrap_or_else(|| f.family.clone());
    Shape::new(f, other, name, a, way)
}

fn listed(list: &[Arc<Font>], kind: u32, name: &str, charset: u8) -> Vec<u8> {
    let mut fonts: Vec<&Arc<Font>> =
        list.iter().filter(|f| f.strike().is_some()).chain(list.iter().filter(|f| f.face().is_some())).collect();
    let mut seen = BTreeSet::new();
    let other = OTHER.iter().find(|o| same(o.0, name)).map(|o| o.1);
    if name.is_empty() {
        fonts.retain(|f| seen.insert(f.family.clone()))
    } else {
        fonts.retain(|f| same(&f.family, other.unwrap_or(name)));
        fonts.sort_by_cached_key(|f| f.face().map(|x| x.name(4)))
    }
    let mut out = vec![];
    for f in fonts {
        let mut scripts: Vec<(u8, &str)> = SCRIPTS.iter().filter(|s| f.has(s.0)).map(|s| (s.0, s.2)).collect();
        if f.has(2) {
            scripts = vec![(2, "Symbol")]
        } else if f.has(0xff) {
            scripts.push((0xff, "OEM/DOS"))
        }
        if kind != 3 {
            scripts.truncate(1);
            scripts.iter_mut().for_each(|s| s.1 = "")
        } else if charset != 1 {
            scripts.retain(|s| s.0 == charset)
        }
        for (c, script) in scripts {
            out.extend(entry(f, if other.is_some() { name } else { &f.family }, c, script))
        }
    }
    out
}

const ENTRY: usize = 0x1e4;
fn entry(f: &Arc<Font>, name: &str, charset: u8, script: &str) -> Vec<u8> {
    let mut a = Ask::new(&[]);
    (a.high, a.charset, a.weight, a.listed) = (f.strike().map_or(0., |s| s.high as f32), charset, f.weight(), true);
    let s = Shape::new(f.clone(), None, name.into(), &a, Way::PLAIN);
    let m = s.metrics();
    let n = |i: usize| get(&m, i);
    let text = |t: &str, room: usize| {
        let mut b = to_wide(t);
        b.truncate(room - 2);
        b.resize(room, 0);
        b
    };
    let points = f.strike().is_some();
    let (whole, style) = f.face().map_or((name.to_string(), String::new()), |x| (x.name(4), x.name(2)));
    let b = Bytes::new().u32(ENTRY as u32).u32(0x170).u32(if points { 1 } else { 4 });
    let b = b.u32(n(0)).u32(n(20)).u64(0).u32(n(28)).u8(f.italic() as u8).u16(0).u8(charset);
    let pitch = m[55];
    let precision = if points { [1, 2, 2] } else { [3, 2, 1] };
    let b = precision.iter().fold(b, |b, v| b.u8(*v)).u8((pitch & 0xf0) | if pitch & 1 == 0 { 1 } else { 2 });
    let b = b.raw(&text(name, 64)).raw(&text(&whole, 128)).raw(&text(&style, 64)).raw(&text(script, 64));
    let b = b.u32(0x0800_7664).u32(0).u32(0).raw(&m[64..68]).raw(&m[..60]);
    let kind = if f.weight() > 550 {
        0x20
    } else if f.italic() {
        0
    } else {
        0x40
    } | f.italic() as u32;
    let b = match f.face() {
        Some(x) => {
            let os2 = x.table(b"OS/2");
            // NTM_TT_OPENTYPE and NTM_DSIG
            let signed = if x.table(b"DSIG").is_empty() { 0 } else { 0x24_0000 };
            let b =
                b.u32(kind | signed).u32(x.em as u32).u32(u16_at(os2, 74) + u16_at(os2, 76)).u32(i16_at(os2, 2) as u32);
            b.raw(&signature(f))
        }
        None => b.u32(0x1_0020).u32(n(0)).u32(16).u32(n(20)).raw(&signature(f)),
    };
    b.u32(0x0800_6c61).u32(0).0
}

pub fn signature(f: &Font) -> Vec<u8> {
    let Some(x) = f.face() else { return vec![0; 24] };
    let os2 = x.table(b"OS/2");
    let big = |i: usize| u16_at(os2, i) << 16 | u16_at(os2, i + 2);
    let b = [42, 46, 50, 54].iter().fold(Bytes::new(), |b, i| b.u32(big(*i)));
    let pages = f.pages();
    b.u32(pages[0]).u32(pages[1]).0
}

fn get(b: &[u8], i: usize) -> u32 {
    gdi::get32(b, i)
}

impl Windows {
    pub fn fonts(&mut self, m: &mut Machine) -> Vec<Arc<Font>> {
        let pid = m.pid();
        self.shelf(m).iter().filter(|p| p.pid.is_none_or(|x| x == pid)).map(|p| p.font.clone()).collect()
    }

    fn shelf(&mut self, m: &mut Machine) -> Arc<Vec<Place>> {
        if let Some(s) = &self.draw.fonts.shelf.0 {
            return s.clone();
        }
        let mut all = vec![];
        let files = &m.sys.world.files;
        let folder = files.find(&load::vfs_path(FOLDER)).map_or(vec![], |d| files.list(d));
        for e in folder {
            let name = String::from_utf8_lossy(&e.name).into_owned();
            let kind = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
            if !["ttf", "ttc", "otf", "fon"].contains(&kind.as_str()) {
                continue;
            }
            let path = format!("{FOLDER}\\{name}");
            match m.sys.world.files.get(e.id).and_then(|n| n.data()) {
                Some(Data::Host(h)) => all.extend(known(&h.path, &path)),
                Some(Data::Object { id, .. }) => {
                    let b = m.cpu.mem.object_file(*id).filter(|f| f.1 == 0).and_then(|f| f.0.whole().cloned());
                    all.extend(b.map_or(vec![], |b| Font::read(&b, &path)).into_iter().map(Arc::new))
                }
                _ => {}
            }
        }
        let lacks: Vec<_> =
            described().iter().filter(|d| !all.iter().any(|f| same(&f.family, &d.family))).cloned().collect();
        let of_all = lacks.into_iter().chain(all).map(|font| Place { pid: None, listed: true, font });
        let mut all: Vec<Place> = of_all.collect();
        for a in self.draw.fonts.added.values() {
            let new = Font::read(&a.data, &a.path).into_iter();
            all.extend(new.map(|f| Place { pid: a.pid, listed: a.listed, font: Arc::new(f) }))
        }
        let all = Arc::new(all);
        self.draw().fonts.shelf = Shelf(Some(all.clone()));
        all
    }

    pub fn font_for(&mut self, m: &mut Machine, f: &[u8], world: &[f32; 4], whole: bool, sharp: bool) -> Shape {
        let mut a = Ask::new(f);
        a.sharp |= sharp;
        choose(&self.fonts(m), &a, Way::new(world, whole, a.turn))
    }

    pub fn no_more_fonts(&mut self, pid: u32) {
        let old: Vec<u32> = self.draw.fonts.added.iter().filter(|a| a.1.pid == Some(pid)).map(|a| *a.0).collect();
        for id in old {
            self.take_font(id);
        }
    }

    fn take_font(&mut self, id: u32) -> bool {
        let Some(a) = self.draw().fonts.added.remove(&id) else { return false };
        self.draw().held -= a.data.len() as u64;
        self.draw().fonts.shelf = Shelf(None);
        self.draw().fonts.changes += a.pid.is_none() as u32;
        true
    }

    fn add_font(
        &mut self,
        m: &mut Machine,
        pid: Option<u32>,
        path: &str,
        data: Arc<[u8]>,
        listed: bool,
    ) -> Result<(u32, u32), Out> {
        let count = Font::read(&data, path).len() as u32;
        if count == 0 {
            return Ok((0, 0));
        }
        self.keep(m, data.len())?;
        self.draw().held += data.len() as u64;
        let f = &mut self.draw().fonts;
        f.next += 1;
        let id = f.next;
        f.changes += pid.is_none() as u32;
        f.added.insert(id, Added { pid, path: path.into(), data, listed });
        f.shelf = Shelf(None);
        Ok((count, id))
    }
}

/// File names as consecutive strings, and the flags `FR_PRIVATE` (0x10) and `FR_NOT_ENUM` (0x20).
fn paths(w: &Windows, m: &mut Machine, a: &A) -> Result<Vec<String>, Out> {
    let n = (a[1] as u32 as usize).min(0x8000);
    let t = from_wide(&m.cpu.read_vec(a[0], n * 2)?);
    Ok(t.split(['\0', '|'])
        .filter(|p| !p.is_empty())
        .map(|p| w.dos_path(p.strip_prefix(r"\??\").unwrap_or(p)))
        .collect())
}

fn owner(m: &Machine, flags: u64) -> Option<u32> {
    (flags & 0x10 != 0).then(|| m.pid())
}

const HANDLE: u32 = 0x100_0000;

pub const CALLS: &[(&str, Call)] = &[
    ("GdiAddFontResourceW", |w, m, a| {
        let mut all = 0;
        for path in paths(w, m, a)? {
            let mut at = load::vfs_path(&path);
            if m.sys.world.files.find(&at).is_none() {
                at = load::vfs_path(&format!("{FOLDER}\\{path}"))
            }
            let Some(b) = m.sys.world.files.find(&at).and_then(|id| m.file_whole(id)).filter(|b| b.len() <= LARGEST)
            else {
                return Err(Out::Raw(0));
            };
            all += w.add_font(m, owner(m, a[3]), &path, b[..].into(), a[3] & 0x20 == 0)?.0
        }
        Err(Out::Raw(all as u64))
    }),
    ("GdiGetPublicFontTableChangeCookie", |w, _, _| Err(Out::Raw(w.draw.fonts.changes as u64 + 1))),
    ("GdiQueryFonts", |w, m, a| {
        let since = filetime(m.unix().saturating_sub(m.now())) + w.draw.fonts.changes as u64;
        if a[2] == 0 {
            return Err(Out::Raw(u32::MAX as u64));
        }
        m.cpu.write_u64(a[2], since)?;
        let all = w.fonts(m);
        let most = a[1] as u32 as usize;
        if a[0] == 0 {
            return Err(Out::Raw(all.len() as u64 + 1));
        }
        if most == 0 || most > 1 << 24 {
            return Err(Out::Raw(u32::MAX as u64));
        }
        let mut b = Bytes::new().u32(2).u32(1);
        for f in all.iter().take(most - 1) {
            let sum = f
                .path
                .bytes()
                .chain(f.family.bytes())
                .fold(0x811c_9dc5u32, |h, b| (h ^ b as u32).wrapping_mul(0x0100_0193));
            b = b.u32(sum).u32(1)
        }
        m.cpu.write(a[0], &b.0)?;
        Err(Out::Raw((all.len() + 1).min(most) as u64))
    }),
    ("GdiRemoveFontResourceW", |w, m, a| {
        let mut any = false;
        for path in paths(w, m, a)? {
            let pid = owner(m, a[3]);
            let id = w.draw.fonts.added.iter().find(|x| x.1.pid == pid && same(&x.1.path, &path)).map(|x| *x.0);
            any |= id.is_some_and(|id| w.take_font(id))
        }
        Err(Out::Raw(any as u64))
    }),
    ("GdiAddFontMemResourceEx", |w, m, a| {
        let n = a[1] as u32 as usize;
        if n == 0 || n > LARGEST {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        let b = m.cpu.read_vec(a[0], n)?;
        let (count, id) = w.add_font(m, Some(m.pid()), "", b.into(), false)?;
        if count == 0 {
            return Err(Out::Raw(0));
        }
        if a[4] != 0 {
            m.cpu.write_u32(a[4], count)?
        }
        Err(Out::Raw((HANDLE | id) as u64))
    }),
    ("GdiRemoveFontMemResourceEx", |w, m, a| {
        let id = (a[0] as u32).wrapping_sub(HANDLE);
        let mine = w.draw.fonts.added.get(&id).is_some_and(|x| x.pid == Some(m.pid()) && x.path.is_empty());
        Err(Out::Raw((mine && w.take_font(id)) as u64))
    }),
    ("GdiEnumFonts", |w, m, a| {
        w.need_dc(m, a[0])?;
        let n = (a[3] as u32 as usize).min(64);
        let name = if a[4] != 0 { from_wide(&m.cpu.read_vec(a[4], n * 2)?) } else { String::new() };
        let pid = m.pid();
        let mine: Vec<_> =
            w.shelf(m).iter().filter(|p| p.listed && p.pid.is_none_or(|x| x == pid)).map(|p| p.font.clone()).collect();
        let b = listed(&mine, a[1] as u32, name.split('\0').next().unwrap_or(""), a[5] as u8);
        let room = m.cpu.read_u32(a[6])? as usize;
        m.cpu.write_u32(a[6], b.len() as u32)?;
        if a[7] != 0 {
            if room < b.len() {
                return Err(Out::Raw(0));
            }
            m.cpu.write(a[7], &b)?
        }
        Err(Out::Raw(1))
    }),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fonts_of_points() {
        let s = system_font();
        assert_eq!((s.name.as_str(), s.high(), s.ascent, s.weight), ("System", 16, 13, 700));
        let t: Vec<u16> = "Hamburg".encode_utf16().collect();
        assert_eq!(s.steps(&t, &s.signs(&t)).iter().sum::<i32>(), 59);
        let high = |name: &str, high: f32| {
            let mut a = Ask::new(&[]);
            (a.name, a.high) = (name.into(), high);
            choose(described(), &a, Way::PLAIN).high()
        };
        assert_eq!([16., 26., 30., 40., 48., -20., -24.].map(|h| high("System", h)), [16, 16, 32, 32, 48, 16, 32]);
    }

    #[test]
    fn strange_files() {
        for b in [&b""[..], b"MZ", &[0, 1, 0, 0, 0xff, 0xff], b"ttcf\0\0\0\0\xff\xff\xff\xff", &[0, 3, 1, 2]] {
            assert!(Font::read(b, "").is_empty())
        }
        let mut b = vec![0u8; 400];
        b[..2].copy_from_slice(b"MZ");
        b[0x3c] = 0x40;
        b[0x40..0x42].copy_from_slice(b"NE");
        b[0x64] = 0x40;
        b[0x80..0x90].fill(0xff);
        assert!(Font::read(&b, "").is_empty())
    }
}
