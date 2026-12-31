//! Bitmaps owned by the system, DIB sections in program memory, and the pixel formats in which
//! programs pass bitmap data. Copying between them is in [`blits`].

use super::canvas::{Points, View};
use super::gdi::{attr, get32, make, Thing, BITMAP, STOCK_BITMAP};
use super::raster::{area, swapped, Change, Kind, Rect, Surface};
use super::strokes::Tile;
use super::*;
use pretend_keep::Keep;

const MOST_POINTS: i64 = 1 << 26;

#[derive(Clone, Debug, Keep)]
pub struct Section {
    pub at: u64,
    pub down: bool,
    pub masked: bool,
    pub file: (u64, u32),
}

#[derive(Clone, Debug, Keep)]
pub struct Bitmap {
    pub size: [i32; 2],
    pub kind: Kind,
    pub points: Arc<Surface>,
    pub section: Option<Section>,
    pub dim: [i32; 2],
}

impl Bitmap {
    pub fn new(size: [i32; 2], kind: Kind) -> Bitmap {
        let points = Arc::new(Surface::new(size, kind.bits, 2));
        Bitmap { size, kind, points, section: None, dim: [0, 0] }
    }

    pub fn stock() -> Bitmap {
        Bitmap::new([1, 1], Kind::new(1))
    }

    fn step(&self) -> usize {
        self.kind.row(self.size[0], if self.section.is_some() { 4 } else { 2 })
    }

    pub fn weight(&self) -> u64 {
        if self.section.is_some() {
            0
        } else {
            self.step() as u64 * self.size[1] as u64
        }
    }

    pub fn view(&self) -> View {
        let points = match &self.section {
            None => Points::Own(self.points.clone()),
            Some(s) if s.down => Points::Memory(s.at, self.step() as i64),
            Some(s) => Points::Memory(s.at + self.step() as u64 * (self.size[1] as u64 - 1), -(self.step() as i64)),
        };
        View { points, kind: self.kind.clone(), size: self.size }
    }

    pub fn taken(&mut self) -> View {
        let v = View { points: Points::Own(Default::default()), kind: self.kind.clone(), size: self.size };
        if self.section.is_some() {
            self.view()
        } else {
            View { points: Points::Own(std::mem::take(&mut self.points)), ..v }
        }
    }

    pub fn told(&self, room: usize) -> Vec<u8> {
        let ([cx, cy], step) = (self.size, self.step() as u32);
        let b = Bytes::new().u32(0).u32(cx as u32).u32(cy as u32).u32(step).u16(1).u16(self.kind.bits).u32(0);
        let b = b.u64(self.section.as_ref().map_or(0, |s| s.at));
        let Some(s) = self.section.as_ref().filter(|_| room >= 104) else { return b.0 };
        let used = self.kind.colors.as_ref().map_or(0, |c| c.len() as u32);
        let masked = s.masked || self.kind.bits == 16;
        let b = b.u32(40).u32(cx as u32).u32(cy as u32).u16(1).u16(self.kind.bits).u32(if masked { 3 } else { 0 });
        let b = b.u32(step * cy as u32).u64(0).u32(used).u32(used);
        let b = self.kind.masks.iter().fold(b, |b, m| b.u32(if masked { *m } else { 0 }));
        b.u32(0).u64(s.file.0).u32(s.file.1).u32(0).0
    }
}

#[rustfmt::skip]
pub const ADJUST: [u8; 24] = [24, 0, 0, 0, 0, 0, 0x10, 0x27, 0x10, 0x27, 0x10, 0x27, 0, 0, 0x10, 0x27, 0, 0, 0, 0, 0, 0, 0, 0];
#[rustfmt::skip]
pub const STATIC: [u32; 20] = [
    0x000000, 0x800000, 0x008000, 0x808000, 0x000080, 0x800080, 0x008080, 0xc0c0c0, 0xc0dcc0, 0xa6caf0,
    0xfffbf0, 0xa0a0a4, 0x808080, 0xff0000, 0x00ff00, 0xffff00, 0x0000ff, 0xff00ff, 0x00ffff, 0xffffff,
];

#[rustfmt::skip]
const SIXTEEN: [u32; 16] = [
    0x000000, 0x800000, 0x008000, 0x808000, 0x000080, 0x800080, 0x008080, 0x808080,
    0xc0c0c0, 0xff0000, 0x00ff00, 0xffff00, 0x0000ff, 0xff00ff, 0x00ffff, 0xffffff,
];

#[rustfmt::skip]
pub const HALFTONE: [u32; 256] = [
    0x000000, 0x800000, 0x008000, 0x808000, 0x000080, 0x800080, 0x008080, 0xc0c0c0, 0xc0dcc0, 0xa6caf0, 0x000033, 0x330000,
    0x330033, 0x003333, 0x161616, 0x1c1c1c, 0x222222, 0x292929, 0x555555, 0x4d4d4d, 0x424242, 0x393939, 0xff7c80, 0xff5050,
    0xd60093, 0xccecff, 0xefd6c6, 0xe7e7d6, 0xada990, 0x33ff00, 0x660000, 0x990000, 0xcc0000, 0x003300, 0x333300, 0x663300,
    0x993300, 0xcc3300, 0xff3300, 0x006600, 0x336600, 0x666600, 0x996600, 0xcc6600, 0xff6600, 0x009900, 0x339900, 0x669900,
    0x999900, 0xcc9900, 0xff9900, 0x00cc00, 0x33cc00, 0x66cc00, 0x99cc00, 0xcccc00, 0xffcc00, 0x66ff00, 0x99ff00, 0xccff00,
    0x00ff33, 0x3300ff, 0x660033, 0x990033, 0xcc0033, 0xff0033, 0x0033ff, 0x333333, 0x663333, 0x993333, 0xcc3333, 0xff3333,
    0x006633, 0x336633, 0x666633, 0x996633, 0xcc6633, 0xff6633, 0x009933, 0x339933, 0x669933, 0x999933, 0xcc9933, 0xff9933,
    0x00cc33, 0x33cc33, 0x66cc33, 0x99cc33, 0xcccc33, 0xffcc33, 0x33ff33, 0x66ff33, 0x99ff33, 0xccff33, 0xffff33, 0x000066,
    0x330066, 0x660066, 0x990066, 0xcc0066, 0xff0066, 0x003366, 0x333366, 0x663366, 0x993366, 0xcc3366, 0xff3366, 0x006666,
    0x336666, 0x666666, 0x996666, 0xcc6666, 0x009966, 0x339966, 0x669966, 0x999966, 0xcc9966, 0xff9966, 0x00cc66, 0x33cc66,
    0x99cc66, 0xcccc66, 0xffcc66, 0x00ff66, 0x33ff66, 0x99ff66, 0xccff66, 0xff00cc, 0xcc00ff, 0x009999, 0x993399, 0x990099,
    0xcc0099, 0x000099, 0x333399, 0x660099, 0xcc3399, 0xff0099, 0x006699, 0x336699, 0x663399, 0x996699, 0xcc6699, 0xff3399,
    0x339999, 0x669999, 0x999999, 0xcc9999, 0xff9999, 0x00cc99, 0x33cc99, 0x66cc66, 0x99cc99, 0xcccc99, 0xffcc99, 0x00ff99,
    0x33ff99, 0x66cc99, 0x99ff99, 0xccff99, 0xffff99, 0x0000cc, 0x330099, 0x6600cc, 0x9900cc, 0xcc00cc, 0x003399, 0x3333cc,
    0x6633cc, 0x9933cc, 0xcc33cc, 0xff33cc, 0x0066cc, 0x3366cc, 0x666699, 0x9966cc, 0xcc66cc, 0xff6699, 0x0099cc, 0x3399cc,
    0x6699cc, 0x9999cc, 0xcc99cc, 0xff99cc, 0x00cccc, 0x33cccc, 0x66cccc, 0x99cccc, 0xcccccc, 0xffcccc, 0x00ffcc, 0x33ffcc,
    0x66ff99, 0x99ffcc, 0xccffcc, 0xffffcc, 0x3300cc, 0x6600ff, 0x9900ff, 0x0033cc, 0x3333ff, 0x6633ff, 0x9933ff, 0xcc33ff,
    0xff33ff, 0x0066ff, 0x3366ff, 0x6666cc, 0x9966ff, 0xcc66ff, 0xff66cc, 0x0099ff, 0x3399ff, 0x6699ff, 0x9999ff, 0xcc99ff,
    0xff99ff, 0x00ccff, 0x33ccff, 0x66ccff, 0x99ccff, 0xccccff, 0xffccff, 0x33ffff, 0x66ffcc, 0x99ffff, 0xccffff, 0xff6666,
    0x66ff66, 0xffff66, 0x6666ff, 0xff66ff, 0x66ffff, 0xa50021, 0x5f5f5f, 0x777777, 0x868686, 0x969696, 0xcbcbcb, 0xb2b2b2,
    0xd7d7d7, 0xdddddd, 0xe3e3e3, 0xeaeaea, 0xf1f1f1, 0xf8f8f8, 0xfffbf0, 0xa0a0a4, 0x808080, 0xff0000, 0x00ff00, 0xffff00,
    0x0000ff, 0xff00ff, 0x00ffff, 0xffffff,
];

fn usual(bits: u16) -> Kind {
    let step = |i: u32| (i & 7) << 21 | (i >> 3 & 7) << 13 | (i >> 6) << 6;
    match bits {
        4 => Kind::table(4, SIXTEEN.to_vec()),
        8 => Kind::table(
            8,
            STATIC[..10].iter().copied().chain((10..246).map(step)).chain(STATIC[10..].iter().copied()).collect(),
        ),
        _ => Kind::new(bits),
    }
}

pub fn numbered(palette: &[u32], n: &[u16], bits: u16) -> Kind {
    Kind::table(bits, n.iter().map(|i| palette.get(*i as usize % palette.len().max(1)).copied().unwrap_or(0)).collect())
}

fn color_of(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], 0])
}

pub struct Info {
    pub size: [i32; 2],
    pub down: bool,
    pub kind: Kind,
    /// `BI_RGB` 0, `BI_RLE8` 1, `BI_RLE4` 2, `BI_BITFIELDS` 3.
    pub way: u32,
    pub by_number: Option<Arc<[u16]>>,
    pub told: u32,
    pub len: u64,
}

impl Info {
    pub fn step(&self) -> usize {
        self.kind.row(self.size[0], 4)
    }

    /// Reads a bitmap header. With `usage` 1 the colors are indices into the palette of the device
    /// context.
    pub fn read(m: &mut Machine, at: u64, usage: u32, palette: &[u32]) -> Result<Option<Info>, Out> {
        let head = m.cpu.read_u32(at)?;
        if head == 12 {
            let b = m.cpu.read_vec(at, 12)?;
            let n = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
            return Info::with(
                m,
                at,
                head,
                [n(4) as i32, n(6) as i32],
                n(8).wrapping_mul(n(10)),
                [0; 3],
                usage,
                palette,
            );
        }
        if head < 40 {
            return Ok(None);
        }
        let b = m.cpu.read_vec(at, 40)?;
        let bits = (get32(&b, 12) as u16).wrapping_mul((get32(&b, 12) >> 16) as u16);
        Info::with(
            m,
            at,
            head,
            [get32(&b, 4) as i32, get32(&b, 8) as i32],
            bits,
            [get32(&b, 16), get32(&b, 20), get32(&b, 32)],
            usage,
            palette,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn with(
        m: &mut Machine,
        at: u64,
        head: u32,
        size: [i32; 2],
        bits: u16,
        [way, told, used]: [u32; 3],
        usage: u32,
        palette: &[u32],
    ) -> Result<Option<Info>, Out> {
        let fits = match way {
            0 => [1, 4, 8, 16, 24, 32].contains(&bits),
            1 => bits == 8,
            2 => bits == 4,
            3 => bits == 16 || bits == 32,
            _ => false,
        };
        let down = size[1] < 0;
        let size = [size[0], size[1].checked_abs().unwrap_or(0)];
        if !fits
            || size[0] <= 0
            || size[1] == 0
            || size[0] as i64 * size[1] as i64 > MOST_POINTS
            || way != 0 && way != 3 && down
        {
            return Ok(None);
        }
        let mut i = Info { size, down, kind: Kind::new(bits), way, by_number: None, told, len: head as u64 };
        if way == 3 {
            let b = m.cpu.read_vec(at + 40, 12)?;
            i.kind.masks = [0, 4, 8].map(|k| get32(&b, k));
            i.len += if head == 40 { 12 } else { 0 }
        }
        if bits > 8 {
            i.len += used.min(256) as u64 * 4;
            return Ok(Some(i));
        }
        let n = if used == 0 { 1 << bits } else { used.min(1 << bits) } as usize;
        let one = match (usage, head) {
            (1, _) => 2,
            (_, 12) => 3,
            _ => 4,
        };
        let b = m.cpu.read_vec(at + i.len, n * one)?;
        i.len += (n * one) as u64;
        i.kind = if usage == 1 {
            let n: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            let k = numbered(palette, &n, bits);
            i.by_number = Some(n.into());
            k
        } else {
            Kind::table(bits, b.chunks_exact(one).map(color_of).collect())
        };
        Ok(Some(i))
    }

    pub fn view(&self, m: &mut Machine, at: u64, rows: i32, room: u32) -> Result<View, Out> {
        let step = self.step() as u64;
        let size = [self.size[0], rows];
        let points = match self.way {
            1 | 2 => Points::Own(unpacked(m, at, if self.told != 0 { self.told } else { room }, self)?.into()),
            _ if self.down => Points::Memory(at, step as i64),
            _ => Points::Memory(at.wrapping_add(step * (rows.max(1) as u64 - 1)), -(step as i64)),
        };
        Ok(View { points, kind: self.kind.clone(), size })
    }
}

/// Decodes `BI_RLE8` and `BI_RLE4`: a count and a value, or 0 and an escape code.
fn unpacked(m: &mut Machine, at: u64, len: u32, i: &Info) -> Result<Surface, Out> {
    let mut s = Surface::new(i.size, i.kind.bits, 4);
    let b = m.cpu.read_vec(at, (len as usize).min(1 << 26))?;
    let (four, [cx, cy]) = (i.way == 2, i.size);
    let (mut x, mut y, mut k) = (0i32, cy - 1, 0);
    let mut row: Vec<u32> = vec![];
    while let Some([n, v]) = b.get(k..k + 2).map(|p| [p[0], p[1]]) {
        k += 2;
        if y < 0 {
            break;
        }
        let half = |v: u8, i: usize| if i % 2 == 0 { v as u32 >> 4 } else { v as u32 & 15 };
        row.clear();
        match (n, v) {
            (0, 0) => (x, y) = (0, y - 1),
            (0, 1) => break,
            (0, 2) => {
                let Some(d) = b.get(k..k + 2) else { break };
                (x, y, k) = (x + d[0] as i32, y - d[1] as i32, k + 2)
            }
            (0, n) => {
                let n = n as usize;
                let bytes = if four { n.div_ceil(2) } else { n };
                let Some(p) = b.get(k..k + bytes) else { break };
                row.extend((0..n).map(|i| if four { half(p[i / 2], i) } else { p[i] as u32 }));
                k += bytes.next_multiple_of(2)
            }
            (n, v) => row.extend((0..n as usize).map(|i| if four { half(v, i) } else { v as u32 })),
        }
        if !row.is_empty() && x < cx {
            let n = row.len().min((cx - x) as usize);
            s.write(x, y, &row[..n]);
            x += row.len() as i32
        }
    }
    Ok(s)
}

pub fn packed(m: &mut Machine, at: u64, usage: u32, size: usize) -> Result<Option<Tile>, Out> {
    let Some(i) = Info::read(m, at, usage & 0xffff, &STATIC)? else { return Ok(None) };
    let room = (size as u64).saturating_sub(i.len) as u32;
    if i.size[0] > 4096 || i.size[1] > 4096 {
        return Ok(None);
    }
    let v = i.view(m, at + i.len, i.size[1], room)?;
    let v = v.copied(m, &v.all())?.0;
    let Points::Own(points) = v.points else { return Ok(None) };
    Ok(Some(Tile { kind: v.kind, points, by_number: i.by_number }))
}

pub fn bitmap(w: &mut Windows, m: &mut Machine, size: [i32; 2], bits: u16) -> R {
    if size.iter().any(|v| *v < 0) || bits > 32 {
        return station::fail(w, m, station::INVALID_PARAMETER);
    }
    if size.contains(&0) {
        return Err(Out::Raw(STOCK_BITMAP as u64));
    }
    if size[0] as i64 * size[1] as i64 > MOST_POINTS {
        return Err(Out::Raw(0));
    }
    let bits = [1, 4, 8, 16, 24, 32].into_iter().find(|b| *b >= bits).unwrap_or(32);
    hand_out(w, m, Bitmap::new(size, usual(bits)))
}

pub fn handed(w: &mut Windows, m: &mut Machine, b: Option<&Bitmap>) -> Result<u64, Out> {
    match b.map(|b| hand_out(w, m, b.clone())) {
        Some(Err(Out::Raw(h))) => Ok(h),
        Some(Err(o)) => Err(o),
        _ => Ok(0),
    }
}

fn hand_out(w: &mut Windows, m: &mut Machine, b: Bitmap) -> R {
    let n = b.weight();
    if w.keep(m, n as usize).is_err() {
        return station::fail(w, m, 8);
    }
    w.draw().held += n;
    make(w, m, BITMAP, Thing::Bitmap(b))
}

fn fill(w: &mut Windows, m: &mut Machine, h: u64, at: u64, len: usize) -> Result<u64, Out> {
    let Some(b) = w.draw.bitmap(h as u32).cloned() else { return Ok(0) };
    let step = b.step();
    let len = len.min(step * b.size[1] as usize);
    let mut new = b.view();
    for (y, from) in (0..len).step_by(step).enumerate() {
        let n = step.min(len - from);
        let row = m.cpu.read_vec(at + from as u64, n)?;
        if let Points::Own(s) = &mut new.points {
            Arc::make_mut(s).bytes_mut(y as i32)[..n].copy_from_slice(&row)
        } else if let Points::Memory(at, step) = new.points {
            m.cpu.write(at.wrapping_add((step * y as i64) as u64), &row)?
        }
    }
    if let (Points::Own(s), Some(b)) = (new.points, w.draw().bitmap_mut(h as u32)) {
        b.points = s
    }
    Ok(len as u64)
}

impl Windows {
    pub fn bitmap_size(&self, h: u64) -> [i32; 2] {
        self.draw.bitmap(h as u32).map_or([0; 2], |b| b.size)
    }
}

pub const CALLS: &[(&str, Call)] = &[
    ("GdiCreateBitmap", |w, m, a| {
        let r = bitmap(w, m, [a[0], a[1]].map(|v| v as u32 as i32), (a[2] as u16).saturating_mul(a[3] as u16));
        if let (Err(Out::Raw(h)), true) = (&r, a[4] != 0) {
            fill(w, m, *h, a[4], usize::MAX)?;
        }
        r
    }),
    ("GdiCreateCompatibleBitmap", |w, m, a| {
        let d = w.need_dc(m, a[0]).map_err(|_| Out::Raw(0))?;
        let size = [a[1], a[2]].map(|v| v as u32 as i32);
        let kind = w.kind_of_dc(&d);
        if d.memory && size[0] > 0 && size[1] > 0 && w.draw.bitmap(d.bitmap).is_some_and(|b| b.section.is_some()) {
            return in_program(w, m, size, kind, None).map_or_else(Err, |v| Err(Out::Raw(v.0)));
        }
        bitmap(w, m, size, kind.bits)
    }),
    ("GdiCreateDIBitmapInternal", |w, m, a| {
        let mut bits = match a[0] {
            0 => 1,
            dc => {
                let d = w.need_dc(m, dc)?;
                w.kind_of_dc(&d).bits
            }
        };
        if a[5] == 0 && a[1] as u32 == 0 {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        if a[3] & 2 != 0 && a[5] != 0 {
            bits = Info::read(m, a[5], a[6] as u32, &STATIC)?.map_or(bits, |i| i.kind.bits)
        }
        let r = bitmap(w, m, [a[1] as i32, (a[2] as i32).saturating_abs()], bits);
        if let (Err(Out::Raw(h)), true) = (&r, a[3] & 4 != 0 && a[4] != 0 && a[5] != 0) {
            let palette = w.dc(a[0]).map_or(STATIC.to_vec(), |d| w.colors_of(d.palette));
            if let Some(i) = Info::read(m, a[5], a[6] as u32, &palette)? {
                put(w, m, *h as u32, &i, a[4], 0, i.size[1], a[8] as u32)?;
            }
        }
        r
    }),
    ("GdiCreateDIBSection", |w, m, a| {
        let palette = w.dc(a[0]).map_or(STATIC.to_vec(), |d| w.colors_of(d.palette));
        let Some(i) = Info::read(m, a[3], a[4] as u32, &palette)?.filter(|i| i.way == 0 || i.way == 3) else {
            return Err(Out::Raw(0));
        };
        let high = if i.down { -i.size[1] } else { i.size[1] };
        let (h, at) = in_program(w, m, [i.size[0], high], i.kind, (a[1] != 0).then_some((a[1], a[2] as u32)))?;
        if let Some(Section { masked, .. }) = w.draw().bitmap_mut(h as u32).and_then(|b| b.section.as_mut()) {
            *masked = i.way == 3
        }
        if a[8] != 0 {
            m.cpu.write_u64(a[8], at)?
        }
        Err(Out::Raw(h))
    }),
    ("GdiGetDIBitsInternal", get_points),
    ("GdiGetBitmapBits", |w, m, a| {
        let Some(b) = w.draw.bitmap(a[0] as u32).cloned() else { return station::fail(w, m, station::INVALID_HANDLE) };
        let line = b.kind.row(b.size[0], 2);
        let all = line * b.size[1] as usize;
        if a[2] == 0 {
            return Err(Out::Raw(all as u64));
        }
        let n = if a[1] as u32 == 0 { all } else { all.min(a[1] as u32 as usize) };
        m.cpu.probe_write(a[2], n)?;
        let v = b.view();
        for (y, from) in (0..n).step_by(line).enumerate() {
            let mut row = vec![0; line];
            match &v.points {
                Points::Own(s) => match s.bytes(y as i32) {
                    Some(b) => row.copy_from_slice(&b[..line]),
                    None => row.fill(0),
                },
                Points::Memory(at, step) => m.cpu.read(at.wrapping_add((step * y as i64) as u64), &mut row)?,
                Points::Nothing => row.fill(0),
            }
            m.cpu.write(a[2] + from as u64, &row[..line.min(n - from)])?
        }
        Err(Out::Raw(n as u64))
    }),
    ("GdiSetBitmapBits", |w, m, a| {
        let n = fill(w, m, a[0], a[2], a[1] as u32 as usize)?;
        Err(Out::Raw(n))
    }),
    ("GdiSetBitmapDimension", |w, m, a| {
        let Some(old) = w.draw.bitmap(a[0] as u32).map(|b| b.dim) else { return Err(Out::Raw(0)) };
        if a[3] != 0 {
            m.cpu.write(a[3], &Bytes::new().u32(old[0] as u32).u32(old[1] as u32).0)?
        }
        w.draw().bitmap_mut(a[0] as u32).unwrap().dim = [a[1], a[2]].map(|v| v as u32 as i32);
        Err(Out::Raw(1))
    }),
    ("GdiGetBitmapDimension", |w, m, a| {
        let Some(d) = w.draw.bitmap(a[0] as u32).map(|b| b.dim) else { return Err(Out::Raw(0)) };
        m.cpu.write(a[1], &Bytes::new().u32(d[0] as u32).u32(d[1] as u32).0)?;
        Err(Out::Raw(1))
    }),
    ("GdiSetBitmapAttributes", |_, _, a| Err(Out::Raw(a[0]))),
    ("GdiClearBitmapAttributes", |_, _, a| Err(Out::Raw(a[0]))),
    ("GdiGetPixel", |w, m, a| {
        let d = w.need_dc(m, a[0]).map_err(|_| Out::Raw(u32::MAX as u64))?;
        let p = w.map(m, a[0])?.point([a[1] as i32, a[2] as i32]);
        if d.kept || d.memory && d.bitmap == STOCK_BITMAP || !area::has(&w.dc_seen(&d), p) {
            return Err(Out::Raw(u32::MAX as u64));
        }
        let (_, org, _) = w.place_of(&d);
        let p = [p[0] + org[0], p[1] + org[1]];
        let (v, org) = w.points_from(m, &d, &[p[0], p[1], p[0] + 1, p[1] + 1])?;
        let mut one = [0];
        let at = if d.memory || d.hwnd != 0 { p } else { [p[0] + org[0], p[1] + org[1]] };
        v.row(m, at[0], at[1], &mut one)?;
        Err(Out::Raw(swapped(v.kind.color(one[0])) as u64))
    }),
    ("GdiMonoBitmap", |w, _, a| Err(Out::Raw(w.draw.bitmap(a[0] as u32).is_some_and(|b| b.kind.bits == 1) as u64))),
    ("GdiSetPixel", |w, m, a| {
        let mut seen = false;
        let r = w.drawing(m, a[0], |w, m, p| {
            let at = p.map.point([a[1] as i32, a[2] as i32]);
            let r: Rect = [at[0], at[1], at[0].saturating_add(1), at[1].saturating_add(1)];
            seen = area::has(&p.g.seen, [at[0].saturating_add(p.g.org[0]), at[1].saturating_add(p.g.org[1])]);
            let c = p.g.view.kind.point(w.color(&p.d, a[3] as u32));
            let code = p.code();
            p.g.fill(m, &[r], code, &canvas::Brush::Solid(c))?;
            Ok(swapped(p.g.view.kind.color(c)) as u64)
        });
        if seen && !w.dc(a[0]).is_some_and(|d| d.kept) {
            r
        } else {
            r.or_else(|o| Err(if let Out::Raw(_) = o { Out::Raw(u32::MAX as u64) } else { o }))
        }
    }),
];

fn in_program(
    w: &mut Windows,
    m: &mut Machine,
    size: [i32; 2],
    kind: Kind,
    file: Option<(u64, u32)>,
) -> Result<(u64, u64), Out> {
    let (down, size) = (size[1] < 0, [size[0], size[1].abs()]);
    let len = (kind.row(size[0], 4) as u64 * size[1] as u64).next_multiple_of(0x1000);
    let pid = m.pid();
    let at = if let Some((h, offset)) = file {
        let h = w.handle(m, h)?.obj;
        let s = kind_of!(w, h, Ob::Section(s) => s.clone())?;
        w.map_data(m, pid, &s, 0, 0, 0, mm::READWRITE, 0, u64::MAX).map(|v| v.0 + offset as u64)
    } else {
        w.alloc_at(m, pid, 0, len, mm::COMMIT | mm::RESERVE, mm::READWRITE, u64::MAX).map(|v| v.0)
    };
    let Ok(at) = at else { return Err(w.no(m, 8)) };
    let section = Section { at, down, masked: false, file: file.unwrap_or((0, 0)) };
    let b = Bitmap { size, kind, points: Default::default(), section: Some(section), dim: [0, 0] };
    match make(w, m, BITMAP, Thing::Bitmap(b)) {
        Err(Out::Raw(h)) => Ok((h, at)),
        Err(o) => Err(o),
        Ok(_) => Err(Out::Raw(0)),
    }
}

#[allow(clippy::too_many_arguments)]
fn put(
    w: &mut Windows,
    m: &mut Machine,
    h: u32,
    i: &Info,
    at: u64,
    start: i32,
    rows: i32,
    room: u32,
) -> Result<(), Out> {
    let from = i.view(m, at, rows, room)?;
    let Some(b) = w.draw.bitmap(h).cloned() else { return Ok(()) };
    let mut to = canvas::Goal::new(b.view(), canvas::Of::Bitmap(h), [0, 0], vec![[0, 0, b.size[0], b.size[1]]]);
    let top = if i.down { start } else { i.size[1] - start - rows };
    let mut change = Change::new(&from.kind, &b.kind, [0, 0xff_ffff], 0xff_ffff);
    let r = [0, top, from.size[0], top + rows];
    let done = to.copy(m, &r, [0, 0], &from, &mut change, raster::rop::COPY, &canvas::Brush::None);
    w.put_back(to);
    done
}

fn get_points(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let Some(b) = w.draw.bitmap(a[1] as u32).cloned() else { return Err(Out::Raw(0)) };
    if w.dc(a[0]).is_none() {
        return station::fail(w, m, station::INVALID_PARAMETER);
    }
    let info = a[5];
    let head = m.cpu.read_u32(info)?;
    let bits = m.cpu.read_u16(info + if head == 12 { 10 } else { 14 })?;
    let [cx, cy] = b.size;
    if bits == 0 {
        if head == 12 {
            m.cpu.write(info + 4, &Bytes::new().u16(cx as u16).u16(cy as u16).u16(1).u16(b.kind.bits).0)?;
            return Err(Out::Raw(1));
        }
        let all = b.kind.row(cx, 4) as u32 * cy as u32;
        let way = if b.kind.bits > 8 && b.kind.bits != 24 { 3 } else { 0 };
        let h = Bytes::new().u32(cx as u32).u32(cy as u32).u16(1).u16(b.kind.bits).u32(way).u32(all).to(36);
        m.cpu.write(info + 4, &h.0)?;
        return Err(Out::Raw(1));
    }
    let (high, way) = if head == 12 {
        (m.cpu.read_u16(info + 6)? as i32, 0)
    } else {
        (m.cpu.read_u32(info + 8)? as i32, m.cpu.read_u32(info + 16)?)
    };
    let wide = if head == 12 { m.cpu.read_u16(info + 4)? as i32 } else { m.cpu.read_u32(info + 4)? as i32 };
    if ![1, 4, 8, 16, 24, 32].contains(&bits) || way == 1 || way == 2 || wide <= 0 || wide > 1 << 20 {
        return station::fail(w, m, station::INVALID_PARAMETER);
    }
    let table = match bits {
        1 => Some(vec![0, 0xff_ffff]),
        4 | 8 => Some(usual(bits).colors.unwrap().to_vec()),
        _ => None,
    };
    let table = if b.kind.bits == bits { b.kind.colors.as_ref().map(|c| c.to_vec()).or(table) } else { table };
    let mut kind = table.clone().map_or(Kind::new(bits), |t| Kind::table(bits, t));
    let after = info + head as u64;
    if way == 3 {
        if b.kind.bits == bits {
            kind.masks = b.kind.masks
        } else if bits == 16 {
            kind.masks = [0xf800, 0x7e0, 0x1f]
        }
        m.cpu.write(info + 40, &kind.masks.iter().fold(Bytes::new(), |b, v| b.u32(*v)).0)?
    }
    if let Some(t) = &table {
        let b = match (a[6] as u32, head) {
            (1, _) => (0..t.len() as u16).fold(Bytes::new(), |b, i| b.u16(i)),
            (_, 12) => t.iter().fold(Bytes::new(), |b, c| b.raw(&c.to_le_bytes()[..3])),
            _ => t.iter().fold(Bytes::new(), |b, c| b.u32(*c)),
        };
        m.cpu.write(after, &b.0)?
    }
    let line = kind.row(wide, 4);
    if head > 12 && way == 0 {
        m.cpu.write_u32(info + 20, (line as u32).wrapping_mul(high.unsigned_abs()))?
    }
    let start = a[2] as u32 as i64;
    let rows = (a[3] as u32 as i64).min(cy as i64 - start).max(0);
    if a[4] == 0 {
        return Err(Out::Raw(if a[3] as u32 == 0 { 1 } else { cy as u64 }));
    }
    m.cpu.probe_write(a[4], line * rows as usize)?;
    let mut change = Change::new(&b.kind, &kind, [0, 0xff_ffff], 0xff_ffff);
    let view = b.view();
    let mut points = vec![0; wide.min(cx) as usize];
    for i in 0..rows {
        // rows are bottom-up unless the height is negative
        let y = if high < 0 { start + i } else { cy as i64 - 1 - start - i };
        view.row(m, 0, y as i32, &mut points)?;
        change.row(&mut points);
        let mut row = vec![0; line];
        raster::pack(&mut row, bits, 0, &points);
        m.cpu.write(a[4] + i as u64 * line as u64, &row)?
    }
    Err(Out::Raw(rows as u64))
}

pub fn color_table(w: &mut Windows, m: &mut Machine, dc: u64, start: usize, n: usize, at: u64, set: bool) -> R {
    if w.dc(dc).is_none() {
        return station::fail(w, m, station::INVALID_HANDLE);
    }
    let Some(h) = w.dc(dc).filter(|d| d.memory).map(|d| d.bitmap) else { return Err(Out::Raw(0)) };
    let Some(mut c) = w.draw.bitmap(h).and_then(|b| b.kind.colors.as_ref().map(|c| c.to_vec())) else {
        return Err(Out::Raw(0));
    };
    let n = n.min(c.len().saturating_sub(start));
    if n == 0 {
        return Err(Out::Raw(0));
    }
    let part = &mut c[start..start + n];
    if !set {
        m.cpu.write(at, &part.iter().fold(Bytes::new(), |b, c| b.u32(*c)).0)?;
        return Err(Out::Raw(n as u64));
    }
    for (to, from) in part.iter_mut().zip(m.cpu.read_vec(at, n * 4)?.chunks_exact(4)) {
        *to = color_of(from)
    }
    w.draw().bitmap_mut(h).unwrap().kind.colors = Some(c.into());
    Err(Out::Raw(n as u64))
}

pub fn two(w: &Windows, d: &gdi::Dc, a: &gdi::Look) -> [u32; 2] {
    [attr::TEXT, attr::BACK].map(|at| w.color(d, a.n(at)))
}
