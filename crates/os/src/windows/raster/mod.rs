//! A small software rasterizer. It knows nothing about windows or programs, which is the task of
//! [`super::canvas`].

pub mod area;
pub mod curve;
pub mod hint;
pub mod letter;
pub mod line;
pub mod pack;
pub mod png;
pub mod points;
pub mod rop;
pub mod sharp;
pub mod stretch;

use pretend_keep::Keep;
use std::sync::Arc;

/// Left, top, right, bottom. The last two are exclusive.
pub type Rect = [i32; 4];

/// A pixel format: bits per pixel, and either a color table or the masks of red, green and blue.
/// Colors are always 0xRRGGBB here.
#[derive(Clone, Debug, PartialEq, Keep)]
pub struct Kind {
    pub bits: u16,
    pub masks: [u32; 3],
    pub colors: Option<Arc<[u32]>>,
}

pub const RGB: [u32; 3] = [0xff_0000, 0xff00, 0xff];
pub const RGB555: [u32; 3] = [0x7c00, 0x3e0, 0x1f];

fn wide(v: u32, mask: u32) -> u32 {
    let n = mask.count_ones();
    if n == 0 {
        return 0;
    }
    let v = (v & mask) >> mask.trailing_zeros();
    match n {
        8.. => v >> (n - 8),
        _ => (0..8u32.div_ceil(n)).fold(0, |a, i| a | (v << 8 >> (n * (i + 1)))) & 0xff,
    }
}

fn narrow(v: u32, mask: u32) -> u32 {
    let n = mask.count_ones();
    let v = if n >= 8 { v << (n - 8) } else { v >> (8 - n) };
    if mask == 0 {
        0
    } else {
        v << mask.trailing_zeros()
    }
}

/// Converts from `COLORREF`, which has red in the lowest byte.
pub fn swapped(c: u32) -> u32 {
    c >> 16 & 0xff | c & 0xff00 | (c & 0xff) << 16
}

impl Kind {
    pub fn new(bits: u16) -> Kind {
        Kind { bits, masks: if bits == 16 { RGB555 } else { RGB }, colors: None }
    }

    pub fn table(bits: u16, mut colors: Vec<u32>) -> Kind {
        colors.resize(1 << bits.min(8), 0);
        Kind { bits, masks: RGB, colors: Some(colors.into()) }
    }

    pub fn all(&self) -> u32 {
        if self.bits >= 32 {
            u32::MAX
        } else {
            (1 << self.bits) - 1
        }
    }

    pub fn no_alpha(&self) -> u32 {
        if self.bits == 32 {
            self.masks.iter().fold(0, |a, m| a | m)
        } else {
            self.all()
        }
    }

    pub fn row(&self, cx: i32, align: usize) -> usize {
        (cx.max(0) as usize * self.bits as usize).div_ceil(8).next_multiple_of(align)
    }

    pub fn plain(&self) -> bool {
        self.bits == 1 && self.colors.is_none()
    }

    pub fn color(&self, v: u32) -> u32 {
        match (&self.colors, self.bits) {
            (Some(c), _) => c.get(v as usize).copied().unwrap_or(0),
            (_, ..=8) => (v & 1) * 0xff_ffff,
            _ if self.masks == RGB => v & 0xff_ffff,
            _ => wide(v, self.masks[0]) << 16 | wide(v, self.masks[1]) << 8 | wide(v, self.masks[2]),
        }
    }

    pub fn point(&self, color: u32) -> u32 {
        match (&self.colors, self.bits) {
            (Some(c), _) => nearest(c, color),
            (_, ..=8) => nearest(&[0, 0xff_ffff], color),
            _ if self.masks == RGB => color & 0xff_ffff,
            _ => [16, 8, 0].iter().zip(self.masks).fold(0, |a, (at, m)| a | narrow(color >> at & 0xff, m)),
        }
    }
}

fn parts(c: u32) -> [i32; 3] {
    [c >> 16 & 0xff, c >> 8 & 0xff, c & 0xff].map(|v| v as i32)
}

pub fn nearest(colors: &[u32], c: u32) -> u32 {
    let want = parts(c);
    let far = |x: &u32| parts(*x).iter().zip(want).map(|(a, b)| (a - b) * (a - b)).sum::<i32>();
    colors.iter().enumerate().min_by_key(|(_, x)| far(x)).map_or(0, |x| x.0 as u32)
}

#[derive(Clone)]
pub enum Change {
    Same,
    Table(Vec<u32>),
    Color(Kind, Kind),
    Near(Kind, Kind, Vec<(u32, u32)>),
    Cells(Kind, Kind, Vec<u16>),
    Equal(u32),
}

impl Change {
    pub fn new(from: &Kind, to: &Kind, two: [u32; 2], back: u32) -> Change {
        if from == to {
            return Change::Same;
        }
        if to.plain() {
            return Change::Equal(from.point(back));
        }
        if from.plain() {
            return Change::Table(two.map(|c| to.point(c)).to_vec());
        }
        match (from.bits, to.bits) {
            (n @ ..=8, _) => Change::Table((0..1 << n).map(|v| to.point(from.color(v))).collect()),
            (_, 8) => Change::Cells(from.clone(), to.clone(), vec![0; 1 << 15]),
            (_, ..=7) => Change::Near(from.clone(), to.clone(), vec![(0, 0); 1024]),
            _ => Change::Color(from.clone(), to.clone()),
        }
    }

    pub fn row(&mut self, b: &mut [u32]) {
        match self {
            Change::Same => {}
            Change::Table(t) => b.iter_mut().for_each(|v| *v = t.get(*v as usize).copied().unwrap_or(0)),
            Change::Color(f, t) if f.masks == RGB && t.masks == RGB => b.iter_mut().for_each(|v| *v &= 0xff_ffff),
            Change::Color(f, t) => b.iter_mut().for_each(|v| *v = t.point(f.color(*v))),
            Change::Near(f, t, known) => b.iter_mut().for_each(|v| {
                let k = &mut known[(*v ^ *v >> 10 ^ *v >> 19) as usize & 1023];
                if k.0 != *v || k.1 == 0 {
                    *k = (*v, t.point(f.color(*v)) + 1)
                }
                *v = k.1 - 1
            }),
            Change::Cells(f, t, known) => b.iter_mut().for_each(|v| {
                let c = f.color(*v);
                let k = &mut known[(c >> 9 & 0x7c00 | c >> 6 & 0x3e0 | c >> 3 & 0x1f) as usize];
                if *k == 0 {
                    *k = t.point(c & 0xf8_f8f8 | 0x04_0404) as u16 + 1
                }
                *v = *k as u32 - 1
            }),
            Change::Equal(c) => b.iter_mut().for_each(|v| *v = (*v == *c) as u32),
        }
    }
}

pub fn unpack(b: &[u8], bits: u16, x: usize, out: &mut [u32]) {
    match bits {
        1 => out.iter_mut().zip(x..).for_each(|(v, i)| *v = (b[i / 8] >> (7 - i % 8) & 1) as u32),
        2..=4 => out.iter_mut().zip(x..).for_each(|(v, i)| *v = (b[i / 2] >> (4 - i % 2 * 4) & 15) as u32),
        5..=8 => out.iter_mut().zip(&b[x..]).for_each(|(v, b)| *v = *b as u32),
        9..=16 => out
            .iter_mut()
            .zip(b[x * 2..].chunks_exact(2))
            .for_each(|(v, b)| *v = u16::from_le_bytes([b[0], b[1]]) as u32),
        17..=24 => out
            .iter_mut()
            .zip(b[x * 3..].chunks_exact(3))
            .for_each(|(v, b)| *v = u32::from_le_bytes([b[0], b[1], b[2], 0])),
        _ => out
            .iter_mut()
            .zip(b[x * 4..].chunks_exact(4))
            .for_each(|(v, b)| *v = u32::from_le_bytes([b[0], b[1], b[2], b[3]])),
    }
}

pub fn pack(b: &mut [u8], bits: u16, x: usize, points: &[u32]) {
    match bits {
        1 => points
            .iter()
            .zip(x..)
            .for_each(|(v, i)| b[i / 8] = b[i / 8] & !(0x80 >> (i % 8)) | ((v & 1) as u8) << (7 - i % 8)),
        2..=4 => points
            .iter()
            .zip(x..)
            .for_each(|(v, i)| b[i / 2] = b[i / 2] & (0xf << (i % 2 * 4)) | ((v & 15) as u8) << (4 - i % 2 * 4)),
        5..=8 => points.iter().zip(&mut b[x..]).for_each(|(v, b)| *b = *v as u8),
        9..=16 => points
            .iter()
            .zip(b[x * 2..].chunks_exact_mut(2))
            .for_each(|(v, b)| b.copy_from_slice(&(*v as u16).to_le_bytes())),
        17..=24 => points
            .iter()
            .zip(b[x * 3..].chunks_exact_mut(3))
            .for_each(|(v, b)| b.copy_from_slice(&v.to_le_bytes()[..3])),
        _ => points.iter().zip(b[x * 4..].chunks_exact_mut(4)).for_each(|(v, b)| b.copy_from_slice(&v.to_le_bytes())),
    }
}

/// Pixels in bands of rows. Snapshots share the bands that did not change, and an all-zero band
/// takes no memory.
#[derive(Clone, Debug, Default, Keep)]
pub struct Surface {
    pub size: [i32; 2],
    pub bits: u16,
    row: usize,
    high: usize,
    bands: Vec<Band>,
}

/// All zero when both are empty. Only a snapshot may hold nothing but the compressed form.
#[derive(Clone, Debug, Default, Keep)]
struct Band {
    plain: Option<Arc<[u8]>>,
    small: Small,
}

#[derive(Clone, Debug, Default, Keep)]
enum Small {
    #[default]
    NotTried,
    No,
    Yes(Arc<[u8]>),
}

impl Band {
    fn data(&self) -> Option<&Arc<[u8]>> {
        match (&self.small, &self.plain) {
            (Small::Yes(b), _) | (_, Some(b)) => Some(b),
            _ => None,
        }
    }

    fn takes(&self) -> usize {
        self.data().map_or(0, |b| b.len())
    }
}

const BAND: usize = 32 << 10;

impl Surface {
    pub fn new(size: [i32; 2], bits: u16, align: usize) -> Surface {
        let size = size.map(|v| v.max(1));
        let row = (size[0] as usize * bits as usize).div_ceil(8).next_multiple_of(align);
        let high = (BAND / row).max(1);
        Surface { size, bits, row, high, bands: vec![Band::default(); (size[1] as usize).div_ceil(high)] }
    }

    pub fn step(&self) -> usize {
        self.row
    }

    pub fn takes(&self) -> u64 {
        self.bands.iter().map(|b| b.takes()).sum::<usize>() as u64
    }

    pub fn own(&self, old: &Surface) -> u64 {
        let same = |i: usize, b: &Band| matches!((old.bands.get(i).and_then(|o| o.data()), b.data()), (Some(o), Some(b)) if Arc::ptr_eq(o, b));
        self.bands.iter().enumerate().filter(|(i, b)| !same(*i, b)).map(|(_, b)| b.takes()).sum::<usize>() as u64
    }

    pub fn loose(&self) -> bool {
        self.bands.iter().any(|b| b.plain.is_some() && matches!(b.small, Small::NotTried))
    }

    pub fn pack(&mut self) {
        for b in &mut self.bands {
            if let (Some(p), Small::NotTried) = (&b.plain, &b.small) {
                b.small = pack::small(p, self.row).map_or(Small::No, |s| Small::Yes(s.into()))
            }
        }
    }

    pub fn folded(&self) -> Surface {
        let small = |b: &Band| Band {
            plain: b.plain.clone().filter(|_| !matches!(b.small, Small::Yes(_))),
            small: b.small.clone(),
        };
        Surface { bands: self.bands.iter().map(small).collect(), ..self.clone() }
    }

    pub fn is_folded(&self) -> bool {
        self.bands.iter().any(|b| b.plain.is_none() && matches!(b.small, Small::Yes(_)))
    }

    pub fn unfold(&mut self) {
        let len = self.high * self.row;
        for b in &mut self.bands {
            if let (None, Small::Yes(s)) = (&b.plain, &b.small) {
                b.plain = Some(pack::whole(s, len, self.row).into())
            }
        }
    }

    fn inside(&self, x: i32, y: i32, n: usize) -> bool {
        x >= 0 && y >= 0 && y < self.size[1] && x as i64 + n as i64 <= self.size[0] as i64
    }

    pub fn bytes(&self, y: i32) -> Option<&[u8]> {
        let at = y as usize % self.high * self.row;
        self.bands.get(y as usize / self.high)?.plain.as_ref().map(|b| &b[at..at + self.row])
    }

    pub fn bytes_mut(&mut self, y: i32) -> &mut [u8] {
        let (at, len) = (y as usize % self.high * self.row, self.high * self.row);
        let b = &mut self.bands[y as usize / self.high];
        b.small = Small::NotTried;
        &mut Arc::make_mut(b.plain.get_or_insert_with(|| vec![0; len].into()))[at..at + self.row]
    }

    pub fn read(&self, x: i32, y: i32, out: &mut [u32]) {
        if !self.inside(x, y, out.len()) {
            for (i, v) in out.iter_mut().enumerate() {
                let x = x.wrapping_add(i as i32);
                *v = 0;
                if self.inside(x, y, 1) {
                    self.read(x, y, std::slice::from_mut(v))
                }
            }
            return;
        }
        match self.bytes(y) {
            Some(b) => unpack(b, self.bits, x as usize, out),
            None => out.fill(0),
        }
    }

    pub fn write(&mut self, x: i32, y: i32, points: &[u32]) {
        if self.inside(x, y, points.len()) && !points.is_empty() {
            let bits = self.bits;
            pack(self.bytes_mut(y), bits, x as usize, points)
        }
    }

    pub fn resized(&self, size: [i32; 2]) -> Surface {
        let mut new = Surface::new(size, self.bits, 4);
        if new.row == self.row && new.size[1] >= self.size[1] {
            let n = new.bands.len();
            new.bands = self.bands.clone();
            new.bands.resize(n, Band::default());
            return new;
        }
        let mut b = vec![0; self.size[0].min(new.size[0]) as usize];
        for y in (0..self.size[1].min(new.size[1])).filter(|y| self.bytes(*y).is_some()) {
            self.read(0, y, &mut b);
            new.write(0, y, &b)
        }
        new
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn points_come_back() {
        for bits in [1u16, 4, 8, 16, 24, 32] {
            let k = Kind::new(bits);
            let mut s = Surface::new([37, 200], bits, 2);
            let row: Vec<u32> = (0..30u32).map(|i| i.wrapping_mul(0x9e37_79b9) & k.all()).collect();
            s.write(3, 150, &row);
            let mut b = vec![7; 37];
            s.read(0, 150, &mut b);
            assert_eq!((&b[3..33], b[2], b[33]), (&row[..], 0, 0), "{bits}");
            s.write(20, 10, &row);
            s.read(20, 10, &mut b);
            assert_eq!(b, vec![0; 37]);
        }
    }

    #[test]
    fn colors_change() {
        let k = Kind::new(16);
        assert_eq!((k.color(0x0886), k.point(0x11_2233)), (0x10_2131, 0x0886));
        let k = Kind { masks: [0xf800, 0x7e0, 0x1f], ..k };
        assert_eq!(k.point(0xff_8008), 0xfc01);
        let few = Kind::table(4, vec![0, 0xff_0000, 0xff00]);
        let mut c = Change::new(&Kind::new(32), &few, [0; 2], 0);
        let mut b = [0xf0_1010, 0x10_e010, 0x01_0101, 0xf0_1010];
        c.row(&mut b);
        assert_eq!(b, [1, 2, 0, 1]);
    }

    #[test]
    fn moments_share() {
        let mut a = Surface::new([1000, 1000], 32, 4);
        for y in 0..1000 {
            a.write(0, y, &[1; 1000])
        }
        let mut b = a.clone();
        assert_eq!((b.own(&a), a.takes() > 3_900_000), (0, true));
        b.write(5, 5, &[2]);
        assert!((1..=BAND as u64).contains(&b.own(&a)));
        let c = b.resized([1000, 20]);
        let mut p = [0; 2];
        c.read(5, 5, &mut p);
        assert_eq!((p, c.takes() < 100_000), ([2, 1], true));
        b.pack();
        let kept = b.folded();
        assert!(kept.takes() < 5000 && kept.is_folded() && !b.is_folded());
        b.write(5, 500, &[7]);
        assert!(b.loose() && !kept.loose());
        b.pack();
        assert!((1..100).contains(&b.folded().own(&kept)));
        let mut back = kept.clone();
        back.unfold();
        for (y, v) in [(5, 2), (500, 1)] {
            back.read(5, y, &mut p);
            assert_eq!(p, [v, 1])
        }
    }
}
