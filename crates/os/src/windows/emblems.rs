//! Pixels of icons and cursors: created by user32, loaded from system files, and drawn.

use super::blits::{self, Fetch, Mix};
use super::canvas::{Brush, Goal, Points, View};
use super::pictures::{self, Bitmap};
use super::raster::{rop, unpack, Change, Kind, Surface};
use super::*;
use crate::pe::Pe;
use pretend_keep::Keep;

/// Without `color` the mask has twice the height: the AND mask first, then the XOR mask.
#[derive(Clone, Debug, Keep)]
pub struct Picture {
    pub mask: Bitmap,
    pub color: Option<Bitmap>,
}

pub const MASK: u32 = 1;
pub const IMAGE: u32 = 2;
const LARGEST: i32 = 1024;

const CURSORS: [(u32, u32); 16] = [
    (0x7f00, 100),
    (0x7f01, 101),
    (0x7f02, 102),
    (0x7f03, 103),
    (0x7f04, 104),
    (0x7f80, 109),
    (0x7f81, 100),
    (0x7f82, 105),
    (0x7f83, 106),
    (0x7f84, 107),
    (0x7f85, 108),
    (0x7f86, 109),
    (0x7f88, 110),
    (0x7f89, 114),
    (0x7f8a, 111),
    (0x7f8b, 112),
];

const ICONS: [(u32, u32); 7] =
    [(0x7f00, 100), (0x7f01, 103), (0x7f02, 102), (0x7f03, 101), (0x7f04, 104), (0x7f05, 105), (0x7f06, 106)];
const FILE: &str = "C:\\Windows\\System32\\user32.dll";

impl Picture {
    pub fn size(&self) -> [i32; 2] {
        let [x, y] = self.mask.size;
        self.color.as_ref().map_or([x, y / 2], |c| c.size)
    }

    pub fn weight(&self) -> u64 {
        self.mask.weight() + self.color.as_ref().map_or(0, |c| c.weight())
    }

    fn smooth(&self) -> Option<View> {
        let c = self.color.as_ref().filter(|c| c.kind.bits == 32)?;
        let mut s = Surface::new(c.size, 32, 4);
        let (mut row, mut any) = (vec![0; c.size[0] as usize], false);
        for y in 0..c.size[1] {
            c.points.read(0, y, &mut row);
            for v in &mut row {
                any |= *v >> 24 != 0;
                *v = [16, 8, 0].iter().fold(*v & 0xff00_0000, |a, at| a | ((*v >> at & 0xff) * (*v >> 24) / 255) << at)
            }
            s.write(0, y, &row)
        }
        any.then(|| View::own(s, Kind::new(32)))
    }

    pub fn draw(&self, m: &mut Machine, g: &mut Goal, to: [i32; 4], flags: u32) -> Result<(), Out> {
        let ([cx, cy], within) = (self.size(), areas::whole(&g.seen));
        let mut put = |m: &mut Machine, view: View, y: i32, mix: Mix| {
            let change = Change::new(&view.kind, &g.view.kind, [0, 0xff_ffff], 0xff_ffff);
            match Fetch::new(view, to, [0, y, cx, cy], 3, change, &within) {
                Some(f) => blits::draw(m, g, f, &mix, &Brush::None),
                None => Ok(()),
            }
        };
        let both = flags & (MASK | IMAGE) == MASK | IMAGE;
        if let Some(v) = self.smooth().filter(|_| both) {
            return put(m, v, 0, Mix::Blend(255, true));
        }
        if flags & MASK != 0 {
            put(m, self.mask.view(), 0, Mix::Rop(if both { rop::AND } else { rop::COPY }))?
        }
        if flags & IMAGE != 0 {
            let (view, y) = match &self.color {
                Some(c) => (c.view(), 0),
                None => (self.mask.view(), cy),
            };
            put(m, view, y, Mix::Rop(if both { rop::XOR } else { rop::COPY }))?
        }
        Ok(())
    }
}

fn read(b: &[u8]) -> Option<Picture> {
    let n = |at: usize| Some(i32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?));
    let (head, cx, cy, bits) = (n(0)? as usize, n(4)?, n(8)? / 2, (n(12)? >> 16) as u16);
    if !(40..=124).contains(&head)
        || !(1..=LARGEST).contains(&cx)
        || !(1..=LARGEST).contains(&cy)
        || ![1, 4, 8, 24, 32].contains(&bits)
    {
        return None;
    }
    let used = match n(32)? as usize {
        0 if bits <= 8 => 1 << bits,
        n => n.min(256),
    };
    let table: Vec<u32> =
        b.get(head..head + used * 4)?.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], 0])).collect();
    let mut at = head + used * 4;
    let mut rows = |bits: u16| -> Option<Vec<Vec<u32>>> {
        let step = Kind::new(bits).row(cx, 4);
        let all = b.get(at..at + step * cy as usize)?;
        at += all.len();
        let row = |r: &[u8]| {
            let mut out = vec![0; cx as usize];
            unpack(r, bits, 0, &mut out);
            out
        };
        Some(all.chunks_exact(step).rev().map(row).collect())
    };
    let (image, mask) = (rows(bits)?, rows(1)?);
    let made = |cy: i32, bits: u16, rows: Vec<Vec<u32>>| {
        let mut b = Bitmap::new([cx, cy], Kind::new(bits));
        let s = Arc::make_mut(&mut b.points);
        rows.iter().enumerate().for_each(|(y, r)| s.write(0, y as i32, r));
        b
    };
    if bits == 1 && table == [0, 0xff_ffff] {
        return Some(Picture { mask: made(cy * 2, 1, mask.into_iter().chain(image).collect()), color: None });
    }
    let color = |v: u32| if bits <= 8 { table.get(v as usize).copied().unwrap_or(0) } else { v };
    let image = image.into_iter().map(|r| r.into_iter().map(color).collect()).collect();
    let mask = mask.into_iter().chain((0..cy).map(|_| vec![0; cx as usize])).collect();
    Some(Picture { mask: made(cy * 2, 1, mask), color: Some(made(cy, 32, image)) })
}

fn of_group(pe: &Pe, d: &[u8], group: u32, cursor: bool, size: i32) -> Option<([i16; 2], Picture)> {
    let g = pe.resource(d, if cursor { 12 } else { 14 }, Some(group))?;
    let n = |at: usize| u16::from_le_bytes([g[at], g[at + 1]]);
    let all = (6..).step_by(14).take_while(|at| at + 14 <= g.len());
    let wide = |at: usize| if cursor { n(at) } else { g[at] as u16 };
    let at = all.filter(|at| wide(*at) as i32 == size).max_by_key(|at| n(at + 6))?;
    let b = pe.resource(d, if cursor { 1 } else { 3 }, Some(n(at + 12) as u32))?;
    if !cursor {
        return Some(([size as i16 / 2; 2], read(b)?));
    }
    let hot = |i: usize| Some(i16::from_le_bytes(b.get(i..i + 2)?.try_into().ok()?));
    Some(([hot(0)?, hot(2)?], read(&b[4..])?))
}

impl Windows {
    fn read_emblem(&mut self, m: &mut Machine, h: u32) {
        let Some(i) = self.win.icons.get(&h).filter(|i| i.picture.is_none() && &*i.from.module == "USER32") else {
            return;
        };
        let (cursor, n) = (i.cursor, i.from.number);
        let list: &[(u32, u32)] = if cursor { &CURSORS } else { &ICONS };
        let Some(group) = list.iter().find(|x| x.0 == n).map(|x| x.1) else { return };
        let id = m.sys.world.files.find(&load::vfs_path(FILE));
        let Some(d) = id.and_then(|id| m.file_whole(id)) else { return };
        let Ok(pe) = Pe::read(&d) else { return };
        if let (Some((hot, p)), Some(i)) = (of_group(&pe, &d, group, cursor, 32), self.win().icons.get_mut(&h)) {
            let n = p.weight();
            (i.hot, i.picture) = (hot, Some(Arc::new(p)));
            self.draw().held += n
        }
    }

    pub fn emblem(&mut self, m: &mut Machine, h: u32, step: u32) -> Option<Arc<Picture>> {
        self.read_emblem(m, h);
        let i = self.win.icons.get(&h)?;
        match i.steps.get(step as usize % i.steps.len().max(1)) {
            Some(s) => self.win.icons.get(s)?.picture.clone(),
            None => i.picture.clone(),
        }
    }

    pub fn take_bitmap(&mut self, m: &mut Machine, h: u64) -> Result<Option<Bitmap>, Out> {
        let Some(b) = self.draw.bitmap(h as u32).cloned() else { return Ok(None) };
        if b.size.iter().any(|v| *v > LARGEST * 2) {
            return Ok(None);
        }
        let (v, _) = b.view().copied(m, &[0, 0, b.size[0], b.size[1]])?;
        self.delete(m, h as u32);
        Ok(Some(match v.points {
            Points::Own(points) => Bitmap { points, section: None, ..b },
            _ => b,
        }))
    }

    pub fn icon_on(&mut self, m: &mut Machine, g: &mut Goal, h: u32, at: [i32; 2], size: [i32; 2]) -> Result<(), Out> {
        let Some(p) = self.emblem(m, h, 0) else { return Ok(()) };
        p.draw(m, g, [at[0] + g.org[0], at[1] + g.org[1], size[0], size[1]], MASK | IMAGE)
    }

    pub fn small_icon(&self, x: &win::Window) -> u32 {
        let c = self.win.class_of(x.hwnd);
        let all = [x.icons[0], c.map_or(0, |c| c.small_icon), x.icons[1], c.map_or(0, |c| c.icon)];
        let own = all.into_iter().map(|h| h as u32).find(|h| self.win.icons.contains_key(h));
        own.or_else(|| {
            self.win.icons.iter().find(|i| !i.1.cursor && i.1.pid == 0 && i.1.from.number == ICONS[0].0).map(|i| *i.0)
        })
        .unwrap_or(0)
    }
}

pub fn draw(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    const DEFAULT_SIZE: u32 = 8;
    w.icon(m, a[3])?;
    let Some(p) = w.emblem(m, a[3] as u32, a[6] as u32) else {
        w.partial(m, "an icon without pixels is not drawn");
        return Err(Out::Raw(1));
    };
    if a[9] as u32 != 0 {
        let mask = pictures::handed(w, m, Some(&p.mask))?;
        let color = pictures::handed(w, m, p.color.as_ref())?;
        m.cpu.write(a[10], &Bytes::new().u64(mask).u64(color).u32(p.size()[0] as u32).u32(p.size()[1] as u32).0)?;
        return Err(Out::Raw(1));
    }
    let flags = a[8] as u32;
    let own = |k: usize| if flags & DEFAULT_SIZE != 0 { 32 } else { p.size()[k] };
    let long = |k: usize| match a[4 + k] as u32 as i32 {
        0 => own(k),
        v => v,
    };
    let to = [a[1] as i32, a[2] as i32, long(0), long(1)];
    w.drawing(m, a[0], |w, m, p2| {
        let there = blits::sized(&p2.map, to, p2.g.org);
        if a[7] != 0 {
            let b = w.brush_in(p2, &w.brush_of(&p2.a, a[7] as u32));
            let r = [there[0], there[1], there[0].saturating_add(there[2]), there[1].saturating_add(there[3])];
            p2.g.mix(m, &r, rop::PATTERN, &b, None)?
        }
        p2.g.touch(&[
            there[0] - p2.g.org[0],
            there[1] - p2.g.org[1],
            there[0] - p2.g.org[0] + there[2],
            there[1] - p2.g.org[1] + there[3],
        ]);
        p.draw(m, &mut p2.g, there, if flags & (MASK | IMAGE) == 0 { MASK | IMAGE } else { flags })?;
        Ok(1)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(bits: u16, table: &[u32], rest: &[u8]) -> Vec<u8> {
        let b = Bytes::new().u32(40).u32(8).u32(4).u16(1).u16(bits).to(40);
        table.iter().fold(b, |b, c| b.u32(*c)).raw(rest).0
    }

    #[test]
    fn pictures_of_files() {
        let two = read(&file(1, &[0, 0xff_ffff], &[0x0f, 0, 0, 0, 0xf0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0])).unwrap();
        assert_eq!((two.size(), two.mask.size), ([8, 2], [8, 4]));
        let mut row = [0; 8];
        two.mask.points.read(0, 0, &mut row);
        assert_eq!(row, [0, 0, 0, 0, 0, 0, 1, 0]);
        two.mask.points.read(0, 2, &mut row);
        assert_eq!(row, [1, 1, 1, 1, 0, 0, 0, 0]);
        let red = read(&file(1, &[0, 0xff_0000], &[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])).unwrap();
        red.color.unwrap().points.read(0, 1, &mut row);
        assert_eq!(row[..2], [0xff_0000, 0]);
        assert!(read(&file(32, &[], &[0; 20])).is_none());
        assert!(read(&[0x89; 60]).is_none());
    }
}
