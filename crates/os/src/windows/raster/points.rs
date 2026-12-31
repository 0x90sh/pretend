//! Bitmap fonts: `.fnt` files with a single font, and `.fon` files, which are old executables with
//! fonts as resources.

use super::letter::Mask;

pub struct Strike {
    pub name: String,
    pub high: i32,
    pub ascent: i32,
    pub internal: i32,
    pub external: i32,
    pub average: i32,
    pub largest: i32,
    pub weight: i32,
    pub italic: bool,
    pub charset: u8,
    pub pitch: u8,
    pub first: u8,
    pub last: u8,
    pub default: u8,
    pub space: u8,
    places: Vec<(i32, usize)>,
    data: Vec<u8>,
}

fn u16_at(b: &[u8], i: usize) -> usize {
    b.get(i..i + 2).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]) as usize)
}

fn u32_at(b: &[u8], i: usize) -> usize {
    u16_at(b, i) | u16_at(b, i + 2) << 16
}

impl Strike {
    pub fn read(b: &[u8]) -> Vec<Strike> {
        if b.starts_with(&[0, 2]) || b.starts_with(&[0, 3]) {
            return Strike::one(b).into_iter().collect();
        }
        let head = u32_at(b, 0x3c);
        if !b.starts_with(b"MZ") || b.get(head..head + 2) != Some(b"NE") {
            return vec![];
        }
        let table = head + u16_at(b, head + 0x24);
        let shift = u16_at(b, table).min(16);
        let (mut at, mut out) = (table + 2, vec![]);
        for _ in 0..64 {
            let (kind, count) = (u16_at(b, at), u16_at(b, at + 2));
            if kind == 0 {
                break;
            }
            for i in (0..count.min(256)).filter(|_| kind == 0x8008) {
                let r = at + 8 + i * 12;
                let (from, len) = (u16_at(b, r) << shift, u16_at(b, r + 2) << shift);
                out.extend(b.get(from..(from + len).min(b.len())).and_then(Strike::one))
            }
            at += 8 + count * 12
        }
        out
    }

    fn one(b: &[u8]) -> Option<Strike> {
        let new = u16_at(b, 0) == 0x300;
        let byte = |i: usize| b.get(i).copied().unwrap_or(0);
        // bit 0 marks a vector font
        if b.len() < 118 || byte(66) & 1 != 0 || byte(96) < byte(95) {
            return None;
        }
        let (first, last) = (byte(95), byte(96));
        let entry = |i: usize| {
            if new {
                (u16_at(b, 148 + i * 6), u32_at(b, 150 + i * 6))
            } else {
                (u16_at(b, 118 + i * 4), u16_at(b, 120 + i * 4))
            }
        };
        let name = b.get(u32_at(b, 105)..)?.split(|c| *c == 0).next()?;
        let n = |i: usize| u16_at(b, i) as i32;
        if n(88) == 0 || n(88) > 1000 {
            return None;
        }
        Some(Strike {
            name: name.iter().take(31).map(|c| *c as char).collect(),
            high: n(88),
            ascent: n(74),
            internal: n(76),
            external: n(78),
            average: n(91),
            largest: n(93),
            weight: n(83),
            italic: byte(80) != 0,
            charset: byte(85),
            pitch: byte(90) | (n(86) == 0) as u8,
            first,
            last,
            default: first.wrapping_add(byte(97)),
            space: first.wrapping_add(byte(98)),
            places: (0..=(last - first) as usize).map(entry).map(|(w, at)| (w.min(1000) as i32, at)).collect(),
            data: b.to_vec(),
        })
    }

    pub fn described(name: &str, n: &[i32], widths: Vec<i32>) -> Strike {
        let codes = if name == "Terminal" { [0, 0xff, 0x1f, 0x1f] } else { [0x20, 0xff, 0x80, 0x20] };
        Strike {
            name: name.into(),
            high: n[0],
            ascent: n[1],
            internal: n[2],
            external: n[3],
            average: n[4],
            largest: n[5],
            weight: n[6],
            italic: false,
            charset: if name == "Terminal" { 0xff } else { 0 },
            pitch: n[7] as u8,
            first: codes[0],
            last: codes[1],
            default: codes[2],
            space: codes[3],
            places: (codes[0]..=codes[1])
                .map(|c| (widths.get((c as usize).wrapping_sub(0x20)).copied().unwrap_or(n[4]), usize::MAX))
                .collect(),
            data: vec![],
        }
    }

    pub fn drawn(&self) -> bool {
        !self.data.is_empty()
    }

    pub fn has(&self, c: u8) -> bool {
        (self.first..=self.last).contains(&c)
    }

    fn place(&self, c: u8) -> (i32, usize) {
        let i = if self.has(c) { c } else { self.default };
        self.places.get(i.wrapping_sub(self.first) as usize).copied().unwrap_or_default()
    }

    pub fn width(&self, c: u8) -> i32 {
        self.place(c).0
    }

    pub fn mask(&self, c: u8, times: [i32; 2]) -> Mask {
        let ((w, at), [tx, ty]) = (self.place(c), times);
        let mut out = Mask { left: 0, top: 0, size: [w * tx, self.high * ty], cover: vec![] };
        for y in 0..self.high as usize {
            let row: Vec<u8> = (0..w as usize)
                .map(|x| {
                    self.data.get(at.saturating_add(x / 8 * self.high as usize + y)).copied().unwrap_or(0)
                        >> (7 - x % 8)
                        & 1
                })
                .flat_map(|v| std::iter::repeat_n(v * 255, tx as usize))
                .collect();
            for _ in 0..ty {
                out.cover.extend(&row)
            }
        }
        out
    }
}
