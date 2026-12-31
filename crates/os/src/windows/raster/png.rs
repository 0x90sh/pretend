//! A minimal PNG encoder.

fn crc(b: &[u8]) -> u32 {
    let table: [u32; 256] =
        std::array::from_fn(|i| (0..8).fold(i as u32, |c, _| if c & 1 != 0 { 0xedb8_8320 ^ c >> 1 } else { c >> 1 }));
    !b.iter().fold(!0, |c: u32, b| table[((c ^ *b as u32) & 0xff) as usize] ^ c >> 8)
}

fn part(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend((data.len() as u32).to_be_bytes());
    let at = out.len();
    out.extend(kind);
    out.extend(data);
    let c = crc(&out[at..]);
    out.extend(c.to_be_bytes())
}

struct Bits {
    out: Vec<u8>,
    now: u64,
    n: u32,
}

impl Bits {
    fn put(&mut self, v: u32, n: u32) {
        self.now |= (v as u64) << self.n;
        self.n += n;
        while self.n >= 8 {
            self.out.push(self.now as u8);
            self.now >>= 8;
            self.n -= 8
        }
    }

    fn code(&mut self, v: u32, n: u32) {
        self.put(v.reverse_bits() >> (32 - n), n)
    }

    fn letter(&mut self, v: u32) {
        match v {
            0..=143 => self.code(0x30 + v, 8),
            144..=255 => self.code(0x190 + v - 144, 9),
            256..=279 => self.code(v - 256, 7),
            _ => self.code(0xc0 + v - 280, 8),
        }
    }
}

fn grouped(v: u32, each: u32) -> (u32, u32, u32) {
    if v < 2 * each {
        return (v, 0, 0);
    }
    let extra = 31 - v.leading_zeros() - each.trailing_zeros();
    (extra * each + (v >> extra), v & ((1 << extra) - 1), extra)
}

fn packed(b: &[u8]) -> Vec<u8> {
    let mut w = Bits { out: vec![0x78, 0x01], now: 0, n: 0 };
    w.put(0b011, 3);
    let mut last = vec![u32::MAX; 1 << 15];
    let mut i = 0;
    while i < b.len() {
        let (mut len, mut back) = (0, 0);
        if i + 4 <= b.len() {
            let h = (u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]).wrapping_mul(0x9e37_79b1) >> 17) as usize;
            let old = std::mem::replace(&mut last[h], i as u32) as usize;
            if old < i && i - old <= 32 << 10 {
                len = b[i..].iter().zip(&b[old..]).take(258).take_while(|(a, b)| a == b).count();
                back = i - old
            }
        }
        if len < 4 {
            w.letter(b[i] as u32);
            i += 1;
            continue;
        }
        let (code, more, n) = if len == 258 { (28, 0, 0) } else { grouped(len as u32 - 3, 4) };
        w.letter(257 + code);
        w.put(more, n);
        let (code, more, n) = grouped(back as u32 - 1, 2);
        w.code(code, 5);
        w.put(more, n);
        i += len
    }
    w.letter(256);
    w.put(0, 7);
    let mut sum = [1u32, 0];
    for c in b.chunks(5000) {
        for v in c {
            sum[0] += *v as u32;
            sum[1] += sum[0]
        }
        sum = sum.map(|s| s % 65521)
    }
    w.out.extend((sum[1] << 16 | sum[0]).to_be_bytes());
    w.out
}

pub fn png(cx: usize, points: &[u32]) -> Vec<u8> {
    let cx = cx.max(1);
    let cy = points.len() / cx;
    let mut rows = Vec::with_capacity(points.len() * 3 + cy);
    for r in points.chunks_exact(cx) {
        rows.push(0);
        rows.extend(r.iter().flat_map(|c| [(c >> 16) as u8, (c >> 8) as u8, *c as u8]))
    }
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut head = vec![];
    head.extend((cx as u32).to_be_bytes());
    head.extend((cy as u32).to_be_bytes());
    head.extend([8, 2, 0, 0, 0]);
    part(&mut out, b"IHDR", &head);
    part(&mut out, b"IDAT", &packed(&rows));
    part(&mut out, b"IEND", &[]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file() {
        assert_eq!([0, 7, 8, 9, 254].map(|l| grouped(l, 4)), [(0, 0, 0), (7, 0, 0), (8, 0, 1), (8, 1, 1), (27, 30, 5)]);
        assert_eq!([0, 3, 4, 32767].map(|l| grouped(l, 2)), [(0, 0, 0), (3, 0, 0), (4, 0, 1), (29, 8191, 13)]);
        let b = png(100, &[0x10_2030; 10_000]);
        assert!(b.len() < 600, "{}", b.len());
        assert_eq!(b[b.len() - 8..], [b'I', b'E', b'N', b'D', 0xae, 0x42, 0x60, 0x82]);
    }
}
