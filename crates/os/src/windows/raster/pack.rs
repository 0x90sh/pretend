//! Compression of bitmap bands for snapshots, which exploits areas of one color and rows that repeat
//! the one above.

/// The top two bits of a word select what follows, the others give the number of words.
const AS_IT_IS: u32 = 0;
const ONE_COLOR: u32 = 1 << 30;
const LIKE_ABOVE: u32 = 2 << 30;
const COUNT: u32 = ONE_COLOR - 1;

fn word(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().unwrap())
}

pub fn small(b: &[u8], row: usize) -> Option<Vec<u8>> {
    let (n, up, most) = (b.len() / 4, row / 4, b.len() / 4 * 3);
    let mut out = Vec::with_capacity(1024);
    let (mut i, mut plain) = (0, 0);
    let rest = |out: &mut Vec<u8>, from: usize, to: usize| {
        if from < to {
            out.extend((AS_IT_IS | (to - from) as u32).to_le_bytes());
            out.extend(&b[from * 4..to * 4])
        }
    };
    while i < n {
        if (i - plain) * 4 + out.len() > most {
            return None;
        }
        let v = word(b, i);
        let same = (i + 1..n).take_while(|k| word(b, *k) == v).count() + 1;
        let above = if row % 4 == 0 && i >= up && up > 0 {
            (i..n).take_while(|k| word(b, *k) == word(b, *k - up)).count()
        } else {
            0
        };
        if same.max(above) < 3 {
            i += 1;
            continue;
        }
        rest(&mut out, plain, i);
        if above >= same {
            out.extend((LIKE_ABOVE | above as u32).to_le_bytes());
            i += above
        } else {
            out.extend((ONE_COLOR | same as u32).to_le_bytes());
            out.extend(v.to_le_bytes());
            i += same
        }
        plain = i
    }
    rest(&mut out, plain, n);
    out.extend(&b[n * 4..]);
    (out.len() <= most).then_some(out)
}

pub fn whole(mut s: &[u8], len: usize, row: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    while out.len() + 4 <= len && s.len() >= 4 {
        let head = word(s, 0);
        s = &s[4..];
        let n = ((head & COUNT) as usize * 4).min(len - out.len());
        match head & !COUNT {
            AS_IT_IS => {
                let n = n.min(s.len());
                out.extend(&s[..n]);
                s = &s[n..]
            }
            LIKE_ABOVE if row > 0 && row <= out.len() => {
                let mut left = n;
                while left > 0 {
                    let k = left.min(row);
                    let from = out.len() - row;
                    out.extend_from_within(from..from + k);
                    left -= k
                }
            }
            ONE_COLOR if s.len() >= 4 => {
                out.extend(s[..4].iter().cycle().take(n));
                s = &s[4..]
            }
            _ => break,
        }
    }
    let n = s.len().min(len - out.len());
    out.extend(&s[..n]);
    out.resize(len, 0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bands_come_back() {
        let row = 400;
        let mut b = vec![0xff; row * 20];
        for y in 5..15 {
            for x in 30..90 {
                b[y * row + x * 4..][..4].copy_from_slice(&(x as u32 * 77 + (y / 5) as u32).to_le_bytes())
            }
        }
        let s = small(&b, row).unwrap();
        assert!(s.len() < 1000, "{}", s.len());
        assert_eq!(whole(&s, b.len(), row), b);
        let odd: Vec<u8> = (0..1003u32).map(|i| (i / 100) as u8).collect();
        assert_eq!(whole(&small(&odd, 59).unwrap(), 1003, 59), odd);
        let noise: Vec<u8> = (0..4000u32).map(|i| (i.wrapping_mul(0x9e37_79b9) >> 13) as u8).collect();
        assert_eq!(small(&noise, 100), None);
        assert_eq!(whole(&[0xff; 64], 100, 40).len(), 100);
        assert_eq!(whole(&[], 100, 0).len(), 100);
    }
}
