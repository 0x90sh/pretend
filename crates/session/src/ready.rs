//! Methods compiled ahead of time in ready-to-run images of modern .NET. The layout is described in
//! `readytorun-format.md` of the runtime.

use crate::expr::num;
use crate::meta::Meta;
use pretend_os::pe::Pe;

const FUNCTIONS: u64 = 102;
const METHODS: u64 = 103;
const INSTANCES: u64 = 109;
const MOST: usize = 1 << 21;

/// Reads an integer of one to five bytes; the trailing zero bits of the first byte say how many
/// follow.
fn packed(d: &[u8], at: usize) -> Option<(u32, usize)> {
    let b = *d.get(at)? as u32;
    let more = |n: usize| d.get(at + 1..at + 1 + n).map(num);
    Some(match b.trailing_ones() {
        0 => (b >> 1, at + 1),
        1 => (b >> 2 | (more(1)? as u32) << 6, at + 2),
        2 => (b >> 3 | (more(2)? as u32) << 5, at + 3),
        3 => (b >> 4 | (more(3)? as u32) << 4, at + 4),
        _ => (more(4)? as u32, at + 5),
    })
}

/// Offset of entry `i` of a sparse array, which has blocks of 16, each a small tree whose nodes say
/// which halves exist.
fn entry(d: &[u8], base: usize, width: usize, i: usize) -> Option<usize> {
    let mut at = base + num(d.get(base + (i / 16) * width..base + (i / 16 + 1) * width)?) as usize;
    let mut bit = 8;
    while bit > 0 {
        let (v, next) = packed(d, at)?;
        if i & bit != 0 && v & 2 != 0 {
            at += (v >> 2) as usize
        } else if i & bit == 0 && v & 1 != 0 {
            at = next
        } else {
            return (v & 3 == 0 && (v >> 2) as usize == i % 16).then_some(next);
        }
        bit >>= 1
    }
    Some(at)
}

fn signed(d: &[u8], at: usize) -> Option<(i64, usize)> {
    let (v, next) = packed(d, at)?;
    let bits = match next - at {
        5 => 32,
        n => 7 * n as u32,
    };
    Some(((v as i64) << (64 - bits) >> (64 - bits), next))
}

pub type List = Vec<(u32, u32, usize, String)>;
pub fn methods(pe: &Pe, d: &[u8], cli: usize, meta: &Meta) -> List {
    read(pe, d, cli, meta).unwrap_or_default()
}

fn read(pe: &Pe, d: &[u8], cli: usize, meta: &Meta) -> Option<List> {
    let word = |at: usize| d.get(at..at + 4).map(num);
    let head = pe.offset(word(cli + 64)? as u32).filter(|_| word(cli + 64) != Some(0))?;
    if d.get(head..head + 4)? != b"RTR\0" {
        return None;
    }
    let part = |kind: u64| {
        let i = (0..word(head + 12)?.min(100) as usize).map(|i| head + 16 + 12 * i).find(|p| word(*p) == Some(kind))?;
        Some((pe.offset(word(i + 4)? as u32)?, word(i + 8)? as usize))
    };
    let ((list, size), (functions, all)) = (part(METHODS)?, part(FUNCTIONS)?);
    let step = if pe.bits == 64 { 12 } else { 8 };
    let code = |v: u32| {
        let f = if v & 1 != 0 { v >> 2 } else { v >> 1 } as usize * step;
        let begin = word(functions + f).filter(|_| f < all)?;
        let end = if step == 12 { word(functions + f + 4)? } else { 0 };
        Some((begin as u32, end.saturating_sub(begin) as u32))
    };
    let list = d.get(list..list.checked_add(size)?)?;
    let (v, base) = packed(list, 0)?;
    let (n, width) = ((v >> 2) as usize, [1, 2, 4, 4][v as usize & 3]);
    let mut out = vec![];
    for i in 0..n.min(MOST) {
        let Some(at) = entry(list, base, width, i) else { continue };
        let Some((v, _)) = packed(list, at) else { continue };
        let Some((at, size)) = code(v) else { continue };
        out.push((at, size, i, String::new()))
    }
    let part = part(INSTANCES).and_then(|(at, size)| d.get(at..at.checked_add(size)?));
    for at in part.iter().flat_map(|t| spots(t)) {
        let t = part.unwrap();
        let Some((i, of, next)) = t.get(at..).and_then(|b| meta.instance(b)) else { continue };
        let Some((at, size)) = packed(t, at + next).and_then(|v| code(v.0)) else { continue };
        out.push((at, size, i, of))
    }
    Some(out)
}

fn spots(d: &[u8]) -> Vec<usize> {
    let mut v = vec![];
    let head = d.first().map_or(0, |b| *b as usize);
    let (n, width) = (1usize << (head >> 2).min(24), [1, 2, 4, 4][head & 3]);
    let at = |i: usize| d.get(1 + i * width..1 + (i + 1) * width).map(|b| 1 + num(b) as usize);
    for i in 0..n {
        let (Some(mut p), Some(end)) = (at(i), at(i + 1)) else { break };
        while p < end.min(d.len()) && v.len() < MOST {
            let Some((way, next)) = signed(d, p + 1) else { break };
            if let Ok(to) = usize::try_from(p as i64 + 1 + way) {
                v.push(to)
            }
            p = next
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers() {
        assert_eq!(packed(&[0b1010], 0), Some((5, 1)));
        assert_eq!(packed(&[0b0101, 1], 0), Some((1 | 1 << 6, 2)));
        assert_eq!(packed(&[0x0f, 1, 2, 3, 4], 0), Some((0x0403_0201, 5)));
        assert_eq!(packed(&[0x0f, 1], 0), None);
    }

    #[test]
    fn signs() {
        assert_eq!(signed(&[0xfe], 0), Some((-1, 1)));
        assert_eq!(signed(&[0x02], 0), Some((1, 1)));
        assert_eq!(signed(&[0b1111_1101, 0xff], 0), Some((-1, 2)));
        assert_eq!(signed(&[0x0f, 0xfe, 0xff, 0xff, 0xff], 0), Some((-2, 5)));
    }
}
