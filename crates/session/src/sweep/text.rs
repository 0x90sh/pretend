//! Texts in memory that code just wrote. Bytes of other data can look like a short text, so one only
//! counts if a zero follows, and not if it is a part of an address.

use crate::say::text;
use crate::texts::good;
use pretend_core::mem::X;
use pretend_core::Cpu;

/// Characters of a text that are kept.
pub const LONGEST: usize = 400;
/// Bytes of a frame, and behind each argument, that are searched.
const MOST: u64 = 16 << 10;
pub const AREA: u64 = 0x400;
const SHOWN: usize = 200;
const LEAST: usize = 5;
/// An argument says more than a place in a frame.
const LEAST_GIVEN: usize = 4;

#[derive(Clone, Debug, PartialEq)]
pub struct Text {
    pub at: u64,
    /// One byte for each character.
    pub bytes: Vec<u8>,
    pub wide: bool,
    /// It goes on.
    pub cut: bool,
}

impl Text {
    /// Its bytes in memory.
    pub fn size(&self) -> usize {
        self.bytes.len() << self.wide as u32
    }

    pub fn plain(&self) -> String {
        String::from_utf8_lossy(&self.bytes).into_owned()
    }

    pub fn show(&self) -> String {
        let wide = if self.wide { "L" } else { "" };
        match self.cut {
            true => format!("{wide}{}...", text(&self.bytes[..SHOWN], SHOWN)),
            false => format!("{wide}{}", text(&self.bytes, SHOWN)),
        }
    }
}

fn is_text(c: u8) -> bool {
    good(c) || c == b'\n' || c == b'\r'
}

/// The characters from the start on, and whether a zero follows.
fn characters(b: &[u8], wide: bool) -> (usize, bool) {
    if wide {
        let n = b.chunks_exact(2).take_while(|c| is_text(c[0]) && c[1] == 0).count();
        return (n, b.get(2 * n..2 * n + 2) == Some(&[0, 0]));
    }
    let n = b.iter().take_while(|c| is_text(**c)).count();
    (n, b.get(n) == Some(&0))
}

fn taken(at: u64, b: &[u8], n: usize, wide: bool) -> Text {
    let bytes = b.iter().step_by(1 + wide as usize).take(n.min(LONGEST)).copied().collect();
    Text { at, bytes, wide, cut: n > LONGEST }
}

/// The texts of a range, which was written by the function.
pub fn all(c: &Cpu, from: u64, to: u64) -> Vec<(u64, Text)> {
    let mut b = vec![0; to.saturating_sub(from).min(MOST) as usize];
    let n = c.peek(from, &mut b);
    let b = &b[..n];
    let mut v = vec![];
    let mut i = 0;
    while i < b.len() {
        let ((n, ends), (w, wide_ends)) = (characters(&b[i..], false), characters(&b[i..], true));
        let at = from + i as u64;
        if w >= LEAST && (wide_ends || w > LONGEST) {
            v.push((at, taken(at, &b[i..], w, true)));
            i += 2 * w;
            continue;
        }
        if n >= LEAST && (ends || n > LONGEST) && !is_address(c, at, n) {
            v.push((at, taken(at, &b[i..], n, false)))
        }
        i += n + 1
    }
    v
}

/// Hands all texts with an end to `f`.
pub fn each(b: &[u8], wide: bool, mut f: impl FnMut(Vec<u8>)) {
    let mut i = 0;
    while i < b.len() {
        let (n, ends) = characters(&b[i..], wide);
        if n >= LEAST_GIVEN && (ends || n > LONGEST) {
            f(taken(0, &b[i..], n, wide).bytes)
        }
        i += if wide { (2 * n).max(1) } else { n + 1 }
    }
}

/// Whether a few characters are only the bytes of an address.
fn is_address(c: &Cpu, at: u64, n: usize) -> bool {
    let (word, mut b) = (at & !7, [0; 8]);
    c.peek(word, &mut b);
    at + n as u64 <= word + 8 && c.mem.region(u64::from_le_bytes(b)).is_some()
}

/// The text that a pointer leads to, also through a structure with its length as Windows has it. Without
/// a width, which a prototype tells, it has to be a longer one that is not between instructions.
pub fn at(c: &Cpu, at: u64, width: Option<u8>, windows: bool) -> Option<Text> {
    if at < 0x1_0000 || width.is_none() && c.mem.prot(at).is_none_or(|p| p & X != 0) {
        return None;
    }
    let mut b = vec![0; 2 * LONGEST + 4];
    let n = c.peek(at, &mut b);
    b.truncate(n);
    let least = if width.is_some() { 1 } else { LEAST_GIVEN };
    for wide in [true, false].into_iter().filter(|w| width.is_none_or(|n| (n == 2) == *w)) {
        let (n, ends) = characters(&b, wide);
        if n >= least && (ends || n >= LONGEST) {
            return Some(taken(at, &b, n, wide)).filter(|_| wide || width.is_some() || !is_address(c, at, n));
        }
    }
    if width.is_some() || !windows || b.len() < 16 {
        return None;
    }
    let half = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]) as usize;
    let (len, room, to) = (half(0), half(2), u64::from_le_bytes(b[8..16].try_into().unwrap()));
    if len < 2 * LEAST_GIVEN || len % 2 != 0 || len > room || to < 0x1_0000 {
        return None;
    }
    let mut d = vec![0; len.min(2 * LONGEST + 2)];
    let whole = c.peek(to, &mut d) == d.len();
    (whole && characters(&d, true).0 == d.len() / 2).then(|| taken(to, &d, d.len() / 2, true))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretend_core::mem::{Mem, R, W};

    const AT: u64 = 0x10_0000;

    fn cpu(b: &[u8]) -> Box<Cpu> {
        let mut mem = Mem::new();
        mem.map_zero(AT, 0x1000, R | W);
        let mut c = Cpu::new(mem);
        c.poke(AT, b);
        c
    }

    fn shown(b: &[u8]) -> Vec<String> {
        all(&cpu(b), AT, AT + 0x200).iter().map(|t| t.1.show()).collect()
    }

    #[test]
    fn texts_of_a_frame() {
        assert_eq!(
            shown(b"\x01first\0\0\x02s\0e\0c\0o\0n\0d\0\0\0two\nlines\0"),
            ["\"first\"", "L\"second\"", "\"two\\nlines\""]
        );
        // without an end, and too short
        assert!(shown(b"abcdefgh\x80abcd\0").is_empty());
        assert!(shown(&[b'a'; 0x200])[0].ends_with("aa\"..."));
        // 0x4145474951 would be a text, but memory is there
        let mut c = cpu(b"");
        let word = 0x41_4547_4951u64;
        c.poke(AT, &word.to_le_bytes());
        assert_eq!(all(&c, AT, AT + 16).len(), 1);
        c.mem.map_zero(word & !0xfff, 0x1000, R);
        assert!(all(&c, AT, AT + 16).is_empty())
    }

    #[test]
    fn texts_of_arguments() {
        let show = |b: &[u8], width| at(&cpu(b), AT, width, true).map(|t| t.show());
        assert_eq!(show(b"ok\0", Some(1)).unwrap(), "\"ok\"");
        assert_eq!(show(b"ok\0", None), None);
        assert_eq!(show(b"o\0k\0e\0y\0\0\0", None).unwrap(), "L\"okey\"");
        // 8 of 10 bytes at the address behind the lengths
        let mut b = [8, 0, 10, 0, 0, 0, 0, 0].to_vec();
        b.extend((AT + 16).to_le_bytes());
        b.extend(b"n\0a\0m\0e\0");
        assert_eq!(show(&b, None).unwrap(), "L\"name\"")
    }
}
