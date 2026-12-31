//! Events that describe their own data, as TraceLogging writes them: a name, then names and types of all fields. The
//! format is documented in `TraceLoggingProvider.h` of the Windows SDK.

use super::content::bytes;
use super::*;
use std::net::Ipv4Addr;

/// A type whose fields follow. Their number is in place of the format.
const STRUCT: u8 = 24;
/// Another byte follows.
const MORE: u8 = 0x80;
const DEEPEST: u32 = 4;
const MOST_FIELDS: usize = 256;
/// Values that are read of one event. Arrays of empty structures take no data, so their size limits nothing.
const MOST_VALUES: usize = 4096;
/// Elements of an array that are shown.
const ITEMS: usize = 8;
/// Length of the text after which no further field is added.
const LONG: usize = 800;

enum Count {
    One,
    Fixed(u16),
    /// The number is part of the data.
    Stored,
    /// Only the provider knows how the data is stored.
    Unknown,
}

struct Field {
    name: String,
    kind: u8,
    format: u8,
    count: Count,
    inner: Vec<Field>,
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    fn byte(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn half(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_le_bytes([b[0], b[1]]))
    }

    fn counted(&mut self) -> Option<&'a [u8]> {
        let n = self.half()?;
        self.take(n as usize)
    }

    /// Everything up to a zero with this number of bytes, which is skipped.
    fn ended(&mut self, width: usize) -> Option<&'a [u8]> {
        let n = self.0.chunks_exact(width).position(|c| c.iter().all(|b| *b == 0))?;
        let t = self.take(n * width)?;
        self.take(width)?;
        Some(t)
    }

    fn name(&mut self) -> Option<String> {
        let t = String::from_utf8_lossy(self.ended(1)?);
        Some(t.chars().take(80).map(|c| if c.is_control() { '.' } else { c }).collect())
    }

    fn tags(&mut self) -> Option<()> {
        while self.byte()? & MORE != 0 {}
        Some(())
    }

    fn field(&mut self, deeper: u32, left: &mut usize) -> Option<Field> {
        *left = left.checked_sub(1)?;
        let name = self.name()?;
        let kind = self.byte()?;
        let format = if kind & MORE != 0 { self.byte()? } else { 0 };
        if format & MORE != 0 {
            self.tags()?
        }
        let count = match kind >> 5 & 3 {
            0 => Count::One,
            1 => Count::Fixed(self.half()?),
            2 => Count::Stored,
            _ => {
                self.counted()?;
                Count::Unknown
            }
        };
        let (kind, format, mut inner) = (kind & 31, format & !MORE, vec![]);
        if kind == STRUCT {
            let deeper = deeper.checked_sub(1)?;
            for _ in 0..format {
                inner.push(self.field(deeper, left)?)
            }
        }
        Some(Field { name, kind, format, count, inner })
    }
}

struct Values<'a> {
    data: Reader<'a>,
    left: usize,
}

/// Each function adds text and returns false if the data ends too early. Then the place of all later fields is unknown.
impl Values<'_> {
    fn list(&mut self, all: &[Field], out: &mut String) -> bool {
        out.push('{');
        for (i, f) in all.iter().enumerate() {
            if i > 0 {
                out.push(' ')
            }
            if out.len() > LONG {
                *out += "...}";
                return false;
            }
            if !self.field(f, out) {
                *out += if i + 1 < all.len() { " ...}" } else { "}" };
                return false;
            }
        }
        out.push('}');
        true
    }

    fn field(&mut self, f: &Field, out: &mut String) -> bool {
        *out += &f.name;
        out.push('=');
        let n = match f.count {
            Count::One => return self.one(f, out),
            Count::Fixed(n) => Some(n),
            Count::Stored => self.data.half(),
            Count::Unknown => None,
        };
        let Some(n) = n.map(|n| n as usize) else {
            out.push('?');
            return false;
        };
        out.push('[');
        let (mut unseen, mut whole) = (String::new(), true);
        for i in 0..n {
            if i > 0 && i < ITEMS {
                out.push(' ')
            }
            unseen.clear();
            whole = self.one(f, if i < ITEMS { &mut *out } else { &mut unseen });
            if !whole {
                break;
            }
        }
        if n > ITEMS && (whole || !unseen.is_empty()) {
            *out += &format!(" and {} more", n - ITEMS)
        }
        out.push(']');
        whole
    }

    fn one(&mut self, f: &Field, out: &mut String) -> bool {
        let left = self.left.checked_sub(1);
        self.left = left.unwrap_or(0);
        if f.kind == STRUCT && left.is_some() {
            return self.list(&f.inner, out);
        }
        let v = left.and_then(|_| value(&mut self.data, f));
        *out += v.as_deref().unwrap_or("?");
        v.is_some()
    }
}

/// The numbers are those of `TlgIn_t` for the type and `TlgOut_t` for the format.
fn value(r: &mut Reader, f: &Field) -> Option<String> {
    let ansi = |b: &[u8]| show::quote(&String::from_utf8_lossy(b));
    let size = match f.kind {
        1 => return Some(show::quote(&from_wide(r.ended(2)?))),
        2 => return Some(ansi(r.ended(1)?)),
        22 => return Some(show::quote(&from_wide(r.counted()?))),
        23 => return Some(ansi(r.counted()?)),
        14 | 25 => {
            let b = r.counted()?;
            return Some(bytes(b, b.len()));
        }
        15 => return Some(format!("{{{}}}", uuid_text(r.take(16)?))),
        18 => {
            let b = r.take(16)?;
            let [year, month, _, day, hour, minute, second, ms] =
                std::array::from_fn(|i| u16::from_le_bytes([b[2 * i], b[2 * i + 1]]));
            return Some(format!("{year}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}.{ms:03}"));
        }
        19 => {
            let n = *r.0.get(1)? as usize;
            return token::Sid::read(r.take(8 + 4 * n)?).map(|s| s.text());
        }
        3 | 4 => 1,
        5 | 6 => 2,
        7 | 8 | 11 | 13 | 20 => 4,
        9 | 10 | 12 | 17 | 21 => 8,
        _ => return None,
    };
    let n = r.take(size)?.iter().rev().fold(0u64, |n, b| n << 8 | *b as u64);
    let unused = 64 - 8 * size as u32;
    Some(match (f.kind, f.format) {
        (11, _) => f32::from_bits(n as u32).to_string(),
        (12, _) => f64::from_bits(n).to_string(),
        (13, _) | (_, 3) => (n != 0).to_string(),
        (_, 2) => char::from_u32(n as u32).map_or(hex(n), |c| format!("{c:?}")),
        (6, 7) => (n as u16).swap_bytes().to_string(),
        (8, 8) => Ipv4Addr::from((n as u32).to_le_bytes()).to_string(),
        (_, 14) => crate::windows::show::status(n).to_string(),
        // 15 is an `HRESULT`
        (17 | 20 | 21, _) | (_, 4 | 15) => hex(n),
        (3 | 5 | 7 | 9, _) => ((n << unused) as i64 >> unused).to_string(),
        _ => n.to_string(),
    })
}

/// The name of an event and its fields. Nothing if `about` is no description. A `?` is a value that cannot be read.
pub fn text(about: &[u8], data: &[u8]) -> Option<String> {
    let mut r = Reader(about);
    if r.half()? as usize != about.len() {
        return None;
    }
    r.tags()?;
    let mut out = r.name()?;
    let (mut all, mut left) = (vec![], MOST_FIELDS);
    while r.0.iter().any(|b| *b != 0) {
        all.push(r.field(DEEPEST, &mut left)?)
    }
    if !all.is_empty() {
        out.push(' ');
        Values { data: Reader(data), left: MOST_VALUES }.list(&all, &mut out);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn about(fields: &[&[u8]]) -> Vec<u8> {
        let b = [&b"\0Event\0"[..], &fields.concat()].concat();
        [&(b.len() as u16 + 2).to_le_bytes()[..], &b].concat()
    }

    fn read(fields: &[&[u8]], data: &[&[u8]]) -> String {
        text(&about(fields), &data.concat()).unwrap()
    }

    #[test]
    fn fields_have_names_and_types() {
        let fields: [&[u8]; 12] = [
            b"Path\0\x01",
            b"Image\0\x02",
            b"Name\0\x16",
            b"Change\0\x07",
            b"Mask\0\x86\x04",
            b"Status\0\x88\x0e",
            b"On\0\x0d",
            b"From\0\x88\x08",
            b"Port\0\x86\x07",
            b"Part\0\x0c",
            b"Data\0\x0e",
            b"At\0\x15",
        ];
        let data: [&[u8]; 12] = [
            &wide0("C:\\a"),
            b"x.sys\0",
            b"\x04\0a\0b\0",
            &(-5i32).to_le_bytes(),
            &[0x34, 0x12],
            &st::ACCESS_DENIED.to_le_bytes(),
            &[1, 0, 0, 0],
            &[10, 0, 0, 7],
            &[1, 0xbb],
            &0.5f64.to_le_bytes(),
            &[2, 0, 0xab, 0xcd],
            &0x1000u64.to_le_bytes(),
        ];
        assert_eq!(
            read(&fields, &data),
            "Event {Path=\"C:\\\\a\" Image=\"x.sys\" Name=\"ab\" Change=-5 Mask=0x1234 Status=ACCESS_DENIED On=true \
             From=10.0.0.7 Port=443 Part=0.5 Data=2 bytes abcd At=0x1000}"
        );
        assert_eq!(read(&[b"Result\0\x87\x0f"], &[&[5, 0, 7, 0x80]]), "Event {Result=0x80070005}");
        assert_eq!(read(&[], &[]), "Event")
    }

    #[test]
    fn arrays_and_structures() {
        let places: &[&[u8]] = &[b"Place\0\xd8\x02", b"X\0\x03", b"Y\0\x04", b"Last\0\x24\x03\0"];
        let data: &[&[u8]] = &[&[2, 0, 0xff, 1, 2, 0xfe, 7, 8, 9]];
        assert_eq!(read(places, data), "Event {Place=[{X=-1 Y=1} {X=2 Y=254}] Last=[7 8 9]}");
        let fields: &[&[u8]] = &[b"N\0\x44", b"M\0\x04"];
        let many: Vec<u8> = (0..10).collect();
        assert_eq!(read(fields, &[&[10, 0], &many, &[5]]), "Event {N=[0 1 2 3 4 5 6 7 and 2 more] M=5}");
        // tags of a field, and data that only its provider can read
        let fields: &[&[u8]] = &[b"N\0\x84\x80\x81\x01", b"Own\0\x64\x01\0z", b"M\0\x04"];
        assert_eq!(read(fields, &[&[1, 2]]), "Event {N=1 Own=? ...}")
    }

    #[test]
    fn data_that_ends_early() {
        let fields: &[&[u8]] = &[b"A\0\x06", b"B\0\x08", b"C\0\x04"];
        assert_eq!(read(fields, &[&[1, 0, 2, 0]]), "Event {A=1 B=? ...}");
        assert_eq!(read(&[b"T\0\x01"], &[b"a\0b\0"]), "Event {T=?}");
        assert_eq!(read(&[b"N\0\x44", b"M\0\x04"], &[&[9, 0, 1, 2]]), "Event {N=[1 2 ?] ...}")
    }

    #[test]
    fn descriptions_that_are_none() {
        assert_eq!(text(&[], &[]), None);
        assert_eq!(text(b"\x09\0\0Event\0", &[]), Some("Event".into()));
        assert_eq!(text(b"\x0a\0\0Event\0", &[]), None);
        assert_eq!(text(&about(&[b"A\0"]), &[]), None);
        // a structure that contains itself without end
        let deep = [&b"S\0\x98\x01"[..]; 6];
        assert_eq!(text(&about(&deep), &[]), None);
        assert_eq!(text(&about(&[b"A\nB\0\x04"]), &[3]), Some("Event {A.B=3}".into()))
    }

    #[test]
    fn empty_structures_in_large_arrays_end() {
        let nested: Vec<u8> = [&b"S\0\xb8\x01\xff\xff"[..]; 3].concat();
        let t = text(&about(&[&nested, b"S\0\xb8\0\xff\xff"]), &[]).unwrap();
        assert!(t.starts_with("Event {S=[{S=[{S=[{S=[{} {} {}") && t.len() < 4 * LONG, "{t}")
    }
}
