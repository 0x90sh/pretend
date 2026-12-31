//! Trace events as text: what their arguments point to, and their data by its form if the event does not describe it.

use super::*;
use crate::windows::eventlog::table::table;

/// Pieces of data of one event that are shown.
const PIECES: usize = 8;
/// `MAX_EVENT_DATA_DESCRIPTORS`.
const PARTS: usize = 128;
/// Bytes of data of one event that are read for its fields.
const MOST: usize = 8192;
/// Types of an `EVENT_DATA_DESCRIPTOR`: data of the event, and the names and types of its fields.
const DATA: u8 = 0;
const ABOUT: u8 = 1;

/// The text of an argument of a trace function, nothing for arguments without a special meaning.
pub fn shown(w: &Windows, m: &Machine, function: &str, arg: &str, i: usize, a: &[u64]) -> Option<String> {
    if function == "WmiTraceMessage" && arg == "data" {
        return Some(message(m, &a[i..]));
    }
    let v = a[i];
    if !function.starts_with("Etw") && function != "WmiTraceMessage" || v == 0 {
        return None;
    }
    match arg {
        "reghandle" => w.ke().etw.providers.get(&v).map(|p| p.name.to_string()),
        "providerid" => Some(provider(m, v)),
        "activityid" | "relatedactivityid" | "messageguid" => guid(m, v),
        "eventdescriptor" => {
            let mut b = [0; 16];
            (m.cpu.peek(v, &mut b) == b.len()).then(|| described(&b))
        }
        // the number of pieces precedes the data
        "userdata" => Some(data(m, v, a[i.checked_sub(1)?] as u32 as usize)),
        _ => None,
    }
}

fn guid(m: &Machine, at: u64) -> Option<String> {
    let mut b = [0; 16];
    (m.cpu.peek(at, &mut b) == b.len()).then(|| format!("{{{}}}", uuid_text(&b)))
}

pub fn provider(m: &Machine, at: u64) -> String {
    match guid(m, at) {
        Some(g) => table().by_guid(&g).map_or(g, |p| p.name.into()),
        None => hex(at),
    }
}

pub fn name_in_traits(m: &Machine, at: u64, size: usize) -> Option<String> {
    let mut b = vec![0; size.min(512)];
    let n = m.cpu.peek(at, &mut b);
    let t = b.get(2..n)?;
    let name = std::str::from_utf8(&t[..t.iter().position(|c| *c == 0)?]).ok()?;
    (!name.is_empty() && !name.contains(char::is_control)).then(|| name.to_string())
}

/// An `EVENT_DESCRIPTOR`. Fields that are usually zero are left out if they are.
fn described(b: &[u8; 16]) -> String {
    let half = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]) as u64;
    let keyword = b[8..].iter().rev().fold(0, |n, b| n << 8 | *b as u64);
    let mut out = format!("event {} level {}", half(0), b[4]);
    for (name, v) in [("version", b[2] as u64), ("channel", b[3] as u64), ("opcode", b[5] as u64), ("task", half(6))] {
        if v != 0 {
            out += &format!(" {name} {v}")
        }
    }
    if keyword != 0 {
        out += &format!(" keyword {keyword:#x}")
    }
    out
}

/// The data that an array of `EVENT_DATA_DESCRIPTOR` names.
fn data(m: &Machine, list: u64, count: usize) -> String {
    let part = |i: usize| {
        let at = list.wrapping_add(i as u64 * 16);
        let field = |o: u64, n: usize| peek_n(m, at.wrapping_add(o), n);
        (field(0, 8), field(8, 4) as usize, field(12, 1) as u8)
    };
    let parts: Vec<(u64, usize, u8)> = (0..count.min(PARTS)).map(part).collect();
    if let Some(t) = with_fields(m, &parts) {
        return t;
    }
    let mut all: Vec<String> = parts.iter().take(PIECES).map(|p| memory(m, p.0, p.1)).collect();
    if count > PIECES {
        all.push(format!("and {} more", count - PIECES))
    }
    format!("[{}]", all.join(" "))
}

fn with_fields(m: &Machine, parts: &[(u64, usize, u8)]) -> Option<String> {
    let i = parts.iter().position(|p| p.2 == ABOUT)?;
    let (at, size, _) = parts[i];
    if size > u16::MAX as usize {
        return None;
    }
    let mut about = vec![0; size];
    if m.cpu.peek(at, &mut about) < size {
        return None;
    }
    let mut b = vec![];
    for (at, size, _) in parts[i + 1..].iter().filter(|p| p.2 == DATA) {
        let from = b.len();
        b.resize((from + size).min(MOST), 0);
        let n = m.cpu.peek(*at, &mut b[from..]);
        if n < *size {
            // the fields behind a gap would be read at a wrong place
            b.truncate(from + n);
            break;
        }
    }
    fields::text(&about, &b)
}

/// The arguments of a WPP message: address and size of each one, up to an address of zero.
fn message(m: &Machine, a: &[u64]) -> String {
    let mut all: Vec<String> =
        a.chunks_exact(2).take_while(|p| p[0] != 0).map(|p| memory(m, p[0], p[1] as usize)).collect();
    if all.len() == a.len() / 2 {
        all.push("...".into())
    }
    format!("[{}]", all.join(" "))
}

fn memory(m: &Machine, at: u64, size: usize) -> String {
    let mut b = vec![0; size.min(256)];
    if m.cpu.peek(at, &mut b) < b.len() {
        return format!("{size} unreadable bytes at {at:#x}");
    }
    piece(&b, size)
}

/// Events do not say what their data is, so texts and small numbers are recognized by their form.
fn piece(b: &[u8], size: usize) -> String {
    let plain = |t: &[u16]| t.len() > 1 && t.iter().all(|c| (0x20..0x7f).contains(c));
    let short: Vec<u16> = b.iter().map(|c| *c as u16).collect();
    let wide: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    // the text of a `UNICODE_STRING` has no zero at its end
    let counted = size > 8 && size % 2 == 0;
    for (units, open) in [(&wide, counted), (&short, false)] {
        let end = units.iter().position(|c| *c == 0);
        let whole = end.map_or(open || size > b.len(), |e| e + 1 == units.len());
        let text = &units[..end.unwrap_or(units.len())];
        if whole && plain(text) {
            return show::quote(&String::from_utf16_lossy(text));
        }
    }
    match size {
        1 | 2 | 4 | 8 => hex(b.iter().rev().fold(0, |n, b| n << 8 | *b as u64)),
        _ => bytes(b, size),
    }
}

pub fn bytes(b: &[u8], size: usize) -> String {
    if size == 0 {
        return "empty".into();
    }
    let start: String = b.iter().take(16).map(|b| format!("{b:02x}")).collect();
    format!("{size} bytes {start}{}", if size > 16 { "..." } else { "" })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::mm::tests::machine;
    use pretend_core::mem::{Back, R, W};

    const AT: u64 = 0x10_0000;

    #[test]
    fn descriptors_show_what_is_set() {
        let mut b = [0; 16];
        b[..2].copy_from_slice(&300u16.to_le_bytes());
        b[4] = 4;
        assert_eq!(described(&b), "event 300 level 4");
        b[3] = 11;
        b[6] = 2;
        b[15] = 0x80;
        assert_eq!(described(&b), "event 300 level 4 channel 11 task 2 keyword 0x8000000000000000");
    }

    #[test]
    fn data_is_shown_by_its_form() {
        let of = |b: &[u8]| piece(b, b.len());
        assert_eq!(of(&wide0("C:\\a.sys")), r#""C:\\a.sys""#);
        assert_eq!(of(&to_wide("C:\\a.sys")), r#""C:\\a.sys""#);
        assert_eq!(of(b"started\0"), "\"started\"");
        assert_eq!(of(&0x1234u32.to_le_bytes()), "0x1234");
        assert_eq!(of(&5u64.to_le_bytes()), "0x5");
        assert_eq!(of(&to_wide("abcd")), "0x64006300620061");
        assert_eq!(of(&[]), "empty");
        assert_eq!(of(&[1, 2, 3]), "3 bytes 010203");
        assert_eq!(piece(&[7; 256], 5000), format!("5000 bytes {}...", "07".repeat(16)));
        // a longer text of which only the start was read
        assert!(piece(&[b'a'; 256], 5000).starts_with("\"aaaa"));
    }

    #[test]
    fn events_with_and_without_fields() {
        let (w, mut m) = machine();
        m.cpu.map(AT, 0x1000, R | W, Back::Zero, 0, 0, AT);
        m.cpu.poke(AT + 0x100, b"\x0d\0\0Began\0Id\0\x08");
        m.cpu.poke(AT + 0x200, &7u32.to_le_bytes());
        let part = |at: u64, size: u32, kind: u32| Bytes::new().u64(at).u32(size).u32(kind).0;
        let list = [part(AT + 0x300, 4, 2), part(AT + 0x100, 13, 1), part(AT + 0x200, 4, 0)].concat();
        m.cpu.poke(AT, &list);
        let ask = |m: &Machine| shown(&w, m, "EtwWrite", "userdata", 4, &[0, 0, 0, 3, AT]).unwrap();
        assert_eq!(ask(&m), "Began {Id=7}");
        // the size in front of the names is another one, so they are data like everything else
        m.cpu.poke(AT + 0x100, &[0x0e]);
        assert_eq!(ask(&m), "[0x0 13 bytes 0e0000426567616e0049640008 0x7]")
    }

    #[test]
    fn messages_end_at_the_first_address_of_zero() {
        let (w, mut m) = machine();
        m.cpu.map(AT, 0x1000, R | W, Back::Zero, 0, 0, AT);
        m.cpu.poke(AT, b"\x03\0\0\0open\0");
        let mut a = vec![1, 0x2b, AT, 10, AT, 4, AT + 4, 5, 0, 9, 9, 9];
        let ask = |a: &[u64]| shown(&w, &m, "WmiTraceMessage", "data", 4, a).unwrap();
        assert_eq!(ask(&a), "[0x3 \"open\"]");
        (a[8], a[9], a[10]) = (AT, 4, AT + 0x1000);
        assert_eq!(ask(&a), "[0x3 \"open\" 0x3 9 unreadable bytes at 0x101000 ...]")
    }
}
