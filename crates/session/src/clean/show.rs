//! Recovered functions as text.

use super::scene::Scene;
use iced_x86::{Decoder, DecoderOptions, Formatter, NasmFormatter};
use pretend_core::mem::{R, W};
use pretend_emit::{Emitted, Target};
use pretend_image::Names;
use pretend_ssa::shape::Shape;
use pretend_ssa::{text, End, Func};
use pretend_view::Listing;
use std::fmt::Write;

/// More lines than anybody reads. What is shown of them is decided later.
const MOST_LINES: usize = 20_000;
const LONGEST_TEXT: usize = 400;

/// A function as pseudo code.
pub fn code(f: &Func, names: &Names, addresses: bool, s: &Scene) -> Listing {
    let loaded = (s.module.0..s.module.1, s.in_file(s.module.0));
    let o = pretend_view::Options { addresses, most_lines: MOST_LINES, loaded };
    pretend_view::listing(f, names, &o, &|at| text_at(s, at))
}

/// The string at an address that the program cannot change, and whether its characters are wide.
fn text_at(s: &Scene, at: u64) -> Option<(String, bool)> {
    if !s.is_inside(at) || s.rights(at, 1) & (R | W) != R {
        return None;
    }
    let mut b = vec![0; 2 * LONGEST_TEXT];
    let n = s.mem.peek(at, &mut b);
    text_of(&b[..n])
}

fn text_of(b: &[u8]) -> Option<(String, bool)> {
    let good = |t: &String| t.chars().count() > 1 && t.chars().all(|c| !c.is_control() || "\r\n\t".contains(c));
    let narrow = b.iter().position(|c| *c == 0).and_then(|n| String::from_utf8(b[..n].into()).ok()).filter(good);
    if let Some(t) = narrow {
        return Some((t, false));
    }
    let units: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|c| *c != 0).collect();
    // other data often looks like characters of rare scripts
    let usual = units.len() < b.len() / 2 && units.iter().all(|c| *c < 0x250);
    String::from_utf16(&units).ok().filter(|t| usual && good(t)).map(|t| (t, true))
}

/// The function value by value, with names instead of addresses.
pub fn values(f: &Func, names: &Names) -> String {
    named(&text::print(f), names)
}

fn named(t: &str, names: &Names) -> String {
    let mut out = String::with_capacity(t.len());
    let mut rest = t;
    while let Some(i) = rest.find("0x") {
        out += &rest[..i];
        let end = rest[i + 2..].find(|c: char| !c.is_ascii_hexdigit()).map_or(rest.len(), |n| i + 2 + n);
        let word = &rest[i..end];
        let at = u64::from_str_radix(&word[2..], 16).ok();
        let name = at.and_then(|a| {
            let f = names.functions.get(&a).map(|f| &f.name);
            f.or_else(|| names.data.get(&a).map(|d| &d.name)).filter(|n| !n.is_empty())
        });
        out += name.map_or(word, |n| &n[..]);
        rest = &rest[end..]
    }
    out + rest
}

/// The blocks with their size and where they go, and the loops among them.
pub fn blocks(f: &Func) -> String {
    let s = Shape::of(f);
    let heads: Vec<u32> = s.loops().iter().map(|l| l.head.0).collect();
    let mut out = String::new();
    for b in &s.order {
        let x = f.block(*b);
        let to: Vec<String> = f.edges(*b).iter().map(|e| format!("b{}", e.to.0)).collect();
        let how = match &x.end {
            End::Jump(_) => "goes to",
            End::If(..) => "chooses",
            End::Switch(..) => "switches to",
            End::Ret(_) => "returns",
            End::Tail(_) => "ends with a call",
            End::Stop => "ends the program",
            End::Lost(..) => "is OPEN",
            End::Open => "has no end",
        };
        let head = if heads.contains(&b.0) { "   head of a loop" } else { "" };
        let _ =
            writeln!(out, "b{:<4} {:#x}   {} operations   {how} {}{head}", b.0, x.from, x.insts.len(), to.join(", "));
    }
    out
}

/// The new machine code, as it would be at the old address.
pub fn machine_code(e: &Emitted, bits: u32, at: u64, names: &Names) -> String {
    let code = &e.bytes[..(e.data as usize).min(e.bytes.len())];
    let mut form = NasmFormatter::new();
    form.options_mut().set_hex_prefix("0x");
    form.options_mut().set_hex_suffix("");
    let mut out = String::new();
    for i in &mut Decoder::with_ip(bits, code, at, DecoderOptions::NONE) {
        let mut t = String::new();
        form.format(&i, &mut t);
        let from = i.ip() - at;
        let fix = e.fixes.iter().find(|x| x.at as u64 >= from && (x.at as u64) < from + i.len() as u64);
        let to = fix.map(|x| match x.to {
            Target::At(a) => {
                let f = names.functions.get(&a).map(|f| f.name.clone());
                f.or_else(|| names.data.get(&a).map(|d| d.name.clone())).unwrap_or(format!("{a:#x}"))
            }
            Target::Here(n) => format!("+{n:#x}"),
        });
        let _ = writeln!(out, "+{from:<5x} {t}{}", to.map_or(String::new(), |t| format!("   ; {t}")));
    }
    let data = e.bytes.len() - code.len();
    if data > 0 {
        let _ = writeln!(out, "+{:<5x} {data} bytes of constants and tables", e.data);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretend_image::Function;

    #[test]
    fn strings_are_told_from_other_data() {
        let is = |b: &[u8]| text_of(b);
        assert_eq!(is(b"value: %d\n\0x"), Some(("value: %d\n".into(), false)));
        assert_eq!(is(b"o\0k\0\0\0"), Some(("ok".into(), true)));
        assert_eq!(is(&[0x41, 0, 0, 0, 7, 0, 0, 0]), None);
        assert_eq!(is(&[0x10, 0x20, 0x30, 0x40, 0, 0]), None);
    }

    #[test]
    fn addresses_become_names() {
        let mut n = Names::default();
        n.functions.insert(0x1000, Function { name: "check".into(), ..Function::default() });
        assert_eq!(named("call 0x1000(v1), 0x10", &n), "call check(v1), 0x10");
        assert_eq!(named("ends with 0x", &n), "ends with 0x");
    }
}
