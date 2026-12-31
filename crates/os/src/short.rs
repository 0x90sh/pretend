//! Short names (8.3), which NTFS gives to every file whose name is not short already.

fn plain(c: char) -> bool {
    c.is_ascii() && !c.is_ascii_control() && !" .+,;=[]\"*/:<>?\\|".contains(c)
}

pub fn is_short(name: &str) -> bool {
    let (base, ext) = name.split_once('.').unwrap_or((name, "x"));
    (1..=8).contains(&base.len()) && (1..=3).contains(&ext.len()) && base.chars().chain(ext.chars()).all(plain)
}

fn parts(name: &str) -> (String, String) {
    let clean = |s: &str| -> String {
        let keep = |c: char| match c {
            '+' | ',' | ';' | '=' | '[' | ']' => Some('_'),
            c if plain(c) => Some(c.to_ascii_uppercase()),
            _ => None,
        };
        s.chars().filter_map(keep).collect()
    };
    match name.trim_start_matches('.').rsplit_once('.') {
        Some((base, ext)) if !ext.is_empty() => (clean(base), clean(ext).chars().take(3).collect()),
        _ => (clean(name), String::new()),
    }
}

fn sum(name: &str) -> String {
    let s = name.encode_utf16().fold(0u16, |s, c| s.wrapping_mul(37).wrapping_add(c));
    let v = (s as i32).wrapping_mul(314_159_269).unsigned_abs() % 1_000_000_007;
    (0..4).map(|i| char::from_digit(v >> (4 * i) & 15, 16).unwrap().to_ascii_uppercase()).collect()
}

/// Finds a free short name. After four attempts only two letters of the name stay, followed by a
/// checksum.
pub fn shorten(name: &str, taken: impl Fn(&str) -> bool) -> Option<String> {
    let (base, ext) = parts(name);
    let begin = |n: usize| base.chars().take(n).collect::<String>();
    let few = if base.len() <= 2 { 0 } else { 4 };
    let (first, second) = (begin(6), begin(2) + &sum(name));
    (1..=few).map(|n| (&first, n)).chain((1..100_000).map(|n| (&second, n))).find_map(|(base, n)| {
        let n = format!("~{n}");
        let keep = base.len().min(8 - n.len());
        let s = format!("{}{n}{}{ext}", &base[..keep], if ext.is_empty() { "" } else { "." });
        (!taken(&s)).then_some(s)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for (long, first, fifth) in [
            ("Program Files", "PROGRA~1", "PR7B53~1"),
            ("pdlongname.htm", "PDLONG~1.HTM", "PD15C1~1.HTM"),
            (".gitignore", "GITIGN~1", "GI250A~1"),
            (".a", "A67ED~1", "A67ED~5"),
            ("..a", "A7CB7~1", "A7CB7~5"),
            ("a b", "AB2761~1", "AB2761~5"),
            ("a.b c", "A4F39~1.BC", "A4F39~5.BC"),
            ("ab.cdef", "AB9F6F~1.CDE", "AB9F6F~5.CDE"),
            ("x.y.z", "XY4B19~1.Z", "XY4B19~5.Z"),
            ("long.name.with.dots.txt", "LONGNA~1.TXT", "LO42F6~1.TXT"),
            ("a+b.txt", "A_B~1.TXT", "A_129D~1.TXT"),
            ("[x].t", "_X_~1.T", "_X3B19~1.T"),
            ("\u{e4}\u{f6}\u{fc}.txt", "5A39~1.TXT", "5A39~5.TXT"),
            ("\u{e4}\u{f6}\u{fc}long.txt", "LONG~1.TXT", "LO5629~1.TXT"),
            ("a..b", "A1598~1.B", "A1598~5.B"),
            ("end.", "END~1", "ENB0E4~1"),
            ("foo.txt.", "FOOTXT~1", "FO5736~1"),
            ("~~~~~~~~~", "~~~~~~~1", "~~A3F1~1"),
        ] {
            assert_eq!(shorten(long, |_| false).unwrap(), first, "{long}");
            let n = std::cell::Cell::new(0);
            let taken = |_: &str| n.replace(n.get() + 1) < 4;
            assert_eq!(shorten(long, taken).unwrap(), fifth, "{long}");
        }
        for name in ["abcdefgh.txt", "lower.txt", "a'b", "A"] {
            assert!(is_short(name), "{name}")
        }
        for name in ["abcdefghi", "a b", "a.html", "end.", "a,b", ".a", "x.y.z"] {
            assert!(!is_short(name), "{name}")
        }
    }
}
