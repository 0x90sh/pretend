//! Repeated calls in a listing become one entry with a count. What differs between them, such as the
//! names of six files, is listed next to the count.

use crate::say::{count, some};
use std::collections::HashSet;

const MOST_VALUES: usize = 40;
const MOST_LENGTH: usize = 2000;
const MOST_NUMBERS: usize = 8;

/// Finds repetitions: position, number of entries that repeat together, and how often.
pub fn folded<T: PartialEq>(keys: &[T]) -> Vec<(usize, usize, usize)> {
    let (mut out, mut at) = (vec![], 0);
    while at < keys.len() {
        let mut best = (1, 1);
        for p in 1..=8usize {
            let mut n = 1;
            while at + (n + 1) * p <= keys.len() && (0..p).all(|j| keys[at + j] == keys[at + n * p + j]) {
                n += 1
            }
            if n >= 4 {
                best = (p, n);
                break;
            }
        }
        out.push((at, best.0, best.1));
        at += best.0 * best.1
    }
    out
}

/// The part of an argument that tells calls apart: a text, a named object, a flag or a plain number.
/// Addresses and contents of structures and buffers do not count.
fn fact(value: &str) -> Option<&str> {
    let named = |v: &str| v.bytes().any(|b| b.is_ascii_alphabetic() || b == b'\\');
    match value {
        v if v.starts_with(['{', '<', '[', '(']) => None,
        v if v.starts_with("0x") => v.split_once(' ').map(|x| x.1).filter(|n| named(n)),
        v if v.contains("+0x") && !v.contains('"') => None,
        v => Some(v),
    }
}

fn parts(arg: &str) -> (&str, &str) {
    let name = |n: &str| !n.is_empty() && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    arg.split_once('=').filter(|x| name(x.0)).unwrap_or(("", arg))
}

/// What the arguments of calls at one place had besides those of the first call:
/// `filename="b", "c"`. Empty if they were all the same.
pub fn different<'a>(mut calls: impl Iterator<Item = &'a [String]>) -> String {
    let Some(first) = calls.next() else { return String::new() };
    let mut seen: Vec<(&str, Vec<&str>)> = first.iter().map(|a| parts(a)).map(|(n, v)| (n, vec![v])).collect();
    let mut known: HashSet<(usize, &str)> = seen.iter().enumerate().map(|(i, s)| (i, s.1[0])).collect();
    for call in calls {
        for (i, arg) in call.iter().enumerate() {
            let (name, value) = parts(arg);
            let k = if name.is_empty() { i } else { seen.iter().position(|s| s.0 == name).unwrap_or(seen.len()) };
            if k == seen.len() && !name.is_empty() {
                // an argument that the first call did not show
                seen.push((name, vec![value]))
            } else if k < seen.len() && fact(value).is_some() && known.insert((k, value)) {
                seen[k].1.push(value)
            }
        }
    }
    let mut out = vec![];
    for (i, (name, values)) in seen.iter().enumerate() {
        let mut told = HashSet::from([fact(values[0])]);
        let new: Vec<&str> = values[1..].iter().filter_map(|v| fact(v)).filter(|v| told.insert(Some(v))).collect();
        if new.is_empty() {
            continue;
        }
        let name = if name.is_empty() { format!("argument {}", i + 1) } else { name.to_string() };
        let numbers: Vec<i64> = new.iter().filter_map(|v| v.parse().ok()).collect();
        if numbers.len() == new.len() && new.len() > MOST_NUMBERS {
            let (low, high) = (numbers.iter().min().unwrap(), numbers.iter().max().unwrap());
            out.push(format!("{name}={} different numbers from {low} to {high}", count(new.len() as u64 + 1)));
            continue;
        }
        let mut length = 0;
        let fits = new.iter().take(MOST_VALUES).take_while(|v| {
            length += v.len() + 2;
            length <= MOST_LENGTH
        });
        let fits = fits.count().max(1);
        let more = new.len() - fits;
        let more = if more > 0 { format!(" and {}", some(more as u64, "other")) } else { String::new() };
        out.push(format!("{name}={}{more}", new[..fits].join(", ")))
    }
    out.join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn differ(calls: &[&[&str]]) -> String {
        let l: Vec<Vec<String>> = calls.iter().map(|c| c.iter().map(|a| a.to_string()).collect()).collect();
        different(l.iter().map(|c| &c[..]))
    }

    #[test]
    fn repetitions() {
        assert_eq!(folded(&[1, 1, 1, 1, 2]), [(0, 1, 4), (4, 1, 1)]);
        assert_eq!(folded(&[1, 2, 1, 2, 1, 2, 1, 2]), [(0, 2, 4)]);
        assert_eq!(folded(&[1, 1, 1]), [(0, 1, 1), (1, 1, 1), (2, 1, 1)]);
    }

    #[test]
    fn what_differs() {
        let file = |n: &'static str| [n, "access=GENERIC_READ"];
        assert_eq!(
            differ(&[&file(r#"name="a""#), &file(r#"name="b""#), &file(r#"name="a""#), &file(r#"name="c""#)]),
            r#"name="b", "c""#
        );
        assert_eq!(differ(&[&["buffer=0x1000", "size=4"], &["buffer=0x2000", "size=4"]]), "");
        assert_eq!(differ(&[&["key=0x44 HKLM\\Software"], &["key=0x48 HKLM\\Software\\A"]]), "key=HKLM\\Software\\A");
        assert_eq!(differ(&[&[r#"0x401000 "x""#, "1"], &[r#""y""#, "2"]]), r#"argument 1="y"; argument 2=2"#);
        let many: Vec<String> = (0..20).map(|i| format!("size={i}")).collect();
        let calls: Vec<&[String]> = many.chunks(1).collect();
        assert_eq!(different(calls.into_iter()), "size=20 different numbers from 1 to 19");
        assert_eq!(differ(&[&["name=NULL"], &[r#"name="late""#]]), r#"name="late""#);
        assert_eq!(differ(&[]), "");
    }
}
