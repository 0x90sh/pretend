//! What functions of the C library do, written against a small model of memory. A function of the
//! program that leaves the same memory and the same result behind in every test call gets the name.

use crate::lab::{World, AREAS};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Back {
    /// The whole register.
    Full,
    Int,
    Sign,
    Truth,
    /// The changed memory identifies the function, whatever it returns.
    Any,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Shape {
    /// Two texts and a length.
    Pair(usize),
    /// A text, a character and a length.
    Letter(usize),
    /// A character.
    Class,
    /// Memory and its size.
    Sized,
    /// Destination, its size, source, length.
    Checked(usize),
    /// A number as text, a place for its end, the base.
    Number(usize),
    /// A number, a place for its text, the base.
    Digits,
}

pub struct Known {
    pub name: &'static str,
    pub shape: Shape,
    pub back: Back,
    act: fn(&mut World, usize) -> Option<u64>,
}

const LONGEST: usize = 0x8000;

fn unit(w: &World, p: u64, s: usize) -> Option<u32> {
    Some(w.number(&w.read(p, s)?))
}

fn units(w: &World, p: u64, s: usize, most: usize) -> Option<Vec<u32>> {
    let mut v = vec![];
    while v.len() < most {
        if v.len() > LONGEST {
            return None;
        }
        match unit(w, p + (v.len() * s) as u64, s)? {
            0 => break,
            x => v.push(x),
        }
    }
    Some(v)
}

fn put(w: &mut World, p: u64, s: usize, v: &[u32]) -> Option<()> {
    let b: Vec<u8> = v.iter().flat_map(|x| w.bytes(*x, s)).collect();
    w.write(p, &b)
}

fn text(w: &World, i: usize, s: usize) -> Option<Vec<u32>> {
    units(w, w.arg(i), s, usize::MAX)
}

fn count(w: &World, i: usize) -> Option<usize> {
    Some(w.arg(i) as usize).filter(|n| *n <= LONGEST)
}

fn low(c: u32) -> u32 {
    c + if (65..=90).contains(&c) { 32 } else { 0 }
}

fn high(c: u32) -> u32 {
    c - if (97..=122).contains(&c) { 32 } else { 0 }
}

fn ended(mut v: Vec<u32>) -> Vec<u32> {
    v.push(0);
    v
}

fn differ(a: &[u32], b: &[u32]) -> u64 {
    a.cmp(b) as i64 as u64
}

fn folded(v: Vec<u32>) -> Vec<u32> {
    v.into_iter().map(low).collect()
}

/// Both texts up to a length, with the final zero, so that a shorter one comes first.
fn two(w: &World, s: usize, most: usize) -> Option<(Vec<u32>, Vec<u32>)> {
    let get = |i| units(w, w.arg(i), s, most).map(|v| if v.len() < most { ended(v) } else { v });
    Some((get(0)?, get(1)?))
}

fn found(w: &World, i: Option<usize>, s: usize) -> u64 {
    i.map_or(0, |i| w.arg(0) + (i * s) as u64)
}

fn copied(w: &mut World, s: usize) -> Option<()> {
    let n = count(w, 2)? * s;
    let b = w.read(w.arg(1), n)?;
    w.write(w.arg(0), &b)
}

fn find(a: &[u32], b: &[u32]) -> Option<usize> {
    (0..=a.len().checked_sub(b.len())?).find(|i| a[*i..].starts_with(b))
}

fn raw(w: &World, i: usize, s: usize, n: usize) -> Option<Vec<u32>> {
    (0..n).map(|k| unit(w, w.arg(i) + (k * s) as u64, s)).collect()
}

fn letter(w: &World, s: usize) -> u32 {
    w.arg(1) as u32 & (u32::MAX >> (32 - 8 * s))
}

/// Checked copies return an error and may clear the destination when the text does not fit. Only
/// calls that fit are used.
fn fits(w: &World, i: usize, n: usize) -> Option<()> {
    (n <= count(w, i)?).then_some(())
}

fn value(w: &World, s: usize) -> Option<(i128, usize, bool)> {
    let v = text(w, 0, s)?;
    let mut base = w.arg(2) as u32;
    let mut i = v.iter().take_while(|c| **c == 32 || (9..=13).contains(*c)).count();
    let minus = v.get(i) == Some(&45);
    i += matches!(v.get(i), Some(43 | 45)) as usize;
    let digit = |c: Option<&u32>, base: u32| c.and_then(|c| char::from_u32(*c)?.to_digit(base.clamp(2, 36)));
    let hex = v.get(i) == Some(&48) && matches!(v.get(i + 1), Some(88 | 120)) && digit(v.get(i + 2), 16).is_some();
    if base == 0 {
        base = if hex {
            16
        } else if v.get(i) == Some(&48) {
            8
        } else {
            10
        }
    }
    if hex && base == 16 {
        i += 2
    }
    let (first, mut n) = (i, 0i128);
    while let Some(d) = digit(v.get(i), base) {
        n = (n * base as i128 + d as i128).min(1 << 100);
        i += 1
    }
    let end = if i > first { i } else { 0 };
    Some((n, end, minus))
}

fn parsed(w: &mut World, s: usize, bits: u32, signed: bool) -> Option<u64> {
    let (n, end, minus) = value(w, s)?;
    if w.arg(1) != 0 {
        let p = w.arg(0) + (end * s) as u64;
        let size = w.word as usize;
        let b = if w.big { (p << (64 - 8 * size)).to_be_bytes() } else { p.to_le_bytes() };
        w.write(w.arg(1), &b[..size])?
    }
    let (min, max) =
        if signed { (-(1i128 << (bits - 1)), (1i128 << (bits - 1)) - 1) } else { (0, (1i128 << bits) - 1) };
    let r = if signed {
        if minus { -n } else { n }.clamp(min, max)
    } else if n > max {
        max
    } else if minus {
        n.wrapping_neg()
    } else {
        n
    };
    Some(r as u64)
}

/// Without a base and an end. What a number out of range gives is not the same everywhere.
fn decimal(w: &mut World, s: usize, small: bool) -> Option<u64> {
    (w.args[1], w.args[2]) = (0, 10);
    let v = parsed(w, s, 64, true)?;
    (!small || v as i64 == v as i32 as i64).then_some(v)
}

macro_rules! table {
    ($($name:literal $shape:expr, $back:ident, $act:expr;)*) => {
        pub const KNOWN: &[Known] = &[$(Known { name: $name, shape: $shape, back: Back::$back, act: $act },)*];
    };
}

use Shape::*;
table! {
    "memcpy" Pair(1), Any, |w, s| { copied(w, s)?; Some(w.arg(0)) };
    "mempcpy" Pair(1), Full, |w, s| { copied(w, s)?; Some(w.arg(0) + w.arg(2)) };
    "bcopy" Pair(1), Any, |w, _| { let b = w.read(w.arg(0), count(w, 2)?)?; w.write(w.arg(1), &b)?; Some(0) };
    "memcmp" Pair(1), Sign, |w, s| { let n = count(w, 2)?; Some(differ(&raw(w, 0, s, n)?, &raw(w, 1, s, n)?)) };
    "bcmp" Pair(1), Truth, |w, s| { let n = count(w, 2)?; Some((raw(w, 0, s, n)? != raw(w, 1, s, n)?) as u64) };
    "memicmp" Pair(1), Sign, |w, s| { let n = count(w, 2)?; Some(differ(&folded(raw(w, 0, s, n)?), &folded(raw(w, 1, s, n)?))) };
    "strlen" Pair(1), Full, |w, s| Some(text(w, 0, s)?.len() as u64);
    "strcmp" Pair(1), Sign, |w, s| { let (a, b) = two(w, s, usize::MAX)?; Some(differ(&a, &b)) };
    "strncmp" Pair(1), Sign, |w, s| { let (a, b) = two(w, s, count(w, 2)?)?; Some(differ(&a, &b)) };
    "stricmp" Pair(1), Sign, |w, s| { let (a, b) = two(w, s, usize::MAX)?; Some(differ(&folded(a), &folded(b))) };
    "strnicmp" Pair(1), Sign, |w, s| { let (a, b) = two(w, s, count(w, 2)?)?; Some(differ(&folded(a), &folded(b))) };
    "stpcpy" Pair(1), Full, |w, s| { let v = text(w, 1, s)?; put(w, w.arg(0), s, &ended(v.clone()))?; Some(w.arg(0) + (v.len() * s) as u64) };
    "strcpy" Pair(1), Any, |w, s| { let v = ended(text(w, 1, s)?); put(w, w.arg(0), s, &v)?; Some(w.arg(0)) };
    "strncpy" Pair(1), Any, |w, s| { let n = count(w, 2)?; let mut v = units(w, w.arg(1), s, n)?; v.resize(n, 0); put(w, w.arg(0), s, &v)?; Some(w.arg(0)) };
    "stpncpy" Pair(1), Full, |w, s| { let n = count(w, 2)?; let mut v = units(w, w.arg(1), s, n)?; let k = v.len(); v.resize(n, 0); put(w, w.arg(0), s, &v)?; Some(w.arg(0) + (k * s) as u64) };
    "strcat" Pair(1), Any, |w, s| { let (at, v) = (text(w, 0, s)?.len(), ended(text(w, 1, s)?)); put(w, w.arg(0) + (at * s) as u64, s, &v)?; Some(w.arg(0)) };
    "strncat" Pair(1), Any, |w, s| { let (at, v) = (text(w, 0, s)?.len(), ended(units(w, w.arg(1), s, count(w, 2)?)?)); put(w, w.arg(0) + (at * s) as u64, s, &v)?; Some(w.arg(0)) };
    "strlcpy" Pair(1), Full, |w, s| { let (n, v) = (count(w, 2)?, text(w, 1, s)?); if n > 0 { let k = v.len().min(n - 1); put(w, w.arg(0), s, &ended(v[..k].to_vec()))? } Some(v.len() as u64) };
    "strstr" Pair(1), Full, |w, s| Some(found(w, find(&text(w, 0, s)?, &text(w, 1, s)?), s));
    "strcasestr" Pair(1), Full, |w, s| Some(found(w, find(&folded(text(w, 0, s)?), &folded(text(w, 1, s)?)), s));
    "strspn" Pair(1), Full, |w, s| { let b = text(w, 1, s)?; Some(text(w, 0, s)?.iter().take_while(|c| b.contains(c)).count() as u64) };
    "strcspn" Pair(1), Full, |w, s| { let b = text(w, 1, s)?; Some(text(w, 0, s)?.iter().take_while(|c| !b.contains(c)).count() as u64) };
    "strpbrk" Pair(1), Full, |w, s| { let b = text(w, 1, s)?; Some(found(w, text(w, 0, s)?.iter().position(|c| b.contains(c)), s)) };
    "wcslen" Pair(2), Full, |w, s| Some(text(w, 0, s)?.len() as u64);
    "wcscmp" Pair(2), Sign, |w, s| { let (a, b) = two(w, s, usize::MAX)?; Some(differ(&a, &b)) };
    "wcsncmp" Pair(2), Sign, |w, s| { let (a, b) = two(w, s, count(w, 2)?)?; Some(differ(&a, &b)) };
    "wcsicmp" Pair(2), Sign, |w, s| { let (a, b) = two(w, s, usize::MAX)?; Some(differ(&folded(a), &folded(b))) };
    "wcsnicmp" Pair(2), Sign, |w, s| { let (a, b) = two(w, s, count(w, 2)?)?; Some(differ(&folded(a), &folded(b))) };
    "wmemcpy" Pair(2), Any, |w, s| { copied(w, s)?; Some(w.arg(0)) };
    "wmemcmp" Pair(2), Sign, |w, s| { let n = count(w, 2)?; Some(differ(&raw(w, 0, s, n)?, &raw(w, 1, s, n)?)) };
    "wcscpy" Pair(2), Any, |w, s| { let v = ended(text(w, 1, s)?); put(w, w.arg(0), s, &v)?; Some(w.arg(0)) };
    "wcsncpy" Pair(2), Any, |w, s| { let n = count(w, 2)?; let mut v = units(w, w.arg(1), s, n)?; v.resize(n, 0); put(w, w.arg(0), s, &v)?; Some(w.arg(0)) };
    "wcpcpy" Pair(2), Full, |w, s| { let v = text(w, 1, s)?; put(w, w.arg(0), s, &ended(v.clone()))?; Some(w.arg(0) + (v.len() * s) as u64) };
    "wcpncpy" Pair(2), Full, |w, s| { let n = count(w, 2)?; let mut v = units(w, w.arg(1), s, n)?; let k = v.len(); v.resize(n, 0); put(w, w.arg(0), s, &v)?; Some(w.arg(0) + (k * s) as u64) };
    "wcscat" Pair(2), Any, |w, s| { let (at, v) = (text(w, 0, s)?.len(), ended(text(w, 1, s)?)); put(w, w.arg(0) + (at * s) as u64, s, &v)?; Some(w.arg(0)) };
    "wcsncat" Pair(2), Any, |w, s| { let (at, v) = (text(w, 0, s)?.len(), ended(units(w, w.arg(1), s, count(w, 2)?)?)); put(w, w.arg(0) + (at * s) as u64, s, &v)?; Some(w.arg(0)) };
    "wcsstr" Pair(2), Full, |w, s| Some(found(w, find(&text(w, 0, s)?, &text(w, 1, s)?), s));
    "wcsspn" Pair(2), Full, |w, s| { let b = text(w, 1, s)?; Some(text(w, 0, s)?.iter().take_while(|c| b.contains(c)).count() as u64) };
    "wcscspn" Pair(2), Full, |w, s| { let b = text(w, 1, s)?; Some(text(w, 0, s)?.iter().take_while(|c| !b.contains(c)).count() as u64) };
    "wcspbrk" Pair(2), Full, |w, s| { let b = text(w, 1, s)?; Some(found(w, text(w, 0, s)?.iter().position(|c| b.contains(c)), s)) };
    "memset" Letter(1), Any, |w, _| { let b = vec![w.arg(1) as u8; count(w, 2)?]; w.write(w.arg(0), &b)?; Some(w.arg(0)) };
    "memchr" Letter(1), Full, |w, s| { let c = letter(w, s); Some(found(w, raw(w, 0, s, count(w, 2)?)?.iter().position(|x| *x == c), s)) };
    "memrchr" Letter(1), Full, |w, s| { let c = letter(w, s); Some(found(w, raw(w, 0, s, count(w, 2)?)?.iter().rposition(|x| *x == c), s)) };
    "strchr" Letter(1), Full, |w, s| { let c = letter(w, s); Some(found(w, ended(text(w, 0, s)?).iter().position(|x| *x == c), s)) };
    "strrchr" Letter(1), Full, |w, s| { let c = letter(w, s); Some(found(w, ended(text(w, 0, s)?).iter().rposition(|x| *x == c), s)) };
    "strchrnul" Letter(1), Full, |w, s| { let (c, v) = (letter(w, s), text(w, 0, s)?); Some(found(w, v.iter().position(|x| *x == c).or(Some(v.len())), s)) };
    "wcschr" Letter(2), Full, |w, s| { let c = letter(w, s); Some(found(w, ended(text(w, 0, s)?).iter().position(|x| *x == c), s)) };
    "wcsrchr" Letter(2), Full, |w, s| { let c = letter(w, s); Some(found(w, ended(text(w, 0, s)?).iter().rposition(|x| *x == c), s)) };
    "wmemchr" Letter(2), Full, |w, s| { let c = letter(w, s); Some(found(w, raw(w, 0, s, count(w, 2)?)?.iter().position(|x| *x == c), s)) };
    "wmemset" Letter(2), Any, |w, s| { let v = vec![letter(w, s); count(w, 2)?]; put(w, w.arg(0), s, &v)?; Some(w.arg(0)) };
    "tolower" Class, Int, |w, _| Some(low(w.arg(0) as u32) as u64);
    "toupper" Class, Int, |w, _| Some(high(w.arg(0) as u32) as u64);
    "isalpha" Class, Truth, |w, _| Some((w.arg(0) as u8).is_ascii_alphabetic() as u64);
    "isdigit" Class, Truth, |w, _| Some((w.arg(0) as u8).is_ascii_digit() as u64);
    "isalnum" Class, Truth, |w, _| Some((w.arg(0) as u8).is_ascii_alphanumeric() as u64);
    "isxdigit" Class, Truth, |w, _| Some((w.arg(0) as u8).is_ascii_hexdigit() as u64);
    "isspace" Class, Truth, |w, _| Some(matches!(w.arg(0), 9..=13 | 32) as u64);
    "isupper" Class, Truth, |w, _| Some((w.arg(0) as u8).is_ascii_uppercase() as u64);
    "islower" Class, Truth, |w, _| Some((w.arg(0) as u8).is_ascii_lowercase() as u64);
    "ispunct" Class, Truth, |w, _| Some((w.arg(0) as u8).is_ascii_punctuation() as u64);
    "isprint" Class, Truth, |w, _| Some(matches!(w.arg(0), 32..=126) as u64);
    "isgraph" Class, Truth, |w, _| Some((w.arg(0) as u8).is_ascii_graphic() as u64);
    "iscntrl" Class, Truth, |w, _| Some((w.arg(0) as u8).is_ascii_control() as u64);
    "bzero" Sized, Any, |w, _| { let b = vec![0; count(w, 1)?]; w.write(w.arg(0), &b)?; Some(0) };
    "strnlen" Sized, Full, |w, s| Some(units(w, w.arg(0), s, count(w, 1)?)?.len() as u64);
    "memcpy_s" Checked(1), Int, |w, _| { let n = count(w, 3)?; fits(w, 1, n)?; let b = w.read(w.arg(2), n)?; w.write(w.arg(0), &b)?; Some(0) };
    "strcpy_s" Checked(1), Int, |w, s| { let v = ended(text(w, 2, s)?); fits(w, 1, v.len())?; put(w, w.arg(0), s, &v)?; Some(0) };
    "strcat_s" Checked(1), Int, |w, s| { let (at, v) = (text(w, 0, s)?.len(), ended(text(w, 2, s)?)); fits(w, 1, at + v.len())?; put(w, w.arg(0) + (at * s) as u64, s, &v)?; Some(0) };
    "strncpy_s" Checked(1), Int, |w, s| { let v = ended(units(w, w.arg(2), s, count(w, 3)?)?); fits(w, 1, v.len())?; put(w, w.arg(0), s, &v)?; Some(0) };
    "strncat_s" Checked(1), Int, |w, s| { let (at, v) = (text(w, 0, s)?.len(), ended(units(w, w.arg(2), s, count(w, 3)?)?)); fits(w, 1, at + v.len())?; put(w, w.arg(0) + (at * s) as u64, s, &v)?; Some(0) };
    "wcscpy_s" Checked(2), Int, |w, s| { let v = ended(text(w, 2, s)?); fits(w, 1, v.len())?; put(w, w.arg(0), s, &v)?; Some(0) };
    "wcscat_s" Checked(2), Int, |w, s| { let (at, v) = (text(w, 0, s)?.len(), ended(text(w, 2, s)?)); fits(w, 1, at + v.len())?; put(w, w.arg(0) + (at * s) as u64, s, &v)?; Some(0) };
    "wcsncpy_s" Checked(2), Int, |w, s| { let v = ended(units(w, w.arg(2), s, count(w, 3)?)?); fits(w, 1, v.len())?; put(w, w.arg(0), s, &v)?; Some(0) };
    "strtol" Number(1), Int, |w, s| parsed(w, s, 32, true);
    "strtoul" Number(1), Int, |w, s| parsed(w, s, 32, false);
    "strtoll" Number(1), Full, |w, s| parsed(w, s, 64, true);
    "strtoull" Number(1), Full, |w, s| parsed(w, s, 64, false);
    "atoi" Number(1), Int, |w, s| { decimal(w, s, true) };
    "atoll" Number(1), Full, |w, s| decimal(w, s, false);
    "wcstol" Number(2), Int, |w, s| parsed(w, s, 32, true);
    "wcstoul" Number(2), Int, |w, s| parsed(w, s, 32, false);
    "wcstoll" Number(2), Full, |w, s| parsed(w, s, 64, true);
    "wcstoull" Number(2), Full, |w, s| parsed(w, s, 64, false);
    "wtoi" Number(2), Int, |w, s| { decimal(w, s, true) };
    "itoa" Digits, Any, |w, _| {
        let (n, base) = (w.arg(0) as u32 as i32, w.arg(2) as u32);
        let minus = base == 10 && n < 0;
        let mut v = if minus { n.unsigned_abs() } else { n as u32 };
        let mut t = vec![0u8];
        loop {
            t.push(char::from_digit(v % base, base)? as u8);
            v /= base;
            if v == 0 { break }
        }
        if minus { t.push(b'-') }
        t.reverse();
        w.write(w.arg(1), &t)?;
        Some(w.arg(1))
    };
}

fn wide(t: &str, s: usize, big: bool) -> Vec<u8> {
    t.chars()
        .flat_map(|c| {
            let b = if big { (c as u32).to_be_bytes() } else { (c as u32).to_le_bytes() };
            if big {
                b[4 - s..].to_vec()
            } else {
                b[..s].to_vec()
            }
        })
        .collect()
}

const PAIRS: &[(&str, &str, u64)] = &[
    ("Kilo alpha tango", "alpha", 9),
    ("alpha", "alpha", 5),
    ("Alpha7", "aLPHA7", 6),
    ("", "x", 1),
    ("x", "", 1),
    ("one two three four five six seven", "one two three four five sIx", 32),
    ("one two three four five six seven", "one two three four five six", 27),
    ("abc", "abd", 2),
    ("zz-9", "zz_9", 4),
    ("[a]", "`a{", 1),
    ("\u{e4}x", "ax", 2),
    ("aX", "a\u{f6}", 2),
    ("the quick brown fox jumps over the lazy dog and runs away from it, again and again", "lazy dog and runs", 70),
    ("Q", "The Quick Brown Fox Jumps Over The Lazy Dog", 43),
    ("aaaaaaaaaaaaaaaaaaaaaaaab", "aab", 3),
    ("key=value; other=thing", ";= ", 0),
    ("Mixed CASE text to look IN", "case TEXT", 17),
    ("same text", "same text", 30),
    ("Same text", "sAME TEXT", 30),
];

const LETTERS: &[(&str, char, u64)] = &[
    ("Kilo alpha tango", 'a', 14),
    ("Kilo alpha tango", 'z', 14),
    ("Kilo alpha tango", '\0', 40),
    ("", 'a', 3),
    ("n", 'n', 1),
    ("one two three four five six seven eight nine", 'x', 30),
    ("one two three four five six seven eight nine", 'n', 44),
    ("\u{ff}\u{e4}\u{ff} and more than sixteen letters", '\u{ff}', 20),
    ("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", 'x', 35),
    ("Kilo alpha tango", 'o', 0),
];

const NUMBERS: &[(&str, u64)] = &[
    ("  -1234xyz", 10),
    ("77", 10),
    ("", 10),
    ("+15 ", 10),
    ("0x1fG", 16),
    ("0775", 0),
    ("0x7f", 0),
    ("zz", 36),
    ("nothing", 10),
    ("1011012", 2),
    ("123456789", 10),
    ("99999999999", 10),
    ("-99999999999", 10),
    ("99999999999999999999999", 10),
];

impl Shape {
    pub const ALL: [Shape; 14] = [
        Pair(1),
        Pair(2),
        Pair(4),
        Letter(1),
        Letter(2),
        Letter(4),
        Class,
        Sized,
        Checked(1),
        Checked(2),
        Number(1),
        Number(2),
        Number(4),
        Digits,
    ];

    pub fn unit(self) -> usize {
        match self {
            Pair(s) | Letter(s) | Checked(s) | Number(s) => s,
            _ => 1,
        }
    }

    pub fn functions(self) -> impl Iterator<Item = &'static Known> {
        let like = match self {
            Pair(4) => Pair(2),
            Letter(4) => Letter(2),
            Number(4) => Number(2),
            s => s,
        };
        KNOWN.iter().filter(move |k| k.shape == like)
    }

    /// The test calls. The first one is made for every function, the others for those that passed.
    pub fn worlds(self, blank: &World) -> Vec<World> {
        let s = self.unit();
        let at = blank.at;
        let world = |a: Vec<u8>, b: Vec<u8>, args: Vec<u64>| -> World {
            let mut w = blank.clone();
            w.data = std::array::from_fn(|_| vec![]);
            // what follows a text is not zero, so that a function that reads on is noticed
            for (k, (d, t)) in w.data.iter_mut().zip([a, b]).enumerate() {
                *d = t;
                d.resize(d.len() + s, 0);
                d.extend((0..48 * s).map(|i| if i % s == 0 { b'~' - ((i / s + 5 * k) % 23) as u8 } else { 0 }));
                d.resize(d.len() + 4 * s, 0)
            }
            w.args = args;
            w.args.resize(6, 0);
            w
        };
        let wide = |t: &str| wide(t, s, blank.big);
        let long = |n: usize| -> String { (0..n).map(|i| (33 + (i * 7 + i / 90) % 90) as u8 as char).collect() };
        let mut v = vec![];
        match self {
            Pair(_) => {
                for (a, b, n) in PAIRS {
                    v.push(world(wide(a), wide(b), vec![at[0], at[1], *n]))
                }
                for (i, n) in
                    [1usize, 2, 3, 7, 8, 15, 16, 17, 31, 33, 64, 100, 129, 255, 300, 900, 5000].into_iter().enumerate()
                {
                    let (a, b) = (long(n), long(n + i % 3));
                    let (x, y) = ((i % 5 * s) as u64, (i % 7 * s) as u64);
                    let mut one = vec![0; x as usize];
                    one.extend(wide(&a));
                    let mut two = vec![0; y as usize];
                    two.extend(wide(&b));
                    v.push(world(one, two, vec![at[0] + x, at[1] + y, n as u64]))
                }
            }
            Letter(_) => {
                for (a, c, n) in LETTERS {
                    v.push(world(wide(a), vec![], vec![at[0], *c as u64, *n]))
                }
                for n in [5usize, 16, 17, 40, 65, 130, 257, 1000, 6000] {
                    let x = (n % 4 * s) as u64;
                    let mut one = vec![0; x as usize];
                    one.extend(wide(&long(n)));
                    v.push(world(one, vec![], vec![at[0] + x, b'%' as u64, n as u64]))
                }
            }
            Class => {
                let odd = [b'G', b'g', b'5', b' ', b'_', 0x1f, 0xe4, 0];
                let rest = (0..=255u8).filter(|c| !odd.contains(c));
                v.extend(odd.into_iter().chain(rest).map(|c| world(vec![], vec![], vec![c as u64])))
            }
            Sized => {
                for (n, k) in [(9usize, 20usize), (3, 3), (0, 5), (17, 4), (40, 100), (300, 299), (30, 0), (4000, 6000)]
                {
                    v.push(world(long(n).into_bytes(), vec![], vec![at[0], k as u64, 0, at[2]]))
                }
            }
            Checked(_) => {
                for (a, b, n) in PAIRS.iter().filter(|p| p.2 as usize <= p.1.chars().count()) {
                    v.push(world(wide(a), wide(b), vec![at[0], 200, at[1], *n]))
                }
                v.insert(0, world(wide("Kilo"), wide("alpha tango"), vec![at[0], 100, at[1], 7]));
                for n in [20usize, 64, 150, 1000] {
                    v.push(world(wide("Kilo"), wide(&long(n)), vec![at[0], 4000, at[1], n as u64 - 3]))
                }
            }
            Number(_) => {
                for (t, base) in NUMBERS {
                    v.push(world(wide(t), vec![], vec![at[0], at[2], *base]))
                }
            }
            Digits => {
                for (n, base) in
                    [(-1234i32, 10), (255, 16), (0, 10), (7, 2), (i32::MAX, 10), (i32::MIN, 10), (35, 36), (98765, 8)]
                {
                    let mut w = world(vec![], vec![], vec![n as u32 as u64, at[0], base]);
                    w.data[0] = vec![b'~'; 64];
                    v.push(w)
                }
            }
        }
        v
    }
}

impl Known {
    /// The number of arguments it has. Whatever else is passed must not matter.
    pub fn takes(&self) -> usize {
        match self.name {
            "strlen" | "wcslen" | "atoi" | "atoll" | "wtoi" => 1,
            "strcmp" | "stricmp" | "strcpy" | "stpcpy" | "strcat" | "strstr" | "strcasestr" | "strspn" | "strcspn"
            | "strpbrk" | "wcscmp" | "wcsicmp" | "wcscpy" | "wcpcpy" | "wcscat" | "wcsstr" | "wcsspn" | "wcscspn"
            | "wcspbrk" | "strchr" | "strrchr" | "strchrnul" | "wcschr" | "wcsrchr" => 2,
            _ => match self.shape {
                Class => 1,
                Sized => 2,
                Checked(_) if matches!(self.name, "strcpy_s" | "strcat_s" | "wcscpy_s" | "wcscat_s") => 3,
                Checked(_) => 4,
                _ => 3,
            },
        }
    }

    /// The memory and the result this function leaves behind, `None` where it is not defined.
    pub fn result(&self, w: &World, unit: usize) -> Option<(World, u64)> {
        let mut after = w.clone();
        let r = (self.act)(&mut after, unit)?;
        after.args.clone_from(&w.args);
        Some((after, r))
    }

    pub fn returns(&self, want: u64, ret: u64, word: u8) -> bool {
        let cut = |v: u64| if word == 4 { v as u32 as u64 } else { v };
        let sign = |v: u64| (v as u32 as i32).signum();
        match self.back {
            Back::Any => true,
            Back::Full => cut(want) == cut(ret),
            Back::Int => want as u32 == ret as u32,
            Back::Sign => sign(want) == sign(ret),
            Back::Truth => (want as u32 != 0) == (ret as u32 != 0),
        }
    }
}

const _: () = assert!(AREAS >= 3);

#[cfg(test)]
mod tests {
    use super::*;

    fn blank(big: bool, word: u8) -> World {
        World { at: [0x10_0000, 0x20_0000, 0x30_0000, 0x40_0000], data: Default::default(), args: vec![], big, word }
    }

    /// For every pair of functions there is a test call that tells them apart, so a function can
    /// pass as only one of them.
    #[test]
    fn test_calls_tell_functions_apart() {
        for shape in Shape::ALL {
            let worlds = shape.worlds(&blank(false, 8));
            let all: Vec<&Known> = shape.functions().collect();
            assert!(all.iter().all(|k| k.result(&worlds[0], shape.unit()).is_some()));
            for a in &all {
                let results: Vec<_> = worlds.iter().map(|w| a.result(w, shape.unit())).collect();
                assert!(results.iter().flatten().count() >= 7, "{}", a.name);
                for b in all.iter().filter(|b| b.name != a.name) {
                    let differs = worlds.iter().zip(&results).any(|(w, r)| match (b.result(w, shape.unit()), r) {
                        (Some((after, want)), Some((now, ret))) => !after.same(now) || !b.returns(want, *ret, 8),
                        _ => false,
                    });
                    // what one returns can be a valid result of the other
                    let looser = matches!(
                        (a.name, b.name),
                        ("memcmp", "bcmp")
                            | ("mempcpy", "memcpy")
                            | ("stpcpy", "strcpy")
                            | ("stpncpy", "strncpy")
                            | ("wcpcpy", "wcscpy")
                            | ("wcpncpy", "wcsncpy")
                            | ("atoi" | "atoll", _)
                    );
                    assert!(differs || looser, "{shape:?}: {} passes as {}", a.name, b.name)
                }
            }
        }
    }

    #[test]
    fn results() {
        let run = |name: &str, big: bool, a: &[u8], b: &[u8], args: [u64; 3]| {
            let mut w = blank(big, 8);
            (w.data[0], w.data[1]) = (a.to_vec(), b.to_vec());
            w.args = args.to_vec();
            let k = KNOWN.iter().find(|k| k.name == name).unwrap();
            k.result(&w, k.shape.unit()).map(|(w, r)| (w.data[0].clone(), r))
        };
        let (a, b) = (0x10_0000, 0x20_0000);
        assert_eq!(run("strncpy", false, b"......", b"ab", [a, b, 4]).unwrap(), (b"ab\0\0..".to_vec(), a));
        assert_eq!(run("strcat", false, b"ab\0...", b"cd", [a, b, 0]).unwrap().0, b"abcd\0.");
        assert_eq!(run("strtol", false, b" -0x1fz", b"", [a, 0, 16]).unwrap().1 as i64, -31);
        // only the lower 32 bits belong to the result
        assert_eq!(run("strtoul", false, b"-1", b"", [a, 0, 10]).unwrap().1 as u32, u32::MAX);
        assert_eq!(run("wcslen", true, &[0, 65, 0, 66, 0, 0], b"", [a, 0, 0]).unwrap().1, 2);
        assert_eq!(run("strstr", false, b"one two", b"two", [a, b, 0]).unwrap().1, a + 4);
        assert_eq!(run("memcpy", false, b"", b"", [a, 0x99, 4]), None);
        assert_eq!(run("itoa", false, b"", b"", [-12i32 as u32 as u64, a, 10]).unwrap().0, b"-12\0");
    }
}
