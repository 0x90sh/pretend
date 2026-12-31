//! Readable names of C++ and Rust functions. `cpp_demangle` and `rustc-demangle` read those of GCC,
//! Clang and Rust, the reader here those of Microsoft, written from the description in LLVM;
//! everything is bounded, because the names come from the examined program.

use std::fmt::Write;

const MOST: usize = 4096;
const MOST_DEPTH: u32 = 64;

#[derive(Clone, Copy, PartialEq, PartialOrd, Debug)]
pub enum Much {
    Name,
    Params,
    All,
    Kind,
}

pub fn is_mangled(n: &str) -> bool {
    n.starts_with("_Z") || n.starts_with("_R") || n.starts_with('?') || n.starts_with("__Z")
}

pub fn read(raw: &str, much: Much) -> Option<String> {
    if !is_mangled(raw) || raw.len() > MOST {
        return None;
    }
    if raw.starts_with('?') {
        let (n, end) = ["@iat", "@plt"].iter().find_map(|e| Some((raw.strip_suffix(e)?, *e))).unwrap_or((raw, ""));
        let (name, params) = Microsoft::declaration(n)?;
        let s = match params.filter(|_| much != Much::Name) {
            Some(p) => name + &p,
            None => name,
        };
        return fine(tidy(&s, much >= Much::All) + end);
    }
    let (n, end) = raw.split_at(raw.find('@').unwrap_or(raw.len()));
    if let Some(s) = rust(n, much) {
        return fine(s + end);
    }
    // the compiler appends suffixes such as `.cold` and `.part.0`
    let (n, part) = n.split_at(n.find('.').unwrap_or(n.len()));
    let s = tidy(&cpp(n, much == Much::Name)?, much >= Much::All);
    let kind = match much {
        Much::Kind if n.contains("D0Ev") => "[deleting]",
        Much::Kind if ["C2E", "C2I", "D2Ev"].iter().any(|k| n.contains(k)) => "[base]",
        _ => "",
    };
    let s = s.replacen("non-virtual thunk to ", "thunk to ", 1).replacen("virtual thunk to ", "thunk to ", 1);
    fine(s + kind + part + end)
}

pub fn kind(n: &str) -> String {
    let s = match n.strip_prefix('.') {
        Some(t) => Microsoft::new(t).kind(0),
        None => cpp(&format!("_ZTS{n}"), false).and_then(|s| Some(s.strip_prefix("typeinfo name for ")?.to_string())),
    };
    let s = s.and_then(|s| fine(tidy(&s, true)));
    let plain = |s: String| {
        s.replace("(anonymous namespace)", "(anonymous)")
            .replace("wchar_t const*", "const wchar_t*")
            .replace("char const*", "const char*")
    };
    s.map_or_else(|| n.trim_start_matches('.').into(), plain)
}

fn fine(s: String) -> Option<String> {
    (!s.is_empty() && s.len() <= MOST && !s.contains(|c: char| c.is_control())).then_some(s)
}

struct Short(String);
impl Write for Short {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        if self.0.len() + s.len() > MOST {
            return Err(std::fmt::Error);
        }
        self.0 += s;
        Ok(())
    }
}

fn rust(n: &str, much: Much) -> Option<String> {
    let d = rustc_demangle::try_demangle(n).ok()?;
    let (mut short, mut whole) = (Short(String::new()), Short(String::new()));
    write!(short, "{d:#}").ok()?;
    write!(whole, "{d}").ok()?;
    if !n.starts_with("_R") && short.0 == whole.0 {
        return None;
    }
    Some(if much >= Much::All { whole.0 } else { tidy(&short.0, much != Much::Name) })
}

fn cpp(n: &str, bare: bool) -> Option<String> {
    let s = cpp_demangle::Symbol::new(n.as_bytes()).ok()?;
    let o = cpp_demangle::DemangleOptions::new().no_return_type();
    let mut w = Short(String::new());
    s.structured_demangle(&mut w, &if bare { o.no_params() } else { o }).ok()?;
    Some(w.0)
}

pub const OPERATORS: [&str; 39] = [
    "<=>", "<<=", ">>=", "->*", "()", "[]", "<<", ">>", "->", "<=", ">=", "==", "!=", "&&", "||", "++", "--", "+=",
    "-=", "*=", "/=", "%=", "&=", "|=", "^=", "+", "-", "*", "/", "%", "&", "|", "^", "~", "!", "=", "<", ">", ",",
];

pub fn closed(s: &str, from: usize) -> Option<usize> {
    let b = s.as_bytes();
    let mut open = vec![];
    for i in from..b.len() {
        match b[i] {
            b'(' => open.push(b')'),
            b'[' => open.push(b']'),
            b'{' => open.push(b'}'),
            b'<' => open.push(b'>'),
            b'>' if i > 0 && b[i - 1] == b'-' => {}
            c @ (b')' | b']' | b'}' | b'>') => {
                if open.pop() != Some(c) {
                    return None;
                }
                if open.is_empty() {
                    return Some(i);
                }
            }
            _ => {}
        }
        if open.len() > MOST_DEPTH as usize {
            return None;
        }
    }
    None
}

pub fn ends(s: &str) -> Vec<usize> {
    let (mut v, mut i) = (vec![], 0);
    while let Some(c) = s[i..].chars().next().filter(|_| i < MOST && v.len() < 200) {
        if let Some(x) = OPERATORS.iter().find(|x| s[i..].starts_with(**x)).filter(|_| s[..i].ends_with("operator")) {
            i += x.len()
        } else if "([{<".contains(c) {
            let Some(end) = closed(s, i) else { break };
            i = end + 1
        } else if ")]}\"'`".contains(c) || s[i..].starts_with("==") || s[i..].starts_with("!=") {
            break;
        } else if part_of_name(c) {
            i += s[i..].find(|c| !part_of_name(c)).unwrap_or(s.len() - i)
        } else {
            i += c.len_utf8();
            if c.is_whitespace() {
                continue;
            }
        }
        v.push(i)
    }
    v
}

fn part_of_name(c: char) -> bool {
    c.is_alphanumeric() || "_.$@:?!~".contains(c)
}

pub fn end(s: &str) -> Option<usize> {
    let mut i = 0;
    while let Some(c) = s[i..].chars().next() {
        i = match c {
            '(' | '[' | '<' | '{' => match closed(s, i) {
                Some(e) => e + 1,
                None => break,
            },
            c if part_of_name(c) => i + c.len_utf8(),
            _ => break,
        }
    }
    (s[..i].contains("::") || s[..i].contains(".(")).then_some(i)
}

fn tidy(s: &str, keep: bool) -> String {
    tidy_in(&s.replace("std::__cxx11::", "std::").replace("std::__1::", "std::").replace(" >", ">"), keep)
}

fn tidy_in(s: &str, keep: bool) -> String {
    let word = |c: char| c.is_alphanumeric() || c == '_';
    let (mut o, mut i) = (String::new(), 0);
    while let Some(c) = s[i..].chars().next() {
        let mut named = o.ends_with(|c| word(c) || c == ':');
        if o.strip_suffix("operator").is_some_and(|b| !b.ends_with(word)) {
            if let Some(x) = OPERATORS.iter().find(|x| s[i..].starts_with(**x)) {
                o += x;
                i += x.len();
                named = true;
                i += s[i..].starts_with(" <") as usize;
                if !s[i..].starts_with('<') {
                    continue;
                }
            }
        }
        let Some(end) = (s[i..].starts_with('<')).then(|| closed(s, i)).flatten() else {
            let c = s[i..].chars().next().unwrap_or(c);
            o.push(c);
            i += c.len_utf8();
            continue;
        };
        let inner = &s[i + 1..end];
        i = end + 1;
        if !named {
            o += &format!("<{}>", tidy_in(inner, keep));
            continue;
        }
        let args = apart(inner);
        let from = o.rfind("std::basic_").filter(|k| o[k + 5..].chars().all(word));
        if let Some((k, letter)) = from.zip(["char", "wchar_t"].iter().position(|t| args[0] == *t)) {
            let name = o.split_off(k + 5).split_off(6);
            let name = ["", "w"][letter].to_string() + &name;
            o += &name;
            for tilde in ["", "~"] {
                if s[i..].starts_with(&format!("::{tilde}basic_")) {
                    o += &format!("::{tilde}{name}");
                    i += 2 + tilde.len();
                    i += s[i..].find(|c| !word(c)).unwrap_or(s.len() - i)
                }
            }
            continue;
        }
        if keep && o.ends_with("::") && inner.starts_with("impl ") {
            o += &format!("<{}>", tidy_in(inner, keep));
            continue;
        }
        if let Some(n) = o.strip_suffix("::") {
            o.truncate(n.len())
        }
        if keep {
            let usual = |a: &str| {
                ["allocator<", "char_traits<", "less<", "default_delete<", "hash<", "equal_to<"]
                    .iter()
                    .any(|u| a.strip_prefix("std::").is_some_and(|a| a.starts_with(u)))
            };
            let args: Vec<String> =
                args.iter().enumerate().filter(|(k, a)| *k == 0 || !usual(a)).map(|(_, a)| tidy_in(a, keep)).collect();
            o += &format!("<{}>", args.join(", "))
        }
    }
    o
}

fn apart(s: &str) -> Vec<&str> {
    let (mut v, mut from, mut i) = (vec![], 0, 0);
    while i < s.len() {
        match s.as_bytes()[i] {
            b'(' | b'[' | b'{' | b'<' => i = closed(s, i).unwrap_or(i),
            b',' => {
                v.push(s[from..i].trim());
                from = i + 1
            }
            _ => {}
        }
        i += 1
    }
    v.push(s[from..].trim());
    v
}

struct Microsoft<'a> {
    s: &'a str,
    /// Earlier names and types, to which a single digit can refer.
    names: Vec<String>,
    types: Vec<String>,
    counts: bool,
}

impl<'a> Microsoft<'a> {
    fn new(s: &'a str) -> Self {
        Microsoft { s, names: vec![], types: vec![], counts: false }
    }

    fn declaration(s: &'a str) -> Option<(String, Option<String>)> {
        Microsoft::new(s).symbol(0).or_else(|| Microsoft { counts: true, ..Microsoft::new(s) }.symbol(0))
    }

    fn eat(&mut self, p: &str) -> bool {
        let n = self.s.strip_prefix(p);
        self.s = n.unwrap_or(self.s);
        n.is_some()
    }

    fn next(&mut self) -> Option<char> {
        let c = self.s.chars().next()?;
        self.s = &self.s[c.len_utf8()..];
        Some(c)
    }

    fn digit(&mut self) -> Option<usize> {
        let d = self.s.chars().next()?.to_digit(10)?;
        self.next();
        Some(d as usize)
    }

    fn until_at(&mut self) -> Option<&'a str> {
        let (a, b) = self.s.split_once('@')?;
        self.s = b;
        Some(a)
    }

    fn number(&mut self) -> Option<i64> {
        let minus = self.eat("?");
        let n = match self.digit() {
            Some(d) => d as i64 + 1,
            None => self
                .until_at()?
                .bytes()
                .try_fold(0i64, |n, c| Some(n.checked_mul(16)? + (c.checked_sub(b'A').filter(|c| *c < 16)?) as i64))?,
        };
        Some(if minus { -n } else { n })
    }

    fn keep(&mut self, n: &str) {
        if self.names.len() < 10 && !self.names.iter().any(|x| x == n) {
            self.names.push(n.into())
        }
    }

    fn kept(&self, d: usize) -> Option<String> {
        self.names.get(d).filter(|n| *n != "\0").cloned()
    }

    fn symbol(&mut self, deep: u32) -> Option<(String, Option<String>)> {
        if deep > MOST_DEPTH || !self.eat("?") {
            return None;
        }
        let first = self.first(deep)?;
        let scopes = self.scopes(deep)?;
        let class = scopes.first().cloned().unwrap_or_default();
        let own = tidy(&class, false);
        let name = match &first[..] {
            "?0" => own,
            "?1" => format!("~{own}"),
            _ => first,
        };
        let name = scopes.iter().rev().chain([&name]).cloned().collect::<Vec<_>>().join("::");
        let Some(c) = self.next() else { return Some((name, None)) };
        let object = match c {
            'A' | 'B' | 'E' | 'F' | 'I' | 'J' | 'M' | 'N' | 'Q' | 'R' | 'U' | 'V' => true,
            'C' | 'D' | 'K' | 'L' | 'S' | 'T' | 'Y' | 'Z' => false,
            'G' | 'H' | 'O' | 'P' | 'W' | 'X' => {
                self.number()?;
                true
            }
            _ => return Some((name, None)),
        };
        let of = if object { self.of_object()? } else { "" };
        let (back, params) = self.function(deep)?;
        // a conversion operator is named after its return type
        let name = if name.ends_with("operator ") { name + &back } else { name };
        Some((name, Some(params + of)))
    }

    fn of_object(&mut self) -> Option<&'static str> {
        while ["E", "F", "G", "H", "I"].iter().any(|p| self.eat(p)) {}
        Some(match self.next()? {
            'B' => " const",
            'C' => " volatile",
            'D' => " const volatile",
            _ => "",
        })
    }

    fn function(&mut self, deep: u32) -> Option<(String, String)> {
        self.next()?;
        let back = if self.eat("@") { String::new() } else { self.kind(deep + 1)? };
        let mut v: Vec<String> = vec![];
        if !self.eat("X") {
            while !self.eat("@") {
                if self.eat("Z") {
                    v.push("...".into());
                    break;
                }
                if let Some(d) = self.digit() {
                    v.push(self.types.get(d)?.clone())
                } else {
                    let left = self.s.len();
                    let t = self.kind(deep + 1)?;
                    if left - self.s.len() > 1 && self.types.len() < 10 {
                        self.types.push(t.clone())
                    }
                    v.push(t)
                }
                if v.iter().map(|t| t.len()).sum::<usize>() > MOST {
                    return None;
                }
            }
        }
        let _ = self.eat("_E") || self.eat("Z");
        Some((back, format!("({})", v.join(", "))))
    }

    fn first(&mut self, deep: u32) -> Option<String> {
        if self.s.starts_with("?$") {
            let n = self.template(deep)?;
            if self.counts && !n.starts_with("operator") {
                self.keep("\0")
            }
            return Some(n);
        }
        if !self.eat("?") {
            let n = self.until_at().filter(|n| !n.is_empty())?;
            self.keep(n);
            return Some(n.into());
        }
        let sign = |s: &str| Some(format!("operator{s}"));
        match self.next()? {
            c @ ('0' | '1') => Some(format!("?{c}")),
            'B' => Some("operator ".into()),
            '_' => match self.next()? {
                c @ '0'..='6' => sign(["/=", "%=", ">>=", "<<=", "&=", "|=", "^="][c as usize - '0' as usize]),
                '7' => Some("vftable".into()),
                '8' => Some("vbtable".into()),
                '9' => Some("vcall".into()),
                'B' => Some("local static guard".into()),
                'D' => Some("vbase destructor".into()),
                'E' => Some("vector deleting destructor".into()),
                'F' => Some("default constructor closure".into()),
                'G' => Some("scalar deleting destructor".into()),
                'U' => sign(" new[]"),
                'V' => sign(" delete[]"),
                '_' if self.eat("M") => sign("<=>"),
                _ => None,
            },
            c => {
                const SIGNS: [&str; 34] = [
                    " new", " delete", "=", ">>", "<<", "!", "==", "!=", "[]", "", "->", "*", "++", "--", "-", "+",
                    "&", "->*", "/", "%", "<", "<=", ">", ">=", ",", "()", "~", "^", "|", "&&", "||", "*=", "+=", "-=",
                ];
                let i = match c {
                    '2'..='9' => c as usize - '2' as usize,
                    'A'..='Z' => 8 + c as usize - 'A' as usize,
                    _ => return None,
                };
                sign(SIGNS[i])
            }
        }
    }

    fn scopes(&mut self, deep: u32) -> Option<Vec<String>> {
        let mut v = vec![];
        while !self.eat("@") {
            let n = if let Some(d) = self.digit() {
                self.kept(d)?
            } else if self.s.starts_with("?$") {
                let n = self.template(deep)?;
                self.keep(&n);
                n
            } else if self.eat("?A") {
                let n = self.until_at()?;
                self.keep(&format!("?A{n}"));
                "(anonymous namespace)".into()
            } else if self.eat("?") {
                self.number()?;
                self.eat("?").then_some(())?;
                self.symbol(deep + 1)?.0
            } else {
                let n = self.until_at().filter(|n| !n.is_empty())?;
                self.keep(n);
                n.into()
            };
            v.push(if n.starts_with("?A") { "(anonymous namespace)".into() } else { n });
            if v.iter().map(|n| n.len()).sum::<usize>() > MOST {
                return None;
            }
        }
        Some(v)
    }

    /// A template such as `?$vector@HV?$allocator@H@std@@@`, which numbers its names anew.
    fn template(&mut self, deep: u32) -> Option<String> {
        if deep > MOST_DEPTH || !self.eat("?$") {
            return None;
        }
        let before = (std::mem::take(&mut self.names), std::mem::take(&mut self.types));
        let n = self.first(deep + 1)?;
        let mut v: Vec<String> = vec![];
        while !self.eat("@") {
            if ["$$V", "$$$V", "$$Z", "$S"].iter().any(|p| self.eat(p)) {
                continue;
            }
            v.push(if self.eat("$0") {
                self.number()?.to_string()
            } else if self.eat("$1") || self.eat("$E") {
                self.symbol(deep + 1)?.0
            } else {
                self.kind(deep + 1)?
            });
            if v.iter().map(|n| n.len()).sum::<usize>() > MOST {
                return None;
            }
        }
        (self.names, self.types) = before;
        Some(format!("{n}<{}>", v.join(", ")))
    }

    fn whole_name(&mut self, deep: u32) -> Option<String> {
        let first = if let Some(d) = self.digit() {
            self.kept(d)?
        } else if self.s.starts_with("?$") {
            let n = self.template(deep)?;
            self.keep(&n);
            n
        } else {
            self.first(deep)?
        };
        let scopes = self.scopes(deep)?;
        Some(scopes.iter().rev().chain([&first]).cloned().collect::<Vec<_>>().join("::"))
    }

    fn kind(&mut self, deep: u32) -> Option<String> {
        if deep > MOST_DEPTH {
            return None;
        }
        if self.eat("?") || self.eat("$$C") {
            let of = self.of_object()?;
            return Some(self.kind(deep + 1)? + of);
        }
        if self.eat("$$A6") {
            let (back, params) = self.function(deep)?;
            return Some(format!("{back} {params}"));
        }
        self.eat("$$B");
        let simple = |c| {
            Some(match c {
                'C' => "signed char",
                'D' => "char",
                'E' => "unsigned char",
                'F' => "short",
                'G' => "unsigned short",
                'H' => "int",
                'I' => "unsigned int",
                'J' => "long",
                'K' => "unsigned long",
                'M' => "float",
                'N' => "double",
                'O' => "long double",
                'X' => "void",
                _ => return None,
            })
        };
        let sign = if self.eat("$$Q") {
            "&&"
        } else if self.eat("$$T") {
            return Some("std::nullptr_t".into());
        } else {
            match self.next()? {
                'A' | 'B' => "&",
                'P' | 'Q' | 'R' | 'S' => "*",
                'T' | 'U' | 'V' => return self.whole_name(deep + 1),
                'W' => {
                    self.digit()?;
                    return self.whole_name(deep + 1);
                }
                'Y' => {
                    let n = self.number().filter(|n| (1..9).contains(n))?;
                    let sizes: Option<String> = (0..n).map(|_| Some(format!("[{}]", self.number()?))).collect();
                    let sizes = sizes?;
                    return Some(self.kind(deep + 1)? + &sizes);
                }
                '_' => {
                    return Some(
                        match self.next()? {
                            'D' => "__int8",
                            'E' => "unsigned __int8",
                            'F' => "__int16",
                            'G' => "unsigned __int16",
                            'H' => "__int32",
                            'I' => "unsigned __int32",
                            'J' => "long long",
                            'K' => "unsigned long long",
                            'L' => "__int128",
                            'M' => "unsigned __int128",
                            'N' => "bool",
                            'Q' => "char8_t",
                            'S' => "char16_t",
                            'U' => "char32_t",
                            'W' => "wchar_t",
                            'P' => "auto",
                            _ => return None,
                        }
                        .into(),
                    )
                }
                c => return simple(c).map(String::from),
            }
        };
        while ["E", "F", "I"].iter().any(|p| self.eat(p)) {}
        match self.next()? {
            '6' => {
                let (back, params) = self.function(deep)?;
                Some(format!("{back} ({sign}){params}"))
            }
            '8' => {
                let class = self.whole_name(deep + 1)?;
                let of = self.of_object()?;
                let (back, params) = self.function(deep)?;
                Some(format!("{back} ({class}::{sign}){params}{of}"))
            }
            c @ ('Q' | 'R' | 'S' | 'T') => {
                let class = self.whole_name(deep + 1)?;
                let of = if c == 'R' { "const " } else { "" };
                Some(format!("{of}{} {class}::{sign}", self.kind(deep + 1)?))
            }
            c @ 'A'..='D' => {
                let of = ["", "const ", "volatile ", "const volatile "][c as usize - 'A' as usize];
                let t = self.kind(deep + 1)?;
                Some(if t.ends_with(['*', '&']) && !of.is_empty() {
                    format!("{t} {}{sign}", of)
                } else {
                    format!("{of}{t}{sign}")
                })
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Much::*;

    fn all(raw: &str) -> [String; 3] {
        [Name, Params, All].map(|m| read(raw, m).unwrap_or_else(|| panic!("{raw}")))
    }

    #[test]
    fn gcc_and_clang() {
        let line =
            "_ZSt7getlineIcSt11char_traitsIcESaIcEERSt13basic_istreamIT_T0_ES7_RNSt7__cxx1112basic_stringIS4_S5_T1_EE";
        assert_eq!(
            all(line),
            [
                "std::getline",
                "std::getline(std::istream&, std::string&)",
                "std::getline<char, std::char_traits<char>, std::allocator<char>>(std::istream&, std::string&)"
            ]
            .map(|s| s.replace("<char, std::char_traits<char>, std::allocator<char>>", "<char>"))
        );
        assert_eq!(read("_ZN4Shop5priceEi.cold", Params).unwrap(), "Shop::price(int).cold");
        assert_eq!(read("_ZNK4Shop5priceEv", Name).unwrap(), "Shop::price");
        assert_eq!(read("_ZNSolsEi@plt", Params).unwrap(), "std::ostream::operator<<(int)@plt");
        assert_eq!(
            read("_ZStlsISt11char_traitsIcEERSt13basic_ostreamIcT_ES5_PKc@plt", Name).unwrap(),
            "std::operator<<@plt"
        );
        assert_eq!(
            read("_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEED1Ev", Name).unwrap(),
            "std::string::~string"
        );
        assert_eq!(read("_ZNSt6vectorIiSaIiEE9push_backEOi", All).unwrap(), "std::vector<int>::push_back(int&&)");
        assert_eq!(read("_ZTV5Shape", Name).unwrap(), "vtable for Shape");
        assert_eq!(read("_ZThn16_N5Shape4areaEv", Name).unwrap(), "thunk to Shape::area");
        assert_eq!(read("_Z", Name), None);
        assert_eq!(read("puts", Name), None);
    }

    #[test]
    fn rust_of_both_kinds() {
        assert_eq!(
            all("_ZN4main5check17h0123456789abcdefE"),
            ["main::check", "main::check", "main::check::h0123456789abcdef"]
        );
        let get =
            "_ZN72_$LT$alloc..vec..Vec$LT$T$GT$$u20$as$u20$core..iter..Extend$LT$T$GT$$GT$6extend17h0123456789abcdefE";
        assert_eq!(read(get, Name).unwrap(), "<alloc::vec::Vec as core::iter::Extend>::extend");
        let drop = "_ZN4core3ptr42drop_in_place$LT$alloc..string..String$GT$17h0123456789abcdefE";
        assert_eq!(all(drop)[..2], ["core::ptr::drop_in_place", "core::ptr::drop_in_place<alloc::string::String>"]);
        assert_eq!(read("_RNvCskwGfYPst2Cb_3foo3bar", Name).unwrap(), "foo::bar");
    }

    #[test]
    fn microsoft() {
        assert_eq!(all("?price@Shop@@QEAAHH@Z"), ["Shop::price", "Shop::price(int)", "Shop::price(int)"]);
        assert_eq!(read("??0Shop@@QEAA@PEBD@Z", Params).unwrap(), "Shop::Shop(const char*)");
        assert_eq!(read("??1Shop@part@@UEAA@XZ", Params).unwrap(), "part::Shop::~Shop()");
        assert_eq!(
            read("??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@H@Z@iat", Params).unwrap(),
            "std::ostream::operator<<(int)@iat"
        );
        assert_eq!(
            read("??$sum@H@@YAHAEBV?$vector@HV?$allocator@H@std@@@std@@@Z", All).unwrap(),
            "sum<int>(const std::vector<int>&)"
        );
        assert_eq!(read("??_7Shape@@6B@", Name).unwrap(), "Shape::vftable");
        assert_eq!(read("??BShop@@QEBA_NXZ", Params).unwrap(), "Shop::operator bool() const");
        assert_eq!(read("?cout@std@@3V?$basic_ostream@DU?$char_traits@D@std@@@1@A", All).unwrap(), "std::cout");
        assert_eq!(read("?each@@YAXP6AXH@ZPEAPEBD@Z", Params).unwrap(), "each(void (*)(int), const char**)");
    }

    #[test]
    fn types() {
        let gcc = [
            ("i", "int"),
            ("PKc", "const char*"),
            ("P3Bad", "Bad*"),
            ("N4part3BadE", "part::Bad"),
            ("St13runtime_error", "std::runtime_error"),
            ("N12_GLOBAL__N_13BadE", "(anonymous)::Bad"),
        ];
        let microsoft = [
            (".H", "int"),
            (".PEBD", "const char*"),
            (".PEAVBad@@", "Bad*"),
            (".?AVBad@part@@", "part::Bad"),
            (".?AV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@", "std::string"),
        ];
        let none = ["", "99", "3Ba", "N3Bad", "NStE", "?!"].map(|n| (n, n));
        for (raw, want) in gcc.into_iter().chain(microsoft).chain(none) {
            assert_eq!(kind(raw), want)
        }
    }

    #[test]
    fn hostile_names_end() {
        let mut v = vec![
            "_ZN".to_string() + &"1a".repeat(2000) + "E",
            "_Z1f".to_string() + &"P".repeat(4000) + "i",
            "?f@@YAX".to_string() + &"PEA".repeat(1300) + "H@Z",
            "??$".repeat(1300),
            "_R".to_string() + &"NvC".repeat(1300),
        ];
        v.push(
            "?f@@YAX".to_string()
                + &(0..10)
                    .map(|i| format!("P6AX{}@Z", i.to_string().repeat(if i > 0 { 90 } else { 0 })))
                    .collect::<String>()
                + "@Z",
        );
        v.push(
            "_Z1f".to_string()
                + "1AIiE"
                + &(0..60)
                    .map(|i| format!("1BIS{}_S{}_E", if i > 0 { (i - 1).to_string() } else { String::new() }, i))
                    .collect::<String>(),
        );
        let t = std::time::Instant::now();
        for s in &v {
            for m in [Name, Params, All] {
                assert!(read(s, m).is_none_or(|r| r.len() <= MOST));
            }
            for i in 0..s.len().min(300) {
                read(&s[..i], Params);
            }
        }
        assert!(t.elapsed().as_secs() < 5, "{:?}", t.elapsed());
    }
}
