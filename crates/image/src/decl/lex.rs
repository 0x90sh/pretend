//! Splits C declarations into words and follows the preprocessor as far as headers with types need it.

use std::collections::BTreeMap;

#[derive(Clone, PartialEq, Debug)]
pub enum Tok {
    Name(String),
    Num(i128),
    Text,
    Op(&'static str),
    /// `#pragma pack`: change of the depth, name of the place, new value.
    Pack(i8, Option<String>, Option<u32>),
    End,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Token {
    pub tok: Tok,
    pub line: u32,
    pub column: u32,
}

pub fn wrong(line: u32, column: u32, what: impl std::fmt::Display) -> String {
    format!("line {line}, column {column}: {what}")
}

const OPS: [&str; 45] = [
    "...", "<<=", ">>=", "::", "->", "<<", ">>", "<=", ">=", "==", "!=", "&&", "||", "[[", "]]", "##", "+=", "-=", "{",
    "}", "(", ")", "[", "]", ";", ":", ",", "*", "&", "=", "+", "-", "/", "%", "|", "^", "~", "!", "<", ">", "?", ".",
    "@", "#", "\\",
];
const MOST: usize = 1 << 22;

struct Lexer<'a> {
    b: &'a [u8],
    i: usize,
    line: u32,
    start: usize,
    macros: BTreeMap<String, Option<Vec<Tok>>>,
    /// For every open `#if`: whether its text counts, and whether one of its branches did already.
    open: Vec<(bool, bool)>,
    out: Vec<Token>,
}

pub fn split(text: &str, set: &[&str]) -> Result<Vec<Token>, String> {
    let macros = set.iter().map(|n| (n.to_string(), Some(vec![Tok::Num(1)]))).collect();
    let mut l = Lexer { b: text.as_bytes(), i: 0, line: 1, start: 0, macros, open: vec![], out: vec![] };
    l.run()?;
    Ok(l.out)
}

fn is_name(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'$' || c >= 0x80
}

impl Lexer<'_> {
    fn peek(&self, k: usize) -> u8 {
        self.b.get(self.i + k).copied().unwrap_or(0)
    }

    fn column(&self) -> u32 {
        (self.i - self.start) as u32 + 1
    }

    fn fail<T>(&self, what: impl std::fmt::Display) -> Result<T, String> {
        Err(wrong(self.line, self.column(), what))
    }

    fn feed(&mut self) {
        self.i += 1;
        self.line += 1;
        self.start = self.i
    }

    /// Skips blanks and comments, line ends only if `lines` is set.
    fn blanks(&mut self, lines: bool) -> Result<(), String> {
        loop {
            match (self.peek(0), self.peek(1)) {
                (b'\\', b'\n') => {
                    self.i += 1;
                    self.feed()
                }
                (b'\\', b'\r') if self.peek(2) == b'\n' => {
                    self.i += 2;
                    self.feed()
                }
                (b'\n', _) if lines => self.feed(),
                (b' ' | b'\t' | b'\r' | 0xb | 0xc, _) => self.i += 1,
                (0xef, 0xbb) if self.i == 0 => self.i += 3,
                (b'/', b'/') => {
                    while self.i < self.b.len() && self.peek(0) != b'\n' {
                        self.i += 1
                    }
                }
                (b'/', b'*') => {
                    let (line, column) = (self.line, self.column());
                    self.i += 2;
                    while (self.peek(0), self.peek(1)) != (b'*', b'/') {
                        if self.i >= self.b.len() {
                            return Err(wrong(line, column, "this comment has no end"));
                        }
                        if self.peek(0) == b'\n' {
                            self.feed()
                        } else {
                            self.i += 1
                        }
                    }
                    self.i += 2
                }
                _ => return Ok(()),
            }
        }
    }

    fn run(&mut self) -> Result<(), String> {
        let mut fresh = true;
        loop {
            let line = self.line;
            self.blanks(true)?;
            fresh |= line != self.line;
            if self.i >= self.b.len() {
                break;
            }
            if fresh && self.peek(0) == b'#' {
                self.i += 1;
                self.directive()?;
                continue;
            }
            fresh = false;
            if self.open.iter().any(|o| !o.0) {
                self.i += 1;
                continue;
            }
            let t = self.token()?;
            self.expand(t, 0)?
        }
        if !self.open.is_empty() {
            return self.fail("an #if has no #endif");
        }
        let (line, column) = (self.line, self.column());
        self.out.push(Token { tok: Tok::End, line, column });
        Ok(())
    }

    fn expand(&mut self, t: Token, deep: u32) -> Result<(), String> {
        if self.out.len() > MOST {
            return self.fail("this text is too long");
        }
        if let Tok::Name(n) = &t.tok {
            if let Some(Some(with)) = self.macros.get(n).filter(|_| deep < 16) {
                for tok in with.clone() {
                    self.expand(Token { tok, ..t.clone() }, deep + 1)?
                }
                return Ok(());
            }
        }
        self.out.push(t);
        Ok(())
    }

    fn token(&mut self) -> Result<Token, String> {
        let (line, column, from) = (self.line, self.column(), self.i);
        let c = self.peek(0);
        let tok = if c.is_ascii_digit() {
            self.number()?
        } else if c == b'\'' || c == b'"' || (matches!(c, b'L' | b'u' | b'U') && matches!(self.peek(1), b'\'' | b'"')) {
            self.quoted()?
        } else if is_name(c) {
            while is_name(self.peek(0)) {
                self.i += 1
            }
            Tok::Name(String::from_utf8_lossy(&self.b[from..self.i]).into_owned())
        } else {
            let Some(op) = OPS.iter().find(|o| self.b[self.i..].starts_with(o.as_bytes())) else {
                return self.fail(format!("the character {:?} has no meaning here", c as char));
            };
            self.i += op.len();
            Tok::Op(op)
        };
        Ok(Token { tok, line, column })
    }

    fn number(&mut self) -> Result<Tok, String> {
        let from = self.i;
        while is_name(self.peek(0)) || self.peek(0) == b'.' || self.peek(0) == b'\'' {
            self.i += 1
        }
        let word: String = self.b[from..self.i].iter().filter(|c| **c != b'\'').map(|c| *c as char).collect();
        let lower = word.to_ascii_lowercase();
        let (digits, radix) = match lower.as_bytes() {
            [b'0', b'x', ..] => (&lower[2..], 16),
            [b'0', b'b', ..] => (&lower[2..], 2),
            [b'0', _, ..] => (&lower[1..], 8),
            _ => (&lower[..], 10),
        };
        let end = digits.find(|c: char| !c.is_digit(radix)).unwrap_or(digits.len());
        let (digits, rest) = digits.split_at(end);
        let known =
            matches!(rest, "" | "u" | "l" | "ul" | "lu" | "ll" | "ull" | "llu" | "i64" | "ui64" | "i32" | "ui32");
        if !known || digits.is_empty() && lower != "0" && !(radix == 8 && lower.starts_with('0')) {
            // a number with a fraction can only be the value of a variable, which is skipped
            return if word.contains(['.', 'e']) {
                Ok(Tok::Text)
            } else {
                self.fail(format!("{word:?} is not a number"))
            };
        }
        if digits.is_empty() {
            return Ok(Tok::Num(0));
        }
        i128::from_str_radix(digits, radix)
            .ok()
            .filter(|v| *v <= u64::MAX as i128)
            .map(Tok::Num)
            .map_or_else(|| self.fail(format!("{word} does not fit in 64 bits")), Ok)
    }

    fn quoted(&mut self) -> Result<Tok, String> {
        if is_name(self.peek(0)) {
            self.i += 1
        }
        let quote = self.peek(0);
        let (line, column) = (self.line, self.column());
        self.i += 1;
        let mut v: i128 = 0;
        while self.peek(0) != quote {
            if self.i >= self.b.len() || self.peek(0) == b'\n' {
                return Err(wrong(line, column, "this text has no closing quote"));
            }
            let mut c = self.peek(0) as i128;
            self.i += 1;
            if c == b'\\' as i128 {
                c = self.peek(0) as i128;
                self.i += 1;
                c = match c as u8 {
                    b'n' => 10,
                    b'r' => 13,
                    b't' => 9,
                    b'0'..=b'7' => {
                        let mut n = c - 48;
                        while matches!(self.peek(0), b'0'..=b'7') {
                            n = (n * 8 + self.peek(0) as i128 - 48) & 0xffff_ffff;
                            self.i += 1
                        }
                        n
                    }
                    b'x' => {
                        let mut n = 0;
                        while let Some(d) = (self.peek(0) as char).to_digit(16) {
                            n = (n * 16 + d as i128) & 0xffff_ffff;
                            self.i += 1
                        }
                        n
                    }
                    _ => c,
                }
            }
            v = (v << 8 | c) & 0xffff_ffff
        }
        self.i += 1;
        Ok(if quote == b'"' { Tok::Text } else { Tok::Num(v) })
    }

    fn rest_of_line(&mut self) -> Result<Vec<Token>, String> {
        let mut v = vec![];
        loop {
            self.blanks(false)?;
            if self.i >= self.b.len() || self.peek(0) == b'\n' {
                return Ok(v);
            }
            v.push(self.token()?)
        }
    }

    fn skip_line(&mut self) {
        while self.i < self.b.len() && self.peek(0) != b'\n' {
            self.i += if self.peek(0) == b'\\' && self.peek(1) == b'\n' { 2 } else { 1 }
        }
    }

    fn directive(&mut self) -> Result<(), String> {
        self.blanks(false)?;
        let from = self.i;
        while is_name(self.peek(0)) {
            self.i += 1
        }
        let word = String::from_utf8_lossy(&self.b[from..self.i]).into_owned();
        let live = self.open.iter().all(|o| o.0);
        match &word[..] {
            "if" | "ifdef" | "ifndef" if !live => {
                self.skip_line();
                self.open.push((false, true))
            }
            "if" => {
                let yes = self.condition()?;
                self.open.push((yes, yes))
            }
            "ifdef" | "ifndef" => {
                let line = self.rest_of_line()?;
                let Some(Tok::Name(n)) = line.first().map(|t| &t.tok) else {
                    return self.fail(format!("#{word} needs a name"));
                };
                let yes = self.macros.contains_key(n) == (word == "ifdef");
                self.open.push((yes, yes))
            }
            "elif" | "else" => {
                let Some((_, done)) = self.open.pop() else {
                    return self.fail(format!("#{word} without #if"));
                };
                let outer = self.open.iter().all(|o| o.0);
                let yes = if !outer || done {
                    self.skip_line();
                    false
                } else {
                    word == "else" || self.condition()?
                };
                self.skip_line();
                self.open.push((yes, done || yes))
            }
            "endif" => {
                self.skip_line();
                if self.open.pop().is_none() {
                    return self.fail("#endif without #if");
                }
            }
            _ if !live => self.skip_line(),
            "define" => self.define()?,
            "undef" => {
                if let Some(Token { tok: Tok::Name(n), .. }) = self.rest_of_line()?.first() {
                    self.macros.remove(n);
                }
            }
            "pragma" => self.pragma()?,
            "error" => return self.fail("this text stops with #error"),
            _ => self.skip_line(),
        }
        Ok(())
    }

    fn define(&mut self) -> Result<(), String> {
        self.blanks(false)?;
        let from = self.i;
        while is_name(self.peek(0)) {
            self.i += 1
        }
        let name = String::from_utf8_lossy(&self.b[from..self.i]).into_owned();
        if name.is_empty() {
            return self.fail("#define needs a name");
        }
        if self.peek(0) == b'(' {
            self.skip_line();
            self.macros.insert(name, None);
            return Ok(());
        }
        let with = self.rest_of_line()?.into_iter().map(|t| t.tok).collect();
        self.macros.insert(name, Some(with));
        Ok(())
    }

    fn pragma(&mut self) -> Result<(), String> {
        let (line, column) = (self.line, self.column());
        let word: Vec<Tok> = self.rest_of_line()?.into_iter().map(|t| t.tok).collect();
        if word.first() != Some(&Tok::Name("pack".into())) {
            return Ok(());
        }
        let (mut change, mut place, mut value) = (0, None, None);
        for t in &word[1..] {
            match t {
                Tok::Name(n) if n == "push" => change = 1,
                Tok::Name(n) if n == "pop" => change = -1,
                Tok::Name(n) => place = Some(n.clone()),
                Tok::Num(n @ (0 | 1 | 2 | 4 | 8 | 16)) => value = Some(*n as u32),
                Tok::Op("(" | ")" | ",") => {}
                _ => return Err(wrong(line, column, "#pragma pack takes 1, 2, 4, 8 or 16")),
            }
        }
        if change == 0 && value.is_none() {
            value = Some(0)
        }
        self.out.push(Token { tok: Tok::Pack(change, place, value), line, column });
        Ok(())
    }

    fn condition(&mut self) -> Result<bool, String> {
        let (line, column) = (self.line, self.column());
        let mut words = vec![];
        let mut list = self.rest_of_line()?.into_iter().map(|t| t.tok).peekable();
        while let Some(t) = list.next() {
            match t {
                Tok::Name(n) if n == "defined" => {
                    let bracket = list.next_if_eq(&Tok::Op("(")).is_some();
                    let Some(Tok::Name(n)) = list.next() else {
                        return Err(wrong(line, column, "defined needs a name"));
                    };
                    if bracket {
                        list.next();
                    }
                    words.push(Tok::Num(self.macros.contains_key(&n) as i128))
                }
                Tok::Name(n) => match self.macros.get(&n) {
                    Some(Some(with)) if with.iter().all(|t| !matches!(t, Tok::Name(_))) => words.extend(with.clone()),
                    _ => words.push(Tok::Num(0)),
                },
                t => words.push(t),
            }
        }
        let mut at = 0;
        let v = value(&words, &mut at, 0, &mut |_, _| None).map_err(|e| wrong(line, column, e))?;
        if at != words.len() {
            return Err(wrong(line, column, "this condition is not understood"));
        }
        Ok(v != 0)
    }
}

/// Finds the value of names and of `sizeof`, and moves the position behind it.
pub type Lookup<'a> = dyn FnMut(&[Tok], &mut usize) -> Option<Result<i128, String>> + 'a;

fn strength(op: &str) -> u32 {
    match op {
        "?" => 1,
        "||" => 2,
        "&&" => 3,
        "|" => 4,
        "^" => 5,
        "&" => 6,
        "==" | "!=" => 7,
        "<" | ">" | "<=" | ">=" => 8,
        "<<" | ">>" => 9,
        "+" | "-" => 10,
        "*" | "/" | "%" => 11,
        _ => 0,
    }
}

/// Value of a constant expression, operators weaker than `least` end it.
pub fn value(t: &[Tok], i: &mut usize, least: u32, names: &mut Lookup) -> Result<i128, String> {
    value_in(t, i, least, names, 0)
}

fn value_in(t: &[Tok], i: &mut usize, least: u32, names: &mut Lookup, deep: u32) -> Result<i128, String> {
    if deep > 100 {
        return Err("this expression is nested too deeply".into());
    }
    let cut = |v: i128| if v > u64::MAX as i128 || v < i64::MIN as i128 { v as i64 as i128 } else { v };
    let mut left = match t.get(*i) {
        Some(Tok::Num(n)) => {
            *i += 1;
            *n
        }
        Some(Tok::Op(op @ ("-" | "+" | "~" | "!"))) => {
            *i += 1;
            let v = value_in(t, i, 12, names, deep + 1)?;
            match *op {
                "-" => -v,
                "~" => !v,
                "!" => (v == 0) as i128,
                _ => v,
            }
        }
        _ => match names(t, i) {
            Some(v) => v?,
            None if t.get(*i) == Some(&Tok::Op("(")) => {
                *i += 1;
                let v = value_in(t, i, 0, names, deep + 1)?;
                if t.get(*i) != Some(&Tok::Op(")")) {
                    return Err("a closing bracket is missing".into());
                }
                *i += 1;
                v
            }
            None => return Err("a constant is expected here".into()),
        },
    };
    while let Some(Tok::Op(op)) = t.get(*i) {
        let s = strength(op);
        if s == 0 || s < least.max(1) {
            break;
        }
        *i += 1;
        if *op == "?" {
            let a = value_in(t, i, 0, names, deep + 1)?;
            if t.get(*i) != Some(&Tok::Op(":")) {
                return Err("the ':' of '?' is missing".into());
            }
            *i += 1;
            let b = value_in(t, i, 1, names, deep + 1)?;
            left = if left != 0 { a } else { b };
            continue;
        }
        let r = value_in(t, i, s + 1, names, deep + 1)?;
        let shift = r.clamp(0, 64) as u32;
        left = cut(match *op {
            "||" => (left != 0 || r != 0) as i128,
            "&&" => (left != 0 && r != 0) as i128,
            "|" => left | r,
            "^" => left ^ r,
            "&" => left & r,
            "==" => (left == r) as i128,
            "!=" => (left != r) as i128,
            "<" => (left < r) as i128,
            ">" => (left > r) as i128,
            "<=" => (left <= r) as i128,
            ">=" => (left >= r) as i128,
            "<<" => (left as i64 as i128).wrapping_shl(shift) & u64::MAX as i128,
            ">>" => left >> shift,
            "+" => left + r,
            "-" => left - r,
            "*" => left.wrapping_mul(r),
            _ if r == 0 => return Err("this divides by zero".into()),
            "/" => left / r,
            _ => left % r,
        })
    }
    Ok(left)
}
