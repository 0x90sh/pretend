//! The form of every answer: the result, how certain it is, what is missing, and at most three next
//! steps.

pub use pretend_form::say::{count, cut, short};
use pretend_os::linux::show::quote;
use serde_json::{json, Value};

pub fn some(n: u64, word: &str) -> String {
    if n == 1 {
        format!("1 {word}")
    } else {
        let end = if word.ends_with('s') || word.ends_with("ch") { "es" } else { "s" };
        format!("{} {word}{end}", count(n))
    }
}

pub fn size(n: u64) -> String {
    match n {
        0..=9999 => format!("{} bytes", count(n)),
        10_000..=9_999_999 => format!("{} KB", count(n / 1024)),
        _ => format!("{} MB", count(n >> 20)),
    }
}

pub fn text(b: &[u8], max: usize) -> String {
    quote(b, max)
}

pub fn hex(b: &[u8]) -> String {
    let v: Vec<String> = b.iter().map(|x| format!("{x:02x}")).collect();
    v.join(" ")
}

pub fn plain(b: &[u8]) -> String {
    let digit = |x: u8| char::from(b"0123456789abcdef"[x as usize & 15]);
    let mut s = String::with_capacity(2 * b.len());
    b.iter().for_each(|x| s.extend([digit(x >> 4), digit(*x)]));
    s
}

pub fn lines(a: &Value) -> usize {
    a["lines"].as_u64().unwrap_or(40).clamp(1, 100_000) as usize
}

#[derive(Clone, Debug, Default)]
pub struct Reply {
    pub head: String,
    pub lines: Vec<String>,
    pub sure: String,
    pub gaps: Vec<String>,
    pub next: Vec<String>,
    pub data: Value,
    pub more: Option<String>,
    /// Why the answer is not the whole one.
    part: Vec<String>,
}

impl Reply {
    pub fn new(head: impl Into<String>) -> Reply {
        Reply { head: head.into(), data: json!({}), ..Default::default() }
    }

    pub fn line(&mut self, l: impl Into<String>) -> &mut Reply {
        self.lines.push(l.into());
        self
    }

    pub fn put(&mut self, k: &str, v: impl Into<Value>) -> &mut Reply {
        self.data[k] = v.into();
        self
    }

    pub fn next(&mut self, s: impl Into<String>) -> &mut Reply {
        if self.next.len() < 3 {
            self.next.push(s.into())
        }
        self
    }

    /// Marks the answer as cut off by time, memory or a full list. It never calls itself exact then.
    pub fn partly(&mut self, why: impl Into<String>) -> &mut Reply {
        self.part.push(why.into());
        self
    }

    fn how_sure(&self) -> String {
        if !self.part.is_empty() {
            let rest = if self.sure.starts_with("exact") { "" } else { &self.sure[..] };
            let gap = if rest.is_empty() { "" } else { ". " };
            return format!("incomplete, {}{gap}{rest}", self.part.join(". "));
        }
        match &self.more {
            Some(_) if self.sure.starts_with("exact") => format!("{}, not all of it is shown", self.sure),
            _ => self.sure.clone(),
        }
    }

    pub fn cut(&mut self, max: usize, how: &str) -> &mut Reply {
        let (n, max) = (self.lines.len(), max.max(1));
        if n > max {
            let tail = max / 4;
            let head = max - tail - 1;
            let gone = n - head - tail;
            self.lines.splice(head..n - tail, [format!("... {} left out", some(gone as u64, "line"))]);
            self.more = Some(how.to_string());
        }
        self
    }

    pub fn text(&self) -> String {
        let mut s = self.head.clone();
        for l in &self.lines {
            s.push('\n');
            s.push_str("  ");
            s.push_str(l)
        }
        if let Some(m) = &self.more {
            s += &format!("\nmore: {m}")
        }
        let sure = self.how_sure();
        if !sure.is_empty() {
            s += &format!("\nsure: {sure}")
        }
        self.gaps.iter().for_each(|g| s += &format!("\nnot seen: {g}"));
        self.next.iter().for_each(|n| s += &format!("\nnext: {n}"));
        s.push('\n');
        s
    }

    pub fn json(self) -> Value {
        let sure = self.how_sure();
        let mut v = self.data;
        v["result"] = self.head.clone().into();
        if !sure.is_empty() {
            v["sure"] = sure.into()
        }
        if !self.part.is_empty() {
            v["incomplete"] = true.into()
        }
        if !self.gaps.is_empty() {
            v["not_seen"] = self.gaps.clone().into()
        }
        if !self.next.is_empty() {
            v["next"] = self.next.clone().into()
        }
        if let Some(m) = &self.more {
            v["more"] = m.clone().into()
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_and_cuts() {
        assert_eq!(count(1234567), "1,234,567");
        assert_eq!(count(123), "123");
        assert_eq!(plain(&[0, 0x9f, 0xff]), "009fff");
        assert_eq!(some(1, "call"), "1 call");
        assert_eq!(some(2000, "branch"), "2,000 branches");
        let mut r = Reply::new("x");
        r.lines = (0..100).map(|i| i.to_string()).collect();
        r.cut(40, "--lines 100");
        assert_eq!(r.lines.len(), 40);
        assert_eq!(r.lines[29], "... 61 lines left out");
        assert_eq!(r.lines[39], "99");
        r.cut(1, "--lines");
        assert_eq!(r.lines, ["... 40 lines left out"]);
        assert_eq!(short(&"ä".repeat(200)).chars().count(), 103);
    }
}
