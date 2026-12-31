//! Numbers and texts for a reader.

pub fn count(n: u64) -> String {
    let s = n.to_string();
    let mut o = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            o.push(',')
        }
        o.push(c)
    }
    o
}

pub fn short(s: &str) -> String {
    cut(s, 100)
}

pub fn cut(s: &str, most: usize) -> String {
    match s.char_indices().nth(most) {
        Some((i, _)) => format!("{}...", &s[..i]),
        None => s.into(),
    }
}
