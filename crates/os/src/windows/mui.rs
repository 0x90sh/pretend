//! Indirect strings such as `@%SystemRoot%\system32\x.dll,-101`, which refer to string 101 of a
//! library in the display language.

use super::*;
use crate::pe::{Name, Pe};

const STRINGS: u32 = 6;
const MESSAGES: u32 = 11;

fn places(file: &str) -> Option<[String; 2]> {
    let file = services::spelled(file);
    let file = if file.contains('\\') { file } else { format!(r"C:\Windows\System32\{file}") };
    let (dir, name) = file.rsplit_once('\\')?;
    Some([format!(r"{dir}\en-US\{name}.mui"), file.clone()])
}

pub fn filled(t: &str, texts: &[String], keep: bool) -> (String, bool) {
    let (mut out, mut rest, mut missing) = (String::new(), t, false);
    while let Some(at) = rest.find('%') {
        out.push_str(&rest[..at]);
        rest = &rest[at + 1..];
        let digits = rest.bytes().take(2).take_while(|c| c.is_ascii_digit()).count();
        if digits > 0 {
            let n: usize = rest[..digits].parse().unwrap();
            if n == 0 {
                return (out, missing);
            }
            rest = &rest[digits..];
            if let Some((_, after)) = rest.strip_prefix('!').and_then(|r| r.split_once('!')) {
                rest = after
            }
            match texts.get(n - 1) {
                Some(t) => out += t,
                None if keep => (out, missing) = (out + &format!("%{n}"), true),
                None => {}
            }
            continue;
        }
        let Some(c) = rest.chars().next() else { break };
        out.push_str(match c {
            'n' => "\r\n",
            't' => "\t",
            'r' => "\r",
            _ => &rest[..c.len_utf8()],
        });
        rest = &rest[c.len_utf8()..]
    }
    (out + rest, missing)
}

impl Machine {
    pub fn said(&mut self, t: &str) -> Option<String> {
        let t = t.strip_prefix('@')?;
        if let Some((_, text)) = t.split_once(';').filter(|x| x.0.contains(",%")) {
            return Some(text.into());
        }
        let (file, n) = t.rsplit_once(",-")?;
        let id: u32 = n.split(';').next()?.parse().ok()?;
        places(file)?.iter().find_map(|p| self.string_of(p, id))
    }

    pub fn message(&mut self, file: &str, id: u32, texts: &[String]) -> Option<String> {
        Some(filled(&self.message_raw(file, id)?, texts, false).0)
    }

    pub fn message_raw(&mut self, file: &str, id: u32) -> Option<String> {
        places(file)?.iter().find_map(|p| [id, id | 0xb000_0000].iter().find_map(|id| self.message_of(p, *id)))
    }

    fn message_of(&mut self, path: &str, id: u32) -> Option<String> {
        let node = self.sys.world.files.find(&load::vfs_path(path))?;
        let d = self.file_whole(node)?;
        let pe = Pe::read(&d).ok()?;
        let b = pe.resource(&d, MESSAGES, None)?;
        let word = |at: usize| Some(u32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().unwrap()));
        let block = (0..word(0)?.min(1 << 16) as usize)
            .find(|i| word(4 + i * 12).is_some_and(|f| f <= id) && word(8 + i * 12).is_some_and(|l| id <= l))?;
        let mut at = word(12 + block * 12)? as usize;
        for _ in word(4 + block * 12)?..id {
            at += (word(at)? as u16).max(4) as usize
        }
        let head = word(at)?;
        let t = b.get(at + 4..at + (head as u16) as usize)?;
        let t = if head >> 16 & 1 != 0 { from_wide(t) } else { t.iter().map(|c| *c as char).collect() };
        Some(t.trim_end_matches(['\0', '\r', '\n']).to_string())
    }

    fn string_of(&mut self, path: &str, id: u32) -> Option<String> {
        let node = self.sys.world.files.find(&load::vfs_path(path))?;
        let d = self.file_whole(node)?;
        let pe = Pe::read(&d).ok()?;
        // string resources come in blocks of 16, each string prefixed with its length
        let block = Name::Id(id / 16 + 1);
        let r = pe.resources(&d).into_iter().find(|r| r.kind == Name::Id(STRINGS) && r.name == block)?;
        let b = pe.slice(&d, r.rva);
        let b = &b[..b.len().min(r.size as usize)];
        let mut at = 0;
        for i in 0..16 {
            let n = u16::from_le_bytes(b.get(at..at + 2)?.try_into().unwrap()) as usize * 2;
            if i == id % 16 {
                return b.get(at + 2..at + 2 + n).map(from_wide).filter(|t| !t.is_empty());
            }
            at += 2 + n
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn messages() {
        let t = |s: &[&str]| s.iter().map(|t| t.to_string()).collect::<Vec<_>>();
        assert_eq!(
            filled("The %1 service entered the %2 state.", &t(&["x", "running"]), true),
            ("The x service entered the running state.".into(), false)
        );
        assert_eq!(filled("%1 and %2", &t(&["x"]), true), ("x and %2".into(), true));
        assert_eq!(filled("%2!s! 100%% %1%n%3%0 and more", &t(&["a", "b"]), false).0, "b 100% a\r\n");
    }
}
